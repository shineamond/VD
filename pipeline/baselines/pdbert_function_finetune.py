from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

import numpy as np

if __package__ in {None, ""}:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline import config_validation
from pipeline.baselines import function_sequence_finetune_core as core
from pipeline.baselines.function_sequence_adapter_contract import validate_encoder_contract


IMPLEMENTATION = {"name": "pdbert_function_finetune", "version": 8}
RUN_ARTIFACT = {"name": "pdbert_function_finetune_seed", "version": 1}
EXPERIMENT_ARTIFACT = {"name": "pdbert_function_finetune_experiment", "version": 1}
CONFIG_SCHEMA_VERSION = core.CONFIG_SCHEMA_VERSION


def _validate_tokenization(config: dict[str, Any]) -> None:
    tokenization = config["tokenization"]
    config_validation.require_positive_int(
        tokenization, "chunk_size", prefix="tokenization"
    )
    if tokenization.get("token_id_dtype") != "uint16":
        raise ValueError("PDBERT tokenizer cache requires uint16 IDs")
    if tokenization.get("cache_format") != "shared_npy_v1":
        raise ValueError("unsupported PDBERT token cache format")


def _validate_batching(config: dict[str, Any]) -> None:
    batching = config["batching"]
    config_validation.require_positive_int(
        batching,
        "gradient_accumulation_steps",
        prefix="batching",
    )
    if batching.get("drop_last") is not False:
        raise ValueError("PDBERT trainer supports drop_last=false only")
    if batching.get("padding") != "dynamic_right_to_batch_max":
        raise ValueError("unsupported PDBERT padding mode")


def _validate_head(config: dict[str, Any]) -> None:
    head = config["head"]
    hidden_dims = config_validation.require_positive_int_sequence(
        head.get("hidden_dims"),
        "head.hidden_dims",
    )
    activations = head.get("activations")
    dropouts = head.get("dropouts")
    if (
        not isinstance(activations, list)
        or any(value != "relu" for value in activations)
    ):
        raise ValueError("PDBERT head currently supports ReLU hidden layers")
    if (
        not isinstance(dropouts, list)
        or any(
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or not 0.0 <= float(value) < 1.0
            for value in dropouts
        )
    ):
        raise ValueError("PDBERT head.dropouts must be probabilities")
    config_validation.require_parallel_lengths(
        (hidden_dims, activations, dropouts),
        "PDBERT head hidden_dims/activations/dropouts",
    )
    config_validation.require_fraction(
        head,
        "ahead_feature_dropout",
        prefix="head",
    )


def _validate_loss_optimizer_scheduler(config: dict[str, Any]) -> None:
    loss = config_validation.require_mapping(config.get("loss"), "loss")
    if (
        loss.get("name") != "binary_cross_entropy"
        or loss.get("input") != "probability"
        or loss.get("class_weighting") != "none"
    ):
        raise ValueError("unsupported PDBERT loss implementation")

    optimizer = config["optimizer"]
    if optimizer.get("name") != "adam":
        raise ValueError("unsupported PDBERT optimizer")
    config_validation.require_positive_number(optimizer, "lr", prefix="optimizer")
    config_validation.require_number_pair_in_unit_interval(
        optimizer.get("betas"),
        "optimizer.betas",
    )
    config_validation.require_positive_number(optimizer, "eps", prefix="optimizer")
    config_validation.require_nonnegative_number(
        optimizer, "weight_decay", prefix="optimizer"
    )

    if config["scheduler"].get("name") != "none":
        raise ValueError("unsupported PDBERT scheduler")


def _validate_training(config: dict[str, Any]) -> None:
    if config["training"].get("grad_clip_norm") is not None:
        config_validation.require_positive_number(
            config["training"],
            "grad_clip_norm",
            prefix="training",
        )


def validate_config(config: dict[str, Any]) -> None:
    """Validate shared invariants, then only PDBERT-specific capabilities."""

    core.validate_sequence_finetune_config(config)
    if config.get("baseline_id") != "pdbert_function_finetune_v2":
        raise ValueError("PDBERT requires v2 baseline_id")
    if config.get("protocol") not in {
        "PV_official_clean_v1", "DV_function_family_grouped_clean_v1",
    }:
        raise ValueError("PDBERT v2 requires PrimeVul or DiverseVul Family protocol")
    if config.get("training_policy_contract") != {
        "name": "source_downstream_training_policy", "version": 1,
    }:
        raise ValueError("PDBERT v2 requires current downstream policy contract")
    config_validation.require_mapping(config.get("upstream"), "upstream")
    validate_encoder_contract(config["encoder"])
    _validate_tokenization(config)
    _validate_batching(config)
    _validate_head(config)
    _validate_loss_optimizer_scheduler(config)
    _validate_training(config)


def _tokenize_rows(
    *,
    runtime: dict[str, Any],
    rows: Sequence[dict[str, Any]],
    config: dict[str, Any],
) -> dict[str, Any]:
    tokenizer = runtime["tokenizer"]
    adapter = runtime["adapter"]
    max_length = int(config["encoder"]["max_length"])
    chunk_size = int(config["tokenization"]["chunk_size"])
    pad_id = int(runtime["model_config"].pad_token_id)
    token_ids = np.full(
        (len(rows), max_length),
        pad_id,
        dtype=np.uint16,
    )
    lengths = np.zeros(len(rows), dtype=np.uint16)
    labels = np.asarray([int(row["label"]) for row in rows], dtype=np.uint8)
    sample_ids = tuple(str(row["id"]) for row in rows)

    for start in range(0, len(rows), chunk_size):
        stop = min(len(rows), start + chunk_size)
        cleaned = [
            adapter.clean_code(str(row["code"])) for row in rows[start:stop]
        ]
        encoded = tokenizer(
            cleaned,
            add_special_tokens=True,
            truncation=True,
            max_length=max_length,
            padding="max_length",
            return_attention_mask=True,
            return_token_type_ids=False,
            return_tensors="np",
        )
        ids = np.asarray(encoded["input_ids"])
        mask = np.asarray(encoded["attention_mask"])
        if ids.shape != (stop - start, max_length) or mask.shape != ids.shape:
            raise ValueError("unexpected PDBERT batched tokenization shape")
        if ids.min() < 0 or ids.max() >= 65536:
            raise ValueError("PDBERT token IDs exceed uint16 cache contract")
        token_ids[start:stop] = ids.astype(np.uint16, copy=False)
        chunk_lengths = mask.sum(axis=1, dtype=np.int64)
        if np.any(chunk_lengths < 2) or np.any(chunk_lengths > max_length):
            raise ValueError("invalid PDBERT sequence length")
        lengths[start:stop] = chunk_lengths.astype(np.uint16)

    probe_indices = sorted(
        {
            index
            for index in (0, len(rows) // 2, len(rows) - 1)
            if 0 <= index < len(rows)
        }
    )
    for index in probe_indices:
        reference, _ = adapter.tokenize(
            tokenizer=tokenizer,
            code=str(rows[index]["code"]),
            encoder=config["encoder"],
        )
        actual = token_ids[index, : int(lengths[index])].astype(np.int64).tolist()
        if actual != reference:
            raise ValueError(
                "PDBERT batched tokenizer differs from frozen adapter token contract"
            )

    return {
        "ids": token_ids,
        "lengths": lengths,
        "labels": labels,
        "sample_ids": sample_ids,
    }


def _build_batches(
    *,
    lengths: np.ndarray,
    batch_size: int,
    seed: int,
    epoch: int,
    training: bool,
    config: dict[str, Any] | None = None,
) -> list[tuple[np.ndarray, int]]:
    del config
    if batch_size <= 0:
        raise ValueError("batch_size must be positive")
    indices = np.arange(int(lengths.size), dtype=np.int64)
    if training and indices.size:
        core._rng("pdbert_batches", seed, epoch, "train").shuffle(indices)
    batches: list[tuple[np.ndarray, int]] = []
    for start in range(0, int(indices.size), batch_size):
        batch = indices[start : start + batch_size]
        if not batch.size:
            continue
        boundary = int(np.max(lengths[batch]))
        if boundary <= 0:
            raise ValueError("PDBERT batch contains invalid sequence length")
        batches.append((batch, boundary))
    covered = sum(int(batch.size) for batch, _ in batches)
    if covered != int(lengths.size):
        raise RuntimeError("PDBERT batch-plan coverage mismatch")
    return batches


def _build_head(runtime: dict[str, Any], config: dict[str, Any]) -> Any:
    torch = runtime["torch"]
    head_cfg = config["head"]
    dims = [
        int(config["encoder"]["hidden_size"]),
        *[int(value) for value in head_cfg["hidden_dims"]],
        1,
    ]
    layers: list[Any] = [torch.nn.Dropout(float(head_cfg["ahead_feature_dropout"]))]
    for index in range(len(dims) - 1):
        layers.append(torch.nn.Linear(dims[index], dims[index + 1]))
        if index < len(dims) - 2:
            if head_cfg["activations"][index] != "relu":
                raise ValueError("PDBERT only supports the frozen ReLU head")
            layers.append(torch.nn.ReLU())
            layers.append(torch.nn.Dropout(float(head_cfg["dropouts"][index])))
    layers.append(torch.nn.Sigmoid())
    return torch.nn.Sequential(*layers).to(
        "cuda:0" if runtime["device"] == "cuda" else "cpu"
    )


def _build_optimizer(
    runtime: dict[str, Any],
    head: Any,
    config: dict[str, Any],
) -> Any:
    torch = runtime["torch"]
    opt = config["optimizer"]
    params = [
        *[param for param in runtime["model"].parameters() if param.requires_grad],
        *[param for param in head.parameters() if param.requires_grad],
    ]
    return torch.optim.Adam(
        params,
        lr=float(opt["lr"]),
        betas=tuple(float(value) for value in opt["betas"]),
        eps=float(opt["eps"]),
        weight_decay=float(opt["weight_decay"]),
    )


def _build_scheduler(
    optimizer: Any,
    *,
    total_steps: int,
    config: dict[str, Any],
) -> tuple[Any, int]:
    torch = __import__("torch")
    if total_steps <= 0:
        raise ValueError("scheduler requires positive total_steps")
    if config["scheduler"] != {"name": "none"}:
        raise ValueError("unexpected PDBERT scheduler")
    return torch.optim.lr_scheduler.LambdaLR(optimizer, lambda _: 1.0), 0


class PDBERTFineTuneImplementation:
    name = "PDBERT"
    implementation = IMPLEMENTATION
    run_artifact = RUN_ARTIFACT
    experiment_artifact = EXPERIMENT_ARTIFACT
    score_kind = "probability"

    @staticmethod
    def encoder_initialization_seed(seed: int) -> int:
        # The released PDBERT checkpoint omits the pooler and gains an <MLM>
        # embedding row. Initialize those tensors identically across runs.
        # Seed 0 remains bit-for-bit compatible with the historical recipe.
        return 0

    validate_config = staticmethod(validate_config)
    tokenize_rows = staticmethod(_tokenize_rows)
    build_batches = staticmethod(_build_batches)
    build_head = staticmethod(_build_head)
    build_optimizer = staticmethod(_build_optimizer)
    build_scheduler = staticmethod(_build_scheduler)

    @staticmethod
    def prepare_training_context(
        *,
        config: dict[str, Any],
        context: dict[str, Any],
    ) -> dict[str, Any]:
        del config
        return context

    @staticmethod
    def source_path() -> Path:
        return Path(__file__).resolve()

    @staticmethod
    def forward_scores(
        *,
        runtime: dict[str, Any],
        head: Any,
        pooled: Any,
    ) -> Any:
        del runtime
        return head(pooled).squeeze(-1)

    @staticmethod
    def loss_sum(
        *,
        torch: Any,
        outputs: Any,
        labels: Any,
        context: dict[str, Any],
        config: dict[str, Any],
    ) -> Any:
        del context, config
        return torch.nn.functional.binary_cross_entropy(
            outputs,
            labels,
            reduction="sum",
        )

    @staticmethod
    def gradient_accumulation_steps(config: dict[str, Any]) -> int:
        return int(config["batching"]["gradient_accumulation_steps"])

    @staticmethod
    def grad_clip_norm(config: dict[str, Any]) -> float | None:
        value = config["training"].get("grad_clip_norm")
        return None if value is None else float(value)


IMPL = PDBERTFineTuneImplementation()



def main() -> None:
    core.main(IMPL)


if __name__ == "__main__":
    main()
