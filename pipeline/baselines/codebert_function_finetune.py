from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from typing import Any, Sequence

import numpy as np

if __package__ in {None, ""}:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline import config_validation
from pipeline.baselines import function_sequence_finetune_core as core
from pipeline.baselines.function_sequence_adapter_contract import validate_encoder_contract


IMPLEMENTATION = {"name": "codebert_function_finetune", "version": 8}
RUN_ARTIFACT = {"name": "codebert_function_finetune_seed", "version": 1}
EXPERIMENT_ARTIFACT = {"name": "codebert_function_finetune_experiment", "version": 1}
CONFIG_SCHEMA_VERSION = core.CONFIG_SCHEMA_VERSION


def _validate_input(config: dict[str, Any]) -> None:
    input_contract = config["input"]
    if (
        input_contract.get("field") != "canonical.code"
        or input_contract.get("normalization") != "codexglue_whitespace_v1"
        or input_contract.get("remove_comments") is not False
    ):
        raise ValueError(
            "CodeBERT v5 requires canonical.code with CodeXGLUE whitespace preprocessing"
        )


def _validate_tokenization(config: dict[str, Any]) -> None:
    tokenization = config["tokenization"]
    if tokenization.get("implementation") != "hf_fast_batched_codexglue_v1":
        raise ValueError("unsupported CodeBERT tokenization implementation")
    config_validation.require_positive_int(
        tokenization, "chunk_size", prefix="tokenization"
    )
    if tokenization.get("token_id_dtype") != "uint16":
        raise ValueError("CodeBERT token cache requires uint16 IDs")
    if tokenization.get("cache_format") != "shared_npy_v1":
        raise ValueError("unsupported CodeBERT token cache format")


def _validate_batching(config: dict[str, Any]) -> None:
    batching = config["batching"]
    if batching.get("shuffle_train") is not True:
        raise ValueError("CodeXGLUE requires shuffled training examples")
    if batching.get("padding") != "fixed_right_to_max_length":
        raise ValueError("CodeXGLUE requires fixed-length right padding")
    if "length_bucket_boundaries" in batching or "shuffle_batch_order" in batching:
        raise ValueError("CodeXGLUE does not use length-bucket batching")
    if batching.get("drop_last") is not False:
        raise ValueError("CodeXGLUE includes the final partial training batch")


def _validate_head_and_loss(config: dict[str, Any]) -> None:
    head = config["head"]
    if head.get("kind") != "roberta_classification_head":
        raise ValueError("CodeXGLUE requires a RoBERTa classification head")
    if (
        head.get("num_labels") != 1
        or head.get("initialization") != "roberta_normal_std"
    ):
        raise ValueError("CodeXGLUE requires one normally initialized output logit")
    if head.get("extra_output_dropout") != 0.0:
        raise ValueError("CodeXGLUE wrapper has zero extra output dropout")
    if "class_balance" in config:
        raise ValueError("CodeXGLUE uses unweighted binary cross-entropy")
    if config.get("loss") != {
        "name": "binary_cross_entropy_with_logits",
        "class_weighting": "none",
    }:
        raise ValueError("CodeBERT v5 requires unweighted stable logit BCE")


def _validate_optimizer_and_scheduler(config: dict[str, Any]) -> None:
    optimizer = config["optimizer"]
    if optimizer.get("name") != "adamw":
        raise ValueError("unsupported CodeBERT optimizer")
    config_validation.require_positive_number(optimizer, "lr", prefix="optimizer")
    config_validation.require_nonnegative_number(
        optimizer, "weight_decay", prefix="optimizer"
    )
    config_validation.require_number_pair_in_unit_interval(
        optimizer.get("betas"),
        "optimizer.betas",
    )
    config_validation.require_positive_number(optimizer, "eps", prefix="optimizer")
    config_validation.require_nonempty_strings(
        optimizer.get("exclude_from_weight_decay"),
        "optimizer.exclude_from_weight_decay",
    )
    if not isinstance(optimizer.get("fused"), bool):
        raise ValueError("optimizer.fused must be boolean")

    scheduler = config["scheduler"]
    if scheduler.get("name") != "linear_warmup_linear_decay":
        raise ValueError("unsupported CodeBERT scheduler")
    config_validation.require_fraction(
        scheduler, "warmup_ratio", prefix="scheduler"
    )


def _validate_training(config: dict[str, Any]) -> None:
    if config["training"].get("grad_clip_norm") is not None:
        config_validation.require_positive_number(
            config["training"],
            "grad_clip_norm",
            prefix="training",
        )


def validate_config(config: dict[str, Any]) -> None:
    """Validate shared invariants, then only CodeBERT-specific capabilities."""

    core.validate_sequence_finetune_config(config)
    if config["baseline_id"] != "codebert_function_finetune_v5":
        raise ValueError("CodeBERT requires v5 baseline_id")
    if config.get("protocol") not in {
        "PV_official_clean_v1", "DV_function_family_grouped_clean_v1",
    }:
        raise ValueError("CodeBERT v5 requires explicit PrimeVul or DV Family protocol")
    if config.get("training_policy_contract") != {
        "name": "source_downstream_training_policy", "version": 1,
    }:
        raise ValueError("CodeBERT v5 requires current downstream policy contract")
    if any(key in config for key in ("pilot_seeds", "seed", "global_seed")):
        raise ValueError("CodeBERT v5 must be seed-free; --seed is a CLI argument")
    upstream = config_validation.require_mapping(config.get("upstream"), "upstream")
    if upstream != {
        "repository": "microsoft/CodeXGLUE",
        "revision": "ac74a62802a0dd159b3258c78a2df8ad36cdf2b9",
        "task": "Code-Code/Defect-detection",
    }:
        raise ValueError("CodeBERT v5 requires pinned CodeXGLUE upstream")
    validate_encoder_contract(config["encoder"])
    if config["encoder"]["precision"] != "fp32":
        raise ValueError("CodeXGLUE reproduction uses FP32")
    _validate_input(config)
    _validate_tokenization(config)
    _validate_batching(config)
    _validate_head_and_loss(config)
    _validate_optimizer_and_scheduler(config)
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
        encoded = tokenizer(
            [adapter.normalize_code(str(row["code"])) for row in rows[start:stop]],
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
            raise ValueError("unexpected CodeBERT batched tokenization shape")
        if ids.min() < 0 or ids.max() >= 65536:
            raise ValueError("CodeBERT token IDs exceed uint16 cache contract")
        token_ids[start:stop] = ids.astype(np.uint16, copy=False)
        chunk_lengths = mask.sum(axis=1, dtype=np.int64)
        if np.any(chunk_lengths < 2) or np.any(chunk_lengths > max_length):
            raise ValueError("invalid CodeBERT sequence length")
        lengths[start:stop] = chunk_lengths.astype(np.uint16)

    probe_indices = sorted(
        set(
            index
            for index in (0, len(rows) // 2, len(rows) - 1)
            if 0 <= index < len(rows)
        )
    )
    for index in probe_indices:
        reference, _ = adapter.tokenize(
            tokenizer=tokenizer,
            code=str(rows[index]["code"]),
            encoder=config["encoder"],
        )
        actual = token_ids[index, : int(lengths[index])].astype(np.int64).tolist()
        if actual != reference:
            raise ValueError("batched fast tokenizer differs from adapter token contract")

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
    if batch_size <= 0:
        raise ValueError("batch_size must be positive")
    if config is None:
        raise ValueError("CodeXGLUE batching requires the recipe")
    max_length = int(config["encoder"]["max_length"])
    if np.any(lengths < 2) or np.any(lengths > max_length):
        raise ValueError("invalid CodeXGLUE tokenized sequence length")

    indices = np.arange(int(lengths.size), dtype=np.int64)
    if training:
        core._rng("codebert_batches", seed, epoch, "train").shuffle(indices)
    # RandomSampler-like example shuffling with fixed block-size padding.
    return [
        (indices[start : start + batch_size], max_length)
        for start in range(0, len(indices), batch_size)
    ]


def _build_head(runtime: dict[str, Any], config: dict[str, Any]) -> Any:
    torch = runtime["torch"]
    model_config = runtime["model_config"]
    width = int(config["encoder"]["hidden_size"])
    classifier_dropout = getattr(model_config, "classifier_dropout", None)
    dropout = (
        float(classifier_dropout)
        if classifier_dropout is not None
        else float(model_config.hidden_dropout_prob)
    )
    # RobertaClassificationHead.forward: first token -> dense -> tanh -> output.
    # The upstream CodeXGLUE wrapper adds zero extra dropout after this head.
    head = torch.nn.Sequential(OrderedDict([
        ("dropout", torch.nn.Dropout(dropout)),
        ("dense", torch.nn.Linear(width, width)),
        ("tanh", torch.nn.Tanh()),
        ("dropout2", torch.nn.Dropout(dropout)),
        ("out_proj", torch.nn.Linear(width, 1)),
    ]))
    std = float(model_config.initializer_range)
    for linear in (head.dense, head.out_proj):
        torch.nn.init.normal_(linear.weight, mean=0.0, std=std)
        torch.nn.init.zeros_(linear.bias)
    return head.to("cuda:0" if runtime["device"] == "cuda" else "cpu")


def _build_optimizer(
    runtime: dict[str, Any],
    head: Any,
    config: dict[str, Any],
) -> Any:
    torch = runtime["torch"]
    opt = config["optimizer"]
    excluded = tuple(str(value) for value in opt["exclude_from_weight_decay"])
    named = [
        *(("encoder." + name, param) for name, param in runtime["model"].named_parameters()),
        *(("head." + name, param) for name, param in head.named_parameters()),
    ]
    decay = [
        param
        for name, param in named
        if param.requires_grad and not any(name.endswith(value) for value in excluded)
    ]
    no_decay = [
        param
        for name, param in named
        if param.requires_grad and any(name.endswith(value) for value in excluded)
    ]
    groups = [
        {"params": decay, "weight_decay": float(opt["weight_decay"])},
        {"params": no_decay, "weight_decay": 0.0},
    ]
    return torch.optim.AdamW(
        groups,
        lr=float(opt["lr"]),
        betas=tuple(float(v) for v in opt["betas"]),
        eps=float(opt["eps"]),
        fused=bool(opt["fused"]),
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
    warmup_ratio = float(config["scheduler"]["warmup_ratio"])
    warmup_steps = int(total_steps * warmup_ratio)

    def factor(step: int) -> float:
        if warmup_steps > 0 and step < warmup_steps:
            return float(step) / float(max(1, warmup_steps))
        remaining = total_steps - step
        decay_steps = max(1, total_steps - warmup_steps)
        return max(0.0, float(remaining) / float(decay_steps))

    return torch.optim.lr_scheduler.LambdaLR(optimizer, factor), warmup_steps


def _prepare_training_context(
    *,
    config: dict[str, Any],
    context: dict[str, Any],
) -> dict[str, Any]:
    del config
    # Keep authorized TRAIN/VALID authority, but do not reweight the BCE loss.
    return context


class CodeBERTFineTuneImplementation:
    name = "CodeBERT"
    implementation = IMPLEMENTATION
    run_artifact = RUN_ARTIFACT
    experiment_artifact = EXPERIMENT_ARTIFACT
    score_kind = "logit"

    validate_config = staticmethod(validate_config)
    tokenize_rows = staticmethod(_tokenize_rows)
    build_batches = staticmethod(_build_batches)
    build_head = staticmethod(_build_head)
    build_optimizer = staticmethod(_build_optimizer)
    build_scheduler = staticmethod(_build_scheduler)
    prepare_training_context = staticmethod(_prepare_training_context)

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
        del config, context
        return torch.nn.functional.binary_cross_entropy_with_logits(
            outputs,
            labels,
            reduction="sum",
        )

    @staticmethod
    def gradient_accumulation_steps(config: dict[str, Any]) -> int:
        del config
        return 1

    @staticmethod
    def grad_clip_norm(config: dict[str, Any]) -> float | None:
        value = config["training"].get("grad_clip_norm")
        return None if value is None else float(value)


IMPL = CodeBERTFineTuneImplementation()



def main() -> None:
    core.main(IMPL)


if __name__ == "__main__":
    main()
