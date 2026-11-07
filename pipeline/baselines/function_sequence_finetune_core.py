from __future__ import annotations

from pipeline.seeded_rng import rng as _rng, seed64 as _seed64

import argparse
import contextlib
import inspect
import json
import math
import os
from pathlib import Path
import random
import sys
import time
from typing import Any, Protocol, Sequence

import numpy as np

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.checkpoint_training_clock import checkpoint_fields, restore_seconds
from pipeline.timing_ledger import measure, phase
from pipeline.artifact_io import (
    atomic_write_bytes,
    pretty_json_bytes,
    sha256_file,
)
from pipeline import model_identity
from pipeline.baselines import function_sequence_runtime as sequence_runtime
from pipeline.baselines import function_sequence_adapter_contract as adapter_contract
from pipeline import config_validation
from pipeline import experiment_identity
from pipeline import provenance
from pipeline import runtime_identity
from pipeline import torch_artifact_io
from pipeline.baselines import baseline_semantic_identity as baseline_semantics
from pipeline.baselines import protocol_inputs as baseline_inputs
from pipeline.baselines import supervised_protocol_view
from pipeline.evaluation import score_metadata as score_metadata_module
from pipeline.evaluation.artifacts import (
    load_expected_ids,
    load_labels_jsonl,
    load_pairs_jsonl,
    load_score_artifact,
    write_score_artifact,
)
from pipeline.evaluation.select_on_validation import (
    load_selection_artifact,
    select_on_validation,
)
from pipeline.evaluation.selection import (
    checkpoint_candidate_summary,
    is_better_checkpoint,
)


IMPLEMENTATION = {"name": "function_sequence_finetune_core", "version": 11}
TOKEN_CACHE_ARTIFACT = {"name": "function_sequence_token_cache", "version": 1}
CONFIG_SCHEMA_VERSION = 1


class SequenceFineTuneImplementation(Protocol):
    name: str
    implementation: dict[str, Any]
    run_artifact: dict[str, Any]
    experiment_artifact: dict[str, Any]
    score_kind: str

    def validate_config(self, config: dict[str, Any]) -> None: ...
    def tokenize_rows(
        self,
        *,
        runtime: dict[str, Any],
        rows: Sequence[dict[str, Any]],
        config: dict[str, Any],
    ) -> dict[str, Any]: ...
    def build_batches(
        self,
        *,
        lengths: np.ndarray,
        batch_size: int,
        seed: int,
        epoch: int,
        training: bool,
        config: dict[str, Any],
    ) -> list[tuple[np.ndarray, int]]: ...
    def prepare_training_context(
        self,
        *,
        config: dict[str, Any],
        context: dict[str, Any],
    ) -> dict[str, Any]: ...
    def build_head(self, runtime: dict[str, Any], config: dict[str, Any]) -> Any: ...
    def build_optimizer(
        self,
        runtime: dict[str, Any],
        head: Any,
        config: dict[str, Any],
    ) -> Any: ...
    def build_scheduler(
        self,
        optimizer: Any,
        *,
        total_steps: int,
        config: dict[str, Any],
    ) -> tuple[Any, int]: ...
    def forward_scores(
        self,
        *,
        runtime: dict[str, Any],
        head: Any,
        pooled: Any,
    ) -> Any: ...
    def loss_sum(
        self,
        *,
        torch: Any,
        outputs: Any,
        labels: Any,
        context: dict[str, Any],
        config: dict[str, Any],
    ) -> Any: ...
    def gradient_accumulation_steps(self, config: dict[str, Any]) -> int: ...
    def grad_clip_norm(self, config: dict[str, Any]) -> float | None: ...
    def source_path(self) -> Path: ...


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TypeError(f"{path}: expected JSON object")
    return value



def _adapter_source_identity(encoder: dict[str, Any]) -> dict[str, Any]:
    adapter = adapter_contract.resolve_encoder_adapter(encoder)
    source = inspect.getsourcefile(type(adapter))
    module = inspect.getmodule(type(adapter))
    implementation = getattr(module, "IMPLEMENTATION", None)
    if source is None:
        raise ValueError(f"{adapter.name}: cannot resolve adapter source")
    if (
        not isinstance(implementation, dict)
        or not isinstance(implementation.get("name"), str)
        or not implementation["name"]
        or not isinstance(implementation.get("version"), int)
        or isinstance(implementation["version"], bool)
        or implementation["version"] <= 0
    ):
        raise ValueError(
            f"{adapter.name}: adapter module must expose positive-version IMPLEMENTATION"
        )
    return {
        **provenance.source_identity_for_path(
            Path(source),
            implementation["name"],
            version=implementation["version"],
        ),
        "adapter_name": str(adapter.name),
        "adapter_class": (
            f"{type(adapter).__module__}.{type(adapter).__qualname__}"
        ),
    }


def _implementation_sources(
    config: dict[str, Any],
    impl: SequenceFineTuneImplementation,
) -> dict[str, Any]:
    wrapper_path = impl.source_path().resolve()
    runtime_path = Path(sequence_runtime.__file__).resolve()
    return provenance.merge_source_closure(
        finetune_core=provenance.source_identity_for_path(
            Path(__file__),
            IMPLEMENTATION["name"],
            version=IMPLEMENTATION["version"],
        ),
        adapter_contract=provenance.source_identity_for_path(
            Path(adapter_contract.__file__),
            adapter_contract.IMPLEMENTATION["name"],
            version=adapter_contract.IMPLEMENTATION["version"],
        ),
        encoder_adapter=_adapter_source_identity(config["encoder"]),
        model_identity=provenance.source_identity_for_path(
            Path(model_identity.__file__),
            model_identity.IMPLEMENTATION["name"],
            version=model_identity.IMPLEMENTATION["version"],
        ),
        runtime_identity=provenance.source_identity_for_path(
            Path(runtime_identity.__file__),
            runtime_identity.IMPLEMENTATION["name"],
            version=runtime_identity.IMPLEMENTATION["version"],
        ),
        sequence_runtime=provenance.source_identity_for_path(
            runtime_path,
            sequence_runtime.IMPLEMENTATION["name"],
            version=sequence_runtime.IMPLEMENTATION["version"],
        ),
        finetune_trainer=provenance.source_identity_for_path(
            wrapper_path,
            impl.implementation["name"],
            version=impl.implementation["version"],
        ),
        artifact_io=provenance.source_identity(
            sha256_file,
            "artifact_io",
        ),
        provenance=provenance.source_identity_for_path(
            Path(provenance.__file__),
            "provenance",
        ),
        config_validation=provenance.source_identity_for_path(
            Path(config_validation.__file__),
            "config_validation",
        ),
        experiment_identity=provenance.source_identity_for_path(
            Path(experiment_identity.__file__),
            "experiment_identity",
        ),
        torch_artifact_io=provenance.source_identity_for_path(
            Path(torch_artifact_io.__file__),
            "torch_artifact_io",
        ),
        supervised_protocol_view=provenance.source_identity_for_path(
            Path(supervised_protocol_view.__file__),
            "supervised_protocol_view",
        ),
        baseline_protocol_inputs=provenance.source_identity_for_path(
            Path(baseline_inputs.__file__),
            "baseline_protocol_inputs",
        ),
        score_metadata=provenance.source_identity_for_path(
            Path(score_metadata_module.__file__),
            "score_metadata",
        ),
        evaluation_artifacts=provenance.source_identity(
            load_expected_ids,
            "evaluation_artifacts",
        ),
        validation_selector=provenance.source_identity(
            select_on_validation,
            "select_on_validation",
        ),
        selection=provenance.source_identity(
            checkpoint_candidate_summary,
            "selection",
        ),
    )

def validate_sequence_finetune_config(config: dict[str, Any]) -> None:
    """Validate invariants implemented directly by the shared fine-tune core."""

    config_validation.require_mapping(config, "sequence fine-tune config")
    if config.get("schema_version") != CONFIG_SCHEMA_VERSION:
        raise ValueError("unsupported sequence fine-tune config schema")
    baseline_id = config.get("baseline_id")
    if not isinstance(baseline_id, str) or not baseline_id:
        raise ValueError("baseline_id must be a non-empty string")

    for key in (
        "input",
        "encoder",
        "tokenization",
        "batching",
        "head",
        "optimizer",
        "scheduler",
        "training",
        "validation",
        "training_policy_contract",
        "environment",
    ):
        config_validation.require_mapping(config.get(key), key)

    batching = config["batching"]
    config_validation.require_positive_int(
        batching,
        "train_batch_size",
        prefix="batching",
    )
    config_validation.require_positive_int(
        batching,
        "eval_batch_size",
        prefix="batching",
    )

    training = config["training"]
    config_validation.require_positive_int(
        training,
        "max_epochs",
        prefix="training",
    )
    if training.get("deterministic_algorithms") is not True:
        raise ValueError(
            "shared sequence runtime requires training.deterministic_algorithms=true"
        )
    if training.get("float32_matmul_precision") != "highest":
        raise ValueError(
            "shared sequence runtime requires "
            "training.float32_matmul_precision='highest'"
        )

    validation = config["validation"]
    if (
        config_validation.require_positive_int(
            validation,
            "every_epochs",
            prefix="validation",
        )
        != 1
    ):
        raise ValueError("shared sequence core currently validates every epoch")
    if validation.get("selection_metric") != "average_precision":
        raise ValueError(
            "shared sequence core currently selects by VALID average_precision"
        )
    config_validation.require_nonnegative_number(
        validation,
        "comparison_epsilon",
        prefix="validation",
    )

    if any(key in config for key in ("pilot_seeds", "seed", "global_seed")):
        raise ValueError("sequence fine-tune recipes must be seed-free")

    policy = config["training_policy_contract"]
    config_validation.require_nonempty_string(
        policy,
        "name",
        prefix="training_policy_contract",
    )
    config_validation.require_positive_int(
        policy,
        "version",
        prefix="training_policy_contract",
    )

    environment = config["environment"]
    if environment.get("enforcement") != "capability_based":
        raise ValueError("environment.enforcement must be capability_based")
    reference = config_validation.require_mapping(
        environment.get("reference"),
        "environment.reference",
    )
    config_validation.require_mapping(
        reference.get("encoder"),
        "environment.reference.encoder",
    )
    config_validation.require_mapping(
        reference.get("metrics"),
        "environment.reference.metrics",
    )


def validate_environment(config: dict[str, Any]) -> None:
    """Compatibility name: validate capabilities, not exact package versions."""

    sequence_runtime.validate_runtime_capabilities(config)


def _load_policy_context(
    *,
    config: dict[str, Any],
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    context = baseline_inputs.load_training_validation_context(
        training_policy_contract=config["training_policy_contract"],
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        valid_pairs_file=valid_pairs_file,
        source_role_manifest=source_role_manifest,
    )
    if baseline_inputs.verified_protocol(config, context["policy"]) != context["protocol"]:
        raise ValueError("sequence recipe/verified protocol mismatch")
    return context

def _set_seed(seed: int, torch: Any) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def _encoder_initialization_seed(
    impl: SequenceFineTuneImplementation, seed: int,
) -> int:
    """Allow baselines with randomly added pretrained tensors to pin their init.

    The default preserves the historical per-run seed. An optional fixed
    encoder seed keeps newly initialized pretrained tensors identical across
    runs; the run seed still controls the head and stochastic training.
    """
    policy = getattr(impl, "encoder_initialization_seed", None)
    encoder_seed = seed if policy is None else policy(seed)
    if type(encoder_seed) is not int or encoder_seed < 0:
        raise ValueError("encoder initialization seed must be a nonnegative integer")
    return encoder_seed


def _autocast_context(torch: Any, device: str, precision: str):
    if precision == "fp32":
        return contextlib.nullcontext()
    if precision == "bf16":
        return torch.autocast(device_type=device, dtype=torch.bfloat16)
    raise ValueError(f"unsupported precision {precision!r}")



def _atomic_save_npy(path: Path, values: np.ndarray) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    if temp.exists():
        temp.unlink()
    with temp.open("wb") as handle:
        np.save(handle, values, allow_pickle=False)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, path)
    return sha256_file(path)


def _token_cache_identity(
    *,
    runtime: dict[str, Any],
    rows: Sequence[dict[str, Any]],
    config: dict[str, Any],
    split: str,
) -> dict[str, Any]:
    if split not in {"train", "valid", "test"}:
        raise ValueError(f"unsupported token-cache split {split!r}")
    return {
        "schema_version": 1,
        "artifact": TOKEN_CACHE_ARTIFACT,
        "split": split,
        "row_count": len(rows),
        "rows_sha256": baseline_inputs.canonical_rows_sha256(list(rows)),
        "encoder_contract": config["encoder"],
        "tokenization_contract": config["tokenization"],
        "model_tree_sha256": runtime["model_tree_sha256"],
        "tokenizer_class": runtime["tokenizer"].__class__.__name__,
        "tokenizer_is_fast": bool(getattr(runtime["tokenizer"], "is_fast", False)),
    }


def _load_or_build_token_cache(
    *,
    impl: SequenceFineTuneImplementation,
    runtime: dict[str, Any],
    rows: Sequence[dict[str, Any]],
    config: dict[str, Any],
    split: str,
    cache_dir: Path,
) -> dict[str, Any]:
    identity = _token_cache_identity(
        runtime=runtime,
        rows=rows,
        config=config,
        split=split,
    )
    identity_sha256 = experiment_identity.sha256_json(identity)
    complete_path = cache_dir / "_COMPLETE.json"
    manifest_path = cache_dir / "manifest.json"
    ids_path = cache_dir / "ids.npy"
    lengths_path = cache_dir / "lengths.npy"
    labels_path = cache_dir / "labels.npy"
    sample_ids_path = cache_dir / "sample_ids.json"

    if complete_path.is_file():
        complete = _load_json(complete_path)
        if complete.get("identity_sha256") != identity_sha256:
            raise ValueError(f"{split} token cache identity mismatch")
        manifest = _load_json(manifest_path)
        if sha256_file(manifest_path) != complete.get("manifest_sha256"):
            raise ValueError(f"{split} token cache manifest checksum mismatch")
        expected_files = {
            "ids.npy": ids_path,
            "lengths.npy": lengths_path,
            "labels.npy": labels_path,
            "sample_ids.json": sample_ids_path,
        }
        for name, path in expected_files.items():
            if sha256_file(path) != manifest["files"][name]["sha256"]:
                raise ValueError(f"{split} token cache checksum mismatch: {name}")
        sample_ids_value = json.loads(sample_ids_path.read_text(encoding="utf-8"))
        if not isinstance(sample_ids_value, list):
            raise ValueError(f"{split} token cache sample_ids must be a list")
        ids = np.load(ids_path, allow_pickle=False)
        lengths = np.load(lengths_path, allow_pickle=False)
        labels = np.load(labels_path, allow_pickle=False)
        sample_ids = tuple(str(value) for value in sample_ids_value)
        expected_ids = tuple(str(row["id"]) for row in rows)
        expected_labels = np.asarray(
            [int(row["label"]) for row in rows], dtype=np.uint8
        )
        if ids.dtype != np.uint16 or ids.shape != (
            len(rows),
            int(config["encoder"]["max_length"]),
        ):
            raise ValueError(f"{split} token cache IDs shape/dtype mismatch")
        if lengths.dtype != np.uint16 or lengths.shape != (len(rows),):
            raise ValueError(f"{split} token cache lengths shape/dtype mismatch")
        if labels.dtype != np.uint8 or labels.shape != (len(rows),):
            raise ValueError(f"{split} token cache labels shape/dtype mismatch")
        if sample_ids != expected_ids or not np.array_equal(labels, expected_labels):
            raise ValueError(f"{split} token cache row identity mismatch")
        print(
            f"{impl.name} token cache reuse split={split} rows={len(rows)} "
            f"identity={identity_sha256[:12]}",
            flush=True,
        )
        return {
            "ids": ids,
            "lengths": lengths,
            "labels": labels,
            "sample_ids": sample_ids,
            "identity_sha256": identity_sha256,
        }

    if cache_dir.exists() and any(cache_dir.iterdir()):
        raise ValueError(f"{split} token cache directory is partial/incomplete")
    cache_dir.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    values = impl.tokenize_rows(runtime=runtime, rows=rows, config=config)
    ids_sha = _atomic_save_npy(ids_path, values["ids"])
    lengths_sha = _atomic_save_npy(lengths_path, values["lengths"])
    labels_sha = _atomic_save_npy(labels_path, values["labels"])
    atomic_write_bytes(
        sample_ids_path,
        (
            json.dumps(
                list(values["sample_ids"]),
                ensure_ascii=False,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8"),
    )
    sample_ids_sha = sha256_file(sample_ids_path)
    manifest = {
        **identity,
        "identity_sha256": identity_sha256,
        "execution_provenance": {
            "runtime_environment": sequence_runtime.runtime_versions(),
            "environment_policy": config.get("environment"),
            "implementation_sources": _implementation_sources(config, impl),
        },
        "files": {
            "ids.npy": {
                "sha256": ids_sha,
                "dtype": "uint16",
                "shape": [len(rows), int(config["encoder"]["max_length"])],
            },
            "lengths.npy": {
                "sha256": lengths_sha,
                "dtype": "uint16",
                "shape": [len(rows)],
            },
            "labels.npy": {
                "sha256": labels_sha,
                "dtype": "uint8",
                "shape": [len(rows)],
            },
            "sample_ids.json": {
                "sha256": sample_ids_sha,
                "count": len(rows),
            },
        },
    }
    atomic_write_bytes(manifest_path, pretty_json_bytes(manifest))
    complete = {
        "schema_version": 1,
        "artifact": TOKEN_CACHE_ARTIFACT,
        "split": split,
        "row_count": len(rows),
        "identity_sha256": identity_sha256,
        "manifest_sha256": sha256_file(manifest_path),
    }
    atomic_write_bytes(complete_path, pretty_json_bytes(complete))
    elapsed = max(1e-9, time.perf_counter() - started)
    print(
        f"{impl.name} token cache built split={split} rows={len(rows)} "
        f"seconds={elapsed:.3f} samples_per_sec={len(rows) / elapsed:.2f}",
        flush=True,
    )
    return {**values, "identity_sha256": identity_sha256}



def _model_checkpoint_payload(
    *,
    runtime: dict[str, Any],
    head: Any,
    run_identity_sha256: str,
    seed: int,
    epoch: int,
    optimizer_step: int,
) -> dict[str, Any]:
    return {
        "artifact": {"name": "function_sequence_finetune_checkpoint", "version": 1},
        "run_identity_sha256": run_identity_sha256,
        "seed": int(seed),
        "epoch": int(epoch),
        "optimizer_step": int(optimizer_step),
        "encoder_state_dict": runtime["model"].state_dict(),
        "head_state_dict": head.state_dict(),
    }


def _resume_execution_digest(
    *,
    registration: dict[str, Any],
    runtime: dict[str, Any],
) -> str:
    """Exact resume contract; allowed to depend on physical/source/runtime SHA.

    Unlike semantic run ID this MUST change after an implementation/runtime
    refactor, even if the underlying scientific experiment is equivalent.
    """
    provenance = registration.get("execution_provenance")
    if not isinstance(provenance, dict):
        raise ValueError("resume requires execution provenance")
    return experiment_identity.sha256_json({
        "contract_version": 1,
        "execution_provenance": provenance,
        "runtime_device": runtime["device"],
        "runtime_precision": runtime["precision"],
        "runtime_model_tree_sha256": runtime["model_tree_sha256"],
    })


def _save_last_checkpoint(
    *,
    runtime: dict[str, Any],
    head: Any,
    optimizer: Any,
    scheduler: Any,
    run_identity_sha256: str,
    seed: int,
    epoch_completed: int,
    optimizer_step: int,
    best_summary: dict[str, Any] | None,
    output_dir: Path,
    resume_execution_sha256: str,
    cumulative_training_wall_seconds: float,
) -> str:
    torch = runtime["torch"]
    payload = {
        **_model_checkpoint_payload(
            runtime=runtime,
            head=head,
            run_identity_sha256=run_identity_sha256,
            seed=seed,
            epoch=epoch_completed,
            optimizer_step=optimizer_step,
        ),
        "epoch_completed": int(epoch_completed),
        "resume_execution_sha256": resume_execution_sha256,
        **checkpoint_fields(
            cumulative_seconds=cumulative_training_wall_seconds,
            optimizer_step=optimizer_step,
        ),
        "optimizer_state_dict": optimizer.state_dict(),
        "scheduler_state_dict": scheduler.state_dict(),
        "best_summary": best_summary,
        "torch_rng_state": torch.get_rng_state(),
        "cuda_rng_state_all": (
            torch.cuda.get_rng_state_all() if runtime["device"] == "cuda" else None
        ),
    }
    return torch_artifact_io.atomic_torch_save(
        torch, output_dir / "checkpoints" / "last.pt", payload
    )


def _load_last_checkpoint(
    *,
    runtime: dict[str, Any],
    head: Any,
    optimizer: Any,
    scheduler: Any,
    output_dir: Path,
    run_identity_sha256: str,
    resume_execution_sha256: str,
) -> tuple[int, int, dict[str, Any] | None, float]:
    torch = runtime["torch"]
    path = output_dir / "checkpoints" / "last.pt"
    if not path.is_file():
        return 0, 0, None, 0.0
    payload = torch_artifact_io.load_verified_torch_payload(
        torch,
        path,
        run_identity_sha256=run_identity_sha256,
        context="last checkpoint",
    )
    if payload.get("resume_execution_sha256") != resume_execution_sha256:
        raise ValueError(
            "exact baseline resume execution contract mismatch"
        )
    previous_training_seconds = restore_seconds(
        payload, optimizer_step=int(payload["optimizer_step"]),
    )
    runtime["model"].load_state_dict(payload["encoder_state_dict"])
    head.load_state_dict(payload["head_state_dict"])
    optimizer.load_state_dict(payload["optimizer_state_dict"])
    scheduler.load_state_dict(payload["scheduler_state_dict"])
    torch.set_rng_state(payload["torch_rng_state"])
    if runtime["device"] == "cuda":
        torch.cuda.set_rng_state_all(payload["cuda_rng_state_all"])
    return (
        int(payload["epoch_completed"]) + 1,
        int(payload["optimizer_step"]),
        payload.get("best_summary"),
        previous_training_seconds,
    )

def _score_rows(
    *,
    impl: SequenceFineTuneImplementation,
    runtime: dict[str, Any],
    head: Any,
    tokenized: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, float]:
    torch = runtime["torch"]
    runtime["model"].eval()
    head.eval()
    batches = impl.build_batches(
        lengths=tokenized["lengths"],
        batch_size=int(config["batching"]["eval_batch_size"]),
        seed=0,
        epoch=0,
        training=False,
        config=config,
    )
    scores: dict[str, float] = {}
    with torch.inference_mode():
        for indices, boundary in batches:
            ids = tokenized["ids"][indices, :boundary]
            batch = runtime["adapter"].build_batch(
                torch=torch,
                runtime=runtime,
                token_rows=ids,
                max_length=boundary,
            )
            with _autocast_context(torch, runtime["device"], runtime["precision"]):
                pooled = runtime["adapter"].forward_pooled(
                    runtime=runtime,
                    batch=batch,
                )
                outputs = impl.forward_scores(
                    runtime=runtime,
                    head=head,
                    pooled=pooled,
                )
            values = outputs.detach().float().cpu().numpy()
            for local_index, row_index in enumerate(indices.tolist()):
                scores[tokenized["sample_ids"][row_index]] = float(
                    values[local_index]
                )
    if len(scores) != len(tokenized["sample_ids"]):
        raise RuntimeError("evaluation score coverage mismatch")
    return scores


def _score_metadata(
    *,
    impl: SequenceFineTuneImplementation,
    config: dict[str, Any],
    seed: int,
    split: str,
    run_identity_sha256: str,
    checkpoint_sha256: str,
    checkpoint_epoch: int,
    optimizer_step: int,
    config_order: int,
    expected_ids_file: Path,
    protocol_ids_file: Path,
) -> dict[str, Any]:
    return score_metadata_module.build_score_metadata(
        protocol=str(config["protocol"]),
        split=split,
        run_identity_sha256=run_identity_sha256,
        checkpoint_sha256=checkpoint_sha256,
        checkpoint_epoch=checkpoint_epoch,
        optimizer_step=optimizer_step,
        config_order=config_order,
        master_seed=seed,
        expected_ids_file=expected_ids_file,
        pool_ids_file=protocol_ids_file,
        producer_name=config["baseline_id"],
        producer_version=impl.implementation["version"],
        score_kind=impl.score_kind,
        producer_source_path=impl.source_path(),
    )


def _registration(
    *,
    impl: SequenceFineTuneImplementation,
    config: dict[str, Any],
    config_path: Path,
    model_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    context: dict[str, Any],
    seed: int,
    native_values_sha256: str,
    pretrained_state_sha256: str,
) -> dict[str, Any]:
    if not context.get("train_rows") or not context.get("valid_rows"):
        raise ValueError("verified TRAIN/VALID rows required for semantic baseline")
    protocol = context["protocol"]
    semantic_receipt = baseline_semantics.make_semantic_run(
        baseline_id=config["baseline_id"],
        config=config,
        protocol=protocol,
        approved_rows_sha256=baseline_semantics.training_rows_digest(
            dataset=context["dataset"],
            protocol=protocol,
            rows={
                "train": context["train_rows"],
                "valid": context["valid_rows"],
            },
        ),
        native_values_sha256=native_values_sha256,
        pretrained_state_sha256=pretrained_state_sha256,
        seed=seed,
    )
    # The experiment contract is seed-free. Seeds belong exclusively to
    # semantic_run_digest; adding approved seeds must not alter this contract.
    experiment_contract = {
        "baseline_id": config["baseline_id"],
        "protocol": semantic_receipt["protocol"],
        "recipe_semantic_sha256": semantic_receipt["recipe_semantic_sha256"],
        "input_semantic_sha256": semantic_receipt["input_semantic_sha256"],
    }
    experiment_contract_sha256 = experiment_identity.sha256_json(
        experiment_contract
    )
    identity = {
        "experiment_contract": experiment_contract,
        "experiment_contract_sha256": experiment_contract_sha256,
        "seed_run_identity": {
            "seed": seed,
            "recipe_semantic_sha256": semantic_receipt[
                "recipe_semantic_sha256"
            ],
            "input_semantic_sha256": semantic_receipt[
                "input_semantic_sha256"
            ],
        },
        "run_identity_sha256": semantic_receipt["run_semantic_sha256"],
        "semantic_identity": semantic_receipt,
    }
    return {
        "schema_version": 1,
        "artifact": impl.run_artifact,
        "baseline_id": config["baseline_id"],
        "seed": int(seed),
        **identity,
        "execution_plan": {"seed_source": "cli"},
        "execution_provenance": {
            "config_file_sha256": sha256_file(config_path),
            "physical_pretrained_model_tree_sha256": experiment_identity.sha256_json(
                model_identity.model_tree(model_dir)
            ),
            "physical_policy_sha256": sha256_file(policy_dir / "policy.json"),
            "physical_protocol_ids_sha256": sha256_file(protocol_ids_file),
            "runtime_environment": sequence_runtime.runtime_versions(),
            "environment_policy": config.get("environment"),
            "implementation_sources": _implementation_sources(config, impl),
        },
    }

def _write_or_verify_registration(
    *,
    output_dir: Path,
    registration: dict[str, Any],
) -> None:
    path = output_dir / "registration.json"
    if path.is_file():
        existing = _load_json(path)
        if not experiment_identity.same_seed_run_identity(existing, registration):
            raise ValueError(
                "sequence fine-tune experiment/seed registration identity mismatch"
            )
        # Preserve the original execution plan and provenance. Adding seeds or
        # refactoring source does not rewrite already-completed seed records.
        return
    output_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(path, pretty_json_bytes(registration))

def train_seed(
    *,
    impl: SequenceFineTuneImplementation,
    config_path: Path,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    model_dir: Path,
    output_dir: Path,
    seed: int,
    device: str,
    threads: int,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    config = _load_json(config_path)
    impl.validate_config(config)
    validate_environment(config)
    if output_dir.name != f"seed-{seed}":
        raise ValueError("seed output directory must be named seed-<seed>")

    context = _load_policy_context(
        config=config,
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        valid_pairs_file=valid_pairs_file,
        source_role_manifest=source_role_manifest,
    )
    if config["protocol"] != context["policy"]["protocol"]["name"]:
        raise ValueError("sequence train config/policy protocol mismatch")
    context = impl.prepare_training_context(
        config=config,
        context=context,
    )
    import torch

    encoder_seed = _encoder_initialization_seed(impl, seed)
    _set_seed(encoder_seed, torch)
    runtime = sequence_runtime.load_encoder_runtime(
        config=config,
        model_dir=model_dir,
        device=device,
        threads=threads,
        training=True,
    )
    try:
        # Do not reseed when both seeds match: preserve the historical RNG
        # stream, including the classification head initialization.
        if encoder_seed != seed:
            _set_seed(seed, torch)
        shared_cache_root = output_dir.parent / "token_cache"
        train_data = _load_or_build_token_cache(
            impl=impl,
            runtime=runtime,
            rows=context["train_rows"],
            config=config,
            split="train",
            cache_dir=shared_cache_root / "train",
        )
        valid_data = _load_or_build_token_cache(
            impl=impl,
            runtime=runtime,
            rows=context["valid_rows"],
            config=config,
            split="valid",
            cache_dir=shared_cache_root / "valid",
        )
        # Semantic ID binds tokenizer outputs and loaded pretrained encoder
        # state. No model-tree/source/manifest physical SHA enters the run ID.
        pretrained_state_sha256 = (
            baseline_semantics.pretrained_tensor_state_digest(
                runtime["model"].state_dict()
            )
        )
        native_values_sha256 = baseline_semantics.tokenized_native_digest(
            {"train": train_data, "valid": valid_data},
        )
        registration = _registration(
            impl=impl,
            config=config,
            config_path=config_path,
            model_dir=model_dir,
            protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir,
            context=context,
            seed=seed,
            native_values_sha256=native_values_sha256,
            pretrained_state_sha256=pretrained_state_sha256,
        )
        _write_or_verify_registration(
            output_dir=output_dir,
            registration=registration,
        )
        run_identity_sha256 = str(registration["run_identity_sha256"])

        valid_complete_path = output_dir / "_VALID_COMPLETE.json"
        if valid_complete_path.is_file():
            complete = _load_json(valid_complete_path)
            if int(complete.get("seed", -1)) != seed:
                raise ValueError("completed seed artifact seed mismatch")
            if complete.get("run_identity_sha256") != run_identity_sha256:
                raise ValueError("completed seed artifact run identity mismatch")
            return complete

        train_batch_size = int(config["batching"]["train_batch_size"])
        gradient_accumulation_steps = int(
            impl.gradient_accumulation_steps(config)
        )
        if gradient_accumulation_steps <= 0:
            raise ValueError("gradient accumulation steps must be positive")
        batches_per_epoch = len(
            impl.build_batches(
                lengths=train_data["lengths"],
                batch_size=train_batch_size,
                seed=seed,
                epoch=0,
                training=True,
                config=config,
            )
        )
        optimizer_steps_per_epoch = math.ceil(
            batches_per_epoch / gradient_accumulation_steps
        )
        max_epochs = int(config["training"]["max_epochs"])
        total_steps = optimizer_steps_per_epoch * max_epochs

        head = impl.build_head(runtime, config)
        optimizer = impl.build_optimizer(runtime, head, config)
        scheduler, warmup_steps = impl.build_scheduler(
            optimizer,
            total_steps=total_steps,
            config=config,
        )
        resume_execution_sha256 = _resume_execution_digest(
            registration=registration,
            runtime=runtime,
        )
        start_epoch, global_step, best_summary, cumulative_training_wall_seconds = (
            _load_last_checkpoint(
            runtime=runtime,
            head=head,
            optimizer=optimizer,
            scheduler=scheduler,
            output_dir=output_dir,
            run_identity_sha256=run_identity_sha256,
            resume_execution_sha256=resume_execution_sha256,
            )
        )

        valid_ids = load_expected_ids(context["valid_ids_file"])
        valid_labels_by_id = load_labels_jsonl(context["valid_labels_file"])
        valid_pairs = (
            load_pairs_jsonl(valid_pairs_file)
            if valid_pairs_file is not None else []
        )
        valid_y = np.asarray(
            [valid_labels_by_id[sample_id] for sample_id in valid_ids],
            dtype=np.int64,
        )
        epoch_score_dirs: list[tuple[str, Path]] = []
        for epoch in range(max_epochs):
            epoch_score_dirs.append(
                (
                    f"epoch-{epoch:03d}",
                    output_dir / "scores" / "valid" / f"epoch-{epoch:03d}",
                )
            )

        print(
            " ".join(
                [
                    f"{impl.name} seed={seed}",
                    f"train={len(context['train_rows'])}",
                    f"valid={len(context['valid_rows'])}",
                    f"microbatches_per_epoch={batches_per_epoch}",
                    f"gradient_accumulation_steps={gradient_accumulation_steps}",
                    f"effective_batch_size={train_batch_size * gradient_accumulation_steps}",
                    f"optimizer_steps_per_epoch={optimizer_steps_per_epoch}",
                    f"total_steps={total_steps}",
                    f"warmup_steps={warmup_steps}",
                    f"resume_epoch={start_epoch}",
                ]
            ),
            flush=True,
        )

        for epoch in range(start_epoch, max_epochs):
            with phase("train"):
                runtime["model"].train()
                head.train()
                batches = impl.build_batches(
                    lengths=train_data["lengths"],
                    batch_size=train_batch_size,
                    seed=seed,
                    epoch=epoch,
                    training=True,
                    config=config,
                )
                epoch_loss_sum = 0.0
                epoch_samples = 0
                processed_microbatches = 0
                started = time.perf_counter()
                for group_start in range(
                    0, len(batches), gradient_accumulation_steps
                ):
                    batch_group = batches[
                        group_start : group_start + gradient_accumulation_steps
                    ]
                    optimizer.zero_grad(set_to_none=True)
                    for indices, boundary in batch_group:
                        token_rows = train_data["ids"][indices, :boundary]
                        batch = runtime["adapter"].build_batch(
                            torch=torch,
                            runtime=runtime,
                            token_rows=token_rows,
                            max_length=boundary,
                        )
                        labels = torch.as_tensor(
                            train_data["labels"][indices],
                            dtype=torch.float32,
                            device="cuda:0" if device == "cuda" else "cpu",
                        )
                        with _autocast_context(
                            torch, device, runtime["precision"]
                        ):
                            pooled = runtime["adapter"].forward_pooled(
                                runtime=runtime,
                                batch=batch,
                            )
                            outputs = impl.forward_scores(
                                runtime=runtime,
                                head=head,
                                pooled=pooled,
                            )
                            loss_sum = impl.loss_sum(
                                torch=torch,
                                outputs=outputs,
                                labels=labels,
                                context=context,
                                config=config,
                            )
                            microbatch_loss = loss_sum / labels.numel()
                            loss = microbatch_loss / len(batch_group)
                        loss.backward()
                        epoch_loss_sum += float(
                            loss_sum.detach().float().cpu()
                        )
                        epoch_samples += int(labels.numel())
                        processed_microbatches += 1

                    grad_clip_norm = impl.grad_clip_norm(config)
                    if grad_clip_norm is not None:
                        torch.nn.utils.clip_grad_norm_(
                            [
                                *runtime["model"].parameters(),
                                *head.parameters(),
                            ],
                            float(grad_clip_norm),
                        )
                    optimizer.step()
                    scheduler.step()
                    global_step += 1

                    if processed_microbatches % 250 < len(batch_group):
                        elapsed = max(1e-9, time.perf_counter() - started)
                        print(
                            f"seed={seed} epoch={epoch + 1}/{max_epochs} "
                            f"microbatch={processed_microbatches}/{len(batches)} "
                            f"optimizer_step={global_step} "
                            f"samples_per_sec={epoch_samples / elapsed:.2f}",
                            flush=True,
                        )

                train_seconds = time.perf_counter() - started
            cumulative_training_wall_seconds += train_seconds
            with phase("validation"):
                scores = _score_rows(
                    impl=impl,
                    runtime=runtime,
                    head=head,
                    tokenized=valid_data,
                    config=config,
                )
                candidate_path = (
                    output_dir / "checkpoints" / f".candidate-epoch-{epoch:03d}.pt"
                )
                checkpoint_sha256 = torch_artifact_io.atomic_torch_save(
                    torch,
                    candidate_path,
                    _model_checkpoint_payload(
                        runtime=runtime,
                        head=head,
                        run_identity_sha256=run_identity_sha256,
                        seed=seed,
                        epoch=epoch,
                        optimizer_step=global_step,
                    ),
                )
                score_dir = output_dir / "scores" / "valid" / f"epoch-{epoch:03d}"
                metadata = _score_metadata(
                    impl=impl,
                    config=config,
                    seed=seed,
                    split="valid",
                    run_identity_sha256=run_identity_sha256,
                    checkpoint_sha256=checkpoint_sha256,
                    checkpoint_epoch=epoch,
                    optimizer_step=global_step,
                    config_order=epoch,
                    expected_ids_file=context["valid_ids_file"],
                    protocol_ids_file=protocol_ids_file,
                )
                if (score_dir / "_COMPLETE.json").is_file():
                    score_by_id, existing_manifest = load_score_artifact(
                        score_dir,
                        expected_ids=valid_ids,
                    )
                    if existing_manifest["checkpoint_sha256"] != checkpoint_sha256:
                        raise ValueError("resumed VALID candidate checkpoint hash mismatch")
                else:
                    write_score_artifact(
                        score_dir,
                        scores=scores,
                        expected_ids=valid_ids,
                        metadata=metadata,
                    )
                    score_by_id = scores
                score_vector = np.asarray(
                    [score_by_id[sample_id] for sample_id in valid_ids],
                    dtype=np.float64,
                )
                summary = checkpoint_candidate_summary(
                    labels=valid_y,
                    scores=score_vector,
                    score_by_id=score_by_id,
                    pairs=valid_pairs,
                    epoch=epoch,
                    optimizer_step=global_step,
                    config_order=epoch,
                    checkpoint_sha256=checkpoint_sha256,
                    candidate_id=f"epoch-{epoch:03d}",
                )
                better = is_better_checkpoint(
                    summary,
                    best_summary,
                    comparison_epsilon=float(
                        config["validation"]["comparison_epsilon"]
                    ),
                    paired_validation=bool(valid_pairs),
                )
                if better:
                    best_path = output_dir / "checkpoints" / "best.pt"
                    os.replace(candidate_path, best_path)
                    best_summary = dict(summary)
                else:
                    candidate_path.unlink(missing_ok=True)

            _save_last_checkpoint(
                runtime=runtime,
                head=head,
                optimizer=optimizer,
                scheduler=scheduler,
                run_identity_sha256=run_identity_sha256,
                seed=seed,
                epoch_completed=epoch,
                optimizer_step=global_step,
                best_summary=best_summary,
                output_dir=output_dir,
                resume_execution_sha256=resume_execution_sha256,
                cumulative_training_wall_seconds=cumulative_training_wall_seconds,
            )
            print(
                f"seed={seed} validation epoch={epoch + 1} "
                f"AP={summary['average_precision']:.9f} "
                f"PairAcc={summary['pair_accuracy']} "
                f"BEST={better} "
                f"train_seconds={train_seconds:.2f} "
                f"train_loss={epoch_loss_sum / max(1, epoch_samples):.9f}",
                flush=True,
            )

        selection_dir = output_dir / "selection"
        if (selection_dir / "_COMPLETE.json").is_file():
            selection = load_selection_artifact(selection_dir)
        else:
            selection = measure(
                "validation", select_on_validation,
                candidates=epoch_score_dirs,
                expected_ids_file=context["valid_ids_file"],
                labels_jsonl=context["valid_labels_file"],
                pairs_jsonl=valid_pairs_file,
                output_dir=selection_dir,
                comparison_epsilon=float(
                    config["validation"]["comparison_epsilon"]
                ),
            )
        selected = selection["selected_checkpoint"]
        best_path = output_dir / "checkpoints" / "best.pt"
        if not best_path.is_file():
            raise FileNotFoundError(best_path)
        if sha256_file(best_path) != selected["checkpoint_sha256"]:
            raise ValueError("best checkpoint file differs from VALID selection")
        if best_summary is not None and (
            selected["candidate_id"] != best_summary["candidate_id"]
            or selected["checkpoint_sha256"] != best_summary["checkpoint_sha256"]
        ):
            raise ValueError("online best state differs from common VALID selector")

        complete = {
            "schema_version": 1,
            "artifact": impl.run_artifact,
            "baseline_id": config["baseline_id"],
            "seed": int(seed),
            "run_identity_sha256": run_identity_sha256,
            "registration_sha256": sha256_file(output_dir / "registration.json"),
            "selection_sha256": sha256_file(selection_dir / "selection.json"),
            "selected_candidate_id": selected["candidate_id"],
            "selected_checkpoint_sha256": selected["checkpoint_sha256"],
            "selected_epoch": int(selected["epoch"]),
            "selected_optimizer_step": int(selected["optimizer_step"]),
            "train_token_cache_identity_sha256": train_data["identity_sha256"],
            "valid_token_cache_identity_sha256": valid_data["identity_sha256"],
            "test_opened": False,
        }
        atomic_write_bytes(valid_complete_path, pretty_json_bytes(complete))
        return complete
    finally:
        sequence_runtime.release_encoder_runtime(runtime)


def _verify_seed_ready_for_test(
    *,
    impl: SequenceFineTuneImplementation,
    config: dict[str, Any],
    config_path: Path,
    model_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    context: dict[str, Any],
    seed_dir: Path,
    seed: int,
    native_values_sha256: str,
    pretrained_state_sha256: str,
) -> dict[str, Any]:
    valid_complete_path = seed_dir / "_VALID_COMPLETE.json"
    if not valid_complete_path.is_file():
        raise FileNotFoundError(
            f"seed {seed} VALID selection incomplete: {valid_complete_path}"
        )
    valid_complete = _load_json(valid_complete_path)
    if (
        valid_complete.get("baseline_id") != config["baseline_id"]
        or int(valid_complete.get("seed", -1)) != seed
        or bool(valid_complete.get("test_opened"))
    ):
        raise ValueError(f"seed {seed} VALID completion identity mismatch")

    expected_registration = _registration(
        impl=impl,
        config=config,
        config_path=config_path,
        model_dir=model_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        context=context,
        seed=seed,
        native_values_sha256=native_values_sha256,
        pretrained_state_sha256=pretrained_state_sha256,
    )
    actual_registration = _load_json(seed_dir / "registration.json")
    if not experiment_identity.same_seed_run_identity(
        actual_registration,
        expected_registration,
    ):
        raise ValueError(
            f"seed {seed} experiment/seed identity changed after VALID"
        )
    protocol = context["protocol"]
    baseline_semantics.verify_semantic_run(
        actual_registration.get("semantic_identity"),
        config=config,
        protocol=protocol,
        expected_rows_sha256=baseline_semantics.training_rows_digest(
            dataset=context["dataset"],
            protocol=protocol,
            rows={
                "train": context["train_rows"],
                "valid": context["valid_rows"],
            },
        ),
        expected_native_sha256=native_values_sha256,
        expected_pretrained_sha256=pretrained_state_sha256,
    )
    if (
        actual_registration.get("run_identity_sha256")
        != actual_registration["semantic_identity"]["run_semantic_sha256"]
    ):
        raise ValueError("fine-tune checkpoint run/semantic receipt mismatch")
    selection = load_selection_artifact(seed_dir / "selection")
    selected = selection["selected_checkpoint"]
    if (
        valid_complete["selected_candidate_id"] != selected["candidate_id"]
        or valid_complete["selected_checkpoint_sha256"]
        != selected["checkpoint_sha256"]
    ):
        raise ValueError(f"seed {seed} frozen selection mismatch")
    best_path = seed_dir / "checkpoints" / "best.pt"
    if not best_path.is_file() or sha256_file(best_path) != selected["checkpoint_sha256"]:
        raise ValueError(f"seed {seed} selected best.pt checksum mismatch")
    return {
        "valid_complete": valid_complete,
        "registration": actual_registration,
        "selection": selection,
        "best_path": best_path,
    }


def _load_best_checkpoint(
    *,
    runtime: dict[str, Any],
    head: Any,
    checkpoint_path: Path,
    run_identity_sha256: str,
) -> dict[str, Any]:
    payload = torch_artifact_io.load_verified_torch_payload(
        runtime["torch"],
        checkpoint_path,
        run_identity_sha256=run_identity_sha256,
        context="best checkpoint",
    )
    runtime["model"].load_state_dict(payload["encoder_state_dict"])
    head.load_state_dict(payload["head_state_dict"])
    return payload

def export_test_scores(
    *,
    impl: SequenceFineTuneImplementation,
    config_path: Path,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    test_pairs_file: Path,
    model_dir: Path,
    output_root: Path,
    device: str,
    threads: int,
    score_only: bool = False,
    source_role_manifest: Path | None = None,
    seed: int | None = None,
) -> dict[str, Any]:
    # Compatibility parameter is deliberately fail-closed. TEST labels and
    # metrics belong exclusively to the separately authorized CPU evaluator.
    if not score_only:
        raise ValueError("labeled TEST evaluation is forbidden; use score-only export")
    if type(seed) is not int or seed < 0:
        raise ValueError("score-only requires one nonnegative seed")
    config = _load_json(config_path)
    impl.validate_config(config)
    validate_environment(config)
    expected_seeds = [seed]
    root_complete = output_root / "_COMPLETE.json"
    if root_complete.is_file():
        raise FileExistsError("completed historical baseline cannot be rewritten")

    # Gate only the requested seed using TRAIN/VALID before opening TEST.
    train_valid_context = _load_policy_context(
        config=config,
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        valid_pairs_file=valid_pairs_file,
        source_role_manifest=source_role_manifest,
    )
    if config["protocol"] != train_valid_context["policy"]["protocol"]["name"]:
        raise ValueError("sequence score config/policy protocol mismatch")
    # Recompute the actual native input values with the *current* tokenizer
    # and current loaded pretrained state. This is a read-only refactor-parity
    # gate, not a physical model-directory SHA freshness check.
    # Match the encoder initialization used by TRAIN before checking its
    # semantic state digest. This must happen before loading the model.
    import torch

    encoder_seed = _encoder_initialization_seed(impl, seed)
    _set_seed(encoder_seed, torch)
    encoder_runtime = sequence_runtime.load_encoder_runtime(
        config=config,
        model_dir=model_dir,
        device=device,
        threads=threads,
        training=False,
    )
    try:
        expected_pretrained_sha256 = (
            baseline_semantics.pretrained_tensor_state_digest(
                encoder_runtime["model"].state_dict()
            )
        )
        current_train = impl.tokenize_rows(
            runtime=encoder_runtime,
            rows=train_valid_context["train_rows"],
            config=config,
        )
        current_valid = impl.tokenize_rows(
            runtime=encoder_runtime,
            rows=train_valid_context["valid_rows"],
            config=config,
        )
        expected_native_sha256 = baseline_semantics.tokenized_native_digest({
            "train": current_train, "valid": current_valid,
        })
    finally:
        sequence_runtime.release_encoder_runtime(encoder_runtime)

    seed_ready: dict[int, dict[str, Any]] = {}
    for seed in expected_seeds:
        seed_ready[seed] = _verify_seed_ready_for_test(
            impl=impl,
            config=config,
            config_path=config_path,
            model_dir=model_dir,
            protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir,
            context=train_valid_context,
            seed_dir=output_root / f"seed-{seed}",
            seed=seed,
            native_values_sha256=expected_native_sha256,
            pretrained_state_sha256=expected_pretrained_sha256,
        )

    # Score-only TEST rows contain IDs/code, never native TEST labels or pairs.
    test_context = baseline_inputs.load_test_scoring_context(
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
    )
    test_data: dict[str, Any] | None = None

    for seed in expected_seeds:
        seed_dir = output_root / f"seed-{seed}"
        seed_complete_path = seed_dir / "_COMPLETE.json"
        if seed_complete_path.is_file():
            raise FileExistsError("completed historical baseline seed cannot be rewritten")

        _set_seed(encoder_seed, torch)
        runtime = sequence_runtime.load_encoder_runtime(
            config=config,
            model_dir=model_dir,
            device=device,
            threads=threads,
            training=False,
        )
        try:
            if encoder_seed != seed:
                _set_seed(seed, torch)
            head = impl.build_head(runtime, config)
            registration = seed_ready[seed]["registration"]
            checkpoint = _load_best_checkpoint(
                runtime=runtime,
                head=head,
                checkpoint_path=seed_ready[seed]["best_path"],
                run_identity_sha256=registration["run_identity_sha256"],
            )
            if test_data is None:
                test_data = _load_or_build_token_cache(
                    impl=impl,
                    runtime=runtime,
                    rows=test_context["test_rows"],
                    config=config,
                    split="test",
                    cache_dir=output_root / "token_cache" / "test",
                )

            selection = seed_ready[seed]["selection"]
            selected = selection["selected_checkpoint"]
            if (
                int(checkpoint["epoch"]) != int(selected["epoch"])
                or int(checkpoint["optimizer_step"])
                != int(selected["optimizer_step"])
            ):
                raise ValueError(f"seed {seed} best checkpoint metadata mismatch")

            score_dir = seed_dir / "scores" / "test" / "selected"
            if (score_dir / "_COMPLETE.json").is_file():
                scores, score_manifest = load_score_artifact(
                    score_dir,
                    expected_ids=test_context["test_ids"],
                )
                if score_manifest["checkpoint_sha256"] != selected["checkpoint_sha256"]:
                    raise ValueError(f"seed {seed} TEST score checkpoint mismatch")
            else:
                scores = _score_rows(
                    impl=impl,
                    runtime=runtime,
                    head=head,
                    tokenized=test_data,
                    config=config,
                )
                write_score_artifact(
                    score_dir,
                    scores=scores,
                    expected_ids=test_context["test_ids"],
                    metadata=_score_metadata(
                        impl=impl,
                        config=config,
                        seed=seed,
                        split="test",
                        run_identity_sha256=registration["run_identity_sha256"],
                        checkpoint_sha256=selected["checkpoint_sha256"],
                        checkpoint_epoch=int(selected["epoch"]),
                        optimizer_step=int(selected["optimizer_step"]),
                        config_order=int(selected["config_order"]),
                        expected_ids_file=test_context["test_ids_file"],
                        protocol_ids_file=protocol_ids_file,
                    ),
                )

            scores_complete = seed_dir / "_TEST_SCORES_COMPLETE.json"
            score_receipt = {
                "schema_version": 1,
                "artifact": {"name": "baseline_test_score_export", "version": 1},
                "baseline_id": config["baseline_id"],
                "seed": seed,
                "run_identity_sha256": registration["run_identity_sha256"],
                "checkpoint_sha256": selected["checkpoint_sha256"],
                "selection_sha256": sha256_file(
                    seed_dir / "selection" / "selection.json"
                ),
                "scores_manifest_sha256": sha256_file(score_dir / "manifest.json"),
                "test_metrics_computed": False,
            }
            if scores_complete.is_file():
                if _load_json(scores_complete) != score_receipt:
                    raise ValueError("completed TEST score receipt mismatch")
            else:
                atomic_write_bytes(
                    scores_complete, pretty_json_bytes(score_receipt)
                )

        finally:
            sequence_runtime.release_encoder_runtime(runtime)

    # Per-seed completion only; never an aggregate TEST metrics artifact.
    return {
        "seed": seed,
        "score_receipt_sha256": sha256_file(
            output_root / f"seed-{seed}" / "_TEST_SCORES_COMPLETE.json"
        ),
        "test_metrics_computed": False,
    }


def _common_parser_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--canonical-dir", type=Path, required=True)
    parser.add_argument("--protocol-ids-file", type=Path, required=True)
    parser.add_argument("--policy-dir", type=Path, required=True)
    parser.add_argument("--source-role-manifest", type=Path)
    parser.add_argument("--valid-pairs-file", type=Path)
    parser.add_argument("--model-dir", type=Path, required=True)
    parser.add_argument("--device", choices=("cpu", "cuda"), default="cuda")
    parser.add_argument("--threads", type=int, default=8)


def main(impl: SequenceFineTuneImplementation) -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    train_parser = sub.add_parser("run-seed")
    _common_parser_args(train_parser)
    train_parser.add_argument("--seed", type=int, required=True)
    train_parser.add_argument("--output-dir", type=Path, required=True)

    test_parser = sub.add_parser("score-test")
    _common_parser_args(test_parser)
    # Internal recovery path; no separate Make target.
    test_parser.add_argument("--seed", type=int, required=True)
    test_parser.add_argument("--output-root", type=Path, required=True)

    from pipeline.timing_ledger import measure

    args = parser.parse_args()
    if args.command == "run-seed":
        result = train_seed(
            impl=impl,
            config_path=args.config,
            canonical_dir=args.canonical_dir,
            protocol_ids_file=args.protocol_ids_file,
            policy_dir=args.policy_dir,
            valid_pairs_file=args.valid_pairs_file,
            source_role_manifest=args.source_role_manifest,
            model_dir=args.model_dir,
            output_dir=args.output_dir,
            seed=int(args.seed),
            device=str(args.device),
            threads=int(args.threads),
        )
        result = measure('test_scoring', export_test_scores,
            impl=impl,
            config_path=args.config,
            canonical_dir=args.canonical_dir,
            protocol_ids_file=args.protocol_ids_file,
            policy_dir=args.policy_dir,
            valid_pairs_file=args.valid_pairs_file,
            source_role_manifest=args.source_role_manifest,
            test_pairs_file=Path("TEST_PAIR_LABELS_FORBIDDEN_IN_SCORE_EXPORT"),
            model_dir=args.model_dir,
            output_root=args.output_dir.parent,
            device=str(args.device),
            threads=int(args.threads),
            score_only=True,
            seed=int(args.seed),
        )
    elif args.command == "score-test":
        result = measure('test_scoring', export_test_scores,
            impl=impl,
            config_path=args.config,
            canonical_dir=args.canonical_dir,
            protocol_ids_file=args.protocol_ids_file,
            policy_dir=args.policy_dir,
            valid_pairs_file=args.valid_pairs_file,
            source_role_manifest=args.source_role_manifest,
            test_pairs_file=Path("TEST_PAIR_LABELS_FORBIDDEN_IN_SCORE_EXPORT"),
            model_dir=args.model_dir,
            output_root=args.output_root,
            device=str(args.device),
            threads=int(args.threads),
            score_only=True,
            seed=int(args.seed),
        )
    else:
        raise RuntimeError(args.command)
    print(json.dumps(result, sort_keys=True))


__all__ = [
    "CONFIG_SCHEMA_VERSION",
    "SequenceFineTuneImplementation",
    "export_test_scores",
    "main",
    "train_seed",
    "validate_environment",
]
