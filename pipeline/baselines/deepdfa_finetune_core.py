from __future__ import annotations

import json
import math
import os

# Must precede importing torch on CUDA; do not silently override an explicit setting.
os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
from pathlib import Path
import random
import sys
import time
from typing import Any, Iterable, Sequence

import numpy as np

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline import config_validation, experiment_identity, provenance, torch_artifact_io
import pipeline.evaluation.artifacts as evaluation_artifacts_module
import pipeline.evaluation.select_on_validation as select_on_validation_module
import pipeline.evaluation.score_metadata as score_metadata_module
import pipeline.evaluation.selection as selection_module
import pipeline.output_lock as output_lock_module
from pipeline.checkpoint_training_clock import checkpoint_fields, restore_seconds
from pipeline.timing_ledger import measure, phase
from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file
from pipeline.baselines import baseline_semantic_identity as baseline_semantics
from pipeline.baselines import protocol_inputs as baseline_inputs
from pipeline.baselines import supervised_protocol_view
from pipeline.baselines import graph_source_inputs as graph_inputs
from pipeline.baselines import deepdfa_graph
from pipeline.baselines import deepdfa_prepare_core as prepare_core
from pipeline.baselines.deepdfa_graph import load_encoded_cache, load_vocab_artifact
from pipeline.baselines.deepdfa_model import DeepDFAGGNN, build_batched_cfg
import pipeline.baselines.deepdfa_model as deepdfa_model_module
from pipeline.evaluation.score_metadata import build_score_metadata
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
from pipeline.evaluation.selection import checkpoint_candidate_summary, is_better_checkpoint


IMPLEMENTATION = {"name": "deepdfa_finetune_core", "version": 3}
RUN_ARTIFACT = {"name": "deepdfa_finetune_seed", "version": 2}
def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TypeError(f"{path}: expected JSON object")
    return value



def _implementation_sources(
    *,
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    sources = provenance.merge_source_closure(
        trainer=provenance.source_identity_for_path(
            Path(__file__),
            IMPLEMENTATION["name"],
            version=IMPLEMENTATION["version"],
        ),
        graph_extractor=provenance.source_identity_for_path(
            Path(deepdfa_graph.__file__),
            "deepdfa_graph",
            version=deepdfa_graph.IMPLEMENTATION["version"],
        ),
        model=provenance.source_identity_for_path(
            Path(deepdfa_model_module.__file__),
            "deepdfa_model",
            version=deepdfa_model_module.IMPLEMENTATION["version"],
        ),
        evaluation_artifacts=provenance.source_identity_for_path(
            Path(evaluation_artifacts_module.__file__),
            "evaluation_artifacts",
        ),
        validation_selector=provenance.source_identity_for_path(
            Path(select_on_validation_module.__file__),
            "select_on_validation",
        ),
        selection=provenance.source_identity_for_path(
            Path(selection_module.__file__),
            "selection",
        ),
        output_lock=provenance.source_identity_for_path(
            Path(output_lock_module.__file__),
            "output_lock",
        ),
        experiment_identity=provenance.source_identity_for_path(
            Path(experiment_identity.__file__),
            "experiment_identity",
        ),
        baseline_protocol_inputs=provenance.source_identity_for_path(
            Path(baseline_inputs.__file__),
            "baseline_protocol_inputs",
        ),
        supervised_protocol_view=provenance.source_identity_for_path(
            Path(supervised_protocol_view.__file__),
            "supervised_protocol_view",
        ),
        graph_source_adapter=provenance.source_identity_for_path(
            Path(graph_inputs.__file__), "graph_source_inputs",
        ),
        score_metadata=provenance.source_identity_for_path(
            Path(score_metadata_module.__file__),
            "score_metadata",
        ),
        torch_artifact_io=provenance.source_identity_for_path(
            Path(torch_artifact_io.__file__),
            "torch_artifact_io",
        ),
        provenance=provenance.source_identity_for_path(
            Path(provenance.__file__),
            "provenance",
        ),
        config_validation=provenance.source_identity_for_path(
            Path(config_validation.__file__),
            "config_validation",
        ),
    )
    if baseline_source is None:
        return sources
    if not isinstance(baseline_implementation, dict):
        raise ValueError("baseline implementation metadata is required")
    return provenance.merge_source_closure(
        sources,
        deepdfa_baseline=provenance.source_identity_for_path(
            baseline_source.resolve(),
            str(baseline_implementation["name"]),
            version=int(baseline_implementation["version"]),
        ),
    )

def _environment_versions() -> dict[str, str]:
    import numpy
    import scipy
    import sklearn
    import torch

    return {
        "python_major_minor": f"{sys.version_info.major}.{sys.version_info.minor}",
        "numpy": numpy.__version__,
        "scipy": scipy.__version__,
        "scikit_learn": sklearn.__version__,
        "torch": torch.__version__.split("+", 1)[0],
        "backend": "torch_fixed_order_no_atomic_v1",
    }



def validate_environment(config: dict[str, Any]) -> dict[str, str]:
    environment = config_validation.require_mapping(
        config.get("environment"),
        "environment",
    )
    if environment.get("enforcement") != "capability_based":
        raise ValueError("environment.enforcement must be capability_based")
    config_validation.require_mapping(
        environment.get("reference"),
        "environment.reference",
    )

    import torch

    if not callable(getattr(torch, "use_deterministic_algorithms", None)):
        raise RuntimeError("DeepDFA runtime lacks deterministic-algorithm control")
    if not callable(getattr(torch.optim, "Adam", None)):
        raise RuntimeError("DeepDFA runtime lacks torch.optim.Adam")
    if not callable(getattr(torch, "index_select", None)):
        raise RuntimeError("DeepDFA runtime lacks fixed-order gather API")
    return _environment_versions()


def _load_training_context(
    *,
    config: dict[str, Any],
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    cache_root: Path,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    canonical = baseline_inputs.load_training_validation_context(
        training_policy_contract=config["training_policy_contract"],
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        valid_pairs_file=valid_pairs_file,
        source_role_manifest=source_role_manifest,
    )
    authority = graph_inputs.authorize(
        config=config, policy=canonical["policy"],
        protocol_ids_file=protocol_ids_file, policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
    )
    graph_inputs.require_deepdfa_encoded_cache(
        authority=authority,
        prep_complete=_load_json(cache_root / "_COMPLETE.json"),
    )
    train_cache = load_encoded_cache(cache_root / "train")
    valid_cache = load_encoded_cache(cache_root / "valid")
    vocab = load_vocab_artifact(cache_root / "vocab")
    if train_cache["manifest"]["split"] != "train":
        raise ValueError("TRAIN cache split mismatch")
    if valid_cache["manifest"]["split"] != "valid":
        raise ValueError("VALID cache split mismatch")

    train_ids = [str(row["id"]) for row in canonical["train_rows"]]
    valid_ids = [str(row["id"]) for row in canonical["valid_rows"]]
    if train_cache["sample_ids"] != train_ids:
        raise ValueError("TRAIN cache order differs from canonical TRAIN")
    if valid_cache["sample_ids"] != valid_ids:
        raise ValueError("VALID cache order differs from canonical VALID")
    train_labels = np.asarray(train_cache["labels"], dtype=np.int64)
    valid_labels = np.asarray(valid_cache["labels"], dtype=np.int64)
    expected_train_labels = np.asarray(
        [int(row["label"]) for row in canonical["train_rows"]],
        dtype=np.int64,
    )
    expected_valid_labels = np.asarray(
        [int(row["label"]) for row in canonical["valid_rows"]],
        dtype=np.int64,
    )
    if not np.array_equal(train_labels, expected_train_labels):
        raise ValueError("TRAIN cache labels differ from canonical TRAIN")
    if not np.array_equal(valid_labels, expected_valid_labels):
        raise ValueError("VALID cache labels differ from canonical VALID")
    if train_cache["manifest"]["vocab_sha256"] != valid_cache["manifest"]["vocab_sha256"]:
        raise ValueError("TRAIN/VALID cache vocab identity mismatch")

    prep_path = cache_root / "_COMPLETE.json"
    prep = _load_json(prep_path)
    if prep.get("artifact") != prepare_core.PREP_ARTIFACT:
        raise ValueError("DeepDFA v3 TRAIN/VALID/TEST prep artifact mismatch")
    if prep.get("baseline_id") != config["baseline_id"]:
        raise ValueError("DeepDFA v2 prep baseline mismatch")
    if prep.get("canonical_inputs") != canonical["scientific_input_identity"]:
        raise ValueError("DeepDFA prep canonical-input identity mismatch")
    if prep.get("train_cache_identity_sha256") != train_cache["identity_sha256"]:
        raise ValueError("DeepDFA TRAIN cache identity differs from prep completion")
    if prep.get("valid_cache_identity_sha256") != valid_cache["identity_sha256"]:
        raise ValueError("DeepDFA VALID cache identity differs from prep completion")
    if prep.get("vocab_sha256") != sha256_file(cache_root / "vocab" / "vocab.json"):
        raise ValueError("DeepDFA vocab checksum differs from prep completion")
    if (
        prep.get("test_graph_cache_prepared") is not True
        or prep.get("test_labels_opened") is not False
        or prep.get("test_opened") is not False
        or not isinstance(prep.get("test_cache_identity_sha256"), str)
        or not isinstance(prep.get("test_cache_sample_count"), int)
    ):
        raise ValueError("DeepDFA TEST cache prepare receipt missing or invalid")

    valid_ids_file = canonical["valid_ids_file"]
    valid_labels_file = canonical["valid_labels_file"]
    valid_pairs = load_pairs_jsonl(valid_pairs_file) if valid_pairs_file is not None else []
    positives = int(np.sum(train_labels == 1))
    negatives = int(np.sum(train_labels == 0))
    return {
        "policy": canonical["policy"],
        "dataset": canonical["dataset"],
        "graph_authority": authority,
        "train_rows": canonical["train_rows"],
        "valid_rows": canonical["valid_rows"],
        "train_cache": train_cache,
        "valid_cache": valid_cache,
        "vocab": vocab,
        "valid_ids": load_expected_ids(valid_ids_file),
        "valid_ids_file": valid_ids_file,
        "valid_labels_file": valid_labels_file,
        "valid_pairs": valid_pairs,
        "n_pos": positives,
        "n_neg": negatives,
        "scientific_input_identity": canonical["scientific_input_identity"],
        "prep_complete": prep,
        "prep_complete_path": prep_path,
    }

def _set_seed(seed: int, torch: Any, threads: int) -> None:
    if os.environ.get("CUBLAS_WORKSPACE_CONFIG") not in {":4096:8", ":16:8"}:
        raise RuntimeError("deterministic CUDA requires CUBLAS_WORKSPACE_CONFIG=:4096:8 or :16:8")
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.use_deterministic_algorithms(True, warn_only=False)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False
    torch.backends.cudnn.allow_tf32 = False
    torch.backends.cuda.matmul.allow_tf32 = False
    torch.set_num_threads(int(threads))
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:
        pass


def _build_model(config: dict[str, Any], device: str) -> Any:
    model_cfg = config["model"]
    model = DeepDFAGGNN(
        input_dim=int(model_cfg["input_dim"]),
        embedding_dim=int(model_cfg["embedding_dim_per_feature"]),
        n_steps=int(model_cfg["ggnn_steps"]),
        num_output_layers=int(model_cfg["num_output_layers"]),
    )
    return model.to(device)


def _build_optimizer(model: Any, config: dict[str, Any], torch: Any) -> Any:
    cfg = config["optimizer"]
    return torch.optim.Adam(
        model.parameters(),
        lr=float(cfg["lr"]),
        weight_decay=float(cfg["weight_decay"]),
        betas=tuple(float(v) for v in cfg["betas"]),
        eps=float(cfg["eps"]),
    )


def _batch_ranges(indices: np.ndarray, batch_size: int) -> Iterable[np.ndarray]:
    for start in range(0, len(indices), batch_size):
        yield indices[start : start + batch_size]


def _collate_cache_batch(
    *,
    cache: dict[str, Any],
    indices: Sequence[int] | np.ndarray,
    device: str,
    torch: Any,
    with_labels: bool = True,
) -> tuple[Any, Any, Any]:
    idx = [int(v) for v in indices]
    feature_parts: list[np.ndarray] = []
    sources: list[np.ndarray] = []
    targets: list[np.ndarray] = []
    node_ptr = [0]
    for graph_index in idx:
        n0, n1 = (int(cache["graph_ptr"][graph_index]),
                  int(cache["graph_ptr"][graph_index + 1]))
        e0, e1 = (int(cache["edge_ptr"][graph_index]),
                  int(cache["edge_ptr"][graph_index + 1]))
        feature_parts.append(np.asarray(cache["features"][n0:n1], dtype=np.int64))
        offset = node_ptr[-1]
        sources.append(np.asarray(cache["edge_src"][e0:e1], dtype=np.int64) + offset)
        targets.append(np.asarray(cache["edge_dst"][e0:e1], dtype=np.int64) + offset)
        node_ptr.append(offset + n1 - n0)
    graph = build_batched_cfg(
        edge_src=np.concatenate(sources),
        edge_dst=np.concatenate(targets),
        graph_ptr=node_ptr,
        device=device,
    )
    features_t = torch.from_numpy(np.concatenate(feature_parts, axis=0)).to(
        device=device, non_blocking=False
    )
    labels_t = (
        torch.from_numpy(np.asarray(cache["labels"][idx], dtype=np.float32)).to(
            device=device, non_blocking=False
        ) if with_labels else None
    )
    return graph, features_t, labels_t


def _score_cache(
    *,
    model: Any,
    cache: dict[str, Any],
    config: dict[str, Any],
    device: str,
    torch: Any,
    score_only: bool = False,
) -> tuple[dict[str, float], float | None]:
    model.eval()
    batch_size = int(config["batching"]["eval_batch_size"])
    indices = np.arange(len(cache["sample_ids"]), dtype=np.int64)
    scores: dict[str, float] = {}
    loss_sum = 0.0
    sample_count = 0
    with torch.inference_mode():
        for batch_indices in _batch_ranges(indices, batch_size):
            graph, features, labels = _collate_cache_batch(
                cache=cache,
                indices=batch_indices,
                device=device,
                torch=torch,
                with_labels=not score_only,
            )
            logits = model(graph, features)
            if not score_only:
                batch_loss_sum = torch.nn.functional.binary_cross_entropy_with_logits(
                    logits, labels, reduction="sum"
                )
                loss_sum += float(batch_loss_sum.detach().cpu())
                sample_count += int(labels.numel())
            values = logits.detach().float().cpu().numpy()
            for local_index, row_index in enumerate(batch_indices.tolist()):
                scores[cache["sample_ids"][row_index]] = float(values[local_index])
    if len(scores) != len(cache["sample_ids"]):
        raise RuntimeError("DeepDFA score coverage mismatch")
    return scores, None if score_only else loss_sum / max(1, sample_count)



def _score_metadata(
    *,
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
    return build_score_metadata(
        protocol=config["protocol"],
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
        producer_version=IMPLEMENTATION["version"],
        score_kind="logit",
        producer_source_path=Path(__file__),
    )


def _registration(
    *,
    config: dict[str, Any],
    config_path: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    cache_root: Path,
    context: dict[str, Any],
    seed: int,
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
    runtime_controls: dict[str, Any] | None = None,
) -> dict[str, Any]:
    semantic_receipt = baseline_semantics.make_semantic_run(
        baseline_id=config["baseline_id"],
        config=config,
        protocol=config["protocol"],
        approved_rows_sha256=baseline_semantics.training_rows_digest(
            dataset=context.get("dataset") or baseline_inputs.dataset_for_protocol(
                config["protocol"],
            ),
            protocol=config["protocol"],
            rows={
                "train": context["train_rows"],
                "valid": context["valid_rows"],
            },
        ),
        native_values_sha256=baseline_semantics.deepdfa_native_inputs_digest(
            caches={
                "train": context["train_cache"],
                "valid": context["valid_cache"],
            },
            vocabulary=context["vocab"],
        ),
        seed=seed,
    )
    experiment_contract = {
        "baseline_id": config["baseline_id"],
        "protocol": config["protocol"],
        "recipe_semantic_sha256": semantic_receipt["recipe_semantic_sha256"],
        "input_semantic_sha256": semantic_receipt["input_semantic_sha256"],
    }
    identity = {
        "experiment_contract": experiment_contract,
        "experiment_contract_sha256": experiment_identity.sha256_json(
            experiment_contract
        ),
        "seed_run_identity": {
            "experiment_contract_sha256": experiment_identity.sha256_json(
                experiment_contract
            ),
            "seed": seed,
        },
        "run_identity_sha256": semantic_receipt["run_semantic_sha256"],
        "semantic_identity": semantic_receipt,
    }
    return {
        "schema_version": 1,
        "artifact": RUN_ARTIFACT,
        "baseline_id": config["baseline_id"],
        "seed": int(seed),
        **identity,
        "execution_provenance": {
            "config_file_sha256": sha256_file(config_path),
            "physical_policy_sha256": sha256_file(policy_dir / "policy.json"),
            "physical_protocol_ids_sha256": sha256_file(protocol_ids_file),
            "runtime_environment": _environment_versions(),
            "environment_policy": config.get("environment"),
            "runtime_controls": (
                dict(runtime_controls) if runtime_controls is not None else None
            ),
            "prep_completion_sha256": sha256_file(context["prep_complete_path"]),
            "train_cache_manifest_sha256": sha256_file(cache_root / "train" / "manifest.json"),
            "valid_cache_manifest_sha256": sha256_file(cache_root / "valid" / "manifest.json"),
            "implementation_sources": _implementation_sources(
                baseline_source=baseline_source,
                baseline_implementation=baseline_implementation,
            ),
        },
        "test_opened": False,
    }


def _write_or_verify_registration(
    output_dir: Path,
    registration: dict[str, Any],
) -> None:
    path = output_dir / "registration.json"
    if path.is_file():
        existing = _load_json(path)
        if not experiment_identity.same_seed_run_identity(existing, registration):
            raise ValueError("DeepDFA experiment/seed registration identity mismatch")
        return
    output_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(path, pretty_json_bytes(registration))

def _checkpoint_payload(
    *,
    model: Any,
    run_identity_sha256: str,
    seed: int,
    epoch: int,
    optimizer_step: int,
    validation_loss: float,
) -> dict[str, Any]:
    return {
        "artifact": {"name": "deepdfa_finetune_checkpoint", "version": 1},
        "run_identity_sha256": run_identity_sha256,
        "seed": int(seed),
        "epoch": int(epoch),
        "optimizer_step": int(optimizer_step),
        "validation_loss": float(validation_loss),
        "model_state_dict": model.state_dict(),
    }


def _resume_execution_sha256(
    registration: dict[str, Any], *, runtime_device: str,
) -> str:
    provenance = registration.get("execution_provenance")
    if not isinstance(provenance, dict):
        raise ValueError("DeepDFA exact resume requires provenance")
    return experiment_identity.sha256_json({
        "contract_version": 1,
        "execution_provenance": provenance,
        "device": runtime_device,
    })


def _save_last_checkpoint(
    *,
    torch: Any,
    model: Any,
    optimizer: Any,
    np_rng: np.random.RandomState,
    run_identity_sha256: str,
    seed: int,
    epoch_completed: int,
    optimizer_step: int,
    validation_loss: float,
    best_summary: dict[str, Any] | None,
    native_best: dict[str, Any] | None,
    output_dir: Path,
    device: str,
    resume_execution_sha256: str,
    cumulative_training_wall_seconds: float,
) -> str:
    payload = {
        **_checkpoint_payload(
            model=model,
            run_identity_sha256=run_identity_sha256,
            seed=seed,
            epoch=epoch_completed,
            optimizer_step=optimizer_step,
            validation_loss=validation_loss,
        ),
        "epoch_completed": int(epoch_completed),
        "resume_execution_sha256": resume_execution_sha256,
        **checkpoint_fields(
            cumulative_seconds=cumulative_training_wall_seconds,
            optimizer_step=optimizer_step,
        ),
        "optimizer_state_dict": optimizer.state_dict(),
        "numpy_sampling_rng_state": np_rng.get_state(),
        "torch_rng_state": torch.get_rng_state(),
        "cuda_rng_state_all": (
            torch.cuda.get_rng_state_all() if device.startswith("cuda") else None
        ),
        "best_summary": best_summary,
        "native_best": native_best,
    }
    return torch_artifact_io.atomic_torch_save(
        torch, output_dir / "checkpoints" / "last.pt", payload
    )



def _load_last_checkpoint(
    *,
    torch: Any,
    model: Any,
    optimizer: Any,
    np_rng: np.random.RandomState,
    output_dir: Path,
    run_identity_sha256: str,
    device: str,
    resume_execution_sha256: str,
) -> tuple[int, int, dict[str, Any] | None, dict[str, Any] | None, float]:
    path = output_dir / "checkpoints" / "last.pt"
    if not path.is_file():
        return 0, 0, None, None, 0.0
    payload = torch_artifact_io.load_verified_torch_payload(
        torch,
        path,
        run_identity_sha256=run_identity_sha256,
        map_location="cpu",
        context="DeepDFA last checkpoint",
    )
    if payload.get("resume_execution_sha256") != resume_execution_sha256:
        raise ValueError("DeepDFA exact resume execution contract mismatch")
    previous_training_seconds = restore_seconds(
        payload, optimizer_step=int(payload["optimizer_step"]),
    )
    model.load_state_dict(payload["model_state_dict"])
    optimizer.load_state_dict(payload["optimizer_state_dict"])
    np_rng.set_state(payload["numpy_sampling_rng_state"])
    torch.set_rng_state(payload["torch_rng_state"])
    if device.startswith("cuda"):
        torch.cuda.set_rng_state_all(payload["cuda_rng_state_all"])
    return (
        int(payload["epoch_completed"]) + 1,
        int(payload["optimizer_step"]),
        payload.get("best_summary"),
        payload.get("native_best"),
        previous_training_seconds,
    )

def _epoch_train_indices(
    *,
    labels: np.ndarray,
    np_rng: np.random.RandomState,
    torch: Any,
) -> np.ndarray:
    positives = np.flatnonzero(labels == 1)
    negatives = np.flatnonzero(labels == 0)
    sampled_negatives = np_rng.choice(
        negatives,
        size=len(positives),
        replace=False,
    )
    combined = np.concatenate([positives, sampled_negatives]).astype(np.int64)
    permutation = torch.randperm(len(combined), device="cpu").numpy()
    return combined[permutation]


def train_seed(
    *,
    config_path: Path,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    cache_root: Path,
    output_dir: Path,
    seed: int,
    device: str,
    threads: int,
    max_epochs_override: int | None = None,
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
    config_validator: Any | None = None,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    config = _load_json(config_path)
    if config_validator is not None:
        config_validator(config)
    validate_environment(config)
    if output_dir.name != f"seed-{seed}":
        raise ValueError("seed output directory must be named seed-<seed>")

    context = _load_training_context(
        config=config,
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        valid_pairs_file=valid_pairs_file,
        cache_root=cache_root,
        source_role_manifest=source_role_manifest,
    )
    registration = _registration(
        config=config,
        config_path=config_path,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        cache_root=cache_root,
        context=context,
        seed=seed,
        baseline_source=baseline_source,
        baseline_implementation=baseline_implementation,
        runtime_controls={"device": str(device), "threads": int(threads)},
    )
    _write_or_verify_registration(output_dir, registration)
    run_identity_sha256 = registration["run_identity_sha256"]

    valid_complete_path = output_dir / "_VALID_COMPLETE.json"
    if valid_complete_path.is_file():
        complete = _load_json(valid_complete_path)
        if int(complete.get("seed", -1)) != seed:
            raise ValueError("completed DeepDFA seed artifact seed mismatch")
        if complete.get("run_identity_sha256") != run_identity_sha256:
            raise ValueError("completed DeepDFA seed artifact run identity mismatch")
        return complete

    import torch

    _set_seed(seed, torch, threads)
    runtime_device = "cuda:0" if device == "cuda" else "cpu"
    if device == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA requested but unavailable")
    model = _build_model(config, runtime_device)
    optimizer = _build_optimizer(model, config, torch)
    np_rng = np.random.RandomState(seed)
    resume_execution_sha256 = _resume_execution_sha256(
        registration, runtime_device=runtime_device,
    )
    (
        start_epoch, global_step, best_summary, native_best,
        cumulative_training_wall_seconds,
    ) = _load_last_checkpoint(
        torch=torch,
        model=model,
        optimizer=optimizer,
        np_rng=np_rng,
        output_dir=output_dir,
        run_identity_sha256=run_identity_sha256,
        device=runtime_device,
        resume_execution_sha256=resume_execution_sha256,
    )

    max_epochs = int(config["training"]["max_epochs"])
    if max_epochs_override is not None:
        if max_epochs_override <= 0 or max_epochs_override > max_epochs:
            raise ValueError("max_epochs_override must be in [1,max_epochs]")
        max_epochs = int(max_epochs_override)
    train_cache = context["train_cache"]
    valid_cache = context["valid_cache"]
    train_labels = np.asarray(train_cache["labels"], dtype=np.int64)
    train_batch_size = int(config["batching"]["train_batch_size"])
    valid_ids = context["valid_ids"]
    valid_labels_by_id = load_labels_jsonl(context["valid_labels_file"])
    valid_y = np.asarray(
        [valid_labels_by_id[sample_id] for sample_id in valid_ids],
        dtype=np.int64,
    )
    epoch_score_dirs = [
        (
            f"epoch-{epoch:03d}",
            output_dir / "scores" / "valid" / f"epoch-{epoch:03d}",
        )
        for epoch in range(max_epochs)
    ]

    print(
        " ".join(
            [
                f"DeepDFA seed={seed}",
                f"train={len(train_labels)}",
                f"valid={len(valid_ids)}",
                f"sampled_train_per_epoch={2 * context['n_pos']}",
                f"batches_per_epoch={math.ceil((2 * context['n_pos']) / train_batch_size)}",
                f"max_epochs={max_epochs}",
                f"resume_epoch={start_epoch}",
            ]
        ),
        flush=True,
    )

    last_validation_loss = float("nan")
    for epoch in range(start_epoch, max_epochs):
        with phase("train"):
            model.train()
            train_indices = _epoch_train_indices(
                labels=train_labels,
                np_rng=np_rng,
                torch=torch,
            )
            epoch_loss_sum = 0.0
            epoch_samples = 0
            started = time.perf_counter()
            for batch_indices in _batch_ranges(train_indices, train_batch_size):
                graph, features, labels = _collate_cache_batch(
                    cache=train_cache,
                    indices=batch_indices,
                    device=runtime_device,
                    torch=torch,
                )
                optimizer.zero_grad(set_to_none=True)
                logits = model(graph, features)
                loss_sum = torch.nn.functional.binary_cross_entropy_with_logits(
                    logits,
                    labels,
                    reduction="sum",
                )
                loss = loss_sum / labels.numel()
                loss.backward()
                optimizer.step()
                global_step += 1
                epoch_loss_sum += float(loss_sum.detach().cpu())
                epoch_samples += int(labels.numel())

            train_seconds = time.perf_counter() - started
        cumulative_training_wall_seconds += train_seconds
        with phase("validation"):
            scores, validation_loss = _score_cache(
                model=model,
                cache=valid_cache,
                config=config,
                device=runtime_device,
                torch=torch,
            )
            last_validation_loss = float(validation_loss)
            candidate_path = (
                output_dir / "checkpoints" / f".candidate-epoch-{epoch:03d}.pt"
            )
            checkpoint_sha256 = torch_artifact_io.atomic_torch_save(
                torch,
                candidate_path,
                _checkpoint_payload(
                    model=model,
                    run_identity_sha256=run_identity_sha256,
                    seed=seed,
                    epoch=epoch,
                    optimizer_step=global_step,
                    validation_loss=validation_loss,
                ),
            )
            score_dir = output_dir / "scores" / "valid" / f"epoch-{epoch:03d}"
            metadata = _score_metadata(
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
                    score_dir, expected_ids=valid_ids
                )
                if existing_manifest["checkpoint_sha256"] != checkpoint_sha256:
                    raise ValueError("resumed VALID checkpoint hash mismatch")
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
                pairs=context["valid_pairs"],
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
                paired_validation=bool(context["valid_pairs"]),
            )
            if better:
                os.replace(candidate_path, output_dir / "checkpoints" / "best.pt")
                best_summary = dict(summary)
            else:
                candidate_path.unlink(missing_ok=True)

            if native_best is None or validation_loss < float(native_best["validation_loss"]):
                native_best = {
                    "candidate_id": f"epoch-{epoch:03d}",
                    "epoch": int(epoch),
                    "optimizer_step": int(global_step),
                    "validation_loss": float(validation_loss),
                }

            diagnostic_dir = output_dir / "diagnostics"
            diagnostic_dir.mkdir(parents=True, exist_ok=True)
            diagnostic = {
                "epoch": int(epoch),
                "optimizer_step": int(global_step),
                "train_loss": epoch_loss_sum / max(1, epoch_samples),
                "train_seconds": float(train_seconds),
                "validation_loss": float(validation_loss),
                "validation_average_precision": float(summary["average_precision"]),
                "validation_auroc": float(summary["auroc"]),
                "validation_pair_accuracy": summary["pair_accuracy"],
                "validation_mean_signed_pair_margin": summary[
                    "mean_signed_pair_margin"
                ],
                "selected_by_validation_comparator": bool(better),
            }
            atomic_write_bytes(
                diagnostic_dir / f"epoch-{epoch:03d}.json",
                pretty_json_bytes(diagnostic),
            )
        _save_last_checkpoint(
            torch=torch,
            model=model,
            optimizer=optimizer,
            np_rng=np_rng,
            run_identity_sha256=run_identity_sha256,
            seed=seed,
            epoch_completed=epoch,
            optimizer_step=global_step,
            validation_loss=validation_loss,
            best_summary=best_summary,
            native_best=native_best,
            output_dir=output_dir,
            device=runtime_device,
            resume_execution_sha256=resume_execution_sha256,
            cumulative_training_wall_seconds=cumulative_training_wall_seconds,
        )
        print(
            f"seed={seed} epoch={epoch + 1}/{max_epochs} "
            f"AP={summary['average_precision']:.9f} "
            f"val_loss={validation_loss:.9f} "
            f"PairAcc={summary['pair_accuracy']} "
            f"BEST_AP={better} "
            f"train_seconds={train_seconds:.2f} "
            f"train_loss={epoch_loss_sum / max(1, epoch_samples):.9f}",
            flush=True,
        )

    if max_epochs != int(config["training"]["max_epochs"]):
        return {
            "benchmark_only": True,
            "seed": int(seed),
            "epochs_completed": int(max_epochs),
            "optimizer_step": int(global_step),
            "last_validation_loss": float(last_validation_loss),
        }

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
        raise ValueError("DeepDFA best.pt differs from common VALID selection")
    if best_summary is not None and (
        selected["candidate_id"] != best_summary["candidate_id"]
        or selected["checkpoint_sha256"] != best_summary["checkpoint_sha256"]
    ):
        raise ValueError("online DeepDFA best differs from common VALID selector")

    complete = {
        "schema_version": 1,
        "artifact": RUN_ARTIFACT,
        "baseline_id": config["baseline_id"],
        "seed": int(seed),
        "run_identity_sha256": run_identity_sha256,
        "registration_sha256": sha256_file(output_dir / "registration.json"),
        "selection_sha256": sha256_file(selection_dir / "selection.json"),
        "selected_candidate_id": selected["candidate_id"],
        "selected_checkpoint_sha256": selected["checkpoint_sha256"],
        "selected_epoch": int(selected["epoch"]),
        "selected_optimizer_step": int(selected["optimizer_step"]),
        "native_min_val_loss": native_best,
        "train_cache_identity_sha256": train_cache["identity_sha256"],
        "valid_cache_identity_sha256": valid_cache["identity_sha256"],
        "vocab_sha256": sha256_file(cache_root / "vocab" / "vocab.json"),
        "test_opened": False,
    }
    atomic_write_bytes(valid_complete_path, pretty_json_bytes(complete))
    return complete


def _verify_seed_ready_for_test(
    *,
    config: dict[str, Any],
    config_path: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    cache_root: Path,
    output_root: Path,
    context: dict[str, Any],
    seed: int,
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    seed_dir = output_root / f"seed-{seed}"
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
        config=config,
        config_path=config_path,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        cache_root=cache_root,
        context=context,
        seed=seed,
        baseline_source=baseline_source,
        baseline_implementation=baseline_implementation,
    )
    actual_registration = _load_json(seed_dir / "registration.json")
    if not experiment_identity.same_seed_run_identity(
        actual_registration,
        expected_registration,
    ):
        raise ValueError(
            f"seed {seed} experiment/seed identity changed after VALID"
        )
    # No downgrade to the historical physical-only DeepDFA registration,
    # even if the remaining experiment/seed fields were left intact.
    expected_receipt = expected_registration["semantic_identity"]
    baseline_semantics.verify_semantic_run(
        actual_registration.get("semantic_identity"),
        config=config,
        protocol=config["protocol"],
        expected_rows_sha256=expected_receipt[
            "approved_rows_semantic_sha256"
        ],
        expected_native_sha256=expected_receipt[
            "native_values_semantic_sha256"
        ],
    )
    if actual_registration.get("run_identity_sha256") != (
        expected_receipt["run_semantic_sha256"]
    ):
        raise ValueError("DeepDFA semantic run/registration mismatch")
    if valid_complete.get("registration_sha256") != sha256_file(
        seed_dir / "registration.json"
    ):
        raise ValueError(f"seed {seed} registration checksum changed after VALID")
    selection = load_selection_artifact(seed_dir / "selection")
    selected = selection["selected_checkpoint"]
    if (
        valid_complete["selected_candidate_id"] != selected["candidate_id"]
        or valid_complete["selected_checkpoint_sha256"]
        != selected["checkpoint_sha256"]
    ):
        raise ValueError(f"seed {seed} frozen selection mismatch")
    if valid_complete["selection_sha256"] != sha256_file(
        seed_dir / "selection" / "selection.json"
    ):
        raise ValueError(f"seed {seed} frozen selection SHA mismatch")
    best_path = seed_dir / "checkpoints" / "best.pt"
    if not best_path.is_file() or sha256_file(best_path) != selected["checkpoint_sha256"]:
        raise ValueError(f"seed {seed} selected best.pt checksum mismatch")
    return {
        "seed_dir": seed_dir,
        "valid_complete": valid_complete,
        "registration": actual_registration,
        "selection": selection,
        "best_path": best_path,
    }



def export_test_scores(
    *,
    config_path: Path,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    test_pairs_file: Path,
    raw_merged_dir: Path,
    raw_shards_dir: Path,
    shard_count: int,
    cache_root: Path,
    output_root: Path,
    device: str,
    threads: int,
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
    config_validator: Any | None = None,
    score_only: bool = False,
    seed: int | None = None,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    # Legacy labeled evaluation is forbidden before any TEST or output I/O.
    if not score_only:
        raise ValueError("labeled TEST evaluation is forbidden; use score-only export")
    if type(seed) is not int or seed < 0:
        raise ValueError("score-only requires one nonnegative seed")
    config = _load_json(config_path)
    if config_validator is not None:
        config_validator(config)
    validate_environment(config)
    expected_seeds = [seed]
    root_complete = output_root / "_COMPLETE.json"
    if root_complete.is_file():
        raise FileExistsError("completed historical DeepDFA evaluation is immutable")

    # Gate this seed from TRAIN/VALID before opening TEST data.
    context = _load_training_context(
        config=config,
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        valid_pairs_file=valid_pairs_file,
        cache_root=cache_root,
        source_role_manifest=source_role_manifest,
    )
    ready = {
        seed: _verify_seed_ready_for_test(
            config=config,
            config_path=config_path,
            protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir,
            valid_pairs_file=valid_pairs_file,
            cache_root=cache_root,
            output_root=output_root,
            context=context,
            seed=seed,
            baseline_source=baseline_source,
            baseline_implementation=baseline_implementation,
        )
        for seed in expected_seeds
    }

    test_context = baseline_inputs.load_test_scoring_context(
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
    )
    test_ids = test_context["test_ids"]
    # The TEST cache is now an immutable product of prepare, not seed-run.
    # Selection has already been verified above before any TEST data is loaded.
    # No raw Joern processing or TEST labels are permitted on the scorer path.
    test_cache = prepare_core.load_verified_test_cache(
        cache_root=cache_root,
        test_ids=test_ids,
        source_identity=context["train_cache"]["manifest"]["source_identity"],
        vocabulary=context["vocab"],
    )
    if (
        test_cache["identity_sha256"]
        != context["prep_complete"]["test_cache_identity_sha256"]
        or len(test_ids) != context["prep_complete"]["test_cache_sample_count"]
    ):
        raise ValueError("TEST cache differs from prepare completion")

    import torch

    for seed in expected_seeds:
        item = ready[seed]
        seed_dir = item["seed_dir"]
        seed_complete_path = seed_dir / "_COMPLETE.json"
        if seed_complete_path.is_file():
            raise FileExistsError("completed historical DeepDFA seed is immutable")

        _set_seed(seed, torch, threads)
        runtime_device = "cuda:0" if device == "cuda" else "cpu"
        if device == "cuda" and not torch.cuda.is_available():
            raise RuntimeError("CUDA requested but unavailable")
        model = _build_model(config, runtime_device)
        registration = item["registration"]
        checkpoint = torch_artifact_io.load_verified_torch_payload(
            torch,
            item["best_path"],
            run_identity_sha256=registration["run_identity_sha256"],
            map_location="cpu",
            context=f"DeepDFA seed {seed} selected checkpoint",
        )
        model.load_state_dict(checkpoint["model_state_dict"])
        selection = item["selection"]
        selected = selection["selected_checkpoint"]
        if (
            int(checkpoint["epoch"]) != int(selected["epoch"])
            or int(checkpoint["optimizer_step"]) != int(selected["optimizer_step"])
        ):
            raise ValueError(f"seed {seed} best checkpoint metadata mismatch")

        score_dir = seed_dir / "scores" / "test" / "selected"
        if (score_dir / "_COMPLETE.json").is_file():
            scores, score_manifest = load_score_artifact(score_dir, expected_ids=test_ids)
            if score_manifest["checkpoint_sha256"] != selected["checkpoint_sha256"]:
                raise ValueError(f"seed {seed} TEST score checkpoint mismatch")
        else:
            scores, _ = _score_cache(
                model=model,
                cache=test_cache,
                config=config,
                device=runtime_device,
                torch=torch,
                score_only=True,
            )
            write_score_artifact(
                score_dir,
                scores=scores,
                expected_ids=test_ids,
                metadata=_score_metadata(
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

        receipt = {
            "schema_version": 1,
            "artifact": {"name": "baseline_test_score_export", "version": 1},
            "baseline_id": config["baseline_id"],
            "seed": seed,
            "run_identity_sha256": registration["run_identity_sha256"],
            "checkpoint_sha256": selected["checkpoint_sha256"],
            "selection_sha256": sha256_file(
                seed_dir / "selection" / "selection.json"
            ),
            "scores_manifest_sha256": sha256_file(
                score_dir / "manifest.json"
            ),
            "test_metrics_computed": False,
        }
        receipt_path = seed_dir / "_TEST_SCORES_COMPLETE.json"
        if receipt_path.is_file():
            if _load_json(receipt_path) != receipt:
                raise ValueError("DeepDFA TEST score completion receipt drift")
        else:
            atomic_write_bytes(receipt_path, pretty_json_bytes(receipt))


    return {
        "seed": seed,
        "score_receipt_sha256": sha256_file(
            output_root / f"seed-{seed}" / "_TEST_SCORES_COMPLETE.json"
        ),
        "test_metrics_computed": False,
    }
