from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import shutil
import sys
import warnings
from typing import Any, Sequence

import numpy as np
import scipy
import sklearn
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression

from pipeline.timing_ledger import measure
from pipeline.artifact_io import (
    atomic_write_bytes,
    pretty_json_bytes,
    sha256_file,
)
from pipeline.evaluation.artifacts import (
    load_score_artifact,
    write_score_artifact,
)
from pipeline.evaluation.select_on_validation import (
    load_selection_artifact,
    select_on_validation,
)
from pipeline.output_lock import output_lock
from pipeline import config_validation, experiment_identity, model_identity, provenance
from pipeline.baselines.function_sequence_embedding_runtime import (
    build_embedding_artifact as _build_embedding_artifact,
    embedding_dir as _embedding_dir,
    load_embeddings as _load_embeddings,
    implementation_source_closure as _sequence_source_closure,
    load_json as _load_json,
)
from pipeline.baselines import function_sequence_runtime as sequence_runtime
from pipeline.baselines import baseline_semantic_identity as baseline_semantics
from pipeline.baselines import protocol_inputs as baseline_inputs
from pipeline.baselines import supervised_protocol_view
from pipeline.baselines.function_sequence_adapter_contract import validate_encoder_contract


BASELINE_ARTIFACT = {"name": "function_sequence_linear_probe", "version": 3}
MODEL_ARTIFACT = {"name": "embedding_logreg_model", "version": 2}
VALID_COMPLETE = {"name": "function_sequence_linear_probe_valid_selection", "version": 3}
IMPLEMENTATION = {"name": "function_sequence_linear_probe_core", "version": 1}


def _classifier_versions() -> dict[str, str]:
    return {
        "python_major_minor": f"{sys.version_info.major}.{sys.version_info.minor}",
        "scikit_learn": sklearn.__version__,
        "numpy": np.__version__,
        "scipy": scipy.__version__,
    }


def _current_implementation_sources(
    config: dict[str, Any],
    *,
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    sources = provenance.merge_source_closure(
        _sequence_source_closure(config["encoder"]),
        linear_probe=provenance.source_identity_for_path(
            Path(__file__),
            IMPLEMENTATION["name"],
            version=IMPLEMENTATION["version"],
        ),
        provenance=provenance.source_identity_for_path(
            Path(provenance.__file__),
            "provenance",
        ),
        experiment_identity=provenance.source_identity_for_path(
            Path(experiment_identity.__file__),
            "experiment_identity",
        ),
        supervised_protocol_view=provenance.source_identity_for_path(
            Path(supervised_protocol_view.__file__),
            "supervised_protocol_view",
        ),
        baseline_protocol_inputs=provenance.source_identity_for_path(
            Path(baseline_inputs.__file__),
            "baseline_protocol_inputs",
        ),
        evaluation_artifacts=provenance.source_identity(
            load_score_artifact,
            "evaluation_artifacts",
        ),
        selection=provenance.source_identity(
            select_on_validation,
            "select_on_validation",
        ),
        output_lock=provenance.source_identity(
            output_lock,
            "output_lock",
        ),
    )
    if baseline_source is None:
        return sources
    if not isinstance(baseline_implementation, dict):
        raise ValueError("baseline implementation metadata is required")
    return provenance.merge_source_closure(
        sources,
        linear_probe_baseline=provenance.source_identity_for_path(
            baseline_source.resolve(),
            str(baseline_implementation["name"]),
            version=int(baseline_implementation["version"]),
        ),
    )


def validate_config(config: dict[str, Any]) -> None:
    """Validate capabilities/invariants implemented by the linear-probe core."""

    config_validation.require_mapping(config, "sequence linear-probe config")
    if config.get("schema_version") != 1:
        raise ValueError("unsupported sequence linear-probe config schema")
    baseline_id = config.get("baseline_id")
    if not isinstance(baseline_id, str) or not baseline_id:
        raise ValueError("baseline_id must be a non-empty string")
    allowed = {baseline_inputs.PRIMEVUL_PROTOCOL} | baseline_inputs.DIVERSEVUL_PROTOCOLS
    if config.get("protocol") not in allowed:
        raise ValueError("sequence baseline protocol unsupported")

    input_contract = config_validation.require_mapping(config.get("input"), "input")
    if input_contract.get("field") != "canonical.code":
        raise ValueError("linear-probe core requires input.field='canonical.code'")
    if input_contract.get("normalization") != "none":
        raise ValueError("linear-probe core requires input.normalization='none'")
    if input_contract.get("remove_comments") is not False:
        raise ValueError("linear-probe core requires input.remove_comments=false")

    encoder = config_validation.require_mapping(config.get("encoder"), "encoder")
    validate_encoder_contract(encoder)

    cache = config_validation.require_mapping(config.get("cache"), "cache")
    if cache.get("dtype") != "float32_le":
        raise ValueError("embedding cache currently requires dtype='float32_le'")
    config_validation.require_positive_int(
        cache,
        "batch_size",
        prefix="cache",
    )
    config_validation.require_positive_int(
        cache,
        "shard_count",
        prefix="cache",
    )
    if cache.get("shard_assignment") != "contiguous_sorted_ids_v1":
        raise ValueError(
            "embedding cache currently requires "
            "shard_assignment='contiguous_sorted_ids_v1'"
        )

    classifier = config_validation.require_mapping(
        config.get("classifier"),
        "classifier",
    )
    if classifier.get("name") != "logistic_regression":
        raise ValueError("linear-probe core requires logistic_regression")
    if classifier.get("solver") != "liblinear":
        raise ValueError("linear-probe core currently supports solver='liblinear'")
    l1_ratio = config_validation.require_fraction(
        classifier,
        "l1_ratio",
        prefix="classifier",
        upper_inclusive=True,
    )
    if not math.isfinite(l1_ratio):
        raise ValueError("classifier.l1_ratio must be finite")
    for key in ("dual", "fit_intercept", "warm_start"):
        if not isinstance(classifier.get(key), bool):
            raise ValueError(f"classifier.{key} must be boolean")
    intercept_scaling = config_validation.require_positive_number(
        classifier,
        "intercept_scaling",
        prefix="classifier",
    )
    tol = config_validation.require_positive_number(
        classifier,
        "tol",
        prefix="classifier",
    )
    if not math.isfinite(intercept_scaling) or not math.isfinite(tol):
        raise ValueError("classifier numeric controls must be finite")
    config_validation.require_positive_int(
        classifier,
        "max_iter",
        prefix="classifier",
    )
    random_state = classifier.get("random_state")
    if (
        not isinstance(random_state, int)
        or isinstance(random_state, bool)
        or random_state < 0
        or random_state > 2**32 - 1
    ):
        raise ValueError(
            "classifier.random_state must be an integer in [0, 2**32-1]"
        )
    verbose = classifier.get("verbose")
    if not isinstance(verbose, int) or isinstance(verbose, bool) or verbose < 0:
        raise ValueError("classifier.verbose must be a non-negative integer")
    if classifier.get("score") != "decision_function":
        raise ValueError(
            "linear-probe core currently supports score='decision_function'"
        )

    c_candidates = classifier.get("C_candidates")
    if not isinstance(c_candidates, list) or not c_candidates:
        raise ValueError("classifier.C_candidates must be non-empty")
    normalized_c: list[float] = []
    for value in c_candidates:
        if (
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or not math.isfinite(float(value))
            or float(value) <= 0.0
        ):
            raise ValueError(
                "classifier.C_candidates must contain finite positive numbers"
            )
        normalized_c.append(float(value))
    if len(set(normalized_c)) != len(normalized_c):
        raise ValueError("classifier.C_candidates must be unique")

    class_weights = classifier.get("class_weight_candidates")
    if not isinstance(class_weights, list) or not class_weights:
        raise ValueError("classifier.class_weight_candidates must be non-empty")
    if any(value not in (None, "balanced") for value in class_weights):
        raise ValueError(
            "classifier.class_weight_candidates currently supports null/balanced"
        )
    if len({repr(value) for value in class_weights}) != len(class_weights):
        raise ValueError("classifier.class_weight_candidates must be unique")

    selection = config_validation.require_mapping(
        config.get("selection"),
        "selection",
    )
    if selection.get("split") != "valid":
        raise ValueError("linear-probe core selects only on VALID")
    if selection.get("primary") != "average_precision":
        raise ValueError("linear-probe core selects by VALID average_precision")
    if selection.get("candidate_order") != "C_major_then_class_weight":
        raise ValueError(
            "linear-probe core requires candidate_order='C_major_then_class_weight'"
        )
    if selection.get("reuse_common_selector") is not True:
        raise ValueError("linear-probe core requires the common VALID selector")
    if selection.get("refit_train_plus_valid") is not False:
        raise ValueError("linear-probe core does not refit on TRAIN+VALID")

    policy = config_validation.require_mapping(
        config.get("training_policy_contract"),
        "training_policy_contract",
    )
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

    reporting = config_validation.require_mapping(
        config.get("reporting"),
        "reporting",
    )
    if reporting.get("deterministic_single_fit") is not True:
        raise ValueError("linear-probe reporting requires deterministic_single_fit")
    if reporting.get("replicated_seed_sd") is not False:
        raise ValueError("linear-probe reporting does not report replicated seed SD")

    environment = config_validation.require_mapping(
        config.get("environment"),
        "environment",
    )
    if environment.get("enforcement") != "capability_based":
        raise ValueError("environment.enforcement must be capability_based")
    reference = config_validation.require_mapping(
        environment.get("reference"),
        "environment.reference",
    )
    config_validation.require_mapping(
        reference.get("classifier"),
        "environment.reference.classifier",
    )
    config_validation.require_mapping(
        reference.get("encoder"),
        "environment.reference.encoder",
    )


def validate_classifier_environment(config: dict[str, Any]) -> dict[str, str]:
    if config["environment"]["enforcement"] != "capability_based":
        raise ValueError("unsupported environment enforcement")
    required = ("fit", "decision_function")
    missing = [name for name in required if not hasattr(LogisticRegression, name)]
    if missing:
        raise RuntimeError(
            f"sklearn LogisticRegression lacks required capabilities: {missing}"
        )
    versions = _classifier_versions()
    if not all(isinstance(value, str) and value for value in versions.values()):
        raise RuntimeError("classifier runtime versions are unavailable")
    return versions


def _candidate_specs(config: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    order = 0
    for c_value in config["classifier"]["C_candidates"]:
        for class_weight in config["classifier"]["class_weight_candidates"]:
            result.append(
                {
                    "config_order": order,
                    "C": float(c_value),
                    "class_weight": class_weight,
                    "candidate_id": (
                        f"c-{str(c_value).replace('.', 'p')}__"
                        f"cw-{'none' if class_weight is None else class_weight}"
                    ),
                }
            )
            order += 1
    return result


def _classifier_kwargs(
    config: dict[str, Any],
    spec: dict[str, Any],
) -> dict[str, Any]:
    classifier = config["classifier"]
    return {
        "solver": str(classifier["solver"]),
        "l1_ratio": float(classifier["l1_ratio"]),
        "dual": bool(classifier["dual"]),
        "fit_intercept": bool(classifier["fit_intercept"]),
        "intercept_scaling": float(classifier["intercept_scaling"]),
        "tol": float(classifier["tol"]),
        "max_iter": int(classifier["max_iter"]),
        "random_state": int(classifier["random_state"]),
        "warm_start": bool(classifier["warm_start"]),
        "verbose": int(classifier["verbose"]),
        "C": float(spec["C"]),
        "class_weight": spec["class_weight"],
    }


def _model_dir(output_dir: Path, candidate_id: str) -> Path:
    return output_dir / "models" / candidate_id


def _write_model_artifact(
    *,
    output_dir: Path,
    spec: dict[str, Any],
    model: LogisticRegression,
    run_identity_sha256: str,
    train_embedding_manifest_sha256: str,
    config: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    target = _model_dir(output_dir, str(spec["candidate_id"]))
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        raise FileExistsError(f"model artifact already exists: {target}")
    for stale in parent.glob(f".{target.name}.tmp-*"):
        if stale.is_dir():
            shutil.rmtree(stale)
        else:
            stale.unlink()
    temp = parent / f".{target.name}.tmp-{os.getpid()}"
    temp.mkdir()

    coef = np.asarray(model.coef_, dtype="<f8")
    if coef.ndim != 2 or coef.shape[0] != 1:
        raise ValueError("binary logistic regression must have one coefficient row")
    coef_path = temp / "coef.f64"
    atomic_write_bytes(coef_path, coef.tobytes(order="C"))
    manifest = {
        "schema_version": 1,
        "artifact": MODEL_ARTIFACT,
        "baseline_id": config["baseline_id"],
        "candidate_id": spec["candidate_id"],
        "config_order": int(spec["config_order"]),
        "C": float(spec["C"]),
        "class_weight": spec["class_weight"],
        "intercept": float(model.intercept_[0]),
        "feature_count": int(coef.shape[1]),
        "coef_dtype": "float64_le",
        "coef_sha256": sha256_file(coef_path),
        "n_iter": int(model.n_iter_[0]),
        "run_identity_sha256": run_identity_sha256,
        "train_embedding_manifest_sha256": train_embedding_manifest_sha256,
        "classifier_contract": config["classifier"],
        "environment": _classifier_versions(),
        "producer_source_sha256": sha256_file(Path(__file__).resolve()),
    }
    manifest_path = temp / "model.json"
    atomic_write_bytes(manifest_path, pretty_json_bytes(manifest))
    model_sha = sha256_file(manifest_path)
    complete = {
        "schema_version": 1,
        "artifact": MODEL_ARTIFACT,
        "model_sha256": model_sha,
        "coef_sha256": sha256_file(coef_path),
    }
    atomic_write_bytes(temp / "_COMPLETE.json", pretty_json_bytes(complete))
    os.replace(temp, target)
    return manifest, model_sha


def _load_model_artifact(
    output_dir: Path,
    candidate_id: str,
) -> tuple[np.ndarray, float, dict[str, Any], str]:
    target = _model_dir(output_dir, candidate_id)
    manifest_path = target / "model.json"
    coef_path = target / "coef.f64"
    complete_path = target / "_COMPLETE.json"
    manifest = _load_json(manifest_path)
    complete = _load_json(complete_path)
    if manifest.get("artifact") != MODEL_ARTIFACT:
        raise ValueError(f"{candidate_id}: model artifact mismatch")
    model_sha = sha256_file(manifest_path)
    if complete.get("model_sha256") != model_sha:
        raise ValueError(f"{candidate_id}: model manifest checksum mismatch")
    if manifest.get("coef_sha256") != sha256_file(coef_path):
        raise ValueError(f"{candidate_id}: coefficient checksum mismatch")
    feature_count = int(manifest["feature_count"])
    coef = np.frombuffer(coef_path.read_bytes(), dtype="<f8").copy()
    if coef.size != feature_count:
        raise ValueError(f"{candidate_id}: coefficient length mismatch")
    return coef, float(manifest["intercept"]), manifest, model_sha


def _score_linear(
    matrix: np.ndarray,
    coef: np.ndarray,
    intercept: float,
) -> np.ndarray:
    if matrix.ndim != 2 or matrix.shape[1] != coef.size:
        raise ValueError("embedding/model dimension mismatch")
    values = np.asarray(matrix, dtype=np.float64) @ coef
    values = np.asarray(values, dtype=np.float64).reshape(-1)
    values += float(intercept)
    if not np.all(np.isfinite(values)):
        raise ValueError("non-finite linear-probe score")
    return values


def _score_metadata(
    *,
    config: dict[str, Any],
    run_identity_sha256: str,
    checkpoint_sha256: str,
    split: str,
    config_order: int,
    expected_ids_file: Path,
    protocol_ids_file: Path,
    candidate_id: str,
    seed: int = 0,
) -> dict[str, Any]:
    return {
        "protocol": config["protocol"],
        "split": split,
        "run_identity_sha256": run_identity_sha256,
        "checkpoint_sha256": checkpoint_sha256,
        "checkpoint_epoch": 0,
        "checkpoint_optimizer_step": 0,
        "config_order": int(config_order),
        "master_seed": seed,
        "expected_ids_file_sha256": sha256_file(expected_ids_file),
        "pool_ids_file_sha256": sha256_file(protocol_ids_file),
        "producer": {
            "name": config["baseline_id"],
            "version": 2,
            "candidate_id": candidate_id,
            "score": config["classifier"]["score"],
            "deterministic_single_fit": config["reporting"]["deterministic_single_fit"],
            "experimental_seed": None,
            "fixed_solver_random_state": int(config["classifier"]["random_state"]),
            "source_sha256": sha256_file(Path(__file__).resolve()),
            "classifier_environment": _classifier_versions(),
        },
    }



def _canonical_input_path(
    canonical_dir: Path,
    split: str,
    source_role_manifest: Path | None,
    protocol: str,
) -> Path:
    return baseline_inputs.canonical_input_path(
        canonical_dir=canonical_dir, split=split, protocol=protocol,
        source_role_manifest=source_role_manifest,
    )


def _registration_core(
    *,
    config_path: Path,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    output_dir: Path,
    config: dict[str, Any],
    train_rows: Sequence[dict[str, Any]],
    valid_rows: Sequence[dict[str, Any]],
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
    source_role_manifest: Path | None = None,
    native_values_sha256: str,
    pretrained_state_sha256: str,
    seed: int = 0,
) -> dict[str, Any]:
    train_manifest_path = _embedding_dir(output_dir, "train") / "manifest.json"
    valid_manifest_path = _embedding_dir(output_dir, "valid") / "manifest.json"
    train_manifest = _load_json(train_manifest_path)
    valid_manifest = _load_json(valid_manifest_path)
    if train_manifest.get("model_tree_sha256") != valid_manifest.get("model_tree_sha256"):
        raise ValueError("TRAIN/VALID encoder model tree mismatch")
    if train_manifest.get("runtime", {}).get("torch") != valid_manifest.get("runtime", {}).get("torch"):
        raise ValueError("TRAIN/VALID torch runtime mismatch")
    if train_manifest.get("runtime", {}).get("transformers") != valid_manifest.get("runtime", {}).get("transformers"):
        raise ValueError("TRAIN/VALID transformers runtime mismatch")
    # TRAIN/VALID cache artifacts are authenticated independently by
    # load_embeddings(); compare their effective contracts, not producer SHA.
    for key in ("input", "encoder", "cache", "model_files", "hidden_size"):
        if (
            key in train_manifest or key in valid_manifest
        ) and train_manifest.get(key) != valid_manifest.get(key):
            raise ValueError(f"TRAIN/VALID embedding contract mismatch: {key}")
    for record in (train_manifest, valid_manifest):
        if not isinstance(record.get("implementation_sources"), dict):
            raise ValueError("embedding implementation provenance missing")
    implementation_sources = _current_implementation_sources(
        config,
        baseline_source=baseline_source,
        baseline_implementation=baseline_implementation,
    )
    native_receipt = baseline_semantics.make_semantic_run(
        baseline_id=config["baseline_id"],
        config=config,
        protocol=config["protocol"],
        approved_rows_sha256=baseline_semantics.training_rows_digest(
            dataset=baseline_inputs.dataset_for_protocol(
                config["protocol"], source_role_manifest=source_role_manifest,
            ),
            protocol=config["protocol"],
            rows={"train": train_rows, "valid": valid_rows},
        ),
        native_values_sha256=native_values_sha256,
        pretrained_state_sha256=pretrained_state_sha256,
        seed=seed,
    )
    experiment_contract = {
        "baseline_id": config["baseline_id"],
        "semantic_identity": native_receipt,
    }
    experiment_contract_sha256 = experiment_identity.sha256_json(
        experiment_contract
    )
    return {
        "schema_version": 1,
        "artifact": BASELINE_ARTIFACT,
        "baseline_id": config["baseline_id"],
        "protocol": config["protocol"],
        "experiment_contract": experiment_contract,
        "experiment_contract_sha256": experiment_contract_sha256,
        "run_identity_sha256": native_receipt["run_semantic_sha256"],
        "semantic_identity": native_receipt,
        "execution_provenance": {
            "model_tree_sha256": train_manifest["model_tree_sha256"],
            "policy_sha256": sha256_file(policy_dir / "policy.json"),
            "protocol_ids_sha256": sha256_file(protocol_ids_file),
            "config_file_sha256": sha256_file(config_path),
            "policy_complete_sha256": sha256_file(policy_dir / "_COMPLETE.json"),
            "canonical_train_file_sha256": sha256_file(
                _canonical_input_path(canonical_dir, "train", source_role_manifest, config["protocol"])
            ),
            "canonical_valid_file_sha256": sha256_file(
                _canonical_input_path(canonical_dir, "valid", source_role_manifest, config["protocol"])
            ),
            "all_split_embedding_preparation_sha256": sha256_file(
                output_dir / "_EMBEDDINGS_COMPLETE.json"
            ),
            "train_embedding_manifest_sha256": sha256_file(train_manifest_path),
            "valid_embedding_manifest_sha256": sha256_file(valid_manifest_path),
            "encoder_runtime": {
                "torch": train_manifest["runtime"]["torch"],
                "transformers": train_manifest["runtime"]["transformers"],
            },
            "classifier_environment": _classifier_versions(),
            "implementation_sources": implementation_sources,
        },
        "test_opened": False,
    }


def _load_completed_evaluation_metrics(output_dir: Path) -> dict[str, Any]:
    complete_path = output_dir / "_COMPLETE.json"
    metrics_path = output_dir / "metrics.json"
    preds_path = output_dir / "preds.jsonl"
    for path in (complete_path, metrics_path, preds_path):
        if not path.is_file():
            raise FileNotFoundError(path)
    complete = _load_json(complete_path)
    metrics = _load_json(metrics_path)
    if complete.get("metrics_sha256") != sha256_file(metrics_path):
        raise ValueError("evaluation metrics checksum mismatch")
    if complete.get("preds_sha256") != sha256_file(preds_path):
        raise ValueError("evaluation predictions checksum mismatch")
    if not isinstance(metrics.get("metrics"), dict):
        raise ValueError("evaluation metrics payload malformed")
    return metrics


ALL_EMBEDDINGS_ARTIFACT = {
    "name": "function_sequence_all_split_embedding_preparation", "version": 1,
}
ALL_SPLITS = ("train", "valid", "test")


def _verify_prepared_embeddings(
    *,
    output_dir: Path,
    config: dict[str, Any],
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    source_role_manifest: Path | None,
    model_dir: Path,
) -> dict[str, Any]:
    """Verify one completed TRAIN/VALID/TEST cache without loading a GPU model.

    TEST code may be encoded before selection; TEST labels, scores, thresholds,
    and model selection remain inaccessible to the cache producer.
    """
    path = output_dir / "_EMBEDDINGS_COMPLETE.json"
    if not path.is_file():
        raise FileNotFoundError(
            f"complete three-split embedding preparation required: {path}"
        )
    receipt = _load_json(path)
    tree = model_identity.model_tree(model_dir)
    tree_sha = experiment_identity.sha256_json(tree)
    if (
        receipt.get("artifact") != ALL_EMBEDDINGS_ARTIFACT
        or receipt.get("baseline_id") != config["baseline_id"]
        or receipt.get("encoder") != config["encoder"]
        or receipt.get("cache") != config["cache"]
        or receipt.get("input") != config["input"]
        or receipt.get("model_tree_sha256") != tree_sha
        or receipt.get("test_labels_opened") is not False
        or not isinstance(receipt.get("pretrained_state_sha256"), str)
        or set(receipt.get("splits", {})) != set(ALL_SPLITS)
    ):
        raise ValueError("three-split embedding preparation contract mismatch")

    context = baseline_inputs.load_training_validation_context(
        training_policy_contract=config["training_policy_contract"],
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        valid_pairs_file=None,
        source_role_manifest=source_role_manifest,
    )
    test_context = baseline_inputs.load_test_scoring_context(
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
    )
    by_split = {
        "train": context["train_rows"],
        "valid": context["valid_rows"],
        "test": test_context["test_rows"],
    }
    for split, rows in by_split.items():
        ids = [str(row["id"]) for row in rows]
        target = _embedding_dir(output_dir, split)
        manifest = _load_embeddings(output_dir, split, ids)[1]
        identity = _load_json(target / "run_identity.json")
        if (
            receipt["splits"][split] != {
                "complete_sha256": sha256_file(target / "_COMPLETE.json"),
                "manifest_sha256": sha256_file(target / "manifest.json"),
            }
            or identity.get("encoder") != config["encoder"]
            or identity.get("cache") != config["cache"]
            or identity.get("input") != config["input"]
            or identity.get("model_tree_sha256") != tree_sha
            or identity.get("canonical_split_sha256") != sha256_file(
                _canonical_input_path(
                    canonical_dir, split, source_role_manifest, config["protocol"],
                )
            )
            or manifest.get("split") != split
            or manifest.get("rows") != len(ids)
        ):
            raise ValueError(f"three-split embedding preparation drift: {split}")
    return receipt


def prepare_embeddings(
    *,
    config_path: Path,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    source_role_manifest: Path | None,
    model_dir: Path,
    output_dir: Path,
    device: str,
    threads: int,
    config_validator: Any = validate_config,
    **_unused: Any,
) -> dict[str, Any]:
    """One frozen-encoder invocation for all three authorized split caches.

    Output is one sealed preparation receipt and three independently resumable
    split artifacts. TEST labels, candidate models and scoring are never read.
    """
    from pipeline.timing_ledger import artifact_attempt

    with output_lock(output_dir):
        if (output_dir / "_VALID_COMPLETE.json").exists():
            return _verify_prepared_embeddings(
                output_dir=output_dir, config=_load_json(config_path),
                canonical_dir=canonical_dir, protocol_ids_file=protocol_ids_file,
                policy_dir=policy_dir, source_role_manifest=source_role_manifest,
                model_dir=model_dir,
            )
        config = _load_json(config_path)
        config_validator(config)
        validate_classifier_environment(config)
        if (output_dir / "_EMBEDDINGS_COMPLETE.json").is_file():
            return _verify_prepared_embeddings(
                output_dir=output_dir, config=config,
                canonical_dir=canonical_dir, protocol_ids_file=protocol_ids_file,
                policy_dir=policy_dir, source_role_manifest=source_role_manifest,
                model_dir=model_dir,
            )
        context = baseline_inputs.load_training_validation_context(
            training_policy_contract=config["training_policy_contract"],
            canonical_dir=canonical_dir,
            protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir,
            valid_pairs_file=None,
            source_role_manifest=source_role_manifest,
        )
        test_context = baseline_inputs.load_test_scoring_context(
            canonical_dir=canonical_dir, protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir, source_role_manifest=source_role_manifest,
        )
        rows_by_split = {
            "train": context["train_rows"],
            "valid": context["valid_rows"],
            "test": test_context["test_rows"],
        }
        output_dir.mkdir(parents=True, exist_ok=True)
        with artifact_attempt(
            artifact="function_sequence_embedding_cache",
            output_dir=output_dir, device=device,
            details={
                "baseline_id": config["baseline_id"],
                "completed_splits": [],
                "newly_completed_splits": [],
            },
        ) as timing:
            runtime = sequence_runtime.load_encoder_runtime(
                config=config, model_dir=model_dir,
                device=device, threads=threads,
            )
            try:
                pretrained_sha = baseline_semantics.pretrained_tensor_state_digest(
                    runtime["model"].state_dict()
                )
                splits: dict[str, dict[str, str]] = {}
                for split in ALL_SPLITS:
                    rows = rows_by_split[split]
                    target = _embedding_dir(output_dir, split)
                    already_complete = (target / "_COMPLETE.json").is_file()
                    _build_embedding_artifact(
                        output_dir=output_dir,
                        split=split,
                        canonical_rows=rows,
                        canonical_split_path=_canonical_input_path(
                            canonical_dir, split, source_role_manifest, config["protocol"],
                        ),
                        config=config,
                        runtime=runtime,
                    )
                    splits[split] = {
                        "complete_sha256": sha256_file(target / "_COMPLETE.json"),
                        "manifest_sha256": sha256_file(target / "manifest.json"),
                    }
                    timing[
                        "completed_splits" if already_complete
                        else "newly_completed_splits"
                    ].append(split)
                receipt = {
                    "schema_version": 1,
                    "artifact": ALL_EMBEDDINGS_ARTIFACT,
                    "baseline_id": config["baseline_id"],
                    "encoder": config["encoder"],
                    "cache": config["cache"],
                    "input": config["input"],
                    "model_tree_sha256": runtime["model_tree_sha256"],
                    "pretrained_state_sha256": pretrained_sha,
                    "test_labels_opened": False,
                    "splits": splits,
                }
                atomic_write_bytes(
                    output_dir / "_EMBEDDINGS_COMPLETE.json",
                    pretty_json_bytes(receipt),
                )
                return receipt
            finally:
                sequence_runtime.release_encoder_runtime(runtime)


def train_and_validate(
    *,
    config_path: Path,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    model_dir: Path,
    output_dir: Path,
    device: str,
    threads: int,
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
    config_validator: Any = validate_config,
    source_role_manifest: Path | None = None,
    seed: int = 0,
) -> dict[str, Any]:
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be nonnegative")
    with output_lock(output_dir):
        if (output_dir / "_VALID_COMPLETE.json").exists():
            raise FileExistsError(f"VALID selection already complete: {output_dir}")
        if (output_dir / "_COMPLETE.json").exists():
            raise FileExistsError(f"baseline already complete: {output_dir}")

        config = _load_json(config_path)
        config_validator(config)
        validate_classifier_environment(config)
        context = baseline_inputs.load_training_validation_context(
            training_policy_contract=config["training_policy_contract"],
            canonical_dir=canonical_dir,
            protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir,
            valid_pairs_file=valid_pairs_file,
            source_role_manifest=source_role_manifest,
        )
        if config["protocol"] != context["policy"]["protocol"]["name"]:
            raise ValueError("linear-probe protocol/policy mismatch")
        train_rows = context["train_rows"]
        valid_rows = context["valid_rows"]
        if not train_rows or not valid_rows:
            raise ValueError("prepare requires non-empty TRAIN and VALID")
        valid_ids = [str(row["id"]) for row in valid_rows]

        output_dir.mkdir(parents=True, exist_ok=True)
        # Cache preparation is an explicit, separately timed GPU stage.
        # The linear probe never loads UniXcoder or creates missing embeddings.
        prepared = _verify_prepared_embeddings(
            output_dir=output_dir, config=config,
            canonical_dir=canonical_dir, protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir, source_role_manifest=source_role_manifest,
            model_dir=model_dir,
        )
        pretrained_state_sha256 = prepared["pretrained_state_sha256"]

        train_ids = [str(row["id"]) for row in train_rows]
        train_embeddings, _ = _load_embeddings(output_dir, "train", train_ids)
        valid_embeddings, _ = _load_embeddings(output_dir, "valid", valid_ids)
        x_train = np.asarray(train_embeddings, dtype=np.float64)
        x_valid = np.asarray(valid_embeddings, dtype=np.float64)
        y_train = np.asarray([int(row["label"]) for row in train_rows], dtype=np.int64)

        registration_core = _registration_core(
            config_path=config_path,
            canonical_dir=canonical_dir,
            protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir,
            output_dir=output_dir,
            config=config,
            train_rows=train_rows,
            valid_rows=valid_rows,
            baseline_source=baseline_source,
            baseline_implementation=baseline_implementation,
            source_role_manifest=source_role_manifest,
            pretrained_state_sha256=pretrained_state_sha256,
            seed=seed,
            native_values_sha256=baseline_semantics.dense_embeddings_digest(
                rows={"train": train_ids, "valid": valid_ids},
                matrices={"train": train_embeddings, "valid": valid_embeddings},
            ),
        )
        run_identity_sha256 = str(registration_core["run_identity_sha256"])
        registration = {
            **registration_core,
            "identity_sha256": run_identity_sha256,
            "candidate_count": len(_candidate_specs(config)),
            "valid_pairs_sha256": (
                sha256_file(valid_pairs_file) if valid_pairs_file is not None else None
            ),
        }
        registration_path = output_dir / "registration.json"
        registration_bytes = pretty_json_bytes(registration)
        if registration_path.exists():
            if registration_path.read_bytes() != registration_bytes:
                raise ValueError(
                    "partial baseline registration mismatch; use a fresh output directory"
                )
        else:
            atomic_write_bytes(registration_path, registration_bytes)

        train_embedding_manifest_sha = sha256_file(
            _embedding_dir(output_dir, "train") / "manifest.json"
        )
        candidate_score_dirs: list[tuple[str, Path]] = []
        candidate_records: list[dict[str, Any]] = []
        for spec in _candidate_specs(config):
            candidate_id = str(spec["candidate_id"])
            target_model_dir = _model_dir(output_dir, candidate_id)
            model = None

            if (target_model_dir / "_COMPLETE.json").is_file():
                coef, intercept, loaded_manifest, checkpoint_sha = _load_model_artifact(
                    output_dir, candidate_id
                )
                if loaded_manifest.get("run_identity_sha256") != run_identity_sha256:
                    raise ValueError(f"{candidate_id}: model/run identity mismatch")
                if loaded_manifest.get(
                    "train_embedding_manifest_sha256"
                ) != train_embedding_manifest_sha:
                    raise ValueError(
                        f"{candidate_id}: model/TRAIN embedding identity mismatch"
                    )
                if (
                    int(loaded_manifest.get("config_order", -1))
                    != int(spec["config_order"])
                    or float(loaded_manifest.get("C"))
                    != float(spec["C"])
                    or loaded_manifest.get("class_weight") != spec["class_weight"]
                ):
                    raise ValueError(f"{candidate_id}: model candidate contract mismatch")
            else:
                if target_model_dir.exists():
                    raise ValueError(
                        f"{candidate_id}: incomplete/corrupt model artifact exists"
                    )
                model = LogisticRegression(
                    **_classifier_kwargs(config, spec)
                )
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always", ConvergenceWarning)
                    measure("train", model.fit, x_train, y_train)
                if any(
                    issubclass(w.category, ConvergenceWarning) for w in caught
                ):
                    raise RuntimeError(
                        f"{candidate_id}: logistic regression did not converge"
                    )
                _, checkpoint_sha = _write_model_artifact(
                    output_dir=output_dir,
                    spec=spec,
                    model=model,
                    run_identity_sha256=run_identity_sha256,
                    train_embedding_manifest_sha256=train_embedding_manifest_sha,
                    config=config,
                )
                coef, intercept, loaded_manifest, loaded_sha = _load_model_artifact(
                    output_dir, candidate_id
                )
                if loaded_sha != checkpoint_sha:
                    raise RuntimeError("saved-model checkpoint hash changed on reload")

            valid_scores = measure(
                "validation", _score_linear, x_valid, coef, intercept,
            )
            if model is not None:
                sklearn_scores = np.asarray(
                    model.decision_function(x_valid), dtype=np.float64
                ).reshape(-1)
                if not np.allclose(
                    valid_scores, sklearn_scores, rtol=0.0, atol=1e-12
                ):
                    raise RuntimeError(f"{candidate_id}: frozen scorer mismatch")

            score_dir = output_dir / "scores" / "valid" / candidate_id
            expected_score_metadata = _score_metadata(
                config=config,
                run_identity_sha256=run_identity_sha256,
                checkpoint_sha256=checkpoint_sha,
                split="valid",
                config_order=int(spec["config_order"]),
                expected_ids_file=policy_dir / "valid.ids",
                protocol_ids_file=protocol_ids_file,
                candidate_id=candidate_id,
                seed=seed,
            )
            score_map = {
                sample_id: float(score)
                for sample_id, score in zip(
                    sorted(valid_ids), valid_scores.tolist()
                )
            }
            if (score_dir / "_COMPLETE.json").is_file():
                saved_scores, score_manifest = load_score_artifact(
                    score_dir,
                    expected_ids=sorted(valid_ids),
                )
                for key in (
                    "run_identity_sha256",
                    "checkpoint_sha256",
                    "config_order",
                ):
                    if score_manifest.get(key) != expected_score_metadata[key]:
                        raise ValueError(
                            f"{candidate_id}: VALID score metadata mismatch for {key}"
                        )
                if score_manifest.get("producer") != expected_score_metadata["producer"]:
                    raise ValueError(
                        f"{candidate_id}: VALID score producer metadata mismatch"
                    )
                saved = np.asarray(
                    [saved_scores[sample_id] for sample_id in sorted(valid_ids)],
                    dtype=np.float64,
                )
                if not np.allclose(saved, valid_scores, rtol=0.0, atol=1e-12):
                    raise ValueError(
                        f"{candidate_id}: resumed VALID scores differ from frozen model"
                    )
            else:
                if score_dir.exists():
                    shutil.rmtree(score_dir)
                write_score_artifact(
                    score_dir,
                    scores=score_map,
                    expected_ids=sorted(valid_ids),
                    metadata=expected_score_metadata,
                )

            candidate_score_dirs.append((candidate_id, score_dir))
            candidate_records.append(
                {
                    **spec,
                    "checkpoint_sha256": checkpoint_sha,
                    "model_manifest_sha256": sha256_file(
                        target_model_dir / "model.json"
                    ),
                    "valid_score_manifest_sha256": sha256_file(
                        score_dir / "manifest.json"
                    ),
                    "n_iter": int(loaded_manifest["n_iter"]),
                }
            )

        candidates_path = output_dir / "candidates.json"
        candidates_bytes = pretty_json_bytes(candidate_records)
        if candidates_path.exists():
            if candidates_path.read_bytes() != candidates_bytes:
                raise ValueError(
                    "resumed candidate registry differs from completed candidates"
                )
        else:
            atomic_write_bytes(candidates_path, candidates_bytes)

        selection_dir = output_dir / "selection"
        if (selection_dir / "_COMPLETE.json").is_file():
            selection = load_selection_artifact(selection_dir)
        else:
            if selection_dir.exists():
                shutil.rmtree(selection_dir)
            selection = measure(
                "validation", select_on_validation,
                candidates=candidate_score_dirs,
                expected_ids_file=policy_dir / "valid.ids",
                labels_jsonl=policy_dir / "valid.labels.jsonl",
                pairs_jsonl=valid_pairs_file,
                output_dir=selection_dir,
            )
        selected_id = str(selection["selected_checkpoint"]["candidate_id"])
        selected_record = next(
            row for row in candidate_records if row["candidate_id"] == selected_id
        )
        if (
            str(selection["selected_checkpoint"]["checkpoint_sha256"])
            != str(selected_record["checkpoint_sha256"])
        ):
            raise ValueError("resumed selection/checkpoint mismatch")
        valid_complete = {
            "schema_version": 1,
            "artifact": VALID_COMPLETE,
            "baseline_id": config["baseline_id"],
            "run_identity_sha256": run_identity_sha256,
            "registration_sha256": sha256_file(registration_path),
            "candidates_sha256": sha256_file(candidates_path),
            "selection_sha256": sha256_file(selection_dir / "selection.json"),
            "selected_candidate_id": selected_id,
            "selected_checkpoint_sha256": selection["selected_checkpoint"]["checkpoint_sha256"],
            "selected_config": {
                "C": selected_record["C"],
                "class_weight": selected_record["class_weight"],
                "config_order": selected_record["config_order"],
            },
            "test_opened": False,
        }
        atomic_write_bytes(
            output_dir / "_VALID_COMPLETE.json",
            pretty_json_bytes(valid_complete),
        )
        return valid_complete


def export_test_scores(
    *,
    config_path: Path,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    test_pairs_file: Path,
    model_dir: Path,
    output_dir: Path,
    device: str,
    threads: int,
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
    config_validator: Any = validate_config,
    score_only: bool = False,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    # Retain the signature for existing wrappers, but fail before I/O.
    if not score_only:
        raise ValueError("labeled TEST evaluation is forbidden; use score-only export")
    with output_lock(output_dir):
        if (output_dir / "_COMPLETE.json").exists():
            raise FileExistsError(f"completed historical baseline artifact: {output_dir}")
        valid_complete_path = output_dir / "_VALID_COMPLETE.json"
        if not valid_complete_path.is_file():
            raise FileNotFoundError("evaluate-test requires completed VALID selection")
        valid_complete = _load_json(valid_complete_path)
        if valid_complete.get("artifact") != VALID_COMPLETE:
            raise ValueError("VALID completion artifact mismatch")

        registration_path = output_dir / "registration.json"
        registration = _load_json(registration_path)
        if valid_complete.get("registration_sha256") != sha256_file(registration_path):
            raise ValueError("registration checksum changed after VALID selection")
        if registration.get("test_opened") is not False:
            raise ValueError("registration must describe unopened TEST state")

        config = _load_json(config_path)
        config_validator(config)
        validate_classifier_environment(config)
        if registration.get("protocol") != config["protocol"]:
            raise ValueError("linear-probe score protocol/registration drift")
        baseline_inputs.dataset_for_protocol(
            config["protocol"],
            source_role_manifest=source_role_manifest,
            policy=_load_json(policy_dir / "policy.json"),
        )
        provenance_record = registration.get("execution_provenance")
        contract = registration.get("experiment_contract")
        if not isinstance(provenance_record, dict) or not isinstance(contract, dict):
            raise ValueError("registration contract/provenance is malformed")
        # Score-only freshness comes from semantic inputs, not the old
        # config/policy serialization. Verify current policy integrity and
        # exact TRAIN/VALID rows below; exact training uses the pinned physical
        # execution provenance when resuming or building native caches.
        current_policy = _load_json(policy_dir / "policy.json")
        current_complete = _load_json(policy_dir / "_COMPLETE.json")
        if (
            current_complete.get("policy_sha256")
            != sha256_file(policy_dir / "policy.json")
            or current_policy.get("protocol", {}).get("ids_sha256")
            != sha256_file(protocol_ids_file)
        ):
            raise ValueError("current baseline policy physical integrity drift")
        # Score-only freshness is semantic, never tied to old physical
        # implementation source hashes.
        if registration.get("experiment_contract_sha256") != experiment_identity.sha256_json(
            contract
        ):
            raise ValueError("experiment contract checksum mismatch")
        semantic_receipt = registration.get("semantic_identity")
        if not isinstance(semantic_receipt, dict) or (
            registration.get("run_identity_sha256")
            != semantic_receipt.get("run_semantic_sha256")
            or contract.get("semantic_identity") != semantic_receipt
        ):
            raise ValueError("linear-probe semantic registration mismatch")

        training_context = baseline_inputs.load_training_validation_context(
            training_policy_contract=config["training_policy_contract"],
            canonical_dir=canonical_dir,
            protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir,
            valid_pairs_file=None,
            source_role_manifest=source_role_manifest,
        )
        train_rows = training_context["train_rows"]
        valid_rows = training_context["valid_rows"]
        train_ids = [row["id"] for row in train_rows]
        valid_ids = [row["id"] for row in valid_rows]
        train_embeddings, _ = _load_embeddings(output_dir, "train", train_ids)
        valid_embeddings, _ = _load_embeddings(output_dir, "valid", valid_ids)
        expected_rows_sha = baseline_semantics.training_rows_digest(
            dataset=baseline_inputs.dataset_for_protocol(
                config["protocol"], source_role_manifest=source_role_manifest,
            ),
            protocol=config["protocol"],
            rows={"train": train_rows, "valid": valid_rows},
        )
        expected_native_sha = baseline_semantics.dense_embeddings_digest(
            rows={"train": train_ids, "valid": valid_ids},
            matrices={"train": train_embeddings, "valid": valid_embeddings},
        )

        # TEST embeddings already exist from the one-time, label-blind cache
        # preparation. No GPU model load or encoding belongs in TEST scoring.
        prepared = _verify_prepared_embeddings(
            output_dir=output_dir, config=config,
            canonical_dir=canonical_dir, protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir, source_role_manifest=source_role_manifest,
            model_dir=model_dir,
        )
        baseline_semantics.verify_semantic_run(
            semantic_receipt,
            config=config,
            protocol=config["protocol"],
            expected_rows_sha256=expected_rows_sha,
            expected_native_sha256=expected_native_sha,
            expected_pretrained_sha256=prepared["pretrained_state_sha256"],
        )
        if (
            provenance_record.get("all_split_embedding_preparation_sha256")
            != sha256_file(output_dir / "_EMBEDDINGS_COMPLETE.json")
        ):
            raise ValueError("scoring/embedding preparation receipt mismatch")
        test_context = baseline_inputs.load_test_scoring_context(
            canonical_dir=canonical_dir,
            protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir,
            source_role_manifest=source_role_manifest,
        )
        test_ids = test_context["test_ids"]
        test_manifest = _load_embeddings(output_dir, "test", test_ids)[1]
        selection = load_selection_artifact(output_dir / "selection")
        selected = selection["selected_checkpoint"]
        candidate_id = str(selected["candidate_id"])
        coef, intercept, model_manifest, checkpoint_sha = _load_model_artifact(
            output_dir, candidate_id
        )
        if checkpoint_sha != str(selected["checkpoint_sha256"]):
            raise ValueError("selected checkpoint/model artifact mismatch")
        if model_manifest.get("run_identity_sha256") != registration.get("identity_sha256"):
            raise ValueError("selected model/run identity mismatch")

        test_embeddings, _ = _load_embeddings(output_dir, "test", test_ids)
        scores = _score_linear(test_embeddings, coef, intercept)
        test_score_dir = output_dir / "scores" / "test" / "selected"
        expected_score_metadata = _score_metadata(
            config=config,
            run_identity_sha256=str(registration["identity_sha256"]),
            checkpoint_sha256=checkpoint_sha,
            split="test",
            config_order=int(model_manifest["config_order"]),
            expected_ids_file=policy_dir / "test.ids",
            protocol_ids_file=protocol_ids_file,
            candidate_id=candidate_id,
            seed=int(registration["semantic_identity"]["master_seed"]),
        )
        score_map = {
            sample_id: float(score)
            for sample_id, score in zip(sorted(test_ids), scores.tolist())
        }
        if (test_score_dir / "_COMPLETE.json").is_file():
            saved_scores, score_manifest = load_score_artifact(
                test_score_dir,
                expected_ids=sorted(test_ids),
            )
            for key in (
                "run_identity_sha256",
                "checkpoint_sha256",
                "config_order",
            ):
                if score_manifest.get(key) != expected_score_metadata[key]:
                    raise ValueError(
                        f"resumed TEST score metadata mismatch for {key}"
                    )
            if score_manifest.get("producer") != expected_score_metadata["producer"]:
                raise ValueError("resumed TEST score producer metadata mismatch")
            saved = np.asarray(
                [saved_scores[sample_id] for sample_id in sorted(test_ids)],
                dtype=np.float64,
            )
            if not np.allclose(saved, scores, rtol=0.0, atol=1e-12):
                raise ValueError(
                    "resumed TEST scores differ from selected frozen model"
                )
        else:
            if test_score_dir.exists():
                raise ValueError("partial score-only TEST directory")
            write_score_artifact(
                test_score_dir,
                scores=score_map,
                expected_ids=sorted(test_ids),
                metadata=expected_score_metadata,
            )

        receipt = {
            "schema_version": 1,
            "artifact": {"name": "baseline_test_score_export", "version": 1},
            "baseline_id": config["baseline_id"],
            "run_identity_sha256": registration["identity_sha256"],
            "checkpoint_sha256": checkpoint_sha,
            "selection_sha256": sha256_file(
                output_dir / "selection" / "selection.json"
            ),
            "scores_manifest_sha256": sha256_file(
                test_score_dir / "manifest.json"
            ),
            "test_metrics_computed": False,
        }
        marker = output_dir / "_TEST_SCORES_COMPLETE.json"
        if marker.is_file():
            if _load_json(marker) != receipt:
                raise ValueError("completed linear-probe score receipt drift")
        else:
            atomic_write_bytes(marker, pretty_json_bytes(receipt))
        return receipt


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Frozen function-sequence encoder + deterministic linear probe"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", type=Path, required=True)
    common.add_argument("--canonical-dir", type=Path, required=True)
    common.add_argument("--protocol-ids-file", type=Path, required=True)
    common.add_argument("--policy-dir", type=Path, required=True)
    common.add_argument("--source-role-manifest", type=Path)
    common.add_argument("--model-dir", type=Path, required=True)
    common.add_argument("--output-dir", type=Path, required=True)
    common.add_argument("--device", choices=("cpu", "cuda"), default="cuda")
    common.add_argument("--threads", type=int, default=8)

    subparsers.add_parser("prepare-embeddings", parents=[common])
    prepare_parser = subparsers.add_parser("train-and-validate", parents=[common])
    prepare_parser.add_argument("--valid-pairs-file", type=Path)
    prepare_parser.add_argument("--seed", type=int, default=0)
    run_parser = subparsers.add_parser("run-seed", parents=[common])
    run_parser.add_argument("--valid-pairs-file", type=Path)
    run_parser.add_argument("--seed", type=int, required=True)
    subparsers.add_parser("score-test", parents=[common])
    return parser


def main(
    *,
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
    config_validator: Any = validate_config,
) -> None:
    from pipeline.timing_ledger import measure

    args = _build_parser().parse_args()
    kwargs = {
        "config_path": args.config.resolve(),
        "canonical_dir": args.canonical_dir.resolve(),
        "protocol_ids_file": args.protocol_ids_file.resolve(),
        "policy_dir": args.policy_dir.resolve(),
        "source_role_manifest": args.source_role_manifest,
        "model_dir": args.model_dir.resolve(),
        "output_dir": args.output_dir.resolve(),
        "device": args.device,
        "threads": int(args.threads),
        "baseline_source": baseline_source,
        "baseline_implementation": baseline_implementation,
        "config_validator": config_validator,
    }
    if args.command == "prepare-embeddings":
        result = prepare_embeddings(**kwargs)
    elif args.command == "train-and-validate":
        result = train_and_validate(
            **kwargs,
            valid_pairs_file=(args.valid_pairs_file.resolve() if args.valid_pairs_file else None),
            seed=int(args.seed),
        )
    elif args.command == "run-seed":
        output_dir = args.output_dir.resolve()
        if output_dir.name != f"seed-{args.seed}":
            raise ValueError("run output must be named seed-<SEED>")
        if not (output_dir / "_VALID_COMPLETE.json").is_file():
            train_and_validate(
                **kwargs,
                valid_pairs_file=(args.valid_pairs_file.resolve() if args.valid_pairs_file else None),
                seed=int(args.seed),
            )
        result = measure('test_scoring', export_test_scores,
            **kwargs,
            test_pairs_file=Path("TEST_PAIR_LABELS_FORBIDDEN_IN_SCORE_EXPORT"),
            score_only=True,
        )
    else:
        result = measure('test_scoring', export_test_scores,
            **kwargs,
            test_pairs_file=Path("TEST_PAIR_LABELS_FORBIDDEN_IN_SCORE_EXPORT"),
            score_only=True,
        )
    print(json.dumps(result, sort_keys=True))
