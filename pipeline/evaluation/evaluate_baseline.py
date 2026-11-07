"""CPU-only per-seed baseline TEST evaluation from frozen score receipts.

Never import a baseline trainer or create a TEST labels artifact. Only after
validating policy/role, per-seed VALID selection and TEST score completion may
the evaluator read authorized TEST truth from verified canonical sources.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

if __package__ in {None, ""}:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import sha256_file
from pipeline.baselines.supervised_protocol_view import (
    DIVERSEVUL_PROTOCOLS, PRIMEVUL_PROTOCOL,
)
from pipeline.evaluation.artifacts import load_expected_ids, load_score_artifact
from pipeline.evaluation.evaluate_predictions import (
    EVALUATION_ARTIFACT, evaluate_predictions,
)
from pipeline.evaluation.evaluate_stage import _authorized_test_labels
from pipeline.evaluation.select_on_validation import load_selection_artifact
from pipeline.model.freeze_source_training_policy import verify as verify_policy
from pipeline.model.source_role_membership import verify_source_role_artifact


SCORE_EXPORT = {"name": "baseline_test_score_export", "version": 1}
SUPPORTED_BASELINES = frozenset({
    "unixcoder_function_linear_probe_v5",
    "codebert_function_finetune_v5",
    "pdbert_function_finetune_v2",
    "deepdfa_controlled_v4",
    "maskgae_statement_graph_v3",
    "maskgae_statement_graph_v4",
})


def _json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected JSON object")
    return value


def _sha256_json(value: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"),
                   allow_nan=False).encode("utf-8")
    ).hexdigest()


def evaluate_baseline(
    *, config_path: Path, baseline_root: Path, seed: int,
    policy_dir: Path, source_role_manifest: Path, canonical_root: Path,
    valid_pairs_file: Path | None = None,
    test_pairs_file: Path | None = None,
) -> Path:
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be a nonnegative integer")
    config = _json(config_path)
    baseline_id = config.get("baseline_id")
    protocol = config.get("protocol")
    if baseline_id not in SUPPORTED_BASELINES:
        raise ValueError("approved baseline_id required")
    if protocol not in {PRIMEVUL_PROTOCOL} | DIVERSEVUL_PROTOCOLS:
        raise ValueError("explicit approved baseline protocol required")

    # No TEST canonical reading until every TRAIN/VALID/score boundary passes.
    verify_policy(policy_dir)
    policy = _json(policy_dir / "policy.json")
    role = verify_source_role_artifact(source_role_manifest)
    record = policy.get("protocol", {})
    if (
        role.role != "supervised_target"
        or role.protocol_id != protocol
        or record.get("name") != protocol
        or record.get("dataset") != role.dataset
        or record.get("source_role_identity_sha256") != role.identity_sha256
        or (role.dataset == "primevul") != (protocol == PRIMEVUL_PROTOCOL)
    ):
        raise ValueError("baseline source-role/training-policy authority mismatch")
    valid_ids = load_expected_ids(policy_dir / "valid.ids")
    test_ids = load_expected_ids(policy_dir / "test.ids")
    if (
        set(valid_ids) != role.require_ids("valid")
        or set(test_ids) != role.require_ids("test")
    ):
        raise ValueError("baseline VALID/TEST membership differs from frozen role")

    seed_dir = baseline_root / f"seed-{seed}"
    valid_complete = _json(seed_dir / "_VALID_COMPLETE.json")
    score_receipt = _json(seed_dir / "_TEST_SCORES_COMPLETE.json")
    selection_dir = seed_dir / "selection"
    selection = load_selection_artifact(selection_dir)
    score_dir = seed_dir / "scores" / "test" / "selected"
    _, test_score = load_score_artifact(score_dir, expected_ids=test_ids)
    selection_sha = sha256_file(selection_dir / "selection.json")
    score_manifest_sha = sha256_file(score_dir / "manifest.json")
    run_id = score_receipt.get("run_identity_sha256")
    checkpoint_sha = selection.get("selected_checkpoint", {}).get("checkpoint_sha256")
    if (
        score_receipt.get("artifact") != SCORE_EXPORT
        or score_receipt.get("baseline_id") != baseline_id
        or score_receipt.get("test_metrics_computed") is not False
        or (score_receipt.get("seed") is not None
            and score_receipt.get("seed") != seed)
        or valid_complete.get("test_opened") is not False
        or (valid_complete.get("baseline_id") is not None
            and valid_complete.get("baseline_id") != baseline_id)
        or (valid_complete.get("seed") is not None
            and valid_complete.get("seed") != seed)
        or valid_complete.get("selection_sha256") != selection_sha
        or valid_complete.get("selected_checkpoint_sha256") != checkpoint_sha
        or (valid_complete.get("run_identity_sha256") is not None
            and valid_complete.get("run_identity_sha256") != run_id)
        or score_receipt.get("selection_sha256") != selection_sha
        or score_receipt.get("scores_manifest_sha256") != score_manifest_sha
        or score_receipt.get("checkpoint_sha256") != checkpoint_sha
        or selection.get("selection_split") != "valid"
        or selection.get("protocol") != protocol
        or selection.get("expected_ids_file_sha256")
           != sha256_file(policy_dir / "valid.ids")
        or selection.get("labels_sha256")
           != sha256_file(policy_dir / "valid.labels.jsonl")
        or test_score.get("split") != "test"
        or test_score.get("protocol") != protocol
        or test_score.get("master_seed") != seed
        or test_score.get("run_identity_sha256") != run_id
        or test_score.get("checkpoint_sha256") != checkpoint_sha
        or test_score.get("expected_ids_file_sha256")
           != sha256_file(policy_dir / "test.ids")
        or test_score.get("pool_ids_file_sha256") != record.get("ids_sha256")
    ):
        raise ValueError("baseline frozen VALID/TEST/score receipt mismatch")

    # VALID selection must be based on the exact approved validation scores
    # and pair source. No re-selection or tuning using TEST metrics.
    if selection.get("pairs_sha256") != (
        sha256_file(valid_pairs_file) if valid_pairs_file is not None else None
    ):
        raise ValueError("baseline VALID pair authority mismatch")
    evidence = selection.get("validation_score_artifact", {})
    candidate = selection.get("selected_checkpoint", {})
    candidate_id = candidate.get("candidate_id")
    if (
        not isinstance(candidate_id, str)
        or candidate_id in {"", ".", ".."}
        or Path(candidate_id).name != candidate_id
    ):
        raise ValueError("safe selected candidate id required")
    valid_score_dir = seed_dir / "scores" / "valid" / candidate_id
    _, valid_score = load_score_artifact(
        valid_score_dir, expected_ids=valid_ids,
    )
    if (
        valid_score.get("split") != "valid"
        or valid_score.get("protocol") != protocol
        or valid_score.get("run_identity_sha256") != run_id
        or valid_score.get("checkpoint_sha256") != checkpoint_sha
        or valid_score.get("master_seed") != seed
        or valid_score.get("expected_ids_file_sha256")
           != sha256_file(policy_dir / "valid.ids")
        or valid_score.get("pool_ids_file_sha256") != record.get("ids_sha256")
        or evidence.get("run_identity_sha256") != run_id
        or evidence.get("manifest_sha256")
           != sha256_file(valid_score_dir / "manifest.json")
        or evidence.get("scores_sha256")
           != sha256_file(valid_score_dir / "scores.jsonl")
    ):
        raise ValueError("baseline VALID selection/score provenance mismatch")

    registration_file = seed_dir / "registration.json"
    if baseline_id in {"maskgae_statement_graph_v3", "maskgae_statement_graph_v4"}:
        registration_file = baseline_root / "registration.json"
        ssl_complete = _json(seed_dir / "_SSL_COMPLETE.json")
        if (
            ssl_complete.get("seed") != seed
            or ssl_complete.get("checkpoint_sha256")
               != valid_complete.get("ssl_checkpoint_sha256")
        ):
            raise ValueError("MaskGAE SSL->VALID parent checkpoint mismatch")
    registration = _json(registration_file)
    registration_id = registration.get(
        "run_identity_sha256", registration.get("identity_sha256")
    )
    if (
        registration.get("baseline_id") != baseline_id
        or registration.get("protocol") != protocol
        or (registration.get("seed") is not None
            and registration.get("seed") != seed)
        or (registration_id is not None and registration_id != run_id)
        or (valid_complete.get("registration_sha256") is not None
            and valid_complete["registration_sha256"]
                != sha256_file(registration_file))
        or (registration.get("policy_sha256") is not None
            and registration["policy_sha256"]
                != sha256_file(policy_dir / "policy.json"))
        or (registration.get("policy_complete_sha256") is not None
            and registration["policy_complete_sha256"]
                != sha256_file(policy_dir / "_COMPLETE.json"))
    ):
        raise ValueError("baseline registration/seed/run identity mismatch")

    best = seed_dir / "checkpoints" / "best.pt"
    if best.is_file() and sha256_file(best) != checkpoint_sha:
        raise ValueError("baseline selected checkpoint checksum mismatch")

    if test_pairs_file is not None and not test_pairs_file.is_file():
        raise FileNotFoundError(test_pairs_file)

    # Reuse the same authenticated PV/DV canonical TEST label reader as
    # evaluate_stage; no temporary labeled file is published.
    labels, canonical_sha = _authorized_test_labels(
        canonical_root=canonical_root, source_role_manifest=source_role_manifest,
        dataset=role.dataset, protocol=protocol, test_ids=set(test_ids),
    )
    if (
        score_receipt.get("test_canonical_sha256") is not None
        and score_receipt["test_canonical_sha256"] != canonical_sha
    ):
        raise ValueError("baseline TEST canonical source changed after scoring")

    eval_id = _sha256_json({
        "evaluator": EVALUATION_ARTIFACT,
        "baseline_id": baseline_id,
        "protocol": protocol,
        "seed": seed,
        "run_identity_sha256": run_id,
        "checkpoint_sha256": checkpoint_sha,
        "selection_sha256": selection_sha,
        "scores_manifest_sha256": score_manifest_sha,
        "test_pairs_sha256": (
            sha256_file(test_pairs_file) if test_pairs_file is not None else None
        ),
    })
    output_dir = baseline_root / "evaluation" / f"seed-{seed}" / eval_id
    evaluate_predictions(
        scores_dir=score_dir, selection_dir=selection_dir,
        expected_ids_file=policy_dir / "test.ids",
        authorized_labels=labels, labels_source_sha256=canonical_sha,
        pairs_jsonl=test_pairs_file, output_dir=output_dir,
    )
    return output_dir


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Authorize and evaluate one completed baseline seed on CPU"
    )
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--baseline-root", type=Path, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--policy-dir", type=Path, required=True)
    parser.add_argument("--source-role-manifest", type=Path, required=True)
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--valid-pairs-file", type=Path)
    parser.add_argument("--test-pairs-file", type=Path)
    args = parser.parse_args()
    print(evaluate_baseline(
        config_path=args.config, baseline_root=args.baseline_root,
        seed=args.seed, policy_dir=args.policy_dir,
        source_role_manifest=args.source_role_manifest,
        canonical_root=args.canonical_root,
        valid_pairs_file=args.valid_pairs_file,
        test_pairs_file=args.test_pairs_file,
    ))


if __name__ == "__main__":
    main()
