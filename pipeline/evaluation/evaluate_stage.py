"""CPU-only evaluation of a completed, independently scored DAG stage.

TEST labels are forbidden to training and scoring. This module opens them only
after role/policy/run/VALID selection/TEST score authorization succeeds.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import numpy as np

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.baselines.supervised_protocol_view import (
    DIVERSEVUL_PROTOCOLS, PRIMEVUL_PROTOCOL,
)
from pipeline.dedup.diversevul_dedup_common import (
    load_canonical_classification, validate_completed_artifact,
)
from pipeline.evaluation.artifacts import (
    load_expected_ids, load_labels_jsonl, load_score_artifact,
)
from pipeline.evaluation.evaluate_predictions import evaluate_predictions
from pipeline.evaluation.downstream_metrics import select_f1_threshold
from pipeline.evaluation.select_on_validation import (
    load_selection_artifact, select_on_validation,
)
from pipeline.model.experiment_registry import inspect_completed_run
from pipeline.model.freeze_source_training_policy import verify as verify_policy
from pipeline.model.primevul_merged_manifest import verify as verify_pv_merged
from pipeline.model.source_role_membership import verify_source_role_artifact


DV_TEST_SOURCES = {
    "DV_function_family_grouped_clean_v1": (
        "DV_family_test_v1.labels.jsonl",
        {"name": "diversevul_family_protocol_pools", "version": 2},
    ),
    "DV_benchmark_project_held_out_clean_v1": (
        "DV_project_test_v1.labels.jsonl",
        {"name": "diversevul_project_protocol_pools", "version": 2},
    ),
}


def _json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected object")
    return value


def _verified_inputs(
    *, run_dir: Path, policy_dir: Path, source_role_manifest: Path,
    valid_scores_dir: Path, test_scores_dir: Path,
) -> tuple[dict[str, Any], set[str], set[str], dict[str, int], str]:
    verify_policy(policy_dir)
    policy = _json(policy_dir / "policy.json")
    role = verify_source_role_artifact(source_role_manifest)
    supported = (
        role.protocol_id == PRIMEVUL_PROTOCOL if role.dataset == "primevul"
        else role.dataset == "diversevul" and role.protocol_id in DIVERSEVUL_PROTOCOLS
    )
    if not supported or role.role != "supervised_target":
        raise ValueError("unsupported supervised TEST source authority")
    record = policy.get("protocol", {})
    if (
        record.get("name") != role.protocol_id
        or record.get("dataset") != role.dataset
        or record.get("source_role_identity_sha256") != role.identity_sha256
    ):
        raise ValueError("source-role/training policy mismatch")
    valid_ids = set(load_expected_ids(policy_dir / "valid.ids"))
    test_ids = set(load_expected_ids(policy_dir / "test.ids"))
    valid_labels = load_labels_jsonl(policy_dir / "valid.labels.jsonl")
    if (
        valid_ids != role.require_ids("valid")
        or test_ids != role.require_ids("test")
        or valid_labels != role.labels["valid"]
    ):
        raise ValueError("source-role/policy VALID/TEST mismatch")

    run = inspect_completed_run(run_dir, kind="downstream")
    run_manifest = _json(run_dir / "run_manifest.json")
    inputs = run_manifest.get("inputs", {})
    if (
        inputs.get("downstream_training_policy_sha256")
        != sha256_file(policy_dir / "policy.json")
        or inputs.get("downstream_training_policy_complete_sha256")
        != sha256_file(policy_dir / "_COMPLETE.json")
    ):
        raise ValueError("stage run/training policy checksum mismatch")

    for split, score_dir, ids in (
        ("valid", valid_scores_dir, valid_ids),
        ("test", test_scores_dir, test_ids),
    ):
        _, score = load_score_artifact(score_dir, expected_ids=sorted(ids))
        if (
            score.get("split") != split
            or score.get("protocol") != role.protocol_id
            or score.get("run_identity_sha256") != run["identity_sha256"]
            or score.get("checkpoint_sha256") != run["checkpoint_sha256"]
            or score.get("master_seed") != run["seed"]
            or score.get("expected_ids_file_sha256")
            != sha256_file(policy_dir / f"{split}.ids")
            or score.get("pool_ids_file_sha256") != record.get("ids_sha256")
        ):
            raise ValueError(f"{split}: stage score/run/policy mismatch")
    return run, valid_ids, test_ids, valid_labels, role.dataset


def _selection(
    *, run: dict[str, Any], policy_dir: Path,
    valid_scores_dir: Path, selection_dir: Path,
    valid_pairs_file: Path | None,
) -> dict[str, Any]:
    # The stage trainer has already chosen its best checkpoint and threshold
    # on VALID. Re-scoring may corroborate those values, never reselect them.
    best = _json(run["run_dir"] / "_COMPLETE.json").get("best_validation_state")
    if not isinstance(best, dict):
        raise ValueError("stage missing frozen VALID selection")
    ids = load_expected_ids(policy_dir / "valid.ids")
    labels = load_labels_jsonl(policy_dir / "valid.labels.jsonl")
    scores, _ = load_score_artifact(valid_scores_dir, expected_ids=ids)
    threshold = select_f1_threshold(
        np.asarray([labels[sid] for sid in ids], dtype=np.int64),
        np.asarray([scores[sid] for sid in ids], dtype=np.float64),
    )
    if threshold != best.get("classification_threshold"):
        raise ValueError("stage VALID threshold differs from frozen best state")
    if (selection_dir / "_COMPLETE.json").exists():
        selected = load_selection_artifact(selection_dir)
    else:
        if selection_dir.exists() and any(selection_dir.iterdir()):
            raise ValueError("incomplete selection artifact; refuse overwrite")
        selected = select_on_validation(
            candidates=[("stage-best", valid_scores_dir)],
            expected_ids_file=policy_dir / "valid.ids",
            labels_jsonl=policy_dir / "valid.labels.jsonl",
            pairs_jsonl=valid_pairs_file,
            output_dir=selection_dir,
        )
    evidence = selected.get("validation_score_artifact", {})
    candidate = selected.get("selected_checkpoint", {})
    if (
        selected.get("protocol") != run["protocol"]
        or selected.get("selection_split") != "valid"
        or candidate.get("checkpoint_sha256") != run["checkpoint_sha256"]
        or evidence.get("run_identity_sha256") != run["identity_sha256"]
        or evidence.get("manifest_sha256") != sha256_file(valid_scores_dir / "manifest.json")
        or evidence.get("scores_sha256") != sha256_file(valid_scores_dir / "scores.jsonl")
        or selected.get("expected_ids_file_sha256") != sha256_file(policy_dir / "valid.ids")
        or selected.get("labels_sha256") != sha256_file(policy_dir / "valid.labels.jsonl")
        or selected.get("pairs_sha256")
        != (sha256_file(valid_pairs_file) if valid_pairs_file else None)
    ):
        raise ValueError("VALID selection/stage input provenance mismatch")
    return selected


def _authorized_test_labels(
    *, canonical_root: Path, source_role_manifest: Path,
    dataset: str, protocol: str, test_ids: set[str],
) -> tuple[dict[str, int], str]:
    # Called only after completed run, policy, VALID selection, TEST scores.
    if dataset == "primevul":
        canonical, canonical_sha = verify_pv_merged(canonical_root)
    elif dataset == "diversevul":
        _, canonical, hashes = load_canonical_classification(canonical_root)
        canonical_sha = hashes["classification_sha256"]
    else:
        raise ValueError("unsupported canonical dataset")

    labels: dict[str, int] = {}
    for row in iter_jsonl(canonical):
        sid = row.get("id")
        if sid not in test_ids:
            continue
        if (
            not isinstance(sid, str) or sid in labels
            or row.get("dataset") != dataset
            or row.get("orig_split") != ("test" if dataset == "primevul" else None)
            or type(row.get("label")) is not int
            or row["label"] not in (0, 1)
        ):
            raise ValueError(f"{sid}: invalid authorized TEST canonical row")
        labels[sid] = row["label"]
    if set(labels) != test_ids:
        raise ValueError("incomplete canonical TEST label coverage")

    if dataset == "diversevul":
        filename, pool_artifact = DV_TEST_SOURCES[protocol]
        role = _json(source_role_manifest)
        source_record = role.get("source_complete", {})
        if not isinstance(source_record, dict) or set(source_record) != {"path", "sha256"}:
            raise ValueError("DV role source completion reference missing")
        pool_complete = (source_role_manifest.parent / source_record["path"]).resolve()
        if (
            pool_complete.name != "_COMPLETE.json"
            or sha256_file(pool_complete) != source_record["sha256"]
        ):
            raise ValueError("DV frozen pool completion mismatch")
        pool_dir = pool_complete.parent
        summary, _ = validate_completed_artifact(pool_dir, pool_artifact)
        if summary.get("protocol") != protocol:
            raise ValueError("DV frozen pool protocol mismatch")
        reference = pool_dir / filename
        frozen: dict[str, int] = {}
        for row in iter_jsonl(reference):
            sid = row.get("sample_id")
            value = row.get("label")
            if (
                not isinstance(sid, str) or not sid or sid in frozen
                or type(value) is not int or value not in (0, 1)
            ):
                raise ValueError("invalid frozen DV TEST label")
            frozen[sid] = value
        if frozen != labels:
            raise ValueError("DV frozen TEST labels differ from canonical")
    return labels, canonical_sha


def evaluate_stage(
    *, run_dir: Path, policy_dir: Path, source_role_manifest: Path,
    canonical_root: Path, valid_scores_dir: Path, test_scores_dir: Path,
    selection_dir: Path, output_dir: Path, valid_pairs_file: Path | None = None,
    test_pairs_file: Path | None = None,
) -> Path:
    run, _, test_ids, _, dataset = _verified_inputs(
        run_dir=run_dir, policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
        valid_scores_dir=valid_scores_dir, test_scores_dir=test_scores_dir,
    )
    run_manifest = _json(run_dir / "run_manifest.json")
    derived = run_manifest.get("derived_training_contract", {})
    if (
        not isinstance(derived, dict)
        or derived.get("valid_pairs_sha256")
        != (sha256_file(valid_pairs_file) if valid_pairs_file else None)
    ):
        raise ValueError("stage VALID pair source differs from training contract")
    policy = _json(policy_dir / "policy.json")
    run["protocol"] = policy["protocol"]["name"]
    _selection(
        run=run, policy_dir=policy_dir, valid_scores_dir=valid_scores_dir,
        selection_dir=selection_dir, valid_pairs_file=valid_pairs_file,
    )
    if test_pairs_file is not None and not test_pairs_file.is_file():
        raise FileNotFoundError(test_pairs_file)
    if (output_dir / "_COMPLETE.json").exists():
        raise FileExistsError(f"completed CPU evaluation exists: {output_dir}")
    labels, canonical_sha = _authorized_test_labels(
        canonical_root=canonical_root, source_role_manifest=source_role_manifest,
        dataset=dataset, protocol=run["protocol"], test_ids=test_ids,
    )
    evaluate_predictions(
        scores_dir=test_scores_dir, selection_dir=selection_dir,
        expected_ids_file=policy_dir / "test.ids",
        labels_jsonl=None, authorized_labels=labels,
        labels_source_sha256=canonical_sha, pairs_jsonl=test_pairs_file,
        output_dir=output_dir,
    )
    return output_dir


def main() -> None:
    parser = argparse.ArgumentParser(description="CPU-only PV/DV per-stage evaluation")
    for name in (
        "run-dir", "policy-dir", "source-role-manifest", "canonical-root",
        "valid-scores-dir", "test-scores-dir", "selection-dir", "output-dir",
    ):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--valid-pairs-file", type=Path)
    parser.add_argument("--test-pairs-file", type=Path)
    args = parser.parse_args()
    output_dir = evaluate_stage(**vars(args))
    print(f"Completed CPU stage evaluation: {output_dir}")


if __name__ == "__main__":
    main()
