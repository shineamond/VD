from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

import numpy as np

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.output_lock import output_lock
from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file
from pipeline.evaluation.artifacts import (
    canonical_ids_sha256,
    load_expected_ids,
    load_labels_jsonl,
    load_pairs_jsonl,
    load_score_artifact,
    validate_labels_coverage,
    validate_pair_coverage,
)
from pipeline.evaluation.selection import (
    CHECKPOINT_COMPARISON_EPSILON,
    build_validation_selection,
    checkpoint_candidate_summary,
    select_checkpoint,
)


SELECTION_ARTIFACT = {"name": "evaluation_selection", "version": 1}
SCHEMA_VERSION = 1


def _parse_candidates(values: list[str]) -> list[tuple[str, Path]]:
    result: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for value in values:
        if "=" not in value:
            raise ValueError("--candidate must be NAME=SCORES_DIR")
        name, raw_path = value.split("=", 1)
        name = name.strip()
        if not name or name in seen:
            raise ValueError(f"invalid/duplicate candidate name: {name}")
        seen.add(name)
        result.append((name, Path(raw_path)))
    if not result:
        raise ValueError("at least one --candidate is required")
    return result


def _select_on_validation_unlocked(
    *,
    candidates: list[tuple[str, Path]],
    expected_ids_file: Path,
    labels_jsonl: Path,
    output_dir: Path,
    pairs_jsonl: Path | None = None,
    comparison_epsilon: float = CHECKPOINT_COMPARISON_EPSILON,
) -> dict[str, Any]:
    expected_ids = load_expected_ids(expected_ids_file)
    labels_by_id = load_labels_jsonl(labels_jsonl)
    validate_labels_coverage(labels_by_id, expected_ids)
    pairs = load_pairs_jsonl(pairs_jsonl) if pairs_jsonl is not None else []
    if pairs:
        validate_pair_coverage(pairs, expected_ids)

    y = np.asarray([labels_by_id[sample_id] for sample_id in expected_ids], dtype=np.int64)
    summaries: list[dict[str, Any]] = []
    loaded: dict[str, tuple[dict[str, float], dict[str, Any], Path]] = {}
    candidate_protocol: str | None = None
    for candidate_id, score_dir in candidates:
        scores, manifest = load_score_artifact(
            score_dir,
            expected_ids=expected_ids,
        )
        if str(manifest["split"]) != "valid":
            raise ValueError(f"{candidate_id}: validation selection requires split=valid")
        protocol = str(manifest["protocol"])
        if candidate_protocol is None:
            candidate_protocol = protocol
        elif protocol != candidate_protocol:
            raise ValueError("validation candidates belong to different protocols")
        score_by_id = {sample_id: scores[sample_id] for sample_id in expected_ids}
        s = np.asarray([score_by_id[sample_id] for sample_id in expected_ids], dtype=np.float64)
        summary = checkpoint_candidate_summary(
            labels=y,
            scores=s,
            score_by_id=score_by_id,
            pairs=pairs,
            epoch=int(manifest["checkpoint_epoch"]),
            optimizer_step=int(manifest["checkpoint_optimizer_step"]),
            config_order=int(manifest["config_order"]),
            checkpoint_sha256=str(manifest["checkpoint_sha256"]),
            candidate_id=candidate_id,
        )
        summary["score_artifact_manifest_sha256"] = sha256_file(
            score_dir / "manifest.json"
        )
        summary["scores_sha256"] = sha256_file(score_dir / "scores.jsonl")
        summaries.append(summary)
        loaded[candidate_id] = (score_by_id, manifest, score_dir)

    selected = select_checkpoint(
        summaries,
        comparison_epsilon=comparison_epsilon,
        paired_validation=bool(pairs),
    )
    score_by_id, selected_manifest, selected_dir = loaded[selected["candidate_id"]]
    s = np.asarray(
        [score_by_id[sample_id] for sample_id in expected_ids],
        dtype=np.float64,
    )
    thresholds = build_validation_selection(labels=y, scores=s)

    selection = {
        "schema_version": SCHEMA_VERSION,
        "artifact": SELECTION_ARTIFACT,
        "selection_policy_version": 1,
        "protocol": selected_manifest["protocol"],
        "producer": {
            "name": "validation_selector",
            "version": 1,
            "selector_source_sha256": sha256_file(Path(__file__).resolve()),
            "metric_source_sha256": sha256_file(
                Path(__file__).with_name("downstream_metrics.py")
            ),
            "selection_source_sha256": sha256_file(
                Path(__file__).with_name("selection.py")
            ),
        },
        "selection_split": "valid",
        "expected_ids_sha256": canonical_ids_sha256(expected_ids),
        "expected_ids_file_sha256": sha256_file(expected_ids_file),
        "labels_sha256": sha256_file(labels_jsonl),
        "pairs_sha256": sha256_file(pairs_jsonl) if pairs_jsonl is not None else None,
        "comparison_epsilon": float(comparison_epsilon),
        "candidate_count": len(summaries),
        "selected_checkpoint": selected,
        "classification_threshold": thresholds["classification_threshold"],
        "vd_s_operating_thresholds": thresholds["vd_s_operating_thresholds"],
        "validation_score_artifact": {
            "manifest_sha256": sha256_file(selected_dir / "manifest.json"),
            "scores_sha256": sha256_file(selected_dir / "scores.jsonl"),
            "run_identity_sha256": selected_manifest["run_identity_sha256"],
        },
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    complete_path = output_dir / "_COMPLETE.json"
    if complete_path.exists():
        raise FileExistsError(f"completed selection artifact exists: {output_dir}")
    selection_path = output_dir / "selection.json"
    candidates_path = output_dir / "candidates.json"
    atomic_write_bytes(selection_path, pretty_json_bytes(selection))
    atomic_write_bytes(candidates_path, pretty_json_bytes(summaries))
    complete = {
        "schema_version": SCHEMA_VERSION,
        "artifact": SELECTION_ARTIFACT,
        "selection_sha256": sha256_file(selection_path),
        "candidates_sha256": sha256_file(candidates_path),
    }
    atomic_write_bytes(complete_path, pretty_json_bytes(complete))
    return selection


def select_on_validation(
    *,
    candidates: list[tuple[str, Path]],
    expected_ids_file: Path,
    labels_jsonl: Path,
    output_dir: Path,
    pairs_jsonl: Path | None = None,
    comparison_epsilon: float = CHECKPOINT_COMPARISON_EPSILON,
) -> dict[str, Any]:
    with output_lock(output_dir):
        return _select_on_validation_unlocked(
            candidates=candidates,
            expected_ids_file=expected_ids_file,
            labels_jsonl=labels_jsonl,
            output_dir=output_dir,
            pairs_jsonl=pairs_jsonl,
            comparison_epsilon=comparison_epsilon,
        )


def load_selection_artifact(selection_dir: Path) -> dict[str, Any]:
    selection_path = selection_dir / "selection.json"
    candidates_path = selection_dir / "candidates.json"
    complete_path = selection_dir / "_COMPLETE.json"
    for path in (selection_path, candidates_path, complete_path):
        if not path.is_file():
            raise FileNotFoundError(path)
    selection = json.loads(selection_path.read_text())
    complete = json.loads(complete_path.read_text())
    if selection.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported selection schema_version")
    if selection.get("artifact") != SELECTION_ARTIFACT:
        raise ValueError("selection artifact identity mismatch")
    if complete.get("artifact") != SELECTION_ARTIFACT:
        raise ValueError("selection completion identity mismatch")
    if complete.get("selection_sha256") != sha256_file(selection_path):
        raise ValueError("selection checksum mismatch")
    if complete.get("candidates_sha256") != sha256_file(candidates_path):
        raise ValueError("selection candidates checksum mismatch")
    return selection


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--candidate",
        action="append",
        default=[],
        metavar="NAME=SCORES_DIR",
    )
    parser.add_argument("--expected-ids-file", type=Path, required=True)
    parser.add_argument("--labels-jsonl", type=Path, required=True)
    parser.add_argument("--pairs-jsonl", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--comparison-epsilon",
        type=float,
        default=CHECKPOINT_COMPARISON_EPSILON,
    )
    args = parser.parse_args()
    select_on_validation(
        candidates=_parse_candidates(args.candidate),
        expected_ids_file=args.expected_ids_file,
        labels_jsonl=args.labels_jsonl,
        pairs_jsonl=args.pairs_jsonl,
        output_dir=args.output_dir,
        comparison_epsilon=args.comparison_epsilon,
    )


if __name__ == "__main__":
    main()
