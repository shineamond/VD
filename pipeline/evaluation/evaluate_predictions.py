from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Mapping

import numpy as np

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.output_lock import output_lock
from pipeline.artifact_io import (
    atomic_write_bytes,
    pretty_json_bytes,
    sha256_file,
    write_jsonl,
)
from pipeline.evaluation.artifacts import (
    canonical_ids_sha256,
    load_expected_ids,
    load_labels_jsonl,
    load_pairs_jsonl,
    load_score_artifact,
    validate_labels_coverage,
    validate_pair_coverage,
)
from pipeline.evaluation.downstream_metrics import (
    classification_metrics,
    paired_metrics,
    threshold_free_metrics,
    threshold_prediction,
    top_k_metrics,
    vd_s_curve_metrics,
    evaluate_vd_s_frozen_threshold,
)
from pipeline.evaluation.select_on_validation import load_selection_artifact


EVALUATION_ARTIFACT = {"name": "canonical_evaluation", "version": 1}
SCHEMA_VERSION = 1


def _evaluate_predictions_unlocked(
    *,
    scores_dir: Path,
    selection_dir: Path,
    expected_ids_file: Path,
    labels_jsonl: Path | None,
    output_dir: Path,
    pairs_jsonl: Path | None = None,
    authorized_labels: Mapping[str, int] | None = None,
    labels_source_sha256: str | None = None,
) -> dict[str, Any]:
    expected_ids = load_expected_ids(expected_ids_file)
    if labels_jsonl is not None:
        if authorized_labels is not None or labels_source_sha256 is not None:
            raise ValueError("exactly one TEST label source is allowed")
        labels_by_id = load_labels_jsonl(labels_jsonl)
        label_sha256 = sha256_file(labels_jsonl)
    else:
        if authorized_labels is None or labels_source_sha256 is None:
            raise ValueError("authorized evaluator TEST label source required")
        if len(labels_source_sha256) != 64 or any(
            char not in "0123456789abcdef" for char in labels_source_sha256
        ):
            raise ValueError("invalid evaluator source SHA-256")
        labels_by_id = dict(authorized_labels)
        if any(
            not isinstance(sid, str) or not sid
            or type(label) is not int or label not in (0, 1)
            for sid, label in labels_by_id.items()
        ):
            raise ValueError("invalid evaluator-only TEST labels")
        # Scientific label identity binds approved (id, label) pairs, not
        # unrelated code/metadata bytes in the physical TEST canonical file.
        digest = hashlib.sha256()
        for sample_id in sorted(labels_by_id):
            encoded = (
                json.dumps(
                    {"id": sample_id, "label": labels_by_id[sample_id]},
                    sort_keys=True, separators=(",", ":"),
                ) + "\n"
            ).encode("utf-8")
            digest.update(encoded)
        label_sha256 = digest.hexdigest()
    validate_labels_coverage(labels_by_id, expected_ids)
    pairs = load_pairs_jsonl(pairs_jsonl) if pairs_jsonl is not None else []
    if pairs:
        validate_pair_coverage(pairs, expected_ids)

    scores_by_id, score_manifest = load_score_artifact(
        scores_dir,
        expected_ids=expected_ids,
    )
    selection = load_selection_artifact(selection_dir)

    if selection.get("selection_policy_version") != 1:
        raise ValueError("unsupported selection_policy_version")
    if selection.get("selection_split") != "valid":
        raise ValueError("frozen evaluator requires validation-selected artifact")
    if str(score_manifest["split"]) == "valid":
        raise ValueError(
            "frozen evaluator is for post-selection evaluation; "
            "validation selection must use select_on_validation.py"
        )
    if score_manifest["protocol"] != selection["protocol"]:
        raise ValueError("score/selection protocol mismatch")
    if (
        str(score_manifest["checkpoint_sha256"])
        != str(selection["selected_checkpoint"]["checkpoint_sha256"])
    ):
        raise ValueError("score artifact checkpoint does not match selection")
    ids = [str(sample_id) for sample_id in expected_ids]
    labels = np.asarray([labels_by_id[sample_id] for sample_id in ids], dtype=np.int64)
    scores = np.asarray([scores_by_id[sample_id] for sample_id in ids], dtype=np.float64)

    threshold = selection["classification_threshold"]
    predictions = threshold_prediction(scores, threshold)
    metrics: dict[str, Any] = {
        **threshold_free_metrics(labels, scores, require_two_classes=True),
        **classification_metrics(labels, scores, threshold),
        "top_k": top_k_metrics(ids, labels, scores),
        "vd_s_curve": vd_s_curve_metrics(labels, scores),
        "vd_s_valid_operating_point": {
            rate: evaluate_vd_s_frozen_threshold(
                labels,
                scores,
                operating,
            )
            for rate, operating in selection[
                "vd_s_operating_thresholds"
            ].items()
        },
    }
    metrics.update(
        paired_metrics(
            scores_by_id,
            pairs,
            threshold_selection=threshold,
        )
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    complete_path = output_dir / "_COMPLETE.json"
    if complete_path.exists():
        raise FileExistsError(f"completed evaluation artifact exists: {output_dir}")

    pred_rows = [
        {
            "id": sample_id,
            "label": int(label),
            "score": float(score),
            "pred": int(pred),
        }
        for sample_id, label, score, pred in zip(
            ids,
            labels.tolist(),
            scores.tolist(),
            predictions.tolist(),
        )
    ]
    pred_rows.sort(key=lambda row: row["id"])
    preds_path = output_dir / "preds.jsonl"
    _, preds_sha = write_jsonl(preds_path, pred_rows)

    metrics_payload = {
        "schema_version": SCHEMA_VERSION,
        "artifact": EVALUATION_ARTIFACT,
        "producer": {
            "name": "frozen_prediction_evaluator",
            "version": 1,
            "evaluator_source_sha256": sha256_file(Path(__file__).resolve()),
            "metric_source_sha256": sha256_file(
                Path(__file__).with_name("downstream_metrics.py")
            ),
        },
        "protocol": score_manifest["protocol"],
        "split": score_manifest["split"],
        "master_seed": int(score_manifest["master_seed"]),
        "score_semantics": score_manifest["score_semantics"],
        "expected_ids_sha256": canonical_ids_sha256(expected_ids),
        "expected_ids_file_sha256": sha256_file(expected_ids_file),
        "labels_sha256": label_sha256,
        "pairs_sha256": sha256_file(pairs_jsonl) if pairs_jsonl is not None else None,
        "score_manifest_sha256": sha256_file(scores_dir / "manifest.json"),
        "scores_sha256": sha256_file(scores_dir / "scores.jsonl"),
        "selection_sha256": sha256_file(selection_dir / "selection.json"),
        "selected_checkpoint_sha256": selection["selected_checkpoint"][
            "checkpoint_sha256"
        ],
        "classification_threshold_source": "validation_selection_artifact",
        "metrics": metrics,
    }
    if labels_source_sha256 is not None:
        # Execution provenance for the frozen canonical bytes, separate from
        # the semantic label projection digest used by metric inputs.
        metrics_payload["labels_source_sha256"] = labels_source_sha256
    metrics_path = output_dir / "metrics.json"
    atomic_write_bytes(metrics_path, pretty_json_bytes(metrics_payload))
    complete = {
        "schema_version": SCHEMA_VERSION,
        "artifact": EVALUATION_ARTIFACT,
        "preds_sha256": preds_sha,
        "metrics_sha256": sha256_file(metrics_path),
        "row_count": len(pred_rows),
    }
    atomic_write_bytes(complete_path, pretty_json_bytes(complete))
    return metrics_payload


def evaluate_predictions(
    *,
    scores_dir: Path,
    selection_dir: Path,
    expected_ids_file: Path,
    labels_jsonl: Path | None = None,
    output_dir: Path,
    pairs_jsonl: Path | None = None,
    authorized_labels: Mapping[str, int] | None = None,
    labels_source_sha256: str | None = None,
) -> dict[str, Any]:
    with output_lock(output_dir):
        return _evaluate_predictions_unlocked(
            scores_dir=scores_dir,
            selection_dir=selection_dir,
            expected_ids_file=expected_ids_file,
            labels_jsonl=labels_jsonl,
            output_dir=output_dir,
            pairs_jsonl=pairs_jsonl,
            authorized_labels=authorized_labels,
            labels_source_sha256=labels_source_sha256,
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scores-dir", type=Path, required=True)
    parser.add_argument("--selection-dir", type=Path, required=True)
    parser.add_argument("--expected-ids-file", type=Path, required=True)
    parser.add_argument("--labels-jsonl", type=Path, required=True)
    parser.add_argument("--pairs-jsonl", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    evaluate_predictions(
        scores_dir=args.scores_dir,
        selection_dir=args.selection_dir,
        expected_ids_file=args.expected_ids_file,
        labels_jsonl=args.labels_jsonl,
        pairs_jsonl=args.pairs_jsonl,
        output_dir=args.output_dir,
    )


if __name__ == "__main__":
    main()
