"""PDBERT dual-score artifacts: canonical logits plus verified sigmoid sidecar.

The shared score schema remains unchanged. The canonical scores.jsonl contains
raw logits for official metrics; sigmoid_scores.jsonl is an auxiliary view.
"""

from __future__ import annotations

import math
from pathlib import Path

from pipeline.artifact_io import iter_jsonl, sha256_file, write_jsonl
from pipeline.evaluation.artifacts import (
    _write_score_artifact_unlocked,
    load_score_artifact,
)
from pipeline.output_lock import output_lock

SIGMOID_FILE = "sigmoid_scores.jsonl"
SCORE_FORMAT = "pdbert_logits_and_sigmoid_v1"


def _sigmoid(value):
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-value))
    exp_value = math.exp(value)
    return exp_value / (1.0 + exp_value)


def _validate_pair(sample_id, logit, sigmoid):
    if (
        type(logit) not in (int, float)
        or type(sigmoid) not in (int, float)
        or not math.isfinite(logit)
        or not math.isfinite(sigmoid)
        or not 0.0 <= sigmoid <= 1.0
        or not math.isclose(sigmoid, _sigmoid(logit), rel_tol=0.0, abs_tol=1e-6)
    ):
        raise ValueError(f"invalid logit/sigmoid score pair for {sample_id}")


def write_pdbert_scores(output_dir, *, logits, sigmoid_scores, expected_ids, metadata):
    """Commit a dual-score artifact only after both views are on disk."""
    expected = [str(sample_id) for sample_id in expected_ids]
    if len(expected) != len(set(expected)):
        raise ValueError("duplicate expected IDs")
    if set(logits) != set(expected) or set(sigmoid_scores) != set(expected):
        raise ValueError("logit/sigmoid coverage mismatch")
    for sample_id in expected:
        _validate_pair(sample_id, logits[sample_id], sigmoid_scores[sample_id])

    reserved = {
        "pdbert_score_format",
        "pdbert_primary_score",
        "pdbert_auxiliary_score",
        "sigmoid_scores_file",
        "sigmoid_scores_sha256",
    }
    if reserved & set(metadata):
        raise ValueError("PDBERT score manifest keys are reserved")
    # Use the same per-directory lock as the canonical score writer across
    # both files. _COMPLETE is published only after the sidecar and manifest.
    with output_lock(output_dir):
        if (output_dir / "_COMPLETE.json").exists():
            raise FileExistsError(f"completed score artifact exists: {output_dir}")
        sigmoid_path = output_dir / SIGMOID_FILE
        _, sigmoid_sha = write_jsonl(
            sigmoid_path,
            [
                {"id": sample_id, "sigmoid_score": float(sigmoid_scores[sample_id])}
                for sample_id in sorted(expected)
            ],
        )
        manifest_fields = {
            "pdbert_score_format": SCORE_FORMAT,
            "pdbert_primary_score": "logit",
            "pdbert_auxiliary_score": "sigmoid",
            "sigmoid_scores_file": SIGMOID_FILE,
            "sigmoid_scores_sha256": sigmoid_sha,
        }
        return _write_score_artifact_unlocked(
            output_dir,
            scores=logits,
            expected_ids=expected,
            metadata={**metadata, **manifest_fields},
        )


def load_pdbert_scores(artifact_dir, *, expected_ids=None):
    """Verify the primary logit score and the checksummed sigmoid sidecar."""
    logits, manifest = load_score_artifact(artifact_dir, expected_ids=expected_ids)
    if (
        manifest.get("pdbert_score_format") != SCORE_FORMAT
        or manifest.get("pdbert_primary_score") != "logit"
        or manifest.get("pdbert_auxiliary_score") != "sigmoid"
        or manifest.get("sigmoid_scores_file") != SIGMOID_FILE
    ):
        raise ValueError("PDBERT requires logits with a verified sigmoid score sidecar")
    sigmoid_path = Path(artifact_dir) / SIGMOID_FILE
    if sha256_file(sigmoid_path) != manifest.get("sigmoid_scores_sha256"):
        raise ValueError("PDBERT sigmoid score SHA mismatch")
    sigmoid_scores = {}
    previous_id = None
    for row in iter_jsonl(sigmoid_path):
        if set(row) != {"id", "sigmoid_score"}:
            raise ValueError("invalid sigmoid score row")
        sample_id = str(row["id"])
        if previous_id is not None and sample_id <= previous_id:
            raise ValueError("sigmoid score IDs must be strictly sorted")
        previous_id = sample_id
        if sample_id not in logits:
            raise ValueError("unexpected sigmoid score ID")
        _validate_pair(sample_id, logits[sample_id], row["sigmoid_score"])
        sigmoid_scores[sample_id] = float(row["sigmoid_score"])
    if set(sigmoid_scores) != set(logits):
        raise ValueError("PDBERT sigmoid score coverage mismatch")
    return logits, sigmoid_scores, manifest
