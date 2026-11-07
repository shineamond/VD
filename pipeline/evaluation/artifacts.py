from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from pipeline.output_lock import output_lock
from pipeline.artifact_io import (
    atomic_write_bytes,
    iter_jsonl,
    pretty_json_bytes,
    sha256_file,
    write_jsonl,
)


SCORE_ARTIFACT = {"name": "canonical_scores", "version": 2}
SCORE_SCHEMA_VERSION = 2
SCORE_SEMANTICS = "higher_is_more_vulnerable"


def canonical_ids_sha256(ids: Sequence[str]) -> str:
    values = [str(value) for value in ids]
    if len(values) != len(set(values)):
        raise ValueError("expected IDs contain duplicates")
    payload = "".join(f"{value}\n" for value in sorted(values)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def load_expected_ids(path: Path) -> list[str]:
    values = [line.rstrip("\n") for line in path.read_text().splitlines()]
    if any(not value for value in values):
        raise ValueError(f"{path}: expected-ID file contains empty ID")
    if len(values) != len(set(values)):
        raise ValueError(f"{path}: expected-ID file contains duplicates")
    return values


def load_labels_jsonl(path: Path) -> dict[str, int]:
    result: dict[str, int] = {}
    for row in iter_jsonl(path):
        if set(row) != {"id", "label"}:
            raise ValueError(f"{path}: label row must contain exactly id,label")
        sample_id = str(row["id"])
        label = row["label"]
        if sample_id in result:
            raise ValueError(f"{path}: duplicate label ID {sample_id}")
        if (
            not isinstance(label, int)
            or isinstance(label, bool)
            or label not in (0, 1)
        ):
            raise ValueError(f"{path}: label must be integer 0/1 for {sample_id}")
        result[sample_id] = int(label)
    return result


def load_pairs_jsonl(path: Path) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    seen: set[str] = set()
    for row in iter_jsonl(path):
        required = {"pair_id", "vulnerable_id", "patched_id"}
        if not required.issubset(row):
            raise ValueError(f"{path}: pair row missing required fields")
        pair_id = str(row["pair_id"])
        if pair_id in seen:
            raise ValueError(f"{path}: duplicate pair_id {pair_id}")
        seen.add(pair_id)
        vulnerable_id = str(row["vulnerable_id"])
        patched_id = str(row["patched_id"])
        if vulnerable_id == patched_id:
            raise ValueError(f"{path}: identical pair endpoints for {pair_id}")
        result.append(
            {
                "pair_id": pair_id,
                "vulnerable_id": vulnerable_id,
                "patched_id": patched_id,
            }
        )
    result.sort(key=lambda row: row["pair_id"])
    return result


def _validate_metadata(metadata: Mapping[str, Any]) -> None:
    required = {
        "protocol",
        "split",
        "run_identity_sha256",
        "checkpoint_sha256",
        "checkpoint_epoch",
        "checkpoint_optimizer_step",
        "config_order",
        "master_seed",
        "expected_ids_file_sha256",
        "pool_ids_file_sha256",
        "producer",
    }
    missing = sorted(required - set(metadata))
    if missing:
        raise ValueError(f"score metadata missing keys: {missing}")
    protocol = metadata["protocol"]
    split = metadata["split"]
    if not isinstance(protocol, str) or not protocol:
        raise ValueError("protocol must be a non-empty string")
    if not isinstance(split, str) or not split:
        raise ValueError("split must be a non-empty string")
    for key in (
        "run_identity_sha256",
        "checkpoint_sha256",
        "expected_ids_file_sha256",
        "pool_ids_file_sha256",
    ):
        value = str(metadata[key])
        if (
            len(value) != 64
            or any(ch not in "0123456789abcdef" for ch in value.lower())
        ):
            raise ValueError(f"{key} must be 64-character SHA-256 hex")
    for key in ("checkpoint_epoch", "checkpoint_optimizer_step", "config_order"):
        value = metadata[key]
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
        ):
            raise ValueError(f"{key} must be a nonnegative integer")
    master_seed = metadata["master_seed"]
    if not isinstance(master_seed, int) or isinstance(master_seed, bool):
        raise ValueError("master_seed must be an integer")
    if not isinstance(metadata["producer"], dict):
        raise ValueError("producer must be a JSON object")


def _write_score_artifact_unlocked(
    output_dir: Path,
    *,
    scores: Mapping[str, float],
    expected_ids: Sequence[str],
    metadata: Mapping[str, Any],
) -> dict[str, Any]:
    _validate_metadata(metadata)
    output_dir.mkdir(parents=True, exist_ok=True)
    if (output_dir / "_COMPLETE.json").exists():
        raise FileExistsError(f"completed score artifact exists: {output_dir}")

    expected = [str(value) for value in expected_ids]
    expected_set = set(expected)
    if len(expected) != len(expected_set):
        raise ValueError("expected IDs contain duplicates")
    actual_set = set(scores)
    missing = sorted(expected_set - actual_set)
    extra = sorted(actual_set - expected_set)
    if missing or extra:
        raise ValueError(
            f"score coverage mismatch missing={len(missing)} extra={len(extra)}"
        )
    rows: list[dict[str, Any]] = []
    for sample_id in sorted(expected):
        raw_score = scores[sample_id]
        if (
            not isinstance(raw_score, (int, float))
            or isinstance(raw_score, bool)
        ):
            raise ValueError(f"non-numeric score for {sample_id}")
        score = float(raw_score)
        if not math.isfinite(score):
            raise ValueError(f"non-finite score for {sample_id}")
        rows.append({"id": sample_id, "score": score})

    score_path = output_dir / "scores.jsonl"
    row_count, scores_sha = write_jsonl(score_path, rows)
    manifest = {
        "schema_version": SCORE_SCHEMA_VERSION,
        "artifact": SCORE_ARTIFACT,
        "score_semantics": SCORE_SEMANTICS,
        "expected_ids_sha256": canonical_ids_sha256(expected),
        "row_count": row_count,
        **dict(metadata),
    }
    manifest_path = output_dir / "manifest.json"
    atomic_write_bytes(manifest_path, pretty_json_bytes(manifest))
    complete = {
        "schema_version": SCORE_SCHEMA_VERSION,
        "artifact": SCORE_ARTIFACT,
        "manifest_sha256": sha256_file(manifest_path),
        "scores_sha256": scores_sha,
        "row_count": row_count,
    }
    atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes(complete))
    return complete


def write_score_artifact(
    output_dir: Path,
    *,
    scores: Mapping[str, float],
    expected_ids: Sequence[str],
    metadata: Mapping[str, Any],
) -> dict[str, Any]:
    with output_lock(output_dir):
        return _write_score_artifact_unlocked(
            output_dir,
            scores=scores,
            expected_ids=expected_ids,
            metadata=metadata,
        )


def load_score_artifact(
    artifact_dir: Path,
    *,
    expected_ids: Sequence[str] | None = None,
) -> tuple[dict[str, float], dict[str, Any]]:
    manifest_path = artifact_dir / "manifest.json"
    scores_path = artifact_dir / "scores.jsonl"
    complete_path = artifact_dir / "_COMPLETE.json"
    for path in (manifest_path, scores_path, complete_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    manifest = json.loads(manifest_path.read_text())
    complete = json.loads(complete_path.read_text())
    if manifest.get("schema_version") != SCORE_SCHEMA_VERSION:
        raise ValueError("unsupported score artifact schema_version")
    if complete.get("schema_version") != SCORE_SCHEMA_VERSION:
        raise ValueError("unsupported score completion schema_version")
    if manifest.get("artifact") != SCORE_ARTIFACT:
        raise ValueError("score artifact identity mismatch")
    if manifest.get("score_semantics") != SCORE_SEMANTICS:
        raise ValueError("score semantics mismatch")
    if complete.get("artifact") != SCORE_ARTIFACT:
        raise ValueError("score completion identity mismatch")
    if complete.get("manifest_sha256") != sha256_file(manifest_path):
        raise ValueError("score manifest checksum mismatch")
    if complete.get("scores_sha256") != sha256_file(scores_path):
        raise ValueError("scores checksum mismatch")
    _validate_metadata(manifest)

    scores: dict[str, float] = {}
    previous_id: str | None = None
    for row in iter_jsonl(scores_path):
        if set(row) != {"id", "score"}:
            raise ValueError("score row must contain exactly id,score")
        sample_id = str(row["id"])
        if previous_id is not None and sample_id <= previous_id:
            raise ValueError("score rows must be strictly sorted by ID")
        previous_id = sample_id
        if sample_id in scores:
            raise ValueError(f"duplicate score ID {sample_id}")
        score = row["score"]
        if (
            not isinstance(score, (int, float))
            or isinstance(score, bool)
            or not math.isfinite(float(score))
        ):
            raise ValueError(f"non-finite/non-numeric score for {sample_id}")
        scores[sample_id] = float(score)

    row_count = int(manifest.get("row_count", -1))
    if row_count != len(scores) or int(complete.get("row_count", -1)) != len(scores):
        raise ValueError("score row_count mismatch")

    if expected_ids is not None:
        expected = [str(value) for value in expected_ids]
        expected_set = set(expected)
        if len(expected) != len(expected_set):
            raise ValueError("expected IDs contain duplicates")
        if manifest.get("expected_ids_sha256") != canonical_ids_sha256(expected):
            raise ValueError("expected-ID hash mismatch")
        actual_set = set(scores)
        missing = sorted(expected_set - actual_set)
        extra = sorted(actual_set - expected_set)
        if missing or extra:
            raise ValueError(
                f"score coverage mismatch missing={len(missing)} extra={len(extra)}"
            )
    return scores, manifest


def validate_labels_coverage(
    labels: Mapping[str, int],
    expected_ids: Sequence[str],
) -> None:
    expected_set = set(str(value) for value in expected_ids)
    if set(labels) != expected_set:
        raise ValueError(
            "label coverage mismatch "
            f"missing={len(expected_set - set(labels))} "
            f"extra={len(set(labels) - expected_set)}"
        )


def validate_pair_coverage(
    pairs: Sequence[Mapping[str, str]],
    expected_ids: Sequence[str],
) -> None:
    expected_set = set(str(value) for value in expected_ids)
    for pair in pairs:
        for key in ("vulnerable_id", "patched_id"):
            if str(pair[key]) not in expected_set:
                raise ValueError(
                    f"pair {pair['pair_id']} endpoint outside expected pool: {pair[key]}"
                )
