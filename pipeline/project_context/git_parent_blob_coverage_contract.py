"""Reusable Git parent blob census contracts for standard pipeline stages.

Do not confuse a resolvable Git commit with a fully materialized tree/blob
snapshot. These functions only verify immutable audit evidence; they do not
read labels, fetch Git data or grant source/function identity.
"""

from __future__ import annotations

import json
from pathlib import Path

try:
    from pipeline.artifact_io import iter_jsonl, sha256_file
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import iter_jsonl, sha256_file


def read_verified_blob_coverage(directory: Path) -> list[dict]:
    marker = json.loads((directory / "_COMPLETE.json").read_text())
    summary = json.loads((directory / "summary.json").read_text())
    for key, name in (
        ("rows_sha256", "git_snapshot_blob_coverage.jsonl"),
        ("missing_blob_objects_sha256", "missing_blob_objects.jsonl"),
        ("summary_sha256", "summary.json"),
    ):
        if marker.get(key) != sha256_file(directory / name):
            raise ValueError(f"blob audit SHA mismatch: {name}")
    if (
        marker.get("rows") != summary["counts"]["rows"]
        or marker.get("missing_evidence_rows")
        != summary["counts"]["missing_evidence_rows"]
    ):
        raise ValueError("blob audit marker/summary count mismatch")
    rows = list(iter_jsonl(directory / "git_snapshot_blob_coverage.jsonl"))
    missing = sum(1 for _ in iter_jsonl(directory / "missing_blob_objects.jsonl"))
    if len(rows) != marker["rows"] or missing != marker["missing_evidence_rows"]:
        raise ValueError("blob audit rows or missing evidence count mismatch")
    return rows


def merge_exact_parent_reaudit(original: list[dict], later: list[dict]) -> list[dict]:
    before = {}
    after = {}
    for row in original:
        k = row["repository_context"], row["event_commit_id"]
        if k in before:
            raise ValueError("duplicate initial snapshot key")
        before[k] = row
    for row in later:
        k = row["repository_context"], row["event_commit_id"]
        if k in after:
            raise ValueError("duplicate post audit snapshot key")
        after[k] = row
    incomplete = {k for k, r in before.items() if r["status"] == "snapshot_incomplete"}
    if any(
        r["status"] not in {"snapshot_complete", "snapshot_incomplete"}
        for r in original
    ):
        raise ValueError("unsupported initial snapshot status")
    if set(after) != incomplete:
        raise ValueError(
            "post audit must exactly cover all previously incomplete parent snapshots"
        )
    merged = dict(before)
    for k, row in after.items():
        old = before[k]
        if (
            row.get("status") not in {"snapshot_complete", "snapshot_incomplete"}
            or row["resolved_commit_id"] != old["resolved_commit_id"]
            or row["sample_count"] != old["sample_count"]
            or row["object_store_key"] != old["object_store_key"]
        ):
            raise ValueError(
                "post audit changed parent identity, sample scope or store"
            )
        if row["status"] == "snapshot_complete" and (
            row.get("missing_blob_oids") != 0 or row.get("missing_paths") != 0
        ):
            raise ValueError("complete post snapshot has missing blob evidence")
        merged[k] = row
    return [merged[k] for k in sorted(merged)]
