"""Contracts for authoritative file locations from exact parent Git matching.

Reusable production helpers. Do not access dataset labels or grant method
identity from source-occurrence uniqueness.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pipeline.artifact_io import iter_jsonl, sha256_file

VALID = {
    "parent_exact_unique_occurrence",
    "parent_exact_ambiguous_occurrence",
    "parent_exact_not_found",
}
IDENTITY_KEYS = (
    "sample_id",
    "repository_context",
    "event_commit_id",
    "parent_commit_id",
    "snippet_sha256",
)


def verified_jsonl(folder: Path, name: str, kind: str = "rows") -> list[dict[str, Any]]:
    marker = json.loads((folder / "_COMPLETE.json").read_text())
    rows = folder / name
    if marker.get("rows_sha256") != sha256_file(rows):
        raise ValueError(f"unverified rows SHA: {rows}")
    if marker.get("summary_sha256") != sha256_file(folder / "summary.json"):
        raise ValueError(f"unverified summary SHA: {folder}")
    if kind == "snapshot":
        if marker.get("missing_blob_objects_sha256") != sha256_file(
            folder / "missing_blob_objects.jsonl"
        ):
            raise ValueError("blob audit missing evidence SHA mismatch")
        if marker.get("missing_evidence_rows") != 0:
            raise ValueError("blob audit reports missing blob evidence")
    items = list(iter_jsonl(rows))
    if len(items) != marker.get("rows"):
        raise ValueError("artifact row count differs from marker")
    return items


def location_row(row: dict[str, Any]) -> dict[str, Any]:
    status = row["status"]
    if status not in VALID:
        raise ValueError(f"unexpected parent exact-match status: {status}")
    if row.get("function_identity_authority") is not False:
        raise ValueError("function authority must be false")
    authorized = status == "parent_exact_unique_occurrence"
    if (
        row.get("source_occurrence_authority") is not authorized
        or row.get("source_revision_authority") is not authorized
    ):
        raise ValueError("exact-match status / authority conflict")
    out = {key: row[key] for key in IDENTITY_KEYS}
    out.update(
        {
            "status": status,
            "exact_occurrence_count": row["exact_occurrence_count"],
            "parent_snapshot_blob_status": "snapshot_complete",
            "source_occurrence_authority": authorized,
            "source_revision_authority": authorized,
            "global_source_identity_authority": False,
            "function_identity_authority": False,
            "authority_scope": "exact_single_parent_snapshot_only",
        }
    )
    if authorized:
        if row["exact_occurrence_count"] != 1:
            raise ValueError(
                "authoritative sample has nonunique exact occurrence count"
            )
        for key in (
            "selected_repository_path",
            "selected_blob_oid",
            "selected_source_revision",
            "selected_line_start",
            "selected_line_end",
            "selected_normalized_byte_start",
            "selected_normalized_byte_end_exclusive",
        ):
            if key not in row or row[key] is None:
                raise ValueError(f"missing selected exact evidence: {key}")
            out[key] = row[key]
        if row["selected_source_revision"] != row["parent_commit_id"]:
            raise ValueError("selected revision differs from parent")
    else:
        if any(key.startswith("selected_") for key in row):
            raise ValueError("nonunique row contains stale selected-source evidence")
        if status == "parent_exact_ambiguous_occurrence":
            if row.get("exact_occurrence_count", 0) < 2:
                raise ValueError(
                    "ambiguous row contains fewer than 2 exact occurrences"
                )
            out["exact_occurrences"] = row["exact_occurrences"]
            out["exact_occurrences_truncated"] = row.get(
                "exact_occurrences_truncated", False
            )
    return out
