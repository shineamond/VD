"""Immutable data evidence and separate, informational producer provenance.

A source-file SHA proves which code produced an artifact; it is *not* a
semantic version. The exact SHA is retained in provenance.json and bound by
_COMPLETE.json, but freshness is determined by verified inputs, payload
checksums, and an explicit behavior version. Unversioned legacy artifacts are
accepted only with their original producer-source digest and intact marker.

Never modify a completed artifact in place to migrate its schema.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pipeline.artifact_io import (
    atomic_write_bytes,
    pretty_json_bytes,
    sha256_file,
)

PROVENANCE_SCHEMA_VERSION = 1
SHA256_PATTERN = re.compile(r"[a-f0-9]{64}\Z")


def write_provenance(
    folder: Path,
    *,
    artifact: dict[str, Any],
    producer_sources: dict[str, str],
) -> str:
    if not producer_sources or not all(
        SHA256_PATTERN.fullmatch(value or "") for value in producer_sources.values()
    ):
        raise ValueError("invalid producer-source provenance")
    atomic_write_bytes(
        folder / "provenance.json",
        pretty_json_bytes(
            {
                "schema_version": PROVENANCE_SCHEMA_VERSION,
                "artifact": artifact,
                "producer_sources": producer_sources,
            }
        ),
    )
    return sha256_file(folder / "provenance.json")


def verify_artifact(
    folder: Path,
    *,
    artifact: dict[str, Any],
    rows_filename: str,
    expected_inputs: dict[str, str],
    legacy_source_key: tuple[str, ...],
    expected_behavior_version: int,
    missing_filename: str | None = None,
) -> dict[str, Any]:
    """Read-only verification; never compare historical producer hash to today.

    Strict integrity of the existing files and their input binding is required.
    Unversioned, pre-provenance artifacts remain valid without rewriting them.
    """
    marker = json.loads((folder / "_COMPLETE.json").read_text())
    summary = json.loads((folder / "summary.json").read_text())
    if summary.get("artifact") != artifact:
        raise ValueError("incorrect artifact identity")
    if marker.get("summary_sha256") != sha256_file(folder / "summary.json"):
        raise ValueError("artifact summary checksum mismatch")
    rows_path = folder / rows_filename
    if marker.get("rows_sha256") != sha256_file(rows_path):
        raise ValueError("artifact rows checksum mismatch")
    with rows_path.open(encoding="utf-8") as handle:
        row_count = sum(1 for _ in handle)
    if marker.get("rows") != row_count:
        raise ValueError("artifact row count mismatch")
    if summary.get("counts", {}).get("rows") not in (None, row_count):
        raise ValueError("artifact summary row count mismatch")
    for key, expected_sha in expected_inputs.items():
        if summary.get("inputs", {}).get(key) != expected_sha:
            raise ValueError(f"stale artifact input: {key}")
    if missing_filename is not None:
        missing_path = folder / missing_filename
        if marker.get("missing_blob_objects_sha256") != sha256_file(missing_path):
            raise ValueError("missing blob evidence checksum mismatch")
        with missing_path.open(encoding="utf-8") as handle:
            missing_count = sum(1 for _ in handle)
        if marker.get("missing_evidence_rows") != missing_count:
            raise ValueError("missing blob evidence count mismatch")
        if summary.get("counts", {}).get("missing_evidence_rows") != missing_count:
            raise ValueError("missing blob summary count mismatch")

    provenance_sha = marker.get("provenance_sha256")
    if provenance_sha is not None:
        if marker["provenance_sha256"] != sha256_file(folder / "provenance.json"):
            raise ValueError("artifact provenance checksum mismatch")
        provenance = json.loads((folder / "provenance.json").read_text())
        if (
            provenance.get("schema_version") != PROVENANCE_SCHEMA_VERSION
            or provenance.get("artifact") != artifact
            or not isinstance(provenance.get("producer_sources"), dict)
            or not provenance["producer_sources"]
            or not all(
                isinstance(value, str) and SHA256_PATTERN.fullmatch(value)
                for value in provenance["producer_sources"].values()
            )
            or summary.get("behavior", {}).get("version") != expected_behavior_version
        ):
            raise ValueError("invalid versioned artifact provenance")
    else:
        # No sidecar means this must genuinely be a legacy marker, with the
        # original SHA included in the protected summary (not inferred).
        if (folder / "provenance.json").exists() or "behavior" in summary:
            raise ValueError("missing provenance checksum in artifact marker")
        value: Any = summary
        for key in legacy_source_key:
            value = value.get(key) if isinstance(value, dict) else None
        if not isinstance(value, str) or not SHA256_PATTERN.fullmatch(value):
            raise ValueError("missing legacy producer provenance")
    return summary
