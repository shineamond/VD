"""Merge only direct/parent single exact source occurrences for downstream Joern.

This is a source-span selection boundary, NOT a function-identity assertion.
Ambiguity resolution, fuzzy matches, absent Git metadata and failed parent
matches never acquire source authority. Input artifacts remain immutable.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Iterator

try:
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.diversevul_parent_provenance import (
        verify_artifact,
        write_provenance,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.diversevul_parent_provenance import (
        verify_artifact,
        write_provenance,
    )

ARTIFACT = {"name": "diversevul_exact_source_locations_merged", "version": 1}
BEHAVIOR_VERSION = 1
DIRECT_ARTIFACT = {"name": "diversevul_git_source_identity_direct", "version": 2}
PARENT_ARTIFACT = {"name": "diversevul_parent_source_locations", "version": 3}
DIRECT_UNIQUE = "direct_exact_unique_occurrence"
PARENT_UNIQUE = "parent_exact_unique_occurrence"
DIRECT_MISSING = "direct_exact_not_found"
REJECTED_DIRECT = {
    "direct_exact_ambiguous_occurrence",
    "git_plan_missing",
    "empty_or_whitespace_snippet",
}
REJECTED_PARENT = {
    "parent_exact_ambiguous_occurrence",
    "parent_exact_not_found",
}
SELECTED_FIELDS = (
    "selected_source_revision",
    "selected_repository_path",
    "selected_blob_oid",
    "selected_line_start",
    "selected_line_end",
    "selected_normalized_byte_start",
    "selected_normalized_byte_end_exclusive",
)


def _verified_input(directory: Path, artifact: dict, rows_name: str) -> dict:
    summary_path = directory / "summary.json"
    marker = json.loads((directory / "_COMPLETE.json").read_text())
    summary = json.loads(summary_path.read_text())
    if summary.get("artifact") != artifact:
        raise ValueError(f"wrong source artifact: {directory}")
    if summary.get("behavior", {}).get("version") != 1:
        raise ValueError(f"unsupported source behavior: {directory}")
    if marker.get("rows_sha256") != sha256_file(directory / rows_name):
        raise ValueError(f"source rows checksum mismatch: {directory}")
    if marker.get("summary_sha256") != sha256_file(summary_path):
        raise ValueError(f"source summary checksum mismatch: {directory}")
    if marker.get("provenance_sha256") != sha256_file(directory / "provenance.json"):
        raise ValueError(f"source provenance checksum mismatch: {directory}")
    if artifact == DIRECT_ARTIFACT:
        declared = summary["counts"]["canonical_samples"]
    else:
        declared = summary["counts"]["samples"]
        if marker.get("resolution_complete_sha256") != sha256_file(
            directory / "resolution/_COMPLETE.json"
        ):
            raise ValueError("parent resolution marker mismatch")
    if marker.get("rows") != declared:
        raise ValueError("source marker row count mismatch")
    return summary


def _validated_inputs(direct: Path, parent: Path) -> tuple[dict, dict]:
    ds = _verified_input(
        direct, DIRECT_ARTIFACT, "diversevul_source_identity_direct.jsonl"
    )
    ps = _verified_input(parent, PARENT_ARTIFACT, "source_locations.jsonl")
    if ps.get("inputs", {}).get("direct_resolution_sha256") != sha256_file(
        direct / "diversevul_source_identity_direct.jsonl"
    ) or ps.get("inputs", {}).get("canonical_sha256") != ds.get("inputs", {}).get(
        "canonical_sha256"
    ):
        raise ValueError("parent source locations do not bind direct/canonical")
    return ds, ps


def _unique_location(row: dict, *, from_parent: bool) -> dict:
    if row.get("exact_occurrence_count") != 1:
        raise ValueError("single exact occurrence not established")
    if (
        row.get("source_occurrence_authority") is not True
        or row.get("source_revision_authority") is not True
        or row.get("function_identity_authority") is not False
    ):
        raise ValueError("invalid source/function authority for unique occurrence")
    for field in SELECTED_FIELDS:
        if field not in row:
            raise ValueError(f"missing exact occurrence field: {field}")
    if (
        not isinstance(row["selected_repository_path"], str)
        or not row["selected_repository_path"]
        or not isinstance(row["selected_blob_oid"], str)
        or len(row["selected_blob_oid"]) != 40
        or any(c not in "0123456789abcdef" for c in row["selected_blob_oid"])
    ):
        raise ValueError("unsafe or missing exact source path/blob")
    for field in (
        "selected_normalized_byte_start",
        "selected_normalized_byte_end_exclusive",
        "selected_line_start",
        "selected_line_end",
    ):
        if not isinstance(row[field], int):
            raise ValueError("invalid source span offset")
    if (
        row["selected_normalized_byte_start"] < 0
        or row["selected_normalized_byte_end_exclusive"]
        <= row["selected_normalized_byte_start"]
        or row["selected_line_start"] < 1
        or row["selected_line_end"] < row["selected_line_start"]
    ):
        raise ValueError("invalid exact source span")
    revision = row["parent_commit_id"] if from_parent else row["event_commit_id"]
    if row["selected_source_revision"] != revision:
        raise ValueError(
            "selected source revision does not match validated event/parent"
        )
    if from_parent and row.get("parent_snapshot_blob_status") != "snapshot_complete":
        raise ValueError("parent source requires complete Git blob snapshot")
    result = {
        "sample_id": row["sample_id"],
        "status": row["status"],
        "resolution_stage": "parent_exact" if from_parent else "event_exact",
        "repository_context": row["repository_context"],
        "event_commit_id": row["event_commit_id"],
        "snippet_sha256": row["snippet_sha256"],
        "source_occurrence_authority": True,
        "source_revision_authority": True,
        "function_identity_authority": False,
        **{field: row[field] for field in SELECTED_FIELDS},
    }
    if from_parent:
        result["parent_commit_id"] = row["parent_commit_id"]
    return result


def _parent_rows(parent_path: Path) -> dict[str, dict]:
    result: dict[str, dict] = {}
    for row in iter_jsonl(parent_path):
        key = row["sample_id"]
        if key in result:
            raise ValueError("duplicate sample in parent resolution")
        if row.get("status") not in ({PARENT_UNIQUE} | REJECTED_PARENT):
            raise ValueError("unexpected parent status")
        result[key] = row
    return result


def _classified(
    direct_path: Path, parents: dict[str, dict]
) -> Iterator[tuple[bool, str, dict]]:
    seen: set[str] = set()
    parent_seen: set[str] = set()
    for row in iter_jsonl(direct_path):
        sample = row["sample_id"]
        if sample in seen:
            raise ValueError("duplicate sample in direct resolution")
        seen.add(sample)
        status = row["status"]
        if status == DIRECT_UNIQUE:
            if sample in parents:
                raise ValueError("direct unique unexpectedly also has parent result")
            yield True, DIRECT_UNIQUE, _unique_location(row, from_parent=False)
        elif status == DIRECT_MISSING:
            parent_row = parents.get(sample)
            if parent_row is None:
                raise ValueError("missing parent result for direct exact-not-found")
            parent_seen.add(sample)
            for field in (
                "sample_id",
                "event_commit_id",
                "repository_context",
                "snippet_sha256",
            ):
                if row[field] != parent_row[field]:
                    raise ValueError(f"direct/parent sample identity mismatch: {field}")
            status = parent_row["status"]
            if status == PARENT_UNIQUE:
                yield True, PARENT_UNIQUE, _unique_location(
                    parent_row, from_parent=True
                )
            elif status in REJECTED_PARENT:
                yield False, status, {
                    "sample_id": sample,
                    "event_commit_id": row["event_commit_id"],
                    "repository_context": row["repository_context"],
                    "snippet_sha256": row["snippet_sha256"],
                    "direct_status": DIRECT_MISSING,
                    "parent_status": status,
                    "exclusion_reason": status,
                }
            else:
                raise ValueError("unexpected parent result")
        elif status in REJECTED_DIRECT:
            if sample in parents:
                raise ValueError("parent result outside direct not-found scope")
            yield False, status, {
                "sample_id": sample,
                "event_commit_id": row["event_commit_id"],
                "repository_context": row.get("repository_context"),
                "snippet_sha256": row["snippet_sha256"],
                "direct_status": status,
                "exclusion_reason": status,
            }
        else:
            raise ValueError(f"unrecognized direct status: {status}")
    if parent_seen != set(parents):
        raise ValueError("orphan parent resolution rows")


def _input_hashes(direct: Path, parent: Path) -> dict[str, str]:
    return {
        "direct_rows_sha256": sha256_file(
            direct / "diversevul_source_identity_direct.jsonl"
        ),
        "direct_complete_sha256": sha256_file(direct / "_COMPLETE.json"),
        "parent_rows_sha256": sha256_file(parent / "source_locations.jsonl"),
        "parent_complete_sha256": sha256_file(parent / "_COMPLETE.json"),
    }


def verify_completed_merge(*, output_dir: Path, direct: Path, parent: Path) -> None:
    _validated_inputs(direct, parent)
    summary = verify_artifact(
        output_dir,
        artifact=ARTIFACT,
        rows_filename="source_locations.jsonl",
        expected_inputs=_input_hashes(direct, parent),
        expected_behavior_version=BEHAVIOR_VERSION,
        legacy_source_key=("unused",),
    )
    marker = json.loads((output_dir / "_COMPLETE.json").read_text())
    excluded = output_dir / "excluded_samples.jsonl"
    if marker.get("excluded_rows_sha256") != sha256_file(excluded):
        raise ValueError("excluded samples checksum mismatch")
    with excluded.open(encoding="utf-8") as handle:
        excluded_count = sum(1 for _ in handle)
    counts = summary["counts"]
    if (
        marker.get("excluded_rows") != excluded_count
        or counts.get("excluded_rows") != excluded_count
        or counts.get("canonical_samples") != counts.get("rows", 0) + excluded_count
        or counts.get("rows") != marker.get("rows")
        or sum(counts.get("accepted_statuses", {}).values()) != marker.get("rows")
        or sum(counts.get("excluded_reasons", {}).values()) != excluded_count
        or summary.get("policy")
        != {
            "accepted_statuses": [DIRECT_UNIQUE, PARENT_UNIQUE],
            "all_other_statuses_excluded": True,
            "ambiguous_parser_resolutions_ignored": True,
        }
    ):
        raise ValueError("merged counts or policy inconsistent")


def build_merge(*, direct: Path, parent: Path, output_dir: Path) -> None:
    lock = acquire_output_lock(output_dir)
    try:
        if output_dir.exists():
            raise FileExistsError(output_dir)
        direct_summary, parent_summary = _validated_inputs(direct, parent)
        parent_rows = _parent_rows(parent / "source_locations.jsonl")
        if len(parent_rows) != parent_summary["counts"]["samples"]:
            raise ValueError("parent artifact sample count mismatch")
        counts: Counter[str] = Counter()
        rejects: Counter[str] = Counter()
        output_dir.mkdir(parents=True)

        def accepted() -> Iterator[dict]:
            for keep, status, result in _classified(
                direct / "diversevul_source_identity_direct.jsonl", parent_rows
            ):
                (counts if keep else rejects)[status] += 1
                if keep:
                    yield result

        kept, accepted_sha = write_jsonl(
            output_dir / "source_locations.jsonl", accepted()
        )
        exclude_counts: Counter[str] = Counter()

        def excluded() -> Iterator[dict]:
            for keep, status, result in _classified(
                direct / "diversevul_source_identity_direct.jsonl", parent_rows
            ):
                if not keep:
                    exclude_counts[status] += 1
                    yield result

        dropped, excluded_sha = write_jsonl(
            output_dir / "excluded_samples.jsonl", excluded()
        )
        if (
            exclude_counts != rejects
            or kept != sum(counts.values())
            or dropped != sum(rejects.values())
            or kept + dropped != direct_summary["counts"]["canonical_samples"]
            or counts.get(PARENT_UNIQUE, 0)
            + rejects.get("parent_exact_ambiguous_occurrence", 0)
            + rejects.get("parent_exact_not_found", 0)
            != len(parent_rows)
        ):
            raise ValueError("source merge not an exhaustive sample partition")
        summary = {
            "artifact": ARTIFACT,
            "schema_version": 1,
            "behavior": {"version": BEHAVIOR_VERSION},
            "contract": {
                "sample_complete_exact_partition": True,
                "only_unambiguous_direct_or_parent_exact_match": True,
                "source_locations_do_not_assert_function_identity": True,
                "labels_never_read": True,
                "ambiguous_parser_disambiguation_not_accepted": True,
                "git_network_and_object_store_mutation_forbidden": True,
            },
            "policy": {
                "accepted_statuses": [DIRECT_UNIQUE, PARENT_UNIQUE],
                "all_other_statuses_excluded": True,
                "ambiguous_parser_resolutions_ignored": True,
            },
            "counts": {
                "canonical_samples": kept + dropped,
                "rows": kept,
                "excluded_rows": dropped,
                "accepted_statuses": dict(sorted(counts.items())),
                "excluded_reasons": dict(sorted(rejects.items())),
            },
            "inputs": _input_hashes(direct, parent),
        }
        atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
        provenance_sha = write_provenance(
            output_dir,
            artifact=ARTIFACT,
            producer_sources={"merge_script_sha256": sha256_file(Path(__file__))},
        )
        atomic_write_bytes(
            output_dir / "_COMPLETE.json",
            pretty_json_bytes(
                {
                    "rows": kept,
                    "rows_sha256": accepted_sha,
                    "excluded_rows": dropped,
                    "excluded_rows_sha256": excluded_sha,
                    "summary_sha256": sha256_file(output_dir / "summary.json"),
                    "provenance_sha256": provenance_sha,
                }
            ),
        )
        verify_completed_merge(output_dir=output_dir, direct=direct, parent=parent)
    finally:
        lock.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--direct", type=Path, required=True)
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    if args.check_existing:
        verify_completed_merge(
            output_dir=args.output_dir, direct=args.direct, parent=args.parent
        )
        return
    build_merge(output_dir=args.output_dir, direct=args.direct, parent=args.parent)


if __name__ == "__main__":
    main()
