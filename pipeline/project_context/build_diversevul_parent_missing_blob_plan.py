"""Deterministic, offline, read-only remediation candidate manifest for missing parent blobs.

Only creates an object-ID demand plan. It does not fetch, copy, or mutate Git.
"""
from __future__ import annotations

import argparse
import hashlib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
    from pipeline.output_lock import acquire_output_lock
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
    from pipeline.output_lock import acquire_output_lock

ARTIFACT = {"name": "diversevul_git_parent_missing_blob_plan", "version": 1}
SOURCE_SUFFIXES = frozenset({
    ".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx",
    ".ipp", ".tpp", ".m", ".mm", ".s", ".S", ".y", ".l", ".re", ".rl",
})


def build_plan(
    *,
    blob_coverage_path: Path,
    missing_blob_path: Path,
    parent_resolution_path: Path,
    output_dir: Path,
) -> None:
    lock = acquire_output_lock(output_dir)
    try:
        if output_dir.exists():
            raise FileExistsError(output_dir)

        # Only parent exact-not-found is currently in remediation scope.
        needed: Counter[tuple[str, str]] = Counter()
        for row in iter_jsonl(parent_resolution_path):
            if row["status"] == "parent_exact_not_found":
                needed[(row["repository_context"], row["parent_commit_id"])] += 1

        snapshots: dict[tuple[str, str], dict[str, Any]] = {}
        for row in iter_jsonl(blob_coverage_path):
            key = (row["repository_context"], row["resolved_commit_id"])
            if key in snapshots:
                if snapshots[key]["status"] != row["status"]:
                    raise ValueError("conflicting coverage for one parent SHA")
                continue
            snapshots[key] = row
        unknown = set(needed) - set(snapshots)
        if unknown:
            raise ValueError(f"parent blob coverage missing demanded revisions: {sorted(unknown)[:3]}")

        demands: dict[tuple[str, str], dict[str, Any]] = {}
        matched_missing = Counter()
        for row in iter_jsonl(missing_blob_path):
            key = (row["repository_context"], row["resolved_commit_id"])
            if key not in needed:
                continue
            if snapshots[key]["status"] != "snapshot_incomplete":
                raise ValueError("missing blob evidence paired with non-incomplete snapshot")
            oid = row["blob_oid"]
            identity = (row["repository_context"], oid)
            item = demands.setdefault(identity, {
                "repository_context": row["repository_context"],
                "blob_oid": oid,
                "paths": set(),
                "parent_commit_ids": set(),
            })
            item["paths"].update(row["repository_paths"])
            item["parent_commit_ids"].add(row["resolved_commit_id"])
            matched_missing[key] += 1

        missing_evidence_gap = [
            key for key in needed
            if snapshots[key]["status"] == "snapshot_incomplete" and not matched_missing[key]
        ]
        if missing_evidence_gap:
            raise ValueError(f"incomplete snapshot without missing blob evidence: {missing_evidence_gap[:3]}")

        rows: list[dict[str, Any]] = []
        for (repo, oid), item in sorted(demands.items()):
            paths = sorted(item["paths"])
            is_source = any(Path(p).suffix in SOURCE_SUFFIXES or Path(p).suffix.lower() in SOURCE_SUFFIXES for p in paths)
            rows.append({
                "repository_context": repo,
                "blob_oid": oid,
                "repository_paths": paths,
                "demanded_parent_commit_ids": sorted(item["parent_commit_ids"]),
                "source_extension_candidate": is_source,
                "priority": "source_extension_candidate" if is_source else "other_blob",
                "expected_size_bytes": None,
                "fetch_authorized": False,
            })

        output_dir.mkdir(parents=True)
        count, rows_sha = write_jsonl(output_dir / "missing_blob_remediation_candidates.jsonl", rows)
        scope_status = Counter()
        scope_samples = Counter()
        for key, samples in needed.items():
            status = snapshots[key]["status"]
            scope_status[status] += 1
            scope_samples[status] += samples

        summary = {
            "schema_version": 1,
            "artifact": ARTIFACT,
            "contract": {
                "only_exact_not_found_parent_snapshots_in_scope": True,
                "snapshot_missing_does_not_prove_any_sample_depends_on_missing_blob": True,
                "blob_oid_is_repo_scoped": True,
                "source_extension_is_priority_hint_only": True,
                "no_network_or_git_mutation": True,
                "manifest_is_not_fetch_authorization": True,
            },
            "counts": {
                "missing_parent_samples": sum(needed.values()),
                "parent_snapshots": len(needed),
                "snapshot_status": dict(sorted(scope_status.items())),
                "samples_by_snapshot_status": dict(sorted(scope_samples.items())),
                "distinct_repository_blob_candidates": count,
                "source_extension_candidates": sum(x["source_extension_candidate"] for x in rows),
                "other_blob_candidates": sum(not x["source_extension_candidate"] for x in rows),
            },
            "inputs": {
                "blob_coverage_sha256": sha256_file(blob_coverage_path),
                "missing_blob_evidence_sha256": sha256_file(missing_blob_path),
                "parent_resolution_sha256": sha256_file(parent_resolution_path),
            },
            "producer_sources": {"planner_sha256": sha256_file(Path(__file__))},
            "rows_sha256": rows_sha,
        }
        atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
        atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes({
            "rows": count,
            "rows_sha256": rows_sha,
            "summary_sha256": sha256_file(output_dir / "summary.json"),
        }))
    finally:
        lock.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--blob-coverage", type=Path, required=True)
    parser.add_argument("--missing-blobs", type=Path, required=True)
    parser.add_argument("--parent-resolution", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build_plan(
        blob_coverage_path=args.blob_coverage.resolve(),
        missing_blob_path=args.missing_blobs.resolve(),
        parent_resolution_path=args.parent_resolution.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
