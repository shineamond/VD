"""Plan remaining parent-tree blob objects, without using sample labels.

Uses the frozen post-remediation snapshot audit and the frozen parent plan.
This plan covers *all* remaining incomplete parent snapshots, including those
whose exact matches had been observed on a partially materialized tree.
No fetch or Git mutation is performed by this planner.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

try:
    from pipeline.project_context.diversevul_parent_provenance import (
        verify_artifact,
        write_provenance,
    )
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.build_diversevul_parent_missing_blob_plan import (
        SOURCE_SUFFIXES,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.project_context.diversevul_parent_provenance import (
        verify_artifact,
        write_provenance,
    )
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.build_diversevul_parent_missing_blob_plan import (
        SOURCE_SUFFIXES,
    )


ARTIFACT = {"name": "diversevul_git_parent_remaining_blob_plan", "version": 1}
BEHAVIOR_VERSION = 1


def _verify_coverage(root: Path) -> None:
    import json

    c = json.loads((root / "_COMPLETE.json").read_text())
    for key, filename in (
        ("rows_sha256", "git_snapshot_blob_coverage.jsonl"),
        ("missing_blob_objects_sha256", "missing_blob_objects.jsonl"),
        ("summary_sha256", "summary.json"),
    ):
        if c.get(key) != sha256_file(root / filename):
            raise ValueError(f"post blob audit SHA mismatch for {filename}")
    summary = json.loads((root / "summary.json").read_text())
    if (
        c["rows"] != summary["counts"]["rows"]
        or c["missing_evidence_rows"] != summary["counts"]["missing_evidence_rows"]
    ):
        raise ValueError("post blob audit count mismatch")


def make_rows(
    *,
    coverage_rows: list[dict[str, Any]],
    missing_rows: list[dict[str, Any]],
    plan_rows: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    coverage = {}
    for row in coverage_rows:
        key = row["repository_context"], row["event_commit_id"]
        if key in coverage:
            raise ValueError("duplicate post audit snapshot")
        coverage[key] = row
    incomplete = {
        k: r for k, r in coverage.items() if r["status"] == "snapshot_incomplete"
    }
    if any(
        r["status"] not in {"snapshot_complete", "snapshot_incomplete"}
        for r in coverage_rows
    ):
        raise ValueError("post audit contains unsafe unknown status")
    if not incomplete:
        return [], {
            "remaining_snapshots": 0,
            "remaining_snapshot_samples": 0,
            "missing_blob_references": 0,
            "repositories": 0,
        }
    plans = {}
    for row in plan_rows:
        key = row["repository_context"], row["event_commit_id"]
        if key in plans:
            raise ValueError("duplicate frozen parent plan")
        plans[key] = row
    for key, cov in incomplete.items():
        plan = plans.get(key)
        if plan is None or plan["parent_commit_id"] != cov["resolved_commit_id"]:
            raise ValueError(f"missing parent-plan exact SHA binding: {key}")
        if plan["sample_count"] != cov["sample_count"]:
            raise ValueError("snapshot/plan sample count mismatch")

    demands = {}
    evidence_counts = Counter()
    for row in missing_rows:
        key = row["repository_context"], row["event_commit_id"]
        snapshot = incomplete.get(key)
        if snapshot is None:
            raise ValueError(
                "missing-object evidence outside remaining incomplete snapshots"
            )
        if row["resolved_commit_id"] != snapshot["resolved_commit_id"]:
            raise ValueError("missing-object evidence revision disagrees with snapshot")
        oid = row["blob_oid"]
        if len(oid) != 40 or any(char not in "0123456789abcdef" for char in oid):
            raise ValueError("unsupported exact Git SHA-1")
        paths = row["repository_paths"]
        if (
            not isinstance(paths, list)
            or not paths
            or any(not isinstance(path, str) or not path for path in paths)
        ):
            raise ValueError("missing object lacks paths")
        pair = row["repository_context"], oid
        value = demands.setdefault(
            pair,
            {
                "repository_context": row["repository_context"],
                "blob_oid": oid,
                "repository_paths": set(),
                "demanded_parent_commit_ids": set(),
            },
        )
        value["repository_paths"].update(paths)
        value["demanded_parent_commit_ids"].add(snapshot["resolved_commit_id"])
        evidence_counts[key] += 1
    for key, coverage_row in incomplete.items():
        if evidence_counts[key] != coverage_row["missing_blob_oids"]:
            raise ValueError(
                "incomplete snapshot missing evidence count does not match"
            )

    result = []
    for (_, oid), row in sorted(demands.items()):
        paths = sorted(row["repository_paths"])
        source = any(Path(path).suffix.lower() in SOURCE_SUFFIXES for path in paths)
        result.append(
            {
                "repository_context": row["repository_context"],
                "blob_oid": oid,
                "repository_paths": paths,
                "demanded_parent_commit_ids": sorted(row["demanded_parent_commit_ids"]),
                "source_extension_candidate": source,
                "priority": "source_extension_candidate" if source else "other_blob",
                "expected_size_bytes": None,
                "fetch_authorized": False,
            }
        )
    counts = {
        "remaining_snapshots": len(incomplete),
        "remaining_snapshot_samples": sum(
            row["sample_count"] for row in incomplete.values()
        ),
        "missing_blob_references": sum(evidence_counts.values()),
        "distinct_repository_blob_candidates": len(result),
        "source_extension_candidates": sum(
            row["source_extension_candidate"] for row in result
        ),
        "other_blob_candidates": sum(
            not row["source_extension_candidate"] for row in result
        ),
        "repositories": len({row["repository_context"] for row in result}),
    }
    return result, counts


def build_plan(
    *,
    post_audit_dir: Path,
    parent_plan_path: Path,
    output_dir: Path,
) -> None:
    lock = acquire_output_lock(output_dir)
    try:
        if output_dir.exists():
            raise FileExistsError(output_dir)
        _verify_coverage(post_audit_dir)
        coverage = post_audit_dir / "git_snapshot_blob_coverage.jsonl"
        missing = post_audit_dir / "missing_blob_objects.jsonl"
        result, counts = make_rows(
            coverage_rows=list(iter_jsonl(coverage)),
            missing_rows=list(iter_jsonl(missing)),
            plan_rows=list(iter_jsonl(parent_plan_path)),
        )
        output_dir.mkdir(parents=True)
        count, digest = write_jsonl(
            output_dir / "missing_blob_remediation_candidates.jsonl", result
        )
        summary = {
            "schema_version": 1,
            "artifact": ARTIFACT,
            "contract": {
                "scope_is_all_remaining_incomplete_parent_snapshots": True,
                "snapshot_missing_is_not_source_identity_evidence": True,
                "source_extension_priority_is_not_authority": True,
                "blob_oid_is_repo_scoped": True,
                "no_label_access": True,
                "no_git_network_or_object_store_mutation": True,
                "manifest_is_not_fetch_authorization": True,
                "frozen_post_coverage_never_modified": True,
            },
            "counts": counts,
            "inputs": {
                "post_blob_coverage_sha256": sha256_file(coverage),
                "post_missing_blob_evidence_sha256": sha256_file(missing),
                "post_complete_marker_sha256": sha256_file(
                    post_audit_dir / "_COMPLETE.json"
                ),
                "parent_plan_sha256": sha256_file(parent_plan_path),
            },
            "behavior": {"version": BEHAVIOR_VERSION},
            "rows_sha256": digest,
        }
        if count != counts["distinct_repository_blob_candidates"]:
            raise ValueError("row count mismatch")
        atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
        provenance_sha = write_provenance(
            output_dir,
            artifact=ARTIFACT,
            producer_sources={"planner_sha256": sha256_file(Path(__file__))},
        )
        atomic_write_bytes(
            output_dir / "_COMPLETE.json",
            pretty_json_bytes(
                {
                    "rows": count,
                    "rows_sha256": digest,
                    "summary_sha256": sha256_file(output_dir / "summary.json"),
                    "provenance_sha256": provenance_sha,
                }
            ),
        )
    finally:
        lock.close()


def verify_completed_plan(
    *,
    output_dir: Path,
    post_audit_dir: Path,
    parent_plan_path: Path,
) -> None:
    verify_artifact(
        output_dir,
        artifact=ARTIFACT,
        rows_filename="missing_blob_remediation_candidates.jsonl",
        expected_inputs={
            "post_blob_coverage_sha256": sha256_file(
                post_audit_dir / "git_snapshot_blob_coverage.jsonl"
            ),
            "post_missing_blob_evidence_sha256": sha256_file(
                post_audit_dir / "missing_blob_objects.jsonl"
            ),
            "post_complete_marker_sha256": sha256_file(
                post_audit_dir / "_COMPLETE.json"
            ),
            "parent_plan_sha256": sha256_file(parent_plan_path),
        },
        expected_behavior_version=BEHAVIOR_VERSION,
        legacy_source_key=("producer_sources", "planner_sha256"),
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--post-audit-dir", required=True, type=Path)
    ap.add_argument("--parent-plan", required=True, type=Path)
    ap.add_argument("--output-dir", required=True, type=Path)
    args = ap.parse_args()
    build_plan(
        post_audit_dir=args.post_audit_dir.resolve(),
        parent_plan_path=args.parent_plan.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
