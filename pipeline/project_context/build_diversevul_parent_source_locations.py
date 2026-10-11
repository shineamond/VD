"""Normal DiverseVul exact-parent source-location resolver.

Consumes the standard blob completeness gate, not historical recovery artifacts.
Reuses the existing Git grep matcher once for every planned parent sample. Any
incomplete parent or mismatch among plan, direct, coverage and exact resolution
fails closed. Source-location authority is scoped to the exact parent only.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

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
    from pipeline.project_context.diversevul_parent_source_location_contract import (
        location_row,
        verified_jsonl,
    )
    from pipeline.project_context.resolve_diversevul_source_identity_parent import (
        build_resolution,
    )
    from pipeline.project_context.resolve_diversevul_source_identity_direct import (
        sample_sort_key,
    )
    import pipeline.project_context.diversevul_parent_source_location_contract as normalization
    import pipeline.project_context.resolve_diversevul_source_identity_parent as parent_engine
    import pipeline.project_context.resolve_diversevul_source_identity_direct as direct_engine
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
    from pipeline.project_context.diversevul_parent_source_location_contract import (
        location_row,
        verified_jsonl,
    )
    from pipeline.project_context.resolve_diversevul_source_identity_parent import (
        build_resolution,
    )
    from pipeline.project_context.resolve_diversevul_source_identity_direct import (
        sample_sort_key,
    )
    import pipeline.project_context.diversevul_parent_source_location_contract as normalization
    import pipeline.project_context.resolve_diversevul_source_identity_parent as parent_engine
    import pipeline.project_context.resolve_diversevul_source_identity_direct as direct_engine

ARTIFACT = {"name": "diversevul_parent_source_locations", "version": 3}
BEHAVIOR_VERSION = 1


def preflight(
    *, plan: list[dict], direct: list[dict], commit: list[dict], coverage: list[dict]
) -> tuple[int, int]:
    plans = {}
    samples = {}
    for r in plan:
        key = r["repository_context"], r["event_commit_id"]
        if (
            key in plans
            or not r["sample_ids"]
            or len(r["sample_ids"]) != r["sample_count"]
        ):
            raise ValueError("duplicate/invalid parent revision plan")
        plans[key] = r
        for sid in r["sample_ids"]:
            if sid in samples:
                raise ValueError("duplicate sample in parent revision plan")
            samples[sid] = r
    ids = {}
    for r in direct:
        if r["status"] != "direct_exact_not_found":
            continue
        sid = r["sample_id"]
        if sid in ids:
            raise ValueError("duplicate direct not-found sample")
        ids[sid] = r
    if set(ids) != set(samples):
        raise ValueError("direct not-found evidence does not cover exact parent scope")
    parents = {}
    blobs = {}
    for rows, dest, label in ((commit, parents, "commit"), (coverage, blobs, "blob")):
        for r in rows:
            key = r["repository_context"], r["event_commit_id"]
            if key in dest:
                raise ValueError(f"duplicate parent {label} audit")
            dest[key] = r
    if set(plans) != set(parents) or set(plans) != set(blobs):
        raise ValueError("commit/blob coverage differs from parent plan")
    for key, plan in plans.items():
        c = parents[key]
        b = blobs[key]
        if (
            c["status"] != "available"
            or b["status"] != "snapshot_complete"
            or b.get("missing_blob_oids") != 0
            or b.get("missing_paths") != 0
        ):
            raise ValueError("parent snapshot not verified blob-complete")
        if (
            plan["parent_commit_id"] != c["resolved_commit_id"]
            or plan["parent_commit_id"] != b["resolved_commit_id"]
            or plan["sample_count"] != c["sample_count"]
            or plan["sample_count"] != b["sample_count"]
            or c["object_store_key"] != b["object_store_key"]
        ):
            raise ValueError("parent commit SHA/store locator/sample scope conflict")
    for sid, plan in samples.items():
        r = ids[sid]
        # Parent planning may use a synthetic event~1 key; the sample must
        # still agree with one of that plan's explicitly bound source events.
        source_events = set(plan.get("source_event_commit_ids") or [])
        source_events.add(plan["event_commit_id"])
        if (
            r["repository_context"] != plan["repository_context"]
            or r["event_commit_id"] not in source_events
        ):
            raise ValueError("direct sample has wrong repository or source event")
    return len(plans), len(samples)


def run(
    *,
    canonical: Path,
    direct: Path,
    parent_plan: Path,
    parent_unresolved: Path,
    commit_coverage: Path,
    blob_gate_dir: Path,
    cache_root: Path,
    output_dir: Path,
    workers: int = 8,
    timeout_seconds: int = 60,
    blob_cache_bytes: int = 134217728,
    plan_chunk_size: int = 16,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if min(workers, timeout_seconds, blob_cache_bytes, plan_chunk_size) < 1:
        raise ValueError("invalid exact-match runtime settings")
    plans = verified_jsonl(parent_plan.parent, parent_plan.name)
    direct_rows = verified_jsonl(direct.parent, direct.name)
    commit_rows = verified_jsonl(commit_coverage.parent, commit_coverage.name)
    gate = blob_gate_dir / "final"
    blob_rows = verified_jsonl(
        gate, "git_snapshot_blob_coverage.jsonl", kind="snapshot"
    )
    gate_summary = json.loads((gate / "summary.json").read_text())
    if gate_summary.get("artifact") != {
        "name": "diversevul_parent_blob_gate",
        "version": 3,
    }:
        raise ValueError(
            "source-location resolver requires the standard complete-blob gate"
        )
    if gate_summary["inputs"]["parent_plan_sha256"] != sha256_file(parent_plan):
        raise ValueError("blob gate does not bind this parent revision plan")
    parents, samples = preflight(
        plan=plans, direct=direct_rows, commit=commit_rows, coverage=blob_rows
    )
    if list(iter_jsonl(parent_unresolved)):
        raise ValueError("unresolved parent events cannot get source authority")
    lock = acquire_output_lock(output_dir)
    try:
        if output_dir.exists():
            raise FileExistsError(output_dir)
        output_dir.mkdir(parents=True)
        resolution = output_dir / "resolution"
        build_resolution(
            canonical_path=canonical,
            direct_resolution_path=direct,
            parent_plan_path=parent_plan,
            parent_unresolved_path=parent_unresolved,
            parent_coverage_path=commit_coverage,
            cache_root=cache_root,
            output_dir=resolution,
            timeout_seconds=timeout_seconds,
            workers=workers,
            blob_cache_bytes=blob_cache_bytes,
            plan_chunk_size=plan_chunk_size,
        )
        raw = verified_jsonl(resolution, "diversevul_source_identity_parent.jsonl")
        if len(raw) != samples:
            raise ValueError("exact resolver did not cover every planned sample")
        result = [location_row(r) for r in raw]
        keys = {r["sample_id"] for r in result}
        if len(keys) != samples:
            raise ValueError("duplicate/missing exact resolver sample")
        for row in result:
            if (
                row["source_occurrence_authority"]
                and row["selected_source_revision"] != row["parent_commit_id"]
            ):
                raise ValueError("selected source revision differs from parent")
        result.sort(key=lambda r: sample_sort_key(r["sample_id"]))
        count, digest = write_jsonl(output_dir / "source_locations.jsonl", result)
        statuses = Counter(r["status"] for r in result)
        summary = {
            "artifact": ARTIFACT,
            "schema_version": 3,
            "contract": {
                "requires_complete_independent_parent_blob_gate": True,
                "no_history_or_frozen_reconciliation_dependency": True,
                "single_parent_git_grep_exact_match": True,
                "labels_never_read": True,
                "offline_network_and_git_mutation_forbidden": True,
                "source_occurrence_authority_is_parent_scoped_only": True,
                "function_identity_authority": False,
                "global_source_identity_authority": False,
            },
            "counts": {
                "samples": count,
                "parent_snapshots": parents,
                "status": dict(sorted(statuses.items())),
                "source_occurrence_authoritative": sum(
                    r["source_occurrence_authority"] for r in result
                ),
                "function_identity_authoritative": 0,
            },
            "inputs": {
                "canonical_sha256": sha256_file(canonical),
                "direct_resolution_sha256": sha256_file(direct),
                "parent_plan_sha256": sha256_file(parent_plan),
                "parent_unresolved_sha256": sha256_file(parent_unresolved),
                "commit_coverage_sha256": sha256_file(commit_coverage),
                "blob_gate_summary_sha256": sha256_file(gate / "summary.json"),
                "blob_gate_marker_sha256": sha256_file(gate / "_COMPLETE.json"),
                "blob_coverage_sha256": sha256_file(
                    gate / "git_snapshot_blob_coverage.jsonl"
                ),
            },
            "selection": {
                "workers": workers,
                "timeout_seconds": timeout_seconds,
                "blob_cache_bytes_per_worker": blob_cache_bytes,
                "plan_chunk_size": plan_chunk_size,
            },
            "behavior": {"version": BEHAVIOR_VERSION},
            "rows_sha256": digest,
            "resolution_complete_sha256": sha256_file(resolution / "_COMPLETE.json"),
        }
        atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
        provenance_sha = write_provenance(
            output_dir,
            artifact=ARTIFACT,
            producer_sources={
                "v3_sha256": sha256_file(Path(__file__)),
                "normalizer_sha256": sha256_file(Path(normalization.__file__)),
                "parent_engine_sha256": sha256_file(Path(parent_engine.__file__)),
                "direct_engine_sha256": sha256_file(Path(direct_engine.__file__)),
            },
        )
        atomic_write_bytes(
            output_dir / "_COMPLETE.json",
            pretty_json_bytes(
                {
                    "rows": count,
                    "rows_sha256": digest,
                    "summary_sha256": sha256_file(output_dir / "summary.json"),
                    "resolution_complete_sha256": summary["resolution_complete_sha256"],
                    "provenance_sha256": provenance_sha,
                }
            ),
        )
    finally:
        lock.close()


def verify_completed_source_locations(
    *,
    output_dir: Path,
    gate: Path,
    canonical: Path,
    direct: Path,
    parent_plan: Path,
    parent_unresolved: Path,
    commit_coverage: Path,
    workers: int,
    timeout_seconds: int,
    blob_cache_bytes: int,
    plan_chunk_size: int,
) -> None:
    summary = verify_artifact(
        output_dir,
        artifact=ARTIFACT,
        rows_filename="source_locations.jsonl",
        expected_inputs={
            "canonical_sha256": sha256_file(canonical),
            "direct_resolution_sha256": sha256_file(direct),
            "parent_plan_sha256": sha256_file(parent_plan),
            "parent_unresolved_sha256": sha256_file(parent_unresolved),
            "commit_coverage_sha256": sha256_file(commit_coverage),
            "blob_gate_summary_sha256": sha256_file(gate / "summary.json"),
            "blob_gate_marker_sha256": sha256_file(gate / "_COMPLETE.json"),
            "blob_coverage_sha256": sha256_file(
                gate / "git_snapshot_blob_coverage.jsonl"
            ),
        },
        expected_behavior_version=BEHAVIOR_VERSION,
        legacy_source_key=("producer_sources", "v3_sha256"),
    )
    marker = json.loads((output_dir / "_COMPLETE.json").read_text())
    resolution_sha = sha256_file(output_dir / "resolution/_COMPLETE.json")
    if (
        marker.get("resolution_complete_sha256") != resolution_sha
        or summary.get("resolution_complete_sha256") != resolution_sha
        or summary.get("counts", {}).get("samples") != marker.get("rows")
    ):
        raise ValueError("source-location resolution checksum/count mismatch")
    if summary.get("selection") != {
        "workers": workers,
        "timeout_seconds": timeout_seconds,
        "blob_cache_bytes_per_worker": blob_cache_bytes,
        "plan_chunk_size": plan_chunk_size,
    }:
        raise ValueError("stale source-location selection")


def main() -> None:
    ap = argparse.ArgumentParser()
    for name in (
        "canonical",
        "direct",
        "parent-plan",
        "parent-unresolved",
        "commit-coverage",
        "blob-gate-dir",
        "cache-root",
        "output-dir",
    ):
        ap.add_argument("--" + name, type=Path, required=True)
    ap.add_argument("--check-existing", action="store_true")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--timeout-seconds", type=int, default=60)
    ap.add_argument("--blob-cache-bytes", type=int, default=134217728)
    ap.add_argument("--plan-chunk-size", type=int, default=16)
    a = ap.parse_args()
    if a.check_existing:
        verify_completed_source_locations(
            output_dir=a.output_dir.resolve(),
            gate=a.blob_gate_dir.resolve() / "final",
            canonical=a.canonical.resolve(),
            direct=a.direct.resolve(),
            parent_plan=a.parent_plan.resolve(),
            parent_unresolved=a.parent_unresolved.resolve(),
            commit_coverage=a.commit_coverage.resolve(),
            workers=a.workers,
            timeout_seconds=a.timeout_seconds,
            blob_cache_bytes=a.blob_cache_bytes,
            plan_chunk_size=a.plan_chunk_size,
        )
        return
    run(
        canonical=a.canonical.resolve(),
        direct=a.direct.resolve(),
        parent_plan=a.parent_plan.resolve(),
        parent_unresolved=a.parent_unresolved.resolve(),
        commit_coverage=a.commit_coverage.resolve(),
        blob_gate_dir=a.blob_gate_dir.resolve(),
        cache_root=a.cache_root.resolve(),
        output_dir=a.output_dir.resolve(),
        workers=a.workers,
        timeout_seconds=a.timeout_seconds,
        blob_cache_bytes=a.blob_cache_bytes,
        plan_chunk_size=a.plan_chunk_size,
    )


if __name__ == "__main__":
    main()
