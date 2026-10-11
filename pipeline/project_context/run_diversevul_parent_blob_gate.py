"""Standard DiverseVul parent blob completeness and recovery gate.

For a new object store: audit -> plan only missing objects -> readiness ->
explicitly authorized bounded exact-SHA recovery -> re-audit affected parents ->
immutable complete-coverage snapshot. Never run parent source matching before
the final gate. Old remediation waves are not needed by this runner.

The initial census is always created or verified inside the current gate.
External migration-era coverage artifacts cannot substitute for an audit.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from pipeline.project_context.diversevul_parent_provenance import (
        verify_artifact,
        write_provenance,
    )
    from pipeline.project_context.plan_remaining_diversevul_parent_blobs import (
        verify_completed_plan,
    )
    from pipeline.project_context.reuse_diversevul_final_parent_blobs_offline import (
        verify_completed_reuse,
    )
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.audit_git_snapshot_blob_coverage import (
        build_audit as audit_snapshots,
    )
    from pipeline.project_context.audit_diversevul_parent_blob_sources import (
        build_audit as audit_sources,
    )
    from pipeline.project_context.plan_remaining_diversevul_parent_blobs import (
        build_plan as plan_missing,
        make_rows,
    )
    from pipeline.project_context.git_parent_blob_coverage_contract import (
        read_verified_blob_coverage as _check_coverage,
        merge_exact_parent_reaudit as build_merged_previous_coverage,
    )
    from pipeline.project_context.remediate_diversevul_parent_blobs import (
        build as remediate_blobs,
    )
    from pipeline.project_context.reuse_diversevul_final_parent_blobs_offline import (
        run as reuse_local_aliases,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.project_context.diversevul_parent_provenance import (
        verify_artifact,
        write_provenance,
    )
    from pipeline.project_context.plan_remaining_diversevul_parent_blobs import (
        verify_completed_plan,
    )
    from pipeline.project_context.reuse_diversevul_final_parent_blobs_offline import (
        verify_completed_reuse,
    )
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.audit_git_snapshot_blob_coverage import (
        build_audit as audit_snapshots,
    )
    from pipeline.project_context.audit_diversevul_parent_blob_sources import (
        build_audit as audit_sources,
    )
    from pipeline.project_context.plan_remaining_diversevul_parent_blobs import (
        build_plan as plan_missing,
        make_rows,
    )
    from pipeline.project_context.git_parent_blob_coverage_contract import (
        read_verified_blob_coverage as _check_coverage,
        merge_exact_parent_reaudit as build_merged_previous_coverage,
    )
    from pipeline.project_context.remediate_diversevul_parent_blobs import (
        build as remediate_blobs,
    )
    from pipeline.project_context.reuse_diversevul_final_parent_blobs_offline import (
        run as reuse_local_aliases,
    )

ARTIFACT = {"name": "diversevul_parent_blob_gate", "version": 3}
BEHAVIOR_VERSION = 1


def validate_initial(
    plan_path: Path, initial: Path
) -> tuple[list[dict], list[dict], list[dict]]:
    import hashlib

    rows = _check_coverage(initial)
    summary = json.loads((initial / "summary.json").read_text())
    if summary["inputs"].get("plan_sha256") != sha256_file(plan_path):
        raise ValueError("initial snapshot audit does not bind parent plan")
    plans = list(iter_jsonl(plan_path))
    p = {(r["repository_context"], r["event_commit_id"]): r for r in plans}
    r = {(row["repository_context"], row["event_commit_id"]): row for row in rows}
    if len(p) != len(plans) or len(r) != len(rows) or p.keys() != r.keys():
        raise ValueError("initial snapshot audit does not exactly cover parent plan")
    for key, plan in p.items():
        cov = r[key]
        if (
            plan["parent_commit_id"] != cov["resolved_commit_id"]
            or plan["sample_count"] != cov["sample_count"]
            or cov["status"] not in {"snapshot_complete", "snapshot_incomplete"}
            or (
                cov["status"] == "snapshot_complete"
                and (cov.get("missing_blob_oids") != 0 or cov.get("missing_paths") != 0)
            )
        ):
            raise ValueError("parent commit/sample/coverage mismatch")
    missing = list(iter_jsonl(initial / "missing_blob_objects.jsonl"))
    demands, _ = make_rows(coverage_rows=rows, missing_rows=missing, plan_rows=plans)
    return rows, missing, plans


def compose_final(initial: list[dict], post: list[dict]) -> list[dict]:
    merged = build_merged_previous_coverage(initial, post)
    if any(
        r["status"] != "snapshot_complete"
        or r.get("missing_blob_oids") != 0
        or r.get("missing_paths") != 0
        for r in merged
    ):
        raise ValueError("post-remediation Git blob audit has incomplete snapshots")
    return merged


def write_final(
    *,
    output_dir: Path,
    initial_coverage: Path,
    post_coverage: Path | None,
    initial_rows: list[dict],
    post_rows: list[dict],
    source_plan: Path,
    remediation: Path | None,
) -> None:
    if output_dir.exists():
        raise FileExistsError("final gate artifact already exists")
    merged = compose_final(initial_rows, post_rows)
    output_dir.mkdir(parents=True)
    count, digest = write_jsonl(output_dir / "git_snapshot_blob_coverage.jsonl", merged)
    _, missing_sha = write_jsonl(output_dir / "missing_blob_objects.jsonl", [])
    summary = {
        "artifact": ARTIFACT,
        "schema_version": 3,
        "contract": {
            "initial_coverage_must_cover_every_planned_parent": True,
            "all_git_blob_objects_verified_by_offline_audit": True,
            "post_recovery_audits_exactly_incomplete_scope": True,
            "zero_missing_objects_required_for_source_matching": True,
            "network_remediation_requires_explicit_authorization": True,
            "historical_reconciliation_not_required": True,
            "labels_never_read": True,
            "source_and_function_identity_not_inferred": True,
        },
        "counts": {
            "rows": count,
            "status": dict(sorted(Counter(x["status"] for x in merged).items())),
            "initial_incomplete": sum(
                r["status"] == "snapshot_incomplete" for r in initial_rows
            ),
            "post_recovery_reaudited": len(post_rows),
            "missing_evidence_rows": 0,
        },
        "inputs": {
            "parent_plan_sha256": sha256_file(source_plan),
            "initial_coverage_sha256": sha256_file(
                initial_coverage / "git_snapshot_blob_coverage.jsonl"
            ),
            "initial_marker_sha256": sha256_file(initial_coverage / "_COMPLETE.json"),
            "post_coverage_sha256": (
                sha256_file(post_coverage / "git_snapshot_blob_coverage.jsonl")
                if post_coverage
                else None
            ),
            "post_marker_sha256": (
                sha256_file(post_coverage / "_COMPLETE.json") if post_coverage else None
            ),
            "remediation_summary_sha256": (
                sha256_file(remediation / "summary.json") if remediation else None
            ),
        },
        "behavior": {"version": BEHAVIOR_VERSION},
        "rows_sha256": digest,
        "missing_blob_objects_sha256": missing_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    provenance_sha = write_provenance(
        output_dir,
        artifact=ARTIFACT,
        producer_sources={"runner_sha256": sha256_file(Path(__file__))},
    )
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "rows": count,
                "missing_evidence_rows": 0,
                "rows_sha256": digest,
                "missing_blob_objects_sha256": missing_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
                "provenance_sha256": provenance_sha,
            }
        ),
    )


def affected_plan(plan_rows: list[dict], initial_rows: list[dict]) -> list[dict]:
    incomplete = {
        (r["repository_context"], r["event_commit_id"]): r
        for r in initial_rows
        if r["status"] == "snapshot_incomplete"
    }
    affected = []
    for plan in plan_rows:
        key = plan["repository_context"], plan["event_commit_id"]
        if key in incomplete:
            affected.append(plan)
    if len(affected) != len(incomplete):
        raise ValueError("cannot plan all incomplete parent revisions")
    return sorted(
        affected, key=lambda x: (x["repository_context"], x["event_commit_id"])
    )


def enrich_access_hints(base: Path, manifest: Path, output_dir: Path) -> Path:
    """Add *unverified* mirror URL candidates; never alter readiness in place."""
    if output_dir.exists():
        complete = output_dir / "_COMPLETE.json"
        if not complete.exists():
            raise ValueError("partial mirror-enriched readiness")
        c = json.loads(complete.read_text())
        summ = json.loads((output_dir / "summary.json").read_text())
        verify_artifact(
            output_dir,
            artifact={
                "name": "diversevul_parent_blob_mirror_access_hints",
                "version": 1,
            },
            rows_filename="missing_blob_source_readiness.jsonl",
            expected_inputs={
                "base_sha256": sha256_file(
                    base / "missing_blob_source_readiness.jsonl"
                ),
                "mirror_manifest_sha256": sha256_file(manifest),
            },
            expected_behavior_version=BEHAVIOR_VERSION,
            legacy_source_key=("producer_sha256",),
        )
        return output_dir / "missing_blob_source_readiness.jsonl"
    locators = json.loads(manifest.read_text())["repositories"]
    original = list(iter_jsonl(base / "missing_blob_source_readiness.jsonl"))
    result = []
    enriched = 0
    for row in original:
        repo = row["repository_context"]
        candidates = list(locators.get(repo, []))
        if (
            not isinstance(candidates, list)
            or len(candidates) > 3
            or len(candidates) != len(set(candidates))
        ):
            raise ValueError("invalid mirror candidate manifest")
        if not all(
            isinstance(url, str)
            and url.startswith("https://")
            and "@" not in url
            and "#" not in url
            and "?" not in url
            for url in candidates
        ):
            raise ValueError("unsafe unverified mirror URL")
        current = list(row["external_locator_candidates"])
        if not current and candidates:
            updated = {
                **row,
                "external_locator_candidates": candidates,
                "external_locator_basis": "additional_curated_mirror_candidate_unverified",
                "external_locator_verified": False,
                "fetch_authorized": False,
            }
            result.append(updated)
            enriched += 1
        else:
            result.append(row)
    output_dir.mkdir(parents=True)
    n, digest = write_jsonl(output_dir / "missing_blob_source_readiness.jsonl", result)
    summ = {
        "artifact": {
            "name": "diversevul_parent_blob_mirror_access_hints",
            "version": 1,
        },
        "contract": {
            "access_hints_are_not_git_authority": True,
            "fetch_authorized": False,
        },
        "counts": {"rows": n, "added_mirror_hints": enriched},
        "inputs": {
            "base_sha256": sha256_file(base / "missing_blob_source_readiness.jsonl"),
            "mirror_manifest_sha256": sha256_file(manifest),
        },
        "behavior": {"version": BEHAVIOR_VERSION},
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summ))
    provenance_sha = write_provenance(
        output_dir,
        artifact=summ["artifact"],
        producer_sources={"runner_sha256": sha256_file(Path(__file__))},
    )
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "rows": n,
                "rows_sha256": digest,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
                "provenance_sha256": provenance_sha,
            }
        ),
    )
    return output_dir / "missing_blob_source_readiness.jsonl"


def run(
    *,
    plan_path: Path,
    cache_root: Path,
    output_root: Path,
    primevul_cache_root: Path,
    curated_candidates: Path,
    frozen_candidates: Path,
    mirrors: Path,
    extra_mirror_candidates: Path | None = None,
    allow_network_and_write: bool = False,
    min_free_gib: int = 20,
    max_blob_mib: int = 16,
    timeout_seconds: int = 45,
    audit_timeout_seconds: int = 30,
    workers: int = 8,
    max_cached_oids: int = 300000,
    max_attempts_this_run: int | None = None,
) -> None:
    if (
        min(
            min_free_gib,
            max_blob_mib,
            timeout_seconds,
            audit_timeout_seconds,
            workers,
            max_cached_oids,
        )
        < 1
    ):
        raise ValueError("invalid safety settings")
    # This lock covers orchestration only; acquisition has its own immutable
    # intent and append-only journal for retries after interruption.
    gate_lock = acquire_output_lock(output_root)
    try:
        final = output_root / "final"
        initial = output_root / "initial"
        if final.exists():
            raise FileExistsError(
                "complete or partial gate already exists; inspect artifact"
            )
        if not initial.exists():
            audit_snapshots(
                plan_path=plan_path,
                cache_root=cache_root,
                output_dir=initial,
                timeout_seconds=audit_timeout_seconds,
                workers=workers,
                max_cached_oids=max_cached_oids,
            )
        initial_rows, missing_rows, plans = validate_initial(plan_path, initial)
        incomplete = affected_plan(plans, initial_rows)
        if not incomplete:
            write_final(
                output_dir=final,
                initial_coverage=initial,
                post_coverage=None,
                initial_rows=initial_rows,
                post_rows=[],
                source_plan=plan_path,
                remediation=None,
            )
            print(
                "GATE_COMPLETE complete_parents=" + str(len(initial_rows)), flush=True
            )
            return
        if not output_root.exists():
            output_root.mkdir(parents=True)
        missing_plan = output_root / "missing_plan"
        if not missing_plan.exists():
            plan_missing(
                post_audit_dir=initial,
                parent_plan_path=plan_path,
                output_dir=missing_plan,
            )
        verify_completed_plan(
            output_dir=missing_plan,
            post_audit_dir=initial,
            parent_plan_path=plan_path,
        )
        readiness = output_root / "readiness"
        if not readiness.exists():
            audit_sources(
                missing_plan_path=missing_plan
                / "missing_blob_remediation_candidates.jsonl",
                primevul_cache_root=primevul_cache_root,
                curated_candidates_path=curated_candidates,
                frozen_candidates_path=frozen_candidates,
                mirrors_path=mirrors,
                output_dir=readiness,
                timeout_seconds=90,
            )
        else:
            marker = json.loads((readiness / "_COMPLETE.json").read_text())
            summ = json.loads((readiness / "summary.json").read_text())
            if marker["rows_sha256"] != sha256_file(
                readiness / "missing_blob_source_readiness.jsonl"
            ) or (
                summ["inputs"]["missing_plan_sha256"]
                != sha256_file(
                    missing_plan / "missing_blob_remediation_candidates.jsonl"
                )
            ):
                raise ValueError("partial/stale readiness")
        if not allow_network_and_write:
            raise RuntimeError(
                f"{len(incomplete)} parent trees need missing blobs; planning is complete at {output_root}. "
                "Explicit --allow-network-and-write required to remediate."
            )
        local_reuse = output_root / "local_alias_reuse"
        if not (local_reuse / "_COMPLETE.json").exists():
            if local_reuse.exists():
                raise ValueError("partial local alias reuse evidence")
            reuse_local_aliases(
                missing_path=initial / "missing_blob_objects.jsonl",
                diversevul_store=cache_root,
                primevul_store=primevul_cache_root,
                output_dir=local_reuse,
                min_free_gib=min_free_gib,
                max_blob_mib=max_blob_mib,
                timeout_seconds=timeout_seconds,
            )
        verify_completed_reuse(
            output_dir=local_reuse,
            missing_path=initial / "missing_blob_objects.jsonl",
            min_free_gib=min_free_gib,
            max_blob_mib=max_blob_mib,
            timeout_seconds=timeout_seconds,
        )
        actual_readiness = readiness / "missing_blob_source_readiness.jsonl"
        if extra_mirror_candidates is not None:
            actual_readiness = enrich_access_hints(
                readiness,
                extra_mirror_candidates,
                output_root / "mirror_hints",
            )
        remediation = output_root / "remediation"
        if not (remediation / "_COMPLETE.json").exists():
            remediate_blobs(
                missing_plan=missing_plan / "missing_blob_remediation_candidates.jsonl",
                readiness=actual_readiness,
                destination_root=cache_root,
                output_dir=remediation,
                allow_network_and_write=True,
                min_free_gib=min_free_gib,
                max_blob_mib=max_blob_mib,
                timeout_seconds=timeout_seconds,
                max_attempts_this_run=max_attempts_this_run,
                preferred_repository="github.com/mdadams/jasper",
            )
        if not (remediation / "_COMPLETE.json").exists():
            raise RuntimeError("remediation paused; resume with identical inputs")
        rc = json.loads((remediation / "_COMPLETE.json").read_text())
        if rc["attempts_sha256"] != sha256_file(remediation / "attempts.jsonl") or rc[
            "summary_sha256"
        ] != sha256_file(remediation / "summary.json"):
            raise ValueError("remediation output corrupt")
        affected_path = output_root / "affected_plan.jsonl"
        if not affected_path.exists():
            write_jsonl(affected_path, incomplete)
        elif list(iter_jsonl(affected_path)) != incomplete:
            raise ValueError("post-recovery affected plan changed")
        post = output_root / "post_audit"
        if not post.exists():
            audit_snapshots(
                plan_path=affected_path,
                cache_root=cache_root,
                output_dir=post,
                timeout_seconds=audit_timeout_seconds,
                workers=workers,
                max_cached_oids=max_cached_oids,
            )
        post_rows = _check_coverage(post)
        write_final(
            output_dir=final,
            initial_coverage=initial,
            post_coverage=post,
            initial_rows=initial_rows,
            post_rows=post_rows,
            source_plan=plan_path,
            remediation=remediation,
        )
        print("GATE_COMPLETE post_recovery_parents=" + str(len(post_rows)), flush=True)
    finally:
        gate_lock.close()


def verify_completed_gate(*, final_dir: Path, parent_plan: Path) -> None:
    """Verify an old or new completed gate without writing or fetching.

    Source digests describe historical production in immutable provenance.
    They are never compared to the SHA of this (possibly reformatted) script.
    """
    summary = verify_artifact(
        final_dir,
        artifact=ARTIFACT,
        rows_filename="git_snapshot_blob_coverage.jsonl",
        expected_inputs={"parent_plan_sha256": sha256_file(parent_plan)},
        expected_behavior_version=BEHAVIOR_VERSION,
        legacy_source_key=("producer_sha256",),
        missing_filename="missing_blob_objects.jsonl",
    )
    if summary.get("counts", {}).get("status") != {
        "snapshot_complete": summary["counts"]["rows"]
    }:
        raise ValueError("parent blob gate is incomplete")
    if summary["counts"]["missing_evidence_rows"] != 0:
        raise ValueError("parent blob gate has missing evidence")
    if any(
        row["status"] != "snapshot_complete"
        or row.get("missing_blob_oids") != 0
        or row.get("missing_paths") != 0
        for row in iter_jsonl(final_dir / "git_snapshot_blob_coverage.jsonl")
    ):
        raise ValueError("parent blob gate rows are incomplete")


def main() -> None:
    ap = argparse.ArgumentParser()
    for name in (
        "plan",
        "cache-root",
        "output-root",
        "primevul-cache-root",
        "curated-candidates",
        "frozen-candidates",
        "mirrors",
    ):
        ap.add_argument("--" + name, required=True, type=Path)
    ap.add_argument("--extra-mirror-candidates", type=Path)
    ap.add_argument("--allow-network-and-write", action="store_true")
    ap.add_argument("--min-free-gib", type=int, default=20)
    ap.add_argument("--max-blob-mib", type=int, default=16)
    ap.add_argument("--timeout-seconds", type=int, default=45)
    ap.add_argument("--audit-timeout-seconds", type=int, default=30)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--max-cached-oids", type=int, default=300000)
    ap.add_argument("--max-attempts-this-run", type=int)
    a = ap.parse_args()
    run(
        plan_path=a.plan.resolve(),
        cache_root=a.cache_root.resolve(),
        output_root=a.output_root.resolve(),
        primevul_cache_root=a.primevul_cache_root.resolve(),
        curated_candidates=a.curated_candidates.resolve(),
        frozen_candidates=a.frozen_candidates.resolve(),
        mirrors=a.mirrors.resolve(),
        extra_mirror_candidates=(
            a.extra_mirror_candidates.resolve() if a.extra_mirror_candidates else None
        ),
        allow_network_and_write=a.allow_network_and_write,
        min_free_gib=a.min_free_gib,
        max_blob_mib=a.max_blob_mib,
        timeout_seconds=a.timeout_seconds,
        audit_timeout_seconds=a.audit_timeout_seconds,
        workers=a.workers,
        max_cached_oids=a.max_cached_oids,
        max_attempts_this_run=a.max_attempts_this_run,
    )


if __name__ == "__main__":
    main()
