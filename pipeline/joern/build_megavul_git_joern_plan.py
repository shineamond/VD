"""Build an offline MegaVul Joern plan from frozen direct occurrence evidence.

Only exact-unique occurrences at the declared revision and path are eligible.
Their *scoped* source-revision authority permits Joern materialization, not
source/function identity, ranking or training authorization. No source search,
Git fetch, Joern execution or existing-artifact rewrite is performed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import (
    atomic_write_bytes,
    iter_jsonl,
    pretty_json_bytes,
    sha256_file,
    write_jsonl,
)
from pipeline.joern import build_diversevul_git_joern_plan as diverse_plan
from pipeline.joern import build_git_authoritative_joern_plan as shared_plan
from pipeline.joern.git_authoritative_joern_common import safe_repository_path
from pipeline.output_lock import output_lock
from pipeline.project_context.diversevul_parent_provenance import (
    verify_artifact,
    write_provenance,
)
from pipeline.project_context.verify_megavul_git_source_direct import (
    safe_path,
    verify_output,
)

ARTIFACT = {"name": "megavul_git_joern_plan", "version": 1}
BEHAVIOR_VERSION = 1
ROWS = "revision_clusters.jsonl"
DIRECT_ROWS = "megavul_source_verification.jsonl"
COVERAGE_ROWS = "git_object_store_coverage.jsonl"
AUTHORITY_BASIS = "megavul_declared_revision_path_exact_occurrence"
METHOD = "megavul_declared_path_exact_unique_occurrence"
HEX40 = re.compile(r"[0-9a-f]{40}\Z")

CONTRACT = {
    "only_declared_path_exact_unique_occurrences": True,
    "source_revision_authority_scope": "declared_repository_revision_path",
    "source_revision_authority_basis": AUTHORITY_BASIS,
    "before_parent_relation_required_by_direct_v2": True,
    "source_identity_authority": False,
    "function_identity_authority": False,
    "training_authorized": False,
    "ranking_authorized": False,
    "one_target_per_repository_revision_file": True,
    "git_blob_oid_verified_at_exact_tree_path": True,
    "file_sha256_from_offline_git_blob": True,
    "no_network_or_source_search": True,
    "shared_raw_joern_input_compatible": True,
}


def inputs(direct_dir: Path, coverage_dir: Path) -> dict[str, str]:
    return {
        "direct_complete_sha256": sha256_file(direct_dir / "_COMPLETE.json"),
        "direct_rows_sha256": sha256_file(direct_dir / DIRECT_ROWS),
        "coverage_rows_sha256": sha256_file(coverage_dir / COVERAGE_ROWS),
    }


def verified_direct(
    *, plan: Path, endpoints: Path, canonical: Path, direct_dir: Path,
    coverage_dir: Path,
) -> dict:
    return verify_output(
        output_dir=direct_dir,
        plan_path=plan,
        endpoint_path=endpoints,
        canonical_path=canonical,
        coverage_dir=coverage_dir,
    )


def eligible_clusters(direct_dir: Path, coverage_dir: Path) -> tuple[dict, Counter]:
    """Preserve the declared-path scope, including rejected endpoint accounting."""
    stores = shared_plan.direct_store_index(coverage_dir / COVERAGE_ROWS)
    clusters = {}
    statuses: Counter[str] = Counter()
    seen = set()
    for row in iter_jsonl(direct_dir / DIRECT_ROWS):
        sid = row["sample_id"]
        if sid in seen:
            raise ValueError(f"duplicate MegaVul direct endpoint: {sid}")
        seen.add(sid)
        statuses[row["status"]] += 1
        if row["status"] != "exact_unique_occurrence":
            continue
        if (
            row.get("source_occurrence_verified") is not True
            or row.get("candidate_revision_verified") is not True
            or row.get("source_identity_verified") is not False
            or row.get("function_identity_verified") is not False
            or row.get("training_authorized") is not False
        ):
            raise ValueError(f"unsafe MegaVul Joern eligibility: {sid}")

        repo = row["repository_context"]
        revision = row["candidate_revision"]
        path = row["file_path"]
        oid = row["blob_oid"]
        start, end = row.get("line_start"), row.get("line_end")
        if (
            not isinstance(sid, str) or not sid
            or any(ch in sid for ch in "\r\n\t\0")
            or not isinstance(repo, str) or not repo
            or not isinstance(revision, str) or not HEX40.fullmatch(revision)
            or not isinstance(path, str) or not safe_path(path)
            or not isinstance(oid, str) or not HEX40.fullmatch(oid)
            or type(start) is not int or type(end) is not int
            or start < 1 or end < start
        ):
            raise ValueError(f"invalid MegaVul exact occurrence: {sid}")
        safe_repository_path(path)
        store = stores.get((repo, revision))
        if store is None:
            raise ValueError(f"missing exact revision coverage for {sid}")

        key = (repo, revision)
        if key not in clusters:
            cluster = shared_plan.new_cluster(repo, revision)
            cluster["store_candidates"].add(("direct", store))
            cluster["expected_store_key"] = store
            clusters[key] = cluster
        cluster = clusters[key]
        if cluster["expected_store_key"] != store:
            raise ValueError(f"conflicting object-store locator for {repo}@{revision}")

        target = cluster["target_files"].setdefault(
            path,
            {
                "repository_path": path,
                "expected_git_blob_oid": oid,
                "source_unit_ids": set(),
                "samples": [],
            },
        )
        if target["expected_git_blob_oid"] != oid:
            raise ValueError(f"conflicting Git blob OID for {repo}@{revision}:{path}")

        source_unit = shared_plan.stable_id("megavul_unit", repo, revision, path)
        if sid in cluster["sample_ids"]:
            raise ValueError(f"duplicate MegaVul Joern sample: {sid}")
        cluster["sample_ids"].add(sid)
        target["source_unit_ids"].add(source_unit)
        target["samples"].append(
            {
                "sample_id": sid,
                "source_unit_id": source_unit,
                "target_line_start": start,
                "target_line_end": end,
                "label": None,
                "orig_split": None,
                "side": row["side"],
                "source_record_ordinal": row["source_record_ordinal"],
            }
        )
        cluster["resolution_methods"][METHOD] += 1
        cluster["orig_split"]["None"] += 1

    return clusters, statuses


def plan_rows(clusters: dict) -> list[dict]:
    rows = []
    for key in sorted(clusters):
        group = shared_plan.finalize_cluster(clusters[key])
        group["source_revision_authority_basis"] = AUTHORITY_BASIS
        group["source_occurrence_authority"] = True
        group["source_occurrence_scope"] = "declared_repository_revision_path"
        group["source_identity_authority"] = False
        group["function_identity_authority"] = False
        group["training_authorized"] = False
        group["ranking_authorized"] = False
        group["object_store_selection_reason"] = "megavul_exact_revision_coverage"
        rows.append(group)
    return rows


def verify_completed_plan(
    *, output_dir: Path, plan: Path, endpoints: Path, canonical: Path,
    direct_dir: Path, coverage_dir: Path,
) -> dict:
    direct_summary = verified_direct(
        plan=plan, endpoints=endpoints, canonical=canonical,
        direct_dir=direct_dir, coverage_dir=coverage_dir,
    )
    expected = {ROWS, "summary.json", "provenance.json", "_COMPLETE.json"}
    if output_dir.is_symlink() or not output_dir.is_dir():
        raise ValueError("MegaVul Joern plan absent or symlink")
    actual = {
        p.relative_to(output_dir).as_posix()
        for p in output_dir.rglob("*")
        if p.is_file() or p.is_symlink()
    }
    if actual != expected or any(p.is_symlink() for p in output_dir.rglob("*")):
        raise ValueError("MegaVul Joern plan file set mismatch")
    summary = verify_artifact(
        output_dir, artifact=ARTIFACT, rows_filename=ROWS,
        expected_inputs=inputs(direct_dir, coverage_dir),
        expected_behavior_version=BEHAVIOR_VERSION,
        legacy_source_key=("not_a_legacy_artifact",),
    )
    marker = json.loads((output_dir / "_COMPLETE.json").read_text())
    counts = summary.get("counts", {})
    if (
        summary.get("contract") != CONTRACT
        or counts.get("samples") != direct_summary["counts"]["exact_occurrences"]
        or counts.get("excluded_endpoints") != (
            direct_summary["counts"]["endpoints"] - counts["samples"]
        )
        or marker.get("samples") != counts["samples"]
        or marker.get("target_files") != counts.get("target_files")
    ):
        raise ValueError("MegaVul Joern selection/authority contract mismatch")

    samples = 0
    target_files = 0
    last_key = None
    for cluster in iter_jsonl(output_dir / ROWS):
        key = (cluster["repository_context"], cluster["source_revision_id"])
        if last_key is not None and last_key >= key:
            raise ValueError("MegaVul Joern plan cluster order/uniqueness mismatch")
        last_key = key
        if (
            cluster.get("source_revision_authority") is not True
            or cluster.get("source_revision_authority_basis") != AUTHORITY_BASIS
            or cluster.get("source_occurrence_authority") is not True
            or cluster.get("source_identity_authority") is not False
            or cluster.get("function_identity_authority") is not False
            or cluster.get("training_authorized") is not False
            or cluster.get("ranking_authorized") is not False
            or cluster.get("object_store_domain") != "direct"
        ):
            raise ValueError("MegaVul Joern cluster authority mismatch")
        for target in cluster["target_files"]:
            target_files += 1
            samples += len(target["samples"])
    if samples != counts["samples"] or target_files != counts["target_files"]:
        raise ValueError("MegaVul Joern plan row accounting mismatch")
    return summary


def build_plan(
    *, plan: Path, endpoints: Path, canonical: Path, direct_dir: Path,
    coverage_dir: Path, cache_root: Path, output_dir: Path,
    workers: int = 4, timeout_seconds: int = 120,
) -> None:
    if not 1 <= workers <= 32 or timeout_seconds < 1:
        raise ValueError("invalid MegaVul Joern plan worker/timeout limits")
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    with output_lock(output_dir):
        if output_dir.exists() or output_dir.is_symlink():
            raise FileExistsError(output_dir)
        source_summary = verified_direct(
            plan=plan, endpoints=endpoints, canonical=canonical,
            direct_dir=direct_dir, coverage_dir=coverage_dir,
        )
        clusters, statuses = eligible_clusters(direct_dir, coverage_dir)
        if statuses != Counter(source_summary["counts"]["status"]):
            raise ValueError("MegaVul Joern plan direct status accounting mismatch")

        by_repo = defaultdict(list)
        for (repo, revision), group in clusters.items():
            # The shared enrichment function operates on per-revision views.
            # The nested target dictionaries are shared, so it fills their
            # expected_source_sha256 before finalization below.
            by_repo[repo].append({
                **group,
                "object_store_key": group["expected_store_key"],
                "source_revision_id": revision,
            })
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(diverse_plan.enrich_repo, repo, groups, cache_root, timeout_seconds)
                for repo, groups in by_repo.items()
            ]
            checked = sum(future.result() for future in as_completed(futures))

        rows = plan_rows(clusters)
        samples = sum(row["sample_count"] for row in rows)
        targets = sum(row["target_file_count"] for row in rows)
        if checked != targets or samples != source_summary["counts"]["exact_occurrences"]:
            raise ValueError("MegaVul Joern materialization plan coverage mismatch")

        output_dir.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix=".megavul-joern-plan-", dir=output_dir.parent,
        ) as scratch:
            staged = Path(scratch) / "plan"
            staged.mkdir()
            row_count, row_sha = write_jsonl(staged / ROWS, rows)
            summary = {
                "artifact": ARTIFACT,
                "schema_version": 1,
                "behavior": {"version": BEHAVIOR_VERSION},
                "contract": CONTRACT,
                "inputs": inputs(direct_dir, coverage_dir),
                "counts": {
                    "rows": row_count,
                    "revision_clusters": row_count,
                    "target_files": targets,
                    "samples": samples,
                    "excluded_endpoints": source_summary["counts"]["endpoints"] - samples,
                    "direct_status": dict(sorted(statuses.items())),
                },
            }
            atomic_write_bytes(staged / "summary.json", pretty_json_bytes(summary))
            provenance_sha = write_provenance(
                staged, artifact=ARTIFACT,
                producer_sources={
                    "megavul_joern_planner_sha256": sha256_file(Path(__file__)),
                    "shared_joern_plan_sha256": sha256_file(Path(shared_plan.__file__)),
                    "diversevul_git_enrichment_sha256": sha256_file(
                        Path(diverse_plan.__file__)
                    ),
                },
            )
            atomic_write_bytes(
                staged / "_COMPLETE.json",
                pretty_json_bytes({
                    "rows": row_count,
                    "samples": samples,
                    "target_files": targets,
                    "rows_sha256": row_sha,
                    "summary_sha256": sha256_file(staged / "summary.json"),
                    "provenance_sha256": provenance_sha,
                }),
            )
            verify_completed_plan(
                output_dir=staged, plan=plan, endpoints=endpoints,
                canonical=canonical, direct_dir=direct_dir, coverage_dir=coverage_dir,
            )
            if output_dir.exists() or output_dir.is_symlink():
                raise FileExistsError(output_dir)
            os.replace(staged, output_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--endpoints", type=Path, required=True)
    parser.add_argument("--canonical", type=Path, required=True)
    parser.add_argument("--direct-dir", type=Path, required=True)
    parser.add_argument("--coverage-dir", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    kwargs = {
        "plan": args.plan,
        "endpoints": args.endpoints,
        "canonical": args.canonical,
        "direct_dir": args.direct_dir,
        "coverage_dir": args.coverage_dir,
        "output_dir": args.output_dir,
    }
    if args.check_existing:
        verify_completed_plan(**kwargs)
    else:
        build_plan(
            **kwargs, cache_root=args.cache_root,
            workers=args.workers, timeout_seconds=args.timeout_seconds,
        )


if __name__ == "__main__":
    main()
