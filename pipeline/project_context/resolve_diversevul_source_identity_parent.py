from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

try:
    import pipeline.project_context.resolve_diversevul_source_identity_direct as direct_module
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.resolve_diversevul_source_identity_direct import (
        BEHAVIOR_VERSION as EXACT_MATCH_ENGINE_BEHAVIOR_VERSION,
        process_plan_chunk,
        sample_sort_key,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import pipeline.project_context.resolve_diversevul_source_identity_direct as direct_module
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.resolve_diversevul_source_identity_direct import (
        BEHAVIOR_VERSION as EXACT_MATCH_ENGINE_BEHAVIOR_VERSION,
        process_plan_chunk,
        sample_sort_key,
    )


ARTIFACT = {"name": "diversevul_git_source_identity_parent", "version": 1}
SCHEMA_VERSION = 1
BEHAVIOR_VERSION = 1
PROVENANCE_SCHEMA_VERSION = 1
DIRECT_NOT_FOUND = "direct_exact_not_found"

STATUS_MAP = {
    "direct_exact_unique_occurrence": "parent_exact_unique_occurrence",
    "direct_exact_ambiguous_occurrence": "parent_exact_ambiguous_occurrence",
    "direct_exact_not_found": "parent_exact_not_found",
    "coverage_missing": "parent_coverage_missing",
    "object_store_unavailable": "parent_object_store_unavailable",
    "coverage_locator_incomplete": "parent_coverage_locator_incomplete",
    "candidate_discovery_fallback_timeout": "parent_candidate_discovery_fallback_timeout",
    "candidate_discovery_fallback_failed": "parent_candidate_discovery_fallback_failed",
    "empty_or_whitespace_snippet": "empty_or_whitespace_snippet",
}


def semantic_key(row: dict[str, Any]) -> tuple[str, str]:
    return row["repository_context"], row["event_commit_id"]


def transform_engine_row(
    row: dict[str, Any],
    *,
    direct_row: dict[str, Any],
    parent_commit_id: str,
) -> dict[str, Any]:
    selected_revision = row.get("selected_source_revision")
    if (
        selected_revision is not None
        and selected_revision != parent_commit_id
    ):
        raise ValueError(
            "exact-match engine selected revision does not equal planned parent: "
            f"{selected_revision} != {parent_commit_id}"
        )
    status = STATUS_MAP.get(row["status"], f"parent_{row['status']}")
    transformed = {
        **row,
        "event_commit_id": direct_row["event_commit_id"],
        "parent_commit_id": parent_commit_id,
        "status": status,
        "resolution_stage": "single_parent_before_event",
    }
    if transformed.get("selected_source_revision") is not None:
        transformed["selected_source_revision"] = parent_commit_id
    return transformed


def build_resolution(
    *,
    canonical_path: Path,
    direct_resolution_path: Path,
    parent_plan_path: Path,
    parent_unresolved_path: Path,
    parent_coverage_path: Path,
    cache_root: Path,
    output_dir: Path,
    timeout_seconds: int,
    workers: int,
    blob_cache_bytes: int,
    plan_chunk_size: int,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if workers < 1:
        raise ValueError("workers must be >= 1")
    if blob_cache_bytes < 1:
        raise ValueError("blob_cache_bytes must be >= 1")
    if plan_chunk_size < 1:
        raise ValueError("plan_chunk_size must be >= 1")

    direct_not_found: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(direct_resolution_path):
        if row.get("status") != DIRECT_NOT_FOUND:
            continue
        sample_id = row["sample_id"]
        if sample_id in direct_not_found:
            raise ValueError(f"duplicate direct not-found sample: {sample_id}")
        direct_not_found[sample_id] = row

    plans: list[dict[str, Any]] = []
    plans_by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    planned_samples: set[str] = set()
    parent_by_sample: dict[str, str] = {}
    for row in iter_jsonl(parent_plan_path):
        key = semantic_key(row)
        parent_commit_id = row.get("parent_commit_id")
        if not isinstance(parent_commit_id, str):
            raise ValueError(f"parent plan lacks exact parent_commit_id: {key}")
        for sample_id in row.get("sample_ids", []):
            if sample_id in planned_samples:
                raise ValueError(
                    f"sample appears in multiple parent plan rows: {sample_id}"
                )
            if sample_id not in direct_not_found:
                raise ValueError(
                    f"parent plan sample is not direct not-found: {sample_id}"
                )
            planned_samples.add(sample_id)
            parent_by_sample[sample_id] = parent_commit_id
        plans.append(row)
        plans_by_repo[key[0]].append(row)

    unresolved_by_sample: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(parent_unresolved_path):
        for sample_id in row.get("sample_ids", []):
            if sample_id in unresolved_by_sample:
                raise ValueError(f"duplicate unresolved parent sample: {sample_id}")
            if sample_id not in direct_not_found:
                raise ValueError(
                    f"unresolved parent sample is not direct not-found: {sample_id}"
                )
            unresolved_by_sample[sample_id] = row

    covered_scope = planned_samples | set(unresolved_by_sample)
    if covered_scope != set(direct_not_found):
        missing = sorted(set(direct_not_found) - covered_scope)
        extra = sorted(covered_scope - set(direct_not_found))
        raise ValueError(
            "parent plan/unresolved scope mismatch: "
            f"missing={missing[:5]} extra={extra[:5]}"
        )

    coverage_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for row in iter_jsonl(parent_coverage_path):
        key = semantic_key(row)
        if key in coverage_by_key:
            raise ValueError(f"duplicate parent coverage key: {key}")
        coverage_by_key[key] = row

    code_by_sample: dict[str, str] = {}
    for row in iter_jsonl(canonical_path):
        sample_id = row["id"]
        if sample_id in planned_samples:
            code_by_sample[sample_id] = row["code"]
    missing_code = sorted(planned_samples - set(code_by_sample))
    if missing_code:
        raise ValueError(
            f"parent plan samples missing canonical code: {missing_code[:5]}"
        )

    terminal_rows: list[dict[str, Any]] = []
    for sample_id, unresolved in unresolved_by_sample.items():
        direct_row = direct_not_found[sample_id]
        terminal_rows.append(
            {
                "sample_id": sample_id,
                "repository_context": direct_row["repository_context"],
                "event_commit_id": direct_row["event_commit_id"],
                "snippet_sha256": direct_row["snippet_sha256"],
                "status": "parent_plan_unresolved",
                "parent_plan_reason": unresolved["reason"],
                "parent_commit_ids": unresolved.get("parent_commit_ids", []),
                "source_occurrence_authority": False,
                "source_revision_authority": False,
                "function_identity_authority": False,
                "resolution_stage": "single_parent_before_event",
            }
        )

    jobs: list[tuple[str, int, list[dict[str, Any]]]] = []
    for repo, repo_plans in sorted(plans_by_repo.items()):
        ordered = sorted(repo_plans, key=lambda row: row["event_commit_id"])
        for start in range(0, len(ordered), plan_chunk_size):
            jobs.append(
                (
                    repo,
                    start // plan_chunk_size,
                    ordered[start : start + plan_chunk_size],
                )
            )

    engine_rows: list[dict[str, Any]] = []
    aggregate_stats: Counter[str] = Counter()
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(
                process_plan_chunk,
                repository_context=repo,
                plans=chunk,
                coverage_by_key=coverage_by_key,
                code_by_sample=code_by_sample,
                cache_root=cache_root,
                timeout_seconds=timeout_seconds,
                blob_cache_bytes=blob_cache_bytes,
            ): (repo, chunk_index)
            for repo, chunk_index, chunk in jobs
        }
        for future in as_completed(futures):
            repo, chunk_index = futures[future]
            try:
                rows, stats = future.result()
            except Exception as exc:
                raise RuntimeError(
                    "parent source-identity resolution failed for "
                    f"{repo} chunk {chunk_index}"
                ) from exc
            engine_rows.extend(rows)
            aggregate_stats.update(stats)

    transformed: list[dict[str, Any]] = []
    for row in engine_rows:
        sample_id = row["sample_id"]
        direct_row = direct_not_found.get(sample_id)
        if direct_row is None:
            raise ValueError(f"engine emitted sample outside direct scope: {sample_id}")
        transformed.append(
            transform_engine_row(
                row,
                direct_row=direct_row,
                parent_commit_id=parent_by_sample[sample_id],
            )
        )

    all_rows = terminal_rows + transformed
    all_rows.sort(key=lambda row: sample_sort_key(row["sample_id"]))
    if len(all_rows) != len(direct_not_found):
        raise ValueError(
            f"parent output row count mismatch: {len(all_rows)} "
            f"!= {len(direct_not_found)}"
        )
    if len({row["sample_id"] for row in all_rows}) != len(all_rows):
        raise ValueError("parent output sample IDs are not unique")

    output_dir.mkdir(parents=True)
    rows_path = output_dir / "diversevul_source_identity_parent.jsonl"
    row_count, rows_sha = write_jsonl(rows_path, all_rows)
    status = Counter(row["status"] for row in all_rows)

    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "behavior": {
            "version": BEHAVIOR_VERSION,
            "exact_match_engine_behavior_version": EXACT_MATCH_ENGINE_BEHAVIOR_VERSION,
        },
        "contract": {
            "input_scope_is_direct_exact_not_found_only": True,
            "labels_are_not_read": True,
            "only_single_parent_event_rows_are_searchable": True,
            "parent_is_exactly_one_hop_before_event": True,
            "network_transport_hard_disabled": True,
            "lazy_fetch_hard_disabled": True,
            "history_beyond_single_parent_not_scanned": True,
            "exact_match_engine_is_reused_from_direct_stage": True,
            "final_authority_requires_unique_multiline_exact_match": True,
            "newline_normalization_only": True,
            "fuzzy_matching_forbidden": True,
            "unique_parent_occurrence_does_not_assert_function_identity": True,
            "direct_not_found_at_event_is_required_before_parent_authority": True,
        },
        "selection": {
            "direct_status": DIRECT_NOT_FOUND,
            "workers": workers,
            "timeout_seconds": timeout_seconds,
            "blob_cache_bytes_per_worker": blob_cache_bytes,
            "plan_chunk_size": plan_chunk_size,
        },
        "counts": {
            "input_samples": len(direct_not_found),
            "parent_plan_samples": len(planned_samples),
            "parent_plan_unresolved_samples": len(unresolved_by_sample),
            "parent_plan_rows": len(plans),
            "repositories": len(plans_by_repo),
            "plan_chunks": len(jobs),
            "status": dict(sorted(status.items())),
            "source_occurrence_authoritative": sum(
                row.get("source_occurrence_authority") is True for row in all_rows
            ),
            "source_revision_authoritative": sum(
                row.get("source_revision_authority") is True for row in all_rows
            ),
            "function_identity_authoritative": sum(
                row.get("function_identity_authority") is True for row in all_rows
            ),
            "git_grep_commands": aggregate_stats["git_grep_commands"],
            "git_grep_timeout_commands": aggregate_stats[
                "git_grep_timeout_commands"
            ],
            "git_grep_failed_commands": aggregate_stats[
                "git_grep_failed_commands"
            ],
            "tree_blob_fallback_commands": aggregate_stats[
                "tree_blob_fallback_commands"
            ],
            "candidate_blob_objects_scanned": aggregate_stats[
                "candidate_blob_objects_scanned"
            ],
            "fallback_blob_objects_scanned": aggregate_stats[
                "fallback_blob_objects_scanned"
            ],
        },
        "inputs": {
            "canonical_sha256": sha256_file(canonical_path),
            "direct_resolution_sha256": sha256_file(direct_resolution_path),
            "parent_plan_sha256": sha256_file(parent_plan_path),
            "parent_unresolved_sha256": sha256_file(parent_unresolved_path),
            "parent_coverage_sha256": sha256_file(parent_coverage_path),
        },
        "rows_sha256": rows_sha,
    }
    provenance = {
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "producer_sources": {
            "resolver_sha256": sha256_file(Path(__file__)),
            "exact_match_engine_source_sha256": sha256_file(
                Path(direct_module.__file__)
            ),
        },
    }

    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "provenance.json", pretty_json_bytes(provenance)
    )
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "rows": row_count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
                "provenance_sha256": sha256_file(
                    output_dir / "provenance.json"
                ),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--canonical", type=Path, required=True)
    parser.add_argument("--direct-resolution", type=Path, required=True)
    parser.add_argument("--parent-plan", type=Path, required=True)
    parser.add_argument("--parent-unresolved", type=Path, required=True)
    parser.add_argument("--parent-coverage", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=60)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--blob-cache-bytes", type=int, default=134217728)
    parser.add_argument("--plan-chunk-size", type=int, default=16)
    args = parser.parse_args()
    build_resolution(
        canonical_path=args.canonical.resolve(),
        direct_resolution_path=args.direct_resolution.resolve(),
        parent_plan_path=args.parent_plan.resolve(),
        parent_unresolved_path=args.parent_unresolved.resolve(),
        parent_coverage_path=args.parent_coverage.resolve(),
        cache_root=args.cache_root.resolve(),
        output_dir=args.output_dir.resolve(),
        timeout_seconds=args.timeout_seconds,
        workers=args.workers,
        blob_cache_bytes=args.blob_cache_bytes,
        plan_chunk_size=args.plan_chunk_size,
    )


if __name__ == "__main__":
    main()
