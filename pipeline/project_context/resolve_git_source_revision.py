from __future__ import annotations

import argparse
import hashlib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

try:
    import pipeline.project_context.resolve_git_source_across_repositories_v2 as resolution_cache_module
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.git_object_store_runtime import object_store_from_key
    from pipeline.project_context.git_subprocess import offline_git_env
    from pipeline.project_context.resolve_git_source_across_repositories_v2 import (
        ResolutionCache,
        direct_path_candidates,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import pipeline.project_context.resolve_git_source_across_repositories_v2 as resolution_cache_module
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.git_object_store_runtime import object_store_from_key
    from pipeline.project_context.git_subprocess import offline_git_env
    from pipeline.project_context.resolve_git_source_across_repositories_v2 import (
        ResolutionCache,
        direct_path_candidates,
    )

ARTIFACT = {"name": "git_source_revision_direct_resolution", "version": 1}
SCHEMA_VERSION = 1


def repository_shard(repository_context: str, shard_count: int) -> int:
    digest = hashlib.sha256(repository_context.encode()).digest()
    return int.from_bytes(digest[:8], "big") % shard_count


def _history_required(
    base: dict[str, Any],
    reason: str,
    *,
    exact_paths: list[str] | None = None,
) -> dict[str, Any]:
    row = {
        **base,
        "status": "history_required",
        "history_requirement_reason": reason,
    }
    if exact_paths:
        row["event_commit_exact_paths"] = sorted(set(exact_paths))
    return row


def resolve_plan_row(
    *,
    coverage: dict[str, Any],
    plan: dict[str, Any],
    contexts: dict[str, dict[str, Any]],
    units: dict[str, dict[str, Any]],
    cache_root: Path,
    cache: ResolutionCache,
) -> list[dict[str, Any]]:
    repo = plan["repository_context"]
    event = plan["event_commit_id"]
    resolved_event = coverage.get("resolved_commit_id")
    base_store_key = coverage.get("object_store_key")
    coverage_status = coverage.get("status")

    store: Path | None = None
    if coverage_status == "available" and isinstance(base_store_key, str):
        store = object_store_from_key(cache_root, base_store_key)

    pending: dict[str, dict[str, Any]] = {}
    rows: list[dict[str, Any]] = []
    for sample_id in plan.get("sample_ids", []):
        context = contexts.get(sample_id)
        if context is None:
            rows.append(
                {
                    "sample_id": sample_id,
                    "repository_context": repo,
                    "event_commit_id": event,
                    "status": "source_context_missing",
                    "source_identity_authority": False,
                    "source_revision_authority": False,
                }
            )
            continue

        unit = units.get(context.get("source_unit_id"))
        base = {
            "sample_id": sample_id,
            "repository_context": repo,
            "event_commit_id": event,
            "resolved_event_commit": resolved_event,
            "source_unit_id": context.get("source_unit_id"),
            "project_file_path": context.get("project_file_path"),
            "expected_source_sha256": unit.get("source_sha256") if unit else None,
            "source_identity_authority": False,
            "source_revision_authority": False,
        }
        if coverage_status != "available" or store is None or not resolved_event:
            rows.append(
                {
                    **base,
                    "status": "object_store_unavailable",
                    "coverage_status": coverage_status,
                }
            )
        elif unit is None:
            rows.append({**base, "status": "source_unit_missing"})
        elif context.get("source_mode") != "full_file":
            rows.append({**base, "status": "snippet_path_resolution_required"})
        elif not context.get("project_file_path") or not isinstance(
            unit.get("source_sha256"), str
        ):
            rows.append({**base, "status": "source_locator_incomplete"})
        else:
            pending[sample_id] = {
                "base": base,
                "context": context,
                "unit": unit,
            }

    if not pending or store is None or not resolved_event:
        return rows

    candidates_by_sample: dict[str, tuple[str, ...]] = {}
    direct_paths: set[str] = set()
    for sample_id, item in pending.items():
        project_path = item["context"]["project_file_path"]
        candidates = tuple(direct_path_candidates(project_path))
        candidates_by_sample[sample_id] = candidates
        direct_paths.update(candidates)

    direct_lookup = cache.lookup_direct_paths(store, resolved_event, direct_paths)
    fallback: dict[str, list[str]] = defaultdict(list)
    resolved_now: set[str] = set()

    for sample_id, item in pending.items():
        expected = item["unit"]["source_sha256"]
        matches = sorted(
            {
                path
                for path in candidates_by_sample[sample_id]
                if (oid := direct_lookup.get(path)) is not None
                and cache.blob_hash(store, oid) == expected
            }
        )
        if len(matches) == 1:
            rows.append(
                {
                    **item["base"],
                    "status": "exact_blob_resolved",
                    "source_identity_authority": True,
                    "source_revision_authority": True,
                    "selected_source_revision": resolved_event,
                    "selected_repository_path": matches[0],
                }
            )
            resolved_now.add(sample_id)
        elif len(matches) > 1:
            rows.append(
                _history_required(
                    item["base"],
                    "ambiguous_exact_blob_paths_at_event_commit",
                    exact_paths=matches,
                )
            )
            resolved_now.add(sample_id)
        else:
            fallback[Path(item["context"]["project_file_path"]).name].append(
                sample_id
            )

    for sample_id in resolved_now:
        pending.pop(sample_id, None)

    if fallback and pending:
        basename_lookup = cache.lookup_basenames(store, resolved_event, set(fallback))
        for basename, sample_ids in sorted(fallback.items()):
            values = basename_lookup.get(basename, [])
            for sample_id in sample_ids:
                item = pending.get(sample_id)
                if item is None:
                    continue
                expected = item["unit"]["source_sha256"]
                checked = set(candidates_by_sample[sample_id])
                matches = sorted(
                    {
                        path
                        for path, oid in values
                        if path not in checked and cache.blob_hash(store, oid) == expected
                    }
                )
                if len(matches) == 1:
                    rows.append(
                        {
                            **item["base"],
                            "status": "exact_blob_resolved",
                            "source_identity_authority": True,
                            "source_revision_authority": True,
                            "selected_source_revision": resolved_event,
                            "selected_repository_path": matches[0],
                        }
                    )
                elif len(matches) > 1:
                    rows.append(
                        _history_required(
                            item["base"],
                            "ambiguous_exact_blob_paths_at_event_commit",
                            exact_paths=matches,
                        )
                    )
                else:
                    rows.append(
                        _history_required(
                            item["base"],
                            "no_exact_blob_at_event_commit",
                        )
                    )
                pending.pop(sample_id, None)

    for sample_id, item in sorted(pending.items()):
        rows.append(
            _history_required(
                item["base"],
                "no_exact_blob_at_event_commit",
            )
        )
    return rows


def build_resolution(
    coverage_path: Path,
    plan_path: Path,
    source_context_path: Path,
    source_units_path: Path,
    cache_root: Path,
    output_dir: Path,
    *,
    timeout_seconds: int,
    shard_index: int,
    shard_count: int,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if shard_count < 1 or not 0 <= shard_index < shard_count:
        raise ValueError("invalid shard index/count")

    contexts = {row["id"]: row for row in iter_jsonl(source_context_path)}
    units = {row["source_unit_id"]: row for row in iter_jsonl(source_units_path)}
    plans = {
        (row["repository_context"], row["event_commit_id"]): row
        for row in iter_jsonl(plan_path)
        if repository_shard(row["repository_context"], shard_count) == shard_index
    }
    coverages = {
        (row["repository_context"], row["event_commit_id"]): row
        for row in iter_jsonl(coverage_path)
        if repository_shard(row["repository_context"], shard_count) == shard_index
    }

    cache = ResolutionCache(timeout_seconds)
    rows: list[dict[str, Any]] = []
    try:
        for key in sorted(plans):
            coverage = coverages.get(key)
            if coverage is None:
                for sample_id in plans[key].get("sample_ids", []):
                    rows.append(
                        {
                            "sample_id": sample_id,
                            "repository_context": key[0],
                            "event_commit_id": key[1],
                            "status": "coverage_missing",
                            "source_identity_authority": False,
                            "source_revision_authority": False,
                        }
                    )
                continue
            rows.extend(
                resolve_plan_row(
                    coverage=coverage,
                    plan=plans[key],
                    contexts=contexts,
                    units=units,
                    cache_root=cache_root,
                    cache=cache,
                )
            )
    finally:
        cache.close()

    rows.sort(key=lambda row: row["sample_id"])
    output_dir.mkdir(parents=True)
    rows_path = output_dir / "sample_git_source_revision_resolution.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    status = Counter(row["status"] for row in rows)
    history_reasons = Counter(
        row["history_requirement_reason"]
        for row in rows
        if row.get("status") == "history_required"
    )
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "coverage_is_runtime_boundary": True,
            "network_transport_hard_disabled": True,
            "lazy_fetch_hard_disabled": True,
            "event_commit_history_not_scanned": True,
            "event_commit_is_source_revision_only_after_exact_blob_proof": True,
            "only_exact_sha256_blob_match_is_authoritative": True,
            "ambiguous_paths_fail_closed_to_history_demand": True,
            "history_required_rows_have_no_source_authority": True,
            "repository_stable_sharding_is_read_only": True,
        },
        "selection": {
            "shard_index": shard_index,
            "shard_count": shard_count,
        },
        "counts": {
            "samples": count,
            "status": dict(sorted(status.items())),
            "history_requirement_reason": dict(sorted(history_reasons.items())),
            "source_identity_authoritative": sum(
                row.get("source_identity_authority") is True for row in rows
            ),
            "source_revision_authoritative": sum(
                row.get("source_revision_authority") is True for row in rows
            ),
            "unique_blob_objects_hashed": len(cache.blob_sha256),
            "direct_ls_tree_commands": cache.direct_query_commands,
            "basename_ls_tree_commands": cache.basename_query_commands,
            "event_anchor_rows": len(plans),
            "repositories": len({key[0] for key in plans}),
        },
        "inputs": {
            "coverage_sha256": sha256_file(coverage_path),
            "plan_sha256": sha256_file(plan_path),
            "source_context_sha256": sha256_file(source_context_path),
            "source_units_sha256": sha256_file(source_units_path),
        },
        "producer_sources": {
            "resolver_sha256": sha256_file(Path(__file__)),
            "runtime_store_helper_sha256": sha256_file(
                Path(object_store_from_key.__code__.co_filename)
            ),
            "resolution_cache_sha256": sha256_file(
                Path(resolution_cache_module.__file__)
            ),
            "offline_git_helper_sha256": sha256_file(
                Path(offline_git_env.__code__.co_filename)
            ),
        },
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "samples": count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--coverage", type=Path, required=True)
    p.add_argument("--plan", type=Path, required=True)
    p.add_argument("--source-context", type=Path, required=True)
    p.add_argument("--source-units", type=Path, required=True)
    p.add_argument("--cache-root", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--timeout-seconds", type=int, default=30)
    p.add_argument("--shard-index", type=int, default=0)
    p.add_argument("--shard-count", type=int, default=1)
    a = p.parse_args()
    build_resolution(
        a.coverage.resolve(),
        a.plan.resolve(),
        a.source_context.resolve(),
        a.source_units.resolve(),
        a.cache_root.resolve(),
        a.output_dir.resolve(),
        timeout_seconds=a.timeout_seconds,
        shard_index=a.shard_index,
        shard_count=a.shard_count,
    )


if __name__ == "__main__":
    main()
