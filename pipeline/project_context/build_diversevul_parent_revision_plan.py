from __future__ import annotations

import argparse
import re
import subprocess
from collections import defaultdict
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.git_object_store_runtime import object_store_from_key
    from pipeline.project_context.git_subprocess import offline_git_env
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
    from pipeline.project_context.git_object_store_runtime import object_store_from_key
    from pipeline.project_context.git_subprocess import offline_git_env


ARTIFACT = {"name": "diversevul_git_parent_revision_plan", "version": 1}
SCHEMA_VERSION = 1
BEHAVIOR_VERSION = 2
PROVENANCE_SCHEMA_VERSION = 1
DIRECT_NOT_FOUND = "direct_exact_not_found"
HEX40 = re.compile(r"^[0-9a-f]{40}$")


def semantic_key(row: dict[str, Any]) -> tuple[str, str]:
    return row["repository_context"], row["event_commit_id"]


def commit_parent_ids(payload: bytes) -> list[str]:
    parents: list[str] = []
    for line in payload.splitlines():
        if not line:
            break
        if not line.startswith(b"parent "):
            continue
        fields = line.split()
        if len(fields) != 2:
            raise ValueError(f"malformed parent header: {line!r}")
        value = fields[1].decode("ascii")
        if not HEX40.fullmatch(value):
            raise ValueError(f"invalid parent commit id: {value!r}")
        parents.append(value)
    return parents


def read_event_parents(
    store: Path,
    event_commit: str,
    *,
    timeout_seconds: int,
) -> tuple[str, list[str]]:
    try:
        result = subprocess.run(
            ["git", "cat-file", "-p", event_commit],
            cwd=store,
            env=offline_git_env(),
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "timeout", []
    if result.returncode != 0:
        return "failed", []
    return "ok", commit_parent_ids(result.stdout)


def commit_available(
    store: Path,
    commit_id: str,
    *,
    timeout_seconds: int,
) -> bool:
    try:
        result = subprocess.run(
            ["git", "cat-file", "-e", f"{commit_id}^{{commit}}"],
            cwd=store,
            env=offline_git_env(),
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False
    return result.returncode == 0


def parent_acquisition_revision(
    *,
    resolved_event_commit: str,
    parent_commit_id: str,
    parent_is_available: bool,
) -> tuple[str, str]:
    if parent_is_available:
        return parent_commit_id, "parent_exact_already_available"
    return (
        f"{resolved_event_commit}~1",
        "event_depth_two_parent_resolution",
    )


def merge_candidate_provenance(
    rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    sources: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        for item in row.get("access_clone_candidate_provenance", []):
            url = item.get("clone_url")
            if not isinstance(url, str) or not url:
                continue
            for source in item.get("sources", []):
                sources[url].add(str(source))
    return [
        {"clone_url": url, "sources": sorted(values)}
        for url, values in sorted(sources.items())
    ]


def build_plan(
    *,
    direct_resolution_path: Path,
    event_plan_path: Path,
    event_coverage_path: Path,
    cache_root: Path,
    output_dir: Path,
    timeout_seconds: int,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)

    direct_not_found: dict[tuple[str, str], set[str]] = defaultdict(set)
    sample_seen: set[str] = set()
    for row in iter_jsonl(direct_resolution_path):
        if row.get("status") != DIRECT_NOT_FOUND:
            continue
        sample_id = row["sample_id"]
        if sample_id in sample_seen:
            raise ValueError(f"duplicate direct sample id: {sample_id}")
        sample_seen.add(sample_id)
        repo = row.get("repository_context")
        event = row.get("event_commit_id")
        if not isinstance(repo, str) or not isinstance(event, str):
            raise ValueError(f"direct not-found row lacks semantic key: {sample_id}")
        direct_not_found[(repo, event)].add(sample_id)

    event_plan: dict[tuple[str, str], dict[str, Any]] = {}
    sample_to_event: dict[str, tuple[str, str]] = {}
    for row in iter_jsonl(event_plan_path):
        key = semantic_key(row)
        if key in event_plan:
            raise ValueError(f"duplicate event plan key: {key}")
        event_plan[key] = row
        for sample_id in row.get("sample_ids", []):
            if sample_id in sample_to_event:
                raise ValueError(f"sample appears in multiple event plan rows: {sample_id}")
            sample_to_event[sample_id] = key

    for key, sample_ids in direct_not_found.items():
        plan_row = event_plan.get(key)
        if plan_row is None:
            raise ValueError(f"direct not-found event missing from plan: {key}")
        planned = set(plan_row.get("sample_ids", []))
        missing = sorted(sample_ids - planned)
        if missing:
            raise ValueError(
                f"direct not-found samples absent from event plan {key}: {missing[:5]}"
            )

    coverage: dict[tuple[str, str], dict[str, Any]] = {}
    for row in iter_jsonl(event_coverage_path):
        key = semantic_key(row)
        if key in coverage:
            raise ValueError(f"duplicate event coverage key: {key}")
        coverage[key] = row

    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    unresolved: list[dict[str, Any]] = []

    for key in sorted(direct_not_found):
        repo, event = key
        sample_ids = sorted(direct_not_found[key])
        plan_row = event_plan[key]
        coverage_row = coverage.get(key)
        if coverage_row is None:
            unresolved.append(
                {
                    "repository_context": repo,
                    "event_commit_id": event,
                    "sample_count": len(sample_ids),
                    "sample_ids": sample_ids,
                    "reason": "event_coverage_missing",
                }
            )
            continue
        if coverage_row.get("status") != "available":
            unresolved.append(
                {
                    "repository_context": repo,
                    "event_commit_id": event,
                    "sample_count": len(sample_ids),
                    "sample_ids": sample_ids,
                    "reason": "event_object_store_unavailable",
                    "coverage_status": coverage_row.get("status"),
                }
            )
            continue

        object_store_key = coverage_row.get("object_store_key")
        resolved_event = coverage_row.get("resolved_commit_id")
        if not isinstance(object_store_key, str) or not isinstance(
            resolved_event, str
        ):
            unresolved.append(
                {
                    "repository_context": repo,
                    "event_commit_id": event,
                    "sample_count": len(sample_ids),
                    "sample_ids": sample_ids,
                    "reason": "event_coverage_locator_incomplete",
                }
            )
            continue

        store = object_store_from_key(cache_root, object_store_key)
        status, parents = read_event_parents(
            store,
            resolved_event,
            timeout_seconds=timeout_seconds,
        )
        if status != "ok":
            unresolved.append(
                {
                    "repository_context": repo,
                    "event_commit_id": event,
                    "resolved_event_commit": resolved_event,
                    "sample_count": len(sample_ids),
                    "sample_ids": sample_ids,
                    "reason": f"event_commit_header_{status}",
                }
            )
            continue
        if len(parents) != 1:
            unresolved.append(
                {
                    "repository_context": repo,
                    "event_commit_id": event,
                    "resolved_event_commit": resolved_event,
                    "sample_count": len(sample_ids),
                    "sample_ids": sample_ids,
                    "parent_commit_ids": parents,
                    "reason": (
                        "event_has_no_parent"
                        if not parents
                        else "event_has_multiple_parents"
                    ),
                }
            )
            continue

        parent = parents[0]
        parent_is_available = commit_available(
            store,
            parent,
            timeout_seconds=timeout_seconds,
        )
        acquisition_revision, acquisition_strategy = parent_acquisition_revision(
            resolved_event_commit=resolved_event,
            parent_commit_id=parent,
            parent_is_available=parent_is_available,
        )
        group_key = (repo, parent)
        group = grouped.setdefault(
            group_key,
            {
                "repository_context": repo,
                "parent_commit_id": parent,
                "sample_ids": set(),
                "source_event_commit_ids": set(),
                "source_resolved_event_commit_ids": set(),
                "acquisition_revisions": set(),
                "acquisition_strategies": set(),
                "access_clone_candidates": [],
                "candidate_provenance_rows": [],
            },
        )
        group["acquisition_revisions"].add(acquisition_revision)
        group["acquisition_strategies"].add(acquisition_strategy)
        group["sample_ids"].update(sample_ids)
        group["source_event_commit_ids"].add(event)
        group["source_resolved_event_commit_ids"].add(resolved_event)
        for candidate in plan_row.get("access_clone_candidates", []):
            if candidate not in group["access_clone_candidates"]:
                group["access_clone_candidates"].append(candidate)
        group["candidate_provenance_rows"].append(plan_row)

    rows: list[dict[str, Any]] = []
    for key in sorted(grouped):
        group = grouped[key]
        sample_ids = sorted(group["sample_ids"])
        candidates = group["access_clone_candidates"]
        acquisition_revisions = sorted(group["acquisition_revisions"])
        acquisition_strategies = sorted(group["acquisition_strategies"])
        # A parent can theoretically be shared by multiple event commits.
        # Prefer an already-present exact parent; otherwise choose one
        # deterministic event~1 expression, all of which resolve to the same
        # explicitly recorded parent_commit_id.
        exact_parent = group["parent_commit_id"]
        acquisition_revision = (
            exact_parent
            if exact_parent in acquisition_revisions
            else acquisition_revisions[0]
        )
        rows.append(
            {
                "repository_context": group["repository_context"],
                # Compatibility with the shared exact-commit acquisition contract.
                "event_commit_id": acquisition_revision,
                "parent_commit_id": group["parent_commit_id"],
                "parent_acquisition_strategy": (
                    "parent_exact_already_available"
                    if acquisition_revision == exact_parent
                    else "event_depth_two_parent_resolution"
                ),
                "all_parent_acquisition_revisions": acquisition_revisions,
                "all_parent_acquisition_strategies": acquisition_strategies,
                "sample_count": len(sample_ids),
                "sample_ids": sample_ids,
                "source_event_commit_ids": sorted(group["source_event_commit_ids"]),
                "source_resolved_event_commit_ids": sorted(
                    group["source_resolved_event_commit_ids"]
                ),
                "access_clone_candidates": candidates,
                "access_clone_candidate_provenance": merge_candidate_provenance(
                    group["candidate_provenance_rows"]
                ),
                "clone_locator_available": bool(candidates),
                "semantic_authority": False,
            }
        )

    unresolved.sort(
        key=lambda row: (
            row["repository_context"],
            row["event_commit_id"],
        )
    )

    output_dir.mkdir(parents=True)
    rows_path = output_dir / "parent_git_acquisition_plan.jsonl"
    unresolved_path = output_dir / "unresolved_parent_events.jsonl"
    row_count, rows_sha = write_jsonl(rows_path, rows)
    unresolved_count, unresolved_sha = write_jsonl(unresolved_path, unresolved)

    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "behavior": {"version": BEHAVIOR_VERSION},
        "contract": {
            "input_scope_is_direct_exact_not_found_only": True,
            "labels_are_not_read": True,
            "event_commit_header_is_read_offline": True,
            "exactly_one_parent_required_for_parent_plan": True,
            "parent_commit_is_one_hop_before_event": True,
            "parent_plan_has_no_source_identity_authority": True,
            "access_clone_candidates_are_copied_from_frozen_event_plan": True,
            "access_clone_candidates_have_no_repository_identity_authority": True,
            "event_commit_id_field_is_shared_acquirer_compatibility_target": True,
            "missing_parent_uses_event_tilde_one_revision_expression": True,
            "revision_expression_fetches_event_with_depth_two": True,
            "already_available_parent_uses_exact_parent_sha": True,
            "parent_commit_id_is_explicit": True,
        },
        "selection": {
            "direct_status": DIRECT_NOT_FOUND,
            "timeout_seconds": timeout_seconds,
        },
        "counts": {
            "direct_not_found_samples": len(sample_seen),
            "source_event_rows": len(direct_not_found),
            "parent_plan_rows": row_count,
            "parent_plan_samples": sum(row["sample_count"] for row in rows),
            "unresolved_event_rows": unresolved_count,
            "unresolved_samples": sum(
                int(row["sample_count"]) for row in unresolved
            ),
            "repositories": len({row["repository_context"] for row in rows}),
            "parent_rows_already_available": sum(
                row["parent_acquisition_strategy"]
                == "parent_exact_already_available"
                for row in rows
            ),
            "parent_rows_requiring_depth_two_fetch": sum(
                row["parent_acquisition_strategy"]
                == "event_depth_two_parent_resolution"
                for row in rows
            ),
            "samples_already_parent_available": sum(
                row["sample_count"]
                for row in rows
                if row["parent_acquisition_strategy"]
                == "parent_exact_already_available"
            ),
            "samples_requiring_depth_two_fetch": sum(
                row["sample_count"]
                for row in rows
                if row["parent_acquisition_strategy"]
                == "event_depth_two_parent_resolution"
            ),
        },
        "inputs": {
            "direct_resolution_sha256": sha256_file(direct_resolution_path),
            "event_plan_sha256": sha256_file(event_plan_path),
            "event_coverage_sha256": sha256_file(event_coverage_path),
        },
        "rows_sha256": rows_sha,
        "unresolved_rows_sha256": unresolved_sha,
    }
    provenance = {
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "producer_sources": {
            "builder_sha256": sha256_file(Path(__file__)),
            "object_store_runtime_sha256": sha256_file(
                Path(object_store_from_key.__code__.co_filename)
            ),
            "offline_git_helper_sha256": sha256_file(
                Path(offline_git_env.__code__.co_filename)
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
                "unresolved_rows": unresolved_count,
                "unresolved_rows_sha256": unresolved_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
                "provenance_sha256": sha256_file(
                    output_dir / "provenance.json"
                ),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--direct-resolution", type=Path, required=True)
    parser.add_argument("--event-plan", type=Path, required=True)
    parser.add_argument("--event-coverage", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=10)
    args = parser.parse_args()
    build_plan(
        direct_resolution_path=args.direct_resolution.resolve(),
        event_plan_path=args.event_plan.resolve(),
        event_coverage_path=args.event_coverage.resolve(),
        cache_root=args.cache_root.resolve(),
        output_dir=args.output_dir.resolve(),
        timeout_seconds=args.timeout_seconds,
    )


if __name__ == "__main__":
    main()
