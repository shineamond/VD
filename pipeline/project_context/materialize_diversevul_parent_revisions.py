from __future__ import annotations

"""Operational DiverseVul parent materialization; no source identity authority.

The parent plan is scientific input. This stage only ensures the exact parent
snapshot can be read offline. Access locators cannot establish identity.
"""

import argparse
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import (
        atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
    )
    from pipeline.project_context.acquire_git_commits import revision_expression_fetch_spec
    from pipeline.project_context.remediate_diversevul_parent_revision_isolated import (
        remediate_row, resolve_offline,
    )
    from pipeline.project_context.remediate_git_acquisition_failures import (
        load_candidate_manifest,
    )
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import (
        atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
    )
    from pipeline.project_context.acquire_git_commits import revision_expression_fetch_spec
    from pipeline.project_context.remediate_diversevul_parent_revision_isolated import (
        remediate_row, resolve_offline,
    )
    from pipeline.project_context.remediate_git_acquisition_failures import (
        load_candidate_manifest,
    )


ARTIFACT = {"name": "diversevul_git_parent_materialization", "version": 1}
BEHAVIOR_VERSION = 1
SUCCESS = frozenset({"already_available", "pinned_existing_parent", "isolated_remediated"})


def candidate_access(
    plan_row: dict[str, Any],
    curated: dict[str, list[dict[str, Any]]],
    frozen: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Prioritized exact-access candidates, never synthesized Git identities."""
    repo = plan_row["repository_context"]
    result: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(candidate: dict[str, Any]) -> None:
        if candidate.get("transport", "git") != "git":
            return
        url = candidate["clone_url"]
        if url not in seen:
            seen.add(url)
            result.append(candidate)

    for candidate in curated.get(repo, []):
        add(candidate)
    for candidate in frozen.get(repo, []):
        add(candidate)
    provenance = {
        item["clone_url"]: item.get("sources", [])
        for item in plan_row.get("access_clone_candidate_provenance", [])
    }
    for url in plan_row.get("access_clone_candidates", []):
        if not isinstance(url, str) or not url:
            raise ValueError(f"invalid frozen event-plan clone URL for {repo}")
        add({
            "clone_url": url,
            "provenance": "frozen_event_acquisition_plan",
            "discovery_basis": "frozen event-plan Git access locator",
            "event_plan_sources": provenance.get(url, []),
        })
    return result


def checked_revision(plan_row: dict[str, Any]) -> str:
    """Never fetch an unadvertised parent SHA directly."""
    revision = plan_row["event_commit_id"]
    parent = plan_row["parent_commit_id"]
    if revision_expression_fetch_spec(revision) is not None:
        return revision
    if revision != parent:
        raise ValueError("unexpected exact revision in parent plan")
    # Plan may pin an exact parent because it was present at planning time.
    # If it later disappears, recovering via a recorded event is safe.
    events = plan_row.get("source_resolved_event_commit_ids", [])
    if events:
        event = sorted(events)[0]
        if len(event) != 40 or any(c not in "0123456789abcdef" for c in event):
            raise ValueError("invalid source event SHA in parent plan")
        return f"{event}~1"
    return revision


def materialize(
    *,
    plan_path: Path,
    curated_manifest_path: Path,
    frozen_manifest_path: Path,
    cache_root: Path,
    output_dir: Path,
    timeout_seconds: int,
    min_free_gb: int,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if timeout_seconds < 1 or min_free_gb < 0:
        raise ValueError("timeout must be positive and min_free_gb nonnegative")
    curated = load_candidate_manifest(curated_manifest_path)
    frozen = load_candidate_manifest(frozen_manifest_path)
    planned = list(iter_jsonl(plan_path))
    planned.sort(key=lambda x: (x["repository_context"], x["event_commit_id"]))
    keys: set[tuple[str, str]] = set()
    for row in planned:
        key = row["repository_context"], row["parent_commit_id"]
        if key in keys:
            raise ValueError(f"duplicate parent-plan identity: {key}")
        keys.add(key)

    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.acquire_git_commits import stored_revision_spec

    rows: list[dict[str, Any]] = []
    for plan_row in planned:
        repo = plan_row["repository_context"]
        revision = plan_row["event_commit_id"]
        parent = plan_row["parent_commit_id"]
        store = object_store_path(cache_root, repo)
        # Normal online acquisition is unnecessary when objects exist already.
        existing_revision = resolve_offline(
            store, stored_revision_spec(revision), timeout_seconds=timeout_seconds
        )
        existing_parent = resolve_offline(
            store, parent, timeout_seconds=timeout_seconds
        )
        if existing_revision != parent and existing_parent != parent:
            free = shutil.disk_usage(cache_root).free
            if free < min_free_gb * 1024**3:
                # Do not start network fetches on an almost-full runtime disk.
                raise RuntimeError(
                    f"parent materialization disk guard: {free / 1024**3:.2f} GiB free"
                    f" < {min_free_gb} GiB required; no output artifact produced"
                )
        selected = checked_revision(plan_row)
        effective_plan = {**plan_row, "event_commit_id": selected}
        result = remediate_row(
            plan_row=effective_plan,
            candidate_rows=candidate_access(plan_row, curated, frozen),
            cache_root=cache_root,
            timeout_seconds=timeout_seconds,
        )
        # Preserve the scientific plan revision even if operational retry used
        # another event expression for an unavailable exact-parent SHA.
        result["event_commit_id"] = revision
        if selected != revision:
            result["operational_acquisition_revision"] = selected
        rows.append(result)

    output_dir.mkdir(parents=True)
    rows_path = output_dir / "parent_materialization.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    status = Counter(row["status"] for row in rows)
    summary = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "behavior": {"version": BEHAVIOR_VERSION},
        "contract": {
            "input_plan_is_authoritative": True,
            "exact_parent_sha_required": True,
            "semantic_authority": False,
            "source_identity_authority": False,
            "candidate_locators_access_only": True,
            "pin_only_before_network": True,
            "isolated_fetch_never_uses_destination_shallow_alternates": True,
            "partial_blob_fetch_only_when_destination_lacks_object": True,
            "coverage_is_separate_offline_fail_closed_stage": True,
        },
        "selection": {
            "timeout_seconds": timeout_seconds,
            "min_free_gb": min_free_gb,
        },
        "counts": {
            "rows": count,
            "samples": sum(row["sample_count"] for row in rows),
            "status": dict(sorted(status.items())),
            "successful_rows": sum(row["status"] in SUCCESS for row in rows),
            "successful_samples": sum(
                row["sample_count"] for row in rows if row["status"] in SUCCESS
            ),
        },
        "inputs": {
            "plan_sha256": sha256_file(plan_path),
            "curated_candidates_sha256": sha256_file(curated_manifest_path),
            "frozen_candidates_sha256": sha256_file(frozen_manifest_path),
        },
        "rows_sha256": rows_sha,
    }
    provenance = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "producer_sources": {
            "materializer_sha256": sha256_file(Path(__file__)),
            "isolated_helper_sha256": sha256_file(
                Path(remediate_row.__code__.co_filename)
            ),
        },
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(output_dir / "provenance.json", pretty_json_bytes(provenance))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes({
            "rows": count,
            "rows_sha256": rows_sha,
            "summary_sha256": sha256_file(output_dir / "summary.json"),
            "provenance_sha256": sha256_file(output_dir / "provenance.json"),
        }),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--curated-candidates", type=Path, required=True)
    parser.add_argument("--frozen-candidates", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--min-free-gb", type=int, default=30)
    args = parser.parse_args()
    materialize(
        plan_path=args.plan.resolve(),
        curated_manifest_path=args.curated_candidates.resolve(),
        frozen_manifest_path=args.frozen_candidates.resolve(),
        cache_root=args.cache_root.resolve(),
        output_dir=args.output_dir.resolve(),
        timeout_seconds=args.timeout_seconds,
        min_free_gb=args.min_free_gb,
    )


if __name__ == "__main__":
    main()
