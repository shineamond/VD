"""DiverseVul Git seed wrapper over the shared ordered-source seed core."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import iter_jsonl, sha256_file
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import run_git_offline
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import iter_jsonl, sha256_file
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import run_git_offline

from pipeline.project_context.seed_git_object_store_core import (
    iter_immutable_object_payloads,
    parse_seed_sources,
    pin_seed_commit_ref,
    preflight_seed_artifact,
    publish_seed_artifact,
    seed_selected_objects,
    select_seed_sources,
    semantic_key,
    validate_exact_commit,
    verify_seed_artifact,
    write_seed_artifact,
)


ARTIFACT = {"name": "git_object_store_seed", "version": 3}
SCHEMA_VERSION = 3
REF_PREFIX = "refs/diversevul/seed-retention"


def retention_ref(commit_id: str) -> str:
    return f"{REF_PREFIX}/{commit_id}"


def pin_retention_ref(store: Path, commit_id: str, timeout_seconds: int) -> str:
    return pin_seed_commit_ref(
        store, commit_id, REF_PREFIX, timeout_seconds,
    )


def build_seed(
    *,
    plan_path: Path,
    sources: dict[str, tuple[Path, Path]],
    destination_cache_root: Path,
    output_dir: Path,
    timeout_seconds: int,
) -> None:
    artifact_dir = preflight_seed_artifact(output_dir)
    if not sources:
        raise ValueError("at least one seed source is required")

    plan_rows = list(iter_jsonl(plan_path))
    plan: dict[tuple[str, str], dict[str, Any]] = {}
    for row in plan_rows:
        key = semantic_key(row)
        validate_exact_commit(key[1])
        if key in plan:
            raise ValueError(f"duplicate plan semantic key: {key}")
        plan[key] = row

    selected, metadata = select_seed_sources(plan, sources)
    materialized = seed_selected_objects(
        selected=selected, sources=sources,
        destination_cache_root=destination_cache_root,
        ref_prefix=REF_PREFIX, timeout_seconds=timeout_seconds,
    )
    rows = [
        {
            "repository_context": key[0],
            "event_commit_id": key[1],
            "sample_count": int(plan[key].get("sample_count", 0)),
            "status": "available_and_retained",
            "seed_source": name,
            "retention_ref": ref,
        }
        for key, name, ref in materialized
    ]
    rows.sort(key=semantic_key)
    counts_by_source = dict(sorted(Counter(row["seed_source"] for row in rows).items()))
    summary = {
        "artifact": ARTIFACT,
        "schema_version": SCHEMA_VERSION,
        "dataset": "diversevul",
        "contract": {
            "semantic_key": ["repository_context", "event_commit_id"],
            "source_cache_read_only": True,
            "source_coverage_requires_available": True,
            "commit_sha_only_cross_repository_reuse_forbidden": True,
            "destination_owns_mutable_git_metadata": True,
            "hardlinks_only_for_immutable_git_object_payloads": True,
            "source_refs_config_and_locks_not_seeded": True,
            "hardlink_topology_is_runtime_only_not_semantic_state": True,
            "portable_by_ordinary_file_copy": True,
            "absolute_cache_paths_not_materialized": True,
            "offline_verification_after_seed": True,
            "retention_ref_namespace": REF_PREFIX,
            "source_priority": list(sources),
            "retention_refs_have_no_repository_identity_authority": True,
            "retention_refs_prevent_seeded_objects_becoming_unreachable": True,
            "seed_complete_requires_retention_ref_verification": True,
        },
        "counts": {
            "plan_rows": len(plan_rows),
            "source_available_rows": sum(
                item["available_rows"] for item in metadata.values()
            ),
            "eligible_exact_semantic_keys": len(selected),
            "repositories_seeded": len({row["repository_context"] for row in rows}),
            "samples_covered_by_seed": sum(row["sample_count"] for row in rows),
            "rows_available_and_retained": len(rows),
            "selected_from": counts_by_source,
        },
        "inputs": {
            "plan_sha256": sha256_file(plan_path),
            "source_coverage_sha256": {
                name: info["coverage_sha256"] for name, info in metadata.items()
            },
        },
    }
    provenance = {
        "artifact": ARTIFACT,
        "inputs": summary["inputs"],
        "producer_sources": {
            "seeder_sha256": sha256_file(Path(__file__)),
            "object_store_locator_sha256": sha256_file(
                Path(object_store_path.__code__.co_filename)
            ),
            "offline_git_helper_sha256": sha256_file(
                Path(run_git_offline.__code__.co_filename)
            ),
        },
    }
    write_seed_artifact(
        artifact_dir, rows=rows, summary=summary, provenance=provenance,
    )
    verify_seed(artifact_dir, plan_path, sources)
    publish_seed_artifact(artifact_dir, output_dir)


def verify_seed(
    output_dir: Path,
    plan_path: Path,
    sources: dict[str, tuple[Path, Path]],
) -> dict:
    """Verify only the active v3 artifact, using the shared seed envelope."""
    summary, _ = verify_seed_artifact(
        output_dir, artifact=ARTIFACT, schema_version=SCHEMA_VERSION,
        plan_path=plan_path, sources=sources, ref_prefix=REF_PREFIX,
    )
    contract = summary["contract"]
    if (
        contract.get("source_cache_read_only") is not True
        or contract.get("source_coverage_requires_available") is not True
        or contract.get("commit_sha_only_cross_repository_reuse_forbidden") is not True
        or contract.get("seed_complete_requires_retention_ref_verification") is not True
    ):
        raise ValueError("DiverseVul v3 seed safety contract mismatch")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument(
        "--source", nargs=3, metavar=("NAME", "COVERAGE_DIR", "CACHE_ROOT"),
        action="append", required=True,
        help="Repeat in priority order; first available exact key wins",
    )
    parser.add_argument("--destination-cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=10)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    sources = parse_seed_sources(args.source)
    if args.verify:
        verify_seed(args.output_dir, args.plan, sources)
        print("DiverseVul Git object-store seed: PASS")
    else:
        build_seed(
            plan_path=args.plan.resolve(),
            sources=sources,
            destination_cache_root=args.destination_cache_root.resolve(),
            output_dir=args.output_dir.resolve(),
            timeout_seconds=args.timeout_seconds,
        )


if __name__ == "__main__":
    main()
