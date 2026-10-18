"""Offline MegaVul seed from ordered, explicitly configured Git sources.

Only Git transport objects are reused; neither SHA coincidence across
repositories nor a seeded commit grants source-identity authority.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import (
    iter_jsonl, sha256_file,
)
from pipeline.project_context.checkout_clusters import object_store_path
from pipeline.project_context.git_subprocess import run_git_offline
from pipeline.project_context.seed_git_object_store_core import (
    ensure_bare_destination, parse_seed_sources, preflight_seed_artifact,
    publish_seed_artifact, seed_selected_objects, select_seed_sources,
    semantic_key, validate_exact_commit, validate_seed_cache_roots,
    verify_seed_artifact, write_seed_artifact,
)

ARTIFACT = {"name": "megavul_git_object_store_seed", "version": 1}
REF_PREFIX = "refs/megavul/seed-retention"
ROW_FILE = "git_object_store_seed.jsonl"


def check_manifest(root: Path, row_name: str, artifact: dict[str, Any]) -> dict:
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"input artifact directory missing or symlink: {root}")
    summary_path = root / "summary.json"
    complete_path = root / "_COMPLETE.json"
    rows_path = root / row_name
    if any(not p.is_file() or p.is_symlink()
           for p in (summary_path, complete_path, rows_path)):
        raise ValueError(f"missing input artifact manifest or data: {root}")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if summary.get("artifact") != artifact:
        raise ValueError(f"input artifact contract mismatch: {root}")
    if row_name == "git_acquisition_plan.jsonl":
        expected = summary["outputs"][row_name]["sha256"]
        if (complete["sha256"][row_name] != expected
                or sha256_file(summary_path) != complete["sha256"]["summary.json"]):
            raise ValueError(f"Git plan completion mismatch: {root}")
    else:
        expected = summary["rows_sha256"]
        if (complete["rows_sha256"] != expected
                or sha256_file(summary_path) != complete["summary_sha256"]):
            raise ValueError(f"coverage completion mismatch: {root}")
    if sha256_file(rows_path) != expected:
        raise ValueError(f"input rows checksum mismatch: {rows_path}")
    return summary


def read_inputs(
    plan_path: Path, sources: dict[str, tuple[Path, Path]],
) -> tuple[dict[tuple[str, str], dict], dict[tuple[str, str], tuple[str, str]], dict]:
    plan_summary = check_manifest(
        plan_path.parent, plan_path.name,
        {"name": "megavul_git_acquisition_plan", "version": 1},
    )
    plan: dict[tuple[str, str], dict] = {}
    for row in iter_jsonl(plan_path):
        key = semantic_key(row)
        validate_exact_commit(key[1])
        if key in plan:
            raise ValueError(f"duplicate MegaVul Git demand: {key}")
        if row["sample_count"] != len(row["sample_ids"]):
            raise ValueError(f"sample accounting mismatch: {key}")
        plan[key] = row
    if len(plan) != plan_summary["counts"]["plan_rows"]:
        raise ValueError("MegaVul Git plan row count mismatch")

    for name, (coverage_dir, _) in sources.items():
        check_manifest(
            coverage_dir, "git_object_store_coverage.jsonl",
            {"name": "git_object_store_coverage_audit", "version": 2},
        )
    selected, metadata = select_seed_sources(plan, sources)
    for name, (coverage_dir, _) in sources.items():
        summary = json.loads((coverage_dir / "summary.json").read_text())
        if metadata[name]["available_rows"] != summary["counts"]["status"].get("available", 0):
            raise ValueError(f"{name} coverage available count mismatch")
    return plan, selected, metadata


def verify_seed(
    output_dir: Path, plan_path: Path,
    sources: dict[str, tuple[Path, Path]],
) -> dict:
    summary, rows = verify_seed_artifact(
        output_dir, artifact=ARTIFACT, schema_version=1,
        plan_path=plan_path, sources=sources, ref_prefix=REF_PREFIX,
    )
    contract = summary["contract"]
    if (
        contract.get("exact_repository_and_commit_match_only") is not True
        or contract.get("seed_has_no_source_identity_or_training_authority") is not True
    ):
        raise ValueError("MegaVul seed safety contract mismatch")
    if any(row.get("source_identity_verified") is not False for row in rows):
        raise ValueError("MegaVul seed source identity contract mismatch")
    return summary


def build_seed(
    *, plan_path: Path, sources: dict[str, tuple[Path, Path]],
    destination_cache_root: Path, output_dir: Path, timeout_seconds: int,
) -> None:
    # The shared initializer changes cwd to store.parent.  A relative store
    # would otherwise make `git init --bare <store>` create a nested repository.
    destination_cache_root = destination_cache_root.resolve()
    stage = preflight_seed_artifact(output_dir)
    if timeout_seconds < 1:
        raise ValueError("timeout_seconds must be positive")
    validate_seed_cache_roots(sources, destination_cache_root)
    plan, selected, source_metadata = read_inputs(plan_path, sources)
    materialized = seed_selected_objects(
        selected=selected, sources=sources,
        destination_cache_root=destination_cache_root,
        ref_prefix=REF_PREFIX, timeout_seconds=timeout_seconds,
    )
    rows = [
        {
            "repository_context": key[0],
            "event_commit_id": key[1],
            "sample_count": plan[key]["sample_count"],
            "status": "available_and_retained",
            "seed_source": name,
            "retention_ref": ref,
            "source_identity_verified": False,
        }
        for key, name, ref in materialized
    ]
    rows.sort(key=semantic_key)
    counts = Counter(r["seed_source"] for r in rows)
    inputs = {
        "plan_sha256": sha256_file(plan_path),
        "source_coverage_sha256": {
            name: source_metadata[name]["coverage_sha256"] for name in sources
        },
    }
    summary = {
        "artifact": ARTIFACT, "schema_version": 1, "dataset": "megavul",
        "contract": {
            "semantic_key": ["repository_context", "event_commit_id"],
            "source_priority": list(sources),
            "exact_repository_and_commit_match_only": True,
            "source_cache_read_only": True,
            "source_coverage_requires_available": True,
            "cross_repository_sha_only_reuse_forbidden": True,
            "hardlinks_only_for_immutable_git_objects": True,
            "source_refs_and_config_not_copied": True,
            "network_transport_disabled": True,
            "seed_has_no_source_identity_or_training_authority": True,
            "retention_ref_namespace": REF_PREFIX,
        },
        "counts": {
            "plan_rows": len(plan),
            "rows_available_and_retained": len(rows),
            "selected_from": dict(sorted(counts.items())),
            "repositories_seeded": len({r["repository_context"] for r in rows}),
            "sample_object_references": sum(r["sample_count"] for r in rows),
        },
        "inputs": inputs,
    }
    provenance = {
        "artifact": ARTIFACT,
        "inputs": inputs,
        "producer_sources": {
            "megavul_seeder_sha256": sha256_file(Path(__file__)),
            "shared_seeder_sha256": sha256_file(
                Path(ensure_bare_destination.__code__.co_filename)),
            "git_helper_sha256": sha256_file(
                Path(run_git_offline.__code__.co_filename)),
        },
    }
    write_seed_artifact(
        stage, rows=rows, summary=summary, provenance=provenance,
    )
    verify_seed(stage, plan_path, sources)
    publish_seed_artifact(stage, output_dir)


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
        print("MegaVul Git object-store seed: PASS")
    else:
        build_seed(
            plan_path=args.plan, sources=sources,
            destination_cache_root=args.destination_cache_root,
            output_dir=args.output_dir, timeout_seconds=args.timeout_seconds,
        )
        print("MegaVul Git object-store seed written:", args.output_dir)


if __name__ == "__main__":
    main()
