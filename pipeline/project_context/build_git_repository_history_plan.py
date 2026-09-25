from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

try:
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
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

ARTIFACT = {"name": "git_repository_history_plan", "version": 2}
SCHEMA_VERSION = 2


def build_plan(
    acquisition_plan: Path,
    direct_resolution: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)

    acquisition_by_repo: dict[str, dict] = {}
    for row in iter_jsonl(acquisition_plan):
        repo = row["repository_context"]
        item = acquisition_by_repo.setdefault(
            repo,
            {
                "access_clone_candidates": [],
                "plan_event_commit_ids": set(),
            },
        )
        for url in row.get("access_clone_candidates", []):
            if url not in item["access_clone_candidates"]:
                item["access_clone_candidates"].append(url)
        item["plan_event_commit_ids"].add(row["event_commit_id"])

    demand: dict[str, dict] = {}
    for row in iter_jsonl(direct_resolution):
        if row.get("status") != "history_required":
            continue
        repo = row["repository_context"]
        item = demand.setdefault(
            repo,
            {
                "repository_context": repo,
                "sample_ids": set(),
                "source_unit_ids": set(),
                "event_commit_ids": set(),
                "resolved_event_commit_ids": set(),
                "project_paths": set(),
                "demand_reasons": Counter(),
            },
        )
        item["sample_ids"].add(row["sample_id"])
        if row.get("source_unit_id"):
            item["source_unit_ids"].add(row["source_unit_id"])
        if row.get("event_commit_id"):
            item["event_commit_ids"].add(row["event_commit_id"])
        if row.get("resolved_event_commit"):
            item["resolved_event_commit_ids"].add(row["resolved_event_commit"])
        if row.get("project_file_path"):
            item["project_paths"].add(row["project_file_path"])
        reason = row.get("history_requirement_reason", "unspecified")
        item["demand_reasons"][reason] += 1

    rows = []
    for repo, item in demand.items():
        acquisition = acquisition_by_repo.get(repo, {})
        candidates = list(acquisition.get("access_clone_candidates") or [])
        sample_ids = sorted(item["sample_ids"])
        source_unit_ids = sorted(item["source_unit_ids"])
        rows.append(
            {
                "repository_context": repo,
                "sample_count": len(sample_ids),
                "source_unit_count": len(source_unit_ids),
                "sample_ids": sample_ids,
                "source_unit_ids": source_unit_ids,
                "event_commit_ids": sorted(item["event_commit_ids"]),
                "resolved_event_commit_ids": sorted(
                    item["resolved_event_commit_ids"]
                ),
                "project_paths": sorted(item["project_paths"]),
                "demand_reasons": dict(sorted(item["demand_reasons"].items())),
                "access_clone_candidates": candidates,
                "clone_locator_available": bool(candidates),
            }
        )

    rows.sort(key=lambda row: row["repository_context"])
    output_dir.mkdir(parents=True)
    rows_path = output_dir / "git_repository_history_plan.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "one_row_per_demanded_repository_context": True,
            "only_direct_history_required_rows_create_demand": True,
            "history_acquisition_has_no_source_identity_authority": True,
            "clone_candidates_reused_from_acquisition_plan": True,
            "history_plan_does_not_expand_repository_locator_semantics": True,
        },
        "counts": {
            "repositories": count,
            "repositories_with_locator": sum(
                row["clone_locator_available"] for row in rows
            ),
            "repositories_without_locator": sum(
                not row["clone_locator_available"] for row in rows
            ),
            "samples_demanded": sum(row["sample_count"] for row in rows),
            "source_units_demanded": sum(row["source_unit_count"] for row in rows),
        },
        "inputs": {
            "acquisition_plan_sha256": sha256_file(acquisition_plan),
            "direct_resolution_sha256": sha256_file(direct_resolution),
        },
        "producer_sources": {"builder_sha256": sha256_file(Path(__file__))},
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "repositories": count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--acquisition-plan", type=Path, required=True)
    p.add_argument("--direct-resolution", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    a = p.parse_args()
    build_plan(
        a.acquisition_plan.resolve(),
        a.direct_resolution.resolve(),
        a.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
