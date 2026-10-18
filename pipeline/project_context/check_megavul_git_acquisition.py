"""Read-only verification for the portable MegaVul Git acquisition artifact.

The acquisition audit is operational evidence only. Successful fetching does
not establish repository equivalence, source identity, or training eligibility.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.project_context.checkout_clusters import object_store_path
from pipeline.project_context.normalize_git_commit_acquisition import (
    ARTIFACT, validate_input_artifact,
)


def semantic_key(row: dict) -> tuple[str, str]:
    return row["repository_context"], row["event_commit_id"]


def verify_acquisition(plan_path: Path, artifact_dir: Path) -> dict:
    if artifact_dir.is_symlink() or not artifact_dir.is_dir():
        raise ValueError("MegaVul acquisition artifact directory is absent or symlink")
    names = {"git_commit_acquisition.jsonl", "summary.json", "_COMPLETE.json"}
    files = {
        file.relative_to(artifact_dir).as_posix()
        for file in artifact_dir.rglob("*")
        if file.is_file() or file.is_symlink()
    }
    if files != names or any(p.is_symlink() for p in artifact_dir.rglob("*")):
        raise ValueError("MegaVul acquisition artifact file set mismatch")

    rows_path, summary = validate_input_artifact(artifact_dir)
    complete = json.loads((artifact_dir / "_COMPLETE.json").read_text())
    if summary.get("artifact") != ARTIFACT:
        raise ValueError("MegaVul acquisition artifact contract mismatch")
    if summary.get("inputs", {}).get("plan_sha256") != sha256_file(plan_path):
        raise ValueError("MegaVul acquisition bound to a different Git plan")
    contract = summary.get("contract", {})
    if (contract.get("acquisition_has_no_source_identity_authority") is not True
            or contract.get("absolute_cache_paths_removed") is not True):
        raise ValueError("MegaVul acquisition safety contract mismatch")

    expected = set()
    for row in iter_jsonl(plan_path):
        key = semantic_key(row)
        if key in expected:
            raise ValueError(f"duplicate Git plan object request: {key}")
        expected.add(key)

    seen = set()
    statuses: Counter[str] = Counter()
    sample_count = 0
    previous = None
    for row in iter_jsonl(rows_path):
        key = semantic_key(row)
        if key in seen or (previous is not None and key <= previous):
            raise ValueError(f"duplicate or unordered acquisition row: {key}")
        if key not in expected:
            raise ValueError(f"acquisition row absent from plan: {key}")
        if ("object_store_path" in row
                or row.get("object_store_key") !=
                object_store_path(Path("."), key[0]).as_posix()
                or row.get("semantic_authority") is not False):
            raise ValueError(f"invalid portable Git acquisition row: {key}")
        status = row.get("status")
        if not isinstance(status, str) or not status:
            raise ValueError(f"acquisition row missing status: {key}")
        statuses[status] += 1
        sample_count += int(row.get("sample_count", 0))
        seen.add(key)
        previous = key

    counts = summary.get("counts", {})
    if (seen != expected
            or complete.get("rows") != len(seen)
            or counts.get("rows") != len(seen)
            or counts.get("repositories") != len({repo for repo, _ in seen})
            or counts.get("status") != dict(sorted(statuses.items()))
            or counts.get("samples_covered") != sample_count):
        raise ValueError("MegaVul acquisition plan coverage or accounting mismatch")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    args = parser.parse_args()
    summary = verify_acquisition(args.plan, args.artifact_dir)
    print(
        "MegaVul Git acquisition: PASS",
        f"rows={summary['counts']['rows']}",
        f"status={summary['counts']['status']}",
    )


if __name__ == "__main__":
    main()
