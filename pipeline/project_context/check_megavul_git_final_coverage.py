"""Verify final MegaVul offline Git coverage and classify missing requests.

The coverage artifact is the shared audit, kept unmodified. Missing reasons
are derived from immutable Git plan + acquisition evidence, never from fetch
status alone. This verifier does not access Git, network, or mutable caches.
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
from pipeline.project_context.audit_git_object_store_coverage import ARTIFACT
from pipeline.project_context.check_megavul_git_acquisition import verify_acquisition
from pipeline.project_context.checkout_clusters import object_store_path

ROW_FILE = "git_object_store_coverage.jsonl"
MISSING_STATUSES = {"commit_missing", "object_store_missing"}


def semantic_key(row: dict) -> tuple[str, str]:
    return row["repository_context"], row["event_commit_id"]


def missing_reason(plan_row: dict, acquisition_row: dict) -> str:
    if not plan_row.get("access_clone_candidates"):
        return "locator_missing"
    if acquisition_row["status"] == "auth_required":
        return "auth_required"
    return "fetch_failed"


def verify_final_coverage(
    plan_path: Path, acquisition_dir: Path, coverage_dir: Path,
) -> tuple[dict, dict[str, int]]:
    verify_acquisition(plan_path, acquisition_dir)
    if coverage_dir.is_symlink() or not coverage_dir.is_dir():
        raise ValueError("MegaVul coverage artifact directory missing or symlink")
    names = {ROW_FILE, "summary.json", "_COMPLETE.json"}
    actual = {
        p.relative_to(coverage_dir).as_posix()
        for p in coverage_dir.rglob("*") if p.is_file() or p.is_symlink()
    }
    if actual != names or any(p.is_symlink() for p in coverage_dir.rglob("*")):
        raise ValueError("MegaVul coverage artifact file set mismatch")

    rows_path = coverage_dir / ROW_FILE
    summary_path = coverage_dir / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    complete = json.loads((coverage_dir / "_COMPLETE.json").read_text(encoding="utf-8"))
    if summary.get("artifact") != ARTIFACT or summary.get("schema_version") != 2:
        raise ValueError("MegaVul coverage contract mismatch")
    contract = summary.get("contract", {})
    if (contract.get("read_only_object_store_audit") is not True
            or contract.get("network_transport_hard_disabled") is not True
            or contract.get("lazy_fetch_hard_disabled") is not True
            or contract.get("audit_has_no_source_identity_authority") is not True):
        raise ValueError("MegaVul offline coverage safety contract mismatch")
    if (summary.get("inputs", {}).get("plan_sha256") != sha256_file(plan_path)
            or summary.get("rows_sha256") != sha256_file(rows_path)
            or complete.get("rows_sha256") != summary["rows_sha256"]
            or complete.get("summary_sha256") != sha256_file(summary_path)):
        raise ValueError("MegaVul coverage input or completion checksum mismatch")

    plan = {}
    for row in iter_jsonl(plan_path):
        key = semantic_key(row)
        if key in plan:
            raise ValueError(f"duplicate MegaVul plan key: {key}")
        plan[key] = row
    acquisition = {}
    for row in iter_jsonl(acquisition_dir / "git_commit_acquisition.jsonl"):
        acquisition[semantic_key(row)] = row

    seen = set()
    previous = None
    statuses: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    samples = 0
    for row in iter_jsonl(rows_path):
        key = semantic_key(row)
        if key in seen or (previous is not None and previous >= key) or key not in plan:
            raise ValueError(f"unexpected or unordered coverage key: {key}")
        if (row.get("object_store_key") != object_store_path(Path("."), key[0]).as_posix()
                or row.get("sample_count") != plan[key].get("sample_count")):
            raise ValueError(f"MegaVul coverage row provenance mismatch: {key}")
        status = row.get("status")
        if status == "available":
            if row.get("resolved_commit_id") != key[1]:
                raise ValueError(f"coverage available without exact commit: {key}")
        elif status in MISSING_STATUSES:
            if row.get("resolved_commit_id") is not None:
                raise ValueError(f"coverage missing with resolved commit: {key}")
            if acquisition[key]["status"] in {"present", "fetched"}:
                raise ValueError(f"Git object disappeared after acquisition: {key}")
            reasons[missing_reason(plan[key], acquisition[key])] += 1
        else:
            raise ValueError(f"unknown MegaVul coverage status: {key}: {status}")
        statuses[status] += 1
        samples += row["sample_count"]
        seen.add(key)
        previous = key

    counts = summary.get("counts", {})
    if (seen != set(plan)
            or complete.get("rows") != len(seen)
            or counts.get("rows") != len(seen)
            or counts.get("repositories") != len({repo for repo, _ in seen})
            or counts.get("samples_covered") != samples
            or counts.get("status") != dict(sorted(statuses.items()))):
        raise ValueError("MegaVul coverage plan, rows or status accounting mismatch")
    return summary, dict(sorted(reasons.items()))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--acquisition-dir", type=Path, required=True)
    parser.add_argument("--coverage-dir", type=Path, required=True)
    args = parser.parse_args()
    summary, reasons = verify_final_coverage(
        args.plan, args.acquisition_dir, args.coverage_dir,
    )
    print(
        "MegaVul final offline Git coverage: PASS",
        f"rows={summary['counts']['rows']}",
        f"status={summary['counts']['status']}",
        f"missing_reasons={reasons}",
    )


if __name__ == "__main__":
    main()
