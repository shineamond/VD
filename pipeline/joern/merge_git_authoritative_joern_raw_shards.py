from __future__ import annotations

import argparse
import hashlib
import json
import tarfile
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
    from pipeline.joern.git_authoritative_joern_common import expected_plan_coverage
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
    from pipeline.joern.git_authoritative_joern_common import expected_plan_coverage

ARTIFACT = {"name": "git_authoritative_joern_raw_merged", "version": 1}
EXPECTED_SHARD = {"name": "git_authoritative_joern_raw_shard", "version": 1}
SCHEMA_VERSION = 1


def archive_member_hashes(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    with tarfile.open(path, mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            handle = archive.extractfile(member)
            if handle is None:
                raise ValueError(f"unable to read raw archive member: {member.name}")
            digest = hashlib.sha256()
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
            result[member.name] = digest.hexdigest()
    return result


def validate_shard(shard: Path, *, plan_sha: str, shard_count: int, shard_index: int, expected_targets: int, expected_revisions: int) -> dict[str, Any]:
    run_path, summary_path, rows_path, complete_path = shard / "_RUN.json", shard / "summary.json", shard / "sample_results.jsonl", shard / "_COMPLETE.json"
    for path in (run_path, summary_path, rows_path, complete_path):
        if not path.is_file(): raise FileNotFoundError(path)
    run = json.loads(run_path.read_text(encoding="utf-8"))
    if run.get("artifact") != EXPECTED_SHARD: raise ValueError(f"{shard}: wrong raw shard artifact")
    if run.get("inputs", {}).get("plan_sha256") != plan_sha: raise ValueError(f"{shard}: plan SHA mismatch")
    sel = run.get("selection") or {}
    if sel.get("shard_count") != shard_count or sel.get("shard_index") != shard_index or sel.get("max_target_files") != 0:
        raise ValueError(f"{shard}: shard selection mismatch")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    if summary.get("artifact") != EXPECTED_SHARD: raise ValueError(f"{shard}: wrong summary artifact")
    counts = summary.get("counts") or {}
    if counts.get("target_files") != expected_targets or counts.get("revision_clusters") != expected_revisions:
        raise ValueError(f"{shard}: raw coverage mismatch")
    if summary.get("rows_sha256") != sha256_file(rows_path): raise ValueError(f"{shard}: raw rows SHA mismatch")
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if complete.get("artifact") != EXPECTED_SHARD or complete.get("summary_sha256") != sha256_file(summary_path):
        raise ValueError(f"{shard}: raw complete mismatch")
    return run


def merge(*, shard_root: Path, shard_count: int, plan_path: Path, output_dir: Path, deep: bool) -> None:
    if output_dir.exists(): raise FileExistsError(output_dir)
    plan_sha = sha256_file(plan_path)
    expected_binding, target_counts, revision_counts, total_revisions = expected_plan_coverage(plan_path, shard_count)
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    canonical_policy = None
    shard_summary_shas: list[str] = []
    verified_archive_sha: dict[Path, str] = {}
    verified_archives: dict[Path, dict[str, str]] = {}
    for i in range(shard_count):
        shard = shard_root / f"shard-{i}-of-{shard_count}"
        run = validate_shard(shard, plan_sha=plan_sha, shard_count=shard_count, shard_index=i, expected_targets=target_counts.get(i,0), expected_revisions=revision_counts.get(i,0))
        policy = {"inputs": run.get("inputs"), "execution": run.get("execution"), "producer_sources": run.get("producer_sources")}
        policy["selection"] = {"shard_count": shard_count, "max_target_files": 0}
        if canonical_policy is None: canonical_policy = policy
        else:
            lhs = dict(policy); rhs = dict(canonical_policy)
            # shard-specific plan is shared; selection index is intentionally excluded above.
            if lhs != rhs: raise ValueError(f"{shard}: raw semantic policy mismatch")
        shard_summary_shas.append(sha256_file(shard / "summary.json"))
        for row in iter_jsonl(shard / "sample_results.jsonl"):
            sid, tid, rid = row.get("sample_id"), row.get("target_file_id"), row.get("revision_cluster_id")
            expected = expected_binding.get(sid)
            if expected is None or expected != (tid, rid): raise ValueError(f"{sid}: raw provenance mismatch")
            if sid in seen: raise ValueError(f"duplicate raw sample: {sid}")
            seen.add(sid)
            merged = dict(row)
            member_prefix = merged.pop("raw_path", None)
            hashes = merged.get("raw_files_sha256")
            archive_rel = merged.pop("raw_archive_path", None)
            archive_sha = merged.pop("raw_archive_sha256", None)
            if member_prefix is None:
                if hashes is not None or archive_rel is not None or archive_sha is not None:
                    raise ValueError(f"{sid}: raw metadata without evidence")
                merged["raw_locator"] = None
            else:
                if not isinstance(hashes, dict) or not isinstance(archive_rel, str) or not isinstance(archive_sha, str):
                    raise ValueError(f"{sid}: invalid raw archive reference")
                archive_path = shard / "target_files" / tid / archive_rel
                if not archive_path.is_file():
                    raise FileNotFoundError(archive_path)
                actual_archive_sha = verified_archive_sha.get(archive_path)
                if actual_archive_sha is None:
                    actual_archive_sha = sha256_file(archive_path)
                    verified_archive_sha[archive_path] = actual_archive_sha
                if actual_archive_sha != archive_sha:
                    raise ValueError(f"{sid}: raw archive SHA mismatch")
                if deep:
                    members = verified_archives.get(archive_path)
                    if members is None:
                        members = archive_member_hashes(archive_path)
                        verified_archives[archive_path] = members
                    for name, digest in hashes.items():
                        member_name = f"{member_prefix}/{name}"
                        if members.get(member_name) != digest:
                            raise ValueError(f"{sid}: raw member SHA mismatch: {member_name}")
                merged["raw_locator"] = {
                    "shard_index": i, "target_file_id": tid,
                    "archive_relative_path": archive_rel, "archive_sha256": archive_sha,
                    "member_prefix": member_prefix, "files_sha256": hashes,
                }
            rows.append(merged)
    if seen != set(expected_binding): raise ValueError("raw merged sample union mismatch")
    rows.sort(key=lambda row: row["sample_id"])
    output_dir.mkdir(parents=True)
    count, rows_sha = write_jsonl(output_dir / "sample_results.jsonl", rows)
    statuses = Counter(row.get("terminal_status") for row in rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "inputs": {"plan_sha256": plan_sha, "shard_summary_sha256": shard_summary_shas},
        "counts": {"shards": shard_count, "revision_clusters": total_revisions, "target_files": sum(target_counts.values()), "samples": count, "terminal_status_samples": dict(sorted(statuses.items()))},
        "raw_policy": canonical_policy,
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes({"artifact": ARTIFACT, "samples": count, "rows_sha256": rows_sha, "summary_sha256": sha256_file(output_dir / "summary.json")}))


def main() -> None:
    p=argparse.ArgumentParser(); p.add_argument("--shard-root",type=Path,required=True); p.add_argument("--shard-count",type=int,default=128); p.add_argument("--plan",type=Path,required=True); p.add_argument("--output-dir",type=Path,required=True); p.add_argument("--deep",action="store_true"); a=p.parse_args()
    merge(shard_root=a.shard_root.resolve(), shard_count=a.shard_count, plan_path=a.plan.resolve(), output_dir=a.output_dir.resolve(), deep=a.deep)

if __name__ == "__main__": main()
