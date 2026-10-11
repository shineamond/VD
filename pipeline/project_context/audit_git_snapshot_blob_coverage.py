"""Fast, fail-closed, offline Git snapshot blob-coverage audit.

Repository-scoped positive/negative blob-OID cache and deterministic output.
Requires quiescent object stores; never performs network access or Git mutation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from collections import Counter, OrderedDict
from concurrent.futures import ThreadPoolExecutor
from itertools import groupby
from pathlib import Path
from typing import Any, Iterator

try:
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.audit_git_object_store_coverage import audit_row
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import offline_git_env
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.audit_git_object_store_coverage import audit_row
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import offline_git_env


ARTIFACT = {"name": "git_snapshot_blob_coverage_audit", "version": 2}
SCHEMA_VERSION = 2
DEFAULT_WORKERS = 8
CACHE_LIMIT = 300_000

_OID = re.compile(r"[0-9a-f]{40,64}")
_BATCH_SIZE = 8192


def _run(
    args: list[str],
    *,
    store: Path,
    timeout_seconds: int,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(
            args,
            cwd=store,
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_seconds,
            check=False,
            env=offline_git_env(),
        )
    except subprocess.TimeoutExpired:
        return None


class _JsonlOutput:
    def __init__(self, directory: Path, name: str):
        self.path = directory / name
        self.tmp = self.path.with_name(self.path.name + ".tmp")
        self.handle = self.tmp.open("wb")
        self.digest = hashlib.sha256()
        self.count = 0

    def write(self, row: dict[str, Any]) -> None:
        data = (json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        self.handle.write(data)
        self.digest.update(data)
        self.count += 1

    def finish(self) -> str:
        self.handle.flush()
        os.fsync(self.handle.fileno())
        self.handle.close()
        os.replace(self.tmp, self.path)
        return self.digest.hexdigest()

    def close(self) -> None:
        if not self.handle.closed:
            self.handle.close()




class RepositoryBlobCache:
    """Bounded memoization of checked blob OIDs in one immutable repository."""

    def __init__(self, max_oids: int):
        if max_oids < 1:
            raise ValueError("max_oids must be positive")
        self.max_oids = max_oids
        self.state: OrderedDict[str, bool] = OrderedDict()
        self.hits = 0
        self.probed = 0
        self.batch_commands = 0

    def get(self, oid: str) -> bool | None:
        value = self.state.get(oid)
        if value is not None:
            self.hits += 1
            self.state.move_to_end(oid)
        return value

    def add(self, oid: str, present: bool) -> None:
        self.state[oid] = present
        self.state.move_to_end(oid)
        if len(self.state) > self.max_oids:
            self.state.popitem(last=False)


def census_cached(
    *,
    store: Path,
    commit_id: str,
    timeout_seconds: int,
    cache: RepositoryBlobCache,
) -> tuple[str, dict[str, int], list[dict[str, Any]], str | None]:
    """Check one snapshot, reusing only within-repository blob-object evidence."""
    tree = _run(
        ["git", "ls-tree", "-r", "-z", "--full-tree", commit_id],
        store=store,
        timeout_seconds=timeout_seconds,
    )
    if tree is None:
        return "audit_failed", {}, [], "tree_timeout"
    if tree.returncode != 0 or tree.stderr:
        return "tree_unavailable", {}, [], "tree_walk_failed"

    paths: dict[str, list[str]] = {}
    tree_entries = 0
    for record in tree.stdout.split(b"\0"):
        if not record:
            continue
        meta, sep, path = record.partition(b"\t")
        fields = meta.split()
        if not sep or len(fields) != 3:
            return "audit_failed", {}, [], "malformed_tree_entry"
        mode, kind, oid_raw = fields
        oid = oid_raw.decode("ascii", errors="replace")
        if not _OID.fullmatch(oid):
            return "audit_failed", {}, [], "invalid_tree_oid"
        tree_entries += 1
        if kind == b"commit" and mode == b"160000":
            continue
        if kind != b"blob":
            return "audit_failed", {}, [], "unexpected_tree_entry_type"
        paths.setdefault(oid, []).append(path.decode("utf-8", errors="surrogateescape"))

    oids = sorted(paths)
    # Stage new decisions locally. A timeout or malformed answer must not
    # poison the repository cache with only a partial snapshot probe.
    pending: dict[str, bool] = {}
    checked: dict[str, bool] = {}
    for start in range(0, len(oids), _BATCH_SIZE):
        batch: list[str] = []
        for oid in oids[start:start + _BATCH_SIZE]:
            cached = cache.get(oid)
            if cached is None:
                batch.append(oid)
            else:
                checked[oid] = cached
        if not batch:
            continue
        result = _run(
            ["git", "cat-file", "--batch-check"],
            store=store,
            timeout_seconds=timeout_seconds,
            input_bytes=("\n".join(batch) + "\n").encode("ascii"),
        )
        cache.batch_commands += 1
        if result is None:
            return "audit_failed", {}, [], "blob_probe_timeout"
        if result.returncode != 0 or result.stderr:
            return "audit_failed", {}, [], "blob_probe_failed"
        lines = result.stdout.decode("ascii", errors="replace").splitlines()
        if len(lines) != len(batch):
            return "audit_failed", {}, [], "blob_probe_count_mismatch"
        for oid, line in zip(batch, lines):
            if line == f"{oid} missing":
                pending[oid] = False
            elif re.fullmatch(re.escape(oid) + r" blob [0-9]+", line):
                pending[oid] = True
            else:
                return "audit_failed", {}, [], "blob_probe_unexpected_response"

    # Capture all decisions for this snapshot before bounded-cache eviction.
    checked.update(pending)
    for oid, present in pending.items():
        cache.add(oid, present)
    cache.probed += len(pending)
    missing = [
        {"blob_oid": oid, "repository_paths": sorted(paths[oid])}
        for oid in oids
        if checked[oid] is False
    ]
    counts = {
        "tree_entries": tree_entries,
        "distinct_blob_oids": len(oids),
        "missing_blob_oids": len(missing),
        "missing_paths": sum(len(item["repository_paths"]) for item in missing),
    }
    return "snapshot_incomplete" if missing else "snapshot_complete", counts, missing, None


def _audit_repository(
    job: tuple[str, list[dict[str, Any]]],
    *,
    cache_root: Path,
    timeout_seconds: int,
    max_cached_oids: int,
) -> tuple[list[tuple[dict[str, Any], list[dict[str, Any]]]], Counter[str]]:
    repo, plans = job
    store = object_store_path(cache_root, repo)
    cache = RepositoryBlobCache(max_cached_oids)
    results: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
    for item in plans:
        commit = audit_row(item, cache_root=cache_root, timeout_seconds=timeout_seconds)
        base = {
            "repository_context": commit["repository_context"],
            "event_commit_id": commit["event_commit_id"],
            "sample_count": commit["sample_count"],
            "object_store_key": commit["object_store_key"],
            "resolved_commit_id": commit["resolved_commit_id"],
        }
        if commit["status"] != "available":
            results.append(({**base, "status": commit["status"], "failure_reason": "commit_unavailable"}, []))
            continue
        status, counts, missing, failure = census_cached(
            store=store,
            commit_id=commit["resolved_commit_id"],
            timeout_seconds=timeout_seconds,
            cache=cache,
        )
        row = {**base, "status": status, **counts}
        if failure is not None:
            row["failure_reason"] = failure
        evidence = [
            {"repository_context": repo, "event_commit_id": base["event_commit_id"],
             "resolved_commit_id": base["resolved_commit_id"], **detail}
            for detail in missing
        ]
        results.append((row, evidence))
    return results, Counter({
        "cached_blob_hits": cache.hits,
        "unique_blob_probes": cache.probed,
        "git_blob_batch_commands": cache.batch_commands,
    })


def build_audit(
    *,
    plan_path: Path,
    cache_root: Path,
    output_dir: Path,
    timeout_seconds: int,
    workers: int = DEFAULT_WORKERS,
    max_cached_oids: int = CACHE_LIMIT,
) -> None:
    if timeout_seconds < 1 or workers < 1 or max_cached_oids < 1:
        raise ValueError("timeout, workers and cache size must be positive")
    lock = acquire_output_lock(output_dir)
    try:
        if output_dir.exists():
            raise FileExistsError(output_dir)
        plans = sorted(iter_jsonl(plan_path), key=lambda r: (r["repository_context"], r["event_commit_id"]))
        keys = [(r["repository_context"], r["event_commit_id"]) for r in plans]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate snapshot plan key")
        jobs: Iterator[tuple[str, list[dict[str, Any]]]] = (
            (repo, list(rows)) for repo, rows in groupby(plans, key=lambda p: p["repository_context"])
        )
        output_dir.mkdir(parents=True)
        output = _JsonlOutput(output_dir, "git_snapshot_blob_coverage.jsonl")
        details = _JsonlOutput(output_dir, "missing_blob_objects.jsonl")
        statuses = Counter()
        counters: Counter[str] = Counter()
        try:
            # executor.map emits results in the original deterministic repository
            # order, with bounded in-flight jobs instead of 7k independent futures.
            with ThreadPoolExecutor(max_workers=workers) as executor:
                iterator = iter(jobs)
                from collections import deque
                pending = deque()
                for _ in range(workers * 2):
                    try:
                        job = next(iterator)
                    except StopIteration:
                        break
                    pending.append(executor.submit(
                        _audit_repository, job, cache_root=cache_root,
                        timeout_seconds=timeout_seconds, max_cached_oids=max_cached_oids,
                    ))
                while pending:
                    future = pending.popleft()
                    result, metrics = future.result()
                    for row, missing in result:
                        output.write(row)
                        for blob in missing:
                            details.write(blob)
                        statuses[row["status"]] += 1
                        counters["samples"] += row["sample_count"]
                        for key in ("distinct_blob_oids", "missing_blob_oids", "missing_paths"):
                            counters[key] += row.get(key, 0)
                    counters.update(metrics)
                    try:
                        job = next(iterator)
                    except StopIteration:
                        pass
                    else:
                        pending.append(executor.submit(
                            _audit_repository, job, cache_root=cache_root,
                            timeout_seconds=timeout_seconds, max_cached_oids=max_cached_oids,
                        ))
            row_sha = output.finish()
            detail_sha = details.finish()
        finally:
            output.close()
            details.close()
        summary = {
            "schema_version": SCHEMA_VERSION,
            "artifact": ARTIFACT,
            "contract": {
                "commit_availability_is_separate": True,
                "snapshot_complete_requires_every_tree_blob_locally_readable": True,
                "missing_blob_objects_include_repository_paths": True,
                "gitlinks_excluded_as_external_repositories": True,
                "git_transport_forbidden": True,
                "lazy_fetch_hard_disabled": True,
                "read_only_object_store_audit": True,
                "failed_or_timed_out_audit_never_counts_as_complete": True,
                "quiescent_object_store_required_for_cache_soundness": True,
                "source_occurrence_authority": False,
                "source_identity_authority": False,
            },
            "selection": {
                "timeout_seconds": timeout_seconds, "workers": workers,
                "max_cached_oids_per_repository": max_cached_oids,
            },
            "counts": {
                "rows": output.count, "samples": counters["samples"],
                "status": dict(sorted(statuses.items())),
                "distinct_blob_oids_checked_within_snapshots": counters["distinct_blob_oids"],
                "missing_blob_occurrences_across_snapshots": counters["missing_blob_oids"],
                "missing_paths_across_snapshots": counters["missing_paths"],
                "missing_evidence_rows": details.count,
            },
            "performance": {
                "repository_cache_hits": counters["cached_blob_hits"],
                "distinct_blob_probes": counters["unique_blob_probes"],
                "git_blob_batch_commands": counters["git_blob_batch_commands"],
            },
            "inputs": {"plan_sha256": sha256_file(plan_path)},
            "producer_sources": {
                "auditor_sha256": sha256_file(Path(__file__)),
                "commit_coverage_auditor_sha256": sha256_file(Path(audit_row.__code__.co_filename)),
                "offline_git_helper_sha256": sha256_file(Path(offline_git_env.__code__.co_filename)),
            },
            "rows_sha256": row_sha,
            "missing_blob_objects_sha256": detail_sha,
        }
        atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
        atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes({
            "rows": output.count, "rows_sha256": row_sha,
            "missing_evidence_rows": details.count,
            "missing_blob_objects_sha256": detail_sha,
            "summary_sha256": sha256_file(output_dir / "summary.json"),
        }))
    finally:
        lock.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=30)
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS)
    parser.add_argument("--max-cached-oids", type=int, default=CACHE_LIMIT)
    args = parser.parse_args()
    build_audit(
        plan_path=args.plan.resolve(),
        cache_root=args.cache_root.resolve(),
        output_dir=args.output_dir.resolve(),
        timeout_seconds=args.timeout_seconds,
        workers=args.workers,
        max_cached_oids=args.max_cached_oids,
    )


if __name__ == "__main__":
    main()
