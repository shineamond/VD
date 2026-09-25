from __future__ import annotations

import argparse
import hashlib
import subprocess
from collections import Counter, defaultdict
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from functools import partial
from pathlib import Path
from threading import Lock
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
    from pipeline.project_context.git_subprocess import offline_git_env, run_git_offline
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
    from pipeline.project_context.git_subprocess import offline_git_env, run_git_offline

ARTIFACT = {"name": "source_unit_git_history_resolution", "version": 4}
SCHEMA_VERSION = 4


def candidate_paths(project_paths: set[str]) -> list[str]:
    candidates: list[str] = []
    for project_path in sorted(project_paths):
        normalized = project_path.lstrip("./")
        parts = [part for part in normalized.split("/") if part]
        for index in range(len(parts)):
            candidate = "/".join(parts[index:])
            if candidate and candidate not in candidates:
                candidates.append(candidate)
    return candidates


def path_commits(
    store: Path,
    tips: tuple[str, ...],
    path: str,
    timeout_seconds: int,
    max_commits: int,
) -> list[str]:
    if not tips:
        return []
    result = run_git_offline(
        ["git", "rev-list", "--topo-order", *tips, "--", path],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    if result.returncode != 0:
        return []
    commits = result.stdout.splitlines()
    return commits if max_commits == 0 else commits[:max_commits]


def independent_history_tips(
    store: Path,
    tips: tuple[str, ...],
    timeout_seconds: int,
) -> tuple[str, ...]:
    if len(tips) <= 1:
        return tips
    result = run_git_offline(
        ["git", "merge-base", "--independent", *tips],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    if result.returncode != 0:
        return tips
    frontier = tuple(sorted(set(result.stdout.splitlines())))
    if not frontier or not set(frontier).issubset(set(tips)):
        return tips
    return frontier


def _memoized_future(
    cache: dict[Any, Future[Any]],
    lock: Lock,
    key: Any,
    compute: Callable[[], Any],
) -> Any:
    owner = False
    with lock:
        future = cache.get(key)
        if future is None:
            future = Future()
            cache[key] = future
            owner = True
    if owner:
        try:
            future.set_result(compute())
        except BaseException as exc:
            future.set_exception(exc)
            raise
    return future.result()


def classify_exact_matches(
    source_unit_id: str,
    expected_sha: str | None,
    matches: list[dict],
    repositories_checked: list[str],
    repositories_unavailable: list[str] | None = None,
) -> dict:
    unique = {
        (match["repository_context"], match["commit"], match["path"]): match
        for match in matches
    }
    triples = [unique[key] for key in sorted(unique)]
    locations = sorted(
        {(match["repository_context"], match["path"]) for match in triples}
    )
    base = {
        "source_unit_id": source_unit_id,
        "expected_source_sha256": expected_sha,
        "repositories_checked": sorted(repositories_checked),
        "repositories_unavailable": sorted(repositories_unavailable or []),
        "source_identity_authority": False,
        "source_revision_authority": False,
    }
    if not triples:
        if repositories_unavailable and not repositories_checked:
            return {**base, "status": "history_coverage_unavailable"}
        return {**base, "status": "no_exact_git_source"}
    if len(locations) != 1:
        return {
            **base,
            "status": "ambiguous_exact_git_sources",
            "exact_matches": triples,
        }
    repository_context, path = locations[0]
    revisions = sorted({match["commit"] for match in triples})
    common = {
        **base,
        "source_identity_authority": True,
        "selected_repository_context": repository_context,
        "selected_repository_path": path,
        "exact_source_revisions": revisions,
    }
    if len(revisions) == 1:
        return {
            **common,
            "status": "exact_git_source_resolved",
            "source_revision_authority": True,
            "selected_source_revision": revisions[0],
        }
    return {
        **common,
        "status": "exact_git_source_path_resolved_revision_ambiguous",
    }


class GitBatchBlobReader:
    def __init__(self, store: Path):
        self.store = store
        self.process: subprocess.Popen[bytes] | None = None
        self.queries = 0
        self.batch_restarts = 0
        self.object_sha256: dict[str, str] = {}
        self.lock = Lock()

    def _start(self) -> None:
        self.process = subprocess.Popen(
            ["git", "cat-file", "--batch"],
            cwd=self.store,
            env=offline_git_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )

    def _discard_process(self) -> None:
        process = self.process
        self.process = None
        if process is None:
            return
        if process.stdin is not None:
            try:
                process.stdin.close()
            except BrokenPipeError:
                pass
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if process.stdout is not None:
            process.stdout.close()

    def sha256_for_expression(self, expression: str) -> str | None:
        with self.lock:
            return self._sha256_for_expression_locked(expression)

    def _sha256_for_expression_locked(self, expression: str) -> str | None:
        if self.process is None or self.process.poll() is not None:
            if self.process is not None:
                self._discard_process()
                self.batch_restarts += 1
            self._start()
        process = self.process
        if process is None or process.stdin is None or process.stdout is None:
            return None
        try:
            process.stdin.write(expression.encode("utf-8") + b"\n")
            process.stdin.flush()
        except BrokenPipeError:
            self._discard_process()
            self.batch_restarts += 1
            return None
        header = process.stdout.readline()
        if not header:
            self._discard_process()
            self.batch_restarts += 1
            return None
        self.queries += 1
        parts = header.rstrip(b"\n").split()
        if len(parts) == 2 and parts[1] == b"missing":
            return None
        if len(parts) != 3 or parts[1] != b"blob":
            return None
        oid = parts[0].decode("ascii")
        size = int(parts[2])
        payload = process.stdout.read(size)
        terminator = process.stdout.read(1)
        if len(payload) != size or terminator != b"\n":
            self._discard_process()
            self.batch_restarts += 1
            return None
        cached = self.object_sha256.get(oid)
        if cached is not None:
            return cached
        digest = hashlib.sha256(payload).hexdigest()
        self.object_sha256[oid] = digest
        return digest

    def close(self) -> None:
        with self.lock:
            self._discard_process()


class HistoryResolutionCache:
    def __init__(self, timeout_seconds: int, max_commits_per_path: int):
        self.timeout_seconds = timeout_seconds
        self.max_commits_per_path = max_commits_per_path
        self.lock = Lock()
        self.tip_frontiers: dict[tuple[str, tuple[str, ...]], Future[Any]] = {}
        self.path_history: dict[tuple[str, tuple[str, ...], str], Future[Any]] = {}
        self.readers: dict[str, GitBatchBlobReader] = {}
        self.expression_sha256: dict[tuple[str, str, str], Future[Any]] = {}

    def frontier(
        self,
        repo: str,
        store: Path,
        tips: tuple[str, ...],
    ) -> tuple[str, ...]:
        key = (repo, tips)
        return _memoized_future(
            self.tip_frontiers,
            self.lock,
            key,
            lambda: independent_history_tips(
                store,
                tips,
                self.timeout_seconds,
            ),
        )

    def commits(
        self,
        repo: str,
        store: Path,
        tips: tuple[str, ...],
        path: str,
    ) -> list[str]:
        key = (repo, tips, path)
        return _memoized_future(
            self.path_history,
            self.lock,
            key,
            lambda: path_commits(
                store,
                self.frontier(repo, store, tips),
                path,
                self.timeout_seconds,
                self.max_commits_per_path,
            ),
        )

    def _reader(self, store: Path) -> GitBatchBlobReader:
        store_key = str(store)
        with self.lock:
            reader = self.readers.get(store_key)
            if reader is None:
                reader = GitBatchBlobReader(store)
                self.readers[store_key] = reader
            return reader

    def blob_sha(self, store: Path, commit: str, path: str) -> str | None:
        key = (str(store), commit, path)
        return _memoized_future(
            self.expression_sha256,
            self.lock,
            key,
            lambda: self._reader(store).sha256_for_expression(f"{commit}:{path}"),
        )

    def stats(self) -> dict[str, int]:
        with self.lock:
            frontier_items = list(self.tip_frontiers.items())
            path_keys = list(self.path_history)
            expression_count = len(self.expression_sha256)
            readers = list(self.readers.values())
        frontiers = [(key[1], future.result()) for key, future in frontier_items]
        return {
            "repositories_scanned": len({repo for repo, _, _ in path_keys}),
            "path_histories_scanned": len(path_keys),
            "blob_expressions_queried": expression_count,
            "unique_blob_objects_hashed": sum(
                len(reader.object_sha256) for reader in readers
            ),
            "cat_file_batch_restarts": sum(reader.batch_restarts for reader in readers),
            "history_tip_sets": len(frontiers),
            "history_tip_sets_reduced": sum(
                len(frontier) < len(tips) for tips, frontier in frontiers
            ),
            "history_tips_input": sum(len(tips) for tips, _ in frontiers),
            "history_tips_frontier": sum(len(frontier) for _, frontier in frontiers),
        }

    def close(self) -> None:
        with self.lock:
            readers = list(self.readers.values())
            self.readers.clear()
        for reader in readers:
            reader.close()


def resolve_source_unit(
    uid: str,
    *,
    units_by_id: dict[str, dict],
    repos_by_unit: dict[str, set[str]],
    candidate_paths_by_unit: dict[str, list[str]],
    coverage_by_repo: dict[str, dict],
    cache_root: Path,
    cache: HistoryResolutionCache,
) -> dict[str, Any]:
    unit = units_by_id.get(uid)
    if unit is None:
        return {
            "source_unit_id": uid,
            "status": "source_unit_missing",
            "source_identity_authority": False,
            "source_revision_authority": False,
        }

    expected = unit.get("source_sha256")
    matches: list[dict[str, str]] = []
    repos_checked: list[str] = []
    repos_unavailable: list[str] = []
    for repo in sorted(repos_by_unit.get(uid, set())):
        coverage = coverage_by_repo.get(repo)
        if coverage is None or coverage.get("status") != "available":
            repos_unavailable.append(repo)
            continue
        store = object_store_from_key(
            cache_root,
            coverage["object_store_key"],
        )
        tips = tuple(sorted(set(coverage.get("history_tips") or [])))
        if not tips:
            repos_unavailable.append(repo)
            continue
        repos_checked.append(repo)
        for path in candidate_paths_by_unit.get(uid, []):
            for commit in cache.commits(repo, store, tips, path):
                if cache.blob_sha(store, commit, path) == expected:
                    matches.append(
                        {
                            "repository_context": repo,
                            "commit": commit,
                            "path": path,
                        }
                    )
    return classify_exact_matches(
        uid,
        expected,
        matches,
        repos_checked,
        repos_unavailable,
    )


def build(
    history_coverage: Path,
    cache_root: Path,
    source_units: Path,
    source_context: Path,
    output_dir: Path,
    timeout_seconds: int,
    max_commits_per_path: int,
    selected_units: set[str] | None,
    *,
    workers: int = 1,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)

    coverage_rows = list(iter_jsonl(history_coverage))
    coverage_by_repo = {row["repository_context"]: row for row in coverage_rows}
    repos_by_unit: dict[str, set[str]] = defaultdict(set)
    demanded_units: set[str] = set()
    for row in coverage_rows:
        for source_unit_id in row.get("source_unit_ids") or []:
            demanded_units.add(source_unit_id)
            repos_by_unit[source_unit_id].add(row["repository_context"])
    if selected_units is not None:
        demanded_units &= selected_units

    units_by_id = {
        unit["source_unit_id"]: unit
        for unit in iter_jsonl(source_units)
        if unit["source_unit_id"] in demanded_units
    }
    paths_by_unit: dict[str, set[str]] = defaultdict(set)
    for context in iter_jsonl(source_context):
        uid = context.get("source_unit_id")
        if uid in demanded_units and context.get("project_file_path"):
            paths_by_unit[uid].add(context["project_file_path"])

    if workers < 1:
        raise ValueError("workers must be >= 1")
    candidate_paths_by_unit = {
        uid: candidate_paths(paths_by_unit.get(uid, set())) for uid in demanded_units
    }
    cache = HistoryResolutionCache(timeout_seconds, max_commits_per_path)
    try:
        resolver = partial(
            resolve_source_unit,
            units_by_id=units_by_id,
            repos_by_unit=repos_by_unit,
            candidate_paths_by_unit=candidate_paths_by_unit,
            coverage_by_repo=coverage_by_repo,
            cache_root=cache_root,
            cache=cache,
        )
        unit_ids = sorted(demanded_units)
        if workers == 1:
            rows = [resolver(uid) for uid in unit_ids]
        else:
            with ThreadPoolExecutor(max_workers=workers) as executor:
                rows = list(executor.map(resolver, unit_ids))
        cache_stats = cache.stats()
    finally:
        cache.close()

    rows.sort(key=lambda row: row["source_unit_id"])
    output_dir.mkdir(parents=True)
    rows_path = output_dir / "source_unit_git_history_resolution.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    status = Counter(row["status"] for row in rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "only_history_demanded_source_units_are_resolved": True,
            "history_coverage_is_runtime_boundary": True,
            "history_tips_are_consumed_as_exact_snapshot": True,
            "network_transport_hard_disabled": True,
            "lazy_fetch_hard_disabled": True,
            "candidate_repositories_from_history_demand": True,
            "only_exact_sha256_blob_match_is_authoritative": True,
            "unique_exact_repository_path_required_for_source_identity": True,
            "unique_exact_revision_required_for_compile_revision": True,
            "max_commits_per_path_zero_means_unbounded": True,
            "persistent_git_cat_file_batch_per_store": True,
            "independent_tip_frontier_preserves_reachable_union": True,
            "source_unit_parallelism_preserves_sorted_output": True,
            "shared_cache_deduplicates_parallel_git_scans": True,
        },
        "selection": {
            "max_commits_per_path": max_commits_per_path,
            "workers": workers,
        },
        "counts": {
            "source_units": count,
            "status": dict(sorted(status.items())),
            "source_identity_authoritative": sum(
                row.get("source_identity_authority") is True for row in rows
            ),
            "source_revision_authoritative": sum(
                row.get("source_revision_authority") is True for row in rows
            ),
            **cache_stats,
        },
        "inputs": {
            "history_coverage_sha256": sha256_file(history_coverage),
            "source_units_sha256": sha256_file(source_units),
            "source_context_sha256": sha256_file(source_context),
        },
        "producer_sources": {
            "resolver_sha256": sha256_file(Path(__file__)),
            "runtime_store_helper_sha256": sha256_file(
                Path(object_store_from_key.__code__.co_filename)
            ),
            "offline_git_helper_sha256": sha256_file(
                Path(run_git_offline.__code__.co_filename)
            ),
        },
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "source_units": count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--history-coverage", type=Path, required=True)
    p.add_argument("--cache-root", type=Path, required=True)
    p.add_argument("--source-units", type=Path, required=True)
    p.add_argument("--source-context", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--timeout-seconds", type=int, default=30)
    p.add_argument("--max-commits-per-path", type=int, default=0)
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--source-unit-id", action="append")
    a = p.parse_args()
    if a.workers < 1:
        p.error("--workers must be >= 1")
    build(
        a.history_coverage.resolve(),
        a.cache_root.resolve(),
        a.source_units.resolve(),
        a.source_context.resolve(),
        a.output_dir.resolve(),
        a.timeout_seconds,
        a.max_commits_per_path,
        set(a.source_unit_id) if a.source_unit_id else None,
        workers=a.workers,
    )


if __name__ == "__main__":
    main()
