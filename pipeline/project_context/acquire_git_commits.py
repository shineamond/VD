from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import re
import subprocess
import threading
import time
from collections import Counter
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
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_retention_refs import (
        ensure_commit_ref, ensure_commit_refs,
    )
    from pipeline.project_context.git_subprocess import (
        git_auth_required,
        git_transport_unavailable,
    )
    from pipeline.project_context.git_subprocess import (
        run_git as run_git_noninteractive,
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
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_retention_refs import (
        ensure_commit_ref, ensure_commit_refs,
    )
    from pipeline.project_context.git_subprocess import (
        git_auth_required,
        git_transport_unavailable,
    )
    from pipeline.project_context.git_subprocess import (
        run_git as run_git_noninteractive,
    )

ARTIFACT = {"name": "git_commit_acquisition", "version": 2}
SCHEMA_VERSION = 1
_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def repo_bucket(repository_context: str, shard_count: int) -> int:
    digest = hashlib.sha256(repository_context.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % shard_count


def repo_lock(repository_context: str) -> threading.Lock:
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(repository_context, threading.Lock())


def run_git(
    args: list[str], cwd: Path, timeout_seconds: int
) -> subprocess.CompletedProcess[str]:
    return run_git_noninteractive(
        args, cwd=cwd, timeout_seconds=timeout_seconds, text=True
    )


_REVISION_ANCESTOR_RE = re.compile(
    r"^(?P<base>[A-Za-z0-9][A-Za-z0-9._/-]*)~(?P<distance>[1-9][0-9]*)$"
)


def revision_expression_fetch_spec(revision: str) -> tuple[str, int] | None:
    match = _REVISION_ANCESTOR_RE.fullmatch(revision)
    if not match:
        return None
    base = match.group("base")
    if ".." in base or base.endswith(".lock"):
        return None
    return base, int(match.group("distance")) + 1


def resolve_commit_id(
    revision: str, store: Path, timeout_seconds: int
) -> str | None:
    resolved = run_git(
        ["git", "rev-parse", "--verify", f"{revision}^{{commit}}"],
        store,
        timeout_seconds,
    )
    if resolved.returncode != 0:
        return None
    commit_id = resolved.stdout.strip()
    if re.fullmatch(r"[0-9a-f]{40}", commit_id):
        return commit_id
    return None


def validate_ref_namespace(ref_namespace: str) -> str:
    if not isinstance(ref_namespace, str) or not re.fullmatch(
        r"[a-z][a-z0-9_-]*", ref_namespace
    ):
        raise ValueError("invalid Git ref namespace")
    return ref_namespace


def event_pin_ref(revision: str, ref_namespace: str = "primevul") -> str:
    namespace = validate_ref_namespace(ref_namespace)
    if re.fullmatch(r"[0-9a-fA-F]{40}", revision):
        return f"refs/{namespace}/events/{revision}"
    digest = hashlib.sha256(revision.encode("utf-8")).hexdigest()
    return f"refs/{namespace}/event-revisions/{digest}"


def stored_revision_spec(revision: str, ref_namespace: str = "primevul") -> str:
    if revision_expression_fetch_spec(revision) is not None:
        return event_pin_ref(revision, ref_namespace)
    return revision


def ensure_bare_store(store: Path, timeout_seconds: int) -> bool:
    store.parent.mkdir(parents=True, exist_ok=True)
    if (store / "HEAD").is_file():
        return True
    result = run_git(
        ["git", "init", "--bare", "-q", str(store)], store.parent, timeout_seconds
    )
    return result.returncode == 0


def remove_stale_shallow_lock(store: Path, *, stale_after_seconds: int) -> bool:
    lock = store / "shallow.lock"
    if not lock.exists():
        return False
    age = time.time() - lock.stat().st_mtime
    if age < stale_after_seconds:
        return False
    lock.unlink(missing_ok=True)
    return True


def cleanup_shallow_lock_after_completed_fetch(store: Path) -> bool:
    lock = store / "shallow.lock"
    if not lock.exists():
        return False
    lock.unlink(missing_ok=True)
    return True


def acquire_one(
    row: dict[str, Any],
    cache_root: Path,
    timeout_seconds: int,
    reachable_history_depth: int = 0,
    ref_namespace: str = "primevul",
) -> dict[str, Any]:
    validate_ref_namespace(ref_namespace)
    repo = row["repository_context"]
    commit = row["event_commit_id"]
    store = object_store_path(cache_root, repo)
    base = {
        "repository_context": repo,
        "event_commit_id": commit,
        "sample_count": row.get("sample_count", 0),
        "object_store_path": str(store),
        "semantic_authority": False,
    }
    candidates = list(row.get("access_clone_candidates", []))
    if not candidates:
        return {
            **base,
            "status": "locator_missing",
            "selected_access_clone_url": None,
            "fetch_attempts": [],
        }
    with repo_lock(repo):
        if not ensure_bare_store(store, timeout_seconds):
            return {
                **base,
                "status": "git_init_failed",
                "selected_access_clone_url": None,
                "fetch_attempts": [],
            }
        stale_lock_removed = remove_stale_shallow_lock(
            store, stale_after_seconds=max(120, timeout_seconds * 2)
        )
        present = run_git(
            [
                "git",
                "cat-file",
                "-e",
                f"{stored_revision_spec(commit, ref_namespace)}^{{commit}}",
            ],
            store,
            timeout_seconds,
        )
        if present.returncode == 0:
            resolved_present = resolve_commit_id(
                stored_revision_spec(commit, ref_namespace), store, timeout_seconds
            )
            if resolved_present is None:
                raise RuntimeError(f"present Git commit could not be resolved: {repo} {commit}")
            ensure_commit_ref(
                store=store, ref=event_pin_ref(commit, ref_namespace),
                commit_oid=resolved_present, timeout_seconds=timeout_seconds,
            )
            return {
                **base,
                "status": "present",
                "selected_access_clone_url": None,
                "fetch_attempts": [],
                "stale_shallow_lock_removed": stale_lock_removed,
            }
        attempts = []
        for candidate in candidates:
            run_git(["git", "remote", "remove", "origin"], store, timeout_seconds)
            remote = run_git(
                ["git", "remote", "add", "origin", candidate], store, timeout_seconds
            )
            if remote.returncode != 0:
                attempts.append({"clone_url": candidate, "status": "remote_failed"})
                continue
            fetch_spec = revision_expression_fetch_spec(commit)
            fetch_target = commit
            fetch_depth = 1
            if fetch_spec is not None:
                fetch_target, fetch_depth = fetch_spec
            try:
                fetched = run_git(
                    [
                        "git",
                        "fetch",
                        "-q",
                        "--depth",
                        str(fetch_depth),
                        "origin",
                        fetch_target,
                    ],
                    store,
                    timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                cleaned = cleanup_shallow_lock_after_completed_fetch(store)
                attempts.append(
                    {
                        "clone_url": candidate,
                        "status": "timeout",
                        "post_fetch_shallow_lock_removed": cleaned,
                    }
                )
                continue
            cleaned = cleanup_shallow_lock_after_completed_fetch(store)
            if fetched.returncode != 0:
                direct_status = (
                    "auth_required"
                    if git_auth_required(fetched.stderr)
                    else (
                        "transport_unavailable"
                        if git_transport_unavailable(fetched.stderr)
                        else "fetch_failed"
                    )
                )
                attempts.append(
                    {
                        "clone_url": candidate,
                        "status": direct_status,
                        "stderr_tail": fetched.stderr.splitlines()[-8:],
                        "post_fetch_shallow_lock_removed": cleaned,
                    }
                )
                if (
                    reachable_history_depth <= 0
                    or direct_status in {"auth_required", "transport_unavailable"}
                    or fetch_spec is not None
                ):
                    continue
                try:
                    history_fetched = run_git(
                        [
                            "git",
                            "fetch",
                            "-q",
                            "--depth",
                            str(reachable_history_depth),
                            "origin",
                            "HEAD",
                        ],
                        store,
                        timeout_seconds,
                    )
                except subprocess.TimeoutExpired:
                    history_cleaned = cleanup_shallow_lock_after_completed_fetch(store)
                    attempts.append(
                        {
                            "clone_url": candidate,
                            "status": "reachable_history_timeout",
                            "reachable_history_depth": reachable_history_depth,
                            "post_fetch_shallow_lock_removed": history_cleaned,
                        }
                    )
                    continue
                history_cleaned = cleanup_shallow_lock_after_completed_fetch(store)
                if history_fetched.returncode != 0:
                    attempts.append(
                        {
                            "clone_url": candidate,
                            "status": "reachable_history_fetch_failed",
                            "reachable_history_depth": reachable_history_depth,
                            "stderr_tail": history_fetched.stderr.splitlines()[-8:],
                            "post_fetch_shallow_lock_removed": history_cleaned,
                        }
                    )
                    continue
                resolved_history_commit = resolve_commit_id(
                    commit, store, timeout_seconds
                )
                if resolved_history_commit is None:
                    attempts.append(
                        {
                            "clone_url": candidate,
                            "status": "reachable_history_commit_missing",
                            "reachable_history_depth": reachable_history_depth,
                            "post_fetch_shallow_lock_removed": history_cleaned,
                        }
                    )
                    continue
                try:
                    ensure_commit_ref(
                        store=store, ref=event_pin_ref(commit, ref_namespace),
                        commit_oid=resolved_history_commit,
                        timeout_seconds=timeout_seconds,
                    )
                except (RuntimeError, ValueError):
                    attempts.append(
                        {
                            "clone_url": candidate,
                            "status": "reachable_history_ref_pin_failed",
                            "reachable_history_depth": reachable_history_depth,
                        }
                    )
                    continue
                attempts.append(
                    {
                        "clone_url": candidate,
                        "status": "ok_reachable_history",
                        "reachable_history_depth": reachable_history_depth,
                        "post_fetch_shallow_lock_removed": history_cleaned,
                    }
                )
                return {
                    **base,
                    "status": "fetched",
                    "selected_access_clone_url": candidate,
                    "fetch_attempts": attempts,
                    "stale_shallow_lock_removed": stale_lock_removed,
                }
            revision_to_resolve = commit
            if fetch_spec is not None:
                revision_to_resolve = f"FETCH_HEAD~{fetch_depth - 1}"
            resolved_commit_id = resolve_commit_id(
                revision_to_resolve, store, timeout_seconds
            )
            if resolved_commit_id is None:
                attempts.append(
                    {"clone_url": candidate, "status": "commit_verify_failed"}
                )
                continue
            try:
                ensure_commit_ref(
                    store=store, ref=event_pin_ref(commit, ref_namespace),
                    commit_oid=resolved_commit_id, timeout_seconds=timeout_seconds,
                )
            except (RuntimeError, ValueError):
                attempts.append({"clone_url": candidate, "status": "ref_pin_failed"})
                continue
            attempts.append(
                {
                    "clone_url": candidate,
                    "status": "ok",
                    "post_fetch_shallow_lock_removed": cleaned,
                }
            )
            return {
                **base,
                "status": "fetched",
                "selected_access_clone_url": candidate,
                "fetch_attempts": attempts,
                "stale_shallow_lock_removed": stale_lock_removed,
            }
        terminal_status = (
            "auth_required"
            if attempts
            and all(attempt.get("status") == "auth_required" for attempt in attempts)
            else "fetch_failed"
        )
        return {
            **base,
            "status": terminal_status,
            "selected_access_clone_url": None,
            "fetch_attempts": attempts,
            "stale_shallow_lock_removed": stale_lock_removed,
        }


def acquire_repository_rows(
    rows: list[dict[str, Any]],
    cache_root: Path,
    timeout_seconds: int,
    batch_size: int,
    reachable_history_depth: int = 0,
    ref_namespace: str = "primevul",
) -> list[dict[str, Any]]:
    validate_ref_namespace(ref_namespace)
    if not rows:
        return []
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    repo = rows[0]["repository_context"]
    if any(row["repository_context"] != repo for row in rows):
        raise ValueError("repository batch must share repository_context")
    store = object_store_path(cache_root, repo)
    with repo_lock(repo):
        stale_lock_removed = False
        if not ensure_bare_store(store, timeout_seconds):
            return [
                {
                    "repository_context": repo,
                    "event_commit_id": row["event_commit_id"],
                    "sample_count": row.get("sample_count", 0),
                    "object_store_path": str(store),
                    "semantic_authority": False,
                    "status": "git_init_failed",
                    "selected_access_clone_url": None,
                    "fetch_attempts": [],
                    "stale_shallow_lock_removed": stale_lock_removed,
                }
                for row in rows
            ]

        stale_lock_removed = remove_stale_shallow_lock(
            store, stale_after_seconds=max(120, timeout_seconds * 2)
        )
        present: dict[str, bool] = {}
        present_refs: list[tuple[str, str]] = []
        for row in rows:
            commit = row["event_commit_id"]
            present[commit] = (
                run_git(
                    [
                        "git",
                        "cat-file",
                        "-e",
                        f"{stored_revision_spec(commit, ref_namespace)}^{{commit}}",
                    ],
                    store,
                    timeout_seconds,
                ).returncode
                == 0
            )
            if present[commit]:
                resolved_present = (
                    commit if re.fullmatch(r"[0-9a-f]{40}", commit)
                    else resolve_commit_id(
                        stored_revision_spec(commit, ref_namespace), store, timeout_seconds
                    )
                )
                if resolved_present is None:
                    raise RuntimeError(
                        f"present Git commit could not be resolved: {repo} {commit}"
                    )
                present_refs.append((event_pin_ref(commit, ref_namespace), resolved_present))
        ensure_commit_refs(
            store=store, ref_commits=present_refs, timeout_seconds=timeout_seconds,
        )

        candidates: list[str] = []
        for row in rows:
            for candidate in row.get("access_clone_candidates", []):
                if candidate not in candidates:
                    candidates.append(candidate)

        fetched_by_batch: dict[str, str] = {}
        blocked_candidates: dict[str, str] = {}
        missing = [
            row["event_commit_id"]
            for row in rows
            if (
                not present[row["event_commit_id"]]
                and revision_expression_fetch_spec(row["event_commit_id"]) is None
            )
        ]
        for start in range(0, len(missing), batch_size):
            batch = missing[start : start + batch_size]
            if not batch:
                continue
            batch_done = False
            for candidate in candidates:
                run_git(["git", "remote", "remove", "origin"], store, timeout_seconds)
                remote = run_git(
                    ["git", "remote", "add", "origin", candidate],
                    store,
                    timeout_seconds,
                )
                if remote.returncode != 0:
                    continue
                try:
                    fetched = run_git(
                        ["git", "fetch", "-q", "--depth", "1", "origin", *batch],
                        store,
                        timeout_seconds,
                    )
                except subprocess.TimeoutExpired:
                    cleanup_shallow_lock_after_completed_fetch(store)
                    blocked_candidates[candidate] = "timeout"
                    continue
                cleanup_shallow_lock_after_completed_fetch(store)
                if fetched.returncode != 0:
                    if git_auth_required(fetched.stderr):
                        blocked_candidates[candidate] = "auth_required"
                    elif git_transport_unavailable(fetched.stderr):
                        blocked_candidates[candidate] = "transport_unavailable"
                    continue
                verified = []
                for commit in batch:
                    ok = (
                        run_git(
                            ["git", "cat-file", "-e", f"{commit}^{{commit}}"],
                            store,
                            timeout_seconds,
                        ).returncode
                        == 0
                    )
                    if ok:
                        try:
                            ensure_commit_ref(
                                store=store, ref=event_pin_ref(commit, ref_namespace),
                                commit_oid=commit, timeout_seconds=timeout_seconds,
                            )
                        except (RuntimeError, ValueError):
                            continue
                        fetched_by_batch[commit] = candidate
                        verified.append(commit)
                if len(verified) == len(batch):
                    batch_done = True
                    break
            if not batch_done:
                # Missing commits fall back to acquire_one after releasing the repo lock.
                pass

    results: list[dict[str, Any]] = []
    for row in rows:
        commit = row["event_commit_id"]
        if present[commit]:
            results.append(
                {
                    "repository_context": repo,
                    "event_commit_id": commit,
                    "sample_count": row.get("sample_count", 0),
                    "object_store_path": str(store),
                    "semantic_authority": False,
                    "status": "present",
                    "selected_access_clone_url": None,
                    "fetch_attempts": [],
                }
            )
        elif commit in fetched_by_batch:
            results.append(
                {
                    "repository_context": repo,
                    "event_commit_id": commit,
                    "sample_count": row.get("sample_count", 0),
                    "object_store_path": str(store),
                    "semantic_authority": False,
                    "status": "fetched",
                    "selected_access_clone_url": fetched_by_batch[commit],
                    "fetch_attempts": [
                        {
                            "clone_url": fetched_by_batch[commit],
                            "status": "ok_batch",
                        }
                    ],
                    "stale_shallow_lock_removed": stale_lock_removed,
                }
            )
        else:
            allowed = [
                candidate
                for candidate in row.get("access_clone_candidates", [])
                if candidate not in blocked_candidates
            ]
            if allowed:
                retry_row = dict(row)
                retry_row["access_clone_candidates"] = allowed
                results.append(
                    acquire_one(
                        retry_row,
                        cache_root,
                        timeout_seconds,
                        reachable_history_depth,
                        ref_namespace,
                    )
                )
            else:
                blocked = [
                    {"clone_url": candidate, "status": status}
                    for candidate, status in sorted(blocked_candidates.items())
                    if candidate in row.get("access_clone_candidates", [])
                ]
                terminal = (
                    "auth_required"
                    if blocked
                    and all(item["status"] == "auth_required" for item in blocked)
                    else "fetch_failed"
                )
                results.append(
                    {
                        "repository_context": repo,
                        "event_commit_id": commit,
                        "sample_count": row.get("sample_count", 0),
                        "object_store_path": str(store),
                        "semantic_authority": False,
                        "status": terminal,
                        "selected_access_clone_url": None,
                        "fetch_attempts": blocked,
                        "stale_shallow_lock_removed": stale_lock_removed,
                        "repository_candidate_circuit_breaker": True,
                    }
                )
    return results


def repository_host(repository_context: str) -> str:
    return repository_context.split("/", 1)[0]


def interleave_repository_batches(
    grouped: dict[str, list[dict[str, Any]]],
) -> list[list[dict[str, Any]]]:
    by_host: dict[str, list[str]] = {}
    for repo in sorted(grouped):
        by_host.setdefault(repository_host(repo), []).append(repo)
    hosts = sorted(by_host)
    ordered: list[list[dict[str, Any]]] = []
    index = 0
    while True:
        added = False
        for host in hosts:
            repos = by_host[host]
            if index < len(repos):
                ordered.append(grouped[repos[index]])
                added = True
        if not added:
            break
        index += 1
    return ordered


def acquire_plan(
    plan_path: Path,
    cache_root: Path,
    output_dir: Path,
    *,
    workers: int,
    timeout_seconds: int,
    shard_count: int | None,
    shard_index: int | None,
    limit: int,
    batch_size: int,
    reachable_history_depth: int,
    ref_namespace: str = "primevul",
) -> None:
    validate_ref_namespace(ref_namespace)
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if (shard_count is None) != (shard_index is None):
        raise ValueError("shard_count and shard_index must be provided together")
    if shard_count is not None and (
        shard_count < 1 or shard_index is None or not 0 <= shard_index < shard_count
    ):
        raise ValueError("invalid shard selection")
    rows = list(iter_jsonl(plan_path))
    if shard_count is not None:
        rows = [
            row
            for row in rows
            if repo_bucket(row["repository_context"], shard_count) == shard_index
        ]
    rows.sort(key=lambda r: (r["repository_context"], r["event_commit_id"]))
    if limit > 0:
        rows = rows[:limit]
    cache_root.mkdir(parents=True, exist_ok=True)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(row["repository_context"], []).append(row)
    repo_batches = interleave_repository_batches(grouped)
    if workers <= 1:
        nested = [
            acquire_repository_rows(
                batch,
                cache_root,
                timeout_seconds,
                batch_size,
                reachable_history_depth,
                ref_namespace,
            )
            for batch in repo_batches
        ]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            nested = list(
                executor.map(
                    lambda batch: acquire_repository_rows(
                        batch,
                        cache_root,
                        timeout_seconds,
                        batch_size,
                        reachable_history_depth,
                        ref_namespace,
                    ),
                    repo_batches,
                )
            )
    results = [row for batch in nested for row in batch]
    results.sort(key=lambda r: (r["repository_context"], r["event_commit_id"]))
    output_dir.mkdir(parents=True)
    rows_path = output_dir / "git_commit_acquisition.jsonl"
    count, rows_sha = write_jsonl(rows_path, results)
    status = Counter(row["status"] for row in results)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "shared_bare_object_store_per_repository": True,
            "repo_level_sharding": True,
            "exact_commit_verified_with_cat_file": True,
            "clone_urls_are_access_locators_only": True,
            "acquisition_has_no_source_identity_authority": True,
            "no_worktree_materialization": True,
            "repository_batch_fetch_with_per_commit_fallback": True,
            "interactive_credentials_forbidden": True,
            "auth_required_is_terminal_status": True,
            "stale_shallow_lock_recovery": "age-gated-under-repository-mutex",
            "post_fetch_shallow_lock_cleanup": "immediate-after-fetch-process-exit-under-repository-mutex",
            "repository_candidate_circuit_breaker": "batch-timeout-auth-or-transport-failure-skips-per-commit-retry",
            "repository_scheduler": "deterministic-host-round-robin",
        },
        "selection": {
            "shard_count": shard_count,
            "shard_index": shard_index,
            "shard_key": "sha256(repository_context)",
            "limit": limit,
            "batch_size": batch_size,
            "reachable_history_depth": reachable_history_depth,
            "ref_namespace": ref_namespace,
        },
        "counts": {
            "rows": count,
            "status": dict(sorted(status.items())),
            "samples_covered": sum(int(row.get("sample_count", 0)) for row in results),
        },
        "inputs": {"plan_sha256": sha256_file(plan_path)},
        "producer_sources": {"runner_sha256": sha256_file(Path(__file__))},
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "rows": count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--shard-count", type=int)
    parser.add_argument("--shard-index", type=int)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--reachable-history-depth", type=int, default=0)
    parser.add_argument("--ref-namespace", default="primevul")
    args = parser.parse_args()
    acquire_plan(
        args.plan.resolve(),
        args.cache_root.resolve(),
        args.output_dir.resolve(),
        workers=args.workers,
        timeout_seconds=args.timeout_seconds,
        shard_count=args.shard_count,
        shard_index=args.shard_index,
        limit=args.limit,
        batch_size=args.batch_size,
        reachable_history_depth=args.reachable_history_depth,
        ref_namespace=args.ref_namespace,
    )


if __name__ == "__main__":
    main()
