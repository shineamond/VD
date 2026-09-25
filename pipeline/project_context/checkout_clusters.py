from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import re
import subprocess
import threading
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
    from pipeline.project_context.git_subprocess import (
        run_git as run_git_noninteractive,
    )
    from pipeline.project_context.repository_mirror_registry import (
        curated_repository_mirror_candidates,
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
    from pipeline.project_context.git_subprocess import (
        run_git as run_git_noninteractive,
    )
    from pipeline.project_context.repository_mirror_registry import (
        curated_repository_mirror_candidates,
    )

ARTIFACT = {"name": "project_context_cluster_checkout", "version": 2}
SCHEMA_VERSION = 2


OBJECT_ONLY_MARKER = "project-context-object-only"
OBJECT_STORE_DIR = ".object_stores"
_OBJECT_STORE_LOCKS: dict[str, threading.Lock] = {}
_OBJECT_STORE_LOCKS_GUARD = threading.Lock()


def repository_object_store_key(repository_context: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", repository_context).strip("_")
    digest = hashlib.sha256(repository_context.encode("utf-8")).hexdigest()[:10]
    return f"{safe[:80]}_{digest}.git"


def object_store_path(cache_root: Path, repository_context: str) -> Path:
    return (
        cache_root / OBJECT_STORE_DIR / repository_object_store_key(repository_context)
    )


def object_store_lock(repository_context: str) -> threading.Lock:
    with _OBJECT_STORE_LOCKS_GUARD:
        return _OBJECT_STORE_LOCKS.setdefault(repository_context, threading.Lock())


def checkout_revision_for_cluster(cluster: dict[str, Any]) -> str:
    source_revision = cluster.get("source_revision_id")
    if isinstance(source_revision, str) and source_revision:
        return source_revision
    return cluster["event_commit_id"]


def checkout_mode_for_cluster(cluster: dict[str, Any]) -> str:
    """Use Git objects only when no materialized project path is required."""
    project_paths = cluster.get("project_paths") or []
    if project_paths:
        return "worktree"
    if int(cluster.get("samples_with_project_path", 0) or 0) == 0:
        return "object_only"
    return "worktree"


def object_only_marker(checkout: Path) -> Path:
    return checkout / ".git" / OBJECT_ONLY_MARKER


def clone_url_from_commit_url(commit_url: str | None) -> str | None:
    if not commit_url:
        return None
    url = commit_url.rstrip("/")
    patterns = (
        r"^(https?://[^/]+/.+?)/-/commit/[0-9A-Fa-f]+$",
        r"^(https?://[^/]+/.+?)/commit/[0-9A-Fa-f]+$",
        r"^(https?://[^/]+/.+?)/commits/[0-9A-Fa-f]+$",
    )
    for pattern in patterns:
        match = re.match(pattern, url)
        if not match:
            continue
        base = match.group(1)
        return base if base.endswith(".git") else base + ".git"
    return None


def normalize_project_url(project_url: str | None) -> str | None:
    if not project_url or not project_url.startswith(("http://", "https://")):
        return None
    base = project_url.rstrip("/")
    return base if base.endswith(".git") else base + ".git"




def repository_context_clone_candidates(repository_context: str) -> list[str]:
    if repository_context == "github.com/chromium/chromium":
        return [
            "https://chromium.googlesource.com/chromium/src.git",
            f"https://{repository_context}.git",
        ]
    curated = curated_repository_mirror_candidates(repository_context)
    if curated and not repository_context.startswith("git.savannah.gnu.org/"):
        return curated
    host = repository_context.split("/", 1)[0]
    if host == "github.com" or host == "gitlab.com" or host.startswith("gitlab."):
        return [f"https://{repository_context}.git"]
    if repository_context.startswith("git.gnupg.org/"):
        repo = repository_context.split("/", 1)[1]
        return [f"https://github.com/gpg/{repo}.git"]
    if repository_context.startswith("git.savannah.gnu.org/"):
        repo = repository_context.split("/", 1)[1]
        return [
            *curated,
            f"https://git.savannah.gnu.org/git/{repo}.git",
        ]
    if curated:
        return curated
    if repository_context.startswith("git.savannah.nongnu.org/"):
        repo = repository_context.split("/", 1)[1]
        return [f"https://git.savannah.nongnu.org/git/{repo}.git"]
    if repository_context.startswith("git.sv.gnu.org/cgit/"):
        repo = repository_context.split("/cgit/", 1)[1]
        return [f"https://git.savannah.gnu.org/git/{repo}.git"]
    if repository_context.startswith("git.kernel.org/"):
        path = repository_context.split("/", 1)[1]
        return [f"https://git.kernel.org/pub/scm/{path}.git"]
    if repository_context.startswith("git2.kernel.org/"):
        path = repository_context.split("/", 1)[1]
        return [f"https://git.kernel.org/pub/scm/{path}.git"]
    if repository_context.startswith("git.gnome.org/"):
        repo = repository_context.split("/", 1)[1]
        return [f"https://gitlab.gnome.org/GNOME/{repo}.git"]
    if repository_context.startswith("cgit.freedesktop.org/"):
        path = repository_context.split("/", 1)[1]
        return [f"https://gitlab.freedesktop.org/{path}.git"]
    if repository_context.startswith("android.googlesource.com/"):
        path = repository_context.split("/", 1)[1]
        return [f"https://android.googlesource.com/{path}"]
    return []


def access_clone_candidates(cluster: dict[str, Any]) -> list[str]:
    candidates: list[str] = []
    values = [
        clone_url_from_commit_url(cluster.get("event_commit_url")),
        normalize_project_url(cluster.get("access_project_url")),
        *repository_context_clone_candidates(cluster["repository_context"]),
    ]
    for value in values:
        if value and value not in candidates:
            candidates.append(value)
    return candidates


def cache_key(repository_context: str, event_commit_id: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", repository_context).strip("_")
    digest = hashlib.sha256(repository_context.encode("utf-8")).hexdigest()[:10]
    return f"{safe[:80]}_{digest}_{event_commit_id[:12]}"


def git_run(
    args: list[str], *, cwd: Path, timeout_seconds: int
) -> subprocess.CompletedProcess:
    return run_git_noninteractive(
        args, cwd=cwd, timeout_seconds=timeout_seconds, text=True
    )


def ensure_git_repo(
    checkout: Path, base: dict[str, Any], timeout_seconds: int
) -> dict[str, Any] | None:
    checkout.mkdir(parents=True, exist_ok=True)
    if (checkout / ".git").is_dir():
        return None
    initialized = git_run(
        ["git", "init", "-q"], cwd=checkout, timeout_seconds=timeout_seconds
    )
    if initialized.returncode == 0:
        return None
    return {
        **base,
        "status": "git_init_failed",
        "stderr_tail": initialized.stderr.splitlines()[-20:],
    }


def prefetch_object_only_repository(
    rows: list[dict[str, Any]], cache_root: Path, timeout_seconds: int
) -> None:
    if not rows:
        return
    repository_context = rows[0]["repository_context"]
    if any(row["repository_context"] != repository_context for row in rows):
        raise ValueError("object-only prefetch rows must share repository_context")
    store = object_store_path(cache_root, repository_context)
    with object_store_lock(repository_context):
        store.parent.mkdir(parents=True, exist_ok=True)
        if not (store / "HEAD").is_file():
            initialized = git_run(
                ["git", "init", "--bare", "-q", str(store)],
                cwd=store.parent,
                timeout_seconds=timeout_seconds,
            )
            if initialized.returncode != 0:
                return

        missing = []
        for commit in sorted({checkout_revision_for_cluster(row) for row in rows}):
            present = git_run(
                ["git", "cat-file", "-e", f"{commit}^{{commit}}"],
                cwd=store,
                timeout_seconds=timeout_seconds,
            )
            if present.returncode != 0:
                missing.append(commit)
        if not missing:
            return

        candidates: list[str] = []
        for row in rows:
            for candidate in access_clone_candidates(row):
                if candidate not in candidates:
                    candidates.append(candidate)
        batch_size = 16
        for start in range(0, len(missing), batch_size):
            batch = missing[start : start + batch_size]
            fetched_batch = False
            for clone_url in candidates:
                git_run(
                    ["git", "remote", "remove", "origin"],
                    cwd=store,
                    timeout_seconds=timeout_seconds,
                )
                remote = git_run(
                    ["git", "remote", "add", "origin", clone_url],
                    cwd=store,
                    timeout_seconds=timeout_seconds,
                )
                if remote.returncode != 0:
                    continue
                try:
                    fetched = git_run(
                        ["git", "fetch", "-q", "--depth", "1", "origin", *batch],
                        cwd=store,
                        timeout_seconds=timeout_seconds * 4,
                    )
                except subprocess.TimeoutExpired:
                    continue
                if fetched.returncode != 0:
                    continue
                fetched_batch = True
                for commit in batch:
                    present = git_run(
                        ["git", "cat-file", "-e", f"{commit}^{{commit}}"],
                        cwd=store,
                        timeout_seconds=timeout_seconds,
                    )
                    if present.returncode == 0:
                        git_run(
                            [
                                "git",
                                "update-ref",
                                f"refs/primevul/events/{commit}",
                                commit,
                            ],
                            cwd=store,
                            timeout_seconds=timeout_seconds,
                        )
                break
            if not fetched_batch:
                # Per-event checkout will retry with the normal fail-closed path.
                continue


def checkout_object_only(
    cluster: dict[str, Any],
    cache_root: Path,
    checkout: Path,
    candidates: list[str],
    base: dict[str, Any],
    timeout_seconds: int,
) -> dict[str, Any]:
    repository_context = cluster["repository_context"]
    commit = checkout_revision_for_cluster(cluster)
    store = object_store_path(cache_root, repository_context)
    with object_store_lock(repository_context):
        store.parent.mkdir(parents=True, exist_ok=True)
        if not (store / "HEAD").is_file():
            initialized = git_run(
                ["git", "init", "--bare", "-q", str(store)],
                cwd=store.parent,
                timeout_seconds=timeout_seconds,
            )
            if initialized.returncode != 0:
                return {
                    **base,
                    "status": "git_init_failed",
                    "object_store_path": str(store),
                    "stderr_tail": initialized.stderr.splitlines()[-20:],
                }

        present = git_run(
            ["git", "cat-file", "-e", f"{commit}^{{commit}}"],
            cwd=store,
            timeout_seconds=timeout_seconds,
        )
        attempts = []
        selected_clone_url = None
        if present.returncode != 0:
            for clone_url in candidates:
                git_run(
                    ["git", "remote", "remove", "origin"],
                    cwd=store,
                    timeout_seconds=timeout_seconds,
                )
                remote = git_run(
                    ["git", "remote", "add", "origin", clone_url],
                    cwd=store,
                    timeout_seconds=timeout_seconds,
                )
                if remote.returncode != 0:
                    attempts.append({"clone_url": clone_url, "status": "remote_failed"})
                    continue
                try:
                    fetched = git_run(
                        ["git", "fetch", "-q", "--depth", "1", "origin", commit],
                        cwd=store,
                        timeout_seconds=timeout_seconds,
                    )
                except subprocess.TimeoutExpired:
                    attempts.append({"clone_url": clone_url, "status": "timeout"})
                    continue
                if fetched.returncode == 0:
                    attempts.append({"clone_url": clone_url, "status": "ok"})
                    selected_clone_url = clone_url
                    ref = f"refs/primevul/events/{commit}"
                    pinned = git_run(
                        ["git", "update-ref", ref, "FETCH_HEAD"],
                        cwd=store,
                        timeout_seconds=timeout_seconds,
                    )
                    if pinned.returncode != 0:
                        return {
                            **base,
                            "status": "checkout_failed",
                            "object_store_path": str(store),
                            "selected_access_clone_url": selected_clone_url,
                            "fetch_attempts": attempts,
                            "stderr_tail": pinned.stderr.splitlines()[-20:],
                        }
                    break
                attempts.append(
                    {
                        "clone_url": clone_url,
                        "status": "failed",
                        "stderr_tail": fetched.stderr.splitlines()[-8:],
                    }
                )
            if selected_clone_url is None:
                return {
                    **base,
                    "status": "fetch_failed",
                    "object_store_path": str(store),
                    "fetch_attempts": attempts,
                }
        else:
            remote = git_run(
                ["git", "remote", "get-url", "origin"],
                cwd=store,
                timeout_seconds=timeout_seconds,
            )
            selected_clone_url = (
                remote.stdout.strip() if remote.returncode == 0 else None
            )

        failure = ensure_git_repo(checkout, base, timeout_seconds)
        if failure is not None:
            return failure
        alternates = checkout / ".git" / "objects" / "info" / "alternates"
        alternates.parent.mkdir(parents=True, exist_ok=True)
        alternates.write_text(str((store / "objects").resolve()) + "\n")
        checked = git_run(
            ["git", "update-ref", "HEAD", commit],
            cwd=checkout,
            timeout_seconds=timeout_seconds,
        )
        if checked.returncode != 0:
            return {
                **base,
                "status": "checkout_failed",
                "object_store_path": str(store),
                "selected_access_clone_url": selected_clone_url,
                "fetch_attempts": attempts,
                "stderr_tail": checked.stderr.splitlines()[-20:],
            }
        marker = object_only_marker(checkout)
        marker.write_text(commit + "\n")
        head = git_run(
            ["git", "rev-parse", "HEAD"], cwd=checkout, timeout_seconds=timeout_seconds
        )
        actual = head.stdout.strip() if head.returncode == 0 else None
        if actual != commit:
            return {
                **base,
                "status": "head_mismatch",
                "head": actual,
                "object_store_path": str(store),
                "selected_access_clone_url": selected_clone_url,
                "fetch_attempts": attempts,
            }
        return {
            **base,
            "status": "ready",
            "head": actual,
            "cache_hit": present.returncode == 0,
            "selected_access_clone_url": selected_clone_url,
            "fetch_attempts": attempts,
            "object_store_path": str(store),
            "shared_object_store": True,
            "worktree_materialized": False,
        }


def checkout_one(
    cluster: dict[str, Any], cache_root: Path, timeout_seconds: int
) -> dict[str, Any]:
    repository_context = cluster["repository_context"]
    commit = checkout_revision_for_cluster(cluster)
    candidates = access_clone_candidates(cluster)
    checkout = cache_root / cache_key(repository_context, commit)
    checkout_mode = checkout_mode_for_cluster(cluster)
    base = {
        "repository_context": repository_context,
        "event_commit_id": cluster.get("event_commit_id"),
        "source_revision_id": cluster.get("source_revision_id"),
        "checkout_revision_id": commit,
        "checkout_revision_authority": (
            "source_revision_authority"
            if cluster.get("source_revision_id")
            else "event_commit_candidate"
        ),
        "event_commit_url": cluster.get("event_commit_url"),
        "access_project_url": cluster.get("access_project_url"),
        "access_clone_candidates": candidates,
        "access_locator_semantic_authority": False,
        "failure_samples": cluster["failure_samples"],
        "checkout_path": str(checkout),
        "checkout_mode": checkout_mode,
        "worktree_materialized": checkout_mode == "worktree",
    }
    if not candidates:
        return {**base, "status": "clone_locator_unresolved"}
    if checkout_mode == "object_only":
        return checkout_object_only(
            cluster, cache_root, checkout, candidates, base, timeout_seconds
        )

    failure = ensure_git_repo(checkout, base, timeout_seconds)
    if failure is not None:
        return failure

    try:
        current = git_run(
            ["git", "rev-parse", "HEAD"], cwd=checkout, timeout_seconds=timeout_seconds
        )
    except subprocess.TimeoutExpired:
        current = None
    if (
        current is not None
        and current.returncode == 0
        and current.stdout.strip() == commit
    ):
        marker = object_only_marker(checkout)
        if checkout_mode == "worktree" and marker.is_file():
            materialized = git_run(
                ["git", "checkout", "-q", "--detach", commit],
                cwd=checkout,
                timeout_seconds=timeout_seconds,
            )
            if materialized.returncode != 0:
                return {
                    **base,
                    "status": "checkout_failed",
                    "head": commit,
                    "cache_hit": True,
                    "stderr_tail": materialized.stderr.splitlines()[-20:],
                }
            marker.unlink(missing_ok=True)
        remote = git_run(
            ["git", "remote", "get-url", "origin"],
            cwd=checkout,
            timeout_seconds=timeout_seconds,
        )
        selected = remote.stdout.strip() if remote.returncode == 0 else None
        return {
            **base,
            "status": "ready",
            "head": commit,
            "cache_hit": True,
            "selected_access_clone_url": selected,
            "worktree_materialized": not marker.is_file(),
        }

    attempts = []
    selected_clone_url = None
    for clone_url in candidates:
        git_run(
            ["git", "remote", "remove", "origin"],
            cwd=checkout,
            timeout_seconds=timeout_seconds,
        )
        remote = git_run(
            ["git", "remote", "add", "origin", clone_url],
            cwd=checkout,
            timeout_seconds=timeout_seconds,
        )
        if remote.returncode != 0:
            attempts.append({"clone_url": clone_url, "status": "remote_failed"})
            continue
        try:
            fetched = git_run(
                ["git", "fetch", "-q", "--depth", "1", "origin", commit],
                cwd=checkout,
                timeout_seconds=timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            attempts.append({"clone_url": clone_url, "status": "timeout"})
            continue
        if fetched.returncode == 0:
            attempts.append({"clone_url": clone_url, "status": "ok"})
            selected_clone_url = clone_url
            break
        attempts.append(
            {
                "clone_url": clone_url,
                "status": "failed",
                "stderr_tail": fetched.stderr.splitlines()[-8:],
            }
        )
    if selected_clone_url is None:
        return {**base, "status": "fetch_failed", "fetch_attempts": attempts}

    marker = object_only_marker(checkout)
    if checkout_mode == "object_only":
        checked = git_run(
            ["git", "update-ref", "HEAD", "FETCH_HEAD"],
            cwd=checkout,
            timeout_seconds=timeout_seconds,
        )
        if checked.returncode == 0:
            marker.write_text(commit + "\n")
    else:
        checked = git_run(
            ["git", "checkout", "-q", "--detach", "FETCH_HEAD"],
            cwd=checkout,
            timeout_seconds=timeout_seconds,
        )
        if checked.returncode == 0:
            marker.unlink(missing_ok=True)
    if checked.returncode != 0:
        return {
            **base,
            "status": "checkout_failed",
            "selected_access_clone_url": selected_clone_url,
            "fetch_attempts": attempts,
            "stderr_tail": checked.stderr.splitlines()[-20:],
        }
    head = git_run(
        ["git", "rev-parse", "HEAD"], cwd=checkout, timeout_seconds=timeout_seconds
    )
    actual = head.stdout.strip() if head.returncode == 0 else None
    if actual != commit:
        return {
            **base,
            "status": "head_mismatch",
            "head": actual,
            "selected_access_clone_url": selected_clone_url,
            "fetch_attempts": attempts,
        }
    return {
        **base,
        "status": "ready",
        "head": actual,
        "cache_hit": False,
        "selected_access_clone_url": selected_clone_url,
        "fetch_attempts": attempts,
        "worktree_materialized": checkout_mode == "worktree",
    }


def checkout_clusters(
    clusters_path: Path,
    cache_root: Path,
    output_dir: Path,
    *,
    limit: int,
    workers: int,
    timeout_seconds: int,
    repository_contexts: set[str] | None = None,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    output_dir.mkdir(parents=True)
    cache_root.mkdir(parents=True, exist_ok=True)
    rows = list(iter_jsonl(clusters_path))
    if repository_contexts:
        rows = [row for row in rows if row["repository_context"] in repository_contexts]
    rows.sort(
        key=lambda row: (
            -row["failure_samples"],
            row["repository_context"],
            checkout_revision_for_cluster(row),
        )
    )
    if limit > 0:
        rows = rows[:limit]

    object_only_groups: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if checkout_mode_for_cluster(row) == "object_only":
            object_only_groups.setdefault(row["repository_context"], []).append(row)
    if object_only_groups:
        prefetch_workers = min(max(workers, 1), len(object_only_groups))
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=prefetch_workers
        ) as executor:
            list(
                executor.map(
                    lambda group: prefetch_object_only_repository(
                        group, cache_root, timeout_seconds
                    ),
                    object_only_groups.values(),
                )
            )

    def run(row: dict[str, Any]) -> dict[str, Any]:
        return checkout_one(row, cache_root, timeout_seconds)

    if workers <= 1:
        results = [run(row) for row in rows]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            results = list(executor.map(run, rows))
    results.sort(key=lambda row: (row["repository_context"], row.get("checkout_revision_id") or row.get("event_commit_id") or ""))

    results_path = output_dir / "cluster_checkout.jsonl"
    count, results_sha = write_jsonl(results_path, results)
    status: dict[str, int] = {}
    for row in results:
        status[row["status"]] = status.get(row["status"], 0) + 1
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "counts": {"clusters": count, "status": dict(sorted(status.items()))},
        "contract": {
            "clone_urls_are_access_locators_only": True,
            "project_url_is_repository_identity": False,
            "event_commit_is_source_revision": False,
            "exact_source_identity_requires_followup_blob_path_resolution": True,
        },
        "inputs": {"clusters_sha256": sha256_file(clusters_path)},
        "producer_sources": {"runner_sha256": sha256_file(Path(__file__))},
        "cluster_checkout_sha256": results_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    complete = {
        "cluster_count": count,
        "cluster_checkout_sha256": results_sha,
        "summary_sha256": sha256_file(output_dir / "summary.json"),
    }
    atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes(complete))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--clusters", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--repository-context", action="append", default=[])
    args = parser.parse_args()
    checkout_clusters(
        args.clusters.resolve(),
        args.cache_root.resolve(),
        args.output_dir.resolve(),
        limit=args.limit,
        workers=args.workers,
        timeout_seconds=args.timeout_seconds,
        repository_contexts=set(args.repository_context) or None,
    )


if __name__ == "__main__":
    main()
