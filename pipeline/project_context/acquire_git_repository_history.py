from __future__ import annotations

import argparse
import re
import shutil
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path

try:
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_history_targeted_fallback_registry import (
        targeted_history_fallbacks,
    )
    from pipeline.project_context.git_subprocess import (
        git_auth_required,
        git_transport_unavailable,
        offline_git_env,
        run_git,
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
    from pipeline.project_context.git_history_targeted_fallback_registry import (
        targeted_history_fallbacks,
    )
    from pipeline.project_context.git_subprocess import (
        git_auth_required,
        git_transport_unavailable,
        offline_git_env,
        run_git,
    )

ARTIFACT = {"name": "git_repository_history_acquisition", "version": 6}
SCHEMA_VERSION = 5
HISTORY_REF_PREFIX = "refs/primevul/history/events"
_EXACT_COMMIT_RE = re.compile(r"[0-9a-f]{40}")


def _ensure_bare_store(store: Path, timeout_seconds: int) -> bool:
    if (store / "HEAD").is_file():
        return True
    store.parent.mkdir(parents=True, exist_ok=True)
    init = run_git(
        ["git", "init", "--bare", "-q", str(store)],
        cwd=store.parent,
        timeout_seconds=timeout_seconds,
        text=False,
    )
    return init.returncode == 0


def _reachable_objects_complete(
    store: Path,
    tips: list[str],
    timeout_seconds: int,
) -> bool:
    if not tips or (store / "shallow").is_file():
        return False
    try:
        process = subprocess.run(
            ["git", "rev-list", "--objects", "--missing=print", *tips],
            cwd=store,
            env=offline_git_env(),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False
    return process.returncode == 0 and not any(
        line.startswith("?") for line in process.stdout.splitlines()
    )


def _pin_tips(store: Path, tips: list[str], timeout_seconds: int) -> bool:
    for tip in tips:
        pinned = run_git(
            ["git", "update-ref", f"{HISTORY_REF_PREFIX}/{tip}", tip],
            cwd=store,
            timeout_seconds=timeout_seconds,
        )
        if pinned.returncode != 0:
            return False
    return True


def _tips_pinned_locally(
    store: Path,
    tips: list[str],
    timeout_seconds: int,
) -> bool:
    if not tips or not (store / "HEAD").is_file() or (store / "shallow").is_file():
        return False
    for tip in tips:
        ref = f"{HISTORY_REF_PREFIX}/{tip}"
        try:
            ref_check = subprocess.run(
                ["git", "show-ref", "--verify", "--quiet", ref],
                cwd=store,
                env=offline_git_env(),
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
            )
            object_check = subprocess.run(
                ["git", "cat-file", "-e", f"{tip}^{{commit}}"],
                cwd=store,
                env=offline_git_env(),
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return False
        if ref_check.returncode != 0 or object_check.returncode != 0:
            return False
    return True


def _fetch_exact_tips(
    store: Path,
    url: str,
    tips: list[str],
    timeout_seconds: int,
) -> tuple[bool, str]:
    refspecs = [f"+{tip}:{HISTORY_REF_PREFIX}/{tip}" for tip in tips]
    args = ["git", "fetch", "-q", "--force", "--no-tags", "--no-recurse-submodules"]
    if (store / "shallow").is_file():
        args.append("--unshallow")
    args.extend([url, *refspecs])
    try:
        fetched = run_git(args, cwd=store, timeout_seconds=timeout_seconds)
    except subprocess.TimeoutExpired:
        return False, "timeout"
    if fetched.returncode == 0:
        return True, "ok_exact_tips"
    stderr = fetched.stderr or ""
    if git_auth_required(stderr):
        return False, "auth_required"
    if git_transport_unavailable(stderr):
        return False, "transport_unavailable"
    return False, "fetch_failed"


def _targeted_local_ref(remote_ref: str) -> str:
    return f"refs/primevul/history/targeted/{remote_ref.removeprefix('refs/')}"


def _fetch_targeted_advertised_refs(
    store: Path,
    url: str,
    advertised_refs: list[str],
    timeout_seconds: int,
) -> tuple[bool, str]:
    refspecs = [
        f"+{ref}:{_targeted_local_ref(ref)}" for ref in advertised_refs
    ]
    args = ["git", "fetch", "-q", "--force", "--no-tags", "--no-recurse-submodules"]
    if (store / "shallow").is_file():
        args.append("--unshallow")
    args.extend([url, *refspecs])
    try:
        fetched = run_git(args, cwd=store, timeout_seconds=timeout_seconds)
    except subprocess.TimeoutExpired:
        return False, "targeted_timeout"
    if fetched.returncode == 0:
        return True, "ok_targeted_advertised_refs"
    stderr = fetched.stderr or ""
    if git_auth_required(stderr):
        return False, "auth_required"
    if git_transport_unavailable(stderr):
        return False, "transport_unavailable"
    return False, "targeted_fetch_failed"


def _fetch_advertised_fallback(
    store: Path,
    url: str,
    timeout_seconds: int,
) -> tuple[bool, str]:
    args = ["git", "fetch", "-q", "--force", "--no-recurse-submodules"]
    if (store / "shallow").is_file():
        args.append("--unshallow")
    args.extend(
        [
            url,
            "+refs/heads/*:refs/primevul/history/fallback-heads/*",
            "+refs/tags/*:refs/primevul/history/fallback-tags/*",
        ]
    )
    try:
        fetched = run_git(args, cwd=store, timeout_seconds=timeout_seconds)
    except subprocess.TimeoutExpired:
        return False, "fallback_timeout"
    if fetched.returncode == 0:
        return True, "ok_advertised_fallback"
    stderr = fetched.stderr or ""
    if git_auth_required(stderr):
        return False, "auth_required"
    if git_transport_unavailable(stderr):
        return False, "transport_unavailable"
    return False, "fallback_fetch_failed"


def acquire_history(
    row: dict,
    cache_root: Path,
    timeout_seconds: int,
    *,
    targeted_fallback_refs: dict[tuple[str, str], list[str]] | None = None,
    allow_advertised_fallback: bool = False,
    min_free_bytes: int = 0,
) -> dict:
    repo = row["repository_context"]
    store = object_store_path(cache_root, repo)
    relative_store = store.relative_to(cache_root).as_posix()
    tips = sorted(set(row.get("resolved_event_commit_ids") or []))
    base = {
        "repository_context": repo,
        "object_store_key": relative_store,
        "history_tips": tips,
        "semantic_authority": False,
    }
    if not tips or any(not _EXACT_COMMIT_RE.fullmatch(tip) for tip in tips):
        return {**base, "status": "history_tip_missing", "fetch_attempts": []}

    candidates = list(row.get("access_clone_candidates") or [])
    if not candidates:
        return {**base, "status": "locator_missing", "fetch_attempts": []}

    if not _ensure_bare_store(store, timeout_seconds):
        return {**base, "status": "git_init_failed", "fetch_attempts": []}

    if _tips_pinned_locally(store, tips, timeout_seconds):
        return {
            **base,
            "status": "history_available",
            "selected_access_clone_url": None,
            "fetch_attempts": [],
            "resume_checkpoint_used": True,
        }

    if _reachable_objects_complete(store, tips, timeout_seconds):
        if not _pin_tips(store, tips, timeout_seconds):
            return {**base, "status": "pin_failed", "fetch_attempts": []}
        return {
            **base,
            "status": "history_available",
            "selected_access_clone_url": None,
            "fetch_attempts": [],
        }

    if min_free_bytes and shutil.disk_usage(cache_root).free < min_free_bytes:
        raise RuntimeError(
            f"history acquisition capacity guard reached before {repo}: "
            f"free_bytes={shutil.disk_usage(cache_root).free} "
            f"minimum_free_bytes={min_free_bytes}"
        )

    targeted_fallback_refs = targeted_fallback_refs or {}
    attempts = []
    for url in candidates:
        exact_ok, exact_status = _fetch_exact_tips(
            store,
            url,
            tips,
            timeout_seconds,
        )
        attempts.append({"url": url, "status": exact_status})
        if exact_ok and _reachable_objects_complete(store, tips, timeout_seconds):
            if not _pin_tips(store, tips, timeout_seconds):
                return {**base, "status": "pin_failed", "fetch_attempts": attempts}
            return {
                **base,
                "status": "history_available",
                "selected_access_clone_url": url,
                "fetch_attempts": attempts,
            }

        targeted_refs = targeted_fallback_refs.get((repo, url), [])
        if targeted_refs:
            if min_free_bytes and shutil.disk_usage(cache_root).free < min_free_bytes:
                raise RuntimeError(
                    f"history acquisition capacity guard reached before targeted "
                    f"fallback for {repo}: free_bytes={shutil.disk_usage(cache_root).free} "
                    f"minimum_free_bytes={min_free_bytes}"
                )
            targeted_ok, targeted_status = _fetch_targeted_advertised_refs(
                store,
                url,
                targeted_refs,
                timeout_seconds,
            )
            attempts.append(
                {
                    "url": url,
                    "status": targeted_status,
                    "advertised_refs": list(targeted_refs),
                }
            )
            if (
                targeted_ok
                and _reachable_objects_complete(store, tips, timeout_seconds)
                and _pin_tips(store, tips, timeout_seconds)
            ):
                return {
                    **base,
                    "status": "history_available",
                    "selected_access_clone_url": url,
                    "fetch_attempts": attempts,
                    "targeted_fallback_used": True,
                }

        if not allow_advertised_fallback:
            continue

        if min_free_bytes and shutil.disk_usage(cache_root).free < min_free_bytes:
            raise RuntimeError(
                f"history acquisition capacity guard reached before fallback for {repo}: "
                f"free_bytes={shutil.disk_usage(cache_root).free} "
                f"minimum_free_bytes={min_free_bytes}"
            )
        fallback_ok, fallback_status = _fetch_advertised_fallback(
            store,
            url,
            timeout_seconds,
        )
        attempts.append({"url": url, "status": fallback_status})
        if (
            fallback_ok
            and _reachable_objects_complete(store, tips, timeout_seconds)
            and _pin_tips(store, tips, timeout_seconds)
        ):
            return {
                **base,
                "status": "history_available",
                "selected_access_clone_url": url,
                "fetch_attempts": attempts,
            }

    terminal_status = (
        "auth_required"
        if attempts
        and all(attempt.get("status") == "auth_required" for attempt in attempts)
        else "history_incomplete"
    )
    return {**base, "status": terminal_status, "fetch_attempts": attempts}


def build(
    plan: Path,
    cache_root: Path,
    output_dir: Path,
    repositories: set[str] | None,
    timeout_seconds: int,
    workers: int,
    targeted_fallback_refs: dict[tuple[str, str], list[str]],
    targeted_fallback_manifest: Path | None,
    allow_advertised_fallback: bool,
    min_free_bytes: int,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    rows = [
        row
        for row in iter_jsonl(plan)
        if repositories is None or row["repository_context"] in repositories
    ]
    acquire = partial(
        acquire_history,
        cache_root=cache_root,
        timeout_seconds=timeout_seconds,
        targeted_fallback_refs=targeted_fallback_refs,
        allow_advertised_fallback=allow_advertised_fallback,
        min_free_bytes=min_free_bytes,
    )
    with ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(executor.map(acquire, rows))
    results.sort(key=lambda row: row["repository_context"])
    output_dir.mkdir(parents=True)
    rows_path = output_dir / "git_repository_history_acquisition.jsonl"
    count, rows_sha = write_jsonl(rows_path, results)
    status = Counter(row["status"] for row in results)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "separate_history_object_store": True,
            "history_fetch_is_demanded_event_ancestry_only": True,
            "history_fetch_is_blob_complete": True,
            "exact_demand_tips_pinned_locally": True,
            "advertised_refs_are_fallback_transport_only": True,
            "targeted_advertised_refs_are_access_recovery_only": True,
            "targeted_fallback_precedes_broad_advertised_fallback": True,
            "advertised_fallback_is_explicit_opt_in": True,
            "repository_fetch_parallelism_preserves_sorted_output": True,
            "pinned_event_refs_are_resume_checkpoints_only": True,
            "history_coverage_revalidates_reachable_object_completeness": True,
            "capacity_guard_is_operational_only": True,
            "persistent_remote_not_created": True,
            "history_has_no_source_identity_authority": True,
            "no_worktree_materialization": True,
            "interactive_credentials_forbidden": True,
        },
        "counts": {
            "repositories": count,
            "status": dict(sorted(status.items())),
        },
        "inputs": {
            "plan_sha256": sha256_file(plan),
            **(
                {
                    "targeted_fallback_manifest_sha256": sha256_file(
                        targeted_fallback_manifest
                    )
                }
                if targeted_fallback_manifest is not None
                else {}
            ),
        },
        "runtime": {
            "workers": workers,
            "targeted_fallback_repository_urls": len(targeted_fallback_refs),
            "allow_advertised_fallback": allow_advertised_fallback,
            "min_free_bytes": min_free_bytes,
        },
        "producer_sources": {"runner_sha256": sha256_file(Path(__file__))},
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
    p.add_argument("--plan", type=Path, required=True)
    p.add_argument("--cache-root", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--repository", action="append")
    p.add_argument("--timeout-seconds", type=int, default=300)
    p.add_argument("--workers", type=int, default=1)
    p.add_argument("--targeted-fallback-manifest", type=Path)
    p.add_argument("--allow-advertised-fallback", action="store_true")
    p.add_argument("--min-free-gb", type=float, default=0.0)
    a = p.parse_args()
    if a.workers < 1:
        p.error("--workers must be >= 1")
    if a.min_free_gb < 0:
        p.error("--min-free-gb must be >= 0")
    targeted_manifest = (
        a.targeted_fallback_manifest.resolve()
        if a.targeted_fallback_manifest is not None
        else None
    )
    targeted_refs = (
        targeted_history_fallbacks(targeted_manifest)
        if targeted_manifest is not None
        else {}
    )
    build(
        a.plan.resolve(),
        a.cache_root.resolve(),
        a.output_dir.resolve(),
        set(a.repository) if a.repository else None,
        a.timeout_seconds,
        a.workers,
        targeted_refs,
        targeted_manifest,
        a.allow_advertised_fallback,
        int(a.min_free_gb * 1024**3),
    )


if __name__ == "__main__":
    main()
