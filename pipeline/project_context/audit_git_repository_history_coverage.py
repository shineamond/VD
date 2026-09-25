from __future__ import annotations

import argparse
import re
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
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.checkout_clusters import object_store_path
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
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import offline_git_env, run_git_offline

ARTIFACT = {"name": "git_repository_history_coverage", "version": 3}
SCHEMA_VERSION = 3
_EXACT_COMMIT_RE = re.compile(r"[0-9a-f]{40}")


def commit_available(store: Path, commit: str, timeout_seconds: int) -> bool:
    if not _EXACT_COMMIT_RE.fullmatch(commit):
        return False
    result = run_git_offline(
        ["git", "cat-file", "-e", f"{commit}^{{commit}}"],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    return result.returncode == 0


def missing_reachable_objects(
    store: Path,
    tips: list[str],
    timeout_seconds: int,
) -> tuple[int, list[str], bool]:
    if not tips:
        return 0, [], True
    try:
        process = subprocess.Popen(
            ["git", "rev-list", "--objects", "--missing=print", *tips],
            cwd=store,
            env=offline_git_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        assert process.stdout is not None
        missing_count = 0
        examples: list[str] = []
        for line in process.stdout:
            if line.startswith("?"):
                missing_count += 1
                if len(examples) < 20:
                    examples.append(line[1:].strip())
        process.stdout.close()
        try:
            returncode = process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            return missing_count, examples, False
        return missing_count, examples, returncode == 0
    except OSError:
        return 0, [], False


def reachable_commit_count(
    store: Path,
    tips: list[str],
    timeout_seconds: int,
) -> int | None:
    if not tips:
        return 0
    result = run_git_offline(
        ["git", "rev-list", "--count", *tips],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    if result.returncode != 0:
        return None
    try:
        return int(result.stdout.strip())
    except ValueError:
        return None


def audit_row(
    row: dict,
    *,
    cache_root: Path,
    timeout_seconds: int,
) -> dict:
    repository = row["repository_context"]
    store = object_store_path(cache_root, repository)
    relative_store = store.relative_to(cache_root).as_posix()
    tips = sorted(set(row.get("resolved_event_commit_ids") or []))
    base = {
        "repository_context": repository,
        "object_store_key": relative_store,
        "sample_count": int(row.get("sample_count", 0)),
        "source_unit_count": int(row.get("source_unit_count", 0)),
        "source_unit_ids": list(row.get("source_unit_ids") or []),
        "history_tips": tips,
    }
    if not tips or any(not _EXACT_COMMIT_RE.fullmatch(tip) for tip in tips):
        return {**base, "status": "history_tip_missing"}
    if not (store / "HEAD").is_file():
        return {**base, "status": "object_store_missing"}
    if (store / "shallow").is_file():
        return {**base, "status": "history_shallow"}

    missing_tips = [
        commit
        for commit in tips
        if not commit_available(store, commit, timeout_seconds)
    ]
    if missing_tips:
        return {
            **base,
            "status": "demand_event_commit_missing",
            "missing_history_tips": missing_tips,
        }

    missing_count, missing_examples, scan_ok = missing_reachable_objects(
        store,
        tips,
        timeout_seconds,
    )
    if not scan_ok:
        return {**base, "status": "history_object_scan_failed"}
    if missing_count:
        return {
            **base,
            "status": "history_objects_missing",
            "missing_object_count": missing_count,
            "missing_object_examples": missing_examples,
        }

    commit_count = reachable_commit_count(store, tips, timeout_seconds)
    if commit_count is None:
        return {**base, "status": "history_commit_scan_failed"}
    return {
        **base,
        "status": "available",
        "reachable_commit_count": commit_count,
        "missing_object_count": 0,
    }


def build_audit(
    *,
    plan_path: Path,
    cache_root: Path,
    output_dir: Path,
    timeout_seconds: int,
    workers: int = 1,
    require_all_available: bool = False,
) -> None:
    lock = acquire_output_lock(output_dir)
    try:
        if output_dir.exists():
            raise FileExistsError(output_dir)
        input_rows = list(iter_jsonl(plan_path))
        audit = partial(
            audit_row,
            cache_root=cache_root,
            timeout_seconds=timeout_seconds,
        )
        if workers == 1:
            rows = [audit(row) for row in input_rows]
        else:
            with ThreadPoolExecutor(max_workers=workers) as executor:
                rows = list(executor.map(audit, input_rows))
        rows.sort(key=lambda row: row["repository_context"])
        status = Counter(row["status"] for row in rows)
        if require_all_available and status != Counter({"available": len(rows)}):
            raise RuntimeError(
                f"history coverage incomplete: {dict(sorted(status.items()))}"
            )

        output_dir.mkdir(parents=True)
        rows_path = output_dir / "git_repository_history_coverage.jsonl"
        count, rows_sha = write_jsonl(rows_path, rows)
        summary = {
            "schema_version": SCHEMA_VERSION,
            "artifact": ARTIFACT,
            "contract": {
                "read_only_history_audit": True,
                "network_transport_hard_disabled": True,
                "lazy_fetch_hard_disabled": True,
                "history_tips_equal_exact_demanded_event_commits": True,
                "shallow_history_fails_closed": True,
                "missing_reachable_objects_fail_closed": True,
                "object_store_key_is_relative_runtime_locator": True,
                "history_coverage_has_no_source_identity_authority": True,
                "repository_parallelism_preserves_sorted_output": True,
            },
            "selection": {
                "timeout_seconds": timeout_seconds,
                "workers": workers,
            },
            "counts": {
                "repositories": count,
                "status": dict(sorted(status.items())),
                "samples_demanded": sum(row["sample_count"] for row in rows),
                "source_units_demanded": sum(row["source_unit_count"] for row in rows),
            },
            "inputs": {"plan_sha256": sha256_file(plan_path)},
            "producer_sources": {
                "builder_sha256": sha256_file(Path(__file__)),
                "object_store_locator_sha256": sha256_file(
                    Path(object_store_path.__code__.co_filename)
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
                    "repositories": count,
                    "rows_sha256": rows_sha,
                    "summary_sha256": sha256_file(output_dir / "summary.json"),
                }
            ),
        )
    finally:
        lock.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--require-all-available", action="store_true")
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be >= 1")
    build_audit(
        plan_path=args.plan.resolve(),
        cache_root=args.cache_root.resolve(),
        output_dir=args.output_dir.resolve(),
        timeout_seconds=args.timeout_seconds,
        workers=args.workers,
        require_all_available=args.require_all_available,
    )


if __name__ == "__main__":
    main()
