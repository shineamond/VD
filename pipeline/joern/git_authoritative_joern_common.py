from __future__ import annotations

import hashlib
import os
import signal
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import iter_jsonl
    from pipeline.project_context.git_object_store_runtime import object_store_from_key
    from pipeline.project_context.git_subprocess import run_git_offline
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import iter_jsonl
    from pipeline.project_context.git_object_store_runtime import object_store_from_key
    from pipeline.project_context.git_subprocess import run_git_offline

LANGUAGE = "C"


def target_file_shard(
    repository: str,
    revision: str,
    repository_path: str,
    shard_count: int,
) -> int:
    if shard_count < 1:
        raise ValueError("shard_count must be >= 1")
    digest = hashlib.sha256(
        f"{repository}\0{revision}\0{repository_path}".encode("utf-8")
    ).digest()
    return int.from_bytes(digest[:8], "big") % shard_count


def safe_repository_path(value: str) -> Path:
    if "\x00" in value or "\n" in value or "\r" in value or "\t" in value:
        raise ValueError(
            f"repository path contains unsupported control character: {value!r}"
        )
    path = Path(value)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError(f"invalid repository path: {value!r}")
    return path


def selected_clusters(
    plan_path: Path,
    shard_count: int,
    shard_index: int,
    max_target_files: int,
) -> list[dict[str, Any]]:
    """Flatten revision clusters into one isolated Joern task per target file."""
    if shard_index < 0 or shard_index >= shard_count:
        raise ValueError("shard_index must be in [0, shard_count)")
    result: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for row in iter_jsonl(plan_path):
        revision_cluster_id = row.get("cluster_id")
        repo = row.get("repository_context")
        revision = row.get("source_revision_id")
        if not all(
            isinstance(value, str) and value
            for value in (revision_cluster_id, repo, revision)
        ):
            raise ValueError("Joern plan row lacks revision cluster identity")
        targets = row.get("target_files")
        if not isinstance(targets, list) or not targets:
            raise ValueError(
                f"Joern revision cluster lacks target files: {revision_cluster_id}"
            )
        for target in targets:
            target_file_id = target.get("target_file_id")
            repository_path = target.get("repository_path")
            if not all(
                isinstance(value, str) and value
                for value in (target_file_id, repository_path)
            ):
                raise ValueError(
                    f"invalid target file identity in {revision_cluster_id}"
                )
            if target_file_id in seen_ids:
                raise ValueError(f"duplicate target_file_id: {target_file_id}")
            seen_ids.add(target_file_id)
            if (
                target_file_shard(repo, revision, repository_path, shard_count)
                != shard_index
            ):
                continue
            result.append(
                {
                    "cluster_id": target_file_id,
                    "revision_cluster_id": revision_cluster_id,
                    "repository_context": repo,
                    "source_revision_id": revision,
                    "source_revision_authority": True,
                    "object_store_domain": row["object_store_domain"],
                    "object_store_key": row["object_store_key"],
                    "sample_count": target["sample_count"],
                    "target_file_count": 1,
                    "target_files": [target],
                }
            )
    result.sort(
        key=lambda row: (
            row["repository_context"],
            row["source_revision_id"],
            row["target_files"][0]["repository_path"],
        )
    )
    if max_target_files > 0:
        result = result[:max_target_files]
    return result


def isolated_env(root: Path, java_home: Path) -> dict[str, str]:
    home = root / "home"
    tmp = root / "tmp"
    home.mkdir(parents=True, exist_ok=True)
    tmp.mkdir(parents=True, exist_ok=True)
    java = java_home / "bin" / "java"
    if not java.is_file():
        raise FileNotFoundError(java)
    env = os.environ.copy()
    env.update(
        {
            "HOME": str(home),
            "TMPDIR": str(tmp),
            "JAVA_HOME": str(java_home),
            "PATH": f"{java_home / 'bin'}:{env.get('PATH', '')}",
        }
    )
    return env


def run_external(
    args: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: int,
    log_path: Path,
) -> tuple[str, int | None]:
    proc = subprocess.Popen(
        args,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, _ = proc.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, _ = proc.communicate()
        log_path.write_text(stdout or "", encoding="utf-8")
        return "timeout", None
    log_path.write_text(stdout or "", encoding="utf-8")
    return ("ok" if proc.returncode == 0 else "failed"), proc.returncode


def materialize_target_files(
    cluster: dict[str, Any],
    *,
    direct_cache_root: Path,
    history_cache_root: Path,
    source_root: Path,
    git_timeout_seconds: int,
) -> dict[str, str]:
    domain = cluster.get("object_store_domain")
    key = cluster.get("object_store_key")
    if domain not in {"direct", "history"} or not isinstance(key, str):
        raise ValueError(f"invalid object-store binding for {cluster.get('cluster_id')}")
    cache_root = direct_cache_root if domain == "direct" else history_cache_root
    store = object_store_from_key(cache_root, key)
    if not store.is_dir():
        raise FileNotFoundError(store)

    revision = cluster["source_revision_id"]
    materialized: dict[str, str] = {}
    language_root = source_root / LANGUAGE
    for target in cluster.get("target_files", []):
        relative = safe_repository_path(target["repository_path"])
        expected_sha = target["expected_source_sha256"]
        spec = f"{revision}:{target['repository_path']}"
        proc = run_git_offline(
            ["git", "--git-dir", str(store), "cat-file", "blob", spec],
            cwd=source_root,
            timeout_seconds=git_timeout_seconds,
            text=False,
        )
        if proc.returncode != 0:
            stderr = proc.stderr.decode(errors="replace") if proc.stderr else ""
            raise RuntimeError(f"git cat-file failed for {spec}: {stderr[-500:]}")
        blob = proc.stdout
        actual_sha = hashlib.sha256(blob).hexdigest()
        if actual_sha != expected_sha:
            raise ValueError(
                f"exact blob SHA mismatch for {spec}: {actual_sha} != {expected_sha}"
            )
        destination = language_root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(blob)
        materialized[target["repository_path"]] = actual_sha
    return materialized


def all_samples(cluster: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for target in cluster.get("target_files", []):
        for sample in target.get("samples", []):
            rows.append({**sample, "repository_path": target["repository_path"]})
    rows.sort(key=lambda row: row["sample_id"])
    return rows


def write_cases(cluster: dict[str, Any], path: Path) -> None:
    lines: list[str] = []
    for sample in all_samples(cluster):
        lines.append(
            "\t".join(
                [
                    sample["sample_id"],
                    sample["repository_path"],
                    str(sample["target_line_start"]),
                    str(sample["target_line_end"]),
                ]
            )
        )
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def resolution_index(
    path: Path, expected_ids: set[str]
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(path):
        sample_id = row.get("sample_id")
        if sample_id not in expected_ids:
            raise ValueError(f"unexpected resolution sample: {sample_id}")
        if sample_id in result:
            raise ValueError(f"duplicate resolution sample: {sample_id}")
        result[sample_id] = row
    missing = sorted(expected_ids - set(result))
    if missing:
        raise ValueError(f"missing Joern resolutions: {missing[:5]}")
    return result


def expected_plan_coverage(
    plan_path: Path, shard_count: int
) -> tuple[
    dict[str, tuple[str, str]],
    dict[int, int],
    dict[int, int],
    int,
]:
    sample_binding: dict[str, tuple[str, str]] = {}
    shard_target_files: Counter[int] = Counter()
    shard_revision_ids: dict[int, set[str]] = defaultdict(set)
    revision_ids: set[str] = set()
    target_file_ids: set[str] = set()

    for cluster in iter_jsonl(plan_path):
        revision_cluster_id = cluster.get("cluster_id")
        repo = cluster.get("repository_context")
        revision = cluster.get("source_revision_id")
        if not all(
            isinstance(value, str) and value
            for value in (revision_cluster_id, repo, revision)
        ):
            raise ValueError("Joern plan cluster lacks identity")
        revision_ids.add(revision_cluster_id)

        targets = cluster.get("target_files")
        if not isinstance(targets, list) or not targets:
            raise ValueError(
                f"Joern plan cluster lacks target files: {revision_cluster_id}"
            )
        for target in targets:
            target_file_id = target.get("target_file_id")
            repository_path = target.get("repository_path")
            if not all(
                isinstance(value, str) and value
                for value in (target_file_id, repository_path)
            ):
                raise ValueError(
                    f"invalid target file in revision cluster {revision_cluster_id}"
                )
            if target_file_id in target_file_ids:
                raise ValueError(f"duplicate target_file_id: {target_file_id}")
            target_file_ids.add(target_file_id)
            shard_index = target_file_shard(
                repo, revision, repository_path, shard_count
            )
            shard_target_files[shard_index] += 1
            shard_revision_ids[shard_index].add(revision_cluster_id)

            samples = target.get("samples")
            if not isinstance(samples, list) or not samples:
                raise ValueError(f"target file lacks samples: {target_file_id}")
            for sample in samples:
                sample_id = sample.get("sample_id")
                if not isinstance(sample_id, str) or not sample_id:
                    raise ValueError("Joern plan sample lacks sample_id")
                if sample_id in sample_binding:
                    raise ValueError(f"duplicate Joern plan sample: {sample_id}")
                sample_binding[sample_id] = (
                    target_file_id,
                    revision_cluster_id,
                )

    revision_counts = {
        shard_index: len(ids)
        for shard_index, ids in shard_revision_ids.items()
    }
    return (
        sample_binding,
        dict(shard_target_files),
        revision_counts,
        len(revision_ids),
    )
