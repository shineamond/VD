from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import tarfile
import os
import shutil
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any


try:
    import pipeline.joern.git_authoritative_joern_common as common_module
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
    from pipeline.joern.git_authoritative_joern_common import (
        all_samples,
        isolated_env,
        materialize_target_files,
        resolution_index,
        run_external,
        selected_clusters,
        write_cases,
    )
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import pipeline.joern.git_authoritative_joern_common as common_module
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
    from pipeline.joern.git_authoritative_joern_common import (
        all_samples,
        isolated_env,
        materialize_target_files,
        resolution_index,
        run_external,
        selected_clusters,
        write_cases,
    )

ARTIFACT = {"name": "git_authoritative_joern_raw_shard", "version": 1}
SCHEMA_VERSION = 1
LANGUAGE = "C"
RAW_FILES = ("metadata.json", "ast_nodes.jsonl", "ast.dot", "cfg.dot", "pdg.dot")


def sample_common(cluster: dict[str, Any], sample: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "sample_id": sample["sample_id"],
        "target_file_id": cluster["cluster_id"],
        "revision_cluster_id": cluster["revision_cluster_id"],
        "repository_context": cluster["repository_context"],
        "source_revision_id": cluster["source_revision_id"],
        "repository_path": sample["repository_path"],
        "target_line_start": sample["target_line_start"],
        "target_line_end": sample["target_line_end"],
        "label": sample.get("label"),
        "orig_split": sample.get("orig_split"),
    }


def write_deterministic_raw_archive(raw_root: Path, output_path: Path) -> str:
    """Archive one target file's raw method evidence deterministically."""
    files = sorted(path for path in raw_root.rglob("*") if path.is_file())
    with output_path.open("wb") as raw_out:
        with gzip.GzipFile(
            filename="", fileobj=raw_out, mode="wb", compresslevel=4, mtime=0
        ) as gz:
            with tarfile.open(fileobj=gz, mode="w") as archive:
                for path in files:
                    relative = Path("raw") / path.relative_to(raw_root)
                    info = tarfile.TarInfo(relative.as_posix())
                    info.size = path.stat().st_size
                    info.mode = 0o644
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = 0
                    with path.open("rb") as handle:
                        archive.addfile(info, handle)
    return sha256_file(output_path)


def raw_manifest(sample_dir: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for name in RAW_FILES:
        path = sample_dir / name
        if not path.is_file():
            raise FileNotFoundError(path)
        result[name] = sha256_file(path)
    return result


def run_replica(
    cluster: dict[str, Any],
    *,
    replica_index: int,
    source_root: Path,
    cases_path: Path,
    scratch: Path,
    joern_home: Path,
    java_home: Path,
    extract_script: Path,
    joern_timeout_seconds: int,
    script_jvm_args: list[str],
) -> dict[str, Any]:
    work = scratch / f"joern_replica_{replica_index}"
    work.mkdir()
    env = isolated_env(work, java_home)
    raw_dir = work / "raw"
    raw_dir.mkdir()
    resolution_path = work / "resolutions.jsonl"
    workspace_dir = work / "workspace"
    status, returncode = run_external(
        [
            str(joern_home / "joern"),
            *script_jvm_args,
            "--script", str(extract_script),
            "--param", f"inputPath={source_root / LANGUAGE}",
            "--param", f"casesTsv={cases_path}",
            "--param", f"outDir={raw_dir}",
            "--param", f"resolutionPath={resolution_path}",
            "--param", f"workspaceDir={workspace_dir}",
            "--param", f"language={LANGUAGE}",
        ],
        cwd=work,
        env=env,
        timeout_seconds=joern_timeout_seconds,
        log_path=work / "joern.log",
    )
    if status != "ok" or not resolution_path.is_file():
        return {"run_status": status, "returncode": returncode, "samples": {}}

    samples = all_samples(cluster)
    by_id = {row["sample_id"]: row for row in samples}
    resolutions = resolution_index(resolution_path, set(by_id))
    outcomes: dict[str, dict[str, Any]] = {}
    for sample_id in sorted(by_id):
        row = resolutions[sample_id]
        terminal = row.get("terminal_status")
        outcome: dict[str, Any] = {
            "terminal_status": terminal,
            "candidate_count": row.get("candidate_count"),
            "method": row.get("method"),
            "raw_dir": None,
            "raw_files_sha256": None,
        }
        if terminal == "target_method_resolved":
            sample_dir = raw_dir / sample_id
            outcome["raw_dir"] = sample_dir
            outcome["raw_files_sha256"] = raw_manifest(sample_dir)
        outcomes[sample_id] = outcome
    return {"run_status": "ok", "returncode": returncode, "samples": outcomes}


def public_outcome(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "terminal_status": row.get("terminal_status"),
        "candidate_count": row.get("candidate_count"),
        "method": row.get("method"),
        "raw_files_sha256": row.get("raw_files_sha256"),
    }


def finalize_target(
    tmp_dir: Path,
    final_dir: Path,
    cluster: dict[str, Any],
    rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    rows.sort(key=lambda row: row["sample_id"])
    expected = [row["sample_id"] for row in all_samples(cluster)]
    if [row["sample_id"] for row in rows] != expected:
        raise ValueError(f"target sample coverage mismatch: {cluster['cluster_id']}")
    raw_root = tmp_dir / "raw"
    archive_sha = None
    if any(row.get("raw_path") is not None for row in rows):
        archive_path = tmp_dir / "raw_evidence.tar.gz"
        archive_sha = write_deterministic_raw_archive(raw_root, archive_path)
        shutil.rmtree(raw_root)
        for row in rows:
            if row.get("raw_path") is not None:
                row["raw_archive_path"] = "raw_evidence.tar.gz"
                row["raw_archive_sha256"] = archive_sha
    _, rows_sha = write_jsonl(tmp_dir / "results.jsonl", rows)
    raw_shas = {
        row["sample_id"]: row["raw_files_sha256"]
        for row in rows if row.get("raw_files_sha256") is not None
    }
    atomic_write_bytes(
        tmp_dir / "_COMPLETE.json",
        pretty_json_bytes({
            "target_file_id": cluster["cluster_id"],
            "revision_cluster_id": cluster["revision_cluster_id"],
            "sample_ids": expected,
            "results_sha256": rows_sha,
            "raw_files_sha256": raw_shas,
            "raw_archive_sha256": archive_sha,
        }),
    )
    if final_dir.exists():
        shutil.rmtree(final_dir)
    os.replace(tmp_dir, final_dir)
    return rows


def failure_rows(cluster: dict[str, Any], status: str, replicas: int, detail: str | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for sample in all_samples(cluster):
        row = {
            **sample_common(cluster, sample),
            "terminal_status": status,
            "candidate_count": None,
            "method": None,
            "raw_path": None,
            "raw_files_sha256": None,
            "joern_replicas": replicas,
        }
        if detail:
            row["failure_detail"] = detail
        rows.append(row)
    return rows


def load_completed_target(target_dir: Path, cluster: dict[str, Any]) -> list[dict[str, Any]] | None:
    complete_path = target_dir / "_COMPLETE.json"
    results_path = target_dir / "results.jsonl"
    if not complete_path.is_file() or not results_path.is_file():
        return None
    try:
        complete = json.loads(complete_path.read_text(encoding="utf-8"))
        expected = [row["sample_id"] for row in all_samples(cluster)]
        if complete.get("target_file_id") != cluster["cluster_id"] or complete.get("sample_ids") != expected:
            return None
        if complete.get("results_sha256") != sha256_file(results_path):
            return None
        rows = list(iter_jsonl(results_path))
        if [row.get("sample_id") for row in rows] != expected:
            return None
        archive_checked: tuple[str, str] | None = None
        for row in rows:
            rel = row.get("raw_path")
            hashes = row.get("raw_files_sha256")
            archive_rel = row.get("raw_archive_path")
            archive_sha = row.get("raw_archive_sha256")
            if rel is None:
                if hashes is not None or archive_rel is not None or archive_sha is not None:
                    return None
                continue
            if not isinstance(hashes, dict) or not isinstance(archive_rel, str) or not isinstance(archive_sha, str):
                return None
            if archive_checked is None:
                archive_path = target_dir / archive_rel
                if not archive_path.is_file() or sha256_file(archive_path) != archive_sha:
                    return None
                archive_checked = (archive_rel, archive_sha)
            elif archive_checked != (archive_rel, archive_sha):
                return None
        return rows
    except (OSError, ValueError, KeyError, json.JSONDecodeError):
        return None


def process_target(
    cluster: dict[str, Any],
    *,
    direct_cache_root: Path,
    history_cache_root: Path,
    joern_home: Path,
    java_home: Path,
    extract_script: Path,
    scratch_root: Path,
    checkpoint_root: Path,
    git_timeout_seconds: int,
    joern_timeout_seconds: int,
    script_jvm_args: list[str],
    replicas: int,
) -> list[dict[str, Any]]:
    final_dir = checkpoint_root / cluster["cluster_id"]
    completed = load_completed_target(final_dir, cluster)
    if completed is not None:
        return completed
    tmp_dir = checkpoint_root / f".{cluster['cluster_id']}.tmp.{os.getpid()}"
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    tmp_dir.mkdir(parents=True)
    (tmp_dir / "raw").mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix=f"{cluster['cluster_id']}.", dir=scratch_root) as scratch_name:
            scratch = Path(scratch_name)
            source_root = scratch / "sources"
            source_root.mkdir()
            try:
                materialize_target_files(
                    cluster,
                    direct_cache_root=direct_cache_root,
                    history_cache_root=history_cache_root,
                    source_root=source_root,
                    git_timeout_seconds=git_timeout_seconds,
                )
            except (OSError, RuntimeError, ValueError) as exc:
                return finalize_target(tmp_dir, final_dir, cluster, failure_rows(cluster, "git_materialization_failed", replicas, type(exc).__name__))
            cases = scratch / "cases.tsv"
            write_cases(cluster, cases)
            outcomes = [
                run_replica(
                    cluster,
                    replica_index=i,
                    source_root=source_root,
                    cases_path=cases,
                    scratch=scratch,
                    joern_home=joern_home,
                    java_home=java_home,
                    extract_script=extract_script,
                    joern_timeout_seconds=joern_timeout_seconds,
                    script_jvm_args=script_jvm_args,
                )
                for i in range(replicas)
            ]
            if any(outcome["run_status"] != "ok" for outcome in outcomes):
                status = "joern_run_timeout" if replicas == 1 and outcomes[0]["run_status"] == "timeout" else ("joern_run_failed" if replicas == 1 else "joern_replica_audit_unresolved")
                return finalize_target(tmp_dir, final_dir, cluster, failure_rows(cluster, status, replicas))

            rows: list[dict[str, Any]] = []
            first_samples = outcomes[0]["samples"]
            for sample in all_samples(cluster):
                sample_id = sample["sample_id"]
                first = first_samples[sample_id]
                if replicas == 2 and pretty_json_bytes(public_outcome(first)) != pretty_json_bytes(public_outcome(outcomes[1]["samples"][sample_id])):
                    rows.append({
                        **sample_common(cluster, sample),
                        "terminal_status": "joern_nondeterministic",
                        "candidate_count": None,
                        "method": None,
                        "raw_path": None,
                        "raw_files_sha256": None,
                        "joern_replicas": 2,
                        "stability": "mismatch",
                    })
                    continue
                rel = None
                hashes = first.get("raw_files_sha256")
                if first.get("terminal_status") == "target_method_resolved":
                    src = first.get("raw_dir")
                    if not isinstance(src, Path):
                        raise ValueError(f"raw evidence missing for {sample_id}")
                    rel = f"raw/{sample_id}"
                    shutil.copytree(src, tmp_dir / rel)
                row = {
                    **sample_common(cluster, sample),
                    "terminal_status": first.get("terminal_status"),
                    "candidate_count": first.get("candidate_count"),
                    "method": first.get("method"),
                    "raw_path": rel,
                    "raw_files_sha256": hashes,
                    "joern_replicas": replicas,
                }
                if replicas == 2:
                    row["stability"] = "stable"
                rows.append(row)
            return finalize_target(tmp_dir, final_dir, cluster, rows)
    except Exception:
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir)
        raise


def run_identity(*, plan_path: Path, joern_home: Path, java_home: Path, extract_script: Path, shard_count: int, shard_index: int, max_target_files: int, git_timeout_seconds: int, joern_timeout_seconds: int, script_jvm_args: list[str], replicas: int) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "inputs": {
            "plan_sha256": sha256_file(plan_path),
            "joern_sha256": sha256_file(joern_home / "joern"),
            "java_sha256": sha256_file(java_home / "bin" / "java"),
            "extract_script_sha256": sha256_file(extract_script),
        },
        "selection": {"shard_count": shard_count, "shard_index": shard_index, "max_target_files": max_target_files},
        "execution": {
            "git_timeout_seconds": git_timeout_seconds,
            "joern_timeout_seconds": joern_timeout_seconds,
            "script_jvm_args": script_jvm_args,
            "joern_replicas": replicas,
            "materialization_mode": "git_cat_file_exact_revision_target_files",
            "parse_scope": "one_exact_target_file_per_cpg",
            "raw_contract": {"member_files": list(RAW_FILES), "target_archive": "deterministic_tar_gzip_level4_v1"},
            "statement_graph_projection_in_joern_stage": False,
        },
        "producer_sources": {
            "runner_sha256": sha256_file(Path(__file__)),
            "common_helpers_sha256": sha256_file(Path(common_module.__file__)),
            "extract_script_sha256": sha256_file(extract_script),
        },
    }


def completed_output_matches(output_dir: Path, identity: dict[str, Any]) -> bool:
    complete = output_dir / "_COMPLETE.json"
    if not complete.is_file():
        return False
    run_path, summary, rows = output_dir / "_RUN.json", output_dir / "summary.json", output_dir / "sample_results.jsonl"
    for path in (run_path, summary, rows):
        if not path.is_file():
            raise ValueError(f"completed raw shard missing file: {path}")
    if run_path.read_bytes() != pretty_json_bytes(identity):
        raise ValueError(f"{output_dir}: completed raw shard belongs to different policy")
    summary_obj = json.loads(summary.read_text(encoding="utf-8"))
    complete_obj = json.loads(complete.read_text(encoding="utf-8"))
    if summary_obj.get("rows_sha256") != sha256_file(rows) or complete_obj.get("summary_sha256") != sha256_file(summary):
        raise ValueError(f"{output_dir}: completed raw shard checksum mismatch")
    return True


def run(*, plan_path: Path, direct_cache_root: Path, history_cache_root: Path, joern_home: Path, java_home: Path, extract_script: Path, scratch_root: Path, output_dir: Path, shard_count: int, shard_index: int, max_target_files: int, git_timeout_seconds: int, joern_timeout_seconds: int, workers: int, script_jvm_args: list[str], replicas: int) -> None:
    if workers < 1 or replicas not in {1, 2}:
        raise ValueError("workers >= 1 and replicas in {1,2} required")
    clusters = selected_clusters(plan_path, shard_count, shard_index, max_target_files)
    identity = run_identity(plan_path=plan_path, joern_home=joern_home, java_home=java_home, extract_script=extract_script, shard_count=shard_count, shard_index=shard_index, max_target_files=max_target_files, git_timeout_seconds=git_timeout_seconds, joern_timeout_seconds=joern_timeout_seconds, script_jvm_args=script_jvm_args, replicas=replicas)
    if completed_output_matches(output_dir, identity):
        return
    output_dir.mkdir(parents=True, exist_ok=True)
    run_path = output_dir / "_RUN.json"
    identity_bytes = pretty_json_bytes(identity)
    if run_path.exists() and run_path.read_bytes() != identity_bytes:
        raise ValueError(f"{output_dir}: resumable raw shard belongs to different policy")
    if not run_path.exists():
        atomic_write_bytes(run_path, identity_bytes)
    checkpoint_root = output_dir / "target_files"
    checkpoint_root.mkdir(exist_ok=True)
    scratch_root.mkdir(parents=True, exist_ok=True)

    results: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    for cluster in clusters:
        completed = load_completed_target(checkpoint_root / cluster["cluster_id"], cluster)
        if completed is None:
            pending.append(cluster)
        else:
            results.extend(completed)
    kwargs = dict(direct_cache_root=direct_cache_root, history_cache_root=history_cache_root, joern_home=joern_home, java_home=java_home, extract_script=extract_script, scratch_root=scratch_root, checkpoint_root=checkpoint_root, git_timeout_seconds=git_timeout_seconds, joern_timeout_seconds=joern_timeout_seconds, script_jvm_args=script_jvm_args, replicas=replicas)
    if workers == 1 or len(pending) <= 1:
        for cluster in pending:
            results.extend(process_target(cluster, **kwargs))
    else:
        with ThreadPoolExecutor(max_workers=min(workers, len(pending))) as executor:
            futures = {executor.submit(process_target, cluster, **kwargs): cluster for cluster in pending}
            for future in as_completed(futures):
                results.extend(future.result())
    results.sort(key=lambda row: row["sample_id"])
    expected = sorted(sample["sample_id"] for cluster in clusters for sample in all_samples(cluster))
    if [row["sample_id"] for row in results] != expected:
        raise ValueError("raw shard sample coverage mismatch")
    _, rows_sha = write_jsonl(output_dir / "sample_results.jsonl", results)
    statuses = Counter(row["terminal_status"] for row in results)
    summary_obj = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "inputs": identity["inputs"],
        "selection": identity["selection"],
        "execution": {**identity["execution"], "workers": workers},
        "counts": {
            "revision_clusters": len({cluster["revision_cluster_id"] for cluster in clusters}),
            "target_files": len(clusters),
            "samples": len(results),
            "resolved_samples": statuses.get("target_method_resolved", 0),
            "terminal_status_samples": dict(sorted(statuses.items())),
        },
        "producer_sources": identity["producer_sources"],
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary_obj))
    atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes({
        "artifact": ARTIFACT,
        "target_files": len(clusters),
        "samples": len(results),
        "rows_sha256": rows_sha,
        "summary_sha256": sha256_file(output_dir / "summary.json"),
    }))


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--plan", type=Path, required=True)
    p.add_argument("--direct-cache-root", type=Path, required=True)
    p.add_argument("--history-cache-root", type=Path, required=True)
    p.add_argument("--joern-home", type=Path, required=True)
    p.add_argument("--java-home", type=Path, required=True)
    p.add_argument("--extract-script", type=Path, required=True)
    p.add_argument("--scratch-root", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--shard-count", type=int, default=128)
    p.add_argument("--shard-index", type=int, default=0)
    p.add_argument("--max-target-files", type=int, default=0)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--git-timeout-seconds", type=int, default=30)
    p.add_argument("--joern-timeout-seconds", type=int, default=300)
    p.add_argument("--script-jvm-arg", action="append", default=[])
    p.add_argument("--replicas", type=int, default=1)
    a = p.parse_args()
    run(plan_path=a.plan.resolve(), direct_cache_root=a.direct_cache_root.resolve(), history_cache_root=a.history_cache_root.resolve(), joern_home=a.joern_home.resolve(), java_home=a.java_home.resolve(), extract_script=a.extract_script.resolve(), scratch_root=a.scratch_root.resolve(), output_dir=a.output_dir.resolve(), shard_count=a.shard_count, shard_index=a.shard_index, max_target_files=a.max_target_files, git_timeout_seconds=a.git_timeout_seconds, joern_timeout_seconds=a.joern_timeout_seconds, workers=a.workers, script_jvm_args=a.script_jvm_arg, replicas=a.replicas)


if __name__ == "__main__":
    main()
