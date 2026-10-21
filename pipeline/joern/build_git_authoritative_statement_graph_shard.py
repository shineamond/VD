from __future__ import annotations

import argparse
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
    from pipeline.joern.git_authoritative_joern_common import all_samples, materialize_target_files, selected_clusters
    from pipeline.statement_extract.generate_statement_graph import build_graph
    import pipeline.statement_extract.generate_statement_graph as graph_module
    import pipeline.statement_extract.statement_graph_utils as graph_utils_module
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import pipeline.joern.git_authoritative_joern_common as common_module
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
    from pipeline.joern.git_authoritative_joern_common import all_samples, materialize_target_files, selected_clusters
    from pipeline.statement_extract.generate_statement_graph import build_graph
    import pipeline.statement_extract.generate_statement_graph as graph_module
    import pipeline.statement_extract.statement_graph_utils as graph_utils_module

ARTIFACT = {"name": "git_authoritative_statement_graph_shard", "version": 5}
EXPECTED_RAW_MERGED = {"name": "git_authoritative_joern_raw_merged", "version": 1}
SCHEMA_VERSION = 1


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


def load_raw_index(raw_merged_dir: Path) -> dict[str, dict[str, Any]]:
    complete_path = raw_merged_dir / "_COMPLETE.json"
    rows_path = raw_merged_dir / "sample_results.jsonl"
    if not complete_path.is_file() or not rows_path.is_file():
        raise FileNotFoundError("raw merged artifact is incomplete")
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if complete.get("artifact") != EXPECTED_RAW_MERGED:
        raise ValueError("wrong raw merged artifact")
    if complete.get("rows_sha256") != sha256_file(rows_path):
        raise ValueError("raw merged rows SHA mismatch")
    result: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(rows_path):
        sid = row.get("sample_id")
        if not isinstance(sid, str) or sid in result:
            raise ValueError(f"invalid/duplicate raw sample: {sid}")
        result[sid] = row
    return result


def extract_raw_target_archive(raw_shard_root: Path, locator: dict[str, Any], destination: Path) -> Path:
    shard_index = locator.get("shard_index")
    target_file_id = locator.get("target_file_id")
    archive_relative_path = locator.get("archive_relative_path")
    archive_sha = locator.get("archive_sha256")
    if not isinstance(shard_index, int) or not isinstance(target_file_id, str) or not isinstance(archive_relative_path, str) or not isinstance(archive_sha, str):
        raise ValueError("invalid raw archive locator")
    candidates = sorted(raw_shard_root.glob(f"shard-{shard_index}-of-*"))
    if len(candidates) != 1:
        raise ValueError(f"raw shard locator is ambiguous for index {shard_index}: {candidates}")
    archive_path = candidates[0] / "target_files" / target_file_id / archive_relative_path
    if not archive_path.is_file():
        raise FileNotFoundError(archive_path)
    # Archive integrity was deep-verified at the raw-merge barrier. Extraction
    # here is intentionally hash-free for fast, repeatable projection reruns.
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, mode="r:gz") as archive:
        for member in archive.getmembers():
            member_path = Path(member.name)
            if member_path.is_absolute() or ".." in member_path.parts:
                raise ValueError(f"unsafe raw archive member: {member.name}")
        archive.extractall(destination, filter="data")
    return destination


def finalize_target(tmp_dir: Path, final_dir: Path, cluster: dict[str, Any], rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows.sort(key=lambda row: row["sample_id"])
    expected = [row["sample_id"] for row in all_samples(cluster)]
    if [row["sample_id"] for row in rows] != expected:
        raise ValueError(f"statement graph target coverage mismatch: {cluster['cluster_id']}")
    _, rows_sha = write_jsonl(tmp_dir / "results.jsonl", rows)
    graph_shas = {row["sample_id"]: row["graph_sha256"] for row in rows if row.get("graph_sha256") is not None}
    atomic_write_bytes(tmp_dir / "_COMPLETE.json", pretty_json_bytes({
        "target_file_id": cluster["cluster_id"],
        "revision_cluster_id": cluster["revision_cluster_id"],
        "sample_ids": expected,
        "results_sha256": rows_sha,
        "graph_sha256": graph_shas,
    }))
    if final_dir.exists(): shutil.rmtree(final_dir)
    os.replace(tmp_dir, final_dir)
    return rows


def load_completed_target(target_dir: Path, cluster: dict[str, Any]) -> list[dict[str, Any]] | None:
    complete_path, rows_path = target_dir / "_COMPLETE.json", target_dir / "results.jsonl"
    if not complete_path.is_file() or not rows_path.is_file(): return None
    try:
        complete = json.loads(complete_path.read_text(encoding="utf-8"))
        expected = [row["sample_id"] for row in all_samples(cluster)]
        if complete.get("target_file_id") != cluster["cluster_id"] or complete.get("sample_ids") != expected or complete.get("results_sha256") != sha256_file(rows_path): return None
        rows = list(iter_jsonl(rows_path))
        if [row.get("sample_id") for row in rows] != expected: return None
        for row in rows:
            rel, digest = row.get("graph_path"), row.get("graph_sha256")
            if rel is None:
                if digest is not None: return None
            else:
                path = target_dir / rel
                if not isinstance(digest, str) or not path.is_file() or sha256_file(path) != digest: return None
        return rows
    except (OSError, ValueError, KeyError, json.JSONDecodeError):
        return None


def process_target(cluster: dict[str, Any], *, raw_index: dict[str, dict[str, Any]], raw_shard_root: Path, direct_cache_root: Path, history_cache_root: Path, scratch_root: Path, checkpoint_root: Path, git_timeout_seconds: int) -> list[dict[str, Any]]:
    final_dir = checkpoint_root / cluster["cluster_id"]
    completed = load_completed_target(final_dir, cluster)
    if completed is not None: return completed
    tmp_dir = checkpoint_root / f".{cluster['cluster_id']}.tmp.{os.getpid()}"
    if tmp_dir.exists(): shutil.rmtree(tmp_dir)
    tmp_dir.mkdir(parents=True); (tmp_dir / "graphs").mkdir()
    try:
        with tempfile.TemporaryDirectory(prefix=f"statement-{cluster['cluster_id']}.", dir=scratch_root) as scratch_name:
            source_root = Path(scratch_name) / "sources"; source_root.mkdir()
            try:
                materialize_target_files(cluster, direct_cache_root=direct_cache_root, history_cache_root=history_cache_root, source_root=source_root, git_timeout_seconds=git_timeout_seconds)
            except (OSError, RuntimeError, ValueError) as exc:
                rows=[]
                for sample in all_samples(cluster):
                    rows.append({**sample_common(cluster,sample),"terminal_status":"git_materialization_failed","candidate_count":None,"method":None,"graph_path":None,"graph_sha256":None,"counts":None,"failure_detail":type(exc).__name__})
                return finalize_target(tmp_dir, final_dir, cluster, rows)
            rows=[]
            resolved_rows = [raw_index[s["sample_id"]] for s in all_samples(cluster) if raw_index.get(s["sample_id"], {}).get("terminal_status") == "target_method_resolved"]
            extracted_raw_root = None
            if resolved_rows:
                first_locator = resolved_rows[0].get("raw_locator")
                if not isinstance(first_locator, dict):
                    raise ValueError(f"resolved target lacks raw locator: {cluster['cluster_id']}")
                expected_archive = (first_locator.get("shard_index"), first_locator.get("target_file_id"), first_locator.get("archive_relative_path"), first_locator.get("archive_sha256"))
                for raw_row in resolved_rows[1:]:
                    locator = raw_row.get("raw_locator")
                    if not isinstance(locator, dict) or (locator.get("shard_index"), locator.get("target_file_id"), locator.get("archive_relative_path"), locator.get("archive_sha256")) != expected_archive:
                        raise ValueError(f"target raw archive mismatch: {cluster['cluster_id']}")
                extracted_raw_root = extract_raw_target_archive(raw_shard_root, first_locator, Path(scratch_name) / "raw_evidence")
            for sample in all_samples(cluster):
                sid=sample["sample_id"]
                raw=raw_index.get(sid)
                if raw is None or raw.get("target_file_id") != cluster["cluster_id"]:
                    raise ValueError(f"raw evidence missing/provenance mismatch: {sid}")
                terminal=raw.get("terminal_status")
                base={**sample_common(cluster,sample),"candidate_count":raw.get("candidate_count"),"method":raw.get("method"),"graph_path":None,"graph_sha256":None,"counts":None}
                if terminal != "target_method_resolved":
                    rows.append({**base,"terminal_status":terminal}); continue
                locator=raw.get("raw_locator")
                if not isinstance(locator,dict) or extracted_raw_root is None:
                    raise ValueError(f"resolved sample lacks raw locator: {sid}")
                member_prefix = locator.get("member_prefix")
                if not isinstance(member_prefix, str):
                    raise ValueError(f"resolved sample lacks raw member prefix: {sid}")
                sample_dir = extracted_raw_root / member_prefix
                hashes = locator.get("files_sha256")
                if not sample_dir.is_dir() or not isinstance(hashes, dict) or any(not (sample_dir / name).is_file() for name in hashes):
                    raise ValueError(f"extracted raw evidence incomplete: {sid}")
                try:
                    graph=build_graph(sample_dir,source_root)
                    method=raw.get("method") or {}
                    if graph.get("method",{}).get("line_start") != method.get("line_start") or graph.get("method",{}).get("line_end") != method.get("line_end"):
                        raise ValueError("projected graph method span mismatch")
                    graph_bytes=pretty_json_bytes(graph); digest=hashlib.sha256(graph_bytes).hexdigest(); rel=f"graphs/{sid}.json"; (tmp_dir/rel).write_bytes(graph_bytes)
                    rows.append({**base,"terminal_status":"graph_ready","graph_path":rel,"graph_sha256":digest,"counts":graph.get("counts")})
                except (OSError,ValueError,KeyError,json.JSONDecodeError) as exc:
                    rows.append({**base,"terminal_status":"graph_projection_failed","failure_detail":type(exc).__name__})
            return finalize_target(tmp_dir,final_dir,cluster,rows)
    except Exception:
        if tmp_dir.exists(): shutil.rmtree(tmp_dir)
        raise


def run_identity(*, plan_path: Path, raw_merged_dir: Path, shard_count: int, shard_index: int, max_target_files: int, git_timeout_seconds: int) -> dict[str, Any]:
    return {
        "schema_version":SCHEMA_VERSION,"artifact":ARTIFACT,
        "inputs":{"plan_sha256":sha256_file(plan_path),"raw_merged_complete_sha256":sha256_file(raw_merged_dir/"_COMPLETE.json"),"raw_merged_rows_sha256":sha256_file(raw_merged_dir/"sample_results.jsonl")},
        "selection":{"shard_count":shard_count,"shard_index":shard_index,"max_target_files":max_target_files},
        "execution":{"git_timeout_seconds":git_timeout_seconds,"source_line_policy":"LF_only_physical_lines_v1","projection_runtime":"python_only_from_frozen_joern_raw","joern_invoked":False,"projection_policy":"single_canonical_projector_no_recovery_lane_v1","all_resolved_samples_attempted":True},
        "producer_sources":{"runner_sha256":sha256_file(Path(__file__)),"common_helpers_sha256":sha256_file(Path(common_module.__file__)),"graph_builder_sha256":sha256_file(Path(graph_module.__file__)),"graph_utils_sha256":sha256_file(Path(graph_utils_module.__file__))},
    }


def completed_output_matches(output_dir: Path, identity: dict[str, Any]) -> bool:
    complete=output_dir/"_COMPLETE.json"
    if not complete.is_file(): return False
    run_path,summary,rows=output_dir/"_RUN.json",output_dir/"summary.json",output_dir/"sample_results.jsonl"
    for p in (run_path,summary,rows):
        if not p.is_file(): raise ValueError(f"completed statement shard missing file: {p}")
    if run_path.read_bytes()!=pretty_json_bytes(identity): raise ValueError(f"{output_dir}: completed statement shard belongs to different policy")
    s=json.loads(summary.read_text(encoding="utf-8")); c=json.loads(complete.read_text(encoding="utf-8"))
    if s.get("rows_sha256")!=sha256_file(rows) or c.get("summary_sha256")!=sha256_file(summary): raise ValueError(f"{output_dir}: checksum mismatch")
    return True


def run(*, plan_path: Path, raw_shard_root: Path, raw_merged_dir: Path, direct_cache_root: Path, history_cache_root: Path, scratch_root: Path, output_dir: Path, shard_count: int, shard_index: int, max_target_files: int, git_timeout_seconds: int, workers: int) -> None:
    if workers<1: raise ValueError("workers must be >=1")
    clusters=selected_clusters(plan_path,shard_count,shard_index,max_target_files)
    raw_index=load_raw_index(raw_merged_dir)
    identity=run_identity(plan_path=plan_path,raw_merged_dir=raw_merged_dir,shard_count=shard_count,shard_index=shard_index,max_target_files=max_target_files,git_timeout_seconds=git_timeout_seconds)
    if completed_output_matches(output_dir,identity): return
    output_dir.mkdir(parents=True,exist_ok=True); run_path=output_dir/"_RUN.json"; ib=pretty_json_bytes(identity)
    if run_path.exists() and run_path.read_bytes()!=ib: raise ValueError(f"{output_dir}: resumable statement shard belongs to different policy")
    if not run_path.exists(): atomic_write_bytes(run_path,ib)
    checkpoint_root=output_dir/"target_files"; checkpoint_root.mkdir(exist_ok=True); scratch_root.mkdir(parents=True,exist_ok=True)
    results=[]; pending=[]
    for cluster in clusters:
        done=load_completed_target(checkpoint_root/cluster["cluster_id"],cluster)
        if done is None: pending.append(cluster)
        else: results.extend(done)
    kwargs=dict(raw_index=raw_index,raw_shard_root=raw_shard_root,direct_cache_root=direct_cache_root,history_cache_root=history_cache_root,scratch_root=scratch_root,checkpoint_root=checkpoint_root,git_timeout_seconds=git_timeout_seconds)
    if workers==1 or len(pending)<=1:
        for cluster in pending: results.extend(process_target(cluster,**kwargs))
    else:
        with ThreadPoolExecutor(max_workers=min(workers,len(pending))) as ex:
            futures={ex.submit(process_target,cluster,**kwargs):cluster for cluster in pending}
            for future in as_completed(futures): results.extend(future.result())
    results.sort(key=lambda row:row["sample_id"]); expected=sorted(sample["sample_id"] for cluster in clusters for sample in all_samples(cluster))
    if [r["sample_id"] for r in results]!=expected: raise ValueError("statement graph shard coverage mismatch")
    _,rows_sha=write_jsonl(output_dir/"sample_results.jsonl",results); statuses=Counter(r["terminal_status"] for r in results)
    summary={"schema_version":SCHEMA_VERSION,"artifact":ARTIFACT,"inputs":identity["inputs"],"selection":identity["selection"],"execution":{**identity["execution"],"workers":workers},"counts":{"revision_clusters":len({c["revision_cluster_id"] for c in clusters}),"target_files":len(clusters),"samples":len(results),"graph_ready_samples":statuses.get("graph_ready",0),"terminal_status_samples":dict(sorted(statuses.items()))},"producer_sources":identity["producer_sources"],"rows_sha256":rows_sha}
    atomic_write_bytes(output_dir/"summary.json",pretty_json_bytes(summary)); atomic_write_bytes(output_dir/"_COMPLETE.json",pretty_json_bytes({"artifact":ARTIFACT,"target_files":len(clusters),"samples":len(results),"rows_sha256":rows_sha,"summary_sha256":sha256_file(output_dir/"summary.json")}))


def main()->None:
    p=argparse.ArgumentParser(); p.add_argument("--plan",type=Path,required=True); p.add_argument("--raw-shard-root",type=Path,required=True); p.add_argument("--raw-merged-dir",type=Path,required=True); p.add_argument("--direct-cache-root",type=Path,required=True); p.add_argument("--history-cache-root",type=Path,required=True); p.add_argument("--scratch-root",type=Path,required=True); p.add_argument("--output-dir",type=Path,required=True); p.add_argument("--shard-count",type=int,default=128); p.add_argument("--shard-index",type=int,default=0); p.add_argument("--max-target-files",type=int,default=0); p.add_argument("--workers",type=int,default=14); p.add_argument("--git-timeout-seconds",type=int,default=30); a=p.parse_args()
    run(plan_path=a.plan.resolve(),raw_shard_root=a.raw_shard_root.resolve(),raw_merged_dir=a.raw_merged_dir.resolve(),direct_cache_root=a.direct_cache_root.resolve(),history_cache_root=a.history_cache_root.resolve(),scratch_root=a.scratch_root.resolve(),output_dir=a.output_dir.resolve(),shard_count=a.shard_count,shard_index=a.shard_index,max_target_files=a.max_target_files,git_timeout_seconds=a.git_timeout_seconds,workers=a.workers)

if __name__=="__main__": main()
