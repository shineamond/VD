from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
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

ARTIFACT = {"name": "git_authoritative_statement_graphs_merged", "version": 6}
SCHEMA_VERSION = 1
EXPECTED_SHARD = {"name": "git_authoritative_statement_graph_shard", "version": 5}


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


def validate_shard_identity(
    shard: Path,
    *,
    plan_sha256: str,
    shard_count: int,
    shard_index: int,
    expected_target_files: int,
    expected_revision_clusters: int,
) -> dict[str, Any]:
    complete_path = shard / "_COMPLETE.json"
    summary_path = shard / "summary.json"
    run_path = shard / "_RUN.json"
    rows_path = shard / "sample_results.jsonl"
    for path in (complete_path, summary_path, run_path, rows_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    run = json.loads(run_path.read_text(encoding="utf-8"))
    if run.get("artifact") != EXPECTED_SHARD:
        raise ValueError(f"{shard}: wrong statement-graph shard artifact")
    if run.get("inputs", {}).get("plan_sha256") != plan_sha256:
        raise ValueError(f"{shard}: plan SHA mismatch")
    selection = run.get("selection") or {}
    if selection.get("shard_count") != shard_count:
        raise ValueError(f"{shard}: shard_count mismatch")
    if selection.get("shard_index") != shard_index:
        raise ValueError(f"{shard}: shard_index mismatch")
    if selection.get("max_target_files") != 0:
        raise ValueError(f"{shard}: limited pilot shard cannot be merged")

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    counts = summary.get("counts") or {}
    if counts.get("target_files") != expected_target_files:
        raise ValueError(f"{shard}: target-file coverage mismatch")
    if counts.get("revision_clusters") != expected_revision_clusters:
        raise ValueError(f"{shard}: revision-cluster coverage mismatch")
    if summary.get("rows_sha256") != sha256_file(rows_path):
        raise ValueError(f"{shard}: sample rows SHA mismatch")

    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if complete.get("summary_sha256") != sha256_file(summary_path):
        raise ValueError(f"{shard}: summary SHA mismatch")
    if complete.get("rows_sha256") != summary.get("rows_sha256"):
        raise ValueError(f"{shard}: complete/summary rows SHA mismatch")
    if complete.get("target_files") != expected_target_files:
        raise ValueError(f"{shard}: complete target-file coverage mismatch")
    return run


def merge(
    *,
    shard_root: Path,
    shard_count: int,
    plan_path: Path,
    output_dir: Path,
    verify_graph_bytes: bool,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if shard_count < 1:
        raise ValueError("shard_count must be >= 1")

    plan_sha = sha256_file(plan_path)
    (
        expected_binding,
        expected_target_counts,
        expected_revision_counts,
        total_revision_clusters,
    ) = expected_plan_coverage(plan_path, shard_count)

    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    canonical_policy: dict[str, Any] | None = None
    shard_summary_shas: list[str] = []

    for shard_index in range(shard_count):
        shard = shard_root / f"shard-{shard_index}-of-{shard_count}"
        run = validate_shard_identity(
            shard,
            plan_sha256=plan_sha,
            shard_count=shard_count,
            shard_index=shard_index,
            expected_target_files=expected_target_counts.get(shard_index, 0),
            expected_revision_clusters=expected_revision_counts.get(
                shard_index, 0
            ),
        )
        policy = {
            "inputs": run.get("inputs"),
            "execution": run.get("execution"),
            "producer_sources": run.get("producer_sources"),
        }
        if canonical_policy is None:
            canonical_policy = policy
        elif policy != canonical_policy:
            raise ValueError(f"{shard}: semantic execution policy mismatch")
        shard_summary_shas.append(sha256_file(shard / "summary.json"))

        for row in iter_jsonl(shard / "sample_results.jsonl"):
            sample_id = row.get("sample_id")
            target_file_id = row.get("target_file_id")
            revision_cluster_id = row.get("revision_cluster_id")
            if not isinstance(sample_id, str) or not sample_id:
                raise ValueError(f"{shard}: result lacks sample_id")
            if not isinstance(target_file_id, str) or not target_file_id:
                raise ValueError(f"{shard}: result lacks target_file_id")
            if not isinstance(revision_cluster_id, str) or not revision_cluster_id:
                raise ValueError(f"{shard}: result lacks revision_cluster_id")
            expected = expected_binding.get(sample_id)
            if expected is None:
                raise ValueError(f"unexpected merged sample: {sample_id}")
            if expected != (target_file_id, revision_cluster_id):
                raise ValueError(f"{sample_id}: target-file provenance mismatch")
            if sample_id in seen:
                raise ValueError(f"duplicate merged sample: {sample_id}")
            seen.add(sample_id)

            merged = dict(row)
            graph_path = merged.pop("graph_path", None)
            graph_sha = merged.get("graph_sha256")
            if graph_path is not None:
                if not isinstance(graph_path, str) or not isinstance(graph_sha, str):
                    raise ValueError(f"{sample_id}: invalid graph reference")
                graph_file = (
                    shard
                    / "target_files"
                    / target_file_id
                    / graph_path
                )
                if not graph_file.is_file():
                    raise FileNotFoundError(graph_file)
                if verify_graph_bytes and sha256_file(graph_file) != graph_sha:
                    raise ValueError(f"{sample_id}: graph SHA mismatch")
                merged["graph_locator"] = {
                    "shard_index": shard_index,
                    "target_file_id": target_file_id,
                    "relative_path": graph_path,
                    "sha256": graph_sha,
                }
            else:
                if graph_sha is not None:
                    raise ValueError(f"{sample_id}: graph SHA without graph path")
                merged["graph_locator"] = None
            rows.append(merged)

    expected_samples = set(expected_binding)
    if seen != expected_samples:
        missing = sorted(expected_samples - seen)
        extra = sorted(seen - expected_samples)
        raise ValueError(
            f"merged sample union mismatch: missing={missing[:5]} extra={extra[:5]}"
        )

    rows.sort(key=lambda row: row["sample_id"])
    output_dir.mkdir(parents=True)
    rows_path = output_dir / "sample_results.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    statuses = Counter(row.get("terminal_status") for row in rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "complete_shard_set_required": True,
            "exact_plan_sample_union_required": True,
            "exact_target_file_provenance_required": True,
            "limited_pilot_shards_forbidden": True,
            "semantic_execution_policy_must_match": True,
            "worker_count_is_operational_only": True,
            "one_exact_target_file_per_cpg": True,
            "graphs_remain_in_immutable_shards": True,
            "graph_locator_carries_expected_sha256": True,
            "graph_bytes_verified_during_merge": verify_graph_bytes,
        },
        "counts": {
            "shards": shard_count,
            "revision_clusters": total_revision_clusters,
            "target_files": sum(expected_target_counts.values()),
            "samples": count,
            "graph_ready_samples": statuses.get("graph_ready", 0),
            "terminal_status_samples": dict(sorted(statuses.items())),
        },
        "inputs": {
            "plan_sha256": plan_sha,
            "shard_summary_sha256": shard_summary_shas,
        },
        "producer_sources": {
            "merger_sha256": sha256_file(Path(__file__)),
        },
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "artifact": ARTIFACT,
                "revision_clusters": total_revision_clusters,
                "target_files": sum(expected_target_counts.values()),
                "samples": count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shard-root", type=Path, required=True)
    parser.add_argument("--shard-count", type=int, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--verify-graph-bytes", action="store_true")
    args = parser.parse_args()
    merge(
        shard_root=args.shard_root.resolve(),
        shard_count=args.shard_count,
        plan_path=args.plan.resolve(),
        output_dir=args.output_dir.resolve(),
        verify_graph_bytes=args.verify_graph_bytes,
    )


if __name__ == "__main__":
    main()
