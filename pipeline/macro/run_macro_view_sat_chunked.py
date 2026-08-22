from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ARTIFACTS = (
    "sat_macro_views.jsonl",
    "sat_sample_view_assignments.jsonl",
    "v1_sat_divergences.jsonl",
)




try:
    from pipeline.macro.artifact_io import iter_jsonl
except ModuleNotFoundError:  # direct script execution from pipeline/macro
    from artifact_io import iter_jsonl

def partition_plan_info(presence_path: Path, assignments_path: Path) -> tuple[int, int]:
    sample_meta = {}
    for row in iter_jsonl(presence_path):
        sample_meta[row["sample_id"]] = (
            (row["source_unit_id"], row["repository_scope"]),
            row.get("constraint_status") != "unconstrained",
        )
    partitions = set()
    constrained_partitions = set()
    for row in iter_jsonl(assignments_path):
        if row.get("selected_view_id") is not None:
            key, constrained = sample_meta[row["sample_id"]]
            partitions.add(key)
            if constrained:
                constrained_partitions.add(key)
    ordered = sorted(partitions)
    index_by_key = {key: index for index, key in enumerate(ordered, 1)}
    last_constrained = max((index_by_key[key] for key in constrained_partitions), default=0)
    return len(ordered), last_constrained


def artifact_meta(path: Path) -> dict[str, object]:
    digest = hashlib.sha256()
    rows = 0
    with path.open("rb") as handle:
        for line in handle:
            digest.update(line)
            rows += 1
    return {"rows": rows, "sha256": digest.hexdigest()}


def concatenate(paths: list[Path], output: Path) -> dict[str, object]:
    digest = hashlib.sha256()
    rows = 0
    tmp = output.with_name(output.name + ".tmp")
    with tmp.open("wb") as dst:
        for path in paths:
            with path.open("rb") as src:
                for line in src:
                    dst.write(line)
                    digest.update(line)
                    rows += 1
    tmp.replace(output)
    return {"rows": rows, "sha256": digest.hexdigest()}


def _completed_chunk_records(chunks_root: Path):
    records = []
    for path in sorted(chunks_root.glob("chunk_*_*_*")):
        parts = path.name.split("_")
        try:
            start, end = int(parts[-2]), int(parts[-1])
        except (ValueError, IndexError):
            continue
        required = [path / "summary.json", *(path / name for name in ARTIFACTS)]
        if not all(item.exists() for item in required):
            shutil.rmtree(path)
            continue
        records.append((start, end, path, json.loads((path / "summary.json").read_text())))
    records.sort(key=lambda row: row[0])
    expected = 1
    for start, end, _, _ in records:
        if start != expected:
            raise ValueError(f"resume chunks are not contiguous: expected {expected}, found {start}")
        expected = end + 1
    return records, expected


def run(args) -> dict[str, object]:
    args.output_dir.mkdir(parents=True, exist_ok=True)
    chunks_root = args.output_dir / ".chunks"
    if args.resume:
        chunks_root.mkdir(exist_ok=True)
        chunk_records, start = _completed_chunk_records(chunks_root)
    else:
        if chunks_root.exists():
            shutil.rmtree(chunks_root)
        chunks_root.mkdir()
        chunk_records, start = [], 1

    total_partitions, last_constrained_partition = partition_plan_info(
        args.presence_conditions, args.baseline_assignments
    )
    if start > total_partitions + 1:
        raise ValueError("resume chunks extend beyond selected partition count")

    new_ranges = []
    while start <= last_constrained_partition:
        end = min(start + args.chunk_size - 1, last_constrained_partition)
        new_ranges.append((start, end))
        start = end + 1
    if start <= total_partitions:
        new_ranges.append((start, total_partitions))

    next_index = len(chunk_records)
    for offset, (start, end) in enumerate(new_ranges):
        index = next_index + offset
        chunk_dir = chunks_root / f"chunk_{index:04d}_{start}_{end}"
        cmd = [
            sys.executable, str(args.selector),
            "--presence-conditions", str(args.presence_conditions),
            "--presence-summary", str(args.presence_summary),
            "--baseline-views", str(args.baseline_views),
            "--baseline-assignments", str(args.baseline_assignments),
            "--baseline-summary", str(args.baseline_summary),
            "--output-dir", str(chunk_dir),
            "--partition-start", str(start),
            "--partition-end", str(end),
            "--allow-partial",
        ]
        is_final = end == total_partitions
        if not is_final:
            cmd.append("--exclude-blocked")
        print(f"SAT_CHUNK start={start} end={end}", file=sys.stderr, flush=True)
        subprocess.run(cmd, check=True)
        summary = json.loads((chunk_dir / "summary.json").read_text())
        chunk_records.append((start, end, chunk_dir, summary))

    chunk_records.sort(key=lambda row: row[0])
    expected_start = 1
    for start, end, _, _ in chunk_records:
        if start != expected_start:
            raise ValueError(f"chunk coverage gap: expected {expected_start}, found {start}")
        expected_start = end + 1
    if expected_start != total_partitions + 1:
        raise ValueError(f"chunk coverage incomplete: ended at {expected_start - 1}, expected {total_partitions}")

    chunk_summaries = [record[3] for record in chunk_records]
    artifacts = {}
    for name in ARTIFACTS:
        artifacts[name] = concatenate(
            [record[2] / name for record in chunk_records],
            args.output_dir / name,
        )

    presence_summary = json.loads(args.presence_summary.read_text())
    expected_samples = presence_summary.get("counts", {}).get("samples", presence_summary.get("samples"))
    if expected_samples is None:
        raise ValueError("presence summary missing sample count")
    counts = {
        "samples": artifacts["sat_sample_view_assignments.jsonl"]["rows"],
        "sat_macro_views": artifacts["sat_macro_views.jsonl"]["rows"],
        "individually_unsat_target_presence_samples": sum(s["counts"]["individually_unsat_target_presence_samples"] for s in chunk_summaries),
        "baseline_view_split_by_sat": sum(s["counts"]["baseline_view_split_by_sat"] for s in chunk_summaries),
        "baseline_views_merged_by_sat": sum(s["counts"]["baseline_views_merged_by_sat"] for s in chunk_summaries),
        "modeled_condition_terms": sum(s["counts"]["modeled_condition_terms"] for s in chunk_summaries),
        "opaque_condition_terms": sum(s["counts"]["opaque_condition_terms"] for s in chunk_summaries),
        "divergences": artifacts["v1_sat_divergences.jsonl"]["rows"],
    }
    template = chunk_summaries[0]
    summary = {
        "schema_version": template["schema_version"],
        "selector": template["selector"],
        "dataset": template["dataset"],
        "scope": {
            **{k: v for k, v in template["scope"].items() if k != "partition_range"},
            "memory_strategy": f"partition-scoped streaming with process isolation; new constrained chunks <= {args.chunk_size} partitions",
            "partition_range": {"start": 1, "end": total_partitions, "include_blocked": True, "require_all": True},
        },
        "counts": counts,
        "count_invariants": {
            "all_samples_have_one_assignment": counts["samples"] == expected_samples,
            "output_views_streamed": True,
            "solver_models_not_exported_by_schema": True,
            "chunk_artifact_row_sums_match": all(
                artifacts[name]["rows"] == sum(s["artifacts"][name]["rows"] for s in chunk_summaries)
                for name in ARTIFACTS
            ),
            "chunk_partition_coverage_complete": expected_start == total_partitions + 1,
        },
        "artifacts": artifacts,
        "inputs": template["inputs"],
        "execution": {
            "chunk_size_partitions": args.chunk_size,
            "chunks": len(chunk_records),
            "resumed": args.resume,
            "source_unit_repository_scope_partitions_with_selected_samples": total_partitions,
            "last_partition_with_selected_constraint": last_constrained_partition,
        },
    }
    failed = [name for name, ok in summary["count_invariants"].items() if not ok]
    if failed:
        raise ValueError(f"chunked SAT selector invariants failed: {failed}")
    (args.output_dir / "summary.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")
    if not args.keep_chunks:
        shutil.rmtree(chunks_root)
    return summary


def parse_args():
    parser = argparse.ArgumentParser(description="Run SAT macro-view selector with process-isolated partition chunks")
    parser.add_argument("--selector", type=Path, default=Path(__file__).with_name("select_macro_view_sat.py"))
    parser.add_argument("--presence-conditions", type=Path, required=True)
    parser.add_argument("--presence-summary", type=Path, required=True)
    parser.add_argument("--baseline-views", type=Path, required=True)
    parser.add_argument("--baseline-assignments", type=Path, required=True)
    parser.add_argument("--baseline-summary", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--chunk-size", type=int, default=1000)
    parser.add_argument("--keep-chunks", action="store_true")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    if args.chunk_size < 1:
        parser.error("--chunk-size must be >= 1")
    return args


def main():
    summary = run(parse_args())
    print(json.dumps({**summary["counts"], "status": "PASS"}, sort_keys=True))


if __name__ == "__main__":
    main()
