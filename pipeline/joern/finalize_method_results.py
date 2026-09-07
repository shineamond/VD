from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from pipeline.joern.run_parse_method import RECOVERY_POLICY, compact_json_bytes, pretty_json_bytes
    from pipeline.macro.artifact_io import sha256_file
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.joern.run_parse_method import RECOVERY_POLICY, compact_json_bytes, pretty_json_bytes
    from pipeline.macro.artifact_io import sha256_file

FINALIZER = {"name": "method_results_finalizer", "version": 1}


def iter_jsonl(path: Path):
    with path.open() as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def load_artifact(directory: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    summary = json.loads((directory / "summary.json").read_text())
    rows = list(iter_jsonl(directory / "sample_parse_method_results.jsonl"))
    return rows, summary


def merge_results(
    baseline_rows: list[dict[str, Any]],
    delta_sets: list[list[dict[str, Any]]],
) -> tuple[list[dict[str, Any]], Counter[str]]:
    current = {(row["view_id"], row["sample_id"]): row for row in baseline_rows}
    if len(current) != len(baseline_rows):
        raise ValueError("duplicate sample key in baseline")
    stats: Counter[str] = Counter()
    for delta_rows in delta_sets:
        seen: set[tuple[str, str]] = set()
        for row in delta_rows:
            key = (row["view_id"], row["sample_id"])
            if key in seen:
                raise ValueError("duplicate sample key in delta")
            seen.add(key)
            prior = current.get(key)
            if prior is None:
                raise ValueError(f"delta sample absent from baseline: {key}")
            if prior.get("terminal_status") == "target_method_resolved":
                stats["resolved_rows_preserved"] += 1
                continue
            current[key] = row
            stats["incomplete_rows_replaced"] += 1
    return list(current.values()), stats


def build_artifact(baseline_dir: Path, delta_dirs: list[Path], output_dir: Path) -> None:
    baseline_rows, baseline_summary = load_artifact(baseline_dir)
    dataset = baseline_summary.get("dataset")
    if baseline_summary.get("recovery_policy") != RECOVERY_POLICY:
        raise ValueError("baseline recovery policy differs from current recovery policy")

    delta_sets: list[list[dict[str, Any]]] = []
    delta_inputs: list[dict[str, str]] = []
    for delta_dir in delta_dirs:
        rows, summary = load_artifact(delta_dir)
        if summary.get("dataset") != dataset:
            raise ValueError("delta dataset differs from baseline")
        if summary.get("recovery_policy") != RECOVERY_POLICY:
            raise ValueError("delta recovery policy differs from baseline")
        delta_sets.append(rows)
        delta_inputs.append({
            "summary_sha256": sha256_file(delta_dir / "summary.json"),
            "results_sha256": sha256_file(delta_dir / "sample_parse_method_results.jsonl"),
        })

    merged, merge_stats = merge_results(baseline_rows, delta_sets)
    if output_dir.exists():
        raise FileExistsError(output_dir)
    staging = output_dir.with_name(output_dir.name + ".tmp")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    digest = hashlib.sha256()
    terminal: Counter[str] = Counter()
    with (staging / "sample_parse_method_results.jsonl").open("wb") as handle:
        for row in sorted(merged, key=lambda item: (item["view_id"], item["sample_id"])):
            payload = compact_json_bytes(row)
            handle.write(payload)
            digest.update(payload)
            terminal[row["terminal_status"]] += 1
        handle.flush()
        os.fsync(handle.fileno())

    summary = {
        "schema_version": 1,
        "artifact": FINALIZER,
        "dataset": dataset,
        "recovery_policy": RECOVERY_POLICY,
        "scope": {
            "merge_rule": "resolved_result_is_monotonic_within_recovery_policy; later_delta_replaces_only_incomplete_result",
            "delta_count": len(delta_dirs),
        },
        "inputs": {
            "baseline_summary_sha256": sha256_file(baseline_dir / "summary.json"),
            "baseline_results_sha256": sha256_file(baseline_dir / "sample_parse_method_results.jsonl"),
            "deltas": delta_inputs,
        },
        "counts": {
            "samples": len(merged),
            "terminal_status": dict(sorted(terminal.items())),
            **dict(sorted(merge_stats.items())),
        },
        "artifacts": {
            "sample_parse_method_results.jsonl": {
                "rows": len(merged),
                "sha256": digest.hexdigest(),
            }
        },
    }
    summary_bytes = pretty_json_bytes(summary)
    (staging / "summary.json").write_bytes(summary_bytes)
    complete = {
        "schema_version": 1,
        "artifact": FINALIZER,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "results_sha256": digest.hexdigest(),
    }
    (staging / "_COMPLETE.json").write_bytes(pretty_json_bytes(complete))
    os.replace(staging, output_dir)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline-results", type=Path, required=True)
    parser.add_argument("--delta-results", type=Path, action="append", default=[])
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    build_artifact(
        args.baseline_results.resolve(),
        [path.resolve() for path in args.delta_results],
        args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
