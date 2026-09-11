from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import compact_json_bytes, iter_jsonl, pretty_json_bytes, sha256_file
    from pipeline.joern.method_recovery import RECOVERY_POLICY
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import compact_json_bytes, iter_jsonl, pretty_json_bytes, sha256_file
    from pipeline.joern.method_recovery import RECOVERY_POLICY

FINALIZER = {"name": "method_results_finalizer", "version": 2}
SCHEMA_VERSION = 2
PRODUCER_ID_RE = re.compile(r"^[a-z][a-z0-9_]*$")



def load_artifact(directory: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    summary = json.loads((directory / "summary.json").read_text())
    rows = list(iter_jsonl(directory / "sample_parse_method_results.jsonl"))
    return rows, summary


def tag_rows(rows: list[dict[str, Any]], producer_artifact: str) -> list[dict[str, Any]]:
    return [{**row, "producer_artifact": producer_artifact} for row in rows]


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


def validate_delta_artifacts(delta_artifacts: list[tuple[str, Path]]) -> None:
    names = [name for name, _ in delta_artifacts]
    if len(names) != len(set(names)):
        raise ValueError("duplicate delta producer artifact ID")
    for name in names:
        if name == "baseline" or PRODUCER_ID_RE.fullmatch(name) is None:
            raise ValueError(f"invalid delta producer artifact ID: {name!r}")


def build_artifact(
    baseline_dir: Path,
    delta_artifacts: list[tuple[str, Path]],
    output_dir: Path,
) -> None:
    validate_delta_artifacts(delta_artifacts)
    baseline_rows, baseline_summary = load_artifact(baseline_dir)
    baseline_rows = tag_rows(baseline_rows, "baseline")
    dataset = baseline_summary.get("dataset")
    if baseline_summary.get("recovery_policy") != RECOVERY_POLICY:
        raise ValueError("baseline recovery policy differs from current recovery policy")

    delta_sets: list[list[dict[str, Any]]] = []
    delta_inputs: list[dict[str, str]] = []
    for producer_artifact, delta_dir in delta_artifacts:
        rows, summary = load_artifact(delta_dir)
        rows = tag_rows(rows, producer_artifact)
        if summary.get("dataset") != dataset:
            raise ValueError("delta dataset differs from baseline")
        if summary.get("recovery_policy") != RECOVERY_POLICY:
            raise ValueError("delta recovery policy differs from baseline")
        delta_sets.append(rows)
        delta_inputs.append({
            "producer_artifact": producer_artifact,
            "summary_sha256": sha256_file(delta_dir / "summary.json"),
            "results_sha256": sha256_file(delta_dir / "sample_parse_method_results.jsonl"),
            "cpg_index_sha256": sha256_file(delta_dir / "cpg_index.jsonl"),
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
        "schema_version": SCHEMA_VERSION,
        "artifact": FINALIZER,
        "dataset": dataset,
        "recovery_policy": RECOVERY_POLICY,
        "scope": {
            "merge_rule": "resolved_result_is_monotonic_within_recovery_policy; later_delta_replaces_only_incomplete_result",
            "delta_count": len(delta_artifacts),
        },
        "inputs": {
            "baseline_summary_sha256": sha256_file(baseline_dir / "summary.json"),
            "baseline_results_sha256": sha256_file(baseline_dir / "sample_parse_method_results.jsonl"),
            "baseline_cpg_index_sha256": sha256_file(baseline_dir / "cpg_index.jsonl"),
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
        "schema_version": SCHEMA_VERSION,
        "artifact": FINALIZER,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "results_sha256": digest.hexdigest(),
    }
    (staging / "_COMPLETE.json").write_bytes(pretty_json_bytes(complete))
    os.replace(staging, output_dir)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline-results", type=Path, required=True)
    parser.add_argument(
        "--delta-results",
        action="append",
        default=[],
        metavar="PRODUCER_ID=PATH",
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args()


def parse_delta_argument(value: str) -> tuple[str, Path]:
    producer_artifact, separator, raw_path = value.partition("=")
    if not separator or not raw_path:
        raise ValueError(
            "--delta-results must be PRODUCER_ID=PATH, "
            f"got {value!r}"
        )
    validate_delta_artifacts([(producer_artifact, Path(raw_path))])
    return producer_artifact, Path(raw_path).resolve()


def main() -> None:
    args = parse_args()
    build_artifact(
        args.baseline_results.resolve(),
        [parse_delta_argument(value) for value in args.delta_results],
        args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
