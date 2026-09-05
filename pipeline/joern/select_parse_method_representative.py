from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Any

try:
    from pipeline.macro.artifact_io import iter_jsonl, sha256_file
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.macro.artifact_io import iter_jsonl, sha256_file

SELECTOR = {"name": "parse_method_representative_selector", "version": 1}

BUCKETS = (
    ("canonical_heuristic_cpp", "canonical_snippet", "heuristic", "cpp", "single"),
    ("canonical_unresolved", "canonical_snippet", "unresolved", None, "single"),
    ("full_hard_c_single", "full_file", "hard", "c", "single"),
    ("full_hard_c_multi", "full_file", "hard", "c", "multi"),
    ("full_hard_cpp_single", "full_file", "hard", "cpp", "single"),
    ("full_hard_cpp_multi", "full_file", "hard", "cpp", "multi"),
    ("full_heuristic_cpp_single", "full_file", "heuristic", "cpp", "single"),
    ("full_heuristic_cpp_multi", "full_file", "heuristic", "cpp", "multi"),
    ("full_unresolved_single", "full_file", "unresolved", None, "single"),
    ("full_unresolved_multi", "full_file", "unresolved", None, "multi"),
)


def multiplicity(row: dict[str, Any]) -> str:
    return "single" if row.get("selected_sample_count") == 1 else "multi"


def matches_bucket(row: dict[str, Any], bucket: tuple[str, str, str, str | None, str]) -> bool:
    _, source_mode, resolution, language, target_multiplicity = bucket
    frontend = row.get("frontend_resolution", {})
    return (
        row.get("terminal_status") == "parser_ready"
        and row.get("source_mode") == source_mode
        and frontend.get("resolution") == resolution
        and frontend.get("language") == language
        and multiplicity(row) == target_multiplicity
    )


def select_views(parser_manifest: Path) -> list[tuple[str, str]]:
    rows = list(iter_jsonl(parser_manifest))
    selected: list[tuple[str, str]] = []
    for bucket in BUCKETS:
        bucket_name = bucket[0]
        candidates = sorted(
            row["view_id"]
            for row in rows
            if matches_bucket(row, bucket)
        )
        if not candidates:
            raise ValueError(f"no parser-ready view for probe bucket {bucket_name}")
        selected.append((bucket_name, candidates[0]))
    return selected


def compact_json_bytes(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode("utf-8")


def pretty_json_bytes(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")




def dataset_from_summary(path: Path) -> str:
    summary = json.loads(path.read_text())
    dataset = summary.get("dataset")
    if not isinstance(dataset, str) or not dataset:
        raise ValueError(f"artifact summary lacks non-empty dataset identity: {path}")
    return dataset

def build_artifact(parser_inputs: Path, output_dir: Path) -> None:
    parser_summary = parser_inputs / "summary.json"
    dataset = dataset_from_summary(parser_summary)
    parser_manifest = parser_inputs / "parser_input_views.jsonl"
    selected = select_views(parser_manifest)
    view_ids = [view_id for _, view_id in selected]
    view_ids_bytes = ("\n".join(view_ids) + "\n").encode("utf-8")
    view_ids_sha = hashlib.sha256(view_ids_bytes).hexdigest()

    summary = {
        "artifact": SELECTOR,
        "dataset": dataset,
        "selection_rule": "lexicographically_smallest_view_id_per_bucket",
        "input": {
            "parser_input_summary_sha256": sha256_file(parser_summary),
            "parser_input_views_sha256": sha256_file(parser_manifest),
        },
        "buckets": [
            {"name": bucket_name, "view_id": view_id}
            for bucket_name, view_id in selected
        ],
        "artifacts": {
            "view_ids.txt": {"rows": len(view_ids), "sha256": view_ids_sha},
        },
    }
    summary_bytes = pretty_json_bytes(summary)
    complete = {
        "artifact": SELECTOR,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "view_ids_sha256": view_ids_sha,
    }

    if output_dir.exists():
        raise FileExistsError(output_dir)
    staging = output_dir.with_name(output_dir.name + ".tmp")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    (staging / "view_ids.txt").write_bytes(view_ids_bytes)
    (staging / "summary.json").write_bytes(summary_bytes)
    (staging / "_COMPLETE.json").write_bytes(pretty_json_bytes(complete))
    os.replace(staging, output_dir)


def compare_artifacts(expected_dir: Path, actual_dir: Path) -> None:
    for name in ("view_ids.txt", "summary.json", "_COMPLETE.json"):
        if (expected_dir / name).read_bytes() != (actual_dir / name).read_bytes():
            raise ValueError(f"shard selection differs for {name}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--parser-inputs", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    if not args.check:
        build_artifact(args.parser_inputs, args.output_dir)
        return

    check_dir = args.output_dir.with_name(args.output_dir.name + ".check")
    if check_dir.exists():
        shutil.rmtree(check_dir)
    build_artifact(args.parser_inputs, check_dir)
    try:
        compare_artifacts(args.output_dir, check_dir)
    finally:
        shutil.rmtree(check_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
