from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Any

try:
    from pipeline.joern.run_parse_method import compact_json_bytes, pretty_json_bytes
    from pipeline.macro.artifact_io import sha256_file
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.joern.run_parse_method import compact_json_bytes, pretty_json_bytes
    from pipeline.macro.artifact_io import sha256_file

PLANNER = {"name": "parse_method_delta_planner", "version": 2}
UPDATE_ARTIFACT = {"name": "parser_input_update_deriver", "version": 1}


def iter_jsonl(path: Path):
    with path.open() as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def load_summary(directory: Path) -> dict[str, Any]:
    return json.loads((directory / "summary.json").read_text())

    
def attempt_signature(attempt: dict[str, Any]) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    return (
        attempt["language"],
        tuple(sorted(attempt.get("frontend_defines", []))),
        tuple(sorted(attempt.get("blocked_frontend_defines", []))),
    )


def parser_configurations(
    row: dict[str, Any],
) -> tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...]:
    return tuple(sorted(attempt_signature(attempt) for attempt in row.get("parse_attempts", [])))


def configuration_document(
    signature: tuple[str, tuple[str, ...], tuple[str, ...]]
) -> dict[str, Any]:
    language, defines, blocked = signature
    return {
        "language": language,
        "frontend_defines": list(defines),
        "blocked_frontend_defines": list(blocked),
    }


def planned_parser_row(
    updated_row: dict[str, Any],
    new_signatures: set[tuple[str, tuple[str, ...], tuple[str, ...]]],
) -> dict[str, Any]:
    result = dict(updated_row)
    attempts = [
        dict(attempt)
        for attempt in updated_row.get("parse_attempts", [])
        if attempt_signature(attempt) in new_signatures
    ]
    if not attempts:
        raise ValueError(f"planned view lacks matching new attempts: {updated_row['view_id']}")
    result["parse_attempts"] = attempts
    return result


def build_plan(
    baseline_results: Path,
    baseline_parser_inputs: Path,
    parser_input_updates: Path,
    output_dir: Path,
) -> None:
    baseline_summary = load_summary(baseline_results)
    base_parser_summary = load_summary(baseline_parser_inputs)
    update_summary = load_summary(parser_input_updates)
    dataset = baseline_summary.get("dataset")
    if base_parser_summary.get("dataset") != dataset or update_summary.get("dataset") != dataset:
        raise ValueError("dataset mismatch across baseline/parser-input artifacts")
    if baseline_summary.get("scope", {}).get("exhaustive_non_hard_frontends") is not True:
        raise ValueError("delta planning requires exhaustive non-hard frontend baseline")
    if update_summary.get("artifact") != UPDATE_ARTIFACT:
        raise ValueError("requires parser_input_update_deriver/v1")

    base_summary_sha = sha256_file(baseline_parser_inputs / "summary.json")
    base_views_sha = sha256_file(baseline_parser_inputs / "parser_input_views.jsonl")
    baseline_inputs = baseline_summary.get("inputs", {})
    if baseline_inputs.get("parser_input_summary_sha256") != base_summary_sha:
        raise ValueError("baseline parser-input summary hash mismatch")
    if baseline_inputs.get("parser_input_views_sha256") != base_views_sha:
        raise ValueError("baseline parser-input views hash mismatch")

    update_inputs = update_summary.get("inputs", {})
    if update_inputs.get("parent_parser_input_summary_sha256") != base_summary_sha:
        raise ValueError("parser-input update parent summary hash mismatch")
    if update_inputs.get("parent_parser_input_views_sha256") != base_views_sha:
        raise ValueError("parser-input update parent views hash mismatch")
    base_rows = {
        row["view_id"]: row
        for row in iter_jsonl(baseline_parser_inputs / "parser_input_views.jsonl")
    }
    update_rows = {
        row["view_id"]: row
        for row in iter_jsonl(parser_input_updates / "parser_input_updates.jsonl")
    }
    if len(update_rows) != update_summary.get("counts", {}).get("updated_views"):
        raise ValueError("parser-input update row count mismatch")
    unknown = sorted(set(update_rows) - set(base_rows))
    if unknown:
        raise ValueError(f"parser-input updates contain unknown views: {unknown}")

    failed_samples: dict[str, list[str]] = {}
    for row in iter_jsonl(baseline_results / "sample_parse_method_results.jsonl"):
        if row.get("terminal_status") != "target_method_resolved":
            failed_samples.setdefault(row["view_id"], []).append(row["sample_id"])

    plan_rows: list[dict[str, Any]] = []
    executable_rows: list[dict[str, Any]] = []
    for view_id in sorted(set(failed_samples) & set(update_rows)):
        before = parser_configurations(base_rows[view_id])
        after = parser_configurations(update_rows[view_id])
        new_signatures = set(after) - set(before)
        if not new_signatures:
            continue
        plan_rows.append({
            "view_id": view_id,
            "unresolved_sample_ids": sorted(failed_samples[view_id]),
            "baseline_configurations": [configuration_document(item) for item in before],
            "updated_configurations": [configuration_document(item) for item in after],
            "new_configurations": [
                configuration_document(item) for item in sorted(new_signatures)
            ],
            "reason": "unresolved_target_and_new_parser_configuration",
        })
        executable_rows.append(planned_parser_row(update_rows[view_id], new_signatures))
    if output_dir.exists():
        raise FileExistsError(output_dir)
    staging = output_dir.with_name(output_dir.name + ".tmp")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    ids_payload = "".join(f"{row['view_id']}\n" for row in plan_rows).encode()
    (staging / "view_ids.txt").write_bytes(ids_payload)

    plan_digest = hashlib.sha256()
    with (staging / "delta_plan.jsonl").open("wb") as handle:
        for row in plan_rows:
            payload = compact_json_bytes(row)
            handle.write(payload)
            plan_digest.update(payload)
        handle.flush()
        os.fsync(handle.fileno())

    parser_digest = hashlib.sha256()
    with (staging / "parser_input_views.jsonl").open("wb") as handle:
        for row in executable_rows:
            payload = compact_json_bytes(row)
            handle.write(payload)
            parser_digest.update(payload)
        handle.flush()
        os.fsync(handle.fileno())
    summary = {
        "schema_version": 1,
        "artifact": PLANNER,
        "dataset": dataset,
        "scope": {
            "selection_rule": "baseline_unresolved_views_with_new_parser_configuration",
            "planner_is_remediation_agnostic": True,
            "parser_input_rows_are_exact_delta_execution_subset": True,
        },
        "inputs": {
            "baseline_results_sha256": sha256_file(
                baseline_results / "sample_parse_method_results.jsonl"
            ),
            "baseline_summary_sha256": sha256_file(baseline_results / "summary.json"),
            "baseline_parser_input_views_sha256": base_views_sha,
            "baseline_parser_input_summary_sha256": base_summary_sha,
            "parser_input_updates_sha256": sha256_file(
                parser_input_updates / "parser_input_updates.jsonl"
            ),
            "parser_input_update_summary_sha256": sha256_file(
                parser_input_updates / "summary.json"
            ),
        },
        "counts": {
            "baseline_problematic_views": len(failed_samples),
            "updated_views": len(update_rows),
            "delta_views": len(plan_rows),
            "delta_unresolved_samples": sum(
                len(row["unresolved_sample_ids"]) for row in plan_rows
            ),
        },
        "artifacts": {
            "view_ids.txt": {
                "rows": len(plan_rows),
                "sha256": hashlib.sha256(ids_payload).hexdigest(),
            },
            "delta_plan.jsonl": {
                "rows": len(plan_rows),
                "sha256": plan_digest.hexdigest(),
            },
            "parser_input_views.jsonl": {
                "rows": len(executable_rows),
                "sha256": parser_digest.hexdigest(),
            },
        },
    }
    summary_bytes = pretty_json_bytes(summary)
    (staging / "summary.json").write_bytes(summary_bytes)
    complete = {
        "schema_version": 1,
        "artifact": PLANNER,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "view_ids_sha256": hashlib.sha256(ids_payload).hexdigest(),
        "delta_plan_sha256": plan_digest.hexdigest(),
        "parser_input_views_sha256": parser_digest.hexdigest(),
    }
    (staging / "_COMPLETE.json").write_bytes(pretty_json_bytes(complete))
    os.replace(staging, output_dir)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline-results", type=Path, required=True)
    parser.add_argument("--baseline-parser-inputs", type=Path, required=True)
    parser.add_argument("--parser-input-updates", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    build_plan(
        args.baseline_results.resolve(),
        args.baseline_parser_inputs.resolve(),
        args.parser_input_updates.resolve(),
        args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
