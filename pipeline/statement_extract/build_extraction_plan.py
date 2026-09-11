from __future__ import annotations

import argparse
import hashlib
import os
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl

BUILDER = {"name": "statement_extraction_plan_builder", "version": 1}
SCHEMA_VERSION = 1


def unique_rows(path: Path, key: str) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(path):
        value = row.get(key)
        if not isinstance(value, str):
            raise ValueError(f"{path}: row lacks string {key}")
        if value in rows:
            raise ValueError(f"{path}: duplicate {key}={value}")
        rows[value] = row
    return rows


def effective_parser_rows(
    base_rows: dict[str, dict[str, Any]],
    update_rows: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    unknown = sorted(set(update_rows) - set(base_rows))
    if unknown:
        raise ValueError(f"parser input updates reference unknown views: {unknown[:5]}")
    merged = dict(base_rows)
    merged.update(update_rows)
    return merged


def selected_attempt(parser_row: dict[str, Any], language: str) -> dict[str, Any]:
    matches = [
        attempt for attempt in parser_row.get("parse_attempts", [])
        if attempt.get("language") == language
    ]
    if len(matches) != 1:
        raise ValueError(
            f"view {parser_row.get('view_id')} has {len(matches)} parse attempts for {language}"
        )
    return matches[0]


def eligible_sample_row(
    method_row: dict[str, Any],
    parser_row: dict[str, Any],
    context: dict[str, Any],
) -> dict[str, Any]:
    method = method_row.get("method")
    if not isinstance(method, dict):
        raise ValueError(f"resolved sample {method_row['sample_id']} lacks method metadata")
    language = method_row.get("selected_frontend")
    if language not in {"c", "cpp"}:
        raise ValueError(f"resolved sample {method_row['sample_id']} lacks selected frontend")
    attempt = selected_attempt(parser_row, language)
    selected_chunk_id = method_row.get("selected_chunk_id")
    producer_artifact = method_row.get("producer_artifact")
    if not isinstance(selected_chunk_id, str) or not selected_chunk_id:
        raise ValueError(f"resolved sample {method_row['sample_id']} lacks selected chunk provenance")
    if not isinstance(producer_artifact, str) or not producer_artifact:
        raise ValueError(f"resolved sample {method_row['sample_id']} lacks producer artifact provenance")
    return {
        "schema_version": SCHEMA_VERSION,
        "sample_id": method_row["sample_id"],
        "view_id": method_row["view_id"],
        "label": context["label"],
        "orig_split": context["orig_split"],
        "source_mode": parser_row["source_mode"],
        "source_unit_id": parser_row["source_unit_id"],
        "emitted_source": parser_row["emitted_source"],
        "cpg": {
            "producer_artifact": producer_artifact,
            "chunk_id": selected_chunk_id,
        },
        "parser": {
            "language": language,
            "scratch_filename": attempt["scratch_filename"],
            "frontend_defines": attempt.get("frontend_defines", []),
            "blocked_frontend_defines": attempt.get("blocked_frontend_defines", []),
        },
        "method": {
            "name": method["name"],
            "full_name": method["full_name"],
            "filename": method["filename"],
            "line_start": method["line_start"],
            "line_end": method["line_end"],
        },
    }


def exclusion_row(
    sample_id: str,
    context: dict[str, Any],
    reason: str,
    method_row: dict[str, Any] | None = None,
) -> dict[str, Any]:
    row = {
        "schema_version": SCHEMA_VERSION,
        "sample_id": sample_id,
        "label": context["label"],
        "orig_split": context["orig_split"],
        "source_mode": context["source_mode"],
        "reason": reason,
    }
    if method_row is not None:
        row["view_id"] = method_row["view_id"]
        row["terminal_status"] = method_row["terminal_status"]
    return row


def build_rows(
    contexts: dict[str, dict[str, Any]],
    method_rows: dict[str, dict[str, Any]],
    parser_rows: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    unknown_methods = sorted(set(method_rows) - set(contexts))
    if unknown_methods:
        raise ValueError(f"method results reference unknown samples: {unknown_methods[:5]}")
    eligible_samples: list[dict[str, Any]] = []
    exclusions: list[dict[str, Any]] = []
    for sample_id in sorted(contexts):
        context = contexts[sample_id]
        method_row = method_rows.get(sample_id)
        if method_row is None:
            exclusions.append(exclusion_row(sample_id, context, "not_selected_for_method_recovery"))
            continue
        status = method_row.get("terminal_status")
        if status != "target_method_resolved":
            exclusions.append(exclusion_row(sample_id, context, str(status), method_row))
            continue
        view_id = method_row["view_id"]
        parser_row = parser_rows.get(view_id)
        if parser_row is None:
            raise ValueError(f"resolved sample {sample_id} references missing parser view {view_id}")
        if sample_id not in parser_row.get("selected_sample_ids", []):
            raise ValueError(f"resolved sample {sample_id} absent from parser view {view_id}")
        eligible_samples.append(eligible_sample_row(method_row, parser_row, context))
    return eligible_samples, exclusions


def build_artifact(
    *,
    source_context: Path,
    method_results: Path,
    parser_inputs_base: Path,
    parser_input_updates: Path | None,
    output_dir: Path,
) -> None:
    contexts = unique_rows(source_context, "id")
    methods = unique_rows(method_results, "sample_id")
    base = unique_rows(parser_inputs_base, "view_id")
    updates = unique_rows(parser_input_updates, "view_id") if parser_input_updates else {}
    parser_rows = effective_parser_rows(base, updates)
    eligible_samples, exclusions = build_rows(contexts, methods, parser_rows)

    if output_dir.exists():
        raise FileExistsError(output_dir)
    staging = output_dir.with_name(output_dir.name + ".tmp")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    eligible_samples_path = staging / "eligible_samples.jsonl"
    exclusions_path = staging / "exclusions.jsonl"
    eligible_count, eligible_samples_sha = write_jsonl(eligible_samples_path, eligible_samples)
    exclusion_count, exclusions_sha = write_jsonl(exclusions_path, exclusions)

    exclusion_reasons = Counter(row["reason"] for row in exclusions)
    eligible_by_split_label = Counter((row["orig_split"], row["label"]) for row in eligible_samples)
    exclusions_by_split_label = Counter((row["orig_split"], row["label"]) for row in exclusions)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": BUILDER,
        "dataset": "primevul",
        "inputs": {
            "source_context_sha256": sha256_file(source_context),
            "method_results_sha256": sha256_file(method_results),
            "parser_inputs_base_sha256": sha256_file(parser_inputs_base),
            "parser_input_updates_sha256": sha256_file(parser_input_updates) if parser_input_updates else None,
        },
        "counts": {
            "canonical_samples": len(contexts),
            "method_result_samples": len(methods),
            "eligible_samples": eligible_count,
            "exclusions": len(exclusions),
            "exclusion_reason": dict(sorted(exclusion_reasons.items())),
            "eligible_by_split_label": {
                f"{split}:{label}": count
                for (split, label), count in sorted(eligible_by_split_label.items())
            },
            "exclusions_by_split_label": {
                f"{split}:{label}": count
                for (split, label), count in sorted(exclusions_by_split_label.items())
            },
        },
        "artifacts": {
            "eligible_samples.jsonl": {"rows": eligible_count, "sha256": eligible_samples_sha},
            "exclusions.jsonl": {"rows": exclusion_count, "sha256": exclusions_sha},
        },
    }
    summary_bytes = pretty_json_bytes(summary)
    (staging / "summary.json").write_bytes(summary_bytes)
    complete = {
        "schema_version": SCHEMA_VERSION,
        "artifact": BUILDER,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "eligible_samples_sha256": eligible_samples_sha,
        "exclusions_sha256": exclusions_sha,
    }
    (staging / "_COMPLETE.json").write_bytes(pretty_json_bytes(complete))
    os.replace(staging, output_dir)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-context", type=Path, required=True)
    parser.add_argument("--method-results", type=Path, required=True)
    parser.add_argument("--parser-inputs-base", type=Path, required=True)
    parser.add_argument("--parser-input-updates", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    build_artifact(
        source_context=args.source_context.resolve(),
        method_results=args.method_results.resolve(),
        parser_inputs_base=args.parser_inputs_base.resolve(),
        parser_input_updates=args.parser_input_updates.resolve() if args.parser_input_updates else None,
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
