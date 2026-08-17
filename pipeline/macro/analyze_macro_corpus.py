#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

AUDIT_NAME = "macro_corpus_audit"
AUDIT_VERSION = 6
SCHEMA_VERSION = 6


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON at {path}:{line_number}: {exc}") from exc
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number}: expected object")
            yield value


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> tuple[int, str]:
    digest = hashlib.sha256()
    row_count = 0
    with path.open("wb") as handle:
        for row in rows:
            payload = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
            handle.write(payload)
            digest.update(payload)
            row_count += 1
    return row_count, digest.hexdigest()


def percentile(values: list[int], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    position = (len(ordered) - 1) * q
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def distribution_summary(values: list[int]) -> dict[str, int | float | None]:
    return {
        "count": len(values),
        "min": min(values) if values else None,
        "p50": percentile(values, 0.50),
        "p90": percentile(values, 0.90),
        "p99": percentile(values, 0.99),
        "max": max(values) if values else None,
    }


def branch_span(branch: dict[str, Any]) -> int:
    start = branch.get("body_start_line")
    end = branch.get("body_end_line")
    if not isinstance(start, int) or not isinstance(end, int) or end < start:
        return 0
    return end - start + 1


def normalized_replacement(value: str | None) -> str:
    if value is None:
        return "<empty>"
    return " ".join(value.split())


def new_symbol_state() -> dict[str, Any]:
    return {
        "condition_units": set(),
        "define_units": set(),
        "undef_units": set(),
        "all_units": set(),
        "repository_contexts": set(),
        "source_mode_units": defaultdict(set),
        "define_values": Counter(),
        "define_operations": 0,
        "undef_operations": 0,
        "function_like_defines": 0,
    }


def symbol_state_metrics(state: dict[str, Any]) -> dict[str, Any]:
    define_values = dict(sorted(state["define_values"].items()))
    total_define_operations = state["define_operations"]
    dominant_value = None
    dominant_ratio = None
    dominant_count = 0
    if total_define_operations:
        dominant_value, dominant_count = sorted(
            state["define_values"].items(),
            key=lambda item: (-item[1], item[0]),
        )[0]
        dominant_ratio = dominant_count / total_define_operations
    has_value_conflict = len(define_values) > 1
    has_define_undef_activity = bool(state["define_units"] and state["undef_units"])
    replacement_conflict_rate = None
    if total_define_operations:
        replacement_conflict_rate = 1 - (dominant_count / total_define_operations)
    define_undef_union = state["define_units"] | state["undef_units"]
    define_undef_overlap_rate = None
    if define_undef_union:
        define_undef_overlap_rate = len(
            state["define_units"] & state["undef_units"]
        ) / len(define_undef_union)
    return {
        "source_unit_support": len(state["all_units"]),
        "condition_source_unit_support": len(state["condition_units"]),
        "define_source_unit_support": len(state["define_units"]),
        "undef_source_unit_support": len(state["undef_units"]),
        "source_unit_support_by_mode": {
            mode: len(unit_ids)
            for mode, unit_ids in sorted(state["source_mode_units"].items())
        },
        "define_operations": total_define_operations,
        "undef_operations": state["undef_operations"],
        "function_like_define_operations": state["function_like_defines"],
        "define_values": define_values,
        "dominant_define_value": dominant_value,
        "dominant_define_value_ratio": dominant_ratio,
        "replacement_conflict_rate": replacement_conflict_rate,
        "define_undef_overlap_rate": define_undef_overlap_rate,
        "has_value_conflict": has_value_conflict,
        "has_define_undef_activity": has_define_undef_activity,
        "is_heterogeneous": has_value_conflict or has_define_undef_activity,
    }


def analyze(index_rows: list[dict[str, Any]]) -> tuple[
    dict[str, Any],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    source_unit_ids = [row["source_unit_id"] for row in index_rows]
    if len(source_unit_ids) != len(set(source_unit_ids)):
        raise ValueError("duplicate source_unit_id in macro index")

    by_mode: Counter[str] = Counter()
    by_repository_context: dict[str, Counter[str]] = defaultdict(Counter)
    structure_status: Counter[str] = Counter()
    structure_status_by_mode: dict[str, Counter[str]] = defaultdict(Counter)
    macro_fact_totals: Counter[str] = Counter()
    macro_facts_by_mode: dict[str, Counter[str]] = defaultdict(Counter)
    unit_features_by_mode: dict[str, Counter[str]] = defaultdict(Counter)
    condition_class_counts: Counter[str] = Counter()
    condition_feature_counts: Counter[str] = Counter()
    branch_spans: list[int] = []
    gate_depths: list[int] = []
    gates_per_unit: list[int] = []
    definitions_per_unit: list[int] = []
    units_with_gates = 0
    units_with_nested_gates = 0
    units_with_defines = 0
    units_with_undefs = 0

    symbol_support: dict[str, dict[str, Any]] = {}
    symbol_repository_support: dict[tuple[str, str], dict[str, Any]] = {}
    condition_rows: list[dict[str, Any]] = []
    unresolved_rows: list[dict[str, Any]] = []

    for row in index_rows:
        source_unit_id = row["source_unit_id"]
        repository_contexts = sorted(set(row.get("repository_contexts", [])))
        benchmark_projects = sorted(set(row.get("benchmark_projects", [])))
        source_mode = row["source_mode"]
        stats = row["stats"]
        by_mode[source_mode] += 1
        for repository_context in repository_contexts:
            by_repository_context[repository_context]["source_units"] += 1
            by_repository_context[repository_context]["gates"] += stats["gates"]
            by_repository_context[repository_context]["defines"] += stats["defines"]
            by_repository_context[repository_context]["undefs"] += stats["undefs"]
        structure_status[row["structure_status"]] += 1
        structure_status_by_mode[source_mode][row["structure_status"]] += 1
        gates_per_unit.append(stats["gates"])
        definitions_per_unit.append(stats["defines"] + stats["undefs"])
        if stats["gates"]:
            units_with_gates += 1
            unit_features_by_mode[source_mode]["with_gates"] += 1
        if stats["nested_gates"]:
            units_with_nested_gates += 1
            unit_features_by_mode[source_mode]["with_nested_gates"] += 1
        if stats["defines"]:
            units_with_defines += 1
            unit_features_by_mode[source_mode]["with_defines"] += 1
        if stats["undefs"]:
            units_with_undefs += 1
            unit_features_by_mode[source_mode]["with_undefs"] += 1
        for key in ("gates", "nested_gates", "branches", "conditions", "defines", "undefs"):
            macro_fact_totals[key] += stats[key]
            macro_facts_by_mode[source_mode][key] += stats[key]

        for error in row["structure_errors"]:
            unresolved_rows.append(
                {
                    "kind": "preprocessor_structure_error",
                    "source_unit_id": source_unit_id,
                    "benchmark_projects": benchmark_projects,
                    "repository_contexts": repository_contexts,
                    "source_mode": source_mode,
                    "detail": error,
                }
            )

        unit_defined_symbols: set[str] = set()
        unit_undefined_symbols: set[str] = set()
        for operation in row["macro_operations"]:
            name = operation["name"]
            state = symbol_support.setdefault(name, new_symbol_state())
            states = [state]
            for repository_context in repository_contexts:
                repository_state = symbol_repository_support.setdefault(
                    (name, repository_context), new_symbol_state()
                )
                states.append(repository_state)
            for current_state in states:
                current_state["all_units"].add(source_unit_id)
                current_state["repository_contexts"].update(repository_contexts)
                current_state["source_mode_units"][source_mode].add(source_unit_id)
                if operation["kind"] == "define":
                    current_state["define_units"].add(source_unit_id)
                    current_state["define_operations"] += 1
                    current_state["define_values"][
                        normalized_replacement(operation["value_raw"])
                    ] += 1
                    current_state["function_like_defines"] += int(operation["function_like"])
                else:
                    current_state["undef_units"].add(source_unit_id)
                    current_state["undef_operations"] += 1
            if operation["kind"] == "define":
                unit_defined_symbols.add(name)
            else:
                unit_undefined_symbols.add(name)

        for gate in row["gates"]:
            gate_depths.append(gate["depth"])
            for branch in gate["branches"]:
                branch_spans.append(branch_span(branch))
                condition = branch["condition_normalized"]
                if condition is None:
                    continue
                classification = branch["condition_class"] or "unsupported"
                condition_class_counts[classification] += 1
                features = branch["condition_features"]
                for feature, enabled in features.items():
                    condition_feature_counts[feature] += int(enabled)
                symbols = branch["condition_symbols"]["all"]
                condition_row = {
                    "source_unit_id": source_unit_id,
                    "benchmark_projects": benchmark_projects,
                    "repository_contexts": repository_contexts,
                    "source_mode": source_mode,
                    "gate_id": gate["gate_id"],
                    "gate_depth": gate["depth"],
                    "branch_index": branch["branch_index"],
                    "branch_kind": branch["kind"],
                    "condition": condition,
                    "condition_class": classification,
                    "condition_features": features,
                    "parse_status": branch["condition_parse_status"],
                    "symbols": symbols,
                    "defined_symbols": branch["condition_symbols"]["defined"],
                    "value_identifiers": branch["condition_symbols"]["value_identifiers"],
                    "body_span_lines": branch_span(branch),
                }
                condition_rows.append(condition_row)
                if branch["condition_parse_status"] != "supported_lexical":
                    unresolved_rows.append(
                        {
                            "kind": "condition_lexically_unsupported",
                            "source_unit_id": source_unit_id,
                            "benchmark_projects": benchmark_projects,
                            "repository_contexts": repository_contexts,
                            "source_mode": source_mode,
                            "gate_id": gate["gate_id"],
                            "branch_index": branch["branch_index"],
                            "condition": condition,
                            "parse_status": branch["condition_parse_status"],
                        }
                    )
                for name in symbols:
                    state = symbol_support.setdefault(name, new_symbol_state())
                    states = [state]
                    for repository_context in repository_contexts:
                        states.append(
                            symbol_repository_support.setdefault(
                                (name, repository_context), new_symbol_state()
                            )
                        )
                    for current_state in states:
                        current_state["condition_units"].add(source_unit_id)
                        current_state["all_units"].add(source_unit_id)
                        current_state["repository_contexts"].update(repository_contexts)
                        current_state["source_mode_units"][source_mode].add(source_unit_id)

        for name in unit_defined_symbols & unit_undefined_symbols:
            for repository_context in repository_contexts:
                by_repository_context[repository_context]["units_with_define_and_undef_same_symbol"] += 1

    symbol_repository_rows: list[dict[str, Any]] = []
    repository_rows_by_symbol: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for name, repository_context in sorted(symbol_repository_support):
        metrics = symbol_state_metrics(symbol_repository_support[(name, repository_context)])
        repository_row = {
            "symbol": name,
            "repository_context": repository_context,
            **metrics,
        }
        symbol_repository_rows.append(repository_row)
        repository_rows_by_symbol[name].append(repository_row)

    symbol_rows: list[dict[str, Any]] = []
    heterogeneous_rows: list[dict[str, Any]] = []
    for name in sorted(symbol_support):
        state = symbol_support[name]
        metrics = symbol_state_metrics(state)
        repository_evidence = repository_rows_by_symbol[name]
        repository_value_conflict_count = sum(
            row["has_value_conflict"] for row in repository_evidence
        )
        repository_define_undef_activity_count = sum(
            row["has_define_undef_activity"] for row in repository_evidence
        )
        heterogeneous_repository_context_count = sum(
            row["is_heterogeneous"] for row in repository_evidence
        )
        homogeneous_repository_context_count = len(repository_evidence) - heterogeneous_repository_context_count
        cross_repository_context_only_value_heterogeneity = (
            metrics["has_value_conflict"] and repository_value_conflict_count == 0
        )
        symbol_row = {
            "symbol": name,
            "repository_context_support": len(state["repository_contexts"]),
            **metrics,
            "homogeneous_repository_context_count": homogeneous_repository_context_count,
            "heterogeneous_repository_context_count": heterogeneous_repository_context_count,
            "repository_context_value_conflict_count": repository_value_conflict_count,
            "repository_context_define_undef_activity_count": repository_define_undef_activity_count,
            "all_repository_contexts_homogeneous": heterogeneous_repository_context_count == 0,
            "cross_repository_context_only_value_heterogeneity": cross_repository_context_only_value_heterogeneity,
        }
        symbol_rows.append(symbol_row)
        if metrics["is_heterogeneous"]:
            heterogeneous_rows.append(symbol_row)

    total_units = len(index_rows)
    repository_context_rows = [
        {"repository_context": repository_context, **dict(sorted(values.items()))}
        for repository_context, values in sorted(by_repository_context.items())
    ]
    source_mode_details = {}
    for mode, mode_total in sorted(by_mode.items()):
        features = unit_features_by_mode[mode]
        source_mode_details[mode] = {
            "source_units": mode_total,
            "structure_status": dict(sorted(structure_status_by_mode[mode].items())),
            "units_with_gates": features["with_gates"],
            "units_without_gates": mode_total - features["with_gates"],
            "units_with_nested_gates": features["with_nested_gates"],
            "units_with_defines": features["with_defines"],
            "units_with_undefs": features["with_undefs"],
            "macro_facts": dict(sorted(macro_facts_by_mode[mode].items())),
        }
    summary = {
        "schema_version": SCHEMA_VERSION,
        "audit": {"name": AUDIT_NAME, "version": AUDIT_VERSION},
        "dataset": "primevul",
        "scope": {
            "unit": "selected_source_blob_or_sample_snippet",
            "repository_conditioning": "repository_context from commit provenance; benchmark project and Drive namespace are not repository identity",
            "label_blind": True,
            "static_preprocessor_audit_only": True,
            "deferred_until_macro_view_selection": [
                "active_code_brace_balance",
                "active_code_parseability",
                "target_function_non_empty_under_selected_outcome",
                "unmaterialized_macro_in_active_non_directive_code",
            ],
        },
        "counts": {
            "source_units": total_units,
            "by_source_mode": dict(sorted(by_mode.items())),
            "source_mode_detail": source_mode_details,
            "structure_status": dict(sorted(structure_status.items())),
            "units_with_gates": units_with_gates,
            "units_without_gates": total_units - units_with_gates,
            "units_with_nested_gates": units_with_nested_gates,
            "units_with_defines": units_with_defines,
            "units_with_undefs": units_with_undefs,
            "macro_facts": dict(sorted(macro_fact_totals.items())),
            "unique_symbols": len(symbol_rows),
            "symbol_repository_context_pairs": len(symbol_repository_rows),
            "heterogeneous_symbols": len(heterogeneous_rows),
            "heterogeneous_symbol_repository_context_pairs": sum(
                row["is_heterogeneous"] for row in symbol_repository_rows
            ),
            "globally_heterogeneous_but_all_repository_contexts_homogeneous": sum(
                row["is_heterogeneous"] and row["all_repository_contexts_homogeneous"]
                for row in symbol_rows
            ),
            "cross_repository_context_only_value_heterogeneous_symbols": sum(
                row["cross_repository_context_only_value_heterogeneity"] for row in symbol_rows
            ),
            "conditions": len(condition_rows),
            "unresolved_records": len(unresolved_rows),
            "condition_class": dict(sorted(condition_class_counts.items())),
            "condition_feature": dict(sorted(condition_feature_counts.items())),
        },
        "distributions": {
            "gates_per_source_unit": distribution_summary(gates_per_unit),
            "macro_operations_per_source_unit": distribution_summary(definitions_per_unit),
            "gate_depth": distribution_summary(gate_depths),
            "branch_span_lines": distribution_summary(branch_spans),
        },
        "repository_contexts": repository_context_rows,
    }
    return (
        summary,
        symbol_rows,
        symbol_repository_rows,
        condition_rows,
        heterogeneous_rows,
        unresolved_rows,
    )


def build(macro_index_path: Path, macro_extract_manifest_path: Path, output_dir: Path) -> dict[str, Any]:
    index_rows = list(iter_jsonl(macro_index_path))
    (
        summary,
        symbols,
        symbol_repository_contexts,
        conditions,
        heterogeneous_symbols,
        unresolved,
    ) = analyze(index_rows)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "symbol_projects.jsonl").unlink(missing_ok=True)

    artifacts: dict[str, dict[str, Any]] = {}
    for filename, rows in (
        ("symbols.jsonl", symbols),
        ("symbol_repository_contexts.jsonl", symbol_repository_contexts),
        ("conditions.jsonl", conditions),
        ("heterogeneous_symbols.jsonl", heterogeneous_symbols),
        ("unresolved.jsonl", unresolved),
    ):
        row_count, sha256 = write_jsonl(output_dir / filename, rows)
        artifacts[filename] = {"rows": row_count, "sha256": sha256}

    summary["inputs"] = {
        "macro_index_sha256": sha256_file(macro_index_path),
        "macro_extract_manifest_sha256": sha256_file(macro_extract_manifest_path),
    }
    summary["artifacts"] = artifacts
    summary_path = output_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize static macro/preprocessor facts across selected source units.")
    parser.add_argument("--macro-index", type=Path, required=True)
    parser.add_argument("--macro-extract-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    summary = build(
        args.macro_index.resolve(),
        args.macro_extract_manifest.resolve(),
        args.output_dir.resolve(),
    )
    print(json.dumps({"status": "PASS", **summary["counts"]}, sort_keys=True))


if __name__ == "__main__":
    main()
