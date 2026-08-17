#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

AUDIT_NAME = "target_macro_context_audit"
AUDIT_VERSION = 3
SCHEMA_VERSION = 4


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
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(path.name + ".tmp")
    digest = hashlib.sha256()
    row_count = 0
    with temporary_path.open("wb") as handle:
        for row in rows:
            payload = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
            handle.write(payload)
            digest.update(payload)
            row_count += 1
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary_path, path)
    return row_count, digest.hexdigest()


def overlaps(start_a: int, end_a: int, start_b: int, end_b: int) -> bool:
    return max(start_a, start_b) <= min(end_a, end_b)


def branch_relation(
    span_start: int,
    span_end: int,
    body_start: int | None,
    body_end: int | None,
) -> str:
    if not isinstance(body_start, int) or not isinstance(body_end, int) or body_end < body_start:
        return "empty"
    if not overlaps(span_start, span_end, body_start, body_end):
        return "disjoint"
    if body_start <= span_start and span_end <= body_end:
        return "branch_contains_span"
    if span_start <= body_start and body_end <= span_end:
        return "span_contains_branch"
    return "boundary_crossing"


def classify_boundary_crossing_kind(
    gate_start: int,
    gate_end: int,
    span_start: int,
    span_end: int,
) -> str:
    if span_start <= gate_start and span_end < gate_end:
        return "tail_boundary_crossing"
    if gate_start < span_start and gate_end <= span_end:
        return "head_boundary_crossing"
    if gate_start < span_start and span_end < gate_end:
        return "branch_fragment_inside_gate"
    raise ValueError(
        "boundary crossing does not match a supported positional topology: "
        f"span={span_start}..{span_end}, gate={gate_start}..{gate_end}"
    )


def summarize_boundary_evidence(kinds: set[str]) -> str | None:
    if not kinds:
        return None
    if kinds == {"head_boundary_crossing", "tail_boundary_crossing"}:
        return "head_and_tail_boundary_crossing"
    if len(kinds) == 1:
        return next(iter(kinds))
    raise ValueError(f"unsupported mixed boundary evidence kinds: {sorted(kinds)}")


def classify_gate(
    gate: dict[str, Any],
    span_start: int,
    span_end: int,
) -> dict[str, Any] | None:
    branches = sorted(gate["branches"], key=lambda row: row["branch_index"])
    branch_relations = [
        {
            "branch_index": branch["branch_index"],
            "kind": branch["kind"],
            "body_start_line": branch.get("body_start_line"),
            "body_end_line": branch.get("body_end_line"),
            "relation": branch_relation(
                span_start,
                span_end,
                branch.get("body_start_line"),
                branch.get("body_end_line"),
            ),
        }
        for branch in branches
    ]
    overlapping = [
        row["branch_index"]
        for row in branch_relations
        if row["relation"] not in {"empty", "disjoint"}
    ]
    gate_start = gate["if_directive_line"]
    gate_end = gate.get("endif_line")

    # Empty conditional blocks do not control target code and are not target-relevant.
    if not overlapping:
        return None

    target_branch_indexes: list[int] = []
    if isinstance(gate_end, int):
        if gate_start <= span_start and span_end <= gate_end:
            containing = [
                row["branch_index"]
                for row in branch_relations
                if row["relation"] == "branch_contains_span"
            ]
            if len(containing) == 1:
                relation = "controls_relevance_span_inclusion"
                target_branch_indexes = containing
            else:
                relation = "boundary_crossing"
                target_branch_indexes = overlapping
        elif span_start <= gate_start and gate_end <= span_end:
            relation = "internal_to_relevance_span"
            target_branch_indexes = overlapping
        else:
            relation = "boundary_crossing"
            target_branch_indexes = overlapping
    else:
        relation = "malformed_overlap"
        target_branch_indexes = overlapping

    if relation == "controls_relevance_span_inclusion":
        target_branch_index = target_branch_indexes[0]
        condition_branches = [
            branch
            for branch in branches
            if branch["branch_index"] <= target_branch_index
            and branch["condition_normalized"] is not None
        ]
    else:
        condition_branches = [
            branch for branch in branches if branch["condition_normalized"] is not None
        ]

    conditions: list[dict[str, Any]] = []
    defined_symbols: set[str] = set()
    value_identifiers: set[str] = set()
    symbols: set[str] = set()
    for branch in condition_branches:
        branch_symbols = branch["condition_symbols"]
        defined_symbols.update(branch_symbols["defined"])
        value_identifiers.update(branch_symbols["value_identifiers"])
        symbols.update(branch_symbols["all"])
        conditions.append(
            {
                "branch_index": branch["branch_index"],
                "kind": branch["kind"],
                "condition": branch["condition_normalized"],
                "condition_class": branch["condition_class"],
                "condition_features": branch["condition_features"],
                "defined_symbols": branch_symbols["defined"],
                "value_identifiers": branch_symbols["value_identifiers"],
                "symbols": branch_symbols["all"],
            }
        )

    boundary_crossing_kind = None
    if relation == "boundary_crossing":
        if not isinstance(gate_end, int):
            raise ValueError("boundary crossing requires a verified gate end")
        boundary_crossing_kind = classify_boundary_crossing_kind(
            gate_start, gate_end, span_start, span_end
        )

    return {
        "gate_id": gate["gate_id"],
        "parent_gate_id": gate["parent_gate_id"],
        "depth": gate["depth"],
        "gate_start_line": gate_start,
        "gate_end_line": gate_end,
        "relation": relation,
        "boundary_crossing_kind": boundary_crossing_kind,
        "overlapping_branch_indexes": overlapping,
        "target_branch_indexes": target_branch_indexes,
        "relevant_condition_branch_indexes": [row["branch_index"] for row in conditions],
        "branch_relations": branch_relations,
        "conditions": conditions,
        "defined_symbols": sorted(defined_symbols),
        "value_identifiers": sorted(value_identifiers),
        "symbols": sorted(symbols),
    }


def new_target_symbol_state() -> dict[str, Any]:
    return {
        "samples": set(),
        "source_units": set(),
        "repository_contexts": set(),
        "defined_role_samples": set(),
        "value_role_samples": set(),
        "sample_support_by_mode": defaultdict(set),
        "sample_support_by_relation": defaultdict(set),
        "condition_class_occurrences": Counter(),
        "condition_feature_occurrences": Counter(),
        "condition_occurrences": 0,
    }


def validate_inputs(
    sample_context_path: Path,
    source_context_manifest_path: Path,
    macro_index_path: Path,
    macro_extract_manifest_path: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    source_manifest = json.loads(source_context_manifest_path.read_text(encoding="utf-8"))
    macro_manifest = json.loads(macro_extract_manifest_path.read_text(encoding="utf-8"))
    if source_manifest.get("dataset") != "primevul" or macro_manifest.get("dataset") != "primevul":
        raise ValueError("target macro audit currently requires PrimeVul inputs")
    expected_sample_sha = source_manifest["outputs"]["sample_context"]["sha256"]
    actual_sample_sha = sha256_file(sample_context_path)
    if actual_sample_sha != expected_sample_sha:
        raise ValueError("sample source-context SHA does not match source-context manifest")
    expected_macro_sha = macro_manifest["output"]["sha256"]
    actual_macro_sha = sha256_file(macro_index_path)
    if actual_macro_sha != expected_macro_sha:
        raise ValueError("macro index SHA does not match macro-extract manifest")
    source_manifest_sha = sha256_file(source_context_manifest_path)
    if macro_manifest["inputs"]["source_context_manifest_sha256"] != source_manifest_sha:
        raise ValueError("macro index was not built from the supplied source-context manifest")
    return source_manifest, macro_manifest


def analyze(
    sample_context_rows: list[dict[str, Any]],
    macro_index_rows: list[dict[str, Any]],
) -> tuple[
    dict[str, Any],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    macro_by_unit: dict[str, dict[str, Any]] = {}
    for row in macro_index_rows:
        source_unit_id = row["source_unit_id"]
        if source_unit_id in macro_by_unit:
            raise ValueError(f"duplicate macro source_unit_id: {source_unit_id}")
        macro_by_unit[source_unit_id] = row

    sample_ids: set[str] = set()
    referenced_units: set[str] = set()
    sample_rows: list[dict[str, Any]] = []
    target_symbol_support: dict[str, dict[str, Any]] = {}
    sample_counts: Counter[str] = Counter()
    sample_mode_counts: dict[str, Counter[str]] = defaultdict(Counter)
    gate_relation_counts: Counter[str] = Counter()
    boundary_crossing_gate_counts: Counter[str] = Counter()
    boundary_evidence_sample_counts: Counter[str] = Counter()
    relevant_condition_occurrences = 0

    source_unit_samples: dict[str, set[str]] = defaultdict(set)
    repository_scope_samples: dict[tuple[str, str], set[str]] = defaultdict(set)
    repository_scope_benchmark_projects: dict[tuple[str, str], set[str]] = defaultdict(set)
    repository_scope_context: dict[tuple[str, str], str | None] = {}
    boundary_crossing_samples_by_scope: dict[tuple[str, str], set[str]] = defaultdict(set)
    malformed_overlap_samples_by_scope: dict[tuple[str, str], set[str]] = defaultdict(set)
    required_branches: dict[tuple[str, str], dict[int, dict[int, set[str]]]] = defaultdict(
        lambda: defaultdict(lambda: defaultdict(set))
    )

    for context in sample_context_rows:
        sample_id = context["id"]
        if sample_id in sample_ids:
            raise ValueError(f"duplicate sample id in source context: {sample_id}")
        sample_ids.add(sample_id)
        source_unit_id = context["source_unit_id"]
        macro_row = macro_by_unit.get(source_unit_id)
        if macro_row is None:
            raise ValueError(f"sample {sample_id} references missing macro source unit {source_unit_id}")
        if macro_row["source_mode"] != context["source_mode"]:
            raise ValueError(f"source mode mismatch for sample {sample_id}")
        referenced_units.add(source_unit_id)
        source_unit_samples[source_unit_id].add(sample_id)
        benchmark_project = context.get("benchmark_project")
        repository_context = context.get("repository_context")
        if not isinstance(benchmark_project, str) or not benchmark_project:
            raise ValueError(f"missing benchmark_project for sample {sample_id}")
        if benchmark_project not in macro_row.get("benchmark_projects", []):
            raise ValueError(f"benchmark project not represented by macro source unit for sample {sample_id}")
        if repository_context is not None:
            if not isinstance(repository_context, str) or not repository_context:
                raise ValueError(f"invalid repository_context for sample {sample_id}")
            if repository_context not in macro_row.get("repository_contexts", []):
                raise ValueError(f"repository context not represented by macro source unit for sample {sample_id}")
        repository_scope = context.get("repository_scope")
        if not isinstance(repository_scope, str) or not repository_scope:
            raise ValueError(f"missing repository_scope for sample {sample_id}")
        scope_key = (source_unit_id, repository_scope)
        repository_scope_samples[scope_key].add(sample_id)
        repository_scope_benchmark_projects[scope_key].add(benchmark_project)
        previous_context = repository_scope_context.get(scope_key)
        if scope_key in repository_scope_context and previous_context != repository_context:
            raise ValueError(f"repository scope maps to multiple repository contexts: {scope_key}")
        repository_scope_context[scope_key] = repository_context
        source_mode = context["source_mode"]
        line_count = macro_row["line_count"]
        if source_mode == "full_file":
            span_start = context.get("snippet_match_start_line")
            span_end = context.get("snippet_match_end_line")
            span_kind = "verified_snippet_match"
            if (
                not isinstance(span_start, int)
                or not isinstance(span_end, int)
                or span_start < 1
                or span_end < span_start
                or span_end > line_count
            ):
                raise ValueError(f"invalid verified snippet span for full-file sample {sample_id}")
        elif source_mode == "canonical_snippet":
            span_start = 1
            span_end = line_count
            span_kind = "canonical_snippet_source"
        else:
            raise ValueError(f"unknown source mode for sample {sample_id}: {source_mode}")

        relevant_gates: list[dict[str, Any]] = []
        sample_symbols: set[str] = set()
        sample_defined_symbols: set[str] = set()
        sample_value_identifiers: set[str] = set()
        relations: set[str] = set()
        boundary_crossing_kinds: set[str] = set()

        for gate in macro_row["gates"]:
            gate_record = classify_gate(gate, span_start, span_end)
            if gate_record is None:
                continue
            relevant_gates.append(gate_record)
            relation = gate_record["relation"]
            relations.add(relation)
            gate_relation_counts[relation] += 1
            if relation == "boundary_crossing":
                boundary_crossing_samples_by_scope[scope_key].add(sample_id)
                boundary_kind = gate_record["boundary_crossing_kind"]
                if not isinstance(boundary_kind, str):
                    raise ValueError(f"missing boundary crossing kind for sample {sample_id}")
                boundary_crossing_kinds.add(boundary_kind)
                boundary_crossing_gate_counts[boundary_kind] += 1
            elif relation == "malformed_overlap":
                malformed_overlap_samples_by_scope[scope_key].add(sample_id)
            if relation == "controls_relevance_span_inclusion" and len(gate_record["target_branch_indexes"]) == 1:
                required_branches[scope_key][gate["gate_id"]][
                    gate_record["target_branch_indexes"][0]
                ].add(sample_id)

            sample_symbols.update(gate_record["symbols"])
            sample_defined_symbols.update(gate_record["defined_symbols"])
            sample_value_identifiers.update(gate_record["value_identifiers"])

            for condition in gate_record["conditions"]:
                relevant_condition_occurrences += 1
                for symbol in condition["symbols"]:
                    state = target_symbol_support.setdefault(symbol, new_target_symbol_state())
                    state["samples"].add(sample_id)
                    state["source_units"].add(source_unit_id)
                    if repository_context:
                        state["repository_contexts"].add(repository_context)
                    state["sample_support_by_mode"][source_mode].add(sample_id)
                    state["sample_support_by_relation"][relation].add(sample_id)
                    state["condition_occurrences"] += 1
                    state["condition_class_occurrences"][condition["condition_class"]] += 1
                    for feature, enabled in condition["condition_features"].items():
                        state["condition_feature_occurrences"][feature] += int(enabled)
                    if symbol in condition["defined_symbols"]:
                        state["defined_role_samples"].add(sample_id)
                    if symbol in condition["value_identifiers"]:
                        state["value_role_samples"].add(sample_id)

        relevant_gates.sort(key=lambda row: (row["gate_start_line"], row["depth"], row["gate_id"]))
        boundary_evidence_class = summarize_boundary_evidence(boundary_crossing_kinds)
        if boundary_evidence_class is not None:
            boundary_evidence_sample_counts[boundary_evidence_class] += 1
        sample_row = {
            "sample_id": sample_id,
            "source_unit_id": source_unit_id,
            "benchmark_project": benchmark_project,
            "repository_context": repository_context,
            "repository_scope": repository_scope,
            "source_mode": source_mode,
            "relevance_span": {
                "kind": span_kind,
                "start_line": span_start,
                "end_line": span_end,
            },
            "macro_structure_status": macro_row["structure_status"],
            "relevant_gate_count": len(relevant_gates),
            "relevant_gate_relations": sorted(relations),
            "boundary_crossing_kinds": sorted(boundary_crossing_kinds),
            "boundary_evidence_class": boundary_evidence_class,
            "target_relevant_symbols": sorted(sample_symbols),
            "target_relevant_defined_symbols": sorted(sample_defined_symbols),
            "target_relevant_value_identifiers": sorted(sample_value_identifiers),
            "gates": relevant_gates,
        }
        sample_rows.append(sample_row)

        sample_counts["total"] += 1
        sample_mode_counts[source_mode]["total"] += 1
        if relevant_gates:
            sample_counts["with_relevant_gates"] += 1
            sample_mode_counts[source_mode]["with_relevant_gates"] += 1
        else:
            sample_counts["without_relevant_gates"] += 1
            sample_mode_counts[source_mode]["without_relevant_gates"] += 1
        for relation in relations:
            sample_counts[f"with_{relation}"] += 1
            sample_mode_counts[source_mode][f"with_{relation}"] += 1

    unreferenced_macro_units = sorted(set(macro_by_unit) - referenced_units)
    if unreferenced_macro_units:
        raise ValueError(
            f"macro index contains {len(unreferenced_macro_units)} source units not referenced by sample context"
        )

    sample_rows.sort(key=lambda row: int(row["sample_id"].removeprefix("primevul_")))

    target_symbol_rows: list[dict[str, Any]] = []
    for symbol in sorted(target_symbol_support):
        state = target_symbol_support[symbol]
        target_symbol_rows.append(
            {
                "symbol": symbol,
                "relevant_sample_support": len(state["samples"]),
                "relevant_source_unit_support": len(state["source_units"]),
                "repository_context_support": len(state["repository_contexts"]),
                "defined_role_sample_support": len(state["defined_role_samples"]),
                "value_identifier_role_sample_support": len(state["value_role_samples"]),
                "relevant_sample_support_by_source_mode": {
                    mode: len(ids) for mode, ids in sorted(state["sample_support_by_mode"].items())
                },
                "relevant_sample_support_by_relation": {
                    relation: len(ids)
                    for relation, ids in sorted(state["sample_support_by_relation"].items())
                },
                "condition_occurrences": state["condition_occurrences"],
                "condition_class_occurrences": dict(
                    sorted(state["condition_class_occurrences"].items())
                ),
                "condition_feature_occurrences": dict(
                    sorted(state["condition_feature_occurrences"].items())
                ),
            }
        )

    attention_scope_rows: list[dict[str, Any]] = []
    attention_reason_counts: Counter[str] = Counter()
    incompatible_gate_pairs = 0
    incompatible_samples: set[str] = set()
    incompatible_repository_scopes: set[tuple[str, str]] = set()

    for scope_key in sorted(repository_scope_samples):
        source_unit_id, repository_scope = scope_key
        macro_row = macro_by_unit[source_unit_id]
        reasons: list[str] = []
        if macro_row["structure_status"] != "valid":
            reasons.append("malformed_preprocessor_structure")
        boundary_crossing_sample_ids = sorted(
            boundary_crossing_samples_by_scope.get(scope_key, set()),
            key=lambda value: int(value.removeprefix("primevul_")),
        )
        malformed_overlap_sample_ids = sorted(
            malformed_overlap_samples_by_scope.get(scope_key, set()),
            key=lambda value: int(value.removeprefix("primevul_")),
        )
        if boundary_crossing_sample_ids:
            reasons.append("relevance_span_boundary_crossing")

        incompatible_gates: list[dict[str, Any]] = []
        for gate_id, branch_map in sorted(required_branches.get(scope_key, {}).items()):
            nonempty = {branch: ids for branch, ids in branch_map.items() if ids}
            if len(nonempty) <= 1:
                continue
            incompatible_gate_pairs += 1
            incompatible_repository_scopes.add(scope_key)
            required_branch_rows = []
            for branch_index, ids in sorted(nonempty.items()):
                ordered_ids = sorted(ids, key=lambda value: int(value.removeprefix("primevul_")))
                incompatible_samples.update(ordered_ids)
                required_branch_rows.append(
                    {
                        "branch_index": branch_index,
                        "sample_count": len(ordered_ids),
                        "sample_ids": ordered_ids,
                    }
                )
            incompatible_gates.append(
                {
                    "gate_id": gate_id,
                    "required_branches": required_branch_rows,
                }
            )
        if incompatible_gates:
            reasons.append("incompatible_relevance_branches")

        if not reasons:
            continue
        for reason in reasons:
            attention_reason_counts[reason] += 1
        attention_scope_rows.append(
            {
                "source_unit_id": source_unit_id,
                "repository_scope": repository_scope,
                "repository_context": repository_scope_context[scope_key],
                "benchmark_projects": sorted(repository_scope_benchmark_projects[scope_key]),
                "source_mode": macro_row["source_mode"],
                "sample_count": len(repository_scope_samples[scope_key]),
                "reasons": sorted(reasons),
                "macro_structure_status": macro_row["structure_status"],
                "structure_errors": macro_row["structure_errors"],
                "boundary_crossing_sample_count": len(boundary_crossing_sample_ids),
                "boundary_crossing_sample_ids": boundary_crossing_sample_ids,
                "malformed_overlap_sample_count": len(malformed_overlap_sample_ids),
                "malformed_overlap_sample_ids": malformed_overlap_sample_ids,
                "incompatible_gate_count": len(incompatible_gates),
                "incompatible_gates": incompatible_gates,
            }
        )

    source_mode_summary = {}
    for mode in sorted(sample_mode_counts):
        values = sample_mode_counts[mode]
        source_mode_summary[mode] = dict(sorted(values.items()))

    sample_invariants = {
        "relevance_gate_partition": (
            sample_counts["with_relevant_gates"] + sample_counts["without_relevant_gates"]
            == sample_counts["total"]
        ),
        "source_modes_partition_samples": (
            sum(values["total"] for values in sample_mode_counts.values()) == sample_counts["total"]
        ),
        "sample_rows_cover_input": len(sample_rows) == len(sample_context_rows),
        "all_macro_units_referenced": len(referenced_units) == len(macro_by_unit),
        "boundary_crossing_gate_kind_partition": (
            sum(boundary_crossing_gate_counts.values()) == gate_relation_counts["boundary_crossing"]
        ),
        "boundary_crossing_sample_class_partition": (
            sum(boundary_evidence_sample_counts.values()) == sample_counts["with_boundary_crossing"]
        ),
        "boundary_crossing_source_unit_repository_scope_partition_count": (
            len(boundary_crossing_samples_by_scope)
            == sum(
                1
                for row in attention_scope_rows
                if "relevance_span_boundary_crossing" in row["reasons"]
            )
        ),
    }
    failed = [name for name, passed in sample_invariants.items() if not passed]
    if failed:
        raise ValueError(f"target macro audit invariants failed: {failed}")

    summary = {
        "schema_version": SCHEMA_VERSION,
        "audit": {"name": AUDIT_NAME, "version": AUDIT_VERSION},
        "dataset": "primevul",
        "scope": {
            "label_blind": True,
            "repository_context_semantics": "sample-specific commit-provenance repository context; benchmark project and Drive namespace are not repository identity",
            "selection_policy": False,
            "target_method_span_asserted": False,
            "relevance_span_semantics": (
                "positional source evidence only; neither verified snippet_match nor canonical snippet "
                "boundaries assert a Joern METHOD span"
            ),
            "full_file_relevance_span": "verified canonical snippet positional match",
            "canonical_snippet_relevance_span": "entire sample-specific source unit as positional evidence",
            "gate_relation_semantics": {
                "controls_relevance_span_inclusion": (
                    "relevance span is wholly inside one conditional branch body; provisional evidence only"
                ),
                "internal_to_relevance_span": (
                    "conditional gate is wholly inside the relevance span; provisional evidence only"
                ),
                "boundary_crossing": (
                    "relevance span crosses a verified gate or branch boundary; classify positional topology "
                    "without inferring a METHOD boundary"
                ),
                "malformed_overlap": "relevance span overlaps a gate without a verified closing directive",
            },
            "boundary_crossing_semantics": {
                "tail_boundary_crossing": (
                    "relevance span starts at/before the gate opening and ends before the gate closes"
                ),
                "head_boundary_crossing": (
                    "relevance span starts after the gate opening and continues through/past the gate close"
                ),
                "branch_fragment_inside_gate": (
                    "relevance span lies inside a gate but crosses a branch/directive boundary instead of "
                    "being contained by one branch"
                ),
                "head_and_tail_boundary_crossing": (
                    "sample has both head- and tail-boundary-crossing gates"
                ),
            },
            "source_unit_repository_scope_partition_key": ["source_unit_id", "repository_scope"],
            "source_unit_repository_scope_partition_semantics": (
                "all summary counts whose names end in source_unit_repository_scope_partitions use the composite "
                "key (source_unit_id, repository_scope); they are not counts of unique repository_scope strings"
            ),
            "attention_repository_scopes_artifact_semantics": (
                "attention_repository_scopes.jsonl retains its stable filename; each row is one "
                "(source_unit_id, repository_scope) partition, and boundary-crossing rows are not final METHOD ambiguity claims"
            ),
        },
        "counts": {
            "samples": dict(sorted(sample_counts.items())),
            "samples_by_source_mode": source_mode_summary,
            "extraction_units": len(referenced_units),
            "extraction_units_with_multiple_samples": sum(
                len(ids) > 1 for ids in source_unit_samples.values()
            ),
            "source_unit_repository_scope_partitions": len(repository_scope_samples),
            "source_unit_repository_scope_partitions_with_multiple_samples": sum(
                len(ids) > 1 for ids in repository_scope_samples.values()
            ),
            "gate_relation_sample_pairs": dict(sorted(gate_relation_counts.items())),
            "boundary_crossing_gate_sample_pairs_by_kind": dict(sorted(boundary_crossing_gate_counts.items())),
            "boundary_crossing_samples_by_class": dict(sorted(boundary_evidence_sample_counts.items())),
            "boundary_crossing_source_unit_repository_scope_partitions": len(boundary_crossing_samples_by_scope),
            "malformed_overlap_source_unit_repository_scope_partitions": len(malformed_overlap_samples_by_scope),
            "relevant_condition_occurrences": relevant_condition_occurrences,
            "unique_target_relevant_symbols": len(target_symbol_rows),
            "attention_source_unit_repository_scope_partitions": len(attention_scope_rows),
            "attention_source_unit_repository_scope_partitions_by_reason": dict(sorted(attention_reason_counts.items())),
            "incompatible_relevance_branch_gate_pairs": incompatible_gate_pairs,
            "incompatible_relevance_branch_source_unit_repository_scope_partitions": len(incompatible_repository_scopes),
            "incompatible_relevance_branch_samples": len(incompatible_samples),
        },
        "count_invariants": sample_invariants,
    }
    return summary, sample_rows, target_symbol_rows, attention_scope_rows


def build(
    sample_context_path: Path,
    source_context_manifest_path: Path,
    macro_index_path: Path,
    macro_extract_manifest_path: Path,
    output_dir: Path,
) -> dict[str, Any]:
    source_manifest, macro_manifest = validate_inputs(
        sample_context_path,
        source_context_manifest_path,
        macro_index_path,
        macro_extract_manifest_path,
    )
    sample_context_rows = list(iter_jsonl(sample_context_path))
    macro_index_rows = list(iter_jsonl(macro_index_path))
    expected_samples = source_manifest["outputs"]["sample_context"]["rows"]
    expected_units = macro_manifest["output"]["rows"]
    if len(sample_context_rows) != expected_samples:
        raise ValueError("sample source-context row count does not match source-context manifest")
    if len(macro_index_rows) != expected_units:
        raise ValueError("macro index row count does not match macro-extract manifest")

    summary, sample_rows, target_symbols, attention_scope_rows = analyze(
        sample_context_rows,
        macro_index_rows,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "ambiguous_source_units.jsonl").unlink(missing_ok=True)
    artifacts: dict[str, dict[str, Any]] = {}
    for filename, rows in (
        ("sample_gates.jsonl", sample_rows),
        ("target_symbols.jsonl", target_symbols),
        ("attention_repository_scopes.jsonl", attention_scope_rows),
    ):
        row_count, sha256 = write_jsonl(output_dir / filename, rows)
        artifacts[filename] = {"rows": row_count, "sha256": sha256}

    summary["inputs"] = {
        "sample_source_context_sha256": sha256_file(sample_context_path),
        "source_context_manifest_sha256": sha256_file(source_context_manifest_path),
        "macro_index_sha256": sha256_file(macro_index_path),
        "macro_extract_manifest_sha256": sha256_file(macro_extract_manifest_path),
    }
    summary["artifacts"] = artifacts
    temporary_summary = output_dir / "summary.json.tmp"
    temporary_summary.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary_summary, output_dir / "summary.json")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Audit target-relevant preprocessor gates without selecting a macro view."
    )
    parser.add_argument("--sample-context", type=Path, required=True)
    parser.add_argument("--source-context-manifest", type=Path, required=True)
    parser.add_argument("--macro-index", type=Path, required=True)
    parser.add_argument("--macro-extract-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    summary = build(
        args.sample_context.resolve(),
        args.source_context_manifest.resolve(),
        args.macro_index.resolve(),
        args.macro_extract_manifest.resolve(),
        args.output_dir.resolve(),
    )
    print(json.dumps({"status": "PASS", **summary["counts"]}, sort_keys=True))


if __name__ == "__main__":
    main()
