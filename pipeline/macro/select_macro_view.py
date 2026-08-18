from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

SELECTOR_NAME = "macro_view_selector"
SELECTOR_VERSION = 1
SCHEMA_VERSION = 1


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
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_number}: invalid JSON") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{line_number}: expected object")
            yield row


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> tuple[int, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    digest = hashlib.sha256()
    count = 0
    with temporary.open("wb") as handle:
        for row in rows:
            data = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
            handle.write(data)
            digest.update(data)
            count += 1
    temporary.replace(path)
    return count, digest.hexdigest()


def requirement_vector(sample_row: dict[str, Any]) -> dict[int, int]:
    result: dict[int, int] = {}
    for gate in sample_row.get("gates", []):
        if gate.get("relation") != "controls_relevance_span_inclusion":
            continue
        indexes = gate.get("target_branch_indexes", [])
        if len(indexes) != 1:
            continue
        gate_id = gate["gate_id"]
        branch_index = indexes[0]
        previous = result.get(gate_id)
        if previous is not None and previous != branch_index:
            raise ValueError(f"sample {sample_row['sample_id']} has conflicting requirements for gate {gate_id}")
        result[gate_id] = branch_index
    return result


def merge_requirements(vectors: Iterable[dict[int, int]]) -> dict[int, int]:
    merged: dict[int, int] = {}
    for vector in vectors:
        for gate_id, branch_index in vector.items():
            previous = merged.get(gate_id)
            if previous is not None and previous != branch_index:
                raise ValueError(f"incompatible requirements at gate {gate_id}: {previous} vs {branch_index}")
            merged[gate_id] = branch_index
    return merged


def deterministic_view_id(
    source_unit_id: str,
    repository_scope: str,
    assignments: dict[int, int],
    symbol_states: dict[str, str],
    selection_bucket: str,
) -> str:
    payload = json.dumps(
        {
            "source_unit_id": source_unit_id,
            "repository_scope": repository_scope,
            "assignments": sorted(assignments.items()),
            "symbol_states": sorted(symbol_states.items()),
            "selection_bucket": selection_bucket,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return "macroview_" + hashlib.sha256(payload).hexdigest()[:20]


def direct_defined_assumption(gate: dict[str, Any], required_branch: int) -> dict[str, Any] | None:
    branch_relations = sorted(gate.get("branch_relations", []), key=lambda row: row["branch_index"])
    if len(branch_relations) != 2 or [row.get("kind") for row in branch_relations] != ["if", "else"]:
        return None
    conditions = gate.get("conditions", [])
    if len(conditions) != 1:
        return None
    condition = conditions[0]
    symbols = condition.get("symbols", [])
    if condition.get("condition_class") != "defined_only" or len(symbols) != 1:
        return None
    symbol = symbols[0]
    normalized = re.sub(r"\s+", "", str(condition.get("condition", "")))
    positive = normalized == f"defined({symbol})"
    negative = normalized == f"!defined({symbol})"
    if not positive and not negative:
        return None
    if required_branch not in (0, 1):
        return None
    condition_truth = required_branch == 0
    is_defined = condition_truth if positive else not condition_truth
    return {
        "gate_id": gate["gate_id"],
        "symbol": symbol,
        "required_state_at_gate": "defined" if is_defined else "undefined",
        "reason": "target_requirement",
        "derivation": "direct_single_defined_if_else",
        "evidence_strength": "constraint_derived_assumption",
    }


def sample_direct_symbol_states(sample_row: dict[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for gate in sample_row.get("gates", []):
        if gate.get("relation") != "controls_relevance_span_inclusion":
            continue
        indexes = gate.get("target_branch_indexes", [])
        if len(indexes) != 1:
            continue
        assumption = direct_defined_assumption(gate, indexes[0])
        if assumption is None:
            continue
        symbol = assumption["symbol"]
        state = assumption["required_state_at_gate"]
        previous = result.get(symbol)
        if previous is not None and previous != state:
            raise ValueError(
                f"sample {sample_row['sample_id']} requires incompatible direct states for {symbol}: "
                f"{previous} vs {state}"
            )
        result[symbol] = state
    return result


def state_vectors_compatible(left: dict[str, str], right: dict[str, str]) -> bool:
    return all(symbol not in right or right[symbol] == state for symbol, state in left.items())


def exact_state_compatible_partition(
    sample_ids: list[str],
    symbol_states: dict[str, dict[str, str]],
) -> list[list[str]]:
    vector_samples: dict[tuple[tuple[str, str], ...], list[str]] = defaultdict(list)
    for sample_id in sample_ids:
        vector_samples[tuple(sorted(symbol_states[sample_id].items()))].append(sample_id)
    keys = sorted(vector_samples)
    vectors = [dict(key) for key in keys]
    adjacency: list[set[int]] = [set() for _ in vectors]
    for left in range(len(vectors)):
        for right in range(left + 1, len(vectors)):
            if not state_vectors_compatible(vectors[left], vectors[right]):
                adjacency[left].add(right)
                adjacency[right].add(left)

    greedy_colors: list[int] = []
    for index in range(len(vectors)):
        forbidden = {greedy_colors[n] for n in adjacency[index] if n < len(greedy_colors)}
        color = 0
        while color in forbidden:
            color += 1
        greedy_colors.append(color)
    upper_bound = max(greedy_colors, default=-1) + 1

    def color_with_limit(limit: int) -> list[int] | None:
        colors = [-1] * len(vectors)
        def recurse(colored: int) -> bool:
            if colored == len(vectors):
                return True
            candidates = [i for i, color in enumerate(colors) if color < 0]
            best = max(
                candidates,
                key=lambda i: (
                    len({colors[n] for n in adjacency[i] if colors[n] >= 0}),
                    len(adjacency[i]),
                    -i,
                ),
            )
            forbidden = {colors[n] for n in adjacency[best] if colors[n] >= 0}
            used = max(colors) + 1 if colored else 0
            for color in range(min(limit, used + 1)):
                if color in forbidden:
                    continue
                colors[best] = color
                if recurse(colored + 1):
                    return True
                colors[best] = -1
            return False
        return list(colors) if recurse(0) else None

    chosen: list[int] | None = None
    for limit in range(1, upper_bound + 1):
        chosen = color_with_limit(limit)
        if chosen is not None:
            break
    if chosen is None:
        raise ValueError("failed to partition direct macro-state conflict graph")
    groups: dict[int, list[str]] = defaultdict(list)
    for index, color in enumerate(chosen):
        groups[color].extend(vector_samples[keys[index]])
    return [sorted(groups[color]) for color in sorted(groups)]


def sample_selection_status(local_status: str | None, has_requirements: bool) -> str:
    if local_status is None:
        return "selected_unconstrained_no_relevant_gates"
    if local_status == "conflicting_local_state":
        return "blocked_local_target_conflict"
    if local_status in {"boundary_crossing_deferred", "malformed_preprocessor_deferred"}:
        return "deferred_boundary_or_structure"
    if local_status == "resolved_from_local_source":
        return "selected_source_local_compatible"
    if local_status == "requires_external_environment":
        return (
            "selected_target_compatible_with_assumptions"
            if has_requirements
            else "selected_partial_external_unknown"
        )
    raise ValueError(f"unexpected local sample status: {local_status}")


def build_groups(
    key: tuple[str, str],
    sample_ids: list[str],
    vectors: dict[str, dict[int, int]],
    incompatible: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    if incompatible is None:
        assignments = merge_requirements(vectors[sample_id] for sample_id in sample_ids)
        return [{"assignments": assignments, "sample_ids": sorted(sample_ids)}]

    raw_groups = incompatible.get("minimum_requirement_partition_groups", [])
    groups: list[dict[str, Any]] = []
    assigned_samples: set[str] = set()
    for raw in raw_groups:
        assignments = {row["gate_id"]: row["branch_index"] for row in raw.get("assignments", [])}
        members = sorted(raw.get("sample_ids", []))
        groups.append({"assignments": assignments, "sample_ids": members})
        assigned_samples.update(members)
    if not groups:
        raise ValueError(f"incompatible partition {key} has no exact requirement groups")

    for sample_id in sample_ids:
        vector = vectors[sample_id]
        if vector and sample_id not in assigned_samples:
            raise ValueError(f"required sample {sample_id} missing from exact partition groups")
    unconstrained = sorted(set(sample_ids) - assigned_samples)
    groups.sort(key=lambda row: (tuple(sorted(row["assignments"].items())), tuple(row["sample_ids"])))
    groups[0]["sample_ids"] = sorted(groups[0]["sample_ids"] + unconstrained)
    return groups


def analyze(
    sample_gate_rows: list[dict[str, Any]],
    local_sample_rows: list[dict[str, Any]],
    local_gate_rows: list[dict[str, Any]],
    incompatible_rows: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    partition_samples: dict[tuple[str, str], list[str]] = defaultdict(list)
    vectors: dict[str, dict[int, int]] = {}
    symbol_states: dict[str, dict[str, str]] = {}
    sample_rows: dict[str, dict[str, Any]] = {}
    gate_templates: dict[tuple[str, int], dict[str, Any]] = {}
    for row in sample_gate_rows:
        sample_id = row["sample_id"]
        key = (row["source_unit_id"], row["repository_scope"])
        partition_samples[key].append(sample_id)
        vectors[sample_id] = requirement_vector(row)
        symbol_states[sample_id] = sample_direct_symbol_states(row)
        sample_rows[sample_id] = row
        for gate in row.get("gates", []):
            gate_templates.setdefault((row["source_unit_id"], gate["gate_id"]), gate)

    local_status = {row["sample_id"]: row["overall_status"] for row in local_sample_rows}
    unresolved_symbols_by_sample: dict[str, set[str]] = defaultdict(set)
    for row in local_gate_rows:
        for condition in row.get("condition_evidence", []):
            for symbol_row in condition.get("symbols", []):
                if symbol_row.get("resolution") != "local_source":
                    unresolved_symbols_by_sample[row["sample_id"]].add(symbol_row["symbol"])

    incompatible_by_key = {
        (row["source_unit_id"], row["repository_scope"]): row for row in incompatible_rows
    }
    views: list[dict[str, Any]] = []
    assignments_out: list[dict[str, Any]] = []
    view_count_by_partition: Counter[int] = Counter()
    sample_status_counts: Counter[str] = Counter()

    for key in sorted(partition_samples):
        source_unit_id, repository_scope = key
        sample_ids = sorted(partition_samples[key])
        gate_groups = build_groups(key, sample_ids, vectors, incompatible_by_key.get(key))
        groups: list[dict[str, Any]] = []
        for gate_group in gate_groups:
            status_buckets: dict[str, list[str]] = defaultdict(list)
            for sample_id in gate_group["sample_ids"]:
                status = sample_selection_status(local_status.get(sample_id), bool(vectors[sample_id]))
                bucket = (
                    "blocked" if status == "blocked_local_target_conflict"
                    else "deferred" if status == "deferred_boundary_or_structure"
                    else "selected"
                )
                status_buckets[bucket].append(sample_id)
            for bucket in ("selected", "blocked", "deferred"):
                bucket_members = status_buckets.get(bucket, [])
                if not bucket_members:
                    continue
                for members in exact_state_compatible_partition(bucket_members, symbol_states):
                    assignments = merge_requirements(vectors[sample_id] for sample_id in members)
                    merged_states: dict[str, str] = {}
                    for sample_id in members:
                        if not state_vectors_compatible(merged_states, symbol_states[sample_id]):
                            raise ValueError(f"macro-state partition conflict in {key}")
                        merged_states.update(symbol_states[sample_id])
                    groups.append({
                        "assignments": assignments,
                        "symbol_states": merged_states,
                        "sample_ids": members,
                        "selection_bucket": bucket,
                    })
        groups.sort(key=lambda row: (
            {"selected": 0, "blocked": 1, "deferred": 2}[row["selection_bucket"]],
            tuple(sorted(row["assignments"].items())),
            tuple(sorted(row["symbol_states"].items())),
            tuple(row["sample_ids"]),
        ))
        view_count_by_partition[len(groups)] += 1
        for group_index, group in enumerate(groups):
            assignments = dict(sorted(group["assignments"].items()))
            merged_symbol_states = dict(sorted(group["symbol_states"].items()))
            view_id = deterministic_view_id(
                source_unit_id, repository_scope, assignments, merged_symbol_states, group["selection_bucket"]
            )
            assumptions: list[dict[str, Any]] = []
            for gate_id, branch_index in assignments.items():
                gate = gate_templates.get((source_unit_id, gate_id))
                if gate is not None:
                    assumption = direct_defined_assumption(gate, branch_index)
                    if assumption is not None:
                        assumptions.append(assumption)
            members = sorted(group["sample_ids"])
            selected_members: list[str] = []
            blocked_members: list[str] = []
            deferred_members: list[str] = []
            external_unknown_symbols: set[str] = set()
            for sample_id in members:
                status = sample_selection_status(local_status.get(sample_id), bool(vectors[sample_id]))
                sample_status_counts[status] += 1
                selected_view_id: str | None = view_id
                if status == "blocked_local_target_conflict":
                    selected_view_id = None
                    blocked_members.append(sample_id)
                elif status == "deferred_boundary_or_structure":
                    selected_view_id = None
                    deferred_members.append(sample_id)
                else:
                    selected_members.append(sample_id)
                external_unknown_symbols.update(unresolved_symbols_by_sample.get(sample_id, set()))
                assignments_out.append({
                    "sample_id": sample_id,
                    "source_unit_id": source_unit_id,
                    "repository_scope": repository_scope,
                    "candidate_view_id": view_id,
                    "selected_view_id": selected_view_id,
                    "selection_status": status,
                    "provisional_branch_requirements": [
                        {"gate_id": gate_id, "branch_index": branch_index}
                        for gate_id, branch_index in sorted(vectors[sample_id].items())
                    ],
                })
            view_status = (
                "selected_target_compatible_partial"
                if selected_members and assignments
                else "selected_unconstrained_partial"
                if selected_members
                else "blocked_or_deferred_only"
            )
            views.append({
                "view_id": view_id,
                "source_unit_id": source_unit_id,
                "repository_scope": repository_scope,
                "view_index_within_partition": group_index,
                "selection_status": view_status,
                "candidate_sample_count": len(members),
                "selected_sample_count": len(selected_members),
                "candidate_sample_ids": members,
                "selected_sample_ids": selected_members,
                "blocked_sample_ids": blocked_members,
                "deferred_sample_ids": deferred_members,
                "branch_assignments": [
                    {"gate_id": gate_id, "branch_index": branch_index, "reason": "target_requirement"}
                    for gate_id, branch_index in assignments.items()
                ],
                "gate_macro_assumptions": sorted(
                    assumptions, key=lambda row: (row["gate_id"], row["symbol"])
                ),
                "symbol_state_assumptions": [
                    {
                        "symbol": symbol,
                        "required_state": state,
                        "reason": "target_requirement_consistency",
                        "evidence_strength": "constraint_derived_assumption",
                    }
                    for symbol, state in merged_symbol_states.items()
                ],
                "upstream_nonlocal_symbols": sorted(external_unknown_symbols),
                "remaining_external_unknown_symbols": sorted(
                    external_unknown_symbols - set(merged_symbol_states)
                ),
                "is_complete_materialization_environment": False,
                "materialization_effect": "none",
            })

    assignments_out.sort(key=lambda row: row["sample_id"])
    views.sort(key=lambda row: (row["source_unit_id"], row["repository_scope"], row["view_index_within_partition"]))
    view_ids = [row["view_id"] for row in views]
    candidate_sample_ids = [row["sample_id"] for row in assignments_out]
    summary = {
        "schema_version": SCHEMA_VERSION,
        "selector": {"name": SELECTOR_NAME, "version": SELECTOR_VERSION},
        "dataset": "primevul",
        "scope": {
            "label_blind": True,
            "method_span_asserted": False,
            "materialization_performed": False,
            "source_unit_repository_scope_partition_key": ["source_unit_id", "repository_scope"],
            "view_semantics": (
                "partial deterministic target-compatible branch-requirement views refined by direct macro-state "
                "consistency; unrelated/external-unknown preprocessor gates are not assigned in selector v1"
            ),
            "source_local_precedence": "source-local conflicts block sample selection; local lifecycle evidence is never overridden",
            "target_requirement_semantics": "provisional target branch requirements are hard compatibility constraints",
            "environment_prior_semantics": "macro_environment_inference_audit_v2 is provenance/audit-only and contributes no hard branch assignment in selector v1",
            "unconstrained_sample_semantics": "samples with no target-relevant gates receive one deterministic empty-requirement candidate view",
        },
        "counts": {
            "samples": len(assignments_out),
            "source_unit_repository_scope_partitions": len(partition_samples),
            "incompatible_source_unit_repository_scope_partitions": len(incompatible_by_key),
            "macro_views": len(views),
            "view_count_per_partition_distribution": {
                str(key): value for key, value in sorted(view_count_by_partition.items())
            },
            "sample_selection_status": dict(sorted(sample_status_counts.items())),
            "views_with_target_branch_assignments": sum(bool(row["branch_assignments"]) for row in views),
            "views_with_direct_gate_macro_assumptions": sum(bool(row["gate_macro_assumptions"]) for row in views),
            "views_with_symbol_state_assumptions": sum(bool(row["symbol_state_assumptions"]) for row in views),
            "views_blocked_or_deferred_only": sum(row["selection_status"] == "blocked_or_deferred_only" for row in views),
        },
        "count_invariants": {
            "all_samples_have_one_candidate_view": len(candidate_sample_ids) == len(set(candidate_sample_ids)),
            "view_ids_unique": len(view_ids) == len(set(view_ids)),
            "sample_count_matches_target_rows": len(assignments_out) == len(sample_gate_rows),
            "blocked_or_deferred_samples_have_no_selected_view": all(
                row["selected_view_id"] is None
                for row in assignments_out
                if row["selection_status"] in {"blocked_local_target_conflict", "deferred_boundary_or_structure"}
            ),
            "selected_samples_have_selected_view": all(
                row["selected_view_id"] is not None
                for row in assignments_out
                if row["selection_status"] not in {"blocked_local_target_conflict", "deferred_boundary_or_structure"}
            ),
            "all_sample_requirements_are_subsets_of_candidate_view": True,
            "all_views_have_consistent_direct_symbol_states": all(
                len({item["required_state"] for item in row["symbol_state_assumptions"] if item["symbol"] == symbol}) <= 1
                for row in views
                for symbol in {item["symbol"] for item in row["symbol_state_assumptions"]}
            ),
            "selected_views_have_no_blocked_or_deferred_candidates": all(
                not row["blocked_sample_ids"] and not row["deferred_sample_ids"]
                for row in views if row["selected_sample_ids"]
            ),
        },
    }
    view_by_id = {row["view_id"]: {item["gate_id"]: item["branch_index"] for item in row["branch_assignments"]} for row in views}
    for row in assignments_out:
        view_assignments = view_by_id[row["candidate_view_id"]]
        requirements = {item["gate_id"]: item["branch_index"] for item in row["provisional_branch_requirements"]}
        if any(view_assignments.get(gate_id) != branch for gate_id, branch in requirements.items()):
            summary["count_invariants"]["all_sample_requirements_are_subsets_of_candidate_view"] = False
            break
    failed = [name for name, ok in summary["count_invariants"].items() if not ok]
    if failed:
        raise ValueError(f"macro view selector invariants failed: {failed}")
    return summary, views, assignments_out


def validate_inputs(args: argparse.Namespace) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    target = json.loads(args.target_audit_summary.read_text(encoding="utf-8"))
    local_summary = json.loads(args.local_summary.read_text(encoding="utf-8"))
    environment = json.loads(args.environment_summary.read_text(encoding="utf-8"))
    if target.get("audit") != {"name": "target_macro_context_audit", "version": 3} or target.get("schema_version") != 4:
        raise ValueError("selector v1 requires target_macro_context_audit v3 schema 4")
    if local_summary.get("audit") != {"name": "local_macro_sufficiency_audit", "version": 2} or local_summary.get("schema_version") != 3:
        raise ValueError("selector v1 requires local_macro_sufficiency_audit v2 schema 3")
    if environment.get("audit") != {"name": "macro_environment_inference_audit", "version": 2} or environment.get("schema_version") != 2:
        raise ValueError("selector v1 requires macro_environment_inference_audit v2 schema 2")
    if environment.get("policy", {}).get("selection_effect") is not False:
        raise ValueError("environment audit must remain selection-effect false")
    checks = [
        (args.sample_gates, target["artifacts"]["sample_gates.jsonl"]["sha256"], "sample_gates"),
        (args.sample_sufficiency, local_summary["artifacts"]["sample_sufficiency.jsonl"]["sha256"], "sample_sufficiency"),
        (args.gate_sufficiency, local_summary["artifacts"]["gate_sufficiency.jsonl"]["sha256"], "gate_sufficiency"),
        (args.incompatible_partitions, local_summary["artifacts"]["incompatible_source_unit_repository_scope_partitions.jsonl"]["sha256"], "incompatible_partitions"),
    ]
    for path, expected, label in checks:
        if sha256_file(path) != expected:
            raise ValueError(f"{label} SHA does not match upstream summary")
    if sha256_file(args.target_audit_summary) != local_summary["inputs"]["target_audit_summary_sha256"]:
        raise ValueError("target audit summary SHA does not match local sufficiency input")
    if sha256_file(args.local_summary) != environment["inputs"]["local_sufficiency_summary_sha256"]:
        raise ValueError("local sufficiency summary SHA does not match environment audit input")
    return target, local_summary, environment


def build(args: argparse.Namespace) -> dict[str, Any]:
    target, local_summary, environment = validate_inputs(args)
    summary, views, sample_assignments = analyze(
        list(iter_jsonl(args.sample_gates)),
        list(iter_jsonl(args.sample_sufficiency)),
        list(iter_jsonl(args.gate_sufficiency)),
        list(iter_jsonl(args.incompatible_partitions)),
    )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    artifacts: dict[str, dict[str, Any]] = {}
    for filename, rows in (
        ("macro_views.jsonl", views),
        ("sample_view_assignments.jsonl", sample_assignments),
    ):
        count, digest = write_jsonl(args.output_dir / filename, rows)
        artifacts[filename] = {"rows": count, "sha256": digest}
    summary["inputs"] = {
        "sample_gates_sha256": sha256_file(args.sample_gates),
        "target_audit_summary_sha256": sha256_file(args.target_audit_summary),
        "sample_sufficiency_sha256": sha256_file(args.sample_sufficiency),
        "gate_sufficiency_sha256": sha256_file(args.gate_sufficiency),
        "incompatible_partitions_sha256": sha256_file(args.incompatible_partitions),
        "local_sufficiency_summary_sha256": sha256_file(args.local_summary),
        "environment_summary_sha256": sha256_file(args.environment_summary),
    }
    summary["upstream"] = {
        "target_macro_context_audit": target["audit"],
        "target_macro_context_schema_version": target["schema_version"],
        "local_macro_sufficiency_audit": local_summary["audit"],
        "local_macro_sufficiency_schema_version": local_summary["schema_version"],
        "macro_environment_inference_audit": environment["audit"],
        "macro_environment_inference_schema_version": environment["schema_version"],
    }
    summary["artifacts"] = artifacts
    (args.output_dir / "summary.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return summary


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Select deterministic partial target-compatible macro views")
    parser.add_argument("--sample-gates", type=Path, required=True)
    parser.add_argument("--target-audit-summary", type=Path, required=True)
    parser.add_argument("--sample-sufficiency", type=Path, required=True)
    parser.add_argument("--gate-sufficiency", type=Path, required=True)
    parser.add_argument("--incompatible-partitions", type=Path, required=True)
    parser.add_argument("--local-summary", type=Path, required=True)
    parser.add_argument("--environment-summary", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args()


def main() -> None:
    summary = build(parse_args())
    print(json.dumps({**summary["counts"], "status": "PASS"}, sort_keys=True))


if __name__ == "__main__":
    main()
