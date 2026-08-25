from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "pipeline/macro/analyze_local_macro_sufficiency.py"
spec = importlib.util.spec_from_file_location("analyze_local_macro_sufficiency", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


def repository_row(symbol: str, value: str = "1", support: int = 3) -> dict:
    return {
        "repository_context": "github.com/acme/demo",
        "symbol": symbol,
        "source_unit_support": support,
        "define_source_unit_support": support,
        "undef_source_unit_support": 0,
        "define_operations": support,
        "function_like_define_operations": 0,
        "has_value_conflict": False,
        "dominant_define_value": value,
        "dominant_define_value_ratio": 1.0,
    }


def operation(
    line: int,
    name: str,
    kind: str = "define",
    value: str | None = "1",
    gate_path: list[dict] | None = None,
) -> dict:
    return {
        "line": line,
        "end_line": line,
        "name": name,
        "kind": kind,
        "value_raw": value if kind == "define" else None,
        "function_like": False,
        "parameters_raw": None,
        "gate_path": gate_path or [],
    }


def condition(
    branch_index: int,
    text: str,
    tokens: list[str],
    symbols: list[str],
    condition_class: str = "defined_only",
) -> dict:
    return {
        "branch_index": branch_index,
        "kind": "if" if branch_index == 0 else "elif",
        "condition": text,
        "condition_class": condition_class,
        "condition_features": {},
        "defined_symbols": symbols if "defined" in tokens else [],
        "value_identifiers": [] if "defined" in tokens else symbols,
        "symbols": symbols,
        "condition_tokens": tokens,
    }


def gate(
    relation: str = "controls_relevance_span_inclusion",
    target_branch: int | None = 0,
    conditions: list[dict] | None = None,
    branches: list[tuple[int, str]] | None = None,
    gate_id: int = 1,
    start: int = 20,
    end: int | None = 30,
    boundary_kind: str | None = None,
) -> dict:
    branch_specs = branches or [(0, "if"), (1, "else")]
    return {
        "gate_id": gate_id,
        "parent_gate_id": None,
        "depth": 0,
        "gate_start_line": start,
        "gate_end_line": end,
        "relation": relation,
        "boundary_crossing_kind": boundary_kind,
        "overlapping_branch_indexes": [index for index, _ in branch_specs],
        "target_branch_indexes": [] if target_branch is None else [target_branch],
        "relevant_condition_branch_indexes": [row["branch_index"] for row in (conditions or [])],
        "branch_relations": [
            {
                "branch_index": index,
                "kind": kind,
                "body_start_line": start + index + 1,
                "body_end_line": end - 1 if isinstance(end, int) else 60,
                "relation": "branch_contains_span",
            }
            for index, kind in branch_specs
        ],
        "conditions": conditions or [],
        "defined_symbols": sorted({s for row in (conditions or []) for s in row["defined_symbols"]}),
        "value_identifiers": sorted({s for row in (conditions or []) for s in row["value_identifiers"]}),
        "symbols": sorted({s for row in (conditions or []) for s in row["symbols"]}),
    }


def sample(gates: list[dict], sample_id: str = "primevul_1", source_unit_id: str = "file_primevul_demo") -> dict:
    return {
        "sample_id": sample_id,
        "source_unit_id": source_unit_id,
        "benchmark_project": "demo",
        "repository_context": "github.com/acme/demo",
        "repository_scope": "repository:github.com/acme/demo",
        "source_mode": "full_file",
        "relevance_span": {"kind": "verified_snippet_match", "start_line": 21, "end_line": 22},
        "macro_structure_status": "valid",
        "relevant_gate_count": len(gates),
        "relevant_gate_relations": sorted({g["relation"] for g in gates}),
        "boundary_crossing_kinds": sorted(
            {g["boundary_crossing_kind"] for g in gates if g.get("boundary_crossing_kind")}
        ),
        "boundary_evidence_class": None,
        "target_relevant_symbols": sorted({s for g in gates for s in g["symbols"]}),
        "target_relevant_defined_symbols": [],
        "target_relevant_value_identifiers": [],
        "gates": gates,
    }


def macro_row(operations: list[dict], gates: list[dict] | None = None, source_unit_id: str = "file_primevul_demo") -> dict:
    return {
        "source_unit_id": source_unit_id,
        "benchmark_projects": ["demo"],
        "repository_contexts": ["github.com/acme/demo"],
        "source_mode": "full_file",
        "line_count": 100,
        "structure_status": "valid",
        "structure_errors": [],
        "macro_operations": operations,
        "gates": gates or [],
    }


class LocalMacroSufficiencyTests(unittest.TestCase):
    def test_unconditional_define_resolves_required_defined_branch(self) -> None:
        c = condition(0, "defined(FEATURE)", ["defined", "(", "FEATURE", ")"], ["FEATURE"])
        g = gate(conditions=[c])
        row = m.analyze_gate(sample([g]), g, macro_row([operation(5, "FEATURE")]), {}, {1: 0})
        self.assertEqual(row["status"], "resolved_from_local_source")
        self.assertEqual(row["resolved_branch_index"], 0)
        self.assertTrue(row["condition_evidence"][0]["evaluated_outcome"])

    def test_unconditional_undef_resolves_else_branch(self) -> None:
        c = condition(0, "defined(FEATURE)", ["defined", "(", "FEATURE", ")"], ["FEATURE"])
        g = gate(target_branch=1, conditions=[c])
        row = m.analyze_gate(
            sample([g]), g, macro_row([operation(5, "FEATURE", kind="undef", value=None)]), {}, {1: 1}
        )
        self.assertEqual(row["status"], "resolved_from_local_source")
        self.assertEqual(row["resolved_branch_index"], 1)

    def test_absent_local_state_requires_external_environment(self) -> None:
        c = condition(0, "defined(FEATURE)", ["defined", "(", "FEATURE", ")"], ["FEATURE"])
        g = gate(conditions=[c])
        row = m.analyze_gate(sample([g]), g, macro_row([]), {}, {1: 0})
        self.assertEqual(row["status"], "requires_external_environment")
        self.assertEqual(row["unresolved_reason"], "external_symbol_state")

    def test_conditional_local_define_remains_unresolved_when_path_unknown(self) -> None:
        c = condition(0, "defined(FEATURE)", ["defined", "(", "FEATURE", ")"], ["FEATURE"])
        g = gate(conditions=[c])
        ops = [operation(5, "FEATURE", gate_path=[{"gate_id": 99, "branch_index": 0}])]
        row = m.analyze_gate(sample([g]), g, macro_row(ops), {}, {1: 0})
        self.assertEqual(row["status"], "requires_external_environment")
        self.assertEqual(row["unresolved_reason"], "conditional_local_state")

    def test_known_branch_filters_inactive_operation(self) -> None:
        states, evidence = m.local_symbol_states(
            [operation(5, "FEATURE", gate_path=[{"gate_id": 7, "branch_index": 1}])],
            "FEATURE",
            20,
            {7: 0},
        )
        self.assertEqual(states, {m.EXTERNAL})
        self.assertEqual(evidence, [])

    def test_repository_consensus_is_candidate_only_when_unit_has_no_symbol_operations(self) -> None:
        c = condition(0, "defined(FEATURE)", ["defined", "(", "FEATURE", ")"], ["FEATURE"])
        g = gate(conditions=[c])
        evidence = {("github.com/acme/demo", "FEATURE"): repository_row("FEATURE")}
        row = m.analyze_gate(sample([g]), g, macro_row([]), evidence, {1: 0})
        self.assertEqual(row["status"], "requires_external_environment")
        self.assertEqual(row["unresolved_reason"], "repository_consensus_candidate_only")
        self.assertIsNone(row["resolved_branch_index"])

    def test_repository_consensus_does_not_require_every_condition_unit_to_define_symbol(self) -> None:
        c = condition(0, "defined(FEATURE)", ["defined", "(", "FEATURE", ")"], ["FEATURE"])
        g = gate(conditions=[c])
        evidence_row = repository_row("FEATURE", support=5)
        evidence_row["define_source_unit_support"] = 2
        evidence = {("github.com/acme/demo", "FEATURE"): evidence_row}
        row = m.analyze_gate(sample([g]), g, macro_row([]), evidence, {1: 0})
        self.assertEqual(row["status"], "requires_external_environment")
        self.assertEqual(row["unresolved_reason"], "repository_consensus_candidate_only")

    def test_repository_consensus_requires_at_least_two_defining_units(self) -> None:
        evidence_row = repository_row("FEATURE", support=5)
        evidence_row["define_source_unit_support"] = 1
        resolution = m.resolve_symbol_state([], evidence_row, "FEATURE", 20, {})
        self.assertEqual(resolution["resolution"], "external_unknown")

    def test_repository_consensus_does_not_override_later_local_header_guard_define(self) -> None:
        resolution = m.resolve_symbol_state(
            [operation(21, "FEATURE")],
            repository_row("FEATURE"),
            "FEATURE",
            20,
            {},
        )
        self.assertEqual(resolution["resolution"], "external_unknown")

    def test_integer_object_like_define_resolves_comparison(self) -> None:
        c = condition(
            0,
            "LEVEL >= 2",
            ["LEVEL", ">=", "2"],
            ["LEVEL"],
            condition_class="comparison",
        )
        g = gate(conditions=[c])
        row = m.analyze_gate(sample([g]), g, macro_row([operation(5, "LEVEL", value="3")]), {}, {1: 0})
        self.assertEqual(row["status"], "resolved_from_local_source")
        self.assertTrue(row["condition_evidence"][0]["evaluated_outcome"])

    def test_deterministic_local_state_that_selects_other_branch_is_conflict(self) -> None:
        c = condition(0, "FEATURE", ["FEATURE"], ["FEATURE"], condition_class="identifier")
        g = gate(conditions=[c], target_branch=0)
        row = m.analyze_gate(sample([g]), g, macro_row([operation(5, "FEATURE", value="0")]), {}, {1: 0})
        self.assertEqual(row["status"], "conflicting_local_state")
        self.assertEqual(row["resolved_branch_index"], 1)

    def test_boundary_crossing_is_deferred_without_evaluation(self) -> None:
        g = gate(
            relation="boundary_crossing",
            target_branch=None,
            boundary_kind="tail_boundary_crossing",
        )
        row = m.analyze_gate(sample([g]), g, macro_row([]), {}, {})
        self.assertEqual(row["status"], "boundary_crossing_deferred")
        self.assertEqual(row["condition_evidence"], [])

    def test_deterministic_compatible_partition_merges_partial_vectors(self) -> None:
        vectors = {
            "primevul_1": {1: 0},
            "primevul_2": {2: 1},
            "primevul_3": {1: 1},
        }
        views = m.deterministic_compatible_partition(vectors)
        self.assertEqual(len(views), 2)
        self.assertEqual(views[0]["assignments"], {1: 0, 2: 1})
        self.assertEqual(views[0]["sample_ids"], ["primevul_1", "primevul_2"])
        self.assertEqual(views[1]["assignments"], {1: 1})

    def test_exact_partition_can_exceed_per_gate_branch_lower_bound(self) -> None:
        vectors = {
            "primevul_1": {1: 0, 2: 0},
            "primevul_2": {1: 1, 3: 0},
            "primevul_3": {2: 1, 3: 1},
        }
        greedy = m.deterministic_compatible_partition(vectors)
        exact = m.exact_minimum_compatible_partition(vectors, 2, len(greedy))
        self.assertEqual(len(exact), 3)
        self.assertEqual(sorted(len(group["sample_ids"]) for group in exact), [1, 1, 1])

    def test_same_blob_different_repository_scopes_do_not_form_incompatible_scope(self) -> None:
        c = condition(0, "defined(FEATURE)", ["defined", "(", "FEATURE", ")"], ["FEATURE"])
        left_gate = gate(conditions=[c], target_branch=0, gate_id=1)
        right_gate = gate(conditions=[c], target_branch=1, gate_id=1)
        left = sample([left_gate], "primevul_1")
        right = sample([right_gate], "primevul_2")
        right["benchmark_project"] = "other"
        right["repository_context"] = "github.com/acme/other"
        right["repository_scope"] = "repository:github.com/acme/other"
        macro_gate = {
            "gate_id": 1, "parent_gate_id": None, "depth": 0,
            "if_directive_line": 20, "endif_line": 30,
            "branches": [
                {"branch_index": 0, "kind": "if", "condition_class": "defined_only",
                 "condition_symbols": {"all": ["FEATURE"], "defined": ["FEATURE"], "value_identifiers": []}},
                {"branch_index": 1, "kind": "else", "condition_class": None,
                 "condition_symbols": {"all": [], "defined": [], "value_identifiers": []}},
            ],
        }
        macro = macro_row([], [macro_gate])
        macro["benchmark_projects"] = ["demo", "other"]
        macro["repository_contexts"] = ["github.com/acme/demo", "github.com/acme/other"]
        summary, _, _, _, incompatible = m.analyze([left, right], [macro], [])
        self.assertEqual(
            summary["counts"]["incompatible_relevance_branches"][
                "source_unit_repository_scope_partitions"
            ],
            0,
        )
        self.assertNotIn("incompatible_relevance_branch_repository_scopes", summary["counts"])
        self.assertEqual(incompatible, [])

    def test_analyze_reports_incompatible_view_bounds(self) -> None:
        c = condition(0, "defined(FEATURE)", ["defined", "(", "FEATURE", ")"], ["FEATURE"])
        gate0 = gate(conditions=[c], target_branch=0, gate_id=1)
        gate1 = gate(conditions=[c], target_branch=1, gate_id=1)
        macro_gate = {
            "gate_id": 1,
            "parent_gate_id": None,
            "depth": 0,
            "if_directive_line": 20,
            "endif_line": 30,
            "branches": [
                {
                    "branch_index": 0,
                    "kind": "if",
                    "condition_class": "defined_only",
                    "condition_symbols": {"all": ["FEATURE"], "defined": ["FEATURE"], "value_identifiers": []},
                },
                {
                    "branch_index": 1,
                    "kind": "else",
                    "condition_class": None,
                    "condition_symbols": {"all": [], "defined": [], "value_identifiers": []},
                },
            ],
        }
        rows = [sample([gate0], "primevul_1"), sample([gate1], "primevul_2")]
        summary, _, _, _, incompatible = m.analyze(rows, [macro_row([], [macro_gate])], [])
        self.assertEqual(len(incompatible), 1)
        self.assertEqual(incompatible[0]["view_count_lower_bound"], 2)
        self.assertEqual(incompatible[0]["deterministic_greedy_view_upper_bound"], 2)
        self.assertTrue(incompatible[0]["view_count_exact_under_simple_bounds"])
        self.assertEqual(incompatible[0]["minimum_compatible_requirement_partition_count"], 2)
        self.assertEqual(
            summary["counts"]["incompatible_relevance_branches"][
                "source_unit_repository_scope_partitions"
            ],
            1,
        )


if __name__ == "__main__":
    unittest.main()
