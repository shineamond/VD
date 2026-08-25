from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "pipeline/macro/analyze_target_macro_context.py"
spec = importlib.util.spec_from_file_location("analyze_target_macro_context", MODULE_PATH)
assert spec and spec.loader
analyze_target_macro_context = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyze_target_macro_context)


def condition_branch(
    index: int,
    kind: str,
    body_start: int,
    body_end: int,
    condition: str | None,
    symbols: list[str],
) -> dict:
    return {
        "branch_index": index,
        "kind": kind,
        "directive_start_line": body_start - 1,
        "directive_end_line": body_start - 1,
        "body_start_line": body_start,
        "body_end_line": body_end,
        "condition_normalized": condition,
        "condition_class": "identifier" if condition is not None else None,
        "condition_features": {
            "has_defined": False,
            "has_value_identifier": bool(symbols),
            "has_helper_call": False,
            "has_comparison": False,
            "has_arithmetic_or_bitwise": False,
            "has_boolean_operator": False,
            "has_unary_not": False,
        },
        "condition_symbols": {
            "defined": [],
            "value_identifiers": symbols,
            "all": symbols,
        },
    }


def macro_row(source_unit_id: str = "file_primevul_demo") -> dict:
    return {
        "source_unit_id": source_unit_id,
        "benchmark_projects": ["demo"],
        "repository_contexts": ["github.com/acme/demo"],
        "source_mode": "full_file",
        "line_count": 60,
        "structure_status": "valid",
        "structure_errors": [],
        "gates": [
            {
                "gate_id": 1,
                "parent_gate_id": None,
                "depth": 0,
                "if_directive_line": 9,
                "endif_line": 31,
                "branches": [
                    condition_branch(0, "if", 10, 20, "FEATURE", ["FEATURE"]),
                    condition_branch(1, "else", 22, 30, None, []),
                ],
            },
            {
                "gate_id": 2,
                "parent_gate_id": 1,
                "depth": 1,
                "if_directive_line": 13,
                "endif_line": 16,
                "branches": [
                    condition_branch(0, "if", 14, 15, "INNER", ["INNER"]),
                ],
            },
        ],
    }


def full_context(sample_id: str, start: int, end: int) -> dict:
    return {
        "id": sample_id,
        "label": 1,
        "benchmark_project": "demo",
        "repository_context": "github.com/acme/demo",
        "repository_scope": "repository:github.com/acme/demo",
        "source_unit_id": "file_primevul_demo",
        "source_mode": "full_file",
        "snippet_match_start_line": start,
        "snippet_match_end_line": end,
    }


class TargetMacroContextAuditTests(unittest.TestCase):
    def test_gate_relations_and_shared_view_incompatibility(self) -> None:
        contexts = [
            full_context("primevul_1", 12, 18),
            full_context("primevul_2", 24, 25),
            full_context("primevul_3", 40, 45),
        ]
        summary, samples, symbols, ambiguous = analyze_target_macro_context.analyze(
            contexts, [macro_row()]
        )
        by_id = {row["sample_id"]: row for row in samples}

        first = by_id["primevul_1"]
        self.assertNotIn("label", first)
        self.assertEqual(first["benchmark_project"], "demo")
        self.assertEqual(first["repository_context"], "github.com/acme/demo")
        self.assertEqual(first["relevance_span"]["kind"], "verified_snippet_match")
        self.assertEqual(first["relevant_gate_count"], 2)
        self.assertEqual(
            [gate["relation"] for gate in first["gates"]],
            ["controls_relevance_span_inclusion", "internal_to_relevance_span"],
        )
        self.assertEqual(first["target_relevant_symbols"], ["FEATURE", "INNER"])

        second_gate = by_id["primevul_2"]["gates"][0]
        self.assertEqual(second_gate["relation"], "controls_relevance_span_inclusion")
        self.assertEqual(second_gate["target_branch_indexes"], [1])
        self.assertEqual(second_gate["relevant_condition_branch_indexes"], [0])
        self.assertEqual(second_gate["symbols"], ["FEATURE"])

        self.assertEqual(by_id["primevul_3"]["relevant_gate_count"], 0)
        symbol_map = {row["symbol"]: row for row in symbols}
        self.assertEqual(symbol_map["FEATURE"]["relevant_sample_support"], 2)
        self.assertEqual(symbol_map["INNER"]["relevant_sample_support"], 1)
        self.assertEqual(summary["counts"]["incompatible_relevance_branches"]["gate_pairs"], 1)
        self.assertEqual(summary["counts"]["incompatible_relevance_branches"]["source_unit_repository_scope_partitions"], 1)
        self.assertEqual(summary["counts"]["incompatible_relevance_branches"]["samples"], 2)
        self.assertEqual(len(ambiguous), 1)
        self.assertIn("incompatible_relevance_branches", ambiguous[0]["reasons"])
        required = ambiguous[0]["incompatible_gates"][0]["required_branches"]
        self.assertEqual([row["branch_index"] for row in required], [0, 1])

    def test_tail_boundary_crossing_is_provisional_evidence(self) -> None:
        contexts = [full_context("primevul_1", 9, 12)]
        summary, samples, _, ambiguous = analyze_target_macro_context.analyze(
            contexts, [macro_row()]
        )
        gate = samples[0]["gates"][0]
        self.assertEqual(gate["relation"], "boundary_crossing")
        self.assertEqual(gate["boundary_crossing_kind"], "tail_boundary_crossing")
        self.assertEqual(samples[0]["boundary_evidence_class"], "tail_boundary_crossing")
        self.assertEqual(summary["counts"]["samples"]["with_boundary_crossing"], 1)
        self.assertEqual(
            summary["counts"]["gate_relations"]["boundary_crossing_pairs_by_kind"],
            {"tail_boundary_crossing": 1},
        )
        self.assertNotIn("boundary_crossing_gate_pairs_by_kind", summary["counts"])
        self.assertEqual(summary["counts"]["source_unit_repository_scope_partitions"]["with_boundary_crossing"], 1)
        self.assertEqual(summary["counts"]["source_unit_repository_scope_partitions"]["with_malformed_overlap"], 0)
        self.assertEqual(len(ambiguous), 1)
        self.assertIn("relevance_span_boundary_crossing", ambiguous[0]["reasons"])
        self.assertEqual(ambiguous[0]["boundary_crossing_sample_ids"], ["primevul_1"])
        self.assertEqual(ambiguous[0]["malformed_overlap_sample_ids"], [])

    def test_head_and_branch_fragment_boundary_kinds(self) -> None:
        head = analyze_target_macro_context.classify_gate(macro_row()["gates"][0], 15, 35)
        self.assertIsNotNone(head)
        assert head is not None
        self.assertEqual(head["relation"], "boundary_crossing")
        self.assertEqual(head["boundary_crossing_kind"], "head_boundary_crossing")

        fragment = analyze_target_macro_context.classify_gate(macro_row()["gates"][0], 18, 24)
        self.assertIsNotNone(fragment)
        assert fragment is not None
        self.assertEqual(fragment["relation"], "boundary_crossing")
        self.assertEqual(fragment["boundary_crossing_kind"], "branch_fragment_inside_gate")

    def test_sample_with_head_and_tail_crossings_gets_combined_class(self) -> None:
        row = macro_row()
        row["gates"] = [
            {
                "gate_id": 1,
                "parent_gate_id": None,
                "depth": 0,
                "if_directive_line": 5,
                "endif_line": 12,
                "branches": [condition_branch(0, "if", 6, 11, "A", ["A"])],
            },
            {
                "gate_id": 2,
                "parent_gate_id": None,
                "depth": 0,
                "if_directive_line": 20,
                "endif_line": 30,
                "branches": [condition_branch(0, "if", 21, 29, "B", ["B"])],
            },
        ]
        summary, samples, _, _ = analyze_target_macro_context.analyze(
            [full_context("primevul_1", 10, 25)], [row]
        )
        self.assertEqual(
            samples[0]["boundary_crossing_kinds"],
            ["head_boundary_crossing", "tail_boundary_crossing"],
        )
        self.assertEqual(
            samples[0]["boundary_evidence_class"], "head_and_tail_boundary_crossing"
        )
        self.assertEqual(
            summary["counts"]["gate_relations"]["boundary_crossing_samples_by_class"],
            {"head_and_tail_boundary_crossing": 1},
        )

    def test_malformed_overlap_is_not_counted_as_boundary_crossing(self) -> None:
        row = macro_row()
        row["structure_status"] = "malformed"
        row["structure_errors"] = [{"kind": "unclosed_gate", "line": 9, "gate_id": 1}]
        row["gates"] = [
            {
                "gate_id": 1,
                "parent_gate_id": None,
                "depth": 0,
                "if_directive_line": 9,
                "endif_line": None,
                "branches": [condition_branch(0, "if", 10, 60, "FEATURE", ["FEATURE"])],
            }
        ]
        summary, samples, _, ambiguous = analyze_target_macro_context.analyze(
            [full_context("primevul_1", 12, 18)], [row]
        )
        self.assertEqual(samples[0]["gates"][0]["relation"], "malformed_overlap")
        self.assertIsNone(samples[0]["boundary_evidence_class"])
        self.assertEqual(summary["counts"]["source_unit_repository_scope_partitions"]["with_boundary_crossing"], 0)
        self.assertEqual(summary["counts"]["source_unit_repository_scope_partitions"]["with_malformed_overlap"], 1)
        self.assertNotIn("relevance_span_boundary_crossing", ambiguous[0]["reasons"])
        self.assertEqual(ambiguous[0]["boundary_crossing_sample_ids"], [])
        self.assertEqual(ambiguous[0]["malformed_overlap_sample_ids"], ["primevul_1"])

    def test_same_source_blob_different_repository_scopes_do_not_conflict(self) -> None:
        left = full_context("primevul_1", 12, 18)
        right = full_context("primevul_2", 24, 25)
        right["benchmark_project"] = "other"
        right["repository_context"] = "github.com/acme/other"
        right["repository_scope"] = "repository:github.com/acme/other"
        row = macro_row()
        row["benchmark_projects"] = ["demo", "other"]
        row["repository_contexts"] = ["github.com/acme/demo", "github.com/acme/other"]
        summary, _, _, attention = analyze_target_macro_context.analyze([left, right], [row])
        self.assertEqual(summary["counts"]["source_unit_repository_scope_partitions"]["total"], 2)
        self.assertNotIn("repository_scopes", summary["counts"])
        self.assertEqual(summary["counts"]["incompatible_relevance_branches"]["source_unit_repository_scope_partitions"], 0)
        self.assertEqual(attention, [])

    def test_canonical_snippet_uses_entire_source_as_relevance_span(self) -> None:
        row = macro_row("snippet_primevul_9")
        row["source_mode"] = "canonical_snippet"
        context = {
            "id": "primevul_9",
            "label": 0,
            "benchmark_project": "demo",
            "repository_context": "github.com/acme/demo",
            "repository_scope": "repository:github.com/acme/demo",
            "source_unit_id": "snippet_primevul_9",
            "source_mode": "canonical_snippet",
        }
        _, samples, _, _ = analyze_target_macro_context.analyze([context], [row])
        self.assertEqual(
            samples[0]["relevance_span"],
            {"kind": "canonical_snippet_source", "start_line": 1, "end_line": 60},
        )
        self.assertEqual(
            {gate["relation"] for gate in samples[0]["gates"]},
            {"internal_to_relevance_span"},
        )

    def test_missing_verified_span_fails_closed(self) -> None:
        context = {
            "id": "primevul_1",
            "benchmark_project": "demo",
            "repository_context": "github.com/acme/demo",
            "repository_scope": "repository:github.com/acme/demo",
            "source_unit_id": "file_primevul_demo",
            "source_mode": "full_file",
        }
        with self.assertRaisesRegex(ValueError, "invalid verified snippet span"):
            analyze_target_macro_context.analyze([context], [macro_row()])


if __name__ == "__main__":
    unittest.main()
