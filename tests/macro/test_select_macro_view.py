from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "pipeline/macro/select_macro_view.py"
spec = importlib.util.spec_from_file_location("select_macro_view", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


def gate(gate_id=1, branch=0, condition="defined(FEATURE)"):
    return {
        "gate_id": gate_id,
        "relation": "controls_relevance_span_inclusion",
        "target_branch_indexes": [branch],
        "branch_relations": [
            {"branch_index": 0, "kind": "if"},
            {"branch_index": 1, "kind": "else"},
        ],
        "conditions": [{
            "branch_index": 0,
            "condition": condition,
            "condition_class": "defined_only",
            "symbols": ["FEATURE"],
        }],
    }


def sample(sample_id, branch=None):
    return {
        "sample_id": sample_id,
        "source_unit_id": "file_x",
        "repository_scope": "repository:github.com/acme/demo",
        "gates": [] if branch is None else [gate(branch=branch)],
    }


def local_sample(sample_id, status):
    return {"sample_id": sample_id, "overall_status": status}


class SelectMacroViewTests(unittest.TestCase):
    def test_defined_assumption_for_if_and_else(self):
        self.assertEqual(
            m.direct_defined_assumption(gate(branch=0), 0)["required_state_at_gate"],
            "defined",
        )
        self.assertEqual(
            m.direct_defined_assumption(gate(branch=1), 1)["required_state_at_gate"],
            "undefined",
        )

    def test_negated_defined_assumption(self):
        row = gate(condition="!defined(FEATURE)")
        self.assertEqual(m.direct_defined_assumption(row, 0)["required_state_at_gate"], "undefined")
        self.assertEqual(m.direct_defined_assumption(row, 1)["required_state_at_gate"], "defined")

    def test_unconstrained_sample_gets_empty_view(self):
        summary, views, assignments = m.analyze([sample("s1")], [], [], [])
        self.assertEqual(len(views), 1)
        self.assertEqual(views[0]["branch_assignments"], [])
        self.assertEqual(assignments[0]["selection_status"], "selected_unconstrained_no_relevant_gates")
        self.assertEqual(summary["counts"]["samples"], 1)

    def test_incompatible_partition_splits_exact_views(self):
        rows = [sample("s0", 0), sample("s1", 1)]
        local_rows = [
            local_sample("s0", "requires_external_environment"),
            local_sample("s1", "requires_external_environment"),
        ]
        incompatible = [{
            "source_unit_id": "file_x",
            "repository_scope": "repository:github.com/acme/demo",
            "minimum_requirement_partition_groups": [
                {"assignments": [{"gate_id": 1, "branch_index": 0}], "sample_ids": ["s0"]},
                {"assignments": [{"gate_id": 1, "branch_index": 1}], "sample_ids": ["s1"]},
            ],
        }]
        summary, views, assignments = m.analyze(rows, local_rows, [], incompatible)
        self.assertEqual(len(views), 2)
        self.assertEqual(summary["counts"]["view_count_per_partition_distribution"], {"2": 1})
        self.assertEqual({row["selected_view_id"] for row in assignments}, {row["view_id"] for row in views})

    def test_local_conflict_blocks_selection(self):
        _, views, assignments = m.analyze(
            [sample("s1", 0)],
            [local_sample("s1", "conflicting_local_state")],
            [],
            [],
        )
        self.assertEqual(assignments[0]["selection_status"], "blocked_local_target_conflict")
        self.assertIsNone(assignments[0]["selected_view_id"])
        self.assertEqual(views[0]["selection_status"], "blocked_or_deferred_only")

    def test_deferred_sample_has_no_selected_view(self):
        _, _, assignments = m.analyze(
            [sample("s1", 0)],
            [local_sample("s1", "boundary_crossing_deferred")],
            [],
            [],
        )
        self.assertEqual(assignments[0]["selection_status"], "deferred_boundary_or_structure")
        self.assertIsNone(assignments[0]["selected_view_id"])

    def test_same_symbol_opposite_states_across_different_gates_split_views(self):
        left = sample("s0")
        left["gates"] = [gate(gate_id=10, branch=0)]
        right = sample("s1")
        right["gates"] = [gate(gate_id=20, branch=1)]
        local_rows = [
            local_sample("s0", "requires_external_environment"),
            local_sample("s1", "requires_external_environment"),
        ]
        summary, views, assignments = m.analyze([left, right], local_rows, [], [])
        self.assertEqual(len(views), 2)
        self.assertEqual(summary["counts"]["view_count_per_partition_distribution"], {"2": 1})
        states = [view["symbol_state_assumptions"][0]["required_state"] for view in views]
        self.assertEqual(sorted(states), ["defined", "undefined"])
        self.assertEqual(len({row["selected_view_id"] for row in assignments}), 2)

    def test_complex_condition_does_not_invent_macro_assumption(self):
        row = gate(condition="defined(FEATURE) && defined(OTHER)")
        row["conditions"][0]["condition_class"] = "compound_boolean"
        row["conditions"][0]["symbols"] = ["FEATURE", "OTHER"]
        self.assertIsNone(m.direct_defined_assumption(row, 0))


if __name__ == "__main__":
    unittest.main()
