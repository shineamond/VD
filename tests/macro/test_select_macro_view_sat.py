from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

from sympy import And, Not

MODULE_PATH = Path(__file__).resolve().parents[2] / "pipeline/macro/select_macro_view_sat.py"
spec = importlib.util.spec_from_file_location("select_macro_view_sat", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


def condition_term(
    condition: str,
    required_truth: bool = True,
    condition_class: str = "compound_boolean",
    symbols: list[str] | None = None,
    resolutions: list[dict] | None = None,
    features: dict | None = None,
) -> dict:
    return {
        "branch_index": 0,
        "condition": condition,
        "condition_class": condition_class,
        "condition_features": features or {},
        "required_truth": required_truth,
        "symbols": symbols or [],
        "symbol_resolutions": resolutions or [],
    }


def sample_row(sample_id: str, term: dict) -> dict:
    return {
        "sample_id": sample_id,
        "source_unit_id": "u",
        "repository_scope": "r",
        "symbols": term["symbols"],
        "gate_constraints": [
            {"gate_id": 1, "required_branch_index": 0, "terms": [term]}
        ],
        "target_presence_condition": term["condition"],
    }


class SelectMacroViewSatTests(unittest.TestCase):
    def test_defined_and_negated(self) -> None:
        defined = m.Parser("defined(A)").parse()
        undefined = m.Parser("!defined(A)").parse()
        self.assertFalse(m.is_sat(And(defined, Not(m.dvar("A")))))
        self.assertFalse(m.is_sat(And(undefined, m.dvar("A"))))

    def test_bare_identifier_is_numeric_nonzero(self) -> None:
        expression = m.Parser("A").parse()
        self.assertFalse(m.is_sat(And(expression, m.Eq(m.vvar("A"), 0))))

    def test_zero_test_boolean_fast_path(self) -> None:
        expression = m.Parser("A && !B && (C || D)").parse()
        boolean_expression = m.booleanize_zero_tests(expression)
        self.assertTrue(m.satisfiable(boolean_expression) is not False)
        self.assertFalse(m.is_sat(And(expression, m.Eq(m.vvar("A"), 0))))

    def test_nonzero_comparison_stays_on_lra_path(self) -> None:
        expression = m.Parser("A > 3").parse()
        with self.assertRaises(ValueError):
            m.booleanize_zero_tests(expression)

    def test_boolean_and_or(self) -> None:
        expression = m.Parser("defined(A) && (!defined(B) || C > 3)").parse()
        self.assertTrue(m.is_sat(expression))
        self.assertFalse(m.is_sat(And(expression, Not(m.dvar("A")))))

    def test_undefined_implies_numeric_zero(self) -> None:
        row = sample_row(
            "s",
            condition_term("A > 3", condition_class="comparison", symbols=["A"]),
        )
        expression, _ = m.sample_formula(row)
        self.assertFalse(m.is_sat(And(expression, Not(m.dvar("A")))))

    def test_local_undef_can_make_target_unsat(self) -> None:
        resolutions = [
            {
                "symbol": "A",
                "resolution": "local_source",
                "states": [{"kind": "undefined"}],
            }
        ]
        row = sample_row(
            "s",
            condition_term(
                "defined(A)",
                condition_class="defined_only",
                symbols=["A"],
                resolutions=resolutions,
            ),
        )
        expression, _ = m.sample_formula(row)
        self.assertFalse(m.is_sat(expression))

    def test_opposite_defined_states_split(self) -> None:
        left = sample_row(
            "a",
            condition_term("defined(A)", condition_class="defined_only", symbols=["A"]),
        )
        right = sample_row(
            "b",
            condition_term(
                "defined(A)",
                required_truth=False,
                condition_class="defined_only",
                symbols=["A"],
            ),
        )
        formulas = {
            row["sample_id"]: m.sample_formula(row)[0]
            for row in [left, right]
        }
        self.assertEqual(len(m.partition_sat(["a", "b"], formulas)), 2)

    def test_opaque_helper_does_not_entail_macro_state(self) -> None:
        row = sample_row(
            "s",
            condition_term(
                "IS_ENABLED(CONFIG_X)",
                condition_class="helper_like_call",
                symbols=["IS_ENABLED", "CONFIG_X"],
            ),
        )
        expression, stats = m.sample_formula(row)
        self.assertEqual(stats["opaque_terms"], 1)
        self.assertIsNone(m.entailed_defined_state(expression, "CONFIG_X"))

    def test_solver_model_not_environment_truth(self) -> None:
        row = sample_row(
            "s",
            condition_term("defined(A) || defined(B)", symbols=["A", "B"]),
        )
        expression, _ = m.sample_formula(row)
        self.assertIsNone(m.entailed_defined_state(expression, "A"))
        self.assertIsNone(m.entailed_defined_state(expression, "B"))

    def test_local_conflict_blocks_without_baseline_selector(self) -> None:
        row = sample_row(
            "s",
            condition_term("defined(A)", condition_class="defined_only", symbols=["A"]),
        )
        row["constraint_status"] = "constrained"
        summary, views, assignments = m.analyze(
            [row],
            [{"sample_id": "s", "overall_status": "conflicting_local_state"}],
        )
        self.assertEqual(summary["selector"]["version"], 2)
        self.assertEqual(views, [])
        self.assertEqual(assignments[0]["selection_status"], "blocked_local_target_conflict")
        self.assertIsNone(assignments[0]["selected_view_id"])

    def test_deferred_without_baseline_selector(self) -> None:
        row = sample_row(
            "s",
            condition_term("defined(A)", condition_class="defined_only", symbols=["A"]),
        )
        row["constraint_status"] = "constrained"
        _, views, assignments = m.analyze(
            [row],
            [{"sample_id": "s", "overall_status": "boundary_crossing_deferred"}],
        )
        self.assertEqual(views, [])
        self.assertEqual(assignments[0]["selection_status"], "deferred_boundary_or_structure")

    def test_sat_selector_partitions_opposite_requirements_directly(self) -> None:
        left = sample_row(
            "a",
            condition_term("defined(A)", condition_class="defined_only", symbols=["A"]),
        )
        right = sample_row(
            "b",
            condition_term(
                "defined(A)", required_truth=False, condition_class="defined_only", symbols=["A"]
            ),
        )
        for row in (left, right):
            row["constraint_status"] = "constrained"
        local_rows = [
            {"sample_id": "a", "overall_status": "requires_external_environment"},
            {"sample_id": "b", "overall_status": "requires_external_environment"},
        ]
        _, views, assignments = m.analyze([left, right], local_rows)
        self.assertEqual(len(views), 2)
        self.assertEqual(
            {row["selection_status"] for row in assignments},
            {"selected_target_compatible_with_assumptions"},
        )


if __name__ == "__main__":
    unittest.main()
