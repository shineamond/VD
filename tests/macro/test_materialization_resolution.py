from __future__ import annotations

import unittest

from sympy import And, Eq, Gt, Ne, Or

from pipeline.macro.analyze_local_macro_sufficiency import MacroState
from pipeline.macro.materialization_resolution import (
    builtin_initial_states,
    language_evidence_from_path,
    resolve_local_closure,
    resolve_sat_entailment_pass,
)
from pipeline.macro.select_macro_view_sat import dvar, vvar


def condition_branch(index: int, line: int, text: str, tokens: list[str], symbols: list[str], *, kind: str = "if") -> dict:
    return {
        "branch_index": index,
        "kind": kind,
        "directive_start_line": line,
        "directive_end_line": line,
        "body_start_line": line + 1,
        "body_end_line": line + 1,
        "condition_raw": text,
        "condition_normalized": text,
        "condition_class": "defined_only" if "defined" in tokens else "identifier",
        "condition_features": {
            "has_arithmetic_or_bitwise": False,
            "has_boolean_operator": False,
            "has_comparison": any(token in {"<", "<=", ">", ">=", "==", "!="} for token in tokens),
            "has_defined": "defined" in tokens,
            "has_helper_call": False,
            "has_unary_not": "!" in tokens,
            "has_value_identifier": any(symbol in tokens for symbol in symbols),
        },
        "condition_symbols": {
            "all": symbols,
            "defined": symbols if "defined" in tokens else [],
            "value_identifiers": [] if "defined" in tokens else symbols,
        },
        "condition_tokens": tokens,
    }


def gate(gate_id: int, line: int, branches: list[dict], *, parent_gate_id=None, depth=0, endif_line=None) -> dict:
    return {
        "gate_id": gate_id,
        "if_directive_line": line,
        "endif_line": endif_line if endif_line is not None else max(b["body_end_line"] for b in branches) + 1,
        "parent_gate_id": parent_gate_id,
        "depth": depth,
        "branches": branches,
    }


class MaterializationResolutionTests(unittest.TestCase):
    def test_local_closure_resolves_no_branch(self) -> None:
        row = {
            "gates": [gate(1, 2, [condition_branch(0, 2, "defined(DEBUG)", ["defined", "(", "DEBUG", ")"], ["DEBUG"])])],
            "macro_operations": [
                {"name": "DEBUG", "kind": "undef", "line": 1, "end_line": 1, "gate_path": []}
            ],
        }
        known: dict[int, int | None] = {}
        records = resolve_local_closure(row, known)
        self.assertIn(1, known)
        self.assertIsNone(known[1])
        self.assertEqual(records[0]["outcome"], "no_branch")
        self.assertIsNone(records[0]["branch_index"])

    def test_local_closure_propagates_selected_parent_define(self) -> None:
        parent = gate(1, 1, [condition_branch(0, 1, "A", ["A"], ["A"])], endif_line=4)
        child_condition = condition_branch(0, 5, "X", ["X"], ["X"])
        row = {
            "gates": [parent, gate(2, 5, [child_condition], endif_line=7)],
            "macro_operations": [
                {
                    "name": "X",
                    "kind": "define",
                    "line": 2,
                    "end_line": 2,
                    "value_raw": "1",
                    "function_like": False,
                    "gate_path": [{"gate_id": 1, "branch_index": 0}],
                }
            ],
        }
        known: dict[int, int | None] = {1: 0}
        records = resolve_local_closure(row, known)
        self.assertEqual(known[2], 0)
        self.assertEqual(records[0]["resolution"], "source_local_closure")

    def test_sat_entailment_uses_relation_not_witness_value(self) -> None:
        branch = condition_branch(0, 10, "X != 0", ["X", "!=", "0"], ["X"])
        branch["condition_class"] = "comparison"
        row = {"gates": [gate(1, 10, [branch])], "macro_operations": []}
        formula = And(Gt(vvar("X"), 3), Or(dvar("X"), Eq(vvar("X"), 0)))
        known: dict[int, int | None] = {}
        records = resolve_sat_entailment_pass(row, known, formula, {"X"})
        self.assertEqual(known[1], 0)
        self.assertEqual(records[0]["resolution"], "entailed_by_view_constraints")

    def test_sat_entailment_does_not_export_model_choice(self) -> None:
        branch = condition_branch(0, 10, "X == 4", ["X", "==", "4"], ["X"])
        branch["condition_class"] = "comparison"
        row = {"gates": [gate(1, 10, [branch])], "macro_operations": []}
        formula = And(Gt(vvar("X"), 3), Or(dvar("X"), Eq(vvar("X"), 0)))
        known: dict[int, int | None] = {}
        records = resolve_sat_entailment_pass(row, known, formula, {"X"})
        self.assertEqual(records, [])
        self.assertNotIn(1, known)

    def test_cpp_builtin_definedness_resolves_without_standard_value(self) -> None:
        profile = {
            "languages": {
                "cpp": {"initial_macro_states": {"__cplusplus": {"kind": "defined", "value_raw": None}}}
            }
        }
        branch = condition_branch(0, 2, "defined(__cplusplus)", ["defined", "(", "__cplusplus", ")"], ["__cplusplus"])
        row = {"gates": [gate(1, 2, [branch])], "macro_operations": []}
        known: dict[int, int | None] = {}
        records = resolve_local_closure(row, known, builtin_initial_states(profile, "cpp"))
        self.assertEqual(known[1], 0)
        self.assertEqual(records[0]["resolution"], "frontend_builtin_profile")

    def test_c_builtin_marks_cplusplus_undefined(self) -> None:
        profile = {"languages": {"c": {"initial_macro_states": {"__cplusplus": {"kind": "undefined"}}}}}
        branch = condition_branch(0, 2, "defined(__cplusplus)", ["defined", "(", "__cplusplus", ")"], ["__cplusplus"])
        row = {"gates": [gate(1, 2, [branch])], "macro_operations": []}
        known: dict[int, int | None] = {}
        resolve_local_closure(row, known, builtin_initial_states(profile, "c"))
        self.assertIsNone(known[1])

    def test_language_resolution_is_extension_only(self) -> None:
        profile = {"language_resolution": {"extensions": {".c": "c", ".cpp": "cpp"}}}
        self.assertEqual(language_evidence_from_path("src/a.c", profile).language, "c")
        self.assertEqual(language_evidence_from_path("src/a.cpp", profile).language, "cpp")
        self.assertIsNone(language_evidence_from_path("include/a.h", profile).language)
        self.assertIsNone(language_evidence_from_path(None, profile).language)


if __name__ == "__main__":
    unittest.main()
