from __future__ import annotations

import unittest

from sympy import And, Eq, Gt, Ne, Not, Or, S

from pipeline.macro.analyze_local_macro_sufficiency import MacroState
from pipeline.macro.materialization_resolution import (
    builtin_initial_states,
    language_evidence_from_path,
    resolve_a1_external_default_closure,
    resolve_h4_source_helper_closure,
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


    def test_a1_defaults_pure_external_identifier_to_undefined(self) -> None:
        branch = condition_branch(0, 2, "DEBUG", ["DEBUG"], ["DEBUG"])
        row = {"gates": [gate(1, 2, [branch])], "macro_operations": []}
        known: dict[int, int | None] = {}
        records = resolve_a1_external_default_closure(row, known, S.true, set())
        self.assertIsNone(known[1])
        self.assertEqual(records[0]["resolution"], "external_default_undefined")
        self.assertEqual(records[0]["assumed_undefined_symbols"], ["DEBUG"])
        self.assertEqual(records[0]["evidence_sources"], ["external_default_undefined"])

    def test_a1_does_not_default_conditional_local_state(self) -> None:
        parent = gate(1, 1, [condition_branch(0, 1, "PARENT", ["PARENT"], ["PARENT"])], endif_line=4)
        child = gate(2, 5, [condition_branch(0, 5, "X", ["X"], ["X"])], endif_line=7)
        row = {
            "gates": [parent, child],
            "macro_operations": [{
                "name": "X",
                "kind": "define",
                "line": 2,
                "end_line": 2,
                "value_raw": "1",
                "function_like": False,
                "gate_path": [{"gate_id": 1, "branch_index": 0}],
            }],
        }
        known: dict[int, int | None] = {}
        # Gate 1 is pure external and can default off. Its branch becomes inactive,
        # after which X is once again purely external at gate 2 and can default off.
        records = resolve_a1_external_default_closure(row, known, S.true, set())
        self.assertIsNone(known[1])
        self.assertIsNone(known[2])
        self.assertEqual([r["resolution"] for r in records], [
            "external_default_undefined", "external_default_undefined"
        ])

        # Before the parent is resolved, X itself is conditional-local and must not
        # be converted to undefined merely because an external state is possible.
        known2: dict[int, int | None] = {}
        row2 = {"gates": [child], "macro_operations": row["macro_operations"]}
        # Reference to unresolved parent keeps the operation conditional even though
        # gate 1 is not part of row2's gate list; test the effective-state primitive.
        from pipeline.macro.materialization_resolution import resolve_effective_macro_state
        resolved = resolve_effective_macro_state(
            row["macro_operations"], "X", 5, known2, default_external_undefined=True
        )
        self.assertIsNone(resolved.state)
        self.assertIn("external_unknown", resolved.evidence_sources)
        self.assertIn("source_local", resolved.evidence_sources)

    def test_a1_leaves_opaque_helper_call_unresolved(self) -> None:
        branch = condition_branch(0, 2, "IS_ENABLED(CONFIG_X)", ["IS_ENABLED", "(", "CONFIG_X", ")"], ["IS_ENABLED", "CONFIG_X"])
        branch["condition_class"] = "helper_like_call"
        branch["condition_features"]["has_helper_call"] = True
        row = {"gates": [gate(1, 2, [branch])], "macro_operations": []}
        known: dict[int, int | None] = {}
        records = resolve_a1_external_default_closure(row, known, S.true, set())
        self.assertEqual(records, [])
        self.assertNotIn(1, known)

    def test_a1_rejects_default_that_conflicts_with_target_formula(self) -> None:
        branch = condition_branch(0, 2, "X", ["X"], ["X"])
        row = {"gates": [gate(1, 2, [branch])], "macro_operations": []}
        known: dict[int, int | None] = {}
        formula = And(dvar("X"), Gt(vvar("X"), 3))
        records = resolve_a1_external_default_closure(row, known, formula, {"X"})
        self.assertEqual(records, [])
        self.assertNotIn(1, known)

    def test_a1_accepts_target_compatible_default(self) -> None:
        branch = condition_branch(0, 2, "defined(X)", ["defined", "(", "X", ")"], ["X"])
        row = {"gates": [gate(1, 2, [branch])], "macro_operations": []}
        known: dict[int, int | None] = {}
        formula = Or(Not(dvar("X")), Eq(vvar("X"), 0))
        records = resolve_a1_external_default_closure(row, known, formula, {"X"})
        self.assertIsNone(known[1])
        self.assertEqual(records[0]["assumed_undefined_symbols"], ["X"])

    def test_a1_parent_reopens_h1_source_local_closure(self) -> None:
        parent = gate(1, 1, [condition_branch(0, 1, "EXT", ["EXT"], ["EXT"])], endif_line=4)
        child = gate(2, 5, [condition_branch(0, 5, "X", ["X"], ["X"])], endif_line=7)
        row = {
            "gates": [parent, child],
            "macro_operations": [
                {
                    "name": "X",
                    "kind": "define",
                    "line": 2,
                    "end_line": 2,
                    "value_raw": "1",
                    "function_like": False,
                    "gate_path": [{"gate_id": 1, "branch_index": 0}],
                },
                {
                    "name": "X",
                    "kind": "define",
                    "line": 4,
                    "end_line": 4,
                    "value_raw": "1",
                    "function_like": False,
                    "gate_path": [],
                },
            ],
        }
        # Parent defaults to no-branch. The unconditional define at line 4 then
        # makes the later child hard-resolvable in the same A1/H1 fixpoint.
        known: dict[int, int | None] = {}
        records = resolve_a1_external_default_closure(row, known, S.true, set())
        self.assertIsNone(known[1])
        self.assertEqual(known[2], 0)
        by_gate = {record["gate_id"]: record for record in records}
        self.assertEqual(by_gate[1]["resolution"], "external_default_undefined")
        self.assertEqual(by_gate[2]["resolution"], "source_local_closure")

    def test_h4_exact_source_helper_resolution(self) -> None:
        branch = condition_branch(0, 10, "ENCODE(2, 1, 0) == 20100", ["ENCODE", "(", "2", ",", "1", ",", "0", ")", "==", "20100"], ["ENCODE"])
        branch["condition_class"] = "helper_like_call"
        branch["condition_features"]["has_helper_call"] = True
        row = {
            "gates": [gate(1, 10, [branch])],
            "macro_operations": [{
                "name": "ENCODE", "kind": "define", "line": 1, "end_line": 1,
                "parameters_raw": "major, minor, micro",
                "value_raw": "((major) * 10000 + (minor) * 100 + micro)",
                "function_like": True, "gate_path": [],
            }],
        }
        known: dict[int, int | None] = {}
        records = resolve_h4_source_helper_closure(row, known, S.true, set())
        self.assertEqual(known[1], 0)
        self.assertEqual(records[0]["resolution"], "source_helper_semantics")
        self.assertEqual(records[0]["source_helper_semantics"][0]["helper"], "ENCODE")
        self.assertRegex(records[0]["source_helper_semantics"][0]["definition_sha256"], r"^[0-9a-f]{64}$")

    def test_h4_same_helper_name_different_source_definitions(self) -> None:
        branch = condition_branch(0, 10, "HELPER(1)", ["HELPER", "(", "1", ")"], ["HELPER"])
        branch["condition_class"] = "helper_like_call"
        branch["condition_features"]["has_helper_call"] = True
        def run(body: str):
            row = {
                "gates": [gate(1, 10, [branch])],
                "macro_operations": [{
                    "name": "HELPER", "kind": "define", "line": 1, "end_line": 1,
                    "parameters_raw": "x", "value_raw": body, "function_like": True, "gate_path": [],
                }],
            }
            known: dict[int, int | None] = {}
            records = resolve_h4_source_helper_closure(row, known, S.true, set())
            return known[1], records[0]["source_helper_semantics"][0]["definition_sha256"]
        outcome_true, hash_true = run("1")
        outcome_false, hash_false = run("0")
        self.assertEqual(outcome_true, 0)
        self.assertIsNone(outcome_false)
        self.assertNotEqual(hash_true, hash_false)

    def test_h4_missing_helper_definition_remains_unresolved(self) -> None:
        branch = condition_branch(0, 10, "MISSING(1)", ["MISSING", "(", "1", ")"], ["MISSING"])
        branch["condition_class"] = "helper_like_call"
        branch["condition_features"]["has_helper_call"] = True
        row = {"gates": [gate(1, 10, [branch])], "macro_operations": []}
        known: dict[int, int | None] = {}
        self.assertEqual(resolve_h4_source_helper_closure(row, known, S.true, set()), [])
        self.assertNotIn(1, known)

    def test_h4_does_not_override_target_state(self) -> None:
        branch = condition_branch(0, 10, "HELPER(X)", ["HELPER", "(", "X", ")"], ["HELPER", "X"])
        branch["condition_class"] = "helper_like_call"
        branch["condition_features"]["has_helper_call"] = True
        row = {
            "gates": [gate(1, 10, [branch])],
            "macro_operations": [{
                "name": "HELPER", "kind": "define", "line": 1, "end_line": 1,
                "parameters_raw": "x", "value_raw": "1", "function_like": True, "gate_path": [],
            }],
        }
        known: dict[int, int | None] = {}
        records = resolve_h4_source_helper_closure(row, known, dvar("X"), {"X"})
        self.assertEqual(records, [])
        self.assertNotIn(1, known)

    def test_h4_parent_unlocks_downstream_h1(self) -> None:
        parent_branch = condition_branch(0, 2, "HELPER(1)", ["HELPER", "(", "1", ")"], ["HELPER"])
        parent_branch["body_start_line"] = 3
        parent_branch["body_end_line"] = 4
        parent_branch["condition_class"] = "helper_like_call"
        parent_branch["condition_features"]["has_helper_call"] = True
        parent = gate(1, 2, [parent_branch], endif_line=5)
        child = gate(2, 8, [condition_branch(0, 8, "X", ["X"], ["X"])], endif_line=10)
        row = {
            "gates": [parent, child],
            "macro_operations": [
                {"name": "HELPER", "kind": "define", "line": 1, "end_line": 1, "parameters_raw": "x", "value_raw": "1", "function_like": True, "gate_path": []},
                {"name": "X", "kind": "define", "line": 3, "end_line": 3, "value_raw": "1", "function_like": False, "gate_path": [{"gate_id": 1, "branch_index": 0}]},
            ],
        }
        known: dict[int, int | None] = {}
        records = resolve_h4_source_helper_closure(row, known, S.true, set())
        self.assertEqual(known, {1: 0, 2: 0})
        by_gate = {record["gate_id"]: record for record in records}
        self.assertEqual(by_gate[1]["resolution"], "source_helper_semantics")
        self.assertEqual(by_gate[2]["resolution"], "source_local_closure")

    def test_a1_conditioned_helper_definition_keeps_assumption_provenance(self) -> None:
        if_branch = condition_branch(0, 1, "defined(FEATURE)", ["defined", "(", "FEATURE", ")"], ["FEATURE"])
        if_branch["body_start_line"] = 2
        if_branch["body_end_line"] = 2
        else_branch = condition_branch(1, 3, "", [], [], kind="else")
        else_branch["body_start_line"] = 4
        else_branch["body_end_line"] = 4
        parent = gate(1, 1, [if_branch, else_branch], endif_line=5)
        helper_branch = condition_branch(0, 8, "HELPER(1)", ["HELPER", "(", "1", ")"], ["HELPER"])
        helper_branch["condition_class"] = "helper_like_call"
        helper_branch["condition_features"]["has_helper_call"] = True
        row = {
            "gates": [parent, gate(2, 8, [helper_branch])],
            "macro_operations": [{
                "name": "HELPER", "kind": "define", "line": 4, "end_line": 4,
                "parameters_raw": "x", "value_raw": "1", "function_like": True,
                "gate_path": [{"gate_id": 1, "branch_index": 1}],
            }],
        }
        known: dict[int, int | None] = {}
        records = resolve_a1_external_default_closure(
            row, known, S.true, set(), allow_source_helpers=True
        )
        by_gate = {record["gate_id"]: record for record in records}
        self.assertEqual(known[1], 1)
        self.assertEqual(known[2], 0)
        self.assertEqual(by_gate[1]["resolution"], "external_default_undefined")
        self.assertEqual(by_gate[2]["resolution"], "external_default_undefined")
        helper = by_gate[2]["source_helper_semantics"][0]
        self.assertTrue(helper["activation_depends_on_a1"])
        self.assertIn("source_helper_semantics", by_gate[2]["evidence_sources"])
        self.assertIn("external_default_undefined", by_gate[2]["evidence_sources"])

    def test_a1_does_not_override_h4_exact_helper_result(self) -> None:
        branch = condition_branch(0, 10, "HELPER(1)", ["HELPER", "(", "1", ")"], ["HELPER"])
        branch["condition_class"] = "helper_like_call"
        branch["condition_features"]["has_helper_call"] = True
        row = {
            "gates": [gate(1, 10, [branch])],
            "macro_operations": [{
                "name": "HELPER", "kind": "define", "line": 1, "end_line": 1,
                "parameters_raw": "x", "value_raw": "1", "function_like": True, "gate_path": [],
            }],
        }
        known: dict[int, int | None] = {}
        hard_records = resolve_h4_source_helper_closure(row, known, S.true, set())
        a1_records = resolve_a1_external_default_closure(row, known, S.true, set())
        self.assertEqual(known[1], 0)
        self.assertEqual(hard_records[0]["resolution"], "source_helper_semantics")
        self.assertEqual(a1_records, [])

    def test_language_resolution_is_extension_only(self) -> None:
        profile = {"language_resolution": {"extensions": {".c": "c", ".cpp": "cpp"}}}
        self.assertEqual(language_evidence_from_path("src/a.c", profile).language, "c")
        self.assertEqual(language_evidence_from_path("src/a.cpp", profile).language, "cpp")
        self.assertIsNone(language_evidence_from_path("include/a.h", profile).language)
        self.assertIsNone(language_evidence_from_path(None, profile).language)


if __name__ == "__main__":
    unittest.main()
