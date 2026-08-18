from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "pipeline/macro/analyze_macro_environment.py"
spec = importlib.util.spec_from_file_location("analyze_macro_environment", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


def repo(symbol="FEATURE", value="1"):
    return {
        "repository_context": "github.com/acme/demo",
        "symbol": symbol,
        "source_unit_support": 3,
        "define_source_unit_support": 3,
        "undef_source_unit_support": 0,
        "dominant_define_value": value,
        "dominant_define_value_ratio": 1.0,
        "function_like_define_operations": 0,
        "evidence_class": "repository_defined_consensus_candidate",
        "selection_effect": "none",
    }


def macro(with_define=True):
    ops = []
    if with_define:
        ops = [{"name": "FEATURE", "kind": "define", "line": 1, "value_raw": "1", "function_like": False}]
    return {
        "source_unit_id": "file_x",
        "macro_operations": ops,
        "gates": [{
            "gate_id": 1,
            "branches": [
                {"branch_index": 0, "kind": "if", "condition_tokens": ["defined", "(", "FEATURE", ")"]},
                {"branch_index": 1, "kind": "else", "condition_tokens": []},
            ],
        }],
    }


def gate(status="requires_external_environment", required=0, resolution="repository_consensus_candidate"):
    return {
        "sample_id": "primevul_1",
        "source_unit_id": "file_x",
        "repository_context": "github.com/acme/demo",
        "repository_scope": "repository:github.com/acme/demo",
        "gate_id": 1,
        "relation": "controls_relevance_span_inclusion",
        "required_branch_index": required,
        "resolved_branch_index": None,
        "status": status,
        "condition_evidence": [{"branch_index": 0, "symbols": [{
            "symbol": "FEATURE",
            "resolution": resolution,
            "states": [{"kind": "defined", "value_raw": "1", "function_like": False}],
        }]}],
    }


def role_candidate(path="src/demo.c"):
    return {
        "repository_context": "github.com/acme/demo",
        "project_file_path": path,
        "symbol": "FEATURE",
        "dominant_define_value": "1",
        "assignment_candidate_eligible": True,
    }


class MacroEnvironmentTests(unittest.TestCase):
    def test_repository_prior_policy_accepts_strict_consensus(self):
        self.assertEqual(m.repository_prior_policy(repo()), (True, []))

    def test_repository_prior_policy_rejects_undef_and_function_like(self):
        row = repo()
        row["undef_source_unit_support"] = 1
        row["function_like_define_operations"] = 1
        eligible, reasons = m.repository_prior_policy(row)
        self.assertFalse(eligible)
        self.assertIn("undef_activity", reasons)
        self.assertIn("function_like_macro", reasons)

    def test_translation_unit_role_requires_same_path_support(self):
        rows = m.translation_unit_role_rows(
            [macro(with_define=True), {**macro(with_define=False), "source_unit_id": "file_y"}],
            [
                {"id": "primevul_1", "source_unit_id": "file_x", "repository_context": "github.com/acme/demo", "project_file_path": "src/demo.c"},
                {"id": "primevul_2", "source_unit_id": "file_y", "repository_context": "github.com/acme/demo", "project_file_path": "dcraw/demo.c"},
            ],
            [repo()],
        )
        by_path = {row["project_file_path"]: row for row in rows}
        self.assertFalse(by_path["src/demo.c"]["assignment_candidate_eligible"])
        self.assertFalse(by_path["dcraw/demo.c"]["assignment_candidate_eligible"])

    def test_role_prior_can_support_requirement(self):
        result = m.infer_gate(
            gate(), macro()["gates"][0],
            {("github.com/acme/demo", "src/demo.c", "FEATURE"): role_candidate()},
            "src/demo.c",
        )
        self.assertEqual(result["status"], "translation_unit_prior_supports_requirement")
        self.assertEqual(result["accepted_branch_index"], 0)
        self.assertEqual(result["prior_symbols"], ["FEATURE"])

    def test_target_conflicting_prior_is_rejected_not_accepted(self):
        result = m.infer_gate(
            gate(required=1), macro()["gates"][0],
            {("github.com/acme/demo", "src/demo.c", "FEATURE"): role_candidate()},
            "src/demo.c",
        )
        self.assertEqual(result["status"], "translation_unit_prior_rejected_target_conflict")
        self.assertEqual(result["evaluated_prior_branch_index"], 0)
        self.assertIsNone(result["accepted_branch_index"])

    def test_wrong_translation_unit_path_does_not_use_prior(self):
        result = m.infer_gate(
            gate(), macro()["gates"][0],
            {("github.com/acme/demo", "src/demo.c", "FEATURE"): role_candidate()},
            "dcraw/demo.c",
        )
        self.assertEqual(result["status"], "requires_external_unknown")
        self.assertEqual(result["prior_symbols"], [])

    def test_plain_external_remains_unknown(self):
        row = gate(resolution="external_unknown")
        row["condition_evidence"][0]["symbols"][0]["states"] = [{"kind": "external_unknown"}]
        result = m.infer_gate(row, macro()["gates"][0], {}, "src/demo.c")
        self.assertEqual(result["status"], "requires_external_unknown")

    def test_conditional_local_state_is_never_replaced_by_role_prior(self):
        row = gate(resolution="conditional_local_state")
        row["condition_evidence"][0]["symbols"][0]["states"] = [
            {"kind": "defined", "value_raw": "1", "function_like": False},
            {"kind": "external_unknown"},
        ]
        result = m.infer_gate(
            row, macro()["gates"][0],
            {("github.com/acme/demo", "src/demo.c", "FEATURE"): role_candidate()},
            "src/demo.c",
        )
        self.assertEqual(result["status"], "requires_external_unknown")
        self.assertEqual(result["prior_symbols"], [])

    def test_local_resolution_is_never_overridden(self):
        row = gate(status="resolved_from_local_source", resolution="local_source")
        row["resolved_branch_index"] = 0
        result = m.infer_gate(
            row, macro()["gates"][0],
            {("github.com/acme/demo", "src/demo.c", "FEATURE"): role_candidate()},
            "src/demo.c",
        )
        self.assertEqual(result["status"], "preserved_source_local_resolution")
        self.assertEqual(result["prior_symbols"], [])


if __name__ == "__main__":
    unittest.main()
