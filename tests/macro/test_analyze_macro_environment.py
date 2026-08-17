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


def macro():
    return {
        "source_unit_id": "file_x",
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


class MacroEnvironmentTests(unittest.TestCase):
    def test_candidate_policy_accepts_strict_consensus(self):
        self.assertEqual(m.candidate_policy(repo()), (True, []))

    def test_candidate_policy_rejects_undef_and_function_like(self):
        row = repo()
        row["undef_source_unit_support"] = 1
        row["function_like_define_operations"] = 1
        eligible, reasons = m.candidate_policy(row)
        self.assertFalse(eligible)
        self.assertIn("undef_activity", reasons)
        self.assertIn("function_like_macro", reasons)

    def test_repository_candidate_can_support_requirement_in_audit(self):
        result = m.infer_gate(
            gate(), macro()["gates"][0],
            {("github.com/acme/demo", "FEATURE"): repo()},
        )
        self.assertEqual(result["status"], "inferred_repository_environment_supports_requirement")
        self.assertEqual(result["inferred_branch_index"], 0)
        self.assertEqual(result["promoted_symbols"], ["FEATURE"])

    def test_repository_candidate_conflict_is_reported(self):
        result = m.infer_gate(
            gate(required=1), macro()["gates"][0],
            {("github.com/acme/demo", "FEATURE"): repo()},
        )
        self.assertEqual(result["status"], "inferred_repository_environment_conflicts_requirement")

    def test_plain_external_remains_unknown(self):
        row = gate(resolution="external_unknown")
        row["condition_evidence"][0]["symbols"][0]["states"] = [{"kind": "external_unknown"}]
        result = m.infer_gate(row, macro()["gates"][0], {})
        self.assertEqual(result["status"], "requires_external_unknown")

    def test_local_resolution_is_never_promoted(self):
        row = gate(status="resolved_from_local_source", resolution="local_source")
        row["resolved_branch_index"] = 0
        result = m.infer_gate(
            row, macro()["gates"][0],
            {("github.com/acme/demo", "FEATURE"): repo()},
        )
        self.assertEqual(result["status"], "preserved_source_local_resolution")
        self.assertEqual(result["promoted_symbols"], [])


if __name__ == "__main__":
    unittest.main()
