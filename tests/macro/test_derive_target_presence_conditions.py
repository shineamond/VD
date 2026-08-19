from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "pipeline/macro/derive_target_presence_conditions.py"
spec = importlib.util.spec_from_file_location("derive_target_presence_conditions", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


def gate(target_branch: int, kinds: list[str], conditions: list[tuple[int, str]]) -> dict:
    return {
        "gate_id": 1,
        "relation": "controls_relevance_span_inclusion",
        "target_branch_indexes": [target_branch],
        "branch_relations": [
            {"branch_index": index, "kind": kind}
            for index, kind in enumerate(kinds)
        ],
        "conditions": [
            {
                "branch_index": index,
                "kind": kinds[index],
                "condition": condition,
                "condition_class": "identifier",
                "condition_features": {},
                "symbols": [condition],
            }
            for index, condition in conditions
        ],
    }


class TargetPresenceConditionTests(unittest.TestCase):
    def test_elif_requires_prior_false_and_selected_true(self) -> None:
        terms = m.branch_terms(
            gate(1, ["if", "elif", "else"], [(0, "A"), (1, "B")]),
            None,
        )
        requirements = [
            (term["condition"], term["required_truth"])
            for term in terms
        ]
        self.assertEqual(requirements, [("A", False), ("B", True)])

    def test_else_requires_all_prior_false(self) -> None:
        terms = m.branch_terms(
            gate(2, ["if", "elif", "else"], [(0, "A"), (1, "B")]),
            None,
        )
        requirements = [
            (term["condition"], term["required_truth"])
            for term in terms
        ]
        self.assertEqual(requirements, [("A", False), ("B", False)])


if __name__ == "__main__":
    unittest.main()
