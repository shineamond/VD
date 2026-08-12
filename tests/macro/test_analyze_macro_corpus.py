from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "pipeline/macro/analyze_macro_corpus.py"
spec = importlib.util.spec_from_file_location("analyze_macro_corpus", MODULE_PATH)
assert spec and spec.loader
analyze_macro_corpus = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyze_macro_corpus)


def branch(condition: str, classification: str, symbols: list[str]) -> dict:
    return {
        "branch_index": 0,
        "kind": "if",
        "condition_normalized": condition,
        "condition_class": classification,
        "condition_parse_status": "supported_lexical",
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
        "body_start_line": 2,
        "body_end_line": 4,
    }


def index_row(
    source_unit_id: str,
    value: str,
    *,
    source_mode: str = "full_file",
    add_undef: bool = False,
) -> dict:
    operations = [
        {
            "kind": "define",
            "name": "FEATURE",
            "value_raw": value,
            "function_like": False,
        }
    ]
    if add_undef:
        operations.append(
            {
                "kind": "undef",
                "name": "FEATURE",
                "value_raw": None,
                "function_like": False,
            }
        )
    return {
        "source_unit_id": source_unit_id,
        "project": "demo",
        "source_mode": source_mode,
        "structure_status": "valid",
        "structure_errors": [],
        "stats": {
            "gates": 1,
            "nested_gates": 0,
            "branches": 1,
            "conditions": 1,
            "defines": 1,
            "undefs": int(add_undef),
        },
        "gates": [
            {
                "gate_id": 1,
                "depth": 0,
                "branches": [branch("FEATURE", "identifier", ["FEATURE"])],
            }
        ],
        "macro_operations": operations,
    }


class MacroCorpusAuditTests(unittest.TestCase):
    def test_audit_reports_symbol_heterogeneity_and_partition_counts(self) -> None:
        rows = [
            index_row("unit_1", "1"),
            index_row("unit_2", "2", source_mode="canonical_snippet", add_undef=True),
        ]
        summary, symbols, conditions, heterogeneous, unresolved = analyze_macro_corpus.analyze(rows)

        self.assertEqual(summary["counts"]["source_units"], 2)
        self.assertEqual(summary["counts"]["units_with_gates"], 2)
        self.assertEqual(summary["counts"]["conditions"], 2)
        self.assertEqual(summary["counts"]["heterogeneous_symbols"], 1)
        self.assertEqual(summary["counts"]["by_source_mode"], {"canonical_snippet": 1, "full_file": 1})
        self.assertEqual(len(conditions), 2)
        self.assertEqual(conditions[0]["defined_symbols"], [])
        self.assertEqual(conditions[0]["value_identifiers"], ["FEATURE"])
        self.assertTrue(conditions[0]["condition_features"]["has_value_identifier"])
        self.assertEqual(summary["counts"]["condition_feature"]["has_value_identifier"], 2)
        self.assertEqual(unresolved, [])

        feature = symbols[0]
        self.assertEqual(feature["symbol"], "FEATURE")
        self.assertEqual(feature["define_values"], {"1": 1, "2": 1})
        self.assertTrue(feature["has_value_conflict"])
        self.assertTrue(feature["has_define_undef_activity"])
        self.assertEqual(heterogeneous, [feature])

    def test_structure_errors_are_written_to_unresolved(self) -> None:
        row = index_row("unit_1", "1")
        row["structure_status"] = "malformed"
        row["structure_errors"] = [{"line": 1, "kind": "unclosed_gate"}]
        summary, _, _, _, unresolved = analyze_macro_corpus.analyze([row])
        self.assertEqual(summary["counts"]["structure_status"], {"malformed": 1})
        self.assertEqual(unresolved[0]["kind"], "preprocessor_structure_error")


if __name__ == "__main__":
    unittest.main()
