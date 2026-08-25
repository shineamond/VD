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
    repository_context: str = "github.com/acme/demo",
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
        "benchmark_projects": ["demo"],
        "repository_contexts": [repository_context],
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
        (
            summary, symbols, symbol_repository_contexts, conditions, heterogeneous, unresolved
        ) = analyze_macro_corpus.analyze(rows)

        self.assertEqual(summary["counts"]["source_units"]["total"], 2)
        self.assertEqual(summary["counts"]["source_units"]["features"]["with_gates"], 2)
        self.assertEqual(summary["counts"]["conditions"]["total"], 2)
        self.assertEqual(summary["counts"]["symbols"]["heterogeneity"]["global"], 1)
        self.assertEqual(summary["counts"]["symbols"]["repository_context_pairs"], 1)
        self.assertEqual(summary["counts"]["symbols"]["heterogeneity"]["repository_context_pairs"], 1)
        self.assertEqual(summary["counts"]["source_units"]["by_source_mode"], {"canonical_snippet": 1, "full_file": 1})
        self.assertEqual(len(conditions), 2)
        self.assertEqual(conditions[0]["defined_symbols"], [])
        self.assertEqual(conditions[0]["value_identifiers"], ["FEATURE"])
        self.assertTrue(conditions[0]["condition_features"]["has_value_identifier"])
        self.assertEqual(summary["counts"]["conditions"]["feature_occurrences"]["has_value_identifier"], 2)
        self.assertEqual(unresolved, [])

        feature = symbols[0]
        self.assertEqual(feature["symbol"], "FEATURE")
        self.assertEqual(feature["define_values"], {"1": 1, "2": 1})
        self.assertTrue(feature["has_value_conflict"])
        self.assertTrue(feature["has_define_undef_activity"])
        self.assertEqual(feature["heterogeneous_repository_context_count"], 1)
        self.assertFalse(feature["all_repository_contexts_homogeneous"])
        self.assertTrue(symbol_repository_contexts[0]["is_heterogeneous"])
        self.assertEqual(heterogeneous, [feature])

    def test_cross_repository_value_heterogeneity_can_be_repository_homogeneous(self) -> None:
        rows = [
            index_row("unit_1", "1", repository_context="github.com/acme/alpha"),
            index_row("unit_2", "2", repository_context="github.com/acme/beta"),
        ]
        (
            summary, symbols, symbol_repository_contexts, _, heterogeneous, _
        ) = analyze_macro_corpus.analyze(rows)
        feature = symbols[0]
        self.assertTrue(feature["has_value_conflict"])
        self.assertTrue(feature["all_repository_contexts_homogeneous"])
        self.assertTrue(feature["cross_repository_context_only_value_heterogeneity"])
        self.assertEqual(feature["heterogeneous_repository_context_count"], 0)
        self.assertEqual(summary["counts"]["symbols"]["heterogeneity"]["global_with_all_repository_contexts_homogeneous"], 1)
        self.assertEqual(summary["counts"]["symbols"]["heterogeneity"]["cross_repository_context_only_value"], 1)
        self.assertEqual(len(symbol_repository_contexts), 2)
        self.assertTrue(all(not row["is_heterogeneous"] for row in symbol_repository_contexts))
        self.assertEqual(heterogeneous, [feature])

    def test_one_source_blob_can_contribute_to_multiple_repository_contexts_without_double_counting_global_facts(self) -> None:
        row = index_row("unit_1", "1")
        row["repository_contexts"] = ["github.com/acme/a", "github.com/acme/b"]
        summary, symbols, repository_rows, _, _, _ = analyze_macro_corpus.analyze([row])
        self.assertEqual(summary["counts"]["source_units"]["total"], 1)
        self.assertEqual(summary["counts"]["macro_facts"]["defines"], 1)
        self.assertEqual(summary["counts"]["symbols"]["repository_context_pairs"], 2)
        self.assertEqual({r["repository_context"] for r in repository_rows}, {"github.com/acme/a", "github.com/acme/b"})
        self.assertEqual(symbols[0]["repository_context_support"], 2)

    def test_structure_errors_are_written_to_unresolved(self) -> None:
        row = index_row("unit_1", "1")
        row["structure_status"] = "malformed"
        row["structure_errors"] = [{"line": 1, "kind": "unclosed_gate"}]
        summary, _, _, _, _, unresolved = analyze_macro_corpus.analyze([row])
        self.assertEqual(summary["counts"]["source_units"]["structure_status"], {"malformed": 1})
        self.assertEqual(unresolved[0]["kind"], "preprocessor_structure_error")


if __name__ == "__main__":
    unittest.main()
