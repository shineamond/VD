from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "pipeline/macro/extract_macro.py"
spec = importlib.util.spec_from_file_location("extract_macro", MODULE_PATH)
assert spec and spec.loader
extract_macro = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = extract_macro
spec.loader.exec_module(extract_macro)


def source_unit() -> dict:
    return {
        "dataset": "primevul",
        "source_unit_id": "unit_1",
        "benchmark_projects": ["demo"],
        "repository_contexts": ["github.com/acme/demo"],
        "source_mode": "full_file",
        "source_sha256": "unused-in-direct-extractor-test",
    }


class MacroExtractorTests(unittest.TestCase):
    def test_extracts_nested_gates_and_macro_operations(self) -> None:
        source = b"""#define FEATURE 1
#if defined(FEATURE)
#define INNER(x) (x)
#if VERSION >= 2 && FEATURE
int x;
#endif
#else
#undef FEATURE
#endif
"""
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        self.assertEqual(row["benchmark_projects"], ["demo"])
        self.assertEqual(row["repository_contexts"], ["github.com/acme/demo"])
        self.assertNotIn("project", row)
        self.assertEqual(row["structure_status"], "valid")
        self.assertEqual(row["stats"]["gates"], 2)
        self.assertEqual(row["stats"]["nested_gates"], 1)
        self.assertEqual(row["stats"]["defines"], 2)
        self.assertEqual(row["stats"]["undefs"], 1)

        outer = row["gates"][0]
        nested = row["gates"][1]
        self.assertEqual(outer["branches"][0]["condition_class"], "defined_only")
        self.assertEqual(nested["branches"][0]["condition_class"], "compound_boolean")
        self.assertEqual(
            nested["branches"][0]["condition_symbols"]["all"],
            ["FEATURE", "VERSION"],
        )
        self.assertEqual(
            outer["branches"][0]["condition_symbols"],
            {"defined": ["FEATURE"], "value_identifiers": [], "all": ["FEATURE"]},
        )
        self.assertEqual(
            nested["branches"][0]["condition_symbols"],
            {
                "defined": [],
                "value_identifiers": ["FEATURE", "VERSION"],
                "all": ["FEATURE", "VERSION"],
            },
        )

        inner_define = row["macro_operations"][1]
        self.assertTrue(inner_define["function_like"])
        self.assertEqual(inner_define["parameters_raw"], "x")
        self.assertEqual(inner_define["gate_path"], [{"gate_id": 1, "branch_index": 0}])

    def test_defined_and_value_identifiers_are_disjoint_by_role(self) -> None:
        source = b"#if defined(FOO) && BAR > VERSION\nint x;\n#endif\n"
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        symbols = row["gates"][0]["branches"][0]["condition_symbols"]
        self.assertEqual(symbols["defined"], ["FOO"])
        self.assertEqual(symbols["value_identifiers"], ["BAR", "VERSION"])
        self.assertEqual(symbols["all"], ["BAR", "FOO", "VERSION"])
        self.assertEqual(
            row["gates"][0]["branches"][0]["condition_features"],
            {
                "has_defined": True,
                "has_value_identifier": True,
                "has_helper_call": False,
                "has_comparison": True,
                "has_arithmetic_or_bitwise": False,
                "has_boolean_operator": True,
                "has_unary_not": False,
            },
        )

    def test_redundant_parentheses_keep_defined_only_shape(self) -> None:
        source = b"#if ((defined(FOO)))\nint x;\n#endif\n"
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        branch = row["gates"][0]["branches"][0]
        self.assertEqual(branch["condition_class"], "defined_only")
        self.assertTrue(branch["condition_features"]["has_defined"])

    def test_negated_identifier_keeps_identifier_shape(self) -> None:
        source = b"#if !(DEBUG)\nint x;\n#endif\n"
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        branch = row["gates"][0]["branches"][0]
        self.assertEqual(branch["condition_class"], "identifier")
        self.assertEqual(branch["condition_symbols"]["value_identifiers"], ["DEBUG"])
        self.assertTrue(branch["condition_features"]["has_unary_not"])

    def test_integer_literal_with_suffix_is_constant(self) -> None:
        source = b"#if ((2UL))\nint x;\n#endif\n"
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        branch = row["gates"][0]["branches"][0]
        self.assertEqual(branch["condition_class"], "constant")

    def test_form_feed_is_whitespace_not_a_line_boundary(self) -> None:
        source = b"banner\fform-feed whitespace\n#if FEATURE\nint x;\n#endif\n"
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        gate = row["gates"][0]
        self.assertEqual(row["line_count"], 4)
        self.assertEqual(gate["if_directive_line"], 2)
        self.assertEqual(gate["branches"][0]["body_start_line"], 3)
        self.assertEqual(gate["branches"][0]["body_end_line"], 3)
        self.assertEqual(gate["endif_line"], 4)

    def test_multiline_condition_uses_backslash_continuation_only(self) -> None:
        source = b"#if defined(A) && \\\n    defined(B)\nint x;\n#endif\n"
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        branch = row["gates"][0]["branches"][0]
        self.assertEqual(branch["directive_start_line"], 1)
        self.assertEqual(branch["directive_end_line"], 2)
        self.assertEqual(branch["condition_symbols"]["all"], ["A", "B"])


    def test_multiline_block_comment_does_not_corrupt_condition(self) -> None:
        source = b"#if 0 /* comment starts\ncontinues */\nint x;\n#endif\n"
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        branch = row["gates"][0]["branches"][0]
        self.assertEqual(branch["condition_normalized"], "0")
        self.assertEqual(branch["condition_class"], "constant")
        self.assertEqual(row["structure_status"], "valid")

    def test_character_constants_are_supported_condition_tokens(self) -> None:
        source = b"#if '\\r' != '\\n'\nint x;\n#endif\n"
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        branch = row["gates"][0]["branches"][0]
        self.assertEqual(branch["condition_class"], "comparison")
        self.assertEqual(branch["condition_parse_status"], "supported_lexical")

    def test_helper_like_condition_with_string_literal_is_supported(self) -> None:
        source = b'#if __has_warning("-Wcomma")\nint x;\n#endif\n'
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        branch = row["gates"][0]["branches"][0]
        self.assertEqual(branch["condition_class"], "helper_like_call")
        self.assertTrue(branch["condition_features"]["has_helper_call"])
        self.assertEqual(branch["condition_parse_status"], "supported_lexical")

    def test_directive_inside_block_comment_is_ignored(self) -> None:
        source = b"/*\n#if HIDDEN\n#endif\n*/\nint x;\n"
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        self.assertEqual(row["stats"]["gates"], 0)
        self.assertEqual(row["structure_status"], "valid")

    def test_reports_unclosed_gate_without_repairing_it(self) -> None:
        source = b"#if FEATURE\nint x;\n"
        row = extract_macro.extract_macro_index(source_unit(), source, "utf-8")
        self.assertEqual(row["structure_status"], "malformed")
        self.assertEqual(row["structure_errors"][0]["kind"], "unclosed_gate")
        self.assertIsNone(row["gates"][0]["endif_line"])

    def test_reports_unexpected_else(self) -> None:
        row = extract_macro.extract_macro_index(source_unit(), b"#else\nint x;\n", "utf-8")
        self.assertEqual(row["structure_status"], "malformed")
        self.assertEqual(row["structure_errors"], [{"line": 1, "kind": "unexpected_else"}])


if __name__ == "__main__":
    unittest.main()
