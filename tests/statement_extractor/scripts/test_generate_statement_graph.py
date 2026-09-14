from __future__ import annotations

import unittest

from pipeline.statement_extract.generate_statement_graph import (
    authoritative_ast_code, label_cfg, project_cfg, source_local, source_statement,
)


class StatementGeneratorRegressionTests(unittest.TestCase):
    def test_authoritative_ast_code_replaces_dot_ellipsis(self) -> None:
        ast_nodes = {"7": {"label": "CALL", "line": 4, "code": "a && ..."}}
        ast_spans = {"7": {
            "label": "CALL", "line_start": 4, "code": "a && b",
        }}
        self.assertEqual(authoritative_ast_code("7", ast_nodes, ast_spans), "a && b")
        self.assertEqual(ast_nodes["7"]["code"], "a && ...")

    def test_source_statement_does_not_cross_method_end(self) -> None:
        lines = [
            "int f(void) {",
            "    BROKEN_MACRO(",
            "}",
            "int g(void) {",
            "    return 1;",
            "}",
        ]
        code, line_end = source_statement(lines, 2, 3)
        self.assertEqual(line_end, 3)
        self.assertNotIn("return 1;", code)

    def test_unknown_local_is_not_source_declaration(self) -> None:
        self.assertFalse(source_local({"label": "LOCAL", "code": "<unknown> MASK"}))
        self.assertTrue(source_local({"label": "LOCAL", "code": "long value"}))


    def test_project_cfg_only_uses_statement_analysis_roots_as_sources(self) -> None:
        cfg_edges = [
            ("predicate", "true_entry", None),
            ("predicate", "false_entry", None),
            ("predicate_child", "deep_true", None),
        ]
        owners = {
            "predicate": "predicate",
            "predicate_child": "predicate",
            "true_entry": "true_entry",
            "false_entry": "false_entry",
            "deep_true": "deep_true",
        }
        parent = {"predicate_child": "predicate"}
        ast_nodes = {raw_id: {"label": "CALL"} for raw_id in owners}
        self.assertEqual(
            project_cfg(
                cfg_edges, owners, parent, ast_nodes, {"predicate"},
            ),
            {("predicate", "true_entry"), ("predicate", "false_entry")},
        )

    def test_cfg_fanout_statement_is_not_treated_as_predicate(self) -> None:
        nodes = [
            {"raw_id": "stmt", "kind": "statement", "line_start": 1, "code": "NEXT;"},
            {"raw_id": "left", "kind": "statement", "line_start": 2, "code": "left();"},
            {"raw_id": "right", "kind": "statement", "line_start": 3, "code": "right();"},
        ]
        self.assertEqual(
            label_cfg(
                {("stmt", "left"), ("stmt", "right")}, nodes, {}, {}, {}, {}, {},
            ),
            [("stmt", "left", None), ("stmt", "right", None)],
        )



if __name__ == "__main__":
    unittest.main()
