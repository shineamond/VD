from __future__ import annotations

import unittest

from pipeline.statement_extract.generate_statement_graph import (
    authoritative_ast_code, source_local, source_statement,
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


if __name__ == "__main__":
    unittest.main()
