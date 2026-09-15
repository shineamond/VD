from __future__ import annotations

import unittest

from pipeline.statement_extract.generate_statement_graph import (
    authoritative_ast_code, break_true_target, continue_true_target, enclosing_source_call, goto_true_target, label_cfg, project_cfg,
    source_local, source_statement, source_statement_position, structural_true_target,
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

    def test_empty_for_body_uses_update_as_true_target(self) -> None:
        by_raw = {
            "pred": {"control_type": "FOR"},
            "update": {"kind": "for_update"},
            "after": {"kind": "statement"},
        }
        ast_nodes = {
            "for": {"label": "CONTROL_STRUCTURE"},
            "pred": {"label": "CALL"},
            "update": {"label": "CALL"},
            "body": {"label": "BLOCK", "code": "<empty>"},
            "after": {"label": "CALL"},
        }
        parent = {"pred": "for", "update": "for", "body": "for"}
        children = {"for": ["pred", "update", "body"]}
        spans = {
            "pred": {"order": 1}, "update": {"order": 2}, "body": {"order": 3},
        }
        self.assertEqual(
            structural_true_target(
                "pred", ["update", "after"], by_raw, parent, children,
                ast_nodes, spans,
            ),
            "update",
        )

    def test_for_true_target_uses_body_after_multi_update_block(self) -> None:
        by_raw = {
            "pred": {"control_type": "FOR"},
            "body_stmt": {},
            "exit_stmt": {},
        }
        ast_nodes = {
            "for": {"label": "CONTROL_STRUCTURE"},
            "init": {"label": "CALL"},
            "pred": {"label": "CALL"},
            "updates": {"label": "BLOCK"},
            "kinc": {"label": "CALL"},
            "jinc": {"label": "CALL"},
            "body": {"label": "BLOCK"},
            "body_stmt": {"label": "CALL"},
            "exit_stmt": {"label": "CALL"},
        }
        parent = {
            "init": "for", "pred": "for", "updates": "for", "body": "for",
            "kinc": "updates", "jinc": "updates", "body_stmt": "body",
        }
        children = {
            "for": ["init", "pred", "updates", "body"],
            "updates": ["kinc", "jinc"],
            "body": ["body_stmt"],
        }
        spans = {
            "init": {"order": 1}, "pred": {"order": 2},
            "updates": {"order": 3}, "body": {"order": 4},
        }
        self.assertEqual(
            structural_true_target(
                "pred", ["exit_stmt", "body_stmt"], by_raw, parent, children,
                ast_nodes, spans,
            ),
            "body_stmt",
        )

    def test_unbraced_control_body_is_source_statement_position(self) -> None:
        ast_nodes = {
            "while": {"label": "CONTROL_STRUCTURE", "code": "while (cond)"},
            "cond": {"label": "CALL", "code": "cond"},
            "body": {"label": "CALL", "code": "x++"},
        }
        spans = {
            "cond": {"label": "CALL", "line_start": 1},
            "body": {"label": "CALL", "line_start": 2},
        }
        parent = {"cond": "while", "body": "while"}
        self.assertTrue(source_statement_position("body", parent, ast_nodes, spans))

    def test_macro_expanded_control_uses_outer_source_call(self) -> None:
        ast_nodes = {
            "block": {"label": "BLOCK", "line": 1, "code": "{ ... }"},
            "macro": {"label": "CALL", "line": 4, "code": "SKIP_BLANKS"},
            "expansion": {"label": "BLOCK", "line": 4, "code": "<empty>"},
            "while": {"label": "CONTROL_STRUCTURE", "line": 4, "code": "while (...)"},
        }
        parent = {"macro": "block", "expansion": "macro", "while": "expansion"}
        spans = {raw_id: {"line_start": node["line"]} for raw_id, node in ast_nodes.items()}
        self.assertEqual(
            enclosing_source_call("while", parent, ast_nodes, spans), "macro"
        )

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

    def test_goto_true_target_uses_jump_target_entry(self) -> None:
        ast_nodes = {
            "true": {"label": "BLOCK"},
            "goto": {"label": "CONTROL_STRUCTURE", "code": "goto error;"},
            "label": {"label": "JUMP_LABEL", "code": "error"},
            "method_block": {"label": "BLOCK"},
            "jump_target": {"label": "JUMP_TARGET", "code": "error"},
            "return": {"label": "RETURN", "code": "return;"},
            "continuation": {"label": "CALL", "code": "next();"},
        }
        parent = {
            "goto": "true", "label": "goto",
            "jump_target": "method_block", "return": "method_block",
        }
        children = {
            "true": ["goto"], "goto": ["label"],
            "method_block": ["jump_target", "return"],
        }
        ast_spans = {"jump_target": {"order": 4}, "return": {"order": 5}}
        self.assertEqual(
            goto_true_target(
                "true", ["continuation", "return"], parent, children, ast_nodes, ast_spans,
            ),
            "return",
        )

    def test_continue_true_target_reenters_nearest_enclosing_while(self) -> None:
        ast_nodes = {
            "loop": {"label": "CONTROL_STRUCTURE", "code": "while (1)"},
            "loop_cond": {"label": "LITERAL", "code": "1"},
            "body": {"label": "BLOCK"},
            "entry": {"label": "CALL", "code": "entry();"},
            "if": {"label": "CONTROL_STRUCTURE", "code": "if (cond) continue;"},
            "cond": {"label": "CALL", "code": "cond"},
            "true": {"label": "BLOCK", "code": "<empty>"},
            "continue": {"label": "CONTROL_STRUCTURE", "code": "continue;"},
            "next": {"label": "CALL", "code": "next();"},
        }
        parent = {
            "loop_cond": "loop", "body": "loop", "entry": "body", "if": "body",
            "cond": "if", "true": "if", "continue": "true", "next": "body",
        }
        children = {
            "loop": ["loop_cond", "body"], "body": ["entry", "if", "next"],
            "if": ["cond", "true"], "true": ["continue"],
        }
        spans = {
            "loop": {"control_structure_type": "WHILE"},
            "continue": {"control_structure_type": "CONTINUE"},
            "loop_cond": {"order": 1}, "body": {"order": 2},
        }
        by_raw = {
            "entry": {"kind": "statement", "line_start": 2, "code": "entry();"},
            "next": {"kind": "statement", "line_start": 5, "code": "next();"},
        }
        self.assertEqual(
            continue_true_target(
                "true", ["entry", "next"], by_raw, parent, children, ast_nodes, spans,
            ),
            "entry",
        )

    def test_break_true_target_exits_nearest_enclosing_loop(self) -> None:
        ast_nodes = {
            "loop": {"label": "CONTROL_STRUCTURE", "code": "while (cur)"},
            "loop_cond": {"label": "CALL", "code": "cur"},
            "body": {"label": "BLOCK"},
            "if": {"label": "CONTROL_STRUCTURE", "code": "if (level == 0) break;"},
            "cond": {"label": "CALL", "code": "level == 0"},
            "true": {"label": "BLOCK", "code": "<empty>"},
            "break": {"label": "CONTROL_STRUCTURE", "code": "break;"},
            "next": {"label": "CALL", "code": "NEXT"},
            "after": {"label": "CALL", "code": "CUR == 0"},
        }
        parent = {
            "loop_cond": "loop", "body": "loop", "if": "body",
            "cond": "if", "true": "if", "break": "true", "next": "body",
        }
        children = {
            "loop": ["loop_cond", "body"], "body": ["if", "next"],
            "if": ["cond", "true"], "true": ["break"],
        }
        spans = {"break": {"control_structure_type": "BREAK"},
                 "loop": {"control_structure_type": "WHILE"}}
        self.assertEqual(
            break_true_target(
                "true", ["next", "after"], parent, children, ast_nodes, spans,
            ),
            "after",
        )


    def test_merged_continue_and_fallthrough_successor_is_unlabeled(self) -> None:
        nodes = [
            {"raw_id": "if_pred", "kind": "predicate", "control_type": "IF", "line_start": 3, "code": "x == 2"},
            {"raw_id": "do_pred", "kind": "predicate", "control_type": "DO", "line_start": 5, "code": "x > 0"},
        ]
        ast_nodes = {
            "do": {"label": "CONTROL_STRUCTURE", "code": "do"},
            "body": {"label": "BLOCK", "code": "{ ... }"},
            "if": {"label": "CONTROL_STRUCTURE", "code": "if (x == 2) continue;"},
            "if_pred": {"label": "CALL", "code": "x == 2"},
            "true": {"label": "BLOCK", "code": "<empty>"},
            "continue": {"label": "CONTROL_STRUCTURE", "code": "continue;"},
            "do_pred": {"label": "CALL", "code": "x > 0"},
        }
        parent = {
            "body": "do", "do_pred": "do", "if": "body",
            "if_pred": "if", "true": "if", "continue": "true",
        }
        children = {
            "do": ["body", "do_pred"], "body": ["if"],
            "if": ["if_pred", "true"], "true": ["continue"],
        }
        spans = {
            "do": {"control_structure_type": "DO"},
            "continue": {"control_structure_type": "CONTINUE"},
            "if": {"order": 1}, "body": {"order": 1}, "do_pred": {"order": 2},
        }
        self.assertEqual(
            label_cfg(
                {("if_pred", "do_pred")}, nodes, {}, parent, children, ast_nodes, spans,
            ),
            [("if_pred", "do_pred", None)],
        )

    def test_single_projected_true_successor_is_labeled_true(self) -> None:
        nodes = [
            {"raw_id": "pred", "kind": "predicate", "control_type": "IF", "line_start": 1, "code": "cond"},
            {"raw_id": "ret", "kind": "return", "control_type": None, "line_start": 2, "code": "return;"},
        ]
        ast_nodes = {
            "if": {"label": "CONTROL_STRUCTURE", "code": "if (cond) return;"},
            "pred": {"label": "CALL", "code": "cond"},
            "body": {"label": "BLOCK", "code": "<empty>"},
            "ret": {"label": "RETURN", "code": "return;"},
        }
        parent = {"pred": "if", "body": "if", "ret": "body"}
        children = {"if": ["pred", "body"], "body": ["ret"]}
        self.assertEqual(
            label_cfg(
                {("pred", "ret")}, nodes, {}, parent, children, ast_nodes, {},
            ),
            [("pred", "ret", "true")],
        )

    def test_single_ambiguous_successor_remains_unlabeled(self) -> None:
        nodes = [
            {"raw_id": "pred", "kind": "predicate", "control_type": "IF", "line_start": 1, "code": "cond"},
            {"raw_id": "next", "kind": "statement", "control_type": None, "line_start": 2, "code": "next();"},
        ]
        ast_nodes = {
            "block": {"label": "BLOCK"},
            "if": {"label": "CONTROL_STRUCTURE", "code": "if (cond) ;"},
            "pred": {"label": "CALL", "code": "cond"},
            "body": {"label": "BLOCK", "code": "<empty>"},
            "next": {"label": "CALL", "code": "next();"},
        }
        parent = {"if": "block", "pred": "if", "body": "if", "next": "block"}
        children = {"block": ["if", "next"], "if": ["pred", "body"]}
        self.assertEqual(
            label_cfg(
                {("pred", "next")}, nodes, {}, parent, children, ast_nodes, {},
            ),
            [("pred", "next", None)],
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
