from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "pipeline/macro/materialize_macro_view_sat.py"
spec = importlib.util.spec_from_file_location("materialize_macro_view_sat", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


def branch(index: int, kind: str, directive: int, body_start: int, body_end: int) -> dict:
    return {
        "branch_index": index,
        "kind": kind,
        "directive_start_line": directive,
        "directive_end_line": directive,
        "body_start_line": body_start,
        "body_end_line": body_end,
    }


def gate(
    gate_id: int,
    if_line: int,
    endif_line: int,
    branches: list[dict],
    depth: int = 0,
) -> dict:
    return {
        "gate_id": gate_id,
        "depth": depth,
        "if_directive_line": if_line,
        "endif_line": endif_line,
        "branches": branches,
    }


def macro_row(gates: list[dict], line_count: int = 12) -> dict:
    return {
        "source_unit_id": "file_x",
        "line_count": line_count,
        "gates": gates,
    }


def view(assignments: list[tuple[int, int]]) -> dict:
    return {
        "view_id": "satview_x",
        "source_unit_id": "file_x",
        "solver_model_exported": False,
        "branch_assignment_conflict_gate_ids": [],
        "branch_assignments": [
            {"gate_id": gate_id, "branch_index": branch_index}
            for gate_id, branch_index in assignments
        ],
    }


def source(lines: int = 12) -> str:
    return "".join(f"line {line_number}\n" for line_number in range(1, lines + 1))


class MaterializeMacroViewSatTests(unittest.TestCase):
    def test_selected_branch_blanks_directives_and_inactive_body(self) -> None:
        row = macro_row([
            gate(
                1,
                2,
                8,
                [
                    branch(0, "if", 2, 3, 4),
                    branch(1, "else", 5, 6, 7),
                ],
            )
        ])
        emitted, plan = m.materialize_view_text(source(), row, view([(1, 0)]))
        self.assertIsNotNone(emitted)
        assert emitted is not None
        emitted_lines = emitted.splitlines()
        self.assertEqual(emitted_lines[2:4], ["line 3", "line 4"])
        self.assertEqual(emitted_lines[1], "")
        self.assertEqual(emitted_lines[4:8], ["", "", "", ""])
        self.assertEqual(plan["materialized_gate_ids"], [1])
        self.assertEqual(plan["unresolved_active_gate_ids"], [])

    def test_active_source_macro_operation_is_preserved(self) -> None:
        text = "head\n#if A\n#define KEEP 1\n#else\n#undef DROP\n#endif\ntail\n"
        row = macro_row(
            [
                gate(
                    1,
                    2,
                    6,
                    [branch(0, "if", 2, 3, 3), branch(1, "else", 4, 5, 5)],
                )
            ],
            line_count=7,
        )
        emitted, _ = m.materialize_view_text(text, row, view([(1, 0)]))
        self.assertEqual(emitted, "head\n\n#define KEEP 1\n\n\n\ntail\n")

    def test_empty_inactive_branch_body_is_valid(self) -> None:
        row = macro_row([
            gate(
                1,
                2,
                6,
                [branch(0, "if", 2, 3, 2), branch(1, "else", 3, 4, 5)],
            )
        ])
        emitted, plan = m.materialize_view_text(source(), row, view([(1, 1)]))
        self.assertIsNotNone(emitted)
        self.assertTrue(plan["is_complete"])

    def test_unassigned_active_gate_defers_view(self) -> None:
        row = macro_row([
            gate(1, 2, 5, [branch(0, "if", 2, 3, 4)])
        ])
        emitted, plan = m.materialize_view_text(source(), row, view([]))
        self.assertIsNone(emitted)
        self.assertEqual(plan["unresolved_active_gate_ids"], [1])
        self.assertFalse(plan["is_complete"])

    def test_unassigned_gate_inside_inactive_parent_branch_does_not_defer(self) -> None:
        row = macro_row([
            gate(
                1,
                2,
                10,
                [branch(0, "if", 2, 3, 6), branch(1, "else", 7, 8, 9)],
            ),
            gate(2, 3, 5, [branch(0, "if", 3, 4, 4)], depth=1),
        ])
        emitted, plan = m.materialize_view_text(source(), row, view([(1, 1)]))
        self.assertIsNotNone(emitted)
        self.assertEqual(plan["unresolved_active_gate_ids"], [])
        self.assertNotIn(2, plan["materialized_gate_ids"])

    def test_assigned_gate_inside_inactive_parent_branch_fails_closed(self) -> None:
        row = macro_row([
            gate(
                1,
                2,
                10,
                [branch(0, "if", 2, 3, 6), branch(1, "else", 7, 8, 9)],
            ),
            gate(2, 3, 5, [branch(0, "if", 3, 4, 4)], depth=1),
        ])
        with self.assertRaisesRegex(m.MaterializationError, "inactive under"):
            m.materialization_plan(row, view([(1, 1), (2, 0)]))

    def test_line_count_and_final_newline_are_preserved(self) -> None:
        text = "one\n#if A\ntwo\n#endif"
        row = macro_row(
            [gate(1, 2, 4, [branch(0, "if", 2, 3, 3)])],
            line_count=4,
        )
        emitted, _ = m.materialize_view_text(text, row, view([(1, 0)]))
        self.assertEqual(emitted, "one\n\ntwo\n ")
        self.assertEqual(len(m.split_physical_lines_keepends(emitted)), 4)
        self.assertFalse(emitted.endswith("\n"))

    def test_explicit_no_branch_blanks_entire_gate(self) -> None:
        row = macro_row([gate(1, 2, 5, [branch(0, "if", 2, 3, 4)])])
        base_view = view([])
        outcomes = {1: None}
        records = [{
            "gate_id": 1,
            "outcome": "no_branch",
            "branch_index": None,
            "resolution": "source_local_closure",
            "evidence_sources": ["source_local"],
        }]
        emitted, plan = m.materialize_view_text(
            source(), row, base_view, resolved_outcomes=outcomes, resolution_records=records
        )
        self.assertIsNotNone(emitted)
        assert emitted is not None
        self.assertEqual(emitted.splitlines()[1:5], ["", "", "", ""])
        self.assertTrue(plan["is_complete"])
        self.assertEqual(plan["resolved_gate_outcomes"][0]["outcome"], "no_branch")

    def test_negative_branch_index_is_rejected(self) -> None:
        bad_view = view([])
        bad_view["branch_assignments"] = [{"gate_id": 1, "branch_index": -1}]
        with self.assertRaisesRegex(m.MaterializationError, "non-negative"):
            m.materialization_plan(
                macro_row([gate(1, 2, 5, [branch(0, "if", 2, 3, 4)])]),
                bad_view,
            )

    def test_solver_model_exported_view_is_rejected(self) -> None:
        bad_view = view([])
        bad_view["solver_model_exported"] = True
        with self.assertRaisesRegex(m.MaterializationError, "solver_model_exported=false"):
            m.materialization_plan(macro_row([]), bad_view)


if __name__ == "__main__":
    unittest.main()
