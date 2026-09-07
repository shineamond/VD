from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[3] / "pipeline/joern/plan_parse_method_delta.py"
spec = importlib.util.spec_from_file_location("plan_parse_method_delta", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, sort_keys=True) + "\n")


def write_jsonl(path: Path, rows) -> None:
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))


class PlanParseMethodDeltaTests(unittest.TestCase):
    def fixture(self, root: Path, *, exhaustive: bool = True):
        baseline_results = root / "baseline_results"
        base_inputs = root / "base_inputs"
        updates = root / "updates"
        for directory in (baseline_results, base_inputs, updates):
            directory.mkdir()
        base_rows = [
            {
                "view_id": "v1",
                "parse_attempts": [
                    {"attempt_index": 0, "language": "c", "scratch_filename": "v1.c"},
                    {"attempt_index": 1, "language": "cpp", "scratch_filename": "v1.cpp"},
                ],
            },
            {
                "view_id": "v2",
                "parse_attempts": [
                    {"attempt_index": 0, "language": "c", "scratch_filename": "v2.c"}
                ],
            },
        ]
        update_rows = [
            {
                "view_id": "v1",
                "parse_attempts": [
                    {
                        "attempt_index": 0,
                        "language": "c",
                        "scratch_filename": "v1.c",
                        "frontend_defines": ["IN"],
                    },
                    {
                        "attempt_index": 1,
                        "language": "cpp",
                        "scratch_filename": "v1.cpp",
                        "frontend_defines": ["IN"],
                    },
                ],
            }
        ]
        write_jsonl(base_inputs / "parser_input_views.jsonl", base_rows)
        write_json(base_inputs / "summary.json", {"dataset": "d"})
        write_jsonl(updates / "parser_input_updates.jsonl", update_rows)
        write_json(
            updates / "summary.json",
            {
                "artifact": m.UPDATE_ARTIFACT,
                "dataset": "d",
                "counts": {"updated_views": 1},
                "inputs": {
                    "parent_parser_input_summary_sha256": m.sha256_file(
                        base_inputs / "summary.json"
                    ),
                    "parent_parser_input_views_sha256": m.sha256_file(
                        base_inputs / "parser_input_views.jsonl"
                    ),
                },
            },
        )
        write_jsonl(
            baseline_results / "sample_parse_method_results.jsonl",
            [
                {
                    "view_id": "v1",
                    "sample_id": "s1",
                    "terminal_status": "target_method_missing",
                },
                {
                    "view_id": "v2",
                    "sample_id": "s2",
                    "terminal_status": "target_method_resolved",
                },
            ],
        )
        write_json(
            baseline_results / "summary.json",
            {
                "dataset": "d",
                "scope": {"exhaustive_non_hard_frontends": exhaustive},
                "inputs": {
                    "parser_input_summary_sha256": m.sha256_file(
                        base_inputs / "summary.json"
                    ),
                    "parser_input_views_sha256": m.sha256_file(
                        base_inputs / "parser_input_views.jsonl"
                    ),
                },
            },
        )
        return baseline_results, base_inputs, updates

    def test_plans_only_unresolved_view_with_new_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline, base_inputs, updates = self.fixture(root)
            output = root / "plan"
            m.build_plan(baseline, base_inputs, updates, output)

            self.assertEqual((output / "view_ids.txt").read_text(), "v1\n")
            rows = list(m.iter_jsonl(output / "delta_plan.jsonl"))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["view_id"], "v1")
            self.assertEqual(
                {tuple(item["frontend_defines"]) for item in rows[0]["new_configurations"]},
                {("IN",)},
            )
            executable = list(m.iter_jsonl(output / "parser_input_views.jsonl"))
            self.assertEqual(len(executable), 1)
            self.assertEqual(executable[0]["view_id"], "v1")
            self.assertEqual(len(executable[0]["parse_attempts"]), 2)
            self.assertTrue(
                all(
                    attempt.get("frontend_defines") == ["IN"]
                    for attempt in executable[0]["parse_attempts"]
                )
            )

    def test_rejects_non_exhaustive_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline, base_inputs, updates = self.fixture(root, exhaustive=False)
            with self.assertRaisesRegex(ValueError, "exhaustive"):
                m.build_plan(baseline, base_inputs, updates, root / "plan")

    def test_rejects_wrong_update_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline, base_inputs, updates = self.fixture(root)
            summary = json.loads((updates / "summary.json").read_text())
            summary["inputs"]["parent_parser_input_views_sha256"] = "0" * 64
            write_json(updates / "summary.json", summary)
            with self.assertRaisesRegex(ValueError, "parent views hash mismatch"):
                m.build_plan(baseline, base_inputs, updates, root / "plan")


if __name__ == "__main__":
    unittest.main()
