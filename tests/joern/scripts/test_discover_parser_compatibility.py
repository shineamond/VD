from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

MODULE_PATH = Path(__file__).resolve().parents[3] / "pipeline/joern/discover_parser_compatibility.py"
spec = importlib.util.spec_from_file_location("discover_parser_compatibility", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


class DiscoverParserCompatibilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = {
            "candidate_classes": [
                {"name": "leading_parameter_annotation", "replacement_candidates": [""]},
                {"name": "double_underscore_function_decorator", "replacement_candidates": ["inline", ""]},
            ],
            "max_candidates_per_view": 12,
        }

    def test_mines_parameter_annotations_without_named_allowlist(self) -> None:
        source = b"f (\n  IN TYPE *x,\n  OUT TYPE *y\n  )\n{\n}\n"
        contexts = {"s": {"snippet_match_start_line": 1, "snippet_match_end_line": 6}}
        candidates = m.mine_candidates(source, ["s"], contexts, self.policy)
        self.assertEqual([c["token"] for c in candidates], ["IN", "OUT"])
        self.assertTrue(all(c["replacement_candidates"] == [""] for c in candidates))

    def test_mines_double_underscore_function_decorator(self) -> None:
        source = b"static __custom_inline void f(void)\n{\n}\n"
        contexts = {"s": {"snippet_match_start_line": 1, "snippet_match_end_line": 3}}
        candidates = m.mine_candidates(source, ["s"], contexts, self.policy)
        self.assertEqual(candidates[0]["token"], "__custom_inline")
        self.assertEqual(candidates[0]["replacement_candidates"], ["inline", ""])

    def test_baseline_failures_select_only_nonresolved_samples(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "summary.json").write_text(json.dumps({"dataset": "d"}))
            rows = [
                {"view_id": "v1", "sample_id": "s1", "terminal_status": "target_method_resolved"},
                {"view_id": "v1", "sample_id": "s2", "terminal_status": "target_method_missing"},
                {"view_id": "v2", "sample_id": "s3", "terminal_status": "joern_parse_failed_all_attempts"},
            ]
            (root / "sample_parse_method_results.jsonl").write_text(
                "".join(json.dumps(row) + "\n" for row in rows)
            )
            failures, summary = m.load_baseline_failures(root)
        self.assertEqual(failures, {"v1": ["s2"], "v2": ["s3"]})
        self.assertEqual(summary["dataset"], "d")

    def test_probe_context_scope_includes_all_selected_samples_in_failed_views(self) -> None:
        rows = [
            {"view_id": "v1", "selected_sample_ids": ["already_resolved", "missing_target"]},
            {"view_id": "v2", "selected_sample_ids": ["parse_failed"]},
        ]
        self.assertEqual(
            m.selected_sample_ids(rows),
            {"already_resolved", "missing_target", "parse_failed"},
        )

    def test_batched_discovery_evaluates_same_round_across_views_together(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for view_id in ("v1", "v2"):
                (root / f"{view_id}.source").write_text("f(\n  IN TYPE *x\n)\n{\n}\n")
            rows = [
                {
                    "view_id": view_id,
                    "emitted_source": {"path": f"{view_id}.source"},
                    "selected_sample_ids": [f"s{index}"],
                    "parse_attempts": [{"attempt_index": 0, "language": "c", "scratch_filename": f"{view_id}.c"}],
                }
                for index, view_id in enumerate(("v1", "v2"), 1)
            ]
            failures = {"v1": ["s1"], "v2": ["s2"]}
            contexts = {
                "s1": {"snippet_match_start_line": 1, "snippet_match_end_line": 5},
                "s2": {"snippet_match_start_line": 1, "snippet_match_end_line": 5},
            }

            def fake_batch_probe(**kwargs):
                hypotheses = kwargs["hypotheses"]
                viable = {view_id: bool(defines) for view_id, defines in hypotheses.items()}
                execution = {"parse_chunks": 1, "parse_success_chunks": 1, "inventory_runs": 1}
                return viable, execution, [{"chunk_id": "c", "view_ids": sorted(hypotheses)}]

            with mock.patch.object(m, "batch_probe", side_effect=fake_batch_probe) as probe_mock:
                discovered, execution, _ = m.discover_rows_batched(
                    rows=rows,
                    failures=failures,
                    contexts=contexts,
                    materialized_dir=root,
                    joern_home=root / "joern",
                    inventory_script=root / "inventory.sc",
                    run_dir=root / "run",
                    parse_jvm_args=[],
                    script_jvm_args=[],
                    policy=self.policy,
                    chunk_size=10000,
                )

        self.assertEqual(probe_mock.call_count, 1)
        self.assertEqual(execution["probe_rounds"], 2)
        self.assertEqual(execution["parse_chunks"], 1)
        self.assertTrue(all(row["required_defines"] == ["IN"] for row in discovered))
        self.assertTrue(all(row["probe_count"] == 1 for row in discovered))


if __name__ == "__main__":
    unittest.main()
