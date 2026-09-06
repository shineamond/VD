from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

MODULE_PATH = Path(__file__).resolve().parents[3] / "pipeline/joern/run_parse_method.py"
spec = importlib.util.spec_from_file_location("run_parse_method", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


class RunParseMethodTests(unittest.TestCase):
    def test_merge_preserves_earlier_resolved_sample(self) -> None:
        attempts = [
            (
                {"language": "c"},
                [
                    {"sample_id": "s1", "terminal_status": "target_method_resolved"},
                    {"sample_id": "s2", "terminal_status": "target_method_missing"},
                ],
            ),
            (
                {"language": "cpp"},
                [
                    {"sample_id": "s1", "terminal_status": "target_method_missing"},
                    {"sample_id": "s2", "terminal_status": "target_method_resolved"},
                ],
            ),
        ]
        merged = m.merge_incomplete_attempts(attempts)
        by_id = {result["sample_id"]: (result, language) for result, language in merged}
        self.assertEqual(by_id["s1"][0]["terminal_status"], "target_method_resolved")
        self.assertEqual(by_id["s1"][1], "c")
        self.assertEqual(by_id["s2"][0]["terminal_status"], "target_method_resolved")
        self.assertEqual(by_id["s2"][1], "cpp")

    def test_merge_uses_last_attempt_for_never_resolved_sample(self) -> None:
        attempts = [
            ({"language": "c"}, [{"sample_id": "s", "terminal_status": "target_method_ambiguous"}]),
            ({"language": "cpp"}, [{"sample_id": "s", "terminal_status": "target_method_missing"}]),
        ]
        merged = m.merge_incomplete_attempts(attempts)
        self.assertEqual(merged[0][0]["terminal_status"], "target_method_missing")
        self.assertEqual(merged[0][1], "cpp")

    def test_grouped_scheduler_parses_same_configuration_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            materialized = root / "materialized"
            materialized.mkdir()
            run_dir = root / "run"
            run_dir.mkdir()
            rows = []
            contexts = {}
            methods = []
            for index in (1, 2):
                view_id = f"v{index}"
                sample_id = f"s{index}"
                source = materialized / f"{view_id}.source"
                source.write_text(f"int f{index}(void) {{ return {index}; }}\n")
                sha = m.sha256_file(source)
                rows.append({
                    "view_id": view_id,
                    "terminal_status": "parser_ready",
                    "emitted_source": {"path": source.name, "sha256": sha},
                    "selected_sample_ids": [sample_id],
                    "frontend_resolution": {"resolution": "hard"},
                    "parse_attempts": [{
                        "attempt_index": 0,
                        "language": "c",
                        "scratch_filename": f"{view_id}.c",
                    }],
                })
                contexts[sample_id] = {
                    "id": sample_id,
                    "source_mode": "full_file",
                    "snippet_match_start_line": 1,
                    "snippet_match_end_line": 1,
                }
                methods.append({
                    "filename": f"{view_id}.c",
                    "name": f"f{index}",
                    "full_name": f"f{index}",
                    "line_start": 1,
                    "line_end": 1,
                    "node_count": 5,
                    "is_external": False,
                })
            with mock.patch.object(m, "run_parse_attempt", return_value=True) as parse_mock, \
                 mock.patch.object(m, "load_method_inventory", return_value=methods):
                results, execution, chunks = m.grouped_parse_views(
                    rows,
                    contexts,
                    materialized,
                    root / "joern",
                    root / "inventory.sc",
                    run_dir,
                    [],
                    [],
                    64,
                )
            self.assertEqual(parse_mock.call_count, 1)
            self.assertEqual(execution["parse_chunks"], 1)
            self.assertEqual(len(chunks), 1)
            self.assertEqual(chunks[0]["view_ids"], ["v1", "v2"])
            self.assertTrue(all(row["terminal_status"] == "target_method_resolved" for row in results))
            self.assertTrue(all(row["method"]["node_count"] == 5 for row in results))


    def test_compatible_define_chunks_merge_required_with_inert_view(self) -> None:
        tasks = [
            {"row": {"view_id": "v1"}, "attempt": {"attempt_index": 0, "language": "c", "frontend_defines": ["IN"]}},
            {"row": {"view_id": "v2"}, "attempt": {"attempt_index": 0, "language": "c"}},
        ]
        chunks = m.compatible_define_chunks(tasks, 64)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0]["frontend_defines"], ["IN"])
        self.assertEqual([t["row"]["view_id"] for t in chunks[0]["tasks"]], ["v1", "v2"])

    def test_compatible_define_chunks_split_blocked_conflict(self) -> None:
        tasks = [
            {"row": {"view_id": "v1"}, "attempt": {"attempt_index": 0, "language": "c", "frontend_defines": ["IN"]}},
            {"row": {"view_id": "v2"}, "attempt": {"attempt_index": 0, "language": "c", "blocked_frontend_defines": ["IN"]}},
        ]
        chunks = m.compatible_define_chunks(tasks, 64)
        self.assertEqual(len(chunks), 2)
        self.assertEqual(chunks[0]["frontend_defines"], ["IN"])
        self.assertEqual(chunks[1]["blocked_frontend_defines"], ["IN"])

    def test_load_all_parser_ready_rows_excludes_coverage_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "views.jsonl"
            path.write_text(
                '{"view_id":"v2","terminal_status":"coverage_excluded_macro_deferred"}\n'
                '{"view_id":"v1","terminal_status":"parser_ready"}\n'
                '{"view_id":"v3","terminal_status":"parser_ready"}\n'
            )
            rows = m.load_all_parser_ready_rows(path)
        self.assertEqual([row["view_id"] for row in rows], ["v1", "v3"])

    def test_selected_view_ids_accepts_full_mode_without_explicit_ids(self) -> None:
        args = type("Args", (), {
            "view_id": [],
            "view_id_file": None,
            "all_parser_ready_views": True,
            "baseline_results_dir": None,
        })()
        self.assertEqual(m.selected_view_ids(args), set())

    def test_selected_view_ids_accepts_baseline_retry_mode(self) -> None:
        args = type("Args", (), {
            "view_id": [],
            "view_id_file": None,
            "all_parser_ready_views": False,
            "baseline_results_dir": Path("/tmp/baseline"),
        })()
        self.assertEqual(m.selected_view_ids(args), set())

    def test_selected_view_ids_rejects_mixed_full_and_explicit_modes(self) -> None:
        args = type("Args", (), {
            "view_id": ["v1"],
            "view_id_file": None,
            "all_parser_ready_views": True,
            "baseline_results_dir": None,
        })()
        with self.assertRaises(ValueError):
            m.selected_view_ids(args)

    def test_merge_baseline_retry_preserves_baseline_resolved_rows(self) -> None:
        baseline = [
            {"view_id": "v", "sample_id": "s1", "terminal_status": "target_method_resolved", "method": {"name": "old"}},
            {"view_id": "v", "sample_id": "s2", "terminal_status": "target_method_missing"},
        ]
        retry = [
            {"view_id": "v", "sample_id": "s1", "terminal_status": "target_method_missing"},
            {"view_id": "v", "sample_id": "s2", "terminal_status": "target_method_resolved", "method": {"name": "new"}},
        ]
        merged, stats = m.merge_baseline_retry_results(baseline, retry)
        by_id = {row["sample_id"]: row for row in merged}
        self.assertEqual(by_id["s1"]["method"]["name"], "old")
        self.assertEqual(by_id["s2"]["method"]["name"], "new")
        self.assertEqual(stats["baseline_resolved_samples_reused"], 1)
        self.assertEqual(stats["baseline_incomplete_samples_retried"], 1)

    def test_failed_view_ids_only_include_nonresolved_results(self) -> None:
        rows = [
            {"view_id": "v1", "terminal_status": "target_method_resolved"},
            {"view_id": "v1", "terminal_status": "target_method_missing"},
            {"view_id": "v2", "terminal_status": "target_method_resolved"},
        ]
        self.assertEqual(m.failed_view_ids_from_results(rows), {"v1"})

    def test_compatibility_affected_rows_require_actual_frontend_defines(self) -> None:
        rows = [
            {"view_id": "v1", "parse_attempts": [{"frontend_defines": ["IN"]}]},
            {"view_id": "v2", "parse_attempts": [{}]},
            {"view_id": "v3", "parse_attempts": [{"frontend_defines": []}]},
        ]
        self.assertEqual(
            [row["view_id"] for row in m.compatibility_affected_rows(rows)],
            ["v1"],
        )

    def test_scratch_run_directory_preserves_prior_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prior = root / "prior_run"
            prior.mkdir()
            marker = prior / "marker.txt"
            marker.write_text("keep")
            first = m.create_scratch_run_dir(root)
            second = m.create_scratch_run_dir(root)
            self.assertNotEqual(first, second)
            self.assertEqual(marker.read_text(), "keep")
            self.assertTrue(first.is_dir())
            self.assertTrue(second.is_dir())


if __name__ == "__main__":
    unittest.main()
