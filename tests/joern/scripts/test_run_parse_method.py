from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import threading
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
                "chunk-c",
            ),
            (
                {"language": "cpp"},
                [
                    {"sample_id": "s1", "terminal_status": "target_method_missing"},
                    {"sample_id": "s2", "terminal_status": "target_method_resolved"},
                ],
                "chunk-cpp",
            ),
        ]
        merged = m.merge_incomplete_attempts(attempts)
        by_id = {
            result["sample_id"]: (result, language, chunk_id)
            for result, language, chunk_id in merged
        }
        self.assertEqual(by_id["s1"][0]["terminal_status"], "target_method_resolved")
        self.assertEqual(by_id["s1"][1:], ("c", "chunk-c"))
        self.assertEqual(by_id["s2"][0]["terminal_status"], "target_method_resolved")
        self.assertEqual(by_id["s2"][1:], ("cpp", "chunk-cpp"))

    def test_merge_uses_last_attempt_for_never_resolved_sample(self) -> None:
        attempts = [
            ({"language": "c"}, [{"sample_id": "s", "terminal_status": "target_method_ambiguous"}], "chunk-c"),
            ({"language": "cpp"}, [{"sample_id": "s", "terminal_status": "target_method_missing"}], "chunk-cpp"),
        ]
        merged = m.merge_incomplete_attempts(attempts)
        self.assertEqual(merged[0][0]["terminal_status"], "target_method_missing")
        self.assertEqual(merged[0][1:], ("cpp", "chunk-cpp"))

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


    def test_workers_two_matches_serial_and_executes_chunks_concurrently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            materialized = root / "materialized"
            materialized.mkdir()
            rows = []
            contexts = {}
            methods = []
            for index in (1, 2):
                view_id = f"v{index}"
                sample_id = f"s{index}"
                source = materialized / f"{view_id}.source"
                source.write_text(f"int f{index}(void) {{ return {index}; }}\n")
                rows.append({
                    "view_id": view_id,
                    "terminal_status": "parser_ready",
                    "source_mode": "full_file",
                    "emitted_source": {
                        "path": source.name,
                        "sha256": m.sha256_file(source),
                    },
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

            serial_dir = root / "serial"
            serial_dir.mkdir()
            with mock.patch.object(m, "run_parse_attempt", return_value=True), \
                 mock.patch.object(m, "load_method_inventory", return_value=methods):
                serial = m.grouped_parse_views(
                    rows,
                    contexts,
                    materialized,
                    root / "joern",
                    root / "inventory.sc",
                    serial_dir,
                    [],
                    [],
                    1,
                    workers=1,
                )

            barrier = threading.Barrier(2)
            thread_names: set[str] = set()

            def concurrent_parse(**kwargs):
                thread_names.add(threading.current_thread().name)
                barrier.wait(timeout=2)
                return True

            parallel_dir = root / "parallel"
            parallel_dir.mkdir()
            with mock.patch.object(m, "run_parse_attempt", side_effect=concurrent_parse), \
                 mock.patch.object(m, "load_method_inventory", return_value=methods):
                parallel = m.grouped_parse_views(
                    rows,
                    contexts,
                    materialized,
                    root / "joern",
                    root / "inventory.sc",
                    parallel_dir,
                    [],
                    [],
                    1,
                    workers=2,
                )

            self.assertEqual(parallel, serial)
            self.assertEqual(len(thread_names), 2)

    def test_exhaustive_non_hard_frontends_runs_both_even_when_primary_resolves(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            materialized = root / "materialized"
            materialized.mkdir()
            run_dir = root / "run"
            run_dir.mkdir()
            source = materialized / "v.source"
            source.write_text("int f(void) { return 1; }\n")
            row = {
                "view_id": "v",
                "terminal_status": "parser_ready",
                "source_mode": "full_file",
                "emitted_source": {"path": source.name, "sha256": m.sha256_file(source)},
                "selected_sample_ids": ["s"],
                "frontend_resolution": {"resolution": "unresolved"},
                "parse_attempts": [
                    {"attempt_index": 0, "language": "c", "scratch_filename": "v.c"},
                    {"attempt_index": 1, "language": "cpp", "scratch_filename": "v.cpp"},
                ],
            }
            contexts = {
                "s": {
                    "id": "s",
                    "source_mode": "full_file",
                    "snippet_match_start_line": 1,
                    "snippet_match_end_line": 1,
                }
            }
            methods = [
                {
                    "filename": filename,
                    "name": "f",
                    "full_name": "f",
                    "line_start": 1,
                    "line_end": 1,
                    "node_count": 5,
                    "is_external": False,
                }
                for filename in ("v.c", "v.cpp")
            ]
            with mock.patch.object(m, "run_parse_attempt", return_value=True) as parse_mock, \
                 mock.patch.object(m, "load_method_inventory", return_value=methods):
                results, execution, chunks = m.grouped_parse_views(
                    [row],
                    contexts,
                    materialized,
                    root / "joern",
                    root / "inventory.sc",
                    run_dir,
                    [],
                    [],
                    64,
                    exhaustive_non_hard_frontends=True,
                )
            self.assertEqual(parse_mock.call_count, 2)
            self.assertEqual(execution["parse_chunks"], 2)
            self.assertTrue(execution["exhaustive_non_hard_frontends"])
            self.assertEqual([chunk["language"] for chunk in chunks], ["c", "cpp"])
            self.assertEqual(results[0]["terminal_status"], "target_method_resolved")
            self.assertEqual(results[0]["selected_frontend"], "c")
            self.assertEqual(len(results[0]["parse_attempts"]), 2)

    def test_physical_code_span_ignores_comment_only_tail(self) -> None:
        source = (
            b"int f(void) {\n"
            b"  return 1;\n"
            b"}\n"
            b"/* trailing fold marker */\n"
            b"// trailing comment\n"
        )
        self.assertEqual(m.physical_code_span(source), (1, 3))

    def test_physical_code_span_preserves_comment_markers_inside_literals(self) -> None:
        source = b'int f(void) { const char *s = "/* not comment */"; return 1; }\n'
        self.assertEqual(m.physical_code_span(source), (1, 1))

    def test_recover_selected_samples_applies_discovery_line_offset(self) -> None:
        contexts = {
            "s": {
                "id": "s",
                "source_mode": "full_file",
                "snippet_match_start_line": 10,
                "snippet_match_end_line": 12,
            }
        }
        methods = [{
            "filename": "v.c",
            "name": "f",
            "full_name": "f",
            "line_start": 12,
            "line_end": 14,
            "node_count": 5,
            "is_external": False,
        }]
        without_offset = m.recover_selected_samples(["s"], contexts, methods, "v.c")
        with_offset = m.recover_selected_samples(["s"], contexts, methods, "v.c", line_offset=2)
        self.assertEqual(without_offset[0]["terminal_status"], "target_method_missing")
        self.assertEqual(with_offset[0]["terminal_status"], "target_method_resolved")
        self.assertEqual(with_offset[0]["target_line_start"], 12)
        self.assertEqual(with_offset[0]["target_line_end"], 14)

    def test_materialize_chunk_sources_prefixes_only_discovery_scratch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            materialized = root / "materialized"
            materialized.mkdir()
            source = materialized / "v.source"
            source.write_bytes(b"int f(void) { return 0; }\n")
            row = {
                "view_id": "v",
                "emitted_source": {"path": "v.source", "sha256": m.sha256_file(source)},
            }
            task = {
                "row": row,
                "attempt": {"scratch_filename": "v.c"},
            }
            out = root / "out"
            m.materialize_chunk_sources(
                [task],
                materialized,
                out,
                source_prefixes={"v": b"#define IN\n"},
            )
            self.assertEqual(
                (out / "v.c").read_bytes(),
                b"#define IN\nint f(void) { return 0; }\n",
            )
            self.assertEqual(source.read_bytes(), b"int f(void) { return 0; }\n")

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
        })()
        self.assertEqual(m.selected_view_ids(args), set())

    def test_selected_view_ids_accepts_empty_explicit_view_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "view_ids.txt"
            path.write_text("")
            args = type("Args", (), {
                "view_id": [],
                "view_id_file": path,
                "all_parser_ready_views": False,
                "representative_selection": False,
            })()
            self.assertEqual(m.selected_view_ids(args), set())

    def test_selected_view_ids_rejects_mixed_full_and_explicit_modes(self) -> None:
        args = type("Args", (), {
            "view_id": ["v1"],
            "view_id_file": None,
            "all_parser_ready_views": True,
            "representative_selection": False,
        })()
        with self.assertRaises(ValueError):
            m.selected_view_ids(args)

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


    def test_write_artifact_promotes_successful_cpg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_dir = root / "run"
            chunk_id = "wave_00_c_deadbeef00_00000"
            chunk_dir = run_dir / "chunks" / chunk_id
            chunk_dir.mkdir(parents=True)
            (chunk_dir / "cpg.bin").write_bytes(b"durable-cpg")
            output = root / "artifact"
            rows = [{
                "view_id": "v1",
                "sample_id": "s1",
                "terminal_status": "target_method_resolved",
                "selected_chunk_id": chunk_id,
            }]
            execution = {
                "policy": m.EXECUTION_POLICY,
                "chunk_size": 64,
                "parse_chunks": 1,
                "parse_success_chunks": 1,
                "inventory_runs": 1,
                "exhaustive_non_hard_frontends": False,
            }
            chunks = [{
                "chunk_id": chunk_id,
                "attempt_index": 0,
                "language": "c",
                "frontend_defines": [],
                "blocked_frontend_defines": [],
                "view_ids": ["v1"],
                "parse_ok": True,
            }]
            m.write_artifact(
                rows, output, {}, ["v1"], "explicit_view_ids",
                "primevul", execution, run_dir, chunks,
            )
            durable = output / "cpg" / f"{chunk_id}.bin"
            self.assertEqual(durable.read_bytes(), b"durable-cpg")
            index = [json.loads(line) for line in (output / "cpg_index.jsonl").read_text().splitlines()]
            self.assertEqual(index[0]["chunk_id"], chunk_id)
            self.assertEqual(index[0]["cpg_path"], f"cpg/{chunk_id}.bin")
            self.assertEqual(index[0]["cpg_sha256"], m.sha256_file(durable))
            complete = json.loads((output / "_COMPLETE.json").read_text())
            self.assertEqual(complete["cpg_index_sha256"], m.sha256_file(output / "cpg_index.jsonl"))


if __name__ == "__main__":
    unittest.main()
