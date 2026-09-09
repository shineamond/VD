from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import threading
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
                {"name": "double_underscore_function_decorator", "replacement_candidates": ["", "inline"]},
                {"name": "function_declaration_modifier", "replacement_candidates": [""]},
                {"name": "parameter_qualifier_annotation", "replacement_candidates": [""]},
                {"name": "trailing_parameter_annotation", "replacement_candidates": [""]},
                {"name": "post_signature_annotation", "replacement_candidates": [""]},
                {"name": "function_like_return_wrapper", "define_template": "{token}(x)=x"},
            ],
            "max_candidates_per_view": 12,
        }

    def test_mines_parameter_annotations_without_named_allowlist(self) -> None:
        source = b"f (\n  IN TYPE *x,\n  OUT TYPE *y\n  )\n{\n}\n"
        contexts = {"s": {"snippet_match_start_line": 1, "snippet_match_end_line": 6}}
        candidates = m.mine_candidates(source, ["s"], contexts, self.policy)
        self.assertEqual([c["token"] for c in candidates], ["IN", "OUT"])
        self.assertTrue(all(c["replacement_candidates"] == [""] for c in candidates))

    def test_leading_parameter_annotation_rejects_type_macro_with_one_declarator(self) -> None:
        self.assertIsNone(m.leading_parameter_annotation_token("  NCURSES_COLOR_T *color,"))
        self.assertIsNone(m.leading_parameter_annotation_token("  OPJ_BOOL isEncoder, OPJ_SIZE_T size,"))

    def test_leading_parameter_annotation_accepts_annotation_plus_type_and_name(self) -> None:
        self.assertEqual(
            m.leading_parameter_annotation_token("  OMX_IN OMX_PTR configData),"),
            "OMX_IN",
        )
        self.assertEqual(
            m.leading_parameter_annotation_token("  UNUSED const char *name,"),
            "UNUSED",
        )

    def test_mines_double_underscore_function_decorator(self) -> None:
        source = b"static __custom_inline void f(void)\n{\n}\n"
        contexts = {"s": {"snippet_match_start_line": 1, "snippet_match_end_line": 3}}
        candidates = m.mine_candidates(source, ["s"], contexts, self.policy)
        self.assertEqual(candidates[0]["token"], "__custom_inline")
        self.assertEqual(candidates[0]["replacement_candidates"], ["", "inline"])

    def test_mines_function_declaration_modifiers_with_independent_type_anchor(self) -> None:
        cases = {
            b"void __init f(void)\n{\n}\n": "__init",
            b"static noinline_for_stack int f(void)\n{\n}\n": "noinline_for_stack",
            b"static void coroutine_fn f(void)\n{\n}\n": "coroutine_fn",
            b"void CLASS f(void)\n{\n}\n": "CLASS",
        }
        contexts = {"s": {"snippet_match_start_line": 1, "snippet_match_end_line": 3}}
        for source, token in cases.items():
            with self.subTest(token=token):
                candidates = m.mine_candidates(source, ["s"], contexts, self.policy)
                self.assertIn(token, [candidate["token"] for candidate in candidates])

    def test_function_declaration_modifier_rejects_standalone_return_types(self) -> None:
        for source in (b"BOOL f(void)\n{\n}\n", b"my_type f(void)\n{\n}\n"):
            with self.subTest(source=source):
                self.assertEqual(m.function_declaration_modifier_tokens(source.decode()), [])

    def test_function_declaration_modifier_rejects_cpp_keywords(self) -> None:
        for source in (
            "private void f(void)",
            "public int f(void)",
            "override void f(void)",
        ):
            with self.subTest(source=source):
                self.assertEqual(m.function_declaration_modifier_tokens(source), [])

    def test_mines_post_signature_annotations(self) -> None:
        self.assertEqual(
            m.post_signature_annotation_tokens(
                "static void *threadcache_malloc(void *p) THROWSPEC"
            ),
            ["THROWSPEC"],
        )
        self.assertEqual(
            m.post_signature_annotation_tokens("void setOmega(float val) CV_OVERRIDE"),
            ["CV_OVERRIDE"],
        )

    def test_post_signature_annotation_rejects_cpp_and_function_like_tails(self) -> None:
        self.assertEqual(m.post_signature_annotation_tokens("void f() override"), [])
        self.assertEqual(
            m.post_signature_annotation_tokens(
                "BGD_DECLARE(gdImagePtr) gdImageCreate(int sx, int sy)"
            ),
            [],
        )

    def test_mines_function_like_return_wrappers(self) -> None:
        cases = {
            "PJ_DEF(pj_status_t) foo(void)": "PJ_DEF",
            "BGD_DECLARE(gdImagePtr) gdImageCreate(int sx, int sy)": "BGD_DECLARE",
            "METHODDEF(JDIMENSION) get_row(void)": "METHODDEF",
            "CJSON_PUBLIC(cJSON_bool) has_item(void)": "CJSON_PUBLIC",
        }
        for source, token in cases.items():
            with self.subTest(token=token):
                self.assertEqual(m.function_like_return_wrapper_tokens(source), [token])

    def test_function_like_return_wrapper_rejects_nonidentity_shapes(self) -> None:
        for source in (
            "STACK_OF(X509) *get_chain(void)",
            "TEST(StateOpsTest, ShapeFn)",
            "MYSQLND_METHOD(conn, foo)(void)",
        ):
            with self.subTest(source=source):
                self.assertEqual(m.function_like_return_wrapper_tokens(source), [])

    def test_define_preamble_supports_function_like_identity_define(self) -> None:
        self.assertEqual(
            m.define_preamble(["PJ_DEF(x)=x"]),
            b"#define PJ_DEF(x) x\n",
        )

    def test_mines_parameter_qualifier_but_not_dunder_parameter_name(self) -> None:
        self.assertEqual(
            m.parameter_qualifier_tokens("int f(void __user *arg)"),
            ["__user"],
        )
        self.assertEqual(m.parameter_qualifier_tokens("int f(int __count)"), [])

    def test_mines_trailing_parameter_annotation_with_declarator_evidence(self) -> None:
        self.assertEqual(
            m.trailing_parameter_annotation_tokens("int f(gpointer user_data _U_)"),
            ["_U_"],
        )
        self.assertEqual(
            m.trailing_parameter_annotation_tokens("int f(zend_bool silent TSRMLS_DC)"),
            ["TSRMLS_DC"],
        )
        self.assertEqual(m.trailing_parameter_annotation_tokens("int f(int F)"), [])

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

    def test_define_preamble_uses_physical_lines_without_line_directive(self) -> None:
        preamble = m.define_preamble(["__always_inline=inline", "IN"])
        self.assertEqual(
            preamble,
            b"#define IN\n#define __always_inline inline\n",
        )
        self.assertNotIn(b"#line", preamble)
        self.assertEqual(preamble.count(b"\n"), 2)

    def test_preamble_batch_probe_keeps_hypotheses_per_file_and_cli_empty(self) -> None:
        rows_by_id = {
            "v1": {
                "view_id": "v1",
                "terminal_status": "parser_ready",
                "selected_sample_ids": ["s1"],
                "parse_attempts": [{"attempt_index": 0, "language": "c", "scratch_filename": "v1.c"}],
            },
            "v2": {
                "view_id": "v2",
                "terminal_status": "parser_ready",
                "selected_sample_ids": ["s2"],
                "parse_attempts": [{"attempt_index": 0, "language": "c", "scratch_filename": "v2.c"}],
            },
        }

        def fake_grouped_parse_views(rows, *args, **kwargs):
            self.assertTrue(all(not r["parse_attempts"][0].get("frontend_defines") for r in rows))
            self.assertEqual(kwargs["source_prefixes"]["v1"], b"#define IN\n")
            self.assertEqual(kwargs["source_prefixes"]["v2"], b"#define OUT\n")
            self.assertEqual(kwargs["recovery_line_offsets"], {"v1": 1, "v2": 1})
            results = [
                {
                    "view_id": row["view_id"],
                    "sample_id": row["selected_sample_ids"][0],
                    "terminal_status": "target_method_resolved",
                }
                for row in rows
            ]
            execution = {"parse_chunks": 1, "parse_success_chunks": 1, "inventory_runs": 1}
            return results, execution, [{
                "chunk_id": "c",
                "frontend_defines": [],
                "view_ids": [row["view_id"] for row in rows],
            }]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with mock.patch.object(m, "grouped_parse_views", side_effect=fake_grouped_parse_views):
                viable, execution, chunks = m.preamble_batch_probe(
                    hypotheses={"v1": ["IN"], "v2": ["OUT"]},
                    rows_by_id=rows_by_id,
                    contexts={},
                    materialized_dir=root,
                    joern_home=root,
                    inventory_script=root / "inventory.sc",
                    run_dir=root / "run",
                    parse_jvm_args=[],
                    script_jvm_args=[],
                    chunk_size=10000,
                )

        self.assertEqual(execution["parse_chunks"], 1)
        self.assertEqual(execution["distinct_preamble_hypotheses"], 2)
        self.assertEqual(viable, {"v1": True, "v2": True})
        self.assertEqual(chunks[0]["probe_mode"], "per_file_define_preamble")

    def test_exact_cli_probe_separates_distinct_hypotheses(self) -> None:
        rows_by_id = {
            view_id: {
                "view_id": view_id,
                "terminal_status": "parser_ready",
                "selected_sample_ids": [sample_id],
                "parse_attempts": [{"attempt_index": 0, "language": "c", "scratch_filename": f"{view_id}.c"}],
            }
            for view_id, sample_id in (("v1", "s1"), ("v2", "s2"))
        }
        seen: list[tuple[str, ...]] = []

        def fake_grouped_parse_views(rows, *args, **kwargs):
            define_set = tuple(rows[0]["parse_attempts"][0].get("frontend_defines", []))
            seen.append(define_set)
            results = [{
                "view_id": row["view_id"],
                "sample_id": row["selected_sample_ids"][0],
                "terminal_status": "target_method_resolved",
            } for row in rows]
            return results, {"parse_chunks": 1, "parse_success_chunks": 1, "inventory_runs": 1}, [{
                "chunk_id": "c",
                "frontend_defines": list(define_set),
                "view_ids": [row["view_id"] for row in rows],
            }]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with mock.patch.object(m, "grouped_parse_views", side_effect=fake_grouped_parse_views):
                viable, execution, chunks = m.exact_cli_probe(
                    hypotheses={"v1": ["IN"], "v2": ["OUT"]},
                    rows_by_id=rows_by_id,
                    contexts={},
                    materialized_dir=root,
                    joern_home=root,
                    inventory_script=root / "inventory.sc",
                    run_dir=root / "run",
                    parse_jvm_args=[],
                    script_jvm_args=[],
                    chunk_size=10000,
                )

        self.assertEqual(seen, [("IN",), ("OUT",)])
        self.assertEqual(execution["exact_hypothesis_groups"], 2)
        self.assertEqual(viable, {"v1": True, "v2": True})
        self.assertTrue(all(c["probe_mode"] == "exact_cli_confirmation" for c in chunks))

    def test_exact_cli_probe_workers_two_preserves_group_order(self) -> None:
        rows_by_id = {
            view_id: {
                "view_id": view_id,
                "terminal_status": "parser_ready",
                "selected_sample_ids": [sample_id],
                "parse_attempts": [{
                    "attempt_index": 0,
                    "language": "c",
                    "scratch_filename": f"{view_id}.c",
                }],
            }
            for view_id, sample_id in (("v1", "s1"), ("v2", "s2"))
        }
        barrier = threading.Barrier(2)
        thread_names: set[str] = set()

        def fake_grouped_parse_views(rows, *args, **kwargs):
            self.assertEqual(kwargs.get("workers"), 1)
            thread_names.add(threading.current_thread().name)
            barrier.wait(timeout=2)
            define_set = tuple(
                rows[0]["parse_attempts"][0].get("frontend_defines", [])
            )
            results = [{
                "view_id": row["view_id"],
                "sample_id": row["selected_sample_ids"][0],
                "terminal_status": "target_method_resolved",
            } for row in rows]
            return (
                results,
                {"parse_chunks": 1, "parse_success_chunks": 1, "inventory_runs": 1},
                [{
                    "chunk_id": "c",
                    "frontend_defines": list(define_set),
                    "view_ids": [row["view_id"] for row in rows],
                }],
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with mock.patch.object(
                m,
                "grouped_parse_views",
                side_effect=fake_grouped_parse_views,
            ):
                viable, execution, chunks = m.exact_cli_probe(
                    hypotheses={"v1": ["IN"], "v2": ["OUT"]},
                    rows_by_id=rows_by_id,
                    contexts={},
                    materialized_dir=root,
                    joern_home=root,
                    inventory_script=root / "inventory.sc",
                    run_dir=root / "run",
                    parse_jvm_args=[],
                    script_jvm_args=[],
                    chunk_size=10000,
                    workers=2,
                )

        self.assertEqual(len(thread_names), 2)
        self.assertEqual(execution["exact_hypothesis_groups"], 2)
        self.assertEqual(viable, {"v1": True, "v2": True})
        self.assertEqual(
            [tuple(chunk["hypothesis_defines"]) for chunk in chunks],
            [("IN",), ("OUT",)],
        )

    def test_batched_discovery_requires_exact_cli_confirmation(self) -> None:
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

            def fake_search(**kwargs):
                hypotheses = kwargs["hypotheses"]
                return (
                    {view_id: bool(defines) for view_id, defines in hypotheses.items()},
                    {"parse_chunks": 1, "parse_success_chunks": 1, "inventory_runs": 1},
                    [{"chunk_id": "search", "view_ids": sorted(hypotheses)}],
                )

            def fake_confirmation(**kwargs):
                hypotheses = kwargs["hypotheses"]
                return (
                    {view_id: view_id == "v1" for view_id in hypotheses},
                    {"parse_chunks": 1, "parse_success_chunks": 1, "inventory_runs": 1},
                    [{"chunk_id": "confirm", "view_ids": sorted(hypotheses)}],
                )

            with (
                mock.patch.object(m, "preamble_batch_probe", side_effect=fake_search) as search_mock,
                mock.patch.object(m, "exact_cli_probe", side_effect=fake_confirmation) as confirm_mock,
            ):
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

        by_view = {row["view_id"]: row for row in discovered}
        self.assertEqual(search_mock.call_count, 1)
        self.assertEqual(confirm_mock.call_count, 1)
        self.assertEqual(execution["search_parse_chunks"], 1)
        self.assertEqual(execution["confirmation_parse_chunks"], 1)
        self.assertEqual(by_view["v1"]["status"], "resolved_with_discovery")
        self.assertEqual(by_view["v1"]["exact_cli_confirmation"], "passed")
        self.assertEqual(by_view["v2"]["status"], "unresolved_candidates_failed")
        self.assertEqual(by_view["v2"]["exact_cli_confirmation"], "failed")
        self.assertEqual(by_view["v1"]["probe_count"], 2)
        self.assertEqual(by_view["v2"]["probe_count"], 2)


if __name__ == "__main__":
    unittest.main()
