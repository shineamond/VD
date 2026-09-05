from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODULE_PATH = HERE.parents[2] / "pipeline/joern/prepare_parser_inputs.py"
SPEC = importlib.util.spec_from_file_location("prepare_parser_inputs", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MODULE)


class PrepareParserInputsTests(unittest.TestCase):
    def test_known_c_has_single_hard_attempt(self) -> None:
        self.assertEqual(
            MODULE.parse_attempts("v1", "c", "hard"),
            [{
                "attempt_index": 0,
                "language": "c",
                "scratch_filename": "v1.c",
                "selection_basis": "hard_frontend_language",
            }],
        )

    def test_unresolved_has_deterministic_c_then_cpp_attempts(self) -> None:
        attempts = MODULE.parse_attempts("v2", None, "unresolved")
        self.assertEqual([row["language"] for row in attempts], ["c", "cpp"])
        self.assertEqual([row["scratch_filename"] for row in attempts], ["v2.c", "v2.cpp"])
        self.assertTrue(all(row["attempt_index"] == i for i, row in enumerate(attempts)))


    def test_heuristic_cpp_is_preferred_but_keeps_fallback(self) -> None:
        resolution = MODULE.resolve_frontend(
            {
                "language": None,
                "language_resolution_reason": "extension_not_hard_resolved",
                "project_file_path": "x.h",
            },
            b"namespace n { template <typename T> T f(T x) { return x; } }\n",
        )
        self.assertEqual(resolution["language"], "cpp")
        self.assertEqual(resolution["resolution"], "heuristic")
        attempts = MODULE.parse_attempts("v", "cpp", "heuristic")
        self.assertEqual([row["language"] for row in attempts], ["cpp", "c"])


    def test_parser_compatibility_constraints_are_selected_from_discovered_artifact(self) -> None:
        profile = {
            "definitions": [
                {"token": "IN", "define": "IN"},
                {"token": "OUT", "define": "OUT"},
                {"token": "__always_inline", "define": "__always_inline=inline"},
            ]
        }
        source = b"void f(IN int *x, OUT int *y); static __always_inline int g(void);\n"
        required, blocked = MODULE.parser_compatibility_define_constraints(source, profile)
        self.assertEqual(required, ["IN", "OUT", "__always_inline=inline"])
        self.assertEqual(blocked, [])

    def test_parser_compatibility_define_does_not_override_source_lifecycle(self) -> None:
        profile = {"definitions": [{"token": "IN", "define": "IN"}]}
        source = b"#define IN const\nvoid f(IN int *x);\n"
        required, blocked = MODULE.parser_compatibility_define_constraints(source, profile)
        self.assertEqual(required, [])
        self.assertEqual(blocked, ["IN"])

    def test_parser_compatibility_lifecycle_is_recorded_as_blocked(self) -> None:
        profile = {"definitions": [{"token": "IN", "define": "IN"}]}
        source = b"#undef IN\n#define IN const\nvoid f(IN int *x);\n"
        required, blocked = MODULE.parser_compatibility_define_constraints(source, profile)
        self.assertEqual(required, [])
        self.assertEqual(blocked, ["IN"])

    def test_deferred_view_is_explicit_coverage_exclusion(self) -> None:
        row = {
            "view_id": "v3",
            "source_unit_id": "s",
            "repository_scope": "r",
            "source_mode": "full_file",
            "selected_sample_count": 2,
            "selected_sample_ids": ["a", "b"],
            "materialization_status": MODULE.DEFERRED_STATUS,
            "unresolved_active_gate_ids": [4, 9],
        }
        prepared = MODULE.build_row(Path("/tmp/unused"), row, verify_bytes=False)
        self.assertEqual(prepared["terminal_status"], "coverage_excluded_macro_deferred")
        self.assertEqual(prepared["parse_attempts"], [])
        self.assertEqual(prepared["unresolved_active_gate_ids"], [4, 9])

    def test_emitted_view_reuses_exact_bytes_and_records_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            emitted = root / "emitted/x.source"
            emitted.parent.mkdir(parents=True)
            emitted.write_bytes(b"int f(void){return 0;}\n")
            sha = MODULE.sha256_file(emitted)
            row = {
                "view_id": "v4",
                "source_unit_id": "s",
                "repository_scope": "r",
                "source_mode": "full_file",
                "selected_sample_count": 1,
                "selected_sample_ids": ["a"],
                "materialization_status": MODULE.EMITTED_STATUS,
                "emitted_file": "emitted/x.source",
                "emitted_sha256": sha,
                "frontend_builtin_profile": {
                    "language": "cpp",
                    "language_resolution_reason": "project_file_extension",
                    "project_file_path": "x.cpp",
                },
            }
            prepared = MODULE.build_row(root, row, verify_bytes=True)
        self.assertEqual(prepared["terminal_status"], "parser_ready")
        self.assertEqual(prepared["emitted_source"]["sha256"], sha)
        self.assertEqual(prepared["parse_attempts"][0]["scratch_filename"], "v4.cpp")
        self.assertTrue(prepared["emitted_source"]["bytes_reused_exactly"])

    def test_emitted_path_escape_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "escapes materialized artifact"):
                MODULE.safe_emitted_path(Path(tmp), "../outside.source")


if __name__ == "__main__":
    unittest.main()
