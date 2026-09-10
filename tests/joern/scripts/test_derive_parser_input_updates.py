from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[3] / "pipeline/joern/derive_parser_input_updates.py"
spec = importlib.util.spec_from_file_location("derive_parser_input_updates", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, sort_keys=True) + "\n")


def write_jsonl(path: Path, rows) -> None:
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))


class DeriveParserInputUpdatesTests(unittest.TestCase):
    def fixture(self, root: Path):
        base = root / "base"
        materialized = root / "materialized"
        compatibility = root / "compatibility"
        for directory in (base, materialized, compatibility):
            directory.mkdir()
        emitted = materialized / "emitted"
        emitted.mkdir()
        source1 = b"IN int f(void) { return 0; }\n"
        source2 = b"int g(void) { return 0; }\n"
        (emitted / "v1.source").write_bytes(source1)
        (emitted / "v2.source").write_bytes(source2)

        base_rows = [
            {
                "schema_version": 2,
                "view_id": "v1",
                "terminal_status": "parser_ready",
                "emitted_source": {
                    "path": "emitted/v1.source",
                    "sha256": __import__("hashlib").sha256(source1).hexdigest(),
                    "bytes_reused_exactly": True,
                },
                "parse_attempts": [
                    {"attempt_index": 0, "language": "c", "scratch_filename": "v1.c"}
                ],
            },
            {
                "schema_version": 2,
                "view_id": "v2",
                "terminal_status": "parser_ready",
                "emitted_source": {
                    "path": "emitted/v2.source",
                    "sha256": __import__("hashlib").sha256(source2).hexdigest(),
                    "bytes_reused_exactly": True,
                },
                "parse_attempts": [
                    {"attempt_index": 0, "language": "c", "scratch_filename": "v2.c"}
                ],
            },
        ]
        write_jsonl(base / "parser_input_views.jsonl", base_rows)
        write_json(base / "summary.json", {"artifact": m.BASE_ARTIFACT, "dataset": "d"})
        definitions = {
            "schema_version": 1,
            "artifact": m.COMPATIBILITY_ARTIFACT,
            "definitions": [{"token": "IN", "define": "IN="}],
        }
        write_json(compatibility / "definitions.json", definitions)
        write_json(
            compatibility / "summary.json",
            {
                "schema_version": 1,
                "artifact": m.COMPATIBILITY_ARTIFACT,
                "dataset": "d",
            },
        )
        write_json(
            compatibility / "_COMPLETE.json",
            {"schema_version": 1, "artifact": m.COMPATIBILITY_ARTIFACT},
        )
        return base, materialized, compatibility

    def test_emits_only_changed_complete_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base, materialized, compatibility = self.fixture(root)
            output = root / "updates"
            m.build_updates(base, materialized, compatibility, output)

            rows = list(m.iter_jsonl(output / "parser_input_updates.jsonl"))
            self.assertEqual([row["view_id"] for row in rows], ["v1"])
            self.assertEqual(rows[0]["terminal_status"], "parser_ready")
            self.assertEqual(rows[0]["emitted_source"]["path"], "emitted/v1.source")
            self.assertEqual(rows[0]["parse_attempts"][0]["frontend_defines"], ["IN="])
            summary = json.loads((output / "summary.json").read_text())
            self.assertTrue(summary["scope"]["missing_view_means_unchanged_from_parent"])
            self.assertEqual(summary["counts"]["updated_views"], 1)

    def test_function_like_identity_define_is_required_by_base_token(self) -> None:
        required, blocked = m.define_constraints(
            b"PJ_DEF(pj_status_t) f(void);\n",
            [{"token": "PJ_DEF", "define": "PJ_DEF(x)=x"}],
        )
        self.assertEqual(required, ["PJ_DEF(x)=x"])
        self.assertEqual(blocked, [])

    def test_function_like_identity_define_is_blocked_by_source_lifecycle(self) -> None:
        required, blocked = m.define_constraints(
            b"#define PJ_DEF(type) type\nPJ_DEF(pj_status_t) f(void);\n",
            [{"token": "PJ_DEF", "define": "PJ_DEF(x)=x"}],
        )
        self.assertEqual(required, [])
        self.assertEqual(blocked, ["PJ_DEF(x)=x"])

    def test_comments_and_literals_do_not_require_defines(self) -> None:
        required, blocked = m.define_constraints(
            b"/* IN */ const char *s = \"OUT\"; // FLAG\nint f(void);\n",
            [
                {"token": "IN", "define": "IN"},
                {"token": "OUT", "define": "OUT"},
                {"token": "FLAG", "define": "FLAG"},
            ],
        )
        self.assertEqual(required, [])
        self.assertEqual(blocked, [])

    def test_constraint_output_preserves_definition_order(self) -> None:
        definitions = [
            {"token": "ZED", "define": "ZED=1"},
            {"token": "ALPHA", "define": "ALPHA"},
            {"token": "MID", "define": "MID(x)=x"},
        ]
        required, blocked = m.define_constraints(
            b"#define ALPHA 1\nint f(ZED value, MID(int) other);\n",
            definitions,
        )
        self.assertEqual(required, ["ZED=1", "MID(x)=x"])
        self.assertEqual(blocked, ["ALPHA"])

    def test_source_lifecycle_blocks_discovered_define(self) -> None:
        required, blocked = m.define_constraints(
            b"#define IN const\nvoid f(IN int *x);\n",
            [{"token": "IN", "define": "IN"}],
        )
        self.assertEqual(required, [])
        self.assertEqual(blocked, ["IN"])

    def test_source_undef_define_lifecycle_is_blocked(self) -> None:
        required, blocked = m.define_constraints(
            b"#undef IN\n#define IN const\nvoid f(IN int *x);\n",
            [{"token": "IN", "define": "IN"}],
        )
        self.assertEqual(required, [])
        self.assertEqual(blocked, ["IN"])

    def test_selected_scope_does_not_expand_to_other_views(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base, materialized, compatibility = self.fixture(root)
            output = root / "updates"
            m.build_updates(
                base,
                materialized,
                compatibility,
                output,
                selected_view_ids={"v2"},
            )
            self.assertEqual(
                list(m.iter_jsonl(output / "parser_input_updates.jsonl")),
                [],
            )

    def test_rejects_missing_selected_view(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base, materialized, compatibility = self.fixture(root)
            with self.assertRaisesRegex(ValueError, "missing from base"):
                m.build_updates(
                    base,
                    materialized,
                    compatibility,
                    root / "updates",
                    selected_view_ids={"missing"},
                )


if __name__ == "__main__":
    unittest.main()
