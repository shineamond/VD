from __future__ import annotations

import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "pipeline/source/primevul_source_context.py"
spec = importlib.util.spec_from_file_location("primevul_source_context", MODULE_PATH)
assert spec and spec.loader
primevul_source_context = importlib.util.module_from_spec(spec)
spec.loader.exec_module(primevul_source_context)


def json_line(value: dict) -> str:
    return json.dumps(value, separators=(",", ":")) + "\n"


class PrimeVulSourceContextTests(unittest.TestCase):
    def test_slice_exact(self) -> None:
        result = primevul_source_context.slice_match("a\nb", "x\na\nb\ny", 2, 3)
        self.assertEqual(result, ("exact", True))

    def test_slice_outer_whitespace(self) -> None:
        result = primevul_source_context.slice_match(" a\n", "x\na\ny", 2, 2)
        self.assertEqual(result[0], "outer_whitespace")

    def test_range_invalid(self) -> None:
        result = primevul_source_context.slice_match("x", "x", 2, 1)
        self.assertFalse(result[1])

    def test_slice_accepts_leading_indentation_only_difference(self) -> None:
        code = "int f() {\n                call();\n        }\n"
        source = "head\nint f() {\n\t\tcall();\n\t}\ntail\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 2, 4),
            ("leading_indentation_normalized", True),
        )

    def test_slice_normalizes_internal_token_whitespace_but_not_trailing_edges(self) -> None:
        internal = primevul_source_context.slice_match(
            "int f() {\n  return a + b;\n}",
            "int f() {\n  return a  + b;\n}\n",
            1,
            3,
        )
        trailing = primevul_source_context.slice_match(
            "int f() {\n  return 1;  \n}",
            "int f() {\n  return 1;\n}\n",
            1,
            3,
        )
        self.assertEqual(internal[0], "lexical_whitespace_normalized")
        self.assertEqual(trailing[0], "mismatch")

    def test_slice_accepts_equal_tokens_with_internal_horizontal_whitespace_change(self) -> None:
        code = "static int f(char *p) {\n\treturn (unsigned char) *p;\n}"
        source = "static int f(char *p) {\n\treturn (unsigned char)*p;\n}\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3),
            ("lexical_whitespace_normalized", True),
        )

    def test_slice_rejects_whitespace_that_changes_token_boundaries(self) -> None:
        result = primevul_source_context.slice_match(
            "int f() {\n  int x;\n}",
            "int f() {\n  intx;\n}\n",
            1,
            3,
        )
        self.assertEqual(result[0], "mismatch")

    def test_slice_rejects_lexical_match_with_preprocessor_hash(self) -> None:
        result = primevul_source_context.slice_match(
            "#define F(x) (x)\nint x;",
            "#define F (x) (x)\nint x;\n",
            1,
            2,
        )
        self.assertEqual(result[0], "mismatch")

    def test_slice_rejects_whitespace_difference_inside_string_literal(self) -> None:
        result = primevul_source_context.slice_match(
            'const char *s = "a b";',
            'const char *s = "ab";\n',
            1,
            1,
        )
        self.assertEqual(result[0], "mismatch")

    def test_slice_accepts_blank_line_only_difference(self) -> None:
        code = "int f() {\n  call();\n\n  return 0;\n}"
        source = "int f() {\n  call();\n  return 0;\n}\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 4),
            ("blank_line_normalized", True),
        )

    def test_slice_rejects_blank_line_normalization_with_preprocessor_directive(self) -> None:
        code = "#if X\nint x;\n\n#endif"
        source = "#if X\nint x;\n#endif\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "mismatch",
        )

    def test_slice_rejects_blank_line_normalization_with_line_macro(self) -> None:
        code = "int f() {\n\n  return __LINE__;\n}"
        source = "int f() {\n  return __LINE__;\n}\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "mismatch",
        )

    def test_slice_rejects_indent_change_in_line_splice_payload(self) -> None:
        code = "#define X a " + "\\" + "\n  b\nint x;"
        source = "#define X a " + "\\" + "\n\tb\nint x;\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "mismatch",
        )

    def test_slice_rejects_raw_string_indentation_normalization(self) -> None:
        code = 'const char *s = R"tag(first\n  second)tag";'
        source = 'const char *s = R"tag(first\n\tsecond)tag";\n'
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 2)[0],
            "mismatch",
        )

    def test_unique_whole_file_location(self) -> None:
        result = primevul_source_context.locate_unique_in_file("a\nb", "x\na\nb\ny")
        self.assertEqual(result, ("exact_unique_in_file", 2, 3))

    def test_form_feed_is_not_a_physical_line_boundary(self) -> None:
        source = "banner\fform-feed whitespace\nint f() {\n  return 1;\n}\n"
        code = "int f() {\n  return 1;\n}"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 2, 4),
            ("exact", True),
        )
        self.assertEqual(
            primevul_source_context.locate_unique_in_file(code, source),
            ("exact_unique_in_file", 2, 4),
        )

    def test_snippet_source_unit_id_is_sample_readable(self) -> None:
        sample_id = "primevul_123"
        self.assertEqual(f"snippet_{sample_id}", "snippet_primevul_123")

    def test_build_uses_unique_basename_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            canonical_dir = root / "canonical"
            v01_dir = root / "v01"
            file_root = root / "files"
            output_dir = root / "out"
            canonical_dir.mkdir()
            v01_dir.mkdir()
            (file_root / "actual").mkdir(parents=True)

            code = "int f() {\n  return 1;\n}"
            source = "// head\n" + code + "\n// tail\n"
            source_bytes = source.encode()
            (file_root / "actual" / "123.txt").write_bytes(source_bytes)

            for split in primevul_source_context.SPLITS:
                canonical_row = None
                v01_row = None
                if split == "train":
                    canonical_row = {
                        "id": "primevul_7",
                        "dataset": "primevul",
                        "project": "demo",
                        "commit_id": "commit",
                        "code": code,
                        "label": 0,
                        "orig_split": "train",
                        "meta": {},
                    }
                    v01_row = {"idx": 7, "func_hash": 99}

                canonical_path = (
                    canonical_dir / primevul_source_context.CLASSIFICATION_FILES[split]
                )
                canonical_path.write_text(
                    json_line(canonical_row) if canonical_row else "",
                    encoding="utf-8",
                )
                v01_path = v01_dir / primevul_source_context.CLASSIFICATION_FILES[split]
                v01_path.write_text(
                    json_line(v01_row) if v01_row else "",
                    encoding="utf-8",
                )

            (v01_dir / "file_info.json").write_text(
                json.dumps(
                    {
                        "99": {
                            "local_file_path": "file_contents/declared/123.txt",
                            "project_file_path": "src/f.c",
                            "file_name": "f.c",
                            "start_line": 2,
                            "end_line": 4,
                        }
                    }
                ),
                encoding="utf-8",
            )
            tree_manifest = {
                "files": [
                    {
                        "drive_path": "actual/123.txt",
                        "sha256": hashlib.sha256(source_bytes).hexdigest(),
                        "size_bytes": len(source_bytes),
                        "google_drive_file_id": "drive-id",
                        "mime_type": "application/octet-stream",
                    }
                ]
            }
            tree_manifest_path = root / "tree.json"
            tree_manifest_path.write_text(json.dumps(tree_manifest), encoding="utf-8")

            manifest = primevul_source_context.build(
                canonical_dir,
                v01_dir,
                file_root,
                tree_manifest_path,
                output_dir,
            )
            counts = manifest["counts"]
            self.assertEqual(counts["samples"]["total"], 1)
            self.assertEqual(counts["samples"]["source_mode"]["full_file"], 1)
            self.assertEqual(counts["samples"]["source_mode"]["canonical_snippet"], 0)
            self.assertEqual(counts["file_context"]["total"], 1)
            self.assertEqual(
                counts["file_context"]["path_resolution"]["unique_file_hash_basename"],
                1,
            )
            self.assertEqual(counts["file_context"]["decoding"]["total"], 1)
            self.assertEqual(counts["file_context"]["slice_validation"]["verified"], 1)
            self.assertTrue(all(manifest["count_invariants"].values()))

            contexts = list(
                primevul_source_context.iter_jsonl(
                    output_dir / "primevul_sample_source_context.jsonl"
                )
            )
            self.assertEqual(contexts[0]["source_mode"], "full_file")
            self.assertEqual(contexts[0]["slice_match"], "exact")
            self.assertEqual(contexts[0]["declared_start_line"], 2)
            self.assertEqual(contexts[0]["declared_end_line"], 4)
            self.assertEqual(contexts[0]["snippet_match_start_line"], 2)
            self.assertEqual(contexts[0]["snippet_match_end_line"], 4)
            self.assertNotIn("target_start_line", contexts[0])
            self.assertNotIn("target_end_line", contexts[0])

            units = list(
                primevul_source_context.iter_jsonl(
                    output_dir / "primevul_source_units.jsonl"
                )
            )
            self.assertRegex(units[0]["source_unit_id"], r"^file_primevul_[0-9a-f]{16}$")


if __name__ == "__main__":
    unittest.main()
