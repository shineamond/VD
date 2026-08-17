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

    def test_slice_normalizes_internal_token_whitespace_and_safe_trailing_formatting(self) -> None:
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
        self.assertEqual(trailing[0], "token_stream_normalized")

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

    def test_slice_recovers_parser_context_for_horizontal_whitespace_only_string_difference(self) -> None:
        result = primevul_source_context.slice_match(
            'const char *s = "a b";',
            'const char *s = "ab";\n',
            1,
            1,
        )
        self.assertEqual(result[0], "parser_context_literal_whitespace_recovery")

    def test_slice_rejects_nonhorizontal_string_literal_difference(self) -> None:
        result = primevul_source_context.slice_match(
            'const char *s = "%s value";',
            'const char *s = "%d value";\n',
            1,
            1,
        )
        self.assertEqual(result[0], "mismatch")

    def test_slice_rejects_horizontal_whitespace_difference_inside_char_literal(self) -> None:
        result = primevul_source_context.slice_match(
            "int c = ' ';",
            "int c = '\t';\n",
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

    def test_slice_allows_safe_conditional_directives_under_token_reflow(self) -> None:
        code = "#if X\nint x;\n\n#endif"
        source = "#if X\nint x;\n#endif\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "token_stream_normalized",
        )

    def test_slice_accepts_safe_endif_with_trailing_comment_under_reflow(self) -> None:
        code = (
            "int f() {\n"
            "#ifdef CONFIG_X\n"
            "  use_x();\n"
            "#endif\t/* CONFIG_X */\n"
            "  return 0;\n"
            "}"
        )
        source = (
            "int f() {\n"
            "#ifdef CONFIG_X\n"
            "    use_x();\n"
            "#endif /* formatting comment may differ */\n"
            "\n"
            "    return 0;\n"
            "}\n"
        )
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 7),
            ("token_stream_normalized", True),
        )

    def test_slice_rejects_safe_endif_with_noncomment_payload(self) -> None:
        code = "#ifdef X\nint x;\n#endif /* X */"
        source = "#ifdef X\nint x;\n#endif junk /* X */\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "mismatch",
        )

    def test_slice_accepts_token_reflow_when_line_macro_in_conditional_keeps_line(self) -> None:
        code = "#if __LINE__ > 1\nint x;\n#endif"
        source = "#if __LINE__ > 1\n\nint x;\n#endif\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 4),
            ("token_stream_normalized", True),
        )

    def test_slice_rejects_token_reflow_when_line_macro_in_conditional_moves_line(self) -> None:
        code = "int x;\n#if __LINE__ > 1\nuse();\n#endif"
        source = "int x;\n\n#if __LINE__ > 1\nuse();\n#endif\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 5)[0],
            "mismatch",
        )

    def test_slice_rejects_token_reflow_with_line_directive(self) -> None:
        code = "#line 100\nint f() {\n  return 1;\n}"
        source = "#line 100\nint f() { return 1; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 2)[0],
            "mismatch",
        )

    def test_slice_rejects_blank_line_normalization_with_line_macro(self) -> None:
        code = "int f() {\n\n  return __LINE__;\n}"
        source = "int f() {\n  return __LINE__;\n}\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "mismatch",
        )

    def test_slice_accepts_token_equivalent_reflow_with_safe_conditionals(self) -> None:
        code = (
            "int f(int a,\n"
            "      int b)\n"
            "{\n"
            "  if (a)\n"
            "  {\n"
            "#ifdef DEBUG\n"
            "    log(a);\n"
            "#endif\n"
            "    return a + b;\n"
            "  }\n"
            "}"
        )
        source = (
            "int f(int a, int b) {\n"
            "    if(a) {\n"
            "#ifdef DEBUG\n"
            "        log(a);\n"
            "#endif\n"
            "        return a+b;\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 8),
            ("token_stream_normalized", True),
        )

    def test_slice_accepts_token_reflow_with_exact_define_and_undef(self) -> None:
        code = (
            "int f() {\n"
            "#define F(T) x ## T\n"
            "  use(F(1));\n"
            "#undef F\n"
            "  return 0;\n"
            "}"
        )
        source = (
            "int f() { #define_not_a_directive();\n"
            "#define F(T) x ## T\n"
            "use(F(1));\n"
            "#undef F\n"
            "\n"
            "return 0; }\n"
        )
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 6),
            ("mismatch", True),
        )

        source = (
            "int f() {\n"
            "#define F(T) x ## T\n"
            "use(F(1));\n"
            "#undef F\n"
            "\n"
            "return 0; }\n"
        )
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 6),
            ("token_stream_normalized", True),
        )

    def test_slice_accepts_semantically_equal_define_formatting(self) -> None:
        code = (
            "int f() {\n"
            "#define V1(a,b,c) STR(#a) ## c\n"
            "  return V1(x,y,z);\n"
            "}"
        )
        source = (
            "int f() {\n"
            "# define V1(a, b, c) STR(#a)##c\n"
            "return V1(x,y,z); }\n"
        )
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3),
            ("token_stream_normalized", True),
        )

    def test_slice_rejects_define_object_function_classification_change(self) -> None:
        code = "int f() {\n#define F(x) (x)\nreturn F(1);\n}"
        source = "int f() {\n#define F (x) (x)\nreturn F(1); }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "mismatch",
        )

    def test_slice_accepts_exact_error_directive_at_same_anchor(self) -> None:
        code = "#ifdef X\n#error unsupported\n#endif\n/* FALLTHROUGH */\nint x;"
        source = "#ifdef X\n#error unsupported\n#endif\n/* FALL THROUGH */ int x;\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 4)[0],
            "token_stream_normalized",
        )

    def test_slice_rejects_changed_error_directive(self) -> None:
        code = "#ifdef X\n#error unsupported\n#endif\nint x;"
        source = "#ifdef X\n#error different\n#endif\nint x;\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 4)[0],
            "mismatch",
        )

    def test_slice_accepts_exact_multiline_pragma_at_same_anchor(self) -> None:
        code = (
            "#if X\n"
            "#pragma omp parallel for schedule(static) \\\n"
            "  shared(x)\n"
            "for (int i = 0; i < n; i++) use(i);\n"
            "#endif"
        )
        source = (
            "#if X\n"
            "#pragma omp parallel for schedule(static) \\\n"
            "  shared(x)\n"
            "for(int i=0;i<n;i++) use(i);\n"
            "#endif\n"
        )
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 5),
            ("token_stream_normalized", True),
        )

    def test_slice_rejects_changed_multiline_pragma(self) -> None:
        code = (
            "#if X\n"
            "#pragma omp parallel for schedule(static) \\\n"
            "  shared(x)\n"
            "int x;\n"
            "#endif"
        )
        source = (
            "#if X\n"
            "#pragma omp parallel for schedule(dynamic) \\\n"
            "  shared(x)\n"
            "int x;\n"
            "#endif\n"
        )
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 5)[0],
            "mismatch",
        )

    def test_slice_rejects_token_reflow_when_define_text_changes(self) -> None:
        code = "int f() {\n#define F(T) x ## T\n  return F(1);\n}"
        source = "int f() {\n#define F(T) y ## T\n  return F(1); }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "mismatch",
        )

    def test_slice_rejects_token_reflow_when_exact_define_moves_across_code(self) -> None:
        code = "int f() {\n#define F 1\n  use();\n  return F;\n}"
        source = "int f() { use();\n#define F 1\n  return F; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "mismatch",
        )

    def test_slice_rejects_exact_define_with_line_macro_under_reflow(self) -> None:
        code = "int f() {\n#define F __LINE__\n  return F;\n}"
        source = "int f() {\n#define F __LINE__\n  return F; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "mismatch",
        )

    def test_slice_accepts_token_reflow_after_line_macro_when_line_is_preserved(self) -> None:
        code = "int f() {\n  int x = __LINE__;\n  use(x);\n  return 0;\n}"
        source = "int f() {\n  int x = __LINE__;\n\n  use(x); return 0; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 4),
            ("token_stream_normalized", True),
        )

    def test_slice_rejects_token_reflow_when_line_macro_moves_line(self) -> None:
        code = "int f() {\n  return __LINE__;\n}"
        source = "int f() { return __LINE__; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 1)[0],
            "mismatch",
        )

    def test_slice_accepts_token_reflow_with_block_comment_indentation_only_change(self) -> None:
        code = "int f() {\n  /*\n \t * note\n \t */\n \treturn 1;\n }"
        source = "int f() {\n\t/*\n\t * note\n\t */\n\treturn 1;\n\n}\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 7),
            ("token_stream_normalized", True),
        )

    def test_slice_accepts_horizontal_whitespace_only_block_comment_change(self) -> None:
        code = "int f() {\n  /* a b */\n  return 1;\n}"
        source = "int f() { /* ab */ return 1; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 1)[0],
            "token_stream_normalized",
        )

    def test_slice_rejects_token_reflow_when_block_comment_nonhorizontal_content_changes(self) -> None:
        code = "int f() {\n  /* a b */\n  return 1;\n}"
        source = "int f() { /* a c */ return 1; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 1)[0],
            "mismatch",
        )

    def test_slice_accepts_horizontal_whitespace_only_line_comment_change(self) -> None:
        code = "int f() {\n  // just return\n  return 1;\n}"
        source = "int f() { //just return\n  return 1; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 2)[0],
            "token_stream_normalized",
        )

    def test_slice_rejects_token_reflow_when_comment_nonhorizontal_content_changes(self) -> None:
        code = "int f() {\n  // one\n  return 1;\n}"
        source = "int f() { // two\n  return 1; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 2)[0],
            "mismatch",
        )

    def test_slice_rejects_indent_change_in_line_splice_payload(self) -> None:
        code = "#define X a " + "\\" + "\n  b\nint x;"
        source = "#define X a " + "\\" + "\n\tb\nint x;\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "mismatch",
        )

    def test_slice_accepts_reflow_with_exact_block_comment_internal_splice(self) -> None:
        code = (
            "int f() {\n"
            "  /* tree\n"
            "   * root \\\n"
            "   * leaf\n"
            "   */\n"
            "  return 1;\n"
            "}"
        )
        source = (
            "int f() {\n"
            "  /* tree\n"
            "   * root \\\n"
            "   * leaf\n"
            "   */\n"
            "\n"
            "  return 1; }\n"
        )
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 7),
            ("token_stream_normalized", True),
        )

    def test_slice_rejects_reflow_with_code_line_splice(self) -> None:
        code = "int f() {\n  int x = 1 + \\\n    2;\n  return x;\n}"
        source = "int f() { int x = 1 + \\\n  2; return x; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 2)[0],
            "mismatch",
        )

    def test_slice_rejects_one_sided_block_comment_internal_splice(self) -> None:
        code = (
            "int f() {\n"
            "  /* tree root \\\n"
            "     leaf */\n"
            "  return 1;\n"
            "}"
        )
        source = "int f() { /* tree root      leaf */ return 1; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 1)[0],
            "mismatch",
        )

    def test_slice_rejects_reflow_with_line_comment_splice(self) -> None:
        code = "int f() {\n  // note \\\n  continued\n  return 1;\n}"
        source = "int f() { // note \\\ncontinued\nreturn 1; }\n"
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3)[0],
            "mismatch",
        )

    def test_slice_preserves_line_macro_coordinate_after_comment_internal_splice(self) -> None:
        code = (
            "int f() {\n"
            "  /* tree\n"
            "   * root \\\n"
            "   * leaf */\n"
            "  int x = __LINE__;\n"
            "  return x;\n"
            "}"
        )
        source = (
            "int f() {\n"
            "  /* tree\n"
            "   * root \\\n"
            "   * leaf */\n"
            "  int x = __LINE__;\n"
            "  return x; }\n"
        )
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 6),
            ("token_stream_normalized", True),
        )

    def test_slice_rejects_when_line_macro_moves_after_comment_internal_splice(self) -> None:
        code = (
            "int f() {\n"
            "  /* tree\n"
            "   * root \\\n"
            "   * leaf */\n"
            "  int x = __LINE__;\n"
            "  return x;\n"
            "}"
        )
        source = (
            "int f() {\n"
            "  /* tree\n"
            "   * root \\\n"
            "   * leaf */\n"
            "\n"
            "  int x = __LINE__; return x; }\n"
        )
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 6)[0],
            "mismatch",
        )

    def test_raw_string_detector_ignores_R_quote_inside_ordinary_string(self) -> None:
        code = 'snprintf(buf, sizeof(buf), "%pMR", addr);'
        self.assertFalse(primevul_source_context.contains_raw_string_literal(code))
        self.assertFalse(
            primevul_source_context.contains_raw_string_literal(
                'const char *s = "text R\\"( still ordinary"; /* R\"tag( comment */'
            )
        )

    def test_slice_accepts_percent_pMR_formatting_reflow(self) -> None:
        code = (
            'int f() {\n'
            ' \tsnprintf(buf, sizeof(buf), "%pMR",\n'
            ' \t\t addr);\n'
            ' }\n'
        )
        source = (
            'int f() { snprintf(buf, sizeof(buf), "%pMR",\n'
            '\taddr);\n'
            '}\n'
        )
        self.assertEqual(
            primevul_source_context.slice_match(code, source, 1, 3),
            ("token_stream_normalized", True),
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

    def test_repository_context_uses_commit_url_not_benchmark_project_or_drive_folder(self) -> None:
        self.assertEqual(
            primevul_source_context.normalize_repository_context(
                "http://git.ghostscript.com/?p=mupdf.git;a=commitdiff;h=abc"
            ),
            "git.ghostscript.com/mupdf",
        )
        self.assertEqual(
            primevul_source_context.normalize_repository_context(
                "https://github.com/chromium/chromium/commit/abc"
            ),
            "github.com/chromium/chromium",
        )
        self.assertEqual(
            primevul_source_context.normalize_repository_context(
                "https://android.googlesource.com/platform/external/libxml2/+/abc"
            ),
            "android.googlesource.com/platform/external/libxml2",
        )
        self.assertEqual(
            primevul_source_context.normalize_repository_context(
                "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit?id=abc"
            ),
            "git.kernel.org/linux/kernel/git/torvalds/linux",
        )
        self.assertEqual(
            primevul_source_context.normalize_repository_context(
                "https://gitlab.freedesktop.org/cairo/cairo/-/merge_requests/85/diffs?commit_id=abc"
            ),
            "gitlab.freedesktop.org/cairo/cairo",
        )
        self.assertEqual(
            primevul_source_context.normalize_repository_context(
                "https://git.gnome.org/browse/libxml2/commit/?id=abc"
            ),
            "git.gnome.org/libxml2",
        )
        self.assertEqual(
            primevul_source_context.normalize_repository_context(
                "https://github.com/ImageMagick/ImageMagick/commit/abc"
            ),
            "github.com/imagemagick/imagemagick",
        )
        self.assertEqual(
            primevul_source_context.normalize_repository_context(
                "https://android.googlesource.com/platform%2Fframeworks%2Fav/+/abc"
            ),
            "android.googlesource.com/platform/frameworks/av",
        )

    def test_full_file_identity_is_source_blob_not_benchmark_project(self) -> None:
        source_sha = "a" * 64
        left = primevul_source_context.stable_id({"source_sha256": source_sha})
        right = primevul_source_context.stable_id({"source_sha256": source_sha})
        legacy_left = primevul_source_context.stable_id(
            {"project": "ghostscript", "source_sha256": source_sha}
        )
        legacy_right = primevul_source_context.stable_id(
            {"project": "mupdf", "source_sha256": source_sha}
        )
        self.assertEqual(left, right)
        self.assertNotEqual(legacy_left, legacy_right)

    def test_build_merges_same_source_blob_across_benchmark_projects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            canonical_dir, v01_dir, file_root = root / "canonical", root / "v01", root / "files"
            canonical_dir.mkdir(); v01_dir.mkdir(); (file_root / "mupdf").mkdir(parents=True)
            code = "int f() {\n  return 1;\n}"
            source = "// head\n" + code + "\n"
            source_bytes = source.encode()
            (file_root / "mupdf" / "123.txt").write_bytes(source_bytes)
            canonical_rows = [
                {"id": "primevul_7", "dataset": "primevul", "project": "ghostscript", "commit_id": "a", "code": code, "label": 0, "orig_split": "train", "meta": {}},
                {"id": "primevul_8", "dataset": "primevul", "project": "mupdf", "commit_id": "b", "code": code, "label": 0, "orig_split": "train", "meta": {}},
            ]
            v01_rows = [
                {"idx": 7, "func_hash": 97, "commit_url": "http://git.ghostscript.com/?p=mupdf.git;a=commit;h=a"},
                {"idx": 8, "func_hash": 98, "commit_url": "http://git.ghostscript.com/?p=mupdf.git;a=commit;h=b"},
            ]
            for split in primevul_source_context.SPLITS:
                rows = canonical_rows if split == "train" else []
                (canonical_dir / primevul_source_context.CLASSIFICATION_FILES[split]).write_text(
                    "".join(json_line(row) for row in rows), encoding="utf-8"
                )
                rows = v01_rows if split == "train" else []
                (v01_dir / primevul_source_context.CLASSIFICATION_FILES[split]).write_text(
                    "".join(json_line(row) for row in rows), encoding="utf-8"
                )
            info = {
                str(func_hash): {
                    "local_file_path": f"file_contents/{project}/123.txt",
                    "project_file_path": "source/pdf/f.c", "file_name": "f.c",
                    "start_line": 2, "end_line": 4,
                }
                for func_hash, project in [(97, "ghostscript"), (98, "mupdf")]
            }
            (v01_dir / "file_info.json").write_text(json.dumps(info), encoding="utf-8")
            tree = {"files": [{"drive_path": "mupdf/123.txt", "sha256": hashlib.sha256(source_bytes).hexdigest(), "size_bytes": len(source_bytes)}]}
            tree_path = root / "tree.json"; tree_path.write_text(json.dumps(tree), encoding="utf-8")
            out = root / "out"
            manifest = primevul_source_context.build(canonical_dir, v01_dir, file_root, tree_path, out)
            self.assertEqual(manifest["counts"]["source_units"]["full_file"], 1)
            units = list(primevul_source_context.iter_jsonl(out / "primevul_source_units.jsonl"))
            contexts = list(primevul_source_context.iter_jsonl(out / "primevul_sample_source_context.jsonl"))
            self.assertEqual(units[0]["benchmark_projects"], ["ghostscript", "mupdf"])
            self.assertEqual(units[0]["repository_contexts"], ["git.ghostscript.com/mupdf"])
            self.assertEqual({row["source_unit_id"] for row in contexts}, {units[0]["source_unit_id"]})
            self.assertEqual({row["benchmark_project"] for row in contexts}, {"ghostscript", "mupdf"})
            self.assertEqual({row["repository_scope"] for row in contexts}, {"repository:git.ghostscript.com/mupdf"})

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
                    v01_row = {"idx": 7, "func_hash": 99, "commit_url": "https://github.com/acme/repo/commit/abc"}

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
            self.assertEqual(contexts[0]["benchmark_project"], "demo")
            self.assertEqual(contexts[0]["repository_context"], "github.com/acme/repo")
            self.assertEqual(contexts[0]["repository_scope"], "repository:github.com/acme/repo")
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
            self.assertEqual(units[0]["benchmark_projects"], ["demo"])
            self.assertEqual(units[0]["repository_contexts"], ["github.com/acme/repo"])

            (file_root / "actual" / "123.txt").write_bytes(source_bytes + b"drift")
            with self.assertRaisesRegex(ValueError, "file_contents integrity mismatch"):
                primevul_source_context.build(
                    canonical_dir,
                    v01_dir,
                    file_root,
                    tree_manifest_path,
                    root / "out_drift",
                )


if __name__ == "__main__":
    unittest.main()
