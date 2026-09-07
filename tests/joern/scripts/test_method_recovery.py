from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[3] / "pipeline/joern/method_recovery.py"
spec = importlib.util.spec_from_file_location("method_recovery", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


def method(name: str, start: int, end: int, filename: str = "v.c", external: bool = False, node_count: int = 7) -> dict:
    return {"name": name, "full_name": name, "line_start": start, "line_end": end, "filename": filename, "is_external": external, "node_count": node_count}


class MethodRecoveryTests(unittest.TestCase):
    def test_full_file_uses_verified_snippet_span(self) -> None:
        evidence = m.target_evidence({"id": "s", "source_mode": "full_file", "snippet_match_start_line": 20, "snippet_match_end_line": 30})
        result = m.recover_method(evidence, [method("outer", 1, 100), method("target", 18, 32)], "v.c")
        self.assertEqual(result["terminal_status"], "target_method_resolved")
        self.assertEqual(result["method"]["name"], "target")
        self.assertEqual(result["method"]["node_count"], 7)

    def test_full_file_equal_tightest_is_ambiguous(self) -> None:
        evidence = m.TargetEvidence("s", "full_file", 20, 30, "verified_full_file_snippet_span")
        result = m.recover_method(evidence, [method("a", 18, 32), method("b", 18, 32)], "v.c")
        self.assertEqual(result["terminal_status"], "target_method_ambiguous")

    def test_full_file_missing(self) -> None:
        evidence = m.TargetEvidence("s", "full_file", 20, 30, "verified_full_file_snippet_span")
        result = m.recover_method(evidence, [method("x", 1, 10)], "v.c")
        self.assertEqual(result["terminal_status"], "target_method_missing")

    def test_snippet_requires_method_to_cover_physical_extent(self) -> None:
        evidence = m.TargetEvidence("s", "canonical_snippet", None, None, "sample_specific_canonical_snippet_source")
        result = m.recover_method(
            evidence,
            [method("target", 1, 20), method("lambda", 5, 8)],
            "v.c",
            canonical_snippet_span=(1, 20),
        )
        self.assertEqual(result["terminal_status"], "target_method_resolved")
        self.assertEqual(result["method"]["name"], "target")
        self.assertEqual(result["evidence_kind"], "sample_specific_canonical_snippet_physical_extent")

    def test_snippet_rejects_degenerate_parser_recovery_method(self) -> None:
        evidence = m.TargetEvidence("s", "canonical_snippet", None, None, "sample_specific_canonical_snippet_source")
        result = m.recover_method(
            evidence,
            [method("NCURSES_SP_NAME", 1, 1, node_count=5)],
            "v.c",
            canonical_snippet_span=(1, 82),
        )
        self.assertEqual(result["terminal_status"], "target_method_missing")
        self.assertEqual(result["candidate_count"], 0)

    def test_snippet_equal_extent_candidates_are_ambiguous(self) -> None:
        evidence = m.TargetEvidence("s", "canonical_snippet", None, None, "sample_specific_canonical_snippet_source")
        result = m.recover_method(
            evidence,
            [method("a", 1, 20), method("b", 1, 20)],
            "v.c",
            canonical_snippet_span=(1, 20),
        )
        self.assertEqual(result["terminal_status"], "target_method_ambiguous")

    def test_global_and_external_methods_are_ignored(self) -> None:
        evidence = m.TargetEvidence("s", "canonical_snippet", None, None, "sample_specific_canonical_snippet_source")
        result = m.recover_method(
            evidence,
            [
                method("<global>", 1, 20),
                method("ext", 1, 20, external=True),
                method("target", 1, 20),
            ],
            "v.c",
            canonical_snippet_span=(1, 20),
        )
        self.assertEqual(result["method"]["name"], "target")


if __name__ == "__main__":
    unittest.main()
