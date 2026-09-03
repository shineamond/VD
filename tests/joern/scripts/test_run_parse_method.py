from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
