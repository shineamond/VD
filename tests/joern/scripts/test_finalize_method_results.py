from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[3] / "pipeline/joern/finalize_method_results.py"
spec = importlib.util.spec_from_file_location("finalize_method_results", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


class FinalizeMethodResultsTests(unittest.TestCase):
    def test_merge_preserves_resolved_and_replaces_incomplete(self) -> None:
        baseline = [
            {
                "view_id": "v",
                "sample_id": "s1",
                "terminal_status": "target_method_resolved",
                "method": {"name": "baseline"},
            },
            {
                "view_id": "v",
                "sample_id": "s2",
                "terminal_status": "target_method_missing",
            },
        ]
        delta = [
            {
                "view_id": "v",
                "sample_id": "s1",
                "terminal_status": "target_method_missing",
            },
            {
                "view_id": "v",
                "sample_id": "s2",
                "terminal_status": "target_method_resolved",
                "method": {"name": "delta"},
            },
        ]
        merged, stats = m.merge_results(baseline, [delta])
        by_id = {row["sample_id"]: row for row in merged}
        self.assertEqual(by_id["s1"]["method"]["name"], "baseline")
        self.assertEqual(by_id["s2"]["method"]["name"], "delta")
        self.assertEqual(stats["resolved_rows_preserved"], 1)
        self.assertEqual(stats["incomplete_rows_replaced"], 1)

    def test_merge_rejects_unknown_delta_sample(self) -> None:
        baseline = [{"view_id": "v", "sample_id": "s", "terminal_status": "target_method_missing"}]
        delta = [{"view_id": "other", "sample_id": "x", "terminal_status": "target_method_resolved"}]
        with self.assertRaisesRegex(ValueError, "absent from baseline"):
            m.merge_results(baseline, [delta])


if __name__ == "__main__":
    unittest.main()
