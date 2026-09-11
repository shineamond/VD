from __future__ import annotations

import importlib.util
import json
import tempfile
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


    def test_build_artifact_records_producer_and_cpg_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = root / "baseline"
            delta = root / "delta"
            output = root / "final"
            for directory in (baseline, delta):
                directory.mkdir()
                (directory / "summary.json").write_text(json.dumps({
                    "dataset": "primevul",
                    "recovery_policy": m.RECOVERY_POLICY,
                }))
                (directory / "cpg_index.jsonl").write_text("{}\n")
            (baseline / "sample_parse_method_results.jsonl").write_text(
                json.dumps({"view_id": "v", "sample_id": "s1", "terminal_status": "target_method_resolved"}) + "\n" +
                json.dumps({"view_id": "v", "sample_id": "s2", "terminal_status": "target_method_missing"}) + "\n"
            )
            (delta / "sample_parse_method_results.jsonl").write_text(
                json.dumps({"view_id": "v", "sample_id": "s2", "terminal_status": "target_method_resolved"}) + "\n"
            )
            m.build_artifact(baseline, [("compatibility_delta", delta)], output)
            rows = [json.loads(line) for line in (output / "sample_parse_method_results.jsonl").read_text().splitlines()]
            by_id = {row["sample_id"]: row for row in rows}
            self.assertEqual(by_id["s1"]["producer_artifact"], "baseline")
            self.assertEqual(by_id["s2"]["producer_artifact"], "compatibility_delta")
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(summary["schema_version"], 2)
            self.assertEqual(summary["inputs"]["baseline_cpg_index_sha256"], m.sha256_file(baseline / "cpg_index.jsonl"))
            self.assertEqual(summary["inputs"]["deltas"][0]["cpg_index_sha256"], m.sha256_file(delta / "cpg_index.jsonl"))


    def test_delta_producer_ids_are_semantic_and_unique(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid delta producer"):
            m.validate_delta_artifacts([("baseline", Path("delta"))])
        with self.assertRaisesRegex(ValueError, "duplicate delta producer"):
            m.validate_delta_artifacts([
                ("compatibility_delta", Path("a")),
                ("compatibility_delta", Path("b")),
            ])
        m.validate_delta_artifacts([("compatibility_delta", Path("delta"))])

    def test_parse_delta_argument_requires_named_path(self) -> None:
        with self.assertRaisesRegex(ValueError, "PRODUCER_ID=PATH"):
            m.parse_delta_argument("delta")
        name, path = m.parse_delta_argument("compatibility_delta=delta")
        self.assertEqual(name, "compatibility_delta")
        self.assertEqual(path, Path("delta").resolve())


if __name__ == "__main__":
    unittest.main()
