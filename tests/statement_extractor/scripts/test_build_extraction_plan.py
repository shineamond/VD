from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[3] / "pipeline/statement_extract/build_extraction_plan.py"
spec = importlib.util.spec_from_file_location("build_extraction_plan", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


class BuildExtractionPlanTests(unittest.TestCase):
    def context(self, sample_id: str, label: int = 0) -> dict:
        return {
            "id": sample_id,
            "label": label,
            "orig_split": "train",
            "source_mode": "full_file",
        }

    def parser_row(self, sample_id: str, defines: list[str] | None = None) -> dict:
        return {
            "view_id": "v1",
            "source_mode": "full_file",
            "source_unit_id": "file_1",
            "selected_sample_ids": [sample_id],
            "emitted_source": {"path": "emitted/v1.source", "sha256": "abc"},
            "parse_attempts": [{
                "language": "cpp",
                "scratch_filename": "v1.cpp",
                "frontend_defines": defines or [],
            }],
        }

    def resolved(self, sample_id: str) -> dict:
        return {
            "sample_id": sample_id,
            "view_id": "v1",
            "terminal_status": "target_method_resolved",
            "selected_frontend": "cpp",
            "selected_chunk_id": "chunk-cpp",
            "producer_artifact": "baseline",
            "method": {
                "name": "f",
                "full_name": "f:int()",
                "filename": "v1.cpp",
                "line_start": 10,
                "line_end": 20,
            },
        }

    def test_updates_override_base_parser_configuration(self) -> None:
        base = {"v1": self.parser_row("s1")}
        update = {"v1": self.parser_row("s1", ["ATTR"])}
        merged = m.effective_parser_rows(base, update)
        self.assertEqual(merged["v1"]["parse_attempts"][0]["frontend_defines"], ["ATTR"])

    def test_resolved_sample_becomes_eligible_sample(self) -> None:
        eligible_samples, exclusions = m.build_rows(
            {"s1": self.context("s1", 1)},
            {"s1": self.resolved("s1")},
            {"v1": self.parser_row("s1", ["ATTR"])},
        )
        self.assertEqual(exclusions, [])
        self.assertEqual(len(eligible_samples), 1)
        self.assertEqual(eligible_samples[0]["sample_id"], "s1")
        self.assertEqual(eligible_samples[0]["label"], 1)
        self.assertEqual(eligible_samples[0]["parser"]["frontend_defines"], ["ATTR"])
        self.assertEqual(eligible_samples[0]["cpg"], {"producer_artifact": "baseline", "chunk_id": "chunk-cpp"})
        self.assertEqual(eligible_samples[0]["method"]["line_start"], 10)

    def test_missing_and_unselected_samples_become_exclusions(self) -> None:
        missing = {
            "sample_id": "s1",
            "view_id": "v1",
            "terminal_status": "target_method_missing",
        }
        eligible_samples, exclusions = m.build_rows(
            {"s1": self.context("s1"), "s2": self.context("s2", 1)},
            {"s1": missing},
            {"v1": self.parser_row("s1")},
        )
        self.assertEqual(eligible_samples, [])
        by_id = {row["sample_id"]: row for row in exclusions}
        self.assertEqual(by_id["s1"]["reason"], "target_method_missing")
        self.assertEqual(by_id["s2"]["reason"], "not_selected_for_method_recovery")

    def test_resolved_sample_must_belong_to_parser_view(self) -> None:
        with self.assertRaisesRegex(ValueError, "absent from parser view"):
            m.build_rows(
                {"s1": self.context("s1")},
                {"s1": self.resolved("s1")},
                {"v1": self.parser_row("other")},
            )


class BuildExtractionArtifactTests(unittest.TestCase):
    def write_jsonl(self, path: Path, rows: list[dict]) -> None:
        path.write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
            encoding="utf-8",
        )

    def test_artifact_accounts_for_all_canonical_samples(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            context = root / "context.jsonl"
            methods = root / "methods.jsonl"
            base = root / "base.jsonl"
            updates = root / "updates.jsonl"
            out = root / "out"
            helper = BuildExtractionPlanTests()
            self.write_jsonl(context, [helper.context("s1", 1), helper.context("s2")])
            self.write_jsonl(methods, [helper.resolved("s1")])
            self.write_jsonl(base, [helper.parser_row("s1")])
            self.write_jsonl(updates, [helper.parser_row("s1", ["ATTR"])])
            m.build_artifact(
                source_context=context,
                method_results=methods,
                parser_inputs_base=base,
                parser_input_updates=updates,
                output_dir=out,
            )
            summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["counts"]["canonical_samples"], 2)
            self.assertEqual(summary["counts"]["eligible_samples"], 1)
            self.assertEqual(summary["counts"]["exclusions"], 1)
            self.assertTrue((out / "eligible_samples.jsonl").is_file())
            self.assertTrue((out / "_COMPLETE.json").is_file())


if __name__ == "__main__":
    unittest.main()
