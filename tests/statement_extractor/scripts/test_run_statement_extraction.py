from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODULE_PATH = ROOT / "pipeline/statement_extract/run_statement_extraction.py"
spec = importlib.util.spec_from_file_location("run_statement_extraction", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


class StatementExtractionRunnerTests(unittest.TestCase):
    def row(self, sample_id: str, producer: str, chunk: str) -> dict:
        return {
            "sample_id": sample_id,
            "cpg": {"producer_artifact": producer, "chunk_id": chunk},
            "parser": {"language": "c", "scratch_filename": f"{sample_id}.c"},
        }

    def test_representative_selection_covers_each_producer(self) -> None:
        rows = [
            self.row("s3", "baseline", "b1"),
            self.row("s1", "baseline", "b1"),
            self.row("s4", "compatibility_delta", "d1"),
            self.row("s2", "compatibility_delta", "d1"),
        ]
        selected = m.select_rows(rows, 1)
        self.assertEqual([row["sample_id"] for row in selected], ["s1", "s2"])

    def test_representative_selection_rejects_missing_producer(self) -> None:
        with self.assertRaisesRegex(ValueError, "not enough representative"):
            m.select_rows([self.row("s1", "baseline", "b1")], 1)

    def test_extraction_groups_are_deterministic(self) -> None:
        rows = [
            self.row("s3", "baseline", "b2"),
            self.row("s2", "compatibility_delta", "d1"),
            self.row("s1", "baseline", "b2"),
        ]
        groups = m.extraction_groups(rows)
        self.assertEqual(list(groups), [("baseline", "b2"), ("compatibility_delta", "d1")])
        self.assertEqual([row["sample_id"] for row in groups[("baseline", "b2")]], ["s1", "s3"])

    def test_load_cpg_index_rejects_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rows = [
                {"chunk_id": "c1", "parse_ok": True},
                {"chunk_id": "c1", "parse_ok": True},
            ]
            (root / "cpg_index.jsonl").write_text(
                "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "duplicate CPG"):
                m.load_cpg_index(root)

    def test_resolve_cpg_uses_producer_and_chunk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cpg = root / "cpg" / "c1.bin"
            cpg.parent.mkdir()
            cpg.write_bytes(b"cpg")
            index = {"c1": {"chunk_id": "c1", "cpg_path": "cpg/c1.bin", "parse_ok": True}}
            row = self.row("s1", "baseline", "c1")
            path, index_row = m.resolve_cpg(row, {"baseline": root}, {"baseline": index})
            self.assertEqual(path, cpg)
            self.assertEqual(index_row["chunk_id"], "c1")


if __name__ == "__main__":
    unittest.main()
