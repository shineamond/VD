from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from statement_snapshots import require_initialized


class StatementGoldenInitializationTests(unittest.TestCase):
    def test_missing_manifest_is_not_initialized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            golden = Path(tmp)
            graphs = golden / "graphs"
            graphs.mkdir()
            (graphs / "x.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "not initialized.*missing manifest"):
                require_initialized(golden)

    def test_missing_graphs_directory_is_not_initialized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            golden = Path(tmp)
            (golden / "manifest.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaisesRegex(SystemExit, "not initialized.*missing graphs"):
                require_initialized(golden)

    def test_empty_graph_set_is_not_initialized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            golden = Path(tmp)
            (golden / "manifest.json").write_text("{}\n", encoding="utf-8")
            (golden / "graphs").mkdir()
            with self.assertRaisesRegex(SystemExit, "not initialized.*no JSON graphs"):
                require_initialized(golden)

    def test_complete_store_is_initialized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            golden = Path(tmp)
            (golden / "manifest.json").write_text("{}\n", encoding="utf-8")
            graphs = golden / "graphs"
            graphs.mkdir()
            (graphs / "x.json").write_text("{}\n", encoding="utf-8")
            require_initialized(golden)


if __name__ == "__main__":
    unittest.main()
