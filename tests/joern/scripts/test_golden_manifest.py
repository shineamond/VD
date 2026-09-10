from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import golden_manifest


class GoldenManifestInitializationTests(unittest.TestCase):
    def test_missing_manifest_is_not_initialized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshots = root / "snapshots"
            snapshots.mkdir()
            (snapshots / "x.json").write_text("{}\n", encoding="utf-8")
            with mock.patch.object(golden_manifest, "OUT", root / "manifest.json"), \
                 mock.patch.object(golden_manifest, "SNAPSHOTS", snapshots):
                with self.assertRaisesRegex(SystemExit, "not initialized.*manifest"):
                    golden_manifest.require_initialized()

    def test_missing_snapshot_directory_is_not_initialized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "manifest.json"
            manifest.write_text("{}\n", encoding="utf-8")
            with mock.patch.object(golden_manifest, "OUT", manifest), \
                 mock.patch.object(golden_manifest, "SNAPSHOTS", root / "snapshots"):
                with self.assertRaisesRegex(SystemExit, "not initialized.*snapshots"):
                    golden_manifest.require_initialized()

    def test_empty_snapshot_set_is_not_initialized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "manifest.json"
            snapshots = root / "snapshots"
            manifest.write_text("{}\n", encoding="utf-8")
            snapshots.mkdir()
            with mock.patch.object(golden_manifest, "OUT", manifest), \
                 mock.patch.object(golden_manifest, "SNAPSHOTS", snapshots):
                with self.assertRaisesRegex(SystemExit, "not initialized.*no JSON snapshots"):
                    golden_manifest.require_initialized()

    def test_complete_store_is_initialized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "manifest.json"
            snapshots = root / "snapshots"
            manifest.write_text(json.dumps({"schema_version": 1}) + "\n", encoding="utf-8")
            snapshots.mkdir()
            (snapshots / "x.json").write_text("{}\n", encoding="utf-8")
            with mock.patch.object(golden_manifest, "OUT", manifest), \
                 mock.patch.object(golden_manifest, "SNAPSHOTS", snapshots):
                golden_manifest.require_initialized()


if __name__ == "__main__":
    unittest.main()
