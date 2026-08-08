#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/build_release_manifest.py"
SPEC = importlib.util.spec_from_file_location("build_release_manifest", SCRIPT)
assert SPEC and SPEC.loader
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


class ReleaseManifestTests(unittest.TestCase):
    def test_build_manifest_is_content_derived(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp)
            (raw / "a.jsonl").write_text('{"x":1}\n{"y":2}\n', encoding="utf-8")
            descriptor = {
                "dataset": "demo", "release": "r1", "download_tool": "test", "source_repository": "repo",
                "source_repository_main_commit_observed": "abc",
                "source_google_drive_folder_id": "folder",
                "classification_files": ["a.jsonl"], "files": {"a.jsonl": "drive-id"},
            }
            manifest = module.build_manifest(descriptor, raw)
            self.assertEqual(manifest["classification_rows_total"], 2)
            self.assertEqual(manifest["field_inventory"], ["x", "y"])
            self.assertEqual(manifest["files"]["a.jsonl"]["rows"], 2)
            self.assertEqual(manifest["files"]["a.jsonl"]["size_bytes"], 16)


if __name__ == "__main__":
    unittest.main()
