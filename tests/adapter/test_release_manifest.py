#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "scripts/build_release_manifest.py"
spec = importlib.util.spec_from_file_location("build_release_manifest", MODULE_PATH)
assert spec and spec.loader
build_release_manifest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_release_manifest)


class ReleaseManifestTests(unittest.TestCase):
    def test_build_manifest_has_per_field_statistics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_dir = Path(tmp)
            (raw_dir / "a.jsonl").write_text(
                '{"x":1,"z":null}\n{"y":2,"z":"v"}\n',
                encoding="utf-8",
            )
            (raw_dir / "info.json").write_text(
                '{"k1":{"a":1,"b":null},"k2":{"a":"x"}}\n',
                encoding="utf-8",
            )
            descriptor = {
                "dataset": "demo",
                "release": "r1",
                "download_tool": "test",
                "source_repository": "repo",
                "source_repository_main_commit_observed": "abc",
                "source_google_drive_folder_id": "folder",
                "classification_files": ["a.jsonl"],
                "files": {
                    "a.jsonl": "drive-id",
                    "info.json": "info-id",
                },
            }

            manifest = build_release_manifest.build_manifest(descriptor, raw_dir)
            self.assertEqual(manifest["schema_version"], 2)
            self.assertEqual(manifest["classification_rows_total"], 2)

            fields = manifest["files"]["a.jsonl"]["fields"]
            self.assertEqual(
                fields["x"],
                {"present_rows": 1, "null_rows": 0, "types": ["integer"]},
            )
            self.assertEqual(
                fields["z"],
                {
                    "present_rows": 2,
                    "null_rows": 1,
                    "types": ["null", "string"],
                },
            )

            value_fields = manifest["files"]["info.json"]["value_fields"]
            self.assertEqual(
                value_fields["a"],
                {
                    "present_rows": 2,
                    "null_rows": 0,
                    "types": ["integer", "string"],
                },
            )
            self.assertEqual(
                value_fields["b"],
                {"present_rows": 1, "null_rows": 1, "types": ["null"]},
            )


if __name__ == "__main__":
    unittest.main()
