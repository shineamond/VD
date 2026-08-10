from __future__ import annotations

import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "scripts/build_primevul_file_contents_manifest.py"
)
spec = importlib.util.spec_from_file_location("primevul_file_contents_manifest", MODULE_PATH)
assert spec and spec.loader
primevul_file_contents_manifest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(primevul_file_contents_manifest)


class PrimeVulFileContentsManifestTests(unittest.TestCase):
    def test_manifest_hashes_exact_tree_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file_root = root / "files"
            (file_root / "project").mkdir(parents=True)
            source_bytes = b"abc"
            (file_root / "project" / "1.txt").write_bytes(source_bytes)

            descriptor_path = root / "descriptor.json"
            descriptor_path.write_text(
                json.dumps(
                    {
                        "source_google_drive_folder_id": "folder",
                        "source_repository": "repo",
                        "source_repository_main_commit_observed": "commit",
                    }
                ),
                encoding="utf-8",
            )
            index_path = root / "index.json"
            index_path.write_text(
                json.dumps(
                    {
                        "files": [
                            {
                                "drive_path": "project/1.txt",
                                "google_drive_file_id": "drive-id",
                                "mime_type": "application/octet-stream",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            manifest = primevul_file_contents_manifest.build(
                descriptor_path,
                index_path,
                file_root,
            )
            self.assertEqual(manifest["counts"]["files"], 1)
            self.assertEqual(
                manifest["files"][0]["sha256"],
                hashlib.sha256(source_bytes).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
