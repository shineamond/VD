from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "pipeline/adapter/primevul.py"
spec = importlib.util.spec_from_file_location("primevul", MODULE_PATH)
assert spec and spec.loader
primevul = importlib.util.module_from_spec(spec)
spec.loader.exec_module(primevul)


def raw(idx: int, target: int, cwe=None):
    return {
        "project": "p",
        "commit_id": "c",
        "target": target,
        "func": "int f(){return 0;}\n",
        "cwe": cwe,
        "idx": idx,
        "hash": idx + 100,
    }


class PrimeVulAdapterTests(unittest.TestCase):
    def test_adapter_identity_is_explicit(self):
        self.assertEqual(primevul.ADAPTER_NAME, "primevul")
        self.assertEqual(primevul.ADAPTER_VERSION, 2)

    def test_normalize_cwe(self):
        self.assertEqual(primevul.normalize_cwe(None), [])
        self.assertEqual(primevul.normalize_cwe(""), [])
        self.assertEqual(primevul.normalize_cwe("CWE-119"), ["CWE-119"])
        self.assertEqual(primevul.normalize_cwe(["CWE-20", "", "CWE-20"]), ["CWE-20"])

    def test_language_from_filename_is_conservative(self):
        self.assertEqual(primevul.language_from_filename("x.c"), "c")
        self.assertEqual(primevul.language_from_filename("x.cpp"), "cpp")
        self.assertIsNone(primevul.language_from_filename("x.h"))
        self.assertIsNone(primevul.language_from_filename(None))

    def test_metadata_join_manifest_is_structured(self):
        audit = {
            "matched_v0.1": 10,
            "unmatched_original": 2,
            "v0.1_only": 0,
            "ambiguous_matches": 0,
            "commit_id_equal": 9,
            "commit_id_string_mismatch": 1,
            "original_hash_equals_v0.1_func_hash": 7,
            "file_info_entries": 8,
            "file_info_match": 6,
            "language_counts": {"c": 4, "cpp": 2},
            "language_unresolved_counts": {"no_file_info": 4},
        }
        manifest = primevul.format_metadata_join_manifest(audit)
        self.assertEqual(manifest["commit_id"], {"equal": 9, "string_mismatch": 1})
        self.assertEqual(manifest["rows"]["matched_v0.1"], 10)
        self.assertEqual(manifest["file_info"], {"entries": 8, "matched": 6})
        self.assertEqual(manifest["language"]["resolved_counts"], {"c": 4, "cpp": 2})
        self.assertNotIn("commit_id_equal", manifest)

    def test_canonical_meta_is_sparse(self):
        source = raw(7, 1, None)
        item = primevul.canonicalize(source, "train")
        self.assertEqual(item["code"], source["func"])
        self.assertEqual(item["meta"], {})
        self.assertNotIn("language", item)
        self.assertNotIn("func_name", item)

    def test_v01_enriches_without_overriding_core(self):
        source = raw(7, 1, ["CWE-119"])
        v01 = {"cwe": ["CWE-787"], "cve": "CVE-2026-1"}
        fi = {
            "file_name": "x.cpp",
            "project_file_path": "src/x.cpp",
            "start_line": 10,
            "end_line": 20,
        }
        item = primevul.canonicalize(source, "train", v01, fi)
        self.assertEqual(item["label"], 1)
        self.assertEqual(item["commit_id"], "c")
        self.assertEqual(item["meta"]["cwe"], ["CWE-119", "CWE-787"])
        self.assertEqual(item["meta"]["cve"], ["CVE-2026-1"])
        self.assertEqual(item["meta"]["language"], "cpp")
        self.assertEqual(item["meta"]["file_path"], "src/x.cpp")


if __name__ == "__main__":
    unittest.main()
