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
        "project": "p", "commit_id": "c", "target": target,
        "func": "int f(){return 0;}\n", "cwe": cwe,
        "idx": idx, "hash": idx + 100,
    }


class PrimeVulAdapterTests(unittest.TestCase):
    def test_adapter_identity_is_explicit(self):
        self.assertEqual(primevul.ADAPTER_NAME, "primevul")
        self.assertEqual(primevul.ADAPTER_VERSION, 1)

    def test_normalize_cwe(self):
        self.assertEqual(primevul.normalize_cwe(None), [])
        self.assertEqual(primevul.normalize_cwe(""), [])
        self.assertEqual(primevul.normalize_cwe("CWE-119"), ["CWE-119"])
        self.assertEqual(primevul.normalize_cwe(["CWE-20", "", "CWE-20"]), ["CWE-20"])

    def test_sample_id_is_release_idx_based(self):
        self.assertEqual(primevul.sample_id(raw(42, 1)), "primevul_42")

    def test_canonical_preserves_code_and_unresolved_fields(self):
        source = raw(7, 1, ["CWE-119"])
        item = primevul.canonicalize(source, "train")
        self.assertEqual(item["code"], source["func"])
        self.assertIsNone(item["language"])
        self.assertIsNone(item["func_name"])
        self.assertEqual(item["label"], 1)
        self.assertEqual(item["orig_split"], "train")
        self.assertEqual(item["meta"]["cwe"], ["CWE-119"])
