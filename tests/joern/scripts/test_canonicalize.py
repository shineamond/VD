from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("canonicalize", HERE / "canonicalize.py")
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MODULE)


class CanonicalizeTests(unittest.TestCase):
    def test_dot_ids_are_reindexed_and_edges_sorted(self):
        dot = """digraph foo {
  "100" [label = "(METHOD,foo)" ]
  "900" [label = "(RETURN,return 1)" ]
  "100" -> "900"
}\n"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.dot"
            path.write_text(dot, encoding="utf-8")
            graph = MODULE.canonicalize_dot(path)
        self.assertEqual([node["idx"] for node in graph["nodes"]], [0, 1])
        self.assertEqual(graph["edges"], [{"type": "EDGE", "src": 0, "dst": 1}])

    def test_raw_id_changes_do_not_change_canonical_output(self):
        a = 'digraph x {\n "1" [label = "A" ]\n "2" [label = "B" ]\n "1" -> "2"\n}\n'
        b = 'digraph x {\n "99" [label = "A" ]\n "42" [label = "B" ]\n "99" -> "42"\n}\n'
        with tempfile.TemporaryDirectory() as tmp:
            pa, pb = Path(tmp) / "a.dot", Path(tmp) / "b.dot"
            pa.write_text(a, encoding="utf-8")
            pb.write_text(b, encoding="utf-8")
            self.assertEqual(MODULE.canonicalize_dot(pa), MODULE.canonicalize_dot(pb))

    def test_html_labels_and_edge_entities_are_normalized(self):
        dot = '''digraph x {
 "1" [label = <METHOD, 3<BR/>foo> ]
 "2" [label = <> ]
 "1" -> "2" [label = "DDG: &lt;RET&gt;  "]
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.dot"
            path.write_text(dot, encoding="utf-8")
            graph = MODULE.canonicalize_dot(path)
        self.assertEqual(graph["nodes"][0]["label"], "METHOD, 3\nfoo")
        self.assertEqual(graph["nodes"][1]["label"], "")
        self.assertEqual(graph["edges"][0]["type"], "DDG: <RET>")


if __name__ == "__main__":
    unittest.main()
