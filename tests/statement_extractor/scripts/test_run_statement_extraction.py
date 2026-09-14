from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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


    def test_completed_group_rejects_corrupt_graph(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "graphs").mkdir()
            graph = root / "graphs" / "s1.json"
            graph.write_bytes(b"graph")
            result = {
                "sample_id": "s1", "graph_path": "graphs/s1.json",
                "graph_sha256": m.sha256_file(graph),
            }
            _, results_sha = m.write_jsonl(root / "results.jsonl", [result])
            (root / "_COMPLETE.json").write_bytes(m.pretty_json_bytes({
                "producer_artifact": "baseline", "chunk_id": "c1",
                "sample_ids": ["s1"], "results_sha256": results_sha,
            }))
            self.assertIsNotNone(m.load_completed_group(
                root, producer="baseline", chunk_id="c1", expected_sample_ids=["s1"]
            ))
            graph.write_bytes(b"corrupt")
            self.assertIsNone(m.load_completed_group(
                root, producer="baseline", chunk_id="c1", expected_sample_ids=["s1"]
            ))

    def test_build_artifact_resumes_after_group_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            eligible = root / "eligible.jsonl"
            producer = root / "producer"
            materialized = root / "materialized"
            joern_home = root / "joern"
            scratch = root / "scratch"
            output = root / "out"
            probe = root / "probe.sc"
            producer.mkdir(); materialized.mkdir(); joern_home.mkdir(); probe.write_text("probe")
            (joern_home / "joern").write_text("joern")

            rows = []
            index_rows = []
            for sample_id, chunk in (("s1", "c1"), ("s2", "c2")):
                source = materialized / f"{sample_id}.c"
                source.write_text(f"int {sample_id}(void) {{ return 0; }}\n")
                cpg = producer / f"{chunk}.bin"
                cpg.write_bytes(chunk.encode())
                index_rows.append({
                    "chunk_id": chunk, "parse_ok": True, "language": "c",
                    "cpg_path": cpg.name, "cpg_sha256": m.sha256_file(cpg),
                    "cpg_size_bytes": cpg.stat().st_size,
                })
                rows.append({
                    "sample_id": sample_id,
                    "cpg": {"producer_artifact": "baseline", "chunk_id": chunk},
                    "parser": {"language": "c", "scratch_filename": f"{sample_id}.c"},
                    "emitted_source": {"path": source.name, "sha256": m.sha256_file(source)},
                    "method": {"name": sample_id, "full_name": sample_id,
                               "line_start": 1, "line_end": 1},
                })
            m.write_jsonl(eligible, rows)
            m.write_jsonl(producer / "cpg_index.jsonl", index_rows)

            probe_calls = []
            fail_second = {"enabled": True}
            def fake_probe(**kwargs):
                probe_calls.append(kwargs["cpg_path"].name)
                if fail_second["enabled"] and kwargs["cpg_path"].name == "c2.bin":
                    raise RuntimeError("simulated interruption")

            graph_calls = []
            def fake_graph(sample_dir, source_root):
                sample_id = sample_dir.name
                graph_calls.append(sample_id)
                return {
                    "schema_version": 4, "abstraction": "statement_ir", "sample_id": sample_id,
                    "method": {"name": sample_id, "line_start": 1, "line_end": 1},
                    "nodes": [], "edges": [],
                    "counts": {"nodes": 0, "cfg_edges": 0, "cdg_edges": 0, "ddg_edges": 0},
                }

            kwargs = dict(
                eligible_samples=eligible, producer_roots={"baseline": producer},
                materialized_dir=materialized, joern_home=joern_home,
                probe_script=probe, output_dir=output, scratch_root=scratch,
                jvm_args=[], representative_per_producer=None,
            )
            with mock.patch.object(m, "run_probe", side_effect=fake_probe), \
                 mock.patch.object(m, "build_graph", side_effect=fake_graph):
                with self.assertRaisesRegex(RuntimeError, "simulated interruption"):
                    m.build_artifact(**kwargs)
                self.assertFalse(output.exists())
                self.assertTrue((root / "out.work/groups/group_00000/_COMPLETE.json").is_file())
                fail_second["enabled"] = False
                m.build_artifact(**kwargs)

            self.assertEqual(probe_calls, ["c1.bin", "c2.bin", "c2.bin"])
            self.assertEqual(graph_calls, ["s1", "s2"])
            self.assertTrue((output / "_COMPLETE.json").is_file())
            self.assertFalse((root / "out.work").exists())
            self.assertFalse(any(path.name.startswith("group_") for path in output.iterdir()))


if __name__ == "__main__":
    unittest.main()
