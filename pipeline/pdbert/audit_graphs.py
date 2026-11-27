"""Read-only audit of frozen TRAIN graph qualification and CFG multiplicity.

Counts ALL TRAIN sample_results records; reads a deterministic hash sample of
trusted graph files. Use --max-graphs 0 for full graph-file verification.
Never opens vulnerability labels, reprojects graphs, or invokes GPU.
"""

from __future__ import annotations

import argparse
import hashlib
import heapq
import json
from collections import Counter, defaultdict
from pathlib import Path

from pipeline.pdbert.common import atomic_json, digest, ids, rows
from pipeline.pdbert.source import RELATIONS, _edge_label
from pipeline.pdbert.ssl_sampling import eligible


def audit(
    *,
    cohort_dir,
    effective_dir,
    artifact_root,
    base_graph_root,
    base_shard_count,
    output_path,
    max_graphs=1000,
):
    from pipeline.joern.qualify_git_authoritative_statement_graphs import (
        resolve_graph_file,
    )

    if max_graphs < 0:
        raise ValueError("max_graphs must be >=0; zero means full verification")
    for path in (
        cohort_dir / "_COMPLETE.json",
        effective_dir / "_COMPLETE.json",
        effective_dir / "sample_results.jsonl",
    ):
        if not path.is_file():
            raise FileNotFoundError(path)
    train = set(ids(cohort_dir / "train.ids"))
    counts = Counter()
    quality = Counter()
    seen = set()
    chosen = []
    full = []
    for record in rows(effective_dir / "sample_results.jsonl"):
        sid = record.get("sample_id")
        if sid not in train:
            continue
        if sid in seen:
            raise ValueError(f"duplicate effective TRAIN sample: {sid}")
        seen.add(sid)
        counts["rows_with_effective_status"] += 1
        status = record.get("quality_status", "unknown")
        quality[str(status)] += 1
        locator = record.get("graph_locator")
        qualified = status == "qualified"
        if qualified != (isinstance(locator, dict)):
            raise ValueError(f"qualification/graph_locator contradiction for {sid}")
        if not qualified:
            counts["not_qualified"] += 1
            continue
        counts["qualified"] += 1
        if max_graphs == 0:
            full.append(record)
        else:
            rank = int(hashlib.sha256(sid.encode("utf-8")).hexdigest()[:16], 16)
            item = (-rank, sid, record)
            if len(chosen) < max_graphs:
                heapq.heappush(chosen, item)
            elif item > chosen[0]:
                heapq.heapreplace(chosen, item)
    counts["train_ids"] = len(train)
    counts["missing_effective_status"] = len(train - seen)
    selected = full if max_graphs == 0 else [r for _, _, r in sorted(chosen, reverse=True)]
    examples = []
    for record in selected:
        sid = record["sample_id"]
        path = resolve_graph_file(
            row=record,
            artifact_root=artifact_root,
            base_graph_root=base_graph_root,
            base_shard_count=base_shard_count,
        )
        if not path.is_file():
            raise FileNotFoundError(f"qualified graph missing for {sid}: {path}")
        actual = digest(path)
        expected = record.get("graph_sha256")
        if actual != expected or record["graph_locator"].get("sha256") != expected:
            raise ValueError(f"qualified graph hash mismatch for {sid}")
        graph = json.loads(path.read_text(encoding="utf-8"))
        if graph.get("sample_id") != sid or graph.get("schema_version") != 4:
            raise ValueError(f"qualified graph identity/schema mismatch for {sid}")
        nodes = graph.get("nodes")
        edges = graph.get("edges")
        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise ValueError(f"qualified graph malformed for {sid}")
        lookup = {}
        for i, node in enumerate(nodes):
            nid = node.get("id")
            if nid in lookup or type(nid) not in (str, int):
                raise ValueError(f"qualified graph duplicate node for {sid}")
            lookup[nid] = i
        groups = defaultdict(set)
        exact_seen = set()
        edge_src = []
        edge_dst = []
        edge_type = []
        for edge in edges:
            if not isinstance(edge, dict) or str(edge.get("type", "")).upper() not in RELATIONS:
                raise ValueError(f"unsupported graph edge for {sid}")
            relation = edge["type"].upper()
            a, b = edge.get("src"), edge.get("dst")
            if a not in lookup or b not in lookup:
                raise ValueError(f"dangling graph edge for {sid}")
            lbl = _edge_label(edge)
            key = (a, b, relation)
            quad = (a, b, relation, lbl)
            groups[key].add(lbl)
            if quad in exact_seen:
                counts["duplicate_identical_edges"] += 1
            else:
                exact_seen.add(quad)
            edge_src.append(lookup[a])
            edge_dst.append(lookup[b])
            edge_type.append(RELATIONS[relation])
        parallel_cfg = sum(
            len(lbls) - 1
            for (a, b, relation), lbls in groups.items()
            if relation == "CFG" and len(lbls) > 1
        )
        groups_cfg = sum(
            1 for (a, b, relation), lbls in groups.items() if relation == "CFG" and len(lbls) > 1
        )
        if parallel_cfg and len(examples) < 10:
            examples.append({"sample_id": sid, "distinct_parallel_cfg_extra_edges": parallel_cfg})
        counts["sampled_graph_files_verified"] += 1
        counts["sampled_graph_nodes"] += len(nodes)
        counts["sampled_graph_edges"] += len(edges)
        counts["sampled_cfg_parallel_groups"] += groups_cfg
        counts["sampled_cfg_extra_edges_preserved_by_teacher"] += parallel_cfg
        counts["sampled_raw_DDG_eligible_upper_bound"] += int(
            eligible(len(nodes), edge_src, edge_dst, edge_type)
        )
    result = {
        "artifact": "pdbert_qualified_cfg_multiplicity_audit_v1",
        "scope": "frozen_train_only",
        "train_counts": dict(counts),
        "quality_status_counts": dict(quality),
        "graph_files_sample_limit": max_graphs,
        "sampling": "smallest_sha256_of_sample_id",
        "note": "Raw DDG structural eligibility may exceed post-tokenization SSL eligibility; run prepare for exact visible-node counts.",
        "sample_parallel_cfg_examples": examples,
        "read_only": True,
        "inputs": {
            "cohort_complete_sha256": digest(cohort_dir / "_COMPLETE.json"),
            "effective_complete_sha256": digest(effective_dir / "_COMPLETE.json"),
            "effective_results_sha256": digest(effective_dir / "sample_results.jsonl"),
        },
    }
    atomic_json(output_path, result)
    print(json.dumps(result, sort_keys=True), flush=True)
    return result


def main():
    ap = argparse.ArgumentParser()
    for name in ("cohort-dir", "effective-dir", "artifact-root", "base-graph-root", "output"):
        ap.add_argument("--" + name, required=True, type=Path)
    ap.add_argument("--base-shard-count", type=int, default=128)
    ap.add_argument("--max-graphs", type=int, default=1000)
    a = ap.parse_args()
    audit(
        cohort_dir=a.cohort_dir,
        effective_dir=a.effective_dir,
        artifact_root=a.artifact_root,
        base_graph_root=a.base_graph_root,
        base_shard_count=a.base_shard_count,
        output_path=a.output,
        max_graphs=a.max_graphs,
    )


if __name__ == "__main__":
    main()
