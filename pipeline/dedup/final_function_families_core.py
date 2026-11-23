from __future__ import annotations
"""Source exact + near clone + policy-supplied family links; no graph/lineage."""
from pathlib import Path
from pipeline.artifact_io import iter_jsonl, write_jsonl
from pipeline.dedup.dedup_primitives import (
    SourcePolicy, UnionFind, artifact_stage, publish, require, components, component_id
)


def build_source_families(policy: SourcePolicy, *, hard_dir: Path, near_dir: Path, output_dir: Path):
    _, hard_sha = require(hard_dir, policy, "hard")
    near_summary, near_sha = require(near_dir, policy, "near_relations")
    if near_summary["inputs"].get("near_exact") is None:
        raise ValueError("missing near clone exact evidence binding")
    samples = {row["sample_id"]: row for row in iter_jsonl(hard_dir / "sample_keys.jsonl")
               if row["eligible"]}
    ids = sorted(samples)
    uf = UnionFind(ids)
    hard_component_count = 0
    for group in iter_jsonl(hard_dir / "hard_components.jsonl"):
        members = group["member_ids"]
        for sid in members[1:]:
            uf.union(members[0], sid)
        hard_component_count += 1
    near_edges = 0
    for pair in iter_jsonl(near_dir / "near_clone_edges.jsonl"):
        if pair["a"] not in samples or pair["b"] not in samples:
            raise ValueError("near-clone endpoints outside hard universe")
        uf.union(pair["a"], pair["b"])
        near_edges += 1
    official_pairs = list(iter_jsonl(hard_dir / "official_pairs.jsonl"))
    extra_stats = policy.extra_family_edges(uf, ids, samples, official_pairs)
    family_rows, membership, cross = [], [], []
    for members in components(uf, ids):
        fid = component_id(f"{policy.name}_source_family_v2", members)
        splits = sorted({samples[sid]["orig_split"] for sid in members}, key=str)
        row = {"family_id": fid, "member_ids": members, "size": len(members),
               "labels": sorted({samples[sid]["label"] for sid in members}),
               "official_splits": splits}
        family_rows.append(row)
        if len(splits) > 1:
            cross.append(row)
        for sid in members:
            membership.append({"sample_id": sid, "family_id": fid})
    if len(membership) != len(ids):
        raise ValueError("family coverage mismatch")
    with artifact_stage(output_dir) as stage:
        files = ["families.jsonl", "membership.jsonl", "cross_split_families.jsonl"]
        write_jsonl(stage / files[0], family_rows)
        write_jsonl(stage / files[1], sorted(membership, key=lambda item: item["sample_id"]))
        write_jsonl(stage / files[2], cross)
        publish(stage, policy, "families", {"hard": hard_sha, "near_relations": near_sha},
                files, {"eligible": len(ids), "families": len(family_rows),
                        "largest": max((row["size"] for row in family_rows), default=0),
                        "near_edges": near_edges, "cross_official_split": len(cross),
                        **extra_stats},
                {"source_exact": True, "source_near_clone": True, "function_lineage": False,
                 "graph_hash": False})
