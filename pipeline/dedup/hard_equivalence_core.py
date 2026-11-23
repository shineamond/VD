from __future__ import annotations
"""Graph-independent hard equivalence: raw/normalized source only."""
import hashlib
from pathlib import Path
from pipeline.artifact_io import iter_jsonl, write_jsonl
from pipeline.dedup.dedup_primitives import (
    SourcePolicy, UnionFind, artifact_stage, publish, components
)
from pipeline.dedup.source_normalization import (
    NORMALIZATION_POLICY, conservative_source_key
)


def build_source_only(policy: SourcePolicy, *, canonical_root: Path, output_dir: Path):
    paths, hashes, manifest = policy.canonical_files(canonical_root)
    samples, excluded = {}, []
    for path in paths:
        for record in iter_jsonl(path):
            sid = record["id"]
            if not isinstance(sid, str) or not sid or sid in samples:
                raise ValueError(f"missing/duplicate canonical ID {sid!r}")
            label, split = record.get("label"), record.get("orig_split")
            if type(label) is not int or label not in (0, 1):
                raise ValueError(f"invalid label: {sid}")
            policy.validate_split(split)
            project, commit, code = (record.get(key) for key in ("project", "commit_id", "code"))
            if not isinstance(project, str) or not project:
                raise ValueError(f"invalid project: {sid}")
            if not isinstance(commit, str) or not commit:
                raise ValueError(f"invalid commit ID: {sid}")
            if not isinstance(code, str):
                raise ValueError(f"non-string canonical code: {sid}")
            base = {"sample_id": sid, "label": label, "orig_split": split,
                    "project": project, "commit_id": commit}
            if not code.strip():
                samples[sid] = {**base, "eligible": False, "raw_sha256": None, "normalized_sha256": None}
                excluded.append({"sample_id": sid, "reason": "empty_or_whitespace_code"})
                continue
            norm_hash, tokens = conservative_source_key(code)
            if not tokens:
                samples[sid] = {**base, "eligible": False, "raw_sha256": None, "normalized_sha256": None}
                excluded.append({"sample_id": sid, "reason": "empty_normalized_token_sequence"})
                continue
            samples[sid] = {
                **base, "eligible": True,
                "raw_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest(),
                "normalized_sha256": norm_hash, "token_count": tokens,
            }

    pairs = policy.official_pairs(canonical_root, manifest, samples)
    protected = {edge[side] for edge in pairs for side in ("a", "b")}
    eligible = sorted(sid for sid, item in samples.items() if item["eligible"])
    uf = UnionFind(eligible)
    for field in ("raw_sha256", "normalized_sha256"):
        anchors = {}
        for sid in eligible:
            digest = samples[sid][field]
            if digest in anchors:
                uf.union(anchors[digest], sid)
            else:
                anchors[digest] = sid

    family_rows, alias_rows, review = [], [], []
    for ids in components(uf, eligible):
        labels = {samples[sid]["label"] for sid in ids}
        splits = {samples[sid]["orig_split"] for sid in ids}
        mixed, cross = len(labels) > 1, len(splits) > 1
        if mixed:
            review.append({"reason": "raw_or_normalized_exact_mixed_label", "member_ids": ids})
        if cross:
            review.append({"reason": "exact_source_cross_official_split", "member_ids": ids})
        if not mixed and not cross:
            retain = sorted(set(ids) & protected) or [ids[0]]
            for sid in ids:
                if sid not in retain:
                    alias_rows.append({"sample_id": sid, "representative_id": retain[0],
                                       "reason": "same_label_source_exact"})
        family_rows.append({"member_ids": ids, "size": len(ids),
                            "mixed_label": mixed, "cross_split": cross})
    with artifact_stage(output_dir) as stage:
        files = ["sample_keys.jsonl", "hard_components.jsonl", "aliases.jsonl",
                 "review.jsonl", "exclusions.jsonl", "official_pairs.jsonl"]
        for filename, data in zip(files, (
            [samples[sid] for sid in sorted(samples)], family_rows,
            alias_rows, review, excluded, pairs,
        ), strict=True):
            write_jsonl(stage / filename, data)
        publish(stage, policy, "hard", {"canonical": hashes}, files,
                {"canonical": len(samples), "eligible": len(eligible),
                 "excluded": len(excluded), "aliases": len(alias_rows),
                 "review": len(review), "official_pairs": len(pairs)},
                {"normalization": NORMALIZATION_POLICY, "graph_independent": True,
                 "mixed_label": "retain_and_review", "cross_split": "retain_and_review",
                 "official_pair_endpoints": "never_alias"})
