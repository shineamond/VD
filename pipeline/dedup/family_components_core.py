from __future__ import annotations
"""Source-only family split and candidate protocol publication."""
import shutil
from collections import defaultdict
from pathlib import Path
from pipeline.artifact_io import iter_jsonl, write_jsonl
from pipeline.dedup.dedup_primitives import (
    SourcePolicy, SPLITS, artifact_stage, publish, require, rows
)


def build_source_split(policy: SourcePolicy, *, hard_dir: Path, families_dir: Path, output_dir: Path):
    _, hard_sha = require(hard_dir, policy, "hard")
    family_summary, families_sha = require(families_dir, policy, "families")
    if family_summary["inputs"]["hard"] != hard_sha:
        raise ValueError("hard/families lineage mismatch")
    samples = {row["sample_id"]: row for row in iter_jsonl(hard_dir / "sample_keys.jsonl")}
    aliases = {row["sample_id"] for row in iter_jsonl(hard_dir / "aliases.jsonl")}
    family_rows = rows(families_dir / "families.jsonl")
    assignments, census, objective, split_policy, warnings = policy.assign_families(
        family_rows, samples, aliases)
    if set(assignments) != {row["family_id"] for row in family_rows}:
        raise ValueError("missing/extra family assignments")
    assigned = [{"family_id": row["family_id"], "split": assignments[row["family_id"]]}
                for row in family_rows]
    with artifact_stage(output_dir) as stage:
        write_jsonl(stage / "family_assignments.jsonl", assigned)
        publish(stage, policy, "split", {"hard": hard_sha, "families": families_sha},
                ["family_assignments.jsonl"],
                {"split_census": census, "objective": objective,
                 "largest_group": max((row["size"] for row in family_rows), default=0),
                 "balance_review_reasons": warnings,
                 "cross_official_split_review": sum(len(row["official_splits"]) > 1 for row in family_rows)},
                split_policy)


def build_source_protocol(policy: SourcePolicy, *, hard_dir: Path, near_dir: Path,
          families_dir: Path, split_dir: Path, output_dir: Path):
    summaries, identities = {}, {}
    for step, root in (("hard", hard_dir), ("near_relations", near_dir),
                       ("families", families_dir), ("split", split_dir)):
        summaries[step], identities[step] = require(root, policy, step)
    if summaries["families"]["inputs"] != {
        "hard": identities["hard"], "near_relations": identities["near_relations"]
    }:
        raise ValueError("families/near/hard lineage mismatch")
    if summaries["split"]["inputs"] != {
        "hard": identities["hard"], "families": identities["families"]
    }:
        raise ValueError("split/families/hard lineage mismatch")

    samples = {row["sample_id"]: row for row in iter_jsonl(hard_dir / "sample_keys.jsonl")}
    aliases = {row["sample_id"] for row in iter_jsonl(hard_dir / "aliases.jsonl")}
    membership = {row["sample_id"]: row["family_id"] for row in
                  iter_jsonl(families_dir / "membership.jsonl")}
    assignments = {row["family_id"]: row["split"] for row in
                   iter_jsonl(split_dir / "family_assignments.jsonl")}
    expected_ids = {sid for sid, row in samples.items() if row["eligible"]}
    if set(membership) != expected_ids:
        raise ValueError("family coverage mismatch")
    active_split = {}
    split_ids = defaultdict(list)
    for sid in sorted(samples):
        row = samples[sid]
        if not row["eligible"] or sid in aliases:
            continue
        # Official split wins when already present; DiverseVul canonical splits are null.
        split = row["orig_split"] if row["orig_split"] is not None else assignments[membership[sid]]
        if split not in SPLITS:
            raise ValueError(f"unassigned sample {sid}")
        active_split[sid] = split
        split_ids[split].append(sid)

    cross_family = []
    for family in iter_jsonl(families_dir / "families.jsonl"):
        splits = {active_split[sid] for sid in family["member_ids"] if sid in active_split}
        if len(splits) > 1:
            cross_family.append(family)
        if policy.no_family_cut and len(splits) > 1:
            raise ValueError(f"family cut: {family['family_id']}")
        if splits and policy.no_family_cut and assignments[family["family_id"]] not in splits:
            raise ValueError(f"family assignment mismatch: {family['family_id']}")

    cross_source, cross_commit, cross_near = [], [], []
    for field in ("raw_sha256", "normalized_sha256"):
        groups = defaultdict(list)
        for sid in sorted(active_split):
            groups[samples[sid][field]].append(sid)
        for digest, members in sorted(groups.items()):
            if len({active_split[sid] for sid in members}) > 1:
                cross_source.append({"relation": field, "digest": digest, "member_ids": members})
    groups = defaultdict(list)
    for sid in sorted(active_split):
        sample = samples[sid]
        groups[(sample["project"], sample["commit_id"])].append(sid)
    for (project, commit), members in sorted(groups.items()):
        if len({active_split[sid] for sid in members}) > 1:
            cross_commit.append({"project": project, "commit_id": commit, "member_ids": members})
    for pair in iter_jsonl(near_dir / "near_clone_edges.jsonl"):
        if (pair["a"] in active_split and pair["b"] in active_split
                and active_split[pair["a"]] != active_split[pair["b"]]):
            cross_near.append(pair)

    if policy.no_source_leakage and (cross_family or cross_source or cross_commit or cross_near):
        raise ValueError("cross-split source/near/commit/family leakage")
    for pair in iter_jsonl(hard_dir / "official_pairs.jsonl"):
        if (pair["a"] not in active_split or pair["b"] not in active_split
                or active_split[pair["a"]] != pair["split"]
                or active_split[pair["b"]] != pair["split"]):
            raise ValueError(f"official pair lost or misassigned: {pair['pair_id']}")

    with artifact_stage(output_dir) as stage:
        files = []
        for split in SPLITS:
            ids = split_ids[split]
            path = f"{policy.name}_{split}.ids"
            (stage / path).write_text("".join(sid + "\n" for sid in ids), encoding="utf-8")
            labels_file = f"{policy.name}_{split}.labels.jsonl"
            write_jsonl(stage / labels_file, [
                {"sample_id": sid, "label": samples[sid]["label"], "split": split}
                for sid in ids
            ])
            files.extend([path, labels_file])
        for upstream, name, dest in [
            (hard_dir, "aliases.jsonl", "aliases.jsonl"),
            (hard_dir, "exclusions.jsonl", "exclusions.jsonl"),
            (hard_dir, "review.jsonl", "hard_review.jsonl"),
            (hard_dir, "official_pairs.jsonl", "official_pairs.jsonl"),
            (families_dir, "cross_split_families.jsonl", "cross_split_families.jsonl"),
            (near_dir, "boundary_review.jsonl", "near_boundary_review.jsonl"),
        ]:
            shutil.copyfile(upstream / name, stage / dest)
            files.append(dest)
        for name, data in [
            ("cross_split_near_clone.jsonl", cross_near),
            ("cross_split_exact_source.jsonl", cross_source),
            ("cross_split_commit.jsonl", cross_commit),
        ]:
            write_jsonl(stage / name, data)
            files.append(name)
        census = {split: {
            "total": len(split_ids[split]),
            "label_1": sum(samples[sid]["label"] for sid in split_ids[split]),
            "label_0": sum(1 - samples[sid]["label"] for sid in split_ids[split]),
        } for split in SPLITS}
        publish(stage, policy, "protocol", identities, files,
                {"split_census": census, "status": "CANDIDATE_REQUIRES_REVIEW",
                 "leakage": {
                     "cross_family": len(cross_family),
                     "exact_source": len(cross_source), "commit": len(cross_commit),
                     "near_clone": len(cross_near),
                 }},
                {"cohort_approved": False, "shared_A_B_C": True, "ssl_only_train": True})
