from __future__ import annotations

"""Immutable evaluation cohorts: shared sample labels/families and predeclared TEST subsets."""

from collections import Counter, defaultdict
from pathlib import Path

from pipeline.artifact_io import iter_jsonl, write_jsonl
from pipeline.dedup.dedup_primitives import (
    SourcePolicy, SPLITS, artifact_stage, publish, require,
)


def _load_ids(path: Path) -> list[str]:
    ids = path.read_text(encoding="utf-8").splitlines()
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate sample ID in {path}")
    if any(not sid for sid in ids):
        raise ValueError(f"empty sample ID in {path}")
    return ids


def build_source_evaluation_cohort(
    policy: SourcePolicy, *, hard_dir: Path, families_dir: Path,
    protocol_dir: Path, output_dir: Path,
    expectations: dict[str, int] | None = None,
) -> None:
    """Never alter split membership or labels; fail closed on missing evidence."""
    hard_summary, hard_sha = require(hard_dir, policy, "hard")
    families_summary, families_sha = require(families_dir, policy, "families")
    protocol_summary, protocol_sha = require(protocol_dir, policy, "protocol")
    if families_summary["inputs"]["hard"] != hard_sha:
        raise ValueError("families are not derived from the specified hard artifact")
    if (protocol_summary["inputs"]["hard"] != hard_sha or
            protocol_summary["inputs"]["families"] != families_sha):
        raise ValueError("protocol/hard/families provenance mismatch")

    samples = {}
    for row in iter_jsonl(hard_dir / "sample_keys.jsonl"):
        sid = row["sample_id"]
        if sid in samples:
            raise ValueError(f"duplicate sample key {sid}")
        samples[sid] = row
    aliases = {row["sample_id"] for row in iter_jsonl(hard_dir / "aliases.jsonl")}
    eligible = {sid for sid, row in samples.items() if row["eligible"]}
    expected_active = eligible - aliases

    membership = {}
    for row in iter_jsonl(families_dir / "membership.jsonl"):
        sid = row["sample_id"]
        if sid in membership:
            raise ValueError(f"duplicate family membership {sid}")
        membership[sid] = row["family_id"]
    if set(membership) != eligible:
        raise ValueError("family membership does not cover exactly the eligible IDs")

    family_ids = set()
    for row in iter_jsonl(families_dir / "families.jsonl"):
        fid = row["family_id"]
        if fid in family_ids:
            raise ValueError(f"duplicate family {fid}")
        family_ids.add(fid)
    if set(membership.values()) != family_ids:
        raise ValueError("family membership and family rows disagree")

    split_ids = {}
    active_split = {}
    for split in SPLITS:
        ids = _load_ids(protocol_dir / f"{policy.name}_{split}.ids")
        labels = list(iter_jsonl(
            protocol_dir / f"{policy.name}_{split}.labels.jsonl"
        ))
        if [r["sample_id"] for r in labels] != ids:
            raise ValueError(f"{split} labels are not aligned with its IDs")
        if len(ids) != protocol_summary["counts"]["split_census"][split]["total"]:
            raise ValueError(f"{split} count disagrees with protocol summary")
        for sid, label_row in zip(ids, labels, strict=True):
            if sid in active_split:
                raise ValueError(f"sample ID in multiple splits: {sid}")
            if sid not in expected_active:
                raise ValueError(f"excluded or aliased ID in protocol: {sid}")
            if label_row["label"] != samples[sid]["label"] or label_row["split"] != split:
                raise ValueError(f"incorrect label/split for {sid}")
            if policy.name == "primevul" and samples[sid]["orig_split"] != split:
                raise ValueError(f"PrimeVul official temporal split moved for {sid}")
            active_split[sid] = split
        split_ids[split] = ids
    if set(active_split) != expected_active:
        raise ValueError("protocol is missing or adding active sample IDs")

    family_splits: dict[str, set[str]] = defaultdict(set)
    for sid, split in active_split.items():
        family_splits[membership[sid]].add(split)
    if policy.no_family_cut and any(len(splits) > 1 for splits in family_splits.values()):
        raise ValueError("DiverseVul family crosses dataset splits")

    mixed_ids = set()
    mixed_groups = 0
    for row in iter_jsonl(hard_dir / "review.jsonl"):
        if row["reason"] == "raw_or_normalized_exact_mixed_label":
            mixed_groups += 1
            mixed_ids.update(row["member_ids"])
    if not mixed_ids <= eligible:
        raise ValueError("mixed-label review includes ineligible samples")

    test = set(split_ids["test"])
    mixed_test = test & mixed_ids
    cross_family_test = {
        sid for sid in test
        if family_splits[membership[sid]] & {"train", "valid"}
    }
    if policy.name == "diversevul" and cross_family_test:
        raise ValueError("DiverseVul unexpectedly cuts families")

    pair_count_test = 0
    for row in iter_jsonl(hard_dir / "official_pairs.jsonl"):
        a, b = row["a"], row["b"]
        if a not in active_split or b not in active_split:
            raise ValueError("official pair endpoint missing from evaluation cohort")
        if active_split[a] != row["split"] or active_split[b] != row["split"]:
            raise ValueError("official pair was reassigned")
        if row["split"] == "test":
            pair_count_test += 1

    counts = {
        "split_census": {
            split: dict(Counter(
                total=len(ids),
                label_0=sum(samples[sid]["label"] == 0 for sid in ids),
                label_1=sum(samples[sid]["label"] == 1 for sid in ids),
            )) for split, ids in split_ids.items()
        },
        "family_count_by_split": {
            split: len({membership[sid] for sid in ids})
            for split, ids in split_ids.items()
        },
        "mixed_label_review_groups": mixed_groups,
        "test_mixed_label_ids": len(mixed_test),
        "test_without_mixed_label_ids": len(test - mixed_test),
        "test_cross_split_family_ids": len(cross_family_test),
        "test_no_cross_split_family_ids": len(test - cross_family_test),
        "official_test_pairs": pair_count_test,
    }
    expected_keys = {
        "test_total": counts["split_census"]["test"]["total"],
        "test_cross_split_family": counts["test_cross_split_family_ids"],
        "test_mixed_label": counts["test_mixed_label_ids"],
        "test_official_pairs": counts["official_test_pairs"],
        "valid_families": counts["family_count_by_split"]["valid"],
        "test_families": counts["family_count_by_split"]["test"],
    }
    for key, expected in (expectations or {}).items():
        if key not in expected_keys:
            raise ValueError(f"unknown cohort expectation {key}")
        if expected_keys[key] != expected:
            raise ValueError(
                f"{policy.name} cohort {key} mismatch: {expected_keys[key]} != {expected}"
            )

    outputs = {
        "train.ids": set(split_ids["train"]),
        "valid.ids": set(split_ids["valid"]),
        "test_full.ids": test,
        "test_without_mixed_label.ids": test - mixed_test,
        "test_mixed_label_review.ids": mixed_test,
    }
    if policy.name == "primevul":
        outputs["test_no_cross_split_family.ids"] = test - cross_family_test
        outputs["test_cross_split_family_review.ids"] = cross_family_test

    if outputs["test_without_mixed_label.ids"] & outputs["test_mixed_label_review.ids"]:
        raise AssertionError("mixed-label TEST subsets overlap")
    if (outputs["test_without_mixed_label.ids"] |
            outputs["test_mixed_label_review.ids"]) != test:
        raise AssertionError("mixed-label TEST subsets do not partition TEST")
    if policy.name == "primevul":
        if outputs["test_no_cross_split_family.ids"] & cross_family_test:
            raise AssertionError("cross-family TEST subsets overlap")
        if outputs["test_no_cross_split_family.ids"] | cross_family_test != test:
            raise AssertionError("cross-family TEST subsets do not partition TEST")

    with artifact_stage(output_dir) as stage:
        files = []
        for filename, ids in outputs.items():
            (stage / filename).write_text(
                "".join(sid + "\n" for sid in sorted(ids)), encoding="utf-8"
            )
            files.append(filename)
        write_jsonl(stage / "labels_and_families.jsonl", [
            {
                "sample_id": sid,
                "split": active_split[sid],
                "label": samples[sid]["label"],
                "family_id": membership[sid],
            }
            for sid in sorted(active_split)
        ])
        files.append("labels_and_families.jsonl")
        publish(
            stage, policy, "cohort",
            {"hard": hard_sha, "families": families_sha, "protocol": protocol_sha},
            files, counts,
            {"frozen_from_protocol": True, "retain_mixed_label_original_labels": True,
             "test_subsets_fixed_before_predictions": True,
             "source_only": True, "seeds_share_cohort": True,
             "ssl_training_split_only": True},
        )
