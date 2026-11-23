from __future__ import annotations
import argparse
import sys
from pathlib import Path
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.dedup.dedup_primitives import (
    SourcePolicy, SPLITS, verify_canonical_manifest
)
from pipeline.dedup.hard_equivalence_core import build_source_only

SEED = 42
FRACTIONS = {"train": 0.8, "valid": 0.1, "test": 0.1}


def canonical_files(root):
    return verify_canonical_manifest(root, "diversevul", ("all",))


def official_pairs(root, manifest, samples):
    # This release contains no official before/after pair endpoint IDs.
    return []


def validate_split(split):
    if split is not None:
        raise ValueError("DiverseVul canonical orig_split must be null")


def extra_family_edges(uf, ids, samples, pairs):
    by_commit, count = {}, 0
    for sid in ids:
        key = (samples[sid]["project"], samples[sid]["commit_id"])
        anchor = by_commit.setdefault(key, sid)
        if anchor != sid:
            uf.union(anchor, sid)
            count += 1
    return {"project_commit_links": count, "official_pairs": 0}


def assign_families(families, samples, aliases):
    from pipeline.dedup.audit_diversevul_family_split import _assign, SPLIT_POLICY
    if SPLIT_POLICY["seed"] != SEED or SPLIT_POLICY["splits"] != FRACTIONS:
        raise ValueError("reused split optimizer differs from configured policy")
    groups = []
    for family in families:
        ids = [sid for sid in family["member_ids"] if sid not in aliases]
        groups.append((family["family_id"], len(ids),
                       sum(samples[sid]["label"] for sid in ids), family["size"]))
    assignment, totals, objective = _assign(
        groups, sum(item[1] for item in groups), sum(item[2] for item in groups))
    census = {split: {"total": totals[split]["samples"],
                      "positive": totals[split]["positive"],
                      "negative": totals[split]["samples"] - totals[split]["positive"]}
              for split in SPLITS}
    total = sum(item["total"] for item in census.values())
    positive = sum(item["positive"] for item in census.values())
    warnings = []
    for split in SPLITS:
        for key, denominator in (("total", total), ("positive", positive)):
            if denominator and abs(census[split][key] / denominator - FRACTIONS[split]) > 0.0025:
                warnings.append(f"{split}_{key}_fraction_error_gt_0.0025")
    largest = max((family["size"] for family in families), default=0)
    smallest_target = total * min(FRACTIONS.values())
    largest_fraction = largest / smallest_target if smallest_target else None
    if largest_fraction is not None and largest_fraction > 0.1:
        warnings.append("largest_component_over_10pct_of_smallest_split")
    return assignment, census, objective, {
        "seed": SEED, "splits": FRACTIONS,
        "largest_group_fraction_of_smallest_split_target": largest_fraction,
    }, warnings


POLICY = SourcePolicy(
    name="diversevul", shingle_person=b"DVNCLONEv1",
    canonical_files=canonical_files, official_pairs=official_pairs,
    validate_split=validate_split, extra_family_edges=extra_family_edges,
    assign_families=assign_families, no_family_cut=True, no_source_leakage=True,
    artifacts={'hard': 'diversevul_hard_equivalence', 'signatures': 'diversevul_near_clone_signature_audit', 'near_exact': 'diversevul_near_clone_exact_audit', 'near_relations': 'diversevul_near_clone_relations', 'families': 'diversevul_final_function_family_relations', 'split': 'diversevul_family_split_audit', 'protocol': 'diversevul_family_protocol_pools', 'cohort': 'diversevul_evaluation_cohort'},
    versions={'hard': 5, 'signatures': 6, 'near_exact': 7, 'near_relations': 8, 'families': 8, 'split': 5, 'protocol': 5, 'cohort': 1},
)


def build(*, canonical_root: Path, output_dir: Path) -> None:
    build_source_only(POLICY, canonical_root=canonical_root, output_dir=output_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="diversevul source-only hard equivalence")
    parser.add_argument("--canonical-root", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    build(canonical_root=args.canonical_root, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
