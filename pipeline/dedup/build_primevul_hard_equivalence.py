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


def canonical_files(root):
    return verify_canonical_manifest(root, "primevul", SPLITS)


def official_pairs(root, manifest, samples):
    output, seen = [], set()
    for split in SPLITS:
        entry = manifest["pairs"][split]
        path = root / entry["path"]
        if sha256_file(path) != entry["sha256"]:
            raise ValueError(f"official pair hash mismatch: {split}")
        for pair in iter_jsonl(path):
            pid, a, b = pair["pair_id"], pair["vulnerable_id"], pair["patched_id"]
            if pid in seen or a == b or a not in samples or b not in samples:
                raise ValueError(f"invalid official pair: {pid}")
            seen.add(pid)
            x, y = samples[a], samples[b]
            if x["label"] != 1 or y["label"] != 0 or x["orig_split"] != split or y["orig_split"] != split:
                raise ValueError(f"wrong official pair labels/split: {pid}")
            if not x["eligible"] or not y["eligible"]:
                raise ValueError(f"official pair has empty code endpoint: {pid}")
            output.append({"pair_id": pid, "a": a, "b": b, "split": split})
    return sorted(output, key=lambda pair: pair["pair_id"])


def validate_split(split):
    if split not in SPLITS:
        raise ValueError("invalid PrimeVul official temporal split")


def extra_family_edges(uf, ids, samples, official_pairs):
    count = 0
    for pair in official_pairs:
        uf.union(pair["a"], pair["b"])
        count += 1
    return {"official_pairs": count}


def assign_families(families, samples, aliases):
    assignment = {}
    census = {split: {"total": 0, "positive": 0, "negative": 0} for split in SPLITS}
    for family in families:
        splits = family["official_splits"]
        assignment[family["family_id"]] = splits[0] if len(splits) == 1 else None
    for sid, row in samples.items():
        if not row["eligible"] or sid in aliases:
            continue
        split = row["orig_split"]
        census[split]["total"] += 1
        census[split]["positive"] += row["label"]
        census[split]["negative"] += 1 - row["label"]
    return assignment, census, None, {"official_split_unchanged": True}, []


POLICY = SourcePolicy(
    name="primevul", shingle_person=b"PVNCLONEv1",
    canonical_files=canonical_files, official_pairs=official_pairs,
    validate_split=validate_split, extra_family_edges=extra_family_edges,
    assign_families=assign_families, no_family_cut=False, no_source_leakage=False,
    artifacts={'hard': 'primevul_hard_equivalence', 'signatures': 'primevul_near_clone_signature_audit', 'near_exact': 'primevul_near_clone_exact_audit', 'near_relations': 'primevul_near_clone_relations', 'families': 'primevul_final_function_family_relations', 'split': 'primevul_split_audit', 'protocol': 'primevul_protocol_pools', 'cohort': 'primevul_evaluation_cohort'},
    versions={'hard': 5, 'signatures': 6, 'near_exact': 7, 'near_relations': 7, 'families': 4, 'split': 3, 'protocol': 10, 'cohort': 1},
)


def build(*, canonical_root: Path, output_dir: Path) -> None:
    build_source_only(POLICY, canonical_root=canonical_root, output_dir=output_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="primevul source-only hard equivalence")
    parser.add_argument("--canonical-root", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    build(canonical_root=args.canonical_root, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
