from __future__ import annotations

import argparse
import os
import tempfile
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import (
    atomic_write_bytes,
    iter_jsonl,
    pretty_json_bytes,
    sha256_file,
    write_jsonl,
)
from pipeline.dedup.audit_diversevul_family_split import _load_hard
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact

ARTIFACT = {"name": "diversevul_family_protocol_pools", "version": 2}
HARD_ARTIFACT = {"name": "diversevul_hard_equivalence", "version": 4}
G2_ARTIFACT = {"name": "diversevul_final_function_family_relations", "version": 4}
AUDIT_ARTIFACT = {"name": "diversevul_family_split_audit", "version": 2}
SPLITS = ("train", "valid", "test")


def _write_ids(path: Path, ids: list[str]) -> dict[str, Any]:
    atomic_write_bytes(path, "".join(f"{sid}\n" for sid in ids).encode())
    return {
        "rows": len(ids),
        "sha256": sha256_file(path),
        "format": "one_sample_id_per_line",
    }


def _load_candidate(
    audit_dir: Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any], dict[str, str]]:
    audit, audit_identity = validate_completed_artifact(audit_dir, AUDIT_ARTIFACT)
    assignments_path = audit_dir / "candidate_family_assignments.jsonl"
    if (
        audit.get("outputs", {}).get(assignments_path.name, {}).get("sha256")
        != sha256_file(assignments_path)
        or audit.get("acceptance", {}).get("passed") is not True
        or audit.get("acceptance", {}).get("failed_gates") != []
        or audit.get("scope")
        != {
            "candidate_only": True,
            "split_assignment_frozen": False,
            "clean_pool_frozen": False,
            "training_ids_materialized": False,
        }
        or audit.get("policy", {}).get("splits")
        != {"train": 0.8, "valid": 0.1, "test": 0.1}
        or audit.get("policy", {}).get("seed") != 42
    ):
        raise ValueError("unsuccessful or incompatible family split feasibility audit")
    assignments: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(assignments_path):
        fid = row["family_component_id"]
        if not isinstance(fid, str) or not fid or fid in assignments:
            raise ValueError("invalid or duplicate candidate family ID")
        n = row["clean_samples"]
        p = row["positive_samples"]
        original = row["original_g2_samples"]
        split = row["candidate_split"]
        if (
            any(type(v) is not int for v in (n, p, original))
            or n < 0
            or p < 0
            or p > n
            or original < n
            or original <= 0
            or row["negative_samples"] != n - p
            or split not in (None, *SPLITS)
            or ((n == 0) != (split is None))
        ):
            raise ValueError(f"invalid candidate family census/assignment: {fid}")
        assignments[fid] = row
    if len(assignments) != audit.get("family_clean_census", {}).get("g2_families"):
        raise ValueError("candidate G2 family count mismatch")
    return assignments, audit, audit_identity


def _load_family_memberships(
    family_dir: Path,
    samples: dict[str, tuple[int, bool]],
    assignments: dict[str, dict[str, Any]],
) -> tuple[dict[str, tuple[str, str | None]], dict[str, dict[str, int]], int]:
    sample_family: dict[str, tuple[str, str | None]] = {}
    totals: dict[str, dict[str, int]] = {
        split: {"samples": 0, "positive": 0, "negative": 0, "families": 0}
        for split in SPLITS
    }
    inactive = 0
    seen_families: set[str] = set()
    for family in iter_jsonl(family_dir / "family_components.jsonl"):
        fid = family["family_component_id"]
        if fid in seen_families or fid not in assignments:
            raise ValueError(f"unknown or repeated G2 family: {fid}")
        seen_families.add(fid)
        members = family["member_ids"]
        if (
            not members
            or members != sorted(set(members))
            or family["size"] != len(members)
            or family.get("cross_split") is not False
            or family.get("splits") != [None]
        ):
            raise ValueError(f"invalid frozen G2 family: {fid}")
        n = p = 0
        labels = set()
        assigned = assignments[fid]["candidate_split"]
        for sid in members:
            if sid not in samples or sid in sample_family:
                raise ValueError(f"missing or repeated G2 sample: {sid}")
            label, eligible = samples[sid]
            labels.add(label)
            sample_family[sid] = (fid, assigned)
            if eligible:
                n += 1
                p += label
        if family["labels"] != sorted(labels) or family["mixed_label"] != (
            len(labels) > 1
        ):
            raise ValueError(f"G2 labels differ from hard sample labels: {fid}")
        frozen_row = assignments[fid]
        if (
            n != frozen_row["clean_samples"]
            or p != frozen_row["positive_samples"]
            or len(members) != frozen_row["original_g2_samples"]
        ):
            raise ValueError(f"candidate family counts differ from frozen G2: {fid}")
        if not n:
            inactive += 1
        else:
            if assigned is None:
                raise ValueError(f"active G2 family lacks a split: {fid}")
            totals[assigned]["samples"] += n
            totals[assigned]["positive"] += p
            totals[assigned]["negative"] += n - p
            totals[assigned]["families"] += 1
    if set(sample_family) != set(samples) or seen_families != set(assignments):
        raise ValueError("G2/candidate/hard closed-world coverage mismatch")
    return sample_family, totals, inactive


def build(
    *,
    hard_dir: Path,
    family_dir: Path,
    audit_dir: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    hard_summary, hard_identity = validate_completed_artifact(hard_dir, HARD_ARTIFACT)
    g2_summary, g2_identity = validate_completed_artifact(family_dir, G2_ARTIFACT)
    assignments, audit, audit_identity = _load_candidate(audit_dir)
    if (
        audit["inputs"]["hard"]["summary_sha256"] != hard_identity["summary_sha256"]
        or audit["inputs"]["g2"]["summary_sha256"] != g2_identity["summary_sha256"]
        or audit["inputs"]["hard"]["sample_keys_sha256"]
        != sha256_file(hard_dir / "sample_keys.jsonl")
        or audit["inputs"]["g2"]["family_components_sha256"]
        != sha256_file(family_dir / "family_components.jsonl")
        or hard_summary["scope"]["qualified_samples"]
        != g2_summary["scope"]["closed_world_qualified_samples"]
        or g2_summary["scope"]["split_assignment_frozen"] is not False
    ):
        raise ValueError("feasibility audit does not bind current hard/G2 inputs")

    samples, hard_counts = _load_hard(hard_dir)
    family_of, totals, inactive = _load_family_memberships(
        family_dir, samples, assignments
    )
    if (
        hard_counts != audit["hard_clean_census"]
        or inactive != audit["family_clean_census"]["inactive_g2_families"]
        or len(assignments) != audit["family_clean_census"]["g2_families"]
        or sum(row["samples"] for row in totals.values())
        != hard_counts["eligible_samples"]
    ):
        raise ValueError("audit hard/G2 clean census mismatch")
    for split in SPLITS:
        expected = audit["candidate_split_census"][split]
        if any(totals[split][key] != expected[key] for key in totals[split]):
            raise ValueError(f"split census differs from approved candidate: {split}")

    pool_ids: dict[str, list[str]] = {split: [] for split in SPLITS}
    labels: dict[str, list[dict[str, Any]]] = {split: [] for split in SPLITS}
    exclusions: list[dict[str, Any]] = []
    membership: list[dict[str, Any]] = []
    for sid in sorted(samples):
        label, eligible = samples[sid]
        fid, split = family_of[sid]
        membership.append(
            {
                "sample_id": sid,
                "family_component_id": fid,
                "split": split,
                "clean_eligible": eligible,
            }
        )
        if eligible:
            if split is None:
                raise ValueError(f"clean sample lacks a frozen split: {sid}")
            pool_ids[split].append(sid)
            labels[split].append({"sample_id": sid, "label": label})
        else:
            exclusions.append(
                {
                    "sample_id": sid,
                    "family_component_id": fid,
                    "family_split": split,
                    "label": label,
                    "reason_code": "excluded_by_hard_equivalence",
                }
            )
    # Hard components must remain inside one frozen G2 family, including
    # conflict/alias members that never enter the clean optimization pool.
    hard_component_family: dict[str, str] = {}
    hard_excluded = {}
    for row in iter_jsonl(hard_dir / "sample_keys.jsonl"):
        sid = row["sample_id"]
        hard_cid = row["hard_equivalence_component_id"]
        fid = family_of[sid][0]
        previous = hard_component_family.setdefault(hard_cid, fid)
        if previous != fid:
            raise ValueError(f"hard component spans G2 families: {hard_cid}")
        if not samples[sid][1]:
            hard_excluded[sid] = (
                "conflicting_label_hard_equivalence"
                if row["mixed_label_hard_equivalence"]
                else "same_label_hard_equivalence_alias",
                row["hard_equivalence_representative_sample_id"],
            )
    for row in exclusions:
        reason, representative = hard_excluded.pop(row["sample_id"])
        row["reason_code"] = reason
        row["representative_sample_id"] = representative
    if hard_excluded or len(exclusions) != (
        hard_counts["hard_conflict_samples"] + hard_counts["same_label_alias_samples"]
    ):
        raise ValueError("hard exclusion and pool coverage mismatch")

    preclean = sorted(samples)
    clean = sorted(sid for sid, (_, eligible) in samples.items() if eligible)
    if len(clean) != sum(len(ids) for ids in pool_ids.values()) or set(
        clean
    ) != set().union(*(set(ids) for ids in pool_ids.values())):
        raise ValueError("incomplete or overlapping clean split pools")
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    # Stage within the destination filesystem. Never publish a partially
    # built immutable protocol, and never overwrite an existing generation.
    with tempfile.TemporaryDirectory(
        dir=output_dir.parent, prefix=f".{output_dir.name}.build."
    ) as staging:
        stage = Path(staging) / "artifact"
        stage.mkdir()
        outputs: dict[str, dict[str, Any]] = {}
        for filename, ids in (
            ("DV_family_preclean_v1.ids", preclean),
            ("DV_family_clean_v1.ids", clean),
            *((f"DV_family_{split}_v1.ids", pool_ids[split]) for split in SPLITS),
        ):
            outputs[filename] = _write_ids(stage / filename, ids)
        for split in SPLITS:
            filename = f"DV_family_{split}_v1.labels.jsonl"
            count, digest = write_jsonl(stage / filename, labels[split])
            outputs[filename] = {"rows": count, "sha256": digest}
        for filename, rows in (
            ("sample_split_membership.jsonl", membership),
            ("exclusions.jsonl", exclusions),
        ):
            count, digest = write_jsonl(stage / filename, rows)
            outputs[filename] = {"rows": count, "sha256": digest}

        inputs = {
            "hard": {
                **hard_identity,
                "sample_keys_sha256": sha256_file(hard_dir / "sample_keys.jsonl"),
                "same_label_aliases_sha256": sha256_file(
                    hard_dir / "same_label_aliases.jsonl"
                ),
                "conflicting_label_components_sha256": sha256_file(
                    hard_dir / "conflicting_label_components.jsonl"
                ),
            },
            "g2": {
                **g2_identity,
                "family_components_sha256": sha256_file(
                    family_dir / "family_components.jsonl"
                ),
            },
            "approved_audit": {
                **audit_identity,
                "candidate_assignments_sha256": sha256_file(
                    audit_dir / "candidate_family_assignments.jsonl"
                ),
            },
        }
        summary = {
            "schema_version": 1,
            "artifact": ARTIFACT,
            "protocol": "DV_function_family_grouped_clean_v1",
            "scope": {
                "split_assignment_frozen": True,
                "clean_pool_frozen": True,
                "assignment_reoptimized": False,
                "g2_families_cut": 0,
            },
            "split_policy": audit["policy"],
            "approved_candidate_objective_value": audit["objective_value"],
            "hard_clean_census": hard_counts,
            "split_census": totals,
            "g2_family_census": {
                "families": len(assignments),
                "inactive_families": inactive,
            },
            "exclusions": {
                "total": len(exclusions),
                "same_label_hard_equivalence_alias": hard_counts[
                    "same_label_alias_samples"
                ],
                "conflicting_label_hard_equivalence": hard_counts[
                    "hard_conflict_samples"
                ],
                "cross_split_function_family": 0,
            },
            "inputs": inputs,
            "outputs": outputs,
        }
        provenance = {
            "artifact": ARTIFACT,
            "inputs": inputs,
            "producer_source_sha256": sha256_file(Path(__file__)),
        }
        atomic_write_bytes(stage / "summary.json", pretty_json_bytes(summary))
        atomic_write_bytes(stage / "provenance.json", pretty_json_bytes(provenance))
        atomic_write_bytes(
            stage / "_COMPLETE.json",
            pretty_json_bytes(
                {
                    "artifact": ARTIFACT,
                    "summary_sha256": sha256_file(stage / "summary.json"),
                    "provenance_sha256": sha256_file(stage / "provenance.json"),
                    "outputs": {
                        name: row["sha256"] for name, row in sorted(outputs.items())
                    },
                }
            ),
        )
        validate_completed_artifact(stage, ARTIFACT)
        if output_dir.exists() or output_dir.is_symlink():
            raise FileExistsError(output_dir)
        os.rename(stage, output_dir)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hard-dir", type=Path, required=True)
    parser.add_argument("--family-dir", type=Path, required=True)
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(
        hard_dir=args.hard_dir.resolve(),
        family_dir=args.family_dir.resolve(),
        audit_dir=args.audit_dir.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
