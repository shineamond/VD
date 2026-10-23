from __future__ import annotations

import argparse
import os
import tempfile
from collections import Counter, defaultdict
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
from pipeline.dedup.audit_diversevul_project_identity import (
    G2,
    HARD,
    POOLS,
    _load_identity,
    _pool_ids,
)
from pipeline.dedup.audit_diversevul_project_split import (
    ARTIFACT as AUDIT_ARTIFACT,
)
from pipeline.dedup.audit_diversevul_project_split import POLICY as SPLIT_POLICY
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact
from pipeline.dedup.freeze_diversevul_family_pools import _write_ids

ARTIFACT = {"name": "diversevul_project_protocol_pools", "version": 2}
SPLITS = ("train", "valid", "test")
AUDIT_SCOPE = {
    "candidate_only": True,
    "project_split_frozen": False,
    "training_ids_materialized": False,
    "group_key": "raw_project_not_canonical_project",
}


def _candidate(
    audit_dir: Path,
) -> tuple[
    dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, Any], dict[str, str]
]:
    summary, audit_identity = validate_completed_artifact(audit_dir, AUDIT_ARTIFACT)
    if (
        summary.get("acceptance") != {"passed": True, "failed_gates": []}
        or summary.get("scope") != AUDIT_SCOPE
        or summary.get("policy") != SPLIT_POLICY
        or summary.get("leakage_census", {}).get("cross_context_G2_retained") != 0
        or summary.get("leakage_census", {}).get("retained_G2_cross_split") != 0
        or summary.get("leakage_census", {}).get(
            "shared_repository_context_cross_split"
        )
        != 0
        or summary.get("leakage_census", {}).get("unresolved_retained_clean_samples")
        != 0
        or summary.get("quarantine_census", {}).get(
            "retained_g2_families_with_multiple_raw_projects"
        )
        != 0
    ):
        raise ValueError("project feasibility audit is not an approved PASS candidate")

    for name in (
        "candidate_cross_split_g2_families.jsonl",
        "candidate_shared_context_splits.jsonl",
    ):
        if (audit_dir / name).stat().st_size != 0:
            raise ValueError(f"project feasibility audit has leakage records: {name}")

    projects: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(audit_dir / "candidate_project_assignments.jsonl"):
        name = row["raw_project"]
        n = row["candidate_clean_samples"]
        q = row["quarantined_clean_samples"]
        p = row["positive_samples"]
        total = row["original_clean_samples"]
        split = row["candidate_split"]
        if (
            not isinstance(name, str)
            or not name.strip()
            or name in projects
            or any(type(value) is not int for value in (n, q, p, total))
            or min(n, q, p, total) < 0
            or p > n
            or n + q != total
            or row["negative_samples"] != n - p
            or (split in SPLITS) != (n > 0)
        ):
            raise ValueError(f"invalid candidate project row: {name}")
        projects[name] = row
    if len(projects) != summary["candidate_project_census"]["total_raw_projects"]:
        raise ValueError("candidate project assignment coverage mismatch")

    quarantine: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(audit_dir / "quarantined_g2_families.jsonl"):
        fid = row["family_component_id"]
        orig = row["original_samples"]
        clean = row["clean_samples"]
        pos = row["positive_samples"]
        contexts = row["repository_context_count"]
        if (
            not isinstance(fid, str)
            or not fid
            or fid in quarantine
            or any(type(v) is not int for v in (orig, clean, pos, contexts))
            or orig < 2
            or contexts < 2
            or not 0 <= pos <= clean <= orig
            or row["negative_samples"] != clean - pos
        ):
            raise ValueError(f"invalid quarantined G2 candidate: {fid}")
        quarantine[fid] = row
    if len(quarantine) != summary["quarantine_census"]["quarantined_g2_families"]:
        raise ValueError("quarantine candidate family coverage mismatch")
    return projects, quarantine, summary, audit_identity


def build(
    *,
    hard_dir: Path,
    family_dir: Path,
    family_pools_dir: Path,
    audit_dir: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)

    hard_summary, hard_identity = validate_completed_artifact(hard_dir, HARD)
    g2_summary, g2_identity = validate_completed_artifact(family_dir, G2)
    pool_summary, pool_identity = validate_completed_artifact(family_pools_dir, POOLS)
    projects, quarantine, audit, audit_identity = _candidate(audit_dir)
    if (
        audit["inputs"]["hard"]["summary_sha256"] != hard_identity["summary_sha256"]
        or audit["inputs"]["hard"]["sample_keys_sha256"]
        != sha256_file(hard_dir / "sample_keys.jsonl")
        or audit["inputs"]["g2"]["summary_sha256"] != g2_identity["summary_sha256"]
        or audit["inputs"]["g2"]["family_components_sha256"]
        != sha256_file(family_dir / "family_components.jsonl")
        or audit["inputs"]["frozen_family_pools"]["summary_sha256"]
        != pool_identity["summary_sha256"]
        or audit["inputs"]["frozen_family_pools"]["clean_ids_sha256"]
        != sha256_file(family_pools_dir / "DV_family_clean_v1.ids")
        or hard_summary.get("scope", {}).get("clean_pool_frozen") is not False
        or g2_summary.get("scope", {}).get("near_clone_applied") is not True
        or g2_summary.get("scope", {}).get("split_assignment_frozen") is not False
        or pool_summary.get("scope", {}).get("clean_pool_frozen") is not True
        or pool_summary.get("inputs", {}).get("hard", {}).get("summary_sha256")
        != hard_identity["summary_sha256"]
        or pool_summary.get("inputs", {}).get("g2", {}).get("summary_sha256")
        != g2_identity["summary_sha256"]
    ):
        raise ValueError(
            "project candidate is stale against frozen hard/G2/family pools"
        )

    samples, hard_census = _load_hard(hard_dir)
    identities, _contexts, raw_projects = _load_identity(hard_dir, samples)
    if (
        hard_census != audit["hard_clean_census"]
        or hard_census != pool_summary["hard_clean_census"]
        or hard_census["universe_samples"] != hard_summary["scope"]["qualified_samples"]
        or hard_census["universe_samples"]
        != g2_summary["scope"]["closed_world_qualified_samples"]
        or _pool_ids(family_pools_dir / "DV_family_preclean_v1.ids") != sorted(samples)
        or _pool_ids(family_pools_dir / "DV_family_clean_v1.ids")
        != sorted(sid for sid, (_, eligible) in samples.items() if eligible)
        or set(projects) != set(raw_projects)
    ):
        raise ValueError("project split closed-world / hard clean universe mismatch")

    family_by_sample: dict[str, tuple[str, bool]] = {}
    seen_families: set[str] = set()
    split_projects = {split: set() for split in SPLITS}
    retained_context_split: dict[str, str] = {}
    retained_project = defaultdict(Counter)
    quarantined_project = Counter()
    quarantine_census = Counter()
    inactive_retained = 0
    hard_component_family: dict[str, str] = {}
    sample_components = {
        row["sample_id"]: row["hard_equivalence_component_id"]
        for row in iter_jsonl(hard_dir / "sample_keys.jsonl")
    }
    if set(sample_components) != set(samples):
        raise ValueError("hard component coverage mismatch")
    for row in iter_jsonl(family_dir / "family_components.jsonl"):
        fid, members = row["family_component_id"], row["member_ids"]
        if (
            not isinstance(fid, str)
            or not fid
            or fid in seen_families
            or not isinstance(members, list)
            or not members
            or members != sorted(set(members))
            or row["size"] != len(members)
            or row.get("cross_split") is not False
            or row.get("splits") != [None]
        ):
            raise ValueError(f"invalid frozen G2 family: {fid}")
        seen_families.add(fid)
        contexts = set()
        labels = set()
        n = p = 0
        clean_projects = set()
        for sid in members:
            if sid not in samples or sid in family_by_sample:
                raise ValueError(f"unknown or repeated G2 sample: {sid}")
            label, eligible = samples[sid]
            project, context = identities[sid]
            labels.add(label)
            if context is not None:
                contexts.add(context)
            if eligible:
                n += 1
                p += label
                clean_projects.add(project)
            cid = sample_components[sid]
            previous = hard_component_family.setdefault(cid, fid)
            if previous != fid:
                raise ValueError(f"hard component crosses G2 families: {cid}")
        if row["labels"] != sorted(labels) or row["mixed_label"] != (len(labels) > 1):
            raise ValueError(f"G2 labels differ from hard sample keys: {fid}")
        is_quarantined = len(contexts) > 1
        frozen_quarantine = quarantine.pop(fid, None)
        if is_quarantined:
            expected = {
                "family_component_id": fid,
                "original_samples": len(members),
                "clean_samples": n,
                "positive_samples": p,
                "negative_samples": n - p,
                "repository_context_count": len(contexts),
            }
            if frozen_quarantine != expected:
                raise ValueError(f"quarantined G2 differs from candidate: {fid}")
            quarantine_census["families"] += 1
            quarantine_census["original_samples"] += len(members)
            quarantine_census["clean_samples"] += n
            quarantine_census["positive"] += p
            for sid in members:
                if samples[sid][1]:
                    quarantined_project[identities[sid][0]] += 1
        elif frozen_quarantine is not None:
            raise ValueError(f"candidate quarantines a single-context G2: {fid}")
        elif n == 0:
            inactive_retained += 1
        elif len(clean_projects) != 1:
            raise ValueError(f"retained G2 spans raw projects: {fid}")

        for sid in members:
            family_by_sample[sid] = (fid, is_quarantined)
            if is_quarantined or not samples[sid][1]:
                continue
            project, context = identities[sid]
            label = samples[sid][0]
            split = projects[project]["candidate_split"]
            if split not in SPLITS:
                raise ValueError(f"retained project lacks candidate split: {project}")
            split_projects[split].add(project)
            retained_project[project]["samples"] += 1
            retained_project[project]["positive"] += label
            if context is None:
                raise ValueError(f"retained clean sample missing repository: {sid}")
            prev = retained_context_split.setdefault(context, split)
            if prev != split:
                raise ValueError(
                    f"repository context crosses project splits: {context}"
                )

    if (
        set(family_by_sample) != set(samples)
        or quarantine
        or len(seen_families) != g2_summary["final_family_census"]["components"]
    ):
        raise ValueError("G2 membership or quarantine closed-world mismatch")

    split_totals = {
        split: {"samples": 0, "positive": 0, "negative": 0, "families": 0}
        for split in SPLITS
    }
    for project, expected in projects.items():
        actual = retained_project[project]
        n = actual["samples"]
        p = actual["positive"]
        if (
            n != expected["candidate_clean_samples"]
            or p != expected["positive_samples"]
            or n - p != expected["negative_samples"]
            or quarantined_project[project] != expected["quarantined_clean_samples"]
            or n + quarantined_project[project] != expected["original_clean_samples"]
            or expected["original_clean_samples"]
            != raw_projects[project]["clean_samples"]
        ):
            raise ValueError(f"project census differs from candidate: {project}")
        split = expected["candidate_split"]
        if split is not None:
            split_totals[split]["samples"] += n
            split_totals[split]["positive"] += p
            split_totals[split]["negative"] += n - p
            split_totals[split]["families"] += 1
    project_census = audit["candidate_project_census"]
    active = [row for row in retained_project.values() if row["samples"]]
    if (
        len(projects) != project_census["total_raw_projects"]
        or len(active) != project_census["active_raw_projects"]
        or len(projects) - len(active) != project_census["inactive_raw_projects"]
        or max((row["samples"] for row in active), default=0)
        != project_census["largest_project_clean_samples"]
        or max((row["positive"] for row in active), default=0)
        != project_census["largest_project_positive_samples"]
    ):
        raise ValueError("candidate aggregate project census mismatch")
    for split in SPLITS:
        expected = audit["candidate_split_census"][split]
        if any(
            split_totals[split][key] != expected[key] for key in split_totals[split]
        ):
            raise ValueError(
                f"project split census differs from approved candidate: {split}"
            )
        if split_totals[split]["families"] != len(split_projects[split]):
            raise ValueError(f"project split has duplicate group assignment: {split}")

    expected_quarantine = audit["quarantine_census"]
    if (
        quarantine_census["families"] != expected_quarantine["quarantined_g2_families"]
        or quarantine_census["original_samples"]
        != expected_quarantine["quarantined_original_samples"]
        or quarantine_census["clean_samples"]
        != expected_quarantine["quarantined_clean_samples"]
        or quarantine_census["positive"] != expected_quarantine["quarantined_positive"]
        or inactive_retained != expected_quarantine["retained_inactive_g2_families"]
        or len(
            split_projects["train"] | split_projects["valid"] | split_projects["test"]
        )
        != audit["candidate_project_census"]["active_raw_projects"]
    ):
        raise ValueError("quarantine or candidate project coverage mismatch")
    retained_count = sum(row["samples"] for row in split_totals.values())
    if (
        retained_count + quarantine_census["clean_samples"]
        != hard_census["eligible_samples"]
        or retained_count != audit["candidate_project_census"]["clean_samples"]
        or sum(row["positive"] for row in split_totals.values())
        != audit["candidate_project_census"]["positive"]
    ):
        raise ValueError("project clean pool / candidate coverage mismatch")

    ids: dict[str, list[str]] = {split: [] for split in SPLITS}
    labels: dict[str, list[dict[str, Any]]] = {split: [] for split in SPLITS}
    exclusions: list[dict[str, Any]] = []
    memberships: list[dict[str, Any]] = []
    hard_exclusions = Counter()
    quarantined_clean_ids = []
    # Only eligible retained samples have a project split. Historical hard
    # exclusions and quarantined samples never enter model input pools.
    for row in iter_jsonl(hard_dir / "sample_keys.jsonl"):
        sid = row["sample_id"]
        label, eligible = samples[sid]
        project, context = identities[sid]
        fid, is_quarantined = family_by_sample[sid]
        split = (
            projects[project]["candidate_split"]
            if eligible and not is_quarantined
            else None
        )
        memberships.append(
            {
                "sample_id": sid,
                "raw_project": project,
                "repository_context": context,
                "family_component_id": fid,
                "split": split,
                "hard_clean_eligible": eligible,
                "project_clean_eligible": split is not None,
                "quarantined_cross_context_g2": is_quarantined,
            }
        )
        if split is not None:
            ids[split].append(sid)
            labels[split].append({"sample_id": sid, "label": label})
            continue
        if is_quarantined and eligible:
            quarantined_clean_ids.append(sid)
            reason = "cross_repository_context_G2_quarantine"
            representative = sid
        elif row["mixed_label_hard_equivalence"]:
            reason = "conflicting_label_hard_equivalence"
            representative = None
        else:
            reason = "same_label_hard_equivalence_alias"
            representative = row["hard_equivalence_representative_sample_id"]
        if reason != "cross_repository_context_G2_quarantine":
            hard_exclusions[reason] += 1
        exclusions.append(
            {
                "sample_id": sid,
                "raw_project": project,
                "family_component_id": fid,
                "label": label,
                "reason_code": reason,
                "representative_sample_id": representative,
                "quarantined_cross_context_g2": is_quarantined,
            }
        )
    for split in SPLITS:
        ids[split].sort()
        labels[split].sort(key=lambda item: item["sample_id"])
    quarantined_clean_ids.sort()
    exclusions.sort(key=lambda item: item["sample_id"])
    memberships.sort(key=lambda item: item["sample_id"])
    all_ids = set().union(*(set(ids[split]) for split in SPLITS))
    if (
        len(all_ids) != retained_count
        or any(
            set(ids[a]) & set(ids[b])
            for a, b in (("train", "valid"), ("train", "test"), ("valid", "test"))
        )
        or len(quarantined_clean_ids) != quarantine_census["clean_samples"]
        or all_ids & set(quarantined_clean_ids)
        or all_ids | set(quarantined_clean_ids)
        != {sid for sid, (_, eligible) in samples.items() if eligible}
        or len(exclusions) + retained_count != len(samples)
        or hard_exclusions["conflicting_label_hard_equivalence"]
        != hard_census["hard_conflict_samples"]
        or hard_exclusions["same_label_hard_equivalence_alias"]
        != hard_census["same_label_alias_samples"]
    ):
        raise ValueError("protocol clean/exclusion partition is inconsistent")

    inputs = {
        "hard": {
            **hard_identity,
            "sample_keys_sha256": sha256_file(hard_dir / "sample_keys.jsonl"),
        },
        "g2": {
            **g2_identity,
            "family_components_sha256": sha256_file(
                family_dir / "family_components.jsonl"
            ),
        },
        "frozen_family_pools": {
            **pool_identity,
            "clean_ids_sha256": sha256_file(
                family_pools_dir / "DV_family_clean_v1.ids"
            ),
        },
        "approved_project_audit": {
            **audit_identity,
            "candidate_assignments_sha256": sha256_file(
                audit_dir / "candidate_project_assignments.jsonl"
            ),
            "quarantined_families_sha256": sha256_file(
                audit_dir / "quarantined_g2_families.jsonl"
            ),
        },
    }
    summary = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "protocol": "DV_benchmark_project_held_out_clean_v1",
        "scope": {
            "split_assignment_frozen": True,
            "clean_pool_frozen": True,
            "assignment_reoptimized": False,
            "quarantine_rule_changed": False,
            "g2_families_cut": 0,
            "raw_projects_cut": 0,
            "repository_contexts_cut": 0,
        },
        "split_policy": audit["policy"],
        "approved_candidate_objective_value": audit["objective_value"],
        "hard_clean_census": hard_census,
        "project_census": audit["candidate_project_census"],
        "split_census": split_totals,
        "quarantine_census": audit["quarantine_census"],
        "exclusions": {
            "total": len(exclusions),
            "cross_repository_context_G2_quarantine": quarantine_census[
                "clean_samples"
            ],
            "same_label_hard_equivalence_alias": hard_census[
                "same_label_alias_samples"
            ],
            "conflicting_label_hard_equivalence": hard_census["hard_conflict_samples"],
        },
        "inputs": inputs,
    }
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        dir=output_dir.parent, prefix=f".{output_dir.name}.build."
    ) as temp_dir:
        stage = Path(temp_dir) / "artifact"
        stage.mkdir()
        outputs = {}
        for filename, values in (
            ("DV_project_preclean_v1.ids", sorted(samples)),
            ("DV_project_clean_v1.ids", sorted(all_ids)),
            ("DV_project_quarantined_clean_v1.ids", quarantined_clean_ids),
            *((f"DV_project_{split}_v1.ids", ids[split]) for split in SPLITS),
        ):
            outputs[filename] = _write_ids(stage / filename, values)
        for split in SPLITS:
            name = f"DV_project_{split}_v1.labels.jsonl"
            rows, digest = write_jsonl(stage / name, labels[split])
            outputs[name] = {"rows": rows, "sha256": digest}
        for filename, values in (
            ("sample_split_membership.jsonl", memberships),
            ("exclusions.jsonl", exclusions),
        ):
            rows, digest = write_jsonl(stage / filename, values)
            outputs[filename] = {"rows": rows, "sha256": digest}
        summary["outputs"] = outputs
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
                        name: data["sha256"] for name, data in sorted(outputs.items())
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
    parser.add_argument("--family-pools-dir", type=Path, required=True)
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(
        hard_dir=args.hard_dir.resolve(),
        family_dir=args.family_dir.resolve(),
        family_pools_dir=args.family_pools_dir.resolve(),
        audit_dir=args.audit_dir.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
