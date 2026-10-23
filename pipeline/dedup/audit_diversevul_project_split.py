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
from pipeline.dedup.audit_diversevul_family_split import (
    SPLIT_POLICY as FAMILY_SPLIT_POLICY,
)
from pipeline.dedup.audit_diversevul_family_split import (
    SPLITS,
    _assign,
    _load_hard,
)
from pipeline.dedup.audit_diversevul_project_identity import (
    ARTIFACT as IDENTITY_ARTIFACT,
)
from pipeline.dedup.audit_diversevul_project_identity import (
    G2,
    HARD,
    POOLS,
    _load_identity,
    _pool_ids,
)
from pipeline.dedup.audit_diversevul_project_identity import (
    POLICY as IDENTITY_POLICY,
)
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact

ARTIFACT = {"name": "diversevul_project_split_audit", "version": 2}

# Reuse the frozen family candidate's deterministic greedy/refinement algorithm.
# A raw benchmark project (not a canonical Git alias) is the assignment unit.
# Giant-group size is a diagnostic rather than the G2-specific 1% gate.
POLICY = {
    "name": "diversevul_benchmark_project_held_out_candidate",
    "version": 1,
    "grouping_key": "exact_release_raw_project",
    "alias_table_applied": False,
    "quarantine": "entire_G2_family_if_multiple_repository_contexts",
    "quarantine_includes_hard_excluded_members": True,
    "splits": FAMILY_SPLIT_POLICY["splits"],
    "seed": FAMILY_SPLIT_POLICY["seed"],
    "objective": FAMILY_SPLIT_POLICY["objective"],
    "sample_weight": FAMILY_SPLIT_POLICY["sample_weight"],
    "positive_weight": FAMILY_SPLIT_POLICY["positive_weight"],
    "sort": FAMILY_SPLIT_POLICY["sort"],
    "local_refinement": FAMILY_SPLIT_POLICY["local_refinement"],
    "max_split_fraction_error": FAMILY_SPLIT_POLICY["max_split_fraction_error"],
    "min_valid_test_positive": FAMILY_SPLIT_POLICY["min_valid_test_positive"],
    "min_valid_test_negative": FAMILY_SPLIT_POLICY["min_valid_test_negative"],
}


def _load_cross_context_families(
    root: Path,
) -> dict[str, dict[str, Any]]:
    cross = {}
    for row in iter_jsonl(root / "cross_context_families.jsonl"):
        fid = row["family_component_id"]
        if not isinstance(fid, str) or not fid or fid in cross:
            raise ValueError(f"invalid/duplicate cross-context family: {fid}")
        cross[fid] = row
    return cross


def build(
    *,
    hard_dir: Path,
    family_dir: Path,
    family_pools_dir: Path,
    project_identity_dir: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)

    hard_summary, hard_identity = validate_completed_artifact(hard_dir, HARD)
    g2_summary, g2_identity = validate_completed_artifact(family_dir, G2)
    pool_summary, pool_identity = validate_completed_artifact(family_pools_dir, POOLS)
    identity_summary, identity_identity = validate_completed_artifact(
        project_identity_dir, IDENTITY_ARTIFACT
    )
    if (
        hard_summary.get("scope", {}).get("clean_pool_frozen") is not False
        or g2_summary.get("scope", {}).get("near_clone_applied") is not True
        or g2_summary.get("scope", {}).get("split_assignment_frozen") is not False
        or pool_summary.get("scope", {}).get("clean_pool_frozen") is not True
        or pool_summary.get("inputs", {}).get("hard", {}).get("summary_sha256")
        != hard_identity["summary_sha256"]
        or pool_summary.get("inputs", {}).get("g2", {}).get("summary_sha256")
        != g2_identity["summary_sha256"]
        or identity_summary.get("policy") != IDENTITY_POLICY
        or identity_summary.get("inputs", {}).get("hard", {}).get("summary_sha256")
        != hard_identity["summary_sha256"]
        or identity_summary.get("inputs", {}).get("g2", {}).get("summary_sha256")
        != g2_identity["summary_sha256"]
        or identity_summary.get("inputs", {})
        .get("frozen_family_pools", {})
        .get("summary_sha256")
        != pool_identity["summary_sha256"]
    ):
        raise ValueError(
            "incompatible/stale hard, G2, pools, or project identity audit"
        )

    sample_info, hard_census = _load_hard(hard_dir)
    clean_ids = _pool_ids(family_pools_dir / "DV_family_clean_v1.ids")
    if (
        hard_census != pool_summary.get("hard_clean_census")
        or hard_census["universe_samples"]
        != hard_summary.get("scope", {}).get("qualified_samples")
        or hard_census["universe_samples"]
        != g2_summary.get("scope", {}).get("closed_world_qualified_samples")
        or _pool_ids(family_pools_dir / "DV_family_preclean_v1.ids")
        != sorted(sample_info)
        or clean_ids
        != sorted(sid for sid, (_, eligible) in sample_info.items() if eligible)
    ):
        raise ValueError("hard/G2/frozen clean ID membership mismatch")

    identities, contexts, projects = _load_identity(hard_dir, sample_info)
    if (
        len(identities) != identity_summary.get("scope", {}).get("raw_samples")
        or len(contexts)
        != identity_summary.get("identity_census", {}).get("repository_contexts")
        or len(projects)
        != identity_summary.get("identity_census", {}).get("raw_projects")
    ):
        raise ValueError("project identity census mismatch")

    cross_context = _load_cross_context_families(project_identity_dir)
    if (
        len(cross_context)
        != identity_summary["family_context_census"]["cross_context_g2_families"]
    ):
        raise ValueError("project identity crossing count mismatch")

    retained = defaultdict(Counter)
    quarantined_by_project = Counter()
    quarantined = Counter()
    remaining = set(sample_info)
    retained_context_projects: dict[str, set[str]] = defaultdict(set)
    retained_multi_project_families = []
    quarantine_rows = []
    seen_family_ids = set()
    families_seen = 0
    families_quarantined = 0
    families_inactive = 0

    for row in iter_jsonl(family_dir / "family_components.jsonl"):
        fid, members = row["family_component_id"], row["member_ids"]
        if (
            not isinstance(fid, str)
            or not fid
            or not isinstance(members, list)
            or not members
            or members != sorted(set(members))
            or row["size"] != len(members)
            or row.get("cross_split") is not False
            or row.get("splits") != [None]
        ):
            raise ValueError(f"malformed final G2 family: {fid}")

        if fid in seen_family_ids:
            raise ValueError(f"duplicate G2 family ID: {fid}")
        seen_family_ids.add(fid)
        families_seen += 1
        labels = set()
        member_contexts = set()
        member_projects = set()
        clean_counts = Counter()
        missing = 0
        missing_clean = 0
        positive = 0
        for sid in members:
            if sid not in remaining:
                raise ValueError(f"unknown or duplicate G2 member: {sid}")
            remaining.remove(sid)
            project, context = identities[sid]
            label, eligible = sample_info[sid]
            labels.add(label)
            member_projects.add(project)
            if context is None:
                missing += 1
                missing_clean += int(eligible)
            else:
                member_contexts.add(context)
            if eligible:
                clean_counts[project] += 1
                positive += label

        if row["labels"] != sorted(labels) or row["mixed_label"] != (len(labels) > 1):
            raise ValueError(f"G2 label census mismatch: {fid}")

        n = sum(clean_counts.values())
        is_cross = len(member_contexts) > 1
        if is_cross:
            audited = cross_context.pop(fid, None)
            expected = {
                "family_component_id": fid,
                "repository_contexts": sorted(member_contexts),
                "raw_projects": sorted(member_projects),
                "raw_samples": len(members),
                "clean_samples": n,
                "positive": positive,
                "missing_context_samples": missing,
            }
            if audited != expected:
                raise ValueError(f"cross-context family audit mismatch: {fid}")
            families_quarantined += 1
            quarantine_rows.append(
                {
                    "family_component_id": fid,
                    "original_samples": len(members),
                    "clean_samples": n,
                    "positive_samples": positive,
                    "negative_samples": n - positive,
                    "repository_context_count": len(member_contexts),
                }
            )
            quarantined["raw_samples"] += len(members)
            quarantined["clean_samples"] += n
            quarantined["positive"] += positive
            for sid in members:
                if sample_info[sid][1]:
                    quarantined_by_project[identities[sid][0]] += 1
            continue

        if fid in cross_context:
            raise ValueError(f"missing cross-context family quarantine: {fid}")
        # An unresolved identity cannot be assigned to a provably held-out project.
        # Treat it as an audit gate rather than inventing a repository.
        if missing:
            quarantined["unresolved_retained_samples"] += missing
            quarantined["unresolved_retained_clean_samples"] += missing_clean

        if n == 0:
            families_inactive += 1
            continue

        for project, count in clean_counts.items():
            retained[project]["samples"] += count
        for sid in members:
            if sample_info[sid][1]:
                project, context = identities[sid]
                retained[project]["positive"] += sample_info[sid][0]
                if context is not None:
                    retained_context_projects[context].add(project)
        if len(clean_counts) > 1:
            retained_multi_project_families.append(
                (fid, n, positive, sorted(clean_counts))
            )

    if remaining or cross_context:
        raise ValueError(
            "G2 closed-world/cross-context coverage mismatch: "
            f"remaining_samples={len(remaining)}, extra_crossings={len(cross_context)}"
        )
    if (
        families_seen != g2_summary["final_family_census"]["components"]
        or families_quarantined
        != identity_summary["family_context_census"]["cross_context_g2_families"]
    ):
        raise ValueError("G2/quarantine family counts mismatch")

    candidate_n = sum(row["samples"] for row in retained.values())
    candidate_p = sum(row["positive"] for row in retained.values())
    if (
        any(
            retained[project]["samples"] + quarantined_by_project[project]
            != projects[project]["clean_samples"]
            for project in projects
        )
        or candidate_n + quarantined["clean_samples"] != len(clean_ids)
        or candidate_p + quarantined["positive"] != hard_census["eligible_positive"]
    ):
        raise ValueError("post-quarantine project census is incomplete")
    if candidate_n <= 0 or candidate_p <= 0:
        raise ValueError("no class-supported project candidate universe")

    groups = [
        (project, count["samples"], count["positive"], count["samples"])
        for project, count in sorted(retained.items())
        if count["samples"] > 0
    ]
    assignments, totals, objective = _assign(groups, candidate_n, candidate_p)
    if (
        sum(v["samples"] for v in totals.values()) != candidate_n
        or sum(v["positive"] for v in totals.values()) != candidate_p
        or sum(v["families"] for v in totals.values()) != len(groups)
    ):
        raise ValueError("candidate benchmark-project assignment coverage mismatch")

    all_project_assignments = {
        project: assignments.get(project) for project in projects
    }
    cross_split_rows = []
    for fid, n, positive, project_names in retained_multi_project_families:
        splits = sorted({all_project_assignments[name] for name in project_names})
        if len(splits) > 1:
            cross_split_rows.append(
                {
                    "family_component_id": fid,
                    "raw_projects": project_names,
                    "candidate_splits": splits,
                    "clean_samples": n,
                    "positive": positive,
                }
            )
    # Release project names are not canonical repository aliases. If
    # distinct raw names in one exact context land in different splits,
    # record a failed gate instead of silently merging/rewriting them.
    shared_context_rows = []
    for context, project_names in sorted(retained_context_projects.items()):
        splits = sorted({all_project_assignments[name] for name in project_names})
        if len(splits) > 1:
            shared_context_rows.append(
                {
                    "repository_context": context,
                    "raw_projects": sorted(project_names),
                    "candidate_splits": splits,
                }
            )

    failures = []
    census = {}
    tolerance = POLICY["max_split_fraction_error"]
    for split in SPLITS:
        info = totals[split]
        expected = POLICY["splits"][split]
        sample_error = abs(info["samples"] / candidate_n - expected)
        positive_error = abs(info["positive"] / candidate_p - expected)
        census[split] = {
            **info,
            "negative": info["samples"] - info["positive"],
            "target_fraction": expected,
            "sample_fraction": info["samples"] / candidate_n,
            "positive_fraction": info["positive"] / candidate_p,
            "sample_fraction_abs_error": sample_error,
            "positive_fraction_abs_error": positive_error,
        }
        if sample_error > tolerance:
            failures.append(f"{split}_sample_balance")
        if positive_error > tolerance:
            failures.append(f"{split}_positive_balance")
        if split in ("valid", "test"):
            if info["positive"] < POLICY["min_valid_test_positive"]:
                failures.append(f"{split}_positive_support")
            if info["samples"] - info["positive"] < POLICY["min_valid_test_negative"]:
                failures.append(f"{split}_negative_support")
    if cross_split_rows:
        failures.append("retained_G2_cross_split")
    if shared_context_rows:
        failures.append("shared_repository_context_cross_split")
    if quarantined["unresolved_retained_clean_samples"]:
        failures.append("missing_clean_repository_context")

    project_rows = []
    for project in sorted(projects):
        project_rows.append(
            {
                "raw_project": project,
                "original_clean_samples": projects[project]["clean_samples"],
                "quarantined_clean_samples": quarantined_by_project[project],
                "candidate_clean_samples": retained[project]["samples"],
                "positive_samples": retained[project]["positive"],
                "negative_samples": retained[project]["samples"]
                - retained[project]["positive"],
                "candidate_split": all_project_assignments[project],
            }
        )
    outputs_data = (
        (
            "quarantined_g2_families.jsonl",
            sorted(quarantine_rows, key=lambda r: r["family_component_id"]),
        ),
        ("candidate_project_assignments.jsonl", project_rows),
        (
            "candidate_cross_split_g2_families.jsonl",
            sorted(cross_split_rows, key=lambda r: r["family_component_id"]),
        ),
        ("candidate_shared_context_splits.jsonl", shared_context_rows),
    )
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
        "project_identity_audit": {
            **identity_identity,
            "cross_context_families_sha256": sha256_file(
                project_identity_dir / "cross_context_families.jsonl"
            ),
        },
    }
    summary = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "scope": {
            "candidate_only": True,
            "project_split_frozen": False,
            "training_ids_materialized": False,
            "group_key": "raw_project_not_canonical_project",
        },
        "policy": POLICY,
        "hard_clean_census": hard_census,
        "quarantine_census": {
            "original_g2_families": families_seen,
            "quarantined_g2_families": families_quarantined,
            "quarantined_original_samples": quarantined["raw_samples"],
            "quarantined_clean_samples": quarantined["clean_samples"],
            "quarantined_positive": quarantined["positive"],
            "quarantined_negative": quarantined["clean_samples"]
            - quarantined["positive"],
            "retained_inactive_g2_families": families_inactive,
            "retained_g2_families_with_multiple_raw_projects": len(
                retained_multi_project_families
            ),
        },
        "candidate_project_census": {
            "total_raw_projects": len(projects),
            "active_raw_projects": len(groups),
            "inactive_raw_projects": len(projects) - len(groups),
            "clean_samples": candidate_n,
            "positive": candidate_p,
            "negative": candidate_n - candidate_p,
            "largest_project_clean_samples": max(g[1] for g in groups),
            "largest_project_positive_samples": max(g[2] for g in groups),
        },
        "candidate_split_census": census,
        "leakage_census": {
            "cross_context_G2_retained": 0,
            "retained_G2_cross_split": len(cross_split_rows),
            "retained_G2_cross_split_clean_samples": sum(
                r["clean_samples"] for r in cross_split_rows
            ),
            "shared_repository_context_cross_split": len(shared_context_rows),
            "unresolved_retained_samples": quarantined["unresolved_retained_samples"],
            "unresolved_retained_clean_samples": quarantined[
                "unresolved_retained_clean_samples"
            ],
        },
        "objective_value": objective,
        "acceptance": {
            "passed": not failures,
            "failed_gates": failures,
        },
        "inputs": inputs,
    }

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        dir=output_dir.parent, prefix=f".{output_dir.name}.build."
    ) as temporary:
        stage = Path(temporary) / "artifact"
        stage.mkdir()
        outputs = {}
        for name, rows in outputs_data:
            count, digest = write_jsonl(stage / name, rows)
            outputs[name] = {"rows": count, "sha256": digest}
        summary["outputs"] = outputs
        provenance = {
            "artifact": ARTIFACT,
            "inputs": inputs,
            "producer_sources": {
                "audit_diversevul_project_split.py": sha256_file(Path(__file__)),
                "audit_diversevul_family_split.py": sha256_file(
                    Path(__file__).with_name("audit_diversevul_family_split.py")
                ),
            },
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
                        name: obj["sha256"] for name, obj in sorted(outputs.items())
                    },
                }
            ),
        )
        validate_completed_artifact(stage, ARTIFACT)
        if output_dir.exists() or output_dir.is_symlink():
            raise FileExistsError(output_dir)
        os.rename(stage, output_dir)
    print(
        f"DiverseVul benchmark-project split feasibility: "
        f"{'PASS' if not failures else 'FAIL'}"
        f" gates={','.join(failures) or 'none'} "
        f"(candidate only; no frozen project split)"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hard-dir", type=Path, required=True)
    parser.add_argument("--family-dir", type=Path, required=True)
    parser.add_argument("--family-pools-dir", type=Path, required=True)
    parser.add_argument("--project-identity-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(
        hard_dir=args.hard_dir.resolve(),
        family_dir=args.family_dir.resolve(),
        family_pools_dir=args.family_pools_dir.resolve(),
        project_identity_dir=args.project_identity_dir.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
