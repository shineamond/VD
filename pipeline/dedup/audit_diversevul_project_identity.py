from __future__ import annotations

import argparse
import hashlib
import os
import tempfile
from collections import defaultdict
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
from pipeline.dedup.diversevul_dedup_common import (
    UnionFind,
    validate_completed_artifact,
)

ARTIFACT = {"name": "diversevul_project_identity_audit", "version": 2}
HARD = {"name": "diversevul_hard_equivalence", "version": 4}
G2 = {"name": "diversevul_final_function_family_relations", "version": 4}
POOLS = {"name": "diversevul_family_protocol_pools", "version": 2}
POLICY = {
    "name": "exact_repository_context_diagnostic",
    "version": 1,
    "raw_project": "release_metadata_only_no_alias_promotion",
    "project_grouping": "G2_connected_repository_contexts",
    "missing_repository_context": "explicit_unresolved_not_assigned",
    "alias_table_applied": False,
    "project_split_assigned": False,
    "project_pool_frozen": False,
}


def _pool_ids(path: Path) -> list[str]:
    ids = path.read_text(encoding="utf-8").splitlines()
    if not ids or ids != sorted(set(ids)) or not all(ids):
        raise ValueError(f"invalid frozen IDs: {path}")
    return ids


def _load_identity(
    hard_dir: Path, clean: dict[str, tuple[int, bool]]
) -> tuple[
    dict[str, tuple[str, str | None]],
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
]:
    identities: dict[str, tuple[str, str | None]] = {}
    contexts: dict[str, dict[str, Any]] = {}
    projects: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(hard_dir / "sample_keys.jsonl"):
        sid = row["sample_id"]
        project, context = row.get("project"), row.get("repository_context")
        if sid in identities or sid not in clean:
            raise ValueError(f"unknown/duplicate hard project identity: {sid}")
        if not isinstance(project, str) or not project.strip():
            raise ValueError(f"missing raw benchmark project: {sid}")
        if context is not None and (
            not isinstance(context, str) or not context.strip()
        ):
            raise ValueError(f"invalid repository context: {sid}")
        if row["label"] != clean[sid][0]:
            raise ValueError(f"hard project-label mismatch: {sid}")
        identities[sid] = (project, context)
        label, eligible = clean[sid]
        project_info = projects.setdefault(
            project,
            {
                "contexts": set(),
                "raw_samples": 0,
                "clean_samples": 0,
                "positive": 0,
                "unresolved_samples": 0,
            },
        )
        project_info["raw_samples"] += 1
        if eligible:
            project_info["clean_samples"] += 1
            project_info["positive"] += label
        if context is None:
            project_info["unresolved_samples"] += 1
            continue
        project_info["contexts"].add(context)
        context_info = contexts.setdefault(
            context,
            {
                "raw_projects": set(),
                "raw_samples": 0,
                "clean_samples": 0,
                "positive": 0,
            },
        )
        context_info["raw_projects"].add(project)
        context_info["raw_samples"] += 1
        if eligible:
            context_info["clean_samples"] += 1
            context_info["positive"] += label
    if set(identities) != set(clean):
        raise ValueError("hard project identity coverage mismatch")
    return identities, contexts, projects


def _supergroup_id(contexts: list[str]) -> str:
    return hashlib.sha256(
        ("diversevul_project_supergroup_v1\n" + "\n".join(contexts) + "\n").encode()
    ).hexdigest()


def build(
    *,
    hard_dir: Path,
    family_dir: Path,
    family_pools_dir: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)

    hard_summary, hard_identity = validate_completed_artifact(hard_dir, HARD)
    g2_summary, g2_identity = validate_completed_artifact(family_dir, G2)
    pool_summary, pool_identity = validate_completed_artifact(family_pools_dir, POOLS)
    if (
        hard_summary.get("scope", {}).get("clean_pool_frozen") is not False
        or g2_summary.get("scope", {}).get("near_clone_applied") is not True
        or g2_summary.get("scope", {}).get("split_assignment_frozen") is not False
        or pool_summary.get("scope", {}).get("clean_pool_frozen") is not True
        or pool_summary.get("inputs", {}).get("hard", {}).get("summary_sha256")
        != hard_identity["summary_sha256"]
        or pool_summary.get("inputs", {}).get("g2", {}).get("summary_sha256")
        != g2_identity["summary_sha256"]
    ):
        raise ValueError("hard/G2/frozen family pool semantic contracts mismatch")

    clean_info, hard_census = _load_hard(hard_dir)
    expected_clean_ids = sorted(
        sid for sid, (_, eligible) in clean_info.items() if eligible
    )
    if (
        hard_census != pool_summary.get("hard_clean_census")
        or hard_census["universe_samples"] != hard_summary["scope"]["qualified_samples"]
        or hard_census["universe_samples"]
        != g2_summary["scope"]["closed_world_qualified_samples"]
        or _pool_ids(family_pools_dir / "DV_family_preclean_v1.ids")
        != sorted(clean_info)
        or _pool_ids(family_pools_dir / "DV_family_clean_v1.ids") != expected_clean_ids
    ):
        raise ValueError("frozen clean IDs are inconsistent with hard/G2 universe")

    identities, contexts, projects = _load_identity(hard_dir, clean_info)
    union = UnionFind(sorted(contexts))
    seen = set()
    family_count = 0
    cross_rows = []
    missing_family_count = 0
    missing_clean_family_count = 0
    max_family_contexts = 0
    for row in iter_jsonl(family_dir / "family_components.jsonl"):
        fid = row["family_component_id"]
        members = row["member_ids"]
        if (
            not isinstance(fid, str)
            or not fid
            or not members
            or members != sorted(set(members))
            or row.get("size") != len(members)
            or row.get("cross_split") is not False
            or row.get("splits") != [None]
        ):
            raise ValueError(f"invalid frozen G2 family: {fid}")
        family_count += 1
        labels = set()
        member_contexts = set()
        member_projects = set()
        missing = 0
        n = p = 0
        for sid in members:
            if sid not in identities or sid in seen:
                raise ValueError(f"unknown/repeated G2 sample: {sid}")
            seen.add(sid)
            project, context = identities[sid]
            member_projects.add(project)
            label, eligible = clean_info[sid]
            labels.add(label)
            if eligible:
                n += 1
                p += label
            if context is None:
                missing += 1
            else:
                member_contexts.add(context)
        if row.get("labels") != sorted(labels) or row.get("mixed_label") != (
            len(labels) > 1
        ):
            raise ValueError(f"G2 labels mismatch: {fid}")
        if missing:
            missing_family_count += 1
            missing_clean_family_count += int(n > 0)
        sorted_contexts = sorted(member_contexts)
        max_family_contexts = max(max_family_contexts, len(sorted_contexts))
        if len(sorted_contexts) > 1:
            for context in sorted_contexts[1:]:
                union.union(sorted_contexts[0], context)
            cross_rows.append(
                {
                    "family_component_id": fid,
                    "repository_contexts": sorted_contexts,
                    "raw_projects": sorted(member_projects),
                    "raw_samples": len(members),
                    "clean_samples": n,
                    "positive": p,
                    "missing_context_samples": missing,
                }
            )
    if (
        seen != set(clean_info)
        or family_count != g2_summary["final_family_census"]["components"]
    ):
        raise ValueError("G2 family membership coverage mismatch")

    linked = defaultdict(list)
    for context in sorted(contexts):
        linked[union.find(context)].append(context)
    supergroups = []
    for members in linked.values():
        members.sort()
        sample_count = sum(contexts[ctx]["raw_samples"] for ctx in members)
        clean_count = sum(contexts[ctx]["clean_samples"] for ctx in members)
        positive = sum(contexts[ctx]["positive"] for ctx in members)
        supergroups.append(
            {
                "project_supergroup_id": _supergroup_id(members),
                "repository_contexts": members,
                "repository_context_count": len(members),
                "raw_samples": sample_count,
                "clean_samples": clean_count,
                "positive": positive,
                "negative": clean_count - positive,
            }
        )
    supergroups.sort(
        key=lambda row: (-row["clean_samples"], row["project_supergroup_id"])
    )
    context_rows = [
        {
            "repository_context": ctx,
            "raw_projects": sorted(data["raw_projects"]),
            "raw_samples": data["raw_samples"],
            "clean_samples": data["clean_samples"],
            "positive": data["positive"],
            "negative": data["clean_samples"] - data["positive"],
        }
        for ctx, data in sorted(contexts.items())
    ]
    project_rows = [
        {
            "raw_project": project,
            "repository_contexts": sorted(data["contexts"]),
            "raw_samples": data["raw_samples"],
            "clean_samples": data["clean_samples"],
            "positive": data["positive"],
            "unresolved_samples": data["unresolved_samples"],
        }
        for project, data in sorted(projects.items())
    ]
    unresolved_rows = [
        {
            "sample_id": sid,
            "raw_project": project,
            "label": clean_info[sid][0],
            "clean_eligible": clean_info[sid][1],
            "reason_code": "repository_context_missing",
        }
        for sid, (project, ctx) in sorted(identities.items())
        if ctx is None
    ]
    cross_rows.sort(key=lambda row: row["family_component_id"])
    unresolved_clean = sum(row["clean_eligible"] for row in unresolved_rows)
    resolved_clean = sum(row["clean_samples"] for row in supergroups)
    if resolved_clean + unresolved_clean != hard_census["eligible_samples"]:
        raise ValueError("project supergroups do not cover all clean representatives")

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        dir=output_dir.parent, prefix=f".{output_dir.name}.build."
    ) as staging:
        stage = Path(staging) / "artifact"
        stage.mkdir()
        outputs = {}
        for name, rows in (
            ("repository_contexts.jsonl", context_rows),
            ("raw_project_contexts.jsonl", project_rows),
            ("cross_context_families.jsonl", cross_rows),
            ("project_supergroups.jsonl", supergroups),
            ("unresolved_project_identity.jsonl", unresolved_rows),
        ):
            count, digest = write_jsonl(stage / name, rows)
            outputs[name] = {"rows": count, "sha256": digest}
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
        }
        summary = {
            "schema_version": 1,
            "artifact": ARTIFACT,
            "policy": POLICY,
            "scope": {
                "raw_samples": len(identities),
                "clean_samples": hard_census["eligible_samples"],
                "clean_positive": hard_census["eligible_positive"],
                "clean_negative": hard_census["eligible_negative"],
                "g2_families": family_count,
            },
            "identity_census": {
                "raw_projects": len(projects),
                "repository_contexts": len(contexts),
                "raw_projects_with_multiple_contexts": sum(
                    len(row["repository_contexts"]) > 1 for row in project_rows
                ),
                "contexts_with_multiple_raw_projects": sum(
                    len(row["raw_projects"]) > 1 for row in context_rows
                ),
                "unresolved_samples": len(unresolved_rows),
                "unresolved_clean_samples": unresolved_clean,
            },
            "family_context_census": {
                "cross_context_g2_families": len(cross_rows),
                "g2_families_with_missing_context": missing_family_count,
                "g2_families_with_missing_context_and_clean_samples": missing_clean_family_count,
                "max_contexts_per_g2_family": max_family_contexts,
            },
            "supergroup_census": {
                "groups": len(supergroups),
                "groups_with_multiple_contexts": sum(
                    row["repository_context_count"] > 1 for row in supergroups
                ),
                "clean_samples_with_resolved_context": resolved_clean,
                "largest_group_clean_samples": max(
                    (row["clean_samples"] for row in supergroups), default=0
                ),
                "largest_group_positive": max(
                    (row["positive"] for row in supergroups), default=0
                ),
                "groups_with_zero_clean_positive": sum(
                    row["positive"] == 0 for row in supergroups
                ),
                "groups_with_zero_clean_negative": sum(
                    row["negative"] == 0 for row in supergroups
                ),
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
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(
        hard_dir=args.hard_dir.resolve(),
        family_dir=args.family_dir.resolve(),
        family_pools_dir=args.family_pools_dir.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
