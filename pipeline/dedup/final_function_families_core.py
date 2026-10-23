from __future__ import annotations

"""Post-cap G2: label-blind merge of frozen G1 with soft near-clone edges."""

from pathlib import Path
from typing import Any

from pipeline.artifact_io import (
    atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
)
from pipeline.dedup import cpu_tensor_resource_core as cpu_core
from pipeline.dedup import family_components_core as family_core
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact

OUTPUT_FILES = (
    "family_components.jsonl",
    "sample_family_membership.jsonl",
    "cross_split_components.jsonl",
)


def build_final_families(
    *,
    g1_dir: Path,
    near_clone_dir: Path,
    output_dir: Path,
    artifact: dict[str, Any],
    g1_artifact: dict[str, Any],
    near_artifact: dict[str, Any],
    family_schema: dict[str, Any],
    component_namespace: str,
    producer_path: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    g1, g1_identity = validate_completed_artifact(g1_dir, g1_artifact)
    near, near_identity = validate_completed_artifact(near_clone_dir, near_artifact)
    g1_scope = g1.get("scope", {})
    if (
        g1_scope.get("family_stage") != "provenance_and_patch_pre_near_clone"
        or not isinstance(g1_scope.get("near_clone"), dict)
        or g1_scope["near_clone"].get("active") is not False
        or g1_scope.get("common_resource_cap_applied") is not True
    ):
        raise ValueError("expected pre-near-clone, post-cap G1")
    scope = near.get("scope", {})
    if (
        scope.get("near_clone_relations_frozen") is not True
        or scope.get("collapse_or_alias_semantics") is not False
        or scope.get("threshold_selected") is not True
    ):
        raise ValueError("expected frozen soft near-clone relations")
    census = near.get("threshold_component_census")
    policy = near.get("frozen_policy")
    relation_schema = near.get("relation_schema")
    if not all(isinstance(item, dict) for item in (census, policy, relation_schema)):
        raise ValueError("missing frozen near-clone policy/census/schema")
    threshold = policy["threshold"]
    threshold_milli = round(threshold * 1000)
    upstream = near.get("inputs", {}).get("upstream_g1", {})
    if (
        upstream.get("artifact") != g1_artifact
        or upstream.get("relation_schema") != g1.get("relation_schema")
        or upstream.get("inputs") != g1.get("inputs")
        or upstream.get("components_sha256") != sha256_file(
            g1_dir / "family_components_pre_near_clone.jsonl"
        )
    ):
        raise ValueError("near-clone/G1 semantic identity mismatch")

    metadata: dict[str, tuple[str, list[int], list[str | None]]] = {}
    seeds: list[list[str]] = []
    component_ids: set[str] = set()
    for row in iter_jsonl(g1_dir / "family_components_pre_near_clone.jsonl"):
        members = row["member_ids"]
        cid = row["family_component_id"]
        labels, splits = row["labels"], row["splits"]
        if (
            not isinstance(cid, str) or not cid or cid in component_ids
            or not members or members != sorted(set(members))
            or row.get("size") != len(members)
            or not isinstance(labels, list)
            or labels != sorted(set(labels))
            or any(type(label) is not int or label not in (0, 1) for label in labels)
            or not isinstance(splits, list)
            or splits != sorted(set(splits), key=str)
        ):
            raise ValueError("invalid G1 component diagnostics")
        component_ids.add(cid)
        for sid in members:
            if sid in metadata:
                raise ValueError("duplicate G1 sample")
            metadata[sid] = cid, labels, splits
        seeds.append(members)
    closed_ids = set(metadata)
    if (
        len(closed_ids)
        != g1.get("scope", {}).get("closed_world_qualified_samples")
        or len(closed_ids) != near["inputs"]["closed_world_qualified_samples"]
        or len(seeds) != g1.get("families_pre_near_clone", {}).get("components")
    ):
        raise ValueError("G1 closed-world coverage/census mismatch")

    edges: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    bridges = 0
    for row in iter_jsonl(near_clone_dir / "near_clone_edges.jsonl"):
        first, second = row["a"], row["b"]
        pair = (first, second)
        shared, union = row["shared_shingles"], row["union_shingles"]
        if (
            first not in closed_ids or second not in closed_ids
            or first >= second or pair in seen
        ):
            raise ValueError("duplicate near-clone edge or noncanonical/out-of-universe member")
        seen.add(pair)
        if (
            type(shared) is not int or type(union) is not int
            or union <= 0 or shared < 0 or shared > union
            or shared * 1000 < threshold_milli * union
            or not isinstance(row.get("exact_jaccard"), (int, float))
            or abs(row["exact_jaccard"] - shared / union) > 1e-12
            or row.get("threshold") != threshold
            or row.get("shingle_size") != policy["shingle_size"]
            or row.get("relation") != relation_schema.get("name")
            or row.get("relation_schema_version") != relation_schema.get("version")
        ):
            raise ValueError(f"near-clone threshold/score mismatch: {pair}")
        bridge = metadata[first][0] != metadata[second][0]
        if row.get("same_g1_family") is not (not bridge):
            raise ValueError(f"near-clone G1 membership mismatch: {pair}")
        bridges += bridge
        edges.append(pair)
    if (
        len(edges) != near.get("counts", {}).get("near_clone_edges")
        or bridges != near.get("counts", {}).get("g1_bridging_edges")
    ):
        raise ValueError("frozen near-clone edge census mismatch")

    groups = family_core.merge_family_components(closed_ids, seeds, edges)
    components: list[dict[str, Any]] = []
    memberships: list[dict[str, Any]] = []
    cross_components: list[dict[str, Any]] = []
    for members in groups:
        cid = family_core.stable_family_component_id(component_namespace, members)
        g1_ids = sorted({metadata[sid][0] for sid in members})
        labels = sorted({label for sid in members for label in metadata[sid][1]})
        splits = sorted(
            {split for sid in members for split in metadata[sid][2]},
            key=str,
        )
        cross_split = len(splits) > 1
        row = {
            "family_component_id": cid,
            "size": len(members),
            "member_ids": members,
            "g1_component_count": len(g1_ids),
            "g1_component_ids": g1_ids,
            "splits": splits,
            "labels": labels,
            "cross_split": cross_split,
            "mixed_label": len(labels) > 1,
            "near_clone_applied": True,
        }
        components.append(row)
        if cross_split:
            cross_components.append(row)
        for sid in members:
            memberships.append({
                "sample_id": sid,
                "family_component_id": cid,
                "family_size": len(members),
                "family_splits": splits,
                "family_labels": labels,
                "cross_split_function_family": cross_split,
                "g1_family_component_id": metadata[sid][0],
            })
    memberships.sort(key=lambda row: row["sample_id"])
    cross_components.sort(key=lambda row: (-row["size"], row["family_component_id"]))
    statistics = family_core.family_component_census(components)
    for key in (
        "components", "multi_sample_components",
        "samples_in_multi_sample_components", "max_component_size",
        "cross_split_components", "samples_in_cross_split_components",
        "mixed_label_components", "samples_in_mixed_label_components",
        "component_size_distribution",
    ):
        if statistics[key] != census.get(key):
            raise ValueError(f"final family census mismatch for {key}")
    if sum(row["size"] for row in components) != len(closed_ids):
        raise ValueError("G2 closed-world sample coverage mismatch")

    inputs = {
        "g1": {
            **g1_identity,
            "family_components_sha256": sha256_file(
                g1_dir / "family_components_pre_near_clone.jsonl"
            ),
        },
        "near_clone": {
            **near_identity,
            "near_clone_edges_sha256": sha256_file(
                near_clone_dir / "near_clone_edges.jsonl"
            ),
        },
    }
    with cpu_core.staged_resource_artifact(
        output_dir, prefix=f".{artifact['name']}-"
    ) as stage:
        outputs = {}
        for filename, rows in zip(
            OUTPUT_FILES, (components, memberships, cross_components), strict=True
        ):
            count, digest = write_jsonl(stage / filename, rows)
            outputs[filename] = {"rows": count, "sha256": digest}
        summary = {
            "schema_version": 2,
            "artifact": artifact,
            "family_schema": family_schema,
            "scope": {
                "closed_world_qualified_samples": len(closed_ids),
                "relation_construction_label_blind": True,
                "labels_and_split_metadata_read_after_components": True,
                "near_clone_applied": True,
                "soft_family_members_never_collapsed_or_aliased": True,
                "split_assignment_frozen": False,
            },
            "relation_sources": [
                "pre_near_clone_G1_components",
                "frozen_near_clone_token_shingle/v1",
            ],
            "near_clone_policy": policy,
            "near_clone_edges": len(edges),
            "near_clone_g1_bridging_edges": bridges,
            "final_family_census": statistics,
            "inputs": inputs,
            "outputs": outputs,
        }
        provenance = {
            "artifact": artifact,
            "inputs": inputs,
            "producer_sources": {
                "producer_sha256": sha256_file(producer_path),
                "final_families_core_sha256": sha256_file(Path(__file__)),
            },
        }
        atomic_write_bytes(stage / "summary.json", pretty_json_bytes(summary))
        atomic_write_bytes(stage / "provenance.json", pretty_json_bytes(provenance))
        atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes({
            "artifact": artifact,
            "summary_sha256": sha256_file(stage / "summary.json"),
            "provenance_sha256": sha256_file(stage / "provenance.json"),
            "outputs": {
                filename: entry["sha256"] for filename, entry in outputs.items()
            },
        }))
        validate_completed_artifact(stage, artifact)
