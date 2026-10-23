from __future__ import annotations

"""Shared label-blind family connectivity and census primitives."""

import hashlib
import json
from dataclasses import dataclass
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from pipeline.artifact_io import (
    atomic_write_bytes,
    compact_json_bytes,
    iter_jsonl,
    pretty_json_bytes,
    sha256_file,
    write_jsonl,
)
from pipeline.dedup import (
    common_resource_policy_core as cap_core,
    cpu_tensor_resource_core as cpu,
    dedup_primitives,
    hard_equivalence_core as hard_core,
)
from pipeline.dedup.dedup_primitives import UnionFind



def repository_method_lineage_key(row: dict[str, Any]) -> str:
    """Hash the label-blind repository/path/method identity (schema v1)."""
    method = row.get("method")
    if not isinstance(method, dict):
        raise TypeError(f"{row.get('sample_id')}: missing method")
    values = {
        "repository_context": row.get("repository_context"),
        "repository_path": row.get("repository_path"),
        "method_full_name": method.get("full_name"),
    }
    for key, value in values.items():
        if not isinstance(value, str) or not value:
            raise ValueError(f"{row.get('sample_id')}: missing {key}")
    payload = {
        "relation": "same_repository_path_method_lineage",
        "relation_schema_version": 1,
        **values,
    }
    return hashlib.sha256(compact_json_bytes(payload)).hexdigest()


def stable_family_component_id(namespace: str, members: list[str]) -> str:
    """Versioned sorted-member identity"""
    if not namespace or not members or members != sorted(set(members)):
        raise ValueError("invalid family identity namespace/members")
    payload = (namespace + "\n" + "\n".join(members) + "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def merge_family_components(
    sample_ids: set[str],
    seed_components: Iterable[list[str]],
    edges: Iterable[tuple[str, str]],
) -> list[list[str]]:
    """Merge frozen seed components with soft relation edges, label-blind."""
    union = UnionFind(sorted(sample_ids))
    covered: set[str] = set()
    for members in seed_components:
        if not members or members != sorted(set(members)):
            raise ValueError("invalid seed component membership/order")
        if any(
            sample_id not in sample_ids or sample_id in covered for sample_id in members
        ):
            raise ValueError("overlapping/out-of-universe seed component")
        covered.update(members)
        for member in members[1:]:
            union.union(members[0], member)
    if covered != sample_ids:
        raise ValueError("seed components do not cover closed-world universe")
    for first, second in edges:
        if first not in sample_ids or second not in sample_ids or first >= second:
            raise ValueError("noncanonical or out-of-universe relation edge")
        union.union(first, second)

    groups: dict[str, list[str]] = defaultdict(list)
    for sample_id in sorted(sample_ids):
        groups[union.find(sample_id)].append(sample_id)
    return sorted(groups.values(), key=lambda members: members[0])


def family_component_census(rows: list[dict[str, Any]]) -> dict[str, Any]:
    sizes = Counter(row["size"] for row in rows)
    multi = [row for row in rows if row["size"] > 1]
    cross = [row for row in multi if row["cross_split"]]
    mixed = [row for row in multi if row["mixed_label"]]
    return {
        "components": len(rows),
        "singleton_components": sizes[1],
        "multi_sample_components": len(multi),
        "samples_in_multi_sample_components": sum(row["size"] for row in multi),
        "max_component_size": max(sizes) if sizes else 0,
        "component_size_distribution": {
            str(size): count for size, count in sorted(sizes.items())
        },
        "cross_split_components": len(cross),
        "samples_in_cross_split_components": sum(row["size"] for row in cross),
        "mixed_label_components": len(mixed),
        "samples_in_mixed_label_components": sum(row["size"] for row in mixed),
    }


def lineage_groups_for_samples(
    samples: dict[str, dict[str, Any]],
) -> dict[str, list[str]]:
    """Order lineage members deterministically without using labels."""
    groups: dict[str, list[str]] = defaultdict(list)
    for sample_id, row in samples.items():
        groups[row["lineage_key"]].append(sample_id)
    for members in groups.values():
        members.sort()
    return dict(groups)


def lineage_star_edges(
    lineage_groups: dict[str, list[str]],
) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []
    for key, members in lineage_groups.items():
        if len(members) < 2:
            continue
        for member in members[1:]:
            edges.append({
                "a": members[0],
                "b": member,
                "relation": "same_repository_path_method_lineage",
                "relation_schema_version": 1,
                "relation_key_sha256": key,
            })
    edges.sort(key=lambda row: (row["a"], row["b"], row["relation_key_sha256"]))
    return edges


@dataclass
class FamilyMemberships:
    components: list[dict[str, Any]]
    membership: list[dict[str, Any]]
    cross_split: list[dict[str, Any]]
    hard_multi: set[str]
    lineage_multi: set[str]
    official_pair_members: set[str]


def build_family_memberships(
    samples: dict[str, dict[str, Any]],
    hard_components: list[list[str]],
    lineage_groups: dict[str, list[str]],
    *,
    component_namespace: str,
    official_pair_edges: list[dict[str, Any]] | None = None,
    split_none_first: bool = False,
    pair_relation_name: str = "official_vulnerable_patched_pair",
) -> FamilyMemberships:
    """Merge label-blind relations first; inspect labels only after connectivity."""
    if pair_relation_name not in (
        "official_vulnerable_patched_pair", "candidate_before_after_pair"
    ):
        raise ValueError("unknown G1 pair relation")
    union = UnionFind(sorted(samples))
    hard_multi: set[str] = set()
    for members in hard_components:
        if len(members) > 1:
            hard_multi.update(members)
            for member in members[1:]:
                union.union(members[0], member)

    lineage_multi: set[str] = set()
    for members in lineage_groups.values():
        if len(members) > 1:
            lineage_multi.update(members)
            for member in members[1:]:
                union.union(members[0], member)

    official_members: set[str] = set()
    for edge in official_pair_edges or ():
        official_members.add(edge["a"])
        official_members.add(edge["b"])
        union.union(edge["a"], edge["b"])

    grouped: dict[str, list[str]] = defaultdict(list)
    for sample_id in sorted(samples):
        grouped[union.find(sample_id)].append(sample_id)

    components: list[dict[str, Any]] = []
    membership: list[dict[str, Any]] = []
    cross_split: list[dict[str, Any]] = []
    for members in grouped.values():
        component_id = stable_family_component_id(component_namespace, members)
        split_values = {samples[sid]["orig_split"] for sid in members}
        splits = (
            sorted(split_values, key=lambda value: (value is not None, str(value)))
            if split_none_first else sorted(split_values)
        )
        labels = sorted({samples[sid]["label"] for sid in members})
        relation_types: set[str] = set()
        if any(sid in hard_multi for sid in members):
            relation_types.add("hard_equivalence_seed")
        if any(sid in lineage_multi for sid in members):
            relation_types.add("same_repository_path_method_lineage")
        if any(sid in official_members for sid in members):
            relation_types.add(pair_relation_name)

        family = {
            "family_component_id": component_id,
            "size": len(members),
            "member_ids": members,
            "relation_types": sorted(relation_types),
            "splits": splits,
            "labels": labels,
            "cross_split": len(splits) > 1,
            "mixed_label": len(labels) > 1,
            "near_clone_applied": False,
        }
        components.append(family)
        if family["cross_split"] and family["size"] > 1:
            cross_split.append(family)
        for sample_id in members:
            membership.append({
                "sample_id": sample_id,
                "family_component_id": component_id,
                "family_size": len(members),
                "family_splits": splits,
                "family_labels": labels,
                "cross_split_function_family_pre_near_clone": family[
                    "cross_split"
                ],
            })

    components.sort(key=lambda row: row["member_ids"][0])
    membership.sort(key=lambda row: row["sample_id"])
    cross_split.sort(key=lambda row: (-row["size"], row["family_component_id"]))
    return FamilyMemberships(
        components, membership, cross_split,
        hard_multi, lineage_multi, official_members,
    )


def validate_provenance_spans(samples: dict[str, dict[str, Any]]) -> None:
    """Fail if one exact revision/path/method identity has multiple spans."""
    spans: dict[
        tuple[str, str, str, str], set[tuple[int, int]]
    ] = defaultdict(set)
    for row in samples.values():
        identity = (
            row["repository_context"],
            row["source_revision_id"],
            row["repository_path"],
            row["method_full_name"],
        )
        spans[identity].add(
            (row["method_line_start"], row["method_line_end"])
        )
    if any(len(intervals) > 1 for intervals in spans.values()):
        raise ValueError(
            "same exact revision/path/full_name maps to multiple method spans"
        )


def load_family_effective(
    root: Path,
    *,
    expected_artifact: dict[str, Any],
    strict_line_bounds: bool,
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Validate J4 sample identities and bounds, without lineage ambiguity checks.

    Callers must validate provenance spans on their capped closed universe.
    """
    results_path = root / "sample_results.jsonl"
    summary_path = root / "summary.json"
    complete_path = root / "_COMPLETE.json"
    for path in (results_path, summary_path, complete_path):
        if not path.is_file():
            raise FileNotFoundError(path)
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if summary.get("artifact") != expected_artifact:
        raise ValueError("effective artifact identity mismatch")
    rows_sha = sha256_file(results_path)
    summary_sha = sha256_file(summary_path)
    if (
        summary.get("rows_sha256") != rows_sha
        or complete.get("rows_sha256") != rows_sha
        or complete.get("summary_sha256") != summary_sha
    ):
        raise ValueError("effective artifact completion/hash mismatch")

    samples: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(results_path):
        if (
            row.get("quality_status") != "qualified"
            or row.get("terminal_status") != "graph_ready"
        ):
            continue
        sample_id = row.get("sample_id")
        if not isinstance(sample_id, str) or not sample_id or sample_id in samples:
            raise ValueError("missing or duplicate qualified sample_id")
        method = row.get("method")
        if not isinstance(method, dict):
            raise TypeError(f"{sample_id}: missing method")
        identity = (
            row.get("repository_context"),
            row.get("source_revision_id"),
            row.get("repository_path"),
            method.get("full_name"),
        )
        if not all(isinstance(value, str) and value for value in identity):
            raise ValueError(f"{sample_id}: incomplete provenance identity")
        line_start = method.get("line_start")
        line_end = method.get("line_end")
        if (
            not isinstance(line_start, int)
            or not isinstance(line_end, int)
            or (strict_line_bounds and (line_start < 1 or line_end < line_start))
        ):
            raise ValueError(f"{sample_id}: invalid method span")
        samples[sample_id] = {
            "sample_id": sample_id,
            "label": row.get("label"),
            "orig_split": row.get("orig_split"),
            "repository_context": identity[0],
            "source_revision_id": identity[1],
            "repository_path": identity[2],
            "method_full_name": identity[3],
            "method_line_start": line_start,
            "method_line_end": line_end,
            "lineage_key": repository_method_lineage_key(row),
        }

    expected = (
        summary.get("counts", {})
        .get("quality_status_samples", {})
        .get("qualified")
    )
    if len(samples) != expected:
        raise ValueError("qualified sample count mismatch")
    return samples, {
        "sample_results_sha256": rows_sha,
        "summary_sha256": summary_sha,
        "complete_sha256": sha256_file(complete_path),
    }


def load_closed_hard_components(
    path: Path,
    closed_ids: set[str],
) -> list[list[str]]:
    """Validate that frozen hard components partition the exact post-cap universe."""
    components: list[list[str]] = []
    seen: set[str] = set()
    for row in iter_jsonl(path):
        members = row.get("member_ids")
        if (
            not isinstance(members, list)
            or not members
            or members != sorted(members)
        ):
            raise ValueError("invalid hard-equivalence component members")
        for sample_id in members:
            if sample_id not in closed_ids or sample_id in seen:
                raise ValueError(f"hard-equivalence coverage violation: {sample_id}")
            seen.add(sample_id)
        components.append(members)
    if seen != closed_ids:
        raise ValueError("hard-equivalence coverage mismatch")
    return components


def build_lineage_provenance_groups(
    samples: dict[str, dict[str, Any]],
    lineage_groups: dict[str, list[str]],
) -> list[dict[str, Any]]:
    """Create label-blind provenance evidence before dataset-specific enrichment."""
    rows: list[dict[str, Any]] = []
    for key, members in lineage_groups.items():
        if len(members) < 2:
            continue
        exemplar = samples[members[0]]
        rows.append({
            "relation": "same_repository_path_method_lineage",
            "relation_schema_version": 1,
            "relation_key_sha256": key,
            "size": len(members),
            "member_ids": members,
            "repository_context": exemplar["repository_context"],
            "repository_path": exemplar["repository_path"],
            "method_full_name": exemplar["method_full_name"],
            "distinct_source_revisions": len({
                samples[sid]["source_revision_id"] for sid in members
            }),
        })
    rows.sort(key=lambda row: (-row["size"], row["relation_key_sha256"]))
    return rows


def annotate_lineage_group_labels(
    provenance_groups: list[dict[str, Any]],
    samples: dict[str, dict[str, Any]],
    *,
    split_none_first: bool,
) -> None:
    """Audit label and split sets only once the dataset's labels are authoritative."""
    for group in provenance_groups:
        members = group["member_ids"]
        group["labels"] = sorted({samples[sid]["label"] for sid in members})
        splits = {samples[sid]["orig_split"] for sid in members}
        group["splits"] = (
            sorted(splits, key=lambda value: (value is not None, str(value)))
            if split_none_first
            else sorted(splits)
        )


def write_g1_payloads(
    output_dir: Path,
    *,
    provenance_groups: list[dict[str, Any]],
    provenance_edges: list[dict[str, Any]],
    official_pair_edges: list[dict[str, Any]],
    pair_completeness_rows: list[dict[str, Any]],
    family_rows: list[dict[str, Any]],
    membership_rows: list[dict[str, Any]],
    cross_split_rows: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Write the seven stable G1 payloads in historical file/row order."""
    rows_by_file = (
        ("provenance_groups.jsonl", provenance_groups),
        ("provenance_edges.jsonl", provenance_edges),
        ("official_pair_edges.jsonl", official_pair_edges),
        ("official_pair_completeness.jsonl", pair_completeness_rows),
        ("family_components_pre_near_clone.jsonl", family_rows),
        ("sample_family_membership_pre_near_clone.jsonl", membership_rows),
        ("cross_split_components_pre_near_clone.jsonl", cross_split_rows),
    )
    outputs: dict[str, dict[str, Any]] = {}
    for filename, rows in rows_by_file:
        count, digest = write_jsonl(output_dir / filename, rows)
        outputs[filename] = {"rows": count, "sha256": digest}
    return outputs

# Shared G1 workflow: dataset adapters contribute label authority and optional
# official pairs, never alternate component or publication algorithms.
G1_SCHEMA_VERSION = 2
G1_BEHAVIOR = {"name": "function_family_relations_g1", "version": 1}
G1_OUTPUT_FILES = (
    "provenance_groups.jsonl",
    "provenance_edges.jsonl",
    "official_pair_edges.jsonl",
    "official_pair_completeness.jsonl",
    "family_components_pre_near_clone.jsonl",
    "sample_family_membership_pre_near_clone.jsonl",
    "cross_split_components_pre_near_clone.jsonl",
)


@dataclass
class FamilyPrepared:
    samples: dict[str, dict[str, Any]]
    effective_hashes: dict[str, str]
    resource_identity: dict[str, Any]
    hard_identity: dict[str, Any]
    hard_components: list[list[str]]
    j4_qualified_count: int
    lineage_groups: dict[str, list[str]]
    provenance_groups: list[dict[str, Any]]
    provenance_edges: list[dict[str, Any]]


def prepare_family_relations(
    *,
    effective_dir: Path,
    resource_policy_dir: Path,
    hard_equivalence_dir: Path,
    expected_effective: dict[str, Any],
    expected_cap: dict[str, Any],
    expected_hard: dict[str, Any],
    hard_relation_schema: dict[str, Any],
    strict_line_bounds: bool,
) -> FamilyPrepared:
    """Verify cap, J4 and hard evidence for one identical retained ID universe."""
    samples, effective_hashes = load_family_effective(
        effective_dir,
        expected_artifact=expected_effective,
        strict_line_bounds=strict_line_bounds,
    )
    qualified = len(samples)
    kept, cap_identity = cap_core.load_closed_resource_universe(
        resource_policy_dir,
        expected_artifact=expected_cap,
        effective_ids=set(samples),
    )
    samples = {
        sample_id: row for sample_id, row in samples.items()
        if sample_id in kept
    }
    # This check is deliberately post-cap for both datasets.
    validate_provenance_spans(samples)
    closed_ids = set(samples)
    hard_path = hard_equivalence_dir / "hard_equivalence_components.jsonl"
    summary_path = hard_equivalence_dir / "summary.json"
    hard_summary = json.loads(summary_path.read_text(encoding="utf-8"))
    hard_inputs = hard_summary.get("inputs")
    if not isinstance(hard_inputs, dict):
        raise ValueError("G1 hard-equivalence inputs missing")
    hard_core.verify_hard_artifact(
        hard_equivalence_dir,
        artifact=expected_hard,
        relation_schema=hard_relation_schema,
        expected_inputs=hard_inputs,
    )
    hard_effective = hard_inputs.get("effective_hashes")
    if (
        hard_inputs.get("resource_policy") != cap_identity
        or not isinstance(hard_effective, dict)
        or any(
            hard_effective.get(key) != effective_hashes[key]
            for key in ("sample_results_sha256", "summary_sha256")
        )
        or hard_summary.get("scope", {}).get("qualified_samples") != len(samples)
    ):
        raise ValueError("G1 hard/J4/resource evidence mismatch")
    hard_components = load_closed_hard_components(hard_path, closed_ids)
    lineage_groups = lineage_groups_for_samples(samples)
    provenance_groups = build_lineage_provenance_groups(
        samples, lineage_groups
    )
    return FamilyPrepared(
        samples=samples,
        effective_hashes=effective_hashes,
        resource_identity=cap_identity,
        hard_identity={
            "artifact": hard_summary["artifact"],
            "relation_schema": hard_summary["relation_schema"],
            "effective_hashes": hard_effective,
            "resource_policy": cap_identity,
            "components_sha256": sha256_file(hard_path),
        },
        hard_components=hard_components,
        j4_qualified_count=qualified,
        lineage_groups=lineage_groups,
        provenance_groups=provenance_groups,
        provenance_edges=lineage_star_edges(lineage_groups),
    )


def compute_family_relations(
    prepared: FamilyPrepared,
    *,
    component_namespace: str,
    split_none_first: bool,
    official_pair_edges: list[dict[str, Any]],
    enrich_labels: Callable[[dict[str, dict[str, Any]]], None] | None = None,
    pair_relation_name: str = "official_vulnerable_patched_pair",
) -> FamilyMemberships:
    """Apply dataset label authority only after label-blind lineage discovery."""
    if enrich_labels is not None:
        enrich_labels(prepared.samples)
    annotate_lineage_group_labels(
        prepared.provenance_groups,
        prepared.samples,
        split_none_first=split_none_first,
    )
    return build_family_memberships(
        prepared.samples,
        prepared.hard_components,
        prepared.lineage_groups,
        component_namespace=component_namespace,
        official_pair_edges=official_pair_edges,
        split_none_first=split_none_first,
        pair_relation_name=pair_relation_name,
    )


def family_relation_summary(
    *,
    artifact: dict[str, Any],
    relation_schema: dict[str, Any],
    prepared: FamilyPrepared,
    families: FamilyMemberships,
    inputs: dict[str, Any],
    outputs: dict[str, dict[str, Any]],
    official_pairs: dict[str, Any] | None,
    pair_relation_name: str = "official_vulnerable_patched_pair",
) -> dict[str, Any]:
    groups = prepared.lineage_groups
    provenance_groups = prepared.provenance_groups
    multi_members = {
        sample_id
        for members in groups.values() if len(members) > 1
        for sample_id in members
    }
    sources = [
        "hard_equivalence_seed", "same_repository_path_method_lineage"
    ]
    if official_pairs is not None:
        sources.append(pair_relation_name)
    summary = {
        "schema_version": G1_SCHEMA_VERSION,
        "artifact": artifact,
        "relation_schema": relation_schema,
        "scope": {
            "closed_world_qualified_samples": len(prepared.samples),
            "effective_j4_qualified_samples": prepared.j4_qualified_count,
            "cap_excluded_samples": (
                prepared.j4_qualified_count - len(prepared.samples)
            ),
            "provenance_span_consistency_scope": "post_cap",
            "relation_construction_label_blind": True,
            "active_relation_sources": sources,
            "near_clone": {
                "active": False,
                "reason": "threshold/algorithm deferred to corpus audit step H",
            },
            "family_stage": "provenance_and_patch_pre_near_clone",
            "samples_outside_j4_v6_never_reintroduced": True,
            "common_resource_cap_applied": True,
            "soft_family_members_never_collapsed_or_aliased": True,
        },
        "provenance_lineage": {
            "identity_fields": [
                "repository_context", "repository_path", "method.full_name",
            ],
            "exact_revision_span_ambiguities": 0,
            "unique_lineage_keys": len(groups),
            "multi_sample_lineage_groups": len(provenance_groups),
            "samples_in_multi_sample_lineage_groups": len(multi_members),
            "provenance_edges": len(prepared.provenance_edges),
            "max_lineage_group_size": max(
                (len(members) for members in groups.values()), default=0
            ),
            "cross_split_lineage_groups": sum(
                len(row["splits"]) > 1 for row in provenance_groups
            ),
            "mixed_label_lineage_groups": sum(
                len(row["labels"]) > 1 for row in provenance_groups
            ),
        },
        "families_pre_near_clone": family_component_census(families.components),
        "inputs": inputs,
        "outputs": outputs,
        "behavior": G1_BEHAVIOR,
    }
    if official_pairs is not None:
        pair_key = (
            "candidate_pairs"
            if pair_relation_name == "candidate_before_after_pair"
            else "official_pairs"
        )
        summary[pair_key] = official_pairs
    return summary


def family_relation_provenance(
    *,
    artifact: dict[str, Any],
    inputs: dict[str, Any],
    producer_path: Path,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "artifact": artifact,
        "inputs": inputs,
        "producer_sources": {
            "builder_sha256": sha256_file(producer_path),
            "family_core_sha256": sha256_file(Path(__file__)),
            "cap_core_sha256": sha256_file(Path(cap_core.__file__)),
            "hard_core_sha256": sha256_file(Path(hard_core.__file__)),
            "dedup_primitives_sha256": sha256_file(
                Path(dedup_primitives.__file__)
            ),
        },
    }


def verify_g1_artifact(
    output_dir: Path,
    *,
    artifact: dict[str, Any],
    relation_schema: dict[str, Any],
    expected_inputs: dict[str, Any],
) -> dict[str, Any]:
    summary_path = output_dir / "summary.json"
    provenance_path = output_dir / "provenance.json"
    complete_path = output_dir / "_COMPLETE.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    sources = provenance.get("producer_sources")
    required_sources = {
        "builder_sha256", "family_core_sha256", "cap_core_sha256",
        "hard_core_sha256", "dedup_primitives_sha256",
    }
    if (
        summary.get("artifact") != artifact
        or summary.get("schema_version") != G1_SCHEMA_VERSION
        or summary.get("relation_schema") != relation_schema
        or summary.get("behavior") != G1_BEHAVIOR
        or summary.get("inputs") != expected_inputs
        or summary.get("scope", {}).get("provenance_span_consistency_scope")
        != "post_cap"
        or provenance.get("schema_version") != 1
        or provenance.get("artifact") != artifact
        or provenance.get("inputs") != expected_inputs
        or not isinstance(sources, dict)
        or set(sources) != required_sources
        or any(
            not isinstance(value, str)
            or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)
            for value in sources.values()
        )
        or complete.get("artifact") != artifact
        or complete.get("summary_sha256") != sha256_file(summary_path)
        or complete.get("provenance_sha256") != sha256_file(provenance_path)
        or complete.get("closed_world_qualified_samples")
        != summary.get("scope", {}).get("closed_world_qualified_samples")
    ):
        raise ValueError("G1 artifact contract/provenance mismatch")
    outputs = summary.get("outputs")
    if not isinstance(outputs, dict) or set(outputs) != set(G1_OUTPUT_FILES):
        raise ValueError("G1 output set mismatch")
    for filename in G1_OUTPUT_FILES:
        record = outputs[filename]
        digest = sha256_file(output_dir / filename)
        if (
            not isinstance(record, dict)
            or record.get("sha256") != digest
            or complete.get("outputs", {}).get(filename) != digest
        ):
            raise ValueError(f"G1 output checksum mismatch: {filename}")
    if (
        outputs["sample_family_membership_pre_near_clone.jsonl"]["rows"]
        != summary["scope"]["closed_world_qualified_samples"]
        or outputs["family_components_pre_near_clone.jsonl"]["rows"]
        != summary["families_pre_near_clone"]["components"]
        or outputs["official_pair_edges.jsonl"]["rows"]
        != (
            summary.get("candidate_pairs", summary.get("official_pairs", {}))
            .get("eligible_pair_edges", 0)
        )
    ):
        raise ValueError("G1 census mismatch")
    return summary


def publish_family_relations(
    *,
    prepared: FamilyPrepared,
    families: FamilyMemberships,
    artifact: dict[str, Any],
    relation_schema: dict[str, Any],
    inputs: dict[str, Any],
    official_pair_edges: list[dict[str, Any]],
    pair_completeness_rows: list[dict[str, Any]],
    official_pairs: dict[str, Any] | None,
    output_dir: Path,
    producer_path: Path,
    temp_prefix: str,
    pair_relation_name: str = "official_vulnerable_patched_pair",
    staged_validator: Callable[[Path, dict[str, Any]], None] | None = None,
) -> None:
    with cpu.staged_resource_artifact(
        output_dir, prefix=temp_prefix
    ) as stage:
        outputs = write_g1_payloads(
            stage,
            provenance_groups=prepared.provenance_groups,
            provenance_edges=prepared.provenance_edges,
            official_pair_edges=official_pair_edges,
            pair_completeness_rows=pair_completeness_rows,
            family_rows=families.components,
            membership_rows=families.membership,
            cross_split_rows=families.cross_split,
        )
        summary = family_relation_summary(
            artifact=artifact,
            relation_schema=relation_schema,
            prepared=prepared,
            families=families,
            inputs=inputs,
            outputs=outputs,
            official_pairs=official_pairs,
            pair_relation_name=pair_relation_name,
        )
        provenance = family_relation_provenance(
            artifact=artifact,
            inputs=inputs,
            producer_path=producer_path,
        )
        sp = stage / "summary.json"
        pp = stage / "provenance.json"
        atomic_write_bytes(sp, pretty_json_bytes(summary))
        atomic_write_bytes(pp, pretty_json_bytes(provenance))
        atomic_write_bytes(
            stage / "_COMPLETE.json",
            pretty_json_bytes({
                "artifact": artifact,
                "closed_world_qualified_samples": len(prepared.samples),
                "summary_sha256": sha256_file(sp),
                "provenance_sha256": sha256_file(pp),
                "outputs": {
                    name: record["sha256"]
                    for name, record in sorted(outputs.items())
                },
            }),
        )
        verified = verify_g1_artifact(
            stage,
            artifact=artifact,
            relation_schema=relation_schema,
            expected_inputs=inputs,
        )
        if staged_validator is not None:
            staged_validator(stage, verified)
