from __future__ import annotations

"""Dataset-neutral hard equivalence relation primitives."""

import hashlib
from dataclasses import dataclass
from collections.abc import Callable
import json
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from pipeline.artifact_io import (
    atomic_write_bytes,
    iter_jsonl,
    pretty_json_bytes,
    sha256_file,
    write_jsonl,
)
from pipeline.dedup import common_resource_policy_core as cap_core
from pipeline.dedup import cpu_tensor_resource_core as cpu
from pipeline.dedup import dedup_primitives, source_normalization
from pipeline.dedup.dedup_primitives import UnionFind as _UnionFind, chunk_byte_tasks
from pipeline.dedup.source_normalization import NORMALIZATION_POLICY, conservative_source_key


def _raw_code_sha256(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def _groups_by(
    samples: dict[str, dict[str, Any]],
    field: str,
) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = defaultdict(list)
    for sample_id, row in samples.items():
        value = row.get(field)
        if not isinstance(value, str) or not value:
            raise ValueError(f"{sample_id}: missing relation key {field}")
        groups[value].append(sample_id)
    for members in groups.values():
        members.sort()
    return dict(groups)


def _relation_stats(
    groups: dict[str, list[str]],
    samples: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    sizes = Counter(len(members) for members in groups.values())
    duplicates = [members for members in groups.values() if len(members) > 1]
    mixed = [
        members
        for members in duplicates
        if len({samples[sample_id]["label"] for sample_id in members}) > 1
    ]
    cross = [
        members
        for members in duplicates
        if len({samples[sample_id]["orig_split"] for sample_id in members}) > 1
    ]
    duplicate_members = {sample_id for members in duplicates for sample_id in members}
    split_breakdown = Counter(
        samples[sample_id]["orig_split"] for sample_id in duplicate_members
    )
    label_breakdown = Counter(
        str(samples[sample_id]["label"]) for sample_id in duplicate_members
    )
    return {
        "unique_keys": len(groups),
        "singleton_keys": sizes[1],
        "duplicate_groups": len(duplicates),
        "samples_in_duplicate_groups": len(duplicate_members),
        "redundant_samples_if_one_rep_per_group": sum(
            len(members) - 1 for members in duplicates
        ),
        "max_group_size": max(sizes) if sizes else 0,
        "group_size_distribution": {
            str(size): count for size, count in sorted(sizes.items())
        },
        "mixed_label_duplicate_groups": len(mixed),
        "samples_in_mixed_label_duplicate_groups": sum(
            len(members) for members in mixed
        ),
        "cross_split_duplicate_groups": len(cross),
        "samples_in_cross_split_duplicate_groups": sum(
            len(members) for members in cross
        ),
        "duplicate_member_split_breakdown": dict(sorted(split_breakdown.items())),
        "duplicate_member_label_breakdown": dict(sorted(label_breakdown.items())),
    }


def _relation_rows(
    relation: str,
    groups: dict[str, list[str]],
    samples: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for key, members in groups.items():
        if len(members) < 2:
            continue
        rows.append(
            {
                "relation": relation,
                "key": key,
                "size": len(members),
                "member_ids": members,
                "labels": sorted(
                    {samples[sample_id]["label"] for sample_id in members}
                ),
                "splits": sorted(
                    {samples[sample_id]["orig_split"] for sample_id in members}
                ),
            }
        )
    rows.sort(key=lambda row: (-row["size"], row["key"]))
    return rows


REPRESENTATIVE_FIELDS = (
    "repository_context",
    "source_revision_id",
    "repository_path",
    "target_file_id",
    "project",
    "commit_id",
)


def _provenance_score(row: dict[str, Any]) -> int:
    return sum(
        isinstance(row.get(field), str) and bool(row.get(field))
        for field in REPRESENTATIVE_FIELDS
    )


# One initializer per process; worker tasks contain byte ranges, not full
# qualified maps, so multiprocessing does not retransmit the J4 census.
_QUALIFIED_META: dict[str, tuple[int | None, str | None]] | None = None
_CANONICAL_LABELS = False


def _init_canonical_worker(
    qualified_meta: dict[str, tuple[int | None, str | None]],
    canonical_labels: bool,
) -> None:
    global _QUALIFIED_META, _CANONICAL_LABELS
    _QUALIFIED_META = qualified_meta
    _CANONICAL_LABELS = canonical_labels


def _canonical_chunk(
    task: tuple[str, int, int],
) -> list[dict[str, Any]]:
    if _QUALIFIED_META is None:
        raise RuntimeError("canonical worker is not initialized")
    filename, start, end = task
    path = Path(filename)
    rows: list[dict[str, Any]] = []
    with path.open("rb") as handle:
        if start:
            handle.seek(start - 1)
            if handle.read(1) != b"\n":
                handle.readline()
        else:
            handle.seek(0)

        while True:
            line_start = handle.tell()
            if line_start >= end:
                break
            raw_line = handle.readline()
            if not raw_line:
                break
            try:
                row = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"{path}: invalid JSON near byte {line_start}"
                ) from exc
            if not isinstance(row, dict):
                error = (
                    TypeError if _CANONICAL_LABELS else ValueError
                )
                raise error(f"{path}: expected object near byte {line_start}")
            sample_id = row.get("id")
            if not isinstance(sample_id, str):
                error = (
                    TypeError if _CANONICAL_LABELS else ValueError
                )
                raise error(f"{path}: row lacks canonical id")
            expected = _QUALIFIED_META.get(sample_id)
            if expected is None:
                continue
            label, split = expected
            canonical_label = row.get("label")
            if _CANONICAL_LABELS:
                # DiverseVul J4 labels may be unknown. Canonical labels must
                # be strictly 0/1 and become authoritative for dedup.
                if type(canonical_label) is not int or canonical_label not in (0, 1):
                    raise ValueError(f"{sample_id}: invalid canonical label")
                mismatch = (
                    (label is not None and canonical_label != label)
                    or row.get("orig_split") != split
                )
            else:
                # PrimeVul J4 already provides the authoritative label/split.
                mismatch = (
                    canonical_label != label or row.get("orig_split") != split
                )
            if mismatch:
                raise ValueError(
                    f"{sample_id}: canonical/effective label or split mismatch"
                )
            code = row.get("code")
            if not isinstance(code, str):
                raise TypeError(f"{sample_id}: canonical code is not a string")
            normalized_sha, token_count = conservative_source_key(code)
            record: dict[str, Any] = {"sample_id": sample_id}
            if _CANONICAL_LABELS:
                record["label"] = canonical_label
                record["orig_split"] = row.get("orig_split")
            record.update({
                "raw_code_sha256": _raw_code_sha256(code),
                "normalized_code_sha256": normalized_sha,
                "normalized_token_count": token_count,
                "project": row.get("project"),
                "commit_id": row.get("commit_id"),
            })
            rows.append(record)
    return rows


def scan_canonical_qualified(
    paths: list[Path],
    qualified_meta: dict[str, tuple[int | None, str | None]],
    workers: int,
    *,
    canonical_labels: bool,
) -> list[dict[str, Any]]:
    """Read canonical byte ranges once using the dataset's label authority.

    A strict canonical 0/1 label is required only when canonical_labels=True.
    Preserve source-file and range order for stable duplicate detection.
    """
    if workers < 1:
        raise ValueError("workers must be >= 1")
    tasks = chunk_byte_tasks(paths, workers)
    rows: list[dict[str, Any]] = []
    if workers == 1:
        _init_canonical_worker(qualified_meta, canonical_labels)
        for task in tasks:
            rows.extend(_canonical_chunk(task))
    else:
        with ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_canonical_worker,
            initargs=(qualified_meta, canonical_labels),
        ) as executor:
            for part in executor.map(_canonical_chunk, tasks, chunksize=1):
                rows.extend(part)
    return rows


@dataclass
class HardRelationRows:
    sample_rows: list[dict[str, Any]]
    relation_groups: dict[str, dict[str, list[str]]]
    component_rows: list[dict[str, Any]]
    alias_rows: list[dict[str, Any]]
    conflict_rows: list[dict[str, Any]]
    cross_split_rows: list[dict[str, Any]]
    exclusion_rows: list[dict[str, Any]]
    component_groups: dict[str, list[str]]


def stable_hard_component_id(namespace: str, members: list[str]) -> str:
    payload = (namespace + "\n" + "\n".join(members) + "\n").encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def merge_canonical_samples(
    samples: dict[str, dict[str, Any]],
    canonical_rows: list[dict[str, Any]],
) -> None:
    seen: set[str] = set()
    for row in canonical_rows:
        sample_id = row["sample_id"]
        if sample_id in seen:
            raise ValueError(f"duplicate canonical qualified sample: {sample_id}")
        seen.add(sample_id)
        samples[sample_id].update(row)
    if seen != set(samples):
        raise ValueError(
            f"canonical qualified coverage mismatch: missing={len(set(samples)-seen)} "
            f"extra={len(seen-set(samples))}"
        )



def build_hard_relations(
    samples: dict[str, dict[str, Any]],
    *,
    component_namespace: str,
    cross_split_reason: str,
) -> HardRelationRows:
    """Construct exact relation components and diagnostics after resource cap."""
    raw_groups = _groups_by(samples, "raw_code_sha256")
    normalized_groups = _groups_by(samples, "normalized_code_sha256")
    graph_groups = _groups_by(samples, "graph_hash_v2")
    relation_groups = {
        "raw_exact": raw_groups,
        "normalized_code_exact": normalized_groups,
        "statement_graph_exact_v2": graph_groups,
    }

    union = _UnionFind(sorted(samples))
    for groups in relation_groups.values():
        for members in groups.values():
            if len(members) < 2:
                continue
            anchor = members[0]
            for member in members[1:]:
                union.union(anchor, member)

    components_by_root: dict[str, list[str]] = defaultdict(list)
    for sample_id in sorted(samples):
        components_by_root[union.find(sample_id)].append(sample_id)
    for members in components_by_root.values():
        members.sort()

    component_relations: dict[str, set[str]] = defaultdict(set)
    for relation, groups in relation_groups.items():
        for members in groups.values():
            if len(members) > 1:
                component_relations[union.find(members[0])].add(relation)

    component_rows: list[dict[str, Any]] = []
    component_by_sample: dict[str, dict[str, Any]] = {}
    alias_rows: list[dict[str, Any]] = []
    conflict_rows: list[dict[str, Any]] = []
    cross_split_rows: list[dict[str, Any]] = []
    exclusion_rows: list[dict[str, Any]] = []

    for members in components_by_root.values():
        component_id = stable_hard_component_id(component_namespace, members)
        labels = sorted({samples[sample_id]["label"] for sample_id in members})
        splits = sorted(
            {samples[sample_id]["orig_split"] for sample_id in members}
        )
        mixed_label = len(labels) > 1
        cross_split = len(splits) > 1
        representative: str | None = None
        representative_score: int | None = None
        if not mixed_label:
            ranked = sorted(
                members,
                key=lambda sample_id: (
                    -_provenance_score(samples[sample_id]),
                    sample_id.encode("utf-8"),
                ),
            )
            representative = ranked[0]
            representative_score = _provenance_score(samples[representative])

        reasons: list[str] = []
        if mixed_label:
            reasons.append("conflicting_label_hard_equivalence")
        if cross_split:
            reasons.append(cross_split_reason)

        root = union.find(members[0])
        row = {
            "component_id": component_id,
            "size": len(members),
            "member_ids": members,
            "relation_types": sorted(component_relations.get(root, set())),
            "labels": labels,
            "splits": splits,
            "mixed_label": mixed_label,
            "cross_split": cross_split,
            "representative_sample_id": representative,
            "representative_provenance_score": representative_score,
            "clean_exclusion_reasons_post_cap": reasons,
        }
        component_rows.append(row)
        for sample_id in members:
            component_by_sample[sample_id] = row

        if len(members) > 1 and not mixed_label:
            assert representative is not None
            for sample_id in members:
                if sample_id == representative:
                    continue
                alias_rows.append(
                    {
                        "alias_sample_id": sample_id,
                        "representative_sample_id": representative,
                        "component_id": component_id,
                        "relation_types": row["relation_types"],
                        "reason_code": "same_label_hard_equivalence",
                    }
                )
        if len(members) > 1 and mixed_label:
            conflict_rows.append(row)
        if len(members) > 1 and cross_split:
            cross_split_rows.append(row)
        if len(members) > 1 and reasons:
            exclusion_rows.append(
                {
                    "component_id": component_id,
                    "member_ids": members,
                    "reason_codes": reasons,
                }
            )

    component_rows.sort(key=lambda row: row["member_ids"][0])
    alias_rows.sort(key=lambda row: row["alias_sample_id"])
    conflict_rows.sort(key=lambda row: (-row["size"], row["component_id"]))
    cross_split_rows.sort(key=lambda row: (-row["size"], row["component_id"]))
    exclusion_rows.sort(key=lambda row: row["component_id"])

    sample_rows: list[dict[str, Any]] = []
    for sample_id in sorted(samples):
        row = samples[sample_id]
        component = component_by_sample[sample_id]
        sample_rows.append(
            {
                "sample_id": sample_id,
                "label": row["label"],
                "orig_split": row["orig_split"],
                "project": row.get("project"),
                "commit_id": row.get("commit_id"),
                "repository_context": row.get("repository_context"),
                "source_revision_id": row.get("source_revision_id"),
                "repository_path": row.get("repository_path"),
                "raw_code_sha256": row["raw_code_sha256"],
                "normalized_code_policy": NORMALIZATION_POLICY,
                "normalized_code_sha256": row["normalized_code_sha256"],
                "normalized_token_count": row["normalized_token_count"],
                "statement_graph_hash_v1_schema_version": row[
                    "graph_hash_v1_schema_version"
                ],
                "statement_graph_hash_v1_sha256": row["graph_hash_v1"],
                "statement_graph_hash_v2_schema_version": row[
                    "graph_hash_v2_schema_version"
                ],
                "statement_graph_hash_v2_sha256": row["graph_hash_v2"],
                "hard_equivalence_component_id": component["component_id"],
                "hard_equivalence_representative_sample_id": component[
                    "representative_sample_id"
                ],
                "hard_equivalence_relation_types": component["relation_types"],
                "mixed_label_hard_equivalence": component["mixed_label"],
                "cross_split_hard_equivalence": component["cross_split"],
                "clean_exclusion_reasons_post_cap": component[
                    "clean_exclusion_reasons_post_cap"
                ],
            }
        )

    component_groups = {
        row["component_id"]: row["member_ids"] for row in component_rows
    }
    return HardRelationRows(
        sample_rows=sample_rows,
        relation_groups=relation_groups,
        component_rows=component_rows,
        alias_rows=alias_rows,
        conflict_rows=conflict_rows,
        cross_split_rows=cross_split_rows,
        exclusion_rows=exclusion_rows,
        component_groups=component_groups,
    )


def write_hard_payloads(
    output_dir: Path,
    rows: HardRelationRows,
    samples: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Emit the same ten semantic JSONLs in their historic order."""
    outputs: dict[str, dict[str, Any]] = {}

    def emit(name: str, records: list[dict[str, Any]]) -> None:
        count, digest = write_jsonl(output_dir / name, records)
        outputs[name] = {"rows": count, "sha256": digest}

    emit("sample_keys.jsonl", rows.sample_rows)
    for relation, groups in rows.relation_groups.items():
        emit(
            f"{relation}_duplicate_groups.jsonl",
            _relation_rows(relation, groups, samples),
        )
    emit("hard_equivalence_components.jsonl", rows.component_rows)
    emit(
        "hard_equivalence_duplicate_components.jsonl",
        [row for row in rows.component_rows if row["size"] > 1],
    )
    emit("same_label_aliases.jsonl", rows.alias_rows)
    emit("conflicting_label_components.jsonl", rows.conflict_rows)
    emit("cross_split_components.jsonl", rows.cross_split_rows)
    emit("post_cap_clean_exclusion_components.jsonl", rows.exclusion_rows)
    return outputs


_REQUIRED_GRAPH_ARTIFACT = {
    "name": "git_authoritative_statement_graphs_effective", "version": 10
}
_REQUIRED_QUALITY_POLICY = {"name": "statement_graph_quality", "version": 6}
_REQUIRED_GRAPH_HASH_V2_SCHEMA_VERSION = 2

def _validate_effective_artifact(
    root: Path,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], dict[str, str]]:
    results_path = root / "sample_results.jsonl"
    quality_path = root / "graph_quality.jsonl"
    summary_path = root / "summary.json"
    complete_path = root / "_COMPLETE.json"
    for path in (results_path, quality_path, summary_path, complete_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if summary.get("artifact") != _REQUIRED_GRAPH_ARTIFACT:
        raise ValueError("effective artifact version mismatch")
    if summary.get("quality_policy") != _REQUIRED_QUALITY_POLICY:
        raise ValueError("effective quality policy mismatch")

    rows_sha = sha256_file(results_path)
    quality_sha = sha256_file(quality_path)
    summary_sha = sha256_file(summary_path)
    if (
        summary.get("rows_sha256") != rows_sha
        or summary.get("quality_rows_sha256") != quality_sha
        or complete.get("rows_sha256") != rows_sha
        or complete.get("quality_rows_sha256") != quality_sha
        or complete.get("summary_sha256") != summary_sha
    ):
        raise ValueError("effective artifact completion/hash mismatch")

    qualified: dict[str, dict[str, Any]] = {}
    all_count = 0
    for row in iter_jsonl(results_path):
        all_count += 1
        if (
            row.get("quality_status") != "qualified"
            or row.get("terminal_status") != "graph_ready"
        ):
            continue
        sample_id = row.get("sample_id")
        if not isinstance(sample_id, str) or not sample_id:
            raise ValueError("qualified row lacks sample_id")
        if sample_id in qualified:
            raise ValueError(f"duplicate effective sample: {sample_id}")
        if (
            row.get("statement_graph_hash_v2_schema_version")
            != _REQUIRED_GRAPH_HASH_V2_SCHEMA_VERSION
        ):
            raise ValueError(f"{sample_id}: graph hash-v2 schema mismatch")
        graph_hash_v2 = row.get("statement_graph_hash_v2_sha256")
        graph_hash_v1 = row.get("statement_graph_hash_sha256")
        if not (
            isinstance(graph_hash_v2, str)
            and len(graph_hash_v2) == 64
            and isinstance(graph_hash_v1, str)
            and len(graph_hash_v1) == 64
        ):
            raise ValueError(f"{sample_id}: graph hash missing")
        qualified[sample_id] = {
            "sample_id": sample_id,
            "label": row.get("label"),
            "orig_split": row.get("orig_split"),
            "repository_context": row.get("repository_context"),
            "source_revision_id": row.get("source_revision_id"),
            "repository_path": row.get("repository_path"),
            "target_file_id": row.get("target_file_id"),
            "graph_hash_v1_schema_version": row.get(
                "statement_graph_hash_schema_version"
            ),
            "graph_hash_v1": graph_hash_v1,
            "graph_hash_v2_schema_version": row.get(
                "statement_graph_hash_v2_schema_version"
            ),
            "graph_hash_v2": graph_hash_v2,
        }

    expected_counts = summary.get("counts", {})
    if all_count != expected_counts.get("samples"):
        raise ValueError("effective sample count mismatch")
    if len(qualified) != expected_counts.get("quality_status_samples", {}).get(
        "qualified"
    ):
        raise ValueError("qualified sample count mismatch")

    hashes = {
        "sample_results_sha256": rows_sha,
        "graph_quality_sha256": quality_sha,
        "summary_sha256": summary_sha,
        "complete_sha256": sha256_file(complete_path),
    }
    return summary, qualified, hashes


# The hard relation algorithm above is independent of dataset envelopes.
# These helpers prepare the same closed universe and publish one current
# provenance/summary contract for both entrypoints.
HARD_SCHEMA_VERSION = 2
HARD_OUTPUT_FILES = (
    "sample_keys.jsonl",
    "raw_exact_duplicate_groups.jsonl",
    "normalized_code_exact_duplicate_groups.jsonl",
    "statement_graph_exact_v2_duplicate_groups.jsonl",
    "hard_equivalence_components.jsonl",
    "hard_equivalence_duplicate_components.jsonl",
    "same_label_aliases.jsonl",
    "conflicting_label_components.jsonl",
    "cross_split_components.jsonl",
    "post_cap_clean_exclusion_components.jsonl",
)
HARD_BEHAVIOR = {"name": "hard_equivalence", "version": 1}


@dataclass
class HardPrepared:
    effective_summary: dict[str, Any]
    samples: dict[str, dict[str, Any]]
    effective_hashes: dict[str, str]
    resource_identity: dict[str, Any]
    canonical_manifest: dict[str, Any]
    canonical_hashes: dict[str, str]
    relations: HardRelationRows


def prepare_hard_relations(
    *,
    effective_dir: Path,
    resource_policy_dir: Path,
    canonical_root: Path,
    expected_cap: dict[str, Any],
    canonical_loader: Callable[
        [Path], tuple[dict[str, Any], list[Path], dict[str, str]]
    ],
    canonical_labels: bool,
    component_namespace: str,
    cross_split_reason: str,
    workers: int,
) -> HardPrepared:
    """Use one strictly validated post-cap universe for both datasets."""
    if workers < 1:
        raise ValueError("workers must be >= 1")
    effective_summary, all_samples, effective_hashes = _validate_effective_artifact(
        effective_dir
    )
    capped_ids, resource_identity = cap_core.load_closed_resource_universe(
        resource_policy_dir,
        expected_artifact=expected_cap,
        effective_ids=set(all_samples),
    )
    samples = {
        sample_id: row for sample_id, row in all_samples.items()
        if sample_id in capped_ids
    }
    canonical_manifest, canonical_paths, canonical_hashes = canonical_loader(
        canonical_root
    )
    qualified_meta = {
        sample_id: (row["label"], row["orig_split"])
        for sample_id, row in samples.items()
    }
    canonical_rows = scan_canonical_qualified(
        canonical_paths, qualified_meta, workers, canonical_labels=canonical_labels
    )
    merge_canonical_samples(samples, canonical_rows)
    relations = build_hard_relations(
        samples,
        component_namespace=component_namespace,
        cross_split_reason=cross_split_reason,
    )
    return HardPrepared(
        effective_summary, samples, effective_hashes, resource_identity,
        canonical_manifest, canonical_hashes, relations,
    )


def hard_relation_summary(
    *,
    artifact: dict[str, Any],
    relation_schema: dict[str, Any],
    prepared: HardPrepared,
    inputs: dict[str, Any],
    outputs: dict[str, dict[str, Any]],
    emitted_reason: str,
) -> dict[str, Any]:
    """The common summary describes the actual shared representative ranking."""
    samples = prepared.samples
    relations = prepared.relations
    effective_qualified = prepared.effective_summary[
        "counts"
    ]["quality_status_samples"]["qualified"]
    conflict_rows = relations.conflict_rows
    cross_rows = relations.cross_split_rows
    exclusion_rows = relations.exclusion_rows
    return {
        "schema_version": HARD_SCHEMA_VERSION,
        "artifact": artifact,
        "relation_schema": relation_schema,
        "normalization_policy": NORMALIZATION_POLICY,
        "scope": {
            "qualified_samples": len(samples),
            "effective_j4_qualified_samples": effective_qualified,
            "cap_excluded_samples": effective_qualified - len(samples),
            "label_blind_relation_construction": True,
            "labels_read_only_after_component_construction": True,
            "active_hard_equivalence_relations": list(
                relations.relation_groups
            ),
            "emitted_exact": {
                "active": False,
                "reason": emitted_reason,
            },
            "near_clone_or_soft_family_grouping_applied": False,
            "common_resource_cap_applied": True,
            "clean_pool_frozen": False,
        },
        "representative_policy": {
            "same_label_only": True,
            "ordered_criteria": [
                "nonempty_provenance_field_count_desc",
                "sample_id_bytewise_utf8_asc",
            ],
            "provenance_fields": list(REPRESENTATIVE_FIELDS),
            "qualified_graph_quality": "statement_graph_quality/v6",
            "emitted_source_tier_active": False,
        },
        "inputs": inputs,
        "relations": {
            relation: _relation_stats(groups, samples)
            for relation, groups in relations.relation_groups.items()
        },
        "hard_equivalence_union": _relation_stats(
            relations.component_groups, samples
        ),
        "decisions": {
            "mixed_label_components": len(conflict_rows),
            "samples_in_mixed_label_components": sum(
                row["size"] for row in conflict_rows
            ),
            "cross_split_components": len(cross_rows),
            "samples_in_cross_split_components": sum(
                row["size"] for row in cross_rows
            ),
            "same_label_aliases": len(relations.alias_rows),
            "post_cap_clean_exclusion_components": len(exclusion_rows),
            "post_cap_clean_exclusion_samples": len({
                sample_id for row in exclusion_rows
                for sample_id in row["member_ids"]
            }),
        },
        "outputs": outputs,
        "behavior": HARD_BEHAVIOR,
    }


def hard_relation_provenance(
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
            "hard_core_sha256": sha256_file(Path(__file__)),
            "normalization_engine_sha256": sha256_file(
                Path(source_normalization.__file__)
            ),
            "cap_core_sha256": sha256_file(Path(cap_core.__file__)),
            "dedup_primitives_sha256": sha256_file(
                Path(dedup_primitives.__file__)
            ),
        },
    }


def verify_hard_artifact(
    output_dir: Path,
    *,
    artifact: dict[str, Any],
    relation_schema: dict[str, Any],
    expected_inputs: dict[str, Any],
) -> dict[str, Any]:
    """Fail-closed current-only hard artifact validator."""
    sp = output_dir / "summary.json"
    pp = output_dir / "provenance.json"
    cp = output_dir / "_COMPLETE.json"
    summary = json.loads(sp.read_text(encoding="utf-8"))
    provenance = json.loads(pp.read_text(encoding="utf-8"))
    complete = json.loads(cp.read_text(encoding="utf-8"))
    sources = provenance.get("producer_sources")
    expected_sources = {
        "builder_sha256", "hard_core_sha256",
        "normalization_engine_sha256", "cap_core_sha256",
        "dedup_primitives_sha256",
    }
    valid_sources = (
        isinstance(sources, dict)
        and set(sources) == expected_sources
        and all(
            isinstance(value, str)
            and len(value) == 64
            and all(c in "0123456789abcdef" for c in value)
            for value in sources.values()
        )
    )
    if (
        summary.get("artifact") != artifact
        or summary.get("schema_version") != HARD_SCHEMA_VERSION
        or summary.get("relation_schema") != relation_schema
        or summary.get("normalization_policy") != NORMALIZATION_POLICY
        or summary.get("behavior") != HARD_BEHAVIOR
        or summary.get("inputs") != expected_inputs
        or provenance.get("schema_version") != 1
        or provenance.get("artifact") != artifact
        or provenance.get("inputs") != expected_inputs
        or not valid_sources
        or complete.get("artifact") != artifact
        or complete.get("summary_sha256") != sha256_file(sp)
        or complete.get("provenance_sha256") != sha256_file(pp)
        or complete.get("qualified_samples")
        != summary.get("scope", {}).get("qualified_samples")
    ):
        raise ValueError("hard equivalence artifact contract/provenance mismatch")
    outputs = summary.get("outputs")
    if not isinstance(outputs, dict) or set(outputs) != set(HARD_OUTPUT_FILES):
        raise ValueError("hard equivalence output set mismatch")
    for filename in HARD_OUTPUT_FILES:
        record = outputs[filename]
        digest = sha256_file(output_dir / filename)
        if (
            not isinstance(record, dict)
            or record.get("sha256") != digest
            or complete.get("outputs", {}).get(filename) != digest
        ):
            raise ValueError(f"hard equivalence output checksum mismatch: {filename}")
    if (
        outputs["sample_keys.jsonl"]["rows"]
        != summary["scope"]["qualified_samples"]
        or outputs["hard_equivalence_components.jsonl"]["rows"]
        != summary["hard_equivalence_union"]["unique_keys"]
    ):
        raise ValueError("hard equivalence output census mismatch")
    return summary


def publish_hard_relations(
    *,
    prepared: HardPrepared,
    artifact: dict[str, Any],
    relation_schema: dict[str, Any],
    inputs: dict[str, Any],
    emitted_reason: str,
    output_dir: Path,
    producer_path: Path,
    temp_prefix: str,
) -> None:
    """Materialize, validate and atomically publish an immutable hard generation."""
    with cpu.staged_resource_artifact(
        output_dir, prefix=temp_prefix
    ) as stage:
        outputs = write_hard_payloads(
            stage, prepared.relations, prepared.samples
        )
        summary = hard_relation_summary(
            artifact=artifact,
            relation_schema=relation_schema,
            prepared=prepared,
            inputs=inputs,
            outputs=outputs,
            emitted_reason=emitted_reason,
        )
        provenance = hard_relation_provenance(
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
                "qualified_samples": len(prepared.samples),
                "summary_sha256": sha256_file(sp),
                "provenance_sha256": sha256_file(pp),
                "outputs": {
                    name: record["sha256"]
                    for name, record in sorted(outputs.items())
                },
            }),
        )
        verify_hard_artifact(
            stage,
            artifact=artifact,
            relation_schema=relation_schema,
            expected_inputs=inputs,
        )
