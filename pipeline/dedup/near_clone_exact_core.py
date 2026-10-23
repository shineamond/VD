from __future__ import annotations

"""Shared candidate generation, exact Jaccard and threshold audit.

Consumers supply their pair-index width. No dataset artifacts are written here.
"""

import base64
import heapq
import json
import math
import multiprocessing
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Callable

from pipeline.artifact_io import (
    atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
)
from pipeline.dedup import (
    cpu_tensor_resource_core as cpu_core,
    near_clone_signatures_core as signature_core,
)

from pipeline.dedup.dedup_primitives import UnionFind as _UnionFind
from pipeline.dedup.dedup_primitives import chunk_byte_tasks as _chunk_tasks
from pipeline.dedup.near_clone_signatures_core import _shingle_hashes
from pipeline.dedup.source_normalization import conservative_source_tokens

EXACT_POLICY = {
    "name": "token_shingle_exact_jaccard_audit",
    "version": 1,
    "shingle_size": 7,
    "candidate_shared_kmv_hashes_min": 1,
    "candidate_min_possible_jaccard": 0.70,
    "threshold_grid": [0.70, 0.75, 0.80, 0.85, 0.90, 0.925, 0.95, 0.975, 0.99],
}
_PAIR_BITS = 18
_PAIR_MASK = (1 << _PAIR_BITS) - 1
_WORKER_IDS: set[str] | None = None
_WORKER_PERSON: bytes | None = None
_SCORE_SETS: list[frozenset[int]] | None = None
_SCORE_IDS: list[str] | None = None


def _decode_kmv(value: str | None) -> tuple[int, ...]:
    if value is None:
        return ()
    raw = base64.b64decode(value)
    if len(raw) % 16:
        raise ValueError("invalid KMV signature")
    return tuple(
        int.from_bytes(raw[index : index + 16], "big")
        for index in range(0, len(raw), 16)
    )


def _candidate_pairs(
    counts: list[int],
    signatures: list[tuple[int, ...]],
    pair_bits: int,
) -> tuple[set[int], dict[str, Any]]:
    if len(counts) > (1 << pair_bits):
        raise ValueError("pair index width too small for corpus")
    buckets: dict[int, list[int]] = defaultdict(list)
    for index, signature in enumerate(signatures):
        for value in signature:
            buckets[value].append(index)
    pairs: set[int] = set()
    occurrences = 0
    ratio_filtered = 0
    max_bucket = 0
    collision_buckets = 0
    for members in buckets.values():
        size = len(members)
        max_bucket = max(max_bucket, size)
        if size < 2:
            continue
        collision_buckets += 1
        for left_pos in range(size - 1):
            left = members[left_pos]
            left_count = counts[left]
            for right_pos in range(left_pos + 1, size):
                right = members[right_pos]
                right_count = counts[right]
                occurrences += 1
                if min(left_count, right_count) * 10 < max(left_count, right_count) * 7:
                    ratio_filtered += 1
                    continue
                # Bucket member indices are appended in ascending sample-index
                # order, so left < right here by construction.
                pairs.add((left << pair_bits) | right)
    return pairs, {
        "unique_sketch_hash_buckets": len(buckets),
        "collision_sketch_hash_buckets": collision_buckets,
        "max_sketch_hash_bucket_size": max_bucket,
        "bucket_pair_occurrences": occurrences,
        "size_ratio_impossible_pairs_filtered_occurrences": ratio_filtered,
        "unique_candidate_pairs_after_ratio_filter": len(pairs),
    }


def _init_shingle_worker(sample_ids: set[str], person: bytes) -> None:
    global _WORKER_IDS, _WORKER_PERSON
    _WORKER_IDS = sample_ids
    _WORKER_PERSON = person


def _build_shingle_chunk(
    task: tuple[str, int, int],
) -> list[tuple[str, frozenset[int]]]:
    if _WORKER_IDS is None or _WORKER_PERSON is None:
        raise RuntimeError("shingle worker not initialized")
    filename, start, end = task
    path = Path(filename)
    rows: list[tuple[str, frozenset[int]]] = []
    with path.open("rb") as handle:
        if start:
            handle.seek(start - 1)
            if handle.read(1) != b"\n":
                handle.readline()
        else:
            handle.seek(0)
        while True:
            position = handle.tell()
            if position >= end:
                break
            raw = handle.readline()
            if not raw:
                break
            row = json.loads(raw)
            sample_id = row.get("id")
            if sample_id not in _WORKER_IDS:
                continue
            tokens = conservative_source_tokens(row["code"])
            rows.append(
                (
                    sample_id,
                    frozenset(
                        _shingle_hashes(
                            tokens,
                            EXACT_POLICY["shingle_size"],
                            _WORKER_PERSON,
                        )
                    ),
                )
            )
    return rows


def _build_shingle_sets(
    canonical_paths: list[Path],
    ids: list[str],
    workers: int,
    person: bytes,
) -> list[frozenset[int]]:
    id_set = set(ids)
    by_id: dict[str, frozenset[int]] = {}
    tasks = _chunk_tasks(canonical_paths, workers)
    if workers == 1:
        _init_shingle_worker(id_set, person)
        chunks = map(_build_shingle_chunk, tasks)
        executor = None
    else:
        executor = ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_shingle_worker,
            initargs=(id_set, person),
        )
        chunks = executor.map(_build_shingle_chunk, tasks, chunksize=1)
    try:
        for chunk in chunks:
            for sample_id, shingles in chunk:
                if sample_id in by_id:
                    raise ValueError(f"duplicate canonical sample: {sample_id}")
                by_id[sample_id] = shingles
    finally:
        if executor is not None:
            executor.shutdown()
    if set(by_id) != id_set:
        raise ValueError("canonical shingle coverage mismatch")
    return [by_id[sample_id] for sample_id in ids]


def _score_worker(
    pair_chunk: list[int],
) -> tuple[list[dict[str, Any]], Counter[str], list[dict[str, Any]]]:
    if _SCORE_SETS is None or _SCORE_IDS is None:
        raise RuntimeError("scoring globals not initialized")
    accepted: list[dict[str, Any]] = []
    hist: Counter[str] = Counter()
    below_heap: list[tuple[float, str, str, dict[str, Any]]] = []
    for encoded in pair_chunk:
        left = encoded >> _PAIR_BITS
        right = encoded & _PAIR_MASK
        left_set = _SCORE_SETS[left]
        right_set = _SCORE_SETS[right]
        intersection = len(left_set.intersection(right_set))
        union = len(left_set) + len(right_set) - intersection
        if union == 0:
            continue
        score = intersection / union
        bucket = min(19, int(score * 20))
        hist[f"{bucket * 5:02d}-{(bucket + 1) * 5:02d}"] += 1
        row = {
            "a": _SCORE_IDS[left],
            "b": _SCORE_IDS[right],
            "shared_shingles": intersection,
            "union_shingles": union,
            "exact_jaccard": score,
        }
        if intersection * 10 >= union * 7:
            accepted.append(row)
        else:
            item = (score, row["a"], row["b"], row)
            if len(below_heap) < 128:
                heapq.heappush(below_heap, item)
            elif item[:3] > below_heap[0][:3]:
                heapq.heapreplace(below_heap, item)
    below_top = [item[3] for item in below_heap]
    return accepted, hist, below_top


def _score_candidates(
    pairs: set[int],
    ids: list[str],
    shingle_sets: list[frozenset[int]],
    workers: int,
    pair_bits: int,
) -> tuple[list[dict[str, Any]], Counter[str], list[dict[str, Any]]]:
    global _SCORE_SETS, _SCORE_IDS, _PAIR_BITS, _PAIR_MASK
    _PAIR_BITS = pair_bits
    _PAIR_MASK = (1 << pair_bits) - 1
    _SCORE_SETS = shingle_sets
    _SCORE_IDS = ids
    ordered = sorted(pairs)
    if not ordered:
        return [], Counter(), []
    chunk_size = max(1, math.ceil(len(ordered) / max(1, workers * 4)))
    chunks = [
        ordered[index : index + chunk_size]
        for index in range(0, len(ordered), chunk_size)
    ]
    accepted: list[dict[str, Any]] = []
    hist: Counter[str] = Counter()
    below: list[dict[str, Any]] = []
    if workers == 1:
        results = map(_score_worker, chunks)
        executor = None
    else:
        executor = ProcessPoolExecutor(
            max_workers=workers,
            mp_context=multiprocessing.get_context("fork"),
        )
        results = executor.map(_score_worker, chunks, chunksize=1)
    try:
        for rows, local_hist, local_below in results:
            accepted.extend(rows)
            hist.update(local_hist)
            below.extend(local_below)
    finally:
        if executor is not None:
            executor.shutdown()
    accepted.sort(key=lambda row: (row["a"], row["b"]))
    below.sort(
        key=lambda row: (
            -row["exact_jaccard"],
            row["a"],
            row["b"],
        )
    )
    return accepted, hist, below[:256]


def _seed_union(ids: list[str], family_components: list[list[str]]) -> _UnionFind:
    union = _UnionFind(ids)
    for members in family_components:
        if len(members) < 2:
            continue
        anchor = members[0]
        for member in members[1:]:
            union.union(anchor, member)
    return union


def _component_stats(
    union: _UnionFind, ids: list[str], samples: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    groups: dict[str, list[str]] = defaultdict(list)
    for sample_id in ids:
        groups[union.find(sample_id)].append(sample_id)
    sizes = Counter(len(members) for members in groups.values())
    multi = [members for members in groups.values() if len(members) > 1]
    cross = [
        members
        for members in multi
        if len({samples[sample_id]["orig_split"] for sample_id in members}) > 1
    ]
    mixed = [
        members
        for members in multi
        if len({samples[sample_id]["label"] for sample_id in members}) > 1
    ]
    return {
        "components": len(groups),
        "multi_sample_components": len(multi),
        "samples_in_multi_sample_components": sum(map(len, multi)),
        "max_component_size": max(sizes),
        "components_gt_10": sum(size > 10 for size in map(len, multi)),
        "components_gt_25": sum(size > 25 for size in map(len, multi)),
        "components_gt_50": sum(size > 50 for size in map(len, multi)),
        "components_gt_100": sum(size > 100 for size in map(len, multi)),
        "components_gt_500": sum(size > 500 for size in map(len, multi)),
        "cross_split_components": len(cross),
        "samples_in_cross_split_components": sum(map(len, cross)),
        "mixed_label_components": len(mixed),
        "samples_in_mixed_label_components": sum(map(len, mixed)),
        "component_size_distribution": {
            str(size): count for size, count in sorted(sizes.items())
        },
    }


def _reference_exact_audit(
    references: dict[str, set[tuple[str, str]]],
    index_by_id: dict[str, int],
    candidate_pairs: set[int],
    shingle_sets: list[frozenset[int]],
    pair_bits: int,
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, pairs in references.items():
        true_ge_70 = 0
        candidate_true_ge_70 = 0
        exact_scores: list[float] = []
        for first, second in sorted(pairs):
            left = index_by_id[first]
            right = index_by_id[second]
            if left > right:
                left, right = right, left
            a = shingle_sets[left]
            b = shingle_sets[right]
            intersection = len(a.intersection(b))
            union = len(a) + len(b) - intersection
            if union == 0:
                continue
            score = intersection / union
            exact_scores.append(score)
            if intersection * 10 >= union * 7:
                true_ge_70 += 1
                encoded = (left << pair_bits) | right
                if encoded in candidate_pairs:
                    candidate_true_ge_70 += 1
        exact_scores.sort()
        result[name] = {
            "pairs": len(pairs),
            "true_jaccard_ge_0_70": true_ge_70,
            "candidate_recovered_true_jaccard_ge_0_70": candidate_true_ge_70,
            "candidate_recall_on_true_ge_0_70": (
                candidate_true_ge_70 / true_ge_70 if true_ge_70 else None
            ),
            "median_exact_jaccard": (
                exact_scores[len(exact_scores) // 2] if exact_scores else None
            ),
        }
    return result


def _manual_review_rows(
    accepted: list[dict[str, Any]],
    below: list[dict[str, Any]],
    samples: dict[str, dict[str, Any]],
    family_membership: dict[str, str],
) -> list[dict[str, Any]]:
    selected: dict[tuple[str, str], dict[str, Any]] = {}
    thresholds = EXACT_POLICY["threshold_grid"]
    for threshold in thresholds:
        ranked = sorted(
            accepted,
            key=lambda row: (
                abs(row["exact_jaccard"] - threshold),
                row["a"],
                row["b"],
            ),
        )[:20]
        for row in ranked:
            selected[(row["a"], row["b"])] = {
                **row,
                "review_reason": f"near_threshold_{threshold}",
            }
    for row in below[:100]:
        selected[(row["a"], row["b"])] = {
            **row,
            "review_reason": "highest_candidate_below_0.70",
        }
    cross_provenance = [
        row
        for row in accepted
        if (
            samples[row["a"]]["repository_context"],
            samples[row["a"]]["repository_path"],
            samples[row["a"]]["method_full_name"],
        )
        != (
            samples[row["b"]]["repository_context"],
            samples[row["b"]]["repository_path"],
            samples[row["b"]]["method_full_name"],
        )
    ]
    cross_provenance.sort(key=lambda row: (-row["exact_jaccard"], row["a"], row["b"]))
    for row in cross_provenance[:100]:
        selected[(row["a"], row["b"])] = {
            **row,
            "review_reason": "highest_cross_provenance_similarity",
        }
    output = []
    for row in selected.values():
        first = samples[row["a"]]
        second = samples[row["b"]]
        output.append(
            {
                **row,
                "same_g1_family": (
                    family_membership[row["a"]] == family_membership[row["b"]]
                ),
                "same_repository": (
                    first["repository_context"] == second["repository_context"]
                ),
                "same_repository_path": (
                    first["repository_context"],
                    first["repository_path"],
                )
                == (
                    second["repository_context"],
                    second["repository_path"],
                ),
                "same_provenance_lineage": (
                    first["repository_context"],
                    first["repository_path"],
                    first["method_full_name"],
                )
                == (
                    second["repository_context"],
                    second["repository_path"],
                    second["method_full_name"],
                ),
            }
        )
    output.sort(
        key=lambda row: (
            row["review_reason"],
            -row["exact_jaccard"],
            row["a"],
            row["b"],
        )
    )
    return output


EXACT_OUTPUT_FILES = (
    "candidate_pairs_jaccard_ge_0_70.jsonl",
    "threshold_component_census.jsonl",
    "manual_review_candidates.jsonl",
)


def _load_closed_family(
    family_dir: Path,
    closed_ids: set[str],
) -> tuple[list[list[str]], dict[str, str]]:
    components: list[list[str]] = []
    membership: dict[str, str] = {}
    for row in iter_jsonl(family_dir / "family_components_pre_near_clone.jsonl"):
        members = row["member_ids"]
        component_id = row["family_component_id"]
        components.append(members)
        for sample_id in members:
            if sample_id not in closed_ids or sample_id in membership:
                raise ValueError("G1 family partition mismatch")
            membership[sample_id] = component_id
    if set(membership) != closed_ids:
        raise ValueError("G1 family coverage mismatch")
    return components, membership


def _samples_for_diagnostics(
    effective_dir: Path,
    qualified: dict[str, dict[str, Any]],
    closed_ids: set[str],
) -> dict[str, dict[str, Any]]:

    samples: dict[str, dict[str, Any]] = {}
    for sample_id in closed_ids:
        row = qualified[sample_id]
        samples[sample_id] = {
            "label": row.get("label"),
            "orig_split": row.get("orig_split"),
            "repository_context": row.get("repository_context"),
            "repository_path": row.get("repository_path"),
            "method_full_name": None,
        }

    seen: set[str] = set()
    for row in iter_jsonl(effective_dir / "sample_results.jsonl"):
        sample_id = row.get("sample_id")
        if sample_id not in samples:
            continue
        if sample_id in seen:
            raise ValueError(f"duplicate post-cap effective sample: {sample_id}")
        if (
            row.get("quality_status") != "qualified"
            or row.get("terminal_status") != "graph_ready"
            or row.get("repository_context")
            != samples[sample_id]["repository_context"]
            or row.get("repository_path")
            != samples[sample_id]["repository_path"]
        ):
            raise ValueError(f"{sample_id}: effective diagnostic source mismatch")
        method = row.get("method") or {}
        if not isinstance(method, dict):
            raise ValueError(f"{sample_id}: invalid J4 method metadata")
        samples[sample_id]["method_full_name"] = method.get("full_name")
        seen.add(sample_id)
    if seen != closed_ids:
        raise ValueError("post-cap effective diagnostic coverage mismatch")
    return samples


def _annotate_exact_pairs(
    accepted: list[dict[str, Any]],
    samples: dict[str, dict[str, Any]],
    membership: dict[str, str],
) -> None:
    for edge in accepted:
        first = samples[edge["a"]]
        second = samples[edge["b"]]
        edge["same_g1_family"] = membership[edge["a"]] == membership[edge["b"]]
        edge["same_repository"] = (
            first["repository_context"] == second["repository_context"]
        )
        edge["same_repository_path"] = (
            first["repository_context"], first["repository_path"]
        ) == (second["repository_context"], second["repository_path"])
        edge["same_provenance_lineage"] = (
            first["repository_context"],
            first["repository_path"],
            first["method_full_name"],
        ) == (
            second["repository_context"],
            second["repository_path"],
            second["method_full_name"],
        )


def _threshold_census(
    accepted: list[dict[str, Any]],
    ids: list[str],
    family_components: list[list[str]],
    samples: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    union = _seed_union(ids, family_components)
    edges_desc = sorted(
        accepted, key=lambda row: (-row["exact_jaccard"], row["a"], row["b"])
    )
    rows: list[dict[str, Any]] = []
    cursor = 0
    for threshold in sorted(EXACT_POLICY["threshold_grid"], reverse=True):
        threshold_milli = round(threshold * 1000)
        while cursor < len(edges_desc):
            edge = edges_desc[cursor]
            if edge["shared_shingles"] * 1000 < threshold_milli * edge["union_shingles"]:
                break
            union.union(edge["a"], edge["b"])
            cursor += 1
        active = edges_desc[:cursor]
        rows.append({
            "threshold": threshold,
            "near_clone_edges_at_or_above_threshold": cursor,
            "g1_bridging_near_clone_edges": sum(
                not edge["same_g1_family"] for edge in active
            ),
            "cross_provenance_near_clone_edges": sum(
                not edge["same_provenance_lineage"] for edge in active
            ),
            "cross_repository_near_clone_edges": sum(
                not edge["same_repository"] for edge in active
            ),
            **_component_stats(union, ids, samples),
        })
    rows.sort(key=lambda row: row["threshold"])
    return rows


def verify_exact_artifact(
    root: Path,
    *,
    artifact: dict[str, Any],
    inputs: dict[str, Any],
    closed_count: int,
) -> None:
    summary_path = root / "summary.json"
    provenance_path = root / "provenance.json"
    complete_path = root / "_COMPLETE.json"
    summary = json.loads(summary_path.read_text())
    provenance = json.loads(provenance_path.read_text())
    complete = json.loads(complete_path.read_text())
    if (
        summary.get("schema_version") != 2
        or summary.get("artifact") != artifact
        or summary.get("exact_policy") != EXACT_POLICY
        or summary.get("inputs") != inputs
        or summary.get("scope", {}).get("closed_world_qualified_samples") != closed_count
        or provenance.get("artifact") != artifact
        or provenance.get("inputs") != inputs
        or complete.get("artifact") != artifact
        or complete.get("closed_world_qualified_samples") != closed_count
        or complete.get("summary_sha256") != sha256_file(summary_path)
        or complete.get("provenance_sha256") != sha256_file(provenance_path)
        or set(summary.get("outputs", {})) != set(EXACT_OUTPUT_FILES)
        or not isinstance(provenance.get("producer_sources"), dict)
        or set(provenance["producer_sources"])
        != {"producer_sha256", "exact_core_sha256"}
        or any(
            not isinstance(value, str)
            or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)
            for value in provenance["producer_sources"].values()
        )
    ):
        raise ValueError("exact audit contract/provenance mismatch")
    for name in EXACT_OUTPUT_FILES:
        digest = sha256_file(root / name)
        if (
            summary["outputs"][name]["sha256"] != digest
            or complete.get("outputs", {}).get(name) != digest
        ):
            raise ValueError(f"exact audit output checksum mismatch: {name}")
    if (
        summary["outputs"]["candidate_pairs_jaccard_ge_0_70.jsonl"]["rows"]
        != summary["exact_scoring"]["pairs_jaccard_ge_0_70"]
        or summary["outputs"]["threshold_component_census.jsonl"]["rows"]
        != len(EXACT_POLICY["threshold_grid"])
    ):
        raise ValueError("exact audit output row count mismatch")


def build_exact_audit(
    *,
    effective_dir: Path,
    resource_policy_dir: Path,
    hard_equivalence_dir: Path,
    family_dir: Path,
    signature_dir: Path,
    canonical_root: Path,
    output_dir: Path,
    workers: int,
    artifact: dict[str, Any],
    signature_artifact: dict[str, Any],
    expected_cap: dict[str, Any],
    expected_hard: dict[str, Any],
    expected_family: dict[str, Any],
    canonical_loader: Callable[[Path], tuple[list[Path], dict[str, str]]],
    shingle_person: bytes,
    pair_bits: int,
    producer_path: Path,
    diagnostic_join: Callable[
        [list[Path], set[str], dict[str, dict[str, Any]]], None
    ] | None = None,
    input_loader: Callable[..., tuple] | None = None,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if workers < 1:
        raise ValueError("workers must be >= 1")

    closed_ids, references, upstream_inputs, qualified, canonical_authority = (
        (input_loader or signature_core._load_inputs)(
            effective_dir=effective_dir,
            resource_policy_dir=resource_policy_dir,
            hard_dir=hard_equivalence_dir,
            family_dir=family_dir,
            expected_cap=expected_cap,
            expected_hard=expected_hard,
            expected_family=expected_family,
        )
    )
    canonical_paths, canonical_hashes = canonical_loader(canonical_root)
    classification = canonical_authority["classification_sha256"]
    actual_classification = (
        {split: canonical_hashes[f"{split}_sha256"] for split in ("train", "valid", "test")}
        if isinstance(classification, dict)
        else canonical_hashes.get("classification_sha256")
    )
    if (
        canonical_hashes["adapter_manifest_sha256"]
        != canonical_authority["adapter_manifest_sha256"]
        or actual_classification != classification
    ):
        raise ValueError("hard/canonical input identity mismatch")
    upstream_inputs["canonical"] = canonical_hashes

    signature_summary = json.loads((signature_dir / "summary.json").read_text())
    signature_core.verify_signature_artifact(
        signature_dir,
        artifact=signature_artifact,
        inputs=upstream_inputs,
        closed_count=len(closed_ids),
    )
    signature_rows = list(iter_jsonl(signature_dir / "sample_signatures.jsonl"))
    signature_rows.sort(key=lambda row: row["sample_id"])
    ids = [row["sample_id"] for row in signature_rows]
    if len(ids) != len(closed_ids) or set(ids) != closed_ids:
        raise ValueError("signature closed-world coverage mismatch")
    counts = [int(row["k7_unique_shingles"]) for row in signature_rows]
    signatures = [_decode_kmv(row["k7_kmv_signature_b64"]) for row in signature_rows]
    family_components, family_membership = _load_closed_family(
        family_dir, closed_ids
    )
    samples = _samples_for_diagnostics(effective_dir, qualified, closed_ids)
    # Avoid retaining all J4 rows alongside corpus-scale shingle sets.
    del qualified

    candidate_pairs, candidate_stats = _candidate_pairs(counts, signatures, pair_bits)
    shingle_sets = _build_shingle_sets(canonical_paths, ids, workers, shingle_person)
    for index, expected_count in enumerate(counts):
        if len(shingle_sets[index]) != expected_count:
            raise ValueError(f"{ids[index]}: shingle-count drift vs signature audit")
    accepted, score_hist, below = _score_candidates(
        candidate_pairs, ids, shingle_sets, workers, pair_bits
    )
    reference_exact = _reference_exact_audit(
        references, {sample_id: index for index, sample_id in enumerate(ids)},
        candidate_pairs, shingle_sets, pair_bits,
    )
    _annotate_exact_pairs(accepted, samples, family_membership)
    # Diagnostic labels never influence candidate construction or Jaccard scoring.
    if diagnostic_join is not None:
        diagnostic_join(canonical_paths, closed_ids, samples)
    threshold_rows = _threshold_census(accepted, ids, family_components, samples)
    manual_rows = _manual_review_rows(accepted, below, samples, family_membership)

    inputs = {
        "effective": upstream_inputs["effective"],
        "resource_policy": upstream_inputs["resource_policy"],
        "hard_equivalence": upstream_inputs["relations"]["hard_equivalence"],
        "family_g1": upstream_inputs["relations"]["family"],
        "signature_audit": {
            "artifact": signature_artifact,
            "signature_policy": signature_summary["signature_policy"],
            "inputs": upstream_inputs,
            "sample_signatures_sha256": sha256_file(
                signature_dir / "sample_signatures.jsonl"
            ),
            "lsh_candidate_census_sha256": sha256_file(
                signature_dir / "lsh_candidate_census.jsonl"
            ),
        },
        "canonical": canonical_hashes,
    }
    outputs: dict[str, dict[str, Any]] = {}
    with cpu_core.staged_resource_artifact(
        output_dir, prefix=f".{artifact['name']}-"
    ) as stage:
        for filename, rows in (
            (EXACT_OUTPUT_FILES[0], accepted),
            (EXACT_OUTPUT_FILES[1], threshold_rows),
            (EXACT_OUTPUT_FILES[2], manual_rows),
        ):
            count, digest = write_jsonl(stage / filename, rows)
            outputs[filename] = {"rows": count, "sha256": digest}
        summary = {
            "schema_version": 2,
            "artifact": artifact,
            "exact_policy": EXACT_POLICY,
            "scope": {
                "closed_world_qualified_samples": len(ids),
                "common_resource_cap_applied": True,
                "labels_used_for_candidate_generation_or_scoring": False,
                "official_split_used_for_candidate_generation_or_scoring": False,
                "threshold_selected": False,
                "near_clone_relations_frozen": False,
            },
            "candidate_generation": candidate_stats,
            "exact_scoring": {
                "candidate_pairs_scored": len(candidate_pairs),
                "pairs_jaccard_ge_0_70": len(accepted),
                "score_histogram_5pct_bins": dict(sorted(score_hist.items())),
                "reference_exact_audit": reference_exact,
            },
            "threshold_component_census": threshold_rows,
            "inputs": inputs,
            "outputs": outputs,
        }
        provenance = {
            "schema_version": 1,
            "artifact": artifact,
            "inputs": inputs,
            "producer_sources": {
                "producer_sha256": sha256_file(producer_path),
                "exact_core_sha256": sha256_file(Path(__file__)),
            },
        }
        sp = stage / "summary.json"
        pp = stage / "provenance.json"
        atomic_write_bytes(sp, pretty_json_bytes(summary))
        atomic_write_bytes(pp, pretty_json_bytes(provenance))
        atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes({
            "artifact": artifact,
            "closed_world_qualified_samples": len(ids),
            "summary_sha256": sha256_file(sp),
            "provenance_sha256": sha256_file(pp),
            "outputs": {
                filename: entry["sha256"]
                for filename, entry in sorted(outputs.items())
            },
        }))
        verify_exact_artifact(
            stage, artifact=artifact, inputs=inputs, closed_count=len(ids)
        )
