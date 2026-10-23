from __future__ import annotations

"""Shared token shingles, KMV signatures and recall census."""

import base64
import hashlib
import json
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Callable

from pipeline.artifact_io import (
    atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
)
from pipeline.dedup import (
    common_resource_policy_core as cap_core,
    cpu_tensor_resource_core as cpu_core,
    dedup_primitives,
    family_components_core as family_core,
    hard_equivalence_core as hard_core,
)
from pipeline.dedup.source_normalization import (
    NORMALIZATION_POLICY, conservative_source_tokens,
)

SIGNATURE_POLICY = {
    "name": "token_shingle_kmv_candidate_generation",
    "version": 1,
    "shingle_sizes": [3, 5, 7],
    "kmv_sketch_size": 16,
    "shingle_digest": "blake2b-128",
    "candidate_shared_sketch_thresholds": [1, 2, 3],
}
_SHINGLE_PERSON: bytes | None = None
_WORKER_QUALIFIED_IDS: set[str] | None = None


def _init_worker(qualified_ids: set[str], person: bytes) -> None:
    global _WORKER_QUALIFIED_IDS, _SHINGLE_PERSON
    _WORKER_QUALIFIED_IDS = qualified_ids
    _SHINGLE_PERSON = person


def _shingle_hashes(tokens: tuple[str, ...], size: int, person: bytes) -> set[int]:
    if len(tokens) < size:
        return set()
    hashes: set[int] = set()
    for index in range(len(tokens) - size + 1):
        payload = "\x1f".join(tokens[index : index + size]).encode("utf-8")
        digest = hashlib.blake2b(
            payload,
            digest_size=16,
            person=person,
        ).digest()
        hashes.add(int.from_bytes(digest, "big"))
    return hashes


def _kmv_signature(shingle_hashes: set[int]) -> tuple[int, ...]:
    if not shingle_hashes:
        return ()
    return tuple(sorted(shingle_hashes)[: SIGNATURE_POLICY["kmv_sketch_size"]])


def _encode_signature(signature: tuple[int, ...]) -> str | None:
    if not signature:
        return None
    raw = b"".join(value.to_bytes(16, "big") for value in signature)
    return base64.b64encode(raw).decode("ascii")


def _process_chunk(task: tuple[str, int, int]) -> list[dict[str, Any]]:
    if _WORKER_QUALIFIED_IDS is None or _SHINGLE_PERSON is None:
        raise RuntimeError("worker not initialized")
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
            position = handle.tell()
            if position >= end:
                break
            raw = handle.readline()
            if not raw:
                break
            row = json.loads(raw)
            sample_id = row.get("id")
            if sample_id not in _WORKER_QUALIFIED_IDS:
                continue
            code = row.get("code")
            if not isinstance(code, str):
                raise TypeError(f"{sample_id}: canonical code is not string")
            tokens = conservative_source_tokens(code)
            output: dict[str, Any] = {
                "sample_id": sample_id,
                "normalized_token_count": len(tokens),
            }
            for size in SIGNATURE_POLICY["shingle_sizes"]:
                hashes = _shingle_hashes(tokens, size, _SHINGLE_PERSON)
                signature = _kmv_signature(hashes)
                output[f"k{size}_unique_shingles"] = len(hashes)
                output[f"k{size}_kmv_signature_b64"] = _encode_signature(signature)
            rows.append(output)
    return rows


def _decode_signature(value: str | None) -> tuple[int, ...]:
    if value is None:
        return ()
    raw = base64.b64decode(value)
    if len(raw) % 16:
        raise ValueError("invalid KMV signature length")
    signature = tuple(
        int.from_bytes(raw[index : index + 16], "big")
        for index in range(0, len(raw), 16)
    )
    if len(signature) > SIGNATURE_POLICY["kmv_sketch_size"]:
        raise ValueError("KMV signature exceeds policy size")
    return signature


def _lsh_census(
    rows: list[dict[str, Any]],
    references: dict[str, set[tuple[str, str]]],
    size: int,
) -> dict[str, Any]:
    signature_by_id = {
        row["sample_id"]: _decode_signature(row[f"k{size}_kmv_signature_b64"])
        for row in rows
    }
    counts = Counter(
        value for signature in signature_by_id.values() for value in signature
    )
    collision_buckets = {key: count for key, count in counts.items() if count > 1}
    bucket_size_hist = Counter(counts.values())
    expansion_upper_bound = sum(
        count * (count - 1) // 2 for count in collision_buckets.values()
    )

    reference_recall: dict[str, Any] = {}
    thresholds = SIGNATURE_POLICY["candidate_shared_sketch_thresholds"]
    for name, pairs in references.items():
        eligible = 0
        recovered = Counter()
        missing = 0
        overlap_hist = Counter()
        for first, second in pairs:
            left = signature_by_id.get(first, ())
            right = signature_by_id.get(second, ())
            if not left or not right:
                missing += 1
                continue
            eligible += 1
            overlap = len(set(left).intersection(right))
            overlap_hist[overlap] += 1
            for threshold in thresholds:
                if overlap >= threshold:
                    recovered[threshold] += 1
        reference_recall[name] = {
            "pairs": len(pairs),
            "eligible_pairs": eligible,
            "missing_shingle_signature_pairs": missing,
            "shared_sketch_overlap_distribution": {
                str(key): value for key, value in sorted(overlap_hist.items())
            },
            "candidate_recall": {
                f"shared_ge_{threshold}": {
                    "recovered_pairs": recovered[threshold],
                    "recall_over_eligible": (
                        recovered[threshold] / eligible if eligible else None
                    ),
                }
                for threshold in thresholds
            },
        }

    shingle_counts = [row[f"k{size}_unique_shingles"] for row in rows]
    return {
        "shingle_size": size,
        "samples": len(rows),
        "samples_with_nonempty_signature": sum(value > 0 for value in shingle_counts),
        "samples_without_enough_tokens": sum(value == 0 for value in shingle_counts),
        "mean_unique_shingles": sum(shingle_counts) / len(shingle_counts),
        "max_unique_shingles": max(shingle_counts),
        "kmv_sketch_size": SIGNATURE_POLICY["kmv_sketch_size"],
        "unique_sketch_hash_buckets": len(counts),
        "collision_sketch_hash_buckets": len(collision_buckets),
        "max_sketch_hash_bucket_size": max(counts.values(), default=0),
        "pair_expansion_upper_bound_before_shared-count_dedup": expansion_upper_bound,
        "sketch_hash_bucket_size_distribution": {
            str(key): value for key, value in sorted(bucket_size_hist.items())
        },
        "reference_candidate_recall": reference_recall,
    }


def _load_reference_pairs(
    *,
    hard_dir: Path,
    family_dir: Path,
    closed_ids: set[str],
) -> dict[str, set[tuple[str, str]]]:
    """Read only post-cap reference edges, preserving historical anchor order."""
    references: dict[str, set[tuple[str, str]]] = {
        "hard_equivalence_anchor": set(),
        "provenance_edges": set(),
        "official_pair_edges": set(),
    }
    for row in iter_jsonl(hard_dir / "hard_equivalence_duplicate_components.jsonl"):
        members = row["member_ids"]
        if not isinstance(members, list) or len(members) < 2:
            raise ValueError("invalid hard duplicate component")
        if len(set(members)) != len(members) or not set(members) <= closed_ids:
            raise ValueError("hard reference outside post-cap universe")
        anchor = members[0]
        for member in members[1:]:
            references["hard_equivalence_anchor"].add(tuple(sorted((anchor, member))))
    for name, filename in (
        ("provenance_edges", "provenance_edges.jsonl"),
        ("official_pair_edges", "official_pair_edges.jsonl"),
    ):
        for row in iter_jsonl(family_dir / filename):
            a, b = row["a"], row["b"]
            if a not in closed_ids or b not in closed_ids or a == b:
                raise ValueError(f"{name}: reference outside post-cap universe")
            references[name].add(tuple(sorted((a, b))))
    return references


def _load_inputs(
    *,
    effective_dir: Path,
    resource_policy_dir: Path,
    hard_dir: Path,
    family_dir: Path,
    expected_cap: dict[str, Any],
    expected_hard: dict[str, Any],
    expected_family: dict[str, Any],
) -> tuple[
    set[str], dict[str, set[tuple[str, str]]], dict[str, Any],
    dict[str, dict[str, Any]], dict[str, Any]
]:
    """Verify the entire J4 → cap → hard → G1 evidence chain before hashing code."""
    effective_summary, qualified, effective_hashes = (
        hard_core._validate_effective_artifact(effective_dir)
    )
    closed_ids, cap_identity = cap_core.load_closed_resource_universe(
        resource_policy_dir,
        expected_artifact=expected_cap,
        effective_ids=set(qualified),
    )
    if not closed_ids:
        raise ValueError("empty post-cap signature universe")

    hard_summary = json.loads((hard_dir / "summary.json").read_text())
    hard_inputs = hard_summary.get("inputs")
    if not isinstance(hard_inputs, dict):
        raise ValueError("missing hard input identity")
    hard_core.verify_hard_artifact(
        hard_dir,
        artifact=expected_hard,
        relation_schema={"name": expected_hard["name"], "version": 2},
        expected_inputs=hard_inputs,
    )
    hard_effective = hard_inputs.get("effective_hashes")
    if (
        hard_inputs.get("resource_policy") != cap_identity
        or hard_effective != {
            key: value for key, value in effective_hashes.items()
            if key != "complete_sha256"
        }
        or hard_summary.get("scope", {}).get("qualified_samples") != len(closed_ids)
    ):
        raise ValueError("hard/J4/cap identity mismatch")
    hard_path = hard_dir / "hard_equivalence_components.jsonl"
    family_core.load_closed_hard_components(hard_path, closed_ids)
    hard_identity = {
        "artifact": expected_hard,
        "relation_schema": hard_summary["relation_schema"],
        "effective_hashes": hard_effective,
        "resource_policy": cap_identity,
        "components_sha256": sha256_file(hard_path),
    }

    family_summary = json.loads((family_dir / "summary.json").read_text())
    family_inputs = family_summary.get("inputs")
    if not isinstance(family_inputs, dict):
        raise ValueError("missing G1 input identity")
    family_core.verify_g1_artifact(
        family_dir,
        artifact=expected_family,
        relation_schema={"name": expected_family["name"], "version": 2},
        expected_inputs=family_inputs,
    )
    if (
        family_inputs.get("resource_policy") != cap_identity
        or family_inputs.get("hard_equivalence") != hard_identity
        or family_inputs.get("effective") != {
            key: effective_hashes[key]
            for key in ("sample_results_sha256", "summary_sha256")
        }
        or family_summary.get("scope", {}).get("closed_world_qualified_samples")
        != len(closed_ids)
    ):
        raise ValueError("G1/J4/hard/cap identity mismatch")
    seen: set[str] = set()
    for component in iter_jsonl(
        family_dir / "family_components_pre_near_clone.jsonl"
    ):
        members = component.get("member_ids")
        if not isinstance(members, list) or not members:
            raise ValueError("invalid G1 family component")
        for sample_id in members:
            if sample_id not in closed_ids or sample_id in seen:
                raise ValueError("G1 family partition violation")
            seen.add(sample_id)
    if seen != closed_ids:
        raise ValueError("G1 family coverage mismatch")

    references = _load_reference_pairs(
        hard_dir=hard_dir,
        family_dir=family_dir,
        closed_ids=closed_ids,
    )
    inputs = {
        "effective": {
            key: effective_hashes[key]
            for key in ("sample_results_sha256", "graph_quality_sha256", "summary_sha256")
        },
        "resource_policy": cap_identity,
        "relations": {
            "hard_equivalence": {
                **hard_identity,
                "reference_sha256": sha256_file(
                    hard_dir / "hard_equivalence_duplicate_components.jsonl"
                ),
            },
            "family": {
                "artifact": expected_family,
                "relation_schema": family_summary["relation_schema"],
                "inputs": family_inputs,
                "components_sha256": sha256_file(
                    family_dir / "family_components_pre_near_clone.jsonl"
                ),
                "provenance_edges_sha256": sha256_file(
                    family_dir / "provenance_edges.jsonl"
                ),
                "official_pair_edges_sha256": sha256_file(
                    family_dir / "official_pair_edges.jsonl"
                ),
            },
        },
    }
    canonical_authority = {
        "adapter_manifest_sha256": hard_inputs["canonical_adapter_manifest_sha256"],
        "classification_sha256": hard_inputs["canonical_classification_sha256"],
    }
    return closed_ids, references, inputs, qualified, canonical_authority


def _build_rows(
    paths: list[Path],
    closed_ids: set[str],
    *,
    workers: int,
    shingle_person: bytes,
) -> list[dict[str, Any]]:
    tasks = dedup_primitives.chunk_byte_tasks(paths, workers)
    rows: list[dict[str, Any]] = []
    if workers == 1:
        _init_worker(closed_ids, shingle_person)
        for task in tasks:
            rows.extend(_process_chunk(task))
    else:
        with ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_worker,
            initargs=(closed_ids, shingle_person),
        ) as executor:
            for chunk_rows in executor.map(_process_chunk, tasks, chunksize=1):
                rows.extend(chunk_rows)
    rows.sort(key=lambda row: row["sample_id"])
    if len(rows) != len(closed_ids) or len({
        row["sample_id"] for row in rows
    }) != len(closed_ids):
        raise ValueError("canonical/signature post-cap coverage mismatch")
    return rows


def verify_signature_artifact(
    output_dir: Path,
    *,
    artifact: dict[str, Any],
    inputs: dict[str, Any],
    closed_count: int,
) -> None:
    """Check published content and execution evidence independently."""
    sp = output_dir / "summary.json"
    pp = output_dir / "provenance.json"
    cp = output_dir / "_COMPLETE.json"
    summary = json.loads(sp.read_text())
    provenance = json.loads(pp.read_text())
    complete = json.loads(cp.read_text())
    sources = provenance.get("producer_sources")
    if (
        summary.get("artifact") != artifact
        or summary.get("schema_version") != 2
        or summary.get("signature_policy") != SIGNATURE_POLICY
        or summary.get("normalization_policy") != NORMALIZATION_POLICY
        or summary.get("inputs") != inputs
        or summary.get("scope", {}).get("closed_world_qualified_samples") != closed_count
        or provenance.get("artifact") != artifact
        or provenance.get("inputs") != inputs
        or not isinstance(sources, dict)
        or set(sources) != {"producer_sha256", "signature_core_sha256"}
        or any(
            not isinstance(value, str)
            or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)
            for value in sources.values()
        )
        or complete.get("artifact") != artifact
        or complete.get("closed_world_qualified_samples") != closed_count
        or complete.get("summary_sha256") != sha256_file(sp)
        or complete.get("provenance_sha256") != sha256_file(pp)
        or set(summary.get("outputs", {}))
        != {"sample_signatures.jsonl", "lsh_candidate_census.jsonl"}
    ):
        raise ValueError("signature artifact/provenance mismatch")
    for filename, record in summary["outputs"].items():
        digest = sha256_file(output_dir / filename)
        if (
            record.get("sha256") != digest
            or complete.get("outputs", {}).get(filename) != digest
        ):
            raise ValueError(f"signature output checksum mismatch: {filename}")
    if (
        summary["outputs"]["sample_signatures.jsonl"]["rows"] != closed_count
        or summary["outputs"]["lsh_candidate_census.jsonl"]["rows"]
        != len(SIGNATURE_POLICY["shingle_sizes"])
    ):
        raise ValueError("signature output count mismatch")


def build_signature_audit(
    *,
    effective_dir: Path,
    resource_policy_dir: Path,
    hard_equivalence_dir: Path,
    family_dir: Path,
    canonical_root: Path,
    output_dir: Path,
    workers: int,
    artifact: dict[str, Any],
    expected_cap: dict[str, Any],
    expected_hard: dict[str, Any],
    expected_family: dict[str, Any],
    canonical_loader: Callable[[Path], tuple[list[Path], dict[str, str]]],
    shingle_person: bytes,
    producer_path: Path,
    input_loader: Callable[..., tuple] | None = None,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if workers < 1:
        raise ValueError("workers must be >= 1")

    closed_ids, references, inputs, qualified, canonical_authority = (
        input_loader or _load_inputs
    )(
        effective_dir=effective_dir,
        resource_policy_dir=resource_policy_dir,
        hard_dir=hard_equivalence_dir,
        family_dir=family_dir,
        expected_cap=expected_cap,
        expected_hard=expected_hard,
        expected_family=expected_family,
    )
    paths, canonical_hashes = canonical_loader(canonical_root)
    expected_classification = canonical_authority["classification_sha256"]
    if isinstance(expected_classification, dict):
        observed_classification = {
            split: canonical_hashes[f"{split}_sha256"]
            for split in ("train", "valid", "test")
        }
    else:
        observed_classification = canonical_hashes.get("classification_sha256")
    if (
        canonical_hashes.get("adapter_manifest_sha256")
        != canonical_authority["adapter_manifest_sha256"]
        or observed_classification != expected_classification
    ):
        raise ValueError("hard/canonical input identity mismatch")
    inputs["canonical"] = canonical_hashes
    rows = _build_rows(
        paths, closed_ids, workers=workers, shingle_person=shingle_person
    )
    census_rows = [
        _lsh_census(rows, references, size)
        for size in SIGNATURE_POLICY["shingle_sizes"]
    ]
    outputs: dict[str, dict[str, Any]] = {}
    with cpu_core.staged_resource_artifact(
        output_dir, prefix=f".{artifact['name']}-"
    ) as stage:
        for name, values in (
            ("sample_signatures.jsonl", rows),
            ("lsh_candidate_census.jsonl", census_rows),
        ):
            count, digest = write_jsonl(stage / name, values)
            outputs[name] = {"rows": count, "sha256": digest}
        summary = {
            "schema_version": 2,
            "artifact": artifact,
            "signature_policy": SIGNATURE_POLICY,
            "normalization_policy": NORMALIZATION_POLICY,
            "scope": {
                "closed_world_qualified_samples": len(rows),
                "effective_j4_qualified_samples": len(qualified),
                "cap_excluded_samples": len(qualified) - len(rows),
                "common_resource_cap_applied": True,
                "labels_used_for_candidate_generation": False,
                "official_split_used_for_candidate_generation": False,
                "candidate_pairs_expanded": False,
                "exact_jaccard_scored": False,
                "purpose": (
                    "choose shingle size/candidate-generation configuration from "
                    "corpus geometry and reference-edge recall before pair expansion"
                ),
            },
            "reference_sets": {
                name: {"pairs": len(pairs)} for name, pairs in references.items()
            },
            "census": census_rows,
            "inputs": inputs,
            "outputs": outputs,
        }
        provenance = {
            "schema_version": 1,
            "artifact": artifact,
            "inputs": inputs,
            "producer_sources": {
                "producer_sha256": sha256_file(producer_path),
                "signature_core_sha256": sha256_file(Path(__file__)),
            },
        }
        sp = stage / "summary.json"
        pp = stage / "provenance.json"
        atomic_write_bytes(sp, pretty_json_bytes(summary))
        atomic_write_bytes(pp, pretty_json_bytes(provenance))
        atomic_write_bytes(
            stage / "_COMPLETE.json",
            pretty_json_bytes({
                "artifact": artifact,
                "closed_world_qualified_samples": len(rows),
                "summary_sha256": sha256_file(sp),
                "provenance_sha256": sha256_file(pp),
                "outputs": {
                    name: record["sha256"]
                    for name, record in sorted(outputs.items())
                },
            }),
        )
        verify_signature_artifact(
            stage, artifact=artifact, inputs=inputs, closed_count=len(rows)
        )
