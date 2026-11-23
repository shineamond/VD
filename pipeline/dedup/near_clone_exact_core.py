from __future__ import annotations
"""Source-only multi-k candidate/exact sensitivity audit and frozen relations."""
import heapq
import json
import math
import multiprocessing
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any
from pipeline.artifact_io import iter_jsonl, write_jsonl
from pipeline.dedup.dedup_primitives import (
    SourcePolicy, UnionFind, artifact_stage, publish, require, rows,
    chunk_byte_tasks as _chunk_tasks,
)
from pipeline.dedup.near_clone_signatures_core import (
    SHINGLE_SIZES, _shingle_hashes, _decode_signature,
)
from pipeline.dedup.source_normalization import conservative_source_tokens

THRESHOLD_MILLIS = (900, 925, 950, 975)
EXACT_POLICY = {"candidate_min_possible_jaccard": 0.70}
_PAIR_BITS = 19
_PAIR_MASK = (1 << _PAIR_BITS) - 1
_WORKER_IDS: set[str] | None = None
_WORKER_PERSON: bytes | None = None
_WORKER_K: int = 7
_SCORE_SETS: list[frozenset[int]] | None = None
_SCORE_IDS: list[str] | None = None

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


def _init_shingle_worker(sample_ids: set[str], person: bytes, k: int = 7) -> None:
    global _WORKER_IDS, _WORKER_PERSON, _WORKER_K
    _WORKER_IDS = sample_ids
    _WORKER_PERSON = person
    _WORKER_K = k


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
                            _WORKER_K,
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
    k: int = 7,
) -> list[frozenset[int]]:
    id_set = set(ids)
    by_id: dict[str, frozenset[int]] = {}
    tasks = _chunk_tasks(canonical_paths, workers)
    if workers == 1:
        _init_shingle_worker(id_set, person, k)
        chunks = map(_build_shingle_chunk, tasks)
        executor = None
    else:
        executor = ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_shingle_worker,
            initargs=(id_set, person, k),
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


def _component_census(policy: SourcePolicy, ids: list[str], samples: dict,
                      hard_groups: list[dict], official_pairs: list[dict],
                      edges: list[dict]) -> dict:
    """DiverseVul: assess the same hard + near + project/commit family links."""
    uf = UnionFind(ids)
    for group in hard_groups:
        members = group["member_ids"]
        for sid in members[1:]:
            uf.union(members[0], sid)
    for pair in edges:
        uf.union(pair["a"], pair["b"])
    policy.extra_family_edges(uf, ids, samples, official_pairs)
    sizes = Counter(uf.find(sid) for sid in ids)
    return {
        "components": len(sizes),
        "largest_component": max(sizes.values(), default=0),
        "samples_in_non_singleton_components": sum(
            size for size in sizes.values() if size > 1
        ),
    }


def build_source_exact(policy: SourcePolicy, *, canonical_root: Path, hard_dir: Path,
                       signatures_dir: Path, output_dir: Path, workers: int):
    global _SCORE_SETS, _SCORE_IDS
    if workers < 1:
        raise ValueError("near-clone scoring requires workers >= 1")
    hard_summary, hard_sha = require(hard_dir, policy, "hard")
    sig_summary, sig_sha = require(signatures_dir, policy, "signatures")
    if sig_summary["inputs"]["hard"] != hard_sha:
        raise ValueError("signature/hard mismatch")
    if sig_summary["policy"]["shingle_sizes"] != list(SHINGLE_SIZES):
        raise ValueError("unexpected signature k values")
    paths, source_hashes, _ = policy.canonical_files(canonical_root)
    if source_hashes != hard_summary["inputs"]["canonical"]:
        raise ValueError("canonical/near source identity mismatch")

    samples = {row["sample_id"]: row for row in
               iter_jsonl(hard_dir / "sample_keys.jsonl") if row["eligible"]}
    hard_groups = rows(hard_dir / "hard_components.jsonl")
    official_pairs = rows(hard_dir / "official_pairs.jsonl")
    per_k, audit = {}, []
    with artifact_stage(output_dir) as stage:
        output_files = []
        for k in SHINGLE_SIZES:
            entries = rows(signatures_dir / f"sample_signatures_k{k}.jsonl")
            ids = [row["sample_id"] for row in entries]
            if ids != sorted(samples):
                raise ValueError("signature ID universe mismatch")
            counts = [row["unique_shingles"] for row in entries]
            sketches = [_decode_signature(row["kmv_b64"]) for row in entries]
            pair_bits = max(19, len(ids).bit_length())
            candidates, census = _candidate_pairs(counts, sketches, pair_bits)
            shingle_sets = _build_shingle_sets(
                paths, ids, workers, policy.shingle_person, k
            )
            scored, histogram, _ = _score_candidates(
                candidates, ids, shingle_sets, workers, pair_bits
            )
            # Scoring globals otherwise keep the previous k shingle sets alive.
            _SCORE_SETS = None
            _SCORE_IDS = None
            del shingle_sets

            id_idx = {sid: i for i, sid in enumerate(ids)}
            ref_total, ref_found = 0, 0
            for group in hard_groups:
                members = group["member_ids"]
                if not (2 <= len(members) <= 128):
                    continue
                anchor = id_idx[members[0]]
                for sid in members[1:]:
                    a, b = sorted((anchor, id_idx[sid]))
                    if not counts[a] or not counts[b]:
                        continue
                    ref_total += 1
                    ref_found += ((a << pair_bits) | b) in candidates
            del candidates, entries, counts, sketches, id_idx

            filename = f"candidate_pairs_jaccard_ge_0_70_k{k}.jsonl"
            write_jsonl(stage / filename, scored)
            output_files.append(filename)
            per_k[str(k)] = {
                "candidate_generation": census,
                "scored_ge_0_70": len(scored),
                "score_histogram": dict(sorted(histogram.items())),
                "reference_hard_anchors": ref_total,
                "reference_candidate_recovered": ref_found,
            }
            for milli in THRESHOLD_MILLIS:
                edges = [pair for pair in scored if
                         pair["shared_shingles"] * 1000 >= milli * pair["union_shingles"]]
                row = {"k": k, "threshold": milli / 1000, "near_edges": len(edges)}
                if policy.name == "primevul":
                    row["cross_official_split_near_edges"] = sum(
                        samples[pair["a"]]["orig_split"] !=
                        samples[pair["b"]]["orig_split"]
                        for pair in edges
                    )
                else:
                    row.update(_component_census(
                        policy, ids, samples, hard_groups, official_pairs, edges
                    ))
                audit.append(row)
            del scored
        write_jsonl(stage / "sensitivity_audit.jsonl", audit)
        output_files.append("sensitivity_audit.jsonl")
        publish(stage, policy, "near_exact",
                {"hard": hard_sha, "signatures": sig_sha}, output_files,
                {"by_k": per_k, "configurations": len(audit)},
                {"shingle_sizes": list(SHINGLE_SIZES),
                 "threshold_millis": list(THRESHOLD_MILLIS),
                 "candidate_min_possible_jaccard": 0.70, "kmv": 16,
                 "reference_recall_not_full_corpus_recall": True})


def freeze_source_relations(policy: SourcePolicy, *, exact_dir: Path, output_dir: Path,
                            k: int, threshold: float):
    summary, exact_sha = require(exact_dir, policy, "near_exact")
    milli = round(threshold * 1000)
    if abs(milli / 1000 - threshold) > 1e-10:
        raise ValueError("threshold precision not supported")
    if (k not in summary["policy"]["shingle_sizes"] or
            milli not in summary["policy"]["threshold_millis"]):
        raise ValueError("k/threshold not covered by exact sensitivity audit")
    candidates = iter_jsonl(exact_dir / f"candidate_pairs_jaccard_ge_0_70_k{k}.jsonl")
    edges, boundary = [], []
    for pair in candidates:
        shared, union = pair["shared_shingles"], pair["union_shingles"]
        score = pair["exact_jaccard"]
        if union <= 0 or abs(score - shared / union) > 1e-12:
            raise ValueError("invalid exact Jaccard evidence")
        if shared * 1000 >= milli * union:
            edges.append(pair)
        # Half-open review band [threshold - 0.025, threshold + 0.025):
        # use integer arithmetic to retain exact lower-bound pairs (e.g. 0.95)
        # without pulling exact 1.0 clones into the 0.975 boundary report.
        if (milli - 25) * union <= shared * 1000 < (milli + 25) * union:
            boundary.append(pair)
    with artifact_stage(output_dir) as stage:
        write_jsonl(stage / "near_clone_edges.jsonl", edges)
        write_jsonl(stage / "boundary_review.jsonl", boundary)
        publish(stage, policy, "near_relations", {"near_exact": exact_sha},
                ["near_clone_edges.jsonl", "boundary_review.jsonl"],
                {"near_clone_edges": len(edges), "boundary_review": len(boundary)},
                {"shingle_size": k, "threshold": milli / 1000,
                 "exact_set_jaccard": True, "source_only": True, "no_alias": True})
