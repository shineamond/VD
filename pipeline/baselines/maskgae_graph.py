from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

from pipeline.artifact_io import (
    atomic_write_bytes,
    iter_jsonl,
    pretty_json_bytes,
    sha256_file,
    write_jsonl,
)
from pipeline.output_lock import acquire_output_lock
from pipeline.baselines import graph_source_inputs as graph_inputs
from pipeline.baselines import protocol_inputs
from pipeline.model import representation_materialization_core as representations


# Both datasets use the same split-neutral topology-cache contract.
ARTIFACT = {"name": "maskgae_statement_graph", "version": 3}
BASELINE_ID = "maskgae_statement_graph_v4"
SOURCE_REPRESENTATION = representations.ARTIFACT
SOURCE_TEXT_CACHE = {"name": "source_text_embedding_cache", "version": 1}
BINARY_SCHEMA = {
    "graph_edge_ptr.u64": "uint64[graphs+1]",
    "edge_src.u32": "uint32[directed_edges]",
    "edge_dst.u32": "uint32[directed_edges]",
}


def validate_config(config: dict[str, Any], *, require_frozen_budget: bool = False) -> None:
    """Only the new seed-free recipe, current source lineage and numeric status."""
    if config.get("baseline_id") != BASELINE_ID:
        raise ValueError("MaskGAE requires current v4 baseline config")
    if config.get("protocol") not in (
        {protocol_inputs.PRIMEVUL_PROTOCOL} | protocol_inputs.DIVERSEVUL_PROTOCOLS
    ):
        raise ValueError("MaskGAE requires explicit authorized protocol")
    if config.get("training_policy_contract") != protocol_inputs.POLICY_ARTIFACT:
        raise ValueError("MaskGAE requires current supervised training policy")
    if any(key in config for key in ("pilot_seeds", "seed", "global_seed")):
        raise ValueError("MaskGAE recipe must be seed-free; Make supplies SEED")

    graph = config.get("graph_input", {})
    expected = {
        "source_representation_artifact": SOURCE_REPRESENTATION,
        "source_text_embedding_artifact": SOURCE_TEXT_CACHE,
        "retained_node_universe": "identical_to_source_representations_v1",
    }
    if not isinstance(graph, dict) or any(
        graph.get(key) != value for key, value in expected.items()
    ):
        raise ValueError("MaskGAE source graph/cache contract mismatch")

    budget = config.get("ssl_training")
    if not isinstance(budget, dict):
        raise ValueError("MaskGAE SSL training policy required")
    status = budget.get("budget_status")
    if status == "benchmark_pending":
        if (
            config.get("budget_status") != "benchmark_before_official_run"
            or budget.get("max_optimizer_steps") is not None
            or budget.get("validation_interval_steps") is not None
        ):
            raise ValueError("MaskGAE pending budget cannot declare training steps")
        if require_frozen_budget:
            raise ValueError("MaskGAE official training blocked: budget benchmark_pending")
    elif status == "frozen":
        if (
            config.get("budget_status") != "frozen_after_gpu_benchmark"
            or any(
                type(budget.get(key)) is not int or budget[key] <= 0
                for key in ("max_optimizer_steps", "validation_interval_steps")
            )
        ):
            raise ValueError("MaskGAE frozen budget must have positive step ceilings")
    else:
        raise ValueError("MaskGAE invalid SSL budget status")


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TypeError(f"{path}: expected JSON object")
    return value


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    ).hexdigest()


def collapse_semantic_edges(
    src: Sequence[int] | np.ndarray,
    dst: Sequence[int] | np.ndarray,
    *,
    num_nodes: int,
) -> tuple[np.ndarray, np.ndarray, int]:
    """Collapse relation types while preserving original directed edges.

    Semantic self loops are intentionally excluded from reconstruction targets.
    GCN self loops are added later by the encoder, exactly once per node.
    """
    if num_nodes < 0:
        raise ValueError("num_nodes must be non-negative")
    if len(src) != len(dst):
        raise ValueError("edge endpoint length mismatch")

    unique: set[tuple[int, int]] = set()
    self_loops = 0
    for raw_u, raw_v in zip(src, dst):
        u = int(raw_u)
        v = int(raw_v)
        if not (0 <= u < num_nodes and 0 <= v < num_nodes):
            raise ValueError(f"edge endpoint outside graph: {(u, v)} / {num_nodes}")
        if u == v:
            self_loops += 1
            continue
        unique.add((u, v))

    ordered = sorted(unique)
    return (
        np.asarray([u for u, _ in ordered], dtype=np.uint32),
        np.asarray([v for _, v in ordered], dtype=np.uint32),
        self_loops,
    )


def legal_directed_nonedge_count(*, num_nodes: int, edge_count: int) -> int:
    if num_nodes < 0 or edge_count < 0:
        raise ValueError("num_nodes/edge_count must be non-negative")
    possible = num_nodes * (num_nodes - 1)
    if edge_count > possible:
        raise ValueError(
            f"directed edge count exceeds complete graph: {edge_count} > {possible}"
        )
    return possible - edge_count


def ssl_edge_reconstruction_eligible(*, num_nodes: int, edge_count: int) -> bool:
    """Static MaskGAE eligibility before stochastic path masking.

    A graph remains in the downstream universe regardless of this result.
    SSL edge/degree reconstruction requires at least one logical edge and at
    least one legal within-function non-edge.
    """
    return edge_count > 0 and legal_directed_nonedge_count(
        num_nodes=num_nodes, edge_count=edge_count
    ) > 0


def _adjacency_with_edge_ids(
    num_nodes: int,
    edge_src: np.ndarray,
    edge_dst: np.ndarray,
) -> list[list[tuple[int, int]]]:
    adjacency: list[list[tuple[int, int]]] = [[] for _ in range(num_nodes)]
    for edge_id, (raw_u, raw_v) in enumerate(zip(edge_src, edge_dst)):
        u = int(raw_u)
        v = int(raw_v)
        if u == v:
            raise ValueError("collapsed MaskGAE edges must not contain self loops")
        adjacency[u].append((v, edge_id))
    for neighbors in adjacency:
        neighbors.sort()
    return adjacency


def path_mask_edges(
    *,
    num_nodes: int,
    edge_src: np.ndarray,
    edge_dst: np.ndarray,
    root_fraction: float,
    walk_length: int,
    rng: np.random.Generator,
) -> np.ndarray:
    """Directed random walks mask original source-to-destination edges only."""
    if not 0.0 <= root_fraction <= 1.0:
        raise ValueError("root_fraction must be in [0,1]")
    if walk_length <= 0:
        raise ValueError("walk_length must be positive")
    edge_count = int(len(edge_src))
    if len(edge_dst) != edge_count:
        raise ValueError("edge endpoint length mismatch")
    masked = np.zeros(edge_count, dtype=np.bool_)
    if num_nodes == 0 or edge_count == 0 or root_fraction == 0.0:
        return masked

    adjacency = _adjacency_with_edge_ids(num_nodes, edge_src, edge_dst)
    root_count = min(num_nodes, max(0, round(num_nodes * root_fraction)))
    if root_count == 0:
        return masked
    roots = rng.permutation(num_nodes)[:root_count]

    for raw_root in roots:
        current = int(raw_root)
        for _ in range(walk_length):
            options = adjacency[current]
            if not options:
                break
            next_node, edge_id = options[int(rng.integers(0, len(options)))]
            masked[edge_id] = True
            current = int(next_node)
    return masked


def edge_mask_edges(
    edge_count: int,
    *,
    p: float,
    rng: np.random.Generator,
) -> np.ndarray:
    if not 0.0 <= p <= 1.0:
        raise ValueError("p must be in [0,1]")
    if edge_count < 0:
        raise ValueError("edge_count must be non-negative")
    return np.asarray(rng.random(edge_count) <= p, dtype=np.bool_)


def sample_negative_edges(
    *,
    num_nodes: int,
    edge_src: np.ndarray,
    edge_dst: np.ndarray,
    count: int,
    rng: np.random.Generator,
) -> tuple[np.ndarray, np.ndarray]:
    """Sample unique ordered nonedges within the original function graph."""
    if count < 0:
        raise ValueError("negative count must be non-negative")
    if count == 0:
        empty = np.empty(0, dtype=np.uint32)
        return empty, empty
    if num_nodes < 2:
        raise ValueError("cannot sample a non-edge from fewer than two nodes")

    positives = {(int(u), int(v)) for u, v in zip(edge_src, edge_dst)}
    if len(positives) != len(edge_src) or any(u == v for u, v in positives):
        raise ValueError("directed graph requires unique non-self-loop edges")
    available = num_nodes * (num_nodes - 1) - len(positives)
    if available <= 0:
        raise ValueError("graph has no legal directed nonedge")
    target = min(count, available)

    chosen: set[tuple[int, int]] = set()
    attempts = 0
    attempt_budget = max(64, target * 24)
    while len(chosen) < target and attempts < attempt_budget:
        u = int(rng.integers(0, num_nodes))
        v = int(rng.integers(0, num_nodes - 1))
        if v >= u:
            v += 1
        if (u, v) not in positives:
            chosen.add((u, v))
        attempts += 1

    if len(chosen) < target:
        # Exact fallback for dense graphs: never sample self-loops, originals,
        # duplicates or cross-function pairs.
        remaining = [
            (u, v)
            for u in range(num_nodes)
            for v in range(num_nodes)
            if u != v and (u, v) not in positives and (u, v) not in chosen
        ]
        take = rng.choice(len(remaining), size=target - len(chosen), replace=False)
        chosen.update(remaining[int(index)] for index in np.atleast_1d(take))

    ordered = sorted(chosen)
    return (
        np.asarray([u for u, _ in ordered], dtype=np.uint32),
        np.asarray([v for _, v in ordered], dtype=np.uint32),
    )


def masked_degree_targets(
    *,
    num_nodes: int,
    masked_src: np.ndarray,
    masked_dst: np.ndarray,
) -> np.ndarray:
    degree = np.zeros(num_nodes, dtype=np.float32)
    for raw_u, raw_v in zip(masked_src, masked_dst):
        u = int(raw_u)
        v = int(raw_v)
        if u == v:
            continue
        degree[v] += 1.0
    return degree


def deterministic_rng(*parts: object) -> np.random.Generator:
    payload = "\x1f".join(str(part) for part in parts).encode("utf-8")
    seed = int.from_bytes(hashlib.sha256(payload).digest()[:8], "big")
    return np.random.Generator(np.random.PCG64(seed))


def _write_array(path: Path, values: np.ndarray) -> dict[str, Any]:
    payload = np.ascontiguousarray(values).tobytes(order="C")
    atomic_write_bytes(path, payload)
    return {
        "bytes": len(payload),
        "sha256": sha256_file(path),
        "dtype": str(values.dtype),
        "elements": int(values.size),
    }


def _verify_source_artifacts(
    representation_dir: Path,
    text_embedding_cache_dir: Path,
    *,
    authority: graph_inputs.GraphSourceAuthority | None = None,
) -> dict[str, str]:
    rep_manifest = _load_json(representation_dir / "manifest.json")
    rep_complete = _load_json(representation_dir / "_COMPLETE.json")
    cache_complete = _load_json(text_embedding_cache_dir / "_COMPLETE.json")
    cache_identity = _load_json(text_embedding_cache_dir / "run_identity.json")
    rep_identity = _load_json(representation_dir / "run_identity.json")
    dataset = rep_identity.get("dataset")
    if (
        dataset not in ("primevul", "diversevul")
        or (authority is not None and dataset != authority.dataset)
        or rep_complete.get("artifact") != SOURCE_REPRESENTATION
        or rep_manifest.get("artifact") != SOURCE_REPRESENTATION
        or rep_identity.get("artifact") != SOURCE_REPRESENTATION
        or rep_identity.get("content_identity") != representations.CONTENT_IDENTITY
        or rep_complete.get("identity_sha256")
        != sha256_file(representation_dir / "run_identity.json")
        or cache_complete.get("artifact") != SOURCE_TEXT_CACHE
        or cache_identity.get("artifact") != SOURCE_TEXT_CACHE
        or cache_identity.get("ssl_dataset") != dataset
    ):
        raise ValueError("MaskGAE unified source/cache dataset/content mismatch")
    if authority is not None:
        graph_inputs.require_native_source(
            authority=authority, native_complete=rep_complete,
            producer="maskgae_representations",
            accepted_artifacts={
                "primevul": SOURCE_REPRESENTATION,
                "diversevul": SOURCE_REPRESENTATION,
            },
        )
        graph_inputs.require_native_source(
            authority=authority, native_complete=cache_complete,
            producer="maskgae_statement_text_cache",
            accepted_artifacts={
                "primevul": SOURCE_TEXT_CACHE,
                "diversevul": SOURCE_TEXT_CACHE,
            },
        )
    if cache_identity.get("representation_complete_sha256") != sha256_file(
        representation_dir / "_COMPLETE.json"
    ):
        raise ValueError("text cache does not descend from source representation")
    if (
        rep_complete.get("manifest_sha256")
        != sha256_file(representation_dir / "manifest.json")
        or rep_complete.get("sample_index_sha256")
        != sha256_file(representation_dir / "sample_index.jsonl")
        or cache_complete.get("run_identity_sha256")
        != sha256_file(text_embedding_cache_dir / "run_identity.json")
    ):
        raise ValueError("MaskGAE native representation/text-cache integrity mismatch")
    if (
        rep_complete.get("provenance_sha256")
        != sha256_file(representation_dir / "provenance.json")
        or rep_complete.get("identity_sha256")
        != sha256_file(representation_dir / "run_identity.json")
        or rep_manifest.get("identity_sha256") != rep_complete.get("identity_sha256")
        or rep_identity.get("artifact") != rep_complete.get("artifact")
        or rep_identity.get("universe", {}).get("name")
        != rep_manifest.get("scope", {}).get("universe")
    ):
        raise ValueError("DV native graph representation integrity/lineage mismatch")
    if (
        cache_complete.get("provenance_sha256")
        != sha256_file(text_embedding_cache_dir / "provenance.json")
    ):
        raise ValueError("DV statement embedding cache integrity mismatch")
    # Verify the physical shard-manifest chain without hashing every
    # multi-GB packed tensor again during each baseline invocation.
    shards = rep_manifest.get("shards")
    if not isinstance(shards, list) or not shards:
        raise ValueError("DV representation shard manifest missing")
    for index, record in enumerate(shards):
        expected_path = f"shard-{index:03d}-of-{len(shards):03d}"
        if record.get("relative_path") != expected_path:
            raise ValueError("DV representation shard order/path mismatch")
        shard_dir = representation_dir / "shards" / expected_path
        shard_manifest = shard_dir / "manifest.json"
        shard_complete = shard_dir / "complete.json"
        if (
            record.get("manifest_sha256") != sha256_file(shard_manifest)
            or record.get("complete_sha256") != sha256_file(shard_complete)
        ):
            raise ValueError("DV representation shard manifest integrity mismatch")
        completion = _load_json(shard_complete)
        if (
            completion.get("artifact") != rep_complete.get("artifact")
            or completion.get("identity_sha256") != rep_complete.get("identity_sha256")
            or completion.get("manifest_sha256") != record["manifest_sha256"]
        ):
            raise ValueError("DV representation shard completion mismatch")
    return {
        "representation_manifest_sha256": sha256_file(
            representation_dir / "manifest.json"
        ),
        "representation_complete_sha256": sha256_file(
            representation_dir / "_COMPLETE.json"
        ),
        "text_cache_complete_sha256": sha256_file(
            text_embedding_cache_dir / "_COMPLETE.json"
        ),
        "text_cache_identity_sha256": sha256_file(
            text_embedding_cache_dir / "run_identity.json"
        ),
    }


def _validate_numpy_environment(config: dict[str, Any]) -> None:
    expected = config.get("environment", {}).get("numpy")
    if not isinstance(expected, str) or not expected:
        raise ValueError("MaskGAE config lacks NumPy environment lock")
    if np.__version__ != expected:
        raise RuntimeError(
            f"MaskGAE NumPy environment mismatch: {np.__version__} != {expected}"
        )


def build_representation(
    *,
    config_path: Path,
    representation_dir: Path,
    text_embedding_cache_dir: Path,
    output_dir: Path,
    source_role_manifest: Path | None = None,
    protocol_ids_file: Path | None = None,
    policy_dir: Path | None = None,
) -> dict[str, Any]:
    """Build split-neutral graph topology from a verified native source."""
    if (output_dir / "_COMPLETE.json").exists():
        raise FileExistsError(f"completed artifact is immutable: {output_dir}")

    config = _load_json(config_path)
    validate_config(config)
    _validate_numpy_environment(config)
    authority = None
    if source_role_manifest is not None or protocol_ids_file is not None or policy_dir is not None:
        if protocol_ids_file is None or policy_dir is None:
            raise ValueError("native graph adapter requires policy and pool IDs")
        policy = _load_json(policy_dir / "policy.json")
        authority = graph_inputs.authorize(
            config=config, policy=policy,
            protocol_ids_file=protocol_ids_file, policy_dir=policy_dir,
            source_role_manifest=source_role_manifest,
        )
    elif config.get("protocol", "PV_official_clean_v1") != "PV_official_clean_v1":
        raise ValueError("DV graph builder requires frozen source-role authority")
    source_hashes = _verify_source_artifacts(
        representation_dir, text_embedding_cache_dir, authority=authority,
    )
    dataset = authority.dataset if authority is not None else "primevul"
    source_manifest = _load_json(representation_dir / "manifest.json")
    shard_records = source_manifest.get("shards")
    if not isinstance(shard_records, list) or not shard_records:
        raise ValueError("source representation lacks shard records")
    shard_count = len(shard_records)

    identity = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "baseline_id": config["baseline_id"],
        "dataset": dataset,
        "source": source_hashes,
        "representation_contract": config["graph_input"],
        "binary_schema": BINARY_SCHEMA,
    }
    # A topology transform is shared regardless of protocol membership.
    # Producer SHA is retained in physical provenance (the graph manifest).
    identity_sha = _sha256_json(identity)

    lock = acquire_output_lock(output_dir)
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(output_dir / "run_identity.json", pretty_json_bytes(identity))
        shards_out = output_dir / "shards"
        shards_out.mkdir(exist_ok=True)

        global_rows: list[dict[str, Any]] = []
        output_shards: list[dict[str, Any]] = []
        total_edges = 0
        total_semantic_self_loops = 0
        collapse_removed = 0

        for shard_index in range(shard_count):
            suffix = f"shard-{shard_index:03d}-of-{shard_count:03d}"
            source = representation_dir / "shards" / suffix
            target = shards_out / suffix
            if target.exists():
                raise FileExistsError(target)
            target.mkdir()

            graph_node_ptr = np.memmap(
                source / "graph_node_ptr.u64", mode="r", dtype="<u8"
            )
            graph_pair_ptr = np.memmap(
                source / "graph_pair_ptr.u64", mode="r", dtype="<u8"
            )
            pair_src = np.memmap(source / "pair_src.u32", mode="r", dtype="<u4")
            pair_dst = np.memmap(source / "pair_dst.u32", mode="r", dtype="<u4")
            source_rows = list(iter_jsonl(source / "sample_index.jsonl"))
            if len(graph_node_ptr) != len(source_rows) + 1:
                raise ValueError(f"{suffix}: graph-node pointer length mismatch")
            if len(graph_pair_ptr) != len(source_rows) + 1:
                raise ValueError(f"{suffix}: graph-pair pointer length mismatch")

            edge_ptr = [0]
            out_src: list[np.ndarray] = []
            out_dst: list[np.ndarray] = []
            shard_rows: list[dict[str, Any]] = []
            shard_self_loops = 0
            shard_source_pairs = 0

            for graph_ordinal, row in enumerate(source_rows):
                # Frozen indexes can contain TEST labels and upstream split
                # assignments. Only project topology fields, for both datasets.
                n0 = int(graph_node_ptr[graph_ordinal])
                n1 = int(graph_node_ptr[graph_ordinal + 1])
                p0 = int(graph_pair_ptr[graph_ordinal])
                p1 = int(graph_pair_ptr[graph_ordinal + 1])
                node_count = n1 - n0
                csrc, cdst, self_loops = collapse_semantic_edges(
                    pair_src[p0:p1],
                    pair_dst[p0:p1],
                    num_nodes=node_count,
                )
                out_src.append(csrc)
                out_dst.append(cdst)
                edge_ptr.append(edge_ptr[-1] + len(csrc))
                shard_self_loops += self_loops
                shard_source_pairs += p1 - p0
                item = {
                    "sample_id": row["sample_id"],
                    "shard_index": shard_index,
                    "graph_ordinal": graph_ordinal,
                    "node_count": node_count,
                    "source_semantic_pair_count": p1 - p0,
                    "directed_edge_count": len(csrc),
                    "semantic_self_loops_excluded": self_loops,
                    "source_representation_sha256": row["representation_sha256"],
                }
                shard_rows.append(item)
                global_rows.append(item)

            flat_src = (
                np.concatenate(out_src).astype("<u4", copy=False)
                if out_src
                else np.empty(0, dtype="<u4")
            )
            flat_dst = (
                np.concatenate(out_dst).astype("<u4", copy=False)
                if out_dst
                else np.empty(0, dtype="<u4")
            )
            files = {
                "graph_edge_ptr.u64": _write_array(
                    target / "graph_edge_ptr.u64", np.asarray(edge_ptr, dtype="<u8")
                ),
                "edge_src.u32": _write_array(target / "edge_src.u32", flat_src),
                "edge_dst.u32": _write_array(target / "edge_dst.u32", flat_dst),
            }
            rows_count, rows_sha = write_jsonl(
                target / "sample_index.jsonl", shard_rows
            )
            files["sample_index.jsonl"] = {
                "rows": rows_count,
                "bytes": (target / "sample_index.jsonl").stat().st_size,
                "sha256": rows_sha,
                "format": "jsonl",
            }
            shard_manifest = {
                "schema_version": 1,
                "artifact": ARTIFACT,
                "identity_sha256": identity_sha,
                "shard_index": shard_index,
                "shard_count": shard_count,
                "graphs": len(shard_rows),
                "nodes": int(graph_node_ptr[-1]),
                "source_semantic_pairs": shard_source_pairs,
                "directed_edges": int(flat_src.size),
                "semantic_self_loops_excluded": shard_self_loops,
                "relation_collapse_removed": (
                    shard_source_pairs - shard_self_loops - int(flat_src.size)
                ),
                "files": files,
            }
            atomic_write_bytes(
                target / "manifest.json", pretty_json_bytes(shard_manifest)
            )
            atomic_write_bytes(
                target / "complete.json",
                pretty_json_bytes(
                    {
                        "schema_version": 1,
                        "artifact": ARTIFACT,
                        "identity_sha256": identity_sha,
                        "manifest_sha256": sha256_file(target / "manifest.json"),
                    }
                ),
            )
            output_shards.append(
                {
                    "shard_index": shard_index,
                    "relative_path": suffix,
                    "manifest_sha256": sha256_file(target / "manifest.json"),
                    "complete_sha256": sha256_file(target / "complete.json"),
                    "graphs": len(shard_rows),
                    "nodes": int(graph_node_ptr[-1]),
                    "directed_edges": int(flat_src.size),
                }
            )
            total_edges += int(flat_src.size)
            total_semantic_self_loops += shard_self_loops
            collapse_removed += (
                shard_source_pairs - shard_self_loops - int(flat_src.size)
            )

        global_rows.sort(key=lambda row: row["sample_id"])
        sample_ids = [str(row["sample_id"]) for row in global_rows]
        if len(set(sample_ids)) != len(sample_ids):
            raise ValueError("MaskGAE duplicate graph representation sample IDs")
        if authority is not None:
            required = set().union(*authority.split_ids.values())
            if not required.issubset(sample_ids):
                raise ValueError("native graph representations lack authorized pool")
        count, index_sha = write_jsonl(output_dir / "sample_index.jsonl", global_rows)
        manifest = {
            "schema_version": 1,
            "artifact": ARTIFACT,
            "identity_sha256": identity_sha,
            "baseline_id": config["baseline_id"],
            "shards": output_shards,
            "totals": {
                "graphs": count,
                "nodes": sum(int(row["node_count"]) for row in global_rows),
                "directed_edges": total_edges,
                "semantic_self_loops_excluded": total_semantic_self_loops,
                "relation_collapse_removed": collapse_removed,
            },
            "sample_index": {
                "rows": count,
                "sha256": index_sha,
                "bytes": (output_dir / "sample_index.jsonl").stat().st_size,
            },
            "source": source_hashes,
            "producer_source_sha256": sha256_file(Path(__file__).resolve()),
        }
        atomic_write_bytes(output_dir / "manifest.json", pretty_json_bytes(manifest))
        atomic_write_bytes(
            output_dir / "_COMPLETE.json",
            pretty_json_bytes(
                {
                    "schema_version": 1,
                    "artifact": ARTIFACT,
                    "identity_sha256": identity_sha,
                    "manifest_sha256": sha256_file(output_dir / "manifest.json"),
                    "sample_index_sha256": index_sha,
                }
            ),
        )
        return manifest
    finally:
        lock.close()


class MaskGAEGraphStore:
    """Read MaskGAE graph topology and the shared frozen statement embeddings."""

    def __init__(
        self,
        *,
        graph_dir: Path,
        representation_dir: Path,
        text_embedding_cache_dir: Path,
        pool_ids_file: Path,
        max_open_shards: int = 4,
        authority: graph_inputs.GraphSourceAuthority | None = None,
    ) -> None:
        from collections import OrderedDict

        self.graph_dir = graph_dir
        self.representation_dir = representation_dir
        self.text_embedding_cache_dir = text_embedding_cache_dir
        self.max_open_shards = max_open_shards
        self.authority = authority
        graph_manifest = _load_json(graph_dir / "manifest.json")
        if graph_manifest.get("baseline_id") != BASELINE_ID:
            raise ValueError("MaskGAE v4 graph baseline identity mismatch")
        self.shard_count = len(graph_manifest.get("shards", []))
        if self.shard_count <= 0:
            raise ValueError("MaskGAE graph manifest has no shards")
        self._shards: OrderedDict[int, dict[str, Any]] = OrderedDict()

        if authority is None:
            raise ValueError("MaskGAE v3 graph reader requires protocol authority")
        complete = _load_json(graph_dir / "_COMPLETE.json")
        manifest = _load_json(graph_dir / "manifest.json")
        if (
            complete.get("artifact") != ARTIFACT
            or manifest.get("artifact") != ARTIFACT
        ):
            raise ValueError("MaskGAE graph artifact mismatch")
        if complete.get("manifest_sha256") != sha256_file(graph_dir / "manifest.json"):
            raise ValueError("MaskGAE graph manifest checksum mismatch")
        source_hashes = _verify_source_artifacts(
            representation_dir, text_embedding_cache_dir, authority=authority,
        )
        graph_identity = _load_json(graph_dir / "run_identity.json")
        if (
            graph_identity.get("artifact") != ARTIFACT
            or graph_identity.get("source") != source_hashes
            or graph_identity.get("dataset") != authority.dataset
            or complete.get("identity_sha256") != _sha256_json(graph_identity)
            or manifest.get("identity_sha256") != complete.get("identity_sha256")
            or complete.get("sample_index_sha256")
            != sha256_file(graph_dir / "sample_index.jsonl")
        ):
            raise ValueError("MaskGAE graph cache/source identity mismatch")
        if "source_binding" in graph_identity or "config_sha256" in graph_identity:
            raise ValueError("MaskGAE topology identity must be protocol-neutral")

        wanted: set[str] = set()
        with pool_ids_file.open(encoding="utf-8") as handle:
            for line_no, raw in enumerate(handle, 1):
                sample_id = raw.rstrip("\n")
                if not sample_id:
                    raise ValueError(f"{pool_ids_file}:{line_no}: empty sample id")
                if sample_id in wanted:
                    raise ValueError(f"{pool_ids_file}:{line_no}: duplicate sample id")
                wanted.add(sample_id)

        self.rows: dict[str, dict[str, Any]] = {}
        for row in iter_jsonl(graph_dir / "sample_index.jsonl"):
            sid = str(row["sample_id"])
            if sid in wanted:
                if sid in self.rows:
                    raise ValueError("MaskGAE duplicate pool graph sample ID")
                if "orig_split" in row or "label" in row:
                    raise ValueError("MaskGAE v3 graph index leaked split/label")
                self.rows[sid] = {**row, "orig_split": authority.split_for(sid)}
        if set(self.rows) != wanted:
            missing = sorted(wanted - set(self.rows))[:10]
            raise ValueError(f"MaskGAE pool coverage mismatch; missing={missing}")
        authority.verify_coverage(wanted, splits=("train", "valid", "test"))
        # The verified protocol authority owns splits for both datasets.
        # Graph-only source representations cannot certify native splits.

    def rows_for_split(self, split: str) -> list[dict[str, Any]]:
        rows = [row for row in self.rows.values() if row["orig_split"] == split]
        rows.sort(key=lambda row: row["sample_id"])
        return rows

    def _open_shard(self, shard_index: int) -> dict[str, Any]:
        if shard_index in self._shards:
            value = self._shards.pop(shard_index)
            self._shards[shard_index] = value
            return value

        suffix = f"shard-{shard_index:03d}-of-{self.shard_count:03d}"
        graph_root = self.graph_dir / "shards" / suffix
        rep_root = self.representation_dir / "shards" / suffix
        cache_root = self.text_embedding_cache_dir / "shards" / suffix
        cache_manifest = _load_json(cache_root / "manifest.json")
        nodes = int(cache_manifest["nodes"])
        hidden = int(cache_manifest["hidden_size"])
        value = {
            "edge_ptr": np.memmap(
                graph_root / "graph_edge_ptr.u64", mode="r", dtype="<u8"
            ),
            "edge_src": np.memmap(graph_root / "edge_src.u32", mode="r", dtype="<u4"),
            "edge_dst": np.memmap(graph_root / "edge_dst.u32", mode="r", dtype="<u4"),
            "node_ptr": np.memmap(
                rep_root / "graph_node_ptr.u64", mode="r", dtype="<u8"
            ),
            "embedding": np.memmap(
                cache_root / "node_embeddings.f16",
                mode="r",
                dtype="<f2",
                shape=(nodes, hidden),
            ),
            "hidden": hidden,
        }
        self._shards[shard_index] = value
        while len(self._shards) > self.max_open_shards:
            self._shards.popitem(last=False)
        return value

    def load_graph(
        self, row: dict[str, Any]
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        shard = self._open_shard(int(row["shard_index"]))
        graph = int(row["graph_ordinal"])
        n0 = int(shard["node_ptr"][graph])
        n1 = int(shard["node_ptr"][graph + 1])
        e0 = int(shard["edge_ptr"][graph])
        e1 = int(shard["edge_ptr"][graph + 1])
        x = np.asarray(shard["embedding"][n0:n1], dtype=np.float32)
        src = np.asarray(shard["edge_src"][e0:e1], dtype=np.int64)
        dst = np.asarray(shard["edge_dst"][e0:e1], dtype=np.int64)
        if x.shape[0] != int(row["node_count"]):
            raise ValueError(f"{row['sample_id']}: node count mismatch")
        if src.size != int(row["directed_edge_count"]):
            raise ValueError(f"{row['sample_id']}: edge count mismatch")
        return x, src, dst


def _build_parser() -> Any:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--check-config", action="store_true")
    parser.add_argument("--expected-protocol")
    parser.add_argument("--require-frozen-budget", action="store_true")
    parser.add_argument("--representation-dir", type=Path)
    parser.add_argument("--text-embedding-cache-dir", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--source-role-manifest", type=Path)
    parser.add_argument("--protocol-ids-file", type=Path)
    parser.add_argument("--policy-dir", type=Path)
    return parser


def main() -> None:
    args = _build_parser().parse_args()
    if args.check_config:
        config = _load_json(args.config)
        validate_config(config, require_frozen_budget=args.require_frozen_budget)
        if (
            args.expected_protocol is not None
            and config["protocol"] != args.expected_protocol
        ):
            raise ValueError("MaskGAE target protocol/config mismatch")
        print("PASS MaskGAE config")
        return
    if (
        args.require_frozen_budget
        or args.representation_dir is None
        or args.text_embedding_cache_dir is None
        or args.output_dir is None
    ):
        raise ValueError("graph build requires representation, text cache and output dirs")
    build_representation(
        config_path=args.config.resolve(),
        representation_dir=args.representation_dir.resolve(),
        text_embedding_cache_dir=args.text_embedding_cache_dir.resolve(),
        output_dir=args.output_dir.resolve(),
        source_role_manifest=args.source_role_manifest,
        protocol_ids_file=args.protocol_ids_file,
        policy_dir=args.policy_dir,
    )


if __name__ == "__main__":
    main()
