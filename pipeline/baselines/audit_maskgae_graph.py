from __future__ import annotations

import argparse
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Sequence

import numpy as np

try:
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file
    from pipeline.baselines import graph_source_inputs as graph_inputs
    from pipeline.baselines.maskgae_graph import (
        deterministic_rng,
        legal_directed_nonedge_count,
        path_mask_edges,
        ssl_edge_reconstruction_eligible,
        validate_config as validate_maskgae_config,
    )
    from pipeline.output_lock import output_lock
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file
    from pipeline.baselines import graph_source_inputs as graph_inputs
    from pipeline.baselines.maskgae_graph import (
        deterministic_rng,
        legal_directed_nonedge_count,
        path_mask_edges,
        ssl_edge_reconstruction_eligible,
        validate_config as validate_maskgae_config,
    )
    from pipeline.output_lock import output_lock


ARTIFACT = {"name": "maskgae_statement_graph_audit", "version": 2}
GRAPH_ARTIFACT = {"name": "maskgae_statement_graph", "version": 3}
AUDIT_SPLITS = ("train", "valid")
AUDIT_REPLICAS = (101, 202, 303, 404)
DENSITY_THRESHOLDS = (0.5, 0.75, 0.9, 0.95, 0.99, 1.0)
QUANTILES = (0.0, 0.5, 0.9, 0.95, 0.99, 1.0)


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TypeError(f"{path}: expected JSON object")
    return value


def _read_ids(path: Path) -> set[str]:
    result: set[str] = set()
    with path.open(encoding="utf-8") as handle:
        for line_number, raw in enumerate(handle, 1):
            sample_id = raw.rstrip("\n")
            if not sample_id:
                raise ValueError(f"{path}:{line_number}: empty sample ID")
            if sample_id in result:
                raise ValueError(f"{path}:{line_number}: duplicate sample ID {sample_id}")
            result.add(sample_id)
    return result


def _quantiles(values: Sequence[float] | np.ndarray) -> dict[str, float | None]:
    array = np.asarray(values, dtype=np.float64)
    if array.size == 0:
        return {str(q): None for q in QUANTILES}
    return {str(q): float(np.quantile(array, q)) for q in QUANTILES}


def _rate(count: int | float, total: int) -> float:
    return float(count / total) if total else 0.0


def _graph_census(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    nodes: list[int] = []
    edges: list[int] = []
    legal_non_edges_values: list[int] = []
    densities: list[float] = []
    complete_by_node_count: Counter[int] = Counter()
    zero_edge_by_node_count: Counter[int] = Counter()

    zero_edge = 0
    singleton = 0
    no_legal_negative = 0
    negative_shortage_possible = 0
    density_counts = {str(value): 0 for value in DENSITY_THRESHOLDS}
    static_eligible = 0
    static_ineligible_zero_edge = 0
    static_ineligible_no_legal_negative = 0

    for row in rows:
        n = int(row["node_count"])
        m = int(row["directed_edge_count"])
        possible = n * (n - 1)
        legal = legal_directed_nonedge_count(num_nodes=n, edge_count=m)
        nodes.append(n)
        edges.append(m)
        legal_non_edges_values.append(legal)
        if n < 2:
            singleton += 1
        if ssl_edge_reconstruction_eligible(num_nodes=n, edge_count=m):
            static_eligible += 1
        elif m == 0:
            static_ineligible_zero_edge += 1
        else:
            static_ineligible_no_legal_negative += 1
        if m == 0:
            zero_edge += 1
            zero_edge_by_node_count[n] += 1
        if n >= 2 and legal == 0:
            no_legal_negative += 1
            complete_by_node_count[n] += 1
        if legal < m:
            negative_shortage_possible += 1
        if possible > 0:
            density = m / possible
            densities.append(density)
            for threshold in DENSITY_THRESHOLDS:
                if density >= threshold:
                    density_counts[str(threshold)] += 1

    samples = len(rows)
    return {
        "samples": samples,
        "nodes": int(sum(nodes)),
        "directed_edges": int(sum(edges)),
        "singleton_graphs": singleton,
        "singleton_graph_rate": _rate(singleton, samples),
        "zero_edge_graphs": zero_edge,
        "zero_edge_graph_rate": _rate(zero_edge, samples),
        "ssl_static_eligible_graphs": static_eligible,
        "ssl_static_eligible_graph_rate": _rate(static_eligible, samples),
        "ssl_static_ineligible_zero_edge_graphs": static_ineligible_zero_edge,
        "ssl_static_ineligible_no_legal_negative_graphs": static_ineligible_no_legal_negative,
        "graphs_without_legal_within_function_negative": no_legal_negative,
        "graphs_without_legal_within_function_negative_rate": _rate(
            no_legal_negative, samples
        ),
        "graphs_where_full_edge_count_exceeds_legal_non_edges": negative_shortage_possible,
        "graphs_where_full_edge_count_exceeds_legal_non_edges_rate": _rate(
            negative_shortage_possible, samples
        ),
        "density_threshold_counts": density_counts,
        "complete_graph_node_count_census": {
            str(key): value for key, value in sorted(complete_by_node_count.items())
        },
        "zero_edge_node_count_census": {
            str(key): value for key, value in sorted(zero_edge_by_node_count.items())
        },
        "node_count_quantiles": _quantiles(nodes),
        "directed_edge_count_quantiles": _quantiles(edges),
        "legal_non_edge_count_quantiles": _quantiles(legal_non_edges_values),
        "density_quantiles_non_singleton": _quantiles(densities),
    }


def _new_mask_accumulator() -> dict[str, Any]:
    return {
        "graphs": 0,
        "source_edges": 0,
        "graphs_with_source_edges": 0,
        "static_eligible_graphs": 0,
        "static_ineligible_zero_edge_graphs": 0,
        "static_ineligible_no_legal_negative_graphs": 0,
        "static_eligible_graphs_with_zero_masked_edges": 0,
        "masked_positive_edges": 0,
        "graphs_requiring_negative_weighting": 0,
        "graphs_with_no_legal_negative_and_positive_mask": 0,
        "weighted_shortfall_from_unique_population": 0,
        "masked_counts": [],
        "mask_ratios_nonzero_edge": [],
    }


def _finalize_mask_accumulator(value: dict[str, Any]) -> dict[str, Any]:
    result = dict(value)
    masked_counts = result.pop("masked_counts")
    mask_ratios = result.pop("mask_ratios_nonzero_edge")
    graphs = int(result["graphs"])
    eligible = int(result["static_eligible_graphs"])
    result["static_eligible_graph_rate"] = _rate(eligible, graphs)
    result["static_eligible_graphs_with_zero_masked_edges_rate"] = _rate(
        int(result["static_eligible_graphs_with_zero_masked_edges"]), eligible
    )
    result["graphs_requiring_negative_weighting_rate_among_static_eligible"] = _rate(
        int(result["graphs_requiring_negative_weighting"]), eligible
    )
    result["graphs_with_no_legal_negative_and_positive_mask_rate"] = 0.0
    result["masked_edge_count_quantiles"] = _quantiles(masked_counts)
    result["masked_fraction_quantiles_among_graphs_with_edges"] = _quantiles(mask_ratios)
    result["mean_masked_fraction_among_graphs_with_edges"] = (
        float(np.mean(np.asarray(mask_ratios, dtype=np.float64)))
        if mask_ratios
        else None
    )
    return result


def audit(
    *,
    config_path: Path,
    graph_dir: Path,
    clean_ids_file: Path,
    policy_dir: Path,
    source_role_manifest: Path,
    output_dir: Path,
) -> dict[str, Any]:
    config = _load_json(config_path)
    validate_maskgae_config(config)
    expected_numpy = config.get("environment", {}).get("numpy")
    if not isinstance(expected_numpy, str) or not expected_numpy:
        raise ValueError("MaskGAE config lacks NumPy environment lock")
    if np.__version__ != expected_numpy:
        raise RuntimeError(
            f"MaskGAE NumPy environment mismatch: {np.__version__} != {expected_numpy}"
        )
    graph_complete_path = graph_dir / "_COMPLETE.json"
    graph_manifest_path = graph_dir / "manifest.json"
    graph_complete = _load_json(graph_complete_path)
    graph_manifest = _load_json(graph_manifest_path)
    if graph_complete.get("artifact") != GRAPH_ARTIFACT:
        raise ValueError("MaskGAE graph completion artifact mismatch")
    if (
        graph_manifest.get("artifact") != GRAPH_ARTIFACT
        or graph_manifest.get("baseline_id") != config["baseline_id"]
    ):
        raise ValueError("MaskGAE v4 graph manifest artifact/baseline mismatch")
    if graph_complete.get("manifest_sha256") != sha256_file(graph_manifest_path):
        raise ValueError("MaskGAE graph manifest checksum mismatch")

    masking = config["masking"]
    root_fraction = float(masking["root_fraction"])
    walk_length = int(masking["walk_length"])
    if masking.get("primary") != "path":
        raise ValueError("audit currently supports the frozen path-mask baseline only")

    # Frozen protocol TRAIN/VALID/TEST membership is separate from v3 topology.
    policy = _load_json(policy_dir / "policy.json")
    policy_complete = _load_json(policy_dir / "_COMPLETE.json")
    if (
        policy_complete.get("artifact") != config["training_policy_contract"]
        or policy_complete.get("policy_sha256")
        != sha256_file(policy_dir / "policy.json")
    ):
        raise ValueError("MaskGAE audit frozen policy completion mismatch")
    for split in ("valid", "test"):
        file_name = f"{split}.ids"
        if policy_complete.get("outputs", {}).get(file_name) != sha256_file(
            policy_dir / file_name
        ):
            raise ValueError(f"MaskGAE audit frozen {split} membership mismatch")
    authority = graph_inputs.authorize(
        config=config,
        policy=policy,
        protocol_ids_file=clean_ids_file,
        policy_dir=policy_dir, source_role_manifest=source_role_manifest,
    )
    clean_ids = _read_ids(clean_ids_file)
    scoped_rows: dict[str, list[dict[str, Any]]] = {
        split: [] for split in AUDIT_SPLITS
    }
    seen_clean: set[str] = set()
    for row in iter_jsonl(graph_dir / "sample_index.jsonl"):
        sample_id = str(row["sample_id"])
        if sample_id not in clean_ids:
            continue
        seen_clean.add(sample_id)
        split = authority.split_for(str(row["sample_id"]))
        if split in scoped_rows:
            scoped_rows[split].append(row)
        elif split != "test":
            raise ValueError(f"{sample_id}: unexpected split {split!r}")
    if seen_clean != clean_ids:
        missing = sorted(clean_ids - seen_clean)[:10]
        raise ValueError(f"clean pool missing from MaskGAE graph artifact: {missing}")
    for split in AUDIT_SPLITS:
        scoped_rows[split].sort(key=lambda row: row["sample_id"])

    graph_census = {
        split: _graph_census(scoped_rows[split]) for split in AUDIT_SPLITS
    }

    shard_count = len(graph_manifest.get("shards", []))
    if shard_count <= 0:
        raise ValueError("MaskGAE graph manifest has no shards")
    rows_by_shard: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for split in AUDIT_SPLITS:
        for row in scoped_rows[split]:
            rows_by_shard[int(row["shard_index"])].append(row)

    accumulators: dict[int, dict[str, dict[str, Any]]] = {
        replica: {
            split: _new_mask_accumulator() for split in AUDIT_SPLITS
        }
        for replica in AUDIT_REPLICAS
    }

    for shard_index in sorted(rows_by_shard):
        suffix = f"shard-{shard_index:03d}-of-{shard_count:03d}"
        shard_dir = graph_dir / "shards" / suffix
        edge_ptr = np.memmap(
            shard_dir / "graph_edge_ptr.u64", mode="r", dtype="<u8"
        )
        edge_src = np.memmap(shard_dir / "edge_src.u32", mode="r", dtype="<u4")
        edge_dst = np.memmap(shard_dir / "edge_dst.u32", mode="r", dtype="<u4")

        for row in rows_by_shard[shard_index]:
            split = authority.split_for(str(row["sample_id"]))
            n = int(row["node_count"])
            m = int(row["directed_edge_count"])
            graph_ordinal = int(row["graph_ordinal"])
            start = int(edge_ptr[graph_ordinal])
            end = int(edge_ptr[graph_ordinal + 1])
            if end - start != m:
                raise ValueError(f"{row['sample_id']}: edge pointer/count mismatch")
            src = np.asarray(edge_src[start:end])
            dst = np.asarray(edge_dst[start:end])
            legal_non_edges = legal_directed_nonedge_count(
                num_nodes=n, edge_count=m
            )
            static_eligible = ssl_edge_reconstruction_eligible(
                num_nodes=n, edge_count=m
            )

            for replica in AUDIT_REPLICAS:
                value = accumulators[replica][split]
                value["graphs"] += 1
                value["source_edges"] += m
                value["graphs_with_source_edges"] += int(m > 0)
                if not static_eligible:
                    if m == 0:
                        value["static_ineligible_zero_edge_graphs"] += 1
                    else:
                        value[
                            "static_ineligible_no_legal_negative_graphs"
                        ] += 1
                    continue

                value["static_eligible_graphs"] += 1
                mask = path_mask_edges(
                    num_nodes=n,
                    edge_src=src,
                    edge_dst=dst,
                    root_fraction=root_fraction,
                    walk_length=walk_length,
                    rng=deterministic_rng(
                        "maskgae-topology-audit",
                        replica,
                        row["sample_id"],
                    ),
                )
                masked = int(np.count_nonzero(mask))
                value["masked_counts"].append(masked)
                value["masked_positive_edges"] += masked
                value["mask_ratios_nonzero_edge"].append(masked / m)
                if masked == 0:
                    value[
                        "static_eligible_graphs_with_zero_masked_edges"
                    ] += 1
                    continue
                if masked > legal_non_edges:
                    value["graphs_requiring_negative_weighting"] += 1
                    value["weighted_shortfall_from_unique_population"] += (
                        masked - legal_non_edges
                    )

    masking_replicas = {
        str(replica): {
            split: _finalize_mask_accumulator(accumulators[replica][split])
            for split in AUDIT_SPLITS
        }
        for replica in AUDIT_REPLICAS
    }

    aggregate: dict[str, Any] = {}
    for split in AUDIT_SPLITS:
        shortage_counts = np.asarray(
            [
                masking_replicas[str(replica)][split][
                    "graphs_requiring_negative_weighting"
                ]
                for replica in AUDIT_REPLICAS
            ],
            dtype=np.int64,
        )
        impossible_counts = np.asarray(
            [
                masking_replicas[str(replica)][split][
                    "graphs_with_no_legal_negative_and_positive_mask"
                ]
                for replica in AUDIT_REPLICAS
            ],
            dtype=np.int64,
        )
        masked_totals = np.asarray(
            [
                masking_replicas[str(replica)][split]["masked_positive_edges"]
                for replica in AUDIT_REPLICAS
            ],
            dtype=np.int64,
        )
        sample_count = int(graph_census[split]["samples"])
        aggregate[split] = {
            "replicas": len(AUDIT_REPLICAS),
            "negative_weighting_graphs_min": int(shortage_counts.min()),
            "negative_weighting_graphs_max": int(shortage_counts.max()),
            "negative_weighting_graphs_mean": float(shortage_counts.mean()),
            "negative_weighting_graph_rate_mean_all_graphs": _rate(
                float(shortage_counts.mean()), sample_count
            ),
            "negative_weighting_graph_rate_mean_static_eligible": _rate(
                float(shortage_counts.mean()),
                graph_census[split]["ssl_static_eligible_graphs"],
            ),
            "no_legal_negative_positive_mask_graphs_min": int(
                impossible_counts.min()
            ),
            "no_legal_negative_positive_mask_graphs_max": int(
                impossible_counts.max()
            ),
            "no_legal_negative_positive_mask_graphs_mean": float(
                impossible_counts.mean()
            ),
            "no_legal_negative_positive_mask_graph_rate_mean": _rate(
                float(impossible_counts.mean()), sample_count
            ),
            "masked_positive_edges_min": int(masked_totals.min()),
            "masked_positive_edges_max": int(masked_totals.max()),
            "masked_positive_edges_mean": float(masked_totals.mean()),
        }

    summary = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "scope": {
            "dataset": authority.dataset,
            "protocol": authority.protocol,
            "splits": list(AUDIT_SPLITS),
            "test_topology_audited": False,
            "test_labels_opened": False,
            "purpose": (
                "pre-run topology and path-mask eligibility audit; TEST is excluded "
                "from all decision-facing statistics"
            ),
        },
        "masking_contract": {
            "primary": "path",
            "root_fraction": root_fraction,
            "walk_length": walk_length,
            "walks_per_root": int(masking["walks_per_root"]),
            "audit_replicas": list(AUDIT_REPLICAS),
        },
        "graph_census": graph_census,
        "masking_replicas": masking_replicas,
        "masking_aggregate": aggregate,
        "inputs": {
            "config_sha256": sha256_file(config_path),
            "graph_complete_sha256": sha256_file(graph_complete_path),
            "graph_manifest_sha256": sha256_file(graph_manifest_path),
            "clean_ids_sha256": sha256_file(clean_ids_file),
            "policy_sha256": sha256_file(policy_dir / "policy.json"),
        },
        "producer_source_sha256": sha256_file(Path(__file__).resolve()),
    }

    with output_lock(output_dir):
        if (output_dir / "_COMPLETE.json").exists():
            raise FileExistsError(f"completed audit artifact exists: {output_dir}")
        output_dir.mkdir(parents=True, exist_ok=True)
        summary_path = output_dir / "summary.json"
        atomic_write_bytes(summary_path, pretty_json_bytes(summary))
        atomic_write_bytes(
            output_dir / "_COMPLETE.json",
            pretty_json_bytes(
                {
                    "schema_version": 1,
                    "artifact": ARTIFACT,
                    "summary_sha256": sha256_file(summary_path),
                }
            ),
        )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--graph-dir", type=Path, required=True)
    parser.add_argument("--clean-ids-file", type=Path, required=True)
    parser.add_argument("--policy-dir", type=Path, required=True)
    parser.add_argument("--source-role-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    result = audit(
        config_path=args.config.resolve(),
        graph_dir=args.graph_dir.resolve(),
        clean_ids_file=args.clean_ids_file.resolve(),
        policy_dir=args.policy_dir.resolve(),
        source_role_manifest=args.source_role_manifest.resolve(),
        output_dir=args.output_dir.resolve(),
    )
    print(json.dumps(result["graph_census"], sort_keys=True, indent=2))
    print(json.dumps(result["masking_aggregate"], sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
