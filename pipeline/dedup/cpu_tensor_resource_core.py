from __future__ import annotations

import hashlib
import json
import math
import os
import tempfile
from array import array
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import (
        atomic_write_bytes,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.joern.qualify_git_authoritative_statement_graphs import (
        exact_target_source_text,
        resolve_graph_file
    )
    from pipeline.statement_extract.statement_model_code import (
        MODEL_CODE_POLICY,
        build_model_code_context,
        statement_model_code,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import (
        atomic_write_bytes,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.joern.qualify_git_authoritative_statement_graphs import (
        exact_target_source_text,
        resolve_graph_file,
    )
    from pipeline.statement_extract.statement_model_code import (
        MODEL_CODE_POLICY,
        build_model_code_context,
        statement_model_code,
    )

TENSOR_PACK_POLICY = {
    "name": "statement_graph_structural_cpu_pack",
    "version": 1,
    "node_set": "qualified Statement Graph nodes from the effective graph artifact",
    "node_text": MODEL_CODE_POLICY,
    "node_text_encoding": "utf-8",
    "node_text_offsets": "uint32[N+1]",
    "node_scalar_slots": "4xuint32[N]",
    "edge_index": "int32[2,2E] including synthetic reverse message-passing edges",
    "edge_relation": "uint8[2E]",
    "graph_ptr": "uint32[2]",
    "neural_embeddings_included": False,
    "tokenizer_outputs_included": False,
}
CAP_SELECTION_POLICY = {
    "name": "nearest_rank_p99_9_round_up_fixed_multiple",
    "version": 2,
    "quantile": 0.999,
    "round_up_multiple_nodes": 64,
    "labels_used": False,
    "model_outputs_used": False,
    "gpu_used": False,
    "cpu_smoke_role": "veto_only_not_selector",
    "diagnostic_caps_do_not_select_cap": True,
}


_W_SOURCE_INDEX: dict[str, dict[str, Any]] | None = None
_W_DIRECT: Path | None = None
_W_HISTORY: Path | None = None
_W_ARTIFACT_ROOT: Path | None = None
_W_BASE_GRAPH_ROOT: Path | None = None
_W_BASE_SHARDS: int | None = None
_W_GIT_TIMEOUT: int | None = None


def _init_worker(
    source_index: dict[str, dict[str, Any]],
    direct_root: Path,
    history_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    base_shards: int,
    git_timeout: int,
) -> None:
    global _W_SOURCE_INDEX, _W_DIRECT, _W_HISTORY, _W_ARTIFACT_ROOT, _W_BASE_GRAPH_ROOT, _W_BASE_SHARDS, _W_GIT_TIMEOUT
    _W_SOURCE_INDEX = source_index
    _W_DIRECT = direct_root
    _W_HISTORY = history_root
    _W_ARTIFACT_ROOT = artifact_root
    _W_BASE_GRAPH_ROOT = base_graph_root
    _W_BASE_SHARDS = base_shards
    _W_GIT_TIMEOUT = git_timeout


def _packed_bytes(nodes: int, edges: int, model_code_bytes: int) -> dict[str, int]:
    node_offsets = 4 * (nodes + 1)
    node_scalars = 16 * nodes
    directed_edges = 2 * edges
    edge_index = 8 * directed_edges
    edge_relation = directed_edges
    graph_ptr = 8
    total = model_code_bytes + node_offsets + node_scalars + edge_index + edge_relation + graph_ptr
    return {
        "model_code_utf8_bytes": model_code_bytes,
        "node_text_offsets_bytes": node_offsets,
        "node_scalar_bytes": node_scalars,
        "directed_message_passing_edges": directed_edges,
        "edge_index_bytes": edge_index,
        "edge_relation_bytes": edge_relation,
        "graph_ptr_bytes": graph_ptr,
        "packed_structural_bytes": total,
    }


def _process_target(group: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if any(value is None for value in (_W_SOURCE_INDEX, _W_DIRECT, _W_HISTORY, _W_ARTIFACT_ROOT, _W_BASE_GRAPH_ROOT, _W_BASE_SHARDS, _W_GIT_TIMEOUT)):
        raise RuntimeError("worker not initialized")
    if not group:
        return []
    cache: dict[str, str] = {}
    source = exact_target_source_text(
        group[0],
        source_index=_W_SOURCE_INDEX,  # type: ignore[arg-type]
        direct_cache_root=_W_DIRECT,  # type: ignore[arg-type]
        history_cache_root=_W_HISTORY,  # type: ignore[arg-type]
        git_timeout_seconds=_W_GIT_TIMEOUT,  # type: ignore[arg-type]
        cache=cache,
    )
    context = build_model_code_context(source)
    output: list[dict[str, Any]] = []
    for row in group:
        if row["target_file_id"] != group[0]["target_file_id"]:
            raise ValueError("mixed target_file_id")
        graph_path = resolve_graph_file(
            row=row,
            artifact_root=_W_ARTIFACT_ROOT,  # type: ignore[arg-type]
            base_graph_root=_W_BASE_GRAPH_ROOT,  # type: ignore[arg-type]
            base_shard_count=_W_BASE_SHARDS,  # type: ignore[arg-type]
        )
        payload = graph_path.read_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        if digest != row["graph_payload_sha256"] or digest != row["graph_locator"]["sha256"]:
            raise ValueError(f"{row['sample_id']}: graph SHA mismatch")
        graph = json.loads(payload)
        nodes = graph.get("nodes")
        edges = graph.get("edges")
        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise TypeError(f"{row['sample_id']}: malformed graph")
        if len(nodes) != row["counts"]["nodes"]:
            raise ValueError(f"{row['sample_id']}: node count drift")
        expected_edges = row["counts"]["cfg_edges"] + row["counts"]["cdg_edges"] + row["counts"]["ddg_edges"]
        if len(edges) != expected_edges:
            raise ValueError(f"{row['sample_id']}: edge count drift")
        model_bytes = 0
        unresolved = 0
        for node in nodes:
            result = statement_model_code(node, context)
            model_bytes += len(result.code.encode("utf-8"))
            unresolved += result.source_line_comments_unresolved_in_node_code
        pack = _packed_bytes(len(nodes), len(edges), model_bytes)
        output.append({
            "sample_id": row["sample_id"],
            "label": row["label"],
            "orig_split": row["orig_split"],
            "repository_context": row["repository_context"],
            "target_file_id": row["target_file_id"],
            "nodes": len(nodes),
            "cfg_edges": row["counts"]["cfg_edges"],
            "cdg_edges": row["counts"]["cdg_edges"],
            "ddg_edges": row["counts"]["ddg_edges"],
            "total_edges": len(edges),
            "model_code_unresolved_line_comment_markers": unresolved,
            **pack,
        })
    return output


def _nearest_rank(values: list[int], q: float) -> int:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def _allocation_smoke(row: dict[str, Any], repeats: int = 3) -> dict[str, Any]:
    n = row["nodes"]
    directed = row["directed_message_passing_edges"]
    text_bytes = row["model_code_utf8_bytes"]
    expected = row["packed_structural_bytes"]
    allocated_payload_bytes = None
    for _ in range(repeats):
        text = bytearray(text_bytes)
        offsets = array("I", [0]) * (n + 1)
        scalars = array("I", [0]) * (4 * n)
        edge_index = array("i", [0]) * (2 * directed)
        edge_relation = bytearray(directed)
        graph_ptr = array("I", [0, n])
        actual = (
            len(text)
            + len(offsets) * offsets.itemsize
            + len(scalars) * scalars.itemsize
            + len(edge_index) * edge_index.itemsize
            + len(edge_relation)
            + len(graph_ptr) * graph_ptr.itemsize
        )
        if actual != expected:
            raise ValueError(
                f"{row['sample_id']}: allocation payload mismatch "
                f"{actual} != {expected}"
            )
        allocated_payload_bytes = actual
        # Touch both ends so successful allocation is observable without
        # recording nondeterministic wall-clock/RSS telemetry.
        if text:
            text[0] = text[-1] = 0
        if edge_relation:
            edge_relation[0] = edge_relation[-1] = 0
    return {
        "sample_id": row["sample_id"],
        "nodes": n,
        "total_edges": row["total_edges"],
        "packed_structural_bytes": expected,
        "allocated_payload_bytes": allocated_payload_bytes,
        "allocation_repeats": repeats,
        "allocation_completed": True,
    }


def _cap_census_and_smoke(
    rows: list[dict[str, Any]],
    *,
    include_projects: bool,
) -> tuple[int, int, list[dict[str, Any]], list[dict[str, Any]]]:
    """Common label-blind cap selection and structural allocation evidence.

    DiverseVul adds a project breakdown and has no official split; PrimeVul
    preserves its original-split breakdown. Those audit-only dimensions never
    affect cap selection, which uses only node counts.
    """
    nodes = [row["nodes"] for row in rows]
    p999 = _nearest_rank(nodes, CAP_SELECTION_POLICY["quantile"])
    multiple = CAP_SELECTION_POLICY["round_up_multiple_nodes"]
    selected_cap = multiple * math.ceil(p999 / multiple)
    diagnostic_caps = [
        selected_cap + offset
        for offset in (-2 * multiple, -multiple, 0, multiple, 2 * multiple)
        if selected_cap + offset > 0
    ]

    cap_rows: list[dict[str, Any]] = []
    for cap in diagnostic_caps:
        kept = [row for row in rows if row["nodes"] <= cap]
        dropped = [row for row in rows if row["nodes"] > cap]
        worst = max(
            kept,
            key=lambda row: (row["packed_structural_bytes"], row["sample_id"]),
        )
        census = {
            "node_cap": cap,
            "selected_cap": cap == selected_cap,
            "kept_samples": len(kept),
            "dropped_samples": len(dropped),
            "dropped_fraction": len(dropped) / len(rows),
            "dropped_labels": dict(sorted(Counter(
                str(row["label"]) for row in dropped
            ).items())),
            "max_packed_structural_bytes_among_kept": worst["packed_structural_bytes"],
            "max_packed_structural_sample_id": worst["sample_id"],
            "max_total_edges_among_kept": max(row["total_edges"] for row in kept),
            "max_model_code_utf8_bytes_among_kept": max(
                row["model_code_utf8_bytes"] for row in kept
            ),
        }
        if include_projects:
            census["dropped_projects"] = dict(sorted(Counter(
                row["project"] for row in dropped
            ).items()))
            census["dropped_splits"] = {"None": len(dropped)}
        else:
            census["dropped_splits"] = dict(sorted(Counter(
                row["orig_split"] for row in dropped
            ).items()))
        cap_rows.append(census)

    eligible = [row for row in rows if row["nodes"] <= selected_cap]
    worst_32 = sorted(
        eligible,
        key=lambda row: (-row["packed_structural_bytes"], row["sample_id"]),
    )[:32]
    smoke_rows = [_allocation_smoke(row) for row in worst_32]
    return p999, selected_cap, cap_rows, smoke_rows


def measure_groups(
    *,
    groups: dict[str, list[dict[str, Any]]],
    source_index: dict[str, dict[str, Any]],
    direct_cache_root: Path,
    history_cache_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    workers: int,
    base_shards: int = 128,
    git_timeout: int = 30,
) -> list[dict[str, Any]]:
    """Measure qualified graph groups without dataset-specific artifact I/O."""
    if workers < 1 or base_shards < 1:
        raise ValueError("workers and base_shards must be positive")
    initargs = (
        source_index,
        direct_cache_root,
        history_cache_root,
        artifact_root,
        base_graph_root,
        base_shards,
        git_timeout,
    )
    work = [groups[target] for target in sorted(groups)]
    rows: list[dict[str, Any]] = []
    if workers == 1:
        _init_worker(*initargs)
        for group in work:
            rows.extend(_process_target(group))
    else:
        with ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_worker,
            initargs=initargs,
        ) as pool:
            for part in pool.map(_process_target, work, chunksize=1):
                rows.extend(part)
    rows.sort(key=lambda row: row["sample_id"])
    return rows


# Producer-specific contracts stay in their entrypoints. Only immutable
# publication, integrity checks and the structural payload format are shared.

RESOURCE_OUTPUT_FILES = (
    "sample_tensor_resources.jsonl",
    "candidate_cap_tensor_census.jsonl",
    "selected_cap_allocation_smoke.jsonl",
)


@contextmanager
def staged_resource_artifact(
    output_dir: Path, *, prefix: str
) -> Iterator[Path]:
    """Publish only a validated, fully written generation; never overwrite."""
    if output_dir.exists():
        raise FileExistsError(output_dir)
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        dir=output_dir.parent, prefix=prefix
    ) as temporary:
        stage = Path(temporary) / "artifact"
        stage.mkdir()
        yield stage
        if output_dir.exists():
            raise FileExistsError(output_dir)
        os.replace(stage, output_dir)


def write_resource_payloads(
    output_dir: Path,
    rows: list[dict[str, Any]],
    cap_rows: list[dict[str, Any]],
    smoke_rows: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Write the three stable resource-audit JSONLs in canonical order."""
    outputs: dict[str, dict[str, Any]] = {}
    for name, values in zip(
        RESOURCE_OUTPUT_FILES, (rows, cap_rows, smoke_rows), strict=True
    ):
        count, digest = write_jsonl(output_dir / name, values)
        outputs[name] = {"rows": count, "sha256": digest}
    return outputs


def allocation_smoke_summary(
    smoke_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "samples_smoked": len(smoke_rows),
        "allocation_repeats_per_sample": 3,
        "max_allocated_payload_bytes": max(
            row["allocated_payload_bytes"] for row in smoke_rows
        ),
        "nondeterministic_wall_clock_or_rss_recorded": False,
        "status": "passed",
    }


def write_resource_completion(
    output_dir: Path,
    *,
    summary: dict[str, Any],
    provenance: dict[str, Any],
) -> None:
    """Bind output digests and execution provenance into one completion marker."""
    summary_path = output_dir / "summary.json"
    provenance_path = output_dir / "provenance.json"
    atomic_write_bytes(summary_path, pretty_json_bytes(summary))
    atomic_write_bytes(provenance_path, pretty_json_bytes(provenance))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes({
            "artifact": summary["artifact"],
            "qualified_samples": summary["scope"]["qualified_samples"],
            "selected_common_node_cap": summary["selected_common_node_cap"],
            "summary_sha256": sha256_file(summary_path),
            "provenance_sha256": sha256_file(provenance_path),
            "outputs": {
                name: record["sha256"]
                for name, record in sorted(summary["outputs"].items())
            },
        }),
    )


def valid_producer_source_hashes(hashes: Any) -> bool:
    """Check evidence shape without tying semantic freshness to source SHA."""
    return (
        isinstance(hashes, dict)
        and bool(hashes)
        and all(
            isinstance(value, str)
            and len(value) == 64
            and all(char in "0123456789abcdef" for char in value)
            for value in hashes.values()
        )
    )


def verify_resource_payload_hashes(
    output_dir: Path,
    *,
    outputs: dict[str, Any],
    completed_outputs: dict[str, str],
    filenames: tuple[str, ...],
) -> None:
    """Verify artifact data separately from producer execution provenance."""
    for name in filenames:
        digest = sha256_file(output_dir / name)
        if (
            outputs.get(name, {}).get("sha256") != digest
            or completed_outputs.get(name) != digest
        ):
            raise ValueError(f"resource audit output checksum mismatch: {name}")
