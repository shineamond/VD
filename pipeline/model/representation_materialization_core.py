"""Dataset-neutral canonical Statement Graph tensor packing primitives.

Provides deterministic token, graph and packed tensor encoding shared by
dataset-specific materializers. Runtime guards use the frozen policy cap.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
from array import array
from collections import Counter
from collections.abc import Iterable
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
from pipeline.joern.qualify_git_authoritative_statement_graphs import (
    exact_target_source_text,
    resolve_graph_file,
)
from pipeline.model import representation_policy_core as policy_core
from pipeline.statement_extract.statement_model_code import (
    build_model_code_context,
    statement_model_code,
)

KIND_IDS = policy_core.KIND_IDS
CONTROL_IDS = policy_core.CONTROL_IDS
CFG_LABEL_IDS = policy_core.CFG_LABEL_IDS
SEMANTIC_RELATION_IDS = policy_core.SEMANTIC_RELATION_IDS
MESSAGE_RELATION_IDS = policy_core.MESSAGE_RELATION_IDS
MAX_CONTENT_TOKENS = policy_core.CONTENT_TOKENS
MAX_SEQUENCE_TOKENS = policy_core.SEQUENCE_TOKENS
SCOPE_DEPTH_CAP = policy_core.SCOPE_DEPTH_CAP
SCOPE_DEPTH_OVERFLOW_ID = policy_core.SCOPE_DEPTH_OVERFLOW_ID
COMMON_NODE_CAP = policy_core.NODE_CAP
PACK_CONTRACT = {"name": "statement_graph_packed_v1", "version": 1}
# New generation: physical graph evidence is independent of supervision.
ARTIFACT = {"name": "source_representations", "version": 1}
CONTENT_IDENTITY = {"name": "statement_graph_content_digest", "version": 1}
DATASETS = frozenset({"primevul", "diversevul", "megavul"})

SHARD_POLICY = {
    "name": "sha256_target_file_id_mod_shards",
    "version": 1,
    "group_unit": "target_file_id",
    "reason": "reuse exact Git source/model-code context across samples sharing a target file",
}
BINARY_SCHEMA = {
    "graph_node_ptr.u64": "uint64[graphs+1]",
    "graph_pair_ptr.u64": "uint64[graphs+1]",
    "graph_message_ptr.u64": "uint64[graphs+1]",
    "node_token_ptr.u64": "uint64[nodes+1]",
    "node_token_ids.u32": "uint32[packed_sequence_tokens]",
    "node_kind.u8": "uint8[nodes]",
    "node_control.u8": "uint8[nodes]",
    "node_scope_depth_raw.u16": "uint16[nodes]",
    "node_scope_depth_id.u8": "uint8[nodes]",
    "node_content_tokens_raw.u32": "uint32[nodes]",
    "node_was_truncated.u8": "uint8[nodes]",
    "pair_src.u32": "uint32[semantic_pairs]",
    "pair_dst.u32": "uint32[semantic_pairs]",
    "pair_relation.u8": "uint8[semantic_pairs]",
    "pair_cfg_label.u8": "uint8[semantic_pairs]",
    "message_src.u32": "uint32[message_edges]",
    "message_dst.u32": "uint32[message_edges]",
    "message_relation.u8": "uint8[message_edges]",
    "message_cfg_label.u8": "uint8[message_edges]",
    "message_pair_index.u32": "uint32[message_edges]",
}
ARRAY_TYPECODES = {"u8": "B", "u16": "H", "u32": "I", "u64": "Q"}

_W_SOURCE_INDEX: dict[str, dict[str, Any]] | None = None
_W_DIRECT: Path | None = None
_W_HISTORY: Path | None = None
_W_ARTIFACT_ROOT: Path | None = None
_W_BASE_GRAPH_ROOT: Path | None = None
_W_BASE_SHARDS: int | None = None
_W_GIT_TIMEOUT: int | None = None
_W_TOKENIZER: Any | None = None
_W_POLICY: dict[str, Any] | None = None
_W_ARTIFACT: dict[str, Any] | None = None


def _init_worker(
    source_index: dict[str, dict[str, Any]],
    direct_root: Path,
    history_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    base_shards: int,
    git_timeout: int,
    tokenizer_dir: Path,
    policy: dict[str, Any],
    artifact: dict[str, Any],
) -> None:
    global _W_SOURCE_INDEX, _W_DIRECT, _W_HISTORY, _W_ARTIFACT_ROOT
    global _W_BASE_GRAPH_ROOT, _W_BASE_SHARDS, _W_GIT_TIMEOUT
    global _W_TOKENIZER, _W_POLICY, _W_ARTIFACT
    from transformers import AutoTokenizer

    _W_SOURCE_INDEX = source_index
    _W_DIRECT = direct_root
    _W_HISTORY = history_root
    _W_ARTIFACT_ROOT = artifact_root
    _W_BASE_GRAPH_ROOT = base_graph_root
    _W_BASE_SHARDS = base_shards
    _W_GIT_TIMEOUT = git_timeout
    _W_POLICY = policy
    _W_ARTIFACT = artifact
    _W_TOKENIZER = AutoTokenizer.from_pretrained(
        str(tokenizer_dir), use_fast=True, local_files_only=True
    )
    _W_TOKENIZER.truncation_side = "right"


def _cfg_label_class(label: Any) -> str:
    if label is None:
        return "NONE"
    if not isinstance(label, str):
        raise TypeError(f"CFG label must be string/null, got {type(label).__name__}")
    value = label.strip().lower()
    if not value:
        return "NONE"
    if value == "true":
        return "TRUE"
    if value == "false":
        return "FALSE"
    if value == "fallthrough":
        return "FALLTHROUGH"
    return "SWITCH_CASE"


def _shard_for_target(target_file_id: str, shard_count: int) -> int:
    digest = hashlib.sha256(target_file_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % shard_count


def _array_bytes(value: array) -> memoryview | bytes:
    if sys.byteorder == "little" or value.itemsize == 1:
        return memoryview(value).cast("B")
    copy = array(value.typecode, value)
    copy.byteswap()
    return copy.tobytes()


def _write_array(path: Path, value: array, dtype: str) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    payload = _array_bytes(value)
    digest = hashlib.sha256()
    digest.update(payload)
    with tmp.open("wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    return {
        "dtype": dtype,
        "items": len(value),
        "bytes": path.stat().st_size,
        "sha256": digest.hexdigest(),
    }


def _fsync_dir(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _semantic_pairs(
    sample_id: str, edges: list[dict[str, Any]], node_count: int
) -> tuple[list[tuple[int, int, int, int]], Counter[str]]:
    raw_counts: Counter[str] = Counter()
    unique: dict[tuple[int, int, int], int] = {}

    for edge_index, edge in enumerate(edges):
        relation = edge.get("type")
        if relation not in SEMANTIC_RELATION_IDS:
            raise ValueError(f"{sample_id}: unexpected edge relation {relation!r}")
        src = edge.get("src")
        dst = edge.get("dst")
        if (
            not isinstance(src, int)
            or isinstance(src, bool)
            or not isinstance(dst, int)
            or isinstance(dst, bool)
            or src < 0
            or dst < 0
            or src >= node_count
            or dst >= node_count
        ):
            raise ValueError(f"{sample_id}: invalid edge endpoint at row {edge_index}")
        relation_id = SEMANTIC_RELATION_IDS[relation]
        label_id = (
            CFG_LABEL_IDS[_cfg_label_class(edge.get("label"))]
            if relation == "CFG"
            else CFG_LABEL_IDS["NONE"]
        )
        raw_counts[relation] += 1
        key = (relation_id, src, dst)
        prior = unique.get(key)
        if prior is not None and prior != label_id:
            raise ValueError(
                f"{sample_id}: conflicting CFG labels for semantic pair {key}"
            )
        unique[key] = label_id

    pairs = [
        (relation_id, src, dst, label_id)
        for (relation_id, src, dst), label_id in sorted(unique.items())
    ]
    return pairs, raw_counts


def _model_code_digest(codes: list[str]) -> str:
    digest = hashlib.sha256()
    for code in codes:
        encoded = code.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "little"))
        digest.update(encoded)
    return digest.hexdigest()


def _sample_representation_digest(
    *,
    row: dict[str, Any],
    model_code_sha256: str,
    token_sequences: list[list[int]],
    kind_ids: list[int],
    control_ids: list[int],
    depth_raw: list[int],
    depth_ids: list[int],
    raw_content_lengths: list[int],
    truncated: list[int],
    pairs: list[tuple[int, int, int, int]],
) -> str:
    digest = hashlib.sha256()
    metadata = {
        "sample_id": row["sample_id"],
        "graph_payload_sha256": row["graph_payload_sha256"],
        "statement_graph_hash_v2_sha256": row["statement_graph_hash_v2_sha256"],
        "model_code_sha256": model_code_sha256,
    }
    digest.update(compact_json_bytes(metadata))

    for index, tokens in enumerate(token_sequences):
        digest.update(index.to_bytes(4, "little"))
        digest.update(kind_ids[index].to_bytes(1, "little"))
        digest.update(control_ids[index].to_bytes(1, "little"))
        digest.update(depth_raw[index].to_bytes(2, "little"))
        digest.update(depth_ids[index].to_bytes(1, "little"))
        digest.update(raw_content_lengths[index].to_bytes(4, "little"))
        digest.update(truncated[index].to_bytes(1, "little"))
        digest.update(len(tokens).to_bytes(4, "little"))
        for token_id in tokens:
            digest.update(int(token_id).to_bytes(4, "little"))

    digest.update(len(pairs).to_bytes(4, "little"))
    for relation_id, src, dst, label_id in pairs:
        digest.update(relation_id.to_bytes(1, "little"))
        digest.update(src.to_bytes(4, "little"))
        digest.update(dst.to_bytes(4, "little"))
        digest.update(label_id.to_bytes(1, "little"))
    return digest.hexdigest()


def _new_arrays() -> dict[str, array]:
    return {
        "graph_node_ptr.u64": array(ARRAY_TYPECODES["u64"], [0]),
        "graph_pair_ptr.u64": array(ARRAY_TYPECODES["u64"], [0]),
        "graph_message_ptr.u64": array(ARRAY_TYPECODES["u64"], [0]),
        "node_token_ptr.u64": array(ARRAY_TYPECODES["u64"], [0]),
        "node_token_ids.u32": array(ARRAY_TYPECODES["u32"]),
        "node_kind.u8": array(ARRAY_TYPECODES["u8"]),
        "node_control.u8": array(ARRAY_TYPECODES["u8"]),
        "node_scope_depth_raw.u16": array(ARRAY_TYPECODES["u16"]),
        "node_scope_depth_id.u8": array(ARRAY_TYPECODES["u8"]),
        "node_content_tokens_raw.u32": array(ARRAY_TYPECODES["u32"]),
        "node_was_truncated.u8": array(ARRAY_TYPECODES["u8"]),
        "pair_src.u32": array(ARRAY_TYPECODES["u32"]),
        "pair_dst.u32": array(ARRAY_TYPECODES["u32"]),
        "pair_relation.u8": array(ARRAY_TYPECODES["u8"]),
        "pair_cfg_label.u8": array(ARRAY_TYPECODES["u8"]),
        "message_src.u32": array(ARRAY_TYPECODES["u32"]),
        "message_dst.u32": array(ARRAY_TYPECODES["u32"]),
        "message_relation.u8": array(ARRAY_TYPECODES["u8"]),
        "message_cfg_label.u8": array(ARRAY_TYPECODES["u8"]),
        "message_pair_index.u32": array(ARRAY_TYPECODES["u32"]),
    }


def _append_graph(
    *,
    row: dict[str, Any],
    graph: dict[str, Any],
    model_code_context: Any,
    arrays: dict[str, array],
    graph_ordinal: int,
    shard_index: int,
) -> dict[str, Any]:
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise TypeError(f"{row['sample_id']}: malformed graph")
    if len(nodes) > COMMON_NODE_CAP:
        raise ValueError(f"{row['sample_id']}: node cap violation")
    expected_counts = row["counts"]
    if len(nodes) != expected_counts["nodes"]:
        raise ValueError(f"{row['sample_id']}: node-count drift")
    expected_edges = (
        expected_counts["cfg_edges"]
        + expected_counts["cdg_edges"]
        + expected_counts["ddg_edges"]
    )
    if len(edges) != expected_edges:
        raise ValueError(f"{row['sample_id']}: edge-count drift")

    model_codes: list[str] = []
    kind_ids: list[int] = []
    control_ids: list[int] = []
    depth_raw: list[int] = []
    depth_ids: list[int] = []
    for expected_id, node in enumerate(nodes):
        if node.get("id") != expected_id:
            raise ValueError(
                f"{row['sample_id']}: node id/order drift at {expected_id}"
            )
        kind = node.get("kind")
        if kind not in KIND_IDS:
            raise ValueError(f"{row['sample_id']}:{expected_id}: unknown kind {kind!r}")
        control = node.get("control_type")
        control_key = "<NONE>" if control is None else control
        if control_key not in CONTROL_IDS:
            raise ValueError(
                f"{row['sample_id']}:{expected_id}: unknown control_type {control!r}"
            )
        depth = node.get("scope_depth")
        if (
            not isinstance(depth, int)
            or isinstance(depth, bool)
            or depth < 0
            or depth > 65535
        ):
            raise ValueError(
                f"{row['sample_id']}:{expected_id}: invalid scope_depth {depth!r}"
            )
        model_codes.append(statement_model_code(node, model_code_context).code)
        kind_ids.append(KIND_IDS[kind])
        control_ids.append(CONTROL_IDS[control_key])
        depth_raw.append(depth)
        depth_ids.append(depth if depth <= SCOPE_DEPTH_CAP else SCOPE_DEPTH_OVERFLOW_ID)

    tokenized = _W_TOKENIZER(
        model_codes,
        add_special_tokens=False,
        padding=False,
        truncation=False,
        return_attention_mask=False,
        return_token_type_ids=False,
    )
    content_batches = tokenized["input_ids"]
    if len(content_batches) != len(nodes):
        raise ValueError(f"{row['sample_id']}: tokenizer/node coverage mismatch")

    token_sequences: list[list[int]] = []
    raw_content_lengths: list[int] = []
    truncated: list[int] = []
    for content in content_batches:
        raw_length = len(content)
        clipped = content[:MAX_CONTENT_TOKENS]
        sequence = _W_TOKENIZER.build_inputs_with_special_tokens(clipped)
        if len(sequence) > MAX_SEQUENCE_TOKENS:
            raise ValueError(f"{row['sample_id']}: tokenizer sequence cap violation")
        if len(sequence) != len(clipped) + 2:
            raise ValueError(f"{row['sample_id']}: special-token overhead drift")
        if any(
            not isinstance(token_id, int) or token_id < 0 or token_id > 0xFFFFFFFF
            for token_id in sequence
        ):
            raise ValueError(f"{row['sample_id']}: token id outside uint32")
        token_sequences.append(sequence)
        raw_content_lengths.append(raw_length)
        truncated.append(int(raw_length > MAX_CONTENT_TOKENS))

    pairs, raw_relation_counts = _semantic_pairs(row["sample_id"], edges, len(nodes))
    for relation, key in (
        ("CFG", "cfg_edges"),
        ("CDG", "cdg_edges"),
        ("DDG", "ddg_edges"),
    ):
        if raw_relation_counts[relation] != expected_counts[key]:
            raise ValueError(f"{row['sample_id']}: {relation} edge-count drift")

    node_start = len(arrays["node_kind.u8"])
    pair_start = len(arrays["pair_relation.u8"])
    message_start = len(arrays["message_relation.u8"])
    token_start = len(arrays["node_token_ids.u32"])

    for index, sequence in enumerate(token_sequences):
        arrays["node_token_ids.u32"].extend(sequence)
        arrays["node_token_ptr.u64"].append(len(arrays["node_token_ids.u32"]))
        arrays["node_kind.u8"].append(kind_ids[index])
        arrays["node_control.u8"].append(control_ids[index])
        arrays["node_scope_depth_raw.u16"].append(depth_raw[index])
        arrays["node_scope_depth_id.u8"].append(depth_ids[index])
        arrays["node_content_tokens_raw.u32"].append(raw_content_lengths[index])
        arrays["node_was_truncated.u8"].append(truncated[index])

    reverse_names = {
        SEMANTIC_RELATION_IDS["CFG"]: ("CFG_FWD", "CFG_REV"),
        SEMANTIC_RELATION_IDS["CDG"]: ("CDG_FWD", "CDG_REV"),
        SEMANTIC_RELATION_IDS["DDG"]: ("DDG_FWD", "DDG_REV"),
    }
    for relation_id, src, dst, cfg_label_id in pairs:
        pair_index = len(arrays["pair_relation.u8"])
        arrays["pair_src.u32"].append(src)
        arrays["pair_dst.u32"].append(dst)
        arrays["pair_relation.u8"].append(relation_id)
        arrays["pair_cfg_label.u8"].append(cfg_label_id)

        fwd_name, rev_name = reverse_names[relation_id]
        arrays["message_src.u32"].extend((src, dst))
        arrays["message_dst.u32"].extend((dst, src))
        arrays["message_relation.u8"].extend(
            (MESSAGE_RELATION_IDS[fwd_name], MESSAGE_RELATION_IDS[rev_name])
        )
        arrays["message_cfg_label.u8"].extend((cfg_label_id, cfg_label_id))
        arrays["message_pair_index.u32"].extend((pair_index, pair_index))

    arrays["graph_node_ptr.u64"].append(len(arrays["node_kind.u8"]))
    arrays["graph_pair_ptr.u64"].append(len(arrays["pair_relation.u8"]))
    arrays["graph_message_ptr.u64"].append(len(arrays["message_relation.u8"]))

    model_code_sha = _model_code_digest(model_codes)
    rep_sha = _sample_representation_digest(
        row=row,
        model_code_sha256=model_code_sha,
        token_sequences=token_sequences,
        kind_ids=kind_ids,
        control_ids=control_ids,
        depth_raw=depth_raw,
        depth_ids=depth_ids,
        raw_content_lengths=raw_content_lengths,
        truncated=truncated,
        pairs=pairs,
    )

    return {
        "sample_id": row["sample_id"],
        "target_file_id": row["target_file_id"],
        "graph_source": row["graph_source"],
        "graph_payload_sha256": row["graph_payload_sha256"],
        "statement_graph_hash_v2_sha256": row["statement_graph_hash_v2_sha256"],
        "shard_index": shard_index,
        "graph_ordinal": graph_ordinal,
        "node_start": node_start,
        "node_count": len(nodes),
        "pair_start": pair_start,
        "pair_count": len(pairs),
        "message_start": message_start,
        "message_count": 2 * len(pairs),
        "token_start": token_start,
        "token_count": len(arrays["node_token_ids.u32"]) - token_start,
        "raw_edge_rows": len(edges),
        "parallel_relation_rows_collapsed": len(edges) - len(pairs),
        "truncated_nodes": sum(truncated),
        "model_code_sha256": model_code_sha,
        "representation_sha256": rep_sha,
    }


def _process_target_group(
    group: list[dict[str, Any]],
    *,
    arrays: dict[str, array],
    index_rows: list[dict[str, Any]],
    shard_index: int,
) -> None:
    if not group:
        return
    if any(
        value is None
        for value in (
            _W_SOURCE_INDEX,
            _W_DIRECT,
            _W_HISTORY,
            _W_ARTIFACT_ROOT,
            _W_BASE_GRAPH_ROOT,
            _W_BASE_SHARDS,
            _W_GIT_TIMEOUT,
            _W_TOKENIZER,
            _W_POLICY,
        )
    ):
        raise RuntimeError("representation worker not initialized")

    target_file_id = group[0]["target_file_id"]
    if any(row["target_file_id"] != target_file_id for row in group):
        raise ValueError("mixed target-file group")

    source = exact_target_source_text(
        group[0],
        source_index=_W_SOURCE_INDEX,  # type: ignore[arg-type]
        direct_cache_root=_W_DIRECT,  # type: ignore[arg-type]
        history_cache_root=_W_HISTORY,  # type: ignore[arg-type]
        git_timeout_seconds=_W_GIT_TIMEOUT,  # type: ignore[arg-type]
        cache={},
    )
    context = build_model_code_context(source)

    for row in sorted(group, key=lambda value: value["sample_id"]):
        graph_path = resolve_graph_file(
            row=row,
            artifact_root=_W_ARTIFACT_ROOT,  # type: ignore[arg-type]
            base_graph_root=_W_BASE_GRAPH_ROOT,  # type: ignore[arg-type]
            base_shard_count=_W_BASE_SHARDS,  # type: ignore[arg-type]
        )
        payload = graph_path.read_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        locator = row["graph_locator"]
        if digest != row["graph_payload_sha256"] or digest != locator["sha256"]:
            raise ValueError(f"{row['sample_id']}: graph SHA mismatch")
        graph = json.loads(payload)
        if (
            graph.get("schema_version") != 4
            or graph.get("abstraction") != "statement_ir"
            or graph.get("sample_id") != row["sample_id"]
        ):
            raise ValueError(f"{row['sample_id']}: Statement Graph identity mismatch")
        index_rows.append(
            _append_graph(
                row=row,
                graph=graph,
                model_code_context=context,
                arrays=arrays,
                graph_ordinal=len(index_rows),
                shard_index=shard_index,
            )
        )


def _manifest_counts(
    arrays: dict[str, array], index_rows: list[dict[str, Any]]
) -> dict[str, int]:
    return {
        "graphs": len(index_rows),
        "nodes": len(arrays["node_kind.u8"]),
        "semantic_pairs": len(arrays["pair_relation.u8"]),
        "message_edges": len(arrays["message_relation.u8"]),
        "packed_sequence_tokens": len(arrays["node_token_ids.u32"]),
        "truncated_nodes": sum(arrays["node_was_truncated.u8"]),
    }


def _verify_array_consistency(
    arrays: dict[str, array], index_rows: list[dict[str, Any]]
) -> None:
    graphs = len(index_rows)
    nodes = len(arrays["node_kind.u8"])
    pairs = len(arrays["pair_relation.u8"])
    messages = len(arrays["message_relation.u8"])

    if len(arrays["graph_node_ptr.u64"]) != graphs + 1:
        raise ValueError("graph_node_ptr length mismatch")
    if len(arrays["graph_pair_ptr.u64"]) != graphs + 1:
        raise ValueError("graph_pair_ptr length mismatch")
    if len(arrays["graph_message_ptr.u64"]) != graphs + 1:
        raise ValueError("graph_message_ptr length mismatch")
    if len(arrays["node_token_ptr.u64"]) != nodes + 1:
        raise ValueError("node_token_ptr length mismatch")
    for name in (
        "node_control.u8",
        "node_scope_depth_raw.u16",
        "node_scope_depth_id.u8",
        "node_content_tokens_raw.u32",
        "node_was_truncated.u8",
    ):
        if len(arrays[name]) != nodes:
            raise ValueError(f"{name} length mismatch")
    for name in ("pair_src.u32", "pair_dst.u32", "pair_cfg_label.u8"):
        if len(arrays[name]) != pairs:
            raise ValueError(f"{name} length mismatch")
    for name in (
        "message_src.u32",
        "message_dst.u32",
        "message_cfg_label.u8",
        "message_pair_index.u32",
    ):
        if len(arrays[name]) != messages:
            raise ValueError(f"{name} length mismatch")
    if messages != 2 * pairs:
        raise ValueError("message edge count is not exactly 2x semantic pairs")
    if arrays["graph_node_ptr.u64"][-1] != nodes:
        raise ValueError("graph_node_ptr terminal mismatch")
    if arrays["graph_pair_ptr.u64"][-1] != pairs:
        raise ValueError("graph_pair_ptr terminal mismatch")
    if arrays["graph_message_ptr.u64"][-1] != messages:
        raise ValueError("graph_message_ptr terminal mismatch")
    if arrays["node_token_ptr.u64"][-1] != len(arrays["node_token_ids.u32"]):
        raise ValueError("node_token_ptr terminal mismatch")


def _build_shard(
    job: tuple[
        int,
        int,
        list[list[dict[str, Any]]],
        Path,
        str,
    ],
) -> dict[str, Any]:
    shard_index, shard_count, groups, shards_dir, identity_sha = job
    final_dir = shards_dir / f"shard-{shard_index:03d}-of-{shard_count:03d}"
    tmp_dir = (
        shards_dir / f".shard-{shard_index:03d}-of-{shard_count:03d}.tmp.{os.getpid()}"
    )

    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    tmp_dir.mkdir(parents=True)

    arrays = _new_arrays()
    index_rows: list[dict[str, Any]] = []
    try:
        for group in groups:
            _process_target_group(
                group,
                arrays=arrays,
                index_rows=index_rows,
                shard_index=shard_index,
            )
        # Per-shard index stays in packed graph order. The global lookup index
        # is sorted by sample_id only after all shard offsets are frozen.
        graph_ordinals = [row["graph_ordinal"] for row in index_rows]
        if graph_ordinals != list(range(len(index_rows))):
            raise ValueError("packed graph ordinal drift")

        _verify_array_consistency(arrays, index_rows)

        files: dict[str, dict[str, Any]] = {}
        for name, value in arrays.items():
            dtype = name.rsplit(".", 1)[-1]
            files[name] = _write_array(tmp_dir / name, value, dtype)

        count, digest = write_jsonl(tmp_dir / "sample_index.jsonl", index_rows)
        files["sample_index.jsonl"] = {
            "format": "jsonl",
            "rows": count,
            "bytes": (tmp_dir / "sample_index.jsonl").stat().st_size,
            "sha256": digest,
        }
        counts = _manifest_counts(arrays, index_rows)
        manifest = {
            "schema_version": 1,
            "artifact": _W_ARTIFACT,
            "shard_index": shard_index,
            "shard_count": shard_count,
            "identity_sha256": identity_sha,
            "binary_schema": BINARY_SCHEMA,
            "counts": counts,
            "files": files,
        }
        atomic_write_bytes(tmp_dir / "manifest.json", pretty_json_bytes(manifest))
        manifest_sha = sha256_file(tmp_dir / "manifest.json")
        atomic_write_bytes(
            tmp_dir / "complete.json",
            pretty_json_bytes(
                {
                    "schema_version": 1,
                    "artifact": _W_ARTIFACT,
                    "shard_index": shard_index,
                    "shard_count": shard_count,
                    "identity_sha256": identity_sha,
                    "manifest_sha256": manifest_sha,
                }
            ),
        )
        _fsync_dir(tmp_dir)
        if final_dir.exists():
            shutil.rmtree(final_dir)
        os.replace(tmp_dir, final_dir)
        _fsync_dir(shards_dir)
        return {
            "shard_index": shard_index,
            "relative_path": final_dir.name,
            "complete_sha256": sha256_file(final_dir / "complete.json"),
            "manifest_sha256": manifest_sha,
            **counts,
        }
    except Exception:
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir)
        raise


def _verify_shard(
    shard_dir: Path,
    *,
    shard_index: int,
    shard_count: int,
    identity_sha: str,
    deep: bool,
    artifact: dict[str, Any],
) -> dict[str, Any] | None:
    complete_path = shard_dir / "complete.json"
    manifest_path = shard_dir / "manifest.json"
    if not complete_path.is_file() or not manifest_path.is_file():
        return None
    try:
        complete = json.loads(complete_path.read_text())
        manifest = json.loads(manifest_path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    if (
        complete.get("artifact") != artifact
        or manifest.get("artifact") != artifact
        or complete.get("shard_index") != shard_index
        or complete.get("shard_count") != shard_count
        or complete.get("identity_sha256") != identity_sha
        or complete.get("manifest_sha256") != sha256_file(manifest_path)
        or manifest.get("identity_sha256") != identity_sha
        or manifest.get("shard_index") != shard_index
        or manifest.get("shard_count") != shard_count
    ):
        return None
    if deep:
        for name, record in manifest.get("files", {}).items():
            path = shard_dir / name
            if (
                not path.is_file()
                or path.stat().st_size != record.get("bytes")
                or sha256_file(path) != record.get("sha256")
            ):
                return None
    return {
        "shard_index": shard_index,
        "relative_path": shard_dir.name,
        "complete_sha256": sha256_file(complete_path),
        "manifest_sha256": sha256_file(manifest_path),
        **manifest["counts"],
    }


def _iter_all_index_rows(
    shards_dir: Path, shard_count: int
) -> Iterable[dict[str, Any]]:
    for shard_index in range(shard_count):
        shard_dir = shards_dir / f"shard-{shard_index:03d}-of-{shard_count:03d}"
        yield from iter_jsonl(shard_dir / "sample_index.jsonl")


def materialize(
    *,
    artifact: dict[str, Any],
    identity: dict[str, Any],
    policy: dict[str, Any],
    groups: dict[str, list[dict[str, Any]]],
    source_index: dict[str, dict[str, Any]],
    expected_ids: set[str],
    expected_nodes: int,
    expected_pairs: int,
    expected_truncated_nodes: int,
    producer_sources: dict[str, str],
    direct_cache_root: Path,
    history_cache_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    tokenizer_dir: Path,
    output_dir: Path,
    workers: int,
    shard_count: int,
    base_shards: int,
    git_timeout: int,
) -> None:
    """Resume-safe, label-blind graph packing over a frozen qualified universe.

    Dataset wrappers establish source membership and verify native metadata.
    Only graph evidence may enter workers or published representation indexes.
    """
    from concurrent.futures import ProcessPoolExecutor, as_completed

    from pipeline.output_lock import acquire_output_lock

    if min(workers, shard_count, base_shards, git_timeout) <= 0:
        raise ValueError("workers/shards/Git timeout must be positive")
    if (output_dir / "_COMPLETE.json").exists():
        raise FileExistsError(f"completed artifact is immutable: {output_dir}")
    if sum(map(len, groups.values())) != len(expected_ids):
        raise ValueError("materialization group/sample coverage mismatch")
    if set(groups) - set(source_index):
        raise ValueError("missing source targets in plan")
    if (
        artifact != ARTIFACT
        or identity.get("artifact") != ARTIFACT
        or identity.get("dataset") not in DATASETS
        or identity.get("content_identity") != CONTENT_IDENTITY
        or identity.get("packing_contract") != PACK_CONTRACT
        or "expected_split_counts" in identity
    ):
        raise ValueError("unified label-blind representation contract mismatch")

    identity_payload = pretty_json_bytes(identity)
    identity_sha = hashlib.sha256(identity_payload).hexdigest()
    lock = acquire_output_lock(output_dir)
    try:
        if (output_dir / "_COMPLETE.json").exists():
            raise FileExistsError(f"completed artifact is immutable: {output_dir}")
        output_dir.mkdir(parents=True, exist_ok=True)
        identity_path = output_dir / "run_identity.json"
        if identity_path.exists():
            if identity_path.read_bytes() != identity_payload:
                raise ValueError("partial materialization input identity mismatch")
        else:
            atomic_write_bytes(identity_path, identity_payload)

        shards_dir = output_dir / "shards"
        shards_dir.mkdir(exist_ok=True)
        shard_groups: list[list[list[dict[str, Any]]]] = [
            [] for _ in range(shard_count)
        ]
        for target_id in sorted(groups):
            shard_groups[_shard_for_target(target_id, shard_count)].append(
                [
                    {
                        key: value
                        for key, value in row.items()
                        if key not in {"label", "orig_split"}
                    }
                    for row in groups[target_id]
                ]
            )
        completed: dict[int, dict[str, Any]] = {}
        pending: list[int] = []
        for shard_index in range(shard_count):
            shard_dir = shards_dir / f"shard-{shard_index:03d}-of-{shard_count:03d}"
            record = _verify_shard(
                shard_dir,
                shard_index=shard_index,
                shard_count=shard_count,
                identity_sha=identity_sha,
                artifact=artifact,
                deep=True,
            )
            if record is None:
                # A failed or interrupted incomplete shard has no authority.
                if shard_dir.exists():
                    shutil.rmtree(shard_dir)
                pending.append(shard_index)
            else:
                completed[shard_index] = record
        for path in shards_dir.glob(".shard-*.tmp.*"):
            if path.is_dir():
                shutil.rmtree(path)

        print(
            f"{artifact['name']}: samples={len(expected_ids)} "
            f"targets={len(groups)} completed={len(completed)} "
            f"pending={len(pending)} workers={workers}",
            flush=True,
        )
        initargs = (
            source_index,
            direct_cache_root,
            history_cache_root,
            artifact_root,
            base_graph_root,
            base_shards,
            git_timeout,
            tokenizer_dir,
            policy,
            artifact,
        )
        jobs = {
            index: (index, shard_count, shard_groups[index], shards_dir, identity_sha)
            for index in pending
        }
        if pending and workers == 1:
            _init_worker(*initargs)
            for index in pending:
                completed[index] = _build_shard(jobs[index])
                print(
                    f"representation shard {len(completed)}/{shard_count}: "
                    f"{index} graphs={completed[index]['graphs']}",
                    flush=True,
                )
        elif pending:
            with ProcessPoolExecutor(
                max_workers=min(workers, len(pending)),
                initializer=_init_worker,
                initargs=initargs,
            ) as executor:
                futures = {
                    executor.submit(_build_shard, jobs[index]): index
                    for index in pending
                }
                for future in as_completed(futures):
                    index = futures[future]
                    completed[index] = future.result()
                    print(
                        f"representation shard {len(completed)}/{shard_count}: "
                        f"{index} graphs={completed[index]['graphs']}",
                        flush=True,
                    )

        records = []
        for index in range(shard_count):
            record = _verify_shard(
                shards_dir / f"shard-{index:03d}-of-{shard_count:03d}",
                shard_index=index,
                shard_count=shard_count,
                identity_sha=identity_sha,
                artifact=artifact,
                deep=False,
            )
            if record is None:
                raise ValueError(f"invalid completed shard {index}")
            records.append(record)

        rows = sorted(
            _iter_all_index_rows(shards_dir, shard_count),
            key=lambda row: row["sample_id"],
        )
        if (
            len(rows) != len(expected_ids)
            or {row["sample_id"] for row in rows} != expected_ids
        ):
            raise ValueError("canonical global sample-index coverage mismatch")
        if any("label" in row or "orig_split" in row for row in rows):
            raise ValueError("label/split leaked into graph representation index")
        totals = {
            key: sum(record[key] for record in records)
            for key in (
                "graphs",
                "nodes",
                "semantic_pairs",
                "message_edges",
                "packed_sequence_tokens",
                "truncated_nodes",
            )
        }
        if (
            totals["graphs"] != len(expected_ids)
            or totals["nodes"] != expected_nodes
            or totals["semantic_pairs"] != expected_pairs
            or totals["message_edges"] != 2 * expected_pairs
            or totals["truncated_nodes"] != expected_truncated_nodes
        ):
            raise ValueError("frozen census/materialized tensor totals mismatch")

        count, index_sha = write_jsonl(output_dir / "sample_index.jsonl", rows)
        manifest = {
            "schema_version": 1,
            "artifact": artifact,
            "identity_sha256": identity_sha,
            "shard_policy": SHARD_POLICY,
            "binary_schema": BINARY_SCHEMA,
            "content_identity": CONTENT_IDENTITY,
            "shards": records,
            "totals": totals,
            "scope": {
                "universe": identity["universe"]["name"],
                "protocol_scope": identity["universe"]["protocol_scope"],
                "samples": count,
            },
            "sample_index": {
                "rows": count,
                "bytes": (output_dir / "sample_index.jsonl").stat().st_size,
                "sha256": index_sha,
            },
            "policy_sha256": identity["policy_sha256"],
        }
        provenance = {
            "artifact": artifact,
            "inputs": identity["inputs"],
            "producer_sources": producer_sources,
        }
        atomic_write_bytes(output_dir / "manifest.json", pretty_json_bytes(manifest))
        atomic_write_bytes(
            output_dir / "provenance.json", pretty_json_bytes(provenance)
        )
        atomic_write_bytes(
            output_dir / "_COMPLETE.json",
            pretty_json_bytes(
                {
                    "schema_version": 1,
                    "artifact": artifact,
                    "identity_sha256": identity_sha,
                    "manifest_sha256": sha256_file(output_dir / "manifest.json"),
                    "provenance_sha256": sha256_file(output_dir / "provenance.json"),
                    "sample_index_sha256": index_sha,
                    "shards": shard_count,
                    "samples": count,
                }
            ),
        )
        _fsync_dir(output_dir)
    finally:
        lock.close()


def verify(output_dir: Path, *, artifact: dict[str, Any], deep: bool = False) -> None:
    """Check exact completed shard manifests; deep mode hashes binary payloads."""
    required = (
        "run_identity.json",
        "manifest.json",
        "provenance.json",
        "sample_index.jsonl",
        "_COMPLETE.json",
    )
    for name in required:
        if not (output_dir / name).is_file():
            raise FileNotFoundError(f"incomplete representation output: {name}")
    complete = json.loads((output_dir / "_COMPLETE.json").read_text())
    manifest = json.loads((output_dir / "manifest.json").read_text())
    identity = json.loads((output_dir / "run_identity.json").read_text())
    provenance = json.loads((output_dir / "provenance.json").read_text())
    if (
        complete.get("artifact") != artifact
        or manifest.get("artifact") != artifact
        or identity.get("artifact") != artifact
        or provenance.get("artifact") != artifact
        or complete.get("identity_sha256")
        != sha256_file(output_dir / "run_identity.json")
        or complete.get("manifest_sha256") != sha256_file(output_dir / "manifest.json")
        or complete.get("sample_index_sha256")
        != sha256_file(output_dir / "sample_index.jsonl")
        or complete.get("provenance_sha256")
        != sha256_file(output_dir / "provenance.json")
        or identity.get("inputs") != provenance.get("inputs")
        or manifest.get("identity_sha256") != complete["identity_sha256"]
        or manifest.get("policy_sha256") != identity["policy_sha256"]
        or manifest.get("sample_index", {}).get("sha256")
        != complete["sample_index_sha256"]
    ):
        raise ValueError("representation completion/manifest identity mismatch")
    if (
        identity.get("dataset") not in DATASETS
        or identity.get("content_identity") != CONTENT_IDENTITY
        or identity.get("packing_contract") != PACK_CONTRACT
        or manifest.get("content_identity") != CONTENT_IDENTITY
        or "expected_split_counts" in identity
        or "splits" in manifest.get("scope", {})
        or "labels" in manifest.get("scope", {})
    ):
        raise ValueError("representation graph-only contract mismatch")
    sample_ids: set[str] = set()
    for row in iter_jsonl(output_dir / "sample_index.jsonl"):
        sid = row.get("sample_id")
        if (
            not isinstance(sid, str)
            or not sid
            or sid in sample_ids
            or "label" in row
            or "orig_split" in row
            or not isinstance(row.get("representation_sha256"), str)
            or len(row["representation_sha256"]) != 64
        ):
            raise ValueError("representation graph-only index mismatch")
        sample_ids.add(sid)
    if len(sample_ids) != complete["samples"]:
        raise ValueError("representation sample ID coverage mismatch")

    count = complete["shards"]
    records = []
    for index in range(count):
        rec = _verify_shard(
            output_dir / "shards" / f"shard-{index:03d}-of-{count:03d}",
            shard_index=index,
            shard_count=count,
            identity_sha=complete["identity_sha256"],
            artifact=artifact,
            deep=deep,
        )
        if rec is None:
            raise ValueError(f"representation shard verification failed: {index}")
        records.append(rec)
    if (
        sum(row["graphs"] for row in records) != complete["samples"]
        or complete["samples"] != manifest["scope"]["samples"]
        or complete["samples"] != manifest["sample_index"]["rows"]
        or sum(row["nodes"] for row in records) != manifest["totals"]["nodes"]
        or sum(row["semantic_pairs"] for row in records)
        != manifest["totals"]["semantic_pairs"]
    ):
        raise ValueError("materialization graph/node/pair count mismatch")
