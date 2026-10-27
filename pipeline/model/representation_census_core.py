"""Dataset-neutral Statement Graph representation census helpers."""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from pipeline.artifact_io import (
    atomic_write_bytes,
    iter_jsonl,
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

SCHEMA_VERSION = 1
KIND_VOCAB = (
    "parameter",
    "declaration",
    "for_init",
    "predicate",
    "switch",
    "for_update",
    "statement",
    "return",
)
RELATIONS = ("CFG", "CDG", "DDG")
CFG_LABEL_CLASSES = ("NONE", "TRUE", "FALSE", "FALLTHROUGH", "SWITCH_CASE")
TOKEN_CAP_CANDIDATES = (64, 128, 192, 256, 384, 512, 768, 1024)
# Bump when tokenization/graph observation or shard semantics change;
# a source-only refactor must not change the resumable input identity.
PROCESSING_CONTRACT = {
    "name": "statement_graph_representation_census",
    "version": 1,
}
SHARD_POLICY = {
    "name": "sha256_target_file_id_mod_shards",
    "version": 1,
    "group_unit": "target_file_id",
}

_W_SOURCE_INDEX: dict[str, dict[str, Any]] | None = None
_W_DIRECT: Path | None = None
_W_HISTORY: Path | None = None
_W_ARTIFACT_ROOT: Path | None = None
_W_BASE_GRAPH_ROOT: Path | None = None
_W_BASE_SHARDS: int | None = None
_W_GIT_TIMEOUT: int | None = None
_W_TOKENIZER: Any | None = None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_ids(path: Path) -> list[str]:
    values: list[str] = []
    seen: set[str] = set()
    with path.open(encoding="utf-8") as handle:
        for line_number, raw in enumerate(handle, 1):
            value = raw.rstrip("\n")
            if not value:
                raise ValueError(f"{path}:{line_number}: empty sample id")
            if value in seen:
                raise ValueError(f"{path}:{line_number}: duplicate sample id {value}")
            seen.add(value)
            values.append(value)
    return values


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
    if shard_count <= 0:
        raise ValueError("shard_count must be positive")
    digest = hashlib.sha256(target_file_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % shard_count


def _merge_counter_dict(target: Counter[str], values: dict[str, int]) -> None:
    for key, value in values.items():
        target[str(key)] += int(value)


def _nearest_rank_from_histogram(histogram: Counter[str], q: float) -> int:
    if not 0 < q <= 1:
        raise ValueError("q must be in (0, 1]")
    total = sum(histogram.values())
    if total <= 0:
        raise ValueError("empty histogram")
    rank = max(1, math.ceil(q * total))
    seen = 0
    for key, count in sorted(histogram.items(), key=lambda item: int(item[0])):
        seen += count
        if seen >= rank:
            return int(key)
    raise AssertionError("nearest-rank histogram traversal failed")


def _tokenizer_identity(
    tokenizer_dir: Path, *, repo_id: str, revision: str
) -> dict[str, Any]:
    import tokenizers as tokenizers_package
    import transformers as transformers_package
    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(
        str(tokenizer_dir), use_fast=True, local_files_only=True
    )
    files: dict[str, dict[str, Any]] = {}
    for path in sorted(tokenizer_dir.iterdir(), key=lambda value: value.name):
        if not path.is_file() or path.name.startswith("."):
            continue
        files[path.name] = {
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }
    config_path = tokenizer_dir / "config.json"
    model_config = json.loads(config_path.read_text()) if config_path.is_file() else {}
    empty_content = tokenizer.encode("", add_special_tokens=False)
    empty_with_special = tokenizer.encode("", add_special_tokens=True)
    return {
        "repo_id": repo_id,
        "revision": revision,
        "class": tokenizer.__class__.__name__,
        "is_fast": bool(tokenizer.is_fast),
        "special_tokens_map": tokenizer.special_tokens_map,
        "empty_content_token_count": len(empty_content),
        "empty_with_special_token_count": len(empty_with_special),
        "model_max_position_embeddings": model_config.get("max_position_embeddings"),
        "tokenizer_model_max_length": tokenizer.model_max_length,
        "files": files,
        "packages": {
            "transformers": transformers_package.__version__,
            "tokenizers": tokenizers_package.__version__,
        },
    }


def _init_worker(
    source_index: dict[str, dict[str, Any]],
    direct_root: Path,
    history_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    base_shards: int,
    git_timeout: int,
    tokenizer_dir: Path,
) -> None:
    global \
        _W_SOURCE_INDEX, \
        _W_DIRECT, \
        _W_HISTORY, \
        _W_ARTIFACT_ROOT, \
        _W_BASE_GRAPH_ROOT, \
        _W_BASE_SHARDS, \
        _W_GIT_TIMEOUT, \
        _W_TOKENIZER
    from transformers import AutoTokenizer

    _W_SOURCE_INDEX = source_index
    _W_DIRECT = direct_root
    _W_HISTORY = history_root
    _W_ARTIFACT_ROOT = artifact_root
    _W_BASE_GRAPH_ROOT = base_graph_root
    _W_BASE_SHARDS = base_shards
    _W_GIT_TIMEOUT = git_timeout
    _W_TOKENIZER = AutoTokenizer.from_pretrained(
        str(tokenizer_dir), use_fast=True, local_files_only=True
    )


def _process_target(group: list[dict[str, Any]]) -> list[dict[str, Any]]:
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
        )
    ):
        raise RuntimeError("worker not initialized")
    if not group:
        return []

    target_file_id = group[0]["target_file_id"]
    if any(row.get("target_file_id") != target_file_id for row in group):
        raise ValueError("mixed target_file_id in census work group")

    source = exact_target_source_text(
        group[0],
        source_index=_W_SOURCE_INDEX,  # type: ignore[arg-type]
        direct_cache_root=_W_DIRECT,  # type: ignore[arg-type]
        history_cache_root=_W_HISTORY,  # type: ignore[arg-type]
        git_timeout_seconds=_W_GIT_TIMEOUT,  # type: ignore[arg-type]
        cache={},
    )
    model_code_context = build_model_code_context(source)

    output: list[dict[str, Any]] = []
    for row in sorted(group, key=lambda value: value["sample_id"]):
        graph_path = resolve_graph_file(
            row=row,
            artifact_root=_W_ARTIFACT_ROOT,  # type: ignore[arg-type]
            base_graph_root=_W_BASE_GRAPH_ROOT,  # type: ignore[arg-type]
            base_shard_count=_W_BASE_SHARDS,  # type: ignore[arg-type]
        )
        payload = graph_path.read_bytes()
        payload_sha = hashlib.sha256(payload).hexdigest()
        locator = row.get("graph_locator")
        if not isinstance(locator, dict):
            raise TypeError(f"{row['sample_id']}: missing graph locator")
        if payload_sha != row.get("graph_payload_sha256") or payload_sha != locator.get(
            "sha256"
        ):
            raise ValueError(f"{row['sample_id']}: graph SHA mismatch")

        graph = json.loads(payload)
        if (
            graph.get("schema_version") != 4
            or graph.get("abstraction") != "statement_ir"
        ):
            raise ValueError(f"{row['sample_id']}: unexpected Statement Graph schema")
        if graph.get("sample_id") != row["sample_id"]:
            raise ValueError(f"{row['sample_id']}: graph sample id mismatch")
        nodes = graph.get("nodes")
        edges = graph.get("edges")
        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise TypeError(f"{row['sample_id']}: malformed graph lists")

        expected_counts = row.get("counts")
        if not isinstance(expected_counts, dict):
            raise TypeError(f"{row['sample_id']}: missing effective counts")
        if len(nodes) != expected_counts.get("nodes"):
            raise ValueError(f"{row['sample_id']}: node-count drift")

        kind_counts: Counter[str] = Counter()
        control_counts: Counter[str] = Counter()
        depth_counts: Counter[str] = Counter()
        model_code_bytes = 0
        model_code_chars = 0
        empty_model_code_nodes = 0
        whitespace_only_model_code_nodes = 0
        unresolved_line_comment_markers = 0
        max_scope_depth = 0
        model_codes: list[str] = []

        for expected_id, node in enumerate(nodes):
            if not isinstance(node, dict):
                raise TypeError(f"{row['sample_id']}: node is not object")
            node_id = node.get("id")
            if node_id != expected_id:
                raise ValueError(
                    f"{row['sample_id']}: node id/order drift at {expected_id}: {node_id!r}"
                )
            kind = node.get("kind")
            if not isinstance(kind, str):
                raise TypeError(f"{row['sample_id']}:{node_id}: invalid kind")
            kind_counts[kind] += 1

            control = node.get("control_type")
            if control is None:
                control_key = "<NONE>"
            elif isinstance(control, str) and control:
                control_key = control
            else:
                raise TypeError(f"{row['sample_id']}:{node_id}: invalid control_type")
            control_counts[control_key] += 1

            depth = node.get("scope_depth")
            if not isinstance(depth, int) or isinstance(depth, bool) or depth < 0:
                raise TypeError(f"{row['sample_id']}:{node_id}: invalid scope_depth")
            depth_counts[str(depth)] += 1
            max_scope_depth = max(max_scope_depth, depth)

            model = statement_model_code(node, model_code_context)
            code = model.code
            encoded = code.encode("utf-8")
            model_code_bytes += len(encoded)
            model_code_chars += len(code)
            if code == "":
                empty_model_code_nodes += 1
            if code.strip() == "":
                whitespace_only_model_code_nodes += 1
            unresolved_line_comment_markers += (
                model.source_line_comments_unresolved_in_node_code
            )
            model_codes.append(code)

        token_length_counts: Counter[str] = Counter()
        token_special_overhead_counts: Counter[str] = Counter()
        max_content_tokens = 0
        if model_codes:
            tokenized = _W_TOKENIZER(
                model_codes,
                add_special_tokens=False,
                padding=False,
                truncation=False,
                return_attention_mask=False,
                return_token_type_ids=False,
            )
            input_ids = tokenized["input_ids"]
            if len(input_ids) != len(model_codes):
                raise ValueError(f"{row['sample_id']}: tokenizer batch-size drift")
            for token_ids in input_ids:
                content_tokens = len(token_ids)
                with_special = len(
                    _W_TOKENIZER.build_inputs_with_special_tokens(token_ids)
                )
                overhead = with_special - content_tokens
                if overhead < 0:
                    raise ValueError(
                        f"{row['sample_id']}: negative special-token overhead"
                    )
                token_length_counts[str(content_tokens)] += 1
                token_special_overhead_counts[str(overhead)] += 1
                max_content_tokens = max(max_content_tokens, content_tokens)

        relation_raw_counts: Counter[str] = Counter()
        relation_pairs: dict[str, set[tuple[int, int]]] = {
            relation: set() for relation in RELATIONS
        }
        cfg_label_counts: Counter[str] = Counter()

        for edge_index, edge in enumerate(edges):
            if not isinstance(edge, dict):
                raise TypeError(f"{row['sample_id']}: edge {edge_index} is not object")
            relation = edge.get("type")
            if relation not in RELATIONS:
                raise ValueError(
                    f"{row['sample_id']}: unexpected relation {relation!r}"
                )
            src = edge.get("src")
            dst = edge.get("dst")
            if (
                not isinstance(src, int)
                or isinstance(src, bool)
                or not isinstance(dst, int)
                or isinstance(dst, bool)
                or src < 0
                or dst < 0
                or src >= len(nodes)
                or dst >= len(nodes)
            ):
                raise ValueError(
                    f"{row['sample_id']}: invalid edge endpoint at row {edge_index}"
                )
            relation_raw_counts[relation] += 1
            relation_pairs[relation].add((src, dst))
            if relation == "CFG":
                cfg_label_counts[_cfg_label_class(edge.get("label"))] += 1

        for relation, key in (
            ("CFG", "cfg_edges"),
            ("CDG", "cdg_edges"),
            ("DDG", "ddg_edges"),
        ):
            if relation_raw_counts[relation] != expected_counts.get(key):
                raise ValueError(f"{row['sample_id']}: {relation} edge-count drift")
        if sum(relation_raw_counts.values()) != len(edges):
            raise ValueError(f"{row['sample_id']}: total edge-count drift")

        unique_pair_counts = {
            relation: len(relation_pairs[relation]) for relation in RELATIONS
        }
        output.append(
            {
                "sample_id": row["sample_id"],
                "label": row["label"],
                "orig_split": row["orig_split"],
                "target_file_id": target_file_id,
                "graph_source": row.get("graph_source"),
                "graph_payload_sha256": payload_sha,
                "statement_graph_hash_v2_sha256": row.get(
                    "statement_graph_hash_v2_sha256"
                ),
                "nodes": len(nodes),
                "edges": len(edges),
                "raw_relation_rows": {
                    relation: relation_raw_counts[relation] for relation in RELATIONS
                },
                "unique_semantic_pairs": unique_pair_counts,
                "parallel_relation_rows": {
                    relation: relation_raw_counts[relation]
                    - unique_pair_counts[relation]
                    for relation in RELATIONS
                },
                "kind_counts": dict(sorted(kind_counts.items())),
                "control_type_counts": dict(sorted(control_counts.items())),
                "scope_depth_counts": dict(
                    sorted(depth_counts.items(), key=lambda item: int(item[0]))
                ),
                "max_scope_depth": max_scope_depth,
                "cfg_label_class_counts": {
                    key: cfg_label_counts[key] for key in CFG_LABEL_CLASSES
                },
                "model_code_utf8_bytes": model_code_bytes,
                "model_code_characters": model_code_chars,
                "empty_model_code_nodes": empty_model_code_nodes,
                "whitespace_only_model_code_nodes": whitespace_only_model_code_nodes,
                "model_code_unresolved_line_comment_markers": unresolved_line_comment_markers,
                "content_token_length_counts": dict(
                    sorted(token_length_counts.items(), key=lambda item: int(item[0]))
                ),
                "special_token_overhead_counts": dict(
                    sorted(
                        token_special_overhead_counts.items(),
                        key=lambda item: int(item[0]),
                    )
                ),
                "max_content_tokens": max_content_tokens,
            }
        )
    return output


def _shard_paths(
    work_dir: Path, shard_index: int, shard_count: int
) -> tuple[Path, Path]:
    stem = f"shard-{shard_index:03d}-of-{shard_count:03d}"
    return work_dir / f"{stem}.jsonl", work_dir / f"{stem}.complete.json"


def _valid_completed_shard(
    work_dir: Path,
    shard_index: int,
    shard_count: int,
    identity_sha256: str,
) -> bool:
    data_path, complete_path = _shard_paths(work_dir, shard_index, shard_count)
    if not data_path.is_file() or not complete_path.is_file():
        return False
    try:
        complete = json.loads(complete_path.read_text())
    except (OSError, json.JSONDecodeError):
        return False
    return (
        complete.get("schema_version") == 1
        and complete.get("shard_index") == shard_index
        and complete.get("shard_count") == shard_count
        and complete.get("identity_sha256") == identity_sha256
        and complete.get("rows_sha256") == sha256_file(data_path)
    )


def _write_shard(
    *,
    shard_index: int,
    shard_count: int,
    groups: list[list[dict[str, Any]]],
    work_dir: Path,
    identity_sha256: str,
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for group in groups:
        rows.extend(_process_target(group))
    rows.sort(key=lambda row: row["sample_id"])
    data_path, complete_path = _shard_paths(work_dir, shard_index, shard_count)
    count, rows_sha = write_jsonl(data_path, rows)
    complete = {
        "schema_version": 1,
        "shard_index": shard_index,
        "shard_count": shard_count,
        "target_files": len(groups),
        "rows": count,
        "rows_sha256": rows_sha,
        "identity_sha256": identity_sha256,
    }
    atomic_write_bytes(complete_path, pretty_json_bytes(complete))
    return complete


def _process_shard_job(
    job: tuple[int, int, list[list[dict[str, Any]]], Path, str],
) -> dict[str, Any]:
    shard_index, shard_count, groups, work_dir, identity_sha256 = job
    return _write_shard(
        shard_index=shard_index,
        shard_count=shard_count,
        groups=groups,
        work_dir=work_dir,
        identity_sha256=identity_sha256,
    )


def _iter_shard_rows(work_dir: Path, shard_count: int) -> Iterable[dict[str, Any]]:
    for shard_index in range(shard_count):
        data_path, _ = _shard_paths(work_dir, shard_index, shard_count)
        yield from iter_jsonl(data_path)


def materialize_census_shards(
    *,
    output_dir: Path,
    identity: dict[str, Any],
    groups: dict[str, list[dict[str, Any]]],
    expected_ids: list[str],
    source_index: dict[str, dict[str, Any]],
    direct_cache_root: Path,
    history_cache_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    tokenizer_dir: Path,
    base_shards: int,
    git_timeout: int,
    workers: int,
    shard_count: int,
    progress_name: str,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Resume valid target-file shards, then freeze one complete sample census.

    Called inside the dataset producer's output lock. Protocol validation,
    summary semantics, provenance and final completion stay dataset-specific.
    """
    if min(workers, shard_count, base_shards, git_timeout) <= 0:
        raise ValueError("workers/shards/git-timeout must be positive")
    if len(expected_ids) != len(set(expected_ids)):
        raise ValueError("duplicate census universe IDs")

    identity_payload = pretty_json_bytes(identity)
    identity_sha = _sha256_bytes(identity_payload)
    output_dir.mkdir(parents=True, exist_ok=True)
    identity_path = output_dir / "run_identity.json"
    if identity_path.exists():
        if identity_path.read_bytes() != identity_payload:
            raise ValueError(
                "existing census work has a different frozen input identity"
            )
    else:
        atomic_write_bytes(identity_path, identity_payload)

    work_dir = output_dir / ".work"
    work_dir.mkdir(exist_ok=True)
    shard_groups: list[list[list[dict[str, Any]]]] = [
        [] for _ in range(shard_count)
    ]
    for target in sorted(groups):
        shard_groups[_shard_for_target(target, shard_count)].append(groups[target])

    pending = [
        index
        for index in range(shard_count)
        if not _valid_completed_shard(work_dir, index, shard_count, identity_sha)
    ]
    completed_before = shard_count - len(pending)
    print(
        f"{progress_name}: samples={len(expected_ids)} "
        f"target_files={len(groups)} shards={shard_count} "
        f"completed_shards={completed_before} pending_shards={len(pending)} "
        f"workers={workers}",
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
    )
    if pending:
        if workers == 1:
            _init_worker(*initargs)
            for done, index in enumerate(pending, 1):
                record = _write_shard(
                    shard_index=index,
                    shard_count=shard_count,
                    groups=shard_groups[index],
                    work_dir=work_dir,
                    identity_sha256=identity_sha,
                )
                print(
                    f"{progress_name} shard complete: "
                    f"{completed_before + done}/{shard_count} "
                    f"shard={index} rows={record['rows']}",
                    flush=True,
                )
        else:
            jobs = {
                index: (
                    index,
                    shard_count,
                    shard_groups[index],
                    work_dir,
                    identity_sha,
                )
                for index in pending
            }
            with ProcessPoolExecutor(
                max_workers=min(workers, len(pending)),
                initializer=_init_worker,
                initargs=initargs,
            ) as executor:
                futures = {
                    executor.submit(_process_shard_job, job): index
                    for index, job in jobs.items()
                }
                for done, future in enumerate(as_completed(futures), 1):
                    index = futures[future]
                    record = future.result()
                    print(
                        f"{progress_name} shard complete: "
                        f"{completed_before + done}/{shard_count} "
                        f"shard={index} rows={record['rows']}",
                        flush=True,
                    )

    for index in range(shard_count):
        if not _valid_completed_shard(work_dir, index, shard_count, identity_sha):
            raise ValueError(f"incomplete/invalid census shard {index}")

    rows = sorted(
        _iter_shard_rows(work_dir, shard_count),
        key=lambda row: row["sample_id"],
    )
    if (
        len(rows) != len(expected_ids)
        or {row["sample_id"] for row in rows} != set(expected_ids)
    ):
        raise ValueError("merged census coverage mismatch")

    count, digest = write_jsonl(output_dir / "sample_census.jsonl", rows)
    return rows, {"sample_census.jsonl": {"rows": count, "sha256": digest}}


def _validated_census_payload(
    output_dir: Path, artifact: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Validate a prepared census before allowing any completion marker."""
    summary_path = output_dir / "summary.json"
    identity_path = output_dir / "run_identity.json"
    provenance_path = output_dir / "provenance.json"
    for path in (summary_path, identity_path, provenance_path):
        if not path.is_file():
            raise FileNotFoundError(f"incomplete representation census: {path}")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    identity = json.loads(identity_path.read_text(encoding="utf-8"))
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    sources = provenance.get("producer_sources")
    completed_inputs = provenance.get("completed_upstream_sha256")
    if (
        summary.get("artifact") != artifact
        or identity.get("artifact") != artifact
        or provenance.get("artifact") != artifact
        or identity.get("processing_contract") != PROCESSING_CONTRACT
        or provenance.get("processing_contract") != PROCESSING_CONTRACT
        or not isinstance(identity.get("upstream"), dict)
        or provenance.get("inputs") != identity["upstream"]
        or not isinstance(sources, dict)
        or not sources
        or not isinstance(completed_inputs, dict)
        or not completed_inputs
        or any(
            not isinstance(v, str)
            or len(v) != 64
            or any(c not in "0123456789abcdef" for c in v)
            for v in completed_inputs.values()
        )
        or any(
            not isinstance(v, str)
            or len(v) != 64
            or any(c not in "0123456789abcdef" for c in v)
            for v in sources.values()
        )
        or summary.get("scope", {}).get("samples") != identity.get("sample_count")
    ):
        raise ValueError("representation census contract/provenance mismatch")
    outputs = summary.get("outputs")
    if (
        not isinstance(outputs, dict)
        or set(outputs) != {"sample_census.jsonl"}
        or outputs["sample_census.jsonl"].get("rows")
        != summary["scope"]["samples"]
    ):
        raise ValueError("representation census output manifest/count mismatch")
    for name, record in outputs.items():
        if (
            not isinstance(name, str)
            or Path(name).name != name
            or not isinstance(record, dict)
            or not isinstance(record.get("sha256"), str)
            or not isinstance(record.get("rows"), int)
        ):
            raise ValueError("invalid representation census output manifest")
        path = output_dir / name
        if not path.is_file() or sha256_file(path) != record["sha256"]:
            raise ValueError(f"representation census output hash mismatch: {name}")
    return summary, identity, provenance


def publish_completed_census(output_dir: Path, artifact: dict[str, Any]) -> None:
    """Publish completion last, after integrity checks and scratch cleanup."""
    complete_path = output_dir / "_COMPLETE.json"
    if complete_path.exists():
        raise FileExistsError(f"immutable representation census: {complete_path}")
    summary, identity, provenance = _validated_census_payload(output_dir, artifact)
    work_dir = output_dir / ".work"
    if work_dir.is_dir():
        import shutil

        shutil.rmtree(work_dir)
    if work_dir.exists():
        raise ValueError("representation census work directory was not removed")
    complete = {
        "schema_version": 1,
        "artifact": artifact,
        "samples": summary["scope"]["samples"],
        "summary_sha256": sha256_file(output_dir / "summary.json"),
        "provenance_sha256": sha256_file(output_dir / "provenance.json"),
        "run_identity_sha256": sha256_file(output_dir / "run_identity.json"),
        "outputs": {
            name: record["sha256"]
            for name, record in sorted(summary["outputs"].items())
        },
    }
    atomic_write_bytes(complete_path, pretty_json_bytes(complete))
    verify_completed_census(output_dir, artifact)


def verify_completed_census(output_dir: Path, artifact: dict[str, Any]) -> None:
    """One fail-closed validator for both datasets' current census contracts."""
    marker = output_dir / "_COMPLETE.json"
    if not marker.is_file():
        raise FileNotFoundError(f"incomplete representation census: {marker}")
    if (output_dir / ".work").exists():
        raise ValueError("completed representation census retains scratch shards")
    summary, identity, provenance = _validated_census_payload(output_dir, artifact)
    complete = json.loads(marker.read_text(encoding="utf-8"))
    if (
        complete.get("schema_version") != 1
        or complete.get("artifact") != artifact
        or complete.get("samples") != summary["scope"]["samples"]
        or complete.get("run_identity_sha256")
        != sha256_file(output_dir / "run_identity.json")
        or complete.get("summary_sha256")
        != sha256_file(output_dir / "summary.json")
        or complete.get("provenance_sha256")
        != sha256_file(output_dir / "provenance.json")
        or complete.get("outputs")
        != {
            name: record["sha256"]
            for name, record in sorted(summary["outputs"].items())
        }
    ):
        raise ValueError("representation census completion checksum mismatch")


def _build_summary(
    rows: list[dict[str, Any]],
    *,
    tokenizer_identity: dict[str, Any],
    universe_name: str,
    protocol_scope: str,
    universe_ids_sha256: str,
    effective_rows_sha256: str,
    effective_summary_sha256: str,
    effective_complete_sha256: str,
    protocol_summary_sha256: str,
    protocol_complete_sha256: str,
    plan_sha256: str,
    shard_count: int,
    outputs: dict[str, dict[str, Any]],
    artifact: dict[str, Any],
) -> dict[str, Any]:
    kind_counts: Counter[str] = Counter()
    control_counts: Counter[str] = Counter()
    depth_counts: Counter[str] = Counter()
    cfg_label_counts: Counter[str] = Counter()
    splits: Counter[str] = Counter()
    labels: Counter[str] = Counter()
    split_labels: dict[str, Counter[str]] = defaultdict(Counter)
    graph_sources: Counter[str] = Counter()
    relation_rows: Counter[str] = Counter()
    semantic_pairs: Counter[str] = Counter()
    parallel_rows: Counter[str] = Counter()
    token_length_counts: Counter[str] = Counter()
    token_special_overhead_counts: Counter[str] = Counter()

    total_nodes = 0
    total_edges = 0
    total_model_bytes = 0
    total_model_chars = 0
    empty_nodes = 0
    whitespace_only_nodes = 0
    unresolved_line_comments = 0
    max_depth = 0

    for row in rows:
        _merge_counter_dict(kind_counts, row["kind_counts"])
        _merge_counter_dict(control_counts, row["control_type_counts"])
        _merge_counter_dict(depth_counts, row["scope_depth_counts"])
        _merge_counter_dict(cfg_label_counts, row["cfg_label_class_counts"])
        _merge_counter_dict(relation_rows, row["raw_relation_rows"])
        _merge_counter_dict(semantic_pairs, row["unique_semantic_pairs"])
        _merge_counter_dict(parallel_rows, row["parallel_relation_rows"])
        _merge_counter_dict(token_length_counts, row["content_token_length_counts"])
        _merge_counter_dict(
            token_special_overhead_counts, row["special_token_overhead_counts"]
        )
        split = str(row["orig_split"])
        label = str(row["label"])
        splits[split] += 1
        labels[label] += 1
        split_labels[split][label] += 1
        graph_sources[str(row["graph_source"])] += 1
        total_nodes += int(row["nodes"])
        total_edges += int(row["edges"])
        total_model_bytes += int(row["model_code_utf8_bytes"])
        total_model_chars += int(row["model_code_characters"])
        empty_nodes += int(row["empty_model_code_nodes"])
        whitespace_only_nodes += int(row["whitespace_only_model_code_nodes"])
        unresolved_line_comments += int(
            row["model_code_unresolved_line_comment_markers"]
        )
        max_depth = max(max_depth, int(row["max_scope_depth"]))

    unexpected_kinds = sorted(set(kind_counts) - set(KIND_VOCAB))
    missing_kind_values = [kind for kind in KIND_VOCAB if kind not in kind_counts]
    unexpected_cfg_labels = sorted(set(cfg_label_counts) - set(CFG_LABEL_CLASSES))
    if unexpected_kinds or unexpected_cfg_labels:
        raise ValueError(
            f"closed-world vocabulary mismatch: kinds={unexpected_kinds}, "
            f"cfg_labels={unexpected_cfg_labels}"
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "artifact": artifact,
        "model_code_policy": MODEL_CODE_POLICY,
        "node_kind_contract": {
            "ordered_vocab": list(KIND_VOCAB),
            "missing_observed_values": missing_kind_values,
            "counts": {kind: kind_counts[kind] for kind in KIND_VOCAB},
        },
        "control_type_census": {
            "none_sentinel": "<NONE>",
            "observed_values": sorted(control_counts),
            "counts": dict(sorted(control_counts.items())),
        },
        "scope_depth_census": {
            "max": max_depth,
            "histogram": dict(
                sorted(depth_counts.items(), key=lambda item: int(item[0]))
            ),
        },
        "cfg_label_contract": {
            "ordered_classes": list(CFG_LABEL_CLASSES),
            "counts": {
                label_class: cfg_label_counts[label_class]
                for label_class in CFG_LABEL_CLASSES
            },
            "switch_case_rule": "any nonempty CFG label other than true/false/fallthrough",
        },
        "relation_census": {
            "raw_edge_rows": {
                relation: relation_rows[relation] for relation in RELATIONS
            },
            "unique_semantic_directed_pairs": {
                relation: semantic_pairs[relation] for relation in RELATIONS
            },
            "parallel_rows_collapsed_by_binary_pair_target": {
                relation: parallel_rows[relation] for relation in RELATIONS
            },
        },
        "scope": {
            "universe": universe_name,
            "protocol_scope": protocol_scope,
            "samples": len(rows),
            "splits": dict(sorted(splits.items())),
            "labels": dict(sorted(labels.items())),
            "split_labels": {
                split: dict(sorted(values.items()))
                for split, values in sorted(split_labels.items())
            },
            "graph_sources": dict(sorted(graph_sources.items())),
            "nodes": total_nodes,
            "edges": total_edges,
        },
        "model_code_census": {
            "utf8_bytes": total_model_bytes,
            "characters": total_model_chars,
            "empty_nodes": empty_nodes,
            "whitespace_only_nodes": whitespace_only_nodes,
            "unresolved_line_comment_markers": unresolved_line_comments,
        },
        "tokenizer_census": {
            "identity": tokenizer_identity,
            "content_token_lengths": {
                "nodes": sum(token_length_counts.values()),
                "max": max((int(key) for key in token_length_counts), default=0),
                "nearest_rank": {
                    "p50": _nearest_rank_from_histogram(token_length_counts, 0.50),
                    "p90": _nearest_rank_from_histogram(token_length_counts, 0.90),
                    "p95": _nearest_rank_from_histogram(token_length_counts, 0.95),
                    "p99": _nearest_rank_from_histogram(token_length_counts, 0.99),
                    "p99_9": _nearest_rank_from_histogram(token_length_counts, 0.999),
                },
                "candidate_caps": {
                    str(cap): {
                        "nodes_over_cap": sum(
                            count
                            for key, count in token_length_counts.items()
                            if int(key) > cap
                        ),
                        "fraction_over_cap": (
                            sum(
                                count
                                for key, count in token_length_counts.items()
                                if int(key) > cap
                            )
                            / sum(token_length_counts.values())
                        ),
                    }
                    for cap in TOKEN_CAP_CANDIDATES
                },
                "histogram": dict(
                    sorted(
                        token_length_counts.items(),
                        key=lambda item: int(item[0]),
                    )
                ),
            },
            "special_token_overhead_histogram": dict(
                sorted(
                    token_special_overhead_counts.items(),
                    key=lambda item: int(item[0]),
                )
            ),
        },
        "sharding": {
            "policy": SHARD_POLICY,
            "shards": shard_count,
            "work_shards_removed_after_success": True,
        },
        "inputs": {
            "universe_ids_sha256": universe_ids_sha256,
            "effective_rows_sha256": effective_rows_sha256,
            "effective_summary_sha256": effective_summary_sha256,
            "effective_complete_sha256": effective_complete_sha256,
            "protocol_summary_sha256": protocol_summary_sha256,
            "protocol_complete_sha256": protocol_complete_sha256,
            "plan_sha256": plan_sha256,
        },
        "outputs": outputs,
    }
