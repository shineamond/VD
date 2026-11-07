from __future__ import annotations

import collections
from concurrent.futures import ProcessPoolExecutor
import hashlib
import io
import json
import re
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

import numpy as np

from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file


IMPLEMENTATION = {"name": "deepdfa_graph", "version": 2}
CACHE_ARTIFACT = {"name": "deepdfa_cfg_graph_cache", "version": 1}
VOCAB_ARTIFACT = {"name": "deepdfa_abstract_dataflow_vocab", "version": 1}

FEATURE_KEYS = ("api", "datatype", "literal", "operator")
ASSIGNMENT_TYPES = (
    "<operator>.assignmentDivision",
    "<operator>.assignmentExponentiation",
    "<operator>.assignmentPlus",
    "<operator>.assignmentMinus",
    "<operator>.assignmentModulo",
    "<operator>.assignmentMultiplication",
    "<operator>.preIncrement",
    "<operator>.preDecrement",
    "<operator>.postIncrement",
    "<operator>.postDecrement",
    "<operator>.assignment",
    "<operator>.assignmentOr",
    "<operator>.assignmentAnd",
    "<operator>.assignmentXor",
    "<operator>.assignmentArithmeticShiftRight",
    "<operator>.assignmentLogicalShiftRight",
    "<operator>.assignmentShiftLeft",
)
_DATATYPE_ARGUMENT_INDEX = {
    "<operator>.indirectIndexAccess": 1,
    "<operator>.indirectFieldAccess": 1,
    "<operator>.indirection": 1,
    "<operator>.fieldAccess": 1,
    "<operator>.postIncrement": 1,
    "<operator>.postDecrement": 1,
    "<operator>.preIncrement": 1,
    "<operator>.preDecrement": 1,
    "<operator>.addressOf": 1,
    "<operator>.cast": 2,
    "<operator>.addition": 1,
}
_DOT_EDGE_RE = re.compile(r'^\s*"([^"]+)"\s*->\s*"([^"]+)"')
_OPERATOR_RE = re.compile(r"<operator>\.(.*)")


@dataclass(frozen=True)
class RawSampleLocator:
    sample_id: str
    split: str
    label: int
    shard_index: int
    target_file_id: str
    archive_relative_path: str
    archive_sha256: str
    member_prefix: str
    files_sha256: Mapping[str, str]


@dataclass
class ParsedGraph:
    sample_id: str
    label: int
    node_raw_ids: list[str]
    edge_src: np.ndarray
    edge_dst: np.ndarray
    raw_features: dict[str, dict[str, list[str]]]
    assignment_nodes: int
    assignment_feature_failures: int

    @property
    def node_count(self) -> int:
        return len(self.node_raw_ids)

    @property
    def edge_count_without_self_loops(self) -> int:
        return int(self.edge_src.size) - self.node_count


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _json_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def parse_ast_nodes(payload: bytes) -> tuple[dict[str, dict[str, Any]], list[str]]:
    nodes: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for line_number, raw in enumerate(payload.decode("utf-8").splitlines(), start=1):
        if not raw:
            continue
        row = json.loads(raw)
        raw_id = str(row.get("raw_id", ""))
        if not raw_id:
            raise ValueError(f"ast_nodes.jsonl line {line_number}: missing raw_id")
        if raw_id in nodes:
            raise ValueError(f"ast_nodes.jsonl duplicate raw_id {raw_id}")
        label = row.get("label")
        if not isinstance(label, str) or not label:
            raise ValueError(f"ast_nodes.jsonl {raw_id}: invalid label")
        nodes[raw_id] = {
            "label": label,
            "code": "" if row.get("code") is None else str(row.get("code")),
            "line_start": row.get("line_start"),
            "line_end": row.get("line_end"),
            "order": row.get("order"),
            "ref_id": row.get("ref_id"),
            "name": "" if row.get("name") is None else str(row.get("name")),
            "type_full_name": (
                "" if row.get("type_full_name") is None else str(row.get("type_full_name"))
            ),
        }
        order.append(raw_id)
    if not nodes:
        raise ValueError("ast_nodes.jsonl contains no nodes")
    return nodes, order


def parse_dot_edges(payload: bytes) -> list[tuple[str, str]]:
    edges: list[tuple[str, str]] = []
    for raw in payload.decode("utf-8", errors="strict").splitlines():
        match = _DOT_EDGE_RE.match(raw)
        if match:
            edges.append((match.group(1), match.group(2)))
    return edges


def _children_by_parent(
    ast_edges: Sequence[tuple[str, str]],
    nodes: Mapping[str, Mapping[str, Any]],
) -> dict[str, list[str]]:
    children: dict[str, list[str]] = collections.defaultdict(list)
    for parent, child in ast_edges:
        if parent in nodes and child in nodes:
            children[parent].append(child)
    for parent in list(children):
        children[parent].sort(
            key=lambda child: (
                int(nodes[child]["order"]) if isinstance(nodes[child].get("order"), int) else 1 << 30,
                child,
            )
        )
    return dict(children)


def _argument_map(
    node_id: str,
    children: Mapping[str, Sequence[str]],
    nodes: Mapping[str, Mapping[str, Any]],
) -> dict[int, str]:
    result: dict[int, str] = {}
    for child in children.get(node_id, ()):
        order = nodes[child].get("order")
        if isinstance(order, int):
            result[int(order)] = child
    return result


def _recurse_datatype(
    node_id: str,
    *,
    children: Mapping[str, Sequence[str]],
    nodes: Mapping[str, Mapping[str, Any]],
) -> str:
    attr = nodes[node_id]
    if attr["label"] == "IDENTIFIER":
        return str(attr["type_full_name"])
    if attr["label"] == "CALL" and attr["name"] in _DATATYPE_ARGUMENT_INDEX:
        args = _argument_map(node_id, children, nodes)
        wanted = _DATATYPE_ARGUMENT_INDEX[str(attr["name"])]
        if wanted not in args:
            raise KeyError(f"missing argument {wanted} for {attr['name']}")
        child = args[wanted]
        child_attr = nodes[child]
        if child_attr["label"] == "IDENTIFIER":
            return str(child_attr["type_full_name"])
        if child_attr["label"] == "CALL":
            return _recurse_datatype(child, children=children, nodes=nodes)
        raise NotImplementedError(
            f"datatype recursion cannot handle {child_attr['label']} under {attr['name']}"
        )
    raise NotImplementedError(
        f"datatype recursion cannot handle {attr['label']} {attr['name']}"
    )


def _raw_datatype(
    node_id: str,
    *,
    children: Mapping[str, Sequence[str]],
    nodes: Mapping[str, Mapping[str, Any]],
) -> str:
    attr = nodes[node_id]
    if attr["label"] == "LOCAL":
        return str(attr["type_full_name"])
    if attr["label"] == "CALL" and (
        attr["name"] in ASSIGNMENT_TYPES or attr["name"] == "<operator>.cast"
    ):
        args = _argument_map(node_id, children, nodes)
        if 1 not in args:
            raise KeyError(f"missing LHS argument for {attr['name']}")
        return _recurse_datatype(args[1], children=children, nodes=nodes)
    raise NotImplementedError(
        f"raw datatype cannot handle {attr['label']} {attr['name']}"
    )


def _descendants(
    root: str,
    children: Mapping[str, Sequence[str]],
    nodes: Mapping[str, Mapping[str, Any]],
) -> Iterator[str]:
    stack = list(reversed(children.get(root, ())))
    seen: set[str] = set()
    while stack:
        node_id = stack.pop()
        if node_id in seen:
            continue
        seen.add(node_id)
        if nodes[node_id]["label"] == "METHOD":
            continue
        yield node_id
        stack.extend(reversed(children.get(node_id, ())))


def extract_raw_features(
    nodes: Mapping[str, Mapping[str, Any]],
    ast_edges: Sequence[tuple[str, str]],
) -> tuple[dict[str, dict[str, list[str]]], int, int]:
    children = _children_by_parent(ast_edges, nodes)
    result: dict[str, dict[str, list[str]]] = {}
    assignments = 0
    failures = 0
    for node_id, attr in nodes.items():
        if attr["label"] != "CALL" or attr["name"] not in ASSIGNMENT_TYPES:
            continue
        assignments += 1
        features = {key: [] for key in FEATURE_KEYS}
        try:
            features["datatype"].append(
                _raw_datatype(node_id, children=children, nodes=nodes)
            )
            for descendant in _descendants(node_id, children, nodes):
                desc = nodes[descendant]
                if desc["label"] == "LITERAL":
                    features["literal"].append(str(desc["code"]))
                if desc["label"] == "CALL":
                    match = _OPERATOR_RE.fullmatch(str(desc["name"]))
                    if match:
                        operator = match.group(1)
                        if operator != "indirection":
                            features["operator"].append(operator)
                    else:
                        features["api"].append(str(desc["name"]))
        except Exception:
            failures += 1
        if any(features.values()):
            for key in FEATURE_KEYS:
                features[key] = sorted(set(features[key]))
            result[node_id] = features
    return result, assignments, failures


def build_cfg(
    *,
    sample_id: str,
    label: int,
    nodes: Mapping[str, Mapping[str, Any]],
    node_order: Sequence[str],
    cfg_edges: Sequence[tuple[str, str]],
    raw_features: dict[str, dict[str, list[str]]],
    assignment_nodes: int,
    assignment_feature_failures: int,
) -> ParsedGraph:
    # Mirror feature_extraction(group=False, graph_type="cfg") after upstream
    # lineNumber coercion: retain AST-known endpoints connected by CFG edges,
    # deduplicate edges, then add one self-loop per retained node.
    dedup_edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    for src, dst in cfg_edges:
        edge = (src, dst)
        if edge not in seen_edges:
            seen_edges.add(edge)
            dedup_edges.append(edge)

    cfg_endpoint_ids = {value for edge in dedup_edges for value in edge}
    retained = [
        node_id
        for node_id in node_order
        if node_id in cfg_endpoint_ids and node_id in nodes
    ]
    retained_set = set(retained)
    filtered_edges = [
        (src, dst)
        for src, dst in dedup_edges
        if src in retained_set and dst in retained_set
    ]
    if not retained or not filtered_edges:
        raise ValueError(
            f"{sample_id}: DeepDFA CFG requires at least one edge and connected CFG nodes"
        )
    index = {node_id: i for i, node_id in enumerate(retained)}
    # The released DeepDFA Scala exporter writes each edge as
    # [inNode.id, outNode.id], then dbize_graphs.py calls
    # dgl.graph((innode, outnode)). Therefore the artifact sends messages
    # opposite the natural Joern/DOT edge direction. Preserve that quirk.
    edge_src = [index[dst] for src, dst in filtered_edges]
    edge_dst = [index[src] for src, dst in filtered_edges]
    # DGL artifact calls dgl.add_self_loop() unconditionally.
    edge_src.extend(range(len(retained)))
    edge_dst.extend(range(len(retained)))
    return ParsedGraph(
        sample_id=sample_id,
        label=int(label),
        node_raw_ids=retained,
        edge_src=np.asarray(edge_src, dtype=np.int32),
        edge_dst=np.asarray(edge_dst, dtype=np.int32),
        raw_features=raw_features,
        assignment_nodes=assignment_nodes,
        assignment_feature_failures=assignment_feature_failures,
    )


def parse_raw_sample(
    *,
    sample_id: str,
    label: int,
    ast_nodes_payload: bytes,
    ast_dot_payload: bytes,
    cfg_dot_payload: bytes,
) -> ParsedGraph:
    nodes, node_order = parse_ast_nodes(ast_nodes_payload)
    ast_edges = parse_dot_edges(ast_dot_payload)
    cfg_edges = parse_dot_edges(cfg_dot_payload)
    raw_features, assignments, failures = extract_raw_features(nodes, ast_edges)
    return build_cfg(
        sample_id=sample_id,
        label=label,
        nodes=nodes,
        node_order=node_order,
        cfg_edges=cfg_edges,
        raw_features=raw_features,
        assignment_nodes=assignments,
        assignment_feature_failures=failures,
    )


def load_raw_locators(
    *,
    merged_rows_path: Path,
    wanted_ids: set[str],
    label_blind: bool = False,
    authorized_splits: Mapping[str, str] | None = None,
    authorized_labels: Mapping[str, int] | None = None,
) -> dict[str, RawSampleLocator]:
    result: dict[str, RawSampleLocator] = {}
    sample_re = re.compile(r'"sample_id"\s*:\s*"([^"]+)"')
    with merged_rows_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            match = sample_re.search(line)
            if match is None:
                raise ValueError("raw Joern merged row missing sample_id")
            sample_id = match.group(1)
            if sample_id not in wanted_ids:
                continue
            row = json.loads(line)
            if sample_id in result:
                raise ValueError(f"duplicate raw locator for {sample_id}")
            if row.get("terminal_status") != "target_method_resolved":
                raise ValueError(
                    f"{sample_id}: raw Joern status {row.get('terminal_status')!r}"
                )
            locator = row.get("raw_locator")
            if not isinstance(locator, dict):
                raise ValueError(f"{sample_id}: missing raw locator")
            if authorized_splits is not None:
                split = authorized_splits.get(sample_id)
                if split not in {"train", "valid", "test"}:
                    raise ValueError(f"{sample_id}: missing authorized graph split")
            else:
                split = str(row["orig_split"])
            if label_blind:
                # TEST score-only never reads the raw producer's label.
                label = 0
            elif authorized_labels is not None:
                if sample_id not in authorized_labels:
                    raise ValueError(f"{sample_id}: missing frozen TRAIN/VALID label")
                label = int(authorized_labels[sample_id])
            else:
                label = int(row["label"])
            result[sample_id] = RawSampleLocator(
                sample_id=sample_id,
                split=split,
                label=label,
                shard_index=int(locator["shard_index"]),
                target_file_id=str(locator["target_file_id"]),
                archive_relative_path=str(locator["archive_relative_path"]),
                archive_sha256=str(locator["archive_sha256"]),
                member_prefix=str(locator["member_prefix"]),
                files_sha256=dict(locator["files_sha256"]),
            )
    missing = sorted(wanted_ids - set(result))
    if missing:
        raise ValueError(f"raw Joern locator coverage missing {len(missing)} samples")
    return result


def _archive_path(
    *,
    raw_shards_dir: Path,
    shard_count: int,
    locator: RawSampleLocator,
) -> Path:
    return (
        raw_shards_dir
        / f"shard-{locator.shard_index}-of-{shard_count}"
        / "target_files"
        / locator.target_file_id
        / locator.archive_relative_path
    )


def _group_locators_by_archive(
    locators: Iterable[RawSampleLocator],
    *,
    raw_shards_dir: Path,
    shard_count: int,
) -> list[tuple[Path, list[RawSampleLocator]]]:
    grouped: dict[Path, list[RawSampleLocator]] = collections.defaultdict(list)
    for locator in locators:
        grouped[
            _archive_path(
                raw_shards_dir=raw_shards_dir,
                shard_count=shard_count,
                locator=locator,
            )
        ].append(locator)
    return [
        (path, sorted(rows, key=lambda row: row.sample_id))
        for path, rows in sorted(grouped.items(), key=lambda item: str(item[0]))
    ]


def _parse_archive_group(
    task: tuple[Path, list[RawSampleLocator], bool],
) -> list[ParsedGraph]:
    archive_path, rows, verify_checksums = task
    required = ("ast_nodes.jsonl", "ast.dot", "cfg.dot")
    if not archive_path.is_file():
        raise FileNotFoundError(archive_path)
    expected_archive_sha = {row.archive_sha256 for row in rows}
    if len(expected_archive_sha) != 1:
        raise ValueError(f"{archive_path}: inconsistent archive SHA across locators")
    if verify_checksums and sha256_file(archive_path) != next(iter(expected_archive_sha)):
        raise ValueError(f"{archive_path}: raw archive checksum mismatch")

    parsed: list[ParsedGraph] = []
    with tarfile.open(archive_path, "r:gz") as tar:
        for row in rows:
            payloads: dict[str, bytes] = {}
            for filename in required:
                member_name = f"{row.member_prefix}/{filename}"
                member = tar.getmember(member_name)
                extracted = tar.extractfile(member)
                if extracted is None:
                    raise ValueError(f"{member_name}: tar member is not a file")
                payload = extracted.read()
                if verify_checksums:
                    expected = row.files_sha256.get(filename)
                    if expected is None or _sha256_bytes(payload) != expected:
                        raise ValueError(f"{row.sample_id}: {filename} checksum mismatch")
                payloads[filename] = payload
            parsed.append(
                parse_raw_sample(
                    sample_id=row.sample_id,
                    label=row.label,
                    ast_nodes_payload=payloads["ast_nodes.jsonl"],
                    ast_dot_payload=payloads["ast.dot"],
                    cfg_dot_payload=payloads["cfg.dot"],
                )
            )
    return parsed


def iter_parsed_graphs(
    *,
    locators: Sequence[RawSampleLocator],
    raw_shards_dir: Path,
    shard_count: int,
    verify_checksums: bool,
    workers: int = 1,
) -> Iterator[ParsedGraph]:
    groups = _group_locators_by_archive(
        locators, raw_shards_dir=raw_shards_dir, shard_count=shard_count
    )
    tasks = [(path, rows, verify_checksums) for path, rows in groups]
    if workers <= 1:
        for task in tasks:
            yield from _parse_archive_group(task)
        return

    with ProcessPoolExecutor(max_workers=int(workers)) as pool:
        for parsed in pool.map(_parse_archive_group, tasks, chunksize=1):
            yield from parsed


def _atomic_save_npy(path: Path, values: np.ndarray) -> str:
    buffer = io.BytesIO()
    np.save(buffer, values, allow_pickle=False)
    atomic_write_bytes(path, buffer.getvalue())
    return sha256_file(path)


def _ordered_top(counter: collections.Counter[str], limit: int) -> list[str]:
    if limit <= 0:
        raise ValueError("vocabulary limit must be positive")
    # Stable tie break avoids pandas/version-dependent ordering.
    return [
        value
        for value, _ in sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:limit]
    ]


def _category_signature(
    key: str,
    raw_values: Sequence[str],
    *,
    atomic_vocab: set[str],
) -> str:
    mapped = sorted(
        set(value if value in atomic_vocab else "UNKNOWN" for value in raw_values)
    )
    return json.dumps({key: mapped}, sort_keys=True, separators=(",", ":"))


def build_vocabularies(
    *,
    train_locators: Sequence[RawSampleLocator],
    raw_shards_dir: Path,
    shard_count: int,
    atomic_limit: int,
    category_limit: int,
    workers: int = 1,
) -> dict[str, Any]:
    atomic_counts = {key: collections.Counter() for key in FEATURE_KEYS}
    raw_tuple_counts = {key: collections.Counter() for key in FEATURE_KEYS}
    extraction_stats = collections.Counter()
    for graph in iter_parsed_graphs(
        locators=train_locators,
        raw_shards_dir=raw_shards_dir,
        shard_count=shard_count,
        verify_checksums=False,
        workers=workers,
    ):
        extraction_stats["graphs"] += 1
        extraction_stats["nodes"] += graph.node_count
        extraction_stats["edges_without_self_loops"] += graph.edge_count_without_self_loops
        extraction_stats["assignment_nodes"] += graph.assignment_nodes
        extraction_stats["assignment_feature_failures"] += graph.assignment_feature_failures
        for features in graph.raw_features.values():
            for key in FEATURE_KEYS:
                values = tuple(sorted(set(features[key])))
                atomic_counts[key].update(values)
                raw_tuple_counts[key][values] += 1

    atomic_values = {
        key: _ordered_top(atomic_counts[key], atomic_limit) for key in FEATURE_KEYS
    }
    category_counts = {key: collections.Counter() for key in FEATURE_KEYS}
    for key in FEATURE_KEYS:
        atomic_vocab = set(atomic_values[key])
        for raw_values, count in raw_tuple_counts[key].items():
            signature = _category_signature(
                key, raw_values, atomic_vocab=atomic_vocab
            )
            category_counts[key][signature] += int(count)

    category_values = {
        key: _ordered_top(category_counts[key], category_limit) for key in FEATURE_KEYS
    }
    return {
        "atomic_limit": int(atomic_limit),
        "category_limit": int(category_limit),
        "atomic_values": atomic_values,
        "category_values": category_values,
        "train_extraction_stats": dict(extraction_stats),
    }


def write_vocab_artifact(
    *,
    output_dir: Path,
    vocabulary: Mapping[str, Any],
    source_identity: Mapping[str, Any],
) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    vocab_path = output_dir / "vocab.json"
    payload = {
        "schema_version": 1,
        "artifact": VOCAB_ARTIFACT,
        "implementation": IMPLEMENTATION,
        "feature_keys": list(FEATURE_KEYS),
        "no_definition_id": 0,
        "unknown_category_id": 1,
        "first_known_category_id": 2,
        "source_identity": dict(source_identity),
        **dict(vocabulary),
    }
    if vocab_path.is_file():
        existing = json.loads(vocab_path.read_text(encoding="utf-8"))
        if existing != payload:
            raise ValueError("completed DeepDFA vocab identity mismatch")
    else:
        atomic_write_bytes(vocab_path, pretty_json_bytes(payload))
    complete = {
        "schema_version": 1,
        "artifact": VOCAB_ARTIFACT,
        "vocab_sha256": sha256_file(vocab_path),
    }
    complete_path = output_dir / "_COMPLETE.json"
    if complete_path.is_file():
        if json.loads(complete_path.read_text()) != complete:
            raise ValueError("DeepDFA vocab completion mismatch")
    else:
        atomic_write_bytes(complete_path, pretty_json_bytes(complete))
    return payload


def load_vocab_artifact(output_dir: Path) -> dict[str, Any]:
    vocab_path = output_dir / "vocab.json"
    complete_path = output_dir / "_COMPLETE.json"
    payload = json.loads(vocab_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if payload.get("artifact") != VOCAB_ARTIFACT or complete.get("artifact") != VOCAB_ARTIFACT:
        raise ValueError("DeepDFA vocab artifact identity mismatch")
    if complete.get("vocab_sha256") != sha256_file(vocab_path):
        raise ValueError("DeepDFA vocab checksum mismatch")
    return payload


def encode_node_features(
    graph: ParsedGraph,
    vocabulary: Mapping[str, Any],
) -> np.ndarray:
    result = np.zeros((graph.node_count, len(FEATURE_KEYS)), dtype=np.uint16)
    raw_to_index = {raw_id: index for index, raw_id in enumerate(graph.node_raw_ids)}
    for feature_index, key in enumerate(FEATURE_KEYS):
        atomic_vocab = set(vocabulary["atomic_values"][key])
        category_map = {
            signature: index + 2
            for index, signature in enumerate(vocabulary["category_values"][key])
        }
        for raw_id, features in graph.raw_features.items():
            node_index = raw_to_index.get(raw_id)
            if node_index is None:
                continue
            signature = _category_signature(
                key, features[key], atomic_vocab=atomic_vocab
            )
            result[node_index, feature_index] = category_map.get(signature, 1)
    return result


def build_encoded_cache(
    *,
    split: str,
    locators: Sequence[RawSampleLocator],
    expected_ids: Sequence[str],
    expected_labels: Mapping[str, int],
    raw_shards_dir: Path,
    shard_count: int,
    vocabulary: Mapping[str, Any],
    output_dir: Path,
    source_identity: Mapping[str, Any],
    verify_checksums: bool,
    workers: int = 1,
    label_blind: bool = False,
) -> dict[str, Any]:
    if label_blind and split != "test":
        raise ValueError("label-blind graph cache only allowed on TEST")
    if split not in {"train", "valid", "test"}:
        raise ValueError(f"unsupported split {split}")
    expected = list(expected_ids)
    if len(expected) != len(set(expected)):
        raise ValueError(f"{split}: duplicate expected IDs")
    locator_by_id = {row.sample_id: row for row in locators}
    if set(locator_by_id) != set(expected):
        raise ValueError(f"{split}: locator coverage differs from expected IDs")
    for sample_id in expected:
        locator = locator_by_id[sample_id]
        if locator.split != split:
            raise ValueError(f"{sample_id}: raw split mismatch {locator.split} != {split}")
        if int(locator.label) != int(expected_labels[sample_id]):
            raise ValueError(f"{sample_id}: raw label differs from frozen policy")

    stats = collections.Counter()
    index_by_id = {sample_id: i for i, sample_id in enumerate(expected)}
    feature_parts: list[np.ndarray | None] = [None] * len(expected)
    edge_src_parts: list[np.ndarray | None] = [None] * len(expected)
    edge_dst_parts: list[np.ndarray | None] = [None] * len(expected)
    seen: set[str] = set()
    for graph in iter_parsed_graphs(
        locators=list(locator_by_id.values()),
        raw_shards_dir=raw_shards_dir,
        shard_count=shard_count,
        verify_checksums=verify_checksums,
        workers=workers,
    ):
        if graph.sample_id in seen:
            raise ValueError(f"{split}: duplicate parsed graph {graph.sample_id}")
        seen.add(graph.sample_id)
        index = index_by_id[graph.sample_id]
        feature_parts[index] = encode_node_features(graph, vocabulary)
        edge_src_parts[index] = graph.edge_src
        edge_dst_parts[index] = graph.edge_dst
        stats["graphs"] += 1
        stats["nodes"] += graph.node_count
        stats["edges_without_self_loops"] += graph.edge_count_without_self_loops
        stats["assignment_nodes"] += graph.assignment_nodes
        stats["assignment_feature_failures"] += graph.assignment_feature_failures
    if seen != set(expected):
        raise ValueError(f"{split}: parsed graph coverage mismatch")

    graph_ptr = np.zeros(len(expected) + 1, dtype=np.int64)
    edge_ptr = np.zeros(len(expected) + 1, dtype=np.int64)
    labels = np.zeros(len(expected), dtype=np.uint8)
    for i, sample_id in enumerate(expected):
        features_i = feature_parts[i]
        edge_src_i = edge_src_parts[i]
        edge_dst_i = edge_dst_parts[i]
        if features_i is None or edge_src_i is None or edge_dst_i is None:
            raise ValueError(f"{split}: missing encoded graph {sample_id}")
        graph_ptr[i + 1] = graph_ptr[i] + int(features_i.shape[0])
        edge_ptr[i + 1] = edge_ptr[i] + int(edge_src_i.size)
        labels[i] = int(expected_labels[sample_id])

    feature_parts_final = [value for value in feature_parts if value is not None]
    edge_src_parts_final = [value for value in edge_src_parts if value is not None]
    edge_dst_parts_final = [value for value in edge_dst_parts if value is not None]

    features = np.concatenate(feature_parts_final, axis=0)
    edge_src = np.concatenate(edge_src_parts_final, axis=0)
    edge_dst = np.concatenate(edge_dst_parts_final, axis=0)
    output_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "graph_ptr.npy": _atomic_save_npy(output_dir / "graph_ptr.npy", graph_ptr),
        "edge_ptr.npy": _atomic_save_npy(output_dir / "edge_ptr.npy", edge_ptr),
        "edge_src.npy": _atomic_save_npy(output_dir / "edge_src.npy", edge_src),
        "edge_dst.npy": _atomic_save_npy(output_dir / "edge_dst.npy", edge_dst),
        "features.npy": _atomic_save_npy(output_dir / "features.npy", features),
        "labels.npy": _atomic_save_npy(output_dir / "labels.npy", labels),
    }
    sample_ids_path = output_dir / "sample_ids.json"
    atomic_write_bytes(sample_ids_path, pretty_json_bytes(expected))
    files["sample_ids.json"] = sha256_file(sample_ids_path)
    identity_payload = {
        "artifact": CACHE_ARTIFACT,
        "implementation": IMPLEMENTATION,
        "split": split,
        "source_identity": dict(source_identity),
        "vocab_sha256": _json_hash(vocabulary),
        "sample_count": len(expected),
        "label_blind_test": bool(label_blind),
        "node_count": int(features.shape[0]),
        "edge_count": int(edge_src.size),
        "feature_dtype": str(features.dtype),
        "feature_shape": list(features.shape),
        "files": files,
    }
    manifest = {
        "schema_version": 1,
        **identity_payload,
        "identity_sha256": _json_hash(identity_payload),
        "stats": dict(stats),
    }
    manifest_path = output_dir / "manifest.json"
    atomic_write_bytes(manifest_path, pretty_json_bytes(manifest))
    complete = {
        "schema_version": 1,
        "artifact": CACHE_ARTIFACT,
        "identity_sha256": manifest["identity_sha256"],
        "manifest_sha256": sha256_file(manifest_path),
        "sample_count": len(expected),
    }
    atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes(complete))
    return manifest


def load_encoded_cache(output_dir: Path) -> dict[str, Any]:
    manifest_path = output_dir / "manifest.json"
    complete_path = output_dir / "_COMPLETE.json"
    manifest = json.loads(manifest_path.read_text())
    complete = json.loads(complete_path.read_text())
    if manifest.get("artifact") != CACHE_ARTIFACT or complete.get("artifact") != CACHE_ARTIFACT:
        raise ValueError("DeepDFA graph-cache identity mismatch")
    if complete.get("manifest_sha256") != sha256_file(manifest_path):
        raise ValueError("DeepDFA graph-cache manifest checksum mismatch")
    if complete.get("identity_sha256") != manifest.get("identity_sha256"):
        raise ValueError("DeepDFA graph-cache identity SHA mismatch")
    for filename, expected_sha in manifest["files"].items():
        if sha256_file(output_dir / filename) != expected_sha:
            raise ValueError(f"DeepDFA graph-cache checksum mismatch: {filename}")
    sample_ids = json.loads((output_dir / "sample_ids.json").read_text())
    result = {
        "manifest": manifest,
        "sample_ids": sample_ids,
        "graph_ptr": np.load(output_dir / "graph_ptr.npy", mmap_mode="r"),
        "edge_ptr": np.load(output_dir / "edge_ptr.npy", mmap_mode="r"),
        "edge_src": np.load(output_dir / "edge_src.npy", mmap_mode="r"),
        "edge_dst": np.load(output_dir / "edge_dst.npy", mmap_mode="r"),
        "features": np.load(output_dir / "features.npy", mmap_mode="r"),
        "labels": np.load(output_dir / "labels.npy", mmap_mode="r"),
        "identity_sha256": manifest["identity_sha256"],
    }
    if len(sample_ids) != int(manifest["sample_count"]):
        raise ValueError("DeepDFA graph-cache sample count mismatch")
    if result["features"].shape != tuple(manifest["feature_shape"]):
        raise ValueError("DeepDFA graph-cache feature shape mismatch")
    return result
