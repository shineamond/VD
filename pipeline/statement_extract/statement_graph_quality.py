from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from typing import Any


from pipeline.statement_extract.statement_graph_utils import split_physical_source_lines

from pipeline.statement_extract.statement_model_code import (
    MODEL_CODE_POLICY,
    ModelCodeContext,
    build_model_code_context,
    statement_model_code,
)

QUALITY_POLICY = {
    "name": "statement_graph_quality",
    "version": 7,
}
GRAPH_SCHEMA_VERSION = 4
GRAPH_HASH_SCHEMA_VERSION = 1
GRAPH_HASH_V2_SCHEMA_VERSION = 2
_ALLOWED_EDGE_TYPES = {"CFG", "CDG", "DDG"}
_INTERNAL_KEYS = {"raw_id", "analysis_roots", "joern_id", "raw_node_id"}
_STARVATION_MIN_STATEMENT_LIKE_LINES = 20
_STARVATION_MAX_RETAINED_STATEMENT_NODES = 5
OVERSIZED_STATEMENT_POLICY = {
    "kinds": ["statement"],
    "min_lines": 128,
    "min_method_fraction": 0.5,
}
_OVERSIZED_STATEMENT_MIN_LINES = OVERSIZED_STATEMENT_POLICY["min_lines"]
_OVERSIZED_STATEMENT_MIN_METHOD_FRACTION = OVERSIZED_STATEMENT_POLICY[
    "min_method_fraction"
]
_STATEMENT_CONTROL_RE = re.compile(
    r"\b(if|for|while|switch|return|break|continue|goto|case|default)\b"
)
_STATEMENT_TRIVIAL_RE = re.compile(r"^(?:[{};]|else\s*\{?|do\s*\{?)$")


def _compact_json_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def _contains_nonfinite(value: Any) -> bool:
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(_contains_nonfinite(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_nonfinite(item) for item in value)
    return False


def _internal_identity_leaks(value: Any) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _INTERNAL_KEYS:
                return True
            if (
                isinstance(item, str)
                and ("path" in key.lower() or "file" in key.lower())
                and item.startswith("/")
            ):
                return True
            if _internal_identity_leaks(item):
                return True
    elif isinstance(value, list):
        return any(_internal_identity_leaks(item) for item in value)
    return False


def _strip_comments_preserve_lines(text: str) -> str:
    out: list[str] = []
    index = 0
    state = "code"
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if state == "code":
            if char == "/" and next_char == "/":
                out.extend("  ")
                index += 2
                state = "line_comment"
                continue
            if char == "/" and next_char == "*":
                out.extend("  ")
                index += 2
                state = "block_comment"
                continue
            if char == '"':
                out.append(char)
                index += 1
                state = "string"
                continue
            if char == "'":
                out.append(char)
                index += 1
                state = "char"
                continue
            out.append(char)
            index += 1
            continue
        if state == "line_comment":
            if char == "\n":
                out.append("\n")
                state = "code"
            else:
                out.append(" ")
            index += 1
            continue
        if state == "block_comment":
            if char == "*" and next_char == "/":
                out.extend("  ")
                index += 2
                state = "code"
                continue
            out.append("\n" if char == "\n" else " ")
            index += 1
            continue
        quote = '"' if state == "string" else "'"
        out.append(char)
        if char == "\\" and index + 1 < len(text):
            out.append(text[index + 1])
            index += 2
            continue
        index += 1
        if char == quote:
            state = "code"
    return "".join(out)


def _source_statement_retention_metrics(
    graph: dict[str, Any],
    row_method: dict[str, Any],
    exact_source_text: str,
) -> dict[str, Any]:
    method_start = row_method.get("line_start")
    method_end = row_method.get("line_end")
    source_lines = split_physical_source_lines(exact_source_text)
    if (
        not isinstance(method_start, int)
        or isinstance(method_start, bool)
        or not isinstance(method_end, int)
        or isinstance(method_end, bool)
        or method_start < 1
        or method_end < method_start
        or method_end > len(source_lines)
    ):
        return {
            "valid": False,
            "source_statement_like_line_count": None,
            "covered_source_statement_like_line_count": None,
            "source_statement_like_line_coverage_ratio": None,
        }

    method_text = "\n".join(source_lines[method_start - 1 : method_end]) + "\n"
    clean_lines = split_physical_source_lines(_strip_comments_preserve_lines(method_text))
    header_end = method_start - 1
    for offset, line in enumerate(clean_lines):
        if "{" in line:
            header_end = method_start + offset
            break

    covered_lines: set[int] = set()
    for node in graph.get("nodes", []):
        if not isinstance(node, dict) or node.get("kind") == "parameter":
            continue
        line_start = node.get("line_start")
        line_end = node.get("line_end")
        if (
            isinstance(line_start, int)
            and not isinstance(line_start, bool)
            and isinstance(line_end, int)
            and not isinstance(line_end, bool)
        ):
            covered_lines.update(
                range(
                    max(line_start, method_start),
                    min(line_end, method_end) + 1,
                )
            )

    statement_like_lines: list[int] = []
    for offset, line in enumerate(clean_lines):
        line_number = method_start + offset
        if line_number <= header_end:
            continue
        stripped = line.strip()
        if (
            not stripped
            or stripped.startswith("#")
            or _STATEMENT_TRIVIAL_RE.fullmatch(stripped)
        ):
            continue
        if ";" in stripped or _STATEMENT_CONTROL_RE.search(stripped):
            statement_like_lines.append(line_number)

    total = len(statement_like_lines)
    covered = sum(line in covered_lines for line in statement_like_lines)
    return {
        "valid": True,
        "source_statement_like_line_count": total,
        "covered_source_statement_like_line_count": covered,
        "source_statement_like_line_coverage_ratio": (
            covered / total if total else 1.0
        ),
    }


def _starts_with_unconditional_return(code: object) -> bool:
    if not isinstance(code, str):
        return False
    text = code.lstrip()
    while True:
        if text.startswith("/*"):
            end = text.find("*/", 2)
            if end < 0:
                return False
            text = text[end + 2 :].lstrip()
            continue
        if text.startswith("//"):
            newline = text.find("\n")
            if newline < 0:
                return False
            text = text[newline + 1 :].lstrip()
            continue
        break
    return text.startswith("return") and (
        len(text) == 6 or not (text[6].isalnum() or text[6] == "_")
    )


def _is_switch_branch_label(label: object) -> bool:
    return isinstance(label, str) and (
        label == "default" or label.startswith("case ")
    )


def _edge_sort_key(edge: dict[str, Any]) -> tuple[Any, ...]:
    label = edge.get("label")
    symbols = edge.get("symbols")
    src = edge.get("src")
    dst = edge.get("dst")
    return (
        str(edge.get("type") or ""),
        src if isinstance(src, int) and not isinstance(src, bool) else -1,
        dst if isinstance(dst, int) and not isinstance(dst, bool) else -1,
        "" if label is None else str(label),
        tuple(str(symbol) for symbol in symbols)
        if isinstance(symbols, list)
        else (),
    )


def ambiguous_boolean_branch_nodes(
    graph: dict[str, Any],
) -> list[dict[str, Any]]:
    nodes = {
        node.get("id"): node
        for node in graph.get("nodes", [])
        if isinstance(node, dict)
        and isinstance(node.get("id"), int)
        and not isinstance(node.get("id"), bool)
    }
    outgoing: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for edge in graph.get("edges", []):
        if not isinstance(edge, dict) or edge.get("type") != "CFG":
            continue
        src = edge.get("src")
        if isinstance(src, int) and not isinstance(src, bool):
            outgoing[src].append(edge)

    issues: list[dict[str, Any]] = []
    for node_id in sorted(outgoing):
        edges = outgoing[node_id]
        labels = [edge.get("label") for edge in edges]
        true_count = labels.count("true")
        false_count = labels.count("false")
        node = nodes.get(node_id, {})
        # A boolean predicate has at most two outgoing CFG edges, regardless
        # of how many edges are labeled true/false/None. Otherwise projecting
        # extra edges without a label could silently bypass this quality gate.
        # SWITCH nodes remain multi-way control structures.
        too_many_branches = (
            node.get("kind") == "predicate" and len(edges) > 2
        )
        duplicated_boolean_label = true_count > 1 or false_count > 1
        if not (too_many_branches or duplicated_boolean_label):
            continue
        issues.append(
            {
                "node_id": node_id,
                "kind": node.get("kind"),
                "control_type": node.get("control_type"),
                "code": node.get("code"),
                "outgoing_cfg_edges": len(edges),
                "true_edges": true_count,
                "false_edges": false_count,
            }
        )
    return issues


def statement_graph_hash_projection(
    graph: dict[str, Any],
) -> dict[str, Any]:
    nodes = []
    for node in sorted(graph["nodes"], key=lambda row: row["id"]):
        nodes.append(
            {
                "id": node["id"],
                "kind": node.get("kind"),
                "code": node.get("code"),
                "scope_depth": node.get("scope_depth"),
                "control_type": node.get("control_type"),
                "declared_name": node.get("declared_name"),
                "declared_type": node.get("declared_type"),
            }
        )
    edges = []
    for edge in sorted(graph["edges"], key=_edge_sort_key):
        edges.append(
            {
                "type": edge["type"],
                "src": edge["src"],
                "dst": edge["dst"],
                "label": edge.get("label"),
                "symbols": list(edge.get("symbols") or []),
            }
        )
    return {
        "graph_hash_schema_version": GRAPH_HASH_SCHEMA_VERSION,
        "nodes": nodes,
        "edges": edges,
    }


def statement_graph_hash_v1(graph: dict[str, Any]) -> str:
    return hashlib.sha256(
        _compact_json_bytes(statement_graph_hash_projection(graph))
    ).hexdigest()


def statement_graph_hash_projection_v2(
    graph: dict[str, Any],
    exact_source_text: str | None = None,
    *,
    model_code_context: ModelCodeContext | None = None,
) -> dict[str, Any]:
    context = model_code_context
    if context is None:
        if exact_source_text is None:
            raise ValueError("hash v2 requires exact source text or model-code context")
        context = build_model_code_context(exact_source_text)
    nodes = []
    for node in sorted(graph["nodes"], key=lambda row: row["id"]):
        model_code = statement_model_code(node, context).code
        nodes.append(
            {
                "id": node["id"],
                "kind": node.get("kind"),
                "code": model_code,
                "scope_depth": node.get("scope_depth"),
                "control_type": node.get("control_type"),
                "declared_name": node.get("declared_name"),
                "declared_type": node.get("declared_type"),
            }
        )
    edges = []
    for edge in sorted(graph["edges"], key=_edge_sort_key):
        edges.append(
            {
                "type": edge["type"],
                "src": edge["src"],
                "dst": edge["dst"],
                "label": edge.get("label"),
                "symbols": list(edge.get("symbols") or []),
            }
        )
    return {
        "graph_hash_schema_version": GRAPH_HASH_V2_SCHEMA_VERSION,
        "nodes": nodes,
        "edges": edges,
    }


def statement_graph_hash_v2(
    graph: dict[str, Any],
    exact_source_text: str | None = None,
    *,
    model_code_context: ModelCodeContext | None = None,
) -> str:
    return hashlib.sha256(
        _compact_json_bytes(
            statement_graph_hash_projection_v2(
                graph,
                exact_source_text,
                model_code_context=model_code_context,
            )
        )
    ).hexdigest()


def evaluate_statement_graph(
    graph: Any,
    *,
    sample_row: dict[str, Any],
    graph_payload_sha256: str,
    exact_source_text: str | None = None,
    model_code_context: ModelCodeContext | None = None,
) -> dict[str, Any]:
    failures: Counter[str] = Counter()
    warnings: Counter[str] = Counter()
    metrics: dict[str, Any] = {
        "matched_method_count": (
            1 if isinstance(sample_row.get("method"), dict) else 0
        ),
        "target_method_candidate_count": sample_row.get("candidate_count"),
        "n_nodes": None,
        "retained_statement_node_count": None,
        "source_statement_like_line_count": None,
        "covered_source_statement_like_line_count": None,
        "source_statement_like_line_coverage_ratio": None,
        "n_edges": None,
        "n_cfg": None,
        "n_cdg": None,
        "n_ddg": None,
        "empty_code_count": None,
        "unresolved_owner_count": None,
        "method_line_start": None,
        "method_line_end": None,
        "scalar_ddg_edge_count": None,
        "memory_ddg_edge_count": None,
        "node_span_outside_method_count": None,
        "max_node_line_span": None,
        "max_node_code_chars": None,
        "max_node_method_span_ratio": None,
        "max_statement_line_span": None,
        "max_statement_method_span_ratio": None,
        "oversized_statement_projection_node_count": None,
        "ambiguous_boolean_branch_node_count": None,
        "cfg_label_source_contract_violation_count": None,
        "parameter_cfg_incident_count": None,
        "unconditional_return_outgoing_cfg_count": None,
        "target_method_contains_target_span": None,
    }

    if not isinstance(graph, dict):
        failures["graph_not_object"] += 1
        return _quality_result(
            failures,
            warnings,
            metrics,
            graph_payload_sha256,
            None,
            None,
        )

    if graph.get("schema_version") != GRAPH_SCHEMA_VERSION:
        failures["graph_schema_version_mismatch"] += 1
    if graph.get("abstraction") != "statement_ir":
        failures["graph_abstraction_mismatch"] += 1
    if graph.get("sample_id") != sample_row.get("sample_id"):
        failures["graph_sample_id_mismatch"] += 1
    repository_path = sample_row.get("repository_path")
    row_method = sample_row.get("method")
    graph_method = graph.get("method")
    if not isinstance(row_method, dict) or not isinstance(graph_method, dict):
        failures["invalid_method_record"] += 1
    else:
        if (
            graph_method.get("name"),
            graph_method.get("line_start"),
            graph_method.get("line_end"),
        ) != (
            row_method.get("name"),
            row_method.get("line_start"),
            row_method.get("line_end"),
        ):
            failures["graph_method_identity_mismatch"] += 1
        if (
            isinstance(repository_path, str)
            and row_method.get("filename") != repository_path
        ):
            failures["method_filename_mismatch"] += 1
        metrics["method_line_start"] = graph_method.get("line_start")
        metrics["method_line_end"] = graph_method.get("line_end")

        method_start = row_method.get("line_start")
        method_end = row_method.get("line_end")
        target_start = sample_row.get("target_line_start")
        target_end = sample_row.get("target_line_end")
        if all(
            isinstance(value, int) and not isinstance(value, bool)
            for value in (method_start, method_end, target_start, target_end)
        ):
            contains_target = (
                method_start <= target_start <= target_end <= method_end
            )
            metrics["target_method_contains_target_span"] = contains_target
            if not contains_target:
                failures["target_method_does_not_contain_target"] += 1

    for key in (
        "sample_id",
        "target_file_id",
        "revision_cluster_id",
        "repository_context",
        "source_revision_id",
        "repository_path",
    ):
        value = sample_row.get(key)
        if not isinstance(value, str) or not value:
            failures["source_provenance_incomplete"] += 1
            break

    if _contains_nonfinite(graph):
        failures["nonfinite_serialized_field"] += 1
    if _internal_identity_leaks(graph):
        failures["internal_identity_leak"] += 1

    nodes = graph.get("nodes")
    edges = graph.get("edges")
    counts = graph.get("counts")
    if not isinstance(nodes, list):
        failures["nodes_not_array"] += 1
        nodes = []
    retained_statement_node_count = sum(
        1
        for node in nodes
        if isinstance(node, dict)
        and isinstance(node.get("kind"), str)
        and bool(node.get("kind"))
        and node.get("kind") != "parameter"
    )
    metrics["retained_statement_node_count"] = retained_statement_node_count
    if retained_statement_node_count == 0:
        failures["no_retained_statement_node"] += 1

    if exact_source_text is not None and isinstance(row_method, dict):
        source_retention = _source_statement_retention_metrics(
            graph,
            row_method,
            exact_source_text,
        )
        for key in (
            "source_statement_like_line_count",
            "covered_source_statement_like_line_count",
            "source_statement_like_line_coverage_ratio",
        ):
            metrics[key] = source_retention[key]
        if not source_retention["valid"]:
            failures["exact_source_method_span_invalid"] += 1
        else:
            source_statement_count = source_retention[
                "source_statement_like_line_count"
            ]
            covered_source_statement_count = source_retention[
                "covered_source_statement_like_line_count"
            ]
            if (
                source_statement_count >= _STARVATION_MIN_STATEMENT_LIKE_LINES
                and covered_source_statement_count * 10 < source_statement_count
                and retained_statement_node_count
                <= _STARVATION_MAX_RETAINED_STATEMENT_NODES
            ):
                failures["severe_statement_projection_starvation"] += 1

    if not isinstance(edges, list):
        failures["edges_not_array"] += 1
        edges = []
    if not isinstance(counts, dict):
        failures["counts_not_object"] += 1
        counts = {}

    metrics["n_nodes"] = len(nodes)
    metrics["n_edges"] = len(edges)

    node_ids: list[int] = []
    node_records_valid = True
    empty_code_count = 0
    outside_method_count = 0
    max_node_line_span = 0
    max_node_code_chars = 0
    max_node_method_span_ratio = 0.0
    max_statement_line_span = 0
    max_statement_method_span_ratio = 0.0
    oversized_statement_projection_node_count = 0
    method_start = (
        graph_method.get("line_start") if isinstance(graph_method, dict) else None
    )
    method_end = (
        graph_method.get("line_end") if isinstance(graph_method, dict) else None
    )
    method_line_span = (
        method_end - method_start + 1
        if isinstance(method_start, int)
        and not isinstance(method_start, bool)
        and isinstance(method_end, int)
        and not isinstance(method_end, bool)
        and method_end >= method_start
        else None
    )
    for node in nodes:
        if not isinstance(node, dict):
            node_records_valid = False
            continue
        node_id = node.get("id")
        if not isinstance(node_id, int) or isinstance(node_id, bool):
            node_records_valid = False
        else:
            node_ids.append(node_id)
        if not isinstance(node.get("kind"), str) or not node.get("kind"):
            failures["invalid_node_kind"] += 1
        if not isinstance(node.get("code"), str):
            failures["invalid_node_code"] += 1
        elif not node["code"].strip():
            empty_code_count += 1
        scope_depth = node.get("scope_depth")
        if (
            not isinstance(scope_depth, int)
            or isinstance(scope_depth, bool)
            or scope_depth < 0
        ):
            failures["invalid_scope_depth"] += 1
        line_start = node.get("line_start")
        line_end = node.get("line_end")
        if isinstance(node.get("code"), str):
            max_node_code_chars = max(max_node_code_chars, len(node["code"]))
        if (
            isinstance(line_start, int)
            and not isinstance(line_start, bool)
            and isinstance(line_end, int)
            and not isinstance(line_end, bool)
            and line_end >= line_start
        ):
            node_line_span = line_end - line_start + 1
            max_node_line_span = max(max_node_line_span, node_line_span)
            node_method_ratio = (
                node_line_span / method_line_span
                if isinstance(method_line_span, int) and method_line_span > 0
                else None
            )
            if node_method_ratio is not None:
                max_node_method_span_ratio = max(
                    max_node_method_span_ratio, node_method_ratio
                )
            if node.get("kind") == "statement":
                max_statement_line_span = max(
                    max_statement_line_span, node_line_span
                )
                if node_method_ratio is not None:
                    max_statement_method_span_ratio = max(
                        max_statement_method_span_ratio, node_method_ratio
                    )
                    if (
                        node_line_span >= _OVERSIZED_STATEMENT_MIN_LINES
                        and node_method_ratio
                        >= _OVERSIZED_STATEMENT_MIN_METHOD_FRACTION
                    ):
                        oversized_statement_projection_node_count += 1
        if (
            isinstance(line_start, int)
            and not isinstance(line_start, bool)
            and isinstance(line_end, int)
            and not isinstance(line_end, bool)
            and (
                line_end < line_start
                or (
                    isinstance(method_start, int)
                    and isinstance(method_end, int)
                    and (
                        line_start < method_start
                        or line_end > method_end
                    )
                )
            )
        ):
            outside_method_count += 1

    if not node_records_valid:
        failures["invalid_node_id"] += 1
    if len(node_ids) != len(set(node_ids)):
        failures["duplicate_node_id"] += 1
    if node_ids and node_ids != list(range(len(nodes))):
        failures["noncanonical_node_order_or_ids"] += 1
    metrics["empty_code_count"] = empty_code_count
    metrics["node_span_outside_method_count"] = outside_method_count
    metrics["max_node_line_span"] = max_node_line_span
    metrics["max_node_code_chars"] = max_node_code_chars
    metrics["max_node_method_span_ratio"] = max_node_method_span_ratio
    metrics["max_statement_line_span"] = max_statement_line_span
    metrics["max_statement_method_span_ratio"] = (
        max_statement_method_span_ratio
    )
    metrics["oversized_statement_projection_node_count"] = (
        oversized_statement_projection_node_count
    )
    if empty_code_count:
        failures["empty_code"] += 1
    if outside_method_count:
        failures["node_span_outside_method"] += 1
    if oversized_statement_projection_node_count:
        failures["oversized_statement_projection"] += 1

    node_id_set = set(node_ids)
    node_by_id = {
        node["id"]: node
        for node in nodes
        if isinstance(node, dict)
        and isinstance(node.get("id"), int)
        and not isinstance(node.get("id"), bool)
    }
    edge_type_counts: Counter[str] = Counter()
    duplicate_keys: set[tuple[Any, ...]] = set()
    seen_edge_keys: set[tuple[Any, ...]] = set()
    cfg_label_source_contract_violation_count = 0
    parameter_cfg_incident_count = 0
    unconditional_return_outgoing_cfg_count = 0

    for edge in edges:
        if not isinstance(edge, dict):
            failures["invalid_edge_record"] += 1
            continue
        edge_type = edge.get("type")
        src = edge.get("src")
        dst = edge.get("dst")
        label = edge.get("label")
        symbols = edge.get("symbols")
        if edge_type not in _ALLOWED_EDGE_TYPES:
            failures["invalid_edge_type"] += 1
        else:
            edge_type_counts[edge_type] += 1
        if (
            not isinstance(src, int)
            or isinstance(src, bool)
            or not isinstance(dst, int)
            or isinstance(dst, bool)
            or src not in node_id_set
            or dst not in node_id_set
        ):
            failures["invalid_edge_endpoint"] += 1
        if src == dst:
            failures["self_loop_edge"] += 1

        key = (edge_type, src, dst, label)
        if key in seen_edge_keys:
            duplicate_keys.add(key)
        seen_edge_keys.add(key)

        if edge_type == "CFG":
            if symbols != []:
                failures["invalid_cfg_symbols"] += 1
            src_node = node_by_id.get(src)
            dst_node = node_by_id.get(dst)
            if src_node is not None and dst_node is not None:
                src_kind = src_node.get("kind")
                dst_kind = dst_node.get("kind")
                if (
                    label in {"true", "false"}
                    and src_kind != "predicate"
                ) or (
                    _is_switch_branch_label(label)
                    and src_kind != "switch"
                ) or (
                    label == "fallthrough"
                    and src_kind in {"predicate", "switch"}
                ):
                    cfg_label_source_contract_violation_count += 1
                if src_kind == "parameter" or dst_kind == "parameter":
                    parameter_cfg_incident_count += 1
                if (
                    src_kind == "return"
                    and _starts_with_unconditional_return(src_node.get("code"))
                ):
                    unconditional_return_outgoing_cfg_count += 1
        elif edge_type == "CDG":
            if label is not None or symbols != []:
                failures["invalid_cdg_contract"] += 1
        elif edge_type == "DDG":
            if label is not None:
                failures["invalid_ddg_label"] += 1
            if (
                not isinstance(symbols, list)
                or not symbols
                or any(
                    not isinstance(symbol, str) or not symbol
                    for symbol in symbols
                )
                or symbols != sorted(set(symbols))
            ):
                failures["invalid_ddg_symbols"] += 1

    metrics["cfg_label_source_contract_violation_count"] = (
        cfg_label_source_contract_violation_count
    )
    metrics["parameter_cfg_incident_count"] = parameter_cfg_incident_count
    metrics["unconditional_return_outgoing_cfg_count"] = (
        unconditional_return_outgoing_cfg_count
    )
    if cfg_label_source_contract_violation_count:
        failures["invalid_cfg_label_source_contract"] += 1
    if parameter_cfg_incident_count:
        failures["parameter_in_cfg"] += 1
    if unconditional_return_outgoing_cfg_count:
        failures["unconditional_return_has_outgoing_cfg"] += 1

    if duplicate_keys:
        failures["duplicate_edge"] += 1
    if (
        all(isinstance(edge, dict) for edge in edges)
        and edges != sorted(edges, key=_edge_sort_key)
    ):
        failures["noncanonical_edge_order"] += 1

    metrics["n_cfg"] = edge_type_counts["CFG"]
    metrics["n_cdg"] = edge_type_counts["CDG"]
    metrics["n_ddg"] = edge_type_counts["DDG"]
    # The public graph merges scalar and must-alias DDG into one relation.
    # Their origin cannot be reconstructed exactly after projection, so these
    # producer-side metrics remain unavailable rather than being guessed.
    metrics["scalar_ddg_edge_count"] = None
    metrics["memory_ddg_edge_count"] = None

    expected_counts = {
        "nodes": len(nodes),
        "cfg_edges": edge_type_counts["CFG"],
        "cdg_edges": edge_type_counts["CDG"],
        "ddg_edges": edge_type_counts["DDG"],
    }
    if any(counts.get(key) != value for key, value in expected_counts.items()):
        failures["count_mismatch"] += 1

    ambiguity = ambiguous_boolean_branch_nodes(graph)
    metrics["ambiguous_boolean_branch_node_count"] = len(ambiguity)
    if ambiguity:
        failures["ambiguous_boolean_branch_labels"] += 1

    semantic_hash: str | None = None
    semantic_hash_v2: str | None = None
    if not failures:
        semantic_hash = statement_graph_hash_v1(graph)
        if exact_source_text is not None:
            semantic_hash_v2 = statement_graph_hash_v2(
                graph,
                exact_source_text,
                model_code_context=model_code_context,
            )

    return _quality_result(
        failures,
        warnings,
        metrics,
        graph_payload_sha256,
        semantic_hash,
        semantic_hash_v2,
    )


def _quality_result(
    failures: Counter[str],
    warnings: Counter[str],
    metrics: dict[str, Any],
    graph_payload_sha256: str,
    semantic_hash: str | None,
    semantic_hash_v2: str | None,
) -> dict[str, Any]:
    return {
        "policy": QUALITY_POLICY,
        "status": "rejected" if failures else "qualified",
        "hard_failures": [
            {"code": code, "count": count}
            for code, count in sorted(failures.items())
        ],
        "warnings": [
            {"code": code, "count": count}
            for code, count in sorted(warnings.items())
        ],
        "metrics": metrics,
        "hashes": {
            "graph_payload_sha256": graph_payload_sha256,
            "statement_graph_hash_schema_version": (
                GRAPH_HASH_SCHEMA_VERSION if semantic_hash is not None else None
            ),
            "statement_graph_hash_sha256": semantic_hash,
            "statement_graph_hash_v2_schema_version": (
                GRAPH_HASH_V2_SCHEMA_VERSION
                if semantic_hash_v2 is not None
                else None
            ),
            "statement_graph_hash_v2_sha256": semantic_hash_v2,
            "model_code_policy": (
                MODEL_CODE_POLICY if semantic_hash_v2 is not None else None
            ),
        },
    }
