#!/usr/bin/env python3
from __future__ import annotations

import html
import json
import re
from collections import defaultdict
from pathlib import Path

NODE_RE = re.compile(
    r'^\s*"(?P<id>[^"]+)"\s*\[label\s*=\s*<(?P<label>.*?)>\s*\]\s*;?\s*$',
    re.DOTALL,
)
EDGE_RE = re.compile(
    r'^\s*"(?P<src>[^"]+)"\s*->\s*"(?P<dst>[^"]+)"'
    r'(?:\s*\[\s*label\s*=\s*"(?P<label>[^"]*)"\s*\])?\s*;?\s*$',
    re.DOTALL,
)
DOT_RECORD_START_RE = re.compile(r'^\s*"[^"]+"\s*(?:->|\[)')
BR_RE = re.compile(r'<br\s*/?>', re.I)
CASE_RE = re.compile(r"^\s*case\s+(.+?)\s*:\s*$")
DEFAULT_RE = re.compile(r"^\s*default\s*:\s*$")

def decode_label(value: str) -> tuple[str, int | None, str]:
    text = html.unescape(BR_RE.sub("\n", value)).strip()
    lines = text.splitlines()
    head = lines[0] if lines else ""
    if ", " in head:
        label, raw_line = head.rsplit(", ", 1)
        line = int(raw_line) if raw_line.isdigit() else None
    else:
        label, line = head, None
    code = lines[-1] if len(lines) > 1 else ""
    return label, line, code


def iter_dot_records(text: str):
    current: list[str] = []
    for line in text.splitlines():
        if not current:
            if not DOT_RECORD_START_RE.match(line):
                continue
            current.append(line)
        else:
            if DOT_RECORD_START_RE.match(line):
                raise ValueError(f"Unterminated DOT record: {current[0].strip()}")
            current.append(line)
        record = "\n".join(current)
        if NODE_RE.fullmatch(record) or EDGE_RE.fullmatch(record):
            yield record
            current = []
    if current:
        raise ValueError(f"Unterminated DOT record: {current[0].strip()}")

def read_dot(path: Path):
    nodes, edges = {}, []
    for record in iter_dot_records(path.read_text(encoding="utf-8")):
        node_match = NODE_RE.fullmatch(record)
        if node_match:
            label, line_no, code = decode_label(node_match.group("label"))
            nodes[node_match.group("id")] = {
                "label": label, "line": line_no, "code": code,
            }
            continue
        edge_match = EDGE_RE.fullmatch(record)
        if edge_match:
            edges.append((
                edge_match.group("src"), edge_match.group("dst"),
                edge_match.group("label") or "",
            ))
    return nodes, edges


def split_physical_source_lines(text: str) -> list[str]:
    """Split source using LF only, matching Joern physical line numbering.

    Python str.splitlines() also treats form-feed, vertical-tab, NEL, and other
    Unicode separators as line boundaries. C/C++ source coordinates emitted by
    Joern advance on LF, so using splitlines() silently drifts coordinates for
    files containing form-feed separators.
    """
    return text.split("\n")


def read_ast_spans(path: Path) -> dict[str, dict[str, object]]:
    rows = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            rows[str(row["raw_id"])] = row
    return rows


def recover_statement_span(node_id, ast_nodes, ast_spans, children,
                           method_start, method_end):
    node = ast_nodes[node_id]
    raw = ast_spans.get(node_id, {})
    start = raw.get("line_start") or node.get("line")
    raw_end = raw.get("line_end")
    if not isinstance(start, int):
        return {"line_start": None, "line_end": None}
    candidates = [start]
    if isinstance(raw_end, int) and start <= raw_end <= method_end:
        candidates.append(raw_end)
    if node["label"] != "CONTROL_STRUCTURE":
        stack = list(children.get(node_id, []))
        seen = set()
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            child = ast_nodes.get(current, {})
            if child.get("label") in {"BLOCK", "CONTROL_STRUCTURE", "RETURN", "JUMP_TARGET", "LOCAL"}:
                continue
            child_raw = ast_spans.get(current, {})
            for value in (child_raw.get("line_start"), child_raw.get("line_end"), child.get("line")):
                if isinstance(value, int) and start <= value <= method_end:
                    candidates.append(value)
            stack.extend(children.get(current, []))
    return {"line_start": start, "line_end": max(candidates)}

def parse_case_labels(source_path: Path, start: int, end: int):
    labels = []
    lines = split_physical_source_lines(source_path.read_text(encoding="utf-8"))
    for line_no in range(start, min(end, len(lines)) + 1):
        text = lines[line_no - 1]
        match = CASE_RE.match(text)
        if match:
            labels.append((line_no, f"case {match.group(1).strip()}"))
        elif DEFAULT_RE.match(text):
            labels.append((line_no, "default"))
    return labels


def case_for_line(case_labels, line_no):
    if line_no is None:
        return None
    result = None
    for case_line, label in case_labels:
        if case_line <= line_no:
            result = label
        else:
            break
    return result
