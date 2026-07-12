#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
from pathlib import Path
from typing import Any

NODE_RE = re.compile(
    r'^\s*"(?P<id>(?:\\.|[^"\\])+)"\s*\[(?P<attrs>.*)\]\s*;?\s*$'
)
EDGE_RE = re.compile(
    r'^\s*"(?P<src>(?:\\.|[^"\\])+)"\s*->\s*"(?P<dst>(?:\\.|[^"\\])+)"'
    r'(?:\s*\[(?P<attrs>.*)\])?\s*;?\s*$'
)
QUOTED_LABEL_RE = re.compile(
    r'(?:^|[,\s])label\s*=\s*"(?P<label>(?:\\.|[^"\\])*)"'
)
# Joern's semanticcpg DotSerializer emits node labels as Graphviz HTML labels:
#   "123" [label = <METHOD, 1<BR/>foo> ]
# The capture is intentionally greedy so embedded tags such as <BR/> are kept
# and the final `>` closes the outer HTML label.
HTML_LABEL_RE = re.compile(
    r'(?:^|[,\s])label\s*=\s*<(?P<label>.*)>\s*$'
)
BR_RE = re.compile(r'<br\s*/?>', flags=re.IGNORECASE)


def decode_dot_string(value: str) -> str:
    # Graphviz escapes resemble JSON escapes but are not identical. Handle the
    # common Joern DOT escapes explicitly and preserve unknown escaped characters.
    out: list[str] = []
    i = 0
    while i < len(value):
        c = value[i]
        if c != "\\" or i + 1 >= len(value):
            out.append(c)
            i += 1
            continue
        nxt = value[i + 1]
        mapping = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "l": "\n"}
        out.append(mapping.get(nxt, nxt))
        i += 2
    return "".join(out)


def extract_label(attrs: str) -> str | None:
    quoted = QUOTED_LABEL_RE.search(attrs)
    if quoted:
        return html.unescape(decode_dot_string(quoted.group("label"))).strip()

    html_label = HTML_LABEL_RE.search(attrs)
    if html_label:
        value = BR_RE.sub("\n", html_label.group("label"))
        return html.unescape(value).strip()

    return None


def canonicalize_dot(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    node_ids: list[str] = []
    seen_node_ids: set[str] = set()
    node_labels: dict[str, str] = {}
    raw_edges: list[tuple[str, str, str]] = []
    extras: list[str] = []

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("digraph ") or stripped in {"{", "}"}:
            continue
        node_match = NODE_RE.match(line)
        if node_match:
            raw_id = decode_dot_string(node_match.group("id"))
            if raw_id not in seen_node_ids:
                node_ids.append(raw_id)
                seen_node_ids.add(raw_id)
            attrs = node_match.group("attrs")
            label = extract_label(attrs)
            if label is None:
                raise ValueError(
                    f"Unable to parse DOT node label in {path}: {stripped}"
                )
            node_labels[raw_id] = label
            continue
        edge_match = EDGE_RE.match(line)
        if edge_match:
            edge_attrs = edge_match.group("attrs") or ""
            raw_edges.append(
                (
                    decode_dot_string(edge_match.group("src")),
                    decode_dot_string(edge_match.group("dst")),
                    extract_label(edge_attrs) or "",
                )
            )
            continue
        extras.append(" ".join(stripped.split()))

    # DOT declaration order is the extractor's ordering contract. Raw Joern IDs are removed.
    index = {raw_id: idx for idx, raw_id in enumerate(node_ids)}
    missing_ids = sorted({x for edge in raw_edges for x in edge[:2] if x not in index})
    if missing_ids:
        raise ValueError(
            f"DOT edges in {path} reference undeclared node IDs: {missing_ids}"
        )

    nodes = [{"idx": index[raw_id], "label": node_labels[raw_id]} for raw_id in node_ids]
    edges = sorted(
        {("EDGE" if not label else label, index[src], index[dst]) for src, dst, label in raw_edges},
        key=lambda item: (item[0], item[1], item[2]),
    )
    return {
        "schema_version": 1,
        "nodes": nodes,
        "edges": [{"type": t, "src": s, "dst": d} for t, s, d in edges],
        "extras": sorted(extras),
    }


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(payload, encoding="utf-8", newline="\n")
    tmp.replace(path)


def canonicalize_tree(raw_dir: Path, out_dir: Path) -> None:
    if not raw_dir.is_dir():
        raise SystemExit(f"Raw output directory does not exist: {raw_dir}")
    sample_dirs = sorted(p for p in raw_dir.iterdir() if p.is_dir())
    if not sample_dirs:
        raise SystemExit(f"No sample directories found under: {raw_dir}")

    for sample_dir in sample_dirs:
        target = out_dir / sample_dir.name
        metadata_path = sample_dir / "metadata.json"
        if not metadata_path.is_file():
            raise SystemExit(f"Missing metadata: {metadata_path}")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        # Round-trip canonical JSON. Extractor only stores basenames in semantic metadata.
        write_json(target / "metadata.json", metadata)
        for representation in ("ast", "cfg", "cpg14"):
            source = sample_dir / f"{representation}.dot"
            if not source.is_file():
                raise SystemExit(f"Missing DOT: {source}")
            write_json(target / f"{representation}.json", canonicalize_dot(source))

    write_digest(out_dir)


def write_digest(out_dir: Path) -> None:
    lines: list[str] = []
    for path in sorted(p for p in out_dir.rglob("*.json") if p.name != "digest.json"):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(out_dir).as_posix()}")
    (out_dir / "digest.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    canonicalize_tree(args.raw.resolve(), args.out.resolve())


if __name__ == "__main__":
    main()