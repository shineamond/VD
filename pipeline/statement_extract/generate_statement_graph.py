#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict, deque
from pathlib import Path

try:
    from pipeline.statement_extract.statement_graph_utils import (
        case_for_line, parse_case_labels, read_ast_spans, read_dot, recover_statement_span, split_physical_source_lines,
    )
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.statement_extract.statement_graph_utils import (
        case_for_line, parse_case_labels, read_ast_spans, read_dot, recover_statement_span, split_physical_source_lines,
    )

ABRUPT_TYPES = {"BREAK", "CONTINUE", "GOTO"}
STRUCTURED_CONTROL_TYPES = {"IF", "WHILE", "FOR", "DO", "SWITCH"}


def infer_control_type(code: str, raw_type: object = None) -> str:
    raw = str(raw_type or "").strip().upper()
    if raw:
        return raw
    text = str(code or "").lstrip()
    match = re.match(r"(?i)(if|while|for|do|switch|break|continue|goto)\b", text)
    return match.group(1).upper() if match else ""


def build_ast(ast_edges):
    parent = {dst: src for src, dst, _ in ast_edges}
    children: dict[str, list[str]] = defaultdict(list)
    for src, dst, _ in ast_edges:
        children[src].append(dst)
    return parent, children


def authoritative_ast_code(
    node_id: str, ast_nodes: dict[str, dict],
    ast_spans: dict[str, dict[str, object]],
) -> str:
    """Return lossless CPG CODE without changing analysis-node semantics.

    Joern DOT labels are for display and may abbreviate long code with ``...``.
    The JSONL probe captures the raw CPG CODE property, so use it only when
    materializing Statement IR text while leaving DOT-normalized nodes intact
    for topology, classification, and branch analysis.
    """
    raw_code = ast_spans.get(node_id, {}).get("code")
    if raw_code is not None:
        return str(raw_code).strip()
    return str(ast_nodes.get(node_id, {}).get("code") or "").strip()


def source_statement(lines: list[str], start: int, end: int | None = None) -> tuple[str, int]:
    text: list[str] = []
    quote = None
    escape = False
    depth = 0
    stop = min(end if isinstance(end, int) else len(lines), len(lines))
    for line_no in range(start, stop + 1):
        line = lines[line_no - 1]
        text.append(line.strip())
        for char in line:
            if escape:
                escape = False
                continue
            if quote:
                if char == "\\":
                    escape = True
                elif char == quote:
                    quote = None
                continue
            if char in {'"', "'"}:
                quote = char
            elif char in "([{":
                depth += 1
            elif char in ")]}" and depth:
                depth -= 1
            elif char == ";" and depth == 0:
                return " ".join(text).strip(), line_no
    return " ".join(text).strip(), stop if text else start


def source_parenthesized_payload(
    lines: list[str], start: int, keyword: str
) -> str | None:
    source = "\n".join(lines[start - 1:])
    match = re.search(rf"\b{re.escape(keyword)}\s*\(", source)
    if match is None:
        return None
    open_index = source.find("(", match.start())
    quote = None
    escape = False
    line_comment = False
    block_comment = False
    depth = 0
    for index in range(open_index, len(source)):
        char = source[index]
        next_char = source[index + 1] if index + 1 < len(source) else ""
        if line_comment:
            if char == "\n":
                line_comment = False
            continue
        if block_comment:
            if char == "*" and next_char == "/":
                block_comment = False
            continue
        if escape:
            escape = False
            continue
        if quote:
            if char == "\\":
                escape = True
            elif char == quote:
                quote = None
            continue
        if char == "/" and next_char == "/":
            line_comment = True
            continue
        if char == "/" and next_char == "*":
            block_comment = True
            continue
        if char in {'"', "'"}:
            quote = char
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return source[open_index + 1:index]
    return None


def split_top_level(text: str, delimiter: str) -> list[str]:
    result: list[str] = []
    start = 0
    quote = None
    escape = False
    line_comment = False
    block_comment = False
    depths = {"(": 0, "[": 0, "{": 0}
    closing = {")": "(", "]": "[", "}": "{"}
    for index, char in enumerate(text):
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if line_comment:
            if char == "\n":
                line_comment = False
            continue
        if block_comment:
            if char == "*" and next_char == "/":
                block_comment = False
            continue
        if escape:
            escape = False
            continue
        if quote:
            if char == "\\":
                escape = True
            elif char == quote:
                quote = None
            continue
        if char == "/" and next_char == "/":
            line_comment = True
            continue
        if char == "/" and next_char == "*":
            block_comment = True
            continue
        if char in {'"', "'"}:
            quote = char
            continue
        if char in depths:
            depths[char] += 1
            continue
        if char in closing and depths[closing[char]]:
            depths[closing[char]] -= 1
            continue
        if char == delimiter and not any(depths.values()):
            result.append(text[start:index].strip())
            start = index + 1
    result.append(text[start:].strip())
    return result


def direct_block_child(node_id, parent, ast_nodes):
    current = parent.get(node_id)
    return current is not None and ast_nodes.get(current, {}).get("label") == "BLOCK"


def source_statement_position(node_id, parent, ast_nodes, ast_spans):
    current = parent.get(node_id)
    if current is None:
        return False
    parent_label = ast_nodes.get(current, {}).get("label")
    if parent_label == "BLOCK":
        return True
    if parent_label != "CONTROL_STRUCTURE":
        return False
    semantic_label = (
        ast_spans.get(node_id, {}).get("label")
        or ast_nodes.get(node_id, {}).get("label")
    )
    return semantic_label not in {"BLOCK", "CONTROL_STRUCTURE", "JUMP_TARGET", "JUMP_LABEL"}


def enclosing_source_call(node_id, parent, ast_nodes, ast_spans):
    """Return a direct-block CALL that lexically wraps a macro expansion."""
    line = ast_spans.get(node_id, {}).get("line_start") or ast_nodes.get(node_id, {}).get("line")
    current = parent.get(node_id)
    while current is not None:
        current_line = (
            ast_spans.get(current, {}).get("line_start")
            or ast_nodes.get(current, {}).get("line")
        )
        if current_line != line:
            return None
        semantic_label = (
            ast_spans.get(current, {}).get("label")
            or ast_nodes.get(current, {}).get("label")
        )
        if (
            semantic_label == "CALL"
            and direct_block_child(current, parent, ast_nodes)
        ):
            return current
        current = parent.get(current)
    return None


def opaque_macro_expansion_calls(ast_nodes, ast_spans, cfg_ids, parent, lines):
    """Identify a one-statement macro call with sibling expanded control AST.

    Joern may expose the expanded IF/FOR structures as siblings of the original
    source CALL, all attributed to the call's physical line. That expansion
    cannot be faithfully projected into separate source statements. Retain the
    exact source CALL as one opaque statement instead, without interpreting
    macro text or inventing any CFG node/edge.

    Fail closed on ambiguous multiple call roots. Require the entire physical
    line to equal the source CALL text followed by one semicolon.
    """
    control_lines = {
        ast_spans.get(raw_id, {}).get("line_start")
        for raw_id, node in ast_nodes.items()
        if node.get("label") == "CONTROL_STRUCTURE"
    }
    # CASE-style macros can emit source-level case labels. Collapsing a
    # JUMP_TARGET into a generic statement loses switch dispatch semantics.
    # Do not apply opaque-call projection without full source-level evidence.
    jump_target_lines = {
        ast_spans.get(raw_id, {}).get("line_start")
        for raw_id, node in ast_nodes.items()
        if node.get("label") == "JUMP_TARGET"
    }
    candidates = {}
    for raw_id in sorted(cfg_ids):
        raw = ast_spans.get(raw_id, {})
        if raw.get("label") != "CALL" or not direct_block_child(raw_id, parent, ast_nodes):
            continue
        line = raw.get("line_start")
        if not isinstance(line, int) or not 1 <= line <= len(lines):
            continue
        if line not in control_lines or line in jump_target_lines:
            continue
        code = authoritative_ast_code(raw_id, ast_nodes, ast_spans).strip()
        if not code or lines[line - 1].strip() != code + ";":
            continue
        candidates.setdefault(line, []).append(raw_id)
    for line, roots in candidates.items():
        if len(roots) != 1:
            raise ValueError(f"ambiguous opaque macro call on line {line}")
    return {line: roots[0] for line, roots in candidates.items()}


def source_local(raw):
    code = str(raw.get("code") or "").lstrip()
    return raw.get("label") == "LOCAL" and bool(code) and not code.startswith("<")


def source_block_macro_call(node_id, ast_nodes, ast_spans, lines):
    """Return a source-level macro/call head immediately followed by a block.

    Joern represents constructs such as ``MRB_TRY(&jmp) { ... }`` and
    ``CASE(OP_RETURN) { ... }`` as a CALL plus a sibling/adjacent BLOCK. They
    are not semicolon-terminated expression statements. Feeding their source
    line to ``source_statement`` would consume the entire block (often most of
    a method), creating a coarse duplicate node.
    """
    raw = ast_spans.get(node_id, {})
    semantic_label = raw.get("label") or ast_nodes.get(node_id, {}).get("label")
    if semantic_label != "CALL":
        return None
    name = str(raw.get("name") or "")
    if not name or name.startswith("<"):
        return None
    line_start = raw.get("line_start") or ast_nodes.get(node_id, {}).get("line")
    if not isinstance(line_start, int) or not (1 <= line_start <= len(lines)):
        return None
    code = authoritative_ast_code(node_id, ast_nodes, ast_spans).strip()
    if not code:
        return None
    source = lines[line_start - 1].strip()
    if not source.startswith(code):
        return None
    remainder = source[len(code):].lstrip()
    if remainder.startswith("{"):
        return code
    for next_index in range(line_start, min(line_start + 3, len(lines))):
        next_line = lines[next_index].strip()
        if not next_line:
            continue
        return code if next_line.startswith("{") else None
    return None


def is_case_label_cfg_fragment(node_id, ast_nodes, ast_spans, line_case_labels):
    raw = ast_spans.get(node_id, {})
    line = raw.get("line_start") or ast_nodes.get(node_id, {}).get("line")
    if not isinstance(line, int):
        return False
    code = authoritative_ast_code(node_id, ast_nodes, ast_spans).strip()
    if not code:
        return False
    return code in line_case_labels.get(line, set())


def has_ancestor_label(node_id, label, parent, ast_nodes):
    current = parent.get(node_id)
    while current is not None:
        if ast_nodes.get(current, {}).get("label") == label:
            return True
        current = parent.get(current)
    return False


def condition_children(control_id, children, ast_nodes, cfg_ids):
    return [
        child for child in children.get(control_id, [])
        if child in cfg_ids
        and ast_nodes.get(child, {}).get("label") not in {"BLOCK", "JUMP_TARGET"}
    ]


def for_clause_roots(control_id, children, ast_nodes, ast_spans, cfg_ids):
    """Return (raw CFG root, FOR clause kind) without descending into expressions.

    Joern places init, condition, update, and body in separate ordered AST
    children. Init/update may be synthetic BLOCKs containing comma-separated
    expressions. Only direct children of those BLOCKs are clause roots:
    descending farther misclassifies field names, arithmetic and the actual
    condition as separate for_update nodes.
    """
    ordered = ordered_ast_children(control_id, children, ast_spans)
    if not ordered:
        return []
    # CPG omits absent FOR clauses: for (;;), for (i=0; cond;), etc.
    # Recover which syntactic clauses are present from the actual Joern CODE
    # before mapping ordered header children. Never reinterpret a condition
    # as an update merely because an optional clause is missing.
    control_code = authoritative_ast_code(control_id, ast_nodes, ast_spans)
    payload = source_parenthesized_payload([control_code], 1, "for")
    source_clauses = split_top_level(payload, ";") if payload is not None else []
    if len(source_clauses) == 3:
        active = [
            kind for kind, source in zip(
                ("for_init", "predicate", "for_update"), source_clauses
            ) if source.strip()
        ]
    elif (
        len(source_clauses) == 1
        and re.search(r"(?<!:):(?!:)", source_clauses[0]) is not None
    ):
        # C++ range-based for (auto& item : items) is lowered by Joern into
        # an iterator .hasNext() predicate. It has no init/condition/update
        # source triplet; only the CPG predicate may own the CFG branch.
        header = [
            child for child in ordered[:-1]
            if child in cfg_ids and ast_nodes.get(child, {}).get("label") != "BLOCK"
        ]
        if len(header) != 1 or not (
            ".hasNext()" in authoritative_ast_code(header[0], ast_nodes, ast_spans)
        ):
            raise ValueError(f"unexpected range-for CPG header: {control_id}")
        return [(header[0], "predicate")]
    elif len(source_clauses) == 2 and all(
        ast_nodes.get(child, {}).get("label") == "BLOCK"
        and not children.get(child) for child in ordered[:-1]
    ):
        # An unresolved source macro (e.g. for (INIT_DISPATCH;)) can leave
        # only a synthetic empty header and a body in the CPG. Don't invent a
        # condition or label a body statement as an update.
        return []
    else:
        # Macro-expanded loop headers can lose an initializer semicolon in
        # emitted CPG CODE (e.g. FORC(6) expands into "for (c = 0;").
        # Accept the AST only if all three clause slots are represented.
        if len(ordered) < 4:
            raise ValueError(f"FOR clause syntax is unresolved: {control_id}")
        active = ["for_init", "predicate", "for_update"]
    # The final AST child is the FOR body (including an unbraced statement).
    # Empty synthetic header BLOCKs contribute no executable clause roots.
    header = [
        child for child in ordered[:-1]
        if not (
            ast_nodes.get(child, {}).get("label") == "BLOCK"
            and not children.get(child)
        )
    ]
    if not active:
        if header:
            raise ValueError(f"unexpected executable FOR header: {control_id}")
        return []
    if len(header) < len(active):
        raise ValueError(
            f"unexpected FOR clause AST layout: {control_id}: "
            f"{len(header)} roots for {len(active)} nonempty clauses"
        )
    # LOCAL declarations can precede initializer assignments as additional
    # direct children. Joern groups comma-separated update expressions inside
    # a synthetic BLOCK, so extra direct header children belong to init.
    first_count = len(header) - len(active) + 1
    clauses = [
        (active[0], child) for child in header[:first_count]
    ] + list(zip(active[1:], header[first_count:]))
    result = []
    for clause, child in clauses:
        label = ast_nodes.get(child, {}).get("label")
        if label == "BLOCK":
            if is_source_compound_block(child, {}, ast_nodes):
                raise ValueError(f"unexpected source BLOCK in FOR header: {control_id}")
            roots = ordered_ast_children(child, children, ast_spans)
        else:
            roots = [child]
        for raw_id in roots:
            raw_label = ast_nodes.get(raw_id, {}).get("label")
            if raw_id not in cfg_ids or raw_label in {
                "BLOCK", "JUMP_TARGET", "FIELD_IDENTIFIER", "LOCAL", "METHOD_RETURN"
            }:
                continue
            result.append((raw_id, clause))
    return result


def raw_node_sort_key(raw_id, ast_nodes, ast_spans):
    raw = ast_spans.get(raw_id, {})
    node = ast_nodes.get(raw_id, {})
    line = raw.get("line_start")
    order = raw.get("order")
    return (
        line if isinstance(line, int) else (
            node.get("line") if isinstance(node.get("line"), int) else 10**9
        ),
        order if isinstance(order, int) else 10**9,
        str(raw.get("label") or node.get("label") or ""),
        str(raw.get("code") or node.get("code") or ""),
        str(raw_id),
    )


def collect_descendants(root: str, children):
    result = {root}
    stack = list(children.get(root, []))
    while stack:
        node_id = stack.pop()
        if node_id in result:
            continue
        result.add(node_id)
        stack.extend(children.get(node_id, []))
    return result


def is_source_compound_block(node_id, parent, ast_nodes):
    node = ast_nodes.get(node_id, {})
    if node.get("label") != "BLOCK":
        return False
    if ast_nodes.get(parent.get(node_id), {}).get("label") == "METHOD":
        return False
    return str(node.get("code") or "").lstrip().startswith("{")


def control_introduces_scope(node_id, children, ast_nodes):
    return (
        ast_nodes.get(node_id, {}).get("label") == "CONTROL_STRUCTURE"
        and any(
            ast_nodes.get(child, {}).get("label") == "LOCAL"
            for child in children.get(node_id, [])
        )
    )


def lexical_scope_depth(node_id, parent, children, ast_nodes):
    depth = 0
    current = parent.get(node_id)
    while current is not None:
        if is_source_compound_block(current, parent, ast_nodes):
            depth += 1
        elif control_introduces_scope(current, children, ast_nodes):
            depth += 1
        current = parent.get(current)
    return depth


def build_statement_ir(ast_nodes, ast_edges, ast_spans, cfg_ids, metadata, source_path):
    parent, children = build_ast(ast_edges)
    lines = split_physical_source_lines(source_path.read_text(encoding="utf-8"))
    opaque_macro_calls = opaque_macro_expansion_calls(
        ast_nodes, ast_spans, cfg_ids, parent, lines
    )
    roots: list[dict] = []
    claimed: set[str] = set()
    predicate_line_ranges: list[tuple[int, int]] = []
    control_header_lines: set[int] = set()

    for node_id, node in ast_nodes.items():
        if node.get("label") != "PARAM":
            continue
        raw = ast_spans.get(node_id, {})
        # C frontends may encode f(void) as a nameless synthetic parameter.
        # It represents an empty parameter list, not a Statement IR parameter.
        if (
            not str(raw.get("name") or "").strip()
            and str(raw.get("type_full_name") or "").strip() == "void"
            and str(node.get("code") or "").strip() == "void"
        ):
            continue
        roots.append({
            "root": node_id,
            "representative": node_id,
            "kind": "parameter",
            "code": authoritative_ast_code(node_id, ast_nodes, ast_spans),
            "control_type": None,
            "declared_name": raw.get("name") or None,
            "declared_type": raw.get("type_full_name") or None,
            "order": raw.get("order"),
        })
        claimed.add(node_id)

    for node_id, node in ast_nodes.items():
        if node.get("label") != "CONTROL_STRUCTURE":
            continue
        control_type = infer_control_type(
            node.get("code") or "",
            ast_spans.get(node_id, {}).get("control_structure_type"),
        )
        if control_type in ABRUPT_TYPES:
            continue
        if control_type not in STRUCTURED_CONTROL_TYPES:
            continue
        control_line = ast_spans.get(node_id, {}).get("line_start") or node.get("line")
        if control_line in opaque_macro_calls:
            # All controls on this physical source line originate inside the
            # one opaque invocation; they are not independent source statements.
            continue
        if isinstance(control_line, int):
            control_header_lines.add(control_line)
        # A source-level macro invocation can expand into structured control flow.
        # Keep the direct-block CALL as the Statement-IR node instead of leaking
        # the macro implementation (for example SKIP_BLANKS -> while (...)).
        if enclosing_source_call(node_id, parent, ast_nodes, ast_spans) is not None:
            continue
        candidates = condition_children(node_id, children, ast_nodes, cfg_ids)
        if control_type == "FOR":
            candidates = for_clause_roots(
                node_id, children, ast_nodes, ast_spans, cfg_ids
            )
        if not candidates:
            continue
        for_clauses = None
        source_for_line = ""
        if control_type == "FOR":
            selected = candidates
            control_line = ast_spans.get(node_id, {}).get("line_start") or node.get("line")
            if isinstance(control_line, int) and 1 <= control_line <= len(lines):
                source_for_line = lines[control_line - 1].strip()
                # Joern may lower a macro (FORC3, CASE(n), etc.) into a FOR
                # even though its source line contains no 'for'. Searching
                # subsequent source lines would then steal the initializer
                # from an unrelated later loop.
                if re.search(r"\bfor\s*\(", source_for_line):
                    payload = source_parenthesized_payload(lines, control_line, "for")
                    clauses = split_top_level(payload, ";") if payload is not None else []
                    if len(clauses) == 3:
                        for_clauses = clauses
        elif control_type == "DO":
            selected = [candidates[-1]]
        else:
            selected = [candidates[0]]
        init_roots = (
            [raw_id for raw_id, clause in selected if clause == "for_init"]
            if control_type == "FOR" else []
        )
        init_clauses = (
            split_top_level(for_clauses[0], ",") if for_clauses else []
        )
        init_index = 0
        for index, candidate in enumerate(selected):
            kind = "predicate"
            if control_type == "FOR":
                root_id, kind = candidate
            else:
                root_id = candidate
            root_node = ast_nodes[root_id]
            code = authoritative_ast_code(root_id, ast_nodes, ast_spans)
            representative = root_id
            if control_type == "SWITCH":
                kind = "switch"
                control_line = ast_spans.get(node_id, {}).get("line_start") or node.get("line")
                source_line = lines[control_line - 1] if isinstance(control_line, int) else ""
                match = re.search(r"\bswitch\s*\((.*)\)", source_line)
                selector = match.group(1).strip() if match else code
                code = f"switch ({selector})"
                representative = node_id
            elif control_type == "FOR" and kind == "for_init":
                # A source-level comma-separated initializer can contain
                # multiple distinct CFG roots. Never reuse the entire clause
                # as each root's code (which would merge distinct nodes).
                if len(init_clauses) == len(init_roots):
                    code = init_clauses[init_index] or code
                elif len(init_roots) == 1 and for_clauses:
                    code = for_clauses[0] or code
                elif (
                    not for_clauses
                    and re.fullmatch(
                        r"(?:int|float|double|long|short|char|auto|bool|size_t|signed|unsigned)",
                        code.strip(),
                    )
                    and re.fullmatch(
                        r"[A-Za-z_]\w*\s*\([^;]*\)\s*;",
                        source_for_line,
                    )
                ):
                    # A macro-expanded FOR can expose a bare type token as a
                    # synthetic CPG initializer (e.g. int from CASE(1)).
                    # Preserve the actual source-level macro invocation,
                    # not the invalid Statement IR node 'int;'.
                    code = source_for_line
                init_index += 1
                if code and not code.endswith(";"):
                    code += ";"
            roots.append({"root": root_id, "representative": representative,
                          "kind": kind, "code": code, "control_type": control_type,
                          "order": ast_spans.get(root_id, {}).get("order")})
            if kind in {"predicate", "switch"}:
                predicate_span = recover_statement_span(
                    root_id, ast_nodes, ast_spans, children,
                    metadata["line_start"], metadata["line_end"],
                )
                if isinstance(predicate_span["line_start"], int) and isinstance(predicate_span["line_end"], int):
                    predicate_line_ranges.append((predicate_span["line_start"], predicate_span["line_end"]))
            claimed.update(collect_descendants(root_id, children))
            claimed.add(node_id)

    line_case_labels: dict[int, set[str]] = defaultdict(set)
    for node_id, node in ast_nodes.items():
        raw = ast_spans.get(node_id, {})
        semantic_label = raw.get("label") or node.get("label")
        if semantic_label != "JUMP_TARGET":
            continue
        line = raw.get("line_start") or node.get("line")
        code = str(raw.get("code") or node.get("code") or "").strip()
        if not isinstance(line, int):
            continue
        match = re.match(r"^case\s+(.+?)\s*:\s*$", code, re.DOTALL)
        if match:
            line_case_labels[line].add(match.group(1).strip())
        elif re.match(r"^default\s*:\s*$", code, re.DOTALL):
            line_case_labels[line].add("default")

    local_lines = {
        ast_spans.get(node_id, {}).get("line_start") or node.get("line")
        for node_id, node in ast_nodes.items()
        if source_local(ast_spans.get(node_id, {}))
        and (ast_spans.get(node_id, {}).get("line_start") or node.get("line"))
            not in control_header_lines
    }
    ordered_cfg_ids = sorted(
        cfg_ids,
        key=lambda raw_id: raw_node_sort_key(raw_id, ast_nodes, ast_spans),
    )
    direct_cfg_by_line: dict[int, list[str]] = defaultdict(list)
    for node_id in ordered_cfg_ids:
        line = ast_spans.get(node_id, {}).get("line_start") or ast_nodes.get(node_id, {}).get("line")
        if isinstance(line, int) and source_statement_position(
            node_id, parent, ast_nodes, ast_spans
        ):
            direct_cfg_by_line[line].append(node_id)
    for node_id in ordered_cfg_ids:
        node = ast_nodes.get(node_id, {})
        label = node.get("label")
        line = ast_spans.get(node_id, {}).get("line_start") or node.get("line")
        if line in opaque_macro_calls and node_id != opaque_macro_calls[line]:
            continue
        if node_id in claimed or label in {"METHOD", "METHOD_RETURN"}:
            continue
        # Macro-expanded calls below RETURN are expression fragments, even when
        # Joern exposes them as CFG nodes on the same source line.
        if label != "RETURN" and has_ancestor_label(node_id, "RETURN", parent, ast_nodes):
            continue
        if not source_statement_position(node_id, parent, ast_nodes, ast_spans):
            continue
        if enclosing_source_call(node_id, parent, ast_nodes, ast_spans) is not None:
            continue
        if is_case_label_cfg_fragment(
            node_id, ast_nodes, ast_spans, line_case_labels
        ):
            continue
        line_start = ast_spans.get(node_id, {}).get("line_start") or node.get("line")
        if not isinstance(line_start, int):
            continue
        if label != "RETURN" and any(
            start <= line_start <= end for start, end in predicate_line_ranges
        ):
            continue
        # Source-level macro calls may open a block without a semicolon. Keep
        # the call head as the Statement-IR node; scanning for a semicolon would
        # otherwise swallow the whole macro block.
        block_macro_code = source_block_macro_call(
            node_id, ast_nodes, ast_spans, lines
        )
        if block_macro_code is not None:
            code = block_macro_code
            line_end = line_start
        # A line scan stops at the first semicolon. When several statements
        # share a line, reconstruct each one from its direct CFG root instead.
        elif line_start not in local_lines and len(direct_cfg_by_line[line_start]) > 1:
            code = authoritative_ast_code(node_id, ast_nodes, ast_spans)
            if label != "RETURN" and code and not code.endswith(";"):
                code += ";"
            line_end = line_start
        else:
            code, line_end = source_statement(lines, line_start, metadata["line_end"])
        kind = "return" if label == "RETURN" else (
            "declaration"
            if line_start in local_lines and line_start not in opaque_macro_calls
            else "statement"
        )
        # Synthetic LOCALs created by macro expansion are not evidence that
        # the source-level macro invocation is a declaration.
        roots.append({"root": node_id, "representative": node_id,
                      "kind": kind, "code": code,
                      "control_type": None, "forced_line_end": line_end,
                      "order": ast_spans.get(node_id, {}).get("order")})
        claimed.update(collect_descendants(node_id, children))

    represented_declaration_lines = {
        ast_spans.get(row["root"], {}).get("line_start")
        for row in roots if row["kind"] == "declaration"
    }
    bare_locals_by_line: dict[int, list[str]] = defaultdict(list)
    for node_id, node in ast_nodes.items():
        line = ast_spans.get(node_id, {}).get("line_start") or node.get("line")
        if (
            source_local(ast_spans.get(node_id, {}))
            and isinstance(line, int)
            and direct_block_child(node_id, parent, ast_nodes)
            and line not in control_header_lines
            and line not in represented_declaration_lines
            and line not in opaque_macro_calls
        ):
            bare_locals_by_line[line].append(node_id)
    for line_start, local_ids in sorted(bare_locals_by_line.items()):
        ordered_locals = sorted(local_ids, key=lambda raw_id: (
            ast_spans.get(raw_id, {}).get("order")
            if isinstance(ast_spans.get(raw_id, {}).get("order"), int) else 10**9,
            raw_id,
        ))
        root_id = ordered_locals[0]
        code, line_end = source_statement(lines, line_start, metadata["line_end"])
        raw = ast_spans.get(root_id, {})
        roots.append({
            "root": root_id,
            "representative": root_id,
            "aliases": ordered_locals,
            "kind": "declaration",
            "code": code,
            "control_type": None,
            "declared_name": raw.get("name") or None,
            "declared_type": raw.get("type_full_name") or None,
            "forced_line_end": line_end,
            "order": raw.get("order"),
        })
        claimed.update(ordered_locals)

    # A frontend may emit several CFG/AST nodes for one physical occurrence,
    # but repeated identical statements on one line are distinct executions.
    # Count literal source occurrences as a fallback while the Joern probe does
    # not expose precise column/source offsets.
    deduplicated: dict[tuple, list[dict]] = {}
    preference = {"return": 3, "declaration": 2, "statement": 1}
    for row in roots:
        line_start = (ast_spans.get(row["root"], {}).get("line_start")
                      or ast_nodes[row["root"]].get("line"))
        normalized = re.sub(r"\s+", " ", row["code"]).strip()
        column = ast_spans.get(row["root"], {}).get("column_start")
        column = column if type(column) is int and column > 0 else None
        # New Joern probes supply source columns; legacy probes fall back to
        # counting distinct source occurrences of normalized statement text.
        key = (line_start, normalized, column)
        row["aliases"] = list(row.get("aliases", [row["root"]]))
        candidates = deduplicated.setdefault(key, [])
        if column is not None:
            occurrences = 1
        elif isinstance(line_start, int) and 1 <= line_start <= len(lines) and normalized:
            pattern = re.escape(normalized).replace(r"\ ", r"\s+")
            occurrences = len(re.findall(pattern, lines[line_start - 1]))
        else:
            occurrences = 0
        if len(candidates) < max(1, occurrences):
            candidates.append(row)
            continue
        # Merge redundant AST roots and retain existing deterministic priority.
        existing = candidates[-1]
        row_preference = preference.get(row["kind"], 0)
        existing_preference = preference.get(existing["kind"], 0)
        row_tie = (row.get("order") if isinstance(row.get("order"), int)
                   else 10**9, str(row["root"]))
        existing_tie = (existing.get("order") if isinstance(existing.get("order"), int)
                        else 10**9, str(existing["root"]))
        if row_preference > existing_preference or (
            row_preference == existing_preference and row_tie < existing_tie
        ):
            row["aliases"].extend(existing["aliases"])
            candidates[-1] = row
        else:
            existing["aliases"].extend(row["aliases"])
    roots = [row for group in deduplicated.values() for row in group]

    kind_rank = {
        "parameter": -1,
        "declaration": 0,
        "for_init": 1,
        "predicate": 2,
        "switch": 2,
        "for_update": 3,
        "statement": 4,
        "return": 5,
    }
    # CPG AST order preserves source order for same-line parameters and
    # statements; lexical code order would silently reorder them.
    roots.sort(key=lambda row: (
        ast_spans.get(row["root"], {}).get("line_start")
        or ast_nodes[row["root"]].get("line") or -1,
        kind_rank.get(row["kind"], 99),
        row.get("order") if isinstance(row.get("order"), int) else 10**9,
        row["code"], row["root"],
    ))
    owners: dict[str, str] = {}
    nodes = []
    for index, row in enumerate(roots):
        root_id = row["root"]
        span = recover_statement_span(
            root_id, ast_nodes, ast_spans, children,
            metadata["line_start"], metadata["line_end"],
        )
        line_end = row.get("forced_line_end") or span["line_end"]
        if isinstance(line_end, int):
            line_end = min(line_end, metadata["line_end"])
        node = {
            "id": index,
            "raw_id": row["representative"],
            "analysis_roots": sorted(set(row.get("aliases", [root_id]))),
            "kind": row["kind"],
            "code": re.sub(r"\s+", " ", row["code"]).strip(),
            "line_start": span["line_start"],
            "line_end": line_end,
            "scope_depth": lexical_scope_depth(
                root_id, parent, children, ast_nodes
            ),
            "control_type": row["control_type"],
            "declared_name": row.get("declared_name"),
            "declared_type": row.get("declared_type"),
        }
        if row["kind"] in {"declaration", "for_init"}:
            line = span["line_start"]
            locals_on_line = [
                raw for raw in ast_spans.values()
                if source_local(raw) and raw.get("line_start") == line
            ]
            if locals_on_line:
                local = sorted(locals_on_line, key=lambda item: str(item.get("raw_id")))[0]
                node["declared_name"] = local.get("name") or None
                node["declared_type"] = local.get("type_full_name") or None
        nodes.append(node)
        owner_key = row["representative"]
        for alias_root in sorted(
            row.get("aliases", [root_id]),
            key=lambda raw_id: raw_node_sort_key(raw_id, ast_nodes, ast_spans),
        ):
            for raw_id in sorted(
                collect_descendants(alias_root, children),
                key=lambda descendant: raw_node_sort_key(
                    descendant, ast_nodes, ast_spans
                ),
            ):
                owners[raw_id] = owner_key
        owners[row["representative"]] = owner_key
        if row["control_type"] and parent.get(root_id):
            control_id = parent[root_id]
            if ast_nodes.get(control_id, {}).get("label") == "CONTROL_STRUCTURE":
                owners[control_id] = owner_key
    owners.update(declaration_owners(nodes, ast_nodes, ast_spans))
    retained_roots = {node["raw_id"] for node in nodes}
    for line, call_root in opaque_macro_calls.items():
        if call_root not in retained_roots:
            raise ValueError(f"opaque macro source CALL was not retained: {line}")
        # All raw Joern AST/CFG fragments on this line share one source-level
        # macro invocation. Assign them to the retained CALL, so the CFG/PDG
        # projection cannot leak internal expanded nodes onto a preceding IF.
        for raw_id, raw in ast_spans.items():
            if raw.get("line_start") == line:
                owners[raw_id] = call_root
    return nodes, owners, parent, children


def nearest_owner(node_id, owners, parent):
    seen = set()
    current = node_id
    while current is not None and current not in seen:
        seen.add(current)
        if current in owners:
            return owners[current]
        current = parent.get(current)
    return None


def project_cfg(cfg_edges, owners, parent, ast_nodes, source_roots):
    adjacency: dict[str, list[str]] = defaultdict(list)
    for src, dst, _ in cfg_edges:
        adjacency[src].append(dst)
    projected = set()
    for raw_src in adjacency:
        if raw_src not in source_roots:
            continue
        src_owner = nearest_owner(raw_src, owners, parent)
        if src_owner is None:
            continue
        queue = deque(adjacency[raw_src])
        seen = set()
        while queue:
            current = queue.popleft()
            if current in seen:
                continue
            seen.add(current)
            if ast_nodes.get(current, {}).get("label") == "METHOD_RETURN":
                continue
            dst_owner = nearest_owner(current, owners, parent)
            if dst_owner is not None and dst_owner != src_owner:
                projected.add((src_owner, dst_owner))
                continue
            queue.extend(adjacency.get(current, []))
    return projected


def lexical_entry_owner(
    node_id, owners, children, ast_nodes, ast_spans, excluded_owner
):
    label = ast_nodes.get(node_id, {}).get("label")
    if label not in {"BLOCK", "CONTROL_STRUCTURE"}:
        owner = owners.get(node_id)
        if owner is not None and owner != excluded_owner:
            return owner
    ordered_children = sorted(children.get(node_id, []), key=lambda child: (
        ast_spans.get(child, {}).get("order")
        if isinstance(ast_spans.get(child, {}).get("order"), int) else 10**9,
        child,
    ))
    for child in ordered_children:
        owner = lexical_entry_owner(
            child, owners, children, ast_nodes, ast_spans, excluded_owner
        )
        if owner is not None:
            return owner
    return None


def augment_cfg_with_bare_declarations(
    projected_cfg, nodes, cfg_ids, owners, parent, children, ast_nodes, ast_spans
):
    result = set(projected_cfg)
    bare_declarations = [
        node for node in nodes
        if node["kind"] == "declaration"
        and not any(root in cfg_ids for root in node["analysis_roots"])
    ]
    for node in sorted(bare_declarations, key=lambda item: item["id"]):
        root = node["raw_id"]
        block = parent.get(root)
        if ast_nodes.get(block, {}).get("label") != "BLOCK":
            continue
        direct_children = sorted(children.get(block, []), key=lambda child: (
            ast_spans.get(child, {}).get("order")
            if isinstance(ast_spans.get(child, {}).get("order"), int) else 10**9,
            child,
        ))
        aliases = set(node["analysis_roots"])
        positions = [
            index for index, child in enumerate(direct_children)
            if child in aliases
        ]
        if not positions:
            continue
        first_position = min(positions)
        last_position = max(positions)

        previous_child = None
        previous_owner = None
        for child in reversed(direct_children[:first_position]):
            owner = nearest_owner(child, owners, parent)
            if owner is not None and owner != root:
                previous_child = child
                previous_owner = owner
                break

        next_owner = None
        for child in direct_children[last_position + 1:]:
            owner = lexical_entry_owner(
                child, owners, children, ast_nodes, ast_spans, root
            )
            if owner is not None:
                next_owner = owner
                break

        previous_owners = set()
        if previous_child is not None:
            for raw_id in collect_descendants(previous_child, children):
                owner = nearest_owner(raw_id, owners, parent)
                if owner is not None and owner != root:
                    previous_owners.add(owner)

        if next_owner is not None:
            redirected = {
                (src, dst) for src, dst in result
                if dst == next_owner and src in previous_owners
            }
            if previous_child is None:
                control_id = parent.get(block)
                control_owner = nearest_owner(control_id, owners, parent)
                if control_owner is not None and (control_owner, next_owner) in result:
                    redirected.add((control_owner, next_owner))
            for src, dst in redirected:
                result.remove((src, dst))
                result.add((src, root))
            result.add((root, next_owner))
            continue

        outgoing = {
            (src, dst) for src, dst in result
            if src in previous_owners and dst not in previous_owners
        }
        for src, dst in outgoing:
            result.remove((src, dst))
            result.add((src, root))
            result.add((root, dst))
        if not outgoing and previous_owner is not None:
            result.add((previous_owner, root))
        if previous_child is None:
            control_id = parent.get(block)
            control_owner = nearest_owner(control_id, owners, parent)
            if control_owner is not None:
                targets = [dst for src, dst in result if src == control_owner]
                result.add((control_owner, root))
                for target in targets:
                    result.add((root, target))
    return result


def project_dependencies(pdg_edges, owners, parent, ast_nodes):
    projected: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for src, dst, raw_label in pdg_edges:
        if raw_label.split(":", 1)[0] != "CDG":
            continue
        if ast_nodes.get(src, {}).get("label") == "METHOD_RETURN":
            continue
        if ast_nodes.get(dst, {}).get("label") == "METHOD_RETURN":
            continue
        src_owner = nearest_owner(src, owners, parent)
        dst_owner = nearest_owner(dst, owners, parent)
        if src_owner is None or dst_owner is None or src_owner == dst_owner:
            continue
        projected[("CDG", src_owner, dst_owner)]
    return projected


def ordered_ast_children(node_id, children, ast_spans):
    return sorted(
        children.get(node_id, []),
        key=lambda child: (
            ast_spans.get(child, {}).get("order")
            if isinstance(ast_spans.get(child, {}).get("order"), int) else 10**9,
            child,
        ),
    )


def identifier_is_read(node_id, statement_root, parent, children, ast_nodes, ast_spans):
    current = node_id
    while current is not None and current != statement_root:
        ancestor = parent.get(current)
        if ancestor is None:
            break
        if ast_nodes.get(ancestor, {}).get("label") == "<operator>.assignment":
            operands = ordered_ast_children(ancestor, children, ast_spans)
            if operands and current in collect_descendants(operands[0], children):
                # A plain identifier on the left is overwritten. Identifiers
                # below *p, a[i], or field accesses are still read to compute
                # the destination address.
                return ast_nodes.get(operands[0], {}).get("label") != "IDENTIFIER"
        current = ancestor
    return True


def declaration_owners(nodes, ast_nodes, ast_spans):
    result = {
        node["raw_id"]: node["raw_id"]
        for node in nodes if node["kind"] == "parameter"
    }
    declarations_by_line: dict[int, list[str]] = defaultdict(list)
    for node in nodes:
        if node["kind"] in {"declaration", "for_init"} and isinstance(node["line_start"], int):
            declarations_by_line[node["line_start"]].append(node["raw_id"])
    for raw_id, raw in ast_spans.items():
        if not source_local(raw):
            continue
        owners = declarations_by_line.get(raw.get("line_start"), [])
        if len(owners) == 1:
            result[raw_id] = owners[0]
    return result


SHORT_CIRCUIT_OPERATORS = {
    "<operator>.logicalAnd", "<operator>.logicalOr",
    "<operator>.conditional", "<operator>.elvis",
}


def definition_is_conditional(raw_id, statement_root, parent, children,
                              ast_nodes, ast_spans):
    """Detect a write that can be skipped within one statement-graph node."""
    current = raw_id
    while current != statement_root:
        ancestor = parent.get(current)
        if ancestor is None:
            break
        if ast_nodes.get(ancestor, {}).get("label") in SHORT_CIRCUIT_OPERATORS:
            ordered = ordered_ast_children(ancestor, children, ast_spans)
            if ordered and current in ordered[1:]:
                return True
        current = ancestor
    return False


def statement_variable_facts(
    statement_roots, parent, children, ast_nodes, ast_spans
):
    uses: dict[str, str] = {}
    definitions: set[str] = set()
    conditional_definitions: set[str] = set()

    for statement_root in statement_roots:
        descendants = sorted(
            collect_descendants(statement_root, children),
            key=lambda raw_id: raw_node_sort_key(raw_id, ast_nodes, ast_spans),
        )
        for raw_id in descendants:
            raw = ast_spans.get(raw_id, {})
            if raw.get("label") != "IDENTIFIER" or not raw.get("ref_id"):
                continue
            if not identifier_is_read(
                raw_id, statement_root, parent, children, ast_nodes, ast_spans
            ):
                continue
            ref_id = str(raw["ref_id"])
            symbol = str(
                raw.get("name") or ast_nodes.get(raw_id, {}).get("code") or ""
            ).strip()
            if symbol:
                uses[ref_id] = symbol

        for raw_id in descendants:
            label = str(ast_nodes.get(raw_id, {}).get("label") or "")
            operands = ordered_ast_children(raw_id, children, ast_spans)
            lhs = operands[0] if operands else None
            if label.startswith("<operator>.assignment") or label in {
                "<operator>.postIncrement", "<operator>.postDecrement",
                "<operator>.preIncrement", "<operator>.preDecrement",
            }:
                if ast_nodes.get(lhs, {}).get("label") == "IDENTIFIER":
                    ref_id = ast_spans.get(lhs, {}).get("ref_id")
                    if ref_id:
                        target = (
                            conditional_definitions if definition_is_conditional(
                                raw_id, statement_root, parent, children,
                                ast_nodes, ast_spans,
                            ) else definitions
                        )
                        target.add(str(ref_id))
    return uses, definitions, conditional_definitions


def merge_definition_maps(target, source):
    for ref_id, owners in source.items():
        target.setdefault(ref_id, set()).update(owners)


def reaching_definition_inputs(nodes, cfg_edges, variable_facts):
    executable = [node["raw_id"] for node in nodes if node["kind"] != "parameter"]
    if not executable:
        return {}
    executable_set = set(executable)
    predecessors: dict[str, set[str]] = defaultdict(set)
    for src, dst in cfg_edges:
        if src in executable_set and dst in executable_set:
            predecessors[dst].add(src)

    entry_roots = {root for root in executable if not predecessors[root]}
    # A loop may be the first statement and still have a back-edge predecessor.
    entry_roots.add(executable[0])
    parameter_defs = {
        node["raw_id"]: {node["raw_id"]}
        for node in nodes if node["kind"] == "parameter"
    }
    in_maps = {root: {} for root in executable}
    out_maps = {root: {} for root in executable}

    changed = True
    while changed:
        changed = False
        for root in executable:
            incoming: dict[str, set[str]] = {}
            for predecessor in predecessors[root]:
                merge_definition_maps(incoming, out_maps[predecessor])
            if root in entry_roots:
                merge_definition_maps(incoming, parameter_defs)

            outgoing = {
                ref_id: set(owners) for ref_id, owners in incoming.items()
            }
            for ref_id in variable_facts[root][1]:
                outgoing[ref_id] = {root}
            # A MAY-definition cannot kill an incoming definition because the
            # conditional operation may be skipped on this statement's path.
            for ref_id in variable_facts[root][2]:
                outgoing.setdefault(ref_id, set()).add(root)
            if incoming != in_maps[root] or outgoing != out_maps[root]:
                in_maps[root] = incoming
                out_maps[root] = outgoing
                changed = True
    return in_maps


PURE_VALUE_OPERATORS = {
    "<operator>.addition", "<operator>.subtraction",
    "<operator>.multiplication", "<operator>.division",
    "<operator>.modulo", "<operator>.shiftLeft",
    "<operator>.arithmeticShiftRight", "<operator>.logicalShiftRight",
    "<operator>.and", "<operator>.or", "<operator>.xor",
    "<operator>.logicalAnd", "<operator>.logicalOr",
    "<operator>.equals", "<operator>.notEquals",
    "<operator>.lessThan", "<operator>.lessEqualsThan",
    "<operator>.greaterThan", "<operator>.greaterEqualsThan",
    "<operator>.minus", "<operator>.plus", "<operator>.not",
    "<operator>.cast", "<operator>.addressOf",
}
PRE_UPDATE_OPERATORS = {
    "<operator>.preIncrement", "<operator>.preDecrement",
}
POST_UPDATE_OPERATORS = {
    "<operator>.postIncrement", "<operator>.postDecrement",
}
MEMORY_ACCESS_OPERATORS = {
    "<operator>.indirection", "<operator>.indirectIndexAccess",
}
# Distinct from AST root IDs (strings): a memory value supplied at method
# entry, before any explicit write to that exact symbolic location.
MEMORY_ENTRY_OWNER = ("memory-entry",)
# Bound the cost/precision of nested pointer resolution. Deeper ambiguous
# expressions remain unresolved rather than being matched by source text.
MAX_NESTED_MEMORY_PASSES = 8


def identifier_value_key(raw_id, statement_root, reaching_inputs, ast_spans,
                         use_current_definition=False):
    raw = ast_spans.get(raw_id, {})
    ref_id = raw.get("ref_id")
    if not ref_id:
        return None
    ref_id = str(ref_id)
    definitions = (
        {statement_root} if use_current_definition
        else reaching_inputs.get(statement_root, {}).get(ref_id, set())
    )
    if len(definitions) != 1:
        return None
    return ("identifier", ref_id, next(iter(definitions)))


def expression_value_key(raw_id, statement_root, reaching_inputs,
                         children, ast_nodes, ast_spans, memory_inputs=None):
    node = ast_nodes.get(raw_id, {})
    label = str(node.get("label") or "")
    ordered = ordered_ast_children(raw_id, children, ast_spans)
    if label == "IDENTIFIER":
        return identifier_value_key(
            raw_id, statement_root, reaching_inputs, ast_spans
        )
    if label == "LITERAL":
        return ("literal", str(node.get("code") or "").strip())
    if label in MEMORY_ACCESS_OPERATORS:
        # A pointer loaded by *pp is a VALUE, not the *pp location itself.
        # Its version is the unique owner of that location on entry to the
        # statement. If multiple definitions reach it, aliasing is ambiguous
        # and the outer location must remain unknown (fail closed).
        if memory_inputs is None:
            return None
        location = memory_location_key(
            raw_id, statement_root, reaching_inputs,
            children, ast_nodes, ast_spans, memory_inputs=memory_inputs,
        )
        if location is None:
            return None
        owners = memory_inputs.get(statement_root, {}).get(location, set())
        if len(owners) != 1:
            return None
        return ("memory-value", location, next(iter(owners)))
    if label in PRE_UPDATE_OPERATORS and len(ordered) == 1:
        operand = ordered[0]
        if ast_nodes.get(operand, {}).get("label") != "IDENTIFIER":
            return None
        return identifier_value_key(
            operand, statement_root, reaching_inputs, ast_spans,
            use_current_definition=True,
        )
    if label in POST_UPDATE_OPERATORS and len(ordered) == 1:
        return expression_value_key(
            ordered[0], statement_root, reaching_inputs,
            children, ast_nodes, ast_spans, memory_inputs=memory_inputs,
        )
    if label not in PURE_VALUE_OPERATORS or not ordered:
        return None
    operands = []
    for child in ordered:
        operand = expression_value_key(
            child, statement_root, reaching_inputs,
            children, ast_nodes, ast_spans, memory_inputs=memory_inputs,
        )
        if operand is None:
            return None
        operands.append(operand)
    return ("operator", label, tuple(operands))


def memory_location_key(raw_id, statement_root, reaching_inputs,
                        children, ast_nodes, ast_spans, memory_inputs=None):
    label = str(ast_nodes.get(raw_id, {}).get("label") or "")
    ordered = ordered_ast_children(raw_id, children, ast_spans)
    if label == "<operator>.indirection" and len(ordered) == 1:
        pointer = expression_value_key(
            ordered[0], statement_root, reaching_inputs,
            children, ast_nodes, ast_spans, memory_inputs=memory_inputs,
        )
        return None if pointer is None else ("dereference", pointer)
    if label == "<operator>.indirectIndexAccess" and len(ordered) == 2:
        base = expression_value_key(
            ordered[0], statement_root, reaching_inputs,
            children, ast_nodes, ast_spans, memory_inputs=memory_inputs,
        )
        index = expression_value_key(
            ordered[1], statement_root, reaching_inputs,
            children, ast_nodes, ast_spans, memory_inputs=memory_inputs,
        )
        if base is None or index is None:
            return None
        return ("index", base, index)
    return None


def memory_access_mode(raw_id, statement_root, parent, children,
                       ast_nodes, ast_spans):
    current = raw_id
    while current is not None and current != statement_root:
        ancestor = parent.get(current)
        if ancestor is None:
            break
        label = str(ast_nodes.get(ancestor, {}).get("label") or "")
        operands = ordered_ast_children(ancestor, children, ast_spans)
        # A nested dereference reads an address needed by an outer lvalue.
        # In **pp = 7, inner *pp is a read, not another write.
        if label in MEMORY_ACCESS_OPERATORS:
            return "read"
        if label.startswith("<operator>.assignment") and operands:
            lhs = operands[0]
            lhs_nodes = collect_descendants(lhs, children)
            if raw_id == lhs or raw_id in lhs_nodes:
                return "write" if label == "<operator>.assignment" else "readwrite"
            return "read"
        if label in PRE_UPDATE_OPERATORS | POST_UPDATE_OPERATORS and operands:
            operand_nodes = collect_descendants(operands[0], children)
            if raw_id == operands[0] or raw_id in operand_nodes:
                return "readwrite"
        current = ancestor
    return "read"


def memory_accesses(statement_roots, statement_root, reaching_inputs,
                    parent, children, ast_nodes, ast_spans, memory_inputs=None):
    result = []
    seen = set()
    raw_ids = set()
    for analysis_root in statement_roots:
        raw_ids.update(collect_descendants(analysis_root, children))
    for raw_id in sorted(raw_ids, key=lambda item: (
        ast_spans.get(item, {}).get("line_start") or 10**9,
        ast_spans.get(item, {}).get("order")
        if isinstance(ast_spans.get(item, {}).get("order"), int) else 10**9,
        item,
    )):
        if raw_id in seen:
            continue
        seen.add(raw_id)
        if ast_nodes.get(raw_id, {}).get("label") not in MEMORY_ACCESS_OPERATORS:
            continue
        key = memory_location_key(
            raw_id, statement_root, reaching_inputs,
            children, ast_nodes, ast_spans, memory_inputs=memory_inputs,
        )
        if key is None:
            continue
        code = re.sub(
            r"\s+", " ", str(ast_nodes[raw_id].get("code") or "")
        ).strip()
        if not code:
            continue
        mode = memory_access_mode(
            raw_id, statement_root, parent, children, ast_nodes, ast_spans
        )
        conditional = definition_is_conditional(
            raw_id, statement_root, parent, children, ast_nodes, ast_spans,
        ) if mode in {"write", "readwrite"} else False
        result.append((key, code, mode, conditional))
    return result


def merge_memory_maps(target, source):
    for location, owners in source.items():
        target.setdefault(location, set()).update(owners)


def memory_reaching_inputs(nodes, cfg_edges, memory_facts, *, track_entry=False):
    executable = [node["raw_id"] for node in nodes if node["kind"] != "parameter"]
    if not executable:
        return {}
    executable_set = set(executable)
    predecessors: dict[str, set[str]] = defaultdict(set)
    for src, dst in cfg_edges:
        if src in executable_set and dst in executable_set:
            predecessors[dst].add(src)
    entry_roots = {root for root in executable if not predecessors[root]}
    entry_roots.add(executable[0])
    # Track the no-write path explicitly for pointer-valued memory. Without
    # it, a write in one branch incorrectly looks like the sole reaching
    # version after a merge where the other branch retained the entry value.
    entry_values = {
        loc: {MEMORY_ENTRY_OWNER}
        for facts in memory_facts.values() for loc in facts
    } if track_entry else {}
    in_maps = {root: {} for root in executable}
    out_maps = {root: {} for root in executable}
    changed = True
    while changed:
        changed = False
        for root in executable:
            incoming = {}
            for predecessor in predecessors[root]:
                merge_memory_maps(incoming, out_maps[predecessor])
            if root in entry_roots:
                merge_memory_maps(incoming, entry_values)
            outgoing = {
                location: set(owners) for location, owners in incoming.items()
            }
            for location, fact in memory_facts.get(root, {}).items():
                if fact["write"]:
                    if fact.get("unconditional_write", True):
                        outgoing[location] = {root}
                    else:
                        outgoing.setdefault(location, set()).add(root)
            if incoming != in_maps[root] or outgoing != out_maps[root]:
                in_maps[root] = incoming
                out_maps[root] = outgoing
                changed = True
    return in_maps


def augment_syntax_dependencies(
    dependencies, nodes, cfg_edges, parent, children, ast_nodes, ast_spans
):
    node_roots = {node["raw_id"] for node in nodes}
    variable_facts = {
        node["raw_id"]: statement_variable_facts(
            node["analysis_roots"], parent, children, ast_nodes, ast_spans
        )
        for node in nodes if node["kind"] != "parameter"
    }
    reaching_inputs = reaching_definition_inputs(nodes, cfg_edges, variable_facts)

    # REF identifies the declaration, while CFG reaching definitions decide
    # which concrete write supplies each use. This prevents a killed parameter
    # definition from remaining connected after a plain assignment.
    for root, (uses, _, _) in variable_facts.items():
        for ref_id, symbol in uses.items():
            for src_owner in reaching_inputs[root].get(ref_id, set()):
                if src_owner != root and src_owner in node_roots:
                    dependencies[("DDG", src_owner, root)].add(symbol)

    def build_memory_facts(versions):
        memory_facts = {}
        for node in nodes:
            if node["kind"] == "parameter":
                continue
            root = node["raw_id"]
            facts = {}
            for location, symbol, mode, conditional in memory_accesses(
                node["analysis_roots"], root, reaching_inputs,
                parent, children, ast_nodes, ast_spans, memory_inputs=versions,
            ):
                fact = facts.setdefault(location, {
                    "read": False, "write": False,
                    "unconditional_write": False, "symbols": set(),
                })
                if mode in {"read", "readwrite"}:
                    fact["read"] = True
                    fact["symbols"].add(symbol)
                if mode in {"write", "readwrite"}:
                    fact["write"] = True
                    if not conditional:
                        fact["unconditional_write"] = True
            memory_facts[root] = facts
        return memory_facts

    # Pass 0 resolves direct accesses (*p, a[i]). Later passes can resolve
    # nested pointers (**pp, ***pp) using the uniquely reaching version of
    # each inner memory value. Values with competing owners remain unknown.
    # No statement-text matching or assumptions about unknown aliases.
    memory_inputs = None
    memory_facts = None
    for _ in range(MAX_NESTED_MEMORY_PASSES):
        next_facts = build_memory_facts(memory_inputs)
        next_inputs = memory_reaching_inputs(
            nodes, cfg_edges, next_facts, track_entry=True,
        )
        if next_facts == memory_facts and next_inputs == memory_inputs:
            memory_facts, memory_inputs = next_facts, next_inputs
            break
        memory_facts, memory_inputs = next_facts, next_inputs
    else:
        # An unresolved or nonconvergent pointer-location identity must never
        # leak into a must-alias DDG edge. Keep only direct accesses instead
        # of trusting a partially resolved final iteration.
        memory_facts = build_memory_facts(None)
        memory_inputs = memory_reaching_inputs(
            nodes, cfg_edges, memory_facts, track_entry=True,
        )
    for root, facts in memory_facts.items():
        for location, fact in facts.items():
            if not fact["read"]:
                continue
            for src_owner in memory_inputs[root].get(location, set()):
                if src_owner == root or src_owner not in node_roots:
                    continue
                for symbol in fact["symbols"]:
                    dependencies[("DDG", src_owner, root)].add(symbol)


def ast_contains(root_id, node_id, parent):
    current = node_id
    while current is not None:
        if current == root_id:
            return True
        current = parent.get(current)
    return False


def control_structure_type(node_id, ast_nodes, ast_spans):
    raw_type = str(ast_spans.get(node_id, {}).get("control_structure_type") or "").upper()
    if raw_type:
        return raw_type
    return str(ast_nodes.get(node_id, {}).get("code") or "").split(" ", 1)[0].upper().rstrip(";")


def break_true_target(
    true_body, ordered, parent, children, ast_nodes, ast_spans,
):
    """Resolve an `if (cond) break;` true branch structurally."""
    break_nodes = []
    queue = deque([true_body])
    while queue:
        current = queue.popleft()
        if (
            ast_nodes.get(current, {}).get("label") == "CONTROL_STRUCTURE"
            and control_structure_type(current, ast_nodes, ast_spans) == "BREAK"
        ):
            break_nodes.append(current)
            continue
        queue.extend(children.get(current, []))
    if len(break_nodes) != 1:
        return None

    current = parent.get(break_nodes[0])
    while current is not None:
        if (
            ast_nodes.get(current, {}).get("label") == "CONTROL_STRUCTURE"
            and control_structure_type(current, ast_nodes, ast_spans) in {"WHILE", "FOR", "DO"}
        ):
            outside = [
                target for target in ordered
                if not ast_contains(current, target, parent)
            ]
            if len(outside) == 1:
                return outside[0]
            return None
        current = parent.get(current)
    return None


def continue_true_target(
    true_body, ordered, by_raw, parent, children, ast_nodes, ast_spans,
):
    """Resolve an `if (cond) continue;` true branch structurally."""
    continue_nodes = []
    queue = deque([true_body])
    while queue:
        current = queue.popleft()
        if (
            ast_nodes.get(current, {}).get("label") == "CONTROL_STRUCTURE"
            and control_structure_type(current, ast_nodes, ast_spans) == "CONTINUE"
        ):
            continue_nodes.append(current)
            continue
        queue.extend(children.get(current, []))
    if len(continue_nodes) != 1:
        return None

    current = parent.get(continue_nodes[0])
    while current is not None:
        if (
            ast_nodes.get(current, {}).get("label") == "CONTROL_STRUCTURE"
            and control_structure_type(current, ast_nodes, ast_spans) in {"WHILE", "FOR", "DO"}
        ):
            loop_type = control_structure_type(current, ast_nodes, ast_spans)
            inside = [
                target for target in ordered
                if ast_contains(current, target, parent)
            ]
            if loop_type == "FOR":
                updates = [
                    target for target in inside
                    if by_raw.get(target, {}).get("kind") == "for_update"
                ]
                if updates:
                    return min(
                        updates,
                        key=lambda target: (
                            by_raw.get(target, {}).get("line_start") or 10**9,
                            ast_spans.get(target, {}).get("order")
                            if isinstance(ast_spans.get(target, {}).get("order"), int)
                            else 10**9,
                            target,
                        ),
                    )

            predicates = [
                target for target in inside
                if by_raw.get(target, {}).get("kind") == "predicate"
                and by_raw.get(target, {}).get("control_type") == loop_type
            ]
            if len(predicates) == 1:
                return predicates[0]

            ordered_children = ordered_ast_children(current, children, ast_spans)
            body_root = ordered_children[-1] if ordered_children else None
            body_hits = [
                target for target in inside
                if body_root is not None and ast_contains(body_root, target, parent)
            ]
            if body_hits:
                return min(
                    body_hits,
                    key=lambda target: (
                        by_raw.get(target, {}).get("line_start") or 10**9,
                        by_raw.get(target, {}).get("code") or "",
                        target,
                    ),
                )
            return None
        current = parent.get(current)
    return None


def goto_true_target(
    true_body, ordered, parent, children, ast_nodes, ast_spans,
):
    jump_labels = []
    queue = deque(children.get(true_body, []))
    while queue:
        current = queue.popleft()
        node = ast_nodes.get(current, {})
        raw = ast_spans.get(current, {})
        node_label = raw.get("label") or node.get("label")
        if node_label == "JUMP_LABEL":
            label = str(raw.get("name") or raw.get("code") or node.get("code") or "").strip()
            if label:
                jump_labels.append(label)
        queue.extend(children.get(current, []))
    if not jump_labels:
        return None

    for label in jump_labels:
        targets = [
            node_id for node_id, node in ast_nodes.items()
            if (ast_spans.get(node_id, {}).get("label") or node.get("label")) == "JUMP_TARGET"
            and str(
                ast_spans.get(node_id, {}).get("name")
                or node.get("code") or ""
            ).strip() == label
        ]
        for jump_target in targets:
            block = parent.get(jump_target)
            if ast_nodes.get(block, {}).get("label") != "BLOCK":
                continue
            target_order = ast_spans.get(jump_target, {}).get("order")
            if not isinstance(target_order, int):
                continue
            following = sorted(
                (child for child in children.get(block, [])
                 if isinstance(ast_spans.get(child, {}).get("order"), int)
                 and ast_spans[child]["order"] > target_order),
                key=lambda child: ast_spans[child]["order"],
            )
            for sibling in following:
                hits = [
                    target for target in ordered
                    if ast_contains(sibling, target, parent)
                ]
                if len(hits) == 1:
                    return hits[0]
    return None


def structural_true_target(
    src, ordered, by_raw, parent, children, ast_nodes, ast_spans,
):
    control_id = parent.get(src)
    if ast_nodes.get(control_id, {}).get("label") != "CONTROL_STRUCTURE":
        return None

    control_type = by_raw[src].get("control_type")
    ordered_children = ordered_ast_children(control_id, children, ast_spans)
    if control_type == "FOR" and ordered_children:
        body_root = ordered_children[-1]
        body_hits = [
            target for target in ordered if ast_contains(body_root, target, parent)
        ]
        if len(body_hits) == 1:
            return body_hits[0]
        if not body_hits:
            # Projection can legitimately remove every CFG-bearing statement
            # inside the loop body (for example calls folded into a source
            # statement owner). In that projected graph, the true path reaches
            # the update directly. Require exactly one projected update target
            # so this remains structural and fail-closed.
            update_hits = [
                target for target in ordered
                if by_raw.get(target, {}).get("kind") == "for_update"
            ]
            if len(update_hits) == 1:
                return update_hits[0]

    body_blocks = [
        child for child in children.get(control_id, [])
        if ast_nodes.get(child, {}).get("label") == "BLOCK"
    ]
    if not body_blocks and control_type in {"WHILE", "FOR", "DO"}:
        for child in children.get(control_id, []):
            if ast_contains(child, src, parent):
                continue
            hits = [
                target for target in ordered
                if ast_contains(child, target, parent)
            ]
            if len(hits) == 1:
                return hits[0]
    if not body_blocks:
        return None

    true_body = body_blocks[0]
    true_hits = [
        target for target in ordered if ast_contains(true_body, target, parent)
    ]
    if len(true_hits) == 1:
        return true_hits[0]

    if control_type == "IF":
        abrupt_target = break_true_target(
            true_body, ordered, parent, children, ast_nodes, ast_spans,
        )
        if abrupt_target is not None:
            return abrupt_target
        abrupt_target = continue_true_target(
            true_body, ordered, by_raw, parent, children, ast_nodes, ast_spans,
        )
        if abrupt_target is not None:
            return abrupt_target
        abrupt_target = goto_true_target(
            true_body, ordered, parent, children, ast_nodes, ast_spans,
        )
        if abrupt_target is not None:
            return abrupt_target

    if control_type != "IF" or len(ordered) != 2:
        return None

    if len(body_blocks) > 1:
        false_hits = [
            target for target in ordered
            if ast_contains(body_blocks[1], target, parent)
        ]
        if len(false_hits) == 1:
            return next(target for target in ordered if target != false_hits[0])

    enclosing_block = parent.get(control_id)
    if ast_nodes.get(enclosing_block, {}).get("label") != "BLOCK":
        return None
    control_order = ast_spans.get(control_id, {}).get("order")
    if not isinstance(control_order, int):
        return None
    following = sorted(
        (child for child in children.get(enclosing_block, [])
         if isinstance(ast_spans.get(child, {}).get("order"), int)
         and ast_spans[child]["order"] > control_order),
        key=lambda child: ast_spans[child]["order"],
    )
    for sibling in following:
        hits = [
            target for target in ordered if ast_contains(sibling, target, parent)
        ]
        if len(hits) == 1:
            return next(target for target in ordered if target != hits[0])
    return None

def structural_false_target(
    src, ordered, by_raw, parent, children, ast_nodes, ast_spans,
):
    """Resolve an IF false/fallthrough target when it survives CFG projection."""
    control_id = parent.get(src)
    if (
        ast_nodes.get(control_id, {}).get("label") != "CONTROL_STRUCTURE"
        or by_raw.get(src, {}).get("control_type") != "IF"
    ):
        return None

    body_blocks = [
        child for child in children.get(control_id, [])
        if ast_nodes.get(child, {}).get("label") == "BLOCK"
    ]
    if len(body_blocks) > 1:
        false_hits = [
            target for target in ordered
            if ast_contains(body_blocks[1], target, parent)
        ]
        if len(false_hits) == 1:
            return false_hits[0]

    enclosing_block = parent.get(control_id)
    if ast_nodes.get(enclosing_block, {}).get("label") != "BLOCK":
        return None
    control_order = ast_spans.get(control_id, {}).get("order")
    if isinstance(control_order, int):
        following = sorted(
            (child for child in children.get(enclosing_block, [])
             if isinstance(ast_spans.get(child, {}).get("order"), int)
             and ast_spans[child]["order"] > control_order),
            key=lambda child: ast_spans[child]["order"],
        )
        for sibling in following:
            hits = [
                target for target in ordered
                if ast_contains(sibling, target, parent)
            ]
            if len(hits) == 1:
                return hits[0]

    loop_id = parent.get(enclosing_block)
    if ast_nodes.get(loop_id, {}).get("label") != "CONTROL_STRUCTURE":
        return None
    loop_type = control_structure_type(loop_id, ast_nodes, ast_spans)
    if loop_type not in {"WHILE", "FOR", "DO"}:
        return None
    if loop_type == "FOR":
        updates = [
            target for target in ordered
            if by_raw.get(target, {}).get("kind") == "for_update"
        ]
        if updates:
            return min(
                updates,
                key=lambda target: (
                    by_raw.get(target, {}).get("line_start") or 10**9,
                    ast_spans.get(target, {}).get("order")
                    if isinstance(ast_spans.get(target, {}).get("order"), int)
                    else 10**9,
                    target,
                ),
            )
    predicates = [
        target for target in ordered
        if by_raw.get(target, {}).get("kind") == "predicate"
        and by_raw.get(target, {}).get("control_type") == loop_type
    ]
    if len(predicates) == 1:
        return predicates[0]
    return None


def label_cfg(cfg_edges, nodes, case_labels, parent, children, ast_nodes, ast_spans):
    by_raw = {node["raw_id"]: node for node in nodes}
    outgoing: dict[str, list[str]] = defaultdict(list)
    for src, dst in cfg_edges:
        outgoing[src].append(dst)
    switch_entries = {
        by_raw[dst]["line_start"]
        for src, destinations in outgoing.items()
        if by_raw[src]["kind"] == "switch"
        for dst in destinations
    }
    result = []
    for src, dst in sorted(cfg_edges):
        src_node = by_raw[src]
        dst_node = by_raw[dst]
        label = None
        if src_node["kind"] == "switch":
            label = case_for_line(case_labels, dst_node["line_start"])
        elif src_node["kind"] == "predicate":
            ordered = sorted(outgoing[src], key=lambda raw_id: (
                by_raw[raw_id]["line_start"] or 10**9,
                by_raw[raw_id]["code"], raw_id,
            ))
            true_target = structural_true_target(
                src, ordered, by_raw, parent, children, ast_nodes, ast_spans,
            )
            false_target = structural_false_target(
                src, ordered, by_raw, parent, children, ast_nodes, ast_spans,
            )
            if len(ordered) > 1 and true_target is None:
                if src_node.get("control_type") != "FOR":
                    raise ValueError(
                        f"Unable to identify structural true target for {src_node}"
                    )
                # A projected FOR can have ambiguous body / update exits.
                # Preserve its CFG without inventing boolean branch labels.
            if true_target is not None and true_target != false_target:
                # Labels describe the evaluated predicate as written; unary `!`
                # is part of that predicate and must not trigger another inversion.
                if dst == true_target:
                    label = "true"
                elif false_target is not None:
                    label = "false" if dst == false_target else None
                elif len(ordered) == 2:
                    label = "false"
                elif src_node.get("control_type") == "FOR":
                    # Multiple outgoing projected edges need not represent
                    # distinct boolean outcomes. An update/continue may be a
                    # third edge after CFG owner projection; label only the
                    # unique branch outside the FOR AST as false.
                    control_id = parent.get(src)
                    outside = [
                        target for target in ordered
                        if not ast_contains(control_id, target, parent)
                    ]
                    if len(outside) == 1 and dst == outside[0]:
                        label = "false"
        else:
            src_case = case_for_line(case_labels, src_node["line_start"])
            dst_case = case_for_line(case_labels, dst_node["line_start"])
            if src_case and dst_case and src_case != dst_case:
                if dst_node["line_start"] in switch_entries:
                    label = "fallthrough"
        result.append((src, dst, label))
    return result


def build_graph(sample_dir: Path, fixtures_root: Path):
    metadata = json.loads((sample_dir / "metadata.json").read_text(encoding="utf-8"))
    ast_nodes, ast_edges = read_dot(sample_dir / "ast.dot")
    cfg_nodes, cfg_edges = read_dot(sample_dir / "cfg.dot")
    _, pdg_edges = read_dot(sample_dir / "pdg.dot")
    ast_spans = read_ast_spans(sample_dir / "ast_nodes.jsonl")
    source_path = fixtures_root / metadata["language"] / metadata["source_file"]
    nodes, owners, parent, children = build_statement_ir(
        ast_nodes, ast_edges, ast_spans, set(cfg_nodes), metadata, source_path
    )
    id_by_raw = {node["raw_id"]: node["id"] for node in nodes}
    case_labels = parse_case_labels(
        source_path, metadata["line_start"], metadata["line_end"]
    )
    cfg_source_roots = {
        raw_id for node in nodes for raw_id in node["analysis_roots"]
    }
    projected_cfg = project_cfg(
        cfg_edges, owners, parent, ast_nodes, cfg_source_roots
    )
    projected_cfg = augment_cfg_with_bare_declarations(
        projected_cfg, nodes, set(cfg_nodes), owners, parent, children,
        ast_nodes, ast_spans,
    )
    cfg = label_cfg(
        projected_cfg, nodes, case_labels, parent, children, ast_nodes, ast_spans,
    )
    dependencies = project_dependencies(
        pdg_edges, owners, parent, ast_nodes
    )
    augment_syntax_dependencies(
        dependencies, nodes, projected_cfg, parent, children, ast_nodes, ast_spans
    )
    edges = []
    for src, dst, label in cfg:
        edges.append({"type": "CFG", "src": id_by_raw[src],
                      "dst": id_by_raw[dst], "label": label, "symbols": []})
    for (edge_type, src, dst), symbols in sorted(dependencies.items()):
        edges.append({"type": edge_type, "src": id_by_raw[src],
                      "dst": id_by_raw[dst], "label": None,
                      "symbols": sorted(symbols)})
    edges.sort(key=lambda edge: (
        edge["type"], edge["src"], edge["dst"], edge["label"] or "",
        tuple(edge["symbols"]),
    ))
    internal_node_fields = {"raw_id", "analysis_roots"}
    public_nodes = [
        {key: value for key, value in node.items() if key not in internal_node_fields}
        for node in nodes
    ]
    return {
        "schema_version": 4,
        "abstraction": "statement_ir",
        "sample_id": sample_dir.name,
        "method": {
            "name": metadata["method_name"],
            "line_start": metadata["line_start"],
            "line_end": metadata["line_end"],
        },
        "nodes": public_nodes,
        "edges": edges,
        "counts": {
            "nodes": len(public_nodes),
            "cfg_edges": sum(edge["type"] == "CFG" for edge in edges),
            "cdg_edges": sum(edge["type"] == "CDG" for edge in edges),
            "ddg_edges": sum(edge["type"] == "DDG" for edge in edges),
        },
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    summary = []
    for sample_dir in sorted(path for path in args.raw.iterdir() if path.is_dir()):
        graph = build_graph(sample_dir, args.fixtures)
        output = args.out_dir / f"{sample_dir.name}.json"
        output.write_text(
            json.dumps(graph, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        summary.append({"sample_id": sample_dir.name, **graph["counts"]})
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
