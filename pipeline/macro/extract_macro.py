#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

EXTRACTOR_NAME = "macro_extract"
EXTRACTOR_VERSION = 5
SCHEMA_VERSION = 5
SPLITS = ("train", "valid", "test")
CLASSIFICATION_FILES = {split: f"primevul_{split}.jsonl" for split in SPLITS}
DIRECTIVE_RE = re.compile(r"^\s*#\s*(?P<keyword>[A-Za-z_]\w*)\b(?P<rest>.*)$")
DEFINED_RE = re.compile(r"\bdefined\s*(?:\(\s*([A-Za-z_]\w*)\s*\)|([A-Za-z_]\w*))")
IDENTIFIER_RE = re.compile(r"[A-Za-z_]\w*")
INTEGER_LITERAL_RE = re.compile(r"(?:0[xX][0-9A-Fa-f]+|\d+)(?:[uUlL]+)?")
TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<number>(?:0[xX][0-9A-Fa-f]+|\d+)(?:[uUlL]+)?)
  | (?P<char_constant>(?:L|u|U)?'(?:\\.|[^'\\])*')
  | (?P<string_literal>(?:u8|L|u|U)?"(?:\\.|[^"\\])*")
  | (?P<operator>\|\||&&|==|!=|<=|>=|<<|>>|[()!~<>^|&+\-*/%?:,])
  | (?P<identifier>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<other>.)
    """,
    re.VERBOSE,
)
COMPARISON_OPERATORS = {"==", "!=", "<", "<=", ">", ">="}
ARITHMETIC_BITWISE_OPERATORS = {"<<", ">>", "~", "^", "|", "&", "+", "-", "*", "/", "%"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON at {path}:{line_number}: {exc}") from exc
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number}: expected object")
            yield value


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> tuple[int, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(path.name + ".tmp")
    digest = hashlib.sha256()
    row_count = 0
    with temporary_path.open("wb") as handle:
        for row in rows:
            payload = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
            handle.write(payload)
            digest.update(payload)
            row_count += 1
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary_path, path)
    return row_count, digest.hexdigest()


def normalize_physical_newlines(value: str) -> str:
    return value.replace("\r\n", "\n").replace("\r", "\n")


def split_physical_lines_keepends(value: str) -> list[str]:
    normalized = normalize_physical_newlines(value)
    if not normalized:
        return []
    parts = normalized.split("\n")
    ended_with_newline = normalized.endswith("\n")
    if ended_with_newline:
        parts.pop()
    return [
        part + "\n" if index < len(parts) - 1 or ended_with_newline else part
        for index, part in enumerate(parts)
    ]


def normalize_whitespace(value: str) -> str:
    return " ".join(value.strip().split())


def mask_comments_preserve_newlines(source_text: str) -> str:
    output: list[str] = []
    index = 0
    state = "code"
    escaped = False
    while index < len(source_text):
        character = source_text[index]
        next_character = source_text[index + 1] if index + 1 < len(source_text) else ""

        if state == "line_comment":
            if character == "\n":
                output.append("\n")
                state = "code"
            else:
                output.append(" ")
            index += 1
            continue

        if state == "block_comment":
            if character == "*" and next_character == "/":
                output.extend((" ", " "))
                index += 2
                state = "code"
                continue
            output.append("\n" if character == "\n" else " ")
            index += 1
            continue

        if state in {"string", "char"}:
            output.append(character)
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif state == "string" and character == '"':
                state = "code"
            elif state == "char" and character == "'":
                state = "code"
            index += 1
            continue

        if character == "/" and next_character == "/":
            output.extend((" ", " "))
            index += 2
            state = "line_comment"
            continue
        if character == "/" and next_character == "*":
            output.extend((" ", " "))
            index += 2
            state = "block_comment"
            continue
        if character == '"':
            output.append(character)
            state = "string"
            index += 1
            continue
        if character == "'":
            output.append(character)
            state = "char"
            index += 1
            continue
        output.append(character)
        index += 1

    return "".join(output)


def strip_directive_comments(value: str) -> str:
    value = re.sub(r"/\*.*?\*/", " ", value, flags=re.DOTALL)
    value = re.sub(r"//.*$", " ", value)
    return value


def tokenize_condition(expression: str) -> tuple[list[str], bool]:
    tokens: list[str] = []
    has_unsupported_token = False
    position = 0
    while position < len(expression):
        match = TOKEN_RE.match(expression, position)
        if match is None:
            has_unsupported_token = True
            position += 1
            continue
        if match.lastgroup == "other":
            has_unsupported_token = True
        if match.lastgroup != "ws":
            tokens.append(match.group(match.lastgroup or 0))
        position = match.end()
    return tokens, has_unsupported_token


def condition_symbols(expression: str, tokens: list[str]) -> dict[str, list[str]]:
    defined_symbols = {
        match.group(1) or match.group(2)
        for match in DEFINED_RE.finditer(expression)
        if match.group(1) or match.group(2)
    }
    expression_without_defined = DEFINED_RE.sub(" ", expression)
    value_tokens, _ = tokenize_condition(expression_without_defined)
    value_identifiers = {
        token
        for token in value_tokens
        if IDENTIFIER_RE.fullmatch(token) and token != "defined"
    }
    return {
        "defined": sorted(defined_symbols),
        "value_identifiers": sorted(value_identifiers),
        "all": sorted(defined_symbols | value_identifiers),
    }


def strip_redundant_outer_parentheses(tokens: list[str]) -> list[str]:
    stripped = list(tokens)
    while len(stripped) >= 2 and stripped[0] == "(" and stripped[-1] == ")":
        depth = 0
        encloses_all = True
        for index, token in enumerate(stripped):
            if token == "(":
                depth += 1
            elif token == ")":
                depth -= 1
                if depth < 0:
                    return stripped
            if depth == 0 and index < len(stripped) - 1:
                encloses_all = False
                break
        if depth != 0 or not encloses_all:
            break
        stripped = stripped[1:-1]
    return stripped


def helper_call_names(expression: str) -> list[str]:
    return sorted(
        {
            name
            for name in IDENTIFIER_RE.findall(expression)
            if name != "defined" and re.search(rf"\b{re.escape(name)}\s*\(", expression)
        }
    )


def condition_features(
    expression: str,
    tokens: list[str],
    symbols: dict[str, list[str]],
) -> dict[str, bool]:
    return {
        "has_defined": bool(symbols["defined"]),
        "has_value_identifier": bool(symbols["value_identifiers"]),
        "has_helper_call": bool(helper_call_names(expression)),
        "has_comparison": any(token in COMPARISON_OPERATORS for token in tokens),
        "has_arithmetic_or_bitwise": any(
            token in ARITHMETIC_BITWISE_OPERATORS for token in tokens
        ),
        "has_boolean_operator": "&&" in tokens or "||" in tokens,
        "has_unary_not": "!" in tokens,
    }


def is_defined_only_shape(tokens: list[str]) -> bool:
    core = strip_redundant_outer_parentheses(tokens)
    if core and core[0] == "!":
        core = strip_redundant_outer_parentheses(core[1:])
    if len(core) == 2:
        return core[0] == "defined" and bool(IDENTIFIER_RE.fullmatch(core[1]))
    if len(core) == 4:
        return (
            core[0] == "defined"
            and core[1] == "("
            and bool(IDENTIFIER_RE.fullmatch(core[2]))
            and core[3] == ")"
        )
    return False


def is_identifier_shape(tokens: list[str]) -> bool:
    core = strip_redundant_outer_parentheses(tokens)
    if core and core[0] == "!":
        core = strip_redundant_outer_parentheses(core[1:])
    return len(core) == 1 and bool(IDENTIFIER_RE.fullmatch(core[0]))


def condition_class(expression: str, tokens: list[str], has_unsupported_token: bool) -> str:
    if has_unsupported_token or not expression:
        return "unsupported"
    core = strip_redundant_outer_parentheses(tokens)
    if len(core) == 1 and INTEGER_LITERAL_RE.fullmatch(core[0]):
        return "constant"
    if is_defined_only_shape(tokens):
        return "defined_only"
    if "&&" in tokens or "||" in tokens:
        return "compound_boolean"
    if helper_call_names(expression):
        return "helper_like_call"
    if any(token in COMPARISON_OPERATORS for token in tokens):
        return "comparison"
    if any(token in ARITHMETIC_BITWISE_OPERATORS for token in tokens):
        return "arithmetic_or_bitwise"
    if is_identifier_shape(tokens):
        return "identifier"
    return "other_supported"


def join_directive_continuation(lines: list[str], start_index: int) -> tuple[str, int]:
    match = DIRECTIVE_RE.match(lines[start_index])
    rest = match.group("rest") if match else ""
    parts = [rest.rstrip("\r\n")]
    end_index = start_index
    while lines[end_index].rstrip("\r\n").rstrip().endswith("\\"):
        parts[-1] = parts[-1].rstrip().removesuffix("\\")
        if end_index + 1 >= len(lines):
            break
        end_index += 1
        parts.append(lines[end_index].strip())
    return " ".join(parts), end_index


def parse_define(rest: str) -> tuple[str | None, str | None, bool, str | None]:
    stripped = rest.strip()
    name_match = re.match(r"([A-Za-z_]\w*)", stripped)
    if name_match is None:
        return None, None, False, None
    name = name_match.group(1)
    tail = stripped[name_match.end() :]
    function_like = tail.startswith("(")
    parameters_raw: str | None = None
    if function_like:
        depth = 0
        closing_index: int | None = None
        for index, character in enumerate(tail):
            if character == "(":
                depth += 1
            elif character == ")":
                depth -= 1
                if depth == 0:
                    closing_index = index
                    break
        if closing_index is None:
            parameters_raw = tail[1:]
            value_raw = None
        else:
            parameters_raw = tail[1:closing_index]
            value_raw = tail[closing_index + 1 :].strip() or None
        return name, value_raw, True, parameters_raw
    return name, tail.strip() or None, False, None


def parse_undef(rest: str) -> str | None:
    match = re.match(r"\s*([A-Za-z_]\w*)", rest)
    return match.group(1) if match else None


@dataclass
class Branch:
    branch_index: int
    kind: str
    condition_raw: str | None
    condition_normalized: str | None
    condition_tokens: list[str]
    condition_symbols: dict[str, list[str]]
    condition_features: dict[str, bool]
    condition_class: str | None
    condition_parse_status: str | None
    directive_start_line: int
    directive_end_line: int
    body_start_line: int
    body_end_line: int | None = None


@dataclass
class Gate:
    gate_id: int
    parent_gate_id: int | None
    depth: int
    if_directive_line: int
    endif_line: int | None = None
    branches: list[Branch] = field(default_factory=list)
    current_branch_index: int = 0
    saw_else: bool = False

    def current_branch(self) -> Branch:
        return self.branches[self.current_branch_index]


@dataclass
class MacroOperation:
    kind: str
    line: int
    end_line: int
    name: str
    value_raw: str | None
    function_like: bool
    parameters_raw: str | None
    gate_path: list[dict[str, int]]


def make_branch(
    branch_index: int,
    kind: str,
    condition_raw: str | None,
    directive_start_line: int,
    directive_end_line: int,
) -> Branch:
    normalized: str | None = None
    tokens: list[str] = []
    symbols = {"defined": [], "value_identifiers": [], "all": []}
    features = {
        "has_defined": False,
        "has_value_identifier": False,
        "has_helper_call": False,
        "has_comparison": False,
        "has_arithmetic_or_bitwise": False,
        "has_boolean_operator": False,
        "has_unary_not": False,
    }
    classification: str | None = None
    parse_status: str | None = None
    if condition_raw is not None:
        normalized = normalize_whitespace(strip_directive_comments(condition_raw))
        tokens, unsupported = tokenize_condition(normalized)
        symbols = condition_symbols(normalized, tokens)
        features = condition_features(normalized, tokens, symbols)
        classification = condition_class(normalized, tokens, unsupported)
        parse_status = "unsupported_token" if unsupported else "supported_lexical"
        if not normalized:
            parse_status = "empty_condition"
            classification = "unsupported"
    return Branch(
        branch_index=branch_index,
        kind=kind,
        condition_raw=condition_raw,
        condition_normalized=normalized,
        condition_tokens=tokens,
        condition_symbols=symbols,
        condition_features=features,
        condition_class=classification,
        condition_parse_status=parse_status,
        directive_start_line=directive_start_line,
        directive_end_line=directive_end_line,
        body_start_line=directive_end_line + 1,
    )


def extract_macro_index(
    source_unit: dict[str, Any],
    source_bytes: bytes,
    text_encoding: str,
) -> dict[str, Any]:
    source_text = normalize_physical_newlines(source_bytes.decode(text_encoding))
    directive_text = mask_comments_preserve_newlines(source_text)
    lines = split_physical_lines_keepends(directive_text)
    gates: list[Gate] = []
    operations: list[MacroOperation] = []
    stack: list[Gate] = []
    structure_errors: list[dict[str, Any]] = []
    next_gate_id = 1

    def gate_path() -> list[dict[str, int]]:
        return [
            {"gate_id": gate.gate_id, "branch_index": gate.current_branch_index}
            for gate in stack
        ]

    def close_current_branch(end_line: int) -> None:
        if stack:
            stack[-1].current_branch().body_end_line = max(end_line, stack[-1].current_branch().body_start_line - 1)

    line_index = 0
    while line_index < len(lines):
        match = DIRECTIVE_RE.match(lines[line_index])
        if match is None:
            line_index += 1
            continue
        keyword = match.group("keyword").lower()
        rest, end_index = join_directive_continuation(lines, line_index)
        directive_start = line_index + 1
        directive_end = end_index + 1
        rest = strip_directive_comments(rest).strip()

        if keyword in {"if", "ifdef", "ifndef"}:
            if keyword == "ifdef":
                name = rest.split(None, 1)[0] if rest else ""
                condition = f"defined({name})" if name else ""
            elif keyword == "ifndef":
                name = rest.split(None, 1)[0] if rest else ""
                condition = f"!defined({name})" if name else ""
            else:
                condition = rest
            gate = Gate(
                gate_id=next_gate_id,
                parent_gate_id=stack[-1].gate_id if stack else None,
                depth=len(stack),
                if_directive_line=directive_start,
            )
            next_gate_id += 1
            gate.branches.append(make_branch(0, "if", condition, directive_start, directive_end))
            gates.append(gate)
            stack.append(gate)

        elif keyword in {"elif", "else"}:
            if not stack:
                structure_errors.append({"line": directive_start, "kind": f"unexpected_{keyword}"})
            else:
                gate = stack[-1]
                close_current_branch(directive_start - 1)
                if keyword == "elif" and gate.saw_else:
                    structure_errors.append({"line": directive_start, "kind": "elif_after_else", "gate_id": gate.gate_id})
                if keyword == "else" and gate.saw_else:
                    structure_errors.append({"line": directive_start, "kind": "duplicate_else", "gate_id": gate.gate_id})
                condition = rest if keyword == "elif" else None
                branch = make_branch(
                    len(gate.branches),
                    keyword,
                    condition,
                    directive_start,
                    directive_end,
                )
                gate.branches.append(branch)
                gate.current_branch_index = branch.branch_index
                if keyword == "else":
                    gate.saw_else = True

        elif keyword == "endif":
            if not stack:
                structure_errors.append({"line": directive_start, "kind": "unexpected_endif"})
            else:
                close_current_branch(directive_start - 1)
                gate = stack.pop()
                gate.endif_line = directive_start

        elif keyword == "define":
            name, value_raw, function_like, parameters_raw = parse_define(rest)
            if name is None:
                structure_errors.append({"line": directive_start, "kind": "malformed_define"})
            else:
                operations.append(
                    MacroOperation(
                        kind="define",
                        line=directive_start,
                        end_line=directive_end,
                        name=name,
                        value_raw=value_raw,
                        function_like=function_like,
                        parameters_raw=parameters_raw,
                        gate_path=gate_path(),
                    )
                )

        elif keyword == "undef":
            name = parse_undef(rest)
            if name is None:
                structure_errors.append({"line": directive_start, "kind": "malformed_undef"})
            else:
                operations.append(
                    MacroOperation(
                        kind="undef",
                        line=directive_start,
                        end_line=directive_end,
                        name=name,
                        value_raw=None,
                        function_like=False,
                        parameters_raw=None,
                        gate_path=gate_path(),
                    )
                )
        line_index = end_index + 1

    final_line = len(lines)
    while stack:
        gate = stack.pop()
        if gate.current_branch().body_end_line is None:
            gate.current_branch().body_end_line = final_line
        structure_errors.append(
            {"line": gate.if_directive_line, "kind": "unclosed_gate", "gate_id": gate.gate_id}
        )

    for gate in gates:
        for branch in gate.branches:
            if branch.body_end_line is None:
                branch.body_end_line = final_line

    gate_rows: list[dict[str, Any]] = []
    for gate in gates:
        row = asdict(gate)
        row.pop("current_branch_index")
        row.pop("saw_else")
        gate_rows.append(row)

    condition_count = sum(
        1
        for gate in gates
        for branch in gate.branches
        if branch.condition_normalized is not None
    )
    nested_gate_count = sum(gate.depth > 0 for gate in gates)
    define_count = sum(operation.kind == "define" for operation in operations)
    undef_count = sum(operation.kind == "undef" for operation in operations)
    return {
        "schema_version": SCHEMA_VERSION,
        "dataset": source_unit["dataset"],
        "source_unit_id": source_unit["source_unit_id"],
        "benchmark_projects": sorted(source_unit.get("benchmark_projects", [])),
        "repository_contexts": sorted(source_unit.get("repository_contexts", [])),
        "source_mode": source_unit["source_mode"],
        "source_sha256": source_unit["source_sha256"],
        "text_encoding": text_encoding,
        "line_count": len(lines),
        "structure_status": "valid" if not structure_errors else "malformed",
        "structure_errors": structure_errors,
        "gates": gate_rows,
        "macro_operations": [asdict(operation) for operation in operations],
        "stats": {
            "gates": len(gates),
            "nested_gates": nested_gate_count,
            "branches": sum(len(gate.branches) for gate in gates),
            "conditions": condition_count,
            "defines": define_count,
            "undefs": undef_count,
            "max_gate_depth": max((gate.depth for gate in gates), default=0),
        },
    }


def load_canonical_codes(canonical_dir: Path, sample_ids: set[str]) -> dict[str, str]:
    codes: dict[str, str] = {}
    if not sample_ids:
        return codes
    for split in SPLITS:
        for row in iter_jsonl(canonical_dir / CLASSIFICATION_FILES[split]):
            if row["id"] in sample_ids:
                codes[row["id"]] = row["code"]
    missing = sorted(sample_ids - set(codes))
    if missing:
        raise ValueError(f"canonical samples missing for source units: {missing[:5]}")
    return codes


def load_source_bytes(
    source_unit: dict[str, Any],
    file_root: Path,
    canonical_codes: dict[str, str],
) -> tuple[bytes, str]:
    locator = source_unit["source_locator"]
    if locator["kind"] == "raw_tree_path":
        source_bytes = (file_root / locator["path"]).read_bytes()
        encoding = source_unit.get("text_encoding_for_audit", "utf-8")
    elif locator["kind"] == "canonical_sample_code":
        sample_id = locator["sample_id"]
        source_bytes = canonical_codes[sample_id].encode("utf-8")
        encoding = "utf-8"
    else:
        raise ValueError(f"unsupported source locator kind: {locator['kind']}")
    actual_sha256 = sha256_bytes(source_bytes)
    if actual_sha256 != source_unit["source_sha256"]:
        raise ValueError(
            f"source SHA mismatch for {source_unit['source_unit_id']}: "
            f"{actual_sha256} != {source_unit['source_sha256']}"
        )
    return source_bytes, encoding


def build(
    source_units_path: Path,
    source_context_manifest_path: Path,
    canonical_dir: Path,
    file_root: Path,
    output_dir: Path,
) -> dict[str, Any]:
    source_units = list(iter_jsonl(source_units_path))
    source_unit_ids = [row["source_unit_id"] for row in source_units]
    if len(source_unit_ids) != len(set(source_unit_ids)):
        raise ValueError("duplicate source_unit_id")
    snippet_ids = {
        row["source_locator"]["sample_id"]
        for row in source_units
        if row["source_locator"]["kind"] == "canonical_sample_code"
    }
    canonical_codes = load_canonical_codes(canonical_dir, snippet_ids)

    mode_counts: Counter[str] = Counter()
    structure_counts: Counter[str] = Counter()
    aggregate_stats: Counter[str] = Counter()
    condition_classes: Counter[str] = Counter()
    condition_feature_counts: Counter[str] = Counter()
    rows: list[dict[str, Any]] = []
    for source_unit in source_units:
        source_bytes, encoding = load_source_bytes(source_unit, file_root, canonical_codes)
        row = extract_macro_index(source_unit, source_bytes, encoding)
        rows.append(row)
        mode_counts[row["source_mode"]] += 1
        structure_counts[row["structure_status"]] += 1
        for key in ("gates", "nested_gates", "branches", "conditions", "defines", "undefs"):
            aggregate_stats[key] += row["stats"][key]
        for gate in row["gates"]:
            for branch in gate["branches"]:
                if branch["condition_class"] is not None:
                    condition_classes[branch["condition_class"]] += 1
                    for feature, enabled in branch["condition_features"].items():
                        condition_feature_counts[feature] += int(enabled)

    rows.sort(key=lambda row: row["source_unit_id"])
    index_path = output_dir / "macro_index.jsonl"
    row_count, index_sha256 = write_jsonl(index_path, rows)
    manifest = {
        "schema_version": 1,
        "manifest_type": "macro_extract",
        "dataset": "primevul",
        "generator": {
            "path": "pipeline/macro/extract_macro.py",
            "name": EXTRACTOR_NAME,
            "version": EXTRACTOR_VERSION,
        },
        "contract": {
            "unit": "selected_source_blob_or_sample_snippet",
            "repository_context_semantics": "metadata carried from source-context; macro syntax extraction is performed once per exact source blob and is repository-agnostic",
            "label_blind": True,
            "source_repair": False,
            "malformed_directives_are_reported_not_repaired": True,
            "directive_continuation": "trailing_backslash_only",
            "line_coordinate_contract": {
                "newline_normalization": "CRLF_and_CR_to_LF",
                "line_boundary": "LF_only",
                "non_newline_whitespace_does_not_advance_line": True,
            },
            "condition_symbols": {
                "defined": "identifiers tested by defined(...) or !defined(...)",
                "value_identifiers": "identifiers used as values/expressions outside defined(...) atoms",
                "all": "union of defined and value_identifiers",
            },
            "condition_class": "single primary syntactic shape with deterministic precedence",
            "condition_features": [
                "has_defined",
                "has_value_identifier",
                "has_helper_call",
                "has_comparison",
                "has_arithmetic_or_bitwise",
                "has_boolean_operator",
                "has_unary_not",
            ],
            "macro_index_schema_version": SCHEMA_VERSION,
        },
        "inputs": {
            "source_units_sha256": sha256_file(source_units_path),
            "source_context_manifest_sha256": sha256_file(source_context_manifest_path),
        },
        "counts": {
            "source_units": row_count,
            "by_source_mode": dict(sorted(mode_counts.items())),
            "structure_status": dict(sorted(structure_counts.items())),
            "macro_facts": dict(sorted(aggregate_stats.items())),
            "condition_class": dict(sorted(condition_classes.items())),
            "condition_feature": dict(sorted(condition_feature_counts.items())),
        },
        "output": {
            "path": index_path.name,
            "rows": row_count,
            "sha256": index_sha256,
        },
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "macro_extract_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract static macro/preprocessor structure for selected source units.")
    parser.add_argument("--source-units", type=Path, required=True)
    parser.add_argument("--source-context-manifest", type=Path, required=True)
    parser.add_argument("--canonical-dir", type=Path, required=True)
    parser.add_argument("--file-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    manifest = build(
        args.source_units.resolve(),
        args.source_context_manifest.resolve(),
        args.canonical_dir.resolve(),
        args.file_root.resolve(),
        args.output_dir.resolve(),
    )
    print(json.dumps({"status": "PASS", **manifest["counts"]}, sort_keys=True))


if __name__ == "__main__":
    main()
