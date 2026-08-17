#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

AUDIT_NAME = "local_macro_sufficiency_audit"
AUDIT_VERSION = 2
SCHEMA_VERSION = 3

UNKNOWN = object()
EXTERNAL = ("external", None, False)

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
INTEGER_RE = re.compile(
    r"^(?P<sign>[+-]?)(?P<body>0[xX][0-9A-Fa-f]+|0[bB][01]+|0[0-7]*|[1-9][0-9]*|0)(?P<suffix>[uUlL]*)$"
)
VALUE_TOKEN_RE = re.compile(
    r"defined|[A-Za-z_][A-Za-z0-9_]*|0[xX][0-9A-Fa-f]+[uUlL]*|0[bB][01]+[uUlL]*|"
    r"[0-9]+[uUlL]*|&&|\|\||==|!=|<=|>=|<<|>>|[()!~+\-*/%<>&^|]"
)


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
            payload = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
            handle.write(payload)
            digest.update(payload)
            row_count += 1
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary_path, path)
    return row_count, digest.hexdigest()


def parse_integer_literal(value: str | None) -> int | None:
    if value is None:
        return None
    text = value.strip()
    while len(text) >= 2 and text[0] == "(" and text[-1] == ")":
        depth = 0
        wraps = True
        for index, char in enumerate(text):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0 and index != len(text) - 1:
                    wraps = False
                    break
            if depth < 0:
                wraps = False
                break
        if not wraps or depth != 0:
            break
        text = text[1:-1].strip()
    match = INTEGER_RE.fullmatch(text)
    if match is None:
        return None
    body = match.group("body")
    if body.lower().startswith("0x"):
        number = int(body, 16)
    elif body.lower().startswith("0b"):
        number = int(body, 2)
    elif len(body) > 1 and body.startswith("0"):
        number = int(body, 8)
    else:
        number = int(body, 10)
    return -number if match.group("sign") == "-" else number


def tokenize_value_expression(value: str) -> list[str] | None:
    text = value.strip()
    if not text:
        return None
    tokens: list[str] = []
    position = 0
    while position < len(text):
        if text[position].isspace():
            position += 1
            continue
        match = VALUE_TOKEN_RE.match(text, position)
        if match is None:
            return None
        tokens.append(match.group(0))
        position = match.end()
    return tokens


@dataclass(frozen=True)
class MacroState:
    kind: str
    value_raw: str | None = None
    function_like: bool = False

    def as_tuple(self) -> tuple[str, str | None, bool]:
        return (self.kind, self.value_raw, self.function_like)


def operation_state(operation: dict[str, Any]) -> MacroState:
    if operation["kind"] == "undef":
        return MacroState("undefined")
    if operation["kind"] != "define":
        raise ValueError(f"unknown macro operation kind: {operation['kind']}")
    return MacroState(
        "defined",
        operation.get("value_raw"),
        bool(operation.get("function_like")),
    )


def operation_activation(
    operation: dict[str, Any],
    known_branches: dict[int, int],
) -> str:
    unknown_path = False
    for entry in operation.get("gate_path", []):
        gate_id = entry["gate_id"]
        branch_index = entry["branch_index"]
        known = known_branches.get(gate_id)
        if known is None:
            unknown_path = True
        elif known != branch_index:
            return "inactive"
    return "conditional" if unknown_path else "active"


def local_symbol_states(
    operations: Sequence[dict[str, Any]],
    symbol: str,
    before_line: int,
    known_branches: dict[int, int],
) -> tuple[set[tuple[str, str | None, bool]], list[dict[str, Any]]]:
    states: set[tuple[str, str | None, bool]] = {EXTERNAL}
    evidence: list[dict[str, Any]] = []
    for operation in operations:
        if operation["name"] != symbol or operation["line"] >= before_line:
            continue
        activation = operation_activation(operation, known_branches)
        if activation == "inactive":
            continue
        state = operation_state(operation).as_tuple()
        evidence.append(
            {
                "line": operation["line"],
                "end_line": operation["end_line"],
                "kind": operation["kind"],
                "activation": activation,
                "function_like": bool(operation.get("function_like")),
                "value_raw": operation.get("value_raw"),
                "gate_path": operation.get("gate_path", []),
            }
        )
        if activation == "active":
            states = {state}
        else:
            states.add(state)
    return states, evidence


def repository_consensus_candidate_state(
    repository_row: dict[str, Any] | None,
    source_unit_operations: Sequence[dict[str, Any]],
    symbol: str,
) -> MacroState | None:
    # Repository-context evidence is never allowed to override source-local lifecycle evidence,
    # including a later header-guard-style define in the same source unit.
    if any(operation["name"] == symbol for operation in source_unit_operations):
        return None
    if repository_row is None:
        return None
    define_support = repository_row.get("define_source_unit_support")
    if not isinstance(define_support, int) or define_support < 2:
        return None
    if repository_row.get("undef_source_unit_support") != 0:
        return None
    if repository_row.get("has_value_conflict"):
        return None
    if repository_row.get("dominant_define_value_ratio") != 1.0:
        return None
    value_raw = repository_row.get("dominant_define_value")
    if not isinstance(value_raw, str):
        return None
    if repository_row.get("function_like_define_operations", 0):
        # Mixing object-like and function-like evidence is not a stable value contract.
        if repository_row.get("function_like_define_operations") != repository_row.get("define_operations"):
            return None
        function_like = True
    else:
        function_like = False
    return MacroState("defined", value_raw, function_like)


def resolve_symbol_state(
    operations: Sequence[dict[str, Any]],
    repository_row: dict[str, Any] | None,
    symbol: str,
    before_line: int,
    known_branches: dict[int, int],
) -> dict[str, Any]:
    states, local_evidence = local_symbol_states(
        operations, symbol, before_line, known_branches
    )
    non_external = {state for state in states if state != EXTERNAL}
    if len(states) == 1 and EXTERNAL not in states:
        state = MacroState(*next(iter(states)))
        return {
            "symbol": symbol,
            "resolution": "local_source",
            "states": [state_record(state)],
            "local_evidence": local_evidence,
            "repository_evidence_candidate": False,
        }

    if states == {EXTERNAL}:
        consensus = repository_consensus_candidate_state(repository_row, operations, symbol)
        if consensus is not None:
            return {
                "symbol": symbol,
                "resolution": "repository_consensus_candidate",
                "states": [state_record(consensus)],
                "local_evidence": local_evidence,
                "repository_evidence_candidate": True,
            }
        return {
            "symbol": symbol,
            "resolution": "external_unknown",
            "states": [{"kind": "external_unknown"}],
            "local_evidence": local_evidence,
            "repository_evidence_candidate": False,
        }

    return {
        "symbol": symbol,
        "resolution": "conditional_local_state",
        "states": [
            {"kind": "external_unknown"} if state == EXTERNAL else state_record(MacroState(*state))
            for state in sorted(states, key=repr)
        ],
        "local_evidence": local_evidence,
        "repository_evidence_candidate": False,
        "known_local_state_count": len(non_external),
    }


def state_record(state: MacroState) -> dict[str, Any]:
    row: dict[str, Any] = {"kind": state.kind}
    if state.kind == "defined":
        row["value_raw"] = state.value_raw
        row["function_like"] = state.function_like
        numeric = parse_integer_literal(state.value_raw)
        if numeric is not None:
            row["integer_value"] = numeric
    return row


def resolved_macro_state(symbol_resolution: dict[str, Any]) -> MacroState | object:
    if symbol_resolution["resolution"] != "local_source":
        return UNKNOWN
    state = symbol_resolution["states"][0]
    if state["kind"] == "undefined":
        return MacroState("undefined")
    if state["kind"] == "defined":
        return MacroState("defined", state.get("value_raw"), bool(state.get("function_like")))
    return UNKNOWN


class ExpressionParser:
    def __init__(self, tokens: Sequence[str], states: dict[str, MacroState | object]):
        self.tokens = list(tokens)
        self.states = states
        self.position = 0

    def parse(self) -> int | object:
        value = self.parse_logical_or()
        if self.position != len(self.tokens):
            return UNKNOWN
        return value

    def peek(self) -> str | None:
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def take(self, value: str | None = None) -> str | None:
        token = self.peek()
        if token is None or (value is not None and token != value):
            return None
        self.position += 1
        return token

    def parse_logical_or(self) -> int | object:
        value = self.parse_logical_and()
        while self.take("||") is not None:
            right = self.parse_logical_and()
            value = logical_or(value, right)
        return value

    def parse_logical_and(self) -> int | object:
        value = self.parse_bitwise_or()
        while self.take("&&") is not None:
            right = self.parse_bitwise_or()
            value = logical_and(value, right)
        return value

    def parse_bitwise_or(self) -> int | object:
        value = self.parse_bitwise_xor()
        while self.take("|") is not None:
            right = self.parse_bitwise_xor()
            value = binary_integer(value, right, lambda a, b: a | b)
        return value

    def parse_bitwise_xor(self) -> int | object:
        value = self.parse_bitwise_and()
        while self.take("^") is not None:
            right = self.parse_bitwise_and()
            value = binary_integer(value, right, lambda a, b: a ^ b)
        return value

    def parse_bitwise_and(self) -> int | object:
        value = self.parse_equality()
        while self.take("&") is not None:
            right = self.parse_equality()
            value = binary_integer(value, right, lambda a, b: a & b)
        return value

    def parse_equality(self) -> int | object:
        value = self.parse_relational()
        while self.peek() in {"==", "!="}:
            operator = self.take()
            right = self.parse_relational()
            value = compare_integer(value, right, operator)
        return value

    def parse_relational(self) -> int | object:
        value = self.parse_shift()
        while self.peek() in {"<", "<=", ">", ">="}:
            operator = self.take()
            right = self.parse_shift()
            value = compare_integer(value, right, operator)
        return value

    def parse_shift(self) -> int | object:
        value = self.parse_additive()
        while self.peek() in {"<<", ">>"}:
            operator = self.take()
            right = self.parse_additive()
            if operator == "<<":
                value = binary_integer(value, right, lambda a, b: a << b if b >= 0 else 0)
            else:
                value = binary_integer(value, right, lambda a, b: a >> b if b >= 0 else 0)
        return value

    def parse_additive(self) -> int | object:
        value = self.parse_multiplicative()
        while self.peek() in {"+", "-"}:
            operator = self.take()
            right = self.parse_multiplicative()
            value = binary_integer(value, right, (lambda a, b: a + b) if operator == "+" else (lambda a, b: a - b))
        return value

    def parse_multiplicative(self) -> int | object:
        value = self.parse_unary()
        while self.peek() in {"*", "/", "%"}:
            operator = self.take()
            right = self.parse_unary()
            if operator == "*":
                value = binary_integer(value, right, lambda a, b: a * b)
            elif operator == "/":
                value = binary_integer(value, right, c_div)
            else:
                value = binary_integer(value, right, c_mod)
        return value

    def parse_unary(self) -> int | object:
        token = self.peek()
        if token in {"!", "~", "+", "-"}:
            self.take()
            value = self.parse_unary()
            if value is UNKNOWN:
                return UNKNOWN
            assert isinstance(value, int)
            if token == "!":
                return int(value == 0)
            if token == "~":
                return ~value
            return value if token == "+" else -value
        return self.parse_primary()

    def parse_primary(self) -> int | object:
        if self.take("(") is not None:
            value = self.parse_logical_or()
            if self.take(")") is None:
                return UNKNOWN
            return value
        if self.take("defined") is not None:
            parenthesized = self.take("(") is not None
            symbol = self.take()
            if symbol is None or not IDENT_RE.fullmatch(symbol):
                return UNKNOWN
            if parenthesized and self.take(")") is None:
                return UNKNOWN
            state = self.states.get(symbol, UNKNOWN)
            if state is UNKNOWN:
                return UNKNOWN
            assert isinstance(state, MacroState)
            return int(state.kind == "defined")
        token = self.take()
        if token is None:
            return UNKNOWN
        number = parse_integer_literal(token)
        if number is not None:
            return number
        if IDENT_RE.fullmatch(token):
            state = self.states.get(token, UNKNOWN)
            if state is UNKNOWN:
                return UNKNOWN
            assert isinstance(state, MacroState)
            if state.kind == "undefined":
                return 0
            if state.function_like:
                # A function-like macro name without a call is left as an identifier,
                # then becomes 0 in a #if expression after macro expansion.
                return 0
            number = parse_integer_literal(state.value_raw)
            return number if number is not None else UNKNOWN
        return UNKNOWN


def logical_and(left: int | object, right: int | object) -> int | object:
    if left is not UNKNOWN and isinstance(left, int) and left == 0:
        return 0
    if right is not UNKNOWN and isinstance(right, int) and right == 0:
        return 0
    if left is UNKNOWN or right is UNKNOWN:
        return UNKNOWN
    return int(bool(left) and bool(right))


def logical_or(left: int | object, right: int | object) -> int | object:
    if left is not UNKNOWN and isinstance(left, int) and left != 0:
        return 1
    if right is not UNKNOWN and isinstance(right, int) and right != 0:
        return 1
    if left is UNKNOWN or right is UNKNOWN:
        return UNKNOWN
    return int(bool(left) or bool(right))


def binary_integer(left: int | object, right: int | object, fn) -> int | object:
    if left is UNKNOWN or right is UNKNOWN:
        return UNKNOWN
    assert isinstance(left, int) and isinstance(right, int)
    try:
        return int(fn(left, right))
    except (ZeroDivisionError, ValueError, OverflowError):
        return UNKNOWN


def c_div(left: int, right: int) -> int:
    if right == 0:
        raise ZeroDivisionError
    quotient = abs(left) // abs(right)
    return -quotient if (left < 0) != (right < 0) else quotient


def c_mod(left: int, right: int) -> int:
    if right == 0:
        raise ZeroDivisionError
    return left - c_div(left, right) * right


def compare_integer(left: int | object, right: int | object, operator: str | None) -> int | object:
    if left is UNKNOWN or right is UNKNOWN or operator is None:
        return UNKNOWN
    assert isinstance(left, int) and isinstance(right, int)
    return int({
        "==": left == right,
        "!=": left != right,
        "<": left < right,
        "<=": left <= right,
        ">": left > right,
        ">=": left >= right,
    }[operator])


def evaluate_condition(
    condition: dict[str, Any],
    symbol_resolutions: dict[str, dict[str, Any]],
) -> bool | None:
    states = {symbol: resolved_macro_state(row) for symbol, row in symbol_resolutions.items()}
    tokens = condition.get("condition_tokens")
    if not isinstance(tokens, list):
        return None
    value = ExpressionParser(tokens, states).parse()
    if value is UNKNOWN:
        return None
    assert isinstance(value, int)
    return value != 0


def required_branch_outcome(
    gate: dict[str, Any],
    condition_results: dict[int, bool | None],
) -> int | None | object:
    branches = sorted(gate["branch_relations"], key=lambda row: row["branch_index"])
    for branch in branches:
        branch_index = branch["branch_index"]
        kind = branch["kind"]
        if kind == "else":
            return branch_index
        result = condition_results.get(branch_index)
        if result is None:
            return UNKNOWN
        if result:
            return branch_index
    return None


def gate_known_branches(sample_row: dict[str, Any]) -> dict[int, int]:
    result: dict[int, int] = {}
    for gate in sample_row["gates"]:
        if gate["relation"] != "controls_relevance_span_inclusion":
            continue
        indexes = gate.get("target_branch_indexes", [])
        if len(indexes) == 1:
            result[gate["gate_id"]] = indexes[0]
    return result


def analyze_gate(
    sample_row: dict[str, Any],
    gate: dict[str, Any],
    macro_row: dict[str, Any],
    repository_evidence: dict[tuple[str, str], dict[str, Any]],
    known_branches: dict[int, int],
) -> dict[str, Any]:
    relation = gate["relation"]
    base = {
        "sample_id": sample_row["sample_id"],
        "source_unit_id": sample_row["source_unit_id"],
        "benchmark_project": sample_row["benchmark_project"],
        "repository_context": sample_row.get("repository_context"),
        "repository_scope": sample_row["repository_scope"],
        "source_mode": sample_row["source_mode"],
        "gate_id": gate["gate_id"],
        "gate_start_line": gate["gate_start_line"],
        "gate_end_line": gate["gate_end_line"],
        "relation": relation,
        "boundary_crossing_kind": gate.get("boundary_crossing_kind"),
        "required_branch_index": None,
        "resolved_branch_index": None,
        "status": None,
        "condition_evidence": [],
    }
    if relation == "boundary_crossing":
        base["status"] = "boundary_crossing_deferred"
        return base
    if relation == "malformed_overlap":
        base["status"] = "malformed_preprocessor_deferred"
        return base

    target_indexes = gate.get("target_branch_indexes", [])
    required_branch = (
        target_indexes[0]
        if relation == "controls_relevance_span_inclusion" and len(target_indexes) == 1
        else None
    )
    base["required_branch_index"] = required_branch

    macro_branches: dict[int, dict[str, Any]] = {}
    if any(not isinstance(condition.get("condition_tokens"), list) for condition in gate["conditions"]):
        macro_gate = next(
            (candidate for candidate in macro_row["gates"] if candidate["gate_id"] == gate["gate_id"]),
            None,
        )
        if macro_gate is None:
            raise ValueError(
                f"sample {sample_row['sample_id']} references missing gate {gate['gate_id']} "
                f"in {sample_row['source_unit_id']}"
            )
        macro_branches = {branch["branch_index"]: branch for branch in macro_gate["branches"]}

    condition_results: dict[int, bool | None] = {}
    any_repository_candidate = False
    any_plain_external = False
    any_conditional_local = False
    for condition in gate["conditions"]:
        symbol_rows: dict[str, dict[str, Any]] = {}
        for symbol in condition["symbols"]:
            repository_context = sample_row.get("repository_context")
            resolution = resolve_symbol_state(
                macro_row["macro_operations"],
                repository_evidence.get((repository_context, symbol))
                if isinstance(repository_context, str) else None,
                symbol,
                gate["gate_start_line"],
                known_branches,
            )
            symbol_rows[symbol] = resolution
            any_repository_candidate |= resolution["resolution"] == "repository_consensus_candidate"
            any_plain_external |= resolution["resolution"] == "external_unknown"
            any_conditional_local |= resolution["resolution"] == "conditional_local_state"
        evaluator_condition = dict(condition)
        if not isinstance(evaluator_condition.get("condition_tokens"), list):
            macro_branch = macro_branches.get(condition["branch_index"])
            if macro_branch is None:
                raise ValueError(
                    f"missing macro branch {condition['branch_index']} for gate {gate['gate_id']}"
                )
            evaluator_condition["condition_tokens"] = macro_branch.get("condition_tokens")
        result = evaluate_condition(evaluator_condition, symbol_rows)
        condition_results[condition["branch_index"]] = result
        base["condition_evidence"].append(
            {
                "branch_index": condition["branch_index"],
                "kind": condition["kind"],
                "condition": condition["condition"],
                "condition_class": condition["condition_class"],
                "evaluated_outcome": result,
                "symbols": [symbol_rows[symbol] for symbol in sorted(symbol_rows)],
            }
        )

    resolved_branch = required_branch_outcome(gate, condition_results)
    if resolved_branch is not UNKNOWN:
        base["resolved_branch_index"] = resolved_branch

    if relation == "controls_relevance_span_inclusion" and resolved_branch is not UNKNOWN:
        if resolved_branch != required_branch:
            base["status"] = "conflicting_local_state"
            return base
    if resolved_branch is UNKNOWN:
        base["status"] = "requires_external_environment"
        if any_conditional_local:
            base["unresolved_reason"] = "conditional_local_state"
        elif any_repository_candidate and any_plain_external:
            base["unresolved_reason"] = "repository_candidate_plus_external_symbol_state"
        elif any_repository_candidate:
            base["unresolved_reason"] = "repository_consensus_candidate_only"
        elif any_plain_external:
            base["unresolved_reason"] = "external_symbol_state"
        else:
            base["unresolved_reason"] = "unsupported_value_expression"
        return base
    base["status"] = "resolved_from_local_source"
    return base


def compatible(left: dict[int, int], right: dict[int, int]) -> bool:
    return all(gate not in right or right[gate] == branch for gate, branch in left.items())


def deterministic_compatible_partition(vectors: dict[str, dict[int, int]]) -> list[dict[str, Any]]:
    views: list[dict[str, Any]] = []
    for sample_id in sorted(vectors, key=lambda value: int(value.removeprefix("primevul_"))):
        vector = vectors[sample_id]
        placed = False
        for view in views:
            if compatible(view["assignments"], vector):
                view["assignments"].update(vector)
                view["sample_ids"].append(sample_id)
                placed = True
                break
        if not placed:
            views.append({"assignments": dict(vector), "sample_ids": [sample_id]})
    return views


def exact_minimum_compatible_partition(
    vectors: dict[str, dict[int, int]],
    lower_bound: int,
    greedy_upper_bound: int,
) -> list[dict[str, Any]]:
    vector_samples: dict[tuple[tuple[int, int], ...], list[str]] = defaultdict(list)
    for sample_id, vector in vectors.items():
        vector_samples[tuple(sorted(vector.items()))].append(sample_id)
    keys = sorted(vector_samples)
    unique_vectors = [dict(key) for key in keys]
    adjacency: list[set[int]] = [set() for _ in unique_vectors]
    for left in range(len(unique_vectors)):
        for right in range(left + 1, len(unique_vectors)):
            if not compatible(unique_vectors[left], unique_vectors[right]):
                adjacency[left].add(right)
                adjacency[right].add(left)

    def color_with_limit(limit: int) -> list[int] | None:
        colors = [-1] * len(unique_vectors)

        def recurse(colored: int) -> bool:
            if colored == len(unique_vectors):
                return True
            best_index = -1
            best_key: tuple[int, int, int] | None = None
            for index in range(len(unique_vectors)):
                if colors[index] >= 0:
                    continue
                neighbor_colors = {colors[n] for n in adjacency[index] if colors[n] >= 0}
                key = (len(neighbor_colors), len(adjacency[index]), -index)
                if best_key is None or key > best_key:
                    best_key = key
                    best_index = index
            forbidden = {colors[n] for n in adjacency[best_index] if colors[n] >= 0}
            used_color_count = max(colors) + 1 if colored else 0
            # Symmetry break: try existing colors, then at most one new color.
            for color in range(min(limit, used_color_count + 1)):
                if color in forbidden:
                    continue
                colors[best_index] = color
                if recurse(colored + 1):
                    return True
                colors[best_index] = -1
            return False

        return list(colors) if recurse(0) else None

    chosen_colors: list[int] | None = None
    for count in range(lower_bound, greedy_upper_bound + 1):
        chosen_colors = color_with_limit(count)
        if chosen_colors is not None:
            break
    if chosen_colors is None:
        raise ValueError("failed to color requirement-conflict graph within greedy upper bound")

    groups: dict[int, dict[str, Any]] = {}
    for index, color in enumerate(chosen_colors):
        group = groups.setdefault(color, {"assignments": {}, "sample_ids": []})
        vector = unique_vectors[index]
        if not compatible(group["assignments"], vector):
            raise ValueError("exact coloring produced incompatible requirement group")
        group["assignments"].update(vector)
        group["sample_ids"].extend(vector_samples[keys[index]])
    result = []
    for color in sorted(groups):
        group = groups[color]
        group["sample_ids"].sort(key=lambda value: int(value.removeprefix("primevul_")))
        result.append(group)
    return result


def analyze(
    sample_gate_rows: list[dict[str, Any]],
    macro_index_rows: list[dict[str, Any]],
    repository_rows: list[dict[str, Any]],
) -> tuple[
    dict[str, Any],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    macro_by_unit = {row["source_unit_id"]: row for row in macro_index_rows}
    if len(macro_by_unit) != len(macro_index_rows):
        raise ValueError("duplicate source_unit_id in macro index")
    repository_evidence = {
        (row["repository_context"], row["symbol"]): row for row in repository_rows
    }
    if len(repository_evidence) != len(repository_rows):
        raise ValueError("duplicate repository_context/symbol row")

    gate_rows: list[dict[str, Any]] = []
    sample_rows: list[dict[str, Any]] = []
    sample_vectors_by_scope: dict[tuple[str, str], dict[str, dict[int, int]]] = defaultdict(dict)
    status_counts: Counter[str] = Counter()
    relation_status_counts: dict[str, Counter[str]] = defaultdict(Counter)
    repository_candidate_usage: dict[tuple[str, str], dict[str, set[str] | int]] = defaultdict(
        lambda: {"samples": set(), "source_units": set(), "gate_sample_relations": 0}
    )
    relevant_samples = 0

    for sample in sample_gate_rows:
        if not sample["gates"]:
            continue
        relevant_samples += 1
        macro_row = macro_by_unit.get(sample["source_unit_id"])
        if macro_row is None:
            raise ValueError(f"missing macro source unit: {sample['source_unit_id']}")
        known_branches = gate_known_branches(sample)
        scope_key = (sample["source_unit_id"], sample["repository_scope"])
        if known_branches:
            sample_vectors_by_scope[scope_key][sample["sample_id"]] = dict(known_branches)
        analyzed: list[dict[str, Any]] = []
        for gate in sample["gates"]:
            row = analyze_gate(sample, gate, macro_row, repository_evidence, known_branches)
            analyzed.append(row)
            gate_rows.append(row)
            relation_status_counts[row["relation"]][row["status"]] += 1
            for condition in row["condition_evidence"]:
                for symbol in condition["symbols"]:
                    if symbol.get("repository_evidence_candidate"):
                        repository_context = sample.get("repository_context")
                        if not isinstance(repository_context, str):
                            raise ValueError("repository evidence candidate without resolved repository context")
                        usage = repository_candidate_usage[(repository_context, symbol["symbol"])]
                        usage["samples"].add(sample["sample_id"])
                        usage["source_units"].add(sample["source_unit_id"])
                        usage["gate_sample_relations"] += 1

        statuses = {row["status"] for row in analyzed}
        if "malformed_preprocessor_deferred" in statuses:
            overall = "malformed_preprocessor_deferred"
        elif "boundary_crossing_deferred" in statuses:
            overall = "boundary_crossing_deferred"
        elif "conflicting_local_state" in statuses:
            overall = "conflicting_local_state"
        elif "requires_external_environment" in statuses:
            overall = "requires_external_environment"
        else:
            overall = "resolved_from_local_source"
        status_counts[overall] += 1
        sample_rows.append(
            {
                "sample_id": sample["sample_id"],
                "source_unit_id": sample["source_unit_id"],
                "benchmark_project": sample["benchmark_project"],
                "repository_context": sample.get("repository_context"),
                "repository_scope": sample["repository_scope"],
                "source_mode": sample["source_mode"],
                "overall_status": overall,
                "gate_count": len(analyzed),
                "gate_status_counts": dict(sorted(Counter(row["status"] for row in analyzed).items())),
                "boundary_evidence_class": sample.get("boundary_evidence_class"),
                "provisional_branch_requirements": [
                    {"gate_id": gate_id, "branch_index": branch_index}
                    for gate_id, branch_index in sorted(known_branches.items())
                ],
            }
        )

    sample_rows.sort(key=lambda row: int(row["sample_id"].removeprefix("primevul_")))
    gate_rows.sort(
        key=lambda row: (
            int(row["sample_id"].removeprefix("primevul_")),
            row["gate_start_line"],
            row["gate_id"],
        )
    )

    incompatible_rows: list[dict[str, Any]] = []
    incompatible_source_unit_repository_scope_partitions = 0
    exact_view_count_units = 0
    lower_bound_distribution: Counter[int] = Counter()
    greedy_distribution: Counter[int] = Counter()
    exact_distribution: Counter[int] = Counter()
    conflict_gate_rows_by_scope: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for gate_row in gate_rows:
        if gate_row["status"] == "conflicting_local_state":
            conflict_gate_rows_by_scope[
                (gate_row["source_unit_id"], gate_row["repository_scope"])
            ].append(gate_row)
    for scope_key, vectors in sorted(sample_vectors_by_scope.items()):
        source_unit_id, repository_scope = scope_key
        branch_support: dict[int, set[int]] = defaultdict(set)
        for vector in vectors.values():
            for gate_id, branch_index in vector.items():
                branch_support[gate_id].add(branch_index)
        incompatible_gates = {gate: branches for gate, branches in branch_support.items() if len(branches) > 1}
        if not incompatible_gates:
            continue
        incompatible_source_unit_repository_scope_partitions += 1
        lower_bound = max(len(branches) for branches in incompatible_gates.values())
        greedy_views = deterministic_compatible_partition(vectors)
        upper_bound = len(greedy_views)
        exact_groups = exact_minimum_compatible_partition(vectors, lower_bound, upper_bound)
        exact_count = len(exact_groups)
        if lower_bound == upper_bound:
            exact_view_count_units += 1
        lower_bound_distribution[lower_bound] += 1
        greedy_distribution[upper_bound] += 1
        exact_distribution[exact_count] += 1
        macro_row = macro_by_unit[source_unit_id]
        gate_by_id = {gate["gate_id"]: gate for gate in macro_row["gates"]}
        gate_evidence = []
        for gate_id, branches in sorted(incompatible_gates.items()):
            gate = gate_by_id[gate_id]
            gate_evidence.append(
                {
                    "gate_id": gate_id,
                    "gate_start_line": gate["if_directive_line"],
                    "required_branch_indexes": sorted(branches),
                    "required_branch_count": len(branches),
                    "condition_classes": sorted(
                        {branch["condition_class"] for branch in gate["branches"] if branch["condition_class"]}
                    ),
                    "symbols": sorted(
                        {
                            symbol
                            for branch in gate["branches"]
                            for symbol in branch["condition_symbols"]["all"]
                        }
                    ),
                }
            )
        incompatible_rows.append(
            {
                "source_unit_id": source_unit_id,
                "repository_scope": repository_scope,
                "repository_context": next(
                    (
                        row.get("repository_context")
                        for row in sample_rows
                        if row["source_unit_id"] == source_unit_id
                        and row["repository_scope"] == repository_scope
                    ),
                    None,
                ),
                "benchmark_projects": sorted(
                    {
                        row["benchmark_project"]
                        for row in sample_rows
                        if row["source_unit_id"] == source_unit_id
                        and row["repository_scope"] == repository_scope
                    }
                ),
                "sample_requirement_count": len(vectors),
                "incompatible_gate_count": len(incompatible_gates),
                "view_count_lower_bound": lower_bound,
                "deterministic_greedy_view_upper_bound": upper_bound,
                "minimum_compatible_requirement_partition_count": exact_count,
                "view_count_exact_under_simple_bounds": lower_bound == upper_bound,
                "distinct_requirement_vector_count": len(
                    {tuple(sorted(vector.items())) for vector in vectors.values()}
                ),
                "local_conflict_gate_sample_count": len(conflict_gate_rows_by_scope.get(scope_key, [])),
                "local_conflict_sample_count": len(
                    {row["sample_id"] for row in conflict_gate_rows_by_scope.get(scope_key, [])}
                ),
                "incompatible_gates": gate_evidence,
                "minimum_requirement_partition_groups": [
                    {
                        "partition_index": index,
                        "assignments": [
                            {"gate_id": gate_id, "branch_index": branch_index}
                            for gate_id, branch_index in sorted(group["assignments"].items())
                        ],
                        "sample_count": len(group["sample_ids"]),
                        "sample_ids": group["sample_ids"],
                    }
                    for index, group in enumerate(exact_groups)
                ],
            }
        )

    repository_candidate_rows = []
    for key in sorted(repository_candidate_usage):
        row = repository_evidence[key]
        usage = repository_candidate_usage[key]
        repository_candidate_rows.append(
            {
                "repository_context": row["repository_context"],
                "symbol": row["symbol"],
                "source_unit_support": row["source_unit_support"],
                "define_source_unit_support": row["define_source_unit_support"],
                "undef_source_unit_support": row["undef_source_unit_support"],
                "dominant_define_value": row["dominant_define_value"],
                "dominant_define_value_ratio": row["dominant_define_value_ratio"],
                "function_like_define_operations": row["function_like_define_operations"],
                "candidate_gate_sample_relations": usage["gate_sample_relations"],
                "candidate_sample_count": len(usage["samples"]),
                "candidate_source_unit_count": len(usage["source_units"]),
                "evidence_class": "repository_defined_consensus_candidate",
                "selection_effect": "none",
            }
        )

    summary = {
        "schema_version": SCHEMA_VERSION,
        "audit": {"name": AUDIT_NAME, "version": AUDIT_VERSION},
        "dataset": "primevul",
        "scope": {
            "label_blind": True,
            "selection_policy": False,
            "method_span_asserted": False,
            "local_state_semantics": (
                "macro state immediately before each relevance gate using source-order define/undef operations; "
                "conditional operation paths are filtered only by already-known provisional relevance-branch requirements"
            ),
            "initial_macro_state": "external_unknown; absence of a local define never implies undefined",
            "repository_consensus_policy": (
                "candidate evidence only, never a gate resolver: no operation for the symbol anywhere in the current source blob, "
                "at least 2 source blobs in the same resolved commit-provenance repository context define the same replacement, "
                "no undef activity, no value conflict, dominant ratio 1.0; unresolved repository scopes never contribute repository evidence"
            ),
            "source_unit_repository_scope_partition_key": ["source_unit_id", "repository_scope"],
            "source_unit_repository_scope_partition_semantics": (
                "all local-sufficiency summary counts whose names end in "
                "source_unit_repository_scope_partitions use the composite key "
                "(source_unit_id, repository_scope); they are not counts of unique repository_scope strings"
            ),
            "materialization_scope": (
                "all branch compatibility and conflict counts are partitioned by "
                "(source_unit_id, repository_scope)"
            ),
            "value_evaluator": (
                "defined operator plus integer object-like replacements and conservative C-preprocessor integer operators; "
                "unsupported/non-integer replacement expressions remain unresolved"
            ),
            "boundary_crossing": "deferred; never converted into a METHOD boundary or branch requirement here",
            "incompatible_view_bounds": (
                "lower bound is max distinct required branches at any gate; deterministic greedy compatible partition is an upper bound"
            ),
            "minimum_requirement_partition": (
                "exact chromatic partition of distinct provisional requirement vectors by branch-assignment conflict; "
                "this proves the minimum number of mutually compatible requirement groups but does not select macro values or emitted views"
            ),
        },
        "counts": {
            "samples_with_relevant_gates": relevant_samples,
            "sample_status": dict(sorted(status_counts.items())),
            "gate_sample_relations": len(gate_rows),
            "gate_status_by_relation": {
                relation: dict(sorted(counts.items()))
                for relation, counts in sorted(relation_status_counts.items())
            },
            "requires_external_environment_by_reason": dict(
                sorted(
                    Counter(
                        row.get("unresolved_reason")
                        for row in gate_rows
                        if row["status"] == "requires_external_environment"
                    ).items()
                )
            ),
            "repository_consensus_candidate_pairs": len(repository_candidate_rows),
            "repository_consensus_candidate_symbol_gate_sample_occurrences": sum(
                row["candidate_gate_sample_relations"] for row in repository_candidate_rows
            ),
            "gate_sample_relations_with_repository_consensus_candidate": sum(
                any(
                    symbol.get("repository_evidence_candidate")
                    for condition in row["condition_evidence"]
                    for symbol in condition["symbols"]
                )
                for row in gate_rows
            ),
            "incompatible_relevance_branch_source_unit_repository_scope_partitions": incompatible_source_unit_repository_scope_partitions,
            "incompatible_view_lower_bound_distribution": {
                str(key): value for key, value in sorted(lower_bound_distribution.items())
            },
            "incompatible_greedy_view_upper_bound_distribution": {
                str(key): value for key, value in sorted(greedy_distribution.items())
            },
            "incompatible_minimum_requirement_partition_distribution": {
                str(key): value for key, value in sorted(exact_distribution.items())
            },
            "incompatible_source_unit_repository_scope_partitions_with_exact_view_count_from_matching_simple_bounds": exact_view_count_units,
            "conflicting_local_state_gate_sample_relations": sum(
                1 for row in gate_rows if row["status"] == "conflicting_local_state"
            ),
            "conflicting_local_state_samples": len(
                {row["sample_id"] for row in gate_rows if row["status"] == "conflicting_local_state"}
            ),
            "conflicting_local_state_source_unit_repository_scope_partitions": len(conflict_gate_rows_by_scope),
            "incompatible_source_unit_repository_scope_partitions_with_local_conflicts": sum(
                bool(
                    conflict_gate_rows_by_scope.get(
                        (row["source_unit_id"], row["repository_scope"])
                    )
                )
                for row in incompatible_rows
            ),
        },
        "count_invariants": {
            "sample_status_partition": sum(status_counts.values()) == relevant_samples,
            "gate_relation_count": len(gate_rows) == sum(sum(v.values()) for v in relation_status_counts.values()),
        },
    }
    failed = [name for name, passed in summary["count_invariants"].items() if not passed]
    if failed:
        raise ValueError(f"local macro sufficiency invariants failed: {failed}")
    return summary, gate_rows, sample_rows, repository_candidate_rows, incompatible_rows


def validate_inputs(
    macro_index_path: Path,
    macro_extract_manifest_path: Path,
    symbol_repository_contexts_path: Path,
    macro_audit_summary_path: Path,
    sample_gates_path: Path,
    target_audit_summary_path: Path,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    macro_manifest = json.loads(macro_extract_manifest_path.read_text(encoding="utf-8"))
    macro_audit = json.loads(macro_audit_summary_path.read_text(encoding="utf-8"))
    target_audit = json.loads(target_audit_summary_path.read_text(encoding="utf-8"))
    if (
        target_audit.get("audit") != {"name": "target_macro_context_audit", "version": 3}
        or target_audit.get("schema_version") != 4
    ):
        raise ValueError("local sufficiency requires target_macro_context_audit v3 schema 4")
    if macro_audit.get("audit", {}).get("name") != "macro_corpus_audit":
        raise ValueError("invalid macro corpus audit input")
    macro_sha = sha256_file(macro_index_path)
    if macro_sha != macro_manifest["output"]["sha256"]:
        raise ValueError("macro index SHA does not match macro-extract manifest")
    if macro_sha != target_audit["inputs"]["macro_index_sha256"]:
        raise ValueError("target audit was not built from supplied macro index")
    if macro_sha != macro_audit["inputs"]["macro_index_sha256"]:
        raise ValueError("macro corpus audit was not built from supplied macro index")
    sample_gates_sha = sha256_file(sample_gates_path)
    if sample_gates_sha != target_audit["artifacts"]["sample_gates.jsonl"]["sha256"]:
        raise ValueError("sample_gates SHA does not match target audit summary")
    symbol_repository_contexts_sha = sha256_file(symbol_repository_contexts_path)
    if symbol_repository_contexts_sha != macro_audit["artifacts"]["symbol_repository_contexts.jsonl"]["sha256"]:
        raise ValueError("symbol_repository_contexts SHA does not match macro audit summary")
    return macro_manifest, macro_audit, target_audit


def build(
    macro_index_path: Path,
    macro_extract_manifest_path: Path,
    symbol_repository_contexts_path: Path,
    macro_audit_summary_path: Path,
    sample_gates_path: Path,
    target_audit_summary_path: Path,
    output_dir: Path,
) -> dict[str, Any]:
    macro_manifest, macro_audit, target_audit = validate_inputs(
        macro_index_path,
        macro_extract_manifest_path,
        symbol_repository_contexts_path,
        macro_audit_summary_path,
        sample_gates_path,
        target_audit_summary_path,
    )
    sample_gate_rows = list(iter_jsonl(sample_gates_path))
    macro_rows = list(iter_jsonl(macro_index_path))
    repository_rows = list(iter_jsonl(symbol_repository_contexts_path))
    if len(sample_gate_rows) != target_audit["artifacts"]["sample_gates.jsonl"]["rows"]:
        raise ValueError("sample_gates row count mismatch")
    if len(macro_rows) != macro_manifest["output"]["rows"]:
        raise ValueError("macro index row count mismatch")
    if len(repository_rows) != macro_audit["artifacts"]["symbol_repository_contexts.jsonl"]["rows"]:
        raise ValueError("symbol_repository_contexts row count mismatch")

    summary, gate_rows, sample_rows, repository_used, incompatible_rows = analyze(
        sample_gate_rows, macro_rows, repository_rows
    )
    expected_incompatible_partitions = target_audit["counts"][
        "incompatible_relevance_branch_source_unit_repository_scope_partitions"
    ]
    actual_incompatible_partitions = summary["counts"][
        "incompatible_relevance_branch_source_unit_repository_scope_partitions"
    ]
    summary["count_invariants"][
        "incompatible_source_unit_repository_scope_partitions_match_target_audit"
    ] = (actual_incompatible_partitions == expected_incompatible_partitions)
    if not summary["count_invariants"][
        "incompatible_source_unit_repository_scope_partitions_match_target_audit"
    ]:
        raise ValueError(
            "local sufficiency incompatible source-unit/repository-scope partition count "
            "does not match target audit: "
            f"{actual_incompatible_partitions} != {expected_incompatible_partitions}"
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "project_symbol_evidence.jsonl").unlink(missing_ok=True)
    (output_dir / "incompatible_units.jsonl").unlink(missing_ok=True)
    (output_dir / "incompatible_repository_scopes.jsonl").unlink(missing_ok=True)
    artifacts: dict[str, dict[str, Any]] = {}
    for filename, rows in (
        ("gate_sufficiency.jsonl", gate_rows),
        ("sample_sufficiency.jsonl", sample_rows),
        ("repository_symbol_evidence.jsonl", repository_used),
        ("incompatible_source_unit_repository_scope_partitions.jsonl", incompatible_rows),
    ):
        row_count, sha256 = write_jsonl(output_dir / filename, rows)
        artifacts[filename] = {"rows": row_count, "sha256": sha256}

    summary["inputs"] = {
        "macro_index_sha256": sha256_file(macro_index_path),
        "macro_extract_manifest_sha256": sha256_file(macro_extract_manifest_path),
        "symbol_repository_contexts_sha256": sha256_file(symbol_repository_contexts_path),
        "macro_audit_summary_sha256": sha256_file(macro_audit_summary_path),
        "sample_gates_sha256": sha256_file(sample_gates_path),
        "target_audit_summary_sha256": sha256_file(target_audit_summary_path),
    }
    summary["artifacts"] = artifacts
    temporary = output_dir / "summary.json.tmp"
    temporary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, output_dir / "summary.json")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Audit whether target-relevant macro gates are resolvable from local/repository-context source evidence."
    )
    parser.add_argument("--macro-index", type=Path, required=True)
    parser.add_argument("--macro-extract-manifest", type=Path, required=True)
    parser.add_argument("--symbol-repository-contexts", type=Path, required=True)
    parser.add_argument("--macro-audit-summary", type=Path, required=True)
    parser.add_argument("--sample-gates", type=Path, required=True)
    parser.add_argument("--target-audit-summary", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    summary = build(
        args.macro_index.resolve(),
        args.macro_extract_manifest.resolve(),
        args.symbol_repository_contexts.resolve(),
        args.macro_audit_summary.resolve(),
        args.sample_gates.resolve(),
        args.target_audit_summary.resolve(),
        args.output_dir.resolve(),
    )
    print(json.dumps({"status": "PASS", **summary["counts"]}, sort_keys=True))


if __name__ == "__main__":
    main()
