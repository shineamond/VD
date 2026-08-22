from __future__ import annotations

import json
from typing import Any

from pipeline.macro.macro_condition_semantics import (
    ExpressionParser,
    IDENT_RE,
    MacroState,
    UNKNOWN,
    VALUE_TOKEN_RE,
)
from pipeline.macro.macro_resolution_core import (
    branch_symbols,
    operation_activation,
    resolve_effective_macro_state,
)

def source_helper_definition_sha256(
    name: str, parameters_raw: str | None, value_raw: str | None, *, function_like: bool = True
) -> str:
    import hashlib

    payload = json.dumps(
        {
            "function_like": function_like,
            "name": name,
            "parameters_raw": parameters_raw,
            "value_raw": value_raw,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def effective_function_macro_definition(
    operations: list[dict[str, Any]],
    name: str,
    before_line: int,
    known_outcomes: dict[int, int | None],
    *,
    exclude_gate_id: int | None = None,
) -> dict[str, Any] | None:
    candidates: dict[tuple[str, str | None, str | None], dict[str, Any] | None] = {
        ("external_unknown", None, None): None
    }
    for operation in operations:
        if operation.get("name") != name or operation.get("line", 0) >= before_line:
            continue
        activation = operation_activation(
            operation, known_outcomes, exclude_gate_id=exclude_gate_id
        )
        if activation == "inactive":
            continue
        if operation.get("kind") == "undef":
            identity = ("undefined", None, None)
            value = None
        elif operation.get("kind") == "define" and operation.get("function_like"):
            identity = (
                "source_define",
                operation.get("parameters_raw"),
                operation.get("value_raw"),
            )
            value = operation
        else:
            identity = (
                "source_object_define",
                operation.get("parameters_raw"),
                operation.get("value_raw"),
            )
            value = None
        if activation == "active":
            candidates = {identity: value}
        else:
            candidates.setdefault(identity, value)
    if len(candidates) != 1:
        return None
    identity, operation = next(iter(candidates.items()))
    if identity[0] != "source_define" or operation is None:
        return None
    return operation


def effective_object_macro_definition(
    operations: list[dict[str, Any]],
    name: str,
    before_line: int,
    known_outcomes: dict[int, int | None],
    *,
    exclude_gate_id: int | None = None,
) -> dict[str, Any] | None:
    candidates: dict[tuple[str, str | None, str | None], dict[str, Any] | None] = {
        ("external_unknown", None, None): None
    }
    for operation in operations:
        if operation.get("name") != name or operation.get("line", 0) >= before_line:
            continue
        activation = operation_activation(
            operation, known_outcomes, exclude_gate_id=exclude_gate_id
        )
        if activation == "inactive":
            continue
        if operation.get("kind") == "undef":
            identity = ("undefined", None, None)
            value = None
        elif operation.get("kind") == "define" and not operation.get("function_like"):
            identity = ("source_object_define", None, operation.get("value_raw"))
            value = operation
        else:
            identity = (
                "source_function_define",
                operation.get("parameters_raw"),
                operation.get("value_raw"),
            )
            value = None
        if activation == "active":
            candidates = {identity: value}
        else:
            candidates.setdefault(identity, value)
    if len(candidates) != 1:
        return None
    identity, operation = next(iter(candidates.items()))
    if identity[0] != "source_object_define" or operation is None:
        return None
    return operation


def tokenize_source_macro_replacement(value: str) -> list[str] | None:
    text = value.strip()
    if not text:
        return []
    tokens: list[str] = []
    position = 0
    while position < len(text):
        if text[position].isspace():
            position += 1
            continue
        if text[position] == ",":
            tokens.append(",")
            position += 1
            continue
        match = VALUE_TOKEN_RE.match(text, position)
        if match is None:
            return None
        tokens.append(match.group(0))
        position = match.end()
    return tokens


def parse_function_macro_parameters(parameters_raw: str | None) -> list[str] | None:
    if parameters_raw is None:
        return None
    text = parameters_raw.strip()
    if not text:
        return []
    parameters = [part.strip() for part in text.split(",")]
    if not parameters or any(IDENT_RE.fullmatch(parameter) is None for parameter in parameters):
        return None
    return parameters


def parse_call_arguments(tokens: list[str], open_index: int) -> tuple[list[list[str]], int] | None:
    if open_index >= len(tokens) or tokens[open_index] != "(":
        return None
    arguments: list[list[str]] = [[]]
    depth = 1
    index = open_index + 1
    while index < len(tokens):
        token = tokens[index]
        if token == "(":
            depth += 1
            arguments[-1].append(token)
        elif token == ")":
            depth -= 1
            if depth == 0:
                if len(arguments) == 1 and not arguments[0]:
                    arguments = []
                return arguments, index + 1
            if depth < 0:
                return None
            arguments[-1].append(token)
        elif token == "," and depth == 1:
            arguments.append([])
        else:
            arguments[-1].append(token)
        index += 1
    return None


def expand_exact_source_helpers(
    tokens: list[str],
    operations: list[dict[str, Any]],
    before_line: int,
    known_outcomes: dict[int, int | None],
    *,
    exclude_gate_id: int | None = None,
    assumption_gate_ids: set[int] | None = None,
    max_expansions: int = 32,
) -> tuple[list[str] | None, list[dict[str, Any]]]:
    current = list(tokens)
    evidence: list[dict[str, Any]] = []
    expansions = 0
    assumption_gate_ids = assumption_gate_ids or set()

    def evidence_row(name: str, operation: dict[str, Any], *, function_like: bool) -> dict[str, Any]:
        activation_gate_ids = {
            entry["gate_id"] for entry in operation.get("gate_path", [])
            if isinstance(entry.get("gate_id"), int)
        }
        row = {
            "macro": name,
            "macro_kind": "function_like" if function_like else "object_like",
            "definition_sha256": source_helper_definition_sha256(
                name,
                operation.get("parameters_raw"),
                operation.get("value_raw"),
                function_like=function_like,
            ),
            "definition_line": operation.get("line"),
            "definition_end_line": operation.get("end_line"),
            "activation_depends_on_a1": bool(activation_gate_ids & assumption_gate_ids),
        }
        if function_like:
            row["helper"] = name
        return row

    while expansions < max_expansions:
        changed = False
        index = 0
        while index < len(current):
            name = current[index]
            if not isinstance(name, str) or IDENT_RE.fullmatch(name) is None or name == "defined":
                index += 1
                continue

            if index + 1 < len(current) and current[index + 1] == "(":
                operation = effective_function_macro_definition(
                    operations, name, before_line, known_outcomes, exclude_gate_id=exclude_gate_id
                )
                if operation is None:
                    index += 1
                    continue
                parameters = parse_function_macro_parameters(operation.get("parameters_raw"))
                parsed = parse_call_arguments(current, index + 1)
                body_tokens = tokenize_source_macro_replacement(operation.get("value_raw") or "")
                if parameters is None or parsed is None or body_tokens is None:
                    return None, evidence
                arguments, end_index = parsed
                if len(arguments) != len(parameters):
                    return None, evidence
                substitutions = dict(zip(parameters, arguments))
                expanded_body: list[str] = []
                for token in body_tokens:
                    expanded_body.extend(substitutions.get(token, [token]))
                current = current[:index] + ["("] + expanded_body + [")"] + current[end_index:]
                evidence.append(evidence_row(name, operation, function_like=True))
                expansions += 1
                changed = True
                break

            operation = effective_object_macro_definition(
                operations, name, before_line, known_outcomes, exclude_gate_id=exclude_gate_id
            )
            if operation is None:
                index += 1
                continue
            body_tokens = tokenize_source_macro_replacement(operation.get("value_raw") or "")
            if body_tokens is None:
                return None, evidence
            current = current[:index] + ["("] + body_tokens + [")"] + current[index + 1:]
            evidence.append(evidence_row(name, operation, function_like=False))
            expansions += 1
            changed = True
            break

        if not changed:
            return current, evidence
    return None, evidence


def evaluate_branch_condition_with_source_helpers(
    branch: dict[str, Any],
    gate_id: int,
    operations: list[dict[str, Any]],
    known_outcomes: dict[int, int | None],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
    *,
    default_external_undefined: bool = False,
    assumption_gate_ids: set[int] | None = None,
) -> tuple[bool | None, set[str], set[str], list[dict[str, Any]]]:
    tokens = branch.get("condition_tokens")
    directive_line = branch.get("directive_start_line")
    if not isinstance(tokens, list) or not isinstance(directive_line, int):
        return None, set(), set(), []
    expanded_tokens, helper_evidence = expand_exact_source_helpers(
        tokens,
        operations,
        directive_line,
        known_outcomes,
        exclude_gate_id=gate_id,
        assumption_gate_ids=assumption_gate_ids,
    )
    if expanded_tokens is None or not helper_evidence:
        return None, set(), set(), helper_evidence

    symbols = {
        token
        for token in expanded_tokens
        if isinstance(token, str) and IDENT_RE.fullmatch(token) and token != "defined"
    }
    parser_states: dict[str, MacroState | object] = {}
    evidence_sources: set[str] = {"source_helper_semantics"}
    assumed_undefined_symbols: set[str] = set()
    for symbol in sorted(symbols):
        resolved = resolve_effective_macro_state(
            operations,
            symbol,
            directive_line,
            known_outcomes,
            initial_states,
            initial_state_sources,
            exclude_gate_id=gate_id,
            default_external_undefined=default_external_undefined,
        )
        if resolved.state is None:
            parser_states[symbol] = UNKNOWN
        else:
            parser_states[symbol] = resolved.state
            evidence_sources.update(resolved.evidence_sources)
            if "external_default_undefined" in resolved.evidence_sources:
                assumed_undefined_symbols.add(symbol)

    value = ExpressionParser(expanded_tokens, parser_states).parse()
    if value is UNKNOWN or not isinstance(value, int):
        return None, evidence_sources, assumed_undefined_symbols, helper_evidence
    return value != 0, evidence_sources, assumed_undefined_symbols, helper_evidence


def evaluate_gate_with_source_helpers(
    gate: dict[str, Any],
    operations: list[dict[str, Any]],
    known_outcomes: dict[int, int | None],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
    *,
    default_external_undefined: bool = False,
    assumption_gate_ids: set[int] | None = None,
) -> tuple[int | None | object, set[str], set[str], list[dict[str, Any]]]:
    evidence_sources: set[str] = set()
    assumed_undefined_symbols: set[str] = set()
    helper_evidence: list[dict[str, Any]] = []
    used_helper = False
    for branch in sorted(gate.get("branches", []), key=lambda row: row["branch_index"]):
        if branch.get("kind") == "else":
            if used_helper:
                return branch["branch_index"], evidence_sources, assumed_undefined_symbols, helper_evidence
            return UNKNOWN, evidence_sources, assumed_undefined_symbols, helper_evidence
        result, sources, assumed, branch_helper_evidence = evaluate_branch_condition_with_source_helpers(
            branch,
            gate["gate_id"],
            operations,
            known_outcomes,
            initial_states,
            initial_state_sources,
            default_external_undefined=default_external_undefined,
            assumption_gate_ids=assumption_gate_ids,
        )
        if not branch_helper_evidence:
            return UNKNOWN, evidence_sources, assumed_undefined_symbols, helper_evidence
        used_helper = True
        evidence_sources.update(sources)
        assumed_undefined_symbols.update(assumed)
        helper_evidence.extend(branch_helper_evidence)
        if result is None:
            return UNKNOWN, evidence_sources, assumed_undefined_symbols, helper_evidence
        if result:
            return branch["branch_index"], evidence_sources, assumed_undefined_symbols, helper_evidence
    if used_helper:
        return None, evidence_sources, assumed_undefined_symbols, helper_evidence
    return UNKNOWN, evidence_sources, assumed_undefined_symbols, helper_evidence


