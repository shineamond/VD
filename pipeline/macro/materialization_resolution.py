from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from sympy import And, Eq, Not, Or, S

from pipeline.macro.analyze_local_macro_sufficiency import (
    ExpressionParser,
    IDENT_RE,
    MacroState,
    UNKNOWN,
    VALUE_TOKEN_RE,
    operation_state,
    parse_integer_literal,
    tokenize_value_expression,
)
from pipeline.macro.select_macro_view_sat import (
    dvar,
    encode_condition,
    is_sat,
    sample_formula,
    vvar,
)


@dataclass(frozen=True)
class EffectiveMacroState:
    state: MacroState | None
    evidence_sources: tuple[str, ...]


@dataclass(frozen=True)
class LanguageEvidence:
    language: str | None
    project_file_path: str | None
    reason: str


def outcome_record(
    gate_id: int,
    branch_index: int | None,
    resolution: str,
    evidence_sources: Iterable[str] = (),
    assumed_undefined_symbols: Iterable[str] = (),
    source_helper_evidence: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    row = {
        "gate_id": gate_id,
        "outcome": "no_branch" if branch_index is None else "branch",
        "branch_index": branch_index,
        "resolution": resolution,
        "evidence_sources": sorted(set(evidence_sources)),
    }
    assumed = sorted(set(assumed_undefined_symbols))
    if assumed:
        row["assumed_undefined_symbols"] = assumed
    helper_rows = list(source_helper_evidence)
    if helper_rows:
        unique_helper_rows = {
            json.dumps(item, sort_keys=True, separators=(",", ":")): item
            for item in helper_rows
        }
        row["source_helper_semantics"] = sorted(
            unique_helper_rows.values(),
            key=lambda item: (item.get("macro", item.get("helper", "")), item.get("definition_sha256", ""), item.get("definition_line", -1)),
        )
    return row


def outcome_branch_index(row: dict[str, Any]) -> int | None:
    outcome = row.get("outcome", "branch")
    branch_index = row.get("branch_index")
    if outcome == "no_branch":
        if branch_index is not None:
            raise ValueError("no_branch outcome must have branch_index=null")
        return None
    if outcome != "branch" or not isinstance(branch_index, int) or branch_index < 0:
        raise ValueError("branch outcome requires non-negative integer branch_index")
    return branch_index


def operation_activation(
    operation: dict[str, Any],
    known_outcomes: dict[int, int | None],
    *,
    exclude_gate_id: int | None = None,
) -> str:
    unknown_path = False
    for entry in operation.get("gate_path", []):
        gate_id = entry["gate_id"]
        if exclude_gate_id is not None and gate_id == exclude_gate_id:
            return "inactive"
        required_branch = entry["branch_index"]
        if gate_id not in known_outcomes:
            unknown_path = True
            continue
        selected_branch = known_outcomes[gate_id]
        if selected_branch is None or selected_branch != required_branch:
            return "inactive"
    return "conditional" if unknown_path else "active"


def resolve_effective_macro_state(
    operations: list[dict[str, Any]],
    symbol: str,
    before_line: int,
    known_outcomes: dict[int, int | None],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
    *,
    exclude_gate_id: int | None = None,
    default_external_undefined: bool = False,
) -> EffectiveMacroState:
    initial_states = initial_states or {}
    initial_state_sources = initial_state_sources or {}
    external = ("external_unknown", None, False)
    if symbol in initial_states:
        state = initial_states[symbol]
        states: dict[tuple[str, str | None, bool], set[str]] = {
            state.as_tuple(): {initial_state_sources.get(symbol, "frontend_builtin_profile")}
        }
    else:
        states = {external: {"external_unknown"}}

    for operation in operations:
        if operation.get("name") != symbol or operation.get("line", 0) >= before_line:
            continue
        activation = operation_activation(
            operation,
            known_outcomes,
            exclude_gate_id=exclude_gate_id,
        )
        if activation == "inactive":
            continue
        state = operation_state(operation).as_tuple()
        if activation == "active":
            states = {state: {"source_local"}}
        else:
            states.setdefault(state, set()).add("source_local")

    if len(states) == 1 and external in states and default_external_undefined:
        return EffectiveMacroState(MacroState("undefined"), ("external_default_undefined",))
    if len(states) != 1 or external in states:
        evidence = sorted({source for sources in states.values() for source in sources})
        return EffectiveMacroState(None, tuple(evidence))
    state_tuple, sources = next(iter(states.items()))
    return EffectiveMacroState(MacroState(*state_tuple), tuple(sorted(sources)))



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

def branch_symbols(branch: dict[str, Any]) -> list[str]:
    symbols = branch.get("condition_symbols", {}).get("all", [])
    return [symbol for symbol in symbols if isinstance(symbol, str)]


def evaluate_branch_condition_locally(
    branch: dict[str, Any],
    gate_id: int,
    operations: list[dict[str, Any]],
    known_outcomes: dict[int, int | None],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
    *,
    default_external_undefined: bool = False,
) -> tuple[bool | None, set[str], set[str]]:
    tokens = branch.get("condition_tokens")
    directive_line = branch.get("directive_start_line")
    if not isinstance(tokens, list) or not isinstance(directive_line, int):
        return None, set(), set()

    parser_states: dict[str, MacroState | object] = {}
    evidence_sources: set[str] = set()
    assumed_undefined_symbols: set[str] = set()
    for symbol in branch_symbols(branch):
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

    value = ExpressionParser(tokens, parser_states).parse()
    if value is UNKNOWN:
        return None, evidence_sources, assumed_undefined_symbols
    if not isinstance(value, int):
        return None, evidence_sources, assumed_undefined_symbols
    return value != 0, evidence_sources, assumed_undefined_symbols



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

def evaluate_gate_locally(
    gate: dict[str, Any],
    operations: list[dict[str, Any]],
    known_outcomes: dict[int, int | None],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
    *,
    default_external_undefined: bool = False,
) -> tuple[int | None | object, set[str], set[str]]:
    evidence_sources: set[str] = set()
    assumed_undefined_symbols: set[str] = set()
    for branch in sorted(gate.get("branches", []), key=lambda row: row["branch_index"]):
        if branch.get("kind") == "else":
            return branch["branch_index"], evidence_sources, assumed_undefined_symbols
        result, sources, assumed = evaluate_branch_condition_locally(
            branch,
            gate["gate_id"],
            operations,
            known_outcomes,
            initial_states,
            initial_state_sources,
            default_external_undefined=default_external_undefined,
        )
        evidence_sources.update(sources)
        assumed_undefined_symbols.update(assumed)
        if result is None:
            return UNKNOWN, evidence_sources, assumed_undefined_symbols
        if result:
            return branch["branch_index"], evidence_sources, assumed_undefined_symbols
    return None, evidence_sources, assumed_undefined_symbols


def enclosing_parent_branch_index(
    gate: dict[str, Any],
    gates_by_id: dict[int, dict[str, Any]],
) -> int | None:
    parent_id = gate.get("parent_gate_id")
    if parent_id is None:
        return None
    parent = gates_by_id.get(parent_id)
    if parent is None:
        raise ValueError(f"gate {gate['gate_id']} references missing parent gate {parent_id}")
    line = gate.get("if_directive_line")
    for branch in parent.get("branches", []):
        start = branch.get("body_start_line")
        end = branch.get("body_end_line")
        if isinstance(start, int) and isinstance(end, int) and start <= line <= end:
            return branch["branch_index"]
    raise ValueError(f"gate {gate['gate_id']} is not inside any parent branch body")


def gate_is_definitely_active(
    gate: dict[str, Any],
    gates_by_id: dict[int, dict[str, Any]],
    known_outcomes: dict[int, int | None],
) -> bool:
    current = gate
    while current.get("parent_gate_id") is not None:
        parent_id = current["parent_gate_id"]
        if parent_id not in known_outcomes:
            return False
        selected = known_outcomes[parent_id]
        required = enclosing_parent_branch_index(current, gates_by_id)
        if selected is None or selected != required:
            return False
        current = gates_by_id[parent_id]
    return True


def resolve_local_closure(
    macro_row: dict[str, Any],
    known_outcomes: dict[int, int | None],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
    *,
    default_external_undefined: bool = False,
) -> list[dict[str, Any]]:
    gates_by_id = {gate["gate_id"]: gate for gate in macro_row.get("gates", [])}
    operations = list(macro_row.get("macro_operations", []))
    records: list[dict[str, Any]] = []
    changed = True
    while changed:
        changed = False
        for gate in sorted(
            gates_by_id.values(),
            key=lambda row: (row.get("if_directive_line", 0), row.get("depth", 0), row["gate_id"]),
        ):
            gate_id = gate["gate_id"]
            if gate_id in known_outcomes or not gate_is_definitely_active(gate, gates_by_id, known_outcomes):
                continue
            outcome, evidence, assumed_undefined_symbols = evaluate_gate_locally(
                gate,
                operations,
                known_outcomes,
                initial_states,
                initial_state_sources,
                default_external_undefined=default_external_undefined,
            )
            if outcome is UNKNOWN:
                continue
            assert outcome is None or isinstance(outcome, int)
            known_outcomes[gate_id] = outcome
            if "external_default_undefined" in evidence:
                resolution = "external_default_undefined"
            elif "source_local" in evidence:
                resolution = "source_local_closure"
            elif "target_presence_sat" in evidence:
                resolution = "entailed_macro_state"
            elif "frontend_builtin_profile" in evidence:
                resolution = "frontend_builtin_profile"
            else:
                resolution = "source_local_closure"
            records.append(
                outcome_record(
                    gate_id,
                    outcome,
                    resolution,
                    evidence,
                    assumed_undefined_symbols if resolution == "external_default_undefined" else (),
                )
            )
            changed = True
    return records



def resolve_h4_source_helper_closure(
    macro_row: dict[str, Any],
    known_outcomes: dict[int, int | None],
    view_formula: Any,
    target_symbols: set[str],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    gates_by_id = {gate["gate_id"]: gate for gate in macro_row.get("gates", [])}
    operations = list(macro_row.get("macro_operations", []))
    records: list[dict[str, Any]] = []
    while True:
        changed = False
        for gate in sorted(
            gates_by_id.values(),
            key=lambda row: (row.get("if_directive_line", 0), row.get("depth", 0), row["gate_id"]),
        ):
            gate_id = gate["gate_id"]
            if gate_id in known_outcomes or not gate_is_definitely_active(gate, gates_by_id, known_outcomes):
                continue
            if gate_condition_symbols(gate) & target_symbols:
                continue
            outcome, evidence, _assumed, helper_evidence = evaluate_gate_with_source_helpers(
                gate, operations, known_outcomes, initial_states, initial_state_sources
            )
            if outcome is UNKNOWN:
                continue
            assert outcome is None or isinstance(outcome, int)
            known_outcomes[gate_id] = outcome
            records.append(
                outcome_record(
                    gate_id, outcome, "source_helper_semantics", evidence, (), helper_evidence
                )
            )
            changed = True
            # Re-enter H1/H2 immediately so hard source-local consequences keep H1 provenance.
            break
        if not changed:
            # resolve_h1_h2_closure() is already at fixpoint before H4 is entered.
            # Re-running SAT/local passes when H4 added no outcome is redundant and can
            # dominate full-corpus runtime on target-heavy views.
            return records
        records.extend(
            resolve_h1_h2_closure(
                macro_row,
                known_outcomes,
                view_formula,
                target_symbols,
                initial_states,
                initial_state_sources,
            )
        )

def resolve_a1_external_default_closure(
    macro_row: dict[str, Any],
    known_outcomes: dict[int, int | None],
    view_formula: Any,
    target_symbols: set[str],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
    *,
    allow_source_helpers: bool = False,
) -> list[dict[str, Any]]:
    """Apply A1 and hard-local consequences in one ordered fixpoint.

    Each definitely-active unresolved gate is first evaluated with hard evidence only.
    Only if that remains unknown is canonical external-default-off attempted. This lets
    an A1-selected parent activate downstream source-local #define/#undef operations
    without running a separate whole-file H1 closure between A1 passes.

    Only effective states that are purely external unknown are defaulted. Conditional
    source-local states, target/builtin initial states, and unsupported helper calls
    remain unresolved. Accepted assumptions are accumulated and checked jointly
    against the selected-view target formula so A1 can never override H0/H2.
    """
    gates_by_id = {gate["gate_id"]: gate for gate in macro_row.get("gates", [])}
    operations = list(macro_row.get("macro_operations", []))
    accepted_assumptions: set[str] = set()
    a1_outcome_gate_ids: set[int] = set()
    records: list[dict[str, Any]] = []
    ordered_gates = sorted(
        gates_by_id.values(),
        key=lambda row: (row.get("if_directive_line", 0), row.get("depth", 0), row["gate_id"]),
    )

    while True:
        changed = False
        for gate in ordered_gates:
            gate_id = gate["gate_id"]
            if gate_id in known_outcomes or not gate_is_definitely_active(gate, gates_by_id, known_outcomes):
                continue

            hard_outcome, hard_evidence, _hard_assumed = evaluate_gate_locally(
                gate,
                operations,
                known_outcomes,
                initial_states,
                initial_state_sources,
                default_external_undefined=False,
            )
            if hard_outcome is not UNKNOWN:
                assert hard_outcome is None or isinstance(hard_outcome, int)
                known_outcomes[gate_id] = hard_outcome
                if "source_local" in hard_evidence:
                    resolution = "source_local_closure"
                elif "target_presence_sat" in hard_evidence:
                    resolution = "entailed_macro_state"
                elif "frontend_builtin_profile" in hard_evidence:
                    resolution = "frontend_builtin_profile"
                else:
                    resolution = "source_local_closure"
                records.append(outcome_record(gate_id, hard_outcome, resolution, hard_evidence))
                changed = True
                continue

            if allow_source_helpers and not (gate_condition_symbols(gate) & target_symbols):
                helper_outcome, helper_hard_evidence, _helper_assumed, helper_evidence = evaluate_gate_with_source_helpers(
                    gate,
                    operations,
                    known_outcomes,
                    initial_states,
                    initial_state_sources,
                    default_external_undefined=False,
                    assumption_gate_ids=a1_outcome_gate_ids,
                )
                if helper_outcome is not UNKNOWN:
                    assert helper_outcome is None or isinstance(helper_outcome, int)
                    known_outcomes[gate_id] = helper_outcome
                    assumption_conditioned = any(
                        row.get("activation_depends_on_a1") is True for row in helper_evidence
                    )
                    if assumption_conditioned:
                        helper_hard_evidence = set(helper_hard_evidence) | {"external_default_undefined"}
                        resolution = "external_default_undefined"
                        a1_outcome_gate_ids.add(gate_id)
                    else:
                        resolution = "source_helper_semantics"
                    records.append(
                        outcome_record(
                            gate_id,
                            helper_outcome,
                            resolution,
                            helper_hard_evidence,
                            (),
                            helper_evidence,
                        )
                    )
                    changed = True
                    continue

            outcome, evidence, assumed = evaluate_gate_locally(
                gate,
                operations,
                known_outcomes,
                initial_states,
                initial_state_sources,
                default_external_undefined=True,
            )
            helper_evidence: list[dict[str, Any]] = []
            if outcome is UNKNOWN and allow_source_helpers and not (gate_condition_symbols(gate) & target_symbols):
                outcome, evidence, assumed, helper_evidence = evaluate_gate_with_source_helpers(
                    gate,
                    operations,
                    known_outcomes,
                    initial_states,
                    initial_state_sources,
                    default_external_undefined=True,
                    assumption_gate_ids=a1_outcome_gate_ids,
                )
            if outcome is UNKNOWN or "external_default_undefined" not in evidence:
                continue
            assert outcome is None or isinstance(outcome, int)

            candidate_assumptions = accepted_assumptions | assumed
            target_assumptions = sorted(candidate_assumptions & target_symbols)
            constraints = [
                constraint
                for symbol in target_assumptions
                for constraint in macro_state_constraints(symbol, MacroState("undefined"))
            ]
            if constraints and not is_sat(And(view_formula, *constraints)):
                continue

            if gate_condition_symbols(gate) & target_symbols:
                guards, _encoded_terms = gate_guard_formulas(gate)
                selected_guard = next(
                    (guard for branch_index, guard in guards if branch_index == outcome),
                    None,
                )
                if selected_guard is None:
                    continue
                if not is_sat(And(view_formula, *constraints, selected_guard)):
                    continue

            known_outcomes[gate_id] = outcome
            accepted_assumptions.update(assumed)
            a1_outcome_gate_ids.add(gate_id)
            records.append(
                outcome_record(
                    gate_id,
                    outcome,
                    "external_default_undefined",
                    evidence,
                    assumed,
                    helper_evidence,
                )
            )
            changed = True

        if not changed:
            return records


def macro_state_constraints(symbol: str, state: MacroState) -> list[Any]:
    if state.kind == "undefined":
        return [Not(dvar(symbol)), Eq(vvar(symbol), 0)]
    if state.kind != "defined":
        return []
    constraints = [dvar(symbol)]
    numeric = parse_integer_literal(state.value_raw)
    if numeric is not None:
        constraints.append(Eq(vvar(symbol), numeric))
    elif state.function_like:
        constraints.append(Eq(vvar(symbol), 0))
    return constraints


def macro_branch_term(branch: dict[str, Any]) -> dict[str, Any]:
    condition = branch.get("condition_normalized")
    if not isinstance(condition, str):
        condition = branch.get("condition_raw")
    return {
        "branch_index": branch["branch_index"],
        "condition": condition,
        "condition_class": branch.get("condition_class"),
        "condition_features": branch.get("condition_features", {}),
    }


def gate_guard_formulas(gate: dict[str, Any]) -> tuple[list[tuple[int | None, Any]], list[tuple[dict[str, Any], Any, str]]]:
    prior_false: list[Any] = []
    guards: list[tuple[int | None, Any]] = []
    encoded_terms: list[tuple[dict[str, Any], Any, str]] = []
    has_else = False
    for branch in sorted(gate.get("branches", []), key=lambda row: row["branch_index"]):
        if branch.get("kind") == "else":
            has_else = True
            guards.append((branch["branch_index"], And(*prior_false) if prior_false else S.true))
            continue
        term = macro_branch_term(branch)
        expr, mode = encode_condition(term, gate["gate_id"])
        encoded_terms.append((branch, expr, mode))
        guard = And(*(prior_false + [expr])) if prior_false else expr
        guards.append((branch["branch_index"], guard))
        prior_false.append(Not(expr))
    if not has_else:
        guards.append((None, And(*prior_false) if prior_false else S.true))
    return guards, encoded_terms


def gate_hard_context_constraints(
    gate: dict[str, Any],
    macro_row: dict[str, Any],
    known_outcomes: dict[int, int | None],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
) -> tuple[list[Any], set[str]]:
    operations = list(macro_row.get("macro_operations", []))
    constraints: list[Any] = []
    evidence_sources: set[str] = set()
    for branch in gate.get("branches", []):
        if branch.get("kind") == "else":
            continue
        directive_line = branch.get("directive_start_line")
        if not isinstance(directive_line, int):
            continue
        term = macro_branch_term(branch)
        _expr, mode = encode_condition(term, gate["gate_id"])
        if mode == "modeled":
            for symbol in branch.get("condition_symbols", {}).get("value_identifiers", []):
                constraints.append(Or(dvar(symbol), Eq(vvar(symbol), 0)))
        for symbol in branch_symbols(branch):
            resolved = resolve_effective_macro_state(
                operations,
                symbol,
                directive_line,
                known_outcomes,
                initial_states,
                initial_state_sources,
                exclude_gate_id=gate["gate_id"],
            )
            if resolved.state is not None:
                constraints.extend(macro_state_constraints(symbol, resolved.state))
                evidence_sources.update(resolved.evidence_sources)
    return constraints, evidence_sources


def build_view_formula(presence_rows: Iterable[dict[str, Any]]) -> tuple[Any, set[str]]:
    formulas: list[Any] = []
    symbols: set[str] = set()
    seen_signatures: set[str] = set()
    for row in presence_rows:
        symbols.update(symbol for symbol in row.get("symbols", []) if isinstance(symbol, str))
        if row.get("constraint_status") == "unconstrained":
            continue
        signature = json.dumps(row.get("gate_constraints", []), sort_keys=True, separators=(",", ":"))
        if signature in seen_signatures:
            continue
        seen_signatures.add(signature)
        formula, _stats = sample_formula(row)
        formulas.append(formula)
    if not formulas:
        return S.true, symbols
    if len(formulas) == 1:
        return formulas[0], symbols
    return And(*formulas), symbols

def gate_condition_symbols(gate: dict[str, Any]) -> set[str]:
    return {
        symbol
        for branch in gate.get("branches", [])
        for symbol in branch_symbols(branch)
    }


def resolve_sat_entailment_pass(
    macro_row: dict[str, Any],
    known_outcomes: dict[int, int | None],
    view_formula: Any,
    target_symbols: set[str],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    gates_by_id = {gate["gate_id"]: gate for gate in macro_row.get("gates", [])}
    records: list[dict[str, Any]] = []
    for gate in sorted(
        gates_by_id.values(),
        key=lambda row: (row.get("if_directive_line", 0), row.get("depth", 0), row["gate_id"]),
    ):
        gate_id = gate["gate_id"]
        if gate_id in known_outcomes or not gate_is_definitely_active(gate, gates_by_id, known_outcomes):
            continue
        if not (gate_condition_symbols(gate) & target_symbols):
            continue
        guards, _encoded_terms = gate_guard_formulas(gate)
        hard_constraints, evidence_sources = gate_hard_context_constraints(
            gate,
            macro_row,
            known_outcomes,
            initial_states,
            initial_state_sources,
        )
        context = And(view_formula, *hard_constraints) if hard_constraints else view_formula
        if not is_sat(context):
            # A canonical builtin may disagree with a target-required environment.
            # H0/H2 target constraints have priority, so retry without builtin facts.
            if initial_states:
                hard_constraints, evidence_sources = gate_hard_context_constraints(
                    gate,
                    macro_row,
                    known_outcomes,
                    {},
                    {},
                )
                context = And(view_formula, *hard_constraints) if hard_constraints else view_formula
            if not is_sat(context):
                continue
        possible = [
            branch_index
            for branch_index, guard in guards
            if is_sat(And(context, guard))
        ]
        if len(possible) != 1:
            continue
        selected = possible[0]
        known_outcomes[gate_id] = selected
        sources = {"target_presence_sat", *evidence_sources}
        records.append(
            outcome_record(
                gate_id,
                selected,
                "entailed_by_view_constraints",
                sources,
            )
        )
    return records


def resolve_h1_h2_closure(
    macro_row: dict[str, Any],
    known_outcomes: dict[int, int | None],
    view_formula: Any,
    target_symbols: set[str],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    while True:
        local_records = resolve_local_closure(macro_row, known_outcomes, initial_states, initial_state_sources)
        sat_records = resolve_sat_entailment_pass(
            macro_row,
            known_outcomes,
            view_formula,
            target_symbols,
            initial_states,
            initial_state_sources,
        )
        records.extend(local_records)
        records.extend(sat_records)
        if not local_records and not sat_records:
            return records



def merged_initial_states(
    view: dict[str, Any],
    builtin_states: dict[str, MacroState] | None = None,
) -> tuple[dict[str, MacroState], dict[str, str], list[dict[str, Any]]]:
    states = dict(builtin_states or {})
    sources = {symbol: "frontend_builtin_profile" for symbol in states}
    records: list[dict[str, Any]] = []
    for row in view.get("macro_constraints", []):
        symbol = row.get("symbol")
        required_state = row.get("required_state")
        if not isinstance(symbol, str) or required_state not in {"defined", "undefined"}:
            raise ValueError(f"invalid SAT macro constraint: {row!r}")
        state = MacroState(required_state)
        states[symbol] = state
        sources[symbol] = "target_presence_sat"
        records.append({
            "symbol": symbol,
            "state": required_state,
            "resolution": "entailed_by_target_presence_constraints",
            "evidence_sources": ["target_presence_sat"],
        })
    return states, sources, records

def language_evidence_from_path(project_file_path: str | None, profile: dict[str, Any]) -> LanguageEvidence:
    if not project_file_path:
        return LanguageEvidence(None, None, "no_project_file_path")
    suffix = Path(project_file_path).suffix
    extensions = profile.get("language_resolution", {}).get("extensions", {})
    language = extensions.get(suffix)
    if language is None:
        return LanguageEvidence(None, project_file_path, "extension_not_hard_resolved")
    return LanguageEvidence(language, project_file_path, "project_file_extension")


def builtin_initial_states(profile: dict[str, Any], language: str | None) -> dict[str, MacroState]:
    if language is None:
        return {}
    language_profile = profile.get("languages", {}).get(language)
    if not isinstance(language_profile, dict):
        raise ValueError(f"builtin profile has no language entry for {language!r}")
    result: dict[str, MacroState] = {}
    for symbol, row in language_profile.get("initial_macro_states", {}).items():
        kind = row.get("kind")
        if kind == "undefined":
            result[symbol] = MacroState("undefined")
        elif kind == "defined":
            result[symbol] = MacroState(
                "defined",
                row.get("value_raw"),
                bool(row.get("function_like", False)),
            )
        else:
            raise ValueError(f"invalid builtin macro state for {symbol}: {kind!r}")
    return result
