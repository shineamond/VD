from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from pipeline.macro.macro_condition_semantics import (
    ExpressionParser,
    MacroState,
    UNKNOWN,
    operation_state,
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


