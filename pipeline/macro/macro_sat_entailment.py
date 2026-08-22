from __future__ import annotations

import json
from typing import Any, Iterable

from sympy import And, Eq, Not, Or, S

from pipeline.macro.macro_condition_semantics import MacroState, parse_integer_literal
from pipeline.macro.macro_resolution_core import (
    branch_symbols,
    gate_is_definitely_active,
    outcome_record,
    resolve_effective_macro_state,
    resolve_local_closure,
)
from pipeline.macro.macro_sat_semantics import (
    dvar,
    encode_condition,
    is_sat,
    sample_formula,
    vvar,
)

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


