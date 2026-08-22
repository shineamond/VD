from __future__ import annotations

from typing import Any

from sympy import And

from pipeline.macro.macro_condition_semantics import MacroState, UNKNOWN
from pipeline.macro.macro_resolution_core import (
    EffectiveMacroState,
    LanguageEvidence,
    branch_symbols,
    builtin_initial_states,
    enclosing_parent_branch_index,
    evaluate_branch_condition_locally,
    evaluate_gate_locally,
    gate_is_definitely_active,
    language_evidence_from_path,
    merged_initial_states,
    operation_activation,
    outcome_branch_index,
    outcome_record,
    resolve_effective_macro_state,
    resolve_local_closure,
)
from pipeline.macro.macro_source_expansion import (
    effective_function_macro_definition,
    effective_object_macro_definition,
    evaluate_branch_condition_with_source_helpers,
    evaluate_gate_with_source_helpers,
    expand_exact_source_helpers,
    parse_call_arguments,
    parse_function_macro_parameters,
    source_helper_definition_sha256,
    tokenize_source_macro_replacement,
)
from pipeline.macro.macro_sat_entailment import (
    build_view_formula,
    gate_condition_symbols,
    gate_guard_formulas,
    gate_hard_context_constraints,
    macro_branch_term,
    macro_state_constraints,
    resolve_h1_h2_closure,
    resolve_sat_entailment_pass,
)
from pipeline.macro.macro_sat_semantics import is_sat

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
