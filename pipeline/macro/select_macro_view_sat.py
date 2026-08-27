from __future__ import annotations

import argparse
import gc
import hashlib
import json
import re
import sys
import os
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

os.environ.setdefault("SYMPY_USE_CACHE", "no")

from sympy import And, Eq, Ge, Gt, Le, Lt, Ne, Not, Or, S, Symbol
from sympy.core.relational import Unequality
from sympy.logic.inference import satisfiable
from sympy.logic.boolalg import BooleanFunction, BooleanAtom

try:
    from pipeline.macro.artifact_io import iter_jsonl, sha256_file, write_jsonl
except ModuleNotFoundError:  # direct script execution from pipeline/macro
    from artifact_io import iter_jsonl, sha256_file, write_jsonl

SELECTOR_NAME = "macro_view_sat_selector"
SELECTOR_VERSION = 2
SCHEMA_VERSION = 2


try:
    from pipeline.macro.macro_sat_semantics import (
        ParseError, Parser, booleanize_definedness, booleanize_zero_tests, dvar, encode_condition,
        entailed_defined_state, entailed_defined_states, entailment_candidate_symbols,
        has_numeric_value_symbol, is_sat, local_source_constraints, lra_compatible, numeric_value,
        opaque_atom, sample_formula, vvar,
    )
except ModuleNotFoundError:  # direct script execution from pipeline/macro
    from macro_sat_semantics import (
        ParseError, Parser, booleanize_definedness, booleanize_zero_tests, dvar, encode_condition,
        entailed_defined_state, entailed_defined_states, entailment_candidate_symbols,
        has_numeric_value_symbol, is_sat, local_source_constraints, lra_compatible, numeric_value,
        opaque_atom, sample_formula, vvar,
    )


def deterministic_view_id(source_unit_id: str, repository_scope: str, sample_ids: list[str], formula_texts: list[str]):
    payload = json.dumps({
        "source_unit_id": source_unit_id,
        "repository_scope": repository_scope,
        "sample_ids": sorted(sample_ids),
        "formula_texts": sorted(formula_texts),
    }, sort_keys=True, separators=(",", ":")).encode()
    return "satview_" + hashlib.sha256(payload).hexdigest()[:20]


def canonical_selection_status(local_status: str | None, constrained: bool) -> str:
    if local_status is None:
        return "selected_unconstrained_no_relevant_gates"
    if local_status == "conflicting_local_state":
        return "blocked_local_target_conflict"
    if local_status in {"boundary_crossing_deferred", "malformed_preprocessor_deferred"}:
        return "deferred_boundary_or_structure"
    if local_status == "resolved_from_local_source":
        return "selected_source_local_compatible"
    if local_status == "requires_external_environment":
        return (
            "selected_target_compatible_with_assumptions"
            if constrained
            else "selected_partial_external_unknown"
        )
    raise ValueError(f"unexpected local sample status: {local_status}")


def selection_is_blocked_or_deferred(status: str) -> bool:
    return status in {"blocked_local_target_conflict", "deferred_boundary_or_structure"}


def partition_sat(samples: list[str], formulas: dict[str, Any]) -> list[list[str]]:
    groups: list[list[str]] = []
    group_exprs: list[Any] = []
    for sample_id in sorted(samples):
        placed = False
        for i in range(len(groups)):
            candidate = And(group_exprs[i], formulas[sample_id])
            if is_sat(candidate):
                groups[i].append(sample_id); group_exprs[i] = candidate; placed = True; break
        if not placed:
            groups.append([sample_id]); group_exprs.append(formulas[sample_id])
    changed = True
    while changed:
        changed = False
        for i in range(len(groups)):
            for j in range(i + 1, len(groups)):
                if is_sat(And(group_exprs[i], group_exprs[j])):
                    groups[i] = sorted(groups[i] + groups[j]); group_exprs[i] = And(group_exprs[i], group_exprs[j])
                    del groups[j]; del group_exprs[j]; changed = True; break
            if changed: break
    return groups


def analyze(presence_rows, local_sample_rows):
    presence = {row["sample_id"]: row for row in presence_rows}
    local_status = {row["sample_id"]: row["overall_status"] for row in local_sample_rows}
    partition_selected = defaultdict(list)
    blocked_or_deferred = []
    status_by_sample: dict[str, str] = {}
    for sample_id, row in presence.items():
        constrained = row.get("constraint_status") != "unconstrained"
        status = canonical_selection_status(local_status.get(sample_id), constrained)
        status_by_sample[sample_id] = status
        if selection_is_blocked_or_deferred(status):
            blocked_or_deferred.append(sample_id)
        else:
            partition_selected[(row["source_unit_id"], row["repository_scope"])].append(sample_id)

    views = []
    out_assignments = []
    self_unsat = []
    encode_stats = Counter()
    for key in sorted(partition_selected):
        formulas = {}
        for sample_id in sorted(partition_selected[key]):
            expr, stats = sample_formula(presence[sample_id])
            encode_stats.update(stats)
            if is_sat(expr):
                formulas[sample_id] = expr
            else:
                self_unsat.append(sample_id)
                out_assignments.append({
                    "sample_id": sample_id, "source_unit_id": key[0], "repository_scope": key[1],
                    "selected_view_id": None, "selection_status": "blocked_self_unsat_target_presence",
                })
        for group in partition_sat(sorted(formulas), formulas):
            expr = And(*(formulas[sample_id] for sample_id in group)) if group else S.true
            symbols = sorted({symbol for sample_id in group for symbol in presence[sample_id].get("symbols", [])})
            candidates = sorted({
                symbol for sample_id in group for symbol in entailment_candidate_symbols(presence[sample_id])
            })
            entailed = entailed_defined_states(expr, candidates)
            formula_texts = [presence[sample_id]["target_presence_condition"] for sample_id in group]
            view_id = deterministic_view_id(key[0], key[1], group, formula_texts)
            branch_map = {}
            branch_conflicts = set()
            for sample_id in group:
                for gate_constraint in presence[sample_id].get("gate_constraints", []):
                    gate_id = gate_constraint["gate_id"]
                    branch = gate_constraint["required_branch_index"]
                    if gate_id in branch_map and branch_map[gate_id] != branch:
                        branch_conflicts.add(gate_id)
                    else:
                        branch_map[gate_id] = branch
            views.append({
                "view_id": view_id, "source_unit_id": key[0], "repository_scope": key[1],
                "selected_sample_ids": group, "selected_sample_count": len(group),
                "branch_assignments": [
                    {"gate_id": gate_id, "branch_index": branch, "reason": "target_requirement"}
                    for gate_id, branch in sorted(branch_map.items()) if gate_id not in branch_conflicts
                ],
                "branch_assignment_conflict_gate_ids": sorted(branch_conflicts),
                "macro_constraints": [
                    {"symbol": symbol, "required_state": state, "reason": "entailed_by_target_presence_constraints"}
                    for symbol, state in sorted(entailed.items())
                ],
                "remaining_external_unknown_symbols": sorted(set(symbols) - set(entailed)),
                "is_complete_materialization_environment": False,
                "solver_model_exported": False,
            })
            for sample_id in group:
                out_assignments.append({
                    "sample_id": sample_id, "source_unit_id": key[0], "repository_scope": key[1],
                    "selected_view_id": view_id, "selection_status": status_by_sample[sample_id],
                })

    selected_unsat_set = set(self_unsat)
    for sample_id in sorted(blocked_or_deferred):
        row = presence[sample_id]
        if row.get("constraint_status") == "unconstrained":
            stats = {"modeled_terms": 0, "opaque_terms": 0}
            unsat = False
        else:
            expr, stats = sample_formula(row)
            unsat = not is_sat(expr)
        encode_stats.update(stats)
        if unsat and sample_id not in selected_unsat_set:
            self_unsat.append(sample_id)
        out_assignments.append({
            "sample_id": sample_id, "source_unit_id": row["source_unit_id"],
            "repository_scope": row["repository_scope"], "selected_view_id": None,
            "selection_status": status_by_sample[sample_id], "target_presence_self_unsat": unsat,
        })

    views.sort(key=lambda row: (row["source_unit_id"], row["repository_scope"], row["view_id"]))
    out_assignments.sort(key=lambda row: row["sample_id"])
    summary = {
        "schema_version": SCHEMA_VERSION,
        "selector": {"name": SELECTOR_NAME, "version": SELECTOR_VERSION},
        "dataset": "primevul",
        "scope": {
            "label_blind": True,
            "solver": "sympy.satisfiable(use_lra_theory=True)",
            "solver_model_exported": False,
            "repository_prior_selection_effect": False,
            "grouping": "deterministic SAT-refined first-fit plus merge fixpoint; not claimed globally minimum",
            "selection_policy_source": "local_macro_sufficiency_audit_v2",
            "memory_strategy": "lazy SymPy formulas scoped to one source-unit/repository partition",
        },
        "counts": {
            "samples": len(out_assignments), "sat_macro_views": len(views),
            "individually_unsat_target_presence_samples": len(self_unsat),
            "modeled_condition_terms": encode_stats["modeled_terms"],
            "opaque_condition_terms": encode_stats["opaque_terms"],
        },
        "count_invariants": {
            "all_samples_have_one_assignment": len(out_assignments) == len(presence) and len({row["sample_id"] for row in out_assignments}) == len(presence),
            "no_solver_model_export": all(not view["solver_model_exported"] for view in views),
            "all_selected_views_have_samples": all(view["selected_sample_ids"] for view in views),
        },
    }
    failed = [name for name, ok in summary["count_invariants"].items() if not ok]
    if failed:
        raise ValueError(f"SAT selector invariants failed: {failed}")
    return summary, views, out_assignments


class JsonlStreamWriter:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.tmp = path.with_name(path.name + ".tmp")
        self.handle = self.tmp.open("wb")
        self.digest = hashlib.sha256()
        self.count = 0

    def write(self, row: dict[str, Any]) -> None:
        data = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
        self.handle.write(data)
        self.digest.update(data)
        self.count += 1

    def close(self) -> dict[str, Any]:
        self.handle.close()
        self.tmp.replace(self.path)
        return {"rows": self.count, "sha256": self.digest.hexdigest()}


def analyze_streaming(
    presence_rows,
    local_sample_rows,
    output_dir: Path,
    partition_start: int = 1,
    partition_end: int | None = None,
    include_blocked: bool = True,
    require_all: bool = True,
):
    print("SAT_PHASE presence_load_start", file=sys.stderr, flush=True)
    presence: dict[str, dict[str, Any]] = {}
    constrained_presence_rows = 0
    for row in presence_rows:
        sample_id = row["sample_id"]
        if row.get("constraint_status") == "unconstrained":
            presence[sample_id] = {
                "sample_id": sample_id,
                "source_unit_id": row["source_unit_id"],
                "repository_scope": row["repository_scope"],
                "constraint_status": "unconstrained",
                "target_presence_condition": "true",
            }
        else:
            presence[sample_id] = row
            constrained_presence_rows += 1
    print(
        f"SAT_PHASE presence_load_done constrained_rows={constrained_presence_rows} compact_unconstrained_rows={len(presence)-constrained_presence_rows}",
        file=sys.stderr, flush=True,
    )
    local_status = {row["sample_id"]: row["overall_status"] for row in local_sample_rows}
    partition_selected = defaultdict(list)
    blocked_or_deferred = []
    status_by_sample: dict[str, str] = {}
    for sample_id, row in presence.items():
        constrained = row.get("constraint_status") != "unconstrained"
        status = canonical_selection_status(local_status.get(sample_id), constrained)
        status_by_sample[sample_id] = status
        if selection_is_blocked_or_deferred(status):
            blocked_or_deferred.append(sample_id)
        else:
            partition_selected[(row["source_unit_id"], row["repository_scope"])].append(sample_id)

    print(f"SAT_PHASE partition_index_done partitions={len(partition_selected)}", file=sys.stderr, flush=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    view_writer = JsonlStreamWriter(output_dir / "sat_macro_views.jsonl")
    assignment_writer = JsonlStreamWriter(output_dir / "sat_sample_view_assignments.jsonl")
    self_unsat_count = 0
    encode_stats = Counter()

    for partition_no, key in enumerate(sorted(partition_selected), 1):
        if partition_no < partition_start:
            continue
        if partition_end is not None and partition_no > partition_end:
            break
        if partition_no % 100 == 0:
            print(f"SAT_PROGRESS partition={partition_no}", file=sys.stderr, flush=True)
        partition_started = time.perf_counter()
        sids = sorted(partition_selected[key])
        groups: list[dict[str, Any]] = []
        signature_members: dict[str, list[str]] = defaultdict(list)
        for sample_id in sids:
            row = presence[sample_id]
            if row.get("constraint_status") == "unconstrained":
                signature = "__UNCONSTRAINED__"
            else:
                signature = json.dumps(
                    {"gate_constraints": row.get("gate_constraints", []), "symbols": row.get("symbols", [])},
                    sort_keys=True, separators=(",", ":"),
                )
            signature_members[signature].append(sample_id)

        grouping_started = time.perf_counter()
        solver_calls = 0
        for signature in sorted(signature_members):
            members = sorted(signature_members[signature])
            representative = members[0]
            if signature == "__UNCONSTRAINED__":
                expr, stats = S.true, {"modeled_terms": 0, "opaque_terms": 0}
                signature_sat = True
            else:
                expr, stats = sample_formula(presence[representative])
                solver_calls += 1
                signature_sat = is_sat(expr)
            encode_stats.update({
                "modeled_terms": stats["modeled_terms"] * len(members),
                "opaque_terms": stats["opaque_terms"] * len(members),
            })
            if not signature_sat:
                self_unsat_count += len(members)
                for sample_id in members:
                    assignment_writer.write({
                        "sample_id": sample_id, "source_unit_id": key[0], "repository_scope": key[1],
                        "selected_view_id": None, "selection_status": "blocked_self_unsat_target_presence",
                    })
                continue
            placed = False
            for group in groups:
                candidate = And(*(group["exprs"] + [expr]))
                solver_calls += 1
                if is_sat(candidate):
                    group["exprs"].append(expr)
                    group["sample_ids"].extend(members)
                    placed = True
                    break
            if not placed:
                groups.append({"exprs": [expr], "sample_ids": list(members)})

        changed = True
        while changed:
            changed = False
            for left in range(len(groups)):
                for right in range(left + 1, len(groups)):
                    candidate = And(*(groups[left]["exprs"] + groups[right]["exprs"]))
                    solver_calls += 1
                    if is_sat(candidate):
                        groups[left]["exprs"].extend(groups[right]["exprs"])
                        groups[left]["sample_ids"] = sorted(groups[left]["sample_ids"] + groups[right]["sample_ids"])
                        del groups[right]
                        changed = True
                        break
                if changed:
                    break

        grouping_done = time.perf_counter()
        entailment_seconds = 0.0
        output_started = time.perf_counter()
        for group_record in groups:
            group = sorted(group_record["sample_ids"])
            expr = And(*group_record["exprs"]) if len(group_record["exprs"]) > 1 else group_record["exprs"][0]
            symbols = sorted({symbol for sample_id in group for symbol in presence[sample_id].get("symbols", [])})
            entailment_candidates = sorted({
                symbol for sample_id in group for symbol in entailment_candidate_symbols(presence[sample_id])
            })
            entail_started = time.perf_counter()
            entailed = entailed_defined_states(expr, entailment_candidates)
            entailment_seconds += time.perf_counter() - entail_started
            formula_texts = [presence[sample_id]["target_presence_condition"] for sample_id in group]
            view_id = deterministic_view_id(key[0], key[1], group, formula_texts)
            branch_map = {}
            branch_conflicts = set()
            for sample_id in group:
                for gate_constraint in presence[sample_id].get("gate_constraints", []):
                    gate_id = gate_constraint["gate_id"]
                    branch = gate_constraint["required_branch_index"]
                    if gate_id in branch_map and branch_map[gate_id] != branch:
                        branch_conflicts.add(gate_id)
                    else:
                        branch_map[gate_id] = branch
            view_writer.write({
                "view_id": view_id, "source_unit_id": key[0], "repository_scope": key[1],
                "selected_sample_ids": group, "selected_sample_count": len(group),
                "branch_assignments": [
                    {"gate_id": gate_id, "branch_index": branch, "reason": "target_requirement"}
                    for gate_id, branch in sorted(branch_map.items()) if gate_id not in branch_conflicts
                ],
                "branch_assignment_conflict_gate_ids": sorted(branch_conflicts),
                "macro_constraints": [
                    {"symbol": symbol, "required_state": state, "reason": "entailed_by_target_presence_constraints"}
                    for symbol, state in sorted(entailed.items())
                ],
                "remaining_external_unknown_symbols": sorted(set(symbols) - set(entailed)),
                "is_complete_materialization_environment": False,
                "solver_model_exported": False,
            })
            for sample_id in group:
                assignment_writer.write({
                    "sample_id": sample_id, "source_unit_id": key[0], "repository_scope": key[1],
                    "selected_view_id": view_id, "selection_status": status_by_sample[sample_id],
                })
        output_done = time.perf_counter()
        elapsed = output_done - partition_started
        if elapsed > 1.0:
            print(
                f"SAT_SLOW partition={partition_no} elapsed={elapsed:.3f}s grouping={grouping_done-grouping_started:.3f}s "
                f"output={output_done-output_started:.3f}s entail={entailment_seconds:.3f}s solver_calls={solver_calls} "
                f"samples={len(sids)} signatures={len(signature_members)} groups={len(groups)} key={key!r}",
                file=sys.stderr, flush=True,
            )
        del groups
        if partition_no % 1000 == 0:
            view_writer.handle.flush()
            assignment_writer.handle.flush()
            print(f"SAT_PHASE partition={partition_no}", file=sys.stderr, flush=True)

    for sample_id in (sorted(blocked_or_deferred) if include_blocked else []):
        row = presence[sample_id]
        if row.get("constraint_status") == "unconstrained":
            expr, stats = S.true, {"modeled_terms": 0, "opaque_terms": 0}
        else:
            expr, stats = sample_formula(row)
        encode_stats.update(stats)
        unsat = not is_sat(expr)
        if unsat:
            self_unsat_count += 1
        assignment_writer.write({
            "sample_id": sample_id, "source_unit_id": row["source_unit_id"],
            "repository_scope": row["repository_scope"], "selected_view_id": None,
            "selection_status": status_by_sample[sample_id], "target_presence_self_unsat": unsat,
        })

    artifacts = {
        "sat_macro_views.jsonl": view_writer.close(),
        "sat_sample_view_assignments.jsonl": assignment_writer.close(),
    }
    summary = {
        "schema_version": SCHEMA_VERSION,
        "selector": {"name": SELECTOR_NAME, "version": SELECTOR_VERSION},
        "dataset": "primevul",
        "scope": {
            "label_blind": True,
            "solver": "sympy.satisfiable(use_lra_theory=True)",
            "solver_model_exported": False,
            "repository_prior_selection_effect": False,
            "grouping": "deterministic SAT-refined first-fit plus merge fixpoint; not claimed globally minimum",
            "selection_policy_source": "local_macro_sufficiency_audit_v2",
            "memory_strategy": "partition-scoped SymPy formulas plus streaming JSONL outputs",
            "partition_range": {"start": partition_start, "end": partition_end, "include_blocked": include_blocked, "require_all": require_all},
        },
        "counts": {
            "samples": artifacts["sat_sample_view_assignments.jsonl"]["rows"],
            "sat_macro_views": artifacts["sat_macro_views.jsonl"]["rows"],
            "individually_unsat_target_presence_samples": self_unsat_count,
            "modeled_condition_terms": encode_stats["modeled_terms"],
            "opaque_condition_terms": encode_stats["opaque_terms"],
        },
        "count_invariants": {
            "all_samples_have_one_assignment": (artifacts["sat_sample_view_assignments.jsonl"]["rows"] == len(presence)) if require_all else True,
            "output_views_streamed": True,
            "solver_models_not_exported_by_schema": True,
        },
        "artifacts": artifacts,
    }
    failed = [name for name, ok in summary["count_invariants"].items() if not ok]
    if failed:
        raise ValueError(f"SAT streaming selector invariants failed: {failed}")
    return summary

def validate_inputs(args):
    presence_summary = json.loads(args.presence_summary.read_text())
    local_summary = json.loads(args.local_summary.read_text())
    if presence_summary.get("audit") != {"name": "target_presence_condition_audit", "version": 1}:
        raise ValueError("requires target presence audit v1")
    if local_summary.get("audit") != {"name": "local_macro_sufficiency_audit", "version": 2} or local_summary.get("schema_version") != 4:
        raise ValueError("requires local macro sufficiency audit v2 schema 4")
    if sha256_file(args.presence_conditions) != presence_summary["artifacts"]["sample_presence_conditions.jsonl"]["sha256"]:
        raise ValueError("presence conditions SHA mismatch")
    if sha256_file(args.sample_sufficiency) != local_summary["artifacts"]["sample_sufficiency.jsonl"]["sha256"]:
        raise ValueError("sample sufficiency SHA mismatch")
    if sha256_file(args.local_summary) != presence_summary["inputs"]["local_sufficiency_summary_sha256"]:
        raise ValueError("local sufficiency summary SHA does not match target presence input")
    return presence_summary, local_summary


def build(args):
    validate_inputs(args)
    summary = analyze_streaming(
        iter_jsonl(args.presence_conditions),
        iter_jsonl(args.sample_sufficiency),
        args.output_dir,
        partition_start=args.partition_start,
        partition_end=args.partition_end,
        include_blocked=not args.exclude_blocked,
        require_all=not args.allow_partial,
    )
    summary["inputs"] = {
        "presence_summary_sha256": sha256_file(args.presence_summary),
        "presence_conditions_sha256": sha256_file(args.presence_conditions),
        "local_sufficiency_summary_sha256": sha256_file(args.local_summary),
        "sample_sufficiency_sha256": sha256_file(args.sample_sufficiency),
    }
    (args.output_dir / "summary.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")
    return summary


def parse_args():
    parser = argparse.ArgumentParser(description="Select canonical SAT-compatible macro views from target presence conditions")
    parser.add_argument("--presence-conditions", type=Path, required=True)
    parser.add_argument("--presence-summary", type=Path, required=True)
    parser.add_argument("--sample-sufficiency", type=Path, required=True)
    parser.add_argument("--local-summary", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--partition-start", type=int, default=1)
    parser.add_argument("--partition-end", type=int)
    parser.add_argument("--exclude-blocked", action="store_true")
    parser.add_argument("--allow-partial", action="store_true")
    args = parser.parse_args()
    if args.partition_start < 1:
        parser.error("--partition-start must be >= 1")
    if args.partition_end is not None and args.partition_end < args.partition_start:
        parser.error("--partition-end must be >= --partition-start")
    return args


def main():
    summary = build(parse_args())
    print(json.dumps({**summary["counts"], "status": "PASS"}, sort_keys=True))


if __name__=='__main__':
    main()
