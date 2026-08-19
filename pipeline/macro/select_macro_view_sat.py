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

SELECTOR_NAME = "macro_view_sat_selector"
SELECTOR_VERSION = 1
SCHEMA_VERSION = 1


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{n}: invalid JSON") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{n}: expected object")
            yield row


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> tuple[int, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    h = hashlib.sha256(); count = 0
    with tmp.open("wb") as f:
        for row in rows:
            data = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
            f.write(data); h.update(data); count += 1
    tmp.replace(path)
    return count, h.hexdigest()


def dvar(name: str):
    return Eq(Symbol("D__" + name, real=True), 1)


def vvar(name: str):
    return Symbol("V__" + name, real=True)


TOKEN_RE = re.compile(
    r"\s*(defined|0[xX][0-9A-Fa-f]+|[0-9]+|[A-Za-z_]\w*|&&|\|\||<=|>=|==|!=|[()!<>+\-*/])"
)


class ParseError(ValueError):
    pass


@dataclass
class Parser:
    text: str

    def __post_init__(self):
        self.tokens = TOKEN_RE.findall(self.text)
        compact = re.sub(r"\s+", "", self.text)
        if "".join(self.tokens) != compact:
            raise ParseError(f"unsupported token in expression: {self.text}")
        self.i = 0

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def take(self, expected=None):
        tok = self.peek()
        if tok is None or (expected is not None and tok != expected):
            raise ParseError(f"expected {expected!r}, got {tok!r} in {self.text!r}")
        self.i += 1
        return tok

    def parse(self):
        out = self.parse_or()
        if self.peek() is not None:
            raise ParseError(f"trailing token {self.peek()!r} in {self.text!r}")
        return out

    def parse_or(self):
        left = self.parse_and()
        while self.peek() == "||":
            self.take(); left = Or(left, self.parse_and())
        return left

    def parse_and(self):
        left = self.parse_not()
        while self.peek() == "&&":
            self.take(); left = And(left, self.parse_not())
        return left

    def parse_not(self):
        if self.peek() == "!":
            self.take(); return Not(self.parse_not())
        return self.parse_comparison_as_bool()

    def parse_comparison_as_bool(self):
        left = self.parse_add()
        op = self.peek()
        if op in {"<", "<=", ">", ">=", "==", "!="}:
            self.take(); right = self.parse_add()
            return {"<": Lt, "<=": Le, ">": Gt, ">=": Ge, "==": Eq, "!=": Ne}[op](left, right)
        if getattr(left, "is_Relational", False) or isinstance(left, (BooleanFunction, BooleanAtom)):
            return left
        return Ne(left, 0)

    def parse_add(self):
        left = self.parse_mul()
        while self.peek() in {"+", "-"}:
            op = self.take(); right = self.parse_mul(); left = left + right if op == "+" else left - right
        return left

    def parse_mul(self):
        left = self.parse_unary_num()
        while self.peek() in {"*", "/"}:
            op = self.take(); right = self.parse_unary_num()
            if op == "*":
                if not (left.is_number or right.is_number):
                    raise ParseError("nonlinear multiplication")
                left = left * right
            else:
                if not right.is_number or right == 0:
                    raise ParseError("nonconstant/zero division")
                left = left / right
        return left

    def parse_unary_num(self):
        if self.peek() == "+":
            self.take(); return self.parse_unary_num()
        if self.peek() == "-":
            self.take(); return -self.parse_unary_num()
        return self.parse_atom()

    def parse_atom(self):
        tok = self.peek()
        if tok == "(":
            self.take(); out = self.parse_or(); self.take(")"); return out
        if tok == "defined":
            self.take()
            if self.peek() == "(":
                self.take(); name = self.take(); self.take(")")
            else:
                name = self.take()
            if not re.fullmatch(r"[A-Za-z_]\w*", name or ""):
                raise ParseError("invalid defined operand")
            return dvar(name)
        if tok is None:
            raise ParseError("unexpected end")
        self.take()
        if re.fullmatch(r"0[xX][0-9A-Fa-f]+", tok):
            return int(tok, 16)
        if tok.isdigit():
            return int(tok)
        if re.fullmatch(r"[A-Za-z_]\w*", tok):
            if self.peek() == "(":
                raise ParseError("helper-like call")
            return vvar(tok)
        raise ParseError(f"unsupported atom {tok!r}")


def opaque_atom(gate_id: int, branch_index: int, condition: str):
    digest = hashlib.sha256(condition.encode()).hexdigest()[:12]
    return Eq(Symbol(f"OPAQUE__g{gate_id}__b{branch_index}__{digest}", real=True), 1)


def encode_condition(term: dict[str, Any], gate_id: int):
    features = term.get("condition_features", {})
    if term.get("condition_class") == "helper_like_call" or features.get("has_arithmetic_or_bitwise"):
        return opaque_atom(gate_id, term["branch_index"], term["condition"]), "opaque"
    try:
        return Parser(term["condition"]).parse(), "modeled"
    except (ParseError, TypeError, ValueError):
        return opaque_atom(gate_id, term["branch_index"], term["condition"]), "opaque"


def numeric_value(value_raw: Any):
    if value_raw is None:
        return None
    text = str(value_raw).strip()
    if re.fullmatch(r"[-+]?\d+", text):
        return int(text)
    if re.fullmatch(r"0[xX][0-9A-Fa-f]+", text):
        return int(text, 16)
    return None


def local_source_constraints(term: dict[str, Any], include_numeric: bool = True):
    out = []
    for row in term.get("symbol_resolutions", []):
        if row.get("resolution") != "local_source":
            continue
        symbol = row["symbol"]
        states = [s for s in row.get("states", []) if s.get("kind") in {"defined", "undefined"}]
        kinds = {s["kind"] for s in states}
        if kinds == {"undefined"}:
            out.append(Not(dvar(symbol)))
        elif kinds == {"defined"}:
            out.append(dvar(symbol))
            if include_numeric:
                values = {numeric_value(s.get("value_raw")) for s in states}
                values.discard(None)
                if len(values) == 1:
                    out.append(Eq(vvar(symbol), next(iter(values))))
    return out



def entailment_candidate_symbols(row: dict[str, Any]) -> set[str]:
    """Symbols whose modeled constraints can possibly entail definedness.

    Opaque helper/bitwise conditions deliberately do not constrain the definedness
    of their referenced macro names. Local-source exact states remain candidates.
    """
    candidates: set[str] = set()
    for gate in row.get("gate_constraints", []):
        for term in gate.get("terms", []):
            _expr, mode = encode_condition(term, gate["gate_id"])
            if mode == "modeled":
                candidates.update(term.get("symbols", []))
            for resolution in term.get("symbol_resolutions", []):
                if resolution.get("resolution") == "local_source":
                    candidates.add(resolution["symbol"])
    return candidates

def sample_formula(row: dict[str, Any]):
    parts = []
    modeled = opaque = 0
    numeric_symbols: set[str] = set()
    for gate in row.get("gate_constraints", []):
        for term in gate.get("terms", []):
            expr, mode = encode_condition(term, gate["gate_id"])
            modeled += mode == "modeled"; opaque += mode == "opaque"
            parts.append(expr if term["required_truth"] else Not(expr))
            uses_numeric_value = bool(
                mode == "modeled"
                and any(getattr(symbol, "name", "").startswith("V__") for symbol in expr.free_symbols)
            )
            if uses_numeric_value:
                numeric_symbols.update(term.get("symbols", []))
            parts.extend(local_source_constraints(term, include_numeric=uses_numeric_value))
    for symbol in numeric_symbols:
        parts.append(Or(dvar(symbol), Eq(vvar(symbol), 0)))  # undefined => numeric value 0
    return (And(*parts) if parts else S.true), {"modeled_terms": modeled, "opaque_terms": opaque}


def lra_compatible(expr):
    # SymPy 1.14 LRA rejects Unequality/Ne predicates. Rewrite x != y as x < y || x > y.
    return expr.replace(
        lambda e: isinstance(e, Unequality),
        lambda e: Or(Lt(e.lhs, e.rhs), Gt(e.lhs, e.rhs)),
    )


def has_numeric_value_symbol(expr) -> bool:
    return any(getattr(symbol, "name", "").startswith("V__") for symbol in expr.free_symbols)


def booleanize_definedness(expr):
    """Map definedness/opaque relational atoms back to propositional atoms.

    This avoids sending purely Boolean CPP formulas through SymPy's LRA theory,
    which is dramatically slower on large disjunctions of defined(...) literals.
    """
    if expr in (S.true, S.false):
        return expr
    if isinstance(expr, Eq):
        left, right = expr.args
        for symbol, value in ((left, right), (right, left)):
            name = getattr(symbol, "name", "")
            if name.startswith(("D__", "OPAQUE__")) and value == 1:
                return Symbol("B__" + name, boolean=True)
    if isinstance(expr, BooleanFunction):
        return expr.func(*(booleanize_definedness(arg) for arg in expr.args))
    # A pure definedness formula should not contain other relational predicates.
    # If it does, keep the conservative LRA path instead of weakening semantics.
    raise ValueError(f"non-Boolean predicate in Boolean-only formula: {expr!r}")


def booleanize_zero_tests(expr):
    """Convert definedness and zero/nonzero-only numeric formulas to Boolean SAT.

    This is exact when every V__ symbol is compared only with zero: V != 0 is a
    propositional nonzero atom and V == 0 is its negation. Any other numeric
    relation deliberately falls back to the LRA backend.
    """
    if expr in (S.true, S.false):
        return expr
    if isinstance(expr, Eq) or isinstance(expr, Unequality):
        is_equal = isinstance(expr, Eq)
        left, right = expr.args
        for symbol, value in ((left, right), (right, left)):
            name = getattr(symbol, "name", "")
            if name.startswith(("D__", "OPAQUE__")) and value == 1:
                atom = Symbol("B__" + name, boolean=True)
                return atom if is_equal else Not(atom)
            if name.startswith("V__") and value == 0:
                atom = Symbol("NZ__" + name[3:], boolean=True)
                return Not(atom) if is_equal else atom
        raise ValueError(f"non-zero-test relation: {expr!r}")
    if isinstance(expr, BooleanFunction):
        return expr.func(*(booleanize_zero_tests(arg) for arg in expr.args))
    if isinstance(expr, BooleanAtom):
        return expr
    raise ValueError(f"non-Boolean/non-zero-test predicate: {expr!r}")


def is_sat(expr) -> bool:
    # SymPy's SAT solver allocates many short-lived tracked objects. Letting
    # automatic cyclic GC interrupt DPLL can make later production partitions
    # orders of magnitude slower. Keep GC out of the solve itself and reclaim
    # only the young generation immediately afterward.
    gc_was_enabled = gc.isenabled()
    if gc_was_enabled:
        gc.disable()
    try:
        try:
            return satisfiable(booleanize_zero_tests(expr)) is not False
        except ValueError:
            pass
        if not has_numeric_value_symbol(expr):
            try:
                return satisfiable(booleanize_definedness(expr)) is not False
            except ValueError:
                pass
        return satisfiable(lra_compatible(expr), use_lra_theory=True) is not False
    finally:
        if gc_was_enabled:
            gc.enable()
            gc.collect(0)


def entailed_defined_state(expr, symbol: str) -> str | None:
    can_defined = is_sat(And(expr, dvar(symbol)))
    can_undefined = is_sat(And(expr, Not(dvar(symbol))))
    if can_defined and not can_undefined:
        return "defined"
    if can_undefined and not can_defined:
        return "undefined"
    return None


def entailed_defined_states(expr, symbols: list[str]) -> dict[str, str]:
    """Return only definedness states entailed by expr.

    Pure-Boolean formulas use one witness model and then test only the opposite
    polarity for each candidate. Numeric/LRA formulas keep the conservative
    two-query path because SymPy's LRA model representation is not a macro env.
    """
    if not symbols:
        return {}
    if has_numeric_value_symbol(expr):
        return {
            symbol: state for symbol in symbols
            if (state := entailed_defined_state(expr, symbol)) is not None
        }
    try:
        boolean_expr = booleanize_definedness(expr)
    except ValueError:
        return {
            symbol: state for symbol in symbols
            if (state := entailed_defined_state(expr, symbol)) is not None
        }
    model = satisfiable(boolean_expr)
    if model is False:
        return {}
    entailed: dict[str, str] = {}
    for symbol in symbols:
        atom = Symbol("B__D__" + symbol, boolean=True)
        model_value = model.get(atom)
        if model_value is True:
            if satisfiable(And(boolean_expr, Not(atom))) is False:
                entailed[symbol] = "defined"
        elif model_value is False:
            if satisfiable(And(boolean_expr, atom)) is False:
                entailed[symbol] = "undefined"
    return entailed


def deterministic_view_id(source_unit_id: str, repository_scope: str, sample_ids: list[str], formula_texts: list[str]):
    payload = json.dumps({
        "source_unit_id": source_unit_id,
        "repository_scope": repository_scope,
        "sample_ids": sorted(sample_ids),
        "formula_texts": sorted(formula_texts),
    }, sort_keys=True, separators=(",", ":")).encode()
    return "satview_" + hashlib.sha256(payload).hexdigest()[:20]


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


def analyze(presence_rows, baseline_assignments):
    presence = {r["sample_id"]: r for r in presence_rows}
    assignment_by_sample = {r["sample_id"]: r for r in baseline_assignments}
    print("SAT_PHASE assignments_load_done", file=sys.stderr, flush=True)
    if set(presence) != set(assignment_by_sample):
        raise ValueError("presence/baseline sample sets differ")

    partition_selected = defaultdict(list)
    blocked_or_deferred = []
    for sid, a in assignment_by_sample.items():
        if a.get("selected_view_id") is None:
            blocked_or_deferred.append(sid)
        else:
            row = presence[sid]
            partition_selected[(row["source_unit_id"], row["repository_scope"])].append(sid)

    views = []
    out_assignments = []
    divergences = []
    split_count = merge_count = 0
    self_unsat = []
    encode_stats = Counter()

    # Keep SymPy expression graphs only for one source-unit/repository partition at a time.
    # This makes production memory proportional to the largest partition rather than the corpus.
    print("SAT_PHASE solve_start", file=sys.stderr, flush=True)
    for partition_no, key in enumerate(sorted(partition_selected), 1):
        if partition_no % 1000 == 0:
            print(f"SAT_PHASE partition={partition_no}", file=sys.stderr, flush=True)
        sids = sorted(partition_selected[key])
        formulas = {}
        for sid in sids:
            expr, stats = sample_formula(presence[sid])
            encode_stats.update(stats)
            if is_sat(expr):
                formulas[sid] = expr
            else:
                self_unsat.append(sid)
                a = assignment_by_sample[sid]
                divergences.append({"type": "selection_change_to_unsat", "sample_id": sid, "baseline_view_id": a.get("selected_view_id")})
                out_assignments.append({
                    "sample_id": sid, "source_unit_id": key[0], "repository_scope": key[1],
                    "selected_view_id": None, "selection_status": "blocked_self_unsat_target_presence",
                    "baseline_view_id": a.get("selected_view_id"),
                })

        satisfiable_sids = sorted(formulas)
        groups = partition_sat(satisfiable_sids, formulas)
        baseline_ids = {assignment_by_sample[s]["selected_view_id"] for s in satisfiable_sids}
        sat_group_by_sample = {s: i for i, g in enumerate(groups) for s in g}
        for bid in sorted(baseline_ids):
            members = [s for s in satisfiable_sids if assignment_by_sample[s]["selected_view_id"] == bid]
            sat_groups = {sat_group_by_sample[s] for s in members}
            if len(sat_groups) > 1:
                split_count += 1
                divergences.append({"type": "baseline_view_split_by_sat", "baseline_view_id": bid, "sample_ids": members, "sat_group_count": len(sat_groups)})

        for g in groups:
            bids = sorted({assignment_by_sample[s]["selected_view_id"] for s in g})
            if len(bids) > 1:
                merge_count += 1
                divergences.append({"type": "baseline_views_merged_by_sat", "baseline_view_ids": bids, "sample_ids": g})
            expr = And(*(formulas[s] for s in g)) if g else S.true
            symbols = sorted({sym for sid in g for sym in presence[sid].get("symbols", [])})
            entailment_candidates = sorted({
                sym for sid in g for sym in entailment_candidate_symbols(presence[sid])
            })
            entailed = {sym: st for sym in entailment_candidates if (st := entailed_defined_state(expr, sym)) is not None}
            formula_texts = [presence[s]["target_presence_condition"] for s in g]
            vid = deterministic_view_id(key[0], key[1], g, formula_texts)
            branch_map = {}
            branch_conflicts = set()
            for sid in g:
                for gate_constraint in presence[sid].get("gate_constraints", []):
                    gid, branch = gate_constraint["gate_id"], gate_constraint["required_branch_index"]
                    if gid in branch_map and branch_map[gid] != branch:
                        branch_conflicts.add(gid)
                    else:
                        branch_map[gid] = branch
            views.append({
                "view_id": vid, "source_unit_id": key[0], "repository_scope": key[1],
                "selected_sample_ids": g, "selected_sample_count": len(g),
                "branch_assignments": [
                    {"gate_id": gid, "branch_index": branch, "reason": "target_requirement"}
                    for gid, branch in sorted(branch_map.items()) if gid not in branch_conflicts
                ],
                "branch_assignment_conflict_gate_ids": sorted(branch_conflicts),
                "macro_constraints": [
                    {"symbol": sym, "required_state": state, "reason": "entailed_by_target_presence_constraints"}
                    for sym, state in sorted(entailed.items())
                ],
                "remaining_external_unknown_symbols": sorted(set(symbols) - set(entailed)),
                "is_complete_materialization_environment": False,
                "solver_model_exported": False,
            })
            for sid in g:
                out_assignments.append({
                    "sample_id": sid, "source_unit_id": key[0], "repository_scope": key[1],
                    "selected_view_id": vid, "selection_status": "selected_sat_compatible",
                    "baseline_view_id": assignment_by_sample[sid]["selected_view_id"],
                })

    # Preserve v1 blocked/deferred decisions. Check their presence constraints one at a time so
    # individually-UNSAT accounting still covers the whole corpus without retaining formulas.
    selected_unsat_set = set(self_unsat)
    for sid in sorted(blocked_or_deferred):
        if presence[sid].get("constraint_status") == "unconstrained":
            stats = {"modeled_terms": 0, "opaque_terms": 0}
            unsat = False
        else:
            expr, stats = sample_formula(presence[sid])
            unsat = not is_sat(expr)
        encode_stats.update(stats)
        if unsat and sid not in selected_unsat_set:
            self_unsat.append(sid)
            divergences.append({"type": "already_blocked_or_deferred_and_self_unsat", "sample_id": sid, "baseline_selection_status": assignment_by_sample[sid]["selection_status"]})
        a = assignment_by_sample[sid]
        out_assignments.append({
            "sample_id": sid, "source_unit_id": presence[sid]["source_unit_id"],
            "repository_scope": presence[sid]["repository_scope"], "selected_view_id": None,
            "selection_status": a["selection_status"], "baseline_view_id": None,
            "target_presence_self_unsat": unsat,
        })

    views.sort(key=lambda r: (r["source_unit_id"], r["repository_scope"], r["view_id"]))
    out_assignments.sort(key=lambda r: r["sample_id"])
    divergences.sort(key=lambda r: json.dumps(r, sort_keys=True))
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
            "memory_strategy": "lazy SymPy formulas scoped to one source-unit/repository partition",
        },
        "counts": {
            "samples": len(out_assignments), "sat_macro_views": len(views),
            "individually_unsat_target_presence_samples": len(self_unsat),
            "baseline_view_split_by_sat": split_count, "baseline_views_merged_by_sat": merge_count,
            "modeled_condition_terms": encode_stats["modeled_terms"], "opaque_condition_terms": encode_stats["opaque_terms"],
            "divergences": len(divergences),
        },
        "count_invariants": {
            "all_samples_have_one_assignment": len(out_assignments) == len(presence) and len({r["sample_id"] for r in out_assignments}) == len(presence),
            "no_solver_model_export": all(not v["solver_model_exported"] for v in views),
            "all_selected_views_have_samples": all(v["selected_sample_ids"] for v in views),
        },
    }
    failed = [k for k, v in summary["count_invariants"].items() if not v]
    if failed:
        raise ValueError(f"SAT selector invariants failed: {failed}")
    return summary, views, out_assignments, divergences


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


def analyze_streaming(presence_rows, baseline_assignments, output_dir: Path, partition_start: int = 1, partition_end: int | None = None, include_blocked: bool = True, require_all: bool = True):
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
    assignment_by_sample = {
        r["sample_id"]: {
            "selected_view_id": r.get("selected_view_id"),
            "selection_status": r["selection_status"],
        }
        for r in baseline_assignments
    }
    if set(presence) != set(assignment_by_sample):
        raise ValueError("presence/baseline sample sets differ")

    partition_selected = defaultdict(list)
    blocked_or_deferred = []
    for sid, a in assignment_by_sample.items():
        if a["selected_view_id"] is None:
            blocked_or_deferred.append(sid)
        else:
            row = presence[sid]
            partition_selected[(row["source_unit_id"], row["repository_scope"])].append(sid)

    print(f"SAT_PHASE partition_index_done partitions={len(partition_selected)}", file=sys.stderr, flush=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    view_writer = JsonlStreamWriter(output_dir / "sat_macro_views.jsonl")
    assignment_writer = JsonlStreamWriter(output_dir / "sat_sample_view_assignments.jsonl")
    divergence_writer = JsonlStreamWriter(output_dir / "v1_sat_divergences.jsonl")

    split_count = merge_count = self_unsat_count = 0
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

        # Samples in one source-unit/repository partition often share identical
        # target constraints. Compile and solve each full solver-relevant signature once,
        # then attach all equivalent samples to the resulting SAT group.
        signature_members: dict[str, list[str]] = defaultdict(list)
        for sid in sids:
            row = presence[sid]
            if row.get("constraint_status") == "unconstrained":
                signature = "__UNCONSTRAINED__"
            else:
                signature = json.dumps(
                    {
                        "gate_constraints": row.get("gate_constraints", []),
                        "symbols": row.get("symbols", []),
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
            signature_members[signature].append(sid)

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
                for sid in members:
                    a = assignment_by_sample[sid]
                    divergence_writer.write({
                        "type": "selection_change_to_unsat", "sample_id": sid,
                        "baseline_view_id": a["selected_view_id"],
                    })
                    assignment_writer.write({
                        "sample_id": sid, "source_unit_id": key[0], "repository_scope": key[1],
                        "selected_view_id": None, "selection_status": "blocked_self_unsat_target_presence",
                        "baseline_view_id": a["selected_view_id"],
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
            for i in range(len(groups)):
                for j in range(i + 1, len(groups)):
                    candidate = And(*(groups[i]["exprs"] + groups[j]["exprs"]))
                    solver_calls += 1
                    if is_sat(candidate):
                        groups[i]["exprs"].extend(groups[j]["exprs"])
                        groups[i]["sample_ids"] = sorted(groups[i]["sample_ids"] + groups[j]["sample_ids"])
                        del groups[j]
                        changed = True
                        break
                if changed:
                    break

        sat_group_by_sample = {
            sample: i for i, group in enumerate(groups) for sample in group["sample_ids"]
        }
        baseline_ids = {
            assignment_by_sample[s]["selected_view_id"] for group in groups for s in group["sample_ids"]
        }
        for bid in sorted(baseline_ids):
            members = sorted(
                s for group in groups for s in group["sample_ids"]
                if assignment_by_sample[s]["selected_view_id"] == bid
            )
            sat_groups = {sat_group_by_sample[s] for s in members}
            if len(sat_groups) > 1:
                split_count += 1
                divergence_writer.write({
                    "type": "baseline_view_split_by_sat", "baseline_view_id": bid,
                    "sample_ids": members, "sat_group_count": len(sat_groups),
                })

        grouping_done = time.perf_counter()
        entailment_seconds = 0.0
        output_started = time.perf_counter()
        for group_record in groups:
            group = sorted(group_record["sample_ids"])
            expr = And(*group_record["exprs"]) if len(group_record["exprs"]) > 1 else group_record["exprs"][0]
            bids = sorted({assignment_by_sample[s]["selected_view_id"] for s in group})
            if len(bids) > 1:
                merge_count += 1
                divergence_writer.write({
                    "type": "baseline_views_merged_by_sat", "baseline_view_ids": bids,
                    "sample_ids": group,
                })
            symbols = sorted({sym for sid in group for sym in presence[sid].get("symbols", [])})
            entailment_candidates = sorted({
                sym for sid in group for sym in entailment_candidate_symbols(presence[sid])
            })
            entail_started = time.perf_counter()
            entailed = entailed_defined_states(expr, entailment_candidates)
            entailment_seconds += time.perf_counter() - entail_started
            formula_texts = [presence[s]["target_presence_condition"] for s in group]
            vid = deterministic_view_id(key[0], key[1], group, formula_texts)
            branch_map = {}
            branch_conflicts = set()
            for sid in group:
                for gate_constraint in presence[sid].get("gate_constraints", []):
                    gid, branch = gate_constraint["gate_id"], gate_constraint["required_branch_index"]
                    if gid in branch_map and branch_map[gid] != branch:
                        branch_conflicts.add(gid)
                    else:
                        branch_map[gid] = branch
            view_writer.write({
                "view_id": vid, "source_unit_id": key[0], "repository_scope": key[1],
                "selected_sample_ids": group, "selected_sample_count": len(group),
                "branch_assignments": [
                    {"gate_id": gid, "branch_index": branch, "reason": "target_requirement"}
                    for gid, branch in sorted(branch_map.items()) if gid not in branch_conflicts
                ],
                "branch_assignment_conflict_gate_ids": sorted(branch_conflicts),
                "macro_constraints": [
                    {"symbol": sym, "required_state": state, "reason": "entailed_by_target_presence_constraints"}
                    for sym, state in sorted(entailed.items())
                ],
                "remaining_external_unknown_symbols": sorted(set(symbols) - set(entailed)),
                "is_complete_materialization_environment": False,
                "solver_model_exported": False,
            })
            for sid in group:
                assignment_writer.write({
                    "sample_id": sid, "source_unit_id": key[0], "repository_scope": key[1],
                    "selected_view_id": vid, "selection_status": "selected_sat_compatible",
                    "baseline_view_id": assignment_by_sample[sid]["selected_view_id"],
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
            divergence_writer.handle.flush()
            print(
                f"SAT_PHASE partition={partition_no}",
                file=sys.stderr, flush=True,
            )

    for sid in (sorted(blocked_or_deferred) if include_blocked else []):
        expr, stats = sample_formula(presence[sid])
        encode_stats.update(stats)
        unsat = not is_sat(expr)
        if unsat:
            self_unsat_count += 1
            divergence_writer.write({
                "type": "already_blocked_or_deferred_and_self_unsat", "sample_id": sid,
                "baseline_selection_status": assignment_by_sample[sid]["selection_status"],
            })
        assignment_writer.write({
            "sample_id": sid, "source_unit_id": presence[sid]["source_unit_id"],
            "repository_scope": presence[sid]["repository_scope"], "selected_view_id": None,
            "selection_status": assignment_by_sample[sid]["selection_status"], "baseline_view_id": None,
            "target_presence_self_unsat": unsat,
        })
    artifacts = {
        "sat_macro_views.jsonl": view_writer.close(),
        "sat_sample_view_assignments.jsonl": assignment_writer.close(),
        "v1_sat_divergences.jsonl": divergence_writer.close(),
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
            "memory_strategy": "partition-scoped SymPy formulas plus streaming JSONL outputs",
            "partition_range": {"start": partition_start, "end": partition_end, "include_blocked": include_blocked, "require_all": require_all},
        },
        "counts": {
            "samples": artifacts["sat_sample_view_assignments.jsonl"]["rows"],
            "sat_macro_views": artifacts["sat_macro_views.jsonl"]["rows"],
            "individually_unsat_target_presence_samples": self_unsat_count,
            "baseline_view_split_by_sat": split_count,
            "baseline_views_merged_by_sat": merge_count,
            "modeled_condition_terms": encode_stats["modeled_terms"],
            "opaque_condition_terms": encode_stats["opaque_terms"],
            "divergences": artifacts["v1_sat_divergences.jsonl"]["rows"],
        },
        "count_invariants": {
            "all_samples_have_one_assignment": (artifacts["sat_sample_view_assignments.jsonl"]["rows"] == len(presence)) if require_all else True,
            "output_views_streamed": True,
            "solver_models_not_exported_by_schema": True,
        },
        "artifacts": artifacts,
    }
    failed = [k for k, ok in summary["count_invariants"].items() if not ok]
    if failed:
        raise ValueError(f"SAT streaming selector invariants failed: {failed}")
    return summary

def validate_inputs(args):
    ps=json.loads(args.presence_summary.read_text()); bs=json.loads(args.baseline_summary.read_text())
    if ps.get('audit') != {'name':'target_presence_condition_audit','version':1}: raise ValueError('requires target presence audit v1')
    if bs.get('selector') != {'name':'macro_view_selector','version':1}: raise ValueError('requires baseline selector v1')
    if sha256_file(args.presence_conditions) != ps['artifacts']['sample_presence_conditions.jsonl']['sha256']: raise ValueError('presence conditions SHA mismatch')
    if sha256_file(args.baseline_views) != bs['artifacts']['macro_views.jsonl']['sha256']: raise ValueError('baseline views SHA mismatch')
    if sha256_file(args.baseline_assignments) != bs['artifacts']['sample_view_assignments.jsonl']['sha256']: raise ValueError('baseline assignments SHA mismatch')
    return ps,bs


def build(args):
    validate_inputs(args)
    summary = analyze_streaming(
        iter_jsonl(args.presence_conditions),
        iter_jsonl(args.baseline_assignments),
        args.output_dir,
        partition_start=args.partition_start,
        partition_end=args.partition_end,
        include_blocked=not args.exclude_blocked,
        require_all=not args.allow_partial,
    )
    summary["inputs"] = {
        "presence_summary_sha256": sha256_file(args.presence_summary),
        "baseline_summary_sha256": sha256_file(args.baseline_summary),
        "presence_conditions_sha256": sha256_file(args.presence_conditions),
        "baseline_views_sha256": sha256_file(args.baseline_views),
        "baseline_assignments_sha256": sha256_file(args.baseline_assignments),
    }
    (args.output_dir / "summary.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")
    return summary

def parse_args():
    p=argparse.ArgumentParser(description='SAT-refine macro views from target presence conditions')
    p.add_argument('--presence-conditions',type=Path,required=True); p.add_argument('--presence-summary',type=Path,required=True)
    p.add_argument('--baseline-views',type=Path,required=True); p.add_argument('--baseline-assignments',type=Path,required=True); p.add_argument('--baseline-summary',type=Path,required=True); p.add_argument('--output-dir',type=Path,required=True)
    p.add_argument('--partition-start', type=int, default=1)
    p.add_argument('--partition-end', type=int)
    p.add_argument('--exclude-blocked', action='store_true')
    p.add_argument('--allow-partial', action='store_true')
    args = p.parse_args()
    if args.partition_start < 1:
        p.error('--partition-start must be >= 1')
    if args.partition_end is not None and args.partition_end < args.partition_start:
        p.error('--partition-end must be >= --partition-start')
    return args


def main():
    s=build(parse_args()); print(json.dumps({**s['counts'],'status':'PASS'},sort_keys=True))

if __name__=='__main__': main()
