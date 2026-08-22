from __future__ import annotations

import gc
import hashlib
import os
import re
from dataclasses import dataclass
from typing import Any

os.environ.setdefault("SYMPY_USE_CACHE", "no")

from sympy import And, Eq, Ge, Gt, Le, Lt, Ne, Not, Or, S, Symbol
from sympy.core.relational import Unequality
from sympy.logic.boolalg import BooleanAtom, BooleanFunction
from sympy.logic.inference import satisfiable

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


