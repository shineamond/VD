from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Sequence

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

__all__ = [
    "EXTERNAL",
    "ExpressionParser",
    "IDENT_RE",
    "MacroState",
    "UNKNOWN",
    "VALUE_TOKEN_RE",
    "evaluate_condition",
    "operation_state",
    "parse_integer_literal",
    "required_branch_outcome",
    "resolved_macro_state",
    "tokenize_value_expression",
]
