from __future__ import annotations

import hashlib
import re

NORMALIZATION_POLICY = {
    "name": "conservative_source_token_normalization",
    "version": 1,
}

_RAW_PREFIXES = ("u8R\"", "uR\"", "UR\"", "LR\"", "R\"")
_LITERAL_PREFIXES = ("u8", "u", "U", "L", "")
_OPERATORS = tuple(
    sorted(
        {
            "<<=", ">>=", "->*", "...", "++", "--", "->", ".*", "::",
            "==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "+=", "-=",
            "*=", "/=", "%=", "&=", "|=", "^=", "##", "<=>",
        },
        key=len,
        reverse=True,
    )
)
_NUMBER_RE = re.compile(
    r"""
    (?:
        0[xX](?:[0-9A-Fa-f](?:'?[0-9A-Fa-f])*)?
            (?:\.(?:[0-9A-Fa-f](?:'?[0-9A-Fa-f])*)?)?
            (?:[pP][+-]?[0-9](?:'?[0-9])*)?
      | 0[bB][01](?:'?[01])*
      | (?:[0-9](?:'?[0-9])*)?\.[0-9](?:'?[0-9])*
            (?:[eE][+-]?[0-9](?:'?[0-9])*)?
      | [0-9](?:'?[0-9])*(?:\.)?
            (?:[eE][+-]?[0-9](?:'?[0-9])*)?
    )
    [A-Za-z_]*
    """,
    re.X,
)


def _splice_backslash_newline(text: str) -> str:
    # C/C++ translation phase 2. Do this before comment recognition so
    # backslash-continued // comments get their real logical extent.
    return text.replace("\\\r\n", "").replace("\\\n", "")


def _raw_string_end(text: str, index: int) -> int | None:
    if index > 0 and (text[index - 1].isalnum() or text[index - 1] == "_"):
        return None
    for prefix in _RAW_PREFIXES:
        if not text.startswith(prefix, index):
            continue
        delimiter_start = index + len(prefix)
        open_paren = text.find(
            "(", delimiter_start, min(len(text), delimiter_start + 17)
        )
        if open_paren < 0:
            return None
        delimiter = text[delimiter_start:open_paren]
        if any(char in " ()\\\t\r\n" for char in delimiter):
            return None
        marker = ")" + delimiter + '"'
        end = text.find(marker, open_paren + 1)
        return None if end < 0 else end + len(marker)
    return None


def _quoted_literal_end(text: str, index: int) -> int | None:
    if index > 0 and (text[index - 1].isalnum() or text[index - 1] == "_"):
        prefixes = ("",)
    else:
        prefixes = _LITERAL_PREFIXES
    for prefix in prefixes:
        if prefix and not text.startswith(prefix, index):
            continue
        quote_index = index + len(prefix)
        if quote_index >= len(text) or text[quote_index] not in {'"', "'"}:
            continue
        quote = text[quote_index]
        cursor = quote_index + 1
        while cursor < len(text):
            char = text[cursor]
            if char == "\\" and cursor + 1 < len(text):
                cursor += 2
                continue
            cursor += 1
            if char == quote:
                return cursor
            if char == "\n":
                # Invalid/unclosed literal: preserve only the observed prefix
                # as one token rather than guessing across logical lines.
                return cursor - 1
        return len(text)
    return None


def conservative_source_tokens(code: str) -> tuple[str, ...]:
    text = _splice_backslash_newline(code)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    tokens: list[str] = []
    index = 0
    in_block_comment = False
    in_line_comment = False
    at_line_start = True
    preprocessor_line = False

    def logical_newline() -> None:
        nonlocal at_line_start, preprocessor_line
        if preprocessor_line:
            tokens.append("<PP_EOL>")
        at_line_start = True
        preprocessor_line = False

    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""

        if in_line_comment:
            if char == "\n":
                in_line_comment = False
                logical_newline()
            index += 1
            continue

        if in_block_comment:
            if char == "*" and next_char == "/":
                in_block_comment = False
                index += 2
                continue
            if char == "\n":
                logical_newline()
            index += 1
            continue

        if char == "\n":
            logical_newline()
            index += 1
            continue
        if char.isspace():
            index += 1
            continue

        if char == "/" and next_char == "/":
            in_line_comment = True
            index += 2
            continue
        if char == "/" and next_char == "*":
            in_block_comment = True
            index += 2
            continue

        raw_end = _raw_string_end(text, index)
        if raw_end is not None:
            token = text[index:raw_end]
            tokens.append(token)
            at_line_start = False
            index = raw_end
            continue

        literal_end = _quoted_literal_end(text, index)
        if literal_end is not None and literal_end > index:
            token = text[index:literal_end]
            tokens.append(token)
            at_line_start = False
            index = literal_end
            continue

        if char.isalpha() or char == "_":
            end = index + 1
            while end < len(text) and (
                text[end].isalnum() or text[end] == "_"
            ):
                end += 1
            token = text[index:end]
        elif char.isdigit() or (
            char == "." and next_char.isdigit()
        ):
            match = _NUMBER_RE.match(text, index)
            if match is None:
                token = char
                end = index + 1
            else:
                token = match.group(0)
                end = match.end()
        else:
            token = next(
                (
                    operator
                    for operator in _OPERATORS
                    if text.startswith(operator, index)
                ),
                char,
            )
            end = index + len(token)

        if at_line_start and token == "#":
            preprocessor_line = True
        tokens.append(token)
        at_line_start = False
        index = end

    if preprocessor_line:
        tokens.append("<PP_EOL>")
    return tuple(tokens)


def conservative_source_key(code: str) -> tuple[str, int]:
    tokens = conservative_source_tokens(code)
    payload = (
        "conservative_source_token_normalization_v1\n"
        + "\n".join(tokens)
        + "\n"
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest(), len(tokens)
