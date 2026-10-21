from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from typing import Any

from pipeline.statement_extract.statement_graph_utils import split_physical_source_lines

MODEL_CODE_POLICY = {
    "name": "exact_source_comment_free_statement_code",
    "version": 1,
}

_RAW_STRING_PREFIXES = ("u8R\"", "uR\"", "UR\"", "LR\"", "R\"")


@dataclass(frozen=True)
class ModelCodeContext:
    source_lines: tuple[str, ...]
    line_comments_by_line: dict[int, tuple[str, ...]]


@dataclass(frozen=True)
class ModelCodeResult:
    code: str
    matched_line_comments_removed: int
    source_line_comments_unresolved_in_node_code: int


def _raw_string_end(text: str, index: int) -> int | None:
    if index > 0 and (text[index - 1].isalnum() or text[index - 1] == "_"):
        return None
    for prefix in _RAW_STRING_PREFIXES:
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


def _extract_line_comments_by_line(text: str) -> dict[int, tuple[str, ...]]:
    line_starts = [0]
    for index, char in enumerate(text):
        if char == "\n":
            line_starts.append(index + 1)

    def line_of(index: int) -> int:
        return bisect.bisect_right(line_starts, index)

    comments: dict[int, list[str]] = {}
    index = 0
    state = "code"
    comment_start: int | None = None
    while index < len(text):
        if state == "code":
            raw_end = _raw_string_end(text, index)
            if raw_end is not None:
                index = raw_end
                continue
            char = text[index]
            next_char = text[index + 1] if index + 1 < len(text) else ""
            if char == "/" and next_char == "/":
                comment_start = index
                index += 2
                state = "line"
                continue
            if char == "/" and next_char == "*":
                index += 2
                state = "block"
                continue
            if char == '"':
                index += 1
                state = "string"
                continue
            if char == "'":
                index += 1
                state = "char"
                continue
            index += 1
            continue

        if state == "line":
            if text[index] == "\n":
                assert comment_start is not None
                end = index
                if end > comment_start and text[end - 1] == "\r":
                    end -= 1
                comment = text[comment_start:end]
                # A backslash-newline line comment needs preprocessing semantics,
                # so leave it unresolved rather than guessing its extent.
                if not comment.endswith("\\"):
                    comments.setdefault(line_of(comment_start), []).append(comment)
                index += 1
                state = "code"
                comment_start = None
                continue
            index += 1
            continue

        if state == "block":
            if text.startswith("*/", index):
                index += 2
                state = "code"
            else:
                index += 1
            continue

        quote = '"' if state == "string" else "'"
        char = text[index]
        if char == "\\" and index + 1 < len(text):
            index += 2
            continue
        index += 1
        if char == quote:
            state = "code"

    if state == "line" and comment_start is not None:
        comment = text[comment_start:].rstrip("\r")
        if not comment.endswith("\\"):
            comments.setdefault(line_of(comment_start), []).append(comment)

    return {
        line: tuple(values)
        for line, values in comments.items()
    }


def _direct_single_line_comment(source_line: str) -> str | None:
    index = 0
    state = "code"
    while index < len(source_line):
        if state == "code":
            raw_end = _raw_string_end(source_line, index)
            if raw_end is not None:
                index = raw_end
                continue
            char = source_line[index]
            next_char = (
                source_line[index + 1] if index + 1 < len(source_line) else ""
            )
            if char == "/" and next_char == "/":
                return source_line[index:].rstrip("\r\n")
            if char == "/" and next_char == "*":
                index += 2
                state = "block"
                continue
            if char == '"':
                index += 1
                state = "string"
                continue
            if char == "'":
                index += 1
                state = "char"
                continue
            index += 1
            continue

        if state == "block":
            if source_line.startswith("*/", index):
                index += 2
                state = "code"
            else:
                index += 1
            continue

        quote = '"' if state == "string" else "'"
        char = source_line[index]
        if char == "\\" and index + 1 < len(source_line):
            index += 2
            continue
        index += 1
        if char == quote:
            state = "code"

    return None


def _flexible_comment_pattern(comment: str) -> str:
    parts = re.split(r"(\s+)", comment)
    return "".join(
        r"\s+" if part.isspace() else re.escape(part)
        for part in parts
        if part
    )


def _remove_known_line_comments(
    code: str,
    comments: list[str],
) -> tuple[str, int, int]:
    changed = 0
    unresolved = 0
    result = code
    for comment in sorted(set(comments), key=len, reverse=True):
        if comment in result:
            result = result.replace(comment, " ")
            changed += 1
            continue
        match = re.search(_flexible_comment_pattern(comment), result)
        if match is not None:
            result = result[: match.start()] + " " + result[match.end() :]
            changed += 1
        else:
            unresolved += 1
    return result, changed, unresolved


def _strip_block_comments_safe(text: str) -> str:
    # Do not interpret // here: Joern may flatten physical source lines into
    # one CODE string, so the lexical end of // is not recoverable from CODE
    # alone. Block-comment delimiters remain self-delimiting.
    output: list[str] = []
    index = 0
    state = "code"
    while index < len(text):
        if state == "code":
            raw_end = _raw_string_end(text, index)
            if raw_end is not None:
                output.append(text[index:raw_end])
                index = raw_end
                continue
            char = text[index]
            next_char = text[index + 1] if index + 1 < len(text) else ""
            if char == "/" and next_char == "*":
                output.append(" ")
                index += 2
                state = "block"
                continue
            if char == '"':
                output.append(char)
                index += 1
                state = "string"
                continue
            if char == "'":
                output.append(char)
                index += 1
                state = "char"
                continue
            output.append(char)
            index += 1
            continue

        if state == "block":
            if text.startswith("*/", index):
                index += 2
                state = "code"
                continue
            if text[index] in "\r\n":
                output.append(text[index])
            index += 1
            continue

        quote = '"' if state == "string" else "'"
        char = text[index]
        output.append(char)
        if char == "\\" and index + 1 < len(text):
            output.append(text[index + 1])
            index += 2
            continue
        index += 1
        if char == quote:
            state = "code"

    return "".join(output)


def build_model_code_context(exact_source_text: str) -> ModelCodeContext:
    return ModelCodeContext(
        source_lines=tuple(split_physical_source_lines(exact_source_text)),
        line_comments_by_line=_extract_line_comments_by_line(exact_source_text),
    )


def statement_model_code(
    node: dict[str, Any],
    context: ModelCodeContext,
) -> ModelCodeResult:
    raw_code = node.get("code")
    if not isinstance(raw_code, str):
        raise TypeError("statement node code must be a string")

    line_start = node.get("line_start")
    line_end = node.get("line_end")
    comments: list[str] = []

    if (
        isinstance(line_start, int)
        and not isinstance(line_start, bool)
        and isinstance(line_end, int)
        and not isinstance(line_end, bool)
        and line_end >= line_start
    ):
        for line_number in range(line_start, line_end + 1):
            if 1 <= line_number <= len(context.source_lines):
                direct = _direct_single_line_comment(
                    context.source_lines[line_number - 1]
                )
                if direct is not None:
                    comments.append(direct)
            comments.extend(
                context.line_comments_by_line.get(line_number, ())
            )

    code, removed, unresolved = _remove_known_line_comments(
        raw_code,
        comments,
    )

    # Only cut an unmatched // tail when CODE itself is exactly one physical
    # source line modulo whitespace. Some Joern nodes report one-line spans but
    # contain flattened text from later source lines; those must not be cut.
    if (
        isinstance(line_start, int)
        and not isinstance(line_start, bool)
        and line_start == line_end
        and 1 <= line_start <= len(context.source_lines)
    ):
        physical_line = context.source_lines[line_start - 1]
        physical_comment = _direct_single_line_comment(physical_line)

        def normalized(value: str) -> str:
            return re.sub(r"\s+", " ", value).strip()

        if (
            physical_comment
            and "//" in code
            and normalized(raw_code) == normalized(physical_line)
        ):
            code = code[: code.find("//")].rstrip() + " "
            removed += 1
            if unresolved:
                unresolved -= 1

    return ModelCodeResult(
        code=_strip_block_comments_safe(code),
        matched_line_comments_removed=removed,
        source_line_comments_unresolved_in_node_code=unresolved,
    )
