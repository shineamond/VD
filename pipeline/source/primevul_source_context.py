#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from urllib.parse import parse_qs, unquote, urlparse
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

SPLITS = ("train", "valid", "test")
CLASSIFICATION_FILES = {split: f"primevul_{split}.jsonl" for split in SPLITS}
ACCEPTED_SLICE_MATCHES = {
    "exact",
    "newline_normalized",
    "outer_whitespace",
    "leading_indentation_normalized",
    "lexical_whitespace_normalized",
    "blank_line_normalized",
    "token_stream_normalized",
    "parser_context_literal_whitespace_recovery",
}
SOURCE_UNIT_HASH_PREFIX_LENGTH = 16


def iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON at {path}:{line_number}: {exc}") from exc
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number}: expected object")
            yield value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stable_id(payload: dict[str, Any]) -> str:
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode()).hexdigest()




def normalize_repository_context(commit_url: Any) -> str | None:
    """Conservatively derive a repository locator from v0.1 commit provenance.

    The locator is intentionally host-sensitive: mirrors are not merged here.
    This prevents benchmark project aliases and Drive storage namespaces from
    being treated as repository identity.
    """
    if not isinstance(commit_url, str) or not commit_url.strip():
        return None
    raw = commit_url.strip()
    try:
        parsed = urlparse(raw)
    except ValueError:
        return None
    host = parsed.netloc.lower().split("@")[-1]
    if not host:
        return None
    if host.startswith("www."):
        host = host[4:]

    query = parse_qs(parsed.query)
    repo_from_query = query.get("p", [None])[0]
    if isinstance(repo_from_query, str) and repo_from_query:
        repo = repo_from_query.split(";", 1)[0].strip("/")
        if repo.endswith(".git"):
            repo = repo[:-4]
        return f"{host}/{repo}" if repo else None

    path = parsed.path
    if host == "android.googlesource.com":
        path = unquote(path)
    # Googlesource repository URLs place the commit after /+/.
    if "/+/" in path:
        path = path.split("/+/", 1)[0]
    # GitLab commit/MR pages still carry a repository-stable path prefix.
    for marker in ("/-/commit/", "/-/merge_requests/", "/merge_requests/"):
        if marker in path:
            path = path.split(marker, 1)[0]
            break
    # Common GitHub/cgit-style commit markers.
    for marker in ("/commitdiff/", "/commits/", "/commit/"):
        if marker in path:
            path = path.split(marker, 1)[0]
            break
    path = path.strip("/")
    for suffix in ("/commitdiff", "/commit"):
        if path.endswith(suffix):
            path = path[: -len(suffix)].rstrip("/")
            break
    # Normalize web-interface prefixes on hosts where they are not repository
    # path components. This only merges aliases within the same host.
    if host == "git.kernel.org":
        for prefix in ("pub/scm/", "cgit/"):
            if path.startswith(prefix):
                path = path[len(prefix) :]
                break
    elif host in {"git.savannah.gnu.org", "git.fedorahosted.org"}:
        if path.startswith("cgit/"):
            path = path[len("cgit/") :]
    elif host == "git.gnome.org" and path.startswith("browse/"):
        path = path[len("browse/") :]
    if path.endswith(".git"):
        path = path[:-4]
    if host == "github.com":
        path = path.lower()
    if not path:
        return None
    return f"{host}/{path}"

def decode_source(data: bytes) -> tuple[str, str]:
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1"


def normalize_newlines(value: str) -> str:
    return value.replace("\r\n", "\n").replace("\r", "\n")


def split_physical_lines(value: str) -> list[str]:
    normalized = normalize_newlines(value)
    if not normalized:
        return []
    lines = normalized.split("\n")
    if normalized.endswith("\n"):
        lines.pop()
    return lines


def is_line_splice_prefix(line: str) -> bool:
    stripped = line.rstrip(" \t")
    return stripped.endswith("\\") or stripped.endswith("??/")


def leading_indentation_equivalent(code: str, source_slice: str) -> bool:
    canonical_lines = split_physical_lines(code)
    source_lines = split_physical_lines(source_slice)
    if len(canonical_lines) != len(source_lines):
        return False

    # Raw-string contents can span physical lines without a line-splice marker,
    # so leading whitespace may be literal payload rather than indentation.
    if contains_raw_string_literal(code) or contains_raw_string_literal(source_slice):
        return False

    saw_indentation_difference = False
    for index, (canonical_line, source_line) in enumerate(
        zip(canonical_lines, source_lines)
    ):
        if canonical_line == source_line:
            continue
        if canonical_line.lstrip(" \t") != source_line.lstrip(" \t"):
            return False
        if index > 0 and (
            is_line_splice_prefix(canonical_lines[index - 1])
            or is_line_splice_prefix(source_lines[index - 1])
        ):
            return False
        saw_indentation_difference = True
    return saw_indentation_difference


MULTI_CHAR_PUNCTUATORS = tuple(
    sorted(
        {
            "%:%:", "<<=", ">>=", "...", "->*", ".*", "++", "--", "->",
            "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "*=", "/=",
            "%=", "+=", "-=", "&=", "^=", "|=", "##", "<:", ":>", "<%",
            "%>", "%:", "::",
        },
        key=len,
        reverse=True,
    )
)


def horizontal_edge_whitespace(line: str) -> tuple[str, str]:
    leading_length = len(line) - len(line.lstrip(" \t"))
    trailing_length = len(line) - len(line.rstrip(" \t"))
    leading = line[:leading_length]
    trailing = line[len(line) - trailing_length :] if trailing_length else ""
    return leading, trailing


def has_line_splice(value: str) -> bool:
    return any(is_line_splice_prefix(line) for line in split_physical_lines(value))


def line_splices_are_token_stream_safe(value: str) -> bool:
    """Allow only literal backslash-LF splices in block comments or #pragma.

    General C phase-2 splicing remains fail-closed. The #pragma exception exists
    only so an exact logical pragma can be carried as an anchored opaque
    directive; pair-level equivalence still requires the pragma bytes to match.
    """
    normalized = normalize_newlines(value)
    if not has_line_splice(normalized):
        return True

    state = "code"
    index = 0
    line_has_nonwhitespace = False
    pragma_continuation = False
    while index < len(normalized):
        if normalized.startswith("??/\n", index):
            return False
        if normalized.startswith("\\\n", index):
            if state == "block_comment" or pragma_continuation:
                index += 2
                if pragma_continuation:
                    line_has_nonwhitespace = False
                continue
            return False

        character = normalized[index]
        if state == "code":
            if character == "\n":
                line_has_nonwhitespace = False
                pragma_continuation = False
                index += 1
                continue
            if character in " \t\f\v" and not line_has_nonwhitespace:
                index += 1
                continue
            if not line_has_nonwhitespace and character == "#":
                line_end = normalized.find("\n", index)
                if line_end < 0:
                    line_end = len(normalized)
                first_line = normalized[index:line_end]
                if re.match(r"#[ \t]*pragma(?:[ \t]|$)", first_line):
                    pragma_continuation = first_line.endswith("\\")
                    index = line_end
                    line_has_nonwhitespace = True
                    continue
            if normalized.startswith("//", index):
                state = "line_comment"
                index += 2
                line_has_nonwhitespace = True
                continue
            if normalized.startswith("/*", index):
                state = "block_comment"
                index += 2
                line_has_nonwhitespace = True
                continue
            if character == '"':
                state = "double_quote"
            elif character == "'":
                state = "single_quote"
            line_has_nonwhitespace = True
        elif state == "line_comment":
            if character == "\n":
                state = "code"
                line_has_nonwhitespace = False
                pragma_continuation = False
        elif state == "block_comment":
            if normalized.startswith("*/", index):
                state = "code"
                index += 2
                continue
        elif state in {"double_quote", "single_quote"}:
            quote = '"' if state == "double_quote" else "'"
            if character == "\\":
                if index + 1 < len(normalized):
                    index += 2
                    continue
            elif character == quote:
                state = "code"
            elif character == "\n":
                return False
        index += 1

    for line in split_physical_lines(normalized):
        if is_line_splice_prefix(line) and not line.endswith("\\"):
            return False
    return True


def count_literal_line_splices(value: str) -> int:
    return normalize_newlines(value).count("\\\n")


def logical_directive_end(value: str, line_end: int) -> int:
    """Return the exclusive end of a literal backslash-LF logical directive."""
    end = line_end
    while end < len(value) and end > 0 and value[end - 1] == "\\":
        next_end = value.find("\n", end + 1)
        if next_end < 0:
            return len(value)
        end = next_end
    return end


def phase2_normalize_block_comment_token(token: str) -> str:
    return token.replace("\\\n", "")


def scan_quoted_token(value: str, start: int, quote_index: int) -> tuple[str, int] | None:
    quote = value[quote_index]
    index = quote_index + 1
    escaped = False
    while index < len(value):
        character = value[index]
        if character == "\n":
            return None
        if escaped:
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == quote:
            return value[start : index + 1], index + 1
        index += 1
    return None


RAW_STRING_PREFIXES = ("u8R\"", "uR\"", "UR\"", "LR\"", "R\"")


def is_identifier_character(character: str) -> bool:
    return character.isalnum() or character in {"_", "$"}


def raw_string_opening_at(value: str, start: int) -> bool:
    if start > 0 and is_identifier_character(value[start - 1]):
        return False
    for prefix in RAW_STRING_PREFIXES:
        if not value.startswith(prefix, start):
            continue
        delimiter_start = start + len(prefix)
        delimiter_limit = min(len(value), delimiter_start + 17)
        for index in range(delimiter_start, delimiter_limit):
            character = value[index]
            if character == "(":
                return True
            if character in " \t\v\f\n\r)\\":
                return False
        return False
    return False


def contains_raw_string_literal(value: str) -> bool:
    normalized = normalize_newlines(value)
    index = 0
    while index < len(normalized):
        if normalized.startswith("//", index):
            line_end = normalized.find("\n", index)
            index = len(normalized) if line_end < 0 else line_end + 1
            continue
        if normalized.startswith("/*", index):
            comment_end = normalized.find("*/", index + 2)
            if comment_end < 0:
                return False
            index = comment_end + 2
            continue
        if raw_string_opening_at(normalized, index):
            return True

        quote_index: int | None = None
        if normalized[index] in {'"', "'"}:
            quote_index = index
        else:
            for prefix in ("u8", "u", "U", "L"):
                candidate = index + len(prefix)
                if normalized.startswith(prefix, index) and candidate < len(normalized):
                    if normalized[candidate] in {'"', "'"}:
                        quote_index = candidate
                        break
        if quote_index is not None:
            quoted = scan_quoted_token(normalized, index, quote_index)
            if quoted is not None:
                _, index = quoted
                continue
        index += 1
    return False


def preprocessing_tokens_without_horizontal_whitespace(
    value: str,
    *,
    comments_as_whitespace: bool = False,
    allow_hash_tokens: bool = False,
) -> list[str] | None:
    normalized = normalize_newlines(value)
    if contains_raw_string_literal(normalized):
        return None
    if has_line_splice(normalized):
        return None

    tokens: list[str] = []
    index = 0
    while index < len(normalized):
        character = normalized[index]
        if character in " \t":
            index += 1
            continue
        if character == "\n":
            tokens.append("\n")
            index += 1
            continue

        if normalized.startswith("//", index):
            end = normalized.find("\n", index)
            if end < 0:
                end = len(normalized)
            if not comments_as_whitespace:
                tokens.append(normalized[index:end])
            index = end
            continue
        if normalized.startswith("/*", index):
            end = normalized.find("*/", index + 2)
            if end < 0:
                return None
            end += 2
            if not comments_as_whitespace:
                tokens.append(normalized[index:end])
            index = end
            continue

        quote_index: int | None = None
        if character in {'"', "'"}:
            quote_index = index
        else:
            for prefix in ("u8", "u", "U", "L"):
                candidate = index + len(prefix)
                if normalized.startswith(prefix, index) and candidate < len(normalized):
                    if normalized[candidate] in {'"', "'"}:
                        quote_index = candidate
                        break
        if quote_index is not None:
            quoted = scan_quoted_token(normalized, index, quote_index)
            if quoted is None:
                return None
            token, index = quoted
            tokens.append(token)
            continue

        if character.isalpha() or character in {"_", "$"}:
            end = index + 1
            while end < len(normalized) and (
                normalized[end].isalnum() or normalized[end] in {"_", "$"}
            ):
                end += 1
            tokens.append(normalized[index:end])
            index = end
            continue

        if character.isdigit() or (
            character == "." and index + 1 < len(normalized) and normalized[index + 1].isdigit()
        ):
            end = index + 1
            while end < len(normalized):
                current = normalized[end]
                previous = normalized[end - 1]
                if current.isalnum() or current in {"_", ".", "'"}:
                    end += 1
                    continue
                if current in {"+", "-"} and previous in {"e", "E", "p", "P"}:
                    end += 1
                    continue
                break
            tokens.append(normalized[index:end])
            index = end
            continue

        matched = next(
            (punctuator for punctuator in MULTI_CHAR_PUNCTUATORS if normalized.startswith(punctuator, index)),
            None,
        )
        if matched is not None:
            if "#" in matched and not allow_hash_tokens:
                return None
            tokens.append(matched)
            index += len(matched)
            continue
        if character == "#":
            if not allow_hash_tokens:
                return None
            tokens.append(character)
            index += 1
            continue

        # Single-character punctuation/other bytes are preserved exactly. This is
        # intentionally fail-closed for token classes not modeled above.
        tokens.append(character)
        index += 1

    return tokens


def lexical_whitespace_equivalent(code: str, source_slice: str) -> bool:
    canonical_lines = split_physical_lines(code)
    source_lines = split_physical_lines(source_slice)
    if len(canonical_lines) != len(source_lines):
        return False

    saw_difference = False
    for canonical_line, source_line in zip(canonical_lines, source_lines):
        if canonical_line == source_line:
            continue
        canonical_edges = horizontal_edge_whitespace(canonical_line)
        source_edges = horizontal_edge_whitespace(source_line)
        if canonical_edges != source_edges:
            return False
        saw_difference = True
    if not saw_difference:
        return False

    canonical_tokens = preprocessing_tokens_without_horizontal_whitespace(code)
    source_tokens = preprocessing_tokens_without_horizontal_whitespace(source_slice)
    return canonical_tokens is not None and canonical_tokens == source_tokens


def blank_line_equivalent(code: str, source_slice: str) -> bool:
    canonical_lines = split_physical_lines(code)
    source_lines = split_physical_lines(source_slice)
    if len(canonical_lines) == len(source_lines):
        return False

    def unsafe(lines: list[str]) -> bool:
        if any(line.lstrip(" \t").startswith("#") for line in lines):
            return True
        if any(is_line_splice_prefix(line) for line in lines):
            return True
        joined = "\n".join(lines)
        if contains_raw_string_literal(joined):
            return True
        if re.search(r'(?<![A-Za-z0-9_$])__LINE__(?![A-Za-z0-9_$])', joined):
            return True
        return False

    if unsafe(canonical_lines) or unsafe(source_lines):
        return False

    canonical_nonblank = [line for line in canonical_lines if line.strip(" \t") != ""]
    source_nonblank = [line for line in source_lines if line.strip(" \t") != ""]
    return canonical_nonblank == source_nonblank


SAFE_REFLOW_DIRECTIVES = {"if", "ifdef", "ifndef", "elif", "else", "endif"}
SEMANTIC_MACRO_DIRECTIVES = {"define", "undef"}
OPAQUE_EXACT_REFLOW_DIRECTIVES = {"error", "pragma"}


def normalize_comment_token_for_reflow(token: str) -> str:
    """Drop horizontal comment trivia while preserving newlines/nonhorizontal bytes."""
    return re.sub(r"[ \t]+", "", token)


def macro_directive_signature(kind: str, payload: str) -> tuple[Any, ...] | None:
    if re.search(r'(?<![A-Za-z0-9_$])__LINE__(?![A-Za-z0-9_$])', payload):
        return None
    if has_line_splice(payload) or contains_raw_string_literal(payload):
        return None

    if kind == "undef":
        tokens = preprocessing_tokens_without_horizontal_whitespace(
            payload, comments_as_whitespace=True
        )
        if tokens is None or len(tokens) != 1 or not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", tokens[0]):
            return None
        return ("undef", tokens[0])

    if kind != "define":
        return None
    match = re.match(r"([A-Za-z_$][A-Za-z0-9_$]*)(.*)\Z", payload, re.S)
    if match is None:
        return None
    name = match.group(1)
    remainder = match.group(2)
    function_like = remainder.startswith("(")
    parameters: tuple[str, ...] = ()
    if function_like:
        close = remainder.find(")")
        if close < 0:
            return None
        parameter_tokens = preprocessing_tokens_without_horizontal_whitespace(
            remainder[1:close]
        )
        if parameter_tokens is None:
            return None
        for token in parameter_tokens:
            if token not in {",", "..."} and not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", token):
                return None
        parameters = tuple(parameter_tokens)
        replacement_text = remainder[close + 1 :]
    else:
        replacement_text = remainder

    replacement_tokens = preprocessing_tokens_without_horizontal_whitespace(
        replacement_text,
        comments_as_whitespace=True,
        allow_hash_tokens=True,
    )
    if replacement_tokens is None or "__LINE__" in replacement_tokens:
        return None
    if replacement_tokens and (replacement_tokens[0] == "##" or replacement_tokens[-1] == "##"):
        return None
    if "#" in replacement_tokens:
        if not function_like:
            return None
        parameter_names = {
            token for token in parameters
            if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", token)
        }
        for index, token in enumerate(replacement_tokens):
            if token == "#" and (
                index + 1 >= len(replacement_tokens)
                or replacement_tokens[index + 1] not in parameter_names
            ):
                return None
    return ("define", name, function_like, parameters, tuple(replacement_tokens))


def normalize_string_literal_horizontal_whitespace(token: str) -> str:
    return re.sub(r"[ \t]+", "", token)


def token_stream_signature(
    value: str,
    *,
    normalize_string_literal_whitespace: bool = False,
) -> tuple[
    list[str],
    list[tuple[str, tuple[str, ...]]],
    list[tuple[Any, ...]],
] | None:
    normalized = normalize_newlines(value)
    if contains_raw_string_literal(normalized):
        return None
    if has_line_splice(normalized) and not line_splices_are_token_stream_safe(normalized):
        return None

    tokens: list[str] = []
    directives: list[tuple[str, tuple[str, ...]]] = []
    anchored_directives: list[tuple[Any, ...]] = []
    index = 0
    line_has_nonwhitespace = False
    physical_line = 1

    while index < len(normalized):
        character = normalized[index]
        if character in " \t\f\v":
            index += 1
            continue
        if character == "\n":
            line_has_nonwhitespace = False
            physical_line += 1
            index += 1
            continue

        if normalized.startswith("//", index):
            end = normalized.find("\n", index)
            if end < 0:
                end = len(normalized)
            tokens.append(normalize_comment_token_for_reflow(normalized[index:end]))
            index = end
            continue
        if normalized.startswith("/*", index):
            end = normalized.find("*/", index + 2)
            if end < 0:
                return None
            end += 2
            comment_text = normalized[index:end]
            tokens.append(
                normalize_comment_token_for_reflow(
                    phase2_normalize_block_comment_token(comment_text)
                )
            )
            if "\n" in comment_text:
                physical_line += comment_text.count("\n")
                line_has_nonwhitespace = False
            index = end
            continue

        if not line_has_nonwhitespace and character == "#":
            line_end = normalized.find("\n", index)
            if line_end < 0:
                line_end = len(normalized)
            first_line_text = normalized[index + 1 : line_end].strip(" \t")
            match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)?(?:[ \t]+(.*))?", first_line_text)
            if match is None or not match.group(1):
                return None
            kind = match.group(1)

            if kind == "pragma":
                logical_end = logical_directive_end(normalized, line_end)
                line_start = normalized.rfind("\n", 0, index) + 1
                directive_text = normalized[line_start:logical_end]
                if re.search(r'(?<![A-Za-z0-9_$])__LINE__(?![A-Za-z0-9_$])', directive_text):
                    return None
                anchored_directives.append(
                    (len(tokens), len(directives), "pragma", directive_text)
                )
                physical_line += directive_text.count("\n")
                index = logical_end
                continue

            if kind == "error":
                line_start = normalized.rfind("\n", 0, index) + 1
                directive_text = normalized[line_start:line_end]
                anchored_directives.append(
                    (len(tokens), len(directives), "error", directive_text)
                )
                index = line_end
                continue

            if kind in SEMANTIC_MACRO_DIRECTIVES:
                payload = match.group(2) or ""
                signature = macro_directive_signature(kind, payload)
                if signature is None:
                    return None
                anchored_directives.append(
                    (len(tokens), len(directives), *signature)
                )
                index = line_end
                continue

            if kind not in SAFE_REFLOW_DIRECTIVES:
                return None
            payload = match.group(2) or ""
            payload_tokens = preprocessing_tokens_without_horizontal_whitespace(
                payload, comments_as_whitespace=True
            )
            if payload_tokens is None or "\n" in payload_tokens:
                return None
            payload_tokens = [
                f"__LINE__@{physical_line}" if token == "__LINE__" else token
                for token in payload_tokens
            ]
            if kind in {"else", "endif"} and payload_tokens:
                return None
            directives.append((kind, tuple(payload_tokens)))
            index = line_end
            continue
        if not line_has_nonwhitespace and (
            normalized.startswith("%:", index) or normalized.startswith("??=", index)
        ):
            return None
        if character == "#":
            return None

        quote_index: int | None = None
        if character in {'"', "'"}:
            quote_index = index
        else:
            for prefix in ("u8", "u", "U", "L"):
                candidate = index + len(prefix)
                if normalized.startswith(prefix, index) and candidate < len(normalized):
                    if normalized[candidate] in {'"', "'"}:
                        quote_index = candidate
                        break
        if quote_index is not None:
            quoted = scan_quoted_token(normalized, index, quote_index)
            if quoted is None:
                return None
            token, index = quoted
            if normalized[quote_index] == '"' and normalize_string_literal_whitespace:
                token = normalize_string_literal_horizontal_whitespace(token)
            tokens.append(token)
            line_has_nonwhitespace = True
            continue

        if character.isalpha() or character in {"_", "$"}:
            end = index + 1
            while end < len(normalized) and (
                normalized[end].isalnum() or normalized[end] in {"_", "$"}
            ):
                end += 1
            token = normalized[index:end]
            if token == "__LINE__":
                token = f"__LINE__@{physical_line}"
            tokens.append(token)
            line_has_nonwhitespace = True
            index = end
            continue

        if character.isdigit() or (
            character == "." and index + 1 < len(normalized) and normalized[index + 1].isdigit()
        ):
            end = index + 1
            while end < len(normalized):
                current = normalized[end]
                previous = normalized[end - 1]
                if current.isalnum() or current in {"_", ".", "'"}:
                    end += 1
                    continue
                if current in {"+", "-"} and previous in {"e", "E", "p", "P"}:
                    end += 1
                    continue
                break
            tokens.append(normalized[index:end])
            line_has_nonwhitespace = True
            index = end
            continue

        matched = next(
            (punctuator for punctuator in MULTI_CHAR_PUNCTUATORS if normalized.startswith(punctuator, index)),
            None,
        )
        if matched is not None:
            if "#" in matched:
                return None
            tokens.append(matched)
            line_has_nonwhitespace = True
            index += len(matched)
            continue

        tokens.append(character)
        line_has_nonwhitespace = True
        index += 1

    return tokens, directives, anchored_directives


def token_stream_pair_preconditions(code: str, source_slice: str) -> bool:
    canonical_normalized = normalize_newlines(code)
    source_normalized = normalize_newlines(source_slice)
    canonical_has_splice = has_line_splice(canonical_normalized)
    source_has_splice = has_line_splice(source_normalized)
    if canonical_has_splice != source_has_splice:
        return False
    if canonical_has_splice and (
        count_literal_line_splices(canonical_normalized)
        != count_literal_line_splices(source_normalized)
    ):
        return False
    return True


def token_stream_equivalent(code: str, source_slice: str) -> bool:
    if not token_stream_pair_preconditions(code, source_slice):
        return False
    canonical_signature = token_stream_signature(code)
    source_signature = token_stream_signature(source_slice)
    return (
        canonical_signature is not None
        and source_signature is not None
        and canonical_signature == source_signature
        and normalize_newlines(code) != normalize_newlines(source_slice)
    )


def parser_context_literal_whitespace_equivalent(code: str, source_slice: str) -> bool:
    """Accept parser context when only ordinary-string horizontal bytes differ.

    This does not assert source semantic equivalence; the sample context records
    the divergence explicitly. Character/raw literals and all nonhorizontal bytes
    remain exact.
    """
    if not token_stream_pair_preconditions(code, source_slice):
        return False
    canonical_strict = token_stream_signature(code)
    source_strict = token_stream_signature(source_slice)
    if canonical_strict is None or source_strict is None or canonical_strict == source_strict:
        return False
    canonical_relaxed = token_stream_signature(
        code, normalize_string_literal_whitespace=True
    )
    source_relaxed = token_stream_signature(
        source_slice, normalize_string_literal_whitespace=True
    )
    return (
        canonical_relaxed is not None
        and source_relaxed is not None
        and canonical_relaxed == source_relaxed
    )


def slice_match(
    code: str,
    source_text: str,
    start_line: int | None,
    end_line: int | None,
) -> tuple[str, bool]:
    if (
        not isinstance(start_line, int)
        or not isinstance(end_line, int)
        or start_line < 1
        or end_line < start_line
    ):
        return "invalid_line_range", False

    source_lines = split_physical_lines(source_text)
    if end_line > len(source_lines):
        return "line_range_out_of_bounds", False

    source_slice = "\n".join(source_lines[start_line - 1 : end_line])
    canonical_code = normalize_newlines(code)
    if source_slice == canonical_code:
        return "exact", True
    if source_slice.rstrip("\n") == canonical_code.rstrip("\n"):
        return "newline_normalized", True
    if source_slice.strip() == canonical_code.strip():
        return "outer_whitespace", True
    if leading_indentation_equivalent(canonical_code, source_slice):
        return "leading_indentation_normalized", True
    if lexical_whitespace_equivalent(canonical_code, source_slice):
        return "lexical_whitespace_normalized", True
    if blank_line_equivalent(canonical_code, source_slice):
        return "blank_line_normalized", True
    if token_stream_equivalent(canonical_code, source_slice):
        return "token_stream_normalized", True
    if parser_context_literal_whitespace_equivalent(canonical_code, source_slice):
        return "parser_context_literal_whitespace_recovery", True
    if canonical_code.strip() and canonical_code.strip() in source_slice:
        return "canonical_contained_in_slice", True
    if source_slice.strip() and source_slice.strip() in canonical_code:
        return "slice_contained_in_canonical", True
    return "mismatch", True


def locate_unique_in_file(
    code: str,
    source_text: str,
) -> tuple[str, int | None, int | None]:
    normalized_source = normalize_newlines(source_text)
    normalized_code = normalize_newlines(code).strip("\n")
    if normalized_code:
        first_match = normalized_source.find(normalized_code)
        second_match = normalized_source.find(normalized_code, first_match + 1)
        if first_match >= 0 and second_match < 0:
            start_line = normalized_source.count("\n", 0, first_match) + 1
            end_line = start_line + normalized_code.count("\n")
            return "exact_unique_in_file", start_line, end_line

    rstrip_source = "\n".join(line.rstrip() for line in split_physical_lines(normalized_source))
    rstrip_code = "\n".join(line.rstrip() for line in split_physical_lines(normalized_code)).strip("\n")
    if rstrip_code:
        first_match = rstrip_source.find(rstrip_code)
        second_match = rstrip_source.find(rstrip_code, first_match + 1)
        if first_match >= 0 and second_match < 0:
            start_line = rstrip_source.count("\n", 0, first_match) + 1
            end_line = start_line + rstrip_code.count("\n")
            return "rstrip_unique_in_file", start_line, end_line

    return "not_found_in_file", None, None


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> tuple[int, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(path.name + ".tmp")
    digest = hashlib.sha256()

    with temporary_path.open("wb") as handle:
        for row in rows:
            payload = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
            handle.write(payload)
            digest.update(payload)
        handle.flush()
        os.fsync(handle.fileno())

    os.replace(temporary_path, path)
    return len(rows), digest.hexdigest()


def load_v01(v01_dir: Path) -> dict[int, dict[str, Any]]:
    rows_by_idx: dict[int, dict[str, Any]] = {}
    for split in SPLITS:
        path = v01_dir / CLASSIFICATION_FILES[split]
        for row in iter_jsonl(path):
            idx = row["idx"]
            if idx in rows_by_idx:
                raise ValueError(f"duplicate v0.1 idx {idx}")
            rows_by_idx[idx] = row
    return rows_by_idx


def build_count_summary(
    sample_count: int,
    source_units: list[dict[str, Any]],
    counts: Counter[str],
    slice_counts: Counter[str],
    path_counts: Counter[str],
    decode_counts: Counter[str],
    repository_counts: Counter[str],
) -> tuple[dict[str, Any], dict[str, bool]]:
    unmatched_v01 = counts["unmatched_v0.1"]
    matched_v01 = sample_count - unmatched_v01
    no_file_info = counts["no_file_info"]
    file_info_available = matched_v01 - no_file_info
    file_contents_missing = counts["file_contents_missing"]
    file_contents_available = sum(path_counts.values())
    full_file = counts["full_file"]
    snippet_fallback = counts["snippet_fallback"]
    file_mapping_not_verified = counts["file_mapping_not_verified"]

    source_unit_modes = Counter(row["source_mode"] for row in source_units)
    snippet_reasons = {
        "unmatched_v0.1": unmatched_v01,
        "no_file_info": no_file_info,
        "file_contents_missing": file_contents_missing,
        "file_mapping_not_verified": file_mapping_not_verified,
    }

    summary = {
        "samples": {
            "total": sample_count,
            "v0.1_join": {
                "total": sample_count,
                "matched": matched_v01,
                "unmatched": unmatched_v01,
            },
            "file_info": {
                "scope": "v0.1_matched",
                "total": matched_v01,
                "available": file_info_available,
                "missing": no_file_info,
            },
            "file_contents": {
                "scope": "file_info_available",
                "total": file_info_available,
                "available": file_contents_available,
                "missing": file_contents_missing,
            },
            "source_mode": {
                "total": sample_count,
                "full_file": full_file,
                "canonical_snippet": snippet_fallback,
            },
        },
        "file_context": {
            "total": file_contents_available,
            "path_resolution": {
                "total": sum(path_counts.values()),
                **dict(sorted(path_counts.items())),
            },
            "decoding": {
                "total": sum(decode_counts.values()),
                "by_encoding": dict(sorted(decode_counts.items())),
            },
            "slice_validation": {
                "total": sum(slice_counts.values()),
                "verified": full_file,
                "not_verified": file_mapping_not_verified,
                "by_result": dict(sorted(slice_counts.items())),
            },
        },
        "snippet_fallback": {
            "total": snippet_fallback,
            "by_reason": snippet_reasons,
        },
        "repository_context": {
            "resolved_samples": repository_counts["resolved"],
            "unresolved_samples": repository_counts["unresolved"],
            "full_file_benchmark_project_drive_namespace_mismatch": repository_counts["full_file_project_drive_mismatch"],
        },
        "source_units": {
            "total": len(source_units),
            "full_file": source_unit_modes["full_file"],
            "canonical_snippet": source_unit_modes["canonical_snippet"],
        },
    }

    invariants = {
        "v0.1_join_partitions_samples": matched_v01 + unmatched_v01 == sample_count,
        "file_info_partitions_v0.1_matched": file_info_available + no_file_info == matched_v01,
        "file_contents_partitions_file_info_available": (
            file_contents_available + file_contents_missing == file_info_available
        ),
        "path_resolution_partitions_file_contents_available": (
            sum(path_counts.values()) == file_contents_available
        ),
        "decoding_partitions_file_contents_available": (
            sum(decode_counts.values()) == file_contents_available
        ),
        "slice_results_partition_file_contents_available": (
            sum(slice_counts.values()) == file_contents_available
        ),
        "slice_verification_partitions_file_contents_available": (
            full_file + file_mapping_not_verified == file_contents_available
        ),
        "full_file_equals_verified_slice_mapping": full_file == summary["file_context"]["slice_validation"]["verified"],
        "snippet_reasons_partition_snippet_fallback": (
            sum(snippet_reasons.values()) == snippet_fallback
        ),
        "source_mode_partitions_samples": full_file + snippet_fallback == sample_count,
        "repository_context_partitions_samples": (
            repository_counts["resolved"] + repository_counts["unresolved"] == sample_count
        ),
        "source_unit_modes_partition_source_units": (
            sum(source_unit_modes.values()) == len(source_units)
        ),
    }
    failed = [name for name, passed in invariants.items() if not passed]
    if failed:
        raise ValueError(f"source-context count invariants failed: {failed}")
    return summary, invariants


def build(
    canonical_dir: Path,
    v01_dir: Path,
    file_root: Path,
    tree_manifest_path: Path,
    output_dir: Path,
) -> dict[str, Any]:
    tree_manifest = json.loads(tree_manifest_path.read_text(encoding="utf-8"))
    tree_rows = tree_manifest["files"]
    files_by_path = {row["drive_path"]: row for row in tree_rows}
    files_by_basename = {Path(row["drive_path"]).name: row for row in tree_rows}
    if len(files_by_basename) != len(tree_rows):
        raise ValueError("tree manifest basenames are not unique")

    v01_rows = load_v01(v01_dir)
    file_info = json.loads((v01_dir / "file_info.json").read_text(encoding="utf-8"))
    source_units: dict[str, dict[str, Any]] = {}
    sample_contexts: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    slice_counts: Counter[str] = Counter()
    path_counts: Counter[str] = Counter()
    decode_counts: Counter[str] = Counter()
    repository_counts: Counter[str] = Counter()
    file_cache: dict[str, tuple[str, str, str]] = {}

    def add_snippet(
        canonical_row: dict[str, Any],
        base_context: dict[str, Any],
        reason: str,
        **audit: Any,
    ) -> None:
        code_bytes = canonical_row["code"].encode("utf-8")
        source_sha256 = hashlib.sha256(code_bytes).hexdigest()
        source_unit_id = f"snippet_{canonical_row['id']}"
        source_units.setdefault(
            source_unit_id,
            {
                "source_unit_id": source_unit_id,
                "dataset": "primevul",
                "benchmark_projects": [canonical_row["project"]],
                "repository_contexts": sorted(
                    {value for value in [base_context.get("repository_context")] if value}
                ),
                "source_mode": "canonical_snippet",
                "source_locator": {
                    "kind": "canonical_sample_code",
                    "sample_id": canonical_row["id"],
                },
                "source_sha256": source_sha256,
                "size_bytes": len(code_bytes),
            },
        )
        sample_contexts.append(
            {
                **base_context,
                "source_mode": "canonical_snippet",
                "source_unit_id": source_unit_id,
                "fallback_reason": reason,
                **audit,
            }
        )
        counts["snippet_fallback"] += 1
        counts[reason] += 1

    for split in SPLITS:
        canonical_path = canonical_dir / CLASSIFICATION_FILES[split]
        for canonical_row in iter_jsonl(canonical_path):
            sample_id = canonical_row["id"]
            idx = int(sample_id.removeprefix("primevul_"))
            v01_row = v01_rows.get(idx)
            repository_context = normalize_repository_context(
                v01_row.get("commit_url") if v01_row is not None else None
            )
            repository_counts["resolved" if repository_context else "unresolved"] += 1
            base_context = {
                "id": sample_id,
                "orig_split": split,
                "label": canonical_row["label"],
                "benchmark_project": canonical_row["project"],
                "repository_context": repository_context,
                "repository_scope": (
                    f"repository:{repository_context}"
                    if repository_context
                    else f"unresolved_benchmark_project:{canonical_row['project']}"
                ),
                "repository_context_source": (
                    "v0.1.commit_url" if repository_context else "unresolved"
                ),
            }

            if v01_row is None:
                add_snippet(canonical_row, base_context, "unmatched_v0.1")
                continue

            info = file_info.get(str(v01_row["func_hash"]))
            if info is None:
                add_snippet(canonical_row, base_context, "no_file_info")
                continue

            declared_path = str(info["local_file_path"]).removeprefix("file_contents/")
            tree_entry = files_by_path.get(declared_path)
            path_resolution = "exact_declared_path"
            if tree_entry is None:
                tree_entry = files_by_basename.get(Path(declared_path).name)
                path_resolution = "unique_file_hash_basename"
            if tree_entry is None:
                add_snippet(
                    canonical_row,
                    base_context,
                    "file_contents_missing",
                    declared_path=declared_path,
                )
                continue

            drive_path = tree_entry["drive_path"]
            path_counts[path_resolution] += 1
            if drive_path not in file_cache:
                raw_bytes = (file_root / drive_path).read_bytes()
                source_sha256 = hashlib.sha256(raw_bytes).hexdigest()
                expected_sha256 = tree_entry.get("sha256")
                expected_size_bytes = tree_entry.get("size_bytes")
                if (
                    not isinstance(expected_sha256, str)
                    or not isinstance(expected_size_bytes, int)
                    or source_sha256 != expected_sha256
                    or len(raw_bytes) != expected_size_bytes
                ):
                    raise ValueError(
                        "file_contents integrity mismatch for "
                        f"{drive_path}: expected size/sha256 "
                        f"{expected_size_bytes}/{expected_sha256}, got "
                        f"{len(raw_bytes)}/{source_sha256}"
                    )
                source_text, encoding = decode_source(raw_bytes)
                file_cache[drive_path] = (source_text, encoding, source_sha256)

            source_text, encoding, source_sha256 = file_cache[drive_path]
            decode_counts[encoding] += 1
            match, line_range_valid = slice_match(
                canonical_row["code"],
                source_text,
                info.get("start_line"),
                info.get("end_line"),
            )
            usable = line_range_valid and match in ACCEPTED_SLICE_MATCHES
            snippet_match_start_line = info.get("start_line") if usable else None
            snippet_match_end_line = info.get("end_line") if usable else None

            if not usable:
                located_match, start_line, end_line = locate_unique_in_file(
                    canonical_row["code"],
                    source_text,
                )
                if located_match != "not_found_in_file":
                    match = located_match
                    snippet_match_start_line = start_line
                    snippet_match_end_line = end_line
                    usable = True

            slice_counts[match] += 1
            source_identity = {"source_sha256": source_sha256}
            source_identity_sha256 = stable_id(source_identity)
            source_unit_id = (
                "file_primevul_"
                + source_identity_sha256[:SOURCE_UNIT_HASH_PREFIX_LENGTH]
            )
            existing_unit = source_units.get(source_unit_id)
            if existing_unit is not None and existing_unit["source_sha256"] != source_sha256:
                raise ValueError(
                    f"source_unit_id prefix collision for {source_unit_id}; "
                    "increase SOURCE_UNIT_HASH_PREFIX_LENGTH"
                )
            if existing_unit is not None and existing_unit["drive_path"] != drive_path:
                raise ValueError(
                    f"full-file source-blob identity maps to multiple Drive paths: "
                    f"{source_unit_id}"
                )

            if usable:
                source_units.setdefault(
                    source_unit_id,
                    {
                        "source_unit_id": source_unit_id,
                        "dataset": "primevul",
                        "benchmark_projects": [],
                        "repository_contexts": [],
                        "source_mode": "full_file",
                        "drive_path": drive_path,
                        "source_locator": {"kind": "raw_tree_path", "path": drive_path},
                        "storage_namespace": drive_path.split("/", 1)[0],
                        "source_sha256": source_sha256,
                        "size_bytes": (file_root / drive_path).stat().st_size,
                        "text_encoding_for_audit": encoding,
                    },
                )
                unit = source_units[source_unit_id]
                unit["benchmark_projects"] = sorted(
                    set(unit["benchmark_projects"]) | {canonical_row["project"]}
                )
                if repository_context:
                    unit["repository_contexts"] = sorted(
                        set(unit["repository_contexts"]) | {repository_context}
                    )
                drive_namespace = drive_path.split("/", 1)[0]
                if drive_namespace != canonical_row["project"]:
                    repository_counts["full_file_project_drive_mismatch"] += 1
                sample_contexts.append(
                    {
                        **base_context,
                        "source_mode": "full_file",
                        "source_unit_id": source_unit_id,
                        "snippet_match_start_line": snippet_match_start_line,
                        "snippet_match_end_line": snippet_match_end_line,
                        "declared_start_line": info.get("start_line"),
                        "declared_end_line": info.get("end_line"),
                        "slice_match": match,
                        "path_resolution": path_resolution,
                        "declared_local_file_path": declared_path,
                        "project_file_path": info.get("project_file_path"),
                        "file_name": info.get("file_name"),
                        "drive_path": drive_path,
                        **(
                            {
                                "canonical_source_divergence": True,
                                "divergence_class": "ordinary_string_horizontal_whitespace_only",
                            }
                            if match == "parser_context_literal_whitespace_recovery"
                            else {}
                        ),
                    }
                )
                counts["full_file"] += 1
                continue

            fallback_audit = {
                "candidate_drive_path": drive_path,
                "declared_start_line": info.get("start_line"),
                "declared_end_line": info.get("end_line"),
                "slice_match": match,
                "path_resolution": path_resolution,
            }
            if snippet_match_start_line is not None and snippet_match_end_line is not None:
                fallback_audit["snippet_match_start_line"] = snippet_match_start_line
                fallback_audit["snippet_match_end_line"] = snippet_match_end_line
            add_snippet(
                canonical_row,
                base_context,
                "file_mapping_not_verified",
                **fallback_audit,
            )

    units = sorted(source_units.values(), key=lambda row: row["source_unit_id"])
    sample_contexts.sort(key=lambda row: int(row["id"].removeprefix("primevul_")))
    unit_count, unit_sha256 = write_jsonl(
        output_dir / "primevul_source_units.jsonl",
        units,
    )
    sample_count, sample_sha256 = write_jsonl(
        output_dir / "primevul_sample_source_context.jsonl",
        sample_contexts,
    )

    count_summary, count_invariants = build_count_summary(
        sample_count,
        units,
        counts,
        slice_counts,
        path_counts,
        decode_counts,
        repository_counts,
    )

    manifest = {
        "schema_version": 17,
        "manifest_type": "source_context",
        "dataset": "primevul",
        "generator": {
            "path": "pipeline/source/primevul_source_context.py",
            "version": 18,
        },
        "policy": {
            "name": "primevul_source_context",
            "version": 15,
            "precedence": ["verified_full_file", "canonical_snippet"],
            "accepted_declared_slice_matches": sorted(ACCEPTED_SLICE_MATCHES),
            "raw_file_integrity_contract": {
                "tree_manifest_entry_size_bytes_must_match": True,
                "tree_manifest_entry_sha256_must_match": True,
                "mismatch_policy": "fail_closed_before_source_selection",
            },
            "raw_string_detection_contract": {
                "detection": "lexical_prefix_at_token_boundary_with_valid_raw_delimiter_opening",
                "ordinary_string_and_comment_contents_are_skipped": True,
                "substring_R_quote_inside_ordinary_literal_is_not_raw_string": True,
            },
            "leading_indentation_match_contract": {
                "same_physical_line_count": True,
                "normalization": "leading_spaces_and_tabs_only_per_line",
                "internal_and_trailing_whitespace_preserved": True,
                "line_splice_payload_changes_rejected": True,
                "raw_string_sources_rejected": True,
            },
            "lexical_whitespace_match_contract": {
                "same_physical_line_count": True,
                "leading_and_trailing_horizontal_whitespace_preserved": True,
                "ignored_whitespace": "internal_spaces_and_tabs_between_equal_preprocessing_tokens",
                "token_sequence_must_match": True,
                "preprocessor_hash_tokens_rejected": True,
                "line_splices_rejected": True,
                "raw_string_sources_rejected": True,
                "comments_and_literals_compared_as_exact_tokens": True,
            },
            "blank_line_match_contract": {
                "normalization": "insert_or_delete_whitespace_only_physical_lines",
                "nonblank_lines_preserved_exactly": True,
                "preprocessor_directives_rejected": True,
                "line_splices_rejected": True,
                "raw_string_sources_rejected": True,
                "line_macro___LINE___rejected": True,
            },
            "token_stream_match_contract": {
                "normalization": "physical_line_reflow_and_whitespace_formatting_only",
                "preprocessing_token_sequence_must_match": True,
                "string_and_character_literals_compared_as_exact_tokens": True,
                "comment_horizontal_whitespace_is_preprocessing_trivia": True,
                "comment_newline_topology_and_nonhorizontal_bytes_must_match": True,
                "safe_preprocessor_directives": sorted(SAFE_REFLOW_DIRECTIVES),
                "semantic_macro_directives": sorted(SEMANTIC_MACRO_DIRECTIVES),
                "macro_definition_signature": ["name", "function_like", "parameter_tokens", "replacement_preprocessing_tokens"],
                "macro_hash_and_token_paste_tokens_preserved": True,
                "macro_line_macro___LINE___rejected": True,
                "opaque_exact_preprocessor_directives": sorted(OPAQUE_EXACT_REFLOW_DIRECTIVES),
                "opaque_exact_directive_logical_text_must_match": True,
                "opaque_directive_token_anchor_must_match": True,
                "opaque_directive_safe_directive_anchor_must_match": True,
                "preprocessor_directive_comments_are_whitespace": True,
                "else_and_endif_allow_comment_only_trailing_text": True,
                "else_and_endif_noncomment_payload_rejected": True,
                "preprocessor_directive_sequence_and_payload_tokens_must_match": True,
                "other_preprocessor_directives_rejected": True,
                "line_splice_policy": "literal_backslash_LF_only_inside_block_comment_or_exact_pragma",
                "block_comment_internal_splices_phase2_removed_before_comment_token_comparison": True,
                "line_splice_presence_required_on_both_sides": True,
                "literal_line_splice_count_must_match": True,
                "pragma_logical_directive_with_splice_must_match_exactly": True,
                "trigraph_whitespace_suffixed_and_other_splices_rejected": True,
                "physical_line_coordinates_preserved_across_comment_internal_phase2_splice": True,
                "raw_string_sources_rejected": True,
                "line_macro___LINE___contract": "allowed_only_when_each_occurrence_preserves_relative_physical_line",
                "line_macro___LINE___encoded_with_relative_physical_line_in_token_and_safe_directive_signatures": True,
                "alternative_hash_tokens_rejected": True,
            },
            "parser_context_literal_whitespace_recovery_contract": {
                "semantic_equivalence_claimed": False,
                "ordinary_string_literals_only": True,
                "horizontal_space_and_tab_bytes_only_may_differ": True,
                "all_nonhorizontal_string_bytes_must_match": True,
                "character_and_raw_literals_remain_exact_or_rejected": True,
                "nonliteral_token_directive_and_line_sensitive_signatures_must_match": True,
                "canonical_code_is_never_overwritten": True,
                "sample_context_divergence_fields_required": True,
            },
            "whole_file_unique_localization": [
                "exact_unique_in_file",
                "rstrip_unique_in_file",
            ],
            "canonical_code_is_never_overwritten": True,
            "line_coordinate_contract": {
                "newline_normalization": "CRLF_and_CR_to_LF",
                "line_boundary": "LF_only",
                "non_newline_whitespace_does_not_advance_line": True,
            },
            "sample_context_span_contract": {
                "declared_span": "upstream file_info start_line/end_line metadata",
                "snippet_match_span": "verified location of canonical snippet in selected full file",
                "target_method_span": "not asserted at source-context stage; resolved downstream by parser",
            },
            "repository_context_contract": {
                "benchmark_project": "immutable PrimeVul project metadata; never treated as repository identity",
                "repository_context": "host-sensitive conservative repository locator derived only from v0.1 commit_url",
                "drive_path": "storage locator only; Drive folder is never repository identity",
                "unresolved_policy": "null repository_context; never use benchmark project or Drive namespace as repository evidence",
                "repository_scope": "repository:<resolved locator>; otherwise unresolved_benchmark_project:<benchmark project> only as a fail-safe materialization partition, never as repository evidence",
            },
            "source_unit_id_contract": {
                "canonical_snippet": "snippet_<sample_id>",
                "full_file": "file_primevul_<first_16_hex_of_identity_sha256>",
                "full_file_identity": ["source_sha256"],
                "full_file_semantics": "exact source blob identity independent of benchmark project and repository context",
                "hash_prefix_length": SOURCE_UNIT_HASH_PREFIX_LENGTH,
                "collision_policy": "fail_closed",
            },
        },
        "inputs": {
            "tree_manifest_sha256": sha256_file(tree_manifest_path),
            "file_info_sha256": sha256_file(v01_dir / "file_info.json"),
            "canonical_split_sha256": {
                split: sha256_file(canonical_dir / CLASSIFICATION_FILES[split])
                for split in SPLITS
            },
            "v0.1_classification_sha256": {
                split: sha256_file(v01_dir / CLASSIFICATION_FILES[split])
                for split in SPLITS
            },
        },
        "counts": count_summary,
        "count_invariants": count_invariants,
        "outputs": {
            "source_units": {
                "path": "primevul_source_units.jsonl",
                "rows": unit_count,
                "sha256": unit_sha256,
            },
            "sample_context": {
                "path": "primevul_sample_source_context.jsonl",
                "rows": sample_count,
                "sha256": sample_sha256,
            },
        },
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "source_context_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--canonical-dir", type=Path, required=True)
    parser.add_argument("--v01-dir", type=Path, required=True)
    parser.add_argument("--file-root", type=Path, required=True)
    parser.add_argument("--tree-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    manifest = build(
        args.canonical_dir.resolve(),
        args.v01_dir.resolve(),
        args.file_root.resolve(),
        args.tree_manifest.resolve(),
        args.output_dir.resolve(),
    )
    print(
        json.dumps(
            {
                "status": "PASS",
                "samples": manifest["counts"]["samples"]["total"],
                "full_file": manifest["counts"]["samples"]["source_mode"]["full_file"],
                "snippet_fallback": manifest["counts"]["snippet_fallback"]["total"],
                "source_units": manifest["counts"]["source_units"]["total"],
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
