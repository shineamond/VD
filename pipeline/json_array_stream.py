"""Bounded-memory reader for a top-level JSON array of objects.

The standard JSON decoder loads whole documents. This reader retains only the
current record, which is necessary for multi-gigabyte upstream JSON arrays.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

READ_CHARS = 256 * 1024
MAX_RECORD_CHARS = 16 * 1024 * 1024


def iter_json_object_array(
    path: Path, *, max_record_chars: int = MAX_RECORD_CHARS
) -> Iterator[dict[str, Any]]:
    if max_record_chars < READ_CHARS:
        raise ValueError("max_record_chars must allow one read chunk")

    decoder = json.JSONDecoder()
    with path.open("r", encoding="utf-8") as handle:
        buffer = ""
        eof = False

        def fill() -> None:
            nonlocal buffer, eof
            chunk = handle.read(READ_CHARS)
            if chunk:
                buffer += chunk
            else:
                eof = True

        def peek() -> str | None:
            nonlocal buffer
            buffer = buffer.lstrip()
            while not buffer and not eof:
                fill()
                buffer = buffer.lstrip()
            return buffer[0] if buffer else None

        if peek() != "[":
            raise ValueError(f"{path}: expected a top-level JSON array")
        buffer = buffer[1:]
        index = 0
        after_comma = False

        while True:
            char = peek()
            if char == "]":
                if after_comma:
                    raise ValueError(f"{path}: trailing comma after record {index}")
                buffer = buffer[1:]
                if peek() is not None:
                    raise ValueError(f"{path}: trailing content after JSON array")
                return
            if char is None:
                raise ValueError(f"{path}: unterminated JSON array")

            while True:
                try:
                    value, consumed = decoder.raw_decode(buffer)
                    break
                except json.JSONDecodeError as exc:
                    if eof:
                        raise ValueError(
                            f"{path}: invalid JSON record {index}: {exc}"
                        ) from exc
                    if len(buffer) > max_record_chars:
                        raise ValueError(
                            f"{path}: record {index} exceeds size limit"
                        ) from exc
                    fill()
            if consumed > max_record_chars:
                raise ValueError(f"{path}: record {index} exceeds size limit")
            if not isinstance(value, dict):
                raise TypeError(f"{path}: record {index} must be an object")
            buffer = buffer[consumed:]
            yield value
            index += 1
            after_comma = False

            separator = peek()
            if separator == ",":
                buffer = buffer[1:]
                after_comma = True
                continue
            if separator == "]":
                buffer = buffer[1:]
                if peek() is not None:
                    raise ValueError(f"{path}: trailing content after JSON array")
                return
            raise ValueError(
                f"{path}: expected comma or closing bracket after record {index}"
            )
