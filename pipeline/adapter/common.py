from __future__ import annotations

from pathlib import Path
from typing import Any

from pipeline.artifact_io import sha256_file


def file_record(path: Path) -> dict[str, Any]:
    return {"size_bytes": path.stat().st_size, "sha256": sha256_file(path)}


def normalize_cwe(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or not all(
        isinstance(item, str) for item in values
    ):
        raise ValueError(f"unsupported cwe value: {value!r}")
    return list(dict.fromkeys(item for item in values if item))
