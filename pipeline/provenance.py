from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any, Mapping

from pipeline.artifact_io import sha256_file


def source_identity_for_path(
    path: Path,
    component: str,
    *,
    version: int | str | None = None,
) -> dict[str, Any]:
    resolved = path.resolve()
    result: dict[str, Any] = {
        "component": component,
        "source_file": resolved.name,
        "source_sha256": sha256_file(resolved),
    }
    if version is not None:
        result["version"] = version
    return result


def source_identity(
    value: Any,
    component: str,
    *,
    version: int | str | None = None,
) -> dict[str, Any]:
    module = inspect.getmodule(value)
    try:
        source = inspect.getsourcefile(value)
    except TypeError:
        source = None
    if source is None and module is not None:
        source = getattr(module, "__file__", None)
    if source is None:
        raise RuntimeError(f"cannot resolve source file for {component}")
    return source_identity_for_path(
        Path(source),
        component,
        version=version,
    )


def merge_source_closure(
    base: Mapping[str, Any] | None = None,
    /,
    **entries: dict[str, Any],
) -> dict[str, Any]:
    result = dict(base or {})
    duplicate = sorted(set(result).intersection(entries))
    if duplicate:
        raise ValueError(f"duplicate provenance source keys: {duplicate}")
    result.update(entries)
    return result
