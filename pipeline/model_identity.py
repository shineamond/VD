from __future__ import annotations

from pathlib import Path
from typing import Any

from pipeline.artifact_io import sha256_file


IMPLEMENTATION = {"name": "model_identity", "version": 1}


def model_tree(model_dir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted(p for p in model_dir.rglob("*") if p.is_file()):
        relative = path.relative_to(model_dir)
        if ".cache" in relative.parts or relative.as_posix() in {
            ".gitattributes",
            "README.md",
        }:
            continue
        rows.append(
            {
                "path": relative.as_posix(),
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    if not rows:
        raise ValueError(f"empty model directory: {model_dir}")
    return rows
