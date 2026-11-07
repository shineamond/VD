from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

from pipeline.artifact_io import sha256_file


def atomic_torch_save(torch: Any, path: Path, payload: Mapping[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    if temp.exists():
        temp.unlink()
    torch.save(payload, temp)
    with temp.open("rb") as handle:
        os.fsync(handle.fileno())
    os.replace(temp, path)
    return sha256_file(path)


def load_torch_payload(
    torch: Any,
    path: Path,
    *,
    map_location: str = "cpu",
) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(path)
    payload = torch.load(path, map_location=map_location, weights_only=False)
    if not isinstance(payload, dict):
        raise TypeError(f"{path}: expected checkpoint dictionary")
    return payload


def require_run_identity(
    payload: Mapping[str, Any],
    expected_run_identity_sha256: str,
    *,
    context: str = "checkpoint",
) -> None:
    if payload.get("run_identity_sha256") != expected_run_identity_sha256:
        raise ValueError(f"{context} run identity mismatch")


def load_verified_torch_payload(
    torch: Any,
    path: Path,
    *,
    run_identity_sha256: str,
    map_location: str = "cpu",
    context: str = "checkpoint",
) -> dict[str, Any]:
    payload = load_torch_payload(
        torch,
        path,
        map_location=map_location,
    )
    require_run_identity(
        payload,
        run_identity_sha256,
        context=context,
    )
    return payload
