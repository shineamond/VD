from __future__ import annotations

import subprocess
from typing import Any


IMPLEMENTATION = {"name": "runtime_identity", "version": 1}


def base_package_version(value: str) -> str:
    return value.split("+", 1)[0]


def _nvidia_driver_version() -> str:
    proc = subprocess.run(
        [
            "nvidia-smi",
            "--query-gpu=driver_version",
            "--format=csv,noheader",
            "--id=0",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "CUDA selected but nvidia-smi driver query failed: "
            + proc.stderr.strip()[-500:]
        )
    values = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if len(values) != 1:
        raise RuntimeError(f"unexpected nvidia-smi driver response: {values!r}")
    return values[0]


def runtime_device_identity(torch: Any, device: str) -> dict[str, Any]:
    if device == "cpu":
        return {
            "type": "cpu",
            "torch_cuda_available": bool(torch.cuda.is_available()),
        }
    if device != "cuda":
        raise ValueError("device must be cpu or cuda")
    if not torch.cuda.is_available() or torch.cuda.device_count() < 1:
        raise RuntimeError("CUDA requested but no CUDA device is available")
    props = torch.cuda.get_device_properties(0)
    capability = torch.cuda.get_device_capability(0)
    cudnn_version = (
        int(torch.backends.cudnn.version())
        if torch.backends.cudnn.is_available()
        and torch.backends.cudnn.version() is not None
        else None
    )
    return {
        "type": "cuda",
        "index": 0,
        "name": torch.cuda.get_device_name(0),
        "compute_capability": [int(capability[0]), int(capability[1])],
        "total_memory_bytes": int(props.total_memory),
        "torch_cuda_build": torch.version.cuda,
        "cudnn_version": cudnn_version,
        "nvidia_driver_version": _nvidia_driver_version(),
    }
