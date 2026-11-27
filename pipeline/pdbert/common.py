"""Pure helpers shared by the isolated PDBERT experiment lane."""

from __future__ import annotations

import hashlib
import json
import os
import random
import time
from pathlib import Path


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(4 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def json_hash(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def atomic_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name("." + path.name + "." + str(os.getpid()) + ".tmp")
    try:
        tmp.write_text(
            json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def atomic_torch(torch, path: Path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name("." + path.name + "." + str(os.getpid()) + ".tmp")
    try:
        torch.save(payload, tmp)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def rows(path: Path):
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def ids(path: Path) -> list[str]:
    values = [s.strip() for s in path.read_text(encoding="utf-8").splitlines() if s.strip()]
    if len(values) != len(set(values)) or not values:
        raise ValueError(f"nonempty unique ids required in {path}")
    return values


def safe_model_identity(root: Path):
    required = (
        "config.json",
        "pytorch_model.bin",
        "vocab.json",
        "merges.txt",
        "tokenizer_config.json",
        "special_tokens_map.json",
    )
    return {name: digest(root / name) for name in required}


def set_seed(seed, torch):
    random.seed(seed)
    import numpy as np

    np.random.seed(seed % (2**32))
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def configure_math_precision(torch, precision):
    """FP32 means real FP32 matmul (not TF32); BF16 is explicit autocast."""
    if precision == "fp32":
        torch.set_float32_matmul_precision("highest")
        torch.backends.cuda.matmul.allow_tf32 = False
        torch.backends.cudnn.allow_tf32 = False


def device_precision(precision, device, torch):
    if precision not in ("fp32", "bf16"):
        raise ValueError("precision must be fp32 or bf16")
    if precision == "bf16":
        if not str(device).startswith("cuda") or not torch.cuda.is_bf16_supported():
            raise ValueError("BF16 requested but CUDA BF16 is unavailable")
    from contextlib import nullcontext

    return lambda: (
        torch.autocast(device_type="cuda", dtype=torch.bfloat16)
        if precision == "bf16"
        else nullcontext()
    )


def sync(device, torch):
    if str(device).startswith("cuda"):
        torch.cuda.synchronize()


def timestamp():
    return time.time()
