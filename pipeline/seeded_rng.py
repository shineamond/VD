"""Shared, bit-exact deterministic PCG64 seed for model-training runtimes."""
from __future__ import annotations

import hashlib

import numpy as np


def seed64(*parts: object) -> int:
    """SHA-256 of unit-separated UTF-8 components, using first 64 bits."""
    payload = "\x1f".join(str(part) for part in parts).encode("utf-8")
    return int.from_bytes(hashlib.sha256(payload).digest()[:8], "big")


def rng(*parts: object) -> np.random.Generator:
    """Fresh NumPy PCG64 generator; same streams as prior local helpers."""
    return np.random.Generator(np.random.PCG64(seed64(*parts)))
