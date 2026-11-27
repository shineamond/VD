"""Directed DDG SSL query sampling without positive/negative mask shortcuts.

For every query pair remove ALL semantic edges in BOTH directions, including
parallel CFG/CDG/DDG edges, then add reverse message relations downstream.
Negatives are sampled from the ORIGINAL directed non-DDG complement.
"""

from __future__ import annotations

import hashlib
import math
import random
from bisect import bisect_right

CORRUPTION_SEED_POLICY = "masked-ddg-v1_sha256_first8"


def corruption_seed(seed, epoch, sample_id):
    raw = f"masked-ddg-v1\0{seed}\0{epoch}\0{sample_id}".encode()
    return int.from_bytes(hashlib.sha256(raw).digest()[:8], "big")


def _rank(a, b, n):
    return a * (n - 1) + b - int(b > a)


def _unrank(rank, n):
    a, k = divmod(rank, n - 1)
    return a, k + int(k >= a)


def _complement_rank(k, excluded, capacity):
    lo, hi, want = 0, capacity - 1, k + 1
    while lo < hi:
        m = (lo + hi) // 2
        left = m + 1 - bisect_right(excluded, m)
        if left >= want:
            hi = m
        else:
            lo = m + 1
    return lo


def eligible(n, src, dst, typ):
    full = {(a, b) for a, b, t in zip(src, dst, typ) if t == 2 and a != b}
    return n >= 2 and bool(full) and len(full) < n * (n - 1)


def sample_mask(n, src, dst, typ, seed, rate=0.2, max_positive=32):
    if not (len(src) == len(dst) == len(typ)):
        raise ValueError("edge lengths disagree")
    if not 0 < rate <= 1 or max_positive < 1 or n < 0:
        raise ValueError("invalid SSL sampling policy")
    for a, b, t in zip(src, dst, typ):
        if (
            type(a) is not int
            or type(b) is not int
            or not (0 <= a < n and 0 <= b < n and t in (0, 1, 2))
        ):
            raise ValueError("invalid edge array")
    full = sorted({(a, b) for a, b, t in zip(src, dst, typ) if t == 2 and a != b})
    capacity = n * (n - 1)
    available = capacity - len(full)
    if not full or not available:
        return None
    rng = random.Random(seed)
    npos = min(max_positive, max(1, math.ceil(rate * len(full))))
    positives = rng.sample(full, npos)
    forbidden = sorted(_rank(a, b, n) for a, b in full)
    negative_ranks = rng.sample(range(available), min(npos, available))
    negatives = [_unrank(_complement_rank(k, forbidden, capacity), n) for k in negative_ranks]
    queries = [(a, b, 1) for a, b in positives] + [(a, b, 0) for a, b in negatives]
    rng.shuffle(queries)
    pairs = {(min(a, b), max(a, b)) for a, b, _ in queries}
    observed = [(a, b, t) for a, b, t in zip(src, dst, typ) if (min(a, b), max(a, b)) not in pairs]
    assert all((min(a, b), max(a, b)) not in pairs for a, b, _ in observed)
    return {
        "edge_src": [a for a, b, t in observed],
        "edge_dst": [b for a, b, t in observed],
        "edge_type": [t for a, b, t in observed],
        "query_src": [a for a, b, label in queries],
        "query_dst": [b for a, b, label in queries],
        "query_labels": [label for a, b, label in queries],
        "positive": len(positives),
        "negative": len(negatives),
    }
