"""Memory-mapped prepared JSONL with global length buckets across full splits.

Unlike a small local shuffle buffer, this randomizes all length-compatible
batches globally per seed/epoch while avoiding excessive padding and loading
the entire source/code collection into Python objects.
"""

from __future__ import annotations

import json
import mmap
import os
import random
from collections import defaultdict
from pathlib import Path

import numpy as np

from pipeline.pdbert.batching import CEILINGS


def build_index(path: Path):
    offsets = [0]
    lengths = []
    with path.open("rb") as f:
        for line in f:
            if not line.strip():
                raise ValueError("prepared JSONL contains empty line")
            row = json.loads(line)
            n = len(row["input_ids"])
            if not 2 <= n <= 512:
                raise ValueError("invalid length for indexed PDBERT input")
            lengths.append(n)
            offsets.append(offsets[-1] + len(line))
    if not lengths:
        raise ValueError("cannot index an empty model split")
    for suffix, array in (
        ("offsets", np.asarray(offsets, dtype="<u8")),
        ("lengths", np.asarray(lengths, dtype="<u2")),
    ):
        target = path.with_suffix("." + suffix + ".npy")
        tmp = target.with_suffix(".tmp")
        try:
            with tmp.open("wb") as f:
                np.save(f, array, allow_pickle=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)
    return len(lengths)


def indexed_batches(
    path: Path, *, batch_size, seed=0, shuffle=True
):
    offsets_file = path.with_suffix(".offsets.npy")
    lengths_file = path.with_suffix(".lengths.npy")
    offsets = np.load(offsets_file, mmap_mode="r", allow_pickle=False)
    lengths = np.load(lengths_file, mmap_mode="r", allow_pickle=False)
    if not (
        len(offsets) == len(lengths) + 1
        and int(offsets[0]) == 0
        and int(offsets[-1]) == path.stat().st_size
    ):
        raise ValueError("prepared mmap offset index corrupt or stale")
    if not (0 < len(lengths) and batch_size > 0):
        raise ValueError("invalid indexed batches")
    buckets = defaultdict(list)
    for index, length in enumerate(lengths):
        length = int(length)
        if not 2 <= length <= 512:
            raise ValueError("invalid indexed prepared length")
        ceiling = next(c for c in CEILINGS if length <= c)
        buckets[ceiling].append(index)
    rng = random.Random(seed)
    batches = []
    for ceiling in CEILINGS:
        members = buckets[ceiling]
        if shuffle:
            rng.shuffle(members)
        members.sort(key=lambda i: int(lengths[i]))
        current = []
        for index in members:
            if current and len(current) + 1 > batch_size:
                batches.append(current)
                current = []
            current.append(index)
        if current:
            batches.append(current)
    if shuffle:
        rng.shuffle(batches)
    with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        for batch in batches:
            yield [json.loads(mm[int(offsets[i]) : int(offsets[i + 1])]) for i in batch]
