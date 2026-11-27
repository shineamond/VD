"""Seed-stable graph-only exploratory controls after visible-node induction.

Controls do NOT modify frozen prepared datasets, original graphs, node tokens,
sample IDs, labels, or the SSL cache. They are applied in downstream batches
for B/C and are identical across train epochs, VALID and label-blind TEST.
"""

from __future__ import annotations

import hashlib
import random

VALID_CONTROLS = ("normal", "no_edges", "shuffled_edges")


def graph_control(config):
    value = config.get("graph_control", "normal")
    if value not in VALID_CONTROLS:
        raise ValueError(f"graph_control must be one of {VALID_CONTROLS}, got {value!r}")
    return value


def apply_graph_control(row, *, control, seed):
    if control not in VALID_CONTROLS:
        raise ValueError(f"unsupported graph control: {control!r}")
    if type(seed) is not int or seed < 0:
        raise ValueError("graph-control seed must be nonnegative int")
    if control == "normal":
        return row
    out = dict(row)
    if control == "no_edges":
        for name in ("edge_src", "edge_dst", "edge_type", "edge_label"):
            out[name] = []
        out["graph_control"] = "no_edges"
        return out
    targets = list(row["edge_dst"])
    per_relation = {}
    for index, relation in enumerate(row["edge_type"]):
        per_relation.setdefault(int(relation), []).append(index)
    for relation, indices in sorted(per_relation.items()):
        material = f"pdbert-gr-edge-shuffle-v1\0{row['id']}\0{seed}\0{relation}".encode()
        rng = random.Random(int.from_bytes(hashlib.sha256(material).digest(), "big"))
        destinations = [targets[i] for i in indices]
        rng.shuffle(destinations)
        for index, value in zip(indices, destinations):
            targets[index] = value
    out["edge_dst"] = targets
    out["edge_shuffle_seed"] = seed
    out["shuffled_changed_endpoints"] = sum(a != b for a, b in zip(row["edge_dst"], targets))
    out["graph_control"] = "shuffled_edges"
    return out
