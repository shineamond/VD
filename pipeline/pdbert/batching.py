"""Deterministic length buckets; dynamic padding and B*L² attention budget."""

from __future__ import annotations

import random
from collections import defaultdict
from pathlib import Path

from pipeline.pdbert.common import rows

CEILINGS = (16, 32, 64, 128, 256, 384, 512)


def plan_batches(
    records, *, batch_size, attention_budget=None, long_batch=None, seed=0, shuffle=True
):
    if (
        batch_size < 1
        or (attention_budget is not None and attention_budget < 1)
        or (long_batch is not None and long_batch < 1)
    ):
        raise ValueError("positive batch limits required")
    buckets = defaultdict(list)
    for row in records:
        length = len(row["input_ids"])
        if length < 2 or length > 512:
            raise ValueError("invalid prepared token length")
        ceiling = next(c for c in CEILINGS if length <= c)
        buckets[ceiling].append(row)
    rng = random.Random(seed)
    sequences = []
    for ceiling in CEILINGS:
        members = buckets[ceiling]
        members.sort(key=lambda row: (len(row["input_ids"]), row["id"]))
        current, maxlen = [], 0
        for row in members:
            newmax = max(maxlen, len(row["input_ids"]))
            limit = min(batch_size, long_batch) if ceiling > 128 and long_batch is not None else batch_size
            if current and (
                len(current) + 1 > limit
                or (attention_budget is not None and (len(current) + 1) * newmax * newmax > attention_budget)
            ):
                sequences.append(current)
                current, maxlen = [], 0
            current.append(row)
            maxlen = max(maxlen, len(row["input_ids"]))
        if current:
            sequences.append(current)
    if shuffle:
        rng.shuffle(sequences)
    return sequences


def stream_batches(
    path: Path,
    *,
    batch_size,
    seed=0,
    shuffle=True,
    buffer_rows=1024,
):
    if buffer_rows < batch_size:
        raise ValueError("buffer_rows must cover one full batch")
    buffer = []
    chunk = 0
    for row in rows(path):
        buffer.append(row)
        if len(buffer) == buffer_rows:
            yield from plan_batches(
                buffer,
                batch_size=batch_size,
                seed=seed + chunk,
                shuffle=shuffle,
            )
            chunk += 1
            buffer = []
    if buffer:
        yield from plan_batches(
            buffer,
            batch_size=batch_size,
            seed=seed + chunk,
            shuffle=shuffle,
        )


def collate(items, *, pad_id, torch, device):
    n, limit = len(items), max(len(row["input_ids"]) for row in items)
    token = torch.full((n, limit), pad_id, dtype=torch.long)
    mask = torch.zeros((n, limit), dtype=torch.long)
    incidence_node, incidence_owner, incidence_position = [], [], []
    graph_owners, src, dst, rel, edge_label = [], [], [], [], []
    has_graph = []
    next_node = 0
    for owner, row in enumerate(items):
        seq = row["input_ids"]
        token[owner, : len(seq)] = torch.as_tensor(seq, dtype=torch.long)
        mask[owner, : len(seq)] = 1
        for local, positions in enumerate(row["node_tokens"]):
            for pos in positions:
                if not 0 < pos < len(seq) - 1:
                    raise ValueError("node incidence includes padding or BOS/EOS")
                incidence_node.append(next_node + local)
                incidence_owner.append(owner)
                incidence_position.append(pos)
            graph_owners.append(owner)
        if not (
            len(row["edge_src"])
            == len(row["edge_dst"])
            == len(row["edge_type"])
            == len(row["edge_label"])
        ):
            raise ValueError("graph edge/CFG label arrays differ")
        for a, b, t, lbl in zip(
            row["edge_src"], row["edge_dst"], row["edge_type"], row["edge_label"]
        ):
            if not (
                0 <= a < len(row["node_tokens"])
                and 0 <= b < len(row["node_tokens"])
                and t in (0, 1, 2)
                and type(lbl) is int
                and 0 <= lbl <= 5
                and (t == 0 or lbl == 0)
            ):
                raise ValueError("invalid prepared graph edge or CFG label")
            src.append(next_node + a)
            dst.append(next_node + b)
            rel.append(t)
            edge_label.append(lbl)
        next_node += len(row["node_tokens"])
        has_graph.append(bool(row["graph_present"]) and bool(row["node_tokens"]))
    result = {
        "input_ids": token.to(device),
        "attention_mask": mask.to(device),
        "inc_node": torch.tensor(incidence_node, dtype=torch.long, device=device),
        "inc_owner": torch.tensor(incidence_owner, dtype=torch.long, device=device),
        "inc_position": torch.tensor(incidence_position, dtype=torch.long, device=device),
        "graph_owners": torch.tensor(graph_owners, dtype=torch.long, device=device),
        "edge_src": torch.tensor(src, dtype=torch.long, device=device),
        "edge_dst": torch.tensor(dst, dtype=torch.long, device=device),
        "edge_type": torch.tensor(rel, dtype=torch.long, device=device),
        "edge_label": torch.tensor(edge_label, dtype=torch.long, device=device),
        "graph_present": torch.tensor(has_graph, dtype=torch.bool, device=device),
        "ids": [row["id"] for row in items],
    }
    if all("label" in row for row in items):
        result["labels"] = torch.tensor(
            [row["label"] for row in items], dtype=torch.float32, device=device
        )
    elif any("label" in row for row in items):
        raise ValueError("mixed labels and label-blind records in same batch")
    return result


def padding_statistics(batch):
    total = sum(len(row["input_ids"]) for row in batch)
    return total, len(batch) * max(len(row["input_ids"]) for row in batch)
