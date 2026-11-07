"""DeepDFA GGNN with fixed-order PyTorch reductions (no DGL or CUDA atomics).

The aggregation's custom adjoint uses the reverse CSR neighbor table, avoiding
index_add/scatter_add even in backward. Every reduction has a stable order.
This preserves the single-edge-type DGL GatedGraphConv + attention architecture.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import numpy as np
import torch
from torch import nn

IMPLEMENTATION = {"name": "deepdfa_model", "version": 4}
FEATURE_KEYS = ("api", "datatype", "literal", "operator")
_MAX_ROWS_PER_BLOCK = 128
_MAX_PADDED_EDGES_PER_BLOCK = 8192


@dataclass(frozen=True)
class NeighborBlock:
    start: int
    indices: torch.Tensor  # [target nodes, padded maximum neighbor count]
    mask: torch.Tensor  # padding positions are False


@dataclass(frozen=True)
class BatchedCFGGraph:
    graph_ptr: tuple[int, ...]  # complete node offsets
    incoming: tuple[NeighborBlock, ...]
    outgoing: tuple[NeighborBlock, ...]

    @property
    def num_nodes(self) -> int:
        return self.graph_ptr[-1]


def _fixed_neighbor_blocks(
    source: np.ndarray,
    target: np.ndarray,
    *,
    node_count: int,
    device: torch.device | str,
) -> tuple[NeighborBlock, ...]:
    """Stable CSR adjacency, padded in bounded chunks for deterministic sum."""
    if source.shape != target.shape or source.ndim != 1:
        raise ValueError("DeepDFA edges must be flat and aligned")
    if np.any(source < 0) or np.any(target < 0) or np.any(source >= node_count) or np.any(target >= node_count):
        raise ValueError("DeepDFA edge endpoint outside graph")
    order = np.lexsort((np.arange(len(target), dtype=np.int64), target))
    ordered_source = source[order]
    degrees = np.bincount(target, minlength=node_count)
    ptr = np.empty(node_count + 1, dtype=np.int64)
    ptr[0] = 0
    np.cumsum(degrees, out=ptr[1:])
    result: list[NeighborBlock] = []
    start = 0
    while start < node_count:
        end = start
        max_degree = 0
        while end < node_count and end - start < _MAX_ROWS_PER_BLOCK:
            candidate = max(max_degree, int(degrees[end]))
            if end > start and (end - start + 1) * candidate > _MAX_PADDED_EDGES_PER_BLOCK:
                break
            max_degree = candidate
            end += 1
        width = max(1, max_degree)
        indices = np.zeros((end - start, width), dtype=np.int64)
        mask = np.zeros((end - start, width), dtype=np.bool_)
        for row, node in enumerate(range(start, end)):
            first, last = int(ptr[node]), int(ptr[node + 1])
            count = last - first
            indices[row, :count] = ordered_source[first:last]
            mask[row, :count] = True
        result.append(NeighborBlock(
            start=start,
            indices=torch.from_numpy(indices).to(device=device),
            mask=torch.from_numpy(mask).to(device=device),
        ))
        start = end
    return tuple(result)


def build_batched_cfg(
    *,
    edge_src: np.ndarray,
    edge_dst: np.ndarray,
    graph_ptr: Sequence[int],
    device: torch.device | str,
) -> BatchedCFGGraph:
    pointers = tuple(int(v) for v in graph_ptr)
    if len(pointers) < 2 or pointers[0] != 0 or any(b <= a for a, b in zip(pointers, pointers[1:])):
        raise ValueError("DeepDFA graph pointers must strictly increase from zero")
    source = np.asarray(edge_src, dtype=np.int64)
    target = np.asarray(edge_dst, dtype=np.int64)
    if source.size == 0:
        raise ValueError("DeepDFA graph has no edges")
    nodes = pointers[-1]
    return BatchedCFGGraph(
        graph_ptr=pointers,
        incoming=_fixed_neighbor_blocks(source, target, node_count=nodes, device=device),
        outgoing=_fixed_neighbor_blocks(target, source, node_count=nodes, device=device),
    )


def _ordered_sum(values: torch.Tensor, blocks: tuple[NeighborBlock, ...]) -> torch.Tensor:
    """No atomics: gather and reduce a fixed neighbor order per destination."""
    parts = []
    for block in blocks:
        gathered = values.index_select(0, block.indices.reshape(-1))
        gathered = gathered.reshape(*block.indices.shape, values.shape[1])
        gathered = gathered.masked_fill(~block.mask.unsqueeze(-1), 0)
        parts.append(gathered.sum(dim=1))
    return torch.cat(parts, dim=0)


class _FixedOrderSum(torch.autograd.Function):
    @staticmethod
    def forward(ctx, values: torch.Tensor, incoming: tuple[NeighborBlock, ...],
                outgoing: tuple[NeighborBlock, ...]) -> torch.Tensor:
        ctx.outgoing = outgoing
        return _ordered_sum(values, incoming)

    @staticmethod
    def backward(ctx, gradient: torch.Tensor):
        # Transposed adjacency; never rely on atomic CUDA scatter in backward.
        return _ordered_sum(gradient, ctx.outgoing), None, None


class DeterministicGatedGraphConv(nn.Module):
    """DGL's single-edge-type GatedGraphConv equations with deterministic sum."""

    def __init__(self, dim: int, n_steps: int) -> None:
        super().__init__()
        self.linears = nn.ModuleList([nn.Linear(dim, dim)])
        self.gru = nn.GRUCell(dim, dim)
        self.n_steps = n_steps

    def forward(self, graph: BatchedCFGGraph, features: torch.Tensor) -> torch.Tensor:
        state = features
        for _ in range(self.n_steps):
            messages = self.linears[0](state)  # bias once per edge after gathering
            aggregated = _FixedOrderSum.apply(messages, graph.incoming, graph.outgoing)
            state = self.gru(aggregated, state)
        return state


class DeterministicGlobalAttentionPooling(nn.Module):
    """Same gate-softmax-weighted-sum formula as DGL GlobalAttentionPooling."""

    def __init__(self, dim: int) -> None:
        super().__init__()
        self.gate_nn = nn.Linear(dim, 1)

    def forward(self, graph: BatchedCFGGraph, features: torch.Tensor) -> torch.Tensor:
        gate = self.gate_nn(features).squeeze(-1)
        pooled = []
        for first, last in zip(graph.graph_ptr, graph.graph_ptr[1:]):
            weights = torch.softmax(gate[first:last], dim=0)
            pooled.append((features[first:last] * weights.unsqueeze(-1)).sum(dim=0))
        return torch.stack(pooled, dim=0)


class DeepDFAGGNN(nn.Module):
    """DeepDFA four-feature GGNN and three-layer classifier."""

    def __init__(
        self, *, input_dim: int = 1002, embedding_dim: int = 32,
        n_steps: int = 5, num_output_layers: int = 3,
        feature_keys: Sequence[str] = FEATURE_KEYS,
    ) -> None:
        super().__init__()
        if tuple(feature_keys) != FEATURE_KEYS:
            raise ValueError("DeepDFA feature order must be api,datatype,literal,operator")
        if input_dim <= 2 or embedding_dim <= 0 or n_steps <= 0 or num_output_layers <= 0:
            raise ValueError("invalid DeepDFA model dimensions")
        self.input_dim = int(input_dim)
        self.embedding_dim = int(embedding_dim)
        self.n_steps = int(n_steps)
        self.num_output_layers = int(num_output_layers)
        self.feature_keys = tuple(feature_keys)
        self.all_embeddings = nn.ModuleDict({
            key: nn.Embedding(input_dim, embedding_dim) for key in FEATURE_KEYS
        })
        graph_dim = embedding_dim * len(FEATURE_KEYS)
        self.ggnn = DeterministicGatedGraphConv(graph_dim, n_steps)
        out_dim = 2 * graph_dim
        self.pooling = DeterministicGlobalAttentionPooling(out_dim)
        layers: list[nn.Module] = []
        for index in range(num_output_layers):
            layers.append(nn.Linear(out_dim, 1 if index == num_output_layers - 1 else out_dim))
            if index != num_output_layers - 1:
                layers.append(nn.ReLU())
        self.output_layer = nn.Sequential(*layers)

    def forward(self, graph: BatchedCFGGraph, categorical_features: torch.Tensor) -> torch.Tensor:
        if categorical_features.ndim != 2 or categorical_features.shape[1] != 4:
            raise ValueError("categorical_features must be [nodes,4]")
        if categorical_features.dtype != torch.long:
            categorical_features = categorical_features.long()
        if bool(torch.any(categorical_features < 0)) or bool(torch.any(categorical_features >= self.input_dim)):
            raise ValueError("categorical feature ID out of range")
        if graph.num_nodes != categorical_features.shape[0]:
            raise ValueError("graph/node-feature count mismatch")
        embeds = torch.cat([
            self.all_embeddings[key](categorical_features[:, i])
            for i, key in enumerate(FEATURE_KEYS)
        ], dim=1)
        hidden = self.ggnn(graph, embeds)
        pooled = self.pooling(graph, torch.cat([hidden, embeds], dim=1))
        return self.output_layer(pooled).squeeze(-1)
