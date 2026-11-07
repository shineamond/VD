from __future__ import annotations

from typing import Sequence

import torch
from torch import Tensor, nn
import torch.nn.functional as F


class MaskGAEEncoder(nn.Module):
    def __init__(
        self,
        *,
        in_channels: int = 768,
        encoder_channels: int = 128,
        hidden_channels: int = 64,
        dropout: float = 0.8,
    ) -> None:
        super().__init__()
        from torch_geometric.nn import GCNConv

        self.layers = nn.ModuleList([
            GCNConv(in_channels, encoder_channels, cached=False,
                    normalize=True, add_self_loops=True),
            GCNConv(encoder_channels, hidden_channels, cached=False,
                    normalize=True, add_self_loops=True),
        ])
        self.norms = nn.ModuleList(
            [nn.BatchNorm1d(encoder_channels), nn.BatchNorm1d(hidden_channels)]
        )
        self.dropout = nn.Dropout(dropout)
        self.activation = nn.ELU()

    @property
    def output_channels(self) -> int:
        return int(self.layers[-1].out_channels)

    @property
    def concatenated_channels(self) -> int:
        return int(sum(layer.out_channels for layer in self.layers))

    def reset_parameters(self) -> None:
        for layer in self.layers:
            layer.reset_parameters()
        for norm in self.norms:
            norm.reset_parameters()

    def forward_layers(self, x: Tensor, edge_index: Tensor) -> list[Tensor]:
        outputs: list[Tensor] = []
        for layer, norm in zip(self.layers, self.norms):
            x = self.dropout(x)
            x = layer(x, edge_index)
            if x.shape[0] > 1 or not self.training:
                x = norm(x)
            else:
                # BatchNorm cannot estimate batch variance for a one-node graph
                # in training mode. Using running stats preserves the node and
                # avoids dropping valid singleton program graphs.
                x = F.batch_norm(
                    x,
                    norm.running_mean,
                    norm.running_var,
                    norm.weight,
                    norm.bias,
                    training=False,
                    momentum=0.0,
                    eps=norm.eps,
                )
            x = self.activation(x)
            outputs.append(x)
        return outputs

    def forward(self, x: Tensor, edge_index: Tensor) -> Tensor:
        return self.forward_layers(x, edge_index)[-1]

    @torch.no_grad()
    def get_embedding(self, x: Tensor, edge_index: Tensor, mode: str = "cat") -> Tensor:
        if mode not in {"cat", "last"}:
            raise ValueError(mode)
        self.eval()
        outputs = self.forward_layers(x, edge_index)
        return torch.cat(outputs, dim=-1) if mode == "cat" else outputs[-1]


class _MLP(nn.Module):
    def __init__(
        self,
        *,
        in_channels: int,
        hidden_channels: int,
        out_channels: int,
        dropout: float,
        final_activation: bool,
    ) -> None:
        super().__init__()
        self.first = nn.Linear(in_channels, hidden_channels)
        self.last = nn.Linear(hidden_channels, out_channels)
        self.dropout = nn.Dropout(dropout)
        self.activation = nn.ReLU()
        self.final_activation = final_activation

    def reset_parameters(self) -> None:
        self.first.reset_parameters()
        self.last.reset_parameters()

    def forward(self, x: Tensor) -> Tensor:
        x = self.dropout(x)
        x = self.activation(self.first(x))
        x = self.last(x)
        if self.final_activation:
            x = self.activation(x)
        return x


class EdgeDecoder(nn.Module):
    def __init__(
        self,
        *,
        in_channels: int = 64,
        hidden_channels: int = 32,
        dropout: float = 0.2,
    ) -> None:
        super().__init__()
        self.mlp = _MLP(
            in_channels=2 * in_channels,
            hidden_channels=hidden_channels,
            out_channels=1,
            dropout=dropout,
            final_activation=False,
        )

    def reset_parameters(self) -> None:
        self.mlp.reset_parameters()

    def forward(self, z: Tensor, edges: Tensor) -> Tensor:
        if edges.ndim != 2 or edges.shape[0] != 2:
            raise ValueError("edges must have shape [2,E]")
        pair = torch.cat((z[edges[0]], z[edges[1]]), dim=-1)
        return self.mlp(pair).squeeze(-1)


class DegreeDecoder(nn.Module):
    """Original MaskGAE node-degree decoder: Linear -> Dropout -> ReLU."""

    def __init__(
        self, *, in_channels: int = 64,
        hidden_channels: int = 32, dropout: float = 0.2,
    ) -> None:
        super().__init__()
        self.first = nn.Linear(in_channels, hidden_channels)
        self.last = nn.Linear(hidden_channels, 1)
        self.dropout = nn.Dropout(dropout)
        self.activation = nn.ReLU()

    def reset_parameters(self) -> None:
        self.first.reset_parameters()
        self.last.reset_parameters()

    def forward(self, z: Tensor) -> Tensor:
        x = self.activation(self.dropout(self.first(z)))
        return self.activation(self.last(x)).squeeze(-1)


class MaskGAEModel(nn.Module):
    def __init__(
        self,
        *,
        in_channels: int = 768,
        encoder_channels: int = 128,
        hidden_channels: int = 64,
        encoder_dropout: float = 0.8,
        decoder_channels: int = 32,
        decoder_dropout: float = 0.2,
    ) -> None:
        super().__init__()
        self.encoder = MaskGAEEncoder(
            in_channels=in_channels,
            encoder_channels=encoder_channels,
            hidden_channels=hidden_channels,
            dropout=encoder_dropout,
        )
        self.edge_decoder = EdgeDecoder(
            in_channels=hidden_channels,
            hidden_channels=decoder_channels,
            dropout=decoder_dropout,
        )
        self.degree_decoder = DegreeDecoder(
            in_channels=hidden_channels,
            hidden_channels=decoder_channels,
            dropout=decoder_dropout,
        )

    def reset_parameters(self) -> None:
        self.encoder.reset_parameters()
        self.edge_decoder.reset_parameters()
        self.degree_decoder.reset_parameters()

    def forward(self, x: Tensor, visible_edges: Tensor) -> Tensor:
        return self.encoder(x, visible_edges)


def maskgae_loss(
    *,
    model: MaskGAEModel,
    x: Tensor,
    visible_edges: Tensor,
    positive_edges: Tensor,
    negative_edges: Tensor,
    masked_degree: Tensor,
    degree_alpha: float,
    negative_weights: Tensor,
) -> tuple[Tensor, dict[str, Tensor]]:
    if negative_weights.shape != (negative_edges.shape[1],):
        raise ValueError("negative weights must align with sampled directed nonedges")
    if positive_edges.numel() == 0:
        raise ValueError("MaskGAE loss requires at least one masked positive edge")

    z = model(x, visible_edges)
    pos_logits = model.edge_decoder(z, positive_edges)
    neg_logits = model.edge_decoder(z, negative_edges)
    edge_loss = (
        F.binary_cross_entropy_with_logits(pos_logits, torch.ones_like(pos_logits))
        + (
            F.binary_cross_entropy_with_logits(
                neg_logits, torch.zeros_like(neg_logits), reduction="none"
            ) * negative_weights
        ).sum() / positive_edges.shape[1]
    )
    degree_pred = model.degree_decoder(z)
    degree_loss = F.mse_loss(degree_pred, masked_degree)
    total = edge_loss + float(degree_alpha) * degree_loss
    return total, {
        "edge_loss": edge_loss.detach(),
        "degree_loss": degree_loss.detach(),
    }


def graph_mean_pool(node_embedding: Tensor, graph_ptr: Tensor) -> Tensor:
    if graph_ptr.ndim != 1 or graph_ptr.numel() < 2:
        raise ValueError("graph_ptr must contain at least [0,end]")
    pooled: list[Tensor] = []
    for index in range(int(graph_ptr.numel() - 1)):
        start = int(graph_ptr[index])
        end = int(graph_ptr[index + 1])
        if end <= start:
            raise ValueError("empty graph is not allowed")
        pooled.append(node_embedding[start:end].mean(dim=0))
    return torch.stack(pooled, dim=0)
