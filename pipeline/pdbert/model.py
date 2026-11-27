"""PDBERT contextual nodes + two-layer relational graph residual.

The same forward encoder is used for CLS and every statement. No independent
statement text encoder, graph degree, node type or edge-symbol shortcut.
"""

from __future__ import annotations

import torch
from torch import nn
from torch.nn import functional as F


class RelationLayer(nn.Module):
    def __init__(self, hidden=256, dropout=0.1):
        super().__init__()
        self.relations = nn.ModuleList(nn.Linear(hidden, hidden, bias=False) for _ in range(6))
        self.self_update = nn.Linear(hidden, hidden)
        self.norm = nn.LayerNorm(hidden)
        self.dropout = nn.Dropout(dropout)

    def forward(self, h, src, dst, rel):
        if h.shape[0] == 0:
            return h
        summed = torch.zeros_like(h)
        degrees = h.new_zeros((len(h), 1))
        for relation_id, transform in enumerate(self.relations):
            use = rel == relation_id
            s, d = src[use], dst[use]
            if s.numel():
                summed.index_add_(0, d, transform(h.index_select(0, s)))
                degrees.index_add_(0, d, h.new_ones((len(d), 1)))
        update = F.gelu(self.self_update(h) + summed / degrees.clamp_min(1))
        return self.norm(h + self.dropout(update))


class GraphBackbone(nn.Module):
    def __init__(self, encoder_hidden=768, hidden=256, depth=2, dropout=0.1):
        super().__init__()
        self.node_projection = nn.Linear(encoder_hidden, hidden)
        self.graph_layers = nn.ModuleList(RelationLayer(hidden, dropout) for _ in range(depth))

    def forward(self, nodes, src, dst, typ):
        h = self.node_projection(nodes)
        original_src, original_dst, original_type = src, dst, typ
        src = torch.cat((original_src, original_dst))
        dst = torch.cat((original_dst, original_src))
        typ = torch.cat((original_type * 2, original_type * 2 + 1))
        for layer in self.graph_layers:
            h = layer(h, src, dst, typ)
        return h


class PDBERTModel(nn.Module):
    def __init__(
        self, encoder, arm, graph_hidden=256, graph_depth=2, graph_dropout=0.1, head_dropout=0.3
    ):
        super().__init__()
        if arm not in ("A", "B", "C"):
            raise ValueError("arm must be A/B/C")
        self.arm = arm
        self.encoder = encoder
        hidden = int(encoder.config.hidden_size)
        # A/B/C initialize the head before graph layers under the same seed.
        self.head = nn.Sequential(
            nn.Dropout(head_dropout),
            nn.Linear(hidden, 256),
            nn.ReLU(),
            nn.Dropout(head_dropout),
            nn.Linear(256, 128),
            nn.ReLU(),
            nn.Dropout(head_dropout),
            nn.Linear(128, 1),
        )
        if arm != "A":
            self.graph = GraphBackbone(hidden, graph_hidden, graph_depth, graph_dropout)
            self.graph_to_cls = nn.Linear(graph_hidden, hidden)
            self.alpha = nn.Parameter(torch.zeros(()))

    def contextual_nodes(self, states, batch):
        count = int(batch["graph_owners"].numel())
        hidden = states.shape[-1]
        pooled = states.new_zeros((count, hidden))
        degrees = states.new_zeros((count, 1))
        if batch["inc_node"].numel():
            features = states[batch["inc_owner"], batch["inc_position"]]
            pooled.index_add_(0, batch["inc_node"], features)
            degrees.index_add_(0, batch["inc_node"], states.new_ones((len(features), 1)))
        return pooled / degrees.clamp_min(1)

    def forward(self, batch):
        states = self.encoder(
            input_ids=batch["input_ids"], attention_mask=batch["attention_mask"]
        ).last_hidden_state
        cls = states[:, 0]
        available = batch["graph_present"]
        if self.arm != "A":
            nodes = self.contextual_nodes(states, batch)
            graph_hidden = self.graph(
                nodes, batch["edge_src"], batch["edge_dst"], batch["edge_type"]
            )
            owners = batch["graph_owners"]
            sums = graph_hidden.new_zeros((len(cls), graph_hidden.shape[-1]))
            counts = graph_hidden.new_zeros((len(cls), 1))
            if len(owners):
                sums.index_add_(0, owners, graph_hidden)
                counts.index_add_(0, owners, graph_hidden.new_ones((len(owners), 1)))
            available = available & (counts[:, 0] > 0)
            graph = sums / counts.clamp_min(1)
            cls = cls + available.to(cls.dtype).unsqueeze(1) * torch.tanh(
                self.alpha
            ) * self.graph_to_cls(graph)
        logits = self.head(cls).squeeze(-1)
        return {
            "logits": logits,
            "graph_available": available,
            "alpha": None if self.arm == "A" else self.alpha,
        }


def load_official_encoder(model_dir):
    from transformers import RobertaConfig, RobertaModel

    from pipeline.pdbert.verify_model import verify_official_model

    verify_official_model(model_dir)
    path = str(model_dir)
    cfg = RobertaConfig.from_pretrained(path, local_files_only=True)
    if cfg.hidden_size != 768 or cfg.is_decoder or cfg.vocab_size != 50265:
        raise ValueError("official PDBERT base architecture expected")
    model = RobertaModel.from_pretrained(
        path, config=cfg, local_files_only=True, use_safetensors=False
    )
    # Match released PDBERT baseline: added <MLM> token has a new embedding.
    model.resize_token_embeddings(50266, mean_resizing=False)
    return model
