"""One-seed graph SSL, consuming only a separately completed TRAIN cache.

Final-budget transfer: projection/GNN only, never edge decoder; no VALID labels,
VALID embeddings or TEST samples are opened by this module.
"""

from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

from pipeline.pdbert.common import (
    atomic_json,
    atomic_torch,
    configure_math_precision,
    device_precision,
    digest,
    json_hash,
    read_json,
    set_seed,
    sync,
)
from pipeline.pdbert.ssl_sampling import (
    CORRUPTION_SEED_POLICY,
    corruption_seed,
    sample_mask,
)


def make_ssl_batch(graphs, *, seed, epoch, torch, device):

    features, src, dst, rel = [], [], [], []
    qsrc, qdst, qlabel, qowner = [], [], [], []
    offset = 0
    used = 0
    positive_queries = 0
    negative_queries = 0
    original_edges = 0
    remaining_edges = 0
    for graph in graphs:
        x = graph["node_features"]
        n = int(x.shape[0])
        if len(graph.get("edge_label", [])) != len(graph["edge_type"]):
            raise ValueError("SSL cache lost CFG parallel-edge labels")
        sample = sample_mask(
            n,
            graph["edge_src"],
            graph["edge_dst"],
            graph["edge_type"],
            corruption_seed(seed, epoch, graph["id"]),
        )
        if sample is None:
            continue
        positive_queries += sample["positive"]
        negative_queries += sample["negative"]
        original_edges += len(graph["edge_type"])
        remaining_edges += len(sample["edge_type"])
        features.append(x)
        src.extend(a + offset for a in sample["edge_src"])
        dst.extend(b + offset for b in sample["edge_dst"])
        rel.extend(sample["edge_type"])
        qsrc.extend(a + offset for a in sample["query_src"])
        qdst.extend(b + offset for b in sample["query_dst"])
        qlabel.extend(sample["query_labels"])
        qowner.extend([used] * len(sample["query_labels"]))
        offset += n
        used += 1
    if not used:
        return None
    return {
        "x": torch.cat(features).to(device),
        "src": torch.tensor(src, dtype=torch.long, device=device),
        "dst": torch.tensor(dst, dtype=torch.long, device=device),
        "rel": torch.tensor(rel, dtype=torch.long, device=device),
        "qsrc": torch.tensor(qsrc, dtype=torch.long, device=device),
        "qdst": torch.tensor(qdst, dtype=torch.long, device=device),
        "labels": torch.tensor(qlabel, dtype=torch.float32, device=device),
        "query_owner": torch.tensor(qowner, dtype=torch.long, device=device),
        "graphs": used,
        "stats": {
            "graph_exposures": used,
            "positive_queries": positive_queries,
            "negative_queries": negative_queries,
            "original_message_edges": original_edges,
            "remaining_message_edges": remaining_edges,
            "masked_message_edges_removed": original_edges - remaining_edges,
            "ineligible_skipped": len(graphs) - used,
            "optimizer_steps": 1,
        },
    }


def make_decoder(hidden_size: int, decoder_size: int = 128):
    import torch
    from torch import nn
    from torch.nn import functional as F

    class DirectedDDGDecoder(nn.Module):
        def __init__(self):
            super().__init__()
            self.source = nn.Linear(hidden_size, decoder_size)
            self.target = nn.Linear(hidden_size, decoder_size)
            self.bilinear = nn.Parameter(torch.empty(decoder_size, decoder_size))
            self.affine = nn.Linear(2 * decoder_size, 1)
            nn.init.xavier_uniform_(self.bilinear)

        def forward(self, h, src, dst):
            q = F.gelu(self.source(h.index_select(0, src)))
            k = F.gelu(self.target(h.index_select(0, dst)))
            return torch.einsum("bi,ij,bj->b", q, self.bilinear, k) + self.affine(
                torch.cat((q, k), dim=-1)
            ).squeeze(-1)

    return DirectedDDGDecoder()


def per_graph_mean_bce(logits, labels, query_owner, graph_count):
    """Each eligible graph contributes equally, not each query."""
    import torch
    from torch.nn import functional as F

    if graph_count < 1 or logits.ndim != 1 or labels.shape != logits.shape:
        raise ValueError("invalid SSL logits/labels/graph_count")
    if query_owner.ndim != 1 or query_owner.numel() != logits.numel():
        raise ValueError("query owner size mismatch")
    if (
        query_owner.numel() == 0
        or bool((query_owner < 0).any())
        or bool((query_owner >= graph_count).any())
    ):
        raise ValueError("SSL query owner index out of range")
    losses = F.binary_cross_entropy_with_logits(logits.float(), labels.float(), reduction="none")
    sums = losses.new_zeros(graph_count)
    counts = losses.new_zeros(graph_count)
    sums.index_add_(0, query_owner, losses)
    counts.index_add_(0, query_owner, torch.ones_like(losses))
    if bool((counts == 0).any()):
        raise ValueError("an eligible SSL graph has no queries")
    return (sums / counts).mean()


def _checkpoint_rng(torch, device):
    """Capture RNG streams used by CPU operations and CUDA dropout."""
    return {
        "torch_rng": torch.get_rng_state(),
        "torch_cuda_rng": (
            torch.cuda.get_rng_state(device=device) if str(device).startswith("cuda") else None
        ),
    }


def _restore_checkpoint_rng(torch, device, checkpoint):
    """Reject old CUDA checkpoints without enough state for deterministic resume."""
    if str(device).startswith("cuda") and checkpoint.get("torch_cuda_rng") is None:
        raise ValueError("SSL CUDA resume requires a saved CUDA RNG state")
    torch.set_rng_state(checkpoint["torch_rng"])
    if str(device).startswith("cuda"):
        torch.cuda.set_rng_state(checkpoint["torch_cuda_rng"], device=device)


def train(*, cache_dir, output_dir, seed, device, config, precision):
    import torch

    from pipeline.pdbert.cache import verify
    from pipeline.pdbert.model import GraphBackbone
    from pipeline.timing_ledger import phase

    if seed < 0:
        raise ValueError("negative seed")
    manifest = verify(cache_dir, deep=True)
    if manifest["identity"].get("training_labels_in_cache") is not False:
        raise ValueError("labeled or unknown SSL cache forbidden")
    arch = config["architecture"]
    sconf = config["ssl"]
    graph_arch = {key: arch[key] for key in ("graph_hidden", "graph_layers", "graph_dropout")}
    identity = {
        "kind": "pdbert_graph_ssl_v2",
        "seed": seed,
        "corruption_seed_policy": CORRUPTION_SEED_POLICY,
        "methodology": {
            "decoder": "directed_bilinear_affine_v1",
            "loss": "mean_of_per_graph_mean_BCEWithLogits",
            "optimizer": "Adam",
            "masking": "both_directions_all_relations_for_every_query_v1",
        },
        "cache_manifest_sha256": digest(cache_dir / "manifest.json"),
        "cache_identity_sha256": manifest["identity_sha256"],
        "config_sha256": json_hash({"architecture": graph_arch, "ssl": sconf}),
        "precision": precision,
    }
    if (output_dir / "_SSL_COMPLETE.json").exists():
        receipt = read_json(output_dir / "_SSL_COMPLETE.json")
        if (
            receipt["identity"] != identity
            or digest(output_dir / "transfer.pt") != receipt["transfer_sha256"]
        ):
            raise ValueError("completed SSL seed identity mismatch")
        print(f"SSL seed {seed}: already complete", flush=True)
        return receipt
    output_dir.mkdir(parents=True, exist_ok=True)
    set_seed(seed, torch)
    configure_math_precision(torch, precision)
    device_precision(precision, device, torch)
    graph = GraphBackbone(
        encoder_hidden=768,
        hidden=int(arch["graph_hidden"]),
        depth=int(arch["graph_layers"]),
        dropout=float(arch["graph_dropout"]),
    ).to(device)
    hidden = int(arch["graph_hidden"])
    decoder = make_decoder(hidden, int(sconf.get("decoder_hidden", 128))).to(device)
    optimizer = torch.optim.Adam(
        [*graph.parameters(), *decoder.parameters()],
        lr=float(sconf["lr"]),
        weight_decay=float(sconf["weight_decay"]),
    )
    stat_names = (
        "graph_exposures",
        "positive_queries",
        "negative_queries",
        "original_message_edges",
        "remaining_message_edges",
        "masked_message_edges_removed",
        "ineligible_skipped",
        "optimizer_steps",
    )
    stats_total = {name: 0 for name in stat_names}
    epochs_completed = 0
    full_epochs_completed = 0
    start_epoch = 0
    global_step = 0
    last = output_dir / "last.pt"
    if last.is_file():
        resume = torch.load(last, map_location="cpu", weights_only=True)
        if resume["identity"] != identity:
            raise ValueError("SSL resume identity differs; choose another output")
        graph.load_state_dict(resume["graph"])
        decoder.load_state_dict(resume["decoder"])
        optimizer.load_state_dict(resume["optimizer"])
        start_epoch = int(resume["epoch_completed"]) + 1
        global_step = int(resume["global_step"])
        if set(resume.get("stats_total", {})) != set(stat_names):
            raise ValueError(
                "SSL last checkpoint has no complete workload counters; use a new SSL output namespace"
            )
        stats_total = dict(resume["stats_total"])
        epochs_completed = int(resume["epochs_completed"])
        full_epochs_completed = int(resume.get("full_epochs_completed", 0))
        if stats_total["optimizer_steps"] != global_step or epochs_completed != start_epoch:
            raise ValueError("SSL resume telemetry disagrees with optimizer/epoch checkpoint")
        _restore_checkpoint_rng(torch, device, resume)
        print(f"SSL RESUME seed={seed} from_epoch={start_epoch} steps={global_step}", flush=True)
    context = device_precision(precision, device, torch)
    max_steps = int(sconf["max_steps"])
    epochs = int(sconf["epochs"])
    batch_graphs = int(sconf["batch_graphs"])
    log_interval = int(sconf.get("log_interval", 25))
    if not (max_steps > 0 and epochs > 0 and batch_graphs > 0 and log_interval > 0):
        raise ValueError("invalid SSL budget")
    total_start = time.perf_counter()
    with phase("ssl_train"):
        # If interrupted after last.pt committed the final budget but before
        # transfer/receipt were sealed, recover WITHOUT a single extra update.
        for epoch in (range(start_epoch, epochs) if global_step < max_steps else []):
            graph.train()
            decoder.train()
            order = list(range(len(manifest["shards"])))
            random.Random(seed * 1_000_003 + epoch).shuffle(order)
            weighted = 0.0
            count = 0
            epoch_steps = 0
            epoch_stats = {name: 0 for name in stat_names}
            epoch_started = time.perf_counter()
            for shard_i in order:
                shard = manifest["shards"][shard_i]
                payload = torch.load(
                    cache_dir / shard["file"], map_location="cpu", weights_only=True
                )
                if payload.get("schema") != 1:
                    raise ValueError("SSL cache shard schema mismatch")
                all_graphs = list(payload["graphs"])
                random.Random(seed * 97 + epoch * 1009 + shard_i).shuffle(all_graphs)
                for start in range(0, len(all_graphs), batch_graphs):
                    chunk = all_graphs[start : start + batch_graphs]
                    batch = make_ssl_batch(
                        chunk, seed=seed, epoch=epoch, torch=torch, device=device
                    )
                    if batch is None:
                        continue
                    optimizer.zero_grad(set_to_none=True)
                    with context():
                        h = graph(batch["x"], batch["src"], batch["dst"], batch["rel"])
                        logits = decoder(h, batch["qsrc"], batch["qdst"])
                        loss = per_graph_mean_bce(
                            logits, batch["labels"], batch["query_owner"], batch["graphs"]
                        )
                    if not torch.isfinite(loss):
                        raise FloatingPointError("nonfinite SSL loss")
                    loss.backward()
                    clip = sconf.get("grad_clip")
                    if clip is not None:
                        torch.nn.utils.clip_grad_norm_(
                            [*graph.parameters(), *decoder.parameters()], float(clip)
                        )
                    optimizer.step()
                    global_step += 1
                    epoch_steps += 1
                    weighted += float(loss.detach()) * batch["graphs"]
                    count += batch["graphs"]
                    for name, value in batch["stats"].items():
                        epoch_stats[name] += value
                    if global_step % log_interval == 0:
                        sync(device, torch)
                        print(
                            f"SSL seed={seed} epoch={epoch+1}/{epochs} step={global_step}/{max_steps} "
                            f"loss={weighted/max(1,count):.6f} graph_exposures={count} "
                            f"positive={epoch_stats['positive_queries']} "
                            f"negative={epoch_stats['negative_queries']} "
                            f"masked_edges={epoch_stats['masked_message_edges_removed']} "
                            f"seconds={time.perf_counter()-total_start:.1f}",
                            flush=True,
                        )
                    if global_step >= max_steps:
                        break
                if global_step >= max_steps:
                    break
            sync(device, torch)
            if epoch_steps == 0:
                raise ValueError("SSL epoch produced no optimizer updates")
            for name, value in epoch_stats.items():
                stats_total[name] += value
            epochs_completed = epoch + 1
            # Last shard/batch can legitimately end exactly on the step cap.
            fully_scanned = global_step < max_steps or (
                shard_i == order[-1] and start + batch_graphs >= len(all_graphs)
            )
            full_epochs_completed += int(fully_scanned)
            epoch_record = {
                "schema_version": 1,
                "epoch": epoch,
                "full_train_cache_pass": bool(fully_scanned),
                "loss": weighted / max(1, count),
                "elapsed_wall_seconds": time.perf_counter() - epoch_started,
                "optimizer_steps_epoch": epoch_steps,
                "global_step": global_step,
                "counts_epoch": epoch_stats,
                "counts_cumulative": dict(stats_total),
                "training_labels_read": False,
                "validation_read": False,
                "test_read": False,
            }
            atomic_json(output_dir / "metrics" / f"epoch-{epoch:03d}.json", epoch_record)
            atomic_torch(
                torch,
                last,
                {
                    "identity": identity,
                    "graph": graph.state_dict(),
                    "decoder": decoder.state_dict(),
                    "optimizer": optimizer.state_dict(),
                    "epoch_completed": epoch,
                    "global_step": global_step,
                    "epochs_completed": epochs_completed,
                    "full_epochs_completed": full_epochs_completed,
                    "stats_total": dict(stats_total),
                    **_checkpoint_rng(torch, device),
                },
            )
            print(
                f"SSL epoch={epoch+1} loss={weighted/max(1,count):.6f} "
                f"steps={epoch_steps} cumulative_steps={global_step} "
                f"graph_exposures={stats_total['graph_exposures']} "
                f"pos={stats_total['positive_queries']} neg={stats_total['negative_queries']} "
                f"masked_edges={stats_total['masked_message_edges_removed']}",
                flush=True,
            )
            if global_step >= max_steps:
                break
    sync(device, torch)
    if global_step == 0:
        raise ValueError("SSL cache produced zero steps")
    # No decoder in the transfer artifact, and no cherry-picking SSL by VALID.
    transfer = output_dir / "transfer.pt"
    atomic_torch(
        torch,
        transfer,
        {
            "identity": identity,
            "architecture": graph_arch,
            "graph_state": {k: v.cpu() for k, v in graph.state_dict().items()},
            "global_step": global_step,
            "final_budget": True,
        },
    )
    receipt = {
        "identity": identity,
        "transfer_sha256": digest(transfer),
        "global_step": global_step,
        "epochs_completed": epochs_completed,
        "full_epochs_completed": full_epochs_completed,
        "training_stats": dict(stats_total),
        "elapsed_seconds_this_attempt": time.perf_counter() - total_start,
        "test_labels_read": False,
        "valid_labels_read": False,
        "decoder_exported": False,
    }
    atomic_json(output_dir / "_SSL_COMPLETE.json", receipt)
    return receipt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache-dir", type=Path, required=True)
    ap.add_argument("--output-dir", type=Path, required=True)
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--device", default="cuda")
    ap.add_argument("--precision", choices=("fp32", "bf16"), default="fp32")
    a = ap.parse_args()
    import torch

    from pipeline.pdbert.resources import resource_stage, write_code_provenance

    write_code_provenance(a.output_dir, action="ssl", config_path=a.config)
    with resource_stage(
        "ssl",
        a.output_dir,
        device=a.device,
        torch=torch,
        already_complete=(a.output_dir / "_SSL_COMPLETE.json").is_file(),
    ):
        receipt = train(
            cache_dir=a.cache_dir,
            output_dir=a.output_dir,
            seed=a.seed,
            device=a.device,
            config=read_json(a.config),
            precision=a.precision,
        )
    print(json.dumps(receipt, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
