"""Per-seed downstream fit/VALID selection and automatic label-blind TEST export.

A main run-seed ALWAYS does: train -> print VALID -> best checkpoint -> score TEST.
The score-test subcommand is recovery-only. Pilot never touches TEST.
"""

from __future__ import annotations

import argparse
import os
import time
from pathlib import Path

from pipeline.pdbert.batching import collate, stream_batches
from pipeline.pdbert.common import (
    atomic_json,
    atomic_torch,
    configure_math_precision,
    device_precision,
    digest,
    ids,
    json_hash,
    read_json,
    safe_model_identity,
    set_seed,
    sync,
)


def verify_ssl_lineage(
    *,
    ssl_dir,
    cache_dir,
    model_files,
    prepared_manifest,
    prepared_manifest_sha256,
    seed,
    precision,
    config,
):
    """Fail closed on C transfer from wrong TRAIN, dataset, tokenizer or PDBERT."""
    if cache_dir is None:
        raise ValueError("C requires an explicit completed TRAIN-only SSL cache")
    from pipeline.pdbert.cache import verify

    cache = verify(cache_dir, deep=False)
    source = cache["identity"]
    if (
        source.get("prepared_train_sha256") != prepared_manifest["files"]["train"]
        or source.get("prepared_manifest_sha256") != prepared_manifest_sha256
    ):
        raise ValueError("SSL cache TRAIN/prepared cohort lineage mismatch")
    if source.get("model") != model_files:
        raise ValueError("SSL cache PDBERT encoder/tokenizer identity mismatch")
    if (
        source.get("precision") != precision
        or source.get("training_labels_in_cache") is not False
        or cache.get("train_rows") != prepared_manifest["counts"]["train"]["rows"]
    ):
        raise ValueError("SSL cache precision/TRAIN-only/row census mismatch")
    from pipeline.pdbert.ssl_sampling import CORRUPTION_SEED_POLICY

    ssl_receipt = read_json(ssl_dir / "_SSL_COMPLETE.json")
    ssl_identity = ssl_receipt["identity"]
    graph_arch = {
        key: config["architecture"][key]
        for key in ("graph_hidden", "graph_layers", "graph_dropout")
    }
    if (
        ssl_identity.get("kind") != "pdbert_graph_ssl_v2"
        or ssl_identity.get("corruption_seed_policy") != CORRUPTION_SEED_POLICY
        or ssl_identity.get("methodology")
        != {
            "decoder": "directed_bilinear_affine_v1",
            "loss": "mean_of_per_graph_mean_BCEWithLogits",
            "optimizer": "Adam",
            "masking": "both_directions_all_relations_for_every_query_v1",
        }
        or ssl_identity.get("cache_identity_sha256") != cache["identity_sha256"]
        or ssl_identity.get("seed") != seed
        or ssl_identity.get("precision") != precision
        or ssl_identity.get("cache_manifest_sha256") != digest(cache_dir / "manifest.json")
        or ssl_identity.get("config_sha256")
        != json_hash({"architecture": graph_arch, "ssl": config["ssl"]})
        or ssl_receipt.get("test_labels_read") is not False
        or ssl_receipt.get("valid_labels_read") is not False
        or ssl_receipt.get("decoder_exported") is not False
    ):
        raise ValueError("SSL seed/config/cache/data-access provenance mismatch")
    transfer_path = ssl_dir / "transfer.pt"
    transfer_sha = digest(transfer_path)
    if transfer_sha != ssl_receipt.get("transfer_sha256"):
        raise ValueError("SSL transfer checkpoint checksum mismatch")
    return transfer_sha


def runtime_identity(
    *, dataset, arm, seed, mode, prepared, model_dir, config, precision, ssl_dir, cache_dir=None
):
    required = (
        prepared / "_COMPLETE.json",
        prepared / "manifest.json",
        prepared / "train.jsonl",
        prepared / "valid.jsonl",
    )
    if mode == "main":
        required = (*required, prepared / "test.jsonl")
    if any(not p.is_file() for p in required):
        raise FileNotFoundError(
            "complete prepared artifact required; run pdbert-prepare separately"
        )
    manifest = read_json(prepared / "manifest.json")
    if (
        digest(prepared / "manifest.json")
        != read_json(prepared / "_COMPLETE.json")["manifest_sha256"]
    ):
        raise ValueError("prepared manifest checksum mismatch")
    if (
        manifest["dataset"] != dataset
        or manifest["test_labels_written"] is not False
        or (
            manifest.get("artifact") is not None
            and (
                manifest["artifact"] != "pdbert_prepared_frozen_cohort_v2"
                or manifest.get("cfg_parallel_edge_policy")
                != "dedup_by_src_dst_relation_cfg_label_v1"
            )
        )
    ):
        raise ValueError("prepared dataset, CFG multiplicity or TEST label policy mismatch")
    # Pilot MUST NOT read or checksum TEST rows, even when prepared by CPU.
    for split in (("train", "valid", "test") if mode == "main" else ("train", "valid")):
        path = prepared / f"{split}.jsonl"
        if manifest["files"].get(split) != digest(path):
            raise ValueError(f"prepared {split} score/train input checksum mismatch")
        for extension in ("offsets", "lengths"):
            index = path.with_suffix(f".{extension}.npy")
            expected_index = (manifest.get("indexes") or {}).get(split, {}).get(extension)
            if expected_index is not None and digest(index) != expected_index:
                raise ValueError(f"prepared {split} index checksum mismatch")
    prepared_sha = digest(prepared / "manifest.json")
    model_files = safe_model_identity(model_dir)
    ssl_sha = None
    if arm == "C":
        if ssl_dir is None:
            raise ValueError("C requires separately completed seed SSL checkpoint")
        ssl_sha = verify_ssl_lineage(
            ssl_dir=ssl_dir,
            cache_dir=cache_dir,
            model_files=model_files,
            prepared_manifest=manifest,
            prepared_manifest_sha256=prepared_sha,
            seed=seed,
            precision=precision,
            config=config,
        )
    from pipeline.pdbert.controls import graph_control

    return {
        "dataset": dataset,
        "arm": arm,
        "seed": seed,
        "mode": mode,
        "graph_control": graph_control(config),
        "prepared_manifest_sha256": prepared_sha,
        "model_files": model_files,
        "config_sha256": json_hash(config),
        "precision": precision,
        "ssl_transfer_sha256": ssl_sha,
    }


def validate_ssl_graph_state(graph, state, torch):
    """Check exact projection/GNN tensor keys, shape, dtype and finite values."""
    expected = graph.state_dict()
    if (
        not isinstance(state, dict)
        or set(state) != set(expected)
        or any(not key.startswith(("node_projection.", "graph_layers.")) for key in state)
    ):
        raise ValueError("SSL transfer must contain exactly the graph projection/GNN parameters")
    for key, tensor in state.items():
        target = expected[key]
        if (
            not isinstance(tensor, torch.Tensor)
            or tensor.shape != target.shape
            or tensor.dtype != target.dtype
            or not bool(torch.isfinite(tensor).all())
        ):
            raise ValueError(f"SSL transfer tensor shape/dtype/value mismatch: {key}")


def _downstream_rng_state(torch, device):
    """Capture the CPU stream and active CUDA device stream at epoch boundary."""
    return {
        "rng_cpu": torch.get_rng_state(),
        "rng_cuda": (
            torch.cuda.get_rng_state(device=device) if str(device).startswith("cuda") else None
        ),
    }


def _restore_downstream_rng(torch, device, checkpoint):
    """Resume only when the active CUDA RNG stream was recorded."""
    if str(device).startswith("cuda") and checkpoint.get("rng_cuda") is None:
        raise ValueError("downstream CUDA resume requires saved CUDA RNG state")
    torch.set_rng_state(checkpoint["rng_cpu"])
    if str(device).startswith("cuda"):
        torch.cuda.set_rng_state(checkpoint["rng_cuda"], device=device)


def _improves_valid_ap(metrics, best):
    """Match the reference strict AP improvement test, without tolerance."""
    return best is None or metrics["average_precision"] > best["average_precision"]


def _new_model(*, model_dir, arm, config, seed, device, torch, ssl_dir, identity):
    from pipeline.pdbert.model import PDBERTModel, load_official_encoder

    set_seed(seed, torch)
    arch = config["architecture"]
    model = PDBERTModel(
        load_official_encoder(model_dir),
        arm,
        graph_hidden=int(arch["graph_hidden"]),
        graph_depth=int(arch["graph_layers"]),
        graph_dropout=float(arch["graph_dropout"]),
        head_dropout=float(arch["head_dropout"]),
    )
    if arm == "C":
        transfer = torch.load(ssl_dir / "transfer.pt", map_location="cpu", weights_only=True)
        graph_arch = {k: arch[k] for k in ("graph_hidden", "graph_layers", "graph_dropout")}
        if (
            transfer.get("final_budget") is not True
            or transfer.get("identity", {}).get("seed") != seed
            or transfer.get("architecture") != graph_arch
            or (
                identity.get("ssl_transfer_sha256") is not None
                and digest(ssl_dir / "transfer.pt") != identity["ssl_transfer_sha256"]
            )
            or not isinstance(transfer.get("global_step"), int)
            or transfer["global_step"] <= 0
        ):
            raise ValueError("SSL final budget, architecture, seed or checkpoint identity mismatch")
        if set(transfer) != {
            "identity",
            "architecture",
            "graph_state",
            "global_step",
            "final_budget",
        }:
            raise ValueError("SSL transfer contains unexpected parameters or metadata")
        validate_ssl_graph_state(model.graph, transfer["graph_state"], torch)
        model.graph.load_state_dict(transfer["graph_state"], strict=True)
        print(
            f"TRANSFER seed={seed} graph_layers={arch['graph_layers']} "
            f"ssl_steps={transfer['global_step']} decoder_omitted=True",
            flush=True,
        )
    return model.to(device)


def optimizer_groups(model, config):
    tc = config["downstream"]
    encoder = list(model.encoder.parameters())
    head = list(model.head.parameters())
    taken = {id(p) for p in encoder + head}
    graph = [p for p in model.parameters() if id(p) not in taken]
    groups = [
        {"params": encoder, "lr": float(tc["encoder_lr"]), "name": "encoder"},
        {"params": head, "lr": float(tc["head_lr"]), "name": "head"},
    ]
    if graph:
        groups.append({"params": graph, "lr": float(tc["graph_lr"]), "name": "graph"})
    flat = [p for group in groups for p in group["params"]]
    if len(flat) != len(set(map(id, flat))) or set(map(id, flat)) != {
        id(p) for p in model.parameters()
    }:
        raise ValueError("optimizer parameters are missing or duplicated")
    if not all(p.requires_grad for p in flat):
        raise ValueError("all downstream parameters must be trainable")
    return groups


def _optimizer(model, config, torch):
    tc = config["downstream"]
    return torch.optim.Adam(optimizer_groups(model, config), weight_decay=float(tc["weight_decay"]))


def finish_sample_weighted_step(model, optimizer, *, samples, max_grad_norm, torch):
    """Gradients are SUM(loss) over microbatches, divide ONCE by total examples."""
    if samples <= 0:
        raise ValueError("empty effective optimizer step")
    for parameter in model.parameters():
        if parameter.grad is not None:
            parameter.grad.div_(samples)
    if max_grad_norm is not None:
        torch.nn.utils.clip_grad_norm_(model.parameters(), float(max_grad_norm))
    optimizer.step()
    optimizer.zero_grad(set_to_none=True)


def _batches(file, config, pad_id, torch, device, seed, epoch, train):
    tc = config["downstream"]
    from pipeline.pdbert.controls import apply_graph_control, graph_control

    control = graph_control(config)
    kwargs = dict(
        batch_size=int(tc["batch_size"] if train else tc["eval_batch_size"]),
        seed=seed + epoch * 104729,
        shuffle=train,
    )
    from pipeline.pdbert.indexed import indexed_batches

    has_offsets = file.with_suffix(".offsets.npy").is_file()
    has_lengths = file.with_suffix(".lengths.npy").is_file()
    if has_offsets != has_lengths:
        raise ValueError("incomplete prepared length index")
    iterator = (
        indexed_batches(file, **kwargs)
        if has_offsets
        else stream_batches(file, buffer_rows=int(tc["buffer_rows"]), **kwargs)
    )
    for items in iterator:
        if control != "normal":
            items = [apply_graph_control(row, control=control, seed=seed) for row in items]
        yield collate(items, pad_id=pad_id, torch=torch, device=device)


def _predict(model, prepared_file, config, *, seed, torch, device, precision, with_labels):
    from torch.nn import functional as F

    model.eval()
    logits_by_id = {}
    sigmoid_by_id = {}
    label = {}
    total_loss = 0.0
    n = 0
    context = device_precision(precision, device, torch)
    with torch.inference_mode():
        for batch in _batches(
            prepared_file, config, model.encoder.config.pad_token_id, torch, device, seed, 0, False
        ):
            with context():
                logits = model(batch)["logits"]
            logits_float = logits.float()
            probabilities = torch.sigmoid(logits_float)
            for sid, logit, probability in zip(
                batch["ids"], logits_float.cpu().tolist(), probabilities.cpu().tolist()
            ):
                if sid in logits_by_id:
                    raise ValueError(f"duplicate prediction: {sid}")
                logits_by_id[sid] = float(logit)
                sigmoid_by_id[sid] = float(probability)
            if with_labels:
                targets = batch["labels"]
                total_loss += float(
                    F.binary_cross_entropy_with_logits(
                        logits.float(), targets, reduction="sum"
                    ).detach()
                )
                n += len(targets)
                for sid, y in zip(batch["ids"], targets.cpu().tolist()):
                    label[sid] = int(y)
            elif "labels" in batch:
                raise ValueError("TEST scoring encountered model-facing label")
    return logits_by_id, sigmoid_by_id, label, total_loss / max(1, n)


def _validation(model, prepared, config, *, seed, torch, device, precision):
    from sklearn.metrics import average_precision_score

    from pipeline.pdbert.threshold import select_f1_threshold

    scores, sigmoid_scores, labels, loss = _predict(
        model,
        prepared / "valid.jsonl",
        config,
        seed=seed,
        torch=torch,
        device=device,
        precision=precision,
        with_labels=True,
    )
    if not labels:
        raise ValueError("VALID cannot be empty")
    order = sorted(scores)
    import numpy as np

    y = np.asarray([labels[i] for i in order], dtype=np.int64)
    s = np.asarray([scores[i] for i in order], dtype=np.float64)
    if set(y) != {0, 1}:
        raise ValueError("VALID needs both classes for AP/F1")
    ap = float(average_precision_score(y, s))
    threshold = select_f1_threshold(y, s)
    return (
        {
            "average_precision": ap,
            "loss": float(loss),
            "f1": threshold["validation_metrics"]["f1"],
            "threshold": threshold["threshold"],
            "threshold_kind": threshold["threshold_kind"],
            "threshold_score_type": "logit",
            "row_count": len(scores),
        },
        scores,
        sigmoid_scores,
    )


def train_seed(
    *,
    dataset,
    arm,
    seed,
    mode,
    prepared,
    model_dir,
    ssl_dir,
    output_dir,
    config,
    device,
    precision,
    threads,
    cache_dir=None,
):
    import torch
    from torch.nn import functional as F

    from pipeline.timing_ledger import phase

    if seed < 0 or arm not in ("A", "B", "C") or mode not in ("main", "pilot"):
        raise ValueError("invalid seed/arm/mode")
    from pipeline.pdbert.controls import graph_control

    control = graph_control(config)
    if arm == "A" and control != "normal":
        raise ValueError("A has no GNN: shuffled/no_edges controls require B or C")
    torch.set_num_threads(threads)
    configure_math_precision(torch, precision)
    device_precision(precision, device, torch)
    identity = runtime_identity(
        dataset=dataset,
        arm=arm,
        seed=seed,
        mode=mode,
        prepared=prepared,
        model_dir=model_dir,
        config=config,
        precision=precision,
        ssl_dir=ssl_dir,
        cache_dir=cache_dir,
    )
    valid_receipt = output_dir / "_VALID_COMPLETE.json"
    if valid_receipt.exists():
        receipt = read_json(valid_receipt)
        if receipt.get("best", {}).get("threshold_score_type") != "logit":
            raise ValueError("completed VALID uses legacy scores; choose a new run namespace")
        if (
            receipt["identity"] != identity
            or digest(output_dir / "checkpoints" / "best.pt") != receipt["best_sha256"]
        ):
            raise ValueError("previously completed VALID run identity/checkpoint mismatch")
        print(
            f"VALID COMPLETE dataset={dataset} arm={arm} seed={seed} "
            f"AP={receipt['best']['average_precision']:.8f} "
            f"epoch={receipt['best_epoch']}",
            flush=True,
        )
        return receipt
    output_dir.mkdir(parents=True, exist_ok=True)
    model = _new_model(
        model_dir=model_dir,
        arm=arm,
        config=config,
        seed=seed,
        device=device,
        torch=torch,
        ssl_dir=ssl_dir,
        identity=identity,
    )
    optimizer = _optimizer(model, config, torch)
    tc = config["downstream"]
    epochs = int(tc["epochs"])
    accum = int(tc["grad_accumulation"])
    if epochs < 1 or accum < 1:
        raise ValueError("positive epochs/accumulation required")
    best = None
    best_epoch = -1
    global_step = 0
    start_epoch = 0
    checkpoint_dir = output_dir / "checkpoints"
    checkpoint_dir.mkdir(exist_ok=True)
    last = checkpoint_dir / "last.pt"
    if last.exists():
        prior = torch.load(last, map_location="cpu", weights_only=True)
        if prior["identity"] != identity:
            raise ValueError("resume checkpoint identity mismatch")
        if prior.get("best") is not None and prior["best"].get("threshold_score_type") != "logit":
            raise ValueError(
                "resume checkpoint uses legacy score thresholds; choose a new run namespace"
            )
        model.load_state_dict(prior["model"], strict=True)
        optimizer.load_state_dict(prior["optimizer"])
        start_epoch = int(prior["epoch_completed"]) + 1
        global_step = int(prior["global_step"])
        best = prior["best"]
        best_epoch = int(prior["best_epoch"])
        # Repair a power loss after last.pt was published but before the
        # selected best checkpoint was atomically promoted.
        expected_sha = prior.get("best_sha256")
        best_path = checkpoint_dir / "best.pt"
        if expected_sha is not None and (
            not best_path.is_file() or digest(best_path) != expected_sha
        ):
            pending_best = checkpoint_dir / f".pending-best-epoch-{best_epoch:03d}.pt"
            if not pending_best.is_file() or digest(pending_best) != expected_sha:
                raise ValueError("resume best checkpoint missing; no unverified rollback")
            os.replace(pending_best, best_path)
        _restore_downstream_rng(torch, device, prior)
        print(f"RESUME arm={arm} seed={seed} epoch={start_epoch} step={global_step}", flush=True)
    context = device_precision(precision, device, torch)
    with phase("downstream_fit"):
        for epoch in range(start_epoch, epochs):
            # Keep CUDA peak counters for the whole downstream stage; resetting
            # per epoch would lose the true stage peak in resource sidecars.
            started = time.perf_counter()
            model.train()
            optimizer.zero_grad(set_to_none=True)
            total_loss = 0.0
            total_rows = 0
            microbatches = 0
            pending = 0
            pending_samples = 0
            with phase("downstream_train_epoch"):
                for batch in _batches(
                    prepared / "train.jsonl",
                    config,
                    model.encoder.config.pad_token_id,
                    torch,
                    device,
                    seed,
                    epoch,
                    True,
                ):
                    targets = batch["labels"]
                    with context():
                        logits = model(batch)["logits"]
                        loss_sum = F.binary_cross_entropy_with_logits(
                            logits.float(), targets, reduction="sum"
                        )
                    if not torch.isfinite(loss_sum):
                        raise FloatingPointError("nonfinite downstream train loss")
                    loss_sum.backward()
                    total_loss += float(loss_sum.detach())
                    total_rows += len(targets)
                    microbatches += 1
                    pending += 1
                    pending_samples += len(targets)
                    if pending == accum:
                        finish_sample_weighted_step(
                            model,
                            optimizer,
                            samples=pending_samples,
                            max_grad_norm=tc.get("grad_clip"),
                            torch=torch,
                        )
                        global_step += 1
                        pending = 0
                        pending_samples = 0
                    if microbatches % int(tc["log_interval"]) == 0:
                        sync(device, torch)
                        print(
                            f"TRAIN arm={arm} seed={seed} epoch={epoch+1}/{epochs} "
                            f"microbatch={microbatches} samples={total_rows} "
                            f"loss={total_loss/max(1,total_rows):.6f} "
                            f"sec={time.perf_counter()-started:.1f}",
                            flush=True,
                        )
                if pending:
                    finish_sample_weighted_step(
                        model,
                        optimizer,
                        samples=pending_samples,
                        max_grad_norm=tc.get("grad_clip"),
                        torch=torch,
                    )
                    global_step += 1
            sync(device, torch)
            train_sec = time.perf_counter() - started
            valid_started = time.perf_counter()
            with phase("validation"):
                metrics, valid_scores, valid_sigmoid_scores = _validation(
                    model,
                    prepared,
                    config,
                    seed=seed,
                    torch=torch,
                    device=device,
                    precision=precision,
                )
                sync(device, torch)
            valid_sec = time.perf_counter() - valid_started
            better = _improves_valid_ap(metrics, best)
            pending_best_path = None
            if better:
                pending_best_path = checkpoint_dir / f".pending-best-epoch-{epoch:03d}.pt"
                atomic_torch(
                    torch,
                    pending_best_path,
                    {
                        "identity": identity,
                        "model": model.state_dict(),
                        "epoch": epoch,
                        "optimizer_step": global_step,
                    },
                )
                pending_best_sha = digest(pending_best_path)
                best = metrics
                best_epoch = epoch
                # Only selected checkpoint's VALID scores are retained.
                from pipeline.pdbert.scores import write_pdbert_scores

                valid_dir = output_dir / "scores" / "valid" / "selected"
                # A selected VALID artifact is mutable until _VALID_COMPLETE.
                if valid_dir.exists():
                    import shutil

                    shutil.rmtree(valid_dir)
                from pipeline.evaluation.artifacts import canonical_ids_sha256
                from pipeline.pdbert.common import json_hash

                valid_ids = list(valid_scores)
                write_pdbert_scores(
                    valid_dir,
                    logits=valid_scores,
                    sigmoid_scores=valid_sigmoid_scores,
                    expected_ids=valid_ids,
                    metadata={
                        "protocol": f"{dataset}_evaluation_cohort_v1",
                        "split": "valid",
                        "run_identity_sha256": json_hash(identity),
                        "checkpoint_sha256": pending_best_sha,
                        "checkpoint_epoch": epoch,
                        "checkpoint_optimizer_step": global_step,
                        "config_order": epoch,
                        "master_seed": seed,
                        "expected_ids_file_sha256": canonical_ids_sha256(valid_ids),
                        "pool_ids_file_sha256": json_hash(identity["prepared_manifest_sha256"]),
                        "producer": {"name": "pdbert_abc_v1", "arm": arm},
                    },
                )
            metrics_row = {
                "epoch": epoch,
                "optimizer_step": global_step,
                **metrics,
                "peak_vram_bytes": (
                    torch.cuda.max_memory_allocated(device)
                    if str(device).startswith("cuda")
                    else None
                ),
                "train_loss": total_loss / max(1, total_rows),
                "train_wall_seconds": train_sec,
                "valid_wall_seconds": valid_sec,
                "best": better,
                "alpha": None if arm == "A" else float(model.alpha.detach()),
            }
            atomic_json(output_dir / "metrics" / f"epoch-{epoch:03d}.json", metrics_row)
            atomic_torch(
                torch,
                last,
                {
                    "identity": identity,
                    "model": model.state_dict(),
                    "optimizer": optimizer.state_dict(),
                    "epoch_completed": epoch,
                    "global_step": global_step,
                    "best": best,
                    "best_epoch": best_epoch,
                    "best_sha256": (
                        pending_best_sha if better else digest(checkpoint_dir / "best.pt")
                    ),
                    **_downstream_rng_state(torch, device),
                },
            )
            if better:
                # last.pt now guarantees recovery of a pending best checkpoint.
                os.replace(pending_best_path, checkpoint_dir / "best.pt")
            print(
                f"VALID arm={arm} seed={seed} epoch={epoch+1}/{epochs} "
                f"AP={metrics['average_precision']:.8f} F1={float(metrics['f1'] or 0):.6f} "
                f"loss={metrics['loss']:.6f} train_loss={metrics_row['train_loss']:.6f} "
                f"BEST={better} train_s={train_sec:.1f} valid_s={valid_sec:.1f} "
                f"best_epoch={best_epoch+1}",
                flush=True,
            )
    if best is None or not (checkpoint_dir / "best.pt").is_file():
        raise ValueError("downstream produced no selected checkpoint")
    receipt = {
        "identity": identity,
        "best": best,
        "best_epoch": best_epoch,
        "best_sha256": digest(checkpoint_dir / "best.pt"),
        "global_step": global_step,
        "selection_split": "valid",
        "test_opened": False,
    }
    atomic_json(output_dir / "selection.json", receipt)
    atomic_json(valid_receipt, receipt)
    # Main run-seed loads another copy of PDBERT for label-blind TEST scores.
    # Release GPU memory explicitly between training and inference.
    del optimizer, model
    import gc

    gc.collect()
    if str(device).startswith("cuda"):
        torch.cuda.empty_cache()
    return receipt


def score_test(
    *,
    dataset,
    arm,
    seed,
    mode,
    prepared,
    model_dir,
    ssl_dir,
    output_dir,
    cohort_dir,
    config,
    device,
    precision,
    threads,
    cache_dir=None,
):
    import torch

    from pipeline.pdbert.scores import load_pdbert_scores, write_pdbert_scores
    from pipeline.timing_ledger import phase

    if mode != "main":
        raise ValueError("pilot TEST scoring is forbidden")
    from pipeline.pdbert.controls import graph_control

    control = graph_control(config)
    if arm == "A" and control != "normal":
        raise ValueError("A has no GNN: shuffled/no_edges controls require B or C")
    torch.set_num_threads(threads)
    configure_math_precision(torch, precision)
    device_precision(precision, device, torch)
    identity = runtime_identity(
        dataset=dataset,
        arm=arm,
        seed=seed,
        mode=mode,
        prepared=prepared,
        model_dir=model_dir,
        config=config,
        precision=precision,
        ssl_dir=ssl_dir,
        cache_dir=cache_dir,
    )
    complete = read_json(output_dir / "_VALID_COMPLETE.json")
    if complete["identity"] != identity or complete["selection_split"] != "valid":
        raise ValueError("frozen VALID selection differs from requested TEST export")
    if complete["best"].get("threshold_score_type") != "logit":
        raise ValueError("VALID selection must use a frozen logit threshold")
    best_path = output_dir / "checkpoints" / "best.pt"
    if digest(best_path) != complete["best_sha256"]:
        raise ValueError("selected checkpoint SHA mismatch")
    expected = ids(cohort_dir / "test_full.ids")
    scores_dir = output_dir / "scores" / "test" / "selected"
    receipt_path = output_dir / "_TEST_SCORES_COMPLETE.json"
    if (scores_dir / "_COMPLETE.json").is_file():
        _, _, source = load_pdbert_scores(scores_dir, expected_ids=expected)
        if source["checkpoint_sha256"] != complete["best_sha256"] or source[
            "run_identity_sha256"
        ] != json_hash(identity):
            raise ValueError("completed TEST scoring provenance mismatch")
        score_sha = digest(scores_dir / "manifest.json")
    else:
        set_seed(seed, torch)
        model = _new_model(
            model_dir=model_dir,
            arm=arm,
            config=config,
            seed=seed,
            device=device,
            torch=torch,
            ssl_dir=ssl_dir,
            identity=identity,
        )
        checkpoint = torch.load(best_path, map_location="cpu", weights_only=True)
        if checkpoint["identity"] != identity or checkpoint["epoch"] != complete["best_epoch"]:
            raise ValueError("loaded TEST model does not match VALID selection")
        model.load_state_dict(checkpoint["model"], strict=True)
        started = time.perf_counter()
        with phase("test_scoring"):
            scores, sigmoid_scores, labels, _ = _predict(
                model,
                prepared / "test.jsonl",
                config,
                seed=seed,
                torch=torch,
                device=device,
                precision=precision,
                with_labels=False,
            )
            sync(device, torch)
        if labels or set(scores) != set(expected):
            raise ValueError("TEST labels leaked or TEST score coverage incomplete")
        write_pdbert_scores(
            scores_dir,
            logits=scores,
            sigmoid_scores=sigmoid_scores,
            expected_ids=expected,
            metadata={
                "protocol": f"{dataset}_evaluation_cohort_v1",
                "split": "test",
                "run_identity_sha256": json_hash(identity),
                "checkpoint_sha256": complete["best_sha256"],
                "checkpoint_epoch": complete["best_epoch"],
                "checkpoint_optimizer_step": complete["global_step"],
                "config_order": complete["best_epoch"],
                "master_seed": seed,
                "expected_ids_file_sha256": digest(cohort_dir / "test_full.ids"),
                "pool_ids_file_sha256": digest(cohort_dir / "_COMPLETE.json"),
                "producer": {"name": "pdbert_abc_v1", "arm": arm},
            },
        )
        score_sha = digest(scores_dir / "manifest.json")
        print(
            f"TEST SCORES arm={arm} seed={seed} count={len(scores)} "
            f"elapsed_s={time.perf_counter()-started:.1f} labels=False",
            flush=True,
        )
    receipt = {
        "identity": identity,
        "selection_sha256": digest(output_dir / "selection.json"),
        "checkpoint_sha256": complete["best_sha256"],
        "scores_manifest_sha256": score_sha,
        "test_metrics_computed": False,
        "test_labels_read": False,
    }
    if receipt_path.is_file() and read_json(receipt_path) != receipt:
        raise ValueError("previous TEST receipt differs")
    if not receipt_path.is_file():
        atomic_json(receipt_path, receipt)
    return receipt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=("run-seed", "score-test"))
    ap.add_argument("--dataset", choices=("primevul", "diversevul"), required=True)
    ap.add_argument("--arm", choices=("A", "B", "C"), required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--mode", choices=("main", "pilot"), default="main")
    for name in ("prepared", "cohort-dir", "model-dir", "config", "output-dir"):
        ap.add_argument("--" + name, type=Path, required=True)
    ap.add_argument("--ssl-dir", type=Path)
    ap.add_argument("--cache-dir", type=Path)
    ap.add_argument("--device", default="cuda")
    ap.add_argument("--precision", choices=("fp32", "bf16"), default="fp32")
    ap.add_argument("--threads", type=int, default=4)
    a = ap.parse_args()
    config = read_json(a.config)
    args = {
        "dataset": a.dataset,
        "arm": a.arm,
        "seed": a.seed,
        "mode": a.mode,
        "prepared": a.prepared,
        "model_dir": a.model_dir,
        "ssl_dir": a.ssl_dir,
        "cache_dir": a.cache_dir,
        "output_dir": a.output_dir,
        "config": config,
        "device": a.device,
        "precision": a.precision,
        "threads": a.threads,
    }
    import torch

    from pipeline.pdbert.resources import resource_stage, write_code_provenance

    write_code_provenance(a.output_dir, action=a.action, config_path=a.config)
    if a.action == "run-seed":
        with resource_stage(
            "downstream",
            a.output_dir,
            device=a.device,
            torch=torch,
            already_complete=(a.output_dir / "_VALID_COMPLETE.json").is_file(),
        ):
            train_seed(**args)
        if a.mode == "main":
            with resource_stage(
                "test_scoring",
                a.output_dir,
                device=a.device,
                torch=torch,
                already_complete=(a.output_dir / "_TEST_SCORES_COMPLETE.json").is_file(),
            ):
                score_test(**args, cohort_dir=a.cohort_dir)
    else:
        with resource_stage(
            "test_scoring",
            a.output_dir,
            device=a.device,
            torch=torch,
            already_complete=(a.output_dir / "_TEST_SCORES_COMPLETE.json").is_file(),
        ):
            score_test(**args, cohort_dir=a.cohort_dir)


if __name__ == "__main__":
    main()
