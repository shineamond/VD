"""Read-only benchmark of the real PDBERT downstream TRAIN batch path.

No training output, checkpoint, SSL cache, validation, or TEST files are written/read.
Model/optimizer updates are held in memory solely to measure realistic training cost.
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path

from pipeline.pdbert.batching import collate
from pipeline.pdbert.common import (
    atomic_json,
    configure_math_precision,
    device_precision,
    digest,
    read_json,
    set_seed,
    sync,
)
from pipeline.pdbert.controls import apply_graph_control, graph_control
from pipeline.pdbert.indexed import indexed_batches
from pipeline.pdbert.train import _optimizer, finish_sample_weighted_step

STAGES = ("read", "collate_and_transfer", "forward", "backward", "optimizer")


def check_prepared(prepared, dataset):
    """Verify only TRAIN input and its index: NEVER open VALID/TEST records."""
    if dataset not in ("primevul", "diversevul"):
        raise ValueError("benchmark dataset must be primevul or diversevul")
    manifest_path = prepared / "manifest.json"
    receipt_path = prepared / "_COMPLETE.json"
    if digest(manifest_path) != read_json(receipt_path)["manifest_sha256"]:
        raise ValueError("prepared receipt checksum mismatch")
    manifest = read_json(manifest_path)
    if manifest["dataset"] != dataset or manifest["test_labels_written"] is not False:
        raise ValueError("prepared dataset or TEST label-blindness policy mismatch")
    path = prepared / "train.jsonl"
    if digest(path) != manifest["files"]["train"]:
        raise ValueError("prepared TRAIN checksum mismatch")
    indexes = manifest.get("indexes", {}).get("train", {})
    for extension in ("offsets", "lengths"):
        index = path.with_suffix(f".{extension}.npy")
        if not index.is_file() or not indexes.get(extension):
            raise ValueError("benchmark requires complete TRAIN mmap index")
        if digest(index) != indexes[extension]:
            raise ValueError(f"prepared TRAIN {extension} index checksum mismatch")
    return path, manifest


def validate_settings(config, *, arm, seed, warmup, steps):
    if arm not in ("A", "B", "C"):
        raise ValueError("ARM must be A, B, or C")
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be a nonnegative integer")
    if type(warmup) is not int or warmup < 0:
        raise ValueError("warmup must be a nonnegative integer")
    if type(steps) is not int or steps < 1:
        raise ValueError("steps must be a positive integer")
    tc = config["downstream"]
    for key in ("batch_size", "grad_accumulation"):
        if type(tc[key]) is not int or tc[key] < 1:
            raise ValueError(f"downstream {key} must be a positive integer")
    graph_control(config)


def summarize_samples(samples):
    """Per-microbatch mean and percentiles, including zero optimizer times."""
    ordered = sorted(samples)
    p95 = ordered[min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))]
    return {
        "total_seconds": sum(samples),
        "mean_ms_per_microbatch": 1000 * statistics.fmean(samples),
        "p50_ms_per_microbatch": 1000 * statistics.median(samples),
        "p95_ms_per_microbatch": 1000 * p95,
    }


def profile_batches(
    *,
    train_file,
    config,
    model,
    optimizer,
    torch,
    device,
    precision,
    arm,
    seed=0,
    warmup=20,
    steps=100,
    progress=25,
):
    """Profile actual indexed_batches -> collate(device) -> model -> loss -> optimizer.

    CUDA synchronize at every phase boundary is deliberate: results measure a
    serialized diagnostic workload, not the throughput of uninstrumented fit().
    """
    validate_settings(config, arm=arm, seed=seed, warmup=warmup, steps=steps)
    if progress < 0:
        raise ValueError("progress must be nonnegative")
    from torch.nn import functional as F

    tc = config["downstream"]
    total = warmup + steps
    pad_id = int(model.encoder.config.pad_token_id)
    control = graph_control(config)
    batches = indexed_batches(
        train_file,
        batch_size=int(tc["batch_size"]),
        seed=seed,
        shuffle=True,
    )
    iterator = iter(batches)
    context = device_precision(precision, device, torch)
    accum = int(tc["grad_accumulation"])
    model.train()
    optimizer.zero_grad(set_to_none=True)
    if str(device).startswith("cuda"):
        torch.cuda.reset_peak_memory_stats(device)
    stages = {key: [] for key in STAGES}
    measured_rows = 0
    measured_tokens = 0
    measured_padded_tokens = 0
    measured_graph_rows = 0
    measured_optimizer_steps = 0
    pending, pending_samples = 0, 0
    for i in range(total):
        sync(device, torch)
        began = time.perf_counter()
        try:
            items = next(iterator)
        except StopIteration as exc:
            raise ValueError(f"not enough TRAIN microbatches: requested {total}, got {i}") from exc
        t_read = time.perf_counter()

        if control != "normal":
            items = [apply_graph_control(row, control=control, seed=seed) for row in items]
        batch = collate(items, pad_id=pad_id, torch=torch, device=device)
        sync(device, torch)
        t_collate = time.perf_counter()

        with context():
            logits = model(batch)["logits"]
            loss = F.binary_cross_entropy_with_logits(
                logits.float(), batch["labels"], reduction="sum"
            )
        sync(device, torch)
        t_forward = time.perf_counter()

        loss.backward()
        sync(device, torch)
        t_backward = time.perf_counter()

        pending += 1
        pending_samples += len(items)
        if pending == accum or i == total - 1:
            finish_sample_weighted_step(
                model,
                optimizer,
                samples=pending_samples,
                max_grad_norm=tc.get("grad_clip"),
                torch=torch,
            )
            pending = 0
            pending_samples = 0
            updated = True
        else:
            updated = False
        sync(device, torch)
        t_optimizer = time.perf_counter()

        if i >= warmup:
            measured_rows += len(items)
            measured_tokens += sum(len(row["input_ids"]) for row in items)
            measured_padded_tokens += len(items) * max(len(row["input_ids"]) for row in items)
            measured_graph_rows += sum(bool(row["graph_present"]) for row in items)
            measured_optimizer_steps += int(updated)
            elapsed = (
                t_read - began,
                t_collate - t_read,
                t_forward - t_collate,
                t_backward - t_forward,
                t_optimizer - t_backward,
            )
            for key, seconds in zip(STAGES, elapsed):
                stages[key].append(seconds)
            done = i - warmup + 1
            if progress and (done % progress == 0 or done == steps):
                print(f"BENCH arm={arm} measured_microbatches={done}/{steps}", flush=True)

    total_seconds = sum(map(sum, stages.values()))
    aggregates = {key: summarize_samples(values) for key, values in stages.items()}
    for key, metrics in aggregates.items():
        metrics["share_percent"] = 100 * metrics["total_seconds"] / total_seconds
    return {
        "schema": 1,
        "workload": "downstream_train_microbatches",
        "input_split": "train",
        "validation_read": False,
        "test_read": False,
        "writes_training_artifacts": False,
        "arm": arm,
        "graph_initialization": (
            "not_applicable" if arm == "A" else "fresh_scratch_computational_proxy"
        ),
        "ssl_transfer_loaded": False,
        "seed": seed,
        "device": str(device),
        "precision": precision,
        "instrumentation": "synchronize_each_phase_serialized_diagnostic",
        "warmup_microbatches": warmup,
        "measured_microbatches": steps,
        "measured_optimizer_steps": measured_optimizer_steps,
        "measured_rows": measured_rows,
        "measured_graph_rows": measured_graph_rows,
        "measured_input_tokens": measured_tokens,
        "padding_fraction": 1 - measured_tokens / measured_padded_tokens,
        "measured_wall_seconds": total_seconds,
        "examples_per_second": measured_rows / total_seconds,
        "read_plus_collate_percent": (
            100
            * (
                aggregates["read"]["total_seconds"]
                + aggregates["collate_and_transfer"]["total_seconds"]
            )
            / total_seconds
        ),
        "stages": aggregates,
        "notes": [
            "read includes mmap/JSON decoding; first-iterator bucket setup may be in warmup",
            "collate_and_transfer combines CPU graph/tensor construction and device copies",
            "C is a compute-only proxy without SSL transfer; run C training to time actual weights",
            "GPU synchronization changes execution timing; compute share is not GPU utilization",
            "the optional report path is the sole persistent output",
        ],
        "peak_cuda_memory_allocated_bytes": (
            int(torch.cuda.max_memory_allocated(device)) if str(device).startswith("cuda") else None
        ),
    }


def benchmark(args):
    validate_settings(
        read_json(args.config), arm=args.arm, seed=args.seed, warmup=args.warmup, steps=args.steps
    )
    train_file, manifest = check_prepared(args.prepared, args.dataset)
    config = read_json(args.config)
    import torch

    torch.set_num_threads(args.threads)
    configure_math_precision(torch, args.precision)
    device_precision(args.precision, args.device, torch)
    if args.device.startswith("cuda") and not torch.cuda.is_available():
        raise RuntimeError("CUDA device required but unavailable")
    from pipeline.pdbert.model import PDBERTModel, load_official_encoder

    set_seed(args.seed, torch)
    arch = config["architecture"]
    model = PDBERTModel(
        load_official_encoder(args.model_dir),
        args.arm,
        graph_hidden=int(arch["graph_hidden"]),
        graph_depth=int(arch["graph_layers"]),
        graph_dropout=float(arch["graph_dropout"]),
        head_dropout=float(arch["head_dropout"]),
    ).to(args.device)
    optimizer = _optimizer(model, config, torch)
    print(
        f"BENCH_START dataset={args.dataset} arm={args.arm} "
        f"warmup={args.warmup} measured={args.steps} "
        f"prepared_train_rows={manifest['counts']['train']['rows']}",
        flush=True,
    )
    result = profile_batches(
        train_file=train_file,
        config=config,
        model=model,
        optimizer=optimizer,
        torch=torch,
        device=args.device,
        precision=args.precision,
        arm=args.arm,
        seed=args.seed,
        warmup=args.warmup,
        steps=args.steps,
    )
    result.update(
        {
            "dataset": args.dataset,
            "prepared_manifest_sha256": digest(args.prepared / "manifest.json"),
            "prepared_train_sha256": manifest["files"]["train"],
            "config_sha256": digest(args.config),
        }
    )
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset", required=True, choices=("primevul", "diversevul"))
    ap.add_argument("--arm", default="A", choices=("A", "B", "C"))
    ap.add_argument("--prepared", required=True, type=Path)
    ap.add_argument("--model-dir", required=True, type=Path)
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--device", default="cuda")
    ap.add_argument("--precision", default="fp32", choices=("fp32", "bf16"))
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--warmup", type=int, default=20)
    ap.add_argument("--steps", type=int, default=100)
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument(
        "--output", type=Path, help="optional standalone JSON report; no output by default"
    )
    args = ap.parse_args()
    if args.threads < 1:
        ap.error("threads must be positive")
    if args.output is not None and args.output.resolve().is_relative_to(args.prepared.resolve()):
        ap.error("benchmark report must not be written inside prepared artifact")
    report = benchmark(args)
    print("BENCH_RESULT " + json.dumps(report, sort_keys=True, allow_nan=False), flush=True)
    if args.output is not None:
        atomic_json(args.output, report)


if __name__ == "__main__":
    main()
