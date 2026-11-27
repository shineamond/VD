"""Resumable TRAIN-only contextual-node cache with length buckets and checksums."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from pipeline.pdbert.batching import collate, padding_statistics, plan_batches
from pipeline.pdbert.common import (
    atomic_json,
    atomic_torch,
    configure_math_precision,
    device_precision,
    digest,
    json_hash,
    read_json,
    rows,
    safe_model_identity,
    set_seed,
    sync,
)
from pipeline.pdbert.ssl_sampling import eligible


def identity(prepared, model_dir, precision, shard_size, batch_size, attention_budget, long_batch):
    manifest = read_json(prepared / "manifest.json")
    if (
        digest(prepared / "manifest.json")
        != read_json(prepared / "_COMPLETE.json")["manifest_sha256"]
    ):
        raise ValueError("prepared manifest integrity failed")
    return {
        "schema": 1,
        "artifact": "pdbert_contextual_ssl_cache_v2",
        "prepared_train_sha256": manifest["files"]["train"],
        "prepared_manifest_sha256": digest(prepared / "manifest.json"),
        "model": safe_model_identity(model_dir),
        "precision": precision,
        "feature_dtype": "float32",
        "shard_size": shard_size,
        "batch_size": batch_size,
        "attention_budget_b_l2": attention_budget,
        "long_batch": long_batch,
        "pooling": "contextual_mean_visible_node_tokens",
        "scope": "qualified_graph_and_SSL_DDG_eligible_only",
        "training_labels_in_cache": False,
    }


def verify(cache_dir, expected=None, deep=True):
    manifest_path = cache_dir / "manifest.json"
    complete = read_json(cache_dir / "_COMPLETE.json")
    if digest(manifest_path) != complete["manifest_sha256"]:
        raise ValueError("SSL cache manifest SHA mismatch")
    manifest = read_json(manifest_path)
    if expected is not None and manifest["identity"] != expected:
        raise ValueError("SSL cache identity mismatch; use a new cache directory")
    seen = set()
    for shard in manifest["shards"]:
        name = shard["file"]
        if Path(name).name != name or name in seen:
            raise ValueError("invalid cache shard name")
        seen.add(name)
        p = cache_dir / name
        if not p.is_file() or p.stat().st_size != shard["bytes"]:
            raise ValueError("cache shard missing or truncated")
        if deep and digest(p) != shard["sha256"]:
            raise ValueError("cache shard SHA mismatch")
    if not seen or sum(s["graphs"] for s in manifest["shards"]) != manifest["graphs"]:
        raise ValueError("empty/mismatched cache")
    return manifest


def eligible_shards(train_path, shard_size):
    buffer = []
    total = 0
    eligible_total = 0
    for row in rows(train_path):
        total += 1
        row.pop("label", None)
        if not row["graph_present"] or not eligible(
            len(row["node_tokens"]), row["edge_src"], row["edge_dst"], row["edge_type"]
        ):
            continue
        if any(t == 50265 for t in row["input_ids"]):
            raise ValueError(
                "TRAIN PDBERT added <MLM> input token disallowed for seed-shared cache"
            )
        buffer.append(row)
        eligible_total += 1
        if len(buffer) == shard_size:
            yield buffer, total, eligible_total
            buffer = []
    if buffer:
        yield buffer, total, eligible_total


def _encode_shard(
    items, encoder, *, torch, device, precision, pad_id, batch_size, attention_budget, long_batch
):
    result = {}
    batches = plan_batches(
        items,
        batch_size=batch_size,
        attention_budget=attention_budget,
        long_batch=long_batch,
        shuffle=False,
    )
    total = 0
    padded = 0
    context = device_precision(precision, device, torch)
    with torch.inference_mode():
        for mini in batches:
            batch = collate(mini, pad_id=pad_id, torch=torch, device=device)
            with context():
                states = encoder(
                    input_ids=batch["input_ids"], attention_mask=batch["attention_mask"]
                ).last_hidden_state
            states = states.float()
            n_nodes = int(batch["graph_owners"].numel())
            pooled = states.new_zeros((n_nodes, states.shape[-1]))
            counts = states.new_zeros((n_nodes, 1))
            if batch["inc_node"].numel():
                gathered = states[batch["inc_owner"], batch["inc_position"]]
                pooled.index_add_(0, batch["inc_node"], gathered)
                counts.index_add_(0, batch["inc_node"], states.new_ones((len(gathered), 1)))
            pooled = (pooled / counts.clamp_min(1)).cpu()
            start = 0
            for row in mini:
                count = len(row["node_tokens"])
                result[row["id"]] = {
                    "id": row["id"],
                    "node_features": pooled[start : start + count].clone(),
                    "edge_src": row["edge_src"],
                    "edge_dst": row["edge_dst"],
                    "edge_type": row["edge_type"],
                    "edge_label": row["edge_label"],
                }
                start += count
            a, b = padding_statistics(mini)
            total += a
            padded += b
    return [result[item["id"]] for item in items], total, padded, len(batches)


def build_cache(
    *,
    prepared,
    model_dir,
    cache_dir,
    device,
    precision,
    shard_size=512,
    batch_size=32,
    attention_budget=2_000_000,
    long_batch=8,
    threads=4,
):
    import torch

    torch.set_num_threads(threads)
    configure_math_precision(torch, precision)
    device_precision(precision, device, torch)
    expected = identity(
        prepared, model_dir, precision, shard_size, batch_size, attention_budget, long_batch
    )
    if (cache_dir / "_COMPLETE.json").exists():
        return verify(cache_dir, expected)
    if (
        not (prepared / "train.jsonl").is_file()
        or digest(prepared / "train.jsonl") != expected["prepared_train_sha256"]
    ):
        raise ValueError("TRAIN prepared input differs from its manifest")
    cache_dir.mkdir(parents=True, exist_ok=True)

    from pipeline.pdbert.model import load_official_encoder

    set_seed(0, torch)
    encoder = load_official_encoder(model_dir).to(device).eval()
    pad_id = int(encoder.config.pad_token_id)
    if pad_id < 0:
        raise ValueError("invalid PAD token id")
    if precision == "bf16":
        device_precision(precision, device, torch)
    shards = []
    actual = 0
    padded = 0
    encode_seconds = 0
    from pipeline.timing_ledger import phase

    try:
        for shard_id, (items, _, _) in enumerate(
            eligible_shards(prepared / "train.jsonl", shard_size)
        ):
            name = f"shard-{shard_id:06d}.pt"
            path = cache_dir / name
            receipt = cache_dir / f"{name}.json"
            if receipt.is_file():
                r = read_json(receipt)
                if (
                    r.get("identity_sha256") != json_hash(expected)
                    or r.get("graphs") != len(items)
                    or not path.is_file()
                    or digest(path) != r.get("sha256")
                ):
                    raise ValueError(f"corrupted or mismatched completed cache shard: {name}")
                shards.append(r)
                actual += r["actual_tokens"]
                padded += r["padded_tokens"]
                print(f"CACHE RESUME skip={name} graphs={r['graphs']}", flush=True)
                continue
            if path.exists():
                # Crash window: shard payload was committed but receipt was not.
                # Preserve the orphan for audit and rebuild ONLY this shard.
                orphan = cache_dir / f".orphan-{name}"
                if orphan.exists():
                    raise FileExistsError(f"previous orphan shard needs inspection: {orphan}")
                os.replace(path, orphan)
                print(
                    f"CACHE RECOVER incomplete-receipt shard={name}; "
                    f"quarantined={orphan.name}; rebuild one shard",
                    flush=True,
                )
            started = time.perf_counter()
            with phase("cache_encoder"):
                payload, tokens, pads, n_b = _encode_shard(
                    items,
                    encoder,
                    torch=torch,
                    device=device,
                    precision=precision,
                    pad_id=pad_id,
                    batch_size=batch_size,
                    attention_budget=attention_budget,
                    long_batch=long_batch,
                )
                sync(device, torch)
            elapsed = time.perf_counter() - started
            encode_seconds += elapsed
            actual += tokens
            padded += pads
            atomic_torch(torch, path, {"schema": 1, "graphs": payload})
            receipt_row = {
                "file": name,
                "bytes": path.stat().st_size,
                "sha256": digest(path),
                "identity_sha256": json_hash(expected),
                "graphs": len(payload),
                "nodes": sum(len(g["node_features"]) for g in payload),
                "actual_tokens": tokens,
                "padded_tokens": pads,
                "batches": n_b,
            }
            atomic_json(receipt, receipt_row)
            shards.append(receipt_row)
            print(
                f"CACHE {name} graphs={len(payload)} batches={n_b} padding_ratio={pads/max(1,tokens):.3f} encoder_seconds={elapsed:.1f}",
                flush=True,
            )
    finally:
        del encoder
        if str(device).startswith("cuda"):
            torch.cuda.empty_cache()
    if not shards:
        raise ValueError("no eligible TRAIN DDG graphs; SSL cannot run")
    # Counts include all TRAIN records only when the final partial/full shard was yielded.
    train_census = read_json(prepared / "manifest.json")["counts"]["train"]
    train_count = train_census["rows"]
    qualified_count = train_census.get("qualified_graph_locators", train_census.get("graphs", 0))
    if qualified_count < sum(s["graphs"] for s in shards) or (
        "ssl_eligible_graphs" in train_census
        and train_census["ssl_eligible_graphs"] != sum(s["graphs"] for s in shards)
    ):
        raise ValueError("TRAIN qualified/SSL-eligible graph census differs from cache")
    manifest = {
        "identity": expected,
        "identity_sha256": json_hash(expected),
        "shards": shards,
        "graphs": sum(s["graphs"] for s in shards),
        "nodes": sum(s["nodes"] for s in shards),
        "eligible_train_graphs": sum(s["graphs"] for s in shards),
        "qualified_train_graphs": qualified_count,
        "ineligible_qualified_graphs": qualified_count - sum(s["graphs"] for s in shards),
        "train_rows": train_count,
        "padding_ratio": padded / max(1, actual),
        "test_labels_read": False,
    }
    atomic_json(cache_dir / "manifest.json", manifest)
    atomic_json(
        cache_dir / "_COMPLETE.json", {"manifest_sha256": digest(cache_dir / "manifest.json")}
    )
    return verify(cache_dir, expected, deep=False)


def main():
    ap = argparse.ArgumentParser()
    for name in ("prepared", "model-dir", "cache-dir"):
        ap.add_argument("--" + name, type=Path, required=True)
    ap.add_argument("--device", default="cuda")
    ap.add_argument("--precision", choices=("fp32", "bf16"), default="fp32")
    ap.add_argument("--shard-size", type=int, default=512)
    ap.add_argument("--batch-size", type=int, default=32)
    ap.add_argument("--attention-budget", type=int, default=2_000_000)
    ap.add_argument("--long-batch", type=int, default=8)
    ap.add_argument("--threads", type=int, default=4)
    a = ap.parse_args()
    import torch

    from pipeline.pdbert.resources import resource_stage, write_code_provenance

    write_code_provenance(a.cache_dir, action="cache")
    with resource_stage(
        "cache",
        a.cache_dir,
        device=a.device,
        torch=torch,
        already_complete=(a.cache_dir / "_COMPLETE.json").is_file(),
    ):
        output = build_cache(
            prepared=a.prepared,
            model_dir=a.model_dir,
            cache_dir=a.cache_dir,
            device=a.device,
            precision=a.precision,
            shard_size=a.shard_size,
            batch_size=a.batch_size,
            attention_budget=a.attention_budget,
            long_batch=a.long_batch,
            threads=a.threads,
        )
    print(
        json.dumps(
            {
                "cache_complete": True,
                "graphs": output["graphs"],
                "padding_ratio": output["padding_ratio"],
            }
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
