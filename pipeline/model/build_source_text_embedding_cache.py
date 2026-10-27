from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

import numpy as np

try:
    from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file
    from pipeline.timing_ledger import artifact_attempt
    from pipeline.output_lock import acquire_output_lock
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file
    from pipeline.timing_ledger import artifact_attempt
    from pipeline.output_lock import acquire_output_lock


from pipeline.model.ssl_source_contract import TEXT_CACHE as ARTIFACT, REPRESENTATIONS
from pipeline.model import representation_materialization_core as representations
SHARD_COUNT = 64
HIDDEN_SIZE = 768
CACHE_DTYPE = "float16_le"
CACHE_NUMPY_DTYPE = np.dtype("<f2")

# Canonical bucket boundaries are frozen and device-agnostic. Runtime batch
# limits are explicit artifact-identity inputs so CPU/GPU throughput tuning does
# not change canonical token tensors, node order, pooling, or cache semantics.
BATCH_POLICY = {
    "name": "deterministic_sequence_length_buckets_v4",
    "sequence_bucket_ceilings": [16, 32, 64, 128, 256],
    "attention_cost_budget_b_l2": 2_000_000,
    "max_batch_nodes": 256,
    "long_bucket_min_sequence_tokens": 129,
    "long_bucket_max_batch_nodes": 16,
    "ordering_within_bucket": "stable_ascending_sequence_length_then_canonical_node_index",
    "cross_bucket_batches_allowed": False,
}

POOLING_POLICY = {
    "name": "masked_mean_content_tokens_v1",
    "content_slice": "positions_1_through_length_minus_2",
    "exclude_bos": True,
    "exclude_eos": True,
    "exclude_padding": True,
    "zero_content_fallback": "bos_hidden_state",
}

# Preserve the frozen UniXcoder pooling/dtype recipe without copying
# PV-specific numerical audit findings onto DV/MG unmeasured sources.
CACHE_NUMERIC_CONTRACT = {
    "name": "fp32_encoder_pooled_fp16_output_v1",
    "encoder_forward_dtype": "float32",
    "cache_dtype": CACHE_DTYPE,
    "pooling": POOLING_POLICY["name"],
    "cross_dataset_equivalence_claimed": False,
}


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise TypeError(f"{path}: expected JSON object")
    return value


def _model_tree(model_dir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted(p for p in model_dir.rglob("*") if p.is_file()):
        rows.append(
            {
                "path": path.relative_to(model_dir).as_posix(),
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    if not rows:
        raise ValueError(f"empty model directory: {model_dir}")
    return rows


def _normalize_device_name(device: str) -> str:
    value = device.strip().lower()
    if value not in {"cpu", "cuda"}:
        raise ValueError(f"unsupported embedding device: {device!r}; expected cpu or cuda")
    return value


def _batch_policy(
    *,
    attention_cost_budget_b_l2: int,
    max_batch_nodes: int,
    long_bucket_max_batch_nodes: int,
) -> dict[str, Any]:
    if attention_cost_budget_b_l2 <= 0:
        raise ValueError("attention_cost_budget_b_l2 must be positive")
    if max_batch_nodes <= 0:
        raise ValueError("max_batch_nodes must be positive")
    if long_bucket_max_batch_nodes <= 0:
        raise ValueError("long_bucket_max_batch_nodes must be positive")
    policy = dict(BATCH_POLICY)
    policy["sequence_bucket_ceilings"] = list(BATCH_POLICY["sequence_bucket_ceilings"])
    policy["attention_cost_budget_b_l2"] = int(attention_cost_budget_b_l2)
    policy["max_batch_nodes"] = int(max_batch_nodes)
    policy["long_bucket_max_batch_nodes"] = int(long_bucket_max_batch_nodes)
    return policy


def _nvidia_driver_version() -> str:
    proc = subprocess.run(
        [
            "nvidia-smi",
            "--query-gpu=driver_version",
            "--format=csv,noheader",
            "--id=0",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "CUDA device selected but nvidia-smi driver query failed: "
            + proc.stderr.strip()[-500:]
        )
    values = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if len(values) != 1:
        raise RuntimeError(f"unexpected nvidia-smi driver response: {values!r}")
    return values[0]


def _runtime_device_identity(torch: Any, device: str) -> dict[str, Any]:
    device = _normalize_device_name(device)
    if device == "cpu":
        return {
            "type": "cpu",
            "torch_cuda_available": bool(torch.cuda.is_available()),
        }
    if not torch.cuda.is_available():
        raise RuntimeError("CUDA device requested but torch.cuda.is_available() is false")
    if torch.cuda.device_count() < 1:
        raise RuntimeError("CUDA device requested but no CUDA devices are visible")
    props = torch.cuda.get_device_properties(0)
    capability = torch.cuda.get_device_capability(0)
    return {
        "type": "cuda",
        "index": 0,
        "name": torch.cuda.get_device_name(0),
        "compute_capability": [int(capability[0]), int(capability[1])],
        "total_memory_bytes": int(props.total_memory),
        "torch_cuda_build": torch.version.cuda,
        "cudnn_version": (
            int(torch.backends.cudnn.version())
            if torch.backends.cudnn.is_available()
            and torch.backends.cudnn.version() is not None
            else None
        ),
        "nvidia_driver_version": _nvidia_driver_version(),
    }


def _sequence_bucket_ceiling(length: int, batch_policy: dict[str, Any] = BATCH_POLICY) -> int:
    for ceiling in batch_policy["sequence_bucket_ceilings"]:
        if length <= int(ceiling):
            return int(ceiling)
    raise ValueError(f"sequence length exceeds frozen bucket ceiling: {length}")


def _plan_batch_indices(
    lengths: np.ndarray, batch_policy: dict[str, Any] = BATCH_POLICY
) -> list[np.ndarray]:
    if lengths.ndim != 1:
        raise ValueError("lengths must be rank-1")
    if len(lengths) == 0:
        return []
    if np.any(lengths < 2):
        raise ValueError("token sequence shorter than BOS+EOS")
    if np.any(lengths > 256):
        raise ValueError("token sequence exceeds frozen 256-token ceiling")

    buckets: dict[int, list[int]] = {
        int(ceiling): [] for ceiling in batch_policy["sequence_bucket_ceilings"]
    }
    for index, raw_length in enumerate(lengths):
        buckets[_sequence_bucket_ceiling(int(raw_length), batch_policy)].append(index)

    budget = int(batch_policy["attention_cost_budget_b_l2"])
    max_nodes = int(batch_policy["max_batch_nodes"])
    long_min = int(batch_policy["long_bucket_min_sequence_tokens"])
    long_max_nodes = int(batch_policy["long_bucket_max_batch_nodes"])
    batches: list[np.ndarray] = []

    for ceiling in batch_policy["sequence_bucket_ceilings"]:
        ceiling = int(ceiling)
        members = buckets[ceiling]
        members.sort(key=lambda index: (int(lengths[index]), index))
        current: list[int] = []
        current_max = 0
        for index in members:
            length = int(lengths[index])
            candidate_max = max(current_max, length)
            candidate_n = len(current) + 1
            node_limit = long_max_nodes if ceiling >= long_min else max_nodes
            exceeds = (
                candidate_n > node_limit
                or candidate_n * candidate_max * candidate_max > budget
            )
            if current and exceeds:
                batches.append(np.asarray(current, dtype=np.int64))
                current = []
                current_max = 0
            current.append(index)
            current_max = max(current_max, length)
        if current:
            batches.append(np.asarray(current, dtype=np.int64))

    return batches


def _valid_completed_shard(
    work_dir: Path, shard_index: int, identity_sha256: str, *, deep: bool = False
) -> bool:
    shard_name = f"shard-{shard_index:03d}-of-{SHARD_COUNT:03d}"
    shard_dir = work_dir / shard_name
    manifest_path = shard_dir / "manifest.json"
    complete_path = shard_dir / "complete.json"
    embedding_path = shard_dir / "node_embeddings.f16"
    if not (manifest_path.is_file() and complete_path.is_file() and embedding_path.is_file()):
        return False
    try:
        complete = _load_json(complete_path)
        manifest = _load_json(manifest_path)
        if complete.get("artifact") != ARTIFACT or manifest.get("artifact") != ARTIFACT:
            return False
        if complete.get("identity_sha256") != identity_sha256:
            return False
        if complete.get("manifest_sha256") != sha256_file(manifest_path):
            return False
        record = manifest.get("embedding_file", {})
        if record.get("bytes") != embedding_path.stat().st_size:
            return False
        if deep and record.get("sha256") != sha256_file(embedding_path):
            return False
        return True
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return False


def _process_shard(
    *,
    representation_dir: Path,
    work_dir: Path,
    shard_index: int,
    identity_sha256: str,
    model: Any,
    config: Any,
    torch: Any,
    device: str,
    batch_policy: dict[str, Any],
) -> dict[str, Any]:
    shard_name = f"shard-{shard_index:03d}-of-{SHARD_COUNT:03d}"
    rep_dir = representation_dir / "shards" / shard_name
    rep_manifest_path = rep_dir / "manifest.json"
    rep_complete_path = rep_dir / "complete.json"
    rep_manifest = _load_json(rep_manifest_path)
    rep_complete = _load_json(rep_complete_path)
    if rep_complete.get("manifest_sha256") != sha256_file(rep_manifest_path):
        raise ValueError(f"{shard_name}: representation manifest integrity mismatch")

    nodes = int(rep_manifest["counts"]["nodes"])
    token_ptr_path = rep_dir / "node_token_ptr.u64"
    token_ids_path = rep_dir / "node_token_ids.u32"
    token_ptr = np.memmap(token_ptr_path, dtype="<u8", mode="r")
    token_ids = np.memmap(token_ids_path, dtype="<u4", mode="r")
    if len(token_ptr) != nodes + 1:
        raise ValueError(f"{shard_name}: token pointer length mismatch")
    if int(token_ptr[0]) != 0 or int(token_ptr[-1]) != len(token_ids):
        raise ValueError(f"{shard_name}: token pointer boundary mismatch")
    lengths = np.diff(token_ptr).astype(np.int64, copy=False)
    if np.any(lengths < 2) or np.any(lengths > 256):
        raise ValueError(f"{shard_name}: sequence length outside frozen 256-token contract")

    final_dir = work_dir / shard_name
    for stale_temp in work_dir.glob(f".{shard_name}.tmp-*"):
        if stale_temp.is_dir():
            shutil.rmtree(stale_temp)
        else:
            stale_temp.unlink()
    temp_dir = work_dir / f".{shard_name}.tmp-{os.getpid()}"
    temp_dir.mkdir(parents=True)
    embedding_path = temp_dir / "node_embeddings.f16"
    embeddings = np.memmap(
        embedding_path,
        dtype=CACHE_NUMPY_DTYPE,
        mode="w+",
        shape=(nodes, HIDDEN_SIZE),
    )

    batches = _plan_batch_indices(lengths, batch_policy)
    actual_tokens = 0
    padded_tokens = 0
    zero_content_nodes = 0
    max_batch_nodes = 0
    max_batch_sequence = 0
    bucket_stats = {
        str(int(ceiling)): {
            "nodes": 0,
            "batches": 0,
            "actual_sequence_tokens": 0,
            "padded_sequence_tokens": 0,
        }
        for ceiling in batch_policy["sequence_bucket_ceilings"]
    }

    with torch.inference_mode():
        for indices in batches:
            batch_lengths = lengths[indices]
            batch_size = len(indices)
            max_len = int(batch_lengths.max())
            input_ids = torch.full(
                (batch_size, max_len),
                int(config.pad_token_id),
                dtype=torch.long,
            )
            attention_mask = torch.zeros((batch_size, max_len), dtype=torch.long)
            for row_index, (node_index, raw_length) in enumerate(zip(indices, batch_lengths)):
                node_index = int(node_index)
                length = int(raw_length)
                start = int(token_ptr[node_index])
                end = int(token_ptr[node_index + 1])
                sequence = np.asarray(token_ids[start:end], dtype=np.int64)
                if int(sequence[0]) != int(config.bos_token_id):
                    raise ValueError(f"{shard_name}: node {node_index}: BOS mismatch")
                if int(sequence[-1]) != int(config.eos_token_id):
                    raise ValueError(f"{shard_name}: node {node_index}: EOS mismatch")
                input_ids[row_index, :length] = torch.from_numpy(sequence)
                attention_mask[row_index, :length] = 1

            if device == "cuda":
                input_ids = input_ids.to("cuda:0", non_blocking=False)
                attention_mask = attention_mask.to("cuda:0", non_blocking=False)
            hidden = model(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
            pooled_rows = []
            for row_index, raw_length in enumerate(batch_lengths):
                length = int(raw_length)
                if length > 2:
                    pooled = hidden[row_index, 1 : length - 1].mean(dim=0)
                else:
                    pooled = hidden[row_index, 0]
                    zero_content_nodes += 1
                pooled_rows.append(pooled)
            pooled_batch = torch.stack(pooled_rows).cpu().numpy().astype(CACHE_NUMPY_DTYPE)
            embeddings[indices, :] = pooled_batch

            batch_actual_tokens = int(batch_lengths.sum())
            batch_padded_tokens = batch_size * max_len
            actual_tokens += batch_actual_tokens
            padded_tokens += batch_padded_tokens
            bucket_key = str(_sequence_bucket_ceiling(max_len, batch_policy))
            bucket_stats[bucket_key]["nodes"] += batch_size
            bucket_stats[bucket_key]["batches"] += 1
            bucket_stats[bucket_key]["actual_sequence_tokens"] += batch_actual_tokens
            bucket_stats[bucket_key]["padded_sequence_tokens"] += batch_padded_tokens
            max_batch_nodes = max(max_batch_nodes, batch_size)
            max_batch_sequence = max(max_batch_sequence, max_len)

    embeddings.flush()
    del embeddings
    with embedding_path.open("rb") as handle:
        os.fsync(handle.fileno())

    embedding_sha = sha256_file(embedding_path)
    manifest = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "identity_sha256": identity_sha256,
        "shard_index": shard_index,
        "shard_name": shard_name,
        "nodes": nodes,
        "hidden_size": HIDDEN_SIZE,
        "dtype": CACHE_DTYPE,
        "pooling": POOLING_POLICY,
        "batch_policy": batch_policy,
        "batch_stats": {
            "batches": len(batches),
            "actual_sequence_tokens": actual_tokens,
            "padded_sequence_tokens": padded_tokens,
            "padding_ratio": padded_tokens / actual_tokens if actual_tokens else 0.0,
            "max_batch_nodes": max_batch_nodes,
            "max_batch_sequence_tokens": max_batch_sequence,
            "zero_content_nodes": zero_content_nodes,
            "buckets": {
                key: {
                    **record,
                    "padding_ratio": (
                        record["padded_sequence_tokens"]
                        / record["actual_sequence_tokens"]
                        if record["actual_sequence_tokens"]
                        else 0.0
                    ),
                }
                for key, record in bucket_stats.items()
            },
        },
        "representation_shard": {
            "manifest_sha256": sha256_file(rep_manifest_path),
            "complete_sha256": sha256_file(rep_complete_path),
            "node_token_ptr_sha256": sha256_file(token_ptr_path),
            "node_token_ids_sha256": sha256_file(token_ids_path),
        },
        "embedding_file": {
            "name": embedding_path.name,
            "bytes": embedding_path.stat().st_size,
            "items": nodes * HIDDEN_SIZE,
            "shape": [nodes, HIDDEN_SIZE],
            "sha256": embedding_sha,
        },
    }
    atomic_write_bytes(temp_dir / "manifest.json", pretty_json_bytes(manifest))
    complete = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "identity_sha256": identity_sha256,
        "shard_index": shard_index,
        "nodes": nodes,
        "manifest_sha256": sha256_file(temp_dir / "manifest.json"),
        "embedding_sha256": embedding_sha,
    }
    atomic_write_bytes(temp_dir / "complete.json", pretty_json_bytes(complete))
    if final_dir.exists():
        shutil.rmtree(final_dir)
    os.replace(temp_dir, final_dir)
    return manifest


def build(
    *,
    representation_dir: Path,
    model_dir: Path,
    model_repo: str,
    model_revision: str,
    output_dir: Path,
    threads: int,
    device: str,
    attention_cost_budget_b_l2: int,
    max_batch_nodes: int,
    long_bucket_max_batch_nodes: int,
    dataset: str,
) -> None:
    if threads <= 0:
        raise ValueError("threads must be positive")
    device = _normalize_device_name(device)
    batch_policy = _batch_policy(
        attention_cost_budget_b_l2=attention_cost_budget_b_l2,
        max_batch_nodes=max_batch_nodes,
        long_bucket_max_batch_nodes=long_bucket_max_batch_nodes,
    )
    if output_dir.joinpath("_COMPLETE.json").exists():
        raise FileExistsError(f"completed artifact is immutable: {output_dir}")

    lock = acquire_output_lock(output_dir)
    # Lock is released after the centralized artifact attempt finishes.
    newly_completed_shards = 0
    newly_completed_nodes = 0
    try:
        representation_complete_path = representation_dir / "_COMPLETE.json"
        representation_manifest_path = representation_dir / "manifest.json"
        representation_complete = _load_json(representation_complete_path)
        representation_manifest = _load_json(representation_manifest_path)
        representation_identity = _load_json(representation_dir / "run_identity.json")
        if (
            dataset not in REPRESENTATIONS
            or representation_complete.get("artifact") != REPRESENTATIONS[dataset]
            or representation_manifest.get("artifact") != REPRESENTATIONS[dataset]
            or representation_identity.get("artifact") != REPRESENTATIONS[dataset]
            or representation_identity.get("dataset") != dataset
            or representation_identity.get("content_identity")
            != representations.CONTENT_IDENTITY
            or representation_complete.get("identity_sha256")
            != sha256_file(representation_dir / "run_identity.json")
            or representation_identity.get("universe", {}).get("name")
            != representation_manifest.get("scope", {}).get("universe")
        ):
            raise ValueError("shared text cache representation dataset/content mismatch")
        if representation_complete.get("manifest_sha256") != sha256_file(representation_manifest_path):
            raise ValueError("representation manifest integrity mismatch")
        if representation_complete.get("sample_index_sha256") != sha256_file(
            representation_dir / "sample_index.jsonl"
        ):
            raise ValueError("representation sample-index integrity mismatch")
        scope = representation_manifest.get("scope", {})
        if not isinstance(scope, dict) or type(scope.get("samples")) is not int or scope["samples"] <= 0:
            raise ValueError("source representation scope/sample count invalid")
        if int(representation_manifest["totals"]["nodes"]) <= 0:
            raise ValueError("canonical preclean representation has no nodes")

        if device == "cuda":
            os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")

        import torch
        import transformers
        from transformers import AutoConfig, AutoModel

        torch.set_num_threads(threads)
        torch.set_num_interop_threads(1)
        torch.use_deterministic_algorithms(True)
        if device == "cuda":
            torch.backends.cudnn.benchmark = False
            torch.backends.cudnn.deterministic = True
        if hasattr(torch, "set_float32_matmul_precision"):
            torch.set_float32_matmul_precision("highest")

        config = AutoConfig.from_pretrained(model_dir, local_files_only=True)
        if (
            getattr(config, "model_type", None) != "roberta"
            or int(config.hidden_size) != HIDDEN_SIZE
            or int(config.max_position_embeddings) != 1026
            or int(config.pad_token_id) != 1
            or int(config.bos_token_id) != 0
            or int(config.eos_token_id) != 2
        ):
            raise ValueError("UniXcoder model config violates frozen encoder contract")
        runtime_device = _runtime_device_identity(torch, device)
        model = AutoModel.from_pretrained(model_dir, local_files_only=True)
        model.eval()
        model.to("cuda:0" if device == "cuda" else "cpu")
        if type(model).__name__ != "RobertaModel":
            raise ValueError(f"unexpected model class: {type(model).__name__}")

        model_files = _model_tree(model_dir)
        model_identity = {
            "repo_id": model_repo,
            "revision": model_revision,
            "model_class": type(model).__name__,
            "model_type": config.model_type,
            "hidden_size": int(config.hidden_size),
            "max_position_embeddings": int(config.max_position_embeddings),
            "pad_token_id": int(config.pad_token_id),
            "bos_token_id": int(config.bos_token_id),
            "eos_token_id": int(config.eos_token_id),
            "files": model_files,
        }
        package_versions = {
            "python": sys.version.split()[0],
            "torch": torch.__version__,
            "transformers": transformers.__version__,
            "numpy": np.__version__,
        }
        producer_sha = sha256_file(Path(__file__))
        identity = {
            "schema_version": 1,
            "artifact": ARTIFACT,
            "representation_complete_sha256": sha256_file(representation_complete_path),
            "representation_manifest_sha256": sha256_file(representation_manifest_path),
            "representation_sample_index_sha256": representation_complete["sample_index_sha256"],
            "representation_nodes": int(representation_manifest["totals"]["nodes"]),
            "ssl_dataset": dataset,
            "model": model_identity,
            "pooling": POOLING_POLICY,
            "numeric_contract": CACHE_NUMERIC_CONTRACT,
            "cache_dtype": CACHE_DTYPE,
            "batch_policy": batch_policy,
        }
        runtime_provenance = {
            "runtime": {
                "device": runtime_device,
                "threads": threads,
                "interop_threads": 1,
                "deterministic_algorithms": True,
                "float32_matmul_precision": "highest",
                "cublas_workspace_config": (
                    os.environ.get("CUBLAS_WORKSPACE_CONFIG") if device == "cuda" else None
                ),
                "packages": package_versions,
            },
            "producer_source_sha256": producer_sha,
        }
        identity_bytes = pretty_json_bytes(identity)
        identity_sha256 = __import__("hashlib").sha256(identity_bytes).hexdigest()

        output_dir.mkdir(parents=True, exist_ok=True)
        with artifact_attempt(
            artifact="source_text_embedding_cache",
            output_dir=output_dir,
            device=device,
            details={
                "dataset": dataset,
                "threads": threads,
                "model_repo": model_repo,
                "model_revision": model_revision,
                "completed_shards_before": None,
                "newly_completed_shards": 0,
                "newly_completed_nodes": 0,
                "cache_complete_sha256": None,
            },
        ) as receipt:
            identity_path = output_dir / "run_identity.json"
            if identity_path.exists():
                if identity_path.read_bytes() != identity_bytes:
                    raise ValueError("partial embedding-cache identity mismatch; use fresh output directory")
            else:
                atomic_write_bytes(identity_path, identity_bytes)

            work_dir = output_dir / ".work"
            final_shards = output_dir / "shards"
            # A previous attempt may have atomically published all shards,
            # then died before writing the root completion receipt. Never
            # rebuild or overwrite those already-published tensors.
            published = final_shards.exists()
            if published:
                if not final_shards.is_dir() or final_shards.is_symlink():
                    raise ValueError("published embedding shards are not a safe directory")
                if work_dir.exists():
                    raise ValueError("ambiguous partial cache: both .work and shards exist")
                for index in range(SHARD_COUNT):
                    if not _valid_completed_shard(
                        final_shards, index, identity_sha256, deep=True,
                    ):
                        raise ValueError(
                            f"published embedding shard {index} invalid; "
                            "refusing to rebuild sealed data"
                        )
                pending: list[int] = []
            else:
                work_dir.mkdir(exist_ok=True)
                pending = [
                    index
                    for index in range(SHARD_COUNT)
                    if not _valid_completed_shard(work_dir, index, identity_sha256)
                ]
            completed_before = SHARD_COUNT - len(pending)
            receipt["completed_shards_before"] = completed_before
            print(
                f"Shared source text embedding cache: nodes={identity['representation_nodes']} "
                f"shards={SHARD_COUNT} completed={completed_before} pending={len(pending)} "
                f"threads={threads} device={device}",
                flush=True,
            )

            for done, index in enumerate(pending, 1):
                manifest = _process_shard(
                    representation_dir=representation_dir,
                    work_dir=work_dir,
                    shard_index=index,
                    identity_sha256=identity_sha256,
                    model=model,
                    config=config,
                    torch=torch,
                    device=device,
                    batch_policy=batch_policy,
                )
                newly_completed_shards += 1
                newly_completed_nodes += int(manifest["nodes"])
                receipt["newly_completed_shards"] = newly_completed_shards
                receipt["newly_completed_nodes"] = newly_completed_nodes
                stats = manifest["batch_stats"]
                print(
                    f"text embedding shard complete: {completed_before + done}/{SHARD_COUNT} "
                    f"shard={index} nodes={manifest['nodes']} batches={stats['batches']} "
                    f"padding_ratio={stats['padding_ratio']:.4f}",
                    flush=True,
                )

            if not published:
                for index in range(SHARD_COUNT):
                    if not _valid_completed_shard(work_dir, index, identity_sha256):
                        raise ValueError(f"incomplete/invalid embedding shard {index}")
                for stale_temp in work_dir.glob(".shard-*.tmp-*"):
                    if stale_temp.is_dir():
                        shutil.rmtree(stale_temp)
                    else:
                        stale_temp.unlink()
                # A single rename publishes only the completed shard set.
                # Recovery above verifies this same set if root sealing fails.
                if final_shards.exists():
                    raise FileExistsError(final_shards)
                os.replace(work_dir, final_shards)

            shard_records = []
            total_nodes = 0
            total_bytes = 0
            total_actual_tokens = 0
            total_padded_tokens = 0
            total_batches = 0
            zero_content_nodes = 0
            global_bucket_stats = {
                str(int(ceiling)): {
                    "nodes": 0,
                    "batches": 0,
                    "actual_sequence_tokens": 0,
                    "padded_sequence_tokens": 0,
                }
                for ceiling in batch_policy["sequence_bucket_ceilings"]
            }
            for index in range(SHARD_COUNT):
                shard_name = f"shard-{index:03d}-of-{SHARD_COUNT:03d}"
                shard_dir = final_shards / shard_name
                manifest = _load_json(shard_dir / "manifest.json")
                complete = _load_json(shard_dir / "complete.json")
                stats = manifest["batch_stats"]
                total_nodes += int(manifest["nodes"])
                total_bytes += int(manifest["embedding_file"]["bytes"])
                total_actual_tokens += int(stats["actual_sequence_tokens"])
                total_padded_tokens += int(stats["padded_sequence_tokens"])
                total_batches += int(stats["batches"])
                zero_content_nodes += int(stats["zero_content_nodes"])
                for key, bucket in stats["buckets"].items():
                    for field in (
                        "nodes",
                        "batches",
                        "actual_sequence_tokens",
                        "padded_sequence_tokens",
                    ):
                        global_bucket_stats[key][field] += int(bucket[field])
                shard_records.append(
                    {
                        "shard_index": index,
                        "nodes": int(manifest["nodes"]),
                        "embedding_sha256": manifest["embedding_file"]["sha256"],
                        "manifest_sha256": sha256_file(shard_dir / "manifest.json"),
                        "complete_sha256": sha256_file(shard_dir / "complete.json"),
                    }
                )
            if total_nodes != identity["representation_nodes"]:
                raise ValueError("global embedding node coverage mismatch")
            if total_actual_tokens != int(representation_manifest["totals"]["packed_sequence_tokens"]):
                raise ValueError("global embedding token coverage mismatch")

            manifest = {
                "schema_version": 1,
                "artifact": ARTIFACT,
                "identity_sha256": identity_sha256,
                "scope": {
                    "universe": scope["universe"],
                    "samples": int(representation_manifest["scope"]["samples"]),
                    "nodes": total_nodes,
                },
                "embedding": {
                    "hidden_size": HIDDEN_SIZE,
                    "dtype": CACHE_DTYPE,
                    "bytes": total_bytes,
                    "pooling": POOLING_POLICY,
                    "canonical_source_of_truth": "pinned source representation token and structural tensors",
                    "derived_acceleration_cache": True,
                    "numeric_contract": CACHE_NUMERIC_CONTRACT,
                },
                "batching": {
                    "policy": batch_policy,
                    "batches": total_batches,
                    "actual_sequence_tokens": total_actual_tokens,
                    "padded_sequence_tokens": total_padded_tokens,
                    "padding_ratio": total_padded_tokens / total_actual_tokens,
                    "zero_content_nodes": zero_content_nodes,
                    "buckets": {
                        key: {
                            **record,
                            "padding_ratio": (
                                record["padded_sequence_tokens"]
                                / record["actual_sequence_tokens"]
                                if record["actual_sequence_tokens"]
                                else 0.0
                            ),
                        }
                        for key, record in global_bucket_stats.items()
                    },
                },
                "model": model_identity,
                "runtime": runtime_provenance["runtime"],
                "representation_complete_sha256": identity["representation_complete_sha256"],
                "representation_manifest_sha256": identity["representation_manifest_sha256"],
                "shards": shard_records,
            }
            atomic_write_bytes(output_dir / "manifest.json", pretty_json_bytes(manifest))
            complete = {
                "schema_version": 1,
                "artifact": ARTIFACT,
                "identity_sha256": identity_sha256,
                "nodes": total_nodes,
                "shards": SHARD_COUNT,
                "manifest_sha256": sha256_file(output_dir / "manifest.json"),
                "run_identity_sha256": sha256_file(identity_path),
            }
            atomic_write_bytes(
                output_dir / "provenance.json", pretty_json_bytes(runtime_provenance)
            )
            complete["provenance_sha256"] = sha256_file(output_dir / "provenance.json")
            atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes(complete))
            receipt["cache_complete_sha256"] = sha256_file(
                output_dir / "_COMPLETE.json"
            )
    finally:
        lock.close()


def verify(output_dir: Path, *, deep: bool) -> None:
    complete_path = output_dir / "_COMPLETE.json"
    manifest_path = output_dir / "manifest.json"
    identity_path = output_dir / "run_identity.json"
    complete = _load_json(complete_path)
    manifest = _load_json(manifest_path)
    identity = _load_json(identity_path)
    if complete.get("artifact") != ARTIFACT or manifest.get("artifact") != ARTIFACT:
        raise ValueError("embedding cache artifact mismatch")
    if complete.get("provenance_sha256") != sha256_file(output_dir / "provenance.json"):
        raise ValueError("SSL text embedding provenance checksum mismatch")
    if complete.get("manifest_sha256") != sha256_file(manifest_path):
        raise ValueError("embedding cache manifest hash mismatch")
    if complete.get("run_identity_sha256") != sha256_file(identity_path):
        raise ValueError("embedding cache identity hash mismatch")
    if complete.get("nodes") != manifest.get("scope", {}).get("nodes"):
        raise ValueError("embedding cache node count mismatch")
    if complete.get("shards") != SHARD_COUNT or len(manifest.get("shards", [])) != SHARD_COUNT:
        raise ValueError("embedding cache shard count mismatch")
    if (output_dir / ".work").exists():
        raise ValueError("completed embedding cache retains work directory")
    for record in manifest["shards"]:
        index = int(record["shard_index"])
        shard_dir = output_dir / "shards" / f"shard-{index:03d}-of-{SHARD_COUNT:03d}"
        if sha256_file(shard_dir / "manifest.json") != record["manifest_sha256"]:
            raise ValueError(f"embedding shard {index}: manifest mismatch")
        if sha256_file(shard_dir / "complete.json") != record["complete_sha256"]:
            raise ValueError(f"embedding shard {index}: complete mismatch")
        shard_manifest = _load_json(shard_dir / "manifest.json")
        embedding_path = shard_dir / "node_embeddings.f16"
        if embedding_path.stat().st_size != shard_manifest["embedding_file"]["bytes"]:
            raise ValueError(f"embedding shard {index}: byte size mismatch")
        if deep and sha256_file(embedding_path) != record["embedding_sha256"]:
            raise ValueError(f"embedding shard {index}: data hash mismatch")
    if identity.get("cache_dtype") != CACHE_DTYPE:
        raise ValueError("embedding cache dtype mismatch")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--representation-dir", type=Path)
    parser.add_argument("--dataset", choices=sorted(REPRESENTATIONS))
    parser.add_argument("--model-dir", type=Path)
    parser.add_argument("--model-repo")
    parser.add_argument("--model-revision")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--threads", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    parser.add_argument("--device", choices=("cpu", "cuda"), default="cpu")
    parser.add_argument(
        "--attention-cost-budget-b-l2",
        type=int,
        default=int(BATCH_POLICY["attention_cost_budget_b_l2"]),
    )
    parser.add_argument(
        "--max-batch-nodes", type=int, default=int(BATCH_POLICY["max_batch_nodes"])
    )
    parser.add_argument(
        "--long-bucket-max-batch-nodes",
        type=int,
        default=int(BATCH_POLICY["long_bucket_max_batch_nodes"]),
    )
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--deep", action="store_true")
    args = parser.parse_args()

    output_dir = args.output_dir.resolve()
    if args.verify:
        verify(output_dir, deep=args.deep)
        level = "deep" if args.deep else "manifest"
        print(f"Shared source text embedding cache integrity: PASS ({level}) ({output_dir})")
        return

    required = {
        "representation_dir": args.representation_dir,
        "model_dir": args.model_dir,
        "model_repo": args.model_repo,
        "model_revision": args.model_revision,
    }
    missing = [name for name, value in required.items() if value is None]
    if missing:
        parser.error("missing build arguments: " + ", ".join(missing))
    build(
        representation_dir=args.representation_dir.resolve(),
        model_dir=args.model_dir.resolve(),
        model_repo=args.model_repo,
        model_revision=args.model_revision,
        output_dir=output_dir,
        threads=args.threads,
        device=args.device,
        attention_cost_budget_b_l2=args.attention_cost_budget_b_l2,
        max_batch_nodes=args.max_batch_nodes,
        long_bucket_max_batch_nodes=args.long_bucket_max_batch_nodes,
        dataset=args.dataset,
    )


if __name__ == "__main__":
    main()
