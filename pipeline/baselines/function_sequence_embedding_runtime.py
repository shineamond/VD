from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
from typing import Any, Sequence

import numpy as np

from pipeline import experiment_identity, model_identity, provenance, runtime_identity
from pipeline.artifact_io import (
    atomic_write_bytes,
    iter_jsonl,
    pretty_json_bytes,
    sha256_file,
    write_jsonl,
)
from pipeline.baselines import function_sequence_runtime as sequence_runtime
from pipeline.baselines import function_sequence_adapter_contract as adapter_contract


EMBEDDING_ARTIFACT = {"name": "function_sequence_embedding_cache", "version": 2}
SHARD_ASSIGNMENT = "contiguous_sorted_ids_v1"
EMBEDDING_BEHAVIOR_CONTRACT_VERSION = 1
IMPLEMENTATION = {"name": "function_sequence_embedding_runtime", "version": 1}


def load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TypeError(f"{path}: expected JSON object")
    return value


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def encode_batch(
    *,
    runtime: dict[str, Any],
    token_rows: Sequence[list[int]],
    max_length: int,
) -> np.ndarray:
    if runtime.get("training"):
        raise ValueError("embedding-cache encode requires inference runtime")
    adapter = runtime["adapter"]
    batch = adapter.build_batch(
        torch=runtime["torch"],
        runtime=runtime,
        token_rows=token_rows,
        max_length=max_length,
    )
    torch = runtime["torch"]
    precision = str(runtime.get("precision", "fp32"))
    if precision == "fp32":
        autocast_context = contextlib.nullcontext()
    elif precision == "bf16":
        device_type = str(runtime["device"])
        if device_type == "cuda" and not torch.cuda.is_bf16_supported():
            raise RuntimeError("configured bf16 but CUDA device does not support BF16")
        autocast_context = torch.autocast(
            device_type=device_type,
            dtype=torch.bfloat16,
            enabled=True,
        )
    else:
        raise ValueError(f"unsupported encoder precision: {precision}")
    with torch.inference_mode(), autocast_context:
        pooled = adapter.forward_pooled(runtime=runtime, batch=batch)
    values = (
        pooled.detach()
        .to(dtype=torch.float32)
        .cpu()
        .numpy()
        .astype("<f4", copy=False)
    )
    if values.ndim != 2 or values.shape[1] != int(
        runtime["model_config"].hidden_size
    ):
        raise ValueError("unexpected sequence encoder pooled embedding shape")
    if not np.all(np.isfinite(values)):
        raise ValueError("non-finite sequence encoder embedding")
    return values


def _runtime_record(runtime: dict[str, Any]) -> dict[str, Any]:
    return {
        "device": runtime["runtime_device"],
        "threads": int(runtime["threads"]),
        "interop_threads": int(runtime["torch"].get_num_interop_threads()),
        "torch": runtime_identity.base_package_version(runtime["torch"].__version__),
        "transformers": runtime["transformers_version"],
        "deterministic_algorithms": True,
        "float32_matmul_precision": "highest",
        "precision": str(runtime.get("precision", "fp32")),
        "training": bool(runtime.get("training", False)),
        "adapter": str(runtime["adapter_name"]),
    }


def implementation_source_closure(
    encoder: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    adapter = adapter_contract.resolve_encoder_adapter(encoder)
    adapter_impl = getattr(
        __import__(adapter.__class__.__module__, fromlist=["IMPLEMENTATION"]),
        "IMPLEMENTATION",
        None,
    )
    adapter_version = (
        adapter_impl.get("version")
        if isinstance(adapter_impl, dict)
        else None
    )
    return {
        "embedding_runtime": provenance.source_identity_for_path(
            Path(__file__),
            IMPLEMENTATION["name"],
            version=IMPLEMENTATION["version"],
        ),
        "adapter_contract": provenance.source_identity_for_path(
            Path(adapter_contract.__file__),
            adapter_contract.IMPLEMENTATION["name"],
            version=adapter_contract.IMPLEMENTATION["version"],
        ),
        "encoder_adapter": provenance.source_identity(
            type(adapter),
            getattr(adapter_impl, "get", lambda *_: None)("name")
            if isinstance(adapter_impl, dict)
            else adapter.__class__.__name__,
            version=adapter_version,
        )
        | {"adapter_name": adapter.name, "adapter_class": f"{adapter.__class__.__module__}.{adapter.__class__.__name__}"},
        "model_identity": provenance.source_identity_for_path(
            Path(model_identity.__file__),
            model_identity.IMPLEMENTATION["name"],
            version=model_identity.IMPLEMENTATION["version"],
        ),
        "runtime_identity": provenance.source_identity_for_path(
            Path(runtime_identity.__file__),
            runtime_identity.IMPLEMENTATION["name"],
            version=runtime_identity.IMPLEMENTATION["version"],
        ),
        "sequence_runtime": provenance.source_identity_for_path(
            Path(sequence_runtime.__file__),
            sequence_runtime.IMPLEMENTATION["name"],
            version=sequence_runtime.IMPLEMENTATION["version"],
        ),
        "artifact_io": provenance.source_identity(
            sha256_file,
            "artifact_io",
        ),
    }


def embedding_dir(output_dir: Path, split: str) -> Path:
    return output_dir / "embeddings" / split


def _effective_shard_count(rows: int, requested: int) -> int:
    if requested <= 0:
        raise ValueError("cache shard_count must be positive")
    if rows <= 0:
        raise ValueError("embedding cache requires non-empty rows")
    return min(rows, requested)


def _shard_bounds(rows: int, shard_index: int, shard_count: int) -> tuple[int, int]:
    if shard_index < 0 or shard_index >= shard_count:
        raise ValueError("shard_index out of range")
    start = rows * shard_index // shard_count
    end = rows * (shard_index + 1) // shard_count
    if start >= end:
        raise RuntimeError("effective shard assignment produced empty shard")
    return start, end


def _shard_name(index: int, count: int) -> str:
    width = max(3, len(str(count)))
    return f"shard-{index:0{width}d}-of-{count:0{width}d}"


def _embedding_identity(
    *,
    split: str,
    canonical_rows: Sequence[dict[str, Any]],
    canonical_split_path: Path,
    config: dict[str, Any],
    runtime: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    encoder = config["encoder"]
    adapter_name = str(encoder["adapter"])
    if runtime.get("adapter_name") != adapter_name:
        raise ValueError(
            "runtime/config encoder adapter mismatch: "
            f"runtime={runtime.get('adapter_name')!r} config={adapter_name!r}"
        )
    requested_shards = int(config["cache"]["shard_count"])
    effective_shards = _effective_shard_count(len(canonical_rows), requested_shards)
    ids = [str(row["id"]) for row in canonical_rows]
    identity = {
        "schema_version": 1,
        "artifact": EMBEDDING_ARTIFACT,
        "baseline_id": config["baseline_id"],
        "split": split,
        "rows": len(canonical_rows),
        "ids_sha256": experiment_identity.sha256_json(ids),
        "canonical_split_sha256": sha256_file(canonical_split_path),
        "input": config["input"],
        "encoder": config["encoder"],
        "cache": config["cache"],
        "sharding": {
            "assignment": SHARD_ASSIGNMENT,
            "requested_shards": requested_shards,
            "effective_shards": effective_shards,
        },
        "model_tree_sha256": runtime["model_tree_sha256"],
        "model_files": runtime["model_tree"],
        "runtime": _runtime_record(runtime),
        # The producer source closure belongs to physical provenance, never
        # the reusable scientific cache identity.
        "embedding_behavior_contract_version": EMBEDDING_BEHAVIOR_CONTRACT_VERSION,
    }
    return identity, experiment_identity.sha256_json(identity)


def _valid_completed_shard(
    shards_dir: Path,
    *,
    shard_index: int,
    shard_count: int,
    identity_sha256: str,
    expected_start: int,
    expected_end: int,
    hidden_size: int,
) -> bool:
    shard_name = _shard_name(shard_index, shard_count)
    shard_dir = shards_dir / shard_name
    manifest_path = shard_dir / "manifest.json"
    metadata_path = shard_dir / "metadata.jsonl"
    embeddings_path = shard_dir / "embeddings.f32"
    complete_path = shard_dir / "complete.json"
    if not all(
        path.is_file()
        for path in (manifest_path, metadata_path, embeddings_path, complete_path)
    ):
        return False
    try:
        manifest = load_json(manifest_path)
        complete = load_json(complete_path)
        rows = expected_end - expected_start
        if manifest.get("artifact") != EMBEDDING_ARTIFACT:
            return False
        if complete.get("artifact") != EMBEDDING_ARTIFACT:
            return False
        if manifest.get("identity_sha256") != identity_sha256:
            return False
        if int(manifest.get("shard_index", -1)) != shard_index:
            return False
        if int(manifest.get("shard_count", -1)) != shard_count:
            return False
        if int(manifest.get("row_start", -1)) != expected_start:
            return False
        if int(manifest.get("row_end", -1)) != expected_end:
            return False
        if int(manifest.get("rows", -1)) != rows:
            return False
        if int(manifest.get("hidden_size", -1)) != hidden_size:
            return False
        if complete.get("manifest_sha256") != sha256_file(manifest_path):
            return False
        if manifest.get("metadata_sha256") != sha256_file(metadata_path):
            return False
        if manifest.get("embeddings_sha256") != sha256_file(embeddings_path):
            return False
        if embeddings_path.stat().st_size != rows * hidden_size * np.dtype("<f4").itemsize:
            return False
        metadata_rows = list(iter_jsonl(metadata_path))
        if len(metadata_rows) != rows:
            return False
        ids = [str(row.get("id", "")) for row in metadata_rows]
        if ids != sorted(ids) or len(ids) != len(set(ids)):
            return False
        return True
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return False


def _process_shard(
    *,
    shards_dir: Path,
    shard_index: int,
    shard_count: int,
    identity_sha256: str,
    canonical_rows: Sequence[dict[str, Any]],
    config: dict[str, Any],
    runtime: dict[str, Any],
) -> dict[str, Any]:
    start, end = _shard_bounds(len(canonical_rows), shard_index, shard_count)
    shard_name = _shard_name(shard_index, shard_count)
    final_dir = shards_dir / shard_name
    if final_dir.exists():
        raise ValueError(f"invalid completed shard exists: {final_dir}")

    for stale in shards_dir.glob(f".{shard_name}.tmp-*"):
        if stale.is_dir():
            shutil.rmtree(stale)
        else:
            stale.unlink()
    temp_dir = shards_dir / f".{shard_name}.tmp-{os.getpid()}"
    temp_dir.mkdir(parents=True)

    rows = canonical_rows[start:end]
    encoder = config["encoder"]
    max_length = int(encoder["max_length"])
    batch_size = int(config["cache"]["batch_size"])
    hidden_size = int(encoder["hidden_size"])
    embedding_path = temp_dir / "embeddings.f32"
    embeddings = np.memmap(
        embedding_path,
        dtype="<f4",
        mode="w+",
        shape=(len(rows), hidden_size),
    )
    metadata_rows: list[dict[str, Any]] = []
    truncated_count = 0
    original_token_max = 0

    for local_start in range(0, len(rows), batch_size):
        batch = rows[local_start : local_start + batch_size]
        token_rows: list[list[int]] = []
        local_meta: list[dict[str, Any]] = []
        adapter = runtime["adapter"]
        for row in batch:
            token_ids, meta = adapter.tokenize(
                tokenizer=runtime["tokenizer"],
                code=str(row["code"]),
                encoder=encoder,
            )
            token_rows.append(token_ids)
            truncated_count += int(bool(meta["truncated"]))
            original_token_max = max(
                original_token_max, int(meta["original_content_tokens"])
            )
            local_meta.append(
                {
                    "id": str(row["id"]),
                    "code_sha256": sha256_text(str(row["code"])),
                    **meta,
                }
            )
        values = encode_batch(
            runtime=runtime,
            token_rows=token_rows,
            max_length=max_length,
        )
        embeddings[
            local_start : local_start + len(batch), :
        ] = values
        metadata_rows.extend(local_meta)

    embeddings.flush()
    del embeddings
    with embedding_path.open("rb") as handle:
        os.fsync(handle.fileno())

    metadata_path = temp_dir / "metadata.jsonl"
    metadata_count, metadata_sha = write_jsonl(metadata_path, metadata_rows)
    if metadata_count != len(rows):
        raise RuntimeError("shard metadata row count changed")

    manifest = {
        "schema_version": 1,
        "artifact": EMBEDDING_ARTIFACT,
        "identity_sha256": identity_sha256,
        "shard_index": shard_index,
        "shard_count": shard_count,
        "shard_name": shard_name,
        "row_start": start,
        "row_end": end,
        "rows": len(rows),
        "hidden_size": hidden_size,
        "dtype": "float32_le",
        "first_id": str(rows[0]["id"]),
        "last_id": str(rows[-1]["id"]),
        "ids_sha256": experiment_identity.sha256_json([str(row["id"]) for row in rows]),
        "truncation_stats": {
            "truncated_rows": truncated_count,
            "fraction_truncated": truncated_count / len(rows),
            "max_original_content_tokens": original_token_max,
        },
        "metadata_sha256": metadata_sha,
        "embeddings_sha256": sha256_file(embedding_path),
    }
    manifest_path = temp_dir / "manifest.json"
    atomic_write_bytes(manifest_path, pretty_json_bytes(manifest))
    complete = {
        "schema_version": 1,
        "artifact": EMBEDDING_ARTIFACT,
        "identity_sha256": identity_sha256,
        "manifest_sha256": sha256_file(manifest_path),
        "metadata_sha256": sha256_file(metadata_path),
        "embeddings_sha256": sha256_file(embedding_path),
        "rows": len(rows),
    }
    atomic_write_bytes(temp_dir / "complete.json", pretty_json_bytes(complete))
    os.replace(temp_dir, final_dir)
    return manifest


def _merge_shards(
    *,
    target: Path,
    shards_dir: Path,
    identity: dict[str, Any],
    identity_sha256: str,
    canonical_rows: Sequence[dict[str, Any]],
    config: dict[str, Any],
) -> dict[str, Any]:
    rows = len(canonical_rows)
    hidden_size = int(config["encoder"]["hidden_size"])
    shard_count = int(identity["sharding"]["effective_shards"])

    embedding_tmp = target / f".embeddings.f32.tmp-{os.getpid()}"
    metadata_tmp = target / f".metadata.jsonl.tmp-{os.getpid()}"
    for path in (embedding_tmp, metadata_tmp):
        if path.exists():
            path.unlink()

    shard_records: list[dict[str, Any]] = []
    total_truncated = 0
    max_original_tokens = 0
    with embedding_tmp.open("wb") as out_embeddings, metadata_tmp.open("wb") as out_meta:
        for shard_index in range(shard_count):
            start, end = _shard_bounds(rows, shard_index, shard_count)
            if not _valid_completed_shard(
                shards_dir,
                shard_index=shard_index,
                shard_count=shard_count,
                identity_sha256=identity_sha256,
                expected_start=start,
                expected_end=end,
                hidden_size=hidden_size,
            ):
                raise ValueError(f"cannot merge invalid shard {shard_index}")
            shard_dir = shards_dir / _shard_name(shard_index, shard_count)
            manifest_path = shard_dir / "manifest.json"
            complete_path = shard_dir / "complete.json"
            manifest = load_json(manifest_path)
            with (shard_dir / "embeddings.f32").open("rb") as source:
                shutil.copyfileobj(source, out_embeddings, length=1024 * 1024)
            with (shard_dir / "metadata.jsonl").open("rb") as source:
                shutil.copyfileobj(source, out_meta, length=1024 * 1024)
            stats = manifest["truncation_stats"]
            total_truncated += int(stats["truncated_rows"])
            max_original_tokens = max(
                max_original_tokens, int(stats["max_original_content_tokens"])
            )
            shard_records.append(
                {
                    "shard_index": shard_index,
                    "shard_name": _shard_name(shard_index, shard_count),
                    "row_start": start,
                    "row_end": end,
                    "rows": end - start,
                    "manifest_sha256": sha256_file(manifest_path),
                    "complete_sha256": sha256_file(complete_path),
                    "metadata_sha256": manifest["metadata_sha256"],
                    "embeddings_sha256": manifest["embeddings_sha256"],
                }
            )
        out_embeddings.flush()
        os.fsync(out_embeddings.fileno())
        out_meta.flush()
        os.fsync(out_meta.fileno())

    expected_bytes = rows * hidden_size * np.dtype("<f4").itemsize
    if embedding_tmp.stat().st_size != expected_bytes:
        raise ValueError("merged embedding byte count mismatch")

    expected_ids = [str(row["id"]) for row in canonical_rows]
    merged_ids = [str(row.get("id", "")) for row in iter_jsonl(metadata_tmp)]
    if merged_ids != expected_ids:
        raise ValueError("merged metadata IDs differ from canonical row order")

    embedding_path = target / "embeddings.f32"
    metadata_path = target / "metadata.jsonl"
    os.replace(embedding_tmp, embedding_path)
    os.replace(metadata_tmp, metadata_path)

    manifest = {
        "schema_version": 2,
        "artifact": EMBEDDING_ARTIFACT,
        "identity_sha256": identity_sha256,
        "baseline_id": config["baseline_id"],
        "split": identity["split"],
        "rows": rows,
        "hidden_size": hidden_size,
        "dtype": "float32_le",
        "canonical_split_sha256": identity["canonical_split_sha256"],
        "ids_sha256": identity["ids_sha256"],
        "input": config["input"],
        "encoder": config["encoder"],
        "cache": config["cache"],
        "model_tree_sha256": identity["model_tree_sha256"],
        "model_files": identity["model_files"],
        "runtime": identity["runtime"],
        "sharding": {
            **identity["sharding"],
            "resumable": True,
            "shards": shard_records,
        },
        "truncation_stats": {
            "truncated_rows": total_truncated,
            "fraction_truncated": total_truncated / rows,
            "max_original_content_tokens": max_original_tokens,
        },
        "metadata_sha256": sha256_file(metadata_path),
        "embeddings_sha256": sha256_file(embedding_path),
        "implementation_sources": implementation_source_closure(config["encoder"]),
    }
    manifest_path = target / "manifest.json"
    atomic_write_bytes(manifest_path, pretty_json_bytes(manifest))
    provenance_path = target / "provenance.json"
    atomic_write_bytes(
        provenance_path,
        pretty_json_bytes({
            "implementation_sources": manifest["implementation_sources"],
        }),
    )
    complete = {
        "schema_version": 2,
        "provenance_sha256": sha256_file(provenance_path),
        "artifact": EMBEDDING_ARTIFACT,
        "identity_sha256": identity_sha256,
        "manifest_sha256": sha256_file(manifest_path),
        "metadata_sha256": sha256_file(metadata_path),
        "embeddings_sha256": sha256_file(embedding_path),
        "rows": rows,
        "effective_shards": shard_count,
    }
    atomic_write_bytes(target / "_COMPLETE.json", pretty_json_bytes(complete))
    return manifest


def verify_embedding_artifact(
    target: Path,
    *,
    expected_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    manifest_path = target / "manifest.json"
    metadata_path = target / "metadata.jsonl"
    embedding_path = target / "embeddings.f32"
    complete_path = target / "_COMPLETE.json"
    identity_path = target / "run_identity.json"
    for path in (
        manifest_path,
        metadata_path,
        embedding_path,
        complete_path,
        identity_path,
    ):
        if not path.is_file():
            raise FileNotFoundError(path)

    manifest = load_json(manifest_path)
    complete = load_json(complete_path)
    identity = load_json(identity_path)
    if identity.get("embedding_behavior_contract_version") != (
        EMBEDDING_BEHAVIOR_CONTRACT_VERSION
    ) or "implementation_sources" in identity:
        raise ValueError("unsupported embedding behavior contract")
    provenance_path = target / "provenance.json"
    if (
        not provenance_path.is_file()
        or sha256_file(provenance_path) != complete.get("provenance_sha256")
    ):
        raise ValueError("embedding provenance checksum mismatch")
    provenance_record = load_json(provenance_path)
    if provenance_record.get("implementation_sources") != manifest.get(
        "implementation_sources"
    ):
        raise ValueError("embedding implementation provenance mismatch")
    if manifest.get("schema_version") != 2 or complete.get("schema_version") != 2:
        raise ValueError("unsupported embedding artifact schema")
    if manifest.get("artifact") != EMBEDDING_ARTIFACT:
        raise ValueError("embedding manifest identity mismatch")
    if complete.get("artifact") != EMBEDDING_ARTIFACT:
        raise ValueError("embedding completion identity mismatch")
    identity_sha256 = experiment_identity.sha256_json(identity)
    if manifest.get("identity_sha256") != identity_sha256:
        raise ValueError("embedding identity checksum mismatch")
    if complete.get("identity_sha256") != identity_sha256:
        raise ValueError("embedding completion identity mismatch")
    if complete.get("manifest_sha256") != sha256_file(manifest_path):
        raise ValueError("embedding manifest checksum mismatch")
    if manifest.get("metadata_sha256") != sha256_file(metadata_path):
        raise ValueError("embedding metadata checksum mismatch")
    if manifest.get("embeddings_sha256") != sha256_file(embedding_path):
        raise ValueError("embedding data checksum mismatch")

    ids: list[str] = []
    previous: str | None = None
    for row in iter_jsonl(metadata_path):
        sample_id = str(row.get("id", ""))
        if previous is not None and sample_id <= previous:
            raise ValueError("embedding metadata must be strictly ID-sorted")
        previous = sample_id
        ids.append(sample_id)
    if len(ids) != int(manifest["rows"]):
        raise ValueError("embedding metadata row count mismatch")
    if experiment_identity.sha256_json(ids) != manifest.get("ids_sha256"):
        raise ValueError("embedding ID checksum mismatch")
    if expected_ids is not None and ids != sorted(str(value) for value in expected_ids):
        raise ValueError("embedding/expected-ID mismatch")

    hidden_size = int(manifest["hidden_size"])
    expected_bytes = len(ids) * hidden_size * np.dtype("<f4").itemsize
    if embedding_path.stat().st_size != expected_bytes:
        raise ValueError("embedding binary size mismatch")

    shards_dir = target / "shards"
    shard_count = int(manifest["sharding"]["effective_shards"])
    shard_records = manifest["sharding"]["shards"]
    if len(shard_records) != shard_count:
        raise ValueError("embedding shard record count mismatch")
    for shard_index in range(shard_count):
        start, end = _shard_bounds(len(ids), shard_index, shard_count)
        if not _valid_completed_shard(
            shards_dir,
            shard_index=shard_index,
            shard_count=shard_count,
            identity_sha256=identity_sha256,
            expected_start=start,
            expected_end=end,
            hidden_size=hidden_size,
        ):
            raise ValueError(f"invalid embedding shard {shard_index}")
    return manifest


def build_embedding_artifact(
    *,
    output_dir: Path,
    split: str,
    canonical_rows: Sequence[dict[str, Any]],
    canonical_split_path: Path,
    config: dict[str, Any],
    runtime: dict[str, Any],
) -> dict[str, Any]:
    target = embedding_dir(output_dir, split)
    expected_ids = [str(row["id"]) for row in canonical_rows]
    if expected_ids != sorted(expected_ids):
        raise ValueError("canonical rows must be strictly ID-sorted")

    identity, identity_sha256 = _embedding_identity(
        split=split,
        canonical_rows=canonical_rows,
        canonical_split_path=canonical_split_path,
        config=config,
        runtime=runtime,
    )
    complete_path = target / "_COMPLETE.json"
    if complete_path.exists():
        verified = verify_embedding_artifact(target, expected_ids=expected_ids)
        recorded = load_json(target / "run_identity.json")
        if recorded != identity:
            raise ValueError("completed embedding cache behavior/input contract drift")
        return verified

    target.mkdir(parents=True, exist_ok=True)
    identity_path = target / "run_identity.json"
    identity_bytes = pretty_json_bytes(identity)
    if identity_path.exists():
        if identity_path.read_bytes() != identity_bytes:
            raise ValueError(
                "partial embedding-cache identity mismatch; use a fresh output directory"
            )
    else:
        atomic_write_bytes(identity_path, identity_bytes)

    shards_dir = target / "shards"
    shards_dir.mkdir(exist_ok=True)
    for stale in shards_dir.glob(".shard-*.tmp-*"):
        if stale.is_dir():
            shutil.rmtree(stale)
        else:
            stale.unlink()

    shard_count = int(identity["sharding"]["effective_shards"])
    hidden_size = int(config["encoder"]["hidden_size"])
    pending: list[int] = []
    for shard_index in range(shard_count):
        start, end = _shard_bounds(len(canonical_rows), shard_index, shard_count)
        shard_dir = shards_dir / _shard_name(shard_index, shard_count)
        valid = _valid_completed_shard(
            shards_dir,
            shard_index=shard_index,
            shard_count=shard_count,
            identity_sha256=identity_sha256,
            expected_start=start,
            expected_end=end,
            hidden_size=hidden_size,
        )
        if valid:
            continue
        if shard_dir.exists():
            raise ValueError(
                f"invalid/corrupt completed shard exists; use fresh output directory: {shard_dir}"
            )
        pending.append(shard_index)

    completed_before = shard_count - len(pending)
    print(
        f"function embedding cache split={split} rows={len(canonical_rows)} "
        f"shards={shard_count} completed={completed_before} pending={len(pending)}",
        flush=True,
    )
    for done, shard_index in enumerate(pending, 1):
        manifest = _process_shard(
            shards_dir=shards_dir,
            shard_index=shard_index,
            shard_count=shard_count,
            identity_sha256=identity_sha256,
            canonical_rows=canonical_rows,
            config=config,
            runtime=runtime,
        )
        print(
            f"function embedding shard complete split={split} "
            f"{completed_before + done}/{shard_count} "
            f"shard={shard_index} rows={manifest['rows']}",
            flush=True,
        )

    for shard_index in range(shard_count):
        start, end = _shard_bounds(len(canonical_rows), shard_index, shard_count)
        if not _valid_completed_shard(
            shards_dir,
            shard_index=shard_index,
            shard_count=shard_count,
            identity_sha256=identity_sha256,
            expected_start=start,
            expected_end=end,
            hidden_size=hidden_size,
        ):
            raise ValueError(f"incomplete/invalid embedding shard {shard_index}")

    return _merge_shards(
        target=target,
        shards_dir=shards_dir,
        identity=identity,
        identity_sha256=identity_sha256,
        canonical_rows=canonical_rows,
        config=config,
    )


def load_embeddings(
    output_dir: Path,
    split: str,
    expected_ids: Sequence[str],
) -> tuple[np.ndarray, dict[str, Any]]:
    target = embedding_dir(output_dir, split)
    manifest = verify_embedding_artifact(target, expected_ids=expected_ids)
    rows = int(manifest["rows"])
    hidden_size = int(manifest["hidden_size"])
    matrix = np.memmap(
        target / "embeddings.f32",
        dtype="<f4",
        mode="r",
        shape=(rows, hidden_size),
    )
    return matrix, manifest
