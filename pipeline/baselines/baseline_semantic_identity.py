"""Semantic identity v1 for new native baseline runs; never a file-hash alias.

A baseline's approved TRAIN/VALID values and actual native model-visible
inputs determine its semantic input digest. Runtime/source/file SHA remain
separate execution provenance and physical integrity records.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import numpy as np

from pipeline.experiment_identity import scientific_config_payload
from pipeline.model.semantic_identity import (
    CONTRACT_VERSION,
    SemanticDigest,
    canonical_component_digest,
    semantic_run_digest,
)


def _sha(value: Any) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise ValueError("actual lower-case semantic SHA256 required")
    return value


def training_rows_digest(
    *, dataset: str, protocol: str,
    rows: Mapping[str, Sequence[Mapping[str, Any]]],
) -> str:
    """Hash authorized native TRAIN/VALID code and labels, never TEST."""
    if not dataset or not protocol or set(rows) != {"train", "valid"}:
        raise ValueError("baseline digest requires dataset/protocol/TRAIN/VALID")
    digest = SemanticDigest("baseline-training-rows")
    digest.value("dataset", dataset)
    digest.value("protocol", protocol)
    seen: set[str] = set()
    for split in ("train", "valid"):
        items = sorted(rows[split], key=lambda row: row["id"])
        if not items:
            raise ValueError("empty training/validation population")
        digest.value(f"{split}_count", len(items))
        for index, row in enumerate(items):
            sid, code, label = row["id"], row["code"], row["label"]
            if (
                not isinstance(sid, str) or not sid
                or not isinstance(code, str)
                or type(label) is not int or label not in (0, 1)
                or sid in seen
            ):
                raise ValueError("invalid or duplicate baseline training row")
            seen.add(sid)
            digest.value(f"{split}:{index}", (sid, code, label))
    return digest.hexdigest()


def dense_embeddings_digest(
    *, rows: Mapping[str, Sequence[str]],
    matrices: Mapping[str, Any],
) -> str:
    """Hash actual post-encoder embeddings, independent of shards and paths."""
    if set(rows) != {"train", "valid"} or set(matrices) != set(rows):
        raise ValueError("embedding digest requires TRAIN and VALID")
    digest = SemanticDigest("baseline-frozen-embeddings")
    for split in ("train", "valid"):
        sample_ids = list(rows[split])
        mat = np.asarray(matrices[split])
        if (
            not sample_ids or len(sample_ids) != len(set(sample_ids))
            or mat.ndim != 2 or len(sample_ids) != mat.shape[0]
            or mat.dtype not in (np.dtype("float32"), np.dtype("float64"))
        ):
            raise ValueError("baseline embeddings shape/IDs/dtype invalid")
        order = sorted(range(len(sample_ids)), key=sample_ids.__getitem__)
        digest.value(f"{split}_ids", [sample_ids[i] for i in order])
        digest.tensor(
            f"{split}_values", mat[order],
            dtype="float32" if mat.dtype == np.float32 else "float64",
        )
    return digest.hexdigest()




def deepdfa_native_inputs_digest(
    *, caches: Mapping[str, Mapping[str, Any]],
    vocabulary: Mapping[str, Any],
) -> str:
    """Actual packed DeepDFA CFG features/topology plus vocabulary semantics.

    Physical provenance, cache paths and source producer names are excluded.
    TEST cache is forbidden because labels are only scientific on TRAIN/VALID.
    """
    if set(caches) != {"train", "valid"}:
        raise ValueError("DeepDFA native inputs require TRAIN/VALID")
    digest = SemanticDigest("baseline-native-deepdfa")
    digest.value("vocabulary_semantics", {
        key: vocabulary[key] for key in (
            "feature_keys", "no_definition_id", "unknown_category_id",
            "first_known_category_id", "atomic_values", "category_values",
        )
    })
    fields = {
        "graph_ptr": "int64", "edge_ptr": "int64",
        "edge_src": "int32", "edge_dst": "int32",
        "features": "uint16", "labels": "uint8",
    }
    for split in ("train", "valid"):
        cache = caches[split]
        sample_ids = list(cache["sample_ids"])
        if (
            not sample_ids or len(set(sample_ids)) != len(sample_ids)
            or sample_ids != sorted(sample_ids)
        ):
            raise ValueError("DeepDFA cache requires sorted unique sample IDs")
        digest.value(f"{split}_sample_ids", sample_ids)
        for name, dtype in fields.items():
            digest.tensor(f"{split}_{name}", cache[name], dtype=dtype)
    return digest.hexdigest()


def maskgae_ssl_graph_inputs_digest(
    *, rows: Mapping[str, Sequence[Mapping[str, Any]]],
    graph_reader: Any,
) -> str:
    """Stream actual MaskGAE SSL node features and topology, no labels.

    Caller supplies already-authorized TRAIN/VALID graph rows. Sorted sample IDs
    normalize shard/order changes; topology order is preserved because the
    encoder consumes these edge tensors in that order.
    """
    if set(rows) != {"train", "valid"}:
        raise ValueError("MaskGAE SSL inputs require TRAIN/VALID")
    digest = SemanticDigest("baseline-maskgae-ssl-model-inputs")
    seen: set[str] = set()
    for split in ("train", "valid"):
        items = sorted(rows[split], key=lambda row: row["sample_id"])
        if not items:
            raise ValueError("MaskGAE SSL source split empty")
        digest.value(f"{split}_size", len(items))
        for index, item in enumerate(items):
            sid = item["sample_id"]
            if not isinstance(sid, str) or not sid or sid in seen:
                raise ValueError("duplicate MaskGAE SSL source sample")
            seen.add(sid)
            x, src, dst = graph_reader(item)
            node = np.asarray(x)
            edge_src, edge_dst = np.asarray(src), np.asarray(dst)
            if (
                node.ndim != 2 or node.shape[0] == 0
                or edge_src.ndim != 1 or edge_dst.shape != edge_src.shape
                or np.any(edge_src < 0) or np.any(edge_dst < 0)
                or np.any(edge_src >= node.shape[0])
                or np.any(edge_dst >= node.shape[0])
            ):
                raise ValueError("MaskGAE SSL input graph invalid")
            digest.value(f"{split}:{index}:id", sid)
            digest.tensor(f"{split}:{index}:x", node, dtype="float32")
            digest.tensor(f"{split}:{index}:src", edge_src, dtype="int64")
            digest.tensor(f"{split}:{index}:dst", edge_dst, dtype="int64")
    return digest.hexdigest()


def masked_graph_inputs_digest(
    *, graphs: Mapping[str, Sequence[tuple[str, Any, Any, Any]]],
    labels: Mapping[str, Mapping[str, int]],
) -> str:
    """Semantic native node features + ordered topology + TRAIN/VALID labels.

    Receives model-visible graphs, not physical per-shard or manifest SHA.
    Caller verifies approved split membership and model input integrity.
    """
    if set(graphs) != {"train", "valid"} or set(labels) != set(graphs):
        raise ValueError("graph inputs require TRAIN/VALID and matching labels")
    digest = SemanticDigest("baseline-native-maskgae-graphs")
    seen: set[str] = set()
    for split in ("train", "valid"):
        ordered = graphs[split]
        if not ordered or len(ordered) != len(labels[split]):
            raise ValueError("graph input membership/labels incomplete")
        digest.value(f"{split}_count", len(ordered))
        prev_id = ""
        for i, (sid, x, src, dst) in enumerate(ordered):
            if not isinstance(sid, str) or not sid or sid <= prev_id or sid in seen:
                raise ValueError("graph input IDs must be unique and sorted")
            if sid not in labels[split]:
                raise ValueError("graph input ID missing authorized label")
            seen.add(sid)
            prev_id = sid
            if type(labels[split][sid]) is not int or labels[split][sid] not in (0, 1):
                raise ValueError("graph training labels invalid")
            node = np.asarray(x)
            edge_src, edge_dst = np.asarray(src), np.asarray(dst)
            if (
                node.ndim != 2 or node.shape[0] == 0
                or edge_src.ndim != 1 or edge_dst.shape != edge_src.shape
                or np.any(edge_src < 0) or np.any(edge_dst < 0)
                or np.any(edge_src >= node.shape[0])
                or np.any(edge_dst >= node.shape[0])
            ):
                raise ValueError("graph model input topology/feature shape invalid")
            digest.value(f"{split}_{i}_id_label", (sid, labels[split][sid]))
            digest.tensor(f"{split}_{i}_features", node, dtype="float32")
            digest.tensor(f"{split}_{i}_src", edge_src, dtype="int64")
            digest.tensor(f"{split}_{i}_dst", edge_dst, dtype="int64")
    return digest.hexdigest()




def tokenized_native_digest(
    inputs: Mapping[str, Mapping[str, Any]],
) -> str:
    """Exact architecture-native IDs/lengths/labels for TRAIN and VALID.

    The baseline's batch-builder/attention-mask semantics and truncation
    contract also belong in the scientific recipe and must pass parity tests
    when replacing an adapter implementation.
    """
    if set(inputs) != {"train", "valid"}:
        raise ValueError("native token identity requires TRAIN/VALID")
    digest = SemanticDigest("baseline-tokenized-inputs")
    for split in ("train", "valid"):
        batch = inputs[split]
        if not {"ids", "lengths", "labels", "sample_ids"}.issubset(batch):
            raise ValueError("native token cache misses model-visible values")
        ids = np.asarray(batch["ids"])
        lengths = np.asarray(batch["lengths"])
        labels = np.asarray(batch["labels"])
        sample_ids = list(batch["sample_ids"])
        if (
            ids.ndim != 2 or ids.dtype != np.dtype("uint16")
            or lengths.shape != (ids.shape[0],)
            or labels.shape != (ids.shape[0],)
            or lengths.dtype != np.dtype("uint16")
            or labels.dtype != np.dtype("uint8")
            or not sample_ids or len(sample_ids) != ids.shape[0]
            or len(set(sample_ids)) != len(sample_ids)
            or any(not isinstance(v, str) or not v for v in sample_ids)
            or np.any(lengths == 0) or np.any(lengths > ids.shape[1])
            or np.any(labels > 1)
        ):
            raise ValueError("invalid model-visible token IDs or labels")
        order = sorted(range(len(sample_ids)), key=sample_ids.__getitem__)
        digest.value(f"{split}_ids", [sample_ids[i] for i in order])
        digest.tensor(f"{split}_tokens", ids[order], dtype="uint16")
        digest.tensor(f"{split}_lengths", lengths[order], dtype="uint16")
        digest.tensor(f"{split}_labels", labels[order], dtype="uint8")
    return digest.hexdigest()


def pretrained_tensor_state_digest(state: Mapping[str, Any]) -> str:
    """Loaded parameter/buffer values, independent of serialization layout."""
    if not state:
        raise ValueError("pretrained model state is empty")
    digest = SemanticDigest("baseline-pretrained-encoder")
    for name in sorted(state):
        value = state[name]
        if not isinstance(name, str) or not name:
            raise ValueError("invalid pretrained parameter name")
        if hasattr(value, "detach"):
            tensor = value.detach().cpu()
            # NumPy has no portable bfloat16 scalar dtype. Converting these
            # exact values to float32 is lossless; bind their source dtype to
            # avoid confusing a true fp32 encoder with a bfloat16 encoder.
            if str(tensor.dtype) == "torch.bfloat16":
                digest.value(f"{name}:source_dtype", "bfloat16")
                tensor = tensor.float()
            value = tensor.numpy()
        array = np.asarray(value)
        # Endianness is a physical storage detail; SemanticDigest.tensor
        # converts model-visible values to canonical little-endian bytes.
        dtype = array.dtype.newbyteorder("=").name
        if dtype not in {"float16", "float32", "float64", "int8", "int16",
                         "int32", "int64", "uint8", "bool"}:
            raise ValueError(f"unsupported pretrained parameter dtype: {dtype}")
        digest.tensor(name, array, dtype=dtype)
    return digest.hexdigest()


def recipe_digest(*, baseline_id: str, config: Mapping[str, Any]) -> str:
    """Scientific config includes architecture, protocol and training budgets."""
    if not baseline_id or config.get("baseline_id") != baseline_id:
        raise ValueError("baseline config/ID mismatch")
    clean = dict(scientific_config_payload(config))
    # Scientific choices are the requested behavior, not pointers to an
    # implementation/released archive or cache layout. Native model-visible
    # values and loaded pretrained weights must be verified independently.
    clean.pop("reporting", None)
    clean.pop("upstream", None)
    encoder = clean.get("encoder")
    if isinstance(encoder, Mapping):
        non_scientific_encoder = {
            "adapter", "adapter_module", "repo_id", "revision",
            "release", "release_archive_md5", "model_tree_sha256",
            "model_class", "tokenizer_class",
        }
        clean["encoder"] = {
            k: v for k, v in encoder.items()
            if k not in non_scientific_encoder
        }
    cache = clean.get("cache")
    if isinstance(cache, Mapping):
        clean["cache"] = {
            k: v for k, v in cache.items()
            if k not in {"batch_size", "shard_count", "shard_assignment"}
        }
    tokens = clean.get("tokenization")
    if isinstance(tokens, Mapping):
        clean["tokenization"] = {
            k: v for k, v in tokens.items()
            if k not in {"implementation", "cache_format", "chunk_size", "token_id_dtype"}
        }
    return canonical_component_digest("baseline-recipe", {
        "baseline_id": baseline_id,
        "scientific_config": clean,
    })


def input_digest(
    *, approved_rows_sha256: str, native_values_sha256: str,
    pretrained_state_sha256: str | None = None,
) -> str:
    """Bind role-authorized code/labels to actual native feature values."""
    _sha(approved_rows_sha256)
    _sha(native_values_sha256)
    if pretrained_state_sha256 is not None:
        _sha(pretrained_state_sha256)
    return canonical_component_digest("baseline-native-inputs", {
        "approved_rows_sha256": approved_rows_sha256,
        "native_values_sha256": native_values_sha256,
        "pretrained_state_sha256": pretrained_state_sha256,
    })


def make_semantic_run(
    *, baseline_id: str, config: Mapping[str, Any],
    approved_rows_sha256: str, native_values_sha256: str, seed: int,
    protocol: str,
    pretrained_state_sha256: str | None = None,
) -> dict[str, Any]:
    """Create strict new-run contract with an explicitly verified protocol."""
    if not isinstance(protocol, str) or not protocol:
        raise ValueError("baseline semantic run requires verified protocol")
    if "protocol" in config and config["protocol"] != protocol:
        raise ValueError("baseline semantic protocol/config mismatch")
    r = recipe_digest(baseline_id=baseline_id, config=config)
    i = input_digest(
        approved_rows_sha256=approved_rows_sha256,
        native_values_sha256=native_values_sha256,
        pretrained_state_sha256=pretrained_state_sha256,
    )
    run = semantic_run_digest(
        recipe_semantic_sha256=r, input_semantic_sha256=i, master_seed=seed,
    )
    return {
        "semantic_contract_version": CONTRACT_VERSION,
        "baseline_id": baseline_id,
        "protocol": protocol,
        "recipe_semantic_sha256": r,
        "input_semantic_sha256": i,
        "approved_rows_semantic_sha256": approved_rows_sha256,
        "native_values_semantic_sha256": native_values_sha256,
        "pretrained_state_semantic_sha256": pretrained_state_sha256,
        "master_seed": seed,
        "run_semantic_sha256": run,
    }


def verify_semantic_run(
    receipt: Mapping[str, Any],
    *, config: Mapping[str, Any], protocol: str,
    expected_rows_sha256: str,
    expected_native_sha256: str,
    expected_pretrained_sha256: str | None = None,
) -> None:
    """Consumer verifies actual model-visible digests and run formula."""
    if (
        not isinstance(receipt, Mapping)
        or receipt.get("semantic_contract_version") != CONTRACT_VERSION
        or set(receipt) != {
            "semantic_contract_version", "baseline_id", "protocol",
            "recipe_semantic_sha256", "input_semantic_sha256",
            "approved_rows_semantic_sha256", "native_values_semantic_sha256",
            "pretrained_state_semantic_sha256", "master_seed",
            "run_semantic_sha256",
        }
    ):
        raise ValueError("baseline requires semantic v1 receipt (legacy disabled)")
    expected = make_semantic_run(
        baseline_id=receipt["baseline_id"],
        config=config,
        protocol=protocol,
        approved_rows_sha256=expected_rows_sha256,
        native_values_sha256=expected_native_sha256,
        pretrained_state_sha256=expected_pretrained_sha256,
        seed=receipt["master_seed"],
    )
    if dict(receipt) != expected:
        raise ValueError("baseline receipt does not match actual semantic inputs")
