"""Schema-neutral semantic digests for *new* experimental contracts.

Physical file checksums and producer provenance are intentionally NOT inputs.
Callers must present actual canonical values, not a file SHA or an unchecked
claim copied from an upstream manifest. Frozen artifact formats are unchanged.
The contract is strict: absence of a semantic input is an error, never a
fallback to the physical checksum.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

import numpy as np

CONTRACT_VERSION = 1
_HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
# Dtypes describe the values consumed by the model, not upstream file encoding.
TENSOR_DTYPES = frozenset({
    "bool", "uint8", "uint16", "uint32", "uint64",
    "int8", "int16", "int32", "int64", "float16", "float32", "float64",
})


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


class SemanticDigest:
    """Incremental domain-separated hashing of named, typed logical values.

    Each update is length-delimited; field names may never be duplicated.
    Graph node/edge ordering is PRESERVED (do not sort topology tensors).
    """

    def __init__(self, domain: str) -> None:
        if not isinstance(domain, str) or not domain or "/" in domain:
            raise ValueError("semantic digest domain must be a nonempty simple name")
        self._hash = hashlib.sha256()
        self._seen: set[str] = set()
        self._append(_canonical_json(["semantic-identity", CONTRACT_VERSION, domain]))

    def _append(self, value: bytes | memoryview) -> None:
        self._hash.update(len(value).to_bytes(8, "big"))
        self._hash.update(value)

    def _name(self, name: str, kind: str) -> None:
        if not isinstance(name, str) or not name or name in self._seen:
            raise ValueError("semantic field name must be unique and nonempty")
        self._seen.add(name)
        self._append(_canonical_json([name, kind]))

    def value(self, name: str, value: Any) -> None:
        self._name(name, "json")
        self._append(_canonical_json(value))

    def tensor(self, name: str, value: Any, *, dtype: str) -> None:
        """Hash tensor values with an explicit logical dtype and shape.

        Native/big/little endian arrays of the same typed values hash equally.
        Float equality is exact: no rounding or approximate equivalence.
        """
        if dtype not in TENSOR_DTYPES:
            raise ValueError("unsupported or ambiguous semantic tensor dtype")
        target = np.dtype(dtype).newbyteorder("<")
        source = np.asarray(value)
        if source.dtype.kind not in "biuf":
            raise TypeError("tensor must contain numeric or boolean values")
        if source.dtype.kind == "f" and not bool(np.isfinite(source).all()):
            raise ValueError("semantic tensors must have finite floats")
        # ascontiguousarray promotes rank-0 scalars to rank-1 arrays. Preserve
        # the logical shape while canonicalizing dtype, endian and byte layout.
        converted = np.array(source, dtype=target, order="C", copy=True)
        if source.dtype.kind in "iu" and not np.array_equal(source, converted):
            raise ValueError("lossy semantic integer tensor conversion")
        if source.dtype.kind == "f" and not np.array_equal(source, converted):
            raise ValueError("lossy semantic float tensor conversion")
        self._name(name, "tensor")
        self._append(_canonical_json({
            "dtype": dtype,
            "shape": list(source.shape),
        }))
        self._append(memoryview(converted).cast("B"))

    def hexdigest(self) -> str:
        if not self._seen:
            raise ValueError("semantic digest cannot describe empty content")
        return self._hash.hexdigest()


def canonical_component_digest(domain: str, components: Mapping[str, Any]) -> str:
    if not components:
        raise ValueError("semantic component set is empty")
    digest = SemanticDigest(domain)
    for key in sorted(components):
        digest.value(key, components[key])
    return digest.hexdigest()


def semantic_role_digest(
    *, dataset: str, protocol_id: str, role: str,
    memberships: Mapping[str, Sequence[str] | set[str] | frozenset[str]],
    training_labels: Mapping[str, Mapping[str, int]] | None = None,
) -> str:
    """Only TRAIN/VALID (or ranking TRAIN) enter a training-source role digest.

    TEST membership/labels belong to evaluation and must NEVER enter the
    training semantic identity. Caller must use a separately authorized
    source-role manifest before passing these inputs.
    """
    if role not in {"ssl_source", "ranking_source", "supervised_target"}:
        raise ValueError("unknown source role")
    if not isinstance(dataset, str) or not dataset or not isinstance(protocol_id, str) or not protocol_id:
        raise ValueError("source dataset and protocol required")
    allowed = {"train", "valid"} if role != "ranking_source" else {"train"}
    if not memberships or set(memberships) != allowed:
        raise ValueError("training semantic source roles require exact TRAIN/VALID scope")
    values: dict[str, list[str]] = {}
    for split in sorted(allowed):
        items = list(memberships[split])
        if not items or any(not isinstance(x, str) or not x for x in items):
            raise ValueError("invalid source-role membership")
        if len(set(items)) != len(items):
            raise ValueError("duplicate source-role membership")
        values[split] = sorted(items)
    if len(set().union(*(set(v) for v in values.values()))) != sum(
        len(v) for v in values.values()
    ):
        raise ValueError("overlapping role memberships")
    labels = dict(training_labels or {})
    if not set(labels).issubset(allowed):
        raise ValueError("TEST or unauthorized labels cannot enter training identity")
    if role == "supervised_target" and set(labels) != {"train", "valid"}:
        raise ValueError("supervised TRAIN/VALID labels required for training identity")
    if role in {"ssl_source", "ranking_source"} and labels:
        raise ValueError("unsupervised source roles cannot carry supervised labels")
    normalized: dict[str, dict[str, int]] = {}
    for split, entries in labels.items():
        if set(entries) != set(values[split]):
            raise ValueError("TRAIN/VALID labels must match authorized split exactly")
        if any(type(label) is not int or label not in (0, 1) for label in entries.values()):
            raise ValueError("invalid training label")
        normalized[split] = {sid: entries[sid] for sid in sorted(entries)}
    return canonical_component_digest("source-role", {
        "dataset": dataset,
        "protocol_id": protocol_id,
        "role": role,
        "memberships": values,
        "training_labels": normalized,
    })


def semantic_run_digest(
    *, recipe_semantic_sha256: str, input_semantic_sha256: str,
    master_seed: int, parent_semantic_sha256: str | None = None,
) -> str:
    """Logical run, *not* exact execution attempt or serialized checkpoint."""
    if type(master_seed) is not int or master_seed < 0:
        raise ValueError("master seed must be a nonnegative integer")
    for name, value in (
        ("recipe", recipe_semantic_sha256),
        ("input", input_semantic_sha256),
        ("parent", parent_semantic_sha256),
    ):
        if (name != "parent" or value is not None) and (
            not isinstance(value, str) or not _HEX_SHA256.fullmatch(value)
        ):
            raise ValueError(f"{name} requires actual semantic SHA256; file SHA fallback forbidden")
    return canonical_component_digest("training-run", {
        "recipe_semantic_sha256": recipe_semantic_sha256,
        "input_semantic_sha256": input_semantic_sha256,
        "master_seed": master_seed,
        "parent_semantic_sha256": parent_semantic_sha256,
    })

# Logical values required for model-visible representation. Per-graph pointers
# are zero-based; file/global-shard offsets must be normalized by the reader.
GRAPH_TENSOR_DTYPES = {
    "node_token_ptr": "uint64",
    "node_token_ids": "uint32",
    "node_kind": "uint8",
    "node_control": "uint8",
    "node_scope_depth_id": "uint8",
    "pair_src": "uint32",
    "pair_dst": "uint32",
    "pair_relation": "uint8",
    "pair_cfg_label": "uint8",
    "message_src": "uint32",
    "message_dst": "uint32",
    "message_relation": "uint8",
    "message_cfg_label": "uint8",
    "message_pair_index": "uint32",
}


def graph_semantic_digest(*, sample_id: str, tensors: Mapping[str, Any]) -> str:
    """Digest one complete *canonical* per-sample model-visible graph.

    This intentionally accepts already normalized tensor names rather than
    knowing whether the source was PV, DV or MG. Missing tensors fail closed.
    """
    if not isinstance(sample_id, str) or not sample_id:
        raise ValueError("graph requires nonempty sample ID")
    if set(tensors) != set(GRAPH_TENSOR_DTYPES):
        raise ValueError("graph semantic tensor contract incomplete or unexpected")
    digest = SemanticDigest("statement-graph")
    digest.value("sample_id", sample_id)
    for name, dtype in sorted(GRAPH_TENSOR_DTYPES.items()):
        digest.tensor(name, tensors[name], dtype=dtype)
    return digest.hexdigest()


DOWNSTREAM_GRAPH_INPUTS = frozenset({
    "node_kind", "node_control", "node_scope_depth_id",
    "message_src", "message_dst", "message_relation", "message_cfg_label",
})
STRUCTURAL_GRAPH_INPUTS = DOWNSTREAM_GRAPH_INPUTS | {
    "pair_src", "pair_dst", "pair_relation", "pair_cfg_label",
    "message_pair_index",
}


def training_graph_semantic_digest(
    *, sample_id: str, tensors: Mapping[str, Any], kind: str,
) -> str:
    """Only model-consumed graph values, not upstream token cache provenance.

    Text token sequences are fully represented downstream by actual cached
    node embedding values. Any alternative tokenization producing the same
    embeddings must not force retraining.
    """
    fields = (
        STRUCTURAL_GRAPH_INPUTS
        if kind == "structural"
        else DOWNSTREAM_GRAPH_INPUTS
        if kind in {"downstream", "ranking"}
        else None
    )
    if fields is None:
        raise ValueError("unknown training graph semantics")
    if set(tensors) != fields:
        raise ValueError("training graph tensor contract incomplete or unexpected")
    digest = SemanticDigest("training-graph-" + kind)
    digest.value("sample_id", sample_id)
    for name in sorted(fields):
        digest.tensor(name, tensors[name], dtype=GRAPH_TENSOR_DTYPES[name])
    return digest.hexdigest()


def embedding_semantic_digest(
    *, sample_id: str, node_embeddings: Any, encoder_semantic_sha256: str,
) -> str:
    """Digest exact model-visible node embeddings, in their canonical order."""
    if not isinstance(sample_id, str) or not sample_id:
        raise ValueError("embeddings require nonempty sample ID")
    if not isinstance(encoder_semantic_sha256, str) or not _HEX_SHA256.fullmatch(
        encoder_semantic_sha256
    ):
        raise ValueError("pinned encoder semantic identity required")
    digest = SemanticDigest("node-text-embeddings")
    digest.value("sample_id", sample_id)
    digest.value("encoder_semantic_sha256", encoder_semantic_sha256)
    digest.tensor("node_embeddings", node_embeddings, dtype="float16")
    return digest.hexdigest()



def frozen_gnn_node_state_semantic_digest(
    *, sample_id: str, node_embeddings: Any, dtype: str = "float16",
) -> str:
    """Hash the exact node states and dtype consumed by a frozen GNN reader.

    The cache is a materialization of the encoder output, not a replacement
    for verifying its source-role authority or encoder-state/runtime contract.
    Exclude physical cache paths, shard layout and checkpoint serialization.
    """
    if not isinstance(sample_id, str) or not sample_id:
        raise ValueError("frozen GNN sample ID must be nonempty")
    tensor = np.asarray(node_embeddings)
    if tensor.ndim != 2 or not tensor.shape[0] or not tensor.shape[1]:
        raise ValueError("frozen GNN node states require nonempty [nodes,hidden]")
    if dtype not in {"float16", "float32"} or tensor.dtype != np.dtype(dtype):
        raise ValueError("frozen GNN node-state dtype mismatch")
    digest = SemanticDigest("frozen-gnn-node-state")
    digest.value("sample_id", sample_id)
    digest.tensor("node_embeddings", tensor, dtype=dtype)
    return digest.hexdigest()


def frozen_gnn_source_semantic_digest(
    *, dataset: str, node_state_digests: Mapping[str, str],
) -> str:
    if not isinstance(dataset, str) or not dataset or not node_state_digests:
        raise ValueError("frozen GNN source population required")
    for sid, item in node_state_digests.items():
        if not isinstance(sid, str) or not sid or (
            not isinstance(item, str) or not _HEX_SHA256.fullmatch(item)
        ):
            raise ValueError("invalid frozen GNN per-sample semantic digest")
    return canonical_component_digest("frozen-gnn-model-inputs", {
        "dataset": dataset,
        "node_states": dict(node_state_digests),
    })


def source_semantic_digest(
    *, dataset: str, graph_digests: Mapping[str, str],
    embedding_digests: Mapping[str, str],
) -> str:
    """Aggregate per-sample values without depending on shard layout/order."""
    if not isinstance(dataset, str) or not dataset:
        raise ValueError("dataset ID required")
    if not graph_digests or set(graph_digests) != set(embedding_digests):
        raise ValueError("graph and embedding populations must match")
    digest = SemanticDigest("source-model-input")
    digest.value("dataset", dataset)
    digest.value("sample_count", len(graph_digests))
    for sid in sorted(graph_digests):
        if not isinstance(sid, str) or not sid:
            raise ValueError("invalid sample ID")
        for label, value in (
            ("graph", graph_digests[sid]),
            ("embedding", embedding_digests[sid]),
        ):
            if not isinstance(value, str) or not _HEX_SHA256.fullmatch(value):
                raise ValueError(f"{sid}: {label} requires verified semantic digest")
        digest.value("sample:" + sid, [graph_digests[sid], embedding_digests[sid]])
    return digest.hexdigest()


def semantic_checkpoint_state_digest(checkpoint_path: "Path", *,
                                     include_optimization_state: bool) -> str:
    """Hash actual parent tensor/optimizer state, not .pt serialization bytes.

    For a weights-only initialization the model tensors suffice. Continuous
    S3 and downstream state inheritance bind optimizer, scheduler, step and RNG.
    This intentionally reads the specific *approved* parent checkpoint once.
    """
    from pathlib import Path
    import torch

    path = Path(checkpoint_path)
    sidecar = path.with_suffix(path.suffix + ".sha256")
    if sidecar.is_file():
        from pipeline.artifact_io import sha256_file
        if sidecar.read_text().strip() != sha256_file(path):
            raise ValueError("parent checkpoint physical SHA mismatch")
    record = torch.load(path, map_location="cpu", weights_only=False)
    if not isinstance(record, dict) or not isinstance(record.get("model"), dict):
        raise ValueError("parent checkpoint model state missing")

    digest = SemanticDigest("checkpoint-state")
    digest.value("kind", "continuous" if include_optimization_state else "weights")
    fields = ["model"]
    if include_optimization_state:
        fields += [
            "optimizer", "scheduler", "global_optimizer_step",
            "torch_cpu_rng_state", "torch_cuda_rng_state_all",
        ]
    def visit(prefix: str, value: Any) -> None:
        if isinstance(value, torch.Tensor):
            t = value.detach().cpu().contiguous()
            label = str(t.dtype).removeprefix("torch.")
            if label == "bfloat16":
                digest.value(prefix + "/dtype", label)
                digest.tensor(prefix, t.view(torch.uint16).numpy(), dtype="uint16")
            elif label in TENSOR_DTYPES:
                digest.tensor(prefix, t.numpy(), dtype=label)
            else:
                raise ValueError(f"unsupported checkpoint tensor dtype: {label}")
        elif isinstance(value, Mapping):
            digest.value(prefix + "/container", "mapping")
            for key in sorted(value, key=lambda k: (str(type(k)), str(k))):
                visit(prefix + "/key:" + str(type(key)) + ":" + str(key), value[key])
        elif isinstance(value, (list, tuple)):
            digest.value(prefix + "/container", type(value).__name__)
            digest.value(prefix + "/length", len(value))
            for index, part in enumerate(value):
                visit(prefix + "/" + str(index), part)
        elif value is None or type(value) in {str, bool, int, float}:
            digest.value(prefix, value)
        else:
            raise TypeError(f"unsupported checkpoint state value {prefix}: {type(value).__name__}")

    for field in fields:
        if field not in record:
            raise ValueError(f"parent checkpoint missing {field}")
        visit(field, record[field])
    return digest.hexdigest()


DOWNSTREAM_COMPOSITION_FIELDS = frozenset({
    "approved_inputs",
    "external_rank_source_semantics",
    "train_pair_sets",
    "valid_pair_set",
    "derived_training_semantics",
})


def downstream_semantic_input_digest(composition: Mapping[str, str]) -> str:
    """Bind one approved input receipt to all downstream stage-specific semantics.

    Individual train/VALID pair and budget digests are computed from actual
    authorized data at training startup. This small composition is recorded in
    the run manifest, so a later handoff can verify the exact same binding
    without copying an entire pair population into metadata.
    """
    if not isinstance(composition, Mapping) or set(composition) != DOWNSTREAM_COMPOSITION_FIELDS:
        raise ValueError("downstream semantic input composition incomplete")
    for name, digest in composition.items():
        if not isinstance(digest, str) or not _HEX_SHA256.fullmatch(digest):
            raise ValueError(f"invalid downstream semantic input component: {name}")
    return canonical_component_digest("downstream-stage-inputs", composition)


def verify_semantic_run_manifest(manifest: Mapping[str, Any]) -> None:
    """Fail closed for all current registry/scoring handoffs.

    No legacy fallback: completed historical artifacts are left untouched,
    but cannot be imported into a semantic-only handoff without a new run
    executed under the current contract. The run receipt must be bound to the
    declared model inputs even when downstream adds supervised/ranking inputs.
    """
    config = manifest.get("config")
    if not isinstance(config, Mapping):
        raise ValueError("training run manifest config missing")
    if manifest.get("semantic_contract_version") != CONTRACT_VERSION:
        raise ValueError("semantic contract missing or unsupported (legacy handoff disabled)")
    declared = manifest.get("semantic_identity")
    if not isinstance(declared, Mapping):
        raise ValueError("training run semantic identity missing")
    fingerprint = config.get("recipe_fingerprint_sha256")
    if not isinstance(fingerprint, str) or not _HEX_SHA256.fullmatch(fingerprint):
        raise ValueError("training run recipe semantic fingerprint missing")
    input_digest = declared.get("input_semantic_sha256")
    parent_digest = declared.get("parent_semantic_sha256")
    if declared.get("recipe_semantic_sha256") != fingerprint:
        raise ValueError("run semantic recipe fingerprint mismatch")
    expected = semantic_run_digest(
        recipe_semantic_sha256=fingerprint,
        input_semantic_sha256=input_digest,
        master_seed=config.get("global_seed"),
        parent_semantic_sha256=parent_digest,
    )
    if expected != manifest.get("identity_sha256") or (
        declared.get("run_semantic_sha256") != expected
    ):
        raise ValueError("training run semantic identity mismatch")

    receipt = manifest.get("semantic_input_receipt")
    if not isinstance(receipt, Mapping) or (
        not isinstance(receipt.get("sha256"), str)
        or not _HEX_SHA256.fullmatch(receipt["sha256"])
        or not isinstance(receipt.get("input_semantic_sha256"), str)
        or not _HEX_SHA256.fullmatch(receipt["input_semantic_sha256"])
    ):
        raise ValueError("training run requires a verified semantic receipt reference")

    trainer = manifest.get("trainer")
    if not isinstance(trainer, Mapping) or trainer.get("name") not in {
        "structural_pretrainer", "downstream_trainer",
    }:
        raise ValueError("training run semantic trainer kind missing or unsupported")
    composition = manifest.get("semantic_input_composition")
    if trainer["name"] == "structural_pretrainer":
        if composition is not None or receipt["input_semantic_sha256"] != input_digest:
            raise ValueError("structural semantic receipt/input mismatch")
    else:
        computed = downstream_semantic_input_digest(composition)
        if composition["approved_inputs"] != receipt["input_semantic_sha256"]:
            raise ValueError("downstream semantic receipt/input binding mismatch")
        if computed != input_digest:
            raise ValueError("downstream semantic input composition mismatch")
