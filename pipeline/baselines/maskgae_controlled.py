from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import pipeline.baselines.maskgae_graph as maskgae_graph_module
import pipeline.baselines.maskgae_model as maskgae_model_module
import pipeline.evaluation.select_on_validation as select_on_validation_module
from pipeline.timing_ledger import measure
from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file
from pipeline.baselines.maskgae_graph import (
    ARTIFACT as GRAPH_ARTIFACT,
    validate_config as validate_graph_config,
    MaskGAEGraphStore,
    deterministic_rng,
    legal_directed_nonedge_count,
    masked_degree_targets,
    path_mask_edges,
    sample_negative_edges,
    ssl_edge_reconstruction_eligible,
)
from pipeline.baselines.maskgae_model import MaskGAEModel, graph_mean_pool
from pipeline.evaluation.artifacts import (
    load_expected_ids,
    load_labels_jsonl,
    load_score_artifact,
    write_score_artifact,
)
from pipeline.evaluation.select_on_validation import (
    load_selection_artifact,
    select_on_validation,
)
from pipeline.output_lock import output_lock
from pipeline.baselines import baseline_semantic_identity as baseline_semantics
from pipeline.baselines import protocol_inputs as baseline_inputs
from pipeline.baselines import graph_source_inputs as graph_inputs
from pipeline.model.semantic_identity import semantic_role_digest


IMPLEMENTATION = {"name": "maskgae_controlled", "version": 3}
RUN_ARTIFACT = {"name": "maskgae_statement_graph_seed", "version": 2}
MODEL_ARTIFACT = {"name": "maskgae_linear_probe_model", "version": 2}
EMBEDDING_BUNDLE_ARTIFACT = {"name": "maskgae_frozen_embedding_bundle", "version": 2}
EMBEDDING_SPLITS = ("train", "valid", "test")


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TypeError(f"{path}: expected JSON object")
    return value


def _json_sha(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    ).hexdigest()


def _source_identity(module: Any, component: str) -> dict[str, str]:
    path = Path(module.__file__).resolve()
    return {
        "component": component,
        "source_file": path.name,
        "source_sha256": sha256_file(path),
    }


def _implementation_sources() -> dict[str, Any]:
    return {
        "runner": {
            "component": IMPLEMENTATION["name"],
            "version": IMPLEMENTATION["version"],
            "source_file": Path(__file__).name,
            "source_sha256": sha256_file(Path(__file__).resolve()),
        },
        "graph": _source_identity(maskgae_graph_module, "maskgae_graph"),
        "protocol_inputs": _source_identity(
            baseline_inputs, "baseline_protocol_inputs"
        ),
        "graph_source_inputs": _source_identity(
            graph_inputs, "graph_source_inputs"
        ),
        "model": _source_identity(maskgae_model_module, "maskgae_model"),
        "validation_selector": _source_identity(
            select_on_validation_module, "select_on_validation"
        ),
    }


def validate_config(config: dict[str, Any], *, require_frozen_budget: bool = False) -> None:
    validate_graph_config(config, require_frozen_budget=require_frozen_budget)

    def section(name: str) -> dict[str, Any]:
        value = config.get(name)
        if not isinstance(value, dict):
            raise ValueError(f"MaskGAE {name} must be an object")
        return value

    def option(part: dict[str, Any], key: str, allowed: set[str]) -> None:
        if part.get(key) not in allowed:
            raise ValueError(f"MaskGAE {key} unsupported: {part.get(key)!r}")

    def flag(part: dict[str, Any], key: str, expected: bool) -> None:
        if type(part.get(key)) is not bool or part[key] is not expected:
            raise ValueError(f"MaskGAE {key} must be {expected}")

    def number(
        part: dict[str, Any], key: str, *,
        integer: bool = False, minimum: float = 0.0,
        maximum: float | None = None, strict: bool = True,
    ) -> float:
        raw = part.get(key)
        if integer:
            if type(raw) is not int:
                raise ValueError(f"MaskGAE {key} must be an integer")
        elif type(raw) not in (int, float):
            raise ValueError(f"MaskGAE {key} must be numeric")
        result = float(raw)
        if not math.isfinite(result) or (
            result <= minimum if strict else result < minimum
        ) or (maximum is not None and result > maximum):
            raise ValueError(f"MaskGAE {key} outside supported range")
        return result

    upstream = section("upstream")
    if upstream.get("repo_id") != "EdisonLeeeee/MaskGAE":
        raise ValueError("MaskGAE expected upstream implementation")
    revision = upstream.get("revision")
    if not isinstance(revision, str) or len(revision) != 40 or any(
        char not in "0123456789abcdef" for char in revision
    ):
        raise ValueError("MaskGAE upstream must pin a commit SHA")

    graph = section("graph_input")
    option(graph, "node_features", {"frozen_unixcoder_statement_text_embedding_only"})
    option(graph, "relation_collapse", {"cfg_cdg_ddg_to_single_homogeneous_relation"})
    option(graph, "directionality", {"unique_original_directed_pairs"})
    option(graph, "semantic_self_loop_policy", {"exclude_from_reconstruction_targets"})
    option(graph, "gcn_self_loop_policy", {"pyg_gcnconv_add_self_loops_once"})
    option(graph, "downstream_sample_drop_policy", {"forbidden"})
    number(graph, "node_feature_dim", integer=True)
    number(graph, "common_node_cap", integer=True)

    eligibility = section("ssl_edge_reconstruction_eligibility")
    option(eligibility, "static_rule", {
        "has_directed_edge_and_has_legal_within_function_directed_nonedge"
    })
    option(eligibility, "dynamic_rule", {
        "directed_path_mask_must_produce_at_least_one_positive"
    })
    option(eligibility, "ineligible_ssl_behavior", {
        "no_maskgae_ssl_update_edge_or_degree"
    })
    option(eligibility, "downstream_behavior", {
        "retain_graph_encode_pool_and_classify"
    })
    for key, expected in (
        ("requires_directed_edge", True),
        ("requires_undirected_edge", False),
        ("requires_legal_within_function_nonedge", True),
        ("cross_function_negative_fallback", False),
        ("false_negative_fallback", False),
    ):
        flag(eligibility, key, expected)

    masking = section("masking")
    option(masking, "primary", {"path"})
    option(masking, "root_sampling", {"uniform_without_replacement_nodes"})
    option(masking, "train_corruption", {"dynamic_per_epoch_per_seed"})
    option(masking, "validation_corruption", {"fixed_seeded_per_sample"})
    number(masking, "root_fraction", minimum=0.0, maximum=1.0)
    number(masking, "walk_length", integer=True)
    # The current random-walk code implements exactly one walk per root.
    if int(number(masking, "walks_per_root", integer=True)) != 1:
        raise ValueError("MaskGAE only supports one walk per root")
    number(masking, "validation_corruption_seed", integer=True, minimum=0, strict=False)
    flag(masking, "directed_visible_edges", True)
    flag(masking, "undirect_after_mask", False)

    negative = section("negative_sampling")
    option(negative, "kind", {"uniform_unique_directed_nonedge_with_graph_weighted_bce"})
    option(negative, "negative_population", {
        "ordered_pairs_excluding_original_directed_edges_and_self_loops"
    })
    option(negative, "insufficient_unique_negative_behavior", {
        "take_all_unique_and_weight_by_positive_count"
    })
    option(negative, "no_legal_negative_behavior", {"ssl_ineligible_no_update"})
    flag(negative, "cross_graph_negatives", False)
    flag(negative, "self_loop_negatives", False)
    # P_g negatives are requested, or all unique ones if fewer are legal.
    if number(negative, "negative_to_masked_positive_ratio") != 1.0:
        raise ValueError("MaskGAE negative ratio must be 1:1 with current sampler")

    model = section("model")
    option(model, "encoder", {"pyg_gcnconv"})
    option(model, "activation", {"elu"})
    option(model, "decoder_activation", {"relu"})
    option(model, "edge_decoder", {"ordered_concat_asymmetric_mlp"})
    option(model, "degree_decoder_arch", {"upstream_linear_dropout_relu"})
    option(model, "degree_target", {"masked_directed_destination_in_degree"})
    option(model, "downstream_embedding", {"concat_all_encoder_layers"})
    option(model, "graph_pooling", {"global_mean"})
    flag(model, "batch_norm", True)
    flag(model, "degree_decoder", True)
    # The encoder and both decoder classes currently implement two layers.
    for key in ("encoder_layers", "decoder_layers"):
        if int(number(model, key, integer=True)) != 2:
            raise ValueError(f"MaskGAE {key} unsupported by current architecture")
    enc_dim = int(number(model, "encoder_channels", integer=True))
    hidden_dim = int(number(model, "hidden_channels", integer=True))
    number(model, "decoder_channels", integer=True)
    for key in ("encoder_dropout", "decoder_dropout"):
        number(model, key, minimum=0.0, maximum=1.0, strict=False)
    number(model, "degree_loss_alpha", minimum=0.0, strict=False)
    pooled_dim = int(number(model, "downstream_embedding_dim", integer=True))
    if pooled_dim != enc_dim + hidden_dim:
        raise ValueError("MaskGAE downstream embedding dimension must match concat layers")

    optim = section("ssl_optimizer")
    option(optim, "name", {"adam"})
    number(optim, "lr")
    number(optim, "weight_decay", strict=False)
    number(optim, "eps")
    number(optim, "grad_clip_norm", strict=False)
    betas = optim.get("betas")
    if (not isinstance(betas, list) or len(betas) != 2 or any(
        type(value) not in (int, float) or not math.isfinite(value)
        or not 0.0 <= value < 1.0 for value in betas
    )):
        raise ValueError("MaskGAE Adam betas must be two values in [0,1)")

    validation = section("ssl_validation")
    option(validation, "selection_metric", {"masked_edge_reconstruction_loss"})
    option(validation, "selection_direction", {"min"})
    flag(validation, "uses_downstream_labels", False)

    clf = section("downstream_classifier")
    option(clf, "name", {"torch_linear_adam"})
    option(clf, "optimizer", {"adam"})
    option(clf, "loss", {"bce_with_logits"})
    option(clf, "init", {"xavier_uniform"})
    option(clf, "fit_split", {"train_only"})
    option(clf, "selection_split", {"valid"})
    option(clf, "selection_metric", {"average_precision"})
    flag(clf, "encoder_frozen", True)
    if int(number(clf, "input_dim", integer=True)) != pooled_dim:
        raise ValueError("MaskGAE downstream classifier input dimension mismatch")
    if int(number(clf, "output_dim", integer=True)) != 1:
        raise ValueError("MaskGAE binary classifier requires one output logit")
    for key in ("epochs", "batch_size"):
        number(clf, key, integer=True)
    number(clf, "lr")
    number(clf, "weight_decay", minimum=0.0, strict=False)

    ssl = section("ssl_training")
    batching = ssl.get("batching")
    if not isinstance(batching, dict):
        raise ValueError("MaskGAE SSL batching must be an object")
    for key in ("max_graphs", "max_nodes", "max_directed_edges"):
        number(batching, key, integer=True)
    flag(ssl, "deterministic_algorithms", True)
    option(ssl, "precision", {"fp32"})
    if ssl.get("budget_status") == "frozen":
        if int(ssl["validation_interval_steps"]) > int(ssl["max_optimizer_steps"]):
            raise ValueError("MaskGAE validation interval exceeds SSL step budget")


def _runtime_versions() -> dict[str, str]:
    import sklearn
    import scipy
    import torch
    import torch_geometric

    return {
        "python_major_minor": f"{sys.version_info.major}.{sys.version_info.minor}",
        "numpy": np.__version__,
        "scipy": scipy.__version__,
        "scikit_learn": sklearn.__version__,
        "torch": torch.__version__.split("+", 1)[0],
        "torch_geometric": torch_geometric.__version__,
    }


def validate_environment(config: dict[str, Any]) -> None:
    expected = config.get("environment")
    if not isinstance(expected, dict):
        raise ValueError("MaskGAE config lacks environment lock")
    actual = _runtime_versions()
    if actual != expected:
        raise RuntimeError(
            "MaskGAE environment mismatch: "
            f"actual={actual!r} expected={expected!r}"
        )


def _verify_policy(
    *, config: dict[str, Any], protocol_ids_file: Path, policy_dir: Path,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    policy = _load_json(policy_dir / "policy.json")
    complete = _load_json(policy_dir / "_COMPLETE.json")
    if policy.get("artifact") != config["training_policy_contract"]:
        raise ValueError("downstream training policy identity mismatch")
    if complete.get("artifact") != config["training_policy_contract"]:
        raise ValueError("downstream training policy completion mismatch")
    if complete.get("policy_sha256") != sha256_file(policy_dir / "policy.json"):
        raise ValueError("downstream training policy checksum mismatch")
    graph_inputs.authorize(
        config=config, policy=policy, protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir, source_role_manifest=source_role_manifest,
    )
    if policy["protocol"]["ids_sha256"] != sha256_file(protocol_ids_file):
        raise ValueError("protocol ID hash differs from downstream policy")
    return policy


def _labels_by_id(source_rows: dict[str, dict[str, Any]]) -> dict[str, int]:
    return {sid: int(row["label"]) for sid, row in source_rows.items()}


def _rows_for_split(
    store: MaskGAEGraphStore, split: str
) -> list[dict[str, Any]]:
    return store.rows_for_split(split)


def _seed_everything(seed: int, *, deterministic: bool, threads: int) -> Any:
    import torch

    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.set_num_threads(int(threads))
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:
        pass
    torch.use_deterministic_algorithms(bool(deterministic))
    return torch


def _model_from_config(config: dict[str, Any], device: str) -> MaskGAEModel:
    model_cfg = config["model"]
    model = MaskGAEModel(
        in_channels=int(config["graph_input"]["node_feature_dim"]),
        encoder_channels=int(model_cfg["encoder_channels"]),
        hidden_channels=int(model_cfg["hidden_channels"]),
        encoder_dropout=float(model_cfg["encoder_dropout"]),
        decoder_channels=int(model_cfg["decoder_channels"]),
        decoder_dropout=float(model_cfg["decoder_dropout"]),
    )
    return model.to(device)


def _optimizer(model: MaskGAEModel, config: dict[str, Any], torch: Any) -> Any:
    cfg = config["ssl_optimizer"]
    return torch.optim.Adam(
        model.parameters(),
        lr=float(cfg["lr"]),
        weight_decay=float(cfg["weight_decay"]),
        betas=tuple(float(v) for v in cfg["betas"]),
        eps=float(cfg["eps"]),
    )


def _pack_rows(
    rows: Sequence[dict[str, Any]],
    *,
    max_graphs: int,
    max_nodes: int,
    max_edges: int,
) -> list[list[dict[str, Any]]]:
    result: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    nodes = edges = 0
    for row in rows:
        rn = int(row["node_count"])
        re = int(row["directed_edge_count"])
        if rn > max_nodes or re > max_edges:
            raise ValueError(f"{row['sample_id']}: graph exceeds MaskGAE batch budget")
        if current and (
            len(current) + 1 > max_graphs
            or nodes + rn > max_nodes
            or edges + re > max_edges
        ):
            result.append(current)
            current = []
            nodes = edges = 0
        current.append(row)
        nodes += rn
        edges += re
    if current:
        result.append(current)
    return result


def _epoch_batches(
    rows: Sequence[dict[str, Any]], *, config: dict[str, Any], seed: int, epoch: int
) -> list[list[dict[str, Any]]]:
    ordered = list(rows)
    deterministic_rng("maskgae-row-order", seed, epoch).shuffle(ordered)
    b = config["ssl_training"]["batching"]
    return _pack_rows(
        ordered,
        max_graphs=int(b["max_graphs"]),
        max_nodes=int(b["max_nodes"]),
        max_edges=int(b["max_directed_edges"]),
    )


def _validation_batches(
    rows: Sequence[dict[str, Any]], *, config: dict[str, Any]
) -> list[list[dict[str, Any]]]:
    ordered = sorted(rows, key=lambda row: (int(row["shard_index"]), row["sample_id"]))
    b = config["ssl_training"]["batching"]
    return _pack_rows(
        ordered,
        max_graphs=int(b["max_graphs"]),
        max_nodes=int(b["max_nodes"]),
        max_edges=int(b["max_directed_edges"]),
    )


def _corrupted_batch(
    *,
    store: MaskGAEGraphStore,
    rows: Sequence[dict[str, Any]],
    config: dict[str, Any],
    rng_prefix: tuple[object, ...],
    device: str,
    torch: Any,
) -> dict[str, Any] | None:
    xs: list[np.ndarray] = []
    visible_src: list[np.ndarray] = []
    visible_dst: list[np.ndarray] = []
    pos_src: list[np.ndarray] = []
    pos_dst: list[np.ndarray] = []
    neg_src: list[np.ndarray] = []
    neg_dst: list[np.ndarray] = []
    degree_parts: list[np.ndarray] = []
    negative_weights: list[np.ndarray] = []
    node_base = 0
    active_graphs = 0

    masking = config["masking"]
    static_eligible_graphs = 0
    dynamic_zero_mask_graphs = 0
    for row in rows:
        num_nodes = int(row["node_count"])
        edge_count = int(row["directed_edge_count"])
        if not ssl_edge_reconstruction_eligible(
            num_nodes=num_nodes, edge_count=edge_count
        ):
            # Frozen contract: zero-edge and complete graphs remain in the
            # downstream universe but contribute neither edge nor degree SSL.
            continue
        static_eligible_graphs += 1

        x, src, dst = store.load_graph(row)
        sid = str(row["sample_id"])
        rng = deterministic_rng(*rng_prefix, sid)
        mask = path_mask_edges(
            num_nodes=x.shape[0],
            edge_src=src,
            edge_dst=dst,
            root_fraction=float(masking["root_fraction"]),
            walk_length=int(masking["walk_length"]),
            rng=rng,
        )
        if not np.any(mask):
            dynamic_zero_mask_graphs += 1
            continue
        masked_src = src[mask]
        masked_dst = dst[mask]
        nsrc, ndst = sample_negative_edges(
            num_nodes=x.shape[0],
            edge_src=src,
            edge_dst=dst,
            count=int(mask.sum()),
            rng=rng,
        )

        keep = ~mask
        xs.append(x)
        visible_src.append(src[keep] + node_base)
        visible_dst.append(dst[keep] + node_base)
        pos_src.append(masked_src + node_base)
        pos_dst.append(masked_dst + node_base)
        neg_src.append(nsrc.astype(np.int64) + node_base)
        neg_dst.append(ndst.astype(np.int64) + node_base)
        # Uniform unique negatives represent P_g/K_g weighted draws,
        # equivalent in expectation to P_g replacement samples.
        negative_weights.append(
            np.full(len(nsrc), float(mask.sum()) / len(nsrc), dtype=np.float32)
        )
        degree_parts.append(
            masked_degree_targets(
                num_nodes=x.shape[0], masked_src=masked_src, masked_dst=masked_dst
            )
        )
        node_base += x.shape[0]
        active_graphs += 1

    if not xs:
        return None

    def cat(values: list[np.ndarray], dtype: Any) -> np.ndarray:
        return np.ascontiguousarray(np.concatenate(values).astype(dtype, copy=False))

    x_np = cat(xs, np.float32)
    visible = np.stack(
        [cat(visible_src, np.int64), cat(visible_dst, np.int64)], axis=0
    )
    positive = np.stack([cat(pos_src, np.int64), cat(pos_dst, np.int64)], axis=0)
    negative = np.stack([cat(neg_src, np.int64), cat(neg_dst, np.int64)], axis=0)
    degree = cat(degree_parts, np.float32)
    return {
        "x": torch.from_numpy(x_np).to(device),
        "visible": torch.from_numpy(visible).to(device),
        "positive": torch.from_numpy(positive).to(device),
        "negative": torch.from_numpy(negative).to(device),
        "negative_weights": torch.from_numpy(
            cat(negative_weights, np.float32)
        ).to(device),
        "degree": torch.from_numpy(degree).to(device),
        "active_graphs": active_graphs,
        "static_eligible_graphs": static_eligible_graphs,
        "dynamic_zero_mask_graphs": dynamic_zero_mask_graphs,
        "nodes": int(x_np.shape[0]),
        "visible_edges": int(visible.shape[1]),
        "masked_edges": int(positive.shape[1]),
    }


def _batch_loss(
    *, model: MaskGAEModel, batch: dict[str, Any], degree_alpha: float, torch: Any
) -> tuple[Any, dict[str, float]]:
    import torch.nn.functional as F

    z = model(batch["x"], batch["visible"])
    pos_logits = model.edge_decoder(z, batch["positive"])
    neg_logits = model.edge_decoder(z, batch["negative"])
    pos_loss = F.binary_cross_entropy_with_logits(
        pos_logits, torch.ones_like(pos_logits)
    )
    neg_loss = (
        F.binary_cross_entropy_with_logits(
            neg_logits, torch.zeros_like(neg_logits), reduction="none"
        ) * batch["negative_weights"]
    ).sum() / pos_logits.numel()
    degree_pred = model.degree_decoder(z)
    degree_loss = F.mse_loss(degree_pred, batch["degree"])
    loss = pos_loss + neg_loss + float(degree_alpha) * degree_loss
    return loss, {
        "positive_bce": float(pos_loss.detach().cpu()),
        "negative_bce": float(neg_loss.detach().cpu()),
        "degree_mse": float(degree_loss.detach().cpu()),
    }


def _validation_loss(
    *,
    model: MaskGAEModel,
    store: MaskGAEGraphStore,
    rows: Sequence[dict[str, Any]],
    config: dict[str, Any],
    device: str,
    torch: Any,
) -> dict[str, float]:
    import torch.nn.functional as F

    model.eval()
    pos_sum = neg_sum = degree_sum = 0.0
    pos_count = neg_count = node_count = active_graphs = 0
    seed = int(config["masking"]["validation_corruption_seed"])
    with torch.no_grad():
        for rows_batch in _validation_batches(rows, config=config):
            batch = _corrupted_batch(
                store=store,
                rows=rows_batch,
                config=config,
                rng_prefix=("maskgae-valid", seed),
                device=device,
                torch=torch,
            )
            if batch is None:
                continue
            z = model(batch["x"], batch["visible"])
            pos = model.edge_decoder(z, batch["positive"])
            neg = model.edge_decoder(z, batch["negative"])
            deg = model.degree_decoder(z)
            pos_sum += float(
                F.binary_cross_entropy_with_logits(
                    pos, torch.ones_like(pos), reduction="sum"
                ).cpu()
            )
            neg_sum += float((
                F.binary_cross_entropy_with_logits(
                    neg, torch.zeros_like(neg), reduction="none"
                ) * batch["negative_weights"]
            ).sum().cpu())
            degree_sum += float(F.mse_loss(deg, batch["degree"], reduction="sum").cpu())
            pos_count += int(pos.numel())
            neg_count += int(neg.numel())
            node_count += int(deg.numel())
            active_graphs += int(batch["active_graphs"])
    if pos_count == 0 or neg_count == 0 or node_count == 0:
        raise RuntimeError("MaskGAE validation corruption has no usable supervision")
    alpha = float(config["model"]["degree_loss_alpha"])
    positive_bce = pos_sum / pos_count
    negative_bce = neg_sum / pos_count
    degree_mse = degree_sum / node_count
    return {
        "loss": positive_bce + negative_bce + alpha * degree_mse,
        "positive_bce": positive_bce,
        "negative_bce": negative_bce,
        "degree_mse": degree_mse,
        "masked_edges": float(pos_count),
        "active_graphs": float(active_graphs),
    }


def _prepare_context(
    *,
    config_path: Path,
    representation_dir: Path,
    text_embedding_cache_dir: Path,
    graph_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    config = _load_json(config_path)
    validate_config(config)
    validate_environment(config)
    policy = _verify_policy(
        config=config, protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir, source_role_manifest=source_role_manifest,
    )
    authority = graph_inputs.authorize(
        config=config, policy=policy, protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir, source_role_manifest=source_role_manifest,
    )

    graph_identity = _load_json(graph_dir / "run_identity.json")
    if graph_identity.get("representation_contract") != config["graph_input"]:
        raise ValueError("MaskGAE graph/config topology contract mismatch")

    store = MaskGAEGraphStore(
        graph_dir=graph_dir,
        representation_dir=representation_dir,
        text_embedding_cache_dir=text_embedding_cache_dir,
        pool_ids_file=protocol_ids_file,
        authority=authority,
    )
    source_rows, _ = graph_inputs.authorized_maskgae_supervision(
        authority=authority,
        graph_ids=set(store.rows),
        policy=policy,
        policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
    )
    return {
        "config": config,
        "policy": policy,
        "dataset": authority.dataset,
        "protocol": authority.protocol,
        "graph_authority": authority,
        "store": store,
        "source_rows": source_rows,
    }


def audit_and_register_inputs(
    *,
    config_path: Path,
    representation_dir: Path,
    text_embedding_cache_dir: Path,
    graph_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    output_root: Path,
    source_role_manifest: Path | None = None,
    _verified_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    # The caller may pass its own verified context to avoid reopening the
    # same graph store twice in one stage. Registration still hashes the
    # actual TRAIN/VALID model inputs on every stage invocation.
    context = _verified_context
    if context is None:
        context = _prepare_context(
            config_path=config_path,
            representation_dir=representation_dir,
            text_embedding_cache_dir=text_embedding_cache_dir,
            graph_dir=graph_dir,
            protocol_ids_file=protocol_ids_file,
            policy_dir=policy_dir,
            source_role_manifest=source_role_manifest,
        )
    config = context["config"]
    store: MaskGAEGraphStore = context["store"]

    rows_by_split = {split: store.rows_for_split(split) for split in ("train", "valid")}
    audit: dict[str, Any] = {}
    for split, rows in rows_by_split.items():
        zero_edge = sum(int(row["directed_edge_count"]) == 0 for row in rows)
        no_negative = sum(
            int(row["node_count"]) >= 2
            and legal_directed_nonedge_count(
                num_nodes=int(row["node_count"]),
                edge_count=int(row["directed_edge_count"]),
            )
            == 0
            for row in rows
        )
        static_eligible = sum(
            ssl_edge_reconstruction_eligible(
                num_nodes=int(row["node_count"]),
                edge_count=int(row["directed_edge_count"]),
            )
            for row in rows
        )
        audit[split] = {
            "samples": len(rows),
            "nodes": sum(int(row["node_count"]) for row in rows),
            "directed_edges": sum(int(row["directed_edge_count"]) for row in rows),
            "zero_edge_graphs": zero_edge,
            "graphs_without_legal_negative": no_negative,
            "ssl_static_eligible_graphs": static_eligible,
            "ssl_static_ineligible_graphs": len(rows) - static_eligible,
            "ssl_eligibility_contract": config[
                "ssl_edge_reconstruction_eligibility"
            ],
        }

    # Stream verified model-visible SSL graphs once per prepare call; never
    # access TRAIN/VALID labels in the SSL source identity.
    approved_ssl_role_sha = semantic_role_digest(
        dataset=context["dataset"],
        protocol_id=context["protocol"],
        role="ssl_source",
        memberships={
            split: [row["sample_id"] for row in rows_by_split[split]]
            for split in ("train", "valid")
        },
    )
    native_ssl_graph_sha = baseline_semantics.maskgae_ssl_graph_inputs_digest(
        rows=rows_by_split,
        graph_reader=store.load_graph,
    )
    output_root.mkdir(parents=True, exist_ok=True)
    registration_path = output_root / "registration.json"
    payload = {
        "semantic_contract_version": 1,
        "ssl_approved_role_semantic_sha256": approved_ssl_role_sha,
        "ssl_graph_inputs_semantic_sha256": native_ssl_graph_sha,
        "schema_version": 1,
        "artifact": RUN_ARTIFACT,
        "baseline_id": config["baseline_id"],
        "protocol": context["protocol"],
        "config_sha256": sha256_file(config_path),
        "protocol_ids_sha256": sha256_file(protocol_ids_file),
        "policy_sha256": sha256_file(policy_dir / "policy.json"),
        "graph_complete_sha256": sha256_file(graph_dir / "_COMPLETE.json"),
        "representation_complete_sha256": sha256_file(
            representation_dir / "_COMPLETE.json"
        ),
        "text_embedding_cache_complete_sha256": sha256_file(
            text_embedding_cache_dir / "_COMPLETE.json"
        ),
        "implementation_sources": _implementation_sources(),
        "runtime": _runtime_versions(),
        "train_valid_audit": audit,
        "budget_status": config["ssl_training"]["budget_status"],
        "test_opened": False,
    }
    if registration_path.exists():
        existing = _load_json(registration_path)
        if (
            existing.get("semantic_contract_version") != 1
            or existing.get("ssl_approved_role_semantic_sha256")
            != approved_ssl_role_sha
            or existing.get("ssl_graph_inputs_semantic_sha256")
            != native_ssl_graph_sha
            or existing.get("baseline_id") != config["baseline_id"]
        ):
            raise ValueError("MaskGAE SSL scientific registration drift")
        # Physical producer/runtime provenance remains the immutable original
        # record; current graph/store integrity was independently verified.
        return existing
    atomic_write_bytes(registration_path, pretty_json_bytes(payload))
    return payload


def _registered_context(
    *,
    config_path: Path,
    representation_dir: Path,
    text_embedding_cache_dir: Path,
    graph_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    output_root: Path,
    source_role_manifest: Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify one graph context, then register its actual TRAIN/VALID inputs.

    Reuse the same graph store within this stage, but never cache the digest
    across processes/stages: fresh checks detect mutations to source inputs.
    """
    context = _prepare_context(
        config_path=config_path,
        representation_dir=representation_dir,
        text_embedding_cache_dir=text_embedding_cache_dir,
        graph_dir=graph_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
    )
    registration = audit_and_register_inputs(
        config_path=config_path,
        representation_dir=representation_dir,
        text_embedding_cache_dir=text_embedding_cache_dir,
        graph_dir=graph_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        output_root=output_root,
        source_role_manifest=source_role_manifest,
        _verified_context=context,
    )
    return context, registration


def benchmark(
    *,
    config_path: Path,
    representation_dir: Path,
    text_embedding_cache_dir: Path,
    graph_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    output_root: Path,
    device: str,
    threads: int,
    steps: int,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    if steps <= 0:
        raise ValueError("benchmark steps must be positive")
    context, _ = _registered_context(
        config_path=config_path,
        representation_dir=representation_dir,
        text_embedding_cache_dir=text_embedding_cache_dir,
        graph_dir=graph_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
        output_root=output_root,
    )
    config = context["config"]
    store: MaskGAEGraphStore = context["store"]
    train_rows = store.rows_for_split("train")
    torch = _seed_everything(
        0,
        deterministic=bool(config["ssl_training"]["deterministic_algorithms"]),
        threads=threads,
    )
    if device.startswith("cuda") and not torch.cuda.is_available():
        raise RuntimeError("CUDA benchmark requested but torch.cuda.is_available() is false")
    model = _model_from_config(config, device)
    optimizer = _optimizer(model, config, torch)
    grad_clip = float(config["ssl_optimizer"]["grad_clip_norm"])
    alpha = float(config["model"]["degree_loss_alpha"])

    if device.startswith("cuda"):
        torch.cuda.reset_peak_memory_stats()
        torch.cuda.synchronize()
    started = time.perf_counter()
    done = nodes = masked_edges = graphs = 0
    epoch = 0
    while done < steps:
        for rows_batch in _epoch_batches(train_rows, config=config, seed=0, epoch=epoch):
            batch = _corrupted_batch(
                store=store,
                rows=rows_batch,
                config=config,
                rng_prefix=("maskgae-benchmark", 0, epoch, done),
                device=device,
                torch=torch,
            )
            if batch is None:
                continue
            model.train()
            optimizer.zero_grad(set_to_none=True)
            loss, _ = _batch_loss(
                model=model, batch=batch, degree_alpha=alpha, torch=torch
            )
            loss.backward()
            if grad_clip > 0:
                torch.nn.utils.clip_grad_norm_(model.parameters(), grad_clip)
            optimizer.step()
            done += 1
            nodes += int(batch["nodes"])
            masked_edges += int(batch["masked_edges"])
            graphs += int(batch["active_graphs"])
            if done >= steps:
                break
        epoch += 1
    if device.startswith("cuda"):
        torch.cuda.synchronize()
    seconds = time.perf_counter() - started
    result = {
        "schema_version": 1,
        "artifact": {"name": "maskgae_benchmark", "version": 2},
        "steps": done,
        "seconds": seconds,
        "steps_per_second": done / seconds,
        "graphs_per_second": graphs / seconds,
        "nodes_per_second": nodes / seconds,
        "masked_edges_per_second": masked_edges / seconds,
        "batching": config["ssl_training"]["batching"],
        "device": device,
        "threads": threads,
        "peak_cuda_bytes": (
            int(torch.cuda.max_memory_allocated()) if device.startswith("cuda") else None
        ),
        "config_sha256": sha256_file(config_path),
        "implementation_sources": _implementation_sources(),
    }
    bench_dir = output_root / "benchmarks"
    bench_dir.mkdir(parents=True, exist_ok=True)
    name = f"benchmark-{device.replace(':', '-')}-{steps}.json"
    atomic_write_bytes(bench_dir / name, pretty_json_bytes(result))
    return result


def _checkpoint_path(seed_root: Path) -> Path:
    return seed_root / "ssl" / "checkpoints" / "best.pt"


def _log_ssl_validation(
    *, seed: int, max_steps: int,
    record: dict[str, Any], best: dict[str, Any],
) -> None:
    """Print SSL VALID progress without changing training state or receipts."""
    metrics = record["validation"]
    print(
        f"[MaskGAE SSL] seed={seed} "
        f"step={record['optimizer_step']}/{max_steps} epoch={record['epoch']} "
        f"train_loss={record['train_loss']:.6f} "
        f"valid_loss={metrics['loss']:.6f} "
        f"positive_bce={metrics['positive_bce']:.6f} "
        f"negative_bce={metrics['negative_bce']:.6f} "
        f"degree_mse={metrics['degree_mse']:.6f} "
        f"masked_edges={int(metrics['masked_edges'])} "
        f"active_graphs={int(metrics['active_graphs'])} "
        f"best_valid_loss={best['validation']['loss']:.6f} "
        f"best_step={best['optimizer_step']} "
        f"improved={best is record}",
        flush=True,
    )


def train_ssl_seed(
    *,
    config_path: Path,
    representation_dir: Path,
    text_embedding_cache_dir: Path,
    graph_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    output_root: Path,
    seed: int,
    device: str,
    threads: int,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    config = _load_json(config_path)
    validate_config(config, require_frozen_budget=True)
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be a nonnegative integer")
    context, ssl_registration = _registered_context(
        config_path=config_path,
        representation_dir=representation_dir,
        text_embedding_cache_dir=text_embedding_cache_dir,
        graph_dir=graph_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
        output_root=output_root,
    )
    store: MaskGAEGraphStore = context["store"]
    train_rows = store.rows_for_split("train")
    valid_rows = store.rows_for_split("valid")
    semantic_ssl_run = baseline_semantics.make_semantic_run(
        baseline_id=config["baseline_id"],
        config=config,
        protocol=context["protocol"],
        approved_rows_sha256=ssl_registration[
            "ssl_approved_role_semantic_sha256"
        ],
        native_values_sha256=ssl_registration[
            "ssl_graph_inputs_semantic_sha256"
        ],
        seed=seed,
    )
    training = config["ssl_training"]
    max_steps = int(training["max_optimizer_steps"])
    eval_every = int(training["validation_interval_steps"])

    seed_root = output_root / f"seed-{seed}"
    valid_complete = seed_root / "_SSL_COMPLETE.json"
    if valid_complete.is_file():
        existing = _load_json(valid_complete)
        if existing.get("semantic_identity") != semantic_ssl_run:
            raise ValueError("completed MaskGAE SSL semantic run drift")
        return existing

    torch = _seed_everything(
        seed,
        deterministic=bool(training["deterministic_algorithms"]),
        threads=threads,
    )
    if device.startswith("cuda") and not torch.cuda.is_available():
        raise RuntimeError("CUDA training requested but unavailable")
    model = _model_from_config(config, device)
    model.reset_parameters()
    optimizer = _optimizer(model, config, torch)
    alpha = float(config["model"]["degree_loss_alpha"])
    grad_clip = float(config["ssl_optimizer"]["grad_clip_norm"])

    seed_root.mkdir(parents=True, exist_ok=True)
    checkpoint_dir = seed_root / "ssl" / "checkpoints"
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    history: list[dict[str, Any]] = []
    best: dict[str, Any] | None = None
    step = 0
    epoch = 0

    while step < max_steps:
        for rows_batch in _epoch_batches(
            train_rows, config=config, seed=seed, epoch=epoch
        ):
            batch = _corrupted_batch(
                store=store,
                rows=rows_batch,
                config=config,
                rng_prefix=("maskgae-train", seed, epoch, step),
                device=device,
                torch=torch,
            )
            if batch is None:
                continue
            model.train()
            optimizer.zero_grad(set_to_none=True)
            loss, train_parts = _batch_loss(
                model=model, batch=batch, degree_alpha=alpha, torch=torch
            )
            loss.backward()
            if grad_clip > 0:
                torch.nn.utils.clip_grad_norm_(model.parameters(), grad_clip)
            optimizer.step()
            step += 1

            if step % eval_every == 0 or step == max_steps:
                metrics = _validation_loss(
                    model=model,
                    store=store,
                    rows=valid_rows,
                    config=config,
                    device=device,
                    torch=torch,
                )
                record = {
                    "optimizer_step": step,
                    "epoch": epoch,
                    "train_loss": float(loss.detach().cpu()),
                    "train_parts": train_parts,
                    "validation": metrics,
                }
                history.append(record)
                if best is None or float(metrics["loss"]) < float(
                    best["validation"]["loss"]
                ) - 1e-12:
                    best = record
                    torch.save(
                        {
                            "schema_version": 1,
                            "artifact": RUN_ARTIFACT,
                            "seed": seed,
                            "optimizer_step": step,
                            "epoch": epoch,
                            "config_sha256": sha256_file(config_path),
                            "semantic_identity": semantic_ssl_run,
                            "implementation_sources": _implementation_sources(),
                            "model_state_dict": {
                                key: value.detach().cpu()
                                for key, value in model.state_dict().items()
                            },
                        },
                        _checkpoint_path(seed_root),
                    )
                _log_ssl_validation(
                    seed=seed, max_steps=max_steps, record=record, best=best,
                )
            if step >= max_steps:
                break
        epoch += 1

    if best is None or not _checkpoint_path(seed_root).is_file():
        raise RuntimeError("MaskGAE training produced no selected SSL checkpoint")
    history_path = seed_root / "ssl" / "history.json"
    atomic_write_bytes(history_path, pretty_json_bytes(history))
    selection = {
        "schema_version": 1,
        "artifact": {"name": "maskgae_ssl_selection", "version": 2},
        "seed": seed,
        "selection_metric": config["ssl_validation"]["selection_metric"],
        "selection_direction": "min",
        "uses_downstream_labels": False,
        "selected": best,
        "checkpoint_sha256": sha256_file(_checkpoint_path(seed_root)),
        "history_sha256": sha256_file(history_path),
    }
    atomic_write_bytes(
        seed_root / "ssl" / "selection.json", pretty_json_bytes(selection)
    )
    selected_payload = torch.load(
        _checkpoint_path(seed_root), map_location="cpu", weights_only=False
    )
    if selected_payload.get("semantic_identity") != semantic_ssl_run:
        raise ValueError("MaskGAE selected SSL semantic run mismatch")
    selected_state_sha = baseline_semantics.pretrained_tensor_state_digest(
        selected_payload["model_state_dict"]
    )
    complete = {
        "semantic_identity": semantic_ssl_run,
        "selected_model_state_semantic_sha256": selected_state_sha,
        "schema_version": 1,
        "artifact": RUN_ARTIFACT,
        "seed": seed,
        "checkpoint_sha256": selection["checkpoint_sha256"],
        "selection_sha256": sha256_file(seed_root / "ssl" / "selection.json"),
        "history_sha256": sha256_file(history_path),
    }
    atomic_write_bytes(valid_complete, pretty_json_bytes(complete))
    return complete


def _load_ssl_model(
    *, seed_root: Path, config: dict[str, Any],
    protocol: str, device: str, torch: Any,
) -> tuple[MaskGAEModel, str]:
    checkpoint = _checkpoint_path(seed_root)
    payload = torch.load(checkpoint, map_location="cpu", weights_only=False)
    if payload.get("artifact") != RUN_ARTIFACT:
        raise ValueError("MaskGAE checkpoint artifact mismatch")
    complete = _load_json(seed_root / "_SSL_COMPLETE.json")
    registration = _load_json(seed_root.parent / "registration.json")
    if registration.get("semantic_contract_version") != 1:
        raise ValueError("MaskGAE SSL source requires semantic v1")
    if registration.get("protocol") != protocol:
        raise ValueError("MaskGAE SSL source protocol differs from authorized role")
    expected = baseline_semantics.make_semantic_run(
        baseline_id=config["baseline_id"],
        config=config,
        protocol=protocol,
        approved_rows_sha256=registration[
            "ssl_approved_role_semantic_sha256"
        ],
        native_values_sha256=registration[
            "ssl_graph_inputs_semantic_sha256"
        ],
        seed=int(complete["seed"]),
    )
    if (
        complete.get("semantic_identity") != expected
        or payload.get("semantic_identity") != expected
        or complete.get("checkpoint_sha256") != sha256_file(checkpoint)
        or complete.get("selected_model_state_semantic_sha256")
        != baseline_semantics.pretrained_tensor_state_digest(
            payload["model_state_dict"]
        )
    ):
        raise ValueError("MaskGAE selected SSL physical/semantic integrity mismatch")
    model = _model_from_config(config, device)
    model.load_state_dict(payload["model_state_dict"], strict=True)
    model.eval()
    return model, sha256_file(checkpoint)


def _embedding_artifact(
    *,
    split: str,
    model: MaskGAEModel,
    store: MaskGAEGraphStore,
    rows: Sequence[dict[str, Any]],
    output_dir: Path,
    device: str,
    torch: Any,
    config: dict[str, Any],
    ssl_checkpoint_sha256: str,
) -> dict[str, Any]:
    if (output_dir / "_COMPLETE.json").is_file():
        return _load_json(output_dir / "manifest.json")
    ordered = sorted(rows, key=lambda row: row["sample_id"])
    dim = int(config["model"]["downstream_embedding_dim"])
    values = np.empty((len(ordered), dim), dtype=np.float32)
    model.eval()
    with torch.no_grad():
        for index, row in enumerate(ordered):
            x, src, dst = store.load_graph(row)
            edges = np.stack([src, dst], axis=0).astype(np.int64, copy=False)
            x_t = torch.from_numpy(np.ascontiguousarray(x)).to(device)
            e_t = torch.from_numpy(np.ascontiguousarray(edges)).to(device)
            node = model.encoder.get_embedding(x_t, e_t, mode="cat")
            pooled = graph_mean_pool(
                node, torch.tensor([0, node.shape[0]], device=device)
            )[0]
            values[index] = pooled.detach().float().cpu().numpy()
    output_dir.mkdir(parents=True, exist_ok=True)
    matrix_path = output_dir / "embeddings.f32"
    atomic_write_bytes(
        matrix_path, np.asarray(values, dtype="<f4").tobytes(order="C")
    )
    ids_path = output_dir / "ids.txt"
    atomic_write_bytes(
        ids_path,
        "".join(f"{row['sample_id']}\n" for row in ordered).encode("utf-8"),
    )
    manifest = {
        "schema_version": 1,
        "artifact": {"name": "maskgae_function_embedding_cache", "version": 2},
        "split": split,
        "rows": len(ordered),
        "dim": dim,
        "dtype": "float32_le",
        "matrix_sha256": sha256_file(matrix_path),
        "ids_sha256": sha256_file(ids_path),
        "ssl_checkpoint_sha256": ssl_checkpoint_sha256,
        "pooling": config["model"]["graph_pooling"],
        "node_embedding": config["model"]["downstream_embedding"],
    }
    atomic_write_bytes(output_dir / "manifest.json", pretty_json_bytes(manifest))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "artifact": manifest["artifact"],
                "manifest_sha256": sha256_file(output_dir / "manifest.json"),
                "matrix_sha256": manifest["matrix_sha256"],
                "ids_sha256": manifest["ids_sha256"],
            }
        ),
    )
    return manifest


def _load_embedding_artifact(output_dir: Path) -> tuple[list[str], np.ndarray, dict[str, Any]]:
    manifest = _load_json(output_dir / "manifest.json")
    complete = _load_json(output_dir / "_COMPLETE.json")
    if complete.get("manifest_sha256") != sha256_file(output_dir / "manifest.json"):
        raise ValueError("MaskGAE embedding manifest checksum mismatch")
    if (
        manifest.get("artifact") != {
            "name": "maskgae_function_embedding_cache", "version": 2
        }
        or complete.get("artifact") != manifest.get("artifact")
        or complete.get("matrix_sha256") != sha256_file(output_dir / "embeddings.f32")
        or complete.get("ids_sha256") != sha256_file(output_dir / "ids.txt")
        or manifest.get("matrix_sha256") != complete["matrix_sha256"]
        or manifest.get("ids_sha256") != complete["ids_sha256"]
    ):
        raise ValueError("MaskGAE embedding matrix/IDs checksum mismatch")
    ids = [line for line in (output_dir / "ids.txt").read_text().splitlines() if line]
    if len(ids) != int(manifest["rows"]):
        raise ValueError("MaskGAE embedding ID count mismatch")
    values = np.memmap(
        output_dir / "embeddings.f32",
        mode="r",
        dtype="<f4",
        shape=(int(manifest["rows"]), int(manifest["dim"])),
    )
    return ids, np.asarray(values), manifest



def _verify_prepared_embeddings(
    *,
    seed_root: Path,
    seed: int,
    config: dict[str, Any],
    store: MaskGAEGraphStore,
    policy_dir: Path,
    graph_dir: Path,
    representation_dir: Path,
    text_embedding_cache_dir: Path,
) -> dict[str, Any]:
    """CPU-only verification for the completed frozen, label-blind 3-split bundle."""
    path = seed_root / "_EMBEDDINGS_COMPLETE.json"
    if not path.is_file():
        raise FileNotFoundError(f"MaskGAE complete three-split cache required: {path}")
    receipt = _load_json(path)
    ssl_complete = _load_json(seed_root / "_SSL_COMPLETE.json")
    checkpoint = _checkpoint_path(seed_root)
    expected = {
        "artifact": EMBEDDING_BUNDLE_ARTIFACT,
        "baseline_id": config["baseline_id"],
        "seed": seed,
        "ssl_checkpoint_sha256": sha256_file(checkpoint),
        "ssl_complete_sha256": sha256_file(seed_root / "_SSL_COMPLETE.json"),
        "ssl_model_state_sha256": ssl_complete["selected_model_state_semantic_sha256"],
        "graph_complete_sha256": sha256_file(graph_dir / "_COMPLETE.json"),
        "representation_complete_sha256": sha256_file(
            representation_dir / "_COMPLETE.json"
        ),
        "text_embedding_complete_sha256": sha256_file(
            text_embedding_cache_dir / "_COMPLETE.json"
        ),
        "test_labels_opened": False,
    }
    if (
        ssl_complete.get("seed") != seed
        or ssl_complete.get("checkpoint_sha256") != expected["ssl_checkpoint_sha256"]
        or any(receipt.get(key) != value for key, value in expected.items())
        or set(receipt.get("splits", {})) != set(EMBEDDING_SPLITS)
    ):
        raise ValueError("MaskGAE complete embedding bundle identity mismatch")
    for split in EMBEDDING_SPLITS:
        output = seed_root / "embeddings" / split
        ids, _, manifest = _load_embedding_artifact(output)
        expected_ids = (
            [row["sample_id"] for row in store.rows_for_split("train")]
            if split == "train"
            else sorted(load_expected_ids(policy_dir / f"{split}.ids"))
        )
        graph_ids = [row["sample_id"] for row in store.rows_for_split(split)]
        if (
            ids != expected_ids or ids != graph_ids
            or manifest.get("split") != split
            or manifest.get("ssl_checkpoint_sha256")
            != expected["ssl_checkpoint_sha256"]
            or manifest.get("dim") != int(config["model"]["downstream_embedding_dim"])
            or manifest.get("pooling") != config["model"]["graph_pooling"]
            or manifest.get("node_embedding") != config["model"]["downstream_embedding"]
            or receipt["splits"][split] != {
                "complete_sha256": sha256_file(output / "_COMPLETE.json"),
                "manifest_sha256": sha256_file(output / "manifest.json"),
            }
        ):
            raise ValueError(f"MaskGAE embedding bundle split drift: {split}")
    return receipt


def prepare_embeddings(
    *,
    config_path: Path,
    representation_dir: Path,
    text_embedding_cache_dir: Path,
    graph_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    output_root: Path,
    seed: int,
    device: str,
    threads: int,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    """Load one selected SSL encoder to cache TRAIN, VALID and label-blind TEST."""
    from pipeline.timing_ledger import artifact_attempt

    if type(seed) is not int or seed < 0:
        raise ValueError("MaskGAE embedding preparation requires one seed")
    config = _load_json(config_path)
    validate_config(config, require_frozen_budget=True)
    seed_root = output_root / f"seed-{seed}"
    if not (seed_root / "_SSL_COMPLETE.json").is_file():
        raise FileNotFoundError("MaskGAE SSL must finish before embedding cache")
    if not (output_root / "registration.json").is_file():
        raise FileNotFoundError("MaskGAE SSL source registration missing")
    # No TEST labels or TEST candidate scores are opened in this producer.
    context, _ = _registered_context(
        config_path=config_path, representation_dir=representation_dir,
        text_embedding_cache_dir=text_embedding_cache_dir, graph_dir=graph_dir,
        protocol_ids_file=protocol_ids_file, policy_dir=policy_dir,
        output_root=output_root, source_role_manifest=source_role_manifest,
    )
    store = context["store"]
    with output_lock(seed_root):
        if (seed_root / "_EMBEDDINGS_COMPLETE.json").is_file():
            return _verify_prepared_embeddings(
                seed_root=seed_root, seed=seed, config=config, store=store,
                policy_dir=policy_dir, graph_dir=graph_dir,
                representation_dir=representation_dir,
                text_embedding_cache_dir=text_embedding_cache_dir,
            )
        with artifact_attempt(
            artifact="maskgae_frozen_embedding_cache",
            output_dir=seed_root, device=device,
            details={"seed": seed, "completed_splits": [],
                     "newly_completed_splits": []},
        ) as timing:
            torch = _seed_everything(
                seed,
                deterministic=bool(config["ssl_training"]["deterministic_algorithms"]),
                threads=threads,
            )
            model, ssl_sha = _load_ssl_model(
                seed_root=seed_root, config=config, protocol=context["protocol"],
                device=device, torch=torch,
            )
            splits = {}
            for split in EMBEDDING_SPLITS:
                output = seed_root / "embeddings" / split
                exists = (output / "_COMPLETE.json").is_file()
                _embedding_artifact(
                    split=split, model=model, store=store,
                    rows=store.rows_for_split(split), output_dir=output,
                    device=device, torch=torch, config=config,
                    ssl_checkpoint_sha256=ssl_sha,
                )
                # Validate completed/resumed split, not just its presence.
                ids, _, manifest = _load_embedding_artifact(output)
                expected_ids = (
                    [row["sample_id"] for row in store.rows_for_split("train")]
                    if split == "train"
                    else sorted(load_expected_ids(policy_dir / f"{split}.ids"))
                )
                if (
                    ids != expected_ids
                    or manifest.get("split") != split
                    or manifest.get("ssl_checkpoint_sha256") != ssl_sha
                ):
                    raise ValueError(f"MaskGAE embedding preparation drift: {split}")
                splits[split] = {
                    "complete_sha256": sha256_file(output / "_COMPLETE.json"),
                    "manifest_sha256": sha256_file(output / "manifest.json"),
                }
                timing["completed_splits" if exists else "newly_completed_splits"].append(split)
            ssl_complete = _load_json(seed_root / "_SSL_COMPLETE.json")
            receipt = {
                "artifact": EMBEDDING_BUNDLE_ARTIFACT,
                "baseline_id": config["baseline_id"],
                "seed": seed,
                "ssl_checkpoint_sha256": ssl_sha,
                "ssl_complete_sha256": sha256_file(seed_root / "_SSL_COMPLETE.json"),
                "ssl_model_state_sha256": ssl_complete[
                    "selected_model_state_semantic_sha256"
                ],
                "graph_complete_sha256": sha256_file(graph_dir / "_COMPLETE.json"),
                "representation_complete_sha256": sha256_file(
                    representation_dir / "_COMPLETE.json"
                ),
                "text_embedding_complete_sha256": sha256_file(
                    text_embedding_cache_dir / "_COMPLETE.json"
                ),
                "test_labels_opened": False,
                "splits": splits,
            }
            atomic_write_bytes(
                seed_root / "_EMBEDDINGS_COMPLETE.json",
                pretty_json_bytes(receipt),
            )
            return _verify_prepared_embeddings(
                seed_root=seed_root, seed=seed, config=config, store=store,
                policy_dir=policy_dir, graph_dir=graph_dir,
                representation_dir=representation_dir,
                text_embedding_cache_dir=text_embedding_cache_dir,
            )


def _candidate_specs(config: dict[str, Any]) -> list[dict[str, Any]]:
    # A fixed upstream-style Adam linear head; epoch selection uses VALID AP.
    cfg = config["downstream_classifier"]
    return [{
        "config_order": 0,
        "candidate_id": "adam-linear-valid-ap",
        "lr": float(cfg["lr"]),
        "weight_decay": float(cfg["weight_decay"]),
        "epochs": int(cfg["epochs"]),
        "batch_size": int(cfg["batch_size"]),
    }]


def _train_linear_head(
    *,
    train_x: np.ndarray,
    train_y: np.ndarray,
    valid_x: np.ndarray,
    valid_y: np.ndarray,
    spec: dict[str, Any],
    seed: int,
    threads: int,
) -> dict[str, Any]:
    """Frozen-embedding Adam-trained linear probe, selected only on VALID AP."""
    import torch
    import torch.nn.functional as F
    from sklearn.metrics import average_precision_score

    if np.unique(train_y).size != 2 or np.unique(valid_y).size != 2:
        raise ValueError("MaskGAE linear head requires two TRAIN and VALID classes")
    torch.manual_seed(seed)
    torch.use_deterministic_algorithms(True, warn_only=False)
    torch.set_num_threads(threads)
    x = torch.from_numpy(np.ascontiguousarray(train_x, dtype=np.float32))
    y = torch.from_numpy(np.ascontiguousarray(train_y, dtype=np.float32))
    vx = torch.from_numpy(np.ascontiguousarray(valid_x, dtype=np.float32))
    model = torch.nn.Linear(x.shape[1], 1)
    torch.nn.init.xavier_uniform_(model.weight)
    torch.nn.init.zeros_(model.bias)
    optimizer = torch.optim.Adam(
        model.parameters(), lr=spec["lr"], weight_decay=spec["weight_decay"]
    )
    best: dict[str, Any] | None = None
    for epoch in range(1, spec["epochs"] + 1):
        model.train()
        order = torch.randperm(x.shape[0])
        for ids in order.split(spec["batch_size"]):
            optimizer.zero_grad(set_to_none=True)
            logits = model(x[ids]).squeeze(-1)
            loss = F.binary_cross_entropy_with_logits(logits, y[ids])
            loss.backward()
            optimizer.step()
        model.eval()
        with torch.no_grad():
            valid_scores = model(vx).squeeze(-1).numpy()
        ap = float(average_precision_score(valid_y, valid_scores))
        if not np.isfinite(ap):
            raise ValueError("non-finite VALID AP in MaskGAE linear head")
        improved = best is None or ap > best["best_valid_ap"] + 1e-12
        if improved:
            best = {
                "coef": model.weight.detach().cpu().numpy().reshape(-1).copy(),
                "intercept": float(model.bias.detach().cpu().item()),
                "best_epoch": epoch,
                "best_valid_ap": ap,
                "n_iter": epoch,
            }
        print(
            f"[MaskGAE Downstream] seed={seed} "
            f"epoch={epoch}/{spec['epochs']} "
            f"valid_ap={ap:.6f} best_valid_ap={best['best_valid_ap']:.6f} "
            f"best_epoch={best['best_epoch']} improved={improved}",
            flush=True,
        )
    assert best is not None
    return best


def _log_downstream_candidate_complete(
    *, seed: int, probe: dict[str, Any],
) -> None:
    """Report an already verified VALID candidate without changing artifacts."""
    print(
        f"[MaskGAE Downstream] seed={seed} completed "
        f"best_epoch={probe['best_epoch']} "
        f"best_valid_ap={probe['best_valid_ap']:.6f}",
        flush=True,
    )


def _write_linear_model(
    *,
    seed_root: Path,
    spec: dict[str, Any],
    model: dict[str, Any],
    config: dict[str, Any],
    ssl_checkpoint_sha256: str,
) -> str:
    target = seed_root / "models" / str(spec["candidate_id"])
    if target.exists():
        raise FileExistsError(target)
    target.mkdir(parents=True)
    coef = np.asarray(model["coef"], dtype="<f8").reshape(1, -1)
    coef_path = target / "coef.f64"
    atomic_write_bytes(coef_path, coef.tobytes(order="C"))
    manifest = {
        "schema_version": 1,
        "artifact": MODEL_ARTIFACT,
        "candidate_id": spec["candidate_id"],
        "config_order": int(spec["config_order"]),
        "lr": float(spec["lr"]),
        "weight_decay": float(spec["weight_decay"]),
        "epochs": int(spec["epochs"]),
        "batch_size": int(spec["batch_size"]),
        "best_epoch": int(model["best_epoch"]),
        "best_valid_ap": float(model["best_valid_ap"]),
        "intercept": float(model["intercept"]),
        "feature_count": int(coef.shape[1]),
        "coef_sha256": sha256_file(coef_path),
        "n_iter": int(model["n_iter"]),
        "ssl_checkpoint_sha256": ssl_checkpoint_sha256,
        "classifier_contract": config["downstream_classifier"],
    }
    atomic_write_bytes(target / "model.json", pretty_json_bytes(manifest))
    atomic_write_bytes(
        target / "_COMPLETE.json",
        pretty_json_bytes({
            "artifact": MODEL_ARTIFACT,
            "model_sha256": sha256_file(target / "model.json"),
            "coef_sha256": sha256_file(coef_path),
        }),
    )
    return sha256_file(target / "model.json")


def _load_linear_model(
    seed_root: Path, candidate_id: str
) -> tuple[np.ndarray, float, dict[str, Any], str]:
    target = seed_root / "models" / candidate_id
    manifest = _load_json(target / "model.json")
    complete = _load_json(target / "_COMPLETE.json")
    model_sha = sha256_file(target / "model.json")
    if (
        manifest.get("artifact") != MODEL_ARTIFACT
        or complete.get("artifact") != MODEL_ARTIFACT
        or complete.get("model_sha256") != model_sha
        or complete.get("coef_sha256") != sha256_file(target / "coef.f64")
        or manifest.get("coef_sha256") != complete.get("coef_sha256")
    ):
        raise ValueError("MaskGAE v4 linear model checksum/contract mismatch")
    coef = np.frombuffer((target / "coef.f64").read_bytes(), dtype="<f8").copy()
    if coef.size != int(manifest["feature_count"]):
        raise ValueError("MaskGAE linear coefficient dimension mismatch")
    return coef, float(manifest["intercept"]), manifest, model_sha


def _score_matrix(matrix: np.ndarray, coef: np.ndarray, intercept: float) -> np.ndarray:
    scores = np.asarray(matrix, dtype=np.float64) @ coef
    scores = np.asarray(scores, dtype=np.float64).reshape(-1) + float(intercept)
    if not np.all(np.isfinite(scores)):
        raise ValueError("non-finite MaskGAE linear-probe score")
    return scores


def _score_metadata(
    *,
    seed: int,
    run_identity_sha256: str,
    checkpoint_sha256: str,
    config_order: int,
    split: str,
    expected_ids_file: Path,
    protocol_ids_file: Path,
    candidate_id: str,
    ssl_checkpoint_sha256: str,
    baseline_id: str,
    protocol: str,
    checkpoint_epoch: int,
    checkpoint_optimizer_step: int,
) -> dict[str, Any]:
    return {
        "protocol": protocol,
        "split": split,
        "run_identity_sha256": run_identity_sha256,
        "checkpoint_sha256": checkpoint_sha256,
        "checkpoint_epoch": checkpoint_epoch,
        "checkpoint_optimizer_step": checkpoint_optimizer_step,
        "config_order": int(config_order),
        "master_seed": int(seed),
        "expected_ids_file_sha256": sha256_file(expected_ids_file),
        "pool_ids_file_sha256": sha256_file(protocol_ids_file),
        "producer": {
            "name": baseline_id,
            "version": 2,
            "candidate_id": candidate_id,
            "score": "adam_trained_linear_logit",
            "ssl_checkpoint_sha256": ssl_checkpoint_sha256,
            "source_sha256": sha256_file(Path(__file__).resolve()),
        },
    }


def train_and_validate(
    *,
    config_path: Path,
    representation_dir: Path,
    text_embedding_cache_dir: Path,
    graph_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    output_root: Path,
    seed: int,
    device: str,
    threads: int,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    config = _load_json(config_path)
    validate_config(config, require_frozen_budget=True)
    seed_root = output_root / f"seed-{seed}"
    if not (seed_root / "_SSL_COMPLETE.json").is_file():
        raise FileNotFoundError("MaskGAE SSL seed must complete before downstream probe")
    if not (output_root / "registration.json").is_file():
        raise FileNotFoundError("MaskGAE SSL source semantic registration missing")
    context, _ = _registered_context(
        config_path=config_path,
        representation_dir=representation_dir,
        text_embedding_cache_dir=text_embedding_cache_dir,
        graph_dir=graph_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
        output_root=output_root,
    )
    store: MaskGAEGraphStore = context["store"]
    source_rows = context["source_rows"]
    if device != "cpu":
        raise ValueError("MaskGAE downstream linear probe must run on CPU")
    prepared = _verify_prepared_embeddings(
        seed_root=seed_root, seed=seed, config=config, store=store,
        policy_dir=policy_dir, graph_dir=graph_dir,
        representation_dir=representation_dir,
        text_embedding_cache_dir=text_embedding_cache_dir,
    )
    ssl_sha = prepared["ssl_checkpoint_sha256"]
    if (seed_root / "_VALID_COMPLETE.json").is_file():
        return _load_json(seed_root / "_VALID_COMPLETE.json")
    train_ids, train_x, train_manifest = _load_embedding_artifact(
        seed_root / "embeddings" / "train"
    )
    valid_ids, valid_x, _ = _load_embedding_artifact(
        seed_root / "embeddings" / "valid"
    )
    train_y = np.asarray(
        [int(source_rows[sid]["label"]) for sid in train_ids], dtype=np.int64
    )
    expected_valid = load_expected_ids(policy_dir / "valid.ids")
    if valid_ids != sorted(expected_valid):
        raise ValueError("MaskGAE VALID embedding order/coverage mismatch")

    # New downstream identity binds the actual frozen SSL state, model-visible
    # embeddings, and approved supervised TRAIN/VALID memberships/labels.
    # A reserialization of the upstream checkpoint or graph shards cannot
    # change this scientific run identity without changing model-visible values.
    valid_labels = load_labels_jsonl(policy_dir / "valid.labels.jsonl")
    valid_label_rows = {sid: valid_labels[sid] for sid in valid_ids}
    if set(valid_labels) != set(valid_ids) or any(
        int(source_rows[sid]["label"]) != value
        for sid, value in valid_label_rows.items()
    ):
        raise ValueError("MaskGAE VALID labels differ from approved source")
    train_labels = {sid: int(source_rows[sid]["label"]) for sid in train_ids}
    approved_rows_sha = semantic_role_digest(
        dataset=context["dataset"],
        protocol_id=context["protocol"],
        role="supervised_target",
        memberships={"train": train_ids, "valid": valid_ids},
        training_labels={"train": train_labels, "valid": valid_label_rows},
    )
    native_values_sha = baseline_semantics.dense_embeddings_digest(
        rows={"train": train_ids, "valid": valid_ids},
        matrices={"train": train_x, "valid": valid_x},
    )
    pretrained_sha = prepared["ssl_model_state_sha256"]
    semantic_receipt = baseline_semantics.make_semantic_run(
        baseline_id=config["baseline_id"],
        config=config,
        protocol=context["protocol"],
        approved_rows_sha256=approved_rows_sha,
        native_values_sha256=native_values_sha,
        pretrained_state_sha256=pretrained_sha,
        seed=seed,
    )
    run_identity = {
        "semantic_identity": semantic_receipt,
        "baseline_id": config["baseline_id"],
        "seed": seed,
        "config_sha256": sha256_file(config_path),
        "ssl_checkpoint_sha256": ssl_sha,
        "train_embedding_manifest_sha256": sha256_file(
            seed_root / "embeddings" / "train" / "manifest.json"
        ),
        "valid_embedding_manifest_sha256": sha256_file(
            seed_root / "embeddings" / "valid" / "manifest.json"
        ),
        "implementation_sources": _implementation_sources(),
    }
    run_identity_sha = semantic_receipt["run_semantic_sha256"]
    run_identity_path = seed_root / "run_identity.json"
    if run_identity_path.is_file():
        previous = _load_json(run_identity_path)
        if previous.get("semantic_identity") != semantic_receipt:
            raise ValueError("MaskGAE completed semantic identity drift")
    else:
        atomic_write_bytes(
            run_identity_path, pretty_json_bytes(run_identity)
        )

    candidates: list[tuple[str, Path]] = []
    for spec in _candidate_specs(config):
        model_dir = seed_root / "models" / str(spec["candidate_id"])
        if model_dir.exists() and not (model_dir / "_COMPLETE.json").is_file():
            raise ValueError("incomplete MaskGAE v4 model; manual review required")
        # Deterministic refit also verifies completed candidates without rewriting.
        probe = measure(
            "train",
            _train_linear_head,
            train_x=train_x, train_y=train_y,
            valid_x=valid_x,
            valid_y=np.asarray([valid_label_rows[sid] for sid in valid_ids]),
            spec=spec, seed=seed, threads=threads,
        )
        if (model_dir / "_COMPLETE.json").is_file():
            coef, intercept, manifest, model_sha = _load_linear_model(
                seed_root, str(spec["candidate_id"])
            )
            if (
                manifest.get("candidate_id") != spec["candidate_id"]
                or manifest.get("config_order") != spec["config_order"]
                or manifest.get("classifier_contract") != config["downstream_classifier"]
                or not np.allclose(coef, probe["coef"], atol=1e-12, rtol=0)
                or not np.isclose(intercept, probe["intercept"], atol=1e-12, rtol=0)
                or manifest.get("best_epoch") != probe["best_epoch"]
            ):
                raise ValueError("completed MaskGAE v4 candidate semantics drift")
        else:
            model_sha = _write_linear_model(
                seed_root=seed_root,
                spec=spec,
                model=probe,
                config=config,
                ssl_checkpoint_sha256=ssl_sha,
            )
            coef = np.asarray(probe["coef"], dtype=np.float64)
            intercept = float(probe["intercept"])
        scores = measure(
            "validation", _score_matrix, np.asarray(valid_x), coef, intercept
        )
        score_map = {sid: float(score) for sid, score in zip(valid_ids, scores)}
        score_dir = seed_root / "scores" / "valid" / str(spec["candidate_id"])
        metadata = _score_metadata(
            seed=seed,
            run_identity_sha256=run_identity_sha,
            checkpoint_sha256=model_sha,
            config_order=int(spec["config_order"]),
            split="valid",
            expected_ids_file=policy_dir / "valid.ids",
            protocol_ids_file=protocol_ids_file,
            candidate_id=str(spec["candidate_id"]),
            ssl_checkpoint_sha256=ssl_sha,
            baseline_id=config["baseline_id"],
            protocol=context["protocol"],
            checkpoint_epoch=int(probe["best_epoch"]),
            checkpoint_optimizer_step=(
                int(probe["best_epoch"]) *
                math.ceil(len(train_ids) / int(spec["batch_size"]))
            ),
        )
        if (score_dir / "_COMPLETE.json").is_file():
            previous_scores, previous_metadata = load_score_artifact(
                score_dir, expected_ids=valid_ids
            )
            if (
                any(previous_metadata.get(k) != v for k, v in metadata.items())
                or any(
                    abs(previous_scores[sid] - value) > 1e-12
                    for sid, value in score_map.items()
                )
            ):
                raise ValueError("completed MaskGAE v4 VALID candidate drift")
        else:
            if score_dir.exists():
                raise ValueError("incomplete MaskGAE v4 VALID scores; manual review required")
            write_score_artifact(
                score_dir,
                scores=score_map,
                expected_ids=valid_ids,
                metadata=metadata,
            )
        candidates.append((str(spec["candidate_id"]), score_dir))
        _log_downstream_candidate_complete(seed=seed, probe=probe)

    selection_dir = seed_root / "selection"
    if (selection_dir / "_COMPLETE.json").is_file():
        selection = load_selection_artifact(selection_dir)
    else:
        if selection_dir.exists():
            raise ValueError("incomplete MaskGAE selection; manual review required")
        selection = measure(
            "validation", select_on_validation,
            candidates=candidates,
            expected_ids_file=policy_dir / "valid.ids",
            labels_jsonl=policy_dir / "valid.labels.jsonl",
            pairs_jsonl=valid_pairs_file,
            output_dir=selection_dir,
        )
    complete = {
        "schema_version": 1,
        "artifact": RUN_ARTIFACT,
        "seed": seed,
        "ssl_checkpoint_sha256": ssl_sha,
        "run_identity_sha256": run_identity_sha,
        "selected_candidate_id": selection["selected_checkpoint"]["candidate_id"],
        "selected_checkpoint_sha256": selection["selected_checkpoint"][
            "checkpoint_sha256"
        ],
        "selection_sha256": sha256_file(seed_root / "selection" / "selection.json"),
        "test_opened": False,
    }
    atomic_write_bytes(seed_root / "_VALID_COMPLETE.json", pretty_json_bytes(complete))
    return complete


def export_test_scores(
    *,
    config_path: Path,
    representation_dir: Path,
    text_embedding_cache_dir: Path,
    graph_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    test_pairs_file: Path,
    output_root: Path,
    device: str,
    threads: int,
    score_only: bool = False,
    seed: int | None = None,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    # A baseline may export TEST scores but never consume labeled TEST truth.
    if not score_only:
        raise ValueError("labeled TEST evaluation is forbidden; use score-only export")
    if type(seed) is not int or seed < 0:
        raise ValueError("score-only requires one nonnegative seed")
    config = _load_json(config_path)
    validate_config(config, require_frozen_budget=True)

    # Validate already-sealed SSL graph semantics and physical sources before
    # approaching TEST; never materialize a new registration in score-only.
    if not (output_root / "registration.json").is_file():
        raise FileNotFoundError("MaskGAE SSL semantic registration missing")
    context, _ = _registered_context(
        config_path=config_path,
        representation_dir=representation_dir,
        text_embedding_cache_dir=text_embedding_cache_dir,
        graph_dir=graph_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
        output_root=output_root,
    )
    # Fail closed before reading TEST material. Each seed is independent.
    gates: dict[int, dict[str, Any]] = {}
    for raw_seed in [seed]:
        seed = int(raw_seed)
        path = output_root / f"seed-{seed}" / "_VALID_COMPLETE.json"
        if not path.is_file():
            raise FileNotFoundError(f"missing frozen VALID gate for seed {seed}")
        gate = _load_json(path)
        if gate.get("test_opened") is not False:
            raise ValueError(f"seed {seed}: invalid pre-TEST gate")
        gates[seed] = gate

    store: MaskGAEGraphStore = context["store"]
    test_ids = load_expected_ids(policy_dir / "test.ids")
    # TEST labels and TEST pairs are exclusive to CPU evaluation.
    test_rows = store.rows_for_split("test")
    if [row["sample_id"] for row in sorted(test_rows, key=lambda r: r["sample_id"])] != sorted(test_ids):
        raise ValueError("MaskGAE TEST graph coverage mismatch")

    if device != "cpu":
        raise ValueError("MaskGAE TEST scoring must use CPU frozen embeddings")
    results: dict[str, Any] = {}
    for seed in sorted(gates):
        seed_root = output_root / f"seed-{seed}"
        if (seed_root / "_COMPLETE.json").is_file():
            raise FileExistsError("historical completed MaskGAE seed cannot be rewritten")
        prepared = _verify_prepared_embeddings(
            seed_root=seed_root, seed=seed, config=config, store=store,
            policy_dir=policy_dir, graph_dir=graph_dir,
            representation_dir=representation_dir,
            text_embedding_cache_dir=text_embedding_cache_dir,
        )
        ssl_sha = prepared["ssl_checkpoint_sha256"]
        registration = _load_json(seed_root / "run_identity.json")
        train_ids, train_x, _ = _load_embedding_artifact(
            seed_root / "embeddings" / "train"
        )
        valid_ids, valid_x, _ = _load_embedding_artifact(
            seed_root / "embeddings" / "valid"
        )
        source_rows = context["source_rows"]
        policy_valid = load_labels_jsonl(policy_dir / "valid.labels.jsonl")
        expected_approved_rows = semantic_role_digest(
            dataset=context["dataset"],
            protocol_id=context["protocol"],
            role="supervised_target",
            memberships={"train": train_ids, "valid": valid_ids},
            training_labels={
                "train": {
                    sid: int(source_rows[sid]["label"]) for sid in train_ids
                },
                "valid": policy_valid,
            },
        )
        baseline_semantics.verify_semantic_run(
            registration.get("semantic_identity"),
            config=config,
            protocol=context["protocol"],
            expected_rows_sha256=expected_approved_rows,
            expected_native_sha256=baseline_semantics.dense_embeddings_digest(
                rows={"train": train_ids, "valid": valid_ids},
                matrices={"train": train_x, "valid": valid_x},
            ),
            expected_pretrained_sha256=prepared["ssl_model_state_sha256"],
        )
        if gates[seed]["run_identity_sha256"] != registration[
            "semantic_identity"
        ]["run_semantic_sha256"]:
            raise ValueError("MaskGAE semantic run/VALID gate mismatch")
        ids, matrix, _ = _load_embedding_artifact(seed_root / "embeddings" / "test")
        if ids != sorted(test_ids):
            raise ValueError(f"seed {seed}: TEST embedding order mismatch")
        selection = load_selection_artifact(seed_root / "selection")
        candidate_id = str(selection["selected_checkpoint"]["candidate_id"])
        coef, intercept, model_manifest, model_sha = _load_linear_model(
            seed_root, candidate_id
        )
        if model_sha != selection["selected_checkpoint"]["checkpoint_sha256"]:
            raise ValueError("selected linear model hash drift")
        scores = _score_matrix(matrix, coef, intercept)
        score_map = {sid: float(score) for sid, score in zip(ids, scores)}
        run_identity_sha = str(gates[seed]["run_identity_sha256"])
        score_dir = seed_root / "scores" / "test" / "selected"
        score_metadata = _score_metadata(
                seed=seed,
                run_identity_sha256=run_identity_sha,
                checkpoint_sha256=model_sha,
                config_order=int(model_manifest["config_order"]),
                split="test",
                expected_ids_file=policy_dir / "test.ids",
                protocol_ids_file=protocol_ids_file,
                candidate_id=candidate_id,
                ssl_checkpoint_sha256=ssl_sha,
                baseline_id=config["baseline_id"],
                protocol=context["protocol"],
                checkpoint_epoch=int(model_manifest["best_epoch"]),
                checkpoint_optimizer_step=(
                    int(model_manifest["best_epoch"]) *
                    math.ceil(len(train_ids) / int(model_manifest["batch_size"]))
                ),
            )
        if (score_dir / "_COMPLETE.json").is_file():
            previous_scores, stored = load_score_artifact(
                score_dir, expected_ids=ids
            )
            for key, value in score_metadata.items():
                observed = stored.get(key)
                if key == "producer" and isinstance(observed, dict):
                    observed = {
                        k: v for k, v in observed.items()
                        if k not in {"source_sha256", "source_file"}
                    }
                    value = {
                        k: v for k, v in value.items()
                        if k not in {"source_sha256", "source_file"}
                    }
                if observed != value:
                    raise ValueError(
                        f"frozen MaskGAE TEST score metadata drift: {key}"
                    )
            if any(
                abs(previous_scores[sid] - current) > 1e-9
                for sid, current in score_map.items()
            ):
                raise ValueError("completed MaskGAE TEST score values drift")
        else:
            write_score_artifact(
                score_dir,
                scores=score_map,
                expected_ids=ids,
                metadata=score_metadata,
            )
        receipt = {
            "schema_version": 1,
            "artifact": {"name": "baseline_test_score_export", "version": 1},
            "baseline_id": config["baseline_id"],
            "seed": seed,
            "run_identity_sha256": run_identity_sha,
            "checkpoint_sha256": model_sha,
            "selection_sha256": sha256_file(
                seed_root / "selection" / "selection.json"
            ),
            "scores_manifest_sha256": sha256_file(score_dir / "manifest.json"),
            "test_metrics_computed": False,
        }
        marker = seed_root / "_TEST_SCORES_COMPLETE.json"
        if marker.is_file():
            if _load_json(marker) != receipt:
                raise ValueError("MaskGAE completed score-only receipt drift")
        else:
            atomic_write_bytes(marker, pretty_json_bytes(receipt))
        results[str(seed)] = receipt
    return results


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check-config")
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--expected-protocol")
    p.add_argument("--require-frozen-budget", action="store_true")

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--config", type=Path, required=True)
        p.add_argument("--representation-dir", type=Path, required=True)
        p.add_argument("--text-embedding-cache-dir", type=Path, required=True)
        p.add_argument("--graph-dir", type=Path, required=True)
        p.add_argument("--protocol-ids-file", type=Path, required=True)
        p.add_argument("--policy-dir", type=Path, required=True)
        p.add_argument("--source-role-manifest", type=Path)
        p.add_argument("--output-root", type=Path, required=True)

    p = sub.add_parser("audit-and-register-inputs")
    common(p)

    p = sub.add_parser("benchmark")
    common(p)
    p.add_argument("--device", default="cuda")
    p.add_argument("--threads", type=int, default=8)
    p.add_argument("--steps", type=int, default=50)

    for command in ("train-ssl-seed", "prepare-embeddings"):
        p = sub.add_parser(command)
        common(p)
        p.add_argument("--seed", type=int, required=True)
        p.add_argument("--device", default="cuda")
        p.add_argument("--threads", type=int, default=8)

    for command in ("run-seed", "train-and-validate"):
        p = sub.add_parser(command)
        common(p)
        p.add_argument("--valid-pairs-file", type=Path)
        p.add_argument("--seed", type=int, required=True)
        p.add_argument("--device", default="cpu")
        p.add_argument("--threads", type=int, default=8)

    p = sub.add_parser("score-test")
    common(p)
    p.add_argument("--seed", type=int, required=True)
    p.add_argument("--device", default="cpu")
    p.add_argument("--threads", type=int, default=8)
    return parser


def main() -> None:
    from pipeline.timing_ledger import measure

    args = _build_parser().parse_args()
    if args.command == "check-config":
        config = _load_json(args.config.resolve())
        validate_config(config, require_frozen_budget=args.require_frozen_budget)
        if (args.expected_protocol is not None
            and config["protocol"] != args.expected_protocol):
            raise ValueError("MaskGAE target protocol/config mismatch")
        print("PASS MaskGAE config")
        return

    common = dict(
        config_path=args.config.resolve(),
        representation_dir=args.representation_dir.resolve(),
        text_embedding_cache_dir=args.text_embedding_cache_dir.resolve(),
        graph_dir=args.graph_dir.resolve(),
        protocol_ids_file=args.protocol_ids_file.resolve(),
        policy_dir=args.policy_dir.resolve(),
        source_role_manifest=args.source_role_manifest,
        output_root=args.output_root.resolve(),
    )
    if args.command == "audit-and-register-inputs":
        result = audit_and_register_inputs(**common)
    elif args.command == "benchmark":
        result = benchmark(
            **common,
            device=args.device,
            threads=args.threads,
            steps=args.steps,
        )
    elif args.command == "train-ssl-seed":
        result = measure(
            "ssl_training", train_ssl_seed, **common,
            seed=args.seed, device=args.device, threads=args.threads,
        )
    elif args.command == "prepare-embeddings":
        result = prepare_embeddings(
            **common, seed=args.seed, device=args.device,
            threads=args.threads,
        )
    elif args.command == "run-seed":
        train_and_validate(
            **common,
            valid_pairs_file=args.valid_pairs_file,
            seed=args.seed, device=args.device, threads=args.threads,
        )
        # TEST labels/metrics stay closed. Reuse the authenticated, idempotent
        # score-only exporter only after TRAIN/VALID completion.
        result = measure(
            "test_scoring", export_test_scores,
            **common,
            test_pairs_file=Path("TEST_PAIR_LABELS_FORBIDDEN_IN_SCORE_EXPORT"),
            device=args.device,
            threads=args.threads,
            score_only=True,
            seed=int(args.seed),
        )
    elif args.command == "train-and-validate":
        result = train_and_validate(
            **common,
            valid_pairs_file=args.valid_pairs_file,
            seed=args.seed, device=args.device, threads=args.threads,
        )
    elif args.command == "score-test":
        result = measure('test_scoring', export_test_scores,
            **common,
            test_pairs_file=Path("TEST_PAIR_LABELS_FORBIDDEN_IN_SCORE_EXPORT"),
            device=args.device,
            threads=args.threads,
            score_only=True,
            seed=int(args.seed),
        )
    else:
        raise AssertionError(args.command)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
