from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline import config_validation
from pipeline.baselines import deepdfa_finetune_core as core
from pipeline.baselines import deepdfa_prepare_core as prepare_core
from pipeline.baselines import protocol_inputs as baseline_inputs


IMPLEMENTATION = {"name": "deepdfa_controlled", "version": 3}


def _require_bool(mapping: dict[str, Any], key: str, *, prefix: str) -> bool:
    value = mapping.get(key)
    if not isinstance(value, bool):
        raise ValueError(f"{prefix}.{key} must be boolean")
    return value


def validate_config(config: dict[str, Any]) -> None:
    """Validate structure, ranges, and capabilities implemented by DeepDFA."""

    config_validation.require_mapping(config, "DeepDFA config")
    if config.get("schema_version") != 1:
        raise ValueError("unsupported DeepDFA config schema")
    if config.get("baseline_id") != "deepdfa_controlled_v4":
        raise ValueError("DeepDFA only accepts deepdfa_controlled_v4")
    if config.get("protocol") not in {
        baseline_inputs.PRIMEVUL_PROTOCOL, "DV_function_family_grouped_clean_v1"
    }:
        raise ValueError("DeepDFA protocol is not an approved PV/DV protocol")

    upstream = config_validation.require_mapping(config.get("upstream"), "upstream")
    for key in ("repo_id", "revision", "artifact_joern_version", "reproduction_scope"):
        config_validation.require_nonempty_string(upstream, key, prefix="upstream")

    graph = config_validation.require_mapping(config.get("graph_input"), "graph_input")
    for key in ("joern_version", "ast_nodes", "ast_edges", "cfg_edges"):
        config_validation.require_nonempty_string(graph, key, prefix="graph_input")
    graph_capabilities = {
        "raw_artifact": "git_authoritative_joern_raw_merged_v1",
        "argument_reconstruction": "ast_child_order_v1",
        "cfg_node_policy": "connected_cfg_endpoints_v1",
        "message_edge_orientation": "artifact_innode_to_outnode_reversed_cfg_v1",
        "sample_drop_policy": "forbidden",
    }
    for key, expected in graph_capabilities.items():
        if graph.get(key) != expected:
            raise ValueError(f"unsupported DeepDFA graph_input.{key}")
    if _require_bool(graph, "deduplicate_cfg_edges", prefix="graph_input") is not True:
        raise ValueError("DeepDFA requires deduplicate_cfg_edges=true")
    if _require_bool(graph, "add_self_loops", prefix="graph_input") is not True:
        raise ValueError("DeepDFA requires add_self_loops=true")

    absdf = config_validation.require_mapping(
        config.get("abstract_dataflow"),
        "abstract_dataflow",
    )
    if absdf.get("feature_keys") != ["api", "datatype", "literal", "operator"]:
        raise ValueError("DeepDFA feature order must be api,datatype,literal,operator")
    if absdf.get("definition_nodes") != "deepdfa_assignment_call_types_v1":
        raise ValueError("unsupported DeepDFA definition-node contract")
    if absdf.get("definition_failure_policy") != "upstream_preserve_partial_features":
        raise ValueError("unsupported DeepDFA definition-failure policy")
    if absdf.get("vocabulary_fit_split") != "train_only":
        raise ValueError("DeepDFA vocabulary must be fit on TRAIN only")
    config_validation.require_positive_int(
        absdf, "atomic_vocab_limit_per_feature", prefix="abstract_dataflow"
    )
    config_validation.require_positive_int(
        absdf, "category_vocab_limit_per_feature", prefix="abstract_dataflow"
    )
    if (
        absdf.get("no_definition_id") != 0
        or absdf.get("unknown_category_id") != 1
        or absdf.get("first_known_category_id") != 2
    ):
        raise ValueError("DeepDFA categorical reserved IDs must be 0/1/2")

    model = config_validation.require_mapping(config.get("model"), "model")
    for key in ("input_dim", "embedding_dim_per_feature", "ggnn_steps", "num_output_layers"):
        config_validation.require_positive_int(model, key, prefix="model")
    if model.get("implementation") != "torch_fixed_order_gated_graph_v1":
        raise ValueError("unsupported DeepDFA model implementation")
    if model.get("edge_types") != 1:
        raise ValueError("DeepDFA core currently supports one edge type")
    if model.get("pooling") != "global_attention":
        raise ValueError("DeepDFA core currently supports global_attention pooling")
    if model.get("hidden_activation") != "relu":
        raise ValueError("DeepDFA core currently supports ReLU hidden layers")
    if model.get("precision") != "fp32":
        raise ValueError("DeepDFA core currently supports fp32")
    if _require_bool(model, "concat_all_absdf", prefix="model") is not True:
        raise ValueError("DeepDFA requires concatenating all abstract-dataflow features")

    batching = config_validation.require_mapping(config.get("batching"), "batching")
    config_validation.require_positive_int(
        batching, "train_batch_size", prefix="batching"
    )
    config_validation.require_positive_int(
        batching, "eval_batch_size", prefix="batching"
    )
    if _require_bool(batching, "shuffle_train", prefix="batching") is not True:
        raise ValueError("DeepDFA epoch sampler requires shuffle_train=true")
    if _require_bool(batching, "drop_last", prefix="batching") is not False:
        raise ValueError("DeepDFA trainer supports drop_last=false only")

    sampling = config_validation.require_mapping(config.get("sampling"), "sampling")
    if sampling.get("kind") != "epoch_majority_undersample_v1":
        raise ValueError("unsupported DeepDFA sampling implementation")
    ratio = config_validation.require_positive_number(
        sampling,
        "negative_to_positive_ratio",
        prefix="sampling",
    )
    if float(ratio) != 1.0:
        raise ValueError("DeepDFA sampler currently implements a 1:1 negative ratio")
    if _require_bool(sampling, "keep_all_positives", prefix="sampling") is not True:
        raise ValueError("DeepDFA sampler requires keep_all_positives=true")
    if _require_bool(sampling, "replacement", prefix="sampling") is not False:
        raise ValueError("DeepDFA sampler requires replacement=false")

    optimizer = config_validation.require_mapping(config.get("optimizer"), "optimizer")
    if optimizer.get("name") != "adam":
        raise ValueError("DeepDFA core currently supports Adam")
    config_validation.require_positive_number(optimizer, "lr", prefix="optimizer")
    config_validation.require_nonnegative_number(
        optimizer, "weight_decay", prefix="optimizer"
    )
    config_validation.require_number_pair_in_unit_interval(
        optimizer.get("betas"),
        "optimizer.betas",
    )
    config_validation.require_positive_number(optimizer, "eps", prefix="optimizer")

    scheduler = config_validation.require_mapping(config.get("scheduler"), "scheduler")
    if scheduler.get("name") != "none":
        raise ValueError("DeepDFA core currently supports scheduler=none")

    training = config_validation.require_mapping(config.get("training"), "training")
    config_validation.require_positive_int(training, "max_epochs", prefix="training")
    if _require_bool(
        training, "deterministic_algorithms", prefix="training"
    ) is not True:
        raise ValueError("DeepDFA official path requires deterministic algorithms")

    validation = config_validation.require_mapping(
        config.get("validation"),
        "validation",
    )
    if (
        config_validation.require_positive_int(
            validation, "every_epochs", prefix="validation"
        )
        != 1
    ):
        raise ValueError("DeepDFA core currently validates every epoch")
    if validation.get("selection_metric") != "average_precision":
        raise ValueError("DeepDFA core selects by VALID average_precision")
    config_validation.require_nonnegative_number(
        validation,
        "comparison_epsilon",
        prefix="validation",
    )
    if validation.get("native_diagnostic_metric") != "bce_with_logits_loss":
        raise ValueError("unsupported DeepDFA native diagnostic metric")

    policy = config_validation.require_mapping(
        config.get("training_policy_contract"),
        "training_policy_contract",
    )
    if policy != baseline_inputs.POLICY_ARTIFACT:
        raise ValueError("DeepDFA v4 requires exact source_downstream_training_policy v1")

    environment = config_validation.require_mapping(
        config.get("environment"),
        "environment",
    )
    if environment.get("enforcement") != "capability_based":
        raise ValueError("environment.enforcement must be capability_based")
    reference = config_validation.require_mapping(
        environment.get("reference"),
        "environment.reference",
    )
    for key in ("training", "runtime_build", "metrics"):
        config_validation.require_mapping(
            reference.get(key),
            f"environment.reference.{key}",
        )


def prepare(
    *,
    config_path: Path,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    raw_merged_dir: Path,
    raw_shards_dir: Path,
    shard_count: int,
    output_root: Path,
    workers: int,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    return prepare_core.prepare_graph_caches(
        config_path=config_path,
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        valid_pairs_file=valid_pairs_file,
        raw_merged_dir=raw_merged_dir,
        raw_shards_dir=raw_shards_dir,
        shard_count=shard_count,
        output_root=output_root / "cache",
        workers=workers,
        config_validator=validate_config,
        baseline_source=Path(__file__),
        baseline_implementation=IMPLEMENTATION,
        source_role_manifest=source_role_manifest,
    )


def train_seed(
    *,
    config_path: Path,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    output_root: Path,
    seed: int,
    device: str,
    threads: int,
    max_epochs_override: int | None = None,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    return core.train_seed(
        config_path=config_path,
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        valid_pairs_file=valid_pairs_file,
        cache_root=output_root / "cache",
        output_dir=output_root / f"seed-{seed}",
        seed=seed,
        device=device,
        threads=threads,
        max_epochs_override=max_epochs_override,
        baseline_source=Path(__file__),
        baseline_implementation=IMPLEMENTATION,
        config_validator=validate_config,
        source_role_manifest=source_role_manifest,
    )


def export_test_scores(
    *,
    config_path: Path,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    test_pairs_file: Path,
    raw_merged_dir: Path,
    raw_shards_dir: Path,
    shard_count: int,
    output_root: Path,
    device: str,
    threads: int,
    score_only: bool = False,
    seed: int | None = None,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    return core.export_test_scores(
        config_path=config_path,
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        valid_pairs_file=valid_pairs_file,
        test_pairs_file=test_pairs_file,
        raw_merged_dir=raw_merged_dir,
        raw_shards_dir=raw_shards_dir,
        shard_count=shard_count,
        cache_root=output_root / "cache",
        output_root=output_root,
        device=device,
        threads=threads,
        baseline_source=Path(__file__),
        baseline_implementation=IMPLEMENTATION,
        config_validator=validate_config,
        score_only=score_only,
        seed=seed,
        source_role_manifest=source_role_manifest,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    prepare_p = sub.add_parser("prepare")
    prepare_p.add_argument("--config", type=Path, required=True)
    prepare_p.add_argument("--canonical-dir", type=Path, required=True)
    prepare_p.add_argument("--protocol-ids-file", type=Path, required=True)
    prepare_p.add_argument("--policy-dir", type=Path, required=True)
    prepare_p.add_argument("--source-role-manifest", type=Path)
    prepare_p.add_argument("--valid-pairs-file", type=Path)
    prepare_p.add_argument("--raw-merged-dir", type=Path, required=True)
    prepare_p.add_argument("--raw-shards-dir", type=Path, required=True)
    prepare_p.add_argument("--shard-count", type=int, default=128)
    prepare_p.add_argument("--workers", type=int, default=1)
    prepare_p.add_argument("--output-root", type=Path, required=True)

    train_p = sub.add_parser("run-seed")
    train_p.add_argument("--config", type=Path, required=True)
    train_p.add_argument("--canonical-dir", type=Path, required=True)
    train_p.add_argument("--protocol-ids-file", type=Path, required=True)
    train_p.add_argument("--policy-dir", type=Path, required=True)
    train_p.add_argument("--source-role-manifest", type=Path)
    train_p.add_argument("--valid-pairs-file", type=Path)
    train_p.add_argument("--output-root", type=Path, required=True)
    train_p.add_argument("--seed", type=int, required=True)
    train_p.add_argument("--device", choices=["cpu", "cuda"], default="cuda")
    train_p.add_argument("--threads", type=int, default=8)
    train_p.add_argument("--max-epochs-override", type=int)
    train_p.add_argument("--raw-merged-dir", type=Path, required=True)
    train_p.add_argument("--raw-shards-dir", type=Path, required=True)
    train_p.add_argument("--shard-count", type=int, default=128)

    # TEST graph features are derived from Joern without consulting TEST
    # labels. The cache has an explicit label_blind_test contract.
    test_p = sub.add_parser("score-test")
    test_p.add_argument("--config", type=Path, required=True)
    test_p.add_argument("--seed", type=int, required=True)
    test_p.add_argument("--canonical-dir", type=Path, required=True)
    test_p.add_argument("--protocol-ids-file", type=Path, required=True)
    test_p.add_argument("--policy-dir", type=Path, required=True)
    test_p.add_argument("--source-role-manifest", type=Path)
    test_p.add_argument("--valid-pairs-file", type=Path)

    test_p.add_argument("--raw-merged-dir", type=Path, required=True)
    test_p.add_argument("--raw-shards-dir", type=Path, required=True)
    test_p.add_argument("--shard-count", type=int, default=128)
    test_p.add_argument("--output-root", type=Path, required=True)
    test_p.add_argument("--device", choices=["cpu", "cuda"], default="cuda")
    test_p.add_argument("--threads", type=int, default=8)

    return parser


def main() -> None:
    from pipeline.timing_ledger import measure

    args = _build_parser().parse_args()
    if args.command == "prepare":
        result = prepare(
            config_path=args.config,
            canonical_dir=args.canonical_dir,
            protocol_ids_file=args.protocol_ids_file,
            policy_dir=args.policy_dir,
            source_role_manifest=args.source_role_manifest,
            valid_pairs_file=args.valid_pairs_file,
            raw_merged_dir=args.raw_merged_dir,
            raw_shards_dir=args.raw_shards_dir,
            shard_count=args.shard_count,
            output_root=args.output_root,
            workers=args.workers,
        )
    elif args.command == "run-seed":
        result = train_seed(
            config_path=args.config,
            canonical_dir=args.canonical_dir,
            protocol_ids_file=args.protocol_ids_file,
            policy_dir=args.policy_dir,
            source_role_manifest=args.source_role_manifest,
            valid_pairs_file=args.valid_pairs_file,
            output_root=args.output_root,
            seed=args.seed,
            device=args.device,
            threads=args.threads,
            max_epochs_override=args.max_epochs_override,
        )
        if not result.get("benchmark_only", False):
            result = measure('test_scoring', export_test_scores,
                config_path=args.config,
                canonical_dir=args.canonical_dir,
                protocol_ids_file=args.protocol_ids_file,
                policy_dir=args.policy_dir,
                source_role_manifest=args.source_role_manifest,
                valid_pairs_file=args.valid_pairs_file,
                test_pairs_file=Path("TEST_PAIR_LABELS_FORBIDDEN_IN_SCORE_EXPORT"),
                raw_merged_dir=args.raw_merged_dir,
                raw_shards_dir=args.raw_shards_dir,
                shard_count=args.shard_count,
                output_root=args.output_root,
                device=args.device,
                threads=args.threads,
                score_only=True,
                seed=int(args.seed),
            )
    elif args.command == "score-test":
        result = measure('test_scoring', export_test_scores,
            config_path=args.config,
            canonical_dir=args.canonical_dir,
            protocol_ids_file=args.protocol_ids_file,
            policy_dir=args.policy_dir,
            source_role_manifest=args.source_role_manifest,
            valid_pairs_file=args.valid_pairs_file,
            test_pairs_file=Path("TEST_PAIR_LABELS_FORBIDDEN_IN_SCORE_EXPORT"),
            raw_merged_dir=args.raw_merged_dir,
            raw_shards_dir=args.raw_shards_dir,
            shard_count=args.shard_count,
            output_root=args.output_root,
            device=args.device,
            threads=args.threads,
            score_only=True,
            seed=int(args.seed),
        )
    else:
        raise AssertionError(args.command)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
