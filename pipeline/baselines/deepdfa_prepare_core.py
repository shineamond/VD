from __future__ import annotations

import json
from pathlib import Path
import sys
import time
from typing import Any

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline import config_validation, experiment_identity, provenance
from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file
from pipeline.baselines import deepdfa_graph
from pipeline.baselines import graph_source_inputs as graph_inputs
from pipeline.baselines import protocol_inputs as baseline_inputs
from pipeline.baselines import supervised_protocol_view
from pipeline.baselines.deepdfa_graph import (
    build_encoded_cache,
    build_vocabularies,
    load_encoded_cache,
    write_vocab_artifact,
)


IMPLEMENTATION = {"name": "deepdfa_prepare_core", "version": 1}
PREP_ARTIFACT = {"name": "deepdfa_train_valid_test_cache", "version": 3}
RAW_ARTIFACT = {"name": "git_authoritative_joern_raw_merged", "version": 1}


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TypeError(f"{path}: expected JSON object")
    return value


def _verify_raw_merged(raw_merged_dir: Path) -> dict[str, Any]:
    rows_path = raw_merged_dir / "sample_results.jsonl"
    summary_path = raw_merged_dir / "summary.json"
    complete_path = raw_merged_dir / "_COMPLETE.json"
    summary = _load_json(summary_path)
    complete = _load_json(complete_path)
    if summary.get("artifact") != RAW_ARTIFACT or complete.get("artifact") != RAW_ARTIFACT:
        raise ValueError("raw Joern merged artifact identity mismatch")
    rows_sha = sha256_file(rows_path)
    summary_sha = sha256_file(summary_path)
    if complete.get("rows_sha256") != rows_sha:
        raise ValueError("raw Joern merged rows checksum mismatch")
    if complete.get("summary_sha256") != summary_sha:
        raise ValueError("raw Joern merged summary checksum mismatch")
    return {
        "rows_sha256": rows_sha,
        "summary_sha256": summary_sha,
        "complete_sha256": sha256_file(complete_path),
        "samples": int(complete["samples"]),
    }



def _graph_source_contract(
    *,
    config: dict[str, Any],
    raw_merged_dir: Path,
    source_binding: dict[str, Any] | None = None,
) -> dict[str, Any]:
    raw = _verify_raw_merged(raw_merged_dir)
    graph_config = {
        "graph_input": config["graph_input"],
        "abstract_dataflow": config["abstract_dataflow"],
    }
    receipt = {
        "artifact": RAW_ARTIFACT,
        "graph_config_sha256": experiment_identity.sha256_json(graph_config),
        "raw_rows_sha256": raw["rows_sha256"],
        "raw_summary_sha256": raw["summary_sha256"],
        "raw_complete_sha256": raw["complete_sha256"],
    }
    if source_binding is not None:
        receipt["source_binding"] = source_binding
    return receipt


def _execution_provenance(
    *,
    config_path: Path,
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    sources = provenance.merge_source_closure(
        prepare_core=provenance.source_identity_for_path(
            Path(__file__),
            IMPLEMENTATION["name"],
            version=IMPLEMENTATION["version"],
        ),
        graph_extractor=provenance.source_identity_for_path(
            Path(deepdfa_graph.__file__),
            "deepdfa_graph",
            version=deepdfa_graph.IMPLEMENTATION["version"],
        ),
        graph_source_adapter=provenance.source_identity_for_path(
            Path(graph_inputs.__file__), "graph_source_inputs",
        ),
        supervised_protocol_view=provenance.source_identity_for_path(
            Path(supervised_protocol_view.__file__),
            "supervised_protocol_view",
        ),
        baseline_protocol_inputs=provenance.source_identity_for_path(
            Path(baseline_inputs.__file__),
            "baseline_protocol_inputs",
        ),
        experiment_identity=provenance.source_identity_for_path(
            Path(experiment_identity.__file__),
            "experiment_identity",
        ),
        provenance=provenance.source_identity_for_path(
            Path(provenance.__file__),
            "provenance",
        ),
        config_validation=provenance.source_identity_for_path(
            Path(config_validation.__file__),
            "config_validation",
        ),
    )
    if baseline_source is not None:
        if not isinstance(baseline_implementation, dict):
            raise ValueError("baseline implementation metadata is required")
        sources = provenance.merge_source_closure(
            sources,
            deepdfa_baseline=provenance.source_identity_for_path(
                baseline_source.resolve(),
                str(baseline_implementation["name"]),
                version=int(baseline_implementation["version"]),
            ),
        )
    return {
        "config_file_sha256": sha256_file(config_path),
        "implementation_sources": sources,
    }


def load_verified_test_cache(
    *,
    cache_root: Path,
    test_ids: list[str],
    source_identity: dict[str, Any],
    vocabulary: dict[str, Any],
) -> dict[str, Any]:
    """Validate a label-blind TEST graph cache, including placeholder labels."""
    cache_dir = cache_root / "test"
    cache = load_encoded_cache(cache_dir)
    manifest = cache["manifest"]
    if manifest.get("split") != "test" or manifest.get("label_blind_test") is not True:
        raise ValueError("TEST cache must be explicitly label-blind")
    if cache["sample_ids"] != test_ids or manifest.get("sample_count") != len(test_ids):
        raise ValueError("TEST graph cache ID/order/coverage mismatch")
    if manifest.get("source_identity") != source_identity:
        raise ValueError("TEST graph cache source contract mismatch")
    if manifest.get("vocab_sha256") != deepdfa_graph._json_hash(vocabulary):
        raise ValueError("TEST graph cache TRAIN vocabulary mismatch")
    # The labels.npy field is a zero placeholder imposed by the cache wire
    # format, not TEST supervision. Reject nonzero values before scoring.
    if len(cache["labels"]) != len(test_ids) or any(int(v) != 0 for v in cache["labels"]):
        raise ValueError("TEST cache carries non-placeholder labels")
    return cache


def prepare_graph_caches(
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
    config_validator: Any | None = None,
    baseline_source: Path | None = None,
    baseline_implementation: dict[str, Any] | None = None,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    config = _load_json(config_path)
    if config_validator is not None:
        config_validator(config)

    if output_root.exists():
        raise FileExistsError(
            f"DeepDFA prepare requires a fresh cache root: {output_root}"
        )

    context = baseline_inputs.load_training_validation_context(
        training_policy_contract=config["training_policy_contract"],
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        valid_pairs_file=valid_pairs_file,
        source_role_manifest=source_role_manifest,
    )
    authority = graph_inputs.authorize(
        config=config, policy=context["policy"],
        protocol_ids_file=protocol_ids_file, policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
    )
    train_rows = context["train_rows"]
    valid_rows = context["valid_rows"]

    source_contract = _graph_source_contract(
        config=config,
        raw_merged_dir=raw_merged_dir,
        source_binding=authority.native_binding,
    )
    graph_inputs.require_deepdfa_native_raw(
        authority=authority,
        native_complete=_load_json(raw_merged_dir / "_COMPLETE.json"),
        artifact=RAW_ARTIFACT,
    )

    all_ids = {str(row["id"]) for row in train_rows + valid_rows}
    locators = graph_inputs.load_authorized_raw_locators(
        authority=authority,
        merged_rows_path=raw_merged_dir / "sample_results.jsonl",
        wanted_ids=all_ids,
        splits=("train", "valid"),
        approved_labels={
            str(row["id"]): int(row["label"])
            for row in train_rows + valid_rows
        },
    )

    vocab_dir = output_root / "vocab"
    started = time.perf_counter()
    vocabulary = build_vocabularies(
        train_locators=[locators[str(row["id"])] for row in train_rows],
        raw_shards_dir=raw_shards_dir,
        shard_count=shard_count,
        atomic_limit=int(
            config["abstract_dataflow"]["atomic_vocab_limit_per_feature"]
        ),
        category_limit=int(
            config["abstract_dataflow"]["category_vocab_limit_per_feature"]
        ),
        workers=workers,
    )
    vocabulary = write_vocab_artifact(
        output_dir=vocab_dir,
        vocabulary=vocabulary,
        source_identity=source_contract,
    )
    print(
        f"DeepDFA vocab rows={len(train_rows)} "
        f"seconds={time.perf_counter()-started:.2f}",
        flush=True,
    )

    manifests: dict[str, dict[str, Any]] = {}
    for split, rows in (("train", train_rows), ("valid", valid_rows)):
        started = time.perf_counter()
        ids = [str(row["id"]) for row in rows]
        manifests[split] = build_encoded_cache(
            split=split,
            locators=[locators[sid] for sid in ids],
            expected_ids=ids,
            expected_labels={str(row["id"]): int(row["label"]) for row in rows},
            raw_shards_dir=raw_shards_dir,
            shard_count=shard_count,
            vocabulary=vocabulary,
            output_dir=output_root / split,
            source_identity=source_contract,
            verify_checksums=False,
            workers=workers,
        )
        print(
            f"DeepDFA cache split={split} rows={len(rows)} "
            f"nodes={manifests[split]['node_count']} "
            f"edges={manifests[split]['edge_count']} "
            f"seconds={time.perf_counter()-started:.2f}",
            flush=True,
        )

    # TEST is a feature-only preprocessing input, not validation/evaluation.
    # The scoring context returns ordered IDs and placeholder labels only;
    # neither TEST truth nor TEST pair annotations are opened.
    test_context = baseline_inputs.load_test_scoring_context(
        canonical_dir=canonical_dir,
        protocol_ids_file=protocol_ids_file,
        policy_dir=policy_dir,
        source_role_manifest=source_role_manifest,
    )
    test_ids = test_context["test_ids"]
    if set(test_ids) != authority.split_ids["test"]:
        raise ValueError("TEST cache role membership mismatch")
    test_started = time.perf_counter()
    test_locators = graph_inputs.load_authorized_raw_locators(
        authority=authority,
        merged_rows_path=raw_merged_dir / "sample_results.jsonl",
        wanted_ids=set(test_ids),
        splits=("test",),
        label_blind=True,
        approved_labels=None,
    )
    test_manifest = build_encoded_cache(
        split="test",
        locators=[test_locators[sid] for sid in test_ids],
        expected_ids=test_ids,
        expected_labels={sid: 0 for sid in test_ids},
        raw_shards_dir=raw_shards_dir,
        shard_count=shard_count,
        vocabulary=vocabulary,
        output_dir=output_root / "test",
        source_identity=source_contract,
        verify_checksums=False,
        workers=workers,
        label_blind=True,
    )
    print(
        f"DeepDFA cache split=test rows={len(test_ids)} "
        f"nodes={test_manifest['node_count']} "
        f"edges={test_manifest['edge_count']} "
        f"seconds={time.perf_counter()-test_started:.2f}",
        flush=True,
    )

    completion = {
        "schema_version": 1,
        "artifact": PREP_ARTIFACT,
        "baseline_id": config["baseline_id"],
        "scientific_config_sha256": experiment_identity.sha256_json(
            experiment_identity.scientific_config_payload(config)
        ),
        "canonical_inputs": context["scientific_input_identity"],
        "graph_source_contract": source_contract,
        "vocab_sha256": sha256_file(vocab_dir / "vocab.json"),
        "train_cache_identity_sha256": manifests["train"]["identity_sha256"],
        "valid_cache_identity_sha256": manifests["valid"]["identity_sha256"],
        "test_cache_identity_sha256": test_manifest["identity_sha256"],
        "test_cache_sample_count": len(test_ids),
        "test_graph_cache_prepared": True,
        "test_labels_opened": False,
        "execution_provenance": _execution_provenance(
            config_path=config_path,
            baseline_source=baseline_source,
            baseline_implementation=baseline_implementation,
        ),
        "test_opened": False,
    }
    atomic_write_bytes(
        output_root / "_COMPLETE.json", pretty_json_bytes(completion)
    )
    return completion
