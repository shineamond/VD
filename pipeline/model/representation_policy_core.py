"""Dataset-neutral Statement Graph representation policy."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file
from pipeline.model import representation_census_core as census_core
from pipeline.output_lock import acquire_output_lock

from pipeline.statement_extract.statement_model_code import MODEL_CODE_POLICY

KIND_IDS = {
    "parameter": 0,
    "declaration": 1,
    "for_init": 2,
    "predicate": 3,
    "switch": 4,
    "for_update": 5,
    "statement": 6,
    "return": 7,
}
CONTROL_IDS = {
    "<NONE>": 0,
    "DO": 1,
    "FOR": 2,
    "IF": 3,
    "SWITCH": 4,
    "WHILE": 5,
}
SEMANTIC_RELATION_IDS = {"CFG": 0, "CDG": 1, "DDG": 2}
MESSAGE_RELATION_IDS = {
    "CFG_FWD": 0,
    "CFG_REV": 1,
    "CDG_FWD": 2,
    "CDG_REV": 3,
    "DDG_FWD": 4,
    "DDG_REV": 5,
}
CFG_LABEL_IDS = {
    "NONE": 0,
    "TRUE": 1,
    "FALSE": 2,
    "FALLTHROUGH": 3,
    "SWITCH_CASE": 4,
}
TOKENIZER_REPO = "microsoft/unixcoder-base-nine"
TOKENIZER_REVISION = "5f0dc256eb0904af496d427451da5d7f90261676"
CONTENT_TOKENS = 254
SPECIAL_TOKENS = 2
SEQUENCE_TOKENS = 256
NODE_CAP = 576
SCOPE_DEPTH_CAP = 15
SCOPE_DEPTH_OVERFLOW_ID = 16
MODEL_POSITION_EMBEDDINGS = 1026
MODEL_MAX_USABLE_TOKENS = 1024


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def census_measurements(summary: dict[str, Any]) -> dict[str, Any]:
    """Read only the observations needed to make the representation policy.

    The completed upstream census owns histogram/quantile consistency and
    sample-level verification. Do not re-audit those calculations here.
    """
    if summary["model_code_policy"] != MODEL_CODE_POLICY:
        raise ValueError("model_code policy drift")
    if (
        summary["node_kind_contract"]["ordered_vocab"] != list(KIND_IDS)
        or summary["control_type_census"]["observed_values"] != list(CONTROL_IDS)
        or summary["cfg_label_contract"]["ordered_classes"] != list(CFG_LABEL_IDS)
    ):
        raise ValueError("representation category vocabulary mismatch")

    tokenizer = summary["tokenizer_census"]["identity"]
    if (
        tokenizer["repo_id"] != TOKENIZER_REPO
        or tokenizer["revision"] != TOKENIZER_REVISION
        or tokenizer["empty_with_special_token_count"] != SPECIAL_TOKENS
    ):
        raise ValueError("tokenizer identity mismatch")
    if tokenizer.get("model_max_position_embeddings") != MODEL_POSITION_EMBEDDINGS:
        raise ValueError("unexpected UniXcoder max_position_embeddings")

    nodes = summary["scope"]["nodes"]
    if not isinstance(nodes, int) or nodes <= 0:
        raise ValueError("invalid node census")
    lengths = summary["tokenizer_census"]["content_token_lengths"]["histogram"]
    truncated = sum(
        count for length, count in lengths.items() if int(length) > CONTENT_TOKENS
    )
    depth_histogram = summary["scope_depth_census"]["histogram"]
    depth_overflow = sum(
        count
        for depth, count in depth_histogram.items()
        if int(depth) > SCOPE_DEPTH_CAP
    )
    return {
        "nodes_over_cap": truncated,
        "fraction_nodes_over_cap": truncated / nodes,
        "depth_overflow_nodes": depth_overflow,
    }


def shared_policy_fields(
    summary: dict[str, Any],
    *,
    selection_policy_name: str,
    selection_basis: str,
    measured: dict[str, Any],
) -> dict[str, Any]:
    return {
        "text": {
            "model_code_policy": summary["model_code_policy"],
            "tokenizer": summary["tokenizer_census"]["identity"],
            "max_content_tokens_per_node": CONTENT_TOKENS,
            "special_token_overhead": SPECIAL_TOKENS,
            "max_sequence_tokens": SEQUENCE_TOKENS,
            "selected_sequence_cap_policy": {
                "name": selection_policy_name,
                "sequence_tokens": SEQUENCE_TOKENS,
                "content_tokens": CONTENT_TOKENS,
                "selection_basis": selection_basis,
                "labels_used": False,
                "official_split_used": False,
                "downstream_accuracy_used": False,
                "human_frozen_after_label_blind_census_review": True,
            },
            "position_contract": {
                "architecture": "roberta_absolute_positions",
                "max_position_embeddings": MODEL_POSITION_EMBEDDINGS,
                "padding_idx": 1,
                "first_nonpadding_position_id": 2,
                "max_usable_sequence_tokens": MODEL_MAX_USABLE_TOKENS,
                "derivation": "max_position_embeddings-padding_idx-1",
                "runtime_boundary_audit": "sequence_1024_passes_sequence_1025_fails",
            },
            "truncation": "right_keep_prefix_tokens_0_to_T_minus_1",
            "padding": "none_in_canonical_packed_representation",
            "normalization_after_model_code": "none",
            "pooling": "masked_mean_over_content_token_hidden_states",
            "zero_content_token_fallback": "frozen_bos_hidden_state",
            "nodes_over_content_cap": measured["nodes_over_cap"],
            "fraction_nodes_over_content_cap": measured["fraction_nodes_over_cap"],
        },
        "node_categoricals": {
            "kind_ids": KIND_IDS,
            "control_type_ids": CONTROL_IDS,
            "control_none_embedding": "fixed_zero_not_trainable",
            "scope_depth": {
                "raw_storage": "uint16",
                "cap": SCOPE_DEPTH_CAP,
                "overflow_id": SCOPE_DEPTH_OVERFLOW_ID,
                "model_id_rule": "raw_if_0_to_15_else_OVERFLOW",
                "observed_overflow_nodes_in_preclean_pool": measured[
                    "depth_overflow_nodes"
                ],
            },
        },
        "edges": {
            "semantic_relation_ids": SEMANTIC_RELATION_IDS,
            "message_relation_ids": MESSAGE_RELATION_IDS,
            "cfg_label_ids": CFG_LABEL_IDS,
            "synthetic_reverse_edges": "message_passing_only",
            "semantic_mask_unit": "(relation,src,dst)",
            "masked_pair_removes_forward_and_synthetic_reverse_messages": True,
            "ddg_symbols_neural_feature": False,
        },
        "integrity": {
            "node_id_rule": "stored_graph_node_id_equals_canonical_node_index",
            "unexpected_closed_world_category": "hard_fail",
            "sample_drop_allowed": False,
            "graph_truncation_allowed": False,
        },
    }



def build_census_policy_fields(
    summary: dict[str, Any], inputs: dict[str, Any],
) -> dict[str, Any]:
    """Stable census statistics shared by the preclean policy producers."""
    lengths = summary["tokenizer_census"]["content_token_lengths"]
    return {
        "summary_sha256": inputs["census_summary_sha256"],
        "sample_census_sha256": inputs["census_sample_rows_sha256"],
        "token_length_nearest_rank": lengths["nearest_rank"],
        "token_length_max": lengths["max"],
        "scope_depth_histogram": summary["scope_depth_census"]["histogram"],
        "control_type_counts": summary["control_type_census"]["counts"],
        "cfg_label_counts": summary["cfg_label_contract"]["counts"],
    }


def build_resource_policy_fields(
    resource: dict[str, Any],
    inputs: dict[str, Any],
    *,
    artifact: dict[str, Any],
    nearest_rank_p99_9_nodes_before_cap: int | None = None,
) -> dict[str, Any]:
    """Preserve model-facing field order and dataset-specific optional metrics."""
    fields = {
        "artifact": artifact,
        "summary_sha256": inputs["resource_summary_sha256"],
        "capped_ids_sha256": inputs["resource_capped_ids_sha256"],
        "selected_common_node_cap": resource["selected_common_node_cap"],
    }
    if nearest_rank_p99_9_nodes_before_cap is not None:
        fields["nearest_rank_p99_9_nodes_before_cap"] = (
            nearest_rank_p99_9_nodes_before_cap
        )
    fields["cap_selection_policy"] = resource["cap_selection_policy"]
    fields["gpu_boundary_contract"] = resource["gpu_boundary_contract"]
    return fields


def validated_census_summary(
    census_dir: Path, expected_artifact: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate the completed v3 census, then expose semantic input hashes."""
    census_core.verify_completed_census(census_dir, expected_artifact)
    path = census_dir / "summary.json"
    summary = json.loads(path.read_text(encoding="utf-8"))
    return summary, {
        "summary_sha256": sha256_file(path),
        "sample_rows_sha256": summary["outputs"]["sample_census.jsonl"]["sha256"],
    }


def validated_resource_policy(
    resource_dir: Path,
    *,
    expected_artifact: dict[str, Any],
    expected_samples: int,
    expected_preclean_ids_sha256: str,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Bind a completed frozen resource cap to the exact census universe.

    The upstream resource producer owns cap selection and its audits; here we
    verify its frozen files, completion, semantic cap, and exact capped IDs.
    Execution-only completion checksums stay separate from semantic inputs.
    """
    from pipeline.dedup.common_resource_policy_core import OUTPUT_FILES

    summary_path = resource_dir / "summary.json"
    provenance_path = resource_dir / "provenance.json"
    complete_path = resource_dir / "_COMPLETE.json"
    for path in (summary_path, provenance_path, complete_path):
        if not path.is_file():
            raise FileNotFoundError(f"incomplete frozen resource policy: {path}")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    sources = provenance.get("producer_sources")
    outputs = summary.get("outputs")
    if (
        summary.get("artifact") != expected_artifact
        or summary.get("schema_version") != 2
        or provenance.get("artifact") != expected_artifact
        or provenance.get("schema_version") != 1
        or provenance.get("inputs") != summary.get("input_core")
        or not isinstance(summary.get("input_core"), dict)
        or not isinstance(sources, dict)
        or not sources
        or any(
            not isinstance(value, str)
            or len(value) != 64
            or any(ch not in "0123456789abcdef" for ch in value)
            for value in sources.values()
        )
        or complete.get("artifact") != expected_artifact
        or complete.get("summary_sha256") != sha256_file(summary_path)
        or complete.get("provenance_sha256") != sha256_file(provenance_path)
        or not isinstance(outputs, dict)
        or set(outputs) != set(OUTPUT_FILES)
    ):
        raise ValueError("frozen resource policy completion/contract mismatch")
    for name in OUTPUT_FILES:
        record = outputs[name]
        if not isinstance(record, dict):
            raise ValueError("frozen resource policy output manifest mismatch")
        path = resource_dir / name
        if (
            not path.is_file()
            or record.get("sha256") != sha256_file(path)
            or complete.get("outputs", {}).get(name) != record["sha256"]
        ):
            raise ValueError(f"frozen resource policy output checksum mismatch: {name}")
    capped_ids_sha = outputs["capped_sample_ids.ids"]["sha256"]
    if (
        summary.get("selected_common_node_cap") != NODE_CAP
        or complete.get("selected_common_node_cap") != NODE_CAP
        or summary.get("capped_samples") != expected_samples
        or complete.get("capped_samples") != expected_samples
        or outputs["capped_sample_ids.ids"].get("rows") != expected_samples
        or capped_ids_sha != expected_preclean_ids_sha256
    ):
        raise ValueError("frozen resource policy node cap / preclean universe mismatch")
    return summary, {
        "summary_sha256": sha256_file(summary_path),
        "capped_ids_sha256": capped_ids_sha,
        "complete_sha256": sha256_file(complete_path),
    }


def verify_frozen_policy(output_dir: Path, artifact: dict[str, Any]) -> None:
    """Shared fail-closed integrity and frozen model-facing policy contract."""
    policy_path = output_dir / "policy.json"
    provenance_path = output_dir / "provenance.json"
    complete_path = output_dir / "_COMPLETE.json"
    for path in (policy_path, provenance_path, complete_path):
        if not path.is_file():
            raise FileNotFoundError(f"incomplete representation policy: {path}")
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    sources = provenance.get("producer_sources")
    completed_upstream = provenance.get("completed_upstream_sha256")
    if (
        policy.get("artifact") != artifact
        or provenance.get("artifact") != artifact
        or complete.get("artifact") != artifact
        or policy.get("schema_version") != 1
        or complete.get("schema_version") != 1
        or not isinstance(policy.get("inputs"), dict)
        or policy["inputs"] != provenance.get("inputs")
        or not isinstance(completed_upstream, dict)
        or not completed_upstream
        or not isinstance(sources, dict)
        or not sources
        or any(
            not isinstance(value, str)
            or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)
            for value in (*sources.values(), *completed_upstream.values())
        )
        or complete.get("policy_sha256") != sha256_file(policy_path)
        or complete.get("provenance_sha256") != sha256_file(provenance_path)
    ):
        raise ValueError("representation policy completion/contract/provenance mismatch")
    if (
        policy.get("scope", {}).get("common_node_cap") != NODE_CAP
        or policy.get("text", {}).get("max_content_tokens_per_node") != CONTENT_TOKENS
        or policy.get("text", {}).get("special_token_overhead") != SPECIAL_TOKENS
        or policy.get("text", {}).get("max_sequence_tokens") != SEQUENCE_TOKENS
        or policy.get("text", {}).get("model_code_policy") != MODEL_CODE_POLICY
        or policy.get("text", {}).get("tokenizer", {}).get("repo_id") != TOKENIZER_REPO
        or policy.get("text", {}).get("tokenizer", {}).get("revision")
        != TOKENIZER_REVISION
        or policy.get("node_categoricals", {}).get("kind_ids") != KIND_IDS
        or policy.get("node_categoricals", {}).get("control_type_ids") != CONTROL_IDS
        or policy.get("edges", {}).get("semantic_relation_ids") != SEMANTIC_RELATION_IDS
        or policy.get("edges", {}).get("message_relation_ids") != MESSAGE_RELATION_IDS
        or policy.get("edges", {}).get("cfg_label_ids") != CFG_LABEL_IDS
        or policy.get("integrity", {}).get("graph_truncation_allowed") is not False
        or policy.get("integrity", {}).get("sample_drop_allowed") is not False
    ):
        raise ValueError("representation policy scientific contract mismatch")


# AutoTokenizer can load tokenizer.json when present. The frozen census
# records every nonhidden file in its snapshot, not just these five inputs.
TOKENIZER_FILES = (
    "config.json",
    "merges.txt",
    "special_tokens_map.json",
    "tokenizer_config.json",
    "vocab.json",
)


def validate_tokenizer_snapshot(
    tokenizer_dir: Path, policy: dict[str, Any]
) -> None:
    """Require the exact, checksum-pinned census tokenizer snapshot.

    Hidden metadata files are excluded, exactly as in census._tokenizer_identity.
    README and model weights remain pinned when recorded by the frozen census.
    No new tokenizer.json may silently override the saved BPE vocabulary.
    """
    tokenizer = policy["text"]["tokenizer"]
    expected = tokenizer.get("files")
    if (
        tokenizer.get("repo_id") != TOKENIZER_REPO
        or tokenizer.get("revision") != TOKENIZER_REVISION
        or not isinstance(expected, dict)
        or not set(TOKENIZER_FILES) <= set(expected)
    ):
        raise ValueError("frozen tokenizer identity/file manifest mismatch")
    actual = {
        path.name
        for path in tokenizer_dir.iterdir()
        if not path.name.startswith(".")
    }
    if actual != set(expected):
        raise ValueError(
            "tokenizer file-set mismatch: "
            f"expected={sorted(expected)} actual={sorted(actual)}"
        )
    for name, info in expected.items():
        path = tokenizer_dir / name
        if (
            not isinstance(info, dict)
            or not isinstance(info.get("bytes"), int)
            or not isinstance(info.get("sha256"), str)
            or not path.is_file()
            or path.stat().st_size != info["bytes"]
            or sha256_file(path) != info["sha256"]
        ):
            raise ValueError(f"tokenizer file changed: {name}")


def freeze_policy_atomically(
    *,
    output_dir: Path,
    artifact: dict[str, Any],
    policy: dict[str, Any],
    provenance: dict[str, Any],
) -> None:
    """Stage, verify, and publish an immutable representation policy."""
    if output_dir.exists():
        raise FileExistsError(output_dir)
    with acquire_output_lock(output_dir):
        if output_dir.exists():
            raise FileExistsError(output_dir)
        output_dir.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(
            tempfile.mkdtemp(dir=output_dir.parent, prefix=f".{output_dir.name}.tmp-")
        )
        try:
            atomic_write_bytes(staging / "policy.json", pretty_json_bytes(policy))
            atomic_write_bytes(
                staging / "provenance.json", pretty_json_bytes(provenance)
            )
            atomic_write_bytes(
                staging / "_COMPLETE.json",
                pretty_json_bytes(
                    {
                        "schema_version": 1,
                        "artifact": artifact,
                        "policy_sha256": sha256_file(staging / "policy.json"),
                        "provenance_sha256": sha256_file(staging / "provenance.json"),
                    }
                ),
            )
            verify_frozen_policy(staging, artifact)
            os.rename(staging, output_dir)
        finally:
            if staging.exists():
                shutil.rmtree(staging)
