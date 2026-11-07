"""Dataset-neutral authority boundary shared by all baseline model cores.

PrimeVul and DiverseVul are dataset/protocol adapters, not modeling choices.
One physically completed source-role manifest authorizes PV official and DV
Family/Project memberships and TRAIN/VALID labels. Raw TEST scoring must remain label-blind; the scorer never
imports TEST pair labels. Graph producers must separately certify that their
native cache belongs to the authorized source before consuming it.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from pipeline.artifact_io import sha256_file
from pipeline.evaluation.artifacts import (
    load_expected_ids, load_labels_jsonl, load_pairs_jsonl,
)
from pipeline.model.source_role_membership import (
    SourceRoleView, verify_source_role_artifact,
)
from pipeline.baselines.supervised_protocol_view import (
    DIVERSEVUL_PROTOCOLS,
    PRIMEVUL_PROTOCOL,
    canonical_input_path as physical_canonical_path,
    load_supervised_protocol_view,
)
from pipeline.model.freeze_source_training_policy import (
    ARTIFACT as POLICY_ARTIFACT,
    verify as verify_training_policy_artifact,
)


def canonical_rows_sha256(rows: list[dict[str, Any]]) -> str:
    """Stable scientific identity of authorized id/label/code rows."""
    digest = hashlib.sha256()
    for row in rows:
        payload = json.dumps(
            {
                "id": str(row["id"]),
                "label": int(row["label"]),
                "code": str(row["code"]),
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        digest.update(payload)
        digest.update(b"\n")
    return digest.hexdigest()


def train_valid_input_identity(
    *, train_rows: list[dict[str, Any]], valid_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "train": {
            "row_count": len(train_rows),
            "rows_sha256": canonical_rows_sha256(train_rows),
        },
        "valid": {
            "row_count": len(valid_rows),
            "rows_sha256": canonical_rows_sha256(valid_rows),
        },
    }


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TypeError(f"{path}: expected JSON object")
    return value


def load_verified_policy(
    *, policy_dir: Path, protocol_ids_file: Path,
) -> tuple[dict[str, Any], list[str], Path]:
    # The producer owns the authoritative, whole-artifact v1 verifier:
    # complete output set, all physical checksums and forbidden TEST labels.
    verify_training_policy_artifact(policy_dir)
    policy_path = policy_dir / "policy.json"
    policy = _load_json(policy_path)
    pool_hash = sha256_file(protocol_ids_file)
    if policy.get("protocol", {}).get("ids_sha256") != pool_hash:
        raise ValueError("protocol ID hash differs from frozen policy")
    return policy, load_expected_ids(protocol_ids_file), policy_path


def verified_supervised_authority(
    *, protocol: str, source_role_manifest: Path | None,
    policy: Mapping[str, Any] | None = None,
) -> tuple[str, SourceRoleView]:
    if protocol == PRIMEVUL_PROTOCOL:
        dataset = "primevul"
    elif protocol in DIVERSEVUL_PROTOCOLS:
        dataset = "diversevul"
    else:
        raise ValueError(f"unsupported baseline protocol: {protocol}")
    if source_role_manifest is None:
        raise ValueError("supervised source-role manifest required")
    role = verify_source_role_artifact(source_role_manifest)
    if (
        role.dataset != dataset
        or role.role != "supervised_target"
        or role.protocol_id != protocol
    ):
        raise ValueError("supervised source-role authority mismatch")
    if policy is not None:
        record = policy.get("protocol")
        if (
            policy.get("artifact") != POLICY_ARTIFACT
            or not isinstance(record, Mapping)
            or record.get("name") != protocol
            or record.get("dataset") != dataset
            or record.get("source_role_identity_sha256")
            != role.identity_sha256
        ):
            raise ValueError("supervised source-role / training policy mismatch")
    return dataset, role


def verified_protocol(
    config: Mapping[str, Any], policy: Mapping[str, Any],
) -> str:
    """Require an explicit approved protocol and the current policy contract."""
    record = policy.get("protocol")
    if (
        not isinstance(record, Mapping)
        or policy.get("artifact") != POLICY_ARTIFACT
        or config.get("training_policy_contract") != POLICY_ARTIFACT
    ):
        raise ValueError("shared training policy contract required")
    configured = config.get("protocol")
    if (
        not isinstance(configured, str)
        or configured != record.get("name")
        or configured not in {PRIMEVUL_PROTOCOL} | DIVERSEVUL_PROTOCOLS
    ):
        raise ValueError("baseline recipe/policy explicit protocol mismatch")
    return configured


def dataset_for_protocol(
    protocol: str,
    *,
    source_role_manifest: Path | None = None,
    policy: Mapping[str, Any] | None = None,
) -> str:
    """Resolve dataset only from a physically verified supervised role."""
    dataset, _ = verified_supervised_authority(
        protocol=protocol,
        source_role_manifest=source_role_manifest,
        policy=policy,
    )
    return dataset


def canonical_input_path(
    *, canonical_dir: Path, split: str, protocol: str,
    source_role_manifest: Path | None = None,
) -> Path:
    dataset = dataset_for_protocol(
        protocol, source_role_manifest=source_role_manifest,
    )
    return physical_canonical_path(
        canonical_root=canonical_dir, dataset=dataset, split=split,
    )


def load_training_validation_context(
    *,
    training_policy_contract: Mapping[str, Any],
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    valid_pairs_file: Path | None,
    source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    """Validate shared policy, role and TRAIN/VALID effective model inputs."""
    if source_role_manifest is None:
        raise ValueError("supervised source-role manifest required")
    if dict(training_policy_contract) != POLICY_ARTIFACT:
        raise ValueError("downstream training policy artifact mismatch")
    policy, protocol_ids, policy_path = load_verified_policy(
        policy_dir=policy_dir, protocol_ids_file=protocol_ids_file,
    )
    record = policy.get("protocol", {})
    dataset, role = verified_supervised_authority(
        protocol=record.get("name"),
        source_role_manifest=source_role_manifest,
        policy=policy,
    )
    if set(protocol_ids) != set().union(*role.ids.values()):
        raise ValueError("supervised source-role / training policy mismatch")

    views = load_supervised_protocol_view(
        canonical_root=canonical_dir, source_role=role,
        splits=("train", "valid"),
    )
    train_rows = views["train"]["rows"]
    valid_rows = views["valid"]["rows"]
    balance = policy["class_balance"]
    n_pos = sum(int(row["label"]) for row in train_rows)
    n_neg = len(train_rows) - n_pos
    if (
        len(train_rows) != int(balance["expected_train_samples"])
        or n_pos != int(balance["expected_n_pos"])
        or n_neg != int(balance["expected_n_neg"])
    ):
        raise ValueError("TRAIN class census differs from frozen policy")

    valid_ids_file = policy_dir / "valid.ids"
    valid_labels_file = policy_dir / "valid.labels.jsonl"
    valid_ids = load_expected_ids(valid_ids_file)
    valid_labels = load_labels_jsonl(valid_labels_file)
    valid_by_id = {str(row["id"]): int(row["label"]) for row in valid_rows}
    if (
        set(valid_ids) != set(valid_by_id)
        or set(valid_labels) != set(valid_by_id)
    ):
        raise ValueError("VALID policy coverage mismatch")
    if any(
        valid_labels[sid] != valid_by_id[sid] for sid in valid_ids
    ):
        raise ValueError("VALID policy labels differ from canonical labels")
    if valid_pairs_file is not None:
        pairs = load_pairs_jsonl(valid_pairs_file)
        valid_set = set(valid_ids)
        if any(
            pair["vulnerable_id"] not in valid_set
            or pair["patched_id"] not in valid_set
            for pair in pairs
        ):
            raise ValueError("VALID pair coverage mismatch")

    return {
        "policy": policy,
        "policy_path": policy_path,
        "protocol_ids": protocol_ids,
        "train_rows": train_rows,
        "valid_rows": valid_rows,
        "valid_ids_file": valid_ids_file,
        "valid_labels_file": valid_labels_file,
        "valid_pairs_file": valid_pairs_file,
        "n_pos": n_pos,
        "n_neg": n_neg,
        "scientific_input_identity": train_valid_input_identity(
            train_rows=train_rows, valid_rows=valid_rows,
        ),
        "dataset": dataset,
        "protocol": role.protocol_id,
    }


def load_test_scoring_context(
    *, canonical_dir: Path, protocol_ids_file: Path,
    policy_dir: Path, source_role_manifest: Path | None = None,
) -> dict[str, Any]:
    """TEST ID/code projection only; no TEST labels or test pairs are opened."""
    if source_role_manifest is None:
        raise ValueError("supervised source-role manifest required")
    policy, pool_ids, _ = load_verified_policy(
        policy_dir=policy_dir, protocol_ids_file=protocol_ids_file,
    )
    record = policy.get("protocol", {})
    dataset, role = verified_supervised_authority(
        protocol=record.get("name"),
        source_role_manifest=source_role_manifest,
        policy=policy,
    )
    if set(pool_ids) != set().union(*role.ids.values()):
        raise ValueError("supervised TEST role authorization mismatch")
    ids_file = policy_dir / "test.ids"
    test_ids = load_expected_ids(ids_file)
    if set(test_ids) != role.require_ids("test"):
        raise ValueError("supervised TEST role authorization mismatch")
    view = load_supervised_protocol_view(
        canonical_root=canonical_dir, source_role=role, splits=("test",),
    )["test"]
    return {
        # This placeholder is expected by existing tokenization interfaces.
        # It is never read from TEST and must not be used as a metric label.
        "test_rows": [{**row, "label": 0} for row in view["rows"]],
        "test_ids": sorted(test_ids),
        "test_ids_file": ids_file,
        "dataset": dataset,
        "protocol": role.protocol_id,
    }


def load_test_context(
    *,
    canonical_dir: Path,
    protocol_ids_file: Path,
    policy_dir: Path,
    test_pairs_file: Path,
) -> dict[str, Any]:
    """Fail closed: model-facing APIs cannot load labeled TEST inputs.

    Historical callers must export scores first and use the authorized
    CPU-only evaluate_stage entrypoint for TEST metrics.
    """
    raise ValueError(
        "labeled TEST access is forbidden in model-facing protocol_inputs; "
        "use separately authorized CPU evaluation"
    )
