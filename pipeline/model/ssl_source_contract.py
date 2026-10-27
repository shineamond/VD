"""Source-neutral SSL authority and frozen representation data contracts.

Only upstream-frozen role memberships may select graph IDs. The representation
sample_index.orig_split is retained for provenance, NEVER interpreted as a
split assignment for MG/DV. No cross-dataset overlap scans are performed here.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.model.source_role_membership import SourceRoleView, verify_source_role_artifact
from pipeline.model import representation_materialization_core as representations

REPRESENTATIONS = {dataset: representations.ARTIFACT for dataset in sorted(representations.DATASETS)}
POLICY = {"name": "source_ssl_pretraining_policy", "version": 1}
DOMAINS = {"name": "source_ssl_pretraining_domains", "version": 1}
VALIDATION = {"name": "source_ssl_validation_corruption", "version": 1}
TEXT_CACHE = {"name": "source_text_embedding_cache", "version": 1}


def read_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text("utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected JSON object")
    return value


def authorize_ssl(
    *, representation_dir: Path, source_role_manifest: Path,
    require_all_representations: bool = False,
) -> tuple[SourceRoleView, dict[str, dict[str, Any]]]:
    role = verify_source_role_artifact(source_role_manifest)
    if role.role != "ssl_source" or role.dataset not in REPRESENTATIONS:
        raise ValueError("shared SSL producer requires an approved PV/DV/MG ssl_source")
    complete = read_object(representation_dir / "_COMPLETE.json")
    expected = REPRESENTATIONS[role.dataset]
    identity = read_object(representation_dir / "run_identity.json")
    if (
        complete.get("artifact") != expected
        or identity.get("artifact") != expected
        or identity.get("dataset") != role.dataset
        or identity.get("content_identity") != representations.CONTENT_IDENTITY
        or complete.get("identity_sha256")
        != sha256_file(representation_dir / "run_identity.json")
    ):
        raise ValueError("source dataset does not match representation identity")
    if complete.get("manifest_sha256") != sha256_file(representation_dir / "manifest.json"):
        raise ValueError("representation manifest checksum mismatch")
    if complete.get("sample_index_sha256") != sha256_file(
        representation_dir / "sample_index.jsonl"
    ):
        raise ValueError("representation sample-index checksum mismatch")
    train, valid = role.require_ids("train"), role.require_ids("valid")
    if train & valid or not train or not valid:
        raise ValueError("invalid SSL train/valid authorization")
    authorized = train | valid
    rows: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(representation_dir / "sample_index.jsonl"):
        sid = row.get("sample_id")
        if not isinstance(sid, str) or not sid or sid in rows:
            raise ValueError("invalid/duplicate representation sample ID")
        if "label" in row or "orig_split" in row:
            raise ValueError("SSL native graph representation leaked supervision")
        if sid in authorized or require_all_representations:
            rows[sid] = row
    if not authorized.issubset(rows):
        raise ValueError(f"authorized SSL samples missing from representations: {len(authorized-set(rows))}")
    if require_all_representations and set(rows) != authorized:
        raise ValueError("representation universe differs from authorized SSL pool")
    if any(not isinstance(rows[sid].get("shard_index"), int) for sid in authorized):
        raise ValueError("authorized representation rows lack shard_index")
    return role, {sid: rows[sid] for sid in authorized}


def role_split(role: SourceRoleView) -> dict[str, str]:
    return {
        **{sid: "train" for sid in role.require_ids("train")},
        **{sid: "valid" for sid in role.require_ids("valid")},
    }


def check_source_binding(
    *, artifact_dir: Path, role: SourceRoleView, representation_dir: Path,
    artifact: dict[str, Any],
) -> dict[str, Any]:
    complete = read_object(artifact_dir / "_COMPLETE.json")
    identity = read_object(artifact_dir / "run_identity.json")
    if complete.get("artifact") != artifact or identity.get("artifact") != artifact:
        raise ValueError("SSL artifact contract mismatch")
    if identity.get("ssl_source_role_identity_sha256") != role.identity_sha256:
        raise ValueError("SSL artifact role mismatch")
    if identity.get("ssl_dataset") != role.dataset or identity.get("protocol_name") != role.protocol_id:
        raise ValueError("SSL artifact dataset/protocol mismatch")
    if identity.get("representation_complete_sha256") != sha256_file(representation_dir / "_COMPLETE.json"):
        raise ValueError("SSL artifact representation lineage mismatch")
    return identity
