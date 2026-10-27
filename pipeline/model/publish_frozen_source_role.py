"""Publish checksum-bound SSL/ranking roles from independently verified pools."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file
from pipeline.model.source_role_membership import (
    SOURCE_ROLE_ARTIFACT, load_source_role, verify_source_role_artifact,
)


def publish(
    *, dataset: str, protocol_id: str, source_complete: Path,
    memberships: dict[str, Path], output_dir: Path,
    pairs: Path | None = None, evidence: dict[str, Path] | None = None,
    labels: dict[str, Path] | None = None,
) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    output_dir.parent.mkdir(parents=True, exist_ok=True)

    def ref(path: Path) -> dict[str, str]:
        return {
            "path": os.path.relpath(path.resolve(), output_dir.resolve()),
            "sha256": sha256_file(path),
        }

    if pairs is not None and labels:
        raise ValueError("ranking source cannot carry supervised labels")
    role_name = (
        "supervised_target" if labels else
        "ranking_source" if pairs is not None else "ssl_source"
    )
    manifest = {
        "artifact": SOURCE_ROLE_ARTIFACT,
        "dataset": dataset,
        "protocol_id": protocol_id,
        "role": role_name,
        "source_complete": ref(source_complete),
        "memberships": {k: ref(p) for k, p in memberships.items()},
        "labels": {k: ref(p) for k, p in (labels or {}).items()},
    }
    if evidence:
        manifest["source_evidence"] = {k: ref(p) for k, p in evidence.items()}
    if pairs is not None:
        manifest["pairs"] = ref(pairs)
    with tempfile.TemporaryDirectory(
        dir=output_dir.parent, prefix=f".{output_dir.name}.staging."
    ) as tmp:
        stage = Path(tmp) / "role"
        stage.mkdir()
        role_path = stage / "source_role.json"
        atomic_write_bytes(role_path, pretty_json_bytes(manifest))
        view = load_source_role(role_path, base_dir=output_dir)
        if (
            view.dataset != dataset or view.protocol_id != protocol_id
            or view.role != role_name
        ):
            raise ValueError("published source role does not match frozen pool")
        receipt = {
            "schema_version": 1,
            "artifact": SOURCE_ROLE_ARTIFACT,
            "identity_sha256": view.identity_sha256,
            "source_role_sha256": sha256_file(role_path),
            "source_complete_sha256": sha256_file(source_complete),
        }
        if role_name == "ssl_source":
            allowed = view.require_ids("train") | view.require_ids("valid")
            union = stage / "train_valid.ids"
            atomic_write_bytes(
                union, "".join(f"{sid}\n" for sid in sorted(allowed)).encode(),
            )
            receipt["train_valid_pool_sha256"] = sha256_file(union)
        atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes(receipt))
        os.rename(stage, output_dir)
    verify(output_dir)


def verify(output_dir: Path) -> None:
    view = verify_source_role_artifact(output_dir / "source_role.json")
    receipt = json.loads((output_dir / "_COMPLETE.json").read_text())
    if view.role == "ssl_source":
        union = output_dir / "train_valid.ids"
        actual = union.read_text(encoding="utf-8")
        expected = "".join(
            f"{sid}\n" for sid in sorted(
                view.require_ids("train") | view.require_ids("valid")
            )
        )
        if (
            actual != expected
            or receipt.get("train_valid_pool_sha256") != sha256_file(union)
        ):
            raise ValueError("SSL role TRAIN/VALID union mismatch")
