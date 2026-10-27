"""Freeze/verify metadata for an existing PrimeVul byte-concatenated canonical.

This is a *preview receipt*, NOT an adapter-v2 publication or split policy.
Only hashing/byte equality is permitted: canonical content and upstream are read-only.
No TEST labels are parsed, joined, exported or authorized by this module.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file

ARTIFACT = {"name": "primevul_canonical_merged_preview", "version": 1}
MERGED = "primevul.jsonl"
SPLITS = ("train", "valid", "test")
UPSTREAM_ADAPTER = {"name": "primevul", "version": 2}


def _object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected JSON object")
    return value


def _canonical_path(root: Path, relative: str) -> Path:
    if not relative or Path(relative).is_absolute():
        raise ValueError("canonical manifest contains non-relative path")
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError("canonical path escapes preview root")
    if not path.is_file() or path.is_symlink():
        raise FileNotFoundError(path)
    return path


def _upstream(root: Path, source_root: Path) -> tuple[dict[str, Any], str]:
    path = source_root / "adapter_manifest.json"
    manifest = _object(path)
    if (
        manifest.get("dataset") != "primevul"
        or manifest.get("adapter") != UPSTREAM_ADAPTER
        or manifest.get("manifest_type") != "adapter_run"
        or manifest.get("schema_version") != 2
    ):
        raise ValueError("original PrimeVul adapter-v2 manifest mismatch")
    # Preview and original adapter must be adjacent, without inventing provenance.
    if source_root.resolve() != (root.resolve().parent / "canonical").resolve():
        raise ValueError("unexpected PrimeVul original adapter source directory")
    return manifest, sha256_file(path)


def inspect_exact_concat(*, root: Path, source_root: Path) -> dict[str, Any]:
    """Stream-compare frozen upstream bytes to merged, O(4 MiB) memory."""
    upstream, adapter_sha = _upstream(root, source_root)
    merged = _canonical_path(root, MERGED)
    digest = hashlib.sha256()
    rows = 0
    evidence: dict[str, Any] = {}
    with merged.open("rb") as combined:
        for split in SPLITS:
            record = upstream.get("classification", {}).get(split)
            expected_path = f"canonical/primevul_{split}.jsonl"
            if (
                not isinstance(record, dict)
                or record.get("path") != expected_path
                or type(record.get("rows")) is not int
                or type(record.get("sha256")) is not str
            ):
                raise ValueError(f"original canonical {split} declaration mismatch")
            path = source_root / expected_path
            local = hashlib.sha256()
            count = 0
            with path.open("rb") as stream:
                while block := stream.read(4 * 1024 * 1024):
                    if combined.read(len(block)) != block:
                        raise ValueError(f"merged bytes differ at {split}")
                    local.update(block)
                    digest.update(block)
                    count += block.count(b"\n")
            if local.hexdigest() != record["sha256"] or count != record["rows"]:
                raise ValueError(f"original {split} checksum/rows mismatch")
            evidence[split] = {
                "path": expected_path,
                "sha256": local.hexdigest(),
                "rows": count,
            }
            rows += count
        if combined.read(1):
            raise ValueError("merged file contains bytes outside official splits")
    if rows != upstream.get("total_classification_rows") or rows == 0:
        raise ValueError("PrimeVul official/merged row census mismatch")
    return {
        "adapter_manifest_sha256": adapter_sha,
        "merged_sha256": digest.hexdigest(),
        "rows": rows,
        "splits": evidence,
    }


def build(*, root: Path, source_root: Path) -> None:
    """Add missing sidecars only; never replace canonical bytes or a receipt."""
    root = root.resolve()
    source_root = source_root.resolve()
    manifest_path = root / "adapter_manifest.json"
    complete_path = root / "_COMPLETE.json"
    if manifest_path.exists() or complete_path.exists():
        raise FileExistsError("preview manifest/receipt already exists")
    evidence = inspect_exact_concat(root=root, source_root=source_root)
    manifest = {
        "schema_version": 1,
        "manifest_type": "canonical_merged_preview",
        "dataset": "primevul",
        "adapter": UPSTREAM_ADAPTER,
        "classification": {
            "path": MERGED,
            "rows": evidence["rows"],
            "sha256": evidence["merged_sha256"],
        },
        "lineage": {
            "operation": "byte_concatenate_official_splits_v1",
            "split_order": list(SPLITS),
            "original_adapter_manifest": {
                "path": "../canonical/adapter_manifest.json",
                "sha256": evidence["adapter_manifest_sha256"],
            },
            "classification": evidence["splits"],
        },
        "invariants": {
            "no_resplit": True,
            "official_target_membership_authority": "PV_official_clean_v1 source-role",
            "test_labels_model_facing_forbidden": True,
            "not_original_adapter_output": True,
        },
    }
    with tempfile.TemporaryDirectory(dir=root, prefix=".merged_metadata_staging.") as stage:
        staging = Path(stage)
        staged_manifest = staging / "adapter_manifest.json"
        staged_complete = staging / "_COMPLETE.json"
        atomic_write_bytes(staged_manifest, pretty_json_bytes(manifest))
        complete = {
            "schema_version": 1,
            "artifact": ARTIFACT,
            "dataset": "primevul",
            "adapter_manifest_sha256": sha256_file(staged_manifest),
            "canonical_sha256": evidence["merged_sha256"],
            "rows": evidence["rows"],
            "upstream_adapter_manifest_sha256": evidence["adapter_manifest_sha256"],
        }
        atomic_write_bytes(staged_complete, pretty_json_bytes(complete))
        # Incomplete preview has no _COMPLETE; publish completion last.
        if manifest_path.exists() or complete_path.exists():
            raise FileExistsError("preview sidecar collision")
        # No clobber even on a concurrent sidecar publish.
        os.link(staged_manifest, manifest_path)
        os.link(staged_complete, complete_path)
    verify(root)


def verify(root: Path) -> tuple[Path, str]:
    """Verify completed single-file preview and pinned original evidence.

    This is a byte/integrity check, never a source of split membership.
    """
    root = root.resolve()
    manifest_path = root / "adapter_manifest.json"
    manifest = _object(manifest_path)
    complete = _object(root / "_COMPLETE.json")
    record = manifest.get("classification", {})
    lineage = manifest.get("lineage", {})
    upstream_ref = lineage.get("original_adapter_manifest", {})
    if (
        manifest.get("schema_version") != 1
        or manifest.get("manifest_type") != "canonical_merged_preview"
        or manifest.get("dataset") != "primevul"
        or manifest.get("adapter") != UPSTREAM_ADAPTER
        or complete.get("schema_version") != 1
        or complete.get("dataset") != "primevul"
        or complete.get("artifact") != ARTIFACT
        or complete.get("adapter_manifest_sha256") != sha256_file(manifest_path)
        or record.get("path") != MERGED
        or type(record.get("rows")) is not int
        or record["rows"] <= 0
        or type(record.get("sha256")) is not str
        or complete.get("canonical_sha256") != record["sha256"]
        or complete.get("rows") != record["rows"]
        or lineage.get("operation") != "byte_concatenate_official_splits_v1"
        or lineage.get("split_order") != list(SPLITS)
        or upstream_ref.get("path") != "../canonical/adapter_manifest.json"
        or complete.get("upstream_adapter_manifest_sha256") != upstream_ref.get("sha256")
        or manifest.get("invariants", {}).get("no_resplit") is not True
        or manifest.get("invariants", {}).get("not_original_adapter_output") is not True
    ):
        raise ValueError("PrimeVul merged preview manifest/completion mismatch")
    upstream, adapter_sha = _upstream(root, root.parent / "canonical")
    if adapter_sha != upstream_ref["sha256"]:
        raise ValueError("PrimeVul original adapter manifest checksum mismatch")
    splits = lineage.get("classification", {})
    if not isinstance(splits, dict) or set(splits) != set(SPLITS):
        raise ValueError("PrimeVul original split lineage incomplete")
    if any(
        any(splits[split].get(key) != upstream.get("classification", {}).get(split, {}).get(key)
            for key in ("path", "sha256", "rows"))
        for split in SPLITS
    ):
        raise ValueError("PrimeVul original split provenance mismatch")
    if sum(splits[split]["rows"] for split in SPLITS) != record["rows"]:
        raise ValueError("PrimeVul merged row census mismatch")
    file = _canonical_path(root, MERGED)
    if sha256_file(file) != record["sha256"]:
        raise ValueError("PrimeVul merged preview SHA-256 mismatch")
    return file, record["sha256"]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--preview-root", type=Path, required=True)
    parser.add_argument("--original-adapter-root", type=Path)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        verify(args.preview_root)
        return
    if args.original_adapter_root is None:
        parser.error("--original-adapter-root is required for publishing")
    build(root=args.preview_root, source_root=args.original_adapter_root)


if __name__ == "__main__":
    main()
