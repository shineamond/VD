from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import sha256_file
from pipeline.dedup import hard_equivalence_core
from pipeline.dedup.hard_equivalence_core import _relation_stats

_validate_effective_artifact = hard_equivalence_core._validate_effective_artifact

ARTIFACT = {"name": "primevul_hard_equivalence", "version": 4}
SCHEMA_VERSION = hard_equivalence_core.HARD_SCHEMA_VERSION
RELATION_SCHEMA = {"name": "primevul_hard_equivalence", "version": 2}
_REQUIRED_CAP = {"name": "primevul_common_resource_policy", "version": 3}


def _validate_canonical_inputs(
    root: Path,
) -> tuple[dict[str, Any], list[Path], dict[str, str]]:
    manifest_path = root / "adapter_manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("dataset") != "primevul":
        raise ValueError("canonical adapter dataset mismatch")

    paths: list[Path] = []
    hashes: dict[str, str] = {}
    for split in ("train", "valid", "test"):
        record = manifest.get("classification", {}).get(split)
        if not isinstance(record, dict):
            raise ValueError(f"canonical manifest lacks split {split}")
        relative = record.get("path")
        expected_sha = record.get("sha256")
        if not isinstance(relative, str) or not isinstance(expected_sha, str):
            raise ValueError(f"invalid canonical manifest split {split}")
        path = root / relative
        if not path.is_file():
            raise FileNotFoundError(path)
        actual_sha = sha256_file(path)
        if actual_sha != expected_sha:
            raise ValueError(f"{split}: canonical SHA mismatch")
        paths.append(path)
        hashes[split] = actual_sha
    hashes["adapter_manifest"] = sha256_file(manifest_path)
    return manifest, paths, hashes


def build(
    *,
    effective_dir: Path,
    resource_policy_dir: Path,
    canonical_root: Path,
    output_dir: Path,
    workers: int,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    prepared = hard_equivalence_core.prepare_hard_relations(
        effective_dir=effective_dir,
        resource_policy_dir=resource_policy_dir,
        canonical_root=canonical_root,
        expected_cap=_REQUIRED_CAP,
        canonical_loader=_validate_canonical_inputs,
        canonical_labels=False,
        component_namespace="primevul_hard_equivalence_v2",
        cross_split_reason="cross_split_hard_equivalence_primevul_official",
        workers=workers,
    )
    inputs = {
        "effective_graph_artifact": prepared.effective_summary["artifact"],
        "effective_quality_policy": prepared.effective_summary["quality_policy"],
        "effective_hashes": {
            key: digest for key, digest in prepared.effective_hashes.items()
            if key != "complete_sha256"
        },
        "resource_policy": prepared.resource_identity,
        "canonical_adapter_manifest_sha256": prepared.canonical_hashes[
            "adapter_manifest"
        ],
        "canonical_classification_sha256": {
            split: prepared.canonical_hashes[split]
            for split in ("train", "valid", "test")
        },
        "canonical_adapter": prepared.canonical_manifest.get("adapter"),
    }
    hard_equivalence_core.publish_hard_relations(
        prepared=prepared,
        artifact=ARTIFACT,
        relation_schema=RELATION_SCHEMA,
        inputs=inputs,
        emitted_reason=(
            "historical SAT/materialized emitted source is not the "
            "current exact-Git PrimeVul production critical path"
        ),
        output_dir=output_dir,
        producer_path=Path(__file__),
        temp_prefix=".primevul-hard-equivalence-",
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path, required=True)
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--resource-policy-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()
    build(
        effective_dir=args.effective_dir.resolve(),
        resource_policy_dir=args.resource_policy_dir.resolve(),
        canonical_root=args.canonical_root.resolve(),
        output_dir=args.output_dir.resolve(),
        workers=args.workers,
    )


if __name__ == "__main__":
    main()
