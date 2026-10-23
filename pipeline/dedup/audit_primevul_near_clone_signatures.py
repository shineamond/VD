from __future__ import annotations

import argparse
import json
from pathlib import Path

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import sha256_file
from pipeline.dedup import near_clone_signatures_core as core

ARTIFACT = {"name": "primevul_near_clone_signature_audit", "version": 2}
_REQUIRED_CAP = {"name": "primevul_common_resource_policy", "version": 3}
_REQUIRED_HARD = {"name": "primevul_hard_equivalence", "version": 4}
_REQUIRED_FAMILY = {"name": "primevul_function_family_relations", "version": 5}
_SHINGLE_PERSON = b"PVNCLONEv1"


def _canonical_paths(canonical_root: Path) -> tuple[list[Path], dict[str, str]]:
    manifest_path = canonical_root / "adapter_manifest.json"
    manifest = json.loads(manifest_path.read_text())
    paths: list[Path] = []
    hashes = {"adapter_manifest_sha256": sha256_file(manifest_path)}
    for split in ("train", "valid", "test"):
        record = manifest["classification"][split]
        path = canonical_root / record["path"]
        actual = sha256_file(path)
        if actual != record["sha256"]:
            raise ValueError(f"canonical SHA mismatch: {split}")
        paths.append(path)
        hashes[f"{split}_sha256"] = actual
    return paths, hashes


def build(
    *,
    effective_dir: Path,
    resource_policy_dir: Path,
    hard_equivalence_dir: Path,
    family_dir: Path,
    canonical_root: Path,
    output_dir: Path,
    workers: int,
) -> None:
    core.build_signature_audit(
        effective_dir=effective_dir,
        resource_policy_dir=resource_policy_dir,
        hard_equivalence_dir=hard_equivalence_dir,
        family_dir=family_dir,
        canonical_root=canonical_root,
        output_dir=output_dir,
        workers=workers,
        artifact=ARTIFACT,
        expected_cap=_REQUIRED_CAP,
        expected_hard=_REQUIRED_HARD,
        expected_family=_REQUIRED_FAMILY,
        canonical_loader=_canonical_paths,
        shingle_person=_SHINGLE_PERSON,
        producer_path=Path(__file__),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path, required=True)
    parser.add_argument("--resource-policy-dir", type=Path, required=True)
    parser.add_argument("--hard-equivalence-dir", type=Path, required=True)
    parser.add_argument("--family-dir", type=Path, required=True)
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()
    build(
        effective_dir=args.effective_dir.resolve(),
        resource_policy_dir=args.resource_policy_dir.resolve(),
        hard_equivalence_dir=args.hard_equivalence_dir.resolve(),
        family_dir=args.family_dir.resolve(),
        canonical_root=args.canonical_root.resolve(),
        output_dir=args.output_dir.resolve(),
        workers=args.workers,
    )


if __name__ == "__main__":
    main()
