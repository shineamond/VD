"""Publish a PV supervised source-role from verified frozen protocol pool v5.

The role never reads the canonical corpus or frozen TEST labels. Membership
and TRAIN/VALID labels are authorized exclusively by completed pool receipts.
"""
from __future__ import annotations

import argparse
import os
import tempfile
from pathlib import Path

from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file
from pipeline.dedup.build_primevul_protocol_pools import ARTIFACT as POOL_ARTIFACT
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact
from pipeline.model.source_role_membership import (
    SOURCE_ROLE_ARTIFACT, load_source_role, verify_source_role_artifact,
)

PROTOCOL = "PV_official_clean_v1"


def build(*, pools_dir: Path, output_dir: Path) -> None:
    if output_dir.exists():
        raise FileExistsError(f"PrimeVul source-role destination exists: {output_dir}")
    summary, _ = validate_completed_artifact(pools_dir, POOL_ARTIFACT)
    output_dir.parent.mkdir(parents=True, exist_ok=True)

    def ref(path: Path) -> dict[str, str]:
        return {
            "path": os.path.relpath(path.resolve(), output_dir.resolve()),
            "sha256": sha256_file(path),
        }

    pool_ids = pools_dir / "PV_official_clean_v1.ids"
    manifest = {
        "artifact": SOURCE_ROLE_ARTIFACT,
        "dataset": "primevul",
        "protocol_id": PROTOCOL,
        "role": "supervised_target",
        "source_complete": ref(pools_dir / "_COMPLETE.json"),
        "source_evidence": {"protocol_ids": ref(pool_ids)},
        "memberships": {
            split: ref(pools_dir / f"PV_clean_{split}_v1.ids")
            for split in ("train", "valid", "test")
        },
        "labels": {
            split: ref(pools_dir / f"PV_clean_{split}_v1.labels.jsonl")
            for split in ("train", "valid")
        },
    }
    with tempfile.TemporaryDirectory(
        dir=output_dir.parent, prefix=f".{output_dir.name}.staging."
    ) as scratch:
        stage = Path(scratch) / "role"
        stage.mkdir()
        role_path = stage / "source_role.json"
        atomic_write_bytes(role_path, pretty_json_bytes(manifest))
        view = load_source_role(role_path, base_dir=output_dir)
        approved: set[str] = set()
        with pool_ids.open(encoding="utf-8") as stream:
            for number, line in enumerate(stream, 1):
                sid = line.rstrip("\n")
                if not sid or sid in approved:
                    raise ValueError(f"{pool_ids}:{number}: duplicate/empty ID")
                approved.add(sid)
        union = set().union(*view.ids.values())
        census = summary["clean"]
        if (
            view.dataset != "primevul"
            or view.protocol_id != PROTOCOL
            or not approved or "" in approved
            or len(approved) != census["samples"]
            or union != approved
            or any(
                len(view.require_ids(split)) != census["splits"][split]
                for split in ("train", "valid", "test")
            )
            or len(set(view.labels["train"].values())) != 2
        ):
            raise ValueError("PrimeVul frozen clean role/census mismatch")
        for split in ("train", "valid"):
            counts = {
                str(label): list(view.labels[split].values()).count(label)
                for label in (0, 1)
                if label in view.labels[split].values()
            }
            if counts != census["split_labels"][split]:
                raise ValueError(f"PrimeVul frozen {split} label census mismatch")
        atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes({
            "schema_version": 1,
            "artifact": SOURCE_ROLE_ARTIFACT,
            "identity_sha256": view.identity_sha256,
            "source_role_sha256": sha256_file(role_path),
            "source_complete_sha256": sha256_file(pools_dir / "_COMPLETE.json"),
        }))
        os.rename(stage, output_dir)
    published = verify_source_role_artifact(output_dir / "source_role.json")
    if published.identity_sha256 != view.identity_sha256:
        raise ValueError("PrimeVul published/staged source-role identity mismatch")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pools-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(pools_dir=args.pools_dir, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
