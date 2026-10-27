"""Prepare an immutable supervised-target role for one frozen DiverseVul protocol.

Reads only the frozen train/valid labels and split IDs. Does not resplit
samples, read TEST labels, regenerate representations, or alter frozen pools.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact
from pipeline.model.publish_frozen_source_role import publish


PROTOCOLS = {
    "family": {
        "artifact": {"name": "diversevul_family_protocol_pools", "version": 2},
        "protocol_id": "DV_function_family_grouped_clean_v1",
        "prefix": "DV_family",
    },
    "project": {
        "artifact": {"name": "diversevul_project_protocol_pools", "version": 2},
        "protocol_id": "DV_benchmark_project_held_out_clean_v1",
        "prefix": "DV_project",
    },
}


def _ids(path: Path) -> set[str]:
    values: set[str] = set()
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            value = line.rstrip("\n")
            if not value or value in values:
                raise ValueError(f"{path}:{line_number}: duplicate/empty ID")
            values.add(value)
    return values


def build(*, protocol: str, pools_dir: Path, output_dir: Path) -> None:
    if protocol not in PROTOCOLS:
        raise ValueError(f"unsupported DiverseVul protocol {protocol}")
    if output_dir.exists():
        raise FileExistsError(f"source-role destination exists: {output_dir}")
    spec = PROTOCOLS[protocol]
    summary, _ = validate_completed_artifact(pools_dir, spec["artifact"])
    if summary.get("protocol") != spec["protocol_id"]:
        raise ValueError("DiverseVul frozen protocol artifact or ID mismatch")

    prefix = spec["prefix"]
    split_files = {
        split: pools_dir / f"{prefix}_{split}_v1.ids"
        for split in ("train", "valid", "test")
    }
    split_ids = {split: _ids(path) for split, path in split_files.items()}
    if any(not value for value in split_ids.values()):
        raise ValueError("empty DiverseVul protocol split")
    for a in split_ids:
        for b in split_ids:
            if a < b and split_ids[a] & split_ids[b]:
                raise ValueError(f"DiverseVul {a}/{b} overlap")

    clean_ids = _ids(pools_dir / f"{prefix}_clean_v1.ids")
    if set().union(*split_ids.values()) != clean_ids:
        raise ValueError("DiverseVul frozen clean/split membership mismatch")

    label_files = {
        split: pools_dir / f"{prefix}_{split}_v1.labels.jsonl"
        for split in ("train", "valid")
    }
    publish(
        dataset="diversevul",
        protocol_id=spec["protocol_id"],
        source_complete=pools_dir / "_COMPLETE.json",
        memberships=split_files,
        labels=label_files,
        output_dir=output_dir,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--protocol", choices=sorted(PROTOCOLS), required=True)
    parser.add_argument("--pools-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(protocol=args.protocol, pools_dir=args.pools_dir, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
