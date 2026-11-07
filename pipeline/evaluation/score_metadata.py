from __future__ import annotations

from pathlib import Path
from typing import Any

from pipeline.artifact_io import sha256_file


def build_score_metadata(
    *,
    protocol: str,
    split: str,
    run_identity_sha256: str,
    checkpoint_sha256: str,
    checkpoint_epoch: int,
    optimizer_step: int,
    config_order: int,
    master_seed: int,
    expected_ids_file: Path,
    pool_ids_file: Path,
    producer_name: str,
    producer_version: int | str,
    score_kind: str,
    producer_source_path: Path,
) -> dict[str, Any]:
    return {
        "protocol": str(protocol),
        "split": str(split),
        "run_identity_sha256": str(run_identity_sha256),
        "checkpoint_sha256": str(checkpoint_sha256),
        "checkpoint_epoch": int(checkpoint_epoch),
        "checkpoint_optimizer_step": int(optimizer_step),
        "config_order": int(config_order),
        "master_seed": int(master_seed),
        "expected_ids_file_sha256": sha256_file(expected_ids_file),
        "pool_ids_file_sha256": sha256_file(pool_ids_file),
        "producer": {
            "name": str(producer_name),
            "version": producer_version,
            "seed": int(master_seed),
            "score": str(score_kind),
            "source_sha256": sha256_file(producer_source_path.resolve()),
        },
    }
