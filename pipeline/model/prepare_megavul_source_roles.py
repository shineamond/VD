"""Publish distinct MegaVul SSL and ranking roles from completed pool-v4.

Historical corroborated fix pairs remain frozen; only SSL-TRAIN endpoints
are admitted to the downstream ranking source. No official split is inferred.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from pipeline.artifact_io import iter_jsonl
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact
from pipeline.dedup import freeze_megavul_universal_pool as pool
from pipeline.model.publish_frozen_source_role import publish, verify
from pipeline.model.source_role_membership import verify_source_role_artifact


def _ids(path: Path) -> set[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines != sorted(set(lines)):
        raise ValueError(f"invalid/empty frozen MegaVul IDs: {path}")
    return set(lines)


def build(*, role: str, pools_dir: Path, output_dir: Path) -> None:
    if role not in ("ssl", "ranking"):
        raise ValueError("MegaVul requires ssl or ranking role")
    summary, _ = validate_completed_artifact(pools_dir, pool.ARTIFACT)
    scope = summary.get("scope", {})
    policy = summary.get("policy", {})
    if (
        not scope.get("ssl_valid_internal_not_official")
        or not scope.get("ranking_pairs_filtered_to_ssl_train")
        or policy.get("ssl_group_policy")
        != "megavul_ssl_project_repo_g2_10pct_v1"
        or policy.get("ranking_pair_filter") != "both_endpoints_in_ssl_train"
        or policy.get("historical_train_ids_are_universal_not_ssl_train") is not True
        or policy.get("ssl_train_ids_file") != pool.SSL_TRAIN_FILE
        or policy.get("ssl_valid_ids_file") != pool.SSL_VALID_FILE
        or policy.get("ranking_train_pairs_file") != pool.RANK_PAIRS_FILE
        or scope.get("supervised_classification_authorized") is not False
    ):
        raise ValueError("MegaVul source-role pool-v4 authorization mismatch")
    train_path = pools_dir / pool.SSL_TRAIN_FILE
    valid_path = pools_dir / pool.SSL_VALID_FILE
    clean_path = pools_dir / pool.TRAIN_IDS_FILE
    rank_path = pools_dir / pool.RANK_IDS_FILE
    pair_path = pools_dir / pool.RANK_PAIRS_FILE
    train, valid, clean = _ids(train_path), _ids(valid_path), _ids(clean_path)
    if train & valid or train | valid != clean:
        raise ValueError("MegaVul SSL partition incomplete/overlapping")

    original = list(iter_jsonl(pools_dir / pool.TRAIN_PAIRS_FILE))
    selected = list(iter_jsonl(pair_path))
    keep = [
        row for row in original
        if row["vulnerable_id"] in train and row["patched_id"] in train
    ]
    if selected != keep or not selected:
        raise ValueError("MegaVul ranking pairs not filtered from original")
    endpoints = {
        sid for row in selected
        for sid in (row["vulnerable_id"], row["patched_id"])
    }
    if endpoints != _ids(rank_path) or not endpoints <= train:
        raise ValueError("MegaVul ranking endpoint IDs invalid")
    evidence = {
        "clean_ids": clean_path,
        "protected_group_audit": pools_dir / pool.SSL_GROUP_AUDIT_FILE,
        "original_pairs": pools_dir / pool.TRAIN_PAIRS_FILE,
    }
    if role == "ssl":
        publish(
            dataset="megavul", protocol_id="MV_universal_clean_ssl_grouped_v1",
            source_complete=pools_dir / "_COMPLETE.json",
            memberships={"train": train_path, "valid": valid_path},
            evidence=evidence, output_dir=output_dir,
        )
    else:
        publish(
            dataset="megavul", protocol_id="MV_universal_clean_rank_grouped_v1",
            source_complete=pools_dir / "_COMPLETE.json",
            memberships={"train": rank_path}, pairs=pair_path,
            evidence=evidence, output_dir=output_dir,
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--role", choices=("ssl", "ranking"), required=True)
    parser.add_argument("--pools-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        verify(args.output_dir)
        published = verify_source_role_artifact(args.output_dir / "source_role.json")
        expected = (
            "MV_universal_clean_ssl_grouped_v1" if args.role == "ssl"
            else "MV_universal_clean_rank_grouped_v1"
        )
        if published.dataset != "megavul" or published.protocol_id != expected:
            raise ValueError("MegaVul verified source-role protocol mismatch")
    else:
        build(role=args.role, pools_dir=args.pools_dir, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
