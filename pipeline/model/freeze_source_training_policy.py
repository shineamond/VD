"""Freeze protocol-specific downstream class balance from an authorized target.

This producer never opens TEST labels. The shared graph/text cache is selected
separately by the runner; this policy binds only the protocol train/valid/test
membership and target training policy.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import tempfile
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file
from pipeline.model.source_role_membership import load_source_role


ARTIFACT = {"name": "source_downstream_training_policy", "version": 1}


def build(
    *,
    source_role_manifest: Path,
    pool_ids_file: Path,
    alpha_candidates: list[float],
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(f"downstream policy output already exists: {output_dir}")
    role = load_source_role(source_role_manifest)
    if role.role != "supervised_target":
        raise ValueError("downstream policy must use an authorized supervised target")
    if not alpha_candidates or any(
        not math.isfinite(v) or v < 0.0 for v in alpha_candidates
    ):
        raise ValueError("finite nonnegative alpha candidates required")
    if len(set(alpha_candidates)) != len(alpha_candidates):
        raise ValueError("duplicate alpha candidate")

    train = role.labels["train"]
    valid = role.labels["valid"]
    counts = {
        "0": sum(label == 0 for label in train.values()),
        "1": sum(label == 1 for label in train.values()),
    }
    if not all(counts.values()):
        raise ValueError("target train membership must contain both classes")

    pool_ids = set()
    with pool_ids_file.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            sid = line.rstrip("\n")
            if not sid or sid in pool_ids:
                raise ValueError(f"{pool_ids_file}:{number}: empty/duplicate ID")
            pool_ids.add(sid)
    expected_pool = set().union(*role.ids.values())
    if pool_ids != expected_pool:
        raise ValueError("target pool does not match source-role union")

    policy = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "protocol": {
            "name": role.protocol_id,
            "dataset": role.dataset,
            "ids_sha256": sha256_file(pool_ids_file),
            "samples": len(pool_ids),
            "source_role_identity_sha256": role.identity_sha256,
        },
        "class_balance": {
            "formula": "train_inverse_frequency_power",
            "ratio_definition": "N_neg_train/N_pos_train",
            "alpha_candidates": alpha_candidates,
            "expected_train_samples": len(train),
            "expected_n_neg": counts["0"],
            "expected_n_pos": counts["1"],
            "class_ratio": counts["0"] / counts["1"],
            "selection_metric": "validation_average_precision",
            "oversampling": False,
            "undersampling": False,
        },
        "selection": {
            "valid_sample_count": len(valid),
            "test_sample_count": len(role.ids["test"]),
            "test_labels_read": False,
        },
    }
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        dir=output_dir.parent, prefix=f".{output_dir.name}.staging."
    ) as scratch:
        staging = Path(scratch) / "policy"
        staging.mkdir()
        outputs = {
            "valid.ids": sorted(role.ids["valid"]),
            "test.ids": sorted(role.ids["test"]),
        }
        for name, ids in outputs.items():
            atomic_write_bytes(
                staging / name,
                "".join(f"{sid}\n" for sid in ids).encode("utf-8"),
            )
        atomic_write_bytes(
            staging / "valid.labels.jsonl",
            "".join(
                json.dumps({"id": sid, "label": valid[sid]}, sort_keys=True)
                + "\n"
                for sid in sorted(valid)
            ).encode("utf-8"),
        )
        atomic_write_bytes(staging / "policy.json", pretty_json_bytes(policy))
        hashes = {
            filename: sha256_file(staging / filename)
            for filename in ("policy.json", "valid.ids", "valid.labels.jsonl", "test.ids")
        }
        atomic_write_bytes(
            staging / "_COMPLETE.json",
            pretty_json_bytes(
                {
                    "schema_version": 1,
                    "artifact": ARTIFACT,
                    "policy_sha256": hashes["policy.json"],
                    "outputs": hashes,
                }
            ),
        )
        os.rename(staging, output_dir)
    verify(output_dir)


def verify(output_dir: Path) -> None:
    policy = json.loads((output_dir / "policy.json").read_text(encoding="utf-8"))
    complete = json.loads((output_dir / "_COMPLETE.json").read_text(encoding="utf-8"))
    if policy.get("artifact") != ARTIFACT or complete.get("artifact") != ARTIFACT:
        raise ValueError("target downstream training policy artifact mismatch")
    expected_outputs = complete.get("outputs", {})
    expected_names = {"policy.json", "valid.ids", "valid.labels.jsonl", "test.ids"}
    if set(expected_outputs) != expected_names:
        raise ValueError("training policy outputs incomplete")
    for name in expected_names:
        if expected_outputs[name] != sha256_file(output_dir / name):
            raise ValueError(f"{name}: policy output checksum mismatch")
    if complete.get("policy_sha256") != expected_outputs["policy.json"]:
        raise ValueError("policy completion checksum mismatch")
    if (output_dir / "test.labels.jsonl").exists():
        raise ValueError("TEST labels must not be stored in training policy")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-role-manifest", type=Path)
    parser.add_argument("--pool-ids-file", type=Path)
    parser.add_argument("--alpha-candidates", type=float, nargs="+")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        verify(args.output_dir)
        return
    if (
        args.source_role_manifest is None
        or args.pool_ids_file is None
        or args.alpha_candidates is None
    ):
        parser.error("source role, pool IDs, and alpha candidates are required")
    build(
        source_role_manifest=args.source_role_manifest,
        pool_ids_file=args.pool_ids_file,
        alpha_candidates=args.alpha_candidates,
        output_dir=args.output_dir,
    )


if __name__ == "__main__":
    main()
