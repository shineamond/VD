"""Rebuildable human-readable lookup for immutable, exact DAG training runs.

The registry is a convenience view, not authority. Every lookup rechecks the
canonical completed manifest and its VALID-selected checkpoint. No 'latest'
pointer, symlink, checkpoint duplication, or implicit parent choice is allowed.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file
from pipeline.model.seeded_training_recipe import RECIPE_KEY_PATTERN
from pipeline.model.semantic_identity import verify_semantic_run_manifest


SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
REGISTRY_ARTIFACT = {"name": "experiment_run_reference", "version": 1}
TRAINERS = {
    "downstream": {"name": "downstream_trainer", "version": 4},
    "structural": {"name": "structural_pretrainer", "version": 2},
}


def _json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected JSON object")
    return data


def _validate_key(recipe_key: str, seed: int) -> None:
    if not RECIPE_KEY_PATTERN.fullmatch(recipe_key):
        raise ValueError(f"invalid recipe key: {recipe_key!r}")
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be a nonnegative integer")


def inspect_completed_run(run_dir: Path, *, kind: str) -> dict[str, Any]:
    """Validate exact checkpoint and completion; do not load GPU tensors."""
    if kind not in TRAINERS:
        raise ValueError(f"unknown run kind {kind!r}")
    run_dir = run_dir.resolve(strict=True)
    manifest = _json(run_dir / "run_manifest.json")
    complete = _json(run_dir / "_COMPLETE.json")
    verify_semantic_run_manifest(manifest)
    identity = manifest.get("identity_sha256")
    config = manifest.get("config")
    if not isinstance(identity, str) or not SHA256_PATTERN.fullmatch(identity):
        raise ValueError(f"{run_dir}: invalid run identity")
    if run_dir.name != identity:
        raise ValueError(f"{run_dir}: canonical run leaf must equal its identity")
    if not isinstance(config, dict):
        raise ValueError(f"{run_dir}: resolved config missing")
    recipe_key = config.get("recipe_key")
    seed = config.get("global_seed")
    _validate_key(recipe_key, seed)
    if config.get("config_id") != recipe_key:
        raise ValueError("recipe_key and config_id mismatch")
    if complete.get("trainer") != TRAINERS[kind]:
        raise ValueError(f"{run_dir}: unexpected trainer/contract version")
    if complete.get("run_identity_sha256") != identity:
        raise ValueError(f"{run_dir}: completion identity mismatch")
    if complete.get("schema_version") != manifest.get("schema_version"):
        raise ValueError(f"{run_dir}: manifest/completion schema mismatch")
    fingerprint = config.get("recipe_fingerprint_sha256")
    if not isinstance(fingerprint, str) or not SHA256_PATTERN.fullmatch(fingerprint):
        raise ValueError(f"{run_dir}: missing recipe fingerprint")
    best = complete.get("best_validation_state")
    if not isinstance(best, dict):
        raise ValueError(f"{run_dir}: no VALID-selected checkpoint")
    checkpoint = run_dir / "checkpoints" / "best.pt"
    expected_checkpoint = best.get("checkpoint_sha256")
    if (
        not isinstance(expected_checkpoint, str)
        or not SHA256_PATTERN.fullmatch(expected_checkpoint)
        or sha256_file(checkpoint) != expected_checkpoint
    ):
        raise ValueError(f"{run_dir}: selected checkpoint checksum mismatch")
    return {
        "kind": kind,
        "recipe_key": recipe_key,
        "seed": seed,
        "identity_sha256": identity,
        "recipe_fingerprint_sha256": fingerprint,
        "checkpoint_sha256": expected_checkpoint,
        "checkpoint": checkpoint,
        "run_dir": run_dir,
    }


def verified_terminal_checkpoint(entry: dict[str, Any]) -> Path:
    """Expose exact structural terminal state only after completion verification."""
    if entry.get("kind") != "structural":
        raise ValueError("terminal optimizer handoff is only valid for structural SSL")
    run_dir = entry["run_dir"]
    terminal = run_dir / "checkpoints" / "last.pt"
    complete = _json(run_dir / "_COMPLETE.json")
    recorded = complete.get("last_checkpoint_sha256")
    if (
        not isinstance(recorded, str)
        or not SHA256_PATTERN.fullmatch(recorded)
        or sha256_file(terminal) != recorded
    ):
        raise ValueError("terminal structural checkpoint checksum mismatch")
    if type(complete.get("global_optimizer_step")) is not int or complete["global_optimizer_step"] <= 0:
        raise ValueError("terminal structural optimizer step is invalid")
    return terminal


def _namespace(registry_root: Path, recipe_key: str, seed: int) -> Path:
    _validate_key(recipe_key, seed)
    return registry_root / "by_experiment" / recipe_key / f"seed-{seed}"


def publish(
    *, runs_root: Path, run_dir: Path, kind: str
) -> Path:
    root = runs_root.resolve(strict=True)
    completed = inspect_completed_run(run_dir, kind=kind)
    canonical = completed["run_dir"]
    if not canonical.is_relative_to(root):
        raise ValueError("canonical run must live within runs_root")
    namespace = _namespace(
        root, completed["recipe_key"], completed["seed"]
    )
    ref_path = namespace / f"{completed['identity_sha256']}.json"
    reference = {
        "artifact": REGISTRY_ARTIFACT,
        "kind": kind,
        "recipe_key": completed["recipe_key"],
        "seed": completed["seed"],
        "identity_sha256": completed["identity_sha256"],
        "recipe_fingerprint_sha256": completed["recipe_fingerprint_sha256"],
        "selected_checkpoint_sha256": completed["checkpoint_sha256"],
        "canonical_run_relpath": os.path.relpath(canonical, root),
        "complete_sha256": sha256_file(canonical / "_COMPLETE.json"),
        "manifest_sha256": sha256_file(canonical / "run_manifest.json"),
    }
    payload = pretty_json_bytes(reference)
    namespace.mkdir(parents=True, exist_ok=True)
    if ref_path.exists():
        if ref_path.read_bytes() != payload:
            raise ValueError(f"{ref_path}: immutable experiment ref conflict")
        return ref_path
    atomic_write_bytes(ref_path, payload)
    return ref_path


def resolve(
    *,
    runs_root: Path,
    recipe_key: str,
    seed: int,
    identity_sha256: str | None = None,
    kind: str | None = None,
) -> dict[str, Any]:
    root = runs_root.resolve(strict=True)
    namespace = _namespace(root, recipe_key, seed)
    if identity_sha256 is not None and not SHA256_PATTERN.fullmatch(identity_sha256):
        raise ValueError("exact run identity must be a lowercase SHA-256")
    refs = (
        [namespace / f"{identity_sha256}.json"]
        if identity_sha256 is not None
        else sorted(namespace.glob("*.json"))
    )
    if not refs:
        raise FileNotFoundError(f"no completed {recipe_key}/seed-{seed} refs")
    if len(refs) != 1:
        raise ValueError(
            f"ambiguous {recipe_key}/seed-{seed}: {len(refs)} exact runs; "
            "provide identity_sha256"
        )
    path = refs[0]
    data = _json(path)
    if data.get("artifact") != REGISTRY_ARTIFACT:
        raise ValueError(f"{path}: wrong registry artifact contract")
    if data.get("recipe_key") != recipe_key or data.get("seed") != seed:
        raise ValueError(f"{path}: wrong recipe/seed")
    identity = data.get("identity_sha256")
    if identity != path.stem:
        raise ValueError(f"{path}: ref filename/identity mismatch")
    if kind is not None and kind != data.get("kind"):
        raise ValueError(f"{path}: unexpected run kind")
    relative = data.get("canonical_run_relpath")
    if not isinstance(relative, str) or Path(relative).is_absolute():
        raise ValueError("invalid relative canonical run path")
    canonical = (root / relative).resolve(strict=True)
    if not canonical.is_relative_to(root):
        raise ValueError("run reference escapes runs_root")
    inspected = inspect_completed_run(canonical, kind=data["kind"])
    expected = {
        "recipe_key": inspected["recipe_key"],
        "seed": inspected["seed"],
        "identity_sha256": inspected["identity_sha256"],
        "recipe_fingerprint_sha256": inspected["recipe_fingerprint_sha256"],
        "selected_checkpoint_sha256": inspected["checkpoint_sha256"],
        "complete_sha256": sha256_file(canonical / "_COMPLETE.json"),
        "manifest_sha256": sha256_file(canonical / "run_manifest.json"),
    }
    for field, value in expected.items():
        if data.get(field) != value:
            raise ValueError(f"{path}: changed canonical run field {field}")
    return inspected


def build_index(*, runs_root: Path) -> str:
    """Derive CSV on demand; do not trust a mutable index as an authority."""
    root = runs_root.resolve(strict=True)
    rows: list[dict[str, Any]] = []
    for path in sorted((root / "by_experiment").glob("*/seed-*/*.json")):
        ref = _json(path)
        entry = resolve(
            runs_root=root,
            recipe_key=ref["recipe_key"],
            seed=ref["seed"],
            identity_sha256=ref["identity_sha256"],
        )
        rows.append({
            "recipe_key": entry["recipe_key"],
            "seed": entry["seed"],
            "kind": entry["kind"],
            "run_id": entry["identity_sha256"],
            "selected_checkpoint_sha256": entry["checkpoint_sha256"],
            "canonical_run": str(entry["run_dir"].relative_to(root)),
        })
    output = io.StringIO()
    fields = [
        "recipe_key", "seed", "kind", "run_id",
        "selected_checkpoint_sha256", "canonical_run",
    ]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    publish_command = sub.add_parser("publish")
    publish_command.add_argument("--runs-root", type=Path, required=True)
    publish_command.add_argument("--run-dir", type=Path, required=True)
    publish_command.add_argument("--kind", choices=sorted(TRAINERS), required=True)
    resolve_command = sub.add_parser("resolve")
    resolve_command.add_argument("--runs-root", type=Path, required=True)
    resolve_command.add_argument("--recipe-key", required=True)
    resolve_command.add_argument("--seed", type=int, required=True)
    resolve_command.add_argument("--identity-sha256")
    resolve_command.add_argument("--kind", choices=sorted(TRAINERS))
    resolve_command.add_argument(
        "--output", choices=["checkpoint", "run-dir", "terminal-checkpoint"],
        default="checkpoint"
    )
    index_command = sub.add_parser("index")
    index_command.add_argument("--runs-root", type=Path, required=True)
    index_command.add_argument("--output-file", type=Path)
    args = parser.parse_args()
    if args.command == "publish":
        print(publish(runs_root=args.runs_root, run_dir=args.run_dir, kind=args.kind))
    elif args.command == "resolve":
        result = resolve(
            runs_root=args.runs_root,
            recipe_key=args.recipe_key,
            seed=args.seed,
            identity_sha256=args.identity_sha256,
            kind=args.kind,
        )
        if args.output == "terminal-checkpoint":
            print(verified_terminal_checkpoint(result))
        elif args.output == "checkpoint":
            print(result["checkpoint"])
        else:
            print(result["run_dir"])
    else:
        csv_text = build_index(runs_root=args.runs_root)
        if args.output_file is None:
            print(csv_text, end="")
        else:
            args.output_file.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_bytes(args.output_file, csv_text.encode("utf-8"))
            print(args.output_file)


if __name__ == "__main__":
    main()
