"""Verified canonical projection shared by PrimeVul and DiverseVul.

SourceRoleView authorizes membership and TRAIN/VALID labels. Canonical records
provide model code and corroborate source metadata; TEST labels are never used.
Model-facing inputs require one canonical classification JSONL per dataset.
PrimeVul's upstream adapter can continue publishing split files independently;
the merged preview supplies the one-file downstream view.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.dedup.diversevul_dedup_common import load_canonical_classification
from pipeline.model.primevul_merged_manifest import verify as verify_primevul_preview
from pipeline.model.source_role_membership import SourceRoleView

SPLITS = ("train", "valid", "test")
PRIMEVUL_PROTOCOL = "PV_official_clean_v1"
DIVERSEVUL_PROTOCOLS = frozenset({
    "DV_function_family_grouped_clean_v1",
    "DV_benchmark_project_held_out_clean_v1",
})


def canonical_file(*, canonical_root: Path, dataset: str) -> Path:
    """Resolve one physically present canonical JSONL; never fall back to splits."""
    if dataset == "diversevul":
        path = canonical_root / "canonical" / "diversevul.jsonl"
        if not path.is_file():
            raise FileNotFoundError(path)
        return path
    if dataset == "primevul":
        # Transitional merged preview or eventual canonical adapter output.
        for path in (
            canonical_root / "primevul.jsonl",
            canonical_root / "canonical" / "primevul.jsonl",
        ):
            if path.is_file():
                return path
        raise FileNotFoundError(
            f"single-file PrimeVul canonical source missing: {canonical_root}"
        )
    raise ValueError(f"unsupported canonical dataset: {dataset}")


def canonical_input_path(
    *, canonical_root: Path, dataset: str, split: str,
) -> Path:
    """Same physical input for every split; role authority selects members."""
    if split not in SPLITS:
        raise ValueError(f"invalid canonical split: {split}")
    return canonical_file(canonical_root=canonical_root, dataset=dataset)


def load_supervised_protocol_view(
    *,
    canonical_root: Path,
    source_role: SourceRoleView,
    splits: tuple[str, ...] = ("train", "valid"),
) -> dict[str, dict[str, Any]]:
    """Project approved id/code/label for TRAIN/VALID and id/code for TEST.

    Scans a single classification file once for all requested splits, bounded
    by the authorized IDs rather than materializing the entire corpus.
    """
    if not splits or len(set(splits)) != len(splits) or any(
        split not in SPLITS for split in splits
    ):
        raise ValueError("invalid supervised splits")
    if source_role.role != "supervised_target" or source_role.dataset not in (
        "primevul", "diversevul"
    ):
        raise ValueError("approved supervised source-role required")
    if source_role.dataset == "primevul":
        if source_role.protocol_id != PRIMEVUL_PROTOCOL:
            raise ValueError("PrimeVul official source-role mismatch")
    elif source_role.protocol_id not in DIVERSEVUL_PROTOCOLS:
        raise ValueError("DiverseVul Family/Project source-role mismatch")
    authorized = {split: source_role.require_ids(split) for split in splits}
    if any(
        split != "test"
        and (split not in source_role.labels or
             set(source_role.labels[split]) != authorized[split])
        for split in splits
    ):
        raise ValueError("incomplete authorized TRAIN/VALID labels")
    split_for_id = {
        sid: split for split, members in authorized.items() for sid in members
    }
    if len(split_for_id) != sum(map(len, authorized.values())):
        raise ValueError("overlapping authorized supervised roles")
    file = canonical_file(
        canonical_root=canonical_root, dataset=source_role.dataset,
    )
    physical_sha: str | None = None
    if source_role.dataset == "diversevul":
        _, verified_path, hashes = load_canonical_classification(canonical_root)
        if verified_path != file.resolve():
            raise ValueError("DiverseVul canonical path/manifest mismatch")
        physical_sha = hashes["classification_sha256"]
    else:
        verified_path, physical_sha = verify_primevul_preview(canonical_root)
        if verified_path != file.resolve():
            raise ValueError("PrimeVul merged canonical path/manifest mismatch")
    selected: dict[str, list[dict[str, Any]]] = {
        split: [] for split in splits
    }
    seen: set[str] = set()
    for item in iter_jsonl(file):
        sid = item.get("id")
        if sid not in split_for_id:
            continue
        split = split_for_id[sid]
        expected_native = split if source_role.dataset == "primevul" else None
        if (
            not isinstance(sid, str)
            or sid in seen
            or item.get("dataset") != source_role.dataset
            or item.get("orig_split") != expected_native
            or not isinstance(item.get("code"), str)
        ):
            raise ValueError(f"{sid}: canonical source identity/split invalid")
        view = {"id": sid, "code": item["code"]}
        if split != "test":
            label = item.get("label")
            if (
                type(label) is not int
                or label not in (0, 1)
                or label != source_role.labels[split][sid]
            ):
                raise ValueError(f"{sid}: canonical/role label mismatch")
            view["label"] = label
        # TEST label is never consulted; the view has no such field.
        selected[split].append(view)
        seen.add(sid)
    if seen != set(split_for_id):
        raise ValueError(
            f"canonical supervised coverage mismatch: "
            f"missing={len(set(split_for_id)-seen)}"
        )
    if physical_sha is None:
        physical_sha = sha256_file(file)
    result: dict[str, dict[str, Any]] = {}
    for split in splits:
        selected[split].sort(key=lambda value: value["id"])
        result[split] = {
            "dataset": source_role.dataset,
            "protocol": source_role.protocol_id,
            "split": split,
            "source_role_identity_sha256": source_role.identity_sha256,
            "canonical_sha256": physical_sha,
            "rows": selected[split],
        }
    return result


def main() -> None:
    """Dataset-neutral audit CLI; prints counts and digests, never row labels."""
    from pipeline.model.source_role_membership import verify_source_role_artifact

    parser = argparse.ArgumentParser(
        description="Verify supervised PrimeVul/DiverseVul canonical views",
    )
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--source-role-manifest", type=Path, required=True)
    parser.add_argument(
        "--split", choices=SPLITS, nargs="+", required=True,
    )
    args = parser.parse_args()
    role = verify_source_role_artifact(args.source_role_manifest)
    views = load_supervised_protocol_view(
        canonical_root=args.canonical_root,
        source_role=role,
        splits=tuple(args.split),
    )
    print(json.dumps([
        {
            "dataset": view["dataset"],
            "protocol": view["protocol"],
            "split": view["split"],
            "samples": len(view["rows"]),
            "source_role_identity_sha256": view["source_role_identity_sha256"],
            "canonical_sha256": view["canonical_sha256"],
        }
        for view in views.values()
    ], sort_keys=True))


if __name__ == "__main__":
    main()
