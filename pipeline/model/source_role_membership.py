"""Verified split/role membership independent of unsplit graph representations.

A source-role manifest authorizes membership; it never modifies orig_split in
frozen representations. TEST label files are intentionally outside this API.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from pipeline.artifact_io import sha256_file


SOURCE_ROLE_ARTIFACT = {"name": "source_role_membership", "version": 1}
ROLE_SPLITS = {
    "supervised_target": frozenset({"train", "valid", "test"}),
    "ssl_source": frozenset({"train", "valid"}),
    "ranking_source": frozenset({"train"}),
}


def _load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected object")
    return data


def _resolve_verified_file(
    manifest_dir: Path, record: Mapping[str, Any], *, field: str
) -> tuple[Path, str]:
    if set(record) != {"path", "sha256"}:
        raise ValueError(f"{field}: expected path and sha256")
    path = Path(str(record["path"]))
    path = (manifest_dir / path).resolve() if not path.is_absolute() else path
    expected = str(record["sha256"])
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError(f"{field}: invalid SHA-256")
    actual = sha256_file(path)
    if actual != expected:
        raise ValueError(f"{field}: checksum mismatch for {path}")
    return path, actual


def _read_ids(path: Path) -> frozenset[str]:
    values: set[str] = set()
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            sid = line.rstrip("\n")
            if not sid or sid in values:
                raise ValueError(f"{path}:{line_number}: empty or duplicate ID")
            values.add(sid)
    if not values:
        raise ValueError(f"{path}: empty authorized membership")
    return frozenset(values)


def _read_labels(path: Path) -> dict[str, int]:
    """Accept frozen DV sample_id labels or canonical id labels, never TEST."""
    values: dict[str, int] = {}
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{line_number}: invalid label row")
            if set(row) == {"sample_id", "label"}:
                sid = row["sample_id"]
            elif set(row) == {"id", "label"}:
                sid = row["id"]
            else:
                raise ValueError(f"{path}:{line_number}: invalid label keys")
            label = row["label"]
            if not isinstance(sid, str) or not sid or sid in values:
                raise ValueError(f"{path}:{line_number}: invalid/duplicate label ID")
            if type(label) is not int or label not in (0, 1):
                raise ValueError(f"{path}:{line_number}: invalid label")
            values[sid] = label
    return values


@dataclass(frozen=True)
class SourceRoleView:
    dataset: str
    protocol_id: str
    role: str
    ids: Mapping[str, frozenset[str]]
    labels: Mapping[str, Mapping[str, int]]
    identity_sha256: str
    pair_file: Path | None = None

    def require_ids(self, split: str) -> frozenset[str]:
        if split not in self.ids:
            raise ValueError(f"{self.role}: split {split} not authorized")
        return self.ids[split]

    def require_members(self, split: str, sample_ids: set[str]) -> None:
        unauthorized = sample_ids - self.require_ids(split)
        if unauthorized:
            raise ValueError(
                f"{self.protocol_id}: {len(unauthorized)} unauthorized {split} IDs"
            )


def verify_source_role_artifact(path: Path) -> SourceRoleView:
    """Require a published, checksum-bound role before any training use."""
    view = load_source_role(path)
    complete = _load_json(path.parent / "_COMPLETE.json")
    if (
        complete.get("artifact") != SOURCE_ROLE_ARTIFACT
        or complete.get("identity_sha256") != view.identity_sha256
        or complete.get("source_role_sha256") != sha256_file(path)
    ):
        raise ValueError(f"{path}: source-role completion mismatch")
    manifest = _load_json(path)
    if (
        complete.get("source_complete_sha256")
        != manifest["source_complete"]["sha256"]
    ):
        raise ValueError(f"{path}: source-role upstream completion mismatch")
    return view


def load_source_role(
    path: Path, *, base_dir: Path | None = None
) -> SourceRoleView:
    """Load a versioned, checksum-bound source role without reading TEST labels."""
    manifest = _load_json(path)
    allowed = {
        "artifact", "dataset", "protocol_id", "role",
        "source_complete", "memberships", "labels", "pairs", "source_evidence",
    }
    if set(manifest) - allowed:
        raise ValueError(f"{path}: unexpected fields in source-role manifest")
    if manifest.get("artifact") != SOURCE_ROLE_ARTIFACT:
        raise ValueError(f"{path}: source-role artifact mismatch")
    dataset = manifest.get("dataset")
    protocol_id = manifest.get("protocol_id")
    role = manifest.get("role")
    if not isinstance(dataset, str) or not dataset:
        raise ValueError("source-role dataset required")
    if not isinstance(protocol_id, str) or not protocol_id:
        raise ValueError("source-role protocol_id required")
    if role not in ROLE_SPLITS:
        raise ValueError(f"unsupported source role: {role}")
    manifest_dir = path.parent if base_dir is None else base_dir
    complete_record = manifest.get("source_complete")
    if not isinstance(complete_record, dict):
        raise ValueError("source_complete checksum reference required")
    _, complete_sha = _resolve_verified_file(
        manifest_dir, complete_record, field="source_complete"
    )
    source_evidence = manifest.get("source_evidence", {})
    if (
        not isinstance(source_evidence, dict)
        or any(not isinstance(item, dict) for item in source_evidence.values())
    ):
        raise ValueError("source-role source_evidence must contain checksum references")
    evidence_hashes = {}
    for name, record in sorted(source_evidence.items()):
        if not isinstance(name, str) or not name:
            raise ValueError("source-role source_evidence name invalid")
        _, evidence_hashes[name] = _resolve_verified_file(
            manifest_dir, record, field=f"source_evidence.{name}"
        )
    records = manifest.get("memberships")
    if not isinstance(records, dict) or set(records) != ROLE_SPLITS[role]:
        raise ValueError(f"{role}: exact membership splits {ROLE_SPLITS[role]} required")
    split_ids: dict[str, frozenset[str]] = {}
    source_hashes: dict[str, str] = {
        "source_complete": complete_sha,
        **{f"evidence_{name}": digest for name, digest in evidence_hashes.items()},
    }
    for split, record in sorted(records.items()):
        if not isinstance(record, dict):
            raise ValueError(f"memberships.{split}: invalid record")
        file_path, source_hashes[f"ids_{split}"] = _resolve_verified_file(
            manifest_dir, record, field=f"memberships.{split}"
        )
        split_ids[split] = _read_ids(file_path)
    for a in split_ids:
        for b in split_ids:
            if a < b and split_ids[a] & split_ids[b]:
                raise ValueError(f"{protocol_id}: {a}/{b} membership overlap")
    label_records = manifest.get("labels", {})
    if not isinstance(label_records, dict):
        raise ValueError("labels must be an object")
    expected_label_splits = {"train", "valid"} if role == "supervised_target" else set()
    if set(label_records) != expected_label_splits:
        raise ValueError(
            f"{role}: only train/valid labels for supervised_target are allowed"
        )
    labels: dict[str, dict[str, int]] = {}
    for split, record in sorted(label_records.items()):
        if not isinstance(record, dict):
            raise ValueError(f"labels.{split}: invalid record")
        label_path, source_hashes[f"labels_{split}"] = _resolve_verified_file(
            manifest_dir, record, field=f"labels.{split}"
        )
        values = _read_labels(label_path)
        if set(values) != split_ids[split]:
            raise ValueError(f"{protocol_id}: incomplete/extra {split} labels")
        labels[split] = values
    pair_record = manifest.get("pairs")
    pair_file: Path | None = None
    if role == "ranking_source":
        if not isinstance(pair_record, dict):
            raise ValueError("ranking source requires a pair file")
        pair_file, source_hashes["pairs"] = _resolve_verified_file(
            manifest_dir, pair_record, field="pairs"
        )
        pair_ids: set[str] = set()
        member_ids: set[str] = set()
        with pair_file.open(encoding="utf-8") as stream:
            for number, line in enumerate(stream, 1):
                pair = json.loads(line)
                if not isinstance(pair, dict):
                    raise ValueError(f"{pair_file}:{number}: invalid pair")
                pid = pair.get("pair_id")
                vulnerable = pair.get("vulnerable_id")
                patched = pair.get("patched_id")
                if not all(isinstance(v, str) and v for v in (pid, vulnerable, patched)):
                    raise ValueError(f"{pair_file}:{number}: invalid pair IDs")
                if pid in pair_ids or vulnerable == patched:
                    raise ValueError(f"{pair_file}:{number}: repeated/degenerate pair")
                pair_ids.add(pid)
                member_ids.update((vulnerable, patched))
        if not pair_ids or member_ids != split_ids["train"]:
            raise ValueError("rank-source pair endpoints != authorized train IDs")
    elif pair_record is not None:
        raise ValueError(f"{role}: pairs not allowed")
    core = {
        "artifact": SOURCE_ROLE_ARTIFACT,
        "dataset": dataset,
        "protocol_id": protocol_id,
        "role": role,
        "sources": source_hashes,
    }
    identity = hashlib.sha256(
        json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return SourceRoleView(
        dataset=dataset,
        protocol_id=protocol_id,
        role=role,
        ids=split_ids,
        labels=labels,
        identity_sha256=identity,
        pair_file=pair_file,
    )
