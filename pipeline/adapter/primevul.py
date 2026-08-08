#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

ADAPTER_NAME = "primevul"
ADAPTER_VERSION = 1
ADAPTER_MANIFEST_SCHEMA_VERSION = 1
ROOT = Path(__file__).resolve().parents[2]
CANONICAL_SCHEMA = ROOT / "schemas/canonical_sample_v1.schema.json"
PAIR_SCHEMA = ROOT / "schemas/primevul_pair_relation_v1.schema.json"
CLASSIFICATION_FILES = {
    "train": "primevul_train.jsonl",
    "valid": "primevul_valid.jsonl",
    "test": "primevul_test.jsonl",
}
PAIRED_FILES = {
    "train": "primevul_train_paired.jsonl",
    "valid": "primevul_valid_paired.jsonl",
    "test": "primevul_test_paired.jsonl",
}
REQUIRED_RAW_FIELDS = {
    "project": str,
    "commit_id": str,
    "target": int,
    "func": str,
    "hash": int,
    "idx": int,
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_record(path: Path) -> dict[str, Any]:
    return {"size_bytes": path.stat().st_size, "sha256": sha256_file(path)}


def canonical_json_bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def raw_object_digest(value: dict[str, Any]) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def normalize_cwe(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, list) and all(isinstance(item, str) for item in value):
        values = value
    else:
        raise ValueError(f"unsupported cwe value: {value!r}")
    return list(dict.fromkeys(item for item in values if item))


def sample_id(sample: dict[str, Any]) -> str:
    return f"primevul_{sample['idx']}"


def validate_raw_sample(sample: dict[str, Any], *, source: str, line_number: int) -> None:
    for field, expected_type in REQUIRED_RAW_FIELDS.items():
        if field not in sample:
            raise ValueError(f"{source}:{line_number}: missing required field {field!r}")
        value = sample[field]
        if expected_type is int and isinstance(value, bool):
            raise ValueError(f"{source}:{line_number}: {field!r} must be int, not bool")
        if not isinstance(value, expected_type):
            raise ValueError(
                f"{source}:{line_number}: {field!r} has type {type(value).__name__}, "
                f"expected {expected_type.__name__}"
            )
    if sample["target"] not in (0, 1):
        raise ValueError(f"{source}:{line_number}: target must be 0 or 1")


def canonicalize(sample: dict[str, Any], split: str) -> dict[str, Any]:
    return {
        "id": sample_id(sample),
        "dataset": "primevul",
        "project": sample["project"],
        "commit_id": sample["commit_id"],
        "func_name": None,
        "func_name_source": None,
        "language": None,
        "code": sample["func"],
        "label": sample["target"],
        "line_labels": None,
        "orig_split": split,
        "meta": {
            "file_path": None,
            "cwe": normalize_cwe(sample.get("cwe")),
            "primevul_original_idx": sample["idx"],
            "primevul_hash": str(sample["hash"]),
            "big_vul_idx": sample.get("big_vul_idx"),
            "source_dataset": sample.get("dataset"),
            "message": sample.get("message"),
            "size": sample.get("size"),
            "raw_cwe": sample.get("cwe"),
        },
    }


def load_release_manifest(path: Path, input_dir: Path) -> dict[str, Any]:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("manifest_type") != "raw_release":
        raise ValueError("release manifest_type must be 'raw_release'")
    if manifest.get("dataset") != "primevul" or manifest.get("release") != "original":
        raise ValueError("release manifest must identify PrimeVul original release")
    entries = manifest.get("files", {})
    expected_names = set(CLASSIFICATION_FILES.values()) | set(PAIRED_FILES.values())
    if set(entries) != expected_names:
        raise ValueError(f"release manifest file set mismatch: {sorted(entries)}")
    for name in sorted(expected_names):
        path_on_disk = input_dir / name
        if not path_on_disk.is_file():
            raise FileNotFoundError(path_on_disk)
        actual = file_record(path_on_disk)
        declared = entries[name]
        if actual["size_bytes"] != declared.get("size_bytes") or actual["sha256"] != declared.get("sha256"):
            raise ValueError(f"raw release mismatch for {name}: declared={declared}, actual={actual}")
    return manifest


def iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON at {path}:{line_number}: {exc}") from exc


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> tuple[int, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    count = 0
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("wb") as handle:
        for row in rows:
            payload = (json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
            handle.write(payload)
            digest.update(payload)
            count += 1
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    return count, digest.hexdigest()


def build_classification(input_dir: Path, output_dir: Path) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    by_idx: dict[str, dict[str, Any]] = {}
    stats: dict[str, Any] = {}
    for split, filename in CLASSIFICATION_FILES.items():
        src = input_dir / filename
        labels: Counter[int] = Counter()
        rows: list[dict[str, Any]] = []
        for line_number, raw in enumerate(iter_jsonl(src), 1):
            validate_raw_sample(raw, source=filename, line_number=line_number)
            key = str(raw["idx"])
            if key in by_idx:
                raise ValueError(f"duplicate PrimeVul classification idx across splits: {key}")
            by_idx[key] = raw
            labels[int(raw["target"])] += 1
            rows.append(canonicalize(raw, split))
        out = output_dir / "canonical" / f"primevul_{split}.jsonl"
        count, sha = write_jsonl(out, rows)
        stats[split] = {"rows": count, "labels": {str(k): labels[k] for k in sorted(labels)}, "sha256": sha, "path": out.relative_to(output_dir).as_posix()}
    return by_idx, stats

def build_pairs(input_dir: Path, output_dir: Path, by_idx: dict[str, dict[str, Any]]) -> dict[str, Any]:
    stats: dict[str, Any] = {}
    for split, filename in PAIRED_FILES.items():
        raw_rows = list(iter_jsonl(input_dir / filename))
        if len(raw_rows) % 2:
            raise ValueError(f"paired file must have an even number of rows: {filename}")
        relations: list[dict[str, Any]] = []
        for pair_index in range(0, len(raw_rows), 2):
            vulnerable = raw_rows[pair_index]
            patched = raw_rows[pair_index + 1]
            validate_raw_sample(vulnerable, source=filename, line_number=pair_index + 1)
            validate_raw_sample(patched, source=filename, line_number=pair_index + 2)
            if (vulnerable["target"], patched["target"]) != (1, 0):
                raise ValueError(f"pair {filename}:{pair_index // 2} is not ordered (1,0)")
            for raw in (vulnerable, patched):
                key = str(raw["idx"])
                if key not in by_idx or by_idx[key] != raw:
                    raise ValueError(f"paired row does not exactly match classification row: idx={key}")
            relations.append({
                "pair_id": f"primevul_{split}_pair_{pair_index // 2:06d}",
                "dataset": "primevul",
                "orig_split": split,
                "source_pair_ordinal": pair_index // 2,
                "vulnerable_id": sample_id(vulnerable),
                "patched_id": sample_id(patched),
            })
        out = output_dir / "pairs" / f"primevul_{split}_pairs.jsonl"
        count, sha = write_jsonl(out, relations)
        stats[split] = {"pairs": count, "rows": len(raw_rows), "sha256": sha, "path": out.relative_to(output_dir).as_posix()}
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Canonicalize the PrimeVul original release without dropping samples.")
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--release-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    input_dir = args.input_dir.resolve()
    output_dir = args.output_dir.resolve()
    release_manifest = load_release_manifest(args.release_manifest.resolve(), input_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    by_idx, classification = build_classification(input_dir, output_dir)
    pairs = build_pairs(input_dir, output_dir, by_idx)
    manifest = {
        "schema_version": ADAPTER_MANIFEST_SCHEMA_VERSION,
        "manifest_type": "adapter_run",
        "adapter": {"name": ADAPTER_NAME, "version": ADAPTER_VERSION},
        "dataset": "primevul",
        "source_release": "original",
        "source_release_manifest_sha256": sha256_file(args.release_manifest.resolve()),
        "canonical_schema_sha256": sha256_file(CANONICAL_SCHEMA),
        "pair_schema_sha256": sha256_file(PAIR_SCHEMA),
        "classification": classification,
        "pairs": pairs,
        "total_classification_rows": len(by_idx),
        "notes": ["language intentionally unresolved in adapter version 1", "func_name intentionally unresolved in adapter version 1"],
    }
    manifest_path = output_dir / "adapter_manifest.json"
    tmp = manifest_path.with_name(manifest_path.name + ".tmp")
    tmp.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, manifest_path)
    print(json.dumps({"status": "PASS", "output_dir": str(output_dir), "manifest": str(manifest_path), "classification_rows": len(by_idx)}, sort_keys=True))


if __name__ == "__main__":
    main()
