#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from jsonschema import Draft202012Validator

ADAPTER_NAME = "primevul"
ADAPTER_VERSION = 2
ADAPTER_MANIFEST_SCHEMA_VERSION = 2
ROOT = Path(__file__).resolve().parents[2]
CANONICAL_SCHEMA = ROOT / "schemas/canonical_sample_v2.schema.json"
PAIR_SCHEMA = ROOT / "schemas/primevul_pair_relation_v1.schema.json"
SPLITS = ("train", "valid", "test")
CLASSIFICATION_FILES = {split: f"primevul_{split}.jsonl" for split in SPLITS}
PAIRED_FILES = {split: f"primevul_{split}_paired.jsonl" for split in SPLITS}
REQUIRED_RAW_FIELDS = {"project": str, "commit_id": str, "target": int, "func": str, "hash": int, "idx": int}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_record(path: Path) -> dict[str, Any]:
    return {"size_bytes": path.stat().st_size, "sha256": sha256_file(path)}


def iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON at {path}:{line_number}: {exc}") from exc
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number}: expected JSON object")
            yield value


def normalize_cwe(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
        raise ValueError(f"unsupported cwe value: {value!r}")
    return list(dict.fromkeys(item for item in values if item))


def normalize_nullable_string(value: Any) -> str | None:
    if value in (None, "", "None"):
        return None
    if not isinstance(value, str):
        raise ValueError(f"expected nullable string, got {value!r}")
    return value


def language_from_filename(name: str | None) -> str | None:
    if not name:
        return None
    suffix = Path(name).suffix.lower()
    if suffix == ".c":
        return "c"
    if suffix in {".cc", ".cpp", ".cxx", ".c++", ".cp"}:
        return "cpp"
    return None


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
            raise ValueError(f"{source}:{line_number}: {field!r} has type {type(value).__name__}, expected {expected_type.__name__}")
    if sample["target"] not in (0, 1):
        raise ValueError(f"{source}:{line_number}: target must be 0 or 1")


def load_release_manifest(path: Path, input_dir: Path, release: str, expected_names: set[str]) -> dict[str, Any]:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("manifest_type") != "raw_release" or manifest.get("dataset") != "primevul" or manifest.get("release") != release:
        raise ValueError(f"release manifest must identify PrimeVul {release}")
    entries = manifest.get("files", {})
    if set(entries) != expected_names:
        raise ValueError(f"{release} release manifest file set mismatch: {sorted(entries)}")
    for name in sorted(expected_names):
        actual = file_record(input_dir / name)
        declared = entries[name]
        if actual["size_bytes"] != declared.get("size_bytes") or actual["sha256"] != declared.get("sha256"):
            raise ValueError(f"raw release mismatch for {name}: declared={declared}, actual={actual}")
    return manifest


def load_v01(v01_dir: Path) -> dict[int, tuple[str, dict[str, Any]]]:
    by_idx: dict[int, tuple[str, dict[str, Any]]] = {}
    for split in SPLITS:
        for row in iter_jsonl(v01_dir / CLASSIFICATION_FILES[split]):
            idx = row["idx"]
            if idx in by_idx:
                raise ValueError(f"duplicate v0.1 classification idx: {idx}")
            by_idx[idx] = (split, row)
    return by_idx


def enriched_meta(original: dict[str, Any], v01: dict[str, Any] | None, file_info: dict[str, Any] | None) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    cwe = normalize_cwe(original.get("cwe"))
    if v01 is not None:
        cwe = list(dict.fromkeys(cwe + normalize_cwe(v01.get("cwe"))))
    if cwe:
        meta["cwe"] = cwe
    if v01 is not None:
        cve = normalize_nullable_string(v01.get("cve"))
        if cve:
            meta["cve"] = [cve]
    if file_info is not None:
        path = normalize_nullable_string(file_info.get("project_file_path"))
        if path:
            meta["file_path"] = path
        language = language_from_filename(normalize_nullable_string(file_info.get("file_name")) or path)
        if language:
            meta["language"] = language
        if isinstance(file_info.get("start_line"), int):
            meta["start_line"] = file_info["start_line"]
        if isinstance(file_info.get("end_line"), int):
            meta["end_line"] = file_info["end_line"]
    return meta


def canonicalize(original: dict[str, Any], split: str, v01: dict[str, Any] | None = None, file_info: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": sample_id(original),
        "dataset": "primevul",
        "project": original["project"],
        "commit_id": original["commit_id"],
        "code": original["func"],
        "label": original["target"],
        "orig_split": split,
        "meta": enriched_meta(original, v01, file_info),
    }


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]], schema: Path | None = None) -> tuple[int, str]:
    validator = Draft202012Validator(json.loads(schema.read_text(encoding="utf-8"))) if schema else None
    path.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    count = 0
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("wb") as handle:
        for row in rows:
            if validator:
                errors = list(validator.iter_errors(row))
                if errors:
                    raise ValueError(f"schema validation failed for {row.get('id')}: {errors[0].message}")
            payload = (json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
            handle.write(payload)
            digest.update(payload)
            count += 1
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    return count, digest.hexdigest()


def build_classification(original_dir: Path, v01_dir: Path, output_dir: Path) -> tuple[dict[int, dict[str, Any]], dict[str, Any], dict[str, Any]]:
    v01_by_idx = load_v01(v01_dir)
    file_info = json.loads((v01_dir / "file_info.json").read_text(encoding="utf-8"))
    if not isinstance(file_info, dict):
        raise ValueError("file_info.json must be a JSON object")
    by_idx: dict[int, dict[str, Any]] = {}
    stats: dict[str, Any] = {}
    audit = Counter()
    language = Counter()
    unresolved = Counter()
    unmatched = Counter()
    original_ids: set[int] = set()

    for split in SPLITS:
        labels: Counter[int] = Counter()
        rows: list[dict[str, Any]] = []
        matched = 0
        for line_number, original in enumerate(iter_jsonl(original_dir / CLASSIFICATION_FILES[split]), 1):
            validate_raw_sample(original, source=CLASSIFICATION_FILES[split], line_number=line_number)
            idx = original["idx"]
            if idx in original_ids:
                raise ValueError(f"duplicate original classification idx across splits: {idx}")
            original_ids.add(idx)
            by_idx[idx] = original
            labels[original["target"]] += 1
            item = v01_by_idx.get(idx)
            v01 = None
            fi = None
            if item is not None:
                v01_split, v01 = item
                if v01_split != split:
                    raise ValueError(f"v0.1 split mismatch for idx={idx}: {split} != {v01_split}")
                for field in ("target", "project", "func"):
                    if original[field] != v01[field]:
                        raise ValueError(f"v0.1 mismatch for idx={idx} field={field}")
                matched += 1
                audit["matched_v0.1"] += 1
                audit["commit_id_equal"] += original["commit_id"] == v01["commit_id"]
                audit["commit_id_string_mismatch"] += original["commit_id"] != v01["commit_id"]
                audit["original_hash_equals_v0.1_func_hash"] += original["hash"] == v01["func_hash"]
                fi = file_info.get(str(v01["func_hash"]))
                if fi is not None:
                    audit["file_info_match"] += 1
                    if normalize_nullable_string(v01.get("file_name")) and v01["file_name"] != fi.get("file_name"):
                        raise ValueError(f"file_info file_name mismatch for idx={idx}")
                    if v01.get("file_hash") is not None and v01["file_hash"] != fi.get("file_hash"):
                        raise ValueError(f"file_info file_hash mismatch for idx={idx}")
            else:
                unmatched[split] += 1
            row = canonicalize(original, split, v01, fi)
            if "language" in row["meta"]:
                language[row["meta"]["language"]] += 1
            elif item is None:
                unresolved["unmatched_v0.1"] += 1
            elif fi is None:
                unresolved["no_file_info"] += 1
            else:
                suffix = Path(str(fi.get("file_name") or fi.get("project_file_path") or "")).suffix.lower()
                if suffix in {".h", ".hh", ".hpp", ".hxx"}:
                    unresolved["header_extension_ambiguous"] += 1
                else:
                    unresolved["unsupported_or_missing_extension"] += 1
            rows.append(row)
        out = output_dir / "canonical" / CLASSIFICATION_FILES[split]
        count, sha = write_jsonl(out, rows, CANONICAL_SCHEMA)
        stats[split] = {"rows": count, "matched_v0.1": matched, "unmatched_original": count - matched, "labels": {str(k): labels[k] for k in sorted(labels)}, "sha256": sha, "path": out.relative_to(output_dir).as_posix()}

    v01_only = sorted(set(v01_by_idx) - original_ids)
    if v01_only:
        raise ValueError(f"v0.1 classification rows absent from original: {len(v01_only)}; first={v01_only[:5]}")
    audit_summary = {
        **dict(sorted(audit.items())),
        "unmatched_original": sum(unmatched.values()),
        "v0.1_only": 0,
        "ambiguous_matches": 0,
        "file_info_entries": len(file_info),
        "language_counts": dict(sorted(language.items())),
        "language_unresolved_counts": dict(sorted(unresolved.items())),
    }
    return by_idx, stats, audit_summary


def format_metadata_join_manifest(audit: dict[str, Any]) -> dict[str, Any]:
    return {
        "direction": "original_left_join_v0.1",
        "key": "idx",
        "rows": {
            "matched_v0.1": audit["matched_v0.1"],
            "unmatched_original": audit["unmatched_original"],
            "v0.1_only": audit["v0.1_only"],
            "ambiguous_matches": audit["ambiguous_matches"],
        },
        "commit_id": {
            "equal": audit["commit_id_equal"],
            "string_mismatch": audit["commit_id_string_mismatch"],
        },
        "hash": {
            "original_equals_v0.1_func_hash": audit["original_hash_equals_v0.1_func_hash"],
        },
        "file_info": {
            "entries": audit["file_info_entries"],
            "matched": audit["file_info_match"],
        },
        "language": {
            "resolved_counts": audit["language_counts"],
            "unresolved_counts": audit["language_unresolved_counts"],
        },
    }


def build_pairs(original_dir: Path, output_dir: Path, by_idx: dict[int, dict[str, Any]]) -> dict[str, Any]:
    stats: dict[str, Any] = {}
    for split in SPLITS:
        filename = PAIRED_FILES[split]
        raw_rows = list(iter_jsonl(original_dir / filename))
        if len(raw_rows) % 2:
            raise ValueError(f"paired file must have an even number of rows: {filename}")
        relations: list[dict[str, Any]] = []
        for offset in range(0, len(raw_rows), 2):
            vulnerable, patched = raw_rows[offset], raw_rows[offset + 1]
            validate_raw_sample(vulnerable, source=filename, line_number=offset + 1)
            validate_raw_sample(patched, source=filename, line_number=offset + 2)
            if (vulnerable["target"], patched["target"]) != (1, 0):
                raise ValueError(f"pair {filename}:{offset // 2} is not ordered (1,0)")
            for raw in (vulnerable, patched):
                if raw["idx"] not in by_idx or by_idx[raw["idx"]] != raw:
                    raise ValueError(f"paired row does not exactly match original classification row: idx={raw['idx']}")
            relations.append({"pair_id": f"primevul_{split}_pair_{offset // 2:06d}", "dataset": "primevul", "orig_split": split, "source_pair_ordinal": offset // 2, "vulnerable_id": sample_id(vulnerable), "patched_id": sample_id(patched)})
        out = output_dir / "pairs" / f"primevul_{split}_pairs.jsonl"
        count, sha = write_jsonl(out, relations)
        stats[split] = {"pairs": count, "rows": len(raw_rows), "sha256": sha, "path": out.relative_to(output_dir).as_posix()}
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Canonicalize PrimeVul original and enrich sparse metadata from audited v0.1.")
    parser.add_argument("--original-dir", type=Path, required=True)
    parser.add_argument("--v01-dir", type=Path, required=True)
    parser.add_argument("--original-release-manifest", type=Path, required=True)
    parser.add_argument("--v01-release-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    original_dir = args.original_dir.resolve()
    v01_dir = args.v01_dir.resolve()
    output_dir = args.output_dir.resolve()
    original_names = set(CLASSIFICATION_FILES.values()) | set(PAIRED_FILES.values())
    v01_names = original_names | {"file_info.json"}
    load_release_manifest(args.original_release_manifest.resolve(), original_dir, "original", original_names)
    load_release_manifest(args.v01_release_manifest.resolve(), v01_dir, "v0.1", v01_names)
    output_dir.mkdir(parents=True, exist_ok=True)
    by_idx, classification, metadata_join = build_classification(original_dir, v01_dir, output_dir)
    pairs = build_pairs(original_dir, output_dir, by_idx)
    manifest = {
        "schema_version": ADAPTER_MANIFEST_SCHEMA_VERSION,
        "manifest_type": "adapter_run",
        "adapter": {"name": ADAPTER_NAME, "version": ADAPTER_VERSION},
        "dataset": "primevul",
        "source_release_manifest_sha256": {"original": sha256_file(args.original_release_manifest.resolve()), "v0.1": sha256_file(args.v01_release_manifest.resolve())},
        "canonical_schema_sha256": sha256_file(CANONICAL_SCHEMA),
        "pair_schema_sha256": sha256_file(PAIR_SCHEMA),
        "metadata_join": format_metadata_join_manifest(metadata_join),
        "classification": classification,
        "pairs": pairs,
        "total_classification_rows": len(by_idx),
        "invariants": {"original_controls_code_label_split_commit": True, "v0.1_is_metadata_enrichment_only": True, "canonical_meta_is_sparse": True},
    }
    manifest_path = output_dir / "adapter_manifest.json"
    tmp = manifest_path.with_name(manifest_path.name + ".tmp")
    tmp.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, manifest_path)
    print(json.dumps({"status": "PASS", "output_dir": str(output_dir), "classification_rows": len(by_idx), "matched_v0.1": metadata_join["matched_v0.1"]}, sort_keys=True))


if __name__ == "__main__":
    main()
