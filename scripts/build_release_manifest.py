#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    raise TypeError(f"unsupported JSON value type: {type(value).__name__}")


def summarize_object_rows(
    values: list[dict[str, Any]] | Any,
) -> dict[str, dict[str, Any]]:
    present: Counter[str] = Counter()
    nulls: Counter[str] = Counter()
    types: dict[str, set[str]] = {}
    for value in values:
        if not isinstance(value, dict):
            raise ValueError("expected JSON object while summarizing fields")
        for field, item in value.items():
            present[field] += 1
            if item is None:
                nulls[field] += 1
            types.setdefault(field, set()).add(json_type(item))
    return {
        field: {
            "present_rows": present[field],
            "null_rows": nulls[field],
            "types": sorted(types[field]),
        }
        for field in sorted(present)
    }


def scan_jsonl(
    path: Path, *, allow_blank_lines: bool = False
) -> tuple[int, dict[str, dict[str, Any]], int, int]:
    rows = 0
    physical_lines = 0
    blank_lines = 0
    present: Counter[str] = Counter()
    nulls: Counter[str] = Counter()
    types: dict[str, set[str]] = {}
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            physical_lines += 1
            if not line.strip():
                blank_lines += 1
                if allow_blank_lines:
                    continue
                raise ValueError(f"{path}:{line_number}: blank line is not allowed")
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"invalid JSON at {path}:{line_number}: {exc}"
                ) from exc
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number}: expected JSON object")
            rows += 1
            for field, item in value.items():
                present[field] += 1
                if item is None:
                    nulls[field] += 1
                types.setdefault(field, set()).add(json_type(item))
    fields = {
        field: {
            "present_rows": present[field],
            "null_rows": nulls[field],
            "types": sorted(types[field]),
        }
        for field in sorted(present)
    }
    return rows, fields, physical_lines, blank_lines


def scan_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    result: dict[str, Any] = {"json_top_level_type": json_type(value)}
    if isinstance(value, dict):
        result["entries"] = len(value)
        object_values = [
            item for item in value.values() if isinstance(item, dict)
        ]
        if object_values:
            if len(object_values) != len(value):
                raise ValueError(
                    f"{path}: mixed object/non-object values are unsupported "
                    "for field statistics"
                )
            result["value_fields"] = summarize_object_rows(object_values)
    elif isinstance(value, list):
        result["entries"] = len(value)
        if value and all(isinstance(item, dict) for item in value):
            result["fields"] = summarize_object_rows(value)
    return result


def infer_format(name: str) -> str | None:
    suffix = Path(name).suffix.lower()
    if suffix == ".jsonl":
        return "jsonl"
    if suffix == ".json":
        return "json"
    return None


def normalize_file_spec(name: str, value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        return {
            "google_drive_file_id": value,
            "format": infer_format(name),
            "allow_blank_lines": False,
            "explicit_serialization": False,
        }
    if not isinstance(value, dict):
        raise ValueError(
            f"{name}: file descriptor must be a Google Drive id string or object"
        )
    allowed = {"google_drive_file_id", "format", "allow_blank_lines"}
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"{name}: unsupported file descriptor fields: {sorted(unknown)}")
    drive_id = value.get("google_drive_file_id")
    if not isinstance(drive_id, str) or not drive_id:
        raise ValueError(f"{name}: google_drive_file_id must be a non-empty string")
    file_format = value.get("format", infer_format(name))
    if file_format not in {"json", "jsonl", None}:
        raise ValueError(f"{name}: unsupported format {file_format!r}")
    allow_blank_lines = value.get("allow_blank_lines", False)
    if not isinstance(allow_blank_lines, bool):
        raise ValueError(f"{name}: allow_blank_lines must be boolean")
    if allow_blank_lines and file_format != "jsonl":
        raise ValueError(
            f"{name}: allow_blank_lines is only valid for format='jsonl'"
        )
    return {
        "google_drive_file_id": drive_id,
        "format": file_format,
        "allow_blank_lines": allow_blank_lines,
        "explicit_serialization": True,
    }


def build_manifest(descriptor: dict[str, Any], raw_dir: Path) -> dict[str, Any]:
    file_entries: dict[str, Any] = {}
    classification_total = 0
    classification_files = set(descriptor["classification_files"])

    for name, raw_spec in sorted(descriptor["files"].items()):
        path = raw_dir / name
        if not path.is_file():
            raise FileNotFoundError(path)
        spec = normalize_file_spec(name, raw_spec)
        entry: dict[str, Any] = {
            "google_drive_file_id": spec["google_drive_file_id"],
            "sha256": sha256_file(path),
            "size_bytes": path.stat().st_size,
        }
        file_format = spec["format"]
        if file_format == "jsonl":
            rows, fields, physical_lines, blank_lines = scan_jsonl(
                path,
                allow_blank_lines=spec["allow_blank_lines"],
            )
            entry["rows"] = rows
            entry["fields"] = fields
            if spec["explicit_serialization"]:
                entry["serialization"] = "jsonl"
                entry["physical_lines"] = physical_lines
                entry["blank_lines"] = blank_lines
                entry["json_object_rows"] = rows
            if name in classification_files:
                classification_total += rows
        elif file_format == "json":
            entry.update(scan_json(path))
        file_entries[name] = entry

    manifest = {
        "schema_version": 2,
        "manifest_type": "raw_release",
        "dataset": descriptor["dataset"],
        "release": descriptor["release"],
        "download_tool": descriptor["download_tool"],
        "source_repository": descriptor["source_repository"],
        "source_repository_main_commit_observed": descriptor[
            "source_repository_main_commit_observed"
        ],
    }
    if "source_google_drive_folder_id" in descriptor:
        manifest["source_google_drive_folder_id"] = descriptor[
            "source_google_drive_folder_id"
        ]
    manifest.update(
        {
            "classification_rows_total": classification_total,
            "files": file_entries,
            "excluded_upstream_paths": descriptor.get("excluded_upstream_paths", []),
            "separately_managed_upstream_paths": descriptor.get(
                "separately_managed_upstream_paths", []
            ),
            "notes": descriptor.get("notes", []),
        }
    )
    return manifest


def serialize(value: dict[str, Any]) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build a deterministic raw-release manifest from exact local bytes."
    )
    parser.add_argument("--descriptor", type=Path, required=True)
    parser.add_argument("--raw-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    descriptor = json.loads(args.descriptor.read_text(encoding="utf-8"))
    manifest = build_manifest(descriptor, args.raw_dir.resolve())
    manifest["source_descriptor_sha256"] = sha256_file(args.descriptor.resolve())
    manifest["generator"] = {
        "path": "scripts/build_release_manifest.py",
        "version": 3,
    }
    payload = serialize(manifest)

    if args.check:
        current = (
            args.output.read_text(encoding="utf-8")
            if args.output.exists()
            else ""
        )
        if current != payload:
            raise SystemExit(f"release manifest is stale: {args.output}")
        print(f"Release manifest: PASS ({args.output})")
        return

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(payload, encoding="utf-8", newline="\n")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
