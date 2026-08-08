#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scan_jsonl(path: Path) -> tuple[int, list[str]]:
    fields: set[str] = set()
    rows = 0
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON at {path}:{line_number}: {exc}") from exc
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number}: expected JSON object")
            fields.update(value)
            rows += 1
    return rows, sorted(fields)


def build_manifest(descriptor: dict[str, Any], raw_dir: Path) -> dict[str, Any]:
    file_entries: dict[str, Any] = {}
    field_inventory: set[str] = set()
    classification_total = 0
    classification_files = set(descriptor["classification_files"])

    for name, drive_id in sorted(descriptor["files"].items()):
        path = raw_dir / name
        if not path.is_file():
            raise FileNotFoundError(path)
        rows, fields = scan_jsonl(path)
        field_inventory.update(fields)
        if name in classification_files:
            classification_total += rows
        file_entries[name] = {
            "google_drive_file_id": drive_id,
            "rows": rows,
            "sha256": sha256_file(path),
            "size_bytes": path.stat().st_size,
        }

    return {
        "schema_version": 1,
        "manifest_type": "raw_release",
        "dataset": descriptor["dataset"],
        "release": descriptor["release"],
        "download_tool": descriptor["download_tool"],
        "source_repository": descriptor["source_repository"],
        "source_repository_main_commit_observed": descriptor["source_repository_main_commit_observed"],
        "source_google_drive_folder_id": descriptor["source_google_drive_folder_id"],
        "field_inventory": sorted(field_inventory),
        "classification_rows_total": classification_total,
        "files": file_entries,
        "notes": descriptor.get("notes", []),
    }


def serialize(value: dict[str, Any]) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Build a deterministic raw-release manifest from exact local bytes.")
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
        "version": 1,
    }
    payload = serialize(manifest)

    if args.check:
        current = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
        if current != payload:
            raise SystemExit(f"release manifest is stale: {args.output}")
        print(f"Release manifest: PASS ({args.output})")
        return

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(payload, encoding="utf-8", newline="\n")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
