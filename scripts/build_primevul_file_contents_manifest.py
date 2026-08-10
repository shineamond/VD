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


def canonical_tree_hash(rows: list[dict[str, Any]]) -> str:
    digest = hashlib.sha256()
    for row in rows:
        payload = json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
        digest.update(payload.encode())
    return digest.hexdigest()


def build(
    descriptor_path: Path,
    index_path: Path,
    root: Path,
) -> dict[str, Any]:
    descriptor = json.loads(descriptor_path.read_text(encoding="utf-8"))
    drive_index = json.loads(index_path.read_text(encoding="utf-8"))

    rows: list[dict[str, Any]] = []
    total_bytes = 0
    mime_types: Counter[str] = Counter()
    for item in sorted(drive_index["files"], key=lambda value: value["drive_path"]):
        path = root / item["drive_path"]
        if not path.is_file():
            raise FileNotFoundError(path)

        size_bytes = path.stat().st_size
        total_bytes += size_bytes
        mime_types[item["mime_type"]] += 1
        rows.append(
            {
                "drive_path": item["drive_path"],
                "google_drive_file_id": item["google_drive_file_id"],
                "mime_type": item["mime_type"],
                "size_bytes": size_bytes,
                "sha256": sha256_file(path),
            }
        )

    basenames = [Path(row["drive_path"]).name for row in rows]
    if len(basenames) != len(set(basenames)):
        raise ValueError("duplicate basenames make file-hash fallback ambiguous")

    return {
        "schema_version": 1,
        "manifest_type": "raw_file_tree",
        "dataset": "primevul",
        "release": "v0.1",
        "component": "file_contents",
        "source_google_drive_folder_id": descriptor["source_google_drive_folder_id"],
        "source_repository": descriptor["source_repository"],
        "source_repository_main_commit_observed": descriptor[
            "source_repository_main_commit_observed"
        ],
        "source_descriptor_sha256": sha256_file(descriptor_path),
        "drive_index_sha256": sha256_file(index_path),
        "generator": {
            "path": "scripts/build_primevul_file_contents_manifest.py",
            "version": 1,
        },
        "counts": {
            "files": len(rows),
            "total_bytes": total_bytes,
            "mime_types": dict(sorted(mime_types.items())),
        },
        "tree_sha256": canonical_tree_hash(rows),
        "files": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--descriptor", type=Path, required=True)
    parser.add_argument("--drive-index", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    manifest = build(
        args.descriptor.resolve(),
        args.drive_index.resolve(),
        args.root.resolve(),
    )
    payload = json.dumps(manifest, indent=2, sort_keys=True) + "\n"

    if args.check:
        current = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
        if current != payload:
            raise SystemExit(f"file-contents manifest is stale: {args.output}")
        print(f"PrimeVul file-contents manifest: PASS ({args.output})")
        return

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(payload, encoding="utf-8", newline="\n")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
