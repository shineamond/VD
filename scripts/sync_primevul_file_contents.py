#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import requests
from gdown.download_folder import _parse_embedded_folder_view

FOLDER_MIME = "application/vnd.google-apps.folder"
DOWNLOAD_URL = "https://drive.usercontent.google.com/download"


def list_project(folder: tuple[str, str, str]) -> tuple[str, list[tuple[str, str, str]]]:
    folder_id, name, mime = folder
    if mime != FOLDER_MIME:
        raise ValueError(f"unexpected non-folder at file_contents root: {folder}")
    session = requests.Session()
    child_name, children = _parse_embedded_folder_view(session, folder_id)
    if child_name != name:
        raise ValueError(f"folder name mismatch: root={name!r}, child={child_name!r}")
    return name, children


def list_tree(folder_id: str, workers: int) -> list[dict[str, str]]:
    session = requests.Session()
    root_name, root_children = _parse_embedded_folder_view(session, folder_id)
    if root_name != "file_contents":
        raise ValueError(f"expected file_contents root, got {root_name!r}")
    rows: list[dict[str, str]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(list_project, child) for child in root_children]
        for future in as_completed(futures):
            project, children = future.result()
            for file_id, name, mime in children:
                if mime == FOLDER_MIME:
                    raise ValueError(f"nested folder is unsupported: {project}/{name}")
                rows.append({
                    "drive_path": f"{project}/{name}",
                    "google_drive_file_id": file_id,
                    "mime_type": mime,
                })
    rows.sort(key=lambda row: row["drive_path"])
    paths = [row["drive_path"] for row in rows]
    if len(paths) != len(set(paths)):
        raise ValueError("duplicate Google Drive tree paths")
    basenames = [Path(path).name for path in paths]
    if len(basenames) != len(set(basenames)):
        raise ValueError(
            "duplicate Google Drive file basenames; "
            "file_hash fallback would be ambiguous"
        )
    return rows


def download_one(row: dict[str, str], output_dir: Path, retries: int) -> tuple[str, int, str]:
    rel = Path(row["drive_path"])
    target = output_dir / rel
    if target.is_file() and target.stat().st_size > 0:
        return row["drive_path"], target.stat().st_size, "existing"
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".part")
    error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            with requests.get(
                DOWNLOAD_URL,
                params={
                    "id": row["google_drive_file_id"],
                    "export": "download",
                    "confirm": "t",
                },
                stream=True,
                timeout=(20, 120),
            ) as response:
                response.raise_for_status()
                content_type = response.headers.get("content-type", "")
                if "text/html" in content_type.lower():
                    raise RuntimeError(f"unexpected HTML response for {row['drive_path']}")
                with tmp.open("wb") as handle:
                    for chunk in response.iter_content(chunk_size=1024 * 1024):
                        if chunk:
                            handle.write(chunk)
                    handle.flush()
                    os.fsync(handle.fileno())
            if tmp.stat().st_size <= 0:
                raise RuntimeError(f"empty download: {row['drive_path']}")
            os.replace(tmp, target)
            return row["drive_path"], target.stat().st_size, "downloaded"
        except Exception as exc:  # acquisition retry, not semantic retry
            error = exc
            tmp.unlink(missing_ok=True)
            if attempt < retries:
                time.sleep(min(2 ** (attempt - 1), 8))
    raise RuntimeError(f"failed to download {row['drive_path']}: {error}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Acquire PrimeVul v0.1 file_contents from its pinned "
            "Google Drive folder."
        )
    )
    parser.add_argument("--folder-id", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--index-output", type=Path)
    parser.add_argument("--list-workers", type=int, default=24)
    parser.add_argument("--download-workers", type=int, default=16)
    parser.add_argument("--retries", type=int, default=4)
    parser.add_argument("--index-only", action="store_true")
    args = parser.parse_args()

    rows = list_tree(args.folder_id, args.list_workers)
    if args.index_output:
        args.index_output.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {"schema_version": 1, "files": rows},
            indent=2,
            sort_keys=True,
        ) + "\n"
        args.index_output.write_text(payload, encoding="utf-8")
    print(
        json.dumps({"remote_files": len(rows), "status": "INDEXED"}, sort_keys=True),
        flush=True,
    )
    if args.index_only:
        return

    args.output_dir.mkdir(parents=True, exist_ok=True)
    counts = {"downloaded": 0, "existing": 0}
    total_bytes = 0
    with ThreadPoolExecutor(max_workers=args.download_workers) as pool:
        futures = [
            pool.submit(download_one, row, args.output_dir, args.retries)
            for row in rows
        ]
        for completed, future in enumerate(as_completed(futures), 1):
            _, size, mode = future.result()
            counts[mode] += 1
            total_bytes += size
            if completed % 250 == 0 or completed == len(rows):
                print(
                    json.dumps(
                        {"completed": completed, "files": len(rows), **counts},
                        sort_keys=True,
                    ),
                    flush=True,
                )
    print(
        json.dumps(
            {
                "status": "PASS",
                "files": len(rows),
                "total_bytes": total_bytes,
                **counts,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
