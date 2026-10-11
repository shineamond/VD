from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.checkout_clusters import object_store_path
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.checkout_clusters import object_store_path


ARTIFACT = {"name": "git_commit_acquisition_portable", "version": 1}
SCHEMA_VERSION = 1


def semantic_key(row: dict[str, Any]) -> tuple[str, str]:
    return row["repository_context"], row["event_commit_id"]


def validate_input_artifact(input_dir: Path) -> tuple[Path, dict[str, Any]]:
    rows_path = input_dir / "git_commit_acquisition.jsonl"
    summary_path = input_dir / "summary.json"
    complete_path = input_dir / "_COMPLETE.json"
    if not all(path.is_file() for path in (rows_path, summary_path, complete_path)):
        raise ValueError(f"incomplete acquisition artifact: {input_dir}")

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if complete.get("rows_sha256") != sha256_file(rows_path):
        raise ValueError("input acquisition rows checksum mismatch")
    if complete.get("summary_sha256") != sha256_file(summary_path):
        raise ValueError("input acquisition summary checksum mismatch")
    return rows_path, summary


def normalize_acquisition(
    *,
    input_dir: Path,
    cache_root: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)

    rows_path, input_summary = validate_input_artifact(input_dir)
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for row in iter_jsonl(rows_path):
        key = semantic_key(row)
        if key in seen:
            raise ValueError(f"duplicate acquisition semantic key: {key}")
        seen.add(key)

        expected_store = object_store_path(cache_root, key[0]).resolve()
        raw_store = row.get("object_store_path")
        if not isinstance(raw_store, str) or not raw_store:
            raise ValueError(f"acquisition row missing object_store_path: {key}")
        actual_store = Path(raw_store).resolve()
        if actual_store != expected_store:
            raise ValueError(
                f"acquisition object-store path mismatch for {key}: "
                f"{actual_store} != {expected_store}"
            )

        normalized = dict(row)
        normalized.pop("object_store_path", None)
        normalized["object_store_key"] = expected_store.relative_to(
            cache_root.resolve()
        ).as_posix()
        rows.append(normalized)

    rows.sort(key=semantic_key)
    output_dir.mkdir(parents=True)
    output_rows = output_dir / "git_commit_acquisition.jsonl"
    row_count, rows_sha = write_jsonl(output_rows, rows)
    status = Counter(str(row.get("status")) for row in rows)

    source_inputs = input_summary.get("inputs")
    plan_sha256 = None
    if isinstance(source_inputs, dict):
        plan_sha256 = source_inputs.get("plan_sha256")

    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "semantic_key": ["repository_context", "event_commit_id"],
            "acquisition_status_is_operational_evidence": True,
            "acquisition_has_no_source_identity_authority": True,
            "absolute_cache_paths_removed": True,
            "object_store_key_is_relative_runtime_locator": True,
            "portable_by_relocating_cache_root": True,
        },
        "counts": {
            "rows": row_count,
            "repositories": len({row["repository_context"] for row in rows}),
            "samples_covered": sum(int(row.get("sample_count", 0)) for row in rows),
            "status": dict(sorted(status.items())),
        },
        "inputs": {
            "raw_acquisition_rows_sha256": sha256_file(rows_path),
            "raw_acquisition_summary_sha256": sha256_file(input_dir / "summary.json"),
            "plan_sha256": plan_sha256,
        },
        "producer_sources": {
            "normalizer_sha256": sha256_file(Path(__file__)),
            "object_store_locator_sha256": sha256_file(
                Path(object_store_path.__code__.co_filename)
            ),
        },
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "rows": row_count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    normalize_acquisition(
        input_dir=args.input_dir.resolve(),
        cache_root=args.cache_root.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
