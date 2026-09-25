from __future__ import annotations

import argparse
from pathlib import Path

try:
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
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

ARTIFACT = {"name": "primevul_revision_metadata", "version": 1}
SCHEMA_VERSION = 1
SPLITS = ("train", "valid", "test")


def build(raw_dir: Path, output_dir: Path) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    output_dir.mkdir(parents=True)

    rows = []
    input_hashes = {}
    seen_ids = set()
    for split in SPLITS:
        path = raw_dir / f"primevul_{split}.jsonl"
        input_hashes[split] = sha256_file(path)
        for row in iter_jsonl(path):
            sample_id = f"primevul_{int(row['idx'])}"
            if sample_id in seen_ids:
                raise ValueError(f"duplicate sample id: {sample_id}")
            seen_ids.add(sample_id)
            rows.append(
                {
                    "sample_id": sample_id,
                    "idx": int(row["idx"]),
                    "split": split,
                    "commit_id": row.get("commit_id"),
                    "commit_url": row.get("commit_url"),
                    "project_url": row.get("project_url"),
                    "project": row.get("project"),
                    "file_name": row.get("file_name"),
                    "target": row.get("target"),
                }
            )

    rows.sort(key=lambda row: row["idx"])
    rows_path = output_dir / "primevul_revision_metadata.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "inputs": {"raw_split_sha256": input_hashes},
        "producer_sources": {"builder_sha256": sha256_file(Path(__file__))},
        "counts": {"samples": count},
        "revision_metadata_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    complete = {
        "sample_count": count,
        "revision_metadata_sha256": rows_sha,
        "summary_sha256": sha256_file(output_dir / "summary.json"),
    }
    atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes(complete))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(args.raw_dir.resolve(), args.output_dir.resolve())


if __name__ == "__main__":
    main()
