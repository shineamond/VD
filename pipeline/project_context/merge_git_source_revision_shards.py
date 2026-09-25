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

ARTIFACT = {"name": "git_source_revision_direct_resolution", "version": 1}
SCHEMA_VERSION = 1


def merge_shards(shard_dirs: list[Path], output_dir: Path) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)

    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    summaries: list[dict[str, Any]] = []
    shard_count: int | None = None
    indexes: set[int] = set()
    common_inputs: dict[str, Any] | None = None
    common_producers: dict[str, Any] | None = None

    for shard_dir in shard_dirs:
        if not (shard_dir / "_COMPLETE.json").is_file():
            raise ValueError(f"incomplete shard: {shard_dir}")
        summary = json.loads((shard_dir / "summary.json").read_text())
        selection = summary["selection"]
        current_count = int(selection["shard_count"])
        current_index = int(selection["shard_index"])
        if shard_count is None:
            shard_count = current_count
        elif shard_count != current_count:
            raise ValueError("shard_count mismatch")
        if current_index in indexes:
            raise ValueError(f"duplicate shard index: {current_index}")
        indexes.add(current_index)
        if common_inputs is None:
            common_inputs = summary["inputs"]
        elif common_inputs != summary["inputs"]:
            raise ValueError("shard input mismatch")
        if common_producers is None:
            common_producers = summary["producer_sources"]
        elif common_producers != summary["producer_sources"]:
            raise ValueError("shard producer mismatch")
        summaries.append(summary)

        for row in iter_jsonl(
            shard_dir / "sample_git_source_revision_resolution.jsonl"
        ):
            sample_id = row["sample_id"]
            if sample_id in seen:
                raise ValueError(f"duplicate sample_id: {sample_id}")
            seen.add(sample_id)
            rows.append(row)

    if shard_count is None or indexes != set(range(shard_count)):
        raise ValueError("missing shard indexes")
    assert common_inputs is not None
    assert common_producers is not None

    rows.sort(key=lambda row: row["sample_id"])
    output_dir.mkdir(parents=True)
    rows_path = output_dir / "sample_git_source_revision_resolution.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    status = Counter(row["status"] for row in rows)
    history_reasons = Counter(
        row["history_requirement_reason"]
        for row in rows
        if row.get("status") == "history_required"
    )
    first = summaries[0]
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            **first["contract"],
            "all_shards_complete_before_merge": True,
            "sample_ids_unique_across_shards": True,
            "shard_inputs_identical": True,
        },
        "selection": {"shard_count": shard_count},
        "counts": {
            "samples": count,
            "status": dict(sorted(status.items())),
            "history_requirement_reason": dict(sorted(history_reasons.items())),
            "source_identity_authoritative": sum(
                row.get("source_identity_authority") is True for row in rows
            ),
            "source_revision_authoritative": sum(
                row.get("source_revision_authority") is True for row in rows
            ),
            "event_anchor_rows_sum_across_shards": sum(
                s["counts"]["event_anchor_rows"] for s in summaries
            ),
            "repositories_sum_across_shards": sum(
                s["counts"]["repositories"] for s in summaries
            ),
            "unique_blob_objects_hashed_sum_across_shards": sum(
                s["counts"]["unique_blob_objects_hashed"] for s in summaries
            ),
        },
        "inputs": {
            **common_inputs,
            "shard_rows_sha256": [s["rows_sha256"] for s in summaries],
        },
        "producer_sources": {
            **common_producers,
            "merger_sha256": sha256_file(Path(__file__)),
        },
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "samples": count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--shard-dir", type=Path, action="append", required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    a = p.parse_args()
    merge_shards([x.resolve() for x in a.shard_dir], a.output_dir.resolve())


if __name__ == "__main__":
    main()
