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

ARTIFACT = {"name": "git_commit_acquisition_merged", "version": 1}
SCHEMA_VERSION = 1


def load_shard(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    complete_path = path / "_COMPLETE.json"
    summary_path = path / "summary.json"
    rows_path = path / "git_commit_acquisition.jsonl"
    if not all(p.is_file() for p in (complete_path, summary_path, rows_path)):
        raise ValueError(f"incomplete shard: {path}")
    complete = json.loads(complete_path.read_text())
    summary = json.loads(summary_path.read_text())
    if complete.get("summary_sha256") != sha256_file(summary_path):
        raise ValueError(f"summary checksum mismatch: {path}")
    if complete.get("rows_sha256") != sha256_file(rows_path):
        raise ValueError(f"rows checksum mismatch: {path}")
    rows = list(iter_jsonl(rows_path))
    if complete.get("rows") != len(rows):
        raise ValueError(f"row count mismatch: {path}")
    return summary, rows


def semantic_key(row: dict[str, Any]) -> tuple[str, str]:
    return row["repository_context"], row["event_commit_id"]


def merge_shards(shard_dirs: list[Path], plan_path: Path, output_dir: Path) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    loaded = [load_shard(path) for path in shard_dirs]
    summaries = [summary for summary, _ in loaded]
    selections = [summary.get("selection") or {} for summary in summaries]
    shard_counts = {selection.get("shard_count") for selection in selections}
    if len(shard_counts) != 1 or None in shard_counts:
        raise ValueError("inconsistent shard_count")
    shard_count = int(next(iter(shard_counts)))
    indices = [selection.get("shard_index") for selection in selections]
    if sorted(indices) != list(range(shard_count)):
        raise ValueError("incomplete or duplicate shard set")
    stable_selections = [
        {k: v for k, v in selection.items() if k != "shard_index"}
        for selection in selections
    ]
    if any(item != stable_selections[0] for item in stable_selections[1:]):
        raise ValueError("inconsistent shard selection policy")
    if stable_selections[0].get("limit") not in (0, None):
        raise ValueError("full merge requires shard limit=0")
    inputs = [summary.get("inputs") for summary in summaries]
    if any(item != inputs[0] for item in inputs[1:]):
        raise ValueError("inconsistent shard inputs")
    producers = [summary.get("producer_sources") for summary in summaries]
    if any(item != producers[0] for item in producers[1:]):
        raise ValueError("inconsistent shard producer sources")
    if inputs[0].get("plan_sha256") != sha256_file(plan_path):
        raise ValueError("plan checksum mismatch")

    rows = [row for _, shard_rows in loaded for row in shard_rows]
    keys = [semantic_key(row) for row in rows]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate semantic key across shards")
    expected = {semantic_key(row) for row in iter_jsonl(plan_path)}
    actual = set(keys)
    if actual != expected:
        raise ValueError(
            f"plan coverage mismatch: missing={len(expected-actual)} extra={len(actual-expected)}"
        )
    rows.sort(key=semantic_key)
    output_dir.mkdir(parents=True)
    rows_path = output_dir / "git_commit_acquisition.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    status = Counter(row["status"] for row in rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "complete_shard_set_required": True,
            "semantic_key": ["repository_context", "event_commit_id"],
            "duplicate_keys_forbidden": True,
            "plan_union_must_match_exactly": True,
            "acquisition_has_no_source_identity_authority": True,
        },
        "selection": {
            **selections[0],
            "shard_index": None,
            "merged_shards": sorted(indices),
        },
        "counts": {
            "rows": count,
            "repositories": len({row["repository_context"] for row in rows}),
            "samples_covered": sum(int(row.get("sample_count", 0)) for row in rows),
            "status": dict(sorted(status.items())),
        },
        "inputs": {"plan_sha256": sha256_file(plan_path)},
        "source_producer_sources": producers[0],
        "producer_sources": {"merger_sha256": sha256_file(Path(__file__))},
        "shards": {
            "count": shard_count,
            "summary_sha256": [
                sha256_file(path / "summary.json") for path in shard_dirs
            ],
        },
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "rows": count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--shard-dir", type=Path, action="append", required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    merge_shards(
        [p.resolve() for p in args.shard_dir],
        args.plan.resolve(),
        args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
