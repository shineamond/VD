from __future__ import annotations

import argparse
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

ARTIFACT = {"name": "git_authoritative_sample_corpus", "version": 1}
SCHEMA_VERSION = 1


def _index_unique(rows: list[dict], key: str, name: str) -> dict[str, dict]:
    indexed: dict[str, dict] = {}
    for row in rows:
        value = row.get(key)
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} row missing {key}")
        if value in indexed:
            raise ValueError(f"duplicate {name} {key}: {value}")
        indexed[value] = row
    return indexed


def _require_authoritative_fields(row: dict, name: str) -> None:
    if row.get("source_identity_authority") is not True:
        raise ValueError(f"{name} revision authority without identity authority")
    for key in ("selected_repository_path", "selected_source_revision"):
        if not isinstance(row.get(key), str) or not row[key]:
            raise ValueError(f"{name} authoritative row missing {key}")


def _base_row(context: dict, direct: dict) -> dict[str, Any]:
    return {
        "sample_id": direct["sample_id"],
        "source_unit_id": direct["source_unit_id"],
        "source_mode": context.get("source_mode"),
        "label": context.get("label"),
        "orig_split": context.get("orig_split"),
        "benchmark_project": context.get("benchmark_project"),
        "expected_source_sha256": direct.get("expected_source_sha256"),
        "event_repository_context": direct.get("repository_context"),
        "event_commit_id": direct.get("resolved_event_commit")
        or direct.get("event_commit_id"),
        "project_file_path": context.get("project_file_path"),
        "source_identity_authority": True,
        "source_revision_authority": True,
    }


def _direct_projection(context: dict, direct: dict) -> dict[str, Any]:
    _require_authoritative_fields(direct, "direct")
    event_commit = direct.get("resolved_event_commit") or direct.get("event_commit_id")
    if direct["selected_source_revision"] != event_commit:
        raise ValueError(
            f"direct authoritative revision differs from event commit: "
            f"{direct['sample_id']}"
        )
    return {
        **_base_row(context, direct),
        "selected_repository_context": direct["repository_context"],
        "selected_repository_path": direct["selected_repository_path"],
        "selected_source_revision": direct["selected_source_revision"],
        "resolution_method": "direct_event_commit_exact_blob",
        "upstream_direct_status": direct.get("status"),
        "upstream_history_status": None,
        "selected_revision_equals_event_commit": True,
    }


def _history_projection(context: dict, direct: dict, history: dict) -> dict[str, Any]:
    _require_authoritative_fields(history, "history")
    repository = history.get("selected_repository_context")
    if not isinstance(repository, str) or not repository:
        raise ValueError(
            f"history authoritative row missing selected_repository_context: "
            f"{direct['sample_id']}"
        )
    direct_sha = direct.get("expected_source_sha256")
    history_sha = history.get("expected_source_sha256")
    if direct_sha and history_sha and direct_sha != history_sha:
        raise ValueError(f"source SHA conflict for {direct['sample_id']}")
    event_commit = direct.get("resolved_event_commit") or direct.get("event_commit_id")
    return {
        **_base_row(context, direct),
        "selected_repository_context": repository,
        "selected_repository_path": history["selected_repository_path"],
        "selected_source_revision": history["selected_source_revision"],
        "resolution_method": "history_exact_blob_unique_revision",
        "upstream_direct_status": direct.get("status"),
        "upstream_history_status": history.get("status"),
        "selected_revision_equals_event_commit": (
            history["selected_source_revision"] == event_commit
        ),
    }


def build(
    direct_resolution: Path,
    history_resolution: Path,
    source_context: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)

    direct_rows = list(iter_jsonl(direct_resolution))
    history_rows = list(iter_jsonl(history_resolution))
    context_rows = list(iter_jsonl(source_context))
    direct_by_sample = _index_unique(direct_rows, "sample_id", "direct")
    history_by_unit = _index_unique(history_rows, "source_unit_id", "history")
    context_by_sample = _index_unique(context_rows, "id", "source_context")

    rows: list[dict[str, Any]] = []
    direct_status = Counter(row.get("status") for row in direct_rows)
    history_required_status: Counter[str] = Counter()

    for sample_id in sorted(direct_by_sample):
        direct = direct_by_sample[sample_id]
        context = context_by_sample.get(sample_id)
        if context is None:
            raise ValueError(f"missing source context for {sample_id}")
        if context.get("source_unit_id") != direct.get("source_unit_id"):
            raise ValueError(f"source unit conflict for {sample_id}")

        if direct.get("source_revision_authority") is True:
            rows.append(_direct_projection(context, direct))
            continue
        if direct.get("status") != "history_required":
            continue

        history = history_by_unit.get(direct["source_unit_id"])
        if history is None:
            history_required_status["source_unit_resolution_missing"] += 1
            continue
        history_required_status[str(history.get("status"))] += 1
        if history.get("source_revision_authority") is True:
            rows.append(_history_projection(context, direct, history))

    rows.sort(key=lambda row: row["sample_id"])
    if len({row["sample_id"] for row in rows}) != len(rows):
        raise ValueError("duplicate sample_id in authoritative corpus")

    output_dir.mkdir(parents=True)
    rows_path = output_dir / "sample_git_source_revision_authority.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    method = Counter(row["resolution_method"] for row in rows)
    split = Counter(str(row.get("orig_split")) for row in rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "direct_authority_has_precedence": True,
            "history_authority_only_upgrades_direct_history_required": True,
            "snippet_path_resolution_lane_is_excluded": True,
            "only_source_revision_authority_true_is_emitted": True,
            "repository_path_revision_are_not_reinferred": True,
            "duplicate_sample_ids_fail_closed": True,
            "source_unit_conflicts_fail_closed": True,
            "source_sha_conflicts_fail_closed": True,
        },
        "counts": {
            "samples": count,
            "source_identity_authoritative": count,
            "source_revision_authoritative": count,
            "resolution_method": dict(sorted(method.items())),
            "orig_split": dict(sorted(split.items())),
            "direct_status_seen": dict(sorted(direct_status.items())),
            "history_required_resolution_status": dict(
                sorted(history_required_status.items())
            ),
        },
        "inputs": {
            "direct_resolution_sha256": sha256_file(direct_resolution),
            "history_resolution_sha256": sha256_file(history_resolution),
            "source_context_sha256": sha256_file(source_context),
        },
        "producer_sources": {
            "builder_sha256": sha256_file(Path(__file__)),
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
    parser = argparse.ArgumentParser()
    parser.add_argument("--direct-resolution", type=Path, required=True)
    parser.add_argument("--history-resolution", type=Path, required=True)
    parser.add_argument("--source-context", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(
        args.direct_resolution.resolve(),
        args.history_resolution.resolve(),
        args.source_context.resolve(),
        args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
