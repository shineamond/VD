from __future__ import annotations

import argparse
import hashlib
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

ARTIFACT = {"name": "git_authoritative_joern_plan", "version": 1}
SCHEMA_VERSION = 1
DIRECT_METHOD = "direct_event_commit_exact_blob"
HISTORY_METHOD = "history_exact_blob_unique_revision"
ALLOWED_METHODS = {DIRECT_METHOD, HISTORY_METHOD}


def required_string(row: dict[str, Any], key: str) -> str:
    value = row.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"missing required string {key}")
    return value


def stable_id(prefix: str, *parts: str) -> str:
    digest = hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()[:20]
    return f"{prefix}_{digest}"


def direct_store_index(path: Path) -> dict[tuple[str, str], str]:
    result: dict[tuple[str, str], str] = {}
    for row in iter_jsonl(path):
        if row.get("status") != "available":
            continue
        key = (
            required_string(row, "repository_context"),
            required_string(row, "resolved_commit_id"),
        )
        store = required_string(row, "object_store_key")
        previous = result.get(key)
        if previous is not None and previous != store:
            raise ValueError(f"conflicting direct object store for {key}")
        result[key] = store
    return result


def history_store_index(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for row in iter_jsonl(path):
        if row.get("status") != "available":
            continue
        repo = required_string(row, "repository_context")
        store = required_string(row, "object_store_key")
        previous = result.get(repo)
        if previous is not None and previous != store:
            raise ValueError(f"conflicting history object store for {repo}")
        result[repo] = store
    return result


def wanted_sample_ids(corpus_path: Path) -> set[str]:
    result: set[str] = set()
    for row in iter_jsonl(corpus_path):
        sample_id = required_string(row, "sample_id")
        if sample_id in result:
            raise ValueError(f"duplicate authoritative sample_id: {sample_id}")
        result.add(sample_id)
    return result


def source_context_index(
    path: Path, wanted: set[str]
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(path):
        sample_id = row.get("id")
        if sample_id not in wanted:
            continue
        if sample_id in result:
            raise ValueError(f"duplicate source context sample: {sample_id}")
        start = row.get("snippet_match_start_line")
        end = row.get("snippet_match_end_line")
        if (
            row.get("source_mode") != "full_file"
            or not isinstance(start, int)
            or not isinstance(end, int)
            or start < 1
            or end < start
        ):
            raise ValueError(
                f"authoritative sample lacks verified full-file target span: {sample_id}"
            )
        result[str(sample_id)] = {
            "source_unit_id": required_string(row, "source_unit_id"),
            "project_file_path": required_string(row, "project_file_path"),
            "target_line_start": start,
            "target_line_end": end,
        }
    missing = sorted(wanted - set(result))
    if missing:
        raise ValueError(f"source contexts missing for {len(missing)} samples: {missing[:5]}")
    return result


def new_cluster(repo: str, revision: str) -> dict[str, Any]:
    return {
        "repository_context": repo,
        "source_revision_id": revision,
        "resolution_methods": Counter(),
        "store_candidates": set(),
        "target_files": {},
        "sample_ids": set(),
        "orig_split": Counter(),
    }


def add_sample(
    cluster: dict[str, Any],
    row: dict[str, Any],
    context: dict[str, Any],
    direct_stores: dict[tuple[str, str], str],
    history_stores: dict[str, str],
) -> None:
    sample_id = required_string(row, "sample_id")
    if row.get("source_identity_authority") is not True:
        raise ValueError(f"non-authoritative source identity: {sample_id}")
    if row.get("source_revision_authority") is not True:
        raise ValueError(f"non-authoritative source revision: {sample_id}")
    if row.get("source_mode") != "full_file":
        raise ValueError(f"non-full-file authoritative sample: {sample_id}")

    repo = required_string(row, "selected_repository_context")
    revision = required_string(row, "selected_source_revision")
    if (
        repo != cluster["repository_context"]
        or revision != cluster["source_revision_id"]
    ):
        raise ValueError(f"cluster key mismatch: {sample_id}")

    method = required_string(row, "resolution_method")
    if method not in ALLOWED_METHODS:
        raise ValueError(f"unsupported resolution_method: {method}")
    if method == DIRECT_METHOD:
        store = direct_stores.get((repo, revision))
        if store is None:
            raise ValueError(f"direct store binding missing for {repo}@{revision}")
        cluster["store_candidates"].add(("direct", store))
    else:
        store = history_stores.get(repo)
        if store is None:
            raise ValueError(f"history store binding missing for {repo}")
        cluster["store_candidates"].add(("history", store))

    source_unit = required_string(row, "source_unit_id")
    if source_unit != context["source_unit_id"]:
        raise ValueError(f"source unit conflict for {sample_id}")
    path = required_string(row, "selected_repository_path")
    expected_sha = required_string(row, "expected_source_sha256")

    target_files = cluster["target_files"]
    target = target_files.setdefault(
        path,
        {
            "repository_path": path,
            "expected_source_sha256": expected_sha,
            "source_unit_ids": set(),
            "samples": [],
        },
    )
    if target["expected_source_sha256"] != expected_sha:
        raise ValueError(
            f"same revision/path has conflicting source SHA: {repo}@{revision}:{path}"
        )

    if sample_id in cluster["sample_ids"]:
        raise ValueError(f"duplicate sample in cluster: {sample_id}")
    cluster["sample_ids"].add(sample_id)
    target["source_unit_ids"].add(source_unit)
    target["samples"].append(
        {
            "sample_id": sample_id,
            "source_unit_id": source_unit,
            "target_line_start": context["target_line_start"],
            "target_line_end": context["target_line_end"],
            "label": row.get("label"),
            "orig_split": row.get("orig_split"),
        }
    )
    cluster["resolution_methods"][method] += 1
    cluster["orig_split"][str(row.get("orig_split"))] += 1


def finalize_cluster(cluster: dict[str, Any]) -> dict[str, Any]:
    candidates = sorted(cluster["store_candidates"])
    history = [item for item in candidates if item[0] == "history"]
    direct = [item for item in candidates if item[0] == "direct"]
    if history:
        if len(history) != 1:
            raise ValueError("multiple history stores in revision cluster")
        domain, store_key = history[0]
        reason = "history_resolution_evidence_present"
    else:
        if len(direct) != 1:
            raise ValueError("direct-only revision cluster lacks unique direct store")
        domain, store_key = direct[0]
        reason = "direct_event_coverage_exact_revision"

    repo = cluster["repository_context"]
    revision = cluster["source_revision_id"]
    cluster_id = stable_id("joern_rev", repo, revision)
    target_rows: list[dict[str, Any]] = []
    for path, target in sorted(cluster["target_files"].items()):
        samples = sorted(target["samples"], key=lambda row: row["sample_id"])
        target_rows.append(
            {
                "target_file_id": stable_id("joern_file", repo, revision, path),
                "repository_path": path,
                "expected_source_sha256": target["expected_source_sha256"],
                "source_unit_ids": sorted(target["source_unit_ids"]),
                "sample_count": len(samples),
                "samples": samples,
            }
        )

    return {
        "cluster_id": cluster_id,
        "repository_context": repo,
        "source_revision_id": revision,
        "source_revision_authority": True,
        "source_revision_authority_basis": "git_authoritative_sample_corpus",
        "object_store_domain": domain,
        "object_store_key": store_key,
        "object_store_selection_reason": reason,
        "object_store_candidates": [
            {"domain": candidate_domain, "object_store_key": candidate_key}
            for candidate_domain, candidate_key in candidates
        ],
        "materialization_mode": "exact_revision_target_files_only",
        "parse_scope": "target_files_only",
        "sample_count": len(cluster["sample_ids"]),
        "target_file_count": len(target_rows),
        "resolution_methods": dict(sorted(cluster["resolution_methods"].items())),
        "orig_split": dict(sorted(cluster["orig_split"].items())),
        "target_files": target_rows,
    }


def build(
    corpus_path: Path,
    source_context_path: Path,
    direct_coverage_path: Path,
    history_coverage_path: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)

    wanted = wanted_sample_ids(corpus_path)
    contexts = source_context_index(source_context_path, wanted)
    direct_stores = direct_store_index(direct_coverage_path)
    history_stores = history_store_index(history_coverage_path)

    clusters: dict[tuple[str, str], dict[str, Any]] = {}
    seen: set[str] = set()
    for row in iter_jsonl(corpus_path):
        sample_id = required_string(row, "sample_id")
        if sample_id in seen:
            raise ValueError(f"duplicate authoritative sample_id: {sample_id}")
        seen.add(sample_id)
        repo = required_string(row, "selected_repository_context")
        revision = required_string(row, "selected_source_revision")
        cluster = clusters.setdefault((repo, revision), new_cluster(repo, revision))
        add_sample(
            cluster,
            row,
            contexts[sample_id],
            direct_stores,
            history_stores,
        )

    rows = [finalize_cluster(cluster) for cluster in clusters.values()]
    rows.sort(
        key=lambda row: (
            row["repository_context"],
            row["source_revision_id"],
        )
    )
    sample_count = sum(int(row["sample_count"]) for row in rows)
    if sample_count != len(wanted):
        raise ValueError("Joern plan sample coverage mismatch")

    output_dir.mkdir(parents=True)
    rows_path = output_dir / "revision_clusters.jsonl"
    cluster_count, rows_sha = write_jsonl(rows_path, rows)

    target_files = sum(int(row["target_file_count"]) for row in rows)
    domains = Counter(row["object_store_domain"] for row in rows)
    domain_samples = Counter()
    methods = Counter()
    splits = Counter()
    target_file_samples = Counter()
    for row in rows:
        domain_samples[row["object_store_domain"]] += int(row["sample_count"])
        methods.update(row["resolution_methods"])
        splits.update(row["orig_split"])
        for target in row["target_files"]:
            target_file_samples[int(target["sample_count"])] += 1

    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "source_revision_authority_required": True,
            "full_file_only": True,
            "git_exact_revision_and_path_are_authority": True,
            "joern_is_projection_not_source_authority": True,
            "target_files_only_baseline": True,
            "no_synthetic_source_repair": True,
            "no_build_or_compile_database_required": True,
            "hard_offline_runtime_expected": True,
            "history_store_preferred_for_mixed_revision_cluster": True,
            "relative_object_store_keys_only": True,
        },
        "counts": {
            "revision_clusters": cluster_count,
            "repositories": len({row["repository_context"] for row in rows}),
            "target_files": target_files,
            "samples": sample_count,
            "object_store_domain_clusters": dict(sorted(domains.items())),
            "object_store_domain_samples": dict(sorted(domain_samples.items())),
            "resolution_method_samples": dict(sorted(methods.items())),
            "orig_split_samples": dict(sorted(splits.items())),
            "target_file_sample_multiplicity": {
                str(key): value for key, value in sorted(target_file_samples.items())
            },
        },
        "inputs": {
            "authoritative_corpus_sha256": sha256_file(corpus_path),
            "source_context_sha256": sha256_file(source_context_path),
            "direct_coverage_sha256": sha256_file(direct_coverage_path),
            "history_coverage_sha256": sha256_file(history_coverage_path),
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
                "revision_clusters": cluster_count,
                "target_files": target_files,
                "samples": sample_count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--authoritative-corpus", type=Path, required=True)
    parser.add_argument("--source-context", type=Path, required=True)
    parser.add_argument("--direct-coverage", type=Path, required=True)
    parser.add_argument("--history-coverage", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(
        args.authoritative_corpus.resolve(),
        args.source_context.resolve(),
        args.direct_coverage.resolve(),
        args.history_coverage.resolve(),
        args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
