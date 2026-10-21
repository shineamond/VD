from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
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
    from pipeline.project_context.git_object_store_runtime import object_store_from_key
    from pipeline.project_context.git_subprocess import run_git_offline
    from pipeline.statement_extract import statement_graph_quality, statement_model_code
    from pipeline.statement_extract.statement_graph_quality import (
        OVERSIZED_STATEMENT_POLICY,
        QUALITY_POLICY,
        evaluate_statement_graph,
    )
    from pipeline.statement_extract.statement_model_code import (
        MODEL_CODE_POLICY,
        build_model_code_context,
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
    from pipeline.project_context.git_object_store_runtime import object_store_from_key
    from pipeline.project_context.git_subprocess import run_git_offline
    from pipeline.statement_extract import statement_graph_quality, statement_model_code
    from pipeline.statement_extract.statement_graph_quality import (
        OVERSIZED_STATEMENT_POLICY,
        QUALITY_POLICY,
        evaluate_statement_graph,
    )
    from pipeline.statement_extract.statement_model_code import (
        MODEL_CODE_POLICY,
        build_model_code_context,
    )

ARTIFACT = {
    "name": "git_authoritative_statement_graphs_effective",
    "version": 10,
}
SCHEMA_VERSION = 1

_WORKER_SOURCE_INDEX: dict[str, dict[str, Any]] | None = None
_WORKER_DIRECT_CACHE_ROOT: Path | None = None
_WORKER_HISTORY_CACHE_ROOT: Path | None = None
_WORKER_GIT_TIMEOUT_SECONDS: int | None = None
_WORKER_ARTIFACT_ROOT: Path | None = None
_WORKER_BASE_GRAPH_ROOT: Path | None = None
_WORKER_BASE_SHARD_COUNT: int | None = None


def _init_qualification_worker(
    source_index: dict[str, dict[str, Any]],
    direct_cache_root: Path,
    history_cache_root: Path,
    git_timeout_seconds: int,
    artifact_root: Path,
    base_graph_root: Path,
    base_shard_count: int,
) -> None:
    global _WORKER_SOURCE_INDEX
    global _WORKER_DIRECT_CACHE_ROOT
    global _WORKER_HISTORY_CACHE_ROOT
    global _WORKER_GIT_TIMEOUT_SECONDS
    global _WORKER_ARTIFACT_ROOT
    global _WORKER_BASE_GRAPH_ROOT
    global _WORKER_BASE_SHARD_COUNT
    _WORKER_SOURCE_INDEX = source_index
    _WORKER_DIRECT_CACHE_ROOT = direct_cache_root
    _WORKER_HISTORY_CACHE_ROOT = history_cache_root
    _WORKER_GIT_TIMEOUT_SECONDS = git_timeout_seconds
    _WORKER_ARTIFACT_ROOT = artifact_root
    _WORKER_BASE_GRAPH_ROOT = base_graph_root
    _WORKER_BASE_SHARD_COUNT = base_shard_count


def _qualify_target_group(
    group: list[tuple[dict[str, Any], str]],
) -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
    if (
        _WORKER_SOURCE_INDEX is None
        or _WORKER_DIRECT_CACHE_ROOT is None
        or _WORKER_HISTORY_CACHE_ROOT is None
        or _WORKER_GIT_TIMEOUT_SECONDS is None
        or _WORKER_ARTIFACT_ROOT is None
        or _WORKER_BASE_GRAPH_ROOT is None
        or _WORKER_BASE_SHARD_COUNT is None
    ):
        raise RuntimeError("qualification worker is not initialized")

    if not group:
        return []
    source_cache: dict[str, str] = {}
    exact_source_text = exact_target_source_text(
        group[0][0],
        source_index=_WORKER_SOURCE_INDEX,
        direct_cache_root=_WORKER_DIRECT_CACHE_ROOT,
        history_cache_root=_WORKER_HISTORY_CACHE_ROOT,
        git_timeout_seconds=_WORKER_GIT_TIMEOUT_SECONDS,
        cache=source_cache,
    )
    model_code_context = build_model_code_context(exact_source_text)
    results: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for candidate, graph_source in group:
        sample_id = candidate["sample_id"]
        graph_file = resolve_graph_file(
            row=candidate,
            artifact_root=_WORKER_ARTIFACT_ROOT,
            base_graph_root=_WORKER_BASE_GRAPH_ROOT,
            base_shard_count=_WORKER_BASE_SHARD_COUNT,
        )
        if not graph_file.is_file():
            raise FileNotFoundError(graph_file)
        graph_bytes = graph_file.read_bytes()
        payload_sha = hashlib.sha256(graph_bytes).hexdigest()
        expected_sha = candidate.get("graph_sha256")
        locator_sha = candidate.get("graph_locator", {}).get("sha256")
        if (
            not isinstance(expected_sha, str)
            or payload_sha != expected_sha
            or locator_sha != expected_sha
        ):
            raise ValueError(f"{sample_id}: graph payload SHA mismatch")
        try:
            graph = json.loads(graph_bytes)
        except json.JSONDecodeError:
            graph = None
            parse_failure = "graph_json_invalid"
        else:
            parse_failure = None

        # All rows in this work unit share one target_file_id, so exact source
        # bytes and model-code lexical context are verified/built once above.
        if candidate.get("target_file_id") != group[0][0].get("target_file_id"):
            raise ValueError("mixed target_file_id in qualification work unit")
        quality = evaluate_statement_graph(
            graph,
            sample_row=candidate,
            graph_payload_sha256=payload_sha,
            exact_source_text=exact_source_text,
            model_code_context=model_code_context,
        )
        if parse_failure is not None:
            quality["status"] = "rejected"
            quality["hard_failures"] = [
                {"code": parse_failure, "count": 1}
            ]
            quality["hashes"]["statement_graph_hash_schema_version"] = None
            quality["hashes"]["statement_graph_hash_sha256"] = None
            quality["hashes"]["statement_graph_hash_v2_schema_version"] = None
            quality["hashes"]["statement_graph_hash_v2_sha256"] = None
            quality["hashes"]["model_code_policy"] = None

        hard_codes = [item["code"] for item in quality["hard_failures"]]
        warning_codes = [item["code"] for item in quality["warnings"]]
        quality_row = {
            "schema_version": SCHEMA_VERSION,
            "sample_id": sample_id,
            "graph_source": graph_source,
            "target_file_id": candidate.get("target_file_id"),
            "repository_context": candidate.get("repository_context"),
            "source_revision_id": candidate.get("source_revision_id"),
            "repository_path": candidate.get("repository_path"),
            **quality,
        }

        row = dict(candidate)
        row["graph_source"] = graph_source
        row["quality_status"] = quality["status"]
        row["graph_payload_sha256"] = payload_sha
        row["statement_graph_hash_schema_version"] = quality["hashes"][
            "statement_graph_hash_schema_version"
        ]
        row["statement_graph_hash_sha256"] = quality["hashes"][
            "statement_graph_hash_sha256"
        ]
        row["statement_graph_hash_v2_schema_version"] = quality["hashes"][
            "statement_graph_hash_v2_schema_version"
        ]
        row["statement_graph_hash_v2_sha256"] = quality["hashes"][
            "statement_graph_hash_v2_sha256"
        ]
        row["quality_reason_codes"] = hard_codes
        row["quality_warning_codes"] = warning_codes
        if quality["status"] != "qualified":
            row["candidate_graph_locator"] = row.get("graph_locator")
            row["candidate_graph_sha256"] = row.get("graph_sha256")
            row["graph_locator"] = None
            row["graph_sha256"] = None
            row["terminal_status"] = "graph_quality_failed"

        results.append((sample_id, row, quality_row))
    return results


def provenance_tuple(row: dict[str, Any]) -> tuple[Any, ...]:
    return (
        row.get("target_file_id"),
        row.get("revision_cluster_id"),
        row.get("repository_context"),
        row.get("source_revision_id"),
        row.get("repository_path"),
    )


def validate_completed_rows_artifact(root: Path) -> dict[str, Any]:
    rows_path = root / "sample_results.jsonl"
    summary_path = root / "summary.json"
    complete_path = root / "_COMPLETE.json"
    for path in (rows_path, summary_path, complete_path):
        if not path.is_file():
            raise FileNotFoundError(path)
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    rows_sha = sha256_file(rows_path)
    summary_sha = sha256_file(summary_path)
    if summary.get("rows_sha256") != rows_sha:
        raise ValueError(f"{root}: rows SHA mismatch")
    if complete.get("rows_sha256") != rows_sha:
        raise ValueError(f"{root}: complete/rows SHA mismatch")
    if complete.get("summary_sha256") != summary_sha:
        raise ValueError(f"{root}: complete/summary SHA mismatch")
    return {
        "rows_sha256": rows_sha,
        "summary_sha256": summary_sha,
        "complete_sha256": sha256_file(complete_path),
    }


def target_source_index(plan: Path) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for cluster in iter_jsonl(plan):
        domain = cluster.get("object_store_domain")
        key = cluster.get("object_store_key")
        revision = cluster.get("source_revision_id")
        if domain not in {"direct", "history"} or not isinstance(key, str):
            raise ValueError(f"{plan}: invalid object-store binding")
        if not isinstance(revision, str) or not revision:
            raise ValueError(f"{plan}: invalid source revision")
        for target in cluster.get("target_files", []):
            target_file_id = target.get("target_file_id")
            repository_path = target.get("repository_path")
            expected_sha = target.get("expected_source_sha256")
            if not all(
                isinstance(value, str) and value
                for value in (target_file_id, repository_path, expected_sha)
            ):
                raise ValueError(f"{plan}: invalid target-file source locator")
            locator = {
                "object_store_domain": domain,
                "object_store_key": key,
                "source_revision_id": revision,
                "repository_path": repository_path,
                "expected_source_sha256": expected_sha,
            }
            old = result.setdefault(target_file_id, locator)
            if old != locator:
                raise ValueError(f"{plan}: target-file locator collision {target_file_id}")
    return result


def exact_target_source_text(
    row: dict[str, Any],
    *,
    source_index: dict[str, dict[str, Any]],
    direct_cache_root: Path,
    history_cache_root: Path,
    git_timeout_seconds: int,
    cache: dict[str, str],
) -> str:
    target_file_id = row.get("target_file_id")
    if not isinstance(target_file_id, str) or not target_file_id:
        raise ValueError(f"{row.get('sample_id')}: target_file_id missing")
    if target_file_id in cache:
        return cache[target_file_id]
    locator = source_index.get(target_file_id)
    if locator is None:
        raise ValueError(f"{row.get('sample_id')}: target source locator missing")
    if (
        row.get("source_revision_id") != locator["source_revision_id"]
        or row.get("repository_path") != locator["repository_path"]
    ):
        raise ValueError(f"{row.get('sample_id')}: exact source provenance mismatch")

    cache_root = (
        direct_cache_root
        if locator["object_store_domain"] == "direct"
        else history_cache_root
    )
    store = object_store_from_key(cache_root, locator["object_store_key"])
    if not store.is_dir():
        raise FileNotFoundError(store)
    spec = f"{locator['source_revision_id']}:{locator['repository_path']}"
    proc = run_git_offline(
        ["git", "--git-dir", str(store), "cat-file", "blob", spec],
        cwd=cache_root,
        timeout_seconds=git_timeout_seconds,
        text=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode(errors="replace") if proc.stderr else ""
        raise RuntimeError(f"git cat-file failed for {spec}: {stderr[-500:]}")
    blob = proc.stdout
    actual_sha = hashlib.sha256(blob).hexdigest()
    if actual_sha != locator["expected_source_sha256"]:
        raise ValueError(
            f"{row.get('sample_id')}: exact source SHA mismatch: "
            f"{actual_sha} != {locator['expected_source_sha256']}"
        )
    text = blob.decode("utf-8", errors="replace")
    cache[target_file_id] = text
    return text


def recovery_index(
    recovery_results: Path | None,
    base_index: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    if recovery_results is None:
        return {}
    result: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(recovery_results):
        sample_id = row.get("sample_id")
        if not isinstance(sample_id, str) or not sample_id:
            raise ValueError("recovery row lacks sample_id")
        if sample_id in result:
            raise ValueError(f"duplicate recovery sample: {sample_id}")
        base = base_index.get(sample_id)
        if base is None:
            raise ValueError(f"unexpected recovery sample: {sample_id}")
        if base.get("terminal_status") != "graph_projection_failed":
            raise ValueError(
                f"{sample_id}: recovery may only overlay graph_projection_failed"
            )
        if provenance_tuple(row) != provenance_tuple(base):
            raise ValueError(f"{sample_id}: recovery provenance mismatch")
        result[sample_id] = row
    return result


def resolve_graph_file(
    *,
    row: dict[str, Any],
    artifact_root: Path,
    base_graph_root: Path,
    base_shard_count: int,
) -> Path:
    locator = row.get("graph_locator")
    if not isinstance(locator, dict):
        raise TypeError(f"{row.get('sample_id')}: graph locator missing")
    if locator.get("target_file_id") != row.get("target_file_id"):
        raise ValueError(
            f"{row.get('sample_id')}: graph locator target-file mismatch"
        )
    relative_path = locator.get("relative_path")
    if not isinstance(relative_path, str) or not relative_path:
        raise ValueError(
            f"{row.get('sample_id')}: graph locator relative path missing"
        )
    relative = Path(relative_path)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"{row.get('sample_id')}: unsafe graph relative path")

    shard_index = locator.get("shard_index")
    if shard_index is not None:
        if (
            not isinstance(shard_index, int)
            or isinstance(shard_index, bool)
            or shard_index < 0
            or shard_index >= base_shard_count
        ):
            raise ValueError(f"{row.get('sample_id')}: invalid shard index")
        return (
            base_graph_root
            / f"shard-{shard_index}-of-{base_shard_count}"
            / "target_files"
            / str(row["target_file_id"])
            / relative
        )

    artifact = locator.get("artifact")
    if not isinstance(artifact, str) or not artifact:
        raise ValueError(
            f"{row.get('sample_id')}: locator has no shard or artifact"
        )
    if Path(artifact).name != artifact:
        raise ValueError(f"{row.get('sample_id')}: invalid artifact locator")
    return (
        artifact_root
        / artifact
        / "target_files"
        / str(row["target_file_id"])
        / relative
    )


def selected_candidate(
    base: dict[str, Any],
    recovery: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, str | None]:
    if base.get("terminal_status") == "graph_ready":
        return base, "base"
    if (
        base.get("terminal_status") == "graph_projection_failed"
        and recovery is not None
        and recovery.get("terminal_status") == "graph_ready"
    ):
        return recovery, "recovery"
    return None, None


def qualify(
    *,
    base_results: Path,
    base_graph_root: Path,
    base_shard_count: int,
    artifact_root: Path,
    recovery_results: Path | None,
    plan: Path,
    direct_cache_root: Path,
    history_cache_root: Path,
    git_timeout_seconds: int,
    workers: int,
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if base_shard_count < 1:
        raise ValueError("base_shard_count must be >= 1")
    if workers < 1:
        raise ValueError("workers must be >= 1")

    base_rows = list(iter_jsonl(base_results))
    base_index: dict[str, dict[str, Any]] = {}
    for row in base_rows:
        sample_id = row.get("sample_id")
        if not isinstance(sample_id, str) or not sample_id:
            raise ValueError("base row lacks sample_id")
        if sample_id in base_index:
            raise ValueError(f"duplicate base sample: {sample_id}")
        base_index[sample_id] = row

    recovery_rows = recovery_index(recovery_results, base_index)
    source_index = target_source_index(plan)
    output_rows: list[dict[str, Any]] = []
    quality_rows: list[dict[str, Any]] = []
    quality_statuses: Counter[str] = Counter()
    terminal_statuses: Counter[str] = Counter()
    graph_sources: Counter[str] = Counter()
    hard_failure_samples: Counter[str] = Counter()
    warning_samples: Counter[str] = Counter()
    candidate_groups: dict[str, list[tuple[dict[str, Any], str]]] = defaultdict(list)

    for base in sorted(base_rows, key=lambda row: row["sample_id"]):
        sample_id = base["sample_id"]
        recovery = recovery_rows.get(sample_id)
        candidate, graph_source = selected_candidate(base, recovery)
        if candidate is None:
            row = dict(base)
            row["quality_status"] = "not_applicable"
            row["graph_source"] = None
            if recovery is not None:
                row["recovery_terminal_status"] = recovery.get(
                    "terminal_status"
                )
                row["recovery_qualification"] = recovery.get(
                    "recovery_qualification"
                )
            output_rows.append(row)
            quality_statuses["not_applicable"] += 1
            terminal_statuses[str(row.get("terminal_status"))] += 1
            continue
        target_file_id = candidate.get("target_file_id")
        if not isinstance(target_file_id, str) or not target_file_id:
            raise ValueError(f"{sample_id}: target_file_id missing")
        if not isinstance(graph_source, str) or not graph_source:
            raise ValueError(f"{sample_id}: graph source missing")
        candidate_groups[target_file_id].append((candidate, graph_source))

    worker_args = (
        source_index,
        direct_cache_root,
        history_cache_root,
        git_timeout_seconds,
        artifact_root,
        base_graph_root,
        base_shard_count,
    )
    groups = [candidate_groups[key] for key in sorted(candidate_groups)]
    if workers == 1:
        _init_qualification_worker(*worker_args)
        group_results = map(_qualify_target_group, groups)
        executor = None
    else:
        executor = ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_qualification_worker,
            initargs=worker_args,
        )
        group_results = executor.map(_qualify_target_group, groups, chunksize=1)

    try:
        for results in group_results:
            for _, row, quality_row in results:
                quality = {
                    "status": quality_row["status"],
                    "hard_failures": quality_row["hard_failures"],
                    "warnings": quality_row["warnings"],
                }
                hard_codes = [
                    item["code"] for item in quality["hard_failures"]
                ]
                warning_codes = [item["code"] for item in quality["warnings"]]
                for code in set(hard_codes):
                    hard_failure_samples[code] += 1
                for code in set(warning_codes):
                    warning_samples[code] += 1
                quality_rows.append(quality_row)
                output_rows.append(row)
                quality_statuses[quality["status"]] += 1
                terminal_statuses[str(row.get("terminal_status"))] += 1
                if quality["status"] == "qualified":
                    graph_sources[str(row.get("graph_source"))] += 1
    finally:
        if executor is not None:
            executor.shutdown()

    output_rows.sort(key=lambda row: row["sample_id"])
    quality_rows.sort(key=lambda row: row["sample_id"])

    output_dir.mkdir(parents=True)
    results_path = output_dir / "sample_results.jsonl"
    quality_path = output_dir / "graph_quality.jsonl"
    sample_count, rows_sha = write_jsonl(results_path, output_rows)
    quality_count, quality_sha = write_jsonl(quality_path, quality_rows)

    recovery_input = None
    if recovery_results is not None:
        recovery_root = recovery_results.parent
        recovery_input = {
            "rows_sha256": sha256_file(recovery_results),
            "artifact": recovery_root.name,
        }
        if (
            (recovery_root / "summary.json").is_file()
            and (recovery_root / "_COMPLETE.json").is_file()
        ):
            meta = validate_completed_rows_artifact(recovery_root)
            recovery_input.update(meta)

    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "quality_policy": QUALITY_POLICY,
        "model_code_policy": MODEL_CODE_POLICY,
        "contract": {
            "base_sample_union_preserved": True,
            "single_production_projector_no_recovery_overlay": recovery_results is None,
            "legacy_recovery_overlay_present": recovery_results is not None,
            "one_trusted_graph_locator_per_qualified_sample": True,
            "hard_quality_failure_removes_trusted_graph_locator": True,
            "candidate_graph_bytes_verified": True,
            "exact_git_target_file_bytes_verified_for_quality": True,
            "severe_statement_projection_starvation_is_hard_failure": True,
            "statement_graph_hash_v1_emitted_for_qualified_graphs": True,
            "statement_graph_hash_v1_preserved_unchanged": True,
            "statement_graph_hash_v2_emitted_for_qualified_graphs": True,
            "statement_graph_hash_v2_uses_model_code": True,
            "model_code_uses_exact_git_source_for_safe_line_comment_removal": True,
            "raw_statement_node_code_preserved": True,
            "physical_source_line_policy": "LF_only_physical_lines_v1",
            "oversized_statement_projection_is_hard_failure": True,
            "oversized_statement_projection_policy": OVERSIZED_STATEMENT_POLICY,
            "warning_rules_are_audit_only": True,
        },
        "counts": {
            "samples": sample_count,
            "candidate_graph_samples": quality_count,
            "quality_status_samples": dict(sorted(quality_statuses.items())),
            "terminal_status_samples": dict(sorted(terminal_statuses.items())),
            "qualified_graph_sources": dict(sorted(graph_sources.items())),
            "hard_failure_samples_by_reason": dict(
                sorted(hard_failure_samples.items())
            ),
            "warning_samples_by_reason": dict(
                sorted(warning_samples.items())
            ),
        },
        "inputs": {
            "base_results_sha256": sha256_file(base_results),
            "base_graph_root": base_graph_root.name,
            "base_shard_count": base_shard_count,
            "plan_sha256": sha256_file(plan),
            "direct_cache_root": direct_cache_root.name,
            "history_cache_root": history_cache_root.name,
            "git_timeout_seconds": git_timeout_seconds,
            "recovery": recovery_input,
        },
        "producer_sources": {
            "qualifier_sha256": sha256_file(Path(__file__)),
            "quality_engine_sha256": sha256_file(
                Path(statement_graph_quality.__file__)
            ),
            "model_code_engine_sha256": sha256_file(
                Path(statement_model_code.__file__)
            ),
        },
        "rows_sha256": rows_sha,
        "quality_rows_sha256": quality_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "artifact": ARTIFACT,
                "samples": sample_count,
                "candidate_graph_samples": quality_count,
                "rows_sha256": rows_sha,
                "quality_rows_sha256": quality_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-results", type=Path, required=True)
    parser.add_argument("--base-graph-root", type=Path, required=True)
    parser.add_argument("--base-shard-count", type=int, required=True)
    parser.add_argument("--artifact-root", type=Path, required=True)
    parser.add_argument("--recovery-results", type=Path)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--direct-cache-root", type=Path, required=True)
    parser.add_argument("--history-cache-root", type=Path, required=True)
    parser.add_argument("--git-timeout-seconds", type=int, default=30)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    qualify(
        base_results=args.base_results.resolve(),
        base_graph_root=args.base_graph_root.resolve(),
        base_shard_count=args.base_shard_count,
        artifact_root=args.artifact_root.resolve(),
        recovery_results=(
            args.recovery_results.resolve()
            if args.recovery_results is not None
            else None
        ),
        plan=args.plan.resolve(),
        direct_cache_root=args.direct_cache_root.resolve(),
        history_cache_root=args.history_cache_root.resolve(),
        git_timeout_seconds=args.git_timeout_seconds,
        workers=args.workers,
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
