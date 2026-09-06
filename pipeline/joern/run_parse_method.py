from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from pipeline.joern.method_recovery import (
        RECOVERY_POLICY,
        recover_method,
        target_evidence,
    )
    from pipeline.macro.artifact_io import iter_jsonl, sha256_file
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.joern.method_recovery import (
        RECOVERY_POLICY,
        recover_method,
        target_evidence,
    )
    from pipeline.macro.artifact_io import iter_jsonl, sha256_file


RUNNER = {"name": "joern_parse_method_runner", "version": 4}
SCHEMA_VERSION = 2
EXECUTION_POLICY = {"name": "compatible_define_union_chunking", "version": 2}




def dataset_from_summary(path: Path) -> str:
    summary = json.loads(path.read_text())
    dataset = summary.get("dataset")
    if not isinstance(dataset, str) or not dataset:
        raise ValueError(f"artifact summary lacks non-empty dataset identity: {path}")
    return dataset

def compact_json_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        + "\n"
    ).encode()


def pretty_json_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    ).encode()


def load_rows(path: Path, view_ids: set[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()

    for row in iter_jsonl(path):
        view_id = row.get("view_id")
        if view_id not in view_ids:
            continue
        if view_id in seen:
            raise ValueError(f"duplicate parser view {view_id}")
        seen.add(view_id)
        rows.append(row)

    missing = sorted(view_ids - seen)
    if missing:
        raise ValueError(f"view IDs missing from parser inputs: {missing}")

    return sorted(rows, key=lambda row: row["view_id"])


def load_all_parser_ready_rows(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in iter_jsonl(path):
        if row.get("terminal_status") != "parser_ready":
            continue
        view_id = row.get("view_id")
        if not isinstance(view_id, str):
            raise ValueError("parser-ready row lacks string view_id")
        if view_id in seen:
            raise ValueError(f"duplicate parser view {view_id}")
        seen.add(view_id)
        rows.append(row)
    return sorted(rows, key=lambda row: row["view_id"])


def load_contexts(
    path: Path,
    sample_ids: set[str],
) -> dict[str, dict[str, Any]]:
    contexts: dict[str, dict[str, Any]] = {}

    for row in iter_jsonl(path):
        sample_id = row.get("id")
        if sample_id in sample_ids:
            contexts[sample_id] = row

    missing = sorted(sample_ids - set(contexts))
    if missing:
        raise ValueError(f"sample contexts missing: {missing[:5]}")

    return contexts


def safe_source(materialized_dir: Path, relative: str) -> Path:
    root = materialized_dir.resolve()
    candidate = (materialized_dir / relative).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"emitted path escapes artifact: {relative}") from exc
    return candidate


def run_command(
    args: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    log: Path,
) -> int:
    proc = subprocess.run(
        args,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(proc.stdout, encoding="utf-8")
    return proc.returncode


def make_terminal_rows(
    row: dict[str, Any],
    terminal_status: str,
    *,
    attempts_log: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    return [
        {
            "view_id": row["view_id"],
            "sample_id": sample_id,
            "terminal_status": terminal_status,
            "selected_frontend": None,
            "parse_attempts": attempts_log,
            "method": None,
        }
        for sample_id in row.get("selected_sample_ids", [])
    ]


def attempt_environment(work_dir: Path) -> dict[str, str]:
    home_dir = work_dir / "home"
    tmp_dir = work_dir / "tmp"
    home_dir.mkdir()
    tmp_dir.mkdir()

    env = os.environ.copy()
    env.update({"HOME": str(home_dir), "TMPDIR": str(tmp_dir)})
    return env


def create_scratch_run_dir(scratch_root: Path) -> Path:
    scratch_root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    base = f"run_{stamp}_{os.getpid()}"
    for suffix in range(1000):
        name = base if suffix == 0 else f"{base}_{suffix}"
        run_dir = scratch_root / name
        try:
            run_dir.mkdir()
            return run_dir
        except FileExistsError:
            continue
    raise RuntimeError("unable to allocate unique scratch run directory")


def chunked(values: list[dict[str, Any]], size: int) -> list[list[dict[str, Any]]]:
    if size < 1:
        raise ValueError("chunk size must be >= 1")
    return [values[index:index + size] for index in range(0, len(values), size)]


def task_wave_key(task: dict[str, Any]) -> tuple[int, str]:
    attempt = task["attempt"]
    return int(attempt["attempt_index"]), str(attempt["language"])


def compatible_define_chunks(
    tasks: list[dict[str, Any]], size: int
) -> list[dict[str, Any]]:
    if size < 1:
        raise ValueError("chunk size must be >= 1")
    bins: list[dict[str, Any]] = []
    for task in sorted(tasks, key=lambda item: item["row"]["view_id"]):
        attempt = task["attempt"]
        required = set(attempt.get("frontend_defines", []))
        blocked = set(attempt.get("blocked_frontend_defines", []))
        if required & blocked:
            raise ValueError(
                f"view {task['row']['view_id']} both requires and blocks parser defines: "
                f"{sorted(required & blocked)}"
            )
        target = None
        for candidate in bins:
            if len(candidate["tasks"]) >= size:
                continue
            if required & candidate["blocked"]:
                continue
            if blocked & candidate["required"]:
                continue
            target = candidate
            break
        if target is None:
            target = {"tasks": [], "required": set(), "blocked": set()}
            bins.append(target)
        target["tasks"].append(task)
        target["required"].update(required)
        target["blocked"].update(blocked)
    return [
        {
            "tasks": entry["tasks"],
            "frontend_defines": sorted(entry["required"]),
            "blocked_frontend_defines": sorted(entry["blocked"]),
        }
        for entry in bins
    ]


def materialize_chunk_sources(
    tasks: list[dict[str, Any]],
    materialized_dir: Path,
    source_dir: Path,
) -> None:
    source_dir.mkdir(parents=True)
    seen_filenames: set[str] = set()
    for task in tasks:
        row = task["row"]
        attempt = task["attempt"]
        scratch_filename = attempt["scratch_filename"]
        if scratch_filename in seen_filenames:
            raise ValueError(f"duplicate scratch filename in chunk: {scratch_filename}")
        seen_filenames.add(scratch_filename)
        source = safe_source(materialized_dir, row["emitted_source"]["path"])
        expected_sha = row["emitted_source"]["sha256"]
        if sha256_file(source) != expected_sha:
            raise ValueError(f"emitted SHA mismatch for {row['view_id']}")
        scratch_file = source_dir / scratch_filename
        shutil.copyfile(source, scratch_file)
        if sha256_file(scratch_file) != expected_sha:
            raise ValueError(f"scratch copy SHA mismatch for {row['view_id']}")


def run_parse_attempt(
    *,
    joern_home: Path,
    parse_jvm_args: list[str],
    source_dir: Path,
    cpg_path: Path,
    work_dir: Path,
    env: dict[str, str],
    log_path: Path,
    frontend_defines: list[str],
) -> bool:
    command = [
        str(joern_home / "joern-parse"),
        *parse_jvm_args,
        str(source_dir),
        "--language",
        "C",
        "-o",
        str(cpg_path),
    ]
    if frontend_defines:
        command.append("--frontend-args")
        for define in frontend_defines:
            command.extend(("--define", define))
    return_code = run_command(
        command,
        cwd=work_dir,
        env=env,
        log=log_path,
    )
    return return_code == 0 and cpg_path.is_file()


def load_method_inventory(
    *,
    joern_home: Path,
    script_jvm_args: list[str],
    inventory_script: Path,
    cpg_path: Path,
    work_dir: Path,
    env: dict[str, str],
    log_path: Path,
    chunk_id: str,
) -> list[dict[str, Any]]:
    inventory_path = work_dir / "methods.jsonl"
    workspace_dir = work_dir / "workspace"
    workspace_dir.mkdir()
    command = [
        str(joern_home / "joern"),
        *script_jvm_args,
        "--script",
        str(inventory_script),
        "--param",
        f"cpgPath={cpg_path}",
        "--param",
        f"outPath={inventory_path}",
        "--param",
        f"workspaceDir={workspace_dir}",
    ]
    return_code = run_command(
        command,
        cwd=work_dir,
        env=env,
        log=log_path,
    )
    if return_code != 0 or not inventory_path.is_file():
        raise RuntimeError(f"method inventory failed for chunk {chunk_id}")
    return list(iter_jsonl(inventory_path))


def recover_selected_samples(
    sample_ids: list[str],
    contexts: dict[str, dict[str, Any]],
    methods: list[dict[str, Any]],
    scratch_filename: str,
) -> list[dict[str, Any]]:
    return [
        recover_method(
            target_evidence(contexts[sample_id]),
            methods,
            scratch_filename,
        )
        for sample_id in sample_ids
    ]


def attach_attempt_result(
    recovered: list[dict[str, Any]],
    *,
    view_id: str,
    selected_frontend: str,
    attempts_log: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    for result in recovered:
        result.pop("schema_version", None)
        result.pop("recovery_policy", None)
        result.update(
            {
                "view_id": view_id,
                "selected_frontend": selected_frontend,
                "parse_attempts": attempts_log,
            }
        )
    return recovered


def merge_incomplete_attempts(
    successful_attempts: list[tuple[dict[str, Any], list[dict[str, Any]]]],
) -> list[tuple[dict[str, Any], str]]:
    if not successful_attempts:
        raise ValueError("cannot merge without a successful parse attempt")

    last_attempt, last_recovery = successful_attempts[-1]
    selected: dict[str, tuple[dict[str, Any], str]] = {
        result["sample_id"]: (result, last_attempt["language"])
        for result in last_recovery
    }
    resolved: set[str] = set()
    for attempt, recovery in successful_attempts:
        for result in recovery:
            sample_id = result["sample_id"]
            if (
                result["terminal_status"] == "target_method_resolved"
                and sample_id not in resolved
            ):
                selected[sample_id] = (result, attempt["language"])
                resolved.add(sample_id)
    return [selected[sample_id] for sample_id in sorted(selected)]


def finalize_exhausted_state(state: dict[str, Any]) -> None:
    row = state["row"]
    if not state["successful_attempts"]:
        state["results"] = make_terminal_rows(
            row,
            "joern_parse_failed_all_attempts",
            attempts_log=state["attempts_log"],
        )
        state["done"] = True
        return
    merged = merge_incomplete_attempts(state["successful_attempts"])
    output: list[dict[str, Any]] = []
    for result, selected_frontend in merged:
        output.extend(
            attach_attempt_result(
                [result],
                view_id=row["view_id"],
                selected_frontend=selected_frontend,
                attempts_log=state["attempts_log"],
            )
        )
    state["results"] = output
    state["done"] = True


def grouped_parse_views(
    rows: list[dict[str, Any]],
    contexts: dict[str, dict[str, Any]],
    materialized_dir: Path,
    joern_home: Path,
    inventory_script: Path,
    run_dir: Path,
    parse_jvm_args: list[str],
    script_jvm_args: list[str],
    chunk_size: int,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    states: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for row in rows:
        if row["terminal_status"] != "parser_ready":
            results.extend(
                make_terminal_rows(row, "coverage_excluded_macro_deferred", attempts_log=[])
            )
            continue
        states[row["view_id"]] = {
            "row": row,
            "next_attempt": 0,
            "attempts_log": [],
            "successful_attempts": [],
            "done": False,
            "results": None,
        }

    chunks_manifest: list[dict[str, Any]] = []
    parse_chunks = 0
    parse_success_chunks = 0
    inventory_runs = 0

    while any(not state["done"] for state in states.values()):
        tasks: list[dict[str, Any]] = []
        for view_id in sorted(states):
            state = states[view_id]
            if state["done"]:
                continue
            attempts = state["row"]["parse_attempts"]
            index = state["next_attempt"]
            if index >= len(attempts):
                finalize_exhausted_state(state)
                continue
            tasks.append({"state": state, "row": state["row"], "attempt": attempts[index]})
        if not tasks:
            break

        groups: dict[tuple[int, str], list[dict[str, Any]]] = {}
        for task in tasks:
            groups.setdefault(task_wave_key(task), []).append(task)

        for group_key in sorted(groups):
            attempt_index, language = group_key
            packed_chunks = compatible_define_chunks(groups[group_key], chunk_size)
            for chunk_index, packed in enumerate(packed_chunks):
                chunk_tasks = packed["tasks"]
                defines_tuple = tuple(packed["frontend_defines"])
                blocked_tuple = tuple(packed["blocked_frontend_defines"])
                define_hash = hashlib.sha256("\0".join(defines_tuple).encode()).hexdigest()[:10]
                chunk_id = f"wave_{attempt_index:02d}_{language}_{define_hash}_{chunk_index:05d}"
                work_dir = run_dir / "chunks" / chunk_id
                source_dir = work_dir / "src"
                work_dir.mkdir(parents=True)
                materialize_chunk_sources(chunk_tasks, materialized_dir, source_dir)
                env = attempt_environment(work_dir)
                cpg_path = work_dir / "cpg.bin"
                parse_ok = run_parse_attempt(
                    joern_home=joern_home,
                    parse_jvm_args=parse_jvm_args,
                    source_dir=source_dir,
                    cpg_path=cpg_path,
                    work_dir=work_dir,
                    env=env,
                    log_path=work_dir / "parse.log",
                    frontend_defines=list(defines_tuple),
                )
                parse_chunks += 1
                chunk_record = {
                    "chunk_id": chunk_id,
                    "attempt_index": attempt_index,
                    "language": language,
                    "frontend_defines": list(defines_tuple),
                    "blocked_frontend_defines": list(blocked_tuple),
                    "view_ids": [task["row"]["view_id"] for task in chunk_tasks],
                    "parse_ok": parse_ok,
                }
                chunks_manifest.append(chunk_record)

                if not parse_ok:
                    for task in chunk_tasks:
                        attempt = task["attempt"]
                        state = task["state"]
                        log = {
                            "attempt_index": attempt_index,
                            "language": language,
                            "status": "parse_failed",
                        }
                        required_defines = list(attempt.get("frontend_defines", []))
                        if required_defines:
                            log["frontend_defines"] = required_defines
                        state["attempts_log"].append(log)
                        state["next_attempt"] += 1
                    continue

                parse_success_chunks += 1
                methods = load_method_inventory(
                    joern_home=joern_home,
                    script_jvm_args=script_jvm_args,
                    inventory_script=inventory_script,
                    cpg_path=cpg_path,
                    work_dir=work_dir,
                    env=env,
                    log_path=work_dir / "inventory.log",
                    chunk_id=chunk_id,
                )
                inventory_runs += 1
                for task in chunk_tasks:
                    row = task["row"]
                    attempt = task["attempt"]
                    state = task["state"]
                    sample_ids = list(row.get("selected_sample_ids", []))
                    recovered = recover_selected_samples(
                        sample_ids,
                        contexts,
                        methods,
                        attempt["scratch_filename"],
                    )
                    resolved_count = sum(
                        result["terminal_status"] == "target_method_resolved"
                        for result in recovered
                    )
                    target_viable = resolved_count == len(recovered)
                    log = {
                        "attempt_index": attempt_index,
                        "language": language,
                        "status": (
                            "parse_succeeded_target_viable"
                            if target_viable
                            else "parse_succeeded_target_incomplete"
                        ),
                        "resolved_target_samples": resolved_count,
                        "selected_sample_count": len(recovered),
                    }
                    required_defines = list(attempt.get("frontend_defines", []))
                    if required_defines:
                        log["frontend_defines"] = required_defines
                    state["attempts_log"].append(log)
                    state["successful_attempts"].append((attempt, recovered))
                    state["next_attempt"] += 1
                    fallback_allowed = row.get("frontend_resolution", {}).get("resolution") != "hard"
                    if target_viable or not fallback_allowed:
                        state["results"] = attach_attempt_result(
                            recovered,
                            view_id=row["view_id"],
                            selected_frontend=language,
                            attempts_log=state["attempts_log"],
                        )
                        state["done"] = True

    for view_id in sorted(states):
        state = states[view_id]
        if not state["done"]:
            finalize_exhausted_state(state)
        results.extend(state["results"])

    execution = {
        "policy": EXECUTION_POLICY,
        "chunk_size": chunk_size,
        "parse_chunks": parse_chunks,
        "parse_success_chunks": parse_success_chunks,
        "inventory_runs": inventory_runs,
    }
    return results, execution, chunks_manifest

def load_parse_result_rows(results_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    summary_path = results_dir / "summary.json"
    results_path = results_dir / "sample_parse_method_results.jsonl"
    if not summary_path.is_file() or not results_path.is_file():
        raise ValueError(f"parse artifact incomplete: {results_dir}")
    summary = json.loads(summary_path.read_text())
    rows = [json.loads(line) for line in results_path.read_text().splitlines() if line.strip()]
    return rows, summary


def failed_view_ids_from_results(rows: list[dict[str, Any]]) -> set[str]:
    return {
        row["view_id"]
        for row in rows
        if row.get("terminal_status") != "target_method_resolved"
    }


def compatibility_affected_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        row
        for row in rows
        if any(attempt.get("frontend_defines") for attempt in row.get("parse_attempts", []))
    ]


def merge_baseline_retry_results(
    baseline_rows: list[dict[str, Any]],
    retry_rows: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    retry_by_key = {(row["view_id"], row["sample_id"]): row for row in retry_rows}
    merged: list[dict[str, Any]] = []
    reused_resolved = 0
    replaced_incomplete = 0
    for baseline in baseline_rows:
        key = (baseline["view_id"], baseline["sample_id"])
        if baseline.get("terminal_status") == "target_method_resolved":
            merged.append(baseline)
            reused_resolved += 1
            continue
        retry = retry_by_key.get(key)
        if retry is None:
            merged.append(baseline)
        else:
            merged.append(retry)
            replaced_incomplete += 1
    return merged, {
        "baseline_resolved_samples_reused": reused_resolved,
        "baseline_incomplete_samples_retried": replaced_incomplete,
    }


def write_artifact(
    rows: list[dict[str, Any]],
    output_dir: Path,
    inputs: dict[str, Any],
    view_ids: list[str],
    selection_mode: str,
    dataset: str,
    execution: dict[str, Any],
    merge_stats: dict[str, int] | None = None,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)

    staging = output_dir.with_name(output_dir.name + ".tmp")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    digest = hashlib.sha256()
    counts: Counter[str] = Counter()
    results_path = staging / "sample_parse_method_results.jsonl"
    with results_path.open("wb") as handle:
        for row in sorted(rows, key=lambda row: (row["view_id"], row["sample_id"])):
            payload = compact_json_bytes(row)
            handle.write(payload)
            digest.update(payload)
            counts[row["terminal_status"]] += 1
        handle.flush()
        os.fsync(handle.fileno())

    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": RUNNER,
        "dataset": dataset,
        "recovery_policy": RECOVERY_POLICY,
        "scope": {
            "selection_mode": selection_mode,
            "representative_shard": selection_mode == "representative_view_ids",
            "production_toolchain_claimed": False,
            "selected_view_count": len(view_ids),
            "execution_policy": execution["policy"],
            "chunk_size": execution["chunk_size"],
        },
        "inputs": inputs,
        "counts": {
            "samples": len(rows),
            "terminal_status": dict(sorted(counts.items())),
            "parse_chunks": execution["parse_chunks"],
            "parse_success_chunks": execution["parse_success_chunks"],
            "inventory_runs": execution["inventory_runs"],
            **(merge_stats or {}),
        },
        "artifacts": {
            "sample_parse_method_results.jsonl": {
                "rows": len(rows),
                "sha256": digest.hexdigest(),
            }
        },
    }
    if selection_mode == "representative_view_ids":
        summary["scope"]["view_ids"] = sorted(view_ids)
    summary_bytes = pretty_json_bytes(summary)
    (staging / "summary.json").write_bytes(summary_bytes)

    complete = {
        "schema_version": SCHEMA_VERSION,
        "artifact": RUNNER,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "results_sha256": digest.hexdigest(),
    }
    (staging / "_COMPLETE.json").write_bytes(pretty_json_bytes(complete))
    os.replace(staging, output_dir)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--parser-inputs", type=Path, required=True)
    parser.add_argument("--materialized-dir", type=Path, required=True)
    parser.add_argument("--sample-context", type=Path, required=True)
    parser.add_argument("--joern-home", type=Path, required=True)
    parser.add_argument("--inventory-script", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--scratch-root", type=Path, required=True)
    parser.add_argument("--chunk-size", type=int, default=64)
    parser.add_argument("--view-id", action="append", default=[])
    parser.add_argument("--view-id-file", type=Path)
    parser.add_argument("--all-parser-ready-views", action="store_true")
    parser.add_argument("--baseline-results-dir", type=Path)
    parser.add_argument("--parse-jvm-arg", action="append", default=[])
    parser.add_argument("--script-jvm-arg", action="append", default=[])
    return parser.parse_args()


def selected_view_ids(args: argparse.Namespace) -> set[str]:
    view_ids = set(args.view_id)
    if args.view_id_file is not None:
        args.view_id_file = args.view_id_file.resolve()
        view_ids.update(
            line.strip()
            for line in args.view_id_file.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
    modes = int(bool(args.all_parser_ready_views)) + int(bool(view_ids)) + int(args.baseline_results_dir is not None)
    if modes != 1:
        raise ValueError("choose exactly one of --all-parser-ready-views, --baseline-results-dir, or --view-id/--view-id-file")
    return view_ids


def main() -> None:
    args = parse_args()
    args.parser_inputs = args.parser_inputs.resolve()
    args.materialized_dir = args.materialized_dir.resolve()
    args.sample_context = args.sample_context.resolve()
    args.joern_home = args.joern_home.resolve()
    args.inventory_script = args.inventory_script.resolve()
    args.output_dir = args.output_dir.resolve()
    args.scratch_root = args.scratch_root.resolve()

    requested_view_ids = selected_view_ids(args)
    if args.baseline_results_dir is not None:
        args.baseline_results_dir = args.baseline_results_dir.resolve()
    parser_summary = args.parser_inputs / "summary.json"
    dataset = dataset_from_summary(parser_summary)
    materialized_summary = args.materialized_dir / "summary.json"
    materialized_dataset = dataset_from_summary(materialized_summary)
    if materialized_dataset != dataset:
        raise ValueError(
            f"dataset mismatch: parser inputs={dataset!r}, materialized={materialized_dataset!r}"
        )
    parser_manifest = args.parser_inputs / "parser_input_views.jsonl"
    baseline_rows: list[dict[str, Any]] | None = None
    baseline_summary: dict[str, Any] | None = None
    merge_stats: dict[str, int] | None = None
    if args.baseline_results_dir is not None:
        baseline_rows, baseline_summary = load_parse_result_rows(args.baseline_results_dir)
        if baseline_summary.get("dataset") != dataset:
            raise ValueError("baseline parse dataset differs from parser inputs")
        failed_view_ids = failed_view_ids_from_results(baseline_rows)
        failed_rows = load_rows(parser_manifest, failed_view_ids) if failed_view_ids else []
        rows = compatibility_affected_rows(failed_rows)
        selection_mode = "baseline_failed_compatibility_affected_retry_merge"
        view_ids = {row["view_id"] for row in baseline_rows}
    elif args.all_parser_ready_views:
        rows = load_all_parser_ready_rows(parser_manifest)
        selection_mode = "all_parser_ready_views"
        view_ids = {row["view_id"] for row in rows}
    else:
        rows = load_rows(parser_manifest, requested_view_ids)
        selection_mode = "representative_view_ids"
        view_ids = requested_view_ids
    sample_ids = {
        sample_id
        for row in rows
        for sample_id in row.get("selected_sample_ids", [])
    }
    contexts = load_contexts(args.sample_context, sample_ids) if sample_ids else {}

    if args.chunk_size < 1:
        raise ValueError("--chunk-size must be >= 1")
    run_dir = create_scratch_run_dir(args.scratch_root)
    retry_results, execution, chunks_manifest = grouped_parse_views(
        rows,
        contexts,
        args.materialized_dir,
        args.joern_home,
        args.inventory_script,
        run_dir,
        args.parse_jvm_arg,
        args.script_jvm_arg,
        args.chunk_size,
    )
    if baseline_rows is not None:
        results, merge_stats = merge_baseline_retry_results(baseline_rows, retry_results)
        merge_stats["baseline_problematic_views"] = len(failed_view_ids)
        merge_stats["compatibility_affected_retry_views"] = len(rows)
        merge_stats["baseline_problematic_views_reused_without_retry"] = len(failed_view_ids) - len(rows)
    else:
        results = retry_results
    run_manifest = {
        "runner": RUNNER,
        "execution_policy": EXECUTION_POLICY,
        "chunk_size": args.chunk_size,
        "selection_mode": selection_mode,
        "selected_view_count": len(view_ids),
        "retry_view_ids": sorted(row["view_id"] for row in rows) if baseline_rows is not None else None,
        "view_ids": sorted(view_ids) if selection_mode == "representative_view_ids" else None,
        "chunks": chunks_manifest,
    }
    (run_dir / "run_manifest.json").write_bytes(pretty_json_bytes(run_manifest))
    print(f"scratch_run_dir={run_dir}")

    inputs = {
        "parser_input_summary_sha256": sha256_file(parser_summary),
        "parser_input_views_sha256": sha256_file(parser_manifest),
        "materialized_summary_sha256": sha256_file(materialized_summary),
        "sample_context_sha256": sha256_file(args.sample_context),
        "inventory_script_sha256": sha256_file(args.inventory_script),
        "view_selection_sha256": (
            sha256_file(args.view_id_file)
            if args.view_id_file is not None
            else None
        ),
        "baseline_parse_summary_sha256": (
            sha256_file(args.baseline_results_dir / "summary.json")
            if args.baseline_results_dir is not None
            else None
        ),
        "baseline_parse_results_sha256": (
            sha256_file(args.baseline_results_dir / "sample_parse_method_results.jsonl")
            if args.baseline_results_dir is not None
            else None
        ),
    }
    write_artifact(
        results,
        args.output_dir,
        inputs,
        sorted(view_ids),
        selection_mode,
        dataset,
        execution,
        merge_stats=merge_stats,
    )


if __name__ == "__main__":
    main()
