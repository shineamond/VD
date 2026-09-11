from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from pipeline.joern.method_recovery import (
        RECOVERY_POLICY,
        recover_method,
        target_evidence,
    )
    from pipeline.artifact_io import compact_json_bytes, iter_jsonl, pretty_json_bytes, sha256_file
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.joern.method_recovery import (
        RECOVERY_POLICY,
        recover_method,
        target_evidence,
    )
    from pipeline.artifact_io import compact_json_bytes, iter_jsonl, pretty_json_bytes, sha256_file


RUNNER = {"name": "joern_parse_method_runner", "version": 6}
SCHEMA_VERSION = 3
EXECUTION_POLICY = {"name": "compatible_define_union_chunking", "version": 2}




def dataset_from_summary(path: Path) -> str:
    summary = json.loads(path.read_text())
    dataset = summary.get("dataset")
    if not isinstance(dataset, str) or not dataset:
        raise ValueError(f"artifact summary lacks non-empty dataset identity: {path}")
    return dataset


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
    source_prefixes: dict[str, bytes] | None = None,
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
        prefix = (source_prefixes or {}).get(row["view_id"], b"")
        if prefix:
            scratch_file.write_bytes(prefix + source.read_bytes())
        else:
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


def physical_code_span(source_bytes: bytes) -> tuple[int, int]:
    text = source_bytes.decode("utf-8", errors="replace")
    visible: list[str] = []
    index = 0
    state = "code"
    while index < len(text):
        char = text[index]
        nxt = text[index + 1] if index + 1 < len(text) else ""
        if state == "line_comment":
            if char == "\n":
                visible.append("\n")
                state = "code"
            else:
                visible.append(" ")
            index += 1
            continue
        if state == "block_comment":
            if char == "*" and nxt == "/":
                visible.extend((" ", " "))
                index += 2
                state = "code"
                continue
            visible.append("\n" if char == "\n" else " ")
            index += 1
            continue
        if state in {"string", "char"}:
            visible.append(char)
            if char == "\\" and index + 1 < len(text):
                visible.append(text[index + 1])
                index += 2
                continue
            if (state == "string" and char == '"') or (state == "char" and char == "'"):
                state = "code"
            index += 1
            continue
        if char == "/" and nxt == "/":
            visible.extend((" ", " "))
            index += 2
            state = "line_comment"
            continue
        if char == "/" and nxt == "*":
            visible.extend((" ", " "))
            index += 2
            state = "block_comment"
            continue
        visible.append(char)
        if char == '"':
            state = "string"
        elif char == "'":
            state = "char"
        index += 1

    lines = "".join(visible).split("\n")
    code_lines = [index + 1 for index, line in enumerate(lines) if line.strip()]
    if not code_lines:
        raise ValueError("canonical snippet has no physical code line")
    return code_lines[0], code_lines[-1]


def recover_selected_samples(
    sample_ids: list[str],
    contexts: dict[str, dict[str, Any]],
    methods: list[dict[str, Any]],
    scratch_filename: str,
    line_offset: int = 0,
    canonical_snippet_span: tuple[int, int] | None = None,
) -> list[dict[str, Any]]:
    recovered: list[dict[str, Any]] = []
    for sample_id in sample_ids:
        context = contexts[sample_id]
        if line_offset:
            context = dict(context)
            if context.get("source_mode") == "full_file":
                context["snippet_match_start_line"] += line_offset
                context["snippet_match_end_line"] += line_offset
        snippet_span = canonical_snippet_span
        if snippet_span is not None and line_offset:
            snippet_span = (
                snippet_span[0] + line_offset,
                snippet_span[1] + line_offset,
            )
        recovered.append(
            recover_method(
                target_evidence(context),
                methods,
                scratch_filename,
                canonical_snippet_span=snippet_span,
            )
        )
    return recovered


def attach_attempt_result(
    recovered: list[dict[str, Any]],
    *,
    view_id: str,
    selected_frontend: str,
    selected_chunk_id: str,
    attempts_log: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    for result in recovered:
        result.pop("schema_version", None)
        result.pop("recovery_policy", None)
        result.update(
            {
                "view_id": view_id,
                "selected_frontend": selected_frontend,
                "selected_chunk_id": selected_chunk_id,
                "parse_attempts": attempts_log,
            }
        )
    return recovered


def merge_incomplete_attempts(
    successful_attempts: list[tuple[dict[str, Any], list[dict[str, Any]], str]],
) -> list[tuple[dict[str, Any], str, str]]:
    if not successful_attempts:
        raise ValueError("cannot merge without a successful parse attempt")

    last_attempt, last_recovery, last_chunk_id = successful_attempts[-1]
    selected: dict[str, tuple[dict[str, Any], str, str]] = {
        result["sample_id"]: (result, last_attempt["language"], last_chunk_id)
        for result in last_recovery
    }
    resolved: set[str] = set()
    for attempt, recovery, chunk_id in successful_attempts:
        for result in recovery:
            sample_id = result["sample_id"]
            if (
                result["terminal_status"] == "target_method_resolved"
                and sample_id not in resolved
            ):
                selected[sample_id] = (result, attempt["language"], chunk_id)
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
    for result, selected_frontend, selected_chunk_id in merged:
        output.extend(
            attach_attempt_result(
                [result],
                view_id=row["view_id"],
                selected_frontend=selected_frontend,
                selected_chunk_id=selected_chunk_id,
                attempts_log=state["attempts_log"],
            )
        )
    state["results"] = output
    state["done"] = True


def execute_packed_chunk(
    *,
    packed: dict[str, Any],
    attempt_index: int,
    language: str,
    chunk_index: int,
    contexts: dict[str, dict[str, Any]],
    materialized_dir: Path,
    joern_home: Path,
    inventory_script: Path,
    run_dir: Path,
    parse_jvm_args: list[str],
    script_jvm_args: list[str],
    source_prefixes: dict[str, bytes] | None,
    recovery_line_offsets: dict[str, int] | None,
) -> dict[str, Any]:
    chunk_tasks = packed["tasks"]
    defines_tuple = tuple(packed["frontend_defines"])
    blocked_tuple = tuple(packed["blocked_frontend_defines"])
    define_hash = hashlib.sha256("\0".join(defines_tuple).encode()).hexdigest()[:10]
    chunk_id = f"wave_{attempt_index:02d}_{language}_{define_hash}_{chunk_index:05d}"
    work_dir = run_dir / "chunks" / chunk_id
    source_dir = work_dir / "src"
    work_dir.mkdir(parents=True)
    materialize_chunk_sources(
        chunk_tasks,
        materialized_dir,
        source_dir,
        source_prefixes=source_prefixes,
    )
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
    chunk_record = {
        "chunk_id": chunk_id,
        "attempt_index": attempt_index,
        "language": language,
        "frontend_defines": list(defines_tuple),
        "blocked_frontend_defines": list(blocked_tuple),
        "view_ids": [task["row"]["view_id"] for task in chunk_tasks],
        "parse_ok": parse_ok,
    }
    if not parse_ok:
        return {
            "chunk_record": chunk_record,
            "parse_ok": False,
            "inventory_run": False,
            "observations": [],
        }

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
    observations: list[dict[str, Any]] = []
    for task in chunk_tasks:
        row = task["row"]
        attempt = task["attempt"]
        sample_ids = list(row.get("selected_sample_ids", []))
        canonical_span = None
        if row.get("source_mode") == "canonical_snippet":
            canonical_span = physical_code_span(
                safe_source(
                    materialized_dir,
                    row["emitted_source"]["path"],
                ).read_bytes()
            )
        recovered = recover_selected_samples(
            sample_ids,
            contexts,
            methods,
            attempt["scratch_filename"],
            line_offset=(recovery_line_offsets or {}).get(row["view_id"], 0),
            canonical_snippet_span=canonical_span,
        )
        resolved_count = sum(
            result["terminal_status"] == "target_method_resolved"
            for result in recovered
        )
        observations.append({
            "view_id": row["view_id"],
            "attempt": attempt,
            "recovered": recovered,
            "resolved_count": resolved_count,
            "selected_sample_count": len(recovered),
        })
    return {
        "chunk_record": chunk_record,
        "parse_ok": True,
        "inventory_run": True,
        "observations": observations,
    }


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
    source_prefixes: dict[str, bytes] | None = None,
    recovery_line_offsets: dict[str, int] | None = None,
    exhaustive_non_hard_frontends: bool = False,
    workers: int = 1,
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
            chunk_args = [
                {
                    "packed": packed,
                    "attempt_index": attempt_index,
                    "language": language,
                    "chunk_index": chunk_index,
                    "contexts": contexts,
                    "materialized_dir": materialized_dir,
                    "joern_home": joern_home,
                    "inventory_script": inventory_script,
                    "run_dir": run_dir,
                    "parse_jvm_args": parse_jvm_args,
                    "script_jvm_args": script_jvm_args,
                    "source_prefixes": source_prefixes,
                    "recovery_line_offsets": recovery_line_offsets,
                }
                for chunk_index, packed in enumerate(packed_chunks)
            ]
            if workers == 1 or len(chunk_args) <= 1:
                chunk_results = [
                    execute_packed_chunk(**kwargs)
                    for kwargs in chunk_args
                ]
            else:
                with ThreadPoolExecutor(
                    max_workers=min(workers, len(chunk_args))
                ) as executor:
                    futures = [
                        executor.submit(execute_packed_chunk, **kwargs)
                        for kwargs in chunk_args
                    ]
                    chunk_results = [future.result() for future in futures]

            for packed, chunk_result in zip(packed_chunks, chunk_results):
                chunk_tasks = packed["tasks"]
                chunks_manifest.append(chunk_result["chunk_record"])
                parse_chunks += 1

                if not chunk_result["parse_ok"]:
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
                inventory_runs += int(chunk_result["inventory_run"])
                observations_by_view = {
                    observation["view_id"]: observation
                    for observation in chunk_result["observations"]
                }
                for task in chunk_tasks:
                    row = task["row"]
                    attempt = task["attempt"]
                    state = task["state"]
                    observation = observations_by_view[row["view_id"]]
                    recovered = observation["recovered"]
                    resolved_count = observation["resolved_count"]
                    target_viable = (
                        resolved_count == observation["selected_sample_count"]
                    )
                    log = {
                        "attempt_index": attempt_index,
                        "language": language,
                        "status": (
                            "parse_succeeded_target_viable"
                            if target_viable
                            else "parse_succeeded_target_incomplete"
                        ),
                        "resolved_target_samples": resolved_count,
                        "selected_sample_count": observation["selected_sample_count"],
                    }
                    required_defines = list(attempt.get("frontend_defines", []))
                    if required_defines:
                        log["frontend_defines"] = required_defines
                    state["attempts_log"].append(log)
                    selected_chunk_id = chunk_result["chunk_record"]["chunk_id"]
                    state["successful_attempts"].append((attempt, recovered, selected_chunk_id))
                    state["next_attempt"] += 1
                    fallback_allowed = (
                        row.get("frontend_resolution", {}).get("resolution")
                        != "hard"
                    )
                    should_stop = (
                        not fallback_allowed
                        or (
                            target_viable
                            and not exhaustive_non_hard_frontends
                        )
                    )
                    if should_stop:
                        state["results"] = attach_attempt_result(
                            recovered,
                            view_id=row["view_id"],
                            selected_frontend=language,
                            selected_chunk_id=selected_chunk_id,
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
        "exhaustive_non_hard_frontends": exhaustive_non_hard_frontends,
    }
    return results, execution, chunks_manifest

def write_artifact(
    rows: list[dict[str, Any]],
    output_dir: Path,
    inputs: dict[str, Any],
    view_ids: list[str],
    selection_mode: str,
    dataset: str,
    execution: dict[str, Any],
    run_dir: Path,
    chunks_manifest: list[dict[str, Any]],
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    staging = output_dir.with_name(output_dir.name + ".tmp")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    digest = hashlib.sha256()
    counts: Counter[str] = Counter()
    with (staging / "sample_parse_method_results.jsonl").open("wb") as handle:
        for row in sorted(rows, key=lambda row: (row["view_id"], row["sample_id"])):
            payload = compact_json_bytes(row)
            handle.write(payload)
            digest.update(payload)
            counts[row["terminal_status"]] += 1
        handle.flush()
        os.fsync(handle.fileno())

    cpg_dir = staging / "cpg"
    cpg_dir.mkdir()
    cpg_index_digest = hashlib.sha256()
    cpg_index_rows: list[dict[str, Any]] = []
    total_cpg_bytes = 0
    for chunk in sorted(chunks_manifest, key=lambda item: item["chunk_id"]):
        if not chunk.get("parse_ok"):
            continue
        chunk_id = chunk["chunk_id"]
        source = run_dir / "chunks" / chunk_id / "cpg.bin"
        if not source.is_file() or source.stat().st_size == 0:
            raise FileNotFoundError(f"missing successful chunk CPG: {source}")
        target = cpg_dir / f"{chunk_id}.bin"
        shutil.copy2(source, target)
        size_bytes = target.stat().st_size
        total_cpg_bytes += size_bytes
        cpg_index_rows.append({
            **chunk,
            "cpg_path": f"cpg/{target.name}",
            "cpg_sha256": sha256_file(target),
            "cpg_size_bytes": size_bytes,
        })

    with (staging / "cpg_index.jsonl").open("wb") as handle:
        for row in cpg_index_rows:
            payload = compact_json_bytes(row)
            handle.write(payload)
            cpg_index_digest.update(payload)
        handle.flush()
        os.fsync(handle.fileno())

    successful_chunk_ids = {row["chunk_id"] for row in cpg_index_rows}
    missing_selected_chunks = sorted({
        row["selected_chunk_id"] for row in rows
        if row.get("selected_chunk_id") is not None
    } - successful_chunk_ids)
    if missing_selected_chunks:
        raise ValueError(
            f"results reference non-durable CPG chunks: {missing_selected_chunks[:5]}"
        )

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
            "exhaustive_non_hard_frontends": execution["exhaustive_non_hard_frontends"],
        },
        "inputs": inputs,
        "counts": {
            "samples": len(rows),
            "terminal_status": dict(sorted(counts.items())),
            "parse_chunks": execution["parse_chunks"],
            "parse_success_chunks": execution["parse_success_chunks"],
            "inventory_runs": execution["inventory_runs"],
            "durable_cpg_chunks": len(cpg_index_rows),
            "durable_cpg_bytes": total_cpg_bytes,
        },
        "artifacts": {
            "sample_parse_method_results.jsonl": {
                "rows": len(rows),
                "sha256": digest.hexdigest(),
            },
            "cpg_index.jsonl": {
                "rows": len(cpg_index_rows),
                "sha256": cpg_index_digest.hexdigest(),
            },
        },
    }
    if selection_mode in {"representative_view_ids", "explicit_view_ids"}:
        summary["scope"]["view_ids"] = sorted(view_ids)
    summary_bytes = pretty_json_bytes(summary)
    (staging / "summary.json").write_bytes(summary_bytes)

    complete = {
        "schema_version": SCHEMA_VERSION,
        "artifact": RUNNER,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "results_sha256": digest.hexdigest(),
        "cpg_index_sha256": cpg_index_digest.hexdigest(),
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
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--view-id", action="append", default=[])
    parser.add_argument("--view-id-file", type=Path)
    parser.add_argument("--all-parser-ready-views", action="store_true")
    parser.add_argument("--representative-selection", action="store_true")
    parser.add_argument("--exhaustive-non-hard-frontends", action="store_true")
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
    explicit_selection = bool(args.view_id) or args.view_id_file is not None
    modes = int(bool(args.all_parser_ready_views)) + int(explicit_selection)
    if modes != 1:
        raise ValueError("choose exactly one of --all-parser-ready-views or --view-id/--view-id-file")
    if getattr(args, "representative_selection", False) and not explicit_selection:
        raise ValueError("--representative-selection requires explicit --view-id/--view-id-file")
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
    parser_summary = args.parser_inputs / "summary.json"
    dataset = dataset_from_summary(parser_summary)
    materialized_summary = args.materialized_dir / "summary.json"
    materialized_dataset = dataset_from_summary(materialized_summary)
    if materialized_dataset != dataset:
        raise ValueError(
            f"dataset mismatch: parser inputs={dataset!r}, materialized={materialized_dataset!r}"
        )
    parser_manifest = args.parser_inputs / "parser_input_views.jsonl"
    if args.all_parser_ready_views:
        rows = load_all_parser_ready_rows(parser_manifest)
        selection_mode = "all_parser_ready_views"
        view_ids = {row["view_id"] for row in rows}
    else:
        rows = load_rows(parser_manifest, requested_view_ids)
        selection_mode = (
            "representative_view_ids"
            if args.representative_selection
            else "explicit_view_ids"
        )
        view_ids = requested_view_ids
    sample_ids = {
        sample_id
        for row in rows
        for sample_id in row.get("selected_sample_ids", [])
    }
    contexts = load_contexts(args.sample_context, sample_ids) if sample_ids else {}

    if args.chunk_size < 1:
        raise ValueError("--chunk-size must be >= 1")
    if args.workers < 1:
        raise ValueError("--workers must be >= 1")
    run_dir = create_scratch_run_dir(args.scratch_root)
    results, execution, chunks_manifest = grouped_parse_views(
        rows,
        contexts,
        args.materialized_dir,
        args.joern_home,
        args.inventory_script,
        run_dir,
        args.parse_jvm_arg,
        args.script_jvm_arg,
        args.chunk_size,
        exhaustive_non_hard_frontends=args.exhaustive_non_hard_frontends,
        workers=args.workers,
    )
    run_manifest = {
        "runner": RUNNER,
        "execution_policy": EXECUTION_POLICY,
        "chunk_size": args.chunk_size,
        "workers": args.workers,
        "selection_mode": selection_mode,
        "selected_view_count": len(view_ids),
        "exhaustive_non_hard_frontends": args.exhaustive_non_hard_frontends,
        "view_ids": sorted(view_ids) if selection_mode in {"representative_view_ids", "explicit_view_ids"} else None,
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
    }
    write_artifact(
        results,
        args.output_dir,
        inputs,
        sorted(view_ids),
        selection_mode,
        dataset,
        execution,
        run_dir,
        chunks_manifest,
    )


if __name__ == "__main__":
    main()
