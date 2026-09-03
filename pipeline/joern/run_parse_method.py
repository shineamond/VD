from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from collections import Counter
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


RUNNER = {"name": "joern_parse_method_runner", "version": 2}
SCHEMA_VERSION = 1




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


def materialize_attempt_source(
    source: Path,
    expected_sha: str,
    attempt: dict[str, Any],
    work_dir: Path,
) -> Path:
    source_dir = work_dir / "src"
    source_dir.mkdir(parents=True, exist_ok=True)

    scratch_file = source_dir / attempt["scratch_filename"]
    shutil.copyfile(source, scratch_file)
    if sha256_file(scratch_file) != expected_sha:
        raise ValueError("scratch copy SHA mismatch")

    return source_dir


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
    view_id: str,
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
        raise RuntimeError(f"method inventory failed for {view_id}")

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


def parse_view(
    row: dict[str, Any],
    contexts: dict[str, dict[str, Any]],
    materialized_dir: Path,
    joern_home: Path,
    inventory_script: Path,
    scratch_root: Path,
    logs_root: Path,
    parse_jvm_args: list[str],
    script_jvm_args: list[str],
) -> list[dict[str, Any]]:
    if row["terminal_status"] != "parser_ready":
        return make_terminal_rows(
            row,
            "coverage_excluded_macro_deferred",
            attempts_log=[],
        )

    view_id = row["view_id"]
    source = safe_source(materialized_dir, row["emitted_source"]["path"])
    expected_sha = row["emitted_source"]["sha256"]
    if sha256_file(source) != expected_sha:
        raise ValueError(f"emitted SHA mismatch for {view_id}")

    sample_ids = list(row.get("selected_sample_ids", []))
    fallback_allowed = (
        row.get("frontend_resolution", {}).get("resolution") != "hard"
    )
    attempts_log: list[dict[str, Any]] = []
    any_parse_success = False
    successful_attempts: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []

    for attempt in row["parse_attempts"]:
        attempt_index = attempt["attempt_index"]
        work_dir = scratch_root / view_id / f"attempt_{attempt_index}"
        source_dir = materialize_attempt_source(
            source,
            expected_sha,
            attempt,
            work_dir,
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
            log_path=logs_root / f"{view_id}.attempt{attempt_index}.parse.log",
            frontend_defines=list(attempt.get("frontend_defines", [])),
        )
        if not parse_ok:
            attempt_log = {
                "attempt_index": attempt_index,
                "language": attempt["language"],
                "status": "parse_failed",
            }
            if attempt.get("frontend_defines"):
                attempt_log["frontend_defines"] = list(attempt["frontend_defines"])
            attempts_log.append(attempt_log)
            continue

        any_parse_success = True
        methods = load_method_inventory(
            joern_home=joern_home,
            script_jvm_args=script_jvm_args,
            inventory_script=inventory_script,
            cpg_path=cpg_path,
            work_dir=work_dir,
            env=env,
            log_path=logs_root / f"{view_id}.attempt{attempt_index}.inventory.log",
            view_id=view_id,
        )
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

        attempt_log = {
            "attempt_index": attempt_index,
            "language": attempt["language"],
            "status": (
                "parse_succeeded_target_viable"
                if target_viable
                else "parse_succeeded_target_incomplete"
            ),
            "resolved_target_samples": resolved_count,
            "selected_sample_count": len(recovered),
        }
        if attempt.get("frontend_defines"):
            attempt_log["frontend_defines"] = list(attempt["frontend_defines"])
        attempts_log.append(attempt_log)
        successful_attempts.append((attempt, recovered))

        if target_viable or not fallback_allowed:
            return attach_attempt_result(
                recovered,
                view_id=view_id,
                selected_frontend=attempt["language"],
                attempts_log=attempts_log,
            )

    if not any_parse_success:
        return make_terminal_rows(
            row,
            "joern_parse_failed_all_attempts",
            attempts_log=attempts_log,
        )

    merged = merge_incomplete_attempts(successful_attempts)
    output: list[dict[str, Any]] = []
    for result, selected_frontend in merged:
        output.extend(
            attach_attempt_result(
                [result],
                view_id=view_id,
                selected_frontend=selected_frontend,
                attempts_log=attempts_log,
            )
        )
    return output


def write_artifact(
    rows: list[dict[str, Any]],
    output_dir: Path,
    inputs: dict[str, Any],
    view_ids: list[str],
    dataset: str,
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
            "representative_shard": True,
            "production_toolchain_claimed": False,
            "view_ids": sorted(view_ids),
        },
        "inputs": inputs,
        "counts": {
            "samples": len(rows),
            "terminal_status": dict(sorted(counts.items())),
        },
        "artifacts": {
            "sample_parse_method_results.jsonl": {
                "rows": len(rows),
                "sha256": digest.hexdigest(),
            }
        },
    }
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
    parser.add_argument("--view-id", action="append", default=[])
    parser.add_argument("--view-id-file", type=Path)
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

    if not view_ids:
        raise ValueError("at least one --view-id or --view-id-file entry is required")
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

    view_ids = selected_view_ids(args)
    parser_summary = args.parser_inputs / "summary.json"
    dataset = dataset_from_summary(parser_summary)
    materialized_summary = args.materialized_dir / "summary.json"
    materialized_dataset = dataset_from_summary(materialized_summary)
    if materialized_dataset != dataset:
        raise ValueError(
            f"dataset mismatch: parser inputs={dataset!r}, materialized={materialized_dataset!r}"
        )
    parser_manifest = args.parser_inputs / "parser_input_views.jsonl"
    rows = load_rows(parser_manifest, view_ids)
    sample_ids = {
        sample_id
        for row in rows
        for sample_id in row.get("selected_sample_ids", [])
    }
    contexts = load_contexts(args.sample_context, sample_ids)

    if args.scratch_root.exists():
        shutil.rmtree(args.scratch_root)
    args.scratch_root.mkdir(parents=True)
    logs_root = args.scratch_root / "logs"

    results: list[dict[str, Any]] = []
    for row in rows:
        results.extend(
            parse_view(
                row,
                contexts,
                args.materialized_dir,
                args.joern_home,
                args.inventory_script,
                args.scratch_root,
                logs_root,
                args.parse_jvm_arg,
                args.script_jvm_arg,
            )
        )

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
    write_artifact(results, args.output_dir, inputs, sorted(view_ids), dataset)


if __name__ == "__main__":
    main()
