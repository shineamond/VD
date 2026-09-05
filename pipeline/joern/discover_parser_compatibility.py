from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

try:
    from pipeline.joern.run_parse_method import (
        attempt_environment,
        create_scratch_run_dir,
        load_contexts,
        load_method_inventory,
        load_rows,
        materialize_chunk_sources,
        pretty_json_bytes,
        recover_selected_samples,
        run_parse_attempt,
        safe_source,
    )
    from pipeline.macro.artifact_io import sha256_file
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.joern.run_parse_method import (
        attempt_environment,
        create_scratch_run_dir,
        load_contexts,
        load_method_inventory,
        load_rows,
        materialize_chunk_sources,
        pretty_json_bytes,
        recover_selected_samples,
        run_parse_attempt,
        safe_source,
    )
    from pipeline.macro.artifact_io import sha256_file

DISCOVERER = {"name": "parser_compatibility_discovery", "version": 1}
SCHEMA_VERSION = 1
POLICY = {"name": "parser_compatibility_discovery", "version": 1}


def compact_json_bytes(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def load_policy(path: Path) -> dict[str, Any]:
    policy = json.loads(path.read_text())
    if {"name": policy.get("name"), "version": policy.get("version")} != POLICY:
        raise ValueError("requires parser_compatibility_discovery/v1")
    if policy.get("probe_acceptance") != "parse_success_and_all_selected_targets_resolve":
        raise ValueError("unsupported compatibility discovery acceptance policy")
    classes = policy.get("candidate_classes")
    if not isinstance(classes, list) or not classes:
        raise ValueError("discovery policy lacks candidate classes")
    return policy


def definition(token: str, replacement: str) -> str:
    return token if replacement == "" else f"{token}={replacement}"


def signature_region(lines: list[str], start_line: int | None, end_line: int | None) -> str:
    start = max(1, start_line or 1)
    stop = min(len(lines), end_line or min(len(lines), start + 30), start + 30)
    chosen: list[str] = []
    for line_no in range(start, stop + 1):
        line = lines[line_no - 1]
        chosen.append(line)
        if "{" in line:
            break
    return "\n".join(chosen)


def mine_candidates(
    source: bytes,
    unresolved_sample_ids: list[str],
    contexts: dict[str, dict[str, Any]],
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    text = source.decode("utf-8", errors="ignore")
    lines = text.splitlines()
    enabled = {entry["name"]: entry for entry in policy["candidate_classes"]}
    found: dict[str, dict[str, Any]] = {}

    for sample_id in unresolved_sample_ids:
        context = contexts[sample_id]
        region = signature_region(
            lines,
            context.get("snippet_match_start_line"),
            context.get("snippet_match_end_line"),
        )
        if "leading_parameter_annotation" in enabled:
            for line in region.splitlines()[1:]:
                match = re.match(r"^[ \t]*([A-Z][A-Z0-9_]*)[ \t]+(?=[A-Za-z_])", line)
                if match:
                    token = match.group(1)
                    entry = enabled["leading_parameter_annotation"]
                    found.setdefault(token, {
                        "token": token,
                        "candidate_class": "leading_parameter_annotation",
                        "replacement_candidates": list(entry["replacement_candidates"]),
                    })
        if "double_underscore_function_decorator" in enabled:
            for match in re.finditer(r"\b(?:static|extern)[ \t]+(__[A-Za-z_][A-Za-z0-9_]*)[ \t]+", region):
                token = match.group(1)
                entry = enabled["double_underscore_function_decorator"]
                found.setdefault(token, {
                    "token": token,
                    "candidate_class": "double_underscore_function_decorator",
                    "replacement_candidates": list(entry["replacement_candidates"]),
                })

    max_candidates = int(policy.get("max_candidates_per_view", 12))
    return [found[token] for token in sorted(found)][:max_candidates]


def baseline_attempt(attempt: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in attempt.items()
        if key not in {"frontend_defines", "blocked_frontend_defines"}
    }


def probe_view(
    *,
    row: dict[str, Any],
    contexts: dict[str, dict[str, Any]],
    materialized_dir: Path,
    joern_home: Path,
    inventory_script: Path,
    run_dir: Path,
    parse_jvm_args: list[str],
    script_jvm_args: list[str],
    frontend_defines: list[str],
    probe_id: str,
) -> dict[str, Any]:
    resolved_any: set[str] = set()
    attempts_log: list[dict[str, Any]] = []
    selected = list(row.get("selected_sample_ids", []))
    for original in row["parse_attempts"]:
        attempt = baseline_attempt(original)
        work_dir = run_dir / "probes" / probe_id / f"attempt_{attempt['attempt_index']}_{attempt['language']}"
        source_dir = work_dir / "src"
        work_dir.mkdir(parents=True)
        task = {"row": row, "attempt": attempt}
        materialize_chunk_sources([task], materialized_dir, source_dir)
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
            frontend_defines=frontend_defines,
        )
        log: dict[str, Any] = {
            "attempt_index": attempt["attempt_index"],
            "language": attempt["language"],
            "parse_ok": parse_ok,
        }
        if not parse_ok:
            attempts_log.append(log)
            continue
        methods = load_method_inventory(
            joern_home=joern_home,
            script_jvm_args=script_jvm_args,
            inventory_script=inventory_script,
            cpg_path=cpg_path,
            work_dir=work_dir,
            env=env,
            log_path=work_dir / "inventory.log",
            chunk_id=probe_id,
        )
        recovered = recover_selected_samples(selected, contexts, methods, attempt["scratch_filename"])
        resolved = {
            result["sample_id"]
            for result in recovered
            if result["terminal_status"] == "target_method_resolved"
        }
        resolved_any.update(resolved)
        log["resolved_target_samples"] = len(resolved)
        log["selected_sample_count"] = len(selected)
        attempts_log.append(log)
        if len(resolved) == len(selected):
            return {
                "target_viable": True,
                "selected_frontend": attempt["language"],
                "resolved_any": sorted(resolved_any),
                "attempts": attempts_log,
            }
    return {
        "target_viable": False,
        "selected_frontend": None,
        "resolved_any": sorted(resolved_any),
        "attempts": attempts_log,
    }


def discover_view(
    *,
    row: dict[str, Any],
    unresolved_sample_ids: list[str],
    contexts: dict[str, dict[str, Any]],
    materialized_dir: Path,
    joern_home: Path,
    inventory_script: Path,
    run_dir: Path,
    parse_jvm_args: list[str],
    script_jvm_args: list[str],
    policy: dict[str, Any],
) -> dict[str, Any]:
    view_id = row["view_id"]
    cache: dict[tuple[str, ...], dict[str, Any]] = {
        (): {"target_viable": False, "selected_frontend": None, "resolved_any": [], "attempts": []}
    }
    probe_counter = 0

    def probe(defines: list[str]) -> dict[str, Any]:
        nonlocal probe_counter
        key = tuple(sorted(defines))
        if key not in cache:
            probe_counter += 1
            cache[key] = probe_view(
                row=row,
                contexts=contexts,
                materialized_dir=materialized_dir,
                joern_home=joern_home,
                inventory_script=inventory_script,
                run_dir=run_dir,
                parse_jvm_args=parse_jvm_args,
                script_jvm_args=script_jvm_args,
                frontend_defines=list(key),
                probe_id=f"{view_id}_{probe_counter:03d}",
            )
        return cache[key]

    source = safe_source(materialized_dir, row["emitted_source"]["path"]).read_bytes()
    candidates = mine_candidates(source, unresolved_sample_ids, contexts, policy)
    if not candidates:
        return {
            "view_id": view_id,
            "status": "unresolved_no_candidates",
            "required_defines": [],
            "candidates": [],
            "unresolved_sample_ids": unresolved_sample_ids,
            "probe_count": 0,
        }

    chosen = [definition(c["token"], c["replacement_candidates"][0]) for c in candidates]
    full = probe(chosen)
    if not full["target_viable"]:
        return {
            "view_id": view_id,
            "status": "unresolved_candidates_failed",
            "required_defines": [],
            "candidates": candidates,
            "unresolved_sample_ids": unresolved_sample_ids,
            "probe_count": probe_counter,
        }

    required = list(chosen)
    for define_value in list(required):
        trial = [item for item in required if item != define_value]
        if probe(trial)["target_viable"]:
            required = trial

    evidence_by_define: dict[str, dict[str, Any]] = {}
    for candidate in candidates:
        preferred = definition(candidate["token"], candidate["replacement_candidates"][0])
        if preferred in required:
            evidence_by_define[preferred] = {
                "token": candidate["token"],
                "define": preferred,
                "candidate_class": candidate["candidate_class"],
                "basis": "syntactic_role_hypothesis_verified_by_differential_joern_probe",
            }
    return {
        "view_id": view_id,
        "status": "resolved_with_discovery",
        "required_defines": sorted(required),
        "definition_evidence": [evidence_by_define[d] for d in sorted(required)],
        "candidates": candidates,
        "unresolved_sample_ids": unresolved_sample_ids,
        "probe_count": probe_counter,
    }


def load_baseline_failures(
    results_dir: Path, selected_ids: set[str] | None = None
) -> tuple[dict[str, list[str]], dict[str, Any]]:
    summary_path = results_dir / "summary.json"
    results_path = results_dir / "sample_parse_method_results.jsonl"
    if not summary_path.is_file() or not results_path.is_file():
        raise ValueError(f"baseline parse artifact incomplete: {results_dir}")
    summary = json.loads(summary_path.read_text())
    failures: dict[str, list[str]] = defaultdict(list)
    with results_path.open() as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            view_id = row.get("view_id")
            if selected_ids is not None and view_id not in selected_ids:
                continue
            if row.get("terminal_status") != "target_method_resolved":
                failures[view_id].append(row["sample_id"])
    return {view_id: sorted(sample_ids) for view_id, sample_ids in failures.items()}, summary


def selected_sample_ids(rows: list[dict[str, Any]]) -> set[str]:
    return {sample_id for row in rows for sample_id in row.get("selected_sample_ids", [])}


def write_artifact(
    *,
    output_dir: Path,
    dataset: str,
    rows: list[dict[str, Any]],
    inputs: dict[str, Any],
    policy: dict[str, Any],
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    staging = output_dir.with_name(output_dir.name + ".tmp")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    definitions: dict[str, dict[str, Any]] = {}
    conflicts: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        for evidence in row.get("definition_evidence", []):
            token = evidence["token"]
            conflicts[token].add(evidence["define"])
            definitions.setdefault(evidence["define"], {**evidence, "view_ids": []})["view_ids"].append(row["view_id"])
    conflicting_tokens = sorted(token for token, values in conflicts.items() if len(values) > 1)
    if conflicting_tokens:
        raise ValueError(f"conflicting discovered replacements: {conflicting_tokens}")

    view_digest = hashlib.sha256()
    with (staging / "view_constraints.jsonl").open("wb") as handle:
        for row in sorted(rows, key=lambda value: value["view_id"]):
            payload = compact_json_bytes(row)
            handle.write(payload)
            view_digest.update(payload)
    definition_rows = []
    for key in sorted(definitions):
        entry = definitions[key]
        entry["view_ids"] = sorted(set(entry["view_ids"]))
        definition_rows.append(entry)
    definitions_bytes = pretty_json_bytes({
        "schema_version": SCHEMA_VERSION,
        "artifact": DISCOVERER,
        "definitions": definition_rows,
    })
    (staging / "definitions.json").write_bytes(definitions_bytes)

    counts = Counter(row["status"] for row in rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": DISCOVERER,
        "dataset": dataset,
        "policy": POLICY,
        "scope": {
            "definitions_are_parser_only": True,
            "promoted_to_source_or_macro_truth": False,
            "probe_acceptance": policy["probe_acceptance"],
            "minimization": policy["minimization"],
        },
        "inputs": inputs,
        "counts": {
            "views": len(rows),
            "status": dict(sorted(counts.items())),
            "discovered_definitions": len(definition_rows),
            "joern_probes": sum(int(row.get("probe_count", 0)) for row in rows),
        },
        "artifacts": {
            "view_constraints.jsonl": {"rows": len(rows), "sha256": view_digest.hexdigest()},
            "definitions.json": {"sha256": hashlib.sha256(definitions_bytes).hexdigest()},
        },
    }
    summary_bytes = pretty_json_bytes(summary)
    (staging / "summary.json").write_bytes(summary_bytes)
    complete = {
        "schema_version": SCHEMA_VERSION,
        "artifact": DISCOVERER,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "view_constraints_sha256": view_digest.hexdigest(),
        "definitions_sha256": hashlib.sha256(definitions_bytes).hexdigest(),
    }
    (staging / "_COMPLETE.json").write_bytes(pretty_json_bytes(complete))
    os.replace(staging, output_dir)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Discover parser-only compatibility definitions using deterministic differential Joern probes")
    parser.add_argument("--parser-inputs", type=Path, required=True)
    parser.add_argument("--materialized-dir", type=Path, required=True)
    parser.add_argument("--sample-context", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--baseline-results-dir", type=Path, required=True)
    parser.add_argument("--joern-home", type=Path, required=True)
    parser.add_argument("--inventory-script", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--scratch-root", type=Path, required=True)
    parser.add_argument("--view-id-file", type=Path)
    parser.add_argument("--parse-jvm-arg", action="append", default=[])
    parser.add_argument("--script-jvm-arg", action="append", default=[])
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    for name in ("parser_inputs", "materialized_dir", "sample_context", "policy", "baseline_results_dir", "joern_home", "inventory_script", "output_dir", "scratch_root"):
        setattr(args, name, getattr(args, name).resolve())
    if args.view_id_file is not None:
        args.view_id_file = args.view_id_file.resolve()

    policy = load_policy(args.policy)
    parser_summary_path = args.parser_inputs / "summary.json"
    parser_manifest = args.parser_inputs / "parser_input_views.jsonl"
    parser_summary = json.loads(parser_summary_path.read_text())
    dataset = parser_summary.get("dataset")
    if not isinstance(dataset, str) or not dataset:
        raise ValueError("parser inputs lack dataset identity")
    selected_ids = (
        {line.strip() for line in args.view_id_file.read_text().splitlines() if line.strip() and not line.lstrip().startswith("#")}
        if args.view_id_file is not None else None
    )
    failures, baseline_summary = load_baseline_failures(args.baseline_results_dir, selected_ids)
    if baseline_summary.get("dataset") != dataset:
        raise ValueError("baseline parse dataset differs from parser inputs")
    view_ids = set(failures)
    rows = load_rows(parser_manifest, view_ids) if view_ids else []
    sample_ids = selected_sample_ids(rows)
    contexts = load_contexts(args.sample_context, sample_ids) if sample_ids else {}
    run_dir = create_scratch_run_dir(args.scratch_root)

    discovered = []
    for row in rows:
        discovered.append(discover_view(
            row=row,
            unresolved_sample_ids=failures[row["view_id"]],
            contexts=contexts,
            materialized_dir=args.materialized_dir,
            joern_home=args.joern_home,
            inventory_script=args.inventory_script,
            run_dir=run_dir,
            parse_jvm_args=args.parse_jvm_arg,
            script_jvm_args=args.script_jvm_arg,
            policy=policy,
        ))

    run_manifest = {
        "discoverer": DISCOVERER,
        "policy": POLICY,
        "view_ids": sorted(view_ids),
        "result_status": {row["view_id"]: row["status"] for row in discovered},
    }
    (run_dir / "run_manifest.json").write_bytes(pretty_json_bytes(run_manifest))
    print(f"scratch_run_dir={run_dir}")

    inputs = {
        "parser_input_summary_sha256": sha256_file(parser_summary_path),
        "parser_input_views_sha256": sha256_file(parser_manifest),
        "baseline_parse_summary_sha256": sha256_file(args.baseline_results_dir / "summary.json"),
        "baseline_parse_results_sha256": sha256_file(args.baseline_results_dir / "sample_parse_method_results.jsonl"),
        "materialized_summary_sha256": sha256_file(args.materialized_dir / "summary.json"),
        "sample_context_sha256": sha256_file(args.sample_context),
        "policy_sha256": sha256_file(args.policy),
        "inventory_script_sha256": sha256_file(args.inventory_script),
        "view_selection_sha256": sha256_file(args.view_id_file) if args.view_id_file else None,
    }
    write_artifact(output_dir=args.output_dir, dataset=dataset, rows=discovered, inputs=inputs, policy=policy)


if __name__ == "__main__":
    main()
