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
        create_scratch_run_dir,
        grouped_parse_views,
        load_contexts,
        load_rows,
        pretty_json_bytes,
        safe_source,
    )
    from pipeline.macro.artifact_io import sha256_file
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.joern.run_parse_method import (
        create_scratch_run_dir,
        grouped_parse_views,
        load_contexts,
        load_rows,
        pretty_json_bytes,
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


def probe_row(row: dict[str, Any], defines: list[str]) -> dict[str, Any]:
    copied = json.loads(json.dumps(row))
    for attempt in copied.get("parse_attempts", []):
        attempt["frontend_defines"] = sorted(defines)
    return copied


def batch_probe(
    *,
    hypotheses: dict[str, list[str]],
    rows_by_id: dict[str, dict[str, Any]],
    contexts: dict[str, dict[str, Any]],
    materialized_dir: Path,
    joern_home: Path,
    inventory_script: Path,
    run_dir: Path,
    parse_jvm_args: list[str],
    script_jvm_args: list[str],
    chunk_size: int,
) -> tuple[dict[str, bool], dict[str, Any], list[dict[str, Any]]]:
    probe_rows = [probe_row(rows_by_id[view_id], hypotheses[view_id]) for view_id in sorted(hypotheses)]
    results, execution, chunks = grouped_parse_views(
        probe_rows,
        contexts,
        materialized_dir,
        joern_home,
        inventory_script,
        run_dir,
        parse_jvm_args,
        script_jvm_args,
        chunk_size,
    )
    status: dict[str, bool] = {}
    by_view: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for result in results:
        by_view[result["view_id"]].append(result)
    for view_id in hypotheses:
        selected_count = len(rows_by_id[view_id].get("selected_sample_ids", []))
        recovered = by_view.get(view_id, [])
        status[view_id] = (
            len(recovered) == selected_count
            and all(result.get("terminal_status") == "target_method_resolved" for result in recovered)
        )
    return status, execution, chunks


def discover_rows_batched(
    *,
    rows: list[dict[str, Any]],
    failures: dict[str, list[str]],
    contexts: dict[str, dict[str, Any]],
    materialized_dir: Path,
    joern_home: Path,
    inventory_script: Path,
    run_dir: Path,
    parse_jvm_args: list[str],
    script_jvm_args: list[str],
    policy: dict[str, Any],
    chunk_size: int,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    if chunk_size < 1:
        raise ValueError("--probe-chunk-size must be >= 1")
    rows_by_id = {row["view_id"]: row for row in rows}
    states: dict[str, dict[str, Any]] = {}
    discovered: dict[str, dict[str, Any]] = {}
    for row in rows:
        view_id = row["view_id"]
        source = safe_source(materialized_dir, row["emitted_source"]["path"]).read_bytes()
        candidates = mine_candidates(source, failures[view_id], contexts, policy)
        if not candidates:
            discovered[view_id] = {
                "view_id": view_id,
                "status": "unresolved_no_candidates",
                "required_defines": [],
                "candidates": [],
                "unresolved_sample_ids": failures[view_id],
                "probe_count": 0,
            }
            continue
        chosen = [definition(c["token"], c["replacement_candidates"][0]) for c in candidates]
        states[view_id] = {
            "candidates": candidates,
            "required": list(chosen),
            "deletion_order": list(chosen),
            "next_delete": 0,
            "probe_count": 0,
            "phase": "full",
        }

    total_execution = {"parse_chunks": 0, "parse_success_chunks": 0, "inventory_runs": 0}
    chunks_manifest: list[dict[str, Any]] = []
    round_index = 0

    while states:
        hypotheses: dict[str, list[str]] = {}
        viable: dict[str, bool] = {}
        for view_id in sorted(states):
            state = states[view_id]
            if state["phase"] == "full":
                hypothesis = list(state["required"])
            else:
                define_value = state["deletion_order"][state["next_delete"]]
                hypothesis = [item for item in state["required"] if item != define_value]
            if hypothesis:
                hypotheses[view_id] = hypothesis
                state["probe_count"] += 1
            else:
                viable[view_id] = False

        if hypotheses:
            round_dir = run_dir / f"batch_round_{round_index:03d}"
            round_dir.mkdir(parents=True, exist_ok=True)
            probed_viable, execution, chunks = batch_probe(
                hypotheses=hypotheses,
                rows_by_id=rows_by_id,
                contexts=contexts,
                materialized_dir=materialized_dir,
                joern_home=joern_home,
                inventory_script=inventory_script,
                run_dir=round_dir,
                parse_jvm_args=parse_jvm_args,
                script_jvm_args=script_jvm_args,
                chunk_size=chunk_size,
            )
            viable.update(probed_viable)
            for key in total_execution:
                total_execution[key] += int(execution[key])
            for chunk in chunks:
                chunks_manifest.append({"round": round_index, **chunk})

        finished: list[str] = []
        for view_id in sorted(states):
            state = states[view_id]
            if state["phase"] == "full":
                if not viable[view_id]:
                    discovered[view_id] = {
                        "view_id": view_id,
                        "status": "unresolved_candidates_failed",
                        "required_defines": [],
                        "candidates": state["candidates"],
                        "unresolved_sample_ids": failures[view_id],
                        "probe_count": state["probe_count"],
                    }
                    finished.append(view_id)
                    continue
                state["phase"] = "minimize"
                if not state["deletion_order"]:
                    finished.append(view_id)
            else:
                define_value = state["deletion_order"][state["next_delete"]]
                if viable[view_id]:
                    state["required"] = [item for item in state["required"] if item != define_value]
                state["next_delete"] += 1
                if state["next_delete"] >= len(state["deletion_order"]):
                    finished.append(view_id)

        for view_id in finished:
            if view_id in discovered:
                states.pop(view_id, None)
                continue
            state = states.pop(view_id)
            evidence_by_define: dict[str, dict[str, Any]] = {}
            for candidate in state["candidates"]:
                preferred = definition(candidate["token"], candidate["replacement_candidates"][0])
                if preferred in state["required"]:
                    evidence_by_define[preferred] = {
                        "token": candidate["token"],
                        "define": preferred,
                        "candidate_class": candidate["candidate_class"],
                        "basis": "syntactic_role_hypothesis_verified_by_batched_differential_joern_probe",
                    }
            discovered[view_id] = {
                "view_id": view_id,
                "status": "resolved_with_discovery",
                "required_defines": sorted(state["required"]),
                "definition_evidence": [evidence_by_define[d] for d in sorted(state["required"])],
                "candidates": state["candidates"],
                "unresolved_sample_ids": failures[view_id],
                "probe_count": state["probe_count"],
            }
        round_index += 1

    total_execution["probe_rounds"] = round_index
    total_execution["chunk_size"] = chunk_size
    return [discovered[view_id] for view_id in sorted(discovered)], total_execution, chunks_manifest


def write_artifact(
    *,
    output_dir: Path,
    dataset: str,
    rows: list[dict[str, Any]],
    inputs: dict[str, Any],
    policy: dict[str, Any],
    execution: dict[str, Any] | None = None,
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
            "parse_chunks": int((execution or {}).get("parse_chunks", 0)),
            "parse_success_chunks": int((execution or {}).get("parse_success_chunks", 0)),
            "inventory_runs": int((execution or {}).get("inventory_runs", 0)),
            "probe_rounds": int((execution or {}).get("probe_rounds", 0)),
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
    parser.add_argument("--probe-chunk-size", type=int, default=64)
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

    discovered, execution, chunks_manifest = discover_rows_batched(
        rows=rows,
        failures=failures,
        contexts=contexts,
        materialized_dir=args.materialized_dir,
        joern_home=args.joern_home,
        inventory_script=args.inventory_script,
        run_dir=run_dir,
        parse_jvm_args=args.parse_jvm_arg,
        script_jvm_args=args.script_jvm_arg,
        policy=policy,
        chunk_size=args.probe_chunk_size,
    )

    run_manifest = {
        "discoverer": DISCOVERER,
        "policy": POLICY,
        "view_ids": sorted(view_ids),
        "probe_chunk_size": args.probe_chunk_size,
        "execution": execution,
        "chunks": chunks_manifest,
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
    write_artifact(output_dir=args.output_dir, dataset=dataset, rows=discovered, inputs=inputs, policy=policy, execution=execution)


if __name__ == "__main__":
    main()
