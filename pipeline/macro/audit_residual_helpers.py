#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.macro.analyze_local_macro_sufficiency import MacroState, UNKNOWN
from pipeline.macro.materialization_resolution import (
    branch_symbols,
    builtin_initial_states,
    evaluate_gate_locally,
    resolve_effective_macro_state,
)
from pipeline.macro.materialize_macro_view_sat import (
    load_canonical_codes,
    load_source_bytes,
    load_source_units,
    split_physical_lines_keepends,
)

AUDIT = {"name": "residual_helper_audit", "version": 1}
SCHEMA_VERSION = 1
CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON at {path}:{line_number}: {exc}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{line_number}: expected object")
            yield row


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, value: Any) -> str:
    payload = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    path.write_bytes(payload)
    return sha256_bytes(payload)


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> tuple[int, str]:
    digest = hashlib.sha256()
    count = 0
    with path.open("wb") as handle:
        for row in rows:
            payload = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
            handle.write(payload)
            digest.update(payload)
            count += 1
        handle.flush()
        os.fsync(handle.fileno())
    return count, digest.hexdigest()


def helper_names(expression: str) -> list[str]:
    return sorted({name for name in CALL_RE.findall(expression) if name != "defined"})


def gate_expressions(gate: dict[str, Any]) -> list[str]:
    return [
        branch.get("condition_normalized") or branch.get("condition_raw") or ""
        for branch in sorted(gate.get("branches", []), key=lambda row: row["branch_index"])
        if branch.get("kind") != "else"
    ]


def operation_activation(operation: dict[str, Any], known_outcomes: dict[int, int | None]) -> str:
    conditional = False
    for entry in operation.get("gate_path", []):
        gate_id = entry["gate_id"]
        required = entry["branch_index"]
        if gate_id not in known_outcomes:
            conditional = True
        elif known_outcomes[gate_id] != required:
            return "inactive"
    return "conditional" if conditional else "active"


def initial_helper_identity(view_row: dict[str, Any], helper: str) -> tuple[str, str | None, str | None]:
    for row in view_row.get("hard_macro_states", []):
        if row.get("symbol") != helper:
            continue
        if row.get("state") == "undefined":
            return ("undefined", None, None)
        return ("target_defined_unknown_body", None, None)
    return ("external_unknown", None, None)


def helper_definition_candidates(
    macro_row: dict[str, Any],
    helper: str,
    before_line: int,
    known_outcomes: dict[int, int | None],
    view_row: dict[str, Any],
) -> set[tuple[str, str | None, str | None]]:
    candidates = {initial_helper_identity(view_row, helper)}
    for operation in macro_row.get("macro_operations", []):
        if operation.get("name") != helper or operation.get("line", 0) >= before_line:
            continue
        activation = operation_activation(operation, known_outcomes)
        if activation == "inactive":
            continue
        if operation.get("kind") == "undef":
            identity = ("undefined", None, None)
        else:
            identity = (
                "source_define" if operation.get("function_like") else "source_object_define",
                operation.get("parameters_raw"),
                operation.get("value_raw"),
            )
        if activation == "active":
            candidates = {identity}
        else:
            candidates.add(identity)
    return candidates


def definition_identity_sha256(name: str, parameters_raw: str | None, value_raw: str | None) -> str:
    payload = json.dumps(
        {"function_like": True, "name": name, "parameters_raw": parameters_raw, "value_raw": value_raw},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return sha256_bytes(payload)


def is_blocked_by_unresolved_parent(
    gate: dict[str, Any], gates: dict[int, dict[str, Any]], unresolved: set[int]
) -> bool:
    parent_id = gate.get("parent_gate_id")
    while parent_id is not None:
        if parent_id in unresolved:
            return True
        parent_id = gates[parent_id].get("parent_gate_id")
    return False


def classify_root_reason(
    macro_row: dict[str, Any],
    gate: dict[str, Any],
    known_outcomes: dict[int, int | None],
    initial_states: dict[str, MacroState],
    initial_sources: dict[str, str],
) -> str:
    outcome, _evidence, _assumed = evaluate_gate_locally(
        gate,
        macro_row.get("macro_operations", []),
        known_outcomes,
        initial_states,
        initial_sources,
        default_external_undefined=True,
    )
    if outcome is not UNKNOWN:
        return "target_state_conflict"
    for branch in gate.get("branches", []):
        if branch.get("kind") == "else":
            continue
        line = branch.get("directive_start_line")
        if not isinstance(line, int):
            continue
        for symbol in branch_symbols(branch):
            resolved = resolve_effective_macro_state(
                macro_row.get("macro_operations", []),
                symbol,
                line,
                known_outcomes,
                initial_states,
                initial_sources,
                exclude_gate_id=gate["gate_id"],
                default_external_undefined=False,
            )
            if resolved.state is None and "source_local" in resolved.evidence_sources:
                return "conditional_local_state"
    return "unsupported_expression"


def load_project_paths(path: Path, source_unit_ids: set[str]) -> dict[str, str | None]:
    values: dict[str, str | None] = {}
    for row in iter_jsonl(path):
        source_unit_id = row.get("source_unit_id")
        if source_unit_id not in source_unit_ids:
            continue
        project_path = row.get("project_file_path")
        if source_unit_id not in values:
            values[source_unit_id] = project_path if isinstance(project_path, str) else None
        elif isinstance(project_path, str) and values[source_unit_id] not in {None, project_path}:
            values[source_unit_id] = None
    return values


def build(args: argparse.Namespace) -> dict[str, Any]:
    if args.output_dir.exists():
        raise ValueError(f"output already exists: {args.output_dir}")
    args.output_dir.mkdir(parents=True)

    a1_summary = json.loads(args.a1_summary.read_text())
    hard_summary = json.loads(args.hard_summary.read_text())
    if a1_summary.get("scope", {}).get("default_external_undefined_enabled") is not True:
        raise ValueError("A1 baseline must have external default-off enabled")
    if hard_summary.get("scope", {}).get("default_external_undefined_enabled") is not False:
        raise ValueError("hard baseline must have external default-off disabled")
    if sha256_file(args.a1_views) != a1_summary["artifacts"]["materialized_views.jsonl"]["sha256"]:
        raise ValueError("A1 materialized views SHA mismatch")
    if sha256_file(args.hard_views) != hard_summary["artifacts"]["materialized_views.jsonl"]["sha256"]:
        raise ValueError("hard materialized views SHA mismatch")

    deferred = [row for row in iter_jsonl(args.a1_views) if row.get("unresolved_active_gate_ids")]
    deferred_by_id = {row["view_id"]: row for row in deferred}
    hard_by_id = {row["view_id"]: row for row in iter_jsonl(args.hard_views) if row["view_id"] in deferred_by_id}
    if set(hard_by_id) != set(deferred_by_id):
        raise ValueError("hard/A1 view identity mismatch")
    source_unit_ids = {row["source_unit_id"] for row in deferred}
    macro_rows = {row["source_unit_id"]: row for row in iter_jsonl(args.macro_index) if row["source_unit_id"] in source_unit_ids}
    if set(macro_rows) != source_unit_ids:
        raise ValueError("missing macro rows for deferred views")

    frontend_profile = json.loads(args.frontend_builtin_profile.read_text())
    root_rows: list[dict[str, Any]] = []
    helper_occurrences: list[dict[str, Any]] = []
    taxonomy: Counter[str] = Counter()
    affected_repositories: dict[str, set[str]] = defaultdict(set)

    for view in deferred:
        macro_row = macro_rows[view["source_unit_id"]]
        gates = {gate["gate_id"]: gate for gate in macro_row.get("gates", [])}
        unresolved = set(view["unresolved_active_gate_ids"])
        known_a1 = {row["gate_id"]: row.get("branch_index") for row in view.get("resolved_gate_outcomes", [])}
        hard_view = hard_by_id[view["view_id"]]
        known_hard = {row["gate_id"]: row.get("branch_index") for row in hard_view.get("resolved_gate_outcomes", [])}
        language = view.get("frontend_builtin_profile", {}).get("language")
        initial_states = builtin_initial_states(frontend_profile, language)
        initial_sources = {symbol: "frontend_builtin_profile" for symbol in initial_states}
        for state_row in view.get("hard_macro_states", []):
            symbol = state_row["symbol"]
            initial_states[symbol] = MacroState(state_row["state"])
            initial_sources[symbol] = "target_presence_sat"

        for gate_id in sorted(unresolved):
            gate = gates[gate_id]
            expressions = gate_expressions(gate)
            blocked = is_blocked_by_unresolved_parent(gate, gates, unresolved)
            if blocked:
                reason = "blocked_by_unresolved_parent"
            else:
                reason = classify_root_reason(
                    macro_row, gate, known_a1, initial_states, initial_sources
                )
            taxonomy[reason] += 1
            helpers = sorted({name for expression in expressions for name in helper_names(expression)})
            root_rows.append({
                "schema_version": SCHEMA_VERSION,
                "view_id": view["view_id"],
                "source_unit_id": view["source_unit_id"],
                "repository_scope": view["repository_scope"],
                "gate_id": gate_id,
                "root_gate": not blocked,
                "residual_reason": reason,
                "expressions": expressions,
                "helper_names": helpers,
                "selected_sample_count": view["selected_sample_count"],
            })
            if blocked or reason != "unsupported_expression":
                continue
            for branch in gate.get("branches", []):
                if branch.get("kind") == "else":
                    continue
                expression = branch.get("condition_normalized") or branch.get("condition_raw") or ""
                directive_line = branch.get("directive_start_line")
                if not isinstance(directive_line, int):
                    continue
                for helper in helper_names(expression):
                    hard_candidates = helper_definition_candidates(
                        macro_row, helper, directive_line, known_hard, hard_view
                    )
                    a1_candidates = helper_definition_candidates(
                        macro_row, helper, directive_line, known_a1, view
                    )
                    affected_repositories[helper].add(view["repository_scope"])
                    helper_occurrences.append({
                        "schema_version": SCHEMA_VERSION,
                        "helper": helper,
                        "expression": expression,
                        "view_id": view["view_id"],
                        "source_unit_id": view["source_unit_id"],
                        "repository_scope": view["repository_scope"],
                        "gate_id": gate_id,
                        "branch_index": branch["branch_index"],
                        "directive_line": directive_line,
                        "selected_sample_ids": view.get("selected_sample_ids", []),
                        "selected_sample_count": view["selected_sample_count"],
                        "hard_definition_candidates": sorted(hard_candidates),
                        "a1_definition_candidates": sorted(a1_candidates),
                    })

    helper_names_seen = set(affected_repositories)
    repository_definition_ops: list[dict[str, Any]] = []
    definition_source_ids: set[str] = set()
    for macro_row in iter_jsonl(args.macro_index):
        row_repos = {f"repository:{repo}" for repo in macro_row.get("repository_contexts", [])}
        for operation in macro_row.get("macro_operations", []):
            helper = operation.get("name")
            if (
                helper not in helper_names_seen
                or operation.get("kind") != "define"
                or not operation.get("function_like")
            ):
                continue
            matching_repos = sorted(row_repos & affected_repositories[helper])
            if not matching_repos:
                continue
            definition_source_ids.add(macro_row["source_unit_id"])
            for repository_scope in matching_repos:
                repository_definition_ops.append({
                    "helper": helper,
                    "repository_scope": repository_scope,
                    "source_unit_id": macro_row["source_unit_id"],
                    "line": operation["line"],
                    "end_line": operation["end_line"],
                    "parameters_raw": operation.get("parameters_raw"),
                    "value_raw": operation.get("value_raw"),
                    "gate_path": operation.get("gate_path", []),
                    "definition_sha256": definition_identity_sha256(
                        helper, operation.get("parameters_raw"), operation.get("value_raw")
                    ),
                })

    evidence_source_ids = source_unit_ids | definition_source_ids
    source_units = load_source_units(args.source_units, evidence_source_ids)
    snippet_ids = {
        row["source_locator"]["sample_id"]
        for row in source_units.values()
        if row["source_locator"]["kind"] == "canonical_sample_code"
    }
    canonical_codes = load_canonical_codes(args.canonical_dir, snippet_ids)
    project_paths = load_project_paths(args.sample_context, evidence_source_ids)
    source_cache: dict[str, tuple[str, str]] = {}

    def exact_source_text(source_unit_id: str, line: int, end_line: int) -> tuple[str, str]:
        if source_unit_id not in source_cache:
            source_bytes, encoding = load_source_bytes(
                source_units[source_unit_id], args.file_root, canonical_codes
            )
            source_cache[source_unit_id] = (source_bytes.decode(encoding), encoding)
        text, encoding = source_cache[source_unit_id]
        lines = split_physical_lines_keepends(text)
        evidence = "".join(lines[line - 1 : end_line])
        return evidence, sha256_bytes(evidence.encode(encoding))

    definition_evidence: list[dict[str, Any]] = []
    evidence_by_scope_helper_identity: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in sorted(
        repository_definition_ops,
        key=lambda item: (item["helper"], item["repository_scope"], item["source_unit_id"], item["line"]),
    ):
        text, evidence_sha = exact_source_text(row["source_unit_id"], row["line"], row["end_line"])
        source_unit = source_units[row["source_unit_id"]]
        evidence = {
            "schema_version": SCHEMA_VERSION,
            **row,
            "exact_definition_text": text,
            "evidence_sha256": evidence_sha,
            "project_file_path": project_paths.get(row["source_unit_id"]),
            "source_locator": source_unit.get("source_locator"),
            "source_sha256": source_unit.get("source_sha256"),
        }
        definition_evidence.append(evidence)
        evidence_by_scope_helper_identity[
            (row["repository_scope"], row["helper"], row["definition_sha256"])
        ].append(evidence)

    families: list[dict[str, Any]] = []
    occurrences_by_helper: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in helper_occurrences:
        occurrences_by_helper[row["helper"]].append(row)

    for helper in sorted(occurrences_by_helper):
        occurrences = occurrences_by_helper[helper]
        root_keys = {(row["view_id"], row["gate_id"]) for row in occurrences}
        view_ids = {row["view_id"] for row in occurrences}
        sample_ids = {sample_id for row in occurrences for sample_id in row["selected_sample_ids"]}
        repos = sorted({row["repository_scope"] for row in occurrences})
        expressions = Counter(row["expression"] for row in occurrences)
        evidence_rows = [row for row in definition_evidence if row["helper"] == helper and row["repository_scope"] in repos]
        definition_hashes_by_repo: dict[str, set[str]] = defaultdict(set)
        for evidence in evidence_rows:
            definition_hashes_by_repo[evidence["repository_scope"]].add(evidence["definition_sha256"])

        status_counts: Counter[str] = Counter()
        exact_hard_root_keys: set[tuple[str, int]] = set()
        exact_hard_view_ids: set[str] = set()
        exact_hard_sample_ids: set[str] = set()
        for occurrence in occurrences:
            hard_candidates = {tuple(value) for value in occurrence["hard_definition_candidates"]}
            a1_candidates = {tuple(value) for value in occurrence["a1_definition_candidates"]}
            hard_source_defines = [value for value in hard_candidates if value[0] == "source_define"]
            a1_source_defines = [value for value in a1_candidates if value[0] == "source_define"]
            if len(hard_candidates) == 1 and len(hard_source_defines) == 1:
                status = "exact_source_backed_helper_semantics"
                exact_hard_root_keys.add((occurrence["view_id"], occurrence["gate_id"]))
                exact_hard_view_ids.add(occurrence["view_id"])
                exact_hard_sample_ids.update(occurrence["selected_sample_ids"])
            elif len(a1_candidates) == 1 and len(a1_source_defines) == 1:
                status = "source_semantics_applicability_depends_on_a1"
            elif any(value[0].startswith("source_") for value in hard_candidates):
                status = "project_or_config_dependent_source_semantics"
            elif any(row["repository_scope"] == occurrence["repository_scope"] for row in evidence_rows):
                status = "repository_scope_definition_only_not_applicability_proven"
            else:
                status = "missing_definition_evidence"
            status_counts[status] += 1

        isolated_views: set[str] = set()
        isolated_samples: set[str] = set()
        for view_id in view_ids:
            view_roots = [
                row for row in root_rows
                if row["view_id"] == view_id and row["root_gate"]
            ]
            unsupported_helpers = {
                h for row in view_roots if row["residual_reason"] == "unsupported_expression" for h in row["helper_names"]
            }
            other_root_blockers = any(
                row["residual_reason"] != "unsupported_expression" or not row["helper_names"]
                for row in view_roots
            )
            if unsupported_helpers == {helper} and not other_root_blockers:
                isolated_views.add(view_id)
                isolated_samples.update(deferred_by_id[view_id].get("selected_sample_ids", []))

        all_repo_hashes = {value for hashes in definition_hashes_by_repo.values() for value in hashes}
        families.append({
            "schema_version": SCHEMA_VERSION,
            "helper": helper,
            "unresolved_root_gates": len(root_keys),
            "affected_views": len(view_ids),
            "affected_selected_samples": len(sample_ids),
            "repository_scopes": repos,
            "example_expressions": [expression for expression, _count in expressions.most_common(8)],
            "evidence_status_occurrences": dict(sorted(status_counts.items())),
            "exact_source_backed_root_gates": len(exact_hard_root_keys),
            "exact_source_backed_views": len(exact_hard_view_ids),
            "exact_source_backed_selected_samples": len(exact_hard_sample_ids),
            "repository_definition_evidence_count": len(evidence_rows),
            "repository_definition_hashes": {
                repo: sorted(definition_hashes_by_repo.get(repo, set())) for repo in repos
            },
            "multiple_definition_variants_within_repository": any(
                len(definition_hashes_by_repo.get(repo, set())) > 1 for repo in repos
            ),
            "multiple_definition_variants_across_repositories": len(all_repo_hashes) > 1,
            "estimated_unlock_upper_bound": {
                "views": len(view_ids),
                "selected_samples": len(sample_ids),
                "note": "optimistic family affected set; not a claim that arguments/environment are resolvable",
            },
            "isolated_family_blocker_estimate": {
                "views": len(isolated_views),
                "selected_samples": len(isolated_samples),
                "note": "views whose unresolved root blockers are helper calls from this family only",
            },
        })

    root_rows.sort(key=lambda row: (row["source_unit_id"], row["view_id"], row["gate_id"]))
    helper_occurrences.sort(
        key=lambda row: (row["helper"], row["repository_scope"], row["source_unit_id"], row["view_id"], row["gate_id"], row["branch_index"])
    )
    definition_evidence.sort(
        key=lambda row: (row["helper"], row["repository_scope"], row["source_unit_id"], row["line"])
    )
    families.sort(key=lambda row: (-row["unresolved_root_gates"], row["helper"]))

    artifacts: dict[str, Any] = {}
    deferred_view_ids_payload = "".join(f"{view_id}\n" for view_id in sorted(deferred_by_id)).encode()
    (args.output_dir / "deferred_view_ids.txt").write_bytes(deferred_view_ids_payload)
    artifacts["deferred_view_ids.txt"] = {
        "rows": len(deferred_by_id),
        "sha256": sha256_bytes(deferred_view_ids_payload),
    }
    for name, rows in (
        ("root_gate_audit.jsonl", root_rows),
        ("helper_occurrences.jsonl", helper_occurrences),
        ("definition_evidence.jsonl", definition_evidence),
        ("helper_families.jsonl", families),
    ):
        count, digest = write_jsonl(args.output_dir / name, rows)
        artifacts[name] = {"rows": count, "sha256": digest}

    summary = {
        "schema_version": SCHEMA_VERSION,
        "audit": AUDIT,
        "scope": {
            "input": f"{len(deferred)} canonical-default-off deferred views only",
            "repository_consensus_used_as_branch_truth": False,
            "same_helper_name_universal_semantics_assumed": False,
            "hard_applicability_baseline": "macro_view_materialized_sat_v2",
            "canonical_default_off_applicability_baseline": args.a1_summary.parent.name,
            "definition_identity_key": ["repository_scope", "helper", "definition_sha256"],
        },
        "counts": {
            "deferred_views": len(deferred),
            "deferred_selected_samples": sum(row["selected_sample_count"] for row in deferred),
            "unresolved_active_gate_occurrences": sum(taxonomy.values()),
            "residual_taxonomy": dict(sorted(taxonomy.items())),
            "helper_occurrences": len(helper_occurrences),
            "helper_families": len(families),
            "definition_evidence_rows": len(definition_evidence),
            "families_with_hard_exact_source_semantics": sum(row["exact_source_backed_root_gates"] > 0 for row in families),
        },
        "inputs": {
            "a1_views_sha256": sha256_file(args.a1_views),
            "a1_summary_sha256": sha256_file(args.a1_summary),
            "hard_views_sha256": sha256_file(args.hard_views),
            "hard_summary_sha256": sha256_file(args.hard_summary),
            "macro_index_sha256": sha256_file(args.macro_index),
            "source_units_sha256": sha256_file(args.source_units),
            "sample_context_sha256": sha256_file(args.sample_context),
            "frontend_builtin_profile_sha256": sha256_file(args.frontend_builtin_profile),
        },
        "artifacts": artifacts,
    }
    summary_sha = write_json(args.output_dir / "summary.json", summary)
    complete = {
        "status": "PASS",
        "audit": AUDIT,
        "summary_sha256": summary_sha,
        "artifacts": artifacts,
    }
    write_json(args.output_dir / "_COMPLETE.json", complete)
    return summary


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audit helper semantics in residual PrimeVul macro views")
    parser.add_argument("--a1-views", type=Path, required=True)
    parser.add_argument("--a1-summary", type=Path, required=True)
    parser.add_argument("--hard-views", type=Path, required=True)
    parser.add_argument("--hard-summary", type=Path, required=True)
    parser.add_argument("--macro-index", type=Path, required=True)
    parser.add_argument("--source-units", type=Path, required=True)
    parser.add_argument("--sample-context", type=Path, required=True)
    parser.add_argument("--canonical-dir", type=Path, required=True)
    parser.add_argument("--file-root", type=Path, required=True)
    parser.add_argument("--frontend-builtin-profile", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args()


if __name__ == "__main__":
    result = build(parse_args())
    print(json.dumps({**result["counts"], "status": "PASS"}, sort_keys=True))
