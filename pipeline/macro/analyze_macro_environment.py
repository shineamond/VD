from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from copy import deepcopy
from pathlib import Path
from typing import Any, Iterable

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import analyze_local_macro_sufficiency as local  # noqa: E402

AUDIT_NAME = "macro_environment_inference_audit"
AUDIT_VERSION = 2
SCHEMA_VERSION = 2
POLICY_NAME = "translation_unit_conditioned_repository_prior"
POLICY_VERSION = 2
MIN_DEFINE_SOURCE_UNIT_SUPPORT = 2
REQUIRED_DOMINANT_DEFINE_VALUE_RATIO = 1.0


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_number}: invalid JSON") from exc
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number}: expected object")
            yield value


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> tuple[int, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    digest = hashlib.sha256()
    count = 0
    with temporary.open("wb") as handle:
        for row in rows:
            data = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
            handle.write(data)
            digest.update(data)
            count += 1
    temporary.replace(path)
    return count, digest.hexdigest()


def repository_prior_policy(row: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if row.get("evidence_class") != "repository_defined_consensus_candidate":
        reasons.append("not_repository_consensus_candidate")
    if not isinstance(row.get("repository_context"), str) or not row["repository_context"]:
        reasons.append("unresolved_repository_context")
    support = row.get("define_source_unit_support")
    if not isinstance(support, int) or support < MIN_DEFINE_SOURCE_UNIT_SUPPORT:
        reasons.append("insufficient_define_source_unit_support")
    if row.get("undef_source_unit_support") != 0:
        reasons.append("undef_activity")
    if row.get("dominant_define_value_ratio") != REQUIRED_DOMINANT_DEFINE_VALUE_RATIO:
        reasons.append("non_unanimous_define_value")
    if not isinstance(row.get("dominant_define_value"), str):
        reasons.append("missing_define_value")
    if row.get("function_like_define_operations", 0) != 0:
        reasons.append("function_like_macro")
    return not reasons, reasons


def normalized_define_value(operation: dict[str, Any]) -> str:
    value = operation.get("value_raw")
    return "<empty>" if value is None else str(value)


def translation_unit_role_rows(
    macro_rows: list[dict[str, Any]],
    sample_context_rows: list[dict[str, Any]],
    repository_rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    macro_by_unit = {row["source_unit_id"]: row for row in macro_rows}
    candidate_symbols_by_repo: dict[str, set[str]] = defaultdict(set)
    for row in repository_rows:
        eligible, _ = repository_prior_policy(row)
        if eligible:
            candidate_symbols_by_repo[row["repository_context"]].add(row["symbol"])

    units_by_role: dict[tuple[str, str], set[str]] = defaultdict(set)
    for row in sample_context_rows:
        context = row.get("repository_context")
        path = row.get("project_file_path")
        source_unit_id = row.get("source_unit_id")
        if isinstance(context, str) and isinstance(path, str) and isinstance(source_unit_id, str):
            units_by_role[(context, path)].add(source_unit_id)

    result: list[dict[str, Any]] = []
    for (context, project_file_path), source_units in sorted(units_by_role.items()):
        for symbol in sorted(candidate_symbols_by_repo.get(context, set())):
            define_units: set[str] = set()
            undef_units: set[str] = set()
            function_like_units: set[str] = set()
            values: Counter[str] = Counter()
            for source_unit_id in source_units:
                macro_row = macro_by_unit.get(source_unit_id)
                if macro_row is None:
                    continue
                operations = [op for op in macro_row.get("macro_operations", []) if op.get("name") == symbol]
                if any(op.get("kind") == "undef" for op in operations):
                    undef_units.add(source_unit_id)
                defines = [op for op in operations if op.get("kind") == "define"]
                if defines:
                    define_units.add(source_unit_id)
                    unit_values = {normalized_define_value(op) for op in defines}
                    for value in unit_values:
                        values[value] += 1
                    if any(bool(op.get("function_like")) for op in defines):
                        function_like_units.add(source_unit_id)
            dominant_value = None
            dominant_ratio = 0.0
            if values:
                dominant_value, dominant_count = sorted(values.items(), key=lambda item: (-item[1], item[0]))[0]
                dominant_ratio = dominant_count / max(1, len(define_units))
            reasons: list[str] = []
            if len(define_units) < MIN_DEFINE_SOURCE_UNIT_SUPPORT:
                reasons.append("insufficient_define_source_unit_support")
            if undef_units:
                reasons.append("undef_activity")
            if len(values) > 1 or dominant_ratio != REQUIRED_DOMINANT_DEFINE_VALUE_RATIO:
                reasons.append("non_unanimous_define_value")
            if dominant_value is None:
                reasons.append("missing_define_value")
            if function_like_units:
                reasons.append("function_like_macro")
            result.append({
                "repository_context": context,
                "project_file_path": project_file_path,
                "translation_unit_role_key": [context, project_file_path],
                "symbol": symbol,
                "source_unit_support": len(source_units),
                "define_source_unit_support": len(define_units),
                "undef_source_unit_support": len(undef_units),
                "function_like_define_source_unit_support": len(function_like_units),
                "dominant_define_value": dominant_value,
                "dominant_define_value_ratio": dominant_ratio,
                "define_values_by_source_unit_support": dict(sorted(values.items())),
                "assignment_candidate_eligible": not reasons,
                "assignment_candidate_rejection_reasons": reasons,
                "selection_effect": "audit_only_prior",
            })
    return result


def prior_resolution(symbol: str, candidate: dict[str, Any]) -> dict[str, Any]:
    return {
        "symbol": symbol,
        "resolution": "local_source",  # evaluator adapter only; provenance stays prior-only.
        "states": [{
            "kind": "defined",
            "value_raw": candidate["dominant_define_value"],
            "function_like": False,
        }],
        "local_evidence": [],
        "repository_evidence_candidate": True,
    }


def infer_gate(
    gate_row: dict[str, Any],
    macro_gate: dict[str, Any],
    role_candidates: dict[tuple[str, str, str], dict[str, Any]],
    sample_project_file_path: str | None,
) -> dict[str, Any]:
    base = {
        "sample_id": gate_row["sample_id"],
        "source_unit_id": gate_row["source_unit_id"],
        "repository_context": gate_row.get("repository_context"),
        "repository_scope": gate_row["repository_scope"],
        "project_file_path": sample_project_file_path,
        "gate_id": gate_row["gate_id"],
        "relation": gate_row["relation"],
        "required_branch_index": gate_row.get("required_branch_index"),
        "local_sufficiency_status": gate_row["status"],
        "evaluated_prior_branch_index": None,
        "accepted_branch_index": None,
        "status": None,
        "prior_symbols": [],
        "remaining_unknown_symbols": [],
    }
    if gate_row["status"] != "requires_external_environment":
        mapping = {
            "resolved_from_local_source": "preserved_source_local_resolution",
            "conflicting_local_state": "preserved_source_local_conflict",
            "boundary_crossing_deferred": "boundary_crossing_deferred",
            "malformed_preprocessor_deferred": "malformed_preprocessor_deferred",
        }
        base["status"] = mapping[gate_row["status"]]
        base["accepted_branch_index"] = gate_row.get("resolved_branch_index")
        return base

    macro_branches = {branch["branch_index"]: branch for branch in macro_gate["branches"]}
    condition_results: dict[int, bool | None] = {}
    used_prior: set[str] = set()
    unknown: set[str] = set()
    context = gate_row.get("repository_context")
    for evidence in gate_row.get("condition_evidence", []):
        branch_index = evidence["branch_index"]
        macro_branch = macro_branches.get(branch_index)
        if macro_branch is None:
            raise ValueError(f"missing branch {branch_index} for gate {gate_row['gate_id']}")
        resolutions: dict[str, dict[str, Any]] = {}
        for symbol_row in evidence.get("symbols", []):
            symbol = symbol_row["symbol"]
            candidate = None
            if isinstance(context, str) and isinstance(sample_project_file_path, str):
                candidate = role_candidates.get((context, sample_project_file_path, symbol))
            resolution = symbol_row.get("resolution")
            if resolution == "repository_consensus_candidate" and candidate is not None:
                resolutions[symbol] = prior_resolution(symbol, candidate)
                used_prior.add(symbol)
            else:
                resolutions[symbol] = deepcopy(symbol_row)
                if resolution != "local_source":
                    unknown.add(symbol)
        condition_results[branch_index] = local.evaluate_condition(macro_branch, resolutions)

    evaluated_branch: int | None = None
    unresolved = False
    for branch in sorted(macro_gate["branches"], key=lambda row: row["branch_index"]):
        index = branch["branch_index"]
        if branch["kind"] == "else":
            evaluated_branch = index
            break
        result = condition_results.get(index)
        if result is None:
            unresolved = True
            break
        if result:
            evaluated_branch = index
            break
    base["prior_symbols"] = sorted(used_prior)
    base["remaining_unknown_symbols"] = sorted(unknown - used_prior)
    if unresolved or not used_prior:
        base["status"] = "requires_external_unknown"
        return base

    base["evaluated_prior_branch_index"] = evaluated_branch
    if gate_row["relation"] == "controls_relevance_span_inclusion":
        if evaluated_branch != gate_row.get("required_branch_index"):
            base["status"] = "translation_unit_prior_rejected_target_conflict"
            return base
        base["status"] = "translation_unit_prior_supports_requirement"
        base["accepted_branch_index"] = evaluated_branch
        return base
    base["status"] = "internal_gate_supported_by_translation_unit_prior"
    base["accepted_branch_index"] = evaluated_branch
    return base


def analyze(
    macro_rows: list[dict[str, Any]],
    gate_rows: list[dict[str, Any]],
    sample_rows: list[dict[str, Any]],
    repository_rows: list[dict[str, Any]],
    incompatible_rows: list[dict[str, Any]],
    sample_context_rows: list[dict[str, Any]],
) -> tuple[
    dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]],
    list[dict[str, Any]], list[dict[str, Any]],
]:
    macro_by_unit = {row["source_unit_id"]: row for row in macro_rows}
    repository_prior_rows: list[dict[str, Any]] = []
    for row in sorted(repository_rows, key=lambda r: (r["repository_context"], r["symbol"])):
        eligible, reasons = repository_prior_policy(row)
        out = dict(row)
        out["policy"] = {"name": POLICY_NAME, "version": POLICY_VERSION}
        out["repository_prior_eligible"] = eligible
        out["repository_prior_rejection_reasons"] = reasons
        out["assignment_effect"] = "none"
        repository_prior_rows.append(out)

    role_rows = translation_unit_role_rows(macro_rows, sample_context_rows, repository_rows)
    role_candidates = {
        (row["repository_context"], row["project_file_path"], row["symbol"]): row
        for row in role_rows if row["assignment_candidate_eligible"]
    }
    sample_path = {
        row["id"]: row.get("project_file_path")
        for row in sample_context_rows if isinstance(row.get("id"), str)
    }

    inferred_gate_rows: list[dict[str, Any]] = []
    role_usage: Counter[tuple[str, str, str]] = Counter()
    for gate_row in gate_rows:
        macro_row = macro_by_unit.get(gate_row["source_unit_id"])
        if macro_row is None:
            raise ValueError(f"missing macro row for {gate_row['source_unit_id']}")
        macro_gate = next((g for g in macro_row["gates"] if g["gate_id"] == gate_row["gate_id"]), None)
        if macro_gate is None:
            raise ValueError(f"missing gate {gate_row['gate_id']} in {gate_row['source_unit_id']}")
        path = sample_path.get(gate_row["sample_id"])
        inferred = infer_gate(gate_row, macro_gate, role_candidates, path if isinstance(path, str) else None)
        inferred_gate_rows.append(inferred)
        context = inferred.get("repository_context")
        path = inferred.get("project_file_path")
        if isinstance(context, str) and isinstance(path, str):
            for symbol in inferred["prior_symbols"]:
                role_usage[(context, path, symbol)] += 1

    for row in role_rows:
        row["gate_sample_relation_occurrences"] = role_usage[
            (row["repository_context"], row["project_file_path"], row["symbol"])
        ]

    sample_ids_by_partition: dict[tuple[str, str], set[str]] = defaultdict(set)
    for row in sample_rows:
        sample_ids_by_partition[(row["source_unit_id"], row["repository_scope"])].add(row["sample_id"])
    gates_by_partition: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in inferred_gate_rows:
        gates_by_partition[(row["source_unit_id"], row["repository_scope"])].append(row)
    incompatible_by_partition = {
        (row["source_unit_id"], row["repository_scope"]): row for row in incompatible_rows
    }

    partition_rows: list[dict[str, Any]] = []
    unresolved_rows: list[dict[str, Any]] = []
    conflict_rows: list[dict[str, Any]] = []
    for key in sorted(gates_by_partition):
        source_unit_id, repository_scope = key
        rows = gates_by_partition[key]
        counts = Counter(row["status"] for row in rows)
        unresolved = [row for row in rows if row["status"] == "requires_external_unknown"]
        conflicts = [row for row in rows if row["status"] in {
            "preserved_source_local_conflict", "translation_unit_prior_rejected_target_conflict"
        }]
        incompatible = incompatible_by_partition.get(key)
        if conflicts:
            overall = "conflicting_environment_evidence"
        elif unresolved:
            overall = "requires_external_unknown"
        elif any("deferred" in row["status"] for row in rows):
            overall = "deferred_boundary_or_structure"
        elif any("translation_unit_prior" in row["status"] for row in rows):
            overall = "translation_unit_prior_available"
        else:
            overall = "source_local_sufficient"
        partition_rows.append({
            "source_unit_id": source_unit_id,
            "repository_scope": repository_scope,
            "sample_count": len(sample_ids_by_partition.get(key, set())),
            "gate_sample_relation_count": len(rows),
            "status_counts": dict(sorted(counts.items())),
            "environment_status": overall,
            "minimum_compatible_requirement_partition_count": (
                incompatible.get("minimum_compatible_requirement_partition_count") if incompatible else 1
            ),
            "has_incompatible_relevance_branch_requirements": incompatible is not None,
        })
        unresolved_rows.extend(unresolved)
        conflict_rows.extend(conflicts)

    status_counts = Counter(row["status"] for row in inferred_gate_rows)
    partition_status_counts = Counter(row["environment_status"] for row in partition_rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "audit": {"name": AUDIT_NAME, "version": AUDIT_VERSION},
        "dataset": "primevul",
        "policy": {
            "name": POLICY_NAME,
            "version": POLICY_VERSION,
            "audit_only": True,
            "selection_effect": False,
            "repository_wide_evidence_is_prior_only": True,
            "translation_unit_role_key": ["repository_context", "project_file_path"],
            "minimum_define_source_unit_support": MIN_DEFINE_SOURCE_UNIT_SUPPORT,
            "required_dominant_define_value_ratio": REQUIRED_DOMINANT_DEFINE_VALUE_RATIO,
            "requires_zero_undef_support": True,
            "function_like_macros_promoted": False,
            "local_source_override_allowed": False,
            "target_requirement_is_hard_compatibility_constraint": True,
        },
        "scope": {
            "label_blind": True,
            "method_span_asserted": False,
            "source_unit_repository_scope_partition_key": ["source_unit_id", "repository_scope"],
            "repository_inference_semantics": (
                "repository-wide consensus is provenance/prior evidence only; assignment candidates are conditioned "
                "on exact project_file_path within repository_context, never override source-local state, and are "
                "rejected rather than accepted when they conflict with a provisional target branch requirement"
            ),
        },
        "counts": {
            "repository_symbol_priors": len(repository_prior_rows),
            "repository_symbol_priors_eligible": sum(row["repository_prior_eligible"] for row in repository_prior_rows),
            "translation_unit_symbol_evidence_rows": len(role_rows),
            "translation_unit_symbol_assignment_candidates": sum(row["assignment_candidate_eligible"] for row in role_rows),
            "translation_unit_symbol_assignment_candidates_used": sum(row["gate_sample_relation_occurrences"] > 0 for row in role_rows),
            "translation_unit_prior_gate_sample_occurrences": sum(role_usage.values()),
            "gate_sample_relations": len(inferred_gate_rows),
            "gate_environment_status": dict(sorted(status_counts.items())),
            "source_unit_repository_scope_partitions": len(partition_rows),
            "source_unit_repository_scope_partition_status": dict(sorted(partition_status_counts.items())),
            "unresolved_environment_gate_sample_relations": len(unresolved_rows),
            "conflicting_environment_gate_sample_relations": len(conflict_rows),
        },
        "count_invariants": {
            "gate_status_partition": sum(status_counts.values()) == len(inferred_gate_rows),
            "partition_status_partition": sum(partition_status_counts.values()) == len(partition_rows),
            "unresolved_rows_match_status": len(unresolved_rows) == status_counts["requires_external_unknown"],
            "no_local_source_override": all(
                not row["prior_symbols"] for row in inferred_gate_rows
                if row["local_sufficiency_status"] in {"resolved_from_local_source", "conflicting_local_state"}
            ),
            "target_conflicting_prior_never_accepted": all(
                row["accepted_branch_index"] is None
                for row in inferred_gate_rows
                if row["status"] == "translation_unit_prior_rejected_target_conflict"
            ),
            "accepted_target_prior_matches_requirement": all(
                row["accepted_branch_index"] == row["required_branch_index"]
                for row in inferred_gate_rows
                if row["status"] == "translation_unit_prior_supports_requirement"
            ),
        },
    }
    failed = [name for name, ok in summary["count_invariants"].items() if not ok]
    if failed:
        raise ValueError(f"macro environment audit invariants failed: {failed}")
    return summary, repository_prior_rows, role_rows, partition_rows, unresolved_rows, conflict_rows


def validate_inputs(
    macro_index_path: Path,
    local_summary_path: Path,
    gate_path: Path,
    sample_path: Path,
    repository_path: Path,
    incompatible_path: Path,
    target_audit_summary_path: Path,
    sample_context_path: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    local_summary = json.loads(local_summary_path.read_text(encoding="utf-8"))
    if local_summary.get("audit") != {"name": "local_macro_sufficiency_audit", "version": 2} or local_summary.get("schema_version") != 3:
        raise ValueError("macro environment audit requires local_macro_sufficiency_audit v2 schema 3")
    for filename, path in {
        "gate_sufficiency.jsonl": gate_path,
        "sample_sufficiency.jsonl": sample_path,
        "repository_symbol_evidence.jsonl": repository_path,
        "incompatible_source_unit_repository_scope_partitions.jsonl": incompatible_path,
    }.items():
        artifact = local_summary["artifacts"].get(filename)
        if not artifact or sha256_file(path) != artifact["sha256"]:
            raise ValueError(f"{filename} SHA does not match local sufficiency summary")
    if sha256_file(macro_index_path) != local_summary["inputs"]["macro_index_sha256"]:
        raise ValueError("macro index SHA does not match local sufficiency summary")
    if sha256_file(target_audit_summary_path) != local_summary["inputs"]["target_audit_summary_sha256"]:
        raise ValueError("target audit summary SHA does not match local sufficiency summary")
    target_summary = json.loads(target_audit_summary_path.read_text(encoding="utf-8"))
    if sha256_file(sample_context_path) != target_summary["inputs"]["sample_source_context_sha256"]:
        raise ValueError("sample source context SHA does not match target audit summary")
    return local_summary, target_summary


def build(args: argparse.Namespace) -> dict[str, Any]:
    local_summary, target_summary = validate_inputs(
        args.macro_index, args.local_summary, args.gate_sufficiency, args.sample_sufficiency,
        args.repository_symbol_evidence, args.incompatible_partitions,
        args.target_audit_summary, args.sample_context,
    )
    macro_rows = list(iter_jsonl(args.macro_index))
    gate_rows = list(iter_jsonl(args.gate_sufficiency))
    sample_rows = list(iter_jsonl(args.sample_sufficiency))
    repository_rows = list(iter_jsonl(args.repository_symbol_evidence))
    incompatible_rows = list(iter_jsonl(args.incompatible_partitions))
    sample_context_rows = list(iter_jsonl(args.sample_context))
    summary, priors, roles, partitions, unresolved, conflicts = analyze(
        macro_rows, gate_rows, sample_rows, repository_rows, incompatible_rows, sample_context_rows
    )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    artifacts: dict[str, dict[str, Any]] = {}
    for filename, rows in (
        ("symbol_environment_evidence.jsonl", priors),
        ("translation_unit_symbol_evidence.jsonl", roles),
        ("source_unit_repository_scope_environment_requirements.jsonl", partitions),
        ("unresolved_environment_requirements.jsonl", unresolved),
        ("conflicting_environment_evidence.jsonl", conflicts),
    ):
        count, digest = write_jsonl(args.output_dir / filename, rows)
        artifacts[filename] = {"rows": count, "sha256": digest}
    summary["inputs"] = {
        "macro_index_sha256": sha256_file(args.macro_index),
        "local_sufficiency_summary_sha256": sha256_file(args.local_summary),
        "gate_sufficiency_sha256": sha256_file(args.gate_sufficiency),
        "sample_sufficiency_sha256": sha256_file(args.sample_sufficiency),
        "repository_symbol_evidence_sha256": sha256_file(args.repository_symbol_evidence),
        "incompatible_partitions_sha256": sha256_file(args.incompatible_partitions),
        "target_audit_summary_sha256": sha256_file(args.target_audit_summary),
        "sample_source_context_sha256": sha256_file(args.sample_context),
    }
    summary["upstream"] = {
        "local_macro_sufficiency_audit": local_summary["audit"],
        "local_macro_sufficiency_schema_version": local_summary["schema_version"],
        "target_macro_context_audit": target_summary["audit"],
        "target_macro_context_schema_version": target_summary["schema_version"],
    }
    summary["artifacts"] = artifacts
    (args.output_dir / "summary.json").write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return summary


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audit translation-unit-conditioned macro environment priors")
    parser.add_argument("--macro-index", type=Path, required=True)
    parser.add_argument("--local-summary", type=Path, required=True)
    parser.add_argument("--gate-sufficiency", type=Path, required=True)
    parser.add_argument("--sample-sufficiency", type=Path, required=True)
    parser.add_argument("--repository-symbol-evidence", type=Path, required=True)
    parser.add_argument("--incompatible-partitions", type=Path, required=True)
    parser.add_argument("--target-audit-summary", type=Path, required=True)
    parser.add_argument("--sample-context", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args()


def main() -> None:
    summary = build(parse_args())
    print(json.dumps({**summary["counts"], "status": "PASS"}, sort_keys=True))


if __name__ == "__main__":
    main()
