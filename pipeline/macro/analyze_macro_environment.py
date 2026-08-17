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
AUDIT_VERSION = 1
SCHEMA_VERSION = 1
POLICY_NAME = "repository_consensus_promotion"
POLICY_VERSION = 1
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


def candidate_policy(row: dict[str, Any]) -> tuple[bool, list[str]]:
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


def promoted_resolution(symbol_row: dict[str, Any], eligible: bool) -> dict[str, Any]:
    row = deepcopy(symbol_row)
    if eligible and row.get("resolution") == "repository_consensus_candidate":
        row["resolution"] = "local_source"  # evaluator-only adapter; provenance stays in audit output.
    return row


def infer_gate(
    gate_row: dict[str, Any],
    macro_gate: dict[str, Any],
    eligible_candidates: dict[tuple[str, str], dict[str, Any]],
) -> dict[str, Any]:
    base = {
        "sample_id": gate_row["sample_id"],
        "source_unit_id": gate_row["source_unit_id"],
        "repository_context": gate_row.get("repository_context"),
        "repository_scope": gate_row["repository_scope"],
        "gate_id": gate_row["gate_id"],
        "relation": gate_row["relation"],
        "required_branch_index": gate_row.get("required_branch_index"),
        "local_sufficiency_status": gate_row["status"],
        "inferred_branch_index": None,
        "status": None,
        "promoted_symbols": [],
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
        base["inferred_branch_index"] = gate_row.get("resolved_branch_index")
        return base

    macro_branches = {branch["branch_index"]: branch for branch in macro_gate["branches"]}
    condition_results: dict[int, bool | None] = {}
    promoted: set[str] = set()
    unknown: set[str] = set()
    repository_context = gate_row.get("repository_context")
    for evidence in gate_row.get("condition_evidence", []):
        branch_index = evidence["branch_index"]
        macro_branch = macro_branches.get(branch_index)
        if macro_branch is None:
            raise ValueError(f"missing branch {branch_index} for gate {gate_row['gate_id']}")
        resolutions: dict[str, dict[str, Any]] = {}
        for symbol_row in evidence.get("symbols", []):
            symbol = symbol_row["symbol"]
            key = (repository_context, symbol)
            eligible = key in eligible_candidates
            resolutions[symbol] = promoted_resolution(symbol_row, eligible)
            if eligible and symbol_row.get("resolution") == "repository_consensus_candidate":
                promoted.add(symbol)
            elif symbol_row.get("resolution") != "local_source":
                unknown.add(symbol)
        condition_results[branch_index] = local.evaluate_condition(macro_branch, resolutions)

    unresolved = False
    resolved_branch: int | None = None
    for branch in sorted(macro_gate["branches"], key=lambda row: row["branch_index"]):
        index = branch["branch_index"]
        if branch["kind"] == "else":
            resolved_branch = index
            break
        result = condition_results.get(index)
        if result is None:
            unresolved = True
            break
        if result:
            resolved_branch = index
            break
    if unresolved:
        base["status"] = "requires_external_unknown"
        base["promoted_symbols"] = sorted(promoted)
        base["remaining_unknown_symbols"] = sorted(unknown - promoted)
        return base

    base["inferred_branch_index"] = resolved_branch
    base["promoted_symbols"] = sorted(promoted)
    base["remaining_unknown_symbols"] = sorted(unknown - promoted)
    if not promoted:
        base["status"] = "requires_external_unknown"
        return base
    if gate_row["relation"] == "controls_relevance_span_inclusion":
        if resolved_branch == gate_row.get("required_branch_index"):
            base["status"] = "inferred_repository_environment_supports_requirement"
        else:
            base["status"] = "inferred_repository_environment_conflicts_requirement"
    else:
        base["status"] = "resolved_from_inferred_repository_environment"
    return base


def analyze(
    macro_rows: list[dict[str, Any]],
    gate_rows: list[dict[str, Any]],
    sample_rows: list[dict[str, Any]],
    repository_rows: list[dict[str, Any]],
    incompatible_rows: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    macro_by_unit = {row["source_unit_id"]: row for row in macro_rows}
    eligible_candidates: dict[tuple[str, str], dict[str, Any]] = {}
    symbol_rows: list[dict[str, Any]] = []
    for row in sorted(repository_rows, key=lambda r: (r["repository_context"], r["symbol"])):
        eligible, reasons = candidate_policy(row)
        out = dict(row)
        out["policy"] = {"name": POLICY_NAME, "version": POLICY_VERSION}
        out["promotion_eligible"] = eligible
        out["promotion_rejection_reasons"] = reasons
        out["selection_effect"] = "audit_only"
        symbol_rows.append(out)
        if eligible:
            eligible_candidates[(row["repository_context"], row["symbol"])] = row

    inferred_gate_rows: list[dict[str, Any]] = []
    candidate_usage: Counter[tuple[str, str]] = Counter()
    for gate_row in gate_rows:
        macro_row = macro_by_unit.get(gate_row["source_unit_id"])
        if macro_row is None:
            raise ValueError(f"missing macro row for {gate_row['source_unit_id']}")
        macro_gate = next((g for g in macro_row["gates"] if g["gate_id"] == gate_row["gate_id"]), None)
        if macro_gate is None:
            raise ValueError(f"missing gate {gate_row['gate_id']} in {gate_row['source_unit_id']}")
        inferred = infer_gate(gate_row, macro_gate, eligible_candidates)
        inferred_gate_rows.append(inferred)
        for symbol in inferred["promoted_symbols"]:
            context = inferred.get("repository_context")
            if isinstance(context, str):
                candidate_usage[(context, symbol)] += 1

    for row in symbol_rows:
        row["promoted_gate_sample_relations"] = candidate_usage[(row["repository_context"], row["symbol"])]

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
        conflicts = [
            row for row in rows
            if row["status"] in {
                "preserved_source_local_conflict",
                "inferred_repository_environment_conflicts_requirement",
            }
        ]
        incompatible = incompatible_by_partition.get(key)
        if conflicts:
            overall = "conflicting_environment_evidence"
        elif unresolved:
            overall = "requires_external_unknown"
        elif any("deferred" in row["status"] for row in rows):
            overall = "deferred_boundary_or_structure"
        elif any("inferred_repository" in row["status"] for row in rows):
            overall = "inferred_repository_environment_available"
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
            "minimum_define_source_unit_support": MIN_DEFINE_SOURCE_UNIT_SUPPORT,
            "required_dominant_define_value_ratio": REQUIRED_DOMINANT_DEFINE_VALUE_RATIO,
            "requires_zero_undef_support": True,
            "function_like_macros_promoted": False,
            "local_source_override_allowed": False,
        },
        "scope": {
            "label_blind": True,
            "method_span_asserted": False,
            "source_unit_repository_scope_partition_key": ["source_unit_id", "repository_scope"],
            "repository_inference_semantics": (
                "repository consensus may be evaluated as audit-only inferred environment evidence; "
                "it never overrides source-local macro state and does not select or emit a macro view"
            ),
        },
        "counts": {
            "repository_symbol_candidates": len(repository_rows),
            "repository_symbol_candidates_promotion_eligible": sum(r["promotion_eligible"] for r in symbol_rows),
            "repository_symbol_candidates_used": sum(r["promoted_gate_sample_relations"] > 0 for r in symbol_rows),
            "promoted_symbol_gate_sample_occurrences": sum(candidate_usage.values()),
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
                not row["promoted_symbols"]
                for row in inferred_gate_rows
                if row["local_sufficiency_status"] in {"resolved_from_local_source", "conflicting_local_state"}
            ),
        },
    }
    failed = [name for name, ok in summary["count_invariants"].items() if not ok]
    if failed:
        raise ValueError(f"macro environment audit invariants failed: {failed}")
    return summary, symbol_rows, partition_rows, unresolved_rows, conflict_rows


def validate_inputs(
    macro_index_path: Path,
    local_summary_path: Path,
    gate_path: Path,
    sample_path: Path,
    repository_path: Path,
    incompatible_path: Path,
) -> dict[str, Any]:
    summary = json.loads(local_summary_path.read_text(encoding="utf-8"))
    if summary.get("audit") != {"name": "local_macro_sufficiency_audit", "version": 2} or summary.get("schema_version") != 3:
        raise ValueError("macro environment audit requires local_macro_sufficiency_audit v2 schema 3")
    for filename, path in {
        "gate_sufficiency.jsonl": gate_path,
        "sample_sufficiency.jsonl": sample_path,
        "repository_symbol_evidence.jsonl": repository_path,
        "incompatible_source_unit_repository_scope_partitions.jsonl": incompatible_path,
    }.items():
        artifact = summary["artifacts"].get(filename)
        if not artifact or sha256_file(path) != artifact["sha256"]:
            raise ValueError(f"{filename} SHA does not match local sufficiency summary")
    if sha256_file(macro_index_path) != summary["inputs"]["macro_index_sha256"]:
        raise ValueError("macro index SHA does not match local sufficiency summary")
    return summary


def build(args: argparse.Namespace) -> dict[str, Any]:
    local_summary = validate_inputs(
        args.macro_index, args.local_summary, args.gate_sufficiency, args.sample_sufficiency,
        args.repository_symbol_evidence, args.incompatible_partitions,
    )
    macro_rows = list(iter_jsonl(args.macro_index))
    gate_rows = list(iter_jsonl(args.gate_sufficiency))
    sample_rows = list(iter_jsonl(args.sample_sufficiency))
    repository_rows = list(iter_jsonl(args.repository_symbol_evidence))
    incompatible_rows = list(iter_jsonl(args.incompatible_partitions))
    summary, symbols, partitions, unresolved, conflicts = analyze(
        macro_rows, gate_rows, sample_rows, repository_rows, incompatible_rows
    )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    artifacts: dict[str, dict[str, Any]] = {}
    for filename, rows in (
        ("symbol_environment_evidence.jsonl", symbols),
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
    }
    summary["upstream"] = {
        "local_macro_sufficiency_audit": local_summary["audit"],
        "local_macro_sufficiency_schema_version": local_summary["schema_version"],
    }
    summary["artifacts"] = artifacts
    text = json.dumps(summary, sort_keys=True, indent=2) + "\n"
    (args.output_dir / "summary.json").write_text(text, encoding="utf-8")
    return summary


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audit repository-conditioned macro environment inference")
    parser.add_argument("--macro-index", type=Path, required=True)
    parser.add_argument("--local-summary", type=Path, required=True)
    parser.add_argument("--gate-sufficiency", type=Path, required=True)
    parser.add_argument("--sample-sufficiency", type=Path, required=True)
    parser.add_argument("--repository-symbol-evidence", type=Path, required=True)
    parser.add_argument("--incompatible-partitions", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args()


def main() -> None:
    summary = build(parse_args())
    print(json.dumps({**summary["counts"], "status": "PASS"}, sort_keys=True))


if __name__ == "__main__":
    main()
