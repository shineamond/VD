from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

AUDIT_NAME = "target_presence_condition_audit"
AUDIT_VERSION = 1
SCHEMA_VERSION = 1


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
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_number}: invalid JSON") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{line_number}: expected object")
            yield row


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


def condition_evidence_by_branch(local_gate: dict[str, Any] | None) -> dict[int, dict[str, Any]]:
    if local_gate is None:
        return {}
    return {
        row["branch_index"]: row
        for row in local_gate.get("condition_evidence", [])
        if isinstance(row.get("branch_index"), int)
    }


def branch_terms(gate: dict[str, Any], local_gate: dict[str, Any] | None) -> list[dict[str, Any]]:
    indexes = gate.get("target_branch_indexes", [])
    if gate.get("relation") != "controls_relevance_span_inclusion" or len(indexes) != 1:
        return []
    target = indexes[0]
    kinds = {row["branch_index"]: row["kind"] for row in gate.get("branch_relations", [])}
    selected_kind = kinds.get(target)
    if selected_kind not in {"if", "elif", "else"}:
        raise ValueError(f"gate {gate['gate_id']}: missing selected branch kind for branch {target}")
    local_by_branch = condition_evidence_by_branch(local_gate)
    terms: list[dict[str, Any]] = []
    seen_selected_condition = False
    for condition in sorted(gate.get("conditions", []), key=lambda row: row["branch_index"]):
        branch_index = condition["branch_index"]
        if branch_index > target:
            continue
        required_truth = branch_index == target and selected_kind != "else"
        if required_truth:
            seen_selected_condition = True
        local_condition = local_by_branch.get(branch_index)
        terms.append({
            "branch_index": branch_index,
            "kind": condition["kind"],
            "condition": condition["condition"],
            "condition_class": condition["condition_class"],
            "condition_features": condition["condition_features"],
            "symbols": condition.get("symbols", []),
            "required_truth": required_truth,
            "symbol_resolutions": (
                local_condition.get("symbols", []) if local_condition is not None else []
            ),
        })
    if selected_kind != "else" and not seen_selected_condition:
        raise ValueError(f"gate {gate['gate_id']}: selected conditional branch has no condition term")
    return terms


def human_formula(gates: list[dict[str, Any]]) -> str:
    gate_parts: list[str] = []
    for gate in gates:
        terms = []
        for term in gate["terms"]:
            condition = f"({term['condition']})"
            terms.append(condition if term["required_truth"] else f"!{condition}")
        gate_parts.append(" && ".join(terms) if terms else "true")
    return " && ".join(f"({part})" for part in gate_parts) if gate_parts else "true"


def analyze(
    sample_rows: list[dict[str, Any]],
    local_gate_rows: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    local_by_key = {
        (row["sample_id"], row["gate_id"]): row
        for row in local_gate_rows
    }
    out_rows: list[dict[str, Any]] = []
    condition_classes: Counter[str] = Counter()
    term_resolution_classes: Counter[str] = Counter()
    samples_with_constraints = 0
    for sample in sample_rows:
        gate_constraints: list[dict[str, Any]] = []
        symbols: set[str] = set()
        for gate in sample.get("gates", []):
            if gate.get("relation") != "controls_relevance_span_inclusion":
                continue
            if len(gate.get("target_branch_indexes", [])) != 1:
                continue
            local_gate = local_by_key.get((sample["sample_id"], gate["gate_id"]))
            terms = branch_terms(gate, local_gate)
            for term in terms:
                condition_classes[term["condition_class"]] += 1
                symbols.update(term["symbols"])
                for resolution in term["symbol_resolutions"]:
                    term_resolution_classes[str(resolution.get("resolution"))] += 1
            gate_constraints.append({
                "gate_id": gate["gate_id"],
                "gate_start_line": gate["gate_start_line"],
                "gate_end_line": gate["gate_end_line"],
                "required_branch_index": gate["target_branch_indexes"][0],
                "selected_branch_kind": next(
                    row["kind"] for row in gate.get("branch_relations", [])
                    if row["branch_index"] == gate["target_branch_indexes"][0]
                ),
                "terms": terms,
            })
        if gate_constraints:
            samples_with_constraints += 1
        out_rows.append({
            "sample_id": sample["sample_id"],
            "source_unit_id": sample["source_unit_id"],
            "repository_context": sample.get("repository_context"),
            "repository_scope": sample["repository_scope"],
            "source_mode": sample["source_mode"],
            "gate_constraints": gate_constraints,
            "target_presence_condition": human_formula(gate_constraints),
            "symbols": sorted(symbols),
            "constraint_status": "constrained" if gate_constraints else "unconstrained",
            "semantics": "provisional_target_positional_presence_condition",
        })
    summary = {
        "schema_version": SCHEMA_VERSION,
        "audit": {"name": AUDIT_NAME, "version": AUDIT_VERSION},
        "dataset": "primevul",
        "scope": {
            "label_blind": True,
            "method_span_asserted": False,
            "selection_effect": False,
            "presence_semantics": (
                "conjunction of required outcomes for conditional branches that positionally control "
                "the relevance span; this is not yet a claim that Joern recovers a METHOD"
            ),
            "else_semantics": "all preceding if/elif conditions in the gate must be false",
            "local_symbol_evidence": "copied gate-locally from local_macro_sufficiency_audit_v2 for solver encoding",
        },
        "counts": {
            "samples": len(out_rows),
            "samples_with_target_presence_constraints": samples_with_constraints,
            "samples_without_target_presence_constraints": len(out_rows) - samples_with_constraints,
            "target_controlling_gate_constraints": sum(len(row["gate_constraints"]) for row in out_rows),
            "condition_terms_by_class": dict(sorted(condition_classes.items())),
            "condition_symbol_resolution_occurrences": dict(sorted(term_resolution_classes.items())),
        },
        "count_invariants": {
            "sample_partition": len(out_rows) == len(sample_rows),
            "presence_sample_partition": (
                samples_with_constraints + (len(out_rows) - samples_with_constraints) == len(out_rows)
            ),
        },
    }
    return summary, out_rows


def validate_inputs(args: argparse.Namespace) -> tuple[dict[str, Any], dict[str, Any]]:
    target = json.loads(args.target_audit_summary.read_text(encoding="utf-8"))
    local_summary = json.loads(args.local_summary.read_text(encoding="utf-8"))
    if target.get("audit") != {"name": "target_macro_context_audit", "version": 3} or target.get("schema_version") != 4:
        raise ValueError("presence audit v1 requires target_macro_context_audit v3 schema 4")
    if local_summary.get("audit") != {"name": "local_macro_sufficiency_audit", "version": 2} or local_summary.get("schema_version") != 3:
        raise ValueError("presence audit v1 requires local_macro_sufficiency_audit v2 schema 3")
    if sha256_file(args.sample_gates) != target["artifacts"]["sample_gates.jsonl"]["sha256"]:
        raise ValueError("sample_gates SHA does not match target audit")
    if sha256_file(args.gate_sufficiency) != local_summary["artifacts"]["gate_sufficiency.jsonl"]["sha256"]:
        raise ValueError("gate_sufficiency SHA does not match local sufficiency audit")
    if sha256_file(args.target_audit_summary) != local_summary["inputs"]["target_audit_summary_sha256"]:
        raise ValueError("target audit summary SHA does not match local sufficiency input")
    return target, local_summary


def build(args: argparse.Namespace) -> dict[str, Any]:
    target, local_summary = validate_inputs(args)
    summary, rows = analyze(
        list(iter_jsonl(args.sample_gates)),
        list(iter_jsonl(args.gate_sufficiency)),
    )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    count, digest = write_jsonl(args.output_dir / "sample_presence_conditions.jsonl", rows)
    summary["inputs"] = {
        "sample_gates_sha256": sha256_file(args.sample_gates),
        "target_audit_summary_sha256": sha256_file(args.target_audit_summary),
        "gate_sufficiency_sha256": sha256_file(args.gate_sufficiency),
        "local_sufficiency_summary_sha256": sha256_file(args.local_summary),
    }
    summary["upstream"] = {
        "target_macro_context_audit": target["audit"],
        "target_macro_context_schema_version": target["schema_version"],
        "local_macro_sufficiency_audit": local_summary["audit"],
        "local_macro_sufficiency_schema_version": local_summary["schema_version"],
    }
    summary["artifacts"] = {
        "sample_presence_conditions.jsonl": {"rows": count, "sha256": digest},
    }
    (args.output_dir / "summary.json").write_text(
        json.dumps(summary, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Derive positional target presence conditions")
    parser.add_argument("--sample-gates", type=Path, required=True)
    parser.add_argument("--target-audit-summary", type=Path, required=True)
    parser.add_argument("--gate-sufficiency", type=Path, required=True)
    parser.add_argument("--local-summary", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args()


def main() -> None:
    summary = build(parse_args())
    print(json.dumps({**summary["counts"], "status": "PASS"}, sort_keys=True))


if __name__ == "__main__":
    main()
