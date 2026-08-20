from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

MATERIALIZER_NAME = "macro_view_sat_materializer"
MATERIALIZER_VERSION = 1
SCHEMA_VERSION = 1
SPLITS = ("train", "valid", "test")
CLASSIFICATION_FILES = {split: f"primevul_{split}.jsonl" for split in SPLITS}


class MaterializationError(ValueError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def write_json(path: Path, value: dict[str, Any]) -> None:
    data = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")
    atomic_write_bytes(path, data)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(path.name + ".tmp")
    with temporary_path.open("wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary_path, path)


class JsonlStreamWriter:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.temporary_path = path.with_name(path.name + ".tmp")
        self.handle = self.temporary_path.open("wb")
        self.digest = hashlib.sha256()
        self.rows = 0

    def write(self, row: dict[str, Any]) -> None:
        data = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        self.handle.write(data)
        self.digest.update(data)
        self.rows += 1

    def close(self) -> dict[str, Any]:
        self.handle.flush()
        os.fsync(self.handle.fileno())
        self.handle.close()
        os.replace(self.temporary_path, self.path)
        return {"rows": self.rows, "sha256": self.digest.hexdigest()}


def normalize_newlines(value: str) -> str:
    return value.replace("\r\n", "\n").replace("\r", "\n")


def split_physical_lines_keepends(value: str) -> list[str]:
    normalized = normalize_newlines(value)
    if not normalized:
        return []
    parts = normalized.split("\n")
    has_final_newline = parts[-1] == ""
    if has_final_newline:
        parts.pop()
    return [
        part + "\n" if index < len(parts) - 1 or has_final_newline else part
        for index, part in enumerate(parts)
    ]


def blank_physical_line(line: str) -> str:
    if line.endswith("\n"):
        return "\n"
    # A whitespace-only byte keeps an unterminated final physical line addressable.
    return " "


def add_line_range(
    mask: set[int],
    start: Any,
    end: Any,
    line_count: int,
    label: str,
    allow_empty: bool = False,
) -> None:
    if not isinstance(start, int) or not isinstance(end, int) or start < 1:
        raise MaterializationError(f"invalid {label} line range: {start!r}..{end!r}")
    if allow_empty and end == start - 1:
        return
    if end < start:
        raise MaterializationError(f"invalid {label} line range: {start!r}..{end!r}")
    if end > line_count:
        raise MaterializationError(
            f"{label} line range exceeds source line count: {start}..{end} > {line_count}"
        )
    mask.update(range(start, end + 1))


def view_branch_assignments(view: dict[str, Any]) -> dict[int, int]:
    conflicts = view.get("branch_assignment_conflict_gate_ids", [])
    if conflicts:
        raise MaterializationError(
            f"view {view.get('view_id')} has branch assignment conflicts: {conflicts}"
        )
    if view.get("solver_model_exported") is not False:
        raise MaterializationError(
            f"view {view.get('view_id')} does not assert solver_model_exported=false"
        )
    assignments: dict[int, int] = {}
    for row in view.get("branch_assignments", []):
        gate_id = row.get("gate_id")
        branch_index = row.get("branch_index")
        if not isinstance(gate_id, int) or not isinstance(branch_index, int):
            raise MaterializationError("branch assignment gate_id/branch_index must be integers")
        if gate_id in assignments and assignments[gate_id] != branch_index:
            raise MaterializationError(f"conflicting branch assignments for gate {gate_id}")
        assignments[gate_id] = branch_index
    return assignments


def materialization_plan(macro_row: dict[str, Any], view: dict[str, Any]) -> dict[str, Any]:
    if macro_row.get("source_unit_id") != view.get("source_unit_id"):
        raise MaterializationError("macro row/view source_unit_id mismatch")
    line_count = macro_row.get("line_count")
    if not isinstance(line_count, int) or line_count < 0:
        raise MaterializationError("macro row has invalid line_count")

    gates = {gate["gate_id"]: gate for gate in macro_row.get("gates", [])}
    if len(gates) != len(macro_row.get("gates", [])):
        raise MaterializationError("duplicate gate_id in macro row")
    assignments = view_branch_assignments(view)
    unknown_gate_ids = sorted(set(assignments) - set(gates))
    if unknown_gate_ids:
        raise MaterializationError(f"view assigns unknown gates: {unknown_gate_ids}")

    blank_lines: set[int] = set()
    materialized_gate_ids: list[int] = []
    ordered_assignments = sorted(
        assignments.items(),
        key=lambda item: (
            gates[item[0]].get("depth", 0),
            gates[item[0]].get("if_directive_line", 0),
            item[0],
        ),
    )
    for gate_id, selected_branch_index in ordered_assignments:
        gate = gates[gate_id]
        if_line = gate.get("if_directive_line")
        if not isinstance(if_line, int):
            raise MaterializationError(f"assigned gate {gate_id} has invalid if_directive_line")
        if if_line in blank_lines:
            raise MaterializationError(
                f"assigned gate {gate_id} is inactive under an already materialized parent gate"
            )
        branches = gate.get("branches", [])
        branch_indexes = {branch.get("branch_index") for branch in branches}
        if selected_branch_index not in branch_indexes:
            raise MaterializationError(
                f"gate {gate_id} has no branch index {selected_branch_index}"
            )
        endif_line = gate.get("endif_line")
        if not isinstance(endif_line, int):
            raise MaterializationError(f"assigned gate {gate_id} has no valid #endif line")

        for branch in branches:
            add_line_range(
                blank_lines,
                branch.get("directive_start_line"),
                branch.get("directive_end_line"),
                line_count,
                f"gate {gate_id} branch directive",
            )
            if branch.get("branch_index") != selected_branch_index:
                add_line_range(
                    blank_lines,
                    branch.get("body_start_line"),
                    branch.get("body_end_line"),
                    line_count,
                    f"gate {gate_id} inactive branch body",
                    allow_empty=True,
                )
        add_line_range(blank_lines, endif_line, endif_line, line_count, f"gate {gate_id} #endif")
        materialized_gate_ids.append(gate_id)

    unresolved_active_gate_ids = sorted(
        gate_id
        for gate_id, gate in gates.items()
        if gate_id not in assignments and gate.get("if_directive_line") not in blank_lines
    )
    return {
        "blank_line_numbers": sorted(blank_lines),
        "materialized_gate_ids": sorted(materialized_gate_ids),
        "unresolved_active_gate_ids": unresolved_active_gate_ids,
        "is_complete": not unresolved_active_gate_ids,
    }


def apply_materialization_plan(source_text: str, macro_row: dict[str, Any], plan: dict[str, Any]) -> str:
    lines = split_physical_lines_keepends(source_text)
    expected_line_count = macro_row.get("line_count")
    if len(lines) != expected_line_count:
        raise MaterializationError(
            f"source/macro line count mismatch: {len(lines)} != {expected_line_count}"
        )
    for line_number in plan["blank_line_numbers"]:
        lines[line_number - 1] = blank_physical_line(lines[line_number - 1])
    emitted = "".join(lines)
    emitted_line_count = len(split_physical_lines_keepends(emitted))
    if emitted_line_count != expected_line_count:
        raise MaterializationError(
            f"materialization changed physical line count: {emitted_line_count} != {expected_line_count}"
        )
    return emitted


def materialize_view_text(
    source_text: str,
    macro_row: dict[str, Any],
    view: dict[str, Any],
) -> tuple[str | None, dict[str, Any]]:
    plan = materialization_plan(macro_row, view)
    if not plan["is_complete"]:
        return None, plan
    return apply_materialization_plan(source_text, macro_row, plan), plan


def load_views(path: Path, only_view_ids: set[str] | None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in iter_jsonl(path):
        view_id = row.get("view_id")
        if not isinstance(view_id, str):
            raise ValueError("SAT view missing string view_id")
        if only_view_ids is not None and view_id not in only_view_ids:
            continue
        if view_id in seen:
            raise ValueError(f"duplicate SAT view_id: {view_id}")
        seen.add(view_id)
        rows.append(row)
    if only_view_ids is not None:
        missing = sorted(only_view_ids - seen)
        if missing:
            raise ValueError(f"requested SAT view IDs not found: {missing[:5]}")
    rows.sort(key=lambda row: (row["source_unit_id"], row["repository_scope"], row["view_id"]))
    return rows


def load_source_units(path: Path, source_unit_ids: set[str]) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(path):
        source_unit_id = row.get("source_unit_id")
        if source_unit_id in source_unit_ids:
            if source_unit_id in rows:
                raise ValueError(f"duplicate source_unit_id: {source_unit_id}")
            rows[source_unit_id] = row
    missing = sorted(source_unit_ids - set(rows))
    if missing:
        raise ValueError(f"source units missing for SAT views: {missing[:5]}")
    return rows


def load_macro_rows(path: Path, source_unit_ids: set[str]) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(path):
        source_unit_id = row.get("source_unit_id")
        if source_unit_id in source_unit_ids:
            if source_unit_id in rows:
                raise ValueError(f"duplicate macro row for source unit: {source_unit_id}")
            rows[source_unit_id] = row
    missing = sorted(source_unit_ids - set(rows))
    if missing:
        raise ValueError(f"macro rows missing for SAT views: {missing[:5]}")
    return rows


def load_canonical_codes(canonical_dir: Path, sample_ids: set[str]) -> dict[str, str]:
    if not sample_ids:
        return {}
    codes: dict[str, str] = {}
    for split in SPLITS:
        path = canonical_dir / CLASSIFICATION_FILES[split]
        for row in iter_jsonl(path):
            sample_id = row.get("id")
            if sample_id in sample_ids:
                if sample_id in codes:
                    raise ValueError(f"duplicate canonical sample ID: {sample_id}")
                code = row.get("code")
                if not isinstance(code, str):
                    raise ValueError(f"canonical sample {sample_id} has no string code")
                codes[sample_id] = code
    missing = sorted(sample_ids - set(codes))
    if missing:
        raise ValueError(f"canonical samples missing for snippet source units: {missing[:5]}")
    return codes


def load_source_bytes(
    source_unit: dict[str, Any],
    file_root: Path,
    canonical_codes: dict[str, str],
) -> tuple[bytes, str]:
    locator = source_unit["source_locator"]
    if locator["kind"] == "raw_tree_path":
        source_bytes = (file_root / locator["path"]).read_bytes()
        encoding = source_unit.get("text_encoding_for_audit", "utf-8")
    elif locator["kind"] == "canonical_sample_code":
        sample_id = locator["sample_id"]
        source_bytes = canonical_codes[sample_id].encode("utf-8")
        encoding = "utf-8"
    else:
        raise ValueError(f"unsupported source locator kind: {locator['kind']}")
    actual_sha256 = sha256_bytes(source_bytes)
    expected_sha256 = source_unit.get("source_sha256")
    if actual_sha256 != expected_sha256:
        raise ValueError(
            f"source SHA mismatch for {source_unit['source_unit_id']}: "
            f"{actual_sha256} != {expected_sha256}"
        )
    return source_bytes, encoding


def validate_inputs(args: argparse.Namespace) -> dict[str, Any]:
    source_summary = json.loads(args.source_context_manifest.read_text())
    macro_summary = json.loads(args.macro_extract_manifest.read_text())
    sat_summary = json.loads(args.sat_summary.read_text())

    if sat_summary.get("selector") != {"name": "macro_view_sat_selector", "version": 1}:
        raise ValueError("requires SAT macro view selector v1")
    if sha256_file(args.source_units) != source_summary["outputs"]["source_units"]["sha256"]:
        raise ValueError("source units SHA mismatch")
    if sha256_file(args.macro_index) != macro_summary["output"]["sha256"]:
        raise ValueError("macro index SHA mismatch")
    if sha256_file(args.sat_views) != sat_summary["artifacts"]["sat_macro_views.jsonl"]["sha256"]:
        raise ValueError("SAT views SHA mismatch")
    if sha256_file(args.sat_assignments) != sat_summary["artifacts"]["sat_sample_view_assignments.jsonl"]["sha256"]:
        raise ValueError("SAT assignments SHA mismatch")
    return {
        "source_context_manifest": source_summary,
        "macro_extract_manifest": macro_summary,
        "sat_summary": sat_summary,
    }


def output_relative_path(view: dict[str, Any], source_unit: dict[str, Any]) -> Path:
    source_mode = source_unit["source_mode"]
    return Path("emitted") / source_mode / source_unit["source_unit_id"] / f"{view['view_id']}.source"


def prepare_staging_dir(output_dir: Path) -> Path:
    if output_dir.exists():
        raise ValueError(f"completed output path already exists: {output_dir}")
    staging_dir = output_dir.with_name(output_dir.name + ".tmp")
    if staging_dir.exists():
        raise ValueError(f"staging output path already exists: {staging_dir}")
    staging_dir.mkdir(parents=True)
    return staging_dir


def build(args: argparse.Namespace) -> dict[str, Any]:
    validated = validate_inputs(args)
    only_view_ids = set(args.view_id) if args.view_id else None
    views = load_views(args.sat_views, only_view_ids)
    source_unit_ids = {view["source_unit_id"] for view in views}
    source_units = load_source_units(args.source_units, source_unit_ids)
    macro_rows = load_macro_rows(args.macro_index, source_unit_ids)
    snippet_ids = {
        row["source_locator"]["sample_id"]
        for row in source_units.values()
        if row["source_locator"]["kind"] == "canonical_sample_code"
    }
    canonical_codes = load_canonical_codes(args.canonical_dir, snippet_ids)

    staging_dir = prepare_staging_dir(args.output_dir)
    manifest_writer = JsonlStreamWriter(staging_dir / "materialized_views.jsonl")
    counts: Counter[str] = Counter()
    source_mode_counts: Counter[str] = Counter()
    tree_digest = hashlib.sha256()

    source_cache: dict[str, tuple[str, str, str]] = {}
    for view in views:
        source_unit_id = view["source_unit_id"]
        source_unit = source_units[source_unit_id]
        macro_row = macro_rows[source_unit_id]
        if source_unit_id not in source_cache:
            source_bytes, encoding = load_source_bytes(source_unit, args.file_root, canonical_codes)
            source_text = source_bytes.decode(encoding)
            normalized_source = normalize_newlines(source_text)
            source_cache[source_unit_id] = (
                normalized_source,
                encoding,
                sha256_bytes(normalized_source.encode(encoding)),
            )
        normalized_source, encoding, normalized_source_sha256 = source_cache[source_unit_id]

        emitted_text, plan = materialize_view_text(normalized_source, macro_row, view)
        selected_sample_count = view.get("selected_sample_count", len(view.get("selected_sample_ids", [])))
        counts["views_considered"] += 1
        counts["selected_samples_considered"] += selected_sample_count
        counts["materialized_gate_assignments"] += len(plan["materialized_gate_ids"])
        counts["unresolved_active_gate_occurrences"] += len(plan["unresolved_active_gate_ids"])
        counts["blanked_line_occurrences"] += len(plan["blank_line_numbers"])
        source_mode_counts[source_unit["source_mode"]] += 1

        base_manifest = {
            "schema_version": SCHEMA_VERSION,
            "view_id": view["view_id"],
            "source_unit_id": source_unit_id,
            "repository_scope": view["repository_scope"],
            "source_mode": source_unit["source_mode"],
            "selected_sample_ids": view.get("selected_sample_ids", []),
            "selected_sample_count": selected_sample_count,
            "materialized_gate_ids": plan["materialized_gate_ids"],
            "unresolved_active_gate_ids": plan["unresolved_active_gate_ids"],
            "macro_constraints_not_injected": view.get("macro_constraints", []),
            "remaining_external_unknown_symbols": view.get("remaining_external_unknown_symbols", []),
            "solver_model_exported": False,
            "synthetic_macro_definitions_emitted": False,
            "source_sha256": source_unit["source_sha256"],
            "normalized_source_sha256": normalized_source_sha256,
            "line_mapping": {
                "mode": "identity",
                "source_line_count": macro_row["line_count"],
                "emitted_line_count": macro_row["line_count"],
            },
        }
        if emitted_text is None:
            counts["deferred_views"] += 1
            counts["deferred_samples"] += selected_sample_count
            manifest_writer.write({
                **base_manifest,
                "materialization_status": "deferred_unresolved_active_gates",
                "emitted_file": None,
                "emitted_sha256": None,
            })
            continue

        relative_path = output_relative_path(view, source_unit)
        emitted_bytes = emitted_text.encode(encoding)
        emitted_sha256 = sha256_bytes(emitted_bytes)
        atomic_write_bytes(staging_dir / relative_path, emitted_bytes)
        tree_digest.update(str(relative_path).encode("utf-8"))
        tree_digest.update(b"\0")
        tree_digest.update(emitted_sha256.encode("ascii"))
        tree_digest.update(b"\n")
        counts["emitted_views"] += 1
        counts["emitted_samples"] += selected_sample_count
        manifest_writer.write({
            **base_manifest,
            "materialization_status": "emitted_complete_branch_materialization",
            "emitted_file": relative_path.as_posix(),
            "emitted_sha256": emitted_sha256,
        })

    manifest_artifact = manifest_writer.close()
    summary = {
        "schema_version": SCHEMA_VERSION,
        "materializer": {"name": MATERIALIZER_NAME, "version": MATERIALIZER_VERSION},
        "dataset": "primevul",
        "scope": {
            "label_blind": True,
            "selection_input": "macro_view_selector_sat/v1",
            "partial_run": only_view_ids is not None,
            "requested_view_ids": sorted(only_view_ids) if only_view_ids is not None else None,
            "unresolved_gate_policy": "defer_view; never guess branch and never emit synthetic macro definitions",
            "source_newline_normalization": "CRLF_and_CR_to_LF",
            "line_mapping": "identity",
            "parser_layout_finalized": False,
            "emitted_file_suffix": ".source",
        },
        "counts": {
            **dict(sorted(counts.items())),
            "source_mode_views": dict(sorted(source_mode_counts.items())),
        },
        "count_invariants": {
            "all_considered_views_terminal": (
                counts["views_considered"] == counts["emitted_views"] + counts["deferred_views"]
            ),
            "all_considered_selected_samples_terminal": (
                counts["selected_samples_considered"]
                == counts["emitted_samples"] + counts["deferred_samples"]
            ),
            "no_synthetic_macro_definitions": True,
            "solver_models_not_exported": True,
        },
        "inputs": {
            "source_context_manifest_sha256": sha256_file(args.source_context_manifest),
            "macro_extract_manifest_sha256": sha256_file(args.macro_extract_manifest),
            "sat_summary_sha256": sha256_file(args.sat_summary),
            "source_units_sha256": sha256_file(args.source_units),
            "macro_index_sha256": sha256_file(args.macro_index),
            "sat_views_sha256": sha256_file(args.sat_views),
            "sat_assignments_sha256": sha256_file(args.sat_assignments),
        },
        "artifacts": {
            "materialized_views.jsonl": manifest_artifact,
            "emitted_tree_sha256": tree_digest.hexdigest(),
        },
    }
    failed = [name for name, ok in summary["count_invariants"].items() if not ok]
    if failed:
        raise ValueError(f"materialization invariants failed: {failed}")
    write_json(staging_dir / "summary.json", summary)
    completion = {
        "schema_version": 1,
        "status": "complete",
        "summary_sha256": sha256_file(staging_dir / "summary.json"),
        "materialized_views_sha256": manifest_artifact["sha256"],
        "emitted_tree_sha256": tree_digest.hexdigest(),
    }
    write_json(staging_dir / "_COMPLETE.json", completion)
    os.replace(staging_dir, args.output_dir)
    return summary


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Materialize SAT-selected macro branch views without guessing unresolved gates"
    )
    parser.add_argument("--source-units", type=Path, required=True)
    parser.add_argument("--source-context-manifest", type=Path, required=True)
    parser.add_argument("--canonical-dir", type=Path, required=True)
    parser.add_argument("--file-root", type=Path, required=True)
    parser.add_argument("--macro-index", type=Path, required=True)
    parser.add_argument("--macro-extract-manifest", type=Path, required=True)
    parser.add_argument("--sat-views", type=Path, required=True)
    parser.add_argument("--sat-assignments", type=Path, required=True)
    parser.add_argument("--sat-summary", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--view-id",
        action="append",
        default=[],
        help="materialize only this SAT view ID; repeatable and intended for deterministic subset validation",
    )
    return parser.parse_args()


def main() -> None:
    summary = build(parse_args())
    print(json.dumps({**summary["counts"], "status": "PASS"}, sort_keys=True))


if __name__ == "__main__":
    main()
