from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.macro.analyze_local_macro_sufficiency import MacroState
from pipeline.macro.materialization_resolution import (
    build_view_formula,
    builtin_initial_states,
    language_evidence_from_path,
    merged_initial_states,
    outcome_branch_index,
    outcome_record,
    resolve_a1_external_default_closure,
    resolve_h1_h2_closure,
    resolve_h4_source_helper_closure,
)

MATERIALIZER_NAME = "macro_view_sat_materializer"
MATERIALIZER_VERSION = 2
SCHEMA_VERSION = 2
A1_MATERIALIZER_VERSION = 3
A1_SCHEMA_VERSION = 3
H4_A1_MATERIALIZER_VERSION = 4
H4_A1_SCHEMA_VERSION = 4
H4_POLICY = {"name": "exact_source_helper_semantics", "version": 1}
A1_POLICY = {"name": "canonical_external_default_off", "version": 1}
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


def view_branch_outcomes(view: dict[str, Any]) -> tuple[dict[int, int | None], list[dict[str, Any]]]:
    conflicts = view.get("branch_assignment_conflict_gate_ids", [])
    if conflicts:
        raise MaterializationError(
            f"view {view.get('view_id')} has branch assignment conflicts: {conflicts}"
        )
    if view.get("solver_model_exported") is not False:
        raise MaterializationError(
            f"view {view.get('view_id')} does not assert solver_model_exported=false"
        )
    outcomes: dict[int, int | None] = {}
    records: list[dict[str, Any]] = []
    for row in view.get("branch_assignments", []):
        gate_id = row.get("gate_id")
        if not isinstance(gate_id, int):
            raise MaterializationError("branch assignment gate_id must be an integer")
        branch_index = row.get("branch_index")
        if not isinstance(branch_index, int) or branch_index < 0:
            raise MaterializationError("SAT target branch_index must be a non-negative integer")
        if gate_id in outcomes and outcomes[gate_id] != branch_index:
            raise MaterializationError(f"conflicting branch assignments for gate {gate_id}")
        outcomes[gate_id] = branch_index
        records.append(
            outcome_record(
                gate_id,
                branch_index,
                "target_requirement",
                ["target_presence_sat"],
            )
        )
    return outcomes, records


def resolved_view_branch_outcomes(
    macro_row: dict[str, Any],
    view: dict[str, Any],
    view_formula: Any,
    target_symbols: set[str],
    initial_states: dict[str, MacroState] | None = None,
    initial_state_sources: dict[str, str] | None = None,
    *,
    source_helper_semantics_enabled: bool = False,
) -> tuple[dict[int, int | None], list[dict[str, Any]]]:
    outcomes, records = view_branch_outcomes(view)
    records.extend(
        resolve_h1_h2_closure(
            macro_row,
            outcomes,
            view_formula,
            target_symbols,
            initial_states,
            initial_state_sources,
        )
    )
    if source_helper_semantics_enabled:
        records.extend(
            resolve_h4_source_helper_closure(
                macro_row,
                outcomes,
                view_formula,
                target_symbols,
                initial_states,
                initial_state_sources,
            )
        )
    return outcomes, records

def materialization_plan(
    macro_row: dict[str, Any],
    view: dict[str, Any],
    *,
    resolved_outcomes: dict[int, int | None] | None = None,
    resolution_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if macro_row.get("source_unit_id") != view.get("source_unit_id"):
        raise MaterializationError("macro row/view source_unit_id mismatch")
    line_count = macro_row.get("line_count")
    if not isinstance(line_count, int) or line_count < 0:
        raise MaterializationError("macro row has invalid line_count")

    gates = {gate["gate_id"]: gate for gate in macro_row.get("gates", [])}
    if len(gates) != len(macro_row.get("gates", [])):
        raise MaterializationError("duplicate gate_id in macro row")
    assignments = dict(resolved_outcomes) if resolved_outcomes is not None else view_branch_outcomes(view)[0]
    resolution_records = list(resolution_records or [])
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
        if selected_branch_index is not None and selected_branch_index not in branch_indexes:
            raise MaterializationError(
                f"gate {gate_id} has no branch index {selected_branch_index}"
            )
        if selected_branch_index is None and any(branch.get("kind") == "else" for branch in branches):
            raise MaterializationError(f"gate {gate_id} cannot select no_branch because it has an else branch")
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
            if selected_branch_index is None or branch.get("branch_index") != selected_branch_index:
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
        "resolved_gate_outcomes": sorted(resolution_records, key=lambda row: row["gate_id"]),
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
    *,
    resolved_outcomes: dict[int, int | None] | None = None,
    resolution_records: list[dict[str, Any]] | None = None,
) -> tuple[str | None, dict[str, Any]]:
    plan = materialization_plan(
        macro_row, view, resolved_outcomes=resolved_outcomes, resolution_records=resolution_records
    )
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


def load_presence_rows(path: Path, sample_ids: set[str]) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(path):
        sample_id = row.get("sample_id")
        if sample_id in sample_ids:
            if sample_id in rows:
                raise ValueError(f"duplicate target presence sample_id: {sample_id}")
            rows[sample_id] = row
    missing = sorted(sample_ids - set(rows))
    if missing:
        raise ValueError(f"target presence rows missing for selected samples: {missing[:5]}")
    return rows


def load_project_paths_by_source_unit(
    path: Path, source_unit_ids: set[str]
) -> dict[str, str | None]:
    values: dict[str, str | None] = {}
    conflicts: dict[str, set[str]] = defaultdict(set)
    for row in iter_jsonl(path):
        source_unit_id = row.get("source_unit_id")
        if source_unit_id not in source_unit_ids:
            continue
        project_path = row.get("project_file_path")
        if project_path is not None and not isinstance(project_path, str):
            raise ValueError(f"invalid project_file_path for {source_unit_id}")
        if source_unit_id not in values:
            values[source_unit_id] = project_path
        elif values[source_unit_id] != project_path:
            conflicts[source_unit_id].update(
                value for value in (values[source_unit_id], project_path) if isinstance(value, str)
            )
    if conflicts:
        first = sorted(conflicts)[0]
        raise ValueError(f"source unit has conflicting project paths: {first}: {sorted(conflicts[first])}")
    return {source_unit_id: values.get(source_unit_id) for source_unit_id in source_unit_ids}


def load_builtin_profile(path: Path) -> dict[str, Any]:
    profile = json.loads(path.read_text())
    if profile.get("profile") != {"name": "primevul_frontend_builtin_profile", "version": 1}:
        raise ValueError("requires PrimeVul frontend builtin profile v1")
    if profile.get("scope", {}).get("host_environment_used") is not False:
        raise ValueError("builtin profile must assert host_environment_used=false")
    return profile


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
    presence_summary = json.loads(args.presence_summary.read_text())
    builtin_profile = load_builtin_profile(args.frontend_builtin_profile)

    if sat_summary.get("selector") != {"name": "macro_view_sat_selector", "version": 1}:
        raise ValueError("requires SAT macro view selector v1")
    if presence_summary.get("audit") != {"name": "target_presence_condition_audit", "version": 1}:
        raise ValueError("requires target presence condition audit v1")
    if sha256_file(args.source_units) != source_summary["outputs"]["source_units"]["sha256"]:
        raise ValueError("source units SHA mismatch")
    if sha256_file(args.sample_context) != source_summary["outputs"]["sample_context"]["sha256"]:
        raise ValueError("sample context SHA mismatch")
    if sha256_file(args.macro_index) != macro_summary["output"]["sha256"]:
        raise ValueError("macro index SHA mismatch")
    if sha256_file(args.sat_views) != sat_summary["artifacts"]["sat_macro_views.jsonl"]["sha256"]:
        raise ValueError("SAT views SHA mismatch")
    if sha256_file(args.sat_assignments) != sat_summary["artifacts"]["sat_sample_view_assignments.jsonl"]["sha256"]:
        raise ValueError("SAT assignments SHA mismatch")
    if sha256_file(args.presence_conditions) != presence_summary["artifacts"]["sample_presence_conditions.jsonl"]["sha256"]:
        raise ValueError("target presence conditions SHA mismatch")
    return {
        "source_context_manifest": source_summary,
        "macro_extract_manifest": macro_summary,
        "sat_summary": sat_summary,
        "presence_summary": presence_summary,
        "builtin_profile": builtin_profile,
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
    a1_enabled = bool(args.external_default_undefined)
    h4_enabled = bool(args.source_helper_semantics)
    if h4_enabled and not a1_enabled:
        materializer_version = H4_A1_MATERIALIZER_VERSION
        schema_version = H4_A1_SCHEMA_VERSION
    elif h4_enabled and a1_enabled:
        materializer_version = H4_A1_MATERIALIZER_VERSION
        schema_version = H4_A1_SCHEMA_VERSION
    else:
        materializer_version = A1_MATERIALIZER_VERSION if a1_enabled else MATERIALIZER_VERSION
        schema_version = A1_SCHEMA_VERSION if a1_enabled else SCHEMA_VERSION
    requested_view_ids = set(args.view_id)
    if args.view_id_file is not None:
        requested_view_ids.update(
            line.strip() for line in args.view_id_file.read_text().splitlines() if line.strip()
        )
    only_view_ids = requested_view_ids or None
    views = load_views(args.sat_views, only_view_ids)
    source_unit_ids = {view["source_unit_id"] for view in views}
    source_units = load_source_units(args.source_units, source_unit_ids)
    macro_rows = load_macro_rows(args.macro_index, source_unit_ids)
    closure_needed_view_ids: set[str] = set()
    for view in views:
        base_outcomes, base_records = view_branch_outcomes(view)
        base_plan = materialization_plan(
            macro_rows[view["source_unit_id"]],
            view,
            resolved_outcomes=base_outcomes,
            resolution_records=base_records,
        )
        if not base_plan["is_complete"]:
            closure_needed_view_ids.add(view["view_id"])
    selected_sample_ids = {
        sample_id
        for view in views
        if view["view_id"] in closure_needed_view_ids
        for sample_id in view.get("selected_sample_ids", [])
    }
    presence_rows = load_presence_rows(args.presence_conditions, selected_sample_ids)
    project_paths = load_project_paths_by_source_unit(args.sample_context, source_unit_ids)
    builtin_profile = validated["builtin_profile"]
    builtin_profile_sha256 = sha256_file(args.frontend_builtin_profile)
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
    resolution_counts: Counter[str] = Counter()
    language_counts: Counter[str] = Counter()
    a1_unique_symbols: set[str] = set()
    counts["views_requiring_h1_h2_h3_closure"] = len(closure_needed_view_ids)
    tree_digest = hashlib.sha256()

    source_cache: dict[str, tuple[str, str, str]] = {}
    for view_number, view in enumerate(views, 1):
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

        language_evidence = language_evidence_from_path(project_paths.get(source_unit_id), builtin_profile)
        builtin_states = builtin_initial_states(builtin_profile, language_evidence.language)
        initial_states, initial_state_sources, hard_macro_state_records = merged_initial_states(
            view, builtin_states
        )
        base_outcomes, base_records = view_branch_outcomes(view)
        if view["view_id"] not in closure_needed_view_ids:
            resolved_outcomes, resolution_records = base_outcomes, base_records
        else:
            if view_number % 250 == 0:
                print(
                    f"MATERIALIZE_PROGRESS view={view_number}/{len(views)} closure_view={view['view_id']} source_unit={source_unit_id}",
                    file=sys.stderr, flush=True,
                )
            selected_rows = [
                presence_rows[sample_id] for sample_id in view.get("selected_sample_ids", [])
            ]
            view_formula, target_symbols = build_view_formula(selected_rows)
            resolution_started = time.perf_counter()
            resolved_outcomes, resolution_records = resolved_view_branch_outcomes(
                macro_row,
                view,
                view_formula,
                target_symbols,
                initial_states,
                initial_state_sources,
                source_helper_semantics_enabled=h4_enabled,
            )
            if a1_enabled:
                hard_plan = materialization_plan(
                    macro_row,
                    view,
                    resolved_outcomes=resolved_outcomes,
                    resolution_records=resolution_records,
                )
                if not hard_plan["is_complete"]:
                    counts["views_requiring_a1_after_hard_closure"] += 1
                    counts["samples_requiring_a1_after_hard_closure"] += view.get(
                        "selected_sample_count", len(view.get("selected_sample_ids", []))
                    )
                    resolution_records.extend(
                        resolve_a1_external_default_closure(
                            macro_row,
                            resolved_outcomes,
                            view_formula,
                            target_symbols,
                            initial_states,
                            initial_state_sources,
                            allow_source_helpers=h4_enabled,
                        )
                    )
            resolution_elapsed = time.perf_counter() - resolution_started
            if resolution_elapsed > 1.0:
                print(
                    f"MATERIALIZE_SLOW view={view_number} elapsed={resolution_elapsed:.3f}s view_id={view['view_id']} source_unit={source_unit_id} target_symbols={len(target_symbols)}",
                    file=sys.stderr, flush=True,
                )
        evidence_path = project_paths.get(source_unit_id)
        if evidence_path is None:
            locator = source_unit.get("source_locator", {})
            if isinstance(locator.get("path"), str):
                evidence_path = locator["path"]
            elif isinstance(locator.get("sample_id"), str):
                evidence_path = f"canonical_sample:{locator['sample_id']}"
        for resolution_row in resolution_records:
            for helper_row in resolution_row.get("source_helper_semantics", []):
                helper_row.update({
                    "repository_scope": view["repository_scope"],
                    "source_unit_id": source_unit_id,
                    "evidence_path": evidence_path,
                })

        emitted_text, plan = materialize_view_text(
            normalized_source,
            macro_row,
            view,
            resolved_outcomes=resolved_outcomes,
            resolution_records=resolution_records,
        )
        selected_sample_count = view.get("selected_sample_count", len(view.get("selected_sample_ids", [])))
        a1_records = [
            row for row in plan["resolved_gate_outcomes"]
            if row.get("resolution") == "external_default_undefined"
        ]
        default_undefined_symbols = sorted({
            symbol
            for row in a1_records
            for symbol in row.get("assumed_undefined_symbols", [])
            if isinstance(symbol, str)
        })
        if a1_enabled and a1_records:
            counts["views_with_a1_assumptions"] += 1
            counts["samples_with_a1_assumptions"] += selected_sample_count
            counts["a1_gate_outcomes"] += len(a1_records)
            counts["a1_symbol_assumption_occurrences"] += sum(
                len(row.get("assumed_undefined_symbols", [])) for row in a1_records
            )
            a1_unique_symbols.update(default_undefined_symbols)
        counts["views_considered"] += 1
        counts["selected_samples_considered"] += selected_sample_count
        counts["materialized_gate_assignments"] += len(plan["materialized_gate_ids"])
        counts["unresolved_active_gate_occurrences"] += len(plan["unresolved_active_gate_ids"])
        counts["blanked_line_occurrences"] += len(plan["blank_line_numbers"])
        counts["resolved_gate_outcomes"] += len(plan["resolved_gate_outcomes"])
        counts["no_branch_outcomes"] += sum(
            row.get("outcome") == "no_branch" for row in plan["resolved_gate_outcomes"]
        )
        for row in plan["resolved_gate_outcomes"]:
            resolution_counts[row["resolution"]] += 1
        source_mode_counts[source_unit["source_mode"]] += 1
        language_counts[language_evidence.language or "unresolved"] += 1

        base_manifest = {
            "schema_version": schema_version,
            "view_id": view["view_id"],
            "source_unit_id": source_unit_id,
            "repository_scope": view["repository_scope"],
            "source_mode": source_unit["source_mode"],
            "selected_sample_ids": view.get("selected_sample_ids", []),
            "selected_sample_count": selected_sample_count,
            "materialized_gate_ids": plan["materialized_gate_ids"],
            "resolved_gate_outcomes": plan["resolved_gate_outcomes"],
            "unresolved_active_gate_ids": plan["unresolved_active_gate_ids"],
            "hard_macro_states": hard_macro_state_records,
            "frontend_builtin_profile": {
                "sha256": builtin_profile_sha256,
                "language": language_evidence.language,
                "project_file_path": language_evidence.project_file_path,
                "language_resolution_reason": language_evidence.reason,
                "initial_macro_symbols": sorted(builtin_states),
            },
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
        if h4_enabled:
            base_manifest["source_helper_semantics_policy"] = H4_POLICY
        if a1_enabled:
            base_manifest.update({
                "external_default_off_policy": A1_POLICY,
                "materialization_confidence": (
                    "canonical_assumption" if a1_records else "hard_only"
                ),
                "default_undefined_symbols": default_undefined_symbols,
                "remaining_external_unknown_symbols_stage": (
                    "selector_input_before_h1_h2_h3_a1"
                ),
            })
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
        if a1_enabled and a1_records:
            counts["emitted_views_with_a1_assumptions"] += 1
            counts["emitted_samples_with_a1_assumptions"] += selected_sample_count
        manifest_writer.write({
            **base_manifest,
            "materialization_status": "emitted_complete_branch_materialization",
            "emitted_file": relative_path.as_posix(),
            "emitted_sha256": emitted_sha256,
        })

        # SymPy SAT solves create cyclic graphs that can survive the young-generation
        # collection performed inside is_sat(). Periodic full collection at a view
        # boundary prevents old-generation accumulation in long materialization runs.
        # This is memory hygiene only; no solver state or artifact content depends on it.
        if view_number % 100 == 0:
            gc.collect()

    manifest_artifact = manifest_writer.close()
    if a1_enabled:
        counts["a1_unique_assumed_symbols"] = len(a1_unique_symbols)

    summary = {
        "schema_version": schema_version,
        "materializer": {"name": MATERIALIZER_NAME, "version": materializer_version},
        "dataset": "primevul",
        "scope": {
            "label_blind": True,
            "selection_input": "macro_view_selector_sat/v1",
            "partial_run": only_view_ids is not None,
            "requested_view_ids": sorted(only_view_ids) if only_view_ids is not None else None,
            "resolution_policy": (
                (
                    "H0 target SAT requirements -> H1 source-local closure -> H2 SAT entailment -> H3 language-safe frozen builtins -> H4 exact source-backed macro/helper expansion, iterated with hard closure -> A1 canonical external-default-off for pure external_unknown states"
                    if h4_enabled else
                    "H0 target SAT requirements -> H1 source-local closure -> H2 SAT entailment -> H3 language-safe frozen builtins, iterated to fixpoint -> A1 canonical external-default-off for pure external_unknown states"
                )
                if a1_enabled else
                (
                    "H0 target SAT requirements -> H1 source-local closure -> H2 SAT entailment -> H3 language-safe frozen builtins -> H4 exact source-backed macro/helper expansion, iterated with hard closure"
                    if h4_enabled else
                    "H0 target SAT requirements -> H1 source-local closure -> H2 SAT entailment -> H3 language-safe frozen builtins, iterated to fixpoint"
                )
            ),
            "unresolved_gate_policy": (
                "defer_view after A1 if active gates remain unresolved; conditional-local states and unsupported helper expressions are never defaulted or guessed; never emit synthetic macro definitions"
                if a1_enabled else
                "defer_view; never guess branch and never emit synthetic macro definitions"
            ),
            "no_branch_representation": "outcome=no_branch with branch_index=null; negative branch indexes are invalid",
            "default_external_undefined_enabled": a1_enabled,
            "source_newline_normalization": "CRLF_and_CR_to_LF",
            "line_mapping": "identity",
            "parser_layout_finalized": False,
            "emitted_file_suffix": ".source",
        },
        "counts": {
            **dict(sorted(counts.items())),
            "source_mode_views": dict(sorted(source_mode_counts.items())),
            "resolution_gate_outcomes": dict(sorted(resolution_counts.items())),
            "frontend_language_views": dict(sorted(language_counts.items())),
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
            "sample_context_sha256": sha256_file(args.sample_context),
            "macro_index_sha256": sha256_file(args.macro_index),
            "presence_summary_sha256": sha256_file(args.presence_summary),
            "presence_conditions_sha256": sha256_file(args.presence_conditions),
            "frontend_builtin_profile_sha256": sha256_file(args.frontend_builtin_profile),
            "sat_views_sha256": sha256_file(args.sat_views),
            "sat_assignments_sha256": sha256_file(args.sat_assignments),
        },
        "artifacts": {
            "materialized_views.jsonl": manifest_artifact,
            "emitted_tree_sha256": tree_digest.hexdigest(),
        },
    }
    if h4_enabled:
        summary["scope"]["source_helper_semantics_policy"] = {
            **H4_POLICY,
            "evidence": "exact source-local macro lifecycle plus exact replacement text",
            "repository_or_tu_consensus_used": False,
            "helper_name_semantics_inferred": False,
            "a1_conditioned_definition_applicability_preserves_assumption_provenance": True,
        }
    if a1_enabled:
        summary["scope"]["external_default_off_policy"] = {
            **A1_POLICY,
            "applies_only_to": ("effective macro states that remain purely external_unknown after H0-H4" if h4_enabled else "effective macro states that remain purely external_unknown after H0-H3"),
            "undefined_numeric_semantics": "identifier evaluates to 0 in modeled #if expressions",
            "conditional_local_state_defaulted": False,
            "unsupported_helper_expressions_defaulted": False,
            "repository_or_tu_consensus_used": False,
            "assumption_provenance": "per-gate assumed_undefined_symbols plus per-view default_undefined_symbols",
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
        description="Materialize SAT-selected macro branch views with optional canonical external-default-off A1"
    )
    parser.add_argument("--source-units", type=Path, required=True)
    parser.add_argument("--source-context-manifest", type=Path, required=True)
    parser.add_argument("--sample-context", type=Path, required=True)
    parser.add_argument("--canonical-dir", type=Path, required=True)
    parser.add_argument("--file-root", type=Path, required=True)
    parser.add_argument("--macro-index", type=Path, required=True)
    parser.add_argument("--macro-extract-manifest", type=Path, required=True)
    parser.add_argument("--sat-views", type=Path, required=True)
    parser.add_argument("--sat-assignments", type=Path, required=True)
    parser.add_argument("--sat-summary", type=Path, required=True)
    parser.add_argument("--presence-conditions", type=Path, required=True)
    parser.add_argument("--presence-summary", type=Path, required=True)
    parser.add_argument("--frontend-builtin-profile", type=Path, required=True)
    parser.add_argument(
        "--external-default-undefined",
        action="store_true",
        help=(
            "enable A1 canonical external-default-off after H0-H3; only pure external_unknown "
            "effective states become undefined, while conditional-local and unsupported helper cases defer"
        ),
    )
    parser.add_argument(
        "--source-helper-semantics",
        action="store_true",
        help=(
            "enable H4 exact source-backed function-like macro expansion; helper applicability must be "
            "proved from the source-local macro lifecycle and never inferred from helper names"
        ),
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--view-id",
        action="append",
        default=[],
        help="materialize only this SAT view ID; repeatable and intended for deterministic subset validation",
    )
    parser.add_argument(
        "--view-id-file",
        type=Path,
        help="materialize only SAT view IDs listed one per line; intended for deterministic residual overlays",
    )
    return parser.parse_args()


def main() -> None:
    summary = build(parse_args())
    print(json.dumps({**summary["counts"], "status": "PASS"}, sort_keys=True))


if __name__ == "__main__":
    main()
