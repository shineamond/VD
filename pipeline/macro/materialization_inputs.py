from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

try:
    from pipeline.macro.artifact_io import iter_jsonl, sha256_bytes
except ModuleNotFoundError:  # direct script execution from pipeline/macro
    from artifact_io import iter_jsonl, sha256_bytes

SPLITS = ("train", "valid", "test")
CLASSIFICATION_FILES = {split: f"primevul_{split}.jsonl" for split in SPLITS}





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


