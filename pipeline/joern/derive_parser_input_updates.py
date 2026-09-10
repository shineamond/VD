from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import compact_json_bytes, iter_jsonl, pretty_json_bytes, sha256_file
    from pipeline.joern.prepare_parser_inputs import safe_emitted_path
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import compact_json_bytes, iter_jsonl, pretty_json_bytes, sha256_file
    from pipeline.joern.prepare_parser_inputs import safe_emitted_path

DERIVER = {"name": "parser_input_update_deriver", "version": 1}
BASE_ARTIFACT = {"name": "parser_input_preparer", "version": 8}
COMPATIBILITY_ARTIFACT = {"name": "parser_compatibility_discovery", "version": 4}
APPLICATION_POLICY = {"name": "discovered_parser_compatibility_application", "version": 1}


COMMENT_LITERAL_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/|R\"([^ ()\\\t\r\n]{0,16})\(.*?\)\1\""
    r"|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.DOTALL,
)
IDENTIFIER_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
LIFECYCLE_TOKEN_RE = re.compile(
    r"^[ \t]*#[ \t]*(?:define|undef)[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b",
    re.MULTILINE,
)


def strip_comments_and_literals(source: bytes) -> str:
    text = source.decode("utf-8", errors="ignore")
    return COMMENT_LITERAL_RE.sub(" ", text)


def load_view_ids(path: Path | None) -> set[str] | None:
    if path is None:
        return None
    return {
        line.strip()
        for line in path.read_text().splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }


def load_compatibility(path: Path, dataset: str) -> tuple[list[dict[str, str]], dict[str, str]]:
    summary_path = path / "summary.json"
    definitions_path = path / "definitions.json"
    complete_path = path / "_COMPLETE.json"
    if not all(item.is_file() for item in (summary_path, definitions_path, complete_path)):
        raise ValueError(f"parser compatibility artifact is incomplete: {path}")
    summary = json.loads(summary_path.read_text())
    if summary.get("artifact") != COMPATIBILITY_ARTIFACT or summary.get("schema_version") != 1:
        raise ValueError("requires parser_compatibility_discovery/v4")
    if summary.get("dataset") != dataset:
        raise ValueError("parser compatibility dataset mismatch")
    document = json.loads(definitions_path.read_text())
    if document.get("artifact") != COMPATIBILITY_ARTIFACT or document.get("schema_version") != 1:
        raise ValueError("invalid parser compatibility definitions artifact")

    definitions: list[dict[str, str]] = []
    seen: set[str] = set()
    for entry in document.get("definitions", []):
        token = entry.get("token") if isinstance(entry, dict) else None
        define = entry.get("define") if isinstance(entry, dict) else None
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token):
            raise ValueError(f"invalid compatibility token: {token!r}")
        if token in seen or not isinstance(define, str) or not define:
            raise ValueError(f"invalid compatibility definition for {token!r}")
        seen.add(token)
        definitions.append({"token": token, "define": define})
    return definitions, {
        "summary_sha256": sha256_file(summary_path),
        "definitions_sha256": sha256_file(definitions_path),
        "complete_sha256": sha256_file(complete_path),
    }


def define_constraints(source: bytes, definitions: list[dict[str, str]]) -> tuple[list[str], list[str]]:
    raw = source.decode("utf-8", errors="ignore")
    stripped = COMMENT_LITERAL_RE.sub(" ", raw)
    identifiers = set(IDENTIFIER_RE.findall(stripped))
    lifecycle_tokens = set(LIFECYCLE_TOKEN_RE.findall(raw))

    required: list[str] = []
    blocked: list[str] = []
    for entry in definitions:
        token, define = entry["token"], entry["define"]
        if token in lifecycle_tokens:
            blocked.append(define)
        elif token in identifiers:
            required.append(define)
    return required, blocked


def updated_row(row: dict[str, Any], required: list[str], blocked: list[str]) -> dict[str, Any]:
    result = copy.deepcopy(row)
    for attempt in result.get("parse_attempts", []):
        if required:
            attempt["frontend_defines"] = list(required)
        else:
            attempt.pop("frontend_defines", None)
        if blocked:
            attempt["blocked_frontend_defines"] = list(blocked)
        else:
            attempt.pop("blocked_frontend_defines", None)
    return result


def build_updates(
    base_parser_inputs: Path,
    materialized_dir: Path,
    compatibility_dir: Path,
    output_dir: Path,
    *,
    selected_view_ids: set[str] | None = None,
) -> None:
    base_summary_path = base_parser_inputs / "summary.json"
    base_views_path = base_parser_inputs / "parser_input_views.jsonl"
    base_summary = json.loads(base_summary_path.read_text())
    if base_summary.get("artifact") != BASE_ARTIFACT:
        raise ValueError("requires parser_input_preparer/v8 base artifact")
    dataset = base_summary.get("dataset")
    definitions, provenance = load_compatibility(compatibility_dir, dataset)

    rows: list[dict[str, Any]] = []
    seen_selected: set[str] = set()
    for row in iter_jsonl(base_views_path):
        view_id = row["view_id"]
        if selected_view_ids is not None and view_id not in selected_view_ids:
            continue
        seen_selected.add(view_id)
        if row.get("terminal_status") != "parser_ready":
            continue
        emitted = row.get("emitted_source", {})
        relative_path = emitted.get("path")
        if not isinstance(relative_path, str):
            raise ValueError(f"parser-ready row lacks emitted source path: {view_id}")
        source_path = safe_emitted_path(materialized_dir, relative_path)
        source = source_path.read_bytes()
        if hashlib.sha256(source).hexdigest() != emitted.get("sha256"):
            raise ValueError(f"emitted source SHA mismatch for {view_id}")
        required, blocked = define_constraints(source, definitions)
        if not required and not blocked:
            continue
        candidate = updated_row(row, required, blocked)
        if candidate != row:
            rows.append(candidate)

    if selected_view_ids is not None:
        missing = sorted(selected_view_ids - seen_selected)
        if missing:
            raise ValueError(f"selected view IDs missing from base parser inputs: {missing}")
    if output_dir.exists():
        raise FileExistsError(output_dir)
    staging = output_dir.with_name(output_dir.name + ".tmp")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)

    digest = hashlib.sha256()
    with (staging / "parser_input_updates.jsonl").open("wb") as handle:
        for row in sorted(rows, key=lambda item: item["view_id"]):
            payload = compact_json_bytes(row)
            handle.write(payload)
            digest.update(payload)
        handle.flush()
        os.fsync(handle.fileno())

    summary = {
        "schema_version": 1,
        "artifact": DERIVER,
        "dataset": dataset,
        "policy": APPLICATION_POLICY,
        "scope": {
            "update_semantics": "sparse_complete_effective_parser_input_row_replacement",
            "missing_view_means_unchanged_from_parent": True,
            "missing_field_in_present_row_never_means_inherit": True,
            "source_bytes_changed": False,
            "selected_view_scope": sorted(selected_view_ids) if selected_view_ids is not None else None,
        },
        "inputs": {
            "parent_parser_input_summary_sha256": sha256_file(base_summary_path),
            "parent_parser_input_views_sha256": sha256_file(base_views_path),
            "parser_compatibility_summary_sha256": provenance["summary_sha256"],
            "parser_compatibility_definitions_sha256": provenance["definitions_sha256"],
            "parser_compatibility_complete_sha256": provenance["complete_sha256"],
        },
        "counts": {"updated_views": len(rows)},
        "artifacts": {
            "parser_input_updates.jsonl": {
                "rows": len(rows),
                "sha256": digest.hexdigest(),
            }
        },
    }
    summary_bytes = pretty_json_bytes(summary)
    (staging / "summary.json").write_bytes(summary_bytes)
    complete = {
        "schema_version": 1,
        "artifact": DERIVER,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "parser_input_updates_sha256": digest.hexdigest(),
    }
    (staging / "_COMPLETE.json").write_bytes(pretty_json_bytes(complete))
    os.replace(staging, output_dir)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Derive sparse complete parser-input updates from remediation evidence."
    )
    parser.add_argument("--base-parser-inputs", type=Path, required=True)
    parser.add_argument("--materialized-dir", type=Path, required=True)
    parser.add_argument("--parser-compatibility", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--view-id-file", type=Path)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    build_updates(
        args.base_parser_inputs.resolve(),
        args.materialized_dir.resolve(),
        args.parser_compatibility.resolve(),
        args.output_dir.resolve(),
        selected_view_ids=load_view_ids(args.view_id_file.resolve() if args.view_id_file else None),
    )


if __name__ == "__main__":
    main()
