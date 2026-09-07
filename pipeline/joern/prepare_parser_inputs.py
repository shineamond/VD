from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

try:
    from pipeline.macro.artifact_io import iter_jsonl, sha256_file
except ModuleNotFoundError:  # direct script execution from pipeline/joern
    from sys import path as sys_path
    sys_path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.macro.artifact_io import iter_jsonl, sha256_file

PREPARER_NAME = "parser_input_preparer"
PREPARER_VERSION = 7
SCHEMA_VERSION = 2
FRONTEND_POLICY = {"name": "evidence_ordered_frontend_candidates", "version": 7}
COMPATIBILITY_ARTIFACT = {"name": "parser_compatibility_discovery", "version": 2}
COMPATIBILITY_APPLICATION_POLICY = {"name": "discovered_parser_compatibility_application", "version": 1}
MATERIALIZER = {"name": "macro_view_sat_materializer", "version": 4}
EMITTED_STATUS = "emitted_complete_branch_materialization"
DEFERRED_STATUS = "deferred_unresolved_active_gates"

def compact_json_bytes(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def pretty_json_bytes(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def safe_emitted_path(materialized_dir: Path, relative_path: str) -> Path:
    candidate = (materialized_dir / relative_path).resolve()
    root = materialized_dir.resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"emitted_file escapes materialized artifact: {relative_path!r}") from exc
    return candidate


def strip_comments_and_literals(source: bytes) -> str:
    text = source.decode("utf-8", errors="ignore")
    pattern = re.compile(
        r"//[^\n]*"
        r"|/\*.*?\*/"
        r"|R\"([^ ()\\\t\r\n]{0,16})\(.*?\)\1\""
        r"|\"(?:\\.|[^\"\\])*\""
        r"|'(?:\\.|[^'\\])*'",
        re.DOTALL,
    )
    return pattern.sub(" ", text)


def load_parser_compatibility_artifact(
    path: Path | None, dataset: str
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    if path is None:
        return {"definitions": []}, None
    summary_path = path / "summary.json"
    definitions_path = path / "definitions.json"
    complete_path = path / "_COMPLETE.json"
    if not summary_path.is_file() or not definitions_path.is_file() or not complete_path.is_file():
        raise ValueError(f"parser compatibility artifact is incomplete: {path}")
    summary = json.loads(summary_path.read_text())
    if summary.get("artifact") != COMPATIBILITY_ARTIFACT or summary.get("schema_version") != 1:
        raise ValueError("requires parser_compatibility_discovery/v2")
    if summary.get("dataset") != dataset:
        raise ValueError(
            f"parser compatibility dataset mismatch: {summary.get('dataset')!r} != {dataset!r}"
        )
    document = json.loads(definitions_path.read_text())
    if document.get("artifact") != COMPATIBILITY_ARTIFACT or document.get("schema_version") != 1:
        raise ValueError("invalid parser compatibility definitions artifact")
    definitions = document.get("definitions")
    if not isinstance(definitions, list):
        raise ValueError("parser compatibility artifact lacks definitions list")
    seen: set[str] = set()
    normalized: list[dict[str, str]] = []
    for entry in definitions:
        token = entry.get("token") if isinstance(entry, dict) else None
        define = entry.get("define") if isinstance(entry, dict) else None
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token):
            raise ValueError(f"invalid discovered parser compatibility token: {token!r}")
        if token in seen or not isinstance(define, str) or not define:
            raise ValueError(f"invalid discovered parser compatibility definition for {token!r}")
        seen.add(token)
        normalized.append({"token": token, "define": define})
    provenance = {
        "artifact": COMPATIBILITY_ARTIFACT,
        "summary_sha256": sha256_file(summary_path),
        "definitions_sha256": sha256_file(definitions_path),
        "complete_sha256": sha256_file(complete_path),
    }
    return {"definitions": normalized}, provenance


def parser_compatibility_define_constraints(
    source: bytes, profile: dict[str, Any]
) -> tuple[list[str], list[str]]:
    stripped = strip_comments_and_literals(source)
    raw = source.decode("utf-8", errors="ignore")
    required: list[str] = []
    blocked: list[str] = []
    for entry in profile["definitions"]:
        token = entry["token"]
        define = entry["define"]
        lifecycle = rf"(?m)^[ \t]*#[ \t]*(?:define|undef)[ \t]+{re.escape(token)}\b"
        if re.search(lifecycle, raw):
            blocked.append(define)
            continue
        if re.search(rf"\b{re.escape(token)}\b", stripped):
            required.append(define)
    return required, blocked


def cpp_syntax_evidence(source: bytes) -> list[str]:
    text = strip_comments_and_literals(source)
    patterns = {
        "access_specifier": r"\b(?:public|private|protected)\s*:",
        "constexpr": r"\bconstexpr\b",
        "decltype": r"\bdecltype\s*\(",
        "named_cast": r"\b(?:const|dynamic|reinterpret|static)_cast\s*<",
        "noexcept": r"\bnoexcept\b",
        "nullptr": r"\bnullptr\b",
        "template": r"\btemplate\s*<",
        "using_namespace": r"\busing\s+namespace\b",
    }
    return sorted(
        name
        for name, pattern in patterns.items()
        if re.search(pattern, text)
    )


def resolve_frontend(
    frontend: dict[str, Any],
    source: bytes,
) -> dict[str, Any]:
    hard_language = frontend.get("language")
    project_file_path = frontend.get("project_file_path")
    if hard_language in {"c", "cpp"}:
        return {
            "language": hard_language,
            "resolution": "hard",
            "reason": frontend.get("language_resolution_reason"),
            "project_file_path": project_file_path,
        }

    cpp_evidence = cpp_syntax_evidence(source)
    if cpp_evidence:
        return {
            "language": "cpp",
            "resolution": "heuristic",
            "reason": "strong_cpp_syntax_evidence",
            "project_file_path": project_file_path,
        }

    return {
        "language": None,
        "resolution": "unresolved",
        "reason": "no_resolved_language_evidence",
        "project_file_path": project_file_path,
    }


def parse_attempts(
    view_id: str,
    language: str | None,
    resolution: str,
    frontend_defines: list[str] | None = None,
    blocked_frontend_defines: list[str] | None = None,
) -> list[dict[str, Any]]:
    if resolution == "hard" and language == "c":
        choices = [("c", ".c", "hard_frontend_language")]
    elif resolution == "hard" and language == "cpp":
        choices = [("cpp", ".cpp", "hard_frontend_language")]
    elif resolution == "heuristic" and language == "cpp":
        choices = [
            ("cpp", ".cpp", "heuristic_frontend_primary_candidate"),
            ("c", ".c", "non_hard_frontend_alternative_candidate"),
        ]
    elif resolution == "unresolved" and language is None:
        choices = [
            ("c", ".c", "unresolved_frontend_primary_candidate"),
            ("cpp", ".cpp", "unresolved_frontend_secondary_candidate"),
        ]
    else:
        raise ValueError(
            f"unsupported frontend resolution: language={language!r}, "
            f"resolution={resolution!r}"
        )

    defines = list(frontend_defines or [])
    blocked = list(blocked_frontend_defines or [])
    attempts = []
    for index, (attempt_language, suffix, basis) in enumerate(choices):
        attempt = {
            "attempt_index": index,
            "language": attempt_language,
            "scratch_filename": f"{view_id}{suffix}",
            "selection_basis": basis,
        }
        if defines:
            attempt["frontend_defines"] = defines
        if blocked:
            attempt["blocked_frontend_defines"] = blocked
        attempts.append(attempt)
    return attempts


def validate_materialized_summary(path: Path) -> dict[str, Any]:
    summary = json.loads(path.read_text())
    if summary.get("materializer") != MATERIALIZER or summary.get("schema_version") != 4:
        raise ValueError("requires macro_view_sat_materializer v4 / schema 4")
    scope = summary.get("scope", {})
    if scope.get("default_external_undefined_enabled") is not True:
        raise ValueError("requires canonical H4+A1 materialization with A1 enabled")
    helper = scope.get("source_helper_semantics_policy", {})
    if helper.get("name") != "exact_source_helper_semantics" or helper.get("version") != 1:
        raise ValueError("requires exact_source_helper_semantics/v1")
    if scope.get("parser_layout_finalized") is not False:
        raise ValueError("input materializer unexpectedly claims parser layout is finalized")
    return summary


def build_row(
    materialized_dir: Path,
    row: dict[str, Any],
    *,
    verify_bytes: bool,
    parser_compatibility: dict[str, Any] | None = None,
) -> dict[str, Any]:
    view_id = row.get("view_id")
    if not isinstance(view_id, str):
        raise ValueError("materialized row missing string view_id")
    status = row.get("materialization_status")
    base = {
        "schema_version": SCHEMA_VERSION,
        "view_id": view_id,
        "source_unit_id": row.get("source_unit_id"),
        "repository_scope": row.get("repository_scope"),
        "source_mode": row.get("source_mode"),
        "selected_sample_count": row.get("selected_sample_count"),
        "selected_sample_ids": row.get("selected_sample_ids", []),
        "materialization_status": status,
    }
    if status == DEFERRED_STATUS:
        return {
            **base,
            "terminal_status": "coverage_excluded_macro_deferred",
            "coverage_exclusion_reason": "residual_unresolved_active_macro_gates",
            "unresolved_active_gate_ids": row.get("unresolved_active_gate_ids", []),
            "parse_attempts": [],
        }
    if status != EMITTED_STATUS:
        raise ValueError(f"unexpected materialization status for {view_id}: {status!r}")
    emitted_file = row.get("emitted_file")
    emitted_sha = row.get("emitted_sha256")
    if not isinstance(emitted_file, str) or not isinstance(emitted_sha, str):
        raise ValueError(f"emitted view {view_id} lacks emitted_file/emitted_sha256")
    emitted_path = safe_emitted_path(materialized_dir, emitted_file)
    if verify_bytes:
        if not emitted_path.is_file():
            raise ValueError(f"emitted source missing for {view_id}: {emitted_file}")
        if sha256_file(emitted_path) != emitted_sha:
            raise ValueError(f"emitted source SHA mismatch for {view_id}")
    frontend = row.get("frontend_builtin_profile", {})
    source_bytes = emitted_path.read_bytes()
    frontend_resolution = resolve_frontend(frontend, source_bytes)
    frontend_defines, blocked_frontend_defines = parser_compatibility_define_constraints(
        source_bytes, parser_compatibility or {"definitions": []}
    )
    return {
        **base,
        "terminal_status": "parser_ready",
        "coverage_exclusion_reason": None,
        "emitted_source": {
            "path": emitted_file,
            "sha256": emitted_sha,
            "bytes_reused_exactly": True,
        },
        "frontend_resolution": frontend_resolution,
        "parse_attempts": parse_attempts(
            view_id,
            frontend_resolution["language"],
            frontend_resolution["resolution"],
            frontend_defines,
            blocked_frontend_defines,
        ),
    }


def prepared_rows(
    materialized_dir: Path,
    *,
    verify_bytes: bool,
    parser_compatibility: dict[str, Any] | None = None,
) -> Iterable[dict[str, Any]]:
    manifest = materialized_dir / "materialized_views.jsonl"
    seen: set[str] = set()
    rows = []
    for source in iter_jsonl(manifest):
        row = build_row(
            materialized_dir,
            source,
            verify_bytes=verify_bytes,
            parser_compatibility=parser_compatibility,
        )
        if row["view_id"] in seen:
            raise ValueError(f"duplicate materialized view_id: {row['view_id']}")
        seen.add(row["view_id"])
        rows.append(row)
    rows.sort(key=lambda r: (r["source_unit_id"], r["repository_scope"], r["view_id"]))
    return rows

def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    counts: Counter[str] = Counter()
    languages: Counter[str] = Counter()
    resolutions: Counter[str] = Counter()
    attempt_shapes: Counter[str] = Counter()
    for row in rows:
        counts["views"] += 1
        samples = int(row.get("selected_sample_count") or len(row.get("selected_sample_ids", [])))
        counts["selected_samples"] += samples
        if row["terminal_status"] == "parser_ready":
            counts["parser_ready_views"] += 1
            counts["parser_ready_selected_samples"] += samples
            frontend = row["frontend_resolution"]
            languages[frontend["language"] or "unresolved"] += 1
            resolutions[frontend["resolution"]] += 1
            attempts = row["parse_attempts"]
            attempt_shapes["->".join(attempt["language"] for attempt in attempts)] += 1
        else:
            counts["coverage_excluded_views"] += 1
            counts["coverage_excluded_selected_samples"] += samples
    return {
        "views": counts["views"],
        "selected_samples": counts["selected_samples"],
        "parser_ready_views": counts["parser_ready_views"],
        "parser_ready_selected_samples": counts["parser_ready_selected_samples"],
        "coverage_excluded_views": counts["coverage_excluded_views"],
        "coverage_excluded_selected_samples": counts["coverage_excluded_selected_samples"],
        "parser_ready_language_views": dict(sorted(languages.items())),
        "parser_ready_resolution_views": dict(sorted(resolutions.items())),
        "parser_ready_frontend_candidate_views": dict(sorted(attempt_shapes.items())),
    }


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> str:
    digest = hashlib.sha256()
    with path.open("wb") as handle:
        for row in rows:
            payload = compact_json_bytes(row)
            handle.write(payload)
            digest.update(payload)
        handle.flush()
        os.fsync(handle.fileno())
    return digest.hexdigest()

def build_artifact(
    materialized_dir: Path,
    output_dir: Path,
    parser_compatibility_dir: Path | None = None,
    *,
    verify_bytes: bool = True,
) -> None:
    summary_path = materialized_dir / "summary.json"
    manifest_path = materialized_dir / "materialized_views.jsonl"
    complete_path = materialized_dir / "_COMPLETE.json"
    materialized_summary = validate_materialized_summary(summary_path)
    dataset = materialized_summary.get("dataset")
    if not isinstance(dataset, str) or not dataset:
        raise ValueError("materialized summary lacks non-empty dataset identity")
    parser_compatibility, compatibility_provenance = load_parser_compatibility_artifact(
        parser_compatibility_dir, dataset
    )
    if not manifest_path.is_file() or not complete_path.is_file():
        raise ValueError("materialized artifact is incomplete")
    rows = list(
        prepared_rows(
            materialized_dir,
            verify_bytes=verify_bytes,
            parser_compatibility=parser_compatibility,
        )
    )
    counts = summarize(rows)
    expected = materialized_summary.get("counts", {})
    if counts["views"] != expected.get("views_considered"):
        raise ValueError("prepared view universe differs from materializer summary")
    if counts["parser_ready_views"] != expected.get("emitted_views"):
        raise ValueError("parser-ready view count differs from emitted view count")
    if counts["coverage_excluded_views"] != expected.get("deferred_views"):
        raise ValueError("coverage-excluded view count differs from deferred view count")

    staging = output_dir.with_name(output_dir.name + ".tmp")
    if output_dir.exists():
        raise FileExistsError(f"completed parser-input artifact already exists: {output_dir}")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    rows_sha = write_jsonl(staging / "parser_input_views.jsonl", rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": {"name": PREPARER_NAME, "version": PREPARER_VERSION},
        "dataset": dataset,
        "policy": FRONTEND_POLICY,
        "scope": {
            "materialized_source_bytes_copied": False,
            "materialized_source_bytes_reused_exactly": True,
            "frontend_candidate_semantics": {
                "hard_resolution_has_single_candidate": True,
                "heuristic_cpp_candidate_order": ["cpp", "c"],
                "unresolved_candidate_order": ["c", "cpp"],
                "non_hard_candidates_are_all_valid_execution_candidates": True,
                "candidate_order_is_preference_not_baseline_short_circuit_contract": True,
                "parse_success_alone_selects_operational_frontend": False,
                "source_bytes_changed_between_candidates": False,
            },
            "parser_success_promoted_to_source_or_macro_truth": False,
            "parser_compatibility": {
                "application_policy": COMPATIBILITY_APPLICATION_POLICY,
                "source": "discovered_artifact" if compatibility_provenance else "none",
                "artifact": compatibility_provenance["artifact"] if compatibility_provenance else None,
                "source_bytes_changed": False,
                "promoted_to_source_or_macro_truth": False,
            },
            "macro_deferred_views_are_explicit_coverage_exclusions": True,
        },
        "inputs": {
            "materialized_summary_sha256": sha256_file(summary_path),
            "materialized_views_sha256": sha256_file(manifest_path),
            "materialized_complete_sha256": sha256_file(complete_path),
            "materialized_emitted_tree_sha256": materialized_summary.get("artifacts", {}).get("emitted_tree_sha256"),
            "parser_compatibility_summary_sha256": (
                compatibility_provenance["summary_sha256"] if compatibility_provenance else None
            ),
            "parser_compatibility_definitions_sha256": (
                compatibility_provenance["definitions_sha256"] if compatibility_provenance else None
            ),
            "parser_compatibility_complete_sha256": (
                compatibility_provenance["complete_sha256"] if compatibility_provenance else None
            ),
        },
        "counts": counts,
        "count_invariants": {
            "all_materialized_views_terminal": counts["views"] == counts["parser_ready_views"] + counts["coverage_excluded_views"],
            "all_selected_samples_terminal": counts["selected_samples"] == counts["parser_ready_selected_samples"] + counts["coverage_excluded_selected_samples"],
            "parser_ready_views_equal_emitted_views": counts["parser_ready_views"] == expected.get("emitted_views"),
            "coverage_excluded_views_equal_deferred_views": counts["coverage_excluded_views"] == expected.get("deferred_views"),
        },
        "artifacts": {"parser_input_views.jsonl": {"rows": len(rows), "sha256": rows_sha}},
    }
    summary_bytes = pretty_json_bytes(summary)
    atomic_write(staging / "summary.json", summary_bytes)
    complete = {
        "schema_version": SCHEMA_VERSION,
        "artifact": {"name": PREPARER_NAME, "version": PREPARER_VERSION},
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "parser_input_views_sha256": rows_sha,
    }
    atomic_write(staging / "_COMPLETE.json", pretty_json_bytes(complete))
    os.replace(staging, output_dir)

def compare_artifacts(expected_dir: Path, actual_dir: Path) -> None:
    for name in ("parser_input_views.jsonl", "summary.json", "_COMPLETE.json"):
        expected = expected_dir / name
        actual = actual_dir / name
        if not expected.is_file():
            raise FileNotFoundError(f"expected parser-input artifact missing: {expected}")
        if expected.read_bytes() != actual.read_bytes():
            raise ValueError(f"parser-input deterministic check failed for {name}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Prepare deterministic parser-input manifest from canonical materialization")
    parser.add_argument("--materialized-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--parser-compatibility", type=Path)
    parser.add_argument("--check", action="store_true", help="rebuild in a temporary sibling and compare exact bytes")
    parser.add_argument("--verify-emitted-bytes", action="store_true", help="audit mode: re-hash every emitted source file before preparing the manifest")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    verify_bytes = args.verify_emitted_bytes
    if not args.check:
        build_artifact(
            args.materialized_dir,
            args.output_dir,
            args.parser_compatibility,
            verify_bytes=verify_bytes,
        )
        return
    if not args.output_dir.is_dir():
        raise FileNotFoundError(f"parser-input artifact does not exist for --check: {args.output_dir}")
    check_dir = args.output_dir.with_name(args.output_dir.name + ".check")
    if check_dir.exists():
        shutil.rmtree(check_dir)
    try:
        build_artifact(
            args.materialized_dir,
            check_dir,
            args.parser_compatibility,
            verify_bytes=verify_bytes,
        )
        compare_artifacts(args.output_dir, check_dir)
    finally:
        if check_dir.exists():
            shutil.rmtree(check_dir)


if __name__ == "__main__":
    main()
