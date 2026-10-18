from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from pipeline.artifact_io import (
    atomic_write_bytes,
    pretty_json_bytes,
    sha256_file,
)
from pipeline.json_array_stream import iter_json_object_array
from scripts.build_release_manifest import json_type

RELEASE = "2024-04-fix-01"
DATA_FILE = "c_cpp/megavul.json"
NESTED_FILE = "c_cpp/cve_with_graph_abstract_commit.json"
REQUIRED_FILES = {DATA_FILE, NESTED_FILE}
SOURCE_KEYS = ("cve_id", "repo_name", "commit_hash", "file_path", "func_name")
HEX_COMMIT = re.compile(r"[a-fA-F0-9]{40}\Z")
CHECKSUM = re.compile(r"[a-f0-9]{64}\Z")
ISSUE_EXAMPLES_LIMIT = 8
MAX_SAMPLE_ROWS = 1_000_000


def field_summary(
    present: Counter[str],
    nulls: Counter[str],
    types: dict[str, set[str]],
) -> dict[str, dict[str, Any]]:
    return {
        name: {
            "present_rows": present[name],
            "null_rows": nulls[name],
            "types": sorted(types[name]),
        }
        for name in sorted(present)
    }


def scan_file(path: Path, visit: Any) -> tuple[int, dict[str, Any]]:
    present: Counter[str] = Counter()
    nulls: Counter[str] = Counter()
    types: dict[str, set[str]] = {}
    count = 0
    for row in iter_json_object_array(path):
        count += 1
        if count > MAX_SAMPLE_ROWS:
            raise ValueError(f"{path.name}: exceeds safety record limit")
        for name, value in row.items():
            present[name] += 1
            if value is None:
                nulls[name] += 1
            types.setdefault(name, set()).add(json_type(value))
        visit(count, row)
    if count == 0:
        raise ValueError(f"{path.name}: empty JSON array is not a release")
    return count, field_summary(present, nulls, types)


def nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def language_from_extension(value: Any) -> str:
    if not nonempty_string(value):
        return "missing_path"
    suffix = Path(value).suffix
    if suffix == ".c":
        return "c_from_extension"
    if suffix in {".cpp", ".cc", ".cxx", ".c++", ".C"}:
        return "cpp_from_extension"
    # Headers do not unambiguously identify the language.
    return "ambiguous_or_unknown_extension"


def scan_flattened(path: Path) -> tuple[dict[str, Any], set[str]]:
    labels: Counter[str] = Counter()
    languages: Counter[str] = Counter()
    language_labels: Counter[str] = Counter()
    issues: Counter[str] = Counter()
    examples: dict[str, list[int]] = {}
    identities: set[tuple[Any, ...]] = set()
    cves: set[str] = set()
    candidate_pairs = 0

    def note(name: str, ordinal: int) -> None:
        issues[name] += 1
        samples = examples.setdefault(name, [])
        if len(samples) < ISSUE_EXAMPLES_LIMIT:
            samples.append(ordinal)

    def visit(ordinal: int, row: dict[str, Any]) -> None:
        nonlocal candidate_pairs
        label = row.get("is_vul")
        if type(label) is not bool:
            note("invalid_is_vul", ordinal)
            labels["invalid_or_missing"] += 1
        else:
            labels["vulnerable" if label else "non_vulnerable"] += 1

        language = language_from_extension(row.get("file_path"))
        languages[language] += 1
        label_name = (
            "vulnerable"
            if label is True
            else "non_vulnerable" if label is False else "invalid_or_missing"
        )
        language_labels[f"{language}/{label_name}"] += 1
        for name in SOURCE_KEYS:
            if not nonempty_string(row.get(name)):
                note(f"missing_or_invalid_{name}", ordinal)

        commit = row.get("commit_hash")
        parent = row.get("parent_commit_hash")
        if not isinstance(commit, str) or not HEX_COMMIT.fullmatch(commit):
            note("invalid_commit_hash", ordinal)
        if not isinstance(parent, str) or not HEX_COMMIT.fullmatch(parent):
            note("invalid_parent_commit_hash", ordinal)

        if nonempty_string(row.get("cve_id")):
            cves.add(row["cve_id"])
        identity = tuple(row.get(field) for field in SOURCE_KEYS) + (label,)
        try:
            if identity in identities:
                note("repeated_source_identity", ordinal)
            identities.add(identity)
        except TypeError:
            note("unhashable_source_identity", ordinal)

        before = row.get("func_before")
        after = row.get("func")
        if not nonempty_string(after):
            note("missing_or_empty_after_source", ordinal)
        if label is True:
            if not nonempty_string(before):
                note("missing_or_empty_before_source", ordinal)
            if not nonempty_string(row.get("diff_func")):
                note("missing_or_empty_fixing_diff", ordinal)
            if nonempty_string(before) and nonempty_string(after):
                if before == after:
                    note("unchanged_pair_source", ordinal)
                elif nonempty_string(row.get("diff_func")):
                    # Candidate only; no fixing-lineage/graph/clone verification.
                    candidate_pairs += 1

    count, fields = scan_file(path, visit)
    return {
        "rows": count,
        "fields": fields,
        "label_counts": dict(sorted(labels.items())),
        "language_from_extension_counts": dict(sorted(languages.items())),
        "language_label_from_extension_counts": dict(sorted(language_labels.items())),
        "candidate_before_after_records_unverified": candidate_pairs,
        "identity_issue_counts": dict(sorted(issues.items())),
        "issue_sample_ordinals": dict(sorted(examples.items())),
    }, cves


def scan_nested(path: Path) -> tuple[dict[str, Any], set[str]]:
    counts: Counter[str] = Counter()
    issues: Counter[str] = Counter()
    examples: dict[str, list[int]] = {}
    languages: Counter[str] = Counter()
    cves: set[str] = set()

    def note(name: str, ordinal: int) -> None:
        issues[name] += 1
        samples = examples.setdefault(name, [])
        if len(samples) < ISSUE_EXAMPLES_LIMIT:
            samples.append(ordinal)

    def visit(ordinal: int, row: dict[str, Any]) -> None:
        cve = row.get("cve_id")
        if nonempty_string(cve):
            cves.add(cve)
        else:
            note("missing_cve_id", ordinal)
        commits = row.get("commits")
        if not isinstance(commits, list):
            note("missing_or_invalid_commits", ordinal)
            return
        counts["commits"] += len(commits)
        for commit in commits:
            if not isinstance(commit, dict):
                note("invalid_commit_shape", ordinal)
                continue
            if not nonempty_string(commit.get("repo_name")):
                note("missing_repo_name", ordinal)
            sha = commit.get("commit_hash")
            if not isinstance(sha, str) or not HEX_COMMIT.fullmatch(sha):
                note("invalid_commit_hash", ordinal)
            parent = commit.get("parent_commit_hash")
            if not isinstance(parent, str) or not HEX_COMMIT.fullmatch(parent):
                note("invalid_parent_commit_hash", ordinal)
            paths = commit.get("raw_file_paths")
            if not isinstance(paths, list):
                note("missing_or_invalid_raw_file_paths", ordinal)
            files = commit.get("files")
            if not isinstance(files, list):
                note("missing_or_invalid_files", ordinal)
                continue
            counts["files"] += len(files)
            for source_file in files:
                if not isinstance(source_file, dict):
                    note("invalid_file_shape", ordinal)
                    continue
                lang = source_file.get("language")
                if lang not in ("c", "cpp"):
                    note("unknown_file_language", ordinal)
                    languages[str(lang)] += 1
                else:
                    languages[lang] += 1
                if not nonempty_string(source_file.get("file_path")):
                    note("missing_file_path", ordinal)
                for field in ("vulnerable_functions", "non_vulnerable_functions"):
                    functions = source_file.get(field)
                    if not isinstance(functions, list):
                        note("invalid_" + field, ordinal)
                        continue
                    counts[field] += len(functions)
                    if any(not isinstance(item, dict) for item in functions):
                        note("invalid_" + field + "_item", ordinal)

    count, fields = scan_file(path, visit)
    return {
        "rows": count,
        "fields": fields,
        "nested_counts": dict(sorted(counts.items())),
        "nested_file_language_counts": dict(sorted(languages.items())),
        "provenance_issue_counts": dict(sorted(issues.items())),
        "issue_cve_ordinals": dict(sorted(examples.items())),
    }, cves


def validate_descriptor(descriptor: dict[str, Any]) -> None:
    if descriptor.get("dataset") != "megavul":
        raise ValueError("expected MegaVul descriptor")
    if descriptor.get("release") != RELEASE:
        raise ValueError("unexpected release tag")
    files = descriptor.get("files")
    if not isinstance(files, dict) or set(files) != REQUIRED_FILES:
        raise ValueError("descriptor must pin exactly two C/C++ raw JSON files")
    for name, entry in files.items():
        if not isinstance(entry, dict):
            raise TypeError(f"{name}: invalid descriptor entry")
        if not isinstance(entry.get("size_bytes"), int) or entry["size_bytes"] <= 0:
            raise ValueError(f"{name}: invalid byte size")
        if not isinstance(entry.get("sha256"), str) or not CHECKSUM.fullmatch(
            entry["sha256"]
        ):
            raise ValueError(f"{name}: invalid SHA-256")
    expected_rows = descriptor.get("expected_function_rows")
    if not isinstance(expected_rows, int) or not 0 < expected_rows <= MAX_SAMPLE_ROWS:
        raise ValueError("expected_function_rows must be a positive bounded integer")


def build_manifest(descriptor: dict[str, Any], raw_dir: Path) -> dict[str, Any]:
    validate_descriptor(descriptor)
    file_entries: dict[str, Any] = {}
    snapshots = {}
    for name, pin in sorted(descriptor["files"].items()):
        path = raw_dir / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"missing or non-regular input file: {name}")
        stat = path.stat()
        if stat.st_size != pin["size_bytes"]:
            raise ValueError(f"byte size does not match pinned input: {name}")
        digest = sha256_file(path)
        if digest != pin["sha256"]:
            raise ValueError(f"SHA-256 does not match pinned input: {name}")
        snapshots[name] = (
            stat.st_dev,
            stat.st_ino,
            stat.st_size,
            stat.st_mtime_ns,
            stat.st_ctime_ns,
        )
        file_entries[name] = {
            "size_bytes": stat.st_size,
            "sha256": digest,
            "role": pin["role"],
        }

    function_summary, function_cves = scan_flattened(raw_dir / DATA_FILE)
    if function_summary["rows"] != descriptor["expected_function_rows"]:
        raise ValueError("unexpected flattened function row count")
    nested_summary, nested_cves = scan_nested(raw_dir / NESTED_FILE)
    file_entries[DATA_FILE].update(function_summary)
    file_entries[NESTED_FILE].update(nested_summary)

    for name, signature in snapshots.items():
        stat = (raw_dir / name).stat()
        actual = (
            stat.st_dev,
            stat.st_ino,
            stat.st_size,
            stat.st_mtime_ns,
            stat.st_ctime_ns,
        )
        if actual != signature:
            raise ValueError("raw source changed during preflight: " + name)

    return {
        "schema_version": 2,
        "manifest_type": "raw_release",
        "dataset": "megavul",
        "release": RELEASE,
        "source_repository": descriptor["source_repository"],
        "source_release_url": descriptor["source_release_url"],
        "onedrive_share_url": descriptor["onedrive_share_url"],
        "release_evidence": descriptor["release_evidence"],
        "source_descriptor_sha256": descriptor["_descriptor_sha256"],
        "generator": {
            "path": "pipeline/adapter/megavul_release.py",
            "behavior_version": 1,
        },
        "language_subset": "C/C++",
        "function_rows_total": function_summary["rows"],
        "files": file_entries,
        "cross_file_cve_coverage": {
            "distinct_flattened_cves": len(function_cves),
            "distinct_nested_cves": len(nested_cves),
            "only_flattened": len(function_cves - nested_cves),
            "only_nested": len(nested_cves - function_cves),
        },
        "eligibility": {
            "status": "audit_only_not_decontaminated",
            "training_authorized": False,
            "pairs_verified": False,
            "graph_hard_validated": False,
            "unresolved_function_issues": sum(
                function_summary["identity_issue_counts"].values()
            ),
            "unresolved_nested_issues": sum(
                nested_summary["provenance_issue_counts"].values()
            ),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--descriptor", required=True, type=Path)
    parser.add_argument("--raw-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not args.check and (args.output.exists() or args.output.is_symlink()):
        raise SystemExit("refusing to overwrite an existing release manifest")
    temporary = args.output.with_name(args.output.name + ".tmp")
    if not args.check and temporary.exists():
        raise SystemExit("refusing to overwrite an existing manifest temporary file")

    descriptor = json.loads(args.descriptor.read_text(encoding="utf-8"))
    descriptor["_descriptor_sha256"] = sha256_file(args.descriptor)
    manifest = build_manifest(descriptor, args.raw_dir)
    payload = pretty_json_bytes(manifest)
    if args.check:
        if not args.output.is_file() or args.output.read_bytes() != payload:
            raise SystemExit("MegaVul release manifest missing or stale")
        print("MegaVul release manifest: PASS (no files modified)")
        return
    if args.output.exists() or args.output.is_symlink():
        raise SystemExit("refusing to overwrite an existing release manifest")
    atomic_write_bytes(args.output, payload)
    print(f"Wrote MegaVul raw release manifest: {args.output}")


if __name__ == "__main__":
    main()
