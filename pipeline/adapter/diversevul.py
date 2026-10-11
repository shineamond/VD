#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from jsonschema import Draft202012Validator

try:
    from pipeline.adapter.common import file_record, normalize_cwe
    from pipeline.artifact_io import (
        atomic_write_bytes,
        compact_json_bytes,
        pretty_json_bytes,
        sha256_bytes,
        sha256_file,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.adapter.common import file_record, normalize_cwe
    from pipeline.artifact_io import (
        atomic_write_bytes,
        compact_json_bytes,
        pretty_json_bytes,
        sha256_bytes,
        sha256_file,
    )

ADAPTER_NAME = "diversevul"
ADAPTER_VERSION = 1
CANONICAL_ARTIFACT_NAME = "diversevul_canonical"
CANONICAL_ARTIFACT_VERSION = 1
ROOT = Path(__file__).resolve().parents[2]
CANONICAL_SCHEMA = ROOT / "schemas/canonical_sample_v2.schema.json"
DATASET_FILE = "diversevul_20230702.json"
METADATA_FILE = "diversevul_20230702_metadata.json"
EXPECTED_RAW_FILES = {DATASET_FILE, METADATA_FILE}
REQUIRED_RAW_FIELDS = {
    "func": str,
    "target": int,
    "cwe": list,
    "project": str,
    "commit_id": str,
    "hash": int,
    "size": int,
    "message": str,
}
HEX_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
LEADING_HEX_RE = re.compile(r"^([0-9a-fA-F]{6,40})")



def write_evidence_jsonl(
    path: Path, rows: Iterable[dict[str, Any]]
) -> tuple[int, str]:
    payloads = [compact_json_bytes(row) for row in rows]
    payload = b"".join(payloads)
    atomic_write_bytes(path, payload)
    return len(payloads), sha256_bytes(payload)


def iter_jsonl(
    path: Path, *, allow_blank_lines: bool = False
) -> Iterable[tuple[int, dict[str, Any]]]:
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                if allow_blank_lines:
                    continue
                raise ValueError(f"{path}:{line_number}: blank line is not allowed")
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"invalid JSON at {path}:{line_number}: {exc}"
                ) from exc
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number}: expected JSON object")
            yield line_number, value


def physical_jsonl_counts(path: Path) -> tuple[int, int]:
    physical = 0
    blank = 0
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            physical += 1
            if not line.strip():
                blank += 1
    return physical, blank


def validate_raw_sample(sample: dict[str, Any], *, line_number: int) -> None:
    if set(sample) != set(REQUIRED_RAW_FIELDS):
        raise ValueError(
            f"{DATASET_FILE}:{line_number}: raw field set mismatch: "
            f"{sorted(sample)}"
        )
    for field, expected_type in REQUIRED_RAW_FIELDS.items():
        value = sample[field]
        if expected_type is int and isinstance(value, bool):
            raise ValueError(
                f"{DATASET_FILE}:{line_number}: {field!r} must be int, not bool"
            )
        if not isinstance(value, expected_type):
            raise ValueError(
                f"{DATASET_FILE}:{line_number}: {field!r} has type "
                f"{type(value).__name__}, expected {expected_type.__name__}"
            )
    if sample["target"] not in (0, 1):
        raise ValueError(f"{DATASET_FILE}:{line_number}: target must be 0 or 1")
    if not sample["project"]:
        raise ValueError(f"{DATASET_FILE}:{line_number}: project must be non-empty")
    if not HEX_COMMIT_RE.fullmatch(sample["commit_id"]):
        raise ValueError(
            f"{DATASET_FILE}:{line_number}: commit_id must be a 40-character hex string"
        )
    normalize_cwe(sample["cwe"])


def sample_id(raw_index: int) -> str:
    if raw_index < 0:
        raise ValueError("raw_index must be non-negative")
    return f"diversevul_{raw_index}"


def canonicalize(sample: dict[str, Any], raw_index: int) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    cwe = normalize_cwe(sample["cwe"])
    if cwe:
        meta["cwe"] = cwe
    return {
        "id": sample_id(raw_index),
        "dataset": "diversevul",
        "project": sample["project"],
        "commit_id": sample["commit_id"],
        "code": sample["func"],
        "label": sample["target"],
        "orig_split": None,
        "meta": meta,
    }


def load_release_manifest(path: Path, raw_dir: Path) -> dict[str, Any]:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if (
        manifest.get("manifest_type") != "raw_release"
        or manifest.get("dataset") != "diversevul"
        or manifest.get("release") != "2023-07-02"
    ):
        raise ValueError("release manifest must identify DiverseVul 2023-07-02")
    entries = manifest.get("files")
    if not isinstance(entries, dict) or set(entries) != EXPECTED_RAW_FILES:
        raise ValueError(
            f"release manifest file set mismatch: {sorted(entries or {})}"
        )
    for name in sorted(EXPECTED_RAW_FILES):
        path_on_disk = raw_dir / name
        if not path_on_disk.is_file():
            raise FileNotFoundError(path_on_disk)
        actual = file_record(path_on_disk)
        declared = entries[name]
        if actual["size_bytes"] != declared.get("size_bytes"):
            raise ValueError(
                f"raw release size mismatch for {name}: "
                f"declared={declared.get('size_bytes')} actual={actual['size_bytes']}"
            )
        if actual["sha256"] != declared.get("sha256"):
            raise ValueError(
                f"raw release sha256 mismatch for {name}: "
                f"declared={declared.get('sha256')} actual={actual['sha256']}"
            )
    return manifest


def metadata_prefix_candidate(
    project: str,
    metadata_commit_id: str,
    raw_commits_by_project: dict[str, set[str]],
) -> tuple[str, str | None, int, str | None]:
    match = LEADING_HEX_RE.match(metadata_commit_id)
    if not match:
        return "no_hex_prefix", None, 0, None
    prefix = match.group(1).lower()
    candidates = sorted(
        commit_id
        for commit_id in raw_commits_by_project.get(project, set())
        if commit_id.lower().startswith(prefix)
    )
    if len(candidates) == 1:
        return "unique_prefix_candidate", candidates[0], 1, prefix
    if len(candidates) > 1:
        return "ambiguous_prefix_candidate", None, len(candidates), prefix
    return "no_prefix_candidate", None, 0, prefix


def _project_census_rows(
    project_labels: dict[str, Counter[int]],
    project_commits: dict[str, set[str]],
    raw_pc_counts: Counter[tuple[str, str]],
    metadata_keys: set[tuple[str, str]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for project in sorted(project_labels):
        labels = project_labels[project]
        exact_metadata_samples = sum(
            count
            for (item_project, commit_id), count in raw_pc_counts.items()
            if item_project == project and (item_project, commit_id) in metadata_keys
        )
        total = labels[0] + labels[1]
        rows.append(
            {
                "project": project,
                "samples": total,
                "label_0": labels[0],
                "label_1": labels[1],
                "positive_rate": labels[1] / total if total else None,
                "unique_commits": len(project_commits[project]),
                "samples_with_exact_metadata": exact_metadata_samples,
            }
        )
    return rows


def collect_audit(
    *,
    raw_dir: Path,
    release_manifest_path: Path,
) -> tuple[
    dict[str, Any],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    release_manifest = load_release_manifest(release_manifest_path, raw_dir)

    raw_path = raw_dir / DATASET_FILE
    metadata_path = raw_dir / METADATA_FILE

    labels: Counter[int] = Counter()
    projects: Counter[str] = Counter()
    raw_pc_counts: Counter[tuple[str, str]] = Counter()
    raw_pc_labels: dict[tuple[str, str], Counter[int]] = defaultdict(Counter)
    raw_commits_by_project: dict[str, set[str]] = defaultdict(set)
    project_labels: dict[str, Counter[int]] = defaultdict(Counter)
    project_commits: dict[str, set[str]] = defaultdict(set)
    cwe_counts: Counter[str] = Counter()
    cwe_cardinality: Counter[int] = Counter()
    missing: Counter[str] = Counter()
    upstream_hash_seen: set[int] = set()
    upstream_hash_duplicates = 0

    func_first: dict[str, tuple[int, str, str]] = {}
    duplicate_func_clusters: Counter[str] = Counter()
    duplicate_func_label_conflict: set[str] = set()
    duplicate_func_cross_project: set[str] = set()
    duplicate_func_cross_commit: set[str] = set()

    raw_rows = 0
    for line_number, sample in iter_jsonl(raw_path):
        validate_raw_sample(sample, line_number=line_number)
        raw_index = raw_rows
        del raw_index
        raw_rows += 1
        label = sample["target"]
        project = sample["project"]
        commit_id = sample["commit_id"]
        labels[label] += 1
        projects[project] += 1
        raw_pc_counts[(project, commit_id)] += 1
        raw_pc_labels[(project, commit_id)][label] += 1
        raw_commits_by_project[project].add(commit_id)
        project_labels[project][label] += 1
        project_commits[project].add(commit_id)

        cwe = normalize_cwe(sample["cwe"])
        cwe_cardinality[len(cwe)] += 1
        for value in cwe:
            cwe_counts[value] += 1

        if not sample["func"]:
            missing["empty_func"] += 1
        if not sample["message"]:
            missing["empty_message"] += 1
        if not cwe:
            missing["empty_cwe"] += 1

        upstream_hash = sample["hash"]
        if upstream_hash in upstream_hash_seen:
            upstream_hash_duplicates += 1
        else:
            upstream_hash_seen.add(upstream_hash)

        code_sha = hashlib.sha256(sample["func"].encode("utf-8")).hexdigest()
        first = func_first.get(code_sha)
        if first is None:
            func_first[code_sha] = (label, project, commit_id)
        else:
            duplicate_func_clusters[code_sha] += 1
            if first[0] != label:
                duplicate_func_label_conflict.add(code_sha)
            if first[1] != project:
                duplicate_func_cross_project.add(code_sha)
            if first[2] != commit_id:
                duplicate_func_cross_commit.add(code_sha)

    raw_physical, raw_blank = physical_jsonl_counts(raw_path)

    metadata_rows: list[tuple[int, dict[str, Any]]] = list(
        iter_jsonl(metadata_path, allow_blank_lines=True)
    )
    metadata_physical, metadata_blank = physical_jsonl_counts(metadata_path)
    metadata_keys: set[tuple[str, str]] = set()
    metadata_key_lines: dict[tuple[str, str], int] = {}
    metadata_fieldsets: Counter[tuple[str, ...]] = Counter()
    metadata_missing: Counter[str] = Counter()
    repo_hosts: Counter[str] = Counter()
    metadata_duplicate_keys = 0

    for line_number, row in metadata_rows:
        key = (row.get("project"), row.get("commit_id"))
        if not isinstance(key[0], str) or not isinstance(key[1], str):
            raise ValueError(
                f"{METADATA_FILE}:{line_number}: project and commit_id must be strings"
            )
        if key in metadata_keys:
            metadata_duplicate_keys += 1
        metadata_keys.add(key)
        metadata_key_lines[key] = line_number
        metadata_fieldsets[tuple(sorted(row))] += 1
        for field in ("CWE", "CVE", "bug_info", "commit_url", "repo_url"):
            value = row.get(field)
            if value is None or (isinstance(value, str) and not value.strip()):
                metadata_missing[field] += 1
        repo_url = row.get("repo_url")
        if isinstance(repo_url, str) and repo_url:
            repo_hosts[urlparse(repo_url).netloc.lower()] += 1

    raw_keys = set(raw_pc_counts)
    exact_keys = raw_keys & metadata_keys
    unmatched_raw_keys = raw_keys - metadata_keys
    unmatched_metadata_keys = metadata_keys - raw_keys

    exact_metadata_samples = sum(raw_pc_counts[key] for key in exact_keys)

    unmatched_metadata_rows: list[dict[str, Any]] = []
    unique_candidate_by_raw_key: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    candidate_status: Counter[str] = Counter()
    for project, commit_id in sorted(unmatched_metadata_keys):
        status, raw_commit, candidate_count, prefix = metadata_prefix_candidate(
            project, commit_id, raw_commits_by_project
        )
        candidate_status[status] += 1
        item: dict[str, Any] = {
            "project": project,
            "metadata_commit_id": commit_id,
            "metadata_line_number": metadata_key_lines[(project, commit_id)],
            "candidate_status": status,
            "candidate_count": candidate_count,
        }
        if prefix is not None:
            item["leading_hex_prefix"] = prefix
        if raw_commit is not None:
            item["candidate_raw_commit_id"] = raw_commit
            unique_candidate_by_raw_key[(project, raw_commit)].append(
                (project, commit_id)
            )
        unmatched_metadata_rows.append(item)

    uniquely_recoverable_raw_keys = {
        key
        for key, metadata_candidates in unique_candidate_by_raw_key.items()
        if len(metadata_candidates) == 1 and key in unmatched_raw_keys
    }
    uniquely_recoverable_samples = sum(
        raw_pc_counts[key] for key in uniquely_recoverable_raw_keys
    )

    unmatched_raw_rows: list[dict[str, Any]] = []
    for project, commit_id in sorted(unmatched_raw_keys):
        label_counts = raw_pc_labels[(project, commit_id)]
        candidate_metadata = unique_candidate_by_raw_key.get(
            (project, commit_id), []
        )
        item: dict[str, Any] = {
            "project": project,
            "commit_id": commit_id,
            "samples": raw_pc_counts[(project, commit_id)],
            "labels": {
                "0": label_counts[0],
                "1": label_counts[1],
            },
            "unique_prefix_metadata_candidates": len(candidate_metadata),
        }
        if len(candidate_metadata) == 1:
            item["candidate_metadata_commit_id"] = candidate_metadata[0][1]
        unmatched_raw_rows.append(item)

    project_rows = _project_census_rows(
        project_labels,
        project_commits,
        raw_pc_counts,
        metadata_keys,
    )

    duplicate_cluster_count = len(duplicate_func_clusters)
    rows_in_duplicate_func_clusters = sum(
        duplicate_func_clusters[sha] + 1 for sha in duplicate_func_clusters
    )

    expected_dataset = release_manifest["files"][DATASET_FILE]
    expected_metadata = release_manifest["files"][METADATA_FILE]
    observed_packaging = {
        DATASET_FILE: {
            "physical_lines": raw_physical,
            "blank_lines": raw_blank,
            "json_object_rows": raw_rows,
        },
        METADATA_FILE: {
            "physical_lines": metadata_physical,
            "blank_lines": metadata_blank,
            "json_object_rows": len(metadata_rows),
        },
    }
    for name, observed in observed_packaging.items():
        expected = release_manifest["files"][name]
        for field, value in observed.items():
            if expected.get(field) != value:
                raise ValueError(
                    f"release manifest {name} {field} mismatch: "
                    f"declared={expected.get(field)} observed={value}"
                )

    summary = {
        "schema_version": 1,
        "summary_type": "adapter_audit",
        "dataset": "diversevul",
        "release": "2023-07-02",
        "source_release_manifest_sha256": sha256_file(release_manifest_path),
        "raw_files": {
            name: file_record(raw_dir / name) for name in sorted(EXPECTED_RAW_FILES)
        },
        "packaging": observed_packaging,
        "classification": {
            "samples": raw_rows,
            "labels": {"0": labels[0], "1": labels[1]},
            "positive_rate": labels[1] / raw_rows,
            "projects": len(projects),
            "project_commit_keys": len(raw_pc_counts),
            "commit_ids": len({commit_id for _, commit_id in raw_pc_counts}),
            "cwe_values": len(cwe_counts),
            "cwe_cardinality": {
                str(key): value for key, value in sorted(cwe_cardinality.items())
            },
            "missing_or_empty": dict(sorted(missing.items())),
            "top_projects": [
                {"project": project, "samples": count}
                for project, count in projects.most_common(25)
            ],
            "top_cwe": [
                {"cwe": cwe, "samples": count}
                for cwe, count in cwe_counts.most_common(25)
            ],
            "upstream_hash_field": {
                "unique_values": len(upstream_hash_seen),
                "duplicate_occurrences": upstream_hash_duplicates,
            },
            "exact_code_sha256": {
                "unique_values": len(func_first),
                "duplicate_clusters": duplicate_cluster_count,
                "rows_in_duplicate_clusters": rows_in_duplicate_func_clusters,
                "conflicting_label_clusters": len(duplicate_func_label_conflict),
                "cross_project_clusters": len(duplicate_func_cross_project),
                "cross_commit_clusters": len(duplicate_func_cross_commit),
            },
        },
        "metadata": {
            "physical_lines": metadata_physical,
            "blank_lines": metadata_blank,
            "json_object_rows": len(metadata_rows),
            "unique_project_commit_keys": len(metadata_keys),
            "duplicate_project_commit_keys": metadata_duplicate_keys,
            "fieldsets": [
                {"fields": list(fields), "rows": count}
                for fields, count in sorted(
                    metadata_fieldsets.items(), key=lambda item: item[0]
                )
            ],
            "missing_or_empty": dict(sorted(metadata_missing.items())),
            "repo_hosts": [
                {"host": host, "rows": count}
                for host, count in repo_hosts.most_common()
            ],
        },
        "metadata_join": {
            "key": ["project", "commit_id"],
            "policy": "exact_string_match_only_in_d299",
            "raw_project_commit_keys": len(raw_keys),
            "metadata_project_commit_keys": len(metadata_keys),
            "exact_keys": len(exact_keys),
            "raw_keys_without_exact_metadata": len(unmatched_raw_keys),
            "metadata_keys_without_exact_raw_match": len(unmatched_metadata_keys),
            "samples_with_exact_metadata": exact_metadata_samples,
            "samples_without_exact_metadata": raw_rows - exact_metadata_samples,
            "unique_prefix_candidate_status": dict(sorted(candidate_status.items())),
            "raw_keys_with_single_unique_prefix_candidate": len(
                uniquely_recoverable_raw_keys
            ),
            "samples_with_single_unique_prefix_candidate": uniquely_recoverable_samples,
            "candidate_prefix_matches_are_audit_only": True,
        },
        "language": {
            "per_sample_language_available": False,
            "resolved_samples": 0,
            "reason": (
                "official extract and metadata contain neither a language field "
                "nor a file path suitable for deterministic per-sample language inference"
            ),
        },
        "canonicalization_contract": {
            "sample_id": "diversevul_<zero_based_raw_record_ordinal>",
            "sample_id_depends_on_split": False,
            "sample_id_depends_on_deduplication": False,
            "core_fields_source": "official extract only",
            "orig_split": None,
            "metadata_join_changes_core_fields": False,
            "metadata_prefix_candidate_repair_applied": False,
        },
    }

    return (
        summary,
        project_rows,
        unmatched_raw_rows,
        unmatched_metadata_rows,
    )


def build_canonical(
    *,
    raw_dir: Path,
    release_manifest_path: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(
            f"refusing to overwrite canonical artifact: {output_dir}"
        )
    load_release_manifest(release_manifest_path, raw_dir)
    (
        audit_summary,
        project_rows,
        unmatched_raw_rows,
        unmatched_metadata_rows,
    ) = collect_audit(
        raw_dir=raw_dir,
        release_manifest_path=release_manifest_path,
    )

    output_dir.mkdir(parents=True)
    canonical_dir = output_dir / "canonical"
    canonical_dir.mkdir()
    canonical_path = canonical_dir / "diversevul.jsonl"

    validator = Draft202012Validator(
        json.loads(CANONICAL_SCHEMA.read_text(encoding="utf-8"))
    )
    digest = hashlib.sha256()
    rows = 0
    labels: Counter[int] = Counter()
    projects: set[str] = set()
    commits: set[str] = set()

    tmp = canonical_path.with_name(canonical_path.name + ".tmp")
    with tmp.open("wb") as handle:
        for line_number, sample in iter_jsonl(raw_dir / DATASET_FILE):
            validate_raw_sample(sample, line_number=line_number)
            row = canonicalize(sample, rows)
            errors = list(validator.iter_errors(row))
            if errors:
                raise ValueError(
                    f"canonical schema validation failed for {row['id']}: "
                    f"{errors[0].message}"
                )
            payload = compact_json_bytes(row)
            handle.write(payload)
            digest.update(payload)
            labels[row["label"]] += 1
            projects.add(row["project"])
            commits.add(row["commit_id"])
            rows += 1
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, canonical_path)

    evidence_rows = {
        "project_census.jsonl": project_rows,
        "unmatched_raw_project_commits.jsonl": unmatched_raw_rows,
        "unmatched_metadata_project_commits.jsonl": unmatched_metadata_rows,
    }
    evidence: dict[str, Any] = {}
    for name, items in evidence_rows.items():
        path = output_dir / name
        count, digest_hex = write_evidence_jsonl(path, items)
        evidence[name] = {
            "path": name,
            "rows": count,
            "sha256": digest_hex,
            "size_bytes": path.stat().st_size,
        }

    canonical_sha = digest.hexdigest()
    manifest = {
        "schema_version": 1,
        "manifest_type": "adapter_run",
        "adapter": {"name": ADAPTER_NAME, "version": ADAPTER_VERSION},
        "dataset": "diversevul",
        "release": "2023-07-02",
        "canonical_schema_sha256": sha256_file(CANONICAL_SCHEMA),
        "source_release_manifest_sha256": sha256_file(release_manifest_path),
        "classification": {
            "path": "canonical/diversevul.jsonl",
            "rows": rows,
            "labels": {"0": labels[0], "1": labels[1]},
            "projects": len(projects),
            "commit_ids": len(commits),
            "sha256": canonical_sha,
        },
        "audit": {
            "raw_files": audit_summary["raw_files"],
            "packaging": audit_summary["packaging"],
            "classification": audit_summary["classification"],
            "metadata": audit_summary["metadata"],
            "metadata_join": audit_summary["metadata_join"],
            "language": audit_summary["language"],
        },
        "audit_evidence": evidence,
        "identity": {
            "sample_id_contract": "diversevul_<zero_based_raw_record_ordinal>",
            "raw_record_ordinal_is_zero_based": True,
            "split_independent": True,
            "deduplication_independent": True,
        },
        "invariants": {
            "official_extract_controls_code_label_project_commit": True,
            "orig_split_is_null_until_protocol_freeze": True,
            "raw_func_value_is_preserved_as_code": True,
            "cwe_meta_comes_from_extract_only": True,
            "metadata_file_does_not_override_core_fields": True,
            "metadata_prefix_candidates_are_not_applied": True,
            "canonical_meta_is_sparse": True,
        },
    }
    manifest_path = output_dir / "adapter_manifest.json"
    atomic_write_bytes(manifest_path, pretty_json_bytes(manifest))
    complete = {
        "schema_version": 1,
        "artifact": {
            "name": CANONICAL_ARTIFACT_NAME,
            "version": CANONICAL_ARTIFACT_VERSION,
        },
        "dataset": "diversevul",
        "release": "2023-07-02",
        "adapter_manifest_sha256": sha256_file(manifest_path),
        "canonical_sha256": canonical_sha,
        "audit_evidence": {
            name: item["sha256"] for name, item in sorted(evidence.items())
        },
        "rows": rows,
    }
    atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes(complete))


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Canonicalize the pinned DiverseVul 2023-07-02 release and record "
            "raw/metadata audit evidence in the adapter artifact."
        )
    )
    parser.add_argument("--raw-dir", type=Path, required=True)
    parser.add_argument("--release-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    build_canonical(
        raw_dir=args.raw_dir.resolve(),
        release_manifest_path=args.release_manifest.resolve(),
        output_dir=args.output_dir.resolve(),
    )
    print(f"Wrote {args.output_dir}")


if __name__ == "__main__":
    main()
