from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pipeline.dedup.dedup_primitives import UnionFind, chunk_byte_tasks

__all__ = [
    "UnionFind",
    "canonical_classification_paths",
    "chunk_byte_tasks",
    "load_canonical_classification",
    "load_canonical_metadata",
    "load_capped_ids",
    "validate_completed_artifact",
]

try:
    from pipeline.artifact_io import iter_jsonl, sha256_file
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import iter_jsonl, sha256_file


def load_canonical_classification(
    root: Path,
) -> tuple[dict[str, Any], Path, dict[str, str]]:
    """Validate DiverseVul's immutable, single-file canonical classification artifact."""
    root = root.resolve()
    manifest_path, complete_path = (
        root / "adapter_manifest.json",
        root / "_COMPLETE.json",
    )
    if not manifest_path.is_file() or not complete_path.is_file():
        raise FileNotFoundError(f"incomplete DiverseVul canonical artifact: {root}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if (
        manifest.get("dataset") != "diversevul"
        or complete.get("dataset") != "diversevul"
    ):
        raise ValueError("canonical adapter dataset mismatch")
    record = manifest.get("classification")
    if not isinstance(record, dict):
        raise TypeError("canonical manifest lacks classification corpus")
    relative, expected_sha, expected_rows = (
        record.get("path"),
        record.get("sha256"),
        record.get("rows"),
    )
    if (
        not isinstance(relative, str)
        or not isinstance(expected_sha, str)
        or not isinstance(expected_rows, int)
    ):
        raise TypeError("invalid canonical classification manifest record")
    path = (root / relative).resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise ValueError("canonical classification path escapes artifact root") from exc
    if not path.is_file():
        raise FileNotFoundError(path)
    actual_sha = sha256_file(path)
    manifest_sha = sha256_file(manifest_path)
    if actual_sha != expected_sha:
        raise ValueError("canonical classification SHA mismatch")
    if (
        complete.get("adapter_manifest_sha256") != manifest_sha
        or complete.get("canonical_sha256") != actual_sha
        or complete.get("rows") != expected_rows
    ):
        raise ValueError("canonical completion marker/manifest mismatch")
    return (
        manifest,
        path,
        {
            "adapter_manifest_sha256": manifest_sha,
            "classification_sha256": actual_sha,
        },
    )


def load_canonical_metadata(
    root: Path,
    sample_ids: set[str],
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Join label/split diagnostics by sample ID; never infers missing splits."""
    _, path, hashes = load_canonical_classification(root)
    metadata: dict[str, dict[str, Any]] = {}
    seen_all: set[str] = set()
    for row in iter_jsonl(path):
        sample_id = row.get("id")
        if not isinstance(sample_id, str) or not sample_id or sample_id in seen_all:
            raise ValueError("canonical corpus has missing or duplicate id")
        seen_all.add(sample_id)
        label = row.get("label")
        if type(label) is not int or label not in (0, 1):
            raise ValueError(f"{sample_id}: invalid canonical label")
        if sample_id in sample_ids:
            metadata[sample_id] = {"label": label, "orig_split": row.get("orig_split")}
    if set(metadata) != sample_ids:
        raise ValueError(
            f"canonical qualified coverage mismatch: missing={len(sample_ids - set(metadata))}"
        )
    return metadata, hashes


def load_capped_ids(
    resource_policy_dir: Path, qualified_ids: set[str]
) -> tuple[set[str], dict[str, str]]:
    """Fail-closed membership and immutable resource-policy checksum gate."""
    root = resource_policy_dir.resolve()
    summary_path = root / "summary.json"
    complete_path = root / "_COMPLETE.json"
    ids_path = root / "capped_sample_ids.ids"
    provenance_path = root / "provenance.json"
    if not all(
        p.is_file() for p in (summary_path, complete_path, ids_path, provenance_path)
    ):
        raise FileNotFoundError(f"incomplete DiverseVul resource policy: {root}")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    if (
        summary.get("artifact")
        != {"name": "diversevul_common_resource_policy", "version": 2}
        or complete.get("artifact") != summary["artifact"]
        or provenance.get("artifact") != summary["artifact"]
        or summary.get("input_core") != provenance.get("inputs")
        or complete.get("summary_sha256") != sha256_file(summary_path)
        or complete.get("provenance_sha256") != sha256_file(provenance_path)
        or summary.get("outputs", {}).get("capped_sample_ids.ids", {}).get("sha256")
        != sha256_file(ids_path)
        or complete.get("outputs", {}).get("capped_sample_ids.ids")
        != sha256_file(ids_path)
    ):
        raise ValueError("resource policy artifact/hash mismatch")
    rows = ids_path.read_text(encoding="utf-8").splitlines()
    ids = set(rows)
    if (
        not rows
        or len(ids) != len(rows)
        or not all(rows)
        or ids - qualified_ids
        or len(ids) != summary.get("capped_samples")
        or len(ids) != complete.get("capped_samples")
        or summary.get("outputs", {}).get("capped_sample_ids.ids", {}).get("rows")
        != len(ids)
        or len(qualified_ids) - len(ids) != summary.get("cap_excluded_samples")
    ):
        raise ValueError("capped ID membership/count mismatch")
    return ids, {
        "summary_sha256": sha256_file(summary_path),
        "complete_sha256": sha256_file(complete_path),
        "capped_ids_sha256": sha256_file(ids_path),
    }


def validate_completed_artifact(
    root: Path, artifact: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate integrity; expose only stable semantic identity to dependents."""
    summary_path = root / "summary.json"
    provenance_path = root / "provenance.json"
    complete_path = root / "_COMPLETE.json"
    for path in (summary_path, provenance_path, complete_path):
        if not path.is_file():
            raise FileNotFoundError(f"incomplete artifact: {path}")

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if summary.get("artifact") != artifact:
        raise ValueError(f"artifact identity mismatch: {root}")

    source_sha = provenance.get("producer_source_sha256")
    source_shas = provenance.get("producer_sources")
    if not (
        isinstance(source_sha, str)
        and source_sha
        or isinstance(source_shas, dict)
        and source_shas
    ):
        raise ValueError(f"producer source provenance missing: {root}")

    summary_sha = sha256_file(summary_path)
    if (
        complete.get("artifact") != artifact
        or provenance.get("artifact") != artifact
        or provenance.get("inputs") != summary.get("inputs")
        or complete.get("summary_sha256") != summary_sha
        or complete.get("provenance_sha256") != sha256_file(provenance_path)
    ):
        raise ValueError(f"provenance/completion mismatch: {root}")

    outputs = summary.get("outputs")
    completed_outputs = complete.get("outputs")
    if (
        not isinstance(outputs, dict)
        or not isinstance(completed_outputs, dict)
        or {name: record.get("sha256") for name, record in outputs.items()}
        != completed_outputs
    ):
        raise ValueError(f"output manifest mismatch: {root}")
    for name, expected in completed_outputs.items():
        path = root / name
        if not path.is_file() or sha256_file(path) != expected:
            raise ValueError(f"output hash mismatch: {path}")

    # The validated summary includes policy, inputs and output checksums.
    # Excluding completion/provenance hashes prevents source-only refactors
    # from invalidating downstream artifacts.
    return summary, {"summary_sha256": summary_sha}


def canonical_classification_paths(
    canonical_root: Path,
) -> tuple[list[Path], dict[str, str]]:
    _, path, hashes = load_canonical_classification(canonical_root)
    return [path], hashes
