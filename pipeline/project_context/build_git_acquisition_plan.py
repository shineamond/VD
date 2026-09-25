from __future__ import annotations

import argparse
import re
from collections import Counter
from pathlib import Path
from typing import Any

try:
    import pipeline.project_context.checkout_clusters as checkout_clusters_module
    import pipeline.project_context.repository_mirror_registry as mirror_registry_module
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.checkout_clusters import (
        clone_url_from_commit_url,
        normalize_project_url,
        repository_context_clone_candidates,
    )
    from pipeline.project_context.repository_mirror_registry import (
        curated_repository_mirror_candidates,
        repository_mirror_manifest_path,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import pipeline.project_context.checkout_clusters as checkout_clusters_module
    import pipeline.project_context.repository_mirror_registry as mirror_registry_module
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.checkout_clusters import (
        clone_url_from_commit_url,
        normalize_project_url,
        repository_context_clone_candidates,
    )
    from pipeline.project_context.repository_mirror_registry import (
        curated_repository_mirror_candidates,
        repository_mirror_manifest_path,
    )

ARTIFACT = {"name": "git_acquisition_plan", "version": 1}
SCHEMA_VERSION = 1

_EXACT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_URL_H_RE = re.compile(r"(?:[?;&])h=([0-9a-fA-F]{40})(?:[;&]|$)")
_URL_HP_RE = re.compile(r"(?:[?;&])hp=([0-9a-fA-F]{40})(?:[;&]|$)")


def commit_url_encoded_revisions(commit_url: str | None) -> set[str]:
    if not commit_url:
        return set()
    revisions: set[str] = set()
    for pattern in (_URL_H_RE, _URL_HP_RE):
        match = pattern.search(commit_url)
        if match:
            revisions.add(match.group(1).lower())
    return revisions


def add_candidate_provenance(
    candidates: list[str],
    provenance: dict[str, set[str]],
    candidate: str | None,
    source: str,
) -> None:
    if not candidate:
        return
    if candidate not in candidates:
        candidates.append(candidate)
    provenance.setdefault(candidate, set()).add(source)


def normalize_event_commit_id(
    commit_id: str, commit_url: str | None
) -> tuple[str, str | None]:
    raw = commit_id.lower()
    encoded = commit_url_encoded_revisions(commit_url)
    if not encoded or raw in encoded:
        return commit_id, None
    if _EXACT_SHA_RE.fullmatch(commit_id) and len(encoded) == 1:
        return next(iter(encoded)), "single_exact_commit_url_revision_mismatch"
    return commit_id, None


def build_plan(
    source_context_path: Path, revision_metadata_path: Path, output_dir: Path
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    contexts = {row["id"]: row for row in iter_jsonl(source_context_path)}
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    unresolved = []
    for revision in iter_jsonl(revision_metadata_path):
        sample_id = revision["sample_id"]
        context = contexts.get(sample_id)
        if context is None:
            unresolved.append(
                {"sample_id": sample_id, "reason": "source_context_missing"}
            )
            continue
        repository_context = context.get("repository_context")
        raw_commit_id = revision.get("commit_id")
        commit_url = revision.get("commit_url")
        commit_id = raw_commit_id
        normalization_reason = None
        if raw_commit_id:
            commit_id, normalization_reason = normalize_event_commit_id(
                raw_commit_id, commit_url
            )
        if not repository_context:
            unresolved.append(
                {
                    "sample_id": sample_id,
                    "reason": "repository_context_missing",
                    "commit_id": commit_id,
                }
            )
            continue
        if not commit_id:
            unresolved.append(
                {
                    "sample_id": sample_id,
                    "reason": "commit_id_missing",
                    "repository_context": repository_context,
                }
            )
            continue
        key = (repository_context, commit_id)
        row = grouped.setdefault(
            key,
            {
                "repository_context": repository_context,
                "event_commit_id": commit_id,
                "sample_ids": [],
                "commit_urls": set(),
                "raw_event_commit_ids": set(),
                "event_commit_normalization_reasons": Counter(),
                "project_urls": set(),
                "project_paths": set(),
                "source_modes": Counter(),
            },
        )
        row["sample_ids"].append(sample_id)
        if raw_commit_id:
            row["raw_event_commit_ids"].add(raw_commit_id)
        if normalization_reason:
            row["event_commit_normalization_reasons"][normalization_reason] += 1
        if commit_url:
            row["commit_urls"].add(commit_url)
        if revision.get("project_url"):
            row["project_urls"].add(revision["project_url"])
        if context.get("project_file_path"):
            row["project_paths"].add(context["project_file_path"])
        row["source_modes"][str(context.get("source_mode"))] += 1

    provenance_priority = {
        "curated_external_mapping": 0,
        "repository_context_normalized": 1,
        "commit_url_derived": 2,
        "project_url_derived": 3,
    }
    rows = []
    for row in grouped.values():
        candidates: list[str] = []
        provenance: dict[str, set[str]] = {}
        repository_context = row["repository_context"]
        curated = set(curated_repository_mirror_candidates(repository_context))
        for candidate in repository_context_clone_candidates(repository_context):
            add_candidate_provenance(
                candidates,
                provenance,
                candidate,
                (
                    "curated_external_mapping"
                    if candidate in curated
                    else "repository_context_normalized"
                ),
            )

        commit_urls = sorted(row["commit_urls"])
        project_urls = sorted(row["project_urls"])
        for commit_url in commit_urls or [None]:
            for project_url in project_urls or [None]:
                add_candidate_provenance(
                    candidates,
                    provenance,
                    clone_url_from_commit_url(commit_url),
                    "commit_url_derived",
                )
                add_candidate_provenance(
                    candidates,
                    provenance,
                    normalize_project_url(project_url),
                    "project_url_derived",
                )
                for candidate in repository_context_clone_candidates(
                    repository_context
                ):
                    add_candidate_provenance(
                        candidates,
                        provenance,
                        candidate,
                        (
                            "curated_external_mapping"
                            if candidate in curated
                            else "repository_context_normalized"
                        ),
                    )
        sample_ids = sorted(row["sample_ids"])
        rows.append(
            {
                "repository_context": row["repository_context"],
                "event_commit_id": row["event_commit_id"],
                "sample_count": len(sample_ids),
                "sample_ids": sample_ids,
                "commit_urls": commit_urls,
                "raw_event_commit_ids": sorted(row["raw_event_commit_ids"]),
                "event_commit_normalization_reasons": dict(
                    sorted(row["event_commit_normalization_reasons"].items())
                ),
                "project_urls": project_urls,
                "access_clone_candidates": candidates,
                "access_clone_candidate_provenance": [
                    {
                        "clone_url": candidate,
                        "sources": sorted(
                            provenance[candidate],
                            key=lambda source: provenance_priority[source],
                        ),
                    }
                    for candidate in candidates
                ],
                "clone_locator_available": bool(candidates),
                "project_paths": sorted(row["project_paths"]),
                "source_modes": dict(sorted(row["source_modes"].items())),
            }
        )
    rows.sort(key=lambda r: (r["repository_context"], r["event_commit_id"]))
    unresolved.sort(key=lambda r: r["sample_id"])

    output_dir.mkdir(parents=True)
    plan_path = output_dir / "git_acquisition_plan.jsonl"
    unresolved_path = output_dir / "unresolved_samples.jsonl"
    row_count, plan_sha = write_jsonl(plan_path, rows)
    unresolved_count, unresolved_sha = write_jsonl(unresolved_path, unresolved)
    unresolved_reasons = Counter(row["reason"] for row in unresolved)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "semantic_identity": ["repository_context", "event_commit_id"],
            "clone_urls_are_access_locators_only": True,
            "plan_has_no_source_identity_authority": True,
            "deduplicated_across_samples": True,
            "fetch_scope": "exact_commit_objects_only",
            "event_commit_normalization": (
                "preserve raw commit_id when it matches URL h/hp; otherwise "
                "repair only a single exact URL revision mismatch"
            ),
            "locator_priority": [
                "curated_external_mapping",
                "repository_context_normalized",
                "commit_url_derived",
                "project_url_derived",
            ],
            "curated_external_mirrors_are_access_locators_only": True,
        },
        "counts": {
            "plan_rows": row_count,
            "repositories": len({row["repository_context"] for row in rows}),
            "samples_covered": sum(row["sample_count"] for row in rows),
            "rows_with_locator": sum(row["clone_locator_available"] for row in rows),
            "rows_without_locator": sum(
                not row["clone_locator_available"] for row in rows
            ),
            "unresolved_samples": unresolved_count,
            "unresolved_reasons": dict(sorted(unresolved_reasons.items())),
        },
        "inputs": {
            "source_context_sha256": sha256_file(source_context_path),
            "revision_metadata_sha256": sha256_file(revision_metadata_path),
            "repository_mirror_manifest_sha256": sha256_file(
                repository_mirror_manifest_path()
            ),
        },
        "producer_sources": {
            "builder_sha256": sha256_file(Path(__file__)),
            "locator_helper_sha256": sha256_file(
                Path(checkout_clusters_module.__file__)
            ),
            "repository_mirror_registry_loader_sha256": sha256_file(
                Path(mirror_registry_module.__file__)
            ),
        },
        "outputs": {"plan_sha256": plan_sha, "unresolved_sha256": unresolved_sha},
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "plan_rows": row_count,
                "plan_sha256": plan_sha,
                "unresolved_rows": unresolved_count,
                "unresolved_sha256": unresolved_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-context", type=Path, required=True)
    parser.add_argument("--revision-metadata", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build_plan(
        args.source_context.resolve(),
        args.revision_metadata.resolve(),
        args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
