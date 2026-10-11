from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

try:
    import pipeline.adapter.diversevul as diversevul_adapter_module
    import pipeline.project_context.checkout_clusters as checkout_clusters_module
    import pipeline.project_context.repository_mirror_registry as mirror_registry_module
    import pipeline.source.primevul_source_context as repository_context_module
    from pipeline.adapter.diversevul import (
        METADATA_FILE,
        iter_jsonl as iter_diversevul_jsonl,
        load_release_manifest,
        metadata_prefix_candidate,
    )
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.build_git_acquisition_plan import (
        add_candidate_provenance,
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
    from pipeline.source.primevul_source_context import (
        normalize_repository_context,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import pipeline.adapter.diversevul as diversevul_adapter_module
    import pipeline.project_context.checkout_clusters as checkout_clusters_module
    import pipeline.project_context.repository_mirror_registry as mirror_registry_module
    import pipeline.source.primevul_source_context as repository_context_module
    from pipeline.adapter.diversevul import (
        METADATA_FILE,
        iter_jsonl as iter_diversevul_jsonl,
        load_release_manifest,
        metadata_prefix_candidate,
    )
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.build_git_acquisition_plan import (
        add_candidate_provenance,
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
    from pipeline.source.primevul_source_context import (
        normalize_repository_context,
    )

ARTIFACT = {"name": "diversevul_git_acquisition_plan", "version": 1}
SCHEMA_VERSION = 1


def validate_canonical_artifact(
    canonical_root: Path, release_manifest_path: Path
) -> tuple[Path, dict[str, Any]]:
    manifest_path = canonical_root / "adapter_manifest.json"
    complete_path = canonical_root / "_COMPLETE.json"
    canonical_path = canonical_root / "canonical" / "diversevul.jsonl"
    for path in (manifest_path, complete_path, canonical_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if manifest.get("manifest_type") != "adapter_run":
        raise ValueError("DiverseVul canonical adapter manifest identity mismatch")
    if manifest.get("dataset") != "diversevul":
        raise ValueError("DiverseVul canonical adapter dataset mismatch")
    release_sha = sha256_file(release_manifest_path)
    if manifest.get("source_release_manifest_sha256") != release_sha:
        raise ValueError("canonical artifact release-manifest identity mismatch")

    canonical_sha = sha256_file(canonical_path)
    classification = manifest.get("classification", {})
    if classification.get("sha256") != canonical_sha:
        raise ValueError("canonical classification sha256 mismatch")
    if complete.get("canonical_sha256") != canonical_sha:
        raise ValueError("canonical completion sha256 mismatch")
    if complete.get("adapter_manifest_sha256") != sha256_file(manifest_path):
        raise ValueError("canonical adapter-manifest sha256 mismatch")
    return canonical_path, manifest


def load_canonical_groups(
    canonical_path: Path,
) -> tuple[
    dict[tuple[str, str], dict[str, Any]],
    dict[str, set[str]],
    int,
]:
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    raw_commits_by_project: dict[str, set[str]] = defaultdict(set)
    total_rows = 0
    for row in iter_jsonl(canonical_path):
        sample_id = row.get("id")
        project = row.get("project")
        commit_id = row.get("commit_id")
        label = row.get("label")
        if (
            not isinstance(sample_id, str)
            or not isinstance(project, str)
            or not isinstance(commit_id, str)
            or label not in (0, 1)
        ):
            raise ValueError(f"invalid canonical acquisition identity: {row!r}")
        key = (project, commit_id)
        group = groups.setdefault(
            key,
            {
                "sample_ids": [],
                "labels": Counter(),
            },
        )
        group["sample_ids"].append(sample_id)
        group["labels"][label] += 1
        raw_commits_by_project[project].add(commit_id)
        total_rows += 1
    for group in groups.values():
        group["sample_ids"].sort()
    return groups, raw_commits_by_project, total_rows


def associate_metadata(
    metadata_path: Path,
    raw_groups: dict[tuple[str, str], dict[str, Any]],
    raw_commits_by_project: dict[str, set[str]],
) -> tuple[
    dict[tuple[str, str], tuple[str, int, dict[str, Any]]],
    dict[str, int],
]:
    by_raw_key: dict[
        tuple[str, str], list[tuple[str, int, dict[str, Any]]]
    ] = defaultdict(list)
    exact_rows = 0
    unique_prefix_rows = 0
    unassociated_rows = 0
    metadata_rows = 0
    seen_metadata_keys: set[tuple[str, str]] = set()

    for line_number, row in iter_diversevul_jsonl(
        metadata_path, allow_blank_lines=True
    ):
        metadata_rows += 1
        project = row.get("project")
        metadata_commit_id = row.get("commit_id")
        if not isinstance(project, str) or not isinstance(metadata_commit_id, str):
            raise ValueError(
                f"{metadata_path}:{line_number}: project/commit_id must be strings"
            )
        metadata_key = (project, metadata_commit_id)
        if metadata_key in seen_metadata_keys:
            raise ValueError(
                f"{metadata_path}:{line_number}: duplicate metadata key {metadata_key}"
            )
        seen_metadata_keys.add(metadata_key)

        if metadata_key in raw_groups:
            by_raw_key[metadata_key].append(("exact", line_number, row))
            exact_rows += 1
            continue

        status, raw_commit_id, candidate_count, _ = metadata_prefix_candidate(
            project,
            metadata_commit_id,
            raw_commits_by_project,
        )
        if status == "unique_prefix_candidate" and raw_commit_id is not None:
            raw_key = (project, raw_commit_id)
            if raw_key not in raw_groups or candidate_count != 1:
                raise ValueError(
                    f"{metadata_path}:{line_number}: invalid unique-prefix association"
                )
            by_raw_key[raw_key].append(
                ("unique_same_project_hex_prefix", line_number, row)
            )
            unique_prefix_rows += 1
        else:
            unassociated_rows += 1

    resolved: dict[
        tuple[str, str], tuple[str, int, dict[str, Any]]
    ] = {}
    nonunique_raw_keys = 0
    for raw_key, candidates in by_raw_key.items():
        if len(candidates) == 1:
            resolved[raw_key] = candidates[0]
        else:
            nonunique_raw_keys += 1

    stats = {
        "metadata_rows": metadata_rows,
        "exact_metadata_rows": exact_rows,
        "unique_prefix_metadata_rows": unique_prefix_rows,
        "metadata_rows_unassociated": unassociated_rows,
        "raw_keys_with_nonunique_metadata": nonunique_raw_keys,
    }
    return resolved, stats


def repository_identity(
    metadata_row: dict[str, Any],
) -> tuple[str | None, str, str | None, bool]:
    """Resolve event provenance separately from declared repository access evidence."""
    repo_url = metadata_row.get("repo_url")
    commit_url = metadata_row.get("commit_url")
    from_commit = normalize_repository_context(commit_url)
    from_repo = normalize_repository_context(repo_url)
    if from_commit is not None:
        return from_commit, "commit_url", from_repo, bool(
            from_repo is not None and from_repo != from_commit
        )
    if from_repo is not None:
        return from_repo, "repo_url_fallback", from_repo, False
    return None, "unresolved", from_repo, False


def clone_candidates(
    repository_context: str,
    repo_urls: list[str],
    commit_urls: list[str],
) -> tuple[list[str], list[dict[str, Any]]]:
    priority = {
        "curated_external_mapping": 0,
        "repository_context_normalized": 1,
        "commit_url_derived": 2,
        "repo_url_derived": 3,
    }
    candidates: list[str] = []
    provenance: dict[str, set[str]] = {}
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
    for commit_url in commit_urls:
        add_candidate_provenance(
            candidates,
            provenance,
            clone_url_from_commit_url(commit_url),
            "commit_url_derived",
        )
    for repo_url in repo_urls:
        add_candidate_provenance(
            candidates,
            provenance,
            normalize_project_url(repo_url),
            "repo_url_derived",
        )
    return candidates, [
        {
            "clone_url": candidate,
            "sources": sorted(
                provenance[candidate],
                key=lambda source: priority[source],
            ),
        }
        for candidate in candidates
    ]


def build_plan(
    *,
    canonical_root: Path,
    raw_dir: Path,
    release_manifest_path: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)

    load_release_manifest(release_manifest_path, raw_dir)
    canonical_path, canonical_manifest = validate_canonical_artifact(
        canonical_root, release_manifest_path
    )
    raw_groups, raw_commits_by_project, canonical_rows = load_canonical_groups(
        canonical_path
    )
    metadata_path = raw_dir / METADATA_FILE
    associations, association_stats = associate_metadata(
        metadata_path,
        raw_groups,
        raw_commits_by_project,
    )

    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    unresolved: list[dict[str, Any]] = []
    repository_context_sources: Counter[str] = Counter()
    association_methods: Counter[str] = Counter()
    repository_context_disagreements = 0

    for (project, commit_id), raw_group in sorted(raw_groups.items()):
        association = associations.get((project, commit_id))
        if association is None:
            for sample_id in raw_group["sample_ids"]:
                unresolved.append(
                    {
                        "sample_id": sample_id,
                        "reason": "metadata_association_missing",
                        "raw_project": project,
                        "event_commit_id": commit_id,
                    }
                )
            continue

        method, metadata_line_number, metadata_row = association
        repository_context, context_source, declared_context, disagreement = (
            repository_identity(metadata_row)
        )
        if repository_context is None:
            for sample_id in raw_group["sample_ids"]:
                unresolved.append(
                    {
                        "sample_id": sample_id,
                        "reason": "repository_context_missing",
                        "raw_project": project,
                        "event_commit_id": commit_id,
                        "metadata_commit_id": metadata_row["commit_id"],
                        "metadata_line_number": metadata_line_number,
                    }
                )
            continue

        repository_context_sources[context_source] += 1
        association_methods[method] += 1
        repository_context_disagreements += int(disagreement)
        key = (repository_context, commit_id)
        row = grouped.setdefault(
            key,
            {
                "repository_context": repository_context,
                "event_commit_id": commit_id,
                "sample_ids": [],
                "labels": Counter(),
                "raw_projects": set(),
                "metadata_commit_ids": set(),
                "metadata_line_numbers": set(),
                "commit_association_methods": Counter(),
                "sample_association_methods": Counter(),
                "repository_context_sources": Counter(),
                "commit_urls": set(),
                "repo_urls": set(),
                "declared_repository_contexts": set(),
                "repository_context_disagreements": 0,
            },
        )
        row["sample_ids"].extend(raw_group["sample_ids"])
        row["labels"].update(raw_group["labels"])
        row["raw_projects"].add(project)
        row["metadata_commit_ids"].add(metadata_row["commit_id"])
        row["metadata_line_numbers"].add(metadata_line_number)
        row["commit_association_methods"][method] += 1
        row["sample_association_methods"][method] += len(raw_group["sample_ids"])
        row["repository_context_sources"][context_source] += 1
        commit_url = metadata_row.get("commit_url")
        repo_url = metadata_row.get("repo_url")
        if isinstance(commit_url, str) and commit_url:
            row["commit_urls"].add(commit_url)
        if isinstance(repo_url, str) and repo_url:
            row["repo_urls"].add(repo_url)
        if declared_context:
            row["declared_repository_contexts"].add(declared_context)
        row["repository_context_disagreements"] += int(disagreement)

    rows: list[dict[str, Any]] = []
    for row in grouped.values():
        sample_ids = sorted(row["sample_ids"])
        repo_urls = sorted(row["repo_urls"])
        commit_urls = sorted(row["commit_urls"])
        candidates, provenance = clone_candidates(
            row["repository_context"],
            repo_urls,
            commit_urls,
        )
        method_counts = dict(sorted(row["commit_association_methods"].items()))
        rows.append(
            {
                "repository_context": row["repository_context"],
                "event_commit_id": row["event_commit_id"],
                "sample_count": len(sample_ids),
                "sample_ids": sample_ids,
                "labels": {
                    "0": row["labels"][0],
                    "1": row["labels"][1],
                },
                "raw_projects": sorted(row["raw_projects"]),
                "metadata_commit_ids": sorted(row["metadata_commit_ids"]),
                "metadata_line_numbers": sorted(row["metadata_line_numbers"]),
                "commit_association": (
                    next(iter(method_counts))
                    if len(method_counts) == 1
                    else "mixed"
                ),
                "commit_association_methods": method_counts,
                "event_repository_context": row["repository_context"],
                "event_repository_context_sources": dict(
                    sorted(row["repository_context_sources"].items())
                ),
                "declared_repository_contexts": sorted(
                    row["declared_repository_contexts"]
                ),
                "repository_context_relation": (
                    "declared_repository_context_missing"
                    if not row["declared_repository_contexts"]
                    else (
                        "same_official_metadata_location"
                        if row["declared_repository_contexts"]
                        == {row["repository_context"]}
                        else "different_official_metadata_locations"
                    )
                ),
                "repository_context_disagreements": row[
                    "repository_context_disagreements"
                ],
                "commit_urls": commit_urls,
                "repo_urls": repo_urls,
                "access_clone_candidates": candidates,
                "access_clone_candidate_provenance": provenance,
                "clone_locator_available": bool(candidates),
                "project_paths": [],
                "source_modes": {
                    f"official_metadata_{method}": count
                    for method, count in sorted(
                        row["sample_association_methods"].items()
                    )
                },
            }
        )

    rows.sort(key=lambda row: (row["repository_context"], row["event_commit_id"]))
    unresolved.sort(key=lambda row: row["sample_id"])

    output_dir.mkdir(parents=True)
    plan_path = output_dir / "git_acquisition_plan.jsonl"
    unresolved_path = output_dir / "unresolved_samples.jsonl"
    plan_rows, plan_sha = write_jsonl(plan_path, rows)
    unresolved_rows, unresolved_sha = write_jsonl(unresolved_path, unresolved)
    unresolved_reasons = Counter(row["reason"] for row in unresolved)

    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "dataset": "diversevul",
        "release": "2023-07-02",
        "contract": {
            "semantic_identity": ["repository_context", "event_commit_id"],
            "event_commit_id_source": "full canonical raw commit_id",
            "metadata_association_policy": [
                "exact_same_project_commit_id",
                "same_project_unique_leading_hex_prefix",
            ],
            "prefix_association_changes_canonical_commit_id": False,
            "repository_context_policy": (
                "host-sensitive event provenance from official metadata commit_url; "
                "repo_url only when commit_url is unavailable/unresolvable"
            ),
            "commit_url_wins_repository_context_disagreement": True,
            "repo_url_is_declared_repository_access_evidence": True,
            "repo_url_difference_does_not_merge_repository_identity": True,
            "clone_urls_are_access_locators_only": True,
            "plan_has_no_source_identity_authority": True,
            "deduplicated_across_samples": True,
            "fetch_scope": "exact_commit_objects_only",
            "locator_priority": [
                "curated_external_mapping",
                "repository_context_normalized",
                "commit_url_derived",
                "repo_url_derived",
            ],
            "project_paths_available": False,
            "curated_external_mirrors_are_access_locators_only": True,
        },
        "counts": {
            "canonical_samples": canonical_rows,
            "canonical_project_commit_keys": len(raw_groups),
            "plan_rows": plan_rows,
            "repository_contexts": len(
                {row["repository_context"] for row in rows}
            ),
            "samples_covered": sum(row["sample_count"] for row in rows),
            "rows_with_locator": sum(row["clone_locator_available"] for row in rows),
            "rows_without_locator": sum(
                not row["clone_locator_available"] for row in rows
            ),
            "unresolved_samples": unresolved_rows,
            "unresolved_reasons": dict(sorted(unresolved_reasons.items())),
            "association_methods_by_raw_key": dict(
                sorted(association_methods.items())
            ),
            "event_repository_context_sources_by_raw_key": dict(
                sorted(repository_context_sources.items())
            ),
            "repository_context_disagreements_by_raw_key": (
                repository_context_disagreements
            ),
            **association_stats,
        },
        "inputs": {
            "canonical_sha256": sha256_file(canonical_path),
            "canonical_adapter_manifest_sha256": sha256_file(
                canonical_root / "adapter_manifest.json"
            ),
            "canonical_complete_sha256": sha256_file(
                canonical_root / "_COMPLETE.json"
            ),
            "release_manifest_sha256": sha256_file(release_manifest_path),
            "metadata_sha256": sha256_file(metadata_path),
            "repository_mirror_manifest_sha256": sha256_file(
                repository_mirror_manifest_path()
            ),
            "canonical_rows_declared": canonical_manifest["classification"]["rows"],
        },
        "producer_sources": {
            "builder_sha256": sha256_file(Path(__file__)),
            "diversevul_adapter_sha256": sha256_file(
                Path(diversevul_adapter_module.__file__)
            ),
            "repository_context_helper_sha256": sha256_file(
                Path(repository_context_module.__file__)
            ),
            "locator_helper_sha256": sha256_file(
                Path(checkout_clusters_module.__file__)
            ),
            "repository_mirror_registry_loader_sha256": sha256_file(
                Path(mirror_registry_module.__file__)
            ),
        },
        "outputs": {
            "plan_sha256": plan_sha,
            "unresolved_sha256": unresolved_sha,
        },
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "artifact": ARTIFACT,
                "plan_rows": plan_rows,
                "plan_sha256": plan_sha,
                "unresolved_rows": unresolved_rows,
                "unresolved_sha256": unresolved_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--raw-dir", type=Path, required=True)
    parser.add_argument("--release-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build_plan(
        canonical_root=args.canonical_root.resolve(),
        raw_dir=args.raw_dir.resolve(),
        release_manifest_path=args.release_manifest.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
