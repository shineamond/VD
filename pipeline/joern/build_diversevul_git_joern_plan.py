"""Offline, immutable Joern plan from DiverseVul direct/parent exact-unique sources.

One CPG task is planned per (repository, selected revision, original file path).
Git cat-file --batch proves the selected OID in the *selected revision tree*
and computes the source SHA-256 consumed by the existing Joern raw runner.
No parser, labels, fuzzy source selection, Git fetch or mutation is involved.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

try:
    from pipeline.joern import build_git_authoritative_joern_plan as shared_builder
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.joern.git_authoritative_joern_common import safe_repository_path
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.diversevul_parent_provenance import (
        verify_artifact,
        write_provenance,
    )
    from pipeline.project_context.git_object_store_runtime import object_store_from_key
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.joern import build_git_authoritative_joern_plan as shared_builder
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.joern.git_authoritative_joern_common import safe_repository_path
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.diversevul_parent_provenance import (
        verify_artifact,
        write_provenance,
    )
    from pipeline.project_context.git_object_store_runtime import object_store_from_key

ARTIFACT = {"name": "diversevul_git_joern_plan", "version": 1}
VERSION = 1
MERGE_ARTIFACT = {"name": "diversevul_exact_source_locations_merged", "version": 1}
ACCEPTED = {"direct_exact_unique_occurrence", "parent_exact_unique_occurrence"}
HEX40 = re.compile(r"[0-9a-f]{40}\Z")


stable_id = shared_builder.stable_id


def verified_merge(merged: Path) -> dict:
    # Read-only check of immutable merged payload and exclusion partition.
    summary = json.loads((merged / "summary.json").read_text())
    inputs = summary.get("inputs", {})
    verify_artifact(
        merged,
        artifact=MERGE_ARTIFACT,
        rows_filename="source_locations.jsonl",
        expected_inputs=inputs,
        expected_behavior_version=1,
        legacy_source_key=("unused",),
    )
    marker = json.loads((merged / "_COMPLETE.json").read_text())
    if marker.get("excluded_rows_sha256") != sha256_file(
        merged / "excluded_samples.jsonl"
    ):
        raise ValueError("merged excluded samples checksum mismatch")
    if summary.get("policy") != {
        "accepted_statuses": [
            "direct_exact_unique_occurrence",
            "parent_exact_unique_occurrence",
        ],
        "all_other_statuses_excluded": True,
        "ambiguous_parser_resolutions_ignored": True,
    }:
        raise ValueError("Joern plan requires exact-unique-only merged policy")
    counts = summary["counts"]
    if (
        counts["canonical_samples"] != counts["rows"] + counts["excluded_rows"]
        or counts["rows"] != marker["rows"]
        or counts["excluded_rows"] != marker["excluded_rows"]
        or sum(counts["accepted_statuses"].values()) != counts["rows"]
        or set(counts["accepted_statuses"]).difference(ACCEPTED)
    ):
        raise ValueError("invalid source-selection partition")
    return summary


def coverage_index(
    event_coverage: Path, parent_coverage: Path
) -> dict[tuple[str, str], str]:
    stores: dict[tuple[str, str], str] = {}
    for path in (event_coverage, parent_coverage):
        for row in iter_jsonl(path):
            if row.get("status") != "available":
                continue
            key = (row["repository_context"], row["resolved_commit_id"])
            store = row["object_store_key"]
            if not isinstance(store, str) or not store:
                raise ValueError("coverage lacks safe store locator")
            other = stores.setdefault(key, store)
            if other != store:
                raise ValueError(f"conflicting store for exact revision {key}")
    return stores


def load_clusters(
    merged: Path, stores: dict[tuple[str, str], str]
) -> tuple[dict, Counter, Counter]:
    clusters: dict[tuple[str, str], dict] = {}
    counts: Counter = Counter()
    suffixes: Counter = Counter()
    seen: set[str] = set()
    for source in iter_jsonl(merged / "source_locations.jsonl"):
        sample_id = source["sample_id"]
        if sample_id in seen:
            raise ValueError(f"duplicate source sample: {sample_id}")
        seen.add(sample_id)
        status = source.get("status")
        if (
            status not in ACCEPTED
            or source.get("source_occurrence_authority") is not True
            or source.get("source_revision_authority") is not True
            or source.get("function_identity_authority") is not False
        ):
            raise ValueError("non-authoritative or ineligible source in merged input")
        repo, revision, path = (
            source["repository_context"],
            source["selected_source_revision"],
            source["selected_repository_path"],
        )
        oid = source["selected_blob_oid"]
        if (
            not isinstance(repo, str)
            or not repo
            or not isinstance(revision, str)
            or not HEX40.fullmatch(revision)
            or not isinstance(oid, str)
            or not HEX40.fullmatch(oid)
        ):
            raise ValueError("invalid source Git identity")
        safe_repository_path(path)
        if status == "direct_exact_unique_occurrence":
            if revision != source["event_commit_id"] or "parent_commit_id" in source:
                raise ValueError("incorrect direct selected revision")
        elif (
            source.get("parent_commit_id") != revision
            or source["event_commit_id"] == revision
        ):
            raise ValueError("incorrect parent selected revision")
        key = (repo, revision)
        store = stores.get(key)
        if store is None:
            raise ValueError(
                f"Git object store coverage missing for selected revision {key}"
            )
        cluster = clusters.setdefault(
            key,
            {
                "cluster_id": stable_id("joern_rev", repo, revision),
                "repository_context": repo,
                "source_revision_id": revision,
                "source_revision_authority": True,
                "source_revision_authority_basis": "diversevul_single_exact_source_occurrence",
                "object_store_domain": "direct",
                "object_store_key": store,
                "object_store_selection_reason": "diversevul_event_or_parent_complete_coverage",
                "materialization_mode": "exact_revision_target_files_only",
                "parse_scope": "target_files_only",
                "target_files": {},
                "resolution_methods": Counter(),
                "sample_count": 0,
            },
        )
        if cluster["object_store_key"] != store:
            raise ValueError("revision has different stores")
        target = cluster["target_files"].setdefault(
            path,
            {
                "target_file_id": stable_id("joern_file", repo, revision, path),
                "repository_path": path,
                "expected_git_blob_oid": oid,
                "sample_count": 0,
                "source_unit_ids": [],
                "samples": [],
            },
        )
        if target["expected_git_blob_oid"] != oid:
            raise ValueError("same revision/path mapped to conflicting Git blobs")
        start, end = source["selected_line_start"], source["selected_line_end"]
        if (
            not isinstance(start, int)
            or not isinstance(end, int)
            or start < 1
            or end < start
        ):
            raise ValueError("invalid Joern target lines")
        target["samples"].append(
            {
                "sample_id": sample_id,
                "source_unit_id": stable_id("diversevul_unit", repo, revision, path),
                "target_line_start": start,
                "target_line_end": end,
            }
        )
        target["sample_count"] += 1
        cluster["sample_count"] += 1
        cluster["resolution_methods"][status] += 1
        cluster.setdefault("sample_stage", {})[sample_id] = status
        counts[status] += 1
        suffixes[Path(path).suffix.lower() or "(none)"] += 1
    return clusters, counts, suffixes


def enrich_repo(repo: str, clusters: list[dict], cache_root: Path, timeout: int) -> int:
    """One no-network git cat-file batch per repository; OID matches tree path."""
    store = object_store_from_key(cache_root, clusters[0]["object_store_key"])
    if not store.is_dir():
        raise FileNotFoundError(f"Git bare store missing: {store}")
    for c in clusters:
        if c["object_store_key"] != clusters[0]["object_store_key"]:
            raise ValueError(f"repository uses inconsistent object stores: {repo}")
    command = ["git", "--git-dir", str(store), "cat-file", "--batch"]
    env = os.environ.copy()
    env.update(
        {
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None
    done = 0
    try:
        for cluster in clusters:
            for path, target in sorted(cluster["target_files"].items()):
                if any(ch in path for ch in "\r\n\t\0"):
                    raise ValueError("invalid path control character")
                spec = f"{cluster['source_revision_id']}:{path}"
                proc.stdin.write(spec.encode("utf-8") + b"\n")
                proc.stdin.flush()
                header = proc.stdout.readline()
                parts = header.strip().split()
                if len(parts) != 3 or parts[1] != b"blob":
                    raise ValueError(
                        f"missing or non-blob Git tree path: {repo}@{spec}: {header[:160]!r}"
                    )
                actual_oid = parts[0].decode("ascii")
                if actual_oid != target["expected_git_blob_oid"]:
                    raise ValueError(f"Git blob OID mismatch: {repo}@{spec}")
                size = int(parts[2])
                if size < 0 or size > 2**31:
                    raise ValueError("unsupported Git blob size")
                digest = hashlib.sha256()
                left = size
                while left:
                    buf = proc.stdout.read(min(1024 * 1024, left))
                    if not buf:
                        raise ValueError("short Git cat-file object")
                    digest.update(buf)
                    left -= len(buf)
                if proc.stdout.read(1) != b"\n":
                    raise ValueError("invalid Git cat-file framing")
                target["expected_source_sha256"] = digest.hexdigest()
                done += 1
    finally:
        proc.stdin.close()
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=min(timeout, 10))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()
        proc.stderr.close()
    return done


def input_hashes(merged: Path, event_coverage: Path, parent_coverage: Path) -> dict:
    return {
        "merged_complete_sha256": sha256_file(merged / "_COMPLETE.json"),
        "merged_rows_sha256": sha256_file(merged / "source_locations.jsonl"),
        "event_coverage_sha256": sha256_file(event_coverage),
        "parent_coverage_sha256": sha256_file(parent_coverage),
    }


def verify_completed_plan(
    *, output_dir: Path, merged: Path, event_coverage: Path, parent_coverage: Path
) -> dict:
    source_summary = verified_merge(merged)
    summary = verify_artifact(
        output_dir,
        artifact=ARTIFACT,
        rows_filename="revision_clusters.jsonl",
        expected_inputs=input_hashes(merged, event_coverage, parent_coverage),
        expected_behavior_version=VERSION,
        legacy_source_key=("unused",),
    )
    marker = json.loads((output_dir / "_COMPLETE.json").read_text())
    counts = summary["counts"]
    if (
        counts["samples"] != source_summary["counts"]["rows"]
        or counts["accepted_statuses"] != source_summary["counts"]["accepted_statuses"]
        or counts["revision_clusters"] != counts["rows"]
        or marker.get("rows") != counts["rows"]
        or marker.get("samples") != counts["samples"]
        or marker.get("target_files") != counts["target_files"]
        or sum(counts["file_suffixes"].values()) != counts["samples"]
    ):
        raise ValueError("Joern plan counts do not preserve merged sources")
    return summary


def _plan_rows(clusters: dict[tuple[str, str], dict]) -> list[dict]:
    """Finalize DiverseVul evidence with PrimeVul's generic grouping helpers.

    The PrimeVul corpus-authority validator is deliberately not invoked:
    occurrence authority is weaker than PrimeVul's source-identity contract.
    """
    rows = []
    for (repo, revision), cluster in sorted(clusters.items()):
        group = shared_builder.new_cluster(repo, revision)
        group["store_candidates"].add(("direct", cluster["object_store_key"]))
        group["orig_split"]["None"] = cluster["sample_count"]

        for path, target in sorted(cluster["target_files"].items()):
            target_group = {
                "repository_path": path,
                "expected_source_sha256": target["expected_source_sha256"],
                "source_unit_ids": set(),
                "samples": [],
            }
            group["target_files"][path] = target_group
            for sample in target["samples"]:
                sid = sample["sample_id"]
                if sid in group["sample_ids"]:
                    raise ValueError(f"duplicate sample in revision: {sid}")
                group["sample_ids"].add(sid)
                target_group["source_unit_ids"].add(sample["source_unit_id"])
                target_group["samples"].append(
                    {
                        **sample,
                        "label": None,
                        "orig_split": None,
                    }
                )
                stage = cluster["sample_stage"][sid]
                group["resolution_methods"][f"diversevul_{stage}"] += 1

        # Shared stable IDs and canonical target-file aggregation.
        finalized = shared_builder.finalize_cluster(group)
        # Retain the original DiverseVul selection-reason value exactly.
        # Completed v1 artifacts must remain semantically reproducible.
        finalized["object_store_selection_reason"] = (
            "diversevul_event_or_parent_exact_revision_coverage"
        )
        rows.append(finalized)
    return rows


def _plan_counts(rows: list[dict]) -> dict:
    """Summarize the shared plan layout without PrimeVul-only authority."""
    domains = Counter()
    domain_samples = Counter()
    methods = Counter()
    splits = Counter()
    multiplicity = Counter()
    for row in rows:
        domain = row["object_store_domain"]
        domains[domain] += 1
        domain_samples[domain] += row["sample_count"]
        methods.update(row["resolution_methods"])
        splits.update(row["orig_split"])
        for target in row["target_files"]:
            multiplicity[target["sample_count"]] += 1

    return {
        "revision_clusters": len(rows),
        "repositories": len({row["repository_context"] for row in rows}),
        "target_files": sum(row["target_file_count"] for row in rows),
        "samples": sum(row["sample_count"] for row in rows),
        "object_store_domain_clusters": dict(sorted(domains.items())),
        "object_store_domain_samples": dict(sorted(domain_samples.items())),
        "resolution_method_samples": dict(sorted(methods.items())),
        "orig_split_samples": dict(sorted(splits.items())),
        "target_file_sample_multiplicity": {
            str(key): count for key, count in sorted(multiplicity.items())
        },
    }


def build_plan(
    *,
    merged: Path,
    event_coverage: Path,
    parent_coverage: Path,
    cache_root: Path,
    output_dir: Path,
    workers: int = 8,
    timeout: int = 120,
) -> None:
    lock = acquire_output_lock(output_dir)
    try:
        if output_dir.exists():
            raise FileExistsError(output_dir)
        if workers < 1 or timeout < 1:
            raise ValueError("invalid concurrency/timeout")
        merged_summary = verified_merge(merged)
        stores = coverage_index(event_coverage, parent_coverage)
        clusters, statuses, suffixes = load_clusters(merged, stores)
        if statuses != Counter(merged_summary["counts"]["accepted_statuses"]):
            raise ValueError("unexpected sample status counts")

        repositories: dict[str, list[dict]] = defaultdict(list)
        for key, cluster in clusters.items():
            repositories[key[0]].append(cluster)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            jobs = {
                pool.submit(enrich_repo, repo, items, cache_root, timeout): repo
                for repo, items in repositories.items()
            }
            checked = sum(future.result() for future in as_completed(jobs))

        files = sum(len(c["target_files"]) for c in clusters.values())
        samples = sum(c["sample_count"] for c in clusters.values())
        if checked != files or samples != merged_summary["counts"]["rows"]:
            raise ValueError("Joern plan failed complete sample/file coverage")

        rows = _plan_rows(clusters)
        generated_counts = _plan_counts(rows)
        if (
            generated_counts["samples"] != samples
            or generated_counts["target_files"] != files
        ):
            raise ValueError(
                "shared Joern grouping lost DiverseVul file/sample coverage"
            )

        with tempfile.TemporaryDirectory(
            prefix=".diversevul-joern-plan-", dir=output_dir.parent
        ) as temporary:
            planned = Path(temporary) / "plan"
            planned.mkdir()
            _, rows_sha = write_jsonl(planned / "revision_clusters.jsonl", rows)
            counts = {
                "rows": len(rows),
                **generated_counts,
                "accepted_statuses": dict(sorted(statuses.items())),
                "file_suffixes": dict(sorted(suffixes.items())),
            }
            summary = {
                "artifact": ARTIFACT,
                "behavior": {"version": VERSION},
                "contract": {
                    "only_merged_exact_unique_sources": True,
                    "original_source_file_suffix_preserved": True,
                    "one_target_per_repository_revision_file": True,
                    "selected_git_blob_oid_checked_against_revision_tree": True,
                    "file_sha256_computed_from_offline_git_blob": True,
                    "source_occurrence_does_not_assert_function_identity": True,
                    "git_network_and_mutation_forbidden": True,
                    "shared_joern_plan_builder_reused": True,
                    "raw_joern_runner_input_compatible": True,
                },
                "counts": counts,
                "inputs": input_hashes(merged, event_coverage, parent_coverage),
            }
            atomic_write_bytes(planned / "summary.json", pretty_json_bytes(summary))
            provenance_sha = write_provenance(
                planned,
                artifact=ARTIFACT,
                producer_sources={
                    "adapter_sha256": sha256_file(Path(__file__)),
                    "shared_joern_builder_sha256": sha256_file(
                        Path(shared_builder.__file__)
                    ),
                },
            )
            atomic_write_bytes(
                planned / "_COMPLETE.json",
                pretty_json_bytes(
                    {
                        "rows": counts["rows"],
                        "samples": samples,
                        "target_files": files,
                        "rows_sha256": rows_sha,
                        "summary_sha256": sha256_file(planned / "summary.json"),
                        "provenance_sha256": provenance_sha,
                    }
                ),
            )
            # Stage is published atomically; no partial current artifact
            # or temp inputs are left behind on success.
            os.replace(planned, output_dir)
        verify_completed_plan(
            output_dir=output_dir,
            merged=merged,
            event_coverage=event_coverage,
            parent_coverage=parent_coverage,
        )
    finally:
        lock.close()


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--merged", type=Path, required=True)
    p.add_argument("--event-coverage", type=Path, required=True)
    p.add_argument("--parent-coverage", type=Path, required=True)
    p.add_argument("--cache-root", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--timeout-seconds", type=int, default=120)
    p.add_argument("--check-existing", action="store_true")
    a = p.parse_args()
    kwargs = dict(
        output_dir=a.output_dir,
        merged=a.merged,
        event_coverage=a.event_coverage,
        parent_coverage=a.parent_coverage,
    )
    if a.check_existing:
        verify_completed_plan(**kwargs)
    else:
        build_plan(
            **kwargs,
            cache_root=a.cache_root,
            workers=a.workers,
            timeout=a.timeout_seconds,
        )


if __name__ == "__main__":
    main()
