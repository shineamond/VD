"""Exact-SHA, offline reuse of remaining DiverseVul blobs from local repository aliases.

Read-only candidate discovery in already existing object stores; mutations are
limited to missing blobs in the original DiverseVul repository's object store.
Do not infer source identity, origin, labels, or authority from OID reuse.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

try:
    from pipeline.project_context.diversevul_parent_provenance import (
        verify_artifact,
        write_provenance,
    )
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.audit_diversevul_parent_blob_sources import (
        find_candidate_objects,
        verify_candidates,
    )
    from pipeline.project_context.remediate_diversevul_parent_blobs import (
        _disk_ok,
        _offline_blob_size,
        _import_verified_blob,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.project_context.diversevul_parent_provenance import (
        verify_artifact,
        write_provenance,
    )
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.audit_diversevul_parent_blob_sources import (
        find_candidate_objects,
        verify_candidates,
    )
    from pipeline.project_context.remediate_diversevul_parent_blobs import (
        _disk_ok,
        _offline_blob_size,
        _import_verified_blob,
    )


ARTIFACT = {"name": "diversevul_parent_final_local_alias_blob_reuse", "version": 1}
BEHAVIOR_VERSION = 1
MIB = 1024 * 1024


def source_aliases(root: Path, repo: str) -> list[Path]:
    """Candidates with the same repository basename; SHA still controls import."""
    leaf = repo.rstrip("/").split("/")[-1]
    if not leaf or any(
        char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
        for char in leaf
    ):
        raise ValueError("unsafe repository slug")
    aliases = sorted((root / ".object_stores").glob(f"*_{leaf}_*.git"))
    return [p for p in aliases if (p / "HEAD").is_file()]


def run(
    *,
    missing_path: Path,
    diversevul_store: Path,
    primevul_store: Path,
    output_dir: Path,
    min_free_gib: int = 20,
    max_blob_mib: int = 16,
    timeout_seconds: int = 30,
) -> None:
    if min_free_gib < 1 or max_blob_mib < 1 or max_blob_mib > 32 or timeout_seconds < 1:
        raise ValueError("invalid guard settings")
    lock = acquire_output_lock(output_dir)
    try:
        if output_dir.exists():
            raise FileExistsError(output_dir)
        demands = {}
        for r in iter_jsonl(missing_path):
            key = r["repository_context"], r["blob_oid"]
            if key in demands:
                continue
            demands[key] = r
        byrepo = defaultdict(list)
        for repo, oid in sorted(demands):
            if len(oid) != 40 or any(c not in "0123456789abcdef" for c in oid):
                raise ValueError("unsupported blob OID")
            byrepo[repo].append(oid)
        rows = []
        for repo, oids in sorted(byrepo.items()):
            destination = object_store_path(diversevul_store, repo)
            if not (destination / "HEAD").is_file():
                raise ValueError("required destination repository missing")
            found = {}
            stores = []
            for root in (diversevul_store, primevul_store):
                for source in source_aliases(root, repo):
                    if source == destination:
                        continue
                    if (source / "objects/info/alternates").exists():
                        raise ValueError("untracked alternate object directories")
                    stores.append((root, source))
            for root, source in stores:
                present = find_candidate_objects(source, oids)
                if not present:
                    continue
                sizes = verify_candidates(
                    store=source,
                    candidates=sorted(present),
                    timeout_seconds=timeout_seconds,
                )
                for oid in sorted(sizes):
                    found.setdefault(oid, (root, source, sizes[oid]))
            for oid in oids:
                if not _disk_ok(diversevul_store, min_free_gib):
                    raise RuntimeError(
                        "disk free guard reached; no partial success marker"
                    )
                size = _offline_blob_size(destination, oid, timeout_seconds)
                if size is not None:
                    row = {
                        "repository_context": repo,
                        "blob_oid": oid,
                        "status": "already_present_verified",
                        "source_store": None,
                        "verified_blob_size_bytes": size,
                    }
                elif oid not in found:
                    row = {
                        "repository_context": repo,
                        "blob_oid": oid,
                        "status": "not_locally_available",
                        "source_store": None,
                        "verified_blob_size_bytes": None,
                    }
                else:
                    root, source, _ = found[oid]
                    result, size = _import_verified_blob(
                        source=source,
                        destination=destination,
                        oid=oid,
                        timeout=timeout_seconds,
                        max_blob_bytes=max_blob_mib * MIB,
                        min_free_gib=min_free_gib,
                        filesystem=diversevul_store,
                    )
                    if result not in {"imported_verified", "already_present_verified"}:
                        raise RuntimeError(
                            f"local exact blob import failed: {repo} {oid} {result}"
                        )
                    row = {
                        "repository_context": repo,
                        "blob_oid": oid,
                        "status": "imported_verified",
                        "source_store": f"{root.name}/{source.name}",
                        "verified_blob_size_bytes": size,
                    }
                rows.append(row)
        output_dir.mkdir(parents=True)
        count, digest = write_jsonl(output_dir / "local_reuse.jsonl", rows)
        counts = Counter(r["status"] for r in rows)
        summary = {
            "artifact": ARTIFACT,
            "schema_version": 1,
            "contract": {
                "exact_sha1_of_full_blob_verified_before_import": True,
                "repository_slug_is_only_candidate_search_hint": True,
                "no_labels_or_semantic_authority": True,
                "git_transport_hard_disabled": True,
                "only_diversevul_target_store_mutated": True,
                "disk_free_floor_gib": min_free_gib,
            },
            "counts": {
                "rows": count,
                "statuses": dict(sorted(counts.items())),
                "repositories": len(byrepo),
                "source_alias_stores_scanned": None,
            },
            "selection": {
                "min_free_gib": min_free_gib,
                "max_blob_mib": max_blob_mib,
                "timeout_seconds": timeout_seconds,
            },
            "inputs": {"missing_sha256": sha256_file(missing_path)},
            "behavior": {"version": BEHAVIOR_VERSION},
            "rows_sha256": digest,
        }
        atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
        provenance_sha = write_provenance(
            output_dir,
            artifact=ARTIFACT,
            producer_sources={"script_sha256": sha256_file(Path(__file__))},
        )
        atomic_write_bytes(
            output_dir / "_COMPLETE.json",
            pretty_json_bytes(
                {
                    "rows": count,
                    "rows_sha256": digest,
                    "summary_sha256": sha256_file(output_dir / "summary.json"),
                    "provenance_sha256": provenance_sha,
                }
            ),
        )
    finally:
        lock.close()


def verify_completed_reuse(
    *,
    output_dir: Path,
    missing_path: Path,
    min_free_gib: int,
    max_blob_mib: int,
    timeout_seconds: int,
) -> None:
    summary = verify_artifact(
        output_dir,
        artifact=ARTIFACT,
        rows_filename="local_reuse.jsonl",
        expected_inputs={"missing_sha256": sha256_file(missing_path)},
        expected_behavior_version=BEHAVIOR_VERSION,
        legacy_source_key=("producer_sources", "script_sha256"),
    )
    if summary.get("selection") != {
        "min_free_gib": min_free_gib,
        "max_blob_mib": max_blob_mib,
        "timeout_seconds": timeout_seconds,
    }:
        raise ValueError("local reuse safety settings changed")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--missing-path", required=True, type=Path)
    p.add_argument("--diversevul-store", required=True, type=Path)
    p.add_argument("--primevul-store", required=True, type=Path)
    p.add_argument("--output-dir", required=True, type=Path)
    p.add_argument("--min-free-gib", type=int, default=20)
    a = p.parse_args()
    run(
        missing_path=a.missing_path.resolve(),
        diversevul_store=a.diversevul_store.resolve(),
        primevul_store=a.primevul_store.resolve(),
        output_dir=a.output_dir.resolve(),
        min_free_gib=a.min_free_gib,
    )


if __name__ == "__main__":
    main()
