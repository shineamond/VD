"""Offline, read-only source-and-size assessment for frozen DiverseVul missing blobs.

The Git object store and all artifact inputs are immutable. Pack indexes are
only candidates: a blob is reusable solely after Git verifies its type/size
offline. No network, lazy fetch, or direct Git object-store write is permitted.
"""

from __future__ import annotations

import argparse
import mmap
import re
import struct
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import (
        atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import offline_git_env
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import (
        atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import offline_git_env


ARTIFACT = {"name": "diversevul_parent_blob_source_readiness", "version": 1}
_SHA1 = re.compile(r"[0-9a-f]{40}")
_INDEX_HEADER = b"\xfftOc" + struct.pack(">I", 2)
_MAX_BATCH = 8192


def _find_pack_oids(index_path: Path, requested: set[str]) -> set[str]:
    """Search v2 pack-index fanout and sorted SHA-1 table without Git transport."""
    if not requested:
        return set()
    with index_path.open("rb") as handle:
        if index_path.stat().st_size == 0:
            raise ValueError(f"empty pack index: {index_path}")
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as contents:
            if contents[:8] != _INDEX_HEADER:
                raise ValueError(f"unsupported pack index format: {index_path}")
            fanout = struct.unpack(">256I", contents[8:1032])
            count = fanout[-1]
            if (1032 + count * 28 + 40) > len(contents):
                raise ValueError(f"truncated pack index: {index_path}")
            raw_start = 1032
            matched = set()
            for oid in requested:
                target = bytes.fromhex(oid)
                first = target[0]
                left = fanout[first - 1] if first else 0
                right = fanout[first]
                while left < right:
                    mid = (left + right) // 2
                    value = contents[raw_start + mid * 20:raw_start + (mid + 1) * 20]
                    if value < target:
                        left = mid + 1
                    else:
                        right = mid
                if left < fanout[first]:
                    value = contents[raw_start + left * 20:raw_start + (left + 1) * 20]
                    if value == target:
                        matched.add(oid)
            return matched


def find_candidate_objects(store: Path, oids: list[str]) -> set[str]:
    """Inspect loose object filenames and pack indexes, never a promisor fetch."""
    remaining = set(oids)
    found: set[str] = set()
    objects = store / "objects"
    for oid in oids:
        if (objects / oid[:2] / oid[2:]).is_file():
            found.add(oid)
    remaining.difference_update(found)
    if not remaining:
        return found
    for index in sorted((objects / "pack").glob("*.idx")):
        if not remaining:
            break
        matches = _find_pack_oids(index, remaining)
        found.update(matches)
        remaining.difference_update(matches)
    return found


def verify_candidates(
    *,
    store: Path,
    candidates: list[str],
    timeout_seconds: int,
) -> dict[str, int]:
    """Only declare reuse if Git offline returned exact blob OID/type/size."""
    sizes: dict[str, int] = {}
    for start in range(0, len(candidates), _MAX_BATCH):
        batch = candidates[start:start + _MAX_BATCH]
        proc = subprocess.run(
            ["git", "cat-file", "--batch-check"],
            cwd=store,
            input=("\n".join(batch) + "\n").encode("ascii"),
            capture_output=True,
            env=offline_git_env(),
            check=False,
            timeout=timeout_seconds,
        )
        if proc.returncode != 0 or proc.stderr:
            raise RuntimeError("offline verification failed for locally indexed blob candidates")
        lines = proc.stdout.decode("ascii", errors="replace").splitlines()
        if len(lines) != len(batch):
            raise RuntimeError("incomplete local source verification response")
        for oid, line in zip(batch, lines):
            prefix = f"{oid} blob "
            if not line.startswith(prefix) or not line[len(prefix):].isdigit():
                raise RuntimeError(f"locally indexed blob was not verified: {oid}")
            sizes[oid] = int(line[len(prefix):])
    return sizes


def _candidate_locators(
    repository: str,
    *,
    curated: dict[str, list[str]],
    fallback: dict[str, list[str]],
    mirrors: dict[str, list[str]],
) -> tuple[list[str], str]:
    """URLs are non-authoritative access hints, not verified availability."""
    if repository in curated:
        return curated[repository], "curated_parent_candidate"
    if repository in fallback:
        return fallback[repository], "frozen_acquisition_candidate"
    if repository in mirrors:
        return mirrors[repository], "public_mirror_registry_candidate"
    host, separator, rest = repository.partition("/")
    if separator and host in ("github.com", "gitlab.com") and rest and ".." not in rest.split("/"):
        return [f"https://{host}/{rest}.git"], "derived_host_path_unverified"
    return [], "no_access_locator"


def _load_candidate_lists(path: Path, *, public: bool) -> dict[str, list[str]]:
    data = __import__("json").loads(path.read_text(encoding="utf-8"))
    result: dict[str, list[str]] = {}
    for entry in data["entries"]:
        urls = entry["clone_urls"] if public else [
            row["clone_url"] for row in entry["candidates"] if row.get("transport", "git") == "git"
        ]
        safe = []
        for url in urls:
            # Never surface a URL with embedded credentials as artifact evidence.
            if isinstance(url, str) and url.startswith("https://") and "@" not in url:
                safe.append(url)
        if safe:
            result[entry["repository_context"]] = list(dict.fromkeys(safe))
    return result


def build_audit(
    *,
    missing_plan_path: Path,
    primevul_cache_root: Path,
    curated_candidates_path: Path,
    frozen_candidates_path: Path,
    mirrors_path: Path,
    output_dir: Path,
    timeout_seconds: int = 90,
) -> None:
    if timeout_seconds < 1:
        raise ValueError("timeout_seconds must be >= 1")
    lock = acquire_output_lock(output_dir)
    try:
        if output_dir.exists():
            raise FileExistsError(output_dir)
        plan = list(iter_jsonl(missing_plan_path))
        keys = [(r["repository_context"], r["blob_oid"]) for r in plan]
        if keys != sorted(set(keys)):
            raise ValueError("missing blob plan must contain unique sorted repo/OID pairs")
        for r in plan:
            if not _SHA1.fullmatch(r["blob_oid"]):
                raise ValueError("unrecognized blob object ID")

        curated = _load_candidate_lists(curated_candidates_path, public=False)
        frozen = _load_candidate_lists(frozen_candidates_path, public=False)
        mirrors = _load_candidate_lists(mirrors_path, public=True)

        by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in plan:
            by_repo[row["repository_context"]].append(row)

        result: list[dict[str, Any]] = []
        statuses = Counter()
        access = Counter()
        verified_bytes = 0
        for repo in sorted(by_repo):
            rows = by_repo[repo]
            oids = [r["blob_oid"] for r in rows]
            store = object_store_path(primevul_cache_root, repo)
            local_verified: dict[str, int] = {}
            probe_status = "local_store_absent"
            if (store / "HEAD").is_file():
                probe_status = "local_index_checked"
                # An alternate store could hide objects from the direct pack
                # index census. Fail closed instead of claiming absence.
                if (store / "objects/info/alternates").exists():
                    raise ValueError(f"alternates demand explicit source audit: {repo}")
                indexed = find_candidate_objects(store, oids)
                if indexed:
                    local_verified = verify_candidates(
                        store=store, candidates=sorted(indexed),
                        timeout_seconds=timeout_seconds,
                    )
            urls, basis = _candidate_locators(
                repo, curated=curated, fallback=frozen, mirrors=mirrors,
            )
            for row in rows:
                oid = row["blob_oid"]
                present = oid in local_verified
                status = "primevul_exact_blob_verified" if present else "not_reusable_from_exact_primevul_store"
                access[basis] += 1
                statuses[status] += 1
                if present:
                    verified_bytes += local_verified[oid]
                result.append({
                    "repository_context": repo,
                    "blob_oid": oid,
                    "status": status,
                    "source_extension_candidate": row["source_extension_candidate"],
                    "repository_paths": row["repository_paths"],
                    "priority": row["priority"],
                    "primevul_store_key": store.relative_to(primevul_cache_root).as_posix(),
                    "primevul_probe_status": probe_status,
                    "verified_blob_size_bytes": local_verified.get(oid),
                    "external_locator_candidates": urls,
                    "external_locator_basis": basis,
                    "external_locator_verified": False,
                    "expected_missing_blob_size_bytes": None if not present else local_verified[oid],
                    "fetch_authorized": False,
                })
        result.sort(key=lambda r: (r["repository_context"], r["blob_oid"]))

        output_dir.mkdir(parents=True)
        size, digest = write_jsonl(output_dir / "missing_blob_source_readiness.jsonl", result)
        summary = {
            "schema_version": 1,
            "artifact": ARTIFACT,
            "contract": {
                "only_frozen_missing_blob_plan_in_scope": True,
                "read_only_primevul_object_store": True,
                "pack_index_is_candidate_evidence_only": True,
                "positive_local_reuse_requires_exact_offline_git_blob_verification": True,
                "no_network_and_lazy_fetch_hard_disabled": True,
                "no_external_locator_availability_claims": True,
                "no_size_estimate_without_verified_blob": True,
                "manifest_does_not_authorize_fetch": True,
                "source_occurrence_authority": False,
                "function_identity_authority": False,
            },
            "counts": {
                "rows": size,
                "repositories": len(by_repo),
                "status": dict(sorted(statuses.items())),
                "candidate_access_basis": dict(sorted(access.items())),
                "verified_reusable_uncompressed_bytes": verified_bytes,
                "unknown_size_blobs": sum(r["verified_blob_size_bytes"] is None for r in result),
            },
            "inputs": {
                "missing_plan_sha256": sha256_file(missing_plan_path),
                "curated_candidates_sha256": sha256_file(curated_candidates_path),
                "frozen_candidates_sha256": sha256_file(frozen_candidates_path),
                "mirrors_sha256": sha256_file(mirrors_path),
            },
            "producer_sources": {
                "auditor_sha256": sha256_file(Path(__file__)),
                "object_store_locator_sha256": sha256_file(Path(object_store_path.__code__.co_filename)),
                "git_offline_helper_sha256": sha256_file(Path(offline_git_env.__code__.co_filename)),
            },
            "rows_sha256": digest,
        }
        atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
        atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes({
            "rows": size,
            "rows_sha256": digest,
            "summary_sha256": sha256_file(output_dir / "summary.json"),
        }))
    finally:
        lock.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--missing-plan", required=True, type=Path)
    parser.add_argument("--primevul-cache-root", required=True, type=Path)
    parser.add_argument("--curated-candidates", required=True, type=Path)
    parser.add_argument("--frozen-candidates", required=True, type=Path)
    parser.add_argument("--mirrors", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--timeout-seconds", default=90, type=int)
    args = parser.parse_args()
    build_audit(
        missing_plan_path=args.missing_plan.resolve(),
        primevul_cache_root=args.primevul_cache_root.resolve(),
        curated_candidates_path=args.curated_candidates.resolve(),
        frozen_candidates_path=args.frozen_candidates.resolve(),
        mirrors_path=args.mirrors.resolve(),
        output_dir=args.output_dir.resolve(),
        timeout_seconds=args.timeout_seconds,
    )


if __name__ == "__main__":
    main()
