"""Bounded, resumable, source-verified remediation of missing DiverseVul blobs.

Only mutates isolated Git object stores within DiverseVul (never PrimeVul or
frozen artifacts). Every imported blob is checked against its SHA-1 Git OID.
The operator must explicitly enable network/write on the command line.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import resource
import shutil
import signal
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import offline_git_env, noninteractive_git_env
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import offline_git_env, noninteractive_git_env


ARTIFACT = {"name": "diversevul_parent_blob_remediation", "version": 1}
GIB = 1024 ** 3
MIB = 1024 ** 2
OID = re.compile(r"[0-9a-f]{40}")


def git_blob_oid(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def _file_limit(limit_bytes: int):
    def apply():
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit_bytes, limit_bytes))
    return apply


def _run(
    args: list[str], *,
    cwd: Path,
    timeout: int,
    network: bool,
    payload: bytes | None = None,
    fsize_limit: int = 128 * MIB,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        args, cwd=cwd, input=payload, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, check=False, timeout=timeout,
        env=noninteractive_git_env() if network else offline_git_env(),
        preexec_fn=_file_limit(fsize_limit),
    )


def _disk_ok(path: Path, min_free_gib: int, buffer_mib: int = 256) -> bool:
    return shutil.disk_usage(path).free >= (min_free_gib * GIB + buffer_mib * MIB)


def _offline_blob_size(store: Path, oid: str, timeout: int) -> int | None:
    result = _run(
        ["git", "cat-file", "--batch-check"], cwd=store,
        timeout=timeout, network=False, payload=(oid + "\n").encode(),
    )
    line = result.stdout.decode("ascii", errors="replace").strip()
    prefix = f"{oid} blob "
    if result.returncode == 0 and line.startswith(prefix) and line[len(prefix):].isdigit():
        return int(line[len(prefix):])
    # For a promisor repository Git may return code 128 rather than 'missing'
    # if offline lazy fetch is blocked. Both are fail-closed unavailable here.
    return None


def _import_verified_blob(
    *,
    source: Path,
    destination: Path,
    oid: str,
    timeout: int,
    max_blob_bytes: int,
    min_free_gib: int,
    filesystem: Path,
) -> tuple[str, int | None]:
    """Import only a small, complete blob whose bytes reproduce exact Git OID."""
    length = _offline_blob_size(source, oid, timeout)
    if length is None:
        return "source_blob_not_verified", None
    if length > max_blob_bytes:
        return "blob_exceeds_size_cap", length
    if not _disk_ok(filesystem, min_free_gib):
        return "disk_safety_stop", length
    obj = _run(["git", "cat-file", "blob", oid], cwd=source, timeout=timeout, network=False)
    if obj.returncode != 0 or len(obj.stdout) != length or git_blob_oid(obj.stdout) != oid:
        return "blob_content_verification_failed", length
    if not _disk_ok(filesystem, min_free_gib):
        return "disk_safety_stop", length
    written = _run(
        ["git", "hash-object", "-w", "--stdin"], cwd=destination,
        timeout=timeout, network=False, payload=obj.stdout,
    )
    if written.returncode != 0 or written.stdout.strip().decode("ascii", errors="replace") != oid:
        return "destination_import_failed", length
    if _offline_blob_size(destination, oid, timeout) != length:
        return "destination_postverify_failed", length
    return "imported_verified", length


def _prepare_remote_source(
    *,
    source: Path, url: str, parent_ids: list[str], timeout: int,
    filesystem: Path, min_free_gib: int,
) -> str:
    """Fetch only parent metadata into a scratch promisor Git bare store."""
    if not url.startswith("https://") or "@" in url or not parent_ids:
        return "no_safe_locator_or_parent"
    init = _run(["git", "init", "--bare", "-q", str(source)], cwd=source.parent,
                timeout=timeout, network=False)
    if init.returncode != 0:
        return "scratch_init_failed"
    for command in (
        ["git", "remote", "add", "origin", url],
        ["git", "config", "remote.origin.promisor", "true"],
        ["git", "config", "remote.origin.partialclonefilter", "blob:none"],
    ):
        configured = _run(command, cwd=source, timeout=timeout, network=False)
        if configured.returncode != 0:
            return "scratch_config_failed"
    for parent in list(dict.fromkeys(parent_ids))[:3]:
        if not OID.fullmatch(parent):
            continue
        if not _disk_ok(filesystem, min_free_gib):
            return "disk_safety_stop"
        try:
            fetched = _run(
                ["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
                 "fetch", "--no-tags", "-q", "--filter=blob:none", "--depth", "1",
                 "origin", parent],
                cwd=source, timeout=timeout, network=True,
            )
        except subprocess.TimeoutExpired:
            continue
        if fetched.returncode != 0:
            continue
        verified = _run(["git", "rev-parse", "--verify", "FETCH_HEAD^{commit}"],
                        cwd=source, timeout=timeout, network=False)
        if verified.returncode == 0 and verified.stdout.decode("ascii", errors="replace").strip() == parent:
            return "parent_sha_verified"
    return "parent_metadata_fetch_failed"


def _fetch_oid_to_source(
    *,
    source: Path, oid: str, timeout: int,
    filesystem: Path, min_free_gib: int,
) -> str:
    if not _disk_ok(filesystem, min_free_gib):
        return "disk_safety_stop"
    try:
        fetched = _run(["git", "cat-file", "-s", oid], cwd=source,
                       timeout=timeout, network=True)
    except subprocess.TimeoutExpired:
        return "object_fetch_timeout"
    if fetched.returncode != 0:
        return "object_fetch_failed"
    length = _offline_blob_size(source, oid, timeout)
    return "blob_materialized" if length is not None else "object_not_verified"


def ordered_work(
    plan: list[dict[str, Any]],
    preferred_repository: str,
) -> list[dict[str, Any]]:
    """One repository at a time, source candidates first, stable across resumes."""
    by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in plan:
        by_repo[row["repository_context"]].append(row)
    order = sorted(by_repo, key=lambda repo: (
        repo != preferred_repository, len(by_repo[repo]), repo
    ))
    return [
        row for repo in order
        for row in sorted(by_repo[repo], key=lambda item: (
            not item["source_extension_candidate"], item["blob_oid"]
        ))
    ]


def _append_journal(handle, entry: dict[str, Any]) -> None:
    handle.write(json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    handle.flush()
    os.fsync(handle.fileno())


def build(
    *,
    missing_plan: Path,
    readiness: Path,
    destination_root: Path,
    output_dir: Path,
    allow_network_and_write: bool,
    min_free_gib: int = 20,
    max_blob_mib: int = 16,
    timeout_seconds: int = 45,
    preferred_repository: str = "github.com/mdadams/jasper",
    max_attempts_this_run: int | None = None,
) -> None:
    if not allow_network_and_write:
        raise ValueError("explicit --allow-network-and-write required")
    if min_free_gib < 1 or max_blob_mib < 1 or max_blob_mib > 32 or timeout_seconds < 1:
        raise ValueError("invalid disk/single-blob/time budget")
    if max_attempts_this_run is not None and max_attempts_this_run < 1:
        raise ValueError("invalid work limit")
    lock = acquire_output_lock(output_dir)
    try:
        manifest = list(iter_jsonl(missing_plan))
        available = list(iter_jsonl(readiness))
        readiness_by_key = {(r["repository_context"], r["blob_oid"]): r for r in available}
        if len(readiness_by_key) != len(available):
            raise ValueError("duplicate readiness key")
        if len(manifest) != len(available):
            raise ValueError("source readiness does not cover all demand rows")
        for row in manifest:
            key = (row["repository_context"], row["blob_oid"])
            if not OID.fullmatch(row["blob_oid"]) or key not in readiness_by_key:
                raise ValueError("invalid/unmatched remediation demand")
            if readiness_by_key[key]["fetch_authorized"]:
                raise ValueError("source readiness must be immutable unauthorised planning input")
        work = ordered_work(manifest, preferred_repository)
        settings = {
            "artifact": ARTIFACT,
            "missing_plan_sha256": sha256_file(missing_plan),
            "source_readiness_sha256": sha256_file(readiness),
            "producer_sha256": sha256_file(Path(__file__)),
            "min_free_gib": min_free_gib,
            "max_blob_mib": max_blob_mib,
            "timeout_seconds": timeout_seconds,
            "preferred_repository": preferred_repository,
            "requested_network_and_object_store_write": True,
            "total_candidate_rows": len(work),
        }
        if output_dir.exists():
            marker = output_dir / "_COMPLETE.json"
            if marker.exists():
                raise FileExistsError("remediation artifact already complete")
            if json.loads((output_dir / "intent.json").read_text()) != settings:
                raise ValueError("cannot resume with changed input or safety settings")
        else:
            if not _disk_ok(destination_root, min_free_gib):
                raise RuntimeError("insufficient free disk to start remediation")
            output_dir.mkdir(parents=True)
            atomic_write_bytes(output_dir / "intent.json", pretty_json_bytes(settings))
        journal_path = output_dir / "attempts.jsonl"
        prior = list(iter_jsonl(journal_path)) if journal_path.exists() else []
        if len(prior) > len(work):
            raise ValueError("journal longer than input demand")
        for j, row in zip(prior, work):
            if (j["repository_context"], j["blob_oid"]) != (row["repository_context"], row["blob_oid"]):
                raise ValueError("journal does not match ordered input prefix")

        attempted = 0
        interrupted = False
        with journal_path.open("a", encoding="utf-8") as journal:
            next_index = len(prior)
            while next_index < len(work):
                if max_attempts_this_run is not None and attempted >= max_attempts_this_run:
                    interrupted = True
                    break
                row = work[next_index]
                repo = row["repository_context"]
                group_end = next_index
                while group_end < len(work) and work[group_end]["repository_context"] == repo:
                    group_end += 1
                group = work[next_index:group_end]
                local = object_store_path(destination_root, repo)
                if not (local / "HEAD").is_file():
                    raise FileNotFoundError(f"unexpected missing destination Git store: {repo}")
                if not _disk_ok(destination_root, min_free_gib):
                    interrupted = True
                    break
                descriptor = readiness_by_key[(repo, group[0]["blob_oid"])]
                urls = descriptor["external_locator_candidates"]
                if urls and not all(isinstance(u, str) and u.startswith("https://") and "@" not in u for u in urls):
                    raise ValueError("untrusted unsafe locator")
                parents = [pid for item in group for pid in item["demanded_parent_commit_ids"]]
                # Use only current, explicit repository locators as access hints;
                # exact parent SHA and exact blob OID are verified before import.
                with tempfile.TemporaryDirectory(prefix=".isolated-blob-fetch-", dir=output_dir) as tmp:
                    scratch = Path(tmp) / "source.git"
                    source_status = "no_access_locator"
                    selected_url = None
                    for index, url in enumerate(urls[:3]):
                        scratch = Path(tmp) / f"source-{index}.git"
                        selected_url = url
                        source_status = _prepare_remote_source(
                            source=scratch, url=url, parent_ids=parents,
                            timeout=timeout_seconds, filesystem=destination_root,
                            min_free_gib=min_free_gib,
                        )
                        if source_status in {"parent_sha_verified", "disk_safety_stop"}:
                            break
                    failures = 0
                    for item in group:
                        if max_attempts_this_run is not None and attempted >= max_attempts_this_run:
                            interrupted = True
                            break
                        if not _disk_ok(destination_root, min_free_gib):
                            interrupted = True
                            break
                        oid = item["blob_oid"]
                        result: dict[str, Any] = {
                            "repository_context": repo, "blob_oid": oid,
                            "priority": item["priority"], "selected_locator": selected_url,
                            "parent_metadata": source_status,
                            "min_free_gib": min_free_gib,
                        }
                        already = _offline_blob_size(local, oid, timeout_seconds)
                        if already is not None:
                            result.update(status="already_present_verified", blob_size_bytes=already)
                        elif source_status != "parent_sha_verified":
                            result.update(status=source_status, blob_size_bytes=None)
                        elif failures >= 3:
                            result.update(status="repository_fetch_retry_exhausted", blob_size_bytes=None)
                        else:
                            fetched = _fetch_oid_to_source(
                                source=scratch, oid=oid, timeout=timeout_seconds,
                                filesystem=destination_root, min_free_gib=min_free_gib,
                            )
                            if fetched != "blob_materialized":
                                failures += 1
                                result.update(status=fetched, blob_size_bytes=None)
                            else:
                                outcome, size = _import_verified_blob(
                                    source=scratch, destination=local, oid=oid,
                                    timeout=timeout_seconds, max_blob_bytes=max_blob_mib * MIB,
                                    min_free_gib=min_free_gib, filesystem=destination_root,
                                )
                                result.update(status=outcome, blob_size_bytes=size)
                        if result["status"] == "disk_safety_stop":
                            interrupted = True
                            break
                        _append_journal(journal, result)
                        attempted += 1
                        next_index += 1
                        if attempted % 20 == 0:
                            print(f"PROGRESS rows={next_index}/{len(work)} free_gib={shutil.disk_usage(destination_root).free / GIB:.2f}", flush=True)
                if interrupted:
                    break

        if next_index == len(work):
            records = list(iter_jsonl(journal_path))
            status = Counter(r["status"] for r in records)
            summary = {
                "artifact": ARTIFACT,
                "schema_version": 1,
                "inputs": settings,
                "contract": {
                    "source_revision_authority": False,
                    "source_occurrence_authority": False,
                    "function_identity_authority": False,
                    "remediation_does_not_resolve_samples": True,
                    "no_primevul_mutations": True,
                    "exact_parent_verified_before_blob_fetch": True,
                    "exact_blob_sha1_verified_before_import": True,
                    "minimal_disk_headroom_gib": min_free_gib,
                    "artifact_means_attempts_complete_not_blob_coverage_complete": True,
                },
                "counts": {
                    "attempts": len(records),
                    "status": dict(sorted(status.items())),
                    "verified_imports": status["imported_verified"],
                },
                "attempts_sha256": sha256_file(journal_path),
                "producer_sha256": sha256_file(Path(__file__)),
            }
            atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
            atomic_write_bytes(output_dir / "_COMPLETE.json", pretty_json_bytes({
                "attempts": len(records),
                "attempts_sha256": sha256_file(journal_path),
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }))
            print(f"COMPLETE attempts={len(records)} verified_imports={status['imported_verified']}", flush=True)
        elif interrupted:
            print(f"PAUSED processed={next_index}/{len(work)} free_gib={shutil.disk_usage(destination_root).free / GIB:.2f}; resumable", flush=True)
    finally:
        lock.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--missing-plan", type=Path, required=True)
    ap.add_argument("--source-readiness", type=Path, required=True)
    ap.add_argument("--destination-root", type=Path, required=True)
    ap.add_argument("--output-dir", type=Path, required=True)
    ap.add_argument("--allow-network-and-write", action="store_true")
    ap.add_argument("--min-free-gib", type=int, default=20)
    ap.add_argument("--max-blob-mib", type=int, default=16)
    ap.add_argument("--timeout-seconds", type=int, default=45)
    ap.add_argument("--preferred-repository", type=str, default="github.com/mdadams/jasper")
    ap.add_argument("--max-attempts-this-run", type=int)
    args = ap.parse_args()
    build(
        missing_plan=args.missing_plan.resolve(),
        readiness=args.source_readiness.resolve(),
        destination_root=args.destination_root.resolve(),
        output_dir=args.output_dir.resolve(),
        allow_network_and_write=args.allow_network_and_write,
        min_free_gib=args.min_free_gib, max_blob_mib=args.max_blob_mib,
        timeout_seconds=args.timeout_seconds,
        preferred_repository=args.preferred_repository,
        max_attempts_this_run=args.max_attempts_this_run,
    )


if __name__ == "__main__":
    main()
