from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.acquire_git_commits import (
        acquire_repository_rows,
        ensure_bare_store,
    )
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import run_git, run_git_offline
    from pipeline.project_context.seed_git_object_store_core import (
        iter_immutable_object_payloads,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.acquire_git_commits import (
        acquire_repository_rows,
        ensure_bare_store,
    )
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import run_git, run_git_offline
    from pipeline.project_context.seed_git_object_store_core import (
        iter_immutable_object_payloads,
    )


ARTIFACT = {"name": "git_acquisition_remediation", "version": 1}
SCHEMA_VERSION = 1
MANIFEST_NAME = "diversevul_git_remediation_candidates"


def semantic_key(row: dict[str, Any]) -> tuple[str, str]:
    return row["repository_context"], row["event_commit_id"]


def load_candidate_manifest(path: Path) -> dict[str, list[dict[str, Any]]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if raw.get("schema_version") != 1 or raw.get("name") != MANIFEST_NAME:
        raise ValueError("unsupported remediation candidate manifest")
    contract = raw.get("contract") or {}
    if contract.get("semantic_authority") is not False:
        raise ValueError("remediation candidates must not have semantic authority")
    if contract.get("exact_commit_verification_required") is not True:
        raise ValueError("candidate manifest must require exact commit verification")

    by_repo: dict[str, list[dict[str, Any]]] = {}
    for entry in raw.get("entries", []):
        repo = entry.get("repository_context")
        if not isinstance(repo, str) or not repo:
            raise ValueError("candidate entry missing repository_context")
        if repo in by_repo:
            raise ValueError(f"duplicate candidate repository_context: {repo}")
        candidates = entry.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise ValueError(f"candidate entry has no candidates: {repo}")
        seen: set[str] = set()
        normalized: list[dict[str, Any]] = []
        for candidate in candidates:
            transport = candidate.get("transport", "git")
            provenance = candidate.get("provenance")
            basis = candidate.get("discovery_basis")
            if transport not in {"git", "software_heritage_git_bare"}:
                raise ValueError(f"unsupported remediation transport for {repo}: {transport}")
            if not all(
                isinstance(value, str) and value for value in (provenance, basis)
            ):
                raise ValueError(f"invalid candidate metadata for {repo}")

            clone_url = candidate.get("clone_url")
            swhid = candidate.get("swhid")
            identity = None
            if transport == "git":
                if not isinstance(clone_url, str) or not clone_url:
                    raise ValueError(f"git candidate missing clone_url for {repo}")
                identity = f"git:{clone_url}"
            else:
                if not isinstance(swhid, str) or re.fullmatch(
                    r"swh:1:rev:[0-9a-f]{40}", swhid
                ) is None:
                    raise ValueError(f"invalid Software Heritage revision SWHID for {repo}")
                identity = f"swh:{swhid}"
            if identity in seen:
                raise ValueError(f"duplicate candidate for {repo}: {identity}")
            seen.add(identity)

            fetch_ref = candidate.get("fetch_ref")
            history_depth = candidate.get("history_depth")
            if fetch_ref is not None and (
                not isinstance(fetch_ref, str) or not fetch_ref
            ):
                raise ValueError(f"invalid fetch_ref for {repo}")
            if history_depth is not None and (
                not isinstance(history_depth, int) or history_depth < 1
            ):
                raise ValueError(f"invalid history_depth for {repo}")
            if fetch_ref is not None and history_depth is None:
                raise ValueError(f"fetch_ref requires history_depth for {repo}")
            if transport != "git" and (fetch_ref is not None or history_depth is not None):
                raise ValueError(
                    f"fetch_ref/history_depth are only valid for git candidates: {repo}"
                )
            normalized.append(
                {
                    "transport": transport,
                    "provenance": provenance,
                    "discovery_basis": basis,
                    **({"clone_url": clone_url} if clone_url is not None else {}),
                    **({"swhid": swhid} if swhid is not None else {}),
                    **({"fetch_ref": fetch_ref} if fetch_ref is not None else {}),
                    **(
                        {"history_depth": history_depth}
                        if history_depth is not None
                        else {}
                    ),
                }
            )
        by_repo[repo] = normalized
    return by_repo


def load_failures(path: Path) -> dict[str, list[dict[str, Any]]]:
    by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen: set[tuple[str, str]] = set()
    for row in iter_jsonl(path):
        key = semantic_key(row)
        if key in seen:
            raise ValueError(f"duplicate failure semantic key: {key}")
        seen.add(key)
        by_repo[key[0]].append(row)
    for rows in by_repo.values():
        rows.sort(key=lambda row: row["event_commit_id"])
    return dict(by_repo)


def load_plan(path: Path) -> dict[tuple[str, str], dict[str, Any]]:
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for row in iter_jsonl(path):
        key = semantic_key(row)
        if key in rows:
            raise ValueError(f"duplicate plan semantic key: {key}")
        rows[key] = row
    return rows


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_bare_repository(root: Path) -> Path:
    if (root / "HEAD").is_file() and (root / "objects").is_dir():
        return root
    matches = [
        path
        for path in root.rglob("*")
        if path.is_dir()
        and (path / "HEAD").is_file()
        and (path / "objects").is_dir()
    ]
    if len(matches) != 1:
        raise ValueError(
            f"expected exactly one bare repository in archive, found {len(matches)}"
        )
    return matches[0]


def hardlink_or_copy_object_payloads(source_store: Path, destination_store: Path) -> int:
    linked_or_copied = 0
    source_objects = source_store / "objects"
    destination_objects = destination_store / "objects"
    for source in iter_immutable_object_payloads(source_objects):
        relative = source.relative_to(source_objects)
        destination = destination_objects / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            continue
        try:
            os.link(source, destination)
        except OSError:
            shutil.copy2(source, destination)
        linked_or_copied += 1
    return linked_or_copied


def acquire_via_software_heritage(
    *,
    repository_context: str,
    commit_ids: list[str],
    candidate: dict[str, Any],
    cache_root: Path,
    timeout_seconds: int,
    archive_wait_seconds: int,
) -> tuple[list[str], dict[str, int], dict[str, int], dict[str, Any]]:
    swhid = candidate["swhid"]
    status_url = (
        "https://archive.softwareheritage.org/api/1/vault/git-bare/"
        f"{swhid}/"
    )
    headers = {
        "User-Agent": "primevul-research",
        "Accept": "application/json",
    }
    deadline = time.monotonic() + archive_wait_seconds
    requested = False
    status_payload: dict[str, Any] | None = None

    while True:
        request = urllib.request.Request(status_url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
                status_payload = json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                return [], {"archive_http_error": len(commit_ids)}, {
                    f"http_{exc.code}": 1
                }, {"swhid": swhid}
            post = urllib.request.Request(
                status_url,
                method="POST",
                headers=headers,
            )
            with urllib.request.urlopen(post, timeout=timeout_seconds) as response:
                status_payload = json.load(response)
            requested = True

        status = status_payload.get("status")
        if status == "done":
            break
        if status == "failed":
            return [], {"archive_cook_failed": len(commit_ids)}, {
                "archive_cook_failed": 1
            }, {
                "swhid": swhid,
                "archive_status": status,
                "archive_progress_message": status_payload.get("progress_message"),
            }
        if time.monotonic() >= deadline:
            return [], {"archive_not_ready": len(commit_ids)}, {
                "archive_wait_timeout": 1
            }, {
                "swhid": swhid,
                "archive_status": status,
                "archive_progress_message": status_payload.get("progress_message"),
            }
        time.sleep(min(10, max(1, archive_wait_seconds)))

    fetch_url = status_payload.get("fetch_url")
    if not isinstance(fetch_url, str) or not fetch_url:
        raise ValueError(f"Software Heritage vault response lacks fetch_url: {swhid}")

    work_parent = cache_root.parent
    work_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=".swh-git-bare.",
        dir=str(work_parent),
    ) as tmp:
        work = Path(tmp)
        archive_path = work / "archive.tar"
        request = urllib.request.Request(
            fetch_url,
            headers={"User-Agent": "primevul-research"},
        )
        with urllib.request.urlopen(request, timeout=max(timeout_seconds, 300)) as response:
            with archive_path.open("wb") as handle:
                shutil.copyfileobj(response, handle)

        archive_sha256 = sha256_path(archive_path)
        extract_root = work / "extract"
        extract_root.mkdir()
        with tarfile.open(archive_path, "r:*") as archive:
            archive.extractall(extract_root, filter="data")
        source_store = find_bare_repository(extract_root)

        source_verified = []
        for commit_id in commit_ids:
            check = run_git_offline(
                ["git", "cat-file", "-e", f"{commit_id}^{{commit}}"],
                cwd=source_store,
                timeout_seconds=timeout_seconds,
            )
            if check.returncode == 0:
                source_verified.append(commit_id)

        destination_store = object_store_path(cache_root, repository_context)
        if not ensure_bare_store(destination_store, timeout_seconds):
            return [], {"git_init_failed": len(commit_ids)}, {}, {
                "swhid": swhid,
                "archive_sha256": archive_sha256,
            }
        hardlink_or_copy_object_payloads(source_store, destination_store)

        verified = []
        result_status = Counter()
        for commit_id in commit_ids:
            check = run_git_offline(
                ["git", "cat-file", "-e", f"{commit_id}^{{commit}}"],
                cwd=destination_store,
                timeout_seconds=timeout_seconds,
            )
            if check.returncode != 0:
                result_status["commit_missing_after_archive_import"] += 1
                continue
            pinned = run_git(
                [
                    "git",
                    "update-ref",
                    f"refs/remediation/events/{commit_id}",
                    commit_id,
                ],
                cwd=destination_store,
                timeout_seconds=timeout_seconds,
            )
            if pinned.returncode != 0:
                result_status["ref_pin_failed"] += 1
                continue
            verified.append(commit_id)
            result_status["fetched_via_software_heritage"] += 1

        return (
            sorted(verified),
            dict(sorted(result_status.items())),
            {"archive_ready": 1},
            {
                "swhid": swhid,
                "archive_status": "done",
                "archive_sha256": archive_sha256,
                "archive_requested_by_this_run": requested,
                "source_archive_verified_commit_count": len(source_verified),
            },
        )


def acquire_via_fetch_ref(
    *,
    repository_context: str,
    commit_ids: list[str],
    candidate: dict[str, Any],
    cache_root: Path,
    timeout_seconds: int,
) -> tuple[list[str], dict[str, int], dict[str, int]]:
    store = object_store_path(cache_root, repository_context)
    if not ensure_bare_store(store, timeout_seconds):
        return [], {"git_init_failed": len(commit_ids)}, {}

    present: set[str] = set()
    for commit_id in commit_ids:
        result = run_git_offline(
            ["git", "cat-file", "-e", f"{commit_id}^{{commit}}"],
            cwd=store,
            timeout_seconds=timeout_seconds,
        )
        if result.returncode == 0:
            present.add(commit_id)

    missing = [commit_id for commit_id in commit_ids if commit_id not in present]
    result_status = Counter({"present": len(present)}) if present else Counter()
    attempt_status = Counter()
    if not missing:
        return sorted(present), dict(sorted(result_status.items())), {}

    run_git(
        ["git", "remote", "remove", "remediation"],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    remote = run_git(
        ["git", "remote", "add", "remediation", candidate["clone_url"]],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    if remote.returncode != 0:
        attempt_status["remote_failed"] += 1
        result_status["fetch_failed"] += len(missing)
        return sorted(present), dict(sorted(result_status.items())), dict(
            sorted(attempt_status.items())
        )

    fetched = run_git(
        [
            "git",
            "fetch",
            "-q",
            "--depth",
            str(candidate["history_depth"]),
            "remediation",
            candidate["fetch_ref"],
        ],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    if fetched.returncode != 0:
        attempt_status["fetch_ref_failed"] += 1
        result_status["fetch_failed"] += len(missing)
        return sorted(present), dict(sorted(result_status.items())), dict(
            sorted(attempt_status.items())
        )

    attempt_status["fetch_ref_ok"] += 1
    verified = set(present)
    for commit_id in missing:
        check = run_git_offline(
            ["git", "cat-file", "-e", f"{commit_id}^{{commit}}"],
            cwd=store,
            timeout_seconds=timeout_seconds,
        )
        if check.returncode != 0:
            result_status["commit_missing_after_ref_fetch"] += 1
            continue
        pinned = run_git(
            [
                "git",
                "update-ref",
                f"refs/remediation/events/{commit_id}",
                commit_id,
            ],
            cwd=store,
            timeout_seconds=timeout_seconds,
        )
        if pinned.returncode != 0:
            result_status["ref_pin_failed"] += 1
            continue
        verified.add(commit_id)
        result_status["fetched_via_ref"] += 1

    return (
        sorted(verified),
        dict(sorted(result_status.items())),
        dict(sorted(attempt_status.items())),
    )


def build(
    *,
    failure_path: Path,
    plan_path: Path,
    candidate_manifest_path: Path,
    cache_root: Path,
    output_dir: Path,
    timeout_seconds: int,
    batch_size: int,
    archive_wait_seconds: int,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)

    failures = load_failures(failure_path)
    plan = load_plan(plan_path)
    candidates_by_repo = load_candidate_manifest(candidate_manifest_path)

    unknown = sorted(set(candidates_by_repo) - set(failures))
    if unknown:
        raise ValueError(f"candidate manifest contains repositories without failures: {unknown}")

    output_rows: list[dict[str, Any]] = []
    verified_keys: set[tuple[str, str]] = set()
    repositories_with_candidates = 0
    repositories_fully_remediated = 0
    repositories_partially_remediated = 0

    for repo in sorted(failures):
        failure_rows = failures[repo]
        candidate_rows = candidates_by_repo.get(repo, [])
        if not candidate_rows:
            continue
        repositories_with_candidates += 1

        failed_commits = [row["event_commit_id"] for row in failure_rows]
        unresolved = set(failed_commits)
        candidate_evidence: list[dict[str, Any]] = []

        for candidate in candidate_rows:
            if not unresolved:
                break
            request_rows = []
            for commit in sorted(unresolved):
                plan_row = plan.get((repo, commit))
                if plan_row is None:
                    raise ValueError(f"failure row missing from plan: {(repo, commit)}")
                request_rows.append(
                    {
                        "repository_context": repo,
                        "event_commit_id": commit,
                        "sample_count": int(plan_row.get("sample_count", 0)),
                        "access_clone_candidates": (
                            [candidate["clone_url"]]
                            if candidate["transport"] == "git"
                            else []
                        ),
                    }
                )

            extra_evidence: dict[str, Any] = {}
            if candidate["transport"] == "software_heritage_git_bare":
                (
                    verified,
                    status_dict,
                    attempt_dict,
                    extra_evidence,
                ) = acquire_via_software_heritage(
                    repository_context=repo,
                    commit_ids=sorted(unresolved),
                    candidate=candidate,
                    cache_root=cache_root,
                    timeout_seconds=timeout_seconds,
                    archive_wait_seconds=archive_wait_seconds,
                )
            elif "fetch_ref" in candidate:
                verified, status_dict, attempt_dict = acquire_via_fetch_ref(
                    repository_context=repo,
                    commit_ids=sorted(unresolved),
                    candidate=candidate,
                    cache_root=cache_root,
                    timeout_seconds=timeout_seconds,
                )
            else:
                results = acquire_repository_rows(
                    request_rows,
                    cache_root,
                    timeout_seconds,
                    batch_size,
                    reachable_history_depth=0,
                )
                status = Counter(result["status"] for result in results)
                verified = sorted(
                    result["event_commit_id"]
                    for result in results
                    if result["status"] in {"present", "fetched"}
                )
                attempt_status = Counter()
                for result in results:
                    for attempt in result.get("fetch_attempts", []):
                        value = attempt.get("status")
                        if value:
                            attempt_status[str(value)] += 1
                status_dict = dict(sorted(status.items()))
                attempt_dict = dict(sorted(attempt_status.items()))

            newly_verified = [commit for commit in verified if commit in unresolved]
            for commit in newly_verified:
                unresolved.remove(commit)
                verified_keys.add((repo, commit))

            candidate_evidence.append(
                {
                    **candidate,
                    "requested_commit_count": len(request_rows),
                    "verified_commit_count": len(verified),
                    "newly_verified_commit_count": len(newly_verified),
                    "verified_event_commit_ids": verified,
                    "result_status": status_dict,
                    "attempt_status": attempt_dict,
                    **extra_evidence,
                }
            )

        remediated = sorted(set(failed_commits) - unresolved)
        unresolved_sorted = sorted(unresolved)
        if not unresolved_sorted:
            decision = "verified_all_failed_commits"
            repositories_fully_remediated += 1
        elif remediated:
            decision = "verified_partial_failed_commits"
            repositories_partially_remediated += 1
        else:
            decision = "no_candidate_verified"

        output_rows.append(
            {
                "repository_context": repo,
                "failure_classes": sorted(
                    {str(row["failure_class"]) for row in failure_rows}
                ),
                "failed_commit_count": len(failed_commits),
                "failed_event_commit_ids": failed_commits,
                "remediated_commit_count": len(remediated),
                "remediated_event_commit_ids": remediated,
                "unresolved_commit_count": len(unresolved_sorted),
                "unresolved_event_commit_ids": unresolved_sorted,
                "candidate_evidence": candidate_evidence,
                "decision": decision,
                "semantic_authority": False,
            }
        )

    output_rows.sort(key=lambda row: row["repository_context"])
    output_dir.mkdir(parents=True)
    rows_path = output_dir / "git_acquisition_remediation.jsonl"
    count, rows_sha = write_jsonl(rows_path, output_rows)

    failure_key_count = sum(len(rows) for rows in failures.values())
    candidate_key_count = sum(
        len(failures[repo]) for repo in candidates_by_repo if repo in failures
    )
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "semantic_key": ["repository_context", "event_commit_id"],
            "candidate_locators_are_access_evidence_only": True,
            "candidate_locators_have_no_repository_identity_authority": True,
            "exact_commit_verification_required": True,
            "candidate_specific_fetch_ref_may_be_used_as_transport_only": True,
            "software_heritage_git_bare_may_be_used_as_archival_transport_only": True,
            "verification_populates_existing_dataset_object_store": True,
            "candidate_manifest_is_explicit_versioned_input": True,
            "public_repository_mirror_registry_is_not_modified": True,
            "absolute_cache_paths_not_materialized": True,
        },
        "counts": {
            "failure_rows_input": failure_key_count,
            "failure_repositories_input": len(failures),
            "repositories_with_candidates": repositories_with_candidates,
            "failure_rows_with_candidate_coverage": candidate_key_count,
            "repositories_fully_remediated": repositories_fully_remediated,
            "repositories_partially_remediated": repositories_partially_remediated,
            "verified_failure_rows": len(verified_keys),
            "unresolved_failure_rows_with_candidates": candidate_key_count
            - len(verified_keys),
            "artifact_rows": count,
        },
        "inputs": {
            "failure_classification_sha256": sha256_file(failure_path),
            "plan_sha256": sha256_file(plan_path),
            "candidate_manifest_sha256": sha256_file(candidate_manifest_path),
        },
        "producer_sources": {
            "remediator_sha256": sha256_file(Path(__file__)),
            "acquirer_sha256": sha256_file(
                Path(acquire_repository_rows.__code__.co_filename)
            ),
        },
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "rows": count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--failure-classification", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--candidate-manifest", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--archive-wait-seconds", type=int, default=900)
    args = parser.parse_args()

    build(
        failure_path=args.failure_classification.resolve(),
        plan_path=args.plan.resolve(),
        candidate_manifest_path=args.candidate_manifest.resolve(),
        cache_root=args.cache_root.resolve(),
        output_dir=args.output_dir.resolve(),
        timeout_seconds=args.timeout_seconds,
        batch_size=args.batch_size,
        archive_wait_seconds=args.archive_wait_seconds,
    )


if __name__ == "__main__":
    main()
