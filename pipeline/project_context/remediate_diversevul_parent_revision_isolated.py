from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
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
        event_pin_ref,
        revision_expression_fetch_spec,
        stored_revision_spec,
    )
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import (
        noninteractive_git_env,
        offline_git_env,
        run_git,
        run_git_offline,
    )
    from pipeline.project_context.remediate_git_acquisition_failures import (
        hardlink_or_copy_object_payloads,
        load_candidate_manifest,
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
        event_pin_ref,
        revision_expression_fetch_spec,
        stored_revision_spec,
    )
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import (
        noninteractive_git_env,
        offline_git_env,
        run_git,
        run_git_offline,
    )
    from pipeline.project_context.remediate_git_acquisition_failures import (
        hardlink_or_copy_object_payloads,
        load_candidate_manifest,
    )


ARTIFACT = {
    "name": "diversevul_parent_revision_isolated_remediation",
    "version": 1,
}
SCHEMA_VERSION = 1
BEHAVIOR_VERSION = 1
PROVENANCE_SCHEMA_VERSION = 1


def resolve_offline(
    store: Path,
    revision: str,
    *,
    timeout_seconds: int,
) -> str | None:
    result = run_git_offline(
        ["git", "rev-parse", "--verify", f"{revision}^{{commit}}"],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    value = result.stdout.strip() if result.returncode == 0 else ""
    if len(value) == 40 and all(c in "0123456789abcdef" for c in value):
        return value
    return None


def pin_parent_revision(
    destination_store: Path,
    revision: str,
    parent_commit_id: str,
    *,
    timeout_seconds: int,
) -> bool:
    pinned = run_git(
        ["git", "update-ref", event_pin_ref(revision), parent_commit_id],
        cwd=destination_store,
        timeout_seconds=timeout_seconds,
    )
    if pinned.returncode != 0:
        return False
    return (
        resolve_offline(
            destination_store,
            stored_revision_spec(revision),
            timeout_seconds=timeout_seconds,
        )
        == parent_commit_id
    )


def missing_snapshot_objects(
    store: Path,
    commit_id: str,
    *,
    timeout_seconds: int,
) -> list[str]:
    result = subprocess.run(
        [
            "git",
            "rev-list",
            "--objects",
            "--missing=print",
            "--no-walk",
            commit_id,
        ],
        cwd=store,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout_seconds,
        check=False,
        env=offline_git_env(),
    )
    if result.returncode != 0:
        raise RuntimeError(
            "offline snapshot missing-object census failed: "
            + result.stderr.decode(errors="replace")[-2000:]
        )
    missing: list[str] = []
    for line in result.stdout.decode("ascii", errors="strict").splitlines():
        if not line.startswith("?"):
            continue
        object_id = line[1:].split(None, 1)[0]
        if object_id:
            missing.append(object_id)
    return sorted(set(missing))


def objects_missing_from_destination(
    destination_store: Path,
    object_ids: list[str],
    *,
    timeout_seconds: int,
) -> list[str]:
    """Check immutable objects offline in one batch; never use shallow alternates."""
    if not object_ids:
        return []
    result = subprocess.run(
        ["git", "cat-file", "--batch-check"],
        cwd=destination_store,
        input=("\n".join(object_ids) + "\n").encode("ascii"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout_seconds,
        check=False,
        env=offline_git_env(),
    )
    if result.returncode != 0:
        raise RuntimeError("offline destination object probe failed: " + result.stderr.decode(errors="replace")[-1000:])
    lines = result.stdout.decode("ascii").splitlines()
    if len(lines) != len(object_ids):
        raise RuntimeError("destination object probe returned incomplete result")
    absent = []
    for oid, line in zip(object_ids, lines):
        if line == f"{oid} missing":
            absent.append(oid)
        elif not line.startswith(oid + " "):
            raise RuntimeError("destination object probe yielded unexpected response")
    return absent


def materialize_promisor_objects(
    store: Path,
    object_ids: list[str],
    *,
    timeout_seconds: int,
) -> tuple[bool, str]:
    if not object_ids:
        return True, ""
    payload = ("\n".join(object_ids) + "\n").encode("ascii")
    result = subprocess.run(
        ["git", "cat-file", "--batch"],
        cwd=store,
        input=payload,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=timeout_seconds,
        check=False,
        env=noninteractive_git_env(),
    )
    return result.returncode == 0, result.stderr.decode(errors="replace")[-2000:]


def fetch_parent_metadata(
    *,
    source_store: Path,
    clone_url: str,
    revision: str,
    expected_parent: str,
    timeout_seconds: int,
) -> tuple[bool, dict[str, Any]]:
    spec = revision_expression_fetch_spec(revision)
    if spec is None:
        return False, {"status": "unsupported_revision_expression"}
    base_revision, fetch_depth = spec

    run_git(
        ["git", "remote", "remove", "origin"],
        cwd=source_store,
        timeout_seconds=timeout_seconds,
    )
    remote = run_git(
        ["git", "remote", "add", "origin", clone_url],
        cwd=source_store,
        timeout_seconds=timeout_seconds,
    )
    if remote.returncode != 0:
        return False, {
            "status": "remote_failed",
            "stderr_tail": remote.stderr.splitlines()[-8:],
        }
    run_git(
        ["git", "config", "remote.origin.promisor", "true"],
        cwd=source_store,
        timeout_seconds=timeout_seconds,
    )
    run_git(
        ["git", "config", "remote.origin.partialclonefilter", "blob:none"],
        cwd=source_store,
        timeout_seconds=timeout_seconds,
    )

    fetched = run_git(
        [
            "git",
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "fetch",
            "-q",
            "--filter=blob:none",
            "--depth",
            str(fetch_depth),
            "origin",
            base_revision,
        ],
        cwd=source_store,
        timeout_seconds=timeout_seconds,
    )
    if fetched.returncode != 0:
        return False, {
            "status": "metadata_fetch_failed",
            "stderr_tail": fetched.stderr.splitlines()[-8:],
        }

    parent = resolve_offline(
        source_store,
        f"FETCH_HEAD~{fetch_depth - 1}",
        timeout_seconds=timeout_seconds,
    )
    if parent != expected_parent:
        return False, {
            "status": "parent_mismatch",
            "resolved_parent_commit_id": parent,
        }
    return True, {
        "status": "metadata_fetched",
        "resolved_parent_commit_id": parent,
    }


def remediate_row(
    *,
    plan_row: dict[str, Any],
    candidate_rows: list[dict[str, Any]],
    cache_root: Path,
    timeout_seconds: int,
) -> dict[str, Any]:
    repo = plan_row["repository_context"]
    revision = plan_row["event_commit_id"]
    expected_parent = plan_row["parent_commit_id"]
    destination_store = object_store_path(cache_root, repo)

    base = {
        "repository_context": repo,
        "event_commit_id": revision,
        "parent_commit_id": expected_parent,
        "sample_count": int(plan_row.get("sample_count", 0)),
        "semantic_authority": False,
        "source_identity_authority": False,
    }

    resolved = resolve_offline(
        destination_store,
        stored_revision_spec(revision),
        timeout_seconds=timeout_seconds,
    )
    if resolved == expected_parent:
        return {**base, "status": "already_available"}

    parent_present = resolve_offline(
        destination_store,
        expected_parent,
        timeout_seconds=timeout_seconds,
    )
    if parent_present == expected_parent:
        if pin_parent_revision(
            destination_store,
            revision,
            expected_parent,
            timeout_seconds=timeout_seconds,
        ):
            return {**base, "status": "pinned_existing_parent"}
        return {**base, "status": "existing_parent_pin_failed"}

    if not candidate_rows:
        return {**base, "status": "candidate_missing"}

    attempts: list[dict[str, Any]] = []
    work_parent = cache_root.parent
    work_parent.mkdir(parents=True, exist_ok=True)

    for candidate in candidate_rows:
        if candidate.get("transport", "git") != "git":
            continue
        clone_url = candidate["clone_url"]
        with tempfile.TemporaryDirectory(
            prefix=".parent-isolated.",
            dir=str(work_parent),
        ) as tmp:
            source_store = Path(tmp) / "source.git"
            initialized = run_git(
                ["git", "init", "--bare", "-q", str(source_store)],
                cwd=Path(tmp),
                timeout_seconds=timeout_seconds,
            )
            if initialized.returncode != 0:
                attempts.append(
                    {
                        "clone_url": clone_url,
                        "status": "source_store_init_failed",
                    }
                )
                continue

            ok, evidence = fetch_parent_metadata(
                source_store=source_store,
                clone_url=clone_url,
                revision=revision,
                expected_parent=expected_parent,
                timeout_seconds=timeout_seconds,
            )
            attempts.append(
                {
                    "clone_url": clone_url,
                    "provenance": candidate.get("provenance"),
                    "discovery_basis": candidate.get("discovery_basis"),
                    **evidence,
                }
            )
            if not ok:
                continue

            # The source is a clean isolated store, with NO alternates to the
            # existing shallow destination. Reuse destination objects only by
            # checking exact object IDs offline; fetch only truly absent blobs.
            missing_source = missing_snapshot_objects(
                source_store, expected_parent, timeout_seconds=timeout_seconds
            )
            missing_destination = objects_missing_from_destination(
                destination_store, missing_source, timeout_seconds=timeout_seconds
            )
            materialized, lazy_stderr = materialize_promisor_objects(
                source_store, missing_destination,
                timeout_seconds=max(timeout_seconds, 300),
            )
            if not materialized:
                attempts[-1].update({
                    "status": "blob_materialization_failed",
                    "missing_blob_count_before": len(missing_destination),
                    "stderr_tail": lazy_stderr.splitlines()[-8:],
                })
                continue
            transferred = hardlink_or_copy_object_payloads(
                source_store, destination_store
            )

            if (
                resolve_offline(
                    destination_store,
                    expected_parent,
                    timeout_seconds=timeout_seconds,
                )
                != expected_parent
            ):
                attempts[-1]["status"] = "parent_missing_after_import"
                continue

            destination_missing = missing_snapshot_objects(
                destination_store,
                expected_parent,
                timeout_seconds=timeout_seconds,
            )
            if destination_missing:
                attempts[-1].update(
                    {
                        "status": "destination_blob_closure_incomplete",
                        "destination_missing_blob_count": len(destination_missing),
                    }
                )
                continue

            if not pin_parent_revision(
                destination_store,
                revision,
                expected_parent,
                timeout_seconds=timeout_seconds,
            ):
                attempts[-1]["status"] = "parent_pin_failed"
                continue

            attempts[-1].update(
                {
                    "status": "verified_and_imported",
                    "missing_blob_count_before": len(missing_destination),
                    "object_payloads_transferred": transferred,
                }
            )
            return {
                **base,
                "status": "isolated_remediated",
                "selected_access_clone_url": clone_url,
                "missing_blob_count_before": len(missing_destination),
                "object_payloads_transferred": transferred,
                "attempts": attempts,
            }

    return {**base, "status": "isolated_remediation_failed", "attempts": attempts}


def build(
    *,
    plan_path: Path,
    candidate_manifest_path: Path,
    cache_root: Path,
    output_dir: Path,
    timeout_seconds: int,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if timeout_seconds < 1:
        raise ValueError("timeout_seconds must be >= 1")

    candidates = load_candidate_manifest(candidate_manifest_path)
    plan_rows = [
        row
        for row in iter_jsonl(plan_path)
        if row["repository_context"] in candidates
    ]
    plan_rows.sort(
        key=lambda row: (row["repository_context"], row["event_commit_id"])
    )

    rows: list[dict[str, Any]] = []
    for plan_row in plan_rows:
        rows.append(
            remediate_row(
                plan_row=plan_row,
                candidate_rows=candidates.get(
                    plan_row["repository_context"], []
                ),
                cache_root=cache_root,
                timeout_seconds=timeout_seconds,
            )
        )

    output_dir.mkdir(parents=True)
    rows_path = output_dir / "parent_revision_isolated_remediation.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    status = Counter(row["status"] for row in rows)

    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "behavior": {"version": BEHAVIOR_VERSION},
        "contract": {
            "operational_remediation_only": True,
            "semantic_authority": False,
            "source_identity_authority": False,
            "candidate_locators_are_access_evidence_only": True,
            "exact_parent_commit_verification_required": True,
            "revision_expression_pin_is_verified_offline": True,
            "partial_fetch_uses_blob_none": True,
            "destination_objects_are_read_only_alternate_during_census": True,
            "only_missing_parent_blobs_may_be_lazy_materialized": True,
            "destination_blob_closure_is_verified_offline_before_success": True,
            "immutable_object_transfer_reuses_d302_helper": True,
            "git_auto_maintenance_disabled_for_partial_fetch": True,
        },
        "selection": {
            "timeout_seconds": timeout_seconds,
            "candidate_repository_count": len(candidates),
        },
        "counts": {
            "rows": count,
            "samples": sum(int(row["sample_count"]) for row in rows),
            "repositories": len(
                {row["repository_context"] for row in rows}
            ),
            "status": dict(sorted(status.items())),
            "successful_rows": sum(
                row["status"]
                in {
                    "already_available",
                    "pinned_existing_parent",
                    "isolated_remediated",
                }
                for row in rows
            ),
            "successful_samples": sum(
                int(row["sample_count"])
                for row in rows
                if row["status"]
                in {
                    "already_available",
                    "pinned_existing_parent",
                    "isolated_remediated",
                }
            ),
            "missing_blobs_materialized": sum(
                int(row.get("missing_blob_count_before", 0)) for row in rows
            ),
            "object_payloads_transferred": sum(
                int(row.get("object_payloads_transferred", 0)) for row in rows
            ),
        },
        "inputs": {
            "plan_sha256": sha256_file(plan_path),
            "candidate_manifest_sha256": sha256_file(candidate_manifest_path),
        },
        "rows_sha256": rows_sha,
    }
    provenance = {
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "producer_sources": {
            "producer_sha256": sha256_file(Path(__file__)),
            "object_transfer_helper_sha256": sha256_file(
                Path(hardlink_or_copy_object_payloads.__code__.co_filename)
            ),
            "revision_helper_sha256": sha256_file(
                Path(event_pin_ref.__code__.co_filename)
            ),
        },
    }

    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "provenance.json", pretty_json_bytes(provenance)
    )
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "rows": count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
                "provenance_sha256": sha256_file(
                    output_dir / "provenance.json"
                ),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--candidate-manifest", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    args = parser.parse_args()
    build(
        plan_path=args.plan.resolve(),
        candidate_manifest_path=args.candidate_manifest.resolve(),
        cache_root=args.cache_root.resolve(),
        output_dir=args.output_dir.resolve(),
        timeout_seconds=args.timeout_seconds,
    )


if __name__ == "__main__":
    main()
