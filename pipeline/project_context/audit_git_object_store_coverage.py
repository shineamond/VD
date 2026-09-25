from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path

try:
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.acquire_git_commits import (
        stored_revision_spec, validate_ref_namespace,
    )
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import run_git_offline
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
    from pipeline.output_lock import acquire_output_lock
    from pipeline.project_context.acquire_git_commits import (
        stored_revision_spec, validate_ref_namespace,
    )
    from pipeline.project_context.checkout_clusters import object_store_path
    from pipeline.project_context.git_subprocess import run_git_offline

ARTIFACT = {"name": "git_object_store_coverage_audit", "version": 2}
SCHEMA_VERSION = 2
_EXACT_COMMIT_RE = re.compile(r"[0-9a-f]{40}")


def resolve_commit_id_offline(
    revision: str, store: Path, timeout_seconds: int
) -> str | None:
    resolved = run_git_offline(
        ["git", "rev-parse", "--verify", f"{revision}^{{commit}}"],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    if resolved.returncode != 0:
        return None
    commit_id = resolved.stdout.strip()
    return commit_id if _EXACT_COMMIT_RE.fullmatch(commit_id) else None


def audit_row(
    row: dict,
    *,
    cache_root: Path,
    timeout_seconds: int,
    ref_namespace: str = "primevul",
) -> dict:
    repository = row["repository_context"]
    revision = row["event_commit_id"]
    store = object_store_path(cache_root, repository)
    relative_store = store.relative_to(cache_root).as_posix()
    base = {
        "repository_context": repository,
        "event_commit_id": revision,
        "sample_count": int(row.get("sample_count", 0)),
        "object_store_key": relative_store,
    }
    if not (store / "HEAD").is_file():
        return {
            **base,
            "status": "object_store_missing",
            "resolved_commit_id": None,
        }
    resolved = resolve_commit_id_offline(
        stored_revision_spec(revision, ref_namespace), store, timeout_seconds
    )
    if resolved is None:
        return {**base, "status": "commit_missing", "resolved_commit_id": None}
    return {**base, "status": "available", "resolved_commit_id": resolved}


def build_audit(
    *,
    plan_path: Path,
    cache_root: Path,
    output_dir: Path,
    timeout_seconds: int,
    require_all_available: bool = False,
    ref_namespace: str = "primevul",
) -> None:
    validate_ref_namespace(ref_namespace)
    lock = acquire_output_lock(output_dir)
    try:
        if output_dir.exists():
            raise FileExistsError(output_dir)
        rows = [
            audit_row(
                row,
                cache_root=cache_root,
                timeout_seconds=timeout_seconds,
                ref_namespace=ref_namespace,
            )
            for row in iter_jsonl(plan_path)
        ]
        rows.sort(key=lambda row: (row["repository_context"], row["event_commit_id"]))
        status = Counter(row["status"] for row in rows)
        if require_all_available and status != Counter({"available": len(rows)}):
            raise RuntimeError(
                f"object-store coverage incomplete: {dict(sorted(status.items()))}"
            )

        output_dir.mkdir(parents=True)
        rows_path = output_dir / "git_object_store_coverage.jsonl"
        row_count, rows_sha = write_jsonl(rows_path, rows)
        summary = {
            "schema_version": SCHEMA_VERSION,
            "artifact": ARTIFACT,
            "contract": {
                "read_only_object_store_audit": True,
                "network_transport_hard_disabled": True,
                "lazy_fetch_hard_disabled": True,
                "semantic_key": ["repository_context", "event_commit_id"],
                "object_store_key_is_relative_runtime_locator": True,
                "absolute_cache_root_not_materialized_in_rows": True,
                "fetched_vs_present_is_not_semantic_state": True,
                "available_requires_local_commit_resolution": True,
                "revision_expressions_use_acquisition_pinned_refs": True,
                "audit_has_no_source_identity_authority": True,
            },
            "selection": {"timeout_seconds": timeout_seconds},
            "counts": {
                "rows": row_count,
                "repositories": len({row["repository_context"] for row in rows}),
                "samples_covered": sum(row["sample_count"] for row in rows),
                "status": dict(sorted(status.items())),
            },
            "inputs": {"plan_sha256": sha256_file(plan_path)},
            "producer_sources": {
                "builder_sha256": sha256_file(Path(__file__)),
                "revision_spec_helper_sha256": sha256_file(
                    Path(stored_revision_spec.__code__.co_filename)
                ),
                "object_store_locator_sha256": sha256_file(
                    Path(object_store_path.__code__.co_filename)
                ),
                "offline_git_helper_sha256": sha256_file(
                    Path(run_git_offline.__code__.co_filename)
                ),
            },
            "rows_sha256": rows_sha,
        }
        atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
        atomic_write_bytes(
            output_dir / "_COMPLETE.json",
            pretty_json_bytes(
                {
                    "rows": row_count,
                    "rows_sha256": rows_sha,
                    "summary_sha256": sha256_file(output_dir / "summary.json"),
                }
            ),
        )
    finally:
        lock.close()



def verify_existing(
    directory: Path, plan: Path, *, require_all_available: bool = False,
) -> dict:
    """Check frozen coverage and its original plan without Git or regeneration."""
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"Git coverage directory absent or symlink: {directory}")
    required = {"git_object_store_coverage.jsonl", "summary.json", "_COMPLETE.json"}
    actual = {
        p.relative_to(directory).as_posix() for p in directory.rglob("*")
        if p.is_file() or p.is_symlink()
    }
    if actual != required or any(p.is_symlink() for p in directory.rglob("*")):
        raise ValueError("Git coverage artifact has unexpected files")
    complete = json.loads((directory / "_COMPLETE.json").read_text())
    summary = json.loads((directory / "summary.json").read_text())
    if (
        summary.get("artifact") != ARTIFACT
        or summary.get("schema_version") != SCHEMA_VERSION
        or summary.get("inputs", {}).get("plan_sha256") != sha256_file(plan)
    ):
        raise ValueError("Git coverage contract or plan identity mismatch")
    contract = summary.get("contract", {})
    if not all(contract.get(key) is True for key in (
        "read_only_object_store_audit",
        "network_transport_hard_disabled",
        "lazy_fetch_hard_disabled",
        "audit_has_no_source_identity_authority",
    )):
        raise ValueError("Git coverage safety contract mismatch")
    rows_sha = sha256_file(directory / "git_object_store_coverage.jsonl")
    if (
        complete.get("rows_sha256") != rows_sha
        or complete.get("summary_sha256") != sha256_file(directory / "summary.json")
        or complete.get("rows") != summary.get("counts", {}).get("rows")
        or summary.get("rows_sha256") != rows_sha
        or sum(summary["counts"]["status"].values()) != complete["rows"]
    ):
        raise ValueError("Git coverage checksum or accounting mismatch")
    if require_all_available and summary["counts"].get("status") != {
        "available": complete["rows"],
    }:
        raise ValueError("Git coverage contains unavailable commits")
    return summary


def compare_existing(frozen: Path, rebuilt: Path, plan: Path) -> None:
    """Prove offline coverage data parity, ignoring only producer code hashes."""
    original = verify_existing(frozen, plan)
    fresh = verify_existing(rebuilt, plan)
    if sha256_file(frozen / "git_object_store_coverage.jsonl") != sha256_file(
        rebuilt / "git_object_store_coverage.jsonl"
    ):
        raise ValueError("Git coverage semantic data changed")
    old_semantics = {key: value for key, value in original.items()
                     if key != "producer_sources"}
    new_semantics = {key: value for key, value in fresh.items()
                     if key != "producer_sources"}
    if old_semantics != new_semantics:
        raise ValueError("Git coverage semantics or accounting changed")

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=10)
    parser.add_argument("--require-all-available", action="store_true")
    parser.add_argument("--ref-namespace", default="primevul")
    parser.add_argument("--check-existing", action="store_true")
    parser.add_argument("--compare-dir", type=Path)
    args = parser.parse_args()
    if args.check_existing and args.compare_dir is not None:
        parser.error("--check-existing and --compare-dir are mutually exclusive")
    if args.check_existing:
        verify_existing(
            args.output_dir, args.plan,
            require_all_available=args.require_all_available,
        )
        print("Frozen Git coverage integrity and input identity: PASS")
    elif args.compare_dir is not None:
        compare_existing(args.output_dir, args.compare_dir, args.plan)
        print("Git coverage semantic data determinism: PASS")
    else:
        if args.cache_root is None:
            parser.error("--cache-root is required when producing coverage")
        build_audit(
            plan_path=args.plan.resolve(),
            cache_root=args.cache_root.resolve(),
            output_dir=args.output_dir.resolve(),
            timeout_seconds=args.timeout_seconds,
            require_all_available=args.require_all_available,
            ref_namespace=args.ref_namespace,
        )


if __name__ == "__main__":
    main()
