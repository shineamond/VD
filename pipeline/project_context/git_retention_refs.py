"""Shared fail-closed retention for Git acquisition objects.

Keep the historical ref namespace stable. Creating a ref does not provide
repository/source identity authority and must not replace an existing ref.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from pipeline.project_context.git_subprocess import offline_git_env, run_git_offline

_HEX40 = re.compile(r"[0-9a-f]{40}\Z")
_ZERO_OID = "0" * 40


def ensure_commit_ref(
    *, store: Path, ref: str, commit_oid: str, timeout_seconds: int,
) -> None:
    """Verify or create a direct Git ref, atomically and without network.

    The repository caller holds its per-repository mutex. Existing refs are
    immutable for this operation, including refs pointing to a different OID.
    """
    if not _HEX40.fullmatch(commit_oid):
        raise ValueError("retention target must be an exact 40-digit commit SHA")
    if not (
        ref.startswith("refs/")
        and len(ref) > len("refs/")
        and "\n" not in ref
        and "\x00" not in ref
    ):
        raise ValueError("invalid retention ref")
    valid = run_git_offline(
        ["git", "check-ref-format", ref],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    if valid.returncode:
        raise ValueError(f"invalid Git retention ref: {ref}")
    check = run_git_offline(
        ["git", "cat-file", "-e", f"{commit_oid}^{{commit}}"],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    if check.returncode:
        raise RuntimeError(f"retention Git commit absent: {commit_oid}")
    previous = run_git_offline(
        ["git", "rev-parse", "--verify", "--quiet", ref],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    if previous.returncode == 0:
        if previous.stdout.strip() != commit_oid:
            raise RuntimeError(f"retention ref conflict: {ref}")
        return
    if previous.returncode != 1:
        raise RuntimeError(f"cannot inspect retention ref: {ref}")
    created = run_git_offline(
        ["git", "update-ref", ref, commit_oid, _ZERO_OID],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    if created.returncode:
        # An idempotent concurrent create is acceptable if the OID matches.
        current = run_git_offline(
            ["git", "rev-parse", "--verify", "--quiet", ref],
            cwd=store,
            timeout_seconds=timeout_seconds,
        )
        if current.returncode or current.stdout.strip() != commit_oid:
            raise RuntimeError(f"retention ref create failed or conflicted: {ref}")


def ensure_commit_refs(
    *, store: Path, ref_commits: list[tuple[str, str]], timeout_seconds: int,
) -> None:
    """Batch retention preflight and atomic create in a single bare repository.

    The common acquisition path uses this for pre-existing repository batches
    to avoid per-commit Git subprocesses. It never overwrites existing refs.
    """
    if not ref_commits:
        return
    desired: dict[str, str] = {}
    for ref, sha in ref_commits:
        if (not _HEX40.fullmatch(sha)
                or not ref.startswith("refs/")
                or "\n" in ref or "\x00" in ref):
            raise ValueError("invalid batch Git retention request")
        previous = desired.setdefault(ref, sha)
        if previous != sha:
            raise RuntimeError(f"conflicting retention requests: {ref}")

    checked = subprocess.run(
        ["git", "cat-file", "--batch-check=%(objectname) %(objecttype)"],
        cwd=store,
        input="".join(f"{sha}^{{commit}}\n" for sha in desired.values()),
        text=True, capture_output=True, timeout=timeout_seconds,
        check=False, env=offline_git_env(),
    )
    rows = checked.stdout.splitlines()
    if (checked.returncode or len(rows) != len(desired)
            or any(result != f"{sha} commit"
                   for sha, result in zip(desired.values(), rows))):
        raise RuntimeError(f"batch retention includes unavailable Git commits: {store}")

    refs = run_git_offline(
        ["git", "for-each-ref", "--format=%(refname) %(objectname)"],
        cwd=store, timeout_seconds=timeout_seconds,
    )
    if refs.returncode:
        raise RuntimeError(f"cannot enumerate Git refs: {store}")
    existing = dict(line.split(" ", 1) for line in refs.stdout.splitlines())
    missing: list[tuple[str, str]] = []
    for ref, sha in desired.items():
        current = existing.get(ref)
        if current is not None and current != sha:
            raise RuntimeError(f"retention ref conflict: {ref}")
        if current is None:
            missing.append((ref, sha))
    if not missing:
        return
    commands = ["start", *(f"create {ref} {sha}" for ref, sha in missing), "prepare", "commit"]
    created = subprocess.run(
        ["git", "update-ref", "--stdin"], cwd=store,
        input="\n".join(commands) + "\n", text=True,
        capture_output=True, timeout=timeout_seconds,
        check=False, env=offline_git_env(),
    )
    if created.returncode:
        refs = run_git_offline(
            ["git", "for-each-ref", "--format=%(refname) %(objectname)"],
            cwd=store, timeout_seconds=timeout_seconds,
        )
        if refs.returncode:
            raise RuntimeError(f"cannot recheck Git refs after failed pin: {store}")
        observed = dict(line.split(" ", 1) for line in refs.stdout.splitlines())
        if any(observed.get(ref) != sha for ref, sha in desired.items()):
            raise RuntimeError(f"batch Git retention ref create failed or conflicted: {store}")
