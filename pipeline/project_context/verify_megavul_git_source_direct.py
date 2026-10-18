"""Offline, conservative direct source-occurrence evidence for MegaVul.

A Git commit's existence is not source verification. Each canonical code snippet
is compared byte-for-byte (after newline normalization only) against the
declared file at its candidate revision. For before-samples, the declared
revision must also be a direct Git parent of the fixing commit. No repository
identity, function identity, training, ranking, or decontamination authority is
granted. Path relocation / cross-repository resolution is out of scope.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import subprocess
import tempfile
from collections import Counter
from contextlib import nullcontext
from itertools import groupby, zip_longest
from pathlib import Path
from typing import Iterator

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import (
    atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
)
from pipeline.output_lock import output_lock
from pipeline.project_context.check_megavul_git_final_coverage import (
    verify_final_coverage,
)
from pipeline.project_context.checkout_clusters import object_store_path
from pipeline.project_context.git_subprocess import offline_git_env
from pipeline.project_context.resolve_diversevul_source_identity_direct import normalize_newlines

ARTIFACT = {"name": "megavul_git_source_verification_direct", "version": 2}
ROW_FILE = "megavul_source_verification.jsonl"
EXACT_SHA = re.compile(r"[0-9a-f]{40}")


class GitObjectReader:
    """Bounded, single-repository Git batch reader (no network, no worktree)."""

    def __init__(self, store: Path):
        self.process = subprocess.Popen(
            ["git", "cat-file", "--batch"], cwd=store, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=offline_git_env(),
        )

    def read(self, expression: str, max_bytes: int) -> tuple[str, str | None, bytes | None]:
        proc = self.process
        if not proc.stdin or not proc.stdout or "\n" in expression or "\x00" in expression:
            raise ValueError("invalid Git batch expression")
        proc.stdin.write(expression.encode("utf-8") + b"\n")
        proc.stdin.flush()
        header = proc.stdout.readline()
        if not header:
            raise RuntimeError("Git batch reader ended unexpectedly")
        fields = header.split()
        if len(fields) == 2 and fields[1] == b"missing":
            return "missing", None, None
        if (len(fields) != 3 or len(fields[0]) != 40
                or not fields[2].isdigit()):
            raise RuntimeError("invalid Git batch header")
        oid, kind, size = fields[0].decode("ascii"), fields[1].decode("ascii"), int(fields[2])
        if size > max_bytes:
            remaining = size + 1
            while remaining:
                chunk = proc.stdout.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise RuntimeError("truncated Git oversized object")
                remaining -= len(chunk)
            return "too_large", oid, None
        payload = proc.stdout.read(size)
        if len(payload) != size or proc.stdout.read(1) != b"\n":
            raise RuntimeError("truncated Git object")
        return kind, oid, payload

    def close(self) -> None:
        proc = self.process
        if proc.stdin:
            proc.stdin.close()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if proc.stdout:
            proc.stdout.close()

    def __enter__(self) -> "GitObjectReader":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


def safe_path(path: str) -> bool:
    return (
        isinstance(path, str) and bool(path)
        and not path.startswith("/") and "\\" not in path
        and "\x00" not in path and "\n" not in path and "\r" not in path
        and all(part not in ("", ".", "..") for part in path.split("/"))
    )


def match_snippet(blob: bytes, code: bytes) -> tuple[str, dict]:
    target = normalize_newlines(code)
    if len(target) < 32 or not target.strip():
        return "snippet_too_short", {}
    source = normalize_newlines(blob)
    first = source.find(target)
    if first < 0:
        return "snippet_not_found", {}
    if source.find(target, first + 1) >= 0:
        return "snippet_occurrence_ambiguous", {}
    last = first + len(target) - 1
    return "exact_unique_occurrence", {
        "normalized_byte_start": first,
        "normalized_byte_end_exclusive": first + len(target),
        "line_start": source.count(b"\n", 0, first) + 1,
        "line_end": source.count(b"\n", 0, last) + 1,
    }


def manifest_inputs(
    plan_path: Path, endpoint_path: Path, canonical_path: Path,
    coverage_dir: Path,
) -> dict:
    return {
        "plan_sha256": sha256_file(plan_path),
        "endpoints_sha256": sha256_file(endpoint_path),
        "canonical_sha256": sha256_file(canonical_path),
        "coverage_rows_sha256": sha256_file(coverage_dir / "git_object_store_coverage.jsonl"),
    }


def validate_binding(plan_path: Path, endpoint_path: Path, canonical_path: Path) -> None:
    plan_summary = json.loads((plan_path.parent / "summary.json").read_text())
    expected_endpoints = plan_summary.get("outputs", {}).get(endpoint_path.name)
    if (not isinstance(expected_endpoints, dict)
            or expected_endpoints.get("sha256") != sha256_file(endpoint_path)):
        raise ValueError("MegaVul endpoint requirements are not bound to acquisition plan")
    if (plan_summary.get("inputs", {}).get("canonical_sha256")
            != sha256_file(canonical_path)):
        raise ValueError("MegaVul canonical code is not bound to acquisition plan")


def spool_endpoints(
    connection: sqlite3.Connection, endpoint_path: Path, canonical_path: Path,
) -> int:
    connection.execute("""CREATE TABLE requests (
        sample_id TEXT PRIMARY KEY, repo TEXT NOT NULL, revision TEXT NOT NULL,
        event TEXT NOT NULL, side TEXT NOT NULL, file_path TEXT NOT NULL,
        code BLOB NOT NULL, ordinal INTEGER NOT NULL
    )""")
    total = 0
    batch = []
    canonical = iter_jsonl(canonical_path)
    endpoints = iter_jsonl(endpoint_path)
    for endpoint, sample in zip_longest(endpoints, canonical):
        if endpoint is None or sample is None:
            raise ValueError("MegaVul endpoint/canonical cardinality mismatch")
        sid = endpoint["sample_id"]
        code = sample["code"]
        if (not isinstance(code, str) or sample.get("id") != sid
                or not isinstance(sample.get("meta"), dict)
                or sample["meta"].get("file_path") != endpoint.get("file_path")
                or hashlib.sha256(code.encode("utf-8")).hexdigest()
                != endpoint["code_sha256"]
                or endpoint.get("source_identity_verified") is not False
                or endpoint.get("training_authorized") is not False
                or endpoint.get("side") not in ("before", "after", "func")
                or endpoint.get("candidate_role") != (
                    "declared_parent" if endpoint["side"] == "before" else "fixing_event"
                )
                or endpoint["source_revision_candidate_id"] != (
                    endpoint["declared_parent_commit_id"] if endpoint["side"] == "before"
                    else endpoint["fixing_event_commit_id"]
                )):
            raise ValueError(f"invalid MegaVul endpoint/canonical binding: {sid}")
        repo = endpoint.get("repository_context") or ""
        revision = endpoint["source_revision_candidate_id"]
        event = endpoint["fixing_event_commit_id"]
        if not EXACT_SHA.fullmatch(revision) or not EXACT_SHA.fullmatch(event):
            raise ValueError(f"invalid MegaVul Git revision: {sid}")
        batch.append((
            sid, repo, revision, event, endpoint["side"],
            endpoint["file_path"], code.encode("utf-8"), endpoint["source_record_ordinal"],
        ))
        total += 1
        if len(batch) == 1000:
            connection.executemany("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?)", batch)
            batch.clear()
    if batch:
        connection.executemany("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?)", batch)
    connection.commit()
    return total


def generate_rows(
    connection: sqlite3.Connection, coverage: dict[tuple[str, str], str],
    cache_root: Path, max_blob_bytes: int, max_code_bytes: int,
) -> Iterator[dict]:
    request_cursor = connection.execute(
        "SELECT sample_id, repo, revision, event, side, file_path, code, ordinal "
        "FROM requests ORDER BY repo, revision, file_path, sample_id"
    )
    for repo, repo_rows in groupby(request_cursor, lambda r: r[1]):
        if not repo:
            for sid, _, revision, event, side, path, code, ordinal in repo_rows:
                yield {
                    "sample_id": sid, "repository_context": None, "candidate_revision": revision,
                    "fixing_event_commit_id": event, "file_path": path, "side": side,
                    "source_record_ordinal": ordinal, "status": "repository_unresolved",
                    "source_occurrence_verified": False, "source_identity_verified": False,
                    "function_identity_verified": False, "training_authorized": False,
                }
            continue
        store = object_store_path(cache_root, repo)
        if store.is_symlink():
            raise RuntimeError(f"MegaVul object store redirected: {repo}")
        has_store = (store / "HEAD").is_file()
        event_parents: dict[str, set[str] | None] = {}
        with (GitObjectReader(store) if has_store else nullcontext(None)) as reader:
            for (revision, path), path_rows in groupby(repo_rows, lambda r: (r[2], r[5])):
                grouped = list(path_rows)
                status = coverage.get((repo, revision))
                if status is None:
                    raise ValueError(f"revision not in MegaVul Git coverage: {repo} {revision}")
                kind, oid, blob = ("missing", None, None)
                if status == "available" and safe_path(path):
                    if reader is None:
                        raise RuntimeError(f"covered Git store missing: {repo}")
                    kind, oid, blob = reader.read(f"{revision}:{path}", max_blob_bytes)
                for sid, _, revision, event, side, path, code, ordinal in grouped:
                    base = {
                        "sample_id": sid,
                        "repository_context": repo,
                        "candidate_revision": revision,
                        "fixing_event_commit_id": event,
                        "file_path": path,
                        "side": side,
                        "source_record_ordinal": ordinal,
                        "source_occurrence_verified": False,
                        "source_identity_verified": False,
                        "function_identity_verified": False,
                        "training_authorized": False,
                    }
                    detail = {}
                    if status != "available":
                        outcome = "revision_unavailable"
                    elif not safe_path(path):
                        outcome = "invalid_path_hint"
                    elif len(code) > max_code_bytes:
                        outcome = "snippet_too_large"
                    elif kind == "missing":
                        outcome = "path_blob_missing"
                    elif kind == "too_large":
                        outcome = "blob_too_large"
                    elif kind != "blob" or blob is None:
                        outcome = "path_not_blob"
                    else:
                        outcome, detail = match_snippet(blob, code)
                        if outcome == "exact_unique_occurrence" and side == "before":
                            if coverage.get((repo, event)) != "available":
                                outcome = "fixing_event_unavailable"
                                detail = {}
                            else:
                                if event not in event_parents:
                                    ekind, _, epayload = reader.read(event, max_blob_bytes)
                                    if ekind != "commit" or epayload is None:
                                        event_parents[event] = None
                                    else:
                                        event_parents[event] = {
                                            line[7:].decode("ascii")
                                            for line in epayload.split(b"\n\n", 1)[0].split(b"\n")
                                            if line.startswith(b"parent ")
                                        }
                                parents = event_parents[event]
                                if parents is None:
                                    outcome = "fixing_event_commit_unreadable"
                                    detail = {}
                                elif revision not in parents:
                                    outcome = "declared_parent_not_direct_parent"
                                    detail = {}
                    verified = outcome == "exact_unique_occurrence"
                    yield {
                        **base, "status": outcome,
                        "source_occurrence_verified": verified,
                        "candidate_revision_verified": verified,
                        "match_mode": "newline_normalized_exact",
                        "blob_oid": oid if kind == "blob" else None,
                        **detail,
                    }


def verify_output(
    *, output_dir: Path, plan_path: Path, endpoint_path: Path,
    canonical_path: Path, coverage_dir: Path,
) -> dict:
    names = {ROW_FILE, "summary.json", "provenance.json", "_COMPLETE.json"}
    if output_dir.is_symlink() or not output_dir.is_dir():
        raise ValueError("MegaVul source verification artifact absent or symlink")
    actual_files = {
        p.relative_to(output_dir).as_posix() for p in output_dir.rglob("*")
        if p.is_file() or p.is_symlink()
    }
    if actual_files != names or any(p.is_symlink() for p in output_dir.rglob("*")):
        raise ValueError("MegaVul source verification file set mismatch")
    summary = json.loads((output_dir / "summary.json").read_text())
    complete = json.loads((output_dir / "_COMPLETE.json").read_text())
    provenance = json.loads((output_dir / "provenance.json").read_text())
    if (summary.get("artifact") != ARTIFACT
            or complete.get("artifact") != ARTIFACT
            or summary.get("schema_version") != 2):
        raise ValueError("MegaVul source verification contract mismatch")
    for name in (ROW_FILE, "summary.json", "provenance.json"):
        if complete.get("sha256", {}).get(name) != sha256_file(output_dir / name):
            raise ValueError(f"MegaVul source verification checksum mismatch: {name}")
    validate_binding(plan_path, endpoint_path, canonical_path)
    inputs = manifest_inputs(
        plan_path, endpoint_path, canonical_path, coverage_dir,
    )
    if summary.get("contract", {}).get(
        "retention_artifact_required"
    ) is not False:
        raise ValueError("MegaVul source v2 must not depend on retention v1")
    if summary.get("inputs") != inputs or provenance.get("inputs") != inputs:
        raise ValueError("MegaVul source verification input mismatch")
    contract = summary.get("contract", {})
    if (contract.get("function_and_repository_identity_not_verified") is not True
            or contract.get("training_and_ranking_authorized") is not False
            or contract.get("network_disabled") is not True):
        raise ValueError("MegaVul source verification safety contract mismatch")
    expected = {}
    for endpoint in iter_jsonl(endpoint_path):
        sid = endpoint["sample_id"]
        if sid in expected:
            raise ValueError(f"duplicate MegaVul endpoint: {sid}")
        expected[sid] = (
            endpoint.get("repository_context"),
            endpoint["source_revision_candidate_id"],
            endpoint["fixing_event_commit_id"],
            endpoint["file_path"],
            endpoint["side"],
            endpoint["source_record_ordinal"],
        )
    stats: Counter[str] = Counter()
    total = 0
    verified = 0
    previous = None
    for row in iter_jsonl(output_dir / ROW_FILE):
        sid = row["sample_id"]
        observed = (
            row["repository_context"], row["candidate_revision"],
            row["fixing_event_commit_id"], row["file_path"],
            row["side"], row["source_record_ordinal"],
        )
        if expected.pop(sid, None) != observed:
            raise ValueError(f"MegaVul source evidence lacks exact endpoint binding: {sid}")
        key = (row["repository_context"] or "", row["candidate_revision"],
               row["file_path"], row["sample_id"])
        if previous is not None and previous >= key:
            raise ValueError("MegaVul source verification row order/uniqueness mismatch")
        previous = key
        good = row["status"] == "exact_unique_occurrence"
        if (row["source_occurrence_verified"] is not good
                or bool(row.get("candidate_revision_verified", False)) is not good
                or row["source_identity_verified"] is not False
                or row["function_identity_verified"] is not False
                or row["training_authorized"] is not False):
            raise ValueError("MegaVul source verification row authority mismatch")
        stats[row["status"]] += 1
        verified += good
        total += 1
    if (expected or total != summary.get("counts", {}).get("endpoints")
            or total != summary.get("counts", {}).get("source_rows")
            or verified != summary.get("counts", {}).get("exact_occurrences")
            or dict(sorted(stats.items())) != summary.get("counts", {}).get("status")):
        raise ValueError("MegaVul source verification accounting mismatch")
    return summary


def build_output(
    *, plan_path: Path, endpoint_path: Path, canonical_path: Path,
    coverage_dir: Path, cache_root: Path, output_dir: Path,
    max_blob_bytes: int, max_code_bytes: int, timeout_seconds: int,
) -> None:
    if min(max_blob_bytes, max_code_bytes, timeout_seconds) <= 0:
        raise ValueError("MegaVul source verification limits must be positive")
    with output_lock(output_dir):
        if output_dir.exists() or output_dir.is_symlink():
            raise FileExistsError(output_dir)
        validate_binding(plan_path, endpoint_path, canonical_path)
        coverage = {
            (r["repository_context"], r["event_commit_id"]): r["status"]
            for r in iter_jsonl(coverage_dir / "git_object_store_coverage.jsonl")
        }
        output_dir.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".git-source.", dir=output_dir.parent) as temporary:
            stage = Path(temporary)
            database = sqlite3.connect(stage / "endpoints.sqlite3")
            try:
                count = spool_endpoints(database, endpoint_path, canonical_path)
                rows = generate_rows(
                    database, coverage, cache_root, max_blob_bytes, max_code_bytes,
                )
                output = stage / ROW_FILE
                statuses: Counter[str] = Counter()
                exact = 0

                def recorded() -> Iterator[dict]:
                    nonlocal exact
                    for row in rows:
                        statuses[row["status"]] += 1
                        exact += row["source_occurrence_verified"]
                        yield row

                produced, _ = write_jsonl(output, recorded())
            finally:
                database.close()
            if count != produced:
                raise ValueError("MegaVul source verification endpoint count mismatch")
            identity = manifest_inputs(
                plan_path, endpoint_path, canonical_path, coverage_dir,
            )
            summary = {
                "artifact": ARTIFACT,
                "schema_version": 2,
                "dataset": "megavul",
                "contract": {
                    "match_mode": "newline_normalized_exact",
                    "only_declared_repository_path_and_revision": True,
                    "before_requires_direct_git_parent": True,
                    "unique_occurrence_required": True,
                    "function_and_repository_identity_not_verified": True,
                    "training_and_ranking_authorized": False,
                    "network_disabled": True,
                    "retention_artifact_required": False,
                },
                "limits": {
                    "max_blob_bytes": max_blob_bytes,
                    "max_code_bytes": max_code_bytes,
                },
                "counts": {
                    "endpoints": count, "source_rows": produced,
                    "exact_occurrences": exact, "status": dict(sorted(statuses.items())),
                },
                "inputs": identity,
            }
            provenance = {
                "artifact": summary["artifact"],
                "inputs": identity,
                "producer_sources": {"source_verifier_sha256": sha256_file(Path(__file__))},
            }
            atomic_write_bytes(stage / "summary.json", pretty_json_bytes(summary))
            atomic_write_bytes(stage / "provenance.json", pretty_json_bytes(provenance))
            atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes({
                "artifact": summary["artifact"],
                "sha256": {
                    name: sha256_file(stage / name)
                    for name in (ROW_FILE, "summary.json", "provenance.json")
                },
            }))
            # The sqlite spool is not part of the immutable portable output.
            (stage / "endpoints.sqlite3").unlink()
            verify_output(
                output_dir=stage, plan_path=plan_path, endpoint_path=endpoint_path,
                canonical_path=canonical_path, coverage_dir=coverage_dir,

            )
            if output_dir.exists() or output_dir.is_symlink():
                raise FileExistsError(output_dir)
            stage.rename(output_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--endpoints", type=Path, required=True)
    parser.add_argument("--canonical", type=Path, required=True)
    parser.add_argument("--coverage-dir", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-blob-bytes", type=int, default=32 * 1024 * 1024)
    parser.add_argument("--max-code-bytes", type=int, default=2 * 1024 * 1024)
    parser.add_argument("--timeout-seconds", type=int, default=30)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    identity = {
        "plan_path": args.plan.resolve(),
        "endpoint_path": args.endpoints.resolve(),
        "canonical_path": args.canonical.resolve(),
        "coverage_dir": args.coverage_dir.resolve(),
        "output_dir": args.output_dir.absolute(),
    }
    if args.verify:
        result = verify_output(**identity)
        print("MegaVul direct Git source verification: PASS", result["counts"])
    else:
        build_output(
            **identity, cache_root=args.cache_root.resolve(),
            max_blob_bytes=args.max_blob_bytes,
            max_code_bytes=args.max_code_bytes,
            timeout_seconds=args.timeout_seconds,
        )
        print("MegaVul direct Git source verification: COMPLETE")


if __name__ == "__main__":
    main()
