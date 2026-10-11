from __future__ import annotations

import argparse
import re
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

ARTIFACT = {"name": "git_acquisition_failure_classification", "version": 2}
SCHEMA_VERSION = 1

_PATTERNS = [
    (
        "auth_required",
        re.compile(
            r"authentication|could not read username|could not read password|permission denied|access denied|terminal prompts disabled",
            re.IGNORECASE,
        ),
    ),
    (
        "missing_ref",
        re.compile(
            r"not our ref|unadvertised object|couldn.t find remote ref|server does not allow request for unadvertised object",
            re.IGNORECASE,
        ),
    ),
    (
        "repo_not_found",
        re.compile(
            r"repository .*not found|repository not found|does not appear to be a git repository",
            re.IGNORECASE,
        ),
    ),
    (
        "redirected_non_git_endpoint",
        re.compile(
            r"unable to update url base from redirection",
            re.IGNORECASE,
        ),
    ),
    (
        "invalid_git_endpoint",
        re.compile(
            r"info/refs not valid(?::[^\n]*)?(?:is this a git repository|could not determine hash algorithm)",
            re.IGNORECASE,
        ),
    ),
    (
        "redirect_loop",
        re.compile(
            r"maximum \([0-9]+\) redirects followed|too many redirects", re.IGNORECASE
        ),
    ),
    (
        "http_5xx",
        re.compile(
            r"http[^\n]*5[0-9][0-9]|the requested url returned error: 5[0-9][0-9]",
            re.IGNORECASE,
        ),
    ),
    (
        "timeout_or_network",
        re.compile(
            r"timed out|timeout|could not resolve|connection (?:failed|reset|closed|refused)|unable to access|network is unreachable",
            re.IGNORECASE,
        ),
    ),
]


def stderr_text(row: dict[str, Any]) -> str:
    chunks = []
    for attempt in row.get("fetch_attempts", []):
        tail = attempt.get("stderr_tail", [])
        if isinstance(tail, list):
            chunks.extend(str(x) for x in tail)
        elif tail:
            chunks.append(str(tail))
    return "\n".join(chunks)


def classify_failure(row: dict[str, Any]) -> str:
    status = row.get("status")
    if status == "auth_required":
        return "auth_required"
    if status == "locator_missing":
        return "locator_missing"
    if status == "git_init_failed":
        return "git_init_failed"

    attempts = row.get("fetch_attempts", [])
    attempt_statuses = [attempt.get("status") for attempt in attempts]
    if attempts and all(value == "timeout" for value in attempt_statuses):
        return "timeout_or_network"

    text = stderr_text(row)
    for label, pattern in _PATTERNS:
        if pattern.search(text):
            return label

    if any(value == "auth_required" for value in attempt_statuses):
        return "auth_required"
    if any(value == "transport_unavailable" for value in attempt_statuses):
        return "transport_unavailable"
    if any(value == "timeout" for value in attempt_statuses):
        return "timeout_or_network"
    return "other"


def build(input_path: Path, output_dir: Path) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    rows = []
    by_host: dict[str, Counter[str]] = defaultdict(Counter)
    by_repo: dict[str, Counter[str]] = defaultdict(Counter)
    classes = Counter()
    for row in iter_jsonl(input_path):
        if row.get("status") not in {
            "fetch_failed",
            "auth_required",
            "git_init_failed",
            "locator_missing",
        }:
            continue
        classification = classify_failure(row)
        repo = row["repository_context"]
        host = repo.split("/", 1)[0]
        classes[classification] += 1
        by_host[host][classification] += 1
        by_repo[repo][classification] += 1
        rows.append(
            {
                "repository_context": repo,
                "event_commit_id": row["event_commit_id"],
                "status": row.get("status"),
                "failure_class": classification,
                "sample_count": row.get("sample_count", 0),
                "attempted_clone_urls": [
                    a.get("clone_url")
                    for a in row.get("fetch_attempts", [])
                    if a.get("clone_url")
                ],
                "stderr_tail": stderr_text(row).splitlines()[-12:],
            }
        )
    rows.sort(key=lambda r: (r["repository_context"], r["event_commit_id"]))
    output_dir.mkdir(parents=True)
    rows_path = output_dir / "git_acquisition_failure_classification.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "classification_is_operational_evidence": True,
            "classification_has_no_repository_identity_authority": True,
            "stderr_patterns_precede_generic_attempt_status_fallbacks": True,
            "transport_unavailable_attempt_status_is_material_evidence": True,
        },
        "counts": {
            "rows": count,
            "samples_covered": sum(int(r.get("sample_count", 0)) for r in rows),
            "failure_class": dict(sorted(classes.items())),
            "by_host": {
                host: dict(sorted(counter.items()))
                for host, counter in sorted(by_host.items())
            },
            "repositories_with_failures": len(by_repo),
        },
        "input": {"sha256": sha256_file(input_path)},
        "producer_sources": {"classifier_sha256": sha256_file(Path(__file__))},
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
    p = argparse.ArgumentParser()
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    a = p.parse_args()
    build(a.input.resolve(), a.output_dir.resolve())


if __name__ == "__main__":
    main()
