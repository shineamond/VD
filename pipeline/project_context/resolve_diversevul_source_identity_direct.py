from __future__ import annotations

import argparse
import hashlib
import subprocess
from collections import Counter, OrderedDict, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

try:
    import pipeline.project_context.resolve_git_source_across_repositories_v2 as resolution_cache_module
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.git_object_store_runtime import object_store_from_key
    from pipeline.project_context.git_subprocess import offline_git_env
    from pipeline.project_context.resolve_git_source_across_repositories_v2 import (
        GitBatchObjectReader,
        ResolutionCache,
        parse_ls_tree,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import pipeline.project_context.resolve_git_source_across_repositories_v2 as resolution_cache_module
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.project_context.git_object_store_runtime import object_store_from_key
    from pipeline.project_context.git_subprocess import offline_git_env
    from pipeline.project_context.resolve_git_source_across_repositories_v2 import (
        GitBatchObjectReader,
        ResolutionCache,
        parse_ls_tree,
    )


ARTIFACT = {"name": "diversevul_git_source_identity_direct", "version": 2}
SCHEMA_VERSION = 2
BEHAVIOR_VERSION = 1
PROVENANCE_SCHEMA_VERSION = 1
MAX_ANCHOR_BYTES = 512
DEFAULT_BLOB_CACHE_BYTES = 128 * 1024 * 1024
DEFAULT_PLAN_CHUNK_SIZE = 16
FALLBACK_ANCHOR_COUNT = 2
CANDIDATE_FULL_TREE_THRESHOLD = 4096
MAX_AMBIGUOUS_OCCURRENCES_MATERIALIZED = 16


def sample_sort_key(sample_id: str) -> tuple[int, str]:
    prefix = "diversevul_"
    if sample_id.startswith(prefix):
        suffix = sample_id[len(prefix) :]
        if suffix.isdigit():
            return int(suffix), sample_id
    return 2**63 - 1, sample_id


def semantic_key(row: dict[str, Any]) -> tuple[str, str]:
    return row["repository_context"], row["event_commit_id"]


def normalize_newlines(payload: bytes) -> bytes:
    return payload.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def snippet_bytes(code: str) -> bytes:
    return normalize_newlines(code.encode("utf-8"))


def ranked_anchors(snippet: bytes) -> list[bytes]:
    candidates: list[tuple[int, int, bytes]] = []
    safe_candidates: list[tuple[int, int, bytes]] = []

    lines = snippet.split(b"\n")
    if (
        len(lines) == 1
        and lines[0].strip()
        and b"\x00" not in lines[0]
        and len(lines[0]) <= MAX_ANCHOR_BYTES
    ):
        exact_line = lines[0]
        item = (len(exact_line) + MAX_ANCHOR_BYTES, 1, exact_line)
        candidates.append(item)
        if b"\\E" not in exact_line:
            safe_candidates.append(item)

    for index, line in enumerate(lines):
        value = line.strip()
        if not value or b"\x00" in value:
            continue
        if len(value) > MAX_ANCHOR_BYTES:
            value = value[:MAX_ANCHOR_BYTES]
        item = (len(value), -index, value)
        candidates.append(item)
        if b"\\E" not in value:
            safe_candidates.append(item)

    safe_set = set(safe_candidates)
    ordered = sorted(safe_candidates, reverse=True)
    unsafe = sorted(
        (item for item in candidates if item not in safe_set),
        reverse=True,
    )
    values: list[bytes] = []
    seen: set[bytes] = set()
    for _, _, value in [*ordered, *unsafe]:
        if value in seen:
            continue
        seen.add(value)
        values.append(value)
    return values


def choose_anchor(snippet: bytes) -> bytes | None:
    ranked = ranked_anchors(snippet)
    return ranked[0] if ranked else None


def choose_fallback_anchors(
    snippet: bytes,
    *,
    limit: int = FALLBACK_ANCHOR_COUNT,
) -> tuple[bytes, ...]:
    return tuple(ranked_anchors(snippet)[:limit])


class ByteMultiPatternMatcher:
    """Deterministic Aho-Corasick matcher for byte-string patterns."""

    def __init__(self, patterns: set[bytes]):
        self.patterns = sorted(patterns)
        self.transitions: list[dict[int, int]] = [{}]
        self.failure: list[int] = [0]
        self.outputs: list[list[int]] = [[]]

        for pattern_index, pattern in enumerate(self.patterns):
            state = 0
            for byte in pattern:
                next_state = self.transitions[state].get(byte)
                if next_state is None:
                    next_state = len(self.transitions)
                    self.transitions[state][byte] = next_state
                    self.transitions.append({})
                    self.failure.append(0)
                    self.outputs.append([])
                state = next_state
            self.outputs[state].append(pattern_index)

        queue = list(self.transitions[0].values())
        head = 0
        while head < len(queue):
            state = queue[head]
            head += 1
            for byte, next_state in self.transitions[state].items():
                queue.append(next_state)
                fallback = self.failure[state]
                while fallback and byte not in self.transitions[fallback]:
                    fallback = self.failure[fallback]
                self.failure[next_state] = self.transitions[fallback].get(byte, 0)
                inherited = self.outputs[self.failure[next_state]]
                if inherited:
                    self.outputs[next_state].extend(inherited)

    def find(self, payload: bytes) -> set[bytes]:
        if not self.patterns:
            return set()
        found_indexes: set[int] = set()
        state = 0
        for byte in payload:
            while state and byte not in self.transitions[state]:
                state = self.failure[state]
            state = self.transitions[state].get(byte, 0)
            if self.outputs[state]:
                found_indexes.update(self.outputs[state])
                if len(found_indexes) == len(self.patterns):
                    break
        return {self.patterns[index] for index in found_indexes}


def git_grep_candidate_paths(
    store: Path,
    commit: str,
    anchors: set[bytes],
    *,
    timeout_seconds: int,
) -> tuple[str, set[str]]:
    if not anchors:
        return "no_anchor", set()
    patterns = b"\n".join(sorted(anchors)) + b"\n"
    try:
        result = subprocess.run(
            [
                "git",
                "grep",
                "-I",
                "-F",
                "-l",
                "-z",
                "-f",
                "-",
                commit,
                "--",
            ],
            cwd=store,
            env=offline_git_env(),
            input=patterns,
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "timeout", set()

    if result.returncode == 1:
        return "no_match", set()
    if result.returncode != 0:
        return "failed", set()

    prefix = commit.encode("ascii") + b":"
    paths: set[str] = set()
    for raw_label in result.stdout.split(b"\x00"):
        if not raw_label:
            continue
        if not raw_label.startswith(prefix):
            raise ValueError("git grep output tree prefix mismatch")
        paths.add(
            raw_label[len(prefix) :].decode(
                "utf-8", errors="surrogateescape"
            )
        )
    return "ok", paths


class BlobPayloadCache:
    def __init__(self, store: Path, max_bytes: int):
        self.reader = GitBatchObjectReader(store)
        self.max_bytes = max_bytes
        self.current_bytes = 0
        self.values: OrderedDict[str, bytes | None] = OrderedDict()

    def get(self, oid: str) -> bytes | None:
        if oid in self.values:
            payload = self.values.pop(oid)
            self.values[oid] = payload
            return payload

        raw = self.reader.read_blob(oid)
        payload = normalize_newlines(raw) if raw is not None else None
        if payload is not None and len(payload) <= self.max_bytes:
            while self.values and self.current_bytes + len(payload) > self.max_bytes:
                _, old = self.values.popitem(last=False)
                if old is not None:
                    self.current_bytes -= len(old)
            self.values[oid] = payload
            self.current_bytes += len(payload)
        return payload

    def close(self) -> None:
        self.reader.close()
        self.values.clear()
        self.current_bytes = 0


def find_occurrences(blob: bytes, target: bytes) -> list[tuple[int, int, int, int]]:
    if not target:
        return []
    found: list[tuple[int, int, int, int]] = []
    start = 0
    while True:
        index = blob.find(target, start)
        if index < 0:
            break
        end = index + len(target)
        line_start = blob.count(b"\n", 0, index) + 1
        last_content_offset = max(index, end - 1)
        line_end = blob.count(b"\n", 0, last_content_offset) + 1
        found.append((index, end, line_start, line_end))
        start = index + 1
    return found


def render_occurrence_result(
    *,
    item: dict[str, Any],
    candidate_path_count: int,
    occurrences: list[dict[str, Any]],
    resolved_event: str,
    discovery_method: str,
) -> dict[str, Any]:
    occurrences.sort(
        key=lambda row: (
            row["repository_path"],
            row["normalized_byte_start"],
            row["blob_oid"],
        )
    )
    base = {
        **item["base"],
        "anchor_candidate_path_count": candidate_path_count,
        "candidate_discovery": discovery_method,
        "match_mode": "newline_normalized_exact",
    }
    if len(occurrences) == 1:
        selected = occurrences[0]
        return {
            **base,
            "status": "direct_exact_unique_occurrence",
            "source_occurrence_authority": True,
            "source_revision_authority": True,
            "function_identity_authority": False,
            "selected_source_revision": resolved_event,
            "selected_repository_path": selected["repository_path"],
            "selected_blob_oid": selected["blob_oid"],
            "selected_normalized_byte_start": selected[
                "normalized_byte_start"
            ],
            "selected_normalized_byte_end_exclusive": selected[
                "normalized_byte_end_exclusive"
            ],
            "selected_line_start": selected["line_start"],
            "selected_line_end": selected["line_end"],
            "exact_occurrence_count": 1,
        }
    if occurrences:
        materialized = occurrences[:MAX_AMBIGUOUS_OCCURRENCES_MATERIALIZED]
        return {
            **base,
            "status": "direct_exact_ambiguous_occurrence",
            "exact_occurrence_count": len(occurrences),
            "exact_occurrences": materialized,
            "exact_occurrences_truncated": len(materialized) < len(occurrences),
        }
    return {
        **base,
        "status": "direct_exact_not_found",
        "exact_occurrence_count": 0,
    }


def render_prepared_results(
    prepared: dict[str, dict[str, Any]],
    candidate_counts: dict[str, int],
    occurrence_map: dict[str, list[dict[str, Any]]],
    *,
    resolved_event: str,
    discovery_method: str,
) -> list[dict[str, Any]]:
    return [
        render_occurrence_result(
            item=item,
            candidate_path_count=candidate_counts.get(sample_id, 0),
            occurrences=occurrence_map.get(sample_id, []),
            resolved_event=resolved_event,
            discovery_method=discovery_method,
        )
        for sample_id, item in prepared.items()
    ]


def scan_exact_occurrences_in_paths(
    prepared: dict[str, dict[str, Any]],
    path_to_oid: dict[str, str],
    blob_cache: BlobPayloadCache,
) -> tuple[
    dict[str, int],
    dict[str, list[dict[str, Any]]],
    Counter[str],
]:
    stats: Counter[str] = Counter()
    required_by_sample: dict[str, tuple[bytes, ...]] = {}
    samples_by_anchor: dict[bytes, list[str]] = defaultdict(list)
    all_anchors: set[bytes] = set()
    for sample_id, item in prepared.items():
        required = tuple(item.get("fallback_anchors") or (item["anchor"],))
        required_by_sample[sample_id] = required
        for anchor in required:
            all_anchors.add(anchor)
            samples_by_anchor[anchor].append(sample_id)

    matcher = ByteMultiPatternMatcher(all_anchors)
    candidate_path_count: Counter[str] = Counter()
    occurrences_by_sample: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for path, oid in sorted(path_to_oid.items()):
        payload = blob_cache.get(oid)
        if payload is None:
            continue
        stats["blob_objects_scanned"] += 1
        stats["blob_bytes_scanned"] += len(payload)
        if b"\x00" in payload[:8000]:
            stats["binary_blobs_skipped"] += 1
            continue

        matched_anchors = matcher.find(payload)
        if not matched_anchors:
            continue

        sample_hits: Counter[str] = Counter()
        for anchor in matched_anchors:
            for sample_id in samples_by_anchor[anchor]:
                sample_hits[sample_id] += 1

        for sample_id, hit_count in sample_hits.items():
            if hit_count != len(required_by_sample[sample_id]):
                continue
            candidate_path_count[sample_id] += 1
            exact = find_occurrences(payload, prepared[sample_id]["target"])
            if not exact:
                continue
            occurrences_by_sample[sample_id].extend(
                {
                    "repository_path": path,
                    "blob_oid": oid,
                    "normalized_byte_start": byte_start,
                    "normalized_byte_end_exclusive": byte_end,
                    "line_start": line_start,
                    "line_end": line_end,
                }
                for byte_start, byte_end, line_start, line_end in exact
            )

    stats["path_hits"] += sum(candidate_path_count.values())
    return (
        dict(candidate_path_count),
        dict(occurrences_by_sample),
        stats,
    )


def full_tree_blob_map(
    store: Path,
    commit: str,
    *,
    timeout_seconds: int,
) -> tuple[str, dict[str, str]]:
    try:
        result = subprocess.run(
            ["git", "ls-tree", "-r", "-z", "--full-tree", commit],
            cwd=store,
            env=offline_git_env(),
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "timeout", {}
    if result.returncode != 0:
        return "failed", {}
    return "ok", parse_ls_tree(result.stdout)


def resolve_candidate_path_oids(
    store: Path,
    commit: str,
    candidate_paths: set[str],
    path_cache: ResolutionCache,
    *,
    timeout_seconds: int,
) -> tuple[str, dict[str, str], Counter[str]]:
    stats: Counter[str] = Counter()
    if not candidate_paths:
        return "ok", {}, stats

    if len(candidate_paths) > CANDIDATE_FULL_TREE_THRESHOLD:
        status, full_tree = full_tree_blob_map(
            store,
            commit,
            timeout_seconds=timeout_seconds,
        )
        stats["candidate_full_tree_lookup_commands"] += 1
        if status != "ok":
            return status, {}, stats
        return (
            "ok",
            {
                path: full_tree[path]
                for path in sorted(candidate_paths)
                if path in full_tree
            },
            stats,
        )

    before = path_cache.direct_query_commands
    found = path_cache.lookup_direct_paths(store, commit, candidate_paths)
    stats["candidate_path_lookup_commands"] += (
        path_cache.direct_query_commands - before
    )
    if len(found) == len(candidate_paths):
        return "ok", found, stats

    # Missing path lookups fail closed to one full-tree lookup rather than
    # silently interpreting a partial lookup as source absence.
    status, full_tree = full_tree_blob_map(
        store,
        commit,
        timeout_seconds=timeout_seconds,
    )
    stats["candidate_full_tree_lookup_commands"] += 1
    if status != "ok":
        return status, {}, stats
    return (
        "ok",
        {
            path: full_tree[path]
            for path in sorted(candidate_paths)
            if path in full_tree
        },
        stats,
    )


def scan_exact_occurrences_from_tree(
    store: Path,
    commit: str,
    prepared: dict[str, dict[str, Any]],
    blob_cache: BlobPayloadCache,
    *,
    timeout_seconds: int,
) -> tuple[
    str,
    dict[str, int],
    dict[str, list[dict[str, Any]]],
    Counter[str],
]:
    status, path_to_oid = full_tree_blob_map(
        store,
        commit,
        timeout_seconds=timeout_seconds,
    )
    stats: Counter[str] = Counter()
    stats["fallback_full_tree_commands"] += 1
    if status != "ok":
        return status, {}, {}, stats

    candidate_counts, occurrence_map, scan_stats = scan_exact_occurrences_in_paths(
        prepared,
        path_to_oid,
        blob_cache,
    )
    for key, value in scan_stats.items():
        stats[f"fallback_{key}"] += value
    return "ok", candidate_counts, occurrence_map, stats


def base_row(
    *,
    sample_id: str,
    repository_context: str | None,
    event_commit_id: str,
    snippet_sha256: str,
) -> dict[str, Any]:
    return {
        "sample_id": sample_id,
        "repository_context": repository_context,
        "event_commit_id": event_commit_id,
        "snippet_sha256": snippet_sha256,
        "source_occurrence_authority": False,
        "source_revision_authority": False,
        "function_identity_authority": False,
    }


def render_path_proven_ambiguous(
    *,
    item: dict[str, Any],
    candidate_paths: set[str],
    discovery_method: str,
) -> dict[str, Any]:
    return {
        **item["base"],
        "status": "direct_exact_ambiguous_occurrence",
        "source_occurrence_authority": False,
        "source_revision_authority": False,
        "function_identity_authority": False,
        "anchor_candidate_path_count": len(candidate_paths),
        "candidate_discovery": discovery_method,
        "match_mode": "newline_normalized_exact",
        "exact_occurrence_count_lower_bound": len(candidate_paths),
        "exact_occurrence_count_complete": False,
        "exact_occurrences": [],
        "exact_occurrences_truncated": True,
    }


def resolve_prepared_from_paths(
    *,
    prepared: dict[str, dict[str, Any]],
    candidate_paths: set[str],
    store: Path,
    resolved_event: str,
    path_cache: ResolutionCache,
    blob_cache: BlobPayloadCache,
    timeout_seconds: int,
    discovery_method: str,
) -> tuple[str, list[dict[str, Any]], Counter[str]]:
    stats: Counter[str] = Counter()
    if not prepared:
        return "ok", [], stats

    if (
        len(prepared) == 1
        and len(candidate_paths) > 1
    ):
        sample_id, item = next(iter(prepared.items()))
        required = tuple(item.get("fallback_anchors") or (item["anchor"],))
        if len(required) == 1 and item["target"] == required[0]:
            stats["path_proven_ambiguous_samples"] += 1
            return (
                "ok",
                [
                    render_path_proven_ambiguous(
                        item=item,
                        candidate_paths=candidate_paths,
                        discovery_method=discovery_method,
                    )
                ],
                stats,
            )

    lookup_status, path_to_oid, lookup_stats = resolve_candidate_path_oids(
        store,
        resolved_event,
        candidate_paths,
        path_cache,
        timeout_seconds=timeout_seconds,
    )
    stats.update(lookup_stats)
    if lookup_status != "ok":
        return lookup_status, [], stats

    candidate_counts, occurrence_map, scan_stats = scan_exact_occurrences_in_paths(
        prepared,
        path_to_oid,
        blob_cache,
    )
    for key, value in scan_stats.items():
        stats[f"candidate_{key}"] += value
    return (
        "ok",
        render_prepared_results(
            prepared,
            candidate_counts,
            occurrence_map,
            resolved_event=resolved_event,
            discovery_method=discovery_method,
        ),
        stats,
    )


def resolve_prepared_from_tree(
    *,
    prepared: dict[str, dict[str, Any]],
    store: Path,
    resolved_event: str,
    blob_cache: BlobPayloadCache,
    timeout_seconds: int,
    discovery_method: str,
) -> tuple[str, list[dict[str, Any]], Counter[str]]:
    status, candidate_counts, occurrence_map, stats = (
        scan_exact_occurrences_from_tree(
            store,
            resolved_event,
            prepared,
            blob_cache,
            timeout_seconds=timeout_seconds,
        )
    )
    if status != "ok":
        return status, [], stats
    return (
        "ok",
        render_prepared_results(
            prepared,
            candidate_counts,
            occurrence_map,
            resolved_event=resolved_event,
            discovery_method=discovery_method,
        ),
        stats,
    )


def process_plan_row(
    *,
    plan: dict[str, Any],
    coverage: dict[str, Any] | None,
    code_by_sample: dict[str, str],
    cache_root: Path,
    path_cache: ResolutionCache,
    blob_cache: BlobPayloadCache | None,
    timeout_seconds: int,
    blob_cache_bytes: int,
) -> tuple[list[dict[str, Any]], BlobPayloadCache | None, Counter[str]]:
    repo = plan["repository_context"]
    event = plan["event_commit_id"]
    stats: Counter[str] = Counter()
    prepared: dict[str, dict[str, Any]] = {}
    rows: list[dict[str, Any]] = []

    for sample_id in plan.get("sample_ids", []):
        code = code_by_sample[sample_id]
        target = snippet_bytes(code)
        base = base_row(
            sample_id=sample_id,
            repository_context=repo,
            event_commit_id=event,
            snippet_sha256=hashlib.sha256(target).hexdigest(),
        )
        anchor = choose_anchor(target)
        if anchor is None:
            rows.append({**base, "status": "empty_or_whitespace_snippet"})
            continue
        prepared[sample_id] = {
            "base": base,
            "target": target,
            "anchor": anchor,
            "fallback_anchors": choose_fallback_anchors(target),
        }

    if not prepared:
        return rows, blob_cache, stats

    if coverage is None:
        rows.extend(
            {**item["base"], "status": "coverage_missing"}
            for item in prepared.values()
        )
        return rows, blob_cache, stats

    if coverage.get("status") != "available":
        rows.extend(
            {
                **item["base"],
                "status": "object_store_unavailable",
                "coverage_status": coverage.get("status"),
            }
            for item in prepared.values()
        )
        return rows, blob_cache, stats

    store_key = coverage.get("object_store_key")
    resolved_event = coverage.get("resolved_commit_id")
    if not isinstance(store_key, str) or not isinstance(resolved_event, str):
        rows.extend(
            {**item["base"], "status": "coverage_locator_incomplete"}
            for item in prepared.values()
        )
        return rows, blob_cache, stats

    store = object_store_from_key(cache_root, store_key)
    if blob_cache is None:
        blob_cache = BlobPayloadCache(store, blob_cache_bytes)

    multi = {
        sample_id: item
        for sample_id, item in prepared.items()
        if len(item["fallback_anchors"]) >= 2
    }
    single = {
        sample_id: item
        for sample_id, item in prepared.items()
        if len(item["fallback_anchors"]) == 1
    }

    def grep_paths(patterns: set[bytes], label: str) -> tuple[str, set[str]]:
        status, paths = git_grep_candidate_paths(
            store,
            resolved_event,
            patterns,
            timeout_seconds=timeout_seconds,
        )
        stats["git_grep_commands"] += 1
        stats[f"git_grep_{label}_commands"] += 1
        stats["git_grep_candidate_paths"] += len(paths)
        if status in {"timeout", "failed"}:
            stats[f"git_grep_{status}_commands"] += 1
        return status, paths

    def terminal_fallback_rows(
        group: dict[str, dict[str, Any]],
        *,
        method: str,
        fallback_status: str,
    ) -> list[dict[str, Any]]:
        status = (
            "candidate_discovery_fallback_timeout"
            if fallback_status == "timeout"
            else "candidate_discovery_fallback_failed"
        )
        return [
            {
                **item["base"],
                "status": status,
                "candidate_discovery": method,
            }
            for item in group.values()
        ]

    def resolve_group_from_tree(
        group: dict[str, dict[str, Any]],
        *,
        method: str,
    ) -> None:
        if not group:
            return
        fallback_status, resolved_rows, local = resolve_prepared_from_tree(
            prepared=group,
            store=store,
            resolved_event=resolved_event,
            blob_cache=blob_cache,
            timeout_seconds=timeout_seconds,
            discovery_method=method,
        )
        stats.update(local)
        stats["tree_blob_fallback_commands"] += 1
        if fallback_status == "ok":
            rows.extend(resolved_rows)
        else:
            rows.extend(
                terminal_fallback_rows(
                    group,
                    method=method,
                    fallback_status=fallback_status,
                )
            )

    def resolve_group_from_paths(
        group: dict[str, dict[str, Any]],
        candidate_paths: set[str],
        *,
        method: str,
    ) -> None:
        if not group:
            return
        status, resolved_rows, local = resolve_prepared_from_paths(
            prepared=group,
            candidate_paths=candidate_paths,
            store=store,
            resolved_event=resolved_event,
            path_cache=path_cache,
            blob_cache=blob_cache,
            timeout_seconds=timeout_seconds,
            discovery_method=method,
        )
        stats.update(local)
        if status == "ok":
            rows.extend(resolved_rows)
            return
        stats["candidate_lookup_fallback_commands"] += 1
        resolve_group_from_tree(
            group,
            method=f"tree_blob_fallback_after_candidate_lookup_{status}",
        )

    if multi:
        primary_status, primary_paths = grep_paths(
            {item["fallback_anchors"][0] for item in multi.values()},
            "primary",
        )
        secondary_status, secondary_paths = grep_paths(
            {item["fallback_anchors"][1] for item in multi.values()},
            "secondary",
        )
        if primary_status in {"timeout", "failed"} or secondary_status in {
            "timeout",
            "failed",
        }:
            reason = (
                primary_status
                if primary_status in {"timeout", "failed"}
                else secondary_status
            )
            resolve_group_from_tree(
                multi,
                method=f"tree_blob_fallback_after_git_grep_{reason}",
            )
        else:
            resolve_group_from_paths(
                multi,
                primary_paths & secondary_paths,
                method="git_grep_two_anchor_path_intersection",
            )

    if single:
        single_status, single_paths = grep_paths(
            {item["fallback_anchors"][0] for item in single.values()},
            "single",
        )
        if single_status in {"timeout", "failed"}:
            resolve_group_from_tree(
                single,
                method=f"tree_blob_fallback_after_git_grep_{single_status}",
            )
        else:
            resolve_group_from_paths(
                single,
                single_paths,
                method="git_grep_single_anchor_path_union",
            )

    return rows, blob_cache, stats


def process_plan_chunk(
    *,
    repository_context: str,
    plans: list[dict[str, Any]],
    coverage_by_key: dict[tuple[str, str], dict[str, Any]],
    code_by_sample: dict[str, str],
    cache_root: Path,
    timeout_seconds: int,
    blob_cache_bytes: int,
) -> tuple[list[dict[str, Any]], Counter[str]]:
    rows: list[dict[str, Any]] = []
    stats: Counter[str] = Counter()
    path_cache = ResolutionCache(timeout_seconds)
    blob_cache: BlobPayloadCache | None = None
    try:
        for plan in sorted(plans, key=lambda row: row["event_commit_id"]):
            coverage = coverage_by_key.get(semantic_key(plan))
            row_values, blob_cache, local = process_plan_row(
                plan=plan,
                coverage=coverage,
                code_by_sample=code_by_sample,
                cache_root=cache_root,
                path_cache=path_cache,
                blob_cache=blob_cache,
                timeout_seconds=timeout_seconds,
                blob_cache_bytes=blob_cache_bytes,
            )
            rows.extend(row_values)
            stats.update(local)
    finally:
        if blob_cache is not None:
            blob_cache.close()
        path_cache.close()
    return rows, stats


def build_resolution(
    *,
    canonical_path: Path,
    plan_path: Path,
    coverage_path: Path,
    cache_root: Path,
    output_dir: Path,
    timeout_seconds: int,
    workers: int,
    blob_cache_bytes: int,
    plan_chunk_size: int,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if workers < 1:
        raise ValueError("workers must be >= 1")
    if blob_cache_bytes < 1:
        raise ValueError("blob_cache_bytes must be >= 1")
    if plan_chunk_size < 1:
        raise ValueError("plan_chunk_size must be >= 1")

    plans: list[dict[str, Any]] = []
    sample_to_key: dict[str, tuple[str, str]] = {}
    plans_by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for plan in iter_jsonl(plan_path):
        key = semantic_key(plan)
        plans.append(plan)
        plans_by_repo[key[0]].append(plan)
        for sample_id in plan.get("sample_ids", []):
            if sample_id in sample_to_key:
                raise ValueError(f"sample appears in multiple plan rows: {sample_id}")
            sample_to_key[sample_id] = key

    coverage_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for row in iter_jsonl(coverage_path):
        key = semantic_key(row)
        if key in coverage_by_key:
            raise ValueError(f"duplicate coverage semantic key: {key}")
        coverage_by_key[key] = row

    code_by_sample: dict[str, str] = {}
    terminal_rows: list[dict[str, Any]] = []
    canonical_count = 0
    canonical_seen: set[str] = set()
    for row in iter_jsonl(canonical_path):
        sample_id = row["id"]
        if sample_id in canonical_seen:
            raise ValueError(f"duplicate canonical sample id: {sample_id}")
        canonical_seen.add(sample_id)
        canonical_count += 1
        code = row["code"]
        if sample_id in sample_to_key:
            code_by_sample[sample_id] = code
        else:
            target = snippet_bytes(code)
            terminal_rows.append(
                {
                    **base_row(
                        sample_id=sample_id,
                        repository_context=None,
                        event_commit_id=row["commit_id"],
                        snippet_sha256=hashlib.sha256(target).hexdigest(),
                    ),
                    "raw_project": row["project"],
                    "status": "git_plan_missing",
                }
            )

    missing_canonical = sorted(set(sample_to_key) - set(code_by_sample))
    if missing_canonical:
        raise ValueError(
            f"plan samples missing canonical rows: count={len(missing_canonical)} "
            f"examples={missing_canonical[:5]}"
        )

    all_rows = list(terminal_rows)
    aggregate_stats: Counter[str] = Counter()

    jobs: list[tuple[str, int, list[dict[str, Any]]]] = []
    for repo, repo_plans in sorted(plans_by_repo.items()):
        ordered = sorted(repo_plans, key=lambda row: row["event_commit_id"])
        for start in range(0, len(ordered), plan_chunk_size):
            jobs.append(
                (
                    repo,
                    start // plan_chunk_size,
                    ordered[start : start + plan_chunk_size],
                )
            )

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(
                process_plan_chunk,
                repository_context=repo,
                plans=chunk,
                coverage_by_key=coverage_by_key,
                code_by_sample=code_by_sample,
                cache_root=cache_root,
                timeout_seconds=timeout_seconds,
                blob_cache_bytes=blob_cache_bytes,
            ): (repo, chunk_index)
            for repo, chunk_index, chunk in jobs
        }
        for future in as_completed(futures):
            repo, chunk_index = futures[future]
            try:
                rows, stats = future.result()
            except Exception as exc:
                raise RuntimeError(
                    "direct source-identity resolution failed for "
                    f"{repo} chunk {chunk_index}"
                ) from exc
            all_rows.extend(rows)
            aggregate_stats.update(stats)

    all_rows.sort(key=lambda row: sample_sort_key(row["sample_id"]))
    if len(all_rows) != canonical_count:
        raise ValueError(
            f"output row count mismatch: rows={len(all_rows)} "
            f"canonical={canonical_count}"
        )
    if len({row["sample_id"] for row in all_rows}) != canonical_count:
        raise ValueError("output sample IDs are not unique")

    output_dir.mkdir(parents=True)
    rows_path = output_dir / "diversevul_source_identity_direct.jsonl"
    row_count, rows_sha = write_jsonl(rows_path, all_rows)
    status = Counter(row["status"] for row in all_rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "sample_level_complete_over_canonical_corpus": True,
            "coverage_is_read_only_runtime_boundary": True,
            "network_transport_hard_disabled": True,
            "lazy_fetch_hard_disabled": True,
            "event_commit_history_not_scanned": True,
            "all_tracked_text_paths_are_searchable_no_language_extension_whitelist": True,
            "candidate_discovery_uses_commit_batched_fixed_string_git_grep_path_union": True,
            "multi_anchor_primary_secondary_path_intersection_is_safe_superset": True,
            "single_anchor_path_union_is_safe_superset": True,
            "single_exact_line_multiple_path_hits_prove_ambiguity_without_full_scan": True,
            "path_proven_ambiguity_materializes_lower_bound_not_exact_total": True,
            "git_grep_failure_or_timeout_uses_single_pass_tree_blob_fallback": True,
            "tree_blob_fallback_uses_multi_pattern_automaton": True,
            "tree_blob_fallback_checks_full_snippets_during_single_blob_scan": True,
            "tree_blob_fallback_requires_all_selected_anchors_in_same_blob": True,
            "tree_blob_fallback_preserves_all_tracked_text_search_space": True,
            "final_authority_requires_unique_multiline_exact_match": True,
            "newline_normalization_only": True,
            "lexical_normalization_not_applied_in_v1": True,
            "fuzzy_matching_forbidden": True,
            "unique_source_occurrence_does_not_assert_function_identity": True,
            "ambiguous_or_missing_occurrences_have_no_source_authority": True,
        },
        "behavior": {
            "version": BEHAVIOR_VERSION,
        },
        "selection": {
            "workers": workers,
            "timeout_seconds": timeout_seconds,
            "blob_cache_bytes_per_worker": blob_cache_bytes,
            "plan_chunk_size": plan_chunk_size,
            "fallback_anchor_count": FALLBACK_ANCHOR_COUNT,
            "candidate_full_tree_threshold": CANDIDATE_FULL_TREE_THRESHOLD,
            "max_anchor_bytes": MAX_ANCHOR_BYTES,
        },
        "counts": {
            "canonical_samples": canonical_count,
            "plan_rows": len(plans),
            "plan_samples": len(sample_to_key),
            "repositories": len(plans_by_repo),
            "plan_chunks": len(jobs),
            "status": dict(sorted(status.items())),
            "source_occurrence_authoritative": sum(
                row["source_occurrence_authority"] is True for row in all_rows
            ),
            "source_revision_authoritative": sum(
                row["source_revision_authority"] is True for row in all_rows
            ),
            "function_identity_authoritative": sum(
                row["function_identity_authority"] is True for row in all_rows
            ),
            "path_proven_ambiguous_samples": aggregate_stats[
                "path_proven_ambiguous_samples"
            ],
            "git_grep_commands": aggregate_stats["git_grep_commands"],
            "git_grep_primary_commands": aggregate_stats[
                "git_grep_primary_commands"
            ],
            "git_grep_secondary_commands": aggregate_stats[
                "git_grep_secondary_commands"
            ],
            "git_grep_single_commands": aggregate_stats[
                "git_grep_single_commands"
            ],
            "git_grep_timeout_commands": aggregate_stats[
                "git_grep_timeout_commands"
            ],
            "git_grep_failed_commands": aggregate_stats[
                "git_grep_failed_commands"
            ],
            "git_grep_candidate_paths": aggregate_stats[
                "git_grep_candidate_paths"
            ],
            "candidate_path_lookup_commands": aggregate_stats[
                "candidate_path_lookup_commands"
            ],
            "candidate_full_tree_lookup_commands": aggregate_stats[
                "candidate_full_tree_lookup_commands"
            ],
            "candidate_lookup_fallback_commands": aggregate_stats[
                "candidate_lookup_fallback_commands"
            ],
            "candidate_blob_objects_scanned": aggregate_stats[
                "candidate_blob_objects_scanned"
            ],
            "candidate_blob_bytes_scanned": aggregate_stats[
                "candidate_blob_bytes_scanned"
            ],
            "candidate_binary_blobs_skipped": aggregate_stats[
                "candidate_binary_blobs_skipped"
            ],
            "candidate_path_hits": aggregate_stats[
                "candidate_path_hits"
            ],
            "tree_blob_fallback_commands": aggregate_stats[
                "tree_blob_fallback_commands"
            ],
            "fallback_full_tree_commands": aggregate_stats[
                "fallback_full_tree_commands"
            ],
            "fallback_blob_objects_scanned": aggregate_stats[
                "fallback_blob_objects_scanned"
            ],
            "fallback_blob_bytes_scanned": aggregate_stats[
                "fallback_blob_bytes_scanned"
            ],
            "fallback_binary_blobs_skipped": aggregate_stats[
                "fallback_binary_blobs_skipped"
            ],
            "fallback_path_hits": aggregate_stats[
                "fallback_path_hits"
            ],
        },
        "inputs": {
            "canonical_sha256": sha256_file(canonical_path),
            "plan_sha256": sha256_file(plan_path),
            "coverage_sha256": sha256_file(coverage_path),
        },
        "rows_sha256": rows_sha,
    }
    provenance = {
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "producer_sources": {
            "resolver_sha256": sha256_file(Path(__file__)),
            "resolution_cache_sha256": sha256_file(
                Path(resolution_cache_module.__file__)
            ),
            "object_store_runtime_sha256": sha256_file(
                Path(object_store_from_key.__code__.co_filename)
            ),
            "offline_git_helper_sha256": sha256_file(
                Path(offline_git_env.__code__.co_filename)
            ),
        },
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "provenance.json",
        pretty_json_bytes(provenance),
    )
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "rows": row_count,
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
    parser.add_argument("--canonical", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--coverage", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=60)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument(
        "--blob-cache-bytes",
        type=int,
        default=DEFAULT_BLOB_CACHE_BYTES,
    )
    parser.add_argument(
        "--plan-chunk-size",
        type=int,
        default=DEFAULT_PLAN_CHUNK_SIZE,
    )
    args = parser.parse_args()
    build_resolution(
        canonical_path=args.canonical.resolve(),
        plan_path=args.plan.resolve(),
        coverage_path=args.coverage.resolve(),
        cache_root=args.cache_root.resolve(),
        output_dir=args.output_dir.resolve(),
        timeout_seconds=args.timeout_seconds,
        workers=args.workers,
        blob_cache_bytes=args.blob_cache_bytes,
        plan_chunk_size=args.plan_chunk_size,
    )


if __name__ == "__main__":
    main()
