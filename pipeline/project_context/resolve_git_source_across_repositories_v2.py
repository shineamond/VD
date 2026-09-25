from __future__ import annotations

import argparse
import hashlib
import subprocess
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
    from pipeline.project_context.git_subprocess import offline_git_env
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
    from pipeline.project_context.git_subprocess import offline_git_env

ARTIFACT = {"name": "git_cross_repository_source_resolution", "version": 2}
SCHEMA_VERSION = 2
ACQUIRED = {"fetched", "present"}


def direct_path_candidates(project_path: str) -> list[str]:
    normalized = project_path.lstrip("./")
    parts = [part for part in normalized.split("/") if part]
    return ["/".join(parts[index:]) for index in range(len(parts))]


def source_unit_shard(source_unit_id: str, shard_count: int) -> int:
    digest = hashlib.sha256(source_unit_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % shard_count


PATH_QUERY_CHUNK = 256
BASENAME_QUERY_CHUNK = 128


def chunks(values: list[str], size: int) -> list[list[str]]:
    return [values[index : index + size] for index in range(0, len(values), size)]


def parse_ls_tree(output: bytes) -> dict[str, str]:
    result: dict[str, str] = {}
    for entry in output.split(b"\0"):
        if not entry:
            continue
        metadata, sep, raw_path = entry.partition(b"\t")
        if not sep:
            continue
        fields = metadata.split()
        if len(fields) != 3 or fields[1] != b"blob":
            continue
        path = raw_path.decode("utf-8", errors="surrogateescape")
        result[path] = fields[2].decode("ascii")
    return result


class GitBatchObjectReader:
    def __init__(self, store: Path):
        self.store = store
        self.process = subprocess.Popen(
            ["git", "cat-file", "--batch"],
            cwd=store,
            env=offline_git_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )

    def read_blob(self, oid: str) -> bytes | None:
        if self.process.stdin is None or self.process.stdout is None:
            return None
        self.process.stdin.write(oid.encode("ascii") + b"\n")
        self.process.stdin.flush()
        header = self.process.stdout.readline()
        if not header:
            return None
        parts = header.rstrip(b"\n").split()
        if len(parts) == 2 and parts[1] == b"missing":
            return None
        if len(parts) != 3 or parts[1] != b"blob":
            return None
        size = int(parts[2])
        payload = self.process.stdout.read(size)
        terminator = self.process.stdout.read(1)
        if len(payload) != size or terminator != b"\n":
            return None
        return payload

    def close(self) -> None:
        if self.process.stdin is not None:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        if self.process.stdout is not None:
            self.process.stdout.close()

class ResolutionCache:
    def __init__(self, timeout_seconds: int):
        self.timeout_seconds = timeout_seconds
        self.readers: dict[str, GitBatchObjectReader] = {}
        self.blob_sha256: dict[tuple[str, str], str | None] = {}
        self.direct_query_commands = 0
        self.basename_query_commands = 0

    def blob_hash(self, store: Path, oid: str) -> str | None:
        key = (str(store), oid)
        if key in self.blob_sha256:
            return self.blob_sha256[key]
        store_key = str(store)
        reader = self.readers.get(store_key)
        if reader is None:
            reader = GitBatchObjectReader(store)
            self.readers[store_key] = reader
        payload = reader.read_blob(oid)
        value = hashlib.sha256(payload).hexdigest() if payload is not None else None
        self.blob_sha256[key] = value
        return value

    def lookup_direct_paths(
        self, store: Path, commit: str, paths: set[str]
    ) -> dict[str, str]:
        found: dict[str, str] = {}
        for batch in chunks(sorted(paths), PATH_QUERY_CHUNK):
            if not batch:
                continue
            result = subprocess.run(
                ["git", "ls-tree", "-z", "--full-tree", commit, "--", *batch],
                cwd=store,
                env=offline_git_env(),
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
            self.direct_query_commands += 1
            if result.returncode == 0:
                found.update(parse_ls_tree(result.stdout))
        return found

    def lookup_basenames(
        self, store: Path, commit: str, basenames: set[str]
    ) -> dict[str, list[tuple[str, str]]]:
        found: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for batch in chunks(sorted(basenames), BASENAME_QUERY_CHUNK):
            if not batch:
                continue
            pathspecs = [f":(glob)**/{basename}" for basename in batch]
            result = subprocess.run(
                ["git", "ls-tree", "-r", "-z", "--full-tree", commit, "--", *pathspecs],
                cwd=store,
                env=offline_git_env(),
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
            )
            self.basename_query_commands += 1
            if result.returncode != 0:
                continue
            for path, oid in parse_ls_tree(result.stdout).items():
                found[Path(path).name].append((path, oid))
        for values in found.values():
            values.sort()
        return found

    def close(self) -> None:
        for reader in self.readers.values():
            reader.close()
        self.readers.clear()


def unit_base(
    source_unit: dict[str, Any], sample_contexts: list[dict[str, Any]]
) -> dict[str, Any]:
    project_paths = sorted(
        {
            row.get("project_file_path")
            for row in sample_contexts
            if row.get("project_file_path")
        }
    )
    return {
        "source_unit_id": source_unit["source_unit_id"],
        "sample_ids": sorted(row["id"] for row in sample_contexts),
        "source_mode": source_unit.get("source_mode"),
        "expected_source_sha256": source_unit.get("source_sha256"),
        "candidate_repositories": sorted(
            set(source_unit.get("repository_contexts") or [])
        ),
        "dataset_project_paths": project_paths,
        "source_blob_identity_authority": False,
        "source_revision_authority": False,
    }


def resolve_selected_units(
    *,
    selected_unit_ids: list[str],
    units: dict[str, dict[str, Any]],
    contexts_by_unit: dict[str, list[dict[str, Any]]],
    acquisitions_by_repo: dict[str, list[dict[str, Any]]],
    cache: ResolutionCache,
) -> list[dict[str, Any]]:
    bases = {
        uid: unit_base(units[uid], contexts_by_unit[uid]) for uid in selected_unit_ids
    }
    eligible: set[str] = set()
    terminal_rows: dict[str, dict[str, Any]] = {}
    for uid in selected_unit_ids:
        source_unit = units[uid]
        base = bases[uid]
        if source_unit.get("source_mode") != "full_file":
            terminal_rows[uid] = {**base, "status": "snippet_resolution_required"}
        elif not isinstance(source_unit.get("source_sha256"), str):
            terminal_rows[uid] = {**base, "status": "source_sha_missing"}
        elif not base["dataset_project_paths"]:
            terminal_rows[uid] = {**base, "status": "project_path_missing"}
        else:
            eligible.add(uid)

    units_by_repo: dict[str, list[str]] = defaultdict(list)
    for uid in sorted(eligible):
        for repo in bases[uid]["candidate_repositories"]:
            units_by_repo[repo].append(uid)

    matches_by_unit: dict[str, list[dict[str, Any]]] = defaultdict(list)
    repositories_with_acquisition: Counter[str] = Counter()

    for repo in sorted(units_by_repo):
        repo_units = units_by_repo[repo]
        acquisitions = [
            row
            for row in acquisitions_by_repo.get(repo, [])
            if row.get("status") in ACQUIRED
        ]
        if not acquisitions:
            continue
        for uid in repo_units:
            repositories_with_acquisition[uid] += 1

        for acquisition in acquisitions:
            store = Path(acquisition["object_store_path"])
            commit = acquisition["event_commit_id"]
            pair_candidates: dict[tuple[str, str], tuple[str, ...]] = {}
            direct_paths: set[str] = set()
            for uid in repo_units:
                for project_path in bases[uid]["dataset_project_paths"]:
                    candidates = tuple(direct_path_candidates(project_path))
                    pair_candidates[(uid, project_path)] = candidates
                    direct_paths.update(candidates)

            direct_lookup = cache.lookup_direct_paths(store, commit, direct_paths)
            fallback: dict[str, list[tuple[str, str]]] = defaultdict(list)
            for (uid, project_path), candidates in sorted(pair_candidates.items()):
                expected_sha = bases[uid]["expected_source_sha256"]
                direct_matches: list[str] = []
                for path in candidates:
                    oid = direct_lookup.get(path)
                    if oid is not None and cache.blob_hash(store, oid) == expected_sha:
                        direct_matches.append(path)
                if direct_matches:
                    for path in sorted(set(direct_matches)):
                        matches_by_unit[uid].append(
                            {
                                "repository_context": repo,
                                "commit": commit,
                                "repository_path": path,
                                "dataset_project_path": project_path,
                            }
                        )
                else:
                    fallback[Path(project_path).name].append((uid, project_path))

            if not fallback:
                continue
            basename_lookup = cache.lookup_basenames(store, commit, set(fallback))
            for basename in sorted(fallback):
                candidates_for_basename = basename_lookup.get(basename, [])
                for uid, project_path in sorted(fallback[basename]):
                    expected_sha = bases[uid]["expected_source_sha256"]
                    checked = set(pair_candidates[(uid, project_path)])
                    for path, oid in candidates_for_basename:
                        if path in checked:
                            continue
                        if cache.blob_hash(store, oid) == expected_sha:
                            matches_by_unit[uid].append(
                                {
                                    "repository_context": repo,
                                    "commit": commit,
                                    "repository_path": path,
                                    "dataset_project_path": project_path,
                                }
                            )

    rows: list[dict[str, Any]] = []
    for uid in selected_unit_ids:
        if uid in terminal_rows:
            rows.append(terminal_rows[uid])
            continue
        base = bases[uid]
        dedup: dict[tuple[str, str, str], dict[str, Any]] = {}
        for match in matches_by_unit.get(uid, []):
            key = (
                match["repository_context"],
                match["commit"],
                match["repository_path"],
            )
            current = dedup.get(key)
            if (
                current is None
                or match["dataset_project_path"] < current["dataset_project_path"]
            ):
                dedup[key] = match
        unique = sorted(
            dedup.values(),
            key=lambda row: (
                row["repository_context"],
                row["commit"],
                row["repository_path"],
            ),
        )
        repository_count = repositories_with_acquisition[uid]
        if not unique:
            rows.append(
                {
                    **base,
                    "status": "no_exact_blob_in_acquired_candidate_commits",
                    "candidate_repositories_with_acquisition": repository_count,
                    "exact_matches": [],
                }
            )
        elif len(unique) == 1:
            selected = unique[0]
            rows.append(
                {
                    **base,
                    "status": "unique_exact_blob_candidate",
                    "source_blob_identity_authority": True,
                    "source_revision_authority": True,
                    "candidate_repositories_with_acquisition": repository_count,
                    "exact_matches": unique,
                    "selected_repository_context": selected["repository_context"],
                    "selected_source_revision": selected["commit"],
                    "selected_repository_path": selected["repository_path"],
                }
            )
        else:
            rows.append(
                {
                    **base,
                    "status": "multiple_exact_blob_candidates",
                    "source_blob_identity_authority": True,
                    "source_revision_authority": False,
                    "candidate_repositories_with_acquisition": repository_count,
                    "exact_matches": unique,
                }
            )
    return rows


def build_resolution(
    acquisition_paths: list[Path],
    source_context_path: Path,
    source_units_path: Path,
    output_dir: Path,
    *,
    timeout_seconds: int,
    sample_ids_path: Path | None = None,
    shard_index: int = 0,
    shard_count: int = 1,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if shard_count < 1 or not 0 <= shard_index < shard_count:
        raise ValueError("invalid shard index/count")

    acquisitions_by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for path in acquisition_paths:
        for row in iter_jsonl(path):
            acquisitions_by_repo[row["repository_context"]].append(row)

    wanted_ids = None
    if sample_ids_path is not None:
        wanted_ids = {
            line.strip()
            for line in sample_ids_path.read_text().splitlines()
            if line.strip()
        }
    contexts_by_unit: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in iter_jsonl(source_context_path):
        if wanted_ids is not None and row["id"] not in wanted_ids:
            continue
        contexts_by_unit[row["source_unit_id"]].append(row)

    units = {row["source_unit_id"]: row for row in iter_jsonl(source_units_path)}
    selected_units = [
        source_unit_id
        for source_unit_id in sorted(contexts_by_unit)
        if source_unit_id in units
        and source_unit_shard(source_unit_id, shard_count) == shard_index
    ]

    cache = ResolutionCache(timeout_seconds)
    try:
        rows = resolve_selected_units(
            selected_unit_ids=selected_units,
            units=units,
            contexts_by_unit=contexts_by_unit,
            acquisitions_by_repo=acquisitions_by_repo,
            cache=cache,
        )
    finally:
        cache.close()

    rows.sort(key=lambda row: row["source_unit_id"])
    output_dir.mkdir(parents=True)
    rows_path = output_dir / "source_unit_git_resolution.jsonl"
    count, rows_sha = write_jsonl(rows_path, rows)
    status = Counter(row["status"] for row in rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": ARTIFACT,
        "contract": {
            "candidate_repositories_from_source_unit_metadata": True,
            "sample_repository_not_assumed_source_repository": True,
            "candidate_paths": [
                "dataset_path",
                "progressive_suffixes",
                "same_basename",
            ],
            "only_exact_sha256_blob_match_is_source_identity": True,
            "multiple_exact_revisions_do_not_select_compile_revision": True,
            "acquired_commits_only": True,
            "batched_targeted_ls_tree_per_commit": True,
            "blob_sha256_cached_by_git_oid": True,
            "persistent_git_cat_file_batch_per_store": True,
            "stable_source_unit_sharding": True,
            "full_commit_tree_not_materialized_in_memory": True,
        },
        "counts": {
            "source_units": count,
            "status": dict(sorted(status.items())),
            "source_blob_identity_authoritative": sum(
                row["source_blob_identity_authority"] for row in rows
            ),
            "source_revision_authoritative": sum(
                row["source_revision_authority"] for row in rows
            ),
            "unique_blob_objects_hashed": len(cache.blob_sha256),
            "direct_ls_tree_commands": cache.direct_query_commands,
            "basename_ls_tree_commands": cache.basename_query_commands,
        },
        "selection": {
            "sample_ids_sha256": (
                sha256_file(sample_ids_path) if sample_ids_path else None
            ),
            "shard_index": shard_index,
            "shard_count": shard_count,
        },
        "inputs": {
            "acquisition_sha256": [sha256_file(path) for path in acquisition_paths],
            "source_context_sha256": sha256_file(source_context_path),
            "source_units_sha256": sha256_file(source_units_path),
        },
        "producer_sources": {"resolver_sha256": sha256_file(Path(__file__))},
        "rows_sha256": rows_sha,
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "source_units": count,
                "rows_sha256": rows_sha,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--acquisition", type=Path, action="append", required=True)
    parser.add_argument("--source-context", type=Path, required=True)
    parser.add_argument("--source-units", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=30)
    parser.add_argument("--sample-ids", type=Path)
    parser.add_argument("--shard-index", type=int, default=0)
    parser.add_argument("--shard-count", type=int, default=1)
    args = parser.parse_args()
    build_resolution(
        [path.resolve() for path in args.acquisition],
        args.source_context.resolve(),
        args.source_units.resolve(),
        args.output_dir.resolve(),
        timeout_seconds=args.timeout_seconds,
        sample_ids_path=args.sample_ids.resolve() if args.sample_ids else None,
        shard_index=args.shard_index,
        shard_count=args.shard_count,
    )


if __name__ == "__main__":
    main()
