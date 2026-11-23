from __future__ import annotations

"""Reusable deterministic disjoint-set and canonical-byte-range primitives."""

from pathlib import Path


class UnionFind:
    """Deterministic union by rank with path compression for fixed sample IDs."""

    def __init__(self, ids: list[str]) -> None:
        self.parent = {sample_id: sample_id for sample_id in ids}
        self.rank = {sample_id: 0 for sample_id in ids}

    def find(self, sample_id: str) -> str:
        while self.parent[sample_id] != sample_id:
            self.parent[sample_id] = self.parent[self.parent[sample_id]]
            sample_id = self.parent[sample_id]
        return sample_id

    def union(self, first: str, second: str) -> None:
        left = self.find(first)
        right = self.find(second)
        if left == right:
            return
        if self.rank[left] < self.rank[right]:
            left, right = right, left
        self.parent[right] = left
        if self.rank[left] == self.rank[right]:
            self.rank[left] += 1


def chunk_byte_tasks(paths: list[Path], workers: int) -> list[tuple[str, int, int]]:
    """Split canonical JSONL bytes exactly as existing hard/signature workers."""
    total_size = sum(path.stat().st_size for path in paths)
    target_tasks = max(len(paths), workers * 4)
    tasks: list[tuple[str, int, int]] = []
    remaining_tasks = target_tasks
    remaining_size = total_size
    for index, path in enumerate(paths):
        size = path.stat().st_size
        files_left = len(paths) - index
        if files_left == 1:
            count = max(1, remaining_tasks)
        else:
            proportional = round(remaining_tasks * size / max(1, remaining_size))
            count = max(1, min(remaining_tasks - (files_left - 1), proportional))
        for part in range(count):
            start = size * part // count
            end = size * (part + 1) // count
            tasks.append((str(path), start, end))
        remaining_tasks -= count
        remaining_size -= size
    return tasks


import hashlib
import inspect
import json
import shutil
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from pipeline.artifact_io import iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
@dataclass(frozen=True)
class SourcePolicy:
    name: str
    shingle_person: bytes
    canonical_files: Callable
    official_pairs: Callable
    validate_split: Callable
    extra_family_edges: Callable
    assign_families: Callable
    no_family_cut: bool
    no_source_leakage: bool
    artifacts: dict[str, str]
    versions: dict[str, int]


def verify_canonical_manifest(root: Path, adapter: str, split_names: tuple[str, ...]):
    manifest_path = root / "adapter_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("adapter", {}).get("name") != adapter:
        raise ValueError("canonical adapter mismatch")
    hashes = {"adapter_manifest.json": sha256_file(manifest_path)}
    paths = []
    for name in split_names:
        entry = manifest["classification"] if name == "all" else manifest["classification"][name]
        path = root / entry["path"]
        digest = sha256_file(path)
        if digest != entry["sha256"]:
            raise ValueError(f"canonical SHA mismatch for {path}")
        paths.append(path)
        hashes[entry["path"]] = digest
    return paths, hashes, manifest


def artifact_stage(destination: Path):
    """Stage atomically; never overwrite published or partial artifacts."""
    class Staging:
        def __enter__(self):
            if destination.exists():
                raise FileExistsError(destination)
            destination.parent.mkdir(parents=True, exist_ok=True)
            self.path = Path(tempfile.mkdtemp(prefix=f".{destination.name}.", dir=destination.parent))
            return self.path

        def __exit__(self, kind, value, traceback):
            if kind is not None:
                shutil.rmtree(self.path, ignore_errors=True)
            else:
                if destination.exists():
                    shutil.rmtree(self.path, ignore_errors=True)
                    raise FileExistsError(destination)
                self.path.rename(destination)
    return Staging()


def publish(stage: Path, policy: SourcePolicy, name: str, inputs: dict,
            output_files: list[str], stats: dict, settings: dict | None = None):
    outputs = {filename: sha256_file(stage / filename) for filename in output_files}
    core_source = Path(inspect.currentframe().f_back.f_code.co_filename)
    adapter_source = Path(policy.validate_split.__code__.co_filename)
    producer_sources = {
        "stage_core_sha256": sha256_file(core_source),
        "dataset_policy_sha256": sha256_file(adapter_source),
        "common_sha256": sha256_file(Path(__file__)),
    }
    summary = {
        "artifact": {"name": policy.artifacts[name], "version": policy.versions[name]},
        "stage": name, "dataset": policy.name, "inputs": inputs, "outputs": outputs,
        "counts": stats, "policy": settings or {},
        "producer_sources": producer_sources,
    }
    (stage / "summary.json").write_bytes(pretty_json_bytes(summary))
    (stage / "provenance.json").write_bytes(pretty_json_bytes({
        "producer_family": "pipeline/dedup/source_*_core.py",
        "producer_sources": producer_sources,
        "inputs": inputs, "outputs": outputs,
    }))
    (stage / "_COMPLETE.json").write_bytes(pretty_json_bytes({
        "artifact": summary["artifact"],
        "summary_sha256": sha256_file(stage / "summary.json"),
        "provenance_sha256": sha256_file(stage / "provenance.json"),
        "outputs": outputs,
    }))


def require(root: Path, policy: SourcePolicy, stage: str):
    summary = json.loads((root / "summary.json").read_text())
    complete = json.loads((root / "_COMPLETE.json").read_text())
    if summary["artifact"] != {"name": policy.artifacts[stage], "version": policy.versions[stage]}:
        raise ValueError(f"unexpected artifact identity: {root}")
    if sha256_file(root / "summary.json") != complete["summary_sha256"]:
        raise ValueError(f"corrupt summary: {root}")
    if sha256_file(root / "provenance.json") != complete["provenance_sha256"]:
        raise ValueError(f"corrupt provenance: {root}")
    if complete["outputs"] != summary["outputs"]:
        raise ValueError(f"output digest manifest mismatch: {root}")
    for filename, digest in summary["outputs"].items():
        if sha256_file(root / filename) != digest:
            raise ValueError(f"corrupt output: {root / filename}")
    return summary, sha256_file(root / "summary.json")


def rows(path: Path) -> list[dict]:
    return list(iter_jsonl(path))


def components(uf: UnionFind, ids: list[str]) -> list[list[str]]:
    groups = defaultdict(list)
    for sid in ids:
        groups[uf.find(sid)].append(sid)
    return sorted((sorted(ids) for ids in groups.values()), key=lambda item: item[0])


def component_id(namespace: str, members: list[str]) -> str:
    return hashlib.sha256((namespace + "\n" + "\n".join(members) + "\n").encode()).hexdigest()


SPLITS = ("train", "valid", "test")
NEAR_THRESHOLD = 0.95
