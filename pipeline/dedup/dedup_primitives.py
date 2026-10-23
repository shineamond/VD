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
