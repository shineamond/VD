"""Label-blind, project/repository/G2 grouped MegaVul SSL holdout policy.

All decisions use only frozen group identities and group size. Pairs are
filtered *after* partition selection and never influence the selection.
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from typing import Iterable

TARGET_PERCENT = 10
MIN_PERCENT = 9
MAX_PERCENT = 11
POLICY_NAMESPACE = "megavul_ssl_project_repo_g2_10pct_v1"


def partition(
    ids: list[str], memberships: list[dict], metadata: Iterable[dict],
    pairs: list[dict],
) -> tuple[list[str], list[str], list[dict], list[str], list[dict]]:
    if not ids or ids != sorted(set(ids)):
        raise ValueError("MegaVul SSL requires sorted unique clean IDs")
    if len(memberships) != len(ids):
        raise ValueError("MegaVul G2 membership census mismatch")
    indexes = {sid: i for i, sid in enumerate(ids)}
    parent = list(range(len(ids)))
    weights = [1] * len(ids)

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def join(a: int, b: int) -> None:
        a, b = find(a), find(b)
        if a != b:
            if weights[a] < weights[b]:
                a, b = b, a
            parent[b] = a
            weights[a] += weights[b]

    family_first: dict[str, int] = {}
    seen_family_ids: set[str] = set()
    for row in memberships:
        sid, family = row["sample_id"], row["family_component_id"]
        if sid not in indexes or sid in seen_family_ids or not family:
            raise ValueError("invalid/duplicate MegaVul G2 membership")
        seen_family_ids.add(sid)
        i = indexes[sid]
        if family in family_first:
            join(i, family_first[family])
        else:
            family_first[family] = i
    if seen_family_ids != set(ids):
        raise ValueError("incomplete MegaVul G2 memberships")

    project_first: dict[str, int] = {}
    repo_first: dict[str, int] = {}
    seen_metadata: set[str] = set()
    for row in metadata:
        sid = row["sample_id"]
        i = indexes.get(sid)
        if i is None:
            continue
        project, repository = row.get("project"), row.get("repository_context")
        if (
            sid in seen_metadata
            or not isinstance(project, str) or not project.strip()
            or not isinstance(repository, str) or not repository.strip()
        ):
            raise ValueError("missing/ambiguous MegaVul project provenance")
        seen_metadata.add(sid)
        for key, first in ((project, project_first), (repository, repo_first)):
            if key in first:
                join(i, first[key])
            else:
                first[key] = i
    if seen_metadata != set(ids):
        raise ValueError("incomplete MegaVul project/repository coverage")

    groups: dict[int, list[str]] = defaultdict(list)
    for sid, i in indexes.items():
        groups[find(i)].append(sid)
    # Stable group identity independent of union-find root and input order.
    group_id = {root: min(members) for root, members in groups.items()}
    ordered = sorted(groups, key=lambda root: (
        hashlib.sha256(
            f"{POLICY_NAMESPACE}:{group_id[root]}".encode("utf-8")
        ).hexdigest(), group_id[root],
    ))
    target = len(ids) * TARGET_PERCENT / 100
    ceiling = len(ids) * MAX_PERCENT / 100
    chosen: set[int] = set()
    count = 0
    for root in ordered:
        new_count = count + len(groups[root])
        if new_count <= ceiling and abs(target - new_count) < abs(target - count):
            chosen.add(root)
            count = new_count
    if (
        not chosen or count >= len(ids)
        or not (MIN_PERCENT * len(ids) <= 100 * count <= MAX_PERCENT * len(ids))
    ):
        raise ValueError("MegaVul grouped SSL VALID cannot meet 9–11% guard")
    valid = sorted(sid for root in chosen for sid in groups[root])
    valid_set = set(valid)
    train = sorted(set(ids) - valid_set)

    filtered = []
    endpoints = set()
    for pair in pairs:
        v, p = pair["vulnerable_id"], pair["patched_id"]
        if v not in indexes or p not in indexes:
            raise ValueError("ranking pair endpoint outside MegaVul clean pool")
        if (v in valid_set) != (p in valid_set):
            raise ValueError("ranking pair cuts project/repository/G2 group")
        if v not in valid_set:
            filtered.append(pair)
            endpoints.update((v, p))
    if not filtered:
        raise ValueError("MegaVul SSL partition leaves no ranking pairs")
    family_counts = Counter(find(i) for i in family_first.values())
    project_counts = Counter(find(i) for i in project_first.values())
    repository_counts = Counter(find(i) for i in repo_first.values())
    audit = [
        {
            "group_id": group_id[root],
            "ssl_split": "valid" if root in chosen else "train",
            "samples": len(groups[root]),
            "g2_families": family_counts[root],
            "projects": project_counts[root],
            "repository_contexts": repository_counts[root],
            "member_ids_sha256": hashlib.sha256(
                "".join(f"{sid}\n" for sid in sorted(groups[root])).encode()
            ).hexdigest(),
        }
        for root in sorted(groups, key=lambda r: group_id[r])
    ]
    return train, valid, filtered, sorted(endpoints), audit
