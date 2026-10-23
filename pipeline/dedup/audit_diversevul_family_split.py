from __future__ import annotations

import argparse
import hashlib
import math
from collections import Counter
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
    from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact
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
    from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact


ARTIFACT = {"name": "diversevul_family_split_audit", "version": 2}
_REQUIRED_HARD = {"name": "diversevul_hard_equivalence", "version": 4}
_REQUIRED_FAMILY = {"name": "diversevul_final_function_family_relations", "version": 4}

# This is a candidate-only audit policy, not a published split or clean pool.
SPLIT_POLICY = {
    "name": "diversevul_function_family_grouped_split_candidate",
    "version": 1,
    "seed": 42,
    "splits": {"train": 0.8, "valid": 0.1, "test": 0.1},
    "objective": "sum_over_splits_squared_relative_sample_and_positive_target_errors",
    "sample_weight": 1.0,
    "positive_weight": 1.0,
    "sort": "clean_count_desc_positive_count_desc_seeded_sha256_asc",
    "local_refinement": "two_deterministic_single_family_move_passes",
    "max_split_fraction_error": 0.0025,
    "min_valid_test_positive": 1000,
    "min_valid_test_negative": 1000,
    "max_original_family_fraction_of_smallest_split_target": 0.01,
}
SPLITS = tuple(SPLIT_POLICY["splits"])


def _load_hard(
    hard_dir: Path,
) -> tuple[dict[str, tuple[int, bool]], dict[str, int]]:
    """Read frozen hard decisions; reject inconsistent aliases and conflicts."""
    sample_rows: dict[str, tuple[int, str, str | None, bool]] = {}
    for row in iter_jsonl(hard_dir / "sample_keys.jsonl"):
        sid = row["sample_id"]
        label = row["label"]
        if (
            not isinstance(sid, str)
            or not sid
            or sid in sample_rows
            or type(label) is not int
            or label not in (0, 1)
            or row.get("orig_split") is not None
            or row.get("cross_split_hard_equivalence") is not False
        ):
            raise ValueError(f"invalid hard sample record: {sid}")
        mixed = row["mixed_label_hard_equivalence"]
        component = row["hard_equivalence_component_id"]
        rep = row["hard_equivalence_representative_sample_id"]
        reasons = row["clean_exclusion_reasons_post_cap"]
        if (
            type(mixed) is not bool
            or not isinstance(component, str)
            or not component
            or reasons != (["conflicting_label_hard_equivalence"] if mixed else [])
            or (mixed and rep is not None)
            or (not mixed and (not isinstance(rep, str) or not rep))
        ):
            raise ValueError(f"inconsistent hard exclusion: {sid}")
        sample_rows[sid] = (label, component, rep, mixed)

    aliases: set[str] = set()
    for row in iter_jsonl(hard_dir / "same_label_aliases.jsonl"):
        sid = row["alias_sample_id"]
        if sid in aliases or sid not in sample_rows:
            raise ValueError(f"invalid hard alias: {sid}")
        label, component, rep, mixed = sample_rows[sid]
        if (
            mixed
            or rep == sid
            or row["representative_sample_id"] != rep
            or row["component_id"] != component
            or row["reason_code"] != "same_label_hard_equivalence"
        ):
            raise ValueError(f"hard alias mismatch: {sid}")
        aliases.add(sid)

    conflicts: set[str] = set()
    conflict_components = 0
    for row in iter_jsonl(hard_dir / "conflicting_label_components.jsonl"):
        members = row["member_ids"]
        if (
            not members
            or members != sorted(set(members))
            or row["size"] != len(members)
            or row["labels"] != [0, 1]
            or not row["mixed_label"]
        ):
            raise ValueError("malformed hard-conflict component")
        conflict_components += 1
        for sid in members:
            if sid in conflicts or sid not in sample_rows:
                raise ValueError(f"duplicate/unknown conflict member: {sid}")
            label, component, _, mixed = sample_rows[sid]
            if not mixed or component != row["component_id"] or label not in (0, 1):
                raise ValueError(f"hard conflict identity mismatch: {sid}")
            conflicts.add(sid)

    clean: dict[str, tuple[int, bool]] = {}
    clean_count = Counter()
    for sid, (label, component, rep, mixed) in sample_rows.items():
        if mixed:
            if sid not in conflicts or sid in aliases:
                raise ValueError(f"missing or overlapping hard conflict: {sid}")
            clean[sid] = (label, False)
            clean_count["conflict"] += 1
        else:
            if rep not in sample_rows:
                raise ValueError(f"hard representative missing: {sid}")
            representative = sample_rows[rep]
            if (
                representative[0] != label
                or representative[1] != component
                or representative[2] != rep
                or representative[3]
            ):
                raise ValueError(f"hard representative inconsistency: {sid}")
            alias = sid != rep
            if (sid in aliases) != alias or sid in conflicts:
                raise ValueError(f"missing or extra hard alias: {sid}")
            clean[sid] = (label, not alias)
            clean_count["alias" if alias else "eligible"] += 1
            if not alias:
                clean_count[f"clean_label_{label}"] += 1
    if (
        len(conflicts) != clean_count["conflict"]
        or len(aliases) != clean_count["alias"]
    ):
        raise ValueError("hard exclusion coverage mismatch")
    return clean, {
        "universe_samples": len(clean),
        "eligible_samples": clean_count["eligible"],
        "eligible_positive": clean_count["clean_label_1"],
        "eligible_negative": clean_count["clean_label_0"],
        "hard_conflict_samples": clean_count["conflict"],
        "hard_conflict_components": conflict_components,
        "same_label_alias_samples": clean_count["alias"],
    }


def _load_families(
    family_dir: Path, sample_info: dict[str, tuple[int, bool]]
) -> tuple[list[tuple[str, int, int, int]], dict[str, int]]:
    """Each G2 family remains indivisible, including excluded historical members."""
    unseen = set(sample_info)
    seen_family_ids: set[str] = set()
    groups: list[tuple[str, int, int, int]] = []
    inactive = 0
    max_original = 0
    max_clean = 0
    positive = 0
    eligible = 0
    for row in iter_jsonl(family_dir / "family_components.jsonl"):
        fid = row["family_component_id"]
        ids = row["member_ids"]
        if (
            not isinstance(fid, str)
            or not fid
            or fid in seen_family_ids
            or not ids
            or ids != sorted(set(ids))
            or row["size"] != len(ids)
            or row.get("cross_split") is not False
            or row.get("splits") != [None]
        ):
            raise ValueError(f"invalid G2 family: {fid}")
        seen_family_ids.add(fid)
        labels = set()
        n = 0
        p = 0
        for sid in ids:
            if sid not in unseen:
                raise ValueError(f"duplicate/unknown G2 membership: {sid}")
            unseen.remove(sid)
            label, is_clean = sample_info[sid]
            labels.add(label)
            if is_clean:
                n += 1
                p += label
        if row["labels"] != sorted(labels) or row["mixed_label"] != (len(labels) > 1):
            raise ValueError(f"G2 family label census mismatch: {fid}")
        if n == 0:
            inactive += 1
        eligible += n
        positive += p
        max_original = max(max_original, len(ids))
        max_clean = max(max_clean, n)
        groups.append((fid, n, p, len(ids)))
    if unseen:
        raise ValueError(f"G2 coverage missing {len(unseen)} hard sample IDs")
    return groups, {
        "g2_families": len(groups),
        "active_g2_families": len(groups) - inactive,
        "inactive_g2_families": inactive,
        "eligible_samples": eligible,
        "eligible_positive": positive,
        "max_original_g2_family": max_original,
        "max_clean_g2_family": max_clean,
    }


def _cost(n: int, p: int, target_n: float, target_p: float) -> float:
    return ((n - target_n) / target_n) ** 2 + ((p - target_p) / target_p) ** 2


def _assign(
    groups: list[tuple[str, int, int, int]], total_n: int, total_p: int
) -> tuple[dict[str, str | None], dict[str, dict[str, int]], float]:
    if total_n <= 0 or total_p <= 0:
        raise ValueError("split assignment requires clean samples of both labels")
    target = {
        s: (total_n * fraction, total_p * fraction)
        for s, fraction in SPLIT_POLICY["splits"].items()
    }
    totals = {s: {"samples": 0, "positive": 0, "families": 0} for s in SPLITS}
    assignments: dict[str, str | None] = {}
    ranked = sorted(
        groups,
        key=lambda g: (
            -g[1],
            -g[2],
            hashlib.sha256(f"{SPLIT_POLICY['seed']}\n{g[0]}\n".encode()).digest(),
        ),
    )
    for fid, n, p, _ in ranked:
        if not n:
            assignments[fid] = None
            continue
        choice = None
        min_delta = math.inf
        for split in SPLITS:
            current = totals[split]
            tn, tp = target[split]
            delta = _cost(
                current["samples"] + n, current["positive"] + p, tn, tp
            ) - _cost(current["samples"], current["positive"], tn, tp)
            if delta < min_delta:
                choice, min_delta = split, delta
        assert choice is not None
        assignments[fid] = choice
        totals[choice]["samples"] += n
        totals[choice]["positive"] += p
        totals[choice]["families"] += 1

    # Refinement reduces only the preregistered objective, never class support
    # or test performance. Each accepted move strictly decreases the loss.
    for _ in range(2):
        moved = False
        for fid, n, p, _ in ranked:
            if not n:
                continue
            current_name = assignments[fid]
            assert current_name is not None
            src = totals[current_name]
            src_tn, src_tp = target[current_name]
            src_delta = _cost(
                src["samples"] - n, src["positive"] - p, src_tn, src_tp
            ) - _cost(src["samples"], src["positive"], src_tn, src_tp)
            choice = current_name
            min_delta = 0.0
            for candidate in SPLITS:
                if candidate == current_name:
                    continue
                dst = totals[candidate]
                tn, tp = target[candidate]
                delta = (
                    src_delta
                    + _cost(dst["samples"] + n, dst["positive"] + p, tn, tp)
                    - _cost(dst["samples"], dst["positive"], tn, tp)
                )
                if delta < min_delta - 1e-15:
                    choice, min_delta = candidate, delta
            if choice != current_name:
                assignments[fid] = choice
                src["samples"] -= n
                src["positive"] -= p
                src["families"] -= 1
                dst = totals[choice]
                dst["samples"] += n
                dst["positive"] += p
                dst["families"] += 1
                moved = True
        if not moved:
            break

    objective = sum(
        _cost(totals[s]["samples"], totals[s]["positive"], *target[s]) for s in SPLITS
    )
    return assignments, totals, objective


def build(*, hard_dir: Path, family_dir: Path, output_dir: Path) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    hard_summary, hard_identity = validate_completed_artifact(hard_dir, _REQUIRED_HARD)
    family_summary, family_identity = validate_completed_artifact(
        family_dir, _REQUIRED_FAMILY
    )
    if (
        hard_summary.get("scope", {}).get("clean_pool_frozen") is not False
        or family_summary.get("scope", {}).get("split_assignment_frozen") is not False
        or not family_summary.get("scope", {}).get("near_clone_applied")
    ):
        raise ValueError("input artifacts are not unsplit post-cap hard/G2 relations")
    sample_info, clean_census = _load_hard(hard_dir)
    if clean_census["universe_samples"] != hard_summary["scope"]["qualified_samples"]:
        raise ValueError("hard-equivalence sample census mismatch")
    if (
        clean_census["hard_conflict_components"]
        != hard_summary["hard_equivalence_union"]["mixed_label_duplicate_groups"]
    ):
        raise ValueError("hard-conflict component count mismatch")
    if (
        clean_census["hard_conflict_samples"]
        != hard_summary["hard_equivalence_union"][
            "samples_in_mixed_label_duplicate_groups"
        ]
    ):
        raise ValueError("hard-conflict sample count mismatch")
    if (
        clean_census["same_label_alias_samples"]
        != hard_summary["decisions"]["same_label_aliases"]
    ):
        raise ValueError("hard-alias count mismatch")
    groups, family_census = _load_families(family_dir, sample_info)
    if (
        family_census["g2_families"]
        != family_summary["final_family_census"]["components"]
        or family_census["eligible_samples"] != clean_census["eligible_samples"]
        or family_census["eligible_positive"] != clean_census["eligible_positive"]
        or len(sample_info) != family_summary["scope"]["closed_world_qualified_samples"]
    ):
        raise ValueError("G2/hard closed-world or clean coverage mismatch")

    assignments, totals, objective = _assign(
        groups, clean_census["eligible_samples"], clean_census["eligible_positive"]
    )
    n = clean_census["eligible_samples"]
    p = clean_census["eligible_positive"]
    if (
        sum(v["samples"] for v in totals.values()) != n
        or sum(v["positive"] for v in totals.values()) != p
        or sum(v["families"] for v in totals.values())
        != family_census["active_g2_families"]
    ):
        raise ValueError("candidate assignment coverage mismatch")

    tolerance = SPLIT_POLICY["max_split_fraction_error"]
    split_census: dict[str, dict[str, Any]] = {}
    failed: list[str] = []
    for split in SPLITS:
        info = totals[split]
        fraction = SPLIT_POLICY["splits"][split]
        n_fraction_error = abs(info["samples"] / n - fraction)
        p_fraction_error = abs(info["positive"] / p - fraction)
        split_census[split] = {
            **info,
            "negative": info["samples"] - info["positive"],
            "target_fraction": fraction,
            "sample_fraction": info["samples"] / n,
            "positive_fraction": info["positive"] / p,
            "sample_fraction_abs_error": n_fraction_error,
            "positive_fraction_abs_error": p_fraction_error,
        }
        if n_fraction_error > tolerance:
            failed.append(f"{split}_sample_balance")
        if p_fraction_error > tolerance:
            failed.append(f"{split}_positive_balance")
        if split in ("valid", "test"):
            if info["positive"] < SPLIT_POLICY["min_valid_test_positive"]:
                failed.append(f"{split}_positive_support")
            if (
                info["samples"] - info["positive"]
                < SPLIT_POLICY["min_valid_test_negative"]
            ):
                failed.append(f"{split}_negative_support")
    giant_limit = (
        n
        * min(SPLIT_POLICY["splits"].values())
        * SPLIT_POLICY["max_original_family_fraction_of_smallest_split_target"]
    )
    if family_census["max_original_g2_family"] > giant_limit:
        failed.append("giant_original_g2_family")

    # Candidate records contain no clean sample IDs or frozen split manifests.
    # Inactive G2 families are represented explicitly with a null assignment.
    candidate_rows = (
        {
            "family_component_id": fid,
            "clean_samples": count,
            "positive_samples": positive,
            "negative_samples": count - positive,
            "original_g2_samples": original,
            "candidate_split": assignments[fid],
        }
        for fid, count, positive, original in sorted(groups)
    )
    output_dir.mkdir(parents=True)
    count, digest = write_jsonl(
        output_dir / "candidate_family_assignments.jsonl", candidate_rows
    )
    if count != family_census["g2_families"]:
        raise ValueError("candidate family row count mismatch")
    outputs = {"candidate_family_assignments.jsonl": {"rows": count, "sha256": digest}}
    summary = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "scope": {
            "candidate_only": True,
            "split_assignment_frozen": False,
            "clean_pool_frozen": False,
            "training_ids_materialized": False,
        },
        "policy": SPLIT_POLICY,
        "hard_clean_census": clean_census,
        "family_clean_census": family_census,
        "candidate_split_census": split_census,
        "objective_value": objective,
        "acceptance": {
            "passed": not failed,
            "failed_gates": failed,
            "giant_original_family_limit_samples": giant_limit,
        },
        "inputs": {
            "hard": {
                **hard_identity,
                "sample_keys_sha256": sha256_file(hard_dir / "sample_keys.jsonl"),
                "same_label_aliases_sha256": sha256_file(
                    hard_dir / "same_label_aliases.jsonl"
                ),
                "conflicting_label_components_sha256": sha256_file(
                    hard_dir / "conflicting_label_components.jsonl"
                ),
            },
            "g2": {
                **family_identity,
                "family_components_sha256": sha256_file(
                    family_dir / "family_components.jsonl"
                ),
            },
        },
        "outputs": outputs,
    }
    provenance = {
        "artifact": ARTIFACT,
        "inputs": summary["inputs"],
        "producer_source_sha256": sha256_file(Path(__file__)),
    }
    atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(output_dir / "provenance.json", pretty_json_bytes(provenance))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes(
            {
                "artifact": ARTIFACT,
                "summary_sha256": sha256_file(output_dir / "summary.json"),
                "provenance_sha256": sha256_file(output_dir / "provenance.json"),
                "outputs": {
                    name: row["sha256"] for name, row in sorted(outputs.items())
                },
            }
        ),
    )
    print(
        "DiverseVul family split feasibility: "
        + ("PASS" if not failed else f"FAIL gates={','.join(failed)}")
        + " (candidate audit only; no frozen split)"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hard-dir", type=Path, required=True)
    parser.add_argument("--family-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(
        hard_dir=args.hard_dir.resolve(),
        family_dir=args.family_dir.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
