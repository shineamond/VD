from __future__ import annotations
"""Deterministic DiverseVul Family 80/10/10 split optimizer and producer."""
import argparse
import hashlib
import math
from pathlib import Path
from pipeline.dedup.dedup_primitives import SPLITS
from pipeline.dedup import family_components_core as _source_only_core

SPLIT_POLICY = {
    "name": "diversevul_function_family_grouped_split_candidate",
    "version": 1, "seed": 42,
    "splits": {"train": 0.8, "valid": 0.1, "test": 0.1},
    "objective": "sum_over_splits_squared_relative_sample_and_positive_target_errors",
    "sample_weight": 1.0, "positive_weight": 1.0,
    "sort": "clean_count_desc_positive_count_desc_seeded_sha256_asc",
    "local_refinement": "two_deterministic_single_family_move_passes",
    "max_split_fraction_error": 0.0025,
    "min_valid_test_positive": 1000, "min_valid_test_negative": 1000,
    "max_original_family_fraction_of_smallest_split_target": 0.01,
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


def build(*, hard_dir: Path, families_dir: Path, output_dir: Path) -> None:
    """Build the current, graph-independent audit_diversevul_family_split stage."""
    from pipeline.dedup.build_diversevul_hard_equivalence import POLICY
    _source_only_core.build_source_split(POLICY, hard_dir=hard_dir, families_dir=families_dir, output_dir=output_dir)


def main():
    parser = argparse.ArgumentParser(description="diversevul source-only split")
    parser.add_argument("--hard-dir", type=Path, required=True)
    parser.add_argument("--families-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(hard_dir=args.hard_dir, families_dir=args.families_dir, output_dir=args.output_dir)


if __name__ == '__main__':
    main()
