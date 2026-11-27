"""CPU-only TEST evaluation and paired family-bootstrap comparisons.

No train/score command imports this module. TEST labels are opened ONLY here.
Frozen TEST subsets are evaluated from the SAME stored full-TEST scores.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from pipeline.pdbert.common import atomic_json, digest, ids, read_json, rows


def truth(cohort_dir, dataset):
    mapping = {}
    for row in rows(cohort_dir / "labels_and_families.jsonl"):
        sid = row.get("sample_id", row.get("id"))
        if sid in mapping:
            raise ValueError("duplicate cohort metadata id")
        mapping[sid] = row
    test_ids = ids(cohort_dir / "test_full.ids")
    result = {}
    for sid in test_ids:
        row = mapping[sid]
        if (
            row.get("split") != "test"
            or type(row.get("label")) is not int
            or row["label"] not in (0, 1)
        ):
            raise ValueError("frozen TEST truth metadata mismatch")
        if not isinstance(row.get("family_id"), str) or not row["family_id"]:
            raise ValueError("TEST family id missing")
        result[sid] = row
    return result


def score_receipt(seed_dir, expected_ids):
    from pipeline.pdbert.scores import load_pdbert_scores

    receipt = read_json(seed_dir / "_TEST_SCORES_COMPLETE.json")
    selected = read_json(seed_dir / "_VALID_COMPLETE.json")
    if (
        receipt["identity"] != selected["identity"]
        or receipt["checkpoint_sha256"] != selected["best_sha256"]
    ):
        raise ValueError("TEST scores/VALID selection identity mismatch")
    if selected["best"].get("threshold_score_type") != "logit":
        raise ValueError("PDBERT TEST selection must use a frozen logit threshold")
    scores_dir = seed_dir / "scores" / "test" / "selected"
    if (
        digest(scores_dir / "manifest.json") != receipt["scores_manifest_sha256"]
        or receipt["test_metrics_computed"] is not False
    ):
        raise ValueError("TEST receipt invalid or TEST metrics leaked into scoring")
    score, _, manifest = load_pdbert_scores(scores_dir, expected_ids=expected_ids)
    if manifest["checkpoint_sha256"] != selected["best_sha256"]:
        raise ValueError("TEST checkpoint SHA mismatch")
    return score, selected, receipt


def subset_metrics(subset_ids, metadata, scores, selection):
    import numpy as np

    from pipeline.evaluation.downstream_metrics import (
        classification_metrics,
        threshold_free_metrics,
    )

    order = sorted(subset_ids)
    if set(order) - set(scores) or set(order) - set(metadata):
        raise ValueError("TEST subset scoring/label coverage incomplete")
    y = np.asarray([metadata[sid]["label"] for sid in order], dtype=np.int64)
    s = np.asarray([scores[sid] for sid in order], dtype=np.float64)
    threshold = {
        "threshold_kind": selection["best"]["threshold_kind"],
        "threshold": selection["best"]["threshold"],
    }
    result = classification_metrics(y, s, threshold)
    try:
        result.update(threshold_free_metrics(y, s, require_two_classes=True))
    except ValueError:
        result.update(
            {
                "average_precision": None,
                "auroc": None,
                "samples": len(y),
                "n_pos": int(y.sum()),
                "n_neg": int(len(y) - y.sum()),
                "note": "single-class subset: AP/AUROC not reported",
            }
        )
    return result


def evaluate(*, dataset, seed_dir, cohort_dir, output_dir, hard_dir=None, prepared_dir=None):
    if (output_dir / "_COMPLETE.json").exists():
        raise FileExistsError("completed CPU evaluation will not be overwritten")
    metadata = truth(cohort_dir, dataset)
    full = ids(cohort_dir / "test_full.ids")
    score, selection, receipt = score_receipt(seed_dir, full)
    subsets = {
        "test_full": full,
        "test_without_mixed_label": ids(cohort_dir / "test_without_mixed_label.ids"),
    }
    mixed_file = cohort_dir / "test_mixed_label_review.ids"
    if mixed_file.exists():
        members = [s.strip() for s in mixed_file.read_text().splitlines() if s.strip()]
        if members:
            subsets["test_mixed_label_review"] = members
    if dataset == "primevul":
        subsets["test_no_cross_split_family"] = ids(cohort_dir / "test_no_cross_split_family.ids")
        cross_file = cohort_dir / "test_cross_split_family_review.ids"
        if cross_file.exists():
            cross = [s.strip() for s in cross_file.read_text().splitlines() if s.strip()]
            if cross:
                subsets["test_cross_split_family_review"] = cross
    if any(set(subset) - set(full) for subset in subsets.values()):
        raise ValueError("frozen TEST subset is not contained in full TEST")
    metrics = {
        name: subset_metrics(subset, metadata, score, selection) for name, subset in subsets.items()
    }
    if dataset == "primevul" and hard_dir is not None:
        from pipeline.evaluation.downstream_metrics import paired_metrics

        all_pairs = [
            {"vulnerable_id": r["a"], "patched_id": r["b"]}
            for r in rows(hard_dir / "official_pairs.jsonl")
            if r["split"] == "test"
        ]
        if not all_pairs or any(
            p["vulnerable_id"] not in score or p["patched_id"] not in score for p in all_pairs
        ):
            raise ValueError("PrimeVul official TEST pair authority/coverage mismatch")
        metrics["test_full"]["official_pairs"] = paired_metrics(
            score,
            all_pairs,
            threshold_selection={
                "threshold_kind": selection["best"]["threshold_kind"],
                "threshold": selection["best"]["threshold"],
            },
        )
    result = {
        "artifact": "pdbert_cpu_test_evaluation_v1",
        "dataset": dataset,
        "seed": selection["identity"]["seed"],
        "arm": selection["identity"]["arm"],
        "selection_sha256": digest(seed_dir / "selection.json"),
        "scores_manifest_sha256": receipt["scores_manifest_sha256"],
        "cohort_complete_sha256": digest(cohort_dir / "_COMPLETE.json"),
        "subsets": metrics,
    }
    if prepared_dir is not None:
        prepared = read_json(prepared_dir / "manifest.json")
        if prepared["dataset"] != dataset:
            raise ValueError("prepared graph-coverage dataset mismatch")
        result["graph_coverage"] = prepared["counts"]
        result["prepared_manifest_sha256"] = digest(prepared_dir / "manifest.json")
    output_dir.mkdir(parents=True, exist_ok=True)
    atomic_json(output_dir / "metrics.json", result)
    atomic_json(
        output_dir / "_COMPLETE.json", {"metrics_sha256": digest(output_dir / "metrics.json")}
    )
    print(
        json.dumps(
            {
                "dataset": dataset,
                "seed": result["seed"],
                "arm": result["arm"],
                "subsets": {
                    k: {"n": v["samples"], "AP": v["average_precision"]} for k, v in metrics.items()
                },
            },
            sort_keys=True,
        ),
        flush=True,
    )
    return result


def _ap_order_plan(y, s):
    """Pre-sort once for weighted bootstrap and group tied score values."""
    import numpy as np

    index = np.argsort(-s, kind="mergesort")
    sorted_scores = s[index]
    endpoints = np.flatnonzero(np.r_[sorted_scores[1:] != sorted_scores[:-1], True])
    return index, endpoints


def _weighted_ap(y, weight, plan):
    import numpy as np

    index, endpoints = plan
    sorted_y = y[index]
    sorted_w = weight[index]
    positives = np.cumsum(sorted_w * sorted_y, dtype=np.float64)[endpoints]
    total = np.cumsum(sorted_w, dtype=np.float64)[endpoints]
    total_pos = positives[-1]
    # As in the reference weighted AP, an all-positive resample is valid
    # (AP=1). Only resamples with zero positive weight are undefined.
    if total_pos <= 0:
        return None
    recall = positives / total_pos
    precision = positives / np.maximum(total, 1)
    return float(np.sum((recall - np.r_[0.0, recall[:-1]]) * precision))


def compare(
    *,
    dataset,
    cohort_dir,
    run_root,
    seeds,
    a_arm,
    b_arm,
    output_dir,
    resamples=2000,
    rng_seed=20261119,
):
    import numpy as np

    if len(seeds) != len(set(seeds)) or not seeds or a_arm == b_arm:
        raise ValueError("distinct arms and unique paired seeds required")
    if resamples < 1:
        raise ValueError("positive bootstrap resamples required")
    if (output_dir / "_COMPLETE.json").exists():
        raise FileExistsError("comparison output already completed")
    metadata = truth(cohort_dir, dataset)
    names = sorted(metadata)
    y = np.asarray([metadata[sid]["label"] for sid in names], dtype=np.int8)
    family = [metadata[sid]["family_id"] for sid in names]
    keys = sorted(set(family))
    group_index = {k: i for i, k in enumerate(keys)}
    families = np.asarray([group_index[f] for f in family], dtype=np.int32)
    if len(keys) < 2 or not (np.any(y == 0) and np.any(y == 1)):
        raise ValueError("family bootstrap needs nontrivial TEST with both labels")
    all_scores = {a_arm: [], b_arm: []}
    for arm in (a_arm, b_arm):
        for seed in seeds:
            d = run_root / "main" / arm / f"seed-{seed}"
            score, selection, _ = score_receipt(d, names)
            if selection["identity"]["arm"] != arm or selection["identity"]["seed"] != seed:
                raise ValueError("paired seed/arm identity mismatch")
            all_scores[arm].append(np.asarray([score[n] for n in names], dtype=np.float64))
    plans = {arm: [_ap_order_plan(y, s) for s in all_scores[arm]] for arm in (a_arm, b_arm)}
    original = np.ones(len(names), dtype=np.float64)
    observed_a = [_weighted_ap(y, original, p) for p in plans[a_arm]]
    observed_b = [_weighted_ap(y, original, p) for p in plans[b_arm]]
    observed = np.asarray(observed_a) - np.asarray(observed_b)
    rng = np.random.default_rng(rng_seed)
    deltas = []
    skipped = 0
    for replicate in range(resamples):
        draw = rng.integers(0, len(keys), size=len(keys))
        counts = np.bincount(draw, minlength=len(keys))
        weights = counts[families].astype(np.float64)
        aps_a = [_weighted_ap(y, weights, p) for p in plans[a_arm]]
        aps_b = [_weighted_ap(y, weights, p) for p in plans[b_arm]]
        if any(v is None for v in [*aps_a, *aps_b]):
            skipped += 1
            continue
        deltas.append(float(np.mean(np.asarray(aps_a) - np.asarray(aps_b))))
    if len(deltas) < max(100, resamples // 2):
        raise ValueError("too many degenerate TEST family bootstrap resamples")
    ci = np.quantile(deltas, [0.00625, 0.99375])
    result = {
        "artifact": "pdbert_paired_family_bootstrap_v1",
        "dataset": dataset,
        "compare": f"{a_arm}-{b_arm}",
        "seeds": seeds,
        "families": len(keys),
        "resamples": resamples,
        "valid_resamples": len(deltas),
        "degenerate_resamples": skipped,
        "confidence_level": 0.9875,
        "bootstrap_unit": "frozen_TEST_family",
        "rng_seed": rng_seed,
        "per_seed_delta_ap": observed.tolist(),
        "delta_ap_mean": float(observed.mean()),
        "delta_ap_sd": float(observed.std(ddof=1)) if len(observed) > 1 else None,
        "ci_low": float(ci[0]),
        "ci_high": float(ci[1]),
        "cohort_complete_sha256": digest(cohort_dir / "_COMPLETE.json"),
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    atomic_json(output_dir / "comparison.json", result)
    atomic_json(
        output_dir / "_COMPLETE.json", {"comparison_sha256": digest(output_dir / "comparison.json")}
    )
    print(json.dumps(result, sort_keys=True), flush=True)
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=("evaluate", "summary"))
    ap.add_argument("--dataset", choices=("primevul", "diversevul"), required=True)
    ap.add_argument("--cohort-dir", type=Path, required=True)
    ap.add_argument("--seed-dir", type=Path)
    ap.add_argument("--hard-dir", type=Path)
    ap.add_argument("--prepared-dir", type=Path)
    ap.add_argument("--run-root", type=Path)
    ap.add_argument("--ssl-root", type=Path)
    ap.add_argument("--cache-dir", type=Path)
    ap.add_argument("--output-dir", type=Path, required=True)
    ap.add_argument("--seeds", default="0,1,2,3,4")
    ap.add_argument("--resamples", type=int, default=2000)
    ap.add_argument("--rng-seed", type=int, default=20261119)
    a = ap.parse_args()
    if a.action == "evaluate":
        if a.seed_dir is None:
            raise ValueError("--seed-dir required")
        evaluate(
            dataset=a.dataset,
            seed_dir=a.seed_dir,
            cohort_dir=a.cohort_dir,
            output_dir=a.output_dir,
            hard_dir=a.hard_dir,
            prepared_dir=a.prepared_dir,
        )
    elif a.action == "summary":
        if a.run_root is None:
            raise ValueError("--run-root required")
        from pipeline.pdbert.summary import summarize

        summarize(
            dataset=a.dataset,
            cohort_dir=a.cohort_dir,
            run_root=a.run_root,
            seeds=[int(s) for s in a.seeds.split(",")],
            output_dir=a.output_dir,
            resamples=a.resamples,
            rng_seed=a.rng_seed,
            ssl_root=a.ssl_root,
            cache_dir=a.cache_dir,
        )


if __name__ == "__main__":
    main()
