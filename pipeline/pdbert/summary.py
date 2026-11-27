"""One rerunnable CPU-only summary: A/B/C mean ± sample SD and C-B/C-A/B-A CI.

Consumes ONLY completed label-blind TEST score artifacts; TEST truth first
opened here. Never trains, selects a checkpoint, re-scores or invokes a GPU.
Preserves per-seed rows and all frozen TEST subset metrics. Code SHA is
observation-only; the scientific comparison is bound to dataset/seed/score IDs.
"""

from __future__ import annotations

import csv
import os
import tempfile
from pathlib import Path

from pipeline.pdbert.common import atomic_json, digest, ids, read_json
from pipeline.pdbert.evaluate import (
    _ap_order_plan,
    _weighted_ap,
    score_receipt,
    subset_metrics,
    truth,
)

METRICS = ("average_precision", "f1", "precision", "recall", "auroc", "mcc")


def frozen_subsets(cohort_dir, dataset):
    result = {
        "test_full": ids(cohort_dir / "test_full.ids"),
        "test_without_mixed_label": ids(cohort_dir / "test_without_mixed_label.ids"),
    }
    extras = ["test_mixed_label_review"]
    if dataset == "primevul":
        extras += ["test_no_cross_split_family", "test_cross_split_family_review"]
    for name in extras:
        file = cohort_dir / (name + ".ids")
        if file.is_file():
            selected = [
                part.strip()
                for part in file.read_text(encoding="utf-8").splitlines()
                if part.strip()
            ]
            if selected:
                if len(selected) != len(set(selected)):
                    raise ValueError("duplicate TEST subset IDs")
                result[name] = selected
    full = set(result["test_full"])
    if any(set(subset) - full for subset in result.values()):
        raise ValueError("TEST subset is not contained in full TEST")
    return result


def _stats(values):
    import numpy as np

    if not values or any(value is None for value in values):
        return {"mean": None, "sample_sd": None}
    y = np.asarray(values, dtype=np.float64)
    if not bool(np.all(np.isfinite(y))):
        raise ValueError("nonfinite per-seed metric")
    return {
        "mean": float(np.mean(y)),
        "sample_sd": float(np.std(y, ddof=1)) if len(y) > 1 else None,
    }


def resource_totals(path, stage):
    """Work attempts only. Failed attempts count; killed attempts remain unknown."""
    files = sorted((path / "_resources").glob(stage + "-*.json"))
    attempts = []
    for file in files:
        value = read_json(file)
        if value.get("kind") != "resource_stage_attempt" or value.get("stage") != stage:
            raise ValueError(f"unexpected resource receipt: {file}")
        if value.get("already_complete_at_start"):
            continue
        attempts.append(value)
    seconds = [r["wall_seconds"] for r in attempts if r.get("wall_seconds") is not None]
    unknown = sum(r.get("wall_seconds") is None for r in attempts)

    def peak(field):
        values = [r[field] for r in attempts if r.get(field) is not None]
        return max(values) if values else None

    return {
        "attempts_with_work": len(attempts),
        "closed_attempts": len(seconds),
        "unclosed_attempts_unknown_duration": unknown,
        "closed_attempt_wall_seconds_sum": float(sum(seconds)),
        "sum_is_complete": not bool(unknown),
        "sampled_peak_rss_bytes": peak("rss_bytes_sampled_peak"),
        "cuda_peak_allocated_bytes": peak("cuda_peak_allocated_bytes"),
        "cuda_peak_reserved_bytes": peak("cuda_peak_reserved_bytes"),
        "measurements_are_gpu_allocation_hours": False,
    }


def aggregate_resources(rows, key):
    selected = [r[key] for r in rows if key in r and r[key] is not None]

    def peak(field):
        values = [r[field] for r in selected if r.get(field) is not None]
        return max(values) if values else None

    return {
        "recorded_seed_runs": len(selected),
        "closed_attempt_wall_seconds_sum": sum(
            r["closed_attempt_wall_seconds_sum"] for r in selected
        ),
        "unclosed_attempts_unknown_duration": sum(
            r["unclosed_attempts_unknown_duration"] for r in selected
        ),
        "complete_cost_observation": all(
            r["sum_is_complete"] and r["attempts_with_work"] > 0 for r in selected
        )
        and bool(selected),
        "sampled_peak_rss_bytes": peak("sampled_peak_rss_bytes"),
        "cuda_peak_allocated_bytes": peak("cuda_peak_allocated_bytes"),
        "cuda_peak_reserved_bytes": peak("cuda_peak_reserved_bytes"),
        "gpu_allocation_hours_measured": False,
    }


def _all_pair_bootstraps(
    *, dataset, metadata, score_vectors, seeds, resamples, rng_seed, cohort_sha
):
    """One shared family bootstrap for C-B, C-A and B-A.

    All score arrays are from the same already-verified full TEST scoring
    artifacts. Per-arm AP ranking is planned once and reused across pairs.
    """
    import numpy as np

    sample_ids = sorted(metadata)
    y = np.asarray([metadata[sid]["label"] for sid in sample_ids], dtype=np.int8)
    family_names = sorted({metadata[sid]["family_id"] for sid in sample_ids})
    if len(family_names) < 2 or not (np.any(y == 0) and np.any(y == 1)):
        raise ValueError("TEST family bootstrap needs two classes and at least two families")
    family_lookup = {name: i for i, name in enumerate(family_names)}
    families = np.asarray(
        [family_lookup[metadata[sid]["family_id"]] for sid in sample_ids], dtype=np.int32
    )
    plans = {
        arm: [_ap_order_plan(y, score_vectors[arm][seed]) for seed in seeds]
        for arm in ("A", "B", "C")
    }
    original_weights = np.ones(len(y), dtype=np.float64)
    observed = {
        arm: np.asarray(
            [_weighted_ap(y, original_weights, plan) for plan in plans[arm]], dtype=np.float64
        )
        for arm in plans
    }
    comparisons = (("C", "B"), ("C", "A"), ("B", "A"))
    draws = {f"{a}-minus-{b}": [] for a, b in comparisons}
    skipped = 0
    rng = np.random.default_rng(rng_seed)
    for _ in range(resamples):
        draw = rng.integers(0, len(family_names), size=len(family_names))
        counts = np.bincount(draw, minlength=len(family_names))
        weights = counts[families].astype(np.float64)
        ap = {arm: [_weighted_ap(y, weights, plan) for plan in plans[arm]] for arm in plans}
        if any(value is None for arr in ap.values() for value in arr):
            skipped += 1
            continue
        for a, b in comparisons:
            draws[f"{a}-minus-{b}"].append(float(np.mean(np.asarray(ap[a]) - np.asarray(ap[b]))))
    if resamples - skipped < max(100, resamples // 2):
        raise ValueError("too many degenerate family bootstrap resamples")
    results = {}
    for a, b in comparisons:
        tag = f"{a}-minus-{b}"
        differences = observed[a] - observed[b]
        ci = np.quantile(draws[tag], [0.00625, 0.99375])
        results[tag] = {
            "artifact": "pdbert_paired_family_bootstrap_v1",
            "dataset": dataset,
            "compare": f"{a}-{b}",
            "seeds": seeds,
            "families": len(family_names),
            "resamples": resamples,
            "valid_resamples": len(draws[tag]),
            "degenerate_resamples": skipped,
            "confidence_level": 0.9875,
            "bootstrap_unit": "frozen_TEST_family",
            "rng_seed": rng_seed,
            "per_seed_delta_ap": differences.tolist(),
            "delta_ap_mean": float(differences.mean()),
            "delta_ap_sd": (float(differences.std(ddof=1)) if len(differences) > 1 else None),
            "ci_low": float(ci[0]),
            "ci_high": float(ci[1]),
            "cohort_complete_sha256": cohort_sha,
        }
    return results


def summarize(
    *,
    dataset,
    cohort_dir,
    run_root,
    seeds,
    output_dir,
    resamples=2000,
    rng_seed=20261119,
    ssl_root=None,
    cache_dir=None,
):
    import numpy as np

    if (
        not seeds
        or len(seeds) != len(set(seeds))
        or any(type(s) is not int or s < 0 for s in seeds)
    ):
        raise ValueError("nonempty unique nonnegative seeds required")
    if not resamples > 0:
        raise ValueError("positive bootstrap resamples required")
    # Recompute on every invocation, including changed source code/parameters.
    # Only publish after EVERY requested seed, comparison and CSV succeeds.
    meta = truth(cohort_dir, dataset)
    subsets = frozen_subsets(cohort_dir, dataset)
    full = subsets["test_full"]
    if set(full) != set(meta):
        raise ValueError("frozen full TEST IDs differ from truth")
    arms = ("A", "B", "C")
    per_seed = []
    aggregates = []
    common_prepared = None
    score_vectors = {arm: {} for arm in arms}
    score_ids = sorted(meta)
    for arm in arms:
        records = {}
        for seed in seeds:
            path = run_root / "main" / arm / f"seed-{seed}"
            score, selection, score_meta = score_receipt(path, full)
            identity = selection["identity"]
            if (
                identity.get("dataset") != dataset
                or identity.get("arm") != arm
                or identity.get("seed") != seed
                or identity.get("mode") != "main"
            ):
                raise ValueError(f"completed TEST arm/seed identity differs: {arm}/{seed}")
            if identity.get("graph_control", "normal") != "normal":
                raise ValueError("primary A/B/C summary forbids exploratory graph_controls")
            if common_prepared is None:
                common_prepared = identity["prepared_manifest_sha256"]
            elif identity["prepared_manifest_sha256"] != common_prepared:
                raise ValueError("A/B/C did not use identical prepared TEST/TRAIN/VALID cohorts")
            score_vectors[arm][seed] = np.asarray(
                [score[sid] for sid in score_ids], dtype=np.float64
            )
            metrics = {
                name: subset_metrics(subset, meta, score, selection)
                for name, subset in subsets.items()
            }
            row = {
                "arm": arm,
                "seed": seed,
                "subsets": metrics,
                "checkpoint_sha256": selection["best_sha256"],
                "scores_manifest_sha256": score_meta["scores_manifest_sha256"],
                "validation_ap": selection["best"]["average_precision"],
                "downstream_resources": resource_totals(path, "downstream"),
                "test_scoring_resources": resource_totals(path, "test_scoring"),
            }
            if arm == "C" and ssl_root is not None:
                ssl_dir = ssl_root / f"seed-{seed}"
                ssl_receipt = read_json(ssl_dir / "_SSL_COMPLETE.json")
                if (
                    ssl_receipt.get("transfer_sha256") != identity.get("ssl_transfer_sha256")
                    or ssl_receipt["identity"]["seed"] != seed
                ):
                    raise ValueError("C SSL transfer/seed identity mismatch during summary")
                row["ssl_stats"] = ssl_receipt.get("training_stats")
                row["ssl_steps"] = ssl_receipt.get("global_step")
                row["ssl_epochs"] = ssl_receipt.get("epochs_completed")
                row["ssl_resources"] = resource_totals(ssl_dir, "ssl")
            per_seed.append(row)
            records[seed] = row
        for subset in subsets:
            record = {
                "dataset": dataset,
                "arm": arm,
                "subset": subset,
                "n_seeds": len(seeds),
                "seeds": seeds,
                "samples": len(subsets[subset]),
                "ssl_pretraining_applied": arm == "C",
                "total_compute_matched": False,
            }
            for metric in METRICS:
                vals = [records[seed]["subsets"][subset].get(metric) for seed in seeds]
                val = _stats(vals)
                record[metric + "_mean"] = val["mean"]
                record[metric + "_sample_sd"] = val["sample_sd"]
            aggregates.append(record)
    comparisons = _all_pair_bootstraps(
        dataset=dataset,
        metadata=meta,
        score_vectors=score_vectors,
        seeds=seeds,
        resamples=resamples,
        rng_seed=rng_seed,
        cohort_sha=digest(cohort_dir / "_COMPLETE.json"),
    )
    compute_by_arm = {}
    for arm in arms:
        arm_runs = [r for r in per_seed if r["arm"] == arm]
        record = {
            "downstream": aggregate_resources(arm_runs, "downstream_resources"),
            "test_scoring": aggregate_resources(arm_runs, "test_scoring_resources"),
        }
        if arm == "C":
            record["ssl"] = aggregate_resources(arm_runs, "ssl_resources")
            workload = [r["ssl_stats"] for r in arm_runs if r.get("ssl_stats") is not None]
            if len(workload) == len(arm_runs) and workload:
                record["ssl_workload_totals"] = {
                    key: sum(stat.get(key, 0) for stat in workload)
                    for key in sorted(set().union(*(stat.keys() for stat in workload)))
                }
        compute_by_arm[arm] = record
    result = {
        "artifact": "pdbert_all_arms_seed_summary_v1",
        "dataset": dataset,
        "seeds": seeds,
        "n_seeds": len(seeds),
        "cohort_complete_sha256": digest(cohort_dir / "_COMPLETE.json"),
        "prepared_manifest_sha256": common_prepared,
        "resamples": resamples,
        "rng_seed": rng_seed,
        "summary": aggregates,
        "per_seed": per_seed,
        "comparisons": comparisons,
        "compute_by_arm": compute_by_arm,
        "cache_resources": resource_totals(cache_dir, "cache") if cache_dir is not None else None,
        "compute_note": "SSL uses additional unlabeled TRAIN pretraining. Resource attempts are wall time; not measured GPU-hours. Interrupted attempts have unknown duration.",
        "code_hash_only_provenance": True,
    }
    # Report-only atomic publication. Never touch model/cache/TEST score paths.
    # A failed recomputation leaves the previously completed report unchanged.
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=".pdbert-summary-build-", dir=output_dir.parent
    ) as workspace:
        workspace = Path(workspace)
        staged = workspace / "summary"
        staged.mkdir()
        for tag, comparison in comparisons.items():
            target = staged / "comparisons" / tag
            atomic_json(target / "comparison.json", comparison)
            atomic_json(
                target / "_COMPLETE.json", {"comparison_sha256": digest(target / "comparison.json")}
            )
        atomic_json(staged / "summary.json", result)
        header = [
            "dataset",
            "arm",
            "subset",
            "n_seeds",
            "samples",
            "ssl_pretraining_applied",
            "total_compute_matched",
        ] + [metric + suffix for metric in METRICS for suffix in ("_mean", "_sample_sd")]
        with (staged / "summary.csv").open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=header, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(aggregates)
        # Tabular paired comparisons accompany the arm mean/SD CSV.
        with (staged / "comparisons.csv").open("w", encoding="utf-8-sig", newline="") as f:
            fields = (
                "comparison",
                "delta_ap_mean",
                "delta_ap_sd",
                "ci_low",
                "ci_high",
                "confidence_level",
                "resamples",
                "valid_resamples",
                "degenerate_resamples",
                "seeds",
            )
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            for tag, record in comparisons.items():
                writer.writerow(
                    {
                        "comparison": tag,
                        "delta_ap_mean": record["delta_ap_mean"],
                        "delta_ap_sd": record["delta_ap_sd"],
                        "ci_low": record["ci_low"],
                        "ci_high": record["ci_high"],
                        "confidence_level": record["confidence_level"],
                        "resamples": record["resamples"],
                        "valid_resamples": record["valid_resamples"],
                        "degenerate_resamples": record["degenerate_resamples"],
                        "seeds": ",".join(map(str, record["seeds"])),
                    }
                )
        atomic_json(
            staged / "_COMPLETE.json",
            {
                "summary_sha256": digest(staged / "summary.json"),
                "csv_sha256": digest(staged / "summary.csv"),
                "comparisons_csv_sha256": digest(staged / "comparisons.csv"),
            },
        )
        old = workspace / "previous"
        had_previous = output_dir.exists()
        if had_previous:
            os.replace(output_dir, old)
        try:
            os.replace(staged, output_dir)
        except BaseException:
            if had_previous and old.exists():
                os.replace(old, output_dir)
            raise
    print(f"SUMMARY dataset={dataset} n_seeds={len(seeds)} full_TEST={len(full)}", flush=True)
    for row in aggregates:
        if row["subset"] == "test_full":
            print(
                f" {row['arm']}: AP={row['average_precision_mean']:.6f} "
                f"SD={row['average_precision_sample_sd']} F1={row['f1_mean']}",
                flush=True,
            )
    for tag, row in comparisons.items():
        print(
            f" {tag}: delta_AP={row['delta_ap_mean']:.6f} "
            f"CI98.75=[{row['ci_low']:.6f},{row['ci_high']:.6f}]",
            flush=True,
        )
    print("SUMMARY written: " + str(output_dir / "summary.csv"), flush=True)
    return result
