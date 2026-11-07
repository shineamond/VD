from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

import numpy as np

from pipeline.evaluation.downstream_metrics import (
    VD_S_RATES,
    paired_metrics,
    select_f1_threshold,
    select_vd_s_operating_point,
    threshold_free_metrics,
)


CHECKPOINT_COMPARISON_EPSILON = 1.0e-12


def checkpoint_candidate_summary(
    *,
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
    score_by_id: Mapping[str, float],
    pairs: Sequence[Mapping[str, Any]],
    epoch: int,
    optimizer_step: int,
    config_order: int,
    checkpoint_sha256: str,
    candidate_id: str,
) -> dict[str, Any]:
    metrics = threshold_free_metrics(labels, scores, require_two_classes=True)
    pair = paired_metrics(score_by_id, pairs)
    return {
        "candidate_id": str(candidate_id),
        "checkpoint_sha256": str(checkpoint_sha256),
        "epoch": int(epoch),
        "optimizer_step": int(optimizer_step),
        "config_order": int(config_order),
        "average_precision": float(metrics["average_precision"]),
        "auroc": float(metrics["auroc"]),
        "pair_accuracy": pair["pair_accuracy"],
        "mean_signed_pair_margin": pair["mean_signed_pair_margin"],
    }


def is_better_checkpoint(
    candidate: Mapping[str, Any],
    best: Mapping[str, Any] | None,
    *,
    comparison_epsilon: float = CHECKPOINT_COMPARISON_EPSILON,
    paired_validation: bool = True,
) -> bool:
    if best is None:
        return True
    if comparison_epsilon < 0:
        raise ValueError("comparison_epsilon must be nonnegative")

    candidate_ap = float(candidate["average_precision"])
    best_ap = float(best["average_precision"])
    if candidate_ap > best_ap + comparison_epsilon:
        return True
    if best_ap > candidate_ap + comparison_epsilon:
        return False

    if paired_validation:
        candidate_pair = candidate.get("pair_accuracy")
        best_pair = best.get("pair_accuracy")
        candidate_pair_value = -math.inf if candidate_pair is None else float(candidate_pair)
        best_pair_value = -math.inf if best_pair is None else float(best_pair)
        if candidate_pair_value != best_pair_value:
            return candidate_pair_value > best_pair_value

        candidate_margin = candidate.get("mean_signed_pair_margin")
        best_margin = best.get("mean_signed_pair_margin")
        candidate_margin_value = (
            -math.inf if candidate_margin is None else float(candidate_margin)
        )
        best_margin_value = -math.inf if best_margin is None else float(best_margin)
        if candidate_margin_value != best_margin_value:
            return candidate_margin_value > best_margin_value

    candidate_epoch = int(candidate["epoch"])
    best_epoch = int(best["epoch"])
    if candidate_epoch != best_epoch:
        return candidate_epoch < best_epoch

    candidate_order = int(candidate.get("config_order", 0))
    best_order = int(best.get("config_order", 0))
    if candidate_order != best_order:
        return candidate_order < best_order

    return str(candidate.get("candidate_id", "")) < str(best.get("candidate_id", ""))


def select_checkpoint(
    candidates: Sequence[Mapping[str, Any]],
    *,
    comparison_epsilon: float = CHECKPOINT_COMPARISON_EPSILON,
    paired_validation: bool = True,
) -> dict[str, Any]:
    if not candidates:
        raise ValueError("checkpoint selection requires at least one candidate")
    best: Mapping[str, Any] | None = None
    for candidate in candidates:
        if is_better_checkpoint(
            candidate,
            best,
            comparison_epsilon=comparison_epsilon,
            paired_validation=paired_validation,
        ):
            best = candidate
    assert best is not None
    return dict(best)


def update_early_stopping_state(
    *,
    candidate_ap: float,
    state: Mapping[str, Any],
    min_delta: float,
    patience: int | None,
    min_epochs: int,
    completed_epoch: int,
) -> dict[str, Any]:
    if min_delta < 0:
        raise ValueError("early-stopping min_delta must be nonnegative")
    if patience is not None and patience <= 0:
        raise ValueError("early-stopping patience must be positive or null")
    if min_epochs < 0:
        raise ValueError("early-stopping min_epochs must be nonnegative")

    result = {
        "patience_best_ap": state.get("patience_best_ap"),
        "bad_validations": int(state.get("bad_validations", 0)),
        "stopped": bool(state.get("stopped", False)),
    }
    previous = result["patience_best_ap"]
    if previous is None or float(candidate_ap) >= float(previous) + min_delta:
        result["patience_best_ap"] = float(candidate_ap)
        result["bad_validations"] = 0
    else:
        result["bad_validations"] += 1

    can_stop = completed_epoch + 1 >= min_epochs
    if (
        can_stop
        and patience is not None
        and result["bad_validations"] >= patience
    ):
        result["stopped"] = True
    return result


def build_validation_selection(
    *,
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
) -> dict[str, Any]:
    f1_threshold = select_f1_threshold(labels, scores)
    vd_s = {
        f"{rate:g}": select_vd_s_operating_point(
            labels,
            scores,
            max_fpr=rate,
        )
        for rate in VD_S_RATES
    }
    return {
        "classification_threshold": f1_threshold,
        "vd_s_operating_thresholds": vd_s,
    }
