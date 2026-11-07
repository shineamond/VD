from __future__ import annotations

import math
from typing import Any, Iterable, Mapping, Sequence

import numpy as np


F1_THRESHOLD_TIE_BREAK = (
    "f1",
    "mcc",
    "recall",
    "precision",
    "threshold",
)
VD_S_RATES = (0.005, 0.01, 0.05)
TOP_K_PERCENTS = (1, 5, 10)


def _arrays(
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
) -> tuple[np.ndarray, np.ndarray]:
    y = np.asarray(labels, dtype=np.int64)
    s = np.asarray(scores, dtype=np.float64)
    if y.ndim != 1 or s.ndim != 1 or len(y) != len(s):
        raise ValueError("labels/scores must be one-dimensional and equal length")
    if len(y) == 0:
        raise ValueError("metrics require at least one sample")
    if not np.all((y == 0) | (y == 1)):
        raise ValueError("labels must be binary 0/1")
    if not np.all(np.isfinite(s)):
        raise ValueError("scores must be finite")
    return y, s


def class_counts(labels: Sequence[int] | np.ndarray) -> tuple[int, int]:
    y = np.asarray(labels, dtype=np.int64)
    positives = int(np.sum(y == 1))
    negatives = int(np.sum(y == 0))
    return positives, negatives


def require_two_class_pool(labels: Sequence[int] | np.ndarray) -> None:
    positives, negatives = class_counts(labels)
    if positives == 0 or negatives == 0:
        raise ValueError("main evaluation pool must contain both classes")


def average_precision(
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
) -> float | None:
    y, s = _arrays(labels, scores)
    positives = int(y.sum())
    if positives == 0:
        return None
    order = np.argsort(-s, kind="mergesort")
    sorted_y = y[order]
    sorted_s = s[order]
    tp = np.cumsum(sorted_y)
    fp = np.cumsum(1 - sorted_y)
    distinct = np.r_[np.where(np.diff(sorted_s) != 0)[0], len(sorted_s) - 1]
    precision = tp[distinct] / (tp[distinct] + fp[distinct])
    recall = tp[distinct] / positives
    previous_recall = np.r_[0.0, recall[:-1]]
    return float(np.sum((recall - previous_recall) * precision))


def canonical_roc(
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
) -> list[dict[str, int | float]]:
    y, s = _arrays(labels, scores)
    require_two_class_pool(y)
    positives, negatives = class_counts(y)
    order = np.argsort(-s, kind="mergesort")
    sorted_y = y[order]
    sorted_s = s[order]

    records: list[dict[str, int | float]] = [
        {
            "canonical_index": 0,
            "threshold": float("inf"),
            "tp": 0,
            "fp": 0,
            "tn": negatives,
            "fn": positives,
            "tpr": 0.0,
            "fpr": 0.0,
        }
    ]
    tp = 0
    fp = 0
    index = 0
    canonical_index = 1
    while index < len(sorted_s):
        threshold = float(sorted_s[index])
        stop = index + 1
        while stop < len(sorted_s) and sorted_s[stop] == sorted_s[index]:
            stop += 1
        group = sorted_y[index:stop]
        tp += int(np.sum(group == 1))
        fp += int(np.sum(group == 0))
        tn = negatives - fp
        fn = positives - tp
        records.append(
            {
                "canonical_index": canonical_index,
                "threshold": threshold,
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "tpr": tp / positives,
                "fpr": fp / negatives,
            }
        )
        canonical_index += 1
        index = stop
    return records


def auroc(
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
) -> float | None:
    y, s = _arrays(labels, scores)
    positives, negatives = class_counts(y)
    if positives == 0 or negatives == 0:
        return None
    roc = canonical_roc(y, s)
    tpr = np.asarray([float(row["tpr"]) for row in roc], dtype=np.float64)
    fpr = np.asarray([float(row["fpr"]) for row in roc], dtype=np.float64)
    # Keep AUROC independent of NumPy's deprecated/removed ``np.trapz`` API.
    # The canonical ROC arrays are one-dimensional and ordered by FPR, so the
    # trapezoidal integral is exactly the adjacent-segment sum below.
    widths = np.diff(fpr)
    heights = 0.5 * (tpr[:-1] + tpr[1:])
    return float(np.sum(widths * heights, dtype=np.float64))


def confusion_counts(
    labels: Sequence[int] | np.ndarray,
    predictions: Sequence[int] | np.ndarray,
) -> dict[str, int]:
    y = np.asarray(labels, dtype=np.int64)
    pred = np.asarray(predictions, dtype=np.int64)
    if y.ndim != 1 or pred.ndim != 1 or len(y) != len(pred):
        raise ValueError("labels/predictions must be one-dimensional and equal length")
    if not np.all((y == 0) | (y == 1)):
        raise ValueError("labels must be binary 0/1")
    if not np.all((pred == 0) | (pred == 1)):
        raise ValueError("predictions must be binary 0/1")
    positive = y == 1
    negative = ~positive
    predicted_positive = pred == 1
    return {
        "tp": int(np.sum(predicted_positive & positive)),
        "fp": int(np.sum(predicted_positive & negative)),
        "tn": int(np.sum(~predicted_positive & negative)),
        "fn": int(np.sum(~predicted_positive & positive)),
    }


def metrics_from_confusion(
    counts: Mapping[str, int],
) -> dict[str, float | int | None]:
    tp = int(counts["tp"])
    fp = int(counts["fp"])
    tn = int(counts["tn"])
    fn = int(counts["fn"])
    positives = tp + fn
    negatives = tn + fp
    total = positives + negatives
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / positives if positives else None
    specificity = tn / negatives if negatives else None
    if recall is None:
        f1 = None
    else:
        denominator = 2 * tp + fp + fn
        f1 = 0.0 if denominator == 0 else 2 * tp / denominator
    denominator = math.sqrt(
        max(0, (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    )
    mcc = ((tp * tn - fp * fn) / denominator) if denominator else 0.0
    balanced_accuracy = (
        None
        if recall is None or specificity is None
        else (recall + specificity) / 2
    )
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "f1": f1,
        "mcc": mcc,
        "balanced_accuracy": balanced_accuracy,
        "accuracy": (tp + tn) / total if total else None,
        "prevalence": positives / total if total else None,
        "predicted_positive_fraction": (tp + fp) / total if total else None,
    }


def threshold_prediction(
    scores: Sequence[float] | np.ndarray,
    selection: Mapping[str, Any],
) -> np.ndarray:
    s = np.asarray(scores, dtype=np.float64)
    if not np.all(np.isfinite(s)):
        raise ValueError("scores must be finite")
    kind = selection["threshold_kind"]
    if kind == "all_negative":
        return np.zeros(len(s), dtype=np.int64)
    if kind == "all_positive":
        return np.ones(len(s), dtype=np.int64)
    if kind != "finite":
        raise ValueError(f"unsupported threshold_kind: {kind}")
    threshold = selection.get("threshold")
    if not isinstance(threshold, (int, float)) or not math.isfinite(float(threshold)):
        raise ValueError("finite threshold requires finite numeric value")
    return (s >= float(threshold)).astype(np.int64)


def classification_metrics(
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
    threshold_selection: Mapping[str, Any],
) -> dict[str, Any]:
    y, s = _arrays(labels, scores)
    pred = threshold_prediction(s, threshold_selection)
    result: dict[str, Any] = metrics_from_confusion(confusion_counts(y, pred))
    result.update(
        {
            "threshold_kind": str(threshold_selection["threshold_kind"]),
            "threshold": (
                None
                if threshold_selection.get("threshold") is None
                else float(threshold_selection["threshold"])
            ),
        }
    )
    return result


def select_f1_threshold(
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
) -> dict[str, Any]:
    y, s = _arrays(labels, scores)
    positives = int(np.sum(y == 1))
    if positives == 0:
        raise ValueError("F1 threshold selection requires positive labels")

    candidates: list[tuple[tuple[float, float, float, float, float], dict[str, Any]]] = []
    all_negative = np.zeros(len(y), dtype=np.int64)
    all_negative_metrics = metrics_from_confusion(
        confusion_counts(y, all_negative)
    )
    candidates.append(
        (
            (
                float(all_negative_metrics["f1"] or 0.0),
                float(all_negative_metrics["mcc"]),
                float(all_negative_metrics["recall"] or 0.0),
                float(all_negative_metrics["precision"]),
                float("inf"),
            ),
            {
                "threshold_kind": "all_negative",
                "threshold": None,
                "validation_metrics": all_negative_metrics,
            },
        )
    )

    for threshold in np.unique(s)[::-1]:
        pred = (s >= threshold).astype(np.int64)
        metrics = metrics_from_confusion(confusion_counts(y, pred))
        # Every threshold candidate generated from an observed validation
        # score remains finite even when it predicts every validation row
        # positive. Collapsing that case to the all-positive sentinel would
        # change predictions on a different split whose scores can fall below
        # the validation minimum.
        candidate = {
            "threshold_kind": "finite",
            "threshold": float(threshold),
            "validation_metrics": metrics,
        }
        candidates.append(
            (
                (
                    float(metrics["f1"] or 0.0),
                    float(metrics["mcc"]),
                    float(metrics["recall"] or 0.0),
                    float(metrics["precision"]),
                    float(threshold),
                ),
                candidate,
            )
        )
    _, selected = max(candidates, key=lambda item: item[0])
    return selected


def threshold_free_metrics(
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
    *,
    require_two_classes: bool = True,
) -> dict[str, Any]:
    y, s = _arrays(labels, scores)
    if require_two_classes:
        require_two_class_pool(y)
    return {
        "average_precision": average_precision(y, s),
        "auroc": auroc(y, s),
        "samples": len(y),
        "n_pos": int(np.sum(y == 1)),
        "n_neg": int(np.sum(y == 0)),
        "positive_score_mean": (
            float(np.mean(s[y == 1])) if np.any(y == 1) else None
        ),
        "positive_score_median": (
            float(np.median(s[y == 1])) if np.any(y == 1) else None
        ),
        "negative_score_mean": (
            float(np.mean(s[y == 0])) if np.any(y == 0) else None
        ),
        "negative_score_median": (
            float(np.median(s[y == 0])) if np.any(y == 0) else None
        ),
    }


def _threshold_order_value(row: Mapping[str, Any]) -> float:
    value = float(row["threshold"])
    return value


def select_vd_s_operating_point(
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
    *,
    max_fpr: float,
) -> dict[str, Any]:
    if not (0.0 < max_fpr < 1.0):
        raise ValueError("max_fpr must lie strictly between 0 and 1")
    roc = canonical_roc(labels, scores)
    candidates = [row for row in roc if float(row["fpr"]) <= max_fpr]
    if not candidates:
        raise RuntimeError("all-negative ROC point should always satisfy FPR budget")
    selected = max(
        candidates,
        key=lambda row: (
            float(row["tpr"]),
            -float(row["fpr"]),
            _threshold_order_value(row),
            -int(row["canonical_index"]),
        ),
    )
    threshold = float(selected["threshold"])
    threshold_kind = "all_negative" if math.isinf(threshold) else "finite"
    return {
        "max_fpr": float(max_fpr),
        "threshold_kind": threshold_kind,
        "threshold": None if threshold_kind == "all_negative" else threshold,
        "canonical_index": int(selected["canonical_index"]),
        "validation_tp": int(selected["tp"]),
        "validation_fp": int(selected["fp"]),
        "validation_tn": int(selected["tn"]),
        "validation_fn": int(selected["fn"]),
        "validation_tpr": float(selected["tpr"]),
        "validation_fpr": float(selected["fpr"]),
        "validation_fnr": 1.0 - float(selected["tpr"]),
    }


def vd_s_curve_metrics(
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
    *,
    rates: Iterable[float] = VD_S_RATES,
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for rate in rates:
        selected = select_vd_s_operating_point(labels, scores, max_fpr=rate)
        result[f"{rate:g}"] = {
            "fpr_budget": float(rate),
            "fnr": float(selected["validation_fnr"]),
            "tpr": float(selected["validation_tpr"]),
            "fpr": float(selected["validation_fpr"]),
            "tp": int(selected["validation_tp"]),
            "fp": int(selected["validation_fp"]),
            "tn": int(selected["validation_tn"]),
            "fn": int(selected["validation_fn"]),
            "canonical_index": int(selected["canonical_index"]),
            "threshold_kind": selected["threshold_kind"],
            "threshold": selected["threshold"],
        }
    return result


def evaluate_vd_s_frozen_threshold(
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
    selection: Mapping[str, Any],
) -> dict[str, Any]:
    classification = classification_metrics(labels, scores, selection)
    recall = classification["recall"]
    return {
        "fpr_budget": float(selection["max_fpr"]),
        "threshold_kind": selection["threshold_kind"],
        "threshold": selection["threshold"],
        "validation_tpr": float(selection["validation_tpr"]),
        "validation_fpr": float(selection["validation_fpr"]),
        "test_tpr": recall,
        "test_fpr": (
            None
            if classification["specificity"] is None
            else 1.0 - float(classification["specificity"])
        ),
        "test_fnr": None if recall is None else 1.0 - float(recall),
        "test_tp": int(classification["tp"]),
        "test_fp": int(classification["fp"]),
        "test_tn": int(classification["tn"]),
        "test_fn": int(classification["fn"]),
    }


def top_k_metrics(
    ids: Sequence[str],
    labels: Sequence[int] | np.ndarray,
    scores: Sequence[float] | np.ndarray,
    *,
    percents: Iterable[int] = TOP_K_PERCENTS,
) -> dict[str, dict[str, Any]]:
    y = np.asarray(labels, dtype=np.int64)
    s = np.asarray(scores, dtype=np.float64)
    names = np.asarray([str(value) for value in ids], dtype=object)
    if len(names) != len(y) or len(y) != len(s):
        raise ValueError("ids/labels/scores length mismatch")
    if len(y) == 0:
        return {
            str(int(percent)): {
                "top_percent": int(percent),
                "selected_count": 0,
                "precision": None,
                "recall": None,
                "cutoff_score": None,
            }
            for percent in percents
        }
    if len(set(names.tolist())) != len(names):
        raise ValueError("top-k IDs must be unique")
    if not np.all((y == 0) | (y == 1)):
        raise ValueError("labels must be binary 0/1")
    if not np.all(np.isfinite(s)):
        raise ValueError("scores must be finite")
    order = sorted(range(len(y)), key=lambda i: (-float(s[i]), str(names[i])))
    positives = int(np.sum(y == 1))
    result: dict[str, dict[str, Any]] = {}
    for percent in percents:
        p = int(percent)
        if p <= 0 or p > 100:
            raise ValueError("top-k percent must be in 1..100")
        selected_count = int(math.ceil(p / 100.0 * len(y)))
        selected = order[:selected_count]
        positive_selected = int(np.sum(y[selected] == 1))
        result[str(p)] = {
            "top_percent": p,
            "selected_count": selected_count,
            "precision": positive_selected / selected_count,
            "recall": (
                positive_selected / positives if positives else None
            ),
            "cutoff_score": float(s[selected[-1]]),
        }
    return result


def paired_metrics(
    score_by_id: Mapping[str, float],
    pairs: Sequence[Mapping[str, Any]],
    *,
    threshold_selection: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if not pairs:
        return {
            "pair_count": 0,
            "pair_accuracy": None,
            "mean_signed_pair_margin": None,
            "median_signed_pair_margin": None,
            "nonpositive_margin_fraction": None,
            "score_tie_rate": None,
            "p_c": None,
            "paired_outcomes": None,
        }
    margins: list[float] = []
    correct = 0
    ties = 0
    outcomes = {
        "both_correct": 0,
        "both_predicted_vulnerable": 0,
        "both_predicted_benign": 0,
        "reversed_prediction": 0,
    }
    for pair in pairs:
        vulnerable_id = str(pair["vulnerable_id"])
        patched_id = str(pair["patched_id"])
        if vulnerable_id not in score_by_id or patched_id not in score_by_id:
            raise ValueError(
                f"pair endpoint missing score: {vulnerable_id}, {patched_id}"
            )
        vulnerable = float(score_by_id[vulnerable_id])
        patched = float(score_by_id[patched_id])
        margin = vulnerable - patched
        margins.append(margin)
        correct += int(margin > 0)
        ties += int(margin == 0)
        if threshold_selection is not None:
            predictions = threshold_prediction(
                np.asarray([vulnerable, patched], dtype=np.float64),
                threshold_selection,
            )
            pv, pp = int(predictions[0]), int(predictions[1])
            if (pv, pp) == (1, 0):
                outcomes["both_correct"] += 1
            elif (pv, pp) == (1, 1):
                outcomes["both_predicted_vulnerable"] += 1
            elif (pv, pp) == (0, 0):
                outcomes["both_predicted_benign"] += 1
            elif (pv, pp) == (0, 1):
                outcomes["reversed_prediction"] += 1
            else:
                raise AssertionError("binary prediction state is exhaustive")

    count = len(margins)
    return {
        "pair_count": count,
        "pair_accuracy": correct / count,
        "mean_signed_pair_margin": float(np.mean(margins)),
        "median_signed_pair_margin": float(np.median(margins)),
        "nonpositive_margin_fraction": float(
            np.mean(np.asarray(margins) <= 0)
        ),
        "score_tie_rate": ties / count,
        "p_c": (
            outcomes["both_correct"] / count
            if threshold_selection is not None
            else None
        ),
        "paired_outcomes": (
            {
                key: {
                    "count": value,
                    "fraction": value / count,
                }
                for key, value in outcomes.items()
            }
            if threshold_selection is not None
            else None
        ),
    }
