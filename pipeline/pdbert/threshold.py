"""Validation-only F1 threshold selection for the PDBERT experiment.

Ties prefer higher precision, fewer false positives, then a higher threshold.
Training and TEST use the resulting frozen threshold without refitting.
"""

from __future__ import annotations

import math

import numpy as np

from pipeline.evaluation.downstream_metrics import classification_metrics


def select_f1_threshold(labels, scores):
    """Select a threshold with deterministic F1/precision/FP/threshold tie breaks."""
    y = np.asarray(labels)
    s = np.asarray(scores, dtype=np.float64)
    if y.ndim != 1 or s.ndim != 1 or len(y) != len(s) or not len(y):
        raise ValueError("labels and scores must be nonempty aligned 1D sequences")
    if not np.all((y == 0) | (y == 1)):
        raise ValueError("labels must be binary 0/1")
    if not np.all(np.isfinite(s)):
        raise ValueError("scores must all be finite")

    y = y.astype(np.int64)
    if not y.sum():
        with np.errstate(over="ignore"):
            above = float(np.nextafter(float(s.max()), math.inf))
        selection = (
            {"threshold_kind": "finite", "threshold": above}
            if math.isfinite(above)
            else {"threshold_kind": "all_negative", "threshold": None}
        )
    else:
        order = np.argsort(-s, kind="stable")
        labels_sorted = y[order]
        scores_sorted = s[order]
        ends = np.r_[np.flatnonzero(scores_sorted[1:] != scores_sorted[:-1]), len(s) - 1]
        true_positives = np.cumsum(labels_sorted)[ends]
        total = ends + 1
        false_positives = total - true_positives
        false_negatives = int(y.sum()) - true_positives
        f1 = 2 * true_positives / (2 * true_positives + false_positives + false_negatives)
        precision = true_positives / total
        best = max(
            range(len(ends)),
            key=lambda i: (
                float(f1[i]),
                float(precision[i]),
                -int(false_positives[i]),
                float(scores_sorted[ends[i]]),
            ),
        )
        selection = {
            "threshold_kind": "finite",
            "threshold": float(scores_sorted[ends[best]]),
        }

    return {
        **selection,
        "validation_metrics": classification_metrics(y, s, selection),
    }
