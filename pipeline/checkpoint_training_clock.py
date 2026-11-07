"""Checkpoint-consistent training time, separate from resource/cost timing.

Only completed optimizer work is added and committed into last.pt. Work after
last.pt and before an abrupt failure is intentionally NOT represented here;
per-attempt resource accounting belongs to pipeline.timing_ledger.
"""
from __future__ import annotations

from datetime import datetime, timezone
import math
import os
from typing import Any, Mapping


CLOCK_VERSION = 1


def _seconds(value: Any) -> float:
    if type(value) not in (float, int) or not math.isfinite(value) or value < 0:
        raise ValueError("checkpoint training wall seconds must be finite/nonnegative")
    return float(value)


def checkpoint_fields(*, cumulative_seconds: float, optimizer_step: int) -> dict[str, Any]:
    """Create fields for a newly saved last.pt, not the scientific run ID."""
    if type(optimizer_step) is not int or optimizer_step < 0:
        raise ValueError("checkpoint timing optimizer step invalid")
    seconds = _seconds(cumulative_seconds)
    attempt_id = os.environ.get("VD_TIMING_ATTEMPT_ID")
    if attempt_id is not None and (
        len(attempt_id) != 32 or any(ch not in "0123456789abcdef" for ch in attempt_id)
    ):
        raise ValueError("checkpoint timing attempt ID invalid")
    return {
        "checkpoint_training_clock_version": CLOCK_VERSION,
        "cumulative_training_wall_seconds": seconds,
        "checkpoint_training_optimizer_step": optimizer_step,
        "checkpoint_timing_attempt_id": attempt_id,
        "checkpoint_saved_at_utc": datetime.now(timezone.utc).isoformat(
            timespec="microseconds"
        ),
    }


def restore_seconds(checkpoint: Mapping[str, Any], *, optimizer_step: int) -> float:
    """Reject a mismatched/incomplete clock before resuming optimizer state."""
    if checkpoint.get("checkpoint_training_clock_version") != CLOCK_VERSION:
        raise ValueError("last.pt missing checkpoint training clock v1")
    if checkpoint.get("checkpoint_training_optimizer_step") != optimizer_step:
        raise ValueError("last.pt timing step does not match optimizer checkpoint")
    stamp = checkpoint.get("checkpoint_saved_at_utc")
    if not isinstance(stamp, str):
        raise ValueError("last.pt timing checkpoint timestamp missing")
    try:
        moment = datetime.fromisoformat(stamp)
    except ValueError as exc:
        raise ValueError("last.pt checkpoint timestamp invalid") from exc
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("last.pt checkpoint timestamp must have timezone")
    attempt_id = checkpoint.get("checkpoint_timing_attempt_id")
    if attempt_id is not None and (
        not isinstance(attempt_id, str)
        or len(attempt_id) != 32
        or any(ch not in "0123456789abcdef" for ch in attempt_id)
    ):
        raise ValueError("last.pt checkpoint attempt ID invalid")
    return _seconds(checkpoint.get("cumulative_training_wall_seconds"))
