"""Attempt-scoped, append-only timing ledger shared by model and baselines.

The ledger is a *sidecar* outside sealed run artifacts. Every Make invocation
has a distinct attempt ID. Successful and failed attempts contribute measured
wall time; unclosed attempts (power loss/SIGKILL) are explicitly reported as
unknown, never silently counted as zero. GPU usage is a CUDA wall-time proxy,
NOT measured active GPU time, scheduler billing or complete allocation hours.
"""
from __future__ import annotations

import argparse
import hashlib
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import subprocess
import time
import uuid
from typing import Any, Callable, Iterator, TypeVar

SCHEMA_VERSION = 1
_ATTEMPT_ENV = "VD_TIMING_ATTEMPT_ID"
_ROOT_ENV = "VD_TIMING_LEDGER_ROOT"
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _valid_root(root: Path) -> Path:
    result = root.resolve()
    if result.name in {"", ".", ".."}:
        raise ValueError("timing ledger requires explicit sidecar root")
    return result


def _valid_seed(seed: int) -> None:
    if type(seed) is not int or seed < 0:
        raise ValueError("timing seed must be a nonnegative integer")


def _is_cuda(device: str) -> bool:
    return device == "cuda" or device.startswith("cuda:")


T = TypeVar("T")


def measure(name: str, operation: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Time a native stage without changing its arguments or return value."""
    with phase(name):
        return operation(*args, **kwargs)


@contextmanager
def phase(name: str) -> Iterator[None]:
    """Optional phase event inside a timed Make child process.

    A phase is a wall-time measurement, including CPU stalls or I/O. It is
    measured only when the parent timing launcher passes a ledger binding.
    Distinct completed events are immutable. No TEST labels/metrics are used.
    """
    root = os.environ.get(_ROOT_ENV)
    attempt_id = os.environ.get(_ATTEMPT_ENV)
    if not root or not attempt_id:
        yield
        return
    if not _NAME_RE.fullmatch(name):
        raise ValueError(f"invalid timing phase {name!r}")
    event_id = uuid.uuid4().hex
    path = _valid_root(Path(root)) / "phases" / attempt_id / f"{event_id}.json"
    started = _utc_now()
    start = time.perf_counter()
    state = "failed"
    try:
        yield
        state = "complete"
    finally:
        duration = max(0., time.perf_counter() - start)
        _atomic_json(path, {
            "schema_version": SCHEMA_VERSION,
            "attempt_id": attempt_id,
            "phase": name,
            "state": state,
            "started_utc": started,
            "ended_utc": _utc_now(),
            "wall_seconds": duration,
        })


@contextmanager
def artifact_attempt(
    *, artifact: str, output_dir: Path, device: str,
    details: dict[str, Any] | None = None,
) -> Iterator[dict[str, Any]]:
    """Record a resumable artifact-build attempt under its operational sidecar.

    This is deliberately independent of recipe/seed and of the training ledger
    summary. The caller must validate its semantic inputs and select/create
    its output directory first. The sidecar is never sealed or hashed into the
    artifact's scientific identity, manifest or completion receipt.

    Callers update the yielded receipt with domain-specific progress counters
    while working. The manager owns ALL clock/state/atomic receipt writes,
    including failures and interrupts; killed processes retain a 'running'
    receipt rather than falsely reporting zero seconds.
    """
    if not _NAME_RE.fullmatch(artifact):
        raise ValueError(f"invalid timing artifact name: {artifact!r}")
    if not isinstance(device, str) or not device:
        raise ValueError("timing device must be a nonempty string")
    reserved = {
        "schema_version", "kind", "artifact", "attempt_id",
        "device_requested", "state", "started_utc", "ended_utc",
        "wall_seconds", "cuda_process_wall_hours_proxy",
        "gpu_allocation_hours", "gpu_allocation_hours_are_measured",
    }
    if details is not None and reserved.intersection(details):
        raise ValueError("artifact timing details must not overwrite clock fields")

    attempt_id = uuid.uuid4().hex
    path = output_dir / "_timing" / "attempts" / f"{attempt_id}.json"
    if path.exists():
        raise FileExistsError(path)
    receipt: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": "artifact_build_attempt",
        "artifact": artifact,
        "attempt_id": attempt_id,
        "device_requested": device,
        "state": "running",
        "started_utc": _utc_now(),
        "ended_utc": None,
        "wall_seconds": None,
        "cuda_process_wall_hours_proxy": None,
        "gpu_allocation_hours": None,
        "gpu_allocation_hours_are_measured": False,
        **(details or {}),
    }
    _atomic_json(path, receipt)
    start = time.perf_counter()
    state = "failed"
    try:
        yield receipt
        state = "complete"
    finally:
        elapsed = max(0., time.perf_counter() - start)
        receipt.update(
            state=state,
            ended_utc=_utc_now(),
            wall_seconds=elapsed,
            cuda_process_wall_hours_proxy=(
                elapsed / 3600 if _is_cuda(device) else None
            ),
        )
        _atomic_json(path, receipt)


def run(
    *,
    ledger_root: Path,
    recipe_key: str,
    seed: int,
    device: str,
    command: list[str],
    config_source: Path | None = None,
) -> int:
    """Time one invocation, writing the start receipt before launching child."""
    _valid_seed(seed)
    if not recipe_key or not command or not command[0]:
        raise ValueError("timed invocation requires recipe key and command")
    # Physical config SHA is provenance only, not scientific run identity.
    # Different source bytes are disclosed in the summary, never silently
    # claimed to have identical semantics.
    config_sha = None
    if config_source is not None:
        hasher = hashlib.sha256()
        with config_source.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                hasher.update(chunk)
        config_sha = hasher.hexdigest()
    root = _valid_root(ledger_root)
    attempt_id = uuid.uuid4().hex
    receipt = root / "attempts" / f"{attempt_id}.json"
    if receipt.exists():
        raise FileExistsError(receipt)
    started = _utc_now()
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "attempt_id": attempt_id,
        "recipe_key": recipe_key,
        "seed": seed,
        "device_requested": device,
        "config_source_sha256": config_sha,
        "state": "running",
        "started_utc": started,
        "ended_utc": None,
        "wall_seconds": None,
        "gpu_allocation_hours": None,
        "gpu_allocation_hours_are_measured": False,
        "exit_code": None,
    }
    _atomic_json(receipt, payload)
    start = time.perf_counter()
    env = dict(os.environ)
    env[_ATTEMPT_ENV] = attempt_id
    env[_ROOT_ENV] = str(root)
    code = 1
    try:
        code = subprocess.call(command, env=env)
    except KeyboardInterrupt:
        code = 130
    except Exception:
        code = 1
        raise
    finally:
        elapsed = max(0.0, time.perf_counter() - start)
        payload.update(
            state="complete" if code == 0 else "failed",
            ended_utc=_utc_now(),
            wall_seconds=elapsed,
            exit_code=code,
            # A CUDA device requested by Make is *not proof of reservation*.
            cuda_process_wall_hours_proxy=(
                elapsed / 3600 if _is_cuda(device) else None
            ),
        )
        _atomic_json(receipt, payload)
    return code


def summarize(*, ledger_root: Path, recipe_key: str, seed: int) -> dict[str, Any]:
    """Read-only aggregate; includes failed attempts and never double-counts.

    Phase sums and overall wall are different views of the SAME invocations,
    not additive budgets. Shared cache work belongs to separate source ledgers.
    """
    _valid_seed(seed)
    root = _valid_root(ledger_root)
    attempts = []
    by_phase: dict[str, float] = {}
    incomplete = 0
    completed = 0
    failed = 0
    wall_sum = 0.0
    cuda_proxy = 0.0
    unknown_cuda_attempts = 0
    config_sources: set[str] = set()
    for path in sorted((root / "attempts").glob("*.json")):
        record = json.loads(path.read_text("utf-8"))
        if (
            record.get("schema_version") != SCHEMA_VERSION
            or record.get("attempt_id") != path.stem
            or record.get("recipe_key") != recipe_key
            or record.get("seed") != seed
        ):
            raise ValueError(f"invalid or mismatched timing attempt: {path}")
        source = record.get("config_source_sha256")
        if source is not None:
            if (
                not isinstance(source, str) or len(source) != 64
                or any(c not in "0123456789abcdef" for c in source)
            ):
                raise ValueError("invalid timing config source digest")
            config_sources.add(source)
        state = record.get("state")
        wall = record.get("wall_seconds")
        if state == "running":
            if wall is not None or record.get("ended_utc") is not None:
                raise ValueError("unfinished attempt has finalized fields")
            incomplete += 1
            if _is_cuda(str(record["device_requested"])):
                unknown_cuda_attempts += 1
        elif state in ("complete", "failed"):
            if type(wall) not in (int, float) or not math.isfinite(wall) or wall < 0:
                raise ValueError("invalid recorded wall seconds")
            wall_sum += float(wall)
            if state == "complete":
                completed += 1
            else:
                failed += 1
            if _is_cuda(str(record["device_requested"])):
                cuda_proxy += float(wall) / 3600
        else:
            raise ValueError(f"invalid timing attempt state: {state}")
        attempts.append(record["attempt_id"])
        for event in sorted((root / "phases" / path.stem).glob("*.json")):
            phase_record = json.loads(event.read_text("utf-8"))
            secs = phase_record.get("wall_seconds")
            name = phase_record.get("phase")
            if (
                phase_record.get("schema_version") != SCHEMA_VERSION
                or phase_record.get("attempt_id") != path.stem
                or not isinstance(name, str) or not _NAME_RE.fullmatch(name)
                or type(secs) not in (int, float)
                or not math.isfinite(secs) or secs < 0
            ):
                raise ValueError(f"invalid phase event {event}")
            by_phase[name] = by_phase.get(name, 0.) + float(secs)
    return {
        "schema_version": SCHEMA_VERSION,
        "recipe_key": recipe_key,
        "seed": seed,
        "attempt_count": len(attempts),
        "complete_attempt_count": completed,
        "failed_attempt_count": failed,
        "unfinalized_attempt_count": incomplete,
        "measured_closed_attempt_wall_seconds": wall_sum,
        "measured_phase_wall_seconds": dict(sorted(by_phase.items())),
        "cuda_process_wall_hours_proxy": cuda_proxy,
        "unknown_cuda_attempts": unknown_cuda_attempts,
        "distinct_physical_config_sources": sorted(config_sources),
        "mixed_physical_config_sources": len(config_sources) > 1,
        "gpu_allocation_hours": None,
        "gpu_allocation_hours_are_measured": False,
        "full_compute_cost_known": False,
        "phase_seconds_are_subsets_of_attempt_wall": True,
        "shared_preprocessing_accounted_separately": True,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    launched = sub.add_parser("run")
    launched.add_argument("--ledger-root", type=Path, required=True)
    launched.add_argument("--recipe-key", required=True)
    launched.add_argument("--seed", type=int, required=True)
    launched.add_argument("--device", required=True)
    launched.add_argument("--config-source", type=Path)
    launched.add_argument("command", nargs=argparse.REMAINDER)
    stage = sub.add_parser("phase-run")
    stage.add_argument("--phase", required=True)
    stage.add_argument("command", nargs=argparse.REMAINDER)
    read = sub.add_parser("summary")
    read.add_argument("--ledger-root", type=Path, required=True)
    read.add_argument("--recipe-key", required=True)
    read.add_argument("--seed", type=int, required=True)
    args = parser.parse_args()
    if args.action == "phase-run":
        command = args.command
        if command and command[0] == "--":
            command = command[1:]
        if not command:
            parser.error("phase-run requires a command after --")
        with phase(args.phase):
            code = subprocess.call(command)
            if code:
                raise SystemExit(code)
        return
    if args.action == "summary":
        print(json.dumps(summarize(
            ledger_root=args.ledger_root, recipe_key=args.recipe_key,
            seed=args.seed,
        ), indent=2, sort_keys=True))
        return
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("run requires a command after --")
    raise SystemExit(run(
        ledger_root=args.ledger_root,
        recipe_key=args.recipe_key,
        seed=args.seed,
        device=args.device,
        command=command,
        config_source=args.config_source,
    ))


if __name__ == "__main__":
    main()
