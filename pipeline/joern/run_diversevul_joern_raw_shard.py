"""Run the unchanged Git-authoritative Joern runner with bounded failure logs.

Diagnostics are optional sidecars, not raw graph evidence. This adapter only
intercepts the runner's existing external-command boundary; PrimeVul code and
existing completed raw-shard contracts remain untouched.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import sys
from pathlib import Path

try:
    from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes
    from pipeline.joern import run_git_authoritative_joern_raw_shard as runner
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes
    from pipeline.joern import run_git_authoritative_joern_raw_shard as runner

_TARGET_ID = re.compile(r"joern_file_[0-9a-f]{20}\Z")
_REPLICA_ID = re.compile(r"joern_replica_[01]\Z")
_GIB = 1024**3


def check_disk_space(output_dir: Path, min_free_gib: int) -> None:
    if min_free_gib < 0:
        raise ValueError("min-free-gib must be nonnegative")
    parent = output_dir
    while not parent.exists():
        parent = parent.parent
    available = shutil.disk_usage(parent).free
    if available < min_free_gib * _GIB:
        raise RuntimeError(
            f"insufficient free disk for DiverseVul raw Joern: "
            f"{available // _GIB} GiB available, need {min_free_gib} GiB"
        )


def failure_log_tail(path: Path, max_bytes: int) -> tuple[bytes, bool]:
    """Read a bounded tail even when Joern produces a very large log."""
    size = path.stat().st_size
    with path.open("rb") as stream:
        if size > max_bytes:
            stream.seek(-max_bytes, os.SEEK_END)
        tail = stream.read(max_bytes)
    return tail, size > max_bytes


def capture_external(
    *,
    original,
    error_log_root: Path,
    max_bytes: int,
):
    """Per-target diagnostics around the existing external Joern execution."""

    def invoke(args, *, cwd, env, timeout_seconds, log_path):
        status, code = original(
            args,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
            log_path=log_path,
        )
        if status == "ok" and (cwd / "resolutions.jsonl").is_file():
            return status, code

        target_id = cwd.parent.name.split(".", 1)[0]
        replica_id = cwd.name
        if not _TARGET_ID.fullmatch(target_id):
            raise ValueError(f"unexpected Joern target ID: {target_id}")
        if not _REPLICA_ID.fullmatch(replica_id):
            raise ValueError(f"unexpected Joern replica ID: {replica_id}")

        tail, truncated = failure_log_tail(log_path, max_bytes)
        directory = error_log_root / target_id
        directory.mkdir(parents=True, exist_ok=True)
        filename = f"{replica_id}.log"
        atomic_write_bytes(directory / filename, tail)
        atomic_write_bytes(
            directory / f"{replica_id}.json",
            pretty_json_bytes(
                {
                    "status": status,
                    "returncode": code,
                    "missing_resolutions": not (cwd / "resolutions.jsonl").is_file(),
                    "log_tail_bytes": len(tail),
                    "log_truncated": truncated,
                    "log_sha256": hashlib.sha256(tail).hexdigest(),
                    "diagnostic_only": True,
                }
            ),
        )
        return status, code

    return invoke


def main() -> None:
    p = argparse.ArgumentParser(
        description=(
            "DiverseVul-specific bounded Joern error logs. Other arguments "
            "are forwarded unchanged to the shared Joern raw shard runner."
        )
    )
    p.add_argument("--error-log-tail-kib", type=int, default=64)
    p.add_argument("--min-free-gib", type=int, default=12)
    p.add_argument("--output-dir", type=Path, required=True)
    args, rest = p.parse_known_args()
    if not 1 <= args.error_log_tail_kib <= 256:
        raise ValueError("error-log-tail-kib must be between 1 and 256")

    output = args.output_dir.resolve()
    check_disk_space(output, args.min_free_gib)

    original = runner.run_external
    runner.run_external = capture_external(
        original=original,
        error_log_root=output / "error_logs",
        max_bytes=args.error_log_tail_kib * 1024,
    )
    try:
        # Forward the shared runner's complete CLI contract without copying it.
        sys.argv = [sys.argv[0], "--output-dir", str(output), *rest]
        runner.main()
    finally:
        runner.run_external = original


if __name__ == "__main__":
    main()
