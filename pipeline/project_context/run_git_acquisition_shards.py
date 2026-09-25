"""Run shared Git acquisition shards without changing stage publication policy.

This is a bounded launcher only. Dataset Makefiles still own their scratch,
merge, normalization, artifact immutability and dataset-specific validators.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path


def run_shards(
    *, plan: Path, cache_root: Path, scratch_root: Path,
    shard_count: int, workers: int, timeout_seconds: int,
    batch_size: int, min_free_gib: int, label: str,
    ref_namespace: str = "primevul",
) -> None:
    if min(shard_count, workers, timeout_seconds, batch_size) < 1:
        raise ValueError("acquisition shard parameters must be positive")
    if min_free_gib < 0:
        raise ValueError("min_free_gib cannot be negative")
    if not plan.is_file() or not cache_root.is_dir() or not scratch_root.is_dir():
        raise ValueError("acquisition plan, cache root or scratch root is missing")
    script = Path(__file__).resolve().with_name("acquire_git_commits.py")
    for index in range(shard_count):
        if min_free_gib:
            free = shutil.disk_usage(cache_root).free
            if free < min_free_gib * 1024**3:
                raise RuntimeError(
                    f"{label} Git free-space guard failed before shard {index}: "
                    f"{free / 1024**3:.2f} GiB < {min_free_gib} GiB"
                )
        output = scratch_root / f"shard-{index}"
        if output.exists() or output.is_symlink():
            raise FileExistsError(f"acquisition scratch shard exists: {output}")
        print(f"{label} Git acquisition shard {index}/{shard_count}", flush=True)
        subprocess.run(
            [
                sys.executable, str(script),
                "--plan", str(plan),
                "--cache-root", str(cache_root),
                "--output-dir", str(output),
                "--workers", str(workers),
                "--timeout-seconds", str(timeout_seconds),
                "--shard-count", str(shard_count),
                "--shard-index", str(index),
                "--batch-size", str(batch_size),
                "--reachable-history-depth", "0",
                "--ref-namespace", ref_namespace,
            ],
            check=True,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--cache-root", type=Path, required=True)
    parser.add_argument("--scratch-root", type=Path, required=True)
    parser.add_argument("--shard-count", type=int, required=True)
    parser.add_argument("--workers", type=int, required=True)
    parser.add_argument("--timeout-seconds", type=int, required=True)
    parser.add_argument("--batch-size", type=int, required=True)
    parser.add_argument("--min-free-gib", type=int, default=0)
    parser.add_argument("--label", type=str, default="Git")
    parser.add_argument("--ref-namespace", default="primevul")
    args = parser.parse_args()
    run_shards(**vars(args))


if __name__ == "__main__":
    main()
