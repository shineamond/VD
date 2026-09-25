import fcntl
import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Iterator


def output_lock_path(output_dir: Path) -> Path:
    return output_dir.parent / f".{output_dir.name}.lock"


def acquire_output_lock(output_dir: Path) -> IO[str]:
    """Acquire a non-blocking exclusive lock scoped to an output directory.

    The file descriptor stays open for the caller's run. With fork-based workers,
    the inherited descriptor keeps the lock alive if the parent dies before them.
    """

    lock_path = output_lock_path(output_dir)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = lock_path.open("a+", encoding="utf-8")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        raise RuntimeError(f"output_directory_locked: {output_dir}") from None

    handle.seek(0)
    handle.truncate()
    handle.write(
        json.dumps(
            {
                "output_dir": str(output_dir),
                "pid": os.getpid(),
            },
            sort_keys=True,
        )
        + "\n"
    )
    handle.flush()
    return handle


@contextmanager
def output_lock(output_dir: Path) -> Iterator[IO[str]]:
    """Hold the output-directory lock for the full critical section."""

    handle = acquire_output_lock(output_dir)
    try:
        yield handle
    finally:
        handle.close()
