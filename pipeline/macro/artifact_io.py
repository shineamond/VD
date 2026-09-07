from __future__ import annotations

from pathlib import Path

try:
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        sha256_bytes,
        sha256_file,
        write_jsonl,
    )
except ModuleNotFoundError:  # direct import as pipeline/macro/artifact_io.py
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        sha256_bytes,
        sha256_file,
        write_jsonl,
    )
