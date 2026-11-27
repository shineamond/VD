"""Non-invalidation observation sidecars for run resources and source-code provenance.

Scientific artifact identity never references these files. RAM samples are
approximate (sampling); GPU peak allocated/reserved are process-local CUDA
allocator figures, not device-wide utilization or GPU-hours.
"""

from __future__ import annotations

import importlib.metadata
import platform
import resource
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from pipeline.pdbert.common import atomic_json, digest


def _version(package):
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return None


def write_code_provenance(output_dir, *, action, config_path=None):
    """Record source hashes for inspection only; never used to invalidate artifacts."""
    root = Path(__file__).resolve().parents[2]
    files = {}
    for base in (root / "pipeline" / "pdbert",):
        for path in sorted(base.rglob("*.py")):
            files[str(path.relative_to(root))] = digest(path)
    for relative in ("make/pdbert.mk", "Makefile"):
        path = root / relative
        if path.is_file():
            files[relative] = digest(path)

    def git(*args):
        try:
            return subprocess.check_output(
                ["git", "-C", str(root), *args], stderr=subprocess.DEVNULL, timeout=5, text=True
            ).strip()
        except Exception:
            return None

    result = {
        "schema_version": 1,
        "kind": "pdbert_code_provenance_sidecar",
        "action": action,
        "recorded_utc": datetime.now(timezone.utc).isoformat(),
        "git_commit": git("rev-parse", "HEAD"),
        "git_status_short": git("status", "--short"),
        "python": platform.python_version(),
        "versions": {p: _version(p) for p in ("torch", "transformers", "numpy", "scikit-learn")},
        "file_sha256": files,
        "config_source_sha256": (digest(config_path) if config_path is not None else None),
        "controls_or_invalidates_artifacts": False,
    }
    path = Path(output_dir) / "_provenance" / ("code-" + uuid.uuid4().hex + ".json")
    atomic_json(path, result)
    print(f"PROVENANCE sidecar={path} code_hash_not_in_identity=True", flush=True)
    return path


def _rss():
    try:
        import psutil

        return psutil.Process().memory_info().rss
    except ImportError:
        return None


def _maxrss_bytes():
    # Linux ru_maxrss is KB; this GCP/Molab pipeline runs Linux.
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024


@contextmanager
def resource_stage(
    name, output_dir, *, device="cpu", torch=None, already_complete=False, interval_seconds=0.15
):
    """One synchronous measured stage, with crash-visible running receipt."""
    if not name.replace("_", "").isalnum():
        raise ValueError("invalid resource stage")
    output = Path(output_dir) / "_resources"
    path = output / (name + "-" + uuid.uuid4().hex + ".json")
    cuda = bool(torch is not None and str(device).startswith("cuda"))
    if cuda:
        torch.cuda.synchronize()
        torch.cuda.reset_peak_memory_stats()
    started_utc = datetime.now(timezone.utc).isoformat()
    start = time.perf_counter()
    initial_rss = _rss()
    data = {
        "schema_version": 1,
        "kind": "resource_stage_attempt",
        "stage": name,
        "started_utc": started_utc,
        "finished_utc": None,
        "state": "running",
        "device": str(device),
        "already_complete_at_start": bool(already_complete),
        "wall_seconds": None,
        "rss_bytes_start": initial_rss,
        "rss_bytes_end": None,
        "rss_bytes_sampled_peak": initial_rss,
        "process_maxrss_bytes_at_end": None,
        "cuda_peak_allocated_bytes": None,
        "cuda_peak_reserved_bytes": None,
        "measurement_note": "RSS sampled in-process; CUDA allocator peaks exclude other processes; not GPU utilization.",
    }
    atomic_json(path, data)
    peak = [initial_rss]
    stop = threading.Event()

    def poll():
        while not stop.wait(interval_seconds):
            value = _rss()
            if value is not None and (peak[0] is None or value > peak[0]):
                peak[0] = value

    thread = threading.Thread(target=poll, daemon=True)
    thread.start()
    state = "failed"
    try:
        yield data
        state = "complete"
    finally:
        if cuda:
            torch.cuda.synchronize()
        stop.set()
        thread.join(timeout=2)
        final_rss = _rss()
        vals = [x for x in (peak[0], final_rss) if x is not None]
        data.update(
            state=state,
            finished_utc=datetime.now(timezone.utc).isoformat(),
            wall_seconds=max(0.0, time.perf_counter() - start),
            rss_bytes_end=final_rss,
            rss_bytes_sampled_peak=max(vals) if vals else None,
            process_maxrss_bytes_at_end=_maxrss_bytes(),
            cuda_peak_allocated_bytes=(int(torch.cuda.max_memory_allocated()) if cuda else None),
            cuda_peak_reserved_bytes=(int(torch.cuda.max_memory_reserved()) if cuda else None),
        )
        atomic_json(path, data)
        print(
            "RESOURCE "
            + name
            + " wall_s="
            + f"{data['wall_seconds']:.2f}"
            + " rss_peak_bytes="
            + str(data["rss_bytes_sampled_peak"])
            + " cuda_peak_alloc_bytes="
            + str(data["cuda_peak_allocated_bytes"]),
            flush=True,
        )
