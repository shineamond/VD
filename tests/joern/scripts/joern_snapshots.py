from __future__ import annotations

import shutil
import tempfile
import time
from pathlib import Path

from golden_manifest import GOLDEN_ROOT, write_manifest
from runtime import GOLDEN_SNAPSHOTS, INVARIANTS, SCRIPT_DIR, run


def promote(candidate: Path) -> None:
    candidate = candidate.resolve()
    if not candidate.is_dir():
        raise SystemExit(f"Not a directory: {candidate}")
    run(["python3", SCRIPT_DIR / "validate.py", "--canonical", candidate, "--invariants", INVARIANTS])

    GOLDEN_ROOT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=GOLDEN_ROOT.parent) as temp_dir:
        staged_root = Path(temp_dir) / GOLDEN_ROOT.name
        staged_snapshots = staged_root / "snapshots"
        staged_snapshots.mkdir(parents=True)
        for source in sorted(candidate.rglob("*.json")):
            relative = source.relative_to(candidate)
            target = staged_snapshots / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        write_manifest(staged_root / "manifest.json", staged_snapshots)

        if GOLDEN_ROOT.exists():
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            backup = GOLDEN_ROOT.with_name(f"{GOLDEN_ROOT.name}.backup.{stamp}")
            shutil.copytree(GOLDEN_ROOT, backup)
            print(f"Previous golden backed up to: {backup}")
            shutil.rmtree(GOLDEN_ROOT)
        shutil.move(str(staged_root), str(GOLDEN_ROOT))

    print(f"Joern golden promoted: {GOLDEN_ROOT}")
    print("Review git diff before commit.")
