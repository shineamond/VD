from __future__ import annotations

import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tests/joern/scripts"))

from runtime import new_run_dir
from statement_fixture_suite import run_fixture_suite
from statement_snapshots import compare


def main() -> None:
    run_dir = new_run_dir("statement-determinism")
    candidates = []
    for index in (1, 2):
        candidates.append(run_fixture_suite(run_dir / f"run-{index}"))
    compare(candidates[0], candidates[1])
    print("Statement determinism: PASS")
    print(f"Artifacts: {run_dir}")


if __name__ == "__main__":
    main()
