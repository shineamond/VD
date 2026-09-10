from __future__ import annotations

import json
import shutil
from runtime import (
    ROOT, JOERN, JOERN_PARSE,
    canonicalize, capture_toolchain, extract_cases, new_run_dir, parse_cpg, require_executable
)


def main() -> None:
    require_executable(JOERN)
    require_executable(JOERN_PARSE)
    run_dir = new_run_dir("smoke")
    src_dir = run_dir / "src"
    src_dir.mkdir()
    shutil.copy2(ROOT / "tests/joern/smoke/smoke_add.c", src_dir / "smoke_add.c")
    cases = run_dir / "cases.tsv"
    cases.write_text("golden_smoke\tc\tsmoke_add.c\tgolden_smoke_add\n", encoding="utf-8")
    parse_cpg(src_dir, run_dir / "cpg.bin")
    extract_cases(run_dir / "cpg.bin", cases, "c", run_dir / "raw", run_dir / "isolate")
    canonicalize(run_dir / "raw", run_dir / "canonical")
    sample = run_dir / "canonical/golden_smoke"
    meta = json.loads((sample / "metadata.json").read_text())
    assert meta["method_name"] == "golden_smoke_add", meta
    assert meta["method_filename"] == "smoke_add.c", meta
    for name in ("ast", "cfg", "cpg14"):
        graph = json.loads((sample / f"{name}.json").read_text())
        assert graph["nodes"], name
    print("Headless smoke assertions: PASS")
    capture_toolchain(run_dir / "toolchain.json")
    print("Headless smoke: PASS")
    print(f"Artifacts: {run_dir}")


if __name__ == "__main__":
    main()
