from __future__ import annotations

import re
from runtime import (
    CASES_TSV, EXTRACT_SC, INVARIANTS, JOERN, JOERN_PARSE,
    capture_toolchain, new_run_dir, require_command, require_executable, require_file, run
)


def main() -> None:
    require_executable(JOERN)
    require_executable(JOERN_PARSE)
    for path in (EXTRACT_SC, CASES_TSV, INVARIANTS):
        require_file(path)
    for command in ("java", "javac", "python3"):
        require_command(command)
    proc = run(["java", "-version"], quiet=True)
    match = re.search(r'version "(\d+)', proc.stdout or "")
    if not match or match.group(1) != "21":
        raise RuntimeError(f"Expected Java 21, got:\n{proc.stdout}")
    run_dir = new_run_dir("environment")
    capture_toolchain(run_dir / "toolchain.json")
    print("Environment check: PASS")
    print(f"Toolchain manifest: {run_dir / 'toolchain.json'}")


if __name__ == "__main__":
    main()
