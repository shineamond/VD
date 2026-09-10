from __future__ import annotations

import json
import os
import platform
import shlex
import shutil
import subprocess
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parents[2]
ARTIFACTS = ROOT / "artifacts"
EXTRACT_SC = ROOT / "pipeline/joern/extract_golden.sc"
CASES_TSV = ROOT / "tests/joern/cases.tsv"
INVARIANTS = ROOT / "tests/joern/invariants.json"
GOLDEN_ROOT = ROOT / "tests/joern/golden/joern_base_golden"
GOLDEN_SNAPSHOTS = GOLDEN_ROOT / "snapshots"
GOLDEN_MANIFEST = GOLDEN_ROOT / "manifest.json"


def _load_toolchain_env() -> None:
    path = ROOT / "config/toolchain.env"
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


_load_toolchain_env()
JOERN_HOME_PATH = os.environ.get("JOERN_HOME")
if not JOERN_HOME_PATH:
    raise RuntimeError("Set JOERN_HOME or create config/toolchain.env from the example")
JOERN_HOME = Path(JOERN_HOME_PATH).resolve()
JOERN = JOERN_HOME / "joern"
JOERN_PARSE = JOERN_HOME / "joern-parse"
JOERN_PARSE_JVM_ARGS = shlex.split(os.environ.get("JOERN_PARSE_JVM_ARGS", "-J-Xmx4G"))
JOERN_SCRIPT_JVM_ARGS = shlex.split(os.environ.get("JOERN_SCRIPT_JVM_ARGS", "-J-Xmx4G"))

BASE_ENV = os.environ.copy()
BASE_ENV.update({"LC_ALL": "C", "LANG": "C", "TZ": "UTC"})


def require_file(path: Path) -> None:
    if not path.is_file():
        raise FileNotFoundError(f"Missing file: {path}")


def require_executable(path: Path) -> None:
    if not path.is_file() or not os.access(path, os.X_OK):
        raise FileNotFoundError(f"Missing executable: {path}")


def require_command(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise FileNotFoundError(f"Missing command: {name}")
    return path


def new_run_dir(category: str) -> Path:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    path = ARTIFACTS / category / f"{stamp}-{os.getpid()}-{os.urandom(3).hex()}"
    path.mkdir(parents=True)
    return path


def run(args: list[str | Path], *, cwd: Path | None = None,
        env: dict[str, str] | None = None, quiet: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
    command = [str(item) for item in args]
    merged = BASE_ENV.copy()
    if env:
        merged.update(env)
    kwargs = {"cwd": cwd, "env": merged, "text": True, "check": check}
    if quiet:
        kwargs.update({"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT})
    return subprocess.run(command, **kwargs)


def parse_cpg(src_dir: Path, cpg_path: Path) -> None:
    cpg_path.parent.mkdir(parents=True, exist_ok=True)
    run([JOERN_PARSE, *JOERN_PARSE_JVM_ARGS, src_dir, "--language", "C", "-o", cpg_path])
    if not cpg_path.is_file() or cpg_path.stat().st_size == 0:
        raise RuntimeError(f"CPG is empty: {cpg_path}")


def extract_cases(
    cpg_path: Path, cases_tsv: Path, language: str,
    raw_out: Path, isolate_root: Path, *, script: Path = EXTRACT_SC) -> None:
    scratch, home, tmp, workspace = [isolate_root / name for name in ("scratch", "home", "tmp", "workspace")]
    for path in (scratch, home, tmp, workspace, raw_out):
        path.mkdir(parents=True, exist_ok=True)
    run([JOERN, *JOERN_SCRIPT_JVM_ARGS, "--script", script,
        "--param", f"cpgPath={cpg_path.resolve()}", "--param", f"casesTsv={cases_tsv.resolve()}",
        "--param", f"outDir={raw_out.resolve()}", "--param", f"workspaceDir={workspace.resolve()}",
        "--param", f"language={language}"], cwd=scratch, env={"HOME": str(home), "TMPDIR": str(tmp)})


def canonicalize(raw_out: Path, canonical_out: Path) -> None:
    run(["python3", SCRIPT_DIR / "canonicalize.py", "--raw", raw_out, "--out", canonical_out])


def validate_canonical(canonical_out: Path, *, exact_snapshots: bool = True) -> None:
    args = ["python3", SCRIPT_DIR / "validate.py", "--canonical", canonical_out,
            "--invariants", INVARIANTS]
    if exact_snapshots:
        args.extend(["--expected", GOLDEN_SNAPSHOTS])
    run(args)


def compare_canonical(*args: str | Path, quiet: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run(["python3", SCRIPT_DIR / "compare_runs.py", *args], quiet=quiet, check=check)


def capture_toolchain(out: Path) -> None:
    def command(args: list[str]) -> dict[str, object]:
        proc = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, env=BASE_ENV)
        return {"command": args, "returncode": proc.returncode, "output": proc.stdout.strip()}
    data = {
        "schema_version": 1, "platform": platform.platform(), "machine": platform.machine(),
        "java": command(["java", "-version"]), "javac": command(["javac", "-version"]),
        "joern": command([str(JOERN), "--help"]), "joern_parse_help": command([str(JOERN_PARSE), "--help"])}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
