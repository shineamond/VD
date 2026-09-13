from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tests/joern/scripts"))
from runtime import (
    JOERN, JOERN_PARSE, JOERN_SCRIPT_JVM_ARGS,
    capture_toolchain, new_run_dir, parse_cpg,
    require_executable, require_file, run,
)

PROBE_SC = ROOT / "pipeline/statement_extract/probe_statement_repr.sc"
GENERATOR = ROOT / "pipeline/statement_extract/generate_statement_graph.py"
GraphAssertions = Callable[[Path], None]


def run_extract(cpg_path: Path, language: str, run_dir: Path, cases_tsv: Path) -> None:
    isolate = run_dir / f"isolate-{language}"
    scratch, home, tmp, workspace = [
        isolate / name for name in ("scratch", "home", "tmp", "workspace")
    ]
    for path in (scratch, home, tmp, workspace, run_dir / "raw"):
        path.mkdir(parents=True, exist_ok=True)
    run([
        JOERN, *JOERN_SCRIPT_JVM_ARGS, "--script", PROBE_SC,
        "--param", f"cpgPath={cpg_path.resolve()}",
        "--param", f"casesTsv={cases_tsv.resolve()}",
        "--param", f"outDir={(run_dir / 'raw').resolve()}",
        "--param", f"workspaceDir={workspace.resolve()}",
        "--param", f"language={language}",
    ], cwd=scratch, env={"HOME": str(home), "TMPDIR": str(tmp)})


def run_fixture_suite(
    *, suite_slug: str, cases_tsv: Path, fixtures: Path,
    languages: tuple[str, ...], candidate_name: str,
    assertions: GraphAssertions, run_dir: Path | None = None,
) -> Path:
    for path in (PROBE_SC, cases_tsv, GENERATOR):
        require_file(path)
    require_executable(JOERN)
    require_executable(JOERN_PARSE)
    run_dir = run_dir.resolve() if run_dir else new_run_dir(suite_slug)
    for path in (run_dir / "cpg", run_dir / "raw", run_dir / "summary"):
        path.mkdir(parents=True, exist_ok=True)
    for language in languages:
        source_dir = fixtures / language
        cpg_path = run_dir / f"cpg/{language}.bin"
        parse_cpg(source_dir, cpg_path)
        run_extract(cpg_path, language, run_dir, cases_tsv)

    candidate = run_dir / "summary" / candidate_name
    run([
        "python3", GENERATOR,
        "--raw", run_dir / "raw",
        "--fixtures", fixtures,
        "--out-dir", candidate,
    ])
    assertions(candidate)
    capture_toolchain(run_dir / "toolchain.json")
    print(f"Statement suite {suite_slug}: PASS")
    print(f"Artifacts: {run_dir}")
    print(f"CANDIDATE={candidate}")
    return candidate
