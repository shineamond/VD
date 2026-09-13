from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

SUITE_NAME = "statement_extractor_base_golden"
MANIFEST_SCHEMA_VERSION = 1
GRAPH_SCHEMA_VERSION = 4
JOERN_VERSION = "4.0.579"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_cases(path: Path) -> list[dict[str, str]]:
    cases = []
    for line_number, raw_line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 5:
            raise ValueError(f"invalid case row {line_number}: {raw_line}")
        sample_id, language, source_file, method_name, purpose = fields
        cases.append({
            "sample_id": sample_id,
            "language": language,
            "source_file": source_file,
            "method_name": method_name,
            "purpose": purpose,
        })
    return cases


def graph_files(root: Path) -> list[Path]:
    return sorted(root.glob("*.json"))


def validate_candidate(candidate: Path, cases: list[dict[str, str]]) -> None:
    expected = {case["sample_id"] for case in cases}
    actual = {path.stem for path in graph_files(candidate)}
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise ValueError(f"candidate case mismatch: missing={missing}, extra={extra}")
    for path in graph_files(candidate):
        graph = json.loads(path.read_text(encoding="utf-8"))
        if graph.get("schema_version") != GRAPH_SCHEMA_VERSION:
            raise ValueError(f"unexpected graph schema in {path.name}")
        if graph.get("sample_id") != path.stem:
            raise ValueError(f"sample id mismatch in {path.name}")


def build_manifest(
    candidate: Path, cases: list[dict[str, str]], fixtures: Path,
    suite_name: str = SUITE_NAME,
) -> dict:
    entries = []
    for case in cases:
        fixture = fixtures / case["language"] / case["source_file"]
        graph = candidate / f"{case['sample_id']}.json"
        entries.append({
            **case,
            "fixture_sha256": sha256_file(fixture),
            "graph_sha256": sha256_file(graph),
        })
    return {
        "manifest_schema_version": MANIFEST_SCHEMA_VERSION,
        "suite": suite_name,
        "joern_version": JOERN_VERSION,
        "graph_schema_version": GRAPH_SCHEMA_VERSION,
        "case_count": len(entries),
        "cases": entries,
    }


def compare_files(left: Path, right: Path) -> list[str]:
    failures = []
    left_files = {path.name: path for path in graph_files(left)}
    right_files = {path.name: path for path in graph_files(right)}
    for name in sorted(set(left_files) | set(right_files)):
        if name not in left_files:
            failures.append(f"missing on left: {name}")
        elif name not in right_files:
            failures.append(f"missing on right: {name}")
        elif left_files[name].read_bytes() != right_files[name].read_bytes():
            failures.append(f"different: {name}")
    return failures


def compare(left: Path, right: Path) -> None:
    failures = compare_files(left, right)
    if failures:
        print("STATEMENT GRAPH COMPARE: DIFFERENT", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        raise SystemExit(1)
    print("Statement graph compare: IDENTICAL")


def require_initialized(golden: Path) -> None:
    manifest_path = golden / "manifest.json"
    graphs_path = golden / "graphs"
    problems = []
    if not manifest_path.is_file():
        problems.append(f"missing manifest: {manifest_path}")
    if not graphs_path.is_dir():
        problems.append(f"missing graphs directory: {graphs_path}")
    elif not any(graphs_path.glob("*.json")):
        problems.append(f"no JSON graphs in: {graphs_path}")
    if problems:
        raise SystemExit(f"Statement golden is not initialized: {'; '.join(problems)}")


def check(
    candidate: Path, golden: Path, cases_path: Path, fixtures: Path,
    suite_name: str = SUITE_NAME,
) -> None:
    cases = load_cases(cases_path)
    validate_candidate(candidate, cases)
    require_initialized(golden)
    manifest_path = golden / "manifest.json"
    graphs_path = golden / "graphs"
    expected_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    actual_manifest = build_manifest(candidate, cases, fixtures, suite_name)
    if expected_manifest != actual_manifest:
        print("Statement golden manifest mismatch", file=sys.stderr)
        raise SystemExit(1)
    compare(graphs_path, candidate)
    print(f"Statement golden check: PASS ({suite_name})")


def promote(
    candidate: Path, golden: Path, cases_path: Path, fixtures: Path,
    suite_name: str = SUITE_NAME,
) -> None:
    cases = load_cases(cases_path)
    validate_candidate(candidate, cases)
    manifest = build_manifest(candidate, cases, fixtures, suite_name)
    golden.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=golden.parent) as temp_dir:
        staged = Path(temp_dir) / golden.name
        graphs = staged / "graphs"
        graphs.mkdir(parents=True)
        for source in graph_files(candidate):
            shutil.copy2(source, graphs / source.name)
        (staged / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        if golden.exists():
            shutil.rmtree(golden)
        shutil.move(str(staged), str(golden))
    print(f"Statement golden promoted: {golden}")
