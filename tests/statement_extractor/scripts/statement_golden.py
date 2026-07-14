#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

SUITE_NAME = "statement_extractor_golden_v1"
MANIFEST_SCHEMA_VERSION = 1
GRAPH_SCHEMA_VERSION = 2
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
    candidate: Path, cases: list[dict[str, str]], fixtures: Path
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
        "suite": SUITE_NAME,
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


def command_compare(args) -> None:
    failures = compare_files(args.left, args.right)
    if failures:
        print("STATEMENT GRAPH COMPARE: DIFFERENT", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        raise SystemExit(1)
    print("Statement graph compare: IDENTICAL")


def command_check(args) -> None:
    cases = load_cases(args.cases)
    validate_candidate(args.candidate, cases)
    manifest_path = args.golden / "manifest.json"
    graphs_path = args.golden / "graphs"
    if not manifest_path.is_file() or not graphs_path.is_dir():
        raise SystemExit("statement golden is not initialized")
    expected_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    actual_manifest = build_manifest(args.candidate, cases, args.fixtures)
    if expected_manifest != actual_manifest:
        print("Statement golden manifest mismatch", file=sys.stderr)
        raise SystemExit(1)
    command_compare(argparse.Namespace(left=graphs_path, right=args.candidate))
    print(f"Statement golden check: PASS ({SUITE_NAME})")


def command_promote(args) -> None:
    cases = load_cases(args.cases)
    validate_candidate(args.candidate, cases)
    manifest = build_manifest(args.candidate, cases, args.fixtures)
    args.golden.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.golden.parent) as temp_dir:
        staged = Path(temp_dir) / args.golden.name
        graphs = staged / "graphs"
        graphs.mkdir(parents=True)
        for source in graph_files(args.candidate):
            shutil.copy2(source, graphs / source.name)
        (staged / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        if args.golden.exists():
            shutil.rmtree(args.golden)
        shutil.move(str(staged), str(args.golden))
    print(f"Statement golden promoted: {args.golden}")


def add_common(parser) -> None:
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(required=True)

    compare_parser = subparsers.add_parser("compare")
    compare_parser.add_argument("left", type=Path)
    compare_parser.add_argument("right", type=Path)
    compare_parser.set_defaults(func=command_compare)

    check_parser = subparsers.add_parser("check")
    check_parser.add_argument("--candidate", type=Path, required=True)
    check_parser.add_argument("--golden", type=Path, required=True)
    add_common(check_parser)
    check_parser.set_defaults(func=command_check)

    promote_parser = subparsers.add_parser("promote")
    promote_parser.add_argument("--candidate", type=Path, required=True)
    promote_parser.add_argument("--golden", type=Path, required=True)
    add_common(promote_parser)
    promote_parser.set_defaults(func=command_promote)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
