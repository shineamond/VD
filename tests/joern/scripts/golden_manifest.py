#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
GOLDEN_ROOT = ROOT / "tests/joern/golden/joern_base_golden"
OUT = GOLDEN_ROOT / "manifest.json"
SNAPSHOTS = GOLDEN_ROOT / "snapshots"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_tree(root: Path, pattern: str = "*") -> str:
    lines = []
    for path in sorted(p for p in root.rglob(pattern) if p.is_file()):
        rel = path.relative_to(root).as_posix()
        lines.append(f"{sha256_file(path)}  {rel}\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def artifact(path: str) -> dict:
    target = ROOT / path
    return {"path": path, "sha256": sha256_file(target)}

def build_manifest(snapshots: Path = SNAPSHOTS) -> dict:
    fixtures = ROOT / "tests/joern/fixtures"
    return {
        "schema_version": 1,
        "manifest_type": "golden_snapshot",
        "suite_name": "joern_base_golden",
        "artifacts": {
            "canonicalizer": artifact("tests/joern/scripts/canonicalize.py"),
            "cases_tsv": artifact("tests/joern/cases.tsv"),
            "extract_script": artifact("pipeline/joern/extract_golden.sc"),
            "invariants": artifact("tests/joern/invariants.json"),
            "validator": artifact("tests/joern/scripts/validate.py"),
            "fixture_file_count": sum(1 for p in fixtures.rglob("*") if p.is_file()),
            "fixtures_tree_sha256": sha256_tree(fixtures),
            "golden_snapshot_count": sum(1 for p in snapshots.rglob("*.json") if p.is_file()),
            "snapshots_tree_sha256": sha256_tree(snapshots, "*.json"),
        },
    }


def serialize(data: dict) -> str:
    return json.dumps(data, indent=2, sort_keys=True) + "\n"



def display_path(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def require_initialized() -> None:
    problems = []
    if not OUT.is_file():
        problems.append(f"missing manifest: {display_path(OUT)}")
    if not SNAPSHOTS.is_dir():
        problems.append(f"missing snapshots directory: {display_path(SNAPSHOTS)}")
    elif not any(SNAPSHOTS.rglob("*.json")):
        problems.append(f"no JSON snapshots in: {display_path(SNAPSHOTS)}")
    if problems:
        details = "; ".join(problems)
        raise SystemExit(f"Joern golden is not initialized: {details}")


def check_manifest() -> None:
    require_initialized()
    payload = serialize(build_manifest())
    current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
    if current != payload:
        raise SystemExit(f"Golden manifest is stale: {display_path(OUT)}")
    print("Joern golden manifest: PASS")


def write_manifest() -> None:
    payload = serialize(build_manifest())
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(payload)
    print(f"Wrote {display_path(OUT)}")
