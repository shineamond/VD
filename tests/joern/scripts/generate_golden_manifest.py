#!/usr/bin/env python3
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "tests/joern/golden/joern_base_golden/manifest.json"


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

def build_manifest() -> dict:
    fixtures = ROOT / "tests/joern/fixtures"
    snapshots = ROOT / "tests/joern/golden/joern_base_golden/snapshots"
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

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    payload = serialize(build_manifest())
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != payload:
            raise SystemExit(f"Golden manifest is stale: {OUT.relative_to(ROOT)}")
        print("Joern golden manifest: PASS")
        return
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(payload)
    print(f"Wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
