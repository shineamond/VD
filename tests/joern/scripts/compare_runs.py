#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def selected_files(root: Path, representations: set[str], sample: str | None):
    bases = [root / sample] if sample else sorted(p for p in root.iterdir() if p.is_dir())
    for base in bases:
        if not base.is_dir():
            continue
        if "metadata" in representations:
            yield base / "metadata.json"
        for rep in ("ast", "cfg", "cpg14"):
            if rep in representations:
                yield base / f"{rep}.json"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("left", type=Path)
    parser.add_argument("right", type=Path)
    parser.add_argument("--representations", default="metadata,ast,cfg,cpg14")
    parser.add_argument("--sample")
    args = parser.parse_args()

    left = args.left.resolve()
    right = args.right.resolve()
    reps = {item.strip() for item in args.representations.split(",") if item.strip()}
    failures: list[str] = []

    left_files = list(selected_files(left, reps, args.sample))
    for left_file in left_files:
        rel = left_file.relative_to(left)
        right_file = right / rel
        if not right_file.is_file():
            failures.append(f"missing on right: {rel}")
            continue
        if left_file.read_bytes() != right_file.read_bytes():
            failures.append(f"different: {rel}")

    if failures:
        print("COMPARE: DIFFERENT", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        raise SystemExit(1)
    print("COMPARE: IDENTICAL")


if __name__ == "__main__":
    main()
