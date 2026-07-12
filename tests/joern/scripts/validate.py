#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def graph_text(graph: dict[str, Any]) -> str:
    parts = [node.get("label", "") for node in graph.get("nodes", [])]
    parts.extend(edge.get("type", "") for edge in graph.get("edges", []))
    parts.extend(graph.get("extras", []))
    return "\n".join(parts)


def validate(canonical: Path, invariants_path: Path, expected: Path | None) -> list[str]:
    spec = load_json(invariants_path)
    failures: list[str] = []
    global_spec = spec["global"]

    for sample_id, case_spec in spec["cases"].items():
        sample_dir = canonical / sample_id
        if not sample_dir.is_dir():
            failures.append(f"{sample_id}: missing sample directory")
            continue
        for required in global_spec["required_files"]:
            if not (sample_dir / required).is_file():
                failures.append(f"{sample_id}: missing {required}")

        try:
            metadata = load_json(sample_dir / "metadata.json")
            graphs = {name: load_json(sample_dir / f"{name}.json") for name in ("ast", "cfg", "cpg14")}
        except Exception as exc:
            failures.append(f"{sample_id}: cannot read canonical output: {exc}")
            continue

        if metadata.get("sample_id") != sample_id:
            failures.append(f"{sample_id}: metadata sample_id={metadata.get('sample_id')!r}")
        if metadata.get("source_file") != metadata.get("method_filename"):
            failures.append(
                f"{sample_id}: filename mismatch source={metadata.get('source_file')!r} method={metadata.get('method_filename')!r}"
            )

        for field, expected_value in case_spec.get("expected_metadata", {}).items():
            actual_value = metadata.get(field)
            if actual_value != expected_value:
                failures.append(
                    f"{sample_id}: metadata {field}={actual_value!r}, expected {expected_value!r}"
                )

        for rep, minimum in case_spec["min_nodes"].items():
            actual = len(graphs[rep].get("nodes", []))
            if actual < minimum:
                failures.append(f"{sample_id}/{rep}: node_count={actual} < {minimum}")

        for rep, needles in case_spec["required_substrings"].items():
            text = graph_text(graphs[rep])
            for needle in needles:
                if needle not in text:
                    failures.append(f"{sample_id}/{rep}: missing substring {needle!r}")

        if not case_spec.get("allow_unknown", False):
            for rep, graph in graphs.items():
                text = graph_text(graph)
                for needle in global_spec.get("forbidden_substrings", []):
                    if needle in text:
                        failures.append(f"{sample_id}/{rep}: forbidden substring {needle!r}")

        call_names = set(metadata.get("call_names", []))
        for call_name in case_spec.get("required_call_names", []):
            if call_name not in call_names:
                failures.append(f"{sample_id}: missing call name {call_name!r}; got {sorted(call_names)!r}")

        control_types = set(metadata.get("control_structure_types", []))
        for control in case_spec.get("required_control_structure_types", []):
            if control not in control_types:
                failures.append(f"{sample_id}: missing control type {control!r}; got {sorted(control_types)!r}")

        allowed_empty = case_spec.get("allowed_empty_labels", {})
        for rep, graph in graphs.items():
            nodes = graph.get("nodes", [])
            empty_count = sum(1 for node in nodes if node.get("label", "") == "")
            expected_empty = int(allowed_empty.get(rep, 0))
            if empty_count != expected_empty:
                failures.append(
                    f"{sample_id}/{rep}: empty_label_count={empty_count}, expected {expected_empty}"
                )
            expected_indices = list(range(len(nodes)))
            actual_indices = [node.get("idx") for node in nodes]
            if actual_indices != expected_indices:
                failures.append(f"{sample_id}/{rep}: node idx is not contiguous 0..N-1")
            valid = set(expected_indices)
            seen_edges: set[tuple[Any, Any, Any]] = set()
            for edge in graph.get("edges", []):
                key = (edge.get("type"), edge.get("src"), edge.get("dst"))
                if edge.get("src") not in valid or edge.get("dst") not in valid:
                    failures.append(f"{sample_id}/{rep}: invalid edge endpoint {key}")
                if key in seen_edges:
                    failures.append(f"{sample_id}/{rep}: duplicate edge {key}")
                seen_edges.add(key)

    # Exact snapshots are optional until initialized, then mandatory.
    if expected is not None and expected.is_dir():
        expected_json = sorted(expected.rglob("*.json"))
        if expected_json:
            expected_rel = {p.relative_to(expected) for p in expected_json}
            actual_rel = {p.relative_to(canonical) for p in canonical.rglob("*.json")}
            if expected_rel != actual_rel:
                missing = sorted(str(p) for p in expected_rel - actual_rel)
                extra = sorted(str(p) for p in actual_rel - expected_rel)
                failures.append(f"snapshot file set mismatch missing={missing} extra={extra}")
            for rel in sorted(expected_rel & actual_rel):
                if (expected / rel).read_bytes() != (canonical / rel).read_bytes():
                    failures.append(f"snapshot mismatch: {rel}")

    return failures


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--canonical", type=Path, required=True)
    parser.add_argument("--invariants", type=Path, required=True)
    parser.add_argument("--expected", type=Path)
    args = parser.parse_args()

    failures = validate(args.canonical.resolve(), args.invariants.resolve(), args.expected.resolve() if args.expected else None)
    if failures:
        print("GOLDEN VALIDATION: FAIL", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        raise SystemExit(1)
    print("GOLDEN VALIDATION: PASS")


if __name__ == "__main__":
    main()
