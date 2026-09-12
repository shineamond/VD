from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

try:
    from pipeline.artifact_io import iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
    from pipeline.statement_extract.generate_statement_graph import build_graph
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
    from pipeline.statement_extract.generate_statement_graph import build_graph

RUNNER = {"name": "statement_extraction_runner", "version": 1}
SCHEMA_VERSION = 1
PRODUCER_DIRS = {
    "baseline": "parse_method_full_baseline",
    "compatibility_delta": "parse_method_full_delta_compatibility",
}


def load_cpg_index(artifact_dir: Path) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(artifact_dir / "cpg_index.jsonl"):
        chunk_id = row.get("chunk_id")
        if not isinstance(chunk_id, str) or not chunk_id:
            raise ValueError(f"{artifact_dir}: invalid CPG chunk_id")
        if chunk_id in rows:
            raise ValueError(f"{artifact_dir}: duplicate CPG chunk_id={chunk_id}")
        if row.get("parse_ok") is not True:
            raise ValueError(f"{artifact_dir}: indexed CPG {chunk_id} is not parse_ok")
        rows[chunk_id] = row
    return rows


def resolve_cpg(
    row: dict[str, Any],
    producer_roots: dict[str, Path],
    indexes: dict[str, dict[str, dict[str, Any]]],
) -> tuple[Path, dict[str, Any]]:
    provenance = row.get("cpg")
    if not isinstance(provenance, dict):
        raise ValueError(f"{row.get('sample_id')}: missing CPG provenance")
    producer = provenance.get("producer_artifact")
    chunk_id = provenance.get("chunk_id")
    if producer not in producer_roots:
        raise ValueError(f"{row.get('sample_id')}: unknown producer_artifact={producer}")
    if not isinstance(chunk_id, str) or chunk_id not in indexes[producer]:
        raise ValueError(f"{row.get('sample_id')}: unknown CPG chunk_id={chunk_id}")
    index_row = indexes[producer][chunk_id]
    rel = index_row.get("cpg_path")
    if not isinstance(rel, str) or not rel:
        raise ValueError(f"{producer}:{chunk_id}: missing cpg_path")
    path = producer_roots[producer] / rel
    if not path.is_file() or path.stat().st_size <= 0:
        raise FileNotFoundError(path)
    return path, index_row


def validate_file(path: Path, *, expected_sha256: str, expected_size: int | None = None) -> None:
    if not path.is_file():
        raise FileNotFoundError(path)
    if expected_size is not None and path.stat().st_size != expected_size:
        raise ValueError(f"{path}: size mismatch")
    actual = sha256_file(path)
    if actual != expected_sha256:
        raise ValueError(f"{path}: SHA256 mismatch: {actual} != {expected_sha256}")


def select_rows(rows: Iterable[dict[str, Any]], representative_per_producer: int | None) -> list[dict[str, Any]]:
    ordered = sorted(rows, key=lambda row: str(row.get("sample_id", "")))
    if representative_per_producer is None:
        return ordered
    if representative_per_producer < 1:
        raise ValueError("representative_per_producer must be >= 1")
    selected: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    for row in ordered:
        cpg = row.get("cpg") or {}
        producer = cpg.get("producer_artifact")
        if producer in PRODUCER_DIRS and counts[producer] < representative_per_producer:
            selected.append(row)
            counts[producer] += 1
    missing = [producer for producer in PRODUCER_DIRS if counts[producer] < representative_per_producer]
    if missing:
        raise ValueError(f"not enough representative samples for producers: {missing}")
    return sorted(selected, key=lambda row: str(row["sample_id"]))


def run_probe(
    *, joern: Path, jvm_args: list[str], probe_script: Path, cpg_path: Path,
    cases_tsv: Path, raw_dir: Path, isolate_dir: Path, language: str,
) -> None:
    scratch = isolate_dir / "scratch"
    home = isolate_dir / "home"
    tmp = isolate_dir / "tmp"
    workspace = isolate_dir / "workspace"
    for path in (scratch, home, tmp, workspace, raw_dir):
        path.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update({"HOME": str(home), "TMPDIR": str(tmp)})
    command = [
        str(joern), *jvm_args, "--script", str(probe_script.resolve()),
        "--param", f"cpgPath={cpg_path.resolve()}",
        "--param", f"casesTsv={cases_tsv.resolve()}",
        "--param", f"outDir={raw_dir.resolve()}",
        "--param", f"workspaceDir={workspace.resolve()}",
        "--param", f"language={language}",
    ]
    subprocess.run(command, cwd=scratch, env=env, check=True)


def extraction_groups(rows: Iterable[dict[str, Any]]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        provenance = row.get("cpg") or {}
        key = (provenance.get("producer_artifact"), provenance.get("chunk_id"))
        if not all(isinstance(value, str) and value for value in key):
            raise ValueError(f"{row.get('sample_id')}: invalid CPG provenance")
        groups[key].append(row)
    return {key: sorted(value, key=lambda row: row["sample_id"]) for key, value in sorted(groups.items())}


def build_artifact(
    *, eligible_samples: Path, producer_roots: dict[str, Path], materialized_dir: Path,
    joern_home: Path, probe_script: Path, output_dir: Path, scratch_root: Path,
    jvm_args: list[str], representative_per_producer: int | None,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    selected = select_rows(iter_jsonl(eligible_samples), representative_per_producer)
    indexes = {producer: load_cpg_index(root) for producer, root in producer_roots.items()}
    groups = extraction_groups(selected)
    joern = joern_home / "joern"
    if not joern.is_file():
        raise FileNotFoundError(joern)
    if not probe_script.is_file():
        raise FileNotFoundError(probe_script)

    staging = output_dir.with_name(output_dir.name + ".tmp")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    graphs_dir = staging / "graphs"
    graphs_dir.mkdir()
    scratch_root.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []
    validated_cpgs: set[tuple[str, str]] = set()

    with tempfile.TemporaryDirectory(prefix="statement_extract_", dir=scratch_root) as tmp_name:
        run_root = Path(tmp_name)
        for group_index, ((producer, chunk_id), group_rows) in enumerate(groups.items()):
            cpg_path, index_row = resolve_cpg(group_rows[0], producer_roots, indexes)
            key = (producer, chunk_id)
            if key not in validated_cpgs:
                validate_file(
                    cpg_path,
                    expected_sha256=index_row["cpg_sha256"],
                    expected_size=index_row.get("cpg_size_bytes"),
                )
                validated_cpgs.add(key)
            languages = {row["parser"]["language"] for row in group_rows}
            if len(languages) != 1 or next(iter(languages)) != index_row.get("language"):
                raise ValueError(f"{producer}:{chunk_id}: language mismatch")
            language = next(iter(languages))
            group_root = run_root / f"group_{group_index:05d}"
            raw_dir = group_root / "raw"
            source_root = group_root / "sources"
            language_root = source_root / language
            language_root.mkdir(parents=True, exist_ok=True)
            cases_path = group_root / "cases.tsv"
            case_lines: list[str] = []
            for row in group_rows:
                sample_id = row["sample_id"]
                emitted = row.get("emitted_source") or {}
                source_rel = emitted.get("path")
                source_sha = emitted.get("sha256")
                if not isinstance(source_rel, str) or not isinstance(source_sha, str):
                    raise ValueError(f"{sample_id}: invalid emitted_source")
                source_path = materialized_dir / source_rel
                validate_file(source_path, expected_sha256=source_sha)
                scratch_filename = row["parser"]["scratch_filename"]
                staged_source = language_root / scratch_filename
                if staged_source.exists():
                    if sha256_file(staged_source) != source_sha:
                        raise ValueError(f"{sample_id}: staged source filename collision")
                else:
                    shutil.copy2(source_path, staged_source)
                method = row["method"]
                case_lines.append("\t".join([
                    sample_id,
                    language,
                    scratch_filename,
                    method["name"],
                    method["full_name"],
                    str(method["line_start"]),
                    str(method["line_end"]),
                    "primevul_production",
                ]))
            cases_path.write_text("\n".join(case_lines) + "\n", encoding="utf-8")
            run_probe(
                joern=joern, jvm_args=jvm_args, probe_script=probe_script,
                cpg_path=cpg_path, cases_tsv=cases_path, raw_dir=raw_dir,
                isolate_dir=group_root / "isolate", language=language,
            )
            for row in group_rows:
                sample_id = row["sample_id"]
                graph = build_graph(raw_dir / sample_id, source_root)
                expected_method = row["method"]
                actual_method = graph["method"]
                if actual_method["name"] != expected_method["name"]:
                    raise ValueError(f"{sample_id}: method name mismatch")
                if actual_method["line_start"] != expected_method["line_start"]:
                    raise ValueError(f"{sample_id}: method line_start mismatch")
                graph_bytes = pretty_json_bytes(graph)
                graph_path = graphs_dir / f"{sample_id}.json"
                graph_path.write_bytes(graph_bytes)
                results.append({
                    "schema_version": SCHEMA_VERSION,
                    "sample_id": sample_id,
                    "producer_artifact": producer,
                    "chunk_id": chunk_id,
                    "graph_path": f"graphs/{sample_id}.json",
                    "graph_sha256": hashlib.sha256(graph_bytes).hexdigest(),
                    "counts": graph["counts"],
                })

    results.sort(key=lambda row: row["sample_id"])
    result_count, results_sha = write_jsonl(staging / "results.jsonl", results)
    producer_counts = Counter(row["producer_artifact"] for row in results)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": RUNNER,
        "dataset": "primevul",
        "inputs": {
            "eligible_samples_sha256": sha256_file(eligible_samples),
            "producer_cpg_index_sha256": {
                producer: sha256_file(root / "cpg_index.jsonl")
                for producer, root in sorted(producer_roots.items())
            },
        },
        "selection": {
            "representative_per_producer": representative_per_producer,
        },
        "counts": {
            "samples": result_count,
            "cpg_groups": len(groups),
            "by_producer": dict(sorted(producer_counts.items())),
        },
        "artifacts": {
            "results.jsonl": {"rows": result_count, "sha256": results_sha},
        },
    }
    summary_bytes = pretty_json_bytes(summary)
    (staging / "summary.json").write_bytes(summary_bytes)
    complete = {
        "schema_version": SCHEMA_VERSION,
        "artifact": RUNNER,
        "results_sha256": results_sha,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
    }
    (staging / "_COMPLETE.json").write_bytes(pretty_json_bytes(complete))
    os.replace(staging, output_dir)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--eligible-samples", type=Path, required=True)
    parser.add_argument("--baseline-artifact", type=Path, required=True)
    parser.add_argument("--compatibility-delta-artifact", type=Path, required=True)
    parser.add_argument("--materialized-dir", type=Path, required=True)
    parser.add_argument("--joern-home", type=Path, required=True)
    parser.add_argument("--probe-script", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--scratch-root", type=Path, required=True)
    parser.add_argument("--script-jvm-arg", action="append", default=[])
    parser.add_argument("--representative-per-producer", type=int)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    build_artifact(
        eligible_samples=args.eligible_samples.resolve(),
        producer_roots={
            "baseline": args.baseline_artifact.resolve(),
            "compatibility_delta": args.compatibility_delta_artifact.resolve(),
        },
        materialized_dir=args.materialized_dir.resolve(),
        joern_home=args.joern_home.resolve(),
        probe_script=args.probe_script.resolve(),
        output_dir=args.output_dir.resolve(),
        scratch_root=args.scratch_root.resolve(),
        jvm_args=args.script_jvm_arg,
        representative_per_producer=args.representative_per_producer,
    )


if __name__ == "__main__":
    main()
