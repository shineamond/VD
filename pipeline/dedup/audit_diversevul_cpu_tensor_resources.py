from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import (
        iter_jsonl,
        sha256_file,
    )
    from pipeline.dedup import cpu_tensor_resource_core as shared
    from pipeline.joern.qualify_git_authoritative_statement_graphs import (
        validate_completed_rows_artifact,
        target_source_index,
    )
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import (
        iter_jsonl,
        sha256_file,
    )
    from pipeline.dedup import cpu_tensor_resource_core as shared
    from pipeline.joern.qualify_git_authoritative_statement_graphs import (
        validate_completed_rows_artifact,
        target_source_index,
    )

ARTIFACT = {"name": "diversevul_cpu_tensor_resource_audit", "version": 2}
CAP_SELECTION_POLICY = shared.CAP_SELECTION_POLICY
TENSOR_PACK_POLICY = shared.TENSOR_PACK_POLICY
OUTPUT_FILES = shared.RESOURCE_OUTPUT_FILES


def canonical_metadata(root: Path) -> tuple[dict[str, tuple[int, str]], dict[str, Any]]:
    complete_path = root / "_COMPLETE.json"
    canonical_path = root / "canonical/diversevul.jsonl"
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if complete.get("artifact") != {"name": "diversevul_canonical", "version": 1}:
        raise ValueError("DiverseVul canonical artifact mismatch")
    digest = sha256_file(canonical_path)
    if complete.get("canonical_sha256") != digest:
        raise ValueError("canonical source SHA mismatch")

    metadata: dict[str, tuple[int, str]] = {}
    for row in iter_jsonl(canonical_path):
        sample_id = row.get("id")
        label = row.get("label")
        project = row.get("project")
        if (
            not isinstance(sample_id, str)
            or not sample_id.startswith("diversevul_")
            or sample_id in metadata
            or type(label) is not int
            or label not in (0, 1)
            or not isinstance(project, str)
            or not project
            or row.get("orig_split") is not None
            or row.get("dataset") != "diversevul"
        ):
            raise ValueError(f"invalid DiverseVul canonical metadata: {sample_id}")
        metadata[sample_id] = (label, project)
    if len(metadata) != complete.get("rows"):
        raise ValueError("canonical sample count mismatch")

    return metadata, {
        "canonical_sha256": digest,
        "canonical_complete_sha256": sha256_file(complete_path),
        "canonical_samples": len(metadata),
    }


def read_qualified_groups(
    effective_dir: Path,
    metadata: dict[str, tuple[int, str]],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, int]]:
    summary = json.loads((effective_dir / "summary.json").read_text(encoding="utf-8"))
    groups: dict[str, list[dict[str, Any]]] = {}
    observed: set[str] = set()
    counts = Counter()
    for item in iter_jsonl(effective_dir / "sample_results.jsonl"):
        sample_id = item.get("sample_id")
        if not isinstance(sample_id, str) or sample_id in observed:
            raise ValueError(f"duplicate or invalid effective sample ID: {sample_id}")
        observed.add(sample_id)
        record = metadata.get(sample_id)
        if record is None:
            raise ValueError(f"effective ID absent from canonical: {sample_id}")
        label, _project = record
        if item.get("label") not in (None, label):
            raise ValueError(f"canonical/effective label conflict: {sample_id}")
        if item.get("orig_split") is not None:
            raise ValueError(f"DiverseVul must not have an original split: {sample_id}")

        if item.get("quality_status") == "qualified":
            if item.get("terminal_status") != "graph_ready":
                raise ValueError(f"qualified sample not graph-ready: {sample_id}")
            target_file_id = item.get("target_file_id")
            if not isinstance(target_file_id, str) or not target_file_id:
                raise ValueError(f"qualified sample lacks target file: {sample_id}")
            groups.setdefault(target_file_id, []).append(
                {**item, "label": label, "orig_split": None}
            )
            counts["qualified"] += 1
        else:
            counts["not_qualified"] += 1

    expected = summary.get("counts", {})
    if len(observed) != expected.get("samples"):
        raise ValueError("effective sample census mismatch")
    if counts["qualified"] != expected.get("quality_status_samples", {}).get(
        "qualified"
    ):
        raise ValueError("qualified census mismatch")
    return groups, dict(counts)


def validate_qualified_effective(effective_dir: Path) -> dict[str, str]:
    hashes = validate_completed_rows_artifact(effective_dir)
    summary_path = effective_dir / "summary.json"
    complete_path = effective_dir / "_COMPLETE.json"
    quality_path = effective_dir / "graph_quality.jsonl"
    if not quality_path.is_file():
        raise FileNotFoundError(quality_path)
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if summary.get("artifact") != {
        "name": "git_authoritative_statement_graphs_effective",
        "version": 10,
    }:
        raise ValueError("effective artifact mismatch")
    if summary.get("quality_policy") != {
        "name": "statement_graph_quality",
        "version": 6,
    }:
        raise ValueError("quality policy mismatch")
    quality_sha = sha256_file(quality_path)
    if (
        summary.get("quality_rows_sha256") != quality_sha
        or complete.get("quality_rows_sha256") != quality_sha
    ):
        raise ValueError("effective completion/hash mismatch")
    return {
        "sample_results_sha256": hashes["rows_sha256"],
        "graph_quality_sha256": quality_sha,
        "summary_sha256": hashes["summary_sha256"],
        "complete_sha256": hashes["complete_sha256"],
    }


def input_hashes(
    *,
    canonical_root: Path,
    effective_dir: Path,
    plan: Path,
) -> dict[str, Any]:
    _, canonical = canonical_metadata(canonical_root)
    effective = validate_qualified_effective(effective_dir)
    return {
        "canonical": canonical,
        "effective": effective,
        "plan_sha256": sha256_file(plan),
    }


def verify_existing(
    *,
    output_dir: Path,
    canonical_root: Path,
    effective_dir: Path,
    plan: Path,
) -> None:
    summary_path = output_dir / "summary.json"
    provenance_path = output_dir / "provenance.json"
    complete = json.loads((output_dir / "_COMPLETE.json").read_text(encoding="utf-8"))
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    if (
        summary.get("artifact") != ARTIFACT
        or summary.get("schema_version") != 2
        or summary.get("behavior")
        != {"name": "cpu_tensor_resource_audit", "version": 1}
        or provenance.get("schema_version") != 1
        or not shared.valid_producer_source_hashes(
            provenance.get("producer_sources")
        )
        or complete.get("artifact") != ARTIFACT
        or summary.get("cap_selection_policy") != CAP_SELECTION_POLICY
        or summary.get("tensor_pack_policy") != TENSOR_PACK_POLICY
        or complete.get("summary_sha256") != sha256_file(summary_path)
        or complete.get("provenance_sha256") != sha256_file(provenance_path)
        or provenance.get("inputs") != input_hashes(
            canonical_root=canonical_root, effective_dir=effective_dir, plan=plan
        )
        or summary.get("inputs") != provenance.get("inputs")
    ):
        raise ValueError("DiverseVul resource audit contract/input mismatch")
    shared.verify_resource_payload_hashes(
        output_dir,
        outputs=summary.get("outputs", {}),
        completed_outputs=complete.get("outputs", {}),
        filenames=OUTPUT_FILES,
    )
    if (
        complete.get("qualified_samples") != summary.get("scope", {}).get(
            "qualified_samples"
        )
        or complete.get("selected_common_node_cap")
        != summary.get("selected_common_node_cap")
    ):
        raise ValueError("resource audit completion census mismatch")


def build(
    *,
    canonical_root: Path,
    effective_dir: Path,
    plan: Path,
    direct_cache_root: Path,
    history_cache_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    base_shards: int,
    workers: int,
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if workers < 1 or base_shards < 1:
        raise ValueError("workers and base_shards must be positive")

    metadata, canonical = canonical_metadata(canonical_root)
    effective = validate_qualified_effective(effective_dir)
    hashes = {
        "canonical": canonical,
        "effective": effective,
        "plan_sha256": sha256_file(plan),
    }
    groups, census = read_qualified_groups(effective_dir, metadata)
    if not groups:
        raise ValueError("no qualified DiverseVul graphs")

    source_index = target_source_index(plan)
    if set(groups) - set(source_index):
        raise ValueError("qualified target files absent from source plan")

    rows = shared.measure_groups(
        groups=groups,
        source_index=source_index,
        direct_cache_root=direct_cache_root,
        history_cache_root=history_cache_root,
        artifact_root=artifact_root,
        base_graph_root=base_graph_root,
        workers=workers,
        base_shards=base_shards,
        git_timeout=30,
    )
    if len(rows) != census["qualified"]:
        raise ValueError("tensor resource coverage mismatch")
    seen: set[str] = set()
    for row in rows:
        sample_id = row["sample_id"]
        if sample_id in seen or sample_id not in metadata:
            raise ValueError(f"invalid or duplicate tensor resource ID: {sample_id}")
        seen.add(sample_id)
        label, project = metadata[sample_id]
        if row["label"] != label:
            raise ValueError(f"tensor resource label mismatch: {sample_id}")
        row["project"] = project

    nodes = [row["nodes"] for row in rows]
    p999, selected_cap, cap_rows, smoke_rows = shared._cap_census_and_smoke(
        rows, include_projects=True
    )
    offsets = (-128, -64, 0, 64, 128)
    selected = next(row for row in cap_rows if row["selected_cap"])

    # Validate the completed generation before publishing it atomically.
    with shared.staged_resource_artifact(
        output_dir, prefix=".diversevul-cpu-resource-"
    ) as stage:
        outputs = shared.write_resource_payloads(
            stage, rows, cap_rows, smoke_rows
        )

        summary = {
            "schema_version": 2,
            "artifact": ARTIFACT,
            "behavior": {"name": "cpu_tensor_resource_audit", "version": 1},
            "tensor_pack_policy": TENSOR_PACK_POLICY,
            "cap_selection_policy": CAP_SELECTION_POLICY,
            "model_code_policy": shared.MODEL_CODE_POLICY,
            "scope": {
                "qualified_samples": len(rows),
                "effective_samples": sum(census.values()),
                "canonical_samples": canonical["canonical_samples"],
                "target_files": len(groups),
                "gpu_used": False,
                "neural_embedding_or_activation_memory_included": False,
                "gpu_boundary_may_change_cap_or_ids": False,
            },
            "node_distribution": {
                "nearest_rank_p50": shared._nearest_rank(nodes, 0.5),
                "nearest_rank_p95": shared._nearest_rank(nodes, 0.95),
                "nearest_rank_p99": shared._nearest_rank(nodes, 0.99),
                "nearest_rank_p99_9": p999,
                "max": max(nodes),
                "mean": sum(nodes) / len(nodes),
            },
            "selected_common_node_cap": selected_cap,
            "selected_cap_census": selected,
            "diagnostic_cap_offsets_nodes": list(offsets),
            "allocation_smoke": shared.allocation_smoke_summary(smoke_rows),
            "inputs": hashes,
            "outputs": outputs,
        }
        provenance = {
            "schema_version": 1,
            "artifact": ARTIFACT,
            "inputs": hashes,
            "producer_sources": {
                "producer_sha256": sha256_file(Path(__file__)),
                "cpu_tensor_core_sha256": sha256_file(Path(shared.__file__)),
            },
        }
        shared.write_resource_completion(
            stage, summary=summary, provenance=provenance
        )
        verify_existing(
            output_dir=stage,
            canonical_root=canonical_root,
            effective_dir=effective_dir,
            plan=plan,
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--effective-dir", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--direct-cache-root", type=Path, required=True)
    parser.add_argument("--history-cache-root", type=Path, required=True)
    parser.add_argument("--artifact-root", type=Path, required=True)
    parser.add_argument("--base-graph-root", type=Path, required=True)
    parser.add_argument("--base-shards", type=int, default=128)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    if args.check_existing:
        verify_existing(
            output_dir=args.output_dir,
            canonical_root=args.canonical_root,
            effective_dir=args.effective_dir,
            plan=args.plan,
        )
    else:
        build(
            canonical_root=args.canonical_root,
            effective_dir=args.effective_dir,
            plan=args.plan,
            direct_cache_root=args.direct_cache_root,
            history_cache_root=args.history_cache_root,
            artifact_root=args.artifact_root,
            base_graph_root=args.base_graph_root,
            base_shards=args.base_shards,
            workers=args.workers,
            output_dir=args.output_dir,
        )


if __name__ == "__main__":
    main()
