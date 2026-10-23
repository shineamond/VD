"""MegaVul label-blind CPU tensor resource audit over qualified Git graphs.

Canonical labels are joined only after Joern/Graph Quality, by immutable
sample ID. This stage audits a structural representation; it does not grant
function, label, split, or training authority.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.dedup import cpu_tensor_resource_core as shared
from pipeline.dedup.audit_diversevul_cpu_tensor_resources import (
    read_qualified_groups,
    validate_qualified_effective,
)
from pipeline.joern.qualify_git_authoritative_statement_graphs import (
    target_source_index,
)

ARTIFACT = {"name": "megavul_cpu_tensor_resource_audit", "version": 1}
OUTPUT_FILES = shared.RESOURCE_OUTPUT_FILES
_SAMPLE_ID = re.compile(r"megavul_[0-9]+_(before|after|func)\Z")


def canonical_metadata(
    root: Path,
) -> tuple[dict[str, tuple[int, str]], dict[str, Any]]:
    path = root / "canonical/megavul.jsonl"
    manifest_path = root / "adapter_manifest.json"
    provenance_path = root / "provenance.json"
    complete_path = root / "_COMPLETE.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    expected = {"name": "megavul_canonical", "version": 1}
    output = manifest.get("outputs", {}).get("canonical", {})
    digest = sha256_file(path)
    if (
        complete.get("artifact") != expected
        or complete.get("dataset") != "megavul"
        or manifest.get("adapter") != {"name": "megavul", "version": 1}
        or manifest.get("dataset") != "megavul"
        or manifest.get("invariants", {}).get("training_authorized") is not False
        or output.get("path") != "canonical/megavul.jsonl"
        or output.get("sha256") != digest
        or output.get("size_bytes") != path.stat().st_size
        or complete.get("outputs", {}).get("canonical") != digest
        or complete.get("adapter_manifest_sha256") != sha256_file(manifest_path)
        or complete.get("provenance_sha256") != sha256_file(provenance_path)
        or provenance.get("adapter_manifest_sha256") != sha256_file(manifest_path)
    ):
        raise ValueError("MegaVul canonical source/manifest integrity mismatch")

    metadata: dict[str, tuple[int, str]] = {}
    label_counts: Counter[str] = Counter()
    for row in iter_jsonl(path):
        sample_id = row.get("id")
        match = _SAMPLE_ID.fullmatch(sample_id) if isinstance(sample_id, str) else None
        label = row.get("label")
        project = row.get("project")
        if (
            match is None
            or sample_id in metadata
            or row.get("dataset") != "megavul"
            or row.get("orig_split") is not None
            or type(label) is not int
            or label != (1 if match.group(1) == "before" else 0)
            or not isinstance(project, str)
            or not project
        ):
            raise ValueError(f"invalid MegaVul canonical metadata: {sample_id}")
        metadata[sample_id] = (label, project)
        label_counts[str(label)] += 1
    if (
        len(metadata) != output.get("rows")
        or dict(sorted(label_counts.items())) != output.get("labels")
    ):
        raise ValueError("MegaVul canonical sample/label census mismatch")
    return metadata, {
        "canonical_sha256": digest,
        "canonical_complete_sha256": sha256_file(complete_path),
        "canonical_manifest_sha256": sha256_file(manifest_path),
        "canonical_samples": len(metadata),
    }


def check_effective_plan_binding(effective_dir: Path, plan_sha: str) -> None:
    summary = json.loads(
        (effective_dir / "summary.json").read_text(encoding="utf-8")
    )
    inputs = summary.get("inputs", {})
    if (
        inputs.get("plan_sha256") != plan_sha
        or inputs.get("recovery") is not None
        or summary.get("contract", {}).get(
            "single_production_projector_no_recovery_overlay"
        ) is not True
    ):
        raise ValueError("MegaVul effective frozen plan / no-recovery binding mismatch")


def input_hashes(
    *, canonical_root: Path, effective_dir: Path, plan: Path,
) -> dict[str, Any]:
    _, canonical = canonical_metadata(canonical_root)
    effective = validate_qualified_effective(effective_dir)
    plan_sha = sha256_file(plan)
    check_effective_plan_binding(effective_dir, plan_sha)
    return {
        "canonical": canonical,
        "effective": effective,
        "plan_sha256": plan_sha,
    }


def verify_existing(
    *, output_dir: Path, canonical_root: Path, effective_dir: Path, plan: Path,
) -> None:
    sp = output_dir / "summary.json"
    pp = output_dir / "provenance.json"
    cp = output_dir / "_COMPLETE.json"
    summary = json.loads(sp.read_text(encoding="utf-8"))
    provenance = json.loads(pp.read_text(encoding="utf-8"))
    complete = json.loads(cp.read_text(encoding="utf-8"))
    inputs = input_hashes(
        canonical_root=canonical_root, effective_dir=effective_dir, plan=plan
    )
    if (
        summary.get("artifact") != ARTIFACT
        or summary.get("schema_version") != 2
        or summary.get("behavior")
        != {"name": "cpu_tensor_resource_audit", "version": 1}
        or summary.get("cap_selection_policy") != shared.CAP_SELECTION_POLICY
        or summary.get("tensor_pack_policy") != shared.TENSOR_PACK_POLICY
        or summary.get("model_code_policy") != shared.MODEL_CODE_POLICY
        or summary.get("scope", {}).get("training_authorized") is not False
        or summary.get("inputs") != inputs
        or provenance.get("schema_version") != 1
        or provenance.get("artifact") != ARTIFACT
        or provenance.get("inputs") != inputs
        or not shared.valid_producer_source_hashes(provenance.get("producer_sources"))
        or complete.get("artifact") != ARTIFACT
        or complete.get("summary_sha256") != sha256_file(sp)
        or complete.get("provenance_sha256") != sha256_file(pp)
        or complete.get("qualified_samples")
        != summary.get("scope", {}).get("qualified_samples")
        or complete.get("selected_common_node_cap")
        != summary.get("selected_common_node_cap")
    ):
        raise ValueError("MegaVul resource audit contract/input mismatch")
    shared.verify_resource_payload_hashes(
        output_dir,
        outputs=summary.get("outputs", {}),
        completed_outputs=complete.get("outputs", {}),
        filenames=OUTPUT_FILES,
    )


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
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    if workers < 1 or base_shards < 1:
        raise ValueError("workers and base_shards must be positive")
    metadata, canonical = canonical_metadata(canonical_root)
    plan_sha = sha256_file(plan)
    check_effective_plan_binding(effective_dir, plan_sha)
    hashes = {
        "canonical": canonical,
        "effective": validate_qualified_effective(effective_dir),
        "plan_sha256": plan_sha,
    }
    groups, census = read_qualified_groups(effective_dir, metadata)
    if not groups:
        raise ValueError("no qualified MegaVul graphs")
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
        raise ValueError("MegaVul tensor resource coverage mismatch")
    seen: set[str] = set()
    for row in rows:
        sid = row["sample_id"]
        if sid in seen or sid not in metadata:
            raise ValueError(f"invalid or duplicate tensor resource ID: {sid}")
        seen.add(sid)
        label, project = metadata[sid]
        if row["label"] != label or row["orig_split"] is not None:
            raise ValueError(f"tensor resource canonical binding mismatch: {sid}")
        row["project"] = project

    p999, cap, cap_rows, smoke_rows = shared._cap_census_and_smoke(
        rows, include_projects=True
    )
    selected = next(item for item in cap_rows if item["selected_cap"])
    nodes = [row["nodes"] for row in rows]
    with shared.staged_resource_artifact(
        output_dir, prefix=".megavul-cpu-resource-"
    ) as stage:
        outputs = shared.write_resource_payloads(stage, rows, cap_rows, smoke_rows)
        summary = {
            "schema_version": 2,
            "artifact": ARTIFACT,
            "behavior": {"name": "cpu_tensor_resource_audit", "version": 1},
            "tensor_pack_policy": shared.TENSOR_PACK_POLICY,
            "cap_selection_policy": shared.CAP_SELECTION_POLICY,
            "model_code_policy": shared.MODEL_CODE_POLICY,
            "scope": {
                "qualified_samples": len(rows),
                "effective_samples": sum(census.values()),
                "canonical_samples": canonical["canonical_samples"],
                "target_files": len(groups),
                "gpu_used": False,
                "neural_embedding_or_activation_memory_included": False,
                "gpu_boundary_may_change_cap_or_ids": False,
                "training_authorized": False,
            },
            "node_distribution": {
                "nearest_rank_p50": shared._nearest_rank(nodes, 0.5),
                "nearest_rank_p95": shared._nearest_rank(nodes, 0.95),
                "nearest_rank_p99": shared._nearest_rank(nodes, 0.99),
                "nearest_rank_p99_9": p999,
                "max": max(nodes),
                "mean": sum(nodes) / len(nodes),
            },
            "selected_common_node_cap": cap,
            "selected_cap_census": selected,
            "diagnostic_cap_offsets_nodes": [-128, -64, 0, 64, 128],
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
