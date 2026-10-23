from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import (
    iter_jsonl,
    sha256_file,
)
from pipeline.dedup import cpu_tensor_resource_core as core
from pipeline.joern.qualify_git_authoritative_statement_graphs import (
    target_source_index,
)

ARTIFACT = {"name": "primevul_cpu_tensor_resource_audit", "version": 4}
BEHAVIOR = {"name": "cpu_tensor_resource_audit", "version": 1}
OUTPUT_FILES = core.RESOURCE_OUTPUT_FILES


def semantic_inputs(effective_dir: Path, plan: Path) -> dict[str, Any]:
    sp = effective_dir / "summary.json"
    cp = effective_dir / "_COMPLETE.json"
    rp = effective_dir / "sample_results.jsonl"
    summary = json.loads(sp.read_text(encoding="utf-8"))
    complete = json.loads(cp.read_text(encoding="utf-8"))
    rows_sha = sha256_file(rp)
    expected_artifact = {
        "name": "git_authoritative_statement_graphs_effective",
        "version": 10,
    }
    if (
        summary.get("artifact") != expected_artifact
        or summary.get("rows_sha256") != rows_sha
        or complete.get("rows_sha256") != rows_sha
        or complete.get("summary_sha256") != sha256_file(sp)
        or not isinstance(summary.get("quality_policy"), dict)
    ):
        raise ValueError("PrimeVul effective J4 integrity/contract mismatch")
    quality_sha = summary.get("quality_rows_sha256")
    if quality_sha is not None:
        if (
            quality_sha != sha256_file(effective_dir / "graph_quality.jsonl")
            or complete.get("quality_rows_sha256") != quality_sha
        ):
            raise ValueError("PrimeVul effective graph-quality checksum mismatch")
    return {
        "effective_artifact": expected_artifact,
        "effective_quality_policy": summary["quality_policy"],
        "effective_rows_sha256": rows_sha,
        "effective_quality_rows_sha256": quality_sha,
        "plan_sha256": sha256_file(plan),
    }


def producer_sources() -> dict[str, str]:
    return {
        "producer_sha256": sha256_file(Path(__file__)),
        "cpu_tensor_core_sha256": sha256_file(Path(core.__file__)),
        "model_code_sha256": sha256_file(
            Path(core.statement_model_code.__code__.co_filename)
        ),
        "git_source_helper_sha256": sha256_file(
            Path(core.exact_target_source_text.__code__.co_filename)
        ),
    }


def verify_existing(
    *, output_dir: Path, effective_dir: Path, plan: Path
) -> dict[str, Any]:
    sp = output_dir / "summary.json"
    pp = output_dir / "provenance.json"
    cp = output_dir / "_COMPLETE.json"
    summary = json.loads(sp.read_text(encoding="utf-8"))
    provenance = json.loads(pp.read_text(encoding="utf-8"))
    complete = json.loads(cp.read_text(encoding="utf-8"))
    valid_hashes = core.valid_producer_source_hashes(
        provenance.get("producer_sources")
    )
    if (
        summary.get("artifact") != ARTIFACT
        or summary.get("schema_version") != 2
        or summary.get("behavior") != BEHAVIOR
        or summary.get("tensor_pack_policy") != core.TENSOR_PACK_POLICY
        or summary.get("cap_selection_policy") != core.CAP_SELECTION_POLICY
        or summary.get("inputs") != semantic_inputs(effective_dir, plan)
        or summary.get("allocation_smoke", {}).get("status") != "passed"
        or provenance.get("artifact") != ARTIFACT
        or provenance.get("schema_version") != 1
        or not valid_hashes
        or complete.get("artifact") != ARTIFACT
        or complete.get("summary_sha256") != sha256_file(sp)
        or complete.get("provenance_sha256") != sha256_file(pp)
        or complete.get("selected_common_node_cap")
        != summary.get("selected_common_node_cap")
        or complete.get("qualified_samples")
        != summary.get("scope", {}).get("qualified_samples")
    ):
        raise ValueError("PrimeVul resource audit contract/input/provenance mismatch")

    outputs = summary.get("outputs")
    if not isinstance(outputs, dict) or set(outputs) != set(OUTPUT_FILES):
        raise ValueError("PrimeVul resource audit output set mismatch")
    core.verify_resource_payload_hashes(
        output_dir,
        outputs=outputs,
        completed_outputs=complete.get("outputs", {}),
        filenames=OUTPUT_FILES,
    )
    if (
        outputs["sample_tensor_resources.jsonl"]["rows"]
        != summary["scope"]["qualified_samples"]
        or outputs["selected_cap_allocation_smoke.jsonl"]["rows"]
        != summary["allocation_smoke"]["samples_smoked"]
    ):
        raise ValueError("PrimeVul resource output census mismatch")
    return summary


def build(
    *,
    effective_dir: Path,
    plan: Path,
    direct_cache_root: Path,
    history_cache_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    output_dir: Path,
    workers: int,
    base_shards: int = 128,
    git_timeout: int = 30,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if workers < 1 or base_shards < 1:
        raise ValueError("workers and base_shards must be positive")
    inputs = semantic_inputs(effective_dir, plan)
    output_dir.parent.mkdir(parents=True, exist_ok=True)

    groups: dict[str, list[dict[str, Any]]] = {}
    qualified = 0
    for row in iter_jsonl(effective_dir / "sample_results.jsonl"):
        if (
            row.get("quality_status") != "qualified"
            or row.get("terminal_status") != "graph_ready"
        ):
            continue
        qualified += 1
        groups.setdefault(row["target_file_id"], []).append(row)
    source_index = target_source_index(plan)
    if set(groups) - set(source_index):
        raise ValueError("missing target source locators")
    rows = core.measure_groups(
        groups=groups,
        source_index=source_index,
        direct_cache_root=direct_cache_root,
        history_cache_root=history_cache_root,
        artifact_root=artifact_root,
        base_graph_root=base_graph_root,
        workers=workers,
        base_shards=base_shards,
        git_timeout=git_timeout,
    )
    if len(rows) != qualified:
        raise ValueError("resource rows coverage mismatch")

    node_values = [row["nodes"] for row in rows]
    p999, selected_cap, cap_rows, smoke_rows = core._cap_census_and_smoke(
        rows, include_projects=False
    )
    selected = next(
        row for row in cap_rows if row["node_cap"] == selected_cap
    )

    # The shared publisher cannot expose a partially built generation.
    with core.staged_resource_artifact(
        output_dir, prefix=".primevul-cpu-resource-"
    ) as stage:
        outputs = core.write_resource_payloads(
            stage, rows, cap_rows, smoke_rows
        )

        summary = {
            "schema_version": 2,
            "artifact": ARTIFACT,
            "tensor_pack_policy": core.TENSOR_PACK_POLICY,
            "cap_selection_policy": core.CAP_SELECTION_POLICY,
            "model_code_policy": core.MODEL_CODE_POLICY,
            "scope": {
                "qualified_samples": len(rows),
                "target_files": len(groups),
                "gpu_used": False,
                "neural_embedding_or_activation_memory_included": False,
                "gpu_boundary_may_change_cap_or_ids": False,
                "gpu_boundary_may_only_freeze_batching_vram_and_oom_policy": True,
            },
            "node_distribution": {
                "nearest_rank_p99_9": p999,
                "max": max(node_values),
                "mean": sum(node_values) / len(node_values),
            },
            "selected_common_node_cap": selected_cap,
            "selected_cap_census": selected,
            "diagnostic_cap_offsets_nodes": [-128, -64, 0, 64, 128],
            "allocation_smoke": core.allocation_smoke_summary(smoke_rows),
            "inputs": inputs,
            "outputs": outputs,
            "behavior": BEHAVIOR,
        }
        provenance = {
            "schema_version": 1,
            "artifact": ARTIFACT,
            "producer_sources": producer_sources(),
        }
        core.write_resource_completion(
            stage, summary=summary, provenance=provenance
        )
        verify_existing(
            output_dir=stage, effective_dir=effective_dir, plan=plan
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--direct-cache-root", type=Path, required=True)
    parser.add_argument("--history-cache-root", type=Path, required=True)
    parser.add_argument("--artifact-root", type=Path, required=True)
    parser.add_argument("--base-graph-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--base-shards", type=int, default=128)
    parser.add_argument("--git-timeout-seconds", type=int, default=30)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    if args.check_existing:
        verify_existing(
            output_dir=args.output_dir.resolve(),
            effective_dir=args.effective_dir.resolve(),
            plan=args.plan.resolve(),
        )
    else:
        build(
            effective_dir=args.effective_dir.resolve(),
            plan=args.plan.resolve(),
            direct_cache_root=args.direct_cache_root.resolve(),
            history_cache_root=args.history_cache_root.resolve(),
            artifact_root=args.artifact_root.resolve(),
            base_graph_root=args.base_graph_root.resolve(),
            output_dir=args.output_dir.resolve(),
            workers=args.workers,
            base_shards=args.base_shards,
            git_timeout=args.git_timeout_seconds,
        )


if __name__ == "__main__":
    main()
