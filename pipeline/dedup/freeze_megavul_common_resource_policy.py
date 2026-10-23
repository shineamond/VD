"""Freeze MegaVul's fixed 576-node pretraining cap from the frozen CPU audit.

Version 1 (data-driven cap) remains immutable and independently verifiable.
Version 2 uses the reviewed cross-dataset cap without rewriting the CPU audit
or changing the cap-selection policy shared by PrimeVul and DiverseVul.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.dedup import common_resource_policy_core as cap_core
from pipeline.dedup import cpu_tensor_resource_core as cpu
from pipeline.dedup.audit_megavul_cpu_tensor_resources import (
    ARTIFACT as REQUIRED_AUDIT,
)

ARTIFACT = {"name": "megavul_common_resource_policy", "version": 2}
FIXED_CAP = 576
CAP_POLICY = {
    "name": "megavul_cross_dataset_fixed_common_node_cap",
    "version": 1,
    "fixed_node_cap": FIXED_CAP,
    "labels_used": False,
    "model_outputs_used": False,
    "quantile_is_diagnostic_not_cap_selector": True,
    "cpu_smoke_role": "veto_only_not_selector",
}
OUTPUT_FILES = cap_core.OUTPUT_FILES


def _fixed_cap_selection(
    audit_dir: Path,
    audit: dict[str, Any],
) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]],
           list[dict[str, Any]], dict[str, Any]]:
    # This shared checker validates the historical audit's p99.9 selection,
    # census, and smoke before we apply an independent fixed cap.
    p999, _, _, baseline_kept, baseline_dropped, _ = (
        cap_core.select_capped_samples(
            audit_dir=audit_dir, summary=audit, include_projects=True
        )
    )
    rows = sorted(
        (*baseline_kept, *baseline_dropped),
        key=lambda row: row["sample_id"],
    )
    kept = [row for row in rows if row["nodes"] <= FIXED_CAP]
    dropped = [row for row in rows if row["nodes"] > FIXED_CAP]
    if not kept:
        raise ValueError("MegaVul fixed cap retains no qualified graphs")

    largest = max(
        kept,
        key=lambda row: (row["packed_structural_bytes"], row["sample_id"]),
    )
    smoke = [
        cpu._allocation_smoke(row)
        for row in sorted(
            kept,
            key=lambda row: (-row["packed_structural_bytes"], row["sample_id"]),
        )[:32]
    ]
    census = {
        "node_cap": FIXED_CAP,
        "selected_cap": True,
        "kept_samples": len(kept),
        "dropped_samples": len(dropped),
        "dropped_fraction": len(dropped) / len(rows),
        "dropped_labels": dict(sorted(
            Counter(str(row["label"]) for row in dropped).items()
        )),
        "dropped_projects": dict(sorted(
            Counter(row["project"] for row in dropped).items()
        )),
        "dropped_splits": {"None": len(dropped)},
        "max_packed_structural_bytes_among_kept": largest[
            "packed_structural_bytes"
        ],
        "max_packed_structural_sample_id": largest["sample_id"],
        "max_total_edges_among_kept": max(row["total_edges"] for row in kept),
        "max_model_code_utf8_bytes_among_kept": max(
            row["model_code_utf8_bytes"] for row in kept
        ),
    }
    return p999, kept, dropped, smoke, census


def verify_existing(*, audit_dir: Path, output_dir: Path) -> None:
    audit, input_identity = cap_core.validate_audit(
        audit_dir, expected_artifact=REQUIRED_AUDIT
    )
    summary_path = output_dir / "summary.json"
    provenance_path = output_dir / "provenance.json"
    complete_path = output_dir / "_COMPLETE.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    outputs = summary.get("outputs")
    census = summary.get("selected_cap_census", {})
    sources = provenance.get("producer_sources")
    if (
        summary.get("schema_version") != 2
        or summary.get("artifact") != ARTIFACT
        or summary.get("cap_selection_policy") != CAP_POLICY
        or summary.get("selected_common_node_cap") != FIXED_CAP
        or summary.get("nearest_rank_p99_9_nodes")
        != audit.get("node_distribution", {}).get("nearest_rank_p99_9")
        or summary.get("audit_selected_common_node_cap")
        != audit.get("selected_common_node_cap")
        or summary.get("training_authorized") is not False
        or summary.get("input_core") != input_identity
        or provenance.get("schema_version") != 1
        or provenance.get("artifact") != ARTIFACT
        or provenance.get("inputs") != input_identity
        or not isinstance(sources, dict)
        or set(sources) != {
            "producer_sha256", "cap_core_sha256", "cpu_core_sha256"
        }
        or not cpu.valid_producer_source_hashes(sources)
        or complete.get("artifact") != ARTIFACT
        or complete.get("summary_sha256") != sha256_file(summary_path)
        or complete.get("provenance_sha256") != sha256_file(provenance_path)
        or complete.get("selected_common_node_cap") != FIXED_CAP
        or complete.get("capped_samples") != summary.get("capped_samples")
        or not isinstance(outputs, dict)
        or set(outputs) != set(OUTPUT_FILES)
    ):
        raise ValueError("MegaVul fixed cap contract/input mismatch")
    cpu.verify_resource_payload_hashes(
        output_dir,
        outputs=outputs,
        completed_outputs=complete.get("outputs", {}),
        filenames=OUTPUT_FILES,
    )
    ids_text = (output_dir / "capped_sample_ids.ids").read_text(encoding="utf-8")
    kept_ids = ids_text.splitlines()
    exclusions = list(iter_jsonl(output_dir / "cap_exclusions.jsonl"))
    excluded_ids = [row["sample_id"] for row in exclusions]
    smoke = list(iter_jsonl(output_dir / "selected_cap_allocation_smoke.jsonl"))
    if (
        kept_ids != sorted(set(kept_ids))
        or not all(kept_ids)
        or (kept_ids and not ids_text.endswith("\n"))
        or set(kept_ids) & set(excluded_ids)
        or len(excluded_ids) != len(set(excluded_ids))
        or excluded_ids != sorted(excluded_ids)
        or any(
            row.get("common_node_cap") != FIXED_CAP
            or row.get("nodes", 0) <= FIXED_CAP
            or row.get("reason_code") != "common_node_cap_exceeded"
            or row.get("orig_split") is not None
            for row in exclusions
        )
        or len(kept_ids) != summary.get("capped_samples")
        or len(exclusions) != summary.get("cap_excluded_samples")
        or len(kept_ids) + len(exclusions)
        != audit.get("scope", {}).get("qualified_samples")
        or len(kept_ids) != census.get("kept_samples")
        or len(exclusions) != census.get("dropped_samples")
        or census.get("node_cap") != FIXED_CAP
        or census.get("dropped_labels") != dict(sorted(
            Counter(str(row["label"]) for row in exclusions).items()
        ))
        or census.get("dropped_projects") != dict(sorted(
            Counter(row["project"] for row in exclusions).items()
        ))
        or outputs["capped_sample_ids.ids"].get("rows") != len(kept_ids)
        or outputs["cap_exclusions.jsonl"].get("rows") != len(exclusions)
        or outputs["selected_cap_allocation_smoke.jsonl"].get("rows") != len(smoke)
        or not smoke
        or len(smoke) > 32
        or any(
            row.get("allocation_completed") is not True
            or row.get("allocation_repeats") != 3
            or row.get("allocated_payload_bytes")
            != row.get("packed_structural_bytes")
            for row in smoke
        )
        or summary.get("deterministic_allocation_smoke", {}).get("status")
        != "passed"
        or summary["deterministic_allocation_smoke"].get("samples") != len(smoke)
    ):
        raise ValueError("MegaVul fixed cap closed-world/census mismatch")

    # Output checksums alone cannot prove that a 576-node membership list was
    # selected from the audited nodes. Verify the full closed-world partition.
    kept_index = 0
    excluded_index = 0
    previous_id = None
    for row in iter_jsonl(audit_dir / "sample_tensor_resources.jsonl"):
        sid = row["sample_id"]
        if previous_id is not None and sid <= previous_id:
            raise ValueError("MegaVul audit resource IDs are not unique/sorted")
        previous_id = sid
        if row["nodes"] <= FIXED_CAP:
            if kept_index >= len(kept_ids) or kept_ids[kept_index] != sid:
                raise ValueError(f"MegaVul fixed cap retained-ID drift: {sid}")
            kept_index += 1
        else:
            if excluded_index >= len(exclusions):
                raise ValueError(f"MegaVul fixed cap exclusion missing: {sid}")
            exclusion = exclusions[excluded_index]
            if any(
                exclusion.get(key) != row.get(key)
                for key in ("sample_id", "nodes", "label", "project")
            ):
                raise ValueError(f"MegaVul fixed cap exclusion drift: {sid}")
            excluded_index += 1
    if kept_index != len(kept_ids) or excluded_index != len(exclusions):
        raise ValueError("MegaVul fixed cap coverage mismatch")


def build(*, audit_dir: Path, output_dir: Path) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    audit, input_identity = cap_core.validate_audit(
        audit_dir, expected_artifact=REQUIRED_AUDIT
    )
    p999, kept, dropped, smoke, census = _fixed_cap_selection(audit_dir, audit)
    with cpu.staged_resource_artifact(
        output_dir, prefix=".megavul-common-resource-"
    ) as stage:
        outputs = cap_core.write_cap_payloads(
            output_dir=stage,
            cap=FIXED_CAP,
            kept=kept,
            dropped=dropped,
            smoke=smoke,
            include_projects=True,
        )
        summary = cap_core.frozen_policy_summary(
            artifact=ARTIFACT,
            inputs=input_identity,
            p999=p999,
            cap=FIXED_CAP,
            census=census,
            kept=kept,
            dropped=dropped,
            smoke=smoke,
            outputs=outputs,
            include_projects=True,
        )
        summary["cap_selection_policy"] = CAP_POLICY
        summary["audit_selected_common_node_cap"] = audit[
            "selected_common_node_cap"
        ]
        summary["training_authorized"] = False
        provenance = cap_core.frozen_policy_provenance(
            artifact=ARTIFACT,
            inputs=input_identity,
            producer_path=Path(__file__),
        )
        cap_core.write_frozen_policy_completion(
            stage, summary=summary, provenance=provenance
        )
        verify_existing(audit_dir=audit_dir, output_dir=stage)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    if args.check_existing:
        verify_existing(audit_dir=args.audit_dir, output_dir=args.output_dir)
    else:
        build(audit_dir=args.audit_dir, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
