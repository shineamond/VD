"""Shared integrity, cap validation, and payloads for dataset resource freezes.

Dataset-specific contracts and provenance envelopes remain in each producer.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path
from typing import Any

from pipeline.artifact_io import (
    atomic_write_bytes,
    iter_jsonl,
    pretty_json_bytes,
    sha256_file,
    write_jsonl,
)
from pipeline.dedup import cpu_tensor_resource_core as cpu

AUDIT_OUTPUTS = (
    "sample_tensor_resources.jsonl",
    "candidate_cap_tensor_census.jsonl",
    "selected_cap_allocation_smoke.jsonl",
)
OUTPUT_FILES = (
    "capped_sample_ids.ids",
    "cap_exclusions.jsonl",
    "selected_cap_allocation_smoke.jsonl",
)


def validate_audit(
    audit_dir: Path,
    *,
    expected_artifact: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Check all completion/provenance hashes, return semantic-only input ID."""
    summary_path = audit_dir / "summary.json"
    provenance_path = audit_dir / "provenance.json"
    complete_path = audit_dir / "_COMPLETE.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    complete = json.loads(complete_path.read_text(encoding="utf-8"))
    if (
        summary.get("artifact") != expected_artifact
        or provenance.get("artifact") != expected_artifact
        or complete.get("artifact") != expected_artifact
        or summary.get("cap_selection_policy") != cpu.CAP_SELECTION_POLICY
        or summary.get("tensor_pack_policy") != cpu.TENSOR_PACK_POLICY
        or summary.get("allocation_smoke", {}).get("status") != "passed"
        or complete.get("summary_sha256") != sha256_file(summary_path)
        or complete.get("provenance_sha256") != sha256_file(provenance_path)
        or complete.get("selected_common_node_cap")
        != summary.get("selected_common_node_cap")
        or complete.get("qualified_samples")
        != summary.get("scope", {}).get("qualified_samples")
        or not isinstance(summary.get("inputs"), dict)
    ):
        raise ValueError("CPU resource audit contract/completion mismatch")

    sources = provenance.get("producer_sources")
    if (
        summary.get("schema_version") != 2
        or summary.get("behavior")
        != {"name": "cpu_tensor_resource_audit", "version": 1}
        or provenance.get("schema_version") != 1
        or not isinstance(sources, dict)
        or not sources
        or any(
            not isinstance(sha, str)
            or len(sha) != 64
            or any(ch not in "0123456789abcdef" for ch in sha)
            for sha in sources.values()
        )
    ):
        raise ValueError("CPU resource audit schema/provenance mismatch")

    hashes: dict[str, str] = {}
    for filename in AUDIT_OUTPUTS:
        digest = sha256_file(audit_dir / filename)
        if (
            summary.get("outputs", {}).get(filename, {}).get("sha256") != digest
            or complete.get("outputs", {}).get(filename) != digest
        ):
            raise ValueError(f"CPU resource audit checksum mismatch: {filename}")
        hashes[filename] = digest

    return summary, {
        "audit_artifact": summary["artifact"],
        "audit_schema_version": summary["schema_version"],
        "audit_inputs": summary["inputs"],
        "cap_selection_policy": summary["cap_selection_policy"],
        "tensor_pack_policy": summary["tensor_pack_policy"],
        "model_code_policy": summary["model_code_policy"],
        "behavior": summary.get("behavior"),
        "outputs": hashes,
    }


def select_capped_samples(
    *,
    audit_dir: Path,
    summary: dict[str, Any],
    include_projects: bool,
) -> tuple[int, int, dict[str, Any], list[dict[str, Any]],
           list[dict[str, Any]], list[dict[str, Any]]]:
    """Verify cap and smoke census without changing dataset-specific exclusions."""
    rows = list(iter_jsonl(audit_dir / "sample_tensor_resources.jsonl"))
    rows.sort(key=lambda row: row["sample_id"])
    if (
        not rows
        or len(rows) != summary.get("scope", {}).get("qualified_samples")
        or len({row["sample_id"] for row in rows}) != len(rows)
    ):
        raise ValueError("CPU audit sample coverage mismatch")
    nodes = [row["nodes"] for row in rows]
    p999 = cpu._nearest_rank(nodes, cpu.CAP_SELECTION_POLICY["quantile"])
    multiple = cpu.CAP_SELECTION_POLICY["round_up_multiple_nodes"]
    cap = multiple * math.ceil(p999 / multiple)
    if (
        p999 != summary.get("node_distribution", {}).get("nearest_rank_p99_9")
        or cap != summary.get("selected_common_node_cap")
    ):
        raise ValueError("common cap selection drift")

    kept = [row for row in rows if row["nodes"] <= cap]
    dropped = [row for row in rows if row["nodes"] > cap]
    census = summary.get("selected_cap_census", {})
    dropped_labels = dict(sorted(Counter(
        str(row["label"]) for row in dropped
    ).items()))
    if (
        census.get("node_cap") != cap
        or census.get("kept_samples") != len(kept)
        or census.get("dropped_samples") != len(dropped)
        or census.get("dropped_labels") != dropped_labels
    ):
        raise ValueError("CPU audit selected-cap census drift")
    if include_projects and census.get("dropped_projects") != dict(sorted(
        Counter(row["project"] for row in dropped).items()
    )):
        raise ValueError("CPU audit dropped-project census drift")

    smoke = list(iter_jsonl(audit_dir / "selected_cap_allocation_smoke.jsonl"))
    expected = sorted(
        kept,
        key=lambda row: (-row["packed_structural_bytes"], row["sample_id"]),
    )[:32]
    if (
        len(smoke) != len(expected)
        or len(smoke) != summary.get("allocation_smoke", {}).get("samples_smoked")
        or [row["sample_id"] for row in smoke]
        != [row["sample_id"] for row in expected]
        or any(
            row.get("allocation_completed") is not True
            or row.get("allocation_repeats") != 3
            or row.get("allocated_payload_bytes") != item["packed_structural_bytes"]
            for row, item in zip(smoke, expected, strict=True)
        )
        or max(row["allocated_payload_bytes"] for row in smoke)
        != summary["allocation_smoke"]["max_allocated_payload_bytes"]
    ):
        raise ValueError("CPU structural allocation smoke mismatch")
    return p999, cap, census, kept, dropped, smoke


def write_cap_payloads(
    *,
    output_dir: Path,
    cap: int,
    kept: list[dict[str, Any]],
    dropped: list[dict[str, Any]],
    smoke: list[dict[str, Any]],
    include_projects: bool,
) -> dict[str, dict[str, Any]]:
    """Write common data payloads; preserve both datasets' exclusion schemas."""
    output_dir.mkdir(parents=True, exist_ok=True)
    payload = "".join(row["sample_id"] + "\n" for row in kept).encode("utf-8")
    atomic_write_bytes(output_dir / "capped_sample_ids.ids", payload)
    outputs = {
        "capped_sample_ids.ids": {
            "rows": len(kept),
            "sha256": sha256_file(output_dir / "capped_sample_ids.ids"),
        },
    }
    exclusions = []
    for row in dropped:
        if include_projects:
            exclusion = {
                "sample_id": row["sample_id"],
                "label": row["label"],
                "project": row["project"],
                "orig_split": None,
                "nodes": row["nodes"],
                "common_node_cap": cap,
                "reason_code": "common_node_cap_exceeded",
            }
        else:
            exclusion = {
                "sample_id": row["sample_id"],
                "nodes": row["nodes"],
                "label": row["label"],
                "orig_split": row["orig_split"],
                "reason_code": "common_node_cap_exceeded",
                "common_node_cap": cap,
            }
        exclusions.append(exclusion)
    for filename, records in (
        ("cap_exclusions.jsonl", exclusions),
        ("selected_cap_allocation_smoke.jsonl", smoke),
    ):
        count, digest = write_jsonl(output_dir / filename, records)
        outputs[filename] = {"rows": count, "sha256": digest}
    return outputs


def load_closed_resource_universe(
    resource_dir: Path,
    *,
    expected_artifact: dict[str, Any],
    effective_ids: set[str],
) -> tuple[set[str], dict[str, Any]]:
    """Validate frozen cap integrity and its exact partition of J4 IDs."""
    sp = resource_dir / "summary.json"
    pp = resource_dir / "provenance.json"
    cp = resource_dir / "_COMPLETE.json"
    summary = json.loads(sp.read_text(encoding="utf-8"))
    provenance = json.loads(pp.read_text(encoding="utf-8"))
    complete = json.loads(cp.read_text(encoding="utf-8"))
    outputs = summary.get("outputs")
    if (
        summary.get("artifact") != expected_artifact
        or summary.get("schema_version") != 2
        or provenance.get("artifact") != expected_artifact
        or provenance.get("schema_version") != 1
        or not isinstance(summary.get("input_core"), dict)
        or provenance.get("inputs") != summary["input_core"]
        or not isinstance(provenance.get("producer_sources"), dict)
        or set(provenance["producer_sources"]) != {
            "producer_sha256", "cap_core_sha256", "cpu_core_sha256"
        }
        or any(
            not isinstance(sha, str)
            or len(sha) != 64
            or any(char not in "0123456789abcdef" for char in sha)
            for sha in provenance["producer_sources"].values()
        )
        or complete.get("artifact") != expected_artifact
        or complete.get("summary_sha256") != sha256_file(sp)
        or complete.get("provenance_sha256") != sha256_file(pp)
        or complete.get("selected_common_node_cap")
        != summary.get("selected_common_node_cap")
        or complete.get("capped_samples") != summary.get("capped_samples")
        or summary.get("cap_selection_policy") != cpu.CAP_SELECTION_POLICY
        or not isinstance(summary.get("selected_common_node_cap"), int)
        or summary["selected_common_node_cap"] < 1
        or not isinstance(outputs, dict)
        or set(outputs) != set(OUTPUT_FILES)
    ):
        raise ValueError("closed resource policy contract/completion mismatch")

    for filename in OUTPUT_FILES:
        digest = sha256_file(resource_dir / filename)
        if (
            outputs[filename].get("sha256") != digest
            or complete.get("outputs", {}).get(filename) != digest
        ):
            raise ValueError(f"closed resource output checksum mismatch: {filename}")

    ids_path = resource_dir / "capped_sample_ids.ids"
    kept_rows = ids_path.read_text(encoding="utf-8").splitlines()
    if (
        kept_rows != sorted(kept_rows)
        or len(kept_rows) != len(set(kept_rows))
        or not all(kept_rows)
        or len(kept_rows) != summary.get("capped_samples")
        or len(kept_rows) != outputs["capped_sample_ids.ids"].get("rows")
    ):
        raise ValueError("closed resource kept-ID census mismatch")
    kept = set(kept_rows)

    excluded_rows = list(iter_jsonl(resource_dir / "cap_exclusions.jsonl"))
    excluded = [row["sample_id"] for row in excluded_rows]
    if (
        len(excluded) != len(set(excluded))
        or len(excluded) != summary.get("cap_excluded_samples")
        or len(excluded) != outputs["cap_exclusions.jsonl"].get("rows")
        or any(
            row.get("common_node_cap") != summary.get("selected_common_node_cap")
            or row.get("reason_code") != "common_node_cap_exceeded"
            for row in excluded_rows
        )
        or kept & set(excluded)
        or kept | set(excluded) != effective_ids
    ):
        raise ValueError("closed resource excluded-ID census mismatch")
    if (
        summary.get("selected_cap_census", {}).get("kept_samples") != len(kept)
        or summary.get("selected_cap_census", {}).get("dropped_samples")
        != len(excluded)
    ):
        raise ValueError("closed resource selected-cap census mismatch")

    return kept, {
        "artifact": summary["artifact"],
        "schema_version": summary["schema_version"],
        "selected_common_node_cap": summary["selected_common_node_cap"],
        "cap_selection_policy": summary["cap_selection_policy"],
        "input_core": summary["input_core"],
        "outputs": {
            name: outputs[name]["sha256"] for name in OUTPUT_FILES
        },
    }


def frozen_policy_summary(
    *,
    artifact: dict[str, Any],
    inputs: dict[str, Any],
    p999: int,
    cap: int,
    census: dict[str, Any],
    kept: list[dict[str, Any]],
    dropped: list[dict[str, Any]],
    smoke: list[dict[str, Any]],
    outputs: dict[str, dict[str, Any]],
    include_projects: bool,
) -> dict[str, Any]:
    """Create the dataset's historical semantic envelope and common census."""
    smoke_summary = {
        "samples": len(smoke),
        "allocation_repeats_per_sample": 3,
        "max_allocated_payload_bytes": max(
            row["allocated_payload_bytes"] for row in smoke
        ),
        "status": "passed",
    }
    if not include_projects:
        smoke_summary["runtime_timing_or_rss_in_semantic_identity"] = False
    return {
        "schema_version": 2,
        "artifact": artifact,
        "cap_selection_policy": cpu.CAP_SELECTION_POLICY,
        "selected_common_node_cap": cap,
        "nearest_rank_p99_9_nodes": p999,
        "capped_samples": len(kept),
        "cap_excluded_samples": len(dropped),
        "selected_cap_census": census,
        "deterministic_allocation_smoke": smoke_summary,
        "gpu_boundary_contract": {
            "gpu_may_change_common_cap_or_ids": False,
            "gpu_may_freeze_batch_size_vram_and_oom_policy": True,
        },
        "input_core": inputs,
        "outputs": outputs,
    }


def frozen_policy_provenance(
    *,
    artifact: dict[str, Any],
    inputs: dict[str, Any],
    producer_path: Path,
) -> dict[str, Any]:
    """The one current provenance contract for both resource freezes."""
    return {
        "schema_version": 1,
        "artifact": artifact,
        "inputs": inputs,
        "producer_sources": {
            "producer_sha256": sha256_file(producer_path),
            "cap_core_sha256": sha256_file(Path(__file__)),
            "cpu_core_sha256": sha256_file(Path(cpu.__file__)),
        },
    }


def write_frozen_policy_completion(
    output_dir: Path,
    *,
    summary: dict[str, Any],
    provenance: dict[str, Any],
) -> None:
    """Bind data, semantic summary and code provenance in the completion marker."""
    sp = output_dir / "summary.json"
    pp = output_dir / "provenance.json"
    atomic_write_bytes(sp, pretty_json_bytes(summary))
    atomic_write_bytes(pp, pretty_json_bytes(provenance))
    atomic_write_bytes(
        output_dir / "_COMPLETE.json",
        pretty_json_bytes({
            "artifact": summary["artifact"],
            "selected_common_node_cap": summary["selected_common_node_cap"],
            "capped_samples": summary["capped_samples"],
            "summary_sha256": sha256_file(sp),
            "provenance_sha256": sha256_file(pp),
            "outputs": {
                name: record["sha256"]
                for name, record in sorted(summary["outputs"].items())
            },
        }),
    )


def verify_frozen_policy(
    *,
    audit_dir: Path,
    output_dir: Path,
    expected_audit: dict[str, Any],
    artifact: dict[str, Any],
    error_label: str,
) -> dict[str, Any]:
    audit, semantic_inputs = validate_audit(
        audit_dir, expected_artifact=expected_audit
    )
    sp = output_dir / "summary.json"
    pp = output_dir / "provenance.json"
    cp = output_dir / "_COMPLETE.json"
    summary = json.loads(sp.read_text(encoding="utf-8"))
    provenance = json.loads(pp.read_text(encoding="utf-8"))
    complete = json.loads(cp.read_text(encoding="utf-8"))
    sources = provenance.get("producer_sources")
    source_keys = {"producer_sha256", "cap_core_sha256", "cpu_core_sha256"}
    valid_sources = (
        isinstance(sources, dict)
        and set(sources) == source_keys
        and all(
            isinstance(value, str)
            and len(value) == 64
            and all(ch in "0123456789abcdef" for ch in value)
            for value in sources.values()
        )
    )
    if (
        summary.get("schema_version") != 2
        or summary.get("artifact") != artifact
        or summary.get("cap_selection_policy") != cpu.CAP_SELECTION_POLICY
        or summary.get("input_core") != semantic_inputs
        or provenance.get("schema_version") != 1
        or provenance.get("artifact") != artifact
        or provenance.get("inputs") != semantic_inputs
        or not valid_sources
        or complete.get("artifact") != artifact
        or complete.get("summary_sha256") != sha256_file(sp)
        or complete.get("provenance_sha256") != sha256_file(pp)
        or complete.get("selected_common_node_cap")
        != summary.get("selected_common_node_cap")
        or summary.get("selected_common_node_cap")
        != audit.get("selected_common_node_cap")
        or complete.get("capped_samples") != summary.get("capped_samples")
        or summary.get("capped_samples")
        != audit.get("selected_cap_census", {}).get("kept_samples")
    ):
        raise ValueError(f"{error_label} contract/input mismatch")
    outputs = summary.get("outputs")
    if not isinstance(outputs, dict) or set(outputs) != set(OUTPUT_FILES):
        raise ValueError(f"{error_label} output set mismatch")
    for filename in OUTPUT_FILES:
        digest = sha256_file(output_dir / filename)
        if (
            outputs[filename].get("sha256") != digest
            or complete.get("outputs", {}).get(filename) != digest
        ):
            raise ValueError(f"{error_label} checksum mismatch: {filename}")
    return summary


def build_frozen_policy(
    *,
    audit_dir: Path,
    output_dir: Path,
    expected_audit: dict[str, Any],
    artifact: dict[str, Any],
    include_projects: bool,
    producer_path: Path,
    temp_prefix: str,
    error_label: str,
) -> None:
    """Build one immutable freeze using dataset-aware payloads and a common schema."""
    if output_dir.exists():
        raise FileExistsError(output_dir)
    audit, semantic_inputs = validate_audit(
        audit_dir, expected_artifact=expected_audit
    )
    p999, cap, census, kept, dropped, smoke = select_capped_samples(
        audit_dir=audit_dir,
        summary=audit,
        include_projects=include_projects,
    )
    with cpu.staged_resource_artifact(
        output_dir, prefix=temp_prefix
    ) as stage:
        outputs = write_cap_payloads(
            output_dir=stage,
            cap=cap,
            kept=kept,
            dropped=dropped,
            smoke=smoke,
            include_projects=include_projects,
        )
        summary = frozen_policy_summary(
            artifact=artifact,
            inputs=semantic_inputs,
            p999=p999,
            cap=cap,
            census=census,
            kept=kept,
            dropped=dropped,
            smoke=smoke,
            outputs=outputs,
            include_projects=include_projects,
        )
        provenance = frozen_policy_provenance(
            artifact=artifact,
            inputs=semantic_inputs,
            producer_path=producer_path,
        )
        write_frozen_policy_completion(
            stage, summary=summary, provenance=provenance
        )
        verify_frozen_policy(
            audit_dir=audit_dir,
            output_dir=stage,
            expected_audit=expected_audit,
            artifact=artifact,
            error_label=error_label,
        )
