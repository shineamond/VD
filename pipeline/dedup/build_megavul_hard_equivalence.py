"""MegaVul post-cap hard equivalence; historical labels remain diagnostic.

The closed universe comes from fixed-cap Policy v2, not the shared p99.9
resource-policy loader. Equivalence, mixed-label exclusions, and representatives
use the unchanged shared hard-equivalence algorithm.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import (
    atomic_write_bytes,
    iter_jsonl,
    pretty_json_bytes,
    sha256_file,
    write_jsonl,
)
from pipeline.dedup import (
    audit_megavul_cpu_tensor_resources as audit,
    cpu_tensor_resource_core as cpu,
    freeze_megavul_common_resource_policy as fixed_policy,
    hard_equivalence_core as hard,
)

ARTIFACT = {"name": "megavul_hard_equivalence", "version": 1}
RELATION_SCHEMA = {"name": "megavul_hard_equivalence", "version": 1}
PAIR_OUTPUT = "pair_endpoint_membership.jsonl"
PAIR_BEHAVIOR = {"name": "megavul_candidate_endpoint_membership", "version": 1}
_SAMPLE_ID = re.compile(r"megavul_([0-9]+)_(before|after|func)\Z")


def _canonical_inputs(root: Path) -> tuple[dict[str, Any], list[Path], dict[str, str]]:
    metadata, identity = audit.canonical_metadata(root)
    del metadata
    manifest_path = root / "adapter_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    pair_record = manifest.get("outputs", {}).get("pair_candidates", {})
    pair_path = root / "pair_candidates.jsonl"
    pair_sha = sha256_file(pair_path)
    complete = json.loads((root / "_COMPLETE.json").read_text(encoding="utf-8"))
    if (
        pair_record.get("path") != "pair_candidates.jsonl"
        or pair_record.get("sha256") != pair_sha
        or pair_record.get("size_bytes") != pair_path.stat().st_size
        or type(pair_record.get("rows")) is not int
        or pair_record["rows"] < 0
        or complete.get("outputs", {}).get("pair_candidates") != pair_sha
        or manifest.get("invariants", {}).get("pair_candidates_are_not_verified") is not True
        or manifest.get("invariants", {}).get("ranking_authorized") is not False
    ):
        raise ValueError("MegaVul pair-candidate source integrity mismatch")
    return (
        manifest,
        [root / "canonical/megavul.jsonl"],
        {
            "adapter_manifest": identity["canonical_manifest_sha256"],
            "canonical": identity["canonical_sha256"],
            "canonical_complete": identity["canonical_complete_sha256"],
            "pair_candidates": pair_sha,
        },
    )


def _closed_universe(
    *, audit_dir: Path, policy_dir: Path, effective_ids: set[str],
    effective_hashes: dict[str, str], canonical_hashes: dict[str, str],
) -> tuple[set[str], dict[str, Any]]:
    fixed_policy.verify_existing(audit_dir=audit_dir, output_dir=policy_dir)
    audit_summary = json.loads((audit_dir / "summary.json").read_text(encoding="utf-8"))
    inputs = audit_summary.get("inputs", {})
    if (
        inputs.get("effective") != effective_hashes
        or inputs.get("canonical", {}).get("canonical_sha256")
        != canonical_hashes["canonical"]
        or inputs.get("canonical", {}).get("canonical_manifest_sha256")
        != canonical_hashes["adapter_manifest"]
        or inputs.get("canonical", {}).get("canonical_complete_sha256")
        != canonical_hashes["canonical_complete"]
    ):
        raise ValueError("MegaVul audit/effective/canonical binding mismatch")

    summary = json.loads((policy_dir / "summary.json").read_text(encoding="utf-8"))
    kept = (policy_dir / "capped_sample_ids.ids").read_text(
        encoding="utf-8"
    ).splitlines()
    excluded = [
        row["sample_id"]
        for row in iter_jsonl(policy_dir / "cap_exclusions.jsonl")
    ]
    if (
        len(kept) != len(set(kept))
        or len(excluded) != len(set(excluded))
        or set(kept) & set(excluded)
        or set(kept) | set(excluded) != effective_ids
        or summary.get("selected_common_node_cap") != fixed_policy.FIXED_CAP
        or summary.get("cap_selection_policy") != fixed_policy.CAP_POLICY
    ):
        raise ValueError("MegaVul fixed-cap J4 partition mismatch")
    return set(kept), {
        "artifact": summary["artifact"],
        "schema_version": summary["schema_version"],
        "selected_common_node_cap": summary["selected_common_node_cap"],
        "cap_selection_policy": summary["cap_selection_policy"],
        "input_core": summary["input_core"],
        "outputs": {
            name: summary["outputs"][name]["sha256"]
            for name in fixed_policy.OUTPUT_FILES
        },
    }


def _candidate_rows(root: Path, manifest: dict[str, Any]) -> list[dict[str, Any]]:
    candidates = list(iter_jsonl(root / "pair_candidates.jsonl"))
    if len(candidates) != manifest["outputs"]["pair_candidates"]["rows"]:
        raise ValueError("MegaVul candidate pair count mismatch")
    seen_ids: set[str] = set()
    seen_endpoints: set[str] = set()
    for row in candidates:
        ordinal = row.get("source_record_ordinal")
        if type(ordinal) is not int or ordinal < 0:
            raise ValueError("invalid MegaVul pair ordinal")
        before = f"megavul_{ordinal}_before"
        after = f"megavul_{ordinal}_after"
        pair_id = f"megavul_pair_{ordinal}"
        if (
            row.get("pair_id") != pair_id
            or row.get("dataset") != "megavul"
            or row.get("vulnerable_id") != before
            or row.get("patched_id") != after
            or row.get("verification_status") != "candidate_only"
            or row.get("ranking_authorized") is not False
            or not isinstance(row.get("fixing_event_commit_id"), str)
            or not isinstance(row.get("parent_commit_hash"), str)
            or not isinstance(row.get("fixing_diff_sha256"), str)
            or len(row["fixing_diff_sha256"]) != 64
            or pair_id in seen_ids
            or before in seen_endpoints
            or after in seen_endpoints
        ):
            raise ValueError(f"invalid/duplicate MegaVul candidate pair: {pair_id}")
        seen_ids.add(pair_id)
        seen_endpoints.update((before, after))
    candidates.sort(key=lambda row: row["source_record_ordinal"])
    return candidates


def _pair_membership(
    *, canonical_root: Path, manifest: dict[str, Any], effective_dir: Path,
    kept_ids: set[str], component_ids: dict[str, str],
) -> list[dict[str, Any]]:
    candidates = _candidate_rows(canonical_root, manifest)
    endpoints = {
        row[key]
        for row in candidates
        for key in ("vulnerable_id", "patched_id")
    }
    effective_status: dict[str, tuple[str, str]] = {}
    for row in iter_jsonl(effective_dir / "sample_results.jsonl"):
        sid = row.get("sample_id")
        if sid not in endpoints:
            continue
        if sid in effective_status:
            raise ValueError(f"duplicate candidate endpoint in J4: {sid}")
        effective_status[sid] = (row.get("terminal_status"), row.get("quality_status"))

    result: list[dict[str, Any]] = []
    for candidate in candidates:
        endpoints_output = {}
        for side, field in (("before", "vulnerable_id"), ("after", "patched_id")):
            sid = candidate[field]
            terminal, quality = effective_status.get(sid, (None, None))
            if sid in kept_ids:
                status = "kept_qualified"
                if terminal != "graph_ready" or quality != "qualified":
                    raise ValueError(f"capped nonqualified pair endpoint: {sid}")
            elif terminal == "graph_ready" and quality == "qualified":
                status = "cap_excluded"
            elif sid in effective_status:
                status = "not_graph_qualified"
            else:
                status = "no_effective_record"
            endpoints_output[side] = {
                "sample_id": sid,
                "status": status,
                "terminal_status": terminal,
                "quality_status": quality,
                "hard_equivalence_component_id": component_ids.get(sid),
            }
        result.append({
            **candidate,
            "endpoints": endpoints_output,
            "both_endpoints_kept": all(
                endpoint["status"] == "kept_qualified"
                for endpoint in endpoints_output.values()
            ),
        })
    return result


def _inputs(
    *, effective_summary: dict[str, Any], effective_hashes: dict[str, str],
    resource_identity: dict[str, Any], canonical_manifest: dict[str, Any],
    canonical_hashes: dict[str, str],
) -> dict[str, Any]:
    return {
        "effective_graph_artifact": effective_summary["artifact"],
        "effective_quality_policy": effective_summary["quality_policy"],
        "effective_hashes": {
            key: value for key, value in effective_hashes.items()
            if key != "complete_sha256"
        },
        "resource_policy": resource_identity,
        "canonical_adapter": canonical_manifest.get("adapter"),
        "canonical_adapter_manifest_sha256": canonical_hashes["adapter_manifest"],
        "canonical_sha256": canonical_hashes["canonical"],
        "canonical_complete_sha256": canonical_hashes["canonical_complete"],
        "canonical_pair_candidates_sha256": canonical_hashes["pair_candidates"],
    }


def _source_inputs(
    *, effective_dir: Path, audit_dir: Path, policy_dir: Path, canonical_root: Path,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], dict[str, str],
           dict[str, Any], list[Path], dict[str, str], set[str], dict[str, Any]]:
    effective_summary, qualified, effective_hashes = hard._validate_effective_artifact(
        effective_dir
    )
    manifest, canonical_paths, canonical_hashes = _canonical_inputs(canonical_root)
    kept, resource_identity = _closed_universe(
        audit_dir=audit_dir,
        policy_dir=policy_dir,
        effective_ids=set(qualified),
        effective_hashes=effective_hashes,
        canonical_hashes=canonical_hashes,
    )
    return (
        effective_summary, qualified, effective_hashes,
        manifest, canonical_paths, canonical_hashes, kept, resource_identity,
    )


def build(
    *, effective_dir: Path, audit_dir: Path, resource_policy_dir: Path,
    canonical_root: Path, output_dir: Path, workers: int,
) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    if workers < 1 or workers > 4:
        raise ValueError("MegaVul hard-equivalence workers must be 1..4")
    (
        effective_summary, qualified, effective_hashes, manifest,
        canonical_paths, canonical_hashes, kept, resource_identity,
    ) = _source_inputs(
        effective_dir=effective_dir, audit_dir=audit_dir,
        policy_dir=resource_policy_dir, canonical_root=canonical_root,
    )
    samples = {sid: qualified[sid] for sid in sorted(kept)}
    del qualified
    meta = {sid: (row["label"], row["orig_split"]) for sid, row in samples.items()}
    canonical_rows = hard.scan_canonical_qualified(
        canonical_paths, meta, workers, canonical_labels=True
    )
    hard.merge_canonical_samples(samples, canonical_rows)
    for sid, row in samples.items():
        match = _SAMPLE_ID.fullmatch(sid)
        if (
            match is None
            or row["label"] != (1 if match.group(2) == "before" else 0)
            or row["orig_split"] is not None
            or not isinstance(row.get("project"), str)
            or not row["project"]
        ):
            raise ValueError(f"MegaVul historical metadata mismatch: {sid}")

    relations = hard.build_hard_relations(
        samples,
        component_namespace="megavul_hard_equivalence_v1",
        cross_split_reason="cross_split_hard_equivalence",
    )
    prepared = hard.HardPrepared(
        effective_summary, samples, effective_hashes,
        resource_identity, manifest, canonical_hashes, relations,
    )
    inputs = _inputs(
        effective_summary=effective_summary, effective_hashes=effective_hashes,
        resource_identity=resource_identity, canonical_manifest=manifest,
        canonical_hashes=canonical_hashes,
    )
    component_ids = {
        row["sample_id"]: row["hard_equivalence_component_id"]
        for row in relations.sample_rows
    }
    pair_rows = _pair_membership(
        canonical_root=canonical_root, manifest=manifest,
        effective_dir=effective_dir, kept_ids=kept,
        component_ids=component_ids,
    )
    with cpu.staged_resource_artifact(
        output_dir, prefix=".megavul-hard-equivalence-"
    ) as stage:
        outputs = hard.write_hard_payloads(stage, relations, samples)
        pair_count, pair_sha = write_jsonl(stage / PAIR_OUTPUT, pair_rows)
        summary = hard.hard_relation_summary(
            artifact=ARTIFACT, relation_schema=RELATION_SCHEMA,
            prepared=prepared, inputs=inputs, outputs=outputs,
            emitted_reason="emitted-source equivalence is outside the exact-Git lane",
        )
        summary["pair_candidate_audit"] = {
            "behavior": PAIR_BEHAVIOR,
            "verification_status": "candidate_only",
            "ranking_authorized": False,
            "training_authorized": False,
            "candidate_pairs": pair_count,
            "pairs_with_both_endpoints_kept": sum(
                row["both_endpoints_kept"] for row in pair_rows
            ),
            "output": {"file": PAIR_OUTPUT, "rows": pair_count, "sha256": pair_sha},
        }
        provenance = hard.hard_relation_provenance(
            artifact=ARTIFACT, inputs=inputs, producer_path=Path(__file__)
        )
        sp = stage / "summary.json"
        pp = stage / "provenance.json"
        atomic_write_bytes(sp, pretty_json_bytes(summary))
        atomic_write_bytes(pp, pretty_json_bytes(provenance))
        atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes({
            "artifact": ARTIFACT,
            "qualified_samples": len(samples),
            "summary_sha256": sha256_file(sp),
            "provenance_sha256": sha256_file(pp),
            "outputs": {
                name: record["sha256"] for name, record in sorted(outputs.items())
            },
            "pair_endpoint_membership_sha256": pair_sha,
        }))
        _verify_payload(stage, inputs=inputs, manifest=manifest,
                        effective_dir=effective_dir, canonical_root=canonical_root,
                        kept_ids=kept)


def _verify_payload(
    output_dir: Path, *, inputs: dict[str, Any], manifest: dict[str, Any],
    effective_dir: Path, canonical_root: Path, kept_ids: set[str],
) -> None:
    summary = hard.verify_hard_artifact(
        output_dir, artifact=ARTIFACT, relation_schema=RELATION_SCHEMA,
        expected_inputs=inputs,
    )
    pair = summary.get("pair_candidate_audit", {})
    complete = json.loads((output_dir / "_COMPLETE.json").read_text(encoding="utf-8"))
    sample_rows = list(iter_jsonl(output_dir / "sample_keys.jsonl"))
    component_ids = {
        row["sample_id"]: row["hard_equivalence_component_id"]
        for row in sample_rows
    }
    if len(component_ids) != len(sample_rows) or set(component_ids) != kept_ids:
        raise ValueError("MegaVul hard-equivalence closed sample coverage mismatch")
    expected_rows = _pair_membership(
        canonical_root=canonical_root, manifest=manifest,
        effective_dir=effective_dir, kept_ids=kept_ids,
        component_ids=component_ids,
    )
    actual_rows = list(iter_jsonl(output_dir / PAIR_OUTPUT))
    actual_sha = sha256_file(output_dir / PAIR_OUTPUT)
    if (
        actual_rows != expected_rows
        or pair.get("behavior") != PAIR_BEHAVIOR
        or pair.get("verification_status") != "candidate_only"
        or pair.get("ranking_authorized") is not False
        or pair.get("training_authorized") is not False
        or pair.get("candidate_pairs") != len(expected_rows)
        or pair.get("pairs_with_both_endpoints_kept") != sum(
            row["both_endpoints_kept"] for row in expected_rows
        )
        or pair.get("output") != {
            "file": PAIR_OUTPUT, "rows": len(expected_rows), "sha256": actual_sha
        }
        or complete.get("pair_endpoint_membership_sha256") != actual_sha
    ):
        raise ValueError("MegaVul candidate endpoint audit mismatch")


def verify_existing(
    *, effective_dir: Path, audit_dir: Path, resource_policy_dir: Path,
    canonical_root: Path, output_dir: Path,
) -> None:
    (
        effective_summary, qualified, effective_hashes, manifest,
        _, canonical_hashes, kept, resource_identity,
    ) = _source_inputs(
        effective_dir=effective_dir, audit_dir=audit_dir,
        policy_dir=resource_policy_dir, canonical_root=canonical_root,
    )
    inputs = _inputs(
        effective_summary=effective_summary, effective_hashes=effective_hashes,
        resource_identity=resource_identity, canonical_manifest=manifest,
        canonical_hashes=canonical_hashes,
    )
    _verify_payload(
        output_dir, inputs=inputs, manifest=manifest,
        effective_dir=effective_dir, canonical_root=canonical_root,
        kept_ids=kept,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path, required=True)
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--resource-policy-dir", type=Path, required=True)
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    common = dict(
        effective_dir=args.effective_dir, audit_dir=args.audit_dir,
        resource_policy_dir=args.resource_policy_dir,
        canonical_root=args.canonical_root, output_dir=args.output_dir,
    )
    if args.check_existing:
        verify_existing(**common)
    else:
        build(**common, workers=args.workers)


if __name__ == "__main__":
    main()
