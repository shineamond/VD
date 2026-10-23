"""MegaVul pre-near-clone function families (G1).

Candidate before/after pairs are soft leakage-protection links only. They do
not confer endpoint Git authority, verified-pair status, or training authority.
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
from pipeline.dedup import (
    audit_megavul_cpu_tensor_resources as canonical_audit,
    build_megavul_hard_equivalence as mega_hard,
    family_components_core as family,
)

ARTIFACT = {"name": "megavul_function_family_relations", "version": 1}
RELATION_SCHEMA = {"name": "megavul_function_family_relations", "version": 1}
EFFECTIVE = {"name": "git_authoritative_statement_graphs_effective", "version": 10}
PAIR_RELATION = "candidate_before_after_pair"
PAIR_SEMANTICS = {
    "relation": PAIR_RELATION,
    "verification_status": "candidate_only",
    "family_link_only": True,
    "endpoint_git_authority_granted": False,
    "ranking_authorized": False,
    "training_authorized": False,
}
# The shared G1 seven-file schema retains legacy official_pair_* filenames.
# MegaVul rows and summary explicitly identify these as candidate-only links.


def _prepare(
    *, effective_dir: Path, audit_dir: Path, resource_policy_dir: Path,
    hard_equivalence_dir: Path, canonical_root: Path,
) -> tuple[family.FamilyPrepared, dict[str, Any]]:
    (
        effective_summary, qualified, hard_effective_hashes,
        manifest, _, canonical_hashes, kept, resource_identity,
    ) = mega_hard._source_inputs(
        effective_dir=effective_dir,
        audit_dir=audit_dir,
        policy_dir=resource_policy_dir,
        canonical_root=canonical_root,
    )
    hard_inputs = mega_hard._inputs(
        effective_summary=effective_summary,
        effective_hashes=hard_effective_hashes,
        resource_identity=resource_identity,
        canonical_manifest=manifest,
        canonical_hashes=canonical_hashes,
    )
    # This validates the exact cap partition, all shared hard outputs, and
    # the full candidate endpoint audit; no upstream producer is rerun.
    mega_hard._verify_payload(
        hard_equivalence_dir,
        inputs=hard_inputs,
        manifest=manifest,
        effective_dir=effective_dir,
        canonical_root=canonical_root,
        kept_ids=kept,
    )

    samples, family_effective_hashes = family.load_family_effective(
        effective_dir, expected_artifact=EFFECTIVE, strict_line_bounds=False
    )
    if (
        set(samples) != set(qualified)
        or any(
            family_effective_hashes[key] != hard_effective_hashes[key]
            for key in family_effective_hashes
        )
        or effective_summary.get("quality_policy")
        != {"name": "statement_graph_quality", "version": 6}
    ):
        raise ValueError("MegaVul G1 J4 identity mismatch")
    j4_count = len(samples)
    samples = {sid: samples[sid] for sid in sorted(kept)}
    family.validate_provenance_spans(samples)

    component_path = hard_equivalence_dir / "hard_equivalence_components.jsonl"
    components = family.load_closed_hard_components(component_path, set(samples))
    hard_summary = json.loads(
        (hard_equivalence_dir / "summary.json").read_text(encoding="utf-8")
    )
    lineage_groups = family.lineage_groups_for_samples(samples)
    prepared = family.FamilyPrepared(
        samples=samples,
        effective_hashes=family_effective_hashes,
        resource_identity=resource_identity,
        hard_identity={
            "artifact": hard_summary["artifact"],
            "relation_schema": hard_summary["relation_schema"],
            "effective_hashes": hard_inputs["effective_hashes"],
            "resource_policy": resource_identity,
            "components_sha256": sha256_file(component_path),
            "pair_endpoint_membership_sha256": sha256_file(
                hard_equivalence_dir / mega_hard.PAIR_OUTPUT
            ),
        },
        hard_components=components,
        j4_qualified_count=j4_count,
        lineage_groups=lineage_groups,
        provenance_groups=family.build_lineage_provenance_groups(
            samples, lineage_groups
        ),
        provenance_edges=family.lineage_star_edges(lineage_groups),
    )
    inputs = {
        "effective": {
            key: digest for key, digest in family_effective_hashes.items()
            if key != "complete_sha256"
        },
        "resource_policy": resource_identity,
        "hard_equivalence": prepared.hard_identity,
        "canonical": {
            "adapter_manifest_sha256": canonical_hashes["adapter_manifest"],
            "canonical_sha256": canonical_hashes["canonical"],
            "canonical_complete_sha256": canonical_hashes["canonical_complete"],
            "pair_candidates_sha256": canonical_hashes["pair_candidates"],
        },
        "candidate_pair_semantics": PAIR_SEMANTICS,
    }
    return prepared, inputs


def _candidate_relations(
    *, hard_equivalence_dir: Path, retained_ids: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    edges: list[dict[str, Any]] = []
    completeness_rows: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    seen: set[str] = set()
    for pair in iter_jsonl(
        hard_equivalence_dir / mega_hard.PAIR_OUTPUT
    ):
        pair_id = pair.get("pair_id")
        before_id = pair.get("vulnerable_id")
        after_id = pair.get("patched_id")
        endpoints = pair.get("endpoints")
        if (
            not isinstance(pair_id, str)
            or pair_id in seen
            or not isinstance(before_id, str)
            or not isinstance(after_id, str)
            or before_id == after_id
            or not isinstance(endpoints, dict)
            or pair.get("verification_status") != "candidate_only"
            or pair.get("ranking_authorized") is not False
            or endpoints.get("before", {}).get("sample_id") != before_id
            or endpoints.get("after", {}).get("sample_id") != after_id
        ):
            raise ValueError("MegaVul G1 invalid candidate pair provenance")
        seen.add(pair_id)
        before_kept = before_id in retained_ids
        after_kept = after_id in retained_ids
        status = (
            "both" if before_kept and after_kept
            else "vulnerable_only" if before_kept
            else "patched_only" if after_kept
            else "neither"
        )
        counts[status] += 1
        if pair.get("both_endpoints_kept") is not (status == "both"):
            raise ValueError("MegaVul G1 candidate closed-world drift")
        for side, kept in (("before", before_kept), ("after", after_kept)):
            if (endpoints[side].get("status") == "kept_qualified") is not kept:
                raise ValueError("MegaVul G1 candidate endpoint status drift")
        if status == "both":
            edges.append({
                "a": before_id,
                "b": after_id,
                "relation": PAIR_RELATION,
                "relation_schema_version": 1,
                "pair_id": pair_id,
                "source_record_ordinal": pair["source_record_ordinal"],
                "verification_status": "candidate_only",
            })
        completeness_rows.append({
            "pair_id": pair_id,
            "vulnerable_id": before_id,
            "patched_id": after_id,
            "closed_world_status": status,
            "eligible_relation_edge": status == "both",
            "ineligible_reason": (
                None if status == "both"
                else f"pair_endpoint_coverage_{status}"
            ),
            "verification_status": "candidate_only",
            "ranking_authorized": False,
            "training_authorized": False,
            "before_resource_status": endpoints["before"]["status"],
            "after_resource_status": endpoints["after"]["status"],
        })
    edges.sort(key=lambda row: row["pair_id"])
    completeness_rows.sort(key=lambda row: row["pair_id"])
    return edges, completeness_rows, {
        "input_pairs": len(seen),
        "closed_world_completeness": dict(sorted(counts.items())),
        "eligible_pair_edges": len(edges),
        "post_relation_role_audit_problems": 0,
        **PAIR_SEMANTICS,
    }


def _join_historical_labels(
    samples: dict[str, dict[str, Any]], canonical_root: Path
) -> None:
    metadata, _ = canonical_audit.canonical_metadata(canonical_root)
    for sid, sample in samples.items():
        if (
            sid not in metadata
            or sample["label"] is not None
            or sample["orig_split"] is not None
        ):
            raise ValueError(f"MegaVul G1 historical label/J4 scope drift: {sid}")
        label, _project = metadata[sid]
        sample["label"] = label


def _validate_pair_payloads(
    *, output_dir: Path, hard_equivalence_dir: Path,
    retained_ids: set[str], summary: dict[str, Any],
) -> None:
    expected_edges, expected_rows, expected_census = _candidate_relations(
        hard_equivalence_dir=hard_equivalence_dir, retained_ids=retained_ids
    )
    if (
        summary.get("candidate_pairs") != expected_census
        or "official_pairs" in summary
        or PAIR_RELATION not in summary.get("scope", {}).get(
            "active_relation_sources", []
        )
        or "official_vulnerable_patched_pair" in summary.get(
            "scope", {}
        ).get("active_relation_sources", [])
        or list(iter_jsonl(output_dir / "official_pair_edges.jsonl"))
        != expected_edges
        or list(iter_jsonl(output_dir / "official_pair_completeness.jsonl"))
        != expected_rows
    ):
        raise ValueError("MegaVul G1 candidate-only relation contract mismatch")


def build(
    *, effective_dir: Path, audit_dir: Path, resource_policy_dir: Path,
    hard_equivalence_dir: Path, canonical_root: Path, output_dir: Path,
) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    prepared, inputs = _prepare(
        effective_dir=effective_dir, audit_dir=audit_dir,
        resource_policy_dir=resource_policy_dir,
        hard_equivalence_dir=hard_equivalence_dir,
        canonical_root=canonical_root,
    )
    edges, completeness, pair_census = _candidate_relations(
        hard_equivalence_dir=hard_equivalence_dir,
        retained_ids=set(prepared.samples),
    )
    families = family.compute_family_relations(
        prepared,
        component_namespace="megavul_function_family_relations_g1_v1",
        split_none_first=True,
        official_pair_edges=edges,
        enrich_labels=lambda samples: _join_historical_labels(
            samples, canonical_root
        ),
        pair_relation_name=PAIR_RELATION,
    )
    family.publish_family_relations(
        prepared=prepared, families=families,
        artifact=ARTIFACT, relation_schema=RELATION_SCHEMA,
        inputs=inputs,
        official_pair_edges=edges,
        pair_completeness_rows=completeness,
        official_pairs=pair_census,
        output_dir=output_dir,
        producer_path=Path(__file__),
        temp_prefix=".megavul-function-families-",
        pair_relation_name=PAIR_RELATION,
        staged_validator=lambda stage, summary: _validate_pair_payloads(
            output_dir=stage, hard_equivalence_dir=hard_equivalence_dir,
            retained_ids=set(prepared.samples), summary=summary,
        ),
    )


def verify_existing(
    *, effective_dir: Path, audit_dir: Path, resource_policy_dir: Path,
    hard_equivalence_dir: Path, canonical_root: Path, output_dir: Path,
) -> None:
    prepared, inputs = _prepare(
        effective_dir=effective_dir, audit_dir=audit_dir,
        resource_policy_dir=resource_policy_dir,
        hard_equivalence_dir=hard_equivalence_dir,
        canonical_root=canonical_root,
    )
    summary = family.verify_g1_artifact(
        output_dir, artifact=ARTIFACT, relation_schema=RELATION_SCHEMA,
        expected_inputs=inputs,
    )
    _validate_pair_payloads(
        output_dir=output_dir, hard_equivalence_dir=hard_equivalence_dir,
        retained_ids=set(prepared.samples), summary=summary,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path, required=True)
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--resource-policy-dir", type=Path, required=True)
    parser.add_argument("--hard-equivalence-dir", type=Path, required=True)
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    params = {
        "effective_dir": args.effective_dir,
        "audit_dir": args.audit_dir,
        "resource_policy_dir": args.resource_policy_dir,
        "hard_equivalence_dir": args.hard_equivalence_dir,
        "canonical_root": args.canonical_root,
        "output_dir": args.output_dir,
    }
    if args.check_existing:
        verify_existing(**params)
    else:
        build(**params)


if __name__ == "__main__":
    main()
