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
from pipeline.dedup import family_components_core
from pipeline.dedup.family_components_core import (
    family_component_census as _family_stats,
)

ARTIFACT = {"name": "primevul_function_family_relations", "version": 5}
SCHEMA_VERSION = family_components_core.G1_SCHEMA_VERSION
RELATION_SCHEMA = {"name": "primevul_function_family_relations", "version": 2}
_REQUIRED_EFFECTIVE = {
    "name": "git_authoritative_statement_graphs_effective", "version": 10
}
_REQUIRED_HARD_EQ = {"name": "primevul_hard_equivalence", "version": 4}
_REQUIRED_HARD_SCHEMA = {"name": "primevul_hard_equivalence", "version": 2}
_REQUIRED_CAP = {"name": "primevul_common_resource_policy", "version": 3}


def _validate_pair_inputs(
    canonical_root: Path,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    manifest_path = canonical_root / "adapter_manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    rows: list[dict[str, Any]] = []
    hashes = {"adapter_manifest_sha256": sha256_file(manifest_path)}
    for split in ("train", "valid", "test"):
        record = manifest.get("pairs", {}).get(split)
        if not isinstance(record, dict):
            raise ValueError(f"adapter manifest lacks pairs/{split}")
        relative = record.get("path")
        expected = record.get("sha256")
        if not isinstance(relative, str) or not isinstance(expected, str):
            raise ValueError(f"invalid pair manifest record for {split}")
        path = canonical_root / relative
        actual = sha256_file(path)
        if actual != expected:
            raise ValueError(f"pair manifest SHA mismatch for {split}")
        hashes[f"{split}_pairs_sha256"] = actual
        for row in iter_jsonl(path):
            if row.get("orig_split") != split:
                raise ValueError(
                    f"{row.get('pair_id')}: pair split mismatch"
                )
            rows.append(row)
    pair_ids = [row.get("pair_id") for row in rows]
    if any(not isinstance(pair_id, str) or not pair_id for pair_id in pair_ids):
        raise ValueError("pair row lacks pair_id")
    if len(set(pair_ids)) != len(pair_ids):
        raise ValueError("duplicate pair_id")
    return rows, hashes



def _evaluate_official_pairs(
    pair_rows: list[dict[str, Any]],
    samples: dict[str, dict[str, Any]],
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    dict[str, Any],
    int,
]:
    """Determine post-cap official pair edges and endpoint role diagnostics."""
    pair_completeness_rows: list[dict[str, Any]] = []
    official_pair_edges: list[dict[str, Any]] = []
    pair_role_problems: list[dict[str, Any]] = []
    completeness = Counter()
    for pair in sorted(pair_rows, key=lambda row: row["pair_id"]):
        vulnerable = pair.get("vulnerable_id")
        patched = pair.get("patched_id")
        if not isinstance(vulnerable, str) or not isinstance(patched, str):
            raise ValueError(f"{pair['pair_id']}: invalid pair endpoints")
        vulnerable_present = vulnerable in samples
        patched_present = patched in samples
        if vulnerable_present and patched_present:
            status = "both"
            official_pair_edges.append(
                {
                    "a": vulnerable,
                    "b": patched,
                    "relation": "official_vulnerable_patched_pair",
                    "relation_schema_version": 1,
                    "pair_id": pair["pair_id"],
                    "orig_split": pair.get("orig_split"),
                    "source_pair_ordinal": pair.get("source_pair_ordinal"),
                }
            )
        elif vulnerable_present:
            status = "vulnerable_only"
        elif patched_present:
            status = "patched_only"
        else:
            status = "neither"
        completeness[status] += 1

        problems: list[str] = []
        if vulnerable_present:
            if samples[vulnerable]["label"] != 1:
                problems.append("vulnerable_endpoint_label_not_1")
            if samples[vulnerable]["orig_split"] != pair.get("orig_split"):
                problems.append("vulnerable_endpoint_split_mismatch")
        if patched_present:
            if samples[patched]["label"] != 0:
                problems.append("patched_endpoint_label_not_0")
            if samples[patched]["orig_split"] != pair.get("orig_split"):
                problems.append("patched_endpoint_split_mismatch")
        if problems:
            pair_role_problems.append(
                {
                    "pair_id": pair["pair_id"],
                    "problem_codes": problems,
                }
            )
        pair_completeness_rows.append(
            {
                "pair_id": pair["pair_id"],
                "orig_split": pair.get("orig_split"),
                "vulnerable_id": vulnerable,
                "patched_id": patched,
                "closed_world_status": status,
                "eligible_relation_edge": status == "both",
                "ineligible_reason": (
                    None
                    if status == "both"
                    else f"pair_endpoint_coverage_{status}"
                ),
                "post_relation_role_audit_problem_codes": problems,
            }
        )
    official_pair_edges.sort(key=lambda row: row["pair_id"])

    return (
        official_pair_edges,
        pair_completeness_rows,
        dict(sorted(completeness.items())),
        len(pair_role_problems),
    )


def build(
    *,
    effective_dir: Path,
    resource_policy_dir: Path,
    hard_equivalence_dir: Path,
    canonical_root: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    prepared = family_components_core.prepare_family_relations(
        effective_dir=effective_dir,
        resource_policy_dir=resource_policy_dir,
        hard_equivalence_dir=hard_equivalence_dir,
        expected_effective=_REQUIRED_EFFECTIVE,
        expected_cap=_REQUIRED_CAP,
        expected_hard=_REQUIRED_HARD_EQ,
        hard_relation_schema=_REQUIRED_HARD_SCHEMA,
        strict_line_bounds=False,
    )
    pair_rows, pair_hashes = _validate_pair_inputs(canonical_root)
    edges, completeness_rows, completeness, role_problems = (
        _evaluate_official_pairs(pair_rows, prepared.samples)
    )
    families = family_components_core.compute_family_relations(
        prepared,
        component_namespace="primevul_function_family_relations_g1_cap_first_v3",
        split_none_first=False,
        official_pair_edges=edges,
    )
    if role_problems:
        raise ValueError(
            f"post-relation official pair role audit failed: {role_problems} pairs"
        )
    inputs = {
        "effective": {
            key: digest for key, digest in prepared.effective_hashes.items()
            if key != "complete_sha256"
        },
        "resource_policy": prepared.resource_identity,
        "hard_equivalence": prepared.hard_identity,
        "canonical_pairs": pair_hashes,
    }
    family_components_core.publish_family_relations(
        prepared=prepared,
        families=families,
        artifact=ARTIFACT,
        relation_schema=RELATION_SCHEMA,
        inputs=inputs,
        official_pair_edges=edges,
        pair_completeness_rows=completeness_rows,
        official_pairs={
            "input_pairs": len(pair_rows),
            "closed_world_completeness": completeness,
            "eligible_pair_edges": len(edges),
            "post_relation_role_audit_problems": 0,
        },
        output_dir=output_dir,
        producer_path=Path(__file__),
        temp_prefix=".primevul-g1-relations-",
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path, required=True)
    parser.add_argument("--hard-equivalence-dir", type=Path, required=True)
    parser.add_argument("--resource-policy-dir", type=Path, required=True)
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(
        effective_dir=args.effective_dir.resolve(),
        resource_policy_dir=args.resource_policy_dir.resolve(),
        hard_equivalence_dir=args.hard_equivalence_dir.resolve(),
        canonical_root=args.canonical_root.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
