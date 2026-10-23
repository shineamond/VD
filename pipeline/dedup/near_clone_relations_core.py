from __future__ import annotations

"""Shared, fail-closed freeze of reviewed token-shingle exact-audit evidence."""

import json
from pathlib import Path
from typing import Any, Callable

from pipeline.artifact_io import (
    atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
)
from pipeline.dedup import cpu_tensor_resource_core as cpu_core
from pipeline.dedup import near_clone_exact_core as exact_core
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact

RELATION_SCHEMA = {"name": "near_clone_token_shingle", "version": 1}


def prepare_frozen_relations(
    exact_audit_dir: Path,
    *,
    exact_artifact: dict[str, Any],
    frozen_policy: dict[str, Any],
    review_specs: list[dict[str, Any]],
    with_review_queue: bool,
    review_purpose: str = "validate_diversevul_near_clone_threshold",
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]],
           list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    summary = json.loads((exact_audit_dir / "summary.json").read_text())
    exact_core.verify_exact_artifact(
        exact_audit_dir,
        artifact=exact_artifact,
        inputs=summary["inputs"],
        closed_count=summary["scope"]["closed_world_qualified_samples"],
    )
    if summary["scope"].get("threshold_selected") is not False:
        raise ValueError("expected unfrozen exact audit")
    if summary["exact_policy"]["shingle_size"] != frozen_policy["shingle_size"]:
        raise ValueError("shingle policy mismatch")
    threshold = frozen_policy["threshold"]
    threshold_milli = round(threshold * 1000)
    census = next(
        (row for row in summary["threshold_component_census"]
         if row["threshold"] == threshold), None
    )
    if census is None:
        raise ValueError("frozen threshold absent from exact-audit census")

    specs: dict[tuple[str, str], dict[str, Any]] = {}
    for spec in review_specs:
        pair = (spec["a"], spec["b"])
        if pair[0] >= pair[1] or pair in specs or spec["side"] not in (
            "accepted", "rejected_boundary"
        ):
            raise ValueError("invalid or duplicated manual-review specification")
        specs[pair] = spec

    evidence: dict[tuple[str, str], dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for row in iter_jsonl(
        exact_audit_dir / "candidate_pairs_jaccard_ge_0_70.jsonl"
    ):
        first, second = row["a"], row["b"]
        pair = (first, second)
        shared, union = row["shared_shingles"], row["union_shingles"]
        if (
            not isinstance(first, str) or not isinstance(second, str)
            or first >= second or pair in seen
            or type(shared) is not int or type(union) is not int
            or union <= 0 or shared < 0 or shared > union
            or not isinstance(row.get("exact_jaccard"), (int, float))
            or abs(row["exact_jaccard"] - shared / union) > 1e-12
            or any(type(row.get(flag)) is not bool for flag in (
                "same_g1_family", "same_repository", "same_repository_path",
                "same_provenance_lineage",
            ))
        ):
            raise ValueError("invalid or duplicated exact near-clone evidence")
        seen.add(pair)
        if pair in specs:
            evidence[pair] = {
                key: row[key] for key in (
                    "exact_jaccard", "shared_shingles", "union_shingles"
                )
            }
        if shared * 1000 < threshold_milli * union:
            continue
        edges.append({
            "a": first, "b": second,
            "relation": RELATION_SCHEMA["name"],
            "relation_schema_version": RELATION_SCHEMA["version"],
            "normalization_policy": frozen_policy["normalization_policy"],
            "shingle_size": frozen_policy["shingle_size"],
            "shared_shingles": shared, "union_shingles": union,
            "exact_jaccard": row["exact_jaccard"],
            "threshold": threshold,
            **{flag: row[flag] for flag in (
                "same_g1_family", "same_repository", "same_repository_path",
                "same_provenance_lineage",
            )},
        })
    edges.sort(key=lambda row: (row["a"], row["b"]))
    expected_counts = {
        "near_clone_edges_at_or_above_threshold": len(edges),
        "g1_bridging_near_clone_edges": sum(
            not row["same_g1_family"] for row in edges
        ),
        "cross_repository_near_clone_edges": sum(
            not row["same_repository"] for row in edges
        ),
        "cross_provenance_near_clone_edges": sum(
            not row["same_provenance_lineage"] for row in edges
        ),
    }
    for key, value in expected_counts.items():
        if census.get(key) != value:
            raise ValueError(f"exact threshold census mismatch: {key}")
    if len(seen) != summary["exact_scoring"]["pairs_jaccard_ge_0_70"]:
        raise ValueError("exact candidate coverage mismatch")
    if set(evidence) != set(specs):
        raise ValueError(
            f"manual-review evidence missing from exact audit: "
            f"{sorted(set(specs) - set(evidence))}"
        )
    reviewed: list[dict[str, Any]] = []
    for pair in sorted(specs):
        spec = specs[pair]
        row = evidence[pair]
        accepted = row["shared_shingles"] * 1000 >= (
            threshold_milli * row["union_shingles"]
        )
        if (spec["side"] == "accepted") != accepted:
            raise ValueError(f"manual-review side drift: {pair}")
        reviewed.append({**spec, **row})

    review_queue: list[dict[str, Any]] = []
    if with_review_queue:
        for row in iter_jsonl(
            exact_audit_dir / "manual_review_candidates.jsonl"
        ):
            score = row.get("exact_jaccard")
            if isinstance(score, (int, float)) and abs(score - threshold) <= 0.05:
                pair = (row["a"], row["b"])
                spec = specs.get(pair)
                review_queue.append({
                    **row,
                    "review_status": "reviewed" if spec else "unreviewed",
                    "review_purpose": review_purpose,
                    **({"review": spec["review"]} if spec else {}),
                })
        review_queue.sort(
            key=lambda row: (
                abs(row["exact_jaccard"] - threshold), row["a"], row["b"]
            )
        )
    inputs = {
        "exact_audit": {
            "summary_sha256": sha256_file(exact_audit_dir / "summary.json"),
            "candidate_edges_sha256": sha256_file(
                exact_audit_dir / "candidate_pairs_jaccard_ge_0_70.jsonl"
            ),
            "threshold_census_sha256": sha256_file(
                exact_audit_dir / "threshold_component_census.jsonl"
            ),
            "manual_review_sha256": sha256_file(
                exact_audit_dir / "manual_review_candidates.jsonl"
            ),
        },
        "upstream_g1": summary["inputs"]["family_g1"],
        "closed_world_qualified_samples": summary["scope"][
            "closed_world_qualified_samples"
        ],
    }
    return summary, inputs, edges, reviewed, review_queue, census


def publish_frozen_relations(
    *,
    output_dir: Path,
    artifact: dict[str, Any],
    producer_path: Path,
    frozen_policy: dict[str, Any],
    inputs: dict[str, Any],
    edges: list[dict[str, Any]],
    reviewed: list[dict[str, Any]],
    review_queue: list[dict[str, Any]],
    census: dict[str, Any],
    selection_basis: dict[str, Any],
    extra_scope: dict[str, Any],
    with_review_queue: bool,
) -> None:
    counts = {
        "near_clone_edges": len(edges),
        "g1_bridging_edges": sum(not row["same_g1_family"] for row in edges),
        "cross_repository_edges": sum(not row["same_repository"] for row in edges),
        "cross_provenance_lineage_edges": sum(
            not row["same_provenance_lineage"] for row in edges
        ),
    }
    if with_review_queue:
        counts.update({
            "threshold_boundary_review_queue_rows": len(review_queue),
            "manual_review_boundary_examples": len(reviewed),
        })
    with cpu_core.staged_resource_artifact(
        output_dir, prefix=f".{artifact['name']}-"
    ) as stage:
        outputs: dict[str, dict[str, Any]] = {}
        for name, rows in (
            ("near_clone_edges.jsonl", edges),
            ("manual_review_boundary_examples.jsonl", reviewed),
            *((("threshold_boundary_review_queue.jsonl", review_queue),)
              if with_review_queue else ()),
        ):
            count, digest = write_jsonl(stage / name, rows)
            outputs[name] = {"rows": count, "sha256": digest}
        decision = {
            "relation_schema": RELATION_SCHEMA,
            "frozen_policy": frozen_policy,
            "selection_basis": selection_basis,
        }
        if with_review_queue:
            decision["observed_census_at_threshold"] = census
        atomic_write_bytes(
            stage / "threshold_decision.json", pretty_json_bytes(decision)
        )
        outputs["threshold_decision.json"] = {
            "rows": 1,
            "sha256": sha256_file(stage / "threshold_decision.json"),
        }
        summary = {
            "schema_version": 2,
            "artifact": artifact,
            "relation_schema": RELATION_SCHEMA,
            "frozen_policy": frozen_policy,
            "scope": {
                "near_clone_relations_frozen": True,
                "threshold_selected": True,
                "label_blind_relation_rule": True,
                "collapse_or_alias_semantics": False,
                "purpose": "soft function-family leakage grouping only",
                **extra_scope,
            },
            "counts": counts,
            "threshold_component_census": census,
            "inputs": inputs,
            "outputs": outputs,
        }
        provenance = {
            "artifact": artifact,
            "inputs": inputs,
            "producer_sources": {
                "producer_sha256": sha256_file(producer_path),
                "near_clone_relations_core_sha256": sha256_file(Path(__file__)),
            },
        }
        atomic_write_bytes(stage / "summary.json", pretty_json_bytes(summary))
        atomic_write_bytes(
            stage / "provenance.json", pretty_json_bytes(provenance)
        )
        atomic_write_bytes(
            stage / "_COMPLETE.json",
            pretty_json_bytes({
                "artifact": artifact,
                "summary_sha256": sha256_file(stage / "summary.json"),
                "provenance_sha256": sha256_file(stage / "provenance.json"),
                "outputs": {
                    name: record["sha256"] for name, record in sorted(outputs.items())
                },
            }),
        )
        validate_completed_artifact(stage, artifact)
