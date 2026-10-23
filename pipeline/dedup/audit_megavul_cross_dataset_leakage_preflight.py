"""MegaVul cross-dataset leakage preflight: exact, lineage, held-out project.

This is NOT the full near-clone audit or a usable training pool. Do not
publish eligible IDs until cross-dataset near-clone evidence has been audited.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import (
    atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
)
from pipeline.dedup import cpu_tensor_resource_core as resource
from pipeline.dedup.family_components_core import repository_method_lineage_key
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact

ARTIFACT = {"name": "megavul_cross_dataset_leakage_preflight", "version": 2}
INPUT_ARTIFACTS = {
    "mega_hard": {"name": "megavul_hard_equivalence", "version": 1},
    "mega_g2": {"name": "megavul_final_function_family_relations", "version": 1},
    "pv_hard": {"name": "primevul_hard_equivalence", "version": 4},
    "pv_pools": {"name": "primevul_protocol_pools", "version": 5},
    "dv_hard": {"name": "diversevul_hard_equivalence", "version": 4},
    "dv_family_pools": {"name": "diversevul_family_protocol_pools", "version": 2},
    "dv_project_pools": {"name": "diversevul_project_protocol_pools", "version": 2},
}
HASH_KEYS = (
    "raw_code_sha256", "normalized_code_sha256",
    "statement_graph_hash_v2_sha256",
)
RULES = (
    "raw_exact", "normalized_exact", "statement_graph_v2_exact",
    "function_lineage", "heldout_raw_project", "heldout_repository_context",
)


def _ids(path: Path) -> set[str]:
    lines = path.read_text().splitlines()
    if not lines or any(not line for line in lines) or len(lines) != len(set(lines)):
        raise ValueError(f"empty/duplicate protected IDs: {path}")
    return set(lines)


def _effective_lineage(
    root: Path, wanted: dict[str, dict[str, Any]],
) -> tuple[dict[str, str], dict[str, str]]:
    summary_file, rows_file = root / "summary.json", root / "sample_results.jsonl"
    complete = json.loads((root / "_COMPLETE.json").read_text())
    summary = json.loads(summary_file.read_text())
    summary_sha, rows_sha = sha256_file(summary_file), sha256_file(rows_file)
    if (
        summary.get("artifact", {}).get("name")
        != "git_authoritative_statement_graphs_effective"
        or summary.get("rows_sha256") != rows_sha
        or complete.get("summary_sha256") != summary_sha
        or complete.get("rows_sha256") != rows_sha
    ):
        raise ValueError(f"untrusted effective artifact: {root}")
    lineage = {}
    for row in iter_jsonl(rows_file):
        sid = row.get("sample_id")
        if sid not in wanted:
            continue
        ref = wanted[sid]
        if (
            sid in lineage
            or row.get("quality_status") != "qualified"
            or row.get("terminal_status") != "graph_ready"
            or any(row.get(key) != ref.get(key) for key in (
                "repository_context", "repository_path", "source_revision_id"
            ))
        ):
            raise ValueError(f"invalid function provenance: {sid}")
        lineage[sid] = repository_method_lineage_key(row)
    if set(lineage) != set(wanted):
        raise ValueError(f"missing protected/effective function lineage: {root}")
    return lineage, {"summary_sha256": summary_sha, "rows_sha256": rows_sha}


def _inputs(roots: dict[str, Path]) -> tuple[dict[str, Any], dict[str, dict]]:
    loaded = {}
    identities = {}
    for name, artifact in INPUT_ARTIFACTS.items():
        loaded[name], identity = validate_completed_artifact(
            roots[name], artifact
        )
        identities[name] = identity
    mega_count = loaded["mega_g2"]["scope"]["closed_world_qualified_samples"]
    if (
        mega_count != loaded["mega_hard"]["scope"]["qualified_samples"]
        or loaded["mega_g2"]["scope"]["split_assignment_frozen"] is not False
        or loaded["mega_hard"]["scope"]["clean_pool_frozen"] is not False
        or loaded["dv_family_pools"]["scope"]["split_assignment_frozen"] is not True
        or loaded["dv_project_pools"]["scope"]["split_assignment_frozen"] is not True
    ):
        raise ValueError("cross-dataset frozen protocol scopes incompatible")
    return identities, loaded


def _protected(
    roots: dict[str, Path], summaries: dict[str, dict],
) -> tuple[dict[str, dict[str, dict]], set[str], set[str], dict[str, int]]:
    pv_pre = {
        row["sample_id"]: row
        for row in iter_jsonl(roots["pv_hard"] / "sample_keys.jsonl")
        if row["orig_split"] in ("valid", "test")
    }
    expected_pv = sum(
        summaries["pv_pools"]["preclean"]["splits"][part]
        for part in ("valid", "test")
    )
    if len(pv_pre) != expected_pv:
        raise ValueError("PrimeVul official preclean eval coverage mismatch")

    dv_family = set().union(*(
        _ids(roots["dv_family_pools"] / f"DV_family_{part}_v1.ids")
        for part in ("valid", "test")
    ))
    dv_project = set().union(*(
        _ids(roots["dv_project_pools"] / f"DV_project_{part}_v1.ids")
        for part in ("valid", "test")
    ))
    dv_ids = dv_family | dv_project
    dv_pre = {
        row["sample_id"]: row
        for row in iter_jsonl(roots["dv_hard"] / "sample_keys.jsonl")
        if row["sample_id"] in dv_ids
    }
    if set(dv_pre) != dv_ids:
        raise ValueError("DiverseVul protected eval coverage mismatch")

    held_projects, held_contexts, project_eval = set(), set(), set()
    for row in iter_jsonl(
        roots["dv_project_pools"] / "sample_split_membership.jsonl"
    ):
        if (
            row["split"] in ("valid", "test")
            and row["project_clean_eligible"] is True
        ):
            held_projects.add(row["raw_project"])
            held_contexts.add(row["repository_context"])
            project_eval.add(row["sample_id"])
    if project_eval != dv_project:
        raise ValueError("held-out project identity/ID coverage mismatch")
    census = {
        "pv_preclean_eval": len(pv_pre),
        "dv_family_eval": len(dv_family),
        "dv_project_eval": len(dv_project),
        "dv_unique_eval": len(dv_pre),
        "heldout_raw_projects": len(held_projects),
        "heldout_repository_contexts": len(held_contexts),
    }
    return {"primevul": pv_pre, "diversevul": dv_pre}, held_projects, held_contexts, census


def _hash_key(row: dict, field: str) -> tuple[str, str]:
    if field == "normalized_code_sha256":
        policy = row.get("normalized_code_policy")
        if not isinstance(policy, dict):
            raise ValueError("missing normalized source policy")
        return json.dumps(policy, sort_keys=True), row[field]
    if field == "statement_graph_hash_v2_sha256":
        version = row.get("statement_graph_hash_v2_schema_version")
        if version != 2:
            raise ValueError("incompatible graph v2 hash schema")
        return str(version), row[field]
    return "raw", row[field]


def _evidence(
    mega: dict[str, dict], protected: dict[str, dict[str, dict]],
    mega_lineage: dict[str, str], protected_lineage: dict[str, str],
    held_projects: set[str], held_contexts: set[str],
) -> list[dict[str, Any]]:
    indexes: dict[str, dict[Any, tuple[str, str]]] = {
        reason: {} for reason in RULES[:4]
    }
    for dataset in sorted(protected):
        for sid, row in sorted(protected[dataset].items()):
            reference = dataset, sid
            for reason, key in zip(RULES, HASH_KEYS, strict=False):
                lookup = _hash_key(row, key)
                indexes[reason].setdefault(lookup, reference)
            indexes["function_lineage"].setdefault(
                protected_lineage[sid], reference
            )
    records = []
    for sid, row in sorted(mega.items()):
        matches = {}
        for reason, field in zip(RULES, HASH_KEYS, strict=False):
            ref = indexes[reason].get(_hash_key(row, field))
            if ref:
                matches[reason] = {
                    "protected_dataset": ref[0], "protected_sample_id": ref[1],
                }
        ref = indexes["function_lineage"].get(mega_lineage[sid])
        if ref:
            matches["function_lineage"] = {
                "protected_dataset": ref[0], "protected_sample_id": ref[1],
            }
        if row["project"] in held_projects:
            matches["heldout_raw_project"] = {
                "raw_project": row["project"],
                "protected_protocol": "diversevul_project_held_out",
            }
        if row["repository_context"] in held_contexts:
            matches["heldout_repository_context"] = {
                "repository_context": row["repository_context"],
                "protected_protocol": "diversevul_project_held_out",
            }
        if matches:
            records.append({"sample_id": sid, "matches": matches})
    return records


def build(*, roots: dict[str, Path], output_dir: Path) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    identities, summaries = _inputs(roots)
    protected, held_projects, held_contexts, sources = _protected(
        roots, summaries
    )
    mega = {
        row["sample_id"]: row
        for row in iter_jsonl(roots["mega_hard"] / "sample_keys.jsonl")
    }
    expected = summaries["mega_g2"]["scope"]["closed_world_qualified_samples"]
    if len(mega) != expected:
        raise ValueError("MegaVul hard sample census mismatch")
    family_of = {
        row["sample_id"]: row["family_component_id"]
        for row in iter_jsonl(
            roots["mega_g2"] / "sample_family_membership.jsonl"
        )
    }
    if set(family_of) != set(mega):
        raise ValueError("MegaVul G2 closed-world membership mismatch")
    lineage, effective_ids = {}, {}
    for name, keys in (
        ("mega", mega),
        ("pv", protected["primevul"]),
        ("dv", protected["diversevul"]),
    ):
        lineage[name], effective_ids[name] = _effective_lineage(
            roots[f"{name}_effective"], keys
        )
    identities["effective"] = effective_ids
    protected_lineage = {
        **lineage["pv"], **lineage["dv"],
    }
    matches = _evidence(
        mega, protected, lineage["mega"], protected_lineage,
        held_projects, held_contexts
    )

    aliases = {
        row["alias_sample_id"]
        for row in iter_jsonl(roots["mega_hard"] / "same_label_aliases.jsonl")
    }
    conflicts = {
        sid for row in iter_jsonl(
            roots["mega_hard"] / "conflicting_label_components.jsonl"
        ) for sid in row["member_ids"]
    }
    if aliases & conflicts or not aliases | conflicts <= set(mega):
        raise ValueError("MegaVul hard clean-exclusions mismatch")
    clean = set(mega) - aliases - conflicts
    banned: dict[str, set[str]] = defaultdict(set)
    direct_count = Counter()
    for row in matches:
        fid = family_of[row["sample_id"]]
        for reason in row["matches"]:
            banned[fid].add(reason)
            direct_count[reason] += 1
    bad_families = set(banned)
    remaining = sum(
        sid in clean and family_of[sid] not in bad_families for sid in mega
    )
    rows = [
        {"family_component_id": fid, "rule_matches": sorted(banned[fid])}
        for fid in sorted(banned)
    ]
    with resource.staged_resource_artifact(
        output_dir, prefix=".megavul-cross-dataset-preflight-"
    ) as stage:
        outputs = {}
        for filename, content in (
            ("direct_evidence.jsonl", matches),
            ("quarantined_g2_families.jsonl", rows),
        ):
            count, digest = write_jsonl(stage / filename, content)
            outputs[filename] = {"rows": count, "sha256": digest}
        summary = {
            "schema_version": 1, "artifact": ARTIFACT,
            "scope": {
                "candidate_evidence_only": True,
                "cross_dataset_near_clone_complete": False,
                "universal_pool_frozen": False, "training_authorized": False,
                "ranking_authorized": False,
                "project_aliases_inferred": False,
            },
            "policy": {
                "protected_primevul": "preclean_valid_test_covers_clean",
                "protected_diversevul": "union_family_and_project_clean_valid_test",
                "project_scope": "diversevul_project_held_out_only",
                "heldout_project_identity": "exact_raw_project_or_repository_context",
                "matching_rules": list(RULES),
                "quarantine": "whole_megavul_g2_family",
            },
            "sources": sources,
            "direct_rule_hits": dict(sorted(direct_count.items())),
            "census": {
                "mega_post_cap": len(mega), "mega_internal_clean": len(clean),
                "mega_hard_aliases": len(aliases),
                "mega_hard_conflicts": len(conflicts),
                "direct_contaminated_samples": len(matches),
                "quarantined_g2_families": len(banned),
                "clean_remaining_before_cross_near_clone": remaining,
            },
            "inputs": identities, "outputs": outputs,
        }
        provenance = {
            "artifact": ARTIFACT, "inputs": identities,
            "producer_source_sha256": sha256_file(Path(__file__)),
        }
        atomic_write_bytes(stage / "summary.json", pretty_json_bytes(summary))
        atomic_write_bytes(stage / "provenance.json", pretty_json_bytes(provenance))
        atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes({
            "artifact": ARTIFACT,
            "summary_sha256": sha256_file(stage / "summary.json"),
            "provenance_sha256": sha256_file(stage / "provenance.json"),
            "outputs": {name: rec["sha256"] for name, rec in outputs.items()},
        }))
        validate_completed_artifact(stage, ARTIFACT)


def check_existing(*, roots: dict[str, Path], output_dir: Path) -> None:
    identity, _ = _inputs(roots)
    summary, _ = validate_completed_artifact(output_dir, ARTIFACT)
    for name, root in (
        ("mega", roots["mega_effective"]),
        ("pv", roots["pv_effective"]),
        ("dv", roots["dv_effective"]),
    ):
        _, identity.setdefault("effective", {})[name] = (
            _effective_lineage(root, {})
        )
    if (
        summary.get("inputs") != identity
        or summary.get("scope", {}).get("cross_dataset_near_clone_complete")
        is not False
        or summary.get("scope", {}).get("universal_pool_frozen") is not False
    ):
        raise ValueError("stale or misrepresented cross-dataset preflight")


def main() -> None:
    parser = argparse.ArgumentParser()
    for name in (*INPUT_ARTIFACTS, "mega_effective", "pv_effective", "dv_effective"):
        parser.add_argument("--" + name.replace("_", "-") + "-dir",
                            type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    roots = {
        name: getattr(args, name + "_dir").resolve()
        for name in (*INPUT_ARTIFACTS, "mega_effective", "pv_effective", "dv_effective")
    }
    if args.check_existing:
        check_existing(roots=roots, output_dir=args.output_dir.resolve())
    else:
        build(roots=roots, output_dir=args.output_dir.resolve())


if __name__ == "__main__":
    main()
