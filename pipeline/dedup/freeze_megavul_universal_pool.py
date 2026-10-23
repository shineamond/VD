"""Freeze MegaVul Jaccard-0.90 clean samples and train-only fix pairs.

Original dataset declarations remain candidate-only. Direct Git corroboration
licenses train-only fix-pair supervision under an explicit dataset-declared
contract, not hard equivalence or independently verified patch semantics.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import (
    atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
)
from pipeline.dedup import (
    audit_megavul_cross_dataset_leakage_preflight as preflight,
    audit_megavul_cross_dataset_near_clone as near,
    build_megavul_hard_equivalence as mega_hard,
    cpu_tensor_resource_core as resource,
)
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact
from pipeline.dedup.megavul_ssl_partition import (
    partition as ssl_partition, POLICY_NAMESPACE, TARGET_PERCENT,
    MIN_PERCENT, MAX_PERCENT,
)

ARTIFACT = {"name": "megavul_universal_pool", "version": 4}
THRESHOLD_MILLI = 900
POOL_IDS_FILE = "universal_clean_sample_ids.ids"
POOL_MEMBERSHIP_FILE = "universal_clean_sample_family_membership.jsonl"
QUARANTINE_FILE = "quarantined_g2_families.jsonl"
PAIR_CANDIDATES_FILE = "eligible_before_after_pair_candidates.jsonl"
VERIFIED_HARD_PAIRS_FILE = "verified_hard_pairs.jsonl"
GIT_PAIR_AUDIT_FILE = "git_before_after_pair_evidence.jsonl"
GIT_SOURCE_PAIRS_FILE = "git_source_corroborated_pairs.jsonl"
TRAIN_IDS_FILE = "MV_universal_clean_v1.ids"
TRAIN_PAIRS_FILE = "MV_paired_train_clean_v1.pairs"
PAIR_COMPLETENESS_FILE = "paired_completeness.jsonl"
SSL_TRAIN_FILE = "MV_ssl_train_v1.ids"
SSL_VALID_FILE = "MV_ssl_valid_v1.ids"
RANK_IDS_FILE = "MV_rank_train_v1.ids"
RANK_PAIRS_FILE = "MV_paired_train_ssl_grouped_v1.pairs"
SSL_GROUP_AUDIT_FILE = "ssl_project_group_split_audit.jsonl"
PAIR_DEFINITION = "dataset_declared_before_after_with_direct_git_source_corroboration"


DIRECT_ARTIFACT = {"name": "megavul_git_source_verification_direct", "version": 2}
DIRECT_ROWS = "megavul_source_verification.jsonl"


def _artifact(
    root: Path, artifact: dict, filename: str, *, expected_inputs: dict,
) -> tuple[dict, dict]:
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"missing/symlinked frozen Git evidence: {root}")
    names = {"summary.json", "provenance.json", "_COMPLETE.json", filename}
    if {f.name for f in root.iterdir()} != names or any(
        f.is_symlink() or not f.is_file() for f in root.iterdir()
    ):
        raise ValueError(f"unexpected Git evidence file set: {root}")
    summary = json.loads((root / "summary.json").read_text())
    provenance = json.loads((root / "provenance.json").read_text())
    complete = json.loads((root / "_COMPLETE.json").read_text())
    if (
        summary.get("artifact") != artifact
        or provenance.get("artifact") != artifact
        or complete.get("artifact") != artifact
        or summary.get("schema_version") != 2
        or summary.get("dataset") != "megavul"
        or summary.get("inputs") != expected_inputs
        or provenance.get("inputs") != expected_inputs
        or not provenance.get("producer_sources")
        and not provenance.get("producer_source_sha256")
    ):
        raise ValueError(f"Git evidence contract/input mismatch: {root}")
    for name in ("summary.json", "provenance.json", filename):
        if complete.get("sha256", {}).get(name) != sha256_file(root / name):
            raise ValueError(f"Git evidence checksum mismatch: {root / name}")
    return summary, {
        "summary_sha256": sha256_file(root / "summary.json"),
        "rows_sha256": complete["sha256"][filename],
    }


def _sources(roots: dict) -> tuple[dict, dict]:
    plan = roots["git_plan"] / "git_acquisition_plan.jsonl"
    endpoints = roots["git_plan"] / "endpoint_revision_requirements.jsonl"
    canonical = roots["mega_canonical"] / "canonical/megavul.jsonl"
    coverage = roots["git_coverage"] / "git_object_store_coverage.jsonl"
    shared = {
        "plan_sha256": sha256_file(plan),
        "endpoints_sha256": sha256_file(endpoints),
        "canonical_sha256": sha256_file(canonical),
    }
    direct_inputs = {
        **shared, "coverage_rows_sha256": sha256_file(coverage),
    }
    direct, direct_identity = _artifact(
        roots["git_direct"], DIRECT_ARTIFACT, DIRECT_ROWS,
        expected_inputs=direct_inputs,
    )
    dcontract = direct.get("contract", {})
    if (
        dcontract.get("match_mode") != "newline_normalized_exact"
        or dcontract.get("unique_occurrence_required") is not True
        or dcontract.get("before_requires_direct_git_parent") is not True
        or dcontract.get("only_declared_repository_path_and_revision") is not True
        or dcontract.get("function_and_repository_identity_not_verified") is not True
        or dcontract.get("training_and_ranking_authorized") is not False
        or dcontract.get("network_disabled") is not True
    ):
        raise ValueError("Git direct evidence does not certify required checks")
    return {"direct": direct}, {"git_direct": direct_identity}


def selected_evidence(roots: dict, candidates: list[dict]) -> tuple[
    list[dict], list[dict], dict, dict,
]:
    """Audit Git endpoints; allow declared fix-pair training, not patch truth."""
    upstream, inputs = _sources(roots)
    required = {
        row[key] for row in candidates
        for key in ("vulnerable_id", "patched_id")
    }
    indexed: dict[str, dict] = {}
    seen: set[str] = set()
    dcounts: Counter[str] = Counter()
    for direct in iter_jsonl(roots["git_direct"] / DIRECT_ROWS):
        sid = direct["sample_id"]
        if sid in seen:
            raise ValueError(f"duplicate Git direct endpoint: {sid}")
        seen.add(sid)
        source_ok = direct["status"] == "exact_unique_occurrence"
        if (
            direct["source_occurrence_verified"] is not source_ok
            or direct.get("candidate_revision_verified", False) is not source_ok
            or direct["source_identity_verified"] is not False
            or direct["function_identity_verified"] is not False
            or direct["training_authorized"] is not False
        ):
            raise ValueError(f"Git direct evidence authority/status mismatch: {sid}")
        dcounts[direct["status"]] += 1
        if sid in required:
            indexed[sid] = direct
    counts_from_source = upstream["direct"]["counts"]
    if (
        set(indexed) != required
        or len(seen) != counts_from_source["endpoints"]
        or len(seen) != counts_from_source["source_rows"]
        or dict(sorted(dcounts.items())) != counts_from_source["status"]
        or dcounts["exact_unique_occurrence"]
        != counts_from_source["exact_occurrences"]
    ):
        raise ValueError("Git direct evidence coverage/accounting mismatch")

    audited: list[dict] = []
    source_pairs: list[dict] = []
    counts: Counter[str] = Counter()
    for pair in candidates:
        bdirect = indexed[pair["vulnerable_id"]]
        adirect = indexed[pair["patched_id"]]
        ordinal = pair["source_record_ordinal"]
        if (
            bdirect["side"] != "before"
            or adirect["side"] != "after"
            or bdirect["source_record_ordinal"] != ordinal
            or adirect["source_record_ordinal"] != ordinal
            or bdirect["candidate_revision"] != pair["parent_commit_hash"]
            or adirect["candidate_revision"] != pair["fixing_event_commit_id"]
            or bdirect["fixing_event_commit_id"] != pair["fixing_event_commit_id"]
            or adirect["fixing_event_commit_id"] != pair["fixing_event_commit_id"]
            or bdirect["repository_context"] != adirect["repository_context"]
            or not bdirect["file_path"]
            or bdirect["file_path"] != adirect["file_path"]
        ):
            raise ValueError(
                f"Git pair metadata disagrees with original declaration: {pair['pair_id']}"
            )
        source_ok = (
            bdirect["status"] == "exact_unique_occurrence"
            and adirect["status"] == "exact_unique_occurrence"
        )
        status = (
            "git_both_occurrences" if source_ok
            else "git_incomplete_occurrences"
        )
        counts[status] += 1
        row = {
            "pair_id": pair["pair_id"],
            "vulnerable_id": pair["vulnerable_id"],
            "patched_id": pair["patched_id"],
            "repository_context": bdirect["repository_context"],
            "repository_path": bdirect["file_path"],
            "before_git_status": bdirect["status"],
            "after_git_status": adirect["status"],
            "git_source_pair_corroborated": source_ok,
            "evidence_status": status,
            "verification_status": (
                "dataset_declared_git_source_corroborated"
                if source_ok else "git_source_not_corroborated"
            ),
            "function_identity_verified": False,
            "independent_patch_semantics_verified": False,
            "hard_pair_authorized": source_ok,
            "training_authorized": source_ok,
            "ranking_authorized": source_ok,
        }
        audited.append(row)
        if source_ok:
            source_pairs.append(row)
    counts["candidate_pairs"] = len(candidates)
    counts["git_source_corroborated_pairs"] = len(source_pairs)
    counts["verified_hard_pairs"] = 0
    return audited, source_pairs, dict(sorted(counts.items())), inputs


def _unique_ids(root: Path, filename: str, field: str) -> set[str]:
    ids = set()
    for row in iter_jsonl(root / filename):
        sid = row[field]
        if not isinstance(sid, str) or not sid or sid in ids:
            raise ValueError(f"duplicate/invalid {field} in {filename}")
        ids.add(sid)
    return ids


def _original_pair_candidates(
    roots: dict[str, Path], hard: dict, selected: set[str],
    family_of: dict[str, str],
) -> tuple[list[dict], list[dict], dict[str, int], dict[str, str]]:
    """Only original canonical before/after declarations; never G2 cartesian pairs."""
    candidate_meta = hard.get("pair_candidate_audit", {})
    pair_file = roots["mega_hard"] / mega_hard.PAIR_OUTPUT
    digest = sha256_file(pair_file)
    complete = json.loads(
        (roots["mega_hard"] / "_COMPLETE.json").read_text()
    )
    _, canonical_hashes = near.canonical_sources(roots)
    expected_pair_hash = canonical_hashes["mega"]["pair_candidates_sha256"]
    if (
        hard.get("inputs", {}).get("canonical_pair_candidates_sha256")
        != expected_pair_hash
        or candidate_meta.get("behavior") != mega_hard.PAIR_BEHAVIOR
        or candidate_meta.get("verification_status") != "candidate_only"
        or candidate_meta.get("ranking_authorized") is not False
        or candidate_meta.get("training_authorized") is not False
        or candidate_meta.get("output") != {
            "file": mega_hard.PAIR_OUTPUT,
            "rows": candidate_meta.get("candidate_pairs"),
            "sha256": digest,
        }
        or complete.get("pair_endpoint_membership_sha256") != digest
    ):
        raise ValueError("original before/after candidate source integrity mismatch")

    rows: list[dict] = []
    completeness: list[dict] = []
    seen_pairs: set[str] = set()
    counts = {
        "original_candidate_pairs": 0,
        "both_endpoints_post_cap": 0,
        "both_endpoints_selected": 0,
        "one_endpoint_selected": 0,
        "neither_endpoint_selected": 0,
        "verified_hard_pairs": 0,
    }
    for pair in iter_jsonl(pair_file):
        ordinal = pair.get("source_record_ordinal")
        if type(ordinal) is not int or ordinal < 0:
            raise ValueError("invalid original before/after ordinal")
        before = f"megavul_{ordinal}_before"
        after = f"megavul_{ordinal}_after"
        pair_id = f"megavul_pair_{ordinal}"
        ep = pair.get("endpoints")
        if (
            pair.get("dataset") != "megavul"
            or pair.get("pair_id") != pair_id
            or pair.get("vulnerable_id") != before
            or pair.get("patched_id") != after
            or pair_id in seen_pairs
            or pair.get("verification_status") != "candidate_only"
            or pair.get("ranking_authorized") is not False
            or not isinstance(ep, dict)
            or ep.get("before", {}).get("sample_id") != before
            or ep.get("after", {}).get("sample_id") != after
            or pair.get("both_endpoints_kept") is not (
                before in family_of and after in family_of
            )
            or (
                (ep["before"].get("status") == "kept_qualified")
                is not (before in family_of)
            )
            or (
                (ep["after"].get("status") == "kept_qualified")
                is not (after in family_of)
            )
            or not isinstance(pair.get("fixing_event_commit_id"), str)
            or not isinstance(pair.get("parent_commit_hash"), str)
            or not isinstance(pair.get("fixing_diff_sha256"), str)
            or len(pair["fixing_diff_sha256"]) != 64
        ):
            raise ValueError(f"invalid original candidate before/after: {pair_id}")
        seen_pairs.add(pair_id)
        counts["original_candidate_pairs"] += 1
        counts["both_endpoints_post_cap"] += pair["both_endpoints_kept"]
        kept = (before in selected, after in selected)
        completeness.append({
            "pair_id": pair_id,
            "source_pair_ordinal": ordinal,
            "vulnerable_id": before,
            "patched_id": after,
            "both_endpoints_clean": all(kept),
            "vulnerable_endpoint_clean": kept[0],
            "patched_endpoint_clean": kept[1],
        })
        if all(kept):
            if family_of[before] != family_of[after]:
                raise ValueError("declared before/after pair crosses G2 families")
            counts["both_endpoints_selected"] += 1
            rows.append({
                "pair_id": pair_id,
                "source_record_ordinal": ordinal,
                "vulnerable_id": before,
                "patched_id": after,
                "g2_family_component_id": family_of[before],
                "fixing_event_commit_id": pair["fixing_event_commit_id"],
                "parent_commit_hash": pair["parent_commit_hash"],
                "fixing_diff_sha256": pair["fixing_diff_sha256"],
                "verification_status": "candidate_only",
                "hard_pair_authorized": False,
                "ranking_authorized": False,
                "training_authorized": False,
            })
        elif any(kept):
            counts["one_endpoint_selected"] += 1
        else:
            counts["neither_endpoint_selected"] += 1
    if (
        counts["original_candidate_pairs"] != candidate_meta["candidate_pairs"]
        or counts["both_endpoints_post_cap"]
        != candidate_meta["pairs_with_both_endpoints_kept"]
        or sum(counts[key] for key in (
            "both_endpoints_selected", "one_endpoint_selected",
            "neither_endpoint_selected",
        )) != counts["original_candidate_pairs"]
    ):
        raise ValueError("original candidate pair completeness census mismatch")
    rows.sort(key=lambda row: row["source_record_ordinal"])
    completeness.sort(key=lambda row: row["pair_id"])
    return rows, completeness, counts, {
        "hard_pair_endpoint_membership_sha256": digest,
        "canonical_pair_candidates_sha256": expected_pair_hash,
    }


def _training_views(
    *, roots: dict[str, Path], candidates: list[dict], source_pairs: list[dict],
    completeness: list[dict],
) -> tuple[list[dict], list[dict]]:
    """Authorize only Git-corroborated originals and audit every source pair."""
    by_id = {row["pair_id"]: row for row in candidates}
    good_ids = {row["pair_id"] for row in source_pairs}
    if len(by_id) != len(candidates) or len(good_ids) != len(source_pairs):
        raise ValueError("duplicate original/Git pair ID")
    if not good_ids <= set(by_id):
        raise ValueError("Git corroboration includes non-original pair")
    expected = set()
    for row in source_pairs:
        origin = by_id[row["pair_id"]]
        if (
            row["vulnerable_id"] != origin["vulnerable_id"]
            or row["patched_id"] != origin["patched_id"]
            or row["git_source_pair_corroborated"] is not True
            or row["verification_status"]
            != "dataset_declared_git_source_corroborated"
            or any(row[key] is not True for key in (
                "training_authorized", "ranking_authorized", "hard_pair_authorized"
            ))
            or row["function_identity_verified"] is not False
            or row["independent_patch_semantics_verified"] is not False
        ):
            raise ValueError("Git source pair cannot authorize training")
        expected.update((row["vulnerable_id"], row["patched_id"]))

    # Preserve source label authority instead of inferring roles from G2.
    labels: dict[str, int] = {}
    for row in iter_jsonl(roots["mega_hard"] / "sample_keys.jsonl"):
        sid = row["sample_id"]
        if sid not in expected:
            continue
        if sid in labels or type(row.get("label")) is not int:
            raise ValueError("duplicate/invalid training-pair endpoint label")
        labels[sid] = row["label"]
    if set(labels) != expected:
        raise ValueError("missing training-pair endpoint label")

    train_pairs = []
    for row in sorted(source_pairs, key=lambda item: item["pair_id"]):
        before, after = row["vulnerable_id"], row["patched_id"]
        if labels[before] != 1 or labels[after] != 0:
            raise ValueError("training pair vulnerable/patched role-label mismatch")
        train_pairs.append({
            "pair_id": row["pair_id"],
            "orig_split": "train",
            "vulnerable_id": before,
            "patched_id": after,
            "source_pair_ordinal": by_id[row["pair_id"]]["source_record_ordinal"],
        })

    completed = []
    seen = set()
    for row in completeness:
        pair_id = row["pair_id"]
        if pair_id in seen:
            raise ValueError("duplicate original pair in completeness audit")
        seen.add(pair_id)
        clean = row["both_endpoints_clean"]
        if clean is not (pair_id in by_id):
            raise ValueError("original pair clean-eligibility census mismatch")
        allowed = pair_id in good_ids
        completed.append({
            **row,
            "git_source_corroborated": allowed,
            "train_pair_eligible": allowed,
            "reason_codes": (
                [] if allowed else
                ["not_both_endpoints_clean"] if not clean else
                ["git_source_not_corroborated"]
            ),
        })
    if (
        len(completed) < len(candidates)
        or {row["pair_id"] for row in completed if row["train_pair_eligible"]}
        != good_ids
    ):
        raise ValueError("incomplete authorized pair audit")
    return train_pairs, completed


def _snapshot(
    roots: dict[str, Path],
) -> tuple:
    # Reuse the exact+lineage preflight and *all four* v2 near thresholds'
    # frozen-contract verifier. No new similarity scores are generated here.
    near.verify_existing(roots=roots, output_dir=roots["near_clone"])
    hard, _ = validate_completed_artifact(
        roots["mega_hard"], preflight.INPUT_ARTIFACTS["mega_hard"]
    )
    g2, _ = validate_completed_artifact(
        roots["mega_g2"], preflight.INPUT_ARTIFACTS["mega_g2"]
    )
    pf, _ = validate_completed_artifact(roots["preflight"], preflight.ARTIFACT)
    nc, _ = validate_completed_artifact(roots["near_clone"], near.ARTIFACT)
    selected_census = nc["census"]["sensitivity_by_threshold_milli"][
        str(THRESHOLD_MILLI)
    ]
    if (
        nc["policy"]["candidate_threshold"] != THRESHOLD_MILLI / 1000
        or THRESHOLD_MILLI not in nc["policy"]["sensitivity_thresholds_milli"]
        or nc["scope"]["universal_pool_frozen"] is not False
        or nc["scope"]["training_authorized"] is not False
        or nc["scope"]["ranking_authorized"] is not False
        or pf["scope"]["project_aliases_inferred"] is not False
        or pf["policy"]["quarantine"] != "whole_megavul_g2_family"
    ):
        raise ValueError("upstream exclusion policy cannot authorize the freeze")

    family_of: dict[str, str] = {}
    for row in iter_jsonl(
        roots["mega_g2"] / "sample_family_membership.jsonl"
    ):
        sid, fid = row["sample_id"], row["family_component_id"]
        if (
            not isinstance(sid, str) or not sid
            or not isinstance(fid, str) or not fid
            or sid in family_of
        ):
            raise ValueError("invalid or duplicate closed-world G2 membership")
        family_of[sid] = fid
    if (
        len(family_of) != pf["census"]["mega_post_cap"]
        or len(family_of) != g2["scope"]["closed_world_qualified_samples"]
    ):
        raise ValueError("MegaVul G2 closed-world census mismatch")

    alias_ids = _unique_ids(
        roots["mega_hard"], "same_label_aliases.jsonl", "alias_sample_id"
    )
    conflicts: set[str] = set()
    for row in iter_jsonl(
        roots["mega_hard"] / "conflicting_label_components.jsonl"
    ):
        for sid in row["member_ids"]:
            if sid in conflicts:
                raise ValueError("duplicate sample in conflicting components")
            conflicts.add(sid)
    if (
        not (alias_ids | conflicts) <= family_of.keys()
        or alias_ids & conflicts
        or len(alias_ids) != pf["census"]["mega_hard_aliases"]
        or len(conflicts) != pf["census"]["mega_hard_conflicts"]
        or len(family_of) - len(alias_ids) - len(conflicts)
        != pf["census"]["mega_internal_clean"]
    ):
        raise ValueError("hard-clean sample exclusions mismatch")

    preflight_fids = _unique_ids(
        roots["preflight"], QUARANTINE_FILE, "family_component_id"
    )
    near_fids = _unique_ids(
        roots["near_clone"],
        "newly_quarantined_g2_families_t900.jsonl",
        "family_component_id",
    )
    universe_fids = set(family_of.values())
    if (
        not (preflight_fids | near_fids) <= universe_fids
        or preflight_fids & near_fids
        or len(preflight_fids) != pf["census"]["quarantined_g2_families"]
        or len(near_fids) != selected_census["newly_quarantined_g2_families"]
    ):
        raise ValueError("preflight/near-clone G2 quarantine sets mismatch")

    internal_clean = family_of.keys() - alias_ids - conflicts
    before_near = sum(
        family_of[sid] not in preflight_fids for sid in internal_clean
    )
    excluded_near = sum(
        family_of[sid] in near_fids
        and family_of[sid] not in preflight_fids
        for sid in internal_clean
    )
    if (
        before_near
        != pf["census"]["clean_remaining_before_cross_near_clone"]
        or excluded_near != selected_census["newly_excluded_clean_samples"]
    ):
        raise ValueError("preflight/near-clone clean exclusion census mismatch")

    banned = preflight_fids | near_fids
    ids = sorted(sid for sid in internal_clean if family_of[sid] not in banned)
    if (
        not ids
        or len(ids) != selected_census["remaining_clean_samples"]
        or len(ids) != before_near - excluded_near
    ):
        raise ValueError("frozen universal sample pool census mismatch")
    member_rows = [
        {"sample_id": sid, "family_component_id": family_of[sid]}
        for sid in ids
    ]
    banned_rows = [
        {
            "family_component_id": fid,
            "source": "preflight" if fid in preflight_fids else "near_clone_090",
        }
        for fid in sorted(banned)
    ]

    inputs = {
        "mega_hard": {
            "summary_sha256": sha256_file(roots["mega_hard"] / "summary.json"),
            "aliases_sha256": sha256_file(
                roots["mega_hard"] / "same_label_aliases.jsonl"
            ),
            "conflicts_sha256": sha256_file(
                roots["mega_hard"] / "conflicting_label_components.jsonl"
            ),
            # v4 SSL partition consumes these project/repository keys.
            # This SHA comes from the already validated hard-v1 receipt.
            "ssl_project_sample_keys_sha256": hard["outputs"][
                "sample_keys.jsonl"
            ]["sha256"],
        },
        "mega_g2": {
            "summary_sha256": sha256_file(roots["mega_g2"] / "summary.json"),
            "memberships_sha256": sha256_file(
                roots["mega_g2"] / "sample_family_membership.jsonl"
            ),
        },
        "preflight": {
            "summary_sha256": sha256_file(roots["preflight"] / "summary.json"),
            "quarantined_g2_families_sha256": sha256_file(
                roots["preflight"] / QUARANTINE_FILE
            ),
        },
        "near_clone": {
            "summary_sha256": sha256_file(roots["near_clone"] / "summary.json"),
            "quarantined_t900_sha256": sha256_file(
                roots["near_clone"]
                / "newly_quarantined_g2_families_t900.jsonl"
            ),
        },
    }
    census = {
        "mega_post_cap": len(family_of),
        "mega_internal_clean": len(internal_clean),
        "hard_alias_samples_excluded": len(alias_ids),
        "hard_conflict_samples_excluded": len(conflicts),
        "preflight_quarantined_g2_families": len(preflight_fids),
        "near_clone_090_quarantined_g2_families": len(near_fids),
        "total_quarantined_g2_families": len(banned),
        "preflight_clean_before_near_clone": before_near,
        "additional_near_clone_clean_excluded": excluded_near,
        "universal_clean_samples": len(ids),
        "universal_clean_g2_families": len({family_of[sid] for sid in ids}),
    }
    candidates, completeness, pair_census, pair_identity = _original_pair_candidates(
        roots, hard, set(ids), family_of
    )
    census["before_after_pairs"] = pair_census
    inputs["before_after_pairs"] = pair_identity
    audit, source_pairs, git_counts, git_inputs = selected_evidence(
        roots, candidates
    )
    train_pairs, pair_audit = _training_views(
        roots=roots, candidates=candidates, source_pairs=source_pairs,
        completeness=completeness,
    )
    census["before_after_pairs"]["git_evidence"] = git_counts
    census["before_after_pairs"]["authorized_train_pairs"] = len(train_pairs)
    inputs.update(git_inputs)
    return (
        ids, member_rows, banned_rows, candidates,
        audit, source_pairs, train_pairs, pair_audit, census, inputs,
    )


def _ssl_views(roots: dict[str, Path], ids: list[str],
               membership: list[dict], pairs: list[dict]) -> tuple:
    return ssl_partition(
        ids, membership,
        iter_jsonl(roots["mega_hard"] / "sample_keys.jsonl"), pairs,
    )


def build(*, roots: dict[str, Path], output_dir: Path) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    (ids, membership, banned, candidates, git_audit,
     source_pairs, train_pairs, pair_audit, census, inputs) = _snapshot(roots)
    ssl_train, ssl_valid, ranked, rank_ids, group_audit = _ssl_views(
        roots, ids, membership, train_pairs
    )
    census["ssl_partition"] = {
        "train": len(ssl_train), "valid": len(ssl_valid),
        "connected_groups": len(group_audit),
        "ranking_pairs_retained": len(ranked),
        "ranking_pairs_excluded": len(train_pairs) - len(ranked),
    }
    with resource.staged_resource_artifact(
        output_dir, prefix=".megavul-universal-pool-"
    ) as stage:
        atomic_write_bytes(
            stage / POOL_IDS_FILE,
            "".join(f"{sid}\n" for sid in ids).encode("utf-8"),
        )
        atomic_write_bytes(
            stage / TRAIN_IDS_FILE,
            (stage / POOL_IDS_FILE).read_bytes(),
        )
        outputs = {
            name: {"rows": len(ids), "sha256": sha256_file(stage / name)}
            for name in (POOL_IDS_FILE, TRAIN_IDS_FILE)
        }
        for filename, rows in (
            (POOL_MEMBERSHIP_FILE, membership),
            (QUARANTINE_FILE, banned),
            (PAIR_CANDIDATES_FILE, candidates),
            (VERIFIED_HARD_PAIRS_FILE, []),
            (GIT_PAIR_AUDIT_FILE, git_audit),
            (GIT_SOURCE_PAIRS_FILE, source_pairs),
            (TRAIN_PAIRS_FILE, train_pairs),
            (PAIR_COMPLETENESS_FILE, pair_audit),
        ):
            count, digest = write_jsonl(stage / filename, rows)
            outputs[filename] = {"rows": count, "sha256": digest}
        for filename, values in (
            (SSL_TRAIN_FILE, ssl_train), (SSL_VALID_FILE, ssl_valid),
            (RANK_IDS_FILE, rank_ids),
        ):
            atomic_write_bytes(
                stage / filename,
                "".join(f"{sid}\n" for sid in values).encode("utf-8"),
            )
            outputs[filename] = {
                "rows": len(values), "sha256": sha256_file(stage / filename),
            }
        for filename, rows in (
            (RANK_PAIRS_FILE, ranked), (SSL_GROUP_AUDIT_FILE, group_audit),
        ):
            count, digest = write_jsonl(stage / filename, rows)
            outputs[filename] = {"rows": count, "sha256": digest}
        summary = {
            "schema_version": 4,
            "artifact": ARTIFACT,
            "policy": {
                "name": "megavul_universal_hard_clean_g2_quarantine",
                "version": 4,
                "near_clone_threshold_milli": THRESHOLD_MILLI,
                "near_clone_metric": "exact_token_7_shingle_jaccard",
                "hard_exclusions": [
                    "same_label_aliases", "conflicting_label_components"
                ],
                "cross_dataset_quarantine": [
                    "preflight_exact_lineage_diversevul_project_held_out",
                    "near_clone_v2_exact_jaccard_090",
                ],
                "exclusion_granularity": "whole_g2_family",
                "project_aliases_inferred": False,
                "pair_source": "megavul_original_before_after_candidate_only",
                "git_pair_verification": (
                    "exact_unique_source_occurrences_at_declared_parent_and_fix"
                ),
                "hard_pair_definition": PAIR_DEFINITION,
                "hard_pair_is_not_hard_equivalence": True,
                "independent_patch_semantics_verified": False,
                "assigned_training_role": "train_only_not_official_split",
                "authorized_training_uses": [
                    "structural_pretraining",
                    "dataset_declared_fix_pair_ranking",
                ],
                "validation_and_test_source": "target_protocol_valid_test",
                "ssl_validation_source": "internal_project_repository_g2_holdout",
                "ssl_group_policy": POLICY_NAMESPACE,
                "ssl_valid_target_percent": TARGET_PERCENT,
                "ssl_valid_allowed_percent": [MIN_PERCENT, MAX_PERCENT],
                "ranking_pair_filter": "both_endpoints_in_ssl_train",
                "historical_train_ids_are_universal_not_ssl_train": True,
                "ssl_train_ids_file": SSL_TRAIN_FILE,
                "ssl_valid_ids_file": SSL_VALID_FILE,
                "ranking_train_pairs_file": RANK_PAIRS_FILE,
            },
            "scope": {
                "universal_pool_frozen": True,
                "sample_ids_authoritative": True,
                "eligible_pair_candidates_frozen": True,
                "git_source_pairs_corroborated": True,
                "verified_hard_pairs_frozen": False,
                "training_authorized": True,
                "ranking_authorized": bool(train_pairs),
                "hard_pair_authorized": bool(train_pairs),
                "train_only": True,
                "train_pairs_frozen": True,
                "structural_pretraining_authorized": True,
                "supervised_classification_authorized": False,
                "official_split_inferred": False,
                "soft_g2_family_is_not_hard_equivalence": True,
                "ssl_valid_internal_not_official": True,
                "ranking_pairs_filtered_to_ssl_train": True,
            },
            "census": census, "inputs": inputs, "outputs": outputs,
        }
        provenance = {
            "artifact": ARTIFACT,
            "inputs": inputs,
            "producer_source_sha256": sha256_file(Path(__file__)),
        }
        atomic_write_bytes(stage / "summary.json", pretty_json_bytes(summary))
        atomic_write_bytes(stage / "provenance.json", pretty_json_bytes(provenance))
        atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes({
            "artifact": ARTIFACT,
            "summary_sha256": sha256_file(stage / "summary.json"),
            "provenance_sha256": sha256_file(stage / "provenance.json"),
            "outputs": {name: row["sha256"] for name, row in outputs.items()},
        }))
        verify_existing(roots=roots, output_dir=stage)


def verify_existing(*, roots: dict[str, Path], output_dir: Path) -> None:
    summary, _ = validate_completed_artifact(output_dir, ARTIFACT)
    (ids, membership, banned, candidates, git_audit,
     source_pairs, train_pairs, pair_audit, census, inputs) = _snapshot(roots)
    ssl_train, ssl_valid, ranked, rank_ids, group_audit = _ssl_views(
        roots, ids, membership, train_pairs
    )
    census["ssl_partition"] = {
        "train": len(ssl_train), "valid": len(ssl_valid),
        "connected_groups": len(group_audit),
        "ranking_pairs_retained": len(ranked),
        "ranking_pairs_excluded": len(train_pairs) - len(ranked),
    }
    scope = summary.get("scope", {})
    policy = summary.get("policy", {})
    outputs = summary.get("outputs", {})
    if (
        summary.get("schema_version") != 4
        or summary.get("inputs") != inputs
        or summary.get("census") != census
        or policy != {
            "name": "megavul_universal_hard_clean_g2_quarantine",
            "version": 4,
            "near_clone_threshold_milli": THRESHOLD_MILLI,
            "near_clone_metric": "exact_token_7_shingle_jaccard",
            "hard_exclusions": [
                "same_label_aliases", "conflicting_label_components"
            ],
            "cross_dataset_quarantine": [
                "preflight_exact_lineage_diversevul_project_held_out",
                "near_clone_v2_exact_jaccard_090",
            ],
            "exclusion_granularity": "whole_g2_family",
            "project_aliases_inferred": False,
            "pair_source": "megavul_original_before_after_candidate_only",
            "git_pair_verification": (
                "exact_unique_source_occurrences_at_declared_parent_and_fix"
            ),
            "hard_pair_definition": PAIR_DEFINITION,
            "hard_pair_is_not_hard_equivalence": True,
            "independent_patch_semantics_verified": False,
            "assigned_training_role": "train_only_not_official_split",
            "authorized_training_uses": [
                "structural_pretraining",
                "dataset_declared_fix_pair_ranking",
            ],
            "validation_and_test_source": "target_protocol_valid_test",
            "ssl_validation_source": "internal_project_repository_g2_holdout",
            "ssl_group_policy": POLICY_NAMESPACE,
            "ssl_valid_target_percent": TARGET_PERCENT,
            "ssl_valid_allowed_percent": [MIN_PERCENT, MAX_PERCENT],
            "ranking_pair_filter": "both_endpoints_in_ssl_train",
                "historical_train_ids_are_universal_not_ssl_train": True,
                "ssl_train_ids_file": SSL_TRAIN_FILE,
                "ssl_valid_ids_file": SSL_VALID_FILE,
                "ranking_train_pairs_file": RANK_PAIRS_FILE,
        }
        or scope != {
            "universal_pool_frozen": True,
            "sample_ids_authoritative": True,
            "eligible_pair_candidates_frozen": True,
            "git_source_pairs_corroborated": True,
            "verified_hard_pairs_frozen": False,
            "training_authorized": True,
            "ranking_authorized": bool(train_pairs),
            "hard_pair_authorized": bool(train_pairs),
            "train_only": True,
            "train_pairs_frozen": True,
            "structural_pretraining_authorized": True,
            "supervised_classification_authorized": False,
            "official_split_inferred": False,
            "soft_g2_family_is_not_hard_equivalence": True,
            "ssl_valid_internal_not_official": True,
            "ranking_pairs_filtered_to_ssl_train": True,
        }
        or outputs.get(POOL_IDS_FILE, {}).get("rows") != len(ids)
        or outputs.get(POOL_MEMBERSHIP_FILE, {}).get("rows") != len(membership)
        or outputs.get(QUARANTINE_FILE, {}).get("rows") != len(banned)
        or outputs.get(PAIR_CANDIDATES_FILE, {}).get("rows") != len(candidates)
        or outputs.get(VERIFIED_HARD_PAIRS_FILE, {}).get("rows") != 0
        or outputs.get(GIT_PAIR_AUDIT_FILE, {}).get("rows") != len(git_audit)
        or outputs.get(GIT_SOURCE_PAIRS_FILE, {}).get("rows") != len(source_pairs)
        or outputs.get(TRAIN_IDS_FILE, {}).get("rows") != len(ids)
        or outputs.get(TRAIN_PAIRS_FILE, {}).get("rows") != len(train_pairs)
        or outputs.get(PAIR_COMPLETENESS_FILE, {}).get("rows") != len(pair_audit)
        or outputs.get(SSL_TRAIN_FILE, {}).get("rows") != len(ssl_train)
        or outputs.get(SSL_VALID_FILE, {}).get("rows") != len(ssl_valid)
        or outputs.get(RANK_IDS_FILE, {}).get("rows") != len(rank_ids)
        or outputs.get(RANK_PAIRS_FILE, {}).get("rows") != len(ranked)
        or outputs.get(SSL_GROUP_AUDIT_FILE, {}).get("rows") != len(group_audit)
        or set(outputs) != {
            POOL_IDS_FILE, POOL_MEMBERSHIP_FILE, QUARANTINE_FILE,
            PAIR_CANDIDATES_FILE, VERIFIED_HARD_PAIRS_FILE,
            GIT_PAIR_AUDIT_FILE, GIT_SOURCE_PAIRS_FILE,
            TRAIN_IDS_FILE, TRAIN_PAIRS_FILE, PAIR_COMPLETENESS_FILE,
            SSL_TRAIN_FILE, SSL_VALID_FILE, RANK_IDS_FILE,
            RANK_PAIRS_FILE, SSL_GROUP_AUDIT_FILE,
        }
    ):
        raise ValueError("universal pool frozen contract mismatch")
    contents = (output_dir / POOL_IDS_FILE).read_text(encoding="utf-8")
    if (
        contents != "".join(f"{sid}\n" for sid in ids)
        or (output_dir / TRAIN_IDS_FILE).read_text(encoding="utf-8") != contents
    ):
        raise ValueError("universal clean ID manifest mismatch")
    if (
        list(iter_jsonl(output_dir / POOL_MEMBERSHIP_FILE)) != membership
        or list(iter_jsonl(output_dir / QUARANTINE_FILE)) != banned
        or list(iter_jsonl(output_dir / PAIR_CANDIDATES_FILE)) != candidates
        or list(iter_jsonl(output_dir / VERIFIED_HARD_PAIRS_FILE)) != []
        or list(iter_jsonl(output_dir / GIT_PAIR_AUDIT_FILE)) != git_audit
        or list(iter_jsonl(output_dir / GIT_SOURCE_PAIRS_FILE)) != source_pairs
        or list(iter_jsonl(output_dir / TRAIN_PAIRS_FILE)) != train_pairs
        or list(iter_jsonl(output_dir / PAIR_COMPLETENESS_FILE)) != pair_audit
        or list(iter_jsonl(output_dir / RANK_PAIRS_FILE)) != ranked
        or list(iter_jsonl(output_dir / SSL_GROUP_AUDIT_FILE)) != group_audit
        or (output_dir / SSL_TRAIN_FILE).read_text(encoding="utf-8")
        != "".join(f"{sid}\n" for sid in ssl_train)
        or (output_dir / SSL_VALID_FILE).read_text(encoding="utf-8")
        != "".join(f"{sid}\n" for sid in ssl_valid)
        or (output_dir / RANK_IDS_FILE).read_text(encoding="utf-8")
        != "".join(f"{sid}\n" for sid in rank_ids)
    ):
        raise ValueError("universal pool membership/pair candidate closure mismatch")


def main() -> None:
    parser = argparse.ArgumentParser()
    for name in (
        *preflight.INPUT_ARTIFACTS,
        "mega_effective", "pv_effective", "dv_effective",
        "preflight", "mega_canonical", "pv_canonical", "dv_canonical",
        "near_clone", "git_plan", "git_coverage", "git_direct",
    ):
        parser.add_argument(
            f"--{name.replace('_', '-')}-dir", type=Path, required=True
        )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    roots = {
        name: getattr(args, f"{name}_dir").resolve()
        for name in (
            *preflight.INPUT_ARTIFACTS,
            "mega_effective", "pv_effective", "dv_effective",
            "preflight", "mega_canonical", "pv_canonical", "dv_canonical",
            "near_clone", "git_plan", "git_coverage", "git_direct",
        )
    }
    if args.check_existing:
        verify_existing(roots=roots, output_dir=args.output_dir.resolve())
    else:
        build(roots=roots, output_dir=args.output_dir.resolve())


if __name__ == "__main__":
    main()
