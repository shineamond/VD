from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl

ARTIFACT = {"name": "primevul_protocol_pools", "version": 5}
_REQUIRED_EFFECTIVE = {"name": "git_authoritative_statement_graphs_effective", "version": 10}
_REQUIRED_HARD = {"name": "primevul_hard_equivalence", "version": 4}
_REQUIRED_FAMILY = {"name": "primevul_final_function_family_relations", "version": 1}
_REQUIRED_RESOURCE = {"name": "primevul_common_resource_policy", "version": 3}


def _validate(root: Path, artifact: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    sp, cp = root / "summary.json", root / "_COMPLETE.json"
    s, c = json.loads(sp.read_text()), json.loads(cp.read_text())
    if s.get("artifact") != artifact:
        raise ValueError(f"artifact mismatch: {root}")
    ssha = sha256_file(sp)
    if c.get("summary_sha256") != ssha:
        raise ValueError(f"completion mismatch: {root}")
    for name, expected in (c.get("outputs") or {}).items():
        p = root / name
        if not p.is_file() or sha256_file(p) != expected:
            raise ValueError(f"output hash mismatch: {p}")
    return s, {"summary_sha256": ssha, "complete_sha256": sha256_file(cp)}


def _write_ids(path: Path, ids: list[str]) -> tuple[int, str]:
    payload = "".join(f"{sample_id}\n" for sample_id in ids).encode("utf-8")
    atomic_write_bytes(path, payload)
    return len(ids), sha256_file(path)


def build(
    *,
    effective_dir: Path,
    resource_dir: Path,
    hard_dir: Path,
    family_dir: Path,
    canonical_root: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)

    from pipeline.dedup import common_resource_policy_core as resource_core
    from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact

    resource_summary, resource_hashes = _validate(resource_dir, _REQUIRED_RESOURCE)
    hard_summary, hard_hashes = validate_completed_artifact(hard_dir, _REQUIRED_HARD)
    family_summary, family_hashes = validate_completed_artifact(
        family_dir, _REQUIRED_FAMILY
    )
    cap = resource_summary["selected_common_node_cap"]
    if (
        hard_summary.get("scope", {}).get("qualified_samples")
        != resource_summary["capped_samples"]
        or family_summary.get("scope", {}).get("closed_world_qualified_samples")
        != resource_summary["capped_samples"]
    ):
        raise ValueError("cap/hard/G2 closed-world mismatch")

    # Effective universe and official metadata.
    esp, ecp, erp = effective_dir / "summary.json", effective_dir / "_COMPLETE.json", effective_dir / "sample_results.jsonl"
    es, ec = json.loads(esp.read_text()), json.loads(ecp.read_text())
    rows_sha = sha256_file(erp)
    if es.get("artifact") != _REQUIRED_EFFECTIVE or es.get("rows_sha256") != rows_sha or ec.get("rows_sha256") != rows_sha:
        raise ValueError("effective integrity mismatch")
    effective = {}
    for row in iter_jsonl(erp):
        if row.get("quality_status") == "qualified" and row.get("terminal_status") == "graph_ready":
            effective[row["sample_id"]] = {
                "label": row["label"],
                "orig_split": row["orig_split"],
                "nodes": row["counts"]["nodes"],
            }

    preclean, resource_identity = resource_core.load_closed_resource_universe(
        resource_dir, expected_artifact=_REQUIRED_RESOURCE,
        effective_ids=set(effective),
    )
    if not preclean <= set(effective):
        raise ValueError("resource policy contains IDs outside effective universe")
    if len(preclean) != resource_summary.get("capped_samples"):
        raise ValueError("resource policy capped-ID count mismatch")
    alias_rows = list(iter_jsonl(hard_dir / "same_label_aliases.jsonl"))
    conflict_rows = list(iter_jsonl(hard_dir / "conflicting_label_components.jsonl"))
    cross_rows = list(iter_jsonl(family_dir / "cross_split_components.jsonl"))
    # Already frozen hard aliases/conflicts and G2 cross-split families are
    # authoritative. Never recreate these decisions from hashes here.
    if len({row["alias_sample_id"] for row in alias_rows}) != len(alias_rows):
        raise ValueError("duplicate hard alias")
    hard_samples = {}
    for row in iter_jsonl(hard_dir / "sample_keys.jsonl"):
        sid = row["sample_id"]
        if sid in hard_samples:
            raise ValueError("duplicate hard sample")
        hard_samples[sid] = row
    if set(hard_samples) != preclean:
        raise ValueError("hard sample universe mismatch")
    for alias in alias_rows:
        sid = alias["alias_sample_id"]
        original = hard_samples[sid]
        if (
            original["mixed_label_hard_equivalence"]
            or original["hard_equivalence_representative_sample_id"]
            != alias["representative_sample_id"]
            or original["hard_equivalence_component_id"]
            != alias["component_id"]
        ):
            raise ValueError("hard alias decision mismatch")
    for conflict in conflict_rows:
        for sid in conflict["member_ids"]:
            if (
                not hard_samples[sid]["mixed_label_hard_equivalence"]
                or hard_samples[sid]["hard_equivalence_component_id"]
                != conflict["component_id"]
            ):
                raise ValueError("hard conflict decision mismatch")
    families = {}
    component_rows = {}
    for row in iter_jsonl(family_dir / "family_components.jsonl"):
        cid, members = row["family_component_id"], row["member_ids"]
        if (
            cid in component_rows
            or not members or members != sorted(set(members))
            or row.get("size") != len(members)
            or type(row.get("cross_split")) is not bool
        ):
            raise ValueError("invalid G2 component")
        component_rows[cid] = row
        for sid in members:
            if sid in families:
                raise ValueError("duplicate G2 family sample")
            families[sid] = cid
    if (
        set(families) != preclean
        or len(component_rows)
        != family_summary["final_family_census"]["components"]
    ):
        raise ValueError("G2 family universe/census mismatch")
    hard_family = {}
    for sid, row in hard_samples.items():
        component = row["hard_equivalence_component_id"]
        previous = hard_family.setdefault(component, families[sid])
        if previous != families[sid]:
            raise ValueError("hard equivalence spans G2 families")
    expected_cross = {
        cid for cid, row in component_rows.items() if row["cross_split"]
    }
    seen_cross = set()
    for row in cross_rows:
        cid = row["family_component_id"]
        if (
            cid in seen_cross
            or cid not in expected_cross
            or row["member_ids"] != component_rows[cid]["member_ids"]
            or row["size"] != len(row["member_ids"])
        ):
            raise ValueError("invalid G2 cross-split component")
        seen_cross.add(cid)
        for sid in row["member_ids"]:
            if families[sid] != cid:
                raise ValueError("cross-split family membership mismatch")
    if seen_cross != expected_cross:
        raise ValueError("incomplete G2 cross-split exclusion coverage")
    aliases = {row["alias_sample_id"] for row in alias_rows}
    conflicts = {sid for row in conflict_rows for sid in row["member_ids"]}
    cross_family = {sid for row in cross_rows for sid in row["member_ids"]}
    for group in (aliases, conflicts, cross_family):
        if not group <= preclean:
            raise ValueError("clean exclusion outside preclean")

    clean = preclean - aliases - conflicts - cross_family
    # These labels/splits are already frozen by the completed J4 effective
    # artifact. Publishing their authorized projection avoids a second read
    # of the original canonical adapter in model-facing role producers.
    for sid in preclean:
        item = effective[sid]
        if (
            item["orig_split"] not in {"train", "valid", "test"}
            or type(item["label"]) is not int
            or item["label"] not in (0, 1)
        ):
            raise ValueError(f"invalid frozen PrimeVul protocol metadata: {sid}")

    exclusions: list[dict[str, Any]] = []
    for sid in sorted(set(effective) - preclean):
        exclusions.append({
            "sample_id": sid,
            "stage": "preclean",
            "reason_codes": ["common_node_cap_exceeded"],
            "nodes": effective[sid]["nodes"],
            **effective[sid],
        })
    for sid in sorted(preclean - clean):
        reasons = []
        if sid in aliases:
            reasons.append("same_label_hard_equivalence_alias")
        if sid in conflicts:
            reasons.append("conflicting_label_hard_equivalence")
        if sid in cross_family:
            reasons.append("cross_split_function_family")
        exclusions.append({
            "sample_id": sid,
            "stage": "clean",
            "reason_codes": reasons,
            "nodes": effective[sid]["nodes"],
            **effective[sid],
        })

    def breakdown(ids: set[str]) -> dict[str, Any]:
        return {
            "samples": len(ids),
            "splits": dict(sorted(Counter(effective[sid]["orig_split"] for sid in ids).items())),
            "labels": dict(sorted(Counter(str(effective[sid]["label"]) for sid in ids).items())),
            "split_labels": {
                split: dict(sorted(Counter(str(effective[sid]["label"]) for sid in ids if effective[sid]["orig_split"] == split).items()))
                for split in ("train", "valid", "test")
            },
        }

    # Pair completeness across all official pair manifests; clean test view is required.
    manifest_path = canonical_root / "adapter_manifest.json"
    manifest = json.loads(manifest_path.read_text())
    pair_input_hashes = {}
    pair_completeness = []
    clean_pairs_by_split: dict[str, list[dict[str, Any]]] = {"train": [], "valid": [], "test": []}

    def endpoint_reasons(sid: str) -> list[str]:
        if sid not in effective:
            return ["not_j4_v6_qualified"]
        if sid not in preclean:
            return ["common_node_cap_exceeded"]
        reasons = []
        if sid in aliases:
            reasons.append("same_label_hard_equivalence_alias")
        if sid in conflicts:
            reasons.append("conflicting_label_hard_equivalence")
        if sid in cross_family:
            reasons.append("cross_split_function_family")
        return reasons

    for split in ("train", "valid", "test"):
        rec = manifest["pairs"][split]
        pp = canonical_root / rec["path"]
        psha = sha256_file(pp)
        if psha != rec["sha256"]:
            raise ValueError(f"pair input SHA mismatch: {split}")
        pair_input_hashes[split] = psha
        for pair in iter_jsonl(pp):
            v, p = pair["vulnerable_id"], pair["patched_id"]
            vr, pr = endpoint_reasons(v), endpoint_reasons(p)
            eligible = not vr and not pr
            pair_completeness.append({
                "pair_id": pair["pair_id"],
                "orig_split": split,
                "vulnerable_id": v,
                "patched_id": p,
                "vulnerable_reason_codes": vr,
                "patched_reason_codes": pr,
                "clean_pair": eligible,
            })
            if eligible:
                clean_pairs_by_split[split].append({
                    "pair_id": pair["pair_id"],
                    "orig_split": split,
                    "vulnerable_id": v,
                    "patched_id": p,
                    "source_pair_ordinal": pair.get("source_pair_ordinal"),
                })

    for rows in clean_pairs_by_split.values():
        rows.sort(key=lambda row: row["pair_id"])
    pair_completeness.sort(key=lambda row: row["pair_id"])

    from pipeline.dedup import cpu_tensor_resource_core as cpu_core

    with cpu_core.staged_resource_artifact(
        output_dir, prefix=".primevul-protocol-pools-"
    ) as stage:
        outputs: dict[str, dict[str, Any]] = {}

        for name, ids in (
            ("PV_official_preclean_v1.ids", sorted(preclean)),
            ("PV_official_clean_v1.ids", sorted(clean)),
        ):
            count, digest = _write_ids(stage / name, ids)
            outputs[name] = {"rows": count, "sha256": digest, "format": "one_sample_id_per_line"}

        for scope, members in (("clean", clean), ("preclean", preclean)):
            for split in ("train", "valid", "test"):
                selected = sorted(
                    sid for sid in members if effective[sid]["orig_split"] == split
                )
                name = f"PV_{scope}_{split}_v1.ids"
                count, digest = _write_ids(stage / name, selected)
                outputs[name] = {
                    "rows": count, "sha256": digest,
                    "format": "one_sample_id_per_line",
                }
                if split == "test" or scope != "clean":
                    continue
                label_name = f"PV_clean_{split}_v1.labels.jsonl"
                label_rows = [
                    {"sample_id": sid, "label": effective[sid]["label"]}
                    for sid in selected
                ]
                label_count, label_sha = write_jsonl(
                    stage / label_name, label_rows
                )
                outputs[label_name] = {
                    "rows": label_count, "sha256": label_sha, "format": "jsonl",
                }

        count, digest = write_jsonl(stage / "PV_paired_test_clean_v1.pairs", clean_pairs_by_split["test"])
        outputs["PV_paired_test_clean_v1.pairs"] = {"rows": count, "sha256": digest, "format": "jsonl"}

        # Extra auditable train/valid pair views; test remains the minimum named spec artifact.
        for split in ("train", "valid"):
            name = f"PV_paired_{split}_clean_v1.pairs"
            count, digest = write_jsonl(stage / name, clean_pairs_by_split[split])
            outputs[name] = {"rows": count, "sha256": digest, "format": "jsonl"}

        for name, rows in (
            ("exclusions.jsonl", exclusions),
            ("paired_completeness.jsonl", pair_completeness),
        ):
            count, digest = write_jsonl(stage / name, rows)
            outputs[name] = {"rows": count, "sha256": digest}

        excluded_clean = preclean - clean
        reason_counts = Counter(reason for row in exclusions if row["stage"] == "clean" for reason in row["reason_codes"])
        pair_status = Counter()
        for row in pair_completeness:
            if row["clean_pair"]:
                pair_status[f"{row['orig_split']}:clean"] += 1
            else:
                pair_status[f"{row['orig_split']}:ineligible"] += 1

        summary = {
            "schema_version": 2,
            "artifact": ARTIFACT,
            "protocol": {
                "name": "PrimeVul official commit-disjoint split",
                "official_ids_moved_between_splits": False,
                "common_node_cap": cap,
                "preclean_definition": "J4-v6 qualified graph-ready intersect common node cap",
                "clean_definition": "preclean minus same-label hard aliases, hard-label conflicts, and complete cross-split final function-family components",
            },
            "preclean": breakdown(preclean),
            "clean": breakdown(clean),
            "clean_exclusions": {
                "unique_samples": len(excluded_clean),
                "reason_counts_nonexclusive": dict(sorted(reason_counts.items())),
                "same_label_alias_samples": len(aliases),
                "hard_conflict_samples": len(conflicts),
                "cross_split_family_samples": len(cross_family),
            },
            "cap_exclusions": {
                "samples": len(set(effective) - preclean),
                "breakdown": breakdown(set(effective) - preclean),
            },
            "pairs": {
                "input_pairs": len(pair_completeness),
                "clean_pairs_by_split": {split: len(rows) for split, rows in clean_pairs_by_split.items()},
                "status_counts": dict(sorted(pair_status.items())),
            },
            "inputs": {
                "effective_rows_sha256": rows_sha,
                "effective_summary_sha256": sha256_file(esp),
                "resource": resource_identity,
                "hard_equivalence": hard_hashes,
                "final_family": family_hashes,
                "canonical_adapter_manifest_sha256": sha256_file(manifest_path),
                "pair_input_sha256": pair_input_hashes,
            },
            "outputs": outputs,
        }
        provenance = {
            "artifact": ARTIFACT,
            "inputs": summary["inputs"],
            "producer_source_sha256": sha256_file(Path(__file__)),
        }
        atomic_write_bytes(stage / "summary.json", pretty_json_bytes(summary))
        atomic_write_bytes(stage / "provenance.json", pretty_json_bytes(provenance))
        atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes({
            "artifact": ARTIFACT,
            "provenance_sha256": sha256_file(stage / "provenance.json"),
            "common_node_cap": cap,
            "preclean_samples": len(preclean),
            "clean_samples": len(clean),
            "summary_sha256": sha256_file(stage / "summary.json"),
            "outputs": {k: v["sha256"] for k, v in sorted(outputs.items())},
        }))

        validate_completed_artifact(stage, ARTIFACT)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--effective-dir", type=Path, required=True)
    ap.add_argument("--resource-dir", type=Path, required=True)
    ap.add_argument("--hard-dir", type=Path, required=True)
    ap.add_argument("--family-dir", type=Path, required=True)
    ap.add_argument("--canonical-root", type=Path, required=True)
    ap.add_argument("--output-dir", type=Path, required=True)
    a = ap.parse_args()
    build(
        effective_dir=a.effective_dir.resolve(),
        resource_dir=a.resource_dir.resolve(),
        hard_dir=a.hard_dir.resolve(),
        family_dir=a.family_dir.resolve(),
        canonical_root=a.canonical_root.resolve(),
        output_dir=a.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
