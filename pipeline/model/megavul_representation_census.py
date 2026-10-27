"""MegaVul representation census over the frozen post-cap preclean universe.

The common resource policy fixes the label-blind 576-node cap. Hard-equivalence
sample keys supply original labels, not hard-clean selection. The universal
clean/train-only pool is deliberately NOT an input to census or tokenization.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import (
    atomic_write_bytes,
    iter_jsonl,
    pretty_json_bytes,
    sha256_file,
)
from pipeline.dedup.build_megavul_hard_equivalence import ARTIFACT as HARD_ARTIFACT
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact
from pipeline.dedup.freeze_megavul_common_resource_policy import (
    ARTIFACT as RESOURCE_ARTIFACT,
    FIXED_CAP,
)
from pipeline.joern.qualify_git_authoritative_statement_graphs import (
    ARTIFACT as EFFECTIVE_ARTIFACT,
    target_source_index,
    validate_completed_rows_artifact,
)
from pipeline.model import representation_census_core as core
from pipeline.model import representation_policy_core as policy_core
from pipeline.output_lock import acquire_output_lock

ARTIFACT = {"name": "megavul_representation_census", "version": 2}
UNIVERSE = "MV_post_cap_preclean_v1"
PROTOCOL_SCOPE = "preclean"
TOKENIZER_REPO = policy_core.TOKENIZER_REPO
TOKENIZER_REVISION = policy_core.TOKENIZER_REVISION
EXPECTED_NODE_CAP = policy_core.NODE_CAP


def _load(path: Path) -> dict[str, Any]:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"{path}: JSON object expected")
    return obj


def _validated_resource(root: Path) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate MegaVul cap-v2's input_core manifest (not generic inputs)."""
    summary_path = root / "summary.json"
    prov_path = root / "provenance.json"
    complete_path = root / "_COMPLETE.json"
    summary = _load(summary_path)
    provenance = _load(prov_path)
    complete = _load(complete_path)
    outputs = summary.get("outputs", {})
    expected = {
        "capped_sample_ids.ids",
        "cap_exclusions.jsonl",
        "selected_cap_allocation_smoke.jsonl",
    }
    if (
        summary.get("artifact") != RESOURCE_ARTIFACT
        or provenance.get("artifact") != RESOURCE_ARTIFACT
        or complete.get("artifact") != RESOURCE_ARTIFACT
        or summary.get("schema_version") != 2
        or provenance.get("inputs") != summary.get("input_core")
        or complete.get("summary_sha256") != sha256_file(summary_path)
        or complete.get("provenance_sha256") != sha256_file(prov_path)
        or complete.get("capped_samples") != summary.get("capped_samples")
        or complete.get("selected_common_node_cap")
        != summary.get("selected_common_node_cap")
        or set(outputs) != expected
        or complete.get("outputs")
        != {k: row.get("sha256") for k, row in outputs.items()}
        or not provenance.get("producer_sources")
    ):
        raise ValueError("MegaVul frozen cap artifact/manifest mismatch")
    for name, record in outputs.items():
        if sha256_file(root / name) != record["sha256"]:
            raise ValueError(f"MegaVul frozen cap output checksum mismatch: {name}")
    return summary, {"summary_sha256": sha256_file(summary_path)}


def _inputs(
    *, resource_policy_dir: Path, hard_dir: Path, effective_dir: Path,
    plan: Path,
) -> tuple[
    list[str],
    dict[str, list[dict[str, Any]]],
    dict[str, dict[str, Any]],
    dict[str, Any],
    dict[str, int],
]:
    """Bind full preclean IDs and immutable source labels to graph locators."""
    resource, resource_id = _validated_resource(resource_policy_dir)
    hard, hard_id = validate_completed_artifact(hard_dir, HARD_ARTIFACT)
    effective_id = validate_completed_rows_artifact(effective_dir)
    effective = _load(effective_dir / "summary.json")
    cap_ids_path = resource_policy_dir / "capped_sample_ids.ids"
    key_path = hard_dir / "sample_keys.jsonl"
    effective_file = effective_dir / "sample_results.jsonl"
    plan_sha = sha256_file(plan)
    ids_sha = sha256_file(cap_ids_path)
    quality_sha = sha256_file(effective_dir / "graph_quality.jsonl")
    hard_resource = hard.get("inputs", {}).get("resource_policy", {})
    hard_effective = hard.get("inputs", {}).get("effective_hashes", {})
    if (
        resource.get("selected_common_node_cap") != FIXED_CAP
        or FIXED_CAP != EXPECTED_NODE_CAP
        or resource.get("cap_selection_policy", {}).get("labels_used") is not False
        or resource.get("training_authorized") is not False
        or hard.get("scope", {}).get("qualified_samples") != resource.get("capped_samples")
        or hard.get("scope", {}).get("common_resource_cap_applied") is not True
        or hard_resource.get("artifact") != RESOURCE_ARTIFACT
        or hard_resource.get("selected_common_node_cap") != FIXED_CAP
        or hard_resource.get("cap_selection_policy")
        != resource.get("cap_selection_policy")
        or hard_resource.get("input_core") != resource.get("input_core")
        or hard_resource.get("outputs", {}).get("capped_sample_ids.ids") != ids_sha
        or effective.get("artifact") != EFFECTIVE_ARTIFACT
        or effective.get("model_code_policy") != core.MODEL_CODE_POLICY
        or effective.get("inputs", {}).get("plan_sha256") != plan_sha
        or effective.get("quality_rows_sha256") != quality_sha
        or hard_effective != {
            "graph_quality_sha256": quality_sha,
            "sample_results_sha256": effective_id["rows_sha256"],
            "summary_sha256": effective_id["summary_sha256"],
        }
    ):
        raise ValueError("MegaVul resource/hard/effective preclean contract mismatch")

    ids = core._read_ids(cap_ids_path)
    if (
        not ids
        or ids != sorted(ids)
        or len(ids) != resource["capped_samples"]
        or resource["outputs"]["capped_sample_ids.ids"]["rows"] != len(ids)
        or resource["outputs"]["capped_sample_ids.ids"]["sha256"] != ids_sha
        or hard["outputs"]["sample_keys.jsonl"]["rows"] != len(ids)
    ):
        raise ValueError("MegaVul preclean cap ID universe mismatch")

    labels: dict[str, int] = {}
    key_metadata: dict[str, dict[str, Any]] = {}
    ids_set = set(ids)
    for key in iter_jsonl(key_path):
        sid = key.get("sample_id")
        label = key.get("label")
        if (
            sid not in ids_set
            or sid in labels
            or type(label) is not int
            or label not in (0, 1)
            or key.get("orig_split") is not None
        ):
            raise ValueError("MegaVul preclean hard-key label/ID mismatch")
        labels[sid] = label
        key_metadata[sid] = key
    if set(labels) != ids_set:
        raise ValueError("MegaVul missing hard-key labels")

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen: set[str] = set()
    for row in iter_jsonl(effective_file):
        sid = row.get("sample_id")
        if sid not in ids_set:
            continue
        if sid in seen:
            raise ValueError(f"duplicate MegaVul effective row: {sid}")
        tid = row.get("target_file_id")
        counts = row.get("counts", {})
        if (
            row.get("quality_status") != "qualified"
            or row.get("terminal_status") != "graph_ready"
            or row.get("orig_split") is not None
            or row.get("label") not in (None, labels[sid])
            or row.get("source_revision_id")
            != key_metadata[sid].get("source_revision_id")
            or row.get("statement_graph_hash_v2_sha256")
            != key_metadata[sid].get("statement_graph_hash_v2_sha256")
            or not isinstance(tid, str)
            or not tid
            or type(counts.get("nodes")) is not int
            or not 0 < counts["nodes"] <= FIXED_CAP
            or not isinstance(row.get("graph_payload_sha256"), str)
            or not row["graph_payload_sha256"]
            or not isinstance(row.get("statement_graph_hash_v2_sha256"), str)
            or not row["statement_graph_hash_v2_sha256"]
        ):
            raise ValueError(f"{sid}: invalid qualified graph/preclean identity")
        groups[tid].append({**row, "label": labels[sid], "orig_split": None})
        seen.add(sid)
    if seen != ids_set:
        raise ValueError(
            f"MegaVul preclean graph coverage mismatch: "
            f"missing={len(ids_set - seen)}"
        )
    source_index = target_source_index(plan)
    if not set(groups) <= set(source_index):
        raise ValueError("MegaVul preclean target-file source locator missing")

    sources = {
        "resource_policy": {
            **resource_id,
            "complete_sha256": sha256_file(
                resource_policy_dir / "_COMPLETE.json"
            ),
            "capped_ids_sha256": ids_sha,
        },
        "hard": {
            **hard_id,
            "complete_sha256": sha256_file(hard_dir / "_COMPLETE.json"),
            "sample_keys_sha256": sha256_file(key_path),
        },
        "effective": {
            "rows_sha256": effective_id["rows_sha256"],
            "summary_sha256": effective_id["summary_sha256"],
            "quality_rows_sha256": sha256_file(
                effective_dir / "graph_quality.jsonl"
            ),
        },
        "plan_sha256": plan_sha,
    }
    return ids, groups, source_index, sources, dict(
        sorted(Counter(str(label) for label in labels.values()).items())
    )


def build(
    *, resource_policy_dir: Path, hard_dir: Path, effective_dir: Path,
    plan: Path, direct_cache_root: Path, history_cache_root: Path,
    artifact_root: Path, base_graph_root: Path, tokenizer_dir: Path,
    output_dir: Path, workers: int = 2, shard_count: int = 64,
    base_shards: int = 128, git_timeout: int = 120,
) -> None:
    if min(workers, shard_count, base_shards, git_timeout) <= 0:
        raise ValueError("workers/shards/git-timeout must be positive")
    if workers > 8:
        raise ValueError("MegaVul representation census workers capped at 8")
    if (output_dir / "_COMPLETE.json").exists() or output_dir.is_symlink():
        raise FileExistsError(f"completed/symlinked artifact immutable: {output_dir}")

    ids, groups, source_index, sources, labels = _inputs(
        resource_policy_dir=resource_policy_dir,
        hard_dir=hard_dir,
        effective_dir=effective_dir,
        plan=plan,
    )
    tokenizer = core._tokenizer_identity(
        tokenizer_dir, repo_id=TOKENIZER_REPO, revision=TOKENIZER_REVISION
    )
    identity = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "processing_contract": core.PROCESSING_CONTRACT,
        "universe": UNIVERSE,
        "protocol_scope": PROTOCOL_SCOPE,
        "sample_count": len(ids),
        "universe_ids_sha256": sources["resource_policy"]["capped_ids_sha256"],
        "upstream": sources,
        "tokenizer": tokenizer,
        "model_code_policy": core.MODEL_CODE_POLICY,
        "shard_policy": core.SHARD_POLICY,
        "shard_count": shard_count,
        "base_graph_shards": base_shards,
        "git_timeout_seconds": git_timeout,
    }
    lock = acquire_output_lock(output_dir)
    try:
        rows, outputs = core.materialize_census_shards(
            output_dir=output_dir,
            identity=identity,
            groups=groups,
            expected_ids=ids,
            source_index=source_index,
            direct_cache_root=direct_cache_root,
            history_cache_root=history_cache_root,
            artifact_root=artifact_root,
            base_graph_root=base_graph_root,
            tokenizer_dir=tokenizer_dir,
            base_shards=base_shards,
            git_timeout=git_timeout,
            workers=workers,
            shard_count=shard_count,
            progress_name="MegaVul preclean representation census",
        )
        if (
            [row["sample_id"] for row in rows] != ids
            or any(row["orig_split"] is not None for row in rows)
            or Counter(str(row["label"]) for row in rows) != Counter(labels)
        ):
            raise ValueError("MegaVul merged census ID/split/label mismatch")
        summary = core._build_summary(
            rows,
            tokenizer_identity=tokenizer,
            universe_name=UNIVERSE,
            protocol_scope=PROTOCOL_SCOPE,
            universe_ids_sha256=identity["universe_ids_sha256"],
            effective_rows_sha256=sources["effective"]["rows_sha256"],
            effective_summary_sha256=sources["effective"]["summary_sha256"],
            effective_complete_sha256="",
            protocol_summary_sha256=sources["resource_policy"]["summary_sha256"],
            protocol_complete_sha256="",
            plan_sha256=sources["plan_sha256"],
            shard_count=shard_count,
            outputs=outputs,
            artifact=ARTIFACT,
        )
        if (
            summary["scope"]["samples"] != len(ids)
            or summary["scope"]["splits"] != {"None": len(ids)}
            or summary["scope"]["labels"] != labels
            or summary["tokenizer_census"]["content_token_lengths"]["nodes"]
            != summary["scope"]["nodes"]
        ):
            raise ValueError("MegaVul unsplit/tokenizer census mismatch")
        summary["inputs"].pop("effective_complete_sha256")
        summary["inputs"].pop("protocol_complete_sha256")
        summary["inputs"]["resource_policy"] = sources["resource_policy"]
        summary["inputs"]["hard"] = sources["hard"]
        summary["preclean"] = {
            "common_node_cap": FIXED_CAP,
            "label_blind_census": True,
            "official_splits": False,
            "clean_selection_applied": False,
            "training_authorized": False,
        }
        atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
        provenance = {
            "artifact": ARTIFACT,
            "processing_contract": core.PROCESSING_CONTRACT,
            "inputs": sources,
            "completed_upstream_sha256": {
                "resource_policy": sources["resource_policy"]["complete_sha256"],
                "hard": sources["hard"]["complete_sha256"],
                "effective": effective_id_sha(effective_dir),
            },
            "producer_sources": {
                "megavul_representation_census.py": sha256_file(Path(__file__)),
                "representation_census_core.py": sha256_file(Path(core.__file__)),
            },
        }
        atomic_write_bytes(
            output_dir / "provenance.json", pretty_json_bytes(provenance)
        )
        core.publish_completed_census(output_dir, ARTIFACT)
    finally:
        lock.close()


def effective_id_sha(effective_dir: Path) -> str:
    return sha256_file(effective_dir / "_COMPLETE.json")


def verify(output_dir: Path) -> None:
    core.verify_completed_census(output_dir, ARTIFACT)
    summary = _load(output_dir / "summary.json")
    identity = _load(output_dir / "run_identity.json")
    if (
        summary.get("scope", {}).get("universe") != UNIVERSE
        or summary["scope"].get("protocol_scope") != PROTOCOL_SCOPE
        or summary["scope"].get("splits")
        != {"None": identity.get("sample_count")}
        or summary.get("preclean") != {
            "common_node_cap": FIXED_CAP,
            "label_blind_census": True,
            "official_splits": False,
            "clean_selection_applied": False,
            "training_authorized": False,
        }
        or identity.get("universe_ids_sha256")
        != summary.get("inputs", {}).get("universe_ids_sha256")
        or summary["inputs"].get("resource_policy")
        != identity.get("upstream", {}).get("resource_policy")
        or summary["inputs"].get("hard")
        != identity.get("upstream", {}).get("hard")
    ):
        raise ValueError("MegaVul completed preclean scope/input mismatch")


def check_existing(
    *, output_dir: Path, resource_policy_dir: Path, hard_dir: Path,
    effective_dir: Path, plan: Path,
) -> None:
    verify(output_dir)
    ids, _, _, sources, labels = _inputs(
        resource_policy_dir=resource_policy_dir,
        hard_dir=hard_dir,
        effective_dir=effective_dir,
        plan=plan,
    )
    identity = _load(output_dir / "run_identity.json")
    summary = _load(output_dir / "summary.json")
    if (
        identity["sample_count"] != len(ids)
        or identity["universe_ids_sha256"]
        != sources["resource_policy"]["capped_ids_sha256"]
        or identity["upstream"] != sources
        or summary["scope"]["labels"] != labels
    ):
        raise ValueError("MegaVul census upstream input drift")


def main() -> None:
    parser = argparse.ArgumentParser()
    for name in (
        "resource_policy", "hard", "effective", "plan", "direct_cache_root",
        "history_cache_root", "artifact_root", "base_graph_root", "tokenizer",
    ):
        flag = "--" + name.replace("_", "-")
        if name in ("resource_policy", "hard", "effective", "tokenizer"):
            flag += "-dir"
        parser.add_argument(flag, type=Path, dest=name)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--shards", type=int, default=64)
    parser.add_argument("--base-graph-shards", type=int, default=128)
    parser.add_argument("--git-timeout-seconds", type=int, default=120)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    output = args.output_dir.resolve()
    if args.verify:
        verify(output)
        print("MegaVul preclean representation census: PASS")
        return
    required = ("resource_policy", "hard", "effective", "plan")
    missing = [name for name in required if getattr(args, name) is None]
    if missing:
        parser.error("missing required upstream inputs: " + ", ".join(missing))
    base = {
        "resource_policy_dir": args.resource_policy.resolve(),
        "hard_dir": args.hard.resolve(),
        "effective_dir": args.effective.resolve(),
        "plan": args.plan.resolve(),
        "output_dir": output,
    }
    if args.check_existing:
        check_existing(**base)
        print("MegaVul preclean census upstream compatibility: PASS")
        return
    needed = (
        "direct_cache_root", "history_cache_root", "artifact_root",
        "base_graph_root", "tokenizer",
    )
    missing = [name for name in needed if getattr(args, name) is None]
    if missing:
        parser.error("missing build inputs: " + ", ".join(missing))
    build(
        **base,
        direct_cache_root=args.direct_cache_root.resolve(),
        history_cache_root=args.history_cache_root.resolve(),
        artifact_root=args.artifact_root.resolve(),
        base_graph_root=args.base_graph_root.resolve(),
        tokenizer_dir=args.tokenizer.resolve(),
        workers=args.workers,
        shard_count=args.shards,
        base_shards=args.base_graph_shards,
        git_timeout=args.git_timeout_seconds,
    )


if __name__ == "__main__":
    main()
