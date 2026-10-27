"""DiverseVul representation census over the single frozen preclean universe."""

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
from pipeline.dedup.audit_diversevul_family_split import (
    _REQUIRED_HARD as HARD,
    _load_hard,
)
from pipeline.dedup.audit_diversevul_project_identity import _pool_ids
from pipeline.dedup.freeze_diversevul_family_pools import ARTIFACT as FAMILY_POOLS
from pipeline.dedup.freeze_diversevul_project_pools import ARTIFACT as PROJECT_POOLS
from pipeline.dedup.diversevul_dedup_common import (
    load_canonical_metadata,
    validate_completed_artifact,
)
from pipeline.joern.qualify_git_authoritative_statement_graphs import (
    ARTIFACT as EFFECTIVE,
    target_source_index,
    validate_completed_rows_artifact,
)
from pipeline.model import representation_census_core as core
from pipeline.model import representation_policy_core as policy_core
from pipeline.output_lock import acquire_output_lock

ARTIFACT = {"name": "diversevul_representation_census", "version": 4}
TOKENIZER_REPO = policy_core.TOKENIZER_REPO
TOKENIZER_REVISION = policy_core.TOKENIZER_REVISION
UNIVERSE = "DV_preclean_qualified_v1"
PROTOCOL_SCOPE = "preclean"
SHARD_POLICY = core.SHARD_POLICY


def _inputs(
    *,
    canonical_root: Path,
    hard_dir: Path,
    family_pools_dir: Path,
    project_pools_dir: Path,
    effective_dir: Path,
    plan: Path,
) -> tuple[
    list[str], dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, Any]
]:
    hard_summary, hard_identity = validate_completed_artifact(hard_dir, HARD)
    family_summary, family_identity = validate_completed_artifact(
        family_pools_dir, FAMILY_POOLS
    )
    project_summary, project_identity = validate_completed_artifact(
        project_pools_dir, PROJECT_POOLS
    )
    effective_info = validate_completed_rows_artifact(effective_dir)
    effective_summary = json.loads((effective_dir / "summary.json").read_text())
    effective_complete = json.loads((effective_dir / "_COMPLETE.json").read_text())
    if (
        effective_summary.get("artifact") != EFFECTIVE
        or effective_complete.get("artifact") != EFFECTIVE
    ):
        raise ValueError(
            "DiverseVul requires completed effective graph artifact version 10"
        )
    if (
        effective_summary.get("model_code_policy") != core.MODEL_CODE_POLICY
        or effective_summary.get("inputs", {}).get("plan_sha256") != sha256_file(plan)
        or effective_summary.get("quality_rows_sha256")
        != sha256_file(effective_dir / "graph_quality.jsonl")
    ):
        raise ValueError(
            "DiverseVul effective model-code/source-plan integrity mismatch"
        )
    if (
        family_summary.get("inputs", {}).get("hard", {}).get("summary_sha256")
        != hard_identity["summary_sha256"]
        or project_summary.get("inputs", {}).get("hard", {}).get("summary_sha256")
        != hard_identity["summary_sha256"]
        or project_summary.get("inputs", {})
        .get("frozen_family_pools", {})
        .get("summary_sha256")
        != family_identity["summary_sha256"]
        or family_summary.get("scope", {}).get("clean_pool_frozen") is not True
        or project_summary.get("scope", {}).get("clean_pool_frozen") is not True
        or hard_summary.get("scope", {}).get("clean_pool_frozen") is not False
    ):
        raise ValueError("hard/family/project frozen pool identity mismatch")

    universe_ids = _pool_ids(family_pools_dir / "DV_family_preclean_v1.ids")
    if (
        universe_ids != _pool_ids(project_pools_dir / "DV_project_preclean_v1.ids")
        or len(universe_ids) != hard_summary["scope"]["qualified_samples"]
    ):
        raise ValueError("DiverseVul preclean universes differ")
    sample_info, census = _load_hard(hard_dir)
    if (
        universe_ids != sorted(sample_info)
        or census != family_summary["hard_clean_census"]
        or census != project_summary["hard_clean_census"]
    ):
        raise ValueError("DiverseVul preclean/hard membership mismatch")

    # Both protocols are subsets of this one sample/graph universe. Census is
    # independent of the split labels and must never fit per-protocol features.
    family_clean = set(_pool_ids(family_pools_dir / "DV_family_clean_v1.ids"))
    project_clean = set(_pool_ids(project_pools_dir / "DV_project_clean_v1.ids"))
    if (
        family_clean != {sid for sid, (_, eligible) in sample_info.items() if eligible}
        or not project_clean.issubset(family_clean)
        or len(project_clean) != project_summary["project_census"]["clean_samples"]
    ):
        raise ValueError("frozen clean pools are inconsistent with census universe")

    metadata, canonical_hashes = load_canonical_metadata(
        canonical_root, set(universe_ids)
    )
    if any(
        metadata[sid]["label"] != sample_info[sid][0]
        or metadata[sid]["orig_split"] is not None
        for sid in universe_ids
    ):
        raise ValueError("canonical/hard labels or unsplit identity mismatch")

    universe_rows = {}
    for row in iter_jsonl(effective_dir / "sample_results.jsonl"):
        sid = row.get("sample_id")
        if sid not in sample_info:
            continue
        if sid in universe_rows:
            raise ValueError(f"duplicate effective preclean ID: {sid}")
        if (
            row.get("quality_status") != "qualified"
            or row.get("terminal_status") != "graph_ready"
            or row.get("orig_split") is not None
        ):
            raise ValueError(f"preclean ID lacks qualified Statement Graph: {sid}")
        if row.get("label") not in (None, sample_info[sid][0]):
            raise ValueError(f"effective/hard label mismatch: {sid}")
        tid = row.get("target_file_id")
        if not isinstance(tid, str) or not tid:
            raise ValueError(f"preclean ID missing target file: {sid}")
        universe_rows[sid] = {
            **row,
            "label": sample_info[sid][0],
            "orig_split": None,
        }
    if set(universe_rows) != set(universe_ids):
        raise ValueError(
            "qualified universe/effective coverage mismatch "
            f"missing={len(set(universe_ids) - set(universe_rows))}"
        )

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for sid in universe_ids:
        row = universe_rows[sid]
        groups[row["target_file_id"]].append(row)
    source_index = target_source_index(plan)
    if set(groups) - set(source_index):
        raise ValueError("DiverseVul target-file source locators missing from plan")

    provenance = {
        "canonical": canonical_hashes,
        "hard": hard_identity,
        "family_pools": {
            **family_identity,
            "preclean_ids_sha256": sha256_file(
                family_pools_dir / "DV_family_preclean_v1.ids"
            ),
            "clean_ids_sha256": sha256_file(
                family_pools_dir / "DV_family_clean_v1.ids"
            ),
        },
        "project_pools": {
            **project_identity,
            "preclean_ids_sha256": sha256_file(
                project_pools_dir / "DV_project_preclean_v1.ids"
            ),
            "clean_ids_sha256": sha256_file(
                project_pools_dir / "DV_project_clean_v1.ids"
            ),
        },
        "effective": {
            "rows_sha256": effective_info["rows_sha256"],
            "summary_sha256": effective_info["summary_sha256"],
            "quality_rows_sha256": sha256_file(effective_dir / "graph_quality.jsonl"),
        },
        "effective_artifact": EFFECTIVE,
        "plan_sha256": sha256_file(plan),
    }
    return universe_ids, groups, source_index, provenance


def build(
    *,
    canonical_root: Path,
    hard_dir: Path,
    family_pools_dir: Path,
    project_pools_dir: Path,
    effective_dir: Path,
    plan: Path,
    direct_cache_root: Path,
    history_cache_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    tokenizer_dir: Path,
    output_dir: Path,
    workers: int = 2,
    shard_count: int = 64,
    base_shards: int = 128,
    git_timeout: int = 120,
) -> None:
    if any(value <= 0 for value in (workers, shard_count, base_shards, git_timeout)):
        raise ValueError("workers/shards/git-timeout must be positive")
    if (output_dir / "_COMPLETE.json").exists():
        raise FileExistsError(f"completed DiverseVul census is immutable: {output_dir}")

    universe_ids, groups, source_index, sources = _inputs(
        canonical_root=canonical_root,
        hard_dir=hard_dir,
        family_pools_dir=family_pools_dir,
        project_pools_dir=project_pools_dir,
        effective_dir=effective_dir,
        plan=plan,
    )
    tokenizer_identity = core._tokenizer_identity(
        tokenizer_dir, repo_id=TOKENIZER_REPO, revision=TOKENIZER_REVISION
    )
    identity = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "processing_contract": core.PROCESSING_CONTRACT,
        "universe": UNIVERSE,
        "protocol_scope": PROTOCOL_SCOPE,
        "sample_count": len(universe_ids),
        "universe_ids_sha256": sources["family_pools"]["preclean_ids_sha256"],
        "upstream": sources,
        "tokenizer": tokenizer_identity,
        "model_code_policy": core.MODEL_CODE_POLICY,
        "shard_policy": SHARD_POLICY,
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
            expected_ids=universe_ids,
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
            progress_name="DiverseVul representation census",
        )
        identity_path = output_dir / "run_identity.json"
        if [row["sample_id"] for row in rows] != universe_ids:
            raise ValueError("merged preclean census sample coverage mismatch")
        if any(row["orig_split"] is not None for row in rows):
            raise ValueError("DiverseVul census must not contain original splits")

        summary = core._build_summary(
            rows,
            tokenizer_identity=tokenizer_identity,
            universe_name=UNIVERSE,
            protocol_scope=PROTOCOL_SCOPE,
            universe_ids_sha256=identity["universe_ids_sha256"],
            effective_rows_sha256=sources["effective"]["rows_sha256"],
            effective_summary_sha256=sources["effective"]["summary_sha256"],
            effective_complete_sha256="",
            protocol_summary_sha256=sources["family_pools"]["summary_sha256"],
            protocol_complete_sha256="",
            plan_sha256=sources["plan_sha256"],
            shard_count=shard_count,
            outputs=outputs,
            artifact=ARTIFACT,
        )
        expected_labels = Counter(str(row["label"]) for row in rows)
        if (
            summary["scope"]["splits"] != {"None": len(rows)}
            or summary["scope"]["labels"] != dict(sorted(expected_labels.items()))
            or summary["scope"]["samples"] != len(universe_ids)
            or summary["tokenizer_census"]["content_token_lengths"]["nodes"]
            != summary["scope"]["nodes"]
        ):
            raise ValueError("DiverseVul unsplit/tokenizer census integrity mismatch")

        summary["inputs"].pop("effective_complete_sha256")
        summary["inputs"].pop("protocol_complete_sha256")
        summary["frozen_protocols"] = {
            "family_clean_samples": len(
                _pool_ids(family_pools_dir / "DV_family_clean_v1.ids")
            ),
            "project_clean_samples": len(
                _pool_ids(project_pools_dir / "DV_project_clean_v1.ids")
            ),
            "common_representation_universe": True,
        }
        summary["inputs"]["canonical"] = sources["canonical"]
        summary["inputs"]["hard"] = sources["hard"]
        summary["inputs"]["family_pools"] = sources["family_pools"]
        summary["inputs"]["project_pools"] = sources["project_pools"]
        atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
        provenance = {
            "artifact": ARTIFACT,
            "processing_contract": core.PROCESSING_CONTRACT,
            "inputs": identity["upstream"],
            "completed_upstream_sha256": {
                "effective": sha256_file(effective_dir / "_COMPLETE.json"),
                "hard": sha256_file(hard_dir / "_COMPLETE.json"),
                "family_pools": sha256_file(family_pools_dir / "_COMPLETE.json"),
                "project_pools": sha256_file(project_pools_dir / "_COMPLETE.json"),
            },
            "producer_sources": {
                "diversevul_representation_census.py": sha256_file(Path(__file__)),
                "representation_census_core.py": sha256_file(Path(core.__file__)),
            },
        }
        atomic_write_bytes(
            output_dir / "provenance.json", pretty_json_bytes(provenance)
        )
        core.publish_completed_census(output_dir, ARTIFACT)
    finally:
        lock.close()


def verify(output_dir: Path) -> None:
    core.verify_completed_census(output_dir, ARTIFACT)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--canonical-root", type=Path)
    parser.add_argument("--hard-dir", type=Path)
    parser.add_argument("--family-pools-dir", type=Path)
    parser.add_argument("--project-pools-dir", type=Path)
    parser.add_argument("--effective-dir", type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--direct-cache-root", type=Path)
    parser.add_argument("--history-cache-root", type=Path)
    parser.add_argument("--artifact-root", type=Path)
    parser.add_argument("--base-graph-root", type=Path)
    parser.add_argument("--tokenizer-dir", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--shards", type=int, default=64)
    parser.add_argument("--base-graph-shards", type=int, default=128)
    parser.add_argument("--git-timeout-seconds", type=int, default=120)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        verify(args.output_dir.resolve())
        print("DiverseVul representation census integrity: PASS")
        return
    required = {
        k: v
        for k, v in vars(args).items()
        if k
        in (
            "canonical_root",
            "hard_dir",
            "family_pools_dir",
            "project_pools_dir",
            "effective_dir",
            "plan",
            "direct_cache_root",
            "history_cache_root",
            "artifact_root",
            "base_graph_root",
            "tokenizer_dir",
        )
        and v is None
    }
    if required:
        parser.error("missing required build arguments: " + ", ".join(required))
    build(
        canonical_root=args.canonical_root.resolve(),
        hard_dir=args.hard_dir.resolve(),
        family_pools_dir=args.family_pools_dir.resolve(),
        project_pools_dir=args.project_pools_dir.resolve(),
        effective_dir=args.effective_dir.resolve(),
        plan=args.plan.resolve(),
        direct_cache_root=args.direct_cache_root.resolve(),
        history_cache_root=args.history_cache_root.resolve(),
        artifact_root=args.artifact_root.resolve(),
        base_graph_root=args.base_graph_root.resolve(),
        tokenizer_dir=args.tokenizer_dir.resolve(),
        output_dir=args.output_dir.resolve(),
        workers=args.workers,
        shard_count=args.shards,
        base_shards=args.base_graph_shards,
        git_timeout=args.git_timeout_seconds,
    )


if __name__ == "__main__":
    main()
