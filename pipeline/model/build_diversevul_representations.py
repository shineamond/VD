"""Materialize DiverseVul preclean canonical packed Statement Graph representations.
The frozen policy and census select the sample/text/schema semantics.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.joern.qualify_git_authoritative_statement_graphs import (
    ARTIFACT as EXPECTED_EFFECTIVE,
    target_source_index,
    validate_completed_rows_artifact,
)
from pipeline.model import diversevul_representation_census as census
from pipeline.model import freeze_diversevul_representation_policy as frozen_policy
from pipeline.model import representation_materialization_core as pack
from pipeline.model import representation_policy_core as policy_core
from pipeline.model import representation_census_core as census_core

ARTIFACT = pack.ARTIFACT
EXPECTED_POLICY = frozen_policy.ARTIFACT
EXPECTED_CENSUS = census.ARTIFACT
UNIVERSE = "DV_preclean_qualified_v1"
TOKENIZER_FILES = policy_core.TOKENIZER_FILES
PACK_CONTRACT = pack.PACK_CONTRACT


def _load_json(path: Path) -> dict[str, Any]:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise TypeError(f"{path}: expected object")
    return obj


def _policy(policy_dir: Path, tokenizer_dir: Path) -> tuple[dict[str, Any], str]:
    policy_core.verify_frozen_policy(policy_dir, EXPECTED_POLICY)
    path = policy_dir / "policy.json"
    p = _load_json(path)
    digest = sha256_file(path)
    if (
        p["scope"]["universe"] != UNIVERSE
        or p["scope"]["protocol_scope"] != "preclean"
        or p["node_categoricals"]["scope_depth"]["cap"]
        != policy_core.SCOPE_DEPTH_CAP
        or p["node_categoricals"]["scope_depth"]["overflow_id"]
        != policy_core.SCOPE_DEPTH_OVERFLOW_ID
    ):
        raise ValueError("frozen DiverseVul representation policy scope mismatch")
    policy_core.validate_tokenizer_snapshot(tokenizer_dir, p)
    return p, digest


def _universe(
    *,
    ids_file: Path,
    policy: dict[str, Any],
    census_dir: Path,
    effective_dir: Path,
    plan: Path,
) -> tuple[
    set[str],
    dict[str, list[dict[str, Any]]],
    dict[str, dict[str, Any]],
    dict[str, str],
]:
    """Join the frozen census labels to exact graph locators once, no resplitting."""
    census_core.verify_completed_census(census_dir, EXPECTED_CENSUS)
    c_path = census_dir / "summary.json"
    c = _load_json(c_path)
    cc = _load_json(census_dir / "_COMPLETE.json")
    ci = _load_json(census_dir / "run_identity.json")
    if (
        c.get("artifact") != EXPECTED_CENSUS
        or cc.get("artifact") != EXPECTED_CENSUS
        or cc.get("summary_sha256") != sha256_file(c_path)
        or cc.get("run_identity_sha256")
        != sha256_file(census_dir / "run_identity.json")
        or policy["census"]["summary_sha256"] != sha256_file(c_path)
        or policy["inputs"]["census_sample_rows_sha256"]
        != cc["outputs"]["sample_census.jsonl"]
    ):
        raise ValueError("representation census/policy identity mismatch")
    expected_ids_sha = policy["inputs"]["preclean_ids_sha256"]
    if (
        sha256_file(ids_file) != expected_ids_sha
        or policy["inputs"]["resource_capped_ids_sha256"] != expected_ids_sha
        or policy["scope"]["samples"] != c["scope"]["samples"]
        or policy["scope"]["nodes"] != c["scope"]["nodes"]
        or ci.get("universe_ids_sha256") != expected_ids_sha
    ):
        raise ValueError("preclean ID/resource-cap universe mismatch")
    expected_ids = set()
    last_id = None
    with ids_file.open(encoding="utf-8") as handle:
        for line in handle:
            sid = line.rstrip("\n")
            if not sid or (last_id is not None and sid <= last_id):
                raise ValueError("preclean IDs not unique/sorted")
            expected_ids.add(sid)
            last_id = sid
    if len(expected_ids) != policy["scope"]["samples"]:
        raise ValueError("preclean ID count mismatch")

    census_rows_path = census_dir / "sample_census.jsonl"
    if sha256_file(census_rows_path) != policy["census"]["sample_census_sha256"]:
        raise ValueError("census sample rows changed")
    census_rows: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(census_rows_path):
        sid = row["sample_id"]
        if sid not in expected_ids or sid in census_rows:
            raise ValueError("census preclean membership drift")
        census_rows[sid] = {
            "label": row["label"],
            "nodes": row["nodes"],
            "target_file_id": row["target_file_id"],
            "graph_payload_sha256": row["graph_payload_sha256"],
            "statement_graph_hash_v2_sha256": row["statement_graph_hash_v2_sha256"],
            "graph_source": row["graph_source"],
            "orig_split": row["orig_split"],
        }
    if len(census_rows) != len(expected_ids):
        raise ValueError("missing preclean census samples")

    effective_identity = validate_completed_rows_artifact(effective_dir)
    summary = _load_json(effective_dir / "summary.json")
    effective_complete = _load_json(effective_dir / "_COMPLETE.json")
    effective_path = effective_dir / "sample_results.jsonl"
    if (
        summary.get("artifact") != EXPECTED_EFFECTIVE
        or effective_complete.get("artifact") != EXPECTED_EFFECTIVE
        or effective_identity["rows_sha256"]
        != ci["upstream"]["effective"]["rows_sha256"]
        or effective_identity["summary_sha256"]
        != ci["upstream"]["effective"]["summary_sha256"]
    ):
        raise ValueError("effective graph source differs from frozen census")
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    visited: set[str] = set()
    for row in iter_jsonl(effective_path):
        sid = row.get("sample_id")
        if sid not in census_rows:
            continue
        if sid in visited:
            raise ValueError(f"duplicate effective sample: {sid}")
        expected = census_rows[sid]
        if (
            row.get("quality_status") != "qualified"
            or row.get("terminal_status") != "graph_ready"
            or row.get("orig_split") is not None
            or expected["orig_split"] is not None
            or (
                row["target_file_id"],
                row["graph_payload_sha256"],
                row["statement_graph_hash_v2_sha256"],
                row["graph_source"],
                row["counts"]["nodes"],
            )
            != (
                expected["target_file_id"],
                expected["graph_payload_sha256"],
                expected["statement_graph_hash_v2_sha256"],
                expected["graph_source"],
                expected["nodes"],
            )
            or row.get("label") not in (None, expected["label"])
        ):
            raise ValueError(f"frozen census/effective graph mismatch: {sid}")
        groups[row["target_file_id"]].append(
            {
                **row,
                "label": expected["label"],
                "orig_split": None,
            }
        )
        visited.add(sid)
    if visited != expected_ids:
        raise ValueError("effective graph preclean coverage mismatch")

    if sha256_file(plan) != ci["upstream"]["plan_sha256"]:
        raise ValueError("exact-source plan differs from census")
    source_index = target_source_index(plan)
    if set(groups) - set(source_index):
        raise ValueError("source locator missing from frozen Git plan")
    inputs = {
        "census_summary_sha256": sha256_file(c_path),
        "census_samples_sha256": policy["census"]["sample_census_sha256"],
        "effective_rows_sha256": ci["upstream"]["effective"]["rows_sha256"],
        "plan_sha256": ci["upstream"]["plan_sha256"],
        "ids_sha256": expected_ids_sha,
    }
    return expected_ids, groups, source_index, inputs


def build(
    *,
    policy_dir: Path,
    census_dir: Path,
    ids_file: Path,
    effective_dir: Path,
    plan: Path,
    direct_cache_root: Path,
    history_cache_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    tokenizer_dir: Path,
    output_dir: Path,
    workers: int,
    shards: int,
    base_shards: int,
    git_timeout: int,
) -> None:
    if (output_dir / "_COMPLETE.json").exists():
        raise FileExistsError(
            f"completed DiverseVul representations are immutable: {output_dir}"
        )
    p, policy_sha = _policy(policy_dir, tokenizer_dir)
    ids, groups, source_index, inputs = _universe(
        ids_file=ids_file,
        policy=p,
        census_dir=census_dir,
        effective_dir=effective_dir,
        plan=plan,
    )
    inputs["policy_sha256"] = policy_sha
    identity = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "packing_contract": PACK_CONTRACT,
        "content_identity": pack.CONTENT_IDENTITY,
        "dataset": "diversevul",
        "shard_policy": pack.SHARD_POLICY,
        "binary_schema": pack.BINARY_SCHEMA,
        "shard_count": shards,
        "policy_sha256": policy_sha,
        "model_code_policy": policy_core.MODEL_CODE_POLICY,
        "tokenizer": p["text"]["tokenizer"],
        "universe": {
            "name": UNIVERSE,
            "protocol_scope": "preclean",
            "samples": len(ids),
            "ids_sha256": inputs["ids_sha256"],
        },
        "inputs": inputs,
    }
    census_summary = _load_json(census_dir / "summary.json")
    expected_pairs = sum(
        census_summary["relation_census"]["unique_semantic_directed_pairs"].values()
    )
    pack.materialize(
        artifact=ARTIFACT,
        identity=identity,
        policy=p,
        groups=groups,
        source_index=source_index,
        expected_ids=ids,
        expected_nodes=p["scope"]["nodes"],
        expected_pairs=expected_pairs,
        expected_truncated_nodes=p["text"]["nodes_over_content_cap"],
        producer_sources={
            "build_diversevul_representations.py": sha256_file(Path(__file__)),
            "representation_materialization_core.py": sha256_file(Path(pack.__file__)),
        },
        direct_cache_root=direct_cache_root,
        history_cache_root=history_cache_root,
        artifact_root=artifact_root,
        base_graph_root=base_graph_root,
        tokenizer_dir=tokenizer_dir,
        output_dir=output_dir,
        workers=workers,
        shard_count=shards,
        base_shards=base_shards,
        git_timeout=git_timeout,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--policy-dir", type=Path)
    parser.add_argument("--census-dir", type=Path)
    parser.add_argument("--ids-file", type=Path)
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
    parser.add_argument("--deep", action="store_true")
    args = parser.parse_args()
    if args.verify:
        pack.verify(args.output_dir.resolve(), artifact=ARTIFACT, deep=args.deep)
        print(
            f"DiverseVul representations integrity: PASS "
            f"({'deep' if args.deep else 'structural'})"
        )
        return
    inputs = {
        "policy_dir",
        "census_dir",
        "ids_file",
        "effective_dir",
        "plan",
        "direct_cache_root",
        "history_cache_root",
        "artifact_root",
        "base_graph_root",
        "tokenizer_dir",
    }
    missing = sorted(key for key in inputs if getattr(args, key) is None)
    if missing:
        parser.error("missing build inputs: " + ", ".join(missing))
    build(
        **{key: getattr(args, key).resolve() for key in inputs},
        output_dir=args.output_dir.resolve(),
        workers=args.workers,
        shards=args.shards,
        base_shards=args.base_graph_shards,
        git_timeout=args.git_timeout_seconds,
    )


if __name__ == "__main__":
    main()
