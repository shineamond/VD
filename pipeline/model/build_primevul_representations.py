"""Pack the PrimeVul official-preclean universe using the shared graph core.

Dataset-specific upstream validation lives here; binary packing, workers,
resume and integrity verification are owned by representation_materialization_core.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.dedup.build_primevul_protocol_pools import ARTIFACT as EXPECTED_POOLS
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact
from pipeline.joern.qualify_git_authoritative_statement_graphs import (
    ARTIFACT as EXPECTED_EFFECTIVE,
    target_source_index,
    validate_completed_rows_artifact,
)
from pipeline.model import representation_census_core as census_core
from pipeline.model import representation_materialization_core as pack
from pipeline.model import representation_policy_core as policy_core
from pipeline.model.freeze_primevul_representation_policy import (
    ARTIFACT as EXPECTED_POLICY,
    PROTOCOL_SCOPE,
    UNIVERSE,
)
from pipeline.model.primevul_representation_census import (
    ARTIFACT as EXPECTED_CENSUS,
)

ARTIFACT = pack.ARTIFACT
PACK_CONTRACT = pack.PACK_CONTRACT
SHARD_POLICY = pack.SHARD_POLICY
BINARY_SCHEMA = pack.BINARY_SCHEMA

# Preserve the small helper API used by the packing regression tests.
_cfg_label_class = pack._cfg_label_class
_semantic_pairs = pack._semantic_pairs
_shard_for_target = pack._shard_for_target


def _load(path: Path) -> dict[str, Any]:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise TypeError(f"{path}: JSON object required")
    return obj


def _read_ids(path: Path) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    with path.open(encoding="utf-8") as handle:
        for line_number, raw in enumerate(handle, 1):
            sid = raw.rstrip("\n")
            if not sid or sid in seen:
                raise ValueError(f"{path}:{line_number}: empty/duplicate sample ID")
            result.append(sid)
            seen.add(sid)
    return result


def _validate_policy(
    policy_dir: Path, tokenizer_dir: Path
) -> tuple[dict[str, Any], str]:
    policy_core.verify_frozen_policy(policy_dir, EXPECTED_POLICY)
    policy = _load(policy_dir / "policy.json")
    policy_core.validate_tokenizer_snapshot(tokenizer_dir, policy)
    if (
        policy["scope"]["universe"] != UNIVERSE
        or policy["scope"]["protocol_scope"] != PROTOCOL_SCOPE
        or policy["scope"]["common_node_cap"] != policy_core.NODE_CAP
    ):
        raise ValueError("PrimeVul representation policy scope/cap mismatch")
    return policy, sha256_file(policy_dir / "policy.json")


def _universe(
    *,
    effective_dir: Path,
    protocol_pools_dir: Path,
    ids_file: Path,
    census_dir: Path,
    plan: Path,
    policy: dict[str, Any],
) -> tuple[
    set[str],
    dict[str, list[dict[str, Any]]],
    dict[str, dict[str, Any]],
    dict[str, Any],
    dict[str, int],
]:
    """Bind official split/labels and frozen graph locators exactly once."""
    census_core.verify_completed_census(census_dir, EXPECTED_CENSUS)
    census = _load(census_dir / "summary.json")
    census_identity = _load(census_dir / "run_identity.json")
    census_complete = _load(census_dir / "_COMPLETE.json")
    census_summary_sha = sha256_file(census_dir / "summary.json")
    census_rows_sha = census_complete["outputs"]["sample_census.jsonl"]
    effective_identity = validate_completed_rows_artifact(effective_dir)
    effective_summary = _load(effective_dir / "summary.json")
    if effective_summary.get("artifact") != EXPECTED_EFFECTIVE:
        raise ValueError("effective graph artifact mismatch")
    pools_summary, pools_identity = validate_completed_artifact(
        protocol_pools_dir, EXPECTED_POOLS
    )
    protocol = pools_summary.get(PROTOCOL_SCOPE)
    ids_list = _read_ids(ids_file)
    ids = set(ids_list)
    split_counts = census["scope"].get("splits")
    if (
        not isinstance(protocol, dict)
        or census["scope"].get("universe") != UNIVERSE
        or census["scope"].get("protocol_scope") != PROTOCOL_SCOPE
        or not isinstance(split_counts, dict)
        or not split_counts
        or any(
            not isinstance(count, int) or isinstance(count, bool) or count < 0
            for count in split_counts.values()
        )
        or protocol.get("splits") != split_counts
        or protocol.get("samples") != len(ids)
        or len(ids) != census["scope"].get("samples")
        or len(ids) != policy["scope"].get("samples")
        or census["scope"].get("nodes") != policy["scope"].get("nodes")
        or policy["census"]["summary_sha256"] != census_summary_sha
        or policy["census"]["sample_census_sha256"] != census_rows_sha
        or policy["inputs"]["census_sample_rows_sha256"] != census_rows_sha
    ):
        raise ValueError("PrimeVul frozen official preclean census/policy mismatch")

    universe_ids_sha = sha256_file(ids_file)
    if (
        universe_ids_sha != census["inputs"]["universe_ids_sha256"]
        or universe_ids_sha != census_identity["universe"]["ids_sha256"]
        or universe_ids_sha != policy["inputs"]["preclean_ids_sha256"]
        or universe_ids_sha != policy["inputs"]["resource_capped_ids_sha256"]
        or census_identity["upstream"]["effective"]["rows_sha256"]
        != effective_identity["rows_sha256"]
        or census_identity["upstream"]["effective"]["summary_sha256"]
        != effective_identity["summary_sha256"]
        or census_identity["upstream"]["protocol_pools"]["summary_sha256"]
        != pools_identity["summary_sha256"]
        or sha256_file(plan) != census_identity["upstream"]["plan_sha256"]
    ):
        raise ValueError("PrimeVul frozen upstream graph/protocol identity mismatch")

    census_rows: dict[str, dict[str, Any]] = {}
    for row in iter_jsonl(census_dir / "sample_census.jsonl"):
        sid = row["sample_id"]
        if sid not in ids or sid in census_rows:
            raise ValueError("PrimeVul census universe contains missing/duplicate IDs")
        census_rows[sid] = row
    if len(census_rows) != len(ids):
        raise ValueError("PrimeVul census sample coverage mismatch")

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen: set[str] = set()
    splits: Counter[str] = Counter()
    labels: Counter[str] = Counter()
    split_labels: dict[str, Counter[str]] = defaultdict(Counter)
    for row in iter_jsonl(effective_dir / "sample_results.jsonl"):
        sid = row.get("sample_id")
        if sid not in ids:
            continue
        if sid in seen:
            raise ValueError(f"duplicate PrimeVul effective sample {sid}")
        expected = census_rows[sid]
        if (
            row.get("quality_status") != "qualified"
            or row.get("terminal_status") != "graph_ready"
            or row.get("orig_split") != expected["orig_split"]
            or row.get("label") != expected["label"]
            or row.get("target_file_id") != expected["target_file_id"]
            or row.get("graph_payload_sha256") != expected["graph_payload_sha256"]
            or row.get("statement_graph_hash_v2_sha256")
            != expected["statement_graph_hash_v2_sha256"]
            or row.get("graph_source") != expected["graph_source"]
            or row["counts"]["nodes"] != expected["nodes"]
            or row.get("orig_split") not in split_counts
        ):
            raise ValueError(f"PrimeVul frozen census/effective graph mismatch: {sid}")
        groups[row["target_file_id"]].append(row)
        seen.add(sid)
        split = row["orig_split"]
        label = str(row["label"])
        splits[split] += 1
        labels[label] += 1
        split_labels[split][label] += 1
    if (
        seen != ids
        or dict(splits) != {name: count for name, count in split_counts.items() if count}
        or dict(labels) != {str(key): val for key, val in protocol["labels"].items()}
        or {
            split: dict(counts) for split, counts in split_labels.items()
        } != {
            split: {str(key): val for key, val in counts.items()}
            for split, counts in protocol["split_labels"].items()
        }
    ):
        raise ValueError("PrimeVul official split/label/graph universe drift")

    source_index = target_source_index(plan)
    if set(groups) - set(source_index):
        raise ValueError("missing frozen Git source locator")

    inputs = {
        "census_summary_sha256": census_summary_sha,
        "census_samples_sha256": census_rows_sha,
        "effective_rows_sha256": effective_identity["rows_sha256"],
        "effective_summary_sha256": effective_identity["summary_sha256"],
        "protocol_summary_sha256": pools_identity["summary_sha256"],
        "plan_sha256": sha256_file(plan),
        "ids_sha256": universe_ids_sha,
    }
    return ids, groups, source_index, inputs, split_counts


def build(
    *,
    effective_dir: Path,
    protocol_pools_dir: Path,
    ids_file: Path,
    policy_dir: Path,
    census_dir: Path,
    plan: Path,
    direct_cache_root: Path,
    history_cache_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    tokenizer_dir: Path,
    output_dir: Path,
    workers: int,
    shard_count: int,
    base_shards: int,
    git_timeout: int,
) -> None:
    if (output_dir / "_COMPLETE.json").exists():
        raise FileExistsError(f"completed artifact is immutable: {output_dir}")
    policy, policy_sha = _validate_policy(policy_dir, tokenizer_dir)
    ids, groups, source_index, inputs, split_counts = _universe(
        effective_dir=effective_dir,
        protocol_pools_dir=protocol_pools_dir,
        ids_file=ids_file,
        census_dir=census_dir,
        plan=plan,
        policy=policy,
    )
    inputs["policy_sha256"] = policy_sha
    identity = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "packing_contract": PACK_CONTRACT,
        "content_identity": pack.CONTENT_IDENTITY,
        "dataset": "primevul",
        "shard_policy": SHARD_POLICY,
        "binary_schema": BINARY_SCHEMA,
        "shard_count": shard_count,
        "policy_sha256": policy_sha,
        "model_code_policy": policy_core.MODEL_CODE_POLICY,
        "tokenizer": policy["text"]["tokenizer"],
        "universe": {
            "name": UNIVERSE,
            "protocol_scope": PROTOCOL_SCOPE,
            "samples": len(ids),
            "ids_sha256": inputs["ids_sha256"],
        },
        "inputs": inputs,
    }
    census = _load(census_dir / "summary.json")
    expected_pairs = sum(
        census["relation_census"]["unique_semantic_directed_pairs"].values()
    )
    pack.materialize(
        artifact=ARTIFACT,
        identity=identity,
        policy=policy,
        groups=groups,
        source_index=source_index,
        expected_ids=ids,
        expected_nodes=policy["scope"]["nodes"],
        expected_pairs=expected_pairs,
        expected_truncated_nodes=policy["text"]["nodes_over_content_cap"],
        producer_sources={
            "build_primevul_representations.py": sha256_file(Path(__file__)),
            "representation_materialization_core.py": sha256_file(Path(pack.__file__)),
        },
        direct_cache_root=direct_cache_root,
        history_cache_root=history_cache_root,
        artifact_root=artifact_root,
        base_graph_root=base_graph_root,
        tokenizer_dir=tokenizer_dir,
        output_dir=output_dir,
        workers=workers,
        shard_count=shard_count,
        base_shards=base_shards,
        git_timeout=git_timeout,
    )


def verify(output_dir: Path, *, deep: bool) -> None:
    pack.verify(output_dir, artifact=ARTIFACT, deep=deep)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path)
    parser.add_argument("--protocol-pools-dir", type=Path)
    parser.add_argument("--ids-file", type=Path)
    parser.add_argument("--policy-dir", type=Path)
    parser.add_argument("--census-dir", type=Path)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--direct-cache-root", type=Path)
    parser.add_argument("--history-cache-root", type=Path)
    parser.add_argument("--artifact-root", type=Path)
    parser.add_argument("--base-graph-root", type=Path)
    parser.add_argument("--tokenizer-dir", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    parser.add_argument("--shards", type=int, default=64)
    parser.add_argument("--base-graph-shards", type=int, default=128)
    parser.add_argument("--git-timeout-seconds", type=int, default=30)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--deep", action="store_true")
    args = parser.parse_args()

    output_dir = args.output_dir.resolve()
    if args.verify:
        verify(output_dir, deep=args.deep)
        print(
            f"PrimeVul representation integrity: PASS "
            f"({'deep' if args.deep else 'structural'}) ({output_dir})"
        )
        return

    required = {
        "effective_dir": args.effective_dir,
        "protocol_pools_dir": args.protocol_pools_dir,
        "ids_file": args.ids_file,
        "policy_dir": args.policy_dir,
        "census_dir": args.census_dir,
        "plan": args.plan,
        "direct_cache_root": args.direct_cache_root,
        "history_cache_root": args.history_cache_root,
        "artifact_root": args.artifact_root,
        "base_graph_root": args.base_graph_root,
        "tokenizer_dir": args.tokenizer_dir,
    }
    missing = [name for name, value in required.items() if value is None]
    if missing:
        parser.error("missing build arguments: " + ", ".join(missing))

    build(
        effective_dir=args.effective_dir.resolve(),
        protocol_pools_dir=args.protocol_pools_dir.resolve(),
        ids_file=args.ids_file.resolve(),
        policy_dir=args.policy_dir.resolve(),
        census_dir=args.census_dir.resolve(),
        plan=args.plan.resolve(),
        direct_cache_root=args.direct_cache_root.resolve(),
        history_cache_root=args.history_cache_root.resolve(),
        artifact_root=args.artifact_root.resolve(),
        base_graph_root=args.base_graph_root.resolve(),
        tokenizer_dir=args.tokenizer_dir.resolve(),
        output_dir=output_dir,
        workers=args.workers,
        shard_count=args.shards,
        base_shards=args.base_graph_shards,
        git_timeout=args.git_timeout_seconds,
    )


if __name__ == "__main__":
    main()
