"""Pack MegaVul post-cap preclean Statement Graph representations.

Reuse the frozen MegaVul census source join, exact graph policy and the shared
binary packing/resume/verification core. This is an UNSPLIT preclean feature
universe; the universal clean pool is selected only downstream for training.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.model import freeze_megavul_representation_policy as frozen
from pipeline.model import megavul_representation_census as census
from pipeline.model import representation_census_core as census_core
from pipeline.model import representation_materialization_core as pack
from pipeline.model import representation_policy_core as policy_core

ARTIFACT = pack.ARTIFACT
UNIVERSE = census.UNIVERSE
PACK_CONTRACT = pack.PACK_CONTRACT


def _read(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected JSON object")
    return value


def _policy(policy_dir: Path, tokenizer_dir: Path) -> tuple[dict[str, Any], str]:
    frozen.verify(policy_dir)
    policy = _read(policy_dir / "policy.json")
    if (
        policy["artifact"] != frozen.ARTIFACT
        or policy["scope"].get("universe") != UNIVERSE
        or policy["scope"].get("protocol_scope") != census.PROTOCOL_SCOPE
        or policy["scope"].get("official_splits") is not False
        or policy["scope"].get("clean_selection_applied") is not False
        or policy["node_categoricals"]["scope_depth"]["cap"]
        != policy_core.SCOPE_DEPTH_CAP
        or policy["node_categoricals"]["scope_depth"]["overflow_id"]
        != policy_core.SCOPE_DEPTH_OVERFLOW_ID
    ):
        raise ValueError("MegaVul frozen preclean representation policy mismatch")
    policy_core.validate_tokenizer_snapshot(tokenizer_dir, policy)
    return policy, sha256_file(policy_dir / "policy.json")


def _universe(
    *, policy: dict[str, Any], census_dir: Path,
    resource_policy_dir: Path, hard_dir: Path, effective_dir: Path, plan: Path,
) -> tuple[
    set[str],
    dict[str, list[dict[str, Any]]],
    dict[str, dict[str, Any]],
    dict[str, str],
]:
    """Rejoin the existing MegaVul census inputs without cloning source logic."""
    census_core.verify_completed_census(census_dir, census.ARTIFACT)
    summary_path = census_dir / "summary.json"
    summary = _read(summary_path)
    identity = _read(census_dir / "run_identity.json")
    sample_path = census_dir / "sample_census.jsonl"

    # Reuse the upstream frozen cap, hard-label, effective-graph and Git-plan
    # validation performed by the census producer. This is NOT clean selection.
    ids, groups, source_index, sources, labels = census._inputs(
        resource_policy_dir=resource_policy_dir,
        hard_dir=hard_dir,
        effective_dir=effective_dir,
        plan=plan,
    )
    ids_sha = sha256_file(resource_policy_dir / "capped_sample_ids.ids")
    sample_sha = sha256_file(sample_path)
    summary_sha = sha256_file(summary_path)
    expected_ids = set(ids)
    if (
        policy["inputs"].get("preclean_ids_sha256") != ids_sha
        or policy["inputs"].get("resource_capped_ids_sha256") != ids_sha
        or policy["inputs"].get("census_summary_sha256") != summary_sha
        or policy["inputs"].get("census_sample_rows_sha256") != sample_sha
        or policy["census"]["summary_sha256"] != summary_sha
        or policy["census"]["sample_census_sha256"] != sample_sha
        or policy["inputs"].get("resource_summary_sha256")
        != sources["resource_policy"]["summary_sha256"]
        or policy["scope"].get("samples") != len(ids)
        or policy["scope"].get("nodes") != summary["scope"]["nodes"]
        or summary["scope"].get("samples") != len(ids)
        or summary["scope"].get("universe") != UNIVERSE
        or summary["scope"].get("protocol_scope") != "preclean"
        or summary["scope"].get("splits") != {"None": len(ids)}
        or summary["scope"].get("labels") != labels
        or summary["inputs"]["universe_ids_sha256"] != ids_sha
        or summary["inputs"]["resource_policy"] != sources["resource_policy"]
        or summary["inputs"]["hard"] != sources["hard"]
        or identity.get("upstream") != sources
        or identity.get("sample_count") != len(ids)
        or identity.get("universe_ids_sha256") != ids_sha
        or identity.get("tokenizer") != policy["text"]["tokenizer"]
    ):
        raise ValueError("MegaVul preclean representation upstream identity drift")

    # Join lightweight graph identities. A changed effective row, swapped
    # sample label or modified census graph must fail before packing starts.
    expected = {}
    for group in groups.values():
        for row in group:
            sid = row["sample_id"]
            if sid in expected:
                raise ValueError(f"duplicate MegaVul graph sample: {sid}")
            expected[sid] = (
                row["label"],
                row["orig_split"],
                row["target_file_id"],
                row["graph_source"],
                row["graph_payload_sha256"],
                row["statement_graph_hash_v2_sha256"],
                row["counts"]["nodes"],
            )
    if len(expected) != len(ids):
        raise ValueError("MegaVul effective preclean sample coverage mismatch")

    last_id: str | None = None
    for row in iter_jsonl(sample_path):
        sid = row.get("sample_id")
        if (
            not isinstance(sid, str)
            or (last_id is not None and sid <= last_id)
            or sid not in expected
            or (
                row.get("label"),
                row.get("orig_split"),
                row.get("target_file_id"),
                row.get("graph_source"),
                row.get("graph_payload_sha256"),
                row.get("statement_graph_hash_v2_sha256"),
                row.get("nodes"),
            ) != expected.pop(sid)
        ):
            raise ValueError(f"MegaVul preclean census/graph mismatch: {sid}")
        last_id = sid
    if expected:
        raise ValueError("MegaVul census missing preclean graph samples")

    inputs = {
        "census_summary_sha256": summary_sha,
        "census_samples_sha256": sample_sha,
        "effective_rows_sha256": sources["effective"]["rows_sha256"],
        "plan_sha256": sources["plan_sha256"],
        "ids_sha256": ids_sha,
    }
    return expected_ids, groups, source_index, inputs


def build(
    *, policy_dir: Path, census_dir: Path, resource_policy_dir: Path,
    hard_dir: Path, effective_dir: Path, plan: Path,
    direct_cache_root: Path, history_cache_root: Path,
    artifact_root: Path, base_graph_root: Path, tokenizer_dir: Path,
    output_dir: Path, workers: int, shards: int,
    base_shards: int, git_timeout: int,
) -> None:
    if (output_dir / "_COMPLETE.json").exists() or output_dir.is_symlink():
        raise FileExistsError(f"completed/symlinked MegaVul representations: {output_dir}")
    if min(workers, shards, base_shards, git_timeout) <= 0 or workers > 8:
        raise ValueError("invalid MegaVul worker/shard/Git-timeout limits")

    policy, policy_sha = _policy(policy_dir, tokenizer_dir)
    ids, groups, source_index, inputs = _universe(
        policy=policy,
        census_dir=census_dir,
        resource_policy_dir=resource_policy_dir,
        hard_dir=hard_dir,
        effective_dir=effective_dir,
        plan=plan,
    )
    inputs["policy_sha256"] = policy_sha
    identity = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "packing_contract": PACK_CONTRACT,
        "content_identity": pack.CONTENT_IDENTITY,
        "dataset": "megavul",
        "shard_policy": pack.SHARD_POLICY,
        "binary_schema": pack.BINARY_SCHEMA,
        "shard_count": shards,
        "policy_sha256": policy_sha,
        "model_code_policy": policy_core.MODEL_CODE_POLICY,
        "tokenizer": policy["text"]["tokenizer"],
        "universe": {
            "name": UNIVERSE,
            "protocol_scope": "preclean",
            "samples": len(ids),
            "ids_sha256": inputs["ids_sha256"],
        },
        "inputs": inputs,
    }
    census_summary = _read(census_dir / "summary.json")
    expected_pairs = sum(
        census_summary["relation_census"]["unique_semantic_directed_pairs"].values()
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
            "build_megavul_representations.py": sha256_file(Path(__file__)),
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


def verify(output_dir: Path, *, deep: bool = False) -> None:
    pack.verify(output_dir, artifact=ARTIFACT, deep=deep)
    identity = _read(output_dir / "run_identity.json")
    manifest = _read(output_dir / "manifest.json")
    universe = identity.get("universe", {})
    if (
        universe.get("name") != UNIVERSE
        or universe.get("protocol_scope") != "preclean"
        or identity.get("dataset") != "megavul"
        or "expected_split_counts" in identity
        or "splits" in manifest.get("scope", {})
        or "labels" in manifest.get("scope", {})
        or manifest.get("scope", {}).get("universe") != UNIVERSE
        or manifest.get("scope", {}).get("protocol_scope") != "preclean"
    ):
        raise ValueError("MegaVul completed representation preclean scope mismatch")


def main() -> None:
    parser = argparse.ArgumentParser()
    inputs = (
        "policy_dir", "census_dir", "resource_policy_dir", "hard_dir",
        "effective_dir", "plan", "direct_cache_root", "history_cache_root",
        "artifact_root", "base_graph_root", "tokenizer_dir",
    )
    for name in inputs:
        parser.add_argument("--" + name.replace("_", "-"), type=Path, dest=name)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--shards", type=int, default=64)
    parser.add_argument("--base-graph-shards", type=int, default=128)
    parser.add_argument("--git-timeout-seconds", type=int, default=120)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--deep", action="store_true")
    args = parser.parse_args()
    output = args.output_dir.resolve()
    if args.verify:
        verify(output, deep=args.deep)
        print(
            "MegaVul representations integrity: PASS "
            f"({'deep' if args.deep else 'structural'})"
        )
        return
    missing = [name for name in inputs if getattr(args, name) is None]
    if missing:
        parser.error("missing build inputs: " + ", ".join(missing))
    build(
        **{name: getattr(args, name).resolve() for name in inputs},
        output_dir=output,
        workers=args.workers,
        shards=args.shards,
        base_shards=args.base_graph_shards,
        git_timeout=args.git_timeout_seconds,
    )


if __name__ == "__main__":
    main()
