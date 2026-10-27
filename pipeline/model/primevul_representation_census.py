from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

try:
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.joern.qualify_git_authoritative_statement_graphs import (
        target_source_index,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.statement_extract.statement_model_code import MODEL_CODE_POLICY
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.artifact_io import (
        atomic_write_bytes,
        iter_jsonl,
        pretty_json_bytes,
        sha256_file,
        write_jsonl,
    )
    from pipeline.joern.qualify_git_authoritative_statement_graphs import (
        target_source_index,
    )
    from pipeline.output_lock import acquire_output_lock
    from pipeline.statement_extract.statement_model_code import MODEL_CODE_POLICY

from pipeline.model import representation_census_core as core
from pipeline.model import representation_policy_core as policy_core
from pipeline.dedup.build_primevul_protocol_pools import ARTIFACT as POOLS_ARTIFACT
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact
from pipeline.joern.qualify_git_authoritative_statement_graphs import (
    ARTIFACT as EFFECTIVE_ARTIFACT,
    validate_completed_rows_artifact,
)

ARTIFACT = {"name": "primevul_representation_census", "version": 4}
SCHEMA_VERSION = core.SCHEMA_VERSION
TOKENIZER_REPO = policy_core.TOKENIZER_REPO
TOKENIZER_REVISION = policy_core.TOKENIZER_REVISION
UNIVERSE = "PV_official_preclean_v1"
PROTOCOL_SCOPE = "preclean"
KIND_VOCAB = core.KIND_VOCAB
RELATIONS = core.RELATIONS
CFG_LABEL_CLASSES = core.CFG_LABEL_CLASSES
TOKEN_CAP_CANDIDATES = core.TOKEN_CAP_CANDIDATES
SHARD_POLICY = core.SHARD_POLICY


_sha256_bytes = core._sha256_bytes
_read_ids = core._read_ids
_cfg_label_class = core._cfg_label_class
_shard_for_target = core._shard_for_target
_merge_counter_dict = core._merge_counter_dict
_nearest_rank_from_histogram = core._nearest_rank_from_histogram
_tokenizer_identity = core._tokenizer_identity
_init_worker = core._init_worker
_process_target = core._process_target
_shard_paths = core._shard_paths
_valid_completed_shard = core._valid_completed_shard
_write_shard = core._write_shard
_process_shard_job = core._process_shard_job
_iter_shard_rows = core._iter_shard_rows


def build(
    *,
    effective_dir: Path,
    protocol_pools_dir: Path,
    ids_file: Path,
    plan: Path,
    direct_cache_root: Path,
    history_cache_root: Path,
    artifact_root: Path,
    base_graph_root: Path,
    tokenizer_dir: Path,
    output_dir: Path,
    workers: int,
    shard_count: int,
    base_shards: int = 128,
    git_timeout: int = 30,
) -> None:
    universe_name = UNIVERSE
    protocol_scope = PROTOCOL_SCOPE
    if workers <= 0:
        raise ValueError("workers must be positive")
    if shard_count <= 0:
        raise ValueError("shard_count must be positive")
    if output_dir.joinpath("_COMPLETE.json").exists():
        raise FileExistsError(f"completed artifact is immutable: {output_dir}")

    lock_handle = acquire_output_lock(output_dir)
    try:
        effective_summary_path = effective_dir / "summary.json"
        effective_rows_path = effective_dir / "sample_results.jsonl"
        universe_ids_path = ids_file

        effective_identity = validate_completed_rows_artifact(effective_dir)
        effective_summary = json.loads(effective_summary_path.read_text())
        effective_complete = json.loads(
            (effective_dir / "_COMPLETE.json").read_text()
        )
        if (
            effective_summary.get("artifact") != EFFECTIVE_ARTIFACT
            or effective_complete.get("artifact") != EFFECTIVE_ARTIFACT
        ):
            raise ValueError("effective artifact mismatch")
        effective_rows_sha = effective_identity["rows_sha256"]

        universe_ids_list = _read_ids(universe_ids_path)
        universe_ids = set(universe_ids_list)
        protocol_summary, protocol_identity = validate_completed_artifact(
            protocol_pools_dir, POOLS_ARTIFACT
        )
        protocol_record = protocol_summary.get(protocol_scope)
        if not isinstance(protocol_record, dict) or not isinstance(protocol_record.get("samples"), int):
            raise ValueError(f"protocol scope missing sample count: {protocol_scope}")
        if protocol_record["samples"] != len(universe_ids):
            raise ValueError(
                f"{universe_name}: protocol ID count mismatch "
                f"{len(universe_ids)} != {protocol_record['samples']}"
            )

        universe_rows: dict[str, dict[str, Any]] = {}
        for row in iter_jsonl(effective_rows_path):
            sample_id = row.get("sample_id")
            if sample_id not in universe_ids:
                continue
            if (
                row.get("quality_status") != "qualified"
                or row.get("terminal_status") != "graph_ready"
            ):
                raise ValueError(f"{sample_id}: universe ID is not qualified graph_ready")
            if sample_id in universe_rows:
                raise ValueError(f"duplicate effective universe row: {sample_id}")
            universe_rows[sample_id] = row

        missing = universe_ids - set(universe_rows)
        extra = set(universe_rows) - universe_ids
        if missing or extra:
            raise ValueError(
                f"universe/effective coverage mismatch: missing={len(missing)} "
                f"extra={len(extra)}"
            )

        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for sample_id in universe_ids_list:
            row = universe_rows[sample_id]
            target_file_id = row.get("target_file_id")
            if not isinstance(target_file_id, str) or not target_file_id:
                raise ValueError(f"{sample_id}: invalid target_file_id")
            groups[target_file_id].append(row)

        source_index = target_source_index(plan)
        missing_targets = set(groups) - set(source_index)
        if missing_targets:
            raise ValueError(
                f"missing target source locators: {len(missing_targets)}"
            )

        tokenizer_identity = _tokenizer_identity(
            tokenizer_dir,
            repo_id=TOKENIZER_REPO,
            revision=TOKENIZER_REVISION,
        )
        identity = {
            "schema_version": 1,
            "artifact": ARTIFACT,
            "processing_contract": core.PROCESSING_CONTRACT,
            "model_code_policy": MODEL_CODE_POLICY,
            "tokenizer": tokenizer_identity,
            "shard_policy": SHARD_POLICY,
            "shard_count": shard_count,
            "base_graph_shards": base_shards,
            "sample_count": len(universe_ids),
            "universe": {
                "name": universe_name,
                "protocol_scope": protocol_scope,
                "ids_file": universe_ids_path.name,
                "ids_sha256": sha256_file(universe_ids_path),
                "samples": len(universe_ids),
            },
            "upstream": {
                "effective": {
                    "rows_sha256": effective_identity["rows_sha256"],
                    "summary_sha256": effective_identity["summary_sha256"],
                },
                "protocol_pools": {
                    "summary_sha256": protocol_identity["summary_sha256"],
                    "preclean_ids_sha256": sha256_file(universe_ids_path),
                },
                "plan_sha256": sha256_file(plan),
            },
        }
        rows, outputs = core.materialize_census_shards(
            output_dir=output_dir,
            identity=identity,
            groups=groups,
            expected_ids=universe_ids_list,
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
            progress_name="representation census",
        )
        identity_path = output_dir / "run_identity.json"

        summary = core._build_summary(
            rows,
            tokenizer_identity=tokenizer_identity,
            universe_name=universe_name,
            protocol_scope=protocol_scope,
            universe_ids_sha256=identity["universe"]["ids_sha256"],
            effective_rows_sha256=identity["upstream"]["effective"]["rows_sha256"],
            effective_summary_sha256=identity["upstream"]["effective"]["summary_sha256"],
            effective_complete_sha256="",
            protocol_summary_sha256=identity["upstream"]["protocol_pools"]["summary_sha256"],
            protocol_complete_sha256="",
            plan_sha256=identity["upstream"]["plan_sha256"],
            shard_count=shard_count,
            outputs=outputs,
            artifact=ARTIFACT,
        )

        summary["inputs"].pop("effective_complete_sha256")
        summary["inputs"].pop("protocol_complete_sha256")

        # Cross-check the frozen protocol split/label census fail-closed.
        if summary["scope"]["splits"] != protocol_record["splits"]:
            raise ValueError(f"{protocol_scope} split census drift")
        normalized_protocol_labels = {
            str(key): value for key, value in protocol_record["labels"].items()
        }
        if summary["scope"]["labels"] != normalized_protocol_labels:
            raise ValueError(f"{protocol_scope} label census drift")
        normalized_protocol_split_labels = {
            split: {str(key): value for key, value in values.items()}
            for split, values in protocol_record["split_labels"].items()
        }
        if summary["scope"]["split_labels"] != normalized_protocol_split_labels:
            raise ValueError(f"{protocol_scope} split-label census drift")

        atomic_write_bytes(output_dir / "summary.json", pretty_json_bytes(summary))
        provenance = {
            "artifact": ARTIFACT,
            "processing_contract": core.PROCESSING_CONTRACT,
            "inputs": identity["upstream"],
            "completed_upstream_sha256": {
                "effective": effective_identity["complete_sha256"],
                "protocol_pools": sha256_file(
                    protocol_pools_dir / "_COMPLETE.json"
                ),
            },
            "producer_sources": {
                "primevul_representation_census.py": sha256_file(Path(__file__)),
                "representation_census_core.py": sha256_file(Path(core.__file__)),
            },
        }
        atomic_write_bytes(output_dir / "provenance.json", pretty_json_bytes(provenance))
        core.publish_completed_census(output_dir, ARTIFACT)
    finally:
        lock_handle.close()


def verify(output_dir: Path) -> None:
    core.verify_completed_census(output_dir, ARTIFACT)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path)
    parser.add_argument("--protocol-pools-dir", type=Path)
    parser.add_argument("--ids-file", type=Path)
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
    args = parser.parse_args()

    output_dir = args.output_dir.resolve()
    if args.verify:
        verify(output_dir)
        print(f"PrimeVul representation census integrity: PASS ({output_dir})")
        return

    required = {
        "effective_dir": args.effective_dir,
        "protocol_pools_dir": args.protocol_pools_dir,
        "ids_file": args.ids_file,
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
