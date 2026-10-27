"""Freeze MegaVul's 256-token preclean Statement Graph representation policy.

The preclean census and fixed 576-node cap are immutable sources. Selection
uses label-blind length statistics; no clean/train filtering or official split.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.dedup.freeze_megavul_common_resource_policy import (
    ARTIFACT as RESOURCE_ARTIFACT,
)
from pipeline.model import megavul_representation_census as census
from pipeline.model import representation_policy_core as core

ARTIFACT = {"name": "megavul_representation_policy", "version": 2}
EXPECTED_CENSUS = census.ARTIFACT
EXPECTED_RESOURCE = RESOURCE_ARTIFACT
EXPECTED_UNIVERSE = census.UNIVERSE
SELECTION_POLICY = "megavul_preclean_token_census_compute_information_tradeoff_v1"


def _load(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{path}: JSON object required")
    return payload


def _input_contract(
    census_dir: Path, resource_policy_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, str], dict[str, str]]:
    c, census_hashes = core.validated_census_summary(
        census_dir, EXPECTED_CENSUS
    )
    scope = c["scope"]
    preclean = c.get("preclean", {})
    identity = _load(census_dir / "run_identity.json")
    ids_sha = c["inputs"]["universe_ids_sha256"]
    if (
        scope.get("universe") != EXPECTED_UNIVERSE
        or scope.get("protocol_scope") != "preclean"
        or scope.get("samples") != identity.get("sample_count")
        or not isinstance(scope.get("samples"), int)
        or scope["samples"] <= 0
        or scope.get("splits") != {"None": scope["samples"]}
        or preclean != {
            "common_node_cap": core.NODE_CAP,
            "label_blind_census": True,
            "official_splits": False,
            "clean_selection_applied": False,
            "training_authorized": False,
        }
        or identity.get("universe_ids_sha256") != ids_sha
        or identity.get("tokenizer") != c["tokenizer_census"]["identity"]
        or c["inputs"]["resource_policy"]["capped_ids_sha256"] != ids_sha
        or c["inputs"]["resource_policy"]
        != identity["upstream"]["resource_policy"]
        or c["inputs"]["hard"] != identity["upstream"]["hard"]
        or c["tokenizer_census"]["content_token_lengths"]["nodes"]
        != scope["nodes"]
        or c["tokenizer_census"]["special_token_overhead_histogram"]
        != {str(core.SPECIAL_TOKENS): scope["nodes"]}
    ):
        raise ValueError("MegaVul frozen preclean census identity mismatch")

    resource, resource_id = core.validated_resource_policy(
        resource_policy_dir,
        expected_artifact=EXPECTED_RESOURCE,
        expected_samples=scope["samples"],
        expected_preclean_ids_sha256=ids_sha,
    )
    if (
        resource.get("training_authorized") is not False
        or resource.get("cap_selection_policy", {}).get("labels_used") is not False
        or resource["selected_common_node_cap"] != preclean["common_node_cap"]
        or resource_id["summary_sha256"]
        != c["inputs"]["resource_policy"]["summary_sha256"]
        or resource_id["complete_sha256"]
        != c["inputs"]["resource_policy"]["complete_sha256"]
    ):
        raise ValueError("MegaVul frozen cap/census lineage mismatch")

    inputs = {
        "census_artifact": EXPECTED_CENSUS,
        "census_summary_sha256": census_hashes["summary_sha256"],
        "census_sample_rows_sha256": census_hashes["sample_rows_sha256"],
        "resource_artifact": EXPECTED_RESOURCE,
        "resource_summary_sha256": resource_id["summary_sha256"],
        "resource_capped_ids_sha256": resource_id["capped_ids_sha256"],
        "preclean_ids_sha256": ids_sha,
    }
    completed = {
        "census": sha256_file(census_dir / "_COMPLETE.json"),
        "resource": resource_id["complete_sha256"],
    }
    return c, resource, inputs, completed


def _truncation_audit(census_dir: Path, c: dict[str, Any]) -> dict[str, Any]:
    """Stream frozen per-sample histograms; never retokenize or select labels."""
    cap = core.CONTENT_TOKENS
    affected = truncated_nodes = discarded_tokens = 0
    total_nodes = sample_count = 0
    combined: Counter[str] = Counter()
    previous: str | None = None
    for row in iter_jsonl(census_dir / "sample_census.jsonl"):
        sid = row.get("sample_id")
        if (
            not isinstance(sid, str)
            or not sid
            or (previous is not None and sid <= previous)
            or row.get("orig_split") is not None
        ):
            raise ValueError("MegaVul preclean census IDs/splits are invalid")
        previous = sid
        histogram = row.get("content_token_length_counts")
        if not isinstance(histogram, dict):
            raise ValueError(f"{sid}: missing node length histogram")
        nodes = 0
        overflow = 0
        for length, count in histogram.items():
            if (
                not isinstance(length, str)
                or not length.isdecimal()
                or str(int(length)) != length
                or type(count) is not int
                or count < 0
            ):
                raise ValueError(f"{sid}: invalid token length histogram")
            nodes += count
            combined[length] += count
            if int(length) > cap:
                overflow += count
                discarded_tokens += (int(length) - cap) * count
        if (
            nodes != row.get("nodes")
            or nodes <= 0
            or overflow > nodes
        ):
            raise ValueError(f"{sid}: node/token histogram mismatch")
        sample_count += 1
        total_nodes += nodes
        truncated_nodes += overflow
        affected += int(overflow > 0)

    lengths = c["tokenizer_census"]["content_token_lengths"]
    if (
        sample_count != c["scope"]["samples"]
        or total_nodes != c["scope"]["nodes"]
        or dict(combined) != lengths["histogram"]
        or truncated_nodes != sum(
            count for length, count in combined.items()
            if int(length) > cap
        )
    ):
        raise ValueError("MegaVul frozen census truncation audit mismatch")
    return {
        "content_token_cap": cap,
        "preclean_samples": sample_count,
        "samples_with_truncated_nodes": affected,
        "fraction_samples_with_truncated_nodes": affected / sample_count,
        "nodes": total_nodes,
        "nodes_over_content_cap": truncated_nodes,
        "fraction_nodes_over_content_cap": truncated_nodes / total_nodes,
        "discarded_content_tokens": discarded_tokens,
        "sample_drop_allowed": False,
        "clean_selection_applied": False,
    }


def prepare(
    *, census_dir: Path, resource_policy_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    c, resource, inputs, completed = _input_contract(
        census_dir, resource_policy_dir
    )
    measured = core.census_measurements(c)
    audit = _truncation_audit(census_dir, c)
    if (
        audit["nodes_over_content_cap"] != measured["nodes_over_cap"]
        or audit["fraction_nodes_over_content_cap"]
        != measured["fraction_nodes_over_cap"]
    ):
        raise ValueError("MegaVul measured truncation statistics drift")

    lengths = c["tokenizer_census"]["content_token_lengths"]
    common = core.shared_policy_fields(
        c,
        selection_policy_name=SELECTION_POLICY,
        measured=measured,
        selection_basis=(
            f"MegaVul frozen post-cap preclean p99.9="
            f"{lengths['nearest_rank']['p99_9']} content tokens; "
            f"{measured['nodes_over_cap']}/{lengths['nodes']} nodes and "
            f"{audit['samples_with_truncated_nodes']}/{audit['preclean_samples']} "
            "samples exceed the 254-token content budget. Sequence 256 "
            "retains tail headroom with bounded frozen-encoder attention cost."
        ),
    )
    policy = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "scope": {
            "universe": EXPECTED_UNIVERSE,
            "protocol_scope": "preclean",
            "samples": c["scope"]["samples"],
            "nodes": c["scope"]["nodes"],
            "common_node_cap": core.NODE_CAP,
            "official_splits": False,
            "clean_selection_applied": False,
        },
        **common,
        "truncation_audit": audit,
        "census": core.build_census_policy_fields(c, inputs),
        "resource_policy": core.build_resource_policy_fields(
            resource, inputs, artifact=EXPECTED_RESOURCE,
        ),
        "inputs": inputs,
    }
    provenance = {
        "artifact": ARTIFACT,
        "inputs": inputs,
        "completed_upstream_sha256": completed,
        "producer_sources": {
            "freeze_megavul_representation_policy.py": sha256_file(Path(__file__)),
            "representation_policy_core.py": sha256_file(Path(core.__file__)),
        },
    }
    return policy, provenance


def verify(output_dir: Path) -> None:
    core.verify_frozen_policy(output_dir, ARTIFACT)
    policy = _load(output_dir / "policy.json")
    audit = policy.get("truncation_audit", {})
    if (
        policy["scope"].get("universe") != EXPECTED_UNIVERSE
        or policy["scope"].get("protocol_scope") != "preclean"
        or policy["scope"].get("official_splits") is not False
        or policy["scope"].get("clean_selection_applied") is not False
        or audit.get("content_token_cap") != core.CONTENT_TOKENS
        or type(audit.get("preclean_samples")) is not int
        or audit["preclean_samples"] <= 0
        or audit["preclean_samples"] != policy["scope"]["samples"]
        or audit.get("nodes") != policy["scope"]["nodes"]
        or audit.get("nodes_over_content_cap")
        != policy["text"]["nodes_over_content_cap"]
        or audit.get("fraction_nodes_over_content_cap")
        != policy["text"]["fraction_nodes_over_content_cap"]
        or audit.get("sample_drop_allowed") is not False
        or audit.get("clean_selection_applied") is not False
        or type(audit.get("samples_with_truncated_nodes")) is not int
        or not 0 <= audit["samples_with_truncated_nodes"] <= audit["preclean_samples"]
        or audit.get("fraction_samples_with_truncated_nodes")
        != audit["samples_with_truncated_nodes"] / audit["preclean_samples"]
        or type(audit.get("discarded_content_tokens")) is not int
        or audit["discarded_content_tokens"] < 0
    ):
        raise ValueError("MegaVul frozen preclean/truncation policy mismatch")


def build(
    *, census_dir: Path, resource_policy_dir: Path, output_dir: Path,
) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(f"completed or partial policy immutable: {output_dir}")
    policy, provenance = prepare(
        census_dir=census_dir, resource_policy_dir=resource_policy_dir
    )
    core.freeze_policy_atomically(
        output_dir=output_dir,
        artifact=ARTIFACT,
        policy=policy,
        provenance=provenance,
    )


def check_existing(
    *, census_dir: Path, resource_policy_dir: Path, output_dir: Path,
) -> None:
    verify(output_dir)
    expected, _ = prepare(
        census_dir=census_dir, resource_policy_dir=resource_policy_dir
    )
    if expected != _load(output_dir / "policy.json"):
        raise ValueError("MegaVul frozen representation policy input/semantic drift")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--census-dir", type=Path)
    parser.add_argument("--resource-policy-dir", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    output = args.output_dir.resolve()
    if args.verify:
        verify(output)
        print("MegaVul representation policy integrity: PASS")
        return
    if args.census_dir is None or args.resource_policy_dir is None:
        parser.error("--census-dir and --resource-policy-dir are required")
    kwargs = {
        "census_dir": args.census_dir.resolve(),
        "resource_policy_dir": args.resource_policy_dir.resolve(),
        "output_dir": output,
    }
    if args.check_existing:
        check_existing(**kwargs)
        print("MegaVul representation policy input compatibility: PASS")
    else:
        build(**kwargs)
        print("MegaVul representation policy freeze: PASS")


if __name__ == "__main__":
    main()
