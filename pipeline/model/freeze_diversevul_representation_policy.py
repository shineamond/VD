from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import atomic_write_bytes, pretty_json_bytes, sha256_file
from pipeline.dedup.freeze_diversevul_common_resource_policy import (
    ARTIFACT as RESOURCE_ARTIFACT,
)
from pipeline.model import diversevul_representation_census as census
from pipeline.model import representation_policy_core as core

ARTIFACT = {"name": "diversevul_representation_policy", "version": 3}
EXPECTED_CENSUS = census.ARTIFACT
EXPECTED_RESOURCE = RESOURCE_ARTIFACT
EXPECTED_UNIVERSE = "DV_preclean_qualified_v1"
SELECTION_POLICY = "preclean_token_census_compute_information_tradeoff_v1"


def _load(path: Path) -> dict[str, Any]:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise TypeError(f"{path}: JSON object required")
    return obj


def _input_contract(
    census_dir: Path, resource_policy_dir: Path
) -> tuple[dict[str, Any], dict[str, Any], dict[str, str], dict[str, str]]:
    c, census_hashes = core.validated_census_summary(census_dir, EXPECTED_CENSUS)

    scope = c["scope"]
    ids_sha = c["inputs"]["universe_ids_sha256"]
    if (
        scope["universe"] != EXPECTED_UNIVERSE
        or scope["protocol_scope"] != "preclean"
        or scope.get("splits") != {"None": scope["samples"]}
        or not scope["samples"]
        or c["inputs"]["family_pools"]["preclean_ids_sha256"] != ids_sha
        or c["inputs"]["project_pools"]["preclean_ids_sha256"] != ids_sha
    ):
        raise ValueError("DiverseVul frozen preclean universe mismatch")

    rs, resource_identity = core.validated_resource_policy(
        resource_policy_dir,
        expected_artifact=EXPECTED_RESOURCE,
        expected_samples=scope["samples"],
        expected_preclean_ids_sha256=ids_sha,
    )
    capped_ids_sha = resource_identity["capped_ids_sha256"]

    inputs = {
        "census_artifact": EXPECTED_CENSUS,
        "census_summary_sha256": census_hashes["summary_sha256"],
        "census_sample_rows_sha256": census_hashes["sample_rows_sha256"],
        "resource_artifact": EXPECTED_RESOURCE,
        "resource_summary_sha256": resource_identity["summary_sha256"],
        "resource_capped_ids_sha256": capped_ids_sha,
        "preclean_ids_sha256": ids_sha,
        "family_clean_ids_sha256": c["inputs"]["family_pools"]["clean_ids_sha256"],
        "project_clean_ids_sha256": c["inputs"]["project_pools"]["clean_ids_sha256"],
    }
    completion_sha = {
        "census": sha256_file(census_dir / "_COMPLETE.json"),
        "resource": resource_identity["complete_sha256"],
    }
    return c, rs, inputs, completion_sha


def prepare(
    *,
    census_dir: Path,
    resource_policy_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    c, rs, inputs, complete_shas = _input_contract(census_dir, resource_policy_dir)
    t = c["tokenizer_census"]["content_token_lengths"]
    measured = core.census_measurements(c)
    common = core.shared_policy_fields(
        c,
        selection_policy_name=SELECTION_POLICY,
        measured=measured,
        selection_basis=(
            f"DiverseVul frozen preclean p99.9={t['nearest_rank']['p99_9']} "
            f"content tokens; {measured['nodes_over_cap']}/{t['nodes']} nodes "
            "exceed 254 content tokens; sequence 256 retains tail headroom "
            "while bounding frozen-encoder attention cost."
        ),
    )
    policy = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "scope": {
            "universe": c["scope"]["universe"],
            "protocol_scope": "preclean",
            "samples": c["scope"]["samples"],
            "nodes": c["scope"]["nodes"],
            "common_node_cap": rs["selected_common_node_cap"],
            "family_clean_samples": c["frozen_protocols"]["family_clean_samples"],
            "project_clean_samples": c["frozen_protocols"]["project_clean_samples"],
        },
        **common,
        "census": core.build_census_policy_fields(c, inputs),
        "resource_policy": core.build_resource_policy_fields(
            rs,
            inputs,
            artifact=EXPECTED_RESOURCE,
            nearest_rank_p99_9_nodes_before_cap=rs["nearest_rank_p99_9_nodes"],
        ),
        "inputs": inputs,
    }
    provenance = {
        "artifact": ARTIFACT,
        "inputs": inputs,
        "completed_upstream_sha256": complete_shas,
        "producer_sources": {
            "freeze_diversevul_representation_policy.py": sha256_file(Path(__file__)),
            "representation_policy_core.py": sha256_file(Path(core.__file__)),
        },
    }
    return policy, provenance


def verify(output_dir: Path) -> None:
    core.verify_frozen_policy(output_dir, ARTIFACT)


def build(*, census_dir: Path, resource_policy_dir: Path, output_dir: Path) -> None:
    if output_dir.exists():
        raise FileExistsError(
            f"completed or partial representation policy output exists: {output_dir}"
        )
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
    *, census_dir: Path, resource_policy_dir: Path, output_dir: Path
) -> None:
    verify(output_dir)
    expected, _ = prepare(
        census_dir=census_dir, resource_policy_dir=resource_policy_dir
    )
    if expected != _load(output_dir / "policy.json"):
        raise ValueError("frozen representation policy input/semantic drift")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--census-dir", type=Path)
    parser.add_argument("--resource-policy-dir", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    if args.verify:
        verify(args.output_dir.resolve())
        print("DiverseVul representation policy integrity: PASS")
        return
    if args.census_dir is None or args.resource_policy_dir is None:
        parser.error("census-dir and resource-policy-dir are required")
    kwargs = {
        "census_dir": args.census_dir.resolve(),
        "resource_policy_dir": args.resource_policy_dir.resolve(),
        "output_dir": args.output_dir.resolve(),
    }
    if args.check_existing:
        check_existing(**kwargs)
        print("DiverseVul representation policy input compatibility: PASS")
    else:
        build(**kwargs)
        print("DiverseVul representation policy freeze: PASS")


if __name__ == "__main__":
    main()
