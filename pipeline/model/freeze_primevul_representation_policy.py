from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import sha256_file
from pipeline.dedup.freeze_primevul_common_resource_policy import (
    ARTIFACT as RESOURCE_ARTIFACT,
)
from pipeline.model import representation_policy_core as core
from pipeline.model.primevul_representation_census import (
    ARTIFACT as EXPECTED_CENSUS,
    PROTOCOL_SCOPE,
    UNIVERSE,
)

ARTIFACT = {"name": "primevul_representation_policy", "version": 7}
EXPECTED_RESOURCE = RESOURCE_ARTIFACT
EXPECTED_TOKENIZER = {
    "repo_id": core.TOKENIZER_REPO,
    "revision": core.TOKENIZER_REVISION,
}
KIND_IDS = core.KIND_IDS
CONTROL_IDS = core.CONTROL_IDS
SEMANTIC_RELATION_IDS = core.SEMANTIC_RELATION_IDS
MESSAGE_RELATION_IDS = core.MESSAGE_RELATION_IDS
CFG_LABEL_IDS = core.CFG_LABEL_IDS
MAX_CONTENT_TOKENS = core.CONTENT_TOKENS
SPECIAL_TOKEN_OVERHEAD = core.SPECIAL_TOKENS
MAX_SEQUENCE_TOKENS = core.SEQUENCE_TOKENS
COMMON_NODE_CAP = core.NODE_CAP
EXPECTED_PRECLEAN_SAMPLES = 119142
SCOPE_DEPTH_CAP = core.SCOPE_DEPTH_CAP
SCOPE_DEPTH_OVERFLOW_ID = core.SCOPE_DEPTH_OVERFLOW_ID
SELECTION_POLICY = "corrected_preclean_token_census_compute_information_tradeoff_v2"


def prepare(
    *, census_dir: Path, resource_policy_dir: Path
) -> tuple[dict[str, Any], dict[str, Any]]:
    census, hashes = core.validated_census_summary(census_dir, EXPECTED_CENSUS)
    scope = census["scope"]
    if (
        scope.get("universe") != UNIVERSE
        or scope.get("protocol_scope") != PROTOCOL_SCOPE
        or scope.get("samples") != EXPECTED_PRECLEAN_SAMPLES
    ):
        raise ValueError("representation policy requires canonical preclean census")

    ids_sha = census["inputs"]["universe_ids_sha256"]
    resource_summary, resource_identity = core.validated_resource_policy(
        resource_policy_dir,
        expected_artifact=EXPECTED_RESOURCE,
        expected_samples=scope["samples"],
        expected_preclean_ids_sha256=ids_sha,
    )

    measurements = core.census_measurements(census)
    lengths = census["tokenizer_census"]["content_token_lengths"]
    common = core.shared_policy_fields(
        census,
        selection_policy_name=SELECTION_POLICY,
        measured=measurements,
        selection_basis=(
            f"corrected-lineage preclean p99.9={lengths['nearest_rank']['p99_9']} "
            f"content tokens; {measurements['nodes_over_cap']}/{lengths['nodes']} nodes "
            "exceed 254 content tokens; sequence 256 retains tail headroom "
            "while bounding frozen-encoder attention cost"
        ),
    )
    inputs = {
        "census_artifact": EXPECTED_CENSUS,
        "census_summary_sha256": hashes["summary_sha256"],
        "census_sample_rows_sha256": hashes["sample_rows_sha256"],
        "resource_artifact": EXPECTED_RESOURCE,
        "resource_summary_sha256": resource_identity["summary_sha256"],
        "resource_capped_ids_sha256": resource_identity["capped_ids_sha256"],
        "preclean_ids_sha256": ids_sha,
    }
    policy = {
        "schema_version": 1,
        "artifact": ARTIFACT,
        "scope": {
            "universe": scope["universe"],
            "protocol_scope": scope["protocol_scope"],
            "samples": scope["samples"],
            "nodes": scope["nodes"],
            "common_node_cap": COMMON_NODE_CAP,
        },
        **common,
        "census": {
            "summary_sha256": hashes["summary_sha256"],
            "sample_census_sha256": hashes["sample_rows_sha256"],
            "token_length_nearest_rank": lengths["nearest_rank"],
            "token_length_max": lengths["max"],
            "scope_depth_histogram": census["scope_depth_census"]["histogram"],
            "control_type_counts": census["control_type_census"]["counts"],
            "cfg_label_counts": census["cfg_label_contract"]["counts"],
        },
        "resource_policy": {
            "artifact": EXPECTED_RESOURCE,
            "summary_sha256": resource_identity["summary_sha256"],
            "capped_ids_sha256": resource_identity["capped_ids_sha256"],
            "selected_common_node_cap": resource_summary["selected_common_node_cap"],
            "nearest_rank_p99_9_nodes_before_cap": resource_summary[
                "nearest_rank_p99_9_nodes"
            ],
            "cap_selection_policy": resource_summary["cap_selection_policy"],
            "gpu_boundary_contract": resource_summary["gpu_boundary_contract"],
        },
        "inputs": inputs,
    }
    provenance = {
        "artifact": ARTIFACT,
        "inputs": inputs,
        "completed_upstream_sha256": {
            "census": sha256_file(census_dir / "_COMPLETE.json"),
            "resource": resource_identity["complete_sha256"],
        },
        "producer_sources": {
            "freeze_primevul_representation_policy.py": sha256_file(Path(__file__)),
            "representation_policy_core.py": sha256_file(Path(core.__file__)),
        },
    }
    return policy, provenance


def build(
    *, census_dir: Path, resource_policy_dir: Path, output_dir: Path
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    policy, provenance = prepare(
        census_dir=census_dir, resource_policy_dir=resource_policy_dir
    )
    core.freeze_policy_atomically(
        output_dir=output_dir,
        artifact=ARTIFACT,
        policy=policy,
        provenance=provenance,
    )


def verify(output_dir: Path) -> None:
    core.verify_frozen_policy(output_dir, ARTIFACT)


def check_existing(
    *, census_dir: Path, resource_policy_dir: Path, output_dir: Path
) -> None:
    verify(output_dir)
    expected, _ = prepare(
        census_dir=census_dir, resource_policy_dir=resource_policy_dir
    )
    actual = json.loads((output_dir / "policy.json").read_text(encoding="utf-8"))
    if actual != expected:
        raise ValueError("PrimeVul frozen representation policy input/semantic drift")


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
        print(f"PrimeVul representation policy integrity: PASS ({output})")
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
        print("PrimeVul representation policy input compatibility: PASS")
    else:
        build(**kwargs)


if __name__ == "__main__":
    main()
