"""Freeze reviewed MegaVul near-clone soft relations at Jaccard 0.95."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.dedup import (
    megavul_near_clone_common as common,
    near_clone_relations_core as core,
)
from pipeline.dedup.diversevul_dedup_common import validate_completed_artifact

ARTIFACT = {"name": "megavul_near_clone_relations", "version": 1}
FROZEN_POLICY = {
    "normalization_policy": {
        "name": "conservative_source_token_normalization", "version": 1,
    },
    "shingle_size": 7,
    "candidate_policy": {
        "name": "token_shingle_kmv_candidate_generation", "version": 1,
        "kmv_sketch_size": 16,
        "candidate_shared_sketch_hashes_min": 1,
        "candidate_min_possible_jaccard": 0.70,
    },
    "exact_similarity": "set_jaccard_over_unique_7_token_shingles",
    "threshold": 0.95,
    "minimum_shared_shingles": None,
    "threshold_origin": "explicit_reviewed_transfer_from_primevul_diversevul",
}


def _manual_review_specs() -> list[dict[str, str]]:
    """Source-inspected examples from the MegaVul G1-bridging boundary.

    These are soft-leakage policy examples, not verified vulnerable/patch pairs.
    Every row must exist in the frozen exact audit and stay on its stated side
    of the 0.95 threshold; the shared core rejects missing/drifting evidence.
    """
    return [
        {
            "a": "megavul_256778_func",
            "b": "megavul_89888_func",
            "side": "accepted",
            "review": (
                "Linux l2cap_move_channel_confirm across mirrors; "
                "one revision adds/removes l2cap_chan_put, soft lineage only"
            ),
        },
        {
            "a": "megavul_146065_func",
            "b": "megavul_146066_func",
            "side": "accepted",
            "review": (
                "OpenJPEG opj_pi_next_lrcp versus opj_pi_next_rlcp switches "
                "loop nesting; distinct traversal semantics, soft family only"
            ),
        },
        {
            "a": "megavul_176971_before",
            "b": "megavul_39751_before",
            "side": "accepted",
            "review": (
                "PSD ReadPSDLayers/ReadPSDLayersInternal copied parser with "
                "signed length reads and an added blob-size safety check"
            ),
        },
        {
            "a": "megavul_107953_func",
            "b": "megavul_211110_func",
            "side": "rejected_boundary",
            "review": (
                "JPEG versus PSD writeMetadata wrappers share template code "
                "but write different image formats, just below 0.95"
            ),
        },
        {
            "a": "megavul_221179_func",
            "b": "megavul_258077_func",
            "side": "rejected_boundary",
            "review": (
                "Linux brcmf_free_wiphy same-function versions differ by an "
                "added wiphy_free; likely soft-lineage false negative"
            ),
        },
        {
            "a": "megavul_176971_after",
            "b": "megavul_259923_after",
            "side": "rejected_boundary",
            "review": (
                "PSD ReadPSDLayers/Internal closely related revisions with "
                "alpha-trait and blob-read changes, just below 0.95"
            ),
        },
    ]


def _selection_basis(
    census: dict, edges: list[dict], reviewed: list[dict],
    queue: list[dict],
) -> dict:
    bridging = [row["shared_shingles"] for row in edges if not row["same_g1_family"]]
    accepted = sum(row["side"] == "accepted" for row in reviewed)
    rejected = sum(row["side"] == "rejected_boundary" for row in reviewed)
    return {
        "threshold_review_basis": (
            "transferred_0_95_threshold_plus_cross_G1_source_review"
        ),
        "source_manual_review_specs": len(reviewed),
        "boundary_examples_individually_verified": bool(reviewed),
        "labels_used_to_select_threshold": False,
        "official_split_used_to_select_threshold": False,
        "downstream_accuracy_used": False,
        "boundary_review_queue_rows": len(queue),
        "max_component_size_at_threshold": census["max_component_size"],
        "corpus_geometry": {
            "near_clone_edges_at_threshold": census[
                "near_clone_edges_at_or_above_threshold"
            ],
            "g1_bridging_near_clone_edges": census[
                "g1_bridging_near_clone_edges"
            ],
            "cross_repository_near_clone_edges": census[
                "cross_repository_near_clone_edges"
            ],
            "components_gt_100": census["components_gt_100"],
            "minimum_shared_shingles_among_g1_bridges": (
                min(bridging) if bridging else None
            ),
        },
        "manual_boundary_review": {
            "source_inspected_examples": len(reviewed),
            "accepted_soft_examples": accepted,
            "rejected_boundary_examples": rejected,
            "finding": (
                "at/above 0.95 covers source-lineage mirrors, file moves and "
                "copied sibling implementations; below 0.95 includes both "
                "format-specific wrappers and some true function revisions"
            ),
            "scope": (
                "representative source-inspected examples only; remaining "
                "near-clone edges and review queue were not individually verified"
            ),
            "minimum_shared_shingle_gate_added": False,
            "reason_no_extra_minimum": (
                "short ported functions can be real leakage links, while "
                "high-support sibling methods can differ in execution semantics"
            ),
        },
        "limitations": (
            "Jaccard similarity gives soft leakage groups, not semantic "
            "equivalence or verified vulnerable/patch pairs"
        ),
    }


def build(*, exact_audit_dir: Path, output_dir: Path) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    _, inputs, edges, reviewed, queue, census = core.prepare_frozen_relations(
        exact_audit_dir,
        exact_artifact=common.EXACT_ARTIFACT,
        frozen_policy=FROZEN_POLICY,
        review_specs=_manual_review_specs(),
        with_review_queue=True,
        review_purpose="audit_megavul_threshold_transfer",
    )
    core.publish_frozen_relations(
        output_dir=output_dir,
        artifact=ARTIFACT,
        producer_path=Path(__file__),
        frozen_policy=FROZEN_POLICY,
        inputs=inputs,
        edges=edges,
        reviewed=reviewed,
        review_queue=queue,
        census=census,
        selection_basis=_selection_basis(census, edges, reviewed, queue),
        extra_scope={
            "threshold_transferred_not_reoptimized": True,
            "candidate_before_after_pairs_remain_unverified": True,
            "training_authorized": False,
            "ranking_authorized": False,
        },
        with_review_queue=True,
    )


def verify_existing(*, exact_audit_dir: Path, output_dir: Path) -> None:
    _, inputs, edges, reviewed, queue, census = core.prepare_frozen_relations(
        exact_audit_dir,
        exact_artifact=common.EXACT_ARTIFACT,
        frozen_policy=FROZEN_POLICY,
        review_specs=_manual_review_specs(),
        with_review_queue=True,
        review_purpose="audit_megavul_threshold_transfer",
    )
    summary, _ = validate_completed_artifact(output_dir, ARTIFACT)
    decision = json.loads((output_dir / "threshold_decision.json").read_text())
    if (
        summary.get("inputs") != inputs
        or summary.get("frozen_policy") != FROZEN_POLICY
        or summary.get("threshold_component_census") != census
        or summary.get("counts", {}).get("near_clone_edges") != len(edges)
        or summary.get("counts", {}).get("threshold_boundary_review_queue_rows")
        != len(queue)
        or summary.get("counts", {}).get("manual_review_boundary_examples")
        != len(reviewed)
        or list(iter_jsonl(output_dir / "near_clone_edges.jsonl")) != edges
        or list(iter_jsonl(
            output_dir / "manual_review_boundary_examples.jsonl"
        )) != reviewed
        or list(iter_jsonl(output_dir / "threshold_boundary_review_queue.jsonl")) != queue
        or summary.get("scope", {}).get(
            "candidate_before_after_pairs_remain_unverified"
        ) is not True
        or summary.get("scope", {}).get("training_authorized") is not False
        or summary.get("scope", {}).get("ranking_authorized") is not False
        or decision.get("frozen_policy") != FROZEN_POLICY
        or decision.get("observed_census_at_threshold") != census
        or decision.get("selection_basis") != _selection_basis(
            census, edges, reviewed, queue
        )
    ):
        raise ValueError("MegaVul frozen near-clone policy/inputs mismatch")
    if sha256_file(output_dir / "near_clone_edges.jsonl") != (
        summary["outputs"]["near_clone_edges.jsonl"]["sha256"]
    ):
        raise ValueError("MegaVul near-clone edge checksum mismatch")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--exact-audit-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    if args.check_existing:
        verify_existing(
            exact_audit_dir=args.exact_audit_dir, output_dir=args.output_dir
        )
    else:
        build(
            exact_audit_dir=args.exact_audit_dir, output_dir=args.output_dir,
        )


if __name__ == "__main__":
    main()
