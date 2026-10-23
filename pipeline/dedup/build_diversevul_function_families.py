from __future__ import annotations

import argparse
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.dedup import family_components_core
from pipeline.dedup.diversevul_dedup_common import load_canonical_metadata


ARTIFACT = {"name": "diversevul_function_family_relations", "version": 4}
RELATION_SCHEMA = {"name": "diversevul_function_family_relations", "version": 2}
_REQUIRED_EFFECTIVE = {
    "name": "git_authoritative_statement_graphs_effective", "version": 10
}
_REQUIRED_CAP = {"name": "diversevul_common_resource_policy", "version": 3}
_REQUIRED_HARD_EQ = {"name": "diversevul_hard_equivalence", "version": 4}
_REQUIRED_HARD_SCHEMA = {"name": "diversevul_hard_equivalence", "version": 2}


def build(
    *,
    effective_dir: Path,
    resource_policy_dir: Path,
    hard_equivalence_dir: Path,
    canonical_root: Path,
    output_dir: Path,
) -> None:
    if output_dir.exists():
        raise FileExistsError(output_dir)
    prepared = family_components_core.prepare_family_relations(
        effective_dir=effective_dir,
        resource_policy_dir=resource_policy_dir,
        hard_equivalence_dir=hard_equivalence_dir,
        expected_effective=_REQUIRED_EFFECTIVE,
        expected_cap=_REQUIRED_CAP,
        expected_hard=_REQUIRED_HARD_EQ,
        hard_relation_schema=_REQUIRED_HARD_SCHEMA,
        strict_line_bounds=True,
    )
    canonical_hashes: dict[str, str] = {}

    def join_canonical_labels(samples: dict[str, dict]) -> None:
        metadata, hashes = load_canonical_metadata(canonical_root, set(samples))
        for sample_id, row in metadata.items():
            samples[sample_id].update(row)
        canonical_hashes.update(hashes)

    families = family_components_core.compute_family_relations(
        prepared,
        component_namespace="diversevul_function_family_relations_v1",
        split_none_first=True,
        official_pair_edges=[],
        enrich_labels=join_canonical_labels,
    )
    inputs = {
        "effective": {
            key: digest for key, digest in prepared.effective_hashes.items()
            if key != "complete_sha256"
        },
        "resource_policy": prepared.resource_identity,
        "hard_equivalence": prepared.hard_identity,
        "canonical": canonical_hashes,
    }
    family_components_core.publish_family_relations(
        prepared=prepared,
        families=families,
        artifact=ARTIFACT,
        relation_schema=RELATION_SCHEMA,
        inputs=inputs,
        official_pair_edges=[],
        pair_completeness_rows=[],
        official_pairs=None,
        output_dir=output_dir,
        producer_path=Path(__file__),
        temp_prefix=".diversevul-function-families-",
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--effective-dir", type=Path, required=True)
    parser.add_argument("--resource-policy-dir", type=Path, required=True)
    parser.add_argument("--hard-equivalence-dir", type=Path, required=True)
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(
        effective_dir=args.effective_dir.resolve(),
        resource_policy_dir=args.resource_policy_dir.resolve(),
        hard_equivalence_dir=args.hard_equivalence_dir.resolve(),
        canonical_root=args.canonical_root.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
