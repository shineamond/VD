from __future__ import annotations

import argparse
from pathlib import Path

if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.dedup import final_function_families_core as core

ARTIFACT = {"name": "diversevul_final_function_family_relations", "version": 4}
_REQUIRED_G1 = {"name": "diversevul_function_family_relations", "version": 4}
_REQUIRED_NEAR = {"name": "diversevul_near_clone_relations", "version": 4}
FAMILY_SCHEMA = {"name": "diversevul_final_function_family", "version": 1}


def build(*, g1_dir: Path, near_clone_dir: Path, output_dir: Path) -> None:
    core.build_final_families(
        g1_dir=g1_dir,
        near_clone_dir=near_clone_dir,
        output_dir=output_dir,
        artifact=ARTIFACT,
        g1_artifact=_REQUIRED_G1,
        near_artifact=_REQUIRED_NEAR,
        family_schema=FAMILY_SCHEMA,
        component_namespace="diversevul_final_function_family_v1",
        producer_path=Path(__file__),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--g1-dir", type=Path, required=True)
    parser.add_argument("--near-clone-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    build(
        g1_dir=args.g1_dir.resolve(),
        near_clone_dir=args.near_clone_dir.resolve(),
        output_dir=args.output_dir.resolve(),
    )


if __name__ == "__main__":
    main()
