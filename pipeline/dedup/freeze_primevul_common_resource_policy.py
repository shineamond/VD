from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.dedup import common_resource_policy_core as cap_core
from pipeline.dedup import cpu_tensor_resource_core as cpu
from pipeline.dedup.audit_primevul_cpu_tensor_resources import (
    ARTIFACT as REQUIRED_AUDIT,
)

ARTIFACT = {"name": "primevul_common_resource_policy", "version": 3}
CAP_SELECTION_POLICY = cpu.CAP_SELECTION_POLICY
OUTPUT_FILES = cap_core.OUTPUT_FILES


def verify_existing(*, audit_dir: Path, output_dir: Path) -> dict[str, Any]:
    return cap_core.verify_frozen_policy(
        audit_dir=audit_dir,
        output_dir=output_dir,
        expected_audit=REQUIRED_AUDIT,
        artifact=ARTIFACT,
        error_label="PrimeVul common resource policy",
    )


def build(*, audit_dir: Path, output_dir: Path) -> None:
    cap_core.build_frozen_policy(
        audit_dir=audit_dir,
        output_dir=output_dir,
        expected_audit=REQUIRED_AUDIT,
        artifact=ARTIFACT,
        include_projects=False,
        producer_path=Path(__file__),
        temp_prefix=".primevul-common-resource-",
        error_label="PrimeVul common resource policy",
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    if args.check_existing:
        verify_existing(audit_dir=args.audit_dir, output_dir=args.output_dir)
    else:
        build(audit_dir=args.audit_dir, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
