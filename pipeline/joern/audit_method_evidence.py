from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
from collections import Counter
from pathlib import Path

try:
    from pipeline.macro.artifact_io import iter_jsonl, sha256_file
    from pipeline.joern.method_recovery import RECOVERY_POLICY, target_evidence
except ModuleNotFoundError:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from pipeline.macro.artifact_io import iter_jsonl, sha256_file
    from pipeline.joern.method_recovery import RECOVERY_POLICY, target_evidence

AUDITOR = {"name": "method_evidence_audit", "version": 1}
SCHEMA_VERSION = 1


def compact(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()

def pretty(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()


def sample_sort_key(sample_id: str) -> tuple[int, int, str]:
    match = re.search(r"(?:^|_)(\d+)$", sample_id)
    if match is not None:
        return (0, int(match.group(1)), sample_id)
    return (1, 0, sample_id)


def dataset_from_summary(path: Path) -> str:
    summary = json.loads(path.read_text())
    dataset = summary.get("dataset")
    if not isinstance(dataset, str) or not dataset:
        raise ValueError(f"artifact summary lacks non-empty dataset identity: {path}")
    return dataset


def build(parser_inputs: Path, sample_context: Path, output_dir: Path) -> None:
    selected: dict[str, str] = {}
    parser_summary = parser_inputs / "summary.json"
    dataset = dataset_from_summary(parser_summary)
    parser_rows = parser_inputs / "parser_input_views.jsonl"
    for row in iter_jsonl(parser_rows):
        if row.get("terminal_status") != "parser_ready":
            continue
        for sample_id in row.get("selected_sample_ids", []):
            if sample_id in selected:
                raise ValueError(f"parser-ready sample appears in multiple views: {sample_id}")
            selected[sample_id] = row["view_id"]
    contexts = {}
    for row in iter_jsonl(sample_context):
        sample_id = row.get("id")
        if sample_id in selected:
            contexts[sample_id] = row
    missing = sorted(set(selected) - set(contexts))
    if missing:
        raise ValueError(f"missing sample contexts: {missing[:5]}")

    staging = output_dir.with_name(output_dir.name + ".tmp")
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    digest = hashlib.sha256(); counts = Counter()
    with (staging / "sample_method_evidence.jsonl").open("wb") as handle:
        for sample_id in sorted(selected, key=sample_sort_key):
            evidence = target_evidence(contexts[sample_id])
            row = {
                "sample_id": sample_id,
                "view_id": selected[sample_id], "source_mode": evidence.source_mode,
                "evidence_kind": evidence.evidence_kind,
                "target_line_start": evidence.target_line_start,
                "target_line_end": evidence.target_line_end,
            }
            payload = compact(row); handle.write(payload); digest.update(payload)
            counts[evidence.source_mode] += 1
        handle.flush(); os.fsync(handle.fileno())
    summary = {
        "schema_version": SCHEMA_VERSION,
        "artifact": AUDITOR,
        "dataset": dataset,
        "recovery_policy": RECOVERY_POLICY,
        "inputs": {
            "parser_input_summary_sha256": sha256_file(parser_summary),
            "parser_input_views_sha256": sha256_file(parser_rows),
            "sample_context_sha256": sha256_file(sample_context),
        },
        "counts": {
            "parser_ready_samples": len(selected),
            "full_file_samples": counts["full_file"],
            "canonical_snippet_samples": counts["canonical_snippet"],
        },
        "scope": {
            "jsonl_order": "numeric_trailing_sample_index_then_lexical_fallback",
        },
        "invariants": {
            "all_parser_ready_samples_have_context": len(contexts) == len(selected),
            "all_full_file_samples_have_verified_span": counts["full_file"] == sum(
                1 for sid in selected if contexts[sid]["source_mode"] == "full_file"
            ),
        },
        "artifacts": {
            "sample_method_evidence.jsonl": {
                "rows": len(selected), "sha256": digest.hexdigest()
            }
        },
    }
    summary_bytes = pretty(summary)
    (staging / "summary.json").write_bytes(summary_bytes)
    complete = {
        "schema_version": SCHEMA_VERSION,
        "artifact": AUDITOR,
        "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        "sample_method_evidence_sha256": digest.hexdigest(),
    }
    (staging / "_COMPLETE.json").write_bytes(pretty(complete))
    os.replace(staging, output_dir)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--parser-inputs", type=Path, required=True)
    ap.add_argument("--sample-context", type=Path, required=True)
    ap.add_argument("--output-dir", type=Path, required=True)
    args = ap.parse_args()
    build(args.parser_inputs, args.sample_context, args.output_dir)


if __name__ == "__main__":
    main()
