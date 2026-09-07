from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

RECOVERY_POLICY = {"name": "target_method_recovery", "version": 2}


@dataclass(frozen=True)
class TargetEvidence:
    sample_id: str
    source_mode: str
    target_line_start: int | None
    target_line_end: int | None
    evidence_kind: str


def target_evidence(sample_context: dict[str, Any]) -> TargetEvidence:
    sample_id = sample_context.get("id")
    source_mode = sample_context.get("source_mode")
    if not isinstance(sample_id, str):
        raise ValueError("sample context lacks string id")
    if source_mode == "full_file":
        start = sample_context.get("snippet_match_start_line")
        end = sample_context.get("snippet_match_end_line")
        if not isinstance(start, int) or not isinstance(end, int) or start < 1 or end < start:
            raise ValueError(f"full-file sample {sample_id} lacks verified snippet span")
        return TargetEvidence(sample_id, source_mode, start, end, "verified_full_file_snippet_span")
    if source_mode == "canonical_snippet":
        return TargetEvidence(sample_id, source_mode, None, None, "sample_specific_canonical_snippet_source")
    raise ValueError(f"unsupported source mode for {sample_id}: {source_mode!r}")


def usable_methods(methods: Iterable[dict[str, Any]], filename: str) -> list[dict[str, Any]]:
    rows = []
    for row in methods:
        if row.get("filename") != filename or row.get("is_external") is True:
            continue
        if row.get("name") == "<global>":
            continue
        start, end = row.get("line_start"), row.get("line_end")
        if not isinstance(start, int) or not isinstance(end, int) or start < 1 or end < start:
            continue
        rows.append(row)
    rows.sort(key=lambda r: (r["line_start"], r["line_end"], r.get("full_name", ""), r.get("name", "")))
    return rows


def _resolved(sample_id: str, evidence: TargetEvidence, method: dict[str, Any], candidates: int) -> dict[str, Any]:
    return {
        "sample_id": sample_id,
        "terminal_status": "target_method_resolved",
        "recovery_policy": RECOVERY_POLICY,
        "evidence_kind": evidence.evidence_kind,
        "target_line_start": evidence.target_line_start,
        "target_line_end": evidence.target_line_end,
        "candidate_count": candidates,
        "method": {
            "name": method.get("name"), "full_name": method.get("full_name"),
            "line_start": method["line_start"], "line_end": method["line_end"],
            "filename": method.get("filename"),
            "node_count": method.get("node_count"),
        },
    }


def recover_method(
    evidence: TargetEvidence,
    methods: Iterable[dict[str, Any]],
    filename: str,
    canonical_snippet_span: tuple[int, int] | None = None,
) -> dict[str, Any]:
    rows = usable_methods(methods, filename)
    if evidence.source_mode == "full_file":
        assert evidence.target_line_start is not None and evidence.target_line_end is not None
        candidates = [
            row for row in rows
            if row["line_start"] <= evidence.target_line_start
            and row["line_end"] >= evidence.target_line_end
        ]
        if not candidates:
            return {
                "sample_id": evidence.sample_id,
                "terminal_status": "target_method_missing",
                "recovery_policy": RECOVERY_POLICY,
                "evidence_kind": evidence.evidence_kind,
                "target_line_start": evidence.target_line_start,
                "target_line_end": evidence.target_line_end,
                "candidate_count": 0,
                "method": None,
            }
        width = min(row["line_end"] - row["line_start"] for row in candidates)
        tightest = [row for row in candidates if row["line_end"] - row["line_start"] == width]
        if len(tightest) == 1:
            return _resolved(evidence.sample_id, evidence, tightest[0], len(candidates))
        return {
            "sample_id": evidence.sample_id,
            "terminal_status": "target_method_ambiguous",
            "recovery_policy": RECOVERY_POLICY,
            "evidence_kind": evidence.evidence_kind,
            "target_line_start": evidence.target_line_start,
            "target_line_end": evidence.target_line_end,
            "candidate_count": len(tightest),
            "method": None,
        }

    if canonical_snippet_span is None:
        raise ValueError(f"canonical-snippet sample {evidence.sample_id} lacks physical snippet span")
    snippet_start, snippet_end = canonical_snippet_span
    if snippet_start < 1 or snippet_end < snippet_start:
        raise ValueError(f"invalid canonical-snippet span for {evidence.sample_id}")
    candidates = [
        row for row in rows
        if row["line_start"] <= snippet_start and row["line_end"] >= snippet_end
    ]
    if not candidates:
        return {
            "sample_id": evidence.sample_id,
            "terminal_status": "target_method_missing",
            "recovery_policy": RECOVERY_POLICY,
            "evidence_kind": "sample_specific_canonical_snippet_physical_extent",
            "target_line_start": snippet_start,
            "target_line_end": snippet_end,
            "candidate_count": 0,
            "method": None,
        }
    width = min(row["line_end"] - row["line_start"] for row in candidates)
    tightest = [row for row in candidates if row["line_end"] - row["line_start"] == width]
    snippet_evidence = TargetEvidence(
        evidence.sample_id,
        evidence.source_mode,
        snippet_start,
        snippet_end,
        "sample_specific_canonical_snippet_physical_extent",
    )
    if len(tightest) == 1:
        return _resolved(evidence.sample_id, snippet_evidence, tightest[0], len(candidates))
    return {
        "sample_id": evidence.sample_id,
        "terminal_status": "target_method_ambiguous",
        "recovery_policy": RECOVERY_POLICY,
        "evidence_kind": snippet_evidence.evidence_kind,
        "target_line_start": snippet_start,
        "target_line_end": snippet_end,
        "candidate_count": len(tightest),
        "method": None,
    }
