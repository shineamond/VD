"""Conservative lexical function-name evidence for MegaVul Git source occurrences.

Consumes immutable exact-occurrence evidence from the direct Git verification.
No Git access or AST is required. A name in a plausible declaration is useful
evidence, NOT proof of repository/function identity or training eligibility.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import tempfile
from collections import Counter
from itertools import zip_longest
from pathlib import Path

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import (
    atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
)
from pipeline.output_lock import output_lock
from pipeline.project_context.verify_megavul_git_source_direct import (
    ROW_FILE as DIRECT_ROWS, verify_output as verify_direct,
)

ARTIFACT = {"name": "megavul_git_source_function_identity_evidence", "version": 2}
ROW_FILE = "megavul_source_function_identity.jsonl"
HEADER_LIMIT = 8192
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z_0-9]*\Z")
CONTROL = {"if", "for", "while", "switch", "catch", "return", "sizeof"}


def strip_leading_comments(source: str) -> str:
    """Skip top-of-snippet comments, without treating strings as comments."""
    rest = source.lstrip()
    while rest:
        if rest.startswith("//"):
            pos = rest.find("\n")
            if pos < 0:
                return ""
            rest = rest[pos + 1:].lstrip()
        elif rest.startswith("/*"):
            pos = rest.find("*/", 2)
            if pos < 0:
                return ""
            rest = rest[pos + 2:].lstrip()
        else:
            break
    return rest


def lexical_name_evidence(code: str, name: str | None) -> str:
    """Strict positive subset of C-family and Python definitions; no parser.

    An unrecognized construct is indeterminate, not a negative identity claim.
    """
    if not isinstance(name, str) or not name.strip():
        return "name_missing"
    name = name.strip()
    leaf = name.rsplit("::", 1)[-1]
    if not IDENTIFIER.fullmatch(leaf) or leaf in CONTROL:
        return "name_unsupported"
    snippet = strip_leading_comments(code[:HEADER_LIMIT].replace("\r\n", "\n"))
    if not snippet:
        return "declaration_indeterminate"
    escaped = re.escape(leaf)
    if re.match(
        rf"(?:async\s+)?def\s+{escaped}\s*\([^{{}}]*\)\s*(?:->[^:\n]+)?\s*:",
        snippet,
        flags=re.DOTALL,
    ):
        return "declaration_name_match"
    # The first block opener is a conservative upper bound for the header.
    brace = snippet.find("{")
    if brace < 0:
        return "declaration_indeterminate"
    header = snippet[:brace]
    # Reject preprocessor bodies and likely calls, assignments or declarations
    # inside unrelated statements. Skip complex macros / nested definitions.
    if any(mark in header for mark in (";", "=", "#")):
        return "declaration_indeterminate"
    match = re.search(rf"(?<![A-Za-z_0-9]){escaped}\s*\(", header)
    if match is None:
        return "declaration_name_not_found"
    prefix = header[:match.start()].strip()
    if (not prefix or prefix.endswith((".", "->", "(", ","))
            or prefix.split()[-1] in CONTROL):
        return "declaration_indeterminate"
    # At least one closing parenthesis must follow the candidate name.
    if ")" not in header[match.end():]:
        return "declaration_indeterminate"
    return "declaration_name_match"


def identity(plan_path: Path, endpoints_path: Path, canonical_path: Path,
             direct_dir: Path) -> dict:
    return {
        "plan_sha256": sha256_file(plan_path),
        "endpoints_sha256": sha256_file(endpoints_path),
        "canonical_sha256": sha256_file(canonical_path),
        "direct_rows_sha256": sha256_file(direct_dir / DIRECT_ROWS),
    }


def index_expected(conn: sqlite3.Connection, endpoints_path: Path,
                   canonical_path: Path) -> int:
    conn.execute("""CREATE TABLE expected (
        sample_id TEXT PRIMARY KEY, repo TEXT, revision TEXT NOT NULL,
        file_path TEXT NOT NULL, side TEXT NOT NULL, ordinal INTEGER NOT NULL,
        func_name TEXT, lexical_status TEXT NOT NULL
    )""")
    batch = []
    count = 0
    for endpoint, sample in zip_longest(
        iter_jsonl(endpoints_path), iter_jsonl(canonical_path),
    ):
        if endpoint is None or sample is None:
            raise ValueError("MegaVul endpoint/canonical cardinality mismatch")
        code = sample.get("code")
        meta = sample.get("meta")
        sid = endpoint.get("sample_id")
        if (not isinstance(code, str) or not isinstance(meta, dict)
                or sample.get("id") != sid
                or meta.get("func_name") != endpoint.get("func_name")
                or meta.get("file_path") != endpoint.get("file_path")
                or hashlib.sha256(code.encode("utf-8")).hexdigest()
                != endpoint.get("code_sha256")):
            raise ValueError(f"MegaVul function metadata/endpoint mismatch: {sid}")
        batch.append((
            sid, endpoint.get("repository_context"),
            endpoint["source_revision_candidate_id"], endpoint["file_path"],
            endpoint["side"], endpoint["source_record_ordinal"],
            endpoint.get("func_name"),
            lexical_name_evidence(code, endpoint.get("func_name")),
        ))
        count += 1
        if len(batch) >= 1000:
            conn.executemany("INSERT INTO expected VALUES (?,?,?,?,?,?,?,?)", batch)
            batch.clear()
    if batch:
        conn.executemany("INSERT INTO expected VALUES (?,?,?,?,?,?,?,?)", batch)
    conn.commit()
    return count


def project_rows(conn: sqlite3.Connection, direct_path: Path):
    for direct in iter_jsonl(direct_path):
        sid = direct["sample_id"]
        expected = conn.execute(
            "SELECT repo, revision, file_path, side, ordinal, func_name, lexical_status "
            "FROM expected WHERE sample_id=?", (sid,),
        ).fetchone()
        if expected is None:
            raise ValueError(f"direct evidence has unknown MegaVul endpoint: {sid}")
        repo, rev, path, side, ordinal, func_name, lexical = expected
        if (repo != direct["repository_context"]
                or rev != direct["candidate_revision"]
                or path != direct["file_path"]
                or side != direct["side"]
                or ordinal != direct["source_record_ordinal"]):
            raise ValueError(f"direct evidence endpoint mismatch: {sid}")
        source_ok = direct["status"] == "exact_unique_occurrence"
        match = source_ok and lexical == "declaration_name_match"
        status = (
            "source_unavailable" if not source_ok
            else "source_and_declaration_name_match" if match
            else lexical
        )
        yield {
            "sample_id": sid,
            "repository_context": repo,
            "candidate_revision": rev,
            "file_path": path,
            "side": side,
            "source_record_ordinal": ordinal,
            "func_name": func_name,
            "direct_status": direct["status"],
            "status": status,
            "source_occurrence_verified": source_ok,
            "declaration_name_matched": match,
            "source_identity_verified": False,
            "function_identity_verified": False,
            "training_authorized": False,
            "ranking_authorized": False,
        }


def verify_artifact(*, plan_path: Path, endpoints_path: Path,
                    canonical_path: Path, direct_dir: Path,
                    output_dir: Path) -> dict:
    if output_dir.is_symlink() or not output_dir.is_dir():
        raise ValueError("MegaVul function evidence artifact missing or symlink")
    files = {ROW_FILE, "summary.json", "provenance.json", "_COMPLETE.json"}
    actual = {
        p.relative_to(output_dir).as_posix() for p in output_dir.rglob("*")
        if p.is_file() or p.is_symlink()
    }
    if files != actual or any(p.is_symlink() for p in output_dir.rglob("*")):
        raise ValueError("MegaVul function evidence file set mismatch")
    summary = json.loads((output_dir / "summary.json").read_text())
    provenance = json.loads((output_dir / "provenance.json").read_text())
    complete = json.loads((output_dir / "_COMPLETE.json").read_text())
    if (summary.get("artifact") != ARTIFACT
            or complete.get("artifact") != ARTIFACT
            or provenance.get("artifact") != ARTIFACT
            or summary.get("schema_version") != 2):
        raise ValueError("MegaVul function evidence contract mismatch")
    for file in (ROW_FILE, "summary.json", "provenance.json"):
        if complete.get("sha256", {}).get(file) != sha256_file(output_dir / file):
            raise ValueError(f"MegaVul function evidence checksum mismatch: {file}")
    inputs = identity(plan_path, endpoints_path, canonical_path, direct_dir)
    if inputs != summary.get("inputs") or inputs != provenance.get("inputs"):
        raise ValueError("MegaVul function evidence input identity mismatch")
    contract = summary.get("contract", {})
    if (contract.get("lexical_evidence_is_not_function_authority") is not True
            or contract.get("source_occurrence_not_repository_authority") is not True
            or contract.get("training_and_ranking_authorized") is not False
            or contract.get("git_and_network_access") is not False):
        raise ValueError("MegaVul function evidence safety contract mismatch")
    status: Counter[str] = Counter()
    matched = 0
    total = 0
    seen = set()
    with (output_dir / ROW_FILE).open(encoding="utf-8") as produced:
        for direct, line in zip_longest(
            iter_jsonl(direct_dir / DIRECT_ROWS), produced,
        ):
            if direct is None or line is None:
                raise ValueError("MegaVul function evidence/direct cardinality mismatch")
            row = json.loads(line)
            sid = row["sample_id"]
            if sid in seen or sid != direct["sample_id"]:
                raise ValueError(f"MegaVul function evidence row order mismatch: {sid}")
            seen.add(sid)
            fields = ("repository_context", "candidate_revision", "file_path",
                      "side", "source_record_ordinal")
            if any(row[field] != direct[field] for field in fields):
                raise ValueError(f"MegaVul function evidence direct binding mismatch: {sid}")
            source_ok = direct["status"] == "exact_unique_occurrence"
            name_ok = row["status"] == "source_and_declaration_name_match"
            if (row["direct_status"] != direct["status"]
                    or row["source_occurrence_verified"] is not source_ok
                    or row["declaration_name_matched"] is not name_ok
                    or (name_ok and not source_ok)
                    or row["source_identity_verified"] is not False
                    or row["function_identity_verified"] is not False
                    or row["training_authorized"] is not False
                    or row["ranking_authorized"] is not False
                    or (not source_ok and row["status"] != "source_unavailable")
                    or (source_ok and not name_ok and row["status"] not in {
                        "name_missing", "name_unsupported", "declaration_indeterminate",
                        "declaration_name_not_found",
                    })):
                raise ValueError(f"MegaVul function evidence authority/status mismatch: {sid}")
            matched += name_ok
            status[row["status"]] += 1
            total += 1
    counts = summary.get("counts", {})
    if (counts.get("endpoints") != total
            or counts.get("source_occurrences") !=
               sum(count for key, count in status.items() if key != "source_unavailable")
            or counts.get("declaration_name_matches") != matched
            or counts.get("status") != dict(sorted(status.items()))):
        raise ValueError("MegaVul function evidence counts mismatch")
    return summary


def build_artifact(*, plan_path: Path, endpoints_path: Path,
                   canonical_path: Path, direct_dir: Path,
                   coverage_dir: Path, output_dir: Path) -> None:
    with output_lock(output_dir):
        if output_dir.exists() or output_dir.is_symlink():
            raise FileExistsError(output_dir)
        verify_direct(
            output_dir=direct_dir, plan_path=plan_path,
            endpoint_path=endpoints_path, canonical_path=canonical_path,
            coverage_dir=coverage_dir,
        )
        # The direct verifier is bound by its output manifest. Verify its exact
        # checksum and input hashes here, without re-running Git reads.
        direct_summary = json.loads((direct_dir / "summary.json").read_text())
        if (direct_summary["inputs"]["canonical_sha256"] != sha256_file(canonical_path)
                or direct_summary["inputs"]["endpoints_sha256"] != sha256_file(endpoints_path)
                or direct_summary["inputs"]["plan_sha256"] != sha256_file(plan_path)):
            raise ValueError("MegaVul direct evidence input mismatch")
        output_dir.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix=".git-function.", dir=output_dir.parent,
        ) as temp:
            stage = Path(temp) / "result"
            stage.mkdir()
            with sqlite3.connect(Path(temp) / "endpoints.db") as conn:
                n = index_expected(conn, endpoints_path, canonical_path)
                stats: Counter[str] = Counter()
                source = 0
                names = 0

                def recorded():
                    nonlocal source, names
                    for row in project_rows(conn, direct_dir / DIRECT_ROWS):
                        stats[row["status"]] += 1
                        source += row["source_occurrence_verified"]
                        names += row["declaration_name_matched"]
                        yield row

                count, _ = write_jsonl(stage / ROW_FILE, recorded())
            if count != n:
                raise ValueError("MegaVul function evidence endpoint cardinality mismatch")
            inputs = identity(plan_path, endpoints_path, canonical_path, direct_dir)
            summary = {
                "artifact": ARTIFACT,
                "schema_version": 2, "dataset": "megavul",
                "contract": {
                    "method": "conservative_lexical_declaration_name",
                    "header_maximum_characters": HEADER_LIMIT,
                    "direct_exact_occurrence_required": True,
                    "lexical_evidence_is_not_function_authority": True,
                    "source_occurrence_not_repository_authority": True,
                    "training_and_ranking_authorized": False,
                    "git_and_network_access": False,
                },
                "counts": {
                    "endpoints": count,
                    "source_occurrences": source,
                    "declaration_name_matches": names,
                    "status": dict(sorted(stats.items())),
                },
                "inputs": inputs,
            }
            provenance = {
                "artifact": summary["artifact"], "inputs": inputs,
                "producer_sources": {"assessor_sha256": sha256_file(Path(__file__))},
            }
            atomic_write_bytes(stage / "summary.json", pretty_json_bytes(summary))
            atomic_write_bytes(stage / "provenance.json", pretty_json_bytes(provenance))
            atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes({
                "artifact": summary["artifact"],
                "sha256": {
                    file: sha256_file(stage / file)
                    for file in (ROW_FILE, "summary.json", "provenance.json")
                },
            }))
            verify_artifact(
                plan_path=plan_path, endpoints_path=endpoints_path,
                canonical_path=canonical_path, direct_dir=direct_dir,
                output_dir=stage,
            )
            if output_dir.exists() or output_dir.is_symlink():
                raise FileExistsError(output_dir)
            stage.rename(output_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--endpoints", type=Path, required=True)
    parser.add_argument("--canonical", type=Path, required=True)
    parser.add_argument("--direct-dir", type=Path, required=True)
    parser.add_argument("--coverage-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    kwargs = {
        "plan_path": args.plan.resolve(), "endpoints_path": args.endpoints.resolve(),
        "canonical_path": args.canonical.resolve(),
        "direct_dir": args.direct_dir.resolve(),
        "output_dir": args.output_dir.absolute(),
    }
    if args.verify:
        summary = verify_artifact(**kwargs)
        print("MegaVul source/function evidence: PASS", summary["counts"])
    else:
        build_artifact(
            **kwargs, coverage_dir=args.coverage_dir.resolve(),
        )
        print("MegaVul source/function evidence: COMPLETE")


if __name__ == "__main__":
    main()
