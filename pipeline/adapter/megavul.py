from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator

from pipeline.adapter.common import normalize_cwe
from pipeline.artifact_io import (
    atomic_write_bytes,
    compact_json_bytes,
    pretty_json_bytes,
    sha256_file,
)
from pipeline.json_array_stream import iter_json_object_array

ADAPTER_NAME = "megavul"
ADAPTER_VERSION = 1
ARTIFACT_NAME = "megavul_canonical"
ARTIFACT_VERSION = 1
RELEASE = "2024-04-fix-01"
FLAT = "c_cpp/megavul.json"
NESTED = "c_cpp/cve_with_graph_abstract_commit.json"
ROOT = Path(__file__).resolve().parents[2]
CANONICAL_SCHEMA = ROOT / "schemas/canonical_sample_v2.schema.json"
PAIR_SCHEMA = ROOT / "schemas/megavul_pair_candidate_v1.schema.json"
HEX_SHA = re.compile(r"[0-9a-fA-F]{40}\Z")
HEX_PREFIX = re.compile(r"[0-9a-fA-F]{7,40}\Z")
COMMIT_URL_PATH = re.compile(r"/(?:commit|\+)/([0-9a-fA-F]{40})(?=/|$)")
COMMIT_URL_QUERY_KEYS = {"h", "id"}
OUTPUTS = (
    "canonical/megavul.jsonl",
    "pair_candidates.jsonl",
    "commit_recovery.jsonl",
    "adapter_manifest.json",
    "provenance.json",
)


def event_commit_id(raw: str, git_url: str) -> tuple[str, bool]:
    """Resolve the fixing event; URL evidence is not Git object verification."""
    if not isinstance(raw, str) or not HEX_PREFIX.fullmatch(raw):
        raise ValueError("commit_hash must be 7–40 hexadecimal characters")
    if not isinstance(git_url, str):
        raise TypeError("git_url must be a string")

    # Real MegaVul provenance uses GitHub/GitLab /commit/, Gitiles /+/
    # and Gitweb/cgit ?h= or ?id= (including semicolon-separated queries).
    # Accept only explicit commit-location fields, not arbitrary 40-hex text.
    url = urlsplit(git_url)
    candidates = {sha.lower() for sha in COMMIT_URL_PATH.findall(url.path)}
    for item in re.split(r"[;&]", url.query):
        key, separator, value = item.partition("=")
        if (
            separator
            and key.lower() in COMMIT_URL_QUERY_KEYS
            and HEX_SHA.fullmatch(value)
        ):
            candidates.add(value.lower())

    if len(raw) == 40:
        # The pinned raw commit is sufficient when URL is short or missing
        # full-SHA evidence. Contradictory explicit URL evidence is not.
        full = raw.lower()
        if candidates and candidates != {full}:
            raise ValueError("git_url commit SHA contradicts full commit_hash")
        return full, False

    if url.scheme not in ("http", "https") or not url.netloc:
        raise ValueError("short commit_hash requires a valid HTTP(S) git_url")
    if len(candidates) != 1:
        raise ValueError("short commit_hash lacks a unique full URL commit SHA")
    full = next(iter(candidates))
    if not full.startswith(raw.lower()):
        raise ValueError("commit_hash prefix contradicts git_url")
    return full, True


def read_release_manifest(path: Path, raw_dir: Path) -> dict[str, Any]:
    release = json.loads(path.read_text(encoding="utf-8"))
    if (
        release.get("dataset") != ADAPTER_NAME
        or release.get("release") != RELEASE
        or release.get("manifest_type") != "raw_release"
        or release.get("schema_version") != 2
    ):
        raise ValueError("unexpected MegaVul release manifest")
    files = release.get("files")
    if not isinstance(files, dict) or set(files) != {FLAT, NESTED}:
        raise ValueError("MegaVul release must pin two C/C++ JSON files")
    for name in (FLAT, NESTED):
        raw_path = raw_dir / name
        if not raw_path.is_file() or raw_path.is_symlink():
            raise ValueError(f"raw file missing or symlink: {name}")
        expected = files[name]
        stat = raw_path.stat()
        if stat.st_size != expected.get("size_bytes"):
            raise ValueError(f"raw byte size differs from release manifest: {name}")
        if sha256_file(raw_path) != expected.get("sha256"):
            raise ValueError(f"raw SHA-256 differs from release manifest: {name}")
    return release


def file_context(cve: Any, repo: Any, raw_sha: Any, file_path: Any) -> tuple:
    return cve, repo, raw_sha, file_path


def nested_language_evidence(path: Path) -> tuple[dict[tuple, dict], dict]:
    """Join via exact CVE/repo/commit/file context, never suffix guessing."""
    contexts: dict[tuple, dict] = {}
    cves = 0
    commits = 0
    files = 0
    for cve_row in iter_json_object_array(path):
        cves += 1
        cve = cve_row["cve_id"]
        for commit in cve_row["commits"]:
            commits += 1
            repo = commit["repo_name"]
            raw_sha = commit["commit_hash"]
            event_commit_id(raw_sha, commit["git_url"])
            for source_file in commit["files"]:
                files += 1
                key = file_context(cve, repo, raw_sha, source_file["file_path"])
                lang = source_file["language"]
                if lang not in ("c", "cpp"):
                    raise ValueError(f"unsupported nested language at {key}")
                item = contexts.setdefault(
                    key, {"languages": set(), "counts": Counter()}
                )
                item["languages"].add(lang)
                for field, label in (
                    ("vulnerable_functions", 1),
                    ("non_vulnerable_functions", 0),
                ):
                    members = source_file[field]
                    if not isinstance(members, list):
                        raise TypeError(f"malformed nested function list: {key}")
                    item["counts"][label] += len(members)
    return contexts, {"cves": cves, "commits": commits, "files": files}


def stable_sample_id(ordinal: int, side: str) -> str:
    if ordinal < 0 or side not in ("func", "before", "after"):
        raise ValueError("invalid raw ordinal or function side")
    return f"megavul_{ordinal}_{side}"


def canonical_sample(
    row: dict[str, Any],
    ordinal: int,
    side: str,
    event_sha: str,
    language: str | None,
) -> dict[str, Any]:
    if side not in ("before", "after", "func"):
        raise ValueError("invalid side")
    vulnerable = row["is_vul"]
    if type(vulnerable) is not bool:
        raise ValueError(f"raw record {ordinal}: is_vul must be boolean")
    if side == "func" and vulnerable or side != "func" and not vulnerable:
        raise ValueError(f"raw record {ordinal}: inconsistent side/label")

    # Raw 'func' is patched code on vulnerable records, NOT vulnerable code.
    code = row["func_before"] if side == "before" else row["func"]
    if not isinstance(code, str) or not code.strip():
        raise ValueError(f"raw record {ordinal}: empty {side} source")
    cwe = normalize_cwe(row["cwe_ids"])
    cve = row["cve_id"]
    path = row["file_path"]
    name = row["func_name"]
    if not all(isinstance(x, str) and x.strip() for x in (cve, path, name)):
        raise ValueError(f"raw record {ordinal}: invalid function identity")
    meta: dict[str, Any] = {"cve": [cve], "file_path": path, "func_name": name}
    if cwe:
        meta["cwe"] = cwe
    if language is not None:
        meta["language"] = language
    return {
        "id": stable_sample_id(ordinal, side),
        "dataset": ADAPTER_NAME,
        "project": row["repo_name"],
        # This is the fixing event, not verified endpoint-source Git authority.
        "commit_id": event_sha,
        "code": code,
        "label": 1 if side == "before" else 0,
        "orig_split": None,
        "meta": meta,
    }


def pair_candidate(row: dict[str, Any], ordinal: int, event_sha: str) -> dict[str, Any]:
    diff = row.get("diff_func")
    parent = row.get("parent_commit_hash")
    if not isinstance(diff, str) or not diff.strip():
        raise ValueError(f"raw record {ordinal}: missing fixing diff")
    if not isinstance(parent, str) or not HEX_SHA.fullmatch(parent):
        raise ValueError(f"raw record {ordinal}: invalid parent commit")
    return {
        "pair_id": f"megavul_pair_{ordinal}",
        "dataset": ADAPTER_NAME,
        "source_record_ordinal": ordinal,
        "vulnerable_id": stable_sample_id(ordinal, "before"),
        "patched_id": stable_sample_id(ordinal, "after"),
        "fixing_event_commit_id": event_sha,
        "raw_commit_hash": row["commit_hash"],
        "parent_commit_hash": parent.lower(),
        "fixing_diff_sha256": hashlib.sha256(diff.encode("utf-8")).hexdigest(),
        "verification_status": "candidate_only",
        "ranking_authorized": False,
    }


class JsonlWriter:
    def __init__(self, path: Path):
        self.path = path
        self.handle = path.open("wb")
        self.digest = hashlib.sha256()
        self.count = 0

    def add(self, obj: dict[str, Any]) -> None:
        payload = compact_json_bytes(obj)
        self.handle.write(payload)
        self.digest.update(payload)
        self.count += 1

    def close(self) -> dict[str, Any]:
        self.handle.flush()
        os.fsync(self.handle.fileno())
        self.handle.close()
        return {
            "path": self.path.name,
            "rows": self.count,
            "size_bytes": self.path.stat().st_size,
            "sha256": self.digest.hexdigest(),
        }


def produce(raw_dir: Path, release_manifest: Path, stage: Path) -> None:
    release = read_release_manifest(release_manifest, raw_dir)
    contexts, nested_totals = nested_language_evidence(raw_dir / NESTED)
    stage.joinpath("canonical").mkdir()
    canonical_path = stage / "canonical/megavul.jsonl"
    writers = {
        "canonical": JsonlWriter(canonical_path),
        "pairs": JsonlWriter(stage / "pair_candidates.jsonl"),
        "recovery": JsonlWriter(stage / "commit_recovery.jsonl"),
    }
    validator = Draft202012Validator(
        json.loads(CANONICAL_SCHEMA.read_text(encoding="utf-8"))
    )
    pair_validator = Draft202012Validator(
        json.loads(PAIR_SCHEMA.read_text(encoding="utf-8"))
    )
    record_count = 0
    paired_count = 0
    labels: Counter[int] = Counter()
    languages: Counter[str] = Counter()
    language_labels: Counter[str] = Counter()
    recovery: dict[tuple[str, str], dict] = {}
    observed: dict[tuple, Counter[int]] = defaultdict(Counter)
    try:
        for ordinal, row in enumerate(iter_json_object_array(raw_dir / FLAT)):
            record_count += 1
            if type(row.get("is_vul")) is not bool:
                raise ValueError(f"raw record {ordinal}: invalid label")
            if not isinstance(row.get("repo_name"), str) or not row["repo_name"]:
                raise ValueError(f"raw record {ordinal}: missing repository")
            sha, truncated = event_commit_id(row["commit_hash"], row["git_url"])
            key = file_context(
                row["cve_id"], row["repo_name"], row["commit_hash"], row["file_path"]
            )
            context = contexts.get(key)
            if context is None:
                raise ValueError(f"raw record {ordinal}: missing nested file context")
            observed[key][int(row["is_vul"])] += 1
            language = (
                next(iter(context["languages"]))
                if len(context["languages"]) == 1
                else None
            )
            languages[language or "ambiguous"] += 1
            label_name = "vulnerable" if row["is_vul"] else "non_vulnerable"
            language_key = language or "ambiguous"
            language_labels[f"{language_key}/{label_name}"] += 1
            if truncated:
                recovery_key = (row["repo_name"], row["commit_hash"])
                item = recovery.setdefault(
                    recovery_key,
                    {
                        "repo_name": row["repo_name"],
                        "raw_commit_hash": row["commit_hash"],
                        "fixing_event_commit_id": sha,
                        "git_url": row["git_url"],
                        "records": 0,
                    },
                )
                if (
                    item["fixing_event_commit_id"] != sha
                    or item["git_url"] != row["git_url"]
                ):
                    raise ValueError(
                        f"conflicting recovery evidence at record {ordinal}"
                    )
                item["records"] += 1

            sides = ("before", "after") if row["is_vul"] else ("func",)
            for side in sides:
                sample = canonical_sample(row, ordinal, side, sha, language)
                validator.validate(sample)
                writers["canonical"].add(sample)
                labels[sample["label"]] += 1
            if row["is_vul"]:
                candidate = pair_candidate(row, ordinal, sha)
                pair_validator.validate(candidate)
                writers["pairs"].add(candidate)
                paired_count += 1

        if record_count != release["function_rows_total"]:
            raise ValueError("flattened record count contradicts release manifest")
        if set(observed) != set(contexts):
            raise ValueError("nested and flat file context sets differ")
        for key, context in contexts.items():
            if observed[key] != context["counts"]:
                raise ValueError(f"nested/flat function counts differ for {key}")
        if paired_count != release["files"][FLAT]["label_counts"]["vulnerable"]:
            raise ValueError("pair candidate count contradicts release manifest")
        for key in sorted(recovery):
            writers["recovery"].add(recovery[key])
    finally:
        # A failed run leaves a non-complete staging artifact, never a published one.
        results = {name: writer.close() for name, writer in writers.items()}

    # Canonical endpoints include patched counterparts; label counts differ
    # from raw record label counts by design.
    if results["canonical"]["rows"] != record_count + paired_count:
        raise ValueError("canonical endpoint row count mismatch")
    if results["pairs"]["rows"] != paired_count:
        raise ValueError("pair candidate row count mismatch")

    evidence = {
        "canonical": {
            **results["canonical"],
            "path": "canonical/megavul.jsonl",
            "labels": {str(i): labels[i] for i in (0, 1)},
        },
        "pair_candidates": results["pairs"],
        "commit_recovery": results["recovery"],
    }
    manifest = {
        "schema_version": 1,
        "manifest_type": "adapter_run",
        "adapter": {"name": ADAPTER_NAME, "version": ADAPTER_VERSION},
        "dataset": ADAPTER_NAME,
        "release": RELEASE,
        "source_release_manifest_sha256": sha256_file(release_manifest),
        "canonical_schema_sha256": sha256_file(CANONICAL_SCHEMA),
        "pair_candidate_schema_sha256": sha256_file(PAIR_SCHEMA),
        "inputs": {
            name: {
                "size_bytes": release["files"][name]["size_bytes"],
                "sha256": release["files"][name]["sha256"],
            }
            for name in (FLAT, NESTED)
        },
        "outputs": evidence,
        "audit": {
            "raw_records": record_count,
            "pair_candidate_records": paired_count,
            "nested_structure": nested_totals,
            "source_context_language_counts": dict(sorted(languages.items())),
            "source_context_language_label_counts": dict(
                sorted(language_labels.items())
            ),
            "ambiguous_language_records": languages["ambiguous"],
            "recovered_commit_groups": results["recovery"]["rows"],
            "identity": "raw_zero_based_ordinal_and_side",
        },
        "invariants": {
            "no_raw_record_deduplication": True,
            "commit_id_is_fixing_event_not_endpoint_source_authority": True,
            "pair_candidates_are_not_verified": True,
            "structural_ssl_loader_must_strip_labels_and_pair_metadata": True,
            "external_bce_authorized": False,
            "training_authorized": False,
            "ranking_authorized": False,
            "decontaminated": False,
            "graph_validated": False,
        },
    }
    atomic_write_bytes(stage / "adapter_manifest.json", pretty_json_bytes(manifest))
    provenance = {
        "schema_version": 1,
        "generator": {
            "path": "pipeline/adapter/megavul.py",
            "behavior_version": ADAPTER_VERSION,
            "sha256": sha256_file(Path(__file__)),
        },
        "source_release_manifest_sha256": sha256_file(release_manifest),
        "canonical_schema_sha256": sha256_file(CANONICAL_SCHEMA),
        "pair_candidate_schema_sha256": sha256_file(PAIR_SCHEMA),
        "adapter_manifest_sha256": sha256_file(stage / "adapter_manifest.json"),
    }
    atomic_write_bytes(stage / "provenance.json", pretty_json_bytes(provenance))
    complete = {
        "schema_version": 1,
        "artifact": {"name": ARTIFACT_NAME, "version": ARTIFACT_VERSION},
        "dataset": ADAPTER_NAME,
        "release": RELEASE,
        "adapter_manifest_sha256": sha256_file(stage / "adapter_manifest.json"),
        "provenance_sha256": sha256_file(stage / "provenance.json"),
        "outputs": {
            name: evidence[name]["sha256"]
            for name in ("canonical", "pair_candidates", "commit_recovery")
        },
    }
    atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes(complete))


def verify_artifact(output: Path, release_manifest: Path) -> None:
    complete = json.loads((output / "_COMPLETE.json").read_text())
    manifest_path = output / "adapter_manifest.json"
    provenance_path = output / "provenance.json"
    if complete.get("artifact") != {"name": ARTIFACT_NAME, "version": ARTIFACT_VERSION}:
        raise ValueError("unexpected adapter completion contract")
    if sha256_file(manifest_path) != complete.get("adapter_manifest_sha256"):
        raise ValueError("adapter manifest checksum mismatch")
    if sha256_file(provenance_path) != complete.get("provenance_sha256"):
        raise ValueError("provenance checksum mismatch")
    manifest = json.loads(manifest_path.read_text())
    provenance = json.loads(provenance_path.read_text())
    release_sha = sha256_file(release_manifest)
    if manifest.get("source_release_manifest_sha256") != release_sha:
        raise ValueError("input release manifest mismatch")
    if provenance.get("source_release_manifest_sha256") != release_sha:
        raise ValueError("input release provenance mismatch")
    if provenance.get("adapter_manifest_sha256") != sha256_file(manifest_path):
        raise ValueError("provenance adapter manifest mismatch")
    if manifest.get("adapter") != {"name": ADAPTER_NAME, "version": ADAPTER_VERSION}:
        raise ValueError("adapter version mismatch")
    if manifest.get("canonical_schema_sha256") != sha256_file(CANONICAL_SCHEMA):
        raise ValueError("canonical schema mismatch")
    if manifest.get("pair_candidate_schema_sha256") != sha256_file(PAIR_SCHEMA):
        raise ValueError("pair schema mismatch")
    if provenance.get("pair_candidate_schema_sha256") != sha256_file(PAIR_SCHEMA):
        raise ValueError("pair provenance schema mismatch")
    for name, rel in (
        ("canonical", "canonical/megavul.jsonl"),
        ("pair_candidates", "pair_candidates.jsonl"),
        ("commit_recovery", "commit_recovery.jsonl"),
    ):
        record = manifest["outputs"][name]
        path = output / rel
        if record.get("path") != rel or path.stat().st_size != record["size_bytes"]:
            raise ValueError(f"invalid output metadata: {name}")
        if sha256_file(path) != record["sha256"]:
            raise ValueError(f"output checksum mismatch: {name}")
        if complete["outputs"][name] != record["sha256"]:
            raise ValueError(f"completion checksum mismatch: {name}")
    actual_files = {
        str(path.relative_to(output))
        for path in output.rglob("*")
        if path.is_file() or path.is_symlink()
    }
    if actual_files != set(OUTPUTS) | {"_COMPLETE.json"}:
        raise ValueError("unexpected/missing canonical artifact files")


def build_canonical(*, raw_dir: Path, release_manifest: Path, output_dir: Path) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(f"refusing to replace canonical artifact: {output_dir}")
    stage = output_dir.with_name(output_dir.name + ".incomplete")
    if stage.exists() or stage.is_symlink():
        raise FileExistsError(f"partial canonical artifact already exists: {stage}")
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    stage.mkdir()
    produce(raw_dir, release_manifest, stage)
    verify_artifact(stage, release_manifest)
    stage.rename(output_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-dir", type=Path, required=False)
    parser.add_argument("--release-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        verify_artifact(args.output_dir, args.release_manifest)
        print(f"MegaVul canonical artifact: PASS {args.output_dir}")
        return
    if args.raw_dir is None:
        parser.error("--raw-dir is required for materialization")
    build_canonical(
        raw_dir=args.raw_dir,
        release_manifest=args.release_manifest,
        output_dir=args.output_dir,
    )
    print(f"Wrote MegaVul canonical intake: {args.output_dir}")


if __name__ == "__main__":
    main()
