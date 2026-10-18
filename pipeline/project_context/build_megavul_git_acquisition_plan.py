"""Auditable MegaVul fixing-event and declared-parent Git object demands.

This artifact is NOT source identity, decontamination, or training eligibility.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

# Support both python -m and the repository's direct-script Make conventions.
if __package__ in (None, ""):
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.adapter import megavul
from pipeline.artifact_io import (
    atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
)
from pipeline.json_array_stream import iter_json_object_array
from pipeline.project_context.build_git_acquisition_plan import add_candidate_provenance
from pipeline.project_context.checkout_clusters import (
    clone_url_from_commit_url, repository_context_clone_candidates,
)
from pipeline.project_context.repository_mirror_registry import (
    curated_repository_mirror_candidates, repository_mirror_manifest_path,
)
from pipeline.source.primevul_source_context import normalize_repository_context

ARTIFACT = {"name": "megavul_git_acquisition_plan", "version": 1}
OUTPUTS = (
    "git_acquisition_plan.jsonl", "endpoint_revision_requirements.jsonl",
    "pair_revision_requirements.jsonl", "unresolved_samples.jsonl",
)
PRIORITY = {
    "curated_external_mapping": 0,
    "repository_context_normalized": 1,
    "commit_url_derived": 2,
}


def repository_from_git_url(value: Any) -> tuple[str | None, str | None]:
    """Only a supplied HTTP(S) URL may identify the event repository.

    An unparseable URL never falls back to the raw project display name.
    """
    if not isinstance(value, str) or not value:
        return None, "git_url_missing"
    try:
        url = urlsplit(value)
        if url.scheme not in ("http", "https") or not url.hostname:
            return None, "git_url_not_http_repository_locator"
        if url.username or url.password:
            return None, "git_url_contains_credentials"
    except ValueError:
        return None, "git_url_invalid"
    context = normalize_repository_context(value)
    if not context or context.split("/", 1)[0] != url.hostname.lower().removeprefix("www."):
        return None, "repository_context_unresolved"
    return context, None


def candidate_urls(repo: str, commit_urls: set[str]) -> tuple[list[str], list[dict]]:
    candidates: list[str] = []
    provenance: dict[str, set[str]] = {}
    curated = set(curated_repository_mirror_candidates(repo))
    for url in repository_context_clone_candidates(repo):
        add_candidate_provenance(
            candidates, provenance, url,
            "curated_external_mapping" if url in curated
            else "repository_context_normalized",
        )
    for commit_url in sorted(commit_urls):
        add_candidate_provenance(
            candidates, provenance, clone_url_from_commit_url(commit_url),
            "commit_url_derived",
        )
    return candidates, [
        {"clone_url": url, "sources": sorted(provenance[url], key=PRIORITY.get)}
        for url in candidates
    ]


def checked_sample(canonical: dict, raw: dict, ordinal: int,
                   side: str, event: str) -> None:
    code = raw["func_before"] if side == "before" else raw["func"]
    if (
        canonical.get("id") != megavul.stable_sample_id(ordinal, side)
        or canonical.get("dataset") != "megavul"
        or canonical.get("project") != raw["repo_name"]
        or canonical.get("commit_id") != event
        or canonical.get("code") != code
        or canonical.get("label") != int(side == "before")
        or canonical.get("orig_split", "invalid") is not None
        or not isinstance(canonical.get("meta"), dict)
        or canonical["meta"].get("file_path") != raw["file_path"]
        or canonical["meta"].get("func_name") != raw["func_name"]
    ):
        raise ValueError(f"canonical endpoint mismatch: {ordinal}/{side}")


def checked_pair(pair: dict, raw: dict, ordinal: int, event: str) -> None:
    expected = megavul.pair_candidate(raw, ordinal, event)
    if pair != expected:
        raise ValueError(f"pair candidate mismatch: raw ordinal {ordinal}")


def demand(
    groups: dict[tuple[str, str], dict], repo: str, revision: str,
    role: str, sample_id: str, raw: dict, pair_id: str | None,
) -> None:
    group = groups.setdefault(
        (repo, revision),
        {"sample_ids": set(), "roles": Counter(), "raw_projects": set(),
         "commit_urls": set(), "pair_ids": set(), "file_paths": set()},
    )
    group["sample_ids"].add(sample_id)
    group["roles"][role] += 1
    group["raw_projects"].add(raw["repo_name"])
    group["commit_urls"].add(raw["git_url"])
    group["file_paths"].add(raw["file_path"])
    if pair_id is not None:
        group["pair_ids"].add(pair_id)


def consume(
    raw_dir: Path, canonical_root: Path, stage: Path,
) -> dict[str, int]:
    groups: dict[tuple[str, str], dict] = {}
    unresolved: list[dict] = []
    recovered: dict[tuple[str, str], dict] = {}
    counts: Counter[str] = Counter()
    endpoint_writer = megavul.JsonlWriter(stage / OUTPUTS[1])
    pair_writer = megavul.JsonlWriter(stage / OUTPUTS[2])
    canon = iter_jsonl(canonical_root / "canonical/megavul.jsonl")
    pairs = iter_jsonl(canonical_root / "pair_candidates.jsonl")
    try:
        for ordinal, raw in enumerate(iter_json_object_array(raw_dir / megavul.FLAT)):
            if type(raw.get("is_vul")) is not bool:
                raise ValueError(f"invalid raw is_vul at ordinal {ordinal}")
            event, was_recovered = megavul.event_commit_id(
                raw["commit_hash"], raw["git_url"]
            )
            if was_recovered:
                key = (raw["repo_name"], raw["commit_hash"])
                entry = recovered.setdefault(
                    key, {
                        "repo_name": raw["repo_name"],
                        "raw_commit_hash": raw["commit_hash"],
                        "fixing_event_commit_id": event,
                        "git_url": raw["git_url"],
                        "records": 0,
                    },
                )
                if entry["fixing_event_commit_id"] != event or entry["git_url"] != raw["git_url"]:
                    raise ValueError(f"conflicting URL recovery evidence: {ordinal}")
                entry["records"] += 1
            repo, reason = repository_from_git_url(raw["git_url"])
            pair = None
            if raw["is_vul"]:
                try:
                    pair = next(pairs)
                except StopIteration as exc:
                    raise ValueError("pair candidates shorter than raw vulnerable records") from exc
                checked_pair(pair, raw, ordinal, event)
                counts["pairs"] += 1
            sides = ("before", "after") if raw["is_vul"] else ("func",)
            for side in sides:
                try:
                    sample = next(canon)
                except StopIteration as exc:
                    raise ValueError("canonical shorter than raw endpoints") from exc
                checked_sample(sample, raw, ordinal, side, event)
                sid = sample["id"]
                source_revision = raw["parent_commit_hash"].lower() if side == "before" else event
                role = "declared_parent" if side == "before" else "fixing_event"
                endpoint_writer.add({
                    "sample_id": sid, "source_record_ordinal": ordinal,
                    "side": side, "raw_project": raw["repo_name"],
                    "repository_context": repo, "unresolved_reason": reason,
                    "fixing_event_commit_id": event,
                    "raw_commit_hash": raw["commit_hash"],
                    "raw_git_url": raw["git_url"],
                    "declared_parent_commit_id": raw["parent_commit_hash"].lower(),
                    "source_revision_candidate_id": source_revision,
                    "candidate_role": role, "file_path": raw["file_path"],
                    "func_name": raw["func_name"],
                    "code_sha256": hashlib.sha256(sample["code"].encode("utf-8")).hexdigest(),
                    "source_identity_verified": False,
                    "training_authorized": False,
                })
                counts["endpoints"] += 1
                if repo is None:
                    unresolved.append({
                        "sample_id": sid, "source_record_ordinal": ordinal,
                        "reason": reason, "raw_project": raw["repo_name"],
                        "raw_git_url": raw["git_url"], "fixing_event_commit_id": event,
                        "candidate_role": role,
                    })
                    continue
                demand(groups, repo, event, "fixing_event", sid, raw,
                       pair["pair_id"] if pair else None)
                if side == "before":
                    demand(groups, repo, source_revision, "declared_parent",
                           sid, raw, pair["pair_id"])
            if pair is not None:
                pair_writer.add({
                    "pair_id": pair["pair_id"], "source_record_ordinal": ordinal,
                    "vulnerable_id": pair["vulnerable_id"],
                    "patched_id": pair["patched_id"],
                    "repository_context": repo, "unresolved_reason": reason,
                    "fixing_event_commit_id": event,
                    "declared_parent_commit_id": pair["parent_commit_hash"],
                    "fixing_diff_sha256": pair["fixing_diff_sha256"],
                    "file_path": raw["file_path"], "raw_git_url": raw["git_url"],
                    "before_source_revision_candidate_id": pair["parent_commit_hash"],
                    "after_source_revision_candidate_id": event,
                    "before_source_verified": False,
                    "after_source_verified": False,
                    "ranking_authorized": False,
                })
        if next(canon, None) is not None or next(pairs, None) is not None:
            raise ValueError("canonical/pair candidates have trailing rows")
    finally:
        endpoint_meta = endpoint_writer.close()
        pair_meta = pair_writer.close()
    recovery_rows = list(iter_jsonl(canonical_root / "commit_recovery.jsonl"))
    if recovery_rows != [recovered[key] for key in sorted(recovered)]:
        raise ValueError("commit recovery evidence mismatch")
    if counts["endpoints"] != endpoint_meta["rows"] or counts["pairs"] != pair_meta["rows"]:
        raise ValueError("endpoint/pair writer accounting mismatch")

    rows = []
    for (repo, revision), group in sorted(groups.items()):
        urls, provenance = candidate_urls(repo, group["commit_urls"])
        ids = sorted(group["sample_ids"])
        rows.append({
            "repository_context": repo, "event_commit_id": revision,
            "requested_commit_roles": sorted(group["roles"]),
            "requested_role_occurrences": dict(sorted(group["roles"].items())),
            "sample_count": len(ids), "sample_ids": ids,
            "candidate_pair_ids": sorted(group["pair_ids"]),
            "raw_projects": sorted(group["raw_projects"]),
            "commit_urls": sorted(group["commit_urls"]),
            "access_clone_candidates": urls,
            "access_clone_candidate_provenance": provenance,
            "clone_locator_available": bool(urls),
            "project_paths": [],
            "source_modes": {
                "megavul_" + role: count
                for role, count in sorted(group["roles"].items())
            },
        })
    # An identified event repository without a transport locator is still
    # unresolved for acquisition, even though its Git-object demand is kept.
    missing_locators: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row["clone_locator_available"]:
            continue
        for sample_id in row["sample_ids"]:
            item = missing_locators.setdefault(
                sample_id, {
                    "repository_context": row["repository_context"],
                    "requested_commit_ids": set(),
                },
            )
            item["requested_commit_ids"].add(row["event_commit_id"])
    for sample_id, item in sorted(missing_locators.items()):
        unresolved.append({
            "sample_id": sample_id,
            "reason": "clone_locator_missing",
            "repository_context": item["repository_context"],
            "requested_commit_ids": sorted(item["requested_commit_ids"]),
        })
    unresolved.sort(key=lambda row: row["sample_id"])
    write_jsonl(stage / OUTPUTS[0], rows)
    write_jsonl(stage / OUTPUTS[3], unresolved)
    counts["raw_records"] = counts["endpoints"] - counts["pairs"]
    counts["plan_rows"] = len(rows)
    counts["unresolved_endpoints"] = len(unresolved)
    counts["repositories"] = len({row["repository_context"] for row in rows})
    counts["plan_rows_without_locator"] = sum(
        not row["clone_locator_available"] for row in rows
    )
    counts["url_recovery_groups"] = len(recovered)
    counts["declared_parent_requests"] = sum(
        "declared_parent" in row["requested_commit_roles"] for row in rows
    )
    counts["unresolved_reasons"] = dict(sorted(Counter(
        row["reason"] for row in unresolved
    ).items()))
    return dict(counts)


def output_metadata(stage: Path) -> dict:
    return {
        name: {"rows": sum(1 for _ in iter_jsonl(stage / name)),
               "sha256": sha256_file(stage / name),
               "size_bytes": (stage / name).stat().st_size}
        for name in OUTPUTS
    }


def verify_semantic_rows(output_dir: Path, summary: dict) -> None:
    """Reject authority escalation and broken event/parent/sample joins."""
    expected: dict[tuple[str, str], dict[str, Any]] = {}
    paired_sides: dict[str, dict] = {}
    unresolved_ids: set[str] = set()
    unresolved_reasons: dict[str, str] = {}
    missing_locator_objects: dict[str, set[str]] = {}
    seen: set[str] = set()

    def require(repo: str, sha: str, role: str, sid: str) -> None:
        group = expected.setdefault(
            (repo, sha), {"sample_ids": set(), "roles": Counter()}
        )
        group["sample_ids"].add(sid)
        group["roles"][role] += 1

    for row in iter_jsonl(output_dir / OUTPUTS[1]):
        sid = row["sample_id"]
        ordinal, side = row["source_record_ordinal"], row["side"]
        event, parent = row["fixing_event_commit_id"], row["declared_parent_commit_id"]
        repo, reason = repository_from_git_url(row["raw_git_url"])
        role = "declared_parent" if side == "before" else "fixing_event"
        candidate = parent if side == "before" else event
        if (
            sid in seen or sid != megavul.stable_sample_id(ordinal, side)
            or row["repository_context"] != repo
            or row["unresolved_reason"] != reason
            or row["candidate_role"] != role
            or row["source_revision_candidate_id"] != candidate
            or row["source_identity_verified"] is not False
            or row["training_authorized"] is not False
            or not megavul.HEX_SHA.fullmatch(event)
            or not megavul.HEX_SHA.fullmatch(parent)
        ):
            raise ValueError(f"invalid endpoint revision evidence: {sid}")
        seen.add(sid)
        if side in ("before", "after"):
            paired_sides[sid] = row
        if repo is None:
            unresolved_ids.add(sid)
            unresolved_reasons[sid] = reason
        else:
            require(repo, event, "fixing_event", sid)
            if side == "before":
                require(repo, parent, "declared_parent", sid)
    if len(seen) != summary["counts"]["endpoints"]:
        raise ValueError("endpoint accounting mismatch")
    for plan_row in iter_jsonl(output_dir / OUTPUTS[0]):
        if not plan_row["clone_locator_available"]:
            for sid in plan_row["sample_ids"]:
                unresolved_ids.add(sid)
                unresolved_reasons[sid] = "clone_locator_missing"
                missing_locator_objects.setdefault(sid, set()).add(
                    plan_row["event_commit_id"]
                )
    actual_unresolved: set[str] = set()
    for row in iter_jsonl(output_dir / OUTPUTS[3]):
        sid = row["sample_id"]
        if (sid not in unresolved_ids or sid in actual_unresolved
                or row["reason"] != unresolved_reasons[sid]
                or (sid in missing_locator_objects and row.get("requested_commit_ids")
                    != sorted(missing_locator_objects[sid]))):
            raise ValueError("invalid unresolved endpoint audit")
        actual_unresolved.add(sid)
    if actual_unresolved != unresolved_ids:
        raise ValueError("unresolved endpoint coverage mismatch")
    pair_ids: set[str] = set()
    pair_members: set[str] = set()
    for row in iter_jsonl(output_dir / OUTPUTS[2]):
        ordinal = row["source_record_ordinal"]
        before, after = row["vulnerable_id"], row["patched_id"]
        a, b = paired_sides.get(before), paired_sides.get(after)
        if (
            row["pair_id"] != f"megavul_pair_{ordinal}"
            or row["pair_id"] in pair_ids
            or before in pair_members or after in pair_members
            or a is None or b is None
            or a["source_record_ordinal"] != ordinal
            or b["source_record_ordinal"] != ordinal
            or row["repository_context"] != a["repository_context"]
            or row["repository_context"] != b["repository_context"]
            or row["fixing_event_commit_id"] != a["fixing_event_commit_id"]
            or row["fixing_event_commit_id"] != b["fixing_event_commit_id"]
            or row["declared_parent_commit_id"] != a["declared_parent_commit_id"]
            or row["before_source_revision_candidate_id"] != a["source_revision_candidate_id"]
            or row["after_source_revision_candidate_id"] != b["source_revision_candidate_id"]
            or row["before_source_verified"] is not False
            or row["after_source_verified"] is not False
            or row["ranking_authorized"] is not False
        ):
            raise ValueError("invalid candidate pair revision mapping")
        pair_ids.add(row["pair_id"])
        pair_members.update((before, after))
    if pair_members != set(paired_sides):
        raise ValueError("unaccounted paired endpoints")
    if len(pair_ids) != summary["counts"]["pairs"]:
        raise ValueError("pair accounting mismatch")

    actual_keys: set[tuple[str, str]] = set()
    previous_key: tuple[str, str] | None = None
    for row in iter_jsonl(output_dir / OUTPUTS[0]):
        key = (row["repository_context"], row["event_commit_id"])
        expected_row = expected.get(key)
        if (
            expected_row is None or key in actual_keys
            or (previous_key is not None and previous_key >= key)
            or row["sample_ids"] != sorted(expected_row["sample_ids"])
            or row["sample_count"] != len(expected_row["sample_ids"])
            or row["requested_role_occurrences"]
            != dict(sorted(expected_row["roles"].items()))
            or row["requested_commit_roles"] != sorted(expected_row["roles"])
            or row["project_paths"] != []
            or row["clone_locator_available"] != bool(row["access_clone_candidates"])
        ):
            raise ValueError("invalid or incomplete shared Git object demands")
        actual_keys.add(key)
        previous_key = key
    if actual_keys != set(expected):
        raise ValueError("missing requested Git object demand")


def verify_plan(output_dir: Path, canonical_root: Path,
                release_manifest: Path, raw_dir: Path | None = None) -> None:
    expected = set(OUTPUTS) | {"summary.json", "provenance.json", "_COMPLETE.json"}
    actual = {str(p.relative_to(output_dir)) for p in output_dir.rglob("*")
              if p.is_file() or p.is_symlink()}
    if actual != expected or any(p.is_symlink() for p in output_dir.rglob("*")):
        raise ValueError("Git plan artifact file set mismatch")
    megavul.verify_artifact(canonical_root, release_manifest)
    release = (megavul.read_release_manifest(release_manifest, raw_dir)
               if raw_dir is not None else json.loads(release_manifest.read_text()))
    summary = json.loads((output_dir / "summary.json").read_text())
    complete = json.loads((output_dir / "_COMPLETE.json").read_text())
    if summary.get("artifact") != ARTIFACT or complete.get("artifact") != ARTIFACT:
        raise ValueError("Git plan contract mismatch")
    if (summary["inputs"]["canonical_complete_sha256"]
            != sha256_file(canonical_root / "_COMPLETE.json")
            or summary["inputs"]["release_manifest_sha256"] != sha256_file(release_manifest)):
        raise ValueError("Git plan input identity mismatch")
    raw_shas = {
        "raw_flat_sha256": release["files"][megavul.FLAT]["sha256"],
        "raw_nested_sha256": release["files"][megavul.NESTED]["sha256"],
    }
    if any(summary["inputs"].get(k) != v for k, v in raw_shas.items()):
        raise ValueError("Git plan pinned raw release identity mismatch")
    for name in ("summary.json", "provenance.json"):
        if sha256_file(output_dir / name) != complete["sha256"][name]:
            raise ValueError(f"Git plan {name} checksum mismatch")
    if output_metadata(output_dir) != summary["outputs"]:
        raise ValueError("Git plan data checksums/row counts mismatch")
    if {name: meta["sha256"] for name, meta in summary["outputs"].items()} != {
        name: complete["sha256"][name] for name in OUTPUTS
    }:
        raise ValueError("Git plan completion output checksum mismatch")
    if summary["counts"]["endpoints"] != summary["outputs"][OUTPUTS[1]]["rows"]:
        raise ValueError("Git plan endpoint count mismatch")
    if summary["counts"]["pairs"] != summary["outputs"][OUTPUTS[2]]["rows"]:
        raise ValueError("Git plan pair count mismatch")
    if summary["counts"]["unresolved_endpoints"] != summary["outputs"][OUTPUTS[3]]["rows"]:
        raise ValueError("Git plan unresolved count mismatch")
    if summary["counts"]["plan_rows"] != summary["outputs"][OUTPUTS[0]]["rows"]:
        raise ValueError("Git plan demand count mismatch")
    if (summary["counts"]["endpoints"] != summary["counts"]["raw_records"]
            + summary["counts"]["pairs"]):
        raise ValueError("Git plan raw/endpoint accounting mismatch")
    for row in iter_jsonl(output_dir / OUTPUTS[0]):
        if (not isinstance(row.get("repository_context"), str)
                or not row["repository_context"]
                or not megavul.HEX_SHA.fullmatch(row.get("event_commit_id", ""))
                or row["sample_count"] != len(row["sample_ids"])
                or row.get("project_paths") != []):
            raise ValueError("invalid shared Git acquisition-plan row")
    prov = json.loads((output_dir / "provenance.json").read_text())
    if prov.get("inputs") != summary["inputs"]:
        raise ValueError("Git plan provenance input mismatch")
    verify_semantic_rows(output_dir, summary)


def build_plan(*, canonical_root: Path, raw_dir: Path,
               release_manifest_path: Path, output_dir: Path) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(f"immutable Git plan already exists: {output_dir}")
    stage = output_dir.with_name(output_dir.name + ".incomplete")
    if stage.exists() or stage.is_symlink():
        raise FileExistsError(f"partial Git plan exists: {stage}")
    release = megavul.read_release_manifest(release_manifest_path, raw_dir)
    megavul.verify_artifact(canonical_root, release_manifest_path)
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    stage.mkdir()
    counts = consume(raw_dir, canonical_root, stage)
    adapter_manifest = json.loads(
        (canonical_root / "adapter_manifest.json").read_text(encoding="utf-8")
    )
    inputs = {
        "release_manifest_sha256": sha256_file(release_manifest_path),
        "canonical_complete_sha256": sha256_file(canonical_root / "_COMPLETE.json"),
        "canonical_adapter_manifest_sha256": sha256_file(
            canonical_root / "adapter_manifest.json"),
        "canonical_sha256": adapter_manifest["outputs"]["canonical"]["sha256"],
        "pair_candidates_sha256": adapter_manifest["outputs"]["pair_candidates"]["sha256"],
        "commit_recovery_sha256": adapter_manifest["outputs"]["commit_recovery"]["sha256"],
        "raw_flat_sha256": release["files"][megavul.FLAT]["sha256"],
        "raw_nested_sha256": release["files"][megavul.NESTED]["sha256"],
        "repository_mirror_manifest_sha256": sha256_file(
            repository_mirror_manifest_path()),
    }
    sources = {
        "builder_sha256": sha256_file(Path(__file__)),
        "megavul_adapter_sha256": sha256_file(Path(megavul.__file__)),
    }
    summary = {
        "schema_version": 1, "artifact": ARTIFACT,
        "dataset": "megavul", "release": megavul.RELEASE,
        "contract": {
            "shared_demand_key": ["repository_context", "event_commit_id"],
            "event_commit_id_field_on_parent_rows_is_requested_object_sha": True,
            "declared_parent_is_not_git_verified": True,
            "commit_url_is_repository_evidence_not_object_verification": True,
            "raw_repo_name_is_not_repository_authority": True,
            "both_endpoint_source_revisions_are_unverified": True,
            "clone_locators_are_transport_only": True,
            "raw_file_path_is_unverified_location_hint": True,
            "fetch_scope": "exact_commit_objects_only",
            "all_training_and_ranking_authorizations": False,
            "decontamination_performed": False,
        },
        "counts": counts, "inputs": inputs, "outputs": output_metadata(stage),
    }
    provenance = {"artifact": ARTIFACT, "inputs": inputs, "producer_sources": sources}
    atomic_write_bytes(stage / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(stage / "provenance.json", pretty_json_bytes(provenance))
    complete = {"artifact": ARTIFACT, "schema_version": 1, "sha256": {
        name: sha256_file(stage / name)
        for name in (*OUTPUTS, "summary.json", "provenance.json")
    }}
    atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes(complete))
    verify_plan(stage, canonical_root, release_manifest_path)
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(f"Git plan publication target appeared: {output_dir}")
    stage.rename(output_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--canonical-root", type=Path, required=True)
    parser.add_argument("--release-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--raw-dir", type=Path)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        verify_plan(args.output_dir, args.canonical_root, args.release_manifest)
        print("MegaVul Git acquisition plan: PASS")
    else:
        if args.raw_dir is None:
            parser.error("--raw-dir is required to build a plan")
        build_plan(
            canonical_root=args.canonical_root, raw_dir=args.raw_dir,
            release_manifest_path=args.release_manifest, output_dir=args.output_dir,
        )
        print("MegaVul Git acquisition plan written:", args.output_dir)


if __name__ == "__main__":
    main()
