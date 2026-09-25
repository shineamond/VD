from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MANIFEST_NAME = "git_history_targeted_fallbacks.json"


def git_history_targeted_fallback_manifest_path() -> Path:
    return (
        Path(__file__).resolve().parents[2]
        / "manifests"
        / "project_context"
        / MANIFEST_NAME
    )


def _valid_advertised_ref(ref: object) -> bool:
    if not isinstance(ref, str) or not ref:
        return False
    if not ref.startswith(("refs/heads/", "refs/tags/")):
        return False
    forbidden = ("*", "?", "[", "\\", " ", "..", "@{")
    return not any(token in ref for token in forbidden) and not ref.endswith(
        ("/", ".lock")
    )


def load_git_history_targeted_fallback_manifest(
    path: Path | None = None,
) -> dict[str, Any]:
    manifest_path = (path or git_history_targeted_fallback_manifest_path()).resolve()
    value = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TypeError(f"{manifest_path}: expected JSON object")
    if value.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(
            f"{manifest_path}: unsupported schema_version="
            f"{value.get('schema_version')!r}"
        )
    version = value.get("version")
    if not isinstance(version, int) or version < 1:
        raise ValueError(f"{manifest_path}: version must be a positive integer")
    if value.get("name") != "git_history_targeted_fallbacks":
        raise ValueError(f"{manifest_path}: unexpected manifest name")

    contract = value.get("contract")
    if not isinstance(contract, dict):
        raise TypeError(f"{manifest_path}: contract must be an object")
    required_false = (
        "semantic_authority",
        "source_identity_authority",
        "source_revision_authority",
    )
    if any(contract.get(key) is not False for key in required_false):
        raise ValueError(f"{manifest_path}: fallback refs cannot carry authority")
    if contract.get("access_recovery_only") is not True:
        raise ValueError(f"{manifest_path}: fallback refs must be access recovery only")
    if contract.get("advertised_refs_transport_only") is not True:
        raise ValueError(f"{manifest_path}: advertised refs must be transport only")

    entries = value.get("entries")
    if not isinstance(entries, list):
        raise TypeError(f"{manifest_path}: entries must be a list")
    seen: set[tuple[str, str]] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise TypeError(f"{manifest_path}: entry {index} must be an object")
        repo = entry.get("repository_context")
        url = entry.get("access_clone_url")
        if not isinstance(repo, str) or not repo:
            raise ValueError(f"{manifest_path}: entry {index} missing repository_context")
        if not isinstance(url, str) or not url:
            raise ValueError(f"{manifest_path}: entry {index} missing access_clone_url")
        key = (repo, url)
        if key in seen:
            raise ValueError(f"{manifest_path}: duplicate repository/url pair {key!r}")
        seen.add(key)

        refs = entry.get("advertised_refs")
        if (
            not isinstance(refs, list)
            or not refs
            or len(set(refs)) != len(refs)
            or not all(_valid_advertised_ref(ref) for ref in refs)
        ):
            raise ValueError(f"{manifest_path}: invalid advertised_refs for {key!r}")
        if entry.get("provenance") != "curated_external_mapping":
            raise ValueError(f"{manifest_path}: invalid provenance for {key!r}")
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason:
            raise ValueError(f"{manifest_path}: missing reason for {key!r}")
    return value


def targeted_history_fallbacks(
    path: Path | None = None,
) -> dict[tuple[str, str], list[str]]:
    manifest = load_git_history_targeted_fallback_manifest(path)
    return {
        (entry["repository_context"], entry["access_clone_url"]): list(
            entry["advertised_refs"]
        )
        for entry in manifest["entries"]
    }
