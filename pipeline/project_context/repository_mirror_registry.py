from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MANIFEST_NAME = "public_repository_mirrors.json"


def repository_mirror_manifest_path() -> Path:
    return (
        Path(__file__).resolve().parents[2]
        / "manifests"
        / "project_context"
        / MANIFEST_NAME
    )


def load_repository_mirror_manifest(
    path: Path | None = None,
) -> dict[str, Any]:
    manifest_path = (path or repository_mirror_manifest_path()).resolve()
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
    if value.get("name") != "public_repository_mirrors":
        raise ValueError(f"{manifest_path}: unexpected manifest name")

    contract = value.get("contract")
    if not isinstance(contract, dict):
        raise TypeError(f"{manifest_path}: contract must be an object")
    if contract.get("semantic_authority") is not False:
        raise ValueError(f"{manifest_path}: mirrors cannot be semantic authority")
    if contract.get("access_locators_only") is not True:
        raise ValueError(f"{manifest_path}: mirrors must be access locators only")

    entries = value.get("entries")
    if not isinstance(entries, list):
        raise TypeError(f"{manifest_path}: entries must be a list")
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise TypeError(f"{manifest_path}: entry {index} must be an object")
        repository_context = entry.get("repository_context")
        if not isinstance(repository_context, str) or not repository_context:
            raise ValueError(
                f"{manifest_path}: entry {index} missing repository_context"
            )
        if repository_context in seen:
            raise ValueError(
                f"{manifest_path}: duplicate repository_context={repository_context}"
            )
        seen.add(repository_context)

        clone_urls = entry.get("clone_urls")
        if (
            not isinstance(clone_urls, list)
            or not clone_urls
            or not all(isinstance(url, str) and url for url in clone_urls)
            or len(set(clone_urls)) != len(clone_urls)
        ):
            raise ValueError(
                f"{manifest_path}: invalid clone_urls for {repository_context}"
            )
        if entry.get("provenance") != "curated_external_mapping":
            raise ValueError(
                f"{manifest_path}: invalid provenance for {repository_context}"
            )
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason:
            raise ValueError(
                f"{manifest_path}: missing reason for {repository_context}"
            )
    return value


def public_repository_mirrors(path: Path | None = None) -> dict[str, list[str]]:
    manifest = load_repository_mirror_manifest(path)
    return {
        entry["repository_context"]: list(entry["clone_urls"])
        for entry in manifest["entries"]
    }


def curated_repository_mirror_candidates(repository_context: str) -> list[str]:
    return public_repository_mirrors().get(repository_context, [])
