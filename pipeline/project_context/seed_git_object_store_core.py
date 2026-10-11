"""Dataset-neutral, offline Git object-store seed operations.

The caller's ordered source list defines exact-key selection precedence.
Dataset wrappers retain historical artifact contracts and ref prefixes.
Only immutable Git payloads are hardlinked; source metadata and Git refs
are never copied between repositories.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Iterable

from pipeline.project_context.git_retention_refs import ensure_commit_ref
from pipeline.project_context.git_subprocess import run_git_offline

_LOOSE_OBJECT_DIR = re.compile(r"^[0-9a-f]{2}$")


def semantic_key(row: dict[str, Any]) -> tuple[str, str]:
    return row["repository_context"], row["event_commit_id"]


def validate_exact_commit(commit_id: str) -> None:
    if re.fullmatch(r"[0-9a-f]{40}", commit_id) is None:
        raise ValueError(f"seed cache accepts exact lowercase 40-hex commits only: {commit_id!r}")


def iter_immutable_object_payloads(objects_dir: Path) -> Iterable[Path]:
    if not objects_dir.is_dir():
        return

    for child in sorted(objects_dir.iterdir(), key=lambda path: path.name):
        if child.is_dir() and _LOOSE_OBJECT_DIR.fullmatch(child.name):
            for payload in sorted(child.iterdir(), key=lambda path: path.name):
                if payload.is_file() and not payload.name.endswith(".lock"):
                    yield payload

    pack_dir = objects_dir / "pack"
    if pack_dir.is_dir():
        for payload in sorted(pack_dir.iterdir(), key=lambda path: path.name):
            if (
                payload.is_file()
                and payload.name.startswith("pack-")
                and not payload.name.endswith(".lock")
            ):
                yield payload


def ensure_bare_destination(store: Path, timeout_seconds: int) -> None:
    if (store / "HEAD").is_file():
        return
    store.parent.mkdir(parents=True, exist_ok=True)
    result = run_git_offline(
        ["git", "init", "--bare", "-q", str(store)],
        cwd=store.parent,
        timeout_seconds=timeout_seconds,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"git init --bare failed for {store}: {result.stderr.strip()}"
        )


def hardlink_object_payloads(source_store: Path, destination_store: Path) -> int:
    source_objects = source_store / "objects"
    destination_objects = destination_store / "objects"
    linked = 0
    for source in iter_immutable_object_payloads(source_objects):
        relative = source.relative_to(source_objects)
        destination = destination_objects / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            continue
        try:
            os.link(source, destination)
        except FileExistsError:
            continue
        except OSError as exc:
            raise OSError(
                f"hardlink seed failed for {source} -> {destination}; "
                "source and destination caches must be on the same filesystem"
            ) from exc
        linked += 1
    return linked


def merge_shallow_boundaries(source_store: Path, destination_store: Path) -> int:
    source_path = source_store / "shallow"
    destination_path = destination_store / "shallow"
    values: set[str] = set()
    for path in (destination_path, source_path):
        if not path.is_file():
            continue
        for raw in path.read_text(encoding="ascii").splitlines():
            value = raw.strip()
            if value:
                if re.fullmatch(r"[0-9a-f]{40}", value) is None:
                    raise ValueError(f"{path}: invalid shallow commit {value!r}")
                values.add(value)
    if not values:
        return 0
    temporary = destination_path.with_name(destination_path.name + ".tmp")
    temporary.write_text("".join(f"{value}\n" for value in sorted(values)), encoding="ascii")
    os.replace(temporary, destination_path)
    return len(values)


def verify_commit(store: Path, commit_id: str, timeout_seconds: int) -> bool:
    result = run_git_offline(
        ["git", "cat-file", "-e", f"{commit_id}^{{commit}}"],
        cwd=store,
        timeout_seconds=timeout_seconds,
    )
    return result.returncode == 0


def pin_seed_commit_ref(
    store: Path, commit_id: str, ref_prefix: str, timeout_seconds: int,
) -> str:
    """Create or check an exact seeded-commit pin without replacing a conflict."""
    validate_exact_commit(commit_id)
    ref = f"{ref_prefix}/{commit_id}"
    ensure_commit_ref(
        store=store, ref=ref, commit_oid=commit_id,
        timeout_seconds=timeout_seconds,
    )
    return ref


def parse_seed_sources(
    definitions: list[list[str]],
) -> dict[str, tuple[Path, Path]]:
    """Preserve CLI source order as first-available priority."""
    if not definitions:
        raise ValueError("at least one --source is required")
    sources: dict[str, tuple[Path, Path]] = {}
    for name, coverage_dir, cache_root in definitions:
        if not re.fullmatch(r"[a-z][a-z0-9_-]*", name):
            raise ValueError(f"invalid seed source name: {name!r}")
        if name in sources:
            raise ValueError(f"duplicate seed source name: {name}")
        sources[name] = (Path(coverage_dir), Path(cache_root))
    return sources


def validate_seed_cache_roots(
    sources: dict[str, tuple[Path, Path]],
    destination_cache_root: Path,
) -> None:
    destination = destination_cache_root.resolve()
    for name, (_, cache_root) in sources.items():
        root = cache_root.resolve()
        if root == destination or root in destination.parents or destination in root.parents:
            raise ValueError(f"{name} seed source and destination caches overlap")


def select_seed_sources(
    plan: dict[tuple[str, str], dict],
    sources: dict[str, tuple[Path, Path]],
) -> tuple[dict[tuple[str, str], tuple[str, str]], dict[str, dict]]:
    """Select first available exact (repository, commit), never SHA alone.

    Artifact-specific plan/coverage manifest validation stays with each wrapper.
    """
    if not sources:
        raise ValueError("at least one seed source required")
    from pipeline.artifact_io import iter_jsonl, sha256_file
    from pipeline.project_context.checkout_clusters import object_store_path

    selected: dict[tuple[str, str], tuple[str, str]] = {}
    metadata: dict[str, dict] = {}
    for name, (coverage_dir, cache_root) in sources.items():
        if not cache_root.is_dir() or cache_root.is_symlink():
            raise ValueError(f"{name} source cache missing or symlink: {cache_root}")
        coverage_path = coverage_dir / "git_object_store_coverage.jsonl"
        seen: set[tuple[str, str]] = set()
        available = 0
        for row in iter_jsonl(coverage_path):
            if row.get("status") != "available":
                continue
            available += 1
            key = semantic_key(row)
            if key not in plan:
                continue
            if key in seen:
                raise ValueError(f"duplicate available {name} Git object: {key}")
            seen.add(key)
            expected_store = object_store_path(Path("."), key[0]).as_posix()
            if (row.get("resolved_commit_id") != key[1]
                    or row.get("object_store_key") != expected_store):
                raise ValueError(f"invalid {name} coverage provenance: {key}")
            selected.setdefault(key, (name, expected_store))
        metadata[name] = {
            "coverage_sha256": sha256_file(coverage_path),
            "available_rows": available,
            "eligible_rows": len(seen),
        }
    return selected, metadata


def seed_selected_objects(
    *,
    selected: dict[tuple[str, str], tuple[str, str]],
    sources: dict[str, tuple[Path, Path]],
    destination_cache_root: Path,
    ref_prefix: str,
    timeout_seconds: int,
) -> list[tuple[tuple[str, str], str, str]]:
    """Materialize and pin selected objects, preserving source priority.

    Return (semantic_key, source_name, retention_ref) sorted by semantic key.
    """
    from collections import defaultdict
    from pipeline.project_context.checkout_clusters import object_store_path

    if timeout_seconds < 1:
        raise ValueError("timeout_seconds must be positive")
    validate_seed_cache_roots(sources, destination_cache_root)

    groups: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    for key, (name, _) in selected.items():
        groups[(name, key[0])].append(key)

    destination_cache_root.mkdir(parents=True, exist_ok=True)
    results: list[tuple[tuple[str, str], str, str]] = []
    priority = {name: index for index, name in enumerate(sources)}
    for name, repo in sorted(groups, key=lambda item: (priority[item[0]], item[1])):
        keys = sorted(groups[(name, repo)])
        relative_stores = {selected[key][1] for key in keys}
        if len(relative_stores) != 1:
            raise ValueError(f"inconsistent seed object-store keys for {repo}")
        relative = Path(next(iter(relative_stores)))
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError(f"unsafe seed object-store path: {relative}")
        source_store = sources[name][1] / relative
        if not (source_store / "HEAD").is_file():
            raise FileNotFoundError(f"{name} source Git store missing: {source_store}")
        destination_store = object_store_path(destination_cache_root, repo)
        ensure_bare_destination(destination_store, timeout_seconds)
        hardlink_object_payloads(source_store, destination_store)
        merge_shallow_boundaries(source_store, destination_store)
        for key in keys:
            if not verify_commit(destination_store, key[1], timeout_seconds):
                raise RuntimeError(f"offline seed commit missing: {key}")
            ref = pin_seed_commit_ref(destination_store, key[1], ref_prefix, timeout_seconds)
            results.append((key, name, ref))
    results.sort(key=lambda result: result[0])
    return results


# All current seed contracts use the same portable four-file envelope. The
# dataset wrappers own artifact identity, policy, and any extra row fields.
SEED_ROW_FILE = "git_object_store_seed.jsonl"
_SEED_FILES = {
    SEED_ROW_FILE, "summary.json", "provenance.json", "_COMPLETE.json",
}


def preflight_seed_artifact(output_dir: Path) -> Path:
    """Reject any published or partial artifact before mutating Git caches."""
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(f"immutable Git seed exists: {output_dir}")
    stage = output_dir.with_name(output_dir.name + ".incomplete")
    if stage.exists() or stage.is_symlink():
        raise FileExistsError(f"partial Git seed exists: {stage}")
    return stage


def write_seed_artifact(
    stage: Path,
    *,
    rows: list[dict[str, Any]],
    summary: dict[str, Any],
    provenance: dict[str, Any],
) -> None:
    """Write the common four-file envelope without publishing it."""
    from pipeline.artifact_io import (
        atomic_write_bytes, pretty_json_bytes, sha256_file, write_jsonl,
    )

    if stage.exists() or stage.is_symlink():
        raise FileExistsError(f"partial Git seed exists: {stage}")
    if summary.get("artifact") != provenance.get("artifact"):
        raise ValueError("Git seed summary/provenance artifact mismatch")
    if summary.get("inputs") != provenance.get("inputs"):
        raise ValueError("Git seed summary/provenance inputs mismatch")
    if summary.get("counts", {}).get("rows_available_and_retained") != len(rows):
        raise ValueError("Git seed output row accounting mismatch")
    stage.mkdir(parents=True)
    _, rows_sha = write_jsonl(stage / SEED_ROW_FILE, rows)
    summary["outputs"] = {
        SEED_ROW_FILE: {"sha256": rows_sha, "rows": len(rows)},
    }
    atomic_write_bytes(stage / "summary.json", pretty_json_bytes(summary))
    atomic_write_bytes(stage / "provenance.json", pretty_json_bytes(provenance))
    marker = {
        "artifact": summary["artifact"],
        "sha256": {
            name: sha256_file(stage / name)
            for name in (SEED_ROW_FILE, "summary.json", "provenance.json")
        },
    }
    atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes(marker))


def verify_seed_artifact(
    output_dir: Path,
    *,
    artifact: dict[str, Any],
    schema_version: int,
    plan_path: Path,
    sources: dict[str, tuple[Path, Path]],
    ref_prefix: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check exact file set, checksums, inputs and common row semantics."""
    import json
    from collections import Counter
    from pipeline.artifact_io import iter_jsonl, sha256_file

    if output_dir.is_symlink() or not output_dir.is_dir():
        raise ValueError("Git seed artifact missing or symlink")
    if not sources:
        raise ValueError("at least one seed source is required")
    actual_files = {
        path.relative_to(output_dir).as_posix()
        for path in output_dir.rglob("*")
        if path.is_file() or path.is_symlink()
    }
    if actual_files != _SEED_FILES or any(
        path.is_symlink() for path in output_dir.rglob("*")
    ):
        raise ValueError("Git seed artifact file set mismatch")

    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8"))
    provenance = json.loads(
        (output_dir / "provenance.json").read_text(encoding="utf-8")
    )
    marker = json.loads((output_dir / "_COMPLETE.json").read_text(encoding="utf-8"))
    expected_sha = {
        name: sha256_file(output_dir / name)
        for name in (SEED_ROW_FILE, "summary.json", "provenance.json")
    }
    if marker.get("sha256") != expected_sha:
        raise ValueError("Git seed artifact checksum mismatch")
    if (
        summary.get("artifact") != artifact
        or summary.get("schema_version") != schema_version
        or marker.get("artifact") != artifact
        or provenance.get("artifact") != artifact
        or provenance.get("inputs") != summary.get("inputs")
    ):
        raise ValueError("Git seed artifact contract/provenance mismatch")

    inputs = summary.get("inputs", {})
    expected_coverage_sha = {
        name: sha256_file(coverage_dir / "git_object_store_coverage.jsonl")
        for name, (coverage_dir, _) in sources.items()
    }
    contract = summary.get("contract", {})
    if contract.get("source_priority") != list(sources):
        raise ValueError("Git seed source priority mismatch")
    if (
        inputs.get("plan_sha256") != sha256_file(plan_path)
        or inputs.get("source_coverage_sha256") != expected_coverage_sha
        or contract.get("retention_ref_namespace") != ref_prefix
        or contract.get("semantic_key") != ["repository_context", "event_commit_id"]
    ):
        raise ValueError("Git seed input or retention contract mismatch")

    rows = list(iter_jsonl(output_dir / SEED_ROW_FILE))
    counts = summary.get("counts", {})
    if (
        len(rows) != counts.get("rows_available_and_retained")
        or summary.get("outputs", {}).get(SEED_ROW_FILE)
        != {"sha256": expected_sha[SEED_ROW_FILE], "rows": len(rows)}
    ):
        raise ValueError("Git seed row accounting/output identity mismatch")
    if "selected_from" in counts and counts["selected_from"] != dict(
        sorted(Counter(row.get("seed_source") for row in rows).items())
    ):
        raise ValueError("Git seed per-source row accounting mismatch")

    previous: tuple[str, str] | None = None
    for row in rows:
        key = semantic_key(row)
        validate_exact_commit(key[1])
        if (
            (previous is not None and previous >= key)
            or row.get("seed_source") not in sources
            or row.get("status") != "available_and_retained"
            or row.get("retention_ref") != f"{ref_prefix}/{key[1]}"
        ):
            raise ValueError(f"invalid Git seed row: {key}")
        previous = key
    return summary, rows


def publish_seed_artifact(stage: Path, output_dir: Path) -> None:
    """Atomically publish only a verified, previously unpublished artifact."""
    if not stage.is_dir() or stage.is_symlink():
        raise ValueError(f"Git seed staging directory missing: {stage}")
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(f"Git seed publication collision: {output_dir}")
    stage.rename(output_dir)
