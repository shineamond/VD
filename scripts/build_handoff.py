#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

try:
    from pipeline.artifact_io import pretty_json_bytes, sha256_file
except ModuleNotFoundError:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from pipeline.artifact_io import pretty_json_bytes, sha256_file


GENERATOR = {"path": "scripts/build_handoff.py", "version": 3}
MANIFEST_TYPE = "file_handoff"
SCHEMA_VERSION = 3
PACKAGE_FORMAT = "tar.zst"


def normalize_root(root: Path) -> Path:
    resolved = root.expanduser().resolve()
    if not resolved.is_dir():
        raise ValueError(f"handoff root is not a directory: {root}")
    return resolved


def normalize_handoff_path(value: str) -> str:
    raw = value.strip().replace("\\", "/")
    if not raw:
        raise ValueError("handoff path must not be empty")
    if "\n" in raw or "\r" in raw or "\x00" in raw:
        raise ValueError(
            f"handoff path contains unsupported control characters: {value!r}"
        )

    path = PurePosixPath(raw)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"handoff path must be relative and contained: {value!r}")

    normalized = path.as_posix()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if normalized in ("", "."):
        raise ValueError("handoff root itself cannot be selected")
    return normalized


def handoff_path_for_source(root: Path, value: str) -> str:
    root = normalize_root(root)
    raw = value.strip()
    if not raw:
        raise ValueError("handoff source path must not be empty")
    if "\n" in raw or "\r" in raw or "\x00" in raw:
        raise ValueError(
            f"handoff source path contains unsupported control characters: {value!r}"
        )

    candidate = Path(raw).expanduser()
    if candidate.is_symlink():
        raise ValueError(f"symlink is not allowed as a handoff source path: {value}")

    resolved = candidate.resolve()
    try:
        relative = resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(
            f"handoff source path must be under root {root}: {value!r}"
        ) from exc
    return normalize_handoff_path(relative.as_posix())


def read_paths_file(root: Path, path: Path) -> list[str]:
    values: list[str] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            values.append(handoff_path_for_source(root, stripped))
        except ValueError as exc:
            raise ValueError(f"{path}:{line_number}: {exc}") from exc
    return values


def handoff_path_is_parent(parent: str, child: str) -> bool:
    parent_parts = PurePosixPath(parent).parts
    child_parts = PurePosixPath(child).parts
    return (
        len(parent_parts) < len(child_parts)
        and child_parts[: len(parent_parts)] == parent_parts
    )


def reject_overlaps(paths: list[str]) -> None:
    for index, left in enumerate(paths):
        for right in paths[index + 1 :]:
            if handoff_path_is_parent(left, right) or handoff_path_is_parent(right, left):
                raise ValueError(
                    f"overlapping handoff paths are not allowed: {left!r}, {right!r}"
                )


def collect_handoff_paths(
    root: Path,
    cli_paths: Iterable[str] = (),
    paths_files: Iterable[Path] = (),
) -> list[str]:
    selected = [handoff_path_for_source(root, value) for value in cli_paths]
    for path in paths_files:
        selected.extend(read_paths_file(root, path))
    if not selected:
        raise ValueError("at least one --path or --paths-file entry is required")

    unique = sorted(set(selected))
    reject_overlaps(unique)
    return unique


def resolve_handoff_path(root: Path, handoff_path: str) -> Path:
    root = normalize_root(root)
    relative = normalize_handoff_path(handoff_path)
    candidate = root / relative
    if candidate.is_symlink():
        raise ValueError(f"symlink is not allowed as a handoff path: {handoff_path}")

    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"handoff path escapes root: {handoff_path!r}") from exc
    return candidate


def iter_directory_files(directory: Path):
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"symlink is not allowed in handoff directory: {path}")
        if path.is_file():
            yield path


def scan_entry(root: Path, handoff_path: str) -> dict[str, Any]:
    path = resolve_handoff_path(root, handoff_path)
    if path.is_file():
        return {
            "handoff_path": handoff_path,
            "kind": "file",
            "size_bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }
    if not path.is_dir():
        raise FileNotFoundError(path)

    files: list[dict[str, Any]] = []
    total_bytes = 0
    tree_digest = hashlib.sha256()
    for nested in iter_directory_files(path):
        relative_path = nested.relative_to(path).as_posix()
        size_bytes = nested.stat().st_size
        file_sha256 = sha256_file(nested)
        files.append(
            {
                "path": relative_path,
                "size_bytes": size_bytes,
                "sha256": file_sha256,
            }
        )
        total_bytes += size_bytes
        tree_digest.update(
            f"{file_sha256}\t{size_bytes}\t{relative_path}\n".encode("utf-8")
        )

    return {
        "handoff_path": handoff_path,
        "kind": "directory",
        "file_count": len(files),
        "size_bytes": total_bytes,
        "tree_sha256": tree_digest.hexdigest(),
        "files": files,
    }


def build_manifest(root: Path, handoff_paths: list[str]) -> dict[str, Any]:
    reject_overlaps(handoff_paths)
    entries = [scan_entry(root, path) for path in handoff_paths]
    return {
        "schema_version": SCHEMA_VERSION,
        "manifest_type": MANIFEST_TYPE,
        "generator": GENERATOR,
        "root_semantics": "handoff_paths_relative_to_runtime_root",
        "entries": entries,
    }


def serialize(manifest: dict[str, Any]) -> bytes:
    return pretty_json_bytes(manifest)


def output_is_within_selection(
    root: Path,
    handoff_paths: list[str],
    output: Path,
) -> bool:
    root = normalize_root(root)
    resolved_output = output.resolve()
    try:
        output_relative = resolved_output.relative_to(root).as_posix()
    except ValueError:
        return False
    for selected in handoff_paths:
        if output_relative == selected or handoff_path_is_parent(selected, output_relative):
            return True
    return False


def reject_output_inside_selection(
    root: Path,
    handoff_paths: list[str],
    output: Path,
    label: str,
) -> None:
    if output_is_within_selection(root, handoff_paths, output):
        raise ValueError(f"{label} must be outside selected handoff paths: {output}")


def require_command(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        raise RuntimeError(f"required command not found on PATH: {name}")
    return path


def package_commands(root: Path) -> tuple[list[str], list[str]]:
    tar = require_command("tar")
    zstd = require_command("zstd")
    tar_command = [
        tar,
        "--create",
        "--format=posix",
        "--sort=name",
        "--mtime=@0",
        "--owner=0",
        "--group=0",
        "--numeric-owner",
        "--pax-option=delete=atime,delete=ctime",
        "--mode=a=rX,u+w",
        "--directory",
        str(normalize_root(root)),
        "--null",
        "--verbatim-files-from",
        "--files-from=-",
        "--file=-",
    ]
    zstd_command = [
        zstd,
        "--quiet",
        "--force",
        "-T1",
        "-19",
        "--stdout",
    ]
    return tar_command, zstd_command


def create_package(
    root: Path,
    handoff_paths: list[str],
    output: Path,
) -> dict[str, Any]:
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + ".tmp")
    temporary.unlink(missing_ok=True)

    tar_command, zstd_command = package_commands(root)
    names = b"".join(path.encode("utf-8") + b"\x00" for path in handoff_paths)

    try:
        with temporary.open("wb") as package_handle:
            tar_process = subprocess.Popen(
                tar_command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert tar_process.stdin is not None
            assert tar_process.stdout is not None
            tar_process.stdin.write(names)
            tar_process.stdin.close()

            zstd_process = subprocess.Popen(
                zstd_command,
                stdin=tar_process.stdout,
                stdout=package_handle,
                stderr=subprocess.PIPE,
            )
            tar_process.stdout.close()
            _, zstd_stderr = zstd_process.communicate()
            if tar_process.stderr is not None:
                tar_stderr = tar_process.stderr.read()
                tar_process.stderr.close()
            else:
                tar_stderr = b""
            tar_returncode = tar_process.wait()

        if tar_returncode != 0:
            raise RuntimeError(
                f"tar packaging failed ({tar_returncode}): "
                f"{tar_stderr.decode('utf-8', errors='replace').strip()}"
            )
        if zstd_process.returncode != 0:
            raise RuntimeError(
                f"zstd packaging failed ({zstd_process.returncode}): "
                f"{zstd_stderr.decode('utf-8', errors='replace').strip()}"
            )
        os.replace(temporary, output)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise

    return {
        "format": PACKAGE_FORMAT,
        "path": output.name,
        "size_bytes": output.stat().st_size,
        "sha256": sha256_file(output),
        "deterministic_policy": {
            "handoff_path": "relative_to_runtime_root",
            "path_order": "lexicographic",
            "mtime": 0,
            "uid": 0,
            "gid": 0,
            "pax_atime_ctime_removed": True,
            "mode_policy": "a=rX,u+w",
            "zstd_threads": 1,
            "zstd_level": 19,
        },
    }


def manifest_counts(manifest: dict[str, Any]) -> tuple[int, int]:
    file_count = sum(
        1 if entry["kind"] == "file" else entry["file_count"]
        for entry in manifest["entries"]
    )
    size_bytes = sum(entry["size_bytes"] for entry in manifest["entries"])
    return file_count, size_bytes


def create_handoff(
    root: Path,
    handoff_paths: list[str],
    manifest_path: Path,
    package_path: Path | None,
) -> None:
    reject_output_inside_selection(root, handoff_paths, manifest_path, "manifest")
    if package_path is not None:
        reject_output_inside_selection(root, handoff_paths, package_path, "package")

    manifest = build_manifest(root, handoff_paths)
    if package_path is not None:
        manifest["package"] = create_package(root, handoff_paths, package_path)

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_bytes(serialize(manifest))
    file_count, size_bytes = manifest_counts(manifest)
    suffix = (
        f"; package={manifest['package']['size_bytes']} bytes"
        if "package" in manifest
        else ""
    )
    print(f"Handoff: CREATED ({file_count} files, {size_bytes} bytes{suffix})")


def validate_manifest_entries(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise SystemExit(f"requires handoff manifest schema {SCHEMA_VERSION}")
    if manifest.get("manifest_type") != MANIFEST_TYPE:
        raise SystemExit(f"requires manifest_type={MANIFEST_TYPE!r}")
    if manifest.get("root_semantics") != "handoff_paths_relative_to_runtime_root":
        raise SystemExit("handoff manifest has unsupported root semantics")

    entries = manifest.get("entries")
    if not isinstance(entries, list) or not entries:
        raise SystemExit("handoff manifest lacks entries")

    handoff_paths: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise SystemExit("handoff manifest entry must be an object")
        handoff_path = entry.get("handoff_path")
        if not isinstance(handoff_path, str):
            raise SystemExit("handoff manifest entry lacks handoff_path")
        try:
            normalized = normalize_handoff_path(handoff_path)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        if normalized != handoff_path:
            raise SystemExit("handoff manifest path is not canonical")
        handoff_paths.append(handoff_path)

    if handoff_paths != sorted(set(handoff_paths)):
        raise SystemExit("handoff manifest entries are not canonical")
    try:
        reject_overlaps(handoff_paths)
    except ValueError as exc:
        raise SystemExit(f"handoff manifest has invalid entries: {exc}") from exc
    return entries


def verify_filesystem(root: Path, manifest: dict[str, Any]) -> None:
    entries = validate_manifest_entries(manifest)
    changed: list[str] = []
    for expected in entries:
        handoff_path = expected["handoff_path"]
        try:
            actual = scan_entry(root, handoff_path)
        except (FileNotFoundError, ValueError):
            changed.append(handoff_path)
            continue
        if expected != actual:
            changed.append(handoff_path)
    if changed:
        raise SystemExit(
            "Handoff filesystem verification FAILED; changed paths: "
            + ", ".join(changed)
        )

        
def verify_package(expected: dict[str, Any], package_path: Path | None) -> None:
    package = expected.get("package")
    if package is None:
        if package_path is not None:
            raise SystemExit("manifest does not declare a package")
        return
    if package_path is None:
        raise SystemExit("manifest declares a package; --package is required for verification")
    if not package_path.is_file():
        raise SystemExit(f"handoff package missing: {package_path}")
    if package_path.stat().st_size != package.get("size_bytes"):
        raise SystemExit("handoff package size verification FAILED")
    if sha256_file(package_path) != package.get("sha256"):
        raise SystemExit("handoff package SHA-256 verification FAILED")


def verify_handoff(
    root: Path | None,
    manifest_path: Path,
    package_path: Path | None,
    *,
    package_only: bool = False,
) -> None:
    expected = json.loads(manifest_path.read_text(encoding="utf-8"))
    validate_manifest_entries(expected)

    if package_only:
        if expected.get("package") is None:
            raise SystemExit("manifest does not declare a package")
        verify_package(expected, package_path)
        print("Handoff package: PASS")
        return

    if root is None:
        raise SystemExit("--root is required for filesystem verification")

    verify_filesystem(root, expected)
    verify_package(expected, package_path)
    file_count, size_bytes = manifest_counts(expected)
    suffix = "; package PASS" if expected.get("package") is not None else ""
    print(f"Handoff: PASS ({file_count} files, {size_bytes} bytes{suffix})")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Create or verify a deterministic file handoff manifest and optional "
            ".tar.zst transport package."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        help=(
            "Workspace root. Create paths are stored relative to this root; "
            "filesystem verification resolves manifest paths under this root."
        ),
    )
    parser.add_argument(
        "--path",
        action="append",
        default=[],
        help=(
            "Source file or directory. Relative paths resolve against the current "
            "working directory; resolved paths must be under --root. Repeatable; "
            "create only."
        ),
    )
    parser.add_argument(
        "--paths-file",
        type=Path,
        action="append",
        default=[],
        help=(
            "Text file containing source paths, one per line. Relative entries "
            "resolve against the current working directory. Repeatable; create only."
        ),
    )
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument(
        "--package",
        type=Path,
        help="Optional deterministic .tar.zst package to create or verify.",
    )
    parser.add_argument(
        "--package-only",
        action="store_true",
        help="Verify only the package declared by the manifest; verify only.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("create")
    subparsers.add_parser("verify")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.package is not None and not str(args.package).endswith(".tar.zst"):
        raise ValueError("--package path must end with .tar.zst")

    if args.command == "create":
        if args.root is None:
            raise SystemExit("--root is required for create")
        if args.package_only:
            raise SystemExit("--package-only is valid only with verify")
        handoff_paths = collect_handoff_paths(args.root, args.path, args.paths_file)
        create_handoff(args.root, handoff_paths, args.manifest, args.package)
        return

    if args.path or args.paths_file:
        raise SystemExit(
            "verify reads handoff paths from the manifest; do not pass --path/--paths-file"
        )
    verify_handoff(
        args.root,
        args.manifest,
        args.package,
        package_only=args.package_only,
    )


if __name__ == "__main__":
    main()
