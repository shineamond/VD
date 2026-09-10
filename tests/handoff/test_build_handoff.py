from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[2] / "scripts/build_handoff.py"
spec = importlib.util.spec_from_file_location("build_handoff", MODULE_PATH)
assert spec and spec.loader
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


class BuildHandoffTests(unittest.TestCase):
    def make_workspace(self, root: Path) -> tuple[Path, Path, Path]:
        workspace = root / "workspace"
        data = workspace / "data"
        code = workspace / "VD"
        parser = data / "processed/primevul/parser_inputs_base"
        context = data / "processed/primevul/source_context"
        config = code / "config"
        parser.mkdir(parents=True)
        context.mkdir(parents=True)
        config.mkdir(parents=True)
        (parser / "a.txt").write_text("alpha\n", encoding="utf-8")
        nested = parser / "nested"
        nested.mkdir()
        (nested / "b.bin").write_bytes(b"\x00\x01beta")
        (context / "context.jsonl").write_text('{"x":1}\n', encoding="utf-8")
        (config / "toolchain.env").write_text("JOERN_HOME=/opt/joern\n", encoding="utf-8")
        return workspace, parser, context

    def selected(self, workspace: Path, parser: Path, context: Path) -> list[str]:
        return m.collect_handoff_paths(
            workspace,
            [str(parser), str(context)],
        )

    def extract_package(self, package: Path, destination: Path) -> None:
        destination.mkdir()
        subprocess.run(
            ["bash", "-lc", f"zstd -q -dc {package!s} | tar -xf - -C {destination!s}"],
            check=True,
        )

    def test_paths_are_relative_to_workspace_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace, parser, context = self.make_workspace(Path(tmp))
            selected = self.selected(workspace, parser, context)
            self.assertEqual(
                selected,
                [
                    "data/processed/primevul/parser_inputs_base",
                    "data/processed/primevul/source_context",
                ],
            )

    def test_relative_and_absolute_inputs_are_equivalent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace, parser, context = self.make_workspace(root)
            absolute = m.collect_handoff_paths(workspace, [str(parser), str(context)])

            previous = Path.cwd()
            os.chdir(workspace / "VD")
            try:
                relative = m.collect_handoff_paths(
                    workspace,
                    [
                        "../data/processed/primevul/parser_inputs_base",
                        "../data/processed/primevul/source_context",
                    ],
                )
            finally:
                os.chdir(previous)

            self.assertEqual(absolute, relative)

    def test_rejects_path_outside_workspace_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace, _, _ = self.make_workspace(root)
            outside = root / "outside"
            outside.mkdir()
            with self.assertRaisesRegex(ValueError, "must be under root"):
                m.collect_handoff_paths(workspace, [str(outside)])

    def test_paths_file_resolves_relative_to_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace, parser, _ = self.make_workspace(root)
            paths_file = root / "paths.txt"
            paths_file.write_text(
                "# handoff\n"
                "../data/processed/primevul/source_context\n"
                f"{parser}\n"
            )

            previous = Path.cwd()
            os.chdir(workspace / "VD")
            try:
                selected = m.collect_handoff_paths(workspace, [], [paths_file])
            finally:
                os.chdir(previous)

            self.assertEqual(
                selected,
                [
                    "data/processed/primevul/parser_inputs_base",
                    "data/processed/primevul/source_context",
                ],
            )

    def test_duplicate_paths_are_deduplicated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace, parser, _ = self.make_workspace(Path(tmp))
            selected = m.collect_handoff_paths(workspace, [str(parser), str(parser)])
            self.assertEqual(
                selected,
                ["data/processed/primevul/parser_inputs_base"],
            )

    def test_rejects_overlapping_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace, parser, _ = self.make_workspace(Path(tmp))
            with self.assertRaisesRegex(ValueError, "overlapping"):
                m.collect_handoff_paths(
                    workspace,
                    [str(parser.parent), str(parser)],
                )

    def test_rejects_symlink_inside_selected_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace, parser, _ = self.make_workspace(Path(tmp))
            (parser / "link.txt").symlink_to(parser / "a.txt")
            selected = m.collect_handoff_paths(workspace, [str(parser)])
            with self.assertRaisesRegex(ValueError, "symlink"):
                m.build_manifest(workspace, selected)

    def test_rejects_output_inside_selected_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace, parser, _ = self.make_workspace(Path(tmp))
            selected = m.collect_handoff_paths(workspace, [str(parser)])
            with self.assertRaisesRegex(ValueError, "outside selected"):
                m.create_handoff(
                    workspace,
                    selected,
                    parser / "handoff.json",
                    None,
                )

    def test_manifest_contains_only_portable_handoff_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace, parser, context = self.make_workspace(root)
            selected = self.selected(workspace, parser, context)
            manifest_path = root / "handoff.json"
            m.create_handoff(workspace, selected, manifest_path, None)
            manifest = json.loads(manifest_path.read_text())

            self.assertEqual(manifest["schema_version"], 3)
            self.assertEqual(manifest["generator"]["version"], 3)
            self.assertEqual(
                manifest["root_semantics"],
                "handoff_paths_relative_to_runtime_root",
            )
            self.assertNotIn(str(workspace), manifest_path.read_text())
            self.assertEqual(
                [entry["handoff_path"] for entry in manifest["entries"]],
                selected,
            )

    def test_package_members_are_workspace_relative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace, parser, context = self.make_workspace(root)
            selected = self.selected(workspace, parser, context)
            manifest_path = root / "handoff.json"
            package_path = root / "handoff.tar.zst"
            m.create_handoff(workspace, selected, manifest_path, package_path)

            listing = subprocess.check_output(
                ["bash", "-lc", f"zstd -q -dc {package_path!s} | tar -tf -"]
            ).decode().splitlines()
            self.assertIn(
                "data/processed/primevul/parser_inputs_base/a.txt",
                listing,
            )
            self.assertIn(
                "data/processed/primevul/source_context/context.jsonl",
                listing,
            )
            self.assertFalse(any(line.startswith("workspace/") for line in listing))

    def test_extract_then_verify_under_different_workspace_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_workspace, parser, context = self.make_workspace(root / "source")
            selected = self.selected(source_workspace, parser, context)
            manifest_path = root / "handoff.json"
            package_path = root / "handoff.tar.zst"
            destination_workspace = root / "destination_workspace"

            m.create_handoff(
                source_workspace,
                selected,
                manifest_path,
                package_path,
            )
            m.verify_handoff(None, manifest_path, package_path, package_only=True)
            self.extract_package(package_path, destination_workspace)
            m.verify_handoff(
                destination_workspace,
                manifest_path,
                package_path,
            )
            
    def test_destination_mutation_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_workspace, parser, context = self.make_workspace(root / "source")
            selected = self.selected(source_workspace, parser, context)
            manifest_path = root / "handoff.json"
            package_path = root / "handoff.tar.zst"
            destination_workspace = root / "dest"

            m.create_handoff(source_workspace, selected, manifest_path, package_path)
            self.extract_package(package_path, destination_workspace)
            changed = (
                destination_workspace
                / "data/processed/primevul/parser_inputs_base/a.txt"
            )
            changed.write_text("changed\n")
            with self.assertRaisesRegex(SystemExit, "changed paths"):
                m.verify_handoff(
                    destination_workspace,
                    manifest_path,
                    package_path,
                )

    def test_package_is_deterministic_across_mtime_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace, parser, context = self.make_workspace(root)
            selected = self.selected(workspace, parser, context)
            package_path = root / "handoff.tar.zst"
            manifest_path = root / "handoff.json"

            m.create_handoff(workspace, selected, manifest_path, package_path)
            first = package_path.read_bytes()
            for handoff_path in selected:
                selected_path = workspace / handoff_path
                for path in selected_path.rglob("*"):
                    if path.is_file():
                        os.utime(path, (123456789, 123456789))
            package_path.unlink()
            manifest_path.unlink()
            m.create_handoff(workspace, selected, manifest_path, package_path)
            self.assertEqual(first, package_path.read_bytes())

    def test_corrupt_package_is_rejected_package_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace, parser, context = self.make_workspace(root)
            selected = self.selected(workspace, parser, context)
            package_path = root / "handoff.tar.zst"
            manifest_path = root / "handoff.json"
            m.create_handoff(workspace, selected, manifest_path, package_path)

            payload = bytearray(package_path.read_bytes())
            payload[-1] ^= 1
            package_path.write_bytes(payload)
            with self.assertRaisesRegex(SystemExit, "SHA-256"):
                m.verify_handoff(
                    None,
                    manifest_path,
                    package_path,
                    package_only=True,
                )
                
    def test_create_and_verify_cli_share_root_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace, parser, context = self.make_workspace(root / "source")
            manifest_path = root / "handoff.json"
            package_path = root / "handoff.tar.zst"
            destination = root / "destination"

            create = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--root",
                    str(workspace),
                    "--path",
                    str(parser),
                    "--path",
                    str(context),
                    "--manifest",
                    str(manifest_path),
                    "--package",
                    str(package_path),
                    "create",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(create.returncode, 0, create.stderr)

            self.extract_package(package_path, destination)
            verify = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--root",
                    str(destination),
                    "--manifest",
                    str(manifest_path),
                    "--package",
                    str(package_path),
                    "verify",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(verify.returncode, 0, verify.stderr)

    def test_verify_rejects_selection_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace, parser, _ = self.make_workspace(root)
            selected = m.collect_handoff_paths(workspace, [str(parser)])
            manifest_path = root / "handoff.json"
            m.create_handoff(workspace, selected, manifest_path, None)

            result = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--root",
                    str(workspace),
                    "--path",
                    str(parser),
                    "--manifest",
                    str(manifest_path),
                    "verify",
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("do not pass --path/--paths-file", result.stderr)


if __name__ == "__main__":
    unittest.main()
