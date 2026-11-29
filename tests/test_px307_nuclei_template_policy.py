"""PX-307 offline contracts: Nuclei template policy (pinned version/hash).

The pinned manifest must match the on-disk template set before Nuclei runs.
All tests are deterministic and offline: real temporary directories with
synthetic template files, no network, no scanner binaries executed.
"""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from penx_app.application.nuclei_template_policy import main as nuclei_cli_main
from penx_app.scanners import native_web_scanners as native
from penx_app.scanners.tools import ScannerOutput, run_nuclei


def _make_set(directory: Path, names_and_contents=None):
    """Create template files under directory. Returns the list of created paths."""
    directory.mkdir(parents=True, exist_ok=True)
    created = []
    items = names_and_contents or [("a.yaml", "id: a\n")]
    for name, content in items:
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        created.append(path)
    return created


class NucleiTemplateHashTests(unittest.TestCase):
    def test_hash_is_deterministic(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n"), ("b.yaml", "id: b\n")])
            self.assertEqual(native.compute_nuclei_template_hash(location),
                             native.compute_nuclei_template_hash(location))

    def test_hash_changes_when_content_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            first = native.compute_nuclei_template_hash(location)
            (location / "a.yaml").write_text("id: a\nid: c\n", encoding="utf-8")
            self.assertNotEqual(first, native.compute_nuclei_template_hash(location))

    def test_hash_changes_when_files_change(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            first = native.compute_nuclei_template_hash(location)
            (location / "b.yaml").write_text("id: b\n", encoding="utf-8")
            self.assertNotEqual(first, native.compute_nuclei_template_hash(location))

    def test_hash_excludes_hidden_files_and_dirs(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            (location / ".hidden.yaml").write_text("id: hidden\n", encoding="utf-8")
            (location / ".marker").write_text("incomplete\n", encoding="utf-8")
            (location / ".git").mkdir()
            (location / ".git" / "config").write_text("x\n", encoding="utf-8")
            with_hidden = native.compute_nuclei_template_hash(location)
            # Removing the hidden files must not change the hash.
            (location / ".hidden.yaml").unlink()
            (location / ".marker").unlink()
            shutil.rmtree(location / ".git")
            self.assertEqual(with_hidden, native.compute_nuclei_template_hash(location))

    def test_hash_includes_subdirectory_files_ordered(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("sub/b.yaml", "id: b\n"), ("a.yaml", "id: a\n")])
            rels = [p.relative_to(location).as_posix()
                    for p in native._iter_template_files(location)]
            self.assertEqual(rels, ["a.yaml", "sub/b.yaml"])

    def test_hash_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            target = Path(folder) / "outside.yaml"
            target.write_text("id: outside\n", encoding="utf-8")
            try:
                (location / "link.yaml").symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks not supported")
            with self.assertRaises(ValueError):
                native.compute_nuclei_template_hash(location)

    def test_directory_link_and_root_link_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            location = root / "templates"
            _make_set(location)
            outside = root / "outside"
            _make_set(outside)
            try:
                (location / "linked-dir").symlink_to(outside, target_is_directory=True)
                (root / "linked-root").symlink_to(location, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("Directory symlinks not supported")
            for path in (location, root / "linked-root"):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    native.compute_nuclei_template_hash(path)

    def test_link_added_after_pinning_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            location = root / "templates"
            _make_set(location)
            native.pin_nuclei_templates(location)
            try:
                (location / "linked.yaml").symlink_to(root / "missing.yaml")
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks not supported")
            self.assertFalse(native.verify_nuclei_template_manifest(location)[0])

    def test_hash_rejects_non_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "file.txt"
            file.write_text("x", encoding="utf-8")
            with self.assertRaises(ValueError):
                native.compute_nuclei_template_hash(file)

    def test_hash_rejects_empty_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            location.mkdir()
            with self.assertRaises(ValueError):
                native.compute_nuclei_template_hash(location)

    def test_hash_rejects_too_many_files(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [(f"f{i}.yaml", "id: i\n") for i in range(3)])
            with patch.object(native, "MAX_NUCLEI_TEMPLATE_FILES", 2):
                with self.assertRaises(ValueError):
                    native.compute_nuclei_template_hash(location)


class NucleiBudgetRegressionTests(unittest.TestCase):
    def test_hash_rejects_excessive_total_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: abc\n"), ("b.yaml", "id: def\n")])
            with patch.object(native, "MAX_NUCLEI_TEMPLATE_BYTES", 10):
                with self.assertRaises(ValueError):
                    native.compute_nuclei_template_hash(location)

    def test_manifest_rejects_oversized_file(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: abc\n")])
            (location / native.NUCLEI_MANIFEST_NAME).write_text(
                " " * (native.MAX_NUCLEI_MANIFEST_BYTES + 1), encoding="utf-8")
            self.assertIsNone(native.read_nuclei_manifest(location))


class NucleiManifestPinTests(unittest.TestCase):
    def test_pin_writes_manifest_and_returns_dict(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            manifest = native.pin_nuclei_templates(location)
            self.assertEqual(manifest["schema"], native.NUCLEI_MANIFEST_SCHEMA)
            self.assertIsInstance(manifest["sha256"], str)
            self.assertEqual(len(manifest["sha256"]), 64)
            self.assertEqual(manifest["template_count"], 1)
            self.assertNotIn("version", manifest)
            self.assertTrue((location / native.NUCLEI_MANIFEST_NAME).is_file())

    def test_failed_atomic_publication_preserves_previous_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location)
            native.pin_nuclei_templates(location)
            path = location / native.NUCLEI_MANIFEST_NAME
            before = path.read_bytes()
            with patch.object(native.os, "replace", side_effect=OSError("test failure")):
                with self.assertRaises(OSError):
                    native.pin_nuclei_templates(location, version="new")
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(list(location.glob(".penx-pin-*.tmp")), [])

    def test_manifest_symlink_cannot_overwrite_external_file(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            location = root / "templates"
            _make_set(location)
            outside = root / "outside.json"
            outside.write_text("unchanged", encoding="utf-8")
            try:
                (location / native.NUCLEI_MANIFEST_NAME).symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks not supported")
            with self.assertRaises(ValueError):
                native.pin_nuclei_templates(location)
            self.assertIsNone(native.read_nuclei_manifest(location))
            self.assertEqual(outside.read_text(encoding="utf-8"), "unchanged")

    def test_pin_with_version(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            manifest = native.pin_nuclei_templates(location, version="v1.2.3")
            self.assertEqual(manifest["version"], "v1.2.3")

    def test_pin_rejects_empty_version(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            with self.assertRaises(ValueError):
                native.pin_nuclei_templates(location, version="   ")
            with self.assertRaises(ValueError):
                native.pin_nuclei_templates(location, version="")

    def test_pin_rejects_oversized_version(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            with self.assertRaises(ValueError):
                native.pin_nuclei_templates(location, version="x" * 129)

    def test_pin_rejects_non_string_version(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            with self.assertRaises(ValueError):
                native.pin_nuclei_templates(location, version=123)


class NucleiManifestReadTests(unittest.TestCase):
    def _write_manifest(self, location, payload):
        (location / native.NUCLEI_MANIFEST_NAME).write_text(
            json.dumps(payload) + "\n", encoding="utf-8")

    def test_read_valid_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            manifest = native.pin_nuclei_templates(location)
            self.assertEqual(native.read_nuclei_manifest(location), manifest)

    def test_read_returns_none_when_absent(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            location.mkdir()
            self.assertIsNone(native.read_nuclei_manifest(location))

    def test_read_rejects_invalid_json(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            location.mkdir()
            self._write_manifest(location, "{not json")
            self.assertIsNone(native.read_nuclei_manifest(location))

    def test_read_rejects_wrong_schema(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            location.mkdir()
            self._write_manifest(location, {"schema": "other", "sha256": "a" * 64,
                                            "template_count": 1})
            self.assertIsNone(native.read_nuclei_manifest(location))

    def test_read_rejects_bad_sha(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            location.mkdir()
            self._write_manifest(location, {"schema": native.NUCLEI_MANIFEST_SCHEMA,
                                            "sha256": "not-a-sha", "template_count": 1})
            self.assertIsNone(native.read_nuclei_manifest(location))

    def test_read_rejects_bad_count(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            location.mkdir()
            for payload in ({"schema": native.NUCLEI_MANIFEST_SCHEMA,
                             "sha256": "a" * 64, "template_count": -1},
                            {"schema": native.NUCLEI_MANIFEST_SCHEMA,
                             "sha256": "a" * 64, "template_count": True},
                            {"schema": native.NUCLEI_MANIFEST_SCHEMA,
                             "sha256": "a" * 64, "template_count": "1"}):
                self._write_manifest(location, payload)
                self.assertIsNone(native.read_nuclei_manifest(location))

    def test_read_rejects_extra_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            location.mkdir()
            self._write_manifest(location, {"schema": native.NUCLEI_MANIFEST_SCHEMA,
                                            "sha256": "a" * 64, "template_count": 1,
                                            "extra": "x"})
            self.assertIsNone(native.read_nuclei_manifest(location))

    def test_read_rejects_bad_version(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            location.mkdir()
            for version in ("", "   ", "x" * 129, 123):
                self._write_manifest(location, {"schema": native.NUCLEI_MANIFEST_SCHEMA,
                                                "sha256": "a" * 64, "template_count": 1,
                                                "version": version})
                self.assertIsNone(native.read_nuclei_manifest(location))


class NucleiTemplateVerifyTests(unittest.TestCase):
    def test_pinned_and_unmodified_passes(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n"), ("b.yaml", "id: b\n")])
            native.pin_nuclei_templates(location)
            ok, note = native.verify_nuclei_template_manifest(location)
            self.assertTrue(ok)
            self.assertIn("pinned and verified", note)

    def test_modified_after_pinning_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            native.pin_nuclei_templates(location)
            (location / "b.yaml").write_text("id: b\n", encoding="utf-8")
            ok, note = native.verify_nuclei_template_manifest(location)
            self.assertFalse(ok)
            self.assertIn("modified after pinning", note)

    def test_deleted_after_pinning_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n"), ("b.yaml", "id: b\n")])
            native.pin_nuclei_templates(location)
            (location / "b.yaml").unlink()
            ok, note = native.verify_nuclei_template_manifest(location)
            self.assertFalse(ok)
            self.assertIn("modified after pinning", note)

    def test_content_tamper_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            native.pin_nuclei_templates(location)
            (location / "a.yaml").write_text("id: a\nid: malicious\n", encoding="utf-8")
            ok, _ = native.verify_nuclei_template_manifest(location)
            self.assertFalse(ok)

    def test_missing_manifest_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            ok, note = native.verify_nuclei_template_manifest(location)
            self.assertFalse(ok)
            self.assertIn("missing or invalid", note)

    def test_non_directory_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            location.mkdir()
            ok, note = native.verify_nuclei_template_manifest(Path(folder) / "nope")
            self.assertFalse(ok)
            self.assertIn("not a directory", note)

    def test_tampered_manifest_hash_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            native.pin_nuclei_templates(location)
            manifest_path = location / native.NUCLEI_MANIFEST_NAME
            payload = json.loads(manifest_path.read_text(encoding="utf-8"))
            payload["sha256"] = "f" * 64
            manifest_path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
            ok, note = native.verify_nuclei_template_manifest(location)
            self.assertFalse(ok)
            self.assertIn("modified after pinning", note)

    def test_manifest_path_helper(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            self.assertEqual(native.nuclei_template_manifest_path(location),
                             location / native.NUCLEI_MANIFEST_NAME)


class NucleiToolPolicyTests(unittest.TestCase):
    def test_unverified_templates_block_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            # Templates present but no pinned manifest.
            with patch("penx_app.scanners.tools.find_native", return_value="nuclei.exe"), \
                 patch("penx_app.scanners.tools.nuclei_templates", return_value=location), \
                 patch("penx_app.scanners.tools.run_tool") as run:
                outcome = run_nuclei("example.test")
            self.assertEqual(outcome.status, "FAILED")
            self.assertFalse(outcome.evidence)
            self.assertEqual(outcome.reason, "missing_dependency")
            self.assertIn("--setup-native", outcome)
            run.assert_not_called()

    def test_verified_templates_allow_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            native.pin_nuclei_templates(location)
            with patch("penx_app.scanners.tools.find_native", return_value="nuclei.exe"), \
                 patch("penx_app.scanners.tools.nuclei_templates", return_value=location), \
                 patch("penx_app.scanners.tools.run_tool",
                       return_value=ScannerOutput(
                           "[!] Tool returned no output.", status="FAILED", evidence=False)) as run:
                outcome = run_nuclei("example.test")
            run.assert_called_once()
            self.assertEqual(outcome.status, "COMPLETE")


class NucleiPreflightTests(unittest.TestCase):
    def _available(self, location):
        from penx_app.application.preflight import scanner_availability
        return scanner_availability("7")

    def test_preflight_unverified_templates_not_available(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            with patch("penx_app.application.preflight._tools.tool_path",
                       return_value="nuclei.exe"), \
                 patch("penx_app.application.preflight.nuclei_templates",
                       return_value=location):
                item = self._available(location)
            self.assertFalse(item.available)
            self.assertIn("nuclei-templates", item.missing)

    def test_preflight_verified_templates_available(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            native.pin_nuclei_templates(location)
            with patch("penx_app.application.preflight._tools.tool_path",
                       return_value="nuclei.exe"), \
                 patch("penx_app.application.preflight.nuclei_templates",
                       return_value=location), \
                 patch("penx_app.application.preflight._probe_version",
                       return_value="nuclei 3.11.1"):
                item = self._available(location)
            self.assertTrue(item.available)
            self.assertEqual(item.scanner_id, "nuclei")


class NucleiTemplatePolicyCliTests(unittest.TestCase):
    def _run_cli(self, argv):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = nuclei_cli_main(argv)
        return code, buffer.getvalue()

    def test_cli_pin_writes_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            code, out = self._run_cli(["pin", str(location)])
            self.assertEqual(code, 0)
            self.assertTrue((location / native.NUCLEI_MANIFEST_NAME).is_file())
            payload = json.loads(out)
            self.assertEqual(payload["schema"], native.NUCLEI_MANIFEST_SCHEMA)
            self.assertEqual(payload["template_count"], 1)

    def test_cli_pin_with_version(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            code, out = self._run_cli(["pin", str(location), "--version", "1.2.3"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["version"], "1.2.3")

    def test_cli_pin_rejects_missing_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "nope"
            code, _ = self._run_cli(["pin", str(location)])
            self.assertEqual(code, 2)

    def test_cli_verify_verified(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            native.pin_nuclei_templates(location)
            code, out = self._run_cli(["verify", str(location)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["status"], "verified")

    def test_cli_verify_unverified(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n")])
            code, out = self._run_cli(["verify", str(location)])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["status"], "unverified")

    def test_cli_pin_rejects_intrusive_without_flag(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("post.yaml", "id: post\nmethod: POST\n")])
            code, _ = self._run_cli(["pin", str(location)])
            self.assertEqual(code, 2)
            self.assertFalse((location / native.NUCLEI_MANIFEST_NAME).is_file())

    def test_cli_pin_with_flag_records_count(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("post.yaml", "id: post\nmethod: POST\n")])
            code, out = self._run_cli(["pin", str(location), "--allow-intrusive-methods"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["intrusive_count"], 1)

    def test_cli_verify_fails_unconsented_intrusive_set(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("post.yaml", "id: post\nmethod: POST\n")])
            sha = native.compute_nuclei_template_hash(location)
            (location / native.NUCLEI_MANIFEST_NAME).write_text(
                json.dumps({"schema": native.NUCLEI_MANIFEST_SCHEMA,
                            "sha256": sha, "template_count": 1}) + "\n",
                encoding="utf-8")
            code, out = self._run_cli(["verify", str(location)])
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(out)["status"], "unverified")
            self.assertIn("--allow-intrusive-methods", out)

    def test_cli_rejects_unknown_subcommand(self):
        with tempfile.TemporaryDirectory() as folder:
            code, _ = self._run_cli(["bogus"])
            self.assertEqual(code, 2)


class NucleiIntrusiveTemplatePolicyTests(unittest.TestCase):
    """PX-307: templates with intrusive HTTP methods require explicit consent."""

    def test_pin_rejects_intrusive_templates_without_consent(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("post.yaml", "id: post\nmethod: POST\n")])
            with self.assertRaises(ValueError) as ctx:
                native.pin_nuclei_templates(location)
            self.assertIn("intrusive", str(ctx.exception))
            self.assertFalse((location / native.NUCLEI_MANIFEST_NAME).is_file())

    def test_pin_get_only_set_has_no_intrusive_count(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("get.yaml", "id: get\nmethod: GET\n")])
            manifest = native.pin_nuclei_templates(location)
            self.assertNotIn("intrusive_count", manifest)

    def test_pin_with_consent_records_intrusive_count(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [
                ("post.yaml", "id: post\nmethod: POST\n"),
                ("put.yaml", "id: put\nmethod: PUT\n"),
                ("get.yaml", "id: get\nmethod: GET\n"),
            ])
            manifest = native.pin_nuclei_templates(location, allow_intrusive_methods=True)
            self.assertEqual(manifest["intrusive_count"], 2)

    def test_intrusive_count_is_per_file_not_per_line(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("post.yaml", "id: post\nmethod: POST\nmethod: DELETE\n")])
            manifest = native.pin_nuclei_templates(location, allow_intrusive_methods=True)
            self.assertEqual(manifest["intrusive_count"], 1)

    def test_pin_rejects_quoted_and_lowercase_methods(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            for content in ('id: a\nmethod: "POST"\n', "id: a\nmethod: post\n"):
                with tempfile.TemporaryDirectory() as folder2:
                    location2 = Path(folder2) / "templates"
                    _make_set(location2, [("a.yaml", content)])
                    with self.assertRaises(ValueError):
                        native.pin_nuclei_templates(location2)

    def test_pin_ignores_comment_method_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("a.yaml", "id: a\n# method: POST\n")])
            manifest = native.pin_nuclei_templates(location)
            self.assertNotIn("intrusive_count", manifest)

    def test_verify_fails_intrusive_set_without_consent(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("post.yaml", "id: post\nmethod: POST\n")])
            sha = native.compute_nuclei_template_hash(location)
            (location / native.NUCLEI_MANIFEST_NAME).write_text(
                json.dumps({"schema": native.NUCLEI_MANIFEST_SCHEMA,
                            "sha256": sha, "template_count": 1}) + "\n",
                encoding="utf-8")
            ok, note = native.verify_nuclei_template_manifest(location)
            self.assertFalse(ok)
            self.assertIn("--allow-intrusive-methods", note)

    def test_verify_passes_consent_pinned_intrusive_set(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("post.yaml", "id: post\nmethod: POST\n")])
            native.pin_nuclei_templates(location, allow_intrusive_methods=True)
            ok, note = native.verify_nuclei_template_manifest(location)
            self.assertTrue(ok)
            self.assertIn("pinned and verified", note)

    def test_read_rejects_bad_intrusive_count(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            location.mkdir()
            for payload in ({"schema": native.NUCLEI_MANIFEST_SCHEMA,
                             "sha256": "a" * 64, "template_count": 1,
                             "intrusive_count": True},
                            {"schema": native.NUCLEI_MANIFEST_SCHEMA,
                             "sha256": "a" * 64, "template_count": 1,
                             "intrusive_count": -1},
                            {"schema": native.NUCLEI_MANIFEST_SCHEMA,
                             "sha256": "a" * 64, "template_count": 1,
                             "intrusive_count": "1"},
                            {"schema": native.NUCLEI_MANIFEST_SCHEMA,
                             "sha256": "a" * 64, "template_count": 1,
                             "intrusive_count": 50_001}):
                (location / native.NUCLEI_MANIFEST_NAME).write_text(
                    json.dumps(payload) + "\n", encoding="utf-8")
                self.assertIsNone(native.read_nuclei_manifest(location))

    def test_read_accepts_intrusive_count(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("post.yaml", "id: post\nmethod: POST\n")])
            manifest = native.pin_nuclei_templates(location, allow_intrusive_methods=True)
            self.assertEqual(native.read_nuclei_manifest(location), manifest)

    def test_structured_yaml_and_raw_require_consent(self):
        for content in (
            'id: a\nhttp: [{method: POST}]\n',
            'id: a\nhttp:\n  - "method": PATCH\n',
            'id: a\nhttp:\n  - method: HEAD\n',
            'id: a\nhttp:\n  - raw:\n    - |\n      GET / HTTP/1.1\n',
            'id: a\nhttp:\n  - method: "{{method}}"\n',
            'id: a\nshared: &request {method: PUT}\nhttp: [*request]\n',
        ):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as folder:
                location = Path(folder)
                _make_set(location, [("a.yaml", content)])
                with self.assertRaises(ValueError):
                    native.pin_nuclei_templates(location)
                manifest = native.pin_nuclei_templates(location, allow_intrusive_methods=True)
                self.assertEqual(manifest["intrusive_count"], 1)
                self.assertTrue(native.verify_nuclei_template_manifest(location)[0])

    def test_yaml_literal_description_does_not_count_as_method(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder)
            _make_set(location, [("a.yaml", "id: a\n"
                                  + "description: |\n  method: POST\nhttp: [{method: GET}]\n")])
            self.assertNotIn("intrusive_count", native.pin_nuclei_templates(location))

    def test_invalid_or_over_budget_yaml_fails_even_with_consent(self):
        for content in ("id: [", "id: " + "[" * 100 + "x" + "]" * 100):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as folder:
                location = Path(folder)
                _make_set(location, [("a.yaml", content)])
                with self.assertRaises(ValueError):
                    native.pin_nuclei_templates(location, allow_intrusive_methods=True)
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder)
            _make_set(location)
            with patch.object(native, "MAX_NUCLEI_POLICY_FILE_BYTES", 2):
                with self.assertRaises(ValueError):
                    native.pin_nuclei_templates(location)

    def test_policy_and_digest_use_same_bytes_and_detect_mutation(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder)
            files = _make_set(location)
            classify = native._requires_intrusive_consent

            def mutate(content):
                files[0].write_text("id: modified\n", encoding="utf-8")
                return classify(content)

            with patch.object(native, "_requires_intrusive_consent", side_effect=mutate):
                with self.assertRaises(ValueError):
                    native.pin_nuclei_templates(location)
            self.assertFalse((location / native.NUCLEI_MANIFEST_NAME).exists())

    def test_manifest_count_must_not_exceed_file_count(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder)
            _make_set(location)
            manifest = native.pin_nuclei_templates(location)
            manifest["intrusive_count"] = 2
            native.nuclei_template_manifest_path(location).write_text(
                json.dumps(manifest), encoding="utf-8")
            self.assertIsNone(native.read_nuclei_manifest(location))
            manifest["intrusive_count"] = 1
            native.nuclei_template_manifest_path(location).write_text(
                json.dumps(manifest), encoding="utf-8")
            self.assertFalse(native.verify_nuclei_template_manifest(location)[0])

    def test_tool_blocks_scan_for_unconsented_intrusive_set(self):
        with tempfile.TemporaryDirectory() as folder:
            location = Path(folder) / "templates"
            _make_set(location, [("post.yaml", "id: post\nmethod: POST\n")])
            sha = native.compute_nuclei_template_hash(location)
            (location / native.NUCLEI_MANIFEST_NAME).write_text(
                json.dumps({"schema": native.NUCLEI_MANIFEST_SCHEMA,
                            "sha256": sha, "template_count": 1}) + "\n",
                encoding="utf-8")
            with patch("penx_app.scanners.tools.find_native", return_value="nuclei.exe"), \
                 patch("penx_app.scanners.tools.nuclei_templates", return_value=location), \
                 patch("penx_app.scanners.tools.run_tool") as run:
                outcome = run_nuclei("example.test")
            self.assertEqual(outcome.status, "FAILED")
            self.assertFalse(outcome.evidence)
            self.assertEqual(outcome.reason, "missing_dependency")
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
