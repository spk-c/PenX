"""PX-502: bounded offline assessment-bundle export/import.

Covers the first slice of the interoperable bundle: versioned export,
integrity manifest, redaction, round-trip compatibility, and fail-closed
import (schema downgrade, unknown/missing fields, duplicate keys, oversized
input, corrupt JSON, unsafe paths). The import is read-only and never writes
to the store or merges findings automatically.
"""
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from penx_app.reporting.assessment_bundle import (
    BUNDLE_SCHEMA,
    BUNDLE_SCHEMA_VERSION,
    MAX_BUNDLE_BYTES,
    bundle_payload,
    bundle_to_text,
    load_bundle,
    write_assessment_bundle,
)


def _session() -> dict:
    quote = "443/tcp open  https Apache httpd 2.4.58"
    return {
        "history": (32, "example.test", "2026-10-15 12:00:00", "active"),
        "summary": (1, 32, "[ NMAP OUTPUT ]\n" + quote,
                    "AI might be incorrect", "MEDIUM", "local", "2026-10-15"),
        "vulns": [
            (51, 32, "Observed service 192.0.2.5", "medium", "confirmed",
             "443", "https", "Supported detail\nEvidence: " + quote),
            (52, 32, "Invented RCE", "critical", "confirmed",
             "443", "https", "No verified quote"),
            (53, 32, "Rejected old issue", "high", "likely",
             "80", "http", "Invalid finding"),
            (54, 32, "Security recommendation", "info", "recommendation",
             "", "", "Informational note"),
        ],
        "corrections": [(1, 32, 53, "hallucination", "old", "new", "not substantiated",
                         "2026-10-15")],
        "fixes": [],
    }


class AssessmentBundleTests(unittest.TestCase):
    def test_payload_has_expected_schema(self):
        bundle = bundle_payload(_session())
        self.assertEqual(bundle["schema_version"], BUNDLE_SCHEMA_VERSION)
        self.assertEqual(bundle["schema"], BUNDLE_SCHEMA)
        self.assertEqual(bundle["session"], 32)
        self.assertEqual(bundle["target"], "example.test")
        # Only active (non-hallucination) findings are carried.
        self.assertEqual([f["id"] for f in bundle["findings"]], [51, 52, 54])
        # Human corrections are carried separately, not merged into findings.
        self.assertEqual(len(bundle["corrections"]), 1)
        self.assertEqual(bundle["corrections"][0]["finding_id"], 53)
        self.assertEqual(bundle["corrections"][0]["status"], "hallucination")
        # The full raw scan output is never embedded; only a bounded verified
        # excerpt may appear in evidence (same as the JSON machine report).
        self.assertNotIn("raw_scan", bundle)
        self.assertNotIn("[ NMAP OUTPUT ]", json.dumps(bundle))

    def test_integrity_hash_verifies(self):
        bundle = bundle_payload(_session())
        body = {k: v for k, v in bundle.items() if k != "integrity"}
        expected = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            .encode("utf-8")
        ).hexdigest()
        self.assertEqual(bundle["integrity"]["sha256"], expected)

    def test_export_import_roundtrip_is_byte_identical(self):
        data = _session()
        with tempfile.TemporaryDirectory() as tmp:
            path = write_assessment_bundle(data, tmp)
            original_text = path.read_text(encoding="utf-8")
            loaded = load_bundle(path)
            self.assertEqual(loaded, bundle_payload(data))
            self.assertEqual(bundle_to_text(loaded), original_text)

    def test_redaction_masks_target_and_ips(self):
        bundle = bundle_payload(_session(), redact=True)
        text = json.dumps(bundle)
        self.assertNotIn("example.test", text)
        self.assertNotIn("192.0.2.5", text)
        self.assertIn("[TARGET REDACTED]", text)
        self.assertIn("[IPv4 REDACTED]", text)

    def test_write_never_overwrites_existing_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = write_assessment_bundle(_session(), tmp)
            first.write_text("existing file cannot be overwritten", encoding="utf-8")
            second = write_assessment_bundle(_session(), tmp)
            self.assertNotEqual(first, second)
            self.assertEqual(first.read_text(encoding="utf-8"),
                             "existing file cannot be overwritten")
            self.assertEqual(json.loads(second.read_text(encoding="utf-8"))["session"], 32)

    def test_import_rejects_schema_downgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = bundle_payload(_session())
            bundle["schema_version"] = 0
            path = Path(tmp) / "b.bundle.json"
            path.write_text(bundle_to_text(bundle), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_bundle(path)

    def test_import_rejects_schema_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = bundle_payload(_session())
            bundle["schema_version"] = 2
            path = Path(tmp) / "b.bundle.json"
            path.write_text(bundle_to_text(bundle), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_bundle(path)

    def test_import_rejects_unknown_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = bundle_payload(_session())
            bundle["targets"] = ["192.0.2.1"]
            path = Path(tmp) / "b.bundle.json"
            path.write_text(bundle_to_text(bundle), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_bundle(path)

    def test_import_rejects_missing_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = bundle_payload(_session())
            del bundle["corrections"]
            path = Path(tmp) / "b.bundle.json"
            path.write_text(bundle_to_text(bundle), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_bundle(path)

    def test_import_rejects_duplicate_json_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "b.bundle.json"
            path.write_text('{"schema_version": 1, "schema_version": 1}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_bundle(path)

    def test_import_rejects_oversized_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "b.bundle.json"
            path.write_bytes(b"a" * (MAX_BUNDLE_BYTES + 1))
            with self.assertRaises(ValueError):
                load_bundle(path)

    def test_import_rejects_corrupt_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "b.bundle.json"
            path.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_bundle(path)

    def test_import_rejects_integrity_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = bundle_payload(_session())
            bundle["risk"] = "HIGH"  # corrupt the body without updating the hash
            path = Path(tmp) / "b.bundle.json"
            path.write_text(bundle_to_text(bundle), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_bundle(path)

    def test_import_rejects_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                load_bundle(Path(tmp) / "nope.bundle.json")

    def test_import_rejects_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(OSError):
                load_bundle(Path(tmp))

    def test_import_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real.bundle.json"
            real.write_text(bundle_to_text(bundle_payload(_session())), encoding="utf-8")
            link = Path(tmp) / "link.bundle.json"
            try:
                os.symlink(real, link)
            except OSError:
                self.skipTest("Cannot create symlink on this platform")
            with self.assertRaises(ValueError):
                load_bundle(link)

    def test_import_is_read_only(self):
        # Importing must not modify the source file or touch any store.
        with tempfile.TemporaryDirectory() as tmp:
            path = write_assessment_bundle(_session(), tmp)
            before = path.read_bytes()
            load_bundle(path)
            self.assertEqual(path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
