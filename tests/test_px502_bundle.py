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

from penx_app.reporting.assessment_bundle import (
    BUNDLE_SCHEMA,
    BUNDLE_SCHEMA_VERSION,
    MAX_BUNDLE_BYTES,
    bundle_payload,
    bundle_to_text,
    load_bundle,
    main,
    report_from_bundle,
    write_assessment_bundle,
    write_bundle_report,
)
from penx_app.reporting.machine_reports import report_payload, sarif_from_report, sarif_payload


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

    def test_correction_text_is_redacted(self):
        data = _session()
        data["corrections"] = [(1, 32, 53, "hallucination", "example.test",
                                "192.0.2.5", "example.test 192.0.2.6", "2026-10-15")]
        text = json.dumps(bundle_payload(data, redact=True))
        for value in ("example.test", "192.0.2.5", "192.0.2.6"):
            self.assertNotIn(value, text)

    def test_export_rejects_bundle_exceeding_import_limit(self):
        data = _session()
        data["corrections"] = [(1, 32, 53, "hallucination", "x" * MAX_BUNDLE_BYTES,
                                "new", "reason", "2026-10-15")]
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                write_assessment_bundle(data, tmp)
            self.assertEqual(list(Path(tmp).glob("*.bundle.json")), [])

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

    def test_report_from_bundle_has_expected_schema(self):
        bundle = bundle_payload(_session())
        report = report_from_bundle(bundle)
        self.assertEqual(report["schema"], "penx-assessment-v1")
        self.assertEqual(report["session"], 32)
        self.assertEqual(report["target"], "example.test")
        self.assertEqual(report["scan_date"], "2026-10-15 12:00:00")
        self.assertEqual(report["risk"], "MEDIUM")
        self.assertEqual(report["php2shell"], bundle["php2shell"])
        self.assertEqual(report["limitations"], bundle["limitations"])
        self.assertEqual([f["id"] for f in report["findings"]], [51, 52, 54])
        for finding in report["findings"]:
            self.assertTrue(finding["rule"].startswith("PENX-"))
            self.assertEqual(finding["raw_evidence"], "")

    def test_report_rule_derived_from_name(self):
        bundle = bundle_payload(_session())
        for finding in report_from_bundle(bundle)["findings"]:
            expected = ("PENX-" + hashlib.sha256(
                finding["name"].lower().encode("utf-8")).hexdigest()[:12])
            self.assertEqual(finding["rule"], expected)

    def test_report_roundtrip_matches_session_report(self):
        data = _session()
        report = report_payload(data, redact=False)
        bundle = bundle_payload(data, redact=False)
        bundle_report = report_from_bundle(bundle)
        for field in ("session", "target", "scan_date", "risk", "php2shell", "limitations"):
            self.assertEqual(bundle_report[field], report[field])
        self.assertEqual(len(bundle_report["findings"]), len(report["findings"]))
        for bundle_finding, session_finding in zip(
            bundle_report["findings"], report["findings"], strict=True,
        ):
            self.assertEqual(bundle_finding["id"], session_finding["id"])
            # Every field matches except raw evidence, which the bundle does not carry.
            self.assertEqual(
                {k: v for k, v in bundle_finding.items() if k != "raw_evidence"},
                {k: v for k, v in session_finding.items() if k != "raw_evidence"},
            )
            self.assertEqual(bundle_finding["raw_evidence"], "")

    def test_sarif_roundtrip_matches_session_sarif(self):
        # The bundle drops raw evidence, which SARIF does not use, so the SARIF
        # produced from the bundle is identical to the session's SARIF.
        data = _session()
        bundle = bundle_payload(data, redact=False)
        self.assertEqual(
            sarif_from_report(report_from_bundle(bundle)),
            sarif_payload(data, redact=False),
        )

    def test_write_bundle_report_json_and_sarif(self):
        bundle = bundle_payload(_session())
        with tempfile.TemporaryDirectory() as tmp:
            json_path = write_bundle_report(bundle, tmp, fmt="json")
            self.assertTrue(json_path.exists())
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(data["session"], 32)
            self.assertEqual(len(data["findings"]), 3)
            sarif_path = write_bundle_report(bundle, tmp, fmt="sarif")
            self.assertTrue(sarif_path.exists())
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            # The "recommendation" finding is not reported in SARIF.
            self.assertEqual(len(sarif["runs"][0]["results"]), 2)

    def test_write_bundle_report_never_overwrites(self):
        bundle = bundle_payload(_session())
        with tempfile.TemporaryDirectory() as tmp:
            first = write_bundle_report(bundle, tmp, fmt="json")
            first.write_text("existing file cannot be overwritten", encoding="utf-8")
            second = write_bundle_report(bundle, tmp, fmt="json")
            self.assertNotEqual(first, second)
            self.assertEqual(first.read_text(encoding="utf-8"),
                             "existing file cannot be overwritten")
            self.assertEqual(json.loads(second.read_text(encoding="utf-8"))["session"], 32)

    def test_report_from_bundle_is_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_assessment_bundle(_session(), tmp)
            before = path.read_bytes()
            report = report_from_bundle(load_bundle(path))
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(len(report["findings"]), 3)

    def test_main_import_report_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_assessment_bundle(_session(), tmp)
            out_dir = Path(tmp) / "out"
            code = main(["--import-file", str(path), "--report", "--format", "json",
                         "--output", str(out_dir)])
            self.assertEqual(code, 0)
            self.assertEqual(len(list(out_dir.glob("penx_SL32_assessment.json"))), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
