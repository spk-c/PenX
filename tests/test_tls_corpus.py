"""PX-003: golden corpus for the TLS adapter.

Hand-authored synthetic TLS handshake outcomes (tests/fixtures/scanner_corpus/
tls_v1.json) are replayed through the real run_tls_check adapter and the full
report/SARIF boundary. The socket and ssl layers are mocked; no live network I/O,
no real handshake, and no subprocess is invoked. The clock is pinned so the
"Days remaining" line is deterministic across runs and platforms.

The TLS adapter is reconnaissance-only: it verifies the handshake, reports
certificate identity and expiry, and may emit at most one deterministic
observation (certificate expiring within 30 days). It never auto-escalates a
verified handshake or a failure into any other vulnerability.
"""
from __future__ import annotations

from contextlib import ExitStack
import datetime
import hashlib
import json
import ssl
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from penx_app.application.headless_scan import scan_report
from penx_app.application.scan_profiles import build_custom_plan
from penx_app.application.scanner_execution import run_selected_structured
from penx_app.domain.scan_models import ScanRequest
from penx_app.reporting.machine_reports import sarif_from_report
from penx_app.scanners import tools
from penx_app.scanners.registry import SCANNERS

CORPUS = ROOT / "tests" / "fixtures" / "scanner_corpus" / "tls_v1.json"

# Pinned clock so "Days remaining: N" is stable across runs and platforms.
PINNED_EPOCH = 1795953600  # 2026-11-29T12:00:00Z


class _PinnedDatetime(datetime.datetime):
    @classmethod
    def now(cls, tz=None):
        return super().fromtimestamp(PINNED_EPOCH, tz)


# Fields the canonical digest is locked over (must match the generator).
_CANONICAL_KEYS = [
    "target", "cert", "protocol", "cipher", "connect_error", "wrap_socket_error",
]

_ERROR_TYPES = {
    "OSError": OSError,
    "TimeoutError": TimeoutError,
    "SSLError": ssl.SSLError,
    "SSLCertVerificationError": ssl.SSLCertVerificationError,
}


def _make_error(spec):
    exc_type = _ERROR_TYPES[spec["type"]]
    # ssl.SSLError subclasses are (reason, message); the message is what the
    # adapter's _tls_failure_reason reads via str(exc).
    if exc_type in (ssl.SSLError, ssl.SSLCertVerificationError):
        return exc_type(1, spec["message"])
    return exc_type(spec["message"])


class TlsCorpusTests(unittest.TestCase):
    def setUp(self):
        self.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Unexpected I/O is a failure, even when an adapter catches the exception.
        self.guards = [
            self.stack.enter_context(
                patch(name, side_effect=AssertionError("Offline TLS corpus I/O"))
            )
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "subprocess.Popen", "requests.Session.request")
        ]

    def tearDown(self):
        for guard in self.guards:
            guard.assert_not_called()

    def replay(self, case):
        target = case["target"]
        with patch("datetime.datetime", _PinnedDatetime), \
             patch("socket.create_connection") as connect, \
             patch("ssl.create_default_context") as factory:
            if case.get("connect_error") is not None:
                connect.side_effect = _make_error(case["connect_error"])
                return tools.run_tls_check(target)
            if case.get("wrap_socket_error") is not None:
                factory.return_value.wrap_socket.side_effect = _make_error(
                    case["wrap_socket_error"])
                return tools.run_tls_check(target)
            tls = factory.return_value.wrap_socket.return_value.__enter__.return_value
            tls.getpeercert.return_value = case.get("cert")
            tls.version.return_value = case.get("protocol")
            tls.cipher.return_value = case.get("cipher")
            return tools.run_tls_check(target)

    def test_fixture_provenance_and_unique_ids(self):
        self.assertEqual(self.corpus["schema"], "penx-tls-corpus-v1")
        self.assertEqual(self.corpus["provenance"]["kind"], "hand-authored-synthetic")
        ids = [case["id"] for case in self.corpus["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 12)
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                self.assertIsInstance(case["target"], str)
                self.assertIn("sha256", case)
                # The digest locks the canonical input against silent tampering.
                canonical = json.dumps(
                    {key: case.get(key) for key in _CANONICAL_KEYS},
                    sort_keys=True, separators=(",", ":"),
                )
                self.assertEqual(hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                                 case["sha256"])

    def test_parser_outcome_and_json_sarif_parity(self):
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        scanner = "tls"
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                expected = case["expected"]
                output = self.replay(case)
                self.assertEqual(output.status, expected["status"], str(output))
                self.assertEqual(output.evidence, expected["evidence"], str(output))
                self.assertEqual(output.reason, expected["reason"], str(output))
                self.assertEqual(str(output), expected["summary"], str(output))
                key = keys[scanner]
                result = run_selected_structured(
                    ScanRequest("example.test", (key,), active_consent=True),
                    menu={key: (scanner, lambda _target, captured=output: captured)})
                plan = build_custom_plan("example.test", (key,), active_consent=True)
                report = scan_report(plan, result)
                self.assertEqual(report["schema"], "penx-scan-v1")
                self.assertEqual(report["adapters"][0]["status"], expected["status"])
                self.assertEqual(report["adapters"][0]["evidence"], expected["evidence"])
                self.assertEqual(report["coverage"]["status"], expected["coverage"])
                self.assertEqual([row["rule"] for row in report["findings"]], expected["rules"])
                run = sarif_from_report(report)["runs"][0]
                self.assertEqual(run["properties"]["coverage"], report["coverage"])
                self.assertEqual(run["invocations"][0]["executionSuccessful"],
                                 expected["coverage"] == "COMPLETE")
                self.assertEqual([row["ruleId"] for row in run["results"]], expected["rules"])
                adapter = result.results[0]
                self.assertEqual(bool(adapter.evidence_records), expected["evidence"])
                for record in adapter.evidence_records:
                    self.assertTrue(record.matches(adapter))
                    self.assertEqual(adapter.text[record.raw_start:record.raw_end], record.quote)

    def test_tls_findings_are_only_certificate_expiry_observations(self):
        # The TLS adapter is reconnaissance-only: it may emit at most the
        # deterministic certificate-expiry observation and never auto-escalates a
        # verified handshake (or a failure) into any other vulnerability.
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        key = keys["tls"]
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                output = self.replay(case)
                result = run_selected_structured(
                    ScanRequest("example.test", (key,), active_consent=True),
                    menu={key: ("tls", lambda _target, captured=output: captured)})
                plan = build_custom_plan("example.test", (key,), active_consent=True)
                report = scan_report(plan, result)
                self.assertEqual([row["rule"] for row in report["findings"]],
                                 case["expected"]["rules"])
                for finding in report["findings"]:
                    self.assertEqual(finding["rule"], "PENX-tls-certificate-expiring")
                    self.assertEqual(finding["severity"], "low")
                    self.assertEqual(finding["status"], "scanner-quote-matched")
                    self.assertIn("Days remaining:", finding["evidence"])


if __name__ == '__main__':
    unittest.main()
