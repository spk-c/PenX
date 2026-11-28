"""PX-003: Nikto golden corpus (test-only).

Synthetic Nikto raw outputs are replayed through the native Nikto adapter
(`tools.run_nikto`) and the full report/SARIF boundary. External execution is
mocked; no real Nikto binary, network I/O, or subprocess is invoked.

Nikto findings are inventory-level observations only: they are always
`info`-severity, never auto-escalated, and never treated as confirmed
vulnerabilities without independent applicability review.
"""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from penx_app.application.headless_scan import scan_report
from penx_app.application.scan_profiles import build_custom_plan
from penx_app.application.scanner_execution import run_selected_structured
from penx_app.domain.scan_models import ScanRequest
from penx_app.reporting.machine_reports import sarif_from_report
from penx_app.scanners import tools
from penx_app.scanners.registry import SCANNERS

CORPUS = Path(__file__).parent / "fixtures/scanner_corpus/nikto_v1.json"


class NiktoCorpusTests(unittest.TestCase):
    def setUp(self):
        self.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Unexpected I/O is a failure, even when an adapter catches the exception.
        self.guards = [
            self.stack.enter_context(patch(name, side_effect=AssertionError("Offline Nikto corpus I/O")))
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "subprocess.Popen", "requests.Session.request")
        ]

    def tearDown(self):
        for guard in self.guards:
            guard.assert_not_called()

    def replay(self, case):
        raw = case["raw"]
        executable = case["executable"]
        # Route the adapter through the executable branch (NIKTO_PATH unset) and
        # supply the synthetic raw output without invoking a real process.
        with patch.object(tools, "_run_external", return_value=raw), \
             patch.object(tools, "_executable", return_value=executable), \
             patch.object(tools, "NIKTO_PATH", ""):
            return tools.run_nikto(case["target"])

    def test_fixture_provenance_and_unique_ids(self):
        self.assertEqual(self.corpus["schema"], "penx-nikto-corpus-v1")
        self.assertEqual(self.corpus["provenance"]["kind"], "hand-authored-synthetic")
        ids = [case["id"] for case in self.corpus["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 12)
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                self.assertIsInstance(case["raw"], str)
                self.assertIn("sha256", case)
                # The digest locks the canonical input against silent tampering.
                canonical = json.dumps(
                    {"executable": case["executable"], "raw": case["raw"],
                     "target": case["target"]},
                    sort_keys=True, separators=(",", ":"),
                )
                self.assertEqual(hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                                 case["sha256"])

    def test_parser_outcome_and_json_sarif_parity(self):
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                scanner = "nikto"
                expected = case["expected"]
                output = self.replay(case)
                self.assertEqual(output.status, expected["status"])
                self.assertEqual(output.evidence, expected["evidence"])
                self.assertEqual(str(output), expected["summary"])
                for secret in case.get("must_not_publish", []):
                    self.assertNotIn(secret, str(output) + output.diagnostics)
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
                for finding, sarif in zip(report["findings"], run["results"], strict=True):
                    self.assertIn(finding["raw_evidence"], adapter.text)
                    self.assertEqual(sarif["properties"]["evidenceRef"], finding["evidence_ref"])
                    self.assertEqual(sarif["properties"]["scannerStatus"], expected["status"])
                for secret in case.get("must_not_publish", []):
                    public = json.dumps([report, run, [r.quote for r in adapter.evidence_records]])
                    self.assertNotIn(secret, public)

    def test_nikto_observations_are_info_only(self):
        # A Nikto observation must never be auto-escalated to a real severity
        # or reported as a confirmed vulnerability; it stays an info-level
        # observation that requires independent applicability review.
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        key = keys["nikto"]
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                output = self.replay(case)
                result = run_selected_structured(
                    ScanRequest("example.test", (key,), active_consent=True),
                    menu={key: ("nikto", lambda _target, captured=output: captured)})
                plan = build_custom_plan("example.test", (key,), active_consent=True)
                report = scan_report(plan, result)
                for finding in report["findings"]:
                    self.assertEqual(finding["rule"], "PENX-nikto-observation")
                    self.assertEqual(finding["severity"], "info")
                    self.assertEqual(finding["confidence"], "possible")
                    self.assertEqual(finding["status"], "scanner-quote-matched")


if __name__ == '__main__':
    unittest.main()
