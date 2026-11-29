"""PX-003: HTTPx golden corpus (test-only).

Synthetic HTTPx raw outputs (JSONL endpoint results) are replayed through the
native HTTPx adapter (`tools.run_httpx`) and the full report/SARIF boundary.
External execution is mocked; no real HTTPx binary, network I/O, or subprocess
is invoked.

HTTPx is reconnaissance only: it yields an endpoint inventory (status, server,
title, technologies), never findings. Its output is an inventory-level
observation, never auto-escalated, and never treated as confirmed
vulnerabilities without independent review. Untrusted JSONL fields are scoped to
the authorized origin and credential-bearing URLs are discarded, so they never
reach the report.
"""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from penx_app.application.headless_scan import scan_report
from penx_app.application.scan_profiles import build_custom_plan
from penx_app.application.scanner_execution import run_selected_structured
from penx_app.domain.scan_models import ScanRequest
from penx_app.reporting.machine_reports import sarif_from_report
from penx_app.scanners import tools
from penx_app.scanners.registry import SCANNERS

CORPUS = ROOT / "tests" / "fixtures" / "scanner_corpus" / "httpx_v1.json"


class HttpxCorpusTests(unittest.TestCase):
    def setUp(self):
        self.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Unexpected I/O is a failure, even when an adapter catches the exception.
        self.guards = [
            self.stack.enter_context(
                patch(name, side_effect=AssertionError("Offline httpx corpus I/O"))
            )
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "subprocess.Popen", "requests.Session.request")
        ]

    def tearDown(self):
        for guard in self.guards:
            guard.assert_not_called()

    def replay(self, case):
        raw = case["raw"]
        executable = case["executable"]
        # Route the adapter through the executable branch and supply the
        # synthetic raw output without invoking a real process.
        with patch.object(tools, "_run_external", return_value=raw), \
             patch.object(tools, "find_native", return_value=executable):
            return tools.run_httpx(case["target"])

    def test_fixture_provenance_and_unique_ids(self):
        self.assertEqual(self.corpus["schema"], "penx-httpx-corpus-v1")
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
                scanner = "httpx"
                expected = case["expected"]
                output = self.replay(case)
                self.assertEqual(output.status, expected["status"])
                self.assertEqual(output.evidence, expected["evidence"])
                self.assertEqual(output.reason, expected["reason"])
                self.assertEqual(str(output), expected["summary"])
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

    def test_httpx_produces_no_findings(self):
        # HTTPx is reconnaissance only. It must never emit findings or
        # auto-escalate an inventoried endpoint into a vulnerability, even when
        # the raw JSONL carries in-scope endpoints or credential-bearing URLs.
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        key = keys["httpx"]
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                output = self.replay(case)
                result = run_selected_structured(
                    ScanRequest("example.test", (key,), active_consent=True),
                    menu={key: ("httpx", lambda _target, captured=output: captured)})
                plan = build_custom_plan("example.test", (key,), active_consent=True)
                report = scan_report(plan, result)
                self.assertEqual(report["findings"], [])
                self.assertEqual(report["coverage"]["status"], case["expected"]["coverage"])


if __name__ == '__main__':
    unittest.main()
