"""PX-003: ffuf golden corpus (test-only).

Synthetic ffuf JSONL endpoint-inventory outputs are replayed through the native
ffuf adapter (`tools.run_ffuf`) and the full report/SARIF boundary. External
execution is mocked; no real ffuf binary, network I/O, or subprocess is
invoked.

ffuf is reconnaissance-only. It yields endpoint inventory (HTTP status plus URL
for in-scope matches) and never produces findings.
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

CORPUS = ROOT / "tests" / "fixtures" / "scanner_corpus" / "ffuf_v1.json"


class FfufCorpusTests(unittest.TestCase):
    def setUp(self):
        self.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Unexpected I/O is a failure, even when an adapter catches the exception.
        self.guards = [
            self.stack.enter_context(
                patch(name, side_effect=AssertionError("Offline ffuf corpus I/O"))
            )
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "subprocess.Popen", "requests.Session.request")
        ]

    def tearDown(self):
        for guard in self.guards:
            guard.assert_not_called()

    def replay(self, case):
        raw = case["stdout"]
        executable = case["executable"]

        def fake_run_external(command, *, timeout, cancel_event=None, **kwargs):
            # Route the adapter through the executable branch and return the
            # synthetic JSONL output without invoking a process.
            return raw

        with patch.object(tools, "_run_external", side_effect=fake_run_external), \
             patch.object(tools, "find_native", return_value=executable):
            return tools.run_ffuf(case["target"])

    def test_fixture_provenance_and_unique_ids(self):
        self.assertEqual(self.corpus["schema"], "penx-ffuf-corpus-v1")
        self.assertEqual(self.corpus["provenance"]["kind"], "hand-authored-synthetic")
        ids = [case["id"] for case in self.corpus["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 12)
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                self.assertIsInstance(case["stdout"], str)
                self.assertIn("sha256", case)
                # The digest locks the canonical input against silent tampering.
                canonical = json.dumps(
                    {"executable": case["executable"], "stdout": case["stdout"],
                     "target": case["target"]},
                    sort_keys=True, separators=(",", ":"),
                )
                self.assertEqual(hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                                 case["sha256"])

    def test_parser_outcome_and_json_sarif_parity(self):
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                scanner = "ffuf"
                expected = case["expected"]
                output = self.replay(case)
                self.assertEqual(output.status, expected["status"])
                self.assertEqual(output.evidence, expected["evidence"])
                self.assertEqual(output.reason, expected["reason"])
                self.assertEqual(str(output), expected["summary"])
                key = keys[scanner]
                result = run_selected_structured(
                    ScanRequest(case["target"], (key,), active_consent=True),
                    menu={key: (scanner, lambda _target, captured=output: captured)})
                plan = build_custom_plan(case["target"], (key,), active_consent=True)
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

    def test_ffuf_results_are_inventory_only(self):
        # ffuf is reconnaissance-only: it yields endpoint inventory, never
        # findings. Every case must produce an empty findings list.
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        key = keys["ffuf"]
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                output = self.replay(case)
                result = run_selected_structured(
                    ScanRequest(case["target"], (key,), active_consent=True),
                    menu={key: ("ffuf", lambda _target, captured=output: captured)})
                plan = build_custom_plan(case["target"], (key,), active_consent=True)
                report = scan_report(plan, result)
                self.assertEqual(report["findings"], [])


if __name__ == '__main__':
    unittest.main()
