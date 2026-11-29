"""PX-003: golden corpus for the Katana adapter.

Hand-authored synthetic Katana JSONL crawl output
(tests/fixtures/scanner_corpus/katana_v1.json) is replayed through the real
run_katana adapter and the full report/SARIF boundary. The native binary is
never executed; only tools.find_native and tools.run_tool are mocked. No live
network I/O, subprocess, or real crawler is invoked.

Katana is a same-host web crawler that yields an inventory of discovered
endpoints. It never emits findings, never auto-escalates a URL into a
vulnerability, and never expands the in-scope asset set on its own.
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

CORPUS = ROOT / "tests" / "fixtures" / "scanner_corpus" / "katana_v1.json"

# Default binary name the adapter resolves when find_native is mocked to a
# successful native; it is part of the canonical pin for every case.
_DEFAULT_NATIVE = "katana.exe"


class KatanaCorpusTests(unittest.TestCase):
    def setUp(self):
        self.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Unexpected I/O is a failure, even when an adapter catches the exception.
        self.guards = [
            self.stack.enter_context(
                patch(name, side_effect=AssertionError("Offline katana corpus I/O"))
            )
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "subprocess.Popen", "requests.Session.request")
        ]

    def tearDown(self):
        for guard in self.guards:
            guard.assert_not_called()

    def replay(self, case):
        target = case["target"]
        native = case.get("find_native_return", _DEFAULT_NATIVE)
        with patch("penx_app.scanners.tools.find_native", return_value=native), \
             patch("penx_app.scanners.tools.run_tool", return_value=case["output"]):
            return tools.run_katana(target)

    def test_fixture_provenance_and_unique_ids(self):
        self.assertEqual(self.corpus["schema"], "penx-katana-corpus-v1")
        self.assertEqual(self.corpus["provenance"]["kind"], "hand-authored-synthetic")
        ids = [case["id"] for case in self.corpus["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 12)
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                self.assertIsInstance(case["target"], str)
                self.assertIn("sha256", case)
                # The digest locks the canonical replay input against silent
                # tampering, including the native-resolution outcome.
                canonical = json.dumps(
                    {"target": case["target"], "output": case["output"],
                     "find_native_return": case.get("find_native_return",
                                                    _DEFAULT_NATIVE)},
                    sort_keys=True, separators=(",", ":"),
                )
                self.assertEqual(hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                                 case["sha256"])

    def test_parser_outcome_and_json_sarif_parity(self):
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        scanner = "katana"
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

    def test_katana_produces_no_findings(self):
        # Katana is a passive same-host inventory crawler. It must never emit
        # findings or auto-escalate a discovered URL into a vulnerability,
        # even when the inventory is rich.
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        key = keys["katana"]
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                output = self.replay(case)
                result = run_selected_structured(
                    ScanRequest("example.test", (key,), active_consent=True),
                    menu={key: ("katana", lambda _target, captured=output: captured)})
                plan = build_custom_plan("example.test", (key,), active_consent=True)
                report = scan_report(plan, result)
                self.assertEqual(report["findings"], [])
                self.assertEqual(report["coverage"]["status"], case["expected"]["coverage"])


if __name__ == '__main__':
    unittest.main()
