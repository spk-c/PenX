"""PX-003: Nmap golden corpus and XML validation regressions.

Synthetic Nmap raw outputs (port/service scan text plus structured XML) are
replayed through the native Nmap adapter (`tools.run_nmap`) and the full
report/SARIF boundary. External execution is mocked; no real Nmap binary,
network I/O, or subprocess is invoked.

Nmap open-service observations are inventory only. They surface as info-level
`PENX-open-service` observations, never auto-escalated into vulnerabilities.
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

CORPUS = ROOT / "tests" / "fixtures" / "scanner_corpus" / "nmap_v1.json"


class NmapCorpusTests(unittest.TestCase):
    def setUp(self):
        self.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Unexpected I/O is a failure, even when an adapter catches the exception.
        self.guards = [
            self.stack.enter_context(
                patch(name, side_effect=AssertionError("Offline nmap corpus I/O"))
            )
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "subprocess.Popen", "requests.Session.request")
        ]

    def tearDown(self):
        for guard in self.guards:
            guard.assert_not_called()

    def replay(self, case):
        raw = case["stdout"]
        xml = case["xml"]
        executable = case["executable"]

        def fake_run_external(command, *, timeout, cancel_event=None, **kwargs):
            # Route the adapter through the executable branch, write the synthetic
            # structured XML to -oX, and return the raw output without a process.
            for i, arg in enumerate(command):
                if arg == '-oX' and i + 1 < len(command):
                    Path(command[i + 1]).write_bytes(xml if isinstance(xml, bytes)
                                                     else xml.encode("utf-8"))
                    break
            return raw

        with patch.object(tools, "_run_external", side_effect=fake_run_external), \
             patch.object(tools, "_executable", return_value=executable):
            return tools.run_nmap(case["target"])

    def test_xml_newlines_are_platform_independent(self):
        raw = "PORT STATE SERVICE\n22/tcp open ssh\n"
        xml = '<nmaprun>\n<host/>\n</nmaprun>\n'
        for separator in ("\n", "\r\n", "\r"):
            with self.subTest(separator=repr(separator)):
                result = self.replay({"target": "example.test", "stdout": raw,
                                      "executable": "/usr/bin/nmap",
                                      "xml": xml.replace("\n", separator)})
                self.assertEqual(result.status, "COMPLETE")
                self.assertEqual(str(result), raw + "\n[NMAP STRUCTURED XML]\n" + xml)

    def test_invalid_xml_is_partial_and_not_appended(self):
        raw = "PORT STATE SERVICE\n22/tcp open ssh\n"
        invalid = {
            "oversized": b"<nmaprun>" + b" " * 2_000_000 + b"</nmaprun>",
            "entity": b'<!DOCTYPE nmaprun [<!ENTITY demo "synthetic">]><nmaprun>&demo;</nmaprun>',
            "invalid-utf8": b"<nmaprun>\xff</nmaprun>",
            "truncated": b"<nmaprun><host>",
            "wrong-root": b"<other><nmaprun/></other>",
        }
        for name, xml in invalid.items():
            with self.subTest(name=name):
                result = self.replay({"target": "example.test", "stdout": raw,
                                      "executable": "/usr/bin/nmap", "xml": xml})
                self.assertEqual(result.status, "PARTIAL")
                self.assertEqual(result.reason, "parse_invalid")
                self.assertTrue(result.evidence)
                self.assertEqual(str(result), raw)

    def test_fixture_provenance_and_unique_ids(self):
        self.assertEqual(self.corpus["schema"], "penx-nmap-corpus-v1")
        self.assertEqual(self.corpus["provenance"]["kind"], "hand-authored-synthetic")
        ids = [case["id"] for case in self.corpus["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 12)
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                self.assertIsInstance(case["stdout"], str)
                self.assertIsInstance(case["xml"], str)
                self.assertIn("sha256", case)
                # The digest locks the canonical input against silent tampering.
                canonical = json.dumps(
                    {"executable": case["executable"], "stdout": case["stdout"],
                     "xml": case["xml"], "target": case["target"]},
                    sort_keys=True, separators=(",", ":"),
                )
                self.assertEqual(hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                                 case["sha256"])

    def test_parser_outcome_and_json_sarif_parity(self):
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                scanner = "nmap"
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

    def test_nmap_open_service_findings_are_inventory_only(self):
        # Nmap open ports are inventory, not vulnerabilities. Any finding it
        # produces must stay an info-level PENX-open-service observation and
        # never auto-escalate into a higher severity.
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        key = keys["nmap"]
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                output = self.replay(case)
                result = run_selected_structured(
                    ScanRequest("example.test", (key,), active_consent=True),
                    menu={key: ("nmap", lambda _target, captured=output: captured)})
                plan = build_custom_plan("example.test", (key,), active_consent=True)
                report = scan_report(plan, result)
                for row in report["findings"]:
                    self.assertEqual(row["rule"], "PENX-open-service")
                    self.assertEqual(row["severity"], "info")
                    self.assertEqual(row["scanner"], "nmap")


if __name__ == '__main__':
    unittest.main()
