"""PX-003: golden corpus for the Nuclei adapter.

Hand-authored synthetic Nuclei outcomes
(tests/fixtures/scanner_corpus/nuclei_v1.json) are replayed through the real
run_nuclei adapter and the full report/SARIF boundary. The Nuclei binary is
never executed; a temporary pinned template set exercises the real verifier.
Only tools.find_native, tools.nuclei_templates and
tools.run_tool are mocked. No live network I/O, subprocess, or real Nuclei
run is invoked.

Nuclei is an active vulnerability scanner, so unlike the passive WhatWeb
adapter it may emit findings. Those findings are constrained to the authorized
target origin and must never embed credential userinfo.
"""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
from threading import Event

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from penx_app.application.headless_scan import scan_report
from penx_app.application.scan_profiles import build_custom_plan
from penx_app.application.scanner_execution import run_selected_structured
from penx_app.domain.scan_models import ScanRequest
from penx_app.reporting.machine_reports import sarif_from_report
from penx_app.scanners import tools, native_web_scanners
from penx_app.scanners.registry import SCANNERS

CORPUS = ROOT / "tests" / "fixtures" / "scanner_corpus" / "nuclei_v1.json"


class NucleiCorpusTests(unittest.TestCase):
    def setUp(self):
        self.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Unexpected I/O is a failure, even when an adapter catches the exception.
        self.guards = [
            self.stack.enter_context(
                patch(name, side_effect=AssertionError("Offline nuclei corpus I/O"))
            )
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "subprocess.Popen", "requests.Session.request")
        ]

    def tearDown(self):
        for guard in self.guards:
            guard.assert_not_called()

    def replay(self, case):
        target = case["target"]
        find_native = case.get("find_native_return")
        templates = case.get("nuclei_templates_return")
        output = case.get("output")
        with tempfile.TemporaryDirectory() as folder:
            directory = None
            if templates is not None:
                directory = Path(folder)
                (directory / "synthetic.yaml").write_text("id: synthetic\n", encoding="utf-8")
                native_web_scanners.pin_nuclei_templates(directory)
            with patch("penx_app.scanners.tools.find_native", return_value=find_native), \
                 patch("penx_app.scanners.tools.nuclei_templates", return_value=directory), \
                 patch("penx_app.scanners.tools.run_tool", return_value=output):
                return tools.run_nuclei(target)

    def test_unpinned_template_set_never_executes(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            (directory / "synthetic.yaml").write_text("id: synthetic\n", encoding="utf-8")
            with patch.object(tools, "find_native", return_value="/fake/nuclei"), \
                 patch.object(tools, "nuclei_templates", return_value=directory), \
                 patch.object(tools, "run_tool") as execute:
                result = tools.run_nuclei("example.test")
            self.assertEqual(result.status, "FAILED")
            self.assertEqual(result.reason, "missing_dependency")
            self.assertFalse(result.evidence)
            execute.assert_not_called()

    def test_timeout_and_cancelled_before_start(self):
        clean = next(case for case in self.corpus["cases"] if case["id"] == "nuclei-clean")
        result = self.replay(dict(clean, output="[!] Timed out after 240 seconds"))
        self.assertEqual((result.status, result.evidence, result.reason),
                         ("PARTIAL", False, "timeout"))
        cancelled = Event()
        cancelled.set()
        with patch.object(tools, "find_native") as resolve, \
             patch.object(tools, "run_tool") as execute:
            result = tools.run_nuclei("https://example.test", cancel_event=cancelled)
        self.assertEqual(result.status, "PARTIAL")
        self.assertEqual(result.reason, "cancelled")
        self.assertFalse(result.evidence)
        resolve.assert_not_called()
        execute.assert_not_called()

    def test_mixed_jsonl_is_partial_and_keeps_only_valid_match(self):
        clean = next(case for case in self.corpus["cases"] if case["id"] == "nuclei-clean")
        result = self.replay(dict(clean, output=clean["output"] + "\n{invalid json"))
        self.assertEqual((result.status, result.evidence, result.reason),
                         ("PARTIAL", True, "parse_invalid"))
        self.assertEqual(str(result), clean["expected"]["summary"])

    def test_fixture_provenance_and_unique_ids(self):
        self.assertEqual(self.corpus["schema"], "penx-nuclei-corpus-v1")
        self.assertEqual(self.corpus["provenance"]["kind"], "hand-authored-synthetic")
        ids = [case["id"] for case in self.corpus["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 8)
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                self.assertIsInstance(case["target"], str)
                self.assertIn("sha256", case)
                # The digest locks the canonical replay input against silent
                # tampering, including the native-resolution and template inputs.
                canonical = json.dumps(
                    {"target": case["target"], "output": case.get("output"),
                     "find_native_return": case.get("find_native_return"),
                     "nuclei_templates_return": case.get("nuclei_templates_return")},
                    sort_keys=True, separators=(",", ":"),
                )
                self.assertEqual(hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                                 case["sha256"])

    def test_parser_outcome_and_json_sarif_parity(self):
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        scanner = "nuclei"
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

    def test_nuclei_findings_are_origin_scoped(self):
        # Nuclei is an active scanner, so it may emit findings. A finding must
        # only reference the authorized target origin and must never embed
        # credential userinfo: out-of-scope and credential-laden records are
        # discarded by the parser, so they never reach the report.
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        key = keys["nuclei"]
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                output = self.replay(case)
                result = run_selected_structured(
                    ScanRequest("example.test", (key,), active_consent=True),
                    menu={key: ("nuclei", lambda _target, captured=output: captured)})
                plan = build_custom_plan("example.test", (key,), active_consent=True)
                report = scan_report(plan, result)
                for finding in report["findings"]:
                    self.assertTrue(finding["rule"].startswith("PENX-NUCLEI-"), finding)
                    self.assertEqual(finding["scanner"], "nuclei")
                    evidence = finding["evidence"]
                    self.assertNotIn("user:pass@", evidence)
                    # The last pipe-delimited segment is the matched location.
                    location = evidence.split("|")[-1].strip()
                    parsed = urlsplit(location)
                    expected = urlsplit(case["target"])
                    self.assertIsNone(parsed.username)
                    self.assertIsNone(parsed.password)
                    self.assertEqual((parsed.scheme, parsed.hostname, parsed.port or 443),
                                     (expected.scheme, expected.hostname, expected.port or 443))


if __name__ == '__main__':
    unittest.main()
