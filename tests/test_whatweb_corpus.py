"""PX-003: golden corpus for the WhatWeb adapter.

Hand-authored synthetic WhatWeb outcomes
(tests/fixtures/scanner_corpus/whatweb_v1.json) are replayed through the real
run_whatweb adapter and the full report/SARIF boundary. The native WhatWeb
binary is never executed; only tools.find_runtime, tools.run_tool and
tools.requests.get are mocked. No live network I/O, subprocess, or real
WhatWeb run is invoked.

WhatWeb is a passive technology fingerprinter. It never emits findings, never
auto-escalates a URL into a vulnerability, and never expands the in-scope
asset set on its own.
"""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
import os
import sys
from pathlib import Path
import unittest
from unittest.mock import patch, Mock

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from penx_app.application.headless_scan import scan_report
from penx_app.application.scan_profiles import build_custom_plan
from penx_app.application.scanner_execution import run_selected_structured
from penx_app.domain.scan_models import ScanRequest
from penx_app.reporting.machine_reports import sarif_from_report
from penx_app.scanners import tools
from penx_app.scanners.registry import SCANNERS

CORPUS = ROOT / "tests" / "fixtures" / "scanner_corpus" / "whatweb_v1.json"

# The fixture stores the POSIX fallback prefix; on Windows the adapter emits the
# Windows variant, so normalize the expectation before comparing.
_POSIX_PREFIX = "[Python fingerprint fallback \u2014 limited; NOT an actual WhatWeb scan]"
_WINDOWS_PREFIX = "[Windows Python fingerprint fallback \u2014 limited; NOT an actual WhatWeb scan]"


class WhatWebCorpusTests(unittest.TestCase):
    def setUp(self):
        self.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Unexpected I/O is a failure, even when an adapter catches the exception.
        self.guards = [
            self.stack.enter_context(
                patch(name, side_effect=AssertionError("Offline whatweb corpus I/O"))
            )
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "subprocess.Popen", "requests.Session.request")
        ]

    def tearDown(self):
        for guard in self.guards:
            guard.assert_not_called()

    def replay(self, case):
        target = case["target"]
        whatweb_path = str(CORPUS) if case.get("whatweb_installed") else ""
        ruby = case.get("find_native_return")
        output = case.get("output")
        urls = case.get("urls") or []
        response = case.get("response")
        if response is None:
            # The native path returns before the fallback, so the network fallback
            # must never run; any call is a failure.
            get = patch("penx_app.scanners.tools.requests.get",
                        side_effect=AssertionError("Unexpected WhatWeb network fallback"))
        elif "error" in response:
            get = patch("penx_app.scanners.tools.requests.get",
                        side_effect=getattr(requests, response["error"])("simulated offline error"))
        else:
            resp = Mock()
            resp.status_code = response["status_code"]
            resp.url = response["url"]
            resp.encoding = response.get("encoding")
            resp.headers = response.get("headers", {})
            resp.raw.read.return_value = response["body"].encode("utf-8")
            get = patch("penx_app.scanners.tools.requests.get", return_value=resp)
        with patch("penx_app.scanners.tools.WHATWEB_PATH", whatweb_path), \
             patch("penx_app.scanners.tools.find_runtime", return_value=ruby), \
             patch("penx_app.scanners.tools.run_tool", return_value=output), \
             patch("penx_app.scanners.tools._executable", return_value=None), \
             patch("penx_app.scanners.tools._urls", return_value=urls), \
             get:
            return tools.run_whatweb(target)

    def _expected_summary(self, case):
        summary = case["expected"]["summary"]
        if os.name == "nt" and _POSIX_PREFIX in summary:
            summary = summary.replace(_POSIX_PREFIX, _WINDOWS_PREFIX)
        return summary

    def test_fixture_provenance_and_unique_ids(self):
        self.assertEqual(self.corpus["schema"], "penx-whatweb-corpus-v1")
        self.assertEqual(self.corpus["provenance"]["kind"], "hand-authored-synthetic")
        ids = [case["id"] for case in self.corpus["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 8)
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                self.assertIsInstance(case["target"], str)
                self.assertIn("sha256", case)
                # The digest locks the canonical replay input against silent
                # tampering, including the native-resolution and fallback inputs.
                canonical = json.dumps(
                    {"target": case["target"], "output": case.get("output"),
                     "find_native_return": case.get("find_native_return"),
                     "whatweb_installed": case.get("whatweb_installed"),
                     "urls": case.get("urls"),
                     "response": case.get("response")},
                    sort_keys=True, separators=(",", ":"),
                )
                self.assertEqual(hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                                 case["sha256"])

    def test_parser_outcome_and_json_sarif_parity(self):
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        scanner = "whatweb"
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                expected = case["expected"]
                output = self.replay(case)
                self.assertEqual(output.status, expected["status"], str(output))
                self.assertEqual(output.evidence, expected["evidence"], str(output))
                self.assertEqual(output.reason, expected["reason"], str(output))
                self.assertEqual(str(output), self._expected_summary(case), str(output))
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

    def test_whatweb_produces_no_findings(self):
        # WhatWeb is a passive technology fingerprinter. It must never emit
        # findings or auto-escalate a discovered URL into a vulnerability,
        # even when the fingerprint is rich.
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        key = keys["whatweb"]
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                output = self.replay(case)
                result = run_selected_structured(
                    ScanRequest("example.test", (key,), active_consent=True),
                    menu={key: ("whatweb", lambda _target, captured=output: captured)})
                plan = build_custom_plan("example.test", (key,), active_consent=True)
                report = scan_report(plan, result)
                self.assertEqual(report["findings"], [])
                self.assertEqual(report["coverage"]["status"], case["expected"]["coverage"])


if __name__ == '__main__':
    unittest.main()
