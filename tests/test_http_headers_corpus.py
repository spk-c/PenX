"""PX-003: golden corpus for the native HTTP-header adapter.

Hand-authored synthetic HTTP responses (tests/fixtures/scanner_corpus/
http_headers_v1.json) are replayed through the real run_curl_headers adapter,
then exported through the JSON report and SARIF boundary. No live request
traffic: socket, subprocess and requests I/O are guarded.
"""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

import requests

from penx_app.application.headless_scan import scan_report
from penx_app.application.scan_profiles import build_custom_plan
from penx_app.application.scanner_execution import run_selected_structured
from penx_app.domain.scan_models import ScanRequest
from penx_app.reporting.machine_reports import sarif_from_report
from penx_app.scanners import tools

FIXTURE = Path(__file__).parent / "fixtures" / "scanner_corpus" / "http_headers_v1.json"
HTTP_KEY = "4"


def _response(entry):
    r = Mock(status_code=entry["status_code"], url=entry["response_url"],
             headers=entry["headers"])
    r.close = Mock()
    return r


def _error(entry):
    etype = entry["error"]["type"]
    msg = entry["error"]["message"]
    if etype == "ssl":
        return requests.exceptions.SSLError(msg)
    if etype == "connection":
        return requests.ConnectionError(msg)
    return requests.RequestException(msg)


def _entry(entry):
    return _error(entry) if "error" in entry else _response(entry)


class HttpHeadersCorpusTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.io_guards = [
            self.stack.enter_context(
                patch(name, side_effect=AssertionError("offline fixture I/O")))
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "requests.Session.request", "subprocess.Popen")
        ]

    def tearDown(self):
        for guard in self.io_guards:
            guard.assert_not_called()

    @staticmethod
    def _load_cases():
        corpus = json.loads(FIXTURE.read_text(encoding="utf-8"))
        assert corpus["schema"] == "penx-http-headers-corpus-v1"
        assert corpus["provenance"]["kind"] == "hand-authored-synthetic"
        return corpus["cases"]

    def _run(self, case):
        head = {u: _entry(e) for u, e in case["head"].items()}
        get = {u: _entry(e) for u, e in case.get("get", {}).items()}

        def head_side(url, *a, **k):
            v = head.get(url)
            if isinstance(v, Exception):
                raise v
            return v

        def get_side(url, *a, **k):
            v = get.get(url)
            if v is None:
                raise AssertionError("get called unexpectedly for " + url)
            return v

        with patch.object(tools.requests, "head", side_effect=head_side), \
             patch.object(tools.requests, "get", side_effect=get_side):
            return tools.run_curl_headers(case["target"])

    def test_fixture_integrity(self):
        for case in self._load_cases():
            with self.subTest(case=case["id"]):
                canonical = json.dumps(
                    {"get": case.get("get", {}), "head": case["head"],
                     "target": case["target"]},
                    sort_keys=True, separators=(",", ":"))
                self.assertEqual(
                    hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                    case["sha256"])

    def test_parser_outcome_and_summary(self):
        for case in self._load_cases():
            with self.subTest(case=case["id"]):
                outcome = self._run(case)
                expected = case["expected"]
                self.assertEqual(outcome.status, expected["status"], str(outcome))
                self.assertIs(outcome.evidence, expected["evidence"])
                self.assertEqual(outcome.reason, expected["reason"])
                self.assertEqual(outcome.diagnostics, "")
                self.assertEqual(str(outcome), expected["summary"])
                for secret in case.get("must_not_publish", []):
                    self.assertNotIn(secret, str(outcome))

    def test_export_preserves_status_coverage_and_findings(self):
        for case in self._load_cases():
            with self.subTest(case=case["id"]):
                outcome = self._run(case)
                result = run_selected_structured(
                    ScanRequest("example.test", (HTTP_KEY,), active_consent=True),
                    menu={HTTP_KEY: ("http_headers",
                                     lambda _target, captured=outcome: captured)})
                plan = build_custom_plan("example.test", (HTTP_KEY,), active_consent=True)
                report = scan_report(plan, result)
                expected = case["expected"]
                adapter = report["adapters"][0]
                self.assertEqual(adapter["status"], expected["status"])
                self.assertEqual(adapter["evidence"], expected["evidence"])
                self.assertEqual(report["coverage"]["status"], expected["coverage"])
                self.assertEqual([row["rule"] for row in report["findings"]],
                                 expected["rules"])
                run = sarif_from_report(report)["runs"][0]
                self.assertEqual(run["properties"]["coverage"], report["coverage"])
                self.assertEqual(run["invocations"][0]["executionSuccessful"],
                                 expected["coverage"] == "COMPLETE")
                self.assertEqual([row["ruleId"] for row in run["results"]],
                                 expected["rules"])
                adapter_row = result.results[0]
                self.assertEqual(bool(adapter_row.evidence_records),
                                 expected["evidence"])
                for record in adapter_row.evidence_records:
                    self.assertTrue(record.matches(adapter_row))
                    self.assertEqual(adapter_row.text[record.raw_start:record.raw_end],
                                     record.quote)
                for finding, sarif in zip(report["findings"],
                                          run["results"], strict=True):
                    self.assertIn(finding["raw_evidence"], adapter_row.text)
                    self.assertEqual(sarif["properties"]["evidenceRef"],
                                     finding["evidence_ref"])
                    self.assertEqual(sarif["properties"]["scannerStatus"],
                                     expected["status"])
                for secret in case.get("must_not_publish", []):
                    public = json.dumps([report, run,
                                         [r.quote for r in adapter_row.evidence_records]])
                    self.assertNotIn(secret, public)


if __name__ == "__main__":
    unittest.main()
