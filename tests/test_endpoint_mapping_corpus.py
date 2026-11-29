"""PX-003: Endpoint mapping golden corpus (test-only).

Synthetic endpoint-mapping outcomes are replayed through the native
endpoint-mapping adapter (`tools.run_endpoint_mapping`) and the full
report/SARIF boundary. The adapter is a composite of a bounded Katana crawl
plus a multi-pass ffuf scan backed by a same-origin endpoint inventory. The
native binaries, wordlist, external process runner, sleeps, and inventory
persistence are mocked; no real Katana/ffuf binary, network I/O, or subprocess
is invoked.

Endpoint mapping is coverage-only: it never emits findings, never replays or
fuzzes query-parameter values, and never stores credential-bearing or
cross-origin data. The inventory only ever retains same-origin paths and
parameter *names*.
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
from penx_app.scanners.endpoint_inventory import EndpointInventory
from penx_app.scanners.registry import SCANNERS

CORPUS = Path(__file__).parent / "fixtures/scanner_corpus/endpoint_mapping_v1.json"

# The inventory is never persisted to disk in these tests; a fixed name keeps
# the expected "stored: <name>" summary line deterministic.
_INVENTORY_NAME = "inv.json"

# Fields the canonical digest is locked over (must match the generator).
_CANONICAL_KEYS = [
    "target", "katana_path", "ffuf_path", "ffuf_wordlist", "katana_output",
    "ffuf_outputs", "preexisting_count", "save_inventory_error", "budget",
    "crawl_page_cap",
]

_SAVE_ERRORS = {"OSError": OSError, "ValueError": ValueError}


class EndpointMappingCorpusTests(unittest.TestCase):
    def setUp(self):
        self.corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # Unexpected I/O is a failure, even when an adapter catches the exception.
        self.guards = [
            self.stack.enter_context(
                patch(name, side_effect=AssertionError("Offline endpoint-mapping corpus I/O"))
            )
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "subprocess.Popen", "requests.Session.request")
        ]

    def tearDown(self):
        for guard in self.guards:
            guard.assert_not_called()

    def replay(self, case):
        target = case["target"]
        katana_path = case.get("katana_path")
        ffuf_path = case.get("ffuf_path")
        wordlist = case.get("ffuf_wordlist") or []
        katana_output = case.get("katana_output")
        ffuf_outputs = case.get("ffuf_outputs") or []
        preexisting_count = case.get("preexisting_count") or 0
        save_error = case.get("save_inventory_error")
        budget = case.get("budget")
        crawl_page_cap = case.get("crawl_page_cap")

        # Katana runs first, then one ffuf pass per discovered parent (root plus
        # up to two discovered directories). The fixed list [katana, *ffuf] is
        # always sufficient: the adapter either raises before the ffuf passes or
        # simply never consumes the unused trailing entries.
        run_external_outputs = ([katana_output] + ffuf_outputs
                                if katana_path is not None and ffuf_path is not None
                                else [])

        def find_native(name):
            if name == "katana":
                return katana_path
            if name == "ffuf":
                return ffuf_path
            return None

        def load_inventory(origin, **kwargs):
            inv = EndpointInventory(origin)
            for i in range(preexisting_count):
                inv.add(f"{origin}/preexisting/{i}", "katana")
            return inv

        if save_error is not None:
            save_inventory = patch(
                "penx_app.scanners.tools.save_inventory",
                side_effect=_SAVE_ERRORS[save_error]("Endpoint inventory exceeds size limit"))
        else:
            save_inventory = patch("penx_app.scanners.tools.save_inventory",
                                   return_value=Path("/tmp/fake/" + _INVENTORY_NAME))

        patches = [
            patch("penx_app.scanners.tools.find_native", side_effect=find_native),
            patch("penx_app.scanners.tools.ffuf_words", return_value=wordlist),
            patch("penx_app.scanners.tools._run_external", side_effect=run_external_outputs),
            patch("penx_app.scanners.tools.time.sleep", return_value=None),
            patch("penx_app.scanners.tools.load_inventory", side_effect=load_inventory),
            save_inventory,
        ]
        if budget is not None:
            patches.append(patch("penx_app.scanners.tools.ENDPOINT_MAPPING_REQUEST_BUDGET", budget))
        if crawl_page_cap is not None:
            patches.append(patch("penx_app.scanners.tools.ENDPOINT_MAPPING_CRAWL_PAGE_CAP", crawl_page_cap))

        with ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            return tools.run_endpoint_mapping(target)

    def test_fixture_provenance_and_unique_ids(self):
        self.assertEqual(self.corpus["schema"], "penx-endpoint-mapping-corpus-v1")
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
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                scanner = "endpoint_mapping"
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
                for finding, sarif in zip(report["findings"], run["results"], strict=True):
                    self.assertIn(finding["raw_evidence"], adapter.text)
                    self.assertEqual(sarif["properties"]["evidenceRef"], finding["evidence_ref"])
                    self.assertEqual(sarif["properties"]["scannerStatus"], expected["status"])

    def test_endpoint_mapping_coverage_only_invariants(self):
        # Endpoint mapping is coverage-only: it never produces findings, and the
        # mapped inventory never contains query-parameter values (no query
        # strings may appear in the output or the report).
        keys = {spec.id: key for key, spec in SCANNERS.items()}
        key = keys["endpoint_mapping"]
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                output = self.replay(case)
                result = run_selected_structured(
                    ScanRequest("example.test", (key,), active_consent=True),
                    menu={key: ("endpoint_mapping", lambda _target, captured=output: captured)})
                plan = build_custom_plan("example.test", (key,), active_consent=True)
                report = scan_report(plan, result)
                self.assertEqual(report["findings"], [])
                self.assertEqual(report["findings_truncated"], False)
                # Parameter values are never replayed, fuzzed, or stored: the
                # plan note states it explicitly whenever ffuf ran, and no query
                # string can leak into the output or adapter report.
                if "[MAPPING PLAN]" in str(output):
                    self.assertIn("No parameter values are replayed or fuzzed.", str(output))
                self.assertNotIn("?", str(output))
                self.assertNotIn("?", json.dumps(report["adapters"]))


if __name__ == '__main__':
    unittest.main()
