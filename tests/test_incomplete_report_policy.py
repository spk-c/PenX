"""Offline regressions for honest incomplete-collection reports."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from penx_app.analysis import llm
from penx_app.application.assessment_service import AssessmentPorts, run_assessment
from penx_app.domain.scan_models import ScanResult, ScannerResult
from penx_app.reporting.report_design import _report, export_html, export_pdf
from penx_app.reporting.machine_reports import report_payload


def fixture():
    raw = "[ HTTP HEADERS OUTPUT ]\n[PENX ADAPTER STATUS: FAILED; EVIDENCE: NO]\n[!] unavailable"
    return {
        "history": (1, "example.test", "2026-12-16", "active"),
        "summary": (1, 1, raw, "", "LOW", "auto", ""),
        "vulns": [], "fixes": [], "corrections": [], "exploits": [],
        "scan_result": ScanResult((ScannerResult("http_headers", "", "FAILED", False,
                                                reason="timeout"),))
    }


class IncompleteReportPolicy(unittest.TestCase):
    def test_incomplete_empty_assessment_saves_unknown_and_observed_model(self):
        save = Mock(return_value={})
        ports = AssessmentPorts(Mock(return_value=1),
            Mock(return_value={"risk_level": "LOW", "vulnerabilities": [],
                               "model_name": "fixture-model"}),
            save, Mock(), Mock(), Mock(return_value={}))
        outcome = run_assessment("example.test", "fixture", {
            "status": "PARTIAL", "failed": ["HTTP HEADERS"], "note": "incomplete"
        }, passive_only=False, model_name="auto", ports=ports)
        self.assertTrue(outcome.completed)
        self.assertEqual(save.call_args.args[1]["risk_level"], "UNKNOWN")
        self.assertEqual(save.call_args.kwargs["model_name"], "fixture-model")

    def test_old_report_projection_and_exports(self):
        data = fixture()
        view = _report(data)
        self.assertEqual(view["risk"], "UNKNOWN")
        self.assertIn("actual model not recorded", view["model"])
        self.assertIn("timeout", view["scanner_reasons"].values())
        self.assertEqual(report_payload(data)["risk"], "UNKNOWN")
        self.assertEqual(data["summary"][4], "LOW")  # old audit stays intact
        with tempfile.TemporaryDirectory() as folder:
            html = Path(export_html(data, folder)).read_text(encoding="utf-8")
            self.assertIn("RISK: UNKNOWN", html)
            self.assertIn("timeout", html)
            self.assertNotIn('id="php2shell"', html)
            self.assertTrue(Path(export_pdf(data, folder)).read_bytes().startswith(b"%PDF-"))

    def test_partial_report_with_unverified_finding_is_still_unknown(self):
        data = fixture()
        data["vulns"] = [(7, 1, "Example observation", "low", "confirmed",
                          "443", "https", "Unverified description")]
        self.assertEqual(_report(data)["risk"], "UNKNOWN")
        self.assertEqual(report_payload(data)["risk"], "UNKNOWN")
        with tempfile.TemporaryDirectory() as folder:
            html = Path(export_html(data, folder)).read_text(encoding="utf-8")
            self.assertIn("Status: Potential", html)
            self.assertIn("Confidence: possible", html)
            self.assertNotIn("Confidence: confirmed", html)

    def test_partial_assessment_with_potential_finding_keeps_finding(self):
        save = Mock(return_value={})
        findings = [{"vuln_name": "Example", "confidence": "possible"}]
        ports = AssessmentPorts(Mock(return_value=1),
            Mock(return_value={"risk_level": "LOW", "vulnerabilities": findings}),
            save, Mock(), Mock(), Mock(return_value={}))
        outcome = run_assessment("example.test", "fixture", {
            "status": "PARTIAL", "failed": ["HTTP HEADERS"], "note": "incomplete"
        }, passive_only=False, model_name="auto", ports=ports)
        self.assertTrue(outcome.completed)
        self.assertEqual(save.call_args.args[1]["risk_level"], "UNKNOWN")
        self.assertEqual(save.call_args.args[1]["vulnerabilities"], findings)

    def test_completed_discovery_without_response_is_not_port_evidence(self):
        data = fixture()
        raw = "[ NMAP OUTPUT ]\nNmap done: 1 IP address (0 hosts up) scanned in 1.0 seconds"
        data["summary"] = (1, 1, raw, "", "LOW", "fixture", "")
        self.assertIn("port assessment is not established", _report(data)["coverage_note"])

    def test_discovery_only_is_not_complete_port_coverage(self):
        from penx_app.reporting.scan_coverage import coverage
        raw = ("[ NMAP OUTPUT ]\n[PENX ADAPTER STATUS: COMPLETE; EVIDENCE: NO]\n"
               "Nmap done: 1 IP address (0 hosts up) scanned in 1.0 seconds")
        self.assertEqual(coverage(raw)["status"], "PARTIAL")
        self.assertIn("NMAP", coverage(raw)["failed"])
        result = ScanResult((ScannerResult("nmap", "NMAP", "COMPLETE", False),))
        self.assertEqual(coverage(result, saved_raw=raw)["status"], "PARTIAL")

    def test_unmeasured_attack_surface_percentages_are_qualified(self):
        from penx_app.analysis.assessment_quality import apply_review, qualify_coverage_estimates
        original = "Roughly 80 percent of the attack surface remains unassessed."
        revised = qualify_coverage_estimates(original)
        self.assertNotIn("80", revised)
        self.assertIn("unquantified", revised)
        self.assertEqual(qualify_coverage_estimates("4 of 5 scanners completed (80%)."),
                         "4 of 5 scanners completed (80%).")
        _, advice, _ = apply_review([], [{"vuln_name": "Review coverage",
                                            "description": original}], "", [])
        self.assertEqual(advice[0]["description"], revised)
        self.assertEqual(advice[0]["_review_original_description"], original)

    def test_reclassification_replaces_description(self):
        from penx_app.analysis.assessment_quality import apply_review
        item = {"vuln_name": "Example policy", "severity": "low",
                "confidence": "possible", "description": "Original unsupported claim"}
        flag = {"vuln_name": "Example policy", "verdict": "reclassified",
                "corrected": "Policy observation only"}
        approved, advice, rejected = apply_review([item], [], "", [flag])
        self.assertFalse(approved)
        self.assertIn("Policy observation only", advice[0]["description"])
        self.assertNotIn("Original unsupported claim", advice[0]["description"])
        self.assertEqual(advice[0]["_review_original_description"], "Original unsupported claim")

    def test_review_footer_is_not_part_of_correction(self):
        reply = ("REVIEW: Example policy | VERDICT: corrected\n"
                 "EVIDENCE: fixture\nISSUE: incorrect wording\n"
                 "CORRECTED: Verify the policy.\n\nADJUSTED_RISK_LEVEL: LOW")
        result = llm.self_review("", "", "", ask=lambda _: reply)
        self.assertEqual(result["flags"][0]["corrected"], "Verify the policy.")
        self.assertEqual(result["adjusted_risk"], "LOW")

    def test_recommendation_projection_avoids_unsupported_proxy_attribution(self):
        from penx_app.analysis.assessment_quality import apply_review
        original = {"vuln_name": "Complete scanner via proxy",
                    "description": "Re-run Nikto through mitmproxy due to TLS fingerprinting."}
        _, advice, _ = apply_review([], [original], "", [])
        self.assertIn("cause is not established", advice[0]["description"])
        self.assertNotIn("mitmproxy", advice[0]["description"])
        self.assertEqual(advice[0]["_review_original_description"], original["description"])
        data = fixture()
        data["vulns"] = [(7, 1, original["vuln_name"], "info", "recommendation",
                          "", "", original["description"] + "\nADJUSTED_RISK_LEVEL: LOW")]
        self.assertIn("cause is not established", _report(data)["recommendations"][0][7])
        self.assertIn("cause is not established", report_payload(data)["findings"][0]["description"])
        self.assertIn("mitmproxy", data["vulns"][0][7])

    def test_nuclei_limitation_and_irrelevant_php_advisory(self):
        from penx_app.reporting.machine_reports import sarif_payload
        from penx_app.reporting.scan_coverage import NUCLEI_COVERAGE_LIMITATION
        data = fixture()
        raw = ("[ HTTP HEADERS OUTPUT ]\n[PENX ADAPTER STATUS: COMPLETE; EVIDENCE: YES]\n"
               "[PENX PHP2SHELL LIVE] UNVERIFIED\n"
               "[ NUCLEI OUTPUT ]\n[PENX ADAPTER STATUS: COMPLETE; EVIDENCE: NO]\nNo matches")
        data["summary"] = (1, 1, raw, "", "LOW", "fixture", "")
        data["scan_result"] = ScanResult((
            ScannerResult("http_headers", "", "COMPLETE", True, "HTTP HEADERS"),
            ScannerResult("nuclei", "", "COMPLETE", False, "NUCLEI")))
        self.assertEqual(_report(data)["nuclei_coverage_note"], NUCLEI_COVERAGE_LIMITATION)
        self.assertIn(NUCLEI_COVERAGE_LIMITATION, report_payload(data)["limitations"])
        self.assertIn(NUCLEI_COVERAGE_LIMITATION, sarif_payload(data)["runs"][0]["properties"]["limitations"])
        with tempfile.TemporaryDirectory() as folder:
            html = Path(export_html(data, folder)).read_text(encoding="utf-8")
            self.assertIn(NUCLEI_COVERAGE_LIMITATION, html)
            self.assertNotIn('id="php2shell"', html)
            self.assertTrue(Path(export_pdf(data, folder)).read_bytes().startswith(b"%PDF-"))

    def test_model_id_observation_uses_transport_not_model_text(self):
        observed = set()
        token = llm._observed_model_ids.set(observed)
        try:
            with patch.object(llm, "live_output", return_value=False):
                result = llm.ask_llm([], complete=Mock(return_value=("fixture-model", "OK")),
                                     emit=lambda _: None)
            self.assertEqual(result, "OK")
            self.assertEqual(observed, {"fixture-model"})
        finally:
            llm._observed_model_ids.reset(token)


if __name__ == "__main__":
    unittest.main()
