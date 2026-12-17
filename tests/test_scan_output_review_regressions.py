"""Offline regression tests for bounded presentation and honest findings."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
import unittest

from penx_app.analysis.assessment_quality import apply_review
from penx_app.application.scan_trends import _recommendation_topic
from penx_app.scanners.native_web_scanners import katana_args
from penx_app.scanners.process_runner import _BoundedBytes, _drain_pipe


class ScanOutputReviewRegressions(unittest.TestCase):
    def test_large_live_preview_preserves_capture(self):
        raw = (b"x" * 8000 + b"\n") * 40
        sink = _BoundedBytes()
        out = StringIO()
        with redirect_stdout(out):
            _drain_pipe(BytesIO(raw), sink, stream=True)
        self.assertEqual(bytes(sink.buffer), raw)
        self.assertFalse(sink.truncated)
        self.assertLess(len(out.getvalue()), 16500)
        self.assertIn("live output capped", out.getvalue())

    def test_crawler_omits_raw_exchanges_without_raising_rate(self):
        args = katana_args("katana.exe", "https://example.test")
        self.assertIn("-or", args)
        self.assertIn("-ob", args)
        self.assertEqual(args[args.index("-rl") + 1], "2")
        self.assertEqual(args[args.index("-d") + 1], "1")

    def test_corrected_mixed_ssh_claim_has_neutral_title(self):
        evidence = "22/tcp open ssh OpenSSH 8.0"
        title = "SSH Agent Forwarding RCE via CVE-2023-38408 and CVE-2023-48795"
        item = {"vuln_name": title, "description": "Unverified version claim",
                "severity": "medium", "confidence": "likely",
                "port": "22", "service": "ssh", "evidence": evidence}
        flag = {"vuln_name": title, "verdict": "downgraded",
                "corrected": "Terrapin CVE-2023-48795 applicability unverified. Severity LOW.",
                "issue": "The original RCE headline is unsupported."}
        approved, advice, rejected = apply_review([item], [], evidence, [flag])
        records = approved + advice
        self.assertEqual(len(records), 1)
        self.assertNotIn("RCE", records[0]["vuln_name"])
        self.assertEqual(records[0]["_review_original_name"], title)
        self.assertFalse(rejected)

    def test_recommendation_topics_preserve_distinct_controls(self):
        topic = lambda name: _recommendation_topic({"name": name, "confidence": "recommendation"})
        self.assertEqual(topic("Add CAA records"), topic("Configure CAA records"))
        self.assertEqual(topic("Enable MTA-STS"), topic("Deploy MTA-STS"))
        self.assertIsNone(topic("Enable DNSSEC and CAA"))
        self.assertNotEqual(topic("Enable DNSSEC"), topic("Enable CAA"))


if __name__ == "__main__":
    unittest.main()
