"""PX-305: golden corpus for the offline configuration/IaC linter.

Hand-authored synthetic configuration and IaC files
(tests/fixtures/scanner_corpus/config_lint_v1.json) are replayed through the
real lint_local_config path. The corpus covers every supported format,
unknown formats, unknown keys and secret redaction. No network, no execution
and no real credentials: socket, subprocess and requests I/O are guarded.
"""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
import shutil
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from penx_app.scanners.local_config import lint_local_config

FIXTURE = Path(__file__).parent / "fixtures" / "scanner_corpus" / "config_lint_v1.json"


def _load_cases():
    corpus = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert corpus["schema"] == "penx-config-lint-v1"
    assert corpus["provenance"]["kind"] == "hand-authored-synthetic"
    return corpus["cases"]


class ConfigLintCorpusTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.tmp = Path(tempfile.mkdtemp(prefix="penx-config-corpus-"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.io_guards = [
            self.stack.enter_context(
                patch(name, side_effect=AssertionError("offline fixture I/O")))
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "requests.Session.request", "subprocess.Popen")
        ]

    def tearDown(self):
        for guard in self.io_guards:
            guard.assert_not_called()

    def _lint_case(self, case):
        path = self.tmp / case["id"]
        # newline="" keeps the file bytes identical to the text on every
        # platform so report.source_sha256 == sha256(text).
        path.write_text(case["text"], encoding="utf-8", newline="")
        return lint_local_config(path)

    def test_fixture_integrity(self):
        for case in _load_cases():
            with self.subTest(case=case["id"]):
                self.assertEqual(
                    hashlib.sha256(case["text"].encode("utf-8")).hexdigest(),
                    case["sha256"])

    def test_corpus_replay_matches_expected(self):
        for case in _load_cases():
            with self.subTest(case=case["id"]):
                report = self._lint_case(case)
                expected = case["expected"]
                self.assertEqual(report.format, expected["format"])
                self.assertEqual(report.coverage, expected["coverage"])
                self.assertEqual(report.source_sha256, case["sha256"])
                self.assertEqual(
                    [f.to_dict() for f in report.findings], expected["findings"])
                self.assertEqual(list(report.limitations), expected["limitations"])

    def test_unknown_keys_are_ignored(self):
        case = next(c for c in _load_cases()
                    if c["id"] == "yaml-unknown-keys-ignored")
        report = self._lint_case(case)
        self.assertEqual(report.format, "docker_compose")
        self.assertEqual(report.findings, ())
        self.assertEqual(len(report.limitations), 1)

    def test_secret_values_never_appear_in_reports(self):
        for case in _load_cases():
            with self.subTest(case=case["id"]):
                report = self._lint_case(case)
                dump = json.dumps(report.to_dict())
                self.assertNotIn("super-secret", dump)


if __name__ == "__main__":
    unittest.main()
