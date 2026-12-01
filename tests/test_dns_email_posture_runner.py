"""PX-303: read-only DNS/email-domain posture wired into the scanner menu.

Exercises the `run_dns_email_posture` adapter (key `p`) and its integration
points: the registry, the TOOLS_MENU, the full-scan (`x`) preset, the
full_assessment profile, consent gating, preflight availability and the
planner timeout. The posture function itself is already covered by
test_dns_email_posture.py; here it is mocked so this file isolates the
adapter contract and the menu wiring. No live DNS, HTTP, subprocess or
socket traffic occurs.
"""
from __future__ import annotations

import os
import sys
import threading
import unittest
from contextlib import ExitStack
from unittest.mock import patch

from penx_app.scanners import passive_recon
from penx_app.application.project_dispatch import ProjectScopeDenied
from penx_app.scanners.tools import (
    TOOLS_MENU,
    run_dns_email_posture,
)
from penx_app.scanners.registry import CONSENT_KEYS, SCANNERS
from penx_app.application.scanner_selection import resolve_scanner_selection
from penx_app.application.scan_profiles import get_profile
from penx_app.application.scan_planner import (
    build_schedule,
    resolve_node_timeout,
)
from penx_app.application.preflight import scanner_availability
from penx_app.domain.scan_plan import ScanPlan

RECORD_TYPES = ("mx", "spf", "dmarc", "mta_sts", "caa", "dkim", "dnssec")
_LABELS = {"mx": "MX", "spf": "SPF", "dmarc": "DMARC", "mta_sts": "MTA-STS",
           "caa": "CAA", "dkim": "DKIM", "dnssec": "DNSSEC"}


def _record(state, values=(), reason=""):
    return {"state": state, "values": list(values),
            "count": len(values), "reason": reason}


def _report(evidence=True):
    return {
        "schema": "penx-dns-email-posture-v1",
        "host": "example.test",
        "records": {
            "mx": _record("configured-but-unverified", ["mx1.example.test"]),
            "spf": _record("configured-but-unverified", ["v=spf1 ~all"]),
            "dmarc": _record("configured-but-unverified", ["v=DMARC1;p=none"]),
            "mta_sts": _record("missing", [], "no record"),
            "caa": _record("missing", [], "no record"),
            "dkim": _record("unknown", [], "no selector"),
            "dnssec": _record("missing", [], "no record"),
        },
        "summary": {
            "missing": 3, "unknown": 1,
            "configured-but-unverified": 3, "observed-misconfiguration": 0,
            "evidence": evidence,
        },
        "diagnostics": "all lookups bounded",
    }


class DnsEmailPostureRunnerTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.io_guards = [
            self.stack.enter_context(
                patch(name, side_effect=AssertionError("offline I/O")))
            for name in ("socket.socket.connect", "socket.getaddrinfo",
                         "requests.Session.request", "subprocess.Popen")
        ]

    def tearDown(self):
        for guard in self.io_guards:
            guard.assert_not_called()

    def test_complete_report_is_rendered_and_evidence_preserved(self):
        with patch.object(passive_recon, "dns_email_posture",
                          return_value=_report(evidence=True)):
            result = run_dns_email_posture("example.test")
        self.assertEqual(result.status, "COMPLETE")
        self.assertTrue(result.evidence)
        self.assertIsNone(result.reason)
        text = str(result)
        self.assertIn("[DNS EMAIL POSTURE]", text)
        self.assertIn("Host: example.test", text)
        self.assertIn("Summary: missing=3 unknown=1 "
                      "configured-but-unverified=3 observed-misconfiguration=0", text)
        for rtype in RECORD_TYPES:
            self.assertIn(_LABELS[rtype] + ":", text, rtype)
        self.assertIn("MX: configured-but-unverified", text)
        self.assertIn("  values: mx1.example.test", text)
        self.assertIn("DKIM: unknown (no selector)", text)
        self.assertIn("Diagnostics: all lookups bounded", text)
        self.assertIn("DNS-only posture indicator", text)
        self.assertIn("not proof", text)

    def test_no_evidence_report_is_not_evidence(self):
        with patch.object(passive_recon, "dns_email_posture",
                          return_value=_report(evidence=False)):
            result = run_dns_email_posture("example.test")
        self.assertEqual(result.status, "COMPLETE")
        self.assertFalse(result.evidence)

    def test_each_dns_lookup_has_its_own_guard(self):
        order = []

        def guard(_cancel_event):
            order.append("guard")

        def lookup(*args, **kwargs):
            order.append("lookup")
            return []

        with patch("penx_app.scanners.tools.project_rate_before_io", side_effect=guard), \
                patch("dns.resolver.resolve", side_effect=lookup):
            result = run_dns_email_posture("example.test")
        self.assertEqual(order, ["guard", "lookup"] * 6)
        self.assertEqual(result.status, "COMPLETE")

    def test_revoked_authorization_stops_remaining_dns_lookups(self):
        with patch("penx_app.scanners.tools.project_rate_before_io",
                   side_effect=[None, ProjectScopeDenied("revoked")]), \
                patch("dns.resolver.resolve", return_value=[]) as resolver:
            with self.assertRaises(ProjectScopeDenied):
                run_dns_email_posture("example.test")
        self.assertEqual(resolver.call_count, 1)

    def test_cancellation_between_dns_lookups_stops_collection(self):
        token = threading.Event()

        def lookup(*args, **kwargs):
            token.set()
            return []

        with patch("dns.resolver.resolve", side_effect=lookup) as resolver:
            result = run_dns_email_posture("example.test", cancel_event=token)
        self.assertEqual(resolver.call_count, 1)
        self.assertEqual(result.status, "PARTIAL")
        self.assertEqual(result.reason, "cancelled")

    def test_resolver_failure_is_not_complete(self):
        import dns.exception
        with patch("dns.resolver.resolve", side_effect=dns.exception.Timeout()):
            result = run_dns_email_posture("example.test")
        self.assertEqual(result.status, "FAILED")
        self.assertFalse(result.evidence)
        self.assertEqual(result.reason, "error")

    def test_subnet_target_is_scope_denied(self):
        result = run_dns_email_posture("192.0.2.0/24")
        self.assertEqual(result.status, "FAILED")
        self.assertFalse(result.evidence)
        self.assertEqual(result.reason, "scope_denied")

    def test_invalid_target_is_error(self):
        result = run_dns_email_posture("exa mple.test")
        self.assertEqual(result.status, "FAILED")
        self.assertFalse(result.evidence)
        self.assertEqual(result.reason, "error")

    def test_posture_value_error_is_error(self):
        with patch.object(passive_recon, "dns_email_posture",
                          side_effect=ValueError("bad selector")):
            result = run_dns_email_posture("example.test")
        self.assertEqual(result.status, "FAILED")
        self.assertFalse(result.evidence)
        self.assertEqual(result.reason, "error")
        self.assertIn("bad selector", str(result))

    def test_missing_dnspython_is_failed(self):
        with patch.dict(sys.modules, {"dns.resolver": None}):
            result = run_dns_email_posture("example.test")
        self.assertEqual(result.status, "FAILED")
        self.assertFalse(result.evidence)
        self.assertEqual(result.reason, "missing_dependency")
        self.assertIn("dnspython", str(result))

    def test_cancel_before_start_is_partial(self):
        token = threading.Event()
        token.set()
        with patch.object(passive_recon, "dns_email_posture",
                          side_effect=AssertionError("must not run")):
            result = run_dns_email_posture("example.test", cancel_event=token)
        self.assertEqual(result.status, "PARTIAL")
        self.assertFalse(result.evidence)
        self.assertEqual(result.reason, "cancelled")


class DnsEmailPostureWiringTests(unittest.TestCase):
    def test_registry_contains_p(self):
        self.assertIn("p", SCANNERS)
        self.assertEqual(SCANNERS["p"].id, "dns_email_posture")

    def test_tools_menu_maps_p_to_runner(self):
        self.assertIn("p", TOOLS_MENU)
        self.assertIs(TOOLS_MENU["p"][1], run_dns_email_posture)

    def test_x_preset_includes_p_excludes_e(self):
        selected = resolve_scanner_selection("x", tuple(TOOLS_MENU))
        self.assertIn("p", selected)
        self.assertNotIn("e", selected)

    def test_p_not_consent_gated(self):
        self.assertNotIn("p", CONSENT_KEYS)

    def test_full_assessment_profile_includes_p(self):
        profile = get_profile("full_assessment")
        self.assertEqual(profile.scanner_keys, tuple(SCANNERS))
        self.assertIn("p", profile.scanner_keys)

    def test_preflight_availability_present_and_missing(self):
        with patch("importlib.util.find_spec", return_value=object()):
            item = scanner_availability("p")
        self.assertEqual(item.scanner_id, "dns_email_posture")
        self.assertTrue(item.available)
        self.assertEqual(item.missing, ())
        with patch("importlib.util.find_spec", return_value=None):
            item = scanner_availability("p")
        self.assertEqual(item.scanner_id, "dns_email_posture")
        self.assertFalse(item.available)
        self.assertIn("dnspython", item.missing)

    def test_planner_schedules_p_with_builtin_timeout(self):
        plan = ScanPlan(
            profile_id="standard", profile_version=1, target="example.com",
            scanner_keys=("p",), passive_only=False, active_consent=False,
            per_scanner_timeouts={}, max_parallelism=1,
            global_budget_seconds=None, dispatch_interval_seconds=None)
        self.assertEqual(build_schedule(plan), ("p",))
        old = os.environ.pop("PENX_DNS_EMAIL_POSTURE_TIMEOUT", None)
        try:
            self.assertEqual(resolve_node_timeout(plan, "p"), 60)
        finally:
            if old is not None:
                os.environ["PENX_DNS_EMAIL_POSTURE_TIMEOUT"] = old


if __name__ == "__main__":
    unittest.main()
