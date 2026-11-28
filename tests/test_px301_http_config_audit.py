"""PX-301: expanded HTTP configuration audit observations, entirely offline.

Covers HSTS, CSP, CORS, cookies (SameSite/Secure/HttpOnly), cache and redirect
configuration. All fixtures are synthetic adapter output; no network access.
"""
from dataclasses import replace
import unittest

from penx_app.application.headless_scan import scan_report, policy_exit
from penx_app.application.scan_profiles import build_custom_plan
from penx_app.domain.scan_models import ScanResult, ScannerResult


def plan(keys=('4',)):
    return replace(build_custom_plan('example.test', keys, active_consent=False,
                                     max_parallelism=2),
                   dependencies=())


def report_for(text, status='COMPLETE', evidence=True):
    result = ScanResult((ScannerResult('http_headers', text, status, evidence),))
    return scan_report(plan(('4',)), result)


def rules(report):
    return [finding['rule'] for finding in report['findings']]


class HstsObservationTests(unittest.TestCase):
    def test_disabled_hsts_produces_observation(self):
        report = report_for('Strict-Transport-Security: max-age=0')
        self.assertIn('PENX-http-hsts-disabled', rules(report))

    def test_weak_hsts_max_age_produces_observation(self):
        report = report_for('Strict-Transport-Security: max-age=3600')
        self.assertIn('PENX-http-hsts-weak', rules(report))

    def test_strong_hsts_max_age_no_observation(self):
        report = report_for('Strict-Transport-Security: max-age=31536000')
        self.assertNotIn('PENX-http-hsts-weak', rules(report))
        self.assertNotIn('PENX-http-hsts-disabled', rules(report))

    def test_hsts_disabled_with_include_subdomains(self):
        report = report_for('Strict-Transport-Security: includeSubDomains; max-age=0')
        self.assertIn('PENX-http-hsts-disabled', rules(report))

    def test_no_hsts_no_observation(self):
        report = report_for('Server: ordinary')
        self.assertEqual(rules(report), [])


class CspObservationTests(unittest.TestCase):
    def test_csp_unsafe_inline(self):
        report = report_for("Content-Security-Policy: default-src 'self'; "
                            "script-src 'self' 'unsafe-inline'")
        self.assertIn('PENX-http-csp-unsafe-inline', rules(report))

    def test_csp_unsafe_eval_in_script_src_elem(self):
        report = report_for("Content-Security-Policy: script-src-elem 'unsafe-eval'")
        self.assertIn('PENX-http-csp-unsafe-inline', rules(report))

    def test_safe_csp_no_observation(self):
        report = report_for("Content-Security-Policy: default-src 'self'; script-src 'self'")
        self.assertEqual(rules(report), [])

    def test_no_csp_no_observation(self):
        report = report_for('Server: ordinary')
        self.assertEqual(rules(report), [])


class CorsObservationTests(unittest.TestCase):
    def test_wildcard_cors(self):
        report = report_for('Access-Control-Allow-Origin: *')
        self.assertIn('PENX-http-cors-wildcard', rules(report))

    def test_specific_origin_cors_no_observation(self):
        report = report_for('Access-Control-Allow-Origin: https://example.test')
        self.assertEqual(rules(report), [])

    def test_no_cors_no_observation(self):
        report = report_for('Server: ordinary')
        self.assertEqual(rules(report), [])


class CookieObservationTests(unittest.TestCase):
    def test_cookie_without_flags_insecure(self):
        report = report_for('Set-Cookie: [REDACTED]')
        self.assertIn('PENX-http-cookie-insecure', rules(report))

    def test_cookie_with_secure_httponly_no_insecure(self):
        report = report_for('Set-Cookie: [REDACTED]; observed flags: Secure, HttpOnly')
        self.assertNotIn('PENX-http-cookie-insecure', rules(report))

    def test_cookie_samesite_none(self):
        report = report_for('Set-Cookie: [REDACTED]; observed flags: SameSite=None')
        self.assertIn('PENX-http-cookie-samesite-none', rules(report))
        self.assertNotIn('PENX-http-cookie-insecure', rules(report))

    def test_cookie_samesite_lax_no_samesite_none(self):
        report = report_for('Set-Cookie: [REDACTED]; observed flags: SameSite=Lax, Secure')
        self.assertNotIn('PENX-http-cookie-samesite-none', rules(report))
        self.assertNotIn('PENX-http-cookie-insecure', rules(report))

    def test_multiple_cookies_only_unflagged_one_insecure(self):
        text = ('Set-Cookie: [REDACTED]\n'
                'Set-Cookie: [REDACTED]; observed flags: Secure, HttpOnly')
        report = report_for(text)
        self.assertEqual(rules(report).count('PENX-http-cookie-insecure'), 1)

    def test_unredacted_cookie_with_flags_no_insecure(self):
        report = report_for('Set-Cookie: foo=bar; Secure; HttpOnly')
        self.assertNotIn('PENX-http-cookie-insecure', rules(report))


class CacheObservationTests(unittest.TestCase):
    def test_cache_public(self):
        report = report_for('Cache-Control: public')
        self.assertIn('PENX-http-cache-public', rules(report))

    def test_cache_no_store_no_public(self):
        report = report_for('Cache-Control: no-store')
        self.assertEqual(rules(report), [])

    def test_cache_public_and_no_store_contradiction_no_public(self):
        report = report_for('Cache-Control: public\nCache-Control: no-store')
        self.assertNotIn('PENX-http-cache-public', rules(report))

    def test_cache_no_cache_no_public(self):
        report = report_for('Cache-Control: no-cache')
        self.assertEqual(rules(report), [])


class RedirectObservationTests(unittest.TestCase):
    def test_in_scope_redirect(self):
        text = ('HTTP 302 -> https://example.test\n'
                'Location: https://example.test/next\n')
        report = report_for(text)
        self.assertIn('PENX-http-redirect-in-scope', rules(report))

    def test_out_of_scope_redirect_no_observation(self):
        text = ('HTTP 302 -> https://example.test\n'
                'Location: https://evil.example/steal\n')
        report = report_for(text)
        self.assertNotIn('PENX-http-redirect-in-scope', rules(report))

    def test_3xx_chain_reports_single_deduplicated_in_scope_redirect(self):
        text = ('HTTP 301 -> https://example.test\n'
                'Location: https://example.test/a\n'
                '\n'
                'HTTP 302 -> https://example.test\n'
                'Location: https://example.test/b\n')
        report = report_for(text)
        # Multiple in-scope redirects collapse into one deduplicated finding.
        self.assertEqual(rules(report).count('PENX-http-redirect-in-scope'), 1)

    def test_3xx_chain_mixed_in_and_out_of_scope(self):
        text = ('HTTP 301 -> https://example.test\n'
                'Location: https://example.test/a\n'
                '\n'
                'HTTP 302 -> https://example.test\n'
                'Location: https://evil.example/b\n')
        report = report_for(text)
        # Only the in-scope redirect is reported; out-of-scope is excluded.
        self.assertEqual(rules(report).count('PENX-http-redirect-in-scope'), 1)

    def test_no_redirect_no_observation(self):
        report = report_for('HTTP 200 -> https://example.test\nServer: ordinary\n')
        self.assertEqual(rules(report), [])


class ProxyHeaderTests(unittest.TestCase):
    def test_proxy_headers_do_not_produce_findings(self):
        text = ('HTTP 200 -> https://example.test\n'
                'X-Forwarded-For: 1.2.3.4\n'
                'X-Forwarded-Proto: https\n'
                'X-Real-IP: 1.2.3.4\n'
                'Server: ordinary\n')
        report = report_for(text)
        self.assertEqual(rules(report), [])


class NegativeTests(unittest.TestCase):
    def test_missing_headers_never_invent_findings(self):
        report = report_for('HTTP 200\nServer: ordinary')
        self.assertEqual(rules(report), [])

    def test_failed_status_never_invents_findings(self):
        report = report_for('Strict-Transport-Security: max-age=0',
                            status='FAILED', evidence=False)
        self.assertEqual(rules(report), [])

    def test_evidence_false_never_invents_findings(self):
        report = report_for('Strict-Transport-Security: max-age=0',
                            status='COMPLETE', evidence=False)
        self.assertEqual(rules(report), [])

    def test_all_finding_evidence_is_substring_of_source(self):
        text = ('HTTP 200 -> https://example.test\n'
                'Strict-Transport-Security: max-age=0\n'
                "Content-Security-Policy: script-src 'unsafe-inline'\n"
                'Access-Control-Allow-Origin: *\n'
                'Set-Cookie: [REDACTED]\n'
                'Cache-Control: public\n')
        report = report_for(text)
        self.assertTrue(report['findings'])
        for finding in report['findings']:
            self.assertIn(finding['raw_evidence'], text)

    def test_low_findings_drive_policy_exit(self):
        report = report_for('Strict-Transport-Security: max-age=0')
        result = ScanResult((ScannerResult('http_headers',
                                           'Strict-Transport-Security: max-age=0',
                                           'COMPLETE', True),))
        self.assertEqual(policy_exit(result, report['findings'], 'low'), 3)
        self.assertEqual(policy_exit(result, report['findings'], 'high'), 0)


class HttpOriginRegressionTests(unittest.TestCase):
    def test_scheme_and_port_are_part_of_origin(self):
        from penx_app.application.scanner_observations import _same_origin
        self.assertFalse(_same_origin("http://example.test/a", "https://example.test"))
        self.assertFalse(_same_origin("https://example.test:444/a", "https://example.test"))
        self.assertTrue(_same_origin("/next", "https://example.test"))
        self.assertTrue(_same_origin("https://example.test:443/a", "https://example.test"))

    def test_cache_control_is_response_local(self):
        report = report_for("HTTP 200 -> https://example.test\nCache-Control: public\n"
                            "HTTP 200 -> https://example.test/private\nCache-Control: no-store\n")
        self.assertIn("PENX-http-cache-public", rules(report))


if __name__ == "__main__":
    unittest.main()
