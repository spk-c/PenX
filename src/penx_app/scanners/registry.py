"""Stable scanner identities and consent policy, independent of menu labels."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ScannerSpec:
    key: str
    id: str
    consent: bool = False
    resource_sensitive: bool = False
    ports_allowed: bool = False
    severities_allowed: bool = False
    max_rate_limit: int | None = None


SCANNERS = {spec.key: spec for spec in (
    ScannerSpec('1', 'nmap', ports_allowed=True),
    ScannerSpec('2', 'whois'),
    ScannerSpec('3', 'whatweb'),
    ScannerSpec('4', 'http_headers'),
    ScannerSpec('5', 'dns'),
    ScannerSpec('6', 'nikto', resource_sensitive=True),
    ScannerSpec('7', 'nuclei', True, True, severities_allowed=True, max_rate_limit=2),
    ScannerSpec('8', 'httpx', resource_sensitive=True, max_rate_limit=3),
    ScannerSpec('9', 'ffuf', True, True, max_rate_limit=2),
    ScannerSpec('e', 'endpoint_mapping', True, True),
    ScannerSpec('s', 'subfinder'),
    ScannerSpec('c', 'katana', True, True),
    ScannerSpec('d', 'tls'),
    ScannerSpec('p', 'dns_email_posture'),
)}
CONSENT_KEYS = frozenset(key for key, spec in SCANNERS.items() if spec.consent)
