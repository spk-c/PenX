"""Conservative deterministic observations from completed non-Nuclei adapters."""
import re
from urllib.parse import urljoin, urlsplit


def _http_response_blocks(text):
    """Split adapter output into per-response blocks of status, URL, and header lines.

    A block starts at the ``HTTP <status> -> <url>`` line and ends at the next
    section header (a line starting with ``[``), a blank line, or another
    ``HTTP`` line. Non-header, non-status lines are ignored.
    """
    blocks = []
    current = None
    for line in text.splitlines():
        match = re.match(r'^HTTP (\d{3}) -> (.+)$', line)
        if match:
            if current is not None:
                blocks.append(current)
            current = {'status': int(match.group(1)), 'url': match.group(2), 'headers': []}
            continue
        if current is None:
            continue
        if line.startswith('[') or not line.strip():
            blocks.append(current)
            current = None
            continue
        header = re.match(r'^([A-Za-z0-9-]+):\s*(.*)$', line)
        if header:
            current['headers'].append((header.group(1).casefold(), line, header.group(2)))
    if current is not None:
        blocks.append(current)
    return blocks


def _same_origin(first, second):
    """Compare HTTP origins without resolving DNS or following redirects."""
    try:
        def origin(url):
            parsed = urlsplit(url)
            if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
                return None
            port = parsed.port if parsed.port is not None else (443 if parsed.scheme == 'https' else 80)
            return parsed.scheme, parsed.hostname.casefold(), port
        base = origin(second)
        return base is not None and origin(urljoin(second, first)) == base
    except (ValueError, UnicodeError):
        return False


def observations(adapter):
    if adapter.status != 'COMPLETE' or not adapter.evidence:
        return []
    text = adapter.text[:1_048_576]
    found = []
    if adapter.scanner_id == 'tls' and text.startswith('[VERIFIED TLS HANDSHAKE]'):
        match = re.search(r'(?m)^Days remaining: (-?\d+)\s*$', text)
        if match and 0 <= int(match.group(1)) <= 30:
            found.append(('tls-certificate-expiring', 'TLS certificate expires within 30 days',
                          'low', match.group(0), 'tls'))
    elif adapter.scanner_id == 'http_headers':
        # HSTS: max-age=0 explicitly disables it; a positive max-age below one
        # year is a weak configuration. Only reported when the header is present.
        for match in re.finditer(r'(?im)^Strict-Transport-Security:[ \t]*(.*?)$', text):
            max_age_match = re.search(r'max-age[ \t]*=[ \t]*(-?\d+)', match.group(1), re.I)
            if not max_age_match:
                continue
            max_age = int(max_age_match.group(1))
            if max_age == 0:
                found.append(('http-hsts-disabled', 'Response explicitly disables HSTS',
                              'low', match.group(0), 'http'))
            elif 0 < max_age < 31536000:
                found.append(('http-hsts-weak', 'HSTS max-age is below one year',
                              'low', match.group(0), 'http'))
        # Content-Security-Policy: report only when a script-src directive
        # actually allows unsafe-inline or unsafe-eval.
        for match in re.finditer(r'(?im)^Content-Security-Policy:[ \t]*(.*?)$', text):
            for script_src in re.finditer(r'script-src(?:-elem|-attr)?[ \t]+([^;]+)',
                                         match.group(1), re.I):
                if re.search(r"'unsafe-inline'|'unsafe-eval'", script_src.group(1)):
                    found.append(('http-csp-unsafe-inline',
                                  "Content-Security-Policy allows 'unsafe-inline'/'unsafe-eval' in script-src",
                                  'low', match.group(0), 'http'))
                    break
        # CORS: a wildcard origin allows any site to read the response.
        for match in re.finditer(r'(?im)^Access-Control-Allow-Origin:[ \t]*\*[ \t]*$', text):
            found.append(('http-cors-wildcard', 'Access-Control-Allow-Origin is wildcard (*)',
                          'low', match.group(0), 'http'))
        # Cookies: values are redacted in adapter output, so flags are read from
        # the "observed flags" list or, in unredacted fixtures, from the value.
        for match in re.finditer(r'(?im)^Set-Cookie:[ \t]*(.*?)$', text):
            value = match.group(1)
            has_secure = re.search(r'\bSecure\b', value, re.I)
            has_httponly = re.search(r'\bHttpOnly\b', value, re.I)
            has_samesite = re.search(r'\bSameSite=', value, re.I)
            if not (has_secure or has_httponly or has_samesite):
                found.append(('http-cookie-insecure',
                              'Set-Cookie without Secure, HttpOnly or SameSite',
                              'low', match.group(0), 'http'))
            if re.search(r'\bSameSite=None\b', value, re.I):
                found.append(('http-cookie-samesite-none', 'Set-Cookie uses SameSite=None',
                              'low', match.group(0), 'http'))
        # Cache: report public caching only when no Cache-Control header says no-store.
        blocks = _http_response_blocks(text)
        cache_groups = [[(line, value) for name, line, value in block['headers']
                         if name == 'cache-control'] for block in blocks]
        if not blocks:
            cache_groups = [[(match.group(0), match.group(1)) for match in
                             re.finditer(r'(?im)^Cache-Control:[ \t]*(.*?)
        # Redirects: only report a 3xx Location that stays within the authorized
        # origin; the scanner never follows redirects outside the approved scope.
        for block in _http_response_blocks(text):
            if not (300 <= block['status'] < 400):
                continue
            for name, line, value in block['headers']:
                if name != 'location':
                    continue
                if _same_origin(value, block['url']):
                    found.append(('http-redirect-in-scope',
                                  'Redirect target stays within the authorized origin',
                                  'info', line, 'http'))
                break
        values = re.findall(r'(?im)^X-Powered-By:\s*(PHP/[^\r\n]+)$', text)
        if values:
            from penx_app.intelligence.php2shell_audit import classify_live_php2shell_headers
            if classify_live_php2shell_headers(values)['status'] == 'POTENTIALLY_VULNERABLE':
                quote = next(line for line in text.splitlines() if re.match(r'(?i)^X-Powered-By:\s*PHP/', line))
                found.append(('php-version-review', 'Reported PHP release requires patch verification',
                              'medium', quote, 'http'))
    elif adapter.scanner_id == 'nmap':
        # Open services are inventory only, never automatically vulnerabilities.
        for match in re.finditer(r'(?m)^\d{1,5}/(?:tcp|udp)\s+open\s+[^\r\n]{1,200}$', text):
            port, protocol = match.group(0).split()[0].split('/')
            if 1 <= int(port) <= 65535:
                found.append(('open-service', 'Observed open network service', 'info', match.group(0), str(int(port)) + '/' + protocol))
    elif adapter.scanner_id == 'nikto':
        for match in re.finditer(r'(?m)^\+ (?:OSVDB-\d+|/[^\s:]{0,100}): [^\r\n]{12,500}$', text):
            found.append(('nikto-observation', 'Nikto observation requires applicability review',
                          'info', match.group(0), match.group(0).split(': ', 1)[0]))
    # The report builder applies its global finding cap and records truncation.
    # A second silent cap here would make omitted observations invisible to it.
    return found
, text)]]
        for group in cache_groups:
            public = [line for line, value in group if re.search(r'\bpublic\b', value, re.I)]
            if public and not any(re.search(r'\bno-store\b', value, re.I) for _, value in group):
                found.append(('http-cache-public', 'Response is cacheable (Cache-Control: public)',
                              'info', public[0], 'http'))
        # Redirects: only report a 3xx Location that stays within the authorized
        # origin; the scanner never follows redirects outside the approved scope.
        for block in _http_response_blocks(text):
            if not (300 <= block['status'] < 400):
                continue
            for name, line, value in block['headers']:
                if name != 'location':
                    continue
                if _same_origin(value, block['url']):
                    found.append(('http-redirect-in-scope',
                                  'Redirect target stays within the authorized origin',
                                  'info', line, 'http'))
                break
        values = re.findall(r'(?im)^X-Powered-By:\s*(PHP/[^\r\n]+)$', text)
        if values:
            from penx_app.intelligence.php2shell_audit import classify_live_php2shell_headers
            if classify_live_php2shell_headers(values)['status'] == 'POTENTIALLY_VULNERABLE':
                quote = next(line for line in text.splitlines() if re.match(r'(?i)^X-Powered-By:\s*PHP/', line))
                found.append(('php-version-review', 'Reported PHP release requires patch verification',
                              'medium', quote, 'http'))
    elif adapter.scanner_id == 'nmap':
        # Open services are inventory only, never automatically vulnerabilities.
        for match in re.finditer(r'(?m)^\d{1,5}/(?:tcp|udp)\s+open\s+[^\r\n]{1,200}$', text):
            port, protocol = match.group(0).split()[0].split('/')
            if 1 <= int(port) <= 65535:
                found.append(('open-service', 'Observed open network service', 'info', match.group(0), str(int(port)) + '/' + protocol))
    elif adapter.scanner_id == 'nikto':
        for match in re.finditer(r'(?m)^\+ (?:OSVDB-\d+|/[^\s:]{0,100}): [^\r\n]{12,500}$', text):
            found.append(('nikto-observation', 'Nikto observation requires applicability review',
                          'info', match.group(0), match.group(0).split(': ', 1)[0]))
    # The report builder applies its global finding cap and records truncation.
    # A second silent cap here would make omitted observations invisible to it.
    return found
