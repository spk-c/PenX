"""Bounded cross-platform web scanner argument builders and JSONL summaries.

No shell, no caller-supplied flags, no auto-downloads, no user-supplied arbitrary
URLs inside template/wordlist arguments. These helpers never run commands.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit

import yaml  # type: ignore[import-untyped]
from yaml.nodes import MappingNode, ScalarNode, SequenceNode  # type: ignore[import-untyped]

from penx_app.app_paths import APP_ROOT
from penx_app.domain.local_review import strict_json
from penx_app.scanners.process_runner import _child_env
from penx_app.scanners.endpoint_inventory import _safe_probe_path
from penx_app.scanners.jsonl import load_record

DEFAULT_FFUF_PATHS = (
    "robots.txt", "sitemap.xml", ".well-known/security.txt", "admin",
    "login", "wp-login.php", "wp-admin", "api", "health", "status",
    "backup", "config", "assets", "static", "docs", "README",
)
_ALLOWED_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}\Z")
_NAMES = {"nuclei", "httpx", "ffuf", "subfinder", "katana"}


def find_native(name: str) -> str | None:
    """Prefer configured portable binaries over PATH (especially httpx name collisions)."""
    if name not in _NAMES:
        raise ValueError("Unsupported native scanner")
    override = os.getenv(f"PENX_{name.upper()}_PATH", "").strip().strip('"')
    if override:
        path = Path(override)
        return str(path) if path.is_file() and (os.name == "nt" or os.access(path, os.X_OK)) else None
    suffix = ".exe" if os.name == "nt" else ""
    for place in (APP_ROOT / "vendor" / "bin" / (name + suffix),
                  APP_ROOT / "bin" / (name + suffix)):
        if place.is_file() and (os.name == "nt" or os.access(place, os.X_OK)):
            return str(place)
    # Kali packages ProjectDiscovery HTTPx as httpx-toolkit to avoid the
    # unrelated Python HTTPX CLI. Test both and reject the Python executable.
    candidates = [shutil.which(name)]
    if name == "httpx" and os.name != "nt":
        candidates.append(shutil.which("httpx-toolkit"))
    for candidate in candidates:
        if not candidate:
            continue
        if name == "httpx":
            try:
                check = subprocess.run([candidate, "-version"], shell=False,
                                       capture_output=True, text=True, timeout=5, check=False,
                                       env=_child_env(None))
                signature = (check.stdout or "") + "\n" + (check.stderr or "")
                if check.returncode or not re.search(
                    r"(?i)(?:projectdiscovery|current version:\s*v?\d|httpx version:?\s*v?\d)", signature
                ):
                    continue
            except (OSError, subprocess.TimeoutExpired):
                continue
        return candidate
    return None


def web_endpoint(value: str, validate_web_target) -> str:
    """Single root endpoint, preserving an explicitly authorized scheme and port."""
    value = validate_web_target(value)
    url = value if "://" in value else "https://" + value
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only http(s) web origins are supported")
    if parsed.username or parsed.password or parsed.fragment or parsed.query:
        raise ValueError("Web scanner target cannot contain credentials, fragment or query")
    if parsed.path not in ("", "/"):
        raise ValueError("Use a web origin, without a custom path, for this scan")
    # validate_web_target already checks numeric port bounds and host syntax.
    return f"{parsed.scheme}://{parsed.netloc}"


def template_install_directory() -> Path:
    """The same custom template location is used by setup and scan preflights."""
    override = os.getenv("PENX_NUCLEI_TEMPLATES", "").strip().strip('"')
    return Path(override).expanduser() if override else APP_ROOT / "vendor" / "nuclei-templates"


def has_nuclei_templates(directory: Path, *, allow_incomplete: bool = False) -> bool:
    """A directory or a timed-out partial download is not a valid installation."""
    if not directory.is_dir():
        return False
    if not allow_incomplete and (directory / ".penx-template-update-incomplete").exists():
        return False
    try:
        return (next(directory.rglob("*.yaml"), None) is not None
                or next(directory.rglob("*.yml"), None) is not None)
    except OSError:
        return False


def nuclei_templates() -> Path | None:
    """Require actual local YAML templates without downloads during scans."""
    selected = template_install_directory()
    choices = ([selected] if os.getenv("PENX_NUCLEI_TEMPLATES", "").strip()
               else [selected, Path.home() / "nuclei-templates"])
    return next((folder for folder in choices if has_nuclei_templates(folder)), None)


# Template set policy (PX-307): the pinned manifest must match the on-disk
# template set before Nuclei runs. The hash covers only regular, non-hidden
# files so the manifest and the update-incomplete marker are excluded.
# Nuclei loads JSON files as templates, including hidden files. Keep the
# JSON-encoded integrity manifest under a non-template extension.
NUCLEI_MANIFEST_NAME = ".penx-nuclei-manifest"
NUCLEI_MANIFEST_SCHEMA = "penx-nuclei-templates-v1"
MAX_NUCLEI_TEMPLATE_FILES = 50_000
MAX_NUCLEI_TEMPLATE_BYTES = 512 * 1024 * 1024
MAX_NUCLEI_MANIFEST_BYTES = 4096
_NUCLEI_TEMPLATE_CHUNK = 65536
_MAX_NUCLEI_TEMPLATE_VERSION = 128
# Bound parser input, nesting and node count independently of the set budget.
MAX_NUCLEI_POLICY_FILE_BYTES = 4 * 1024 * 1024
_MAX_NUCLEI_POLICY_NODES = 100_000
_MAX_NUCLEI_POLICY_DEPTH = 64
_NUCLEI_POLICY_SUFFIXES = {".yaml", ".yml", ".json"}


class _BoundedTemplateLoader(yaml.SafeLoader):
    """Compose YAML nodes without constructing objects or expanding aliases."""

    def __init__(self, stream):
        super().__init__(stream)
        self.policy_depth = 0
        self.policy_nodes = 0

    def compose_node(self, parent, index):
        self.policy_depth += 1
        self.policy_nodes += 1
        try:
            if (self.policy_depth > _MAX_NUCLEI_POLICY_DEPTH
                    or self.policy_nodes > _MAX_NUCLEI_POLICY_NODES):
                raise ValueError("Nuclei template exceeds YAML complexity limit")
            return super().compose_node(parent, index)
        finally:
            self.policy_depth -= 1


def _requires_intrusive_consent(content: bytes) -> bool:
    """Conservative syntax-level gate, not a proof of safe request behavior."""
    try:
        root = yaml.compose(content, Loader=_BoundedTemplateLoader)
    except (yaml.YAMLError, UnicodeError, RecursionError) as exc:
        raise ValueError("Cannot safely parse Nuclei template YAML") from exc
    pending = [root]
    seen: set[int] = set()
    required = False
    while pending:
        node = pending.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, MappingNode):
            for key, value in node.value:
                if not isinstance(key, ScalarNode):
                    raise ValueError("Nuclei template contains a complex YAML key")
                name = key.value.casefold()
                if name == "raw":
                    required = True
                elif name == "method" and (
                        not isinstance(value, ScalarNode)
                        or value.value.strip().upper() != "GET"):
                    required = True
                pending.append(value)
        elif isinstance(node, SequenceNode):
            pending.extend(node.value)
    return required


def nuclei_template_manifest_path(directory: Path) -> Path:
    return Path(directory) / NUCLEI_MANIFEST_NAME


def _template_stat(path: Path) -> os.stat_result:
    """Reject symlinks and Windows reparse points without following them."""
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0)
            & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
        raise ValueError("Nuclei template set contains a link or reparse point")
    return info


def _template_directory(directory: Path) -> None:
    if not stat.S_ISDIR(_template_stat(directory).st_mode):
        raise ValueError("Nuclei templates directory is not a directory")


def _raise_walk_error(exc: OSError) -> None:
    raise exc


def _iter_template_files(directory: Path) -> list[Path]:
    """Bounded traversal; reject links rather than silently omit them."""
    directory = Path(directory)
    _template_directory(directory)
    files: list[tuple[str, Path]] = []
    visited = 0
    for root, dirs, names in os.walk(directory, followlinks=False, onerror=_raise_walk_error):
        for name in dirs + names:
            visited += 1
            if visited > MAX_NUCLEI_TEMPLATE_FILES * 4:
                raise ValueError("Nuclei template traversal exceeds the entry limit")
            path = Path(root) / name
            info = _template_stat(path)
            if name in dirs:
                if not stat.S_ISDIR(info.st_mode):
                    raise ValueError("Nuclei template directory changed during traversal")
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("Nuclei template set contains a non-regular file")
            relative = path.relative_to(directory)
            if any(part.startswith(".") for part in relative.parts):
                continue
            files.append((relative.as_posix(), path))
            if len(files) > MAX_NUCLEI_TEMPLATE_FILES:
                raise ValueError("Nuclei template set exceeds the bounded file limit")
        dirs[:] = [name for name in dirs if not name.startswith(".")]
    files.sort(key=lambda item: item[0])
    return [path for _, path in files]


def _same_template_file(first: os.stat_result, second: os.stat_result) -> bool:
    return ((first.st_dev, first.st_ino, first.st_size, first.st_mtime_ns)
            == (second.st_dev, second.st_ino, second.st_size, second.st_mtime_ns))


def _open_template_file(path: Path):
    """Check that the opened regular file matches the inspected pathname."""
    before = _template_stat(path)
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("Nuclei template input is not a regular file")
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(path, flags)
    try:
        actual = os.fstat(fd)
        if (not stat.S_ISREG(actual.st_mode)
                or not _same_template_file(before, actual)
                or not _same_template_file(actual, _template_stat(path))):
            raise ValueError("Nuclei template input changed during open")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _inspect_nuclei_template_set(directory: Path, *, classify: bool) -> tuple[str, int, int]:
    directory = Path(directory)
    try:
        files = _iter_template_files(directory)
        if not files:
            raise ValueError("Nuclei templates directory contains no templates")
        digest = hashlib.sha256()
        total_bytes = 0
        intrusive = 0
        snapshots = []
        for path in files:
            relative = path.relative_to(directory).as_posix()
            digest.update(relative.encode("utf-8"))
            digest.update(b"\x00")
            with _open_template_file(path) as handle:
                before = os.fstat(handle.fileno())
                policy_data = (bytearray() if classify and path.suffix.casefold()
                               in _NUCLEI_POLICY_SUFFIXES else None)
                while chunk := handle.read(_NUCLEI_TEMPLATE_CHUNK):
                    total_bytes += len(chunk)
                    if total_bytes > MAX_NUCLEI_TEMPLATE_BYTES:
                        raise ValueError("Nuclei template set exceeds the bounded byte limit")
                    digest.update(chunk)
                    if policy_data is not None:
                        if len(policy_data) + len(chunk) > MAX_NUCLEI_POLICY_FILE_BYTES:
                            raise ValueError("Nuclei template exceeds policy file byte limit")
                        policy_data.extend(chunk)
                if policy_data is not None:
                    try:
                        requires_consent = _requires_intrusive_consent(bytes(policy_data))
                    except ValueError as exc:
                        # Keep validation fail-closed but identify the broken file.
                        raise ValueError(f"{exc} (file: {relative!r})") from exc
                    if requires_consent:
                        intrusive += 1
                if (not _same_template_file(before, os.fstat(handle.fileno()))
                        or not _same_template_file(before, _template_stat(path))):
                    raise ValueError("Nuclei template changed during hashing")
            snapshots.append((path, before))
            digest.update(b"\x00")
        if (_iter_template_files(directory) != files or any(
                not _same_template_file(before, _template_stat(path))
                for path, before in snapshots)):
            raise ValueError("Nuclei template set changed during hashing")
        return digest.hexdigest(), len(files), intrusive
    except OSError as exc:
        raise ValueError("Cannot read Nuclei template set") from exc


def _compute_nuclei_template_digest(directory: Path) -> tuple[str, int]:
    digest, count, _ = _inspect_nuclei_template_set(directory, classify=False)
    return digest, count


def compute_nuclei_template_hash(directory: Path) -> str:
    """Deterministic bounded SHA-256 over the local template set."""
    return _compute_nuclei_template_digest(directory)[0]


def pin_nuclei_templates(directory: Path, version: str | None = None,
                         allow_intrusive_methods: bool = False) -> dict:
    """Record a pinned template set (version label + SHA-256 + file count).

    Non-GET declarations and raw HTTP templates require consent and are rejected
    unless allow_intrusive_methods is set; the count is then recorded in the
    manifest as explicit operator consent (PX-307).
    """
    if version is not None and (not isinstance(version, str) or not version.strip()
            or len(version) > _MAX_NUCLEI_TEMPLATE_VERSION):
        raise ValueError(
            "Nuclei template version must be a non-empty string of at most "
            f"{_MAX_NUCLEI_TEMPLATE_VERSION} characters")
    sha, count, intrusive = _inspect_nuclei_template_set(directory, classify=True)
    if intrusive > 0 and not allow_intrusive_methods:
        raise ValueError(
            f"Nuclei template set contains {intrusive} template(s) with intrusive "
            "HTTP methods or raw HTTP; explicit consent required. "
            "Re-pin with: penx nuclei pin <directory> --allow-intrusive-methods")
    manifest: dict = {"schema": NUCLEI_MANIFEST_SCHEMA, "sha256": sha,
                      "template_count": count}
    if version is not None:
        manifest["version"] = version
    if intrusive > 0:
        manifest["intrusive_count"] = intrusive
    path = nuclei_template_manifest_path(Path(directory))
    # Publish in the same directory; a failed write cannot truncate the old pin.
    try:
        if not stat.S_ISREG(_template_stat(path).st_mode):
            raise ValueError("Nuclei manifest is not a regular file")
    except FileNotFoundError:
        pass
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8",
                                         dir=path.parent, prefix=".penx-pin-",
                                         suffix=".tmp", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return manifest


def read_nuclei_manifest(directory: Path) -> dict | None:
    """Parse and validate a pinned template manifest; None when absent/invalid."""
    path = nuclei_template_manifest_path(Path(directory))
    try:
        _template_directory(Path(directory))
        with _open_template_file(path) as handle:
            before = os.fstat(handle.fileno())
            raw = handle.read(MAX_NUCLEI_MANIFEST_BYTES + 1)
            if (not _same_template_file(before, os.fstat(handle.fileno()))
                    or not _same_template_file(before, _template_stat(path))):
                return None
        if len(raw) > MAX_NUCLEI_MANIFEST_BYTES:
            return None
        text = raw.decode("utf-8")
    except (OSError, ValueError, UnicodeError):
        return None
    try:
        value = strict_json(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(value, dict):
        return None
    if set(value) not in ({"schema", "sha256", "template_count"},
                         {"schema", "sha256", "template_count", "version"},
                         {"schema", "sha256", "template_count", "intrusive_count"},
                         {"schema", "sha256", "template_count", "version",
                          "intrusive_count"}):
        return None
    if value.get("schema") != NUCLEI_MANIFEST_SCHEMA:
        return None
    sha = value.get("sha256")
    if not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{64}", sha):
        return None
    count = value.get("template_count")
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= MAX_NUCLEI_TEMPLATE_FILES:
        return None
    if "version" in value:
        version = value["version"]
        if not isinstance(version, str) or not version.strip() \
                or len(version) > _MAX_NUCLEI_TEMPLATE_VERSION:
            return None
    if "intrusive_count" in value:
        intrusive = value["intrusive_count"]
        if not isinstance(intrusive, int) or isinstance(intrusive, bool) \
                or not 0 <= intrusive <= count:
            return None
    return value


def verify_nuclei_template_manifest(directory: Path) -> tuple[bool, str]:
    """Return (ok, reason) for a pinned, unmodified template set."""
    directory = Path(directory)
    if not directory.is_dir():
        return False, "Nuclei templates directory is not a directory"
    manifest = read_nuclei_manifest(directory)
    if manifest is None:
        return False, "Nuclei template manifest is missing or invalid"
    try:
        current, count, intrusive = _inspect_nuclei_template_set(directory, classify=True)
    except (ValueError, OSError) as exc:
        return False, str(exc)
    if current != manifest["sha256"]:
        return False, "Nuclei template set was modified after pinning"
    if manifest["template_count"] != count:
        return False, "Nuclei template count does not match the manifest"
    if manifest.get("intrusive_count", 0) != intrusive:
        return False, (
            f"Nuclei template set contains {intrusive} template(s) with intrusive "
            "HTTP methods or raw HTTP; explicit consent required. "
            "Re-pin with: penx nuclei pin <directory> --allow-intrusive-methods")
    return True, "Nuclei template set is pinned and verified"


def nuclei_args(executable: str, origin: str, templates: Path | None = None) -> list[str]:
    args = [executable, "-u", origin, "-jsonl", "-silent", "-no-color",
            "-or", "-ni", "-duc", "-pt", "http,ssl", "-severity",
            "low,medium,high,critical", "-etags", "dos,fuzz,bruteforce",
            "-rl", "2", "-c", "1", "-bs", "1", "-timeout", "5",
            "-retries", "0"]
    if templates is not None:
        args.extend(["-t", str(templates)])
    return args


def httpx_args(executable: str, origin: str) -> list[str]:
    return [executable, "-u", origin, "-j", "-silent", "-duc",
            "-status-code", "-title", "-tech-detect", "-server",
            "-rl", "3", "-t", "1", "-timeout", "7", "-retries", "0"]


def subfinder_args(executable: str, domain: str) -> list[str]:
    """Passive host discovery only; never ask Subfinder to resolve or probe."""
    return [executable, "-d", domain, "-silent", "-json", "-max-time", "2"]


def katana_args(executable: str, origin: str, *, mapping: bool = False) -> list[str]:
    """Bounded crawler, with stricter exact-origin and page limits for mapping."""
    args = [executable, "-u", origin, "-jsonl", "-silent", "-d", "1",
            "-or", "-ob",  # No raw HTTP exchanges or response bodies in JSONL.
            "-fs", "fqdn", "-c", "1", "-rl", "2", "-timeout", "5"]
    if mapping:
        # -fs fqdn by itself includes other schemes/ports on the same host.
        args.extend(["-cs", "^" + re.escape(origin.rstrip("/")) + "(?:/|$)",
                     "-mdp", "24", "-ct", "12s", "-retry", "0", "-duc", "-dr",
                     "-cos", r"(?i)/(?:logout|signout|delete|remove|checkout|purchase|reset|transfer)(?:/|[?#]|$)"])
    return args


def ffuf_args(executable: str, origin: str, wordlist: Path, *,
              mapping: bool = False) -> list[str]:
    args = [executable, "-u", origin.rstrip("/") + "/FUZZ", "-w", str(wordlist),
            "-json", "-s", "-noninteractive", "-rate", "2", "-t", "1",
            "-timeout", "5", "-maxtime", "50", "-mc",
            "200,204,301,302,307,308,401,403,405", "-X", "GET"]
    if mapping:
        args[args.index("-maxtime") + 1] = "25"
        args.extend(["-p", "0.6", "-sa"])
    return args


def ffuf_words() -> list[str]:
    """Only simple relative single-segment paths, bounded to 80 requests."""
    override = os.getenv("PENX_FFUF_WORDLIST", "").strip().strip('"')
    if not override:
        return list(DEFAULT_FFUF_PATHS)
    path = Path(override)
    # Never re-open the pathname after checking its size. A local symlink
    # swap or file growth between stat and read_text could bypass the 8 KiB
    # memory/request budget despite the later 80-item limit.
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0)
                     | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            named = path.lstat()
            if (not stat.S_ISREG(opened.st_mode) or not stat.S_ISREG(named.st_mode)
                    or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)):
                raise ValueError("ffuf wordlist must be an unchanged regular file")
            if opened.st_size > 8192:
                raise ValueError("ffuf wordlist missing or larger than 8 KiB")
            payload = stream.read(8193)
    except OSError as exc:
        raise ValueError("ffuf wordlist missing or inaccessible") from exc
    if len(payload) > 8192:
        raise ValueError("ffuf wordlist missing or larger than 8 KiB")
    words: list[str] = []
    seen: set[str] = set()
    for line in payload.decode("utf-8-sig").splitlines():
        word = line.strip()
        if not word or word.startswith("#"):
            continue
        if (not _ALLOWED_PATH.fullmatch(word) or word in (".", "..")
                or ".." in word or not _safe_probe_path("/" + word)):
            raise ValueError("Unsafe ffuf wordlist entry; use single relative path names")
        if word in seen:
            continue  # Only distinct entries increase the number of requests.
        if len(words) >= 80:
            raise ValueError("ffuf wordlist exceeds 80 unique entries")
        seen.add(word)
        words.append(word)
    if not words:
        raise ValueError("ffuf wordlist is empty")
    return words


def _single_line(value, limit: int = 200) -> str:
    """Prevent response-controlled newlines/ANSI from forging scanner records."""
    text = str(value or "")
    text = re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]+", " ", text)
    return text[:limit]


def _summary_url(value: object, limit: int = 200, *,
                 diagnostics: dict[str, int] | None = None) -> str:
    """Retain an endpoint path, never provider-returned credentials or query values.

    Native scanner JSONL is untrusted and can contain signed URLs or session
    tokens. Its output is persisted and passed to the local assessment model.
    """
    if not isinstance(value, str) or not value.strip():
        return ""
    raw = value.strip()
    def bounded(url):
        clean = _single_line(url, len(url))
        if diagnostics is not None and len(clean) > limit:
            diagnostics['clipped'] = diagnostics.get('clipped', 0) + 1
        return clean[:limit]

    if raw.startswith("//"):
        return "[URL CREDENTIALS REDACTED]"
    try:
        if "://" in raw:
            parsed = urlsplit(raw)
            if parsed.username is not None or parsed.password is not None:
                return '[URL CREDENTIALS REDACTED]'
            if (parsed.scheme not in ("http", "https") or not parsed.hostname
                    or parsed.port == 0 or parsed.netloc.endswith(':')):
                return "[INVALID URL]"
            return bounded(parsed._replace(query="", fragment="").geturl())
        # ProjectDiscovery's input field may contain a bare host:port.
        # Never render a query or fragment even when no scheme is supplied.
        bare = raw.split("?", 1)[0].split("#", 1)[0]
        parsed = urlsplit('//' + bare)
        if parsed.username is not None or parsed.password is not None:
            return '[URL CREDENTIALS REDACTED]'
        if not parsed.hostname or parsed.port == 0 or parsed.netloc.endswith(':'):
            return '[INVALID URL]'
        return bounded(bare)
    except (ValueError, UnicodeError):
        return "[INVALID URL]"


def _same_web_origin(observed: object, authorized_origin: str) -> bool:
    """Pure origin check for untrusted native JSONL; no DNS or HTTP.

    A response from a different scheme, hostname or effective port cannot
    be attributed to the manually selected web-origin target. Keep this
    separate from the scanner's on-wire redirect/connection policy.
    """
    if not isinstance(observed, str) or not observed:
        return False
    if any(ord(char) < 32 or ord(char) == 127 for char in observed):
        return False
    try:
        seen = urlsplit(observed)
        expected = urlsplit(authorized_origin)
        if (seen.scheme not in ("http", "https") or seen.scheme != expected.scheme
                or not seen.netloc or not expected.netloc
                or seen.username is not None or seen.password is not None
                or expected.username is not None or expected.password is not None
                or not seen.hostname or not expected.hostname
                or seen.netloc.endswith(":") or expected.netloc.endswith(":")):
            return False
        if seen.port == 0 or expected.port == 0:
            return False
        seen_port = seen.port if seen.port is not None else (443 if seen.scheme == "https" else 80)
        expected_port = expected.port if expected.port is not None else (443 if expected.scheme == "https" else 80)
        left, right = seen.hostname.casefold(), expected.hostname.casefold()
        # One terminal DNS root dot is legal. Two or more dots are not
        # equivalent to a valid FQDN and should never alias approved output.
        if left.endswith("..") or right.endswith(".."):
            return False
        return (left.rstrip(".") == right.rstrip(".")
                and seen_port == expected_port)
    except (ValueError, UnicodeError):
        return False


def summarize_output(scanner: str, raw: str, *, max_items: int = 60,
                     diagnostics: dict[str, int] | None = None,
                     expected_origin: str | None = None) -> tuple[str, bool]:
    """Remove huge raw HTTP bodies and never treat empty results as vulnerabilities."""
    output = []
    capped = False
    discarded = 0
    field_diagnostics: dict[str, int] = {}
    for line in str(raw).splitlines():
        if not line.strip():
            continue
        if len(line) > 1_000_000:
            discarded += 1
            continue
        try:
            item = load_record(line)
        except (ValueError, TypeError):
            discarded += 1
            continue
        if not isinstance(item, dict):
            discarded += 1
            continue
        if scanner in ("httpx", "ffuf"):
            # A URL alone can be a failed request's input, not a response.
            # Match the existing endpoint-inventory status contract, including
            # excluding bool (an int subclass) and contradictory HTTPx errors.
            status = item.get("status_code" if scanner == "httpx" else "status")
            if (type(status) is not int or not 100 <= status <= 599
                    or (scanner == "httpx" and (item.get("failed") or item.get("error")))):
                discarded += 1
                continue
        if scanner == "nuclei":
            info = item.get("info") or {}
            if not isinstance(info, dict):
                info = {}
            # Escape the record delimiter without aliasing an existing slash
            # or a literal percent escape in another template identity.
            raw_template = item.get('template-id')
            if not isinstance(raw_template, str):
                discarded += 1
                continue
            template_text = _single_line(raw_template, len(raw_template)).strip()
            if len(template_text) > 120:
                field_diagnostics['clipped'] = field_diagnostics.get('clipped', 0) + 1
            template = template_text[:120].replace('%', '%25').replace('|', '%7C')
            if not template:
                discarded += 1
                continue
            severity = _single_line(info.get("severity") or "unknown", 20).strip().lower()
            if severity not in ('info', 'low', 'medium', 'high', 'critical'):
                # Invalid source metadata cannot produce a complete/evidenced
                # template match; do not merely record a loss and emit it.
                discarded += 1
                continue
            name = _single_line(info.get("name") or template, 150).replace('|', '/')
            source = item.get("matched-at") or item.get("host")
            if expected_origin is not None and not _same_web_origin(source, expected_origin):
                discarded += 1
                continue
            matched = _summary_url(source, 200, diagnostics=field_diagnostics)
            if not matched or matched in ('[INVALID URL]', '[URL CREDENTIALS REDACTED]'):
                discarded += 1
                continue
            output.append(f"TEMPLATE {template} | {severity} | {name} | {matched}")
        elif scanner == "httpx":
            source = item.get("url") or item.get("input")
            if expected_origin is not None and not _same_web_origin(source, expected_origin):
                discarded += 1
                continue
            url = _summary_url(source, 200, diagnostics=field_diagnostics)
            if not url or url in ('[INVALID URL]', '[URL CREDENTIALS REDACTED]'):
                discarded += 1
                continue
            code = _single_line(item.get("status_code"), 8)
            server = _single_line(item.get("webserver"), 80)
            title = _single_line(item.get("title"), 150)
            tech = item.get("tech") or []
            if not isinstance(tech, list):
                tech = []
            output.append(f"HTTP {code} | {url} | {server} | {title} | technologies: {', '.join(_single_line(t, 60) for t in tech[:12])[:250]}")
        elif scanner == "ffuf":
            source = item.get("url")
            if expected_origin is not None and not _same_web_origin(source, expected_origin):
                discarded += 1
                continue
            url = _summary_url(source, 220, diagnostics=field_diagnostics)
            if not url or url in ('[INVALID URL]', '[URL CREDENTIALS REDACTED]'):
                discarded += 1
                continue
            code = _single_line(item.get("status"), 8)
            output.append(f"ENDPOINT HTTP {code} | {url}")
        if len(output) > max_items:
            # A single additional *valid* row proves actual truncation.
            output.pop()
            capped = True
            break
    if diagnostics is not None:
        diagnostics.update(discarded=discarded, capped=int(capped), clipped=field_diagnostics.get('clipped', 0))
    if output:
        return "\n".join(output) + ("\n[Results capped for display]" if capped else ""), True
    return {
        "nuclei": "Nuclei returned no template matches. This is not proof that the target is free from vulnerabilities; check coverage and HTTP availability.",
        "httpx": "httpx returned no reachable HTTP endpoint or parseable JSON result.",
        "ffuf": "ffuf finished without matching paths.",
    }[scanner], False
