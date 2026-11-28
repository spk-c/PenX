"""Versioned offline assessment bundles: export and bounded, fail-closed import.

A bundle is a single JSON document (no archive) carrying approved findings,
evidence anchors, machine-report metadata and human corrections, plus an
integrity manifest. Because the bundle is a flat JSON file with a read cap and
no embedded filesystem paths, it is inherently resistant to zip bombs and path
traversal. The import is read-only: it validates and verifies the bundle but
never writes to the SQLite/MariaDB store or overwrites stored records, and it
never merges ambiguous findings automatically.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
from pathlib import Path

from penx_app.file_output import publish_unique
from penx_app.reporting.machine_reports import _mask, report_payload, sarif_from_report

BUNDLE_SCHEMA_VERSION = 1
BUNDLE_SCHEMA = "penx-assessment-bundle-v1"
MAX_BUNDLE_BYTES = 1_048_576  # 1 MiB read cap, checked before JSON parsing
MAX_FINDINGS = 1000
MAX_CORRECTIONS = 1000

# Closed set of top-level fields the bundle carries.
_BUNDLE_FIELDS = {
    "schema_version", "schema", "session", "target", "scan_date", "risk",
    "findings", "corrections", "php2shell", "limitations", "integrity",
}

# Closed set of per-finding fields. Mirrors the machine-report finding
# projection so the bundle schema is owned by this module, not by the report.
_FINDING_FIELDS = {
    "id", "rule", "name", "severity", "confidence", "status",
    "fingerprint", "evidence_ref", "raw_artifact", "artifact_status",
    "scanner", "scanner_version", "scanner_status", "evidence_recorded_at",
    "port", "service", "description", "evidence", "evidence_quality",
}

# Closed set of per-correction fields (human annotations kept separate from findings).
_CORRECTION_FIELDS = {"finding_id", "status", "original", "corrected", "reason"}


def _canonical_hash(body: dict) -> str:
    raw = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _project_finding(finding: dict) -> dict:
    return {field: finding.get(field) for field in sorted(_FINDING_FIELDS)}


def _project_correction(row) -> dict:
    # Stored tuple: (id, session, finding_id, status, original, corrected, reason, ts)
    return {
        "finding_id": row[2],
        "status": row[3],
        "original": row[4],
        "corrected": row[5],
        "reason": row[6],
    }


def _redact_tree(value, target: str):
    if isinstance(value, str):
        return _mask(value, target, True)
    if isinstance(value, list):
        return [_redact_tree(item, target) for item in value]
    if isinstance(value, dict):
        return {key: _redact_tree(item, target) for key, item in value.items()}
    return value


def bundle_payload(data: dict, *, redact: bool = False) -> dict:
    """Build a versioned, integrity-protected bundle from a saved session.

    The findings projection reuses the reviewed machine-report payload, so a
    bundle is always a strict superset of the JSON machine report. No scanner,
    model or HTTP activity runs here.
    """
    report = report_payload(data, redact=redact)
    body = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "schema": BUNDLE_SCHEMA,
        "session": report["session"],
        "target": report["target"],
        "scan_date": report["scan_date"],
        "risk": report["risk"],
        "findings": [_project_finding(f) for f in report["findings"]],
        "corrections": [
            _project_correction(row) for row in (data.get("corrections") or [])
        ],
        "php2shell": report["php2shell"],
        "limitations": report["limitations"],
    }
    if redact:
        target = str(data["history"][1] or "")
        body["corrections"] = _redact_tree(body["corrections"], target)
        body["php2shell"] = _redact_tree(body["php2shell"], target)
    body["integrity"] = {"sha256": _canonical_hash(body)}
    _validate_bundle(body)
    return body


def bundle_to_text(bundle: dict) -> str:
    """Canonical serialization used for both export and round-trip comparison."""
    return json.dumps(bundle, ensure_ascii=False, indent=2) + "\n"


def write_assessment_bundle(data: dict, output_dir: str | Path, *, redact: bool = False) -> Path:
    """Export a saved session as a bundle file without overwriting existing files."""
    bundle = bundle_payload(data, redact=redact)
    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    session = int(data["history"][0])
    if session < 1:
        raise ValueError("Invalid saved session")
    basename = f"penx_SL{session}_{'redacted_' if redact else ''}bundle"
    contents = bundle_to_text(bundle)
    if len(contents.encode("utf-8")) > MAX_BUNDLE_BYTES:
        raise ValueError("Bundle exceeds 1 MiB")
    return publish_unique(root, basename, ".bundle.json", contents)


def _finding_from_bundle(finding: dict) -> dict:
    """Reconstruct the standard report finding from the bundle projection.

    The bundle carries the original rule ID but not the raw evidence.
    Raw evidence is left empty. Every other field is
    passed through unchanged so the report reflects the bundle's content.
    """
    name = str(finding.get("name") or "")
    return {
        "evidence_quality": finding.get("evidence_quality"),
        "fingerprint": finding.get("fingerprint"),
        "raw_artifact": finding.get("raw_artifact"),
        "artifact_status": finding.get("artifact_status", "not-retained"),
        "raw_evidence": "",
        "scanner": finding.get("scanner"),
        "scanner_version": finding.get("scanner_version"),
        "scanner_status": finding.get("scanner_status", "UNKNOWN"),
        "evidence_recorded_at": finding.get("evidence_recorded_at"),
        "id": finding["id"],
        "rule": finding["rule"],
        "name": name,
        "severity": finding.get("severity", "unknown"),
        "confidence": finding.get("confidence", "possible"),
        "status": finding.get("status"),
        "port": finding.get("port"),
        "service": finding.get("service"),
        "description": finding.get("description", ""),
        "evidence": finding.get("evidence", ""),
        "evidence_ref": finding.get("evidence_ref"),
    }


def report_from_bundle(bundle: dict) -> dict:
    """Build the standard machine report from a verified bundle.

    The bundle carries the projected findings and report metadata but not the
    raw scan output or raw evidence, so the report is reconstructed from the
    bundle's findings rather than re-run through report_payload. The target
    and findings are used exactly as carried by the bundle (no re-redaction);
    the original rule ID is preserved and raw evidence is left empty.
    """
    return {
        "schema": "penx-assessment-v1",
        "session": bundle["session"],
        "target": bundle["target"],
        "scan_date": bundle["scan_date"],
        "risk": bundle["risk"],
        "findings": [_finding_from_bundle(f) for f in bundle["findings"]],
        "php2shell": bundle["php2shell"],
        "limitations": bundle["limitations"],
    }


def write_bundle_report(bundle: dict, output_dir: str | Path, *, fmt: str = "json") -> Path:
    """Write the standard machine report derived from a verified bundle.

    Reuses the existing SARIF formatter and non-overwriting publisher; the
    bundle session determines the filename, as for the session export.
    """
    if fmt not in ("json", "sarif"):
        raise ValueError("Only JSON or SARIF exports are supported")
    report = report_from_bundle(bundle)
    if fmt == "sarif":
        report = sarif_from_report(report)
    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    session = int(bundle["session"])
    if session < 1:
        raise ValueError("Invalid bundle session")
    basename = f"penx_SL{session}_assessment"
    contents = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    return publish_unique(root, basename, "." + fmt, contents)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate bundle field")
        result[key] = value
    return result


def _validate_bundle(value: dict) -> None:
    if not isinstance(value, dict):
        raise ValueError("Bundle must be a JSON object")
    if set(value) != _BUNDLE_FIELDS:
        raise ValueError("Bundle has unknown or missing fields")
    if type(value["schema_version"]) is not int or value["schema_version"] != BUNDLE_SCHEMA_VERSION:
        raise ValueError("Unsupported bundle schema version")
    if value["schema"] != BUNDLE_SCHEMA:
        raise ValueError("Unsupported bundle schema")
    if type(value["session"]) is not int or value["session"] < 1:
        raise ValueError("Invalid bundle session")
    for field in ("target", "scan_date", "risk"):
        if not isinstance(value[field], str):
            raise ValueError("Invalid bundle metadata")
    if not isinstance(value["php2shell"], dict):
        raise ValueError("Invalid php2shell metadata")
    if not isinstance(value["limitations"], list) or not all(isinstance(item, str) for item in value["limitations"]):
        raise ValueError("Invalid bundle limitations")
    findings = value["findings"]
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ValueError("Invalid findings list")
    seen_ids = set()
    for finding in findings:
        if not isinstance(finding, dict) or set(finding) != _FINDING_FIELDS:
            raise ValueError("Invalid finding fields")
        if type(finding["id"]) is not int or finding["id"] < 1:
            raise ValueError("Invalid finding id")
        if finding["id"] in seen_ids:
            raise ValueError("Duplicate finding id")
        seen_ids.add(finding["id"])
        for field in ("name", "rule", "severity", "confidence", "status", "description", "evidence", "port", "service"):
            if not isinstance(finding[field], str):
                raise ValueError("Invalid finding field type")
    corrections = value["corrections"]
    if not isinstance(corrections, list) or len(corrections) > MAX_CORRECTIONS:
        raise ValueError("Invalid corrections list")
    for correction in corrections:
        if not isinstance(correction, dict) or set(correction) != _CORRECTION_FIELDS:
            raise ValueError("Invalid correction fields")
        if type(correction["finding_id"]) is not int or correction["finding_id"] < 1:
            raise ValueError("Invalid correction finding_id")
        if not isinstance(correction["status"], str):
            raise ValueError("Invalid correction status")
    integrity = value["integrity"]
    if not isinstance(integrity, dict) or set(integrity) != {"sha256"}:
        raise ValueError("Invalid integrity manifest")
    if not isinstance(integrity["sha256"], str) or len(integrity["sha256"]) != 64:
        raise ValueError("Invalid integrity hash")
    body = {key: value[key] for key in value if key != "integrity"}
    if _canonical_hash(body) != integrity["sha256"]:
        raise ValueError("Bundle integrity check failed")


def load_bundle(path: str | Path) -> dict:
    """Load and verify a bundle file. Read-only: never writes to the store."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Refusing to import a symlink bundle")
    if not path.exists():
        raise FileNotFoundError(f"Bundle not found: {path}")
    if not path.is_file():
        raise OSError(f"Refusing to import non-regular file: {path}")
    initial = path.lstat()
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(path, flags)
    try:
        opened, named = os.fstat(fd), path.lstat()
        if (not stat.S_ISREG(opened.st_mode) or not stat.S_ISREG(named.st_mode)
                or (opened.st_dev, opened.st_ino) != (initial.st_dev, initial.st_ino)
                or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)
                or opened.st_size > MAX_BUNDLE_BYTES):
            raise ValueError("Invalid bundle file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            content = handle.read(MAX_BUNDLE_BYTES + 1)
    finally:
        os.close(fd)
    if len(content) > MAX_BUNDLE_BYTES:
        raise ValueError("Bundle exceeds 1 MiB")
    value = json.loads(content.decode("utf-8"), object_pairs_hook=_unique_object)
    _validate_bundle(value)
    return value


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="penx bundle")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--export", type=int, metavar="SESSION",
        help="Export a saved session as a bundle",
    )
    action.add_argument(
        "--import-file", metavar="FILE",
        help="Validate a bundle (read-only)",
    )
    parser.add_argument("--redact", action="store_true")
    parser.add_argument("--output", default=None)
    parser.add_argument("--report", action="store_true",
                        help="Write the standard machine report from a validated bundle")
    parser.add_argument("--format", choices=("json", "sarif"), default="json",
                        help="Machine report format for --report")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    try:
        if args.export is not None:
            from penx_app.reporting.export import fetch_session
            from penx_app.app_paths import APP_ROOT
            data = fetch_session(args.export)
            if not data.get("history"):
                print(f"[ERROR] Session {args.export} does not exist")
                return 1
            out = write_assessment_bundle(
                data, args.output or APP_ROOT / "reports", redact=args.redact,
            )
            print(f"[OK] Saved bundle: {out}")
            return 0
        bundle = load_bundle(args.import_file)
        print(
            "Valid bundle: session " + str(bundle["session"])
            + "; " + str(len(bundle["findings"])) + " findings; "
            + str(len(bundle["corrections"])) + " corrections; integrity OK."
        )
        if args.report:
            from penx_app.app_paths import APP_ROOT
            out = write_bundle_report(
                bundle, args.output or APP_ROOT / "reports", fmt=args.format,
            )
            print(f"[OK] Saved {args.format.upper()} report: {out}")
        return 0
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        print(f"[ERROR] Bundle: {exc}")
        return 2
