"""Nuclei template policy CLI (PX-307).

Pin a vetted Nuclei template set and verify that the on-disk set still matches
the pinned manifest. No network, no scan, no external command execution.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from penx_app.scanners.native_web_scanners import (
    pin_nuclei_templates,
    verify_nuclei_template_manifest,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="penx nuclei",
        description="Pin and verify the Nuclei template set before scans",
    )
    sub = parser.add_subparsers(dest="action", required=True)
    pin = sub.add_parser("pin", help="Pin the Nuclei template set in a directory")
    pin.add_argument("directory", help="Directory containing the Nuclei templates")
    pin.add_argument("--version", default=None,
                     help="Optional version label for the pinned set")
    pin.add_argument("--allow-intrusive-methods", action="store_true",
                     help="Explicitly consent to templates with intrusive HTTP "
                          "methods (POST/PUT/DELETE/PATCH); the count is recorded "
                          "in the manifest")
    verify = sub.add_parser("verify", help="Verify a pinned Nuclei template set")
    verify.add_argument("directory", help="Directory containing the Nuclei templates")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 2

    if args.action == "pin":
        try:
            manifest = pin_nuclei_templates(Path(args.directory), version=args.version,
                                            allow_intrusive_methods=args.allow_intrusive_methods)
        except (ValueError, OSError) as exc:
            print(f"[!] Nuclei template pin failed: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(manifest, indent=2, sort_keys=True))
        return 0

    if args.action == "verify":
        verified, note = verify_nuclei_template_manifest(Path(args.directory))
        if not verified:
            print(json.dumps({"status": "unverified", "reason": note}, sort_keys=True))
            return 2
        print(json.dumps({"status": "verified", "reason": note}, sort_keys=True))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
