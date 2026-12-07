#!/usr/bin/env python3
"""Verify native LDC archives without extracting or executing them."""
import argparse
import hashlib
import hmac
import json
import re
from pathlib import Path

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=("windows-x64", "osx-x86_64"))
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    manifest = json.loads(Path(__file__).with_name(
        "ldc-native-release-digests.json").read_text(encoding="utf-8"))
    if manifest["schema"] != 1:
        raise SystemExit("Unsupported manifest schema")
    entries = [e for e in manifest["entries"]
               if e["compiler"] == "ldc-1.41.0" and e["platform"] == args.platform]
    if len(entries) != 1:
        raise SystemExit("Missing or ambiguous compiler digest")
    expected = entries[0]["sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise SystemExit("Invalid manifest digest")
    with args.archive.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise SystemExit("Archive digest mismatch")
    if args.archive.stat().st_size != entries[0]["size"]:
        raise SystemExit("Archive size mismatch")
    print(f"Verified ldc-1.41.0 {args.platform} SHA-256 {actual}")

if __name__ == "__main__":
    main()
