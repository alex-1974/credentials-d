#!/usr/bin/env python3
"""Verify a downloaded LDC archive against reviewed release metadata.
Never extract or execute an archive before this check succeeds.
"""
import argparse
import hashlib
import hmac
import json
import re
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("compiler")
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    manifest = json.loads(Path(__file__).with_name(
        "ldc-linux-release-digests.json").read_text(encoding="utf-8"))
    if manifest["schema"] != 1:
        raise SystemExit("Unsupported manifest schema")
    entries = [e for e in manifest["entries"]
               if e["compiler"] == args.compiler and e["platform"] == "linux-x86_64"]
    if len(entries) != 1:
        raise SystemExit("Missing or ambiguous compiler digest")
    expected = entries[0]["sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise SystemExit("Invalid manifest digest")
    with args.archive.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise SystemExit("Archive digest mismatch")
    print(f"Verified {args.compiler} linux-x86_64 SHA-256 {actual}")


if __name__ == "__main__":
    main()
