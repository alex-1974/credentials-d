#!/usr/bin/env python3
"""Exercise the actual verifier CLI with isolated, synthetic manifests."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class ArchiveVerifierTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.script = self.root / "verify-ldc-archive.py"
        shutil.copyfile(Path(__file__).with_name(self.script.name), self.script)
        self.archive = self.root / "synthetic.tar.xz"
        self.archive.write_bytes(b"synthetic archive bytes")
        self.entry = {
            "compiler": "ldc-test",
            "platform": "linux-x86_64",
            "sha256": hashlib.sha256(self.archive.read_bytes()).hexdigest(),
        }

    def invoke(self, entries=None, schema=1, compiler="ldc-test"):
        manifest = {"schema": schema, "entries": [self.entry] if entries is None else entries}
        (self.root / "ldc-linux-release-digests.json").write_text(json.dumps(manifest), encoding="utf-8")
        return subprocess.run([sys.executable, str(self.script), compiler, str(self.archive)],
                              capture_output=True, text=True, timeout=10)

    def rejected(self, result, expected):
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(expected, result.stderr)
        self.assertNotIn("Verified ", result.stdout)

    def test_correct_archive(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Verified ldc-test", result.stdout)

    def test_modified_archive(self):
        self.archive.write_bytes(b"modified")
        self.rejected(self.invoke(), "Archive digest mismatch")

    def test_unknown_compiler(self):
        self.rejected(self.invoke(compiler="unknown"), "Missing or ambiguous compiler digest")

    def test_duplicate_entry(self):
        self.rejected(self.invoke(entries=[self.entry, self.entry]), "Missing or ambiguous compiler digest")

    def test_invalid_digest(self):
        self.entry["sha256"] = "0" * 63
        self.rejected(self.invoke(), "Invalid manifest digest")

    def test_wrong_platform(self):
        self.entry["platform"] = "windows-x86_64"
        self.rejected(self.invoke(), "Missing or ambiguous compiler digest")

    def test_unknown_schema(self):
        self.rejected(self.invoke(schema=2), "Unsupported manifest schema")

    def test_missing_archive(self):
        self.archive.unlink()
        self.rejected(self.invoke(), "FileNotFoundError")


if __name__ == "__main__":
    unittest.main(verbosity=2)
