#!/usr/bin/env python3
"""Regression tests for package ownership parsing."""
import runpy
import unittest
from pathlib import Path

parse = runpy.run_path(str(Path(__file__).with_name("dependency-inventory.py")))["parse_package_owners"]

class OwnershipTests(unittest.TestCase):
    def test_diverted_loader(self):
        self.assertEqual(parse("diversion by libc6 from: /lib64/ld-linux-x86-64.so.2\n"
                               "diversion by libc6 to: /lib64/ld-linux-x86-64.so.2.usr-is-merged\n"
                               "libc6:amd64: /lib64/ld-linux-x86-64.so.2\n"), {"libc6:amd64"})
    def test_multiple_owners(self):
        self.assertEqual(parse("libfoo:amd64, libbar: /usr/lib/foo.so\n"), {"libfoo:amd64", "libbar"})
    def test_local_diversion_only(self):
        self.assertEqual(parse("local diversion from: /lib/foo\nlocal diversion to: /lib/bar\n"), set())
    def test_unrecognized_record(self):
        with self.assertRaises(ValueError):
            parse("unexpected text: /lib/foo")
    def test_empty(self):
        self.assertEqual(parse(""), set())

if __name__ == "__main__":
    unittest.main()
