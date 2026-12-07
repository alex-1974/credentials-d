#!/usr/bin/env python3
"""Regression tests for distro-specific vendor fix extraction."""
import runpy
import unittest
from pathlib import Path

fixed = runpy.run_path(str(Path(__file__).with_name("native-advisory-inventory.py")))["fixed_source_versions"]

def affected(name="glibc", ecosystem="Ubuntu:24.04:LTS", kind="ECOSYSTEM", events=None):
    return {"package":{"name":name,"ecosystem":ecosystem},
            "ranges":[{"type":kind,"events":events if events is not None else
                       [{"introduced":"0"},{"fixed":"2.39-0ubuntu8.13"}]}]}

class FixedVersions(unittest.TestCase):
    def test_exact_source(self):
        self.assertEqual(fixed({"affected":[affected()]}, "glibc"), ["2.39-0ubuntu8.13"])
    def test_other_distribution(self):
        self.assertEqual(fixed({"affected":[affected(ecosystem="Ubuntu:22.04:LTS")]}, "glibc"), [])
    def test_other_package(self):
        self.assertEqual(fixed({"affected":[affected(name="openssl")]}, "glibc"), [])
    def test_other_range_type(self):
        self.assertEqual(fixed({"affected":[affected(kind="SEMVER")]}, "glibc"), [])
    def test_no_fix(self):
        self.assertEqual(fixed({"affected":[affected(events=[{"introduced":"0"}])]}, "glibc"), [])
    def test_multiple_ranges_deduplicated(self):
        self.assertEqual(fixed({"affected":[affected(),affected()]}, "glibc"), ["2.39-0ubuntu8.13"])

if __name__ == "__main__":
    unittest.main()
