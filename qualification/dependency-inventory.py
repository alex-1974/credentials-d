#!/usr/bin/env python3
"""Capture observed Debian/Ubuntu package and toolchain evidence, not an SBOM."""
import argparse
import datetime
import json
import os
import platform
import subprocess
from pathlib import Path


def run(*args):
    return subprocess.check_output(args, text=True, timeout=60).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--require", action="append", default=[])
    args = parser.parse_args()
    packages = []
    for line in run("dpkg-query", "-W", "-f",
                    "${binary:Package}\\t${Version}\\t${Architecture}\\t${db:Status-Status}\\n").splitlines():
        name, version, arch, status = line.split("\t")
        if status == "installed":
            packages.append({"name": name, "version": version, "architecture": arch})
    names = {p["name"].split(":")[0] for p in packages}
    missing = set(args.require) - names
    if missing:
        raise SystemExit("Required packages absent: " + ", ".join(sorted(missing)))
    evidence = {
        "schema": 1,
        "scope": "installed package inventory; not linked dependency graph or advisory clearance",
        "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "commit": run("git", "rev-parse", "HEAD"),
        "platform": platform.platform(),
        "os_release": platform.freedesktop_os_release(),
        "runner_image": os.environ.get("ImageOS"),
        "runner_image_version": os.environ.get("ImageVersion"),
        "compiler": run(os.environ["DC"], "--version"),
        "dub": run("dub", "--version"),
        "required_packages": sorted(set(args.require)),
        "installed_packages": sorted(packages, key=lambda p: (p["name"], p["architecture"])),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
