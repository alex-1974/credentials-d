#!/usr/bin/env python3
"""Capture observed Debian/Ubuntu package and toolchain evidence, not an SBOM."""
import argparse
import datetime
import json
import hashlib
import re
import os
import platform
import subprocess
from pathlib import Path


def run(*args):
    return subprocess.check_output(args, text=True, timeout=60).strip()


def parse_package_owners(output):
    """Parse dpkg-query -S ownership records, excluding diversion metadata."""
    owners = set()
    for line in output.splitlines():
        if line.startswith(("diversion by ", "local diversion ")):
            continue
        names, separator, filename = line.partition(": ")
        if not separator or not filename.startswith("/"):
            raise ValueError(f"Unexpected dpkg ownership record: {line}")
        for name in names.split(", "):
            if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]+(?::[a-z0-9][a-z0-9-]*)?", name):
                raise ValueError(f"Invalid dpkg package owner: {name}")
            owners.add(name)
    return owners


def symbol_evidence(path):
    """Observe static/dynamic ELF symbol records, not runtime reachability."""
    path = path.resolve(strict=True)
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"sha256": digest,
            "dynamic_section": run("readelf", "-dW", str(path)),
            "symbol_tables": run("readelf", "-Ws", str(path)),
            "symbol_versions": run("readelf", "-VW", str(path))}


def linked_evidence(binary):
    # Only use ldd on locally built qualification executables, never user inputs.
    binary = binary.resolve(strict=True)
    with binary.open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            raise SystemExit(f"Not an ELF executable: {binary}")
    output = run("ldd", str(binary))
    if "not found" in output:
        raise SystemExit(f"Unresolved library: {output}")
    libraries = []
    for line in output.splitlines():
        match = re.search(r"(?:=>\s+|^\s*)(/\S+)\s+\(", line)
        if not match:
            continue
        path = Path(match.group(1))
        resolved = path.resolve(strict=True)
        owners = set()
        candidates = {str(path), str(resolved)}
        for candidate in tuple(candidates):
            if candidate.startswith("/usr/lib/"):
                candidates.add(candidate[4:])
            elif candidate.startswith("/lib/"):
                candidates.add("/usr" + candidate)
        for candidate in sorted(candidates):
            result = subprocess.run(["dpkg-query", "-S", candidate], text=True,
                                    capture_output=True, timeout=30,
                                    env={**os.environ, "LC_ALL": "C"})
            if result.returncode == 0:
                owners.update(parse_package_owners(result.stdout))
        libraries.append({"loader_path": str(path), "resolved_path": str(resolved),
                          "package_owners": sorted(owners),
                          "elf": symbol_evidence(resolved)})
    if not libraries:
        raise SystemExit("No resolved shared libraries found")
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"binary": str(binary), "sha256": digest, "ldd": output, "libraries": libraries,
            "elf": symbol_evidence(binary)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--require", action="append", default=[])
    parser.add_argument("--binary", action="append", type=Path, default=[])
    args = parser.parse_args()
    packages = []
    for line in run("dpkg-query", "-W", "-f",
                    "${binary:Package}\\t${Version}\\t${Architecture}\\t${source:Package}\\t${source:Version}\\t${db:Status-Status}\\n").splitlines():
        name, version, arch, source, source_version, status = line.split("\t")
        if status == "installed":
            if not source or not source_version:
                raise SystemExit(f"Missing source package metadata: {name}")
            packages.append({"name": name, "version": version, "architecture": arch,
                             "source_package": source, "source_version": source_version})
    names = {p["name"].split(":")[0] for p in packages}
    missing = set(args.require) - names
    if missing:
        raise SystemExit("Required packages absent: " + ", ".join(sorted(missing)))
    evidence = {
        "schema": 3,
        "scope": "installed packages, optional ELF loader resolution and symbol records; not a full SBOM or reachability proof",
        "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "commit": run("git", "rev-parse", "HEAD"),
        "platform": platform.platform(),
        "os_release": platform.freedesktop_os_release(),
        "runner_image": os.environ.get("ImageOS"),
        "runner_image_version": os.environ.get("ImageVersion"),
        "compiler": run(os.environ["DC"], "--version"),
        "dub": run("dub", "--version"),
        "linked_executables": [linked_evidence(binary) for binary in args.binary],
        "required_packages": sorted(set(args.require)),
        "installed_packages": sorted(packages, key=lambda p: (p["name"], p["architecture"])),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
