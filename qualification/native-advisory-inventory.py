#!/usr/bin/env python3
"""Query Ubuntu OSV source-package versions from schema-3 qualification evidence."""
import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
import urllib.request

def fixed_source_versions(advisory, source):
    """Return vendor-reported fixes for the exact Ubuntu ecosystem and source."""
    fixed = set()
    for affected in advisory.get("affected", []):
        package = affected.get("package", {})
        if package.get("ecosystem") != "Ubuntu:24.04:LTS" or package.get("name") != source:
            continue
        for affected_range in affected.get("ranges", []):
            if affected_range.get("type") == "ECOSYSTEM":
                fixed.update(event["fixed"] for event in affected_range.get("events", []) if "fixed" in event)
    return sorted(fixed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    raw = args.inventory.read_bytes()
    evidence = json.loads(raw)
    if evidence.get("schema") != 3:
        raise SystemExit("Require schema 3 inventory")
    os_release = evidence["os_release"]
    if os_release.get("ID") != "ubuntu" or os_release.get("VERSION_ID") != "24.04":
        raise SystemExit("Only Ubuntu 24.04 LTS is qualified")
    packages = evidence["installed_packages"]
    selected = set(evidence["required_packages"])
    for executable in evidence["linked_executables"]:
        for lib in executable["libraries"]:
            if not lib["package_owners"]:
                raise SystemExit("Unmapped ELF dependency: " + lib["resolved_path"])
            selected.update(lib["package_owners"])
    if not selected:
        raise SystemExit("No selected packages")
    sources = {}
    for name in sorted(selected):
        matches = [p for p in packages if p["name"] == name or
                   (":" not in name and p["name"].split(":")[0] == name)]
        if not matches:
            raise SystemExit("Missing installed package: " + name)
        for p in matches:
            key = (p["source_package"], p["source_version"])
            sources.setdefault(key, set()).add(p["name"])
    args.output.mkdir(parents=True, exist_ok=False)
    ordered = sorted(sources)
    findings = []
    for start in range(0, len(ordered), 50):
        batch = ordered[start:start+50]
        queries = [{"package":{"name": name, "ecosystem":"Ubuntu:24.04:LTS"},
                    "version": version} for name, version in batch]
        request = urllib.request.Request("https://api.osv.dev/v1/querybatch",
            data=json.dumps({"queries":queries}).encode(),
            headers={"Content-Type":"application/json","User-Agent":"credentials-d-native-advisory"})
        with urllib.request.urlopen(request, timeout=60) as response:
            result = response.read(16 * 1024 * 1024 + 1)
        if len(result) > 16 * 1024 * 1024:
            raise SystemExit("OSV response too large")
        (args.output / f"batch-{start:04d}.json").write_bytes(result)
        results = json.loads(result)["results"]
        if len(results) != len(batch):
            raise SystemExit("Incomplete OSV response")
        for (name, version), item in zip(batch, results):
            if item.get("next_page_token"):
                raise SystemExit("Paginated result requires further review")
            for vuln in item.get("vulns", []):
                findings.append({"source_package":name, "source_version":version,
                    "binary_packages":sorted(sources[(name,version)]),
                    "id":vuln["id"], "modified":vuln.get("modified"),
                    "disposition":"unreviewed"})
    # Observe available binary upgrades without changing the qualified host.
    candidates = {}
    for package in sorted({p for names in sources.values() for p in names}):
        policy = subprocess.check_output(["apt-cache", "policy", package],
            text=True, timeout=30, env={**os.environ, "LC_ALL":"C"})
        installed = re.search(r"^\s*Installed:\s*(\S+)", policy, re.M)
        candidate = re.search(r"^\s*Candidate:\s*(\S+)", policy, re.M)
        if not installed or not candidate or installed[1] == "(none)":
            raise SystemExit("Missing APT policy for " + package)
        versions = {p["version"] for p in packages if p["name"] == package}
        if versions != {installed[1]}:
            raise SystemExit("APT installed version differs from inventory: " + package)
        upgrade = candidate[1] != "(none)" and subprocess.run(
            ["dpkg", "--compare-versions", candidate[1], "gt", installed[1]],
            check=False).returncode == 0
        candidates[package] = {"installed":installed[1], "candidate":candidate[1],
                              "upgrade_available":upgrade, "policy":policy}
        if upgrade:
            print("APT upgrade available:", package, installed[1], "->", candidate[1])
    # Record vendor details and fixed source versions; never infer a binary fix
    # merely from a higher candidate version.
    details = {}
    detail_dir = args.output / "advisories"
    detail_dir.mkdir()
    for advisory_id in sorted({item["id"] for item in findings}):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", advisory_id):
            raise SystemExit("Invalid advisory ID")
        with urllib.request.urlopen("https://api.osv.dev/v1/vulns/" + advisory_id,
                                    timeout=60) as response:
            data = response.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise SystemExit("Advisory response too large")
        advisory = json.loads(data)
        if advisory.get("id") != advisory_id:
            raise SystemExit("Advisory identity mismatch")
        (detail_dir / (advisory_id + ".json")).write_bytes(data)
        details[advisory_id] = {"summary":advisory.get("summary"),
            "severity":advisory.get("severity", []),
            "database_specific":advisory.get("database_specific", {}),
            "aliases":advisory.get("aliases", []),
            "withdrawn":advisory.get("withdrawn"),
            "sha256":hashlib.sha256(data).hexdigest()}
        for item in findings:
            if item["id"] != advisory_id:
                continue
            fixed = fixed_source_versions(advisory, item["source_package"])
            item["reported_fixed_source_versions"] = sorted(fixed)
            print("Vendor fixed source versions:", item["source_package"], advisory_id,
                  ", ".join(sorted(fixed)) or "not reported")
    print("Selected binary packages with available upgrades:",
          sum(p["upgrade_available"] for p in candidates.values()))
    report = {"schema":2,"queried_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "ecosystem":"Ubuntu:24.04:LTS","inventory_sha256":hashlib.sha256(raw).hexdigest(),
        "inventory_commit":evidence["commit"],
        "scope":"required packages and resolved ELF owners only; excludes unobserved dlopen dependencies, compiler archives and daemon transitive dependencies",
        "sources":[{"name":n,"version":v,"binary_packages":sorted(sources[(n,v)])} for n,v in ordered],
        "findings":findings,"advisories":details,"apt_candidates":candidates}
    (args.output / "report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(f"Native source versions: {len(ordered)}; advisory matches: {len(findings)}")
    for item in findings:
        print(item["source_package"],item["source_version"],item["id"])

if __name__ == "__main__":
    main()
