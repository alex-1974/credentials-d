#!/usr/bin/env python3
"""Query Ubuntu OSV source-package versions from schema-3 qualification evidence."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import urllib.request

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
    report = {"schema":1,"queried_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "ecosystem":"Ubuntu:24.04:LTS","inventory_sha256":hashlib.sha256(raw).hexdigest(),
        "inventory_commit":evidence["commit"],
        "scope":"required packages and resolved ELF owners only; excludes unobserved dlopen dependencies, compiler archives and daemon transitive dependencies",
        "sources":[{"name":n,"version":v,"binary_packages":sorted(sources[(n,v)])} for n,v in ordered],
        "findings":findings}
    (args.output / "report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(f"Native source versions: {len(ordered)}; advisory matches: {len(findings)}")
    for item in findings:
        print(item["source_package"],item["source_version"],item["id"])

if __name__ == "__main__":
    main()
