#!/usr/bin/env python3
"""Read pinned upstream lockfiles and query OSV. Never install npm packages."""
import datetime
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

def request(url, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={
        "User-Agent": "credentials-d-advisory-qualification",
        "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as response:
        if not response.geturl().startswith("https://"):
            raise RuntimeError("Non-HTTPS response")
        raw = response.read(32 * 1024 * 1024 + 1)
    if len(raw) > 32 * 1024 * 1024:
        raise RuntimeError("Response too large")
    return raw

def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=False)
    root = Path(__file__).resolve().parents[1]
    pins = set()
    for path in sorted((root / ".github/workflows").glob("*.y*ml")):
        for line in path.read_text().splitlines():
            match = re.match(r"\s*(?:-\s+)?uses:\s+([^\s#]+)", line)
            if match:
                value = match[1]
                parsed = re.fullmatch(r"(actions/[a-z-]+)@([a-f0-9]{40})", value)
                if not parsed:
                    raise RuntimeError("Unexpected action reference: " + value)
                pins.add(parsed.groups())
    if not pins:
        raise RuntimeError("No actions found")
    inventory = []
    packages = set()
    for repo, sha in sorted(pins):
        url = f"https://raw.githubusercontent.com/{repo}/{sha}/package-lock.json"
        raw = request(url)
        (out / (repo.split("/")[1] + "-" + sha + ".lock.json")).write_bytes(raw)
        lock = json.loads(raw)
        if lock.get("lockfileVersion") not in (2, 3) or not lock.get("packages"):
            raise RuntimeError("Unsupported lockfile: " + repo)
        deps = []
        for path, entry in sorted(lock["packages"].items()):
            if not path or entry.get("dev"):
                continue
            name = entry.get("name") or path.rsplit("node_modules/", 1)[-1]
            version = entry.get("version")
            if not name or not version or entry.get("link"):
                raise RuntimeError("Unknown runtime package: " + path)
            deps.append({"path": path, "name": name, "version": version})
            packages.add((name, version))
        inventory.append({"action": repo, "sha": sha, "source": url,
                          "lock_sha256": hashlib.sha256(raw).hexdigest(),
                          "dependencies": deps})
    findings = []
    ordered = sorted(packages)
    for start in range(0, len(ordered), 50):
        batch = ordered[start:start+50]
        queries = [{"package":{"ecosystem":"npm","name":name},"version":version}
                   for name, version in batch]
        raw = request("https://api.osv.dev/v1/querybatch", {"queries":queries})
        (out / f"osv-batch-{start:04d}.json").write_bytes(raw)
        results = json.loads(raw)["results"]
        if len(results) != len(batch):
            raise RuntimeError("Incomplete OSV response")
        for (name, version), result in zip(batch, results):
            if result.get("next_page_token"):
                raise RuntimeError("Paginated result requires further review")
            for vuln in result.get("vulns", []):
                findings.append({"name":name,"version":version,"id":vuln["id"],
                                 "modified":vuln.get("modified")})
    report = {"schema":1,"queried_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "scope":"non-dev upstream lockfile entries; not actual bundle SBOM or exploitability assessment",
              "actions":inventory,"unique_versions":len(ordered),"findings":findings}
    (out / "report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(f"Actions: {len(inventory)}; unique package versions: {len(ordered)}; advisory matches: {len(findings)}")
    for item in findings:
        print(item["name"],item["version"],item["id"])
    print("Inventory completed; findings require disposition, not automatic security clearance.")

if __name__ == "__main__":
    main()
