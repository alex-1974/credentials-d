# Critical Action advisory review — 2026-12-07

Evidence: PR #110, run 47896339604, artifact 16094552245, ZIP SHA256 4b7a584acd50f258c9e6f956a05ab5cc55983ffff710d3715e5cc259e95deda5. Verified ZIP and report read directly.

All three remain OPEN; no risk acceptance.

- GHSA-fjxv-7rqg-78g4 / CVE-2025-7783: form-data 4.0.0, deploy-pages d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e. Reviewed src/internal/api-client.js: direct deployment and status calls use Octokit JSON, artifact lookup uses DefaultArtifactClient.listArtifacts. Transitive multipart reachability not established. Deployment job has pages/id-token write and does not receive signing secrets.
- GHSA-ghv9-86vm-4v8m / CVE-2026-137199: cross-spawn 7.0.6, upload-artifact cf430e030ddbb5b0abf93d22962f4752f3646cd9 and download-artifact 9000827ccba6bdab643e8b6fd33ac0654aef8333. Windows batch execution prerequisite. Reviewed src/upload/upload-artifact.ts and src/download-artifact.ts; no direct batch execution there. Windows upload still in scope, download runs on Ubuntu. Transitive bundle call paths not established.
- GHSA-m7jm-9gc2-mpf2 / CVE-2026-25896: fast-xml-parser 5.3.4, download-artifact 9000827ccba6bdab643e8b6fd33ac0654aef8333. Direct source uses same-run artifact list/download, no direct XML parsing. SDK XML/error handling still needs examination.

Signing workflow hardening: disable persisted checkout token, bound job duration, strict base64 decoding, remove imported P12 immediately, preserve/restore search-list arguments without shell splitting, require exactly one usable identity. Manual signed-host qualification still outstanding. These controls are defense in depth, not remediation of the three advisories.
