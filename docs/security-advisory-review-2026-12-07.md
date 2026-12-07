# Advisory review — 2026-12-07

Scope: initial targeted review of recorded dependency versions, not exhaustive clearance.

| Component | Advisory | Disposition |
|---|---|---|
| libsodium 1.0.18-1ubuntu0.24.04.1 | [USN-7949-1](https://ubuntu.com/security/notices/USN-7949-1) | Observed development package matches Noble fix; confirm candidate runtime package. |
| libfido2 1.14.0-1build3 | [CVE-2026-40947](https://ubuntu.com/security/CVE-2026-40947) | Noble not affected; other distributions require separate review. |
| setup-dlang lockfile undici 5.29.0 | [GHSA-2m5v-pch6-74hx](https://github.com/advisories/GHSA-2m5v-pch6-74hx) | Affected version range; high severity. Actual exposure requires function-valued TLS options through Agent; bundle/call-path applicability not established. Upgrade or eliminate dependency on affected execution paths. |
| setup-dlang lockfile qs 6.15.1 | [GHSA-q8mj-m7cp-5q26](https://osv.dev/vulnerability/GHSA-q8mj-m7cp-5q26) | Affected version range; moderate severity. Requires non-default comma and encodeValuesOnly options with null/undefined array entries. Actual bundle/call-path exposure not established. |

PR #100 removes setup-dlang from Linux Release Gate, not from all qualification workflows. Do not equate lockfile matches with demonstrated exploitability, or absence from one workflow with repository-wide remediation. No risk acceptance is implied.

## Remaining release blockers

- Enumerate and audit runtime dependencies of all pinned action bundles, including setup-dlang in the remaining workflows.
- Review candidate package and ELF evidence against distribution advisories, including transitive native dependencies and secret-service daemon.
- Review compiler, runtime, DUB and OS vendor advisories.
- Record evidence and disposition for applicable findings; unknowns remain open.
- Recheck at release candidate date; no automatic closure based on green CI.

The GitHub global advisory API was not accessible through the repository connector. Targeted public advisory lookups were used instead; they do not establish completeness.
