# Security qualification and release evidence

Proposed for #72; baseline develop 1b92580e144505e1cb25cd57dd3f7b5557f50334.
Applies to ADRs 0007–0011 and the threat model. This is a qualification
contract, not a certificate or a claim that the proposed v2 exists.

## Existing evidence and gaps

| Gate | Existing coverage | Required extension |
| --- | --- | --- |
| CI | DMD/LDC, DIP1000, consumer/store contracts, negative compile, release build | verify expected diagnostic for each negative test and positive control |
| Release Gate | six compiler versions on Ubuntu | record exact release commit and backend-specific gate evidence |
| Encrypted Vault Gate | core and POSIX tests, header fuzz target build | actual bounded fuzz execution, v1 fixtures, v2 manifest and migration tests |
| FIDO2 Vault Gate | no-hardware ABI, tests, harness build | separate physical qualification and combined-method evidence |
| Platform Gate / Linux Secret Service Gate | native integration | per-platform capability evidence, signed macOS host qualification |
| Documentation Pages | docs generation | security claims reconciled with admitted functionality |

A built fuzz target is not an executed fuzz campaign. A successful no-hardware
test is not physical authenticator qualification. A passing docs-only PR does
not qualify future cryptographic code.

## Traceability matrix

| Requirement | Required evidence | Owner |
| --- | --- | --- |
| E1/A1/A2/A3 | immutable v1 fixtures, v2 vectors, strict suite/profile admission | migration implementation |
| E2 | native and full-unlock benchmark, memory budget and contention tests | #71 |
| E3/A4 | independent composition review, factor/manifest negative tests, sanitized physical evidence | #70 |
| E4/A8 | bounded fuzz campaigns, sanitizer and deterministic regression evidence | #72 |
| E5/A9 | dependency inventory, advisory triage, provenance and release review | #72 |
| E6/A5/A6 | crash injection, stale session, rotation and rollback limitation tests | migration implementation |
| E7 | scoped lifetime tests, optimized wipe review, protected-memory capability tests | #71 |
| E8/A7 | consumer contract, no implicit downgrade/fallback, explicit recovery documentation | #70 |

## Fuzzing and sanitizers

Keep existing header target without KDF or plaintext acquisition. Add separate
bounded targets for external envelope, v2 header/manifest and authenticated
payload parser using synthetic fixtures. Separate parsing from expensive
cryptographic work; never expose real secrets to the harness. Use a reviewed
LDC/LLVM toolchain with supported sanitizer instrumentation and an actually
linked libFuzzer runner. Record compiler, flags, seed corpus revision, duration
or iteration budget, max input size, timeout, peak memory and exit status.
Fast PR gate runs deterministic corpus and bounded smoke campaign; extended
campaign runs independently on schedule or manually. Establish budgets through
measurement, with explicit timeout and resource limits. A skipped or unsupported
sanitizer run must be recorded, not silently counted as success. Validate
instrumentation with a synthetic positive control before claiming coverage.
Minimize findings into non-secret regression fixtures; route actionable
vulnerability details privately per SECURITY.md.

## Dependency and provenance policy

Inventory direct and reachable native dependencies (libsodium, libfido2,
crypto provider, libsecret, OS frameworks), compiler/DUB and CI actions.
Record actual package build, source/distribution provenance, architecture,
security backport status and ABI evidence. Review upstream releases and
security advisories, NVD/OSV and distro security trackers; an old version
number alone does not establish exposure. Review reachability, affected
configurations, mitigation and regression requirements. Unknown evidence
is explicit; never claim an automated scanner covers all native dependencies.
Pin CI actions to reviewed immutable SHAs where feasible, retain read-only
permissions and isolate untrusted inputs; do not make real tokens available
to PR jobs. Verify package archive, tag signature and source commit; record
checksums and build provenance. Do not equate signed tags with PQ signatures.

Review at each release, on dependency or threat change and at least monthly.
Record date, reviewer, sources, disposition and follow-up. This policy does
not itself install an automation. Use private reporting for undisclosed
actionable vulnerabilities.

## Release evidence checklist

- Exact commit, tag, compiler/OS/architecture matrix and workflow run URLs.
- Dependency versions/provenance and dated advisory disposition.
- Requirement-to-test mapping with pass/fail/not-run/unsupported status.
- Parser vectors, corpus and actual fuzz/sanitizer results.
- Migration failure boundaries, stable handles, rotation and recovery tests.
- KDF latency, memory pressure and concurrent resource budget evidence.
- Secret lifetime/zeroization and native memory protection capability evidence.
- Hardware model/firmware, UP/UV, backup method and protocol qualification
  where claimed; no actual secrets or sensitive captures in artifacts.
- Native OS backend qualification, including signed macOS host where claimed.
- Consumer API examples, compatibility, security limitations and release notes.
- No unresolved release-blocking finding; any exception explicitly reviewed,
  scoped and documented without weakening an advertised guarantee.

A new v2 writer or combined-factor method must not ship by default before its
own criteria pass. Existing v1 functionality remains separately qualified.
No blanket quantum-safe claim, no certification, no promise against a
compromised OS. Local workspace documents unavailable in this review.

## Implementation handoff

Track the following dependency order in separate implementation issues:
legacy fixtures and registry; bounded KDF and memory work; canonical v2
codec and authenticated manifest; migration and rotation; combined factors;
security testing and provenance; final release qualification. Keep #70,
#71 and #72 open until their actual evidence is accepted.
