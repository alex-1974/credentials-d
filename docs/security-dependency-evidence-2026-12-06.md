# Security dependency evidence — 2026-12-06

Scope: initial inventory for #84, not an exhaustive vulnerability clearance or SBOM.
Evidence baseline: PR #94, head 74d809f25ff96da33f9d94390d105eb176fc07bb.
Repeat at each release candidate and after changing a dependency or runner.

## Observed Linux dependencies

| Component | Observed Ubuntu 24.04 package | Evidence |
| --- | --- | --- |
| libsodium-dev | 1.0.18-1ubuntu0.24.04.1 | [Encrypted Vault Gate](https://github.com/alex-1974/credentials-d/actions/runs/47627489556/job/146012170138) |
| libfido2-dev | 1.14.0-1build3 | [FIDO2 Vault Gate](https://github.com/alex-1974/credentials-d/actions/runs/47627489603/job/146012170299) |
| libsecret-1-dev and libsecret-1-0 | 0.21.4-1build3 | [Linux Secret Service Gate](https://github.com/alex-1974/credentials-d/actions/runs/47627489589/job/146012170458) |

Development package observations do not substitute for checking installed runtime packages or resolved shared objects. Capture dpkg-query package versions and dependency closure and actual linked libraries on the exact candidate runner. Record architecture and distribution. The root package has no mandatory libsodium/libfido2 dependency.

## Initial advisory triage

- [CVE-2025-69277](https://ubuntu.com/security/CVE-2025-69277), [USN-7949-1](https://ubuntu.com/security/notices/USN-7949-1): Noble fix is libsodium23 1.0.18-1ubuntu0.24.04.1, consistent with the observed development package. Confirm installed runtime package before release. Issue concerns Ed25519 point validation; do not infer general cryptographic clearance.
- [CVE-2026-40947](https://ubuntu.com/security/CVE-2026-40947): Ubuntu lists Noble libfido2 as not affected by the unintended DLL search path issue. Do not extrapolate to other operating systems or independently distributed binaries.
- libsecret: exhaustive advisory lookup pending; no claim of absence of vulnerabilities.

## Other trust dependencies

- DMD/LDC, Phobos, DRuntime and DUB: compiler matrix and observed DUB 1.40.0. Record exact versions, distribution/download provenance, runtime library and toolchain advisories.
- DDOX: documentation build dependency; capture resolved version and dependencies separately.
- Windows Credential Manager and BCrypt; Apple Security framework and Data Protection Keychain: OS-managed trust boundary. Capture OS build, patch state and vendor advisories. Signed macOS host qualification remains #22.
- Linux Secret Service depends on the selected daemon and session bus, plus native library dependencies; enumerate actual resolved runtime dependencies.
- GitHub Actions: direct references pinned by #93/#94. Review upstream action manifests at pinned commits, nested actions and downloaded executables separately. Pinning does not prove source integrity or vulnerability absence.
- Ubuntu runner image and package repositories are mutable; record actual image and package versions. Do not confuse observed CI state with all consumer installations.

## Release evidence policy

For every relevant component record source, exact version or SHA, architecture/platform, direct/transitive role, advisory source and review date, applicability and disposition. Use vendor/distribution advisory status for backported fixes; do not compare only upstream version strings. Unknown or unresolved applicable findings require explicit review before release. No automatic release on a green build alone.

Pending: full linked-library inventory, transitive action inspection, full advisory review, machine-readable evidence capture, candidate-specific requalification.
