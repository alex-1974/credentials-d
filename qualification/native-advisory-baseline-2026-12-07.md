# Native advisory baseline — 2026-12-07

Candidate evidence: PR #112 head a2a67d7428022f873d579d97baaf01af666d9182, merged as 7fe0b4cab90f6b12e9f14fb44fa19e4cca64042f. All 14 workflows passed; this means inventory execution passed, not security clearance.

## Observed findings

32 distinct source/version/advisory matches, deduplicated across compiler jobs. USNs may overlap CVEs. The following is a transcription of actual job logs, not an independently validated assessment of each upstream advisory.

| Source | Ubuntu version | Advisory | Observed backend | Disposition |
|---|---|---|---|---|
| dbus | 1.14.10-4ubuntu4.1 | UBUNTU-CVE-2026-120749 | Secret Service | OPEN |
| dbus | 1.14.10-4ubuntu4.1 | UBUNTU-CVE-2026-128886 | Secret Service | OPEN |
| dbus | 1.14.10-4ubuntu4.1 | UBUNTU-CVE-2026-128987 | Secret Service | OPEN |
| gcc-14 | 14.2.0-4ubuntu2~24.04.1 | UBUNTU-CVE-2026-102010 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| gcc-14 | 14.2.0-4ubuntu2~24.04.1 | UBUNTU-CVE-2026-114690 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| gcc-14 | 14.2.0-4ubuntu2~24.04.1 | UBUNTU-CVE-2026-114691 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| gcc-14 | 14.2.0-4ubuntu2~24.04.1 | UBUNTU-CVE-2026-115455 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| gcc-14 | 14.2.0-4ubuntu2~24.04.1 | UBUNTU-CVE-2026-115456 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| gcc-14 | 14.2.0-4ubuntu2~24.04.1 | UBUNTU-CVE-2026-125709 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| glib2.0 | 2.80.0-6ubuntu3.10 | UBUNTU-CVE-2026-139844 | Secret Service | OPEN |
| glib2.0 | 2.80.0-6ubuntu3.10 | UBUNTU-CVE-2026-140063 | Secret Service | OPEN |
| glib2.0 | 2.80.0-6ubuntu3.10 | UBUNTU-CVE-2026-140124 | Secret Service | OPEN |
| glib2.0 | 2.80.0-6ubuntu3.10 | UBUNTU-CVE-2026-86469 | Secret Service | OPEN |
| glibc | 2.39-0ubuntu8.12 | UBUNTU-CVE-2016-20013 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| glibc | 2.39-0ubuntu8.12 | UBUNTU-CVE-2026-100290 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| glibc | 2.39-0ubuntu8.12 | UBUNTU-CVE-2026-115819 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| glibc | 2.39-0ubuntu8.12 | UBUNTU-CVE-2026-121757 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| glibc | 2.39-0ubuntu8.12 | UBUNTU-CVE-2026-121758 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| glibc | 2.39-0ubuntu8.12 | UBUNTU-CVE-2026-124024 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| glibc | 2.39-0ubuntu8.12 | UBUNTU-CVE-2026-126765 | FIDO2 Vault, Secret Service, Vault Core | OPEN |
| openssl | 3.0.13-0ubuntu3.16 | UBUNTU-CVE-2026-107493 | FIDO2 Vault | REMEDIATED IN UBUNTU CI (#115) |
| openssl | 3.0.13-0ubuntu3.16 | UBUNTU-CVE-2026-107496 | FIDO2 Vault | REMEDIATED IN UBUNTU CI (#115) |
| openssl | 3.0.13-0ubuntu3.16 | UBUNTU-CVE-2026-120665 | FIDO2 Vault | OPEN |
| openssl | 3.0.13-0ubuntu3.16 | UBUNTU-CVE-2026-120666 | FIDO2 Vault | OPEN |
| openssl | 3.0.13-0ubuntu3.16 | UBUNTU-CVE-2026-121481 | FIDO2 Vault | OPEN |
| openssl | 3.0.13-0ubuntu3.16 | UBUNTU-CVE-2026-121482 | FIDO2 Vault | REMEDIATED IN UBUNTU CI (#115) |
| openssl | 3.0.13-0ubuntu3.16 | UBUNTU-CVE-2026-84786 | FIDO2 Vault | REMEDIATED IN UBUNTU CI (#115) |
| openssl | 3.0.13-0ubuntu3.16 | UBUNTU-CVE-2026-95690 | FIDO2 Vault | OPEN |
| openssl | 3.0.13-0ubuntu3.16 | USN-9466-1 | FIDO2 Vault | REMEDIATED IN UBUNTU CI (#115) |
| systemd | 255.4-1ubuntu8.19 | UBUNTU-CVE-2026-121876 | FIDO2 Vault | OPEN |
| systemd | 255.4-1ubuntu8.19 | UBUNTU-CVE-2026-40228 | FIDO2 Vault | OPEN |
| util-linux | 2.39.3-9ubuntu6.7 | UBUNTU-CVE-2026-78410 | Secret Service | OPEN |

## Remediation update — 2026-12-08

PR #115 merged as 91d111a33a459e7c5f6d772c235a7185bc2a4b6a. Both FIDO2 jobs in run 47944411472 reported libssl3t64 3.0.13-0ubuntu3.18, 9 source versions, 19 matches and the successful targeted advisory absence check. Five baseline IDs above were removed; four OpenSSL CVE IDs remain. This is Ubuntu CI remediation only, not a consumer-wide guarantee. The baseline versions remain historical. 27 baseline IDs remain open.

- [LDC job](https://github.com/alex-1974/credentials-d/actions/runs/47944411472/job/147065987038)
- [DMD job](https://github.com/alex-1974/credentials-d/actions/runs/47944411472/job/147065987297)
- DMD artifact 16116446406, SHA256 892707c014207a07f3008666ff6710dd4a6302ae89a36e71f7bef65f8607b897
- LDC artifact 16114863518, SHA256 1ae97dc597679daf4c45165b98d4f291106e92a9181a7af75b780174611dbb89

Artifact metadata and job logs verified; archive contents not independently inspected. Other findings remain OPEN. No exception granted.

## Evidence

- [FIDO2 Vault / ldc-1.41.0](https://github.com/alex-1974/credentials-d/actions/runs/47908332692/job/146938726610): 24 matches.
- [FIDO2 Vault / dmd-2.111.0](https://github.com/alex-1974/credentials-d/actions/runs/47908332692/job/146938727139): 24 matches.
- [Secret Service / ldc-1.41.0](https://github.com/alex-1974/credentials-d/actions/runs/47908332772/job/146938730693): 21 matches.
- [Secret Service / dmd-2.111.0](https://github.com/alex-1974/credentials-d/actions/runs/47908332772/job/146938731543): 21 matches.
- [Vault Core / ldc-1.41.0](https://github.com/alex-1974/credentials-d/actions/runs/47908332946/job/146938730226): 13 matches.
- [Vault Core / dmd-2.111.0](https://github.com/alex-1974/credentials-d/actions/runs/47908332946/job/146938731847): 13 matches.

Archive IDs: 16100075334, 16098598249, 16099113186, 16098388723, 16099494351, 16097364544. Metadata verified; ZIP contents not independently inspected for this baseline.

## Scope and ownership

- The observed Ubuntu 24.04 runner is not a consumer deployment baseline. No claim for Windows, macOS, other distributions, unobserved dlopen dependencies, static runtime components, or daemon transitive dependencies.
- System package fixes belong to the distribution; credentials-d owns its minimum supported dependency policy, safe API usage, build qualification and documentation. Do not fork libc, OpenSSL or other distribution libraries solely to clear a scanner finding.
- No matches reported for libsodium, libfido2, libsecret or gnome-keyring in the selected inventory. This is not a guarantee of absence.
- For each finding obtain the vendor advisory, actual binary component, affected call path and prerequisites, fixed distribution version if any, and a test or other evidence of remediation or non-applicability. OPEN is not acceptance.

## Proposed release gate (#85)

1. Re-run the Action and native inventories on the exact candidate commit; preserve archive hashes and timestamps. Failed, incomplete or stale evidence is a blocker.
2. Resolve every critical/high applicable finding, or obtain explicit maintainer approval for a time-limited, documented exception with mitigations, owner and review date. Unknown applicability is not non-applicability.
3. Review remaining findings and record disposition, including advisory aliases, vendor status and scope. No automatic exception from scanner severity or passing CI.
4. Verify platform, hardware, migration, KDF and protected memory gates independently. No automatic release or new default writer.
5. Release documentation must distinguish library-controlled fixes, system dependencies requiring supported patched installations, and unresolved limitations.

This is a proposed policy, not approval of any existing exception. #84 remains open pending advisory review; #85 remains the release qualification gate.
