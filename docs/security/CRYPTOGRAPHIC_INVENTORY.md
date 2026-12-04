# Cryptographic inventory and evolving threat model

Status: proposed security contract extension for #68, 2026-12-04.
Source baseline: develop fba75e377540e726ce42e6496a46dcbcb7842116.
Read with [Threat Model](THREAT_MODEL.md), [platform stores](PLATFORM_STORES.md),
[ADR 0007](../adr/0007-encrypted-vault-qualification.md) and
[ADR 0008](../adr/0008-fido2-vault-key-protection.md).
This is a source-based inventory, not independent certification or new runtime qualification.

## Scope and inventory

| Boundary | Primitive / dependency | Purpose and evidence | Long-term assessment |
| --- | --- | --- | --- |
| Vault core | libsodium XChaCha20-Poly1305-IETF, 32-byte key, 24-byte nonce, 16-byte tag | Whole-payload AEAD and passphrase key wrapping; vault/core.d, sodium.d | Retain; generic quantum search is not equivalent to a practical break; tag security is distinct from key-search security |
| Password protector | libsodium Argon2id v1.3, 16-byte salt, 32-byte KEK | core.d, default opslimit 3 and 64 MiB | Offline guessing depends on entropy, cost and attacker resources; no PQ guarantee from output length |
| Vault entropy | libsodium randombytes_buf | Random 32-byte data key, vault ID, salt and nonces; core.d | Trust native RNG and initialization |
| External envelope | XChaCha20-Poly1305-IETF, 32-byte wrapping key, random 24-byte nonce and 32-byte salt | vault/protector.d; authenticated binding, vault identity and domain | Depends on protector and all alternative unlock paths |
| Hardware PRF | CTAP hmac-secret / hmac-secret-mc, 32-byte output | fido2/protector.d and ADR 0008 | Symmetric output does not establish channel confidentiality against quantum adversaries |
| Hardware channel | CTAP PIN/UV protocols via libfido2; ECDH P-256, SHA-256/HKDF, AES and HMAC | CTAP specification; concrete negotiated protocol/device evidence required | Classical ECDH is quantum-vulnerable |
| Hardware enrollment | COSE ES256 requested; ES256/EdDSA/ES384/RS256 discovered | fido2/ffi.d and protector.d | Signature algorithms are classical; discovery is not proof of use or PQ protection; signature forgery alone does not establish knowledge of a wrapping key |
| Core entropy | Linux getrandom, Windows BCryptGenRandom, macOS arc4random_buf | source/credentials/random.d; no weak fallback | OS trust boundary |
| Secret lifetime | malloc/free, volatileStore; sodium_memzero for vault buffers | secret.d, sodium.d | Minimization, not memory isolation; FFI and OS copies remain in scope for review |
| Linux native store | libsecret, Secret Service provider | ADR 0005 and PLATFORM_STORES.md | Provider-dependent encryption, session and backup policy; no independent PQ claim |
| Windows native store | WinCred generic credentials | ADR 0004 and PLATFORM_STORES.md | OS-managed protection; no independent PQ claim |
| macOS native store | Security.framework SecItem, Data Protection Keychain | ADR 0006 and PLATFORM_STORES.md | OS and signing/entitlement boundary; production signed-host qualification outstanding |
| Consumer transport | TLS, OAuth and issuer mechanisms outside this library | THREAT_MODEL.md non-goals | Consumer must separately assess network cryptography, token replay, expiry and revocation |
| Release provenance | GitHub Actions, compiler, native packages, signing infrastructure | workflows and release process | Dependency and signing trust must be reviewed independently of vault encryption |

The memory/test stores are ephemeral and do not provide encrypted persistence.
No RSA-based vault encryption or public-key KEM is required by the reviewed
vault design. Do not equate the absence of RSA with end-to-end PQ safety.

## Dependency evidence

The DUB subpackages link sodium and fido2 through narrow private FFIs.
The Ubuntu 24.04 vault gates install distro development packages and report
pkg-config versions. The vault also checks required primitive sizes at runtime.
ADR 0008 records libfido2 1.17.0 as the upstream release at its qualification
date; this is not an assertion about the installed or latest release today.
Exact package builds, distro security backports, transitive crypto providers,
authenticator firmware and negotiated CTAP capabilities are deployment-specific.
No new execution evidence is available for this review.

For each release record OS/architecture, compiler, package versions and
provenance, reachable native crypto provider, ABI checks, authenticator model
and firmware where relevant, and test result. Record unavailable evidence as
unknown rather than assume qualification. Never log real credentials or PINs.

## Extended threat model

| ID | Adversary / scenario | Required response | Residual risk / owner |
| --- | --- | --- | --- |
| E1 | Retained encrypted vault, future cryptanalysis | Inventory confidentiality horizon and protectors; enable reviewed migration | Historical copies cannot be recalled |
| E2 | AI-assisted offline password guessing | Calibrated memory-hard KDF, strong independent passphrase, bounded input cost | Weak human passwords remain weak; #71 |
| E3 | Future quantum attacker with retained hardware-channel traffic and relevant vault material | Review transport confidentiality, independent factor composition and recovery policy | Hardware-only confidentiality depends on protocol and device; #70 |
| E4 | AI-assisted implementation analysis | Negative tests, fuzzing, narrow trusted boundaries, dependency monitoring | No proof of absence of bugs; #72 |
| E5 | Compromised dependency, compiler or release channel | Record provenance, update and verify release inputs, review reachable advisories | Trusted build/OS compromise remains a systemic risk; #72 |
| E6 | Restoration of authentic older state or policy | Explicit migration policy and rollback limits; external trusted freshness if required | AEAD alone cannot detect rollback; #69 |
| E7 | Exposure of live plaintext or bearer token | Minimize ownership lifetime, avoid copies, support consumer revocation | Full process/OS compromise remains outside confidentiality guarantee; #71 |
| E8 | Phishing, misleading unlock requests, malicious consumer | Clear consumer interaction contract; no silent policy downgrade | Consumer owns UI and authorization decisions; #70 |

AI is an attacker capability multiplier, not evidence that RSA or any
particular primitive has been broken. Do not base a release decision on
unverified claims or speculative quantum-computer timelines. Evaluate actual
cryptanalytic evidence and upstream advisories.

## Required invariants for subsequent design

- A1: Keep vetted symmetric primitives unless evidence justifies migration.
  Do not introduce ML-KEM merely to encrypt a local symmetric vault.
- A2: Define finite, reviewed cryptographic suites and authenticated format
  identifiers; unknown or disallowed suites fail closed. No arbitrary
  consumer-selected primitive combinations.
- A3: Separate policy for new writes from bounded legacy read compatibility.
  Migration must preserve records and be crash-safe; no implicit downgrade.
- A4: Treat every alternative unlock/recovery path as part of the effective
  security contract. An AND-factor policy must require independent factor
  material cryptographically, not merely two UI prompts. Existing v1 recovery
  semantics remain unchanged until a reviewed migration is available.
- A5: Distinguish passphrase change/rewrapping, data-key rotation, credential
  replacement and external issuer revocation. None erases historical backups.
- A6: Do not claim rollback protection without a qualified external trust
  anchor. Do not claim physical erasure or protection from a compromised OS.
- A7: Preserve the consumer API and package boundaries where possible.
  Platform stores disclose actual capabilities rather than inherit vault claims.
- A8: Require evidence for each security claim; retain existing tests and add
  format fixtures, policy rejection, migration interruption, resource-bound,
  secret lifecycle and hardware qualification coverage as applicable.
- A9: Reassess the inventory on primitive, format, dependency, platform,
  firmware or threat changes and before release. Route actionable suspected
  vulnerabilities privately according to SECURITY.md.

## Decision and handoff

Retain libsodium and libfido2. Prioritize #69 format/policy and migration design,
#70 hardware exposure and factor composition, #71 KDF and memory qualification,
and #72 test/provenance evidence. No new algorithm or backend is authorized
by this inventory alone. Exact runtime dependency and hardware evidence remain
open release-qualification work; the current review does not certify the
implementation. Local .workspace documents were unavailable in this review.

## References

- NIST IR 8547 (final): https://csrc.nist.gov/pubs/ir/8547/final
- NIST CSWP 39 Update 1: https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final
- FIDO CTAP 2.3: https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html
- RFC 9106: https://www.rfc-editor.org/rfc/rfc9106.html
- libsodium AEAD: https://doc.libsodium.org/secret-key_cryptography/aead
- libsodium password hashing: https://doc.libsodium.org/password_hashing/default_phf
- RFC 9700: https://www.rfc-editor.org/rfc/rfc9700.html
