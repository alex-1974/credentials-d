# ADR 0010 — Hardware unlock and independent combined factors

Status: Proposed design and qualification contract for #70, 2026-12-04.
Baseline: develop 43c945901afc2947249f1a7ae34760ba946b7fc1.
Depends on [ADR 0008](0008-fido2-vault-key-protection.md),
[ADR 0009](0009-vault-cryptographic-policy-and-migration.md) and
[cryptographic inventory](../security/CRYPTOGRAPHIC_INVENTORY.md).

## Decision and scope

Retain libfido2, the existing explicit touch and verified-user policies, and
the v1 recovery contract until an explicitly migrated v2 is qualified.
Admit a proposed v2 combined password + hardware method only after independent
review of composition, format, implementation and physical qualification.
This ADR does not certify FIDO2 as post-quantum secure or implement a new method.

## Hardware trust boundary

CTAP 2.3 defines hmac-secret as a credential-scoped HMAC-SHA-256 output.
The ordinary assertion and hmac-secret-mc enrollment paths use the PIN/UV
protocol to protect extension inputs/outputs. Protocols 1 and 2 use P-256
ECDH; protocol 2 uses separate HKDF-derived encryption/authentication keys.
Neither protocol establishes post-quantum key agreement. An attacker retaining
relevant complete protocol traffic and matching vault material could in the
future recover a wrapping secret if classical key agreement is broken.
This is a conditional long-term exposure, not evidence of a current break.
Changing credential signature algorithms does not by itself protect the
extension channel. GetInfo advertisement is not evidence of actual negotiation.

UP establishes user interaction, UV establishes authenticator-side verification.
Neither is an independent host-side password secret. The authenticator PIN must
never be reused as the vault passphrase, included in host key derivation or
persisted. The existing libfido2 contract enforces requested UP/UV, rejects
unexpected UV domains, disables U2F fallback and checks 32-byte output.
Keep enrollment and assertion domains consistent; no automatic retry with a
weaker policy. A host compromise during unlock defeats both factors; no claim
of isolation from that host or of an authenticated trusted display.

## Profiles and recovery

| Profile | Required material | Recovery |
| --- | --- | --- |
| Password | independent vault passphrase | explicitly admitted equivalent path |
| Security key | hmac-secret with configured UP or UV | independent enrolled backup key if desired |
| Password and security key | both independent secrets in one method | same passphrase plus independently enrolled backup key, or explicitly reviewed equivalent-strength recovery |

A v1 hardware-assisted vault remains password OR hardware; do not describe it
as the combined profile. v2 must enforce the profile against every admitted
manifest entry, not simply the selected entry. A combined-only policy cannot
include a password-only or hardware-only alternative. An optional different
recovery policy is an explicit security decision, not a silent fallback.
No automatic downgrade, profile guessing or fallback from UV to touch.
A lost factor without a qualified recovery method may permanently lose access.
Explain this before enrollment; verify backup unlock before retiring old paths.

## Candidate factor composition (review required)

Use existing Argon2id for the password-derived 32-byte material P, with
independent per-method random salt and qualified cost (#71). Obtain the
32-byte hardware material H from the credential-scoped hmac-secret with its
own independently generated salt. Use a standard HKDF-SHA-256 extract/expand
over fixed-length, ordered P and H, with a separate random public extraction
salt and canonical domain-separated context (format, suite, protector version,
namespace, vault ID, generation, method ID, factor policy and bindings).
Derive exactly a 32-byte wrapping key; use the existing AEAD suite to wrap the
data key. No standalone verifier or separately decryptable password/hardware
wrapper for this method. Bind parameters in ADR 0009 manifest/AAD. Specify exact
canonical encoding and test vectors before assigning a permanent method ID.
Use vetted upstream HKDF implementation through narrow FFI after ABI/support
qualification; do not implement a new primitive. RFC 5869 and NIST SP 800-56C
Rev.2 inform this candidate, but the latter's key-establishment scope is not
a certification of this password/hardware construction.

Security objectives under independent factor material: knowledge of H alone
leaves an offline password-guessing problem bounded by password entropy and KDF
cost; knowledge of P alone leaves the hardware secret necessary. Neither
factor alone should suffice for valid target unwrap. No additive bit-security
claim. If a hardware secret becomes known, password protection is not stronger
than its real entropy and cost. Correlated factors, malicious hardware,
compromised host and historical backups limit the claim. Independent review
must assess chosen-input and cross-method interactions, domain separation,
offline verification, failure behavior and the candidate combiner before
production admission.

## Lifecycle

Use consumer-facing terminology (password, security key, both); keep
CredentialStore and CredentialHandle stable. No public raw wrapping keys,
protocol knobs or algorithm selection. Enrollment confirms the independent
password, obtains hardware consent, verifies the complete target method and
authenticates the target image before commit. No factor prompts while holding
interprocess file lock; use the stale-plan checks in ADR 0009.
A cancelled, wrong, absent or unsupported factor fails closed; clear all
temporary factor material on every exit. Avoid retaining P or H after unwrap.
A session retains only the data key under the existing lock contract.
Adding a backup method must preserve profile; removal of compromised paths
requires fresh data key/generation for future-data protection. Migrate v1 with
fresh key and explicit retirement of old wrappers. Historical copies remain
outside revocation guarantees.

## Qualification matrix

| Evidence | Required result |
| --- | --- |
| Synthetic no-hardware vectors | exact HKDF and AEAD vectors; both inputs required; independent salts and context binding |
| Negative factor tests | wrong/missing password or key, wrong binding/UV, cancellation, unavailable backend, swapped method, unknown version fail closed |
| Manifest policy tests | reject all single-factor alternatives under combined-only policy, including recovery and legacy envelope injection |
| Lifetime tests | no factor bytes in diagnostics, settings or temporary files; zeroize all owned buffers on success/failure |
| Physical hardware | touch-only and UV-capable authenticators, PIN-required enrollment, wrong key, backup key, ordinary assertion and optional mc path |
| Protocol evidence | record exact libfido2 build, reachable crypto provider, firmware, CTAP versions and actual negotiated protocol where observable; otherwise unknown |
| Migration | preserve handles/records, fresh data key, stale sessions and old wrappers rejected on current target |
| Long-term assessment | document classical channel assumption and independent password residual protection; never label hardware-only PQ-safe |

Use synthetic credentials and isolated qualification directories. Do not retain
sensitive CTAP captures, real PINs, hmac-secret values or account credentials
in logs or public CI artifacts. Hardware protocol evidence must be sanitized.
The no-hardware gate cannot substitute for physical qualification.

## Handoff and limits

#69 defines authoritative manifest and migration; #71 qualifies password cost
and secure memory; #72 consolidates evidence. The first implementation must
remain opt-in until independent composition review, format fixtures, no-hardware
and physical tests pass. No additional PQ backend is required merely for a
local symmetric vault. Monitor upstream CTAP/libfido2 PQ channel support and
admit only reviewed interoperable capabilities, not vendor marketing claims.
Local .workspace documents and physical hardware were unavailable. Exact
deployed protocol negotiation and firmware evidence remain unverified.

## References

- FIDO CTAP 2.3 proposed standard (2026-02-26):
  https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html
- RFC 5869: https://www.rfc-editor.org/rfc/rfc5869.html
- RFC 9106: https://www.rfc-editor.org/rfc/rfc9106.html
- NIST SP 800-56C Rev.2: https://csrc.nist.gov/pubs/sp/800/56/c/r2/final
