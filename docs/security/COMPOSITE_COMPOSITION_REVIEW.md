# Composite composition review candidate (#83)

Status: preparatory review, not independent approval. No production code,
permanent protector ID or wire-format admission is authorized.

## Candidate

P is exactly 32 bytes from Argon2id v1.3 with independent 16-byte password
salt and admitted cost. H is exactly 32 bytes from the credential-scoped
CTAP hmac-secret, with independent 32-byte extension salt and explicit UP/UV
domain. Both must be obtained successfully; absent factors must not be
represented by zero arrays or substituted defaults.

RFC 5869 HKDF-SHA256: IKM = P || H (64 bytes, password first); extraction
salt S is independently generated random 32 bytes. PRK = Extract(S, IKM).
KEK = Expand(PRK, info, 32). Use native upstream HKDF, not a local
cryptographic implementation. Wipe owned P, H, IKM, PRK and KEK on all exits.
Do not log or persist these values. The native provider's internal copies
require separate qualification.

Candidate info encoding (for review vectors only):
ASCII credentials-d:composite:kek:v2 (no NUL), followed by little-endian
u16 framing=2, suite=1, payload codec=1, candidate protector revision=1,
u16 namespace length, namespace ASCII bytes (1..96), 16-byte vault ID,
16-byte generation, 16-byte method ID, u16 factor policy (1=UP, 2=UV),
u16 binding length, canonical binding bytes (1..4096). Bind all independent
salts and KDF parameters and the complete hardware binding in the eventual
authenticated descriptor; no permanent protector ID assigned here.
Binding encoding itself remains a format-review prerequisite, including RP,
credential ID, salt and verified UV domain. No arbitrary algorithm choices.

## Review questions

RFC 5869 requires independent salt and context independent of IKM. Fixed
factor lengths avoid concatenation ambiguity. Independent factors and
trusted enrollment remain assumptions, not a proof of robust composition
under malicious or correlated inputs. Assess chosen-input/cross-method
security, offline guessing given H, and compromise of P or H. No additive
bit-security or post-quantum claim. CTAP PIN/UV protection uses classical
P-256 agreement; UP/UV domains must not be silently interchanged. A PIN
is not the independent vault password.

The authenticated manifest must enforce combined-only policy across ALL
methods. Recovery must require both factors, e.g. password plus separately
enrolled backup authenticator. No password-only or hardware-only wrapper,
legacy envelope injection, automatic fallback, or standalone factor verifier.
A successful target unlock must precede retirement of old paths.

## Native ABI gate

Existing qualification used libsodium 1.0.18. Upstream HKDF API introduced
in 1.0.19, so direct mandatory linkage would break existing environments.
Keep root and existing encrypted-vault ABI unchanged. Qualify an isolated
native HKDF target on >=1.0.19 before deciding feature gating/dependency
policy. Require compile/link/runtime checks against actual header and
library, RFC 5869 vectors, native return checks, and dependency provenance.
Do not assume library version alone establishes symbol availability.
No hand-written production HMAC/HKDF fallback.

## Approval gates

- Independent reviewer approves composition, threat assumptions and format.
- Canonical hardware binding and complete manifest policy reviewed.
- Native ABI, factor lifetime, negative tests and physical hardware qualified.
- Existing legacy and single-password consumers remain compatible.

References:
- https://www.rfc-editor.org/rfc/rfc5869.html
- https://doc.libsodium.org/key_derivation/hkdf
- https://github.com/jedisct1/libsodium/discussions/1312
- https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html
- ADR 0010 (0010-hardware-unlock-and-combined-factors.md).
