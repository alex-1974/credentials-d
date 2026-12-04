# ADR 0009 — Vault cryptographic policy and migration

Status: Proposed for #69, 2026-12-04.
Baseline: develop 5dc0385cdd578077414e924a3455fadb90ecd934.
Prerequisites: [ADR 0007](0007-encrypted-vault-qualification.md),
[ADR 0008](0008-fido2-vault-key-protection.md),
[cryptographic inventory](../security/CRYPTOGRAPHIC_INVENTORY.md).

## Decision

Retain the qualified symmetric primitive suite and separate logical vault
identity, data-key generation, unlock policy and physical format version.
Introduce a finite internal suite registry and explicit migration operations,
not a public general-purpose cryptographic API. The following is a design
contract for implementation, not a released wire format or security claim.

## Existing compatibility boundary

The v1 image contains an Argon2id passphrase wrapper and a whole-table
XChaCha20-Poly1305 payload. Its header accepts only version 1 and KDF ID 1.
The external v1 envelope separately wraps the same random 32-byte data key.
A passphrase remains an alternative unlock path even when a security key is
configured. The POSIX adapter uses a stable sidecar lock, encrypted temporary
file, file sync, rename and directory sync; it distinguishes uncertain writes.
The current handle prefix is cred1:<namespace>:vault:<vault-id>: followed by a
32-hex-digit record locator (posix_store.d). Preserve this exact logical
identity across migration and key rotation. Do not equate cred1 with file v1.

## Version and suite registry

Maintain distinct identifiers for image framing, payload codec, AEAD suite,
protector type/version and KDF profile. Assign permanent integer IDs in a
reviewed registry; never reuse IDs or infer algorithms from field lengths.
Proposed first v2 suite ID 1 denotes XChaCha20-Poly1305-IETF (32-byte key,
24-byte nonce, 16-byte tag); password KDF ID 1 denotes Argon2id v1.3 with
explicit bounded parameters and 16-byte salt. IDs are scoped to their registry.
No PQ KEM, algorithm negotiation or arbitrary combination is admitted.
New suites require an ADR, upstream implementation, vectors, compatibility
matrix, resource limits and migration qualification. Unknown IDs, critical
features or unsupported combinations fail closed before secret acquisition.

## Proposed v2 structure

One authoritative atomic image contains a canonical bounded header, complete
unlock-method manifest, wrapped data keys and authenticated record payload.
Do not require multi-file atomic commits or external mutable settings for
security policy. External references may select a method but may not grant
access outside the authenticated manifest.

Header fields: magic, framing version, suite and payload codec IDs, namespace,
stable vault ID, random 128-bit key-generation ID, policy revision, bounded
method count/lengths and payload length. Generation changes on data-key
rotation, policy revision on policy changes; neither is a trusted freshness
anchor. Exact integer encoding, bounds and golden byte vectors must be fixed
and reviewed before any v2 writer ships. Use canonical length-delimited
encoding with no duplicate IDs, trailing bytes or ambiguous alternatives.

Each method has a stable unique method ID, reviewed protector type/version,
KDF parameters where applicable, salt, opaque binding, nonce and wrapped key.
The wrap associated data binds its domain, framing/suite, namespace, vault
identity, generation and canonical method descriptor (excluding ciphertext).
The payload associated data binds its distinct domain, immutable identity,
generation, suite/codec and the entire canonical header and method manifest
including wrapped keys, policy revision and payload length. The payload tag
therefore authenticates the complete admitted policy. Avoid circular encoding:
generate wrappers first, then construct the final manifest and payload AAD.
A policy edit requires a fresh payload nonce and re-authentication even if
the data key is unchanged. Every encryption uses fresh random nonces.
Never expose records until wrapper and payload authentication and complete
record validation succeed. On external unlock, prove that the selected method
is admitted by the authoritative manifest and satisfies the effective policy;
a caller-supplied v1 envelope is not a v2 authorization.

## Policy and compatibility

| Operation | v1 | v2 proposed |
| --- | --- | --- |
| Read/unlock | bounded existing reader | reviewed suite and policy only |
| New write | existing release behavior until v2 admitted | current qualified write profile |
| Legacy mutation | preserve existing contract until explicit migration policy is shipped | never silently write v1 |
| Migration | explicit authenticated conversion | explicit upgrade to approved target |
| Unsupported format | fail closed | fail closed |

Keep structural bounds separate from read acceptance and new-write policy.
Existing v1 parser limits are opslimit 1–10 and memory 8–512 MiB;
default 3 and 64 MiB. Do not silently relax these bounds or declare all
readable profiles suitable for new vaults. #71 qualifies the new write
profile, resource budgets and any stronger deployment-specific read floor.
Pre-authentication requests remain bounded by hard implementation limits;
an authenticated weak historical wrapper does not become a strong wrapper
merely because current software supports stronger defaults.
External minimum policy is required if the caller must reject valid older
images. A policy stored only inside the image cannot enforce freshness.

## Unlock and recovery semantics

Explicitly distinguish alternative methods (OR) from a single composite
method requiring independent factors (AND). All admitted alternative methods,
including recovery, determine effective confidentiality. Do not silently
retain a password-only or hardware-only recovery path in a policy that
requires both. #70 must review the combiner, factor independence, CTAP
transport assumptions and recovery enrollment before composite methods ship.
No custom cryptographic primitive is authorized here.

A migration plan lists every source method to retain, replace or retire.
Require explicit authorization for retirement, confirm that target recovery
is usable, and reject a plan leaving no qualified unlock path. Never silently
drop external v1 envelopes; the caller must enumerate known external methods,
and be told that unknown historical copies cannot be enumerated or recalled.
If a factor needed to rebuild a retained wrapper is unavailable, stop without
changing the source. Never persist PINs or factor plaintext.

## Migration transaction

1. Inspect source format and target policy with bounded parsing; treat this
   metadata as untrusted until authenticated. Acquire the required source
   factor(s), authenticate the entire source and validate every record.
2. Collect target-factor authorization and prepare wrappers without holding
   an interprocess lock during interactive hardware waits. Bind the plan to
   the authenticated source snapshot and generation. Keep keys scoped and
   clear them on cancellation or any failure.
3. Reacquire the stable sidecar lock and re-read the source. Authenticate
   and verify exact source snapshot equality; if another writer changed it,
   discard the plan and return conflict/failure; never overwrite newer data.
4. Preserve namespace, vault ID, record IDs, byte contents and ordering.
   Generate a fresh data key and generation for a v1-to-v2 migration.
   Build target manifest and ciphertext; validate the target with independent
   decode/authentication and compare the logical record set before commit.
5. Persist using encrypted same-directory temporary file, restrictive file
   policy, sync, atomic replacement and directory sync. No plaintext temporary
   file and no automatic fallback to an older image. Existing v1 remains
   intact on failures before replacement.
6. On uncertain commit, invalidate session and report writeOutcomeUnknown.
   Reopen under lock, authenticate observed image and reconcile using explicit
   operation outcome; do not retry blindly or claim success. After successful
   commit invalidate old session keys; require verified target unlock.

The source snapshot comparison and lock protect cooperative concurrency, not
a fully compromised OS or an adversary restoring a complete authentic image.
Handle identity stays stable; unlocked sessions additionally track generation
and effective policy and must revalidate on each operation. Stale sessions
fail closed after key or policy changes, not overwrite the new image.
Implementation must review lock order, callback reentrancy, resource bounds
and status mapping before adding public operations.

## Distinct lifecycle operations

| Operation | Data key | Effect |
| --- | --- | --- |
| Passphrase/KDF change | may remain | rewrap and authenticate new manifest; does not revoke copied old wrappers |
| Add recovery method | may remain | explicit policy change; authenticate complete manifest |
| Remove compromised method | fresh key required for future-data protection | rebuild all retained wrappers; old backups still decryptable |
| Data-key rotation | fresh key/generation | re-encrypt all records, rebuild all admitted methods |
| Format/suite migration | fresh key for v1-to-v2 and confidentiality-changing migration | preserve logical handles; qualify target suite |
| External token revocation | unrelated | issuer/consumer action; vault cannot invalidate stolen bearer tokens |

Do not label rewrapping as cryptographic revocation. A copied old wrapper
can still reveal an unchanged data key. Rotation protects future data only
when the new unlock paths and key remain uncompromised. No operation can
recall historical copies, undo already exposed plaintext or guarantee media
erasure. Anti-rollback requires a separate trusted state design; authenticated
counters alone are insufficient.

## Consumer contract

Keep CredentialStore and CredentialHandle unchanged. Vault-specific explicit
operations should expose inspect/plan, migrate, change unlock method and rotate
protection semantics in consumer terminology; names are provisional, not
an API freeze. Do not expose raw KEKs, key bytes or arbitrary suite IDs.
Report capability differences and actionable non-secret status. Do not
auto-migrate on open, change a consumer's security policy implicitly, or
introduce automatic native-store fallback.

## Verification and release gates

- Golden synthetic v1 image/envelope fixtures generated by the released
  implementation, plus deterministic v2 parser/AEAD fixtures (test-only RNG).
- Exact handle and binary record preservation through migration, reopen,
  rotation and retained-factor unlock; wrong/removed factors fail on target.
- Unknown suite/version, malformed lengths/counts, duplicate IDs, noncanonical
  encodings, manifest mutation, swapped wrappers, generation/namespace
  mismatch, policy downgrade and missing required factors fail closed.
- Hostile KDF/allocation requests rejected before expensive work; fuzz framing,
  envelope, manifest and payload independently with bounded budgets.
- Inject failures before/after each persistence boundary; verify original
  or complete target, uncertainty status and session invalidation.
- Concurrent writer, stale plan, stale session, cancellation and callback
  failure tests; no plaintext files, logs or retained temporary keys.
- Document and test authentic historical rollback as a residual risk, plus
  rejection under an externally supplied minimum format/policy where supported.
- DMD/LDC, DIP1000, POSIX integration and hardware qualification as applicable.
  No v2 default writer until compatibility, crash and factor tests pass.

## Implementation sequence

1. Freeze v1 golden fixtures and inventory existing parser/status contracts.
2. Implement internal registry and bounded read/write policy with tests.
3. Freeze and review v2 canonical codec and authenticated manifest, initially
   without enabling new writes.
4. Implement migration/rotation transaction and session generation checks.
5. Qualify retained/recovery methods with #70 and KDF policy with #71.
6. Complete #72 qualification and consumer documentation before release.

This ADR does not implement a v2 codec, approve a composite-factor algorithm,
or claim PQ certification. Local .workspace documents and runtime hardware
were unavailable; review against them before implementation.
