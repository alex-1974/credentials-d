# Composite unlock: independent review handoff (#70, #83)

Status: preparatory evidence only. Independent approval NOT obtained.
No permanent suite/protector registration or production activation.

## Review baseline

Qualified commit 363ab25870af9cbdc7ed4071bc7385b0389989d1.
CI run https://github.com/alex-1974/credentials-d/actions/runs/47543232377.
All seven pre-merge gates passed. Review must identify its exact revision.

Read ADR 0009, ADR 0010, COMPOSITE_COMPOSITION_REVIEW.md,
COMPOSITE_MANIFEST_REVIEW.md and VAULT_V2_WIRE_FORMAT.md.
These are proposals, not a proof of security.

## Evidence

- Signed isolated libsodium 1.0.20 source build; upstream 80 passing tests
  in initial qualification. Existing production dependency not changed.
- C/Python/D HKDF RFC 5869 A.1 and synthetic reference equality.
- DMD 2.111.0 and LDC 1.41.0, debug and optimized release, DIP1000.
- 19 structural cases, 1407 truncations and 240 header mutations per
  configuration (6664 executions, not distinct independent inputs).
- 24 authenticated synthetic checks per D configuration (96 executions):
  two complete methods; absent, wrong, zero or swapped factor material;
  mutated header, identity, salts, binding, selected/nonselected wrappers,
  swapped wrapper and payload/tag. Reference generator checks the same
  candidate using Python HMAC and native libsodium AEAD.
- Reference digests retained in tests/composite-kdf-vectors/*.sha256.
  These pin regenerated public fixtures, not a security certification.

## Questions requiring independent disposition

1. Is HKDF Extract over fixed P || H with independent public salt and
   canonical Expand context adequate under the stated independent-factor,
   chosen-input and compromise assumptions? What additional assumptions
   or construction changes are required?
2. Are context, selected-wrapper AAD and whole-manifest payload AAD
   sufficient to bind policy, identities, KDF parameters, salts, binding
   and recovery alternatives? Check interactions with policy edits.
3. Is the proposed combined-only header policy enforced at all trust
   boundaries, including caller expectation and all alternative methods?
   Consider v1 envelopes, authentic rollback, wrong profiles and downgrade.
4. Review the exact FIDOVLT1 encoding, namespace equality and UP/UV domain,
   duplicate credential detection and independent backup enrollment.
5. Review the proposed lifecycle: no prompts under file lock, exact
   authenticated snapshot and session epoch, fresh data key on migration,
   explicit retirement, complete target verification before commit.
6. Review native dependency admission on old libsodium installations,
   factor buffer ownership, callback reentrancy, zeroization, and native
   internal copies. No bespoke production HKDF fallback.

## Limitations and implementation blockers

The test identifier 0xfffe is NOT registered. Qualification readers are
isolated prototypes, not production parsers. Authenticated reader is a
fixed-fixture driver; its comparison with a known PLD1 byte sequence does
not qualify general record parsing. Structural and AEAD drivers are
separate, not a single production admission path. The factor inputs are
public synthetic already-derived bytes, not actual Argon2id or FIDO2
operations. Stack/native copies and actual protected-memory behavior are
not qualified by these tests. No physical hardware, independent review,
coverage-guided fuzzing, or power-loss evidence is claimed.

The current proposal allows alternative complete methods with independent
password-derived material; if one common password is required for all
backup methods, the enrollment contract must explicitly enforce it.
A different password for backup cannot silently relax the expected policy.
Distinct credential IDs do not establish distinct physical authenticators.
Historical authentic rollback is outside the cryptographic format guarantee.
The Python AEAD driver uses the runner's system libsodium, while D links
the isolated signed source build; this is useful cross-version evidence
but does not by itself establish the system provider's provenance.

## Approval record (required before production implementation)

Reviewer identity and independence:
Reviewed exact commit:
Composition disposition:
Format and policy disposition:
Required changes and evidence:
Final decision: PENDING

An automated self-review or passing CI must never be recorded as independent
approval. After approval, implement a separately reviewed production path
and qualify actual password derivation, authenticator interaction, complete
payload validation, protected memory, migration and physical backup keys.
