# Vault v2 wire format — candidate 1

Status: implementation contract for #81, subject to independent review before write admission.
ADR 0009 applies. This document does not enable v2 consumer reads or writes.

## Encoding

All integers are unsigned little-endian, fixed-width. All offsets are zero-based.
Byte strings have no terminators or padding. IDs are opaque 16-byte values,
not textual UUIDs; all-zero vault, generation and method IDs are rejected.
Namespaces use the existing CredentialNamespace canonical ASCII grammar (1–96 bytes).
No extensions, reserved bits, trailing bytes or alternate encodings are accepted.

## Fixed header (100 bytes)

| Offset | Bytes | Field |
|---:|---:|---|
| 0 | 8 | ASCII CREDVLT2 |
| 8 | 2 | framing version = 2 |
| 10 | 2 | AEAD suite = 1 (XChaCha20-Poly1305-IETF) |
| 12 | 2 | payload codec = 1 |
| 14 | 2 | flags = 0 |
| 16 | 2 | namespace length |
| 18 | 2 | method count (1–16) |
| 20 | 4 | manifest byte length |
| 24 | 8 | payload ciphertext length (including 16-byte tag) |
| 32 | 16 | stable vault ID |
| 48 | 16 | key-generation ID |
| 64 | 8 | policy revision (nonzero) |
| 72 | 24 | payload nonce |
| 96 | 4 | reserved = 0 |

Immediately after the fixed header: namespace bytes, manifest bytes,
payload ciphertext. No gaps. Payload plaintext length 8–16777216;
ciphertext length 24–16777232. Manifest length at most 65536.
Maximum total image length 16842964 bytes (100 + 96 + 65536 + 16777232).
Check each length against remaining input before converting to size_t;
reject any mismatch with exact input length. No allocation proportional
to unvalidated lengths. No KDF or external factor calls during framing.

## Manifest

Concatenate exactly methodCount entries sorted by strictly increasing
lexicographic unsigned method ID. Duplicate IDs are forbidden. All entries
are alternatives (OR). Candidate 1 admits only password methods; hardware
and composite identifiers are not assigned or accepted until their separate
review. No implicit recovery method or external v1 envelope is admitted.

Each entry starts with the following fixed 64-byte descriptor:

| Relative offset | Bytes | Field |
|---:|---:|---|
| 0 | 4 | entry length including descriptor, salt, binding, wrapped key |
| 4 | 16 | method ID |
| 20 | 2 | protector type = 1 (password) |
| 22 | 2 | protector version = 1 |
| 24 | 2 | KDF ID = 1 (Argon2id v1.3) |
| 26 | 2 | flags = 0 |
| 28 | 4 | opslimit (1–10 structural bounds) |
| 32 | 8 | memory bytes (8388608–536870912 structural bounds) |
| 40 | 24 | wrap nonce |

For password type/version 1/1, the descriptor is followed by precisely
16 salt bytes, zero binding bytes and 48 wrapped-key bytes (32 plaintext
key bytes + 16 AEAD tag). Entry length is therefore exactly 128.
Salt and nonce are random on creation; zero values are not a parser error.
Read acceptance, aggregate KDF admission and new-write policy are separate
from structural bounds. No new write profile is admitted by this document.

## Authenticated associated data

Use literal ASCII domains without terminators:
- wrap: credentials-d:wrap:v2
- payload: credentials-d:payload:v2

Wrap AAD is the concatenation of wrap domain, framing version (u16),
suite (u16), payload codec (u16), namespace length (u16), namespace bytes,
vault ID (16), generation ID (16), and the complete selected descriptor
including salt (80 bytes, excluding wrapped key ciphertext).
Policy revision, manifest count and other wrappers are deliberately excluded
from wrap AAD so unchanged wrappers can survive a policy edit. The complete
policy is authenticated by the payload, not the selected wrapper alone.

Payload AAD is the concatenation of payload domain and the exact original
canonical byte prefix from offset 0 through the final manifest byte inclusive.
This binds all wrapped keys, method order, namespace, generation, revision,
nonce and ciphertext length. Never accept records or return successful
unlock before both AEAD checks and complete payload validation. Use fresh
random nonces for each encryption; a policy edit requires fresh payload nonce.
No trusted freshness or rollback protection is implied by revision/generation.

## Payload codec 1

Reuse PLD1: ASCII PLD1, u32 record count (0–4096), then count records in
existing logical order: 16-byte record ID, u32 secret length (1–65536),
secret bytes. Reject duplicate record IDs, invalid lengths and trailing
bytes. Preserve ordering, record IDs and binary values on migration.
Confirm exact legacy record acceptance against the current parser before
implementation; any discrepancy requires explicit review rather than silently
changing migration compatibility.

## Qualification

Initial codec remains internal and structural only. Unauthenticated parsed
metadata must never be treated as authorization. Golden byte fixtures must
include independently constructed header, descriptor, AAD and encrypted
payload vectors; malformed lengths, ordering, IDs, unknown registry values
and every truncation boundary must be covered. No v2 writer activation until
ADR 0009 migration and security gates pass.
