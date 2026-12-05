# Composite manifest review candidate (#83)

Not an admitted wire format. Independent review required before production
implementation. Existing v1 and v2 candidate 1 remain unchanged.

## Policy and downgrade boundary

Propose a new explicitly registered v2 header flags value 1 for combined-only
policy (flags=0 retains its existing password-only interpretation). Reject
all other flags. Every method in a combined-only manifest must be a reviewed
composite method; reject mixed manifests before KDF or device interaction.
Each method requires password AND its own authenticator. Alternatives are OR
between complete composite methods, never between individual factors.
Expected combined policy is an explicit caller requirement, not inferred
from untrusted file metadata. An attacker changing flags, type or binding
cannot authenticate the modified payload. Historical authentic rollback is
not solved by this mechanism; never fall back to v1 when combined is expected.

## Proposed descriptor extension

Keep the common 64-byte descriptor in VAULT_V2_WIRE_FORMAT.md. Do not assign
a permanent protector ID yet. Candidate revision 1 uses Argon2id KDF ID 1,
descriptor flags zero, existing bounded ops and memory, 24-byte wrap nonce.
Following the descriptor: password salt 16, hardware extension salt 32,
HKDF extraction salt 32, hardware binding length u16, exactly that many
binding bytes, and wrapped key 48. Total length = 194 + binding length.
All integer fields unsigned little-endian. No padding or trailing data.

Reuse the existing canonical Fido2VaultBinding v1 serialization byte for
byte: ASCII FIDOVLT1 (8), u16 version=1, u8 policy (1=UP without UV,
2=UP plus verified UV), u8 reserved=0, u16 RP length, u16 credential ID
length, RP ASCII bytes (1..253), opaque credential ID (1..1024).
Binding length 18..1293; complete entry length 212..1487.
Reuse existing lowercase DNS-like RP grammar and exact namespace-derived
RP mapping: the existing security_key.d facade passes vault.credentialNamespace.serialize()
unchanged. Require byte-for-byte RP equality with the canonical namespace. No runtime path, PIN, user name or secret material.
The encrypted-vault structural parser must not gain a libfido2 dependency:
validate canonical bytes independently of hardware operations and qualify
compatibility against the existing serializer. The HKDF info policy is the
zero-extended u8 binding policy encoded as u16; disagreement is invalid.
Device output must match the requested credential and UP/UV domain and
contain exactly 32 bytes. No fallback or automatic second prompt.

The proposal retains manifest count <=16, total bytes <=65536, sorted
unique method IDs, exact lengths and existing payload bounds. All arithmetic
must check remaining bytes before slicing; structural inspection is
allocation-free and never invokes hardware or KDF. Reject duplicate
RP/credential pairs within the combined manifest to avoid presenting one
credential as independent backup hardware; distinct IDs do not prove
physical independence, which requires enrollment evidence.

## Context and authentication

HKDF context follows COMPOSITE_COMPOSITION_REVIEW.md, using canonical
binding bytes and matching explicit policy. Wrap AAD uses existing v2
domain and common context plus the exact complete selected descriptor
and all salts and binding length/bytes, excluding only wrapped ciphertext.
Payload AAD includes the entire canonical header and manifest, including
flags and every wrapper. Both AEAD checks and PLD1 validation precede
session admission. No standalone factor verifier. A new combined-only
generation must use a fresh data key; no reuse of legacy single-factor key.

## Enrollment and backup

Prepare outside the interprocess file lock. Authenticate source and bind
the plan to its session epoch and exact snapshot. Require independent
password and successful hardware derivation; verify the complete candidate
and each admitted backup method before committing. A second method is not
evidence of a second physical authenticator without operator confirmation.
Never silently retain a legacy external envelope or single-factor method.
On failure preserve source; wipe owned factor buffers on every exit.
After commit retain only the data key in the session.

## Required review and tests

Review policy binding against chosen-input attacks, canonical encoding,
all-method downgrade rejection, replay/rollback assumptions and recovery
semantics. Test mixed/unknown methods, flags, duplicate bindings, malformed
lengths, wrong RP/credential/UV, absent or cancelled factors, wrong password,
wrong device, modified salts/manifest/wrapper/payload, stale snapshot,
backup method and legacy envelope injection. Physical qualification and
independent composition approval remain mandatory. This proposal does not
change any production parser or API.

## Evidence already available

CI run 47526021396 at c69aa628df4f8a2639553a6e1d74db550408de82:
signed libsodium 1.0.20 isolated build, C and Python reference equality,
DMD 2.111.0 and LDC 1.41.0 debug and optimized release with DIP1000,
RFC5869 A.1, altered factors and invalid lengths passed. This qualifies
the isolated ABI, not the composite manifest or physical hardware.
