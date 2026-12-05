# Migration and rotation recovery contract (#82)

Status: internal single-password candidate; public v2 activation is not authorized.

## Authorization and recovery policy

A v1-to-v2 plan requires a complete authenticated source snapshot, an
explicit target password and affirmative authorization to retire all known
external legacy unlock methods. The core cannot enumerate separately stored
v1 envelopes. The typed LegacyRecoveryPlan requires reviewed inventory state and a bounded
list of unique opaque method identifiers with explicit dispositions. Default,
ambiguous, duplicate and retained methods are rejected for this single-password
target. An explicitly reviewed empty inventory is permitted. This remains an
internal attestation by a trusted caller, not an automatic discovery or
consumer-facing consent workflow. Do not expose
it as a public migration operation. A caller must account for each known
external envelope, its owner and retain/retire decision, confirm that target
unlock is usable, and reject any retained method that the target cannot
represent. Unknown historical copies cannot be recalled. No automatic
migration, no weaker fallback and no silent retirement are permitted.

The candidate supports a single password method. Multi-method rotation
and composite password/hardware policies require the retained-factor
contract and qualification of #70/#83. A successful candidate password
roundtrip proves the chosen password works, not that the user has recorded
it safely or has a usable independent recovery path.

## Transaction boundary

The plan owns immutable encrypted source and destination snapshots and
is bound to the exact authorized session instance and admission epoch.
The owning adapter must serialize session and plan access. A cooperative
writer must acquire the stable sidecar lock. Under that lock, the commit
compares the current file byte-for-byte with the authenticated snapshot and
consumes the plan before attempting persistence. A mismatch cannot authorize
replacement. Successful or attempted replacement clears the committing
session. Other v2 sessions fail closed on mismatched generation/revision
or authentication when next revalidated; this is not immediate remote
key erasure.

The temporary image is encrypted, owner-only, and written in the same
directory. File sync precedes rename; directory sync follows rename.
An uncertain result must never automatically retry the original write.

## Reconciliation while the receipt survives

Retain the immutable receipt before consuming a plan. The receipt contains
encrypted snapshots, not passwords or raw keys, and grants no write access.
Under the same sidecar lock compare the observed image with both snapshots.
Authenticate the matching image using its corresponding password, then
sync the directory. Report confirmed original or destination only on
success. A differing image is unclassified, not an authenticated competing
image; do not overwrite it. Read/sync failure leaves outcome unknown.
Authentication failure does not authorize fallback.

## Recovery after complete process loss

The receipt is deliberately in memory only. A new process cannot reconstruct
the precise transaction outcome from it. Inspect the active filename using
bounded parsing and authenticate the observed format with the appropriate
factor. Never claim that a specific prior operation committed solely from
the format or its generation identifier. The active file is authoritative
for cooperative local access; if it is missing, corrupt or inaccessible,
stop and request an explicit recovery decision. No automatic promotion of
temporary files or restoration of backups.

A pre-rename interruption can leave an owner-only encrypted temporary file.
It may contain a newer key and wrapper, and therefore must be treated as
sensitive ciphertext. Do not open it as the active vault, rename it over
the final file, or delete files based only on a filename prefix. A future
cleanup operation must run under the stable lock, verify directory and
file identity/ownership, reject symlinks, and require explicit retention
policy. The current candidate leaves orphan cleanup to an authorized
operator. Deletion is not secure erasure of historical copies.

## Evidence and limits

CI run 47513722833 at commit 4730219bf9da265271c83c594fe98ebe3c95e7ea:
DMD 2.111.0 and LDC 1.41.0, debug and release; both qualification-only
_exit boundaries passed. Before rename the original is byte-identical
and authenticates; a complete encrypted temporary candidate remains.
After rename the destination authenticates and no temporary candidate
remains. Both cases preserve the synthetic record and allow reacquisition
of the lock. Separate fault-return tests exercise reconciliation, and
an independent writer test verifies stale snapshot rejection.

These are Linux process-loss tests, not power-loss, storage-controller or
kernel-crash tests. The independent writer executes between plan and
commit, not simultaneous lock contention. Historical authentic rollback,
noncooperative same-user filesystem modification and compromised OS are
not solved by this protocol. Public v2 operation dispatch, explicit
consumer recovery inventory, broader suite qualification and independent
review remain release gates. No production migration is enabled by #82.
