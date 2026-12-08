# Protected memory

## Consumer policy

The Linux encrypted-vault facade offers an explicit retained-key memory policy.
Existing createNew/openExisting signatures preserve bestEffort behavior. The
overloads accept VaultKeyProtection.bestEffort, requireLock, or
requireLockAndDumpExclusion before session admission. No heap fallback or
silent weakening of a strict requirement. A new vault admits the requested
protection before publishing its file. The policy is local to the vault
object, not persisted in the encrypted format; select it again when reopening.

keyProtectionEvidence reports actual native locking and dump exclusion for
the currently retained session key; both flags are false when locked.
Both password and external-key unlock share this policy. Evidence is not
a promise about other allocations or future unlocks.

## Scope and lifetime

The retained 32-byte vault key resides in isolated native pages. The FIDO2
PIN and enrollment wrapping-key temporaries use best-effort isolated pages.
Ordinary SecretBuffer values retain their non-GC allocation and wipe contract.
Temporary decrypted payloads remain mutable GC arrays, with explicit wiping
and ownership transfer; the redundant rotation copy has been removed.
Failed KDF calls wipe their caller-owned output. Caller inputs, stack spills,
registers and OS or foreign-library copies are not covered by the retained-key
policy. Neither page locking nor dump advice protects against a compromised
process, privileged access, hibernation or every crash-reporting mechanism.
No global dump policy is changed. Explicitly lock vaults; GC finalization
is not prompt destruction.

Replacement acquires the new mapping before copying key bytes and wiping the
old mapping; transient double allocation is possible. Mapping release follows
volatile wipe and explicit unlock. Native unmapping failure terminates the
process after wiping. Unlock failure alone is not fatal if unmapping succeeds.
The allocation-keyed active borrow guard prevents same-thread reentrant
release/replacement, not concurrent owner access.

## Qualification record

| Evidence | Scope |
| --- | --- |
| 47326814337 | Linux x86-64 optimized wipe/disassembly, DMD 2.111 and LDC 1.41 |
| 47334125015 | Actual zero memlock quota, both baseline compilers |
| PR #88 | Simulated native release failure qualification |
| PR #120 | Linux smaps flags, native Windows/macOS optimized release qualification |
| 48074364618, 48080970687 | Same-thread borrow guard and isolated abort cases |
| 48087474385 | Optimized guard overhead, synthetic benchmark |
| PR #126, run 48119335679 | Exceptional ownership exits |
| PR #127, run 48116081751 | Rotation ownership transfer and tamper rejection |
| PR #128, run 48121645816 | Failed KDF output cleanup |
| PR #129, run 48127005287 | FIDO2 enrollment key protected pages, software gate only |
| PR #130, run 48129998502 | Consumer policy and evidence integration |

These are scoped historical receipts, not universal architecture qualification
or a substitute for exact release-candidate evidence (#85).
Windows/macOS do not claim dump exclusion. See SECRET_OWNERSHIP_AUDIT.md for
native ownership review and residual limitations.
