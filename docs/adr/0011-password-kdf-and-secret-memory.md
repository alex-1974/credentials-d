# ADR 0011 — Password KDF and secret memory qualification

Status: proposed for #71; preliminary native measurement only.
Baseline: develop 43c945901afc2947249f1a7ae34760ba946b7fc1.
Read with ADR 0007, ADR 0009 and ../security/CRYPTOGRAPHIC_INVENTORY.md.

## KDF policy

Retain Argon2id v1.3, explicit salt and 32-byte KEK. Separate structural
legacy bounds (v1 opslimit 1–10, memory 8–512 MiB), accepted read policy,
qualified new-write profiles and local resource admission. No silent reduction
of cost on allocation failure, timeout or constrained host. Do not silently
rewrite old vaults. A stronger write default is not an increase in historical
password entropy. RFC 9106 informs parameter choices; libsodium opslimit is
not a generic interchangeable Argon2 parameter tuple.

Proposed measurement candidates: 64/3 baseline, 128/3, 256/3, 512/3,
64/5 and 128/5 (MiB/opslimit). Aim for roughly 250–1000 ms on a supported
interactive target, subject to resource and UX qualification; do not make
this a hard security guarantee or automatically tune downward. Select a finite
reviewed profile for new writes after measurements on representative low-end
and desktop devices. A constrained deployment may explicitly choose an
approved profile; failure to meet minimum policy must be visible.

Bound the total concurrent KDF memory/work per process, not merely each
individual file. Admission must precede allocation and expensive native calls.
Account for payload, native overhead and multiple vaults; reject or defer
excess work without blocking GUI threads. A process budget is not a system-wide
guarantee. Do not introduce a scheduler dependency in the semantic core.

## Preliminary native benchmark

2026-12-04; Linux x86-64 VM, AMD EPYC 9V74, five visible CPUs, cgroup memory
limit 4 GiB, libsodium 1.0.18. Python ctypes invoked the same native
crypto_pwhash primitive with synthetic password, 16-byte zero test salt,
32-byte output and Argon2id13. One warmup plus five serial timed runs per
profile, monotonic wall clock, output wiped after each call. Test salt is
not a production recommendation.

| MiB | opslimit | samples ms | median ms |
| --- | --- | --- | --- |
| 64 | 3 | 91.6,73.7,109.1,76.3,77.4 | 77.4 |
| 128 | 3 | 182.0,177.7,179.5,173.3,164.3 | 177.7 |
| 256 | 3 | 340.0,339.5,362.0,377.4,332.7 | 340.0 |
| 512 | 3 | 992.5,914.9,815.5,868.3,768.0 | 868.3 |
| 64 | 5 | 124.5,168.1,118.4,149.1,134.3 | 134.3 |
| 128 | 5 | 267.9,315.9,313.8,306.3,282.3 | 306.3 |

All calls returned success. No D compiler available in this measurement
environment. Not a backend benchmark, release qualification or attacker-cost
estimate. No production default is changed. Measure on low-end and desktop
targets, with exact compiler/native package provenance, warm/cold latency,
median and tail, peak RSS, concurrency, constrained-memory failure and
full unlock latency before selecting a profile.

## Secret lifetime inventory

| Material | Existing ownership / cleanup | Qualification target |
| --- | --- | --- |
| Caller input | caller-owned bytes | document caller cleanup, avoid strings |
| SecretBuffer | non-GC malloc, volatile zero before free, disabled copy | verify optimized code, move/reset/clear, scoped callback contract |
| Password KEK | fixed temporary buffer, sodium_memzero | every error/exception path, no retention |
| Session vault key | SecretBuffer, explicit lock | prompt explicit invalidation, no reliance on GC finalizer |
| Decrypted payload and replacement table | mutable arrays, explicit sodium zeroing | audit allocation/exception paths; prefer bounded owned non-GC scratch if justified |
| FIDO2 PIN and PRF output | temporary native/stack buffers and libfido2-owned memory | review upstream cleanup and all paths, no logs |
| Native store plaintext | provider-owned / caller-scoped data | verify platform release and wipe guarantees separately |
| Future combined factors | not implemented | clear derived inputs and wrapping key on all exits |

Evidence paths: source/credentials/secret.d; vault/core.d, sodium.d,
session.d, protector.d; fido2/protector.d; PLATFORM_STORES.md.
This inventory is not a finding of an exploitable vulnerability.

## Memory protection design

Keep the root package free of mandatory libsodium dependency. Evaluate
page-isolated native allocation with platform-specific locking and dump
exclusion, or optional sodium guarded allocation in the vault backend.
Never lock arbitrary shared malloc pages and then claim isolated ownership;
page rounding, quotas and overlapping locks must be considered. Wipe before
unlock/free. Evaluate Linux mlock and MADV_DONTDUMP, Windows VirtualLock,
macOS mlock and platform dump behavior independently. Guard pages protect
against some memory errors, not malicious code. No global process dump policy
changes without explicit consumer consent.

Distinguish ordinary zeroized memory, best-effort enhanced protection and
required enhanced protection. Do not claim locked/dump-excluded status if
the native operation failed. Strict protection must fail closed; best-effort
must report actual capabilities without exposing pointers or contents.
Do not add a throwing or silently weakened constructor to the stable API
without separate compatibility review. Preserve @safe scoped acquisition,
noncopyable ownership, explicit clear and narrow @trusted native boundaries.

Account for transient double allocation during reset, stack spills, registers,
foreign library copies, swap, hibernation and crash reporting. No complete
process compromise guarantee. Never use real credentials in tests or dumps.

## Verification and admission

- Reproducible native benchmark harness with synthetic inputs and output
  zeroization; retain raw samples and environment metadata.
- DMD/LDC debug/release/DIP1000 tests and optimized assembly inspection for
  non-elidable wipe; negative scope/copy/format tests remain mandatory.
- Allocation failure, reset, move, empty buffer, callback failure, wrong
  password, authentication failure, cancellation and session lock tests.
- Native lock/dump capability success and failure tests in isolated subprocesses;
  test resource quotas and cleanup without exposing real secrets.
- Legacy KDF boundary fixtures, unknown profiles, aggregate concurrency and
  allocation budget tests; no plaintext on rejected or failed operation.
- Benchmark on representative low-end and desktop systems; do not change
  default until evidence and security review accepted.

No runtime changes in this ADR. #71 remains open for measured target
qualification and implementation; #72 consolidates release evidence.
Local workspace documents unavailable.

References: https://www.rfc-editor.org/rfc/rfc9106.html
https://doc.libsodium.org/password_hashing/default_phf
https://doc.libsodium.org/memory_management
