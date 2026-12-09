# Vault KDF benchmark

Linux, synthetic data only. Install a supported D compiler, DUB and libsodium development package. Use a fresh private directory and record compiler, native package, CPU, OS, memory and cgroup limits.

```sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
uname -a
lscpu
free -m
pkg-config --modversion libsodium
/usr/bin/time -v dub run --root=qualification/vault-kdf-benchmark --build=release -- "$work/benchmark.vault" 10
```

The tool requires a nonexistent vault path. It emits native Argon2id timings for six candidate profiles and end-to-end unlock timings for the existing 64 MiB/3 profile. One warmup per profile is omitted. No automatic parameter reduction; failed native calls or unlocks terminate the run. The tool leaves a synthetic encrypted vault in the supplied directory; remove that directory after recording results. The fixed zero salt and public password are for this benchmark only.

CI runs a one-sample smoke, not representative performance qualification. Run serially on representative low-end and desktop systems; report raw timings, median/tail, native package provenance, memory pressure and peak RSS. The time wrapper includes compilation and is not isolated per-profile RSS; use a separately built executable and isolated measurement when quantifying runtime memory. No stronger write default is authorized by this harness.

## Isolated CI evidence

The optional fourth argument selects a single native profile (e.g. `256:3`) or `unlock`; the original invocation defaults to `all`. Build release once, then invoke the executable directly under GNU time for each profile. The native gate records ten post-warmup samples per profile, per-process peak RSS, CPU/cgroup and compiler metadata, and the executable hash. Unlock RSS includes setup and warmup. Hosted CI evidence does not substitute for representative consumer devices. No change to KDF defaults or admission policy.

## Concurrent full-unlock measurement

Modes `concurrent2` and `concurrent8` use distinct synthetic vault files and
synchronized worker starts, exercising actual process-local admission rather
than an isolated counter or raw native KDF. Each round records worker status
and wall latency, omitting the first warmup; failed unlocks must remain locked.
Sequential unlock recovery must succeed after all workers join. Rejection counts
are scheduling-dependent, not a proof of maximum simultaneous derivations;
the independent admission-boundary tests remain mandatory. GNU time peak RSS
includes setup, warmup and all worker threads. No production costs or limits
are changed. Use a fresh private directory and remove all generated files.

## Controlled native allocation failure (Linux)

Mode `constrained` creates and locks a synthetic vault, then temporarily lowers
its process soft RLIMIT_AS to current mapped virtual bytes plus 16 MiB. The
64 MiB Argon2 allocation is expected to fail. The original limit is restored
before checking failure status and three successive successful unlocks. This
is address-space exhaustion, not a physical RAM or cgroup OOM test. A runner
that cannot establish the controlled limit fails the test rather than skipping.
Use one sample and a fresh path. CI runs in a separate process with a timeout.

## Qualification receipt — 2026-12-09

PR #134 head c189049a72a9f6bf2f6578a1d125a56f196817d4, merged as
bfe5828329950cee8fb9d86485c104921e56067f. All ten PR workflows passed.
Encrypted Vault Gate run 48267007360, jobs 148174895017 (DMD 2.111.0,
Intel Xeon 6975P-C) and 148174894502 (LDC 1.41.0, AMD EPYC 9V45).
Raw job logs directly reviewed; ten post-warmup samples per profile.
Rounded medians in milliseconds and peak RSS in KiB:

| MiB/ops | DMD ms | DMD RSS | LDC ms | LDC RSS |
| --- | ---: | ---: | ---: | ---: |
| 64/3 | 62 | 69768 | 76 | 69140 |
| 128/3 | 140 | 135356 | 158 | 134868 |
| 256/3 | 297 | 266648 | 333 | 266056 |
| 512/3 | 665 | 529400 | 707 | 528804 |
| 64/5 | 81 | 69716 | 101 | 69168 |
| 128/5 | 199 | 135468 | 233 | 134792 |
| full unlock 64/3 | 55 | 69948 | 67 | 69068 |

Both two-worker runs accepted 20/20 attempts. Both eight-worker runs accepted
20/80 and rejected 60/80 with storageFailure; all subsequent sequential
recovery checks succeeded. Peak RSS for two/eight workers: DMD 135580/136436
KiB, LDC 135100/135836 KiB. Controlled RLIMIT_AS failure and recovery passed:
DMD mapped 11333632 bytes, temporary limit 28110848; LDC mapped 10641408,
limit 27418624. These are synthetic hosted x86-64 results, not comparable
compiler benchmarks, physical RAM exhaustion tests, or attacker-cost estimates.

## Policy disposition and representative-target handoff

Keep the released 64 MiB/3 write default and accepted legacy read range;
no silent downgrade, automatic tuning, or new profile admission. Keep the
512 MiB requested-memory budget and two-slot limit: RSS includes additional
native/runtime overhead, so this is not a total-memory ceiling. Observed
contention is consistent with slot admission, not a proof of all schedules.
The current software implementation is qualified within the tested scope.

Before any default change, #71/#85 must collect the same harness on actual
supported low-end and desktop devices, with exact commit, compiler, libsodium
version, CPU, RAM, OS and effective process/cgroup limits, idle and realistic
load, ten or more samples, latency distribution and peak RSS, plus concurrent
and constrained recovery results. Candidate profiles must meet interactive
latency and resource limits without weakening approved security requirements.
Do not substitute hosted server evidence for that decision. No new default
is authorized. Physical target evidence is not available in this review.
