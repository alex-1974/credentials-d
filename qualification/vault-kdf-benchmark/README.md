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
