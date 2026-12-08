# Controlled Linux compiler comparison

The comparison fixes DUB at 1.40.0 for DMD 2.111.0/2.112.1/2.113.0 and LDC
1.41.0/1.42.0/1.43.0. Fast and portability workflows retain their separate
roles. This is not a raised public support floor or a release promotion.

2026-12-08 source base `fba75e377540e726ce42e6496a46dcbcb7842116`: all six compilers pass
actual units, external consumer, basic-store example, store contract,
release build and four intended negative forms.
54 command outcomes are recorded under `docs/qualification/compiler-dub-2026-12-08/`
with exact source hashes, compiler/frontend/backend, DUB and logs.
Negative logs are inspected for their intended diagnostics, not counted
as passes solely because an unrelated build failed.

Only workflow/toolchain selection and evidence change; production sources
remain unchanged. Hosted checks on the final PR head remain required.
No main/tag/release/Pages promotion is implied.
