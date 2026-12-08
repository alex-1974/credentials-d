# Controlled Linux compiler comparison

The comparison fixes DUB at 1.40.0 for DMD 2.111.0/2.112.1/2.113.0 and LDC
1.41.0/1.42.0/1.43.0. Fast and portability workflows retain their separate
roles. This is not a raised public support floor or a release promotion.

The current develop source base is `9cf5b1aea905e0b4b2666243211418eb24d6ec27`.
All six controlled compilers pass actual units, the external consumer, basic
example, store contract, release build and the existing four-diagnostic
negative gate: 36 top-level commands, including 24 specifically diagnosed
compile rejections. Commands, source hashes and compiler/frontend/backend/DUB
identities are retained under `docs/qualification/compiler-dub-2026-12-08/`.
The earlier 54-command receipt on the old released main base fba75e3 remains
separately labeled `compiler-dub-2026-12-08-historical-main`; it does not
qualify current source changes by inheritance.

Current develop uses verified compiler installers. The fixed-DUB step reuses
the existing signed and checksum-verified DMD 2.111 installer with isolated
export files, then exposes only its DUB executable through a private PATH
entry. It neither replaces the selected compiler/DC nor uses a new unverified
installer. A real cold local installation passes its signature/checksum and
DUB 1.40 version checks; the outer compiler environment export file remains
empty. Its log is retained. Portability jobs are untouched.

The ordinary local comparison uses the preinstalled controlled toolchains and
never rewrites system executables or global DUB registrations. Actual compiler
selection, positive and negative contracts remain unchanged. Production source
is unchanged relative to current develop. Full hosted qualification on the
exact PR head remains required; no main/tag/release/Pages promotion is implied.
