# Toolchain download provenance — 2026-12-06

Scope: source and lockfile review of setup-dlang at 5d239e99bc553874d9362e7e6aeeac9454b6789f. No claim that bundled JavaScript has been independently rebuilt or audited.

## Findings

- [action.yml](https://github.com/dlang-community/setup-dlang/blob/5d239e99bc553874d9362e7e6aeeac9454b6789f/action.yml): verify_sig defaults to true, but only applies when a signature is available. DUB defaults to any.
- [src/d.ts](https://github.com/dlang-community/setup-dlang/blob/5d239e99bc553874d9362e7e6aeeac9454b6789f/src/d.ts): compiler cache hits bypass the download and signature check. Fresh DMD stable releases supply a signature URL; LDC.fromUrl explicitly passes undefined as the signature argument. Thus verify_sig=true does not verify LDC archives. Separate DUB downloads also lack a signature check in the reviewed path.
- [src/gpg.ts](https://github.com/dlang-community/setup-dlang/blob/5d239e99bc553874d9362e7e6aeeac9454b6789f/src/gpg.ts): DMD verification downloads the public keyring from dlang.org at execution time. No independently pinned key fingerprint or keyring digest was identified in this function.
- [src/utils.ts](https://github.com/dlang-community/setup-dlang/blob/5d239e99bc553874d9362e7e6aeeac9454b6789f/src/utils.ts): download retries use the GitHub tool-cache download function; retries do not independently establish artifact authenticity.
- Explicit compiler versions in our workflows constrain selection but do not establish immutable archive identity.

## Runtime lockfile inventory

The [package-lock.json](https://github.com/dlang-community/setup-dlang/blob/5d239e99bc553874d9362e7e6aeeac9454b6789f/package-lock.json) declares 34 non-development package entries. Selected security-relevant entries: @actions/core 1.11.1, @actions/tool-cache 2.0.2, @actions/http-client 2.2.3, typed-rest-client 2.3.1, undici 5.29.0, qs 6.15.1, semver 6.3.1. The source lockfile is not proof of the exact bundled dependency graph. Advisory applicability review and bundle provenance remain pending.

## Disposition

Do not claim verified compiler downloads on the strength of the action pin or verify_sig setting. For release admission, establish independently trusted archive digests/signing keys for every selected compiler/platform, verify before extraction or execution, and define cache trust and DUB/runtime provenance. Never bootstrap trusted digests by simply accepting the same unverified download. A post-install executable hash is useful evidence but not a substitute for pre-execution authenticity. Keep this release qualification condition open until verified. No production changes.
