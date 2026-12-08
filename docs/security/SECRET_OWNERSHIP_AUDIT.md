# Secret ownership audit — initial source review

Baseline: `0ef20ea04bb4b0a745c363dcebd7e11a8f8f42c9`, 2026-12-08. This is a scoped source review, not independent certification or an exhaustive FFI implementation audit.

| Location | Ownership and cleanup observed | Residual limitation |
|---|---|---|
| source/credentials/secret.d | Noncopyable native malloc owner; volatile wipe before free; allocation-keyed scoped borrow guard | No locking/dump exclusion, no concurrent owner access guarantee |
| vault/session.d:27–91 | Retained key in ProtectedPages; set/setV2 use bestEffort; explicit clear | No consumer strict policy; finalization not timely |
| vault/core.d:484–580 | KDF reads scoped password; admission released on exit; unwrap KEK explicitly wiped | Stack/compiler copies and libsodium internals not covered; review all callers |
| vault/core.d:592–640, 988–1021 | GC plaintext allocation; decrypt failure and parse status failure cleanup | Not page protected; caller ownership and exceptional exits need systematic review |
| vault/core.d:1366–1400 | Rotation duplicates plaintext via bytes.dup; scope(exit) zero | Additional GC plaintext copy; prioritize elimination or bounded native ownership |
| fido2/protector.d:1426–1473 | Validated NUL-terminated PIN in best-effort native pages; scoped synchronous operation and cleanup | No strict policy, libfido2 internal copies not verified |
| fido2/protector.d:1161–1251 | Assertion owner freed on scope exit; hmac-secret pointer/length from assertion | Verify native library zeroization and all local output cleanup; do not infer wipe from free |
| secret_service/store.d:299,349,416,621 | SecretValue ownership released with unref; input scoped | Native IPC/library copies and wiping not established by this review |
| macos/store.d:181–192,270–292,404–419 | CFData returned/created and released; intentional synchronous copied input | CFRelease does not establish zeroization; retain correct ownership |
| windows/store.d:238–241,334–335,434 | Explicit credential blob wipe before CredFree; scoped input | OS-internal copies outside local control |
| source/credentials/memory_store.d:133–179 | Test backend explicitly wipes on replace/delete/clearAll | Not a protected production store |

Paths abbreviated relative to their backend source trees. No real secrets used.

## Follow-up order

1. Inspect exception paths for decrypted payload creation and ownership transfer; add cleanup regression coverage where feasible.
2. Remove or reduce the rotation duplicate without relaxing scoped lifetime, authentication or resource bounds.
3. Review all KDF and hardware-derived key outputs and failure paths, including native ABI ownership.
4. Specify consumer protection policy scope (retained keys vs temporary data, platform capabilities, failure behavior) before changing any API/default.
5. Update PROTECTED_MEMORY.md with verified newer qualification evidence, preserving platform and process-compromise limitations.

Do not claim universal memory protection or infer native zeroization from a release function. Issue #80 and release qualification #85 remain open.
