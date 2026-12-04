# Protected memory

The unlocked encrypted-vault session retains its 32-byte random vault key in an isolated native mapping, not a malloc allocation. Both password and external-key unlock paths require successful mapping; failure returns backendFailure and the store invalidates the session. No heap fallback. Locking and Linux dump exclusion are best effort for the existing API; actual evidence is retained internally, not exposed as a consumer guarantee. Windows and macOS do not claim dump exclusion. Strict lock/lock-and-dump policies are internal primitives, not yet public options.

Ordinary SecretBuffer values retain their existing non-GC allocation and wipe contract. Caller input, temporary stack/native buffers, decrypted record payloads, and OS or foreign-library copies are not covered by the retained-key mapping. Neither page locking nor dump advice protects against a compromised process, privileged access, hibernation or every crash-reporting mechanism. No global process dump policy is changed. Consumers must explicitly lock vaults; GC finalization is not prompt destruction.

Replacement acquires the new mapping before copying key bytes and wiping the old mapping; transient double allocation is possible. Mapping release follows volatile wipe and explicit unlock. Native release failure handling and real lock quota tests remain qualification work under #80.

CI checks native mapping, simulated protection failures, lifecycle, optimized volatile wipe and disassembly on Linux x86-64. Earlier run 47326814337 showed DMD 2.111.0 byte loop and LDC 1.41.0 eight-byte unrolled loop plus tail, both retaining zero stores. This is not qualification of every architecture or compiler build.
