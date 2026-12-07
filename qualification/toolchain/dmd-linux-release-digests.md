# DMD release archive digests

Obtained after successful signature verification against primary fingerprint F3F896F3274BBD9BBBA59058710592E7FB7AF6CA in PR #99, run 47634169408 (2026-12-06). Linux x86_64 only.

- 2.111.0: `63bd32222b51a406e365904aea6761cd4de3cb1de02f003a370b5961196caa77` — [qualification job](https://github.com/alex-1974/credentials-d/actions/runs/47634169408/job/146033320121)
- 2.112.1: `7768855612bcc482104d642fed5db44a81f2ff7589d9497e081b966d6204d271` — [qualification job](https://github.com/alex-1974/credentials-d/actions/runs/47634169408/job/146033320234)
- 2.113.0: `b342ab8bd40cc0c46407692b31d7cd69661ff01da686234f426949e881727294` — [qualification job](https://github.com/alex-1974/credentials-d/actions/runs/47634169408/job/146033320247)

The installer requires both the frozen digest and the pinned signer on every fresh download. No cache or fallback. Revocation freshness remains dependent on the supplied key material. Other CI platforms are not covered.
