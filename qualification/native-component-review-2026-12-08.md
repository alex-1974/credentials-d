# Native component-level review — 2026-12-08

Evidence: FIDO2 LDC run 47944411472, job 147065987038, artifact 16114863518. Downloaded ZIP SHA256 independently matched 1ae97dc597679daf4c45165b98d4f291106e92a9181a7af75b780174611dbb89. Inspected linked inventory, report and vendor advisory JSON.

## Component mismatch triage

The observed source gcc-14 maps only to libgcc-s1:amd64 in the selected FIDO2 ELF inventory. The following vendor descriptions refer to libstdc++ functionality:

| Advisory | Component/function | Disposition |
|---|---|---|
| UBUNTU-CVE-2026-102010 | libstdc++ priority queue erase_if | component mismatch candidate |
| UBUNTU-CVE-2026-114690 | libstdc++ parallel search | component mismatch candidate |
| UBUNTU-CVE-2026-114691 | std::vector<bool> | component mismatch candidate |
| UBUNTU-CVE-2026-115455 | wide-character bitset extraction | component mismatch candidate |
| UBUNTU-CVE-2026-115456 | std::from_chars | component mismatch candidate |
| UBUNTU-CVE-2026-125709 | libstdc++ file streams | component mismatch candidate |
| UBUNTU-CVE-2026-121876 | systemd-gpt-auto-generator in confidential guest VM | component mismatch candidate |
| UBUNTU-CVE-2026-40228 | systemd-journald ForwardToWall | component mismatch candidate |

The systemd source maps to libudev1:amd64 in this inventory. These eight findings are not automatically closed: static linkage, runtime-loaded code, host services and other platform configurations remain outside this evidence. No claim about the security of the compiler or runner as a whole.

## Remaining direct-component review

OpenSSL 3.0.13-0ubuntu3.18: UBUNTU-CVE-2026-120665 (ECH), -120666 (AES-SIV), -121481 (EVP_EncodeBlock length), -95690 (DTLS reassembly). Assess libfido2 crypto/transport call paths and linked symbols before disposition.

glibc: UBUNTU-CVE-2016-20013 (sha256crypt/sha512crypt), -2026-100290 (regex allocation failure), -2026-115819 (wide scanf), -2026-121757 (CP949 iconv), -2026-121758 (ISO-2022-CN-EXT iconv), -2026-124024 (IBM1390/1399 iconv), -2026-126765 (glob allocation failure). Assess actual caller and reachability including D runtime and native libraries.

All 19 remaining FIDO2 IDs remain OPEN. This is component-level triage based on vendor descriptions, not final exploitability assessment. The other backend archives must be assessed separately.

## Cross-backend ELF corroboration

Downloaded and independently verified the following original LDC archives against their GitHub SHA256 metadata; inspected linked-dependencies.json directly (no binaries executed):

| Backend | Artifact | SHA256 |
|---|---|---|
| Vault Core | 16097364544 | 9b5d7ed19cfb5c02958ae4834213c8b74828c95f801781125d48b52fb70168f7 |
| Secret Service | 16098388723 | 3ee37cff5cc91a299da3fcdda3d49410869d3add681c152ff40f637e40df8705 |
| FIDO2 (patched) | 16114863518 | 1ae97dc597679daf4c45165b98d4f291106e92a9181a7af75b780174611dbb89 |

All three inventories resolve libgcc_s.so.1 (libgcc-s1:amd64); none resolves libstdc++.so.6. This corroborates the six GCC source-package component mismatch candidates for all three observed LDC executable paths. It does not exclude static linkage, compiler exposure, dlopen or daemon-side exposure. Do not mark the findings resolved on this evidence alone.

Vault Core resolves libsodium, libm, libgcc_s, libc and the ELF loader. Secret Service resolves libsecret, GIO/GObject/GLib/GModule, libgcrypt, libmount and other dependencies, but no direct libdbus shared library in this executable inventory. The separately launched D-Bus service remains in scope; absence from the executable loader list is not a D-Bus advisory clearance. FIDO2 resolves libcrypto.so.3 but not libssl.so.3; TLS/DTLS-only findings require separate component and reachability confirmation. AES-SIV and EVP encoding findings remain in scope for libcrypto review.

The two older archives contain schema-1 native advisory reports, not full vendor advisory records. No new vendor severity or applicability conclusion is inferred from them. DMD archives and actual daemon executable dependencies still require review.
