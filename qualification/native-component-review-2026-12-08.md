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

## Additional verified LDC backend archives

- Encrypted Vault: run 47944411526, artifact 16113929404, SHA256 5d94e8cc0435b53c0047a353b979200e676e71e72c79bb59f57afdf41da92be5.
- Secret Service: run 47944411532, artifact 16115644024, SHA256 10bd206fca9519d4a0409cddd4cf3caea70be363d6992bfd25a1bf2e164db50a.

Both downloaded ZIP hashes and internal linked-dependencies.json hashes matched the corresponding metadata and report. Inspected ELF mappings and original advisory details (not just summary fields, which are absent in these Ubuntu records).

Encrypted Vault: 13 matches, gcc-14 maps to libgcc-s1 and glibc to libc6. Secret Service: 21 matches; same GCC and libc mapping, plus GLib (libglib, libgio, libgobject, libgmodule), util-linux (libblkid1, libmount1), and required dbus-x11. No libstdc++ in either observed ELF closure. The six GCC component mismatch candidates therefore apply to all three observed LDC test executable closures, not necessarily static code or other consumers.

UBUNTU-CVE-2026-78410 describes privileged mount(8) restricted bind-mount behavior. Observed util-linux libraries do not establish use of that executable or affected operation. Additional component/operation mismatch candidate; remains OPEN pending caller analysis.

D-Bus findings -120749, -128886, -128987 concern daemon monitoring, nonce-tcp transport and socket write handling respectively. D-Bus is an external service dependency, so absence of libdbus from ELF does not establish non-applicability. The four GLib records remain OPEN; three original details are truncated in the archived records, requiring fuller vendor evidence. -86469 concerns g_file_replace destination replacement.

Across the historical 27 residual IDs, nine distinct IDs now have component/operation mismatch evidence (six GCC, two systemd, one util-linux). All remain OPEN. The evidence covers LDC qualification executables only; DMD archive inspection, static code and external service closure remain outstanding.

## DMD cross-check

Downloaded and independently inspected the three DMD ZIP archives:
- Encrypted Vault 16114099208: SHA256 10e6d1ed2d0fe0d049bafb50d4864f15629eac81b3c36da291239a93cc8fad81.
- Secret Service 16116486535: SHA256 8171851604ae2c59ce67c96559d34d00348752afb14fddf22e21979e63019ce2.
- FIDO2 16116446406: SHA256 892707c014207a07f3008666ff6710dd4a6302ae89a36e71f7bef65f8607b897.

All three archive hashes match previously retrieved GitHub metadata. All three SHA256 hashes of linked-dependencies.json match their native-advisories/report.json inventory_sha256. Source/version/binary-package lists agree with the corresponding LDC reports; finding counts are 13, 21 and 19 respectively. GCC maps to libgcc-s1 only in all six inventories, systemd to libudev1 in FIDO2, util-linux to libblkid1/libmount1 in Secret Service. DMD archive inspection is now complete for this run. Static linkage, dynamically loaded code and external service closure remain unqualified; no disposition is changed to non-applicable.
