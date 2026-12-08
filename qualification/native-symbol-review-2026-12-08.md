# Native symbol review — 2026-12-08

PR #117 head 4d2a2e46503409ed6ef27e65eb54f92d970e5548, merged 1f48d794c0ca9a6b2efb89e5c4fa025668aa535f; nine workflows successful. Inspected six downloaded ZIP files using Python zipfile, hashlib and JSON; compared SHA256 against GitHub artifact metadata and linked-dependencies.json against report inventory_sha256.

| Backend | DMD artifact | LDC artifact | Findings per compiler |
|---|---|---|---|
| Encrypted Vault | 16151384212 | 16151787707 | 13 |
| Secret Service | 16150932744 | 16150797910 | 21 |
| FIDO2 | 16150659080 | 16150997485 | 19 |

Examined UND symbol records from each executable and each resolved library, stripping version suffixes. Both compiler configurations agree on the following observations:
- No imported symbol with Itanium C++ mangling prefix _Z in the examined records. This supports the six GCC/libstdc++ component mismatch candidates; it does not exclude static or unobserved code.
- All three executables import __isoc99_sscanf and dlsym. This is not evidence of wide scanf use or attacker control.
- FIDO2 libcrypto imports dlopen and dlsym. libfido2 imports __isoc23_sscanf; no direct SSL_, DTLS_, EVP_EncodeBlock or EVP_.*SIV import observed. Generic EVP APIs and dynamic provider selection are not ruled out.
- Secret Service libglib imports iconv, iconv_open and iconv_close. Actual conversion encodings and input provenance remain to be established.
- libsecret imports g_file_replace_contents_async and g_file_replace_contents_finish. GLib file-replacement advisory cannot be dismissed without reviewing the underlying call path.
- libmount and libselinux import mount; the util-linux advisory concerns privileged mount operations, not automatically every mount call.
- libgmodule, libmount and libselinux import dlopen; external D-Bus service and modules remain outside the observed closure.

## Disposition

Five OpenSSL baseline IDs remain remediated in Ubuntu CI only. All 27 residual baseline IDs remain OPEN. Symbol evidence strengthens component mismatch triage but cannot establish full non-reachability, particularly for stripped or statically linked code, generic APIs, dynamic loading and separate processes. No additional collection mechanism is proposed at this stage: next review must address specific advisory prerequisites and source call paths, or record the unresolved limitation for maintainer release review.
