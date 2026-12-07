# Native DMD archive trust

Frozen hashes in install-verified-native-dmd.py derive from successful GPG qualification PR #106, run 47861699088, jobs 146777206040 (Windows) and 146777206707 (macOS). Primary fingerprint F3F896F3274BBD9BBBA59058710592E7FB7AF6CA. Native installation checks exact bytes; unlike Linux installer, it does not refresh GPG material per installation. Separate signature qualification is required for digest changes and release review. Revocation freshness is not guaranteed by a frozen digest.
