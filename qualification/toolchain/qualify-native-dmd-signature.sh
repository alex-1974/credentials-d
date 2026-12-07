#!/usr/bin/env bash
# Qualify official DMD archives without extracting or executing them.
set -euo pipefail
umask 077
version="${1:?DMD version required}"
target="${2:?platform required}"
case "$version:$target" in
    2.111.0:windows) filename="dmd.$version.windows.7z" ;;
    2.113.0:osx) filename="dmd.$version.osx.tar.xz" ;;
    *) echo "Unsupported native DMD release" >&2; exit 1 ;;
esac
: "${RUNNER_TEMP:?}"
work="$(mktemp -d "$RUNNER_TEMP/dmd-signature.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
fingerprint=F3F896F3274BBD9BBBA59058710592E7FB7AF6CA
download() {
    curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 20 --max-time 300 --max-filesize 200000000 --output "$2" "$1"
}
download https://dlang.org/d-keyring.gpg "$work/upstream.gpg"
gpg --batch --no-options --import "$work/upstream.gpg"
gpg --batch --no-options --export "$fingerprint" > "$work/trusted.gpg"
test -s "$work/trusted.gpg"
url="https://downloads.dlang.org/releases/2.x/$version/$filename"
download "$url" "$work/archive.bin"
download "$url.sig" "$work/archive.sig"
mkdir -p "$RUNNER_TEMP/native-dmd-signature-evidence"
evidence="$RUNNER_TEMP/native-dmd-signature-evidence"
# gpgv uses only the explicitly selected keyring. Require exact primary fingerprint.
gpgv --keyring "$work/trusted.gpg" --status-fd 1 "$work/archive.sig" "$work/archive.bin" > "$evidence/signature-status.log"
awk -v f="$fingerprint" '$1=="[GNUPG:]" && $2=="VALIDSIG" && $NF==f {ok++} END {exit !(ok==1)}' "$evidence/signature-status.log"
if grep -Eq '^\[GNUPG:\] (EXPKEYSIG|EXPSIG|REVKEYSIG|KEYEXPIRED|SIGEXPIRED|BADSIG|ERRSIG) ' "$evidence/signature-status.log"; then exit 1; fi
cat "$evidence/signature-status.log"
{ git rev-parse HEAD; printf 'Source: %s\n' "$url"; sha256sum "$work/archive.bin"; } | tee "$evidence/archive.log"
printf 'modified' >> "$work/archive.bin"
if gpgv --keyring "$work/trusted.gpg" --status-fd 1 "$work/archive.sig" "$work/archive.bin" > "$evidence/negative.log" 2>&1; then
    echo "Modified archive accepted" >&2
    exit 1
fi
grep -E '^\[GNUPG:\] BADSIG ' "$evidence/negative.log"
