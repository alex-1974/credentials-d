#!/usr/bin/env bash
# Linux x86_64 release installation: authenticate before extraction.
set -euo pipefail
umask 077
: "${RUNNER_TEMP:?}" "${GITHUB_PATH:?}" "${GITHUB_ENV:?}"
compiler="${1:?compiler required}"
case "$compiler" in
    dmd-2.111.0) expected=63bd32222b51a406e365904aea6761cd4de3cb1de02f003a370b5961196caa77 ;;
    dmd-2.112.1) expected=7768855612bcc482104d642fed5db44a81f2ff7589d9497e081b966d6204d271 ;;
    dmd-2.113.0) expected=b342ab8bd40cc0c46407692b31d7cd69661ff01da686234f426949e881727294 ;;
    *) echo "Unsupported compiler" >&2; exit 1 ;;
esac
test "$(uname -s)" = Linux
test "$(uname -m)" = x86_64
version="${compiler#dmd-}"
work="$(mktemp -d "$RUNNER_TEMP/verified-dmd.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
fingerprint=F3F896F3274BBD9BBBA59058710592E7FB7AF6CA
download() {
    curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 20 --max-time 300 --max-filesize 200000000 --output "$2" "$1"
}
url="https://downloads.dlang.org/releases/2.x/$version/dmd.$version.linux.tar.xz"
archive="$work/archive.tar.xz"
download "$url" "$archive"
printf '%s  %s\n' "$expected" "$archive" | sha256sum --check --strict
download "$url.sig" "$work/archive.sig"
download https://dlang.org/d-keyring.gpg "$work/upstream.gpg"
gpg --batch --no-options --import "$work/upstream.gpg"
gpg --batch --no-options --export "$fingerprint" > "$work/trusted.gpg"
test -s "$work/trusted.gpg"
gpgv --keyring "$work/trusted.gpg" --status-fd 1 "$work/archive.sig" "$archive" > "$work/status.log"
awk -v f="$fingerprint" '$1=="[GNUPG:]" && $2=="VALIDSIG" && $NF==f {ok++} END {exit !(ok==1)}' "$work/status.log"
if grep -Eq '^\[GNUPG:\] (EXPKEYSIG|EXPSIG|REVKEYSIG|KEYEXPIRED|SIGEXPIRED|BADSIG|ERRSIG) ' "$work/status.log"; then exit 1; fi
cat "$work/status.log"
echo "Verified $compiler linux-x86_64 SHA-256 $expected"
mkdir "$work/extracted"
tar --extract --xz --file "$archive" --directory "$work/extracted" --no-same-owner --no-same-permissions
root="$work/extracted/dmd2/linux/bin64"
test -x "$root/dmd"
test -x "$root/dub"
"$root/dmd" --version
"$root/dub" --version
printf '%s\n' "$root" >> "$GITHUB_PATH"
printf 'DC=%s\nDMD=%s\n' "$root/dmd" "$root/dmd" >> "$GITHUB_ENV"
rm -rf "$GNUPGHOME" "$work/upstream.gpg" "$work/trusted.gpg" "$work/archive.sig" "$archive"
trap - EXIT
