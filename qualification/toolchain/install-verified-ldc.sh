#!/usr/bin/env bash
# Linux x86_64, isolated GitHub-hosted runner. Verify before extraction.
set -euo pipefail
umask 077
: "${RUNNER_TEMP:?}" "${GITHUB_PATH:?}" "${GITHUB_ENV:?}"
compiler="${1:?compiler required}"
case "$compiler" in ldc-1.41.0|ldc-1.42.0|ldc-1.43.0) ;; *) echo "Unsupported compiler" >&2; exit 1 ;; esac
test "$(uname -s)" = Linux
test "$(uname -m)" = x86_64
version="${compiler#ldc-}"
work="$(mktemp -d "$RUNNER_TEMP/verified-ldc.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
archive="$work/compiler.tar.xz"
url="https://github.com/ldc-developers/ldc/releases/download/v$version/ldc2-$version-linux-x86_64.tar.xz"
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 20 --max-time 300 --max-filesize 150000000 --output "$archive" "$url"
python3 qualification/toolchain/verify-ldc-archive.py "$compiler" "$archive"
mkdir "$work/extracted"
tar --extract --xz --file "$archive" --directory "$work/extracted" --no-same-owner --no-same-permissions
root="$work/extracted/ldc2-$version-linux-x86_64"
test -x "$root/bin/ldc2"
test -x "$root/bin/dub"
"$root/bin/ldc2" --version
"$root/bin/dub" --version
printf '%s\n' "$root/bin" >> "$GITHUB_PATH"
printf 'DC=%s\n' "$root/bin/ldc2" >> "$GITHUB_ENV"
printf 'DMD=%s\n' "$root/bin/ldc2" >> "$GITHUB_ENV"
# Keep the verified installation for subsequent steps, never reuse a cache.
rm "$archive"
trap - EXIT
