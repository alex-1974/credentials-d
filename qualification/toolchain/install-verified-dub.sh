#!/usr/bin/env bash
# Select only DUB from the already-qualified signed DMD 2.111 distribution.
# Keep the separately installed/verified compiler and its DC unchanged.
set -euo pipefail
umask 077
: "${RUNNER_TEMP:?}" "${GITHUB_PATH:?}" "${GITHUB_ENV:?}"
work="$(mktemp -d "$RUNNER_TEMP/controlled-dub.XXXXXXXX")"
# Isolate the existing installer's compiler/PATH exports. Its retained verified
# installation remains available, but this step exposes only the DUB executable.
GITHUB_PATH="$work/paths" GITHUB_ENV="$work/environment" \
    bash qualification/toolchain/install-verified-dmd.sh dmd-2.111.0
IFS= read -r compiler_bin < "$work/paths"
test -x "$compiler_bin/dub"
version="$("$compiler_bin/dub" --version)"
[[ "$version" == 'DUB version 1.40.0,'* ]] || {
    echo "Expected verified DUB 1.40.0: $version" >&2
    exit 1
}
mkdir "$work/bin"
ln -s "$compiler_bin/dub" "$work/bin/dub"
printf '%s\n' "$work/bin" >> "$GITHUB_PATH"
echo "$version"
