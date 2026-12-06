#!/usr/bin/env bash
# Require the intended diagnostic at the negative fixture, not merely failure.
# Shared by the fast, native-platform and release compiler gates.
set -euo pipefail
export LC_ALL=C
: "${DC:?Set DC to the qualified D compiler}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
check() {
    local fixture=$1 pattern=$2 flags=$3 log="$work/$1.log" rc=0
    local root="tests/compile-negative/$fixture"
    # Positive consumer/unit gates separately establish a working toolchain.
    DFLAGS="$flags" dub build --root="$root" --compiler="$DC" --force >"$log" 2>&1 || rc=$?
    cat "$log"
    if (( rc == 0 || rc >= 126 )); then
        echo "Unexpected build exit status $rc for $fixture" >&2
        return 1
    fi
    # Normalize Windows path separators and CRLF before matching diagnostics.
    tr "\\\\" "/" < "$log" | tr -d "\\r" > "$work/$fixture.normalized"
    # Match the diagnostic on the fixture source line, never a dependency error.
    if ! grep -E "(${fixture}/source/|^source/|^\./source/)app\.d\([0-9]+(,[0-9]+)?\): Error: .*" "$work/$fixture.normalized" | grep -E "$pattern" > /dev/null; then
        echo "Missing expected diagnostic for $fixture" >&2
        return 1
    fi
    echo "Expected diagnostic verified: $fixture"
}
check secret-implicit-string 'cannot implicitly convert.*SecretBuffer.*string' ''
check secret-scope-escape '(assigning scope variable|scope variable.*escape).*bytes.*escaped|assigning scope variable.*bytes.*global variable.*escaped' '-preview=dip1000'
check secret-copy 'SecretBuffer.*(not copyable|disabled postblit)' ''
check secret-format 'SecretBuffer.*(not copyable|disabled postblit)' ''
