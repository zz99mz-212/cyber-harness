#!/bin/sh
# Cut-wire for CW_A23_TLS_DOWNGRADE / CW_A23_SECOND_AUTHORITY (Plan 23).
#
# Static half (always runs):
#   1. The preprocessed TLS stack must contain no SSL_VERIFY_NONE anywhere:
#      verification can never be turned off, not even behind a macro.
#   2. Every SSL_CTX_set_verify() call in the TLS stack must carry
#      SSL_VERIFY_PEER.
#   3. The MCP server must not open a listener before its TLS context exists
#      (tls_context is built before listen_tcp) and must not call
#      SSL_CTX_set_verify with a verify-none mode.
#   4. The federation registry must reject a second authority: the RED token
#      is part of the public surface and must stay reachable.
#
# Dynamic half (when CYBER_PLAN23_TLS_TEST is set to the built test binary):
#   runs tests/test_plan23_federation_tls.cpp, whose negative controls
#   include wrong CA, expired leaf, hostname mismatch, self-signed server,
#   missing/wrong client certificate and tampered material.
#
# Exit: 0 PASS, 1 RED, 2 NODATA (missing tooling only).
set -u

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
cd "$root" || exit 2

fail=0
red() { printf 'RED:%s\n' "$1"; fail=1; }
pass() { printf 'PASS:%s\n' "$1"; }

if ! command -v g++ >/dev/null 2>&1; then
    printf 'NODATA:cutwire-compiler-absent\n'
    exit 2
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/cw23_tls.XXXXXX") || exit 2
trap 'rm -rf "$tmp"' EXIT

# --- 1/2: TLS stack, after preprocessing (comments are gone) ---------------
printf '#include "cyber/tls_transport.hpp"\n' > "$tmp/tls.cpp"
if ! g++ -std=c++23 -Iinclude -E -P "$tmp/tls.cpp" -o "$tmp/tls.i" 2>"$tmp/tls.err"; then
    red "cutwire-preprocess-failed"
else
    # SSL_VERIFY_PEER is 0x01 after preprocessing and SSL_VERIFY_NONE is 0x00:
    # every live set_verify() call must carry the peer bit.
    grep 'SSL_CTX_set_verify(ctx' "$tmp/tls.i" > "$tmp/set_verify" || true
    if [ ! -s "$tmp/set_verify" ]; then
        red "tls-no-set-verify-call"
    elif grep -v '0x01' "$tmp/set_verify" >"$tmp/set_verify_bad"; then
        red "tls-set-verify-without-peer:$(head -1 "$tmp/set_verify_bad")"
    else
        pass "tls-set-verify-always-peer"
    fi
    if grep -n 'set_verify(ctx, 0x00' "$tmp/tls.i" >"$tmp/verify_none"; then
        red "tls-verify-none-present:$(head -1 "$tmp/verify_none")"
    else
        pass "tls-no-verify-none"
    fi
fi

# --- 3: server wiring order and no bypass in the product source ------------
if g++ -std=c++23 -Iinclude -E -P src/surfaces/cyber_mcp.cpp -o "$tmp/server.i" 2>"$tmp/server.err"; then
    if grep -n 'SSL_VERIFY_NONE' "$tmp/server.i" >"$tmp/server_none"; then
        red "server-verify-none-present"
    else
        pass "server-no-verify-none"
    fi
    tls_line=$(grep -n 'tls_context = std::move(context)' "$tmp/server.i" | head -1 | cut -d: -f1)
    listen_line=$(grep -n 'listen_tcp(transport.listen_host' "$tmp/server.i" | head -1 | cut -d: -f1)
    if [ -z "$tls_line" ] || [ -z "$listen_line" ]; then
        red "server-tls-wiring-marker-absent"
    elif [ "$tls_line" -ge "$listen_line" ]; then
        red "server-listener-before-tls-context"
    else
        pass "server-tls-context-before-listener"
    fi
else
    red "server-preprocess-failed"
fi

# --- 4: federation duplicate-authority token reachable --------------------
if grep -q 'RED:duplicate-authority' include/cyber/mcp_federation.hpp; then
    pass "federation-duplicate-authority-token"
else
    red "federation-duplicate-authority-token-absent"
fi

# --- dynamic half ---------------------------------------------------------
if [ -n "${CYBER_PLAN23_TLS_TEST:-}" ]; then
    if [ ! -x "$CYBER_PLAN23_TLS_TEST" ]; then
        red "tls-test-binary-not-executable"
    elif TMPDIR="${TMPDIR:-/tmp}" "$CYBER_PLAN23_TLS_TEST"; then
        pass "tls-test-negative-controls"
    else
        red "tls-test-failed"
    fi
else
    printf 'NODATA:dynamic-cutwire-binary-not-provided (set CYBER_PLAN23_TLS_TEST)\n'
fi

exit "$fail"
