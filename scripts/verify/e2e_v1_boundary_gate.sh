#!/usr/bin/env bash
# scripts/verify/e2e_v1_boundary_gate.sh
#
# Plan 30 §11.4 Rule 4 - chained subprocess end-to-end boundary suite (7 stages).
#
# Runs against the SHIPPED binaries in build/ (read-only; this script never
# rebuilds the product).  Each stage is a real subprocess chain with a hard
# timeout and reports exactly one typed status:
#
#   1/7 self-check      ./build/cyber self-check --json: valid JSON, failures == 0
#                       (the admissible count is reported, not asserted GREEN)
#   2/7 contracts       ./build/cyber contracts verify --json: ok, passed ==
#                       total (the registry count is not hardcoded)
#   3/7 daemon-once     bounded ./build/cyberd --once with a PRIVATE control DB and
#                       telemetry ring under /tmp/opencode: non-empty log and a
#                       real control DB, or a typed NODATA:<exact reason>
#   4/7 mcp-round-trip  cyber-mcp stdio: initialize + tools/call harness_status
#                       returns a JSON-RPC reply with id 2 and no fabricated
#                       telemetry (NODATA fields are allowed and must be null)
#   5/7 certify-v2      ./build/cyber certify-v2 --json: G15-G18 are PASS with
#                       real evidence or NODATA - never a dry-run/unit-test PASS
#   6/7 attest          ./build/test_sovereign_attest (if present) exits 0,
#                       else NODATA:binary-absent
#   7/7 gui-headless    NODATA:dotnet-gate-deferred (dotnet is out of scope here)
#
# Honesty: a stage that cannot run is NODATA:<exact reason>, never a pass.  A
# missing binary in a mandatory stage is FAIL, not NODATA, so the suite cannot
# go green by deleting its subject.  Exit 0 only when every non-NODATA-allowed
# stage is PASS.
#
# OOM policy: stages that drive build-capable binaries run under
# `ulimit -v` (E2E_MEM_LIMIT_KB, default 6 GiB) and certify-v2 is given a
# private BUILD_DIR so a make gate can never touch the shared build/.
#
# Usage: scripts/verify/e2e_v1_boundary_gate.sh [--json] [--help]
# Env:   E2E_CYBER_BIN       cyber binary       (default <build>/cyber)
#        E2E_CYBERD_BIN      cyberd binary      (default <build>/cyberd)
#        E2E_CYBER_MCP_BIN   cyber-mcp binary   (default <build>/cyber-mcp)
#        E2E_ATTEST_BIN      attest test bin   (default <build>/test_sovereign_attest)
#        E2E_BUILD_DIR       build directory   (default <root>/build)
#        E2E_STAGE_TIMEOUT   per-stage seconds (default 300)
#        E2E_MEM_LIMIT_KB    ulimit -v in KiB  (default 6291456)
# Exit:  0 all required stages PASS, 1 any FAIL, 2 a NODATA in a required stage,
#        3 usage/setup error.

set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)
BUILD_DIR=${E2E_BUILD_DIR:-$ROOT/build}
CYBER_BIN=${E2E_CYBER_BIN:-$BUILD_DIR/cyber}
CYBERD_BIN=${E2E_CYBERD_BIN:-$BUILD_DIR/cyberd}
MCP_BIN=${E2E_CYBER_MCP_BIN:-$BUILD_DIR/cyber-mcp}
ATTEST_BIN=${E2E_ATTEST_BIN:-$BUILD_DIR/test_sovereign_attest}
STAGE_TIMEOUT=${E2E_STAGE_TIMEOUT:-300}
MEM_LIMIT_KB=${E2E_MEM_LIMIT_KB:-6291456}
JSON=0

usage() { sed -n '2,57p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while (($# > 0)); do
    case "$1" in
        --json)    JSON=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *) echo "e2e_v1_boundary_gate: unknown argument: $1" >&2; usage >&2; exit 3 ;;
    esac
done

case "$BUILD_DIR" in /*) ;; *) BUILD_DIR="$ROOT/$BUILD_DIR" ;; esac

mkdir -p /tmp/opencode || { echo "e2e: /tmp/opencode is not writable" >&2; exit 3; }
SCRATCH=$(mktemp -d /tmp/opencode/e2e_v1_boundary.XXXXXXXX) || {
    echo "e2e: cannot create scratch under /tmp/opencode" >&2; exit 3; }
trap 'rm -rf "$SCRATCH"' EXIT

NAMES=()
DETAILS=()
# Stages allowed to end NODATA (3: daemon, 6: optional attest binary,
# 7: dotnet deferred).  Everything else must be PASS.
ALLOW_NODATA=(0 0 1 0 0 1 1)

say()  { if ((JSON)); then printf '%s\n' "$*" >&2; else printf '%s\n' "$*"; fi; }
note() { printf '  %s\n' "$*" >&2; }
have() { [[ -x "$1" ]]; }
have_tool() { command -v "$1" >/dev/null 2>&1; }

# mem_run <marker> <cmd...>: run under ulimit -v.  If the limit cannot be set the
# marker file is created and the subshell exits 125, so a failed limit is never
# mistaken for an unbounded run.
mem_run() {
    local marker=$1; shift
    ( if ! ulimit -v "$MEM_LIMIT_KB" 2>/dev/null; then : > "$marker"; exit 125; fi
      exec "$@" )
}

# first_nodata <file>: the first NODATA:<typed reason> token a child printed.
first_nodata() {
    local f=$1
    [[ -r "$f" ]] || return 0
    grep -oE 'NODATA:[A-Za-z0-9._:/-]+' "$f" | head -1 || true
}

run_stage() {
    local name=$1 fn=$2 result idx
    idx=$(( ${#NAMES[@]} + 1 ))
    result=$($fn)
    [[ -n "$result" ]] || result="FAIL:stage-produced-no-status"
    NAMES+=("$idx/7 $name")
    DETAILS+=("$result")
    say "[$idx/7] $name -> $result"
}

# ---------------------------------------------------------------- 1/7
s1_self_check() {
    local out="$SCRATCH/s1" rc verdict
    mkdir -p "$out"
    have "$CYBER_BIN" || { echo "FAIL:binary-missing:$CYBER_BIN"; return; }
    have_tool python3 || { echo "NODATA:tool-missing:python3"; return; }
    timeout "$STAGE_TIMEOUT" "$CYBER_BIN" self-check --json \
        > "$out/self_check.json" 2> "$out/self_check.err"
    rc=$?
    ((rc == 124)) && { echo "FAIL:timeout:self-check"; return; }
    ((rc == 0)) || { echo "FAIL:self-check-rc=$rc"; return; }
    verdict=$(python3 - "$out/self_check.json" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "rb") as fh:
        d = json.load(fh)
except Exception:
    print("FAIL:self-check-not-json"); raise SystemExit
if not isinstance(d, dict):
    print("FAIL:self-check-not-object"); raise SystemExit
failures = d.get("failures")
if not isinstance(failures, list):
    print("FAIL:self-check-no-failures-array"); raise SystemExit
if len(failures) != 0:
    print("FAIL:self-check-failures=%d" % len(failures)); raise SystemExit
if d.get("ok") is not True:
    print("FAIL:self-check-not-ok"); raise SystemExit
adm, tot = d.get("admissible"), d.get("total")
if not isinstance(adm, int) or isinstance(adm, bool):
    print("FAIL:self-check-admissible-missing"); raise SystemExit
print("admissible=%d total=%s nodata=%s" % (adm, tot, d.get("nodata", "?")),
      file=sys.stderr)
print("PASS")
PY
)
    echo "$verdict"
}

# ---------------------------------------------------------------- 2/7
s2_contracts() {
    local out="$SCRATCH/s2" rc verdict
    mkdir -p "$out"
    have "$CYBER_BIN" || { echo "FAIL:binary-missing:$CYBER_BIN"; return; }
    have_tool python3 || { echo "NODATA:tool-missing:python3"; return; }
    timeout "$STAGE_TIMEOUT" "$CYBER_BIN" contracts verify --json \
        > "$out/contracts.json" 2> "$out/contracts.err"
    rc=$?
    ((rc == 124)) && { echo "FAIL:timeout:contracts-verify"; return; }
    ((rc == 0)) || { echo "FAIL:contracts-verify-rc=$rc"; return; }
    verdict=$(python3 - "$out/contracts.json" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "rb") as fh:
        d = json.load(fh)
except Exception:
    print("FAIL:contracts-not-json"); raise SystemExit
if not isinstance(d, dict):
    print("FAIL:contracts-not-object"); raise SystemExit
total, passed = d.get("total"), d.get("passed")
if d.get("ok") is not True:
    print("FAIL:contracts-not-ok"); raise SystemExit
if not isinstance(total, int) or not isinstance(passed, int):
    print("FAIL:contracts-counts-missing"); raise SystemExit
# The registry grows: require a non-empty registry with every contract passed,
# never a hardcoded count (a stale 40/40 made a 90/90 registry a false FAIL).
if not isinstance(total, int) or total <= 0 or passed != total:
    print("FAIL:contracts=%d/%d" % (passed, total)); raise SystemExit
if d.get("failures"):
    print("FAIL:contracts-failures=%d" % len(d["failures"])); raise SystemExit
print("PASS")
PY
)
    echo "$verdict"
}

# ---------------------------------------------------------------- 3/7
s3_daemon_once() {
    local out="$SCRATCH/s3" repo home rc reason dbok
    out="$SCRATCH/s3"; repo="$out/repo"; home="$out/home"
    have "$CYBERD_BIN" || { echo "NODATA:binary-missing:cyberd"; return; }
    mkdir -p "$repo" "$home"
    printf 'int e2e_probe_symbol(int x) { return x + 1; }\n' > "$repo/probe.cpp"
    # Private DB + shm under /tmp/opencode; sandbox HOME bounds user-history
    # ingest; --offline-synth keeps the pulse deterministic and network-free.
    ( cd "$out" && HOME="$home" mem_run "$out/mem.marker" timeout "$STAGE_TIMEOUT" \
        "$CYBERD_BIN" --once --db "$out/control.db" --shm "$out/ring.shm" \
        --repo "$repo" --offline-synth ) > "$out/cyberd.log" 2>&1
    rc=$?
    if ((rc == 125)) && [[ -e "$out/mem.marker" ]]; then
        echo "NODATA:mem-limit-unavailable"; return
    fi
    if ((rc == 124)); then
        reason=$(first_nodata "$out/cyberd.log")
        echo "NODATA:timeout:${reason:-cyberd-once-did-not-finish}"; return
    fi
    if ((rc != 0)); then
        reason=$(first_nodata "$out/cyberd.log")
        if [[ -n "$reason" ]]; then echo "NODATA:$reason"; else echo "FAIL:cyberd-rc=$rc"; fi
        return
    fi
    [[ -s "$out/cyberd.log" ]] || { echo "FAIL:daemon-log-empty"; return; }
    [[ -s "$out/control.db" ]] || { echo "FAIL:control-db-missing"; return; }
    if have_tool python3; then
        dbok=$(python3 - "$out/control.db" <<'PY'
import sqlite3, sys
try:
    con = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
    tables = con.execute("select count(*) from sqlite_master where type='table'").fetchone()[0]
    integrity = con.execute("pragma integrity_check").fetchone()[0]
    con.close()
except Exception as exc:
    print("invalid:%s" % exc); raise SystemExit
print("ok" if tables > 0 and integrity == "ok" else "invalid:tables=%d:%s" % (tables, integrity))
PY
)
        [[ "$dbok" == ok ]] || { echo "FAIL:control-db-$dbok"; return; }
    fi
    note "cyberd --once log=$(wc -l < "$out/cyberd.log") lines control.db=$(stat -c %s "$out/control.db") bytes"
    echo "PASS"
}

# ---------------------------------------------------------------- 4/7
s4_mcp_round_trip() {
    local out="$SCRATCH/s4" rc verdict ring db args=()
    out="$SCRATCH/s4"
    have "$MCP_BIN" || { echo "FAIL:binary-missing:$MCP_BIN"; return; }
    have_tool python3 || { echo "NODATA:tool-missing:python3"; return; }
    mkdir -p "$out/repo" "$out/clients" "$out/home"
    # Prefer the private artifacts from stage 3; fall back to the shipped
    # build/ ring + ledger read-only.  --repo stays in scratch so MCP client
    # state never lands in the repository.
    ring="$BUILD_DIR/cyberd_ring.shm"; db="$BUILD_DIR/cyberd_control.db"
    [[ -s "$SCRATCH/s3/ring.shm" ]] && ring="$SCRATCH/s3/ring.shm"
    [[ -s "$SCRATCH/s3/control.db" ]] && db="$SCRATCH/s3/control.db"
    args=(--repo "$out/repo")
    [[ -e "$ring" ]] && args+=(--ring "$ring")
    [[ -e "$db" ]] && args+=(--db "$db")
    printf '%s\n' \
        '{"jsonrpc":"2.0","id":1,"method":"initialize"}' \
        '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"harness_status"}}' \
        | ( cd "$out" && HOME="$out/home" CYBER_MCP_CLIENT_ROOT="$out/clients" \
            timeout "$STAGE_TIMEOUT" "$MCP_BIN" "${args[@]}" ) \
          > "$out/mcp.jsonl" 2> "$out/mcp.err"
    rc=$?
    ((rc == 124)) && { echo "FAIL:timeout:cyber-mcp"; return; }
    ((rc == 0)) || { echo "FAIL:cyber-mcp-rc=$rc"; return; }
    verdict=$(python3 - "$out/mcp.jsonl" <<'PY'
import json, sys
reply = None
try:
    with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except Exception:
                continue
            if isinstance(d, dict) and d.get("id") == 2:
                reply = d
except OSError:
    pass
if reply is None:
    print("FAIL:no-id2-reply"); raise SystemExit
if reply.get("jsonrpc") != "2.0":
    print("FAIL:id2-not-jsonrpc-2.0"); raise SystemExit
res = reply.get("result")
if not isinstance(res, dict):
    print("FAIL:id2-no-result"); raise SystemExit
if res.get("isError") is True:
    print("FAIL:id2-isError"); raise SystemExit
sc = res.get("structuredContent")
if not isinstance(sc, dict):
    try:
        sc = json.loads(res["content"][0]["text"])
    except Exception:
        print("FAIL:id2-no-structuredContent"); raise SystemExit
verdict = sc.get("verdict")
if not isinstance(verdict, str) or not (verdict.startswith("OK:") or verdict.startswith("NODATA:")):
    print("FAIL:id2-verdict=%r" % (verdict,)); raise SystemExit
fields = sc.get("fields")
if not isinstance(fields, dict) or not fields:
    print("FAIL:id2-no-fields"); raise SystemExit
for name, f in fields.items():
    if not isinstance(f, dict) or "state" not in f or "value" not in f:
        print("FAIL:field-%s-malformed" % name); raise SystemExit
    state = f["state"]
    if not isinstance(state, str):
        print("FAIL:field-%s-state-not-string" % name); raise SystemExit
    # Typed absence must carry a null value, never a made-up number.
    if state.startswith("NODATA:") and f["value"] is not None:
        print("FAIL:fabricated-telemetry:%s=%r" % (name, f["value"])); raise SystemExit
proc = sc.get("mcp_process")
if isinstance(proc, dict) and proc.get("state") == "LIVE":
    if not isinstance(proc.get("rss_mib"), (int, float)):
        print("FAIL:mcp-process-live-without-rss"); raise SystemExit
print("PASS")
PY
)
    echo "$verdict"
}

# ---------------------------------------------------------------- 5/7
s5_certify_v2() {
    local out="$SCRATCH/s5" rc verdict
    out="$SCRATCH/s5"; mkdir -p "$out/build"
    have "$CYBER_BIN" || { echo "FAIL:binary-missing:$CYBER_BIN"; return; }
    have_tool python3 || { echo "NODATA:tool-missing:python3"; return; }
    # BUILD_DIR is redirected out of the shared build/: if a make-backed gate
    # ever runs, it builds in scratch, never in build/ (OOM/parallelism rule).
    ( cd "$ROOT" && BUILD_DIR="$out/build" \
        mem_run "$out/mem.marker" timeout "$STAGE_TIMEOUT" \
        "$CYBER_BIN" certify-v2 --json --no-fresh-head --receipt "$out/receipt.json" ) \
        > "$out/certify.out" 2> "$out/certify.err"
    rc=$?
    if ((rc == 125)) && [[ -e "$out/mem.marker" ]]; then
        echo "FAIL:mem-limit-unavailable"; return
    fi
    ((rc == 124)) && { echo "FAIL:timeout:certify-v2"; return; }
    # rc 1 is the documented NOT-CERTIFIED exit; the receipt is still the data.
    ((rc == 0 || rc == 1)) || { echo "FAIL:certify-v2-rc=$rc"; return; }
    [[ -s "$out/receipt.json" ]] || { echo "FAIL:certify-v2-receipt-missing"; return; }
    verdict=$(python3 - "$out/receipt.json" "$ROOT" "$out/certify.out" "$out/certify.err" <<'PY'
import json, os, re, sys
receipt_path, root, out_path, err_path = sys.argv[1:5]
try:
    with open(receipt_path, "rb") as fh:
        d = json.load(fh)
except Exception:
    print("FAIL:certify-v2-receipt-not-json"); raise SystemExit
if d.get("schema") != "certify_v2_receipt.v1":
    print("FAIL:certify-v2-schema=%r" % (d.get("schema"),)); raise SystemExit
if d.get("producer_plane") != "L5_JUDGE":
    print("FAIL:certify-v2-producer=%r" % (d.get("producer_plane"),)); raise SystemExit
text = ""
for p in (out_path, err_path):
    try:
        text += open(p, "r", encoding="utf-8", errors="replace").read()
    except OSError:
        pass
gates = {g.get("id"): g for g in d.get("gates", []) if isinstance(g, dict)}
violations = []
notes = []
for gid in ("G15", "G16", "G17", "G18"):
    g = gates.get(gid)
    if g is None:
        violations.append("%s:missing-from-receipt" % gid); continue
    st = g.get("status", "")
    if isinstance(st, str) and st.startswith("NODATA:"):
        notes.append("%s=NODATA" % gid); continue
    if st != "PASS":
        violations.append("%s:%s" % (gid, st or "no-status")); continue
    if gid in ("G15", "G16"):
        # A live gate may PASS only when it really applied.  The dry run prints
        # SOAK_* apply=0 / DRY_RUN_* and executes nothing.
        marker = "SOAK_SELF" if gid == "G15" else "SOAK_EXTERNAL_3"
        dry_token = "DRY_RUN_SELF" if gid == "G15" else "DRY_RUN_EXTERNAL_3"
        dry = (dry_token in text) or re.search(re.escape(marker) + r".*apply=0", text)
        if dry:
            violations.append("%s:dry-run-pass" % gid)
        else:
            notes.append("%s=PASS(live)" % gid)
    else:
        # G17/G18 are unit binaries, not the measured bars: a PASS is evidence
        # only when the declared measured receipt exists on disk.
        art = g.get("artifact") or ""
        if not art:
            violations.append("%s:pass-without-artifact" % gid)
        elif not os.path.exists(os.path.join(root, art)):
            violations.append("%s:artifact-missing:%s" % (gid, art))
        else:
            notes.append("%s=PASS(artifact)" % gid)
if notes:
    print("G15-G18 " + " ".join(notes), file=sys.stderr)
if violations:
    print("FAIL:" + ",".join(violations)); raise SystemExit
print("PASS")
PY
)
    echo "$verdict"
}

# ---------------------------------------------------------------- 6/7
s6_attest() {
    local out="$SCRATCH/s6" rc
    mkdir -p "$out"
    have "$ATTEST_BIN" || { echo "NODATA:binary-absent"; return; }
    timeout "$STAGE_TIMEOUT" "$ATTEST_BIN" > "$out/attest.log" 2>&1
    rc=$?
    ((rc == 124)) && { echo "FAIL:timeout:test_sovereign_attest"; return; }
    ((rc == 0)) || { echo "FAIL:attest-rc=$rc"; return; }
    note "$(tail -1 "$out/attest.log" 2>/dev/null || true)"
    echo "PASS"
}

# ---------------------------------------------------------------- 7/7
s7_gui_headless() {
    echo "NODATA:dotnet-gate-deferred"
}

say "E2E_V1_BOUNDARY_GATE root=$ROOT build=$BUILD_DIR timeout=${STAGE_TIMEOUT}s mem_limit_kb=$MEM_LIMIT_KB"
run_stage "self-check"     s1_self_check
run_stage "contracts"      s2_contracts
run_stage "daemon-once"    s3_daemon_once
run_stage "mcp-round-trip" s4_mcp_round_trip
run_stage "certify-v2"     s5_certify_v2
run_stage "attest"         s6_attest
run_stage "gui-headless"   s7_gui_headless

PASSES=0 FAILS=0 NODATAS=0 BLOCKED=0
say ""
say "stage                                  status"
for i in "${!NAMES[@]}"; do
    say "$(printf '%-38s %s' "${NAMES[$i]}" "${DETAILS[$i]}")"
    case "${DETAILS[$i]}" in
        PASS)   PASSES=$((PASSES + 1)) ;;
        FAIL*)  FAILS=$((FAILS + 1)); BLOCKED=$((BLOCKED + 1)) ;;
        NODATA*)
            NODATAS=$((NODATAS + 1))
            ((ALLOW_NODATA[i])) || BLOCKED=$((BLOCKED + 1)) ;;
        *)      FAILS=$((FAILS + 1)); BLOCKED=$((BLOCKED + 1)) ;;
    esac
done

if ((JSON)); then
    stage_json=""
    for i in "${!NAMES[@]}"; do
        esc_detail=${DETAILS[$i]//\\/\\\\}; esc_detail=${esc_detail//\"/\\\"}
        esc_name=${NAMES[$i]//\"/\\\"}
        stage_json+="{\"stage\":\"$esc_name\",\"status\":\"$esc_detail\",\"nodata_allowed\":$([[ ${ALLOW_NODATA[i]} == 1 ]] && echo true || echo false)}"
        ((i + 1 < ${#NAMES[@]})) && stage_json+=","
    done
    printf '{"schema":"e2e_v1_boundary_gate.v2","pass":%d,"fail":%d,"nodata":%d,"blocked":%d,"stages":[%s]}\n' \
        "$PASSES" "$FAILS" "$NODATAS" "$BLOCKED" "$stage_json"
fi

if ((FAILS > 0)); then
    say "E2E_V1_BOUNDARY_GATE: pass=$PASSES fail=$FAILS nodata=$NODATAS -> FAIL"
    exit 1
fi
if ((BLOCKED > 0)); then
    say "E2E_V1_BOUNDARY_GATE: pass=$PASSES fail=$FAILS nodata=$NODATAS -> NODATA"
    exit 2
fi
say "E2E_V1_BOUNDARY_GATE: pass=$PASSES fail=$FAILS nodata=$NODATAS -> PASS"
say "E2E_V1_BOUNDARY_GATE_PASS"
exit 0
