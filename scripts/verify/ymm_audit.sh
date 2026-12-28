#!/usr/bin/env bash
# scripts/verify/ymm_audit.sh
#
# Plan 30 §11.5.3 - loop-scoped non-LTO %ymm audit + stale-artifact pre-hash.
#
# For every audited object:
#   * refuse LLVM/GCC LTO bitcode and objects without a symbol table;
#   * derive the AVX2 allowlist from the source: a symbol is AVX2-target-
#     attributed only when its function is annotated in src/ with a macro whose
#     definition carries target("avx2...").  Classification is therefore by
#     annotation, never by a name substring ("bind" is a kernel, "run_avx2" may
#     be an honest scalar dispatcher);
#   * for every symbol OUTSIDE the allowlist (scalar control): assert ZERO
#     in-loop %ymm instructions (a loop is a backward branch whose target is an
#     instruction inside the same function).  Non-loop %ymm is reported and
#     fails too with --strict-total;
#   * for every allowlisted symbol that exists: assert it actually emits %ymm,
#     unless it is a real dispatcher (its calls resolve to other allowlisted
#     kernels, never to scalar helpers) or a compiler-split `.cold` fragment.
#
# Then the receipt freshness check: hash the receipt before the probe, rewrite it
# after a passing probe, and fail RED:stale-result-document if the hash did not
# change (i.e. the probe re-used a stale document).
#
# Typed absence (Law 3): a missing object / build dir / symbol class / source
# mapping is NODATA:<reason>, counted as NOT passed.  Never a silent pass.
#
# Usage:
#   scripts/verify/ymm_audit.sh [--build-dir DIR] [--objects "a.o b.o"]
#                               [--source-root DIR]...
#                               [--receipt PATH] [--json] [--strict-total] [--help]
#
# --source-root adds a directory searched for the .cpp behind each object, in
# addition to src/, tests/, fuzz/ and benchmarks/.  It lets fixtures live
# outside the tree (e.g. /tmp/opencode) without touching the repository.
# Exit: 0 all passed, 1 RED finding, 2 NODATA only (not passed), 3 usage.
#
# --json emits one object on stdout (findings go to stderr):
#   {"schema":"ymm_audit.v1",
#    "status":"PASS" | "RED:<reason>" | "NODATA:<reason>",
#    "pass":N,"red":N,"nodata":N,"objects_checked":N,
#    "scalar_ymm":N,"scalar_ymm_instructions":N,
#    "avx2_ymm":N,"avx2_ymm_instructions":N,
#    "findings":[...],"nodata_reasons":[...]}
# `scalar_ymm` is kept as an alias of `scalar_ymm_instructions` for the G13
# producer.  When nothing could be measured the numeric fields are null, never
# 0-as-a-pass (Law 3).

set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)

BUILD_DIR="$ROOT/build"
RECEIPT="/tmp/opencode/ymm_audit_receipt.json"
OBJECTS_ARG=""
JSON=0
STRICT_TOTAL=0
SOURCE_ROOTS=()
if [[ -n "${YMM_AUDIT_SOURCE_ROOTS:-}" ]]; then
    IFS=':' read -r -a _env_roots <<< "$YMM_AUDIT_SOURCE_ROOTS"
    SOURCE_ROOTS+=("${_env_roots[@]}")
fi

usage() {
    awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

while (($# > 0)); do
    case "$1" in
        --build-dir)    BUILD_DIR=${2:?--build-dir needs a value}; shift 2 ;;
        --objects)      OBJECTS_ARG=${2:?--objects needs a value}; shift 2 ;;
        --source-root)  SOURCE_ROOTS+=("${2:?--source-root needs a value}"); shift 2 ;;
        --receipt)      RECEIPT=${2:?--receipt needs a value}; shift 2 ;;
        --json)         JSON=1; shift ;;
        --strict-total) STRICT_TOTAL=1; shift ;;
        --help|-h)      usage; exit 0 ;;
        *) echo "ymm_audit: unknown argument: $1" >&2; usage >&2; exit 3 ;;
    esac
done

case "$BUILD_DIR" in /*) ;; *) BUILD_DIR="$ROOT/$BUILD_DIR" ;; esac
case "$RECEIPT" in /*) ;; *) RECEIPT="$ROOT/$RECEIPT" ;; esac

if ((JSON)) && ! command -v jq >/dev/null 2>&1; then
    echo "ymm_audit: NODATA:json-emitter-unavailable:jq" >&2
    exit 2
fi

# ---------------------------------------------------------------- bookkeeping
RED_COUNT=0
NODATA_COUNT=0
PASS_COUNT=0
FINDINGS=()
NODATA=()
OBJ_RECEIPTS=()
SCALAR_YMM_TOTAL=0
AVX2_YMM_TOTAL=0
OBJECTS_CHECKED=0

say()  { if ((JSON == 0)); then printf '%s\n' "$*"; else printf '%s\n' "$*" >&2; fi; }
red()  { RED_COUNT=$((RED_COUNT + 1)); FINDINGS+=("$1"); say "RED:$1"; }
nodata() { NODATA_COUNT=$((NODATA_COUNT + 1)); NODATA+=("$1"); say "NODATA:$1"; }
pass() { PASS_COUNT=$((PASS_COUNT + 1)); say "PASS:$1"; }

json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }

# ------------------------------------------------------- loop-scoped analyzer
# Reads `objdump -d --no-show-raw-insn` on stdin. Emits one line per symbol:
#   SYMBOL<TAB>TOTAL_YMM<TAB>IN_LOOP_YMM<TAB>CALLS
# A loop range is [backward-branch target, branch address]; an instruction is
# in-loop when its address falls inside such a range of the same function.
# The fifth field is the comma-joined set of call targets (relocation symbol,
# else the text inside <...>), so a "dispatcher" can be required to actually
# dispatch into an allowlisted vector kernel. objdump -dr is used for that.
read -r -d '' YMM_AWK <<'AWK'
function pad(s) { while (length(s) < 16) s = "0" s; return s }
function norm_target(t) {
    sub(/[-+]0x[0-9a-fA-F]+$/, "", t)
    sub(/@.*$/, "", t)
    return t
}
function flush(   i, k, a, t, nb, bt, bb, total, loop, calls, targets, seen) {
    if (sym == "") return
    nb = 0
    for (i = 1; i <= n; i++) {
        if ((i in jt) && (pad(jt[i]) in inset)) {
            t = pad(jt[i]); a = pad(addr[i])
            if (t < a) { nb++; bt[nb] = t; bb[nb] = a }
        }
    }
    total = 0; loop = 0; calls = 0; targets = ""
    delete seen
    for (i = 1; i <= n; i++) {
        if (call[i]) {
            calls++
            t = (i in reloc) ? reloc[i] : rawcall[i]
            if (t != "" && !(t in seen)) {
                seen[t] = 1
                targets = targets (targets == "" ? "" : ",") t
            }
        }
        if (ymm[i]) {
            total++
            a = pad(addr[i])
            for (k = 1; k <= nb; k++) if (bt[k] <= a && a <= bb[k]) { loop++; break }
        }
    }
    printf "%s\t%d\t%d\t%d\t%s\n", sym, total, loop, calls, targets
}
/^[[:space:]]*[0-9a-f]+: R_X86_64_/ {
    reloc[n] = norm_target($3)
    next
}
/^[0-9a-f]+ <.*>:/ {
    flush()
    sym = $2; gsub(/[<>:]/, "", sym)
    n = 0; delete addr; delete ymm; delete jt; delete inset; delete call
    delete reloc; delete rawcall
    next
}
/^[[:space:]]*[0-9a-f]+:/ {
    a = $1; sub(/:$/, "", a)
    n++; addr[n] = a; inset[pad(a)] = 1
    if ($0 ~ /%ymm/) ymm[n] = 1
    if ($0 ~ /[ \t]call[q]?[ \t]/) {
        call[n] = 1
        if (match($0, /<[^>]+>/)) rawcall[n] = norm_target(substr($0, RSTART + 1, RLENGTH - 2))
    }
    if ($0 ~ /[ \t](j[a-z]+|loop[a-z]*)[ \t]+[0-9a-f]+ </) {
        match($0, /[ \t](j[a-z]+|loop[a-z]*)[ \t]+[0-9a-f]+ </)
        t = substr($0, RSTART, RLENGTH)
        sub(/^[ \t]*(j[a-z]+|loop[a-z]*)[ \t]+/, "", t)
        sub(/[ \t]*<$/, "", t)
        jt[n] = t
    }
}
END { flush() }
AWK

# ---------------------------------------------------- source-derived allowlist
# Scans one source file for `#define NAME ... target("avx2` macros, then for
# every non-preprocessor use of such a macro collects the first identifier
# followed by '(' plus the scope written before it (e.g. "MetaGNN::forward_avx2"
# or "bind").  Emits "QUALIFIER<TAB>FUNCTION" (QUALIFIER may be empty).
read -r -d '' ANNOT_AWK <<'AWK'
{ line[NR] = $0 }
/^[[:space:]]*#define/ && /target\("avx2/ {
    s = $0
    sub(/^[[:space:]]*#define[[:space:]]+/, "", s)
    sub(/[^A-Za-z0-9_].*/, "", s)
    if (s != "") macros[s] = 1
}
END {
    for (i = 1; i <= NR; i++) {
        l = line[i]
        if (l ~ /^[[:space:]]*#/) continue
        for (m in macros) {
            idx = index(l, m)
            if (!idx) continue
            rest = substr(l, idx + length(m))
            off = 0
            while (match(rest, /[A-Za-z_][A-Za-z0-9_]*/)) {
                name = substr(rest, RSTART, RLENGTH)
                after = substr(rest, RSTART + RLENGTH)
                if (after ~ /^[[:space:]]*\(/) {
                    pos = idx + length(m) + off + RSTART - 1
                    q = ""
                    j = pos - 1
                    while (j >= 1) {
                        c = substr(l, j, 1)
                        if (c ~ /[A-Za-z0-9_:]/) { q = c q; j-- } else break
                    }
                    sub(/:+$/, "", q)
                    print q "|" name
                    break
                }
                off += RSTART + RLENGTH - 1
                rest = after
            }
        }
    }
}
AWK

find_source() { # object path -> source path (empty when unmapped)
    local base
    base=$(basename "$1" .o)
    local hit
    local -a roots=("$ROOT/src" "$ROOT/tests" "$ROOT/fuzz" "$ROOT/benchmarks" "${SOURCE_ROOTS[@]}")
    hit=$(find "${roots[@]}" -name "$base.cpp" -type f 2>/dev/null | LC_ALL=C sort | head -1)
    printf '%s' "$hit"
}

run_annotations() { # source path -> "QUALIFIER<TAB>FUNCTION" lines
    awk "$ANNOT_AWK" "$1" | sort -u
}

matches_annotation() { # demangled head, qualifier, function
    local head=$1 q=$2 fn=$3
    if [[ -n "$q" ]]; then
        [[ "$head" == *"::$q::$fn" ]]
    else
        [[ "$head" == *"::$fn" ]]
    fi
}

is_allowlisted_target() { # raw call-target symbol -> 0 when it is an AVX2 kernel
    local raw=$1 dem head i
    dem=$(printf '%s' "$raw" | c++filt 2>/dev/null || printf '%s' "$raw")
    head=${dem%%(*}
    for i in "${!afn[@]}"; do
        if matches_annotation "$head" "${aq[$i]}" "${afn[$i]}"; then return 0; fi
    done
    return 1
}

# -------------------------------------------------------------- object input
OBJ_LIST=()
if [[ -n "$OBJECTS_ARG" ]]; then
    # shellcheck disable=SC2206
    OBJ_LIST=($OBJECTS_ARG)
    for i in "${!OBJ_LIST[@]}"; do
        case "${OBJ_LIST[$i]}" in /*) ;; *) OBJ_LIST[$i]="$ROOT/${OBJ_LIST[$i]}" ;; esac
    done
else
    if [[ ! -d "$BUILD_DIR" ]]; then
        nodata "build-dir-missing:$BUILD_DIR"
    else
        for base in gnn_avx2 substrate12d hdc_kernels; do
            found=""
            for cand in "$BUILD_DIR/$base.o" "$BUILD_DIR/obj/cognitive/$base.o"; do
                if [[ -f "$cand" ]]; then found=$cand; break; fi
            done
            if [[ -z "$found" ]]; then
                found=$(find "$BUILD_DIR" -name "$base.o" -type f 2>/dev/null | LC_ALL=C sort | head -1)
            fi
            if [[ -n "$found" ]]; then OBJ_LIST+=("$found"); else nodata "object-missing:$base.o"; fi
        done
    fi
fi

if ((${#OBJ_LIST[@]} == 0)); then
    say "YMM_AUDIT: NODATA:no-audit-objects"
    ((JSON)) && printf '%s\n' '{"schema":"ymm_audit.v1","status":"NODATA:no-audit-objects","pass":0,"red":0,"nodata":1,"objects_checked":0,"scalar_ymm":null,"scalar_ymm_instructions":null,"avx2_ymm":null,"avx2_ymm_instructions":null,"findings":[],"nodata_reasons":["no-audit-objects"]}'
    exit 2
fi

if ! command -v c++filt >/dev/null 2>&1; then
    say "YMM_AUDIT: NODATA:demangler-unavailable:c++filt"
    ((JSON)) && printf '%s\n' '{"schema":"ymm_audit.v1","status":"NODATA:demangler-unavailable","pass":0,"red":0,"nodata":1,"objects_checked":0,"scalar_ymm":null,"scalar_ymm_instructions":null,"avx2_ymm":null,"avx2_ymm_instructions":null,"findings":[],"nodata_reasons":["demangler-unavailable"]}'
    exit 2
fi

if ! command -v objdump >/dev/null 2>&1; then
    say "YMM_AUDIT: NODATA:disassembler-unavailable:objdump"
    ((JSON)) && printf '%s\n' '{"schema":"ymm_audit.v1","status":"NODATA:disassembler-unavailable","pass":0,"red":0,"nodata":1,"objects_checked":0,"scalar_ymm":null,"scalar_ymm_instructions":null,"avx2_ymm":null,"avx2_ymm_instructions":null,"findings":[],"nodata_reasons":["disassembler-unavailable"]}'
    exit 2
fi

# -------------------------------------------------------------- pre-hash
PRE_SHA="NONE"
if [[ -f "$RECEIPT" ]]; then
    PRE_SHA=$(sha256sum "$RECEIPT" | awk '{print $1}')
fi

# -------------------------------------------------------------- the audit
for obj in "${OBJ_LIST[@]}"; do
    name=$(basename "$obj")
    if [[ ! -f "$obj" ]]; then
        nodata "object-missing:$obj"
        continue
    fi
    obj_sha=$(sha256sum "$obj" | awk '{print $1}')

    ftype=$(file -b "$obj" 2>/dev/null || echo "unknown")
    if [[ "$ftype" =~ (LLVM\ IR\ bitcode|GIMPLE|LTO) ]]; then
        red "lto-bitcode-refused:$obj"
        continue
    fi
    sections=$(readelf -S "$obj" 2>/dev/null || true)
    if grep -qiE '\.gnu\.lto|\.llvm\.lto' <<< "$sections"; then
        red "lto-bitcode-refused:$obj"
        continue
    fi
    # Capture first: `nm | grep -q` under pipefail would report nm's SIGPIPE as failure.
    symbols=$(nm --defined-only "$obj" 2>/dev/null || true)
    if ! grep -qE ' [TtWw] ' <<< "$symbols"; then
        nodata "no-symbol-table:$obj"
        continue
    fi

    src=$(find_source "$obj")
    if [[ -z "$src" ]]; then
        nodata "source-unmapped:$name"
        continue
    fi
    annotations=$(run_annotations "$src")
    if [[ -z "$annotations" ]]; then
        nodata "no-annotated-kernels-in-source:$src"
        continue
    fi

    analysis=$(objdump -dr --no-show-raw-insn "$obj" 2>/dev/null | awk "$YMM_AWK")
    if [[ -z "$analysis" ]]; then
        nodata "no-disassembled-symbols:$obj"
        continue
    fi
    OBJECTS_CHECKED=$((OBJECTS_CHECKED + 1))

    # Per-allowlist-entry aggregation (parent + .cold are separate symbols).
    aq=(); afn=(); aymm=(); adispatch=(); ahits=(); aflagged=()
    while IFS='|' read -r q fn; do
        [[ -z "$fn" ]] && continue
        aq+=("$q"); afn+=("$fn"); aymm+=(0); adispatch+=(0); ahits+=(0); aflagged+=(0)
    done <<< "$annotations"

    scalar_syms=0 scalar_loop=0 scalar_ymm=0
    avx2_syms=0 avx2_ymm=0
    obj_bad=0
    while IFS=$'\t' read -r sym total loop calls targets; do
        [[ -z "$sym" ]] && continue
        demangled=$(printf '%s' "$sym" | c++filt 2>/dev/null || printf '%s' "$sym")
        head=${demangled%%(*}
        matched=-1
        for i in "${!afn[@]}"; do
            if matches_annotation "$head" "${aq[$i]}" "${afn[$i]}"; then matched=$i; break; fi
        done
        if ((matched >= 0)); then
            avx2_syms=$((avx2_syms + 1))
            avx2_ymm=$((avx2_ymm + total))
            aymm[$matched]=$((aymm[$matched] + total))
            ahits[$matched]=$((ahits[$matched] + 1))
            if ((total == 0)) && [[ "$demangled" != *.cold* ]]; then
                # A zero-%ymm kernel is only a dispatcher when it really calls
                # another allowlisted kernel; a call to a scalar helper does not
                # excuse a scalarized hot function.
                dispatcher=0
                IFS=',' read -r -a _targets <<< "$targets"
                for _t in "${_targets[@]}"; do
                    [[ -z "$_t" ]] && continue
                    if is_allowlisted_target "$_t"; then dispatcher=1; break; fi
                done
                if ((dispatcher == 1)); then
                    adispatch[$matched]=$((adispatch[$matched] + 1))
                else
                    red "avx2-kernel-missing-ymm:$name:${aq[$matched]:+${aq[$matched]}::}${afn[$matched]}"
                    aflagged[$matched]=1
                    obj_bad=1
                fi
            fi
        else
            scalar_syms=$((scalar_syms + 1))
            scalar_ymm=$((scalar_ymm + total))
            scalar_loop=$((scalar_loop + loop))
            if ((loop > 0)); then
                red "scalar-control-ymm-leak:$name:$demangled:in_loop=$loop:total=$total"
                obj_bad=1
            elif ((STRICT_TOTAL == 1 && total > 0)); then
                red "scalar-control-ymm-total:$name:$demangled:total=$total"
                obj_bad=1
            fi
        fi
    done <<< "$analysis"

    for i in "${!afn[@]}"; do
        if ((ahits[i] > 0)) && ((aymm[i] == 0)) && ((adispatch[i] == 0)) && ((aflagged[i] == 0)); then
            red "avx2-kernel-missing-ymm:$name:${aq[$i]:+${aq[$i]}::}${afn[$i]}"
            obj_bad=1
        fi
    done

    SCALAR_YMM_TOTAL=$((SCALAR_YMM_TOTAL + scalar_ymm))
    AVX2_YMM_TOTAL=$((AVX2_YMM_TOTAL + avx2_ymm))

    if ((scalar_syms == 0)); then nodata "no-scalar-control-symbols:$name"; fi
    if ((avx2_syms == 0));   then nodata "no-avx2-target-symbols:$name"; fi

    OBJ_RECEIPTS+=("{\"path\":\"$(json_escape "$obj")\",\"sha256\":\"$obj_sha\",\"source\":\"$(json_escape "$src")\",\"scalar_symbols\":$scalar_syms,\"scalar_in_loop_ymm\":$scalar_loop,\"scalar_total_ymm\":$scalar_ymm,\"avx2_symbols\":$avx2_syms,\"avx2_ymm\":$avx2_ymm}")
    ((obj_bad == 0)) && ((scalar_syms > 0)) && ((avx2_syms > 0)) && pass "object-audited:$name:scalar_ymm=$scalar_ymm:avx2_ymm=$avx2_ymm"
done

# -------------------------------------------------------------- post-write
STATUS="PASS"
STATUS_REASON=""
if ((RED_COUNT > 0)); then
    STATUS="RED"
    STATUS_REASON="${FINDINGS[0]%%:*}"
elif ((NODATA_COUNT > 0)); then
    STATUS="NODATA"
    STATUS_REASON="${NODATA[0]%%:*}"
fi

if [[ "$STATUS" == "PASS" ]]; then
    TS=$(date +%s%N)
    mkdir -p "$(dirname "$RECEIPT")"
    {
        printf '{\n  "schema": "ymm_audit.v1",\n  "status": "VERIFIED",\n  "ts_ns": %s,\n  "objects": [\n' "$TS"
        for i in "${!OBJ_RECEIPTS[@]}"; do
            if ((i + 1 < ${#OBJ_RECEIPTS[@]})); then sep=,; else sep=; fi
            printf '    %s%s\n' "${OBJ_RECEIPTS[$i]}" "$sep"
        done
        printf '  ]\n}\n'
    } > "$RECEIPT"

    POST_SHA=$(sha256sum "$RECEIPT" | awk '{print $1}')
    if [[ "$PRE_SHA" == "$POST_SHA" ]]; then
        red "stale-result-document:$RECEIPT"
        STATUS="RED"
        STATUS_REASON="stale-result-document"
    else
        say "RECEIPT: $RECEIPT pre=$PRE_SHA post=$POST_SHA"
    fi
fi

if [[ "$STATUS" == "PASS" ]]; then
    STATUS_ID="PASS"
else
    STATUS_ID="$STATUS:$STATUS_REASON"
fi

# -------------------------------------------------------------- summary
# Typed absence: with nothing measured the counts are NODATA/null, never
# 0-as-a-pass (Law 3) - in the text summary as well as in JSON.
if ((OBJECTS_CHECKED == 0)); then
    SCALAR_TXT=NODATA AVX2_TXT=NODATA SCALAR_JSON=null AVX2_JSON=null
else
    SCALAR_TXT=$SCALAR_YMM_TOTAL AVX2_TXT=$AVX2_YMM_TOTAL
    SCALAR_JSON=$SCALAR_YMM_TOTAL AVX2_JSON=$AVX2_YMM_TOTAL
fi
say "YMM_AUDIT: pass=$PASS_COUNT red=$RED_COUNT nodata=$NODATA_COUNT status=$STATUS_ID objects=$OBJECTS_CHECKED scalar_ymm=$SCALAR_TXT avx2_ymm=$AVX2_TXT"
if ((JSON)); then
    jq -n \
        --arg status "$STATUS_ID" \
        --argjson pass "$PASS_COUNT" --argjson red "$RED_COUNT" --argjson nodata "$NODATA_COUNT" \
        --argjson objects "$OBJECTS_CHECKED" \
        --argjson scalar_ymm "$SCALAR_JSON" --argjson avx2_ymm "$AVX2_JSON" \
        --argjson findings "$(printf '%s\n' "${FINDINGS[@]:-}" | jq -R . | jq -s 'map(select(length>0))')" \
        --argjson nodatas "$(printf '%s\n' "${NODATA[@]:-}" | jq -R . | jq -s 'map(select(length>0))')" \
        '{schema:"ymm_audit.v1",status:$status,pass:$pass,red:$red,nodata:$nodata,objects_checked:$objects,scalar_ymm:$scalar_ymm,scalar_ymm_instructions:$scalar_ymm,avx2_ymm:$avx2_ymm,avx2_ymm_instructions:$avx2_ymm,findings:$findings,nodata_reasons:$nodatas}'
fi

if ((RED_COUNT > 0)); then exit 1; fi
if ((NODATA_COUNT > 0)); then exit 2; fi
say "YMM_AND_FRESHNESS_AUDIT_PASS"
exit 0
