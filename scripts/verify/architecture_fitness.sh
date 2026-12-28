#!/usr/bin/env bash
# architecture_fitness.sh - executable fitness functions for the architecture.
#
# Five families (after the evolutionary-architecture literature): structure,
# data, contract, runtime and trend.  Every check is a ratchet against a
# recorded baseline in docs/adr/fitness-manifest.tsv: it passes at the baseline
# and fails on real drift.  A raised baseline is a reviewed change, normally
# accompanied by an ADR.
#
# Usage:
#   scripts/verify/architecture_fitness.sh [--strict] [--json]
#                                          [--root DIR] [--update-manifest]
#                                          [--update-head-baseline]
#                                          [--update-api-baseline] [--selftest]
#
#   --strict              exit 1 on any violation (default: report only)
#   --json                emit the machine report on stdout (human summary off)
#   --root DIR            repository root (default: derived from this script)
#   --update-manifest     re-record the ratchet baseline from the current tree
#   --update-head-baseline record the committed HEAD's NODATA counts in the
#                         manifest (`nodata_head <sha> <distinct> <total>`)
#   --update-api-baseline re-record docs/adr/api-baseline.txt from the current
#                         tree (review the diff: every REMOVED/CHANGED line is a
#                         public API break that needs a reason)
#   --selftest            prove --strict fails on injected drift and that the
#                         update flags are the reviewed way back to green
#
# Exit codes: 0 ok / report-only, 1 violations under --strict,
#             2 usage or missing manifest.
set -uo pipefail

ROOT=""
STRICT=0
JSON=0
UPDATE=0
UPDATE_API=0
UPDATE_HEAD=0
SELFTEST=0
while [ $# -gt 0 ]; do
    case "$1" in
        --strict)             STRICT=1 ;;
        --json)               JSON=1 ;;
        --update-manifest)    UPDATE=1 ;;
        --update-head-baseline) UPDATE_HEAD=1 ;;
        --update-api-baseline) UPDATE_API=1 ;;
        --selftest)           SELFTEST=1 ;;
        --root)               ROOT="${2:-}"; shift ;;
        -h|--help)            awk 'NR==1{next} /^set -uo/{exit} {print}' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done
if [ -z "$ROOT" ]; then
    ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fi
cd "$ROOT" || exit 2
MANIFEST="docs/adr/fitness-manifest.tsv"
API_BASELINE="docs/adr/api-baseline.txt"

# ---------------------------------------------------------------------------
# Self-test: a strict gate that cannot fail is not a gate.  Build a minimal
# repository, show the baseline is green, inject one structural violation and
# show --strict goes red, then show --update-manifest is the reviewed way back.
# ---------------------------------------------------------------------------
if [ "$SELFTEST" -eq 1 ]; then
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/opencode/fitness-selftest.XXXXXX" 2>/dev/null) || {
        mkdir -p "${TMPDIR:-/tmp}/opencode" || exit 2
        tmp=$(mktemp -d "${TMPDIR:-/tmp}/opencode/fitness-selftest.XXXXXX") || exit 2
    }
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "$tmp/scripts/verify" "$tmp/include/cyber" "$tmp/src/core" "$tmp/docs/adr"
    cp "${BASH_SOURCE[0]}" "$tmp/scripts/verify/architecture_fitness.sh"
    printf 'int f();\n' > "$tmp/include/cyber/alpha.hpp"
    printf 'int f() { return 0; }\n' > "$tmp/src/core/alpha.cpp"
    printf 'TEST_BINS := \\\n\t$(BUILD_DIR)/test_alpha\n' > "$tmp/Makefile"
    printf 'foreach(t test_alpha)\nendforeach()\n' > "$tmp/CMakeLists.txt"
    for i in 1 2 3 4 5 6 7 8; do
        printf '# ADR-%04d selftest\nStatus: Accepted\n## Context\nc\n## Decision\nd\n## Consequences\nk\n' "$i" \
            > "$tmp/docs/adr/$(printf '%04d' "$i")-selftest.md"
    done
    script="$tmp/scripts/verify/architecture_fitness.sh"
    if ! bash "$script" --root "$tmp" --update-manifest >/dev/null 2>&1; then
        echo "fitness selftest: FAIL (update-manifest errored)" >&2; exit 1
    fi
    if ! bash "$script" --root "$tmp" --update-api-baseline >/dev/null 2>&1; then
        echo "fitness selftest: FAIL (update-api-baseline errored)" >&2; exit 1
    fi
    if ! bash "$script" --root "$tmp" --strict >/dev/null 2>&1; then
        echo "fitness selftest: FAIL (baseline is not green)" >&2; exit 1
    fi
    printf 'int g();\n' > "$tmp/include/cyber/injected.hpp"
    if bash "$script" --root "$tmp" --strict >/dev/null 2>&1; then
        echo "fitness selftest: FAIL (injected violation did not fail --strict)" >&2; exit 1
    fi
    bash "$script" --root "$tmp" --update-manifest >/dev/null 2>&1
    if ! grep -q '^header_only injected$' "$tmp/docs/adr/fitness-manifest.tsv"; then
        echo "fitness selftest: FAIL (refresh did not record the injected header)" >&2; exit 1
    fi
    if ! bash "$script" --root "$tmp" --strict >/dev/null 2>&1; then
        echo "fitness selftest: FAIL (refresh did not restore green)" >&2; exit 1
    fi
    # --- trend history: two runs are stable, an injected drift must go red ----
    hist="$tmp/build/architecture-fitness-history.tsv"
    rm -f "$hist"
    FITNESS_NOW=2026-01-01T00:00:00Z bash "$script" --root "$tmp" >/dev/null 2>&1
    FITNESS_NOW=2026-01-02T00:00:00Z bash "$script" --root "$tmp" >/dev/null 2>&1
    if [ "$(grep -vcE '^[[:space:]]*(#|$)' "$hist")" -lt 2 ]; then
        echo "fitness selftest: FAIL (history did not record two runs)" >&2; exit 1
    fi
    if ! FITNESS_NO_RECORD=1 bash "$script" --root "$tmp" --strict >/dev/null 2>&1; then
        echo "fitness selftest: FAIL (stable history did not pass --strict)" >&2; exit 1
    fi
    last=$(grep -vE '^[[:space:]]*(#|$)' "$hist" | tail -n1)
    printf '%s\n' "$last" | awk -F'\t' 'BEGIN{OFS="\t"} {$1="2026-01-03T00:00:00Z"; $2="selftest-drift"; $4=$4+100; $13="drift"; print}' >> "$hist"
    if FITNESS_NO_RECORD=1 bash "$script" --root "$tmp" --strict >/dev/null 2>&1; then
        echo "fitness selftest: FAIL (synthetic symbol drift did not fail --strict)" >&2; exit 1
    fi
    { grep -E '^[[:space:]]*(#|$)' "$hist"; grep -vE '^[[:space:]]*(#|$)' "$hist" | head -n2; } > "$hist.tmp"
    mv "$hist.tmp" "$hist"
    if ! FITNESS_NO_RECORD=1 bash "$script" --root "$tmp" --strict >/dev/null 2>&1; then
        echo "fitness selftest: FAIL (stable history did not pass after restore)" >&2; exit 1
    fi
    # --- schema 2: a per-header drift names the header, even with a flat total --
    last=$(grep -vE '^[[:space:]]*(#|$)' "$hist" | tail -n1)
    printf '%s\n' "$last" | awk -F'\t' 'BEGIN{OFS="\t"} {
        $1="2026-01-03T00:00:00Z"; $2="selftest-header-drift";
        n=split($14, a, ",");
        for (i=1; i<=n; i++) { split(a[i], p, ":"); if (p[1] ~ /alpha\.hpp$/) a[i]=p[1]":"(p[2]+100)":"p[3]; }
        s=""; for (i=1; i<=n; i++) s=s (i>1?",":"") a[i];
        $14=s; print
    }' >> "$hist"
    if out=$(FITNESS_NO_RECORD=1 bash "$script" --root "$tmp" --strict 2>&1); then
        echo "fitness selftest: FAIL (per-header drift did not fail --strict)" >&2; exit 1
    fi
    case "$out" in
        *symbol-header-drift*alpha.hpp*) ;;
        *) echo "fitness selftest: FAIL (per-header drift did not name the header)" >&2; exit 1 ;;
    esac
    { grep -E '^[[:space:]]*#' "$hist"; grep -vE '^[[:space:]]*(#|$)' "$hist" | head -n2; } > "$hist.tmp"
    mv "$hist.tmp" "$hist"
    rm -f "$hist"
    # --- HEAD-relative NODATA ratchet: equal tree is green, an injected token
    # fails and is named, and a cache for a different HEAD is recomputed ------
    printf 'build/\n' > "$tmp/.gitignore"
    git -C "$tmp" init -q
    git -C "$tmp" add -A
    git -C "$tmp" -c user.email=selftest@example.invalid -c user.name=selftest -c commit.gpgsign=false commit -qm base
    if ! bash "$script" --root "$tmp" --update-head-baseline >/dev/null 2>&1; then
        echo "fitness selftest: FAIL (update-head-baseline errored)" >&2; exit 1
    fi
    grep -qE '^nodata_head [0-9a-f]{40} [0-9]+ [0-9]+$' "$tmp/docs/adr/fitness-manifest.tsv" || {
        echo "fitness selftest: FAIL (nodata_head was not recorded)" >&2; exit 1; }
    if ! FITNESS_NO_RECORD=1 bash "$script" --root "$tmp" --strict >/dev/null 2>&1; then
        echo "fitness selftest: FAIL (HEAD-relative baseline is not green on an unchanged tree)" >&2; exit 1
    fi
    for i in 1 2 3 4 5 6 7 8 9; do
        printf 'static const char *k%s = "NODATA:selftest-injected";\n' "$i" >> "$tmp/src/core/alpha.cpp"
    done
    if out=$(FITNESS_NO_RECORD=1 bash "$script" --root "$tmp" --strict 2>&1); then
        echo "fitness selftest: FAIL (injected NODATA token did not fail --strict)" >&2; exit 1
    fi
    case "$out" in
        *selftest-injected*) ;;
        *) echo "fitness selftest: FAIL (NODATA failure did not name the token)" >&2; exit 1 ;;
    esac
    git -C "$tmp" checkout -q -- src/core/alpha.cpp
    fake="ffffffffffffffffffffffffffffffffffffffff"
    sed -i -E "s/^(nodata_head )[0-9a-f]{40}/\1${fake}/" "$tmp/docs/adr/fitness-manifest.tsv"
    out=$(FITNESS_NO_RECORD=1 bash "$script" --root "$tmp" 2>&1)
    case "$out" in
        *stale-head-baseline*recomputed*) ;;
        *) echo "fitness selftest: FAIL (stale HEAD cache was not recomputed)" >&2; exit 1 ;;
    esac
    if ! FITNESS_NO_RECORD=1 bash "$script" --root "$tmp" --strict >/dev/null 2>&1; then
        echo "fitness selftest: FAIL (recomputed HEAD baseline is not green)" >&2; exit 1
    fi
    json_out=$(FITNESS_NO_RECORD=1 bash "$script" --root "$tmp" --json 2>/dev/null)
    case "$json_out" in
        *'"check": "history-drift", "status": "nodata"'*) ;;
        *) echo "fitness selftest: FAIL (missing history was not typed NODATA)" >&2; exit 1 ;;
    esac
    # --- semantic API baseline: removal / change / addition / marker / update -
    api="$tmp/api"
    mkdir -p "$api/scripts/verify" "$api/include/cyber" "$api/src/core" "$api/docs/adr"
    cp "${BASH_SOURCE[0]}" "$api/scripts/verify/architecture_fitness.sh"
    printf 'int f();\n' > "$api/include/cyber/alpha.hpp"
    printf 'int f() { return 0; }\n' > "$api/src/core/alpha.cpp"
    printf 'TEST_BINS := \\\n\t$(BUILD_DIR)/test_alpha\n' > "$api/Makefile"
    printf 'foreach(t test_alpha)\nendforeach()\n' > "$api/CMakeLists.txt"
    for i in 1 2 3 4 5 6 7 8; do
        printf '# ADR-%04d selftest\nStatus: Accepted\n## Context\nc\n## Decision\nd\n## Consequences\nk\n' "$i" \
            > "$api/docs/adr/$(printf '%04d' "$i")-selftest.md"
    done
    as="$api/scripts/verify/architecture_fitness.sh"
    api_fail() { echo "fitness selftest: FAIL ($1)" >&2; exit 1; }
    api_run() { FITNESS_NO_RECORD=1 FITNESS_HISTORY="$api/build/h.tsv" bash "$as" --root "$api" "$@"; }
    api_run --update-manifest >/dev/null 2>&1 || api_fail "api: update-manifest"
    api_run --update-api-baseline >/dev/null 2>&1 || api_fail "api: baseline init"
    api_run --strict >/dev/null 2>&1 || api_fail "api: baseline is not green"
    # a removed function fails
    printf 'int h();\n' > "$api/include/cyber/alpha.hpp"
    out=$(api_run --strict 2>&1) && api_fail "api: removed function did not fail --strict"
    case "$out" in *api-surface*) ;; *) api_fail "api: removal did not fail the api-surface check" ;; esac
    # a changed signature fails
    printf 'double f();\n' > "$api/include/cyber/alpha.hpp"
    out=$(api_run --strict 2>&1) && api_fail "api: changed signature did not fail --strict"
    case "$out" in *api-surface*) ;; *) api_fail "api: change did not fail the api-surface check" ;; esac
    # a pure addition passes and is reported
    printf 'int f();\nint extra();\n' > "$api/include/cyber/alpha.hpp"
    out=$(api_run --strict 2>&1) || api_fail "api: pure addition failed --strict"
    case "$out" in *api-surface-added*extra*) ;; *) api_fail "api: addition was not reported" ;; esac
    # an allowed break with a marker passes and is reported as allowed
    printf '// API-BREAK: deliberate rename\nint renamed();\n' > "$api/include/cyber/alpha.hpp"
    out=$(api_run --strict 2>&1) || api_fail "api: marked break failed --strict"
    case "$out" in *api-break-allowed*) ;; *) api_fail "api: marked break was not reported as allowed" ;; esac
    # the explicit baseline update flow records and restores green
    api_run --update-api-baseline >/dev/null 2>&1 || api_fail "api: baseline update"
    grep -q 'renamed' "$api/docs/adr/api-baseline.txt" || api_fail "api: baseline update did not record the rename"
    api_run --strict >/dev/null 2>&1 || api_fail "api: baseline update did not restore green"
    # the symbol-count ratchet is still a secondary gate
    { printf 'int renamed();\n'; for i in 1 2 3 4 5 6 7 8 9; do printf 'int s%s();\n' "$i"; done; } > "$api/include/cyber/alpha.hpp"
    out=$(api_run --strict 2>&1) && api_fail "api: symbol ratchet no longer fails on growth"
    case "$out" in *public-surface*) ;; *) api_fail "api: growth failure was not the symbol ratchet" ;; esac
    printf 'int renamed();\n' > "$api/include/cyber/alpha.hpp"
    api_run --strict >/dev/null 2>&1 || api_fail "api: tree not green after restore"
    echo "fitness selftest: PASS (strict fails on injection and drift; refresh restores green)"
    exit 0
fi

# ---------------------------------------------------------------------------
# Recorded baselines
# ---------------------------------------------------------------------------
declare -A HEADER_ONLY=() SYMBOL_BASE=() SCRATCH_BASE=() TEST_MAKE_ONLY=() ADR_EXEMPT=()
SYMBOL_THRESHOLD=8
NODATA_THRESHOLD=8
# Legacy absolute NODATA baseline (2151/4354). It is kept for the schema-2
# trend history and for non-git roots; the live ratchet is the HEAD-relative
# nodata_head line below.
NODATA_DISTINCT_BASE=0
NODATA_TOTAL_BASE=0
# HEAD-relative NODATA baseline: committed-HEAD token counts keyed by HEAD sha.
NODATA_HEAD_SHA=""
NODATA_HEAD_DISTINCT=""
NODATA_HEAD_TOTAL=""
ADR_MINIMUM=8
ALLOWLIST_THRESHOLD=2

if [ "$UPDATE" -eq 0 ]; then
    if [ ! -f "$MANIFEST" ]; then
        echo "missing manifest: $MANIFEST (run --update-manifest once, then review it)" >&2
        exit 2
    fi
    while read -r key a b c; do
        case "$key" in
            header_only)            HEADER_ONLY["$a"]=1 ;;
            symbol)                 SYMBOL_BASE["$a"]="$b" ;;
            scratch)                SCRATCH_BASE["$a"]=1 ;;
            test_make_only)         TEST_MAKE_ONLY["$a"]=1 ;;
            adr_exempt)             ADR_EXEMPT["$a"]=1 ;;
            nodata_baseline)        NODATA_DISTINCT_BASE="$a"; NODATA_TOTAL_BASE="$b" ;;
            nodata_head)            NODATA_HEAD_SHA="$a"; NODATA_HEAD_DISTINCT="$b"; NODATA_HEAD_TOTAL="$c" ;;
            symbol_growth_threshold) SYMBOL_THRESHOLD="$a" ;;
            nodata_growth_threshold) NODATA_THRESHOLD="$a" ;;
            adr_minimum)            ADR_MINIMUM="$a" ;;
            allowlist_growth_threshold) ALLOWLIST_THRESHOLD="$a" ;;
        esac
    done < <(grep -vE '^[[:space:]]*(#|$)' "$MANIFEST")
fi

# ---------------------------------------------------------------------------
# Measurement primitives (shared by the check and --update-manifest paths)
# ---------------------------------------------------------------------------
header_paths() { find include/cyber -type f \( -name '*.hpp' -o -name '*.h' \) | sort; }

has_source_for() { # $1 = header basename without extension
    find src -name "$1.cpp" -print -quit | grep -q .
}

# Public-surface proxy: unique function-like identifiers declared in the
# header, plus declared type names.  Deterministic and baseline-relative; it is
# a surface-size metric, not a semantic API diff.  Counts are memoized once per
# run: the check, the history digest and the history total read the same map.
declare -A SYMBOL_CACHE=()
_symbol_count_raw() {
    local header="$1"
    {
        sed -e 's://.*::' -e 's:/\*.*\*/::' "$header" |
            grep -vE '^[[:space:]]*(#|\*|/\*|$)' |
            grep -oE '(^|[[:space:]*&>])([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*\(' |
            sed -E 's/.*[[:space:]*&>]([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*\(/\1/' |
            grep -vEx 'if|for|while|switch|return|sizeof|static_cast|reinterpret_cast|const_cast|dynamic_cast|noexcept|decltype|alignof|offsetof|operator|template|requires|co_await|co_return|co_yield|catch|new|delete|assert'
        grep -oE '^[[:space:]]*(struct|class|enum class|enum|union|using)[[:space:]]+[A-Za-z_][A-Za-z0-9_]*' "$header" |
            awk '{print $NF}'
    } | sort -u | wc -l
}
symbol_count() {
    local header="$1"
    [ -n "${SYMBOL_CACHE[$header]:-}" ] || SYMBOL_CACHE[$header]=$(_symbol_count_raw "$header")
    printf '%s\n' "${SYMBOL_CACHE[$header]}"
}
load_symbol_cache() {
    local h
    for h in $(header_paths); do symbol_count "$h" >/dev/null; done
}

nodata_counts() {
    local distinct total
    distinct=$(grep -rhoE 'NODATA:[A-Za-z0-9_.-]+' src include 2>/dev/null | sort -u | wc -l)
    total=$(grep -rhoE 'NODATA:[A-Za-z0-9_.-]+' src include 2>/dev/null | wc -l)
    printf '%s %s\n' "$distinct" "$total"
}

# --- HEAD-relative NODATA ratchet -------------------------------------------
# The absolute baseline (nodata_baseline) aged: it was recorded against a much
# older tree and was never re-derived per token, so every run was red by an
# unattributable residual.  The live ratchet is instead the committed HEAD:
#   nodata_head <head-sha> <distinct> <total>
# The working tree may not grow past that HEAD snapshot by more than
# nodata_growth_threshold.  A cache for a different HEAD is stale and is
# recomputed from the committed tree (never silently trusted).
nodata_tokens_worktree() {
    grep -rhoE 'NODATA:[A-Za-z0-9_.-]+' src include 2>/dev/null || true
}

# Tokens from the committed HEAD tree.  `git grep` reads the object database,
# so uncommitted edits cannot move the baseline.  Returns 2 when git or HEAD is
# unavailable, which lets the caller fall back to the legacy baseline.
nodata_tokens_head() {
    local out rc
    git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1 || return 2
    out=$(git -C "$ROOT" grep -h -o -E 'NODATA:[A-Za-z0-9_.-]+' HEAD -- src include 2>/dev/null)
    rc=$?
    [ "$rc" -le 1 ] || return 2
    printf '%s' "$out" | grep -E 'NODATA:[A-Za-z0-9_.-]+' || true
}

# Sorted "token<TAB>count" snapshot from a token stream.
nodata_snapshot() { sort | uniq -c | awk '{print $2"\t"$1}' | sort; }
# "distinct total" from a snapshot.
nodata_totals() { awk -F'\t' '{n++; t+=$2} END{printf "%d %d\n", n, t}'; }

head_sha() { git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo nogit; }

scratch_files() {
    grep -rlIF '/tmp/opencode' src include tests 2>/dev/null | sort
}

make_tests() {
    awk '/^TEST_BINS :=/{f=1;next} f&&/^\t/{print;next} f&&!/^\t/{exit}' Makefile |
        sed 's/.*\///; s/[\\[:space:]]*$//' | grep . | sort -u
}
cmake_tests() {
    awk '/^foreach\(t/{f=1;next} f&&/^\)/{exit} f{print}' CMakeLists.txt |
        grep -oE 'test_[a-z0-9_]+|bench_[a-z0-9_]+|crc32c_bench' | sort -u
}
significant_modules() {
    local d n
    for d in src/*/; do
        [ -d "$d" ] || continue
        n=$(find "$d" -name '*.cpp' | wc -l)
        if [ "$n" -ge 10 ]; then printf '%s\n' "${d%/}"; fi
    done | sort
}
adr_files() { find docs/adr -maxdepth 1 -type f -name '[0-9][0-9][0-9][0-9]-*.md' | sort; }

# ---------------------------------------------------------------------------
# Semantic public-API fingerprints.
#
# The symbol count above is a surface-size proxy: a rename or a changed
# parameter list can keep the count identical while breaking every consumer.
# This scanner extracts one fingerprint per declaration (function, method,
# type, enum, alias, field/constant) as
#     header <TAB> kind <TAB> qualified-name <TAB> normalized-signature
# and the contract check diffs it against docs/adr/api-baseline.txt: a REMOVED
# or CHANGED entry fails unless the header records a reason (an `API-BREAK:`
# marker, or an ADR that references the header).  Pure additions pass but are
# reported, and the baseline is re-recorded only with --update-api-baseline.
#
# It is a lightweight declaration scanner by design (no ctags/compiler): it
# tracks namespace/class/enum scopes and template-angle depth, strips comments,
# preprocessor lines (including continuations), attributes and storage
# specifiers, normalizes parameter types (dropping names and defaults) and
# keeps const/ref/noexcept/override and trailing-return qualifiers.  Anything
# it cannot parse conservatively is dropped, never invented.
# ---------------------------------------------------------------------------
API_SCAN_AWK=$(cat <<'AWK_SCAN'
# Lightweight C++ declaration fingerprint scanner.
# Emits: <header><TAB><kind><TAB><qualified-name><TAB><normalized-signature>

function norm(s) { gsub(/[ \t\r\n]+/, " ", s); sub(/^ /, "", s); sub(/ $/, "", s); return s }
function ltrim(s) { sub(/^[ \t]+/, "", s); return s }

function is_type_kw(t) {
    return t ~ /^(const|volatile|unsigned|signed|long|short|int|char|bool|float|double|void|auto|struct|class|enum|union|typename|wchar_t|char8_t|char16_t|char32_t|size_t|ssize_t|ptrdiff_t|int8_t|int16_t|int32_t|int64_t|uint8_t|uint16_t|uint32_t|uint64_t|intptr_t|uintptr_t)$/
}

# Remove a leading template<...> (angle-balanced, so nested <> survive).
function strip_template(s,   i, n, ch, d, out) {
    s = ltrim(s)
    while (s ~ /^template[ \t]*</) {
        n = length(s); d = 0; out = 0
        for (i = 1; i <= n; i++) {
            ch = substr(s, i, 1)
            if (ch == "<") d++
            else if (ch == ">") { d--; if (d == 0) { out = i; break } }
        }
        if (out == 0) break
        s = ltrim(substr(s, out + 1))
    }
    return s
}

function remove_parens(s,   i, n, ch, d) {
    n = length(s); d = 0
    for (i = 1; i <= n; i++) {
        ch = substr(s, i, 1)
        if (ch == "(") d++
        else if (ch == ")") { d--; if (d == 0) return substr(s, i + 1) }
    }
    return ""
}

function strip_attrs(s,   i) {
    s = ltrim(s)
    while (1) {
        if (s ~ /^\[\[/) {
            i = index(s, "]]")
            if (i == 0) break
            s = ltrim(substr(s, i + 2)); continue
        }
        if (s ~ /^__attribute__[ \t]*\(/) {
            sub(/^__attribute__[ \t]*/, "", s); s = ltrim(remove_parens(s)); continue
        }
        if (s ~ /^alignas[ \t]*\(/) {
            s = ltrim(remove_parens(s)); continue
        }
        break
    }
    return s
}

function strip_storage(s,   prev) {
    do {
        prev = s
        sub(/^(virtual|static|inline|explicit|constexpr|consteval|constinit|friend|extern|mutable|register|thread_local)[ \t]+/, "", s)
    } while (s != prev)
    gsub(/"C"[ \t]*/, "", s)
    gsub(/""[ \t]*/, "", s)
    return ltrim(s)
}

function last_ident(s,   rest, off, best, bpos) {
    rest = s; off = 0; best = ""; bpos = 0
    while (match(rest, /[A-Za-z_][A-Za-z0-9_]*/)) {
        best = substr(rest, RSTART, RLENGTH)
        bpos = off + RSTART
        off += RSTART + RLENGTH - 1
        rest = substr(rest, RSTART + RLENGTH)
    }
    LIP = bpos
    return best
}

function match_paren(s, start,   i, n, ch, d) {
    d = 0; n = length(s)
    for (i = start; i <= n; i++) {
        ch = substr(s, i, 1)
        if (ch == "(") d++
        else if (ch == ")") { d--; if (d == 0) return i }
    }
    return 0
}

# Index of the first '(' that is not inside template angle brackets.
function func_paren(s,   i, n, ch, d) {
    n = length(s); d = 0
    for (i = 1; i <= n; i++) {
        ch = substr(s, i, 1)
        if (ch == "<") d++
        else if (ch == ">") { if (d > 0) d-- }
        else if (ch == "(" && d == 0) return i
    }
    return 0
}

# Split a parameter list on top-level commas into PARAMS[1..NPARAMS].
function split_params(s,   i, n, ch, d, cur) {
    NPARAMS = 0; cur = ""
    n = length(s); d = 0
    for (i = 1; i <= n; i++) {
        ch = substr(s, i, 1)
        if (ch == "(" || ch == "[" || ch == "{" || ch == "<") d++
        else if (ch == ")" || ch == "]" || ch == "}" || ch == ">") { if (d > 0) d-- }
        if (ch == "," && d == 0) { NPARAMS++; PARAMS[NPARAMS] = cur; cur = "" }
        else cur = cur ch
    }
    NPARAMS++; PARAMS[NPARAMS] = cur
}

# Drop a default argument (`= ...`) at top level.
function strip_default(p,   i, n, ch, d) {
    n = length(p); d = 0
    for (i = 1; i <= n; i++) {
        ch = substr(p, i, 1)
        if (ch == "(" || ch == "[" || ch == "{" || ch == "<") d++
        else if (ch == ")" || ch == "]" || ch == "}" || ch == ">") { if (d > 0) d-- }
        else if (ch == "=" && d == 0) {
            if (substr(p, i + 1, 1) != "=" && substr(p, i - 1, 1) != "=" && substr(p, i - 1, 1) != "!" && substr(p, i - 1, 1) != "<" && substr(p, i - 1, 1) != ">")
                return substr(p, 1, i - 1)
        }
    }
    return p
}

# Drop a trailing parameter name (conservative: keeps anything ambiguous).
function strip_pname(p,   pre, last) {
    p = norm(p)
    if (p == "") return p
    if (!match(p, /[^ ]+$/)) return p
    last = substr(p, RSTART, RLENGTH)
    if (last ~ /^[A-Za-z_][A-Za-z0-9_]*$/ && !is_type_kw(last)) {
        pre = substr(p, 1, RSTART - 1)
        if (pre != "" && pre !~ /::$/) return norm(pre)
    }
    return p
}

function norm_params(raw,   i, out, p) {
    split_params(raw)
    out = ""
    for (i = 1; i <= NPARAMS; i++) {
        p = strip_pname(strip_default(PARAMS[i]))
        if (i > 1) out = out ","
        out = out p
    }
    return out
}

function qprefix(   i, q) {
    q = ""
    for (i = 1; i <= sp; i++) {
        if (skind[i] == "ns" || skind[i] == "class" || skind[i] == "enum") {
            if (sname[i] == "") continue
            if (q != "") q = q "::"
            q = q sname[i]
        }
    }
    return q
}

function emit(kind, name, sig,   q) {
    if (name == "") return
    q = qprefix()
    if (q != "") name = q "::" name
    print header "\t" kind "\t" name "\t" sig
}

function type_name(t,   after) {
    if (match(t, /enum[ \t]+class|enum[ \t]+struct|struct|class|union|enum/)) {
        after = ltrim(substr(t, RSTART + RLENGTH))
        after = strip_attrs(after)
        if (match(after, /[A-Za-z_][A-Za-z0-9_]*/))
            return substr(after, RSTART, RLENGTH)
    }
    return ""
}

function is_type_decl(t,   tt) {
    tt = strip_attrs(strip_template(t))
    return tt ~ /(^|[^A-Za-z0-9_])(struct|class|union|enum)([ \t]|$)/
}

function emit_type(t, name,   sig) {
    sig = norm(strip_template(t))
    emit("type", name, sig)
}

function strip_inline_attrs(s) {
    gsub(/alignas[ \t]*\([^)]*\)/, "", s)
    gsub(/\[\[[^]]*\]\]/, "", s)
    gsub(/__attribute__[ \t]*\(\([^)]*\)\)/, "", s)
    return s
}

function is_control(t) { return t ~ /^(if|for|while|switch|catch|do|else|return)[ \t(]/ }

function emit_func(t,   p, pre, cpos, params, tail, name, ret, sig) {
    p = func_paren(t)
    if (p == 0) return
    cpos = match_paren(t, p)
    if (cpos == 0) return
    pre = substr(t, 1, p - 1)
    params = substr(t, p + 1, cpos - p - 1)
    tail = substr(t, cpos + 1)
    name = last_ident(pre)
    if (name == "") return
    if (name ~ /^(if|for|while|switch|return|sizeof|catch|assert|static_assert|noexcept|decltype|alignof|requires)$/) return
    ret = substr(pre, 1, LIP - 1)
    if (substr(ret, length(ret), 1) == "~") { name = "~" name; sub(/~[ \t]*$/, "", ret) }
    ret = norm(strip_storage(strip_attrs(strip_template(ret))))
    if (ret ~ /::$/) ret = ""
    params = norm_params(params)
    tail = norm(tail)
    sig = (ret == "" ? "" : ret " ") "(" params ")" (tail == "" ? "" : " " tail)
    emit("func", name, sig)
}

function classify_var(t,   eqtype, name, pre, post, kind, bpos) {
    if (t ~ /^(friend)[ \t]/) return
    bpos = index(t, "{")
    if (bpos > 0) t = substr(t, 1, bpos - 1)
    eqtype = strip_default(t)
    name = last_ident(eqtype)
    if (name == "") return
    if (name ~ /^(return|break|continue|goto|delete|new|throw|else|case|default|public|private|protected)$/) return
    pre = substr(eqtype, 1, LIP - 1)
    post = substr(eqtype, LIP + length(name))
    pre = norm(pre); post = norm(post)
    if (pre == "" && post == "") return
    kind = "var"
    if (t ~ /(^|[ \t])(constexpr|const|static)([ \t]|$)/) kind = "const"
    emit(kind, name, norm(pre " " post))
}

function classify(text,   t, name, nm) {
    t = norm(text)
    if (t == "") return
    if (t ~ /^static_assert/) return
    if (t ~ /^using[ \t]/) {
        if (t ~ /^using[ \t]+namespace/) return
        if (match(t, /^using[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*=/)) {
            nm = substr(t, RSTART, RLENGTH)
            sub(/^using[ \t]+/, "", nm); sub(/[ \t]*=$/, "", nm)
            emit("type", nm, norm(substr(t, RSTART + RLENGTH)))
        }
        return
    }
    if (t ~ /^typedef[ \t]/) {
        if (match(t, /\(\*[ \t]*[A-Za-z_][A-Za-z0-9_]*\)/)) {
            name = substr(t, RSTART, RLENGTH); gsub(/[(*) \t]/, "", name)
        } else {
            name = last_ident(t)
        }
        if (name != "") emit("type", name, norm(t))
        return
    }
    t = strip_template(t)
    t = strip_inline_attrs(t)
    if (match(t, /\(\*[ \t]*[A-Za-z_][A-Za-z0-9_]*/)) {
        name = substr(t, RSTART, RLENGTH); gsub(/[(* \t]/, "", name)
        emit("var", name, norm(t))
        return
    }
    if (func_paren(t) > 0) { emit_func(t); return }
    if (is_type_decl(t)) { emit_type(t, type_name(t)); return }
    classify_var(t)
}

function push(kind, name, td) { sp++; skind[sp] = kind; sname[sp] = name; stypedef[sp] = td }

function is_init_open(text) {
    if (!match(text, /[^=!<>]=/)) return 0
    eq = RSTART + 1
    p = func_paren(text)
    if (p == 0 || eq < p) return 1
    return 0
}

function open_brace(text,   t, tf, name) {
    t = strip_template(text)
    if (text ~ /(^|[ \t])namespace([ \t]|$)/ || t ~ /^extern[ \t]*("C"|"")/) {
        depth++
        name = ""
        if (match(text, /namespace[ \t]+[A-Za-z_][A-Za-z0-9_:]*/)) {
            name = substr(text, RSTART, RLENGTH); sub(/^namespace[ \t]+/, "", name)
        }
        push("ns", name, 0)
        return
    }
    tf = strip_inline_attrs(t)
    if (tf ~ /\(\*/) { init = 1; buf = text " {"; return }
    if (func_paren(tf) > 0 && !is_control(tf)) {
        depth++
        emit_func(t)
        push("func", "", 0)
        suppress = depth
        return
    }
    if (is_type_decl(t)) {
        depth++
        name = type_name(t)
        emit_type(t, name)
        push("class", name, (text ~ /(^|[ \t])typedef([ \t]|$)/) || name == "")
        return
    }
    init = 1
    buf = text " {"
}

BEGIN { sp = 0; depth = 0; pdepth = 0; init = 0; suppress = 0; inblock = 0; inmacro = 0; alias_pending = 0; last_class = "" }

{
    line = $0
    if (inmacro) {
        n = length(line)
        if (n == 0 || substr(line, n, 1) != "\\") inmacro = 0
        next
    }
    if (line ~ /^[ \t]*#/) {
        n = length(line)
        if (n > 0 && substr(line, n, 1) == "\\") inmacro = 1
        next
    }
    sub(/\/\/.*/, "", line)
    if (inblock) {
        if (match(line, /\*\//)) { line = substr(line, RSTART + RLENGTH); inblock = 0 }
        else next
    }
    while (match(line, /\/\*/)) {
        pre = substr(line, 1, RSTART - 1)
        rest = substr(line, RSTART + 2)
        if (match(rest, /\*\//)) line = pre substr(rest, RSTART + RLENGTH)
        else { line = pre; inblock = 1; break }
    }
    gsub(/"[^"]*"/, "\"\"", line)
    gsub(/'[^']*'/, "''", line)

    n = length(line)
    for (i = 1; i <= n; i++) {
        c = substr(line, i, 1)
        if (init > 0) {
            buf = buf c
            if (c == "{") init++
            else if (c == "}") init--
            continue
        }
        if (suppress > 0) {
            if (c == "{") depth++
            else if (c == "}") {
                depth--
                if (depth < suppress) { suppress = 0; if (sp > 0) sp--; buf = "" }
            }
            continue
        }
        if (c == "(") { pdepth++; buf = buf c; continue }
        if (c == ")") { if (pdepth > 0) pdepth--; buf = buf c; continue }
        if (pdepth > 0) { buf = buf c; continue }
        if (c == "{") {
            text = norm(buf); buf = ""
            if (is_init_open(text)) { init = 1; buf = text " {" }
            else open_brace(text)
            continue
        }
        if (c == "}") {
            if (sp > 0) {
                k = skind[sp]; nm = sname[sp]; td = stypedef[sp]; sp--
                if (k == "class") { last_class = nm; if (td || nm == "") alias_pending = 1 }
            }
            depth--
            buf = ""
            continue
        }
        if (c == ";") {
            text = norm(buf); buf = ""
            if (text != "") {
                if (alias_pending) {
                    nm = last_ident(text)
                    if (nm != "" && nm != last_class) emit("type", nm, "alias")
                    alias_pending = 0
                } else classify(text)
            }
            continue
        }
        if (c == ":") {
            t = norm(buf)
            if (t == "public" || t == "private" || t == "protected") buf = ""
            else buf = buf c
            continue
        }
        buf = buf c
    }
    buf = buf " "
}
AWK_SCAN
)

# Every declaration fingerprint in the tree, sorted (deterministic).
api_fingerprints() {
    local h
    for h in $(header_paths); do
        awk -v header="$h" "$API_SCAN_AWK" "$h"
    done | LC_ALL=C sort -u
}

# Compare two fingerprint files (baseline, current) and print one line per
# REMOVED / CHANGED / ADDED:
#   STATUS <TAB> header <TAB> kind <TAB> qualified-name <TAB> detail
# Overloads share a key, so a key is compared as a set of signatures: a missing
# signature with a new one alongside is CHANGED, a missing one alone is REMOVED.
api_diff() {
    awk -F'\t' '
    function listadd(list, k, v) { list[k] = (k in list) ? list[k] "\n" v : v }
    FNR == NR {
        if ($0 ~ /^[[:space:]]*(#|$)/) next
        k = $1 SUBSEP $2 SUBSEP $3; listadd(bl, k, $4); bk[k] = 1; next
    }
    {
        if ($0 ~ /^[[:space:]]*(#|$)/) next
        k = $1 SUBSEP $2 SUBSEP $3; listadd(cl, k, $4); ck[k] = 1
    }
    END {
        for (k in bk) allk[k] = 1
        for (k in ck) allk[k] = 1
        for (k in allk) {
            nb = (k in bl) ? split(bl[k], ba, "\n") : 0
            nc = (k in cl) ? split(cl[k], ca, "\n") : 0
            split("", bs); split("", cs)
            for (i = 1; i <= nb; i++) bs[ba[i]] = 1
            for (i = 1; i <= nc; i++) cs[ca[i]] = 1
            rem = ""; add = ""
            for (i = 1; i <= nb; i++) if (!(ba[i] in cs)) rem = rem (rem == "" ? "" : " ; ") ba[i]
            for (i = 1; i <= nc; i++) if (!(ca[i] in bs)) add = add (add == "" ? "" : " ; ") ca[i]
            split(k, p, SUBSEP)
            if (rem != "") {
                if (add != "") print "CHANGED\t" p[1] "\t" p[2] "\t" p[3] "\t" rem " => " add
                else           print "REMOVED\t" p[1] "\t" p[2] "\t" p[3] "\t" rem
            } else if (add != "") {
                print "ADDED\t" p[1] "\t" p[2] "\t" p[3] "\t" add
            }
        }
    }' "$1" "$2" | LC_ALL=C sort
}

# Why a break in header $1 is allowed: an `API-BREAK:` marker in the header, or
# an ADR that references it.  Empty output means the break is a violation.
declare -A API_BREAK_REASON=()
api_break_reason() {
    local h="$1" r="" a
    if [ -n "${API_BREAK_REASON[$h]+x}" ]; then printf '%s' "${API_BREAK_REASON[$h]}"; return; fi
    if [ -f "$h" ] && grep -qE 'API-BREAK:' "$h"; then
        r="header-marker"
    else
        local -a af=()
        mapfile -t af < <(adr_files)
        if [ "${#af[@]}" -gt 0 ] && grep -qF "$h" "${af[@]}"; then r="adr-reference"; fi
    fi
    API_BREAK_REASON["$h"]="$r"
    printf '%s' "$r"
}

# One measurement pass; every later symbol_count read is a map lookup.
load_symbol_cache

# ---------------------------------------------------------------------------
# Trend history: an append-only record per run, bounded retention.
#
# The manifest holds only the current baseline, so it cannot see the direction
# or rate of a slow drift.  Each run appends one tab-separated record to
# $HISTORY (default <root>/build/architecture-fitness-history.tsv, i.e. an
# untracked build artifact).  Records are keyed by timestamp+head: an identical
# key replaces the previous line instead of duplicating it, and the file stays
# in run order, so the window check is order-stable.
#
# Fields (schema 2; schema 1 lines are still read - their header_surface is
# simply absent, which the per-header check reports as typed NODATA):
#   generated_at head manifest_digest symbol_total symbol_baseline
#   nodata_distinct nodata_total nodata_base_distinct nodata_base_total
#   make_tests cmake_tests adr_count symbol_digest header_surface
#
# header_surface is a sorted, comma-separated "header:count:baseline" list for
# every header that has a manifest ratchet (all headers when the manifest is
# being regenerated).  It is what lets a trend failure name the header behind a
# drift instead of only the total; symbol_digest stays as the compact witness.
# ---------------------------------------------------------------------------
HISTORY="${FITNESS_HISTORY:-$ROOT/build/architecture-fitness-history.tsv}"
HISTORY_RETENTION="${FITNESS_HISTORY_RETENTION:-200}"
TREND_WINDOW="${FITNESS_TREND_WINDOW:-10}"
HISTORY_FIELDS='generated_at head manifest_digest symbol_total symbol_baseline nodata_distinct nodata_total nodata_base_distinct nodata_base_total make_tests cmake_tests adr_count symbol_digest header_surface'
HISTORY_SCHEMA=2

history_now() { printf '%s' "${FITNESS_NOW:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"; }
history_head() { git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo nogit; }
history_manifest_digest() {
    if [ -f "$MANIFEST" ]; then sha256sum "$MANIFEST" | cut -c1-16; else echo none; fi
}
history_symbol_digest() {
    local h
    for h in $(header_paths); do printf '%s\t%s\n' "$h" "$(symbol_count "$h")"; done |
        sha256sum | cut -c1-16
}
# Sorted "header:count:baseline" list.  In check mode only headers that have a
# manifest ratchet are recorded (a brand-new header has no baseline yet); in
# update mode the manifest has just been rewritten, so every header qualifies
# and its baseline is its count.  Sorted by header path, so records are
# deterministic for a given tree.
history_header_surface() { # mode(update|check)
    local mode="$1" h
    for h in $(header_paths); do
        if [ "$mode" != update ] && [ -z "${SYMBOL_BASE[$h]:-}" ]; then continue; fi
        printf '%s:%s:%s\n' "$h" "$(symbol_count "$h")" "${SYMBOL_BASE[$h]:-$(symbol_count "$h")}"
    done | paste -sd, -
}
history_data() {
    [ -f "$HISTORY" ] && grep -vE '^[[:space:]]*(#|$)' "$HISTORY"
    return 0
}

# append_history update|check - the "update" mode records the baseline it just
# wrote (so the refresh is an explicit recorded decision, never an accident).
append_history() {
    local mode="${1:-check}" h ts head md st sb nd nt nbd nbt mt cm ac sd hs tmp
    [ "${FITNESS_NO_RECORD:-0}" = 1 ] && return 0
    ts=$(history_now); head=$(history_head); md=$(history_manifest_digest)
    st=0; for h in $(header_paths); do st=$((st + $(symbol_count "$h"))); done
    if [ "$mode" = update ]; then
        sb=$st
    else
        sb=0; for h in "${!SYMBOL_BASE[@]}"; do sb=$((sb + ${SYMBOL_BASE[$h]})); done
    fi
    read -r nd nt <<<"$(nodata_counts)"
    if [ "$mode" = update ]; then nbd=$nd; nbt=$nt; else nbd=$NODATA_DISTINCT_BASE; nbt=$NODATA_TOTAL_BASE; fi
    mt=$(make_tests | grep -c .); cm=$(cmake_tests | grep -c .); ac=$(adr_files | grep -c .)
    sd=$(history_symbol_digest)
    hs=$(history_header_surface "$mode")
    mkdir -p "$(dirname "$HISTORY")" || return 0
    tmp="$HISTORY.tmp.$$"
    {
        if [ -f "$HISTORY" ]; then
            # Keep operator comments, but the schema/fields header is ours: an
            # old schema 1 header must not label schema 2 records.
            grep -E '^[[:space:]]*#' "$HISTORY" |
                grep -vE '^[[:space:]]*# fitness-history schema ' |
                grep -vE '^[[:space:]]*# fields: '
        fi
        printf '# fitness-history schema %s\n# fields: %s\n' "$HISTORY_SCHEMA" "$HISTORY_FIELDS"
        {
            history_data | awk -F'\t' -v k="$ts $head" '!($1" "$2 == k)'
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
                "$ts" "$head" "$md" "$st" "$sb" "$nd" "$nt" "$nbd" "$nbt" "$mt" "$cm" "$ac" "$sd" "$hs"
        } | tail -n "$HISTORY_RETENTION"
    } > "$tmp" && mv "$tmp" "$HISTORY"
}

# Decode a header_surface field into two caller-named associative arrays:
#   decode_header_surface "<h:c:b,...>" counts_map baseline_map
# Missing fields default to 0, so a header that appeared inside the window is
# compared against a zero origin (and its new baseline, if one was recorded).
decode_header_surface() {
    local enc="$1" pair h c b
    local -n _counts="$2" _bases="$3"
    _counts=(); _bases=()
    [ -n "$enc" ] || return 0
    while [ -n "$enc" ]; do
        pair="${enc%%,*}"
        if [ "$pair" = "$enc" ]; then enc=""; else enc="${enc#*,}"; fi
        [ -n "$pair" ] || continue
        h="${pair%%:*}"; pair="${pair#*:}"
        c="${pair%%:*}"; b="${pair#*:}"
        _counts["$h"]="$c"
        _bases["$h"]="${b:-0}"
    done
}

trend_measure() { # name value0 value1 baseline0 baseline1 threshold window
    local name="$1" v0="$2" v1="$3" b0="$4" b1="$5" thr="$6" win="$7" dv db
    dv=$((v1 - v0)); db=$((b1 - b0))
    if [ "$dv" -gt "$thr" ]; then
        if [ "$db" -ge "$dv" ]; then
            pass_check trend "$name" "$name +$dv over ${win}-window, baseline +$db (recorded decision)"
        else
            violate trend "$name-drift" "$name grew +$dv over ${win}-window ($v0->$v1), baseline +$db, threshold +$thr"
        fi
    else
        pass_check trend "$name" "$name delta $dv over ${win}-window (threshold +$thr)"
    fi
}

trend_check() {
    local -a recs=()
    local n win first last ts head st0 sb0 nd0 nt0 nbd0 nbt0 mt0 cm0 ac0 st1 sb1 nd1 nt1 nbd1 nbt1 mt1 cm1 ac1
    local hs0 hs1 h c0 c1 b0 b1 dv db grew=0 named=0 total_drift=0 dvtotal dbtotal
    mapfile -t recs < <(history_data)
    n=${#recs[@]}
    if [ "$n" -eq 0 ]; then
        add_record trend history-drift nodata "NODATA:no-history (first run; trend needs at least 2 records)"
        return
    fi
    if [ "$n" -lt 2 ]; then
        add_record trend history-drift nodata "NODATA:insufficient-history ($n record; need 2)"
        return
    fi
    win=$TREND_WINDOW
    [ $((n - 1)) -lt "$win" ] && win=$((n - 1))
    first="${recs[$((n - 1 - win))]}"
    last="${recs[$((n - 1))]}"
    IFS=$'\t' read -r _ _ _ st0 sb0 nd0 nt0 nbd0 nbt0 mt0 cm0 ac0 _ hs0 <<<"$first"
    IFS=$'\t' read -r ts head _ st1 sb1 nd1 nt1 nbd1 nbt1 mt1 cm1 ac1 _ hs1 <<<"$last"
    trend_measure symbol-total "$st0" "$st1" "$sb0" "$sb1" "$SYMBOL_THRESHOLD" "$win"
    trend_measure nodata-distinct "$nd0" "$nd1" "$nbd0" "$nbd1" "$NODATA_THRESHOLD" "$win"
    trend_measure nodata-total "$nt0" "$nt1" "$nbt0" "$nbt1" "$NODATA_THRESHOLD" "$win"
    # Per-header surface (schema 2): name the header behind the drift.  The
    # total can stay flat while one header grows and another shrinks, so this is
    # checked independently of symbol-total, and every header that grew is also
    # named when the total itself drifted.
    dvtotal=$((st1 - st0)); dbtotal=$((sb1 - sb0))
    if [ "$dvtotal" -gt "$SYMBOL_THRESHOLD" ] && [ "$dbtotal" -lt "$dvtotal" ]; then total_drift=1; fi
    if [ -z "$hs0" ] || [ -z "$hs1" ]; then
        add_record trend symbol-headers nodata "NODATA:no-header-counts (schema 1 record; rerun to record per-header counts)"
    else
        declare -A hc0=() hc1=() hb0=() hb1=()
        decode_header_surface "$hs0" hc0 hb0
        decode_header_surface "$hs1" hc1 hb1
        for h in $(printf '%s\n' "${!hc0[@]}" "${!hc1[@]}" | sort -u); do
            c0="${hc0[$h]:-0}"; c1="${hc1[$h]:-0}"
            b0="${hb0[$h]:-0}"; b1="${hb1[$h]:-0}"
            dv=$((c1 - c0)); db=$((b1 - b0))
            [ "$dv" -gt 0 ] || continue
            grew=$((grew + 1))
            if [ "$db" -lt "$dv" ] && { [ "$dv" -gt "$SYMBOL_THRESHOLD" ] || [ "$total_drift" -eq 1 ]; }; then
                violate trend symbol-header-drift "$h grew +$dv over ${win}-window ($c0->$c1), baseline +$db ($b0->$b1), threshold +$SYMBOL_THRESHOLD"
                named=$((named + 1))
            fi
        done
        if [ "$named" -eq 0 ]; then
            pass_check trend symbol-headers "$grew header(s) grew; none past +$SYMBOL_THRESHOLD without a matching baseline rise"
        fi
    fi
    pass_check trend history-record "window $win @ $head $ts; tests ${mt0}->${mt1} make, ${cm0}->${cm1} cmake; ADRs ${ac0}->${ac1}"
}

# ---------------------------------------------------------------------------
# Manifest regeneration
# ---------------------------------------------------------------------------
if [ "$UPDATE_API" -eq 1 ]; then
    api_tmpdir="${TMPDIR:-/tmp}/opencode"
    mkdir -p "$api_tmpdir" 2>/dev/null || api_tmpdir="${TMPDIR:-/tmp}"
    api_tmp=$(mktemp "$api_tmpdir/api-baseline.XXXXXX") || exit 2
    {
        echo "# api-baseline schema 1"
        echo "# fields: header<TAB>kind<TAB>qualified-name<TAB>signature"
        echo "# Generated by scripts/verify/architecture_fitness.sh --update-api-baseline."
        echo "# A REMOVED/CHANGED line is a public API break: record why with an"
        echo "# \`API-BREAK: <reason>\` marker in the header or an ADR that names it."
        api_fingerprints
    } > "$api_tmp"
    if [ -f "$API_BASELINE" ]; then
        echo "api baseline delta (accepting these changes):" >&2
        api_diff "$API_BASELINE" "$api_tmp" | sed 's/^/  /' >&2
    fi
    mv "$api_tmp" "$API_BASELINE"
    echo "wrote $API_BASELINE" >&2
    exit 0
fi

if [ "$UPDATE_HEAD" -eq 1 ]; then
    [ -f "$MANIFEST" ] || { echo "missing manifest: $MANIFEST" >&2; exit 2; }
    sha=$(head_sha)
    if [ "$sha" = nogit ]; then
        echo "--update-head-baseline needs a git HEAD (committed tree)" >&2
        exit 2
    fi
    if ! snap=$(nodata_tokens_head | nodata_snapshot); then
        echo "cannot read NODATA tokens from HEAD $sha" >&2
        exit 2
    fi
    read -r hnd hnt <<<"$(printf '%s' "$snap" | nodata_totals)"
    tmp="$MANIFEST.tmp.$$"
    awk -v line="nodata_head $sha $hnd $hnt" '
        BEGIN { done = 0 }
        /^nodata_head[ \t]/ { if (!done) print line; done = 1; next }
        { print }
        END { if (!done) print line }
    ' "$MANIFEST" > "$tmp" && mv "$tmp" "$MANIFEST"
    echo "nodata_head $sha $hnd $hnt (committed HEAD)" >&2
    exit 0
fi

if [ "$UPDATE" -eq 1 ]; then
    {
        echo "# Architecture fitness baseline (ratchet). Generated by"
        echo "# scripts/verify/architecture_fitness.sh --update-manifest."
        echo "# Raise a number only with a reviewed reason (normally an ADR)."
        echo "schema 1"
        echo "symbol_growth_threshold $SYMBOL_THRESHOLD"
        echo "nodata_growth_threshold $NODATA_THRESHOLD"
        echo "allowlist_growth_threshold $ALLOWLIST_THRESHOLD"
        echo "adr_minimum $ADR_MINIMUM"
        read -r nd nt <<<"$(nodata_counts)"
        echo "# Legacy absolute baseline (kept for the schema-2 trend history and"
        echo "# non-git roots; the live ratchet is nodata_head)."
        echo "nodata_baseline $nd $nt"
        sha=$(head_sha)
        if [ "$sha" != nogit ] && snap=$(nodata_tokens_head | nodata_snapshot); then
            read -r hnd hnt <<<"$(printf '%s' "$snap" | nodata_totals)"
            echo "# HEAD-relative NODATA baseline; re-record with --update-head-baseline."
            echo "nodata_head $sha $hnd $hnt"
        fi
        echo "# Headers with no src/<name>.cpp: header-only or implemented elsewhere."
        for h in $(header_paths); do
            b=$(basename "$h" .hpp)
            has_source_for "$b" || echo "header_only $b"
        done
        echo "# Public-surface proxy per header."
        for h in $(header_paths); do
            echo "symbol $h $(symbol_count "$h")"
        done
        echo "# Files allowed to contain a fixed /tmp/opencode scratch path."
        scratch_files | while read -r f; do echo "scratch $f"; done
        echo "# Makefile-only test binaries (must be a reviewed exception)."
        comm -23 <(make_tests) <(cmake_tests) | while read -r t; do echo "test_make_only $t"; done
        echo "# Significant modules exempt from the ADR-coverage heuristic."
        # (none by default; list a module here only with a reason)
    } > "$MANIFEST"
    append_history update
    echo "wrote $MANIFEST" >&2
    exit 0
fi

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
VIOLATIONS=()
RECORDS=()
add_record() { # family check status detail
    RECORDS+=("$1|$2|$3|$4")
}
violate() { # family check detail
    add_record "$1" "$2" "fail" "$3"
    VIOLATIONS+=("$1/$2: $3")
}
pass_check() { add_record "$1" "$2" "pass" "$3"; }

# --- (a) structure: every header has a source, or is explicitly header-only --
orphans=()
stale=()
for h in $(header_paths); do
    b=$(basename "$h" .hpp)
    if ! has_source_for "$b"; then
        if [ -n "${HEADER_ONLY[$b]:-}" ]; then
            :
        else
            orphans+=("$h")
        fi
    elif [ -n "${HEADER_ONLY[$b]:-}" ]; then
        stale+=("$b")
    fi
done
if [ "${#orphans[@]}" -gt 0 ]; then
    violate structure header-source "headers with no source and no allowlist entry: ${orphans[*]}"
else
    pass_check structure header-source "all ${#HEADER_ONLY[@]} allowlisted header-only headers accounted for"
fi
if [ "${#stale[@]}" -gt 0 ]; then
    add_record structure header-source-stale "warn" "allowlist entries that now have a source: ${stale[*]}"
fi

# --- (b) contract: public surface per header must not grow past the ratchet --
grown=()
for h in $(header_paths); do
    cur=$(symbol_count "$h")
    base="${SYMBOL_BASE[$h]:-0}"
    if [ "$cur" -gt $((base + SYMBOL_THRESHOLD)) ]; then
        # grep on the files directly (plus /dev/null so it never reads stdin):
        # `cat ... | grep -q` races SIGPIPE against pipefail as the corpus grows.
        if ! grep -qF "$h" /dev/null $(adr_files) 2>/dev/null; then
            grown+=("$h:$base->$cur")
        fi
    fi
done
if [ "${#grown[@]}" -gt 0 ]; then
    violate contract public-surface "headers grew past the ratchet with no ADR reference: ${grown[*]}"
else
    pass_check contract public-surface "no header grew past +$SYMBOL_THRESHOLD without an ADR reference"
fi
new_headers=()
for h in $(header_paths); do
    [ -n "${SYMBOL_BASE[$h]:-}" ] || new_headers+=("$h")
done
if [ "${#new_headers[@]}" -gt 0 ]; then
    add_record contract public-surface-new "warn" "headers not in the manifest baseline: ${new_headers[*]}"
fi

# --- (b2) contract: semantic API vs the recorded baseline --------------------
# A REMOVED or CHANGED declaration is a breaking change and fails unless the
# header records a reason.  ADDED declarations pass but are reported so the
# baseline can be re-recorded deliberately with --update-api-baseline.
if [ ! -f "$API_BASELINE" ]; then
    violate contract api-baseline "missing $API_BASELINE (run --update-api-baseline, then review the diff)"
else
    api_tmpdir="${TMPDIR:-/tmp}/opencode"
    mkdir -p "$api_tmpdir" 2>/dev/null || api_tmpdir="${TMPDIR:-/tmp}"
    api_cur=$(mktemp "$api_tmpdir/api-current.XXXXXX" 2>/dev/null) || api_cur=""
    if [ -z "$api_cur" ]; then
        add_record contract api-surface nodata "NODATA:no-tempfile (cannot materialize current fingerprints)"
    else
        api_fingerprints > "$api_cur"
        api_breaks=(); api_allowed=(); api_added=()
        while IFS=$'\t' read -r st h k n detail; do
            case "$st" in
                REMOVED|CHANGED)
                    why=$(api_break_reason "$h")
                    if [ -n "$why" ]; then
                        api_allowed+=("$st $h $n: $detail [$why]")
                    else
                        api_breaks+=("$h $st $n: $detail")
                    fi ;;
                ADDED)
                    api_added+=("$h $n: $detail") ;;
            esac
        done < <(api_diff "$API_BASELINE" "$api_cur")
        rm -f "$api_cur"
        if [ "${#api_breaks[@]}" -gt 0 ]; then
            api_msg=""; api_n=0
            for b in "${api_breaks[@]}"; do
                api_n=$((api_n + 1))
                [ "$api_n" -le 8 ] && api_msg+="${api_msg:+; }$b"
            done
            [ "$api_n" -gt 8 ] && api_msg+="; (+$((api_n - 8)) more)"
            violate contract api-surface "$api_n breaking change(s) vs $API_BASELINE: $api_msg"
        else
            pass_check contract api-surface "public API matches $API_BASELINE"
        fi
        if [ "${#api_allowed[@]}" -gt 0 ]; then
            add_record contract api-break-allowed "warn" "allowed break(s): ${api_allowed[*]}"
        fi
        if [ "${#api_added[@]}" -gt 0 ]; then
            add_record contract api-surface-added "pass" "addition(s) (record with --update-api-baseline): ${api_added[*]}"
        fi
    fi
fi

# --- (c) data: typed-absence vocabulary and allowlist sizes are ratchets -----
read -r ND NT <<<"$(nodata_counts)"
# HEAD-relative NODATA ratchet: the working tree is measured against the
# committed HEAD tree, not an ancient absolute number.  Growth is summed per
# token (positive deltas only), so a removal elsewhere can never hide a new
# occurrence, and the failing message names every token that grew.
if head_snap=$(nodata_tokens_head | nodata_snapshot); then
    wt_snap=$(nodata_tokens_worktree | nodata_snapshot)
    read -r HD HT <<<"$(printf '%s' "$head_snap" | nodata_totals)"
    sha=$(head_sha)
    if [ -z "$NODATA_HEAD_SHA" ]; then
        add_record data nodata-head-cache nodata "NODATA:no-head-baseline (computed from HEAD ${sha:0:7} $HD/$HT; run --update-head-baseline to record it)"
    elif [ "$NODATA_HEAD_SHA" != "$sha" ]; then
        add_record data nodata-head-cache nodata "NODATA:stale-head-baseline (cache ${NODATA_HEAD_SHA:0:7} != HEAD ${sha:0:7}; recomputed from HEAD)"
    elif [ "$NODATA_HEAD_DISTINCT" != "$HD" ] || [ "$NODATA_HEAD_TOTAL" != "$HT" ]; then
        add_record data nodata-head-cache nodata "NODATA:head-baseline-mismatch (manifest $NODATA_HEAD_DISTINCT/$NODATA_HEAD_TOTAL != HEAD $HD/$HT; recomputed)"
    else
        add_record data nodata-head-cache pass "HEAD baseline ${sha:0:7} $HD/$HT matches the manifest"
    fi
    nodata_tmpdir="${TMPDIR:-/tmp}/opencode"
    mkdir -p "$nodata_tmpdir" 2>/dev/null || nodata_tmpdir="${TMPDIR:-/tmp}"
    hf=$(mktemp "$nodata_tmpdir/nodata-head.XXXXXX") || hf=""
    wf=$(mktemp "$nodata_tmpdir/nodata-work.XXXXXX") || wf=""
    if [ -n "$hf" ] && [ -n "$wf" ]; then
        printf '%s' "$head_snap" > "$hf"
        printf '%s' "$wt_snap" > "$wf"
        read -r pos_total pos_tokens <<<"$(awk -F'\t' '
            FILENAME==ARGV[1] { h[$1]=$2; next }
            { w[$1]=$2 }
            END { for (t in w) { d=w[t]-(h[t]+0); if (d>0) { s+=d; n++ } }
                  printf "%d %d\n", s, n }' "$hf" "$wf")"
        growth_list=$(awk -F'\t' '
            FILENAME==ARGV[1] { h[$1]=$2; next }
            { w[$1]=$2 }
            END { for (t in w) { d=w[t]-(h[t]+0); if (d>0) printf "%s\t%d\n", t, d } }' "$hf" "$wf" |
            sort -t$'\t' -k2,2nr | awk -F'\t' '{ printf "%s%s(+%d)", (n++?", ":""), $1, $2 }')
    else
        pos_total=$NODATA_THRESHOLD; pos_tokens=$NODATA_THRESHOLD; growth_list="NODATA:no-tempfile"
    fi
    [ -n "$hf" ] && rm -f "$hf"
    [ -n "$wf" ] && rm -f "$wf"
    if [ "$pos_total" -gt "$NODATA_THRESHOLD" ] || [ "$pos_tokens" -gt "$NODATA_THRESHOLD" ]; then
        violate data nodata-trend "NODATA grew vs HEAD ${sha:0:7}: +$pos_total total over $pos_tokens token(s) (threshold +$NODATA_THRESHOLD): $growth_list"
    else
        pass_check data nodata-trend "NODATA vs HEAD ${sha:0:7}: +$pos_total total over $pos_tokens token(s) (threshold +$NODATA_THRESHOLD; tree $ND/$NT, head $HD/$HT)"
    fi
else
    # No git HEAD: fall back to the documented legacy absolute baseline.
    add_record data nodata-head-cache nodata "NODATA:no-git (using legacy absolute baseline $NODATA_DISTINCT_BASE/$NODATA_TOTAL_BASE)"
    if [ "$ND" -gt $((NODATA_DISTINCT_BASE + NODATA_THRESHOLD)) ] ||
       [ "$NT" -gt $((NODATA_TOTAL_BASE + NODATA_THRESHOLD)) ]; then
        violate data nodata-trend "NODATA grew: distinct $NODATA_DISTINCT_BASE->$ND, total $NODATA_TOTAL_BASE->$NT (threshold +$NODATA_THRESHOLD)"
    else
        pass_check data nodata-trend "NODATA distinct $ND (base $NODATA_DISTINCT_BASE), total $NT (base $NODATA_TOTAL_BASE)"
    fi
fi
scratch_now=$(scratch_files | wc -l)
scratch_base=$(printf '%s\n' "${!SCRATCH_BASE[@]}" | grep -c .)
if [ "$scratch_now" -gt $((scratch_base + ALLOWLIST_THRESHOLD)) ]; then
    violate data scratch-allowlist "scratch-path allowlist grew: $scratch_base->$scratch_now"
else
    pass_check data scratch-allowlist "scratch-path allowlist $scratch_now (base $scratch_base)"
fi

# --- (d) contract: Makefile TEST_BINS and CMake registration agree -----------
mk=$(make_tests)
cm=$(cmake_tests)
unbuildable=$(comm -13 <(printf '%s\n' "$mk") <(printf '%s\n' "$cm"))
unregistered=""
while read -r t; do
    [ -n "$t" ] || continue
    [ -n "${TEST_MAKE_ONLY[$t]:-}" ] || unregistered+="$t "
done < <(comm -23 <(printf '%s\n' "$mk") <(printf '%s\n' "$cm"))
if [ -n "$unbuildable" ] || [ -n "$unregistered" ]; then
    violate contract test-parity "cmake-not-in-make: ${unbuildable//$'\n'/ }; make-not-in-cmake: $unregistered"
else
    pass_check contract test-parity "TEST_BINS and CMake agree ($(printf '%s\n' "$mk" | grep -c .) binaries; $(printf '%s\n' "${!TEST_MAKE_ONLY[@]}" | grep -c .) reviewed make-only)"
fi

# --- (e) runtime: no new fixed /tmp/opencode scratch paths -------------------
new_scratch=()
while read -r f; do
    [ -n "$f" ] || continue
    [ -n "${SCRATCH_BASE[$f]:-}" ] || new_scratch+=("$f")
done < <(scratch_files)
if [ "${#new_scratch[@]}" -gt 0 ]; then
    violate runtime scratch-path "new hardcoded /tmp/opencode outside the allowlist: ${new_scratch[*]}"
else
    pass_check runtime scratch-path "no new hardcoded scratch path (use tests/scratch_root.hpp)"
fi

# --- (f) structure/trend: ADR corpus covers significant modules --------------
adrs=($(adr_files))
if [ "${#adrs[@]}" -lt "$ADR_MINIMUM" ]; then
    violate structure adr-count "only ${#adrs[@]} ADRs, minimum is $ADR_MINIMUM"
else
    pass_check structure adr-count "${#adrs[@]} ADRs (minimum $ADR_MINIMUM)"
fi
bad_adr=()
for a in "${adrs[@]}"; do
    for heading in '## Context' '## Decision' '## Consequences'; do
        grep -qF "$heading" "$a" || bad_adr+=("$a missing '$heading'")
    done
    grep -qE 'Status:' "$a" || bad_adr+=("$a missing Status")
done
if [ "${#bad_adr[@]}" -gt 0 ]; then
    violate structure adr-shape "${bad_adr[*]}"
else
    pass_check structure adr-shape "every ADR has Status, Context, Decision, Consequences"
fi
adr_text=$(cat "${adrs[@]}" 2>/dev/null)
uncovered=()
for m in $(significant_modules); do
    [ -n "${ADR_EXEMPT[$m]:-}" ] && continue
    grep -qE "(^|[^A-Za-z0-9_])${m}([^A-Za-z0-9_]|$)" <<<"$adr_text" || uncovered+=("$m")
done
if [ "${#uncovered[@]}" -gt 0 ]; then
    violate structure adr-coverage "significant modules with no ADR: ${uncovered[*]}"
else
    pass_check structure adr-coverage "every significant module is named by an ADR"
fi

# --- (g) trend: history window vs manifest baseline updates ------------------
append_history check
trend_check

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
FAMILIES=(structure data contract runtime trend)
json_escape() { sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' | tr -d '\r'; }
family_status() {
    local fam="$1" rec f st has_nodata=0
    for rec in "${RECORDS[@]}"; do
        IFS='|' read -r f _ st _ <<<"$rec"
        [ "$f" = "$fam" ] || continue
        [ "$st" = "fail" ] && { echo fail; return; }
        [ "$st" = "nodata" ] && has_nodata=1
    done
    [ "$has_nodata" -eq 1 ] && echo nodata || echo pass
}
overall=pass
[ "${#VIOLATIONS[@]}" -gt 0 ] && overall=fail

if [ "$JSON" -eq 1 ]; then
    printf '{\n  "schema": 1,\n  "strict": %s,\n  "status": "%s",\n' \
        "$([ "$STRICT" -eq 1 ] && echo true || echo false)" "$overall"
    printf '  "families": {'
    first=1
    for fam in "${FAMILIES[@]}"; do
        [ "$first" -eq 1 ] || printf ','
        first=0
        printf '\n    "%s": "%s"' "$fam" "$(family_status "$fam")"
    done
    printf '\n  },\n  "checks": ['
    first=1
    for rec in "${RECORDS[@]}"; do
        IFS='|' read -r f c st d <<<"$rec"
        [ "$first" -eq 1 ] || printf ','
        first=0
        printf '\n    {"family": "%s", "check": "%s", "status": "%s", "detail": "%s"}' \
            "$f" "$c" "$st" "$(printf '%s' "$d" | json_escape)"
    done
    printf '\n  ],\n  "violations": ['
    first=1
    for v in "${VIOLATIONS[@]}"; do
        [ "$first" -eq 1 ] || printf ','
        first=0
        printf '\n    "%s"' "$(printf '%s' "$v" | json_escape)"
    done
    printf '\n  ]\n}\n'
else
    echo "architecture fitness ($ROOT)"
    for rec in "${RECORDS[@]}"; do
        IFS='|' read -r f c st d <<<"$rec"
        printf '  [%-4s] %-12s %-22s %s\n' "$st" "$f" "$c" "$d"
    done
    printf 'STATUS %s (%d violation(s))\n' "$overall" "${#VIOLATIONS[@]}"
fi

if [ "$STRICT" -eq 1 ] && [ "$overall" = fail ]; then exit 1; fi
exit 0
