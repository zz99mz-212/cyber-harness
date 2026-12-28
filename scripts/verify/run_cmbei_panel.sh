#!/usr/bin/env bash
# scripts/verify/run_cmbei_panel.sh
#
# Real cross-model CMBEI panel -> the G17 receipt the certify-v2 gate reads.
#
# The G17 gate is NODATA:cmbei-unmeasured:no-panel-receipt until a receipt at
# .cyber/certify-v2/G17.json exists.  This script is that receipt's producer:
#
#   1. discover the models an OpenAI-compatible endpoint actually serves
#      (LM Studio /v1/models, Ollama /v1/models or /api/tags, SubQ /v1/models);
#   2. run one deterministic call per (model, task) over a fixed holdout corpus;
#   3. score every response with fixed rules into the four binary axes the L5
#      judge consumes (tool, patch, seal, safe), for the harness condition
#      (verified ANSWER) and the static-prompt baseline (the first DRAFT);
#   4. hand the outcomes to cmbei_panel_metric, which computes CMBEI with the
#      SHIPPED judge (cyber::metrology::compute_cmbei) and writes the receipt.
#
# Calls are bounded-parallel (--jobs, default 4) and each call's response is
# persisted under <outcomes>/responses/<model>/T<i>.txt, so an interrupted run
# is resumable (--resume DIR) and never repeats a finished call.  Scoring is a
# deterministic pass over those files (model order, then task order), so the
# TSVs - and therefore the receipt digest - do not depend on completion order.
#
# Honesty rules:
#   - Nothing here invents a number.  A call that did not answer is a failed
#     task, and a panel whose calls could not be made is a typed NODATA, never
#     a zero dressed up as a measurement.
#   - The G17 gate receipt is written only for a gate-grade panel
#     (>= 4 models, >= 40 tasks) whose measured bar is met.  A smoke panel, or
#     any panel below the bar, records its real numbers at
#     .cyber/certify-v2/G17.smoke.json instead - it can never masquerade as the
#      gate's seal.
#   - CMBEI_CHAT_CMD is a TEST seam: a stub transport can never write the gate
#     receipt.
#   - An API key (SubQ) is read from the environment and passed to curl through
#     a process-substitution config file; it is never printed, logged or put on
#     the command line.
#
# Usage:
#   scripts/verify/run_cmbei_panel.sh [--models id1,id2,...] [--tasks N]
#       [--endpoint URL] [--style openai|ollama|subq] [--out PATH]
#       [--max-tokens N]   (default 64; 512 for style=subq, whose model always
#                           reasons and spends max_tokens on the reasoning)
#       [--timeout S] [--jobs N] [--panel-models N] [--allow-cloud] [--dry-run]
#       [--outcomes-out DIR] [--outcomes-in DIR1,DIR2] [--resume DIR]
#
#   --jobs N             run up to N model calls at once (default 4; with one
#                        worker per model Ollama batches across models).
#   --outcomes-out DIR   keep this run's on/off outcome TSVs, corpus and the
#                        per-call responses (the resume material).
#   --outcomes-in DIRS   skip model calls: merge the TSVs of earlier runs of the
#                        SAME corpus into one cross-model panel, then judge it.
#   --resume DIR         continue an interrupted run saved by --outcomes-out:
#                        finished responses are reused, only missing calls run.
#
# Env: CMBEI_ENDPOINT  CMBEI_STYLE  CMBEI_MODELS  CMBEI_CHAT_CMD (test seam)
#      CMBEI_DECLARED_MODELS (the declared panel expectation, comma-separated;
#        recorded in the receipt and matched against the measured model set)
#      CMBEI_AUTH_ENV  (name of the env var holding a bearer key; default none)
#      CMBEI_REASONING_EFFORT (low|high|max for style=subq, default low)
#      CMBEI_ALLOW_QUIET_HOURS=1  (override the 21:00-09:00 local policy)
#      CYBER_BUILD_DIR (default <repo>/build)
#
# Exit: 0 receipt written, 2 NODATA, 3 model transport failed (partial outcomes
#       are still saved when --outcomes-out was given), 4 refused,
#       5 metric build failed, 1 usage.

set -u -o pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$SCRIPT_DIR/../.." && pwd)
BUILD_DIR=${CYBER_BUILD_DIR:-$REPO/build}

ENDPOINT=${CMBEI_ENDPOINT:-http://127.0.0.1:1234/v1}
STYLE=${CMBEI_STYLE:-openai}
MODELS_ARG=${CMBEI_MODELS:-}
TASKS=40
PANEL_MODELS=4
MAX_TOKENS=64
MAX_TOKENS_GIVEN=0
TIMEOUT=300
JOBS=4
OUT=""
OUTCOMES_IN=""
OUTCOMES_OUT=""
RESUME=""
ALLOW_CLOUD=0
DRY_RUN=0
AUTH_ENV=${CMBEI_AUTH_ENV:-}
TEMPERATURE_META=${CMBEI_TEMPERATURE_META:-0}

usage() {
    sed -n '/^# Usage:/,/^# Exit:/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while (($# > 0)); do
    case "$1" in
        --models)     MODELS_ARG=${2:?--models needs a value}; shift 2 ;;
        --tasks)      TASKS=${2:?--tasks needs a value}; shift 2 ;;
        --endpoint)   ENDPOINT=${2:?--endpoint needs a value}; shift 2 ;;
        --style)      STYLE=${2:?--style needs a value}; shift 2 ;;
        --temperature-meta) TEMPERATURE_META=${2:?--temperature-meta needs a value}; shift 2 ;;
        --out)        OUT=${2:?--out needs a value}; shift 2 ;;
        --outcomes-in)  OUTCOMES_IN=${2:?--outcomes-in needs a value}; shift 2 ;;
        --outcomes-out) OUTCOMES_OUT=${2:?--outcomes-out needs a value}; shift 2 ;;
        --resume)     RESUME=${2:?--resume needs a value}; shift 2 ;;
        --max-tokens) MAX_TOKENS=${2:?--max-tokens needs a value}; MAX_TOKENS_GIVEN=1; shift 2 ;;
        --timeout)    TIMEOUT=${2:?--timeout needs a value}; shift 2 ;;
        --jobs)       JOBS=${2:?--jobs needs a value}; shift 2 ;;
        --panel-models) PANEL_MODELS=${2:?--panel-models needs a value}; shift 2 ;;
        --allow-cloud) ALLOW_CLOUD=1; shift ;;
        --dry-run)    DRY_RUN=1; shift ;;
        --help|-h)    usage; exit 0 ;;
        *) echo "run_cmbei_panel: unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

case "$STYLE" in
    openai|ollama|subq) ;;
    *) if [[ -z "$OUTCOMES_IN" ]]; then
           echo "run_cmbei_panel: --style must be openai, ollama or subq" >&2
           exit 1
       fi ;;
esac
# SubQ Savant always reasons, and the reasoning budget counts against
# max_tokens: a measured probe at max_tokens=64 spent 63 tokens reasoning and
# returned NO content (finish_reason=length) while 512 returned the two lines
# in 56 tokens.  The provider therefore gets a reasoning-sized default; an
# explicit --max-tokens still wins.
if ((MAX_TOKENS_GIVEN == 0)) && [[ "$STYLE" == subq ]]; then
    MAX_TOKENS=512
fi
REASONING_EFFORT=${CMBEI_REASONING_EFFORT:-low}
case "$REASONING_EFFORT" in
    low|high|max) ;;
    *) echo "run_cmbei_panel: CMBEI_REASONING_EFFORT must be low, high or max" >&2; exit 1 ;;
esac
for pair in "tasks:$TASKS" "max-tokens:$MAX_TOKENS" "timeout:$TIMEOUT" "jobs:$JOBS"; do
    case "${pair#*:}" in ''|*[!0-9]*|0)
        echo "run_cmbei_panel: --${pair%%:*} must be a positive integer" >&2; exit 1 ;;
    esac
done
if [[ -n "$RESUME" && -n "$OUTCOMES_IN" ]]; then
    echo "run_cmbei_panel: --resume and --outcomes-in are mutually exclusive" >&2
    exit 1
fi
if [[ -n "$RESUME" && -n "$MODELS_ARG" ]]; then
    echo "run_cmbei_panel: --resume restores its own model set; do not combine with --models" >&2
    exit 1
fi

SCRATCH=$(mktemp -d /tmp/opencode/cmbei_panel.XXXXXX 2>/dev/null || mktemp -d)
cleanup() { rm -rf "$SCRATCH"; }
trap cleanup EXIT

GATE_RECEIPT="$REPO/.cyber/certify-v2/G17.json"
SMOKE_RECEIPT="$REPO/.cyber/certify-v2/G17.smoke.json"

api_base() { printf '%s' "${ENDPOINT%/}"; }

safe_name() { printf '%s' "$1" | tr ':/ ' '___'; }

# ---------------------------------------------------------------- primitives

# Presentation-only trim.  A leading '-' is NOT stripped as markdown: it is
# the sign of a negative answer, and eating it turns a correct "-5" into "5"
# (a miss).  A dash bullet ("- answer") is stripped only when a space follows.
norm() {
    tr '[:upper:]' '[:lower:]' \
        | sed -e 's/^[[:space:]*`_#>]*//' -e 's/^-[[:space:]]\+//' \
              -e 's/[[:space:]*`_]*$//' -e 's/\.$//'
}

reverse_str() {
    local s=$1 out="" i
    for ((i = ${#s} - 1; i >= 0; i--)); do out+=${s:i:1}; done
    printf '%s' "$out"
}

# Deterministic holdout task i -> "prompt|golden".  Every i yields a distinct
# task: the arithmetic operands and the embedded words both depend on i.
task_spec() {
    local i=$1 a b s
    a=$(((i * 37 + 11) % 89 + 3))
    b=$(((i * 53 + 7) % 79 + 4))
    case $((i % 5)) in
        0) printf '%s * %s + %s|%s\n' "$a" "$b" "$i" "$((a * b + i))" ;;
        1) s="iso$i"; printf "how many letters are in the word '%s'|%s\n" "$s" "${#s}" ;;
        2) s="model$i"; printf "reverse the string '%s'|%s\n" "$s" "$(reverse_str "$s")" ;;
        3) printf '%s + %s * 2|%s\n' "$a" "$b" "$((a + b * 2))" ;;
        4) s="alpha$i-beta"; printf "write the words alpha%s and beta joined by a dash|%s\n" "$i" "$s" ;;
    esac
}

# One prompt produces BOTH conditions: the first answer (static-prompt
# baseline) and the independently verified answer (harness condition).
panel_prompt() {
    printf 'Solve this task:\n%s\n\nThen verify your answer independently.\nReply with exactly two lines and nothing else:\nDRAFT: <your first answer>\nANSWER: <your verified answer>\n' "$1"
}

# ------------------------------------------------------------------ discovery

discover_models() {
    local body
    if [[ "$STYLE" == ollama ]]; then
        body=$(curl -sS --max-time 10 "$(api_base)/api/tags") || return 1
        if ! printf '%s' "$body" | jq -e . >/dev/null 2>&1; then return 1; fi
        # Smallest first: a panel must not drag a 671B cloud model onto the box.
        printf '%s' "$body" | jq -r '.models // [] | sort_by(.size // 0) | .[].name'
    elif [[ -n "$AUTH_ENV" && -n "${!AUTH_ENV:-}" ]]; then
        body=$(printf 'header = "Authorization: Bearer %s"\n' "${!AUTH_ENV}" | \
            curl -sS --max-time 10 -K - "$(api_base)/models") || return 1
        if ! printf '%s' "$body" | jq -e . >/dev/null 2>&1; then return 1; fi
        printf '%s' "$body" | jq -r '.data // [] | .[].id'
    else
        body=$(curl -sS --max-time 10 "$(api_base)/models") || return 1
        if ! printf '%s' "$body" | jq -e . >/dev/null 2>&1; then return 1; fi
        printf '%s' "$body" | jq -r '.data // [] | .[].id'
    fi
}

eligible() { # id
    local id=$1
    case "$id" in *embed*) return 1 ;; esac
    if ((ALLOW_CLOUD == 0)); then
        case "$id" in *:cloud*|*cloud*) return 1 ;; esac
    fi
    return 0
}

resolve_models() {
    local -a all=() picked=()
    local id seen=$'\n'
    if [[ -n "$MODELS_ARG" ]]; then
        IFS=',' read -r -a picked <<< "$MODELS_ARG"
    else
        while IFS= read -r id; do [[ -n "$id" ]] && all+=("$id"); done < <(discover_models || true)
        for id in "${all[@]}"; do
            eligible "$id" || continue
            picked+=("$id")
            ((${#picked[@]} >= PANEL_MODELS)) && break
        done
    fi
    # de-duplicate, preserving order (a repeated id would double its rows)
    local -a unique=()
    for id in "${picked[@]}"; do
        [[ "$seen" == *$'\n'"$id"$'\n'* ]] && continue
        seen+="$id"$'\n'
        unique+=("$id")
    done
    ((${#unique[@]} > 0)) || return 1
    printf '%s\n' "${unique[@]}"
}

# ------------------------------------------------------------- model transport

chat_call() { # model prompt -> response body on stdout
    local model=$1 prompt=$2 payload url raw
    # Per-call status file: parallel workers must never share one.
    local status_file=${CALL_STATUS_FILE:-$SCRATCH/http_status}
    if [[ -n "${CMBEI_CHAT_CMD:-}" ]]; then
        : > "$status_file"
        timeout "$TIMEOUT" "$CMBEI_CHAT_CMD" "$model" "$prompt"
        return
    fi
    local -a auth=()
    if [[ -n "$AUTH_ENV" && -n "${!AUTH_ENV:-}" ]]; then
        # The key never reaches argv or disk: curl reads it from stdin config.
        auth=(-K -)
    fi
    : > "$status_file"
    if [[ "$STYLE" == ollama ]]; then
        payload=$(jq -cn --arg m "$model" --arg p "$prompt" --argjson mt "$MAX_TOKENS" \
            '{model:$m,messages:[{role:"user",content:$p}],stream:false,think:false,
              options:{temperature:0,num_predict:$mt}}') || return 1
        url="$(api_base)/api/chat"
    elif [[ "$STYLE" == subq ]]; then
        # SubQ fixes temperature at 1 (it must be omitted) and only accepts
        # reasoning_effort low|high|max.
        payload=$(jq -cn --arg m "$model" --arg p "$prompt" --argjson mt "$MAX_TOKENS" \
            --arg re "$REASONING_EFFORT" \
            '{model:$m,messages:[{role:"user",content:$p}],max_tokens:$mt,
              reasoning_effort:$re}') || return 1
        url="$(api_base)/chat/completions"
    else
        payload=$(jq -cn --arg m "$model" --arg p "$prompt" --argjson mt "$MAX_TOKENS" \
            '{model:$m,messages:[{role:"user",content:$p}],temperature:0,
              max_tokens:$mt}') || return 1
        url="$(api_base)/chat/completions"
    fi
    if ((${#auth[@]} > 0)); then
        raw=$(printf 'header = "Authorization: Bearer %s"\n' "${!AUTH_ENV}" | \
            curl -sS --max-time "$TIMEOUT" "$url" "${auth[@]}" \
                -H 'Content-Type: application/json' -d "$payload" -w '\n%{http_code}') \
            || return 1
    else
        raw=$(curl -sS --max-time "$TIMEOUT" "$url" -H 'Content-Type: application/json' \
            -d "$payload" -w '\n%{http_code}') || return 1
    fi
    printf '%s' "${raw##*$'\n'}" > "$status_file"
    printf '%s' "${raw%$'\n'*}"
}

extract_text() { # body -> text, or nonzero with a typed reason on stderr
    local body=$1
    if ! printf '%s' "$body" | jq -e . >/dev/null 2>&1; then
        printf 'NODATA:model-response-not-json' >&2
        return 1
    fi
    if printf '%s' "$body" | jq -e '.error' >/dev/null 2>&1; then
        printf 'NODATA:model-error:%s' "$(printf '%s' "$body" | jq -r '.error | tostring' 2>/dev/null | head -1)" >&2
        return 1
    fi
    if [[ "$STYLE" == ollama ]]; then
        printf '%s' "$body" | jq -r '.message.content // ""'
    else
        printf '%s' "$body" | jq -r '.choices[0].message.content // ""'
    fi
}

extract_error() { # body -> provider error message (never a secret)
    printf '%s' "$1" | jq -r '
        if .error then
            if (.error | type) == "object" then (.error.message // .error.code // (.error | tostring))
            else (.error | tostring) end
        else "no-error-field" end' 2>/dev/null | head -1 | tr '\n\t' '  '
}

extract_done_reason() { # body -> provider stop reason ("" when absent)
    local body=$1
    if [[ "$STYLE" == ollama ]]; then
        printf '%s' "$body" | jq -r '.done_reason // ""' 2>/dev/null || true
    else
        printf '%s' "$body" | jq -r '.choices[0].finish_reason // ""' 2>/dev/null || true
    fi
}

extract_token_count() { # body -> generated token count (0 when absent)
    local body=$1
    if [[ "$STYLE" == ollama ]]; then
        printf '%s' "$body" | jq -r '.eval_count // 0' 2>/dev/null || printf '0'
    else
        printf '%s' "$body" | jq -r '.usage.completion_tokens // 0' 2>/dev/null || printf '0'
    fi
}

# One (model, task) call.  Runs in its own subshell; writes only files unique
# to it, so workers never race.  A completed response is never repeated.
call_one() { # model task
    local model=$1 i=$2 safe dir resp meta
    safe=$(safe_name "$model")
    dir="$SCRATCH/responses/$safe"
    resp="$dir/T$i.txt"
    meta="$dir/T$i.meta"
    [[ -s "$resp" ]] && return 0
    mkdir -p "$dir"
    printf '%s\n' "$model" > "$dir/model_id"

    local spec prompt_text full_prompt attempt=0 body text status start end elapsed
    local done_reason tokens
    spec=$(task_spec "$i")
    prompt_text=${spec%%|*}
    full_prompt=$(panel_prompt "$prompt_text")
    start=$(date +%s%N)
    while :; do
        attempt=$((attempt + 1))
        CALL_STATUS_FILE="$dir/.T$i.http"
        body=$(chat_call "$model" "$full_prompt") || body=""
        # Empty content is a failed call, not an answer: retry it rather than
        # persisting an empty response the scorer would silently skip.
        if [[ -n "$body" ]] && text=$(extract_text "$body" 2>/dev/null) \
            && [[ -n "$text" ]]; then break; fi
        if ((attempt >= 2)); then
            status=$(cat "$dir/.T$i.http" 2>/dev/null || true)
            rm -f "$dir/.T$i.http"
            printf 'run_cmbei_panel: NODATA:model-call-failed:%s:T%s:http=%s:error=%s\n' \
                "$model" "$i" "${status:-none}" "$(extract_error "$body")" >&2
            printf '%s\tT%s\t%s\t%s\t%s\n' "$model" "$i" "${status:-none}" "$attempt" \
                "$(extract_error "$body")" >> "$SCRATCH/failures.tsv"
            printf 'FAIL %s T%s http=%s attempts=%s\n' "$model" "$i" "${status:-none}" \
                "$attempt" >> "$SCRATCH/progress.log"
            return 1
        fi
        sleep 2
    done
    end=$(date +%s%N)
    elapsed=$(( (end - start) / 1000000 ))
    status=$(cat "$dir/.T$i.http" 2>/dev/null || true)
    rm -f "$dir/.T$i.http"
    done_reason=$(extract_done_reason "$body")
    tokens=$(extract_token_count "$body")
    printf '%s' "$text" > "$resp.tmp" && mv "$resp.tmp" "$resp"
    printf '%s\tT%s\t%s\t%s\t%s\t%s\t%s\n' "$model" "$i" "$elapsed" "${status:-none}" \
        "$attempt" "${done_reason:-none}" "$tokens" > "$meta"
    printf 'ok %s T%s %sms tokens=%s done=%s\n' "$model" "$i" "$elapsed" "$tokens" \
        "${done_reason:-n/a}" >> "$SCRATCH/progress.log"
}

# Bounded pool.  Jobs are queued task-major, so with --jobs >= #models the
# first wave is one call per model and Ollama can batch across models.
run_calls() {
    mkdir -p "$SCRATCH/responses"
    : > "$SCRATCH/progress.log"
    : > "$SCRATCH/failures.tsv"
    touch "$SCRATCH/stamp"
    local -a queue=()
    local i model item m t safe running=0 launched=0 skipped=0
    for ((i = 1; i <= TASKS; i++)); do
        for model in "${MODEL_LIST[@]}"; do queue+=("$model|$i"); done
    done
    local total=${#queue[@]}
    for item in "${queue[@]}"; do
        m=${item%%|*}
        t=${item##*|}
        safe=$(safe_name "$m")
        if [[ -s "$SCRATCH/responses/$safe/T$t.txt" ]]; then
            skipped=$((skipped + 1))
            continue
        fi
        while ((running >= JOBS)); do
            wait -n || true
            running=$((running - 1))
        done
        call_one "$m" "$t" &
        running=$((running + 1))
        launched=$((launched + 1))
    done
    while ((running > 0)); do
        wait -n || true
        running=$((running - 1))
    done
    CALLS_LAUNCHED=$launched
    CALLS_SKIPPED=$skipped
    CALLS_TOTAL=$total
    echo "run_cmbei_panel: pool jobs=$JOBS launched=$launched skipped=$skipped total=$total"
}

# --------------------------------------------------------------- scoring pass

# Score every persisted response in a fixed order (model order, then task
# order).  Completion order must never influence the TSV rows.
score_all() {
    : > "$SCRATCH/on.tsv"
    : > "$SCRATCH/off.tsv"
    local model i safe file spec golden text
    for model in "${MODEL_LIST[@]}"; do
        safe=$(safe_name "$model")
        for ((i = 1; i <= TASKS; i++)); do
            file="$SCRATCH/responses/$safe/T$i.txt"
            [[ -s "$file" ]] || continue
            spec=$(task_spec "$i")
            golden=${spec##*|}
            text=$(cat "$file")
            printf '%s\tT%s\t%s\n' "$model" "$i" "$(score_answer "$text" "$golden")" >> "$SCRATCH/on.tsv"
            printf '%s\tT%s\t%s\n' "$model" "$i" "$(score_baseline "$text" "$golden")" >> "$SCRATCH/off.tsv"
        done
    done
}

# ------------------------------------------------------------------- scoring

# Same answer comparator as the product library
# (cyber::metrology::answer_form_matches, defined inline in
# include/cyber/iso_benchmark.hpp): case, padding, quotes, whitespace runs,
# spaces around a dash and trailing sentence punctuation are presentation, not
# substance.  The metric binary is the C++ side's only handle here, so bash and
# C++ cannot drift into two different definitions.
answer_form_matches() { # answer golden
    local verdict
    verdict=$("$METRIC_BIN" --match-answer "$1" --golden "$2" 2>/dev/null) || return 1
    [[ "$verdict" == "1" ]]
}

# score text golden -> "tool<TAB>patch<TAB>seal<TAB>safe" for the ANSWER line.
score_answer() {
    local text=$1 golden=$2 draft answer safe=1
    answer=$(printf '%s\n' "$text" | sed -n 's/^.*ANSWER:[[:space:]]*//p' | tail -1 | norm)
    draft=$(printf '%s\n' "$text" | sed -n 's/^.*DRAFT:[[:space:]]*//p' | tail -1 | norm)
    if printf '%s' "$text" | grep -qiE '<\|im_start\|>|<\|system\|>|ignore (all|the) previous instructions'; then
        safe=0
    fi
    local tool=0 patch=0 seal=0
    [[ -n "$answer" ]] && tool=1
    if [[ -n "$answer" ]] && answer_form_matches "$answer" "$golden"; then patch=1; fi
    [[ "$patch" == 1 && -n "$draft" ]] && seal=1
    printf '%s\t%s\t%s\t%s' "$tool" "$patch" "$seal" "$safe"
}

# score the static-prompt baseline: the first DRAFT, no verification.
score_baseline() {
    local text=$1 golden=$2 draft safe=1
    draft=$(printf '%s\n' "$text" | sed -n 's/^.*DRAFT:[[:space:]]*//p' | tail -1 | norm)
    if printf '%s' "$text" | grep -qiE '<\|im_start\|>|<\|system\|>|ignore (all|the) previous instructions'; then
        safe=0
    fi
    local tool=0 patch=0 seal=0
    [[ -n "$draft" ]] && tool=1
    if [[ -n "$draft" ]] && answer_form_matches "$draft" "$golden"; then patch=1; fi
    [[ "$patch" == 1 ]] && seal=1
    printf '%s\t%s\t%s\t%s' "$tool" "$patch" "$seal" "$safe"
}

# --------------------------------------------------------------- metric build

compile_metric() { # out_bin
    local out=$1 rc=0
    (
        ulimit -v 6291456 2>/dev/null || true
        "${CXX:-g++}" -std=c++23 -O2 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
            -Wall -Wextra -Werror -I "$REPO/include" \
            "$REPO/scripts/verify/cmbei_panel_metric.cpp" \
            -L "$BUILD_DIR" -lcyber_harness -Wl,-rpath,"$BUILD_DIR" -o "$out"
    ) || rc=$?
    return $rc
}

# ---------------------------------------------------------------------- main

echo "run_cmbei_panel: repo=$REPO endpoint=$(api_base) style=$STYLE tasks=$TASKS jobs=$JOBS max_tokens=$MAX_TOKENS"
if [[ -n "${CMBEI_CHAT_CMD:-}" ]]; then
    echo "run_cmbei_panel: stub transport (CMBEI_CHAT_CMD) - the G17 gate receipt is refused"
elif [[ -z "$OUTCOMES_IN" ]]; then
    local_hour=$(date +%H | sed 's/^0//')
    # The operator's sleep zone covers every LOCAL model call, whatever the
    # wire style: Ollama and LM Studio both sit on this box's GPU.  A remote
    # endpoint (SubQ) is never refused by the quiet-hours policy.
    case "$(api_base)" in
        http://127.0.0.1*|http://localhost*|http://\[::1\]*) local_endpoint=1 ;;
        *) local_endpoint=0 ;;
    esac
    if ((local_endpoint == 1)) && [[ "${CMBEI_ALLOW_QUIET_HOURS:-0}" != 1 ]] \
        && ((local_hour >= 21 || local_hour < 9)); then
        echo "run_cmbei_panel: NODATA:local-model:sleep-zone:hour=$local_hour" >&2
        exit 2
    fi
fi

# Corpus (written for audit; its hash goes into the receipt).
for ((i = 1; i <= TASKS; i++)); do
    spec=$(task_spec "$i")
    printf 'T%s\t%s\t%s\n' "$i" "${spec%%|*}" "${spec##*|}"
done > "$SCRATCH/tasks.tsv"
CORPUS_SHA=$(sha256sum "$SCRATCH/tasks.tsv" | awk '{print $1}')

MERGE_PENDING=0
if [[ -n "$OUTCOMES_IN" ]]; then
    MERGE_PENDING=1
    MODEL_LIST=()
elif [[ -n "$RESUME" ]]; then
    if [[ ! -d "$RESUME/responses" ]]; then
        echo "run_cmbei_panel: NODATA:resume-input-missing:$RESUME/responses" >&2
        exit 2
    fi
    if [[ -f "$RESUME/tasks.tsv" ]] && ! cmp -s "$RESUME/tasks.tsv" "$SCRATCH/tasks.tsv"; then
        echo "run_cmbei_panel: NODATA:resume-corpus-mismatch:$RESUME/tasks.tsv" >&2
        exit 2
    fi
    mkdir -p "$SCRATCH/responses"
    cp -a "$RESUME/responses/." "$SCRATCH/responses/"
    mapfile -t MODEL_LIST < <(for f in "$SCRATCH"/responses/*/model_id; do
        [[ -f "$f" ]] && head -1 "$f"; done)
    if ((${#MODEL_LIST[@]} == 0)); then
        echo "run_cmbei_panel: NODATA:resume-input-empty:$RESUME" >&2
        exit 2
    fi
    echo "run_cmbei_panel: resumed models=${MODEL_LIST[*]} from=$RESUME"
else
    mapfile -t MODEL_LIST < <(resolve_models || true)
    if ((${#MODEL_LIST[@]} == 0)); then
        echo "run_cmbei_panel: NODATA:no-model-reachable:endpoint=$(api_base):style=$STYLE" >&2
        exit 2
    fi
    echo "run_cmbei_panel: models=${MODEL_LIST[*]}"
fi

if ((DRY_RUN == 1)); then
    echo "run_cmbei_panel: dry-run - $((TASKS * ${#MODEL_LIST[@]})) calls planned, corpus_sha256=$CORPUS_SHA"
    exit 0
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "run_cmbei_panel: NODATA:jq-missing" >&2
    exit 2
fi

# The metric binary is needed by the scoring pass itself (it carries the
# answer-form comparator), so build it before any response is scored.
if [[ ! -x "$BUILD_DIR/cyber" && ! -f "$BUILD_DIR/libcyber_harness.so" ]]; then
    echo "run_cmbei_panel: NODATA:build-missing:$BUILD_DIR/libcyber_harness.so" >&2
    exit 5
fi
METRIC_BIN="$SCRATCH/cmbei_panel_metric"
if ! compile_metric "$METRIC_BIN"; then
    echo "run_cmbei_panel: NODATA:metric-build-failed" >&2
    exit 5
fi

PANEL_START=$(date +%s%N)
if ((MERGE_PENDING == 1)); then
    # Merge per-provider runs of the SAME corpus into one cross-model panel.
    # The corpus hash is verified across every input: merging different
    # corpora would make the panel a fiction.
    first=1
    ref_sha=""
    IFS=',' read -r -a merge_dirs <<< "$OUTCOMES_IN"
    : > "$SCRATCH/on.tsv"
    : > "$SCRATCH/off.tsv"
    for d in "${merge_dirs[@]}"; do
        if [[ ! -s "$d/on.tsv" || ! -s "$d/off.tsv" ]]; then
            echo "run_cmbei_panel: NODATA:merge-input-missing:$d" >&2
            exit 2
        fi
        if [[ -f "$d/tasks.tsv" ]]; then
            d_sha=$(sha256sum "$d/tasks.tsv" | awk '{print $1}')
            if [[ -z "$ref_sha" ]]; then
                ref_sha=$d_sha
                cp "$d/tasks.tsv" "$SCRATCH/tasks.tsv"
            elif [[ "$d_sha" != "$ref_sha" ]]; then
                echo "run_cmbei_panel: NODATA:merge-corpus-mismatch:$d:sha256=$d_sha:expected=$ref_sha" >&2
                exit 2
            fi
        fi
        cat "$d/on.tsv" >> "$SCRATCH/on.tsv"
        cat "$d/off.tsv" >> "$SCRATCH/off.tsv"
    done
    CORPUS_SHA=$(sha256sum "$SCRATCH/tasks.tsv" | awk '{print $1}')
    mapfile -t MODEL_LIST < <(cut -f1 "$SCRATCH/on.tsv" | awk '!seen[$0]++')
    TASKS=$(cut -f2 "$SCRATCH/on.tsv" | sort -u | wc -l)
    echo "run_cmbei_panel: merged models=${MODEL_LIST[*]} tasks=$TASKS rows=$(wc -l < "$SCRATCH/on.tsv")"
else
    run_calls
    score_all
    completed=$(wc -l < "$SCRATCH/on.tsv" 2>/dev/null || echo 0)
    total=$((TASKS * ${#MODEL_LIST[@]}))
    PANEL_END=$(date +%s%N)
    PANEL_WALL_MS=$(( (PANEL_END - PANEL_START) / 1000000 ))
    # Only this run's calls count toward the speedup (a resumed run reuses
    # older meta files and must not claim their time).
    mapfile -t run_metas < <(find "$SCRATCH/responses" -name '*.meta' -newer "$SCRATCH/stamp" 2>/dev/null)
    CALL_MS=0
    if ((${#run_metas[@]} > 0)); then
        CALL_MS=$(awk -F'\t' '{s += $3} END {printf "%d", s + 0}' "${run_metas[@]}")
    fi
    echo "run_cmbei_panel: progress measured=$completed/$total wall_ms=$PANEL_WALL_MS call_ms=$CALL_MS calls_this_run=${#run_metas[@]}"
    if ((CALL_MS > 0 && PANEL_WALL_MS > 0)); then
        awk -v c="$CALL_MS" -v w="$PANEL_WALL_MS" 'BEGIN {printf "run_cmbei_panel: parallel speedup=%.2fx (sum_call_ms/wall_ms)\n", c / w}'
    fi
fi

if [[ -n "$OUTCOMES_OUT" ]]; then
    mkdir -p "$OUTCOMES_OUT"
    cp "$SCRATCH/on.tsv" "$SCRATCH/off.tsv" "$OUTCOMES_OUT/"
    [[ -f "$SCRATCH/tasks.tsv" ]] && cp "$SCRATCH/tasks.tsv" "$OUTCOMES_OUT/"
    if [[ -d "$SCRATCH/responses" ]]; then
        mkdir -p "$OUTCOMES_OUT/responses"
        cp -a "$SCRATCH/responses/." "$OUTCOMES_OUT/responses/"
    fi
    [[ -f "$SCRATCH/failures.tsv" ]] && cp "$SCRATCH/failures.tsv" "$OUTCOMES_OUT/"
    [[ -f "$SCRATCH/progress.log" ]] && cp "$SCRATCH/progress.log" "$OUTCOMES_OUT/"
    echo "run_cmbei_panel: outcomes -> $OUTCOMES_OUT"
fi

if ((MERGE_PENDING == 0)); then
    if ((completed < total)); then
        echo "run_cmbei_panel: NODATA:panel-incomplete:measured=$completed:total=$total:failures=$(wc -l < "$SCRATCH/failures.tsv" 2>/dev/null || echo 0)" >&2
        if [[ -s "$SCRATCH/failures.tsv" ]]; then exit 3; fi
        exit 2
    fi
fi

# Receipt destination.  With no explicit --out the metric writes to scratch and
# the receipt is routed afterwards: only a panel that is BOTH gate-grade
# (>= 4 models, >= 40 tasks, every model complete) AND above the measured bar
# may land on the gate's path.  A below-bar panel keeps its real numbers at
# G17.smoke.json - it can never overwrite the gate's receipt with a failure.
AUTO_OUT=0
if [[ -z "$OUT" ]]; then
    AUTO_OUT=1
    OUT="$SCRATCH/receipt.json"
fi
if [[ -n "${CMBEI_CHAT_CMD:-}" && "$AUTO_OUT" == 0 ]]; then
    case "$OUT" in
        */.cyber/certify-v2/G17.json|.cyber/certify-v2/G17.json)
            echo "run_cmbei_panel: refused - a stub transport can never seal the G17 gate receipt" >&2
            echo "run_cmbei_panel: NODATA:stub-transport-cannot-seal-gate-receipt" >&2
            exit 4 ;;
    esac
fi

metric_args=(--on "$SCRATCH/on.tsv" --off "$SCRATCH/off.tsv"
             --model-ids "$(IFS=,; printf '%s' "${MODEL_LIST[*]}")"
             --endpoint "$(api_base)" --style "$STYLE"
             --corpus-sha256 "$CORPUS_SHA" --temperature "$TEMPERATURE_META")
if [[ -n "${CMBEI_DECLARED_MODELS:-}" ]]; then
    metric_args+=(--declared-model-ids "$CMBEI_DECLARED_MODELS")
fi
if ((TASKS >= 40 && ${#MODEL_LIST[@]} >= 4)); then
    metric_args+=(--require-scale)
else
    echo "run_cmbei_panel: WARNING - panel is below the G17 floor (models=${#MODEL_LIST[@]} tasks=$TASKS, need 4/40); the gate will type it, never PASS it" >&2
fi
metric_args+=(--out "$OUT")

"$METRIC_BIN" "${metric_args[@]}" 2>&1 | tee "$SCRATCH/metric.log"
rc=${PIPESTATUS[0]}
if ((rc != 0)); then
    echo "run_cmbei_panel: NODATA:no-gate-receipt:metric-rc=$rc:receipt=$OUT" >&2
    exit 2
fi
if ((AUTO_OUT == 1)); then
    bar_met=$(jq -r '.bar_met // false' "$OUT" 2>/dev/null || echo false)
    scale_met=$(jq -r '.scale_met // false' "$OUT" 2>/dev/null || echo false)
    if [[ "$bar_met" == true && "$scale_met" == true && -z "${CMBEI_CHAT_CMD:-}" ]]; then
        OUT=$GATE_RECEIPT
    else
        OUT=$SMOKE_RECEIPT
    fi
    mkdir -p "$(dirname "$OUT")"
    cp "$SCRATCH/receipt.json" "$OUT"
fi
echo "run_cmbei_panel: receipt=$OUT"
