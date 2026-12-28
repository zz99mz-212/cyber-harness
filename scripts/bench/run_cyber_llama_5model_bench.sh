#!/usr/bin/env bash
# run_cyber_llama_5model_bench.sh - Turnkey 5-model RX 6600 Vulkan benchmark runner
# powered directly by cyber-llama llama-server (weights read straight from GGUF files on disk).
#
# Usage:
#   scripts/bench/run_cyber_llama_5model_bench.sh [options]
#     --models <csv>            Comma-separated subset of:
#                               lfm2.5-1.2b,nemotron-3-nano-4b,rnj-1,gemma-4-e4b,qwen3.5-9b
#                               (default: all 5)
#     --max-tasks <N>           Paired tasks per model (default: 108)
#     --timeout-sec <S>         Per-request HTTP timeout in seconds (default: 90)
#     --out-dir <dir>           Output receipts directory (default: reports/receipts)
#     --staging-dir <dir>       Per-model staging directory (default: ${TMPDIR:-/tmp}/cyber_llama_5model_bench)
#     --port <N>                llama-server loopback port (default: 8080)
#     --loop-mode <off|banach|rk2>
#                               Looped-transformer mode (default: off)
#     --loop-passes <1..8>      Number of core loop passes (default: 1)
#     --loop-alpha <f>          Initial loop residual alpha in (0, 1] (default: 0.35)
#     --force-hour              Export CYBER_LLAMA_ALLOW_SLEEP_WINDOW=1 and pass --force-hour
#     --dev-mode                Quiet-hours dev toggle for this run (export
#                               CYBER_LLAMA_DEV_MODE=1; distinct from --force-hour).
#                               Persistent switch: scripts/cyber_llama_dev_mode.sh on|off
#     --ablation                Also run the 22-task 6-stage ablation ladder
#     --dry-run                 Print planned commands without launching llama-server or writing files
#     -h, --help                Show this help and exit 0
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"
LAUNCHER="${CYBER_LLAMA_LAUNCHER:-/home/mike/Documents/Github/cyber-llama/scripts/launch_cyber_llama_server.sh}"
MODELS_BASE="${CYBER_LLAMA_MODELS_DIR:-${HOME}/.lmstudio/models/lmstudio-community}"
BENCH_BIN="${CYBER_HARNESS_BENCH_BIN:-${REPO_ROOT}/build/live_local_bench}"

MODELS_CSV="lfm2.5-1.2b,nemotron-3-nano-4b,rnj-1,gemma-4-e4b,qwen3.5-9b"
MAX_TASKS=108
TIMEOUT_SEC=90
OUT_DIR="${REPO_ROOT}/reports/receipts"
STAGING_DIR="${TMPDIR:-/tmp}/cyber_llama_5model_bench"
PORT=8080
LOOP_MODE="off"
LOOP_PASSES=1
LOOP_ALPHA="0.35"
FORCE_HOUR=0
DEV_MODE=0
RUN_ABLATION=0
DRY_RUN=0

SERVER_PID=""

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 2
}

require_val() {
    local flag="$1"
    if [[ $# -lt 2 || -z "${2:-}" ]]; then
        die "missing value for ${flag}"
    fi
}

is_pos_int() {
    [[ "$1" =~ ^[1-9][0-9]*$ ]]
}

stop_server() {
    if [[ -n "${SERVER_PID}" ]]; then
        if kill -0 "${SERVER_PID}" 2>/dev/null; then
            printf '>>> Stopping cyber-llama server (pid=%s)\n' "${SERVER_PID}" >&2
            kill -TERM "${SERVER_PID}" 2>/dev/null || true
            local i
            for (( i = 0; i < 20; ++i )); do
                if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
                    break
                fi
                sleep 0.25
            done
            if kill -0 "${SERVER_PID}" 2>/dev/null; then
                kill -KILL "${SERVER_PID}" 2>/dev/null || true
            fi
        fi
        wait "${SERVER_PID}" 2>/dev/null || true
        SERVER_PID=""
    fi
}

cleanup() {
    local rc=$?
    stop_server
    exit "${rc}"
}
trap cleanup EXIT INT TERM

while [[ $# -gt 0 ]]; do
    case "$1" in
        --models)
            require_val "$1" "${2:-}"
            MODELS_CSV="$2"
            shift 2
            ;;
        --models=*)
            MODELS_CSV="${1#*=}"
            shift
            ;;
        --max-tasks)
            require_val "$1" "${2:-}"
            MAX_TASKS="$2"
            shift 2
            ;;
        --max-tasks=*)
            MAX_TASKS="${1#*=}"
            shift
            ;;
        --timeout-sec)
            require_val "$1" "${2:-}"
            TIMEOUT_SEC="$2"
            shift 2
            ;;
        --timeout-sec=*)
            TIMEOUT_SEC="${1#*=}"
            shift
            ;;
        --out-dir)
            require_val "$1" "${2:-}"
            OUT_DIR="$2"
            shift 2
            ;;
        --out-dir=*)
            OUT_DIR="${1#*=}"
            shift
            ;;
        --staging-dir)
            require_val "$1" "${2:-}"
            STAGING_DIR="$2"
            shift 2
            ;;
        --staging-dir=*)
            STAGING_DIR="${1#*=}"
            shift
            ;;
        --port)
            require_val "$1" "${2:-}"
            PORT="$2"
            shift 2
            ;;
        --port=*)
            PORT="${1#*=}"
            shift
            ;;
        --loop-mode)
            require_val "$1" "${2:-}"
            LOOP_MODE="$2"
            shift 2
            ;;
        --loop-mode=*)
            LOOP_MODE="${1#*=}"
            shift
            ;;
        --loop-passes)
            require_val "$1" "${2:-}"
            LOOP_PASSES="$2"
            shift 2
            ;;
        --loop-passes=*)
            LOOP_PASSES="${1#*=}"
            shift
            ;;
        --loop-alpha)
            require_val "$1" "${2:-}"
            LOOP_ALPHA="$2"
            shift 2
            ;;
        --loop-alpha=*)
            LOOP_ALPHA="${1#*=}"
            shift
            ;;
        --force-hour)
            FORCE_HOUR=1
            shift
            ;;
        --dev-mode)
            DEV_MODE=1
            shift
            ;;
        --ablation)
            RUN_ABLATION=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            awk 'NR==1{next} /^set -euo/{exit} {sub(/^# ?/,""); print}' "$0"
            exit 0
            ;;
        *)
            die "unknown argument: $1 (try --help)"
            ;;
    esac
done

# Validate arguments (fail closed).
is_pos_int "${MAX_TASKS}" || die "invalid --max-tasks: ${MAX_TASKS}"
is_pos_int "${TIMEOUT_SEC}" || die "invalid --timeout-sec: ${TIMEOUT_SEC}"
is_pos_int "${PORT}" && (( PORT >= 1 && PORT <= 65535 )) || die "invalid --port: ${PORT} (expected 1..65535)"
is_pos_int "${LOOP_PASSES}" && (( LOOP_PASSES >= 1 && LOOP_PASSES <= 8 )) || die "invalid --loop-passes: ${LOOP_PASSES} (expected 1..8)"

case "${LOOP_MODE}" in
    off|banach|rk2) ;;
    *) die "invalid --loop-mode: ${LOOP_MODE} (expected off|banach|rk2)" ;;
esac

if ! awk -v a="${LOOP_ALPHA}" 'BEGIN { exit !(a ~ /^([0-9]+([.][0-9]*)?|[.][0-9]+)$/ && a+0 > 0.0 && a+0 <= 1.0) }'; then
    die "invalid --loop-alpha: ${LOOP_ALPHA} (expected float in (0.0, 1.0])"
fi

# Local quiet-hours check (21:00-09:00 refused unless --force-hour, --dev-mode,
# CYBER_LLAMA_DEV_MODE=1, or the persistent dev-mode toggle file is ON).
LOCAL_HOUR="$(date +%H)"
LOCAL_HOUR_NUM=$((10#${LOCAL_HOUR}))

dev_mode_token_truthy() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        1|on|true|yes) return 0 ;;
        *) return 1 ;;
    esac
}

dev_mode_state_on() {
    local f="${CYBER_LLAMA_DEV_MODE_FILE:-${HOME}/.config/cyber-llama/dev_mode}"
    [[ -f "${f}" ]] || return 1
    local tok
    tok="$(head -n 1 "${f}" 2>/dev/null | awk '{print $1}')"
    dev_mode_token_truthy "${tok}"
}

DEV_MODE_ACTIVE=0
if (( DEV_MODE == 1 )); then
    DEV_MODE_ACTIVE=1
elif [[ -n "${CYBER_LLAMA_DEV_MODE:-}" ]]; then
    if dev_mode_token_truthy "${CYBER_LLAMA_DEV_MODE}"; then
        DEV_MODE_ACTIVE=1
    fi
elif dev_mode_state_on; then
    DEV_MODE_ACTIVE=1
fi

if (( FORCE_HOUR == 1 )); then
    export CYBER_LLAMA_ALLOW_SLEEP_WINDOW=1
fi
if (( DEV_MODE_ACTIVE == 1 )); then
    export CYBER_LLAMA_DEV_MODE=1
fi
if (( FORCE_HOUR == 0 && DEV_MODE_ACTIVE == 0 && DRY_RUN == 0 && (LOCAL_HOUR_NUM >= 21 || LOCAL_HOUR_NUM < 9) )); then
    printf 'REFUSED: local hour %s:xx is inside RX 6600 quiet hours (21:00-09:00). Pass --dev-mode (or run scripts/cyber_llama_dev_mode.sh on) or --force-hour to override.\n' "${LOCAL_HOUR}" >&2
    exit 3
fi

# Export looped-transformer settings for cyber-llama runtime hooks.
export CYBER_LLAMA_LOOP_MODE="${LOOP_MODE}"
export CYBER_LLAMA_LOOP_PASSES="${LOOP_PASSES}"
export CYBER_LLAMA_LOOP_ALPHA="${LOOP_ALPHA}"

resolve_model_spec() {
    local key="$1"
    case "${key}" in
        lfm2.5-1.2b)
            printf '%s|%s|%s\n' "LFM2.5-1.2B-Instruct-GGUF/LFM2.5-1.2B-Instruct-Q8_0.gguf" "65536" "1"
            ;;
        nemotron-3-nano-4b)
            printf '%s|%s|%s\n' "NVIDIA-Nemotron-3-Nano-4B-GGUF/NVIDIA-Nemotron-3-Nano-4B-Q8_0.gguf" "65536" "1"
            ;;
        rnj-1)
            printf '%s|%s|%s\n' "rnj-1-instruct-GGUF/rnj-1-instruct-Q4_K_M.gguf" "16384" "1"
            ;;
        gemma-4-e4b)
            printf '%s|%s|%s\n' "gemma-4-E4B-it-GGUF/gemma-4-E4B-it-Q4_K_M.gguf" "8192" "1"
            ;;
        qwen3.5-9b)
            printf '%s|%s|%s\n' "Qwen3.5-9B-GGUF/Qwen3.5-9B-Q4_K_M.gguf" "4096" "1"
            ;;
        *)
            die "unknown model key '${key}' (allowed: lfm2.5-1.2b,nemotron-3-nano-4b,rnj-1,gemma-4-e4b,qwen3.5-9b)"
            ;;
    esac
}

IFS=',' read -r -a RAW_MODELS <<< "${MODELS_CSV}"
SELECTED_MODELS=()
for m in "${RAW_MODELS[@]}"; do
    m_trim="$(printf '%s' "${m}" | awk '{$1=$1; print}')"
    [[ -n "${m_trim}" ]] || continue
    # Validate early.
    (resolve_model_spec "${m_trim}") >/dev/null
    SELECTED_MODELS+=("${m_trim}")
done
(( ${#SELECTED_MODELS[@]} > 0 )) || die "no valid models selected from --models '${MODELS_CSV}'"

SERVER_URL="http://127.0.0.1:${PORT}"

if (( DRY_RUN == 0 )); then
    command -v curl >/dev/null 2>&1 || die "curl is required to poll ${SERVER_URL}/health"
    command -v python3 >/dev/null 2>&1 || die "python3 is required for SHA-256 receipt verification"
    [[ -x "${LAUNCHER}" ]] || die "launcher not found or not executable: ${LAUNCHER}"
    [[ -x "${BENCH_BIN}" ]] || die "benchmark binary not found or not executable: ${BENCH_BIN}"
    for key in "${SELECTED_MODELS[@]}"; do
        spec="$(resolve_model_spec "${key}")"
        rel_path="${spec%%|*}"
        gguf_path="${MODELS_BASE}/${rel_path}"
        [[ -f "${gguf_path}" ]] || die "GGUF file missing for ${key}: ${gguf_path}"
    done
    mkdir -p "${OUT_DIR}" "${STAGING_DIR}"
fi

wait_for_health() {
    local url="http://127.0.0.1:${PORT}/health"
    local deadline=$(( SECONDS + 120 ))
    while (( SECONDS < deadline )); do
        if [[ -n "${SERVER_PID}" ]] && ! kill -0 "${SERVER_PID}" 2>/dev/null; then
            printf 'ERROR: cyber-llama server exited prematurely (pid=%s)\n' "${SERVER_PID}" >&2
            return 1
        fi
        if curl -fsS --max-time 2 "${url}" >/dev/null 2>&1; then
            printf '>>> Server healthy at %s\n' "${url}"
            return 0
        fi
        sleep 1
    done
    printf 'ERROR: timed out waiting 120s for %s\n' "${url}" >&2
    return 1
}

printf '=== cyber-llama 5-Model Vulkan Benchmark ===\n'
printf 'Repo root    : %s\n' "${REPO_ROOT}"
printf 'Launcher     : %s\n' "${LAUNCHER}"
printf 'Server URL   : %s\n' "${SERVER_URL}"
printf 'Models       : %s\n' "${SELECTED_MODELS[*]}"
printf 'Max tasks    : %s\n' "${MAX_TASKS}"
printf 'Timeout (s)  : %s\n' "${TIMEOUT_SEC}"
printf 'Loop config  : mode=%s passes=%s alpha=%s\n' "${LOOP_MODE}" "${LOOP_PASSES}" "${LOOP_ALPHA}"
printf 'Force hour   : %d (CYBER_LLAMA_ALLOW_SLEEP_WINDOW=%s)\n' "${FORCE_HOUR}" "${CYBER_LLAMA_ALLOW_SLEEP_WINDOW:-0}"
printf 'Dev mode     : %d (CYBER_LLAMA_DEV_MODE=%s)\n' "${DEV_MODE_ACTIVE}" "${CYBER_LLAMA_DEV_MODE:-0}"
printf 'Ablation     : %d\n' "${RUN_ABLATION}"
printf 'Out dir      : %s\n' "${OUT_DIR}"
printf 'Staging dir  : %s\n' "${STAGING_DIR}"

AB_STAGE_FILES=()
ABL_STAGE_FILES=()

for key in "${SELECTED_MODELS[@]}"; do
    spec="$(resolve_model_spec "${key}")"
    IFS='|' read -r rel_path ctx_len parallel_slots <<< "${spec}"
    gguf_path="${MODELS_BASE}/${rel_path}"
    model_stage="${STAGING_DIR}/${key}"
    server_log="${model_stage}/llama_server.log"

    launch_cmd=(
        "${LAUNCHER}"
        --model "${gguf_path}"
        --port "${PORT}"
        --ctx "${ctx_len}"
        --parallel "${parallel_slots}"
    )
    if (( FORCE_HOUR == 1 )); then
        launch_cmd+=(--force-hour)
    fi
    if (( DEV_MODE_ACTIVE == 1 )); then
        launch_cmd+=(--dev-mode)
    fi

    bench_cmd=(
        "${BENCH_BIN}"
        --suite cyber_llama
        --server-url "${SERVER_URL}"
        --server-label cyber_llama
        --models "${key}"
        --max-tasks "${MAX_TASKS}"
        --timeout-sec "${TIMEOUT_SEC}"
        --out-dir "${model_stage}"
    )

    abl_cmd=(
        "${BENCH_BIN}"
        --suite ablation
        --ablation
        --server-url "${SERVER_URL}"
        --server-label cyber_llama
        --models "${key}"
        --timeout-sec "${TIMEOUT_SEC}"
        --out-dir "${model_stage}/ablation"
    )

    printf '\n>>> Model: %s (ctx=%s parallel=%s)\n' "${key}" "${ctx_len}" "${parallel_slots}"
    if (( DRY_RUN == 1 )); then
        printf '[dry-run] env CYBER_LLAMA_LOOP_MODE=%q CYBER_LLAMA_LOOP_PASSES=%q CYBER_LLAMA_LOOP_ALPHA=%q' \
            "${CYBER_LLAMA_LOOP_MODE}" "${CYBER_LLAMA_LOOP_PASSES}" "${CYBER_LLAMA_LOOP_ALPHA}"
        if (( FORCE_HOUR == 1 )); then
            printf ' CYBER_LLAMA_ALLOW_SLEEP_WINDOW=1'
        fi
        if (( DEV_MODE_ACTIVE == 1 )); then
            printf ' CYBER_LLAMA_DEV_MODE=1'
        fi
        printf ' \\\n'
        printf '  '
        printf '%q ' "${launch_cmd[@]}"
        printf '\n'
        printf '[dry-run] wait_for_health http://127.0.0.1:%s/health (timeout=120s)\n' "${PORT}"
        printf '[dry-run] '
        printf '%q ' "${bench_cmd[@]}"
        printf '\n'
        if (( RUN_ABLATION == 1 )); then
            printf '[dry-run] '
            printf '%q ' "${abl_cmd[@]}"
            printf '\n'
        fi
        printf '[dry-run] stop_server\n'
    else
        mkdir -p "${model_stage}"
        stop_server
        "${launch_cmd[@]}" >"${server_log}" 2>&1 &
        SERVER_PID=$!
        printf '>>> Launched cyber-llama server (pid=%s, log=%s)\n' "${SERVER_PID}" "${server_log}"
        if ! wait_for_health; then
            tail -n 40 "${server_log}" >&2 || true
            stop_server
            exit 5
        fi
        "${bench_cmd[@]}"
        if (( RUN_ABLATION == 1 )); then
            mkdir -p "${model_stage}/ablation"
            "${abl_cmd[@]}"
            ABL_STAGE_FILES+=("${model_stage}/ablation/ablation_ladder.jsonl")
        fi
        stop_server
    fi
    AB_STAGE_FILES+=("${model_stage}/lmstudio_ab_bench.jsonl")
done

if (( DRY_RUN == 1 )); then
    printf '\n[dry-run] verify trailing receipt_sha256 and merge atomically into %s\n' "${OUT_DIR}"
    printf 'DRY-RUN: exiting 0 without launching llama-server.\n'
    exit 0
fi

python3 - "${OUT_DIR}" "${AB_STAGE_FILES[@]}" -- "${ABL_STAGE_FILES[@]}" <<'PY'
import hashlib, json, os, re, sys
from pathlib import Path

SHA_RE = re.compile(r',("receipt_sha256":"([0-9a-f]{64})")\}$')

def verify_lines(path: Path) -> list[str]:
    if not path.is_file():
        raise SystemExit(f"ERROR: missing staged receipt: {path}")
    raw_lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not raw_lines:
        raise SystemExit(f"ERROR: empty staged receipt: {path}")
    for idx, line in enumerate(raw_lines, 1):
        m = SHA_RE.search(line)
        if not m:
            raise SystemExit(f"ERROR: {path}:{idx} missing trailing receipt_sha256")
        expected = m.group(2)
        payload = (line[: m.start()] + "}").encode("utf-8")
        actual = hashlib.sha256(payload).hexdigest()
        if actual != expected:
            raise SystemExit(f"ERROR: {path}:{idx} SHA-256 mismatch ({actual} != {expected})")
        json.loads(line)
    return raw_lines

def merge_atomic(dest: Path, srcs: list[Path]) -> int:
    merged: list[str] = []
    for src in srcs:
        merged.extend(verify_lines(src))
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    tmp.write_text("\n".join(merged) + "\n", encoding="utf-8")
    os.replace(tmp, dest)
    return len(merged)

out_dir = Path(sys.argv[1])
rest = sys.argv[2:]
sep = rest.index("--")
ab_srcs = [Path(p) for p in rest[:sep]]
abl_srcs = [Path(p) for p in rest[sep + 1 :]]

n_ab = merge_atomic(out_dir / "lmstudio_ab_bench.jsonl", ab_srcs)
print(f"Verified & merged lmstudio_ab_bench.jsonl: {n_ab} SHA-256 rows")
if abl_srcs:
    n_abl = merge_atomic(out_dir / "ablation_ladder.jsonl", abl_srcs)
    print(f"Verified & merged ablation_ladder.jsonl: {n_abl} SHA-256 rows")
PY

printf '=== Done ===\n'
