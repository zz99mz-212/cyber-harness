#!/usr/bin/env bash
# run_plan40_full_accelerated.sh - resumable, crash-safe full 96-task Plan 40 run.
#
# Runs the sealed 96-task manifest through the 7-stage ablation ladder
# (L0..L5 with L4_Recursive vs L4_FlatControl depth-0 pairing) against a local
# llama-server, using a resumable/shardable copy of live_local_bench.cpp
# (build_plan40_resumable_bench.sh derives it; the original source is never
# modified).
#
# Accelerators (all optional, none changes prompts/stages/grading):
#   * GPU Vulkan offload (-ngl 99 --device Vulkan0) when available, else CPU.
#   * -ub 1024 / -b 4096 prefill tuning (measured +11% long-prompt prefill).
#   * persistent server reuse across bench restarts.
#   * durable per-row append + resume: every sealed row is fsynced to
#     $STATE_DIR/ablation_ladder.jsonl, so a crash/kill/timeout resumes at the
#     next unfinished (task_id, stage) pair instead of restarting.
#   * optional sharding: --shards N runs N interleaved processes, each with its
#     own resume file, against an N-slot server.
#
# Honesty contract:
#   * No fabricated rows: the JSONL contains only rows sealed by the bench.
#   * Non-OK rows are retried on resume; the merge keeps the last row per
#     (task_id, stage) and reports how many duplicates were dropped.
#   * If the run is incomplete the script exits non-zero with the exact
#     remaining count; it never claims completion.
#
# Owned outputs (all under the private scratch root unless overridden):
#   $STATE_DIR/ablation_ladder.jsonl   sealed rows (append-only)
#   $STATE_DIR/run.log                bench stdout/stderr
#   $STATE_DIR/server.log             llama-server log
#   $STATE_DIR/pids.txt               server + shard pids
#
# Environment: CYBER_LLAMA_DEV_MODE=1 is set (authorized private build/server).

set -euo pipefail

REPO_DEFAULT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO="${REPO_DEFAULT}"
SCRATCH="/tmp/opencode/w13_plan40"
STATE_DIR="${SCRATCH}/state/full_run"
BENCH_BIN="${SCRATCH}/bin/live_local_bench_resumable"
MANIFEST="${REPO_DEFAULT}/benchmarks/eval_v2/tasks_96_manifest.json"
SERVER_BIN="${CYBER_LLAMA_SERVER_BIN:-/home/mike/Documents/Github/cyber-llama/build/bin/llama-server}"
MODEL="${CYBER_LLAMA_MODEL:-/home/mike/.lmstudio/models/lmstudio-community/LFM2.5-1.2B-Instruct-GGUF/LFM2.5-1.2B-Instruct-Q8_0.gguf}"
HOST="127.0.0.1"
PORT="18413"
THREADS="4"
CTX="128000"
BATCH="4096"
UBATCH="1024"
SHARDS="1"
TIMEOUT_SEC="900"
MAX_RESTARTS="40"
ATTACH_URL=""
GPU_MODE="auto"     # auto|gpu|cpu
LABEL="cyber_llama_lfm2_1_2b_vulkan_gpu"
DRY_RUN=0
SEAL=0
PLAN40_CONTROLS=0
BENCH_BIN_SET=0
RECEIPT="${REPO_DEFAULT}/reports/receipts/plan40_live_full_bench.json"

usage() {
    cat <<'EOF'
Usage: run_plan40_full_accelerated.sh [options]
  --repo DIR          repository root (default: script's repo)
  --scratch DIR       scratch root (default: /tmp/opencode/w13_plan40)
  --state-dir DIR     checkpoint/output dir (default: <scratch>/state/full_run)
  --bench-bin PATH    resumable bench binary (default: <scratch>/bin/live_local_bench_resumable)
  --manifest PATH     sealed 96-task manifest
  --server-bin PATH   llama-server binary (default: cyber-llama build)
  --model PATH        GGUF model (default: LFM2.5-1.2B-Instruct-Q8_0)
  --server-url URL    attach to an existing server (skips launch)
  --port N            server port (default: 18413)
  --threads N         llama-server CPU threads (default: 4)
  --ctx N             per-slot context (default: 128000 = LFM2.5 model max)
  --batch N           -b (default: 4096)
  --ubatch N          -ub (default: 1024)
  --shards N          interleaved shard processes (default: 1)
  --timeout-sec S     per-request timeout (default: 900)
  --max-restarts N    bench/process restart budget (default: 40)
  --cpu               force CPU-only server
  --gpu               force Vulkan GPU server
  --label STR         server_label recorded in rows
  --plan40-controls   also run live C0/C1 controls and emit typed C3 NODATA rows
  --seal              after a complete run, invoke the receipt sealer
  --receipt PATH      sealed receipt output (default: reports/receipts/plan40_live_full_bench.json)
  --dry-run           print the resolved plan and exit
  -h | --help         show this help
EOF
}

log() { printf '[plan40-full %s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo) REPO="$2"; shift 2 ;;
        --scratch) SCRATCH="$2"; shift 2 ;;
        --state-dir) STATE_DIR="$2"; shift 2 ;;
        --bench-bin) BENCH_BIN="$2"; BENCH_BIN_SET=1; shift 2 ;;
        --manifest) MANIFEST="$2"; shift 2 ;;
        --server-bin) SERVER_BIN="$2"; shift 2 ;;
        --model) MODEL="$2"; shift 2 ;;
        --server-url) ATTACH_URL="$2"; shift 2 ;;
        --port) PORT="$2"; shift 2 ;;
        --threads) THREADS="$2"; shift 2 ;;
        --ctx) CTX="$2"; shift 2 ;;
        --batch) BATCH="$2"; shift 2 ;;
        --ubatch) UBATCH="$2"; shift 2 ;;
        --shards) SHARDS="$2"; shift 2 ;;
        --timeout-sec) TIMEOUT_SEC="$2"; shift 2 ;;
        --max-restarts) MAX_RESTARTS="$2"; shift 2 ;;
        --cpu) GPU_MODE="cpu"; shift ;;
        --gpu) GPU_MODE="gpu"; shift ;;
        --label) LABEL="$2"; shift 2 ;;
        --plan40-controls) PLAN40_CONTROLS=1; shift ;;
        --seal) SEAL=1; shift ;;
        --receipt) RECEIPT="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

if (( BENCH_BIN_SET == 0 )); then
    BENCH_BIN="${SCRATCH}/bin/live_local_bench_resumable"
fi

[[ -x "${BENCH_BIN}" ]] || die "bench binary not executable: ${BENCH_BIN} (run build_plan40_resumable_bench.sh)"
[[ -f "${MANIFEST}" ]] || die "manifest missing: ${MANIFEST}"
mkdir -p "${STATE_DIR}"
JSONL="${STATE_DIR}/ablation_ladder.jsonl"
SERVER_LOG="${STATE_DIR}/server.log"
RUN_LOG="${STATE_DIR}/run.log"
PID_FILE="${STATE_DIR}/pids.txt"
: > "${PID_FILE}"

if [[ -z "${ATTACH_URL}" ]]; then
    SERVER_URL="http://${HOST}:${PORT}"
else
    SERVER_URL="${ATTACH_URL}"
fi

# ---------------------------- server launch -------------------------------
server_alive() {
    curl -sS --max-time 2 "${SERVER_URL}/v1/models" >/dev/null 2>&1
}

start_server() {
    if server_alive; then
        log "server already responding at ${SERVER_URL} (reuse)"
        return 0
    fi
    [[ -x "${SERVER_BIN}" ]] || die "server binary not executable: ${SERVER_BIN}"
    [[ -f "${MODEL}" ]] || die "model missing: ${MODEL}"

    local device_args=()
    if [[ "${GPU_MODE}" != "cpu" ]]; then
        if "${SERVER_BIN}" --list-devices 2>&1 | grep -q 'Vulkan0'; then
            device_args=(--device Vulkan0 -ngl 99)
            log "GPU mode: Vulkan0 offload (RX 6600)"
        elif [[ "${GPU_MODE}" == "gpu" ]]; then
            die "GPU requested but Vulkan0 not available"
        else
            device_args=(--device none -ngl 0)
            log "GPU unavailable; CPU fallback"
        fi
    else
        device_args=(--device none -ngl 0)
    fi

    local server_dir
    server_dir="$(dirname "$(readlink -f "${SERVER_BIN}")")"
    log "launching llama-server at ${SERVER_URL} (threads=${THREADS} ctx=${CTX} b=${BATCH} ub=${UBATCH})"
    setsid env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
        HOME="${HOME}" CYBER_LLAMA_DEV_MODE=1 \
        LD_LIBRARY_PATH="${server_dir}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
        nohup "${SERVER_BIN}" -m "${MODEL}" "${device_args[@]}" \
        -t "${THREADS}" -tb "${THREADS}" -b "${BATCH}" -ub "${UBATCH}" \
        --parallel 1 -c "${CTX}" --flash-attn on --cache-reuse 256 \
        --host "${HOST}" --port "${PORT}" --no-webui \
        > "${SERVER_LOG}" 2>&1 < /dev/null &
    local pid=$!
    printf 'server %s\n' "${pid}" >> "${PID_FILE}"
    for _ in $(seq 1 180); do
        if server_alive; then
            log "server ready (pid ${pid})"
            return 0
        fi
        if ! kill -0 "${pid}" 2>/dev/null; then
            tail -40 "${SERVER_LOG}" >&2 || true
            die "llama-server exited during startup"
        fi
        sleep 1
    done
    tail -40 "${SERVER_LOG}" >&2 || true
    die "server health poll timed out"
}

# ------------------------------ progress ----------------------------------
# Counts distinct (task_id, stage) pairs with status OK in the merged rows.
count_done() {
    python3 - "${JSONL}" <<'PY'
import json, sys
path = sys.argv[1]
done = set(); seen = 0
try:
    fh = open(path, encoding="utf-8", errors="replace")
except FileNotFoundError:
    print("0 0")
    raise SystemExit(0)
for line in fh:
    line = line.strip()
    if not line.endswith("}"):
        continue
    try:
        row = json.loads(line)
    except Exception:
        continue
    seen += 1
    if row.get("status") == "OK" and row.get("task_id") and row.get("stage"):
        done.add((row["task_id"], row["stage"]))
print(len(done), seen)
PY
}

run_bench_once() {
    local shard="$1"
    local resume="${JSONL}"
    local shard_dir="${STATE_DIR}"
    if (( SHARDS > 1 )); then
        resume="${STATE_DIR}/ablation_ladder.shard${shard}.jsonl"
        shard_dir="${STATE_DIR}/shard${shard}"
        mkdir -p "${shard_dir}"
    fi
    local extra=()
    if (( PLAN40_CONTROLS )); then extra+=(--plan40-controls); fi
    "${BENCH_BIN}" --suite ablation --manifest "${MANIFEST}" \
        --timeout-sec "${TIMEOUT_SEC}" \
        --server-url "${SERVER_URL}" --server-label "${LABEL}" \
        --models "$(basename "${MODEL}")" \
        --shard-index "${shard}" --shard-count "${SHARDS}" \
        --resume "${resume}" --append-rows "${extra[@]}" \
        --out-dir "${shard_dir}" >> "${RUN_LOG}" 2>&1
}

if (( DRY_RUN )); then
    cat <<EOF
plan40 full accelerated run (dry-run)
  repo:        ${REPO}
  state dir:   ${STATE_DIR}
  jsonl:       ${JSONL}
  bench bin:   ${BENCH_BIN}
  manifest:    ${MANIFEST}
  server:      ${SERVER_URL} ${SERVER_BIN}
  model:       ${MODEL}
  gpu mode:    ${GPU_MODE}
  threads:     ${THREADS}  ctx: ${CTX}  b: ${BATCH}  ub: ${UBATCH}
  shards:      ${SHARDS}
  timeout:     ${TIMEOUT_SEC}s/request  restarts: ${MAX_RESTARTS}
  controls:    ${PLAN40_CONTROLS}
  expected rows: 96 tasks x 7 stages = 672 (plus optional C0/C1/C3 controls)
EOF
    exit 0
fi

export CYBER_LLAMA_DEV_MODE=1

# ------------------------------- main loop --------------------------------
restarts=0
while (( restarts < MAX_RESTARTS )); do
    start_server
    log "run attempt $((restarts + 1))/${MAX_RESTARTS}; done=${DONE:-?}"
    pids=()
    rc_all=0
    for shard in $(seq 0 $((SHARDS - 1))); do
        run_bench_once "${shard}" &
        pids+=($!)
        printf 'shard%d %s\n' "${shard}" "$!" >> "${PID_FILE}"
    done
    for pid in "${pids[@]}"; do
        if ! wait "${pid}"; then rc_all=1; fi
    done
    read -r DONE SEEN <<< "$(count_done)"
    log "attempt finished rc=${rc_all} distinct_ok_task_stages=${DONE}/672 raw_rows=${SEEN}"
    if (( rc_all == 0 )) && (( DONE >= 672 )); then
        log "COMPLETE: 672/672 task-stage rows OK"
        break
    fi
    restarts=$((restarts + 1))
    sleep 3
done

read -r DONE SEEN <<< "$(count_done)"
log "final: distinct_ok_task_stages=${DONE}/672 raw_rows=${SEEN} restarts=${restarts}"
log "rows:   ${JSONL}"
log "logs:   ${RUN_LOG} ${SERVER_LOG}"
log "pids:   ${PID_FILE}"
log "server: ${SERVER_URL} (left running for resume/reuse)"
if (( SEAL == 1 )); then
    if (( DONE >= 672 )); then
        python3 "${REPO}/scripts/verify/seal_plan40_full_receipt.py" \
            --rows "${JSONL}" --manifest "${MANIFEST}" \
            --bench-bin "${BENCH_BIN}" --server-url "${SERVER_URL}" \
            --model "${MODEL}" --server-bin "${SERVER_BIN}" \
            --state-dir "${STATE_DIR}" --out "${RECEIPT}" || exit 1
        log "receipt: ${RECEIPT}"
    else
        log "not sealing: only ${DONE}/672 task-stage rows OK"
    fi
fi

(( DONE >= 672 ))
