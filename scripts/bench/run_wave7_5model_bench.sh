#!/usr/bin/env bash
# run_wave7_5model_bench.sh - Turnkey daytime 5-model RX 6600 Vulkan benchmark runner.
#
# Safety & governance invariants:
#   - Refuses to run during local quiet hours (21:00-09:00) unless --force-hour is passed.
#   - Unconditionally unloads LM Studio models on exit (lms unload --all).
#   - Probes idle GPU VRAM via cyber-harness tuner (cyber-mcp harness_runtime_tune).
#   - Runs all 5 local models sequentially (--max-tasks 108) with explicit context lengths.
#   - Runs 22-task 6-stage ablation on liquid/lfm2.5-1.2b and essentialai/rnj-1.
#   - Verifies trailing SHA-256 on every JSONL receipt row before merging into reports/receipts/.
#   - Exports all 9 layered SVGs + 9 2800px PNGs + standalone HTML via generate_benchmark_report.py.
#
# Usage:
#   scripts/bench/run_wave7_5model_bench.sh [options]
#     --force-hour          Allow running during local quiet hours (21:00-09:00)
#     --dry-run             Print planned commands without loading models or writing receipts
#     --max-tasks <N>       Paired tasks per model (default: 108)
#     --timeout-sec <S>     Per-request timeout in seconds (default: 90)
#     --lmstudio-url <url>  LM Studio endpoint (default: http://127.0.0.1:1234)
#     --receipts-dir <dir>  Final merged receipts directory (default: reports/receipts)
#     --staging-dir <dir>   Per-model staging directory (default: /tmp/opencode/wave7_5model)
#     --skip-ablation       Skip the 22-task 6-stage ablation ladder runs
#     --skip-report         Skip SVG/PNG/HTML report export
#     --help | -h           Show this help and exit 0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

FORCE_HOUR=0
DRY_RUN=0
MAX_TASKS=108
TIMEOUT_SEC=90
LMSTUDIO_URL="http://127.0.0.1:1234"
RECEIPTS_DIR="${REPO_ROOT}/reports/receipts"
STAGING_DIR="/tmp/opencode/wave7_5model"
SKIP_ABLATION=0
SKIP_REPORT=0

while [ $# -gt 0 ]; do
    case "$1" in
        --force-hour)     FORCE_HOUR=1 ;;
        --dry-run)        DRY_RUN=1 ;;
        --max-tasks)      MAX_TASKS="${2:-}"; shift ;;
        --timeout-sec)    TIMEOUT_SEC="${2:-}"; shift ;;
        --lmstudio-url)   LMSTUDIO_URL="${2:-}"; shift ;;
        --receipts-dir)   RECEIPTS_DIR="${2:-}"; shift ;;
        --staging-dir)    STAGING_DIR="${2:-}"; shift ;;
        --skip-ablation)  SKIP_ABLATION=1 ;;
        --skip-report)    SKIP_REPORT=1 ;;
        -h|--help)        awk 'NR==1{next} /^set -euo/{exit} {sub(/^# ?/,""); print}' "$0"; exit 0 ;;
        *) echo "ERROR: unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

# Unconditional GPU cleanup on exit (skip side effects on --dry-run).
cleanup() {
    if [ "${DRY_RUN}" -eq 0 ] && command -v lms >/dev/null 2>&1; then
        lms unload --all >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

# 1. Local quiet-hours guard (21:00-09:00 refused unless --force-hour).
LOCAL_HOUR="$(date +%H)"
LOCAL_HOUR_NUM=$((10#${LOCAL_HOUR}))
if [ "${FORCE_HOUR}" -eq 0 ] && { [ "${LOCAL_HOUR_NUM}" -ge 21 ] || [ "${LOCAL_HOUR_NUM}" -lt 9 ]; }; then
    echo "REFUSED: local hour ${LOCAL_HOUR}:xx is inside quiet hours (21:00-09:00). Pass --force-hour to override." >&2
    exit 3
fi

BENCH_BIN="${REPO_ROOT}/build/live_local_bench"
MCP_BIN="${REPO_ROOT}/build/cyber-mcp"
REPORT_SCRIPT="${REPO_ROOT}/scripts/reports/generate_benchmark_report.py"

# Model manifest aligned with reports/receipts/runtime_tune_profiles.jsonl (id|context_length).
MODELS=(
    "liquid/lfm2.5-1.2b|65536"
    "nvidia/nemotron-3-nano-4b|131072"
    "essentialai/rnj-1|32768"
    "google/gemma-4-e4b|8192"
    "qwen/qwen3.5-9b|4096"
)
ABLATION_MODELS=(
    "liquid/lfm2.5-1.2b|65536"
    "essentialai/rnj-1|32768"
)

run_cmd() {
    if [ "${DRY_RUN}" -eq 1 ]; then
        printf '[dry-run]'
        printf ' %q' "$@"
        printf '\n'
    else
        "$@"
    fi
}

echo "=== Wave 7 5-Model Daytime Benchmark ==="
echo "Repo root    : ${REPO_ROOT}"
echo "Local hour   : ${LOCAL_HOUR} (force_hour=${FORCE_HOUR})"
echo "Max tasks    : ${MAX_TASKS}"
echo "Timeout (s)  : ${TIMEOUT_SEC}"
echo "Receipts dir : ${RECEIPTS_DIR}"
echo "Staging dir  : ${STAGING_DIR}"

# 2. Check prerequisites.
if [ "${DRY_RUN}" -eq 0 ]; then
    command -v lms >/dev/null 2>&1 || { echo "ERROR: lms CLI not found in PATH" >&2; exit 2; }
    command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 not found in PATH" >&2; exit 2; }
    [ -x "${BENCH_BIN}" ] || { echo "ERROR: missing ${BENCH_BIN} (build first)" >&2; exit 2; }
    [ -x "${MCP_BIN}" ] || { echo "ERROR: missing ${MCP_BIN} (build first)" >&2; exit 2; }
    [ -f "${REPORT_SCRIPT}" ] || { echo "ERROR: missing ${REPORT_SCRIPT}" >&2; exit 2; }
    mkdir -p "${RECEIPTS_DIR}" "${STAGING_DIR}"
fi

# 3. Check available LM Studio models.
echo "--- [1/5] lms ls ---"
if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[dry-run] lms ls"
else
    LMS_LIST="$(lms ls)"
    printf '%s\n' "${LMS_LIST}"
    for entry in "${MODELS[@]}"; do
        model_id="${entry%%|*}"
        if ! printf '%s\n' "${LMS_LIST}" | grep -Fq "${model_id}"; then
            echo "ERROR: required model not found in lms ls: ${model_id}" >&2
            exit 4
        fi
    done
fi

# 4. Idle GPU VRAM probe via cyber-harness tuner (cyber-mcp harness_runtime_tune).
echo "--- [2/5] Idle GPU VRAM probe (cyber-mcp harness_runtime_tune) ---"
if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[dry-run] lms unload --all"
    echo "[dry-run] cyber-mcp harness_runtime_tune {action: probe}"
else
    lms unload --all >/dev/null 2>&1 || true
    PROBE_OUT="$(printf '%s\n%s\n' \
        '{"jsonrpc":"2.0","id":1,"method":"initialize"}' \
        '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"harness_runtime_tune","arguments":{"action":"probe"}}}' \
        | "${MCP_BIN}")"
    printf '%s\n' "${PROBE_OUT}" | tee "${STAGING_DIR}/vram_probe.jsonl"
    if ! printf '%s\n' "${PROBE_OUT}" | grep -Fq '"id":2'; then
        echo "ERROR: harness_runtime_tune probe returned no response" >&2
        exit 5
    fi
fi

# 5. Sequential 5-model 108-task paired benchmark runs.
echo "--- [3/5] Sequential 5-model paired runs (--max-tasks ${MAX_TASKS}) ---"
AB_STAGE_FILES=()
for entry in "${MODELS[@]}"; do
    model_id="${entry%%|*}"
    ctx_len="${entry##*|}"
    slug="${model_id//\//__}"
    out_dir="${STAGING_DIR}/ab_${slug}"
    echo ">>> Model: ${model_id} (ctx=${ctx_len}, --gpu max)"
    run_cmd mkdir -p "${out_dir}"
    run_cmd lms unload --all
    run_cmd lms load "${model_id}" --gpu max --context-length "${ctx_len}" --parallel 1 -y
    run_cmd "${BENCH_BIN}" \
        --suite lmstudio \
        --lmstudio-url "${LMSTUDIO_URL}" \
        --models "${model_id}" \
        --max-tasks "${MAX_TASKS}" \
        --timeout-sec "${TIMEOUT_SEC}" \
        --out-dir "${out_dir}"
    run_cmd lms unload --all
    AB_STAGE_FILES+=("${out_dir}/lmstudio_ab_bench.jsonl")
done

# 6. 22-task 6-stage ablation ladder on lfm2.5-1.2b and rnj-1.
ABLATION_STAGE_FILES=()
if [ "${SKIP_ABLATION}" -eq 0 ]; then
    echo "--- [4/5] 22-task 6-stage ablation (lfm2.5-1.2b & rnj-1) ---"
    for entry in "${ABLATION_MODELS[@]}"; do
        model_id="${entry%%|*}"
        ctx_len="${entry##*|}"
        slug="${model_id//\//__}"
        out_dir="${STAGING_DIR}/ablation_${slug}"
        echo ">>> Ablation: ${model_id} (ctx=${ctx_len}, --gpu max)"
        run_cmd mkdir -p "${out_dir}"
        run_cmd lms unload --all
        run_cmd lms load "${model_id}" --gpu max --context-length "${ctx_len}" --parallel 1 -y
        run_cmd "${BENCH_BIN}" \
            --suite ablation \
            --ablation \
            --lmstudio-url "${LMSTUDIO_URL}" \
            --models "${model_id}" \
            --timeout-sec "${TIMEOUT_SEC}" \
            --out-dir "${out_dir}"
        run_cmd lms unload --all
        ABLATION_STAGE_FILES+=("${out_dir}/ablation_ladder.jsonl")
    done
else
    echo "--- [4/5] Ablation skipped (--skip-ablation) ---"
fi

# 7. Fail-closed SHA-256 verification and atomic merge into reports/receipts/.
echo "--- [5/5] SHA-256 verification, merge & report export ---"
if [ "${DRY_RUN}" -eq 1 ]; then
    echo "[dry-run] verify trailing receipt_sha256 & merge staged JSONLs into ${RECEIPTS_DIR}"
else
    python3 - "${RECEIPTS_DIR}" "${AB_STAGE_FILES[@]}" -- "${ABLATION_STAGE_FILES[@]}" <<'PY'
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

receipts_dir = Path(sys.argv[1])
rest = sys.argv[2:]
sep = rest.index("--")
ab_srcs = [Path(p) for p in rest[:sep]]
abl_srcs = [Path(p) for p in rest[sep + 1 :]]

n_ab = merge_atomic(receipts_dir / "lmstudio_ab_bench.jsonl", ab_srcs)
print(f"Verified & merged lmstudio_ab_bench.jsonl: {n_ab} SHA-256 rows")
if abl_srcs:
    n_abl = merge_atomic(receipts_dir / "ablation_ladder.jsonl", abl_srcs)
    print(f"Verified & merged ablation_ladder.jsonl: {n_abl} SHA-256 rows")
PY
fi

# 8. Export 9 layered SVGs + 9 2800px (1400 x 2) PNGs + standalone HTML report.
if [ "${SKIP_REPORT}" -eq 0 ]; then
    run_cmd python3 "${REPORT_SCRIPT}" \
        --receipts-dir "${RECEIPTS_DIR}" \
        --charts-dir "${REPO_ROOT}/reports/charts/svg" \
        --png-dir "${REPO_ROOT}/reports/charts/png" \
        --png-scale 2 \
        --png-width 1400 \
        --html-out "${REPO_ROOT}/reports/cyber_harness_frontier_benchmark_report.html"
else
    echo "Report export skipped (--skip-report)"
fi

echo "=== Done ==="
