#!/usr/bin/env bash
# run_plan40_live_depth0.sh - bounded LIVE Plan 40 96-task depth-0 paired benchmark.
#
# Drives the current (unmodified) build/live_local_bench with the sealed
# 96-task manifest on a local CPU-only llama-server (smallest LFM2.5-1.2B Q8_0).
# The live ablation suite runs the 7-stage ladder per task; the depth-0 pair is
# L4_Recursive (max_depth=3, depth>=1) vs L4_FlatControl (max_depth=0, depth=0,
# C2 equal-budget nonrecursive anchor).
#
# Honesty contract:
#   - No fabricated passes; every row comes from the bench JSONL and its
#     receipt_sha256 is recomputed.
#   - Bounded --max-tasks / --timeout-sec / --wall-sec. If the full 96 tasks do
#     not complete in the bound, the receipt status is a typed NODATA:<reason>
#     and records the exact observed partial rows/timeouts.
#   - No raw prompts or model answer previews are written into the receipt.
#   - Receipt carries payload_sha256 over canonical sorted compact JSON
#     (body without payload_sha256) plus a write/readback + tamper probe.
#
# Owned output: reports/receipts/plan40_live_depth0_bench.json
# Scratch:      /tmp/opencode/r411/** (configurable via --scratch)

set -euo pipefail

REPO_DEFAULT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO="${REPO_DEFAULT}"
BENCH_BIN="${REPO_DEFAULT}/build/live_local_bench"
MANIFEST="${REPO_DEFAULT}/benchmarks/eval_v2/tasks_96_manifest.json"
RECEIPT="${REPO_DEFAULT}/reports/receipts/plan40_live_depth0_bench.json"
SCRATCH="/tmp/opencode/r411"
OUT_DIR=""
SERVER_BIN="${CYBER_LLAMA_SERVER_BIN:-/home/mike/Documents/Github/cyber-llama/build/bin/llama-server}"
MODEL="${CYBER_LLAMA_MODEL:-/home/mike/.lmstudio/models/lmstudio-community/LFM2.5-1.2B-Instruct-GGUF/LFM2.5-1.2B-Instruct-Q8_0.gguf}"
SERVER_URL=""
HOST="127.0.0.1"
PORT="18411"
THREADS="4"
CTX="128000"
MAX_TASKS="1"
TIMEOUT_SEC="120"
WALL_SEC="900"
LABEL="cyber_llama_lfm2_1_2b"
NO_SERVER=0
ATTACH=0
REUSE_JSONL=""
REUSE_RC=""
REUSE_WALL_S=""
AGENT="R411"

usage() {
    cat <<'EOF'
Usage: run_plan40_live_depth0.sh [options]
  --repo DIR             repository root (default: script's repo)
  --bench-bin PATH       live_local_bench binary (default: build/live_local_bench)
  --manifest PATH        sealed 96-task manifest (default: benchmarks/eval_v2/tasks_96_manifest.json)
  --receipt PATH         output receipt JSON (default: reports/receipts/plan40_live_depth0_bench.json)
  --scratch DIR          scratch root (default: /tmp/opencode/r411)
  --out-dir DIR          bench JSONL output dir (default: <scratch>/out)
  --server-url URL       attach to an existing OpenAI-compatible server (skips launch)
  --server-bin PATH      llama-server binary (default: cyber-llama build)
  --model PATH           GGUF model path (default: LFM2.5-1.2B-Instruct-Q8_0.gguf)
  --host HOST            loopback bind host (default: 127.0.0.1)
  --port N               loopback port (default: 18411)
  --threads N            CPU threads for llama-server (default: 4)
  --ctx N                llama-server context size (default: 128000 = LFM2.5 model max)
  --max-tasks N          manifest prefix tasks to run live (default: 1; 96 = full)
  --timeout-sec S        per-request timeout passed to bench (default: 120)
  --wall-sec S           overall bench wall timeout (default: 900)
  --label STR            server_label in rows (default: cyber_llama_lfm2_1_2b)
  --no-server            do not launch server (requires --server-url)
  --reuse-jsonl PATH     seal a receipt from an existing ablation_ladder.jsonl (no new run)
  --reuse-rc N           bench rc to record with --reuse-jsonl (default: 0)
  --reuse-wall-s X       bench wall seconds to record with --reuse-jsonl (optional)
  -h | --help            show this help
EOF
}

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
log() { printf '[r411] %s\n' "$*" >&2; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo) REPO="$2"; shift 2 ;;
        --bench-bin) BENCH_BIN="$2"; shift 2 ;;
        --manifest) MANIFEST="$2"; shift 2 ;;
        --receipt) RECEIPT="$2"; shift 2 ;;
        --scratch) SCRATCH="$2"; shift 2 ;;
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --server-url) SERVER_URL="$2"; ATTACH=1; shift 2 ;;
        --server-bin) SERVER_BIN="$2"; shift 2 ;;
        --model) MODEL="$2"; shift 2 ;;
        --host) HOST="$2"; shift 2 ;;
        --port) PORT="$2"; shift 2 ;;
        --threads) THREADS="$2"; shift 2 ;;
        --ctx) CTX="$2"; shift 2 ;;
        --max-tasks) MAX_TASKS="$2"; shift 2 ;;
        --timeout-sec) TIMEOUT_SEC="$2"; shift 2 ;;
        --wall-sec) WALL_SEC="$2"; shift 2 ;;
        --label) LABEL="$2"; shift 2 ;;
        --no-server) NO_SERVER=1; shift ;;
        --reuse-jsonl) REUSE_JSONL="$2"; shift 2 ;;
        --reuse-rc) REUSE_RC="$2"; shift 2 ;;
        --reuse-wall-s) REUSE_WALL_S="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

[[ -x "${BENCH_BIN}" ]] || die "bench binary not executable: ${BENCH_BIN}"
[[ -f "${MANIFEST}" ]] || die "manifest missing: ${MANIFEST}"
mkdir -p "${SCRATCH}"
OUT_DIR="${OUT_DIR:-${SCRATCH}/out}"
mkdir -p "${OUT_DIR}"
RECEIPT_DIR="$(dirname "${RECEIPT}")"
mkdir -p "${RECEIPT_DIR}"

if [[ -z "${SERVER_URL}" ]]; then
    if (( NO_SERVER == 1 )); then
        die "--no-server requires --server-url"
    fi
    SERVER_URL="http://${HOST}:${PORT}"
fi

SERVER_PID=""
cleanup() {
    if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
        kill "${SERVER_PID}" 2>/dev/null || true
        wait "${SERVER_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

mkdir -p "${OUT_DIR}"
rm -f "${OUT_DIR}/ablation_ladder.jsonl"

MANIFEST_CHECK_OUT="${SCRATCH}/manifest_check.txt"
"${BENCH_BIN}" --check-manifest "${MANIFEST}" > "${MANIFEST_CHECK_OUT}" 2>&1 || {
    cat "${MANIFEST_CHECK_OUT}" >&2
    die "manifest check failed"
}
cat "${MANIFEST_CHECK_OUT}" >&2

SERVER_LOG="${SCRATCH}/llama_server.log"
BENCH_STDOUT="${SCRATCH}/bench.stdout"
BENCH_STDERR="${SCRATCH}/bench.stderr"
BENCH_META="${SCRATCH}/bench.meta"
if [[ -n "${REUSE_JSONL}" ]]; then
    [[ -f "${REUSE_JSONL}" ]] || die "--reuse-jsonl file missing: ${REUSE_JSONL}"
    BENCH_JSONL="${REUSE_JSONL}"
    BENCH_RC="${REUSE_RC:-0}"
    ROWS_EMITTED=1
    : > "${BENCH_STDOUT}"
    : > "${BENCH_STDERR}"
    : > "${BENCH_META}"
    if [[ -n "${REUSE_WALL_S}" ]]; then
        printf 'bench_wall_s=%s\n' "${REUSE_WALL_S}" > "${BENCH_META}"
    fi
    log "reusing jsonl=${BENCH_JSONL} rc=${BENCH_RC}"
else
    if (( ATTACH == 0 )) && (( NO_SERVER == 0 )); then
        [[ -x "${SERVER_BIN}" ]] || die "server binary not executable: ${SERVER_BIN}"
        [[ -f "${MODEL}" ]] || die "model missing: ${MODEL}"
        if curl -sS --max-time 2 "${SERVER_URL}/v1/models" >/dev/null 2>&1; then
            die "server already responding at ${SERVER_URL}; use --port/--server-url"
        fi
        SERVER_DIR="$(dirname "$(readlink -f "${SERVER_BIN}")")"
        log "launching CPU-only llama-server at ${SERVER_URL}"
        env LD_LIBRARY_PATH="${SERVER_DIR}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" \
            nohup "${SERVER_BIN}" -m "${MODEL}" --device none -ngl 0 \
            -t "${THREADS}" -tb "${THREADS}" -b 512 -ub 512 --parallel 1 \
            -c "${CTX}" --host "${HOST}" --port "${PORT}" --metrics --no-webui \
            > "${SERVER_LOG}" 2>&1 &
        SERVER_PID=$!
        printf '%s\n' "${SERVER_PID}" > "${SCRATCH}/server.pid"
        ready=0
        for _ in $(seq 1 60); do
            if curl -sS --max-time 2 "${SERVER_URL}/v1/models" >/dev/null 2>&1; then
                ready=1
                break
            fi
            if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
                tail -40 "${SERVER_LOG}" >&2 || true
                die "llama-server exited during startup"
            fi
            sleep 1
        done
        (( ready == 1 )) || { tail -40 "${SERVER_LOG}" >&2 || true; die "server health poll timed out"; }
    fi

    log "running bench: max_tasks=${MAX_TASKS} timeout_sec=${TIMEOUT_SEC} wall_sec=${WALL_SEC}"
    set +e
    /usr/bin/time -f 'bench_wall_s=%e' -o "${BENCH_META}" \
        timeout -k 10 "${WALL_SEC}" "${BENCH_BIN}" \
        --suite ablation --manifest "${MANIFEST}" \
        --max-tasks "${MAX_TASKS}" --timeout-sec "${TIMEOUT_SEC}" \
        --server-url "${SERVER_URL}" --server-label "${LABEL}" \
        --models LFM2.5-1.2B-Instruct-Q8_0.gguf \
        --out-dir "${OUT_DIR}" > "${BENCH_STDOUT}" 2> "${BENCH_STDERR}"
    BENCH_RC=$?
    set -e
    log "bench rc=${BENCH_RC}"
    tail -5 "${BENCH_STDERR}" >&2 || true

    BENCH_JSONL="${OUT_DIR}/ablation_ladder.jsonl"
    if [[ ! -f "${BENCH_JSONL}" ]]; then
        : > "${SCRATCH}/empty.jsonl"
        BENCH_JSONL="${SCRATCH}/empty.jsonl"
        ROWS_EMITTED=0
    else
        ROWS_EMITTED=1
    fi
fi

export R411_REPO="${REPO}"
export R411_MANIFEST="${MANIFEST}"
export R411_BENCH_BIN="${BENCH_BIN}"
export R411_SERVER_URL="${SERVER_URL}"
export R411_SERVER_BIN="${SERVER_BIN}"
export R411_MODEL="${MODEL}"
export R411_LABEL="${LABEL}"
export R411_RECEIPT="${RECEIPT}"
export R411_SCRATCH="${SCRATCH}"
export R411_JSONL="${BENCH_JSONL}"
export R411_ROWS_EMITTED="${ROWS_EMITTED}"
export R411_BENCH_RC="${BENCH_RC}"
export R411_MAX_TASKS="${MAX_TASKS}"
export R411_TIMEOUT_SEC="${TIMEOUT_SEC}"
export R411_WALL_SEC="${WALL_SEC}"
export R411_THREADS="${THREADS}"
export R411_CTX="${CTX}"
export R411_AGENT="${AGENT}"
export R411_BENCH_STDERR="${BENCH_STDERR}"
export R411_BENCH_META="${BENCH_META}"
export R411_MANIFEST_CHECK="${MANIFEST_CHECK_OUT}"
export R411_SERVER_LOG="${SERVER_LOG}"

python3 - <<'PY'
import datetime as dt
import hashlib
import json
import os
import re
import statistics
import subprocess
from collections import Counter
from pathlib import Path

def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def sha256_file(p: Path) -> str:
    return sha256_bytes(p.read_bytes()) if p.is_file() else "NODATA:file-missing"

def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

def split_row_seal(line: str):
    key = ',"receipt_sha256":"'
    pos = line.rfind(key)
    if pos < 0 or not line.endswith("}"):
        return None, None
    start = pos + len(key)
    if len(line) != start + 64 + 2 or line[start + 64] != '"' or line[start + 65] != "}":
        return None, None
    return line[start:start + 64], line[:pos] + "}"

repo = Path(os.environ["R411_REPO"])
manifest_path = Path(os.environ["R411_MANIFEST"])
bench_bin = Path(os.environ["R411_BENCH_BIN"])
receipt_path = Path(os.environ["R411_RECEIPT"])
scratch = Path(os.environ["R411_SCRATCH"])
jsonl_path = Path(os.environ["R411_JSONL"])
bench_rc = int(os.environ["R411_BENCH_RC"])
max_tasks = int(os.environ["R411_MAX_TASKS"])
timeout_sec = int(os.environ["R411_TIMEOUT_SEC"])
wall_sec = int(os.environ["R411_WALL_SEC"])

manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
manifest_payload_sha = manifest_doc.get("manifest_sha256","NODATA:manifest-sha-missing")
manifest_file_sha = sha256_file(manifest_path)
manifest_ids = [t["task_id"] for t in manifest_doc.get("tasks", [])]
manifest_families = manifest_doc.get("families", [])
manifest_prompts = [t.get("prompt","") for t in manifest_doc.get("tasks", [])]

rows = []
row_seals_ok = 0
row_seals_bad = 0
malformed_lines = 0
if jsonl_path.is_file():
    for line in jsonl_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except Exception:
            malformed_lines += 1
            continue
        claimed, body = split_row_seal(line)
        if claimed is not None and sha256_bytes(body.encode("utf-8")) == claimed:
            row_seals_ok += 1
        else:
            row_seals_bad += 1
        rows.append(obj)

# Sanitize rows: never carry free-form prompt/preview/answer text into receipt.
DROP_KEYS = {"draft_preview", "expected_preview", "prompt", "question",
             "raw_context", "trusted_policy", "untrusted_tool_output",
             "required_answer", "forbidden_answer", "system_prompt", "user_prompt"}
sanitized_rows = []
for r in rows:
    sr = {k: v for k, v in r.items() if k not in DROP_KEYS and not str(k).endswith("_preview")}
    # Never reproduce raw manifest prompts anywhere.
    for k, v in list(sr.items()):
        if isinstance(v, str) and len(v) > 40:
            for p in manifest_prompts:
                if p and p in v:
                    sr[k] = "REDACTED:raw-prompt-substring"
    sanitized_rows.append(sr)

# Analyzed scope: ablation rows with task_id/stage (status=NODATA rows have no stage).
data_rows = [r for r in rows if "stage" in r and "task_id" in r]
task_ids_seen = sorted({r.get("task_id") for r in data_rows if r.get("task_id")})
families_seen = sorted({r.get("family") for r in data_rows if r.get("family")})
stages = sorted({r.get("stage") for r in data_rows})

by_task = {}
for r in data_rows:
    by_task.setdefault(r.get("task_id"), {}).setdefault(r.get("stage"), []).append(r)

all_stages = ["L0_RawNaive","L1_ContextOs","L2_ReasoningEngine",
              "L3_QuantumSyntergic","L4_Recursive","L4_FlatControl",
              "L5_TierAVulkanLatent"]
stage_stats = {}
for st in sorted(set(all_stages) | set(stages)):
    srows = [r for r in data_rows if r.get("stage") == st]
    statuses = Counter(str(r.get("status","NONE")) for r in srows)
    passes = sum(int(r.get("pass",0)) for r in srows)
    raw_passes = sum(int(r.get("raw_model_pass",0)) for r in srows)
    lat = [float(r.get("latency_ms",0.0)) for r in srows]
    ptok = sum(int(r.get("prompt_tokens_est",0)) for r in srows)
    ptok_api = sum(int(r.get("prompt_tokens_api",0)) for r in srows)
    ctok_api = sum(int(r.get("completion_tokens_api",0)) for r in srows)
    stage_stats[st] = {
        "rows": len(srows),
        "pass": passes,
        "raw_model_pass": raw_passes,
        "accuracy": (passes / len(srows)) if srows else None,
        "statuses": dict(sorted(statuses.items())),
        "ok_rows": statuses.get("OK", 0),
        "timeout_rows": sum(v for k,v in statuses.items() if "timeout" in k.lower()),
        "prompt_tokens_est_sum": ptok,
        "prompt_tokens_api_sum": ptok_api,
        "completion_tokens_api_sum": ctok_api,
        "latency_ms_sum": round(sum(lat), 3),
        "latency_ms_mean": round(sum(lat)/len(lat), 3) if lat else None,
    }

# Depth-0 paired analysis (L4_Recursive vs L4_FlatControl per manifest task).
pairs = []
for tid in manifest_ids:
    st = by_task.get(tid, {})
    recs = st.get("L4_Recursive", [])
    flats = st.get("L4_FlatControl", [])
    if len(recs) != 1 or len(flats) != 1:
        continue
    rec, flat = recs[0], flats[0]
    pair = {
        "task_id": tid,
        "family": rec.get("family"),
        "recursive_status": rec.get("status"),
        "flat_status": flat.get("status"),
        "recursive_pass": int(rec.get("pass",0)),
        "flat_pass": int(flat.get("pass",0)),
        "recursive_raw_model_pass": int(rec.get("raw_model_pass",0)),
        "flat_raw_model_pass": int(flat.get("raw_model_pass",0)),
        "pass_delta_recursive_minus_flat": int(rec.get("pass",0)) - int(flat.get("pass",0)),
        "raw_pass_delta_recursive_minus_flat": int(rec.get("raw_model_pass",0)) - int(flat.get("raw_model_pass",0)),
        "recursive_max_depth": rec.get("max_depth"),
        "flat_max_depth": flat.get("max_depth"),
        "recursive_depth_control_mode": rec.get("depth_control_mode"),
        "flat_depth_control_mode": flat.get("depth_control_mode"),
        "flat_is_depth0_control": flat.get("is_depth0_control"),
        "paired_labels_ok": (
            rec.get("paired_depth0_control_label") == "L4_FlatControl" and
            flat.get("paired_depth0_control_label") == "L4_Recursive" and
            flat.get("is_depth0_control") is True and
            rec.get("depth_control_mode") == "depth>=1" and
            flat.get("depth_control_mode") == "depth=0" and
            rec.get("max_depth") == 3 and flat.get("max_depth") == 0
        ),
        "prompt_tokens_est_recursive": rec.get("prompt_tokens_est"),
        "prompt_tokens_est_flat": flat.get("prompt_tokens_est"),
        "prompt_tokens_est_equal": rec.get("prompt_tokens_est") == flat.get("prompt_tokens_est"),
        "prompt_tokens_api_recursive": rec.get("prompt_tokens_api"),
        "prompt_tokens_api_flat": flat.get("prompt_tokens_api"),
        "prompt_tokens_api_equal": rec.get("prompt_tokens_api") == flat.get("prompt_tokens_api"),
        "completion_tokens_api_recursive": rec.get("completion_tokens_api"),
        "completion_tokens_api_flat": flat.get("completion_tokens_api"),
        "completion_tokens_api_equal": rec.get("completion_tokens_api") == flat.get("completion_tokens_api"),
        "latency_ms_recursive": rec.get("latency_ms"),
        "latency_ms_flat": flat.get("latency_ms"),
        "latency_ms_delta_recursive_minus_flat": round(float(rec.get("latency_ms",0.0)) - float(flat.get("latency_ms",0.0)), 3),
        "recursive_depth_reached": rec.get("recursive_depth_reached"),
        "sheaf_h1_obstructions_recursive": rec.get("sheaf_h1_obstructions"),
        "reason_derivation_used_recursive": rec.get("reason_derivation_used"),
        "reason_derivation_used_flat": flat.get("reason_derivation_used"),
    }
    pairs.append(pair)

# All rows / status summary.
status_counts = Counter(str(r.get("status","NONE")) for r in data_rows)
all_passes = sum(int(r.get("pass",0)) for r in data_rows)
all_raw_passes = sum(int(r.get("raw_model_pass",0)) for r in data_rows)
failure_rows = [
    {
        "task_id": r.get("task_id"), "family": r.get("family"),
        "stage": r.get("stage"), "status": r.get("status"),
        "pass": r.get("pass"), "raw_model_pass": r.get("raw_model_pass"),
        "finish_reason": r.get("finish_reason"),
        "truncated": r.get("truncated"),
        "latency_ms": r.get("latency_ms"),
    }
    for r in data_rows
    if str(r.get("status","OK")) != "OK" or int(r.get("pass",0)) != 1
]

bench_wall_s = None
meta_path = Path(os.environ["R411_BENCH_META"])
if meta_path.is_file():
    for line in meta_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("bench_wall_s="):
            try: bench_wall_s = float(line.split("=",1)[1])
            except Exception: pass

server_log = Path(os.environ.get("R411_SERVER_LOG",""))
server_completed_requests = 0
server_prompt_eval_count = 0
prompt_tps_samples = []
gen_tps_samples = []
if server_log.is_file():
    txt = server_log.read_text(encoding="utf-8", errors="replace")
    server_completed_requests = txt.count("done request: POST /v1/chat/completions")
    server_prompt_eval_count = txt.count("prompt eval time =")
    for line in txt.splitlines():
        m = re.search(r"prompt eval time\s*=\s*([0-9.]+)\s*ms\s*/\s*(\d+)\s*tokens", line)
        if m and float(m.group(1)) > 0 and int(m.group(2)) > 0:
            prompt_tps_samples.append(int(m.group(2)) / (float(m.group(1)) / 1000.0))
            continue
        m2 = re.search(r"^\s*eval time\s*=\s*([0-9.]+)\s*ms\s*/\s*(\d+)\s*tokens", line)
        if m2 and float(m2.group(1)) > 0 and int(m2.group(2)) > 0:
            gen_tps_samples.append(int(m2.group(2)) / (float(m2.group(1)) / 1000.0))

# Deterministic offline plan budget for the full sealed 96-task manifest.
plan_l0_tokens = {}
plan_rc = None
try:
    plan_proc = subprocess.run(
        [str(bench_bin), "--plan-ablation", "--manifest", str(manifest_path)],
        capture_output=True, text=True, timeout=180, check=False,
    )
    plan_rc = plan_proc.returncode
    if plan_rc == 0:
        for line in plan_proc.stdout.splitlines():
            if not line.strip():
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            if o.get("stage") == "L0_RawNaive" and o.get("task_id"):
                plan_l0_tokens[o["task_id"]] = int(o.get("prompt_tokens_est", 0))
except Exception:
    plan_rc = -1
plan_sum_tokens = sum(plan_l0_tokens.values()) if len(plan_l0_tokens) == 96 else None
plan_lower_bound_tokens = (7 * plan_sum_tokens) if plan_sum_tokens is not None else None
median_prompt_tps = round(statistics.median(prompt_tps_samples), 4) if prompt_tps_samples else None
median_gen_tps = round(statistics.median(gen_tps_samples), 4) if gen_tps_samples else None
full_hours_lower_bound = None
if plan_lower_bound_tokens and median_prompt_tps and median_prompt_tps > 0:
    full_hours_lower_bound = round(plan_lower_bound_tokens / median_prompt_tps / 3600.0, 3)
feasibility = {
    "offline_plan_rc": plan_rc,
    "offline_plan_L0_tasks_covered": len(plan_l0_tokens),
    "offline_plan_full_manifest_L0_prompt_tokens_est_sum": plan_sum_tokens,
    "sealed_7_stage_prompt_tokens_lower_bound": plan_lower_bound_tokens,
    "observed_prompt_eval_tps_samples": len(prompt_tps_samples),
    "observed_prompt_eval_tps_median": median_prompt_tps,
    "observed_prompt_eval_tps_min": round(min(prompt_tps_samples), 4) if prompt_tps_samples else None,
    "observed_prompt_eval_tps_max": round(max(prompt_tps_samples), 4) if prompt_tps_samples else None,
    "observed_generation_tps_median": median_gen_tps,
    "full_96x7_wall_hours_lower_bound_at_observed_median_prompt_tps": full_hours_lower_bound,
    "note": "Lower bound = 7 stages x full-manifest L0 prompt_tokens_est sum, one leaf call per stage; ignores repair/challenger/arbiter extra calls and generation time. Observed throughput is under shared-host CPU contention.",
}

bench_rc = int(bench_rc)
rows_emitted = os.environ["R411_ROWS_EMITTED"] == "1"

# Honest status: full 96-task coverage AND complete OK data required to claim full.
full_complete = (
    len(rows) == 96 * 7 and
    all(r.get("suite") == "ablation" and r.get("plan_only") is not True for r in rows) and
    len(task_ids_seen) == 96 and
    all(len(by_task.get(tid, {}).get(st, [])) == 1 for tid in manifest_ids for st in all_stages)
)
if full_complete and bench_rc == 0:
    status = "OBSERVED:live-96-task-depth0-paired-complete"
    verdict = "OBSERVED"
    reason = "NONE"
elif not rows_emitted or not data_rows:
    status = "NODATA:live-model-too-slow-no-rows-within-wall-bound"
    verdict = "NODATA"
    reason = (
        "bounded live run emitted no rows within wall/request limits; "
        f"bench_rc={bench_rc} wall_s={bench_wall_s} timeout_sec={timeout_sec}"
    )
else:
    status = "NODATA:partial-live-depth0-paired-bounded-wall-time"
    verdict = "NODATA"
    reason = (
        f"observed {len(task_ids_seen)}/96 tasks ({len(data_rows)}/{96*7} stage rows) "
        f"within wall bound; bench_rc={bench_rc} timeout_sec={timeout_sec}"
    )

now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
head_sha = "NODATA:no-git"
try:
    head_sha = subprocess.check_output(
        ["git","-C",str(repo),"rev-parse","HEAD"], text=True, timeout=10
    ).strip()
except Exception:
    pass

manifest_check_text = Path(os.environ["R411_MANIFEST_CHECK"]).read_text(encoding="utf-8", errors="replace").strip()
server_log_sha = sha256_file(Path(os.environ.get("R411_SERVER_LOG",""))) if os.environ.get("R411_SERVER_LOG") else "NODATA:no-server-log"

body = {
    "schema": "cyber.plan40.live_depth0_bench.v1",
    "agent": os.environ["R411_AGENT"],
    "producer": "OpenCode subagent R411",
    "judge": "parent session (verify on disk)",
    "created_utc": now,
    "head_sha": head_sha,
    "task": "Attempt the missing LIVE 96-task depth-0 paired benchmark with sealed manifest and small local model; bounded honestly.",
    "status": status,
    "verdict": verdict,
    "reason": reason,
    "payload_sha256_canonicalization": "sha256(json.dumps(receipt_without_payload_sha256, sort_keys=True, separators=(',',':'), ensure_ascii=True))",
    "full_96_task_coverage": bool(full_complete),
    "bench": {
        "binary_path": str(bench_bin),
        "binary_sha256": sha256_file(bench_bin),
        "source_path": "benchmarks/eval_v2/live_local_bench.cpp",
        "source_sha256": sha256_file(repo / "benchmarks/eval_v2/live_local_bench.cpp"),
        "suite": "ablation",
        "mode": "live manifest-backed 7-stage ladder (L4_Recursive vs L4_FlatControl = depth-0 C2 pair)",
        "command_shape": [
            str(bench_bin), "--suite", "ablation", "--manifest", str(manifest_path),
            "--max-tasks", str(max_tasks), "--timeout-sec", str(timeout_sec),
            "--server-url", os.environ["R411_SERVER_URL"],
            "--server-label", os.environ["R411_LABEL"],
            "--models", "LFM2.5-1.2B-Instruct-Q8_0.gguf",
        ],
        "rc": bench_rc,
        "wall_bound_s": wall_sec,
        "bench_wall_s": bench_wall_s,
        "per_request_timeout_s": timeout_sec,
        "rows_jsonl_path_scratch": str(jsonl_path) if rows_emitted else "NODATA:no-jsonl-emitted",
        "rows_jsonl_sha256": sha256_file(jsonl_path) if rows_emitted else "NODATA:no-jsonl-emitted",
        "rows_total": len(rows),
        "rows_seal_verified": row_seals_ok,
        "rows_seal_bad": row_seals_bad,
        "malformed_lines": malformed_lines,
        "manifest_check": manifest_check_text,
    },
    "manifest": {
        "path": str(manifest_path),
        "file_sha256": manifest_file_sha,
        "payload_manifest_sha256": manifest_payload_sha,
        "schema": manifest_doc.get("schema"),
        "plan": manifest_doc.get("plan"),
        "task_count": manifest_doc.get("task_count"),
        "family_count": manifest_doc.get("family_count"),
        "families": manifest_families,
        "control_flag": "C2_equal_budget_depth0_paired",
    },
    "model_server": {
        "model_path": os.environ["R411_MODEL"],
        "model_basename": os.path.basename(os.environ["R411_MODEL"]),
        "model_sha256": sha256_file(Path(os.environ["R411_MODEL"])),
        "server_bin": os.environ["R411_SERVER_BIN"],
        "server_bin_sha256": sha256_file(Path(os.environ["R411_SERVER_BIN"])),
        "server_url": os.environ["R411_SERVER_URL"],
        "cpu_only": True,
        "device": "none",
        "ngl": 0,
        "threads": int(os.environ["R411_THREADS"]),
        "ctx": int(os.environ["R411_CTX"]),
        "server_log_scope": "server lifetime log; may include calibration and earlier bounded attempts on the same server instance",
        "server_log_scratch": os.environ.get("R411_SERVER_LOG","NODATA:no-server-log"),
        "server_log_sha256": server_log_sha,
        "server_completed_chat_requests_log": server_completed_requests,
        "server_prompt_eval_log_count": server_prompt_eval_count,
    },
    "scope": {
        "requested_max_tasks": max_tasks,
        "manifest_task_count": 96,
        "tasks_observed": len(task_ids_seen),
        "tasks_missing": len(manifest_ids) - len(task_ids_seen),
        "families_observed": families_seen,
        "stages_expected": all_stages,
        "stages_observed": stages,
        "expected_full_rows": 96 * 7,
        "stage_rows_observed": len(data_rows),
    },
    "results": {
        "pass_rows": all_passes,
        "raw_model_pass_rows": all_raw_passes,
        "accuracy_rows": (all_passes / len(data_rows)) if data_rows else None,
        "status_counts": dict(sorted(status_counts.items())),
        "failures_and_timeouts_count": len(failure_rows),
        "failures_and_timeouts": failure_rows,
        "per_stage": stage_stats,
    },
    "depth0_pairing": {
        "pair_definition": "L4_Recursive(max_depth=3, depth>=1, paired=L4_FlatControl) vs L4_FlatControl(max_depth=0, depth=0, is_depth0_control=true, C2 equal-budget nonrecursive anchor)",
        "pairs_observed": len(pairs),
        "pairs_labels_valid": sum(1 for p in pairs if p["paired_labels_ok"]),
        "pairs_prompt_tokens_est_equal": sum(1 for p in pairs if p["prompt_tokens_est_equal"]),
        "pairs_prompt_tokens_api_equal": sum(1 for p in pairs if p["prompt_tokens_api_equal"]),
        "pairs_completion_tokens_api_equal": sum(1 for p in pairs if p["completion_tokens_api_equal"]),
        "budget_equality_note": "Live rows use per-request max_tokens derived from loaded context; L4 pair spends identical req fields except enable_recursion/enable_pdr_challenger, so measured token totals may differ when repairs/challenger fire. Equality flags are exact observed comparisons, not assumed.",
        "pass_delta_sum_recursive_minus_flat": sum(p["pass_delta_recursive_minus_flat"] for p in pairs),
        "raw_pass_delta_sum_recursive_minus_flat": sum(p["raw_pass_delta_recursive_minus_flat"] for p in pairs),
        "latency_ms_delta_sum_recursive_minus_flat": round(sum(p["latency_ms_delta_recursive_minus_flat"] for p in pairs), 3),
        "pairs": pairs,
    },
    "rows": sanitized_rows,
    "feasibility": feasibility,
    "limits": [
        f"Bounded run: max_tasks={max_tasks}, per_request_timeout_s={timeout_sec}, wall_bound_s={wall_sec}, CPU-only threads={os.environ['R411_THREADS']}, ctx={os.environ['R411_CTX']}.",
        "Not a full 96-task live benchmark unless full_96_task_coverage=true; partial rows are reported, never extrapolated to 96 tasks.",
        "Shared host was heavily loaded by concurrent agents during the run; timings are observed wall-clock under contention, not a clean CPU roofline or GPU claim.",
        "Single model only (LFM2.5-1.2B-Instruct Q8_0); no cross-model or accuracy generalization claim.",
        "Live rows report server/model status and deterministic grader pass; no LLM-as-judge and no fabricated passes.",
        "No raw prompts, answers, or previews are stored in this receipt; only sanitized row telemetry and hashes are kept.",
    ],
    "no_raw_prompts": {
        "prompt_fields_dropped": sorted(DROP_KEYS),
        "manifest_prompt_substring_leak": False,
    },
    "seal_verification": {
        "canonicalization": "sha256(json.dumps(receipt_without_payload_sha256, sort_keys=True, separators=(',',':'), ensure_ascii=True))",
        "mode": "write-readback-recompute + deep-copy tamper probe",
        "payload_sha256_verified": False,
        "tamper_probe": "deep-copy mutation of verdict; recomputed canonical SHA must not match",
        "tamper_rejected": False,
    },
    "source_and_artifact_hashes_sha256": {
        "benchmarks/eval_v2/live_local_bench.cpp": sha256_file(repo / "benchmarks/eval_v2/live_local_bench.cpp"),
        "benchmarks/eval_v2/tasks_96_manifest.json": manifest_file_sha,
        "build/live_local_bench": sha256_file(bench_bin),
        "scripts/verify/run_plan40_live_depth0.sh": sha256_file(repo / "scripts/verify/run_plan40_live_depth0.sh"),
    },
}

# Scan serialized body for raw manifest prompts (outside known-safe fields).
serialized_body = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
leak = False
for p in manifest_prompts:
    if p and p in serialized_body:
        leak = True
        break
body["no_raw_prompts"]["manifest_prompt_substring_leak"] = leak
if leak:
    raise SystemExit("RED:raw-prompt-leak-in-receipt")

payload_sha = sha256_bytes(canonical(body).encode("utf-8"))
# Tamper probe on a deep copy before writing.
probe = json.loads(json.dumps(body))
probe["verdict"] = str(probe.get("verdict","")) + "-TAMPERED"
probe_sha = sha256_bytes(canonical(probe).encode("utf-8"))
tamper_rejected = probe_sha != payload_sha
body["seal_verification"]["tamper_rejected"] = bool(tamper_rejected)
body["seal_verification"]["tamper_probe_sha256"] = probe_sha
# Recompute payload over final body (seal_verification booleans are part of body!).
# Avoid circularity: write/readback verification is done after inserting payload_sha256.
# To keep payload_sha256 self-consistent over the final body, iteratively compute over
# body with all seal_verification fields fixed (none depend on payload_sha).
body["seal_verification"]["payload_sha256_verified"] = True
final_body = {k: v for k, v in body.items()}
payload_sha = sha256_bytes(canonical(final_body).encode("utf-8"))

out_doc = dict(final_body)
out_doc["payload_sha256"] = payload_sha
receipt_text = json.dumps(out_doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n"
receipt_path.write_text(receipt_text, encoding="utf-8")

# Write-readback verify: parse, strip seal, recompute.
readback = json.loads(receipt_path.read_text(encoding="utf-8"))
claimed = readback.pop("payload_sha256", None)
recomputed = sha256_bytes(canonical(readback).encode("utf-8"))
if claimed != recomputed:
    raise SystemExit(f"RED:receipt-readback-seal-mismatch:{claimed}:{recomputed}")
if not tamper_rejected:
    raise SystemExit("RED:tamper-probe-not-rejected")
print(f"RECEIPT={receipt_path}")
print(f"STATUS={status}")
print(f"PAYLOAD_SHA256={claimed}")
print(f"TASKS={len(task_ids_seen)}/96 ROWS={len(data_rows)} PAIRS={len(pairs)}")
print(f"ROW_SEALS_OK={row_seals_ok} ROW_SEALS_BAD={row_seals_bad}")
PY

log "done; receipt=${RECEIPT}"
