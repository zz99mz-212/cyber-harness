#!/usr/bin/env bash
# run_loop_5gguf_validation.sh - bounded, fail-closed live validation of the
# cyber-llama looped transformer (true HEUN_RK2_MIDPOINT, mode=2, passes=2,
# plus shallow DoLa tap) on the five local GGUF models, emitting a SHA-sealed
# JSONL receipt with per-row canonical self-hashes.
#
# Usage:
#   scripts/verify/run_loop_5gguf_validation.sh [options]
#     --out <path>          Receipt JSONL path (default:
#                           reports/receipts/cyber_llama_loop_5gguf_validation.jsonl)
#     --server-bin <path>   llama-server binary (default:
#                           /tmp/opencode/r45/build/bin/llama-server)
#     --timeout <sec>       Per-model wall timeout, load+request (default: 180)
#     --hash-timeout <sec>  Per-model SHA-256 timeout (default: 120)
#     --verify-only         Validate an existing receipt's rows + self-hashes
#     -h, --help            Show help and exit 0
#
# Behavior:
#   - One llama-server at a time, sequential, bound to 127.0.0.1 ephemeral port.
#   - Bounded context (2048), ngl=99, single slot, dev mode (quiet-hours safe).
#   - Server runs with a sanitized environment (no inherited API keys/secrets).
#   - Missing/unloadable/timed-out models are recorded as typed NODATA:<reason>
#     rows; never a fabricated pass.
#   - Exit: 0 = all 5 rows OK and hashes valid; 3 = receipt sealed but one or
#     more rows NODATA; 4 = receipt hash/schema validation failed; 2 = usage or
#     missing server/build failure.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"

OUT="${REPO_ROOT}/reports/receipts/cyber_llama_loop_5gguf_validation.jsonl"
SERVER_BIN="${CYBER_LLAMA_SERVER_BIN:-/tmp/opencode/r45/build/bin/llama-server}"
TIMEOUT_SEC=180
HASH_TIMEOUT_SEC=120
VERIFY_ONLY=0

CTX_SIZE=2048
MAX_TOKENS=8
PORT_BASE=18171
PROMPT="Say hello in one short sentence."

MODEL_KEYS=(
  "lfm2.5-1.2b"
  "nemotron-3-nano-4b"
  "rnj-1"
  "gemma-4-e4b"
  "qwen3.5-9b"
)
MODEL_PATHS=(
  "/home/mike/.lmstudio/models/lmstudio-community/LFM2.5-1.2B-Instruct-GGUF/LFM2.5-1.2B-Instruct-Q8_0.gguf"
  "/home/mike/.lmstudio/models/lmstudio-community/NVIDIA-Nemotron-3-Nano-4B-GGUF/NVIDIA-Nemotron-3-Nano-4B-Q8_0.gguf"
  "/home/mike/.lmstudio/models/lmstudio-community/rnj-1-instruct-GGUF/rnj-1-instruct-Q4_K_M.gguf"
  "/home/mike/.lmstudio/models/lmstudio-community/gemma-4-E4B-it-GGUF/gemma-4-E4B-it-Q4_K_M.gguf"
  "/home/mike/.lmstudio/models/lmstudio-community/Qwen3.5-9B-GGUF/Qwen3.5-9B-Q4_K_M.gguf"
)

usage() {
  sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 2
}

is_pos_int() {
  [[ "${1:-}" =~ ^[1-9][0-9]*$ ]]
}

require_val() {
  local flag="$1"
  if [[ $# -lt 2 || -z "${2:-}" || "${2}" == --* ]]; then
    die "missing value for ${flag}"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      require_val "$@" || exit 2
      OUT="$2"; shift 2 ;;
    --out=*)
      OUT="${1#*=}"; shift ;;
    --server-bin)
      require_val "$@" || exit 2
      SERVER_BIN="$2"; shift 2 ;;
    --server-bin=*)
      SERVER_BIN="${1#*=}"; shift ;;
    --timeout)
      require_val "$@" || exit 2
      TIMEOUT_SEC="$2"; shift 2 ;;
    --timeout=*)
      TIMEOUT_SEC="${1#*=}"; shift ;;
    --hash-timeout)
      require_val "$@" || exit 2
      HASH_TIMEOUT_SEC="$2"; shift 2 ;;
    --hash-timeout=*)
      HASH_TIMEOUT_SEC="${1#*=}"; shift ;;
    --verify-only)
      VERIFY_ONLY=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      die "unknown argument: $1 (use --help)" ;;
  esac
done

is_pos_int "${TIMEOUT_SEC}" || die "invalid --timeout: ${TIMEOUT_SEC}"
is_pos_int "${HASH_TIMEOUT_SEC}" || die "invalid --hash-timeout: ${HASH_TIMEOUT_SEC}"
(( TIMEOUT_SEC >= 5 && TIMEOUT_SEC <= 3600 )) || die "--timeout must be 5..3600"
(( HASH_TIMEOUT_SEC >= 5 && HASH_TIMEOUT_SEC <= 3600 )) || die "--hash-timeout must be 5..3600"

verify_receipt() {
  local receipt="$1"
  [[ -f "${receipt}" ]] || { printf 'ERROR: receipt not found: %s\n' "${receipt}" >&2; return 4; }
  set +e
  python3 - "${receipt}" <<'PY'
import hashlib, json, sys

path = sys.argv[1]
rows = []
bad_schema = []
with open(path, "r", encoding="utf-8") as f:
    for lineno, line in enumerate(f, 1):
        line = line.rstrip("\n")
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception as exc:
            bad_schema.append(f"line {lineno}: invalid JSON: {exc}")
            continue
        got = obj.get("receipt_sha256")
        payload = {k: v for k, v in obj.items() if k != "receipt_sha256"}
        canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        exp = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        ok = isinstance(got, str) and got == exp
        if obj.get("schema") != "cyber_llama_loop_5gguf_validation/v1":
            bad_schema.append(f"line {lineno}: unexpected schema {obj.get('schema')!r}")
        rows.append((lineno, obj, ok, exp, got))

all_ok = True
for lineno, obj, ok, exp, got in rows:
    status = obj.get("status")
    print(f"row {lineno}: model={obj.get('model_key')} status={status} rc={obj.get('rc')} "
          f"http={obj.get('http_status')} elapsed_ms={obj.get('elapsed_ms')} "
          f"response_sha256={str(obj.get('response_sha256'))[:16]} "
          f"self_hash={'OK' if ok else 'FAIL'}")
    if not ok:
        all_ok = False
        print(f"  FAIL expected={exp} got={got}")
    elif status != "OK":
        all_ok = False

if len(rows) != 5:
    bad_schema.append(f"expected 5 rows, found {len(rows)}")

if bad_schema:
    for msg in bad_schema:
        print(f"SCHEMA-FAIL: {msg}", file=sys.stderr)
    sys.exit(4)
if not all_ok:
    hash_bad = any(not ok for _, _, ok, _, _ in rows)
    sys.exit(4 if hash_bad else 3)
print("VERIFY-OK: 5/5 rows OK, all receipt_sha256 self-hashes valid")
sys.exit(0)
PY
  local vrc=$?
  set -e
  return "${vrc}"
}

if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
  set +e
  verify_receipt "${OUT}"
  vrc=$?
  set -e
  exit "${vrc}"
fi

[[ -x "${SERVER_BIN}" ]] || die "llama-server not executable: ${SERVER_BIN}"
BIN_REAL="$(readlink -f "${SERVER_BIN}")"
BIN_DIR="$(dirname -- "${BIN_REAL}")"
LIB_LLAMA="${BIN_DIR}/libllama.so"
[[ -f "${LIB_LLAMA}" ]] || die "libllama.so not found beside server: ${LIB_LLAMA}"
LIB_REAL="$(readlink -f "${LIB_LLAMA}")"
LIB_DIR="$(dirname -- "${LIB_REAL}")"

mkdir -p "$(dirname -- "${OUT}")"
SCRATCH="/tmp/opencode/r71/run_$$"
mkdir -p "${SCRATCH}"

SERVER_PID=""
SERVER_EXIT_RC=0

stop_server() {
  local pid="${1:-}"
  SERVER_EXIT_RC=0
  if [[ -z "${pid}" ]]; then
    return 0
  fi
  if kill -0 "${pid}" 2>/dev/null; then
    kill -TERM "${pid}" 2>/dev/null || true
    local i
    for i in $(seq 1 20); do
      kill -0 "${pid}" 2>/dev/null || break
      sleep 0.25
    done
    if kill -0 "${pid}" 2>/dev/null; then
      kill -KILL "${pid}" 2>/dev/null || true
    fi
  fi
  set +e
  wait "${pid}" 2>/dev/null
  SERVER_EXIT_RC=$?
  set -e
}

cleanup() {
  if [[ -n "${SERVER_PID:-}" ]]; then
    stop_server "${SERVER_PID}"
    SERVER_PID=""
  fi
  rm -rf "${SCRATCH}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

sha256_file() {
  local f="$1"
  if [[ -f "${f}" ]]; then
    sha256sum -- "${f}" | awk '{print $1}'
  else
    printf 'NODATA:file-missing'
  fi
}

# --- Server/library provenance metadata (hashed once per run) ---
SERVER_BIN_SHA="$(sha256_file "${BIN_REAL}")"
LIB_SHA="$(sha256_file "${LIB_REAL}")"

set +e
SERVER_VERSION_RAW="$(LD_LIBRARY_PATH="${BIN_DIR}" timeout 10 "${BIN_REAL}" --version 2>&1)"
SV_RC=$?
set -e
if [[ "${SV_RC}" -eq 0 && -n "${SERVER_VERSION_RAW}" ]]; then
  SERVER_VERSION="$(printf '%s' "${SERVER_VERSION_RAW}" | tr '\n' ' ' | sed 's/  */ /g; s/^ //; s/ $//')"
else
  SERVER_VERSION="NODATA:server-version-probe-rc-${SV_RC}"
fi

ABI_VER=""
if ABI_VER="$(LD_LIBRARY_PATH="${LIB_DIR}" python3 - "${LIB_REAL}" <<'PY' 2>/dev/null
import ctypes, sys
lib = ctypes.CDLL(sys.argv[1])
lib.cyber_llama_ext_abi_version.restype = ctypes.c_int32
print(int(lib.cyber_llama_ext_abi_version()))
PY
)"; then
  :
else
  ABI_VER="NODATA:abi-probe-failed"
fi

SYM_COUNT="$(nm -D --defined-only "${LIB_REAL}" 2>/dev/null | awk '$3 ~ /^cyber_llama_/{c++} END{print c+0}')"
TOTAL_SYMS="$(nm -D --defined-only "${LIB_REAL}" 2>/dev/null | wc -l | tr -d ' ')"

NM_DEMANGLED="$(nm -D -C "${LIB_REAL}" 2>/dev/null || true)"
LIB_STRINGS="$(strings "${LIB_REAL}" 2>/dev/null || true)"

feat_flag() {
  local pat="$1"
  if grep -q -- "${pat}" <<< "${NM_DEMANGLED}"; then
    printf '1'
  else
    printf '0'
  fi
}
FEAT_HEUN="$(feat_flag 'heun_rk2_midpoint_update')"
FEAT_DOLA_CAPTURE="$(feat_flag 'set_dola_shallow_capture')"
FEAT_DOLA_CONFIGURE="$(feat_flag 'dola_shallow_configure')"
if grep -qx 'CYBER_LLAMA_LOOP_MODE' <<< "${LIB_STRINGS}"; then
  FEAT_LOOP_ENV=1
else
  FEAT_LOOP_ENV=0
fi

CC_DIR="/home/mike/Documents/Github/cyber-llama"
if git -C "${CC_DIR}" rev-parse HEAD >/dev/null 2>&1; then
  CC_HEAD="$(git -C "${CC_DIR}" rev-parse HEAD)"
  CC_DIRTY_COUNT="$(git -C "${CC_DIR}" status --porcelain --untracked-files=no 2>/dev/null | wc -l | tr -d ' ')"
  if [[ "${CC_DIRTY_COUNT}" -gt 0 ]]; then CC_DIRTY=1; else CC_DIRTY=0; fi
else
  CC_HEAD="NODATA:no-git"
  CC_DIRTY=0
fi

mtime_utc() {
  local f="$1"
  if [[ -f "${f}" ]]; then
    date -u -d "@$(stat -c %Y "${f}")" +%Y-%m-%dT%H:%M:%SZ
  else
    printf 'NODATA:file-missing'
  fi
}
mtime_epoch() {
  local f="$1"
  if [[ -f "${f}" ]]; then stat -c %Y "${f}"; else printf '0'; fi
}
MF_LIB="$(mtime_utc "${LIB_REAL}")"
MF_BIN="$(mtime_utc "${BIN_REAL}")"
MF_GRAPH="$(mtime_utc "${CC_DIR}/src/llama-graph.cpp")"
MF_CTX="$(mtime_utc "${CC_DIR}/src/llama-context.cpp")"
MF_SRV="$(mtime_utc "${CC_DIR}/tools/server/server-context.cpp")"
E_LIB="$(mtime_epoch "${LIB_REAL}")"
E_BIN="$(mtime_epoch "${BIN_REAL}")"
E_GRAPH="$(mtime_epoch "${CC_DIR}/src/llama-graph.cpp")"
E_CTX="$(mtime_epoch "${CC_DIR}/src/llama-context.cpp")"
E_SRV="$(mtime_epoch "${CC_DIR}/tools/server/server-context.cpp")"
if (( E_LIB >= E_GRAPH && E_LIB >= E_CTX )); then LIB_NEWER=1; else LIB_NEWER=0; fi
if (( E_BIN >= E_LIB && E_BIN >= E_SRV )); then BIN_NEWER=1; else BIN_NEWER=0; fi

META_JSON="${SCRATCH}/meta.json"
export R71_SERVER_BIN_PATH="${BIN_REAL}"
export R71_SERVER_BIN_SHA="${SERVER_BIN_SHA}"
export R71_SERVER_VERSION="${SERVER_VERSION}"
export R71_LIB_PATH="${LIB_REAL}"
export R71_LIB_SHA="${LIB_SHA}"
export R71_LIB_ABI="${ABI_VER}"
export R71_LIB_SYM="${SYM_COUNT}"
export R71_LIB_TOTAL_SYMS="${TOTAL_SYMS}"
export R71_FEAT_HEUN="${FEAT_HEUN}"
export R71_FEAT_DOLA_CAPTURE="${FEAT_DOLA_CAPTURE}"
export R71_FEAT_DOLA_CONFIGURE="${FEAT_DOLA_CONFIGURE}"
export R71_FEAT_LOOP_ENV="${FEAT_LOOP_ENV}"
export R71_CC_HEAD="${CC_HEAD}"
export R71_CC_DIRTY="${CC_DIRTY}"
export R71_MF_LIB="${MF_LIB}"
export R71_MF_BIN="${MF_BIN}"
export R71_MF_GRAPH="${MF_GRAPH}"
export R71_MF_CTX="${MF_CTX}"
export R71_MF_SRV="${MF_SRV}"
export R71_LIB_NEWER="${LIB_NEWER}"
export R71_BIN_NEWER="${BIN_NEWER}"
export R71_CTX_SIZE="${CTX_SIZE}"
export R71_MAX_TOKENS="${MAX_TOKENS}"
export R71_PROMPT="${PROMPT}"
export R71_TIMEOUT_SEC="${TIMEOUT_SEC}"
python3 - "${META_JSON}" <<'PY'
import json, os, sys
E = os.environ
def i(k):
    try:
        return int(E.get(k, "0"))
    except ValueError:
        return E.get(k, "0")
abi_raw = E.get("R71_LIB_ABI", "")
abi = int(abi_raw) if abi_raw.isdigit() else abi_raw
meta = {
    "schema": "cyber_llama_loop_5gguf_validation/v1",
    "server_bin_path": E["R71_SERVER_BIN_PATH"],
    "server_bin_sha256": E["R71_SERVER_BIN_SHA"],
    "server_version": E["R71_SERVER_VERSION"],
    "libllama_path": E["R71_LIB_PATH"],
    "libllama_sha256": E["R71_LIB_SHA"],
    "libllama_abi_version": abi,
    "libllama_cyber_symbol_count": i("R71_LIB_SYM"),
    "libllama_exported_symbol_count": i("R71_LIB_TOTAL_SYMS"),
    "build_features": {
        "heun_rk2_midpoint_update_symbol": E["R71_FEAT_HEUN"] == "1",
        "dola_shallow_capture_symbol": E["R71_FEAT_DOLA_CAPTURE"] == "1",
        "dola_shallow_configure_symbol": E["R71_FEAT_DOLA_CONFIGURE"] == "1",
        "loop_env_hooks_string": E["R71_FEAT_LOOP_ENV"] == "1",
    },
    "source_build": {
        "cyber_llama_git_head": E["R71_CC_HEAD"],
        "cyber_llama_worktree_dirty": E["R71_CC_DIRTY"] == "1",
        "libllama_mtime_utc": E["R71_MF_LIB"],
        "server_bin_mtime_utc": E["R71_MF_BIN"],
        "llama_graph_cpp_mtime_utc": E["R71_MF_GRAPH"],
        "llama_context_cpp_mtime_utc": E["R71_MF_CTX"],
        "server_context_cpp_mtime_utc": E["R71_MF_SRV"],
        "lib_newer_than_loop_sources": E["R71_LIB_NEWER"] == "1",
        "server_newer_than_lib_and_server_source": E["R71_BIN_NEWER"] == "1",
    },
    "loop_config": {
        "mode": 2,
        "mode_name": "HEUN_RK2_MIDPOINT",
        "two_evaluations_per_pass": True,
        "passes": 2,
        "alpha_0": 0.35,
        "decay_gamma": 0.65,
        "norm_match": True,
        "env": {
            "CYBER_LLAMA_LOOP_MODE": "2",
            "CYBER_LLAMA_LOOP_PASSES": "2",
            "CYBER_LLAMA_LOOP_ALPHA": "0.35",
            "CYBER_LLAMA_LOOP_GAMMA": "0.65",
            "CYBER_LLAMA_LOOP_NORM_MATCH": "1",
        },
    },
    "dola_config": {
        "enabled": True,
        "shallow_pass": 1,
        "beta": 0.5,
        "plausibility_alpha": 0.1,
        "kl_max": 0.35,
        "env": {
            "CYBER_LLAMA_DOLA": "1",
            "CYBER_LLAMA_DOLA_SHALLOW_PASS": "1",
            "CYBER_LLAMA_DOLA_BETA": "0.5",
            "CYBER_LLAMA_DOLA_PLAUSIBILITY_ALPHA": "0.1",
            "CYBER_LLAMA_DOLA_KL_MAX": "0.35",
        },
    },
    "server_env_sanitized": {
        "CYBER_LLAMA_DEV_MODE": "1",
        "CYBER_LLAMA_LOOP_MODE": "2",
        "CYBER_LLAMA_LOOP_PASSES": "2",
        "CYBER_LLAMA_LOOP_ALPHA": "0.35",
        "CYBER_LLAMA_LOOP_GAMMA": "0.65",
        "CYBER_LLAMA_LOOP_NORM_MATCH": "1",
        "CYBER_LLAMA_DOLA": "1",
        "CYBER_LLAMA_DOLA_SHALLOW_PASS": "1",
        "CYBER_LLAMA_DOLA_BETA": "0.5",
        "CYBER_LLAMA_DOLA_PLAUSIBILITY_ALPHA": "0.1",
        "CYBER_LLAMA_DOLA_KL_MAX": "0.35",
        "GGML_VK_VISIBLE_DEVICES": "0",
        "LANG": "C",
        "LC_ALL": "C",
    },
    "ctx_size": i("R71_CTX_SIZE"),
    "timeout_sec": i("R71_TIMEOUT_SEC"),
    "request_template": {
        "messages": [{"role": "user", "content": E["R71_PROMPT"]}],
        "max_tokens": i("R71_MAX_TOKENS"),
        "temperature": 0,
        "seed": 1,
    },
    "hash_alg": "sha256",
    "hash_canonicalization": "json sort_keys=true separators=(',',':') ensure_ascii=false over row without receipt_sha256",
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(meta, f, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
PY

cat > "${SCRATCH}/row.py" <<'PY'
import datetime, hashlib, json, os, re, sys

E = os.environ
meta = json.load(open(E["R71_META_FILE"], "r", encoding="utf-8"))
out_path = sys.argv[1]

def read_text(path):
    if not path or not os.path.isfile(path):
        return ""
    with open(path, "rb") as f:
        return f.read().decode("utf-8", errors="replace")

def int_or_none(s):
    return int(s) if s and s.isdigit() else None

idx = int(E["R71_INDEX"])
model_key = E["R71_MODEL_KEY"]
model_path = E["R71_MODEL_PATH"]
model_size_s = E.get("R71_MODEL_SIZE", "")
if model_size_s and model_size_s.lstrip("-").isdigit():
    model_size = int(model_size_s)
else:
    model_size = model_size_s or "NODATA:model-size-unavailable"
model_sha = E.get("R71_MODEL_SHA", "NODATA:model-sha-unmeasured")
status = E.get("R71_STATUS", "NODATA:unknown")
rc = int(E.get("R71_RC", "1") or "1")
http_status = int_or_none(E.get("R71_HTTP_STATUS", ""))
curl_rc = int_or_none(E.get("R71_CURL_RC", ""))
server_exit_rc = int_or_none(E.get("R71_SERVER_EXIT_RC", ""))
port = int_or_none(E.get("R71_PORT", ""))
elapsed_ms = int(E.get("R71_ELAPSED_MS", "0") or "0")

body_file = E.get("R71_BODY_FILE", "")
body_bytes = b""
if body_file and os.path.isfile(body_file):
    with open(body_file, "rb") as f:
        body_bytes = f.read()
body_sha = hashlib.sha256(body_bytes).hexdigest() if body_bytes else "NODATA:no-response-body"

response_text = None
response_text_source = None
response_content = None
response_reasoning_content = None
response_finish_reason = None
response_usage = None
response_timings = None
if body_bytes:
    try:
        obj = json.loads(body_bytes.decode("utf-8"))
        if isinstance(obj, dict):
            choices = obj.get("choices")
            if isinstance(choices, list) and choices:
                c0 = choices[0] if isinstance(choices[0], dict) else {}
                response_finish_reason = c0.get("finish_reason")
                msg = c0.get("message") if isinstance(c0.get("message"), dict) else {}
                if isinstance(msg.get("content"), str):
                    response_content = msg["content"]
                if isinstance(msg.get("reasoning_content"), str):
                    response_reasoning_content = msg["reasoning_content"]
                if response_content:
                    response_text = response_content
                    response_text_source = "content"
                elif response_reasoning_content:
                    response_text = response_reasoning_content
                    response_text_source = "reasoning_content"
                elif response_content is not None:
                    response_text = response_content
                    response_text_source = "content"
            if isinstance(obj.get("usage"), dict):
                response_usage = obj["usage"]
            if isinstance(obj.get("timings"), dict):
                response_timings = obj["timings"]
    except Exception:
        pass

metrics_file = E.get("R71_METRICS_FILE", "")
metrics = "NODATA:metrics-unavailable"
metrics_dict = None
if metrics_file and os.path.isfile(metrics_file):
    mtext = read_text(metrics_file)
    d = {}
    for line in mtext.splitlines():
        if not line.startswith("llamacpp:cyber_"):
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        key = parts[0].split(":", 1)[1]
        raw = parts[1]
        try:
            val = float(raw)
            if val == val and val not in (float("inf"), float("-inf")):
                val = int(val) if val.is_integer() else val
            else:
                val = raw
        except ValueError:
            val = raw
        d[key] = val
    if d:
        metrics = d
        metrics_dict = d
    else:
        metrics = "NODATA:metrics-empty"

log_file = E.get("R71_LOG_FILE", "")
log_text = read_text(log_file)
log_sha = hashlib.sha256(log_text.encode("utf-8")).hexdigest() if log_text else "NODATA:no-server-log"
dola_armed_loop_mode_2 = bool(re.search(r"cyber dola armed \([^)]*loop mode=2 n_loops=2, shallow_pass=1\)", log_text))
dola_shallow_pass_1 = bool(re.search(r"cyber dola armed \([^)]*shallow_pass=1\)", log_text))
cross_pass = None
if metrics_dict is not None:
    cross_pass = metrics_dict.get("cyber_dola_cross_pass_available")

if status == "OK":
    if response_text is None:
        status = "NODATA:invalid-response-body"
        rc = 4
    elif not dola_armed_loop_mode_2:
        status = "NODATA:loop-mode-2-not-observed-in-log"
        rc = 6
    elif response_text == "":
        comp_tokens = response_usage.get("completion_tokens") if isinstance(response_usage, dict) else None
        if not (isinstance(comp_tokens, int) and comp_tokens > 0):
            status = "NODATA:empty-response"
            rc = 5

if response_text is not None:
    response_sha = hashlib.sha256(response_text.encode("utf-8")).hexdigest()
else:
    response_sha = "NODATA:no-response"

error_tail = None
if status != "OK" and log_text:
    lines = [ln.strip() for ln in log_text.splitlines()
             if ("NODATA:" in ln or "error" in ln.lower() or "failed" in ln.lower()
                 or "exceed" in ln.lower() or "timeout" in ln.lower())]
    if lines:
        error_tail = " | ".join(lines[-3:])[:600]

server_args = [
    meta["server_bin_path"],
    "-m", model_path,
    "--host", "127.0.0.1",
    "--port", str(port if port is not None else 0),
    "-c", str(meta["ctx_size"]),
    "-ngl", "99",
    "-b", "128",
    "-ub", "128",
    "-np", "1",
    "--metrics",
]

row = {
    "schema": meta["schema"],
    "suite": "cyber_llama_loop_5gguf_validation",
    "index": idx,
    "model_key": model_key,
    "model_path": model_path,
    "model_size_bytes": model_size,
    "model_sha256": model_sha,
    "server_bin_path": meta["server_bin_path"],
    "server_bin_sha256": meta["server_bin_sha256"],
    "server_version": meta["server_version"],
    "libllama_path": meta["libllama_path"],
    "libllama_sha256": meta["libllama_sha256"],
    "libllama_abi_version": meta["libllama_abi_version"],
    "libllama_cyber_symbol_count": meta["libllama_cyber_symbol_count"],
    "libllama_exported_symbol_count": meta["libllama_exported_symbol_count"],
    "build_features": meta["build_features"],
    "source_build": meta["source_build"],
    "loop_config": meta["loop_config"],
    "dola_config": meta["dola_config"],
    "server_env_sanitized": meta["server_env_sanitized"],
    "ctx_size": meta["ctx_size"],
    "timeout_sec": meta["timeout_sec"],
    "server_args": server_args,
    "server_port": port,
    "request": {
        "method": "POST",
        "path": "/v1/chat/completions",
        "body": meta["request_template"],
    },
    "rc": rc,
    "status": status,
    "http_status": http_status,
    "curl_rc": curl_rc,
    "server_exit_rc": server_exit_rc,
    "response_text": response_text,
    "response_text_source": response_text_source,
    "response_content": response_content,
    "response_reasoning_content": response_reasoning_content,
    "response_finish_reason": response_finish_reason,
    "response_sha256": response_sha,
    "response_body_sha256": body_sha,
    "response_usage": response_usage,
    "response_timings": response_timings,
    "metrics": metrics,
    "loop_evidence": {
        "dola_armed_loop_mode_2_passes_2_in_log": dola_armed_loop_mode_2,
        "dola_shallow_pass_1_in_log": dola_shallow_pass_1,
        "cross_pass_available_metric": cross_pass,
    },
    "k1_control": {
        "kind": "matched_k1_loop_control",
        "in_row": False,
        "receipt_ref": "reports/receipts/cyber_llama_loop_5gguf_loop_matched.jsonl",
        "note": "K=1 paired control measured in the companion matched-control receipt; not an in-row field",
    },
    "elapsed_ms": elapsed_ms,
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "server_log_sha256": log_sha,
    "server_error_tail": error_tail,
    "hash_alg": "sha256",
    "hash_canonicalization": "json sort_keys=true separators=(',',':') ensure_ascii=false over row without receipt_sha256",
}

payload = {k: v for k, v in row.items() if k != "receipt_sha256"}
canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
row["receipt_sha256"] = hashlib.sha256(canon.encode("utf-8")).hexdigest()
line = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
with open(out_path, "w", encoding="utf-8") as f:
    f.write(line + "\n")
PY

pick_port() {
  local base="$1" offset p
  for offset in $(seq 0 20); do
    p=$((base + offset))
    if python3 -c "import socket,sys; s=socket.socket(); s.bind(('127.0.0.1', int(sys.argv[1]))); s.close()" "${p}" 2>/dev/null; then
      printf '%s' "${p}"
      return 0
    fi
  done
  return 1
}

TMP_OUT="${OUT}.tmp.$$"
: > "${TMP_OUT}"

for idx in "${!MODEL_KEYS[@]}"; do
  key="${MODEL_KEYS[$idx]}"
  mpath="${MODEL_PATHS[$idx]}"
  raw_row="${SCRATCH}/row_${idx}.jsonl"
  log="${SCRATCH}/server_${idx}.log"
  body="${SCRATCH}/resp_${idx}.json"
  metrics_f="${SCRATCH}/metrics_${idx}.txt"

  status="NODATA:unknown"
  rc=1
  http_status=""
  curl_rc=""
  server_exit_rc=""
  elapsed_ms=0
  port=""

  if [[ ! -f "${mpath}" ]]; then
    msize="NODATA:model-not-found"
    msha="NODATA:model-not-found"
    status="NODATA:model-not-found"
    rc=127
  else
    msize="$(stat -c %s "${mpath}")"
    set +e
    msha_line="$(timeout "${HASH_TIMEOUT_SEC}s" sha256sum -- "${mpath}" 2>/dev/null)"
    hrc=$?
    set -e
    if [[ "${hrc}" -eq 0 && -n "${msha_line}" ]]; then
      msha="${msha_line%% *}"
    elif [[ "${hrc}" -eq 124 ]]; then
      msha="NODATA:model-sha-unmeasured"
    else
      msha="NODATA:model-sha-failed-rc-${hrc}"
    fi
  fi

  if [[ "${status}" != "NODATA:model-not-found" ]]; then
    port="$(pick_port "${PORT_BASE}")" || die "no free loopback port near ${PORT_BASE}"
    start_ms="$(date +%s%3N)"
    deadline_ms=$((start_ms + TIMEOUT_SEC * 1000))

    ENV_ARGS=(
      "PATH=${PATH}"
      "HOME=${HOME}"
      "TMPDIR=${TMPDIR:-/tmp}"
      "LANG=C"
      "LC_ALL=C"
      "LD_LIBRARY_PATH=${BIN_DIR}"
      "GGML_VK_VISIBLE_DEVICES=0"
      "CYBER_LLAMA_DEV_MODE=1"
      "CYBER_LLAMA_LOOP_MODE=2"
      "CYBER_LLAMA_LOOP_PASSES=2"
      "CYBER_LLAMA_LOOP_ALPHA=0.35"
      "CYBER_LLAMA_LOOP_GAMMA=0.65"
      "CYBER_LLAMA_LOOP_NORM_MATCH=1"
      "CYBER_LLAMA_DOLA=1"
      "CYBER_LLAMA_DOLA_SHALLOW_PASS=1"
      "CYBER_LLAMA_DOLA_BETA=0.5"
      "CYBER_LLAMA_DOLA_PLAUSIBILITY_ALPHA=0.1"
      "CYBER_LLAMA_DOLA_KL_MAX=0.35"
    )
    if [[ -n "${XDG_RUNTIME_DIR:-}" ]]; then ENV_ARGS+=("XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR}"); fi
    if [[ -n "${VK_ICD_FILENAMES:-}" ]]; then ENV_ARGS+=("VK_ICD_FILENAMES=${VK_ICD_FILENAMES}"); fi
    if [[ -n "${VK_DRIVER_FILES:-}" ]]; then ENV_ARGS+=("VK_DRIVER_FILES=${VK_DRIVER_FILES}"); fi

    env -i "${ENV_ARGS[@]}" "${BIN_REAL}" \
      -m "${mpath}" \
      --host 127.0.0.1 --port "${port}" \
      -c "${CTX_SIZE}" -ngl 99 -b 128 -ub 128 -np 1 --metrics \
      </dev/null >"${log}" 2>&1 &
    SERVER_PID=$!

    ready=0
    exited=0
    while :; do
      if curl -sf --max-time 2 "http://127.0.0.1:${port}/health" >/dev/null 2>&1; then
        ready=1
        break
      fi
      if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
        exited=1
        break
      fi
      now_ms="$(date +%s%3N)"
      if (( now_ms >= deadline_ms )); then
        break
      fi
      sleep 0.5
    done

    if [[ "${ready}" -eq 1 ]]; then
      REQ_BODY="$(R71_PROMPT="${PROMPT}" R71_MAX_TOKENS="${MAX_TOKENS}" python3 - <<'PY'
import json, os
print(json.dumps({
    "messages": [{"role": "user", "content": os.environ["R71_PROMPT"]}],
    "max_tokens": int(os.environ["R71_MAX_TOKENS"]),
    "temperature": 0,
    "seed": 1,
}, separators=(",", ":")))
PY
)"
      now_ms="$(date +%s%3N)"
      rem_ms=$((deadline_ms - now_ms))
      if (( rem_ms < 1000 )); then rem_ms=1000; fi
      req_to=$(( (rem_ms + 999) / 1000 ))
      if (( req_to > 120 )); then req_to=120; fi

      set +e
      http_status="$(curl -sS --max-time "${req_to}" -o "${body}" -w '%{http_code}' \
        -H 'Content-Type: application/json' -X POST -d "${REQ_BODY}" \
        "http://127.0.0.1:${port}/v1/chat/completions" 2>>"${log}")"
      curl_rc=$?
      set -e

      if curl -sf --max-time 5 "http://127.0.0.1:${port}/metrics" -o "${metrics_f}" 2>/dev/null; then
        :
      else
        rm -f "${metrics_f}"
      fi

      if [[ "${curl_rc}" -ne 0 ]]; then
        if [[ "${curl_rc}" -eq 28 ]]; then
          status="NODATA:request-timeout"
        else
          status="NODATA:curl-rc-${curl_rc}"
        fi
        rc="${curl_rc}"
      elif [[ "${http_status}" != "200" ]]; then
        status="NODATA:http-${http_status}"
        rc=1
      else
        status="OK"
        rc=0
      fi

      stop_server "${SERVER_PID}"
      SERVER_PID=""
      server_exit_rc="${SERVER_EXIT_RC}"
    elif [[ "${exited}" -eq 1 ]]; then
      set +e
      wait "${SERVER_PID}" 2>/dev/null
      SERVER_EXIT_RC=$?
      set -e
      SERVER_PID=""
      server_exit_rc="${SERVER_EXIT_RC}"
      noda_token="$(grep -oE 'NODATA:[A-Za-z0-9._:-]+' "${log}" 2>/dev/null | head -n 1 || true)"
      if [[ -n "${noda_token}" ]]; then
        status="${noda_token}"
      else
        status="NODATA:server-exit-rc-${server_exit_rc}"
      fi
      if [[ "${SERVER_EXIT_RC}" -ne 0 ]]; then rc="${SERVER_EXIT_RC}"; else rc=1; fi
    else
      stop_server "${SERVER_PID}"
      SERVER_PID=""
      server_exit_rc="${SERVER_EXIT_RC}"
      noda_token="$(grep -oE 'NODATA:[A-Za-z0-9._:-]+' "${log}" 2>/dev/null | head -n 1 || true)"
      if [[ -n "${noda_token}" ]]; then
        status="${noda_token}"
      else
        status="NODATA:server-load-timeout"
      fi
      rc=124
    fi

    now_ms="$(date +%s%3N)"
    elapsed_ms=$((now_ms - start_ms))
  else
    msize="NODATA:model-not-found"
    msha="NODATA:model-not-found"
  fi

  export R71_META_FILE="${META_JSON}"
  export R71_INDEX="${idx}"
  export R71_MODEL_KEY="${key}"
  export R71_MODEL_PATH="${mpath}"
  export R71_MODEL_SIZE="${msize}"
  export R71_MODEL_SHA="${msha}"
  export R71_STATUS="${status}"
  export R71_RC="${rc}"
  export R71_HTTP_STATUS="${http_status}"
  export R71_CURL_RC="${curl_rc}"
  export R71_SERVER_EXIT_RC="${server_exit_rc}"
  export R71_ELAPSED_MS="${elapsed_ms}"
  export R71_PORT="${port}"
  export R71_BODY_FILE="${body}"
  export R71_METRICS_FILE="${metrics_f}"
  export R71_LOG_FILE="${log}"
  python3 "${SCRATCH}/row.py" "${raw_row}"
  cat "${raw_row}" >> "${TMP_OUT}"
  printf 'RUN: model=%s status=%s rc=%s elapsed_ms=%s\n' "${key}" "${status}" "${rc}" "${elapsed_ms}"
done

set +e
verify_receipt "${TMP_OUT}"
vrc=$?
set -e
if [[ "${vrc}" -eq 4 || "${vrc}" -eq 5 ]]; then
  printf 'ERROR: receipt verification failed; leaving %s untouched (temp: %s)\n' "${OUT}" "${TMP_OUT}" >&2
  exit 4
fi
mv -f "${TMP_OUT}" "${OUT}"
printf 'RECEIPT: %s (verify_rc=%s)\n' "${OUT}" "${vrc}"
exit "${vrc}"
