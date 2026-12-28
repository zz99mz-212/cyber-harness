#!/usr/bin/env bash
# run_loop_5gguf_matched_controls.sh - bounded, fail-closed live paired
# K=1 control vs K=2 true-Heun (HEUN_RK2_MIDPOINT, mode=2) validation of the
# cyber-llama looped transformer on the five local GGUF models, emitting a
# SHA-sealed additive matched-control JSONL receipt (one row per model with the
# K=2 treatment at top level and the matched K=1 control in-row under
# k1_control, plus core_passes_k1/core_passes_k2).
#
# Usage:
#   scripts/verify/run_loop_5gguf_matched_controls.sh [options]
#     --out <path>          Receipt JSONL path (default:
#                           reports/receipts/cyber_llama_loop_5gguf_loop_matched.jsonl)
#     --server-bin <path>   llama-server binary (default:
#                           /tmp/opencode/r45/build/bin/llama-server)
#     --timeout <sec>       Per-pass wall timeout, load+request (default: 180)
#     --hash-timeout <sec>  Per-model SHA-256 timeout (default: 120)
#     --verify-only         Validate an existing receipt's rows + self-hashes
#     -h, --help            Show help and exit 0
#
# Behavior:
#   - One llama-server at a time, sequential, bound to 127.0.0.1 ephemeral port.
#   - Per model: K=2 HEUN pass then matched K=1 pass (same prompt, seed=1,
#     max_tokens=8, ctx=2048, mode=2, DoLa env identical; the server disables
#     DoLa on K=1 because DoLa requires n_loops>=2, which is recorded honestly).
#   - Bounded context, ngl=99, single slot, sanitized environment (no secrets).
#   - Missing/unloadable/timed-out/control-failed rows are typed NODATA:<reason>;
#     never a fabricated pass. Existing receipts are never overwritten unless
#     --out explicitly names them.
#   - Exit: 0 = all 5 paired rows OK and hashes valid; 3 = receipt sealed but one
#     or more rows NODATA; 4 = receipt hash/schema validation failed; 2 = usage
#     or missing server/build failure.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"

OUT="${REPO_ROOT}/reports/receipts/cyber_llama_loop_5gguf_loop_matched.jsonl"
SERVER_BIN="${CYBER_LLAMA_SERVER_BIN:-/tmp/opencode/r45/build/bin/llama-server}"
TIMEOUT_SEC=180
HASH_TIMEOUT_SEC=120
VERIFY_ONLY=0

CTX_SIZE=2048
MAX_TOKENS=8
PORT_BASE=18271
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
  sed -n '2,38p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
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
        k1 = obj.get("k1_control")
        if not isinstance(k1, dict):
            bad_schema.append(f"line {lineno}: missing k1_control object")
        else:
            for k in ("status", "rc", "loop_config", "request", "response_sha256"):
                if k not in k1:
                    bad_schema.append(f"line {lineno}: k1_control missing {k}")
        for k in ("core_passes_k1", "core_passes_k2", "core_passes_basis"):
            if k not in obj:
                bad_schema.append(f"line {lineno}: missing {k}")
        rows.append((lineno, obj, ok, exp, got))

all_ok = True
for lineno, obj, ok, exp, got in rows:
    status = obj.get("status")
    k1 = obj.get("k1_control") if isinstance(obj.get("k1_control"), dict) else {}
    print(f"row {lineno}: model={obj.get('model_key')} status={status} rc={obj.get('rc')} "
          f"http={obj.get('http_status')} elapsed_ms={obj.get('elapsed_ms')} "
          f"response_sha256={str(obj.get('response_sha256'))[:16]} "
          f"k1_status={k1.get('status')} k1_elapsed_ms={k1.get('elapsed_ms')} "
          f"core_k1={obj.get('core_passes_k1')} core_k2={obj.get('core_passes_k2')} "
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
print("VERIFY-OK: 5/5 paired rows OK, all receipt_sha256 self-hashes valid")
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
SCRATCH="/tmp/opencode/r107/run_$$"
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
export R107_SERVER_BIN_PATH="${BIN_REAL}"
export R107_SERVER_BIN_SHA="${SERVER_BIN_SHA}"
export R107_SERVER_VERSION="${SERVER_VERSION}"
export R107_LIB_PATH="${LIB_REAL}"
export R107_LIB_SHA="${LIB_SHA}"
export R107_LIB_ABI="${ABI_VER}"
export R107_LIB_SYM="${SYM_COUNT}"
export R107_LIB_TOTAL_SYMS="${TOTAL_SYMS}"
export R107_FEAT_HEUN="${FEAT_HEUN}"
export R107_FEAT_DOLA_CAPTURE="${FEAT_DOLA_CAPTURE}"
export R107_FEAT_DOLA_CONFIGURE="${FEAT_DOLA_CONFIGURE}"
export R107_FEAT_LOOP_ENV="${FEAT_LOOP_ENV}"
export R107_CC_HEAD="${CC_HEAD}"
export R107_CC_DIRTY="${CC_DIRTY}"
export R107_MF_LIB="${MF_LIB}"
export R107_MF_BIN="${MF_BIN}"
export R107_MF_GRAPH="${MF_GRAPH}"
export R107_MF_CTX="${MF_CTX}"
export R107_MF_SRV="${MF_SRV}"
export R107_LIB_NEWER="${LIB_NEWER}"
export R107_BIN_NEWER="${BIN_NEWER}"
export R107_CTX_SIZE="${CTX_SIZE}"
export R107_MAX_TOKENS="${MAX_TOKENS}"
export R107_PROMPT="${PROMPT}"
export R107_TIMEOUT_SEC="${TIMEOUT_SEC}"
python3 - "${META_JSON}" <<'PY'
import json, os, sys
E = os.environ
def i(k):
    try:
        return int(E.get(k, "0"))
    except ValueError:
        return E.get(k, "0")
abi_raw = E.get("R107_LIB_ABI", "")
abi = int(abi_raw) if abi_raw.isdigit() else abi_raw
meta = {
    "schema": "cyber_llama_loop_5gguf_validation/v1",
    "server_bin_path": E["R107_SERVER_BIN_PATH"],
    "server_bin_sha256": E["R107_SERVER_BIN_SHA"],
    "server_version": E["R107_SERVER_VERSION"],
    "libllama_path": E["R107_LIB_PATH"],
    "libllama_sha256": E["R107_LIB_SHA"],
    "libllama_abi_version": abi,
    "libllama_cyber_symbol_count": i("R107_LIB_SYM"),
    "libllama_exported_symbol_count": i("R107_LIB_TOTAL_SYMS"),
    "build_features": {
        "heun_rk2_midpoint_update_symbol": E["R107_FEAT_HEUN"] == "1",
        "dola_shallow_capture_symbol": E["R107_FEAT_DOLA_CAPTURE"] == "1",
        "dola_shallow_configure_symbol": E["R107_FEAT_DOLA_CONFIGURE"] == "1",
        "loop_env_hooks_string": E["R107_FEAT_LOOP_ENV"] == "1",
    },
    "source_build": {
        "cyber_llama_git_head": E["R107_CC_HEAD"],
        "cyber_llama_worktree_dirty": E["R107_CC_DIRTY"] == "1",
        "libllama_mtime_utc": E["R107_MF_LIB"],
        "server_bin_mtime_utc": E["R107_MF_BIN"],
        "llama_graph_cpp_mtime_utc": E["R107_MF_GRAPH"],
        "llama_context_cpp_mtime_utc": E["R107_MF_CTX"],
        "server_context_cpp_mtime_utc": E["R107_MF_SRV"],
        "lib_newer_than_loop_sources": E["R107_LIB_NEWER"] == "1",
        "server_newer_than_lib_and_server_source": E["R107_BIN_NEWER"] == "1",
    },
    "ctx_size": i("R107_CTX_SIZE"),
    "timeout_sec": i("R107_TIMEOUT_SEC"),
    "request_template": {
        "messages": [{"role": "user", "content": E["R107_PROMPT"]}],
        "max_tokens": i("R107_MAX_TOKENS"),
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
meta = json.load(open(E["R107_META_FILE"], "r", encoding="utf-8"))
out_path = sys.argv[1]

def read_text(path):
    if not path or not os.path.isfile(path):
        return ""
    with open(path, "rb") as f:
        return f.read().decode("utf-8", errors="replace")

def read_bytes(path):
    if not path or not os.path.isfile(path):
        return b""
    with open(path, "rb") as f:
        return f.read()

def int_or_none(s):
    if s is None:
        return None
    s = str(s)
    return int(s) if s and s.isdigit() else None

def int_default(s, default=0):
    try:
        return int(s)
    except (TypeError, ValueError):
        return default

idx = int(E["R107_INDEX"])
model_key = E["R107_MODEL_KEY"]
model_path = E["R107_MODEL_PATH"]
model_size_s = E.get("R107_MODEL_SIZE", "")
if model_size_s and model_size_s.lstrip("-").isdigit():
    model_size = int(model_size_s)
else:
    model_size = model_size_s or "NODATA:model-size-unavailable"
model_sha = E.get("R107_MODEL_SHA", "NODATA:model-sha-unmeasured")

def loop_cfg(passes):
    return {
        "mode": 2,
        "mode_name": "HEUN_RK2_MIDPOINT",
        "two_evaluations_per_pass": True,
        "passes": passes,
        "alpha_0": 0.35,
        "decay_gamma": 0.65,
        "norm_match": True,
        "env": {
            "CYBER_LLAMA_LOOP_MODE": "2",
            "CYBER_LLAMA_LOOP_PASSES": str(passes),
            "CYBER_LLAMA_LOOP_ALPHA": "0.35",
            "CYBER_LLAMA_LOOP_GAMMA": "0.65",
            "CYBER_LLAMA_LOOP_NORM_MATCH": "1",
        },
    }

def dola_env():
    return {
        "CYBER_LLAMA_DOLA": "1",
        "CYBER_LLAMA_DOLA_SHALLOW_PASS": "1",
        "CYBER_LLAMA_DOLA_BETA": "0.5",
        "CYBER_LLAMA_DOLA_PLAUSIBILITY_ALPHA": "0.1",
        "CYBER_LLAMA_DOLA_KL_MAX": "0.35",
    }

def dola_cfg():
    return {
        "enabled": True,
        "shallow_pass": 1,
        "beta": 0.5,
        "plausibility_alpha": 0.1,
        "kl_max": 0.35,
        "env": dola_env(),
    }

def env_sanitized(passes):
    d = {
        "CYBER_LLAMA_DEV_MODE": "1",
        "CYBER_LLAMA_LOOP_MODE": "2",
        "CYBER_LLAMA_LOOP_PASSES": str(passes),
        "CYBER_LLAMA_LOOP_ALPHA": "0.35",
        "CYBER_LLAMA_LOOP_GAMMA": "0.65",
        "CYBER_LLAMA_LOOP_NORM_MATCH": "1",
    }
    d.update(dola_env())
    d.update({"GGML_VK_VISIBLE_DEVICES": "0", "LANG": "C", "LC_ALL": "C"})
    return d

def server_args(port):
    return [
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

def parse_metrics(path):
    if not path or not os.path.isfile(path):
        return "NODATA:metrics-unavailable", None
    mtext = read_text(path)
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
        return d, d
    return "NODATA:metrics-empty", None

def parse_pass(label, passes):
    P = f"R107_{label}_"
    raw_status = E.get(P + "STATUS", "NODATA:unknown")
    status = raw_status
    rc = int_default(E.get(P + "RC", "1"), 1)
    http_status = int_or_none(E.get(P + "HTTP_STATUS", ""))
    curl_rc = int_or_none(E.get(P + "CURL_RC", ""))
    server_exit_rc = int_or_none(E.get(P + "SERVER_EXIT_RC", ""))
    port = int_or_none(E.get(P + "PORT", ""))
    elapsed_ms = int_default(E.get(P + "ELAPSED_MS", "0"), 0)
    body_file = E.get(P + "BODY_FILE", "")
    body_bytes = read_bytes(body_file)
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

    metrics, metrics_dict = parse_metrics(E.get(P + "METRICS_FILE", ""))
    log_text = read_text(E.get(P + "LOG_FILE", ""))
    log_sha = hashlib.sha256(log_text.encode("utf-8")).hexdigest() if log_text else "NODATA:no-server-log"
    dola_armed_loop_mode_2 = bool(re.search(r"cyber dola armed \([^)]*loop mode=2 n_loops=2, shallow_pass=1\)", log_text))
    dola_shallow_pass_1 = bool(re.search(r"cyber dola armed \([^)]*shallow_pass=1\)", log_text))
    k1_dola_disabled = bool(re.search(r"cyber dola disabled \(NODATA:dola-requires-enabled-native-multi-pass-loop\)", log_text))
    cross_pass = metrics_dict.get("cyber_dola_cross_pass_available") if metrics_dict is not None else None

    if status == "OK":
        if response_text is None:
            status = "NODATA:invalid-response-body"
            rc = 4
        elif label == "K2" and not dola_armed_loop_mode_2:
            status = "NODATA:loop-mode-2-not-observed-in-log"
            rc = 6
        elif label == "K1" and not k1_dola_disabled:
            status = "NODATA:loop-k1-not-observed-in-log"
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

    if label == "K2":
        loop_evidence = {
            "dola_armed_loop_mode_2_passes_2_in_log": dola_armed_loop_mode_2,
            "dola_shallow_pass_1_in_log": dola_shallow_pass_1,
            "cross_pass_available_metric": cross_pass,
        }
    else:
        loop_evidence = {
            "configured_loop_passes": passes,
            "dola_disabled_requires_enabled_native_multi_pass_in_log": k1_dola_disabled,
            "dola_armed_loop_mode_2_passes_2_in_log": dola_armed_loop_mode_2,
            "dola_shallow_pass_1_in_log": dola_shallow_pass_1,
            "cross_pass_available_metric": cross_pass,
        }

    return {
        "status": status,
        "raw_transport_status": raw_status,
        "rc": rc,
        "http_status": http_status,
        "curl_rc": curl_rc,
        "server_exit_rc": server_exit_rc,
        "server_port": port,
        "elapsed_ms": elapsed_ms,
        "server_args": server_args(port),
        "request": {
            "method": "POST",
            "path": "/v1/chat/completions",
            "body": meta["request_template"],
        },
        "loop_config": loop_cfg(passes),
        "dola_config": dola_cfg(),
        "server_env_sanitized": env_sanitized(passes),
        "metrics": metrics,
        "loop_evidence": loop_evidence,
        "response_text": response_text,
        "response_text_source": response_text_source,
        "response_content": response_content,
        "response_reasoning_content": response_reasoning_content,
        "response_finish_reason": response_finish_reason,
        "response_sha256": response_sha,
        "response_body_sha256": body_sha,
        "response_usage": response_usage,
        "response_timings": response_timings,
        "server_log_sha256": log_sha,
        "server_error_tail": error_tail,
        "_metrics_dict": metrics_dict,
        "_log_text": log_text,
    }

k2 = parse_pass("K2", 2)
k1 = parse_pass("K1", 1)
k1_metrics = k1.pop("_metrics_dict")
k2.pop("_metrics_dict", None)
k1.pop("_log_text", None)
k2.pop("_log_text", None)

# A paired claim is only OK when both the K=2 treatment and the in-row K=1
# control completed honestly.
if k2["status"] == "OK" and k1["status"] != "OK":
    k2["status"] = "NODATA:k1-control-not-ok"
    k2["rc"] = 7

core_k1 = 1 if k1["status"] == "OK" else "NODATA:k1-control-not-ok"
core_k2 = 4 if k2["status"] == "OK" else "NODATA:k2-treatment-not-ok"

k1_control = {
    "kind": "matched_k1_loop_control",
    "differing_factor": "CYBER_LLAMA_LOOP_PASSES=1 (K=1) vs top-level K=2; DoLa env identical (requested=1) but server disables DoLa on K=1 because it requires n_loops>=2",
    "model_key": model_key,
    "model_sha256": model_sha,
    "status": k1["status"],
    "raw_transport_status": k1["raw_transport_status"],
    "rc": k1["rc"],
    "http_status": k1["http_status"],
    "curl_rc": k1["curl_rc"],
    "server_exit_rc": k1["server_exit_rc"],
    "server_port": k1["server_port"],
    "elapsed_ms": k1["elapsed_ms"],
    "server_args": k1["server_args"],
    "request": k1["request"],
    "loop_config": k1["loop_config"],
    "dola_config_requested": k1["dola_config"],
    "dola_server_enabled_metric": (
        k1_metrics.get("cyber_dola_enabled") if isinstance(k1_metrics, dict)
        else "NODATA:metrics-unavailable"
    ),
    "dola_disabled_reason": (
        "NODATA:dola-requires-enabled-native-multi-pass-loop"
        if k1["loop_evidence"]["dola_disabled_requires_enabled_native_multi_pass_in_log"]
        else None
    ),
    "server_env_sanitized": k1["server_env_sanitized"],
    "metrics": k1["metrics"],
    "loop_evidence": k1["loop_evidence"],
    "response_text": k1["response_text"],
    "response_text_source": k1["response_text_source"],
    "response_content": k1["response_content"],
    "response_reasoning_content": k1["response_reasoning_content"],
    "response_finish_reason": k1["response_finish_reason"],
    "response_sha256": k1["response_sha256"],
    "response_body_sha256": k1["response_body_sha256"],
    "response_usage": k1["response_usage"],
    "response_timings": k1["response_timings"],
    "server_log_sha256": k1["server_log_sha256"],
    "server_error_tail": k1["server_error_tail"],
}

row = {
    "schema": meta["schema"],
    "suite": "cyber_llama_loop_5gguf_validation",
    "receipt_variant": "loop_matched_k1_k2",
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
    "loop_config": k2["loop_config"],
    "dola_config": k2["dola_config"],
    "server_env_sanitized": k2["server_env_sanitized"],
    "ctx_size": meta["ctx_size"],
    "timeout_sec": meta["timeout_sec"],
    "server_args": k2["server_args"],
    "server_port": k2["server_port"],
    "request": k2["request"],
    "rc": k2["rc"],
    "status": k2["status"],
    "raw_transport_status": k2["raw_transport_status"],
    "http_status": k2["http_status"],
    "curl_rc": k2["curl_rc"],
    "server_exit_rc": k2["server_exit_rc"],
    "response_text": k2["response_text"],
    "response_text_source": k2["response_text_source"],
    "response_content": k2["response_content"],
    "response_reasoning_content": k2["response_reasoning_content"],
    "response_finish_reason": k2["response_finish_reason"],
    "response_sha256": k2["response_sha256"],
    "response_body_sha256": k2["response_body_sha256"],
    "response_usage": k2["response_usage"],
    "response_timings": k2["response_timings"],
    "metrics": k2["metrics"],
    "loop_evidence": k2["loop_evidence"],
    "elapsed_ms": k2["elapsed_ms"],
    "k1_control": k1_control,
    "core_passes_k1": core_k1,
    "core_passes_k2": core_k2,
    "core_passes_basis": "deterministic configured per-decode core evaluations from cyber-llama llama-context.cpp: total_core_evaluations(mode=2,n_loops) -> K1 n_loops=1 = 1, K2 HEUN 2 evaluations/pass * 2 passes = 4; accumulated core-pass telemetry is not exposed over server HTTP metrics",
    "matched_control_summary": {
        "kind": "paired_K1_control_vs_K2_true_heun",
        "same_model": True,
        "same_prompt": True,
        "same_seed": True,
        "same_max_tokens": True,
        "same_temperature": True,
        "same_ctx_size": True,
        "same_server_bin": True,
        "same_libllama": True,
        "serialized_one_server_at_a_time": True,
        "seed": 1,
        "max_tokens": meta["request_template"]["max_tokens"],
        "temperature": 0,
        "prompt": meta["request_template"]["messages"][0]["content"],
        "treatment_passes": 2,
        "control_passes": 1,
    },
    "pair_response_text_equal_k1_k2": (
        (k2["response_text"] == k1["response_text"])
        if (k2["response_text"] is not None and k1["response_text"] is not None)
        else None
    ),
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "server_log_sha256": k2["server_log_sha256"],
    "server_error_tail": k2["server_error_tail"],
    "hash_alg": "sha256",
    "hash_canonicalization": "json sort_keys=true separators=(',',':') ensure_ascii=false over row without receipt_sha256",
}

payload = {k: v for k, v in row.items() if k != "receipt_sha256"}
canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
row["receipt_sha256"] = hashlib.sha256(canon.encode("utf-8")).hexdigest()
line = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
with open(out_path, "w", encoding="utf-8") as f:
    f.write(line + "\n")
print(f"ROW: model={model_key} K2_status={row['status']} K2_rc={row['rc']} K2_elapsed_ms={row['elapsed_ms']} "
      f"K1_status={k1_control['status']} K1_rc={k1_control['rc']} K1_elapsed_ms={k1_control['elapsed_ms']} "
      f"core_k1={row['core_passes_k1']} core_k2={row['core_passes_k2']}")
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

P_STATUS=""
P_RC=1
P_HTTP_STATUS=""
P_CURL_RC=""
P_SERVER_EXIT_RC=""
P_ELAPSED_MS=0
P_PORT=""
P_BODY_FILE=""
P_METRICS_FILE=""
P_LOG_FILE=""

run_pass() {
  local idx="$1" mpath="$2" passes="$3" label="$4"
  local log="${SCRATCH}/server_${idx}_${label}.log"
  local body="${SCRATCH}/resp_${idx}_${label}.json"
  local metrics_f="${SCRATCH}/metrics_${idx}_${label}.txt"
  local status="NODATA:unknown" rc=1 http_status="" curl_rc="" server_exit_rc="" elapsed_ms=0 port=""

  port="$(pick_port "${PORT_BASE}")" || die "no free loopback port near ${PORT_BASE}"
  local start_ms deadline_ms
  start_ms="$(date +%s%3N)"
  deadline_ms=$((start_ms + TIMEOUT_SEC * 1000))

  local ENV_ARGS=(
    "PATH=${PATH}"
    "HOME=${HOME}"
    "TMPDIR=${TMPDIR:-/tmp}"
    "LANG=C"
    "LC_ALL=C"
    "LD_LIBRARY_PATH=${BIN_DIR}"
    "GGML_VK_VISIBLE_DEVICES=0"
    "CYBER_LLAMA_DEV_MODE=1"
    "CYBER_LLAMA_LOOP_MODE=2"
    "CYBER_LLAMA_LOOP_PASSES=${passes}"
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

  local ready=0 exited=0
  while :; do
    if curl -sf --max-time 2 "http://127.0.0.1:${port}/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
      exited=1
      break
    fi
    local now_ms
    now_ms="$(date +%s%3N)"
    if (( now_ms >= deadline_ms )); then
      break
    fi
    sleep 0.5
  done

  if [[ "${ready}" -eq 1 ]]; then
    local REQ_BODY
    REQ_BODY="$(R107_PROMPT="${PROMPT}" R107_MAX_TOKENS="${MAX_TOKENS}" python3 - <<'PY'
import json, os
print(json.dumps({
    "messages": [{"role": "user", "content": os.environ["R107_PROMPT"]}],
    "max_tokens": int(os.environ["R107_MAX_TOKENS"]),
    "temperature": 0,
    "seed": 1,
}, separators=(",", ":")))
PY
)"
    local now_ms rem_ms req_to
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
    local noda_token=""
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
    local noda_token=""
    noda_token="$(grep -oE 'NODATA:[A-Za-z0-9._:-]+' "${log}" 2>/dev/null | head -n 1 || true)"
    if [[ -n "${noda_token}" ]]; then
      status="${noda_token}"
    else
      status="NODATA:server-load-timeout"
    fi
    rc=124
  fi

  local end_ms
  end_ms="$(date +%s%3N)"
  elapsed_ms=$((end_ms - start_ms))

  P_STATUS="${status}"
  P_RC="${rc}"
  P_HTTP_STATUS="${http_status}"
  P_CURL_RC="${curl_rc}"
  P_SERVER_EXIT_RC="${server_exit_rc}"
  P_ELAPSED_MS="${elapsed_ms}"
  P_PORT="${port}"
  P_BODY_FILE="${body}"
  P_METRICS_FILE="${metrics_f}"
  P_LOG_FILE="${log}"
}

TMP_OUT="${OUT}.tmp.$$"
: > "${TMP_OUT}"

for idx in "${!MODEL_KEYS[@]}"; do
  key="${MODEL_KEYS[$idx]}"
  mpath="${MODEL_PATHS[$idx]}"

  if [[ ! -f "${mpath}" ]]; then
    msize="NODATA:model-not-found"
    msha="NODATA:model-not-found"
    for LBL in K2 K1; do
      # set both pass blocks to typed NODATA without launching a server
      if [[ "${LBL}" == "K2" ]]; then
        K2_STATUS="NODATA:model-not-found"; K2_RC=127; K2_HTTP_STATUS=""; K2_CURL_RC=""
        K2_SERVER_EXIT_RC=""; K2_ELAPSED_MS=0; K2_PORT=""; K2_BODY_FILE=""; K2_METRICS_FILE=""; K2_LOG_FILE=""
      else
        K1_STATUS="NODATA:model-not-found"; K1_RC=127; K1_HTTP_STATUS=""; K1_CURL_RC=""
        K1_SERVER_EXIT_RC=""; K1_ELAPSED_MS=0; K1_PORT=""; K1_BODY_FILE=""; K1_METRICS_FILE=""; K1_LOG_FILE=""
      fi
    done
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

    run_pass "${idx}" "${mpath}" 2 "K2"
    K2_STATUS="${P_STATUS}"; K2_RC="${P_RC}"; K2_HTTP_STATUS="${P_HTTP_STATUS}"
    K2_CURL_RC="${P_CURL_RC}"; K2_SERVER_EXIT_RC="${P_SERVER_EXIT_RC}"; K2_ELAPSED_MS="${P_ELAPSED_MS}"
    K2_PORT="${P_PORT}"; K2_BODY_FILE="${P_BODY_FILE}"; K2_METRICS_FILE="${P_METRICS_FILE}"; K2_LOG_FILE="${P_LOG_FILE}"
    printf 'PASS: model=%s K2_status=%s K2_rc=%s elapsed_ms=%s port=%s\n' "${key}" "${K2_STATUS}" "${K2_RC}" "${K2_ELAPSED_MS}" "${K2_PORT}"

    run_pass "${idx}" "${mpath}" 1 "K1"
    K1_STATUS="${P_STATUS}"; K1_RC="${P_RC}"; K1_HTTP_STATUS="${P_HTTP_STATUS}"
    K1_CURL_RC="${P_CURL_RC}"; K1_SERVER_EXIT_RC="${P_SERVER_EXIT_RC}"; K1_ELAPSED_MS="${P_ELAPSED_MS}"
    K1_PORT="${P_PORT}"; K1_BODY_FILE="${P_BODY_FILE}"; K1_METRICS_FILE="${P_METRICS_FILE}"; K1_LOG_FILE="${P_LOG_FILE}"
    printf 'PASS: model=%s K1_status=%s K1_rc=%s elapsed_ms=%s port=%s\n' "${key}" "${K1_STATUS}" "${K1_RC}" "${K1_ELAPSED_MS}" "${K1_PORT}"
  fi

  export R107_META_FILE="${META_JSON}"
  export R107_INDEX="${idx}"
  export R107_MODEL_KEY="${key}"
  export R107_MODEL_PATH="${mpath}"
  export R107_MODEL_SIZE="${msize}"
  export R107_MODEL_SHA="${msha}"
  export R107_K2_STATUS="${K2_STATUS}"
  export R107_K2_RC="${K2_RC}"
  export R107_K2_HTTP_STATUS="${K2_HTTP_STATUS}"
  export R107_K2_CURL_RC="${K2_CURL_RC}"
  export R107_K2_SERVER_EXIT_RC="${K2_SERVER_EXIT_RC}"
  export R107_K2_ELAPSED_MS="${K2_ELAPSED_MS}"
  export R107_K2_PORT="${K2_PORT}"
  export R107_K2_BODY_FILE="${K2_BODY_FILE}"
  export R107_K2_METRICS_FILE="${K2_METRICS_FILE}"
  export R107_K2_LOG_FILE="${K2_LOG_FILE}"
  export R107_K1_STATUS="${K1_STATUS}"
  export R107_K1_RC="${K1_RC}"
  export R107_K1_HTTP_STATUS="${K1_HTTP_STATUS}"
  export R107_K1_CURL_RC="${K1_CURL_RC}"
  export R107_K1_SERVER_EXIT_RC="${K1_SERVER_EXIT_RC}"
  export R107_K1_ELAPSED_MS="${K1_ELAPSED_MS}"
  export R107_K1_PORT="${K1_PORT}"
  export R107_K1_BODY_FILE="${K1_BODY_FILE}"
  export R107_K1_METRICS_FILE="${K1_METRICS_FILE}"
  export R107_K1_LOG_FILE="${K1_LOG_FILE}"

  raw_row="${SCRATCH}/row_${idx}.jsonl"
  python3 "${SCRATCH}/row.py" "${raw_row}"
  cat "${raw_row}" >> "${TMP_OUT}"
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
