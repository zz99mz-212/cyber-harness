#!/usr/bin/env bash
# run_cyber_llama_loop_v7_bench.sh - fresh 5-model paired A/B benchmark against
# the current cyber-llama build with true Heun/RK2 loop mode enabled.
#
# This is a self-contained v7 runner adapted from
# scripts/bench/run_cyber_llama_5model_bench.sh. It:
#   - launches llama-server directly from the current build (default
#     /tmp/opencode/r45/build/bin/llama-server; never the stale shared tree);
#   - sets numeric CYBER_LLAMA_LOOP_MODE=2 (HEUN_RK2_MIDPOINT),
#     CYBER_LLAMA_LOOP_PASSES=2, alpha=0.35, gamma=0.65, norm_match=1,
#     CYBER_LLAMA_DEV_MODE=1 (quiet-hours safe via --dev-mode);
#   - runs one server at a time, loopback-only, with a sanitized environment;
#   - bounds each model by --model-timeout-sec (default 1200) and records a
#     typed NODATA row for any missing/failed/timed-out model;
#   - validates every staged row's raw body SHA-256, then writes a canonical
#     sort_keys v7 receipt atomically only after all checks pass.
#
# Usage:
#   scripts/bench/run_cyber_llama_loop_v7_bench.sh [options]
#     --models <csv>            Subset of the 5 model keys (default all 5)
#     --max-tasks <N>           Paired tasks per model (default: 8)
#     --timeout-sec <S>         Per-request HTTP timeout (default: 90)
#     --model-timeout-sec <S>   Per-model wall timeout, load+bench (default: 1200)
#     --out <path>              Final v7 receipt (default:
#                               reports/receipts/cyber_llama_loop_ab_bench_v7.jsonl)
#     --staging-dir <dir>       Scratch staging (default: /tmp/opencode/r80/out)
#     --server-bin <path>       llama-server binary (default:
#                               /tmp/opencode/r45/build/bin/llama-server)
#     --bench-bin <path>        live_local_bench binary (default: build/live_local_bench)
#     --port-base <N>           Loopback port search base (default: 18400)
#     --dev-mode                Allow quiet hours and export CYBER_LLAMA_DEV_MODE=1
#     --verify-only             Validate an existing --out receipt, no server run
#     -h, --help                Show help and exit 0
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"

OUT="${REPO_ROOT}/reports/receipts/cyber_llama_loop_ab_bench_v7.jsonl"
STAGING_DIR="/tmp/opencode/r80/out"
SERVER_BIN="/tmp/opencode/r45/build/bin/llama-server"
BENCH_BIN="${REPO_ROOT}/build/live_local_bench"
MODELS_BASE="${CYBER_LLAMA_MODELS_DIR:-${HOME}/.lmstudio/models/lmstudio-community}"
MODELS_CSV="lfm2.5-1.2b,nemotron-3-nano-4b,rnj-1,gemma-4-e4b,qwen3.5-9b"
MAX_TASKS=8
TIMEOUT_SEC=90
MODEL_TIMEOUT_SEC=1200
PORT_BASE=18400
DEV_MODE=0
VERIFY_ONLY=0

LOOP_MODE_NUM=2
LOOP_PASSES=2
LOOP_ALPHA=0.35
LOOP_GAMMA=0.65
LOOP_NORM_MATCH=1
CTX_OVERRIDE="${CYBER_LLAMA_BENCH_CTX:-}"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }
is_pos_int() { [[ "${1:-}" =~ ^[1-9][0-9]*$ ]]; }
require_val() { if [[ $# -lt 2 || -z "${2:-}" || "${2}" == --* ]]; then die "missing value for ${1}"; fi; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --models) require_val "$@"; MODELS_CSV="$2"; shift 2 ;;
        --models=*) MODELS_CSV="${1#*=}"; shift ;;
        --max-tasks) require_val "$@"; MAX_TASKS="$2"; shift 2 ;;
        --max-tasks=*) MAX_TASKS="${1#*=}"; shift ;;
        --timeout-sec) require_val "$@"; TIMEOUT_SEC="$2"; shift 2 ;;
        --timeout-sec=*) TIMEOUT_SEC="${1#*=}"; shift ;;
        --model-timeout-sec) require_val "$@"; MODEL_TIMEOUT_SEC="$2"; shift 2 ;;
        --model-timeout-sec=*) MODEL_TIMEOUT_SEC="${1#*=}"; shift ;;
        --out) require_val "$@"; OUT="$2"; shift 2 ;;
        --out=*) OUT="${1#*=}"; shift ;;
        --staging-dir) require_val "$@"; STAGING_DIR="$2"; shift 2 ;;
        --staging-dir=*) STAGING_DIR="${1#*=}"; shift ;;
        --server-bin) require_val "$@"; SERVER_BIN="$2"; shift 2 ;;
        --server-bin=*) SERVER_BIN="${1#*=}"; shift ;;
        --bench-bin) require_val "$@"; BENCH_BIN="$2"; shift 2 ;;
        --bench-bin=*) BENCH_BIN="${1#*=}"; shift ;;
        --port-base) require_val "$@"; PORT_BASE="$2"; shift 2 ;;
        --port-base=*) PORT_BASE="${1#*=}"; shift ;;
        --dev-mode) DEV_MODE=1; shift ;;
        --verify-only) VERIFY_ONLY=1; shift ;;
        -h|--help)
            awk 'NR==1{next} /^set -euo/{exit} {sub(/^# ?/,""); print}' "$0"
            exit 0
            ;;
        *) die "unknown argument: $1 (try --help)" ;;
    esac
done

is_pos_int "${MAX_TASKS}" || die "invalid --max-tasks: ${MAX_TASKS}"
is_pos_int "${TIMEOUT_SEC}" || die "invalid --timeout-sec: ${TIMEOUT_SEC}"
is_pos_int "${MODEL_TIMEOUT_SEC}" || die "invalid --model-timeout-sec: ${MODEL_TIMEOUT_SEC}"
is_pos_int "${PORT_BASE}" && (( PORT_BASE >= 1024 && PORT_BASE <= 65500 )) || die "invalid --port-base: ${PORT_BASE}"

mkdir -p "${STAGING_DIR}/status" "${STAGING_DIR}/logs"
PY_SCRIPT="${STAGING_DIR}/finalize_v7.py"
cat > "${PY_SCRIPT}" <<'PY'
import hashlib, json, os, re, sys, time
from collections import Counter

SCHEMA = "cyber_llama_loop_ab_bench_v7/v1"
CANON_DESC = "json sort_keys=true separators=(',',':') ensure_ascii=false over row without receipt_sha256"
RAW_SHA_RE = re.compile(r',("receipt_sha256":"([0-9a-f]{64})")\}$')
SECRET_RE = re.compile(r'(sk-[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._-]{16,}|api[_-]?key["\']?\s*[:=]\s*["\'][A-Za-z0-9._-]{12,})', re.IGNORECASE)

def canon_sha(row):
    payload = {k: v for k, v in row.items() if k != "receipt_sha256"}
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()

def seal_row(row):
    row = dict(row)
    row.pop("receipt_sha256", None)
    row["hash_canonicalization"] = CANON_DESC
    canon = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    row["receipt_sha256"] = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    return row

def json_line(row):
    return json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def verify_final_file(path):
    rows = []
    errors = []
    with open(path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except Exception as exc:
                errors.append(f"line {lineno}: invalid JSON: {exc}")
                continue
            if obj.get("schema") != SCHEMA:
                errors.append(f"line {lineno}: bad schema {obj.get('schema')!r}")
            got = obj.get("receipt_sha256")
            if got != canon_sha(obj):
                errors.append(f"line {lineno}: canonical sha mismatch")
            if obj.get("server_label") != "cyber_llama":
                errors.append(f"line {lineno}: server_label != cyber_llama")
            lc = obj.get("loop_config")
            if not isinstance(lc, dict) or lc.get("mode") != 2 or lc.get("passes") != 2:
                errors.append(f"line {lineno}: loop_config missing/wrong mode/passes")
            rows.append(obj)
    metas = [r for r in rows if r.get("row_kind") == "metadata"]
    if len(metas) != 1:
        errors.append(f"expected 1 metadata row, found {len(metas)}")
    for r in rows:
        if r.get("row_kind") == "summary":
            model = r.get("model")
            results = [x for x in rows if x.get("row_kind") == "ab_result" and x.get("model") == model]
            if r.get("observed_result_rows") != len(results):
                errors.append(f"summary model={model}: observed_result_rows mismatch ({r.get('observed_result_rows')} != {len(results)})")
            for cond, prefix in (("baseline_naive", "baseline"), ("cyber_harness_enhanced", "enhanced")):
                crows = [x for x in results if x.get("condition") == cond]
                ok = [x for x in crows if x.get("status") == "OK"]
                nod = [x for x in crows if x.get("status") != "OK"]
                pas = [x for x in crows if x.get("pass") == 1]
                if r.get(prefix + "_pass") is not None:
                    if r.get(prefix + "_pass") != len(pas):
                        errors.append(f"summary model={model}: {prefix}_pass mismatch")
                    if r.get(prefix + "_rows") != len(crows):
                        errors.append(f"summary model={model}: {prefix}_rows mismatch")
                    if r.get(prefix + "_ok") != len(ok):
                        errors.append(f"summary model={model}: {prefix}_ok mismatch")
                    if r.get(prefix + "_nodata") != len(nod):
                        errors.append(f"summary model={model}: {prefix}_nodata mismatch")
    if errors:
        for e in errors[:30]:
            print(f"VERIFY-FAIL: {e}", file=sys.stderr)
        return 4
    print(f"VERIFY-OK: rows={len(rows)} metadata=1 summaries={sum(1 for r in rows if r.get('row_kind')=='summary')} results={sum(1 for r in rows if r.get('row_kind')=='ab_result')} all canonical self-hashes valid")
    return 0

def main():
    if len(sys.argv) < 3:
        raise SystemExit("usage: finalize_v7.py <out> <staging> [--verify-only]")
    out, staging = sys.argv[1], sys.argv[2]
    verify_only = "--verify-only" in sys.argv[3:]
    if verify_only:
        if not os.path.isfile(out):
            print(f"VERIFY-FAIL: missing {out}", file=sys.stderr)
            raise SystemExit(4)
        raise SystemExit(verify_final_file(out))

    cfg = json.load(open(os.path.join(staging, "run_config.json"), "r", encoding="utf-8"))
    loop_cfg = cfg["loop_config"]
    meta = {
        "schema": SCHEMA,
        "suite": "cyber_llama_loop_ab_bench_v7",
        "row_kind": "metadata",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "server_label": "cyber_llama",
        "loop_config": loop_cfg,
        "server_env_sanitized": cfg["server_env_sanitized"],
        "provenance": cfg["provenance"],
        "bench_config": cfg["bench_config"],
        "paired_ab_conditions": ["baseline_naive", "cyber_harness_enhanced"],
        "models": cfg["models"],
        "row_schema": {
            "row_kind": ["metadata", "summary", "ab_result"],
            "ab_result_fields": "fields copied from live_local_bench --suite cyber_llama plus schema, row_kind, loop_config, source_receipt_sha256",
        },
        "hash_alg": "sha256",
        "hash_canonicalization": CANON_DESC,
        "status": "NODATA:all-models-timeout-no-ab-rows" if not all_statuses_ok else "OBSERVED:ab-rows-present",
        "k1_control": {
            "kind": "matched_k1_loop_control",
            "in_row": False,
            "receipt_ref": "reports/receipts/cyber_llama_loop_5gguf_loop_matched.jsonl",
            "status": "NODATA:no-in-row-k1-control-in-this-receipt",
            "note": "K=1 paired control is in the companion matched-control receipt; this receipt records NODATA-only timeout coverage",
        },
    }
    out_rows = [seal_row(meta)]
    all_statuses_ok = True
    for m in cfg["models"]:
        key = m["key"]
        status_path = os.path.join(staging, "status", key + ".json")
        if not os.path.isfile(status_path):
            st = {
                "model": key,
                "model_path": m["path"],
                "model_sha256": "NODATA:status-missing",
                "model_size_bytes": None,
                "status": "NODATA:model-run-not-attempted",
                "elapsed_ms": 0,
                "bench_rc": None,
                "server_exit_rc": None,
                "raw_receipt_path": None,
                "error_tail": "status record missing",
            }
        else:
            st = json.load(open(status_path, "r", encoding="utf-8"))
        status = st.get("status", "NODATA:unknown")
        raw_rows = []
        raw_error = None
        if status == "OK":
            raw_path = st.get("raw_receipt_path")
            if not raw_path or not os.path.isfile(raw_path):
                raw_error = f"raw receipt missing: {raw_path}"
            else:
                lines = [ln for ln in open(raw_path, "r", encoding="utf-8").read().splitlines() if ln.strip()]
                for idx, line in enumerate(lines, 1):
                    msha = RAW_SHA_RE.search(line)
                    if not msha:
                        raw_error = f"raw row {idx} missing trailing receipt_sha256"
                        break
                    expected = msha.group(2)
                    payload = (line[:msha.start()] + "}").encode("utf-8")
                    actual = hashlib.sha256(payload).hexdigest()
                    if actual != expected:
                        raw_error = f"raw row {idx} raw SHA mismatch"
                        break
                    try:
                        obj = json.loads(line)
                    except Exception as exc:
                        raw_error = f"raw row {idx} invalid JSON: {exc}"
                        break
                    if obj.get("server_label") != "cyber_llama":
                        raw_error = f"raw row {idx} server_label != cyber_llama"
                        break
                    if obj.get("model") != key:
                        raw_error = f"raw row {idx} model mismatch: {obj.get('model')}"
                        break
                    if obj.get("condition") not in ("baseline_naive", "cyber_harness_enhanced"):
                        raw_error = f"raw row {idx} invalid condition: {obj.get('condition')}"
                        break
                    if obj.get("pass") not in (0, 1):
                        raw_error = f"raw row {idx} invalid pass: {obj.get('pass')}"
                        break
                    if not isinstance(obj.get("status"), str) or not obj.get("status"):
                        raw_error = f"raw row {idx} missing status"
                        break
                    raw_rows.append(obj)
                if raw_error is None and len(raw_rows) != 2 * int(cfg["bench_config"]["max_tasks"]):
                    raw_error = f"expected {2 * int(cfg['bench_config']['max_tasks'])} rows, found {len(raw_rows)}"
                if raw_error is not None:
                    del raw_rows[:]
        if raw_error is not None:
            status = "NODATA:raw-validation-failed"
            st["error_tail"] = raw_error
        if status != "OK":
            all_statuses_ok = False

        timed = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if status == "OK":
            by_cond = {c: [r for r in raw_rows if r.get("condition") == c] for c in ("baseline_naive", "cyber_harness_enhanced")}
            summary = {
                "schema": SCHEMA,
                "suite": "cyber_llama_loop_ab_bench_v7",
                "row_kind": "summary",
                "timestamp_utc": timed,
                "server_label": "cyber_llama",
                "loop_config": loop_cfg,
                "model": key,
                "model_path": st.get("model_path", m["path"]),
                "model_sha256": st.get("model_sha256", "NODATA:model-sha-unmeasured"),
                "model_size_bytes": st.get("model_size_bytes"),
                "status": "OK",
                "expected_tasks": int(cfg["bench_config"]["max_tasks"]),
                "observed_result_rows": len(raw_rows),
                "baseline_pass": sum(1 for r in by_cond["baseline_naive"] if r.get("pass") == 1),
                "baseline_rows": len(by_cond["baseline_naive"]),
                "baseline_ok": sum(1 for r in by_cond["baseline_naive"] if r.get("status") == "OK"),
                "baseline_nodata": sum(1 for r in by_cond["baseline_naive"] if r.get("status") != "OK"),
                "enhanced_pass": sum(1 for r in by_cond["cyber_harness_enhanced"] if r.get("pass") == 1),
                "enhanced_rows": len(by_cond["cyber_harness_enhanced"]),
                "enhanced_ok": sum(1 for r in by_cond["cyber_harness_enhanced"] if r.get("status") == "OK"),
                "enhanced_nodata": sum(1 for r in by_cond["cyber_harness_enhanced"] if r.get("status") != "OK"),
                "nodata_statuses": dict(Counter(r.get("status") for r in raw_rows if r.get("status") != "OK")),
                "elapsed_ms": st.get("elapsed_ms", 0),
                "server_exit_rc": st.get("server_exit_rc"),
            }
            if summary["baseline_nodata"] or summary["enhanced_nodata"]:
                all_statuses_ok = False
            out_rows.append(seal_row(summary))
            for r in raw_rows:
                src_sha = r.get("receipt_sha256")
                rr = {k: v for k, v in r.items() if k != "receipt_sha256"}
                rr.update({
                    "schema": SCHEMA,
                    "row_kind": "ab_result",
                    "loop_config": loop_cfg,
                    "source_receipt_sha256": src_sha,
                })
                out_rows.append(seal_row(rr))
        else:
            all_statuses_ok = False
            summary = {
                "schema": SCHEMA,
                "suite": "cyber_llama_loop_ab_bench_v7",
                "row_kind": "summary",
                "timestamp_utc": timed,
                "server_label": "cyber_llama",
                "loop_config": loop_cfg,
                "model": key,
                "model_path": st.get("model_path", m["path"]),
                "model_sha256": st.get("model_sha256", "NODATA:model-sha-unmeasured"),
                "model_size_bytes": st.get("model_size_bytes"),
                "status": status,
                "expected_tasks": int(cfg["bench_config"]["max_tasks"]),
                "observed_result_rows": 0,
                "baseline_pass": None,
                "baseline_rows": 0,
                "baseline_ok": 0,
                "baseline_nodata": None,
                "enhanced_pass": None,
                "enhanced_rows": 0,
                "enhanced_ok": 0,
                "enhanced_nodata": None,
                "nodata_statuses": {},
                "elapsed_ms": st.get("elapsed_ms", 0),
                "bench_rc": st.get("bench_rc"),
                "server_exit_rc": st.get("server_exit_rc"),
                "error_tail": st.get("error_tail"),
            }
            out_rows.append(seal_row(summary))

    # Secret/huge-payload guard before writing.
    joined = "\n".join(json_line(r) for r in out_rows)
    if SECRET_RE.search(joined):
        print("ERROR: potential secret pattern detected in receipt; refusing to write", file=sys.stderr)
        raise SystemExit(5)
    if len(joined.encode("utf-8")) > 5 * 1024 * 1024:
        print("ERROR: receipt exceeds 5 MiB guard; refusing to write", file=sys.stderr)
        raise SystemExit(5)

    tmp = out + ".tmp." + str(os.getpid())
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    with open(tmp, "w", encoding="utf-8") as f:
        for r in out_rows:
            f.write(json_line(r) + "\n")
    rc = verify_final_file(tmp)
    if rc != 0:
        os.unlink(tmp)
        raise SystemExit(rc)
    os.replace(tmp, out)
    print(f"WROTE {out} rows={len(out_rows)}")
    for r in out_rows:
        if r.get("row_kind") == "summary":
            print(f"SUMMARY model={r['model']} status={r['status']} baseline_pass={r.get('baseline_pass')}/{r.get('baseline_rows')} baseline_nodata={r.get('baseline_nodata')} enhanced_pass={r.get('enhanced_pass')}/{r.get('enhanced_rows')} enhanced_nodata={r.get('enhanced_nodata')} elapsed_ms={r.get('elapsed_ms')}")
    raise SystemExit(0 if all_statuses_ok else 3)

if __name__ == "__main__":
    main()
PY

if (( VERIFY_ONLY == 1 )); then
    set +e
    python3 "${PY_SCRIPT}" "${OUT}" "${STAGING_DIR}" --verify-only
    vrc=$?
    set -e
    exit "${vrc}"
fi

# Resolve model specs (same five local GGUFs as the 5-model runner).
resolve_model_spec() {
    case "$1" in
        lfm2.5-1.2b)      printf '%s|%s\n' "LFM2.5-1.2B-Instruct-GGUF/LFM2.5-1.2B-Instruct-Q8_0.gguf" "65536" ;;
        nemotron-3-nano-4b) printf '%s|%s\n' "NVIDIA-Nemotron-3-Nano-4B-GGUF/NVIDIA-Nemotron-3-Nano-4B-Q8_0.gguf" "65536" ;;
        rnj-1)            printf '%s|%s\n' "rnj-1-instruct-GGUF/rnj-1-instruct-Q4_K_M.gguf" "16384" ;;
        gemma-4-e4b)      printf '%s|%s\n' "gemma-4-E4B-it-GGUF/gemma-4-E4B-it-Q4_K_M.gguf" "8192" ;;
        qwen3.5-9b)       printf '%s|%s\n' "Qwen3.5-9B-GGUF/Qwen3.5-9B-Q4_K_M.gguf" "4096" ;;
        *) die "unknown model key '$1' (allowed: lfm2.5-1.2b,nemotron-3-nano-4b,rnj-1,gemma-4-e4b,qwen3.5-9b)" ;;
    esac
}

IFS=',' read -r -a RAW_MODELS <<< "${MODELS_CSV}"
MODEL_KEYS=()
MODEL_PATHS=()
MODEL_CTXS=()
for raw in "${RAW_MODELS[@]}"; do
    key="$(printf '%s' "${raw}" | awk '{$1=$1; print}')"
    [[ -n "${key}" ]] || continue
    (resolve_model_spec "${key}") >/dev/null
    IFS='|' read -r rel ctx <<< "$(resolve_model_spec "${key}")"
    MODEL_KEYS+=("${key}")
    MODEL_PATHS+=("${MODELS_BASE}/${rel}")
    if [[ -n "${CTX_OVERRIDE}" ]]; then MODEL_CTXS+=("${CTX_OVERRIDE}"); else MODEL_CTXS+=("${ctx}"); fi
done
(( ${#MODEL_KEYS[@]} > 0 )) || die "no valid models selected from --models '${MODELS_CSV}'"

# Quiet-hours gate (21:00-09:00 local) unless --dev-mode.
LOCAL_HOUR_NUM=$((10#$(date +%H)))
if (( DEV_MODE == 1 )); then
    export CYBER_LLAMA_DEV_MODE=1
fi
if (( DEV_MODE == 0 && (LOCAL_HOUR_NUM >= 21 || LOCAL_HOUR_NUM < 9) )); then
    printf 'REFUSED: local hour %s:xx is inside RX 6600 quiet hours (21:00-09:00). Pass --dev-mode.\n' "$(date +%H)" >&2
    exit 3
fi

[[ -x "${SERVER_BIN}" ]] || die "llama-server not executable: ${SERVER_BIN}"
[[ -x "${BENCH_BIN}" ]] || die "bench binary not executable: ${BENCH_BIN}"
SERVER_BIN_REAL="$(readlink -f "${SERVER_BIN}")"
BIN_DIR="$(dirname -- "${SERVER_BIN_REAL}")"
LIB_LLAMA="${BIN_DIR}/libllama.so"
[[ -f "${LIB_LLAMA}" ]] || die "libllama.so not found beside server: ${LIB_LLAMA}"
LIB_REAL="$(readlink -f "${LIB_LLAMA}")"
BENCH_BIN_REAL="$(readlink -f "${BENCH_BIN}")"

sha256_file() {
    local f="$1"
    if [[ -f "$f" ]]; then sha256sum -- "$f" | awk '{print $1}'; else printf 'NODATA:file-missing'; fi
}
SERVER_BIN_SHA="$(sha256_file "${SERVER_BIN_REAL}")"
LIB_SHA="$(sha256_file "${LIB_REAL}")"
BENCH_BIN_SHA="$(sha256_file "${BENCH_BIN_REAL}")"

set +e
SERVER_VERSION_RAW="$(LD_LIBRARY_PATH="${BIN_DIR}" timeout 10 "${SERVER_BIN_REAL}" --version 2>&1)"
SV_RC=$?
set -e
if [[ "${SV_RC}" -eq 0 && -n "${SERVER_VERSION_RAW}" ]]; then
    SERVER_VERSION="$(printf '%s' "${SERVER_VERSION_RAW}" | tr '\n' ' ' | sed 's/  */ /g; s/^ //; s/ $//')"
else
    SERVER_VERSION="NODATA:server-version-probe-rc-${SV_RC}"
fi
set +e
ABI_VER="$(LD_LIBRARY_PATH="${BIN_DIR}" python3 - "${LIB_REAL}" <<'PY' 2>/dev/null
import ctypes, sys
lib = ctypes.CDLL(sys.argv[1])
lib.cyber_llama_ext_abi_version.restype = ctypes.c_int32
print(int(lib.cyber_llama_ext_abi_version()))
PY
)"
ABI_RC=$?
set -e
if [[ "${ABI_RC}" -ne 0 || -z "${ABI_VER}" ]]; then ABI_VER="NODATA:abi-probe-failed"; fi
SYM_COUNT="$(nm -D --defined-only "${LIB_REAL}" 2>/dev/null | awk '$3 ~ /^cyber_llama_/{c++} END{print c+0}')"
TOTAL_SYMS="$(nm -D --defined-only "${LIB_REAL}" 2>/dev/null | wc -l | tr -d ' ')"

CC_DIR="/home/mike/Documents/Github/cyber-llama"
CC_HEAD="NODATA:no-git"
CC_DIRTY=0
if git -C "${CC_DIR}" rev-parse HEAD >/dev/null 2>&1; then
    CC_HEAD="$(git -C "${CC_DIR}" rev-parse HEAD)"
    DIRTY_N="$(git -C "${CC_DIR}" status --porcelain --untracked-files=no 2>/dev/null | wc -l | tr -d ' ')"
    if (( DIRTY_N > 0 )); then CC_DIRTY=1; fi
fi
mtime_utc() { if [[ -f "$1" ]]; then date -u -d "@$(stat -c %Y "$1")" +%Y-%m-%dT%H:%M:%SZ; else printf 'NODATA:file-missing'; fi; }
mtime_epoch() { if [[ -f "$1" ]]; then stat -c %Y "$1"; else printf '0'; fi; }
MF_LIB="$(mtime_utc "${LIB_REAL}")"
MF_BIN="$(mtime_utc "${SERVER_BIN_REAL}")"
MF_GRAPH="$(mtime_utc "${CC_DIR}/src/llama-graph.cpp")"
MF_CTX="$(mtime_utc "${CC_DIR}/src/llama-context.cpp")"
MF_SRV="$(mtime_utc "${CC_DIR}/tools/server/server-context.cpp")"
E_LIB="$(mtime_epoch "${LIB_REAL}")"
E_BIN="$(mtime_epoch "${SERVER_BIN_REAL}")"
E_GRAPH="$(mtime_epoch "${CC_DIR}/src/llama-graph.cpp")"
E_CTX="$(mtime_epoch "${CC_DIR}/src/llama-context.cpp")"
E_SRV="$(mtime_epoch "${CC_DIR}/tools/server/server-context.cpp")"
LIB_NEWER=0; (( E_LIB >= E_GRAPH && E_LIB >= E_CTX )) && LIB_NEWER=1
BIN_NEWER=0; (( E_BIN >= E_LIB && E_BIN >= E_SRV )) && BIN_NEWER=1

MODELS_JSON="$("${PYTHON:-python3}" - "${MODEL_KEYS[@]}" -- "${MODEL_PATHS[@]}" -- "${MODEL_CTXS[@]}" <<'PY'
import json, sys
a = sys.argv[1:]
i1 = a.index("--"); i2 = a.index("--", i1 + 1)
keys, paths, ctxs = a[:i1], a[i1+1:i2], a[i2+1:]
print(json.dumps([{"key": k, "path": p, "ctx_size": int(c)} for k, p, c in zip(keys, paths, ctxs)], separators=(",", ":")))
PY
)"

export R80_SERVER_BIN_PATH="${SERVER_BIN_REAL}"
export R80_SERVER_BIN_SHA="${SERVER_BIN_SHA}"
export R80_SERVER_VERSION="${SERVER_VERSION}"
export R80_LIB_PATH="${LIB_REAL}"
export R80_LIB_SHA="${LIB_SHA}"
export R80_LIB_ABI="${ABI_VER}"
export R80_LIB_SYM="${SYM_COUNT}"
export R80_LIB_TOTAL_SYMS="${TOTAL_SYMS}"
export R80_BENCH_BIN_PATH="${BENCH_BIN_REAL}"
export R80_BENCH_BIN_SHA="${BENCH_BIN_SHA}"
export R80_CC_HEAD="${CC_HEAD}"
export R80_CC_DIRTY="${CC_DIRTY}"
export R80_MF_LIB="${MF_LIB}"
export R80_MF_BIN="${MF_BIN}"
export R80_MF_GRAPH="${MF_GRAPH}"
export R80_MF_CTX="${MF_CTX}"
export R80_MF_SRV="${MF_SRV}"
export R80_LIB_NEWER="${LIB_NEWER}"
export R80_BIN_NEWER="${BIN_NEWER}"
export R80_MAX_TASKS="${MAX_TASKS}"
export R80_TIMEOUT_SEC="${TIMEOUT_SEC}"
export R80_MODEL_TIMEOUT_SEC="${MODEL_TIMEOUT_SEC}"
export R80_DEV_MODE="${DEV_MODE}"
export R80_MODELS_JSON="${MODELS_JSON}"

python3 - "${STAGING_DIR}/run_config.json" <<'PY'
import json, os, sys, time
E = os.environ
def i(k, d=0):
    try: return int(E.get(k, str(d)))
    except ValueError: return d
server_env = {
    "PATH": E.get("PATH", ""),
    "HOME": E.get("HOME", ""),
    "TMPDIR": E.get("TMPDIR", "/tmp/opencode/r80"),
    "LANG": "C",
    "LC_ALL": "C",
    "LD_LIBRARY_PATH": os.path.dirname(E["R80_LIB_PATH"]),
    "GGML_VK_VISIBLE_DEVICES": "0",
    "CYBER_LLAMA_DEV_MODE": "1",
    "CYBER_LLAMA_LOOP_MODE": "2",
    "CYBER_LLAMA_LOOP_PASSES": "2",
    "CYBER_LLAMA_LOOP_ALPHA": "0.35",
    "CYBER_LLAMA_LOOP_GAMMA": "0.65",
    "CYBER_LLAMA_LOOP_NORM_MATCH": "1",
}
for k in ("XDG_RUNTIME_DIR", "VK_ICD_FILENAMES", "VK_DRIVER_FILES"):
    if E.get(k):
        server_env[k] = E[k]
cfg = {
    "schema": "cyber_llama_loop_ab_bench_v7/v1",
    "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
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
            "CYBER_LLAMA_DEV_MODE": "1",
        },
    },
    "server_env_sanitized": server_env,
    "provenance": {
        "server_bin_path": E["R80_SERVER_BIN_PATH"],
        "server_bin_sha256": E["R80_SERVER_BIN_SHA"],
        "server_version": E["R80_SERVER_VERSION"],
        "libllama_path": E["R80_LIB_PATH"],
        "libllama_sha256": E["R80_LIB_SHA"],
        "libllama_abi_version": int(E["R80_LIB_ABI"]) if E["R80_LIB_ABI"].isdigit() else E["R80_LIB_ABI"],
        "libllama_cyber_symbol_count": i("R80_LIB_SYM"),
        "libllama_exported_symbol_count": i("R80_LIB_TOTAL_SYMS"),
        "bench_bin_path": E["R80_BENCH_BIN_PATH"],
        "bench_bin_sha256": E["R80_BENCH_BIN_SHA"],
        "source_build": {
            "cyber_llama_git_head": E["R80_CC_HEAD"],
            "cyber_llama_worktree_dirty": E["R80_CC_DIRTY"] == "1",
            "libllama_mtime_utc": E["R80_MF_LIB"],
            "server_bin_mtime_utc": E["R80_MF_BIN"],
            "llama_graph_cpp_mtime_utc": E["R80_MF_GRAPH"],
            "llama_context_cpp_mtime_utc": E["R80_MF_CTX"],
            "server_context_cpp_mtime_utc": E["R80_MF_SRV"],
            "lib_newer_than_loop_sources": E["R80_LIB_NEWER"] == "1",
            "server_newer_than_lib_and_server_source": E["R80_BIN_NEWER"] == "1",
        },
    },
    "bench_config": {
        "max_tasks": i("R80_MAX_TASKS"),
        "timeout_sec": i("R80_TIMEOUT_SEC"),
        "model_timeout_sec": i("R80_MODEL_TIMEOUT_SEC"),
        "dev_mode": E["R80_DEV_MODE"] == "1",
        "quiet_hours_policy": "dev-mode override (CYBER_LLAMA_DEV_MODE=1)" if E["R80_DEV_MODE"] == "1" else "normal gate",
        "network_scope": "loopback-only (127.0.0.1); no external network used",
        "paired_ab_conditions": ["baseline_naive", "cyber_harness_enhanced"],
    },
    "models": json.loads(E["R80_MODELS_JSON"]),
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(cfg, f, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
PY

SERVER_PID=""
BENCH_PID=""
SERVER_EXIT_RC=0

stop_server() {
    local pid="${1:-}"
    SERVER_EXIT_RC=0
    [[ -n "${pid}" ]] || return 0
    if kill -0 "${pid}" 2>/dev/null; then
        kill -TERM "${pid}" 2>/dev/null || true
        local i
        for i in $(seq 1 20); do kill -0 "${pid}" 2>/dev/null || break; sleep 0.25; done
        if kill -0 "${pid}" 2>/dev/null; then kill -KILL "${pid}" 2>/dev/null || true; fi
    fi
    set +e
    wait "${pid}" 2>/dev/null
    SERVER_EXIT_RC=$?
    set -e
}
cleanup() {
    if [[ -n "${BENCH_PID:-}" ]]; then kill -TERM "${BENCH_PID}" 2>/dev/null || true; fi
    if [[ -n "${SERVER_PID:-}" ]]; then stop_server "${SERVER_PID}"; SERVER_PID=""; fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

pick_port() {
    local base="$1" off p
    for off in $(seq 0 50); do
        p=$((base + off))
        if python3 -c "import socket,sys; s=socket.socket(); s.bind(('127.0.0.1', int(sys.argv[1]))); s.close()" "${p}" 2>/dev/null; then
            printf '%s' "${p}"; return 0
        fi
    done
    return 1
}

printf '=== cyber-llama loop v7 paired A/B bench ===\n'
printf 'server : %s (sha=%s)\n' "${SERVER_BIN_REAL}" "${SERVER_BIN_SHA}"
printf 'lib    : %s (sha=%s abi=%s symbols=%s/%s)\n' "${LIB_REAL}" "${LIB_SHA}" "${ABI_VER}" "${SYM_COUNT}" "${TOTAL_SYMS}"
printf 'bench  : %s (sha=%s)\n' "${BENCH_BIN_REAL}" "${BENCH_BIN_SHA}"
printf 'loop   : mode=%s passes=%s alpha=%s gamma=%s norm_match=%s dev_mode=%s\n' "${LOOP_MODE_NUM}" "${LOOP_PASSES}" "${LOOP_ALPHA}" "${LOOP_GAMMA}" "${LOOP_NORM_MATCH}" "${DEV_MODE}"
printf 'config : max_tasks=%s timeout_sec=%s model_timeout_sec=%s staging=%s out=%s\n' "${MAX_TASKS}" "${TIMEOUT_SEC}" "${MODEL_TIMEOUT_SEC}" "${STAGING_DIR}" "${OUT}"
printf 'models : %s\n' "${MODEL_KEYS[*]}"

for idx in "${!MODEL_KEYS[@]}"; do
    key="${MODEL_KEYS[$idx]}"
    mpath="${MODEL_PATHS[$idx]}"
    ctx="${MODEL_CTXS[$idx]}"
    stage="${STAGING_DIR}/${key}"
    mkdir -p "${stage}"
    rm -f "${stage}/lmstudio_ab_bench.jsonl"
    log="${STAGING_DIR}/logs/${key}.server.log"
    bench_log="${STAGING_DIR}/logs/${key}.bench.log"
    status_json="${STAGING_DIR}/status/${key}.json"
    printf '\n>>> Model: %s (ctx=%s path=%s)\n' "${key}" "${ctx}" "${mpath}"

    msize=""
    msha="NODATA:model-not-found"
    if [[ -f "${mpath}" ]]; then
        msize="$(stat -c %s "${mpath}")"
        set +e
        msha_line="$(timeout 180s sha256sum -- "${mpath}" 2>/dev/null)"
        hrc=$?
        set -e
        if [[ "${hrc}" -eq 0 && -n "${msha_line}" ]]; then msha="${msha_line%% *}"; else msha="NODATA:model-sha-failed-rc-${hrc}"; fi
    fi

    status="NODATA:unknown"
    bench_rc=""
    server_exit_rc=""
    elapsed_ms=0
    port=""
    error_tail=""
    raw_path=""
    server_args_json="[]"

    if [[ ! -f "${mpath}" ]]; then
        status="NODATA:model-not-found"
    else
        if ! port="$(pick_port "${PORT_BASE}")"; then
            status="NODATA:no-free-loopback-port"
        else
            start_ms="$(date +%s%3N)"
            deadline_ms=$((start_ms + MODEL_TIMEOUT_SEC * 1000))
            ENV_ARGS=(
                "PATH=${PATH}"
                "HOME=${HOME}"
                "TMPDIR=${TMPDIR:-/tmp/opencode/r80}"
                "LANG=C" "LC_ALL=C"
                "LD_LIBRARY_PATH=${BIN_DIR}"
                "GGML_VK_VISIBLE_DEVICES=0"
                "CYBER_LLAMA_DEV_MODE=1"
                "CYBER_LLAMA_LOOP_MODE=2"
                "CYBER_LLAMA_LOOP_PASSES=2"
                "CYBER_LLAMA_LOOP_ALPHA=0.35"
                "CYBER_LLAMA_LOOP_GAMMA=0.65"
                "CYBER_LLAMA_LOOP_NORM_MATCH=1"
            )
            [[ -n "${XDG_RUNTIME_DIR:-}" ]] && ENV_ARGS+=("XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR}")
            [[ -n "${VK_ICD_FILENAMES:-}" ]] && ENV_ARGS+=("VK_ICD_FILENAMES=${VK_ICD_FILENAMES}")
            [[ -n "${VK_DRIVER_FILES:-}" ]] && ENV_ARGS+=("VK_DRIVER_FILES=${VK_DRIVER_FILES}")
            SRV_ARGS=(
                "${SERVER_BIN_REAL}" -m "${mpath}"
                -fa on --kv-unified -cb --cache-type-k q8_0 --cache-type-v q8_0
                -ngl 99 -t 4 -tb 8 -b 512 -ub 512 --parallel 1
                -c "${ctx}" --host 127.0.0.1 --port "${port}" --metrics
            )
            server_args_json="$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:], separators=(",", ":")))' "${SRV_ARGS[@]}")"
            env -i "${ENV_ARGS[@]}" "${SRV_ARGS[@]}" </dev/null >"${log}" 2>&1 &
            SERVER_PID=$!
            ready=0; exited=0
            while :; do
                if curl -sf --max-time 2 "http://127.0.0.1:${port}/health" >/dev/null 2>&1; then ready=1; break; fi
                if ! kill -0 "${SERVER_PID}" 2>/dev/null; then exited=1; break; fi
                now_ms="$(date +%s%3N)"
                if (( now_ms >= deadline_ms )); then break; fi
                sleep 0.5
            done
            if (( ready == 1 )); then
                printf '    server healthy pid=%s port=%s\n' "${SERVER_PID}" "${port}"
                now_ms="$(date +%s%3N)"
                remaining_ms=$((deadline_ms - now_ms))
                if (( remaining_ms <= 1000 )); then
                    status="NODATA:model-timeout-${MODEL_TIMEOUT_SEC}s"
                    stop_server "${SERVER_PID}"; SERVER_PID=""; server_exit_rc="${SERVER_EXIT_RC}"
                else
                    rem_s=$(( (remaining_ms + 999) / 1000 ))
                    BENCH_ARGS=(
                        "${BENCH_BIN_REAL}" --suite cyber_llama
                        --server-url "http://127.0.0.1:${port}"
                        --server-label cyber_llama
                        --models "${key}"
                        --max-tasks "${MAX_TASKS}"
                        --timeout-sec "${TIMEOUT_SEC}"
                        --llama-lib "${LIB_REAL}"
                        --out-dir "${stage}"
                    )
                    set +e
                    timeout --kill-after=15s "${rem_s}s" "${BENCH_ARGS[@]}" >"${bench_log}" 2>&1 &
                    BENCH_PID=$!
                    wait "${BENCH_PID}"
                    bench_rc=$?
                    BENCH_PID=""
                    set -e
                    stop_server "${SERVER_PID}"; SERVER_PID=""; server_exit_rc="${SERVER_EXIT_RC}"
                    if [[ "${bench_rc}" -eq 124 || "${bench_rc}" -eq 137 ]]; then
                        status="NODATA:model-timeout-${MODEL_TIMEOUT_SEC}s"
                    elif [[ "${bench_rc}" -ne 0 ]]; then
                        status="NODATA:bench-rc-${bench_rc}"
                    elif [[ -s "${stage}/lmstudio_ab_bench.jsonl" ]]; then
                        status="OK"; raw_path="${stage}/lmstudio_ab_bench.jsonl"
                    else
                        status="NODATA:empty-receipt"
                    fi
                    printf '    bench rc=%s status=%s\n' "${bench_rc}" "${status}"
                fi
            elif (( exited == 1 )); then
                set +e
                wait "${SERVER_PID}" 2>/dev/null
                server_exit_rc=$?
                set -e
                SERVER_PID=""
                noda_token="$(grep -oE 'NODATA:[A-Za-z0-9._:-]+' "${log}" 2>/dev/null | head -n 1 || true)"
                if [[ -n "${noda_token}" ]]; then status="${noda_token}"; else status="NODATA:server-exit-rc-${server_exit_rc}"; fi
                printf '    server exited unexpectedly rc=%s status=%s\n' "${server_exit_rc}" "${status}"
            else
                stop_server "${SERVER_PID}"; SERVER_PID=""; server_exit_rc="${SERVER_EXIT_RC}"
                noda_token="$(grep -oE 'NODATA:[A-Za-z0-9._:-]+' "${log}" 2>/dev/null | head -n 1 || true)"
                if [[ -n "${noda_token}" ]]; then status="${noda_token}"; else status="NODATA:server-load-timeout"; fi
                printf '    server load timeout status=%s\n' "${status}"
            fi
            now_ms="$(date +%s%3N)"
            elapsed_ms=$((now_ms - start_ms))
        fi
    fi
    if [[ "${status}" != "OK" ]]; then
        if [[ -s "${log}" ]]; then
            error_tail="$(grep -iE 'NODATA:|error|failed|timeout|abort|out of memory' "${log}" 2>/dev/null | tail -n 3 | tr '\n' ' | ' | cut -c1-600 || true)"
        fi
        if [[ -s "${bench_log:-/dev/null}" ]]; then
            error_tail="${error_tail}$(grep -iE 'NODATA:|error|failed|timeout' "${bench_log}" 2>/dev/null | tail -n 3 | tr '\n' ' | ' | cut -c1-600 || true)"
        fi
    fi
    log_sha="NODATA:no-server-log"
    if [[ -s "${log}" ]]; then log_sha="$(sha256sum "${log}" | awk '{print $1}')"; fi
    export R80_KEY="${key}" R80_MPATH="${mpath}" R80_MSIZE="${msize}" R80_MSHA="${msha}" \
        R80_STATUS="${status}" R80_BENCH_RC="${bench_rc}" R80_SRV_RC="${server_exit_rc}" \
        R80_ELAPSED_MS="${elapsed_ms}" R80_PORT="${port}" R80_ERROR_TAIL="${error_tail}" \
        R80_RAW_PATH="${raw_path}" R80_LOG_SHA="${log_sha}" R80_SERVER_ARGS="${server_args_json}"
    python3 - "${status_json}" <<'PY'
import json, os, sys
E = os.environ
def opt_int(s):
    return int(s) if s and s.lstrip("-").isdigit() else None
obj = {
    "model": E["R80_KEY"], "model_path": E["R80_MPATH"], "model_size_bytes": opt_int(E["R80_MSIZE"]),
    "model_sha256": E["R80_MSHA"], "status": E["R80_STATUS"],
    "bench_rc": opt_int(E["R80_BENCH_RC"]), "server_exit_rc": opt_int(E["R80_SRV_RC"]),
    "elapsed_ms": int(E["R80_ELAPSED_MS"] or "0"), "port": opt_int(E["R80_PORT"]),
    "error_tail": E["R80_ERROR_TAIL"] or None, "raw_receipt_path": E["R80_RAW_PATH"] or None,
    "server_log_sha256": E["R80_LOG_SHA"],
    "server_args": json.loads(E["R80_SERVER_ARGS"]),
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(obj, f, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
PY
    printf '    recorded status=%s elapsed_ms=%s\n' "${status}" "${elapsed_ms}"
done

set +e
python3 "${PY_SCRIPT}" "${OUT}" "${STAGING_DIR}"
frc=$?
set -e
printf '\nFinalize rc=%s out=%s\n' "${frc}" "${OUT}"
exit "${frc}"
