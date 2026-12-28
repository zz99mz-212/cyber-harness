#!/usr/bin/env bash
# test_cyber_llama_receipt_judge.sh - self-tests for the independent cyber-llama
# receipt judge (Plan 46 REQ-CC-17). Fixtures are generated in a temp dir.
#
# Cases: valid legacy pass, valid sorted-canonical pass, single-field tamper
# fail, receipt_sha256 tamper fail, producer==judge fail, plane collision fail,
# untyped NODATA fail, malformed JSON fail, unknown canonicalization
# UNVERIFIABLE (not OK), and missing-python3 wrapper typed NODATA.
set -u

SCRIPT_DIR="$(cd -- "${BASH_SOURCE[0]%/*}" && pwd -P)"
JUDGE="${SCRIPT_DIR}/cyber_llama_receipt_judge.py"
WRAPPER="${SCRIPT_DIR}/cyber_llama_receipt_judge.sh"
BASH_BIN="$(command -v bash)"
PYTHON_BIN="$(command -v python3 || true)"
if [[ -z "${PYTHON_BIN}" ]]; then
    printf 'test_receipt_judge: NODATA:python3-missing\n' >&2
    exit 2
fi

WORK_ROOT="/tmp/opencode/r97"
mkdir -p "${WORK_ROOT}"
TMP="$(mktemp -d "${WORK_ROOT}/judge-test.XXXXXX")"
trap 'rm -rf "${TMP}"' EXIT

PASS=0
FAIL=0
FAILED_CASES=()

# run_case <name> <expected_rc> <expected_regex> <repo-dir> [extra args...]
run_case() {
    local name="$1" expected_rc="$2" expected_re="$3" repo="$4"
    shift 4
    local out rc
    out="$("${PYTHON_BIN}" "${JUDGE}" --repo "${repo}" --no-report "$@" 2>&1)"
    rc=$?
    if ((rc == expected_rc)) && grep -qE -- "${expected_re}" <<<"${out}"; then
        PASS=$((PASS + 1))
        printf 'PASS %-32s rc=%d\n' "${name}" "${rc}"
    else
        FAIL=$((FAIL + 1))
        FAILED_CASES+=("${name}")
        printf 'FAIL %-32s rc=%d (expected %d)\n' "${name}" "${rc}" "${expected_rc}"
        printf '%s\n' "${out}" | sed 's/^/    /' | head -20
    fi
}

# Generate fixtures.
"${PYTHON_BIN}" - "${TMP}" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
CANON = "json sort_keys=true separators=(',',':') ensure_ascii=false over row without receipt_sha256"


def legacy_line(base: dict) -> str:
    payload = json.dumps(base, separators=(",", ":"))
    sha = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return payload[:-1] + ',"receipt_sha256":"' + sha + '"}'


def sorted_line(base: dict) -> str:
    row = dict(base)
    row["hash_canonicalization"] = CANON
    payload = {k: v for k, v in row.items() if k != "receipt_sha256"}
    sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    row["receipt_sha256"] = sha
    return json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def write_repo(name: str, line: str, filename: str = "cyber_llama_fixture.jsonl") -> None:
    receipts = root / name / "reports" / "receipts"
    receipts.mkdir(parents=True, exist_ok=True)
    (receipts / filename).write_text(line + "\n", encoding="utf-8")


base_legacy = {
    "suite": "cyber_llama_fixture",
    "status": "OK",
    "timestamp_utc": "2026-12-22T00:00:00Z",
    "model": "/models/fixture.gguf",
    "metric": 1,
}
valid_legacy = legacy_line(base_legacy)
write_repo("valid_legacy", valid_legacy)

base_sorted = {
    "schema": "cyber_llama_fixture/v1",
    "suite": "cyber_llama_fixture",
    "status": "OK",
    "timestamp_utc": "2026-12-22T00:00:00Z",
    "model_path": "/models/fixture.gguf",
    "metric": 1,
}
valid_sorted = sorted_line(base_sorted)
write_repo("valid_sorted", valid_sorted)

# Single-field tamper: change metric, keep the original receipt_sha256.
write_repo("tamper_field", valid_legacy.replace('"metric":1', '"metric":2'))

# Tamper the receipt_sha256 itself on a sorted row.
obj = json.loads(valid_sorted)
obj["receipt_sha256"] = "0" * 64
write_repo("tamper_sha", json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False))

# Producer == judge.
write_repo(
    "producer_judge",
    legacy_line({**base_legacy, "producer": "cyber_llama_emitter", "judge": "cyber_llama_emitter"}),
)

# Producer plane == judge plane.
write_repo(
    "plane_collision",
    legacy_line({**base_legacy, "producer_plane": "cyber_llama", "judge_plane": "cyber_llama"}),
)

# Untyped NODATA.
write_repo("nodata_untyped", legacy_line({**base_legacy, "status": "NODATA"}))

# Malformed JSON.
write_repo("malformed", "{this is not json")

# Unknown canonicalization: no trailing receipt_sha256, no declaration.
unknown = {
    "suite": "cyber_llama_fixture",
    "receipt_sha256": "1" * 64,
    "status": "OK",
    "timestamp_utc": "2026-12-22T00:00:00Z",
    "model": "/models/fixture.gguf",
}
write_repo("unknown_canon", json.dumps(unknown, separators=(",", ":")))
PY

run_case "valid legacy pass" 0 "VERDICT: OK" "${TMP}/valid_legacy"
run_case "valid sorted pass" 0 "VERDICT: OK" "${TMP}/valid_sorted"
run_case "single-field tamper" 3 "receipt-sha256-tamper" "${TMP}/tamper_field"
run_case "receipt_sha256 tamper" 3 "receipt-sha256-tamper" "${TMP}/tamper_sha"
run_case "producer==judge" 3 "producer-equals-judge" "${TMP}/producer_judge"
run_case "plane collision" 3 "producer-equals-judge" "${TMP}/plane_collision"
run_case "untyped NODATA" 3 "nodata-reason-missing" "${TMP}/nodata_untyped"
run_case "malformed JSON" 3 "invalid-json" "${TMP}/malformed"
run_case "unknown canonicalization" 3 "UNVERIFIABLE" "${TMP}/unknown_canon"

# Wrapper pass-through when python3 exists.
out="$("${WRAPPER}" --repo "${TMP}/valid_legacy" --no-report 2>&1)"
rc=$?
if ((rc == 0)) && grep -q "VERDICT: OK" <<<"${out}"; then
    PASS=$((PASS + 1))
    printf 'PASS %-32s rc=%d\n' "wrapper pass-through" "${rc}"
else
    FAIL=$((FAIL + 1))
    FAILED_CASES+=("wrapper pass-through")
    printf 'FAIL %-32s rc=%d\n%s\n' "wrapper pass-through" "${rc}" "${out}"
fi

# Wrapper with no python3 on PATH must fail closed with typed NODATA.
EMPTY_BIN="${TMP}/emptybin"
mkdir -p "${EMPTY_BIN}"
out="$(PATH="${EMPTY_BIN}" "${BASH_BIN}" "${WRAPPER}" --repo "${TMP}/valid_legacy" --no-report 2>&1)"
rc=$?
if ((rc == 2)) && grep -q "NODATA:python3-missing" <<<"${out}"; then
    PASS=$((PASS + 1))
    printf 'PASS %-32s rc=%d\n' "missing python3 NODATA" "${rc}"
else
    FAIL=$((FAIL + 1))
    FAILED_CASES+=("missing python3 NODATA")
    printf 'FAIL %-32s rc=%d\n%s\n' "missing python3 NODATA" "${rc}" "${out}"
fi

printf '\nRESULT: pass=%d fail=%d\n' "${PASS}" "${FAIL}"
if ((FAIL > 0)); then
    printf 'FAILED: %s\n' "${FAILED_CASES[*]}"
    exit 1
fi
exit 0
