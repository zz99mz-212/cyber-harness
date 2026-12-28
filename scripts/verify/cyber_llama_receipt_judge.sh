#!/usr/bin/env bash
# cyber_llama_receipt_judge.sh - executable wrapper for the independent
# cyber-llama receipt judge (Plan 46 REQ-CC-17 / NEW-SEAM-CC-8).
#
# Fail-closed: when python3 is unavailable it prints a typed NODATA reason,
# optionally writes a typed NODATA report, and exits 2. It never falls back to
# a weaker verifier and never reports OK.
set -u

SCRIPT_DIR="$(cd -- "${BASH_SOURCE[0]%/*}" && pwd -P)"
REPO="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"
JUDGE="${SCRIPT_DIR}/cyber_llama_receipt_judge.py"
REPORT="${REPO}/reports/receipts/cyber_llama_receipt_judge_report.json"
REPORT_EXPLICIT=0
WRITE_REPORT=1

args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    case "${args[i]}" in
        --no-report) WRITE_REPORT=0 ;;
        --report)
            if ((i + 1 < ${#args[@]})); then
                REPORT="${args[i + 1]}"
                REPORT_EXPLICIT=1
            fi
            ;;
        --report=*)
            REPORT="${args[i]#--report=}"
            REPORT_EXPLICIT=1
            ;;
        --repo)
            if ((i + 1 < ${#args[@]})); then
                REPO="${args[i + 1]}"
            fi
            ;;
        --repo=*) REPO="${args[i]#--repo=}" ;;
    esac
done

if ((REPORT_EXPLICIT == 0)); then
    REPORT="${REPO}/reports/receipts/cyber_llama_receipt_judge_report.json"
fi

write_nodata_report() {
    local reason="$1"
    ((WRITE_REPORT)) || return 0
    local ts
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf 'NODATA:clock-unavailable')"
    mkdir -p "${REPORT%/*}" 2>/dev/null || true
    cat >"${REPORT}" 2>/dev/null <<EOF || true
{
  "schema": "cyber.cyber_llama_receipt_judge_report.v1",
  "generated_by": "scripts/verify/cyber_llama_receipt_judge.sh",
  "generated_at_utc": "${ts}",
  "requirement": "Plan 46 REQ-CC-17 (NEW-SEAM-CC-8 independent judge, producer != judge)",
  "verdict": "NODATA:${reason}",
  "counts": {"files_discovered": 0, "files_in_scope": 0, "rows_in_scope": 0, "verified": 0, "unverifiable": 0, "failed": 0},
  "problems": [{"severity": "NODATA", "code": "${reason}", "detail": "environment prerequisite missing"}]
}
EOF
}

if ! command -v python3 >/dev/null 2>&1; then
    write_nodata_report "python3-missing"
    printf 'cyber_llama_receipt_judge: NODATA:python3-missing\n' >&2
    exit 2
fi

exec python3 "${JUDGE}" "$@"
