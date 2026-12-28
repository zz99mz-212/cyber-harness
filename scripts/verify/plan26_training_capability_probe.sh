#!/usr/bin/env bash
# Plan 26 matched-control training capability probe (KG-A26-5 evidence).
#
# Runs the independent, separate-process judge (scripts/verify/plan26_independent_judge.py)
# against a completed bounded training run, then checks the pre-registered
# decision rule and the judge's tamper/cross-check guarantees:
#   * all sealed checkpoints and the dataset manifest verify;
#   * the judge reproduces the producer's held-out metrics;
#   * primary accuracy delta vs untrained_initial and vs shuffled_labels is
#     >= SESOI (0.12) with Holm-adjusted exact McNemar p < 0.05 and bootstrap
#     95% CI lower bound > 0;
#   * checkpoint and manifest tamper tests are detected.
# Secondary controls are reported but do not gate the primary verdict.
#
# Usage:
#   scripts/verify/plan26_training_capability_probe.sh [--run-dir DIR]
#       [--expected-judge-payload-sha SHA]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_DIR="${CYBER_PLAN26_RUN_DIR:-/tmp/opencode/w13_plan26b/run2}"
EXPECTED_SHA="${CYBER_PLAN26_EXPECTED_JUDGE_SHA:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --run-dir) RUN_DIR="${2:-}"; shift 2 ;;
        --expected-judge-payload-sha) EXPECTED_SHA="${2:-}"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [ ! -f "$RUN_DIR/run_raw.json" ]; then
    echo "NODATA:run-artifacts-missing:$RUN_DIR" >&2
    exit 1
fi

PY="${CYBER_PLAN26_PYTHON:-/usr/bin/python3}"
[ -x "$PY" ] || PY="$(command -v python3)"
JUDGE="$ROOT/scripts/verify/plan26_independent_judge.py"
[ -f "$JUDGE" ] || { echo "NODATA:judge-missing:$JUDGE" >&2; exit 1; }

TMP="$(mktemp -d /tmp/opencode/plan26_probe.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT
REPORT="$TMP/judge_report.json"

"$PY" "$JUDGE" --run-dir "$RUN_DIR" --out "$REPORT" >/dev/null

"$PY" - "$REPORT" "$EXPECTED_SHA" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
expected = sys.argv[2]
if expected and report.get("payload_sha256") != expected:
    raise SystemExit("FAIL:judge-payload-sha-mismatch")
if not report.get("all_checks_ok"):
    raise SystemExit("FAIL:judge-all-checks-not-ok")
if report.get("primary_decision", {}).get("verdict") != "WIN":
    raise SystemExit("FAIL:verdict-not-win")
for key, row in report.get("primary_comparisons", {}).items():
    if row.get("delta", 0.0) < row.get("sesoi", 0.12):
        raise SystemExit(f"FAIL:delta-below-sesoi:{key}")
    if not row.get("passes_holm_p_lt_0_05"):
        raise SystemExit(f"FAIL:holm-p-not-below-0.05:{key}")
    if not row.get("passes_ci_lower_gt_0"):
        raise SystemExit(f"FAIL:ci-lower-not-positive:{key}")
    if row.get("holm_p", 1.0) >= 0.05:
        raise SystemExit(f"FAIL:holm-p-inconsistent:{key}")
tamper = report.get("tamper_tests", {})
for key in ("checkpoint_body_sha_tamper_detected",
            "checkpoint_weights_field_tamper_detected",
            "manifest_sha_tamper_detected"):
    if not tamper.get(key):
        raise SystemExit(f"FAIL:tamper-not-detected:{key}")
for name, row in report.get("reported_vs_judge_match", {}).items():
    if not row.get("ok"):
        raise SystemExit(f"FAIL:producer-judge-mismatch:{name}")
primary = report["primary_comparisons"]
print("PASS:plan26-training-capability-probe verdict=WIN "
      f"judge_payload_sha256={report['payload_sha256']} "
      f"delta_untrained={primary['main_vs_untrained_initial']['delta']:.6f} "
      f"delta_shuffled={primary['main_vs_shuffled_labels']['delta']:.6f} "
      f"arms_checked={len(report.get('reported_vs_judge_match', {}))}")
PY
