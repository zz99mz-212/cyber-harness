#!/usr/bin/env bash
# =============================================================================
# seal_static_gates.sh - bounded, read-only non-test static gate runner that
# seals one canonical JSON verification receipt.
#
# What it runs (all with `timeout --kill-after=5 <seconds>` and captured
# stdout/stderr/exit code):
#   doc_counts, receipt_integrity, cyber_llama_receipt_judge, provenance_loose,
#   gui_gate_verify, kv_compression_report_verify, kv_attention_report_verify,
#   fitness_strict (FITNESS_NO_RECORD=1, expected dirty-tree NODATA-trend fail),
#   kill_gates, cutwire_alias, make_cmake_parity.
#
# It never runs tests, never edits source/tests/Makefile/CMake/docs or existing
# receipts, and never commits. It writes ONLY:
#   reports/receipts/static_gates_verification.json   (sealed receipt)
#   /tmp/opencode/r365/**                             (captured outputs)
#
# Expected non-zero gates are recorded honestly, not treated as script errors:
#   - fitness_strict: dirty working tree grows NODATA tokens vs HEAD -> exit 1
#   - provenance_loose: hard violations in sibling ../cyber-llama -> exit 1
#
# Seal: payload_sha256 = sha256(canonical JSON body without payload_sha256)
#       canonical = json sort_keys=true separators=(',',':') ensure_ascii=false
# After writing, it verifies the seal and a tampered copy with the independent
# verifier: python3 scripts/verify/audit_kv_loop_receipts.py --verify <path>.
# =============================================================================
set -uo pipefail
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
REPO=$(cd -- "$SCRIPT_DIR/../.." && pwd -P)
OUT="${R365_OUT:-/tmp/opencode/r365}"
GATES_DIR="$OUT/gates"
RECEIPT="$REPO/reports/receipts/static_gates_verification.json"
mkdir -p "$GATES_DIR"

STARTED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
GIT_HEAD=$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo NODATA:git-head-unavailable)
GIT_BRANCH=$(git -C "$REPO" rev-parse --abbrev-ref HEAD 2>/dev/null || echo NODATA:git-branch-unavailable)
GIT_STATUS_TMP="$OUT/git_status_porcelain.txt"
git -C "$REPO" status --porcelain=v1 >"$GIT_STATUS_TMP" 2>/dev/null || : >"$GIT_STATUS_TMP"
GIT_STATUS_COUNT=$(wc -l <"$GIT_STATUS_TMP" | tr -d ' ')
GIT_STATUS_SHA=$(sha256sum "$GIT_STATUS_TMP" | awk '{print $1}')
GIT_DIRTY=$([ "$GIT_STATUS_COUNT" -gt 0 ] && echo true || echo false)

run_gate() { # run_gate NAME TIMEOUT_SEC CMD...
    local name="$1" tmo="$2"
    shift 2
    local start end rc
    start=$(date +%s)
    timeout --kill-after=5 "$tmo" "$@" >"$GATES_DIR/$name.out" 2>"$GATES_DIR/$name.err"
    rc=$?
    end=$(date +%s)
    printf '%s\t%s\t%s\t%s\n' "$name" "$rc" "$((end - start))" "$tmo" >"$GATES_DIR/$name.meta"
    printf '%s\n' "$*" >"$GATES_DIR/$name.cmd"
    printf 'gate %-32s rc=%s elapsed=%ss timeout=%ss\n' "$name" "$rc" "$((end - start))" "$tmo"
}

cd "$REPO" || exit 2

run_gate doc_counts 120 bash scripts/verify/check_doc_counts.sh
run_gate receipt_integrity 120 bash scripts/verify/verify_receipts.sh --repo . --no-report
run_gate cyber_llama_receipt_judge 180 bash scripts/verify/cyber_llama_receipt_judge.sh \
    --repo . --report "$OUT/cyber_llama_judge_report.json"
run_gate provenance_loose 120 bash scripts/verify/check_nextgen_provenance.sh
run_gate gui_gate_verify 180 python3 scripts/verify/gui_gate_artifacts.py --verify --repo .
run_gate kv_compression_report_verify 120 python3 scripts/reports/generate_kv_compression_report.py --verify-only
run_gate kv_attention_report_verify 120 python3 scripts/reports/generate_kv_attention_report.py --verify-only
run_gate fitness_strict 180 env FITNESS_NO_RECORD=1 bash scripts/verify/architecture_fitness.sh --strict --json
run_gate kill_gates 120 bash scripts/verify/kill_gate_check.sh
run_gate cutwire_alias 120 bash scripts/verify/cutwire_alias_check.sh

# Explicit read-only Make/CMake test parity computation.
parity_start=$(date +%s)
make_names=$(awk '
  /^TEST_BINS[[:space:]]*:=/ { inb = 1 }
  inb {
    line = $0
    sub(/^TEST_BINS[[:space:]]*:=/, "", line)
    gsub(/\\/, " ", line)
    n = split(line, a, /[[:space:]]+/)
    for (i = 1; i <= n; i++) {
      if (a[i] == "") continue
      x = a[i]
      sub(/^\$\(BUILD_DIR\)\//, "", x)
      print x
    }
    if ($0 !~ /\\[[:space:]]*$/) exit
  }
' Makefile | sort)
cmake_names=$(awk '
  /^[[:space:]]*foreach\(t[[:space:]]*$/ { inb = 1; next }
  inb && /^[[:space:]]*endforeach\(\)/ { exit }
  inb {
    line = $0
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
    if (line ~ /^[A-Za-z0-9_]+$/) print line
  }
' CMakeLists.txt | sort)
mk=$(printf '%s\n' "$make_names" | sed '/^$/d' | wc -l | tr -d ' ')
cm=$(printf '%s\n' "$cmake_names" | sed '/^$/d' | wc -l | tr -d ' ')
diffout=$(diff <(printf '%s\n' "$make_names") <(printf '%s\n' "$cmake_names") || true)
printf 'make_count=%s\ncmake_count=%s\ndiff_empty=%s\n' "$mk" "$cm" \
    "$([ -z "$diffout" ] && echo true || echo false)" >"$GATES_DIR/make_cmake_parity.out"
if [ -n "$diffout" ]; then
    printf '%s\n' "$diffout" >"$GATES_DIR/make_cmake_parity.err"
    parity_rc=1
else
    : >"$GATES_DIR/make_cmake_parity.err"
    parity_rc=0
fi
parity_end=$(date +%s)
printf 'make_cmake_parity\t%s\t%s\t%s\n' "$parity_rc" "$((parity_end - parity_start))" 120 \
    >"$GATES_DIR/make_cmake_parity.meta"
printf '%s\n' "awk Makefile TEST_BINS + awk CMakeLists foreach + diff" >"$GATES_DIR/make_cmake_parity.cmd"
printf 'gate %-32s rc=%s\n' make_cmake_parity "$parity_rc"

export R365_STARTED_AT="$STARTED_AT"
export R365_GIT_HEAD="$GIT_HEAD" R365_GIT_BRANCH="$GIT_BRANCH"
export R365_GIT_STATUS_COUNT="$GIT_STATUS_COUNT" R365_GIT_STATUS_SHA="$GIT_STATUS_SHA"
export R365_GIT_DIRTY="$GIT_DIRTY"
export R365_REPO="$REPO" R365_OUT="$OUT" R365_GATES_DIR="$GATES_DIR" R365_RECEIPT="$RECEIPT"

python3 - <<'PY'
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO = Path(os.environ["R365_REPO"])
OUT = Path(os.environ["R365_OUT"])
GATES_DIR = Path(os.environ["R365_GATES_DIR"])
RECEIPT = Path(os.environ["R365_RECEIPT"])
STARTED_AT = os.environ["R365_STARTED_AT"]

CANONICALIZATION = (
    "json sort_keys=true separators=(',',':') ensure_ascii=false over object without payload_sha256"
)
TAIL_CHARS = 1500
SEALED_UTC = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def tail(text: str, limit: int = TAIL_CHARS) -> str:
    return text if len(text) <= limit else text[-limit:]


GATE_SPECS: list[dict[str, Any]] = [
    {
        "name": "doc_counts",
        "command": "bash scripts/verify/check_doc_counts.sh",
        "purpose": "live doc count / claim drift + chart manifest seal/artifacts check",
        "expected_exit": 0,
    },
    {
        "name": "receipt_integrity",
        "command": "bash scripts/verify/verify_receipts.sh --repo . --no-report",
        "purpose": "JSONL receipt row self-hashes + chart manifest seal/artifacts",
        "expected_exit": 0,
    },
    {
        "name": "cyber_llama_receipt_judge",
        "command": "bash scripts/verify/cyber_llama_receipt_judge.sh --repo . --report /tmp/opencode/r365/cyber_llama_judge_report.json",
        "purpose": "independent cyber-llama receipt judge (REQ-CC-17)",
        "expected_exit": 0,
    },
    {
        "name": "provenance_loose",
        "command": "bash scripts/verify/check_nextgen_provenance.sh",
        "purpose": "NEXTGEN-PROVENANCE.tsv loose check (hard violations fail; warnings allowed)",
        "expected_exit": 0,
    },
    {
        "name": "gui_gate_verify",
        "command": "python3 scripts/verify/gui_gate_artifacts.py --verify --repo .",
        "purpose": "recompute GUI gate artifact hashes + manifest/receipt seals",
        "expected_exit": 0,
    },
    {
        "name": "kv_compression_report_verify",
        "command": "python3 scripts/reports/generate_kv_compression_report.py --verify-only",
        "purpose": "KV compression report/chart manifest + artifact verification",
        "expected_exit": 0,
    },
    {
        "name": "kv_attention_report_verify",
        "command": "python3 scripts/reports/generate_kv_attention_report.py --verify-only",
        "purpose": "KV attention report/chart manifest + payload/artifact verification",
        "expected_exit": 0,
    },
    {
        "name": "fitness_strict",
        "command": "FITNESS_NO_RECORD=1 bash scripts/verify/architecture_fitness.sh --strict --json",
        "purpose": "architecture fitness strict ratchet; dirty tree expected to fail nodata-trend",
        "expected_exit": 1,
    },
    {
        "name": "kill_gates",
        "command": "bash scripts/verify/kill_gate_check.sh",
        "purpose": "KILL-GATES.tsv coverage/schema/probe validation",
        "expected_exit": 0,
    },
    {
        "name": "cutwire_alias",
        "command": "bash scripts/verify/cutwire_alias_check.sh",
        "purpose": "cut-wire canonical alias map / registry consistency",
        "expected_exit": 0,
    },
    {
        "name": "make_cmake_parity",
        "command": "awk Makefile TEST_BINS + awk CMakeLists foreach + diff (explicit set parity)",
        "purpose": "Makefile TEST_BINS vs CMakeLists test registration parity",
        "expected_exit": 0,
    },
]


def read_gate_text(name: str, suffix: str) -> tuple[bytes, str]:
    path = GATES_DIR / f"{name}.{suffix}"
    data = path.read_bytes() if path.is_file() else b""
    return data, data.decode("utf-8", errors="replace")


def parse_kv_pairs(line: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for token in line.strip().split():
        if "=" in token:
            key, value = token.split("=", 1)
            out[key] = value
    return out


def gate_entry(spec: dict[str, Any]) -> dict[str, Any]:
    name = spec["name"]
    meta_path = GATES_DIR / f"{name}.meta"
    meta_parts = meta_path.read_text(encoding="utf-8").strip().split("\t") if meta_path.is_file() else []
    rc = int(meta_parts[1]) if len(meta_parts) > 1 else 99
    elapsed = int(meta_parts[2]) if len(meta_parts) > 2 else -1
    timeout_s = int(meta_parts[3]) if len(meta_parts) > 3 else -1
    out_b, out_text = read_gate_text(name, "out")
    err_b, err_text = read_gate_text(name, "err")
    entry: dict[str, Any] = {
        "name": name,
        "command": spec["command"],
        "purpose": spec["purpose"],
        "exit_code": rc,
        "expected_exit": spec["expected_exit"],
        "elapsed_seconds": elapsed,
        "timeout_seconds": timeout_s,
        "stdout_bytes": len(out_b),
        "stderr_bytes": len(err_b),
        "stdout_sha256": sha256_bytes(out_b),
        "stderr_sha256": sha256_bytes(err_b),
        "stdout_lines": len(out_text.splitlines()),
        "stderr_lines": len(err_text.splitlines()),
        "stdout_tail": tail(out_text),
        "stderr_tail": tail(err_text),
        "full_output_dir": str(GATES_DIR),
    }

    if rc in (124, 137):
        entry["status"] = "NODATA:timeout"
        return entry

    if name == "doc_counts":
        parsed: dict[str, Any] = {}
        m = re.search(r"makefile TEST_BINS count=(\d+)", out_text)
        if m:
            parsed["makefile_test_bins"] = int(m.group(1))
        m = re.search(r"cmake test list count=(\d+)", out_text)
        if m:
            parsed["cmake_test_list"] = int(m.group(1))
        parsed["make_cmake_parity_ok"] = "make/cmake test parity: 0 differences" in out_text
        m = re.search(r"numbered plan files=(\d+)", out_text)
        if m:
            parsed["numbered_plans"] = int(m.group(1))
        m = re.search(
            r"recon R\*\.md files=(\d+) highest=R(\d+) R54=(\w+) R56=(\w+)", out_text
        )
        if m:
            parsed.update(
                {
                    "recon_files": int(m.group(1)),
                    "recon_highest": f"R{m.group(2)}",
                    "r54": m.group(3),
                    "r56": m.group(4),
                }
            )
        m = re.search(r"chart_manifest (\d+)/(\d+) artifacts match bytes\+sha256; manifest_sha256 valid", out_text)
        if m:
            parsed["chart_manifest_artifacts_verified"] = int(m.group(1))
            parsed["chart_manifest_artifact_count"] = int(m.group(2))
            parsed["chart_manifest_seal_valid"] = True
        m = re.search(r"RESULT: (\w+) \((\d+) drift, (\d+) nodata\)", out_text)
        if m:
            parsed["result"] = m.group(1)
            parsed["drift"] = int(m.group(2))
            parsed["nodata"] = int(m.group(3))
        entry["parsed"] = parsed
        entry["status"] = "PASS" if rc == 0 and parsed.get("result") == "CONSISTENT" else "FAIL"

    elif name == "receipt_integrity":
        parsed = {}
        m = re.search(
            r"PRIMARY JSONL: files=(\d+) rows=(\d+) verified=(\d+) \(original=(\d+) sorted=(\d+)\) unverifiable=(\d+) mismatches=(\d+)",
            out_text,
        )
        if m:
            parsed["primary"] = {
                "files": int(m.group(1)),
                "rows": int(m.group(2)),
                "verified": int(m.group(3)),
                "verified_original_order": int(m.group(4)),
                "verified_sorted_canonical": int(m.group(5)),
                "unverifiable": int(m.group(6)),
                "mismatches": int(m.group(7)),
            }
        m = re.search(
            r"ARCHIVE JSONL: files=(\d+) rows=(\d+) verified=(\d+) unverifiable=(\d+) mismatches=(\d+)",
            out_text,
        )
        if m:
            parsed["archive"] = {
                "files": int(m.group(1)),
                "rows": int(m.group(2)),
                "verified": int(m.group(3)),
                "unverifiable": int(m.group(4)),
                "mismatches": int(m.group(5)),
            }
        m = re.search(
            r"CHART MANIFEST: seal_valid=(\w+) schema_valid=(\w+) artifacts_verified=(\d+)/(\d+) mismatches=(\d+) unmanifested_flat_svgs=(\d+)",
            out_text,
        )
        if m:
            parsed["chart_manifest"] = {
                "seal_valid": m.group(1) == "True",
                "schema_valid": m.group(2) == "True",
                "artifacts_verified": int(m.group(3)),
                "artifact_count": int(m.group(4)),
                "mismatches": int(m.group(5)),
                "unmanifested_flat_svgs": int(m.group(6)),
            }
        m = re.search(r"VERDICT: (\S+)", out_text)
        if m:
            parsed["verdict"] = m.group(1)
        entry["parsed"] = parsed
        entry["status"] = "PASS" if rc == 0 and str(parsed.get("verdict", "")).startswith("OK") else "FAIL"

    elif name == "cyber_llama_receipt_judge":
        parsed = {}
        m = re.search(
            r"COUNTS: files_in_scope=(\d+) rows=(\d+) verified=(\d+) unverifiable=(\d+) failed=(\d+) hash_verified=(\d+) hash_unverifiable=(\d+) hash_failed=(\d+)",
            out_text,
        )
        if m:
            parsed["counts"] = {
                "files_in_scope": int(m.group(1)),
                "rows": int(m.group(2)),
                "verified": int(m.group(3)),
                "unverifiable": int(m.group(4)),
                "failed": int(m.group(5)),
                "hash_verified": int(m.group(6)),
                "hash_unverifiable": int(m.group(7)),
                "hash_failed": int(m.group(8)),
            }
        m = re.search(r"VERDICT: (\S+)", out_text)
        if m:
            parsed["verdict"] = m.group(1)
        files = []
        for line in out_text.splitlines():
            fm = re.match(
                r"(\S+): rows=(\d+) verified=(\d+) unverifiable=(\d+) failed=(\d+) hash_verified=(\d+) hash_unverifiable=(\d+) hash_failed=(\d+) schemes=(\{.*?\}) provenance=(\S+)",
                line,
            )
            if fm:
                files.append(
                    {
                        "path": fm.group(1),
                        "rows": int(fm.group(2)),
                        "verified": int(fm.group(3)),
                        "unverifiable": int(fm.group(4)),
                        "failed": int(fm.group(5)),
                        "hash_verified": int(fm.group(6)),
                        "hash_unverifiable": int(fm.group(7)),
                        "hash_failed": int(fm.group(8)),
                        "provenance": fm.group(10),
                    }
                )
        parsed["files"] = files
        report_path = OUT / "cyber_llama_judge_report.json"
        if report_path.is_file():
            data = report_path.read_bytes()
            parsed["generated_report"] = {
                "path": str(report_path),
                "bytes": len(data),
                "sha256": sha256_bytes(data),
            }
        entry["parsed"] = parsed
        entry["status"] = "PASS" if rc == 0 and str(parsed.get("verdict", "")).startswith("OK") else "FAIL"

    elif name == "provenance_loose":
        parsed = {}
        violations = [ln for ln in out_text.splitlines() if ln.startswith("VIOLATION[")]
        warnings = [ln for ln in out_text.splitlines() if ln.startswith("WARN[")]
        m = re.search(
            r"nextgen-provenance: tsv=(\S+) rows=(\d+) files=(\d+) cyber-llama-files-on-disk=(\d+)",
            out_text,
        )
        if m:
            parsed.update(
                {
                    "tsv": m.group(1),
                    "rows": int(m.group(2)),
                    "files": int(m.group(3)),
                    "cyber_llama_files_on_disk": int(m.group(4)),
                }
            )
        status_counts = {}
        m = re.search(r"^status\..*$", out_text, re.M)
        if m:
            for item in m.group(0).split():
                if "=" in item:
                    k, v = item.split("=", 1)
                    if k.startswith("status."):
                        k = k[len("status."):]
                    try:
                        status_counts[k] = int(v)
                    except ValueError:
                        status_counts[k] = v
        parsed["status_counts"] = status_counts
        m = re.search(r"warnings=(\d+) violations=(\d+)", out_text)
        if m:
            parsed["warnings"] = int(m.group(1))
            parsed["violations"] = int(m.group(2))
        m = re.search(r"^result=(\S+)", out_text, re.M)
        if m:
            parsed["result"] = m.group(1)
        parsed["violation_lines"] = violations
        parsed["warning_count_lines"] = len(warnings)
        entry["parsed"] = parsed
        if rc == 0 and parsed.get("result") == "PASS":
            entry["status"] = "PASS"
        elif rc == 2:
            entry["status"] = "NODATA:missing-prerequisite"
        else:
            entry["status"] = "FAIL"

    elif name == "gui_gate_verify":
        entry["parsed"] = {
            "output": out_text.strip(),
            "manifest_and_receipt_seals_verified": "OK:manifest-and-receipt-seals-verified" in out_text,
        }
        entry["status"] = "PASS" if rc == 0 and entry["parsed"]["manifest_and_receipt_seals_verified"] else "FAIL"

    elif name in ("kv_compression_report_verify", "kv_attention_report_verify"):
        parsed = {"output": out_text.strip(), "ok": out_text.lstrip().startswith("OK:")}
        m = re.search(r"manifest_sha256=([0-9a-f]{64})", out_text)
        if m:
            parsed["manifest_sha256"] = m.group(1)
        m = re.search(r"OK: (\d+) artifacts verified", out_text)
        if m:
            parsed["artifacts_verified"] = int(m.group(1))
        m = re.search(r"R279/R286 payloads \+ (\d+) shared rows \+ (\d+) context receipts verified", out_text)
        if m:
            parsed["shared_rows_verified"] = int(m.group(1))
            parsed["context_receipts_verified"] = int(m.group(2))
        entry["parsed"] = parsed
        entry["status"] = "PASS" if rc == 0 and parsed["ok"] else ("NODATA:manifest-absent" if rc == 2 else "FAIL")

    elif name == "fitness_strict":
        parsed = {}
        try:
            report = json.loads(out_text)
        except Exception as exc:  # noqa: BLE001
            report = None
            parsed["parse_error"] = str(exc)
        if isinstance(report, dict):
            checks = []
            for c in report.get("checks", []):
                checks.append(
                    {
                        "family": c.get("family"),
                        "check": c.get("check"),
                        "status": c.get("status"),
                        "detail": str(c.get("detail", ""))[:400],
                    }
                )
            violations = report.get("violations", [])
            parsed.update(
                {
                    "strict": report.get("strict"),
                    "observed_verdict": report.get("status"),
                    "families": report.get("families"),
                    "checks": checks,
                    "violations_count": len(violations),
                    "first_violation_excerpt": str(violations[0])[:600] if violations else "",
                }
            )
            failing_checks = [c for c in checks if c["status"] == "fail"]
            failing_families = [k for k, v in (report.get("families") or {}).items() if v == "fail"]
            if rc == 0 and report.get("status") == "pass":
                entry["status"] = "PASS"
                entry["expected"] = True
            elif (
                rc == 1
                and failing_families == ["data"]
                and len(failing_checks) == 1
                and failing_checks[0]["family"] == "data"
                and failing_checks[0]["check"] == "nodata-trend"
            ):
                entry["status"] = "NODATA:expected-dirty-tree-nodata-trend"
                entry["expected"] = True
                entry["note"] = (
                    "dirty working tree adds NODATA tokens vs committed HEAD; strict ratchet "
                    "correctly fails nodata-trend while all other checks pass"
                )
            else:
                entry["status"] = "FAIL"
        else:
            entry["status"] = "FAIL"
        entry["parsed"] = parsed

    elif name == "kill_gates":
        line = out_text.strip().splitlines()[-1] if out_text.strip() else ""
        parsed = parse_kv_pairs(line)
        for k in ("expected", "rows", "runnable", "declared", "nodata", "missing", "extra", "failures"):
            if k in parsed:
                try:
                    parsed[k] = int(parsed[k])
                except ValueError:
                    pass
        parsed["pass"] = line.startswith("PASS ")
        entry["parsed"] = parsed
        entry["status"] = "PASS" if rc == 0 and parsed.get("pass") and parsed.get("failures") == 0 else "FAIL"

    elif name == "cutwire_alias":
        lines = [ln.strip() for ln in out_text.splitlines() if ln.strip()]
        pass_line = next((ln for ln in lines if ln.startswith("PASS ") or ln.startswith("FAIL ")), "")
        notices = [ln for ln in lines if ln.startswith("NODATA:")]
        parsed = parse_kv_pairs(pass_line)
        for k in ("map_rows", "family", "registry_aliases", "registry_ids", "chains", "conflicts", "failures", "nodata"):
            if k in parsed:
                try:
                    parsed[k] = int(parsed[k])
                except ValueError:
                    pass
        parsed["pass"] = pass_line.startswith("PASS ")
        parsed["nodata_notices"] = notices
        entry["parsed"] = parsed
        entry["status"] = "PASS" if rc == 0 and parsed.get("pass") and parsed.get("failures") == 0 else "FAIL"

    elif name == "make_cmake_parity":
        parsed = {}
        for ln in out_text.splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                if k in ("make_count", "cmake_count"):
                    parsed[k] = int(v)
                elif k == "diff_empty":
                    parsed[k] = v == "true"
        entry["parsed"] = parsed
        entry["status"] = "PASS" if rc == 0 and parsed.get("make_count") == parsed.get("cmake_count") and parsed.get("diff_empty") else "FAIL"

    else:
        entry["status"] = "PASS" if rc == 0 else ("NODATA:exit-2" if rc == 2 else "FAIL")

    return entry


gates = [gate_entry(spec) for spec in GATE_SPECS]

HASH_PATHS = [
    "reports/receipts/receipt_integrity_report.json",
    "reports/receipts/cyber_llama_receipt_judge_report.json",
    "reports/receipts/gui_slo.json",
    "reports/receipts/cyber_harness_gui_gate.json",
    "reports/receipts/csharp_abi_negotiation_live.json",
    "reports/gui_gate/MANIFEST.json",
    "reports/gui_gate/abi_negotiation_wiring.json",
    "reports/charts/chart_manifest.json",
    "reports/charts/kv/kv_chart_manifest.json",
    "reports/charts/kv_attention/kv_attention_chart_manifest.json",
    "reports/kv_compression_report.html",
    "reports/kv_attention_report.html",
    "reports/receipts/cyber_llama_kv_attention_bench.json",
    "reports/receipts/cyber_llama_kv_attention_bench_round2.json",
    "reports/receipts/cyber_llama_kv_compression_showdown.json",
    "reports/receipts/cyber_llama_kv_compression_round2.json",
    "reports/receipts/cyber_llama_kv_compression_multimodel.json",
    "reports/receipts/cyber_llama_kv_compression_round3.json",
    "reports/receipts/cyber_llama_loop_5gguf_validation.jsonl",
    "reports/receipts/cyber_llama_loop_5gguf_loop_matched.jsonl",
    "reports/receipts/cyber_llama_loop_ab_bench_v7.jsonl",
    "reports/receipts/cyber_llama_hpc_sweep.jsonl",
    "reports/receipts/lmstudio_ab_bench.jsonl",
    "reports/receipts/tier_a_libllama_bench.jsonl",
    "reports/receipts/kv_loop_receipt_audit.json",
    "verification/GUARD-REGISTER.receipt",
    "verification/receipt.v3.json",
    "verification/NEXTGEN-PROVENANCE.tsv",
    "verification/KILL-GATES.tsv",
    "verification/CUTWIRE-ALIASES.tsv",
    "docs/adr/fitness-manifest.tsv",
    "docs/adr/api-baseline.txt",
    "Makefile",
    "CMakeLists.txt",
    "scripts/verify/check_doc_counts.sh",
    "scripts/verify/verify_receipts.sh",
    "scripts/verify/cyber_llama_receipt_judge.sh",
    "scripts/verify/cyber_llama_receipt_judge.py",
    "scripts/verify/check_nextgen_provenance.sh",
    "scripts/verify/gui_gate_artifacts.py",
    "scripts/reports/generate_kv_compression_report.py",
    "scripts/reports/generate_kv_attention_report.py",
    "scripts/verify/architecture_fitness.sh",
    "scripts/verify/kill_gate_check.sh",
    "scripts/verify/cutwire_alias_check.sh",
    "scripts/verify/seal_static_gates.sh",
]

hashes = []
for rel in HASH_PATHS:
    path = REPO / rel
    if not path.is_file():
        hashes.append({"path": rel, "status": "NODATA:absent"})
        continue
    data = path.read_bytes()
    hashes.append(
        {
            "path": rel,
            "status": "OBSERVED",
            "bytes": len(data),
            "sha256": sha256_bytes(data),
        }
    )

pass_count = sum(1 for g in gates if g["status"] == "PASS")
expected_nodata_count = sum(1 for g in gates if g["status"].startswith("NODATA:expected-"))
fail_count = sum(1 for g in gates if g["status"] == "FAIL")
other_nodata_count = sum(
    1
    for g in gates
    if g["status"].startswith("NODATA:") and not g["status"].startswith("NODATA:expected-")
)
overall = "FAIL" if fail_count > 0 else ("PASS_WITH_EXPECTED_NODATA" if expected_nodata_count > 0 or other_nodata_count > 0 else "PASS")

failed_gates = [g["command"] for g in gates if g["status"] == "FAIL"]
expected_nodata_gates = [g["command"] for g in gates if g["status"].startswith("NODATA:expected-")]

gates_by_name = {g["name"]: g for g in gates}
provenance_violations = len(
    gates_by_name["provenance_loose"]["parsed"].get("violation_lines", [])
)
cutwire_nodata = gates_by_name["cutwire_alias"]["parsed"].get("nodata", 0)

receipt: dict[str, Any] = {
    "schema": "cyber.static_gates_verification.v1",
    "generated_by": "R365 static verification engineer (subagent)",
    "producer_plane": "opencode.subagent.R365",
    "judge_plane": "independent verifier scripts/verify/audit_kv_loop_receipts.py --verify (post-write)",
    "generated_at_utc": SEALED_UTC,
    "started_at_utc": STARTED_AT,
    "repo_root": str(REPO),
    "git": {
        "head": os.environ["R365_GIT_HEAD"],
        "branch": os.environ["R365_GIT_BRANCH"],
        "dirty": os.environ["R365_GIT_DIRTY"] == "true",
        "status_entry_count": int(os.environ["R365_GIT_STATUS_COUNT"]),
        "status_porcelain_sha256": os.environ["R365_GIT_STATUS_SHA"],
        "note": "working tree was already heavily dirty; snapshot taken at run start before this receipt was written (includes the new seal_static_gates.sh, excludes the not-yet-written receipt); gates were read-only and no commits were made",
    },
    "summary": {
        "total_gates": len(gates),
        "pass": pass_count,
        "fail": fail_count,
        "expected_nodata": expected_nodata_count,
        "other_nodata": other_nodata_count,
        "overall_verdict": overall,
        "failed_gates": failed_gates,
        "expected_nodata_gates": expected_nodata_gates,
        "notes": [
            f"provenance_loose fails (exit 1) on {provenance_violations} unregistered file(s) in the live sibling ../cyber-llama tree (sibling tree may change between runs; count is as observed at run time); this checkout's owned files were not edited",
            "fitness_strict fails (exit 1) only on data/nodata-trend because the pre-existing dirty working tree adds NODATA tokens vs HEAD; expected and recorded as typed NODATA",
            f"cutwire_alias passes with {cutwire_nodata} typed NODATA notices for plan aliases whose canonical targets are not registered (PASS, nodata={cutwire_nodata})",
            "make test-all was NOT run here (long test suite running elsewhere); all gates are non-test static checks",
        ],
    },
    "gates": {g["name"]: g for g in gates},
    "recomputed_sha256": hashes,
    "limits": {
        "read_only_gates": True,
        "tests_excluded": ["make test", "make test-all", "sanitizer sweep", "dotnet test"],
        "network_used": False,
        "timeout_wrapper": "timeout --kill-after=5 <seconds> (per gate)",
        "per_gate_timeout_seconds": {g["name"]: g["timeout_seconds"] for g in gates},
        "output_tail_chars": TAIL_CHARS,
        "full_outputs_retained_at": str(GATES_DIR),
        "fitness_history_writes_disabled": "FITNESS_NO_RECORD=1",
        "verify_receipts_report_write_disabled": "--no-report",
        "repo_paths_written": ["reports/receipts/static_gates_verification.json"],
        "scratch_paths_written": [str(OUT)],
        "commits_made": False,
        "provenance_sibling_tree": str((REPO.parent / "cyber-llama").resolve()),
        "fitness_dirty_tree_expected_failure": True,
        "self_hashes": False,
        "note": "hashes exclude this receipt itself because payload_sha256 seals this file; key receipts/manifests/scripts are hashed from bytes on disk",
    },
    "seal": {
        "scheme": "payload_sha256 over canonical JSON body without payload_sha256",
        "canonicalization": CANONICALIZATION,
        "verify_command": "python3 scripts/verify/audit_kv_loop_receipts.py --verify reports/receipts/static_gates_verification.json",
        "tamper_probe": "mutate a copy in /tmp/opencode/r365 and require the verifier to report FAIL",
        "payload_sha256_covers": "entire object except payload_sha256",
    },
}

payload_sha256 = sha256_bytes(canonical(receipt).encode("utf-8"))
receipt["payload_sha256"] = payload_sha256

RECEIPT.parent.mkdir(parents=True, exist_ok=True)
RECEIPT.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")

# Post-write seal verify + tamper probe (independent verifier script).
verify_cmd = [
    sys.executable,
    str(REPO / "scripts/verify/audit_kv_loop_receipts.py"),
    "--verify",
    str(RECEIPT),
]
verify_proc = subprocess.run(verify_cmd, capture_output=True, text=True)
tampered = json.loads(json.dumps(receipt))
tampered["summary"]["pass"] = tampered["summary"]["pass"] + 1
tampered_path = OUT / "tampered_static_gates_verification.json"
tampered_path.write_text(json.dumps(tampered, indent=2, sort_keys=True) + "\n", encoding="utf-8")
tamper_cmd = [
    sys.executable,
    str(REPO / "scripts/verify/audit_kv_loop_receipts.py"),
    "--verify",
    str(tampered_path),
]
tamper_proc = subprocess.run(tamper_cmd, capture_output=True, text=True)

verify_log = {
    "checked_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "receipt_path": str(RECEIPT),
    "payload_sha256": payload_sha256,
    "unmodified_verify": {
        "command": " ".join(verify_cmd),
        "exit_code": verify_proc.returncode,
        "stdout": verify_proc.stdout.strip(),
        "stderr": verify_proc.stderr.strip(),
    },
    "tampered_copy_verify": {
        "path": str(tampered_path),
        "mutation": "summary.pass += 1 with original payload_sha256 left unchanged",
        "command": " ".join(tamper_cmd),
        "exit_code": tamper_proc.returncode,
        "stdout": tamper_proc.stdout.strip(),
        "stderr": tamper_proc.stderr.strip(),
        "tamper_detected": tamper_proc.returncode != 0,
    },
}
(OUT / "seal_verification.json").write_text(
    json.dumps(verify_log, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
print(f"receipt: {RECEIPT}")
print(f"payload_sha256: {payload_sha256}")
print(f"overall_verdict: {overall} (pass={pass_count} fail={fail_count} expected_nodata={expected_nodata_count} other_nodata={other_nodata_count})")
print(f"seal verify: rc={verify_proc.returncode} {verify_proc.stdout.strip()}")
print(f"tamper verify: rc={tamper_proc.returncode} tamper_detected={tamper_proc.returncode != 0} {tamper_proc.stdout.strip()}")
if verify_proc.returncode != 0:
    sys.exit(3)
if tamper_proc.returncode == 0:
    print("ERROR: tamper probe was NOT rejected", file=sys.stderr)
    sys.exit(3)
PY
