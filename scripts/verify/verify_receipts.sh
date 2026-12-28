#!/usr/bin/env bash
# verify_receipts.sh - fail-closed receipt row + chart manifest integrity verifier.
#
# Verifies (Plan 45 W12-08 reporting integrity):
#   1. Every JSONL row under reports/receipts/*.jsonl and reports/receipts/archive/*.jsonl:
#        - valid JSON object
#        - receipt_sha256 present (64 lowercase hex)
#        - legacy schema: exact original-order payload before trailing
#          ,"receipt_sha256":"<hex>"} hashes to receipt_sha256
#        - sorted schema (hash_canonicalization declares json sort_keys=true
#          separators=(',',':') ensure_ascii=false): row bytes must be the exact
#          canonical sorted compact JSON and the payload without receipt_sha256
#          must hash to receipt_sha256
#        - any other layout/schema is reported UNVERIFIABLE (never OK)
#   2. reports/charts/chart_manifest.json:
#        - manifest_sha256 seal over canonical unsealed body
#        - schema/counts (9 charts, 9 SVG, 9 PNG, 1 HTML, 19 artifacts)
#        - every listed artifact exists, byte count matches, SHA-256 matches
#
# Exit codes:
#   0  all rows + manifest artifacts verified
#   2  missing python3 or sha256sum (typed NODATA; fail-closed)
#   3  integrity failure or UNVERIFIABLE row/manifest
#   4  invocation error
#
# This script reports ONLY observed hashes/counts and never asserts unverified status.
set -u

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"
REPORT="${REPO}/reports/receipts/receipt_integrity_report.json"
WRITE_REPORT=1

usage() {
    printf 'usage: %s [--repo <dir>] [--report <path>|--no-report]\n' "$0"
}

while (($# > 0)); do
    case "$1" in
        --repo)
            [[ $# -ge 2 && -n "${2:-}" ]] || { printf 'verify_receipts: missing value for --repo\n' >&2; exit 4; }
            REPO="$(cd -- "$2" && pwd -P)" || { printf 'verify_receipts: invalid --repo: %s\n' "$2" >&2; exit 4; }
            REPORT="${REPO}/reports/receipts/receipt_integrity_report.json"
            shift 2 ;;
        --report)
            [[ $# -ge 2 && -n "${2:-}" ]] || { printf 'verify_receipts: missing value for --report\n' >&2; exit 4; }
            REPORT="$2"; WRITE_REPORT=1; shift 2 ;;
        --no-report)
            WRITE_REPORT=0; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            printf 'verify_receipts: unknown argument: %s\n' "$1" >&2; usage >&2; exit 4 ;;
    esac
done

write_nodata_report() {
    local reason="$1"
    [[ "${WRITE_REPORT}" -eq 1 ]] || return 0
    mkdir -p "$(dirname -- "${REPORT}")" 2>/dev/null || return 0
    local ts
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf 'NODATA:clock-unavailable')"
    cat > "${REPORT}" <<EOF
{
  "schema": "cyber.receipt_integrity_report.v1",
  "generated_by": "scripts/verify/verify_receipts.sh",
  "generated_at_utc": "${ts}",
  "verdict": "NODATA:${reason}",
  "status": "NODATA:${reason}",
  "failures": ["NODATA:${reason}"]
}
EOF
}

if ! command -v python3 >/dev/null 2>&1; then
    write_nodata_report "python3-missing"
    printf 'verify_receipts: NODATA:python3-missing\n' >&2
    exit 2
fi
if ! command -v sha256sum >/dev/null 2>&1; then
    write_nodata_report "sha256sum-missing"
    printf 'verify_receipts: NODATA:sha256sum-missing\n' >&2
    exit 2
fi

python3 - "${REPO}" "${REPORT}" "${WRITE_REPORT}" <<'PY'
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO = Path(sys.argv[1]).resolve()
REPORT_PATH = Path(sys.argv[2])
WRITE_REPORT = sys.argv[3] == "1"
RECEIPTS_DIR = REPO / "reports" / "receipts"
ARCHIVE_DIR = RECEIPTS_DIR / "archive"
MANIFEST_PATH = REPO / "reports" / "charts" / "chart_manifest.json"

TRAILING_SHA_RE = re.compile(r',("receipt_sha256":"([0-9a-f]{64})")\}$')
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
SORTED_CANONICALIZATION = (
    "json sort_keys=true separators=(',',':') ensure_ascii=false over row without receipt_sha256"
)

failures: list[str] = []


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_jsonl_file(path: Path) -> dict[str, Any]:
    rel = path.resolve().relative_to(REPO).as_posix()
    entry: dict[str, Any] = {
        "path": rel,
        "rows": 0,
        "verified": 0,
        "verified_original_order": 0,
        "verified_sorted_canonical": 0,
        "unverifiable": 0,
        "mismatches": 0,
        "errors": [],
    }
    try:
        raw_bytes = path.read_bytes()
        text = raw_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        entry["errors"].append(f"read/decode failed: {exc}")
        failures.append(f"{rel}: read/decode failed: {exc}")
        return entry

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        entry["rows"] += 1
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            entry["mismatches"] += 1
            msg = f"line {lineno}: invalid JSON: {exc}"
            entry["errors"].append(msg)
            failures.append(f"{rel}:{lineno}: {msg}")
            continue
        if not isinstance(obj, dict):
            entry["mismatches"] += 1
            msg = f"line {lineno}: non-object JSON row"
            entry["errors"].append(msg)
            failures.append(f"{rel}:{lineno}: {msg}")
            continue
        claimed = obj.get("receipt_sha256")
        if not isinstance(claimed, str) or not SHA64_RE.match(claimed):
            entry["mismatches"] += 1
            msg = f"line {lineno}: missing or invalid receipt_sha256"
            entry["errors"].append(msg)
            failures.append(f"{rel}:{lineno}: {msg}")
            continue

        m = TRAILING_SHA_RE.search(line)
        if m:
            trailing_claimed = m.group(2)
            if trailing_claimed != claimed:
                entry["mismatches"] += 1
                msg = f"line {lineno}: trailing receipt_sha256 differs from parsed row field"
                entry["errors"].append(msg)
                failures.append(f"{rel}:{lineno}: {msg}")
                continue
            stripped = line[: m.start()] + "}"
            computed = sha256_bytes(stripped.encode("utf-8"))
            if computed != claimed:
                entry["mismatches"] += 1
                msg = f"line {lineno}: SHA-256 mismatch (claimed {claimed[:12]}..., computed {computed[:12]}...)"
                entry["errors"].append(msg)
                failures.append(f"{rel}:{lineno}: {msg}")
                continue
            entry["verified"] += 1
            entry["verified_original_order"] += 1
            continue

        canon_note = obj.get("hash_canonicalization")
        if canon_note != SORTED_CANONICALIZATION:
            entry["unverifiable"] += 1
            msg = (
                f"line {lineno}: UNVERIFIABLE canonicalization "
                f"(no trailing receipt_sha256; hash_canonicalization={canon_note!r})"
            )
            entry["errors"].append(msg)
            failures.append(f"{rel}:{lineno}: {msg}")
            continue
        canonical_line = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if line != canonical_line:
            entry["unverifiable"] += 1
            msg = f"line {lineno}: UNVERIFIABLE row bytes are not canonical sorted compact JSON"
            entry["errors"].append(msg)
            failures.append(f"{rel}:{lineno}: {msg}")
            continue
        payload = {k: v for k, v in obj.items() if k != "receipt_sha256"}
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        computed = sha256_bytes(canonical_payload.encode("utf-8"))
        if computed != claimed:
            entry["mismatches"] += 1
            msg = f"line {lineno}: SHA-256 mismatch (claimed {claimed[:12]}..., computed {computed[:12]}...)"
            entry["errors"].append(msg)
            failures.append(f"{rel}:{lineno}: {msg}")
            continue
        entry["verified"] += 1
        entry["verified_sorted_canonical"] += 1

    return entry


def verify_manifest() -> dict[str, Any]:
    rel = MANIFEST_PATH.resolve().relative_to(REPO).as_posix()
    result: dict[str, Any] = {
        "path": rel,
        "present": MANIFEST_PATH.is_file(),
        "seal_valid": False,
        "schema_valid": False,
        "artifact_count": 0,
        "artifacts_verified": 0,
        "artifacts_mismatched": 0,
        "errors": [],
        "unmanifested_flat_svgs": [],
    }
    if not MANIFEST_PATH.is_file():
        msg = f"{rel}: NODATA:manifest-missing"
        result["errors"].append(msg)
        failures.append(msg)
        return result

    raw = MANIFEST_PATH.read_bytes()
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        msg = f"{rel}: manifest UTF-8 decode failed: {exc}"
        result["errors"].append(msg)
        failures.append(msg)
        return result
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        msg = f"{rel}: manifest invalid JSON: {exc}"
        result["errors"].append(msg)
        failures.append(msg)
        return result
    if not isinstance(obj, dict):
        msg = f"{rel}: manifest is not a JSON object"
        result["errors"].append(msg)
        failures.append(msg)
        return result

    claimed = obj.get("manifest_sha256")
    if not isinstance(claimed, str) or not SHA64_RE.match(claimed):
        msg = f"{rel}: manifest_sha256 missing or not 64 lowercase hex"
        result["errors"].append(msg)
        failures.append(msg)
        return result
    key_prefix = ',"manifest_sha256":"'
    pos = text.rfind(key_prefix)
    seal_well_formed = (
        pos != -1
        and text.endswith("}")
        and len(text) == pos + len(key_prefix) + 64 + 2
        and text[pos + len(key_prefix) + 64] == '"'
        and text[pos + len(key_prefix) + 65] == "}"
        and list(obj.keys())[-1] == "manifest_sha256"
    )
    if not seal_well_formed:
        msg = f"{rel}: manifest seal field is not the trailing canonical field"
        result["errors"].append(msg)
        failures.append(msg)
        return result
    unsealed = text[:pos] + "}"
    body = dict(obj)
    body.pop("manifest_sha256", None)
    canonical_body = json.dumps(body, ensure_ascii=True, separators=(",", ":"))
    if canonical_body != unsealed:
        msg = f"{rel}: manifest body is not canonical compact JSON (reseal/tamper)"
        result["errors"].append(msg)
        failures.append(msg)
        return result
    computed = sha256_bytes(unsealed.encode("utf-8"))
    if computed != claimed:
        msg = f"{rel}: manifest_sha256 mismatch (claimed {claimed[:12]}..., computed {computed[:12]}...)"
        result["errors"].append(msg)
        failures.append(msg)
        return result
    result["seal_valid"] = True
    result["manifest_sha256"] = claimed

    expected_counts = {
        "schema": "cyber.chart_manifest.v1",
        "chart_count": 9,
        "svg_count": 9,
        "png_count": 9,
        "html_count": 1,
        "artifact_count": 19,
    }
    schema_ok = True
    for key, expected in expected_counts.items():
        actual = obj.get(key)
        if actual != expected:
            schema_ok = False
            msg = f"{rel}: schema field {key}={actual!r} != expected {expected!r}"
            result["errors"].append(msg)
            failures.append(msg)
    artifacts = obj.get("artifacts")
    if not isinstance(artifacts, list) or len(artifacts) != 19:
        schema_ok = False
        msg = f"{rel}: artifacts must be a 19-item array"
        result["errors"].append(msg)
        failures.append(msg)
        artifacts = []
    result["schema_valid"] = schema_ok
    result["artifact_count"] = len(artifacts)

    seen_paths: set[str] = set()
    svg_ids: set[str] = set()
    png_ids: set[str] = set()
    html_seen = 0
    for idx, art in enumerate(artifacts):
        if not isinstance(art, dict):
            result["artifacts_mismatched"] += 1
            msg = f"{rel}: artifact[{idx}] is not an object"
            result["errors"].append(msg)
            failures.append(msg)
            continue
        chart_id = art.get("chart_id")
        kind = art.get("kind")
        apath = art.get("path")
        abytes = art.get("bytes")
        asha = art.get("sha256")
        if not all(isinstance(x, str) and x for x in (chart_id, kind, apath)):
            result["artifacts_mismatched"] += 1
            msg = f"{rel}: artifact[{idx}] missing chart_id/kind/path"
            result["errors"].append(msg)
            failures.append(msg)
            continue
        if not isinstance(abytes, int) or abytes < 0 or not isinstance(asha, str) or not SHA64_RE.match(asha):
            result["artifacts_mismatched"] += 1
            msg = f"{rel}: artifact[{idx}] invalid bytes/sha256"
            result["errors"].append(msg)
            failures.append(msg)
            continue
        if apath in seen_paths:
            result["artifacts_mismatched"] += 1
            msg = f"{rel}: duplicate artifact path {apath}"
            result["errors"].append(msg)
            failures.append(msg)
            continue
        seen_paths.add(apath)
        target = (REPO / apath).resolve()
        try:
            target.relative_to(REPO)
        except ValueError:
            result["artifacts_mismatched"] += 1
            msg = f"{rel}: artifact path escapes repo: {apath}"
            result["errors"].append(msg)
            failures.append(msg)
            continue
        shape_ok = True
        if kind == "svg":
            if not (apath.endswith(".svg") and "/svg/" in apath and chart_id not in svg_ids):
                shape_ok = False
            svg_ids.add(str(chart_id))
        elif kind == "png":
            if not (apath.endswith(".png") and "/png/" in apath and chart_id not in png_ids):
                shape_ok = False
            png_ids.add(str(chart_id))
        elif kind == "html":
            html_seen += 1
            if not (chart_id == "report" and idx == len(artifacts) - 1 and apath.endswith(".html")):
                shape_ok = False
        else:
            shape_ok = False
        if not shape_ok:
            result["artifacts_mismatched"] += 1
            msg = f"{rel}: artifact[{idx}] schema invalid (chart_id={chart_id!r}, kind={kind!r}, path={apath!r})"
            result["errors"].append(msg)
            failures.append(msg)
            continue
        if not target.is_file():
            result["artifacts_mismatched"] += 1
            msg = f"{rel}: artifact missing on disk: {apath}"
            result["errors"].append(msg)
            failures.append(msg)
            continue
        data = target.read_bytes()
        actual_sha = sha256_bytes(data)
        if len(data) != abytes or actual_sha != asha:
            result["artifacts_mismatched"] += 1
            msg = (
                f"{rel}: artifact mismatch {apath} "
                f"(bytes {len(data)} vs {abytes}; sha {actual_sha[:12]}... vs {asha[:12]}...)"
            )
            result["errors"].append(msg)
            failures.append(msg)
            continue
        result["artifacts_verified"] += 1

    if len(svg_ids) != 9 or len(png_ids) != 9 or html_seen != 1:
        schema_ok = False
        msg = f"{rel}: artifact chart cardinality invalid (svg={len(svg_ids)}, png={len(png_ids)}, html={html_seen})"
        result["errors"].append(msg)
        failures.append(msg)
    result["schema_valid"] = schema_ok

    charts_root = REPO / "reports" / "charts"
    if charts_root.is_dir():
        flat = sorted(p.name for p in charts_root.glob("*.svg"))
        result["unmanifested_flat_svgs"] = flat

    return result


def verify_dir_jsonl(dir_path: Path) -> dict[str, Any]:
    files = sorted(dir_path.glob("*.jsonl")) if dir_path.is_dir() else []
    entries = [verify_jsonl_file(p) for p in files]
    return {
        "files_checked": len(entries),
        "rows": sum(e["rows"] for e in entries),
        "verified": sum(e["verified"] for e in entries),
        "verified_original_order": sum(e["verified_original_order"] for e in entries),
        "verified_sorted_canonical": sum(e["verified_sorted_canonical"] for e in entries),
        "unverifiable": sum(e["unverifiable"] for e in entries),
        "mismatches": sum(e["mismatches"] for e in entries),
        "by_file": entries,
    }


primary = verify_dir_jsonl(RECEIPTS_DIR)
archive = verify_dir_jsonl(ARCHIVE_DIR)
manifest = verify_manifest()

json_files = sorted(
    p.name for p in RECEIPTS_DIR.glob("*.json")
    if p.is_file() and p.resolve() != REPORT_PATH.resolve()
) if RECEIPTS_DIR.is_dir() else []

all_ok = (
    not failures
    and primary["files_checked"] > 0
    and primary["rows"] == primary["verified"]
    and primary["unverifiable"] == 0
    and primary["mismatches"] == 0
    and archive["unverifiable"] == 0
    and archive["mismatches"] == 0
    and manifest["seal_valid"]
    and manifest["schema_valid"]
    and manifest["artifact_count"] == 19
    and manifest["artifacts_verified"] == 19
    and manifest["artifacts_mismatched"] == 0
)

report: dict[str, Any] = {
    "schema": "cyber.receipt_integrity_report.v1",
    "generated_by": "scripts/verify/verify_receipts.sh",
    "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "verdict": "OK:receipts-and-manifest-verified" if all_ok else "FAIL-CLOSED:integrity-or-unverifiable",
    "status": "OK" if all_ok else "FAIL-CLOSED",
    "scope": {
        "jsonl_row_self_hashes": "reports/receipts/*.jsonl and reports/receipts/archive/*.jsonl",
        "chart_manifest": "reports/charts/chart_manifest.json seal + 19 artifacts",
        "non_jsonl_json_receipts_not_covered_by_row_hash_check": json_files,
        "note": "JSON receipts outside *.jsonl (e.g. self_check.json, daemon_rss.json) are not row-hash sealed and are reported here as out of scope, never as verified.",
    },
    "primary_jsonl": primary,
    "archive_jsonl": archive,
    "chart_manifest": manifest,
    "failures": failures,
}

if WRITE_REPORT:
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

print(
    f"PRIMARY JSONL: files={primary['files_checked']} rows={primary['rows']} "
    f"verified={primary['verified']} (original={primary['verified_original_order']} "
    f"sorted={primary['verified_sorted_canonical']}) unverifiable={primary['unverifiable']} "
    f"mismatches={primary['mismatches']}"
)
print(
    f"ARCHIVE JSONL: files={archive['files_checked']} rows={archive['rows']} "
    f"verified={archive['verified']} unverifiable={archive['unverifiable']} "
    f"mismatches={archive['mismatches']}"
)
print(
    f"CHART MANIFEST: seal_valid={manifest['seal_valid']} schema_valid={manifest['schema_valid']} "
    f"artifacts_verified={manifest['artifacts_verified']}/{manifest['artifact_count']} "
    f"mismatches={manifest['artifacts_mismatched']} "
    f"unmanifested_flat_svgs={len(manifest['unmanifested_flat_svgs'])}"
)
if failures:
    for f in failures[:20]:
        print(f"FAIL: {f}", file=sys.stderr)
    if len(failures) > 20:
        print(f"FAIL: ... {len(failures) - 20} more", file=sys.stderr)
print(f"VERDICT: {report['verdict']}")
if WRITE_REPORT:
    print(f"REPORT: {REPORT_PATH}")
sys.exit(0 if all_ok else 3)
PY
rc=$?
if (( rc != 0 )); then
    exit "$rc"
fi
exit 0
