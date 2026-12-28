#!/usr/bin/env python3
"""audit_kv_loop_receipts.py - R301 independent read-only audit of cyber-llama
KV / loop benchmark receipts.

Standalone: standard library only. It never imports a receipt producer, the
KV bench, the loop bench, the report generator or the existing judge, so the
producer and the auditor cannot share validation logic.

Every digest reported here is RECOMPUTED from file bytes or from the
documented canonical JSON encoding. Stored booleans such as ``hash_checks``
are recorded for transparency but are never treated as evidence.

Declared canonicalizations
--------------------------
* JSON receipt payload seal::

      json sort_keys=true separators=(',',':') ensure_ascii=false
      over the object without its own payload_sha256 field

* sorted-canonical JSONL row (declared in-row by ``hash_canonicalization``)::

      row bytes are exactly json sort_keys=true separators=(',',':')
      ensure_ascii=false; the row without receipt_sha256 hashes to
      receipt_sha256

* legacy original-order JSONL row: exact payload text before the trailing
  ``,"receipt_sha256":"<hex>"}`` field.

Exit codes
----------
0  no failed check (PASS / WARN / NODATA are possible)
3  at least one FAIL (integrity failure; fail closed)
4  invocation error

Usage
-----
  audit_kv_loop_receipts.py [--repo DIR] [--out PATH] [--scratch DIR]
  audit_kv_loop_receipts.py --verify PATH
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SORTED_CANONICALIZATION = (
    "json sort_keys=true separators=(',',':') ensure_ascii=false over row without receipt_sha256"
)
PAYLOAD_CANONICALIZATION = (
    "json sort_keys=true separators=(',',':') ensure_ascii=false over object without payload_sha256"
)

SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
NODATA_RE = re.compile(r"^NODATA:(\S.*)$")
RED_RE = re.compile(r"^RED:(\S.*)$")
LABEL_RE = re.compile(r"^(OBSERVED(-[A-Z][A-Z0-9_-]*)?|SYNTHETIC|NODATA:\S.*|RED:\S.*)$")
TRAILING_SHA_RE = re.compile(r',("receipt_sha256":"([0-9a-f]{64})")\}$')

PASS, FAIL, NODATA, WARN = "PASS", "FAIL", "NODATA", "WARN"

DEFAULT_OUT = "reports/receipts/kv_loop_receipt_audit.json"

# Files under audit. (path, kind, required)
FILES: list[tuple[str, str, bool]] = [
    ("reports/receipts/cyber_llama_kv_compression_showdown.json", "kv_receipt", True),
    ("reports/receipts/cyber_llama_kv_compression_round2.json", "kv_receipt", True),
    ("reports/receipts/cyber_llama_kv_compression_multimodel.json", "kv_receipt", True),
    ("reports/receipts/cyber_llama_kv_attention_bench.json", "attention_bench", True),
    ("reports/receipts/cyber_llama_kv_attention_bench_round2.json", "attention_bench", True),
    ("reports/receipts/cyber_llama_kv_compression_round3.json", "optional_receipt", False),
    ("reports/receipts/cyber_llama_kv_rvq.json", "optional_receipt", False),
    ("reports/receipts/cyber_llama_loop_5gguf_validation.jsonl", "loop_jsonl", True),
    ("reports/receipts/cyber_llama_loop_5gguf_loop_matched.jsonl", "loop_jsonl", True),
    ("reports/receipts/cyber_llama_loop_ab_bench_v7.jsonl", "ab_jsonl", True),
    ("reports/kv_compression_report.html", "html_report", True),
    ("reports/charts/kv/kv_chart_manifest.json", "manifest", True),
    ("reports/charts/chart_manifest.json", "manifest", True),
    ("reports/receipts/receipt_integrity_report.json", "integrity_report", True),
    ("reports/receipts/cyber_llama_receipt_judge_report.json", "judge_report", True),
]

ATTENTION_SHARED = R279_R286_SHARED = "reports/receipts/cyber_llama_kv_attention_bench.json", "reports/receipts/cyber_llama_kv_attention_bench_round2.json"

SECRET_PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9]{16,}"), "sk-style token"),
    (re.compile(r"(?i)api[_-]?key\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}"), "api-key assignment"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}"), "bearer token"),
]
SECRET_KEY_RE = re.compile(r"(?i)(api_?key|secret|password|access_?token|auth_?token)$")

KV_KEY_RE = re.compile(r"(?i)^(kv|kv_data|kv_cache|k_cache|v_cache|keys|values|state_blob|extract|kv_extract|tensor|tensors|activations)$")

_json_cache: dict[str, Any] = {}
_sha_cache: dict[str, str] = {}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    if path in _sha_cache:
        return _sha_cache[path]
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    value = digest.hexdigest()
    _sha_cache[path] = value
    return value


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check(name: str, status: str, detail: str = "", **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {"check": name, "status": status, "detail": detail}
    entry.update(extra)
    return entry


def walk_items(value: Any, path: str = "") -> Iterable[tuple[str, str, Any]]:
    """Yield (path, key, value) for every dict entry / list element recursively."""
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}" if path else str(key)
            yield child_path, str(key), child
            yield from walk_items(child, child_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            child_path = f"{path}[{index}]"
            yield child_path, str(index), child
            yield from walk_items(child, child_path)


def walk_strings(value: Any, path: str = "") -> Iterable[tuple[str, str]]:
    for item_path, _key, child in walk_items(value, path):
        if isinstance(child, str):
            yield item_path, child


def typed_status(value: Any) -> str:
    """Classify a status string: ok / nodata / red / untyped / missing."""
    if not isinstance(value, str) or not value.strip():
        return "missing"
    text = value.strip()
    if text.startswith("NODATA"):
        match = NODATA_RE.match(text)
        if not match:
            return "untyped-nodata"
        reason = match.group(1).strip()
        if not reason or reason.lower() in {"unknown", "none", "n/a", "tbd"}:
            return "placeholder-nodata"
        return "nodata"
    if text.startswith("RED"):
        match = RED_RE.match(text)
        return "red" if match and match.group(1).strip() else "untyped-red"
    if "NODATA" in text.upper():
        return "untyped-nodata"
    return "ok"


def file_record(repo: Path, rel: str, kind: str, required: bool) -> dict[str, Any]:
    path = repo / rel
    record: dict[str, Any] = {"path": rel, "kind": kind, "required": required}
    if not path.is_file():
        record.update({"present": False, "bytes": None, "sha256": None})
        return record
    data = path.read_bytes()
    record.update({"present": True, "bytes": len(data), "sha256": sha256_bytes(data)})
    return record


# ---------------------------------------------------------------------------
# Generic content checks
# ---------------------------------------------------------------------------


def scan_secrets(obj: Any) -> list[str]:
    findings: list[str] = []
    for path, key, value in walk_items(obj):
        if isinstance(value, str):
            for pattern, name in SECRET_PATTERNS:
                if pattern.search(value):
                    findings.append(f"{path}: {name}")
        if SECRET_KEY_RE.search(key) and isinstance(value, str) and value.strip() and not SHA64_RE.match(value):
            findings.append(f"{path}: secret-like key {key!r} has a non-hash string value")
    return findings


def scan_raw_kv(obj: Any) -> list[str]:
    findings: list[str] = []
    for path, key, value in walk_items(obj):
        if KV_KEY_RE.match(key):
            if isinstance(value, list) and len(value) > 64 and all(
                isinstance(x, (int, float)) and not isinstance(x, bool) for x in value
            ):
                findings.append(f"{path}: numeric tensor-like array ({len(value)} elements)")
            if isinstance(value, str) and len(value) >= 2048:
                findings.append(f"{path}: long blob-like string under KV key ({len(value)} chars)")
        if isinstance(value, list) and len(value) > 256 and all(
            isinstance(x, (int, float)) and not isinstance(x, bool) for x in value
        ):
            findings.append(f"{path}: large numeric array ({len(value)} elements)")
        if isinstance(value, str):
            stripped = value.strip()
            if len(stripped) >= 4096 and re.fullmatch(r"[A-Za-z0-9+/=]+", stripped):
                findings.append(f"{path}: base64-like blob ({len(stripped)} chars)")
            elif len(stripped) >= 512 and re.fullmatch(r"[0-9a-fA-F]+", stripped) and len(stripped) != 64:
                findings.append(f"{path}: long hex blob ({len(stripped)} chars)")
    return findings


def scan_prompt_text(obj: Any) -> list[str]:
    findings: list[str] = []
    for path, key, value in walk_items(obj):
        if not isinstance(value, str) or not value.strip():
            continue
        if key in {"prompt", "prompt_text"}:
            findings.append(f"{path}: prompt text ({len(value)} chars)")
        elif ".messages" in path and key == "content":
            findings.append(f"{path}: chat-message content ({len(value)} chars)")
    return findings


# ---------------------------------------------------------------------------
# Artifact hash collection (paths that the receipt anchors by SHA-256)
# ---------------------------------------------------------------------------


def collect_artifacts(obj: Any) -> dict[str, dict[str, Any]]:
    """Collect (path -> claimed shas / sizes) pairs from a receipt document.

    Size claims are only attached when they unambiguously belong to a path:
      * a sibling ``<base>_path`` / ``<base>_sha256`` pair owns ``<base>_bytes``;
      * a dict with exactly one distinct path anchor owns its local
        ``bytes`` / ``*_bytes`` fields;
      * otherwise ambiguous size fields are left unassociated rather than
        mis-attributed to the wrong file.
    """
    found: dict[str, dict[str, Any]] = {}

    def add(path: str, claimed: str, sizes: list[tuple[str, int]]) -> None:
        entry = found.setdefault(path, {"shas": set(), "sizes": []})
        entry["shas"].add(claimed)
        for key, value in sizes:
            if (key, value) not in entry["sizes"]:
                entry["sizes"].append((key, value))

    def walk(node: Any, parent_key: str = "") -> None:
        if isinstance(node, dict):
            local_path = node.get("path") if isinstance(node.get("path"), str) else None
            anchors: list[tuple[str, str, str | None]] = []
            for key, value in node.items():
                if not (isinstance(value, str) and SHA64_RE.match(value)):
                    continue
                if key == "sha256" and local_path:
                    anchors.append((local_path, value, None))
                elif key.endswith("_sha256"):
                    base = key[:-7]
                    sibling = node.get(base + "_path")
                    if isinstance(sibling, str) and sibling:
                        anchors.append((sibling, value, base))
                    elif local_path:
                        anchors.append((local_path, value, None))
            distinct_paths = {path for path, _sha, _base in anchors}
            for path, claimed, base in anchors:
                if base is not None:
                    size = node.get(base + "_bytes")
                    sizes = [(base + "_bytes", size)] if isinstance(size, int) and not isinstance(size, bool) else []
                elif len(distinct_paths) == 1:
                    sizes = [
                        (k, v)
                        for k, v in node.items()
                        if (k == "bytes" or k.endswith("_bytes")) and isinstance(v, int) and not isinstance(v, bool)
                    ]
                else:
                    sizes = []
                add(path, claimed, sizes)
            if parent_key in {"source_sha256", "source_hashes"}:
                for key, value in node.items():
                    if isinstance(value, str) and SHA64_RE.match(value) and "/" in key:
                        add(key, value, [])
            for key, value in node.items():
                if isinstance(value, (dict, list)):
                    walk(value, key)
        elif isinstance(node, list):
            for child in node:
                walk(child, parent_key)

    walk(obj)
    return found


def verify_artifacts(repo: Path, artifacts: dict[str, dict[str, Any]], cap: int = 8) -> dict[str, Any]:
    verified = 0
    absent: list[str] = []
    mismatched: list[str] = []
    size_mismatched: list[str] = []
    for path, entry in sorted(artifacts.items()):
        candidate = Path(path)
        if not candidate.is_absolute():
            candidate = repo / path
        if not candidate.is_file():
            absent.append(path)
            continue
        actual = sha256_file(str(candidate))
        if actual not in entry["shas"]:
            mismatched.append(f"{path}: claimed {sorted(entry['shas'])} actual {actual}")
            continue
        actual_size = candidate.stat().st_size
        size_bad = [f"{k}={v}" for k, v in entry["sizes"] if v != actual_size]
        if size_bad:
            size_mismatched.append(f"{path}: claimed {size_bad} actual bytes={actual_size}")
            continue
        verified += 1

    if mismatched or size_mismatched:
        status = FAIL
        detail = f"{verified} verified; mismatched={mismatched[:cap]}; size_mismatched={size_mismatched[:cap]}; absent={len(absent)}"
    elif absent:
        status = NODATA
        detail = (
            f"{verified}/{len(artifacts)} verified; {len(absent)} anchored artifact(s) not on disk "
            f"(cannot verify): {absent[:cap]}"
        )
    elif artifacts:
        status = PASS
        detail = f"{verified}/{len(artifacts)} anchored artifacts verified by recomputed SHA-256 and byte count"
    else:
        status = NODATA
        detail = "no path+sha256 anchors found in this receipt"
    return check("artifact_hashes", status, detail, verified=verified, absent=absent[:cap], mismatched=mismatched[:cap])


# ---------------------------------------------------------------------------
# JSON receipt checks
# ---------------------------------------------------------------------------


def verify_payload_seal(obj: dict[str, Any]) -> dict[str, Any]:
    claimed = obj.get("payload_sha256")
    if not isinstance(claimed, str) or not SHA64_RE.match(claimed):
        return check("payload_seal", FAIL, f"payload_sha256 missing or not 64-hex: {claimed!r}")
    body = {key: value for key, value in obj.items() if key != "payload_sha256"}
    recomputed = sha256_bytes(canonical(body).encode("utf-8"))
    if recomputed == claimed:
        return check("payload_seal", PASS, f"recomputed {recomputed} == claimed", claimed=claimed, recomputed=recomputed)
    return check("payload_seal", FAIL, f"claimed {claimed} != recomputed {recomputed}", claimed=claimed, recomputed=recomputed)


REQUIRED_JSON = {
    "kv_receipt": [
        "receipt_schema", "generated_utc", "payload_sha256", "labels",
        "honest_findings", "remaining_limits", "title",
    ],
    "attention_bench": [
        "module", "receipt_schema", "generated_utc", "payload_sha256", "labels",
        "honest_findings", "remaining_limits", "capture", "config", "fixtures",
        "registry", "row_status_counts", "provenance", "r240_module_version", "scope", "title",
    ],
}
REQUIRED_JSON_EXTRA = {
    "reports/receipts/cyber_llama_kv_compression_showdown.json": ["capture_status", "capture_provenance", "showdown", "showcase"],
    "reports/receipts/cyber_llama_kv_compression_round2.json": ["capture_status", "capture_provenance", "benchmark", "build_and_test", "headline_results", "codec_sources", "execution_class"],
    "reports/receipts/cyber_llama_kv_compression_multimodel.json": ["capture_policy", "models", "cross_model_summary", "provenance"],
    "reports/receipts/cyber_llama_kv_attention_bench_round2.json": ["round"],
}


def check_required(obj: dict[str, Any], fields: list[str]) -> dict[str, Any]:
    missing = [field for field in fields if field not in obj]
    empty: list[str] = []
    for field in fields:
        if field in missing:
            continue
        value = obj[field]
        if isinstance(value, (str, list, dict)) and len(value) == 0:
            empty.append(field)
    if missing or empty:
        return check("required_fields", FAIL, f"missing={missing} empty={empty}")
    return check("required_fields", PASS, f"{len(fields)} required fields present and non-empty")


def check_labels(obj: dict[str, Any]) -> dict[str, Any]:
    labels = obj.get("labels")
    if not isinstance(labels, dict) or not labels:
        return check("labels_typed", FAIL, "labels object missing or empty")
    bad = [
        f"{key}={value!r}"
        for key, value in labels.items()
        if not isinstance(value, str) or not LABEL_RE.match(value.strip())
    ]
    if bad:
        return check("labels_typed", FAIL, f"untyped labels: {bad}")
    return check("labels_typed", PASS, f"{len(labels)} labels typed: {sorted(labels.values())}")


def check_status_field(obj: dict[str, Any], name: str = "capture_status") -> dict[str, Any]:
    if name not in obj:
        return check(f"{name}_typed", NODATA, f"{name} not present")
    kind = typed_status(obj[name])
    if kind in {"ok", "nodata", "red"}:
        return check(f"{name}_typed", PASS, f"{name}={obj[name]!r} ({kind})")
    return check(f"{name}_typed", FAIL, f"{name}={obj[name]!r} classified {kind}")


def check_prompt_policy(obj: dict[str, Any], policy_holder: dict[str, Any] | None) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    policy = ""
    if isinstance(policy_holder, dict):
        policy = str(policy_holder.get("prompt_policy") or "")
    prompt_hits = scan_prompt_text(obj)
    if "only sha256" in policy.lower():
        if prompt_hits:
            checks.append(check("raw_prompt_absent", FAIL, f"policy declares hash-only but prompt text found: {prompt_hits[:6]}"))
        else:
            checks.append(check("raw_prompt_absent", PASS, "declared hash-only prompt policy; no prompt text found"))
    else:
        checks.append(check("raw_prompt_absent", NODATA, f"no hash-only prompt policy declared; prompt text hits={prompt_hits[:6]}"))
    prompt_sha = obj.get("prompt_sha256")
    if isinstance(prompt_sha, str):
        checks.append(
            check("prompt_sha_wellformed", PASS if SHA64_RE.match(prompt_sha) else FAIL, f"prompt_sha256={prompt_sha[:16]}...")
        )
    return checks


def check_no_secret(obj: Any, where: str) -> dict[str, Any]:
    hits = scan_secrets(obj)
    if hits:
        return check("no_secret_material", FAIL, f"secret-like material in {where}: {hits[:8]}")
    return check("no_secret_material", PASS, f"no secret-like patterns or secret-key values in {where}")


def check_no_raw_kv(obj: Any) -> dict[str, Any]:
    hits = scan_raw_kv(obj)
    if hits:
        return check("no_raw_kv_payload", FAIL, f"raw/large KV-like payloads: {hits[:8]}")
    return check("no_raw_kv_payload", PASS, "no numeric tensor arrays, KV blobs or base64/hex payloads detected")


def stored_hash_checks_note(obj: dict[str, Any]) -> dict[str, Any]:
    stored = obj.get("hash_checks")
    if not isinstance(stored, dict):
        return check("stored_hash_check_booleans", NODATA, "no hash_checks object")
    return check(
        "stored_hash_check_booleans",
        NODATA,
        f"{len(stored)} stored boolean(s) recorded but NOT used as evidence; every digest in this audit is recomputed",
        stored=stored,
    )


def check_ratio_invariants(obj: Any) -> dict[str, Any]:
    """compression_ratio must equal raw_bytes/encoded_bytes where both exist."""
    checked = 0
    bad: list[str] = []
    for path, _key, value in walk_items(obj):
        if not isinstance(value, dict) or not all(k in value for k in ("raw_bytes", "encoded_bytes", "compression_ratio")):
            continue
        raw, encoded, ratio = value["raw_bytes"], value["encoded_bytes"], value["compression_ratio"]
        if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (raw, encoded, ratio)):
            continue
        if raw > 0 and encoded > 0:
            checked += 1
            expected = raw / encoded
            if abs(expected - ratio) > 1e-9 * max(1.0, abs(expected)):
                bad.append(f"{path}: ratio={ratio} raw/encoded={expected:.12f}")
        rows_ok, rows_total = value.get("rows_ok"), value.get("rows_total")
        if isinstance(rows_ok, int) and isinstance(rows_total, int) and rows_ok > rows_total:
            bad.append(f"{path}: rows_ok {rows_ok} > rows_total {rows_total}")
    return check("ratio_invariants", PASS if checked and not bad else (FAIL if bad else NODATA), f"{checked} compression rows checked" + (f"; violations={bad[:8]}" if bad else ("" if checked else "; no raw_bytes/encoded_bytes/compression_ratio rows in this file")))


def check_headline_gains(obj: dict[str, Any], rel_tol_abs: float = 5e-3) -> dict[str, Any]:
    """ratio_gain_pct must equal (kvrot_ratio/kvql_ratio - 1)*100 (2-dp rounding)."""
    headline = obj.get("headline_results")
    if not isinstance(headline, dict) or not headline:
        return check("headline_gain_invariants", NODATA, "no headline_results block")
    bad: list[str] = []
    checked = 0
    for name, entry in headline.items():
        if not isinstance(entry, dict):
            continue
        kvql, kvrot, claimed = entry.get("kvql_ratio"), entry.get("kvrot_ratio"), entry.get("ratio_gain_pct")
        if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (kvql, kvrot, claimed)) or kvql == 0:
            continue
        checked += 1
        expected = (kvrot / kvql - 1.0) * 100.0
        if abs(expected - claimed) > rel_tol_abs:
            bad.append(f"{name}: claimed {claimed} recomputed {expected:.6f}")
    return check("headline_gain_invariants", PASS if not bad else FAIL, f"{checked} headline rows checked (2-dp rounding tolerance {rel_tol_abs})" + (f"; violations={bad[:8]}" if bad else ""))


def audit_kv_receipt(repo: Path, rel: str, record: dict[str, Any], obj: dict[str, Any]) -> None:
    checks = record.setdefault("checks", [])
    checks.append(verify_payload_seal(obj))
    required = REQUIRED_JSON["kv_receipt"] + REQUIRED_JSON_EXTRA.get(rel, [])
    checks.append(check_required(obj, required))
    checks.append(check_labels(obj))
    checks.append(check_status_field(obj))
    holder = obj.get("capture_provenance") if isinstance(obj.get("capture_provenance"), dict) else obj.get("capture_policy")
    checks.extend(check_prompt_policy(obj, holder if isinstance(holder, dict) else None))
    checks.append(check_no_secret(obj, rel))
    checks.append(check_no_raw_kv(obj))
    checks.append(check_ratio_invariants(obj))
    checks.append(check_headline_gains(obj))
    if rel.endswith("cyber_llama_kv_compression_multimodel.json"):
        models = obj.get("models") if isinstance(obj.get("models"), list) else []
        summary = obj.get("cross_model_summary") if isinstance(obj.get("cross_model_summary"), dict) else {}
        provenance = obj.get("provenance") if isinstance(obj.get("provenance"), dict) else {}
        observed = sum(1 for model in models if str(model.get("capture_status", "")).startswith("OBSERVED"))
        nodata = sum(1 for model in models if str(model.get("capture_status", "")).startswith("NODATA"))
        problems = []
        if summary.get("observed_models") != observed:
            problems.append(f"observed_models claimed {summary.get('observed_models')} recomputed {observed}")
        if summary.get("nodata_models") != nodata:
            problems.append(f"nodata_models claimed {summary.get('nodata_models')} recomputed {nodata}")
        if provenance.get("model_count") != len(models):
            problems.append(f"model_count claimed {provenance.get('model_count')} actual {len(models)}")
        checks.append(
            check(
                "model_summary_counts_recomputed",
                PASS if not problems else FAIL,
                f"models={len(models)} observed={observed} nodata={nodata}" + (f"; problems={problems}" if problems else ""),
            )
        )
    checks.append(stored_hash_checks_note(obj))
    checks.append(verify_artifacts(repo, collect_artifacts(obj)))


# ---------------------------------------------------------------------------
# Attention bench checks (R279 / R286)
# ---------------------------------------------------------------------------


def extract_metrics_texts(canonical_json: str) -> list[tuple[str, str]]:
    """Return [(claimed metrics_sha256, exact metrics text)] in document order."""
    out: list[tuple[str, str]] = []
    pattern = re.compile(r'"metrics_sha256":"([0-9a-f]{64})","metrics":')
    for match in pattern.finditer(canonical_json):
        start = match.end()
        if start >= len(canonical_json) or canonical_json[start] != "{":
            continue
        depth = 0
        end = None
        for index in range(start, len(canonical_json)):
            char = canonical_json[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    end = index + 1
                    break
        if end is not None:
            out.append((match.group(1), canonical_json[start:end]))
    return out


def attention_rows(obj: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for fixture in obj.get("fixtures", []):
        fixture_id = fixture.get("fixture_id")
        for row in (fixture.get("r240_report") or {}).get("rows", []):
            rows[(fixture_id, row.get("codec_id"))] = row
    return rows


def audit_attention_bench(repo: Path, rel: str, record: dict[str, Any], obj: dict[str, Any]) -> None:
    checks = record.setdefault("checks", [])
    checks.append(verify_payload_seal(obj))
    checks.append(check_required(obj, REQUIRED_JSON["attention_bench"] + REQUIRED_JSON_EXTRA.get(rel, [])))
    checks.append(check_labels(obj))
    checks.append(check_no_secret(obj, rel))
    checks.append(check_no_raw_kv(obj))
    checks.append(check_ratio_invariants(obj))
    checks.append(stored_hash_checks_note(obj))
    checks.append(verify_artifacts(repo, collect_artifacts(obj)))

    # capture status + prompt policy
    capture = obj.get("capture") if isinstance(obj.get("capture"), dict) else {}
    if "status" in capture:
        kind = typed_status(capture["status"])
        checks.append(check("capture_status_typed", PASS if kind in {"ok", "nodata", "red"} else FAIL, f"capture.status={capture['status']!r} ({kind})"))
    else:
        checks.append(check("capture_status_typed", NODATA, "capture.status absent"))

    fixtures = obj.get("fixtures") if isinstance(obj.get("fixtures"), list) else []
    if not fixtures:
        checks.append(check("fixtures_present", FAIL, "no fixtures"))
        return
    checks.append(check("fixtures_present", PASS, f"{len(fixtures)} fixtures"))

    # row_status_counts must equal the recomputed row statuses
    declared = obj.get("row_status_counts") if isinstance(obj.get("row_status_counts"), dict) else {}
    actual: dict[str, int] = {}
    for _key, row in attention_rows(obj).items():
        status = row.get("status")
        bucket = "NODATA" if isinstance(status, str) and status.startswith("NODATA") else ("RED" if isinstance(status, str) and status.startswith("RED") else "OBSERVED")
        actual[bucket] = actual.get(bucket, 0) + 1
    diffs = {k: (declared.get(k), actual.get(k, 0)) for k in set(declared) | set(actual) if declared.get(k, 0) != actual.get(k, 0)}
    checks.append(
        check(
            "row_status_counts_recomputed",
            PASS if not diffs else FAIL,
            f"declared={declared} recomputed={actual}" + ("" if not diffs else f" diffs={diffs}"),
        )
    )
    nodata_rows = actual.get("NODATA", 0)
    checks.append(
        check(
            "nodata_rows",
            PASS,
            f"NODATA rows={nodata_rows} (recomputed); OBSERVED rows={actual.get('OBSERVED', 0)}; RED rows={actual.get('RED', 0)}",
        )
    )

    # per-row status is OBSERVED even on synthetic fixtures: the row-level
    # provenance discriminator is fixture.label + row.synthetic_baseline.
    synthetic_sets = []
    control_sets = []
    registry_lossless = {entry.get("id") for entry in (obj.get("registry") or []) if isinstance(entry, dict) and entry.get("lossless_control")}
    for fixture in fixtures:
        rows = (fixture.get("r240_report") or {}).get("rows") or []
        synthetic_sets.append(frozenset(row.get("codec_id") for row in rows if row.get("synthetic_baseline")))
        control_sets.append(frozenset(row.get("codec_id") for row in rows if row.get("control")))
    checks.append(
        check(
            "synthetic_baseline_set_consistent",
            PASS if len(set(synthetic_sets)) == 1 else FAIL,
            f"per-fixture synthetic_baseline codec sets equal={len(set(synthetic_sets)) == 1}; size={len(synthetic_sets[0]) if synthetic_sets else 0}; "
            "row.status stays OBSERVED, so fixture.label + synthetic_baseline are the provenance discriminators",
        )
    )
    checks.append(
        check(
            "control_rows_match_registry",
            PASS if all(control == registry_lossless for control in control_sets) else FAIL,
            f"row control ids per fixture={[sorted(c) for c in control_sets][:2]}; registry lossless_control ids={sorted(registry_lossless)}",
        )
    )

    # fixture label / data provenance / status consistency
    label_values = set((obj.get("labels") or {}).values()) if isinstance(obj.get("labels"), dict) else set()
    bad_labels: list[str] = []
    for fixture in fixtures:
        fid = fixture.get("fixture_id")
        label = fixture.get("label")
        prov = str(fixture.get("data_provenance") or "")
        if not isinstance(label, str) or not LABEL_RE.match(label.strip()):
            bad_labels.append(f"{fid}: untyped label {label!r}")
        elif label_values and label not in label_values:
            bad_labels.append(f"{fid}: label {label!r} not declared in labels map")
        if label == "SYNTHETIC" and prov != "SYNTHETIC":
            bad_labels.append(f"{fid}: SYNTHETIC label but data_provenance={prov[:40]!r}")
        if isinstance(label, str) and label.startswith("OBSERVED") and not prov.startswith("OBSERVED:"):
            bad_labels.append(f"{fid}: OBSERVED label but data_provenance={prov[:40]!r}")
        status_kind = typed_status(fixture.get("status"))
        if status_kind not in {"ok", "nodata", "red"}:
            bad_labels.append(f"{fid}: fixture status {fixture.get('status')!r} ({status_kind})")
    checks.append(
        check(
            "fixture_labels_and_provenance",
            PASS if not bad_labels else FAIL,
            f"{len(fixtures)} fixtures checked; violations={bad_labels[:8]}",
        )
    )

    # fixture hashes: outer fixture anchor must equal the embedded R240 report
    # anchor, and the seeded-query digest must be shared across fixtures.
    outer_inner: list[str] = []
    captured_query_hashes: set[str] = set()
    key_hashes: set[str] = set()
    for fixture in fixtures:
        fid = fixture.get("fixture_id")
        report = fixture.get("r240_report") or {}
        for field in ("keys_sha256", "values_sha256", "queries_sha256"):
            if field in report:
                if fixture.get(field) != report.get(field):
                    outer_inner.append(
                        f"{fid}:{field} outer {str(fixture.get(field))[:12]} != r240_report {str(report.get(field))[:12]}"
                    )
                if field == "queries_sha256" and str(fixture.get("label")) == "OBSERVED-CAPTURED":
                    captured_query_hashes.add(report[field])
                elif field == "keys_sha256":
                    key_hashes.add(report[field])
    checks.append(
        check(
            "fixture_outer_inner_hash_consistency",
            PASS if not outer_inner else FAIL,
            f"{len(fixtures)} fixtures checked; outer fixture anchors match embedded R240 report"
            if not outer_inner else f"violations={outer_inner[:8]}",
        )
    )
    checks.append(
        check(
            "queries_sha_shared_across_captured_fixtures",
            PASS if len(captured_query_hashes) == 1 else FAIL,
            f"distinct queries_sha256 among OBSERVED-CAPTURED fixtures={len(captured_query_hashes)} "
            f"(same seeded queries expected); distinct keys_sha256 across all fixtures={len(key_hashes)} (per-fixture KV differs as expected)",
        )
    )

    # per-fixture R240 report seals and per-row metrics hashes
    seal_bad: list[str] = []
    metrics_ok = 0
    metrics_bad: list[str] = []
    for fixture in fixtures:
        fid = fixture.get("fixture_id")
        canonical_json = fixture.get("r240_report_canonical_json")
        claimed = fixture.get("r240_report_sha256")
        if not isinstance(canonical_json, str) or not isinstance(claimed, str):
            seal_bad.append(f"{fid}: canonical_json or sha missing")
            continue
        recomputed = sha256_bytes(canonical_json.encode("utf-8"))
        if recomputed != claimed:
            seal_bad.append(f"{fid}: r240_report_sha256 claimed {claimed[:12]} != recomputed {recomputed[:12]}")
        try:
            parsed = json.loads(canonical_json)
        except json.JSONDecodeError as exc:
            seal_bad.append(f"{fid}: canonical_json does not parse: {exc}")
            continue
        if parsed != fixture.get("r240_report"):
            seal_bad.append(f"{fid}: canonical_json semantic content != stored r240_report")
        texts = extract_metrics_texts(canonical_json)
        rows = (fixture.get("r240_report") or {}).get("rows") or []
        if len(texts) != len(rows):
            metrics_bad.append(f"{fid}: {len(texts)} metrics texts for {len(rows)} rows")
        for (claimed_metrics, text), row in zip(texts, rows):
            recomputed_metrics = sha256_bytes(text.encode("utf-8"))
            if recomputed_metrics == claimed_metrics == row.get("metrics_sha256"):
                metrics_ok += 1
            else:
                metrics_bad.append(
                    f"{fid}:{row.get('codec_id')}: claim {claimed_metrics[:12]} text {recomputed_metrics[:12]} row {str(row.get('metrics_sha256'))[:12]}"
                )
    checks.append(
        check(
            "r240_report_seals",
            PASS if not seal_bad else FAIL,
            f"{len(fixtures)} canonical report seals recomputed" if not seal_bad else f"violations={seal_bad[:6]}",
        )
    )
    checks.append(
        check(
            "row_metrics_sha256_recomputed",
            PASS if not metrics_bad else FAIL,
            f"{metrics_ok} row metric digests recomputed from the canonical report text" if not metrics_bad else f"violations={metrics_bad[:6]}",
        )
    )

    # registry ids must all appear as row codec ids
    registry = obj.get("registry") if isinstance(obj.get("registry"), list) else []
    registry_ids = {entry.get("id") for entry in registry if isinstance(entry, dict)}
    row_ids = {key[1] for key in attention_rows(obj)}
    missing_ids = sorted(str(x) for x in registry_ids - row_ids)
    extra_ids = sorted(str(x) for x in row_ids - registry_ids)
    checks.append(
        check(
            "registry_matches_rows",
            PASS if not missing_ids and not extra_ids else FAIL,
            f"registry={len(registry_ids)} row codec ids={len(row_ids)} missing={missing_ids[:8]} extra={extra_ids[:8]}",
        )
    )


# ---------------------------------------------------------------------------
# JSONL checks
# ---------------------------------------------------------------------------


BASE_ROW_FIELDS = ["receipt_sha256", "suite", "timestamp_utc", "status", "hash_canonicalization", "schema"]
REQUIRED_ROW_FIELDS = {
    "reports/receipts/cyber_llama_loop_5gguf_validation.jsonl": BASE_ROW_FIELDS + [
        "index", "model_path", "model_sha256", "libllama_path", "libllama_sha256",
        "server_bin_path", "server_bin_sha256", "k1_control", "dola_config", "loop_config",
    ],
    "reports/receipts/cyber_llama_loop_5gguf_loop_matched.jsonl": BASE_ROW_FIELDS + [
        "index", "model_path", "model_sha256", "libllama_path", "libllama_sha256",
        "server_bin_path", "server_bin_sha256", "k1_control", "dola_config", "loop_config",
        "matched_control_summary", "core_passes_k1", "core_passes_k2",
    ],
    "reports/receipts/cyber_llama_loop_ab_bench_v7.jsonl": BASE_ROW_FIELDS + ["row_kind", "k1_control", "loop_config"],
}
PROVENANCE_KEYS = ["model_path", "model_sha256", "libllama_path", "libllama_sha256", "server_bin_path", "server_bin_sha256"]


def verify_row_self_hash(line_text: str, obj: dict[str, Any]) -> tuple[str, str]:
    """Return (verdict, detail): verified-sorted / verified-legacy / mismatch / unverifiable."""
    claimed = obj.get("receipt_sha256")
    if not isinstance(claimed, str) or not SHA64_RE.match(claimed):
        return "mismatch", f"receipt_sha256 missing or not 64-hex: {claimed!r}"
    declared = str(obj.get("hash_canonicalization") or "")
    if "sort_keys=true" in declared:
        canonical_line = canonical(obj)
        if canonical_line != line_text:
            return "mismatch", "row bytes are not the canonical sorted compact JSON"
        body = {key: value for key, value in obj.items() if key != "receipt_sha256"}
        recomputed = sha256_bytes(canonical(body).encode("utf-8"))
        if recomputed != claimed:
            return "mismatch", f"claimed {claimed} != recomputed {recomputed}"
        return "verified-sorted", "sorted-canonical row bytes and payload digest recomputed"
    match = TRAILING_SHA_RE.search(line_text)
    if match and match.group(2) == claimed:
        payload_text = line_text[: match.start()] + "}"
        recomputed = sha256_bytes(payload_text.encode("utf-8"))
        if recomputed != claimed:
            return "mismatch", f"legacy payload claimed {claimed} != recomputed {recomputed}"
        return "verified-legacy", "legacy original-order payload digest recomputed"
    return "unverifiable", "unrecognized row layout / canonicalization declaration"


def audit_jsonl(repo: Path, rel: str, record: dict[str, Any], kind: str) -> None:
    checks = record.setdefault("checks", [])
    path = repo / rel
    lines = path.read_bytes().splitlines()
    rows: list[dict[str, Any]] = []
    parse_errors: list[str] = []
    blank_lines: list[int] = []
    for number, raw in enumerate(lines, 1):
        text = raw.decode("utf-8")
        if not text.strip():
            blank_lines.append(number)
            continue
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            parse_errors.append(f"line {number}: {exc}")
            continue
        if not isinstance(obj, dict):
            parse_errors.append(f"line {number}: not a JSON object")
            continue
        rows.append(obj)
        verdict, detail = verify_row_self_hash(text, obj)
        checks.append(
            check(f"row_self_hash[{number}]", PASS if verdict.startswith("verified") else (NODATA if verdict == "unverifiable" else FAIL),
                  f"{verdict}: {detail}", scheme=verdict)
        )
    checks.append(
        check(
            "jsonl_parse",
            PASS if not parse_errors and not blank_lines else FAIL,
            f"{len(rows)} rows parsed" + (f"; errors={parse_errors[:5]}" if parse_errors else "") + (f"; blank lines={blank_lines[:5]}" if blank_lines else ""),
        )
    )

    # aggregate self-hash summary (one compact check instead of only per-row entries)
    schemes: dict[str, int] = {}
    for entry in checks:
        if entry["check"].startswith("row_self_hash[") and entry.get("scheme"):
            schemes[entry["scheme"]] = schemes.get(entry["scheme"], 0) + 1
    checks.append(check("row_self_hash_summary", PASS if set(schemes) <= {"verified-sorted", "verified-legacy"} else FAIL, f"schemes={schemes} rows={len(rows)}"))

    # duplicates / ordering
    hashes = [row.get("receipt_sha256") for row in rows]
    duplicates = sorted({value for value in hashes if hashes.count(value) > 1})
    checks.append(check("receipt_sha_unique", PASS if not duplicates else FAIL, f"{len(set(hashes))} unique of {len(hashes)}" + (f"; duplicates={duplicates[:5]}" if duplicates else "")))
    indexes = [row.get("index") for row in rows if "index" in row]
    if indexes:
        expected = list(range(len(indexes)))
        checks.append(check("index_sequence", PASS if indexes == expected else FAIL, f"indexes={indexes}"))
    else:
        checks.append(check("index_sequence", NODATA, "no index field in this file"))

    # required fields per row
    required = REQUIRED_ROW_FIELDS.get(rel, BASE_ROW_FIELDS)
    missing: list[str] = []
    for number, row in enumerate(rows, 1):
        for field in required:
            if field not in row or row[field] is None:
                missing.append(f"row {number}: {field}")
        if row.get("row_kind") == "metadata":
            for field in ("models", "provenance"):
                if not row.get(field):
                    missing.append(f"row {number}: {field} (metadata row)")
    checks.append(check("required_fields", PASS if not missing else FAIL, f"{len(required)} fields/row; missing={missing[:10]}"))
    missing_alg = [f"row {n}" for n, row in enumerate(rows, 1) if "hash_alg" not in row]
    checks.append(
        check(
            "hash_alg_declared",
            PASS if not missing_alg else WARN,
            "every row names hash_alg" if not missing_alg else f"{len(missing_alg)} row(s) omit hash_alg while declaring hash_canonicalization: {missing_alg[:8]}",
        )
    )
    suites = sorted({str(row.get("suite")) for row in rows})
    variants = sorted({str(row.get("receipt_variant")) for row in rows if row.get("receipt_variant")})
    if rel.endswith("loop_matched.jsonl") and "cyber_llama_loop_5gguf_validation" in suites:
        checks.append(check("suite_identity", WARN, f"matched-control rows reuse suite={suites}; discriminator receipt_variant={variants}"))
    else:
        checks.append(check("suite_identity", PASS, f"suites={suites}" + (f"; receipt_variant={variants}" if variants else "")))

    # timestamps
    bad_ts = [row.get("timestamp_utc") for row in rows if not isinstance(row.get("timestamp_utc"), str) or not TIMESTAMP_RE.match(row["timestamp_utc"])]
    checks.append(check("timestamp_utc_format", PASS if not bad_ts else FAIL, f"{len(rows) - len(bad_ts)}/{len(rows)} rows ISO-8601 UTC" + (f"; bad={bad_ts[:5]}" if bad_ts else "")))

    # statuses typed + NODATA / timeout accounting
    rows_nodata: list[str] = []
    rows_timeout: list[str] = []
    untyped: list[str] = []
    for number, row in enumerate(rows, 1):
        status = row.get("status")
        kind_status = typed_status(status)
        if kind_status not in {"ok", "nodata", "red"}:
            untyped.append(f"row {number}: {status!r} ({kind_status})")
        if kind_status == "nodata":
            rows_nodata.append(f"row {number}: {status}")
        blob = json.dumps(row)
        if "timeout" in blob.lower():
            rows_timeout.append(f"row {number}: {status}")
    checks.append(check("status_typed", PASS if not untyped else FAIL, f"NODATA rows={len(rows_nodata)} timeout rows={len(rows_timeout)} untyped={untyped[:6]}"))
    checks.append(check("nodata_rows_typed", PASS if all(typed_status(row.get('status')) == 'nodata' for row in rows if isinstance(row.get('status'), str) and row['status'].startswith('NODATA')) else FAIL, f"{rows_nodata[:8]}"))
    checks.append(check("timeout_rows", PASS if rows_timeout else NODATA, f"rows mentioning timeout={len(rows_timeout)}: {rows_timeout[:8]}" if rows_timeout else "no timeout rows"))

    # timeout vs elapsed
    overruns: list[str] = []
    for number, row in enumerate(rows, 1):
        timeout = row.get("timeout_sec")
        elapsed = row.get("elapsed_ms")
        if isinstance(timeout, (int, float)) and isinstance(elapsed, (int, float)) and elapsed > timeout * 1000:
            overruns.append(f"row {number}: elapsed_ms={elapsed} > timeout_sec*1000={timeout * 1000}")
    has_timings = any(isinstance(row.get("timeout_sec"), (int, float)) and isinstance(row.get("elapsed_ms"), (int, float)) for row in rows)
    if overruns:
        checks.append(check("elapsed_within_timeout", FAIL, f"{len(overruns)} overruns: {overruns[:5]}"))
    elif has_timings:
        checks.append(check("elapsed_within_timeout", PASS, "all elapsed_ms within timeout_sec"))
    else:
        checks.append(check("elapsed_within_timeout", NODATA, "no timeout_sec/elapsed_ms pair in these rows"))

    # provenance anchors + on-disk verification
    anchor_problems: list[str] = []
    on_disk: dict[str, str] = {}
    path_only: set[str] = set()
    for number, row in enumerate(rows, 1):
        row_kind = row.get("row_kind")
        if row_kind == "summary":
            continue  # typed NODATA summary row; no provenance by design
        if kind == "ab_jsonl":
            # v7 metadata row: model paths live under models[], server/lib under provenance.
            models = row.get("models")
            if isinstance(models, list) and models:
                for model in models:
                    if isinstance(model, dict) and isinstance(model.get("path"), str) and model["path"]:
                        path_only.add(model["path"])
                    else:
                        anchor_problems.append(f"row {number}: models[] entry without path")
            else:
                anchor_problems.append(f"row {number}: metadata row has no models list")
            provenance = row.get("provenance")
            if isinstance(provenance, dict):
                for key in ("libllama_path", "libllama_sha256", "server_bin_path", "server_bin_sha256"):
                    value = provenance.get(key)
                    if not value:
                        anchor_problems.append(f"row {number}: provenance.{key} missing")
                    elif key.endswith("_sha256") and not SHA64_RE.match(str(value)):
                        anchor_problems.append(f"row {number}: provenance.{key} not 64-hex")
                for path_key, sha_key in (("libllama_path", "libllama_sha256"), ("server_bin_path", "server_bin_sha256")):
                    target = provenance.get(path_key)
                    claimed = provenance.get(sha_key)
                    if isinstance(target, str) and isinstance(claimed, str) and SHA64_RE.match(claimed):
                        on_disk[target] = claimed
            else:
                anchor_problems.append(f"row {number}: metadata row has no provenance object")
            continue
        for key in PROVENANCE_KEYS:
            if key not in row:
                anchor_problems.append(f"row {number}: missing {key}")
            elif key.endswith("_sha256") and (not isinstance(row[key], str) or not SHA64_RE.match(row[key])):
                anchor_problems.append(f"row {number}: {key} not 64-hex")
        for path_key, sha_key in (("model_path", "model_sha256"), ("libllama_path", "libllama_sha256"), ("server_bin_path", "server_bin_sha256")):
            target = row.get(path_key)
            claimed = row.get(sha_key)
            if isinstance(target, str) and isinstance(claimed, str) and SHA64_RE.match(claimed):
                on_disk[target] = claimed
    checks.append(
        check(
            "provenance_anchors",
            PASS if not anchor_problems else FAIL,
            "anchors present on measured/metadata rows; summary NODATA rows exempt"
            if not anchor_problems else f"problems={anchor_problems[:8]}",
        )
    )
    verified = 0
    absent = 0
    mismatch: list[str] = []
    for target, claimed in sorted(on_disk.items()):
        if os.path.isfile(target):
            actual = sha256_file(target)
            if actual == claimed:
                verified += 1
            else:
                mismatch.append(f"{target}: claimed {claimed[:12]} actual {actual[:12]}")
        else:
            absent += 1
    path_only_absent = sorted(p for p in path_only if not os.path.isfile(p))
    checks.append(
        check(
            "provenance_hashes_on_disk",
            PASS if not mismatch and absent == 0 else (FAIL if mismatch else NODATA),
            f"{verified} anchored file hashes verified on disk; absent={absent}; mismatched={mismatch[:5]}"
            + (f"; {len(path_only)} path-only anchor(s) have no SHA to verify ({path_only_absent[:3]} absent)" if path_only else ""),
        )
    )

    # no secrets / raw KV / prompt retention
    checks.append(check_no_secret(rows, rel))
    checks.append(check_no_raw_kv(rows))
    prompt_hits = scan_prompt_text(rows)
    if prompt_hits:
        checks.append(check("raw_prompt_retention", WARN, f"prompt text is stored (fixed generic prompt, not a secret): {prompt_hits[:6]}"))
    else:
        checks.append(check("raw_prompt_retention", PASS, "no prompt text stored"))

    # v7-specific: all rows NODATA (timeouts), no measured AB rows
    if kind == "ab_jsonl":
        observed = [row for row in rows if not (isinstance(row.get("status"), str) and row["status"].startswith("NODATA"))]
        checks.append(check("measured_rows", NODATA if not observed else PASS, f"{len(observed)} measured rows; {len(rows) - len(observed)} NODATA rows (all model timeouts)"))

    # K1 matched-control evidence: an explicit in_row flag, or an embedded
    # measured control (curl_rc/http_status/response/metrics), or NODATA.
    k1_rows = [row for row in rows if isinstance(row.get("k1_control"), dict)]
    in_row_true = [row for row in k1_rows if row["k1_control"].get("in_row") is True]
    measured_k1 = [
        row for row in k1_rows
        if any(key in row["k1_control"] for key in ("curl_rc", "http_status", "response_sha256", "metrics"))
    ]
    checks.append(
        check(
            "k1_control_evidence",
            PASS if (in_row_true or measured_k1) else NODATA,
            f"k1_control rows={len(k1_rows)}; in_row=true rows={len(in_row_true)}; embedded measured control rows={len(measured_k1)}"
            + ("" if (in_row_true or measured_k1) else " (companion matched receipt referenced, not embedded)"),
        )
    )

    # response digests and the stored K1/K2 equality boolean, recomputed
    response_bad: list[str] = []
    response_checked = 0
    pair_bad: list[str] = []
    pair_checked = 0
    for number, row in enumerate(rows, 1):
        text = row.get("response_text")
        content = row.get("response_content")
        claimed = row.get("response_sha256")
        if isinstance(claimed, str) and SHA64_RE.match(claimed):
            response_checked += 1
            candidates = [value for value in (text, content) if isinstance(value, str)]
            if not any(sha256_bytes(value.encode("utf-8")) == claimed for value in candidates):
                response_bad.append(f"row {number}: response_sha256 {claimed[:12]} matches neither response_text nor response_content")
        k1 = row.get("k1_control") if isinstance(row.get("k1_control"), dict) else None
        if k1 is not None and "pair_response_text_equal_k1_k2" in row and isinstance(k1.get("response_text"), str) and isinstance(text, str):
            pair_checked += 1
            recomputed = k1["response_text"] == text
            if bool(row["pair_response_text_equal_k1_k2"]) != recomputed:
                pair_bad.append(f"row {number}: stored {row['pair_response_text_equal_k1_k2']} recomputed {recomputed}")
    if response_checked:
        checks.append(check("response_sha256_recomputed", PASS if not response_bad else FAIL, f"{response_checked} response digests recomputed" + (f"; problems={response_bad[:6]}" if response_bad else "")))
    if pair_checked:
        checks.append(check("pair_response_equality_recomputed", PASS if not pair_bad else FAIL, f"{pair_checked} stored K1/K2 equality flags recomputed from stored texts" + (f"; problems={pair_bad[:6]}" if pair_bad else "")))
    checks.append(check("response_body_sha256", NODATA, "response body is not stored, so response_body_sha256 cannot be recomputed"))

    # matched-control internal consistency
    if rel.endswith("loop_matched.jsonl"):
        bad: list[str] = []
        for number, row in enumerate(rows, 1):
            summary = row.get("matched_control_summary") if isinstance(row.get("matched_control_summary"), dict) else {}
            k1 = row.get("k1_control") if isinstance(row.get("k1_control"), dict) else {}
            for flag in ("same_model", "same_prompt", "same_seed", "same_max_tokens", "same_temperature", "same_libllama", "same_server_bin"):
                if summary.get(flag) is not True:
                    bad.append(f"row {number}: matched_control_summary.{flag} is not true")
            if summary.get("control_passes") == summary.get("treatment_passes"):
                bad.append(f"row {number}: control_passes == treatment_passes ({summary.get('control_passes')})")
            if k1.get("differing_factor") in (None, ""):
                bad.append(f"row {number}: k1_control.differing_factor missing")
        checks.append(check("matched_control_internal", PASS if not bad else FAIL, "K1/K2 control fields internally consistent" if not bad else f"problems={bad[:8]}"))


# ---------------------------------------------------------------------------
# Manifests / HTML / reports
# ---------------------------------------------------------------------------


def audit_manifest(repo: Path, rel: str, record: dict[str, Any], obj: dict[str, Any]) -> None:
    checks = record.setdefault("checks", [])
    if not isinstance(obj, dict):
        checks.append(check("manifest_parse", FAIL, "manifest is not a JSON object"))
        return
    claimed = obj.get("manifest_sha256")
    body = {key: value for key, value in obj.items() if key != "manifest_sha256"}
    if rel == "reports/charts/chart_manifest.json":
        # Documented by its verifier scripts/verify/verify_receipts.sh:
        # json.dumps(body, ensure_ascii=True, separators=(",", ":")) - insertion order.
        seal_text = json.dumps(body, ensure_ascii=True, separators=(",", ":"))
        seal_scheme = "json.dumps(body, ensure_ascii=True, separators=(',',':')) preserving insertion order"
    else:
        # Documented by scripts/reports/generate_kv_compression_report.py.
        seal_text = canonical(body)
        seal_scheme = "json sort_keys=true separators=(',',':') ensure_ascii=false over manifest without manifest_sha256"
    recomputed = sha256_bytes(seal_text.encode("utf-8"))
    checks.append(
        check(
            "manifest_seal",
            PASS if isinstance(claimed, str) and claimed == recomputed else FAIL,
            f"claimed {str(claimed)[:16]}... recomputed {recomputed[:16]}...; canonicalization={seal_scheme}",
        )
    )
    artifacts = obj.get("artifacts") if isinstance(obj.get("artifacts"), list) else []
    checks.append(
        check(
            "manifest_counts",
            PASS if isinstance(obj.get("artifact_count"), int) and obj["artifact_count"] == len(artifacts) else FAIL,
            f"artifact_count={obj.get('artifact_count')} listed={len(artifacts)}",
        )
    )
    verified = 0
    problems: list[str] = []
    kinds: dict[str, int] = {}
    for artifact in artifacts:
        path = artifact.get("path")
        kinds[str(artifact.get("kind"))] = kinds.get(str(artifact.get("kind")), 0) + 1
        if not isinstance(path, str):
            problems.append("artifact without path")
            continue
        target = repo / path
        if not target.is_file():
            problems.append(f"{path}: absent")
            continue
        actual_sha = sha256_file(str(target))
        actual_bytes = target.stat().st_size
        if actual_sha != artifact.get("sha256"):
            problems.append(f"{path}: sha claimed {str(artifact.get('sha256'))[:12]} actual {actual_sha[:12]}")
        elif artifact.get("bytes") != actual_bytes:
            problems.append(f"{path}: bytes claimed {artifact.get('bytes')} actual {actual_bytes}")
        else:
            verified += 1
    checks.append(check("manifest_artifacts", PASS if not problems else FAIL, f"{verified}/{len(artifacts)} artifact sha256+bytes verified; kinds={kinds}" + (f"; problems={problems[:8]}" if problems else "")))

    sources = obj.get("sources") if isinstance(obj.get("sources"), list) else []
    source_problems: list[str] = []
    for source in sources:
        path = source.get("path") if isinstance(source, dict) else None
        if not isinstance(path, str):
            continue
        target = repo / path
        if not target.is_file():
            source_problems.append(f"{path}: absent")
        elif sha256_file(str(target)) != source.get("sha256"):
            source_problems.append(f"{path}: sha mismatch")
    if sources:
        checks.append(check("manifest_sources", PASS if not source_problems else FAIL, f"{len(sources)} source receipts checked" + (f"; problems={source_problems[:6]}" if source_problems else "")))
    else:
        checks.append(check("manifest_sources", NODATA, "manifest has no sources list"))


def audit_html(repo: Path, rel: str, record: dict[str, Any]) -> None:
    checks = record.setdefault("checks", [])
    text = (repo / rel).read_text(encoding="utf-8", errors="replace")
    checks.append(check("html_present", PASS if "<html" in text.lower() else FAIL, f"{len(text)} chars"))
    expected = [
        "cyber_llama_kv_compression_showdown.json",
        "cyber_llama_kv_compression_round2.json",
        "cyber_llama_kv_compression_multimodel.json",
    ]
    missing = [name for name in expected if name not in text]
    checks.append(check("html_references_sources", PASS if not missing else FAIL, f"missing={missing}"))
    showdown = repo / "reports/receipts/cyber_llama_kv_compression_showdown.json"
    payload_prefix = ""
    if showdown.is_file():
        payload_prefix = str(json.loads(showdown.read_text()).get("payload_sha256", ""))[:12]
    checks.append(
        check(
            "html_embeds_payload_prefix",
            PASS if payload_prefix and payload_prefix in text else NODATA,
            f"showdown payload prefix {payload_prefix!r} " + ("found" if payload_prefix and payload_prefix in text else "not found"),
        )
    )
    checks.append(check("html_render_fidelity", NODATA, "cannot verify visual rendering from bytes; only source references checked"))


# ---------------------------------------------------------------------------
# Cross-report consistency (integrity report / judge report)
# ---------------------------------------------------------------------------


def recompute_jsonl_stats(repo: Path, rel: str) -> dict[str, Any]:
    path = repo / rel
    stats: dict[str, Any] = {"rows": 0, "verified": 0, "unverifiable": 0, "mismatches": 0, "schemes": {}}
    if not path.is_file():
        stats["absent"] = True
        return stats
    for raw in path.read_bytes().splitlines():
        text = raw.decode("utf-8")
        if not text.strip():
            continue
        stats["rows"] += 1
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            stats["mismatches"] += 1
            continue
        verdict, _detail = verify_row_self_hash(text, obj)
        stats["schemes"][verdict] = stats["schemes"].get(verdict, 0) + 1
        if verdict.startswith("verified"):
            stats["verified"] += 1
        elif verdict == "unverifiable":
            stats["unverifiable"] += 1
        else:
            stats["mismatches"] += 1
    return stats


def audit_integrity_report(repo: Path, rel: str, record: dict[str, Any], obj: dict[str, Any]) -> None:
    checks = record.setdefault("checks", [])
    if not isinstance(obj, dict):
        checks.append(check("integrity_report_parse", FAIL, "not a JSON object"))
        return
    verdict = obj.get("verdict")
    checks.append(check("verdict_typed", PASS if typed_status(verdict) in {"ok", "nodata", "red"} else FAIL, f"verdict={verdict!r}"))
    compared = 0
    diffs: list[str] = []
    for section in ("primary_jsonl", "archive_jsonl"):
        block = obj.get(section) if isinstance(obj.get(section), dict) else {}
        for entry in block.get("by_file", []) if isinstance(block.get("by_file"), list) else []:
            path = entry.get("path")
            if not isinstance(path, str):
                continue
            mine = recompute_jsonl_stats(repo, path)
            compared += 1
            for key in ("rows", "verified", "unverifiable", "mismatches"):
                if entry.get(key) != mine.get(key):
                    diffs.append(f"{path}:{key} reported={entry.get(key)} recomputed={mine.get(key)}")
    checks.append(check("jsonl_aggregates_recomputed", PASS if not diffs else FAIL, f"{compared} JSONL files independently recomputed" + (f"; diffs={diffs[:10]}" if diffs else "")))

    manifest_path = "reports/charts/chart_manifest.json"
    manifest = repo / manifest_path
    if manifest.is_file():
        data = json.loads(manifest.read_text())
        claimed = data.get("manifest_sha256")
        # Same canonicalization as the chart-manifest verifier: insertion order.
        body_text = json.dumps(
            {k: v for k, v in data.items() if k != "manifest_sha256"},
            ensure_ascii=True,
            separators=(",", ":"),
        )
        recomputed = sha256_bytes(body_text.encode())
        reported = (obj.get("chart_manifest") or {}).get("manifest_sha256") if isinstance(obj.get("chart_manifest"), dict) else None
        checks.append(
            check(
                "chart_manifest_seal",
                PASS if claimed == recomputed and (reported in (None, recomputed)) else FAIL,
                f"file claimed={str(claimed)[:12]} recomputed={recomputed[:12]} integrity_report={str(reported)[:12]}",
            )
        )
    else:
        checks.append(check("chart_manifest_seal", NODATA, "reports/charts/chart_manifest.json absent"))


def audit_judge_report(repo: Path, rel: str, record: dict[str, Any], obj: dict[str, Any]) -> None:
    checks = record.setdefault("checks", [])
    if not isinstance(obj, dict):
        checks.append(check("judge_report_parse", FAIL, "not a JSON object"))
        return
    checks.append(check("verdict_typed", PASS if typed_status(obj.get("verdict")) in {"ok", "nodata", "red"} else FAIL, f"verdict={obj.get('verdict')!r}"))
    counts = obj.get("counts") if isinstance(obj.get("counts"), dict) else {}
    diffs: list[str] = []
    rows_total = 0
    for entry in obj.get("files", []) if isinstance(obj.get("files"), list) else []:
        path = entry.get("path")
        if not isinstance(path, str):
            continue
        mine = recompute_jsonl_stats(repo, path)
        rows_total += mine["rows"]
        if entry.get("rows") != mine["rows"]:
            diffs.append(f"{path}: rows reported={entry.get('rows')} recomputed={mine['rows']}")
        if entry.get("verified") != mine["verified"]:
            diffs.append(f"{path}: verified reported={entry.get('verified')} recomputed={mine['verified']}")
        if entry.get("unverifiable") != mine["unverifiable"]:
            diffs.append(f"{path}: unverifiable reported={entry.get('unverifiable')} recomputed={mine['unverifiable']}")
    if counts.get("rows_in_scope") is not None and counts.get("rows_in_scope") != rows_total:
        diffs.append(f"rows_in_scope reported={counts.get('rows_in_scope')} recomputed={rows_total}")
    checks.append(check("judge_counts_recomputed", PASS if not diffs else FAIL, f"{rows_total} rows across in-scope files" + (f"; diffs={diffs[:10]}" if diffs else "")))

    # The judge counts loop-k1:present when the k1 field merely exists. Independently,
    # the v7 rows declare k1_control.in_row=false with a NODATA status.
    v7 = repo / "reports/receipts/cyber_llama_loop_ab_bench_v7.jsonl"
    if v7.is_file():
        rows = [json.loads(line) for line in v7.read_text().splitlines() if line.strip()]
        with_k1 = [row for row in rows if isinstance(row.get("k1_control"), dict)]
        in_row = [row for row in with_k1 if row["k1_control"].get("in_row") is True]
        judge_v7 = next((entry for entry in obj.get("files", []) if entry.get("path") == "reports/receipts/cyber_llama_loop_ab_bench_v7.jsonl"), None)
        judge_controls = judge_v7.get("controls", {}) if isinstance(judge_v7, dict) else {}
        judge_k1_present = sum(value for key, value in judge_controls.items() if key.startswith("present:loop-k1"))
        if judge_k1_present and not in_row:
            checks.append(
                check(
                    "judge_k1_interpretation",
                    WARN,
                    f"judge reports loop-k1:present for {judge_k1_present} row(s), but k1_control.in_row=true in {len(in_row)}/{len(with_k1)} row(s); "
                    "the judge counts field presence, not an in-row matched control",
                )
            )
        else:
            checks.append(check("judge_k1_interpretation", PASS, f"judge k1 present={judge_k1_present}, in_row={len(in_row)}"))


# ---------------------------------------------------------------------------
# Cross-file checks
# ---------------------------------------------------------------------------


def audit_shared_rows(repo: Path, first: str, second: str) -> dict[str, Any]:
    a_path, b_path = repo / first, repo / second
    if not a_path.is_file() or not b_path.is_file():
        return check("r279_r286_shared_rows", NODATA, "one or both attention bench receipts absent")
    a = json.loads(a_path.read_text())
    b = json.loads(b_path.read_text())
    rows_a, rows_b = attention_rows(a), attention_rows(b)
    shared = set(rows_a) & set(rows_b)
    identical = [key for key in shared if rows_a[key] == rows_b[key]]
    differing = sorted(shared - set(identical))
    retained = {entry.get("id") for entry in a.get("registry", [])} <= {entry.get("id") for entry in b.get("registry", [])}
    status = PASS if shared and len(identical) == len(shared) and retained else FAIL
    detail = f"shared rows={len(shared)} identical={len(identical)} differing={len(differing)}; R279 registry ids retained in R286={retained}"
    if differing:
        detail += f"; first differing={differing[:5]}"
    return check("r279_r286_shared_rows", status, detail, shared=len(shared), identical=len(identical), differing=len(differing))


# ---------------------------------------------------------------------------
# Tamper test
# ---------------------------------------------------------------------------


def tamper_test(repo: Path, scratch: Path) -> dict[str, Any]:
    scratch.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {"json_receipt": None, "jsonl_row": None}
    source = repo / "reports/receipts/cyber_llama_kv_attention_bench.json"
    if source.is_file():
        data = json.loads(source.read_text())
        fixture = data["fixtures"][0]
        row = fixture["r240_report"]["rows"][0]
        row["metrics"]["softmax_kl"] = float(row["metrics"].get("softmax_kl", 0)) + 0.5
        copy = scratch / "tamper_attention.json"
        copy.write_text(json.dumps(data, indent=2, sort_keys=True))
        mutated = json.loads(copy.read_text())
        seal = verify_payload_seal(mutated)
        detected = seal["status"] == FAIL
        copy.unlink()
        result["json_receipt"] = {
            "source": "reports/receipts/cyber_llama_kv_attention_bench.json",
            "mutation": "fixtures[0].r240_report.rows[0].metrics.softmax_kl += 0.5 (payload_sha256 left unchanged)",
            "detected": detected,
            "detail": seal["detail"],
        }
    source_jsonl = repo / "reports/receipts/cyber_llama_loop_5gguf_validation.jsonl"
    if source_jsonl.is_file():
        lines = source_jsonl.read_text().splitlines()
        row = json.loads(lines[0])
        row["ctx_size"] = int(row.get("ctx_size", 0)) + 1
        mutated_line = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        verdict, detail = verify_row_self_hash(mutated_line, row)
        copy = scratch / "tamper_loop.jsonl"
        copy.write_text(mutated_line + "\n")
        copy.unlink()
        result["jsonl_row"] = {
            "source": "reports/receipts/cyber_llama_loop_5gguf_validation.jsonl",
            "mutation": "row 1 ctx_size += 1 then re-serialized canonically (receipt_sha256 left unchanged)",
            "detected": verdict == "mismatch",
            "detail": f"{verdict}: {detail}",
        }
    return result


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def summarize(record: dict[str, Any]) -> str:
    statuses = [entry["status"] for entry in record.get("checks", [])]
    if FAIL in statuses:
        return FAIL
    if NODATA in statuses:
        return NODATA
    if WARN in statuses:
        return WARN
    return PASS


def run_audit(repo: Path, scratch: Path) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    for rel, kind, required in FILES:
        record = file_record(repo, rel, kind, required)
        record["checks"] = []
        if not record["present"]:
            status = NODATA if not required else FAIL
            record["checks"].append(
                check("file_present", status, f"{rel} absent" + ("" if required else " (optional; typed NODATA)"))
            )
            record["status"] = summarize(record)
            files.append(record)
            continue

        record["checks"].append(check("file_present", PASS, f"{record['bytes']} bytes; sha256 {record['sha256']}"))

        if kind in {"kv_receipt", "attention_bench", "manifest", "integrity_report", "judge_report"}:
            try:
                obj = json.loads((repo / rel).read_text(encoding="utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                record["checks"].append(check("json_parse", FAIL, f"invalid UTF-8/JSON: {exc}"))
                record["status"] = summarize(record)
                files.append(record)
                continue
            record["checks"].append(check("json_parse", PASS, "valid UTF-8 JSON"))
            if kind == "kv_receipt":
                audit_kv_receipt(repo, rel, record, obj)
            elif kind == "attention_bench":
                audit_attention_bench(repo, rel, record, obj)
            elif kind == "manifest":
                audit_manifest(repo, rel, record, obj)
            elif kind == "integrity_report":
                audit_integrity_report(repo, rel, record, obj)
            elif kind == "judge_report":
                audit_judge_report(repo, rel, record, obj)
        elif kind in {"loop_jsonl", "ab_jsonl"}:
            audit_jsonl(repo, rel, record, kind)
        elif kind == "html_report":
            audit_html(repo, rel, record)
        elif kind == "optional_receipt":
            record["checks"].append(check("optional_receipt", NODATA, f"{rel} absent; nothing to verify"))
        record["status"] = summarize(record)
        files.append(record)

    cross = [audit_shared_rows(repo, R279_R286_SHARED[0], R279_R286_SHARED[1])]
    tamper = tamper_test(repo, scratch)

    flat_checks = [entry for record in files for entry in record.get("checks", [])] + cross
    counts = {status: sum(1 for entry in flat_checks if entry["status"] == status) for status in (PASS, FAIL, NODATA, WARN)}
    file_counts = {status: sum(1 for record in files if record["status"] == status) for status in (PASS, FAIL, NODATA, WARN)}

    findings: list[str] = []
    for record in files:
        for entry in record.get("checks", []):
            if entry["status"] in {FAIL, WARN}:
                findings.append(f"{record['path']} [{entry['status']}] {entry['check']}: {entry['detail'][:300]}")
    for entry in cross:
        if entry["status"] in {FAIL, WARN}:
            findings.append(f"cross-file [{entry['status']}] {entry['check']}: {entry['detail'][:300]}")

    limitations = [
        "Self-hash verification has no external anchor: a tamper that also recomputes payload_sha256/receipt_sha256 is not detectable from the receipt alone.",
        "Artifact anchors are only verifiable while the referenced external files remain on disk; absent ones are reported NODATA, never assumed.",
        "Source-tree SHA anchors that reference files outside this checkout cannot be recomputed here.",
        "The HTML report is checked for source references and payload prefixes only; visual rendering is not verifiable from bytes.",
        "Stored hash_checks booleans are recorded but never used as evidence in this audit.",
        "Producer-derived digests (keys/values/queries_sha256, metrics_sha256, r240_report_sha256) are verified for internal consistency and against the stored canonical text; this audit does not re-derive them from the raw KV binary or re-run the codecs.",
        "No live model quality claim is made or checked: the receipts themselves disclaim live quality; this audit checks integrity and honesty of labels, not model merit.",
    ]

    audit: dict[str, Any] = {
        "schema": "cyber.kv_loop_receipt_audit.v1",
        "auditor": "R301 independent judge/verification engineer (read-only subagent)",
        "generated_utc": now_utc(),
        "repo_root": str(repo),
        "mode": "read-only",
        "canonicalization": {
            "json_payload_seal": PAYLOAD_CANONICALIZATION,
            "jsonl_sorted_row": SORTED_CANONICALIZATION,
            "jsonl_legacy_row": "exact original-order payload text before trailing ,\"receipt_sha256\":\"<hex>\"}",
        },
        "trust_model": "Every digest recomputed from bytes/canonical JSON; stored boolean claims are not evidence.",
        "files": files,
        "cross_file": cross,
        "tamper_test": tamper,
        "summary": {
            "files": len(files),
            "file_status_counts": file_counts,
            "checks": len(flat_checks),
            "check_status_counts": counts,
            "verdict": FAIL if counts[FAIL] else ("PASS-WITH-NODATA" if counts[NODATA] else "PASS"),
        },
        "findings": findings,
        "limitations": limitations,
    }
    audit["seal"] = {
        "scheme": "payload_sha256 over canonical body without payload_sha256",
        "canonicalization": PAYLOAD_CANONICALIZATION,
        "verify_mode": "recompute-canonical-payload-and-compare (audit_kv_loop_receipts.py --verify)",
        "tamper_checked": True,
    }
    audit["payload_sha256"] = sha256_bytes(canonical(audit).encode("utf-8"))
    return audit


def verify_audit(path: Path) -> int:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"verify: NODATA:cannot-read-audit:{exc}")
        return 3
    if not isinstance(obj, dict) or "payload_sha256" not in obj:
        print("verify: FAIL audit has no payload_sha256")
        return 3
    claimed = obj["payload_sha256"]
    body = {key: value for key, value in obj.items() if key != "payload_sha256"}
    recomputed = sha256_bytes(canonical(body).encode("utf-8"))
    if recomputed == claimed:
        print(f"verify: PASS payload_sha256={claimed}")
        return 0
    print(f"verify: FAIL claimed {claimed} != recomputed {recomputed}")
    return 3


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument("--out", default=None)
    parser.add_argument("--scratch", default="/tmp/opencode/r301")
    parser.add_argument("--verify", default=None, metavar="AUDIT_JSON")
    args = parser.parse_args(argv)

    if args.verify:
        return verify_audit(Path(args.verify))

    repo = Path(args.repo).resolve()
    if not (repo / "reports").is_dir():
        print(f"audit_kv_loop_receipts: not a receipt tree: {repo}", file=sys.stderr)
        return 4
    scratch = Path(args.scratch)
    if not scratch.is_absolute():
        scratch = repo / scratch
    audit = run_audit(repo, scratch)

    out = Path(args.out) if args.out else repo / DEFAULT_OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    summary = audit["summary"]
    print(
        f"audit: files={summary['files']} checks={summary['checks']} "
        f"status_counts={summary['check_status_counts']} verdict={summary['verdict']}"
    )
    print(f"audit: wrote {out} payload_sha256={audit['payload_sha256']}")
    for finding in audit["findings"]:
        print(f"  finding: {finding}")
    return 3 if summary["check_status_counts"].get(FAIL) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
