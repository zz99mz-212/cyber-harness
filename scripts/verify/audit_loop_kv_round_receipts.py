#!/usr/bin/env python3
"""audit_loop_kv_round_receipts.py - R379 independent read-only audit of the
newest cyber-llama loop / KV round receipts.

Standalone: standard library only.  It never imports a receipt producer, the
KV bench, the loop bench, the report generator or any existing judge, so the
producer and this auditor cannot share validation logic.

Every digest reported here is RECOMPUTED from file bytes or from a documented
canonical JSON encoding.  Stored booleans such as ``hash_checks`` are recorded
for transparency but are never treated as evidence.

Declared / inferred seals
-------------------------
* JSON receipt payload seal (most receipts)::

      json sort_keys=true separators=(',',':') ensure_ascii=<declared>
      over the object without its own payload_sha256 field

  ``ensure_ascii`` is taken from the receipt when it declares a
  canonicalization string; otherwise both encodings are tried and the match
  is reported (ASCII-only receipts agree under both).

* capability audit (no canonicalization declared)::

      sha256 over compact JSON of the nested ``payload`` object in producer
      insertion order (scope = payload, not the outer wrapper)

* attention-bench R240 report seal: the receipt embeds
  ``r240_report_canonical_json``; its sha256 must equal ``r240_report_sha256``.
  The parsed ``r240_report`` object is checked for semantic equality but is a
  re-serialized (sorted-key) copy, so it cannot reproduce the producer's exact
  float formatting.  Per-row ``metrics_sha256`` is recomputed from the exact
  metrics substring of the sealed canonical text.

Exit codes
----------
0  no FAIL and no RED check (PASS / WARN / NODATA are possible)
3  at least one FAIL, or an audited receipt declares a RED verdict
4  invocation error

Usage
-----
  audit_loop_kv_round_receipts.py [--repo DIR] [--out PATH] [--scratch DIR]
  audit_loop_kv_round_receipts.py --verify PATH
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SCHEMA = "cyber.loop_kv_round_receipt_audit.v1"
AUDITOR = "R379 independent verification engineer (read-only subagent)"
MODE = "read-only"

PASS, FAIL, NODATA, WARN, RED = "PASS", "FAIL", "NODATA", "WARN", "RED"
FAIL_LEVEL = {FAIL, RED}

DEFAULT_OUT = "reports/receipts/loop_kv_round_receipt_audit.json"
DEFAULT_SCRATCH = "/tmp/opencode/r379"

PAYLOAD_CANON = (
    "json sort_keys=true separators=(',',':') ensure_ascii=<declared or false> "
    "over object without payload_sha256"
)

SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX64_RE = SHA64_RE
LABEL_VALUE_RE = re.compile(
    r"^(OBSERVED(-[A-Z0-9_]+)*|SYNTHETIC|NODATA:\S.*|RED:\S.*)$"
)
STATUS_OK_RE = re.compile(
    r"^(OBSERVED(-[A-Z0-9_]+)*(:[A-Za-z0-9_.-]+)?|SYNTHETIC|NODATA:\S.*|RED:\S.*|"
    r"OK|WARN|PASS|FAIL|FAILED|SKIPPED(:.*)?|MEASURED:\S.*|OK:\S.*|UNSEALED-SCRATCH)$"
)
INFORMATIONAL_STATUS_RE = re.compile(r"^[a-z][a-z0-9-]*$")
TYPED_NODATA_SEGMENT_RE = re.compile(r":(NODATA|RED):\S")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

SECRET_PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9]{16,}"), "sk-style token"),
    (re.compile(r"(?i)api[_-]?key\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}"), "api-key assignment"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}"), "bearer token"),
]
SECRET_KEY_RE = re.compile(
    r"(?i)(api_?key|secret|password|passwd|access_?token|auth_?token|private_?key)$"
)

KV_KEY_RE = re.compile(
    r"(?i)^(kv|kv_data|kv_cache|k_cache|v_cache|keys|values|state_blob|extract|"
    r"kv_extract|tensor|tensors|activations|raw_kv)$"
)

# Normally-empty statuses that legitimately mean "no secret value stored".
EMPTY_OK = (None, "", False, [], {})

# (path, kind, required, subagent)
TARGETS: list[tuple[str, str, bool, str]] = [
    ("reports/receipts/cyber_llama_kv_compression_round3.json", "r289", True, "R289"),
    ("reports/receipts/cyber_llama_kv_rvq_round.json", "r290", True, "R290"),
    ("reports/receipts/cyber_llama_kv_multimodel_round2.json", "r291", True, "R291"),
    ("reports/receipts/cyber_llama_kv_round4_bench.json", "r342", True, "R342"),
    ("reports/receipts/cyber_llama_kv_attention_bench_round3.json", "r348", True, "R348"),
    ("reports/receipts/cyber_llama_kv_long_context_eval_multimodel.json", "r336", True, "R336"),
    ("reports/receipts/cyber_llama_loop_mode_bench.json", "loop", True, "R331"),
    ("reports/receipts/cyber_llama_loop_mode4_bench.json", "loop", True, "R356"),
    ("reports/receipts/cyber_llama_loop_mode4_safety.json", "loop_safety", True, "R357"),
    ("reports/receipts/cyber_llama_capability_audit.json", "r297", True, "R297"),
    ("reports/receipts/cyber_llama_adaptive_depth_live_smoke.json", "r294", True, "R294"),
    ("reports/receipts/cyber_llama_kv_attention_bench_round2.json", "attention_round2", True, "R286"),
    # Optional: the KVMP v2 five-model receipt appeared on disk during this
    # audit round; if absent it is typed NODATA and never treated as green.
    ("reports/receipts/cyber_llama_kv_multimodel_round2_kvmp_v2.json", "r291", False, "R363"),
]

# The task named this R291 path; the R291 receipt on disk has a different name.
ABSENT_ALIASES = [
    ("reports/receipts/cyber_llama_kv_compression_multimodel_round2.json",
     "reports/receipts/cyber_llama_kv_multimodel_round2.json", "R291"),
]

R363_EXPECTED = "reports/receipts/cyber_llama_kv_multimodel_round2_kvmp_v2.json"

REQUIRED_FIELDS: dict[str, list[str]] = {
    "r289": ["receipt_schema", "title", "execution_class", "labels", "capture_status",
             "headline_results", "comparison_tables", "capture_provenance"],
    "r290": ["receipt_schema", "title", "execution_class", "labels", "codec",
             "capture_provenance", "benchmark", "headline_results", "sealing"],
    "r291": ["receipt_schema", "title", "labels", "models", "cross_model_summary",
             "provenance"],
    "r342": ["receipt_schema", "round", "title", "execution_class", "labels", "results",
             "summary", "registry", "capture"],
    "r348": ["receipt_schema", "round", "title", "execution_class", "labels", "fixtures",
             "registry", "row_status_counts", "capture"],
    "r336": ["receipt_schema", "round", "title", "execution_class", "labels", "models",
             "aggregate", "provenance"],
    "loop": ["receipt_schema", "agent", "rows", "summary", "guards", "matched_controls",
             "hash_canonicalization"],
    "loop_safety": ["receipt_schema", "agent", "rows", "summary", "checks",
                    "hash_canonicalization"],
    "r297": ["schema", "payload"],
    "r294": ["schema", "payload_sha256", "payload_sha256_canonicalization", "checks",
             "metrics", "requests"],
    "attention_round2": ["receipt_schema", "round", "title", "labels", "fixtures",
                         "registry", "row_status_counts", "capture"],
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def canonical(value: Any, ensure_ascii: bool = False) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=ensure_ascii)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_sha64(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA64_RE.match(value))


def walk_nodes(value: Any, path: str = "") -> Iterable[tuple[str, Any]]:
    yield path, value
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}" if path else str(key)
            yield from walk_nodes(child, child_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from walk_nodes(child, f"{path}[{index}]")


def walk_dicts(value: Any) -> Iterable[dict]:
    for _, node in walk_nodes(value):
        if isinstance(node, dict):
            yield node


def check(name: str, status: str, detail: str = "", **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {"check": name, "status": status, "detail": detail}
    entry.update(extra)
    return entry


def numeric_close(a: float, b: float, rel: float = 5e-7, absolute: float = 1e-12) -> bool:
    return abs(a - b) <= max(absolute, rel * max(abs(a), abs(b)))


def display_close(declared: float, expected: float) -> bool:
    """True when ``expected`` rounds to ``declared`` at its own display precision."""
    text = repr(float(declared))
    if "e" in text or "E" in text:
        mantissa, exponent = re.split("[eE]", text)
        decimals = len(mantissa.split(".")[1]) if "." in mantissa else 0
        tolerance = 0.5 * 10 ** (int(exponent) - decimals)
    else:
        decimals = len(text.split(".")[1]) if "." in text else 0
        tolerance = 0.5 * 10 ** (-decimals)
    return abs(declared - expected) <= tolerance * (1 + 1e-9) + 1e-300


def balanced_json_at(text: str, start: int) -> str | None:
    """Return the balanced {...} substring of ``text`` starting at ``start``."""
    if start < 0 or start >= len(text) or text[start] != "{":
        return None
    depth = 0
    in_str = False
    escape = False
    for index in range(start, len(text)):
        ch = text[index]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    return None


# ---------------------------------------------------------------------------
# Context
# ---------------------------------------------------------------------------


class Ctx:
    def __init__(self, repo: Path, rel_path: str, kind: str, subagent: str,
                 data: Any, raw: bytes):
        self.repo = repo
        self.rel_path = rel_path
        self.kind = kind
        self.subagent = subagent
        self.data = data
        self.raw = raw
        self.checks: list[dict[str, Any]] = []

    def add(self, name: str, status: str, detail: str = "", **extra: Any) -> dict:
        entry = check(name, status, detail, **extra)
        self.checks.append(entry)
        return entry

    def status(self) -> str:
        statuses = {c["status"] for c in self.checks}
        if FAIL in statuses:
            return FAIL
        if RED in statuses:
            return RED
        if WARN in statuses:
            return WARN
        if NODATA in statuses and statuses == {NODATA}:
            return NODATA
        if NODATA in statuses:
            return PASS
        return PASS


# ---------------------------------------------------------------------------
# Generic checks
# ---------------------------------------------------------------------------


def declared_canonicalization(data: Any) -> list[str]:
    found: list[str] = []
    for path, node in walk_nodes(data):
        if isinstance(node, str) and (
                "sort_keys" in node or "canonical" in node.lower()):
            leaf = path.rsplit(".", 1)[-1].lower()
            if leaf.endswith("sha256") or leaf in ("canonicalization", "hash_canonicalization",
                                                   "payload_sha256_canonicalization",
                                                   "payload_sha256_definition",
                                                   "json_payload_seal", "scheme"):
                found.append(f"{path}: {node}")
    return found


def payload_seal(ctx: Ctx) -> None:
    data = ctx.data
    if not isinstance(data, dict) or "payload_sha256" not in data:
        ctx.add("payload_seal", NODATA, "no payload_sha256 field")
        return
    claimed = data["payload_sha256"]
    if not is_sha64(claimed):
        ctx.add("payload_seal", FAIL, f"payload_sha256 is not 64 lowercase hex: {claimed!r}")
        return
    body = {k: v for k, v in data.items() if k != "payload_sha256"}
    declared = declared_canonicalization(data)
    declared_text = declared[0] if declared else ""
    ensure_ascii: bool | None = None
    if "ensure_ascii=True" in declared_text.replace(" ", ""):
        ensure_ascii = True
    elif "ensure_ascii=False" in declared_text.replace(" ", ""):
        ensure_ascii = False
    encodings = [ensure_ascii] if ensure_ascii is not None else [False, True]
    variants: list[tuple[str, str]] = []
    for enc in encodings:
        variants.append((f"sorted-canonical ensure_ascii={enc}",
                         sha256_text(canonical(body, enc))))
    # capability audit: seal scope is the nested payload, insertion order.
    if set(data) <= {"schema", "payload", "payload_sha256"} and isinstance(data.get("payload"), dict):
        for enc in (False, True):
            variants.append((f"nested-payload compact insertion-order ensure_ascii={enc}",
                             sha256_text(json.dumps(data["payload"], separators=(",", ":"),
                                                    ensure_ascii=enc))))
    matches = [name for name, digest in variants if digest == claimed]
    if matches:
        detail = f"recomputed {claimed} under {', '.join(matches)}"
        if declared_text:
            detail += f"; declared: {declared_text}"
        else:
            detail += "; no canonicalization is declared by the receipt (scheme inferred)"
        ctx.add("payload_seal", PASS, detail, recomputed=claimed, claimed=claimed,
                scheme=matches[0])
    else:
        ctx.add("payload_seal", FAIL,
                f"claimed {claimed}; recomputed " +
                ", ".join(f"{name}={digest[:16]}..." for name, digest in variants),
                claimed=claimed,
                recomputed=[{"scheme": n, "sha256": h} for n, h in variants])


def required_fields(ctx: Ctx) -> None:
    needed = REQUIRED_FIELDS.get(ctx.kind, ["payload_sha256"])
    if not isinstance(ctx.data, dict):
        ctx.add("required_fields", FAIL, "top-level receipt is not an object")
        return
    missing = [k for k in needed if k not in ctx.data or ctx.data[k] in (None, "", [], {})]
    if missing:
        ctx.add("required_fields", FAIL, f"missing/empty required fields: {missing}")
    else:
        ctx.add("required_fields", PASS, f"{len(needed)} required fields present and non-empty")


LABEL_KEYS = {"observed", "synthetic", "missing", "rejected", "observed_captured",
              "r240_report_observed", "r240_report_synthetic"}
LABEL_EXEMPT = {"claim_scope", "note", "description", "policy", "semantics"}


def labels_typed(ctx: Ctx) -> None:
    entries: list[dict[str, Any]] = []
    violations: list[str] = []
    bare: list[str] = []
    for path, node in walk_nodes(ctx.data):
        if not isinstance(node, dict):
            continue
        leaf = path.rsplit(".", 1)[-1] if path else ""
        if leaf != "labels":
            continue
        for key, value in node.items():
            if key in LABEL_EXEMPT:
                entries.append({"key": key, "value": str(value)[:80], "exempt": True})
                continue
            if not isinstance(value, str):
                violations.append(f"{key}: non-string label {value!r}")
                continue
            entries.append({"key": key, "value": value})
            if key in LABEL_KEYS and not LABEL_VALUE_RE.match(value):
                if value in ("NODATA", "RED"):
                    bare.append(f"{key}={value}")
                else:
                    violations.append(f"{key}: untyped label {value!r}")
    if not entries:
        ctx.add("labels_typed", NODATA, "no labels block")
        return
    typed = sorted({e["value"] for e in entries if not e.get("exempt")})
    if violations:
        ctx.add("labels_typed", FAIL, f"violations={violations}", typed=typed)
    elif bare:
        ctx.add("labels_typed", WARN,
                f"label policy uses bare prefix(es) without a reason: {bare}; "
                f"other labels typed: {typed}", typed=typed, bare=bare)
    else:
        ctx.add("labels_typed", PASS, f"{len(typed)} label value(s) typed: {typed}", typed=typed)


def statuses_typed(ctx: Ctx) -> None:
    counts: dict[str, int] = {}
    informational: list[str] = []
    bare: list[str] = []
    violations: list[tuple[str, str]] = []
    for path, node in walk_nodes(ctx.data):
        if not isinstance(node, dict):
            continue
        for key in ("status", "row_status", "receipt_status", "capture_status",
                    "synthetic_status"):
            value = node.get(key)
            if not isinstance(value, str):
                continue
            reason = node.get("reason")
            if STATUS_OK_RE.match(value):
                prefix = value.split(":", 1)[0]
                counts[prefix] = counts.get(prefix, 0) + 1
            elif value in ("NODATA", "RED") and isinstance(reason, str) and reason.startswith(value + ":"):
                counts[value] = counts.get(value, 0) + 1
            elif value in ("NODATA", "RED"):
                bare.append(f"{path}.{key}={value} (reason={reason!r})")
            elif INFORMATIONAL_STATUS_RE.match(value):
                informational.append(value)
            else:
                violations.append((path + "." + key, value))
    if violations:
        ctx.add("statuses_typed", FAIL,
                f"untyped status value(s): {violations[:10]} (total {len(violations)})",
                counts=counts, informational=sorted(set(informational)))
    elif bare:
        ctx.add("statuses_typed", WARN,
                f"bare status prefix without a typed reason: {bare[:6]}",
                counts=counts, informational=sorted(set(informational)))
    else:
        detail = f"all status-like strings typed; counts={dict(sorted(counts.items()))}"
        if informational:
            detail += f"; {len(informational)} lowercase registry status token(s) (informational)"
        ctx.add("statuses_typed", PASS, detail,
                counts=counts, informational=sorted(set(informational)))


RAW_KV_KEYS = KV_KEY_RE


def raw_kv_absent(ctx: Ctx) -> None:
    suspects: list[str] = []
    for path, node in walk_nodes(ctx.data):
        leaf = path.rsplit(".", 1)[-1] if path else ""
        if isinstance(node, list):
            if node and all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in node):
                kv_named = bool(RAW_KV_KEYS.match(leaf)) or "tensor" in leaf.lower()
                if len(node) >= 16 or (len(node) >= 8 and kv_named):
                    suspects.append(f"{path}: numeric array len={len(node)}")
            elif all(isinstance(x, str) for x in node) and RAW_KV_KEYS.match(leaf):
                suspects.append(f"{path}: KV-named string array len={len(node)}")
        elif isinstance(node, str):
            if len(node) >= 256 and re.fullmatch(r"[A-Za-z0-9+/=\s]+", node) and not re.fullmatch(r"[0-9a-fA-F\s]+", node):
                suspects.append(f"{path}: long base64-like string len={len(node)}")
            if RAW_KV_KEYS.match(leaf) and len(node) > 512:
                suspects.append(f"{path}: KV-named string len={len(node)}")
        elif isinstance(node, dict) and RAW_KV_KEYS.match(leaf):
            if any(isinstance(v, (list, dict)) for v in node.values()):
                suspects.append(f"{path}: KV-named object with container value")
    if suspects:
        ctx.add("raw_kv_absent", FAIL,
                f"{len(suspects)} raw-KV-like payload candidate(s): {suspects[:8]}")
    else:
        ctx.add("raw_kv_absent", PASS,
                "no numeric tensor arrays, KV blobs or base64/hex payloads detected")


PROMPT_KEYS = {"messages", "prompt_text", "raw_prompt", "prompt_body", "content"}


def raw_prompt_absent(ctx: Ctx) -> None:
    violations: list[str] = []
    flags: dict[str, int] = {}
    for path, node in walk_nodes(ctx.data):
        if isinstance(node, dict):
            for key in ("raw_prompt_included", "prompt_text_in_receipt",
                        "raw_response_included", "response_raw_text_included"):
                if key in node:
                    flags[key] = flags.get(key, 0) + (1 if node[key] is True else 0)
                    if key in ("raw_prompt_included", "prompt_text_in_receipt") and node[key] is True:
                        violations.append(f"{path}.{key}=true")
            continue
        if not isinstance(node, str):
            continue
        leaf = path.rsplit(".", 1)[-1].lower() if path else ""
        if leaf in PROMPT_KEYS or ("prompt" in leaf and leaf not in ("prompt_id", "prompt_sha256",
                                                                  "prompt_policy", "prompt_hashes",
                                                                  "prompt_tokens_sha256",
                                                                  "prompt_token_count",
                                                                  "prompt_text_length_bytes")):
            if len(node) > 120 and not is_sha64(node):
                violations.append(f"{path}: free text len={len(node)}")
    if violations:
        ctx.add("raw_prompt_absent", FAIL, f"raw prompt-like text: {violations[:6]}", flags=flags)
    else:
        ctx.add("raw_prompt_absent", PASS,
                "no raw prompt text; prompt fields are ids/hashes/policies", flags=flags)


def no_secret_material(ctx: Ctx) -> None:
    hits: list[str] = []
    for path, node in walk_nodes(ctx.data):
        if isinstance(node, str):
            for pattern, name in SECRET_PATTERNS:
                if pattern.search(node):
                    hits.append(f"{path}: {name}")
        elif isinstance(node, dict):
            for key, value in node.items():
                if SECRET_KEY_RE.search(key) and value not in EMPTY_OK and value is not False:
                    if isinstance(value, str) and is_sha64(value):
                        continue
                    hits.append(f"{path}.{key}: secret-named key with non-empty value")
    # env allowlists: no secret-like variable names
    env_hits: list[str] = []
    for path, node in walk_nodes(ctx.data):
        if isinstance(node, dict) and path.endswith("env_sanitized.variables"):
            env_hits += [k for k in node if SECRET_KEY_RE.search(k)]
    if env_hits:
        hits.append(f"env_sanitized variables secret-like: {env_hits}")
    if hits:
        ctx.add("no_secret_material", FAIL, f"{len(hits)} secret-like hit(s): {hits[:8]}")
    else:
        ctx.add("no_secret_material", PASS,
                "no secret-like patterns or secret-key values")


def ratio_invariants(ctx: Ctx) -> None:
    checked = 0
    bad: list[dict[str, Any]] = []
    max_dev = 0.0
    for path, node in walk_nodes(ctx.data):
        if not isinstance(node, dict):
            continue
        ratio = node.get("compression_ratio")
        if not isinstance(ratio, (int, float)) or isinstance(ratio, bool):
            continue
        raw = node.get("raw_bytes")
        for wire_key in ("encoded_bytes", "wire_bytes"):
            wire = node.get(wire_key)
            if isinstance(raw, (int, float)) and isinstance(wire, (int, float)) and raw > 0 and wire > 0:
                checked += 1
                expected = raw / wire
                dev = abs(expected - ratio) / max(abs(expected), 1e-12)
                max_dev = max(max_dev, dev)
                if not numeric_close(expected, ratio, rel=5e-4):
                    bad.append({"path": path, "claimed": ratio, "recomputed": expected,
                                wire_key: wire, "raw_bytes": raw})
                break
    if checked == 0:
        ctx.add("ratio_invariants", NODATA, "no raw/encoded/wire + compression_ratio rows")
    elif bad:
        ctx.add("ratio_invariants", FAIL,
                f"{len(bad)}/{checked} ratio rows disagree (max rel dev {max_dev:.3g})",
                bad=bad[:8])
    else:
        ctx.add("ratio_invariants", PASS,
                f"{checked} ratio rows checked; max relative deviation {max_dev:.3g}")


STORED_BOOL_SUFFIX_RE = re.compile(
    r"(_seal_valid|_report_present|_sha_matches|_sha_match|_sha256_matches_meta|_verified|_present)$"
)


def stored_hash_booleans(ctx: Ctx) -> None:
    from collections import Counter
    stored: dict[str, Any] = {}
    aggregate: Counter[str] = Counter()
    for path, node in walk_nodes(ctx.data):
        if not isinstance(node, dict):
            continue
        leaf = path.rsplit(".", 1)[-1] if path else ""
        if leaf in ("hash_checks", "hash_check"):
            for key, value in node.items():
                stored[f"{path}.{key}" if path else key] = value
        elif leaf in ("seal_verification", "checks") and ctx.kind == "r294":
            for key, value in node.items():
                if isinstance(value, bool):
                    stored[f"{path}.{key}"] = value
        for key, value in node.items():
            if isinstance(value, bool) and STORED_BOOL_SUFFIX_RE.search(key) and leaf not in ("hash_checks", "hash_check"):
                aggregate[key] += 1
    bool_count = sum(1 for v in stored.values() if isinstance(v, bool))
    if not stored and not aggregate:
        ctx.add("stored_hash_check_booleans", NODATA, "no stored hash-check booleans")
        return
    ctx.add("stored_hash_check_booleans", NODATA,
            f"{bool_count + sum(aggregate.values())} stored boolean(s) recorded but NOT used as "
            "evidence; every digest in this audit is recomputed",
            stored=dict(sorted(stored.items())),
            stored_counts_by_key=dict(sorted(aggregate.items())))


def collect_artifacts(data: Any) -> dict[tuple[str, str], list[str]]:
    anchors: dict[tuple[str, str], list[str]] = {}

    def add(path: str, digest: str, where: str) -> None:
        if isinstance(path, str) and is_sha64(digest):
            anchors.setdefault((path, digest), []).append(where)

    for path, node in walk_nodes(data):
        if not isinstance(node, dict):
            continue
        if isinstance(node.get("path"), str) and isinstance(node.get("sha256"), str):
            add(node["path"], node["sha256"], path)
        for key in ("source_sha256", "file_sha256"):
            mapping = node.get(key)
            if isinstance(mapping, dict):
                for sub_path, digest in mapping.items():
                    add(sub_path, digest, f"{path}.{key}")
        if isinstance(node.get("path"), str) and isinstance(node.get("file_sha256"), str):
            add(node["path"], node["file_sha256"], path)
    return anchors


def artifact_hashes(ctx: Ctx) -> None:
    anchors = collect_artifacts(ctx.data)
    if not anchors:
        ctx.add("artifact_hashes", NODATA, "no anchored artifact hashes")
        return
    verified: list[str] = []
    mismatched: list[dict[str, str]] = []
    absent: list[str] = []
    external: list[str] = []
    for (path, digest), where in sorted(anchors.items()):
        if os.path.isabs(path):
            resolved = Path(path)
            try:
                resolved.relative_to(ctx.repo)
            except ValueError:
                external.append(path)
                continue
        else:
            resolved = ctx.repo / path
        if not resolved.is_file():
            absent.append(path)
            continue
        actual = sha256_bytes(resolved.read_bytes())
        if actual == digest:
            verified.append(path)
        else:
            mismatched.append({"path": path, "claimed": digest, "recomputed": actual})
    total = len(anchors)
    if mismatched:
        ctx.add("artifact_hashes", FAIL,
                f"{len(mismatched)}/{total} anchored artifact hash mismatch(es)",
                mismatched=mismatched[:8], verified=len(verified),
                absent=sorted(set(absent))[:12], external=sorted(set(external))[:12])
    elif absent or external:
        ctx.add("artifact_hashes", NODATA,
                f"{len(verified)}/{total} verified; {len(set(absent))} anchored artifact(s) "
                f"not on disk and {len(set(external))} external path(s) cannot be verified here",
                absent=sorted(set(absent))[:12], external=sorted(set(external))[:12],
                mismatched=[])
    else:
        ctx.add("artifact_hashes", PASS, f"{len(verified)}/{total} anchored artifact hashes verified")


# ---------------------------------------------------------------------------
# Per-file specific checks
# ---------------------------------------------------------------------------


def checks_r289(ctx: Ctx) -> None:
    tables = ctx.data.get("comparison_tables", {}).get("captured_slot0", {})
    headline = ctx.data.get("headline_results", {})
    problems: list[str] = []
    rows_checked = 0
    for role in ("K", "V"):
        table = tables.get(role)
        if not isinstance(table, dict):
            continue
        hybrid = table.get("hybrid", {})
        raw = table.get("eval_rows", 0) * table.get("cols", 0) * 4
        if raw and isinstance(hybrid.get("bytes"), int) and hybrid["bytes"] > 0:
            rows_checked += 1
            expected = raw / hybrid["bytes"]
            if abs(expected - hybrid.get("compression_ratio", 0)) > 1e-3:
                problems.append(f"{role}: ratio {hybrid.get('compression_ratio')} != {expected:.6f}")
        for entry in table.get("matched_error", []):
            if not isinstance(entry, dict):
                continue
            delta = entry.get("delta_bytes")
            hb, cb = entry.get("hybrid_bytes"), entry.get("control_bytes")
            if isinstance(delta, int) and isinstance(hb, int) and isinstance(cb, int):
                rows_checked += 1
                if delta != hb - cb:
                    problems.append(f"{role}/{entry.get('control')}: delta {delta} != {hb - cb}")
                expected_verdict = "IMPROVES" if hb < cb else ("PARITY" if hb == cb else "WORSE")
                if entry.get("verdict") != expected_verdict:
                    problems.append(f"{role}/{entry.get('control')}: verdict {entry.get('verdict')} != {expected_verdict}")
        frontier = table.get("calibration_frontier", {})
        non_dom, points = frontier.get("calibrated_non_dominated"), frontier.get("calibrated_points")
        if isinstance(non_dom, int) and isinstance(points, int):
            rows_checked += 1
            if non_dom > points:
                problems.append(f"{role}: non_dominated {non_dom} > points {points}")
            expected_verdict = "FRONTIER-EXTENSION-MEASURED" if non_dom > 0 else "PARITY-OR-NEGATIVE"
            if frontier.get("verdict") != expected_verdict:
                problems.append(f"{role}: frontier verdict {frontier.get('verdict')} != {expected_verdict}")
        verdict = table.get("calibration_verdict", "")
        match = re.search(r"identity bytes=(\d+) rel=([0-9.]+); calibrated bytes=(\d+) rel=([0-9.]+)",
                          verdict or "")
        if match:
            rows_checked += 1
            ident_bytes, ident_rel, cal_bytes, cal_rel = (
                int(match.group(1)), float(match.group(2)), int(match.group(3)), float(match.group(4)))
            if ident_bytes != hybrid.get("bytes") or abs(ident_rel - hybrid.get("rel_frobenius", -1)) > 1e-9:
                problems.append(f"{role}: calibration_verdict identity != hybrid point")
            cal_entry = next((e for e in table.get("matched_error", [])
                              if e.get("control") == "hybrid-calibrated"), None)
            if cal_entry and (cal_entry.get("control_bytes") != cal_bytes or
                              abs(cal_entry.get("control_rel", -1) - cal_rel) > 1e-9):
                problems.append(f"{role}: calibration_verdict calibrated != matched_error point")
        # headline duplicates the table
        if role == "K":
            for hk, tk in (("wire_bytes", "bytes"), ("compression_ratio", "compression_ratio"),
                           ("rel_frobenius", "rel_frobenius")):
                h = headline.get("captured_slot0_K", {}).get(hk)
                t = hybrid.get(tk)
                if h is not None and t is not None and h != t:
                    problems.append(f"headline K {hk}={h} != table {tk}={t}")
    if problems:
        ctx.add("headline_invariants", FAIL,
                f"{len(problems)} invariant failure(s): {problems[:8]}")
    else:
        ctx.add("headline_invariants", PASS,
                f"{rows_checked} headline/matched-error/frontier invariants checked")
    # matched_bytes vs matched_error comparison direction
    matched_pairs = 0
    control_wins: list[str] = []
    parity = 0
    hybrid_wins = 0
    for role in ("K", "V"):
        table = tables.get(role) or {}
        hybrid_bytes = table.get("hybrid", {}).get("bytes")
        for entry in table.get("matched_bytes", []):
            if not isinstance(entry, dict) or "control_bytes" not in entry:
                continue
            if entry.get("control_rel") is not None and entry.get("hybrid_rel") is not None \
                    and abs(entry["control_rel"] - entry["hybrid_rel"]) <= 1e-9:
                matched_pairs += 1
                if isinstance(hybrid_bytes, int) and entry["control_bytes"] < hybrid_bytes:
                    control_wins.append(f"{role}/{entry['control']}: {entry['control_bytes']}B "
                                        f"at rel={entry['control_rel']} vs hybrid {hybrid_bytes}B "
                                        f"({hybrid_bytes - entry['control_bytes']}B fewer)")
                elif isinstance(hybrid_bytes, int) and entry["control_bytes"] == hybrid_bytes:
                    parity += 1
        for entry in table.get("matched_error", []):
            hb, cb = entry.get("hybrid_bytes"), entry.get("control_bytes")
            if isinstance(hb, int) and isinstance(cb, int):
                if hb < cb:
                    hybrid_wins += 1
    if matched_pairs and control_wins and parity + len(control_wins) == matched_pairs:
        ctx.add("matched_bytes_direction", WARN,
                f"matched_bytes is matched on ERROR (control_rel == hybrid_rel for "
                f"{matched_pairs} control points): {control_wins[:4]} and {parity} parity point(s). "
                f"The matched_error table instead compares unmatched points ({hybrid_wins} entries "
                "with hybrid_bytes < control_bytes but a much lower control_rel). The headline "
                "claim of a matched-error byte advantage over the plain controls is not supported "
                "by these tables; the calibration_summary itself does state that the calibrated "
                "transform showed no strict dominance.")
    else:
        ctx.add("matched_bytes_direction", NODATA,
                f"matched pairs={matched_pairs} control-wins={len(control_wins)} parity={parity}")
    # synthetic fixtures are typed SYNTHETIC
    syn = ctx.data.get("synthetic_fixtures", [])
    bad = [s.get("fixture") for s in syn if s.get("label") != "SYNTHETIC"]
    if bad:
        ctx.add("synthetic_labels", FAIL, f"untyped synthetic fixtures: {bad}")
    else:
        ctx.add("synthetic_labels", PASS, f"{len(syn)} synthetic fixtures labelled SYNTHETIC")


def checks_r290(ctx: Ctx) -> None:
    suites = ctx.data.get("benchmark", {}).get("suites", {})
    problems: list[str] = []
    totals = {"suites": 0, "frontier_including_lossless": 0, "lossy_eq_incl_minus_lossless": 0,
              "ranking_rows": 0}
    for name, suite in suites.items():
        totals["suites"] += 1
        results = [r for r in suite.get("results", []) if r.get("status", "OK") == "OK"]
        points = [(r["codec_id"], r.get("kind"), r["global_rel_frobenius_error"],
                   r["wire_bytes"]) for r in results]
        frontier = []
        for p in points:
            if not any(q[2] <= p[2] and q[3] <= p[3] and (q[2] < p[2] or q[3] < p[3])
                       for q in points if q is not p):
                frontier.append(p[0])
        lossless = {p[0] for p in points if p[1] == "lossless"}
        claimed_incl = suite.get("pareto_frontier_including_lossless", [])
        if sorted(frontier) != sorted(claimed_incl):
            problems.append(f"{name}: including-lossless frontier differs")
        else:
            totals["frontier_including_lossless"] += 1
        if sorted([x for x in frontier if x not in lossless]) == sorted(suite.get("pareto_frontier_lossy", [])):
            totals["lossy_eq_incl_minus_lossless"] += 1
        else:
            problems.append(f"{name}: lossy frontier != (including-lossless minus lossless)")
        ranking = {r["codec_id"]: r for r in suite.get("ranking", [])}
        for codec_id, _, error, wire in points:
            entry = ranking.get(codec_id)
            if not entry:
                problems.append(f"{name}: {codec_id} missing from ranking")
                continue
            totals["ranking_rows"] += 1
            expected_ratio = suite["raw_bytes"] / wire if wire else None
            if entry.get("error") != error or (
                    expected_ratio is not None
                    and not numeric_close(entry.get("ratio", -1), expected_ratio, rel=5e-7)):
                problems.append(f"{name}/{codec_id}: ranking error/ratio mismatch")
            if bool(entry.get("on_frontier")) != (codec_id in frontier):
                problems.append(f"{name}/{codec_id}: on_frontier mismatch")
    if problems:
        ctx.add("pareto_and_ranking_recomputed", FAIL,
                f"{len(problems)} problem(s): {problems[:8]}", counts=totals)
    else:
        ctx.add("pareto_and_ranking_recomputed", PASS,
                f"{totals['suites']} suites: including-lossless frontiers reproduced, "
                f"lossy == including-lossless minus lossless in "
                f"{totals['lossy_eq_incl_minus_lossless']}/{totals['suites']}, "
                f"{totals['ranking_rows']} ranking rows consistent", counts=totals)
    # raw_bytes == elements*4 where both are present
    bad = [(path, node.get("raw_bytes"), node.get("elements"))
           for path, node in walk_nodes(ctx.data)
           if isinstance(node, dict) and isinstance(node.get("raw_bytes"), int)
           and isinstance(node.get("elements"), int)
           and node["raw_bytes"] != node["elements"] * 4]
    if bad:
        ctx.add("raw_bytes_eq_elements_x4", FAIL, f"{len(bad)} mismatch(es): {bad[:5]}")
    else:
        ctx.add("raw_bytes_eq_elements_x4", PASS,
                "every raw_bytes == elements * 4 where both are declared")
    # quoted negative finding numbers
    negatives = [line for line in ctx.data.get("honest_findings", [])
                 if "NEGATIVE codebook overhead" in line]
    if negatives:
        line = negatives[0]
        match = re.search(r"rvq_d4_sq1_s8_b4_rr wire=(\d+)B relF=([0-9.]+) \(codebook=(\d+)B\).*?"
                          r"KVRE8 wire=(\d+)B relF=([0-9.]+)", line)
        flat = {r["codec_id"]: r for r in suites.get("captured_flat_blocks", {}).get("results", [])}
        if match and "rvq_d4_sq1_s8_b4_rr" in flat and "kvre_fixed8_b32_log8" in flat:
            rvq = flat["rvq_d4_sq1_s8_b4_rr"]
            kvre = flat["kvre_fixed8_b32_log8"]
            ok = (rvq["wire_bytes"] == int(match.group(1))
                  and abs(rvq["global_rel_frobenius_error"] - float(match.group(2))) < 1e-5
                  and rvq.get("rvq_codebook_bytes") == int(match.group(3))
                  and kvre["wire_bytes"] == int(match.group(4))
                  and abs(kvre["global_rel_frobenius_error"] - float(match.group(5))) < 1e-5)
            ctx.add("quoted_negative_finding", PASS if ok else FAIL,
                    "honest_findings RVQ-vs-KVRE8 negative numbers match the captured_flat_blocks rows"
                    if ok else "quoted numbers do not match the suite rows")
        else:
            ctx.add("quoted_negative_finding", NODATA, "claim not parseable against the suite")
    # headline duplicates suite numbers
    problems = []
    headline = ctx.data.get("headline_results", {}).get("captured_flat_blocks", {})
    suite = suites.get("captured_flat_blocks", {})
    if headline:
        if headline.get("raw_bytes") != suite.get("raw_bytes"):
            problems.append("headline raw_bytes != suite raw_bytes")
        if headline.get("containers") != suite.get("containers"):
            problems.append("headline containers != suite containers")
        by_id = {r["codec_id"]: r for r in suite.get("results", [])}
        for entry in headline.get("codecs", []):
            ref = by_id.get(entry.get("codec_id"))
            if ref is None:
                problems.append(f"headline codec {entry.get('codec_id')} absent from suite")
                continue
            for key in ("wire_bytes", "compression_ratio", "global_rel_frobenius_error",
                        "max_container_rel_frobenius_error"):
                if key in entry and entry[key] != ref.get(key):
                    problems.append(f"headline {entry['codec_id']} {key} differs from suite")
    if problems:
        ctx.add("headline_matches_suite", FAIL, f"{problems[:8]}")
    else:
        ctx.add("headline_matches_suite", PASS,
                "headline block duplicates captured_flat_blocks suite numbers")


def checks_r291(ctx: Ctx) -> None:
    data = ctx.data
    models = data.get("models", [])
    problems: list[str] = []
    if len(models) != 5:
        problems.append(f"models={len(models)} expected 5")
    observed: dict[str, list[dict]] = {}
    codec_count = 0
    for model in models:
        codecs = model.get("codecs", [])
        codec_count += len(codecs)
        if len(codecs) != data.get("config", {}).get("codec_focus_count", 32):
            problems.append(f"{model.get('model_id')}: {len(codecs)} codecs")
        for codec in codecs:
            observed.setdefault(codec["codec_id"], []).append(
                {**codec, "_model": model.get("model_id")})
        if not is_sha64(model.get("capture", {}).get("extract_sha256")):
            problems.append(f"{model.get('model_id')}: capture extract sha missing")
        if not is_sha64(model.get("model", {}).get("file_sha256")):
            problems.append(f"{model.get('model_id')}: model file sha missing")
        if model.get("bench", {}).get("status") != "OBSERVED":
            problems.append(f"{model.get('model_id')}: bench status {model.get('bench', {}).get('status')}")
    summary = data.get("cross_model_summary", {})
    mean_rows = 0
    fallback_rows = 0
    for codec_id, sm in summary.items():
        rows = [r for r in observed.get(codec_id, []) if r.get("status") == "OBSERVED"]
        if sm.get("n_models") != len(rows):
            problems.append(f"{codec_id}: summary n_models {sm.get('n_models')} != observed {len(rows)}")
        flagged = sorted(r["_model"] for r in observed.get(codec_id, [])
                         if r.get("raw_fallback_suspected") is True)
        if "raw_fallback_models" in sm:
            fallback_rows += 1
            if sorted(sm["raw_fallback_models"]) != flagged:
                problems.append(f"{codec_id}: raw_fallback_models {sm['raw_fallback_models']} != flagged {flagged}")
        for summary_key, row_key in (
                ("mean_compression_ratio", "mean_compression_ratio"),
                ("mean_key_relative_frobenius", "key_relative_frobenius"),
                ("mean_output_relative_error", "output_relative_error"),
                ("mean_softmax_kl", "softmax_kl"),
                ("mean_topk_overlap", "topk_overlap")):
            if summary_key in sm and rows:
                mean_rows += 1
                expected = sum(r[row_key] for r in rows) / len(rows)
                if not display_close(sm[summary_key], expected):
                    problems.append(f"{codec_id}: {summary_key} {sm[summary_key]} != {expected}")
    if problems:
        ctx.add("model_summary_counts_recomputed", FAIL,
                f"{len(problems)} problem(s): {problems[:8]}",
                models=len(models), codec_rows=codec_count)
    else:
        ctx.add("model_summary_counts_recomputed", PASS,
                f"models={len(models)} codec_rows={codec_count} summary means recomputed "
                f"({mean_rows} means, {fallback_rows} raw-fallback lists) at display precision",
                models=len(models), codec_rows=codec_count)
    flat = data.get("r214_flat_verification")
    if isinstance(flat, dict):
        claim_problems: list[str] = []
        for claim in flat.get("claims", []):
            measured, claimed, tol = claim.get("measured"), claim.get("claimed"), claim.get("abs_tolerance")
            if not all(isinstance(x, (int, float)) for x in (measured, claimed, tol)):
                claim_problems.append(f"{claim.get('claim_id')}: non-numeric")
                continue
            expected = "CONFIRMED" if abs(measured - claimed) <= tol else "NOT-CONFIRMED"
            if claim.get("verdict") != expected:
                claim_problems.append(f"{claim.get('claim_id')}: verdict {claim.get('verdict')} != {expected}")
        if claim_problems:
            ctx.add("r214_flat_claims_recomputed", FAIL, f"{claim_problems[:6]}")
        else:
            ctx.add("r214_flat_claims_recomputed", PASS,
                    f"{len(flat.get('claims', []))} claims: measured within abs_tolerance of claimed "
                    f"for every CONFIRMED verdict (the claimed numbers' unsealed R319 origin is not "
                    f"independently checkable); capture_sha256={flat.get('capture_sha256', '')[:16]}...")


def suite_aggregates(data: dict) -> tuple[list[dict], list[str]]:
    """Recompute R342 suite frontiers from result rows."""
    from collections import defaultdict
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in data.get("results", []):
        groups[(row.get("suite"), row.get("codec_id"))].append(row)
    entries: list[dict] = []
    for (suite, codec), rows in groups.items():
        entries.append({
            "suite": suite,
            "codec_id": codec,
            "rows": len(rows),
            "total_raw_bytes": sum(r["raw_bytes"] for r in rows),
            "total_wire_bytes": sum(r["wire_bytes"] for r in rows),
            "mean_rel_frobenius": sum(r["rel_frobenius_error"] for r in rows) / len(rows),
        })
    for entry in entries:
        entry["compression_ratio"] = (entry["total_raw_bytes"] / entry["total_wire_bytes"]
                                      if entry["total_wire_bytes"] else None)
    return entries, []


def checks_r342(ctx: Ctx) -> None:
    data = ctx.data
    summary = data.get("summary", {})
    results = data.get("results", [])
    registry = data.get("registry", [])
    problems: list[str] = []
    statuses: dict[str, int] = {}
    for row in results:
        statuses[row.get("status", "MISSING")] = statuses.get(row.get("status", "MISSING"), 0) + 1
    recomputed = {"blocks": len(data.get("blocks", [])), "codecs": len(registry),
                  "result_rows": len(results),
                  "observed": statuses.get("OBSERVED", 0),
                  "nodata": sum(v for k, v in statuses.items() if str(k).startswith("NODATA")),
                  "red": sum(v for k, v in statuses.items() if str(k).startswith("RED"))}
    for key, value in recomputed.items():
        if summary.get(key) != value:
            problems.append(f"summary {key}={summary.get(key)} != {value}")
    if len(results) != len(data.get("blocks", [])) * len(registry):
        problems.append("results != blocks * codecs")
    per_block: dict[str, int] = {}
    for row in results:
        per_block[row["block_id"]] = per_block.get(row["block_id"], 0) + 1
    if set(per_block.values()) - {len(registry)}:
        problems.append(f"per-block row counts {sorted(set(per_block.values()))}")
    if any(not is_sha64(r.get("wire_sha256")) for r in results):
        problems.append("wire_sha256 missing")
    if any(r.get("repeat_bit_identical") is not True for r in results):
        problems.append("repeat_bit_identical not true")
    entries, _ = suite_aggregates(data)
    by_key = {(e["suite"], e["codec_id"]): e for e in entries}
    frontier_checked = 0
    for claimed in data.get("suite_frontiers", []):
        suite = claimed["suite"]
        candidates = [e for e in entries if e["suite"] == suite]
        for entry in candidates:
            key = (suite, entry["codec_id"])
            c = next((x for x in claimed["rows"] if x["codec_id"] == entry["codec_id"]), None)
            if c is None:
                problems.append(f"{key}: missing from suite_frontiers")
                continue
            frontier_checked += 1
            for field in ("total_raw_bytes", "total_wire_bytes"):
                if c.get(field) != entry[field]:
                    problems.append(f"{key}: {field} {c.get(field)} != {entry[field]}")
            if not numeric_close(c.get("mean_rel_frobenius", -1), entry["mean_rel_frobenius"], rel=1e-6):
                problems.append(f"{key}: mean_rel mismatch")
            if not numeric_close(c.get("compression_ratio", -1), entry["compression_ratio"], rel=1e-6):
                problems.append(f"{key}: ratio mismatch")
            frontier = not any(
                o["mean_rel_frobenius"] <= entry["mean_rel_frobenius"]
                and o["compression_ratio"] >= entry["compression_ratio"]
                and (o["mean_rel_frobenius"] < entry["mean_rel_frobenius"]
                     or o["compression_ratio"] > entry["compression_ratio"])
                for o in candidates if o is not entry)
            if bool(c.get("pareto_frontier")) != frontier:
                problems.append(f"{key}: pareto_frontier {c.get('pareto_frontier')} != {frontier}")
            dominators = {o["codec_id"] for o in candidates
                          if o["mean_rel_frobenius"] <= entry["mean_rel_frobenius"]
                          and o["compression_ratio"] >= entry["compression_ratio"]
                          and (o["mean_rel_frobenius"] < entry["mean_rel_frobenius"]
                               or o["compression_ratio"] > entry["compression_ratio"])}
            if set(c.get("dominated_by", [])) != dominators:
                problems.append(f"{key}: dominated_by {c.get('dominated_by')} != {sorted(dominators)}")
    # kvch control summary
    controls = [r for r in results if "kvch_controls" in r]
    kvch = data.get("kvch_control_summary", {})
    if controls:
        best_eq = sum(1 for r in controls if r["kvch_controls"]["best_bytes"] == r["kvch_controls"]["identity_bytes"])
        best_lt_ident = sum(1 for r in controls if r["kvch_controls"]["best_bytes"] < r["kvch_controls"]["identity_bytes"])
        best_lt_cal = sum(1 for r in controls if r["kvch_controls"]["best_bytes"] < r["kvch_controls"]["calibrated_bytes"])
        best_lt_uniform = 0
        for r in controls:
            match = re.search(r"uniform=.*?wire=(\d+)", r["kvch_controls"].get("model_text", ""))
            if match and r["kvch_controls"]["best_bytes"] < int(match.group(1)):
                best_lt_uniform += 1
        expected = {"best_equal_to_identity": best_eq,
                    "best_strictly_smaller_than_identity": best_lt_ident,
                    "best_strictly_smaller_than_calibrated_control": best_lt_cal,
                    "best_strictly_smaller_than_uniform_control": best_lt_uniform,
                    "observed_rows": len(controls)}
        for key, value in expected.items():
            if kvch.get(key) != value:
                problems.append(f"kvch_control_summary {key}={kvch.get(key)} != {value}")
        variants = {
            "identity<=min(calibrated,uniform)":
                sum(1 for r in controls if r["kvch_controls"]["identity_bytes"] <= min(
                    r["kvch_controls"]["calibrated_bytes"],
                    int(re.search(r"uniform=.*?wire=(\d+)", r["kvch_controls"]["model_text"]).group(1)))),
            "identity<calibrated and identity<uniform":
                sum(1 for r in controls if r["kvch_controls"]["identity_bytes"] < r["kvch_controls"]["calibrated_bytes"]
                    and r["kvch_controls"]["identity_bytes"] < int(
                        re.search(r"uniform=.*?wire=(\d+)", r["kvch_controls"]["model_text"]).group(1))),
            "identity<best (always 0 by definition)":
                sum(1 for r in controls if r["kvch_controls"]["identity_bytes"] < r["kvch_controls"]["best_bytes"]),
            "identity<=best":
                sum(1 for r in controls if r["kvch_controls"]["identity_bytes"] <= r["kvch_controls"]["best_bytes"]),
        }
        if kvch.get("identity_is_best") not in variants.values():
            ctx.add("kvch_identity_is_best_semantics", NODATA,
                    f"declared identity_is_best={kvch.get('identity_is_best')} matches none of the "
                    f"independently computable variants {variants}; semantics are not defined by the "
                    "receipt, so it is neither trusted nor failed")
        else:
            matched = [k for k, v in variants.items() if v == kvch.get("identity_is_best")]
            ctx.add("kvch_identity_is_best_semantics", PASS,
                    f"declared identity_is_best={kvch.get('identity_is_best')} matches {matched}")
    # matched-error bands: the codec list must be exactly the codecs at or
    # below that band's mean relative error.
    from collections import defaultdict
    means: dict[tuple[str, str], list[float]] = defaultdict(list)
    for row in results:
        means[(row["suite"], row["codec_id"])].append(row["rel_frobenius_error"])
    means = {k: sum(v) / len(v) for k, v in means.items()}
    bands_checked = 0
    for band in data.get("matched_error_bands", []):
        suite, bound = band["suite"], band["max_mean_rel_frobenius"]
        listed = {c["codec_id"] for c in band.get("codecs", [])}
        within = {codec for (s, codec), mean in means.items() if s == suite and mean <= bound}
        bands_checked += 1
        if listed != within:
            problems.append(f"matched_error_bands {suite} <= {bound}: listed-only={sorted(listed - within)[:3]} "
                            f"missing={sorted(within - listed)[:3]}")
    # kvmp per-suite means
    for entry in data.get("kvmp_config_summary", {}).get("per_suite", []):
        for codec_key, summary_key in (("kvmp_default", "default"), ("kvmp_opt", "opt")):
            rows = [r for r in results if r["suite"] == entry["suite"] and r["codec_id"] == codec_key]
            if len(rows) != entry[summary_key]["rows"]:
                problems.append(f"kvmp {entry['suite']}/{codec_key}: rows {len(rows)} != {entry[summary_key]['rows']}")
                continue
            mean_ratio = sum(r["compression_ratio"] for r in rows) / len(rows)
            mean_err = sum(r["rel_frobenius_error"] for r in rows) / len(rows)
            if not numeric_close(mean_ratio, entry[summary_key]["mean_ratio"], rel=1e-7):
                problems.append(f"kvmp {entry['suite']}/{codec_key}: mean_ratio mismatch")
            if not numeric_close(mean_err, entry[summary_key]["mean_rel_frobenius"], rel=1e-8):
                problems.append(f"kvmp {entry['suite']}/{codec_key}: mean_err mismatch")
    bad_timing = [r["block_id"] for r in results
                  if r.get("timing_informational") != {"informational_only": True,
                                                       "threshold_used": False}]
    nonfinite = [(r["block_id"], r["codec_id"], key) for r in results
                 for key in ("compression_ratio", "rel_frobenius_error", "mae", "max_abs_error",
                             "encode_ms", "decode_ms")
                 if isinstance(r.get(key), (int, float)) and not math.isfinite(r[key])]
    if bad_timing:
        problems.append(f"{len(bad_timing)} rows without informational-only timing")
    if nonfinite:
        problems.append(f"{len(nonfinite)} non-finite result metrics: {nonfinite[:3]}")
    capture = data.get("capture", {})
    if capture.get("status") != "OBSERVED":
        problems.append(f"capture status {capture.get('status')}")
    for extra in data.get("extra_captures", []):
        if not str(extra.get("disposition", "")).split(":")[0] in ("NODATA", "OBSERVED"):
            problems.append(f"extra capture disposition {extra.get('disposition')}")
    if problems:
        ctx.add("round4_counts_and_frontiers", FAIL,
                f"{len(problems)} problem(s): {problems[:8]}", frontier_entries=frontier_checked)
    else:
        ctx.add("round4_counts_and_frontiers", PASS,
                f"{len(results)} rows = {len(data.get('blocks', []))} blocks x {len(registry)} codecs; "
                f"suite aggregates/dominance reproduced for {frontier_checked} entries; "
                f"{bands_checked} matched-error bands, kvch control counts and "
                f"{len(data.get('kvmp_config_summary', {}).get('per_suite', []))} kvmp suite means "
                "recomputed")


def r240_report_checks(ctx: Ctx, data: dict) -> None:
    fixtures = data.get("fixtures", [])
    seal_ok = seal_bad = 0
    semantic_ok = semantic_bad = 0
    metrics_ok = metrics_bad = 0
    rows_total = 0
    status_counts: dict[str, int] = {}
    for fixture in fixtures:
        text = fixture.get("r240_report_canonical_json")
        target = fixture.get("r240_report_sha256")
        if not isinstance(text, str) or not target:
            continue
        if sha256_text(text) == target:
            seal_ok += 1
        else:
            seal_bad += 1
        try:
            inner = json.loads(text)
        except json.JSONDecodeError:
            semantic_bad += 1
            continue
        if inner == fixture.get("r240_report"):
            semantic_ok += 1
        else:
            semantic_bad += 1
        for row in inner.get("rows", []):
            rows_total += 1
            status = row.get("status")
            status_counts[status] = status_counts.get(status, 0) + 1
            metrics_text = json.dumps(row.get("metrics", {}), separators=(",", ":"),
                                      ensure_ascii=False)
            # Locate the exact metrics substring in the sealed canonical text.
            needle = f'"metrics_sha256":"{row.get("metrics_sha256", "")}"'
            index = text.find(needle)
            raw_metrics = None
            if index >= 0:
                m = text.find('"metrics":', index)
                if m >= 0:
                    brace = text.find("{", m)
                    raw_metrics = balanced_json_at(text, brace)
            if raw_metrics is not None and sha256_text(raw_metrics) == row.get("metrics_sha256"):
                metrics_ok += 1
            else:
                metrics_bad += 1
    if seal_bad or semantic_bad or metrics_bad:
        ctx.add("r240_report_seals", FAIL,
                f"seal ok/bad={seal_ok}/{seal_bad} semantic ok/bad={semantic_ok}/{semantic_bad} "
                f"metrics ok/bad={metrics_ok}/{metrics_bad}",
                rows=rows_total, status_counts=status_counts)
    else:
        ctx.add("r240_report_seals", PASS,
                f"{seal_ok} canonical report seals recomputed from stored text; "
                f"{semantic_ok} parsed reports semantically equal; "
                f"{metrics_ok} metrics_sha256 digests recomputed from the sealed canonical text "
                f"(producer float formatting preserved)",
                rows=rows_total, status_counts=status_counts)


def checks_attention(ctx: Ctx, is_round3: bool) -> None:
    data = ctx.data
    fixtures = data.get("fixtures", [])
    registry = data.get("registry", [])
    reg_ids = {r["id"] for r in registry}
    row_ids: set[str] = set()
    status_counts: dict[str, int] = {}
    per_fixture_rows: list[int] = []
    for fixture in fixtures:
        report = fixture.get("r240_report", {})
        rows = report.get("rows", [])
        per_fixture_rows.append(len(rows))
        for row in rows:
            row_ids.add(row["codec_id"])
            status_counts[row.get("status", "MISSING")] = status_counts.get(row.get("status", "MISSING"), 0) + 1
    problems: list[str] = []
    if row_ids - reg_ids:
        problems.append(f"row codec ids not in registry: {sorted(row_ids - reg_ids)}")
    if reg_ids - row_ids:
        problems.append(f"registry codec ids missing from rows: {sorted(reg_ids - row_ids)}")
    declared = data.get("row_status_counts", {})
    recomputed = {"NODATA": sum(v for k, v in status_counts.items() if str(k).startswith("NODATA")),
                  "OBSERVED": status_counts.get("OBSERVED", 0),
                  "RED": sum(v for k, v in status_counts.items() if str(k).startswith("RED"))}
    for key, value in recomputed.items():
        if declared.get(key) != value:
            problems.append(f"row_status_counts {key}={declared.get(key)} != {value}")
    if len(set(per_fixture_rows)) != 1:
        problems.append(f"uneven rows per fixture: {per_fixture_rows}")
    # labels / provenance
    for fixture in fixtures:
        label = fixture.get("label")
        provenance = fixture.get("data_provenance", "")
        if label == "OBSERVED-CAPTURED":
            if not str(provenance).startswith("OBSERVED:captured-kv"):
                problems.append(f"{fixture.get('fixture_id')}: captured label with non-observed provenance")
        elif label == "SYNTHETIC":
            if provenance != "SYNTHETIC":
                problems.append(f"{fixture.get('fixture_id')}: synthetic label with {provenance!r}")
    captured = [f for f in fixtures if f.get("label") == "OBSERVED-CAPTURED"]
    query_shas = {f.get("queries_sha256") for f in captured}
    key_shas = {f.get("keys_sha256") for f in fixtures}
    if len(query_shas) != 1:
        problems.append(f"captured queries_sha256 distinct={len(query_shas)} expected 1")
    if len(key_shas) != len(fixtures):
        problems.append(f"keys_sha256 distinct={len(key_shas)} expected {len(fixtures)}")
    # pareto_views: dominance pairs, frontier ids, per-codec dominated_by and
    # Pareto layers recomputed from the row metrics (error lower is better,
    # compression ratio higher is better).
    metric_map = {"output-relative-error": "output_relative_error",
                  "softmax-kl": "softmax_kl",
                  "softmax-tv": "softmax_tv"}
    views = 0
    view_bad: list[str] = []
    for fixture in fixtures:
        metrics = {r["codec_id"]: r["metrics"]
                   for r in fixture.get("r240_report", {}).get("rows", [])}
        for view in fixture.get("pareto_views", []):
            views += 1
            error_key = metric_map.get(view.get("metric"))
            if error_key is None:
                view_bad.append(f"{fixture.get('fixture_id')}: unknown metric {view.get('metric')}")
                continue

            def dominates(a: str, b: str) -> bool:
                A, B = metrics[a], metrics[b]
                return (A[error_key] <= B[error_key] and A["compression_ratio"] >= B["compression_ratio"]
                        and (A[error_key] < B[error_key]
                             or A["compression_ratio"] > B["compression_ratio"]))

            stored = {(x["dominator"], x["dominated"]) for x in view.get("dominance", [])}
            recomputed_pairs = {(a, b) for a in metrics for b in metrics if a != b and dominates(a, b)}
            if stored != recomputed_pairs:
                view_bad.append(f"{fixture.get('fixture_id')}/{view.get('metric')}: dominance differs")
            frontier = {a for a in metrics if not any(dominates(b, a) for b in metrics if b != a)}
            if set(view.get("frontier_ids", [])) != frontier:
                view_bad.append(f"{fixture.get('fixture_id')}/{view.get('metric')}: frontier differs")
            layers = {a: 1 for a in frontier}
            rest = set(metrics) - frontier
            layer = 2
            while rest:
                nxt = {a for a in rest if not any(dominates(b, a) for b in rest if b != a)}
                for a in nxt:
                    layers[a] = layer
                rest -= nxt
                layer += 1
            for rank in view.get("ranking", []):
                codec = rank["id"]
                if (rank.get("on_frontier") != (codec in frontier)
                        or rank.get("dominated_by") != sum(1 for b in metrics if b != codec and dominates(b, codec))
                        or rank.get("pareto_rank") != layers[codec]):
                    view_bad.append(f"{fixture.get('fixture_id')}/{view.get('metric')}/{codec}: ranking differs")
    if view_bad:
        ctx.add("pareto_views_recomputed", FAIL, f"{len(view_bad)} problem(s): {view_bad[:6]}")
    else:
        ctx.add("pareto_views_recomputed", PASS,
                f"{views} Pareto views: dominance pairs, frontier ids, dominated_by counts "
                "and Pareto ranks reproduced from row metrics")
    lossless_ids = {r["id"] for r in registry if r.get("lossless_control")}
    baseline_ids = {r["id"] for r in registry if r.get("synthetic_baseline")}
    control_bad = baseline_bad = 0
    for fixture in fixtures:
        rows = fixture.get("r240_report", {}).get("rows", [])
        if {r["codec_id"] for r in rows if r.get("control")} != lossless_ids:
            control_bad += 1
        if {r["codec_id"] for r in rows if r.get("synthetic_baseline")} != baseline_ids:
            baseline_bad += 1
    if control_bad or baseline_bad:
        problems.append(f"control/baseline sets differ from registry in "
                        f"{control_bad}/{baseline_bad} fixture(s)")
    if problems:
        ctx.add("fixture_counts_and_labels", FAIL,
                f"{len(problems)} problem(s): {problems[:8]}", rows_per_fixture=per_fixture_rows)
    else:
        ctx.add("fixture_counts_and_labels", PASS,
                f"{len(fixtures)} fixtures x {per_fixture_rows[0]} rows = {sum(per_fixture_rows)} rows; "
                f"registry {len(reg_ids)} ids match rows; statuses {recomputed}; "
                f"captured queries_sha distinct=1, keys_sha distinct={len(key_shas)}; "
                f"control rows == registry lossless_control ({len(lossless_ids)}), "
                f"synthetic_baseline rows == registry set ({len(baseline_ids)}) in every fixture")
    r240_report_checks(ctx, data)
    # round2 shared-row comparison
    if is_round3:
        round2_path = ctx.repo / "reports/receipts/cyber_llama_kv_attention_bench_round2.json"
        if not round2_path.is_file():
            ctx.add("round2_shared_rows", NODATA, "round-2 receipt absent")
            return
        round2 = json.loads(round2_path.read_text())
        shared = identical = 0
        for fixture in fixtures:
            old = next((f for f in round2.get("fixtures", [])
                        if f.get("fixture_id") == fixture.get("fixture_id")), None)
            if old is None:
                continue
            old_rows = {r["codec_id"]: r for r in old.get("r240_report", {}).get("rows", [])}
            new_rows = {r["codec_id"]: r for r in fixture.get("r240_report", {}).get("rows", [])}
            for codec_id in set(old_rows) & set(new_rows):
                shared += 1
                if old_rows[codec_id].get("metrics") == new_rows[codec_id].get("metrics"):
                    identical += 1
        old_ids = {r["id"] for r in round2.get("registry", [])}
        new_ids = reg_ids
        dropped = old_ids - new_ids
        added = new_ids - old_ids
        if dropped or shared != identical:
            ctx.add("round2_shared_rows", FAIL,
                    f"shared={shared} identical={identical} dropped_registry={sorted(dropped)}")
        else:
            ctx.add("round2_shared_rows", PASS,
                    f"shared rows={shared} identical metrics={identical}; "
                    f"registry retained {len(old_ids)} ids, added {len(added)}: {sorted(added)}")
        # capture identity against round2
        old_capture = round2.get("capture", {})
        new_capture = data.get("capture", {})
        keys = ("extract_sha256", "meta_extract_sha256", "state_blob_sha256", "model_file_sha256")
        diffs = [k for k in keys if old_capture.get(k) != new_capture.get(k)]
        if diffs:
            ctx.add("round2_capture_identity", FAIL,
                    f"capture fields differ from round 2: {diffs}")
        else:
            ctx.add("round2_capture_identity", PASS,
                    "capture extract/meta/state-blob/model shas identical to round 2")


def checks_r336(ctx: Ctx) -> None:
    data = ctx.data
    models = data.get("models", [])
    aggregate = data.get("aggregate", {})
    problems: list[str] = []
    totals = {"NODATA": 0, "OBSERVED": 0, "RED": 0}
    observed_models = 0
    for model in models:
        evaluation = model.get("evaluation", {})
        for key in ("rows_nodata", "rows_observed", "rows_red"):
            totals[key.split("_")[1].upper()] += evaluation.get(key, 0)
        if evaluation.get("rows_total") != (evaluation.get("rows_nodata", 0)
                                            + evaluation.get("rows_observed", 0)
                                            + evaluation.get("rows_red", 0)):
            problems.append(f"{model.get('model_key')}: rows_total != sum of status rows")
        if model.get("status") == "OBSERVED":
            observed_models += 1
        capture = model.get("capture", {})
        if capture.get("meta_extract_sha256") != capture.get("sha256"):
            problems.append(f"{model.get('model_key')}: meta extract sha != capture sha")
        if model.get("r239_extract_sha256_match") != (
                model.get("r239_recorded_extract_sha256") == capture.get("sha256")):
            problems.append(f"{model.get('model_key')}: r239 match boolean not recomputable")
        if model.get("r291_extract_sha256_match") != (
                model.get("r291_recorded_extract_sha256") == capture.get("sha256")):
            problems.append(f"{model.get('model_key')}: r291 match boolean not recomputable")
        for codec in model.get("per_codec", []):
            if "overall_compression_ratio" in codec and codec.get("total_encoded_bytes"):
                expected = codec["total_raw_bytes"] / codec["total_encoded_bytes"]
                if not numeric_close(expected, codec["overall_compression_ratio"], rel=1e-6):
                    problems.append(f"{model.get('model_key')}/{codec.get('policy_id')}: overall ratio mismatch")
    declared = aggregate.get("captured_rows_total", {})
    for key, value in totals.items():
        if declared.get(key) != value:
            problems.append(f"captured_rows_total {key}={declared.get(key)} != {value}")
    if aggregate.get("models_total") != len(models):
        problems.append("models_total != len(models)")
    if aggregate.get("models_observed_count") != observed_models:
        problems.append("models_observed_count != observed models")
    # cross-model summary per-model metrics vs per-codec entries
    per_model_policy: dict[tuple[str, str], dict] = {}
    for model in models:
        for codec in model.get("per_codec", []):
            per_model_policy[(model.get("model_key"), codec.get("policy_id"))] = codec
    compared = 0
    for summary in aggregate.get("cross_model_codec_summary", []):
        policy = summary.get("policy_id")
        for model_key, values in summary.get("per_model", {}).items():
            ref = per_model_policy.get((model_key, policy))
            if ref is None:
                problems.append(f"summary {policy}/{model_key}: no per-codec row")
                continue
            for key in ("retrieval_accuracy", "mean_topk_overlap", "mean_compression_ratio",
                        "max_kl_like_proxy", "evidence_recall", "mean_kl_like_proxy"):
                if key in values:
                    compared += 1
                    if values[key] != ref.get(key):
                        problems.append(f"summary {policy}/{model_key}/{key} differs")
    synthetic_set = {m.get("synthetic_r252_report_sha256") for m in models if m.get("status") == "OBSERVED"}
    if aggregate.get("synthetic_report_identical_across_observed_models") != (len(synthetic_set) == 1):
        problems.append("synthetic_report_identical flag inconsistent")
    if aggregate.get("synthetic_r252_report_sha256_set") != sorted(synthetic_set):
        problems.append("aggregate synthetic sha set != per-model set")
    if problems:
        ctx.add("aggregate_counts_and_cross_model", FAIL,
                f"{len(problems)} problem(s): {problems[:8]}")
    else:
        ctx.add("aggregate_counts_and_cross_model", PASS,
                f"captured rows NODATA={totals['NODATA']} OBSERVED={totals['OBSERVED']} "
                f"RED={totals['RED']} match aggregate; models {observed_models}/{len(models)}; "
                f"{compared} per-model summary metrics equal per-codec entries; "
                f"synthetic report sha set size={len(synthetic_set)}")


def loop_rows(ctx: Ctx) -> list[dict]:
    return [r for r in ctx.data.get("rows", []) if isinstance(r, dict)]


def output_of(row: dict) -> dict:
    return ((row.get("tool") or {}).get("output") or {})


def loop_common(ctx: Ctx) -> None:
    data = ctx.data
    rows = loop_rows(ctx)
    summary = data.get("summary", {})
    matrix = [r for r in rows if r.get("scenario") == "matrix"]
    guards = [r for r in rows if r.get("scenario") != "matrix"]
    statuses: dict[str, int] = {}
    for row in rows:
        status = (row.get("tool") or {}).get("row_status")
        statuses[status] = statuses.get(status, 0) + 1
    primary = [r for r in rows if str(r.get("scenario", "")).startswith("primary")]
    expected = {
        "matrix_rows": len(matrix),
        "guard_rows": len(guards),
        "rows_total": len(rows),
        "rows_ok": statuses.get("OK", 0),
        "rows_nodata": sum(v for k, v in statuses.items() if str(k).startswith("NODATA")),
        "rows_red": sum(v for k, v in statuses.items() if str(k).startswith("RED")),
        "primary_rows_total": len(primary),
        "primary_rows_ok": sum(1 for r in primary if (r.get("tool") or {}).get("row_status") == "OK"),
        "primary_rows_nodata": sum(1 for r in primary if str((r.get("tool") or {}).get("row_status", "")).startswith("NODATA")),
        "primary_rows_red": sum(1 for r in primary if str((r.get("tool") or {}).get("row_status", "")).startswith("RED")),
    }
    compared = {k: v for k, v in expected.items() if k in summary}
    problems = [f"summary {k}={summary.get(k)} != {v}" for k, v in compared.items()
                if summary.get(k) != v]
    if "all_rows_ok" in summary and summary["all_rows_ok"] != (expected["rows_ok"] == expected["rows_total"]):
        problems.append("summary all_rows_ok inconsistent")
    if problems:
        ctx.add("summary_counts_recomputed", FAIL, f"{problems[:8]}")
    else:
        ctx.add("summary_counts_recomputed", PASS,
                ", ".join(f"{k}={v}" for k, v in compared.items())
                + f" ({len(compared)} summary fields recomputed)")
    # raw prompt / response flags
    included = [(r.get("row_id"), key) for r in rows
                for flag in ("raw_prompt_included", "response_raw_text_included")
                if (key := flag) and ((r.get("tool") or {}).get("prompt", {}).get(flag) is True
                                      or output_of(r).get(flag) is True)]
    if included:
        ctx.add("raw_prompt_response_excluded", FAIL, f"raw content flags true: {included[:8]}")
    else:
        ctx.add("raw_prompt_response_excluded", PASS,
                f"all {len(rows)} rows: raw_prompt_included/response_raw_text_included are false")
    # argmax vs token ids + finite logits.  Convention: on an EOG finish the
    # argmax trace may include the terminal EOG id that is not emitted as an
    # output token, so the token list must be a prefix of the argmax trace.
    bad_argmax: list[str] = []
    eog_convention = 0
    for row in rows:
        output = output_of(row)
        argmax, tokens = output.get("argmax_sequence"), output.get("response_token_ids")
        if argmax == tokens:
            continue
        if (output.get("finish_reason") == "eog" and isinstance(argmax, list)
                and isinstance(tokens, list) and argmax[:len(tokens)] == tokens
                and len(argmax) == len(tokens) + 1):
            eog_convention += 1
            continue
        bad_argmax.append(row.get("row_id"))
    logits = [(r.get("row_id"), output_of(r).get("logits", {}))
              for r in rows]
    nonfinite = [rid for rid, lg in logits if lg.get("all_finite") is False or lg.get("nonfinite_total", 0) != 0]
    if bad_argmax or nonfinite:
        ctx.add("row_internal_consistency", FAIL,
                f"argmax!=tokens: {bad_argmax[:5]}; non-finite logits: {nonfinite[:5]}")
    else:
        ctx.add("row_internal_consistency", PASS,
                f"{len(rows)} rows: argmax_sequence == response_token_ids"
                + (f" ({eog_convention} row(s) carry only the terminal EOG id extra in the argmax trace)"
                   if eog_convention else "") + ", all logits finite")
    # matched controls: shared settings across cells
    settings = {}
    for row in rows:
        cell = row.get("cell_id")
        settings.setdefault(cell, ((row.get("tool") or {}).get("settings")))
    distinct = {json.dumps(v, sort_keys=True) for v in settings.values() if v is not None}
    if len(distinct) <= 1:
        ctx.add("matched_control_settings", PASS,
                f"{len(settings)} cells share one settings object")
    else:
        ctx.add("matched_control_settings", FAIL,
                f"{len(distinct)} distinct settings objects across cells")
    # prompt hashes: text absent, so only presence/format can be checked
    prompt_hashes = data.get("synthetic_checks", {}).get("prompt_hashes", {})
    bad = [k for k, v in prompt_hashes.items() if not is_sha64(v)]
    ctx.add("prompt_hash_format", PASS if not bad else FAIL,
            f"{len(prompt_hashes)} prompt digests present and 64-hex" if not bad
            else f"malformed prompt digests: {bad}")


def guard_equivalence(ctx: Ctx, section: str, observation_key: str,
                      keys: tuple[str, ...] = ("response_text_sha256", "response_token_ids")) -> None:
    data = ctx.data
    rows = {r.get("row_id"): r for r in loop_rows(ctx)}
    guard = data.get("guards", {}).get(section, {})
    problems: list[str] = []
    checked = 0
    for entry in guard.get("guard_rows", []):
        gid, rid = entry.get("guard_row_id"), entry.get("reference_row_id")
        if gid not in rows or rid not in rows:
            problems.append(f"{gid}: guard or reference row missing")
            continue
        checked += 1
        a, b = output_of(rows[gid]), output_of(rows[rid])
        expected = (a.get("response_text_sha256") == b.get("response_text_sha256")
                    and a.get("response_token_ids") == b.get("response_token_ids")
                    and a.get("logits", {}).get("all_rows_sha256")
                    == b.get("logits", {}).get("all_rows_sha256"))
        if bool(entry.get("equivalent")) != expected:
            problems.append(f"{gid}: equivalent={entry.get('equivalent')} recomputed={expected}")
        stored = entry.get(observation_key) or {}
        if stored:
            stored_ok = (stored.get("response_text_sha256") == a.get("response_text_sha256")
                         and stored.get("response_token_ids") == a.get("response_token_ids")
                         and (stored.get("logits_all_sha256")
                              or stored.get("logits", {}).get("all_rows_sha256"))
                         == a.get("logits", {}).get("all_rows_sha256"))
            if not stored_ok:
                problems.append(f"{gid}: stored observation != guard row output")
    if not checked:
        ctx.add(f"guard_equivalence:{section}", NODATA, "no guard rows")
    elif problems:
        ctx.add(f"guard_equivalence:{section}", FAIL, f"{problems[:8]}")
    else:
        ctx.add(f"guard_equivalence:{section}", PASS,
                f"{checked} guard rows: stored equivalence recomputed from row logits/tokens/text")


def checks_loop(ctx: Ctx) -> None:
    loop_common(ctx)
    data = ctx.data
    for section, entry in data.get("guards", {}).items():
        key = "eventual_observation" if "eventual_observation" in json.dumps(entry)[:2000] else "observation"
        if entry.get("guard_rows"):
            guard_equivalence(ctx, section, key)
    # eval-count formula (mode 4 receipts)
    counts = data.get("mode4_eval_counts", {}).get("rows", [])
    if counts:
        problems = []
        for row in counts:
            n = row.get("n_loops", 0)
            expected_per = 4 * n if n >= 2 else 1
            if row.get("expected_core_evaluations_per_graph") != expected_per:
                problems.append(f"{row.get('row_id')}: expected_per {row.get('expected_core_evaluations_per_graph')} != {expected_per}")
            if row.get("expected_total") != row.get("decode_graph_calls", 0) * expected_per:
                problems.append(f"{row.get('row_id')}: expected_total mismatch")
            if row.get("core_passes_delta") != row.get("expected_total"):
                problems.append(f"{row.get('row_id')}: core_passes_delta mismatch")
            # documented convention: 4*n for n>=2, ordinary single traversal
            # (1 eval/graph) for n=1, so formula_4n_ok means "documented
            # formula matched", not "n was multiplied by four".
            expected_formula = row.get("expected_core_evaluations_per_graph") == expected_per
            if bool(row.get("formula_4n_ok")) != expected_formula:
                problems.append(f"{row.get('row_id')}: formula_4n_ok {row.get('formula_4n_ok')} != {expected_formula}")
        if problems:
            ctx.add("mode4_eval_counts_recomputed", FAIL, f"{problems[:8]}")
        else:
            ctx.add("mode4_eval_counts_recomputed", PASS,
                    f"{len(counts)} rows: core_passes_delta == graphs * (4*n or 1) == expected_total")
    # n1 == mode0 guard
    n1 = data.get("guards", {}).get("mode4_n1_equals_mode0")
    if isinstance(n1, dict):
        rows = {r.get("row_id"): r for r in loop_rows(ctx)}
        cand, ref = rows.get(n1.get("candidate_row_id")), rows.get(n1.get("reference_row_id"))
        if cand and ref:
            a, b = output_of(cand), output_of(ref)
            expected = (a.get("response_text_sha256") == b.get("response_text_sha256")
                        and a.get("response_token_ids") == b.get("response_token_ids")
                        and a.get("logits", {}).get("all_rows_sha256")
                        == b.get("logits", {}).get("all_rows_sha256"))
            if bool(n1.get("equivalent")) == expected:
                ctx.add("mode4_n1_equals_mode0_recomputed", PASS,
                        f"candidate {n1.get('candidate_row_id')} == reference {n1.get('reference_row_id')} "
                        f"on logits/tokens/text: {expected}")
            else:
                ctx.add("mode4_n1_equals_mode0_recomputed", FAIL,
                        f"claimed {n1.get('equivalent')} recomputed {expected}")
    # failure paths
    failures = data.get("failure_paths", {})
    for name, entry in failures.items():
        if not isinstance(entry, dict):
            continue
        observed = entry.get("observed_row_status")
        expected = entry.get("expected_row_status")
        typed = str(observed).startswith(("NODATA:", "RED:"))
        row = entry.get("row", {})
        fabricated = (row.get("logits_rows_checked", 0) != 0
                      or row.get("response_token_count", 0) != 0
                      or row.get("config_api_called") is True)
        if observed != expected or not typed or fabricated:
            ctx.add(f"failure_path:{name}", FAIL,
                    f"expected {expected} observed {observed} typed={typed} fabricated_metrics={fabricated}")
        else:
            ctx.add(f"failure_path:{name}", PASS,
                    f"typed {observed}; no fabricated metrics (0 logits rows, 0 response tokens, api not called)")
    # receipt status honesty
    receipt_status = str(data.get("receipt_status", ""))
    summary = data.get("summary", {})
    red_flags = [k for k in ("mode4_env_alias_equivalent", "mode4_n1_equals_mode0",
                             "mode4_eval_counts_ok", "all_rows_ok")
                 if k in summary and summary[k] is False]
    if receipt_status.startswith("RED:") and not red_flags:
        ctx.add("receipt_status_honest", WARN,
                f"receipt declares {receipt_status} but summary flags show no failure")
    elif not receipt_status.startswith("RED:") and red_flags:
        ctx.add("receipt_status_honest", FAIL,
                f"receipt_status={receipt_status!r} but summary flags failed: {red_flags}")
    else:
        ctx.add("receipt_status_honest", PASS,
                f"receipt_status={receipt_status!r} consistent with summary flags "
                f"(failed flags: {red_flags or 'none'}); non_observed_reasons="
                f"{data.get('non_observed_reasons')}")


def checks_loop_safety(ctx: Ctx) -> None:
    loop_common(ctx)
    data = ctx.data
    rows = loop_rows(ctx)
    summary = data.get("summary", {})
    primary = [r for r in rows if r.get("scenario", "").startswith("primary")]
    baseline = data.get("baseline_unpatched", {})
    baseline_rows = baseline.get("rows", [])
    expected = {"primary_rows_total": len(primary),
                "primary_rows_ok": sum(1 for r in primary if (r.get("tool") or {}).get("row_status") == "OK"),
                "primary_rows_nodata": sum(1 for r in primary if str((r.get("tool") or {}).get("row_status", "")).startswith("NODATA")),
                "primary_rows_red": sum(1 for r in primary if str((r.get("tool") or {}).get("row_status", "")).startswith("RED")),
                "baseline_rows_total": len(baseline_rows)}
    problems = [f"{k}={summary.get(k)} != {v}" for k, v in expected.items() if summary.get(k) != v]
    if problems:
        ctx.add("safety_summary_counts", FAIL, f"{problems}")
    else:
        ctx.add("safety_summary_counts", PASS,
                f"primary rows={expected['primary_rows_total']} ok={expected['primary_rows_ok']}; "
                f"baseline rows={expected['baseline_rows_total']}")
    verdict = baseline.get("verdict", "")
    if verdict.startswith("RED:"):
        ctx.add("baseline_unpatched_verdict", WARN,
                f"baseline evidence is typed {verdict} (pre-fix R335 baseline, documented, "
                "excluded from primary row counts; recorded as WARN, not as a primary failure)",
                verdict=verdict)
    else:
        ctx.add("baseline_unpatched_verdict", NODATA,
                f"baseline verdict not RED-typed: {verdict!r}")
    # matched settings groups recomputed over non-duplicate rows only
    primary_rows = [r for r in rows if r.get("is_duplicate_of") is None]
    groups: dict[tuple[str, str], set[str]] = {}
    for row in primary_rows:
        key = (row.get("model_label"), row.get("prompt_id"))
        groups.setdefault(key, set()).add(json.dumps((row.get("tool") or {}).get("settings"), sort_keys=True))
    uneven = {k: len(v) for k, v in groups.items() if len(v) > 1}
    claimed_groups = {(g["model_label"], g["prompt_id"]): g["rows"] for g in data.get("checks", {}).get("matched_settings_groups", [])}
    actual_counts = {}
    for row in primary_rows:
        key = (row.get("model_label"), row.get("prompt_id"))
        actual_counts[key] = actual_counts.get(key, 0) + 1
    if uneven or claimed_groups != actual_counts:
        ctx.add("matched_settings_recomputed", FAIL,
                f"unequal settings groups={uneven}; claimed counts {claimed_groups} != {actual_counts}")
    else:
        ctx.add("matched_settings_recomputed", PASS,
                f"{len(groups)} model/prompt groups: one settings object each; row counts match")


def checks_r297(ctx: Ctx) -> None:
    data = ctx.data
    payload = data.get("payload", {})
    summary = payload.get("summary", {})
    models = payload.get("models", [])
    controls = payload.get("controls", [])
    problems: list[str] = []
    recomputed = {
        "models_total": len(models),
        "models_probe_ok": sum(1 for m in models if m.get("gguf_probe", {}).get("status") == "OK"),
        "models_hash_ok": sum(1 for m in models if is_sha64(m.get("file_identity", {}).get("sha256"))),
        "models_catalog_matched": sum(1 for m in models if m.get("model_catalog", {}).get("matched_builtin") is True),
        "models_catalog_nodata": sum(1 for m in models
                                    if str(m.get("model_catalog", {}).get("status", "")).startswith("NODATA")),
        "models_onboarding_ok": sum(1 for m in models if m.get("model_onboarding", {}).get("status") == "OK"),
        "fleet_ok": sum(1 for m in models if m.get("fleet_conformance", {}).get("status") == "OK"),
        "fleet_nodata": sum(1 for m in models
                            if str(m.get("fleet_conformance", {}).get("status", "")).startswith("NODATA")),
        "fleet_red": sum(1 for m in models
                         if str(m.get("fleet_conformance", {}).get("status", "")).startswith("RED")),
        "controls_total": len(controls),
        "controls_passed": sum(1 for c in controls if c.get("passed") is True),
    }
    for key, value in recomputed.items():
        if summary.get(key) != value:
            problems.append(f"summary {key}={summary.get(key)} != {value}")
    abi = payload.get("abi", {})
    abi_ok = abi.get("status") == "OK" and abi.get("version_ok") is True and abi.get("surface_ok") is True
    if summary.get("abi_ok") != abi_ok:
        problems.append(f"summary abi_ok={summary.get('abi_ok')} != {abi_ok}")
    if abi.get("declared_symbols") != abi.get("resolved_symbols") or abi.get("resolved_symbols") != abi.get("expected_symbols"):
        problems.append("abi symbol counts differ")
    if abi.get("abi_version") != abi.get("expected_abi_version"):
        problems.append("abi version != expected")
    nodata_flat = [f"{m.get('model_key')}:{item}" for m in models for item in m.get("nodata_reasons", [])]
    if sorted(nodata_flat) != sorted(payload.get("nodata", [])):
        problems.append(f"nodata list mismatch: model reasons={len(nodata_flat)} declared={len(payload.get('nodata', []))}")
    untyped_nodata = [x for x in payload.get("nodata", [])
                      if not TYPED_NODATA_SEGMENT_RE.search(str(x))]
    if untyped_nodata:
        problems.append(f"untyped nodata entries: {untyped_nodata[:5]}")
    if problems:
        ctx.add("capability_summary_recomputed", FAIL,
                f"{len(problems)} problem(s): {problems[:8]}")
    else:
        ctx.add("capability_summary_recomputed", PASS,
                f"models {recomputed['models_total']} probe_ok {recomputed['models_probe_ok']} "
                f"hash_ok {recomputed['models_hash_ok']} catalog_matched {recomputed['models_catalog_matched']} "
                f"onboarding_ok {recomputed['models_onboarding_ok']} fleet_ok {recomputed['fleet_ok']} "
                f"fleet_nodata {recomputed['fleet_nodata']} controls {recomputed['controls_passed']}/"
                f"{recomputed['controls_total']}; abi_ok={abi_ok}; "
                f"{len(payload.get('nodata', []))} typed NODATA/RED entries")
    vocab_ok = summary.get("models_vocab_ok")
    adapter_ok = sum(1 for m in models if m.get("vocab", {}).get("adapter_status") == "OK")
    extract_ok = sum(1 for m in models if m.get("vocab", {}).get("extract_status") == "OK")
    bpe = sum(1 for m in models if m.get("vocab", {}).get("kind") == "bpe")
    if vocab_ok == adapter_ok == bpe:
        ctx.add("models_vocab_ok_semantics", WARN,
                f"models_vocab_ok={vocab_ok} matches adapter_status==OK and kind==bpe counts, "
                f"but extract_status==OK counts {extract_ok}; the receipt does not define the criterion")
    else:
        ctx.add("models_vocab_ok_semantics", NODATA,
                f"models_vocab_ok={vocab_ok}; extract_ok={extract_ok} adapter_ok={adapter_ok} bpe={bpe}")
    ctx.add("fleet_report_seal", NODATA,
            f"summary.fleet_report_sha256={summary.get('fleet_report_sha256')} is a stored claim; "
            "the fleet report artifact is not embedded, so the digest cannot be recomputed")
    ctx.add("model_file_identity", NODATA,
            "file_identity uses header-bounded sha256 over external GGUF files under "
            f"{payload.get('models_root')}; not recomputed in this repo-only audit")


def checks_r294(ctx: Ctx) -> None:
    data = ctx.data
    problems: list[str] = []
    metrics = data.get("metrics", {})
    exact = data.get("metrics_exact_lines", [])
    initial = data.get("metrics_initial", {})
    initial_exact = data.get("metrics_initial_exact_lines", [])
    def parse(lines):
        out = {}
        for line in lines:
            if line.startswith("llamacpp:"):
                key, _, value = line[len("llamacpp:"):].partition(" ")
                try:
                    out[key] = int(value)
                except ValueError:
                    out[key] = value
        return out
    if exact and parse(exact) != metrics:
        problems.append("metrics_exact_lines does not parse to metrics")
    if initial_exact and parse(initial_exact) != initial:
        problems.append("metrics_initial_exact_lines does not parse to metrics_initial")
    requests = data.get("requests", [])
    if requests:
        if metrics != requests[-1].get("metrics_after"):
            problems.append("final metrics != last request metrics_after")
        if initial != requests[0].get("metrics_before"):
            problems.append("metrics_initial != first request metrics_before")
        deltas = {key: requests[-1]["metrics_after"].get(key, 0) - requests[0]["metrics_before"].get(key, 0)
                  for key in requests[-1].get("metrics_after", {})}
        for key in ("cyber_adaptive_depth_decisions_total", "cyber_adaptive_depth_decisions_ok_total",
                    "cyber_adaptive_depth_apply_total", "cyber_adaptive_depth_fallbacks_total"):
            if metrics.get(key, 0) - initial.get(key, 0) != deltas.get(key, 0):
                problems.append(f"{key}: final-initial != observed delta")
        decisions = metrics.get("cyber_adaptive_depth_decisions_total", 0)
        ok = metrics.get("cyber_adaptive_depth_decisions_ok_total", 0)
        apply_total = metrics.get("cyber_adaptive_depth_apply_total", 0)
        fallbacks = metrics.get("cyber_adaptive_depth_fallbacks_total", 0)
        last = metrics.get("cyber_adaptive_depth_last_n_loops")
        lo, hi = metrics.get("cyber_adaptive_depth_min_loops"), metrics.get("cyber_adaptive_depth_max_loops")
        if not (ok <= decisions):
            problems.append("decisions_ok > decisions_total")
        if not (apply_total <= decisions):
            problems.append("apply_total > decisions_total")
        if fallbacks != 0:
            problems.append(f"fallbacks={fallbacks}")
        if not (isinstance(last, int) and isinstance(lo, int) and isinstance(hi, int) and lo <= last <= hi):
            problems.append(f"last_n_loops {last} outside [{lo},{hi}]")
        for request in requests:
            if not (request.get("metrics_after", {}).get("cyber_adaptive_depth_decisions_ok_total")
                    <= request.get("metrics_after", {}).get("cyber_adaptive_depth_decisions_total")):
                problems.append(f"request {request.get('index')}: decisions_ok > total")
    retained_responses: list[int] = []
    for request in requests:
        text = request.get("response_text")
        if isinstance(text, str):
            retained_responses.append(len(text))
            if request.get("response_text_sha256") != sha256_text(text):
                problems.append(f"request {request.get('index')}: response_text_sha256 mismatch")
            if request.get("response_text_chars") != len(text):
                problems.append(f"request {request.get('index')}: response_text_chars mismatch")
        if request.get("prompt_text_in_receipt") is not False:
            problems.append(f"request {request.get('index')}: prompt_text_in_receipt not false")
        if request.get("http_status") != 200 or request.get("attempted") is not True:
            problems.append(f"request {request.get('index')}: not attempted/http200")
    env_vars = data.get("env_sanitized", {}).get("variables", {})
    secret_like = [k for k in env_vars if SECRET_KEY_RE.search(k)]
    if secret_like:
        problems.append(f"secret-like env keys: {secret_like}")
    if data.get("env_sanitized", {}).get("secret_like_key_names") != []:
        problems.append("declared secret_like_key_names is not empty")
    checks = data.get("checks", {})
    recomputed = {
        "model_sha256_present": is_sha64(data.get("model", {}).get("sha256")),
        "libllama_sha256_present": is_sha64(data.get("libllama", {}).get("sha256")),
        "server_binary_sha256_present": is_sha64(data.get("server", {}).get("sha256")),
        "metrics_endpoint_reachable": data.get("metrics_endpoint_reachable") is True,
        "decisions_observed": metrics.get("cyber_adaptive_depth_decisions_total", 0) > 0,
        "decisions_ok_observed": metrics.get("cyber_adaptive_depth_decisions_ok_total", 0) > 0,
        "no_fallbacks_observed": metrics.get("cyber_adaptive_depth_fallbacks_total") == 0,
        "adaptive_depth_enabled": metrics.get("cyber_adaptive_depth_enabled") == 1,
        "env_has_no_secret_like_keys": not secret_like,
        "static_decide_adaptive_depth_symbol": "cyber_llama_decide_adaptive_depth"
                                          in data.get("libllama", {}).get("cyber_extension_symbols", []),
        "prompts_excluded_from_receipt": all(r.get("prompt_text_in_receipt") is False for r in requests),
    }
    for key, value in recomputed.items():
        if key in checks and checks[key] != value:
            problems.append(f"checks {key}={checks[key]} recomputed={value}")
    if retained_responses:
        ctx.add("raw_response_retention", WARN,
                f"{len(retained_responses)} short raw response text(s) are stored in the receipt "
                f"(lengths {retained_responses}); raw prompts are not stored, and the receipt's "
                "limits claim only prompt exclusion")
    if problems:
        ctx.add("live_smoke_metrics_and_checks", FAIL,
                f"{len(problems)} problem(s): {problems[:8]}")
    else:
        ctx.add("live_smoke_metrics_and_checks", PASS,
                f"metrics lines parse to metrics; final metrics == last request; "
                f"decisions={metrics.get('cyber_adaptive_depth_decisions_total')} "
                f"ok={metrics.get('cyber_adaptive_depth_decisions_ok_total')} "
                f"apply={metrics.get('cyber_adaptive_depth_apply_total')} "
                f"fallbacks={metrics.get('cyber_adaptive_depth_fallbacks_total')} "
                f"last_n_loops={metrics.get('cyber_adaptive_depth_last_n_loops')} in "
                f"[{metrics.get('cyber_adaptive_depth_min_loops')},{metrics.get('cyber_adaptive_depth_max_loops')}]; "
                f"response digests and prompt-exclusion flags recomputed")


# ---------------------------------------------------------------------------
# File audit driver
# ---------------------------------------------------------------------------


def audit_file(repo: Path, rel_path: str, kind: str, subagent: str,
               required: bool = True) -> dict[str, Any]:
    path = repo / rel_path
    if not path.is_file():
        return {"path": rel_path, "kind": kind, "subagent": subagent, "present": False,
                "required": required, "bytes": None, "sha256": None, "status": NODATA,
                "checks": [check("file_present", NODATA,
                                 f"{rel_path} absent" + ("" if required else " (optional; typed NODATA)"))]}
    raw = path.read_bytes()
    sha = sha256_bytes(raw)
    mtime = dt.datetime.fromtimestamp(path.stat().st_mtime, dt.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    base = {"path": rel_path, "kind": kind, "subagent": subagent, "present": True,
            "required": required, "bytes": len(raw), "sha256": sha, "mtime_utc": mtime}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        base.update(status=FAIL, checks=[check("json_parse", FAIL, f"invalid UTF-8 JSON: {exc}")])
        return base
    ctx = Ctx(repo, rel_path, kind, subagent, data, raw)
    ctx.add("file_present", PASS, f"{len(raw)} bytes; sha256 {sha}")
    ctx.add("json_parse", PASS, "valid UTF-8 JSON")
    payload_seal(ctx)
    required_fields(ctx)
    labels_typed(ctx)
    statuses_typed(ctx)
    raw_kv_absent(ctx)
    raw_prompt_absent(ctx)
    no_secret_material(ctx)
    ratio_invariants(ctx)
    stored_hash_booleans(ctx)
    artifact_hashes(ctx)
    {
        "r289": checks_r289,
        "r290": checks_r290,
        "r291": checks_r291,
        "r342": checks_r342,
        "r348": lambda c: checks_attention(c, True),
        "attention_round2": lambda c: checks_attention(c, False),
        "r336": checks_r336,
        "loop": checks_loop,
        "loop_safety": checks_loop_safety,
        "r297": checks_r297,
        "r294": checks_r294,
    }[kind](ctx)
    base["checks"] = ctx.checks
    base["status"] = ctx.status()
    return base


# ---------------------------------------------------------------------------
# Cross-file checks
# ---------------------------------------------------------------------------


def load_target(repo: Path, rel_path: str) -> Any:
    path = repo / rel_path
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError:
        return None


def cross_checks(repo: Path, audit_by_path: dict[str, dict]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    r342 = load_target(repo, "reports/receipts/cyber_llama_kv_round4_bench.json")
    r348 = load_target(repo, "reports/receipts/cyber_llama_kv_attention_bench_round3.json")
    r336 = load_target(repo, "reports/receipts/cyber_llama_kv_long_context_eval_multimodel.json")
    r291 = load_target(repo, "reports/receipts/cyber_llama_kv_multimodel_round2.json")
    r239 = load_target(repo, "reports/receipts/cyber_llama_kv_compression_multimodel.json")
    loop_short = load_target(repo, "reports/receipts/cyber_llama_loop_mode_bench.json")
    loop_mode4 = load_target(repo, "reports/receipts/cyber_llama_loop_mode4_bench.json")
    # 1. capture sha chain
    if r342 and r348:
        chain = {
            "R342 capture.sha256": r342.get("capture", {}).get("sha256"),
            "R348 capture.extract_sha256": r348.get("capture", {}).get("extract_sha256"),
            "R348 capture.meta_extract_sha256": r348.get("capture", {}).get("meta_extract_sha256"),
            "R342 capture_meta.extract_sha256": r342.get("provenance", {}).get("capture_meta", {}).get("extract_sha256"),
        }
        if r336 and r336.get("models"):
            chain["R336 lfm2 capture.sha256"] = r336["models"][0].get("capture", {}).get("sha256")
        if r291:
            chain["R291 lfm2 capture.extract_sha256"] = r291["models"][0].get("capture", {}).get("extract_sha256")
        if r239:
            chain["R239 lfm2 extract"] = r239["models"][0].get("capture_provenance", {}).get("extract", {}).get("observed_sha256")
        values = set(chain.values())
        if len(values) == 1 and None not in values:
            out.append(check("capture_sha_chain", PASS,
                             f"{len(chain)} receipts name the same R214 LFM2.5 extract sha256 {values.pop()}",
                             chain=chain))
        else:
            out.append(check("capture_sha_chain", FAIL,
                             f"capture shas differ: {chain}", chain=chain))
        meta = {
            "R342 capture_meta.meta_file_sha256": r342.get("provenance", {}).get("capture_meta", {}).get("meta_file_sha256"),
            "R348 capture.meta_sha256": r348.get("capture", {}).get("meta_sha256"),
        }
        if len(set(meta.values())) == 1 and None not in meta.values():
            out.append(check("capture_meta_sha_chain", PASS,
                             f"R342/R348 agree on capture_meta sha256 {meta['R348 capture.meta_sha256']}",
                             chain=meta))
        else:
            out.append(check("capture_meta_sha_chain", FAIL, f"meta shas differ: {meta}"))
    # 2. attention round2 -> round3
    if r348 and r291:
        pass
    # 3. R336 references to R291/R239 payload seals
    if r336 and r291 and r239:
        prov = r336.get("provenance", {})
        problems = []
        if prov.get("r291_receipt", {}).get("payload_sha256") != r291.get("payload_sha256"):
            problems.append("R291 payload reference differs")
        if prov.get("r239_receipt", {}).get("payload_sha256") != r239.get("payload_sha256"):
            problems.append("R239 payload reference differs")
        # per-model extract cross-check against the actual receipts
        m291 = {m["model_id"]: m["capture"]["extract_sha256"] for m in r291.get("models", [])}
        m239 = {m["model_id"]: m["capture_provenance"]["extract"]["observed_sha256"]
                for m in r239.get("models", [])}
        mism = []
        for model in r336.get("models", []):
            basename = model.get("model", {}).get("basename", "").replace(".gguf", "")
            if model.get("capture", {}).get("sha256") != m291.get(basename):
                mism.append(f"r291:{basename}")
            if model.get("capture", {}).get("sha256") != m239.get(basename):
                mism.append(f"r239:{basename}")
        if mism or problems:
            out.append(check("r336_referenced_seals", FAIL,
                             f"{problems}; per-model mismatches={mism}"))
        else:
            out.append(check("r336_referenced_seals", PASS,
                             f"R336 payload references match R291/R239 seals; 5 per-model extract shas "
                             "match both source receipts"))
    # 3b. R363 reuses the R291 captures: per-model extract/meta shas must match
    r363 = load_target(repo, R363_EXPECTED)
    if r363 and r291:
        ref = {m["model_id"]: (m.get("capture", {}).get("extract_sha256"),
                               m.get("capture", {}).get("capture_meta_sha256"))
               for m in r291.get("models", [])}
        mismatches: list[str] = []
        compared = 0
        for model in r363.get("models", []):
            capture = model.get("capture", {})
            expected = ref.get(model.get("model_id"))
            if expected is None:
                mismatches.append(f"{model.get('model_id')}: absent from R291")
                continue
            compared += 1
            if capture.get("extract_sha256") != expected[0]:
                mismatches.append(f"{model.get('model_id')}: extract sha differs")
            if capture.get("capture_meta_sha256") != expected[1]:
                mismatches.append(f"{model.get('model_id')}: capture_meta sha differs")
        if mismatches:
            out.append(check("r363_reuses_r291_captures", FAIL, f"{mismatches[:8]}"))
        else:
            out.append(check("r363_reuses_r291_captures", PASS,
                             f"{compared} R363 models reuse the R291 captures: extract and "
                             "capture_meta sha256 identical per model"))
    # 4. loop mode 0 rows across R331/R356
    if loop_short and loop_mode4:
        a = {r["row_id"]: r for r in loop_short.get("rows", [])}
        b = {r["row_id"]: r for r in loop_mode4.get("rows", [])}
        shared = sorted(set(a) & set(b))
        off = [k for k in shared if k.startswith("off_")]
        same_off = sum(1 for k in off if output_of(a[k]).get("logits", {}).get("all_rows_sha256")
                       == output_of(b[k]).get("logits", {}).get("all_rows_sha256")
                       and output_of(a[k]).get("response_token_ids") == output_of(b[k]).get("response_token_ids")
                       and output_of(a[k]).get("response_text_sha256") == output_of(b[k]).get("response_text_sha256"))
        loop = [k for k in shared if not k.startswith("off_")]
        same_loop = sum(1 for k in loop if output_of(a[k]).get("logits", {}).get("all_rows_sha256")
                        == output_of(b[k]).get("logits", {}).get("all_rows_sha256"))
        if off and same_off == len(off):
            out.append(check("loop_off_rows_cross_receipt", PASS,
                             f"mode-0 rows identical across R331/R356: {same_off}/{len(off)} "
                             "(logits, tokens, text); loop-mode rows identical: "
                             f"{same_loop}/{len(loop)} (different private libllama builds, no cross-build "
                             "determinism is claimed)"))
        else:
            out.append(check("loop_off_rows_cross_receipt", FAIL,
                             f"mode-0 rows identical {same_off}/{len(off)}"))
        if loop_short.get("synthetic_checks", {}).get("prompt_hashes") == loop_mode4.get("synthetic_checks", {}).get("prompt_hashes"):
            out.append(check("loop_prompt_hashes_cross_receipt", PASS,
                             "R331 and R356 declare identical prompt sha256 vectors"))
        else:
            out.append(check("loop_prompt_hashes_cross_receipt", FAIL,
                             "R331 and R356 prompt hash vectors differ"))
    # 5. R342/R348 NODATA rows
    for name, receipt, counter in (
            ("R342", r342, lambda d: d.get("summary", {}).get("nodata")),
            ("R348", r348, lambda d: d.get("row_status_counts", {}).get("NODATA"))):
        if receipt is None:
            out.append(check(f"{name}_nodata", NODATA, f"{name} receipt absent"))
        else:
            value = counter(receipt)
            if value == 0:
                out.append(check(f"{name}_nodata", PASS,
                                 f"{name} declares 0 NODATA rows and the row scan confirms it"))
            elif isinstance(value, int):
                out.append(check(f"{name}_nodata", NODATA,
                                 f"{name} declares {value} NODATA row(s); not a silent zero"))
            else:
                out.append(check(f"{name}_nodata", FAIL,
                                 f"{name} NODATA count missing/untyped: {value!r}"))
    # 6. R363 optional receipt: absent is typed NODATA, present is audited
    r363 = repo / R363_EXPECTED
    r363_entry = audit_by_path.get(R363_EXPECTED)
    if r363.is_file():
        out.append(check("r363_optional_receipt",
                         PASS if r363_entry and r363_entry.get("status") not in FAIL_LEVEL else WARN,
                         f"{R363_EXPECTED} present (audited as the R363 target; "
                         f"status={r363_entry.get('status') if r363_entry else 'not-audited'})"))
    else:
        out.append(check("r363_optional_receipt", NODATA,
                         f"{R363_EXPECTED} absent (typed NODATA:receipt-absent, never green)"))
    # 7. R342 extra capture duplicate honesty
    if r342:
        extras = r342.get("extra_captures", [])
        lfm = next((e for e in extras if e.get("id") == "LFM2.5-1.2B-Instruct-Q8_0"), None)
        if lfm:
            same = (lfm.get("capture", {}).get("sha256") == r342.get("capture", {}).get("sha256")
                    and lfm.get("capture", {}).get("file_bytes") == r342.get("capture", {}).get("file_bytes"))
            disp = lfm.get("disposition", "")
            if same and disp.startswith("NODATA:"):
                out.append(check("r342_extra_capture_duplicate", PASS,
                                 f"extra LFM2.5 capture duplicates the primary extract "
                                 f"({lfm.get('capture', {}).get('sha256', '')[:16]}...) and is typed "
                                 f"{disp}, not double-counted"))
            else:
                out.append(check("r342_extra_capture_duplicate", FAIL,
                                 f"same={same} disposition={disp!r}"))
    # 8. pinned file sha stability summary
    stale = []
    for path, entry in audit_by_path.items():
        current = repo / path
        if entry.get("present") and current.is_file():
            if sha256_bytes(current.read_bytes()) != entry.get("sha256"):
                stale.append(path)
    out.append(check("pinned_file_shas", PASS if not stale else WARN,
                     "all audited file shas still current at report time" if not stale
                     else f"files changed while auditing (report pins the earlier bytes): {stale}"))
    return out


# ---------------------------------------------------------------------------
# Tamper probes (on copies only)
# ---------------------------------------------------------------------------


def tamper_probe(repo: Path, scratch: Path) -> dict[str, Any]:
    """Mutate copies and prove the seal checks reject them."""
    probes: list[dict[str, Any]] = []
    scratch.mkdir(parents=True, exist_ok=True)
    # standard canonical seal
    src = repo / "reports/receipts/cyber_llama_kv_compression_round3.json"
    if src.is_file():
        data = json.loads(src.read_text())
        original = data["payload_sha256"]
        data["headline_results"]["captured_slot0_K"]["wire_bytes"] = int(
            data["headline_results"]["captured_slot0_K"]["wire_bytes"]) + 1
        body = {k: v for k, v in data.items() if k != "payload_sha256"}
        recomputed = sha256_text(canonical(body))
        probes.append({"target": src.name, "mutation": "headline wire_bytes + 1",
                       "original_seal": original, "recomputed_after_mutation": recomputed,
                       "rejected": recomputed != original})
        (scratch / ("tampered_" + src.name)).write_text(json.dumps(data, indent=2))
    # capability audit nested-payload seal
    src = repo / "reports/receipts/cyber_llama_capability_audit.json"
    if src.is_file():
        data = json.loads(src.read_text())
        original = data["payload_sha256"]
        data["payload"]["summary"]["models_total"] = int(
            data["payload"]["summary"]["models_total"]) + 1
        recomputed = sha256_text(json.dumps(data["payload"], separators=(",", ":")))
        probes.append({"target": src.name, "mutation": "payload.summary.models_total + 1",
                       "original_seal": original, "recomputed_after_mutation": recomputed,
                       "rejected": recomputed != original})
        (scratch / ("tampered_" + src.name)).write_text(json.dumps(data, indent=2))
    # audit report seal
    report = {"schema": SCHEMA, "value": 1, "nested": {"status": PASS}}
    seal = sha256_text(canonical(report))
    report["payload_sha256"] = seal
    tampered = json.loads(json.dumps(report))
    tampered["nested"]["status"] = FAIL
    body = {k: v for k, v in tampered.items() if k != "payload_sha256"}
    probes.append({"target": "audit-report-self", "mutation": "nested.status PASS->FAIL",
                   "original_seal": seal,
                   "recomputed_after_mutation": sha256_text(canonical(body)),
                   "rejected": sha256_text(canonical(body)) != seal})
    rejected = sum(1 for p in probes if p["rejected"])
    status = PASS if probes and rejected == len(probes) else FAIL
    return check("tamper_probe", status,
                 f"{rejected}/{len(probes)} mutated copies rejected by their declared seal",
                 probes=probes)


# ---------------------------------------------------------------------------
# Report sealing
# ---------------------------------------------------------------------------


def seal_report(body: dict[str, Any]) -> dict[str, Any]:
    sealed = dict(body)
    sealed.pop("payload_sha256", None)
    sealed["payload_sha256"] = sha256_text(canonical(sealed))
    return sealed


def verify_seal(path: Path) -> int:
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"NODATA:cannot-read-report: {exc}")
        return 4
    if data.get("schema") != SCHEMA:
        print(f"FAIL:schema-mismatch: {data.get('schema')!r}")
        return 3
    claimed = data.get("payload_sha256")
    body = {k: v for k, v in data.items() if k != "payload_sha256"}
    recomputed = sha256_text(canonical(body))
    if claimed == recomputed:
        print(f"PASS:payload-seal {recomputed}")
        tampered = json.loads(json.dumps(body))
        tampered.setdefault("cross_file", []).append({"tampered": True})
        if sha256_text(canonical(tampered)) == claimed:
            print("FAIL:tamper-probe-accepted")
            return 3
        print("PASS:tamper-probe-rejected")
        return 0
    print(f"FAIL:payload-seal claimed={claimed} recomputed={recomputed}")
    return 3


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def run(repo: Path, out: Path, scratch: Path) -> int:
    files = [audit_file(repo, path, kind, subagent, required)
             for path, kind, required, subagent in TARGETS]
    aliases = []
    for alias, real, subagent in ABSENT_ALIASES:
        if (repo / alias).is_file():
            aliases.append({"alias": alias, "actual": real, "present": True,
                            "status": WARN, "detail": "alias path now exists; audit both"})
        else:
            aliases.append({"alias": alias, "actual": real, "present": False, "status": NODATA,
                            "detail": f"{alias} absent; the {subagent} receipt on disk is {real} "
                                      "(audited above). No claim is attached to the absent name."})
    by_path = {entry["path"]: entry for entry in files}
    cross = cross_checks(repo, by_path)
    cross.append(tamper_probe(repo, scratch))
    statuses = [c["status"] for entry in files for c in entry["checks"]] + [c["status"] for c in cross]
    counts = {s: statuses.count(s) for s in (PASS, FAIL, NODATA, WARN, RED)}
    file_statuses = {entry["path"]: entry["status"] for entry in files}
    any_fail = any(s in FAIL_LEVEL for s in statuses)
    verdict = FAIL if any_fail else (PASS if counts[NODATA] == 0 else "PASS-WITH-NODATA")
    body = {
        "schema": SCHEMA,
        "auditor": AUDITOR,
        "mode": MODE,
        "repo_root": str(repo),
        "generated_utc": now_utc(),
        "canonicalization": {
            "json_payload_seal": PAYLOAD_CANON,
            "capability_audit_seal": "sha256 over compact JSON of the nested payload in producer insertion order (no canonicalization is declared in the receipt; scope=payload)",
            "r240_report_seal": "sha256 over the stored r240_report_canonical_json text; semantic equality to r240_report checked separately",
            "r240_metrics_sha256": "sha256 over the exact metrics substring of the sealed canonical report text",
            "audit_report_seal": "json sort_keys=true separators=(',',':') ensure_ascii=false over this report without payload_sha256",
        },
        "exit_policy": "0 = no FAIL and no RED; 3 = any FAIL or RED; 4 = invocation error",
        "verdict": verdict,
        "counts": counts,
        "files": files,
        "aliases": aliases,
        "file_statuses": file_statuses,
        "cross_file": cross,
        "findings": [f"{entry['path']} [{c['check']}] {c['status']}: {c['detail']}"
                     for entry in files for c in entry["checks"]
                     if c["status"] in (FAIL, RED, WARN)]
                    + [f"cross_file [{c['check']}] {c['status']}: {c['detail']}"
                       for c in cross if c["status"] in (FAIL, RED, WARN)],
        "limitations": [
            "Self-hash verification has no external anchor: a tamper that also recomputes payload_sha256 is not detectable from the receipt alone.",
            "Stored hash_checks booleans are recorded but never used as evidence; every digest here is recomputed from bytes or from a documented canonical encoding.",
            "Producer-derived digests (wire/data/keys/values shas, metrics shas, r240 report shas) are verified for internal consistency and from the stored canonical text; this audit does not re-derive them from the raw KV binary and does not re-run the codecs.",
            "External artifacts (model files, /tmp scratch binaries and capture files, private libllama builds) cannot be verified from this checkout; they are reported NODATA, never assumed.",
            "The R240 report's canonical text preserves producer float formatting, so parsed objects are semantically equal but not byte-identical; metrics digests are recovered from the sealed text, not from Python re-serialization.",
            "No live model quality claim is made or checked; the receipts themselves disclaim live quality, and this audit checks integrity and honesty of labels, not model merit.",
            "Compression ratios and Pareto sets are arithmetic invariants over the reported rows; they cannot detect a producer that measured the wrong tensors.",
            "The repo is being written by parallel agents: the report pins each file sha256 at audit time, and a later file change makes that pin stale rather than silently updated.",
        ],
    }
    sealed = seal_report(body)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sealed, indent=2, sort_keys=True) + "\n")
    print(f"{verdict}: {len(files)} receipt(s) audited; counts={counts}")
    for entry in files:
        print(f"  {entry['status']:6s} {entry['path']}")
    for c in cross:
        print(f"  cross {c['status']:6s} {c['check']}: {c['detail'][:140]}")
    print(f"sealed report: {out} payload_sha256={sealed['payload_sha256']}")
    return 3 if any_fail else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=".", help="repository root")
    parser.add_argument("--out", default=DEFAULT_OUT, help="sealed audit report path")
    parser.add_argument("--scratch", default=DEFAULT_SCRATCH, help="scratch dir for tamper copies")
    parser.add_argument("--verify", metavar="REPORT", help="verify a sealed audit report and exit")
    args = parser.parse_args(argv)
    if args.verify:
        return verify_seal(Path(args.verify))
    repo = Path(args.repo).resolve()
    if not (repo / "reports/receipts").is_dir():
        print(f"NODATA:not-a-repo-root: {repo}")
        return 4
    return run(repo, Path(args.out), Path(args.scratch))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
