#!/usr/bin/env python3
"""verify_json_receipts.py - R386 read-only validator for JSON receipts.

Covers sealed JSON receipts under ``reports/receipts/*.json``.  Existing
``scripts/verify/verify_receipts.sh`` covers only ``*.jsonl`` row seals and the
chart manifest, leaving JSON receipts out of scope; this standalone stdlib
script closes that gap without importing any producer.

What is verified per receipt
----------------------------
* valid UTF-8 JSON object; required schema/identity fields and well-formed
  timestamp/seal fields; no obvious secret, raw-KV/blob or raw-prompt patterns
  (values are never echoed, only paths and pattern labels);
* every supported self-seal scheme is RECOMPUTED from file bytes or a
  documented canonical JSON encoding:
    - ``payload_sha256`` over canonical sorted compact JSON
      (sort_keys=true, separators=(',',':'), ensure_ascii true/false as
      declared by the receipt; undeclared receipts try both and record the
      matched variant);
    - ``receipt_sha256`` over canonical sorted compact JSON (declared) or the
      exact original-order payload before trailing
      ``,"receipt_sha256":"<hex>"}``;
    - ``payload_sha256`` over the exact original-order payload before trailing
      ``,"payload_sha256":"<hex>"}`` (the loop-aware distill producer
      convention; verified from file bytes);
    - declared seal scopes: when a receipt's own canonicalization text names
      the fields its seal excludes (for example
      ``body_without_payload_sha256_and_verification``), only those explicitly
      named post-seal metadata fields are excluded, and the matched scope is
      always reported;
    - ``workspace_eval`` WEVAL1 row+input-digest framing
      (src/kg/workspace_eval.cpp);
    - ``crossed_variance`` payload + receipt chain
      (src/metrology/crossed_variance.cpp: payload_sha256 over the payload
      without payload_sha256/receipt_sha256, receipt_sha256 over
      schema|payload_sha256|payload);
    - nested ``payload`` compact serialization for capability-audit receipts;
    - gui-gate ``seal.payload_sha256`` over the object without ``seal`` plus
      equality of ``manifest_seal_sha256`` with the external
      ``reports/gui_gate/MANIFEST.json`` seal (recomputed);
    - R350 ``receipt_payload_sha256`` + ``receipt_sha256`` declared seals;
* stored booleans such as ``hash_checks`` are recorded for transparency but
  NEVER treated as evidence.

Receipts without a self-seal field are reported ``NODATA:unverifiable-schema``
(never PASS).  Self-hashes have no external anchor: a tamper that also
recomputes the seal is not detectable from the receipt alone.

Modes
-----
  verify_json_receipts.py [--repo DIR] [--out PATH] [--scratch DIR]
  verify_json_receipts.py --verify [AUDIT_JSON] [--scratch DIR]

``--verify`` validates the audit's own ``payload_sha256`` seal and runs a
tamper test on a COPY of the audit under scratch (the original is not touched).
The normal run also runs tamper tests on copies of representative receipts.

Exit codes
----------
0  no FAIL (PASS / NODATA allowed), or --verify seal valid + tamper rejected
3  integrity/schema/hygiene failure, or --verify failure
4  invocation / missing input error
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Iterable

SCRIPT_PATH = Path(__file__).resolve()
DEFAULT_REPO = SCRIPT_PATH.parents[2]
RECEIPTS_REL = "reports/receipts"
AUDIT_NAME = "json_receipts_audit.json"
DEFAULT_OUT = f"{RECEIPTS_REL}/{AUDIT_NAME}"
DEFAULT_SCRATCH = "/tmp/opencode/r386"
RAW_EVIDENCE_MANIFEST_REL = "reports/receipts/self_check_evidence_manifest.json"
RAW_EVIDENCE_MANIFEST_SCHEMA = "cyber.self_check_evidence_manifest.v1"
RAW_EVIDENCE_SCHEME = "external-raw-evidence-manifest"
EXPECTED_RAW_EVIDENCE = frozenset(
    {
        "reports/receipts/self_check.json",
        "reports/receipts/self_check_runtime_evidence_stdout.json",
        "reports/receipts/self_check_tier_a.json",
        "reports/receipts/self_check_tier_a_runtime_stdout.json",
        "reports/receipts/self_check_refresh_evidence.json",
    }
)

SCHEMA = "cyber.json_receipts_audit.v1"
AUDITOR = "R386"
PASS, FAIL, NODATA = "PASS", "FAIL", "NODATA"

SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
ENSURE_ASCII_RE = re.compile(r"ensure_ascii\s*[=:]\s*(true|false)", re.IGNORECASE)
TRAILING_RECEIPT_RE = re.compile(
    rb',\s*"receipt_sha256"\s*:\s*"([0-9a-f]{64})"\s*\}\s*$'
)
TRAILING_PAYLOAD_RE = re.compile(
    rb',\s*"payload_sha256"\s*:\s*"([0-9a-f]{64})"\s*\}\s*$'
)

CANON_SORTED_FALSE = (
    "json sort_keys=true separators=(',',':') ensure_ascii=false "
    "over object without its seal field"
)
CANON_SORTED_TRUE = (
    "json sort_keys=true separators=(',',':') ensure_ascii=true "
    "over object without its seal field"
)
PAYLOAD_SEAL_SCHEME = "payload_sha256 over canonical body without payload_sha256"

DECLARATION_FIELDS = (
    "payload_sha256_canonicalization",
    "hash_canonicalization",
    "payload_canonicalization",
    "canonicalization",
    "hash_algorithm",
)

# Post-seal metadata blocks a declaration may explicitly name as excluded from
# its seal scope.  Nothing outside this whitelist is ever excluded on the
# strength of free text.
POST_SEAL_METADATA_KEYS = ("verification", "seal_verification", "tamper_verification",
                           "payload_sha256_canonicalization")

SECRET_PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9]{16,}"), "sk-style token"),
    (re.compile(r"(?i)api[_-]?key\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}"), "api-key assignment"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}"), "bearer token"),
]
SECRET_KEY_RE = re.compile(r"(?i)(api_?key|secret|password|access_?token|auth_?token)$")
KV_KEY_RE = re.compile(
    r"(?i)^(kv|kv_data|kv_cache|k_cache|v_cache|keys|values|state_blob|"
    r"extract|kv_extract|tensor|tensors|activations)$"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def canonical(obj: Any, ensure_ascii: bool) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=ensure_ascii)


def compact(obj: Any, ensure_ascii: bool) -> str:
    return json.dumps(obj, sort_keys=False, separators=(",", ":"), ensure_ascii=ensure_ascii)


def check(name: str, status: str, detail: str, **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {"check": name, "status": status, "detail": detail}
    entry.update(extra)
    return entry


def walk_items(value: Any, path: str = "") -> Iterable[tuple[str, str, Any]]:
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


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA64_RE.match(value))


def parse_ensure(text: Any) -> bool | None:
    if not isinstance(text, str):
        return None
    match = ENSURE_ASCII_RE.search(text)
    if not match:
        return None
    return match.group(1).lower() == "true"


def collect_declarations(obj: dict[str, Any]) -> list[dict[str, Any]]:
    declarations: list[dict[str, Any]] = []
    for field in DECLARATION_FIELDS:
        if field not in obj:
            continue
        value = obj[field]
        if isinstance(value, str):
            declarations.append({"field": field, "text": value, "ensure_ascii": parse_ensure(value)})
        elif isinstance(value, dict):
            for key, child in value.items():
                if isinstance(child, str) and (
                    "payload" in str(key).lower()
                    or "seal" in str(key).lower()
                    or "json" in str(key).lower()
                ):
                    declarations.append(
                        {
                            "field": f"{field}.{key}",
                            "text": child,
                            "ensure_ascii": parse_ensure(child),
                        }
                    )
    return declarations


def preferred_declaration(declarations: list[dict[str, Any]]) -> dict[str, Any] | None:
    for entry in declarations:
        if entry.get("ensure_ascii") is not None:
            return entry
    return declarations[0] if declarations else None


def declared_exclusions(decl_texts: list[str], obj: dict[str, Any]) -> list[str]:
    """Post-seal metadata fields the receipt's own declaration names as excluded.

    Only whole-identifier mentions of a whitelisted metadata block count, and
    only when that field is actually present.  A shorter name contained inside
    a longer one (``verification`` inside ``seal_verification``) is discarded,
    and the caller always reports the resulting scope, so an exclusion is
    never silent.
    """
    found: list[str] = []
    for text in decl_texts:
        spans: list[tuple[int, int, str]] = []
        for key in POST_SEAL_METADATA_KEYS:
            if key not in obj:
                continue
            pattern = rf"(?<![A-Za-z0-9]){re.escape(key)}(?![A-Za-z0-9])"
            for match in re.finditer(pattern, text):
                spans.append((match.start(), match.end(), key))
        for start, end, key in spans:
            if any(
                other_start <= start
                and end <= other_end
                and (other_end - other_start) > (end - start)
                for other_start, other_end, _ in spans
            ):
                continue
            if key not in found:
                found.append(key)
    return found


def schema_id(obj: dict[str, Any]) -> Any:
    if "schema" in obj:
        return obj["schema"]
    if "receipt_schema" in obj:
        return obj["receipt_schema"]
    if "schema_version" in obj:
        return obj["schema_version"]
    return None


def seal_check(
    field: str,
    claimed: Any,
    status: str,
    scheme: str,
    canonicalization: str,
    *,
    recomputed: str | None = None,
    declared: bool | None = None,
    detail: str = "",
    **extra: Any,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "field": field,
        "claimed": claimed,
        "status": status,
        "scheme": scheme,
        "canonicalization": canonicalization,
        "recomputed": recomputed,
        "declared": declared,
        "detail": detail,
    }
    entry.update(extra)
    return entry


# ---------------------------------------------------------------------------
# Seal verification
# ---------------------------------------------------------------------------


def verify_sorted_seal(
    obj: dict[str, Any],
    field: str,
    exclude: tuple[str, ...],
    *,
    declarations: list[dict[str, Any]],
    scheme: str,
    try_without_declaration: bool = True,
) -> dict[str, Any]:
    claimed = obj.get(field)
    if not is_hex64(claimed):
        return seal_check(
            field,
            claimed,
            FAIL,
            scheme,
            "n/a",
            declared=bool(declarations),
            detail=f"{field} missing or not 64 lowercase hex",
        )
    body = {key: value for key, value in obj.items() if key not in exclude}
    decl = preferred_declaration(declarations)
    declared_ensure = decl.get("ensure_ascii") if decl else None
    if declared_ensure is not None:
        candidates = [bool(declared_ensure)]
    elif try_without_declaration:
        candidates = [False, True]
    else:
        candidates = [False]
    hits: list[bool] = []
    digests: dict[bool, str] = {}
    for ensure_ascii in candidates:
        digest = sha256_text(canonical(body, ensure_ascii))
        digests[ensure_ascii] = digest
        if digest == claimed:
            hits.append(ensure_ascii)
    excluded_text = ", ".join(exclude)
    if hits:
        matched = hits[0]
        canon_text = (
            f"json sort_keys=true separators=(',',':') ensure_ascii="
            f"{'true' if matched else 'false'} over object without {excluded_text}"
        )
        declared = decl is not None and declared_ensure is not None
        detail = f"{field} recomputed match (ensure_ascii={'true' if matched else 'false'})"
        if decl is not None and declared_ensure is None:
            detail += f"; declaration {decl['field']} present without ensure_ascii"
        elif not declared:
            detail += "; canonicalization undeclared in receipt (matched repository convention)"
        if len(hits) > 1:
            detail += "; both ensure_ascii variants match (ASCII-only payload)"
        return seal_check(
            field,
            claimed,
            PASS,
            scheme,
            canon_text,
            recomputed=digests[matched],
            declared=declared,
            detail=detail,
            matched_ensure_ascii=matched,
            declaration=(decl["field"] if decl else None),
            variants_tried=len(candidates),
        )
    default_ensure = candidates[0]
    detail = (
        f"{field} mismatch: claimed {claimed[:16]}... recomputed "
        f"{digests[default_ensure][:16]}... (ensure_ascii="
        f"{'true' if default_ensure else 'false'})"
    )
    if len(candidates) > 1:
        detail += f"; tried ensure_ascii=false and true"
    return seal_check(
        field,
        claimed,
        FAIL,
        scheme,
        f"json sort_keys=true separators=(',',':') ensure_ascii="
        f"{'true' if default_ensure else 'false'} over object without {excluded_text}",
        recomputed=digests[default_ensure],
        declared=bool(decl and decl.get("ensure_ascii") is not None),
        detail=detail,
        matched_ensure_ascii=None,
        declaration=(decl["field"] if decl else None),
        variants_tried=len(candidates),
    )


def verify_trailing_receipt_seal(
    obj: dict[str, Any], raw: bytes
) -> dict[str, Any] | None:
    field = "receipt_sha256"
    claimed = obj.get(field)
    if not is_hex64(claimed):
        return seal_check(
            field, claimed, FAIL, "original-order-trailing", "n/a",
            declared=False, detail=f"{field} missing or not 64 lowercase hex",
        )
    match = TRAILING_RECEIPT_RE.search(raw)
    if match and match.group(1).decode("ascii") == claimed:
        unsealed = raw[: match.start()] + b"}"
        recomputed = sha256_bytes(unsealed)
        if recomputed == claimed:
            return seal_check(
                field,
                claimed,
                PASS,
                "original-order-trailing",
                'exact UTF-8 payload bytes before trailing ,"receipt_sha256":"<hex>"}',
                recomputed=recomputed,
                declared=False,
                detail="receipt_sha256 matches trailing original-order payload hash",
            )
    return None


def verify_trailing_payload_seal(
    obj: dict[str, Any], raw: bytes
) -> dict[str, Any] | None:
    """Exact-byte payload seal: sha256 over the raw body before the trailing field."""
    field = "payload_sha256"
    claimed = obj.get(field)
    if not is_hex64(claimed):
        return None
    match = TRAILING_PAYLOAD_RE.search(raw)
    if match and match.group(1).decode("ascii") == claimed:
        unsealed = raw[: match.start()] + b"}"
        recomputed = sha256_bytes(unsealed)
        if recomputed == claimed:
            return seal_check(
                field,
                claimed,
                PASS,
                "original-order-trailing-payload",
                'exact UTF-8 payload bytes before trailing ,"payload_sha256":"<hex>"}',
                recomputed=recomputed,
                declared=False,
                detail="payload_sha256 matches trailing original-order payload hash",
            )
    return None


def manifest_anchor_check(
    repo: Path, rel: str, raw: bytes
) -> dict[str, Any] | None:
    """Verify an unsealed raw-evidence file against the sealed external manifest.

    Returns ``None`` when the file is neither an expected raw-evidence path nor
    listed in an existing manifest (so unrelated unsealed receipts keep the
    existing NODATA verdict).  Expected raw-evidence files fail closed when the
    manifest is missing, unreadable, unsealed/tampered, lacks an entry, or when
    the raw bytes differ from the recorded sha256/byte length.
    """
    is_expected = rel in EXPECTED_RAW_EVIDENCE
    manifest_path = repo / RAW_EVIDENCE_MANIFEST_REL
    if not manifest_path.is_file():
        if not is_expected:
            return None
        return seal_check(
            "external_manifest_anchor",
            None,
            FAIL,
            RAW_EVIDENCE_SCHEME,
            "manifest payload_sha256 canonical sorted compact JSON",
            declared=True,
            detail=f"raw evidence manifest missing: {RAW_EVIDENCE_MANIFEST_REL}",
        )
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        if not is_expected:
            return None
        return seal_check(
            "external_manifest_anchor",
            None,
            FAIL,
            RAW_EVIDENCE_SCHEME,
            "manifest payload_sha256 canonical sorted compact JSON",
            declared=True,
            detail=(
                f"raw evidence manifest unreadable ({type(exc).__name__}): "
                f"{RAW_EVIDENCE_MANIFEST_REL}"
            ),
        )
    if not isinstance(manifest, dict):
        if not is_expected:
            return None
        return seal_check(
            "external_manifest_anchor",
            None,
            FAIL,
            RAW_EVIDENCE_SCHEME,
            "manifest payload_sha256 canonical sorted compact JSON",
            declared=True,
            detail="raw evidence manifest top-level JSON is not an object",
        )
    entries = manifest.get("entries")
    listed = None
    if isinstance(entries, list):
        listed = next(
            (
                e
                for e in entries
                if isinstance(e, dict) and e.get("path") == rel
            ),
            None,
        )
    if not is_expected and listed is None:
        return None

    # Verify the manifest's own seal first; any tamper fails closed.
    m_claim = manifest.get("payload_sha256")
    m_body = {k: v for k, v in manifest.items() if k != "payload_sha256"}
    m_decl = collect_declarations(manifest)
    m_pref = preferred_declaration(m_decl)
    m_declared_ensure = m_pref.get("ensure_ascii") if m_pref else None
    m_candidates = (
        [bool(m_declared_ensure)]
        if m_declared_ensure is not None
        else [False, True]
    )
    m_digests = {
        ensure: sha256_text(canonical(m_body, ensure))
        for ensure in m_candidates
    }
    m_hits = [ensure for ensure, digest in m_digests.items() if is_hex64(m_claim) and digest == m_claim]
    if not is_hex64(m_claim) or not m_hits:
        m_actual = m_digests[m_candidates[0]]
        return seal_check(
            "external_manifest_anchor",
            m_claim,
            FAIL,
            RAW_EVIDENCE_SCHEME,
            "manifest payload_sha256 canonical sorted compact JSON",
            recomputed=m_actual,
            declared=bool(m_decl),
            detail=(
                "external raw-evidence manifest seal mismatch/tampered: "
                f"claimed={str(m_claim)[:16]}... recomputed={m_actual[:16]}..."
            ),
            manifest=RAW_EVIDENCE_MANIFEST_REL,
            manifest_path=RAW_EVIDENCE_MANIFEST_REL,
        )
    m_matched_ensure = m_hits[0]
    m_recomputed = m_digests[m_matched_ensure]
    if manifest.get("schema") != RAW_EVIDENCE_MANIFEST_SCHEMA:
        return seal_check(
            "external_manifest_anchor",
            m_claim,
            FAIL,
            RAW_EVIDENCE_SCHEME,
            "manifest payload_sha256 canonical sorted compact JSON",
            recomputed=m_recomputed,
            declared=True,
            detail=(
                "raw evidence manifest schema mismatch: "
                f"observed={manifest.get('schema')!r} expected={RAW_EVIDENCE_MANIFEST_SCHEMA!r}"
            ),
            manifest=RAW_EVIDENCE_MANIFEST_REL,
            manifest_path=RAW_EVIDENCE_MANIFEST_REL,
        )
    if not isinstance(listed, dict):
        return seal_check(
            "external_manifest_anchor",
            m_claim,
            FAIL,
            RAW_EVIDENCE_SCHEME,
            "manifest payload_sha256 canonical sorted compact JSON",
            recomputed=m_recomputed,
            declared=True,
            detail=f"raw evidence manifest has no entry for {rel}",
            manifest=RAW_EVIDENCE_MANIFEST_REL,
            manifest_path=RAW_EVIDENCE_MANIFEST_REL,
        )
    claimed_sha = listed.get("sha256")
    claimed_bytes = listed.get("bytes")
    observed_sha = sha256_bytes(raw)
    observed_bytes = len(raw)
    ok = (
        is_hex64(claimed_sha)
        and claimed_sha == observed_sha
        and isinstance(claimed_bytes, int)
        and not isinstance(claimed_bytes, bool)
        and claimed_bytes == observed_bytes
    )
    canon_text = (
        "sha256(raw file bytes) + byte length equal sealed external manifest "
        "entry; manifest payload_sha256 recomputed as json sort_keys=true "
        "separators=(',',':') ensure_ascii="
        f"{'true' if m_matched_ensure else 'false'} over object without payload_sha256"
    )
    if ok:
        return seal_check(
            "external_manifest_anchor",
            claimed_sha,
            PASS,
            RAW_EVIDENCE_SCHEME,
            canon_text,
            recomputed=observed_sha,
            declared=True,
            detail=(
                "raw bytes match sealed external manifest entry (sha256 and "
                "byte length); manifest seal recomputed and matched"
            ),
            manifest=RAW_EVIDENCE_MANIFEST_REL,
            manifest_path=RAW_EVIDENCE_MANIFEST_REL,
            manifest_payload_sha256=m_claim,
            claimed_bytes=claimed_bytes,
            observed_bytes=observed_bytes,
            raw_file_bytes_preserved=True,
        )
    return seal_check(
        "external_manifest_anchor",
        claimed_sha,
        FAIL,
        RAW_EVIDENCE_SCHEME,
        canon_text,
        recomputed=observed_sha,
        declared=True,
        detail=(
            f"raw evidence bytes mismatch manifest entry for {rel}: "
            f"claimed_sha={str(claimed_sha)[:16]}... observed_sha={observed_sha[:16]}... "
            f"claimed_bytes={claimed_bytes} observed_bytes={observed_bytes}"
        ),
        manifest=RAW_EVIDENCE_MANIFEST_REL,
        manifest_path=RAW_EVIDENCE_MANIFEST_REL,
        manifest_payload_sha256=m_claim,
        claimed_bytes=claimed_bytes,
        observed_bytes=observed_bytes,
        raw_file_bytes_preserved=False,
    )


def verify_seals(
    obj: dict[str, Any], raw: bytes, repo: Path, rel: str | None = None
) -> tuple[list[dict[str, Any]], str, list[dict[str, Any]]]:
    """Return (seal_checks, scheme_label, extra_checks)."""
    schema = schema_id(obj)
    declarations = collect_declarations(obj)
    extra_checks: list[dict[str, Any]] = []

    # --- sealed external raw-evidence manifest -----------------------------
    if schema == RAW_EVIDENCE_MANIFEST_SCHEMA:
        scheme = "self-sealed-raw-evidence-manifest"
        checks = [
            verify_sorted_seal(
                obj,
                "payload_sha256",
                ("payload_sha256",),
                declarations=declarations,
                scheme=scheme,
            )
        ]
        entries = obj.get("entries")
        problems: list[str] = []
        entry_count = 0
        if not isinstance(entries, list) or not entries:
            problems.append("entries list missing or empty")
        else:
            seen: set[str] = set()
            for index, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    problems.append(f"entries[{index}] not an object")
                    continue
                entry_count += 1
                rel_path = entry.get("path")
                if not isinstance(rel_path, str) or not rel_path:
                    problems.append(f"entries[{index}].path missing")
                    continue
                seen.add(rel_path)
                target = repo / rel_path
                if not target.is_file():
                    problems.append(f"entry file missing: {rel_path}")
                    continue
                file_bytes = target.read_bytes()
                if sha256_bytes(file_bytes) != entry.get("sha256"):
                    problems.append(f"entry sha256 mismatch: {rel_path}")
                if len(file_bytes) != entry.get("bytes"):
                    problems.append(f"entry bytes mismatch: {rel_path}")
            missing_expected = sorted(EXPECTED_RAW_EVIDENCE - seen)
            if missing_expected:
                problems.append(
                    "expected raw-evidence paths missing from manifest: "
                    + ", ".join(missing_expected)
                )
        if problems:
            extra_checks.append(
                check(
                    "manifest_entries",
                    FAIL,
                    "; ".join(problems[:8]),
                    issues=problems,
                    entries=entry_count,
                )
            )
        else:
            extra_checks.append(
                check(
                    "manifest_entries",
                    PASS,
                    f"all {entry_count} raw evidence entries match bytes and sha256 on disk",
                    entries=entry_count,
                )
            )
        return checks, scheme, extra_checks

    # --- workspace_eval: WEVAL1 row + sorted input digests -----------------
    if schema == "cyber.workspace_eval.receipt.v1":
        claimed = obj.get("receipt_sha256")
        scheme = "workspace-eval-WEVAL1-row+input-digests"
        canon_text = (
            "sha256('WEVAL1\\n' || row || '\\nlabelled_sha256=' || "
            "labelled_sha256 || '\\nproposed_sha256=' || proposed_sha256 || '\\n')"
        )
        if not is_hex64(claimed):
            return [
                seal_check(
                    "receipt_sha256", claimed, FAIL, scheme, canon_text,
                    declared=True, detail="receipt_sha256 missing or not 64 lowercase hex",
                )
            ], scheme, extra_checks
        required = ("row", "labelled_sha256", "proposed_sha256")
        missing = [k for k in required if not isinstance(obj.get(k), str) or not obj[k]]
        if missing:
            return [
                seal_check(
                    "receipt_sha256", claimed, FAIL, scheme, canon_text,
                    declared=True, detail=f"missing required framing fields: {missing}",
                )
            ], scheme, extra_checks
        framed = (
            "WEVAL1\n"
            + obj["row"]
            + "\nlabelled_sha256="
            + obj["labelled_sha256"]
            + "\nproposed_sha256="
            + obj["proposed_sha256"]
            + "\n"
        )
        recomputed = sha256_text(framed)
        status = PASS if recomputed == claimed else FAIL
        detail = (
            "receipt_sha256 recomputed match (WEVAL1 framing)"
            if status == PASS
            else f"receipt_sha256 mismatch: claimed {claimed[:16]}... recomputed {recomputed[:16]}..."
        )
        return [
            seal_check(
                "receipt_sha256", claimed, status, scheme, canon_text,
                recomputed=recomputed, declared=True, detail=detail,
            )
        ], scheme, extra_checks

    # --- crossed_variance: payload + receipt chain -------------------------
    if schema == "cyber.crossed_variance.receipt.v1":
        scheme = "crossed-variance-payload+receipt-chain"
        payload_obj = {
            k: v for k, v in obj.items()
            if k not in ("payload_sha256", "receipt_sha256")
        }
        payload_claim = obj.get("payload_sha256")
        receipt_claim = obj.get("receipt_sha256")
        variants = [(False, False), (True, False), (False, True), (True, True)]
        payload_serializations: dict[tuple[bool, bool], str] = {}
        payload_matches: list[tuple[bool, bool]] = []
        for ensure_ascii, sort_keys in variants:
            text = (
                canonical(payload_obj, ensure_ascii)
                if sort_keys
                else compact(payload_obj, ensure_ascii)
            )
            payload_serializations[(ensure_ascii, sort_keys)] = text
            if is_hex64(payload_claim) and sha256_text(text) == payload_claim:
                payload_matches.append((ensure_ascii, sort_keys))
        results: list[dict[str, Any]] = []
        if not is_hex64(payload_claim):
            results.append(
                seal_check(
                    "payload_sha256", payload_claim, FAIL, scheme,
                    "insertion-order compact JSON excluding payload_sha256/receipt_sha256",
                    declared=True, detail="payload_sha256 missing or not 64 lowercase hex",
                )
            )
        elif payload_matches:
            ensure_ascii, sort_keys = payload_matches[0]
            text = payload_serializations[(ensure_ascii, sort_keys)]
            canon_text = (
                f"{'sorted' if sort_keys else 'insertion-order'} compact JSON "
                f"(sort_keys={'true' if sort_keys else 'false'}, "
                f"ensure_ascii={'true' if ensure_ascii else 'false'}) over payload "
                "excluding payload_sha256 and receipt_sha256"
            )
            results.append(
                seal_check(
                    "payload_sha256", payload_claim, PASS, scheme, canon_text,
                    recomputed=sha256_text(text), declared=True,
                    detail="payload_sha256 recomputed match",
                    matched_ensure_ascii=ensure_ascii, matched_sort_keys=sort_keys,
                )
            )
            if not is_hex64(receipt_claim):
                results.append(
                    seal_check(
                        "receipt_sha256", receipt_claim, FAIL, scheme, canon_text,
                        declared=True, detail="receipt_sha256 missing or not 64 lowercase hex",
                    )
                )
            else:
                chain_input = f"{obj.get('schema')}|{payload_claim}|{text}"
                recomputed = sha256_text(chain_input)
                results.append(
                    seal_check(
                        "receipt_sha256", receipt_claim,
                        PASS if recomputed == receipt_claim else FAIL,
                        scheme,
                        "sha256(schema + '|' + payload_sha256 + '|' + payload)",
                        recomputed=recomputed, declared=True,
                        detail=(
                            "receipt_sha256 chain recomputed match"
                            if recomputed == receipt_claim
                            else f"receipt_sha256 mismatch: claimed {receipt_claim[:16]}... recomputed {recomputed[:16]}..."
                        ),
                    )
                )
        else:
            default_text = payload_serializations[(False, False)]
            results.append(
                seal_check(
                    "payload_sha256", payload_claim, FAIL, scheme,
                    "insertion-order compact JSON excluding payload_sha256/receipt_sha256",
                    recomputed=sha256_text(default_text), declared=True,
                    detail=(
                        f"payload_sha256 mismatch: claimed {payload_claim[:16]}... "
                        f"recomputed {sha256_text(default_text)[:16]}... "
                        "(tried insertion-order and sorted compact, ensure_ascii false/true)"
                    ),
                )
            )
        return results, scheme, extra_checks

    # --- nested capability-audit payload -----------------------------------
    if isinstance(schema, str) and schema.startswith("cyber-llama.capability-audit."):
        scheme = "nested-payload-compact"
        claimed = obj.get("payload_sha256")
        payload = obj.get("payload")
        if not is_hex64(claimed):
            return [
                seal_check(
                    "payload_sha256", claimed, FAIL, scheme, "nested payload compact JSON",
                    declared=False, detail="payload_sha256 missing or not 64 lowercase hex",
                )
            ], scheme, extra_checks
        if not isinstance(payload, dict):
            return [
                seal_check(
                    "payload_sha256", claimed, FAIL, scheme, "nested payload compact JSON",
                    declared=False, detail="nested payload object missing",
                )
            ], scheme, extra_checks
        hits: list[bool] = []
        digests: dict[bool, str] = {}
        for ensure_ascii in (False, True):
            text = compact(payload, ensure_ascii)
            digests[ensure_ascii] = sha256_text(text)
            if digests[ensure_ascii] == claimed:
                hits.append(ensure_ascii)
        if hits:
            matched = hits[0]
            detail = (
                "payload_sha256 recomputed match over nested payload compact insertion-order JSON"
                "; canonicalization not declared in receipt (matched nested payload scheme)"
            )
            if len(hits) > 1:
                detail += "; both ensure_ascii variants match"
            return [
                seal_check(
                    "payload_sha256", claimed, PASS, scheme,
                    "json.dumps(payload, sort_keys=false, separators=(',',':'), "
                    f"ensure_ascii={'true' if matched else 'false'}) over nested payload",
                    recomputed=digests[matched], declared=False, detail=detail,
                    matched_ensure_ascii=matched,
                )
            ], scheme, extra_checks
        return [
            seal_check(
                "payload_sha256", claimed, FAIL, scheme,
                "json.dumps(payload, sort_keys=false, separators=(',',':'), ensure_ascii=false) over nested payload",
                recomputed=digests[False], declared=False,
                detail=(
                    f"payload_sha256 mismatch: claimed {claimed[:16]}... "
                    f"recomputed {digests[False][:16]}... over nested payload"
                ),
            )
        ], scheme, extra_checks

    # --- gui gate self-seal + external manifest seal -----------------------
    if schema == "cyber.gui_gate.receipt.v1":
        scheme = "gui-gate-seal+manifest-anchor"
        seal_obj = obj.get("seal")
        if not isinstance(seal_obj, dict):
            return [
                seal_check(
                    "seal.payload_sha256", None, FAIL, scheme,
                    "json sort_keys=true separators=(',',':') ensure_ascii=false over object without seal",
                    declared=False, detail="seal object missing or not an object",
                )
            ], scheme, extra_checks
        claimed = seal_obj.get("payload_sha256")
        body = {k: v for k, v in obj.items() if k != "seal"}
        decl_text = seal_obj.get("canonicalization")
        declared_ens = parse_ensure(decl_text)
        ensure_ascii = False if declared_ens is None else bool(declared_ens)
        canon_text = (
            f"json sort_keys=true separators=(',',':') ensure_ascii="
            f"{'true' if ensure_ascii else 'false'} over object without seal"
        )
        if not is_hex64(claimed):
            checks = [
                seal_check(
                    "seal.payload_sha256", claimed, FAIL, scheme, canon_text,
                    declared=declared_ens is not None,
                    detail="seal.payload_sha256 missing or not 64 lowercase hex",
                )
            ]
        else:
            recomputed = sha256_text(canonical(body, ensure_ascii))
            checks = [
                seal_check(
                    "seal.payload_sha256", claimed,
                    PASS if recomputed == claimed else FAIL,
                    scheme, canon_text, recomputed=recomputed,
                    declared=declared_ens is not None,
                    detail=(
                        "seal.payload_sha256 recomputed match"
                        if recomputed == claimed
                        else f"seal.payload_sha256 mismatch: claimed {claimed[:16]}... recomputed {recomputed[:16]}..."
                    ),
                )
            ]
        # External manifest seal anchor
        manifest_rel = "reports/gui_gate/MANIFEST.json"
        manifest_path = repo / manifest_rel
        manifest_claim = obj.get("manifest_seal_sha256")
        if not manifest_path.is_file():
            extra_checks.append(
                check(
                    "external_manifest_seal", NODATA,
                    f"NODATA:manifest-absent:{manifest_rel}",
                    manifest_path=manifest_rel,
                )
            )
        else:
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                extra_checks.append(
                    check(
                        "external_manifest_seal", NODATA,
                        f"NODATA:manifest-unreadable:{type(exc).__name__}",
                        manifest_path=manifest_rel,
                    )
                )
            else:
                if not isinstance(manifest, dict) or not isinstance(manifest.get("seal"), dict):
                    extra_checks.append(
                        check(
                            "external_manifest_seal", FAIL,
                            "manifest seal object missing",
                            manifest_path=manifest_rel,
                        )
                    )
                else:
                    m_seal = manifest["seal"]
                    m_claim = m_seal.get("payload_sha256")
                    m_ensure = parse_ensure(m_seal.get("canonicalization"))
                    m_ascii = False if m_ensure is None else bool(m_ensure)
                    m_body = {k: v for k, v in manifest.items() if k != "seal"}
                    m_recomputed = sha256_text(canonical(m_body, m_ascii))
                    ok = (
                        is_hex64(m_claim)
                        and m_recomputed == m_claim
                        and manifest_claim == m_claim
                    )
                    extra_checks.append(
                        check(
                            "external_manifest_seal",
                            PASS if ok else FAIL,
                            (
                                f"manifest seal recomputed matches {m_claim[:16]}... and equals receipt manifest_seal_sha256"
                                if ok
                                else (
                                    f"manifest seal mismatch: receipt manifest_seal_sha256={manifest_claim!r}, "
                                    f"manifest claimed={m_claim!r}, recomputed={m_recomputed[:16]}..."
                                )
                            ),
                            manifest_path=manifest_rel,
                            claimed=manifest_claim,
                            recomputed=m_recomputed,
                            manifest_claimed=m_claim,
                        )
                    )
        return checks, scheme, extra_checks

    # --- R350 dual declared receipt seals ----------------------------------
    if schema == "cyber.server_kv_cache_fuzz_verification.v1":
        scheme = "declared-dual-receipt-seal"
        seal_obj = obj.get("seal") if isinstance(obj.get("seal"), dict) else {}
        payload_def = seal_obj.get("payload_sha256_definition") or (
            "sha256(json sort_keys=true separators=(',',':') ensure_ascii=false "
            "over the receipt JSON object excluding receipt_payload_sha256 and receipt_sha256)"
        )
        receipt_def = seal_obj.get("receipt_sha256_definition") or (
            "sha256(json sort_keys=true separators=(',',':') ensure_ascii=false "
            "over the receipt JSON object excluding receipt_sha256)"
        )
        payload_ens = parse_ensure(payload_def)
        receipt_ens = parse_ensure(receipt_def)
        payload_ascii = False if payload_ens is None else bool(payload_ens)
        receipt_ascii = False if receipt_ens is None else bool(receipt_ens)
        results: list[dict[str, Any]] = []
        for field, exclude, ascii_flag, def_text in (
            (
                "receipt_payload_sha256",
                ("receipt_payload_sha256", "receipt_sha256"),
                payload_ascii,
                payload_def,
            ),
            ("receipt_sha256", ("receipt_sha256",), receipt_ascii, receipt_def),
        ):
            claimed = obj.get(field)
            canon_text = (
                f"json sort_keys=true separators=(',',':') ensure_ascii="
                f"{'true' if ascii_flag else 'false'} over object without "
                + " and ".join(exclude)
            )
            if not is_hex64(claimed):
                results.append(
                    seal_check(
                        field, claimed, FAIL, scheme, canon_text,
                        declared=payload_ens is not None,
                        detail=f"{field} missing or not 64 lowercase hex",
                    )
                )
                continue
            body = {k: v for k, v in obj.items() if k not in exclude}
            recomputed = sha256_text(canonical(body, ascii_flag))
            results.append(
                seal_check(
                    field, claimed,
                    PASS if recomputed == claimed else FAIL,
                    scheme, canon_text, recomputed=recomputed,
                    declared=parse_ensure(def_text) is not None,
                    detail=(
                        f"{field} recomputed match (declared seal definition)"
                        if recomputed == claimed
                        else f"{field} mismatch: claimed {claimed[:16]}... recomputed {recomputed[:16]}..."
                    ),
                )
            )
        return results, scheme, extra_checks

    # --- declaration-driven seal scope -------------------------------------
    # Some producers seal a named scope and say so in the receipt.  Honor only
    # scopes the receipt itself declares (or the documented RX 6600 envelope
    # scheme); the matched scope is always reported, never hidden.
    decl_texts: list[str] = [d["text"] for d in declarations]
    verification_decl = obj.get("verification")
    for block_name in ("seal", "verification", "seal_verification"):
        block = obj.get(block_name)
        if not isinstance(block, dict):
            continue
        for key, value in block.items():
            if isinstance(value, str) and (
                "canonical" in key.lower() or "definition" in key.lower()
            ):
                decl_texts.append(value)
    if isinstance(obj.get("verify"), str):
        decl_texts.append(obj["verify"])
    if isinstance(obj.get("verify_note"), str):
        decl_texts.append(obj["verify_note"])

    payload_obj = obj.get("payload")
    payload_scope_declared = any(
        re.search(r"(?<![A-Za-z0-9_])payload(?![_A-Za-z0-9])", text)
        for text in decl_texts
    )
    if (
        isinstance(payload_obj, dict)
        and "payload_sha256" in obj
    ):
        claimed = obj.get("payload_sha256")
        newline_declared = any(
            "\\n" in text or "newline" in text.lower() for text in decl_texts
        )
        tails = ["\n", ""] if newline_declared else [""]
        hits: list[tuple[bool, bool, str]] = []
        digests: dict[tuple[bool, bool, str], str] = {}
        for ensure_ascii in (False, True):
            for sort_keys in (True, False):
                base_text = (
                    canonical(payload_obj, ensure_ascii)
                    if sort_keys
                    else compact(payload_obj, ensure_ascii)
                )
                for tail in tails:
                    text = base_text + tail
                    digest = sha256_text(text)
                    digests[(ensure_ascii, sort_keys, tail)] = digest
                    if is_hex64(claimed) and digest == claimed:
                        hits.append((ensure_ascii, sort_keys, tail))
        if hits:
            ensure_ascii, sort_keys, tail = hits[0]
            scope = (
                f"json.dumps(payload, sort_keys={'true' if sort_keys else 'false'}, "
                f"separators=(',',':'), ensure_ascii={'true' if ensure_ascii else 'false'})"
                + (" + '\\n'" if tail else "")
            )
            return [
                seal_check(
                    "payload_sha256",
                    claimed,
                    PASS,
                    "declared-nested-payload",
                    scope,
                    recomputed=digests[hits[0]],
                    declared=payload_scope_declared,
                    detail=(
                        "payload_sha256 recomputed match over the nested payload "
                        "scope"
                        if payload_scope_declared
                        else "payload_sha256 recomputed match over nested payload "
                        "(canonicalization scope undeclared in receipt)"
                    ),
                    matched_ensure_ascii=ensure_ascii,
                    matched_sort_keys=sort_keys,
                    matched_trailing_newline=bool(tail),
                )
            ], "declared-nested-payload", extra_checks

    # --- RX 6600 envelope: nested payload + receipt chain -------------------
    if (
        isinstance(schema, str)
        and schema.startswith("cyber.rx6600_gpu_hardware_envelope")
        and isinstance(obj.get("payload"), dict)
        and "payload_sha256" in obj
        and "receipt_sha256" in obj
    ):
        scheme = "rx6600-nested-payload+receipt-chain"
        rx_payload = obj["payload"]
        payload_text = canonical(rx_payload, False)
        payload_recomputed = sha256_text(payload_text)
        payload_claim = obj.get("payload_sha256")
        receipt_claim = obj.get("receipt_sha256")
        chain_recomputed = sha256_text(
            f"{obj.get('schema')}|{payload_claim}|{payload_text}"
        )
        return [
            seal_check(
                "payload_sha256",
                payload_claim,
                (
                    PASS
                    if is_hex64(payload_claim) and payload_recomputed == payload_claim
                    else FAIL
                ),
                scheme,
                "json sort_keys=true separators=(',',':') ensure_ascii=false "
                "over nested payload",
                recomputed=payload_recomputed,
                declared=False,
                detail=(
                    "payload_sha256 recomputed match over nested payload"
                    if payload_recomputed == payload_claim
                    else f"payload_sha256 mismatch: claimed {str(payload_claim)[:16]}... "
                    f"recomputed {payload_recomputed[:16]}... over nested payload"
                ),
            ),
            seal_check(
                "receipt_sha256",
                receipt_claim,
                (
                    PASS
                    if is_hex64(receipt_claim) and chain_recomputed == receipt_claim
                    else FAIL
                ),
                scheme,
                "sha256(schema + '|' + payload_sha256 + '|' + canonical(payload))",
                recomputed=chain_recomputed,
                declared=False,
                detail=(
                    "receipt_sha256 chain recomputed match"
                    if chain_recomputed == receipt_claim
                    else f"receipt_sha256 mismatch: claimed {str(receipt_claim)[:16]}... "
                    f"recomputed {chain_recomputed[:16]}..."
                ),
            ),
        ], scheme, extra_checks

    # --- RX 6600 Vulkan matrices: declared receipt_payload scope ------------
    if isinstance(schema, str) and schema.startswith("cyber.rx6600_vulkan_"):
        claimed = obj.get("payload_sha256")
        if (
            isinstance(verification_decl, dict)
            and isinstance(verification_decl.get("canonicalization"), str)
            and "receipt_payload" in verification_decl["canonicalization"]
            and is_hex64(claimed)
        ):
            scheme = "declared-receipt-payload-excluding-verification"
            body = {
                k: v
                for k, v in obj.items()
                if k not in ("payload_sha256", "verification")
            }
            canon_text = (
                "json sort_keys=true separators=(',',':') over receipt excluding "
                "payload_sha256 and the post-seal verification block "
                "(scope declared in verification.canonicalization)"
            )
            for ensure_ascii in (False, True):
                recomputed = sha256_text(canonical(body, ensure_ascii))
                if recomputed == claimed:
                    return [
                        seal_check(
                            "payload_sha256",
                            claimed,
                            PASS,
                            scheme,
                            canon_text,
                            recomputed=recomputed,
                            declared=True,
                            detail=(
                                "payload_sha256 recomputed match over declared "
                                "receipt_payload scope"
                            ),
                            matched_ensure_ascii=ensure_ascii,
                        )
                    ], scheme, extra_checks
            recomputed = sha256_text(canonical(body, True))
            return [
                seal_check(
                    "payload_sha256",
                    claimed,
                    FAIL,
                    scheme,
                    canon_text,
                    recomputed=recomputed,
                    declared=True,
                    detail=(
                        f"payload_sha256 mismatch: claimed {claimed[:16]}... "
                        f"recomputed {recomputed[:16]}... over declared receipt_payload scope"
                    ),
                )
            ], scheme, extra_checks

    # --- generic top-level payload_sha256 / receipt_sha256 ----------------
    results = []
    if "payload_sha256" in obj:
        trailing_payload = verify_trailing_payload_seal(obj, raw)
        if trailing_payload is not None:
            results.append(trailing_payload)
        else:
            exclude = ["payload_sha256"]
            if "seal" in obj and any(
                re.search(r"excluding[^.;]*\bseal\b", text) for text in decl_texts
            ):
                exclude.append("seal")
            for declaration in declarations:
                if "this_field" in declaration["text"] and declaration["field"] in obj:
                    exclude.append(declaration["field"])
            exclude.extend(declared_exclusions(decl_texts, obj))
            # A post-seal verification block that names the clean payload hash
            # is self-describing metadata written after sealing; excluding it
            # is reported in the canonicalization text by verify_sorted_seal.
            claim = obj.get("payload_sha256")
            for block_key in ("tamper_verification", "seal_verification",
                              "verification"):
                block = obj.get(block_key)
                if isinstance(block, dict) and any(
                    block.get(k) == claim
                    for k in ("clean_payload_sha256",
                              "recomputed_payload_sha256",
                              "declared_sha256")
                ):
                    exclude.append(block_key)
            results.append(
                verify_sorted_seal(
                    obj,
                    "payload_sha256",
                    tuple(dict.fromkeys(exclude)),
                    declarations=declarations,
                    scheme="payload-sha256-sorted-compact",
                )
            )
    if "receipt_sha256" in obj:
        trailing = verify_trailing_receipt_seal(obj, raw)
        if trailing is not None:
            results.append(trailing)
        else:
            results.append(
                verify_sorted_seal(
                    obj,
                    "receipt_sha256",
                    ("receipt_sha256",),
                    declarations=declarations,
                    scheme="receipt-sha256-sorted-compact",
                )
            )
    if results:
        return results, results[0]["scheme"], extra_checks

    # --- generic top-level sha256 / manifest_sha256 seal candidates --------
    for field, scheme in (
        ("manifest_sha256", "manifest-sha256-sorted-compact"),
        ("sha256", "sha256-sorted-compact"),
    ):
        if field in obj:
            results.append(
                verify_sorted_seal(
                    obj,
                    field,
                    (field,),
                    declarations=declarations,
                    scheme=scheme,
                )
            )
    if results:
        return results, results[0]["scheme"], extra_checks

    # --- generic seal object (e.g. seal.payload_sha256) --------------------
    if isinstance(obj.get("seal"), dict) and "payload_sha256" in obj["seal"]:
        seal_obj = obj["seal"]
        claimed = seal_obj.get("payload_sha256")
        body = {k: v for k, v in obj.items() if k != "seal"}
        declared_ens = parse_ensure(seal_obj.get("canonicalization"))
        ensure_ascii = False if declared_ens is None else bool(declared_ens)
        canon_text = (
            f"json sort_keys=true separators=(',',':') ensure_ascii="
            f"{'true' if ensure_ascii else 'false'} over object without seal"
        )
        if not is_hex64(claimed):
            entry = seal_check(
                "seal.payload_sha256", claimed, FAIL, "seal-object-payload-sha256",
                canon_text, declared=declared_ens is not None,
                detail="seal.payload_sha256 missing or not 64 lowercase hex",
            )
        else:
            recomputed = sha256_text(canonical(body, ensure_ascii))
            entry = seal_check(
                "seal.payload_sha256", claimed,
                PASS if recomputed == claimed else FAIL,
                "seal-object-payload-sha256", canon_text, recomputed=recomputed,
                declared=declared_ens is not None,
                detail=(
                    "seal.payload_sha256 recomputed match"
                    if recomputed == claimed
                    else f"seal.payload_sha256 mismatch: claimed {claimed[:16]}... recomputed {recomputed[:16]}..."
                ),
            )
        return [entry], "seal-object-payload-sha256", extra_checks

    # --- external sealed manifest anchor for unsealed raw evidence ---------
    if rel is not None:
        anchor = manifest_anchor_check(repo, rel, raw)
        if anchor is not None:
            return [anchor], RAW_EVIDENCE_SCHEME, extra_checks

    # --- unsealed receipt: typed NODATA, never PASS ------------------------
    reason = "NODATA:unverifiable-schema:no-self-seal-field"
    detail_extra = ""
    seal_obj = obj.get("seal")
    if isinstance(seal_obj, dict) and isinstance(seal_obj.get("state"), str):
        state = seal_obj["state"]
        if state.startswith("NODATA"):
            reason = f"NODATA:unverifiable-schema:receipt-declares-{state}"
            detail_extra = f"; receipt seal.state={state!r}"
    entry = seal_check(
        "self_seal",
        None,
        NODATA,
        "unsealed",
        "no supported self-seal field present",
        declared=False,
        detail=(
            "no supported self-seal field (payload_sha256/receipt_sha256/"
            "seal.payload_sha256/manifest_seal_sha256) present; external booleans "
            f"not treated as evidence{detail_extra}"
        ),
        reason=reason,
    )
    return [entry], "unsealed", extra_checks


# ---------------------------------------------------------------------------
# Required fields / hygiene
# ---------------------------------------------------------------------------


def check_required_fields(
    obj: dict[str, Any], raw_schema: Any
) -> tuple[dict[str, Any], dict[str, Any]]:
    facts: dict[str, Any] = {
        "schema_id": raw_schema,
        "matched_error_bands_count": None,
    }
    hard: list[str] = []
    notes: list[str] = []
    if not obj:
        hard.append("empty JSON object")
    if isinstance(obj.get("seal"), dict) is False and "seal" in obj:
        hard.append("seal field present but not an object")
    schema_present = (
        (isinstance(raw_schema, str) and bool(raw_schema.strip()))
        or (isinstance(raw_schema, int) and not isinstance(raw_schema, bool))
    )
    if raw_schema is not None and not schema_present:
        hard.append(f"schema identifier invalid: {raw_schema!r}")
    elif raw_schema is None:
        notes.append("no schema/receipt_schema identifier present")

    time_fields = (
        "generated_utc",
        "created_utc",
        "generated_at_utc",
        "observed_utc",
        "timestamp_utc",
        "date",
    )
    for field in time_fields:
        if field not in obj:
            continue
        value = obj[field]
        if value is None or (isinstance(value, str) and not value.strip()):
            hard.append(f"{field} present but empty")
        elif not isinstance(value, (str, int)):
            hard.append(f"{field} present with non-scalar type {type(value).__name__}")

    schema = raw_schema
    if isinstance(schema, str) and schema.startswith("cyber-llama.capability-audit."):
        payload = obj.get("payload")
        if not isinstance(payload, dict) or not payload:
            hard.append("nested payload missing or empty")
        else:
            if payload.get("schema") != obj.get("schema"):
                hard.append("nested payload.schema differs from top-level schema")
    elif schema == "cyber.workspace_eval.receipt.v1":
        for field in ("row", "labelled_sha256", "proposed_sha256"):
            if not isinstance(obj.get(field), str) or not obj[field].strip():
                hard.append(f"required field missing/empty: {field}")
        for field in ("labelled_sha256", "proposed_sha256"):
            if isinstance(obj.get(field), str) and not is_hex64(obj[field]):
                hard.append(f"{field} is not 64 lowercase hex")
    elif schema == "cyber.crossed_variance.receipt.v1":
        for field in ("payload_sha256", "receipt_sha256"):
            if not is_hex64(obj.get(field)):
                hard.append(f"{field} missing or not 64 lowercase hex")
        for field in ("label", "verdict", "schema"):
            if not isinstance(obj.get(field), str) or not obj[field].strip():
                hard.append(f"required field missing/empty: {field}")
    elif schema == "cyber.gui_gate.receipt.v1":
        if not isinstance(obj.get("seal"), dict):
            hard.append("seal object missing")
        if not is_hex64(obj.get("manifest_seal_sha256")):
            hard.append("manifest_seal_sha256 missing or not 64 lowercase hex")
        if not isinstance(obj.get("artifacts"), list) or not obj["artifacts"]:
            hard.append("artifacts list missing or empty")
        if not isinstance(obj.get("counts"), dict):
            hard.append("counts object missing")
    elif schema == "r342-cyber-llama-kv-round4-bench/v1":
        bands = obj.get("matched_error_bands")
        if not isinstance(bands, list) or not bands:
            hard.append("matched_error_bands list missing or empty")
        else:
            facts["matched_error_bands_count"] = len(bands)
    elif schema == "cyber.server_kv_cache_fuzz_verification.v1":
        seal_obj = obj.get("seal")
        if not isinstance(seal_obj, dict):
            hard.append("seal object missing")
        else:
            for field in ("payload_sha256_definition", "receipt_sha256_definition"):
                if not isinstance(seal_obj.get(field), str) or not seal_obj[field].strip():
                    hard.append(f"seal.{field} missing or empty")
        for field in ("receipt_payload_sha256", "receipt_sha256"):
            if not is_hex64(obj.get(field)):
                hard.append(f"{field} missing or not 64 lowercase hex")
    elif schema in (
        "cyber.census_fixes.private_verification.v1",
        "cyber_llama_kv_attention_bench.receipt.v1",
    ):
        # Generic schema marker; seal fields validated by seal verification.
        pass

    # Every sealed scheme validated separately; require declared seal field
    # presence/type for the generic families without duplicating digest work.
    if any(
        key in obj
        for key in ("payload_sha256", "receipt_sha256", "receipt_payload_sha256")
    ):
        for key in ("payload_sha256", "receipt_sha256", "receipt_payload_sha256"):
            if key in obj and not is_hex64(obj[key]):
                if not any(key in issue for issue in hard):
                    hard.append(f"{key} present but not 64 lowercase hex")

    if hard:
        return check(
            "required_fields", FAIL, "; ".join(hard[:8]), issues=hard,
        ), facts
    if raw_schema is None:
        return check(
            "required_fields", NODATA,
            "no schema/receipt_schema identifier present",
        ), facts
    detail = "required schema/seal fields present and well-formed"
    if facts["matched_error_bands_count"] is not None:
        detail += f"; matched_error_bands={facts['matched_error_bands_count']}"
    return check("required_fields", PASS, detail), facts


def check_content_hygiene(obj: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    secrets: list[str] = []
    raw_kv: list[str] = []
    prompts: list[str] = []
    nodes = 0
    strings = 0
    for path, key, value in walk_items(obj):
        nodes += 1
        if isinstance(value, str):
            strings += 1
            for pattern, name in SECRET_PATTERNS:
                if pattern.search(value):
                    secrets.append(f"{path}: {name}")
            if (
                SECRET_KEY_RE.search(key)
                and value.strip()
                and not is_hex64(value)
                and len(value) >= 8
            ):
                secrets.append(f"{path}: secret-like key {key!r} has non-hash string value")
            stripped = value.strip()
            if len(stripped) >= 4096 and re.fullmatch(r"[A-Za-z0-9+/=]+", stripped):
                raw_kv.append(f"{path}: base64-like blob ({len(stripped)} chars)")
            elif (
                len(stripped) >= 512
                and re.fullmatch(r"[0-9a-fA-F]+", stripped)
                and len(stripped) != 64
            ):
                raw_kv.append(f"{path}: long hex blob ({len(stripped)} chars)")
            if key in {"prompt", "prompt_text"} and value.strip():
                # Synthetic benchmark task-family / distribution-test prompt
                # descriptors are fixture metadata, not raw user prompts.
                synthetic_prompt_path = bool(
                    re.search(r"(^|\.)task_families\[", path)
                    or ".design.distribution_test." in path
                )
                if not synthetic_prompt_path:
                    prompts.append(f"{path}: prompt text ({len(value)} chars)")
            elif ".messages" in path and key == "content" and value.strip():
                prompts.append(f"{path}: chat-message content ({len(value)} chars)")
        if KV_KEY_RE.match(key):
            if isinstance(value, list) and len(value) > 64 and all(
                isinstance(x, (int, float)) and not isinstance(x, bool) for x in value
            ):
                raw_kv.append(f"{path}: numeric tensor-like array ({len(value)} elements)")
            if isinstance(value, str) and len(value) >= 2048:
                raw_kv.append(f"{path}: long blob-like string under KV key ({len(value)} chars)")
        if (
            isinstance(value, list)
            and len(value) > 256
            and all(
                isinstance(x, (int, float)) and not isinstance(x, bool) for x in value
            )
        ):
            # Per-query retrieval metric arrays under raw_arms are numeric
            # measurements (MRR/Recall/nDCG), not raw KV tensors or prompts.
            metric_key = bool(
                re.match(
                    r"(?i)^(doc_)?(mrr|ndcg\d*|r[0-9]+|recall\d*|precision\d*|"
                    r"accuracy|loss|nll|perplexity|latency.*|tokens.*)$",
                    key,
                )
            )
            if not ("raw_arms" in path and metric_key):
                raw_kv.append(f"{path}: large numeric array ({len(value)} elements)")
    all_findings = secrets + raw_kv + prompts
    facts = {
        "nodes_scanned": nodes,
        "strings_scanned": strings,
        "secret_findings": len(secrets),
        "raw_kv_findings": len(raw_kv),
        "prompt_findings": len(prompts),
    }
    if all_findings:
        return check(
            "content_hygiene",
            FAIL,
            f"secret={len(secrets)} raw_kv={len(raw_kv)} prompt={len(prompts)}; "
            f"examples={all_findings[:5]}",
            findings=all_findings[:20],
            counts=facts,
        ), facts
    return check(
        "content_hygiene",
        PASS,
        f"no secret/raw-KV/prompt patterns across {nodes} nodes ({strings} strings)",
        counts=facts,
    ), facts


def collect_stored_bool_claims(obj: Any) -> dict[str, Any]:
    hash_fields = 0
    bool_values = 0
    true_values = 0
    false_values = 0
    for path, key, value in walk_items(obj):
        if key == "hash_checks":
            hash_fields += 1
            if isinstance(value, dict):
                for child in value.values():
                    if isinstance(child, bool):
                        bool_values += 1
                        if child:
                            true_values += 1
                        else:
                            false_values += 1
            elif isinstance(value, bool):
                bool_values += 1
                if value:
                    true_values += 1
                else:
                    false_values += 1
    return {
        "hash_checks_present": hash_fields > 0,
        "hash_checks_fields": hash_fields,
        "hash_checks_bool_values": bool_values,
        "hash_checks_true_values": true_values,
        "hash_checks_false_values": false_values,
        "used_as_evidence": False,
    }


# ---------------------------------------------------------------------------
# Per-file validation
# ---------------------------------------------------------------------------


def classify_file(
    path: Path, repo: Path, display_rel: str | None = None
) -> dict[str, Any]:
    rel = display_rel or path.resolve().relative_to(repo.resolve()).as_posix()
    record: dict[str, Any] = {
        "path": rel,
        "bytes": None,
        "file_sha256": None,
        "schema": None,
        "seal_scheme": "unsealed",
        "seal_status": NODATA,
        "status": FAIL,
        "reason": "",
        "checks": [],
        "seal_checks": [],
        "stored_bool_claims": {
            "hash_checks_present": False,
            "used_as_evidence": False,
        },
    }
    try:
        raw = path.read_bytes()
    except OSError as exc:
        record["checks"].append(
            check("json_parse", FAIL, f"read failed: {type(exc).__name__}: {exc}")
        )
        record["reason"] = f"FAIL: read failed: {type(exc).__name__}"
        return record
    record["bytes"] = len(raw)
    record["file_sha256"] = sha256_bytes(raw)
    try:
        text = raw.decode("utf-8")
        obj = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        record["checks"].append(
            check("json_parse", FAIL, f"JSON decode failed: {type(exc).__name__}: {exc}")
        )
        record["reason"] = f"FAIL: JSON decode failed ({type(exc).__name__})"
        return record
    if not isinstance(obj, dict):
        record["checks"].append(
            check("json_parse", FAIL, f"top-level JSON is {type(obj).__name__}, not object")
        )
        record["reason"] = "FAIL: top-level JSON is not an object"
        return record
    record["checks"].append(
        check(
            "json_parse", PASS,
            f"valid UTF-8 JSON object ({len(obj)} top-level keys)",
        )
    )
    schema = schema_id(obj)
    record["schema"] = schema

    req_check, req_facts = check_required_fields(obj, schema)
    record["checks"].append(req_check)
    if req_facts.get("matched_error_bands_count") is not None:
        record["matched_error_bands_count"] = req_facts["matched_error_bands_count"]

    seal_checks, scheme_label, extra_checks = verify_seals(obj, raw, repo, rel=rel)
    record["seal_scheme"] = scheme_label
    record["seal_checks"] = seal_checks
    if any(entry["status"] == FAIL for entry in seal_checks):
        seal_status = FAIL
    elif any(entry["status"] == PASS for entry in seal_checks):
        seal_status = PASS
    else:
        seal_status = NODATA
    record["seal_status"] = seal_status
    if (
        scheme_label == RAW_EVIDENCE_SCHEME
        and seal_status == PASS
        and req_check["status"] == NODATA
    ):
        req_check["status"] = PASS
        req_check["detail"] = (
            "raw evidence anchored by sealed manifest; receipt schema field "
            "not required for raw stdout capture"
        )
        req_check["anchored_by"] = RAW_EVIDENCE_MANIFEST_REL
    if seal_status == PASS:
        prefix = (
            "external manifest anchor matched (raw bytes unchanged): "
            if scheme_label == RAW_EVIDENCE_SCHEME
            else "self-seal recomputed and matched: "
        )
        seal_detail = prefix + ", ".join(
            f"{e['field']}={str(e['claimed'])[:16]}... ({e['scheme']})"
            for e in seal_checks
            if e["status"] == PASS
        )
    elif seal_status == FAIL:
        seal_detail = "; ".join(
            e["detail"] for e in seal_checks if e["status"] == FAIL
        )
    else:
        seal_detail = seal_checks[0]["reason"] if seal_checks else "NODATA:unverifiable-schema"
    record["checks"].append(
        check(
            "seal_verification",
            seal_status,
            seal_detail,
            scheme=scheme_label,
            fields=[
                {
                    "field": e["field"],
                    "status": e["status"],
                    "claimed": e["claimed"],
                    "recomputed": e["recomputed"],
                    "canonicalization": e["canonicalization"],
                    "scheme": e["scheme"],
                    "declared": e["declared"],
                    "detail": e["detail"],
                }
                for e in seal_checks
            ],
        )
    )
    for extra in extra_checks:
        record["checks"].append(extra)

    hygiene_check, hygiene_facts = check_content_hygiene(obj)
    record["checks"].append(hygiene_check)
    record["hygiene"] = hygiene_facts
    record["stored_bool_claims"] = collect_stored_bool_claims(obj)

    fails = [c for c in record["checks"] if c["status"] == FAIL]
    nodata = [c for c in record["checks"] if c["status"] == NODATA]
    if fails:
        record["status"] = FAIL
        record["reason"] = "FAIL: " + "; ".join(c["detail"][:240] for c in fails)
    elif nodata:
        record["status"] = NODATA
        # Prefer the seal reason for unsealed receipts.
        seal_ref = next(
            (c for c in record["checks"] if c["check"] == "seal_verification"),
            nodata[0],
        )
        detail = seal_ref["detail"]
        if seal_ref.get("fields"):
            detail = seal_ref["fields"][0].get("reason", detail)
        record["reason"] = detail if detail.startswith("NODATA") else "NODATA: " + detail
    else:
        record["status"] = PASS
        if scheme_label == RAW_EVIDENCE_SCHEME:
            record["reason"] = (
                f"PASS: external raw-evidence manifest anchor verified ({scheme_label}); "
                "raw bytes unchanged, required fields and content hygiene clean"
            )
        else:
            record["reason"] = (
                f"PASS: self-seal recomputed and matched ({scheme_label}); "
                "required fields and content hygiene clean"
            )
    return record


def classify_tampered_copy(
    source: Path,
    dest: Path,
    mutate: Any,
    repo: Path,
    label: str,
) -> dict[str, Any]:
    raw = source.read_text(encoding="utf-8")
    obj = json.loads(raw)
    mutate(obj)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    record = classify_file(dest, repo, display_rel=f"{label} (tampered copy)")
    return {
        "source": source.resolve().relative_to(repo.resolve()).as_posix(),
        "copy": str(dest),
        "observed_status": record["status"],
        "observed_reason": record["reason"][:300],
        "tamper_detected": record["status"] == FAIL,
    }


def run_tamper_tests(repo: Path, scratch: Path) -> dict[str, Any]:
    tamper_dir = scratch / "tamper"
    tamper_dir.mkdir(parents=True, exist_ok=True)
    cases: list[dict[str, Any]] = []
    specs = [
        (
            "declared-payload-sha256",
            "reports/receipts/cyber_llama_kv_compression_round3.json",
            "generated_utc",
            lambda o: o.__setitem__("generated_utc", str(o.get("generated_utc", "")) + "-tamper"),
        ),
        (
            "workspace-eval-WEVAL1",
            "reports/receipts/workspace_eval.json",
            "row",
            lambda o: o.__setitem__("row", str(o.get("row", "")) + ";tamper=1"),
        ),
        (
            "crossed-variance-chain",
            "reports/receipts/crossed_variance.json",
            "experiment_id",
            lambda o: o.__setitem__("experiment_id", str(o.get("experiment_id", "")) + "-tamper"),
        ),
        (
            "capability-audit-nested-payload",
            "reports/receipts/cyber_llama_capability_audit.json",
            "payload.limits",
            lambda o: isinstance(o.get("payload"), dict)
            and o["payload"].__setitem__(
                "limits",
                (o["payload"].get("limits") or []) + ["tamper-probe"],
            ),
        ),
        (
            "gui-gate-seal",
            "reports/receipts/cyber_harness_gui_gate.json",
            "verdict",
            lambda o: o.__setitem__("verdict", str(o.get("verdict", "")) + "-tamper"),
        ),
        (
            "original-order-trailing-receipt-sha256",
            "reports/receipts/link_prediction_eval.json",
            "verdict",
            lambda o: o.__setitem__("verdict", str(o.get("verdict", "")) + "-tamper"),
        ),
        (
            "R350-dual-receipt-seal",
            "reports/receipts/server_kv_cache_fuzz_verification.json",
            "verdict",
            lambda o: o.__setitem__("verdict", str(o.get("verdict", "")) + "-tamper"),
        ),
    ]
    for name, rel, mutation, mutate in specs:
        source = repo / rel
        if not source.is_file():
            cases.append(
                {
                    "case": name,
                    "source": rel,
                    "mutation": mutation,
                    "expected_status": "FAIL",
                    "observed_status": NODATA,
                    "tamper_detected": False,
                    "detail": "NODATA:source-receipt-absent",
                }
            )
            continue
        dest = tamper_dir / f"{source.stem}_tampered.json"
        try:
            result = classify_tampered_copy(source, dest, mutate, repo, rel)
        except (OSError, ValueError, TypeError) as exc:
            cases.append(
                {
                    "case": name,
                    "source": rel,
                    "mutation": mutation,
                    "expected_status": "FAIL",
                    "observed_status": NODATA,
                    "tamper_detected": False,
                    "detail": f"NODATA:tamper-probe-error:{type(exc).__name__}",
                }
            )
            continue
        cases.append(
            {
                "case": name,
                "source": rel,
                "copy": result["copy"],
                "mutation": mutation,
                "expected_status": "FAIL",
                "observed_status": result["observed_status"],
                "observed_reason": result["observed_reason"],
                "tamper_detected": result["tamper_detected"],
            }
        )
    # Tamper probes for the sealed external raw-evidence manifest.  A private
    # sandbox receives copies of the manifest and all anchored raw files so the
    # repository originals are never touched.
    def _raw_evidence_sandbox(name: str) -> Path | None:
        sandbox = tamper_dir / name
        if sandbox.exists():
            shutil.rmtree(sandbox)
        (sandbox / RECEIPTS_REL).mkdir(parents=True, exist_ok=True)
        manifest_src = repo / RAW_EVIDENCE_MANIFEST_REL
        if not manifest_src.is_file():
            return None
        shutil.copyfile(manifest_src, sandbox / RAW_EVIDENCE_MANIFEST_REL)
        for rel_path in sorted(EXPECTED_RAW_EVIDENCE):
            src = repo / rel_path
            if not src.is_file():
                return None
            shutil.copyfile(src, sandbox / rel_path)
        return sandbox

    raw_mut_rel = "reports/receipts/self_check.json"
    raw_sandbox = _raw_evidence_sandbox("raw_evidence_raw_tamper")
    if raw_sandbox is None:
        cases.append(
            {
                "case": "raw-evidence-byte-mutation",
                "source": raw_mut_rel,
                "mutation": "append one trailing space byte to raw file copy",
                "expected_status": "FAIL",
                "observed_status": NODATA,
                "tamper_detected": False,
                "detail": "NODATA:raw-evidence-sandbox-unavailable",
            }
        )
    else:
        raw_target = raw_sandbox / raw_mut_rel
        raw_target.write_bytes(raw_target.read_bytes() + b" ")
        record = classify_file(raw_target, raw_sandbox)
        cases.append(
            {
                "case": "raw-evidence-byte-mutation",
                "source": raw_mut_rel,
                "mutation": "append one trailing space byte to raw file copy",
                "expected_status": "FAIL",
                "observed_status": record["status"],
                "observed_reason": record["reason"][:300],
                "tamper_detected": record["status"] == FAIL,
                "sandbox": str(raw_sandbox),
            }
        )

    manifest_sandbox = _raw_evidence_sandbox("raw_evidence_manifest_tamper")
    if manifest_sandbox is None:
        cases.append(
            {
                "case": "manifest-seal-mutation",
                "source": RAW_EVIDENCE_MANIFEST_REL,
                "mutation": "mutate manifest field without resealing",
                "expected_status": "FAIL",
                "observed_status": NODATA,
                "tamper_detected": False,
                "detail": "NODATA:raw-evidence-sandbox-unavailable",
            }
        )
    else:
        manifest_target = manifest_sandbox / RAW_EVIDENCE_MANIFEST_REL
        manifest_obj = json.loads(manifest_target.read_text(encoding="utf-8"))
        manifest_obj["tamper_probe"] = "mutated-without-reseal"
        manifest_target.write_text(
            json.dumps(manifest_obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        manifest_record = classify_file(manifest_target, manifest_sandbox)
        cases.append(
            {
                "case": "manifest-seal-mutation",
                "source": RAW_EVIDENCE_MANIFEST_REL,
                "mutation": "add tamper_probe field to manifest copy without resealing",
                "expected_status": "FAIL",
                "observed_status": manifest_record["status"],
                "observed_reason": manifest_record["reason"][:300],
                "tamper_detected": manifest_record["status"] == FAIL,
                "sandbox": str(manifest_sandbox),
            }
        )
        raw_via_manifest = classify_file(
            manifest_sandbox / raw_mut_rel, manifest_sandbox
        )
        cases.append(
            {
                "case": "manifest-mutation-raw-anchor",
                "source": raw_mut_rel,
                "mutation": "classify intact raw copy against tampered manifest copy",
                "expected_status": "FAIL",
                "observed_status": raw_via_manifest["status"],
                "observed_reason": raw_via_manifest["reason"][:300],
                "tamper_detected": raw_via_manifest["status"] == FAIL,
                "sandbox": str(manifest_sandbox),
            }
        )

    return {
        "scope": "copies written only under scratch; originals never modified",
        "cases": cases,
        "all_tamper_detected": bool(cases)
        and all(c.get("tamper_detected") is True for c in cases),
    }


# ---------------------------------------------------------------------------
# Audit run
# ---------------------------------------------------------------------------


def discover_receipts(repo: Path, out_path: Path) -> tuple[list[Path], list[str]]:
    receipts_dir = repo / RECEIPTS_REL
    out_resolved = out_path.resolve()
    files: list[Path] = []
    excluded: list[str] = []
    for candidate in sorted(receipts_dir.glob("*.json")):
        if (
            candidate.name in (AUDIT_NAME, "receipt_integrity_report.json")
            or candidate.name.endswith(".tampered.json")
            or candidate.resolve() == out_resolved
        ):
            excluded.append(candidate.resolve().relative_to(repo.resolve()).as_posix())
            continue
        files.append(candidate)
    return files, excluded


def run_audit(repo: Path, out_path: Path, scratch: Path) -> dict[str, Any]:
    files, excluded = discover_receipts(repo, out_path)
    records: list[dict[str, Any]] = []
    for path in files:
        records.append(classify_file(path, repo))

    status_counts = {s: sum(1 for r in records if r["status"] == s) for s in (PASS, FAIL, NODATA)}
    check_counts: dict[str, int] = {}
    for record in records:
        for entry in record["checks"]:
            check_counts[entry["status"]] = check_counts.get(entry["status"], 0) + 1
    scheme_counts: dict[str, int] = {}
    for record in records:
        scheme_counts[record["seal_scheme"]] = scheme_counts.get(record["seal_scheme"], 0) + 1

    findings: list[str] = []
    for record in records:
        if record["status"] != PASS:
            findings.append(f"{record['path']} [{record['status']}] {record['reason']}")

    stored_files = [r for r in records if r["stored_bool_claims"].get("hash_checks_present")]
    hygiene_totals = {
        "nodes_scanned": sum(r.get("hygiene", {}).get("nodes_scanned", 0) for r in records),
        "strings_scanned": sum(r.get("hygiene", {}).get("strings_scanned", 0) for r in records),
        "secret_findings": sum(r.get("hygiene", {}).get("secret_findings", 0) for r in records),
        "raw_kv_findings": sum(r.get("hygiene", {}).get("raw_kv_findings", 0) for r in records),
        "prompt_findings": sum(r.get("hygiene", {}).get("prompt_findings", 0) for r in records),
    }

    tamper = run_tamper_tests(repo, scratch)

    archive_dir = repo / RECEIPTS_REL / "archive"
    archive_json = sorted(p.name for p in archive_dir.glob("*.json")) if archive_dir.is_dir() else []
    jsonl_files = sorted(p.name for p in (repo / RECEIPTS_REL).glob("*.jsonl"))

    verdict = (
        FAIL
        if status_counts[FAIL]
        else ("PASS-WITH-NODATA" if status_counts[NODATA] else PASS)
    )

    audit: dict[str, Any] = {
        "schema": SCHEMA,
        "auditor": "R386 JSON receipt verification engineer (read-only subagent)",
        "generated_utc": now_utc(),
        "repo_root": str(repo),
        "mode": "read-only",
        "scope": {
            "pattern": f"{RECEIPTS_REL}/*.json",
            "files_discovered": len(records),
            "excluded_from_this_audit": excluded,
            "out_of_scope": {
                "jsonl_row_seals": {
                    "covered_by": "scripts/verify/verify_receipts.sh",
                    "files": jsonl_files,
                },
                "archive_json": archive_json,
                "chart_manifests": "reports/charts/** covered by scripts/verify/verify_receipts.sh",
            },
            "discovery_note": "single-pass glob at generated_utc; concurrently created receipts after the pass are not covered",
        },
        "canonicalizations_supported": {
            "payload_sha256_sorted_compact_false": CANON_SORTED_FALSE + " payload_sha256",
            "payload_sha256_sorted_compact_true": CANON_SORTED_TRUE + " payload_sha256",
            "payload_sha256_undeclared": "receipts without canonicalization declaration try sorted compact ensure_ascii=false then true and record matched variant",
            "receipt_sha256_trailing_original_order": 'exact UTF-8 payload bytes before trailing ,"receipt_sha256":"<hex>"}',
            "workspace_eval_WEVAL1": "sha256('WEVAL1\\n'||row||'\\nlabelled_sha256='||labelled_sha256||'\\nproposed_sha256='||proposed_sha256||'\\n')",
            "crossed_variance_chain": "payload_sha256 over payload excluding both seal fields; receipt_sha256=sha256(schema+'|'+payload_sha256+'|'+payload)",
            "capability_audit_nested_payload": "sha256(json.dumps(payload, sort_keys=false, separators=(',',':'), ensure_ascii=false/true))",
            "gui_gate_seal": "sha256(json sort_keys=true separators=(',',':') ensure_ascii=false over object without seal) + external MANIFEST.json seal anchor",
            "R350_dual_receipt_seal": "receipt_payload_sha256 excludes both seal fields; receipt_sha256 excludes receipt_sha256; declared sorted compact ensure_ascii=false",
            "generic_manifest_or_sha256": "top-level manifest_sha256 or sha256 fallback over sorted compact body without that field (declared or ensure_ascii false/true)",
            "raw_evidence_manifest_anchor": "sealed reports/receipts/self_check_evidence_manifest.json self-seals payload_sha256 and binds each raw evidence file by path, sha256 and byte length; raw files verified PASS by manifest anchor without altering their bytes",
            "unsealed": "NODATA:unverifiable-schema:no-self-seal-field (unless anchored by the sealed raw-evidence manifest)",
        },
        "trust_model": (
            "Every digest is recomputed from file bytes or documented canonical JSON; "
            "stored booleans such as hash_checks are recorded only for transparency and "
            "never used as evidence. Producer and judge logic are not imported."
        ),
        "files": records,
        "summary": {
            "files": len(records),
            "bytes_total": sum(r.get("bytes") or 0 for r in records),
            "file_status_counts": status_counts,
            "file_paths_by_status": {
                s: [r["path"] for r in records if r["status"] == s]
                for s in (PASS, FAIL, NODATA)
            },
            "check_status_counts": check_counts,
            "seal_scheme_counts": scheme_counts,
            "seal_verified_files": sum(1 for r in records if r["seal_status"] == PASS),
            "seal_failed_files": sum(1 for r in records if r["seal_status"] == FAIL),
            "seal_nodata_files": sum(1 for r in records if r["seal_status"] == NODATA),
            "stored_hash_checks_files": len(stored_files),
            "stored_hash_checks_paths": [r["path"] for r in stored_files],
            "hygiene": hygiene_totals,
            "tamper_cases": len(tamper["cases"]),
            "tamper_detected": sum(1 for c in tamper["cases"] if c.get("tamper_detected")),
            "verdict": verdict,
        },
        "tamper_test": tamper,
        "findings": findings,
        "limitations": [
            "Self-hash verification has no external anchor: a tamper that also recomputes payload_sha256/receipt_sha256 is not detectable from the receipt alone.",
            "Receipts with no supported self-seal field are reported NODATA:unverifiable-schema and are never asserted integrity-verified.",
            "Stored boolean hash_checks fields are recorded but never used as evidence in this audit.",
            "Canonicalization for several receipts is undeclared in the receipt itself; the repository convention (sorted compact JSON ensure_ascii false/true) and documented producer schemes are applied, and the matched variant is recorded per file.",
            "Nested capability-audit payload canonicalization is not declared in its receipt; the nested payload compact scheme was inferred from a recomputed match only.",
            "Only the gui-gate external MANIFEST.json seal equality and the self_check_evidence_manifest.json raw-evidence anchor are re-verified; other receipts' external source/artifact SHA anchors are not independently recomputed here and may drift with the working tree.",
            "The raw-evidence manifest is itself self-sealed (no independent signature): it detects byte changes and unresealed manifest edits, but an attacker who rewrites both raw files and the manifest seal is outside its threat model.",
            "JSONL row seals, chart manifests and reports/receipts/archive/** are out of scope (verify_receipts.sh covers JSONL and chart_manifest.json).",
            "This audit verifies integrity, schema shape and content hygiene only; it does not validate semantic truth of measurements, source freshness, producer!=judge independence, or live-model quality claims.",
            "Discovery is a single-pass snapshot; receipts created or modified concurrently after the snapshot are not covered.",
        ],
        "seal": {
            "scheme": PAYLOAD_SEAL_SCHEME,
            "canonicalization": CANON_SORTED_FALSE + " payload_sha256",
            "verify_mode": "verify_json_receipts.py --verify recomputes canonical payload_sha256 and tamper-tests a copy",
            "tamper_tested": True,
        },
    }
    audit["payload_sha256"] = sha256_text(canonical(audit, ensure_ascii=False))
    return audit


# ---------------------------------------------------------------------------
# Audit self-verification + tamper test
# ---------------------------------------------------------------------------


def recompute_audit_seal(obj: dict[str, Any]) -> tuple[str | None, str]:
    claimed = obj.get("payload_sha256")
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    recomputed = sha256_text(canonical(body, ensure_ascii=False))
    return (claimed if isinstance(claimed, str) else None), recomputed


def verify_audit(path: Path, scratch: Path) -> int:
    try:
        raw = path.read_bytes()
        obj = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"verify: NODATA:cannot-read-audit:{type(exc).__name__}:{exc}")
        return 3
    if not isinstance(obj, dict):
        print("verify: FAIL audit is not a JSON object")
        return 3
    if obj.get("schema") != SCHEMA:
        print(f"verify: FAIL unexpected schema={obj.get('schema')!r}")
        return 3
    claimed, recomputed = recompute_audit_seal(obj)
    if claimed is None or not is_hex64(claimed):
        print(f"verify: FAIL audit payload_sha256 missing or malformed: {claimed!r}")
        return 3
    seal_ok = recomputed == claimed
    if seal_ok:
        print(f"verify: PASS payload_sha256={claimed}")
    else:
        print(
            f"verify: FAIL claimed {claimed[:16]}... != recomputed {recomputed[:16]}..."
        )
    # Tamper test on a COPY under scratch; original is never modified.
    scratch = scratch.resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    copy_path = scratch / f"verify_tamper_{path.stem}.json"
    shutil.copyfile(path, copy_path)
    tampered = json.loads(copy_path.read_text(encoding="utf-8"))
    if isinstance(tampered.get("summary"), dict):
        tampered["summary"]["tamper_probe"] = True
    else:
        tampered["tamper_probe"] = True
    copy_path.write_text(
        json.dumps(tampered, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    tampered_claimed, tampered_recomputed = recompute_audit_seal(tampered)
    tamper_detected = (
        tampered_claimed == claimed and tampered_recomputed != tampered_claimed
    )
    if tamper_detected:
        print(f"verify: tamper probe PASS (mutated copy rejected; copy={copy_path})")
    else:
        print(f"verify: tamper probe FAIL (mutated copy not rejected; copy={copy_path})")
    if seal_ok and tamper_detected:
        return 0
    return 3


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--repo", default=str(DEFAULT_REPO), help="repository root")
    parser.add_argument("--out", default=None, help=f"audit output path (default {DEFAULT_OUT})")
    parser.add_argument("--scratch", default=DEFAULT_SCRATCH, help="scratch dir for tamper copies")
    parser.add_argument(
        "--verify",
        nargs="?",
        const="",
        default=None,
        metavar="AUDIT_JSON",
        help="verify audit payload_sha256 seal and tamper-test a copy (default audit path)",
    )
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not (repo / RECEIPTS_REL).is_dir():
        print(f"verify_json_receipts: not a receipt tree: {repo}", file=sys.stderr)
        return 4
    scratch = Path(args.scratch)
    if not scratch.is_absolute():
        scratch = repo / scratch

    if args.verify is not None:
        audit_path = Path(args.verify) if args.verify else repo / DEFAULT_OUT
        if not audit_path.is_absolute():
            audit_path = repo / audit_path
        return verify_audit(audit_path, scratch)

    out_path = Path(args.out) if args.out else repo / DEFAULT_OUT
    if not out_path.is_absolute():
        out_path = repo / out_path
    audit = run_audit(repo, out_path, scratch)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(audit, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    summary = audit["summary"]
    print(
        f"audit: files={summary['files']} status_counts={summary['file_status_counts']} "
        f"verdict={summary['verdict']}"
    )
    print(
        f"audit: seal_verified={summary['seal_verified_files']} "
        f"seal_nodata={summary['seal_nodata_files']} "
        f"seal_failed={summary['seal_failed_files']} "
        f"stored_hash_checks_files={summary['stored_hash_checks_files']} "
        f"tamper_detected={summary['tamper_detected']}/{summary['tamper_cases']}"
    )
    print(f"audit: wrote {out_path} payload_sha256={audit['payload_sha256']}")
    for finding in audit["findings"]:
        print(f"  finding: {finding}")
    return 3 if summary["file_status_counts"].get(FAIL) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
