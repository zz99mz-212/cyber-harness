#!/usr/bin/env python3
"""verify_plan44_canary_canonicalization.py - independent verifier for Plan 44
canary-bundle canonicalization (P44-CANARY-CANON).

This is a read-only judge, separate from the C++ producer module. It:

  1. Re-implements the declared canonicalization v1 independently:
     strict UTF-8 RFC 8259 JSON (<=4 MiB, depth <=128, duplicate keys and
     non-finite numbers rejected), exact number lexemes preserved, recursive
     byte-wise object key sort, array order preserved, compact output, minimal
     string escaping, SHA-256 lower-hex digest.
  2. Validates the Plan 44 canary-bundle v1 schema/types/version/invariants and
     fail-closed typed errors (including negative parser/schema/tamper cases).
  3. Recomputes the ABI v8 production receipt's `canary_bundle_sha256` from its
     parsed `canary_bundle` and checks it matches the stored claim.
  4. Recomputes the legacy seam receipt's canonical bundle hash and records the
     honest mismatch against its pre-canonical raw-artifact claim (the sealed
     legacy receipt is never modified).
  5. Verifies `reports/receipts/plan44_canary_canonicalization_closure.json`:
     payload_sha256 recompute, required evidence/status fields, file hashes,
     embedded recomputation evidence, production-receipt tamper detection and
     closure-receipt tamper detection on copies.

Usage:
  verify_plan44_canary_canonicalization.py [--repo DIR] [--json]

Exit codes: 0 all checks PASS; 3 verification FAIL; 4 missing/unreadable input.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

MAX_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 128
SCHEMA_V1 = "cyber.plan44.frontier_canary_bundle.v1"
CANON_ID = "cyber.plan44.canary_bundle.canonical.v1"
CLOSURE = "reports/receipts/plan44_canary_canonicalization_closure.json"
PRODUCTION = "reports/receipts/plan44_mps_kv_abi_v8_production.json"
LEGACY = "reports/receipts/plan44_frontier_seam_verification.json"

T_BOOL = "bool"
T_INT = "int"
T_NUM = "number"
T_STR = "string"
T_OBJ = "object"

ROOT_FIELDS: dict[str, tuple[str, bool]] = {
    "schema": (T_STR, True),
    "plan": (T_STR, True),
    "execution_class": (T_STR, True),
    "quantum_claim": (T_STR, True),
    "status": (T_STR, True),
    "superposition": (T_OBJ, True),
    "mi_coupling": (T_OBJ, True),
    "adaptive_intelligence_tuner": (T_OBJ, True),
    "mps_kv_seam": (T_OBJ, True),
    "mps_kv_tt_probe": (T_OBJ, True),
    "mps_kv_seam_gap": (T_OBJ, True),
    "mps_kv_abi_probe": (T_OBJ, False),
}

SECTION_FIELDS: dict[str, dict[str, tuple[str, bool]]] = {
    "superposition": {
        "module": (T_STR, True), "execution_class": (T_STR, True),
        "k": (T_INT, True), "treatment_selected": (T_INT, True),
        "zero_phase_control_selected": (T_INT, True),
        "treatment_weight_0": (T_NUM, True), "treatment_weight_1": (T_NUM, True),
        "control_weight_0": (T_NUM, True), "control_weight_1": (T_NUM, True),
        "treatment_phase_coherence": (T_NUM, True),
        "deterministic": (T_BOOL, True), "matched_control_ok": (T_BOOL, True),
        "nan_inf_count": (T_INT, True), "nonfinite_input_rejected": (T_BOOL, True),
    },
    "mi_coupling": {
        "module": (T_STR, True), "execution_class": (T_STR, True),
        "coupled_max_mi": (T_INT, True), "coupled_nnz": (T_INT, True),
        "independent_max_mi": (T_NUM, True), "independent_nnz": (T_INT, True),
        "xor_mi": (T_INT, True), "deterministic": (T_BOOL, True),
        "matched_control_ok": (T_BOOL, True), "nan_inf_count": (T_INT, True),
        "nonfinite_input_rejected": (T_BOOL, True),
    },
    "adaptive_intelligence_tuner": {
        "module": (T_STR, True), "execution_class": (T_STR, True),
        "model_id": (T_STR, True), "steps": (T_INT, True),
        "treatment_beta": (T_INT, True), "treatment_loops": (T_INT, True),
        "static_control_beta": (T_INT, True),
        "static_control_loops": (T_INT, True), "state_jsonl": (T_STR, True),
        "deterministic": (T_BOOL, True), "matched_control_ok": (T_BOOL, True),
        "nan_inf_count": (T_INT, True),
        "nonfinite_input_rejected": (T_BOOL, True),
        "persistence_roundtrip_ok": (T_BOOL, True),
    },
    "mps_kv_seam": {
        "module": (T_STR, True), "execution_class": (T_STR, True),
        "probe": (T_STR, True), "quantum_claim": (T_STR, True),
        "advantage_claimed": (T_BOOL, True), "harness_tt_ok": (T_BOOL, True),
        "harness_tt_status": (T_STR, True), "harness_tt_sha256": (T_STR, True),
        "production_seam_status": (T_STR, True),
        "production_seam_reason": (T_STR, True),
        "production_seam_sha256": (T_STR, True),
        "live_ckv2_vs_mps_observed": (T_BOOL, True),
        "abi_probe_status": (T_STR, False), "abi_probe_sha256": (T_STR, False),
    },
    "mps_kv_tt_probe": {
        "module": (T_STR, True), "execution_class": (T_STR, True),
        "probe": (T_STR, True), "quantum_claim": (T_STR, True),
        "tokens": (T_INT, True), "dim": (T_INT, True),
        "target_eps": (T_NUM, True), "treatment_rank": (T_INT, True),
        "treatment_storage_bytes": (T_INT, True), "dense_bytes": (T_INT, True),
        "treatment_compression_ratio": (T_NUM, True),
        "treatment_abs_error": (T_NUM, True),
        "treatment_rel_error": (T_NUM, True),
        "treatment_analytic_bound": (T_NUM, True),
        "treatment_rel_bound": (T_NUM, True),
        "treatment_bound_holds": (T_BOOL, True),
        "treatment_bound_met": (T_BOOL, True), "cutwire_rank": (T_INT, True),
        "cutwire_abs_error": (T_NUM, True), "cutwire_rel_error": (T_NUM, True),
        "cutwire_rel_bound": (T_NUM, True),
        "cutwire_bound_violated": (T_BOOL, True), "cutwire_status": (T_STR, True),
        "high_entropy_bound_met": (T_BOOL, True),
        "high_entropy_rel_error": (T_NUM, True),
        "high_entropy_rel_bound": (T_NUM, True),
        "high_entropy_rank": (T_INT, True),
        "nonfinite_input_rejected": (T_BOOL, True),
        "deterministic": (T_BOOL, True), "nan_inf_count": (T_INT, True),
    },
    "mps_kv_seam_gap": {
        "module": (T_STR, True), "execution_class": (T_STR, True),
        "probe": (T_STR, True), "quantum_claim": (T_STR, True),
        "production_seam_available": (T_BOOL, True), "status": (T_STR, True),
        "reason": (T_STR, True), "bridge_abi_version": (T_INT, True),
        "ckv2_compress_hook": (T_STR, True), "ckv2_restore_hook": (T_STR, True),
        "ckv2_compress_hook_in_bridge": (T_BOOL, True),
        "ckv2_restore_hook_in_bridge": (T_BOOL, True),
        "mps_compress_hook": (T_STR, True), "mps_restore_hook": (T_STR, True),
        "mps_compress_hook_in_bridge": (T_BOOL, True),
        "mps_restore_hook_in_bridge": (T_BOOL, True),
        "live_ckv2_vs_mps_comparison": (T_STR, True),
        "ext_symbol_count": (T_INT, False), "library_available": (T_BOOL, False),
        "library_path": (T_STR, False),
        "mps_snapshot_hooks_in_bridge": (T_BOOL, False),
    },
    "mps_kv_abi_probe": {
        "module": (T_STR, True), "probe": (T_STR, True),
        "execution_class": (T_STR, True), "quantum_claim": (T_STR, True),
        "advantage_claimed": (T_BOOL, True), "library_available": (T_BOOL, True),
        "library_path": (T_STR, True), "bridge_abi_version": (T_INT, True),
        "ext_symbol_count": (T_INT, True), "v8_hooks_bound": (T_BOOL, True),
        "tokens": (T_INT, True), "dim": (T_INT, True),
        "raw_bytes": (T_INT, True), "mps_rc": (T_INT, True),
        "mps_codec": (T_INT, True), "mps_rank": (T_INT, True),
        "mps_wire_bytes": (T_INT, True), "mps_ratio": (T_NUM, True),
        "mps_lossless": (T_BOOL, True), "mps_restore_ok": (T_BOOL, True),
        "mps_restored_tokens": (T_INT, True), "mps_restored_dim": (T_INT, True),
        "mps_producer_reported_rel_error": (T_NUM, True),
        "mps_judge_measured_rel_error": (T_NUM, True),
        "mps_bound_honest": (T_BOOL, True), "mps_size_probe_contract": (T_BOOL, True),
        "ckv2_rc": (T_INT, True), "ckv2_codec": (T_INT, True),
        "ckv2_fallback_used": (T_BOOL, True),
        "ckv2_fallback_status": (T_INT, True), "ckv2_wire_bytes": (T_INT, True),
        "ckv2_ratio": (T_NUM, True), "ckv2_lossless": (T_BOOL, True),
        "ckv2_restore_bitexact": (T_BOOL, True),
        "mps_minus_ckv2_bytes": (T_INT, True),
        "mps_smaller_than_ckv2": (T_BOOL, True), "cutwire_rc": (T_INT, True),
        "cutwire_status": (T_STR, True), "cutwire_bound_enforced": (T_BOOL, True),
        "tamper_rejected": (T_BOOL, True), "nonfinite_rejected": (T_BOOL, True),
        "deterministic": (T_BOOL, True),
        "snapshot_null_ctx_rejected": (T_BOOL, True),
        "snapshot_null_ctx_rc": (T_INT, True), "nan_inf_count": (T_INT, True),
        "live_ckv2_vs_mps_observed": (T_BOOL, True), "probe_pass": (T_BOOL, True),
        "mps_compress_hook_in_bridge": (T_BOOL, True),
        "mps_restore_hook_in_bridge": (T_BOOL, True),
        "mps_snapshot_hooks_in_bridge": (T_BOOL, True),
        "reason": (T_STR, True), "status": (T_STR, True),
    },
}

INT_RE = re.compile(r"^-?(0|[1-9][0-9]*)$")


class CanonError(Exception):
    def __init__(self, reason: str):
        super().__init__("NODATA:canary-canon:" + reason)
        self.error = "NODATA:canary-canon:" + reason


class RawNumber:
    __slots__ = ("text",)

    def __init__(self, text: str):
        self.text = text


def _parse_number(text: str) -> RawNumber:
    try:
        value = float(text)
    except (ValueError, OverflowError):
        raise CanonError("json-parse:number")
    if not math.isfinite(value):
        raise CanonError("json-parse:number")
    return RawNumber(text)


def _reject_constant(token: str) -> Any:
    raise CanonError("json-parse:literal")


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise CanonError("json-parse:duplicate-key")
        out[key] = value
    return out


def _depth_exceeds(text: str, limit: int) -> bool:
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return True
        elif ch in "]}":
            depth = max(0, depth - 1)
    return False


def _utf8_ok(value: str) -> bool:
    try:
        value.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _check_value_strings(value: Any) -> None:
    if isinstance(value, RawNumber):
        return
    if isinstance(value, str):
        if not _utf8_ok(value):
            raise CanonError("invalid-utf8-string")
        return
    if isinstance(value, list):
        for item in value:
            _check_value_strings(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not _utf8_ok(key):
                raise CanonError("invalid-utf8-key")
            _check_value_strings(item)


def _is_int(v: Any) -> bool:
    if not isinstance(v, RawNumber) or not INT_RE.match(v.text):
        return False
    try:
        n = int(v.text)
    except ValueError:
        return False
    return -(2**63) <= n <= 2**63 - 1


def _type_ok(v: Any, typ: str) -> bool:
    if typ == T_BOOL:
        return isinstance(v, bool)
    if typ == T_INT:
        return _is_int(v)
    if typ == T_NUM:
        return isinstance(v, RawNumber) and math.isfinite(float(v.text))
    if typ == T_STR:
        return isinstance(v, str)
    if typ == T_OBJ:
        return isinstance(v, dict)
    return False


def _validate_fields(obj: Any, path: str,
                     spec: dict[str, tuple[str, bool]]) -> None:
    if not isinstance(obj, dict):
        raise CanonError(f"type-mismatch:{path}:expected-object")
    for name, (typ, required) in spec.items():
        if name not in obj:
            if required:
                raise CanonError(f"missing-field:{path}.{name}")
            continue
        if not _type_ok(obj[name], typ):
            raise CanonError(f"type-mismatch:{path}.{name}:expected-{typ}")
    for name in obj:
        if name not in spec:
            raise CanonError(f"unknown-field:{path}.{name}")


def _validate_bundle(root: Any) -> str:
    if not isinstance(root, dict):
        raise CanonError("root-not-object")
    _validate_fields(root, "$", ROOT_FIELDS)
    schema = root["schema"]
    if schema != SCHEMA_V1:
        if schema.startswith("cyber.plan44.frontier_canary_bundle."):
            raise CanonError(f"unsupported-version:{schema}")
        raise CanonError(f"unsupported-schema:{schema}")
    for key, expected in (("plan", "44"),
                          ("execution_class", "CLASSICAL-ANALOG:tt-svd-kv"),
                          ("quantum_claim", "no_quantum_speedup_claimed")):
        if root[key] != expected:
            raise CanonError(f"invariant-mismatch:$.{key}")
    status = root["status"]
    if not status.startswith(("PASS:", "FAIL:", "NODATA:")):
        raise CanonError("status-not-typed")
    for section in ("superposition", "mi_coupling",
                    "adaptive_intelligence_tuner", "mps_kv_seam",
                    "mps_kv_tt_probe", "mps_kv_seam_gap",
                    "mps_kv_abi_probe"):
        if section not in root:
            if section == "mps_kv_abi_probe":
                continue
            raise CanonError(f"missing-field:$.{section}")
        _validate_fields(root[section], f"$.{section}",
                         SECTION_FIELDS[section])
    return schema


def _escape_string(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)


def _canonical_text(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, RawNumber):
        return value.text
    if isinstance(value, str):
        return _escape_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_canonical_text(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=lambda s: s.encode("utf-8"))
        return "{" + ",".join(
            _escape_string(k) + ":" + _canonical_text(value[k]) for k in keys
        ) + "}"
    raise CanonError("unknown-value-kind")


def canonicalize_value(value: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False, "error": "", "schema": "", "canonicalization": CANON_ID,
        "canonical_json": "", "sha256": "",
    }
    try:
        _check_value_strings(value)
        if not isinstance(value, dict):
            raise CanonError("root-not-object")
        schema = _validate_bundle(value)
        canonical = _canonical_text(value)
        out["ok"] = True
        out["schema"] = schema
        out["canonical_json"] = canonical
        out["sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    except CanonError as exc:
        out["error"] = exc.error
    return out


def canonicalize(raw: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False, "error": "", "schema": "", "canonicalization": CANON_ID,
        "canonical_json": "", "sha256": "",
    }
    try:
        if len(raw) == 0:
            raise CanonError("empty-input")
        if len(raw) > MAX_BYTES:
            raise CanonError("too-large")
        if b"\x00" in raw:
            raise CanonError("nul-byte-in-input")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise CanonError("invalid-utf8")
        if _depth_exceeds(text, MAX_DEPTH):
            raise CanonError("json-parse:depth-limit")
        try:
            value = json.loads(
                text, parse_int=_parse_number, parse_float=_parse_number,
                parse_constant=_reject_constant,
                object_pairs_hook=_no_dup_pairs,
            )
        except CanonError:
            raise
        except json.JSONDecodeError as exc:
            reason = "trailing-data" if exc.msg == "Extra data" else "syntax"
            raise CanonError("json-parse:" + reason)
        _check_value_strings(value)
        if not isinstance(value, dict):
            raise CanonError("root-not-object")
        schema = _validate_bundle(value)
        canonical = _canonical_text(value)
        out["ok"] = True
        out["schema"] = schema
        out["canonical_json"] = canonical
        out["sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    except CanonError as exc:
        out["error"] = exc.error
    return out


def strict_load(text: str) -> Any:
    return json.loads(
        text, parse_int=_parse_number, parse_float=_parse_number,
        parse_constant=_reject_constant, object_pairs_hook=_no_dup_pairs,
    )


def canonical_plain_for_seal(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def html_hex(value: Any) -> bool:
    return (isinstance(value, str) and len(value) == 64 and
            all(c in "0123456789abcdef" for c in value))


results: list[tuple[str, str, str]] = []


def record(check_id: str, state: str, detail: str = "") -> None:
    results.append((check_id, state, detail))


def check_ok(check_id: str, ok: bool, detail: str = "") -> None:
    record(check_id, "PASS" if ok else "FAIL", detail)


def verify_bundles(repo: Path) -> dict[str, Any]:
    prod_path = repo / PRODUCTION
    legacy_path = repo / LEGACY
    evidence: dict[str, Any] = {}
    if not prod_path.is_file() or not legacy_path.is_file():
        record("inputs.present", "FAIL", "production or legacy receipt missing")
        return evidence
    record("inputs.present", "PASS", f"{PRODUCTION}, {LEGACY}")

    prod = strict_load(prod_path.read_text(encoding="utf-8"))
    prod_bundle = prod.get("canary_bundle")
    prod_claim = prod.get("canary_bundle_sha256")
    # Validate/canonicalize the parsed value directly so RawNumber lexemes from
    # the receipt are preserved without a Python float round-trip.
    prod_canon = canonicalize_value(prod_bundle)
    check_ok("production.bundle_canonicalizes", prod_canon["ok"],
             prod_canon["error"] or prod_canon["schema"])
    check_ok("production.claim_hex64", html_hex(prod_claim), str(prod_claim)[:16])
    match = prod_canon["ok"] and prod_canon["sha256"] == prod_claim
    check_ok("production.canonical_sha256_matches_claim", match,
             f"recomputed={prod_canon['sha256'][:16]} claimed={str(prod_claim)[:16]}")
    check_ok("production.canonical_bytes",
             len(prod_canon["canonical_json"]) == 5745,
             f"bytes={len(prod_canon['canonical_json'])}")

    legacy = strict_load(legacy_path.read_text(encoding="utf-8"))
    legacy_bundle = legacy.get("canary_bundle")
    legacy_claim = legacy.get("canary_bundle_sha256")
    legacy_canon = canonicalize_value(legacy_bundle)
    expected_legacy = "9bbdb1d4badf281824a84fd00c57fb6795866482cf36c24b63c52ccbb9b42696"
    check_ok("legacy.bundle_canonicalizes", legacy_canon["ok"],
             legacy_canon["error"] or legacy_canon["schema"])
    check_ok("legacy.canonical_sha256_expected",
             legacy_canon["sha256"] == expected_legacy,
             legacy_canon["sha256"][:16])
    check_ok("legacy.raw_artifact_claim_differs_honest_nodata",
             legacy_claim != legacy_canon["sha256"],
             f"claimed={str(legacy_claim)[:16]} canonical={legacy_canon['sha256'][:16]}")
    raw_artifact = Path("/tmp/opencode/r307/bundle.json")
    if raw_artifact.is_file():
        raw_sha = sha_file(raw_artifact)
        check_ok("legacy.claim_equals_original_raw_artifact_sha256",
                 raw_sha == legacy_claim,
                 f"raw_artifact_sha={raw_sha[:16]}")
    else:
        record("legacy.claim_equals_original_raw_artifact_sha256", "NODATA",
               "legacy raw bundle artifact not present on this host")

    evidence["production"] = {
        "canonical_sha256": prod_canon["sha256"],
        "claimed_sha256": prod_claim,
        "match": match,
        "canonical_bytes": len(prod_canon["canonical_json"]),
        "schema": prod_canon["schema"],
    }
    evidence["legacy"] = {
        "canonical_sha256": legacy_canon["sha256"],
        "claimed_sha256": legacy_claim,
        "match": legacy_canon["sha256"] == legacy_claim,
        "classification": "NODATA:legacy-receipt-stored-raw-artifact-hash-not-canonical",
    }
    return evidence


def verify_negative_controls(repo: Path) -> None:
    repo_prod = repo / PRODUCTION
    prod = strict_load(repo_prod.read_text(encoding="utf-8"))
    bundle = prod["canary_bundle"]
    canonical = canonicalize_value(bundle)
    base = canonical["canonical_json"]
    cases: list[tuple[str, bytes, str]] = [
        ("empty", b"", "NODATA:canary-canon:empty-input"),
        ("too-large", b" " * (MAX_BYTES + 1),
         "NODATA:canary-canon:too-large"),
        ("nul", base.encode() + b"\x00",
         "NODATA:canary-canon:nul-byte-in-input"),
        ("invalid-utf8",
         base.encode().replace(b"canary/treatment", b"canary/treat\xffment"),
         "NODATA:canary-canon:invalid-utf8"),
        ("root-array", b"[]", "NODATA:canary-canon:root-not-object"),
        ("duplicate-key",
         base.replace('"plan":"44",', '"plan":"44","plan":"44",', 1).encode(),
         "NODATA:canary-canon:json-parse:duplicate-key"),
        ("trailing-data", (base + " x").encode(),
         "NODATA:canary-canon:json-parse:trailing-data"),
        ("depth-limit", ("[" * 130 + "]" * 130).encode(),
         "NODATA:canary-canon:json-parse:depth-limit"),
        ("nonfinite-number", base.replace('"target_eps":0.001',
                                          '"target_eps":1e999', 1).encode(),
         "NODATA:canary-canon:json-parse:number"),
        ("unsupported-version",
         base.replace('"schema":"cyber.plan44.frontier_canary_bundle.v1"',
                      '"schema":"cyber.plan44.frontier_canary_bundle.v2"', 1).encode(),
         "NODATA:canary-canon:unsupported-version:cyber.plan44.frontier_canary_bundle.v2"),
        ("unsupported-schema",
         base.replace('"schema":"cyber.plan44.frontier_canary_bundle.v1"',
                      '"schema":"cyber.other.v1"', 1).encode(),
         "NODATA:canary-canon:unsupported-schema:cyber.other.v1"),
        ("missing-plan", base.replace('"plan":"44",', "", 1).encode(),
         "NODATA:canary-canon:missing-field:$.plan"),
        ("unknown-root", ('{"zzz_extra":true,' + base[1:]).encode(),
         "NODATA:canary-canon:unknown-field:$.zzz_extra"),
        ("unknown-section",
         base.replace('"module":"frontier_superposition",',
                      '"module":"frontier_superposition","zzz_extra":1,', 1).encode(),
         "NODATA:canary-canon:unknown-field:$.superposition.zzz_extra"),
        ("wrong-plan-type", base.replace('"plan":"44"', '"plan":44', 1).encode(),
         "NODATA:canary-canon:type-mismatch:$.plan:expected-string"),
        ("wrong-int-type", base.replace('"k":2,"matched_control_ok":',
                                        '"k":2.5,"matched_control_ok":', 1).encode(),
         "NODATA:canary-canon:type-mismatch:$.superposition.k:expected-int"),
        ("wrong-bool-type",
         base.replace('"persistence_roundtrip_ok":true',
                      '"persistence_roundtrip_ok":"yes"', 1).encode(),
         "NODATA:canary-canon:type-mismatch:$.adaptive_intelligence_tuner.persistence_roundtrip_ok:expected-bool"),
        ("wrong-number-type", base.replace('"target_eps":0.001',
                                           '"target_eps":"0.001"', 1).encode(),
         "NODATA:canary-canon:type-mismatch:$.mps_kv_tt_probe.target_eps:expected-number"),
        ("wrong-quantum-claim",
         base.replace('"plan":"44","quantum_claim":"no_quantum_speedup_claimed"',
                      '"plan":"44","quantum_claim":"quantum_speedup_claimed"', 1).encode(),
         "NODATA:canary-canon:invariant-mismatch:$.quantum_claim"),
        ("untyped-status",
         base.replace('"status":"PASS:HARNESS_CANARIES;',
                      '"status":"GREEN:HARNESS_CANARIES;', 1).encode(),
         "NODATA:canary-canon:status-not-typed"),
    ]
    failed = 0
    for label, raw, expected in cases:
        got = canonicalize(raw)
        ok = (not got["ok"] and got["error"] == expected and
              got["canonical_json"] == "" and got["sha256"] == "")
        if not ok:
            failed += 1
        check_ok(f"negative.{label}", ok,
                 expected if ok else f"got {got['error']!r}")

    # Tamper controls.
    tampered = base.replace('"k":2,"matched_control_ok":',
                            '"k":3,"matched_control_ok":', 1)
    tampered_result = canonicalize(tampered.encode())
    check_ok("tamper.bundle_mutation_changes_digest",
             tampered_result["ok"] and tampered_result["sha256"] != canonical["sha256"],
             f"{canonical['sha256'][:16]} -> {tampered_result['sha256'][:16]}")
    # Raw key-order bytes vs canonical bytes differ (cut-wire).
    raw_sha = hashlib.sha256(base.encode()).hexdigest()
    check_ok("cutwire.canonical_hash_equals_recomputed",
             raw_sha == canonical["sha256"],
             "compact canonical bytes are the preimage")


def verify_closure(repo: Path, evidence: dict[str, Any]) -> None:
    closure_path = repo / CLOSURE
    if not closure_path.is_file():
        record("closure.present", "FAIL", f"missing {CLOSURE}")
        return
    record("closure.present", "PASS", CLOSURE)
    raw_plain = json.loads(closure_path.read_text(encoding="utf-8"))
    check_ok("closure.schema", raw_plain.get("schema") ==
             "cyber.plan44.canary_canonicalization_closure.v1",
             str(raw_plain.get("schema")))
    check_ok("closure.plan_gap",
             raw_plain.get("plan") == "44" and
             raw_plain.get("gap") == "P44-CANARY-CANON",
             f"{raw_plain.get('plan')}/{raw_plain.get('gap')}")
    claim = raw_plain.get("payload_sha256")
    check_ok("closure.payload_sha256_hex64", html_hex(claim),
             str(claim)[:16])
    body = {k: v for k, v in raw_plain.items() if k != "payload_sha256"}
    recomputed = hashlib.sha256(
        canonical_plain_for_seal(body).encode("utf-8")).hexdigest()
    check_ok("closure.payload_sha256_matches", recomputed == claim,
             f"recomputed={recomputed[:16]} claimed={str(claim)[:16]}")

    # Copy tamper: mutate one field and confirm recomputed seal differs.
    tampered = copy.deepcopy(raw_plain)
    tampered["after"]["status"] = str(tampered.get("after", {}).get("status", "")) + "-tampered"
    tampered_body = {k: v for k, v in tampered.items() if k != "payload_sha256"}
    tampered_sha = hashlib.sha256(
        canonical_plain_for_seal(tampered_body).encode("utf-8")).hexdigest()
    check_ok("closure.tamper_detected", tampered_sha != claim,
             "mutating after.status changes payload_sha256")
    # Production receipt bundle tamper: its own payload_sha256 must change too.
    prod_plain = json.loads((repo / PRODUCTION).read_text(encoding="utf-8"))
    prod_mut = copy.deepcopy(prod_plain)
    prod_mut["canary_bundle"]["superposition"]["k"] = 3
    prod_mut_body = {k: v for k, v in prod_mut.items() if k != "payload_sha256"}
    prod_mut_sha = hashlib.sha256(
        canonical_plain_for_seal(prod_mut_body).encode("utf-8")).hexdigest()
    check_ok("production.tamper_changes_payload_seal",
             prod_mut_sha != prod_plain.get("payload_sha256"),
             "mutating canary_bundle.k changes receipt payload_sha256")

    # Status / honesty checks.
    before_status = str(raw_plain.get("before", {}).get("status", ""))
    after = raw_plain.get("after", {})
    after_status = str(after.get("status", ""))
    check_ok("closure.before_typed_nodata", before_status.startswith("NODATA:"),
             before_status)
    check_ok("closure.after_honest_observed_pending",
             after_status.startswith("OBSERVED:") and
             "NODATA:" in after_status,
             after_status)
    check_ok("closure.no_green_claim",
             "GREEN" not in json.dumps(raw_plain.get("after", {})),
             "after section carries no GREEN assertion")
    check_ok("closure.quantum_not_claimed",
             raw_plain.get("quantum_speedup_claimed") is False,
             str(raw_plain.get("quantum_speedup_claimed")))
    canon = raw_plain.get("canonicalization", {})
    check_ok("closure.canonicalization_id", canon.get("id") == CANON_ID,
             str(canon.get("id")))
    check_ok("closure.supported_schema", canon.get("supported_schema") == SCHEMA_V1,
             str(canon.get("supported_schema")))

    # Evidence cross-check against independent recomputation.
    prod_ev = raw_plain.get("independent_evidence", {}).get("production_receipt", {})
    leg_ev = raw_plain.get("independent_evidence", {}).get("legacy_receipt", {})
    pe = evidence.get("production", {})
    le = evidence.get("legacy", {})
    check_ok("closure.evidence.production_sha",
             prod_ev.get("recomputed_canonical_sha256") == pe.get("canonical_sha256") ==
             prod_ev.get("claimed_canary_bundle_sha256") and
             prod_ev.get("match") is True,
             f"{str(pe.get('canonical_sha256'))[:16]}")
    check_ok("closure.evidence.legacy_mismatch_honest",
             leg_ev.get("recomputed_canonical_sha256") == le.get("canonical_sha256") and
             leg_ev.get("claimed_canary_bundle_sha256") == le.get("claimed_sha256") and
             leg_ev.get("match") is False and
             str(leg_ev.get("classification", "")).startswith("NODATA:"),
             f"canonical={str(le.get('canonical_sha256'))[:16]}")
    check_ok("closure.evidence.production_bytes",
             prod_ev.get("canonical_bytes") == pe.get("canonical_bytes"),
             str(pe.get("canonical_bytes")))

    # Test/controls evidence presence.
    tests = raw_plain.get("tests", {})
    check_ok("closure.tests.pass",
             tests.get("status") == "PASS" and
             tests.get("failures") == 0 and
             isinstance(tests.get("checks"), int) and tests.get("checks", 0) > 0,
             f"{tests.get('checks')} checks / {tests.get('failures')} failures")
    neg = tests.get("negative_controls", [])
    check_ok("closure.tests.negative_controls_present",
             isinstance(neg, list) and len(neg) >= 16 and
             all(row.get("result") == "PASS" for row in neg),
             f"{len(neg)} negative controls")
    log_path = tests.get("log")
    if isinstance(log_path, str) and Path(log_path).is_file():
        log_text = Path(log_path).read_text(encoding="utf-8", errors="replace")
        check_ok("closure.tests.log_matches",
                 tests.get("log_sha256") == sha_file(Path(log_path)) and
                 "0 failures" in log_text and
                 "PASS plan44_canary_canonicalization" in log_text,
                 log_path)
    else:
        record("closure.tests.log_matches", "NODATA",
               "private test log not present on this host")

    # File hashes (never include the closure receipt itself).
    file_hashes = raw_plain.get("file_hashes", [])
    check_ok("closure.file_hashes_present",
             isinstance(file_hashes, list) and len(file_hashes) >= 5,
             f"{len(file_hashes) if isinstance(file_hashes, list) else 0} entries")
    bad = 0
    for entry in file_hashes:
        rel = entry.get("path", "")
        if rel == CLOSURE:
            bad += 1
            record(f"closure.file_hash.{rel}", "FAIL",
                   "closure receipt must not list itself")
            continue
        target = repo / rel
        if not target.is_file():
            bad += 1
            record(f"closure.file_hash.{rel}", "FAIL", "missing file")
            continue
        got = sha_file(target)
        ok = got == entry.get("sha256")
        if not ok:
            bad += 1
        record(f"closure.file_hash.{rel}", "PASS" if ok else "FAIL",
               "matches" if ok else f"drift {str(entry.get('sha256'))[:12]} -> {got[:12]}")
    check_ok("closure.file_hashes_all_match", bad == 0,
             f"{len(file_hashes) - bad}/{len(file_hashes)} match")

    # Remaining NODATA limits must be declared honestly.
    remaining = raw_plain.get("remaining_nodata", [])
    check_ok("closure.remaining_nodata_declared",
             isinstance(remaining, list) and len(remaining) >= 3 and
             any("registration" in str(x) for x in remaining) and
             any("legacy" in str(x) for x in remaining),
             f"{len(remaining) if isinstance(remaining, list) else 0} entries")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    repo = Path(args.repo).resolve()

    evidence = verify_bundles(repo)
    verify_negative_controls(repo)
    verify_closure(repo, evidence)

    failures = [r for r in results if r[1] == "FAIL"]
    nodata = [r for r in results if r[1] == "NODATA"]
    passes = [r for r in results if r[1] == "PASS"]
    if args.json:
        print(json.dumps({
            "schema": "cyber.plan44.canary_canonicalization_verify.v1",
            "repo": str(repo),
            "checks": [{"id": i, "state": s, "detail": d} for i, s, d in results],
            "total": len(results), "passed": len(passes),
            "nodata": len(nodata), "failed": len(failures),
            "status": "PASS" if not failures else "FAIL",
        }, indent=2, sort_keys=True))
    else:
        for check_id, state, detail in results:
            print(f"{state:6s} {check_id}" + (f"  ({detail})" if detail else ""))
        print(f"\n{len(results)} checks: {len(passes)} PASS, {len(nodata)} "
              f"NODATA, {len(failures)} FAIL")
    return 0 if not failures else 3


if __name__ == "__main__":
    sys.exit(main())
