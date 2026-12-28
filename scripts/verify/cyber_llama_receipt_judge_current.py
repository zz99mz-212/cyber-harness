#!/usr/bin/env python3
"""Independent seal judge for the current JSON receipt set (Plan 46 REQ-CC-17).

Sibling of ``cyber_llama_receipt_judge.py`` (which judges JSONL rows). This
judge covers the sealed ``reports/receipts/*.json`` receipts that the row judge
cannot see. It imports only the Python standard library and never imports a
receipt emitter, benchmark generator, audit producer or any cyber-llama code.

Per JSON receipt it:
  * discovers self-seal fields (``payload_sha256``, ``receipt_sha256``,
    ``receipt_payload_sha256``, ``seal.payload_sha256`` and ``*seal*sha256``)
    and the canonicalization declaration that targets each one;
  * parses the declaration into a concrete spec (sort_keys, ensure_ascii,
    separators, excluded field(s), root vs nested payload). An undeclared,
    incomplete or ambiguous declaration is NODATA, never PASS;
  * recomputes the seal. When the declaration leaves a flag undetermined it
    evaluates every interpretation: if they all agree and match, the ambiguity
    is immaterial and the seal verifies; if only some agree, the result is
    NODATA (ambiguous), never PASS;
  * on a fully declared mismatch it probes a bounded set of near variants. A
    variant match is a WARN (declaration imprecise), no match is a FAIL
    (tamper/corruption);
  * runs a tamper probe on every verified seal: mutate a covered leaf of a
    deep copy, recompute, and require the recomputed hash to differ;
  * for receipts whose seal scheme is declared by an exact ``schema`` string
    and a fixed field layout instead of free text, a bounded domain verifier
    (``workspace_eval`` WEVAL1, ``crossed_variance`` payload+receipt chain,
    ``link_prediction_eval`` trailing seal, ``plan40_manifest_honoring_static``
    original-order trailing seal) reconstructs the sealed text and recomputes
    every claimed digest. An unrecognized layout, a missing field or a scheme
    the verifier cannot reproduce unambiguously is NODATA, never PASS;
  * checks producer/judge metadata (planes, producer/judge, emitter/verifier)
    for collisions and records whether independent-plane anchoring exists;
  * collects every path+sha256 binding in the receipt (source files, binaries,
    manifests, logs, owned files) and re-hashes each existing local file.
    Matches are verified, mismatches are WARN drift, absent/oversized paths
    are typed NODATA.
  * cross-checks producer claims such as
    ``seal_verification.payload_sha256_verified`` against the independent
    recomputation.

It also re-runs the JSONL row judge and records its live summary, so one
report covers the current receipt set.

Finally it writes a sealed judge report
(``reports/receipts/cyber_llama_receipt_judge_current.json``): the report
declares its own canonicalization, carries ``payload_sha256``, and is re-read
from disk and tamper-probed before the run is allowed to exit 0.

Exit codes:
  0  no FAIL receipt, report self-seal verified, tamper rejected
  2  environment NODATA (no receipts directory, missing python, ...)
  3  a FAIL receipt (or --strict with WARN/NODATA), or the report seal did
     not verify / the tamper probe was not rejected
  4  invocation error

The report only states what this run observed. NODATA is not a pass.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

REPORT_SCHEMA = "cyber.cyber_llama_receipt_judge_current.v1"
SELF_REPORT_NAME = "cyber_llama_receipt_judge_current.json"
# Judge reports are output artifacts, never receipts to judge.  The versioned
# names are matched by an anchored numeric-version expression below so a
# similarly named, unrelated receipt is not silently excluded.
SELF_REPORT_NAMES = (
    "cyber_llama_receipt_judge_current.json",
    "cyber_llama_receipt_judge_current_v2.json",
)
SELF_REPORT_VERSION_RE = re.compile(r"^cyber_llama_receipt_judge_current_v[0-9]+\.json$")
SELF_CANONICALIZATION = (
    "json sort_keys=true separators=(',',':') ensure_ascii=false over this report object without payload_sha256"
)
SELF_EXCLUSION = "payload_sha256"
DEFAULT_REPORT = Path("reports") / "receipts" / SELF_REPORT_NAME
JSONL_JUDGE_NAME = "cyber_llama_receipt_judge.py"

EXIT_OK = 0
EXIT_NODATA = 2
EXIT_FAIL = 3
EXIT_USAGE = 4

SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
NODATA_RE = re.compile(r"^NODATA:(\S.*)$")
FIELD_TOKEN_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*_sha256)\b")
# The compact receipt producers use identifiers such as
# ``receipt_without_payload_sha256_and_seal_verification`` in their
# canonicalization declarations.  ``FIELD_TOKEN_RE`` intentionally only
# recognizes complete ``*_sha256`` names, so keep a separate bounded parser for
# the ``_and_`` field list below instead of broadening it (which could turn
# prose into an exclusion silently).
RECEIPT_WITHOUT_RE = re.compile(
    r"\b(?:receipt|body)_without_([A-Za-z][A-Za-z0-9_]*)(?:\b|(?=\s|[,)\]]|$))",
    re.IGNORECASE,
)
SEAL_FIELD_NAMES = {"payload_sha256", "receipt_sha256", "receipt_payload_sha256"}

# Only hash bound files up to this size (model weights are GBs and are not
# evidence this judge can settle honestly in a bounded run).
MAX_HASH_BYTES = 256 * 1024 * 1024

PATH_KEYS = {
    "path",
    "file",
    "source",
    "source_path",
    "binary_path",
    "model_path",
    "server_bin",
    "server_bin_path",
    "output_file",
    "log",
    "log_path",
    "rows_jsonl_path_scratch",
    "private_scratch",
    "scratch",
    "repo",
    "repo_root",
    "workspace",
    "harness_repo_root",
    "cwd",
    "extract_path",
    "capture_meta_path",
    "benchmark_results_path",
    "benchmark_stdout_log",
    "benchmark_stderr_log",
    "vram_probe_path",
    "manifest_path",
    "test_path",
    "header_path",
    "source_file",
    "output_path",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def is_sha64(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA64_RE.match(value))


def nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def is_self_report_name(name: str) -> bool:
    """Return true only for this judge's current or numeric-versioned reports."""
    return name in SELF_REPORT_NAMES or bool(SELF_REPORT_VERSION_RE.fullmatch(name))


def problem(severity: str, code: str, detail: str) -> dict[str, Any]:
    return {"severity": severity, "code": code, "detail": detail}


def fail(code: str, detail: str) -> dict[str, Any]:
    return problem("FAIL", code, detail)


def warn(code: str, detail: str) -> dict[str, Any]:
    return problem("WARN", code, detail)


def nodata(code: str, detail: str) -> dict[str, Any]:
    return problem("NODATA", code, detail)


def check_typed_nodata(value: str) -> str | None:
    stripped = value.strip()
    if not stripped.startswith("NODATA"):
        return None
    match = NODATA_RE.match(stripped)
    if not match:
        return f"untyped NODATA string {value!r} (expected NODATA:<reason>)"
    reason = match.group(1).strip()
    if not reason or reason.lower() in {"unknown", "none", "n/a", "tbd"}:
        return f"NODATA reason is empty or placeholder: {value!r}"
    return None


def detect_duplicate_keys(text: str) -> str | None:
    """Return the first duplicated object key, if the JSON text has one."""
    dup: list[str] = []

    def hook(pairs):
        seen = set()
        for key, _ in pairs:
            if key in seen and not dup:
                dup.append(key)
            seen.add(key)
        return dict(pairs)

    try:
        json.loads(text, object_pairs_hook=hook)
    except json.JSONDecodeError:
        return None
    return dup[0] if dup else None


# ---------------------------------------------------------------------------
# Canonicalization declaration parsing
# ---------------------------------------------------------------------------


def parse_canonicalization(text: str) -> dict[str, Any]:
    """Parse a free-text canonicalization declaration into a bounded spec.

    Unknown wording is left as None (undetermined), never guessed.
    """
    raw = text.strip()
    lower = raw.lower()
    spec: dict[str, Any] = {
        "raw": text,
        "sort_keys": None,
        "ensure_ascii": None,
        "separators": None,
        "exclusions": [],
        "target": "root",
        "utf8_text": False,
    }

    match = re.search(r"sort_keys\s*[=:]\s*(true|false)", lower)
    if match:
        spec["sort_keys"] = match.group(1) == "true"
    elif "sorted keys" in lower or "sorted-canonical" in lower:
        spec["sort_keys"] = True
    elif "insertion-order" in lower or "insertion order" in lower:
        spec["sort_keys"] = False

    match = re.search(r"ensure_ascii\s*[=:]\s*(true|false)", lower)
    if match:
        spec["ensure_ascii"] = match.group(1) == "true"
    if "utf-8" in lower or "utf8" in lower:
        spec["utf8_text"] = True

    if re.search(r"separators\s*=\s*\(\s*['\"]?,\s*['\"]?\s*,\s*['\"]?:\s*['\"]?\s*\)", raw) or (
        "no whitespace" in lower or "compact" in lower
    ):
        spec["separators"] = (",", ":")

    exclusions: set[str] = set()
    for phrase in re.finditer(r"(?:without|excluding|excludes?)\s+([^,;)]*)", raw, re.IGNORECASE):
        for token in FIELD_TOKEN_RE.findall(phrase.group(1)):
            exclusions.add(token)
    for match in re.finditer(r"[A-Za-z0-9_]*_without_([A-Za-z0-9_]+)", raw):
        if match.group(1).endswith("_sha256"):
            exclusions.add(match.group(1))

    # The producers also spell an explicit root exclusion set as a single
    # identifier, e.g. ``receipt_without_payload_sha256_and_seal_verification``,
    # ``receipt_without_payload_sha256_and_this_field`` or
    # ``body_without_payload_sha256_and_payload_sha256_canonicalization``.
    # Parse only this exact ``receipt_without_``/``body_without_`` form.  Every
    # field before/after ``_and_`` is a literal identifier; ``this_field`` is
    # resolved to the declaration's own key by ``discover_declarations`` below.
    # Unknown prose remains unresolved and therefore cannot become a verified
    # seal.
    receipt_match = RECEIPT_WITHOUT_RE.search(lower)
    if receipt_match:
        field_expr = receipt_match.group(1)
        for field in field_expr.split("_and_"):
            if field == "this_field":
                exclusions.add("__this_field__")
            elif re.fullmatch(r"[a-z][a-z0-9_]*", field):
                exclusions.add(field)
    spec["exclusions"] = sorted(exclusions)

    if "nested payload" in lower:
        spec["target"] = "payload"
    return spec


def spec_summary(spec: dict[str, Any]) -> str:
    parts = [
        f"sort_keys={spec['sort_keys']}",
        f"ensure_ascii={spec['ensure_ascii']}",
        f"separators={spec['separators']}",
        f"exclusions={spec['exclusions']}",
        f"target={spec['target']}",
    ]
    return " ".join(parts)


def spec_is_complete(spec: dict[str, Any]) -> bool:
    if spec["sort_keys"] is None or spec["ensure_ascii"] is None:
        return False
    if spec["separators"] != (",", ":"):
        return False
    if spec["target"] == "root" and not spec["exclusions"]:
        return False
    return True


def spec_key(spec: dict[str, Any]) -> tuple[Any, ...]:
    return (
        spec["sort_keys"],
        spec["ensure_ascii"],
        tuple(spec["separators"]) if spec["separators"] else None,
        tuple(spec["exclusions"]),
        spec["target"],
    )


# ---------------------------------------------------------------------------
# Self-seal discovery
# ---------------------------------------------------------------------------


def discover_declarations(obj: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect canonicalization declarations at depth <= 2 from the root.

    Deeper strings are audit metadata about *other* files, not declarations
    for this receipt.
    """
    out: list[dict[str, Any]] = []

    def consider(path: list[str], text: str) -> None:
        if len(path) > 2:
            return
        if not isinstance(text, str) or not text.strip():
            return
        spec = parse_canonicalization(text)
        if "__this_field__" in spec["exclusions"]:
            # ``receipt_without_payload_sha256_and_this_field`` is an explicit
            # declaration that excludes the field carrying this declaration.
            # Resolve it here, where the key path is available.  A nested
            # declaration resolves to its leaf key, matching the producer's
            # field-level wording; no heuristic field search is performed.
            resolved = set(spec["exclusions"])
            resolved.remove("__this_field__")
            resolved.add(path[-1])
            spec["exclusions"] = sorted(resolved)
        out.append({"path": ".".join(path), "text": text, "spec": spec})

    def walk(node: Any, path: list[str], depth: int) -> None:
        if depth > 2:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                key_s = str(key)
                new_path = path + [key_s]
                key_lower = key_s.lower()
                if isinstance(value, str) and (
                    key_lower.endswith("canonicalization")
                    or (key_lower.endswith("_definition") and "sha256" in key_lower)
                ):
                    consider(new_path, value)
                elif isinstance(value, dict) and key_lower == "canonicalization":
                    for scheme, scheme_text in value.items():
                        if isinstance(scheme_text, str):
                            consider(new_path + [str(scheme)], scheme_text)
                elif isinstance(value, (dict, list)):
                    walk(value, new_path, depth + 1)
        elif isinstance(node, list):
            for idx, value in enumerate(node):
                if isinstance(value, (dict, list)):
                    walk(value, path + [f"[{idx}]"], depth + 1)

    walk(obj, [], 0)
    return out


def discover_seals(obj: dict[str, Any]) -> list[dict[str, Any]]:
    seals: list[dict[str, Any]] = []
    for key, value in obj.items():
        if is_sha64(value) and (key in SEAL_FIELD_NAMES or "seal" in key.lower()):
            seals.append({"path": key, "value": value})
    seal_obj = obj.get("seal")
    if isinstance(seal_obj, dict):
        for key, value in seal_obj.items():
            if is_sha64(value) and ("sha256" in key.lower() or key.lower().endswith("seal")):
                seals.append({"path": f"seal.{key}", "value": value})
    return seals


def map_declaration(decl: dict[str, Any], seals: list[dict[str, Any]]) -> str | None:
    seal_paths = [s["path"] for s in seals]
    seal_leaves: dict[str, str] = {}
    for path in seal_paths:
        seal_leaves.setdefault(path.split(".")[-1], path)
    spec = decl["spec"]
    for exclusion in spec["exclusions"]:
        if exclusion in seal_leaves:
            return seal_leaves[exclusion]
    first = decl["path"].split(".")[0].lower()
    if first == "seal" and "seal.payload_sha256" in seal_paths:
        return "seal.payload_sha256"
    joined = decl["path"].lower()
    if "payload" in joined and "payload_sha256" in seal_leaves:
        return seal_leaves["payload_sha256"]
    if "receipt" in joined and "receipt_sha256" in seal_leaves:
        return seal_leaves["receipt_sha256"]
    return None


# ---------------------------------------------------------------------------
# Seal computation and tamper probe
# ---------------------------------------------------------------------------


def canonical_hash(
    obj: dict[str, Any],
    spec: dict[str, Any],
    sort_keys: bool,
    ensure_ascii: bool,
    exclusions: tuple[str, ...],
) -> tuple[str | None, Any]:
    if spec["target"] == "payload":
        payload = obj.get("payload")
        if not isinstance(payload, (dict, list)):
            return None, None
    else:
        payload = {k: v for k, v in obj.items() if k not in exclusions}
    try:
        text = json.dumps(
            payload,
            sort_keys=sort_keys,
            separators=(",", ":"),
            ensure_ascii=ensure_ascii,
        )
    except (TypeError, ValueError):
        return None, None
    return sha256_text(text), payload


def interpretations(obj: dict[str, Any], spec: dict[str, Any], seal_path: str) -> list[dict[str, Any]]:
    sort_opts = [spec["sort_keys"]] if spec["sort_keys"] is not None else [True, False]
    ascii_opts = [spec["ensure_ascii"]] if spec["ensure_ascii"] is not None else [True, False]
    if spec["exclusions"]:
        exclusion_opts = [tuple(spec["exclusions"])]
    elif spec["target"] == "payload":
        exclusion_opts = [tuple()]
    else:
        candidates: set[tuple[str, ...]] = set()
        leaf = seal_path.split(".")[-1]
        if leaf in obj:
            candidates.add((leaf,))
        if "seal" in obj:
            candidates.add(("seal",))
        if not candidates:
            return []
        exclusion_opts = sorted(candidates)
    exclusions_inferred = not spec["exclusions"] and spec["target"] != "payload"
    combos: list[dict[str, Any]] = []
    for sort_keys in sort_opts:
        for ensure_ascii in ascii_opts:
            for exclusions in exclusion_opts:
                combos.append(
                    {
                        "sort_keys": sort_keys,
                        "ensure_ascii": ensure_ascii,
                        "exclusions": exclusions,
                        "exclusions_inferred": exclusions_inferred,
                    }
                )
    return combos


def combo_label(combo: dict[str, Any]) -> str:
    return (
        f"sort_keys={combo['sort_keys']} ensure_ascii={combo['ensure_ascii']} "
        f"exclusions={list(combo['exclusions'])}"
    )


def near_variants(obj: dict[str, Any], spec: dict[str, Any], seal_path: str, base: dict[str, Any]) -> list[dict[str, Any]]:
    variants: list[dict[str, Any]] = []

    def add(combo: dict[str, Any]) -> None:
        if combo not in variants and combo != base:
            variants.append(combo)

    add({**base, "sort_keys": not base["sort_keys"]})
    add({**base, "ensure_ascii": not base["ensure_ascii"]})
    existing = {k for k in ("payload_sha256", "receipt_sha256", "receipt_payload_sha256", "seal") if k in obj}
    base_exclusions = set(base["exclusions"])
    for name in sorted(existing - base_exclusions):
        add({**base, "exclusions": tuple(sorted(base_exclusions | {name}))})
    for name in sorted(base_exclusions):
        if len(base_exclusions) > 1:
            add({**base, "exclusions": tuple(sorted(base_exclusions - {name}))})
    return variants[:12]


def mutate_scalar(value: Any) -> Any:
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, float):
        return value + 1.0
    if isinstance(value, str):
        return value + "#tamper"
    if value is None:
        return "tamper"
    return "tamper"


def mutate_first(node: Any, prefix: str = "") -> tuple[Any, str | None, Any, Any]:
    if isinstance(node, dict):
        for key in sorted(node, key=str):
            new, path, before, after = mutate_first(node[key], f"{prefix}.{key}" if prefix else str(key))
            if path is not None:
                out = dict(node)
                out[key] = new
                return out, path, before, after
        return node, None, None, None
    if isinstance(node, list):
        for idx, value in enumerate(node):
            new, path, before, after = mutate_first(value, f"{prefix}[{idx}]")
            if path is not None:
                out = list(node)
                out[idx] = new
                return out, path, before, after
        return node, None, None, None
    after = mutate_scalar(node)
    return after, prefix, node, after


def tamper_probe(
    obj: dict[str, Any],
    spec: dict[str, Any],
    combo: dict[str, Any],
    claimed: str,
) -> dict[str, Any]:
    _, payload = canonical_hash(obj, spec, combo["sort_keys"], combo["ensure_ascii"], combo["exclusions"])
    if payload is None:
        return {"performed": False, "rejected": False, "reason": "NODATA:sealed-payload-missing"}
    mutated, path, before, after = mutate_first(payload)
    if path is None:
        return {"performed": False, "rejected": False, "reason": "NODATA:sealed-payload-empty"}
    text = json.dumps(
        mutated,
        sort_keys=combo["sort_keys"],
        separators=(",", ":"),
        ensure_ascii=combo["ensure_ascii"],
    )
    recomputed = sha256_text(text)
    return {
        "performed": True,
        "mutated_path": path,
        "before": before if isinstance(before, (str, int, float, bool)) or before is None else repr(before),
        "after": after if isinstance(after, (str, int, float, bool)) or after is None else repr(after),
        "recomputed_sha256": recomputed,
        "claimed_sha256": claimed,
        "rejected": recomputed != claimed,
    }


def infer_default_seal(obj: dict[str, Any], seal_path: str) -> dict[str, Any]:
    """Best-effort hint for an undeclared seal. NEVER a verification."""
    leaf = seal_path.split(".")[-1]
    exclusion_opts: list[tuple[str, ...]] = []
    if leaf in obj:
        exclusion_opts.append((leaf,))
    if seal_path.startswith("seal.") and "seal" in obj:
        exclusion_opts.append(("seal",))
    matching: list[str] = []
    for sort_keys in (True, False):
        for ensure_ascii in (True, False):
            for exclusions in exclusion_opts:
                payload = {k: v for k, v in obj.items() if k not in exclusions}
                digest = sha256_text(
                    json.dumps(
                        payload,
                        sort_keys=sort_keys,
                        separators=(",", ":"),
                        ensure_ascii=ensure_ascii,
                    )
                )
                if digest == obj.get(seal_path):
                    matching.append(
                        f"sort_keys={sort_keys} ensure_ascii={ensure_ascii} exclusions={list(exclusions)}"
                    )
    return {
        "inferred_only": True,
        "matching": matching,
        "note": "hint only: the receipt declares no canonicalization, so this is NODATA, not a pass",
    }


def judge_seal(
    obj: dict[str, Any],
    seal: dict[str, Any],
    spec: dict[str, Any] | None,
    problems: list[dict[str, Any]],
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "path": seal["path"],
        "claimed": seal["value"],
        "canonicalization": spec["raw"] if spec else None,
        "status": "NODATA",
        "code": None,
        "detail": None,
        "tamper_probe": None,
        "immaterial_ambiguity": [],
    }
    if spec is None or not spec_is_complete(spec):
        entry["inference"] = infer_default_seal(obj, seal["path"])
    hash_alg = obj.get("hash_alg")
    if hash_alg not in (None, "sha256"):
        entry["code"] = "hash-alg-unsupported"
        entry["detail"] = f"hash_alg={hash_alg!r}"
        problems.append(nodata(entry["code"], entry["detail"]))
        return entry
    if spec is None:
        entry["code"] = "seal-without-declaration"
        entry["detail"] = "no canonicalization declaration targets this seal field"
        problems.append(nodata(entry["code"], entry["detail"]))
        return entry

    combos = interpretations(obj, spec, seal["path"])
    if not combos:
        entry["code"] = "canonicalization-target-unresolved"
        entry["detail"] = spec_summary(spec)
        problems.append(nodata(entry["code"], entry["detail"]))
        return entry

    computed: list[tuple[dict[str, Any], str, Any]] = []
    for combo in combos:
        digest, payload = canonical_hash(
            obj, spec, combo["sort_keys"], combo["ensure_ascii"], combo["exclusions"]
        )
        if digest is None:
            entry["code"] = "canonicalization-target-missing"
            entry["detail"] = f"{spec_summary(spec)} -> no payload"
            problems.append(nodata(entry["code"], entry["detail"]))
            return entry
        computed.append((combo, digest, payload))

    matches = [(combo, digest, payload) for combo, digest, payload in computed if digest == seal["value"]]
    distinct = {digest for _, digest, _ in computed}

    if matches and len(distinct) == 1:
        combo, digest, _ = matches[0]
        if combo.get("exclusions_inferred"):
            entry["code"] = "canonicalization-exclusion-undeclared"
            entry["detail"] = (
                "seal matches only when excluding undeclared field(s) "
                f"{list(combo['exclusions'])}; the declaration does not name an exclusion"
            )
            problems.append(nodata(entry["code"], entry["detail"]))
            return entry
        entry["status"] = "verified"
        entry["computed"] = digest
        if len(combos) > 1:
            entry["immaterial_ambiguity"] = [
                key for key in ("sort_keys", "ensure_ascii") if len({c[key] for c in combos}) > 1
            ]
        probe = tamper_probe(obj, spec, combo, seal["value"])
        entry["tamper_probe"] = probe
        if not probe.get("rejected"):
            entry["status"] = "failed"
            entry["code"] = "tamper-probe-not-rejected"
            entry["detail"] = probe.get("reason") or "mutated payload recomputed to the claimed seal"
            problems.append(fail(entry["code"], entry["detail"]))
        return entry

    if matches:
        entry["code"] = "canonicalization-ambiguous"
        entry["detail"] = (
            "declared spec leaves flags undetermined and only some interpretations match: "
            + "; ".join(f"{combo_label(combo)} -> {digest[:12]}..." for combo, digest, _ in matches)
        )
        problems.append(nodata(entry["code"], entry["detail"]))
        return entry

    if spec_is_complete(spec):
        base = {
            "sort_keys": spec["sort_keys"],
            "ensure_ascii": spec["ensure_ascii"],
            "exclusions": tuple(spec["exclusions"]),
        }
        for variant in near_variants(obj, spec, seal["path"], base):
            digest, _ = canonical_hash(
                obj, spec, variant["sort_keys"], variant["ensure_ascii"], variant["exclusions"]
            )
            if digest == seal["value"]:
                entry["status"] = "warn"
                entry["code"] = "canonicalization-declaration-imprecise"
                entry["detail"] = f"declared scheme does not match; near variant matches: {combo_label(variant)}"
                problems.append(warn(entry["code"], entry["detail"]))
                return entry
        entry["status"] = "failed"
        entry["code"] = "seal-mismatch"
        entry["detail"] = (
            f"claimed {seal['value'][:12]}... does not match the declared scheme "
            f"({combo_label(base)}) or any bounded near variant"
        )
        problems.append(fail(entry["code"], entry["detail"]))
        return entry

    entry["code"] = "canonicalization-incomplete-or-ambiguous"
    entry["detail"] = (
        f"no interpretation matches and the declaration is not fully determined: {spec_summary(spec)}"
    )
    problems.append(nodata(entry["code"], entry["detail"]))
    return entry


# ---------------------------------------------------------------------------
# Domain-specific declared seal schemes
# ---------------------------------------------------------------------------
#
# A handful of receipts declare their seal scheme through an exact ``schema``
# string and a fixed field layout instead of a free-text canonicalization
# string. Each verifier below:
#   * is registered for one exact schema string (never guessed from a filename);
#   * re-implements the documented scheme from the receipt's own declaration /
#     field layout (this judge never imports an emitter or a verifier);
#   * reconstructs the exact sealed text, recomputes every claimed digest and
#     requires a tamper probe to be rejected;
#   * returns typed NODATA - never PASS - for an unrecognized layout, a missing
#     field, or a seal it cannot reproduce unambiguously.

DOMAIN_SCHEMES: dict[str, dict[str, Any]] = {}


def register_domain_scheme(schema: str):
    def decorate(fn):
        DOMAIN_SCHEMES[schema] = {"schema": schema, "verify": fn}
        return fn

    return decorate


def domain_seal(
    path: str,
    claimed: Any,
    scheme: str,
    canonicalization: str,
    status: str,
    *,
    code: str | None = None,
    detail: str | None = None,
    computed: str | None = None,
    tamper: dict[str, Any] | None = None,
    checks: list[str] | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "path": path,
        "claimed": claimed,
        "canonicalization": canonicalization,
        "scheme": scheme,
        "domain": True,
        "status": status,
        "code": code,
        "detail": detail,
        "tamper_probe": tamper,
        "immaterial_ambiguity": [],
    }
    if computed is not None:
        entry["computed"] = computed
    if checks is not None:
        entry["checks"] = checks
    severity = {"failed": "FAIL", "warn": "WARN", "NODATA": "NODATA"}.get(status)
    if severity and code:
        entry["problem"] = problem(severity, code, detail or code)
    return entry


def domain_result(
    scheme: str,
    canonicalization: str,
    seals: list[dict[str, Any]],
    checks: list[str],
) -> dict[str, Any]:
    statuses = [seal["status"] for seal in seals]
    if "failed" in statuses:
        status = "failed"
    elif "warn" in statuses:
        status = "warn"
    elif statuses and all(item == "verified" for item in statuses):
        status = "verified"
    else:
        status = "NODATA"
    return {
        "scheme": scheme,
        "canonicalization": canonicalization,
        "status": status,
        "seals": seals,
        "checks": checks,
    }


def _scan_string(text: str, start: int) -> int | None:
    """Index just past the JSON string beginning at ``text[start] == '"'``."""
    if start >= len(text) or text[start] != '"':
        return None
    index = start + 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            return index + 1
        index += 1
    return None


def _skip_value(text: str, start: int) -> int | None:
    """Index just past the JSON value beginning at ``start``."""
    if start >= len(text):
        return None
    char = text[start]
    if char == '"':
        return _scan_string(text, start)
    if char in "{[":
        opening, closing = ("{", "}") if char == "{" else ("[", "]")
        depth = 0
        index = start
        while index < len(text):
            current = text[index]
            if current == '"':
                end = _scan_string(text, index)
                if end is None:
                    return None
                index = end
                continue
            if current == opening:
                depth += 1
            elif current == closing:
                depth -= 1
                if depth == 0:
                    return index + 1
            index += 1
        return None
    index = start
    while index < len(text) and text[index] not in ",}]":
        index += 1
    return index if index > start else None


def top_level_members(text: str) -> list[dict[str, Any]] | None:
    """Order-preserving spans of a JSON object's top-level members."""
    if not text or text[0] != "{":
        return None
    members: list[dict[str, Any]] = []
    index = 1
    while True:
        while index < len(text) and text[index] in " \t\r\n":
            index += 1
        if index >= len(text):
            return None
        if text[index] == "}":
            return members if index == len(text) - 1 else None
        if text[index] == ",":
            index += 1
            continue
        member_start = index
        key_end = _scan_string(text, index)
        if key_end is None:
            return None
        try:
            key = json.loads(text[index:key_end])
        except json.JSONDecodeError:
            return None
        index = key_end
        while index < len(text) and text[index] in " \t\r\n":
            index += 1
        if index >= len(text) or text[index] != ":":
            return None
        index += 1
        while index < len(text) and text[index] in " \t\r\n":
            index += 1
        value_start = index
        value_end = _skip_value(text, index)
        if value_end is None:
            return None
        members.append(
            {
                "key": key,
                "member_start": member_start,
                "value_start": value_start,
                "value_end": value_end,
            }
        )
        index = value_end


def strip_trailing_members(text: str, expected: tuple[str, ...]) -> dict[str, Any]:
    """Remove named trailing top-level members, preserving every other byte.

    ``payload`` is the remaining object text with its original member order and
    spacing. The layout is accepted only when the named members are unique, are
    the final members in the given order, and carry 64-hex string values.
    """
    result: dict[str, Any] = {"ok": False, "payload": None, "values": {}, "reason": None}
    members = top_level_members(text)
    if members is None:
        result["reason"] = "NODATA:json-text-layout-unrecognized"
        return result
    keys = [member["key"] for member in members]
    if len(set(keys)) != len(keys):
        result["reason"] = "NODATA:duplicate-top-level-member"
        return result
    if len(members) < len(expected) or tuple(keys[-len(expected):]) != expected:
        result["reason"] = "NODATA:trailing-seal-layout-unexpected:" + json.dumps(
            keys[-len(expected):] if members else []
        )
        return result
    values: dict[str, str] = {}
    for member in members[-len(expected):]:
        raw_value = text[member["value_start"]:member["value_end"]]
        try:
            value = json.loads(raw_value)
        except json.JSONDecodeError:
            result["reason"] = "NODATA:seal-value-unparseable"
            return result
        if not is_sha64(value):
            result["reason"] = f"NODATA:seal-value-not-64-hex:{member['key']}"
            return result
        values[member["key"]] = value
    prefix = text[: members[-len(expected)]["member_start"]].rstrip()
    prefix = prefix.removesuffix(",")
    result["payload"] = prefix + "}"
    result["values"] = values
    result["ok"] = True
    return result


def mutate_payload_text(text: str) -> str | None:
    """Mutate the first covered leaf of a JSON text, keeping it valid JSON."""
    index = 0
    while index < len(text):
        char = text[index]
        if char == '"':
            end = _scan_string(text, index)
            if end is None:
                return None
            probe = end
            while probe < len(text) and text[probe] in " \t\r\n":
                probe += 1
            if probe < len(text) and text[probe] == ":":
                index = probe + 1
                continue
            return text[: end - 1] + "#tamper" + text[end - 1:]
        if char.isdigit() or (
            char == "-" and index + 1 < len(text) and text[index + 1].isdigit()
        ):
            end = index + 1
            while end < len(text) and text[end] in "0123456789.eE+-":
                end += 1
            token = text[index:end]
            replacement = token + "1" if any(c in token for c in ".eE") else str(int(token) + 1)
            return text[:index] + replacement + text[end:]
        if text.startswith("true", index):
            return text[:index] + "false" + text[index + 4:]
        if text.startswith("false", index):
            return text[:index] + "true" + text[index + 5:]
        index += 1
    return None


def text_chain_tamper(payload: str, claimed: dict[str, str], digests) -> dict[str, Any]:
    """Mutate the sealed text and require every claimed digest to change."""
    mutated = mutate_payload_text(payload)
    if mutated is None:
        return {"performed": False, "rejected": False, "reason": "NODATA:no-mutable-leaf"}
    recomputed = {name: digest(mutated) for name, digest in digests.items()}
    return {
        "performed": True,
        "basis": "text-level mutation of the first covered leaf",
        "claimed_sha256": claimed,
        "recomputed_sha256": recomputed,
        "rejected": all(recomputed[name] != value for name, value in claimed.items()),
    }


def _domain_seals_for_absent_layout(
    obj: dict[str, Any],
    paths: tuple[str, ...],
    scheme: str,
    canonicalization: str,
    reason: str,
    checks: list[str],
) -> dict[str, Any]:
    seals = [
        domain_seal(
            path,
            obj.get(path),
            scheme,
            canonicalization,
            "NODATA",
            code="domain-layout-unrecognized",
            detail=reason,
            checks=checks,
        )
        for path in paths
    ]
    return domain_result(scheme, canonicalization, seals, checks)


# --- workspace_eval: WEVAL1 row + input digests -----------------------------


def _workspace_eval_row(obj: dict[str, Any], status: str) -> str | None:
    triage = obj.get("triage")
    if not isinstance(triage, dict):
        return None
    counts = ("labelled", "positives", "proposed", "true_positives", "false_positives",
              "false_negatives", "unlabelled")
    for name in counts:
        value = obj.get(name)
        if not isinstance(value, int) or isinstance(value, bool):
            return None
    numbers = ("precision", "recall", "cp95_lower", "precision_floor")
    for name in numbers:
        value = obj.get(name)
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            return None
    for name in ("label", "recall_state", "verdict"):
        if not isinstance(obj.get(name), str):
            return None
    triage_state = obj.get("triage_state", triage.get("state"))
    if not isinstance(triage_state, str):
        return None
    triage_counts = []
    for name in ("proposed", "promoted", "suppressed", "unreceipted"):
        value = triage.get(name)
        if not isinstance(value, int) or isinstance(value, bool):
            return None
        triage_counts.append(value)
    return (
        f"label={obj['label']};labelled={obj['labelled']};positives={obj['positives']}"
        f";proposed={obj['proposed']};tp={obj['true_positives']};fp={obj['false_positives']}"
        f";fn={obj['false_negatives']};unlabelled={obj['unlabelled']}"
        f";precision={float(obj['precision']):.6f};recall={float(obj['recall']):.6f}"
        f";recall_state={obj['recall_state']};cp95_lower={float(obj['cp95_lower']):.6f}"
        f";floor={float(obj['precision_floor']):.6f}"
        f";triage_proposed={triage_counts[0]};triage_promoted={triage_counts[1]}"
        f";triage_suppressed={triage_counts[2]};triage_unreceipted={triage_counts[3]}"
        f";triage_state={triage_state};status={status};verdict={obj['verdict']}"
    )


def _workspace_eval_frame(row: str, labelled_sha: str, proposed_sha: str) -> str:
    return (
        "WEVAL1\n"
        + row
        + "\nlabelled_sha256="
        + labelled_sha
        + "\nproposed_sha256="
        + proposed_sha
        + "\n"
    )


@register_domain_scheme("cyber.workspace_eval.receipt.v1")
def verify_workspace_eval(obj: dict[str, Any], raw_text: str) -> dict[str, Any]:
    scheme = "workspace_eval-WEVAL1-row+input-digests"
    canonicalization = (
        "sha256('WEVAL1\\n' || row || '\\nlabelled_sha256=' || labelled_sha256 || "
        "'\\nproposed_sha256=' || proposed_sha256 || '\\n'); row is re-derived from the "
        "receipt fields with %.6f fixed formatting and the status token read from row"
    )
    checks: list[str] = []
    claimed = obj.get("receipt_sha256")
    if not is_sha64(claimed):
        seals = [
            domain_seal(
                "receipt_sha256",
                claimed,
                scheme,
                canonicalization,
                "NODATA",
                code="domain-seal-absent",
                detail="receipt_sha256 missing or not 64 lowercase hex",
                checks=checks,
            )
        ]
        return domain_result(scheme, canonicalization, seals, checks)
    row = obj.get("row")
    labelled_sha = obj.get("labelled_sha256")
    proposed_sha = obj.get("proposed_sha256")
    if not (isinstance(row, str) and row and is_sha64(labelled_sha) and is_sha64(proposed_sha)):
        return _domain_seals_for_absent_layout(
            obj,
            ("receipt_sha256",),
            scheme,
            canonicalization,
            "row, labelled_sha256 or proposed_sha256 missing/malformed",
            checks,
        )
    match = re.search(r";status=([^;]*);verdict=(.*)$", row)
    if not match:
        return _domain_seals_for_absent_layout(
            obj,
            ("receipt_sha256",),
            scheme,
            canonicalization,
            "sealed row has no ;status=...;verdict=... tail to anchor the status field",
            checks,
        )
    status_token = match.group(1)
    rebuilt = _workspace_eval_row(obj, status_token)
    if rebuilt is None:
        return _domain_seals_for_absent_layout(
            obj,
            ("receipt_sha256",),
            scheme,
            canonicalization,
            "receipt fields needed to re-derive row are missing or mistyped",
            checks,
        )
    if rebuilt != row:
        first_diff = next(
            (i for i, (a, b) in enumerate(zip(rebuilt, row)) if a != b),
            min(len(rebuilt), len(row)),
        )
        seals = [
            domain_seal(
                "receipt_sha256",
                claimed,
                scheme,
                canonicalization,
                "failed",
                code="domain-row-fields-inconsistent",
                detail=(
                    "sealed row disagrees with the receipt fields at offset "
                    f"{first_diff}: row={row[first_diff:first_diff + 40]!r} "
                    f"fields={rebuilt[first_diff:first_diff + 40]!r}"
                ),
                checks=checks,
            )
        ]
        return domain_result(scheme, canonicalization, seals, checks)
    checks.append("row re-derived from fields equals the sealed row")
    framed = _workspace_eval_frame(row, labelled_sha, proposed_sha)
    computed = sha256_text(framed)
    if computed != claimed:
        seals = [
            domain_seal(
                "receipt_sha256",
                claimed,
                scheme,
                canonicalization,
                "failed",
                code="domain-seal-mismatch",
                detail=f"claimed {claimed[:12]}... recomputed {computed[:12]}...",
                computed=computed,
                checks=checks,
            )
        ]
        return domain_result(scheme, canonicalization, seals, checks)
    checks.append("WEVAL1 framing digest matches receipt_sha256")
    triage = obj["triage"]
    invariants: list[str] = []
    if obj["positives"] > obj["labelled"]:
        invariants.append("positives > labelled")
    if triage["promoted"] + triage["suppressed"] != triage["proposed"]:
        invariants.append("triage promoted+suppressed != proposed")
    if status_token == "OK" and obj["true_positives"] + obj["false_positives"] != obj["proposed"]:
        invariants.append("tp+fp != proposed for status OK")
    if invariants:
        seals = [
            domain_seal(
                "receipt_sha256",
                claimed,
                scheme,
                canonicalization,
                "failed",
                code="domain-structural-invariant-violated",
                detail="; ".join(invariants),
                computed=computed,
                checks=checks,
            )
        ]
        return domain_result(scheme, canonicalization, seals, checks)
    checks.append("triage/positives arithmetic invariants hold")
    mutated = copy.deepcopy(obj)
    mutated["labelled"] = obj["labelled"] + 1
    mutated_row = _workspace_eval_row(mutated, status_token)
    probe: dict[str, Any]
    if mutated_row is None:
        probe = {"performed": False, "rejected": False, "reason": "NODATA:mutated-row-unbuildable"}
    else:
        mutated_digest = sha256_text(_workspace_eval_frame(mutated_row, labelled_sha, proposed_sha))
        probe = {
            "performed": True,
            "basis": "field-level mutation of labelled (+1), row re-derived",
            "claimed_sha256": claimed,
            "recomputed_sha256": mutated_digest,
            "rejected": mutated_digest != claimed,
        }
    if not probe.get("rejected"):
        seals = [
            domain_seal(
                "receipt_sha256",
                claimed,
                scheme,
                canonicalization,
                "failed",
                code="tamper-probe-not-rejected",
                detail=probe.get("reason") or "mutated row recomputed to the claimed seal",
                computed=computed,
                tamper=probe,
                checks=checks,
            )
        ]
        return domain_result(scheme, canonicalization, seals, checks)
    seals = [
        domain_seal(
            "receipt_sha256",
            claimed,
            scheme,
            canonicalization,
            "verified",
            computed=computed,
            tamper=probe,
            checks=checks,
        )
    ]
    return domain_result(scheme, canonicalization, seals, checks)


# --- crossed_variance: payload + receipt chain ------------------------------


def _reserialized_payload(obj: dict[str, Any], excluded: tuple[str, ...]) -> str | None:
    payload = {k: v for k, v in obj.items() if k not in excluded}
    try:
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return None


def _judge_text_chain(
    obj: dict[str, Any],
    raw_text: str,
    *,
    scheme: str,
    canonicalization: str,
    trailing: tuple[str, ...],
    chain: bool,
) -> dict[str, Any]:
    """Shared judge for original-order trailing-seal receipts.

    The sealed payload is the receipt text minus the named trailing members, so
    the exact bytes the producer hashed are reconstructed without re-formatting
    numbers. ``chain`` adds the crossed_variance receipt rule
    ``sha256(schema + '|' + payload_sha256 + '|' + payload)``.
    """
    checks: list[str] = []
    stripped = strip_trailing_members(raw_text.strip(), trailing)
    if not stripped["ok"]:
        return _domain_seals_for_absent_layout(
            obj, trailing, scheme, canonicalization, stripped["reason"], checks
        )
    payload: str = stripped["payload"]
    values: dict[str, str] = stripped["values"]
    checks.append("trailing seal members are unique and in the declared order")
    digests = {"payload_sha256": sha256_text} if chain else {}
    if chain:
        schema_value = obj.get("schema", "")
        payload_claimed = values["payload_sha256"]

        def receipt_chain(text: str) -> str:
            return sha256_text(f"{schema_value}|{payload_claimed}|{text}")

        digests["receipt_sha256"] = receipt_chain
    else:
        digests["receipt_sha256"] = sha256_text
    recomputed = {name: digest(payload) for name, digest in digests.items()}
    mismatched = [name for name, digest in recomputed.items() if digest != values[name]]
    if mismatched:
        # Near variant: the object content may be intact while the stored text
        # is not the canonical serialization (reformatted/re-indented). A match
        # there is WARN, never PASS.
        reserialized = _reserialized_payload(obj, trailing)
        variant_recomputed = (
            {name: digest(reserialized) for name, digest in digests.items()}
            if reserialized is not None
            else {}
        )
        if reserialized is not None and all(
            variant_recomputed[name] == values[name] for name in digests
        ):
            seals = [
                domain_seal(
                    name,
                    values[name],
                    scheme,
                    canonicalization,
                    "warn",
                    code="domain-payload-reformatted",
                    detail=(
                        "stored text is not the canonical payload, but compact "
                        "re-serialization of the parsed object matches every seal"
                    ),
                    computed=variant_recomputed[name],
                    checks=checks,
                )
                for name in trailing
            ]
            return domain_result(scheme, canonicalization, seals, checks)
        seals = [
            domain_seal(
                name,
                values[name],
                scheme,
                canonicalization,
                "failed",
                code="domain-seal-mismatch",
                detail=(
                    f"claimed {values[name][:12]}... recomputed "
                    f"{recomputed.get(name, 'n/a')[:12]}..."
                ),
                computed=recomputed.get(name),
                checks=checks,
            )
            for name in trailing
        ]
        return domain_result(scheme, canonicalization, seals, checks)
    checks.append("every claimed digest matches the reconstructed payload")
    reserialized = _reserialized_payload(obj, trailing)
    reproducible = reserialized == payload
    checks.append(
        "parsed object re-serializes to the stored payload"
        if reproducible
        else "parsed object does NOT re-serialize to the stored payload (number formatting)"
    )
    probe = text_chain_tamper(payload, {name: values[name] for name in trailing}, digests)
    if not probe.get("rejected"):
        seals = [
            domain_seal(
                name,
                values[name],
                scheme,
                canonicalization,
                "failed",
                code="tamper-probe-not-rejected",
                detail=probe.get("reason") or "mutated payload recomputed to the claimed seal",
                computed=recomputed[name],
                tamper=probe,
                checks=checks,
            )
            for name in trailing
        ]
        return domain_result(scheme, canonicalization, seals, checks)
    if not reproducible:
        seals = [
            domain_seal(
                name,
                values[name],
                scheme,
                canonicalization,
                "warn",
                code="domain-payload-not-reproducible",
                detail=(
                    "seal chain verifies over the stored text, but the parsed object "
                    "re-serializes differently; payload cannot be independently re-derived"
                ),
                computed=recomputed[name],
                tamper=probe,
                checks=checks,
            )
            for name in trailing
        ]
        return domain_result(scheme, canonicalization, seals, checks)
    seals = [
        domain_seal(
            name,
            values[name],
            scheme,
            canonicalization,
            "verified",
            computed=recomputed[name],
            tamper=probe,
            checks=checks,
        )
        for name in trailing
    ]
    return domain_result(scheme, canonicalization, seals, checks)


@register_domain_scheme("cyber.crossed_variance.receipt.v1")
def verify_crossed_variance(obj: dict[str, Any], raw_text: str) -> dict[str, Any]:
    return _judge_text_chain(
        obj,
        raw_text,
        scheme="crossed_variance-payload+receipt-chain",
        canonicalization=(
            "payload = original-order compact JSON text minus the trailing payload_sha256 "
            "and receipt_sha256 members; payload_sha256 = sha256(payload); receipt_sha256 = "
            "sha256(schema + '|' + payload_sha256 + '|' + payload)"
        ),
        trailing=("payload_sha256", "receipt_sha256"),
        chain=True,
    )


@register_domain_scheme("cyber.link_prediction.receipt.v1")
def verify_link_prediction(obj: dict[str, Any], raw_text: str) -> dict[str, Any]:
    return _judge_text_chain(
        obj,
        raw_text,
        scheme="link_prediction_eval-trailing-receipt-seal",
        canonicalization=(
            "payload = original-order compact JSON text minus the trailing receipt_sha256 "
            "member; receipt_sha256 = sha256(payload)"
        ),
        trailing=("receipt_sha256",),
        chain=False,
    )


# --- plan40_manifest_honoring_static: original-order trailing seal ----------


@register_domain_scheme("cyber.plan40.manifest_honoring_static.v1")
def verify_plan40_manifest_honoring_static(
    obj: dict[str, Any], raw_text: str
) -> dict[str, Any]:
    scheme = "plan40-manifest-honoring-original-order-trailing-seal"
    canonicalization = (
        "sha256(json.dumps(receipt without receipt_sha256, separators=(',',':'), "
        "ensure_ascii=False, insertion order))"
    )
    checks: list[str] = []
    claimed = obj.get("receipt_sha256")
    if not is_sha64(claimed):
        seals = [
            domain_seal(
                "receipt_sha256",
                claimed,
                scheme,
                canonicalization,
                "NODATA",
                code="domain-seal-absent",
                detail="receipt_sha256 missing or not 64 lowercase hex",
                checks=checks,
            )
        ]
        return domain_result(scheme, canonicalization, seals, checks)
    body_obj = {k: v for k, v in obj.items() if k != "receipt_sha256"}
    try:
        body = json.dumps(body_obj, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        return _domain_seals_for_absent_layout(
            obj, ("receipt_sha256",), scheme, canonicalization, f"unserializable: {exc}", checks
        )
    computed = sha256_text(body)
    if computed != claimed:
        seals = [
            domain_seal(
                "receipt_sha256",
                claimed,
                scheme,
                canonicalization,
                "failed",
                code="domain-seal-mismatch",
                detail=f"claimed {claimed[:12]}... recomputed {computed[:12]}...",
                computed=computed,
                checks=checks,
            )
        ]
        return domain_result(scheme, canonicalization, seals, checks)
    checks.append("original-order compact body digest matches receipt_sha256")
    expected_text = body[:-1] + ',"receipt_sha256":"' + claimed + '"}'
    checks.append(
        "file text equals the sealed emission"
        if raw_text.strip() == expected_text
        else "file text differs from the sealed emission (formatting only; seal still holds)"
    )
    mutated, path, before, after = mutate_first(body_obj)
    mutated_text = json.dumps(mutated, separators=(",", ":"), ensure_ascii=False)
    mutated_digest = sha256_text(mutated_text)
    probe = {
        "performed": path is not None,
        "mutated_path": path,
        "before": before if isinstance(before, (str, int, float, bool)) or before is None else repr(before),
        "after": after if isinstance(after, (str, int, float, bool)) or after is None else repr(after),
        "claimed_sha256": claimed,
        "recomputed_sha256": mutated_digest,
        "rejected": path is not None and mutated_digest != claimed,
    }
    if not probe["rejected"]:
        seals = [
            domain_seal(
                "receipt_sha256",
                claimed,
                scheme,
                canonicalization,
                "failed",
                code="tamper-probe-not-rejected",
                detail="mutated body recomputed to the claimed seal",
                computed=computed,
                tamper=probe,
                checks=checks,
            )
        ]
        return domain_result(scheme, canonicalization, seals, checks)
    seals = [
        domain_seal(
            "receipt_sha256",
            claimed,
            scheme,
            canonicalization,
            "verified",
            computed=computed,
            tamper=probe,
            checks=checks,
        )
    ]
    return domain_result(scheme, canonicalization, seals, checks)


def run_domain_scheme(obj: dict[str, Any], raw_text: str) -> dict[str, Any] | None:
    """Run the registered domain verifier for this receipt's exact schema."""
    schema = obj.get("schema")
    if not isinstance(schema, str) or schema not in DOMAIN_SCHEMES:
        return None
    registration = DOMAIN_SCHEMES[schema]
    try:
        result = registration["verify"](obj, raw_text)
    except Exception as exc:  # noqa: BLE001 - a domain verifier must never crash the judge
        reason = f"NODATA:domain-verifier-error:{type(exc).__name__}:{exc}"
        seals = [
            domain_seal(
                "receipt_sha256",
                obj.get("receipt_sha256"),
                "unregistered",
                "n/a",
                "NODATA",
                code="domain-verifier-error",
                detail=reason,
            )
        ]
        result = domain_result("unregistered", "n/a", seals, [])
    summary = [
        {
            "scheme": result["scheme"],
            "schema": schema,
            "status": result["status"],
            "canonicalization": result["canonicalization"],
            "checks": result["checks"],
            "seals": {seal["path"]: seal["status"] for seal in result["seals"]},
        }
    ]
    return {
        "schema": schema,
        "results": [result],
        "summary": summary,
        "seals": {seal["path"]: seal for seal in result["seals"]},
    }


# ---------------------------------------------------------------------------
# Producer/judge metadata
# ---------------------------------------------------------------------------

PLANE_PAIRS = (
    ("producer_plane", "judge_plane"),
    ("producer", "judge"),
    ("emitter", "verifier"),
    ("emitted_by", "verified_by"),
)
JUDGE_SELF_NAMES = ("receipt_judge", "cyber_llama_receipt_judge", "verify_receipts")


def check_producer_judge(obj: dict[str, Any], problems: list[dict[str, Any]]) -> dict[str, Any]:
    anchors: list[dict[str, Any]] = []
    present = False
    for left, right in PLANE_PAIRS:
        if left not in obj or right not in obj:
            continue
        a, b = obj.get(left), obj.get(right)
        if not (nonempty_str(a) and nonempty_str(b)):
            continue
        present = True
        if a.strip().lower() == b.strip().lower():
            problems.append(fail("producer-equals-judge", f"{left}=={right}=={a!r}"))
        else:
            anchors.append({left: a, right: b})
    for key in ("producer", "emitter", "emitted_by"):
        value = obj.get(key)
        if isinstance(value, str) and any(name in value.lower() for name in JUDGE_SELF_NAMES):
            problems.append(fail("judge-named-as-producer", f"{key}={value!r}"))
    if not present:
        problems.append(
            warn("producer-judge-metadata-absent", "no producer/judge (or plane) pair in the receipt")
        )
    return {"metadata_present": present, "anchors": anchors}


# ---------------------------------------------------------------------------
# Path + hash bindings
# ---------------------------------------------------------------------------


def looks_like_path(value: str) -> bool:
    if "/" in value or value.startswith((".", "~")):
        return True
    return value.endswith(
        (
            ".cpp", ".hpp", ".h", ".cc", ".json", ".jsonl", ".sh", ".py", ".md", ".toml",
            ".so", ".gguf", ".log", ".tsv", ".inc", ".db", ".txt", ".out", ".pid",
        )
    )


def related_keys(path_key: str, hash_key: str) -> bool:
    if path_key == "path" and hash_key in ("sha256", "file_sha256", "sha256_after"):
        return True
    base = re.sub(r"_(path|file)$", "", path_key)
    hbase = re.sub(r"_(sha256|sha)$", "", hash_key)
    return bool(base) and base == hbase


def binding_confidence(node: dict[str, Any], path_key: str, hash_key: str, context: str) -> str:
    """High confidence means the hash clearly names file content."""
    if hash_key != "sha256":
        return "high"
    if "bytes" in node or "size" in node:
        return "high"
    if "recomputed" in context.lower():
        return "high"
    return "ambiguous"


def collect_bindings(obj: dict[str, Any]) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(path_value: str, claimed: str, context: str, confidence: str = "high") -> None:
        path_value = path_value.strip()
        if not path_value or not is_sha64(claimed):
            return
        key = (path_value, claimed)
        if key in seen:
            return
        seen.add(key)
        found.append(
            {
                "path": path_value,
                "claimed_sha256": claimed,
                "context": context,
                "confidence": confidence,
            }
        )

    def walk(node: Any, context: str) -> None:
        if isinstance(node, dict):
            path_items = [
                (k, v) for k, v in node.items() if isinstance(v, str) and k in PATH_KEYS and v.strip()
            ]
            hash_items = [
                (k, v)
                for k, v in node.items()
                if isinstance(v, str) and is_sha64(v) and k.lower().endswith(("sha256", "sha", "seal"))
            ]
            for path_key, path_value in path_items:
                for hash_key, claimed in hash_items:
                    generic = path_key == "path" and hash_key == "sha256" and len(hash_items) == 1
                    if related_keys(path_key, hash_key) or generic:
                        add(
                            path_value,
                            claimed,
                            f"{context}.{path_key}~{hash_key}",
                            binding_confidence(node, path_key, hash_key, context),
                        )

            hex_values = [(k, v) for k, v in node.items() if isinstance(v, str) and is_sha64(v)]
            if hex_values and all(looks_like_path(k) for k, _ in hex_values):
                for key, claimed in hex_values:
                    add(key, claimed, context, "high")

            for key, value in node.items():
                if isinstance(value, dict) and looks_like_path(str(key)):
                    for hash_key in ("sha256", "sha256_after", "file_sha256", "seal"):
                        if is_sha64(value.get(hash_key)):
                            confidence = "high" if ("bytes" in value or "size" in value) else "ambiguous"
                            if hash_key != "sha256":
                                confidence = "high"
                            add(str(key), value[hash_key], f"{context}.{key}.{hash_key}", confidence)
                walk(value, f"{context}.{key}" if context else str(key))
        elif isinstance(node, list):
            for idx, value in enumerate(node):
                walk(value, f"{context}[{idx}]")

    walk(obj, "")
    return found


def verify_bindings(
    repo: Path,
    bindings: list[dict[str, str]],
    cache: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    result: dict[str, Any] = {"discovered": len(bindings), "verified": [], "drift": [], "nodata": []}
    for binding in bindings:
        path_value = binding["path"]
        if path_value.startswith(("http://", "https://")):
            result["nodata"].append({**binding, "reason": "NODATA:external-url"})
            continue
        candidate = Path(os.path.expanduser(path_value))
        if not candidate.is_absolute():
            candidate = repo / candidate
        try:
            resolved = candidate.resolve()
        except OSError:
            resolved = candidate
        key = str(resolved)
        if key not in cache:
            if not resolved.exists():
                cache[key] = {"state": "nodata", "reason": "NODATA:path-absent"}
            elif not resolved.is_file():
                cache[key] = {"state": "nodata", "reason": "NODATA:not-a-regular-file"}
            else:
                try:
                    size = resolved.stat().st_size
                except OSError as exc:
                    cache[key] = {"state": "nodata", "reason": f"NODATA:stat-failed:{exc}"}
                else:
                    if size > MAX_HASH_BYTES:
                        cache[key] = {
                            "state": "nodata",
                            "reason": f"NODATA:file-too-large:{size}>{MAX_HASH_BYTES}",
                        }
                    else:
                        digest = hashlib.sha256()
                        try:
                            with resolved.open("rb") as handle:
                                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                                    digest.update(chunk)
                        except OSError as exc:
                            cache[key] = {"state": "nodata", "reason": f"NODATA:read-failed:{exc}"}
                        else:
                            cache[key] = {"state": "hash", "sha256": digest.hexdigest()}
        outcome = cache[key]
        if outcome["state"] == "nodata":
            result["nodata"].append({**binding, "reason": outcome["reason"]})
        elif outcome["sha256"] == binding["claimed_sha256"]:
            result["verified"].append({**binding, "observed_sha256": outcome["sha256"]})
        else:
            result["drift"].append(
                {**binding, "observed_sha256": outcome["sha256"], "reason": "WARN:source-hash-drift"}
            )
    result["drift_high_confidence"] = sum(1 for item in result["drift"] if item.get("confidence") == "high")
    result["drift_ambiguous"] = sum(1 for item in result["drift"] if item.get("confidence") != "high")
    return result


# ---------------------------------------------------------------------------
# Per-receipt judge
# ---------------------------------------------------------------------------


def judge_receipt(
    path: Path,
    repo: Path,
    cache: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    try:
        rel = path.resolve().relative_to(repo).as_posix()
    except ValueError:
        rel = path.resolve().as_posix()
    entry: dict[str, Any] = {
        "path": rel,
        "status": "NODATA",
        "schema": None,
        "seals": [],
        "declarations": [],
        "domain_schemes": [],
        "producer_judge": {"metadata_present": False, "anchors": []},
        "bindings": {"discovered": 0, "verified": [], "drift": [], "nodata": []},
        "problems": [],
    }
    problems: list[dict[str, Any]] = entry["problems"]

    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        problems.append(fail("file-read-failed", str(exc)))
        entry["status"] = "FAIL"
        return entry
    try:
        obj = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        problems.append(fail("invalid-json", str(exc)))
        entry["status"] = "FAIL"
        return entry
    if not isinstance(obj, dict):
        problems.append(fail("non-object-receipt", type(obj).__name__))
        entry["status"] = "FAIL"
        return entry

    entry["schema"] = obj.get("schema") if isinstance(obj.get("schema"), str) else None
    duplicate = detect_duplicate_keys(raw_text)
    if duplicate:
        problems.append(nodata("duplicate-json-keys", f"duplicate object key {duplicate!r}: parse is lossy"))

    # Typed NODATA discipline on string claims.
    def walk_strings(value: Any, prefix: str = ""):
        if isinstance(value, str):
            yield prefix, value
        elif isinstance(value, dict):
            for key, child in value.items():
                yield from walk_strings(child, f"{prefix}.{key}" if prefix else str(key))
        elif isinstance(value, list):
            for idx, child in enumerate(value):
                yield from walk_strings(child, f"{prefix}[{idx}]")

    for field_path, value in walk_strings(obj):
        detail = check_typed_nodata(value)
        if detail:
            # A bare top-level status/verdict is a hard typed-absence
            # violation. Nested bare enum values are flagged for review, not
            # failed: the reason may live in a sibling field.
            if field_path in ("status", "verdict"):
                problems.append(fail("nodata-not-typed", f"{field_path}: {detail}"))
            else:
                problems.append(warn("nodata-untyped-nested", f"{field_path}: {detail}"))

    if "timestamp_utc" in obj and isinstance(obj["timestamp_utc"], str):
        if not TIMESTAMP_RE.match(obj["timestamp_utc"]):
            problems.append(warn("timestamp-not-utc-z", f"timestamp_utc={obj['timestamp_utc']!r}"))

    # Declarations and seals.
    declarations = discover_declarations(obj)
    seals = discover_seals(obj)
    domain = run_domain_scheme(obj, raw_text)
    entry["domain_schemes"] = domain["summary"] if domain else []
    domain_seals = domain["seals"] if domain else {}
    entry["declarations"] = [
        {
            "path": decl["path"],
            "raw": decl["text"],
            "spec": spec_summary(decl["spec"]),
            "complete": spec_is_complete(decl["spec"]),
        }
        for decl in declarations
    ]

    mapped: dict[str, list[dict[str, Any]]] = {}
    for decl in declarations:
        target = map_declaration(decl, seals)
        if target is None:
            # A declaration that names no seal in this receipt is itself NODATA
            # evidence, not a pass.
            problems.append(
                nodata(
                    "declaration-without-seal-target",
                    f"{decl['path']}: {decl['text'][:120]!r}",
                )
            )
            continue
        mapped.setdefault(target, []).append(decl)

    handled_seals: set[str] = set()
    for seal in seals:
        handled_seals.add(seal["path"])
        dom = domain_seals.get(seal["path"])
        if dom is not None and dom["status"] != "NODATA":
            entry["seals"].append(dom)
            if dom.get("problem"):
                problems.append(dom["problem"])
            continue
        decls = mapped.get(seal["path"], [])
        complete = [decl for decl in decls if spec_is_complete(decl["spec"])]
        distinct_complete = {spec_key(decl["spec"]) for decl in complete}
        distinct_all = {spec_key(decl["spec"]) for decl in decls}
        if len(distinct_all) > 1:
            problems.append(
                warn(
                    "declaration-conflict",
                    f"{seal['path']}: {len(distinct_all)} distinct declarations",
                )
            )
        if len(distinct_complete) > 1:
            # Conflicting complete declarations: refuse to pick one.
            spec = None
        elif complete:
            spec = complete[0]["spec"]
        else:
            spec = decls[0]["spec"] if decls else None
        generic_problems: list[dict[str, Any]] = []
        generic_entry = judge_seal(obj, seal, spec, generic_problems)
        if dom is not None and generic_entry["status"] == "NODATA":
            # The domain reason is more specific than the generic one; keep the
            # domain NODATA rather than a second, vaguer NODATA.
            entry["seals"].append(dom)
            if dom.get("problem"):
                problems.append(dom["problem"])
        else:
            entry["seals"].append(generic_entry)
            problems.extend(generic_problems)

    for seal_path, dom in domain_seals.items():
        if seal_path in handled_seals:
            continue
        entry["seals"].append(dom)
        if dom.get("problem"):
            problems.append(dom["problem"])

    entry["producer_judge"] = check_producer_judge(obj, problems)

    # Source/artifact bindings.
    bindings = collect_bindings(obj)
    entry["bindings"] = verify_bindings(repo, bindings, cache)
    if entry["bindings"]["drift"]:
        problems.append(
            warn(
                "source-hash-drift",
                f"{len(entry['bindings']['drift'])} bound file(s) no longer match their recorded sha256",
            )
        )

    # Producer seal claims vs independent recomputation.
    seal_verification = obj.get("seal_verification")
    if isinstance(seal_verification, dict):
        claims = {
            "payload_sha256_verified": "payload_sha256_verified",
            "tamper_rejected": "tamper_rejected",
        }
        verified = [s for s in entry["seals"] if s["status"] == "verified"]
        probe_rejected = [
            s["tamper_probe"]["rejected"]
            for s in entry["seals"]
            if isinstance(s.get("tamper_probe"), dict) and s["tamper_probe"].get("performed")
        ]
        for claim_key, _ in claims.items():
            claim = seal_verification.get(claim_key)
            if claim is True and claim_key == "payload_sha256_verified" and not verified:
                problems.append(fail("producer-seal-claim-false", "seal_verification claims payload verified; independent recomputation did not verify"))
            if claim is True and claim_key == "tamper_rejected" and probe_rejected and not all(probe_rejected):
                problems.append(fail("producer-seal-claim-false", "seal_verification claims tamper rejected; independent probe was not rejected"))
            if claim is False and claim_key == "payload_sha256_verified" and verified:
                problems.append(warn("producer-seal-claim-conservative", "seal_verification says payload unverified; independent recomputation verified it"))

    # A mixed file with at least one verified seal but another NODATA seal is
    # partial, never a full pass.
    seal_statuses = [s["status"] for s in entry["seals"]]
    if "verified" in seal_statuses and "NODATA" in seal_statuses:
        problems.append(warn("seal-unverifiable", "at least one seal is NODATA while another verifies"))

    severities = {p["severity"] for p in problems}
    anchored = any(status in ("verified", "warn") for status in seal_statuses)
    if "FAIL" in severities:
        entry["status"] = "FAIL"
    elif not anchored:
        entry["status"] = "NODATA"
    elif "WARN" in severities or "warn" in seal_statuses:
        entry["status"] = "WARN"
    else:
        entry["status"] = "PASS"
    return entry


# ---------------------------------------------------------------------------
# JSONL row judge delegation
# ---------------------------------------------------------------------------


def run_jsonl_judge(repo: Path) -> dict[str, Any]:
    judge = Path(__file__).resolve().with_name(JSONL_JUDGE_NAME)
    if not judge.is_file():
        return {"status": "NODATA:jsonl-judge-missing", "judge": JSONL_JUDGE_NAME}
    try:
        proc = subprocess.run(
            [sys.executable, str(judge), "--repo", str(repo), "--no-report"],
            capture_output=True,
            text=True,
            timeout=900,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": f"NODATA:jsonl-judge-failed:{exc}", "judge": JSONL_JUDGE_NAME}
    counts: dict[str, int] = {}
    verdict = None
    files: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        if line.startswith("COUNTS:"):
            for key, value in re.findall(r"(\w+)=(\d+)", line):
                counts[key] = int(value)
        elif line.startswith("VERDICT:"):
            verdict = line.split(":", 1)[1].strip()
        elif re.match(r"^reports/.*: rows=", line):
            row: dict[str, Any] = {"line": line}
            match = re.match(r"^(\S+): rows=(\d+) verified=(\d+) unverifiable=(\d+) failed=(\d+)", line)
            if match:
                row = {
                    "path": match.group(1),
                    "rows": int(match.group(2)),
                    "verified": int(match.group(3)),
                    "unverifiable": int(match.group(4)),
                    "failed": int(match.group(5)),
                }
            files.append(row)
    return {
        "judge": JSONL_JUDGE_NAME,
        "exit_code": proc.returncode,
        "verdict": verdict or "NODATA:no-verdict-line",
        "counts": counts,
        "files": files,
        "stderr_tail": proc.stderr.splitlines()[-5:],
    }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


def nodata_audit_class(code: str | None) -> str:
    """Group a NODATA seal reason by what would be needed to settle it."""
    if code == "seal-without-declaration":
        return "undeclared"
    if code in (
        "canonicalization-incomplete-or-ambiguous",
        "canonicalization-ambiguous",
        "canonicalization-exclusion-undeclared",
        "canonicalization-target-unresolved",
        "canonicalization-target-missing",
        "declaration-conflict",
    ):
        return "ambiguous-declaration"
    if code and code.startswith("domain-"):
        return "domain-scheme-unverifiable"
    if code in ("duplicate-json-keys",):
        return "lossy-parse"
    return "other"


def summarize_domain_transitions(
    entries: list[dict[str, Any]], prior_report: dict[str, Any]
) -> dict[str, Any]:
    """Before/after seal status per domain scheme, matched by file path.

    Only files that appear in both reports contribute, so unrelated receipt
    churn between the two snapshots cannot change a scheme's counts.
    """
    prior: dict[str, dict[str, Any]] = {}
    for file_entry in prior_report.get("files", []):
        if isinstance(file_entry, dict) and isinstance(file_entry.get("path"), str):
            prior[file_entry["path"]] = {
                str(seal.get("path")): seal.get("status")
                for seal in file_entry.get("seals", [])
                if isinstance(seal, dict)
            }
    summary: dict[str, dict[str, Any]] = {}
    for entry in entries:
        for scheme in entry.get("domain_schemes", []):
            bucket = summary.setdefault(
                scheme["scheme"],
                {"files": 0, "seals": 0, "before": {}, "after": {}},
            )
            bucket["files"] += 1
            prior_seals = prior.get(entry["path"], {})
            for seal_path, after_status in scheme["seals"].items():
                before_status = prior_seals.get(seal_path, "not-in-prior-report")
                bucket["seals"] += 1
                bucket["before"][before_status] = bucket["before"].get(before_status, 0) + 1
                bucket["after"][after_status] = bucket["after"].get(after_status, 0) + 1
    return summary


def make_report(
    repo: Path,
    entries: list[dict[str, Any]],
    excluded: list[str],
    jsonl_summary: dict[str, Any],
    generated_at: str,
) -> dict[str, Any]:
    status_counts = {"PASS": 0, "WARN": 0, "NODATA": 0, "FAIL": 0}
    for entry in entries:
        status_counts[entry["status"]] += 1
    seals = [seal for entry in entries for seal in entry["seals"]]
    domain_seals = [seal for seal in seals if seal.get("domain")]
    domain_summary: dict[str, dict[str, int]] = {}
    for seal in domain_seals:
        scheme = seal.get("scheme") or "unregistered"
        summary = domain_summary.setdefault(
            scheme,
            {
                "seals": 0,
                "verified": 0,
                "warn": 0,
                "failed": 0,
                "NODATA": 0,
                "tamper_probes": 0,
                "tamper_rejected": 0,
            },
        )
        summary["seals"] += 1
        summary[seal["status"]] += 1
        probe = seal.get("tamper_probe")
        if isinstance(probe, dict) and probe.get("performed"):
            summary["tamper_probes"] += 1
            if probe.get("rejected"):
                summary["tamper_rejected"] += 1
    bindings = [entry["bindings"] for entry in entries]
    nodata_audit = [
        {
            "path": entry["path"],
            "seal": seal["path"],
            "code": seal.get("code"),
            "class": nodata_audit_class(seal.get("code")),
            "detail": seal.get("detail"),
        }
        for entry in entries
        for seal in entry["seals"]
        if seal["status"] == "NODATA"
    ]
    anchors = sum(1 for entry in entries if entry["producer_judge"]["metadata_present"])
    without_anchors = [entry["path"] for entry in entries if not entry["producer_judge"]["metadata_present"]]

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "generated_by": "scripts/verify/cyber_llama_receipt_judge_current.py",
        "generated_at_utc": generated_at,
        "repo": str(repo),
        "requirement": "Plan 46 REQ-CC-17 (NEW-SEAM-CC-8 independent judge, producer != judge)",
        "producer": "scripts/verify/cyber_llama_receipt_judge_current.py",
        "judge": "scripts/verify/cyber_llama_receipt_judge_current.py --verify-report (self-seal; no external judge claimed)",
        "verdict": "PENDING",
        "counts": {
            "files_discovered": len(entries) + len(excluded),
            "files_judged": len(entries),
            "files_excluded": len(excluded),
            "status_pass": status_counts["PASS"],
            "status_warn": status_counts["WARN"],
            "status_nodata": status_counts["NODATA"],
            "status_fail": status_counts["FAIL"],
            "seals_discovered": len(seals),
            "seals_verified": sum(1 for s in seals if s["status"] == "verified"),
            "seals_failed": sum(1 for s in seals if s["status"] == "failed"),
            "seals_nodata": sum(1 for s in seals if s["status"] == "NODATA"),
            "seals_nodata_with_inferred_match": sum(
                1
                for s in seals
                if s["status"] == "NODATA" and s.get("inference", {}).get("matching")
            ),
            "seals_warn": sum(1 for s in seals if s["status"] == "warn"),
            "domain_schemes_matched": sum(1 for entry in entries if entry["domain_schemes"]),
            "domain_seals_discovered": len(domain_seals),
            "domain_seals_verified": sum(1 for s in domain_seals if s["status"] == "verified"),
            "domain_seals_warn": sum(1 for s in domain_seals if s["status"] == "warn"),
            "domain_seals_failed": sum(1 for s in domain_seals if s["status"] == "failed"),
            "domain_seals_nodata": sum(1 for s in domain_seals if s["status"] == "NODATA"),
            "domain_tamper_probes": sum(
                1
                for s in domain_seals
                if isinstance(s.get("tamper_probe"), dict) and s["tamper_probe"].get("performed")
            ),
            "domain_tamper_rejected": sum(
                1
                for s in domain_seals
                if isinstance(s.get("tamper_probe"), dict) and s["tamper_probe"].get("rejected")
            ),
            "tamper_probes": sum(1 for s in seals if isinstance(s.get("tamper_probe"), dict) and s["tamper_probe"].get("performed")),
            "tamper_rejected": sum(1 for s in seals if isinstance(s.get("tamper_probe"), dict) and s["tamper_probe"].get("rejected")),
            "bindings_discovered": sum(b["discovered"] for b in bindings),
            "bindings_verified": sum(len(b["verified"]) for b in bindings),
            "bindings_drift": sum(len(b["drift"]) for b in bindings),
            "bindings_drift_high_confidence": sum(b.get("drift_high_confidence", 0) for b in bindings),
            "bindings_drift_ambiguous": sum(b.get("drift_ambiguous", 0) for b in bindings),
            "bindings_nodata": sum(len(b["nodata"]) for b in bindings),
            "producer_judge_anchors": anchors,
            "files_without_producer_judge_metadata": len(without_anchors),
            "problems_total": sum(len(entry["problems"]) for entry in entries),
        },
        "excluded_files": excluded,
        "domain_scheme_summary": domain_summary,
        "nodata_audit": nodata_audit,
        "jsonl_row_judge": jsonl_summary,
        "files": entries,
        "files_without_producer_judge_metadata": without_anchors,
        "coverage_notes": [
            "JSONL row self-hashes are judged by scripts/verify/cyber_llama_receipt_judge.py; its live summary is embedded, not re-derived here.",
            "A seal with no declared canonicalization, or with an incomplete/ambiguous declaration, is NODATA, never PASS.",
            "Source-hash drift is WARN, not FAIL: the tree is intentionally dirty and receipts are historical snapshots. It does not by itself prove receipt tamper.",
            "Generic path~sha256 bindings that mismatch are labelled confidence=ambiguous; they may be payload hashes rather than file hashes.",
            "Bound files that are absent, non-regular, unreadable or larger than the bounded hash limit are typed NODATA.",
            "Domain schemes are keyed by an exact schema string and reconstruct the sealed text from the receipt's own declaration/field layout; an unrecognized layout or an unreproducible seal is NODATA, never PASS.",
            "The report's own seal is self-verified only; no external judge is claimed for it.",
        ],
        "self_seal_method": {
            "canonicalization": SELF_CANONICALIZATION,
            "tamper_probe": "deep-copy mutation of a covered leaf; recomputed canonical sha256 must differ from payload_sha256",
            "independence": "self-verified seal only: this report does not claim an independent judge for its own seal",
        },
    }

    if status_counts["FAIL"]:
        integrity_codes = {
            "seal-mismatch",
            "tamper-probe-not-rejected",
            "producer-seal-claim-false",
            "invalid-json",
            "file-read-failed",
            "non-object-receipt",
        }
        has_integrity_fail = any(
            item["severity"] == "FAIL" and item["code"] in integrity_codes
            for entry in entries
            for item in entry["problems"]
        )
        report["verdict"] = (
            "FAIL:seal-or-integrity-failures"
            if has_integrity_fail
            else "FAIL:policy-or-independence-violations"
        )
    elif status_counts["WARN"]:
        report["verdict"] = "WARN:partial-independent-coverage"
    elif status_counts["PASS"]:
        report["verdict"] = "PASS:all-in-scope-seals-verified"
    else:
        report["verdict"] = "NODATA:no-verifiable-seal-in-current-receipts"
    return report


def compute_self_seal(report: dict[str, Any]) -> str:
    payload = {k: v for k, v in report.items() if k != SELF_EXCLUSION}
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_text(text)


def verify_report_file(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "path": str(path),
        "seal_verified": False,
        "tamper_rejected": False,
        "problems": [],
    }
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result["problems"].append(fail("report-read-failed", str(exc)))
        return result
    if not isinstance(obj, dict):
        result["problems"].append(fail("report-not-an-object", type(obj).__name__))
        return result
    spec = parse_canonicalization(str(obj.get("payload_canonicalization", "")))
    claimed = obj.get(SELF_EXCLUSION)
    if not is_sha64(claimed):
        result["problems"].append(fail("report-seal-missing", f"{SELF_EXCLUSION}={claimed!r}"))
        return result
    if not spec_is_complete(spec):
        result["problems"].append(fail("report-canonicalization-incomplete", spec_summary(spec)))
        return result
    combo = {
        "sort_keys": spec["sort_keys"],
        "ensure_ascii": spec["ensure_ascii"],
        "exclusions": tuple(spec["exclusions"]),
    }
    digest, _ = canonical_hash(obj, spec, combo["sort_keys"], combo["ensure_ascii"], combo["exclusions"])
    result["claimed"] = claimed
    result["recomputed"] = digest
    result["seal_verified"] = digest == claimed
    if not result["seal_verified"]:
        result["problems"].append(fail("report-seal-mismatch", f"claimed {claimed[:12]}... recomputed {str(digest)[:12]}..."))
    probe = tamper_probe(obj, spec, combo, claimed)
    result["tamper_probe"] = probe
    result["tamper_rejected"] = bool(probe.get("rejected"))
    if not result["tamper_rejected"]:
        result["problems"].append(fail("report-tamper-probe-not-rejected", probe.get("reason") or "mutated report recomputed to the claimed seal"))
    return result


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------


def run_self_test() -> int:
    work_root = Path("/tmp/opencode")
    work_root.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="judge-current-selftest.", dir=str(work_root)))
    passed = 0
    failed = 0
    failures: list[str] = []

    def expect(name: str, condition: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if condition:
            passed += 1
            print(f"PASS {name}")
        else:
            failed += 1
            failures.append(name)
            print(f"FAIL {name} {detail}")

    def seal(obj: dict[str, Any], field: str, sort_keys: bool, ensure_ascii: bool, exclusions: list[str] | None = None) -> dict[str, Any]:
        payload = {k: v for k, v in obj.items() if k not in (exclusions if exclusions is not None else [field])}
        text = json.dumps(payload, sort_keys=sort_keys, separators=(",", ":"), ensure_ascii=ensure_ascii)
        obj[field] = sha256_text(text)
        return obj

    receipts = tmp / "reports" / "receipts"
    receipts.mkdir(parents=True)

    def write(name: str, obj: dict[str, Any]) -> None:
        (receipts / name).write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")

    # Versioned judge snapshots are excluded by their exact anchored filename
    # convention.  A similarly prefixed unrelated receipt must remain in
    # scope, so this is intentionally not a broad glob/prefix rule.
    expect(
        "versioned self-report name is excluded",
        is_self_report_name("cyber_llama_receipt_judge_current_v3.json"),
    )
    expect(
        "unrelated judge-like name remains in scope",
        not is_self_report_name("cyber_llama_receipt_judge_current_v3_backup.json"),
    )

    # 1. Declared seal with a discriminating ensure_ascii flag (non-ASCII payload).
    good = {
        "schema": "fixture/v1",
        "note": "caf\u00e9 \u2014 non-ascii",
        "payload_sha256_canonicalization": "json sort_keys=true separators=(',',':') ensure_ascii=true over object without payload_sha256",
        "producer_plane": "fixture.producer",
        "judge_plane": "fixture.judge",
    }
    write("good.json", seal(good, "payload_sha256", True, True))

    # 1b. Compound producer declarations must parse their explicit root
    # exclusion list.  The ``_and_seal_verification`` form is used by current
    # receipts and excludes the nested metadata object in addition to the
    # digest field itself.
    compound = {
        "schema": "fixture/v1",
        "value": 11,
        "seal_verification": {"payload_sha256_verified": True},
        "payload_sha256_canonicalization": (
            "sha256(json.dumps(receipt_without_payload_sha256_and_seal_verification, "
            "sort_keys=True, separators=(',',':'), ensure_ascii=False))"
        ),
        "producer_plane": "fixture.producer",
        "judge_plane": "fixture.judge",
    }
    write(
        "compound.json",
        seal(compound, "payload_sha256", True, False, ["payload_sha256", "seal_verification"]),
    )

    # 1c. ``this_field`` resolves to the declaration's own key, which is the
    # payload_sha256_canonicalization member for this producer form.
    this_field = {
        "schema": "fixture/v1",
        "value": 12,
        "payload_sha256_canonicalization": (
            "sha256(json.dumps(receipt_without_payload_sha256_and_this_field, "
            "sort_keys=True, separators=(',',':'), ensure_ascii=True))"
        ),
        "producer_plane": "fixture.producer",
        "judge_plane": "fixture.judge",
    }
    write(
        "this_field.json",
        seal(
            this_field,
            "payload_sha256",
            True,
            True,
            ["payload_sha256", "payload_sha256_canonicalization"],
        ),
    )

    # 1d. ``body_without_payload_sha256_and_<declaration_key>`` is the producer
    # form used by the current cyber-llama CTest snapshot receipt.
    body_form = {
        "schema": "fixture/v1",
        "value": 13,
        "payload_sha256_canonicalization": (
            "sha256(json.dumps(body_without_payload_sha256_and_payload_sha256_canonicalization, "
            "sort_keys=True, separators=(',',':'), ensure_ascii=True))"
        ),
        "producer_plane": "fixture.producer",
        "judge_plane": "fixture.judge",
    }
    write(
        "body_form.json",
        seal(
            body_form,
            "payload_sha256",
            True,
            True,
            ["payload_sha256", "payload_sha256_canonicalization"],
        ),
    )

    # 2. Tampered payload.
    tampered = dict(good)
    tampered["note"] = "tampered"
    write("tampered.json", tampered)

    # 3. Undeclared seal.
    undeclared = {"schema": "fixture/v1", "value": 1}
    write("undeclared.json", seal(undeclared, "payload_sha256", True, False))

    # 4. Ambiguous declaration: no exclusion named.
    ambiguous = {
        "schema": "fixture/v1",
        "value": 2,
        "seal": {"canonicalization": "json sort_keys=true separators=(',',':') ensure_ascii=false"},
    }
    ambiguous["seal"]["payload_sha256"] = None
    payload = {k: v for k, v in ambiguous.items() if k != "seal"}
    ambiguous["seal"]["payload_sha256"] = sha256_text(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    )
    write("ambiguous.json", ambiguous)

    # 5. Producer == judge.
    collision = {"schema": "fixture/v1", "producer_plane": "same", "judge_plane": "same"}
    write("collision.json", seal(collision, "payload_sha256", True, False))

    # 6. Imprecise declaration: declared false, actual true, non-ASCII payload.
    imprecise = {
        "schema": "fixture/v1",
        "note": "caf\u00e9",
        "payload_sha256_canonicalization": "json sort_keys=true separators=(',',':') ensure_ascii=false over object without payload_sha256",
    }
    write("imprecise.json", seal(imprecise, "payload_sha256", True, True))

    # 7. Immaterial ambiguity: ensure_ascii undeclared but ASCII payload.
    immaterial = {
        "schema": "fixture/v1",
        "value": 3,
        "payload_sha256_canonicalization": "json sort_keys=true separators=(',',':') over object without payload_sha256",
        "producer_plane": "fixture.producer",
        "judge_plane": "fixture.judge",
    }
    write("immaterial.json", seal(immaterial, "payload_sha256", True, True))

    # 8. Source binding: one match, one drift.
    source = tmp / "src" / "match.cpp"
    source.parent.mkdir(parents=True)
    source.write_text("int main() { return 0; }\n", encoding="utf-8")
    binding = {
        "schema": "fixture/v1",
        "source_bindings": [
            {"path": "src/match.cpp", "sha256": hashlib.sha256(source.read_bytes()).hexdigest()},
            {"path": "src/match.cpp", "sha256": "0" * 64},
        ],
    }
    write("bindings.json", seal(binding, "payload_sha256", True, False))

    def write_raw(name: str, text: str) -> None:
        (receipts / name).write_text(text, encoding="utf-8")

    # 9. Domain scheme: workspace_eval WEVAL1 row + input digests.
    weval_row = (
        "label=MODEL:fixture;labelled=2;positives=1;proposed=1;tp=1;fp=0;fn=0;"
        "unlabelled=0;precision=0.500000;recall=0.500000;recall_state=MEASURED:recall;"
        "cp95_lower=0.012579;floor=0.990000;triage_proposed=1;triage_promoted=1;"
        "triage_suppressed=0;triage_unreceipted=0;triage_state=OK:triage;"
        "status=RED:cross-repo-precision-below-floor;"
        "verdict=RED:cross-repo-precision-below-floor"
    )
    weval = {
        "schema": "cyber.workspace_eval.receipt.v1",
        "verdict": "RED:cross-repo-precision-below-floor",
        "label": "MODEL:fixture",
        "labelled": 2,
        "positives": 1,
        "proposed": 1,
        "true_positives": 1,
        "false_positives": 0,
        "false_negatives": 0,
        "unlabelled": 0,
        "precision": 0.5,
        "recall": 0.5,
        "recall_state": "MEASURED:recall",
        "cp95_lower": 0.012579,
        "precision_floor": 0.99,
        "triage": {
            "proposed": 1,
            "promoted": 1,
            "suppressed": 0,
            "unreceipted": 0,
            "state": "OK:triage",
        },
        "triage_state": "OK:triage",
        "labelled_sha256": "a" * 64,
        "proposed_sha256": "b" * 64,
        "row": weval_row,
        "producer_plane": "fixture.producer",
        "judge_plane": "fixture.judge",
    }
    weval["receipt_sha256"] = sha256_text(
        "WEVAL1\n"
        + weval_row
        + "\nlabelled_sha256="
        + "a" * 64
        + "\nproposed_sha256="
        + "b" * 64
        + "\n"
    )
    write("domain_workspace_eval.json", weval)
    weval_field_tamper = dict(weval)
    weval_field_tamper["labelled"] = 3
    write("domain_workspace_eval_field_tamper.json", weval_field_tamper)
    weval_seal_tamper = dict(weval)
    weval_seal_tamper["receipt_sha256"] = "c" * 64
    write("domain_workspace_eval_seal_tamper.json", weval_seal_tamper)

    # 10. Domain scheme: crossed_variance payload + receipt chain.
    cv_obj = {
        "schema": "cyber.crossed_variance.receipt.v1",
        "experiment_id": "E-SELFTEST",
        "terms": [{"term": "model", "ss": 4.0, "df": 1}],
        "producer_plane": "fixture.producer",
        "judge_plane": "fixture.judge",
    }
    cv_payload = json.dumps(cv_obj, separators=(",", ":"), ensure_ascii=False)
    cv_payload_sha = sha256_text(cv_payload)
    cv_receipt_sha = sha256_text(cv_obj["schema"] + "|" + cv_payload_sha + "|" + cv_payload)
    cv_text = (
        cv_payload[:-1]
        + ',"payload_sha256":"'
        + cv_payload_sha
        + '","receipt_sha256":"'
        + cv_receipt_sha
        + '"}'
    )
    write_raw("domain_crossed_variance.json", cv_text + "\n")
    write_raw("domain_crossed_variance_tamper.json", cv_text.replace('"ss":4.0', '"ss":5.0') + "\n")
    write_raw(
        "domain_crossed_variance_layout.json",
        '{"payload_sha256":"'
        + cv_payload_sha
        + '","schema":"cyber.crossed_variance.receipt.v1"}\n',
    )

    # 11. Domain scheme: link_prediction trailing receipt seal.
    lp_obj = {
        "schema": "cyber.link_prediction.receipt.v1",
        "verdict": "MODEL:synthetic-corpus",
        "candidate": {"mrr": 0.5, "hits": 4, "n": 4},
        "producer_plane": "fixture.producer",
        "judge_plane": "fixture.judge",
    }
    lp_payload = json.dumps(lp_obj, separators=(",", ":"), ensure_ascii=False)
    lp_text = lp_payload[:-1] + ',"receipt_sha256":"' + sha256_text(lp_payload) + '"}'
    write_raw("domain_link_prediction.json", lp_text + "\n")
    write_raw("domain_link_prediction_tamper.json", lp_text.replace('"hits":4', '"hits":5') + "\n")

    # 12. Domain scheme: plan40 manifest honoring original-order trailing seal.
    p40_obj = {
        "schema": "cyber.plan40.manifest_honoring_static.v1",
        "plan": 40,
        "checks": {"total": 2, "failures": 0, "results": [{"name": "fixture", "ok": True}]},
        "producer_plane": "fixture.producer",
        "judge_plane": "fixture.judge",
    }
    p40_body = json.dumps(p40_obj, separators=(",", ":"), ensure_ascii=False)
    p40_text = p40_body[:-1] + ',"receipt_sha256":"' + sha256_text(p40_body) + '"}'
    write_raw("domain_plan40_manifest.json", p40_text + "\n")
    write_raw("domain_plan40_manifest_tamper.json", p40_text.replace('"total":2', '"total":3') + "\n")

    cache: dict[str, dict[str, Any]] = {}
    entries = {p.name: judge_receipt(p, tmp, cache) for p in sorted(receipts.glob("*.json"))}
    expect("good declared seal passes", entries["good.json"]["status"] == "PASS", entries["good.json"]["status"])
    expect(
        "compound receipt exclusion declaration passes",
        entries["compound.json"]["status"] == "PASS",
        entries["compound.json"]["status"],
    )
    expect(
        "this-field receipt exclusion declaration passes",
        entries["this_field.json"]["status"] == "PASS",
        entries["this_field.json"]["status"],
    )
    expect(
        "body-without receipt exclusion declaration passes",
        entries["body_form.json"]["status"] == "PASS",
        entries["body_form.json"]["status"],
    )
    expect("tampered payload fails", entries["tampered.json"]["status"] == "FAIL", entries["tampered.json"]["status"])
    expect("undeclared seal is NODATA", entries["undeclared.json"]["status"] == "NODATA", entries["undeclared.json"]["status"])
    expect("ambiguous declaration is NODATA", entries["ambiguous.json"]["status"] == "NODATA", entries["ambiguous.json"]["status"])
    expect("producer==judge fails", entries["collision.json"]["status"] == "FAIL", entries["collision.json"]["status"])
    expect("imprecise declaration warns", entries["imprecise.json"]["status"] == "WARN", entries["imprecise.json"]["status"])
    expect("immaterial ambiguity verifies", entries["immaterial.json"]["status"] == "PASS", entries["immaterial.json"]["status"])
    expect(
        "binding match + drift both observed",
        len(entries["bindings.json"]["bindings"]["verified"]) == 1
        and len(entries["bindings.json"]["bindings"]["drift"]) == 1,
        json.dumps(
            {
                "verified": len(entries["bindings.json"]["bindings"]["verified"]),
                "drift": len(entries["bindings.json"]["bindings"]["drift"]),
            }
        ),
    )
    expect(
        "domain workspace_eval seal verifies",
        entries["domain_workspace_eval.json"]["status"] == "PASS",
        entries["domain_workspace_eval.json"]["status"],
    )
    expect(
        "domain workspace_eval field tamper fails",
        entries["domain_workspace_eval_field_tamper.json"]["status"] == "FAIL",
        entries["domain_workspace_eval_field_tamper.json"]["status"],
    )
    expect(
        "domain workspace_eval seal tamper fails",
        entries["domain_workspace_eval_seal_tamper.json"]["status"] == "FAIL",
        entries["domain_workspace_eval_seal_tamper.json"]["status"],
    )
    expect(
        "domain crossed_variance chain verifies",
        entries["domain_crossed_variance.json"]["status"] == "PASS",
        entries["domain_crossed_variance.json"]["status"],
    )
    expect(
        "domain crossed_variance tamper fails",
        entries["domain_crossed_variance_tamper.json"]["status"] == "FAIL",
        entries["domain_crossed_variance_tamper.json"]["status"],
    )
    expect(
        "domain crossed_variance bad layout is NODATA",
        entries["domain_crossed_variance_layout.json"]["status"] == "NODATA",
        entries["domain_crossed_variance_layout.json"]["status"],
    )
    expect(
        "domain link_prediction seal verifies",
        entries["domain_link_prediction.json"]["status"] == "PASS",
        entries["domain_link_prediction.json"]["status"],
    )
    expect(
        "domain link_prediction tamper fails",
        entries["domain_link_prediction_tamper.json"]["status"] == "FAIL",
        entries["domain_link_prediction_tamper.json"]["status"],
    )
    expect(
        "domain plan40 seal verifies",
        entries["domain_plan40_manifest.json"]["status"] == "PASS",
        entries["domain_plan40_manifest.json"]["status"],
    )
    expect(
        "domain plan40 tamper fails",
        entries["domain_plan40_manifest_tamper.json"]["status"] == "FAIL",
        entries["domain_plan40_manifest_tamper.json"]["status"],
    )
    for name in (
        "domain_workspace_eval.json",
        "domain_crossed_variance.json",
        "domain_link_prediction.json",
        "domain_plan40_manifest.json",
    ):
        probe = entries[name]["seals"][0].get("tamper_probe") or {}
        expect(
            f"domain tamper probe rejected: {name}",
            probe.get("rejected") is True,
            json.dumps(probe)[:200],
        )
    prior_fixture = {
        "files": [
            {
                "path": entries["domain_crossed_variance.json"]["path"],
                "seals": [
                    {"path": "payload_sha256", "status": "NODATA"},
                    {"path": "receipt_sha256", "status": "NODATA"},
                ],
            }
        ]
    }
    transitions = summarize_domain_transitions([entries["domain_crossed_variance.json"]], prior_fixture)
    scheme_transition = transitions.get("crossed_variance-payload+receipt-chain", {})
    expect(
        "prior-report before/after summary",
        scheme_transition.get("before") == {"NODATA": 2}
        and scheme_transition.get("after") == {"verified": 2},
        json.dumps(scheme_transition),
    )

    # 13. Report self-seal and tamper rejection.
    report = make_report(tmp, list(entries.values()), [], {"status": "fixture"}, "2026-12-22T00:00:00Z")
    report["payload_canonicalization"] = SELF_CANONICALIZATION
    report["payload_sha256"] = compute_self_seal(report)
    report_path = tmp / "reports" / "receipts" / SELF_REPORT_NAME
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    verified = verify_report_file(report_path)
    expect("report self-seal verifies", verified["seal_verified"], json.dumps(verified.get("problems")))
    expect("report tamper rejected", verified["tamper_rejected"], json.dumps(verified.get("tamper_probe")))
    poisoned = copy.deepcopy(report)
    poisoned["counts"]["status_pass"] += 1
    report_path.write_text(json.dumps(poisoned, indent=2) + "\n", encoding="utf-8")
    rejected = verify_report_file(report_path)
    expect("tampered report rejected", not rejected["seal_verified"], json.dumps(rejected.get("problems")))

    shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nRESULT: pass={passed} fail={failed}")
    if failed:
        print(f"FAILED: {' '.join(failures)}")
        return 1
    return 0


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent seal judge for current JSON receipts (REQ-CC-17)")
    parser.add_argument("--repo", default=".", help="repository root (default: .)")
    parser.add_argument("--files", nargs="*", help="explicit JSON receipts (default: discover reports/receipts/*.json)")
    parser.add_argument("--include-archive", action="store_true", help="also scan reports/receipts/archive/*.json")
    parser.add_argument("--report", help=f"report path (default: <repo>/{DEFAULT_REPORT})")
    parser.add_argument(
        "--prior-report",
        help="earlier judge report; its per-file seal statuses are summarized "
        "before/after per domain scheme inside the new report",
    )
    parser.add_argument("--no-report", action="store_true", help="do not write a JSON report")
    parser.add_argument("--json", action="store_true", help="print the report JSON to stdout")
    parser.add_argument("--strict", action="store_true", help="exit 3 on WARN or NODATA as well as FAIL")
    parser.add_argument("--verify-report", metavar="PATH", help="verify a previously written report's self-seal and tamper rejection")
    parser.add_argument("--self-test", action="store_true", help="run fixture self-tests and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    if args.verify_report:
        result = verify_report_file(Path(args.verify_report))
        print(f"report: {result['path']}")
        print(f"seal_verified: {result['seal_verified']}")
        print(f"tamper_rejected: {result['tamper_rejected']}")
        if result.get("tamper_probe"):
            probe = result["tamper_probe"]
            print(f"tamper_probe: path={probe.get('mutated_path')} rejected={probe.get('rejected')}")
        for item in result.get("problems", []):
            print(f"  {item['severity']} [{item['code']}] {item['detail']}")
        return EXIT_OK if result["seal_verified"] and result["tamper_rejected"] else EXIT_FAIL

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"cyber_llama_receipt_judge_current: invalid --repo: {args.repo}", file=sys.stderr)
        return EXIT_USAGE

    if args.files:
        paths = []
        for item in args.files:
            path = Path(item)
            if not path.is_absolute():
                path = repo / path
            if not path.is_file():
                print(f"cyber_llama_receipt_judge_current: file not found: {item}", file=sys.stderr)
                return EXIT_USAGE
            paths.append(path)
    else:
        receipts = repo / "reports" / "receipts"
        if not receipts.is_dir():
            print(f"cyber_llama_receipt_judge_current: NODATA:receipts-dir-missing: {receipts}", file=sys.stderr)
            return EXIT_NODATA
        paths = sorted(
            p
            for p in receipts.glob("*.json")
            if p.is_file() and not is_self_report_name(p.name)
        )
        if args.include_archive:
            archive = receipts / "archive"
            paths += sorted(p for p in archive.glob("*.json") if p.is_file())

    cache: dict[str, dict[str, Any]] = {}
    entries = [judge_receipt(path, repo, cache) for path in paths]
    excluded = (
        sorted(
            p.name
            for p in (repo / "reports" / "receipts").glob("*.json")
            if p.is_file() and is_self_report_name(p.name)
        )
        if not args.files
        else []
    )
    generated_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    jsonl_summary = {"status": "NOT_RUN", "reason": "explicit --files selection"} if args.files else run_jsonl_judge(repo)
    report = make_report(repo, entries, excluded, jsonl_summary, generated_at)
    if args.prior_report:
        prior_path = Path(args.prior_report)
        if not prior_path.is_absolute():
            prior_path = repo / prior_path
        try:
            prior_doc = json.loads(prior_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(
                f"cyber_llama_receipt_judge_current: invalid --prior-report: {exc}",
                file=sys.stderr,
            )
            return EXIT_USAGE
        if not isinstance(prior_doc, dict):
            print(
                "cyber_llama_receipt_judge_current: invalid --prior-report: not a JSON object",
                file=sys.stderr,
            )
            return EXIT_USAGE
        try:
            prior_label = prior_path.resolve().relative_to(repo).as_posix()
        except ValueError:
            prior_label = prior_path.resolve().as_posix()
        report["prior_report"] = {
            "path": prior_label,
            "verdict": prior_doc.get("verdict"),
            "domain_scheme_before_after": summarize_domain_transitions(entries, prior_doc),
        }
    report["payload_canonicalization"] = SELF_CANONICALIZATION
    report["payload_sha256"] = compute_self_seal(report)

    for entry in entries:
        seals = ",".join(f"{s['path']}={s['status']}" for s in entry["seals"]) or "none"
        print(
            f"{entry['path']}: {entry['status']} seals=[{seals}] "
            f"bindings={len(entry['bindings']['verified'])}v/{len(entry['bindings']['drift'])}d/"
            f"{len(entry['bindings']['nodata'])}n "
            f"producer_judge={'yes' if entry['producer_judge']['metadata_present'] else 'no'}"
        )
        for item in entry["problems"][:6]:
            print(f"  {item['severity']} [{item['code']}] {item['detail']}")
        extra = len(entry["problems"]) - 6
        if extra > 0:
            print(f"  ... {extra} more problem(s)")

    counts = report["counts"]
    print(
        f"COUNTS: files={counts['files_judged']} PASS={counts['status_pass']} WARN={counts['status_warn']} "
        f"NODATA={counts['status_nodata']} FAIL={counts['status_fail']} "
        f"seals={counts['seals_discovered']} verified={counts['seals_verified']} "
        f"failed={counts['seals_failed']} nodata={counts['seals_nodata']} "
        f"bindings={counts['bindings_discovered']} bv={counts['bindings_verified']} "
        f"bd={counts['bindings_drift']} bn={counts['bindings_nodata']} "
        f"domain={counts['domain_seals_discovered']} dv={counts['domain_seals_verified']} "
        f"df={counts['domain_seals_failed']} dn={counts['domain_seals_nodata']} "
        f"producer_judge_anchors={counts['producer_judge_anchors']}"
    )
    print(f"VERDICT: {report['verdict']}")

    report_path = Path(args.report) if args.report else repo / DEFAULT_REPORT
    if not args.no_report:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"REPORT: {report_path}")
        verification = verify_report_file(report_path)
        print(f"SELF-SEAL: seal_verified={verification['seal_verified']} tamper_rejected={verification['tamper_rejected']}")
        if verification.get("tamper_probe"):
            probe = verification["tamper_probe"]
            print(f"SELF-TAMPER: path={probe.get('mutated_path')} rejected={probe.get('rejected')}")
        for item in verification.get("problems", []):
            print(f"  {item['severity']} [{item['code']}] {item['detail']}")
        if not (verification["seal_verified"] and verification["tamper_rejected"]):
            return EXIT_FAIL
    if args.json:
        print(json.dumps(report, indent=2))

    if report["counts"]["status_fail"] > 0:
        return EXIT_FAIL
    if args.strict and (report["counts"]["status_warn"] > 0 or report["counts"]["status_nodata"] > 0):
        return EXIT_FAIL
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
