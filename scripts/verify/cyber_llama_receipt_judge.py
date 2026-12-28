#!/usr/bin/env python3
"""Independent receipt judge for cyber-llama receipts (Plan 46 REQ-CC-17, NEW-SEAM-CC-8).

This verifier is deliberately standalone: it imports only the Python standard
library. It never imports the receipt emitter, the benchmark report generator,
the cyber-llama extension, or any other cyber-llama code, so the producer and
the judge cannot share hashing/validation logic.

What it checks, per in-scope JSONL row:
  * row is a JSON object with a well-formed 64-hex ``receipt_sha256``;
  * ``suite`` and an ISO-8601 UTC ``timestamp_utc`` are present;
  * an explicit outcome exists (``status`` or an rc/error field);
  * a ``NODATA`` outcome is typed as ``NODATA:<reason>`` with a real reason,
    and any nested string that claims NODATA is typed the same way;
  * provenance anchors exist (path at file level; path+hashes per row for the
    schema-versioned v1 rows);
  * ``producer``/``judge`` (and plane) fields never collide, and a producer
    field never names this judge;
  * the self-hash matches the canonical payload for the row's declared scheme:
      - legacy: exact original-order payload before the trailing
        ,"receipt_sha256":"<hex>"} field;
      - sorted canonical: row bytes are canonical sorted compact JSON and the
        row without ``receipt_sha256`` hashes to the claim;
      - anything else is UNVERIFIABLE, never OK;
  * matched controls: ``*_speedup_vs_*`` claims recompute from their operands,
    DoLa KL/top-shift claims require a deep/shallow cross-pass control, loop
    treatments without an in-row K=1 control are UNVERIFIABLE;
  * cross-field consistency (env map vs parsed loop/DoLa config, metrics vs
    config, response text vs response hash) and chain consistency (index order,
    duplicate receipt hashes, model/lib/server hash stability per path).

Exit codes:
  0  every in-scope row verified, no file-level problem
  2  missing python3 / environment NODATA (wrapper writes the typed report)
  3  integrity failure, UNVERIFIABLE row, or file-level problem (fail closed)
  4  invocation error

The report only states what this run observed. A row is never promoted from
UNVERIFIABLE to OK by absence of evidence.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable

# Declared canonicalization used by schema-versioned sorted rows.
SORTED_CANONICALIZATION = (
    "json sort_keys=true separators=(',',':') ensure_ascii=false over row without receipt_sha256"
)
TRAILING_SHA_RE = re.compile(r',("receipt_sha256":"([0-9a-f]{64})")\}$')
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
NODATA_RE = re.compile(r"^NODATA:(\S.*)$")

# Receipt families in scope. A row is in scope when its file name starts with
# one of these prefixes or its suite starts with a known suite prefix.
SCOPE_FILE_PREFIXES = ("cyber_llama_", "tier_a_libllama_bench", "lmstudio_ab_bench")
SCOPE_SUITE_PREFIXES = ("cyber_llama",)

V1_SCHEMA = "cyber_llama_loop_5gguf_validation/v1"

PATH_ANCHOR_KEYS = ("model_path", "model", "gguf", "llama_lib", "libllama_path", "server_bin_path")
HASH_ANCHOR_KEYS = ("model_sha256", "libllama_sha256", "server_bin_sha256", "snapshot_sha256", "checkpoint_sha256")

# Comparison field -> (numerator, denominator). The judge recomputes the claim.
# Comparison field -> (numerator fields, denominator fields). Multi-field
# operands are summed (prefill speedup is unshared / (prefix + fork)).
SPEEDUP_RELATIONS = (
    ("speedup_vs_ar", ("ar_us",), ("spec_us",)),
    ("structured_speedup_vs_ar", ("structured_ar_ms",), ("structured_spec_ms",)),
    ("miss_speedup_vs_ar", ("miss_ar_ms",), ("miss_spec_ms",)),
    ("restore_speedup_vs_reprefill", ("full_reprefill_us",), ("restore_us",)),
    ("prefill_speedup_vs_unshared", ("unshared_prefill_total_us",), ("prefix_prefill_us", "fork_total_us")),
)

JUDGE_SELF_NAMES = ("receipt_judge", "cyber_llama_receipt_judge", "verify_receipts")

DEFAULT_REPORT = Path("reports/receipts/cyber_llama_receipt_judge_report.json")

FLOAT_REL_TOL = 1e-6
FLOAT_ABS_TOL = 1e-9


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_sha64(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA64_RE.match(value))


def nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def close_enough(a: float, b: float) -> bool:
    return abs(a - b) <= max(FLOAT_ABS_TOL, FLOAT_REL_TOL * max(abs(a), abs(b)))


def as_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def sum_fields(obj: dict[str, Any], keys: tuple[str, ...]) -> float | None:
    total = 0.0
    for key in keys:
        value = as_float(obj.get(key))
        if value is None:
            return None
        total += value
    return total


def problem(severity: str, code: str, detail: str) -> dict[str, str]:
    return {"severity": severity, "code": code, "detail": detail}


def fail(code: str, detail: str) -> dict[str, str]:
    return problem("FAIL", code, detail)


def unverifiable(code: str, detail: str) -> dict[str, str]:
    return problem("UNVERIFIABLE", code, detail)


def walk_strings(value: Any, path: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, child in value.items():
            yield from walk_strings(child, f"{path}.{key}" if path else str(key))
    elif isinstance(value, list):
        for idx, child in enumerate(value):
            yield from walk_strings(child, f"{path}[{idx}]")


def check_typed_nodata(value: str) -> str | None:
    """Return a problem detail when a string claims NODATA but is not typed."""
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


# ---------------------------------------------------------------------------
# Row-level checks
# ---------------------------------------------------------------------------


def check_identity_and_required(obj: dict[str, Any], problems: list[dict[str, str]]) -> None:
    claimed = obj.get("receipt_sha256")
    if not is_sha64(claimed):
        problems.append(fail("receipt_sha256-missing-or-invalid", f"receipt_sha256={claimed!r}"))

    suite = obj.get("suite")
    if not nonempty_str(suite):
        problems.append(fail("suite-missing", f"suite={suite!r}"))

    ts = obj.get("timestamp_utc")
    if not isinstance(ts, str) or not TIMESTAMP_RE.match(ts):
        problems.append(fail("timestamp-missing-or-not-utc", f"timestamp_utc={ts!r}"))

    has_status = "status" in obj and obj.get("status") is not None
    status = obj.get("status")
    if has_status:
        if not isinstance(status, str) or not status.strip():
            problems.append(fail("status-not-a-string", f"status={status!r}"))
        else:
            if status.startswith("NODATA"):
                reason_problem = check_typed_nodata(status)
                if reason_problem:
                    problems.append(fail("nodata-reason-missing", reason_problem))
            elif "NODATA" in status:
                problems.append(fail("nodata-not-typed", f"status={status!r}"))
    else:
        error_fields = {k: obj.get(k) for k in ("error", "server_error_tail", "quiet_block_reason") if nonempty_str(obj.get(k))}
        rc_fields = {k: obj.get(k) for k in ("rc", "topo_rc", "exit_rc", "server_exit_rc") if k in obj}
        if error_fields:
            problems.append(
                fail("error-row-without-status", f"error fields {sorted(error_fields)} present but no status/NODATA")
            )
        elif not rc_fields:
            problems.append(fail("outcome-missing", "no status and no rc field"))

    for field_path, value in walk_strings(obj):
        detail = check_typed_nodata(value)
        if detail:
            problems.append(fail("nested-nodata-not-typed", f"{field_path}: {detail}"))


def check_producer_judge(obj: dict[str, Any], problems: list[dict[str, str]]) -> None:
    def norm(value: Any) -> str:
        return value.strip().lower() if isinstance(value, str) else ""

    pairs = (
        ("producer", "judge"),
        ("producer_plane", "judge_plane"),
        ("emitter", "verifier"),
        ("emitted_by", "verified_by"),
    )
    for left, right in pairs:
        if left in obj and right in obj:
            a, b = norm(obj[left]), norm(obj[right])
            if a and a == b:
                problems.append(fail("producer-equals-judge", f"{left}=={right}=={obj[left]!r}"))

    for key in ("producer", "emitter", "emitted_by", "generated_by"):
        value = obj.get(key)
        if isinstance(value, str):
            lowered = value.lower()
            if any(name in lowered for name in JUDGE_SELF_NAMES):
                problems.append(fail("judge-named-as-producer", f"{key}={value!r}"))


def check_schema_v1(obj: dict[str, Any], problems: list[dict[str, str]]) -> None:
    required = (
        "schema",
        "suite",
        "status",
        "timestamp_utc",
        "model_key",
        "model_path",
        "model_sha256",
        "libllama_path",
        "libllama_sha256",
        "server_bin_path",
        "server_bin_sha256",
        "loop_config",
        "dola_config",
        "metrics",
        "receipt_sha256",
    )
    for key in required:
        if key not in obj or obj.get(key) is None:
            problems.append(fail("v1-required-field-missing", f"missing {key}"))
    for key in ("model_sha256", "libllama_sha256", "server_bin_sha256"):
        value = obj.get(key)
        if value is not None and not is_sha64(value):
            problems.append(fail("v1-provenance-hash-invalid", f"{key}={value!r}"))
    for key in ("model_path", "libllama_path", "server_bin_path"):
        value = obj.get(key)
        if value is not None and not nonempty_str(value):
            problems.append(fail("v1-provenance-path-invalid", f"{key}={value!r}"))

    response_sha = obj.get("response_sha256")
    for key in ("response_text", "response_content"):
        value = obj.get(key)
        # An empty content field is legitimate (reasoning-only answers); only a
        # non-empty text claim must match its hash.
        if isinstance(value, str) and value and response_sha is not None:
            computed = sha256_bytes(value.encode("utf-8"))
            if computed != response_sha:
                problems.append(
                    fail("response-hash-mismatch", f"sha256({key})={computed[:12]}... != response_sha256={str(response_sha)[:12]}...")
                )

    check_config_consistency(obj, problems)


def check_config_consistency(obj: dict[str, Any], problems: list[dict[str, str]]) -> None:
    loop = obj.get("loop_config")
    if isinstance(loop, dict):
        env = loop.get("env") if isinstance(loop.get("env"), dict) else {}
        pairs = (
            ("CYBER_LLAMA_LOOP_PASSES", loop.get("passes")),
            ("CYBER_LLAMA_LOOP_MODE", loop.get("mode")),
            ("CYBER_LLAMA_LOOP_ALPHA", loop.get("alpha_0")),
            ("CYBER_LLAMA_LOOP_GAMMA", loop.get("decay_gamma")),
        )
        for env_key, parsed in pairs:
            if env_key in env and parsed is not None:
                env_value = env[env_key]
                parsed_f = as_float(parsed)
                env_f = as_float(env_value)
                if parsed_f is not None and env_f is not None:
                    if not close_enough(parsed_f, env_f):
                        problems.append(fail("loop-env-config-mismatch", f"{env_key}={env_value!r} vs parsed {parsed!r}"))
                elif str(env_value) != str(parsed):
                    problems.append(fail("loop-env-config-mismatch", f"{env_key}={env_value!r} vs parsed {parsed!r}"))
        if "CYBER_LLAMA_LOOP_NORM_MATCH" in env and isinstance(loop.get("norm_match"), bool):
            expected = "1" if loop["norm_match"] else "0"
            if env["CYBER_LLAMA_LOOP_NORM_MATCH"] != expected:
                problems.append(
                    fail(
                        "loop-env-config-mismatch",
                        f"CYBER_LLAMA_LOOP_NORM_MATCH={env['CYBER_LLAMA_LOOP_NORM_MATCH']!r} vs norm_match={loop['norm_match']}",
                    )
                )

    dola = obj.get("dola_config")
    metrics = obj.get("metrics") if isinstance(obj.get("metrics"), dict) else {}
    if isinstance(dola, dict):
        env = dola.get("env") if isinstance(dola.get("env"), dict) else {}
        if "CYBER_LLAMA_DOLA" in env and isinstance(dola.get("enabled"), bool):
            expected = "1" if dola["enabled"] else "0"
            if env["CYBER_LLAMA_DOLA"] != expected:
                problems.append(fail("dola-env-config-mismatch", f"CYBER_LLAMA_DOLA={env['CYBER_LLAMA_DOLA']!r} vs enabled={dola['enabled']}"))
        for env_key, parsed in (
            ("CYBER_LLAMA_DOLA_BETA", dola.get("beta")),
            ("CYBER_LLAMA_DOLA_KL_MAX", dola.get("kl_max")),
            ("CYBER_LLAMA_DOLA_PLAUSIBILITY_ALPHA", dola.get("plausibility_alpha")),
            ("CYBER_LLAMA_DOLA_SHALLOW_PASS", dola.get("shallow_pass")),
        ):
            if env_key in env and parsed is not None:
                env_f, parsed_f = as_float(env[env_key]), as_float(parsed)
                if env_f is not None and parsed_f is not None and not close_enough(env_f, parsed_f):
                    problems.append(fail("dola-env-config-mismatch", f"{env_key}={env[env_key]!r} vs parsed {parsed!r}"))

    if isinstance(dola, dict) and metrics:
        for metric_key, config_key in (
            ("cyber_dola_beta", "beta"),
            ("cyber_dola_kl_max", "kl_max"),
            ("cyber_dola_plausibility_alpha", "plausibility_alpha"),
        ):
            if metric_key in metrics and dola.get(config_key) is not None:
                m, c = as_float(metrics[metric_key]), as_float(dola[config_key])
                if m is not None and c is not None and not close_enough(m, c):
                    problems.append(fail("dola-metric-config-mismatch", f"{metric_key}={metrics[metric_key]!r} vs {config_key}={dola[config_key]!r}"))

    if metrics:
        applied = as_float(metrics.get("cyber_dola_applied_total"))
        attempts = as_float(metrics.get("cyber_dola_attempts_total"))
        if applied is not None and attempts is not None and applied > attempts:
            problems.append(fail("dola-counter-inconsistent", f"applied={applied} > attempts={attempts}"))
        top_changed = as_float(metrics.get("cyber_dola_top_changed_total"))
        if top_changed is not None and attempts is not None and top_changed > attempts:
            problems.append(fail("dola-counter-inconsistent", f"top_changed={top_changed} > attempts={attempts}"))
        depth_min = as_float(metrics.get("cyber_adaptive_depth_min_loops"))
        depth_max = as_float(metrics.get("cyber_adaptive_depth_max_loops"))
        depth_last = as_float(metrics.get("cyber_adaptive_depth_last_n_loops"))
        if depth_min is not None and depth_max is not None and depth_min > depth_max:
            problems.append(fail("adaptive-depth-range-inconsistent", f"min={depth_min} > max={depth_max}"))
        if depth_min is not None and depth_max is not None and depth_last is not None:
            if not (depth_min <= depth_last <= depth_max):
                problems.append(fail("adaptive-depth-last-out-of-range", f"last={depth_last} not in [{depth_min},{depth_max}]"))


def check_controls(obj: dict[str, Any], problems: list[dict[str, str]]) -> str:
    """Return a control summary string: present / absent / not-applicable."""
    applied: list[str] = []

    for out_key, num_keys, den_keys in SPEEDUP_RELATIONS:
        if out_key not in obj:
            continue
        claimed = as_float(obj.get(out_key))
        if claimed is None:
            continue
        numerator = sum_fields(obj, num_keys)
        denominator = sum_fields(obj, den_keys)
        if numerator is None or denominator is None:
            problems.append(
                unverifiable("control-operands-missing", f"{out_key} has no {'+'.join(num_keys)}/{'+'.join(den_keys)} operands")
            )
            applied.append(f"{out_key}:unverifiable")
            continue
        if denominator == 0:
            problems.append(fail("control-denominator-zero", f"{out_key} denominator {'+'.join(den_keys)}=0"))
            applied.append(f"{out_key}:fail")
            continue
        computed = numerator / denominator
        if not close_enough(computed, claimed):
            problems.append(
                fail("control-inconsistent", f"{out_key}={claimed} but {'+'.join(num_keys)}/{'+'.join(den_keys)}={computed}")
            )
            applied.append(f"{out_key}:fail")
        else:
            applied.append(f"{out_key}:present")

    loop = obj.get("loop_config") if isinstance(obj.get("loop_config"), dict) else {}
    passes = as_float(loop.get("passes"))
    if passes is None:
        passes = as_float(obj.get("n_loops"))
    loop_treated = passes is not None and passes > 1
    k1_keys = sorted(k for k in obj if re.search(r"(^|_)k1(_|$)", str(k)))
    if loop_treated:
        if k1_keys:
            applied.append("loop-k1:present")
            k1_core = as_float(obj.get("core_passes_k1"))
            k2_core = as_float(obj.get("core_passes_k2"))
            if k1_core is not None and k2_core is not None and k2_core <= k1_core:
                problems.append(fail("loop-control-not-separated", f"core_passes_k2={k2_core} <= core_passes_k1={k1_core}"))
            if obj.get("k1_off_exact") is True:
                off_diff = as_float(obj.get("max_logit_diff_k1_off"))
                if off_diff is not None and off_diff != 0.0:
                    problems.append(fail("loop-control-inconsistent", f"k1_off_exact=true but max_logit_diff_k1_off={off_diff}"))
        else:
            problems.append(
                unverifiable(
                    "matched-control-loop-k1-absent",
                    f"loop passes={passes:g} but no in-row K=1 control field",
                )
            )
            applied.append("loop-k1:absent")

    dola = obj.get("dola_config") if isinstance(obj.get("dola_config"), dict) else {}
    metrics = obj.get("metrics") if isinstance(obj.get("metrics"), dict) else {}
    dola_enabled = dola.get("enabled") is True or as_float(metrics.get("cyber_dola_enabled")) == 1.0
    if dola_enabled:
        shallow = as_float(dola.get("shallow_pass"))
        cross_pass = as_float(metrics.get("cyber_dola_cross_pass_available"))
        claimed_kl = as_float(metrics.get("cyber_dola_last_kl"))
        if cross_pass == 1.0 or (shallow is not None and passes is not None and passes > shallow):
            applied.append("dola-deep-shallow:present")
        else:
            problems.append(
                unverifiable(
                    "matched-control-dola-cross-pass-absent",
                    "DoLa enabled but no shallow/deep pass or cross-pass availability",
                )
            )
            applied.append("dola-deep-shallow:absent")
        if claimed_kl is not None and claimed_kl > 0 and cross_pass != 1.0:
            problems.append(unverifiable("dola-kl-without-cross-pass", f"kl={claimed_kl} without cross-pass control"))

    if not applied:
        return "not-applicable"
    if any(item.endswith((":fail", ":absent", ":unverifiable")) for item in applied):
        return "incomplete:" + ",".join(applied)
    return "present:" + ",".join(applied)


def check_duplicate_and_chain_fields(obj: dict[str, Any], problems: list[dict[str, str]], previous_sha: str | None) -> None:
    index = obj.get("index")
    if index is not None and (not isinstance(index, int) or isinstance(index, bool) or index < 0):
        problems.append(fail("index-invalid", f"index={index!r}"))
    for key in ("prev_receipt_sha256", "parent_receipt_sha256"):
        if key in obj:
            value = obj[key]
            if value in (None, "", "GENESIS"):
                continue
            if not is_sha64(value):
                problems.append(fail("chain-link-invalid", f"{key}={value!r}"))
            elif previous_sha is not None and value != previous_sha:
                problems.append(fail("chain-link-broken", f"{key}={str(value)[:12]}... != previous {previous_sha[:12]}..."))


# ---------------------------------------------------------------------------
# File-level judge
# ---------------------------------------------------------------------------


def scheme_of(line: str, obj: dict[str, Any]) -> tuple[str, dict[str, str] | None]:
    if TRAILING_SHA_RE.search(line):
        return "legacy-original-order", None
    declared = obj.get("hash_canonicalization")
    if declared == SORTED_CANONICALIZATION:
        return "sorted-canonical", None
    if declared is not None:
        return "unknown", unverifiable("canonicalization-unknown", f"hash_canonicalization={declared!r}")
    return "unknown", unverifiable("canonicalization-undeclared", "no trailing receipt_sha256 and no hash_canonicalization")


def check_hash(line: str, obj: dict[str, Any], scheme: str, problems: list[dict[str, str]]) -> str:
    """Return verified / failed / unverifiable / skipped and record problems."""
    claimed = obj.get("receipt_sha256")
    if not is_sha64(claimed):
        return "skipped"  # already reported by required-field check
    if obj.get("hash_alg") not in (None, "sha256"):
        problems.append(unverifiable("hash-alg-unsupported", f"hash_alg={obj.get('hash_alg')!r}"))
        return "unverifiable"
    if scheme == "legacy-original-order":
        match = TRAILING_SHA_RE.search(line)
        assert match is not None
        trailing = match.group(2)
        if trailing != claimed:
            problems.append(fail("receipt-sha256-field-mismatch", f"trailing {trailing[:12]}... != parsed {claimed[:12]}..."))
            return "failed"
        stripped = line[: match.start()] + "}"
        computed = sha256_bytes(stripped.encode("utf-8"))
        if computed != claimed:
            problems.append(fail("receipt-sha256-tamper", f"claimed {claimed[:12]}... computed {computed[:12]}..."))
            return "failed"
        return "verified"
    if scheme == "sorted-canonical":
        canonical_line = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if line != canonical_line:
            problems.append(unverifiable("row-not-canonical-sorted", "row bytes differ from canonical sorted compact JSON"))
            return "unverifiable"
        payload = {k: v for k, v in obj.items() if k != "receipt_sha256"}
        canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        computed = sha256_bytes(canonical_payload.encode("utf-8"))
        if computed != claimed:
            problems.append(fail("receipt-sha256-tamper", f"claimed {claimed[:12]}... computed {computed[:12]}..."))
            return "failed"
        return "verified"
    return "skipped"


def file_in_scope_by_name(path: Path) -> bool:
    return any(path.name.startswith(prefix) for prefix in SCOPE_FILE_PREFIXES)


def row_in_scope(path: Path, obj: dict[str, Any], force_scope: bool = False) -> bool:
    if force_scope or file_in_scope_by_name(path):
        return True
    suite = obj.get("suite")
    return isinstance(suite, str) and any(suite.startswith(prefix) for prefix in SCOPE_SUITE_PREFIXES)


def judge_file(path: Path, repo: Path, force_scope: bool = False) -> dict[str, Any]:
    try:
        rel = path.resolve().relative_to(repo).as_posix()
    except ValueError:
        rel = path.resolve().as_posix()
    entry: dict[str, Any] = {
        "path": rel,
        "in_scope": True,
        "rows": 0,
        "rows_out_of_scope": 0,
        "verified": 0,
        "unverifiable": 0,
        "failed": 0,
        "hash_verified": 0,
        "hash_unverifiable": 0,
        "hash_failed": 0,
        "schemes": {},
        "controls": {},
        "provenance": {"path_anchors": sorted(set()), "hash_anchors": sorted(set()), "strength": "NODATA:no-rows"},
        "file_problems": [],
        "row_problems": [],
    }
    try:
        text = path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        entry["in_scope"] = file_in_scope_by_name(path)
        if entry["in_scope"]:
            entry["file_problems"].append(fail("file-read-failed", str(exc)))
        return entry

    lines = text.splitlines()
    if not (file_in_scope_by_name(path) or force_scope):
        # Peek at the first parseable row to decide whether the file is in scope.
        probe: dict[str, Any] | None = None
        for raw in lines:
            if not raw.strip():
                continue
            try:
                candidate = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(candidate, dict):
                probe = candidate
            break
        if probe is None or not row_in_scope(path, probe, force_scope):
            entry["in_scope"] = False
            entry["rows"] = sum(1 for raw in lines if raw.strip())
            return entry

    path_anchors: set[str] = set()
    hash_anchors: set[str] = set()
    seen_receipt_shas: dict[str, int] = {}
    model_hash: dict[str, str] = {}
    lib_hash: dict[str, str] = {}
    server_hash: dict[str, str] = {}
    indexes: list[int] = []
    previous_sha: str | None = None

    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            # We only know scope from the file name here.
            if not (file_in_scope_by_name(path) or force_scope):
                entry["rows_out_of_scope"] += 1
                continue
            entry["rows"] += 1
            entry["failed"] += 1
            entry["row_problems"].append({"line": lineno, **fail("invalid-json", str(exc))})
            continue
        if not isinstance(obj, dict):
            if not (file_in_scope_by_name(path) or force_scope):
                entry["rows_out_of_scope"] += 1
                continue
            entry["rows"] += 1
            entry["failed"] += 1
            entry["row_problems"].append({"line": lineno, **fail("non-object-row", type(obj).__name__)})
            continue
        if not row_in_scope(path, obj, force_scope):
            entry["rows_out_of_scope"] += 1
            continue

        entry["rows"] += 1
        problems: list[dict[str, str]] = []

        scheme, scheme_problem = scheme_of(line, obj)
        entry["schemes"][scheme] = entry["schemes"].get(scheme, 0) + 1
        declared = obj.get("hash_canonicalization")
        if declared is not None and scheme != "sorted-canonical":
            problems.append(
                unverifiable(
                    "canonicalization-declaration-mismatch",
                    f"declared {declared!r} but row layout is {scheme}",
                )
            )
        if scheme_problem:
            problems.append(scheme_problem)
            entry["hash_unverifiable"] += 1
        else:
            hash_result = check_hash(line, obj, scheme, problems)
            if hash_result == "verified":
                entry["hash_verified"] += 1
            elif hash_result == "unverifiable":
                entry["hash_unverifiable"] += 1
            elif hash_result == "failed":
                entry["hash_failed"] += 1

        check_identity_and_required(obj, problems)
        check_producer_judge(obj, problems)
        if obj.get("schema") == V1_SCHEMA:
            check_schema_v1(obj, problems)
        control_summary = check_controls(obj, problems)
        entry["controls"][control_summary] = entry["controls"].get(control_summary, 0) + 1
        check_duplicate_and_chain_fields(obj, problems, previous_sha)

        for key in PATH_ANCHOR_KEYS:
            if nonempty_str(obj.get(key)):
                path_anchors.add(key)
        for key in HASH_ANCHOR_KEYS:
            if is_sha64(obj.get(key)):
                hash_anchors.add(key)
        for path_key, hash_key, registry in (
            ("model_path", "model_sha256", model_hash),
            ("libllama_path", "libllama_sha256", lib_hash),
            ("server_bin_path", "server_bin_sha256", server_hash),
        ):
            p, h = obj.get(path_key), obj.get(hash_key)
            if nonempty_str(p) and is_sha64(h):
                if p in registry and registry[p] != h:
                    problems.append(fail("provenance-hash-drift", f"{path_key}={p!r} has {registry[p][:12]}... and {h[:12]}..."))
                registry[p] = h

        receipt_sha = obj.get("receipt_sha256")
        if is_sha64(receipt_sha):
            if receipt_sha in seen_receipt_shas:
                problems.append(fail("duplicate-receipt-sha256", f"same as line {seen_receipt_shas[receipt_sha]}"))
            else:
                seen_receipt_shas[receipt_sha] = lineno
            previous_sha = receipt_sha
        index = obj.get("index")
        if isinstance(index, int) and not isinstance(index, bool):
            indexes.append(index)

        severities = {p["severity"] for p in problems}
        if "FAIL" in severities:
            entry["failed"] += 1
            verdict = "FAILED"
        elif "UNVERIFIABLE" in severities:
            entry["unverifiable"] += 1
            verdict = "UNVERIFIABLE"
        else:
            entry["verified"] += 1
            verdict = "VERIFIED"
        if problems:
            for item in problems:
                entry["row_problems"].append({"line": lineno, "verdict": verdict, **item})

    if indexes:
        expected = list(range(len(indexes)))
        if indexes != expected:
            entry["file_problems"].append(fail("index-chain-not-sequential", f"indexes={indexes}"))

    if entry["rows"] > 0:
        if not path_anchors:
            entry["file_problems"].append(fail("provenance-anchor-absent", "no model/lib/server path anchor in any row"))
        entry["provenance"] = {
            "path_anchors": sorted(path_anchors),
            "hash_anchors": sorted(hash_anchors),
            "strength": "path+hash" if hash_anchors else "path-only",
        }
    if entry["rows"] == 0:
        entry["in_scope"] = False
    return entry


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


def make_report(repo: Path, files: list[dict[str, Any]], generated_at: str) -> dict[str, Any]:
    in_scope = [f for f in files if f["in_scope"]]
    out_scope = [f for f in files if not f["in_scope"]]
    total = sum(f["rows"] for f in in_scope)
    verified = sum(f["verified"] for f in in_scope)
    unverifiable = sum(f["unverifiable"] for f in in_scope)
    failed = sum(f["failed"] for f in in_scope)
    file_problems = [
        {"path": f["path"], **p} for f in in_scope for p in f["file_problems"]
    ]
    row_problems = [
        {"path": f["path"], **p} for f in in_scope for p in f["row_problems"]
    ]
    controls: dict[str, int] = {}
    for f in in_scope:
        for key, count in f["controls"].items():
            controls[key.split(":", 1)[0]] = controls.get(key.split(":", 1)[0], 0) + count

    if total == 0:
        verdict = "NODATA:no-cyber-llama-receipt-rows"
    elif failed or file_problems:
        verdict = "FAIL-CLOSED:integrity-failures"
    elif unverifiable:
        verdict = "FAIL-CLOSED:unverifiable-rows"
    elif verified == total:
        verdict = "OK:cyber-llama-receipts-verified"
    else:
        verdict = "FAIL-CLOSED:incomplete"

    provenance = {}
    for f in in_scope:
        provenance[f["path"]] = f["provenance"]

    remaining_gaps: list[str] = []
    if unverifiable:
        codes: dict[str, int] = {}
        for item in row_problems:
            if item["severity"] == "UNVERIFIABLE":
                codes[item["code"]] = codes.get(item["code"], 0) + 1
        detail = ", ".join(f"{code}={count}" for code, count in sorted(codes.items()))
        remaining_gaps.append(f"{unverifiable} unverifiable row(s): {detail}")
    if failed:
        remaining_gaps.append(f"{failed} failed row(s) - see problems")
    path_only = [f["path"] for f in in_scope if f["provenance"]["strength"] == "path-only"]
    if path_only:
        remaining_gaps.append(
            f"path-only provenance (no hash anchor) in {len(path_only)} file(s): {', '.join(path_only)}"
        )
    expected_ab = repo / "reports" / "receipts" / "cyber_llama_loop_ab_bench_v7.jsonl"
    if not expected_ab.is_file():
        remaining_gaps.append(
            "reports/receipts/cyber_llama_loop_ab_bench_v7.jsonl absent: v7/v8 loop A/B rows are NODATA for this run"
        )
    remaining_gaps.append(
        "self-hash has no external anchor: a tamper that also recomputes receipt_sha256 is not detectable from the receipt alone"
    )
    remaining_gaps.append(
        "judge is not registered in Makefile/CMake (out of scope for this task): run scripts/verify/test_cyber_llama_receipt_judge.sh manually"
    )

    return {
        "schema": "cyber.cyber_llama_receipt_judge_report.v1",
        "generated_by": "scripts/verify/cyber_llama_receipt_judge.py",
        "generated_at_utc": generated_at,
        "requirement": "Plan 46 REQ-CC-17 (NEW-SEAM-CC-8 independent judge, producer != judge)",
        "repo": str(repo),
        "verdict": verdict,
        "counts": {
            "files_discovered": len(files),
            "files_in_scope": len(in_scope),
            "files_out_of_scope": len(out_scope),
            "rows_in_scope": total,
            "verified": verified,
            "unverifiable": unverifiable,
            "failed": failed,
            "hash_verified": sum(f["hash_verified"] for f in in_scope),
            "hash_unverifiable": sum(f["hash_unverifiable"] for f in in_scope),
            "hash_failed": sum(f["hash_failed"] for f in in_scope),
            "row_problems": len(row_problems),
            "file_problems": len(file_problems),
        },
        "controls": controls,
        "provenance": provenance,
        "files": in_scope,
        "out_of_scope_files": [{"path": f["path"], "rows": f["rows"]} for f in out_scope],
        "problems": file_problems + row_problems,
        "registration_notes": [
            "Standalone judge: imports only the Python standard library; no emitter/generator import.",
            "Schemes: legacy rows hash the exact original-order payload before the trailing receipt_sha256 field; schema-versioned rows declare sorted canonical JSON and hash the row without receipt_sha256.",
            "A row with an unrecognized layout/canonicalization is UNVERIFIABLE, never OK.",
            "Self-hash verification has no external anchor: a tamper that also recomputes receipt_sha256 is not detectable from the receipt alone.",
            "Matched controls are checked where the row claims a comparison; loop treatments without an in-row K=1 control are UNVERIFIABLE.",
            "This judge is not registered in Makefile/CMake (not owned by this task); run it directly or via its wrapper.",
        ],
        "remaining_gaps": remaining_gaps,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent cyber-llama receipt judge (REQ-CC-17)")
    parser.add_argument("--repo", default=".", help="repository root (default: .)")
    parser.add_argument("--files", nargs="*", help="explicit JSONL files (default: discover reports/receipts/*.jsonl)")
    parser.add_argument("--include-archive", action="store_true", help="also scan reports/receipts/archive/*.jsonl")
    parser.add_argument("--report", help=f"report path (default: <repo>/{DEFAULT_REPORT})")
    parser.add_argument("--no-report", action="store_true", help="do not write a JSON report")
    parser.add_argument("--json", action="store_true", help="print the report JSON to stdout")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"cyber_llama_receipt_judge: invalid --repo: {args.repo}", file=sys.stderr)
        return 4

    if args.files:
        paths = []
        for item in args.files:
            path = Path(item)
            if not path.is_absolute():
                path = repo / path
            if not path.is_file():
                print(f"cyber_llama_receipt_judge: file not found: {item}", file=sys.stderr)
                return 4
            paths.append(path)
    else:
        receipts = repo / "reports" / "receipts"
        if not receipts.is_dir():
            print(f"cyber_llama_receipt_judge: NODATA:receipts-dir-missing: {receipts}", file=sys.stderr)
            return 3
        paths = sorted(p for p in receipts.glob("*.jsonl") if p.is_file())
        if args.include_archive:
            archive = receipts / "archive"
            paths += sorted(p for p in archive.glob("*.jsonl") if p.is_file())

    files = [judge_file(path, repo, force_scope=bool(args.files)) for path in paths]
    generated_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = make_report(repo, files, generated_at)

    counts = report["counts"]
    for entry in report["files"]:
        print(
            f"{entry['path']}: rows={entry['rows']} verified={entry['verified']} "
            f"unverifiable={entry['unverifiable']} failed={entry['failed']} "
            f"hash_verified={entry['hash_verified']} hash_unverifiable={entry['hash_unverifiable']} "
            f"hash_failed={entry['hash_failed']} schemes={entry['schemes']} "
            f"provenance={entry['provenance']['strength']}"
        )
        for item in entry["file_problems"] + entry["row_problems"][:10]:
            line = f":{item['line']}" if "line" in item else ""
            print(f"  {item['severity']} {entry['path']}{line} [{item['code']}] {item['detail']}", file=sys.stderr)
        extra = len(entry["row_problems"]) - 10
        if extra > 0:
            print(f"  ... {extra} more row problems", file=sys.stderr)
    print(
        f"COUNTS: files_in_scope={counts['files_in_scope']} rows={counts['rows_in_scope']} "
        f"verified={counts['verified']} unverifiable={counts['unverifiable']} failed={counts['failed']} "
        f"hash_verified={counts['hash_verified']} hash_unverifiable={counts['hash_unverifiable']} "
        f"hash_failed={counts['hash_failed']}"
    )
    print(f"VERDICT: {report['verdict']}")

    if not args.no_report:
        report_path = Path(args.report) if args.report else repo / DEFAULT_REPORT
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"REPORT: {report_path}")
    if args.json:
        print(json.dumps(report, indent=2))

    if report["verdict"].startswith("OK:"):
        return 0
    if report["verdict"].startswith("NODATA:"):
        return 3
    return 3


if __name__ == "__main__":
    sys.exit(main())
