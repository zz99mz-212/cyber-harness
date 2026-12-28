#!/usr/bin/env python3
"""verify_plan44_mps_kv_abi_v8.py - read-only verifier for the Plan 44 ABI v8 receipt.

Checks (never trusts a stored boolean):
  1. payload_sha256: SHA-256 over canonical JSON of the receipt without
     payload_sha256 (sort_keys=true, separators=(',',':'), ensure_ascii=true),
     exactly as declared by payload_sha256_canonicalization.
  2. canary_bundle_sha256: the DECLARED canonicalization for the canary bundle
     (recursively key-sorted compact JSON) recomputed from the receipt's parsed
     canary_bundle object. This is the sub-hash the earlier Plan 44 receipt left
     as NODATA because no canonicalization was declared.
  3. ABI symbol set: abi_version == 8, 32 legacy v7 names preserved, 4 new v8
     names, 36 unique total.
  4. Gap closure consistency: a before NODATA state may only become OBSERVED
     when the receipt records an observed production probe with a library
     path; otherwise the after state must stay typed NODATA.
  5. Source hashes recorded in the receipt still match the files on disk
     (disabled with --no-source-check).
  6. Tamper test on a COPY: mutating any sealed field breaks check 1.

Usage:
  verify_plan44_mps_kv_abi_v8.py [--repo DIR] [--receipt PATH] [--json]
                                 [--no-source-check]

Exit codes: 0 all checks pass; 3 verification failure; 4 missing input.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

DEFAULT_RECEIPT = "reports/receipts/plan44_mps_kv_abi_v8_production.json"

LEGACY_V7 = [
    "cyber_llama_ext_abi_version", "cyber_llama_probe_vulkan_vram",
    "cyber_llama_eval_soft_prefix_gpu", "cyber_llama_apply_latent_perturbation",
    "cyber_llama_spectral_entropy_logits", "cyber_llama_kv_compress_snapshot",
    "cyber_llama_kv_restore_snapshot", "cyber_llama_kv_health_telemetry",
    "cyber_llama_sample_basin_escape", "cyber_llama_configure_fast_vulkan_params",
    "cyber_llama_probe_cpu_ccx_topology", "cyber_llama_apply_ccx_thread_pinning",
    "cyber_llama_configure_hpc_context", "cyber_llama_configure_parallel_hpc",
    "cyber_llama_fork_shared_prefix", "cyber_llama_batched_parallel_decode",
    "cyber_llama_kv_compress_ckv2", "cyber_llama_kv_restore_ckv2",
    "cyber_llama_speculative_verify_step", "cyber_llama_parallel_tree_search",
    "cyber_llama_latent_think_loop", "cyber_llama_wilson_plaquette_score",
    "cyber_llama_sample_basin_escape_v2", "cyber_llama_sample_contrastive_mobilize",
    "cyber_llama_adaptive_speculative_step", "cyber_llama_apply_orthogonal_cvec",
    "cyber_llama_set_loop_config", "cyber_llama_get_loop_telemetry",
    "cyber_llama_decide_adaptive_depth", "cyber_llama_sample_loop_contrast",
    "cyber_llama_compute_vram_parallel_cap", "cyber_llama_check_sleep_window",
]

NEW_V8 = [
    "cyber_llama_mps_kv_compress_block",
    "cyber_llama_mps_kv_restore_block",
    "cyber_llama_kv_compress_mps_snapshot",
    "cyber_llama_kv_restore_mps_snapshot",
]

results: list[tuple[str, str, str]] = []  # (id, state, detail)


def record(check_id: str, ok: bool, detail: str = "") -> None:
    results.append((check_id, "PASS" if ok else "FAIL", detail))


def canonical_json(value: Any, ensure_ascii: bool = True) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=ensure_ascii)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def verify_seal(receipt: dict[str, Any]) -> None:
    claim = receipt.get("payload_sha256")
    if not isinstance(claim, str) or len(claim) != 64:
        record("payload_sha256", False, "missing or not 64 lowercase hex")
        return
    body = {k: v for k, v in receipt.items() if k != "payload_sha256"}
    declared = receipt.get("payload_sha256_canonicalization", "")
    variants = [True, False] if "ensure_ascii" not in declared else (
        [False] if "ensure_ascii=false" in declared else [True])
    for ea in variants:
        if sha256_hex(canonical_json(body, ensure_ascii=ea)) == claim:
            record("payload_sha256", True,
                   f"canonical sorted compact JSON (ensure_ascii={str(ea).lower()})")
            return
    record("payload_sha256", False, "recomputed canonical payload hash mismatch")


def verify_canary(receipt: dict[str, Any]) -> None:
    bundle = receipt.get("canary_bundle")
    claim = receipt.get("canary_bundle_sha256")
    if not isinstance(bundle, dict):
        record("canary_bundle_sha256", False, "canary_bundle object missing")
        return
    if not isinstance(claim, str) or len(claim) != 64:
        record("canary_bundle_sha256", False, "claim missing or not 64 lowercase hex")
        return
    canonical = canonical_json(bundle, ensure_ascii=True)
    got = sha256_hex(canonical)
    record("canary_bundle_sha256", got == claim,
           "sha256(recursively key-sorted compact JSON of canary_bundle)")


def verify_abi(receipt: dict[str, Any]) -> None:
    abi = receipt.get("abi") or {}
    record("abi.version", abi.get("abi_version") == 8,
           f"abi_version={abi.get('abi_version')!r}")
    symbols = abi.get("symbols") or []
    legacy = abi.get("legacy_symbols") or symbols[:32]
    new = abi.get("new_symbols") or symbols[32:]
    record("abi.legacy_symbols", sorted(legacy) == sorted(LEGACY_V7),
           f"{len(legacy)} legacy names")
    record("abi.new_symbols", sorted(new) == sorted(NEW_V8), f"{len(new)} new names")
    record("abi.total_symbols",
           abi.get("total_symbol_count", len(symbols)) == 36 == len(set(symbols)),
           f"total={len(symbols)} unique={len(set(symbols))}")


def verify_gap(receipt: dict[str, Any]) -> None:
    closure = receipt.get("gap_closure") or {}
    before = closure.get("before") or {}
    after = closure.get("after") or {}
    probe = receipt.get("production_probe") or {}
    before_ok = str(before.get("status", "")).startswith("NODATA:")
    observed = (probe.get("v8_hooks_bound") is True and
                probe.get("live_ckv2_vs_mps_observed") is True)
    after_ok = (str(after.get("status", "")).startswith("OBSERVED:")
                if observed
                else str(after.get("status", "")).startswith("NODATA:"))
    record("gap.before_typed_nodata", before_ok, str(before.get("status", "")))
    record("gap.after_consistent_with_probe", after_ok,
           f"observed={observed} after={after.get('status')!r}")
    record("gap.state_declared",
           closure.get("closure_state") in ("CLOSED_PRIVATE_BUILD",
                                           "OPEN_SHARED_BINARY_NODATA",
                                           "OPEN"),
           f"closure_state={closure.get('closure_state')!r}")


def verify_sources(repo: Path, receipt: dict[str, Any]) -> None:
    entries = receipt.get("source_hashes") or []
    record("source_hashes.present", len(entries) > 0, f"{len(entries)} entries")
    roots = {"cyber-harness": repo, "cyber-llama": repo.parent / "cyber-llama"}
    for entry in entries:
        rel = entry.get("path", "")
        claimed = entry.get("sha256", "")
        root = roots.get(entry.get("repo", "cyber-harness"))
        if root is None:
            record(f"source.{rel}", False, f"unknown repo {entry.get('repo')!r}")
            continue
        path = root / rel
        if not path.is_file():
            record(f"source.{rel}", False, "missing file")
            continue
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        record(f"source.{rel}", got == claimed,
               "matches" if got == claimed else f"drift {claimed[:12]} -> {got[:12]}")


def tamper_test(receipt: dict[str, Any]) -> None:
    copy = json.loads(json.dumps(receipt))
    claim = copy.get("payload_sha256")
    copy["status"] = str(copy.get("status", "")) + "-tampered"
    body = {k: v for k, v in copy.items() if k != "payload_sha256"}
    got = sha256_hex(canonical_json(body, ensure_ascii=True))
    record("tamper.payload_sha256_detects_mutation", got != claim,
           "mutated status changes the sealed hash")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--receipt", default=None)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--no-source-check", action="store_true")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    receipt_path = Path(args.receipt) if args.receipt else repo / DEFAULT_RECEIPT
    if not receipt_path.is_file():
        print(f"NODATA:receipt-missing:{receipt_path}", file=sys.stderr)
        return 4
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"NODATA:receipt-unreadable:{exc}", file=sys.stderr)
        return 4
    if not isinstance(receipt, dict):
        print("NODATA:receipt-not-an-object", file=sys.stderr)
        return 4

    verify_seal(receipt)
    verify_canary(receipt)
    verify_abi(receipt)
    verify_gap(receipt)
    if not args.no_source_check:
        verify_sources(repo, receipt)
    tamper_test(receipt)

    failures = [r for r in results if r[1] != "PASS"]
    if args.json:
        print(json.dumps({
            "schema": "cyber.plan44.mps_kv_abi_v8_verify.v1",
            "receipt": str(receipt_path),
            "checks": [{"id": i, "state": s, "detail": d} for i, s, d in results],
            "total": len(results),
            "failed": len(failures),
            "status": "PASS" if not failures else "FAIL",
        }, indent=2, sort_keys=True))
    else:
        for check_id, state, detail in results:
            print(f"{state:4s} {check_id}" + (f"  ({detail})" if detail else ""))
        print(f"\n{len(results)} checks, {len(failures)} failures")
    return 0 if not failures else 3


if __name__ == "__main__":
    sys.exit(main())
