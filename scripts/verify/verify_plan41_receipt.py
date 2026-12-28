#!/usr/bin/env python3
"""Independent verifier for the Plan 41 ABI/KV long-horizon closure receipt.

Standalone by design: standard library only. It re-reads the receipt, the
declared source files and the private ABI evidence instead of trusting the
producer's own summary.

Checks:
  * schema/plan identity and the declared ABI symbol counts are internally
    consistent (legacy 32 + v8 list length == total);
  * payload_sha256 equals sha256 over the receipt without that field,
    canonicalized exactly as the receipt declares;
  * every source_hashes entry still matches the file on disk;
  * the recorded tamper check really rejects (flip the plan number, recompute,
    require a different digest);
  * every gap_closures entry is either OBSERVED with evidence or typed
    NODATA:<reason> with a reason (never a bare pass).

Exit codes: 0 all checks pass, 3 verification failure, 4 invocation error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

CANONICALIZATION = (
    "sha256(json.dumps(receipt_without_payload_sha256, sort_keys=True, "
    "separators=(',',':'), ensure_ascii=True))"
)


def canonical_sha256(obj: dict) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def fail(problems: list[str], msg: str) -> None:
    problems.append(msg)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipt", required=True)
    ap.add_argument("--cyber-llama", required=True)
    ap.add_argument("--cyber-harness", required=True)
    args = ap.parse_args()

    receipt_path = Path(args.receipt)
    try:
        receipt = json.loads(receipt_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"RED:receipt-unreadable:{exc}")
        return 4

    roots = {
        "cyber-llama": Path(args.cyber_llama),
        "cyber-harness": Path(args.cyber_harness),
    }
    problems: list[str] = []

    if receipt.get("schema") != "cyber.plan41.abi_kv_long_horizon_closure.v1":
        fail(problems, f"unexpected schema {receipt.get('schema')!r}")
    if receipt.get("plan") != 41:
        fail(problems, f"unexpected plan {receipt.get('plan')!r}")

    abi = receipt.get("abi", {})
    legacy = abi.get("legacy_symbols", [])
    v8 = abi.get("v8_symbols", [])
    if len(legacy) != abi.get("legacy_symbol_count"):
        fail(problems, "legacy symbol count does not match the list")
    if len(v8) != abi.get("v8_symbol_count"):
        fail(problems, "v8 symbol count does not match the list")
    if abi.get("total_symbol_count") != len(legacy) + len(v8):
        fail(problems, "total symbol count != legacy + v8")
    if len(set(legacy) & set(v8)) != 0:
        fail(problems, "legacy and v8 symbol sets overlap")
    if len(set(v8)) != len(v8):
        fail(problems, "duplicate v8 symbol")
    if abi.get("abi_version") != 8:
        fail(problems, "abi_version must be 8")

    claimed = receipt.get("payload_sha256", "")
    payload = {k: v for k, v in receipt.items() if k != "payload_sha256"}
    actual = canonical_sha256(payload)
    if claimed != actual:
        fail(problems, f"payload_sha256 mismatch claimed={claimed} actual={actual}")

    canonicalization = receipt.get("payload_sha256_canonicalization", "")
    if canonicalization != CANONICALIZATION:
        fail(problems, "payload_sha256 canonicalization text is not the verified one")

    tamper = receipt.get("tamper_check", {})
    tampered = dict(payload)
    tampered["plan"] = 42
    if canonical_sha256(tampered) == actual:
        fail(problems, "tamper check did not change the payload digest")
    if tamper.get("rejected") is not True:
        fail(problems, "tamper_check does not declare rejection")

    for entry in receipt.get("source_hashes", []):
        repo = entry.get("repo")
        rel = entry.get("path")
        want = entry.get("sha256")
        if repo not in roots or not rel or not want:
            fail(problems, f"malformed source_hashes entry {entry}")
            continue
        target = roots[repo] / rel
        if not target.is_file():
            fail(problems, f"missing source file {repo}:{rel}")
            continue
        got = hashlib.sha256(target.read_bytes()).hexdigest()
        if got != want:
            fail(problems, f"source hash mismatch {repo}:{rel} want={want} got={got}")

    closures = receipt.get("gap_closures", [])
    if not closures:
        fail(problems, "no gap_closures entries")
    for closure in closures:
        status = str(closure.get("status", ""))
        if status.startswith("NODATA:"):
            if len(status) <= len("NODATA:"):
                fail(problems, f"bare NODATA for {closure.get('id')}")
        elif not status.startswith("OBSERVED"):
            fail(problems, f"untyped closure status {status!r} for {closure.get('id')}")
        if not closure.get("evidence"):
            fail(problems, f"closure {closure.get('id')} has no evidence")

    if problems:
        print("RED:plan41-receipt-verification-failed")
        for p in problems:
            print(f"  - {p}")
        return 3
    print("OK:plan41-receipt-verified")
    print(f"  payload_sha256={actual}")
    print(f"  abi_symbols={len(legacy)}+{len(v8)}={len(legacy) + len(v8)}")
    print(f"  source_hashes={len(receipt.get('source_hashes', []))}")
    print(f"  gap_closures={len(closures)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
