#!/usr/bin/env python3
"""verify_self_check_runtime_evidence.py - read-only verifier for the sealed
self-check runtime-evidence closure receipts.

Covers:
  reports/receipts/self_check_runtime_evidence_closure.json
  reports/receipts/self_check_runtime_evidence_<capability>.json

What is verified
----------------
* every receipt's ``payload_sha256`` is recomputed over canonical sorted
  compact JSON (sort_keys=true, separators=(',',':'), ensure_ascii=true) of the
  object without ``payload_sha256``;
* the closure's cited per-capability ``file_sha256``/``payload_sha256`` equal
  the bytes on disk;
* the sealed self-check stdout file hashes to the recorded ``sha256`` and its
  per-capability ``receipt`` values equal the per-capability receipts (so a
  receipt cannot be re-labelled into a different run);
* the tier-A stdout is bound the same way for ``bridge.tier_a_libllama``;
* a tampered copy of the closure fails the seal (the verifier is not vacuous).

It never treats a stored boolean as evidence and never imports a producer.

Exit codes: 0 all checks pass, 3 a check failed, 4 missing input.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys

RUNTIME_CAPS = [
    "surface.self_check",
    "upgrade.self",
    "cognitive.generative_discovery",
    "kg.transfer_ledger",
    "ctl.autonomous_pipeline.run_cycle",
]
TIER_A = "bridge.tier_a_libllama"
HEX64 = re.compile(r"^[0-9a-f]{64}$")

CLOSURE_REL = "reports/receipts/self_check_runtime_evidence_closure.json"
PER_CAP_REL = "reports/receipts/self_check_runtime_evidence_{cap}.json"
STDOUT_REL = "reports/receipts/self_check_runtime_evidence_stdout.json"
TIER_A_STDOUT_REL = "reports/receipts/self_check_tier_a_runtime_stdout.json"


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def payload_sha256(obj: dict) -> str:
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def file_sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cap_receipt(report: dict, cap_id: str):
    for entry in report.get("capabilities", []):
        if entry.get("id") == cap_id:
            return entry.get("receipt")
    return None


def check_seal(name: str, obj: dict, errors: list[str]) -> None:
    claimed = obj.get("payload_sha256")
    if not isinstance(claimed, str) or not HEX64.match(claimed):
        errors.append(f"{name}: payload_sha256 missing or not 64 lowercase hex")
        return
    recomputed = payload_sha256(obj)
    if recomputed != claimed:
        errors.append(
            f"{name}: payload_sha256 mismatch claimed={claimed[:16]}... "
            f"recomputed={recomputed[:16]}..."
        )


def verify(repo: pathlib.Path, errors: list[str]) -> None:
    closure_path = repo / CLOSURE_REL
    closure = json.loads(closure_path.read_text(encoding="utf-8"))
    check_seal(CLOSURE_REL, closure, errors)

    stdout_path = repo / STDOUT_REL
    if not stdout_path.is_file():
        errors.append(f"missing sealed stdout: {STDOUT_REL}")
        return
    recorded = closure.get("self_check_stdout", {}).get("sha256")
    observed = file_sha256(stdout_path)
    if recorded != observed:
        errors.append(f"stdout sha256 mismatch recorded={recorded} observed={observed}")
    stdout = json.loads(stdout_path.read_text(encoding="utf-8"))

    tier_a_stdout = {}
    tier_a_path = repo / TIER_A_STDOUT_REL
    if tier_a_path.is_file():
        tier_a_recorded = closure.get("tier_a_run", {}).get("stdout", {}).get("sha256")
        tier_a_observed = file_sha256(tier_a_path)
        if tier_a_recorded != tier_a_observed:
            errors.append(
                f"tier-a stdout sha256 mismatch recorded={tier_a_recorded} "
                f"observed={tier_a_observed}"
            )
        tier_a_stdout = json.loads(tier_a_path.read_text(encoding="utf-8"))

    for entry in closure.get("capabilities", []):
        cap_id = entry.get("capability_id")
        rel = entry.get("receipt_file")
        path = repo / "reports/receipts" / rel
        if not path.is_file():
            errors.append(f"{cap_id}: missing receipt file {rel}")
            continue
        if file_sha256(path) != entry.get("file_sha256"):
            errors.append(f"{cap_id}: file_sha256 does not match {rel}")
        record = json.loads(path.read_text(encoding="utf-8"))
        check_seal(rel, record, errors)
        if record.get("payload_sha256") != entry.get("payload_sha256"):
            errors.append(f"{cap_id}: closure payload_sha256 differs from {rel}")
        bound = record.get("runtime_receipt_sha256")
        if entry.get("runtime_receipt_sha256") != bound:
            errors.append(f"{cap_id}: closure runtime receipt differs from {rel}")
        if cap_id == TIER_A:
            if cap_receipt(tier_a_stdout, cap_id) != bound:
                errors.append(f"{cap_id}: tier-A stdout receipt differs from {rel}")
        elif cap_receipt(stdout, cap_id) != bound:
            errors.append(f"{cap_id}: sealed stdout receipt differs from {rel}")

    for cap_id in RUNTIME_CAPS:
        if not HEX64.match(str(cap_receipt(stdout, cap_id))):
            errors.append(f"{cap_id}: sealed stdout receipt is not 64-hex")


def tamper_check(repo: pathlib.Path, errors: list[str]) -> None:
    closure = json.loads((repo / CLOSURE_REL).read_text(encoding="utf-8"))
    mutated = dict(closure)
    mutated["tamper_probe"] = "verify-self-check-mutated"
    if payload_sha256(mutated) == closure.get("payload_sha256"):
        errors.append("tamper check: a mutated copy still matches its seal")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    args = ap.parse_args()
    repo = (pathlib.Path(args.repo).resolve() if args.repo
            else pathlib.Path(__file__).resolve().parents[2])
    if not (repo / CLOSURE_REL).is_file():
        print(f"NODATA:closure-receipt-missing:{CLOSURE_REL}")
        return 4

    errors: list[str] = []
    verify(repo, errors)
    tamper_check(repo, errors)
    if errors:
        for error in errors:
            print(f"FAIL {error}")
        print(f"verify_self_check_runtime_evidence: {len(errors)} failure(s)")
        return 3
    print("verify_self_check_runtime_evidence: PASS "
          "(seals recomputed, stdout bound, receipts bound, tamper rejected)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
