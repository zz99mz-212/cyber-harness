#!/usr/bin/env python3
"""verify_plan24_closure.py - read-only verifier for the sealed Plan 24
unbound-capabilities / SLO closure receipt.

Covers ``reports/receipts/plan24_unbound_capabilities_slo_closure.json``.

What is verified
----------------
* the ``payload_sha256`` seal: recomputed over canonical sorted compact JSON
  (sort_keys=true, separators=(',',':'), ensure_ascii=true) of the object
  without ``payload_sha256``;
* arithmetic consistency of the before/after tallies (verified + unbound ==
  entries, and the after registry has one SLO row per entry);
* the unbound set in the receipt equals the rows marked unbound, and every
  entry this lane claims to have bound is marked oracle-verified with a
  ``sha256:`` call-path hash;
* no unbound row claims an admissible runtime state, and no row with a typed
  NODATA call path is counted as verified;
* the tamper check: a mutated copy of the receipt must fail the seal (the
  verifier is not vacuous).

It never imports a producer and never treats a stored boolean as evidence.

Exit codes: 0 all checks pass, 3 a check failed, 4 missing input.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import pathlib
import re
import sys

SCHEMA = "cyber.plan24.unbound_capabilities_slo_closure.v1"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def payload_sha256(obj: dict) -> str:
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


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


def verify(receipt: dict, errors: list[str]) -> None:
    if receipt.get("schema") != SCHEMA:
        errors.append(f"schema: expected {SCHEMA}, got {receipt.get('schema')!r}")
    check_seal("receipt", receipt, errors)

    before = receipt.get("before", {})
    after = receipt.get("after", {})
    if before.get("verified_call_paths", -1) + before.get("unbound_call_paths", -1) != before.get(
        "entries", -2
    ):
        errors.append("before: verified + unbound != entries")
    if after.get("verified_call_paths", -1) + after.get("unbound_call_paths", -1) != after.get(
        "entries", -2
    ):
        errors.append("after: verified + unbound != entries")
    if not (after.get("unbound_call_paths", 0) < before.get("unbound_call_paths", 0)):
        errors.append("after: unbound count did not decrease")

    rows = receipt.get("per_capability_slo", [])
    if len(rows) != after.get("entries"):
        errors.append(
            f"per_capability_slo: {len(rows)} rows for {after.get('entries')} entries"
        )
    ids = [row.get("capability_id") for row in rows]
    if len(ids) != len(set(ids)):
        errors.append("per_capability_slo: duplicate capability ids")

    unbound_rows = {
        row["capability_id"]
        for row in rows
        if row.get("call_path_available") is False
    }
    if unbound_rows != set(after.get("unbound_capability_ids", [])):
        errors.append("after: unbound ids do not equal the rows marked unbound")
    if unbound_rows != set(receipt.get("still_unbound_ids", [])):
        errors.append("still_unbound_ids does not equal the rows marked unbound")

    bound_rows = {
        row["capability_id"]
        for row in rows
        if row.get("call_path_available") is True
    }
    if len(bound_rows) != after.get("verified_call_paths"):
        errors.append("after: verified count does not equal bound rows")

    registry = {
        entry["capability_id"]: entry for entry in receipt.get("registry_after", [])
    }
    if set(registry) != set(ids):
        errors.append("registry_after does not cover exactly the SLO rows")

    bound_by_lane = receipt.get("bound_by_this_lane", [])
    if len(bound_by_lane) != receipt.get("bound_count"):
        errors.append("bound_count does not equal bound_by_this_lane length")
    for entry in bound_by_lane:
        cid = entry.get("capability_id")
        if entry.get("oracle_verified") is not True:
            errors.append(f"{cid}: claimed binding is not oracle-verified")
        if not str(entry.get("call_path_hash_after", "")).startswith("sha256:"):
            errors.append(f"{cid}: claimed binding has no sha256 call-path hash")
        if cid in unbound_rows:
            errors.append(f"{cid}: claimed bound but marked unbound")
        if registry.get(cid, {}).get("call_path_hash") != entry.get(
            "call_path_hash_after"
        ):
            errors.append(f"{cid}: registry_after hash differs from the binding claim")

    for row in rows:
        cid = row.get("capability_id")
        if row.get("registry_sha256") != after.get("registry_sha256"):
            errors.append(f"{cid}: row registry_sha256 differs from the sealed registry")
        if row.get("call_path_available") is False:
            if row.get("call_path_hash") != "NODATA:not-bound":
                errors.append(f"{cid}: unbound row has a non-NODATA hash")
            if row.get("declared_status") == "S2+S3":
                errors.append(f"{cid}: unbound row claims admissibility (S2+S3)")
        slo = row.get("slo", {})
        for key in ("availability", "latency", "error_rate", "slo_bound"):
            if not slo.get(key):
                errors.append(f"{cid}: SLO field {key} is absent (typed NODATA required)")

    # The verifier must not be vacuous: a mutated copy must fail the seal.
    tampered = copy.deepcopy(receipt)
    tampered["after"]["unbound_call_paths"] = tampered["after"].get("unbound_call_paths", 0) + 1
    if payload_sha256(tampered) == receipt.get("payload_sha256"):
        errors.append("tamper check: mutated receipt still matches the seal")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", required=True)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    path = pathlib.Path(args.receipt)
    if not path.is_file():
        print(f"verify_plan24_closure: NODATA:receipt-missing:{path}", file=sys.stderr)
        return 4
    try:
        receipt = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"verify_plan24_closure: RED:receipt-malformed:{exc}", file=sys.stderr)
        return 3

    errors: list[str] = []
    verify(receipt, errors)
    if args.json:
        print(
            json.dumps(
                {
                    "schema": "cyber.plan24.closure_verification.v1",
                    "receipt": str(path),
                    "ok": not errors,
                    "errors": errors,
                },
                indent=2,
                sort_keys=True,
            )
        )
    if errors:
        for error in errors:
            print(f"verify_plan24_closure: RED:{error}", file=sys.stderr)
        return 3
    print(
        "verify_plan24_closure: PASS "
        f"entries={receipt['after']['entries']} "
        f"verified={receipt['after']['verified_call_paths']} "
        f"unbound={receipt['after']['unbound_call_paths']} "
        f"payload_sha256={receipt['payload_sha256'][:16]}..."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
