#!/usr/bin/env python3
"""verify_plan13_mechanisms.py - read-only verification of the Plan 13 mechanism closure receipt.

Checks, without writing or rebuilding anything:
  * the receipt parses as a JSON object and declares its schema;
  * its ``payload_sha256`` self-seal recomputes under the declared
    canonicalization (json sort_keys=True separators=(',',':')
    ensure_ascii=True over the object without ``payload_sha256``);
  * every recorded ``source_sha256`` binding matches the file on disk;
  * the receipt claims no mechanism advantage;
  * a tampered COPY (advantage_claimed flipped) is rejected by the seal.

Exit codes: 0 every check PASS, 1 any FAIL, 2 usage/runtime error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve()
DEFAULT_REPO = SCRIPT_PATH.parents[2]
RECEIPT_REL = "reports/receipts/plan13_missing_mechanisms_closure.json"
SEAL_FIELD = "payload_sha256"
SHA64 = re.compile(r"^[0-9a-f]{64}$")


def canonical(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path):
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=str(DEFAULT_REPO))
    args = parser.parse_args()
    repo = Path(args.repo).resolve()

    checks: list[tuple[str, str, str]] = []

    def add(cid: str, status: str, detail: str) -> None:
        checks.append((cid, status, detail))

    path = repo / RECEIPT_REL
    try:
        receipt = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[FAIL] receipt: cannot read {path}: {exc}")
        return 1
    if not isinstance(receipt, dict):
        print("[FAIL] receipt: not a JSON object")
        return 1
    add("receipt:file", "PASS", f"schema={receipt.get('schema')!r}")

    claimed = receipt.get(SEAL_FIELD)
    body = {k: v for k, v in receipt.items() if k != SEAL_FIELD}
    if isinstance(claimed, str) and SHA64.fullmatch(claimed):
        got = sha256_hex(canonical(body))
        if got == claimed:
            add("receipt:seal", "PASS", f"{SEAL_FIELD} matches")
        else:
            add("receipt:seal", "FAIL", f"claimed={claimed} recomputed={got}")
    else:
        add("receipt:seal", "FAIL", f"{SEAL_FIELD} missing/invalid: {claimed!r}")

    bindings = receipt.get("source_sha256", {})
    if isinstance(bindings, dict) and bindings:
        bad = 0
        for rel, expected in sorted(bindings.items()):
            actual = sha256_file(repo / rel)
            if actual != expected:
                bad += 1
                add(f"source:{rel}", "FAIL", f"claimed={expected} actual={actual}")
        add("receipt:sources", "PASS" if bad == 0 else "FAIL",
            f"{len(bindings) - bad}/{len(bindings)} source bindings match")
    else:
        add("receipt:sources", "NODATA", "no source_sha256 bindings")

    if receipt.get("advantage_claimed") is False:
        add("receipt:advantage", "PASS", "advantage_claimed=False")
    else:
        add("receipt:advantage", "FAIL",
            f"advantage_claimed={receipt.get('advantage_claimed')!r}")

    tampered = dict(body)
    tampered["advantage_claimed"] = True
    tampered_seal = sha256_hex(canonical(tampered))
    if tampered_seal != claimed:
        add("receipt:tamper", "PASS",
            f"mutated advantage_claimed recomputes {tampered_seal} != claimed {claimed}")
    else:
        add("receipt:tamper", "FAIL", "tamper produced the claimed seal")

    for cid, status, detail in checks:
        print(f"[{status}] {cid}: {detail}")
    counts = {s: sum(1 for _, st, _ in checks if st == s)
              for s in ("PASS", "FAIL", "NODATA")}
    print(f"verify_plan13_mechanisms: PASS={counts['PASS']} FAIL={counts['FAIL']} "
          f"NODATA={counts['NODATA']} rc={1 if counts['FAIL'] else 0}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
