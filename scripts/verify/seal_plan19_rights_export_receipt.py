#!/usr/bin/env python3
"""Seal or verify the Plan 19 rights/export/resource-bars closure receipt.

Uses the house generic scheme recognised by scripts/verify/verify_json_receipts.py:

    payload_sha256 = sha256(canonical JSON of the receipt object without
                            payload_sha256), canonical = sort_keys=True,
                            separators=(',', ':'), ensure_ascii=False, UTF-8

Modes
-----
  seal_plan19_rights_export_receipt.py --seal   RECEIPT.json
  seal_plan19_rights_export_receipt.py --verify RECEIPT.json [--tamper]

--verify recomputes the seal from the file bytes.  --tamper additionally
mutates a copy in memory and asserts the stored seal no longer matches (the
receipt is never rewritten by the verification path).

Exit codes: 0 sealed/verified (and tamper rejected), 1 mismatch, 4 bad input.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def canonical(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(obj: object) -> str:
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def seal(path: Path) -> int:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        print("receipt is not a JSON object", file=sys.stderr)
        return 4
    obj.pop("payload_sha256", None)
    obj["payload_sha256"] = digest(obj)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"sealed {path}: payload_sha256={obj['payload_sha256']}")
    return 0


def verify(path: Path, tamper: bool) -> int:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict) or "payload_sha256" not in obj:
        print("receipt has no payload_sha256", file=sys.stderr)
        return 4
    claimed = obj["payload_sha256"]
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    recomputed = digest(body)
    match = claimed == recomputed
    print(f"payload_sha256 claimed={claimed}")
    print(f"payload_sha256 recomputed={recomputed} match={match}")
    rc = 0 if match else 1
    if tamper:
        body["tamper_probe"] = "mutated-after-seal"
        tampered = digest(body)
        detected = tampered != claimed
        print(f"tamper probe digest={tampered} detected={detected}")
        rc = rc if detected else 1
    return rc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("receipt", type=Path)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--seal", action="store_true")
    mode.add_argument("--verify", action="store_true")
    ap.add_argument("--tamper", action="store_true")
    args = ap.parse_args()
    if not args.receipt.is_file():
        print(f"missing receipt: {args.receipt}", file=sys.stderr)
        return 4
    return seal(args.receipt) if args.seal else verify(args.receipt, args.tamper)


if __name__ == "__main__":
    raise SystemExit(main())
