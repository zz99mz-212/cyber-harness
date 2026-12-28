#!/usr/bin/env python3
"""Seal and verify reports/receipts/plan23_federation_authority_tls_closure.json.

Canonical form: the receipt object without `payload_sha256`, serialized as
JSON with sorted keys, `(',', ':')` separators and UTF-8, hashed with SHA-256.

Usage:
  python3 scripts/verify/seal_plan23_federation_authority_tls_receipt.py            # seal
  python3 scripts/verify/seal_plan23_federation_authority_tls_receipt.py --verify   # verify
  python3 scripts/verify/seal_plan23_federation_authority_tls_receipt.py \
      --verify --tamper-field transport                      # negative control

Exit codes: 0 sealed / payload matches, 1 tampered, 2 unreadable receipt.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

DEFAULT_RECEIPT = (
    pathlib.Path(__file__).resolve().parents[2]
    / "reports"
    / "receipts"
    / "plan23_federation_authority_tls_closure.json"
)


def payload_bytes(obj: dict) -> bytes:
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", default=str(DEFAULT_RECEIPT))
    parser.add_argument("--verify", action="store_true")
    parser.add_argument(
        "--tamper-field",
        default="",
        help="mutate one top-level field before verifying (negative control)",
    )
    args = parser.parse_args(argv)

    path = pathlib.Path(args.receipt)
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"NODATA:receipt-unreadable:{exc}", file=sys.stderr)
        return 2

    if args.tamper_field:
        obj[args.tamper_field] = "TAMPERED"

    digest = hashlib.sha256(payload_bytes(obj)).hexdigest()
    if args.verify or args.tamper_field:
        stored = obj.get("payload_sha256", "")
        ok = stored == digest and not args.tamper_field
        print(f"payload_sha256={stored}")
        print(f"recomputed={digest}")
        print("VERDICT:", "PASS:payload-bound" if ok else "RED:tamper-detected")
        return 0 if ok else 1

    obj["payload_sha256"] = digest
    path.write_text(
        json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"sealed {path} payload_sha256={digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
