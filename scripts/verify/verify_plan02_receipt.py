#!/usr/bin/env python3
"""Verify a sealed Plan 02 admission-frontier receipt.

The receipt seals its own payload: `payload_sha256` is the SHA-256 of the
canonical JSON object with `payload_sha256` removed. Canonicalization is
json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=True), so the
digest is independent of key order, whitespace and the writer's locale.

Any 1-bit change to a sealed field changes the canonical bytes and is reported
as RED, never as a warning.

Usage: scripts/verify/verify_plan02_receipt.py <receipt.json> [--files]

Exit codes: 0 = OK, 1 = RED (tampered / malformed), 2 = usage error.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys

CANONICALIZATION = "json sort_keys=true separators=(',',':') ensure_ascii=true over object without payload_sha256"


def canonical_payload(receipt: dict) -> bytes:
    body = {k: v for k, v in receipt.items() if k != "payload_sha256"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def verify(receipt_path: pathlib.Path, check_files: bool) -> list[str]:
    errors: list[str] = []
    try:
        receipt = json.loads(receipt_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return [f"NODATA:receipt-unreadable:{exc}"]

    if not isinstance(receipt, dict):
        return ["RED:receipt-not-an-object"]
    sealed = receipt.get("payload_sha256")
    if not isinstance(sealed, str) or len(sealed) != 64:
        return ["RED:payload_sha256-missing-or-malformed"]

    if receipt.get("payload_sha256_canonicalization") != CANONICALIZATION:
        errors.append("RED:canonicalization-unspecified")
    recomputed = hashlib.sha256(canonical_payload(receipt)).hexdigest()
    if recomputed != sealed:
        errors.append(f"RED:payload-tampered:sealed={sealed}:recomputed={recomputed}")

    if check_files:
        root = receipt_path.resolve().parents[2]
        for entry in receipt.get("files", []):
            if entry.get("role") == "shared-registration":
                # Shared files are edited concurrently by other lanes: the
                # recorded hash documents this lane's view, not ownership.
                continue
            path = root / entry["path"]
            if not path.is_file():
                errors.append(f"NODATA:file-absent:{entry['path']}")
                continue
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if digest != entry.get("sha256"):
                errors.append(
                    f"RED:file-hash-mismatch:{entry['path']}:recorded={entry.get('sha256')}:actual={digest}"
                )
    return errors


def main(argv: list[str]) -> int:
    if len(argv) < 2 or len(argv) > 3:
        print(__doc__, file=sys.stderr)
        return 2
    receipt_path = pathlib.Path(argv[1])
    check_files = len(argv) == 3 and argv[2] == "--files"
    errors = verify(receipt_path, check_files)
    if errors:
        for error in errors:
            print(error)
        print("VERDICT: RED")
        return 1
    print(f"VERDICT: OK payload_sha256={json.loads(receipt_path.read_text())['payload_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
