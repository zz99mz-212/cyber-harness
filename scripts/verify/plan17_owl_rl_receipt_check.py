#!/usr/bin/env python3
"""Verify reports/receipts/plan17_owl_rl_closure.json.

Recomputes payload_sha256 over the canonical JSON (sort_keys, compact
separators, UTF-8, excluding payload_sha256 itself) and checks every recorded
file hash.  A missing file is NODATA, a mismatched hash is RED.

Exit 0 iff the payload and every file hash are intact.
"""

import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
RECEIPT = ROOT / "reports" / "receipts" / "plan17_owl_rl_closure.json"


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def main() -> int:
    receipt = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else RECEIPT
    data = json.loads(receipt.read_text(encoding="utf-8"))
    payload = data.pop("payload_sha256", None)
    if payload is None:
        print("NODATA:payload_sha256-missing")
        return 1
    got = hashlib.sha256(canonical(data)).hexdigest()
    if got != payload:
        print(f"RED:payload-sha-mismatch:{got}!={payload}")
        return 1

    bad = 0
    for entry in data.get("files", []):
        path = ROOT / entry["path"]
        if not path.exists():
            print(f"NODATA:file-missing:{entry['path']}")
            bad += 1
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != entry["sha256"]:
            print(f"RED:file-sha-mismatch:{entry['path']}")
            bad += 1

    print("PASS:payload+files" if bad == 0 else f"RED:{bad}-file-check(s)")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
