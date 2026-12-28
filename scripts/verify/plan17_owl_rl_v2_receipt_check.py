#!/usr/bin/env python3
"""Verify reports/receipts/plan17_owl_rl_closure_v2.json.

Checks:
  1. payload_sha256 = sha256(canonical JSON: sort_keys=True, compact
     separators (',', ':'), UTF-8, ensure_ascii=False) excluding
     payload_sha256 itself.
  2. every recorded file exists and matches its sha256 and byte size.
  3. the superseded receipt (if recorded) is still byte-intact by its own
     payload_sha256 (its recorded file hashes are expected stale because its
     owned source files were intentionally extended; it is never edited).

Exit 0 iff payload, every file hash and the superseded payload are intact.
Missing file -> NODATA (exit non-zero); mismatch -> RED (exit non-zero).
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_RECEIPT = ROOT / "reports" / "receipts" / "plan17_owl_rl_closure_v2.json"


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def payload_ok(data: dict) -> bool:
    payload = data.get("payload_sha256")
    if not isinstance(payload, str):
        return False
    body = dict(data)
    body.pop("payload_sha256", None)
    return hashlib.sha256(canonical(body)).hexdigest() == payload


def verify(receipt_path: pathlib.Path) -> int:
    try:
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        print(f"NODATA:receipt-missing:{receipt_path}")
        return 1
    except json.JSONDecodeError as exc:
        print(f"RED:receipt-json-invalid:{exc}")
        return 1

    if not payload_ok(data):
        print("RED:payload-sha-mismatch")
        return 1

    bad = 0
    for entry in data.get("files", []):
        path = ROOT / entry["path"]
        if not path.exists():
            print(f"NODATA:file-missing:{entry['path']}")
            bad += 1
            continue
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != entry["sha256"]:
            print(f"RED:file-sha-mismatch:{entry['path']}")
            bad += 1
            continue
        if "bytes" in entry and len(raw) != entry["bytes"]:
            print(f"RED:file-size-mismatch:{entry['path']}")
            bad += 1

    sup = data.get("supersedes", {}).get("receipt")
    if sup:
        sup_path = ROOT / sup["path"]
        if not sup_path.exists():
            print(f"NODATA:superseded-receipt-missing:{sup['path']}")
            bad += 1
        else:
            sup_data = json.loads(sup_path.read_text(encoding="utf-8"))
            if not payload_ok(sup_data):
                print("RED:superseded-payload-sha-mismatch")
                bad += 1

    print("PASS:payload+files+superseded-payload" if bad == 0 else f"RED:{bad}-check(s)")
    return 0 if bad == 0 else 1


def main() -> int:
    if len(sys.argv) > 1:
        return verify(pathlib.Path(sys.argv[1]))
    return verify(DEFAULT_RECEIPT)


if __name__ == "__main__":
    sys.exit(main())
