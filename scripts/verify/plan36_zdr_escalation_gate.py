#!/usr/bin/env python3
"""Verify the sealed Plan 36 ZDR/data-class + escalation-control closure receipt.

Checks, in order:
  1. payload_sha256 equals SHA-256 of the canonical JSON payload (sorted keys,
     compact separators, ASCII) of the receipt without that field.
  2. every files_sha256 entry still matches the file on disk.
  3. every retained test log matches its recorded log_sha256 (a log that no
     longer exists is reported as not-retained, not silently passed).
  4. every cut_wire is TWO-SIDED: the enabled and cut outcomes are present and
     different, so a one-directional claim cannot pass - unless the wire
     explicitly declares two_sided=false with a typed PROOF-OBL/NODATA status
     for the missing side (a declared obligation, never a silent pass).

Nothing here re-runs the tests; it verifies the receipt against the tree.
Exit status is 0 only when every check passes.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path


def canonical_payload_sha256(receipt: dict) -> str:
    body = dict(receipt)
    body.pop("payload_sha256", None)
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "receipt",
        nargs="?",
        default="reports/receipts/plan36_zdr_escalation_closure.json",
    )
    parser.add_argument("--root", default=".", help="repository root")
    args = parser.parse_args()

    receipt_path = Path(args.receipt)
    if not receipt_path.is_file():
        print(f"FAIL receipt missing: {receipt_path}")
        return 1
    receipt = json.loads(receipt_path.read_text())
    root = Path(args.root)
    failures: list[str] = []

    expected = receipt.get("payload_sha256", "")
    actual = canonical_payload_sha256(receipt)
    if expected != actual:
        failures.append(f"payload_sha256 mismatch: recorded {expected} actual {actual}")
    else:
        print(f"PASS payload_sha256 {actual}")

    for rel_path, recorded in sorted(receipt.get("files_sha256", {}).items()):
        path = root / rel_path
        if not path.is_file():
            failures.append(f"missing file: {rel_path}")
            continue
        current = sha256_file(path)
        if current != recorded:
            failures.append(f"file hash mismatch: {rel_path} recorded {recorded} actual {current}")
        else:
            print(f"PASS file {rel_path}")

    for entry in receipt.get("tests", []):
        log = entry.get("log")
        recorded = entry.get("log_sha256")
        if not log or not recorded:
            continue
        path = Path(log)
        if not path.is_file():
            print(f"NODATA log-not-retained: {log} (recorded {recorded})")
            continue
        current = sha256_file(path)
        if current != recorded:
            failures.append(f"test log hash mismatch: {log} recorded {recorded} actual {current}")
        else:
            print(f"PASS test log {log}")

    for wire in receipt.get("cut_wires", []):
        name = wire.get("id", "?")
        enabled = wire.get("enabled")
        cut = wire.get("cut")
        status = str(wire.get("status", ""))
        if not enabled or not cut:
            failures.append(f"cut-wire {name} is one-sided (enabled={enabled!r} cut={cut!r})")
        elif enabled == cut:
            failures.append(f"cut-wire {name} does not differ between enabled and cut")
        elif wire.get("two_sided") is False and not (
            status.startswith("PROOF-OBL") or status.startswith("NODATA")
        ):
            failures.append(
                f"cut-wire {name} claims one side without a typed proof obligation"
            )
        else:
            suffix = "" if wire.get("two_sided") is not False else f" ({status})"
            print(f"PASS two-sided cut-wire {name}{suffix}")

    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print("plan36_zdr_escalation_gate: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
