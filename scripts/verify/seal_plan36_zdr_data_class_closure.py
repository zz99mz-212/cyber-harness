#!/usr/bin/env python3
"""Seal and verify the Plan 36 ZDR data-class closure receipt.

The receipt is a self-sealed JSON document: ``payload_sha256`` is the SHA-256
of the canonical JSON payload (sorted keys, compact separators, ASCII) of the
receipt without that field. This script never produces evidence by itself: it
only seals a hand-written payload and re-checks the claims that can be checked
on disk (file hashes, retained test logs, two-sided cut-wires).

Modes
-----
  seal_plan36_zdr_data_class_closure.py --seal   [RECEIPT]
  seal_plan36_zdr_data_class_closure.py --verify [RECEIPT] [--root DIR]
  seal_plan36_zdr_data_class_closure.py --tamper-test [RECEIPT]

Exit codes
----------
0  seal written / every check passed / both tamper cases rejected
1  a check failed (including a tamper case that was NOT rejected)
4  invocation or missing-input error
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
import tempfile
from pathlib import Path

DEFAULT_RECEIPT = "reports/receipts/plan36_zdr_data_class_closure.json"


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


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def verify(receipt_path: Path, root: Path) -> int:
    receipt = load(receipt_path)
    failures: list[str] = []

    recorded = receipt.get("payload_sha256", "")
    actual = canonical_payload_sha256(receipt)
    if recorded != actual:
        failures.append(f"payload_sha256 mismatch: recorded {recorded} actual {actual}")
    else:
        print(f"PASS payload_sha256 {actual}")

    for rel_path, expected in sorted(receipt.get("files_sha256", {}).items()):
        path = root / rel_path
        if not path.is_file():
            failures.append(f"missing file: {rel_path}")
            continue
        current = sha256_file(path)
        if current != expected:
            failures.append(
                f"file hash mismatch: {rel_path} recorded {expected} actual {current}"
            )
        else:
            print(f"PASS file {rel_path}")

    for entry in receipt.get("tests", []):
        log = entry.get("log")
        expected = entry.get("log_sha256")
        if not log or not expected:
            continue
        path = Path(log)
        if not path.is_file():
            print(f"NODATA log-not-retained: {log} (recorded {expected})")
            continue
        current = sha256_file(path)
        if current != expected:
            failures.append(f"test log hash mismatch: {log} recorded {expected} actual {current}")
        else:
            print(f"PASS test log {log}")

    for wire in receipt.get("controls", []):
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
            failures.append(f"cut-wire {name} claims one side without a typed proof obligation")
        else:
            suffix = "" if wire.get("two_sided") is not False else f" ({status})"
            print(f"PASS two-sided cut-wire {name}{suffix}")

    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print("plan36_zdr_data_class_closure: all checks passed")
    return 0


def expect_rejected(receipt: dict, mutate, why: str, root: Path) -> bool:
    tampered = copy.deepcopy(receipt)
    mutate(tampered)
    with tempfile.TemporaryDirectory(prefix="p36b_tamper_") as scratch:
        path = Path(scratch) / "receipt.json"
        path.write_text(json.dumps(tampered, indent=1), encoding="utf-8")
        quiet = verify(path, root)
    if quiet == 0:
        print(f"FAIL tamper case NOT rejected: {why}")
        return False
    print(f"PASS tamper case rejected: {why}")
    return True


def tamper_test(receipt_path: Path, root: Path) -> int:
    receipt = load(receipt_path)

    def flip_field(body: dict) -> None:
        after = body.setdefault("after", {})
        after["gap_status"] = "EVIDENCED"

    def collapse_wire(body: dict) -> None:
        wires = body.get("controls") or []
        if not wires:
            raise SystemExit("no controls to tamper with")
        wires[0]["cut"] = wires[0].get("enabled")

    ok = expect_rejected(receipt, flip_field,
                         "payload field changed, seal left stale", root)
    # Re-seal the semantic tamper so only the control check can catch it.
    tampered = copy.deepcopy(receipt)
    collapse_wire(tampered)
    tampered["payload_sha256"] = canonical_payload_sha256(tampered)
    with tempfile.TemporaryDirectory(prefix="p36b_tamper2_") as scratch:
        path = Path(scratch) / "receipt.json"
        path.write_text(json.dumps(tampered, indent=1), encoding="utf-8")
        rc = verify(path, root)
    if rc == 0:
        print("FAIL tamper case NOT rejected: re-sealed one-sided cut-wire")
        ok = False
    else:
        print("PASS tamper case rejected: re-sealed one-sided cut-wire")
    return 0 if ok else 1


def seal(receipt_path: Path) -> int:
    receipt = load(receipt_path)
    receipt.pop("payload_sha256", None)
    receipt["payload_sha256"] = canonical_payload_sha256(receipt)
    receipt_path.write_text(
        json.dumps(receipt, indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"sealed {receipt_path} payload_sha256 {receipt['payload_sha256']}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", nargs="?", default=DEFAULT_RECEIPT)
    parser.add_argument("--root", default=".", help="repository root")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--seal", action="store_true")
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--tamper-test", action="store_true")
    args = parser.parse_args()

    receipt_path = Path(args.receipt)
    if not receipt_path.is_file():
        print(f"FAIL receipt missing: {receipt_path}")
        return 4
    root = Path(args.root)
    if args.seal:
        return seal(receipt_path)
    if args.tamper_test:
        return tamper_test(receipt_path, root)
    return verify(receipt_path, root)


if __name__ == "__main__":
    sys.exit(main())
