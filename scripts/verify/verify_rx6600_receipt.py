#!/usr/bin/env python3
"""Verify the sealed RX 6600 GPU hardware-envelope receipt.

The receipt is sealed the same way the metrology receipts are:

    payload_sha256 = sha256(canonical_json(payload))
    receipt_sha256 = sha256(schema + "|" + payload_sha256 + "|" + canonical_json(payload))

where canonical JSON is sorted keys with no whitespace.  This verifier
recomputes both digests, proves that a mutated payload fails the seal (tamper
detection), and - when a live RX 6600 is present - compares the static device
facts in the receipt against /sys/class/drm.  Volatile telemetry is a snapshot
and is not re-compared.

Exit codes: 0 sealed (and live evidence agrees or is absent), 2 seal/live
mismatch, 3 receipt unreadable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

DEFAULT_RECEIPT = Path("reports/receipts/rx6600_gpu_hardware_envelope.json")
DEFAULT_DRM_ROOT = Path("/sys/class/drm")


def canonical(payload: object) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def payload_digest(payload: object) -> str:
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def receipt_digest(schema: str, payload_sha: str, payload: object) -> str:
    text = f"{schema}|{payload_sha}|{canonical(payload)}"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def tamper_check(document: dict) -> bool:
    """Mutating the payload must break both digests."""
    payload = json.loads(json.dumps(document["payload"]))
    mutated = json.loads(json.dumps(payload))
    marker = mutated.get("device", {})
    if not isinstance(marker, dict):
        return False
    marker["tamper_marker"] = "injected"
    mutated_sha = payload_digest(mutated)
    mutated_receipt = receipt_digest(document["schema"], mutated_sha, mutated)
    return (
        mutated_sha != document["payload_sha256"]
        and mutated_receipt != document["receipt_sha256"]
    )


def live_device(drm_root: Path) -> dict | None:
    """First AMD NAVI23 card under drm_root, or None."""
    if not drm_root.is_dir():
        return None
    for card in sorted(drm_root.glob("card*")):
        device = card / "device"
        try:
            vendor = (device / "vendor").read_text().strip()
            device_id = (device / "device").read_text().strip()
        except OSError:
            continue
        if vendor.lower() == "0x1002" and device_id.lower() == "0x73ff":
            facts = {
                "card_node": card.name,
                "vendor_id": 0x1002,
                "device_id": 0x73FF,
                "driver": "",
                "pci_slot": "",
                "vram_total_bytes": None,
            }
            try:
                uevent = (device / "uevent").read_text()
                for line in uevent.splitlines():
                    if line.startswith("DRIVER="):
                        facts["driver"] = line.split("=", 1)[1]
                    elif line.startswith("PCI_SLOT_NAME="):
                        facts["pci_slot"] = line.split("=", 1)[1]
            except OSError:
                pass
            try:
                facts["vram_total_bytes"] = int(
                    (device / "mem_info_vram_total").read_text().strip()
                )
            except (OSError, ValueError):
                pass
            return facts
    return None


def compare_live(payload: dict, live: dict) -> list[str]:
    errors: list[str] = []
    device = payload.get("device", {})
    expected = {
        "vendor_id": device.get("vendor_id"),
        "device_id": device.get("device_id"),
        "pci_slot": device.get("pci_slot"),
        "driver": device.get("driver"),
        "vram_total_bytes": device.get("vram_total_bytes"),
    }
    actual = {
        "vendor_id": live.get("vendor_id"),
        "device_id": live.get("device_id"),
        "pci_slot": live.get("pci_slot"),
        "driver": live.get("driver"),
        "vram_total_bytes": live.get("vram_total_bytes"),
    }
    for key, wanted in expected.items():
        if wanted is None or wanted == "":
            continue
        if actual.get(key) != wanted:
            errors.append(f"live {key}={actual.get(key)!r} != receipt {wanted!r}")
    return errors


def verify(receipt_path: Path, drm_root: Path, require_live: bool) -> int:
    try:
        document = json.loads(receipt_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"NODATA:receipt-unreadable:{exc}", file=sys.stderr)
        return 3

    errors: list[str] = []
    for key in ("schema", "payload", "payload_sha256", "receipt_sha256"):
        if key not in document:
            errors.append(f"missing field {key}")
    if errors:
        for error in errors:
            print(f"FAIL {error}")
        return 2

    payload = document["payload"]
    recomputed_payload = payload_digest(payload)
    recomputed_receipt = receipt_digest(
        document["schema"], document["payload_sha256"], payload
    )
    if recomputed_payload != document["payload_sha256"]:
        errors.append("payload_sha256 mismatch")
    if recomputed_receipt != document["receipt_sha256"]:
        errors.append("receipt_sha256 mismatch")
    tamper_ok = tamper_check(document)
    if not tamper_ok:
        errors.append("tamper check did not detect a mutated payload")

    live_state = "NODATA:no-rx6600-on-this-host"
    live = live_device(drm_root)
    if live is not None:
        live_state = f"MEASURED:{live['card_node']}"
        errors.extend(compare_live(payload, live))
        if require_live and not live:
            errors.append("no live RX 6600")
    elif require_live:
        errors.append("no live RX 6600 but --require-live was given")

    print(f"receipt   {receipt_path}")
    print(f"schema    {document['schema']}")
    print(f"payload   {recomputed_payload}")
    print(f"receipt   {recomputed_receipt}")
    print(f"tamper    {'detected' if tamper_ok else 'NOT-DETECTED'}")
    print(f"live      {live_state}")
    if errors:
        for error in errors:
            print(f"FAIL {error}")
        return 2
    print("VERDICT   SEALED:payload-and-receipt-match")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, default=DEFAULT_RECEIPT)
    parser.add_argument("--drm-root", type=Path, default=DEFAULT_DRM_ROOT)
    parser.add_argument("--require-live", action="store_true")
    args = parser.parse_args(argv)
    return verify(args.receipt, args.drm_root, args.require_live)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
