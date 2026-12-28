#!/usr/bin/env python3
"""Seal or verify the P2-K1 next-gen KV quantization R&D closure receipt.

Canonical seal scheme (same as prior plan50 / next-gen closures):
    payload_sha256 = sha256(canonical JSON of the receipt object without
                            payload_sha256), canonical = sort_keys=True,
                            separators=(',', ':'), ensure_ascii=False, UTF-8

Modes
-----
  seal_nextgen_p2_kv_quant_closure.py --seal   RECEIPT.json
  seal_nextgen_p2_kv_quant_closure.py --verify RECEIPT.json [--no-files] [--tamper]

--verify recomputes the seal from file bytes and re-hashes every entry in the
receipt's files[] list (paths relative to the cyber-harness repository root or
absolute). --tamper mutates a copy in memory and asserts the stored seal no
longer matches. Exit codes: 0 sealed/verified, 1 mismatch, 4 bad input.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CANON_TEXT = (
    "json sort_keys=true separators=(',',':') ensure_ascii=false "
    "over the receipt object excluding payload_sha256"
)


def canonical(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(obj: dict) -> str:
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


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


def verify_files(obj: dict) -> bool:
    entries = obj.get("files", [])
    if not isinstance(entries, list) or not entries:
        print("files[] missing or not a non-empty list", file=sys.stderr)
        return False
    ok = True
    for entry in entries:
        rel = entry.get("path")
        claimed = entry.get("sha256")
        if not isinstance(rel, str) or not isinstance(claimed, str):
            print(f"malformed files[] entry: {entry!r}", file=sys.stderr)
            ok = False
            continue
        p = Path(rel)
        if not p.is_absolute():
            p = REPO_ROOT / p
        if not p.is_file():
            print(f"file hash MISSING: {rel}")
            ok = False
            continue
        actual = file_sha256(p)
        match = actual == claimed
        print(f"file sha256 {rel}: claimed={claimed} actual={actual} match={match}")
        ok = ok and match
    return ok


def verify(path: Path, tamper: bool, check_files: bool) -> int:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(f"unreadable JSON receipt: {exc}", file=sys.stderr)
        return 4
    if not isinstance(obj, dict) or "payload_sha256" not in obj:
        print("receipt has no payload_sha256", file=sys.stderr)
        return 4
    declared = obj.get("payload_sha256_canonicalization")
    if declared is not None and declared != CANON_TEXT:
        print(f"unexpected canonicalization declaration: {declared!r}", file=sys.stderr)
        return 4
    claimed = obj["payload_sha256"]
    recomputed = digest(obj)
    match = claimed == recomputed
    print(f"payload_sha256 claimed={claimed}")
    print(f"payload_sha256 recomputed={recomputed} match={match}")
    rc = 0 if match else 1
    if check_files and not verify_files(obj):
        rc = 1
    if tamper:
        body = copy.deepcopy({k: v for k, v in obj.items() if k != "payload_sha256"})
        body["tamper_probe"] = "mutated-after-seal"
        if "decision" in body and isinstance(body["decision"], dict):
            body["decision"]["summary"] = "TAMPERED"
        tampered = hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
        detected = tampered != claimed
        print(f"tamper probe digest={tampered} detected={detected}")
        if not detected:
            rc = 1
    return rc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("receipt", type=Path)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--seal", action="store_true")
    mode.add_argument("--verify", action="store_true")
    ap.add_argument("--tamper", action="store_true")
    ap.add_argument("--no-files", action="store_true", help="skip files[] hash check")
    args = ap.parse_args()
    if not args.receipt.is_file():
        print(f"missing receipt: {args.receipt}", file=sys.stderr)
        return 4
    if args.seal:
        return seal(args.receipt)
    return verify(args.receipt, args.tamper, not args.no_files)


if __name__ == "__main__":
    raise SystemExit(main())
