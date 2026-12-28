#!/usr/bin/env python3
"""Seal or verify the P2-MI1 next-gen mechanistic interpretability R&D closure receipt.

Canonical seal scheme (matches scripts/verify/seal_nextgen_p2_causal_world_closure.py):
    payload_sha256 = sha256(canonical JSON of the receipt object without
                            payload_sha256), canonical = sort_keys=True,
                            separators=(',', ':'), ensure_ascii=False, UTF-8

Modes
-----
  seal_nextgen_p2_interpretability_closure.py --seal   RECEIPT.json
  seal_nextgen_p2_interpretability_closure.py --verify RECEIPT.json [--no-files] [--tamper]
  seal_nextgen_p2_interpretability_closure.py --tamper-copy SRC DST

--verify recomputes the seal from file bytes and re-hashes every entry in the
receipt's files[] list (paths relative to the repository root unless absolute).
--tamper mutates a copy in memory and asserts the stored seal no longer matches.
Exit codes: 0 sealed/verified, 1 mismatch, 4 bad input.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def canonical(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(obj: object) -> str:
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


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
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    print(f"sealed {path}: payload_sha256={obj['payload_sha256']}")
    return 0


def verify_files(obj: dict) -> bool:
    entries = obj.get("files", [])
    if not isinstance(entries, list):
        print("files[] is not a list", file=sys.stderr)
        return False
    ok = True
    for entry in entries:
        rel = entry.get("path")
        claimed = entry.get("sha256")
        if not isinstance(rel, str) or not isinstance(claimed, str):
            print(f"malformed files[] entry: {entry!r}", file=sys.stderr)
            ok = False
            continue
        path = Path(rel)
        if not path.is_absolute():
            path = REPO_ROOT / path
        if not path.is_file():
            print(f"file hash MISSING: {rel}")
            ok = False
            continue
        actual = file_sha256(path)
        match = actual == claimed
        print(f"file sha256 {rel}: claimed={claimed} actual={actual} match={match}")
        ok = ok and match
    return ok


def verify(path: Path, tamper: bool, check_files: bool) -> int:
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
    if check_files and not verify_files(obj):
        rc = 1
    if tamper:
        body["tamper_probe"] = "mutated-after-seal"
        tampered = digest(body)
        detected = tampered != claimed
        print(f"tamper probe digest={tampered} detected={detected}")
        if not detected:
            rc = 1
    return rc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("receipt", type=Path, nargs="?")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--seal", action="store_true")
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--tamper-copy", nargs=2, metavar=("SRC", "DST"))
    ap.add_argument("--tamper", action="store_true")
    ap.add_argument("--no-files", action="store_true",
                    help="skip re-hashing the receipt files[] entries")
    args = ap.parse_args()
    if args.tamper_copy:
        src, dst = Path(args.tamper_copy[0]), Path(args.tamper_copy[1])
        obj = json.loads(src.read_text(encoding="utf-8"))
        obj["decision"] = "TAMPERED_COPY"
        obj["payload_sha256"] = hashlib.sha256(b"tampered").hexdigest()
        dst.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
        return 0
    if args.receipt is None:
        print("missing receipt", file=sys.stderr)
        return 4
    if not args.receipt.is_file():
        print(f"missing receipt: {args.receipt}", file=sys.stderr)
        return 4
    if args.seal:
        return seal(args.receipt)
    return verify(args.receipt, args.tamper, not args.no_files)


if __name__ == "__main__":
    raise SystemExit(main())
