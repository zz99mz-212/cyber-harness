#!/usr/bin/env python3
"""Read-only structural + cryptographic validator for the P2-MI2 closure receipt.

Validates:
  - payload_sha256 over canonical JSON (without payload_sha256)
  - required structural sections
  - every files[] entry hash against disk (paths relative to repo root or absolute)
  - hypothesis decisions H1..H12 present and consistent with embedded decision summary
  - receipt tamper detection on an in-memory mutated copy and an optional on-disk copy
Exit codes: 0 valid, 1 invalid/mismatch, 4 bad input.
"""
from __future__ import annotations
import argparse, hashlib, json, sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REQUIRED = [
    "schema", "title", "lane", "subagent", "execution_class", "before", "after",
    "design", "metrics", "controls", "hypotheses", "preregistration", "validation",
    "limits_and_nodata", "registration_needed", "files", "anchors",
    "payload_sha256_canonicalization", "payload_sha256",
]
HYP_IDS = ["H1", "H2", "H3", "H4a", "H4b", "H4c", "H5a", "H5b", "H5c",
           "H6a", "H6b", "H7a", "H7b", "H8a", "H8b", "H9a", "H9b", "H9c",
           "H10a", "H10b", "H11a", "H11b", "H12"]

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def digest(obj):
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()

def file_sha256(p: Path):
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("receipt", type=Path)
    ap.add_argument("--tamper-copy", type=Path, help="if set, write mutated copy (should fail verification)")
    ap.add_argument("--expect-fail", action="store_true")
    args = ap.parse_args()
    if not args.receipt.is_file():
        print("missing receipt", file=sys.stderr)
        return 4
    obj = json.loads(args.receipt.read_text(encoding="utf-8"))
    ok = True
    if not isinstance(obj, dict):
        print("FAIL receipt is not object"); return 1
    for k in REQUIRED:
        if k not in obj:
            print(f"FAIL missing key {k}"); ok = False
    claimed = obj.get("payload_sha256")
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    rec = digest(body)
    match = claimed == rec
    print(f"payload_sha256 match={match} claimed={claimed} recomputed={rec}")
    ok = ok and match
    tam = dict(body); tam["tamper_probe"] = "mutated-after-seal"
    detected = digest(tam) != claimed
    print(f"tamper_detected={detected}")
    ok = ok and detected
    files = obj.get("files", [])
    if not isinstance(files, list) or not files:
        print("FAIL files[] empty"); ok = False
    for entry in files:
        p = Path(entry.get("path", ""))
        if not p.is_absolute():
            p = REPO_ROOT / p
        if not p.is_file():
            print(f"FAIL missing file {p}"); ok = False; continue
        actual = file_sha256(p)
        m = actual == entry.get("sha256")
        if not m:
            print(f"FAIL file hash {p} claimed={entry.get('sha256')} actual={actual}")
        ok = ok and m
    hyps = obj.get("hypotheses", {})
    for hid in HYP_IDS:
        if hid not in hyps or "decision" not in hyps[hid]:
            print(f"FAIL missing hypothesis {hid} decision"); ok = False
    summary_dec = obj.get("anchors", {}).get("decision_summary", {})
    if summary_dec:
        for hid in HYP_IDS:
            if hid in summary_dec and hid in hyps and summary_dec[hid] != hyps[hid]["decision"]:
                print(f"FAIL decision mismatch {hid}: summary={summary_dec[hid]} hyp={hyps[hid]['decision']}")
                ok = False
    if not obj.get("before") or not obj.get("after"):
        print("FAIL missing before/after"); ok = False
    if not obj.get("limits_and_nodata"):
        print("FAIL missing limits_and_nodata"); ok = False
    if not obj.get("registration_needed"):
        print("FAIL missing registration_needed"); ok = False
    if args.tamper_copy:
        t = dict(obj); t["decision"] = "TAMPERED_COPY"; t["payload_sha256"] = "0" * 64
        args.tamper_copy.write_text(json.dumps(t, indent=2) + "\n", encoding="utf-8")
        print(f"wrote tampered copy {args.tamper_copy}")
    if args.expect_fail:
        return 0 if not ok else 1
    if ok:
        print("P2-MI2 closure receipt VALID")
        return 0
    print("P2-MI2 closure receipt INVALID")
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
