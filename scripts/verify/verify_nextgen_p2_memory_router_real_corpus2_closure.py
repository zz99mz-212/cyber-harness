#!/usr/bin/env python3
"""verify_nextgen_p2_memory_router_real_corpus2_closure.py - independent
read-only verifier for the P2-MR2 real-corpus memory-router graph+gate closure receipt.

Checks:
  * receipt JSON has schema/payload/payload_sha256/canonicalization;
  * payload_sha256 recomputes via the declared canonical JSON rule;
  * every recorded file hash (payload.files) and fixture file hash matches disk;
  * preregistration sha256 matches;
  * in-memory tamper mutation changes payload_sha256 and a tampered receipt copy
    with the original sha is rejected.
Exit 0 on PASS, 1 on any FAIL. No network, no writes.
"""
import copy
import hashlib
import json
import os
import sys

DEFAULT = "reports/receipts/nextgen_p2_memory_router_real_corpus2_closure.json"


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(receipt_path):
    fails = []
    with open(receipt_path, "r", encoding="utf-8") as f:
        receipt = json.load(f)
    for k in ("schema", "payload", "payload_sha256", "payload_sha256_canonicalization"):
        if k not in receipt:
            fails.append(f"missing top-level field {k}")
    if fails:
        return fails, None
    payload = receipt["payload"]
    recomputed = sha256_bytes(canon(payload))
    if recomputed != receipt["payload_sha256"]:
        fails.append(f"payload_sha256 mismatch recomputed={recomputed} stored={receipt['payload_sha256']}")
    files = payload.get("files") or []
    checked = 0
    for entry in files:
        p = entry.get("path")
        want = entry.get("sha256")
        if not p or not want:
            fails.append("malformed files entry")
            continue
        if not os.path.exists(p):
            fails.append(f"missing file: {p}")
            continue
        got = sha256_file(p)
        checked += 1
        if got != want:
            fails.append(f"file hash mismatch {p}: got={got} want={want}")
    fixture_blocks = []
    if isinstance(payload.get("real_corpus"), dict):
        fixture_blocks.append(("real_corpus", payload["real_corpus"]))
    if isinstance(payload.get("fixtures"), dict):
        for bname, b in payload["fixtures"].items():
            if isinstance(b, dict):
                fixture_blocks.append((bname, b))
    for bname, fixture in fixture_blocks:
        for key, val in fixture.items():
            if not key.endswith("_path") or not isinstance(val, str):
                continue
            want = fixture.get(key[:-5] + "_sha256")
            if want:
                if not os.path.exists(val):
                    fails.append(f"missing fixture {bname}.{key} {val}")
                    continue
                got = sha256_file(val)
                checked += 1
                if got != want:
                    fails.append(f"fixture hash mismatch {bname}.{key} {val}: got={got} want={want}")
        for key, val in fixture.items():
            if not key.endswith("_manifest_path") or not isinstance(val, str):
                continue
            want = fixture.get(key.replace("_path", "_sha256"))
            if want:
                if not os.path.exists(val):
                    fails.append(f"missing fixture {bname}.{key} {val}")
                    continue
                got = sha256_file(val)
                checked += 1
                if got != want:
                    fails.append(f"fixture hash mismatch {bname}.{key} {val}: got={got} want={want}")
    prereg = payload.get("preregistration", {})
    if prereg.get("path") and prereg.get("sha256"):
        pp = prereg["path"]
        if os.path.exists(pp):
            checked += 1
            if sha256_file(pp) != prereg["sha256"]:
                fails.append(f"preregistration hash mismatch {pp}")
        else:
            fails.append(f"preregistration missing {pp}")
    tampered = copy.deepcopy(payload)
    tampered["schema"] = str(tampered.get("schema", "")) + "-tampered"
    tampered_sha = sha256_bytes(canon(tampered))
    if tampered_sha == recomputed:
        fails.append("tamper test did not change payload_sha256")
    tampered_receipt = copy.deepcopy(receipt)
    tampered_receipt["payload"] = tampered
    tampered_accepted = sha256_bytes(canon(tampered_receipt["payload"])) == tampered_receipt["payload_sha256"]
    if tampered_accepted:
        fails.append("tampered receipt was accepted")
    info = {
        "payload_sha256": recomputed,
        "files_checked": checked,
        "tampered_payload_sha256": tampered_sha,
        "tamper_differs": tampered_sha != recomputed,
        "tampered_copy_rejected": not tampered_accepted,
        "verifier_sha256": sha256_file(os.path.abspath(__file__)),
    }
    return fails, info


def main():
    args = sys.argv[1:]
    path = DEFAULT
    if args:
        if args[0] in ("--verify", "-f"):
            if len(args) > 1:
                path = args[1]
        else:
            path = args[0]
    fails, info = verify(path)
    if fails:
        print("FAIL")
        for f in fails:
            print(" -", f)
        return 1
    print("PASS")
    print(json.dumps(info, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
