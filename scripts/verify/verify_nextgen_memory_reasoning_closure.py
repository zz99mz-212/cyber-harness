#!/usr/bin/env python3
"""verify_nextgen_memory_reasoning_closure.py - independent verifier for the
N5 memory-centric reasoning closure receipt.

Checks (read-only):
  * receipt is valid JSON and has schema/payload/payload_sha256;
  * payload_sha256 recomputes from payload via the declared canonicalization
    (json sort_keys=True, separators=(',', ':'), ensure_ascii=False);
  * every recorded file hash in payload["files"]/["file_hashes"] matches disk;
  * preregistration sha256 matches the recorded file when present;
  * in-memory tamper test: mutating the payload yields a different sha256 and
    the clean receipt verifies while the tampered copy is rejected.

Exit 0 on PASS, 1 on any FAIL. No network, no writes to the repo.
"""
import copy
import hashlib
import json
import os
import sys

DEFAULT = "reports/receipts/nextgen_memory_reasoning_closure.json"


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
    # file hashes
    files = payload.get("files") or payload.get("file_hashes") or []
    checked = 0
    if isinstance(files, dict):
        items = [(k, {"path": k, "sha256": v}) for k, v in files.items() if isinstance(v, str)]
    else:
        items = [(str(i), e) for i, e in enumerate(files) if isinstance(e, dict)]
    for key, entry in items:
        p = entry.get("path") or entry.get("file")
        want = entry.get("sha256") or entry.get("file_sha256")
        if not p or not want:
            continue
        cand = p if os.path.isabs(p) else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", p)
        if not os.path.exists(cand):
            fails.append(f"missing file for hash check: {p}")
            continue
        got = sha256_file(cand)
        checked += 1
        if got != want:
            fails.append(f"file hash mismatch {p}: got={got} want={want}")
    # preregistration
    prereg = payload.get("preregistration")
    if isinstance(prereg, dict) and prereg.get("path") and prereg.get("sha256"):
        pp = prereg["path"]
        if os.path.exists(pp):
            if sha256_file(pp) != prereg["sha256"]:
                fails.append(f"preregistration hash mismatch {pp}")
        else:
            fails.append(f"preregistration missing {pp}")
    # tamper test
    tampered = copy.deepcopy(payload)
    tampered["schema"] = str(tampered.get("schema", "")) + "-tampered"
    tampered_sha = sha256_bytes(canon(tampered))
    if tampered_sha == recomputed:
        fails.append("tamper test did not change payload_sha256")
    # tampered receipt object with original sha must be rejected by the same rule
    tampered_receipt = copy.deepcopy(receipt)
    tampered_receipt["payload"] = tampered
    tampered_ok = sha256_bytes(canon(tampered_receipt["payload"])) == tampered_receipt["payload_sha256"]
    if tampered_ok:
        fails.append("tampered receipt was (incorrectly) accepted")
    info = {
        "payload_sha256": recomputed,
        "files_checked": checked,
        "tampered_payload_sha256": tampered_sha,
        "tamper_differs": tampered_sha != recomputed,
        "tampered_copy_rejected": not tampered_ok,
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
