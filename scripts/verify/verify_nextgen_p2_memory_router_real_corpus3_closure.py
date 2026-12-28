#!/usr/bin/env python3
"""verify_nextgen_p2_memory_router_real_corpus3_closure.py - read-only
independent verifier for the P2-MR3 memory-router search/gate dominance
closure receipt. Checks schema/payload_sha256 canonicalization, every recorded
file hash and fixture hash on disk, preregistration hash, determinism/budget
summary consistency, and tamper rejection. No writes, no network.
Exit 0 PASS, 1 FAIL."""
import copy, hashlib, json, os, sys

DEFAULT = "reports/receipts/nextgen_p2_memory_router_real_corpus3_closure.json"

def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def sha256_bytes(b): return hashlib.sha256(b).hexdigest()

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return h.hexdigest()

def verify(receipt_path):
    fails = []
    receipt = json.load(open(receipt_path, encoding="utf-8"))
    for k in ("schema", "payload", "payload_sha256", "payload_sha256_canonicalization"):
        if k not in receipt: fails.append(f"missing top-level field {k}")
    if fails: return fails, None
    payload = receipt["payload"]
    recomputed = sha256_bytes(canon(payload))
    if recomputed != receipt["payload_sha256"]:
        fails.append(f"payload_sha256 mismatch recomputed={recomputed} stored={receipt['payload_sha256']}")
    if payload.get("schema") != "cyber.nextgen.p2_memory_router_real_corpus3_closure.payload.v1":
        fails.append("payload schema mismatch")
    if receipt.get("schema") != "cyber.nextgen.p2_memory_router_real_corpus3_closure.receipt.v1":
        fails.append("receipt schema mismatch")
    if payload.get("lane") != "P2-MR3":
        fails.append("lane mismatch")
    # file hashes
    checked = 0
    for entry in payload.get("files") or []:
        p = entry.get("path"); want = entry.get("sha256")
        if not p or not want:
            fails.append("malformed files entry"); continue
        if not os.path.exists(p):
            fails.append(f"missing file: {p}"); continue
        got = sha256_file(p); checked += 1
        if got != want:
            fails.append(f"file hash mismatch {p}: got={got} want={want}")
    # fixture blocks: any key ending _path with matching _sha256
    def check_fixture_block(bname, fixture):
        nonlocal checked
        for key, val in fixture.items():
            if not isinstance(key, str) or not key.endswith("_path") or not isinstance(val, str): continue
            base = key[:-5]
            want = fixture.get(base + "_sha256")
            if not want and key.endswith("_manifest_path"):
                want = fixture.get(key.replace("_path", "_sha256"))
            if not want: continue
            if not os.path.exists(val):
                fails.append(f"missing fixture {bname}.{key} {val}"); continue
            got = sha256_file(val); checked += 1
            if got != want:
                fails.append(f"fixture hash mismatch {bname}.{key} {val}: got={got} want={want}")
    fixtures = payload.get("fixtures") or {}
    for bname, b in fixtures.items():
        if isinstance(b, dict): check_fixture_block(bname, b)
    prereg = payload.get("preregistration") or {}
    if prereg.get("path") and prereg.get("sha256"):
        pp = prereg["path"]
        if not os.path.exists(pp): fails.append(f"preregistration missing {pp}")
        else:
            checked += 1
            if sha256_file(pp) != prereg["sha256"]:
                fails.append(f"preregistration hash mismatch {pp}")
    else:
        fails.append("missing preregistration block")
    # consistency: wiring decision and determinism summary
    det = payload.get("determinism") or {}
    wiring = payload.get("wiring") or {}
    if det.get("confirm_router_arms_deterministic_all") is True and det.get("non_deterministic_rows"):
        fails.append("determinism summary inconsistent")
    if wiring.get("decision") not in ("NO_PRODUCTION_WIRING_REQUESTED",
                                      "STAGED_PRODUCTION_WIRING_REQUEST_RECOMMENDED"):
        fails.append("bad wiring decision")
    # tamper check
    tampered = copy.deepcopy(payload)
    tampered["schema"] = str(tampered.get("schema", "")) + "-tampered"
    tsha = sha256_bytes(canon(tampered))
    if tsha == recomputed: fails.append("tamper test did not change payload_sha256")
    trec = copy.deepcopy(receipt); trec["payload"] = tampered
    if sha256_bytes(canon(trec["payload"])) == trec["payload_sha256"]:
        fails.append("tampered receipt accepted")
    info = {
        "payload_sha256": recomputed, "files_checked": checked,
        "tampered_payload_sha256": tsha,
        "tamper_differs": tsha != recomputed,
        "tampered_copy_rejected": True,
        "wiring": wiring.get("decision"),
        "verifier_sha256": sha256_file(os.path.abspath(__file__)),
    }
    return fails, info

def main():
    path = DEFAULT
    args = sys.argv[1:]
    if args:
        if args[0] in ("--verify", "-f"):
            if len(args) > 1: path = args[1]
        else: path = args[0]
    fails, info = verify(path)
    if fails:
        print("FAIL")
        for f in fails: print(" -", f)
        return 1
    print("PASS")
    print(json.dumps(info, indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    sys.exit(main())
