#!/usr/bin/env python3
"""verify_nextgen_p2_memory_router_production_closure.py - read-only
independent verifier for the P2-MR4 memory-router production-seam closure
receipt. Checks schema/payload_sha256, every recorded file/fixture hash,
preregistration hash, before/after router unchanged + server changed, existing
receipt hashes, and tamper rejection. Exit 0 PASS, 1 FAIL."""
import copy, hashlib, json, os, sys

DEFAULT = "reports/receipts/nextgen_p2_memory_router_production_closure.json"

def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def sha_bytes(b): return hashlib.sha256(b).hexdigest()

def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return h.hexdigest()

def verify(receipt_path):
    fails = []
    checked = 0
    receipt = json.load(open(receipt_path, encoding="utf-8"))
    for k in ("schema", "payload", "payload_sha256", "payload_sha256_canonicalization"):
        if k not in receipt: fails.append(f"missing top-level field {k}")
    if fails: return fails, None
    payload = receipt["payload"]
    recomputed = sha_bytes(canon(payload))
    if recomputed != receipt["payload_sha256"]:
        fails.append(f"payload_sha256 mismatch recomputed={recomputed} stored={receipt['payload_sha256']}")
    if payload.get("schema") != "cyber.nextgen.p2_memory_router_production_closure.payload.v1":
        fails.append("payload schema mismatch")
    if receipt.get("schema") != "cyber.nextgen.p2_memory_router_production_closure.receipt.v1":
        fails.append("receipt schema mismatch")
    if payload.get("lane") != "P2-MR4":
        fails.append("lane mismatch")
    # files
    for entry in payload.get("files") or []:
        p = entry.get("path"); want = entry.get("sha256")
        if not p or not want:
            fails.append("malformed files entry"); continue
        if not os.path.exists(p):
            fails.append(f"missing file: {p}"); continue
        got = sha_file(p); checked += 1
        if got != want:
            fails.append(f"file hash mismatch {p}: got={got} want={want}")
    # fixtures
    for name, fx in (payload.get("fixtures") or {}).items():
        if isinstance(fx, dict) and fx.get("path") and fx.get("sha256"):
            p = fx["path"]
            if not os.path.exists(p):
                fails.append(f"missing fixture {name}: {p}"); continue
            checked += 1
            if sha_file(p) != fx["sha256"]:
                fails.append(f"fixture hash mismatch {name}: {p}")
    # preregistration
    prereg = payload.get("preregistration") or {}
    if not prereg.get("path") or not prereg.get("sha256"):
        fails.append("missing preregistration")
    elif not os.path.exists(prereg["path"]):
        fails.append(f"missing preregistration file {prereg['path']}")
    else:
        checked += 1
        if sha_file(prereg["path"]) != prereg["sha256"]:
            fails.append("preregistration hash mismatch")
    # before/after invariants
    ba = payload.get("before_after") or {}
    rc = "/home/mike/Documents/Github/cyber-llama"
    if not ba.get("router_implementation_unchanged"):
        fails.append("router implementation marked changed")
    for key, p in (("router_header_after", f"{rc}/include/cyber_llama/memory_chain_router.hpp"),
                   ("router_source_after", f"{rc}/src/cyber/memory_chain_router.cpp"),
                   ("server_cpp_after", f"{rc}/tools/server/server.cpp")):
        if os.path.exists(p):
            checked += 1
            if sha_file(p) != ba.get(key):
                fails.append(f"before_after {key} mismatch on disk")
        else:
            fails.append(f"missing {p}")
    if not ba.get("server_cpp_changed"):
        fails.append("server_cpp not marked changed despite additive hook")
    if ba.get("mr3_verifier_still_passes") is not True:
        fails.append("mr3 verifier did not still pass after untouched router files")
    for key, p in (("existing_mr1_receipt_sha256", "/home/mike/Documents/Github/cyber-harness/reports/receipts/nextgen_p2_memory_router_real_corpus_closure.json"),
                   ("existing_mr2_receipt_sha256", "/home/mike/Documents/Github/cyber-harness/reports/receipts/nextgen_p2_memory_router_real_corpus2_closure.json"),
                   ("existing_mr3_receipt_sha256", "/home/mike/Documents/Github/cyber-harness/reports/receipts/nextgen_p2_memory_router_real_corpus3_closure.json")):
        if os.path.exists(p):
            checked += 1
            if sha_file(p) != ba.get(key):
                fails.append(f"existing receipt changed {key}")
    # wiring/verdict sanity
    wiring = payload.get("wiring") or {}
    if wiring.get("decision") not in (
        "STAGED_PRODUCTION_WIRING_REQUEST_RECOMMENDED_WITH_CAVEATS",
        "STAGED_PRODUCTION_WIRING_REQUEST_RECOMMENDED",
        "NO_PRODUCTION_WIRING_REQUESTED"):
        fails.append("bad wiring decision")
    if wiring.get("production_wired") is not False:
        fails.append("production_wired must be false")
    hyp = payload.get("hypotheses") or {}
    if (hyp.get("M2_mr3_confirm_parity") or {}).get("verdict") != "PASS":
        fails.append("M2 parity not PASS")
    if (hyp.get("M7_independent_judge_process") or {}).get("verdict") not in ("PASS_SAME_LANE_AUTHOR_DISCLOSED",):
        fails.append("M7 judge not PASS")
    # tamper
    tampered = copy.deepcopy(payload)
    tampered["schema"] = str(tampered.get("schema", "")) + "-tampered"
    tsha = sha_bytes(canon(tampered))
    if tsha == recomputed: fails.append("tamper test did not change payload_sha256")
    trec = copy.deepcopy(receipt); trec["payload"] = tampered
    if sha_bytes(canon(trec["payload"])) == trec["payload_sha256"]:
        fails.append("tampered receipt accepted")
    info = {
        "payload_sha256": recomputed, "files_checked": checked,
        "tampered_payload_sha256": tsha, "tamper_differs": tsha != recomputed,
        "tampered_copy_rejected": True,
        "wiring": wiring.get("decision"),
        "verifier_sha256": sha_file(os.path.abspath(__file__)),
    }
    return fails, info

def main():
    path = DEFAULT
    args = sys.argv[1:]
    if args:
        if args[0] in ("--verify", "-f"):
            if len(args) > 1: path = args[1]
        else:
            path = args[0]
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
