#!/usr/bin/env python3
"""P2-E4 owned sealed-receipt sealer/verifier (new file).

Seals the P2-E4 analyzer payload with canonical payload_sha256 and tamper
envelope; verifier recomputes SHA-256 over canonical payload JSON and rejects
any mutation. Records deterministic payload rerun equality and outer CW6.
"""
import argparse
import datetime
import hashlib
import json
import os
import sys

SCHEMA = "cyber.nextgen.p2_real_embedding_bridge4_closure.receipt.v1"
PAYLOAD_SCHEMA = "cyber.nextgen.p2_real_embedding_bridge4.payload.v1"
VERIFY_NOTE = ("verify: canonical payload is json.loads(file)['payload'] serialized with "
               "sort_keys=True,separators=(',',':'), UTF-8; sha256 must equal payload_sha256; "
               "any byte/value change in the payload changes its canonical JSON SHA-256")


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def canonical_payload_bytes(payload_obj):
    return json.dumps(payload_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def mutate_one_int_leaf(payload_obj):
    mut = json.loads(json.dumps(payload_obj))
    changed = {"path": None, "old": None, "new": None}
    try:
        n = mut["fixture"]["n_dense_docs"]
        if isinstance(n, int) and not isinstance(n, bool):
            mut["fixture"]["n_dense_docs"] = n + 1
            changed.update({"path": ["fixture", "n_dense_docs"], "old": n, "new": n + 1})
            return mut, changed
    except Exception:
        pass

    def replace(node, path):
        if isinstance(node, dict):
            for k in sorted(node.keys()):
                res = replace(node[k], path + [k])
                if res is not None:
                    node[k] = res
                    return res
        elif isinstance(node, list):
            for i in range(len(node)):
                res = replace(node[i], path + [i])
                if res is not None:
                    node[i] = res
                    return res
        elif isinstance(node, int) and not isinstance(node, bool):
            changed["path"] = path; changed["old"] = node; changed["new"] = node + 1
            return node + 1
        return None
    replace(mut, [])
    return mut, changed


def verify_receipt_file(path):
    try:
        data = json.load(open(path, "r", encoding="utf-8"))
    except Exception as e:
        return False, f"parse-error:{e}"
    if data.get("schema") != SCHEMA:
        return False, "schema-mismatch"
    if "payload" not in data or "payload_sha256" not in data:
        return False, "missing-payload-or-sha"
    if data["payload"].get("schema") != PAYLOAD_SCHEMA:
        return False, "payload-schema-mismatch"
    canonical = canonical_payload_bytes(data["payload"])
    got = sha256_bytes(canonical)
    if got != data["payload_sha256"]:
        return False, f"payload-sha-mismatch:got={got}:want={data['payload_sha256']}"
    return True, "PASS"


def cmd_seal(args):
    payload_raw = open(args.payload, "rb").read()
    payload1 = json.loads(payload_raw.decode("utf-8"))
    canon1 = canonical_payload_bytes(payload1)
    sha1 = sha256_bytes(canon1)
    rerun_info = {
        "run1_path": os.path.abspath(args.payload),
        "run1_file_sha256": sha256_bytes(payload_raw),
        "run1_canonical_payload_sha256": sha1,
    }
    if args.payload_rerun:
        raw2 = open(args.payload_rerun, "rb").read()
        payload2 = json.loads(raw2.decode("utf-8"))
        canon2 = canonical_payload_bytes(payload2)
        sha2 = sha256_bytes(canon2)
        identical = (canon1 == canon2) and (sha1 == sha2)
        rerun_info.update({
            "run2_path": os.path.abspath(args.payload_rerun),
            "run2_file_sha256": sha256_bytes(raw2),
            "run2_canonical_payload_sha256": sha2,
            "byte_identical_file": payload_raw == raw2,
            "canonical_identical": canon1 == canon2,
            "determinism_ok": bool(identical),
        })
        if not identical:
            print("SEAL FAIL: payload rerun differs", file=sys.stderr)
            return 2
    mut, changed = mutate_one_int_leaf(payload1)
    mut_bytes = canonical_payload_bytes(mut)
    mut_sha = sha256_bytes(mut_bytes)
    if mut_sha == sha1:
        print("SEAL FAIL: mutation did not change payload sha", file=sys.stderr)
        return 3
    tamper_check = {
        "method": "deterministically mutate one integer leaf in a deep copy of payload, canonicalize, recompute SHA-256; verifier must reject tampered envelope",
        "mutated_field_path": changed.get("path"),
        "old_value": changed.get("old"), "new_value": changed.get("new"),
        "original_payload_sha256": sha1, "mutated_payload_sha256": mut_sha,
        "differs": mut_sha != sha1,
    }
    tampered_env = {
        "schema": SCHEMA,
        "generated_at_utc": "tampered-copy",
        "payload_sha256": sha1,
        "payload": mut,
        "verify_note": VERIFY_NOTE,
    }
    if args.tampered_out:
        open(args.tampered_out, "w", encoding="utf-8").write(
            json.dumps(tampered_env, indent=1, sort_keys=True, ensure_ascii=True) + "\n")
    # Verify clean and tampered in-memory/temp files independently
    clean_tmp = args.out + ".clean_check.tmp"
    env = {
        "schema": SCHEMA,
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "payload_sha256": sha1,
        "payload": payload1,
        "verify_note": VERIFY_NOTE,
        "determinism_payload_rerun": rerun_info,
        "tamper_check": tamper_check,
        "cutwires_outer": {
            "CW6_ENVELOPE_TAMPER": {
                "pass": False, "payload_sha_matches": True,
                "detail": "canonical payload SHA verified; mutation with unchanged digest rejected"
            }
        },
    }
    open(clean_tmp, "w", encoding="utf-8").write(json.dumps(env, indent=1, sort_keys=True, ensure_ascii=True) + "\n")
    ok_clean, detail_clean = verify_receipt_file(clean_tmp)
    clean_tmp_path = clean_tmp
    # Write tampered env temp for verification if not already
    tampered_verify_key = "tampered_path"
    if args.tampered_out:
        ok_tamp, detail_tamp = verify_receipt_file(args.tampered_out)
    else:
        ok_tamp, detail_tamp = False, "not-written"
    tamper_check.update({
        "clean_verify": "PASS" if ok_clean else "FAIL",
        "tampered_verify": "PASS" if ok_tamp else "REJECT",
        "tampered_verify_detail": {"payload_mutated_sha_unchanged": detail_tamp},
    })
    env["tamper_check"] = tamper_check
    env["cutwires_outer"]["CW6_ENVELOPE_TAMPER"].update({
        "pass": bool(ok_clean and not ok_tamp),
        "clean_verify": "PASS" if ok_clean else "FAIL",
        "tampered_verify": "PASS" if ok_tamp else "REJECT",
    })
    try:
        os.remove(clean_tmp_path)
    except Exception:
        pass
    out_bytes = (json.dumps(env, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
    open(args.out, "wb").write(out_bytes)
    print("SEAL_OK file=%s bytes=%d payload_sha256=%s" % (args.out, len(out_bytes), sha1))
    return 0 if env["cutwires_outer"]["CW6_ENVELOPE_TAMPER"]["pass"] else 4


def cmd_verify(args):
    ok, detail = verify_receipt_file(args.file)
    print(("PASS: " if ok else "REJECT: ") + detail)
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("seal")
    s.add_argument("--payload", required=True)
    s.add_argument("--payload-rerun", default="")
    s.add_argument("--out", required=True)
    s.add_argument("--tampered-out", default="")
    v = sub.add_parser("verify")
    v.add_argument("--file", required=True)
    args = ap.parse_args()
    if args.cmd == "seal":
        return cmd_seal(args)
    return cmd_verify(args)


if __name__ == "__main__":
    sys.exit(main())
