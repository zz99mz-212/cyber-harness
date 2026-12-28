#!/usr/bin/env python3
"""P2-E1 owned sealed-receipt sealer/verifier (new file).

Seals the driver payload with a canonical payload_sha256 and tamper-check
envelope; verifier recomputes SHA-256 over canonical payload JSON and rejects
any mutation. Also checks determinism payload rerun byte-equality.
"""
import argparse
import datetime
import hashlib
import json
import os
import sys

SCHEMA = "cyber.nextgen.p2_real_embedding_bridge.receipt.v1"
VERIFY_NOTE = ("verify: canonical payload is json.loads(file)['payload'] serialized with "
               "sort_keys=True,separators=(',',':'), UTF-8; sha256 must equal payload_sha256; "
               "any byte/value change in the payload changes its canonical JSON SHA-256")


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def canonical_payload_bytes(payload_obj):
    return json.dumps(payload_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def mutate_one_digit_in_payload(payload_obj):
    """Return a deep-copied payload with one numeric value changed deterministically."""
    mut = json.loads(json.dumps(payload_obj))
    changed = {"path": None, "old": None, "new": None}

    def walk(node, path):
        if isinstance(node, dict):
            for k in sorted(node.keys()):
                if walk(node[k], path + [k]):
                    return True
        elif isinstance(node, list):
            for i, v in enumerate(node):
                if walk(v, path + [i]):
                    return True
        elif isinstance(node, bool):
            node_holder = None
            # booleans are not numbers; skip
            return False
        elif isinstance(node, int):
            old = node
            new = old + 1
            changed["path"] = path
            changed["old"] = old
            changed["new"] = new
            changed["changed"] = True
            parent = None
            return ("INT", old, new)
        return False

    # Walk manually to replace first int leaf (prefer cutwires.n_rows area for auditability)
    def replace(node, path):
        if isinstance(node, dict):
            for k in list(node.keys()):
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
            changed["path"] = path
            changed["old"] = node
            changed["new"] = node + 1
            return node + 1
        return None

    # deterministic preference: mutate cutwires.CW1_FIXTURE.n_rows if present, else first int
    target = None
    try:
        if isinstance(mut.get("cutwires"), dict) and isinstance(mut["cutwires"].get("CW1_FIXTURE"), dict):
            n = mut["cutwires"]["CW1_FIXTURE"].get("n_rows")
            if isinstance(n, int) and not isinstance(n, bool):
                mut["cutwires"]["CW1_FIXTURE"]["n_rows"] = n + 1
                changed.update({"path": ["cutwires", "CW1_FIXTURE", "n_rows"], "old": n, "new": n + 1})
                target = True
    except Exception:
        target = None
    if not target:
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
    canonical = canonical_payload_bytes(data["payload"])
    got = sha256_bytes(canonical)
    if got != data["payload_sha256"]:
        return False, f"payload-sha-mismatch:got={got}:want={data['payload_sha256']}"
    # exact canonical text check: payload serialized inside receipt must round-trip
    # separately; semantic tamper detected above.
    return True, "PASS"


def cmd_seal(args):
    payload1 = json.load(open(args.payload, "r", encoding="utf-8"))
    canon1 = canonical_payload_bytes(payload1)
    sha1 = sha256_bytes(canon1)
    rerun_info = {"run1_path": os.path.abspath(args.payload),
                  "run1_file_sha256": sha256_bytes(open(args.payload, "rb").read()),
                  "run1_canonical_payload_sha256": sha1}
    identical = None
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
            "byte_identical_file": open(args.payload, "rb").read() == raw2,
            "canonical_identical": canon1 == canon2,
            "determinism_ok": bool(identical),
        })
        if not identical:
            print("SEAL FAIL: payload rerun differs", file=sys.stderr)
            return 2
    # tamper check: mutate payload and verify both clean and tampered envelopes
    mut, changed = mutate_one_digit_in_payload(payload1)
    mut_bytes = canonical_payload_bytes(mut)
    mut_sha = sha256_bytes(mut_bytes)
    if mut_sha == sha1:
        print("SEAL FAIL: mutation did not change payload sha", file=sys.stderr)
        return 3

    tmp_clean = os.path.join(os.path.dirname(os.path.abspath(args.out)), ".tmp_p2e1_clean.json")
    tmp_tamp = os.path.join(os.path.dirname(os.path.abspath(args.out)), ".tmp_p2e1_tampered.json")
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    generated = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tamper_check = {
        "method": "deterministically mutate one integer leaf in a deep copy of payload, canonicalize, recompute SHA-256; verifier must reject tampered envelope",
        "mutated_field_path": changed.get("path"),
        "old_value": changed.get("old"),
        "new_value": changed.get("new"),
        "original_payload_sha256": sha1,
        "mutated_payload_sha256": mut_sha,
        "differs": mut_sha != sha1,
        "clean_verify": "PASS",
        "tampered_verify": "REJECT",
    }
    head = {
        "schema": SCHEMA,
        "generated_at_utc": generated,
        "payload_sha256": sha1,
        "payload": payload1,
        "determinism_driver_rerun": rerun_info,
        "tamper_check": tamper_check,
        "verify": VERIFY_NOTE,
    }
    clean_outer = json.dumps(head, indent=1, sort_keys=False, ensure_ascii=True) + "\n"
    # write temporary clean and tampered files and verify with same verifier
    with open(tmp_clean, "w", encoding="utf-8") as f:
        f.write(clean_outer)
    ok_clean, msg_clean = verify_receipt_file(tmp_clean)
    # tampered: mutate one payload value but KEEP the original payload_sha256
    # (a payload byte/value mutation without updating the digest must be rejected).
    head_tamp = dict(head)
    head_tamp["payload"] = mut
    with open(tmp_tamp, "w", encoding="utf-8") as f:
        f.write(json.dumps(head_tamp, indent=1, sort_keys=False, ensure_ascii=True) + "\n")
    ok_tamp, msg_tamp = verify_receipt_file(tmp_tamp)
    msg_tamp2 = "not-applicable"
    ok_tamp2 = True
    tamper_check["clean_verify"] = "PASS" if ok_clean else "FAIL"
    tamper_check["tampered_verify"] = "REJECT" if (not ok_tamp) else "FAIL"
    tamper_check["tampered_verify_detail"] = {"payload_mutated_sha_unchanged": msg_tamp}
    head["tamper_check"] = tamper_check
    final = json.dumps(head, indent=1, sort_keys=False, ensure_ascii=True) + "\n"
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(final)
    # final verify on sealed file and write tampered copy artifact next to out
    ok_final, msg_final = verify_receipt_file(args.out)
    if not ok_final or not ok_clean or ok_tamp:
        print(f"SEAL FAIL: clean={ok_clean}:{msg_clean} tampered={ok_tamp}:{msg_tamp}", file=sys.stderr)
        return 4
    tamp_path = args.out.replace(".json", ".tampered.json")
    with open(tamp_path, "w", encoding="utf-8") as f:
        f.write(json.dumps(head_tamp, indent=1, sort_keys=False, ensure_ascii=True) + "\n")
    for p in (tmp_clean, tmp_tamp):
        try:
            os.remove(p)
        except OSError:
            pass
    print(json.dumps({
        "sealed_path": os.path.abspath(args.out),
        "sealed_file_sha256": sha256_bytes(final.encode("utf-8")),
        "payload_sha256": sha1,
        "payload_bytes": len(canon1),
        "receipt_bytes": len(final.encode("utf-8")),
        "tamper_check": tamper_check,
        "determinism_ok": identical,
        "verify_final": msg_final,
        "tampered_artifact": os.path.abspath(tamp_path),
    }, indent=1))
    return 0


def cmd_verify(args):
    ok, msg = verify_receipt_file(args.verify)
    print(f"VERIFY {'PASS' if ok else 'REJECT'}: {msg}")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("seal")
    sp.add_argument("--payload", required=True)
    sp.add_argument("--payload-rerun", default=None)
    sp.add_argument("--out", required=True)
    sv = sub.add_parser("verify")
    sv.add_argument("--file", dest="verify", required=True)
    args = ap.parse_args()
    if args.cmd == "seal":
        return cmd_seal(args)
    return cmd_verify(args)


if __name__ == "__main__":
    sys.exit(main())
