#!/usr/bin/env python3
"""Verify the shipped in-process libllama path and its sealed closure receipt.

Checks, in order:
  1. The private `cyber` binary has DT_NEEDED libllama.so (readelf/ldd).
  2. `cyber tier-a-probe --json` with NO --gguf resolves the default local
     LFM2.5-1.2B-Instruct-Q8_0 GGUF and reports a real linked in-process
     symbol source, model load + context init + one-token decode rc0, and a
     64-hex evidence receipt.
  3. `cyber self-check --json` binds bridge.tier_a_libllama to Observed
     evidence with a 64-hex receipt (not NoData).
  4. The closure receipt payload_sha256 recomputes and tamper is detected.

This script is a verification helper only; it does not build or mutate the
shared `build/` directory. Run with a private build dir.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(obj):
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


DEFAULT_GGUF = (
    "/home/mike/.lmstudio/models/lmstudio-community/"
    "LFM2.5-1.2B-Instruct-GGUF/LFM2.5-1.2B-Instruct-Q8_0.gguf"
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build-dir", default="/tmp/opencode/w13_inproc/build")
    ap.add_argument("--gguf", default=DEFAULT_GGUF)
    ap.add_argument(
        "--receipt",
        default="reports/receipts/plan05_inproc_shipped_closure.json",
    )
    args = ap.parse_args()

    errors = []
    cyber = os.path.join(args.build_dir, "cyber")
    if not os.path.isfile(cyber):
        errors.append(f"missing binary: {cyber}")

    readelf = subprocess.run(
        ["readelf", "-d", cyber], capture_output=True, text=True, check=False
    )
    needed_llama = any(
        "NEEDED" in line and "libllama.so" in line
        for line in readelf.stdout.splitlines()
    )
    ldd = subprocess.run(["ldd", cyber], capture_output=True, text=True, check=False)
    ldd_llama = "libllama.so" in ldd.stdout
    print(f"dt_needed_libllama={needed_llama} ldd_libllama={ldd_llama}")
    if not needed_llama:
        errors.append("cyber DT_NEEDED does not include libllama.so")
    if not ldd_llama:
        errors.append("ldd cyber does not resolve libllama.so")

    # Default GGUF resolution: deliberately omit --gguf.
    proc = subprocess.run(
        [cyber, "tier-a-probe", "--json"],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    print(f"tier_a_probe_rc={proc.returncode}")
    try:
        probe_doc = json.loads(proc.stdout)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"tier-a-probe stdout is not JSON: {exc} raw={proc.stdout[:200]!r}")
        probe_doc = {}
    result = probe_doc.get("result", {})
    inproc = probe_doc.get("inproc_probe", {})
    if proc.returncode != 0 or not result.get("ok"):
        errors.append(f"tier-a-probe failed: {result.get('error')} rc={proc.returncode}")
    if not result.get("linked_in_process"):
        errors.append("tier-a-probe linked_in_process is not true")
    if result.get("link_mode") != "in-process-linked":
        errors.append(f"unexpected link_mode {result.get('link_mode')}")
    if result.get("loaded_path") != "in-process:linked":
        errors.append(f"unexpected loaded_path {result.get('loaded_path')}")
    if result.get("model_path") != args.gguf:
        errors.append(f"default GGUF mismatch: {result.get('model_path')}")
    if not result.get("model_loaded") or not result.get("context_initialized"):
        errors.append("model/context not loaded")
    if result.get("decode_rc") != 0:
        errors.append(f"decode_rc={result.get('decode_rc')}")
    if result.get("n_embd", 0) <= 0 or result.get("n_layer", 0) <= 0:
        errors.append(f"bad model dims {result.get('n_embd')}/{result.get('n_layer')}")
    if not inproc.get("linked") or inproc.get("linked_symbol_count") != 23:
        errors.append("inproc_probe not linked 23/23")
    if inproc.get("status") != "MODEL:in-process-inference-linked":
        errors.append(f"unexpected inproc status {inproc.get('status')}")
    receipt_hash = result.get("receipt_sha256", "")
    if len(receipt_hash) != 64 or any(
        c not in "0123456789abcdef" for c in receipt_hash
    ):
        errors.append(f"bad tier-A receipt hash {receipt_hash!r}")
    print(
        "tier_a_ok="
        f"{result.get('ok')} link_mode={result.get('link_mode')} "
        f"decode_rc={result.get('decode_rc')} n_embd={result.get('n_embd')} "
        f"n_layer={result.get('n_layer')} receipt={receipt_hash}"
    )

    # Shipped self-check binding.
    sc = subprocess.run(
        [cyber, "self-check", "--json"],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    try:
        self_check = json.loads(sc.stdout)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"self-check stdout is not JSON: {exc}")
        self_check = {}
    caps = self_check.get("capabilities", [])
    tier_a_caps = [c for c in caps if c.get("id") == "bridge.tier_a_libllama"]
    if sc.returncode != 0 or not self_check.get("ok"):
        errors.append(
            f"self-check failed rc={sc.returncode} ok={self_check.get('ok')} "
            f"failures={self_check.get('failures')}"
        )
    if len(tier_a_caps) != 1:
        errors.append(f"expected one tier-A capability row, got {len(tier_a_caps)}")
    else:
        row = tier_a_caps[0]
        if row.get("state") not in ("Observed", "Exercised"):
            errors.append(f"bridge.tier_a_libllama state is {row.get('state')}")
        if row.get("probe") != "pass" or row.get("evidence") == "Declared":
            errors.append(f"bridge.tier_a_libllama unproven: {row}")
        r = row.get("receipt", "")
        if len(r) != 64 or any(c not in "0123456789abcdef" for c in r):
            errors.append(f"bridge.tier_a_libllama receipt is not 64-hex: {r!r}")
        print(
            f"self_check_tier_a_state={row.get('state')} "
            f"probe={row.get('probe')} receipt={r}"
        )

    if os.path.isfile(args.receipt):
        with open(args.receipt, encoding="utf-8") as fh:
            obj = json.load(fh)
        claimed = obj.get("payload_sha256")
        body = {k: v for k, v in obj.items() if k != "payload_sha256"}
        recomputed = digest(body)
        tamper_body = dict(body)
        tamper_body["tamper_probe"] = "mutated-after-seal"
        tamper_detected = digest(tamper_body) != claimed
        print(
            f"receipt_claimed={claimed} receipt_recomputed={recomputed} "
            f"tamper_detected={tamper_detected}"
        )
        if claimed != recomputed:
            errors.append("payload_sha256 mismatch")
        if not tamper_detected:
            errors.append("tamper probe not detected")
    else:
        errors.append(f"receipt missing: {args.receipt}")

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print("OK:plan05-inproc-shipped-closure-verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
