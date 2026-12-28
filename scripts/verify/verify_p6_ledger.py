#!/usr/bin/env python3
# =============================================================================
# verify_p6_ledger.py - independent replay of the P6 seal ledger
# (<repo>/.cyber/p6_independent_receipts.jsonl).
#
# This is the script-side judge for the soak's P6 evidence.  The soak script
# must never count a P6 "seal" from a regex alone: a seal is a receipt whose
# canonical envelope digest, chain parent, Lamport order, producer/judge
# independence and (when a key is available) HMAC all re-verify here.
#
# The rules mirror src/metrology/independent_verify.cpp and
# src/core/auth_sign.cpp exactly (this helper only re-implements them; it
# never relaxes them):
#   * stored `sha256` == SHA-256 over the canonical envelope
#       "cyber.receipt.v1\n" + id=<len>:<id>\n + producer=<len>:<v>\n
#                           + payload=<len>:<v>\n + chain_parent=<len>:<v>\n
#   * `chain_parent` == the previous accepted line's stored `sha256`
#     (genesis is the empty string);
#   * `lamport_seq` strictly increases when present (absent after a present
#     one is NODATA, never 0);
#   * a receipt payload "cyber.receipt.v2|<id>|<seq>|<project>|<git_rev>|
#     <hns>|<phase>|<producer>|<judge>|..." has producer != judge (a plane
#     may not grade itself) and one hns identity per cycle;
#   * a HMAC-signed line is verified with HMAC-SHA256 over
#     "<key_id>|<hw_fingerprint>|<lamport_seq>|<canonical payload>".
#
# USAGE
#   verify_p6_ledger.py --ledger FILE [--require-p6] [--key-file PATH] [--json]
#
# ENV
#   CYBER_OPERATOR_KEY_FILE  operator key path (else $HOME/.config/
#                            cyber-harness/operator.key).  The key is never
#                            printed.
#
# Exit: 0 every line verified (and a P6 line present with --require-p6)
#       1 RED (tampered / chain break / producer==judge / HMAC mismatch)
#       2 NODATA (missing file, unreadable key when a signed line needs it,
#                no P6 line with --require-p6)
# =============================================================================
import argparse
import hashlib
import hmac
import json
import os
import sys

CANONICAL_TAG = b"cyber.receipt.v1\n"


def canonical_bytes(env):
    out = bytearray(CANONICAL_TAG)
    for name in ("id", "producer", "payload", "chain_parent"):
        value = env.get(name, "").encode()
        out += name.encode() + b"=" + str(len(value)).encode() + b":" + value + b"\n"
    return bytes(out)


def load_operator_key(path_arg):
    path = path_arg or os.environ.get("CYBER_OPERATOR_KEY_FILE") or ""
    if not path:
        home = os.environ.get("HOME") or ""
        if not home:
            return None, "NODATA:operator-key-unavailable:no-home"
        path = os.path.join(home, ".config", "cyber-harness", "operator.key")
    try:
        # O_NOFOLLOW-equivalent: never follow a planted symlink.
        if os.path.islink(path):
            return None, "NODATA:operator-key-unavailable:symlink"
        with open(path, "rb") as fh:
            raw = fh.read(4096)
    except OSError:
        return None, "NODATA:operator-key-unavailable"
    text = raw.rstrip(b"\r\n").decode("ascii", "replace")
    if len(text) == 64:
        try:
            return bytes.fromhex(text), ""
        except ValueError:
            pass
    return raw, ""


def signing_input(env):
    return "|".join([
        env.get("key_id", ""),
        env.get("hw_fingerprint", ""),
        str(env.get("lamport_seq", "")),
        env.get("payload", ""),
    ]).encode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ledger", required=True)
    ap.add_argument("--require-p6", action="store_true")
    ap.add_argument("--key-file", default="")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    try:
        with open(args.ledger, "rb") as fh:
            raw_lines = fh.read().splitlines()
    except OSError as exc:
        print("NODATA:ledger-unreadable:%s" % exc.__class__.__name__)
        return 2

    lines = [ln for ln in raw_lines if ln.strip()]
    if not lines:
        print("NODATA:ledger-empty")
        return 2

    failures = []
    prior_sha = ""
    prior_lamport = None
    hns = None
    phases = []
    p6 = 0
    signed = 0
    verified_hmac = 0
    key, key_nodata = load_operator_key(args.key_file)

    for idx, raw in enumerate(lines):
        try:
            env = json.loads(raw.decode())
        except (ValueError, UnicodeDecodeError) as exc:
            failures.append("index=%d:NODATA:malformed-jsonl:%s" % (idx, exc))
            break
        if not isinstance(env, dict):
            failures.append("index=%d:NODATA:not-an-object" % idx)
            break
        stored = env.get("sha256", "")
        parent = env.get("chain_parent", "")
        if len(stored) != 64:
            failures.append("index=%d:NODATA:sha256-absent-or-malformed" % idx)
            break
        recomputed = hashlib.sha256(canonical_bytes(env)).hexdigest()
        if recomputed != stored:
            failures.append("index=%d:RED:sha256-mismatch:stored=%s:recomputed=%s"
                            % (idx, stored[:16], recomputed[:16]))
            break
        if parent != prior_sha:
            failures.append("index=%d:RED:chain-broken:expected=%s:actual=%s"
                            % (idx, prior_sha[:16] or "<genesis>", parent[:16] or "<genesis>"))
            break
        lamport = env.get("lamport_seq")
        if lamport is not None:
            try:
                seq = int(lamport)
            except (TypeError, ValueError):
                failures.append("index=%d:NODATA:lamport-malformed" % idx)
                break
            if prior_lamport is not None and seq <= prior_lamport:
                failures.append("index=%d:RED:replay-non-monotonic-lamport:seq=%d:prev=%d"
                                % (idx, seq, prior_lamport))
                break
            prior_lamport = seq
        elif prior_lamport is not None:
            failures.append("index=%d:NODATA:lamport-absent-after-present" % idx)
            break

        parts = env.get("payload", "").split("|")
        if len(parts) >= 9 and parts[0] == "cyber.receipt.v2":
            phase, producer, judge = parts[6], parts[7], parts[8]
            phases.append(phase)
            # Independence and identity are per-line verdicts: record them
            # but keep walking, so one bad line cannot hide a broken chain.
            if producer == judge:
                failures.append("index=%d:RED:producer-is-judge:%s" % (idx, producer))
            if hns is None:
                hns = parts[5]
            elif parts[5] != hns:
                failures.append("index=%d:RED:hns-identity-mixed:expected=%s:actual=%s"
                                % (idx, hns, parts[5]))
            if phase == "P6":
                p6 += 1
        else:
            failures.append("index=%d:NODATA:payload-not-receipt-v2" % idx)
            break

        mac = env.get("hmac_sha256_hex", "")
        if mac:
            signed += 1
            if key is None:
                # A signed line whose MAC cannot be checked is NODATA, never a
                # pass: the whole point of the HMAC leg is to catch tampering.
                key_nodata = key_nodata or "NODATA:operator-key-absent"
                failures.append("index=%d:NODATA:hmac-unverified:%s"
                                % (idx, key_nodata))
            else:
                want = hmac.new(key, signing_input(env), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(want, mac):
                    failures.append("index=%d:RED:hmac-mismatch-tampered" % idx)
                    break
                verified_hmac += 1
        prior_sha = stored

    if not failures:
        if args.require_p6 and p6 == 0:
            failures.append("NODATA:no-p6-receipt")
        elif args.require_p6 and phases and phases[-1] != "P6":
            failures.append("NODATA:last-receipt-not-p6:%s" % phases[-1])

    summary = {
        "ledger": args.ledger,
        "lines": len(lines),
        "phases": phases,
        "p6": p6,
        "signed": signed,
        "hmac_verified": verified_hmac,
        "hmac_state": ("NODATA:no-signed-lines" if signed == 0 else
                       (key_nodata or "NODATA:operator-key-absent") if key is None else
                       "VERIFIED:%d/%d" % (verified_hmac, signed)),
        "hns": hns or "",
        "verdict": "PASS" if not failures else "FAIL",
    }
    if args.json:
        print(json.dumps(summary))
    for f in failures:
        print(f)
    if not failures:
        print("P6_LEDGER_PASS lines=%d p6=%d phases=%s hmac=%s"
              % (len(lines), p6, ",".join(phases), summary["hmac_state"]))
        return 0
    if any(":RED:" in f for f in failures):
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
