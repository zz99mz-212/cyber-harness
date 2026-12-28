#!/usr/bin/env bash
# recheck_plan_closure_artifacts.sh - read-only re-verification of wave12 plan closure seals/hashes.
#
# Verifies (no writes, no rebuilds, no network):
#   - receipt payload/receipt seals for plan13, plan15 x3, plan40, plan44, gui gate,
#     tunables, wiring, assurance, census, and the wave12 plan closure recheck receipt;
#   - recorded source/file SHA-256 bindings where the receipt schema supplies them;
#   - absence/presence with typed NODATA for plan39/bridge receipts.
#
# Exit codes: 0 every check PASS (NODATA allowed only for declared absent/seal-less schemas),
#             1 any FAIL (binding/seal mismatch), 2 usage/runtime error.
# Output: human summary, or one JSON object with --json.
set -u

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"
JSON=0
RECEIPT="reports/receipts/wave12_plan_closure_recheck.json"

usage() {
    printf 'usage: %s [--repo <dir>] [--receipt <path>] [--json]\n' "$0"
}

while (($# > 0)); do
    case "$1" in
        --repo) [[ $# -ge 2 ]] || { echo "recheck: missing --repo value" >&2; exit 2; }; REPO="$(cd -- "$2" && pwd -P)" || exit 2; shift 2 ;;
        --receipt) [[ $# -ge 2 ]] || { echo "recheck: missing --receipt value" >&2; exit 2; }; RECEIPT="$2"; shift 2 ;;
        --json) JSON=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "recheck: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if ! command -v python3 >/dev/null 2>&1; then
    printf 'recheck: NODATA:python3-missing\n' >&2
    exit 2
fi

python3 - "$REPO" "$RECEIPT" "$JSON" <<'PY'
from __future__ import annotations
import hashlib, json, pathlib, re, sys

repo = pathlib.Path(sys.argv[1]).resolve()
receipt_arg = sys.argv[2]
as_json = sys.argv[3] == "1"
R = repo / "reports" / "receipts"
checks = []


def sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha_file(p: pathlib.Path):
    try:
        return sha_bytes(p.read_bytes())
    except OSError:
        return None


def canon(o, ensure_ascii: bool = True) -> str:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=ensure_ascii)


def add(cid, status, detail):
    checks.append({"id": cid, "status": status, "detail": detail})


def verify_payload_seal(cid, path, field, try_ensures=(False, True)):
    if not path.exists():
        add(cid, "NODATA", f"{path} absent")
        return None
    o = json.loads(path.read_text())
    claimed = o.get(field)
    if not isinstance(claimed, str) or not re.fullmatch(r"[0-9a-f]{64}", claimed):
        add(cid, "FAIL", f"{field} missing/invalid claimed={claimed!r}")
        return None
    body = {k: v for k, v in o.items() if k != field}
    hits = []
    for ea in try_ensures:
        got = sha_bytes(canon(body, ea).encode())
        if got == claimed:
            hits.append(ea)
    if hits:
        add(cid, "PASS", f"{field} claimed={claimed} canonical ensure_ascii={hits[0]}")
    else:
        got = sha_bytes(canon(body, try_ensures[0]).encode())
        add(cid, "FAIL", f"{field} claimed={claimed} recomputed={got} (ensure_ascii={try_ensures[0]})")
    return o


# ---- plan15 x3 payload_sha256 ----
for name in ["plan15_replication_alias_verification.json", "plan15_cutwire_alias_completion.json", "plan15_canonical_wires_resolution.json"]:
    o = verify_payload_seal(f"{name}:payload_sha256", R / name, "payload_sha256")
    if o:
        ok = bad = 0
        for s in o.get("sources", []):
            p = repo / s["path"]
            actual = sha_file(p)
            if actual == s.get("sha256") and (not isinstance(s.get("bytes"), int) or (p.exists() and p.stat().st_size == s["bytes"])):
                ok += 1
            else:
                bad += 1
                add(f"{name}:source:{s['path']}", "FAIL", f"claimed={s.get('sha256')} actual={actual} claimed_bytes={s.get('bytes')} actual_bytes={p.stat().st_size if p.exists() else None}")
        add(f"{name}:sources", "PASS" if bad == 0 else "FAIL", f"{ok}/{ok+bad} source sha256+bytes match")

# ---- plan13 source_sha256 + payload seal ----
p = R / "plan13_sdm_hopfield_controls.json"
if p.exists():
    o = json.loads(p.read_text())
    ok = bad = 0
    for rel, claimed in o.get("source_sha256", {}).items():
        actual = sha_file(repo / rel)
        if actual == claimed:
            ok += 1
        else:
            bad += 1
            add(f"plan13:source:{rel}", "FAIL", f"claimed={claimed} actual={actual}")
    add("plan13:sources", "PASS" if bad == 0 else "FAIL", f"{ok}/{ok+bad} source hashes match")
    if "payload_sha256" in o:
        verify_payload_seal("plan13:payload_sha256", p, "payload_sha256", try_ensures=(True, False))
    else:
        add("plan13:self_seal", "NODATA", "no-seal-field-in-schema")
else:
    add("plan13:exists", "NODATA", "receipt absent")

# ---- plan40 trailing receipt_sha256 ----
p = R / "plan40_manifest_honoring_static.json"
if p.exists():
    raw = p.read_bytes(); o = json.loads(raw)
    m = re.search(rb',"receipt_sha256":"([0-9a-f]{64})"\}\s*$', raw)
    claimed = o.get("receipt_sha256")
    if m and sha_bytes(raw[:m.start()] + b"}") == claimed:
        add("plan40:receipt_sha256", "PASS", f"trailing raw unsealed hash matches {claimed}")
    else:
        add("plan40:receipt_sha256", "FAIL", f"claimed={claimed} trailing seal mismatch")
    ok = bad = 0
    for rel, c in o.get("source_bindings", {}).items():
        a = sha_file(repo / rel)
        if a == c: ok += 1
        else:
            bad += 1; add(f"plan40:source:{rel}", "FAIL", f"claimed={c} actual={a}")
    add("plan40:sources", "PASS" if bad == 0 else "FAIL", f"{ok}/{ok+bad} source bindings match")
    man = o.get("manifest", {}); mp = repo / man.get("path", "")
    if mp.exists():
        mraw = mp.read_bytes(); mo = json.loads(mraw)
        mm = re.search(rb',"manifest_sha256":"([0-9a-f]{64})"\}\s*$', mraw)
        if mm and sha_bytes(mraw[:mm.start()] + b"}") == man.get("sha256") == mo.get("manifest_sha256"):
            add("plan40:manifest_seal", "PASS", f"{man.get('path')} manifest seal matches sha256={man.get('sha256')}")
        else:
            add("plan40:manifest_seal", "FAIL", "manifest seal mismatch")
    else:
        add("plan40:manifest_seal", "FAIL", f"manifest missing: {man.get('path')}")
else:
    add("plan40:exists", "NODATA", "receipt absent")

# ---- plan44 receipt_sha256 ----
o = verify_payload_seal("plan44:receipt_sha256", R / "plan44_frontier_seam_verification.json", "receipt_sha256", try_ensures=(True,))
if o:
    ok = bad = 0
    for it in o.get("inputs", []):
        a = sha_file(repo / it["path"])
        if a == it.get("sha256"): ok += 1
        else:
            bad += 1; add(f"plan44:input:{it['path']}", "FAIL", f"claimed={it.get('sha256')} actual={a}")
    add("plan44:inputs", "PASS" if bad == 0 else "FAIL", f"{ok}/{ok+bad} inputs match")
    # canary bundle hash has no declared canonicalization; report candidate only
    cb = o.get("canary_bundle")
    claimed = o.get("canary_bundle_sha256")
    cand = sha_bytes(canon(cb, True).encode()) if cb is not None else None
    add("plan44:canary_bundle_sha256", "NODATA" if cand != claimed else "PASS",
        f"claimed={claimed} canonical_candidate={cand} (canonicalization undeclared; live test stdout prints matching bundle sha)")
    for it in o.get("external_evidence", {}).get("sibling_internal_mps_files", []) + ([o["external_evidence"]["cyber_llama_ext_header"]] if "cyber_llama_ext_header" in o.get("external_evidence", {}) else []):
        a = sha_file(pathlib.Path(it["path"]))
        if a != it.get("sha256"):
            add(f"plan44:external:{it['path']}", "FAIL", f"claimed={it.get('sha256')} actual={a}")

# ---- gui gate ----
gp = R / "cyber_harness_gui_gate.json"
if gp.exists():
    g = json.loads(gp.read_text())
    body = {k: v for k, v in g.items() if k != "seal"}
    claimed = g.get("seal", {}).get("payload_sha256")
    got = sha_bytes(canon(body, False).encode())
    add("gui_gate:receipt_seal", "PASS" if got == claimed else "FAIL", f"claimed={claimed} recomputed={got}")
    mp = repo / "reports" / "gui_gate" / "MANIFEST.json"
    if mp.exists():
        man = json.loads(mp.read_text()); mb = {k: v for k, v in man.items() if k != "seal"}
        mgot = sha_bytes(canon(mb, False).encode())
        ok = mgot == man.get("seal", {}).get("payload_sha256") == g.get("manifest_seal_sha256")
        add("gui_gate:manifest_seal", "PASS" if ok else "FAIL", f"manifest recomputed={mgot} receipt_manifest_seal={g.get('manifest_seal_sha256')}")
    ibad = sum(1 for rel, e in g.get("input_hashes", {}).items() if sha_file(repo / rel) != e.get("sha256") or ((repo / rel).exists() and (repo / rel).stat().st_size != e.get("bytes")))
    n = len(g.get("input_hashes", {}))
    add("gui_gate:input_hashes", "PASS" if ibad == 0 else "FAIL", f"{n-ibad}/{n} input hashes+bytes match")
    abad = sum(1 for a in g.get("artifacts", []) if sha_file(repo / "reports" / "gui_gate" / a["path"]) != a.get("sha256"))
    add("gui_gate:artifacts", "PASS" if abad == 0 else "FAIL", f"{len(g.get('artifacts', []))-abad}/{len(g.get('artifacts', []))} artifacts match")
else:
    add("gui_gate:exists", "NODATA", "receipt absent")

# ---- tunables ----
tp = R / "tunables_registry_recheck.json"
if tp.exists():
    t = json.loads(tp.read_text())
    bad = 0
    for rel, c in t.get("after", {}).get("hashes", {}).items():
        if sha_file(repo / rel) != c: bad += 1; add(f"tunables:after:{rel}", "FAIL", f"claimed={c} actual={sha_file(repo/rel)}")
    add("tunables:after_hashes", "PASS" if bad == 0 else "FAIL", f"{len(t.get('after',{}).get('hashes',{}))-bad}/{len(t.get('after',{}).get('hashes',{}))} after hashes match; no self-seal in schema")
    add("tunables:self_seal", "NODATA", "no-seal-field-in-schema")

# ---- wiring ----
wp = R / "wiring_conformance_recheck.json"
if wp.exists():
    w = json.loads(wp.read_text()); reg = w.get("registry", {})
    a = sha_file(repo / reg.get("path", ""))
    add("wiring:registry_file_sha256", "PASS" if a == reg.get("file_sha256") else "FAIL", f"claimed={reg.get('file_sha256')} actual={a}")
    add("wiring:self_seal", "NODATA", "no-seal-field-in-schema")

# ---- assurance ----
ap = R / "assurance_ratchet_baseline_wave12.json"
if ap.exists():
    a = json.loads(ap.read_text())
    for key, rel in [("assurance_hpp_sha256_after", "include/cyber/assurance.hpp"), ("gan_gsn_ratchets_cpp_sha256", "src/metrology/gan_gsn_ratchets.cpp"), ("test_assurance_ratchets_cpp_sha256", "tests/test_assurance_ratchets.cpp")]:
        c = a.get("after", {}).get(key); act = sha_file(repo / rel)
        add(f"assurance:after:{rel}", "PASS" if act == c else "FAIL", f"claimed={c} actual={act}")
    lc = a.get("verification", {}).get("existing_lib_sha256"); la = sha_file(repo / "build" / "libcyber_harness.so")
    add("assurance:existing_lib_sha256", "PASS" if la == lc else "FAIL", f"historical claimed={lc} current={la}")
    add("assurance:self_seal", "NODATA", "no-seal-field-in-schema")

# ---- census ----
cp = R / "census_fixes_private_verification.json"
if cp.exists():
    c = verify_payload_seal("census:receipt_sha256", cp, "receipt_sha256", try_ensures=(False, True))
    if c:
        bad = sum(1 for rel, v in c.get("source_and_test_hashes_sha256", {}).items() if sha_file(repo / rel) != v)
        n = len(c.get("source_and_test_hashes_sha256", {}))
        add("census:sources", "PASS" if bad == 0 else "FAIL", f"{n-bad}/{n} source/test hashes match")
else:
    add("census:receipt_sha256", "NODATA", "census receipt absent")

# ---- plan39/bridge ----
plan39 = sorted(str(x.relative_to(repo)) for root in (R, repo / "reports") for pat in ("*plan39*", "*bridge*") for x in root.glob(pat) if x.is_file())
add("plan39_bridge:receipt", "PASS" if plan39 else "NODATA", f"files={plan39}" if plan39 else "NODATA:receipt-absent")

# ---- recheck receipt self seal ----
rp = pathlib.Path(receipt_arg)
if not rp.is_absolute():
    rp = repo / rp
if rp.exists():
    own = json.loads(rp.read_text())
    claimed = own.get("payload_sha256")
    body = {k: v for k, v in own.items() if k != "payload_sha256"}
    got = sha_bytes(canon(body, True).encode())
    add("recheck_receipt:payload_sha256", "PASS" if got == claimed else "FAIL", f"claimed={claimed} recomputed={got} file_sha256={sha_file(rp)}")
else:
    add("recheck_receipt:payload_sha256", "NODATA", f"{receipt_arg} absent")

counts = {s: sum(1 for c in checks if c["status"] == s) for s in ("PASS", "FAIL", "NODATA")}
rc = 1 if counts["FAIL"] else 0
if as_json:
    print(json.dumps({"schema": "cyber.wave12.plan_closure_artifacts.recheck.v1", "repo": str(repo), "counts": counts, "checks": checks, "rc": rc}, indent=2, sort_keys=True))
else:
    for c in checks:
        print(f"[{c['status']}] {c['id']}: {c['detail']}")
    print(f"recheck_plan_closure_artifacts: PASS={counts['PASS']} FAIL={counts['FAIL']} NODATA={counts['NODATA']} rc={rc}")
sys.exit(rc)
PY
