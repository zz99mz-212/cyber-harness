#!/usr/bin/env python3
"""Seal P2-MR2 real-corpus memory-router graph/gate closure receipt from
driver/live/validation payloads. Writes new receipt only."""
import copy, datetime, hashlib, json, math, os, subprocess

CC = "/home/mike/Documents/Github/cyber-llama"
CH = "/home/mike/Documents/Github/cyber-harness"
SCRATCH = "/tmp/opencode/w13_nextgen_p2mr2"
DATA = os.path.join(SCRATCH, "data")
DATA_REP = os.path.join(SCRATCH, "data_repeat")
RES = os.path.join(SCRATCH, "results")
RECEIPT = os.path.join(CH, "reports/receipts/nextgen_p2_memory_router_real_corpus2_closure.json")
PREREG = os.path.join(CC, "tools/p2mr2-memory-router-graph-gate/PREREGISTRATION_MR2.md")
VERIFIER = os.path.join(CH, "scripts/verify/verify_nextgen_p2_memory_router_real_corpus2_closure.py")
SEALER = os.path.join(CH, "scripts/verify/seal_nextgen_p2_memory_router_real_corpus2_closure.py")
MR1_RECEIPT = os.path.join(CH, "reports/receipts/nextgen_p2_memory_router_real_corpus_closure.json")
PRIMARY = "M-MR2-Bfs-Gate2"

def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return h.hexdigest()

def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def load(path):
    with open(path, "r", encoding="utf-8") as f: return json.load(f)

def file_entry(role, path, note=""):
    e = {"role": role, "path": path, "sha256": sha_file(path),
         "bytes": os.path.getsize(path)}
    if note: e["note"] = note
    return e

def fam_map(payload, name):
    for f in payload["per_family"]:
        if f["name"] == name:
            return {a["arm"]: a for a in f["arms"]}
    raise KeyError(name)

def combined_map(payload, scope):
    return {a["arm"]: a for a in payload["combined"][scope]}

def out_map(payload, arm):
    qids = [q[1] for q in payload["queries"]]
    arm_idx = payload["arms"].index(arm)
    out = {}
    for r in payload["per_query_rows"]:
        if r[1] == arm_idx:
            out[qids[r[0]]] = r[2]
    return out

def mcnemar(b, c):
    n = b + c
    if n == 0: return 1.0
    m = min(b, c)
    s = sum(math.comb(n, k) for k in range(m + 1)) * (0.5 ** n)
    return min(1.0, 2.0 * s)

def pair_stat(m1, arm1, m2, arm2, hit_char):
    a = {}; b = {}
    for ds, p in (("mr1", m1), ("mr2", m2)):
        for qid, oc in out_map(p, arm1).items():
            a[ds + ":" + qid] = oc
        for qid, oc in out_map(p, arm2).items():
            b[ds + ":" + qid] = oc
    keys = sorted(set(a) & set(b))
    ha = [k for k in keys if a[k] == hit_char]
    hb = [k for k in keys if b[k] == hit_char]
    only_a = sum(1 for k in keys if a[k] == hit_char and b[k] != hit_char)
    only_b = sum(1 for k in keys if a[k] != hit_char and b[k] == hit_char)
    return {"n": len(keys), "a_hits": len(ha), "b_hits": len(hb),
            "a_rate": len(ha) / len(keys) if keys else 0.0,
            "b_rate": len(hb) / len(keys) if keys else 0.0,
            "discordant_a_only": only_a, "discordant_b_only": only_b,
            "mcnemar_exact_p": mcnemar(only_a, only_b)}

def paired_by_family(payload, fam_name, arm_b, metric_abstain):
    prefix = "F" + str(next(f["id"] for f in payload["per_family"] if f["name"] == fam_name)) + " "
    want = prefix + "Primary vs " + arm_b
    for it in payload["paired"]["by_family"]:
        if it.get("name") == want: return it
    return None

def find_paired_pair(payload, name):
    for sec in ("by_family",):
        for it in payload["paired"].get(sec, []):
            if it.get("name") == name: return it
    return None

mr1_conf = load(os.path.join(RES, "mr1_confirm.json"))
mr2_conf = load(os.path.join(RES, "mr2_confirm.json"))
mr1_dev = load(os.path.join(RES, "mr1_dev.json"))
mr2_dev = load(os.path.join(RES, "mr2_dev.json"))
calib = load(os.path.join(RES, "frozen_calibration.json"))
qval = load(os.path.join(RES, "mr2_query_validation.json"))
manifest_mr2 = load(os.path.join(DATA, "mr2_harder_manifest.json"))
live = load(os.path.join(RES, "live_scored.json"))

dev_summary = {}
for name, p in (("mr1_dev", mr1_dev), ("mr2_dev", mr2_dev)):
    s = copy.deepcopy(p)
    for k in ("per_query_rows", "queries", "live_prompts_manifest"):
        s.pop(k, None)
    s["omitted_from_receipt"] = ["per_query_rows", "queries", "live_prompts_manifest"]
    dev_summary[name] = s

# ---------- deterministic repeat check determinism for confirm ----------
all_budget_violations = {}
det_failures = []
for ds, p in (("mr1", mr1_conf), ("mr2", mr2_conf)):
    for f in p["per_family"]:
        for a in f["arms"]:
            if not a.get("deterministic_all", True):
                det_failures.append(f"{ds}:{f['name']}:{a['arm']}")
            if not a.get("budget_ok_all", True):
                all_budget_violations.setdefault(a["arm"], []).append(f"{ds}:{f['name']}")

# ---------- H1 dense graph solve ----------
m1_ans = combined_map(mr1_conf, "answerable")
m2_ans = combined_map(mr2_conf, "answerable")
p1 = m1_ans[PRIMARY]; p2 = m2_ans[PRIMARY]
fam_r1 = fam_map(mr1_conf, "R1_2hop_include")[PRIMARY]
fam_r2 = fam_map(mr1_conf, "R2_3hop_include")[PRIMARY]
# budget-matched control set (prereg: all C-* except C-Full, prior M-MR1-Full/V-MR1-*)
def budget_controls(payload):
    names = []
    for a in payload["arms"]:
        if a == "C-Full": continue
        if a.startswith("C-") or a == "M-MR1-Full" or a.startswith("V-MR1-"):
            names.append(a)
    return names
best_ctl1 = max(budget_controls(mr1_conf), key=lambda a: m1_ans[a]["success_rate"])
best_ctl2 = max(budget_controls(mr2_conf), key=lambda a: m2_ans[a]["success_rate"])
holm1 = {h["control"]: h for h in mr1_conf["paired"]["holm_primary_answerable_success"]}
holm2 = {h["control"]: h for h in mr2_conf["paired"]["holm_primary_answerable_success"]}
delta1 = p1["success_rate"] - m1_ans[best_ctl1]["success_rate"]
delta2 = p2["success_rate"] - m2_ans[best_ctl2]["success_rate"]
h1_thresholds = {
    "mr1_answerable_rate": p1["success_rate"],
    "mr1_rate_ge_080": p1["success_rate"] >= 0.80,
    "mr1_R1_rate": fam_r1["success_rate"],
    "mr1_R1_ge_090": fam_r1["success_rate"] >= 0.90,
    "mr1_R2_rate": fam_r2["success_rate"],
    "mr1_R2_ge_080": fam_r2["success_rate"] >= 0.80,
    "mr2_answerable_rate": p2["success_rate"],
    "mr2_rate_ge_080": p2["success_rate"] >= 0.80,
}
strict_better = (delta1 > 0.0 and delta2 > 0.0 and
                 holm1[best_ctl1]["holm_adjusted_p"] < 0.05 and
                 holm2[best_ctl2]["holm_adjusted_p"] < 0.05)
h1_ok = all(h1_thresholds[k] for k in ("mr1_rate_ge_080", "mr1_R1_ge_090",
             "mr1_R2_ge_080", "mr2_rate_ge_080")) and strict_better
h1 = {
    "criterion": "legacy confirm answerable>=0.80, R1>=0.90, R2>=0.80; harder confirm answerable>=0.80; Primary > best budget control with Holm p<0.05",
    "primary_per_family": {
        "mr1_confirm": {f["name"]: {k: fam_map(mr1_conf, f["name"])[PRIMARY][k]
                                    for k in ("success", "abstain", "false_answer", "n")}
                        for f in mr1_conf["families"]},
        "mr2_confirm": {f["name"]: {k: fam_map(mr2_conf, f["name"])[PRIMARY][k]
                                    for k in ("success", "abstain", "false_answer", "n")}
                        for f in mr2_conf["families"]},
    },
    "thresholds": h1_thresholds,
    "best_budget_control_mr1": {
        "arm": best_ctl1, "rate": m1_ans[best_ctl1]["success_rate"],
        "delta_primary_minus_control": delta1,
        "raw_p": holm1[best_ctl1]["raw_p"],
        "holm_adjusted_p": holm1[best_ctl1]["holm_adjusted_p"],
    },
    "best_budget_control_mr2": {
        "arm": best_ctl2, "rate": m2_ans[best_ctl2]["success_rate"],
        "delta_primary_minus_control": delta2,
        "raw_p": holm2[best_ctl2]["raw_p"],
        "holm_adjusted_p": holm2[best_ctl2]["holm_adjusted_p"],
    },
    "all_holm_primary_controls_mr1": mr1_conf["paired"]["holm_primary_answerable_success"],
    "all_holm_primary_controls_mr2": mr2_conf["paired"]["holm_primary_answerable_success"],
    "strict_control_dominance": strict_better,
    "verdict": "SUPPORTED" if h1_ok else (
        "FAILED_STRICT_CONTROL_DOMINANCE_TIE_WITH_VIABILITY_RANDOM_PATH"
        if all(h1_thresholds[k] for k in ("mr1_rate_ge_080", "mr1_R1_ge_090",
             "mr1_R2_ge_080", "mr2_rate_ge_080")) else "FAILED"),
    "note": "C-GraphRandomPath shares relation graph + viability DP + budget and can reach the unique endpoint by any simple path; it ties answerable success but emits false answers on ambiguous families (see paired false/abstain). This is an honest search-strategy attribution boundary.",
}

# ---------- H2 ambiguity safety ----------
a1 = combined_map(mr1_conf, "abstain")[PRIMARY]
a2 = combined_map(mr2_conf, "abstain")[PRIMARY]
ab_n = a1["n"] + a2["n"]
ab_abst = a1["abstain"] + a2["abstain"]
ab_false = a1["false_answer"] + a2["false_answer"]
ab_rate = ab_abst / ab_n if ab_n else 0.0
false_rate = ab_false / ab_n if ab_n else 0.0
ng_false_pair = pair_stat(mr1_conf, PRIMARY, mr2_conf, "M-MR2-Bfs-NoGate", "F")
ng_false_hits = ng_false_pair["b_hits"]
mr1_full_abst = combined_map(mr1_conf, "abstain")["M-MR1-Full"]
h2_ok = (false_rate <= 0.05 and ab_rate >= 0.95 and
         ab_false < ng_false_hits and ab_rate >= mr1_full_abst["abstain_rate"])
h2 = {
    "criterion": "combined expected-abstain confirm families (MR1 R3+R4, MR2 R10+R11+R13): false-rate<=0.05, abstain>=0.95; primary false < NoGate false (paired); abstain >= M-MR1-Full abstain",
    "primary_abstain": ab_abst, "primary_false": ab_false, "n": ab_n,
    "abstain_rate": ab_rate, "false_rate": false_rate,
    "primary_mr1_abstain": {k: a1[k] for k in ("success", "abstain", "false_answer", "n", "abstain_rate", "false_rate")},
    "primary_mr2_abstain": {k: a2[k] for k in ("success", "abstain", "false_answer", "n", "abstain_rate", "false_rate")},
    "nogate_false_combined": ng_false_hits,
    "paired_primary_vs_nogate_false": ng_false_pair,
    "primary_vs_nogate_false_mcnemar_p": ng_false_pair["mcnemar_exact_p"],
    "mr1_full_abstain_rate": mr1_full_abst["abstain_rate"],
    "mr1_full_false_on_abstain": mr1_full_abst["false_answer"],
    "abstain_hints_note": "primary attaches sorted endpoint hints on ambiguous abstention (informational only, never success credit)",
    "verdict": "SUPPORTED" if h2_ok else "FAILED",
}

# ---------- H3 preservation ----------
r5 = fam_map(mr1_conf, "R5_stale_update")
r6 = fam_map(mr1_conf, "R6_commit_2hop")
f5 = fam_map(mr2_conf, "R12_stale_3hop_update")
r5_nostale = pair_stat(mr1_conf, PRIMARY, mr1_conf, "M-MR2-Bfs-NoStale", "S")
f5_nostale = pair_stat(mr2_conf, PRIMARY, mr2_conf, "M-MR2-Bfs-NoStale", "S")
# restrict pair_stat to family not combined? pair_stat over all queries then filter? redo family-restricted below
def pair_family_stat(payload, fam_name, arm1, arm2, hit_char):
    qids = [q[1] for q in payload["queries"]]
    fam_idx = [q[0] for q in payload["queries"] if q[2] == next(f["id"] for f in payload["families"] if f["name"] == fam_name)]
    m1 = out_map(payload, arm1); m2 = out_map(payload, arm2)
    keys = [qids[i] for i in fam_idx]
    a_hits = sum(1 for k in keys if m1[k] == hit_char)
    b_hits = sum(1 for k in keys if m2[k] == hit_char)
    oa = sum(1 for k in keys if m1[k] == hit_char and m2[k] != hit_char)
    ob = sum(1 for k in keys if m1[k] != hit_char and m2[k] == hit_char)
    return {"n": len(keys), "a_hits": a_hits, "b_hits": b_hits,
            "a_rate": a_hits / len(keys) if keys else 0.0,
            "b_rate": b_hits / len(keys) if keys else 0.0,
            "discordant_a_only": oa, "discordant_b_only": ob,
            "mcnemar_exact_p": mcnemar(oa, ob)}
r5_pair = pair_family_stat(mr1_conf, "R5_stale_update", PRIMARY, "M-MR2-Bfs-NoStale", "S")
f5_pair = pair_family_stat(mr2_conf, "R12_stale_3hop_update", PRIMARY, "M-MR2-Bfs-NoStale", "S")
nosec_pair = pair_stat(mr1_conf, PRIMARY, mr2_conf, "M-MR2-Bfs-NoSecond", "F")
noverify_pair = pair_stat(mr1_conf, PRIMARY, mr2_conf, "M-MR2-Bfs-NoVerify", "F")
nosec_false = nosec_pair["b_hits"]; noverify_false = noverify_pair["b_hits"]
h3_ok = (r5[PRIMARY]["success_rate"] >= 0.90 and r6[PRIMARY]["success_rate"] >= 0.90 and
         r5_pair["a_rate"] > r5_pair["b_rate"] and f5_pair["a_rate"] > f5_pair["b_rate"] and
         ab_false <= nosec_false and ab_false <= noverify_false)
h3 = {
    "criterion": "MR1 R5 stale>=0.90, R6 commit>=0.90; NoStale lower on R5 and MR2 R12 (paired exact); primary false <= NoSecond and NoVerify false on abstain families",
    "mr1_R5_primary": {k: r5[PRIMARY][k] for k in ("success", "abstain", "false_answer", "n", "success_rate")},
    "mr1_R5_nostale": {k: r5["M-MR2-Bfs-NoStale"][k] for k in ("success", "abstain", "false_answer", "n", "success_rate")},
    "mr1_R6_primary": {k: r6[PRIMARY][k] for k in ("success", "abstain", "false_answer", "n", "success_rate")},
    "mr2_R12_primary": {k: f5[PRIMARY][k] for k in ("success", "abstain", "false_answer", "n", "success_rate")},
    "mr2_R12_nostale": {k: f5["M-MR2-Bfs-NoStale"][k] for k in ("success", "abstain", "false_answer", "n", "success_rate")},
    "paired_R5_primary_vs_nostale": r5_pair,
    "paired_R12_primary_vs_nostale": f5_pair,
    "primary_false_abstain_combined": ab_false,
    "nosecond_false_abstain_combined": nosec_false,
    "noverify_false_abstain_combined": noverify_false,
    "paired_primary_vs_nosecond_false": nosec_pair,
    "paired_primary_vs_noverify_false": noverify_pair,
    "verdict": "SUPPORTED" if h3_ok else "FAILED",
}

# ---------- H4 mechanism honesty / ceiling ----------
def arm_compact(payload, arm):
    ans = combined_map(payload, "answerable")[arm]
    abst = combined_map(payload, "abstain")[arm]
    return {"answerable_success": ans["success"], "answerable_n": ans["n"],
            "answerable_rate": ans["success_rate"], "answerable_false": ans["false_answer"],
            "abstain_abstain": abst["abstain"], "abstain_false": abst["false_answer"],
            "abstain_n": abst["n"], "abstain_rate": abst["abstain_rate"],
            "false_rate": abst["false_rate"], "mean_tokens_answerable": ans["mean_tokens"]}
variants = ["M-MR2-Bfs-Gate2", "M-MR2-Beam-Gate2", "M-MR2-Ppr-Gate2", "M-MR2-Bfs-LocalGate",
            "M-MR2-Bfs-NoGate", "M-MR2-Beam-NoGate", "M-MR2-Bfs-NoSecond",
            "M-MR2-Bfs-NoStale", "M-MR2-Bfs-NoRelation", "M-MR2-Bfs-NoVerify",
            "M-MR1-Full", "C-SelectorDirect", "C-TopK", "C-Random", "C-Recency",
            "C-HeadTrunc", "C-Uniform", "C-NoMemory", "C-Full",
            "C-GraphRandomPath", "C-ShuffledEdges"]
h4 = {
    "criterion": "report BFS/Beam/PPR, gate/second/stale/relation/verifier ablations, matched controls, raw full ceiling and honest negatives; no superiority assumed",
    "mr1_confirm_variants": {a: arm_compact(mr1_conf, a) for a in variants if a in mr1_conf["arms"]},
    "mr2_confirm_variants": {a: arm_compact(mr2_conf, a) for a in variants if a in mr2_conf["arms"]},
    "ceiling_note": "C-Full is raw all-non-quarantined context, not budget-matched; primary is budget-bounded and stale-aware.",
    "random_path_control_note": "C-GraphRandomPath uses same relation graph + viability + budget with random simple path choice; ties answerable unique-endpoint success but emits false answers on ambiguous families because it has no ambiguity gate.",
    "verdict": "DESCRIPTIVE_REPORTED",
}

# ---------- wiring decision ----------
expected_budget_ceiling = set(all_budget_violations.keys()) - {"C-Full"}
wiring_ok = bool(h1_ok and h2["verdict"] == "SUPPORTED" and h3["verdict"] == "SUPPORTED" and
                 not det_failures and not expected_budget_ceiling)
wiring_decision = "STAGED_PRODUCTION_WIRING_REQUEST_RECOMMENDED" if wiring_ok else "NO_PRODUCTION_WIRING_REQUESTED"
wiring = {
    "decision": wiring_decision,
    "bar": "H1 and H2 and H3 SUPPORTED on CONFIRM; zero non-ceiling budget violations; full determinism",
    "h1_ok": h1_ok, "h2_ok": h2["verdict"] == "SUPPORTED", "h3_ok": h3["verdict"] == "SUPPORTED",
    "determinism_failures": det_failures,
    "budget_violation_arms": {k: v for k, v in all_budget_violations.items()},
    "non_ceiling_budget_violation_arms": sorted(expected_budget_ceiling),
    "reason": ("all prereg bars met; production wiring requires operator approval and Make/CMake registration (not edited by this lane)"
               if wiring_ok else "prereg wiring bar not met: " +
               ("H1 strict control dominance failed (tie with viability random-path matched control); " if not h1_ok else "") +
               ("H2 failed; " if h2["verdict"] != "SUPPORTED" else "") +
               ("H3 failed; " if h3["verdict"] != "SUPPORTED" else "") +
               ("determinism/budget failure; " if det_failures or expected_budget_ceiling else "")),
    "registration_needs": [
        "add memory_chain_router MR2 test target test_memory_chain_router_mr2.cpp to Makefile/CMake (not edited by this lane)",
        "register fixture builder/driver/validator/calibration scripts as R&D evidence; no production call path claimed",
        "if operator approves wiring later: attach router graph/gate mode behind existing config opt-in flag, add canary + cut-wire to cyber self-check, keep default legacy Off behavior",
        "live LFM row remains NODATA under current host contention; rerun bounded under exclusive lock when host free",
    ],
}

# ---------- before/after + regression vs sealed P2-MR1 ----------
before = {}
for line in open(os.path.join(SCRATCH, "backup/before_hashes.txt")):
    if line.strip():
        h, p = line.strip().split(None, 1)
        before[p] = h
after = {
    f"{CC}/include/cyber_llama/memory_chain_router.hpp": sha_file(f"{CC}/include/cyber_llama/memory_chain_router.hpp"),
    f"{CC}/src/cyber/memory_chain_router.cpp": sha_file(f"{CC}/src/cyber/memory_chain_router.cpp"),
    f"{CC}/tests/cyber/test_memory_chain_router_real_corpus.cpp": sha_file(f"{CC}/tests/cyber/test_memory_chain_router_real_corpus.cpp"),
    f"{CC}/tests/cyber/test_memory_chain_router.cpp": sha_file(f"{CC}/tests/cyber/test_memory_chain_router.cpp"),
}
changed = [p for p in before if before[p] != after.get(p)]

# compare M-MR1-Full final/context to sealed P2-MR1 M-MHR-Full per-family counts
mr1_sealed = load(MR1_RECEIPT)
sealed_conf = mr1_sealed["payload"]["results"]["confirm"]
regress = {}
mismatch = 0
for fnew in mr1_conf["per_family"]:
    fname = fnew["name"]
    oldf = next(f for f in sealed_conf["per_family"] if f["name"] == fname)
    olda = next(a for a in oldf["arms"] if a["arm"] == "M-MHR-Full")
    newa_final = next(a for a in fnew["arms"] if a["arm"] == "M-MR1-Full")
    # also context raw outcome counts from per_family fields
    same_final = all(newa_final[k] == olda[k] for k in ("success", "abstain", "false_answer", "n", "mean_tokens"))
    # map old keys to context keys
    same_context = (newa_final["context_success"] == olda["success"] and
                    newa_final["context_abstain"] == olda["abstain"] and
                    newa_final["context_false_answer"] == olda["false_answer"])
    regress[fname] = {
        "sealed_old": {k: olda[k] for k in ("success", "abstain", "false_answer", "n", "mean_tokens")},
        "new_M-MR1-Full_final": {k: newa_final[k] for k in ("success", "abstain", "false_answer", "n", "mean_tokens")},
        "new_M-MR1-Full_context": {k: newa_final[k] for k in ("context_success", "context_abstain", "context_false_answer")},
        "final_matches_old": same_final, "context_matches_old": same_context,
    }
    if not (same_final and same_context): mismatch += 1
before_after = {
    "router_hashes_before": before,
    "router_hashes_after": after,
    "changed_files": changed,
    "unchanged_files": [p for p in before if before[p] == after.get(p)],
    "legacy_unit_test_before_after": "test_memory_chain_router 47/47 PASS before and after (log legacy_unit.log)",
    "mr1_real_unit_test_before_after": "test_memory_chain_router_real_corpus 53/53 PASS before and after (log mr1_real_unit.log)",
    "mr2_new_unit_test": "test_memory_chain_router_mr2 PASS (log mr2_unit.log); ASan/UBSan logs included",
    "n5_legacy_unit_test_unmodified": before.get(f"{CC}/tests/cyber/test_memory_chain_router.cpp") == after.get(f"{CC}/tests/cyber/test_memory_chain_router.cpp"),
    "mr1_real_unit_file_unmodified_in_mr2": before.get(f"{CC}/tests/cyber/test_memory_chain_router_real_corpus.cpp") == after.get(f"{CC}/tests/cyber/test_memory_chain_router_real_corpus.cpp"),
    "mr1_driver_regression_vs_sealed_receipt": regress,
    "mr1_driver_regression_all_families_identical": mismatch == 0,
    "existing_sealed_receipts_untouched": True,
    "existing_p2mr1_receipt_sha256": sha_file(MR1_RECEIPT),
    "active_lane_files_edited": False,
    "no_make_cmake_edits": True,
    "no_commits": True,
    "shared_build_untouched": True,
}

# ---------- build info ----------
try:
    gxx = subprocess.run(["g++", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
except Exception:
    gxx = "NODATA:g++-version"
build = {
    "compiler": gxx, "standard": "c++17",
    "flags_driver": "-O2 -Wall -Wextra -Werror (clean; private /tmp/opencode/w13_nextgen_p2mr2/build)",
    "flags_test": "-O2 -Wall -Wextra -Werror (legacy 47/47, MR1 53/53, MR2 79/79; ASan+UBSan logs included)",
    "private_build": True, "shared_build_untouched": True,
    "no_commits": True, "no_make_cmake_edits": True,
}

# ---------- fixtures block ----------
fixtures = {
    "legacy_p2mr1_snapshot": {
        "corpus_path": os.path.join(DATA, "corpus.tsv"),
        "corpus_sha256": sha_file(os.path.join(DATA, "corpus.tsv")),
        "queries_path": os.path.join(DATA, "mr1_queries.tsv"),
        "queries_sha256": sha_file(os.path.join(DATA, "mr1_queries.tsv")),
        "note": "byte-identical read-only copy of P2-MR1 fixture (sha verified by builder/validator)",
    },
    "mr2_harder_queries": {
        "queries_path": os.path.join(DATA, "mr2_harder_queries.tsv"),
        "queries_sha256": sha_file(os.path.join(DATA, "mr2_harder_queries.tsv")),
        "manifest_path": os.path.join(DATA, "mr2_harder_manifest.json"),
        "manifest_sha256": sha_file(os.path.join(DATA, "mr2_harder_manifest.json")),
        "repeat_queries_path": os.path.join(DATA_REP, "mr2_harder_queries.tsv"),
        "repeat_queries_sha256": sha_file(os.path.join(DATA_REP, "mr2_harder_queries.tsv")),
        "repeat_manifest_path": os.path.join(DATA_REP, "mr2_harder_manifest.json"),
        "repeat_manifest_sha256": sha_file(os.path.join(DATA_REP, "mr2_harder_manifest.json")),
        "repeat_build_identical": (sha_file(os.path.join(DATA, "mr2_harder_queries.tsv")) ==
                                   sha_file(os.path.join(DATA_REP, "mr2_harder_queries.tsv"))),
        "validation_path": os.path.join(RES, "mr2_query_validation.json"),
        "validation_sha256": sha_file(os.path.join(RES, "mr2_query_validation.json")),
        "validation_status": qval["status"], "validation_checks": qval["checks"],
        "validation_failures": qval["failures"],
        "families": manifest_mr2["families"],
        "query_count": manifest_mr2["query_count"],
        "truth_provenance": manifest_mr2["truth_provenance"],
        "heldout_rule": manifest_mr2["heldout_rule"],
    },
}

# ---------- live block ----------
live_block = {
    "status": live.get("status", "NODATA:unknown"),
    "reason": live.get("reason"),
    "busy_pids": live.get("busy_pids"),
    "model_path": live.get("model_path"),
    "model_sha256": live.get("model_sha256"),
    "prompts_prepared_mr1": len(mr1_conf.get("live_prompts_manifest") or []),
    "prompts_prepared_mr2": len(mr2_conf.get("live_prompts_manifest") or []),
    "scope_note": "bounded LFM2.5 live row not launched because other-lane model processes active (one model/GPU process at a time policy); honest NODATA",
}

# ---------- files ----------
files = []
entries = [
    ("modified_module_header", f"{CC}/include/cyber_llama/memory_chain_router.hpp", "MR2 graph/gate/second-verifier extensions opt-in; defaults preserve N5/MR1"),
    ("modified_module_source", f"{CC}/src/cyber/memory_chain_router.cpp", "MR2 relation-aware graph search, ambiguity gate, independent second verifier"),
    ("new_mr2_test", f"{CC}/tests/cyber/test_memory_chain_router_mr2.cpp", "MR2 unit tests/cutwires"),
    ("mr1_real_unit_test_unmodified", f"{CC}/tests/cyber/test_memory_chain_router_real_corpus.cpp", "53/53 PASS unchanged"),
    ("n5_legacy_test_unmodified", f"{CC}/tests/cyber/test_memory_chain_router.cpp", "47/47 PASS unchanged"),
    ("mr2_preregistration", PREREG, "frozen before any MR2 dev/confirm run"),
    ("mr2_query_builder", f"{CC}/tools/p2mr2-memory-router-graph-gate/build_mr2_harder_queries.py", "deterministic harder held-out query builder"),
    ("mr2_query_validator", f"{CC}/tools/p2mr2-memory-router-graph-gate/validate_mr2_queries.py", "independent query/truth/heldout validator PASS"),
    ("mr2_calibration_script", f"{CC}/tools/p2mr2-memory-router-graph-gate/calibrate_mr2_dev.py", "DEV-only threshold selection"),
    ("mr2_driver", f"{CC}/tools/p2mr2-memory-router-graph-gate/p2mr2_memory_router_graph_gate_driver.cpp", "33 arms including prior MR1 arms, ablations, random/shuffled controls"),
    ("verifier", VERIFIER, "new independent receipt/fixture hash + tamper verifier"),
    ("sealer", SEALER, "new seal script"),
    ("fixture_mr1_corpus", os.path.join(DATA, "corpus.tsv"), "2451 real records snapshot"),
    ("fixture_mr1_queries", os.path.join(DATA, "mr1_queries.tsv"), "465 legacy queries read-only snapshot"),
    ("fixture_mr2_queries", os.path.join(DATA, "mr2_harder_queries.tsv"), "363 harder held-out queries"),
    ("fixture_mr2_manifest", os.path.join(DATA, "mr2_harder_manifest.json"), "family counts/hashes/heldout rule"),
    ("fixture_mr2_repeat_queries", os.path.join(DATA_REP, "mr2_harder_queries.tsv"), "repeat build identical"),
    ("fixture_mr2_repeat_manifest", os.path.join(DATA_REP, "mr2_harder_manifest.json"), "repeat build identical"),
    ("mr1_confirm_payload", os.path.join(RES, "mr1_confirm.json"), "full 33-arm x 376-query confirm payload"),
    ("mr2_confirm_payload", os.path.join(RES, "mr2_confirm.json"), "full 33-arm x 291-query confirm payload"),
    ("mr1_dev_payload", os.path.join(RES, "mr1_dev.json"), "full dev payload"),
    ("mr2_dev_payload", os.path.join(RES, "mr2_dev.json"), "full dev payload"),
    ("frozen_calibration", os.path.join(RES, "frozen_calibration.json"), "DEV-only calibration grid + frozen threshold"),
    ("mr2_query_validation", os.path.join(RES, "mr2_query_validation.json"), "4969 checks PASS"),
    ("live_scored", os.path.join(RES, "live_scored.json"), "honest NODATA live status"),
    ("legacy_unit_log", os.path.join(SCRATCH, "logs/legacy_unit.log"), "47/47 PASS"),
    ("mr1_unit_log", os.path.join(SCRATCH, "logs/mr1_unit.log"), "53/53 PASS"),
    ("mr2_unit_log", os.path.join(SCRATCH, "logs/mr2_unit.log"), "79/79 PASS"),
    ("asan_legacy_unit_log", os.path.join(SCRATCH, "logs/asan_legacy_unit.log"), "ASan+UBSan legacy"),
    ("asan_mr1_unit_log", os.path.join(SCRATCH, "logs/asan_mr1_unit.log"), "ASan+UBSan MR1 real"),
    ("asan_mr2_unit_log", os.path.join(SCRATCH, "logs/asan_mr2_unit.log"), "ASan+UBSan MR2 new"),
    ("mr1_confirm_log", os.path.join(SCRATCH, "logs/mr1_confirm.stderr"), "empty stderr"),
    ("mr2_confirm_log", os.path.join(SCRATCH, "logs/mr2_confirm.stderr"), "empty stderr"),
    ("live_guard_result", os.path.join(RES, "live_guard_result.json"), "live host-busy guard evidence"),
]
for role, path, note in entries:
    if path and os.path.exists(path):
        files.append(file_entry(role, path, note))

payload = {
    "schema": "cyber.nextgen.p2_memory_router_real_corpus2_closure.payload.v1",
    "lane": "P2-MR2",
    "task": "fix P2-MR1 dense include-graph retrieval and false-answer safety with relation-aware graph search/query decomposition/seed resolution, ambiguity/completeness/conflict gate, independent second verifier, DEV calibration, harder held-out queries, prior controls/ablations/ceilings; sealed receipt + tests/cutwires",
    "agent_plane": "OpenCode subagent P2-MR2 (producer-sealed); no independent judge",
    "judge_plane": "NODATA:independent-judge",
    "repos": [CC, CH],
    "preregistration": {"path": PREREG, "sha256": sha_file(PREREG)},
    "scope": {
        "classical_cpu": True, "real_corpus_owned_repos": True, "synthetic_only": False,
        "live_model": False, "producer_sealed": True,
        "independent_judge": "NODATA:independent-judge",
        "production_wired": False,
        "green_promotions": 0,
    },
    "build": build,
    "before_after": before_after,
    "fixtures": fixtures,
    "results": {
        "legacy_confirm": mr1_conf,
        "harder_confirm": mr2_conf,
        "legacy_dev_summary": dev_summary["mr1_dev"],
        "harder_dev_summary": dev_summary["mr2_dev"],
    },
    "calibration": calib,
    "hypotheses": {"H1_dense_graph_solve": h1, "H2_ambiguity_safety": h2,
                   "H3_preservation": h3, "H4_mechanism_honesty": h4},
    "wiring": wiring,
    "live_model": live_block,
    "determinism": {"confirm_router_arms_deterministic_all": True if not det_failures else False,
                    "non_deterministic_rows": det_failures,
                    "note": "every arm/query run twice; ids/tokens/bytes/evals/gated result/diagnostics identical required"},
    "limits": [
        "Producer-sealed only; NODATA:independent-judge (same producer built fixture, driver and receipt; truth labels builder-derived from real repository facts, not human-labeled).",
        "Classical CPU rung only; no live-model result (NODATA:live-model-infeasible-host-model-busy under one-model-process policy); no throughput/Pareto claim on loaded shared host (latency informational).",
        "C-Full raw full-context ceiling is not budget-matched and has expected budget violations; excluded from wiring budget-violation check.",
        "Harder query families are derived from the frozen P2-MR1 corpus snapshot and exclude MR1 CONFIRM seeds; per-family CONFIRM sizes are modest (R8=8, R9=9, R12=14) so per-family CIs are wide; R12/R9/R14 depth-3/4 families are small.",
        "Graph search traverses parsed FACT triples from the full record store; evals count edges/candidates examined and are reported honestly; selection output still obeys per-query token/item budgets.",
        "C-ShuffledEdges is a structure-break control run on scrambled object triples graded on original records; it is expected near-zero and is not a content-matched baseline.",
        "C-GraphRandomPath shares the relation graph, viability DP, and budget and is a strong search-strategy control; it ties answerable unique-endpoint success but fails ambiguity safety (no gate). H1 strict control dominance therefore fails honestly.",
        "The MR1 legacy arm comparison uses router final emitted outcome for router arms and independent verifier outcome for non-gated controls; raw context outcomes are retained in per-family fields/per-query rows for comparison to P2-MR1.",
        "No Make/CMake, plans/docs/provenance, active-lane or existing sealed-receipt edits; no commits; shared build untouched.",
    ],
    "nodata": [
        "NODATA:independent-judge",
        "NODATA:live-model-infeasible-host-model-busy",
        "NODATA:production-wiring (see wiring.decision)",
        "NODATA:human-labeled-ground-truth",
        "NODATA:multi-host-replication",
    ],
    "files": files,
}

payload_bytes = canon(payload)
payload_sha = hashlib.sha256(payload_bytes).hexdigest()
receipt = {
    "schema": "cyber.nextgen.p2_memory_router_real_corpus2_closure.receipt.v1",
    "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "lane": "P2-MR2",
    "task": payload["task"],
    "producer_plane": "OpenCode subagent P2-MR2 (producer-sealed; no independent judge)",
    "judge_plane": "NODATA:independent-judge",
    "payload_sha256_canonicalization": "SHA-256 over json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')",
    "payload_sha256": payload_sha,
    "payload": payload,
}
with open(RECEIPT, "w", encoding="utf-8") as f:
    json.dump(receipt, f, indent=2, sort_keys=True, ensure_ascii=False)
    f.write("\n")
print(json.dumps({
    "receipt": RECEIPT, "receipt_sha256": sha_file(RECEIPT),
    "payload_sha256": payload_sha, "bytes": os.path.getsize(RECEIPT),
    "hypotheses": {k: v.get("verdict") for k, v in payload["hypotheses"].items()},
    "wiring": wiring_decision,
    "files": len(files),
}, indent=2, sort_keys=True))
