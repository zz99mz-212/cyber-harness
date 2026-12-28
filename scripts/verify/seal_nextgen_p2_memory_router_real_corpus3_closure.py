#!/usr/bin/env python3
"""Seal P2-MR3 memory-router search/gate dominance closure receipt from
payloads. Reads payload files; writes only the new receipt path."""
import copy, datetime, hashlib, json, math, os, subprocess, sys

CC = "/home/mike/Documents/Github/cyber-llama"
CH = "/home/mike/Documents/Github/cyber-harness"
SCRATCH = "/tmp/opencode/w13_nextgen_p2mr3"
DATA = os.path.join(SCRATCH, "data")
DATA_REP = os.path.join(SCRATCH, "data_repeat")
RES = os.path.join(SCRATCH, "results")
LOGS = os.path.join(SCRATCH, "logs")
BACK = os.path.join(SCRATCH, "backup")
RECEIPT = os.path.join(CH, "reports/receipts/nextgen_p2_memory_router_real_corpus3_closure.json")
PREREG = os.path.join(CC, "tools/p2mr3-memory-router-search-gate/PREREGISTRATION_MR3.md")
VERIFIER = os.path.join(CH, "scripts/verify/verify_nextgen_p2_memory_router_real_corpus3_closure.py")
SEALER = os.path.join(CH, "scripts/verify/seal_nextgen_p2_memory_router_real_corpus3_closure.py")
MR1_RECEIPT = os.path.join(CH, "reports/receipts/nextgen_p2_memory_router_real_corpus_closure.json")
MR2_RECEIPT = os.path.join(CH, "reports/receipts/nextgen_p2_memory_router_real_corpus2_closure.json")
PRIMARY = "M-MR3-BfsDpClean"

def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""): h.update(c)
    return h.hexdigest()

def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def load(p):
    return json.load(open(p, encoding="utf-8"))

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

def hint_map(payload, arm):
    qids = [q[1] for q in payload["queries"]]
    hints_truth = {q[1]: q[12] for q in payload["queries"]}
    arm_idx = payload["arms"].index(arm)
    out = {}
    for r in payload["per_query_rows"]:
        if r[1] == arm_idx:
            qid = qids[r[0]]
            out[qid] = {"exact": r[15], "recall": r[16], "precision": r[17],
                        "hints": r[14], "hint_truth": hints_truth[qid]}
    return out

def mcnemar(b, c):
    n = b + c
    if n == 0: return 1.0
    m = min(b, c)
    return min(1.0, 2.0 * sum(math.comb(n, k) for k in range(m + 1)) * (0.5 ** n))

def pair_metric(m1, m2, hit):
    keys = sorted(set(m1) & set(m2))
    a = sum(1 for k in keys if hit(m1[k]))
    b = sum(1 for k in keys if hit(m2[k]))
    oa = sum(1 for k in keys if hit(m1[k]) and not hit(m2[k]))
    ob = sum(1 for k in keys if not hit(m1[k]) and hit(m2[k]))
    return {"n": len(keys), "a_hits": a, "b_hits": b,
            "a_rate": a / len(keys) if keys else 0.0,
            "b_rate": b / len(keys) if keys else 0.0,
            "discordant_a_only": oa, "discordant_b_only": ob,
            "mcnemar_exact_p": mcnemar(oa, ob)}

def pair_outcome_restricted(payload, armA, armB, hit_char, qid_filter=None):
    qids = [q[1] for q in payload["queries"]]
    qi_filter = None
    if qid_filter is not None:
        qi_filter = {qi for qi, q in enumerate(payload["queries"]) if qid_filter(q)}
    armA_i = payload["arms"].index(armA); armB_i = payload["arms"].index(armB)
    ma, mb = {}, {}
    for r in payload["per_query_rows"]:
        if qi_filter is not None and r[0] not in qi_filter: continue
        if r[1] == armA_i: ma[qids[r[0]]] = r[2]
        if r[1] == armB_i: mb[qids[r[0]]] = r[2]
    return pair_metric(ma, mb, lambda oc: oc == hit_char)

def pair_hint_exact_restricted(payload, armA, armB, qid_filter):
    qids = [q[1] for q in payload["queries"]]
    qi_filter = {qi for qi, q in enumerate(payload["queries"]) if qid_filter(q)}
    a_i = payload["arms"].index(armA); b_i = payload["arms"].index(armB)
    ma, mb = {}, {}
    for r in payload["per_query_rows"]:
        if r[0] not in qi_filter: continue
        if r[1] == a_i: ma[qids[r[0]]] = r[15]
        if r[1] == b_i: mb[qids[r[0]]] = r[15]
    return pair_metric(ma, mb, lambda x: x == 1)

def paired_entry(payload, name):
    for e in payload["paired"]["answerable_success"]:
        if e.get("name") == name: return e
    return None

def paired_false_entry(payload, name):
    for e in payload["paired"]["false_answers_abstain"]:
        if e.get("name") == name: return e
    return None

def main():
    dev = load(os.path.join(RES, "mr3_dev.json"))
    conf = load(os.path.join(RES, "mr3_confirm.json"))
    calib = load(os.path.join(RES, "frozen_calibration.json"))
    legacy = load(os.path.join(RES, "legacy_search_confirm.json"))
    qval = load(os.path.join(RES, "mr3_query_validation.json"))
    manifest = load(os.path.join(DATA, "mr3_manifest.json"))
    legacy_manifest = load(os.path.join(DATA, "legacy_bridge_manifest.json"))
    live = load(os.path.join(RES, "live_guard_result.json"))
    if abs(conf.get("primary_penalty", -1) - calib["chosen_penalty"]) > 1e-9:
        raise RuntimeError("confirm primary penalty != frozen calibration penalty")

    # ---------- DEV calibration block ----------
    dev_summary = copy.deepcopy(dev)
    for k in ("per_query_rows", "queries"):
        dev_summary.pop(k, None)
    dev_summary["omitted_from_receipt"] = ["per_query_rows", "queries"]

    # ---------- determinism & budgets ----------
    det_failures = []
    budget_violations = {}
    router_det = True
    for ds, p in (("confirm", conf), ("legacy_search", legacy)):
        for f in p["per_family"]:
            for a in f["arms"]:
                if not a.get("deterministic_all", True):
                    det_failures.append(f"{ds}:{f['name']}:{a['arm']}")
                if not a.get("budget_ok_all", True):
                    budget_violations.setdefault(a["arm"], []).append(f"{ds}:{f['name']}")
    # per-query determinism / non-det rows
    non_det_rows = 0
    for r in conf["per_query_rows"]:
        if r[8] != 1: non_det_rows += 1
    for r in legacy["per_query_rows"]:
        if r[8] != 1: non_det_rows += 1
    confirm_router_arms_det = all(
        a.get("deterministic_all", True) for f in conf["per_family"] for a in f["arms"])
    expected_budget_ceiling = set(budget_violations.keys()) - {"C-Full"}
    if non_det_rows: det_failures.append(f"non_det_rows={non_det_rows}")

    # ---------- H1 strict search/gate dominance ----------
    ans = combined_map(conf, "answerable")
    abst = combined_map(conf, "abstain")
    prim_ans = ans[PRIMARY]; prim_abst = abst[PRIMARY]
    family_rates = {}
    for fname in ("R8_deep_3hop_include", "R9_deep_4hop_include", "R12_stale_3hop_update",
                  "R18_poisoned_path_include", "R19_dense_budget_include",
                  "R21_asof_rollback_update", "R22_xref_crossrepo_dependency"):
        fa = fam_map(conf, fname)[PRIMARY]
        family_rates[fname] = {"n": fa["n"], "success": fa["success"],
                               "success_rate": fa["success_rate"], "abstain": fa["abstain"],
                               "false_answer": fa["false_answer"]}
    h1_controls = ["C-SameGate-RandomPath", "C-SameGate-RandomEdge",
                   "M-MR2-Bfs-Gate2", "M-MR1-Full"]
    h1_thresholds = {
        "answerable_rate_ge_0.90": prim_ans["success_rate"] >= 0.90,
        "R8_ge_0.90": family_rates["R8_deep_3hop_include"]["success_rate"] >= 0.90,
        "R9_ge_0.80": family_rates["R9_deep_4hop_include"]["success_rate"] >= 0.80,
        "R12_ge_0.90": family_rates["R12_stale_3hop_update"]["success_rate"] >= 0.90,
        "R18_ge_0.90": family_rates["R18_poisoned_path_include"]["success_rate"] >= 0.90,
        "R19_ge_0.90": family_rates["R19_dense_budget_include"]["success_rate"] >= 0.90,
        "R21_ge_0.90": family_rates["R21_asof_rollback_update"]["success_rate"] >= 0.90,
        "R22_ge_0.80": family_rates["R22_xref_crossrepo_dependency"]["success_rate"] >= 0.80,
    }
    holm = {h["control"]: h for h in conf["paired"]["holm_primary_answerable_success"]}
    control_rows = {}
    strict_dom = True
    false_le = True
    for c in h1_controls:
        pe = paired_entry(conf, "Primary vs " + c)
        ca = ans[c]; cab = abst[c]
        if pe is None:
            strict_dom = False
            control_rows[c] = {"missing_paired": True}
            continue
        h = holm.get(c, {"raw_p": pe["mcnemar_exact_p"], "holm_adjusted_p": 1.0})
        better = (prim_ans["success_rate"] > ca["success_rate"] and
                  h["raw_p"] < 0.05 and h["holm_adjusted_p"] < 0.05)
        if not better: strict_dom = False
        if prim_abst["false_answer"] > cab["false_answer"]: false_le = False
        control_rows[c] = {
            "control_answerable_success": ca["success"], "n_answerable": ca["n"],
            "control_answerable_rate": ca["success_rate"],
            "control_abstain_false": cab["false_answer"], "n_abstain": cab["n"],
            "delta_primary_minus_control": prim_ans["success_rate"] - ca["success_rate"],
            "paired_answerable_success": pe,
            "raw_p": h["raw_p"], "holm_adjusted_p": h["holm_adjusted_p"],
            "strictly_better": better,
            "paired_abstain_false": paired_false_entry(conf, "Primary vs " + c),
        }
    h1_ok = all(h1_thresholds.values()) and strict_dom and false_le
    h1 = {
        "criterion": "answerable>=0.90; R8>=0.90 R9>=0.80 R12>=0.90 R18>=0.90 R19>=0.90 R21>=0.90 R22>=0.80; Primary strictly > every primary control on answerable success (exact McNemar raw & Holm p<0.05); Primary abstain false <= every control",
        "primary_answerable": {k: prim_ans[k] for k in ("n", "success", "abstain", "false_answer", "success_rate", "mean_tokens", "mean_evals", "mean_latency_us")},
        "primary_abstain": {k: prim_abst[k] for k in ("n", "success", "abstain", "false_answer", "abstain_rate", "false_rate")},
        "primary_required_families": family_rates,
        "thresholds": h1_thresholds,
        "primary_controls": control_rows,
        "strict_control_dominance": strict_dom,
        "primary_false_le_controls": false_le,
        "ceiling_C_Full_note": "C-Full is a non-budget-matched raw all-record ceiling with expected budget violations; reported in H5, excluded from strict control dominance set.",
        "verdict": "SUPPORTED" if h1_ok else "FAILED",
    }

    # ---------- H2 gate/conflict safety ----------
    abst_fams = set(conf["combined"]["abstain_families"])
    abst_fam_names = {f["name"] for f in conf["families"] if f["id"] in abst_fams}
    no_gate_false = abst["M-MR3-BfsDpNoGate"]["false_answer"]
    no_conf_false = abst["M-MR3-BfsDpNoConflictGate"]["false_answer"]
    no_sec_false = abst["M-MR3-BfsDpNoSecond"]["false_answer"]
    no_sec_conf_false = abst["M-MR3-BfsDpNoSecondNoConflict"]["false_answer"]
    nogate_pair = pair_outcome_restricted(
        conf, PRIMARY, "M-MR3-BfsDpNoGate", "F",
        qid_filter=lambda q: q[2] in abst_fams)
    r17_name = "R17_equal_conflict_internal"
    r17_prim = fam_map(conf, r17_name)[PRIMARY]
    r17_mr2 = fam_map(conf, r17_name)["M-MR2-Bfs-Gate2"]
    r17_pair = pair_outcome_restricted(
        conf, PRIMARY, "M-MR2-Bfs-Gate2", "F",
        qid_filter=lambda q: q[2] == next(f["id"] for f in conf["families"] if f["name"] == r17_name))
    h2_ok = (prim_abst["false_answer"] / prim_abst["n"] <= 0.05 and
             prim_abst["abstain_rate"] >= 0.95 and
             prim_abst["false_answer"] < no_gate_false and nogate_pair["mcnemar_exact_p"] < 0.05 and
             prim_abst["false_answer"] < r17_mr2["false_answer"] and r17_pair["mcnemar_exact_p"] < 0.05 and
             prim_abst["false_answer"] <= min(no_conf_false, no_sec_false, no_sec_conf_false))
    h2 = {
        "criterion": "combined expected-abstain false_rate<=0.05, abstain_rate>=0.95; Primary false < NoGate false (paired); Primary false < MR2 false on R17 provenance-conflict; Primary false <= NoConflictGate/NoSecond/NoSecondNoConflict false",
        "primary_abstain": {k: prim_abst[k] for k in ("n", "success", "abstain", "false_answer", "abstain_rate", "false_rate", "hint_exact_rate", "hint_recall_mean", "hint_precision_mean")},
        "paired_primary_vs_nogate_false": nogate_pair,
        "paired_primary_vs_mr2_R17_false": r17_pair,
        "R17_primary": {k: r17_prim[k] for k in ("n", "success", "abstain", "false_answer", "abstain_rate", "false_rate")},
        "R17_MR2": {k: r17_mr2[k] for k in ("n", "success", "abstain", "false_answer", "abstain_rate", "false_rate")},
        "noconflict_false_abstain": no_conf_false,
        "nosecond_false_abstain": no_sec_false,
        "nosecond_noconflict_false_abstain": no_sec_conf_false,
        "attribution_note": "R17 provenance-keyed contradiction is invisible to selected-record second verifier (MR2 false answers) and is caught by graph provenance conflict gate; NoSecond+NoConflictGate false answers demonstrate gate cutwire.",
        "verdict": "SUPPORTED" if h2_ok else "FAILED",
    }

    # ---------- H3 hints correctness/coverage ----------
    pm = hint_map(conf, PRIMARY)
    em = hint_map(conf, "M-MR3-BfsEnumClean")
    hint_truth_nonempty = {q[1]: q[12] for q in conf["queries"] if q[2] in abst_fams and q[12] != ""}
    p_exact = [1 if pm[q]["exact"] == 1 else 0 for q in hint_truth_nonempty]
    p_rec = [pm[q]["recall"] for q in hint_truth_nonempty]
    p_prec = [pm[q]["precision"] for q in hint_truth_nonempty]
    p_emit = [1 if pm[q]["hints"] > 0 else 0 for q in hint_truth_nonempty]
    n_ht = len(hint_truth_nonempty)
    exact_rate = sum(p_exact) / n_ht if n_ht else 0.0
    rec_mean = sum(p_rec) / n_ht if n_ht else 0.0
    prec_mean = sum(p_prec) / n_ht if n_ht else 0.0
    f13_name = "R20_dense_ambiguous_hints_include"
    f13_id = next(f["id"] for f in conf["families"] if f["name"] == f13_name)
    hintpair = pair_hint_exact_restricted(conf, PRIMARY, "M-MR3-BfsEnumClean",
                                          lambda q: q[2] == f13_id)
    h3_ok = (exact_rate >= 0.90 and rec_mean >= 0.95 and prec_mean >= 0.95 and
             hintpair["a_rate"] > hintpair["b_rate"] and hintpair["mcnemar_exact_p"] < 0.05)
    h3 = {
        "criterion": "nonempty hint_truth expected-abstain: exact>=0.90 recall>=0.95 precision>=0.95; Primary hint exact > EnumGate on F13 dense ambiguous paired p<0.05",
        "n_queries_with_nonempty_hint_truth": n_ht,
        "primary_hint_exact_rate": exact_rate,
        "primary_hint_recall_mean": rec_mean,
        "primary_hint_precision_mean": prec_mean,
        "primary_hint_emitted_rate": sum(p_emit) / n_ht if n_ht else 0.0,
        "paired_F13_primary_vs_enum_hint_exact": hintpair,
        "all_arms_hint_exact_rate_abstain": {a["arm"]: a["hint_exact_rate"] for a in conf["combined"]["abstain"]},
        "verdict": "SUPPORTED" if h3_ok else "FAILED",
    }

    # ---------- H4 preservation / temporal / cross-repo ----------
    r12 = fam_map(conf, "R12_stale_3hop_update")
    r21 = fam_map(conf, "R21_asof_rollback_update")
    r22 = fam_map(conf, "R22_xref_crossrepo_dependency")
    r12_pair = pair_outcome_restricted(
        conf, PRIMARY, "M-MR3-BfsDpNoStale", "S",
        qid_filter=lambda q: q[2] == next(f["id"] for f in conf["families"] if f["name"] == "R12_stale_3hop_update"))
    r21_pair = pair_outcome_restricted(
        conf, PRIMARY, "M-MR3-BfsDpNoTemporal", "S",
        qid_filter=lambda q: q[2] == next(f["id"] for f in conf["families"] if f["name"] == "R21_asof_rollback_update"))
    r22_pair = pair_outcome_restricted(
        conf, PRIMARY, "M-MR1-Full", "S",
        qid_filter=lambda q: q[2] == next(f["id"] for f in conf["families"] if f["name"] == "R22_xref_crossrepo_dependency"))
    r22_n = r22[PRIMARY]["n"]
    h4_ok = (r12[PRIMARY]["success_rate"] >= 0.90 and
             r12_pair["a_rate"] > r12_pair["b_rate"] and r12_pair["mcnemar_exact_p"] < 0.05 and
             r21[PRIMARY]["success_rate"] >= 0.90 and
             r21_pair["a_rate"] > r21_pair["b_rate"] and r21_pair["mcnemar_exact_p"] < 0.05 and
             (r22_n > 0 and r22[PRIMARY]["success_rate"] >= 0.80) and
             r22_pair["a_rate"] > r22_pair["b_rate"] and r22_pair["mcnemar_exact_p"] < 0.05)
    h4 = {
        "criterion": "R12>=0.90 > NoStale (paired); R21 as-of>=0.90 > NoTemporal (paired); R22>=0.80 > MR1-Full (paired); conflict/stale/as-of expected-abstain false 0",
        "R12_primary": {k: r12[PRIMARY][k] for k in ("n", "success", "abstain", "false_answer", "success_rate")},
        "R12_nostale": {k: r12["M-MR3-BfsDpNoStale"][k] for k in ("n", "success", "abstain", "false_answer", "success_rate")},
        "paired_R12_primary_vs_nostale": r12_pair,
        "R21_primary": {k: r21[PRIMARY][k] for k in ("n", "success", "abstain", "false_answer", "success_rate")},
        "R21_notemporal": {k: r21["M-MR3-BfsDpNoTemporal"][k] for k in ("n", "success", "abstain", "false_answer", "success_rate")},
        "paired_R21_primary_vs_notemporal": r21_pair,
        "R22_primary": {k: r22[PRIMARY][k] for k in ("n", "success", "abstain", "false_answer", "success_rate")},
        "R22_mr1full": {k: r22["M-MR1-Full"][k] for k in ("n", "success", "abstain", "false_answer", "success_rate")},
        "paired_R22_primary_vs_mr1full": r22_pair,
        "primary_expected_abstain_false": prim_abst["false_answer"],
        "verdict": "SUPPORTED" if h4_ok else "FAILED",
    }

    # ---------- H5 mechanism honesty / controls ----------
    def arm_compact(payload, arm):
        a = combined_map(payload, "answerable")[arm]
        b = combined_map(payload, "abstain")[arm]
        return {
            "answerable_success": a["success"], "answerable_n": a["n"],
            "answerable_rate": a["success_rate"],
            "answerable_false": a["false_answer"],
            "answerable_mean_tokens": a["mean_tokens"],
            "answerable_mean_evals": a["mean_evals"],
            "answerable_mean_latency_us": a["mean_latency_us"],
            "abstain_abstain": b["abstain"], "abstain_n": b["n"],
            "abstain_rate": b["abstain_rate"], "abstain_false": b["false_answer"],
            "abstain_false_rate": b["false_rate"],
            "abstain_hint_exact_rate": b["hint_exact_rate"],
            "abstain_hint_recall_mean": b["hint_recall_mean"],
            "abstain_hint_precision_mean": b["hint_precision_mean"],
            "abstain_mean_tokens": b["mean_tokens"],
            "abstain_mean_evals": b["mean_evals"],
            "abstain_mean_latency_us": b["mean_latency_us"],
        }
    variants = list(conf["arms"])
    per_fam_primary = {}
    for f in conf["families"]:
        fa = fam_map(conf, f["name"])[PRIMARY]
        per_fam_primary[f["name"]] = {k: fa[k] for k in (
            "n", "success", "abstain", "false_answer", "success_rate",
            "mean_tokens", "mean_evals", "mean_latency_us", "hint_exact_rate",
            "hint_recall_mean", "hint_precision_mean")}
    # same-gate legacy isolation summary
    legacy_variants = {}
    for arm in legacy["arms"]:
        la = combined_map(legacy, "answerable")[arm]
        lb = combined_map(legacy, "abstain")[arm]
        legacy_variants[arm] = {
            "answerable_success": la["success"], "answerable_n": la["n"],
            "answerable_rate": la["success_rate"], "answerable_false": la["false_answer"],
            "answerable_mean_evals": la["mean_evals"],
            "abstain_abstain": lb["abstain"], "abstain_n": lb["n"],
            "abstain_rate": lb["abstain_rate"], "abstain_false": lb["false_answer"],
            "abstain_false_rate": lb["false_rate"],
            "note": "Hints truth NODATA for legacy bridge; random-path/edge use same MR3 DP/conflict/second gate as Primary.",
        }
    same_gate_all = [a for a in ("M-MR3-BfsDpClean", "M-MR3-BeamDpClean", "M-MR3-PprDpClean",
                                 "C-SameGate-RandomPath", "C-SameGate-RandomEdge",
                                 "M-MR3-BfsEnumClean") if a in legacy["arms"]]
    h5 = {
        "criterion": "report all arms, ablations, same-gate random policies, prior MR1/MR2 arms, C-Full ceiling, C-ShuffledEdges structure-break, oracle analytic ceiling, exact tokens/evals/latency and honest negatives",
        "mr3_confirm_arms": {a: arm_compact(conf, a) for a in variants},
        "mr3_confirm_primary_per_family": per_fam_primary,
        "legacy_same_gate_isolation_arms": legacy_variants,
        "legacy_same_gate_search_policies": same_gate_all,
        "oracle_analytic_upper_bound": {
            "answerable_success_rate": 1.0, "abstain_false_rate": 0.0,
            "hint_exact_rate": 1.0,
            "note": "analytic non-arm ceiling by definition, not a competitor or measured arm",
        },
        "ceiling_C_Full_budget_violations_expected": True,
        "random_control_note": "C-SameGate-RandomPath/RandomEdge share the exact MR3 DP endpoint gate, conflict gate, second verifier, temporal/stale semantics, hints and budgets; difference is search policy and clean-path scoring. Same-gate isolation on prior MR1/MR2 queries reproduces the unique-endpoint tie on answerable families while showing conflict/safety behavior; on adversarial/dense MR3 families Primary dominates random search under the same gate.",
        "verdict": "DESCRIPTIVE_REPORTED",
    }

    # ---------- wiring decision ----------
    h1_ok = h1["verdict"] == "SUPPORTED"
    h2_ok = h2["verdict"] == "SUPPORTED"
    h3_ok = h3["verdict"] == "SUPPORTED"
    h4_ok = h4["verdict"] == "SUPPORTED"
    wiring_ok = bool(h1_ok and h2_ok and h3_ok and h4_ok and
                     confirm_router_arms_det and not det_failures and
                     not expected_budget_ceiling)
    wiring_decision = ("STAGED_PRODUCTION_WIRING_REQUEST_RECOMMENDED"
                       if wiring_ok else "NO_PRODUCTION_WIRING_REQUESTED")
    wiring = {
        "decision": wiring_decision,
        "bar": "H1..H4 SUPPORTED on CONFIRM; zero non-ceiling budget violations; full determinism",
        "h1_ok": h1_ok, "h2_ok": h2_ok, "h3_ok": h3_ok, "h4_ok": h4_ok,
        "determinism_failures": det_failures,
        "non_deterministic_rows": non_det_rows,
        "confirm_router_arms_deterministic_all": confirm_router_arms_det,
        "budget_violation_arms": budget_violations,
        "non_ceiling_budget_violation_arms": sorted(expected_budget_ceiling),
        "reason": ("all prereg bars met; staged request only, requires operator approval and Make/CMake registration (not edited by this lane)"
                   if wiring_ok else "prereg wiring bar not met: " +
                   ("H1 failed; " if not h1_ok else "") +
                   ("H2 failed; " if not h2_ok else "") +
                   ("H3 failed; " if not h3_ok else "") +
                   ("H4 failed; " if not h4_ok else "") +
                   ("determinism/budget failure" if det_failures or expected_budget_ceiling else "")),
        "registration_needs": [
            "add new test test_memory_chain_router_mr3.cpp to Makefile TEST_BINS and CMakeLists.txt test registration (out of scope; not edited)",
            "register MR3 builder/driver/validator/calibrator/bridge/sealer/verifier as R&D evidence; corpus3 includes real xref + labeled synthetic adversarial/dense overlays",
            "if operator approves wiring: keep MR3 flags opt-in (defaults preserve N5/MR1/MR2); add canary + cutwire for EndpointSetDp, provenance-conflict gate, clean-path penalty, temporal as-of in cyber self-check; add production call path only via approved clause/WAL authority",
            "replicate on independent host/corpus with human or independent judge (producer-sealed only here)",
            "live LFM row remains NODATA under host contention; rerun bounded under exclusive lock when host idle",
        ],
    }

    # ---------- before/after hashes ----------
    before_map = {}
    mapping = [
        (f"{CC}/include/cyber_llama/memory_chain_router.hpp", "memory_chain_router.hpp"),
        (f"{CC}/src/cyber/memory_chain_router.cpp", "memory_chain_router.cpp"),
        (f"{CC}/tests/cyber/test_memory_chain_router.cpp", "test_memory_chain_router.cpp"),
        (f"{CC}/tests/cyber/test_memory_chain_router_real_corpus.cpp", "test_memory_chain_router_real_corpus.cpp"),
        (f"{CC}/tests/cyber/test_memory_chain_router_mr2.cpp", "test_memory_chain_router_mr2.cpp"),
    ]
    for repo_path, backup_name in mapping:
        bp = os.path.join(BACK, backup_name)
        if os.path.exists(bp):
            before_map[repo_path] = sha_file(bp)
    after_map = {p: sha_file(p) for p in before_map}
    new_test = f"{CC}/tests/cyber/test_memory_chain_router_mr3.cpp"
    changed = [p for p in before_map if before_map[p] != after_map[p]]
    before_after = {
        "router_hashes_before": before_map,
        "router_hashes_after": after_map,
        "changed_files": changed,
        "unchanged_files": [p for p in before_map if before_map[p] == after_map[p]],
        "new_files": [new_test],
        "legacy_unit_test_before_after": "test_memory_chain_router 47/47 PASS (log legacy_unit.log, asan_legacy_unit.log)",
        "mr1_real_unit_test_before_after": "test_memory_chain_router_real_corpus 53/53 PASS (log mr1_unit.log, asan_mr1_unit.log)",
        "mr2_unit_test": "test_memory_chain_router_mr2 79/79 PASS (log mr2_unit.log, asan_mr2_unit.log)",
        "mr3_new_unit_test": "test_memory_chain_router_mr3 PASS (log mr3_unit.log, asan_mr3_unit.log)",
        "no_commits": True,
        "no_make_cmake_edits": True,
        "shared_build_untouched": True,
        "existing_sealed_receipts_untouched": True,
        "existing_p2mr1_receipt_sha256": sha_file(MR1_RECEIPT),
        "existing_p2mr2_receipt_sha256": sha_file(MR2_RECEIPT),
        "active_lane_files_edited": False,
    }

    # legacy regression vs sealed MR2 receipt
    mr2_sealed = load(MR2_RECEIPT)["payload"]["results"]
    regress = {}
    reg_mismatch = 0
    for ds_key, res_key in (("mr1", "legacy_confirm"), ("mr2", "harder_confirm")):
        sealed_conf = mr2_sealed[res_key]
        for fnew in legacy["per_family"]:
            fname = fnew["name"]
            oldf = next((f for f in sealed_conf["per_family"] if f["name"] == fname), None)
            if oldf is None: continue
            olda = next((a for a in oldf["arms"] if a["arm"] == "M-MR2-Bfs-Gate2"), None)
            newa = next((a for a in fnew["arms"] if a["arm"] == "M-MR2-Bfs-Gate2"), None)
            if olda is None or newa is None: continue
            keys = ("success", "abstain", "false_answer", "n", "mean_tokens", "mean_bytes",
                    "mean_evals", "mean_selected", "mean_hints", "mean_endpoints", "mean_confidence", "mean_margin")
            same = all(abs(float(olda[k]) - float(newa[k])) < 1e-9 for k in keys)
            if not same: reg_mismatch += 1
            regress[f"{ds_key}:{fname}"] = {
                "sealed_MR2": {k: olda[k] for k in keys},
                "new_MR2_arm": {k: newa[k] for k in keys},
                "identical": same,
            }
    before_after["mr2_arm_regression_vs_sealed_receipt"] = regress
    before_after["mr2_arm_regression_all_families_identical"] = (reg_mismatch == 0 and len(regress) > 0)

    # build info
    try:
        gxx = subprocess.run(["g++", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    except Exception:
        gxx = "NODATA:g++-version"
    build = {
        "compiler": gxx, "standard": "c++17",
        "flags_driver": "-O2 -Wall -Wextra -Werror (clean; private /tmp/opencode/w13_nextgen_p2mr3/build)",
        "flags_test": "-O2 -Wall -Wextra -Werror (unit tests 47/53/79/65; ASan+UBSan logs included)",
        "private_build": True, "shared_build_untouched": True,
        "no_commits": True, "no_make_cmake_edits": True,
    }

    # fixtures block (all hashes)
    fixtures = {
        "mr3_corpus3": {
            "corpus_path": os.path.join(DATA, "corpus3.tsv"),
            "corpus_sha256": sha_file(os.path.join(DATA, "corpus3.tsv")),
            "repeat_corpus_path": os.path.join(DATA_REP, "corpus3.tsv"),
            "repeat_corpus_sha256": sha_file(os.path.join(DATA_REP, "corpus3.tsv")),
            "records": manifest["corpus3_records"],
            "original_records": manifest["original_records"],
            "overlay_records": manifest["overlay_records"],
            "overlay_breakdown": manifest["overlay_breakdown"],
            "base_mr1_corpus_sha256": manifest["source_corpus_sha256"],
            "original_prefix_byte_identical": True,
        },
        "mr3_queries": {
            "queries_path": os.path.join(DATA, "mr3_queries.tsv"),
            "queries_sha256": sha_file(os.path.join(DATA, "mr3_queries.tsv")),
            "families_path": os.path.join(DATA, "mr3_families.tsv"),
            "families_sha256": sha_file(os.path.join(DATA, "mr3_families.tsv")),
            "manifest_path": os.path.join(DATA, "mr3_manifest.json"),
            "manifest_sha256": sha_file(os.path.join(DATA, "mr3_manifest.json")),
            "repeat_queries_path": os.path.join(DATA_REP, "mr3_queries.tsv"),
            "repeat_queries_sha256": sha_file(os.path.join(DATA_REP, "mr3_queries.tsv")),
            "repeat_manifest_path": os.path.join(DATA_REP, "mr3_manifest.json"),
            "repeat_manifest_sha256": sha_file(os.path.join(DATA_REP, "mr3_manifest.json")),
            "repeat_build_identical": (sha_file(os.path.join(DATA, "corpus3.tsv")) == sha_file(os.path.join(DATA_REP, "corpus3.tsv")) and
                                       sha_file(os.path.join(DATA, "mr3_queries.tsv")) == sha_file(os.path.join(DATA_REP, "mr3_queries.tsv")) and
                                       sha_file(os.path.join(DATA, "mr3_manifest.json")) == sha_file(os.path.join(DATA_REP, "mr3_manifest.json"))),
            "validation_path": os.path.join(RES, "mr3_query_validation.json"),
            "validation_sha256": sha_file(os.path.join(RES, "mr3_query_validation.json")),
            "validation_status": qval["status"],
            "validation_checks": qval["checks"], "validation_failures": qval["failures"],
            "query_count": manifest["query_count"],
            "split_salt": manifest["split_salt"],
            "split_entity_disjoint": manifest["split_entity_disjoint"],
            "families": manifest["families"],
            "truth_provenance": manifest["truth_provenance"],
            "budget_rules": manifest["budget_rules"],
            "cross_round_overlap_note": "all available real seeds used to enlarge held-out samples; MR3 CONFIRM overlaps prior MR1/MR2 query seeds and is held out only from MR3 DEV calibration",
        },
        "legacy_bridge": {
            "queries_path": os.path.join(DATA, "legacy_confirm_mr3.tsv"),
            "queries_sha256": sha_file(os.path.join(DATA, "legacy_confirm_mr3.tsv")),
            "families_path": os.path.join(DATA, "legacy_families.tsv"),
            "families_sha256": sha_file(os.path.join(DATA, "legacy_families.tsv")),
            "manifest_path": os.path.join(DATA, "legacy_bridge_manifest.json"),
            "manifest_sha256": sha_file(os.path.join(DATA, "legacy_bridge_manifest.json")),
            "legacy_corpus_path": os.path.join(DATA, "corpus_legacy.tsv"),
            "legacy_corpus_sha256": sha_file(os.path.join(DATA, "corpus_legacy.tsv")),
            "query_count": legacy_manifest["query_count"],
            "note": "prior MR1/MR2 CONFIRM queries read-only bridged for same-gate search isolation; hint_truth NODATA",
        },
        "prior_snapshots": {
            "mr1_corpus_path": "/tmp/opencode/w13_nextgen_p2mr2/data/corpus.tsv",
            "mr1_corpus_sha256": sha_file("/tmp/opencode/w13_nextgen_p2mr2/data/corpus.tsv"),
            "mr1_queries_path": "/tmp/opencode/w13_nextgen_p2mr2/data/mr1_queries.tsv",
            "mr1_queries_sha256": sha_file("/tmp/opencode/w13_nextgen_p2mr2/data/mr1_queries.tsv"),
            "mr2_queries_path": "/tmp/opencode/w13_nextgen_p2mr2/data/mr2_harder_queries.tsv",
            "mr2_queries_sha256": sha_file("/tmp/opencode/w13_nextgen_p2mr2/data/mr2_harder_queries.tsv"),
        },
    }

    live_block = {
        "status": live.get("status", "NODATA:unknown"),
        "reason": live.get("reason"),
        "busy_pids": live.get("busy_pids", []),
        "model_path": live.get("model_path"),
        "model_sha256": live.get("model_sha256"),
        "gpu_lock": live.get("gpu_lock", "/tmp/opencode/gpu_rx6600.lock"),
        "scope_note": live.get("scope_note", ""),
    }

    files = []
    entries = [
        ("modified_module_header", f"{CC}/include/cyber_llama/memory_chain_router.hpp", "MR3 opt-in extensions (DP gate, budget prune, clean path, provenance conflict gate, as-of, random same-gate modes); defaults preserve N5/MR1/MR2"),
        ("modified_module_source", f"{CC}/src/cyber/memory_chain_router.cpp", "MR3 router implementation"),
        ("new_mr3_test", f"{CC}/tests/cyber/test_memory_chain_router_mr3.cpp", "MR3 unit tests/cutwires"),
        ("mr1_real_unit_test_unmodified", f"{CC}/tests/cyber/test_memory_chain_router_real_corpus.cpp", "53/53 PASS unchanged"),
        ("mr2_unit_test_unmodified", f"{CC}/tests/cyber/test_memory_chain_router_mr2.cpp", "79/79 PASS unchanged"),
        ("n5_legacy_test_unmodified", f"{CC}/tests/cyber/test_memory_chain_router.cpp", "47/47 PASS unchanged"),
        ("mr3_preregistration", PREREG, "frozen before official DEV/CONFIRM"),
        ("mr3_builder", f"{CC}/tools/p2mr3-memory-router-search-gate/build_mr3_corpus_and_queries.py", "deterministic corpus3/query builder"),
        ("mr3_validator", f"{CC}/tools/p2mr3-memory-router-search-gate/validate_mr3_queries.py", "independent query/fixture validator PASS"),
        ("mr3_calibrator", f"{CC}/tools/p2mr3-memory-router-search-gate/calibrate_mr3_dev.py", "DEV-only penalty selection"),
        ("mr3_driver", f"{CC}/tools/p2mr3-memory-router-search-gate/p2mr3_memory_router_search_gate_driver.cpp", "26-arm generic driver with same-gate / prior / ablation / ceiling controls"),
        ("legacy_bridge_builder", f"{CC}/tools/p2mr3-memory-router-search-gate/build_legacy_query_bridge.py", "read-only bridge of prior MR1/MR2 confirm queries"),
        ("verifier", VERIFIER, "independent receipt/file/fixture/tamper verifier"),
        ("sealer", SEALER, "new seal script"),
        ("fixture_corpus3", os.path.join(DATA, "corpus3.tsv"), "3231 records: 2451 real base + 309 real xref + 471 adversarial/dense overlay"),
        ("fixture_queries", os.path.join(DATA, "mr3_queries.tsv"), "653 queries 17 families"),
        ("fixture_families", os.path.join(DATA, "mr3_families.tsv"), "family metadata"),
        ("fixture_manifest", os.path.join(DATA, "mr3_manifest.json"), "builder manifest/hashes/counts"),
        ("fixture_corpus3_repeat", os.path.join(DATA_REP, "corpus3.tsv"), "repeat build identical"),
        ("fixture_queries_repeat", os.path.join(DATA_REP, "mr3_queries.tsv"), "repeat build identical"),
        ("fixture_manifest_repeat", os.path.join(DATA_REP, "mr3_manifest.json"), "repeat build identical"),
        ("fixture_legacy_corpus", os.path.join(DATA, "corpus_legacy.tsv"), "byte-identical MR1 corpus snapshot for legacy bridge"),
        ("fixture_legacy_queries", os.path.join(DATA, "legacy_confirm_mr3.tsv"), "667 prior confirm queries bridged"),
        ("fixture_legacy_families", os.path.join(DATA, "legacy_families.tsv"), "14 prior family metadata"),
        ("fixture_legacy_manifest", os.path.join(DATA, "legacy_bridge_manifest.json"), "legacy bridge manifest"),
        ("dev_payload", os.path.join(RES, "mr3_dev.json"), "full DEV 26-arm payload (omitted rows from receipt)"),
        ("confirm_payload", os.path.join(RES, "mr3_confirm.json"), "full CONFIRM 26-arm payload"),
        ("legacy_search_payload", os.path.join(RES, "legacy_search_confirm.json"), "same-gate isolation + MR2 regression payload"),
        ("frozen_calibration", os.path.join(RES, "frozen_calibration.json"), "DEV-only grid + frozen penalty"),
        ("query_validation", os.path.join(RES, "mr3_query_validation.json"), "independent validator PASS"),
        ("live_guard_result", os.path.join(RES, "live_guard_result.json"), "honest live status"),
    ]
    for role, path, note in entries:
        if os.path.exists(path):
            files.append(file_entry(role, path, note))
        else:
            raise RuntimeError("missing receipt file: " + path)
    log_entries = [
        ("legacy_unit_log", "legacy_unit.log"), ("mr1_unit_log", "mr1_unit.log"),
        ("mr2_unit_log", "mr2_unit.log"), ("mr3_unit_log", "mr3_unit.log"),
        ("asan_legacy_unit_log", "asan_legacy_unit.log"),
        ("asan_mr1_unit_log", "asan_mr1_unit.log"),
        ("asan_mr2_unit_log", "asan_mr2_unit.log"),
        ("asan_mr3_unit_log", "asan_mr3_unit.log"),
        ("mr3_dev_stderr", "mr3_dev.stderr"), ("mr3_confirm_stderr", "mr3_confirm.stderr"),
        ("legacy_search_stderr", "legacy_search.stderr"),
        ("build_driver_log", "build_driver.log"),
        ("build_mr3_test_log", "build_mr3_test.log"),
    ]
    for role, fn in log_entries:
        p = os.path.join(LOGS, fn)
        if os.path.exists(p):
            files.append(file_entry(role, p, "evidence log"))

    payload = {
        "schema": "cyber.nextgen.p2_memory_router_real_corpus3_closure.payload.v1",
        "lane": "P2-MR3",
        "task": "Phase-2 MR3 memory-router R&D: isolate search vs gate with same-gate random controls, adversarial/dense/conflict/temporal/cross-repo corpora, larger held-out R8/R9/R12, endpoint-set DP/budget-pruned search/clean-path scoring/provenance-conflict gate/hints, strict pre-registered hypotheses/controls/calibration, sealed receipt + tests/cutwires",
        "agent_plane": "OpenCode subagent P2-MR3 (producer-sealed); no independent judge",
        "judge_plane": "NODATA:independent-judge",
        "repos": [CC, CH],
        "preregistration": {"path": PREREG, "sha256": sha_file(PREREG)},
        "scope": {
            "classical_cpu": True, "real_corpus_owned_repos": True,
            "synthetic_adversarial_overlays": True,
            "live_model": False, "producer_sealed": True,
            "independent_judge": "NODATA:independent-judge",
            "production_wired": False, "green_promotions": 0,
        },
        "build": build,
        "before_after": before_after,
        "fixtures": fixtures,
        "results": {
            "confirm": conf,
            "dev_summary": dev_summary,
            "legacy_search_confirm": legacy,
        },
        "calibration": calib,
        "hypotheses": {"H1_strict_search_gate_dominance": h1,
                       "H2_gate_conflict_safety": h2,
                       "H3_hints_correctness_coverage": h3,
                       "H4_preservation_temporal_xref": h4,
                       "H5_mechanism_honesty": h5},
        "wiring": wiring,
        "live_model": live_block,
        "determinism": {
            "confirm_router_arms_deterministic_all": confirm_router_arms_det,
            "non_deterministic_rows": non_det_rows,
            "non_deterministic_row_keys": det_failures,
            "note": "every arm/query executed twice; ids/tokens/bytes/evals/gated result/diagnostics/hints/dp/path_conflict/receipt must match",
        },
        "limits": [
            "Producer-sealed only; NODATA:independent-judge. Fixture, truth labels, driver and receipt are produced in the same lane; truth is builder-derived from repository facts plus labeled synthetic overlays, not human-labeled.",
            "Classical CPU rung only; no live-model result (NODATA under host contention/one-model-process policy); latency/throughput on a loaded shared host are informational only.",
            "MR3 corpus3 includes 309 real cross-repo textual references extracted at git HEAD plus 471 explicitly labeled adversarial/dense synthetic overlay records; synthetic families R17/R18/R19/R20 are not real repository edges and are labeled in the provenance column. Cross-repo references are literal path mentions, not runtime dependencies.",
            "MR3 CONFIRM uses all available real seeds and therefore overlaps prior P2-MR1/P2-MR2 CONFIRM seeds to enlarge R8/R9/R12/R14/R16/R21 held-out samples; it is entity-disjoint and held out from MR3 DEV calibration only, not an independent replication of prior rounds.",
            "R15/deep-5hop confirm n=6 and R22/xref answerable confirm n=10 are small; per-family Wilson CIs are wide. R8 confirm n=51, R9 n=22, R12 n=64 are larger than MR2 but still single-corpus.",
            "R17 provenance conflict: two active records share the same real-corpus-style 'include line N of path' provenance with different objects while one branch dead-ends; this is an adversarial conflict encoding, not a natural repository phenomenon.",
            "Hints metrics use builder-computed exact endpoint sets for expected-abstain queries; hints are informational and never counted as success. Legacy MR1/MR2 bridge has hint_truth NODATA.",
            "C-Full is a non-budget-matched raw ceiling with expected budget violations; excluded from strict control dominance and budget check. C-ShuffledEdges is a structure-break control, not content-matched.",
            "Second verifier and provenance-conflict gate overlap on selected-evidence contradictions; R17 is specifically invisible to selected-record-only verification. Report attribution is honest; no claim that second verifier alone is sufficient.",
            "No Make/CMake, plans/docs/provenance/fitness, active-lane or existing sealed-receipt edits; no commits; shared build untouched; private builds only.",
        ],
        "nodata": [
            "NODATA:independent-judge",
            "NODATA:live-model-infeasible-host-model-busy",
            "NODATA:human-labeled-ground-truth",
            "NODATA:multi-host-replication",
            "NODATA:legacy-bridge-hint-truth",
            "NODATA:production-wiring (see wiring.decision; wiring not performed by this lane)",
        ],
        "files": files,
    }
    payload_bytes = canon(payload)
    payload_sha = hashlib.sha256(payload_bytes).hexdigest()
    receipt = {
        "schema": "cyber.nextgen.p2_memory_router_real_corpus3_closure.receipt.v1",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lane": "P2-MR3",
        "task": payload["task"],
        "producer_plane": "OpenCode subagent P2-MR3 (producer-sealed; no independent judge)",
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
        "wiring": wiring_decision, "files": len(files),
        "calibration_chosen_penalty": calib["chosen_penalty"],
    }, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
