#!/usr/bin/env python3
"""Independent judge/verifier for P2-H3 homeostatic runtime closure receipt.
Recomputes payload hash, file hashes, raw CONFIRM/DEV accuracy/paired McNemar/
Holm/bootstrap, profile/telemetry provenance, live-row summary and test logs
from the raw artifacts; does not import or call the producer seal script.
Exit 0 iff all checks pass; --tamper also validates mutation detection."""
import argparse, copy, hashlib, json, math, os, sys

REPO_LLAMA = "/home/mike/Documents/Github/cyber-llama"
REPO_HARNESS = "/home/mike/Documents/Github/cyber-harness"
DEFAULT_RECEIPT = f"{REPO_HARNESS}/reports/receipts/nextgen_p2_homeostatic_runtime_closure.json"
LANE = "/tmp/opencode/w13_nextgen_p2h3"
WORLDS = ["steady_balanced", "scarce_budget", "thermal_edge", "load_pressure",
          "arithmetic_heavy", "shift_mix"]
CONTROLS = ["CTRL_STATIC_TIER", "CTRL_STATIC_LARGE", "CTRL_STATIC_SMALL",
            "CTRL_UNIFORM_BUDGET", "CTRL_NO_ADAPT", "CTRL_RANDOM"]
PRIMARY = "HOME_RT_H2_COST07_TS4_TP05"


class Judge:
    def __init__(self):
        self.checks = []

    def check(self, name, cond, detail=""):
        self.checks.append({"name": name, "ok": bool(cond), "detail": str(detail)[:400]})
        return bool(cond)

    def ok(self):
        return all(c["ok"] for c in self.checks)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def resolve_path(rel):
    if os.path.isabs(rel):
        return rel
    for base in (REPO_LLAMA, REPO_HARNESS, LANE):
        p = os.path.join(base, rel)
        if os.path.exists(p):
            return p
    return None


def lgamma_logsumexp(logs):
    if not logs:
        return float("-inf")
    m = max(logs)
    return m + math.log(sum(math.exp(x - m) for x in logs))


def mcnemar_p(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    ln2 = math.log(2.0)
    logs = [math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) - n * ln2
            for i in range(k + 1)]
    return min(1.0, 2.0 * math.exp(lgamma_logsumexp(logs)))


def holm(pvals):
    m = len(pvals)
    order = sorted(range(m), key=lambda i: pvals[i])
    out = [0.0] * m
    run = 0.0
    for rank, i in enumerate(order):
        v = min(1.0, (m - rank) * pvals[i])
        run = max(run, v)
        out[i] = run
    return out


def raw_index(raw):
    idx = {}
    for r in raw["runs"]:
        idx[(r["arm"], r["world"], r["seed_index"])] = r
    return idx


def split_acc(raw, arm):
    rs = [r for r in raw["runs"] if r["arm"] == arm]
    n = sum(r["tasks"] for r in rs)
    cor = sum(r["correct_total"] for r in rs)
    adm = sum(r["admitted_total"] for r in rs)
    ev = sum(r["evals_total"] for r in rs)
    tm = sum(r["time_total_ms"] for r in rs)
    sw = sum(r["switches"] for r in rs)
    return {"tasks": n, "correct": cor, "admitted": adm, "evals": ev, "time_ms": tm,
            "switches": sw, "accuracy": cor / n if n else 0.0,
            "admission_failure_rate": (n - adm) / n if n else 1.0,
            "model_switch_rate": sw / n if n else 0.0,
            "accuracy_per_1k_planned_evals": 1000.0 * cor / ev if ev else 0.0}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipt", default=DEFAULT_RECEIPT)
    ap.add_argument("--lane-dir", default=LANE)
    ap.add_argument("--tamper", action="store_true", help="run tamper mutation check only summary")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    lane = args.lane_dir
    j = Judge()
    receipt = json.load(open(args.receipt))
    # 1. payload hash
    body = {k: v for k, v in receipt.items() if k not in ("payload_sha256", "tamper_verification")}
    recomputed = hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
    j.check("payload_sha256_recomputed", recomputed == receipt.get("payload_sha256"),
            f"{recomputed} vs {receipt.get('payload_sha256')}")
    # 2. file hashes
    fh = receipt.get("file_hashes", {})
    good = bad = missing = 0
    bad_list = []
    for rel, expected in fh.items():
        p = resolve_path(rel)
        if not p or not os.path.exists(p):
            missing += 1
            bad_list.append(("missing", rel))
            continue
        actual = sha256_file(p)
        if actual == expected:
            good += 1
        else:
            bad += 1
            bad_list.append(("mismatch", rel))
    j.check("file_hashes_match", bad == 0 and missing == 0,
            f"good={good} bad={bad} missing={missing} {bad_list[:5]}")
    # 3. prereg hash
    prereg = receipt.get("pre_registration", {})
    prereg_path = f"{lane}/PREREGISTRATION.md"
    j.check("prereg_exists_and_hash", os.path.exists(prereg_path) and
            sha256_file(prereg_path) == prereg.get("sha256"),
            prereg.get("sha256"))
    # 4. raw datas
    p1 = f"{lane}/data/confirm_raw_1.json"
    p2 = f"{lane}/data/confirm_raw_2.json"
    pd = f"{lane}/data/dev_official.json"
    j.check("confirm_raw_files_exist", os.path.exists(p1) and os.path.exists(p2) and os.path.exists(pd))
    raw1 = json.load(open(p1))
    raw2 = json.load(open(p2))
    rawd = json.load(open(pd))
    j.check("confirm_raw_byte_identical", sha256_file(p1) == sha256_file(p2),
            f"{sha256_file(p1)} vs {sha256_file(p2)}")
    det = receipt.get("determinism", {})
    j.check("confirm_hashes_match_receipt",
            det.get("confirm_raw_1_sha256") == sha256_file(p1) and
            det.get("confirm_raw_2_sha256") == sha256_file(p2) and
            det.get("dev_official_sha256") == sha256_file(pd))
    j.check("confirm_run_shape",
            len(raw1["runs"]) == 6 * 12 * 35 and len(raw2["runs"]) == len(raw1["runs"]) and
            len(rawd["runs"]) == 6 * 12 * 35 and
            all(r["tasks"] == 96 for r in raw1["runs"]) and
            set(r["world"] for r in raw1["runs"]) == set(WORLDS))
    j.check("verify_failures_zero",
            sum(r["verify_failures"] for r in raw1["runs"]) == 0 and
            sum(r["verify_failures"] for r in raw2["runs"]) == 0 and
            sum(r["verify_failures"] for r in rawd["runs"]) == 0)
    # 5. independent metrics
    met = receipt.get("metrics", {})
    conf_arms = met.get("all_confirm_arms_pooled", {})
    primary_acc = split_acc(raw1, PRIMARY)["accuracy"]
    j.check("primary_accuracy_recomputed",
            abs(primary_acc - conf_arms.get(PRIMARY, {}).get("accuracy", -1)) < 1e-12 and
            abs(primary_acc - receipt["summary"]["primary_pooled_accuracy"]) < 1e-12,
            primary_acc)
    # static best dev map from DEV controls independently
    idx_dev = raw_index(rawd)
    dev_seeds = sorted(set(r["seed_index"] for r in rawd["runs"]))
    seeds = sorted(set(r["seed_index"] for r in raw1["runs"]))
    sbd = {}
    for w in WORLDS:
        best = None
        for c in CONTROLS:
            rs = [idx_dev[(c, w, si)] for si in dev_seeds]
            acc = sum(r["correct_total"] for r in rs) / sum(r["tasks"] for r in rs)
            if best is None or acc > best[0] + 1e-15:
                best = (acc, c)
        sbd[w] = best[1]
    j.check("static_best_dev_map_recomputed", sbd == receipt["pre_registration"]["static_best_dev_per_world"],
            sbd)
    idx1 = raw_index(raw1)
    def bits_for(arm):
        out = {}
        for w in WORLDS:
            bits = []
            for si in seeds:
                use_arm = sbd[w] if arm == "COMPOSITE" else arm
                bits.extend(idx1[(use_arm, w, si)]["correct"])
            out[w] = bits
        return out
    full_bits = bits_for(PRIMARY)
    names = CONTROLS + ["STATIC_BEST_DEV"]
    paired = {}
    bcs = {}
    for name in names:
        cb = bits_for("COMPOSITE" if name == "STATIC_BEST_DEV" else name)
        b = sum(1 for w in WORLDS for f, c in zip(full_bits[w], cb[w]) if f == 1 and c == 0)
        c = sum(1 for w in WORLDS for f, c in zip(full_bits[w], cb[w]) if f == 0 and c == 1)
        n = sum(len(full_bits[w]) for w in WORLDS)
        cf = sum(sum(full_bits[w]) for w in WORLDS)
        cc = sum(sum(cb[w]) for w in WORLDS)
        paired[name] = {"b": b, "c": c, "p": mcnemar_p(b, c),
                        "delta_pp": (cf - cc) / n * 100.0,
                        "full_acc": cf / n, "ctrl_acc": cc / n}
        bcs[name] = (b, c)
    pvals = [paired[n]["p"] for n in names]
    holm_vals = dict(zip(names, holm(pvals)))
    pr = receipt.get("paired_statistics", {})
    ok_pair = True
    detail = []
    for name in names:
        r = pr.get(name, {})
        if abs(r.get("delta_pp", -999) - paired[name]["delta_pp"]) > 1e-9:
            ok_pair = False; detail.append(name + ":delta")
        if r.get("full_only_correct_b") != paired[name]["b"] or r.get("control_only_correct_c") != paired[name]["c"]:
            ok_pair = False; detail.append(name + ":bc")
        if abs(r.get("mcnemar_two_sided_p", -999) - paired[name]["p"]) > max(1e-30, 1e-9 * paired[name]["p"]):
            ok_pair = False; detail.append(name + ":p")
        if abs(r.get("holm_adjusted_p_across_7_controls", -999) - holm_vals[name]) > 1e-12:
            ok_pair = False; detail.append(name + ":holm")
    j.check("paired_mcnemar_holm_recomputed", ok_pair, ",".join(detail))
    # Independent stratified bootstrap with splitmix64 RNG (different sequence from producer)
    def splitmix(state):
        state = (state + 0x9E3779B97F4A7C15) & ((1 << 64) - 1)
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & ((1 << 64) - 1)
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & ((1 << 64) - 1)
        return state, z ^ (z >> 31)
    state = 0x50324831
    cb_best = bits_for("COMPOSITE")
    diffs = {w: [f - c for f, c in zip(full_bits[w], cb_best[w])] for w in WORLDS}
    n_total = sum(len(full_bits[w]) for w in WORLDS)
    means = []
    for _ in range(2000):
        acc = 0.0
        for w in WORLDS:
            d = diffs[w]
            n = len(d)
            for _i in range(n):
                state, z = splitmix(state)
                acc += d[z % n]
        means.append(acc / n_total * 100.0)
    means.sort()
    ci_lo = means[int(math.floor(0.025 * (len(means) - 1)))]
    ci_hi = means[int(math.floor(0.975 * (len(means) - 1)))]
    rci = pr["STATIC_BEST_DEV"]["bootstrap_95ci_pp"]
    # independent RNG CI should be close to producer CI (within ~0.7pp) and same sign
    j.check("bootstrap_ci_independent_close",
            ci_lo > 0 and abs(ci_lo - rci[0]) <= 0.7 and abs(ci_hi - rci[1]) <= 0.7,
            f"indep=[{ci_lo:.3f},{ci_hi:.3f}] producer=[{rci[0]:.3f},{rci[1]:.3f}]")
    # 6. hypotheses recompute
    hyp = receipt.get("hypotheses", {})
    h1_ok = (paired["STATIC_BEST_DEV"]["delta_pp"] >= 2.0 and
             paired["CTRL_UNIFORM_BUDGET"]["delta_pp"] >= 2.0 and
             all(holm_vals[n] < 0.05 for n in names) and rci[0] > 0)
    j.check("H1_independent", h1_ok == hyp["H1_primary_pooled"]["met"], h1_ok)
    per_world_delta = {}
    for w in WORLDS:
        a = sum(full_bits[w]) / len(full_bits[w])
        b = sum(cb_best[w]) / len(cb_best[w])
        per_world_delta[w] = (a - b) * 100.0
    w1 = sum(1 for v in per_world_delta.values() if v >= -1.0)
    w15 = sum(1 for v in per_world_delta.values() if v >= -1.5)
    h2_ok = w1 >= 5 and w15 == 6 and paired["STATIC_BEST_DEV"]["delta_pp"] >= 0
    j.check("H2_independent", h2_ok == hyp["H2_per_world_robustness"]["met"] and
            abs(per_world_delta["arithmetic_heavy"] - hyp["H2_per_world_robustness"]["per_world_delta_pp"]["arithmetic_heavy"]) < 1e-9,
            f"w1={w1} w15={w15} worst={min(per_world_delta.values()):.3f}")
    fs = split_acc(raw1, PRIMARY)
    sb_correct = sum(sum(cb_best[w]) for w in WORLDS)
    sb_ev = 0
    sb_time = 0
    for w in WORLDS:
        for si in seeds:
            r = idx1[(sbd[w], w, si)]
            sb_ev += r["evals_total"]
            sb_time += r["time_total_ms"]
    sb_acc_ev = 1000.0 * sb_correct / sb_ev
    ratio_ev = fs["accuracy_per_1k_planned_evals"] / sb_acc_ev
    sl = split_acc(raw1, "CTRL_STATIC_LARGE")
    ratio_t = fs["time_ms"] / sl["time_ms"]
    h3_ok = ratio_ev >= 1.05 and ratio_t <= 0.90
    j.check("H3_independent", h3_ok == hyp["H3_cost_normalized"]["met"],
            f"ratio_ev={ratio_ev:.4f} ratio_t={ratio_t:.4f}")
    h4_ok = (fs["admission_failure_rate"] <= 0.05 and fs["model_switch_rate"] <= 0.55)
    j.check("H4_independent", h4_ok == hyp["H4_stability_admission"]["met"],
            f"adm={fs['admission_failure_rate']:.4f} sw={fs['model_switch_rate']:.4f}")
    # H5a/b/c recompute from raw
    nf = split_acc(raw1, "HOME_RT_H2_NO_FALLBACK_DWELL2")
    h5a_ok = nf["admission_failure_rate"] >= fs["admission_failure_rate"] + 0.10 and \
             nf["accuracy"] <= fs["accuracy"] - 0.05
    j.check("H5a_independent", h5a_ok == hyp["H5a_no_fallback"]["met"])
    c10 = split_acc(raw1, "HOME_RT_H2_COST10")
    c10d = split_acc(raw1, "HOME_RT_H2_COST10_DWELL2")
    h5b_ok = c10d["switches"] / c10["switches"] <= 0.75
    j.check("H5b_independent", h5b_ok == hyp["H5b_dwell_switch_reduction"]["met"])
    np_arm = split_acc(raw1, "HOME_RT_H2_COST07_TS4_TP05_NO_PRIOR")
    np_deltas = []
    for w in WORLDS:
        rs = [idx1[("HOME_RT_H2_COST07_TS4_TP05_NO_PRIOR", w, si)] for si in seeds]
        a = sum(r["correct_total"] for r in rs) / sum(r["tasks"] for r in rs)
        cb = cb_best[w]
        np_deltas.append((a - sum(cb) / len(cb)) * 100.0)
    h5c_ok = np_arm["accuracy"] <= fs["accuracy"] - 0.02 or min(np_deltas) <= -3.0
    j.check("H5c_independent", h5c_ok == hyp["H5c_family_prior"]["met"])
    # 7. profiles/telemetry provenance
    pj = json.load(open(f"{lane}/data/profile_stories15m.json"))
    lj = json.load(open(f"{lane}/data/profile_lfm25_q8_0.json"))
    rj = json.load(open(f"{lane}/data/profile_rnj1_q4km_probe.json"))
    tj = json.load(open(f"{lane}/telemetry/run_lfm.json"))
    prof = receipt.get("profiles", {})
    j.check("profiles_match_raw_json",
            pj["status"] == "OK" and lj["status"] == "OK" and pj["questions_evaluated"] == 12 and
            lj["questions_evaluated"] == 12 and
            abs(prof["stories15m_q4_0"]["decode_ms_per_token"] - pj["decode_ms_per_token"]) < 1e-6 and
            abs(prof["lfm25_q8_0"]["decode_ms_per_token"] - lj["decode_ms_per_token"]) < 1e-6 and
            rj["questions_evaluated"] == 1 and rj["status"] == "OK")
    j.check("telemetry_trace_consistent",
            len(tj["samples"]) == 443 and prof.get("lfm25_q8_0", {}).get("sha256", "").startswith("c40c8a"))
    # 8. live row independent check
    live_ok = True
    live_detail = []
    live_summ = receipt.get("live_row", {})
    if "arms" not in live_summ:
        live_ok = False; live_detail.append("live_row summary missing")
    else:
        lr = {}
        for arm in ["adaptive", "static_large", "static_small"]:
            p = f"{lane}/data/live_row_{arm}.json"
            if not os.path.exists(p):
                live_ok = False; live_detail.append(arm + ":missing"); continue
            d = json.load(open(p))
            lr[arm] = d
            if not (d["stats_verify_ok"] and d["verify_failures"] == 0 and d["tasks"] == 8 and d["admitted"] == 8):
                live_ok = False; live_detail.append(arm + ":verify")
        if len(lr) == 3:
            if not (lr["adaptive"]["correct"] == 8 and lr["static_large"]["correct"] == 8 and
                    lr["static_small"]["correct"] == 6):
                live_ok = False; live_detail.append("correct counts")
            if not (lr["adaptive"]["total_inference_wall_ms"] < lr["static_large"]["total_inference_wall_ms"]):
                live_ok = False; live_detail.append("wall compare")
            if not (lr["adaptive"]["switches"] >= 1 and lr["adaptive"]["model_loads"] >= 2):
                live_ok = False; live_detail.append("adaptive not routing live")
    j.check("live_row_recomputed", live_ok, ",".join(live_detail))
    # 9. tests logs
    def test_counts(path):
        if not os.path.exists(path):
            return None
        for line in reversed(open(path, errors="replace").read().splitlines()):
            if "total passed=" in line:
                return line.strip()
        return None
    tlog = test_counts(f"{lane}/data/test_runtime.log")
    j.check("unit_runtime_log", tlog is not None and "failed=0" in tlog, tlog)
    for name in ["test_homeostatic_arch_controller", "test_homeostatic_arch_controller_p2",
                 "test_homeostatic_arch_controller_p2h2"]:
        tl = test_counts(f"{lane}/data/{name}.log")
        j.check(f"legacy_{name}_log", tl is not None and "failed=0" in tl, tl)
    asan = test_counts(f"{lane}/data/test_runtime_asan.log")
    j.check("unit_runtime_asan_log", asan is not None and "failed=0" in asan, asan)
    # 10. tamper block consistency + mutation check
    tv = receipt.get("tamper_verification", {})
    mutated = copy.deepcopy(receipt)
    mutated["summary"]["primary_pooled_accuracy"] += 0.01
    mut_sha = hashlib.sha256(canonical({k: v for k, v in mutated.items()
                                        if k not in ("payload_sha256", "tamper_verification")}).encode()).hexdigest()
    j.check("tamper_mutation_detected",
            mut_sha != receipt["payload_sha256"] and
            tv.get("mutated_payload_sha256") == mut_sha and
            tv.get("original_recomputed_match") is True and
            tv.get("verdict", "").startswith("PASS"))
    # 11. required receipt sections
    for key in ["limits", "nodata", "registration_needs", "before_after", "tests_cutwires",
                "pre_registration", "scope", "claim_level"]:
        j.check(f"section_{key}", key in receipt and bool(receipt[key]))
    result = {
        "receipt": args.receipt,
        "receipt_sha256": sha256_file(args.receipt),
        "checks_total": len(j.checks),
        "checks_passed": sum(1 for c in j.checks if c["ok"]),
        "checks_failed": sum(1 for c in j.checks if not c["ok"]),
        "verdict": "PASS" if j.ok() else "FAIL",
        "failed": [c for c in j.checks if not c["ok"]],
        "independent_bootstrap_ci_pp": [ci_lo, ci_hi],
        "checks": j.checks,
    }
    if args.out:
        with open(args.out, "w") as f:
            json.dump(result, f, indent=1, sort_keys=True)
    print(json.dumps({k: result[k] for k in ["receipt", "receipt_sha256", "checks_total",
                                             "checks_passed", "checks_failed", "verdict",
                                             "independent_bootstrap_ci_pp", "failed"]}, indent=1))
    if args.tamper:
        print("TAMPER_CHECK:", "DETECTED" if mut_sha != receipt["payload_sha256"] else "MISSED")
    return 0 if j.ok() else 1


if __name__ == "__main__":
    sys.exit(main())
