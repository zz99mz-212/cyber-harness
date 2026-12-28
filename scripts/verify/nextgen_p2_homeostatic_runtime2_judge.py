#!/usr/bin/env python3
"""Independent judge/verifier for P2-H4 nextgen_p2_homeostatic_runtime2_closure receipt.
Recomputes payload hash, file hashes, live-row metrics, paired McNemar/Holm/bootstrap,
oracle reference, constrained/replay rows, determinism, profile-derived rows, seam/test
cutwires and tamper detection from raw artifacts. Does not import the seal script.
Exit 0 iff all checks pass; --tamper validates mutation detection."""
import argparse, copy, hashlib, json, math, os, random, sys

REPO_LLAMA = "/home/mike/Documents/Github/cyber-llama"
REPO_HARNESS = "/home/mike/Documents/Github/cyber-harness"
LANE = "/tmp/opencode/w13_nextgen_p2h4"
DEFAULT_RECEIPT = f"{REPO_HARNESS}/reports/receipts/nextgen_p2_homeostatic_runtime2_closure.json"
FAMILIES = ["fact_qa", "arithmetic", "instruction", "story"]
R0_ARMS = ["adaptive", "adaptive_dwell", "static_small", "static_large",
           "static_best_dev", "random", "uniform"]
NONEXEMPT_CONTROLS = ["static_small", "static_large", "static_best_dev", "random", "uniform"]
BUDGETS_MS = [30000, 60000, 90000, 120000]
BOOT_RESAMPLES = 20000
BOOT_SEED = 0x504434


class Judge:
    def __init__(self):
        self.checks = []

    def check(self, name, cond, detail=""):
        self.checks.append({"name": name, "ok": bool(cond), "detail": str(detail)[:500]})
        return bool(cond)

    def ok(self):
        return all(c["ok"] for c in self.checks)

    def failed(self):
        return [c for c in self.checks if not c["ok"]]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def rec_hash(obj):
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def resolve_path(rel):
    if os.path.isabs(rel):
        return rel if os.path.exists(rel) else None
    for base in (REPO_LLAMA, REPO_HARNESS, LANE):
        p = os.path.join(base, rel)
        if os.path.exists(p):
            return p
    return None


def approx(a, b, tol=1e-6):
    if a is None or b is None:
        return a is None and b is None
    try:
        return abs(float(a) - float(b)) <= tol
    except Exception:
        return a == b


def lgamma_logsumexp(logs):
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


def keyed(obj):
    return {(r["family"], r["item_index"]): r for r in obj["rows"]}


def pair(rows_a, rows_b):
    keys = sorted(set(rows_a) & set(rows_b), key=lambda k: (k[0], k[1]))
    a = [1 if rows_a[k]["correct"] else 0 for k in keys]
    b = [1 if rows_b[k]["correct"] else 0 for k in keys]
    n = len(keys)
    ca = sum(a)
    cb = sum(b)
    disc_a = sum(1 for x, y in zip(a, b) if x == 1 and y == 0)
    disc_b = sum(1 for x, y in zip(a, b) if x == 0 and y == 1)
    p = mcnemar_p(disc_a, disc_b)
    rng = random.Random(BOOT_SEED)
    deltas = []
    for _ in range(BOOT_RESAMPLES):
        idxs = [rng.randrange(n) for _ in range(n)]
        da = sum(a[i] for i in idxs) / n
        db = sum(b[i] for i in idxs) / n
        deltas.append(db - da)
    deltas.sort()
    return {"n": n, "acc_compare": ca / n, "acc_adaptive": cb / n,
            "delta_adaptive_minus_compare": (cb - ca) / n,
            "ci95_lo": deltas[int(0.025 * (BOOT_RESAMPLES - 1))],
            "ci95_hi": deltas[int(0.975 * (BOOT_RESAMPLES - 1))],
            "mcnemar_exact_p_two_sided": p,
            "discordant_adaptive_only": disc_b, "discordant_compare_only": disc_a}


def replay(obj, budget, key_order):
    rb = keyed(obj)
    cum = 0.0
    correct = 0
    admitted = 0
    for k in key_order:
        r = rb[k]
        if cum + float(r["e2e_ms"]) > budget:
            continue
        cum += float(r["e2e_ms"])
        admitted += 1
        if r["correct"]:
            correct += 1
    n = len(key_order)
    return {"tasks": n, "admitted": admitted, "refused": n - admitted, "correct": correct,
            "accuracy": correct / n, "admission_failure_rate": (n - admitted) / n,
            "actual_executed_e2e_ms": cum}


def load_json(path):
    with open(path) as f:
        return json.load(f)


def validate(receipt, j, check_raw=True):
    # 1. payload hash
    body = {k: v for k, v in receipt.items() if k not in ("payload_sha256", "tamper_verification")}
    recomputed = rec_hash(body)
    j.check("payload_sha256_recomputed", recomputed == receipt.get("payload_sha256"),
            f"{recomputed} vs {receipt.get('payload_sha256')}")
    tv = receipt.get("tamper_verification", {})
    j.check("tamper_verification_verdict",
            str(tv.get("verdict", "")).startswith("PASS:clean-matches-mutant-detected"),
            tv.get("verdict"))
    j.check("tamper_mutant_differs",
            tv.get("mutant_payload_sha256") and tv.get("mutant_payload_sha256") != receipt.get("payload_sha256"),
            "mutant hash differs from clean payload")
    # 2. file hashes
    files = receipt.get("files", [])
    fh = receipt.get("file_hashes", {})
    j.check("files_nonempty", len(files) >= 20, len(files))
    ok_files = True
    for item in files:
        p = resolve_path(item["path"])
        if p is None:
            j.check(f"file_exists:{item['path']}", False, "missing")
            ok_files = False
            continue
        h = sha256_file(p)
        if h != item["sha256"] or fh.get(item["path"]) != h:
            j.check(f"file_hash:{item['path']}", False, f"disk={h} receipt={item['sha256']}")
            ok_files = False
    j.check("all_listed_files_hash_match", ok_files)
    j.check("file_hashes_match_files_list",
            len(fh) >= len(files) and all(fh.get(i["path"]) == i["sha256"] for i in files))
    # 3. preregistration
    prereg = receipt.get("preregistration", {})
    pr_path = resolve_path("PREREGISTRATION.md")
    j.check("preregistration_file_exists", pr_path is not None)
    if pr_path:
        j.check("preregistration_hash_match",
                sha256_file(pr_path) == prereg.get("sha256"),
                f"{sha256_file(pr_path)} vs {prereg.get('sha256')}")
    # 4. before/after and unchanged files
    ba = receipt.get("before_after", {})
    bak = resolve_path("backups/model_router.cpp.bak")
    if bak:
        j.check("model_router_before_hash_match_backup",
                sha256_file(bak) == ba.get("before_model_router_sha256"))
    mr = resolve_path("src/control/model_router.cpp")
    if mr:
        j.check("model_router_after_hash_match",
                sha256_file(mr) == ba.get("after_model_router_sha256"))
        txt = open(mr).read()
        j.check("model_router_hook_present",
                "homeostatic_router_seam.hpp" in txt and "homeostatic::env_enabled" in txt)
    seam = receipt.get("production_seam", {})
    sh_path = resolve_path("include/cyber/homeostatic_router_seam.hpp")
    j.check("seam_header_exists", sh_path is not None)
    if sh_path:
        stxt = open(sh_path).read()
        j.check("seam_env_default_off_literal",
                "CYBER_HOMEOSTATIC_ROUTER" in stxt and "OK:seam-disabled-identity" in stxt and
                "route_from_env" in stxt)
    se = ba.get("existing_receipts_unchanged", {})
    for rel, h in se.items():
        p = os.path.join(REPO_HARNESS, rel) if not os.path.isabs(rel) else rel
        if not os.path.exists(p):
            p = os.path.join(REPO_HARNESS, "reports/receipts", os.path.basename(rel))
        j.check(f"existing_receipt_unchanged:{rel}",
                os.path.exists(p) and sha256_file(p) == h)
    # 5. live benchmark metrics
    lb = receipt.get("live_benchmark", {})
    analysis = lb.get("analysis", {})
    j.check("analysis_schema", analysis.get("schema") == "cyber.nextgen_p2_homeostatic_live_bench_analysis.v1")
    raw_hashes = analysis.get("raw_row_files_sha256", {})
    raw_objs = {}
    if check_raw:
        for arm in R0_ARMS:
            p = f"{LANE}/data/r0_live_{arm}.json"
            if not os.path.exists(p):
                j.check(f"raw_exists:{arm}", False, p)
                continue
            raw_objs[arm] = load_json(p)
            j.check(f"raw_hash:{arm}", sha256_file(p) == raw_hashes.get(arm))
            rows = raw_objs[arm]["rows"]
            j.check(f"raw_rows:{arm}", len(rows) == 48)
            j.check(f"raw_splits:{arm}",
                    sum(1 for r in rows if r["split"] == "dev") == 24 and
                    sum(1 for r in rows if r["split"] == "confirm") == 24)
            j.check(f"raw_long_count:{arm}", sum(1 for r in rows if r["long_prompt"]) == 16)
            j.check(f"raw_families:{arm}", len({r["family"] for r in rows}) == 4)
            j.check(f"raw_verify:{arm}", raw_objs[arm].get("verify_failures") == 0)
            if raw_objs[arm].get("adapter_used"):
                j.check(f"raw_stats_verify:{arm}", raw_objs[arm].get("stats_verify_ok") is True)
        # arm summaries recompute
        summary = analysis.get("arms", {})
        for arm, obj in raw_objs.items():
            rows = obj["rows"]
            n = len(rows)
            correct = sum(1 for r in rows if r["correct"])
            admitted = sum(1 for r in rows if r["admitted"])
            dev = [r for r in rows if r["split"] == "dev"]
            conf = [r for r in rows if r["split"] == "confirm"]
            s = summary.get(arm, {})
            j.check(f"summary_acc:{arm}", approx(s.get("accuracy"), correct / n))
            j.check(f"summary_correct:{arm}", s.get("correct") == correct)
            j.check(f"summary_admitted:{arm}", s.get("admitted") == admitted)
            j.check(f"summary_dev_acc:{arm}", approx(s.get("dev", {}).get("accuracy"),
                                                     sum(1 for r in dev if r["correct"]) / len(dev)))
            j.check(f"summary_confirm_acc:{arm}", approx(s.get("confirm", {}).get("accuracy"),
                                                         sum(1 for r in conf if r["correct"]) / len(conf)))
            j.check(f"summary_switches:{arm}", s.get("switches") == obj.get("switches"))
            j.check(f"summary_loads:{arm}", s.get("model_loads") == obj.get("model_loads"))
            j.check(f"summary_e2e:{arm}", approx(s.get("total_e2e_ms"), obj.get("total_e2e_ms"), 1e-3))
        # static_best_dev map derived from DEV only
        if "static_small" in raw_objs and "static_large" in raw_objs:
            sm = keyed(raw_objs["static_small"])
            lg = keyed(raw_objs["static_large"])
            derived = []
            for fam in FAMILIES:
                keys = [k for k in sm if k[0] == fam and int(k[1]) < 6]
                cs = sum(1 for k in keys if sm[k]["correct"])
                cl = sum(1 for k in keys if lg[k]["correct"])
                derived.append(1 if cl > cs else 0)
            d = analysis.get("static_best_dev_map_derived", {})
            j.check("static_best_dev_map_derived", d.get("map") == derived, f"{d.get('map')} vs {derived}")
            j.check("static_best_dev_map_matches_driver", d.get("matches_driver") is True and
                    raw_objs.get("static_best_dev", {}).get("map") == derived)
            # oracle recompute
            orows = []
            prev = None
            loads = {0: next((float(r["load_ms"]) for r in raw_objs["static_small"]["rows"] if float(r["load_ms"]) > 0), 0.0),
                     1: next((float(r["load_ms"]) for r in raw_objs["static_large"]["rows"] if float(r["load_ms"]) > 0), 0.0)}
            tot_e2e = 0.0
            schedule_keys = [(r["family"], r["item_index"])
                             for r in sorted(raw_objs["static_small"]["rows"], key=lambda r: r["i"])]
            for k in schedule_keys:
                if sm[k]["correct"]:
                    ch = 0
                elif lg[k]["correct"]:
                    ch = 1
                else:
                    ch = 0
                src = sm[k] if ch == 0 else lg[k]
                tot_e2e += float(src["wall_ms"]) + (loads[ch] if prev != ch else 0.0)
                prev = ch
                orows.append(ch)
            oc = sum(1 for k in sm if (sm[k]["correct"] or lg[k]["correct"]))
            os_ = summary.get("oracle", {})
            j.check("oracle_accuracy", approx(os_.get("accuracy"), oc / 48.0), f"{os_.get('accuracy')} vs {oc/48.0}")
            j.check("oracle_e2e", approx(os_.get("total_e2e_ms"), tot_e2e, 1e-2),
                    f"{os_.get('total_e2e_ms')} vs {tot_e2e}")
            # paired stats recompute
            adapt = keyed(raw_objs["adaptive"])
            pvals = []
            for ctrl in NONEXEMPT_CONTROLS:
                st = pair(keyed(raw_objs[ctrl]), adapt)
                rep = analysis.get("paired_vs_adaptive", {}).get(ctrl, {})
                j.check(f"pair_p:{ctrl}", approx(rep.get("mcnemar_exact_p_two_sided"), st["mcnemar_exact_p_two_sided"], 1e-12))
                j.check(f"pair_delta:{ctrl}", approx(rep.get("delta_adaptive_minus_compare"), st["delta_adaptive_minus_compare"], 1e-12))
                j.check(f"pair_ci:{ctrl}", approx(rep.get("ci95_lo"), st["ci95_lo"], 1e-12) and
                        approx(rep.get("ci95_hi"), st["ci95_hi"], 1e-12))
                pvals.append(st["mcnemar_exact_p_two_sided"])
            adj = holm(pvals)
            for ctrl, pa in zip(NONEXEMPT_CONTROLS, adj):
                rep = analysis.get("paired_vs_adaptive", {}).get(ctrl, {})
                j.check(f"holm:{ctrl}", approx(rep.get("holm_p_two_sided_family5"), pa, 1e-12))
            # budget replay spot check
            key_order = [(r["family"], r["item_index"])
                         for r in sorted(raw_objs["static_small"]["rows"], key=lambda r: r["i"])]
            for arm in ("adaptive", "static_large", "static_best_dev"):
                rep = analysis.get("replay_measured_matrix_budget_sweep", {}).get(arm, {}).get("budget_90000ms", {})
                rp = replay(raw_objs[arm], 90000, key_order)
                j.check(f"replay_90s_acc:{arm}", approx(rep.get("accuracy"), rp["accuracy"], 1e-9))
                j.check(f"replay_90s_adm:{arm}", rep.get("admitted") == rp["admitted"])
            # hypotheses recompute
            hyp = analysis.get("hypotheses", {})
            acc_ad = summary["adaptive"]["accuracy"]
            acc_bd = summary["static_best_dev"]["accuracy"]
            acc_sm = summary["static_small"]["accuracy"]
            h1 = (acc_ad >= acc_bd - 0.01) and (acc_ad > acc_sm)
            j.check("hypothesis_H1_recompute", hyp.get("H1_accuracy", {}).get("pass") == bool(h1))
            mean_ad = raw_objs["adaptive"]["mean_e2e_ms"]
            mean_lg = raw_objs["static_large"]["mean_e2e_ms"]
            h2 = mean_ad <= 0.5 * mean_lg
            j.check("hypothesis_H2_recompute", hyp.get("H2_latency", {}).get("pass") == bool(h2))
        # R1 constrained live
        r1 = analysis.get("r1_constrained_live", {})
        for arm in ("adaptive", "adaptive_dwell", "static_small", "static_large", "random"):
            p = f"{LANE}/data/r1_live_{arm}.json"
            j.check(f"r1_exists:{arm}", os.path.exists(p))
            if os.path.exists(p):
                o = load_json(p)
                s = r1.get(arm, {})
                j.check(f"r1_acc:{arm}", approx(s.get("accuracy"), o["accuracy"], 1e-9))
                j.check(f"r1_admfail:{arm}", approx(s.get("admission_failure_rate"), o["admission_failure_rate"], 1e-9))
                j.check(f"r1_hash:{arm}",
                        analysis.get("r1_row_files_sha256", {}).get(arm) == sha256_file(p))
        if r1:
            h3 = (r1.get("adaptive", {}).get("admission_failure_rate", 1) <
                  r1.get("static_large", {}).get("admission_failure_rate", 0))
            j.check("hypothesis_H3_recompute", analysis.get("hypotheses", {}).get("H3_constrained_admission", {}).get("pass") == bool(h3))
        # determinism raw recompute
        det = analysis.get("determinism", {})
        p1, p2 = f"{LANE}/data/det_adaptive_dev_run1.json", f"{LANE}/data/det_adaptive_dev_run2.json"
        j.check("det_files_exist", os.path.exists(p1) and os.path.exists(p2))
        if os.path.exists(p1) and os.path.exists(p2):
            a = keyed(load_json(p1)); b = keyed(load_json(p2))
            mism = 0
            for k in sorted(set(a) | set(b)):
                if k not in a or k not in b:
                    mism += 1; continue
                for f in ("admitted", "correct", "chosen_candidate", "selected_model_index",
                          "selected_model_id", "admission"):
                    if a[k].get(f) != b[k].get(f): mism += 1
                for f in ("logprob_a", "logprob_b"):
                    va, vb = a[k].get(f), b[k].get(f)
                    if (va is None) != (vb is None) or (va is not None and abs(va - vb) > 1e-7): mism += 1
            j.check("determinism_recomputed", mism == 0 and det.get("deterministic") is True and
                    det.get("mismatch_count") == 0, f"mism={mism}")
        # profile-derived compare spot check
        prof = analysis.get("profile_derived_local_rows", {})
        for mid in ("stories15m_q4_0", "lfm25_q8_0"):
            e = prof.get("per_model_profile_vs_live", {}).get(mid, {})
            j.check(f"profile_entry:{mid}", e.get("profile_load_ms") is not None and
                    e.get("live_mean_e2e_ms") is not None and e.get("predicted_mean_e2e_ms") is not None)
            if e.get("live_mean_e2e_ms") and e.get("predicted_mean_e2e_ms"):
                j.check(f"profile_ratio:{mid}", approx(e.get("predicted_vs_live_mean_ratio"),
                                                       e["predicted_mean_e2e_ms"] / e["live_mean_e2e_ms"], 1e-6))
    # 6. tests
    tests = receipt.get("tests", {})
    st_log = resolve_path("data/test_homeostatic_router_seam.log")
    if st_log:
        txt = open(st_log).read()
        j.check("seam_test_log_51_0", "passed=51 failed=0" in txt, txt.strip()[-120:])
    rt_log = resolve_path("data/test_runtime_legacy.log")
    if rt_log:
        txt = open(rt_log).read()
        j.check("legacy_runtime_test_log_297_0", "passed=297 failed=0" in txt, txt.strip()[-120:])
    j.check("seam_test_reported", tests.get("seam_cutwire", {}).get("passed") == 51 and
            tests.get("seam_cutwire", {}).get("failed") == 0)
    j.check("router_syntax_ok_reported", tests.get("model_router_syntax_check") == "SYNTAX_OK")
    j.check("model_router_object_compile_reported",
            "RC=0" in str(seam.get("model_router_object_compile", "")))
    # 7. limits present
    lim = receipt.get("limits_and_nodata", [])
    j.check("limits_nonempty", isinstance(lim, list) and len(lim) >= 5)
    # 8. existing receipts unchanged recorded hashes match actual
    return j


def tamper_test(receipt):
    """Two mutations: raw payload mismatch, and recomputed-payload metric lie."""
    body = {k: v for k, v in receipt.items() if k not in ("payload_sha256", "tamper_verification")}
    # mutation 1: change field without changing payload
    m1 = copy.deepcopy(receipt)
    m1["live_benchmark"]["analysis"]["arms"]["adaptive"]["accuracy"] += 0.25
    j1 = Judge(); validate(m1, j1, check_raw=False)
    det1 = any((not c["ok"]) and c["name"] == "payload_sha256_recomputed" for c in j1.checks)
    # mutation 2: change field AND recompute payload -> raw recomputation must catch
    m2 = copy.deepcopy(body)
    m2["live_benchmark"]["analysis"]["arms"]["adaptive"]["accuracy"] += 0.25
    m2["payload_sha256"] = rec_hash(m2)
    j2 = Judge(); validate(m2, j2, check_raw=True)
    det2 = any((not c["ok"]) and c["name"].startswith("summary_acc:adaptive") for c in j2.checks)
    return det1 and det2, {"payload_mutation_detected": det1, "metric_lie_detected": det2}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipt", default=DEFAULT_RECEIPT)
    ap.add_argument("--lane-dir", default=LANE)
    ap.add_argument("--tamper", action="store_true")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    receipt = load_json(args.receipt)
    if args.tamper:
        ok, detail = tamper_test(receipt)
        print(f"TAMPER_CHECK: {'DETECTED' if ok else 'MISSED'} {json.dumps(detail)}")
        if args.out:
            with open(args.out, "w") as f:
                json.dump({"tamper_check": ok, **detail}, f, indent=1, sort_keys=True)
                f.write("\n")
        return 0 if ok else 1
    j = Judge()
    validate(receipt, j, check_raw=True)
    clean = j.ok()
    failed = j.failed()
    out = {"receipt": args.receipt, "checks_total": len(j.checks),
           "checks_passed": sum(1 for c in j.checks if c["ok"]),
           "checks_failed": len(failed), "ok": clean,
           "failures": failed[:20], "checks": j.checks}
    if args.out:
        with open(args.out, "w") as f:
            json.dump(out, f, indent=1, sort_keys=True)
            f.write("\n")
    print(f"JUDGE checks={len(j.checks)} passed={out['checks_passed']} failed={len(failed)} ok={clean}")
    for c in failed[:10]:
        print("FAIL", c["name"], c["detail"])
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
