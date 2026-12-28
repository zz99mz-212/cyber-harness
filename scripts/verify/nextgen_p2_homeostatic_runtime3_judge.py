#!/usr/bin/env python3
"""Independent judge/verifier for P2-H5 nextgen_p2_homeostatic_runtime3_closure receipt.
Recomputes payload hash, file hashes, raw live-row summaries, DEV-only feature
calibration/features/selection rule, static_best_dev map, paired McNemar/Holm/
bootstrap, replay controls/oracle/budget, R1 constrained live, determinism,
hypotheses H1-H8 and seam/test cutwires from raw artifacts. Does not import the
seal script. Exit 0 iff all checks pass; --tamper validates mutation detection."""
import argparse, copy, hashlib, json, math, os, random, re, sys

REPO_LLAMA = "/home/mike/Documents/Github/cyber-llama"
REPO_HARNESS = "/home/mike/Documents/Github/cyber-harness"
LANE = "/tmp/opencode/w13_nextgen_p2h5"
DEFAULT_RECEIPT = f"{REPO_HARNESS}/reports/receipts/nextgen_p2_homeostatic_runtime3_closure.json"
DRIVER = f"{REPO_LLAMA}/tools/p2-homeostatic-rnd/p2_homeostatic_p2h5_bench.cpp"
FAMILIES = ["fact_qa", "arithmetic", "instruction", "story"]
NONEXEMPT_CONTROLS = ["static_small", "static_large", "static_best_dev", "random", "uniform"]
BUDGETS_MS = [30000, 60000, 90000, 120000]
BOOT_RESAMPLES = 20000
BOOT_SEED = 0x504435
LONG_PREFIX = "Read the following question carefully and choose the best completion. "
CUE = {"choose","which","respond","answer","opposite","correct","means","sentence"}
QWORD = {"what","how","who","where","when","why","if","is","are"}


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

def load_json(path):
    with open(path) as f:
        return json.load(f)

def lgamma_logsumexp(logs):
    m = max(logs)
    return m + math.log(sum(math.exp(x - m) for x in logs))

def mcnemar_p(b, c):
    n = b + c
    if n == 0: return 1.0
    k = min(b, c); ln2 = math.log(2.0)
    logs = [math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) - n * ln2
            for i in range(k + 1)]
    return min(1.0, 2.0 * math.exp(lgamma_logsumexp(logs)))

def holm(pvals):
    m = len(pvals); order = sorted(range(m), key=lambda i: pvals[i])
    out = [0.0] * m; run = 0.0
    for rank, i in enumerate(order):
        v = min(1.0, (m - rank) * pvals[i]); run = max(run, v); out[i] = run
    return out

def paired(rows_a, rows_b):
    keys = sorted(set(rows_a) & set(rows_b))
    a = [1 if rows_a[k]["correct"] else 0 for k in keys]
    b = [1 if rows_b[k]["correct"] else 0 for k in keys]
    n = len(keys); ca = sum(a); cb = sum(b)
    disc_a = sum(1 for x, y in zip(a, b) if x == 1 and y == 0)
    disc_b = sum(1 for x, y in zip(a, b) if x == 0 and y == 1)
    p = mcnemar_p(disc_a, disc_b)
    rng = random.Random(BOOT_SEED); deltas = []
    for _ in range(BOOT_RESAMPLES):
        idxs = [rng.randrange(n) for _ in range(n)]
        da = sum(a[i] for i in idxs) / n
        db = sum(b[i] for i in idxs) / n
        deltas.append(db - da)
    deltas.sort()
    return {"n": n, "acc_compare": ca / n if n else 0.0,
            "acc_primary": cb / n if n else 0.0,
            "delta_primary_minus_compare": (cb - ca) / n if n else 0.0,
            "ci95_lo": deltas[int(0.025 * (BOOT_RESAMPLES - 1))],
            "ci95_hi": deltas[int(0.975 * (BOOT_RESAMPLES - 1))],
            "mcnemar_exact_p_two_sided": p,
            "discordant_primary_only": disc_b,
            "discordant_compare_only": disc_a}

def parse_bank(src):
    pat = re.compile(r'\{"([^"]+)", (\d+), (\d+), "([^"]*)", "([^"]*)", "([^"]*)", (\d+), (true|false)\}')
    qs = {}
    for m in pat.finditer(src):
        fam, fi, ii, prompt, ca, cb, corr, lp = m.groups()
        ptxt = (LONG_PREFIX + prompt) if lp == 'true' else prompt
        qs[(int(fi), int(ii))] = {"family": fam, "prompt": ptxt, "long": lp == 'true'}
    return qs

def extract_features(prompt):
    n = len(prompt); digits = ops = commas = 0
    has_eq = has_q = has_colon = False; upper = letters = 0
    words = word_chars = max_word = cue = qword = 0; cur = []
    def flush():
        nonlocal words, word_chars, max_word, cue, qword, cur
        if not cur: return
        w = ''.join(cur); cur = []
        wl = len(w); words += 1; word_chars += wl
        if wl > max_word: max_word = wl
        if w in CUE: cue += 1
        if w in QWORD: qword += 1
    for c in prompt:
        if ('a' <= c <= 'z') or ('A' <= c <= 'Z'):
            letters += 1
            if 'A' <= c <= 'Z': upper += 1
        if '0' <= c <= '9': digits += 1
        if c in '+-*/=': ops += 1
        if c == '=': has_eq = True
        if c == '?': has_q = True
        if c == ':': has_colon = True
        if c == ',': commas += 1
        if ('a' <= c <= 'z') or ('A' <= c <= 'Z') or ('0' <= c <= '9'):
            cur.append(c.lower() if 'A' <= c <= 'Z' else c)
        else:
            flush()
    flush()
    est = max(8.0, (n + 3) / 4.0 + 2.0)
    return [math.log1p(n)/5.0, est/64.0, 1.0 if digits > 0 else 0.0,
            digits/8.0, ops/4.0, 1.0 if has_eq else 0.0, 1.0 if has_q else 0.0,
            1.0 if has_colon else 0.0, commas/4.0, words/16.0,
            (word_chars/words)/8.0 if words > 0 else 0.0,
            2.0*upper/letters if letters > 0 else 0.0,
            1.0 if prompt.startswith("Read the following") else 0.0,
            cue/4.0, qword/2.0, max_word/12.0]

def sigmoid(x):
    if x >= 0:
        e = math.exp(-x); return 1.0 / (1.0 + e)
    e = math.exp(x); return e / (1.0 + e)

def parse_policy(path):
    d = {}
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#"): continue
        k, v = line.split("=", 1); d[k] = float(v)
    w = [d[f"w{i}"] for i in range(16)]
    return d, w

def rows_by_i(obj):
    return {r["i"]: r for r in obj["rows"]}

def replay_rows(static_small, static_large, load_est):
    S = rows_by_i(static_small); L = rows_by_i(static_large)
    idxs = sorted(S)
    def mk(seq):
        rows = []; prev = None
        for idx, mi in zip(idxs, seq):
            sr = S[idx] if mi == 0 else L[idx]
            load_ms = 0.0 if prev == mi else load_est[mi]; prev = mi
            rows.append({"i": idx, "correct": sr["correct"], "family": sr["family"],
                         "item_index": sr["item_index"], "split": sr["split"],
                         "admitted": True, "e2e_ms": sr["wall_ms"] + load_ms,
                         "selected_model_index": mi})
        return rows
    rng = random.Random(0x50344834)
    rand_seq = [rng.randint(0, 1) for _ in idxs]
    uniform_seq = [idx % 2 for idx in idxs]
    oracle_seq = []
    for idx in idxs:
        if S[idx]["correct"]: oracle_seq.append(0)
        elif L[idx]["correct"]: oracle_seq.append(1)
        else: oracle_seq.append(0)
    return {"uniform": mk(uniform_seq), "random": mk(rand_seq), "oracle": mk(oracle_seq)}

def replay_budget(obj_rows, budget):
    rows = sorted(obj_rows, key=lambda r: r["i"])
    cum = 0.0; correct = 0; admitted = 0
    for r in rows:
        if not r.get("admitted", True): continue
        e = float(r["e2e_ms"])
        if cum + e > budget: continue
        cum += e; admitted += 1
        if r["correct"]: correct += 1
    n = len(rows)
    return {"tasks": n, "admitted": admitted, "refused": n - admitted,
            "correct": correct, "accuracy": correct / n if n else 0.0,
            "admission_failure_rate": (n - admitted) / n if n else 1.0,
            "actual_executed_e2e_ms": cum}

def validate(receipt, j, check_raw=True):
    # 1. payload hash + tamper verdict
    body = {k: v for k, v in receipt.items() if k not in ("payload_sha256", "tamper_verification")}
    recomputed = rec_hash(body)
    j.check("payload_sha256_recomputed", recomputed == receipt.get("payload_sha256"),
            f"{recomputed} vs {receipt.get('payload_sha256')}")
    tv = receipt.get("tamper_verification", {})
    j.check("tamper_verification_verdict",
            str(tv.get("verdict", "")).startswith("PASS:clean-matches-mutant-detected"), tv.get("verdict"))
    j.check("tamper_mutant_differs",
            tv.get("mutant_payload_sha256") and tv.get("mutant_payload_sha256") != receipt.get("payload_sha256"))
    # 2. files
    files = receipt.get("files", []); fh = receipt.get("file_hashes", {})
    j.check("files_nonempty", len(files) >= 25, len(files))
    ok_files = True
    for item in files:
        p = resolve_path(item["path"])
        if p is None:
            j.check(f"file_exists:{item['path']}", False, "missing"); ok_files = False; continue
        h = sha256_file(p)
        if h != item["sha256"] or fh.get(item["path"]) != h:
            j.check(f"file_hash:{item['path']}", False, f"disk={h} receipt={item['sha256']}")
            ok_files = False
    j.check("all_listed_files_hash_match", ok_files)
    j.check("file_hashes_match_files_list",
            len(fh) >= len(files) and all(fh.get(i["path"]) == i["sha256"] for i in files))
    # 3. prereg + addendum + policy freeze
    prereg = receipt.get("preregistration", {})
    pr_path = resolve_path("PREREGISTRATION.md")
    j.check("preregistration_file_exists", pr_path is not None)
    if pr_path:
        j.check("preregistration_hash_match", sha256_file(pr_path) == prereg.get("sha256"))
    add_path = resolve_path("PREREGISTRATION_ADDENDUM.md")
    j.check("addendum_file_exists", add_path is not None)
    cal = receipt.get("live_benchmark", {}).get("calibration", {})
    j.check("policy_tsv_hash_match_calibration",
            sha256_file(f"{LANE}/data/policy_p2h5.tsv") == cal.get("policy_sha256"))
    add_cal = receipt.get("live_benchmark", {}).get("analysis", {}).get("calibration_addendum", {})
    if add_path:
        j.check("addendum_hash_match_analysis",
                sha256_file(add_path) == add_cal.get("preregistration_addendum_sha256"))
    if add_cal.get("cost_calibration"):
        cc = add_cal["cost_calibration"]
        j.check("cost_policy_tsv_hash_match",
                sha256_file(f"{LANE}/data/policy_p2h5_cost.tsv") == cc.get("policy_cost_sha256"))
    # 4. before/after and unchanged
    ba = receipt.get("before_after", {})
    for rel_key, bak_rel, after_rel in [
        ("model_router_cpp", "backups/model_router.cpp.bak", "src/control/model_router.cpp"),
        ("seam_header", "backups/homeostatic_router_seam.hpp.bak", "include/cyber/homeostatic_router_seam.hpp"),
        ("test_seam", "backups/test_homeostatic_router_seam.cpp.bak", "tests/test_homeostatic_router_seam.cpp"),
    ]:
        bak = resolve_path(bak_rel); aft = resolve_path(after_rel)
        j.check(f"backup_exists:{rel_key}", bak is not None)
        if bak and aft:
            j.check(f"before_hash_match:{rel_key}",
                    sha256_file(bak) == ba.get(f"before_{rel_key}_sha256"))
            j.check(f"after_hash_match:{rel_key}",
                    sha256_file(aft) == ba.get(f"after_{rel_key}_sha256"))
    mr = resolve_path("src/control/model_router.cpp")
    if mr:
        txt = open(mr).read()
        j.check("model_router_hook_present",
                "homeostatic_router_seam.hpp" in txt and "homeostatic::env_enabled" in txt and
                "prompt_features" in txt)
    mrh = resolve_path("include/cyber/model_router.hpp")
    if mrh:
        j.check("route_request_trusted_features_field",
                "prompt_features" in open(mrh).read() and "remaining_time_budget_ms" in open(mrh).read())
    seam = receipt.get("production_seam", {})
    sh_path = resolve_path("include/cyber/homeostatic_router_seam.hpp")
    j.check("seam_header_exists", sh_path is not None)
    if sh_path:
        stxt = open(sh_path).read()
        j.check("seam_env_default_off_literal",
                "CYBER_HOMEOSTATIC_ROUTER" in stxt and "OK:seam-disabled-identity" in stxt and
                "route_from_env" in stxt)
        for tok in ("@policy|", "@model|", "feature_policy_enabled", "quality_margin",
                    "dwell_gated", "budget_gated", "NODATA:homeostatic-budget-exhausted"):
            j.check(f"seam_feature_token:{tok}", tok in stxt)
    for rel, h in ba.get("existing_receipts_unchanged", {}).items():
        p = os.path.join(REPO_HARNESS, rel) if not os.path.isabs(rel) else rel
        j.check(f"existing_receipt_unchanged:{rel}", os.path.exists(p) and sha256_file(p) == h)
    # 5. raw live data + summaries
    analysis = receipt.get("live_benchmark", {}).get("analysis", {})
    j.check("analysis_schema", analysis.get("schema") == "cyber.nextgen_p2_homeostatic_p2h5_analysis.v1")
    summaries = analysis.get("summaries_live", {})
    raw_hashes = analysis.get("raw_row_files_sha256", {})
    raw_objs = {}
    if check_raw:
        for arm, s in summaries.items():
            if s.get("source") != "live":
                continue
            p = f"{LANE}/data/r0_live_{arm}.json"
            if not os.path.exists(p):
                j.check(f"raw_exists:{arm}", False, p); continue
            raw_objs[arm] = load_json(p)
            j.check(f"raw_hash:{arm}", sha256_file(p) == raw_hashes.get(arm))
            rows = raw_objs[arm]["rows"]
            j.check(f"raw_rows:{arm}", len(rows) == 64)
            j.check(f"raw_splits:{arm}",
                    sum(1 for r in rows if r["split"] == "dev") == 32 and
                    sum(1 for r in rows if r["split"] == "confirm") == 32)
            j.check(f"raw_long_count:{arm}", sum(1 for r in rows if r["long_prompt"]) == 16)
            j.check(f"raw_families:{arm}", len({r["family"] for r in rows}) == 4)
            j.check(f"raw_verify:{arm}", raw_objs[arm].get("verify_failures") == 0)
            if raw_objs[arm].get("adapter_used"):
                j.check(f"raw_stats_verify:{arm}", raw_objs[arm].get("stats_verify_ok") is True)
            correct = sum(1 for r in rows if r["correct"])
            admitted = sum(1 for r in rows if r["admitted"])
            dev = [r for r in rows if r["split"] == "dev"]
            conf = [r for r in rows if r["split"] == "confirm"]
            j.check(f"summary_acc:{arm}", approx(s.get("accuracy"), correct / 64))
            j.check(f"summary_correct:{arm}", s.get("correct") == correct)
            j.check(f"summary_admitted:{arm}", s.get("admitted") == admitted)
            j.check(f"summary_dev_acc:{arm}", approx(s.get("dev", {}).get("accuracy"),
                                                     sum(1 for r in dev if r["correct"]) / 32))
            j.check(f"summary_confirm_acc:{arm}", approx(s.get("confirm", {}).get("accuracy"),
                                                         sum(1 for r in conf if r["correct"]) / 32))
            j.check(f"summary_switches:{arm}", s.get("switches") == raw_objs[arm].get("switches"))
            j.check(f"summary_loads:{arm}", s.get("model_loads") == raw_objs[arm].get("model_loads"))
            j.check(f"summary_e2e:{arm}", approx(s.get("total_e2e_ms"), raw_objs[arm].get("total_e2e_ms"), 1e-3))
        j.check("primary_live_raw_present", "feature" in raw_objs and "adaptive" in raw_objs)
        # 6. calibration + feature selection rule recomputation
        if os.path.exists(DRIVER) and "static_small" in raw_objs and "static_large" in raw_objs:
            bank = parse_bank(open(DRIVER).read())
            j.check("bank_parsed_64", len(bank) == 64, len(bank))
            pol, w = parse_policy(f"{LANE}/data/policy_p2h5.tsv")
            j.check("calibration_dev_rows_32", cal.get("dev_rows_used") == 32 and
                    cal.get("confirm_rows_read") == 0 and cal.get("dev_used_only") is True)
            j.check("calibration_bias_weights_match_policy",
                    approx(cal.get("bias"), pol["bias"], 1e-9) and
                    all(approx(cal.get("weights", [None]*16)[k], w[k], 1e-9) for k in range(16)))
            # recompute DEV calibration metrics from raw matrix + weights + margins
            S = {r["i"]: r for r in raw_objs["static_small"]["rows"]}
            L = {r["i"]: r for r in raw_objs["static_large"]["rows"]}
            dev_i = [r["i"] for r in raw_objs["static_small"]["rows"] if r["split"] == "dev"]
            def sc(q):
                f = extract_features(bank[(q[1], q[2])]["prompt"]) if False else None
                return None
            # map i -> metadata via static rows
            meta = {r["i"]: r for r in raw_objs["static_small"]["rows"]}
            def p_for(i):
                r = meta[i]; q = bank[(r["family_index"], r["item_index"])]
                f = extract_features(q["prompt"])
                return sigmoid(pol["bias"] + sum(w[k] * f[k] for k in range(16)))
            def dev_eval_feature(tau):
                corr = esc = 0
                for i in dev_i:
                    use_l = p_for(i) >= tau
                    corr += bool((L[i]["correct"] if use_l else S[i]["correct"]))
                    esc += use_l
                return corr, esc
            def dev_eval_probe(tau):
                corr = esc = 0
                for i in dev_i:
                    m = abs(float(S[i]["logprob_a"]) - float(S[i]["logprob_b"]))
                    use_l = m < tau
                    corr += bool((L[i]["correct"] if use_l else S[i]["correct"]))
                    esc += use_l
                return corr, esc
            tf = cal.get("tau_feature"); tp = cal.get("tau_probe")
            c_f, e_f = dev_eval_feature(tf)
            c_p, e_p = dev_eval_probe(tp)
            j.check("calibration_feature_dev_recomputed",
                    c_f == cal.get("feature_dev", {}).get("correct") and
                    e_f == cal.get("feature_dev", {}).get("escalations"))
            j.check("calibration_probe_dev_recomputed",
                    c_p == cal.get("probe_dev", {}).get("correct") and
                    e_p == cal.get("probe_dev", {}).get("escalations"))
            # per-dev-row p recompute + no confirm rows in calibration artifact
            per = cal.get("per_dev_rows", [])
            j.check("calibration_per_rows_dev_only",
                    len(per) == 32 and all(r["item_index"] <= 7 for r in per))
            ok_p = True
            for r in per:
                if not approx(r.get("p"), p_for(r["i"]), 1e-6):
                    ok_p = False
            j.check("calibration_per_row_scores_recomputed", ok_p)
            # verify live policy row selection rule against policy file & features
            for arm in ("feature", "feature_cost"):
                if arm not in raw_objs: continue
                polp = f"{LANE}/data/policy_p2h5.tsv" if arm == "feature" else f"{LANE}/data/policy_p2h5_cost.tsv"
                pp, ww = parse_policy(polp)
                tau = pp["tau_feature"]
                rows = raw_objs[arm]["rows"]
                ok_sel = True; ok_sc = True
                for r in rows:
                    q = bank[(r["family_index"], r["item_index"])]
                    f = extract_features(q["prompt"])
                    ps = sigmoid(pp["bias"] + sum(ww[k] * f[k] for k in range(16)))
                    if not approx(r.get("feature_score"), ps, 1e-6): ok_sc = False
                    use_l = ps >= tau
                    if not (r.get("budget_gated") or r.get("dwell_gated")):
                        if bool(r["selected_model_index"] == 1) != bool(use_l): ok_sel = False
                j.check(f"feature_policy_scores_recomputed:{arm}", ok_sc)
                j.check(f"feature_policy_rule_matches_rows:{arm}", ok_sel)
            for arm in ("probe", "probe_cost", "hybrid", "hybrid_cost"):
                if arm not in raw_objs: continue
                polp = f"{LANE}/data/policy_p2h5.tsv" if arm in ("probe", "hybrid") else f"{LANE}/data/policy_p2h5_cost.tsv"
                pp, ww = parse_policy(polp)
                ok_rule = True
                for r in raw_objs[arm]["rows"]:
                    if arm.startswith("probe"):
                        if r["probe_ran"]:
                            esc = float(r["probe_margin"]) < pp["tau_probe"]
                            if bool(r["selected_model_index"] == 1) != bool(esc): ok_rule = False
                    else:
                        q = bank[(r["family_index"], r["item_index"])]
                        f = extract_features(q["prompt"])
                        ps = sigmoid(pp["bias"] + sum(ww[k] * f[k] for k in range(16)))
                        if ps >= pp["tau_hybrid_direct"]:
                            if r["probe_ran"] or r["selected_model_index"] != 1: ok_rule = False
                        else:
                            if not r["probe_ran"]: ok_rule = False; continue
                            esc = float(r["probe_margin"]) < pp["tau_hybrid_probe"]
                            if bool(r["selected_model_index"] == 1) != bool(esc): ok_rule = False
                j.check(f"policy_rule_matches_rows:{arm}", ok_rule)
            # cost calibration constraint recompute
            cc = add_cal.get("cost_calibration")
            if cc:
                tfc = cc["tau_feature_cost"]; tpc = cc["tau_probe_cost"]
                cf_c, ef_c = dev_eval_feature(tfc); cp_c, ep_c = dev_eval_probe(tpc)
                j.check("cost_calibration_constraint_le_16",
                        ef_c <= 16 and ep_c <= 16, f"{ef_c},{ep_c}")
                j.check("cost_calibration_feature_metrics",
                        cf_c == cc["feature_dev"][0] and ef_c == cc["feature_dev"][1])
                j.check("cost_calibration_probe_metrics",
                        cp_c == cc["probe_dev"][0] and ep_c == cc["probe_dev"][1])
        # static_best_dev map derived from new DEV rows
        if "static_small" in raw_objs and "static_large" in raw_objs:
            S = {r["i"]: r for r in raw_objs["static_small"]["rows"]}
            L = {r["i"]: r for r in raw_objs["static_large"]["rows"]}
            derived = []
            for fi, fam in enumerate(FAMILIES):
                keys = [i for i, r in S.items() if r["family"] == fam and r["split"] == "dev"]
                cs = sum(1 for i in keys if S[i]["correct"])
                cl = sum(1 for i in keys if L[i]["correct"])
                derived.append(1 if cl > cs else 0)
            sbm = receipt.get("live_benchmark", {}).get("static_best_dev_map", {})
            j.check("static_best_dev_map_derived", sbm.get("map") == derived, f"{sbm.get('map')} vs {derived}")
            if "static_best_dev" in raw_objs:
                j.check("static_best_dev_map_matches_driver", raw_objs["static_best_dev"].get("map") == derived)
            # replay reconstructed rows for random/uniform/oracle
            load_est = analysis.get("replay_load_est_ms", {})
            le = {0: float(load_est.get("stories15m_q4_0", 0.0)), 1: float(load_est.get("lfm25_q8_0", 0.0))}
            rep_rows = replay_rows(raw_objs["static_small"], raw_objs["static_large"], le)
            # oracle recompute vs summaries_replay
            orows = rep_rows["oracle"]
            o_acc = sum(1 for r in orows if r["correct"]) / len(orows)
            os_ = analysis.get("summaries_replay", {}).get("oracle", {})
            j.check("oracle_accuracy_recomputed", approx(os_.get("accuracy"), o_acc))
            for name in ("uniform", "random"):
                r_acc = sum(1 for r in rep_rows[name] if r["correct"]) / len(rep_rows[name])
                rs = analysis.get("summaries_replay", {}).get(name, {})
                j.check(f"replay_{name}_accuracy_recomputed", approx(rs.get("accuracy"), r_acc))
            # paired stats recompute for feature & adaptive vs controls
            def rows_for(name):
                if name in raw_objs:
                    return {r["i"]: r for r in raw_objs[name]["rows"]}
                if name == "static_best_dev":
                    p = f"{LANE}/data/r0_live_static_best_dev.json"
                    if os.path.exists(p):
                        o = load_json(p); return {r["i"]: r for r in o["rows"]}
                    # deterministic replay from DEV-derived map
                    Sall = {r["i"]: r for r in raw_objs["static_small"]["rows"]}
                    Lall = {r["i"]: r for r in raw_objs["static_large"]["rows"]}
                    mp = receipt.get("live_benchmark", {}).get("static_best_dev_map", {}).get("map")
                    out = {}
                    for i in sorted(Sall):
                        mi = mp[FAMILIES.index(Sall[i]["family"])] if mp else 0
                        out[i] = Sall[i] if mi == 0 else Lall[i]
                    return out
                return {r["i"]: r for r in rep_rows[name]}
            if "feature" in raw_objs:
                for tag, primary in [("paired_feature_vs_controls_holm5", "feature"),
                                     ("paired_adaptive_vs_controls_holm5", "adaptive")]:
                    if primary not in raw_objs: continue
                    pv = []; repd = analysis.get(tag, {})
                    for ctrl in NONEXEMPT_CONTROLS:
                        st = paired(rows_for(ctrl), rows_for(primary))
                        rep = repd.get(ctrl, {})
                        j.check(f"{tag}:p:{ctrl}",
                                approx(rep.get("mcnemar_exact_p_two_sided"), st["mcnemar_exact_p_two_sided"], 1e-12))
                        j.check(f"{tag}:delta:{ctrl}",
                                approx(rep.get("delta_primary_minus_compare"), st["delta_primary_minus_compare"], 1e-12))
                        j.check(f"{tag}:ci:{ctrl}",
                                approx(rep.get("ci95_lo"), st["ci95_lo"], 1e-12) and
                                approx(rep.get("ci95_hi"), st["ci95_hi"], 1e-12))
                        pv.append(st["mcnemar_exact_p_two_sided"])
                    adj = holm(pv)
                    for ctrl, pa in zip(NONEXEMPT_CONTROLS, adj):
                        j.check(f"{tag}:holm:{ctrl}",
                                approx(repd.get(ctrl, {}).get("holm_p_two_sided_family5"), pa, 1e-12))
            # budget replay spot check
            for arm in ("feature", "static_large", "adaptive", "probe_cost"):
                if arm not in raw_objs: continue
                rep = analysis.get("budget_replay_sweep", {}).get(arm, {}).get("90000", {})
                if not rep:
                    rep = analysis.get("budget_replay_sweep", {}).get(arm, {}).get("90000ms", {})
                rp = replay_budget(raw_objs[arm]["rows"], 90000)
                j.check(f"budget90_replay_acc:{arm}", approx(rep.get("accuracy"), rp["accuracy"], 1e-9))
                j.check(f"budget90_replay_adm:{arm}", rep.get("admitted") == rp["admitted"])
        # R1 constrained live
        r1 = analysis.get("r1_constrained_live", {})
        r1_hashes = analysis.get("r1_row_files_sha256", {})
        for arm, s in r1.items():
            p = f"{LANE}/data/r1_live_{arm}.json"
            j.check(f"r1_exists:{arm}", os.path.exists(p))
            if os.path.exists(p):
                o = load_json(p)
                j.check(f"r1_hash:{arm}", r1_hashes.get(arm) == sha256_file(p))
                rows = o["rows"]
                j.check(f"r1_rows:{arm}", len(rows) == 64)
                j.check(f"r1_verify:{arm}", o.get("verify_failures") == 0)
                j.check(f"r1_acc:{arm}", approx(s.get("accuracy"), o["accuracy"], 1e-9))
                j.check(f"r1_admfail:{arm}", approx(s.get("admission_failure_rate"), o["admission_failure_rate"], 1e-9))
        if "feature" in r1 and "static_large" in r1:
            h3 = r1["feature"]["admission_failure_rate"] < r1["static_large"]["admission_failure_rate"]
            j.check("hypothesis_H3_recompute",
                    analysis.get("hypotheses", {}).get("H3_constrained_admission", {}).get("pass") == bool(h3))
        # determinism
        det = analysis.get("determinism", {})
        p1, p2 = f"{LANE}/data/det_feature_dev_run1.json", f"{LANE}/data/det_feature_dev_run2.json"
        j.check("det_files_exist", os.path.exists(p1) and os.path.exists(p2))
        if os.path.exists(p1) and os.path.exists(p2):
            a = rows_by_i(load_json(p1)); b = rows_by_i(load_json(p2))
            mism = 0
            for i in sorted(set(a) | set(b)):
                if i not in a or i not in b:
                    mism += 1; continue
                for f in ("admitted", "correct", "chosen_candidate", "selected_model_index",
                          "selected_model_id", "feature_score", "escalated", "probe_margin",
                          "decision_sha256"):
                    va, vb = a[i].get(f), b[i].get(f)
                    if isinstance(va, float) or isinstance(vb, float):
                        if va is None or vb is None or abs(float(va) - float(vb)) > 1e-7: mism += 1
                    elif va != vb: mism += 1
                for f in ("logprob_a", "logprob_b"):
                    va, vb = a[i].get(f), b[i].get(f)
                    if va is None or vb is None or abs(float(va) - float(vb)) > 1e-7: mism += 1
            j.check("determinism_recomputed", mism == 0 and det.get("ok") is True and
                    det.get("mismatch_count") == 0, f"mism={mism}")
        # hypotheses recompute
        hyp = analysis.get("hypotheses", {})
        if "feature" in summaries and "adaptive" in summaries and "static_best_dev" in summaries:
            h1 = (summaries["feature"]["accuracy"] >= summaries["static_best_dev"]["accuracy"] - 0.01 and
                  summaries["feature"]["accuracy"] > summaries["adaptive"]["accuracy"])
            j.check("hypothesis_H1_recompute", hyp.get("H1_accuracy", {}).get("pass") == bool(h1))
            h2 = (summaries["feature"]["mean_e2e_ms"] <= 0.5 * summaries["static_large"]["mean_e2e_ms"] and
                  summaries["feature"]["mean_e2e_ms"] <= summaries["adaptive"]["mean_e2e_ms"])
            j.check("hypothesis_H2_recompute", hyp.get("H2_latency", {}).get("pass") == bool(h2))
            h5 = summaries["feature"]["switches"] <= summaries["adaptive"]["switches"]
            j.check("hypothesis_H5_recompute", hyp.get("H5_thrash", {}).get("pass") == bool(h5))
            verify_total = sum(int(v.get("verify_failures", 0) or 0) for v in summaries.values() if v.get("source") == "live")
            h4 = verify_total == 0 and det.get("ok") is True
            j.check("hypothesis_H4_recompute", hyp.get("H4_integrity", {}).get("pass") == bool(h4))
        # H6/H8 recompute
        for key, arms in [("H6_escalation_frontier", ["feature", "probe", "hybrid", "hybrid_dwell"]),
                          ("H8_cost_constrained_frontier", ["feature_cost", "probe_cost", "hybrid_cost"])]:
            rep = hyp.get(key, {})
            calc_pass = False; ok_arms = True
            for a in arms:
                if a not in summaries: continue
                acc_ok = summaries[a]["accuracy"] >= summaries["static_best_dev"]["accuracy"] - 0.01 if key.startswith("H6") else summaries[a]["accuracy"] > summaries["adaptive"]["accuracy"]
                lat_ok = (summaries[a]["mean_e2e_ms"] < summaries["static_large"]["mean_e2e_ms"]
                          if key.startswith("H6") else summaries[a]["mean_e2e_ms"] <= 0.5 * summaries["static_large"]["mean_e2e_ms"])
                adm = None
                if a in r1: adm = r1[a].get("admission_failure_rate")
                elif f"replay_{a}" in analysis.get("r1_replay_rows", {}):
                    adm = analysis["r1_replay_rows"][f"replay_{a}"].get("admission_failure_rate")
                adm_ok = adm is not None and adm <= 0.05
                arm_pass = bool(acc_ok and lat_ok and adm_ok)
                calc_pass = calc_pass or arm_pass
                entry = rep.get("per_arm", {}).get(a)
                if entry and entry.get("pass") != arm_pass: ok_arms = False
            j.check(f"hypothesis_{key}_recompute", rep.get("pass") == bool(calc_pass) and ok_arms)
        # H7 from seam logs
        seam_hdr = open(resolve_path("include/cyber/homeostatic_router_seam.hpp")).read() if resolve_path("include/cyber/homeostatic_router_seam.hpp") else ""
        seam_log = f"{LANE}/data/test_homeostatic_router_seam.log"
        mr_ok = os.path.exists(f"{LANE}/data/model_router_compile.log") and os.path.getsize(f"{LANE}/data/model_router_compile.log") == 0
        seam_ok = os.path.exists(seam_log) and "passed=68 failed=0" in open(seam_log).read()
        h7 = bool(seam_ok and mr_ok and "@policy|" in seam_hdr and "@model|" in seam_hdr and "quality_margin" in seam_hdr)
        j.check("hypothesis_H7_recompute", hyp.get("H7_production_seam", {}).get("pass") == h7)
        # profile rows sanity
        for pr in analysis.get("profile_derived_local_rows", []):
            j.check(f"profile_ratio:{pr.get('model')}",
                    approx(pr.get("ratio_pred_over_live"),
                           pr["profile_pred_inference_ms_per_prompt"] / pr["live_mean_wall_ms"], 1e-6))
        # limits
        lim = receipt.get("limits_and_nodata", [])
        j.check("limits_nonempty", isinstance(lim, list) and len(lim) >= 5)
        # tests
        tests = receipt.get("tests", {})
        j.check("seam_test_reported_68",
                tests.get("seam_cutwire", {}).get("passed") == 68 and
                tests.get("seam_cutwire", {}).get("failed") == 0)
        st_log = resolve_path("data/test_homeostatic_router_seam.log")
        if st_log:
            j.check("seam_test_log_68_0", "passed=68 failed=0" in open(st_log).read())
        as_log = resolve_path("data/test_homeostatic_router_seam_asan.log")
        if as_log:
            j.check("seam_test_asan_log_68_0", "passed=68 failed=0" in open(as_log).read())
        j.check("model_router_compile_rc0", mr_ok)
    return j


def tamper_test(receipt):
    body = {k: v for k, v in receipt.items() if k not in ("payload_sha256", "tamper_verification")}
    m1 = copy.deepcopy(receipt)
    m1["live_benchmark"]["analysis"]["summaries_live"]["feature"]["accuracy"] += 0.10
    j1 = Judge(); validate(m1, j1, check_raw=False)
    det1 = any((not c["ok"]) and c["name"] == "payload_sha256_recomputed" for c in j1.checks)
    m2 = copy.deepcopy(body)
    m2["live_benchmark"]["analysis"]["summaries_live"]["feature"]["accuracy"] += 0.10
    m2["payload_sha256"] = rec_hash(m2)
    j2 = Judge(); validate(m2, j2, check_raw=True)
    det2 = any((not c["ok"]) and c["name"].startswith("summary_acc:feature") for c in j2.checks)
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
                json.dump({"tamper_check": ok, **detail}, f, indent=1, sort_keys=True); f.write("\n")
        return 0 if ok else 1
    j = Judge()
    validate(receipt, j, check_raw=True)
    clean = j.ok(); failed = j.failed()
    out = {"receipt": args.receipt, "checks_total": len(j.checks),
           "checks_passed": sum(1 for c in j.checks if c["ok"]),
           "checks_failed": len(failed), "ok": clean,
           "failures": failed[:30], "checks": j.checks}
    if args.out:
        with open(args.out, "w") as f:
            json.dump(out, f, indent=1, sort_keys=True); f.write("\n")
    print(f"JUDGE checks={len(j.checks)} passed={out['checks_passed']} failed={len(failed)} ok={clean}")
    for c in failed[:15]:
        print("FAIL", c["name"], c["detail"])
    return 0 if clean else 1

if __name__ == "__main__":
    sys.exit(main())
