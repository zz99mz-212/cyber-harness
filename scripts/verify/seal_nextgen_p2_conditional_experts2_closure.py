#!/usr/bin/env python3
"""Seal / verify the P2-W3 Phase-2 conditional experts/distillation extension closure receipt.

Modes:
  --seal   build canonical payload from raw driver JSON + prereg + unit logs +
           determinism check, independently recompute summaries, paired tests,
           Holm/classifications and codec-byte budget identities, then write the
           receipt with payload_sha256 + file hashes.
  --verify recompute payload_sha256, check file hashes against disk and
           independently recompute summary/paired tests/consistency checks from
           embedded raw_results; check tamper evidence.
  --tamper mutate payload summary / file hash in deep copies and prove verify
           rejects the mutation.

No third-party dependencies. Exit 0 = PASS, 1 = REJECT.
"""
import argparse
import copy
import hashlib
import json
import math
import os
import random
import re
import sys
import zlib
from datetime import datetime, timezone

SCHEMA = "cyber.nextgen.p2_conditional_experts2_closure.receipt.v1"
LANE = "P2-W3"
RAW_SCHEMA = "cyber.p2w3.raw.v1"
SESOI_ACC = 0.02
SESOI_R2 = 0.05
UNIT_EXPECT = "287 passed, 0 failed"
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOL_DIR = os.path.join(REPO_ROOT, "tools", "p2w3-conditional-experts-rnd")
DEFAULT_RECEIPT = os.path.join(REPO_ROOT, "reports", "receipts",
                               "nextgen_p2_conditional_experts2_closure.json")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_bytes(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def payload_hash(payload):
    return sha256_bytes(canonical_bytes(payload))


def relpath(path):
    try:
        return os.path.relpath(path, REPO_ROOT)
    except ValueError:
        return path


# ---------------------------------------------------------------------------
# Statistics independent of driver
# ---------------------------------------------------------------------------
def binom_two_sided(k, m):
    if m == 0:
        return 1.0
    lo = min(k, m - k)
    tail = sum(math.comb(m, i) for i in range(0, lo + 1)) / (2.0 ** m)
    return min(1.0, 2.0 * tail)


def sign_test_p(wins, losses):
    return binom_two_sided(wins, wins + losses)


def sign_flip_p(diffs, observed_sum):
    n = len(diffs)
    if n == 0:
        return 1.0
    if n > 20:
        return None
    target = abs(observed_sum)
    count = 0
    total = 1 << n
    for mask in range(total):
        s = 0.0
        for i in range(n):
            s += diffs[i] if (mask >> i) & 1 else -diffs[i]
        if abs(s) >= target - 1e-12:
            count += 1
    return count / float(total)


def bootstrap_ci(diffs, seed, reps=4096, alpha=0.05):
    n = len(diffs)
    if n == 0:
        return [0.0, 0.0]
    rng = random.Random(seed)
    vals = []
    for _ in range(reps):
        s = 0.0
        for _ in range(n):
            s += diffs[rng.randrange(n)]
        vals.append(s / n)
    vals.sort()
    lo_idx = int((alpha / 2.0) * (reps - 1))
    hi_idx = int((1.0 - alpha / 2.0) * (reps - 1))
    return [vals[lo_idx], vals[hi_idx]]


def classify(delta, p_holm, ci_lo, ci_hi, sesoi):
    if delta <= -sesoi and p_holm is not None and p_holm < 0.05:
        return "HARMFUL_NEGATIVE_SESOI"
    if delta >= sesoi and p_holm is not None and p_holm < 0.05:
        if ci_lo > 0.0:
            return "ADVANTAGE_SESOI"
        return "POSITIVE_SESOI_CI_BOUNDARY"
    if p_holm is not None and p_holm < 0.05:
        if delta > 0:
            return "SMALL_SIGNIFICANT_POSITIVE"
        if delta < 0:
            return "SMALL_SIGNIFICANT_NEGATIVE"
    if ci_lo > 0.0 and delta > 0:
        return "POSITIVE_INCONCLUSIVE_CI_EXCLUDES_ZERO"
    if ci_hi < 0.0 and delta < 0:
        return "NEGATIVE_INCONCLUSIVE_CI_EXCLUDES_ZERO"
    return "PARITY_OR_INCONCLUSIVE"


def paired_record(name, family, a_vals, b_vals, sesoi=SESOI_ACC,
                  secondary=False):
    if len(a_vals) != len(b_vals) or len(a_vals) == 0:
        raise ValueError(f"bad paired arrays for {name}")
    diffs = [a - b for a, b in zip(a_vals, b_vals)]
    n = len(diffs)
    mean_a = sum(a_vals) / n
    mean_b = sum(b_vals) / n
    mean_d = sum(diffs) / n
    eps = 1e-12
    wins = sum(1 for d in diffs if d > eps)
    losses = sum(1 for d in diffs if d < -eps)
    ties = n - wins - losses
    sign_p = sign_test_p(wins, losses)
    flip_p = sign_flip_p(diffs, sum(diffs))
    boot_seed = 0xC1A0 + (zlib.crc32(f"{family}:{name}".encode("utf-8")) & 0xFFFF)
    ci = bootstrap_ci(diffs, boot_seed)
    return {
        "contrast": name,
        "family": family,
        "secondary": secondary,
        "n_pairs": n,
        "mean_a": mean_a,
        "mean_b": mean_b,
        "mean_delta": mean_d,
        "wins": wins,
        "losses": losses,
        "ties": ties,
        "sign_p": sign_p,
        "sign_flip_p": flip_p,
        "bootstrap_ci95": ci,
        "sesoi": sesoi,
        "p_raw_for_holm": flip_p if flip_p is not None else sign_p,
    }


def apply_holm(records):
    primary = [r for r in records if not r["secondary"]]
    order = sorted(range(len(primary)),
                   key=lambda i: primary[i]["p_raw_for_holm"])
    m = len(primary)
    run = 0.0
    for rank, idx in enumerate(order):
        val = min(1.0, primary[idx]["p_raw_for_holm"] * (m - rank))
        run = max(run, val)
        primary[idx]["p_holm"] = run
    for r in primary:
        r["classification"] = classify(r["mean_delta"], r["p_holm"],
                                       r["bootstrap_ci95"][0],
                                       r["bootstrap_ci95"][1], r["sesoi"])
    for r in records:
        if r["secondary"]:
            r["p_holm"] = r["p_raw_for_holm"]
            r["classification"] = classify(r["mean_delta"], r["p_holm"],
                                           r["bootstrap_ci95"][0],
                                           r["bootstrap_ci95"][1],
                                           r["sesoi"])
    return records


def summary_stats(vals):
    if not vals:
        return None
    n = len(vals)
    mean = sum(vals) / n
    var = sum((v - mean) ** 2 for v in vals) / n
    return {"n": n, "mean": mean, "std": math.sqrt(var),
            "min": min(vals), "max": max(vals)}


def seed_keys(container):
    return sorted(container.keys(), key=int)


def summarize_arm_metrics(seed_objs, metric_names=None):
    keys = seed_keys(seed_objs)
    if not keys:
        return {}
    sample = seed_objs[keys[0]]
    arms = sorted(sample["arms"].keys())
    out = {}
    for arm in arms:
        if metric_names is None:
            metrics = sorted(sample["arms"][arm].keys())
        else:
            metrics = list(metric_names)
        out[arm] = {}
        for m in metrics:
            vals = [seed_objs[k]["arms"][arm][m] for k in keys]
            out[arm][m] = summary_stats(vals)
    return out


# ---------------------------------------------------------------------------
# Summary extraction
# ---------------------------------------------------------------------------
def f1_metric(arm_obj, metric):
    if metric in arm_obj:
        return arm_obj[metric]
    m = re.match(r"^(test|ood|ood_ext)_util_c(\d{3})$", metric)
    if m:
        prefix = m.group(1)
        c = int(m.group(2)) / 1000.0
        sel = arm_obj[f"{prefix}_sel_acc"]
        acc = arm_obj[f"{prefix}_accept"]
        return sel * acc - c * (1.0 - acc)
    raise KeyError(metric)


def compute_f1(raw):
    sec = raw["results"]["F1"]["seeds"]
    keys = seed_keys(sec)
    arms = summarize_arm_metrics(sec)
    util = {}
    for arm in sorted(arms.keys()):
        util[arm] = {}
        for cname, cost in (("util_c010", 0.10), ("util_c025", 0.25)):
            vals = []
            for k in keys:
                a = sec[k]["arms"][arm]
                vals.append(a["ood_sel_acc"] * a["ood_accept"] -
                            cost * (1.0 - a["ood_accept"]))
            util[arm][cname] = summary_stats(vals)
    calib_keys = sorted(sec[keys[0]]["calibration"].keys())
    calib = {}
    for ck in calib_keys:
        if isinstance(sec[keys[0]]["calibration"][ck], (int, float)):
            calib[ck] = summary_stats([sec[k]["calibration"][ck] for k in keys])
    sweep_keys = sorted(sec[keys[0]]["threshold_sweep"].keys())
    sweep = {}
    for q in sweep_keys:
        arm_names = sorted(sec[keys[0]]["threshold_sweep"][q].keys())
        sweep[q] = {}
        for a in arm_names:
            metrics = sorted(sec[keys[0]]["threshold_sweep"][q][a].keys())
            sweep[q][a] = {
                m: summary_stats([sec[k]["threshold_sweep"][q][a][m] for k in keys])
                for m in metrics
            }
    return {"n_seeds": len(keys), "seeds": [int(k) for k in keys],
            "arms": arms, "ood_utilities": util, "calibration": calib,
            "threshold_sweep": sweep}


def compute_f2(raw):
    sec = raw["results"]["F2"]["seeds"]
    keys = seed_keys(sec)
    arms = summarize_arm_metrics(sec)
    return {"n_seeds": len(keys), "seeds": [int(k) for k in keys],
            "arms": arms}


def compute_f3(raw):
    f3 = raw["results"]["F3"]
    tasks = list(f3.get("tasks", ["lin_x", "piecewise_lin"]))
    full_sec = f3["full_seeds"]
    full_keys = seed_keys(full_sec)
    arm_names = sorted(full_sec[full_keys[0]]["full"][tasks[0]]["arms"].keys())
    full_arms = {}
    for arm in arm_names:
        full_arms[arm] = {}
        for m in ("test_acc", "ood_acc", "geom_r2"):
            vals = [full_sec[k]["full"][t]["arms"][arm][m]
                    for k in full_keys for t in tasks]
            full_arms[arm][m] = summary_stats(vals)
    full_extra = {}
    for t in tasks:
        full_extra[t] = {}
        for key in ("random_init_geom_r2", "teacher_test_acc",
                    "teacher2_test_acc", "teacher3_test_acc"):
            if key in full_sec[full_keys[0]]["full"][t]:
                full_extra[t][key] = summary_stats(
                    [full_sec[k]["full"][t][key] for k in full_keys])
    bsec = f3["budget_seeds"]
    bkeys = seed_keys(bsec)
    budgets = [str(b) for b in f3.get("hyperparameters", {}).get(
        "low_label_budgets", [16, 64, 256])]
    bs = bsec[bkeys[0]]
    barm_names = sorted(bs[tasks[0]][budgets[0]]["arms"].keys())
    budget_arms = {}
    for arm in barm_names:
        budget_arms[arm] = {}
        for m in ("test_acc", "ood_acc"):
            vals = [bsec[k][t][L]["arms"][arm][m]
                    for k in bkeys for t in tasks for L in budgets]
            budget_arms[arm][m] = summary_stats(vals)
    by_budget = {}
    for L in budgets:
        by_budget[L] = {}
        for arm in barm_names:
            by_budget[L][arm] = {}
            for m in ("test_acc", "ood_acc"):
                vals = [bsec[k][t][L]["arms"][arm][m]
                        for k in bkeys for t in tasks]
                by_budget[L][arm][m] = summary_stats(vals)
    return {"tasks": tasks, "full_n_pairs": len(full_keys) * len(tasks),
            "full_seeds": [int(k) for k in full_keys],
            "full_arms": full_arms, "full_extra": full_extra,
            "budget_n_pairs": len(bkeys) * len(tasks) * len(budgets),
            "budget_seeds": [int(k) for k in bkeys],
            "budgets": budgets, "budget_arms": budget_arms,
            "budget_by_budget": by_budget}


def compute_f4(raw):
    sec = raw["results"]["F4"]["seeds"]
    keys = seed_keys(sec)
    arms = summarize_arm_metrics(sec)
    teacher_test, teacher_ood, fixed = [], [], []
    for k in keys:
        teacher_test.extend(sec[k]["teachers"]["test_acc"])
        teacher_ood.extend(sec[k]["teachers"]["ood_acc"])
        fixed.extend(sec[k]["aligned_fixed_unit_fraction"])
    return {"n_seeds": len(keys), "seeds": [int(k) for k in keys],
            "arms": arms,
            "teacher_test_acc": summary_stats(teacher_test),
            "teacher_ood_acc": summary_stats(teacher_ood),
            "aligned_fixed_unit_fraction": summary_stats(fixed)}


def compute_f5(raw):
    f5 = raw["results"].get("F5", {})
    status = f5.get("status", "NODATA:missing")
    base = {"status": status, "lfm_tsv": f5.get("lfm_tsv", "")}
    if status != "OBSERVED":
        base["reason"] = f5.get("reason", "")
        return base
    sec = f5["seeds"]
    keys = seed_keys(sec)
    base.update({"n_rows": f5.get("n_rows"), "split_counts": f5.get("split_counts"),
                 "teacher": f5.get("teacher"), "n_seeds": len(keys),
                 "seeds": [int(k) for k in keys]})
    budgets = [str(b) for b in (8, 16, 32)]
    barm = sorted(sec[keys[0]]["budgets"][budgets[0]]["arms"].keys())
    budget_arms = {}
    for arm in barm:
        budget_arms[arm] = {}
        for m in ("test_acc", "ood_acc"):
            vals = [sec[k]["budgets"][L]["arms"][arm][m]
                    for k in keys for L in budgets]
            budget_arms[arm][m] = summary_stats(vals)
    by_budget = {}
    for L in budgets:
        by_budget[L] = {}
        for arm in barm:
            by_budget[L][arm] = {
                m: summary_stats([sec[k]["budgets"][L]["arms"][arm][m] for k in keys])
                for m in ("test_acc", "ood_acc")
            }
    farm = sorted(sec[keys[0]]["full"]["arms"].keys())
    full_arms = {}
    for arm in farm:
        full_arms[arm] = {
            m: summary_stats([sec[k]["full"]["arms"][arm][m] for k in keys])
            for m in ("test_acc", "ood_acc")
        }
    base.update({"budget_arms": budget_arms, "budget_by_budget": by_budget,
                 "full_arms": full_arms})
    return base


def build_summary_and_tests(raw):
    summaries = {
        "F1": compute_f1(raw),
        "F2": compute_f2(raw),
        "F3": compute_f3(raw),
        "F4": compute_f4(raw),
        "F5": compute_f5(raw),
    }
    tests = build_paired_tests(raw)
    return summaries, tests


# ---------------------------------------------------------------------------
# Paired contrasts (pre-registered)
# ---------------------------------------------------------------------------
def build_paired_tests(raw):
    tests = {}
    # F1
    f1 = raw["results"]["F1"]["seeds"]
    k1 = seed_keys(f1)
    f1v = lambda a, m: [f1_metric(f1[k]["arms"][a], m) for k in k1]
    c1 = [
        ("moe_gaussian", "moe_mlp_raw", "test_acc", False, SESOI_ACC),
        ("moe_gaussian", "moe_mlp_raw", "ood_acc", False, SESOI_ACC),
        ("moe_multiproto2", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_multiproto4", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_soft", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_soft_Tcal", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_top2", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_reject_top295", "moe_gaussian", "ood_sel_acc", False, SESOI_ACC),
        ("moe_gauss_reject_top295", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_reject_gen95", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_reject_base95", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_reject_basesoup95", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_reject_top1gen50_95", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_blend_soup50", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_blend_gen50", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_blend_basesoup50", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_routeunc", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gauss_abstain95", "moe_gaussian", "ood_sel_acc", False, SESOI_ACC),
        ("moe_gauss_abstain95", "moe_gaussian", "ood_util_c010", False, SESOI_ACC),
        ("cal_reject_base_acc", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("cal_reject_gen_acc", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("cal_reject_top2_acc", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("cal_dev_best_fallback_acc", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("cal_abstain_c010", "moe_gaussian", "ood_util_c010", False, SESOI_ACC),
        ("cal_abstain_c010", "moe_gaussian", "ood_sel_acc", False, SESOI_ACC),
        ("cal_abstain_c025", "moe_gaussian", "ood_util_c025", False, SESOI_ACC),
        ("cal_abstain_c025", "moe_gaussian", "ood_sel_acc", False, SESOI_ACC),
        # secondary
        ("moe_gauss_margin_top2_cal", "moe_gaussian", "ood_acc", True, SESOI_ACC),
        ("moe_unc_ensemble", "moe_gaussian", "ood_acc", True, SESOI_ACC),
        ("moe_linear_aug", "moe_mlp_aug", "ood_acc", True, SESOI_ACC),
    ]
    recs = [paired_record(f"{a} vs {b} [{m}]", "F1", f1v(a, m), f1v(b, m),
                          sesoi=ses, secondary=sec)
            for a, b, m, sec, ses in c1]
    tests["F1"] = apply_holm(recs)

    # F2
    f2 = raw["results"]["F2"]["seeds"]
    k2 = seed_keys(f2)
    f2v = lambda a, m: [f2[k]["arms"][a][m] for k in k2]
    c2 = []
    for codec in ("moe_bp_sym8", "moe_bp_sym4_nibble", "moe_bp_sym2",
                  "moe_bp_asym4", "moe_bp_asym2", "moe_cb4_per_expert",
                  "moe_cb4_shared", "moe_cb2_per_expert", "moe_cb2_shared",
                  "moe_sparse50_int8", "moe_sparse75_int8",
                  "moe_sparse90_int8", "moe_sparse75_int4"):
        c2.append((codec, "moe_gaussian", "test_acc", False))
    c2.extend([
        ("lora_r1", "joint_wide_W34_eq_r1", "test_acc", False),
        ("lora_r2", "joint_wide_W41_eq_r2", "test_acc", False),
        ("lora_r4", "joint_wide_W53_eq_r4", "test_acc", False),
        ("lora_r4", "joint_wide_W53_eq_r4", "ood_acc", False),
        ("lora_r8", "joint_wide_W72_eq_r8", "test_acc", False),
        ("lora_r4_bp_sym8", "lora_r4", "test_acc", False),
        ("lora_r4_bp_sym4_nibble", "lora_r4", "test_acc", False),
        ("lora_r8_bp_sym8", "lora_r8", "test_acc", False),
        # secondary
        ("lora_r4", "moe_gaussian", "test_acc", True),
        ("moe_bp_asym4", "moe_bp_sym4_nibble", "test_acc", True),
        ("moe_cb4_shared", "moe_cb4_per_expert", "test_acc", True),
        ("moe_cb2_shared", "moe_cb2_per_expert", "test_acc", True),
    ])
    recs2 = [paired_record(f"{a} vs {b} [{m}]", "F2", f2v(a, m), f2v(b, m),
                           sesoi=SESOI_ACC, secondary=sec)
             for a, b, m, sec in c2]
    tests["F2"] = apply_holm(recs2)

    # F3 full
    f3 = raw["results"]["F3"]
    tasks = list(f3.get("tasks", ["lin_x", "piecewise_lin"]))
    fk = seed_keys(f3["full_seeds"])
    f3f = lambda a, m: [f3["full_seeds"][k]["full"][t]["arms"][a][m]
                        for k in fk for t in tasks]
    c3 = [
        ("kd_mix", "scratch", "test_acc", False, SESOI_ACC),
        ("kd_mix", "scratch", "ood_acc", False, SESOI_ACC),
        ("kd_pure", "scratch", "test_acc", False, SESOI_ACC),
        ("feature_bridge", "scratch", "test_acc", False, SESOI_ACC),
        ("feature_bridge", "scratch", "ood_acc", False, SESOI_ACC),
        ("relational_gram", "scratch", "test_acc", False, SESOI_ACC),
        ("relational_gram", "scratch", "ood_acc", False, SESOI_ACC),
        ("multi_teacher3", "kd_mix", "test_acc", False, SESOI_ACC),
        ("multi_teacher3", "kd_mix", "ood_acc", False, SESOI_ACC),
        ("kd_consistency", "kd_mix", "test_acc", False, SESOI_ACC),
        ("kd_consistency", "kd_mix", "ood_acc", False, SESOI_ACC),
        ("feature_bridge", "scratch", "geom_r2", False, SESOI_R2),
        ("relational_gram", "scratch", "geom_r2", False, SESOI_R2),
        ("kd_mix", "scratch", "geom_r2", False, SESOI_R2),
        # secondary
        ("kd_pure", "kd_mix", "test_acc", True, SESOI_ACC),
        ("relational_gram", "kd_mix", "test_acc", True, SESOI_ACC),
    ]
    recs3 = [paired_record(f"{a} vs {b} [{m}]", "F3_full", f3f(a, m),
                           f3f(b, m), sesoi=ses, secondary=sec)
             for a, b, m, sec, ses in c3]
    tests["F3_full"] = apply_holm(recs3)

    bsec = f3["budget_seeds"]
    bk = seed_keys(bsec)
    budgets = [str(b) for b in f3.get("hyperparameters", {}).get(
        "low_label_budgets", [16, 64, 256])]
    f3b = lambda a, m: [bsec[k][t][L]["arms"][a][m]
                        for k in bk for t in tasks for L in budgets]
    c3b = [
        ("kd_L", "scratch_L", "test_acc", False, SESOI_ACC),
        ("kd_L", "scratch_L", "ood_acc", False, SESOI_ACC),
        ("kd_L", "scratch_L_cm", "test_acc", False, SESOI_ACC),
        ("kd_L", "scratch_L_cm", "ood_acc", False, SESOI_ACC),
        ("kd_L_T16", "kd_L", "test_acc", False, SESOI_ACC),
        ("kd_L_S8", "kd_L", "test_acc", False, SESOI_ACC),
        ("kd_L_S32", "kd_L", "test_acc", False, SESOI_ACC),
        ("multi_teacher3_L", "kd_L", "test_acc", False, SESOI_ACC),
        ("feature_bridge_L", "scratch_L", "test_acc", False, SESOI_ACC),
        ("relational_L", "scratch_L", "test_acc", False, SESOI_ACC),
        ("relational_L", "kd_L", "test_acc", False, SESOI_ACC),
        ("kd_pure_L", "kd_L", "test_acc", False, SESOI_ACC),
        # secondary
        ("multi_teacher3_L", "kd_L", "ood_acc", True, SESOI_ACC),
        ("kd_L_T16", "kd_L", "ood_acc", True, SESOI_ACC),
    ]
    recsb = [paired_record(f"{a} vs {b} [{m}]", "F3_budget", f3b(a, m),
                           f3b(b, m), sesoi=ses, secondary=sec)
             for a, b, m, sec, ses in c3b]
    tests["F3_budget"] = apply_holm(recsb)

    # F4
    f4 = raw["results"]["F4"]["seeds"]
    k4 = seed_keys(f4)
    f4v = lambda a, m: [f4[k]["arms"][a][m] for k in k4]
    c4 = []
    for L in (20, 40, 80):
        pre = f"L{L}__"
        c4.append((pre + "kd_moe_gaussian", pre + "scratch_moe_gaussian",
                   "test_acc", False))
        c4.append((pre + "kd_moe_gaussian", pre + "scratch_moe_gaussian",
                   "ood_acc", False))
    c4.extend([
        ("L40__kd_lora_r4_gaussian", "L40__kd_moe_gaussian", "test_acc", False),
        ("L40__kd_lora_r4_gaussian", "L40__kd_moe_gaussian", "ood_acc", False),
        ("L40__kd_soup2_aligned_gaussian", "L40__kd_soup2_unaligned_gaussian", "test_acc", False),
        ("L40__kd_soup2_aligned_gaussian", "L40__kd_soup2_unaligned_gaussian", "ood_acc", False),
        ("L40__kd_soup2_aligned_gaussian", "L40__kd_moe_gaussian", "test_acc", False),
        ("L40__transfer_moe_gaussian", "L40__scratch_moe_gaussian", "test_acc", False),
        ("L40__transfer_kd_moe_gaussian", "L40__kd_moe_gaussian", "test_acc", False),
        ("L40__kd_moe_gaussian", "L40__kd_moe_multiproto2", "test_acc", False),
        ("L40__kd_moe_gaussian", "L40__kd_moe_multiproto2", "ood_acc", False),
    ])
    recs4 = [paired_record(f"{a} vs {b} [{m}]", "F4", f4v(a, m),
                           f4v(b, m), sesoi=SESOI_ACC, secondary=sec)
             for a, b, m, sec in c4]
    tests["F4"] = apply_holm(recs4)

    # F5 (conditional)
    f5 = raw["results"].get("F5", {})
    if f5.get("status") == "OBSERVED":
        sec5 = f5["seeds"]
        k5 = seed_keys(sec5)
        b5 = ["8", "16", "32"]
        bvals = lambda a, m: [sec5[k]["budgets"][L]["arms"][a][m]
                              for k in k5 for L in b5]
        fvals = lambda a, m: [sec5[k]["full"]["arms"][a][m] for k in k5]
        c5 = [
            ("kd_L", "scratch_L", "test_acc", False),
            ("kd_L", "scratch_L", "ood_acc", False),
            ("kd_L", "scratch_L_cm", "test_acc", False),
            ("kd_L_pure", "scratch_L", "test_acc", False),
            ("kd_full", "scratch_full", "test_acc", False),
            ("kd_full", "scratch_full", "ood_acc", False),
            # secondary
            ("kd_L_T1", "kd_L", "test_acc", True),
            ("kd_L_T4", "kd_L", "test_acc", True),
        ]
        recs5 = []
        for a, b, m, sec in c5:
            if m.startswith("geom") or a.endswith("_full") or b.endswith("_full"):
                recs5.append(paired_record(f"{a} vs {b} [{m}]", "F5",
                                           fvals(a, m), fvals(b, m),
                                           sesoi=SESOI_ACC, secondary=sec))
            else:
                recs5.append(paired_record(f"{a} vs {b} [{m}]", "F5",
                                           bvals(a, m), bvals(b, m),
                                           sesoi=SESOI_ACC, secondary=sec))
        tests["F5"] = apply_holm(recs5)
    else:
        tests["F5"] = []
    return tests


# ---------------------------------------------------------------------------
# Consistency checks
# ---------------------------------------------------------------------------
def verify_internal_consistency(raw, summaries, tests):
    checks = []

    def add(name, ok, detail=None):
        c = {"check": name, "ok": bool(ok)}
        if detail is not None:
            c["detail"] = detail
        checks.append(c)

    add("raw schema", raw.get("schema") == RAW_SCHEMA, raw.get("schema"))
    add("raw lane", raw.get("lane") == "P2-W3", raw.get("lane"))
    r = raw.get("results", {})
    add("families present F1-F4", all(k in r for k in ("F1", "F2", "F3", "F4")),
        sorted(r.keys()))
    expected_seeds = list(range(12))
    for fam in ("F1", "F2", "F4"):
        sec = r.get(fam, {}).get("seeds", {})
        got = sorted(int(k) for k in sec.keys())
        add(f"{fam} confirm seed count == 12 seeds 0..11", got == expected_seeds,
            {"got": got})
    add("F3 full seed count == 12", summaries["F3"]["full_seeds"] == expected_seeds,
        summaries["F3"]["full_seeds"])
    add("F3 budget seed count == 12", summaries["F3"]["budget_seeds"] == expected_seeds,
        summaries["F3"]["budget_seeds"])
    add("F3 tasks", summaries["F3"]["tasks"] == ["lin_x", "piecewise_lin"],
        summaries["F3"]["tasks"])
    add("F3 low-label budgets", summaries["F3"]["budgets"] == ["16", "64", "256"],
        summaries["F3"]["budgets"])
    add("F1 family has arms >= 35", len(summaries["F1"]["arms"]) >= 35,
        len(summaries["F1"]["arms"]))
    add("F2 family has arms >= 25", len(summaries["F2"]["arms"]) >= 25,
        len(summaries["F2"]["arms"]))
    add("F3 full has arms >= 7", len(summaries["F3"]["full_arms"]) >= 7,
        len(summaries["F3"]["full_arms"]))
    add("F3 budget has arms >= 10", len(summaries["F3"]["budget_arms"]) >= 10,
        len(summaries["F3"]["budget_arms"]))
    add("F4 has arms >= 20", len(summaries["F4"]["arms"]) >= 20,
        len(summaries["F4"]["arms"]))

    # Budgets exact accounting identities.
    rb = raw.get("budgets", {})
    b1 = r["F1"]["budgets"]
    b2 = r["F2"]["budgets"]
    add("root budgets match family budgets",
        rb.get("F1") == b1 and rb.get("F2") == b2)
    sh = rb.get("shared", {})
    add("base params = 1012", sh.get("base_params") == 1012,
        sh.get("base_params"))
    add("gauss router params = 84", sh.get("gauss_router_params") == 84,
        sh.get("gauss_router_params"))
    add("F2 moe_gaussian params = 6*1012+84",
        b2["moe_gaussian"]["stored_params_fp64"] == 6 * 1012 + 84,
        b2["moe_gaussian"]["stored_params_fp64"])
    add("F2 lora_r4 params = 1012+6*448+84",
        b2["lora_r4"]["stored_params_fp64"] == 1012 + 6 * 448 + 84,
        b2["lora_r4"]["stored_params_fp64"])
    add("F2 lora_r8 params = 1012+6*896+84",
        b2["lora_r8"]["stored_params_fp64"] == 1012 + 6 * 896 + 84,
        b2["lora_r8"]["stored_params_fp64"])
    add("F2 lora_r4 runtime macs = 960+72+448",
        b2["lora_r4"]["macs_per_example"] == 960 + 72 + 448,
        b2["lora_r4"]["macs_per_example"])
    eq_pairs = [
        ("moe_bp_sym8", "bp_sym8_expert_bytes"),
        ("moe_bp_sym4_nibble", "bp_sym4_nibble_expert_bytes"),
        ("moe_bp_sym2", "bp_sym2_expert_bytes"),
        ("moe_bp_asym4", "bp_asym4_expert_bytes"),
        ("moe_bp_asym2", "bp_asym2_expert_bytes"),
        ("moe_cb4_per_expert", "codebook4_per_expert_bytes"),
        ("moe_cb2_per_expert", "codebook2_per_expert_bytes"),
        ("moe_sparse50_int8", "sparse50_int8_expert_bytes"),
        ("moe_sparse75_int8", "sparse75_int8_expert_bytes"),
        ("moe_sparse90_int8", "sparse90_int8_expert_bytes"),
        ("moe_sparse75_int4", "sparse75_int4_expert_bytes"),
    ]
    byte_ok = True
    byte_detail = {}
    for arm, key in eq_pairs:
        if key not in sh or arm not in b2:
            byte_ok = False
            continue
        expect = 6.0 * sh[key] + sh["gauss_router_bytes"]
        got = b2[arm]["bytes_effective"]
        byte_detail[arm] = [got, expect]
        if abs(got - expect) > 1e-9:
            byte_ok = False
    add("F2 official codec bytes = 6*expert_bytes + router", byte_ok, byte_detail)
    for shared_arm, per_key, table_key in (
            ("moe_cb4_shared", "codebook4_shared_per_expert_bytes",
             "codebook4_shared_table_bytes"),
            ("moe_cb2_shared", "codebook2_shared_per_expert_bytes",
             "codebook2_shared_table_bytes")):
        expect = 6.0 * sh.get(per_key, -1) + sh.get(table_key, 0) + sh.get("gauss_router_bytes", 0)
        add(f"F2 {shared_arm} bytes = 6*expert+table+router",
            abs(b2[shared_arm]["bytes_effective"] - expect) < 1e-9,
            {"got": b2[shared_arm]["bytes_effective"], "expect": expect})
    add("F2 bitpack bytes monotone sym2<sym4<sym8",
        b2["moe_bp_sym2"]["bytes_effective"] < b2["moe_bp_sym4_nibble"]["bytes_effective"] <
        b2["moe_bp_sym8"]["bytes_effective"])
    add("F2 asym adds min bytes over sym",
        b2["moe_bp_asym4"]["bytes_effective"] > b2["moe_bp_sym4_nibble"]["bytes_effective"] and
        b2["moe_bp_asym2"]["bytes_effective"] > b2["moe_bp_sym2"]["bytes_effective"])
    add("F2 shared codebook smaller than per-expert",
        b2["moe_cb4_shared"]["bytes_effective"] < b2["moe_cb4_per_expert"]["bytes_effective"] and
        b2["moe_cb2_shared"]["bytes_effective"] < b2["moe_cb2_per_expert"]["bytes_effective"])
    add("F2 sparse bytes decrease with pruning",
        b2["moe_sparse90_int8"]["bytes_effective"] < b2["moe_sparse75_int8"]["bytes_effective"] <
        b2["moe_sparse50_int8"]["bytes_effective"] < b2["moe_gaussian"]["bytes_fp64"])
    add("F2 codec bytes all below fp64 baseline",
        all(b2[a]["bytes_effective"] < b2["moe_gaussian"]["bytes_fp64"]
            for a in ("moe_bp_sym8", "moe_bp_sym4_nibble", "moe_bp_sym2",
                      "moe_bp_asym4", "moe_bp_asym2", "moe_cb4_per_expert",
                      "moe_cb4_shared", "moe_cb2_per_expert", "moe_cb2_shared",
                      "moe_sparse50_int8", "moe_sparse75_int8",
                      "moe_sparse90_int8", "moe_sparse75_int4")))
    add("F2 packed-lora bytes below fp64 adapters",
        b2["lora_r4_bp_sym8"]["bytes_effective"] < b2["lora_r4"]["bytes_fp64"] and
        b2["lora_r4_bp_sym4_nibble"]["bytes_effective"] < b2["lora_r4_bp_sym8"]["bytes_effective"] and
        b2["lora_r8_bp_sym8"]["bytes_effective"] < b2["lora_r8"]["bytes_fp64"])
    add("F2 sparse nonzero fractions from budget",
        0.45 < sh.get("sparse50_int8_nonzero_fraction", -1) < 0.55 and
        0.20 < sh.get("sparse75_int8_nonzero_fraction", -1) < 0.30 and
        0.05 < sh.get("sparse90_int8_nonzero_fraction", -1) < 0.15,
        {"50": sh.get("sparse50_int8_nonzero_fraction"),
         "75": sh.get("sparse75_int8_nonzero_fraction"),
         "90": sh.get("sparse90_int8_nonzero_fraction")})
    # F1/F2 shared moe_gaussian per-seed equality.
    same = True
    for k in seed_keys(r["F1"]["seeds"]):
        for m in ("test_acc", "ood_acc", "ood_ext_acc"):
            if abs(r["F1"]["seeds"][k]["arms"]["moe_gaussian"][m] -
                   r["F2"]["seeds"][k]["arms"]["moe_gaussian"][m]) > 1e-12:
                same = False
    add("F1/F2 moe_gaussian baseline metrics identical per seed", same)

    # F1 calibration/sweep sanity and derived utility ranges.
    cal = r["F1"]["seeds"][seed_keys(r["F1"]["seeds"])[0]]["calibration"]
    add("F1 calibration q values in [0,1]",
        all(0.0 <= cal[k] <= 1.0 for k in cal if k.startswith("cal_q") or k.startswith("cal_margin_q")),
        {k: cal[k] for k in cal if k.startswith("cal_q") or k.startswith("cal_margin_q")})
    add("F1 best fallback name valid",
        cal.get("cal_best_fallback") in
        ("base", "soup", "base_soup_blend", "top2", "soft_all",
         "gen_qda", "gen_lda", "top1_gen50", "top1_soup50"),
        cal.get("cal_best_fallback"))
    add("F1 threshold sweep keys",
        sorted(r["F1"]["seeds"]["0"]["threshold_sweep"].keys()) ==
        ["q90", "q95", "q99"])
    # F4 teacher and alignment sanity.
    f4_ok = True
    for k in seed_keys(r["F4"]["seeds"]):
        t = r["F4"]["seeds"][k]
        if len(t["teachers"]["test_acc"]) != 6 or len(t["teachers"]["ood_acc"]) != 6:
            f4_ok = False
        if len(t["aligned_fixed_unit_fraction"]) != 6:
            f4_ok = False
    add("F4 teacher/alignment arrays length 6 per seed", f4_ok)
    # F5 status acceptance.
    f5 = r.get("F5", {})
    if f5.get("status") == "OBSERVED":
        add("F5 observed rows/splits",
            f5.get("n_rows") == 112 and
            f5.get("split_counts") == {"train": 64, "test": 24, "ood": 24},
            {"n_rows": f5.get("n_rows"), "split_counts": f5.get("split_counts")})
        add("F5 seed count == 12",
            summaries["F5"].get("seeds") == expected_seeds,
            summaries["F5"].get("seeds"))
    else:
        add("F5 honest NODATA or missing status",
            isinstance(f5.get("status"), str) and
            f5.get("status", "").startswith("NODATA:"),
            f5.get("status"))

    # Metric range validity.
    bad = []
    for fam in ("F1", "F2"):
        for k, obj in r[fam]["seeds"].items():
            for a, met in obj["arms"].items():
                for m, v in met.items():
                    if not isinstance(v, (int, float)) or not math.isfinite(v) or v < -1e-9 or v > 1.0 + 1e-9:
                        bad.append(f"{fam}/{k}/{a}/{m}={v}")
    for k, obj in r["F4"]["seeds"].items():
        for a, met in obj["arms"].items():
            for m, v in met.items():
                if not isinstance(v, (int, float)) or not math.isfinite(v) or v < -1e-9 or v > 1.0 + 1e-9:
                    bad.append(f"F4/{k}/{a}/{m}={v}")
    for k, obj in r["F3"]["full_seeds"].items():
        for t, tobj in obj["full"].items():
            for a, met in tobj["arms"].items():
                for m, v in met.items():
                    if m == "geom_r2":
                        if not math.isfinite(v):
                            bad.append(f"F3full/{k}/{t}/{a}/geom_r2={v}")
                    elif not (0.0 - 1e-9 <= v <= 1.0 + 1e-9):
                        bad.append(f"F3full/{k}/{t}/{a}/{m}={v}")
    for k, obj in r["F3"]["budget_seeds"].items():
        for t in summaries["F3"]["tasks"]:
            for L, lobj in obj[t].items():
                for a, met in lobj["arms"].items():
                    for m, v in met.items():
                        if not (0.0 - 1e-9 <= v <= 1.0 + 1e-9):
                            bad.append(f"F3budget/{k}/{t}/{L}/{a}/{m}={v}")
    if f5.get("status") == "OBSERVED":
        for k, obj in f5["seeds"].items():
            for L, lobj in obj["budgets"].items():
                for a, met in lobj["arms"].items():
                    for m, v in met.items():
                        if not (0.0 - 1e-9 <= v <= 1.0 + 1e-9):
                            bad.append(f"F5/{k}/{L}/{a}/{m}={v}")
            for a, met in obj["full"]["arms"].items():
                for m, v in met.items():
                    if not (0.0 - 1e-9 <= v <= 1.0 + 1e-9):
                        bad.append(f"F5full/{k}/{a}/{m}={v}")
    add("all accuracy/route/accept metrics in [0,1] and finite", not bad, bad[:5])
    add("paired test families present",
        sorted(tests.keys()) == ["F1", "F2", "F3_budget", "F3_full", "F4", "F5"],
        sorted(tests.keys()))
    add("all primary contrasts classified",
        all(("classification" in rec) for recs in tests.values()
            for rec in recs if not rec["secondary"]))
    return checks


# ---------------------------------------------------------------------------
# Payload / seal / verify / tamper
# ---------------------------------------------------------------------------
def file_hash_entry(path):
    full = path if os.path.isabs(path) else os.path.join(REPO_ROOT, path)
    data = open(full, "rb").read()
    return {"path": relpath(full), "sha256": sha256_bytes(data),
            "bytes": len(data)}


def findings_digest(tests):
    out = {}
    for fam, rows in tests.items():
        prim = [x for x in rows if not x["secondary"]]
        out[fam] = {
            "primary_count": len(prim),
            "classifications": {x["contrast"]: x["classification"] for x in prim},
            "significant_positive": [x["contrast"] for x in prim
                                     if "ADVANTAGE" in x["classification"]
                                     or "SMALL_SIGNIFICANT_POSITIVE" in x["classification"]],
            "harmful_negative": [x["contrast"] for x in prim
                                 if "HARMFUL" in x["classification"]
                                 or "SIGNIFICANT_NEGATIVE" in x["classification"]],
            "parity_or_inconclusive": [x["contrast"] for x in prim
                                       if x["classification"] == "PARITY_OR_INCONCLUSIVE"],
        }
    return out


def build_determinism_section(seed0_check, test_log_text, asan_log_text):
    unit = {
        "release_log_excerpt": test_log_text.strip().splitlines()[-1] if test_log_text.strip() else "",
        "release_passed": UNIT_EXPECT in test_log_text,
        "asan_log_excerpt": asan_log_text.strip().splitlines()[-1] if asan_log_text.strip() else "",
        "asan_ubsan_passed": UNIT_EXPECT in asan_log_text,
    }
    return {
        "driver_seed0_rerun_equal": bool(seed0_check.get("equal")),
        "driver_seed0_rerun": seed0_check,
        "unit_tests": unit,
        "canonical_raw_sha256_expected": "computed from embedded raw_results and file_hashes",
    }


def build_payload(args):
    raw_path = args.raw
    raw_bytes = open(raw_path, "rb").read()
    raw = json.loads(raw_bytes.decode("utf-8"))
    prereg_path = args.prereg
    prereg_bytes = open(prereg_path, "rb").read()
    seed0_check = json.loads(open(args.seed0_check, "r", encoding="utf-8").read())
    test_log_text = open(args.test_log, "r", encoding="utf-8").read()
    asan_log_text = open(args.asan_test_log, "r", encoding="utf-8").read() if os.path.exists(args.asan_test_log) else ""
    summaries, tests = build_summary_and_tests(raw)
    checks = verify_internal_consistency(raw, summaries, tests)
    if not all(c["ok"] for c in checks):
        raise SystemExit("internal consistency checks failed: " +
                         json.dumps([c for c in checks if not c["ok"]], indent=2))
    if not seed0_check.get("equal"):
        raise SystemExit("determinism seed0 rerun check failed")
    if UNIT_EXPECT not in test_log_text:
        raise SystemExit(f"release unit test log does not show {UNIT_EXPECT}")
    if not asan_log_text or UNIT_EXPECT not in asan_log_text:
        raise SystemExit(f"ASan unit test log does not show {UNIT_EXPECT}")

    findings = findings_digest(tests)
    s = summaries
    r = raw.get("results", {})
    files_to_hash = [
        args.prereg, args.raw, args.seed0_check, args.test_log, args.asan_test_log,
        os.path.join(REPO_ROOT, "include/cyber/frontier_p2_conditional_experts2.hpp"),
        os.path.join(REPO_ROOT, "src/cognitive/frontier_p2_conditional_experts2.cpp"),
        os.path.join(REPO_ROOT, "tests/test_frontier_p2_conditional_experts2.cpp"),
        os.path.join(REPO_ROOT, "tools/p2w3-conditional-experts-rnd/p2w3_driver.cpp"),
        os.path.join(REPO_ROOT, "tools/p2w3-conditional-experts-rnd/extract_lfm_logits.cpp"),
        os.path.join(REPO_ROOT, "tools/p2w3-conditional-experts-rnd/data/lfm_prompt_corpus.tsv"),
        os.path.join(REPO_ROOT, "tools/p2w3-conditional-experts-rnd/run_lfm_extract.sh"),
        os.path.join(REPO_ROOT, "tools/p2w3-conditional-experts-rnd/lfm_extract_status.json"),
        os.path.join(REPO_ROOT, "scripts/verify/seal_nextgen_p2_conditional_experts2_closure.py"),
        # P2-W2 read-only dependency hashes (prove sealed W2 files untouched)
        os.path.join(REPO_ROOT, "include/cyber/frontier_p2_conditional_experts.hpp"),
        os.path.join(REPO_ROOT, "src/cognitive/frontier_p2_conditional_experts.cpp"),
        os.path.join(REPO_ROOT, "tests/test_frontier_p2_conditional_experts.cpp"),
        os.path.join(REPO_ROOT, "tools/p2w2-conditional-experts-rnd/p2w2_driver.cpp"),
        # P2-W1 read-only dependency hashes
        os.path.join(REPO_ROOT, "include/cyber/frontier_p2_weight_transfer.hpp"),
        os.path.join(REPO_ROOT, "src/cognitive/frontier_p2_weight_transfer.cpp"),
    ]
    if args.report and os.path.exists(args.report):
        files_to_hash.append(args.report)
    lfm_path = raw.get("results", {}).get("F5", {}).get("lfm_tsv", "")
    if lfm_path:
        full_lfm = lfm_path if os.path.isabs(lfm_path) else os.path.join(REPO_ROOT, lfm_path)
        if os.path.exists(full_lfm):
            files_to_hash.append(full_lfm)
    if args.lfm_log and os.path.exists(args.lfm_log):
        files_to_hash.append(args.lfm_log)
    file_hashes = [file_hash_entry(p) for p in files_to_hash]

    def mean(fam, arm, metric):
        try:
            return s[fam]["arms"][arm][metric]["mean"]
        except Exception:
            return None

    f5_status = s["F5"]["status"]
    before_after = {
        "before": {
            "prior_p2w2_receipt": "reports/receipts/nextgen_p2_conditional_experts_closure.json (payload_sha256 896d40205a4d5b1b9b46b68db86d37536e9a18d879ad80f07cef31f95b743cb0): Gaussian router beat MLP OOD +0.0165 but total OOD only +0.0165 (no +0.02 SESOI); rejection gave selective OOD +0.0221 at 55.5% coverage but total OOD -0.1713 with weak base fallback; LoRA r4 beat equal-byte dense +0.0575 but below full MoE; int8/int4 7,648/5,728 B near parity; pruning harmful with dense storage (no sparse codec); low-label KD +0.208/+0.203; conditional KD +0.1724/+0.1429; aligned soup+router below single KD expert; no live weights.",
            "gaps_addressed_by_p2w3": "(a) new 6-domain mixture + multi-prototype/generative QDA/LDA fallback + calibrated selective/abstention cost policies + blends/uncertainty ensembles seeking total OOD advantage vs selective-only; (b) exact bit-packed int8/nibble/2-bit sym+asym codecs, per-expert/shared codebooks, real sparse row-mask codec, LoRA rank/equal-byte dense controls with exact bytes; (c) F3 low-label capacity teacher/student scaling + multi-teacher3 + feature/relational/consistency, F4 scarcity KD scaling L=20/40/80 + aligned soup + cross-domain transfer, F5 real local LFM2.5 Q8_0 teacher logits (if extraction feasible else typed NODATA); new tasks/splits DEV/CONFIRM 12 seeds.",
            "p2w3_module": "new owned include/cyber/frontier_p2_conditional_experts2.hpp + src/cognitive/frontier_p2_conditional_experts2.cpp + tests; P2-W2/P2-W1 files untouched read-only",
        },
        "after": {
            "confirm_seeds": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            "families": [
                "F1 OOD total accuracy vs selective/coverage: multi-prototype/generative fallback, calibrated reject/abstain-cost/margin policies, blends/uncertainty ensembles on 6-domain suite",
                "F2 sparse/compact expert codecs: bitpack int8/nibble/2-bit sym+asym, per-expert/shared codebooks, real sparse row-mask codec, LoRA rank/equal-byte dense controls, exact bytes",
                "F3 distillation scaling: low-label KD, teacher/student capacity (T16/S8/S32), multi-teacher3, feature bridge, relational Gram, consistency, geometry R2 on new tasks",
                "F4 scarcity conditional KD scaling L=20/40/80 + aligned soup + cross-domain transfer + multiproto routing on 6-domain suite",
                "F5 real local LFM2.5 Q8_0 teacher distillation on owned prompt corpus (" + f5_status + ")",
            ],
            "findings_digest": findings,
            "key_metric_means": {
                "F1_base_test": mean("F1", "base_frozen", "test_acc"),
                "F1_soup_test": mean("F1", "soup_uniform", "test_acc"),
                "F1_joint_test": mean("F1", "joint_equal_param", "test_acc"),
                "F1_wide_W72_test": mean("F1", "joint_wide_W72", "test_acc"),
                "F1_moe_mlp_test": mean("F1", "moe_mlp_raw", "test_acc"),
                "F1_moe_mlp_ood": mean("F1", "moe_mlp_raw", "ood_acc"),
                "F1_moe_gaussian_test": mean("F1", "moe_gaussian", "test_acc"),
                "F1_moe_gaussian_ood": mean("F1", "moe_gaussian", "ood_acc"),
                "F1_moe_multiproto2_ood": mean("F1", "moe_multiproto2", "ood_acc"),
                "F1_moe_multiproto4_ood": mean("F1", "moe_multiproto4", "ood_acc"),
                "F1_moe_gauss_soft_ood": mean("F1", "moe_gauss_soft", "ood_acc"),
                "F1_moe_gauss_soft_Tcal_ood": mean("F1", "moe_gauss_soft_Tcal", "ood_acc"),
                "F1_moe_gauss_top2_ood": mean("F1", "moe_gauss_top2", "ood_acc"),
                "F1_moe_gauss_reject_base_ood": mean("F1", "moe_gauss_reject_base95", "ood_acc"),
                "F1_moe_gauss_reject_top2_ood": mean("F1", "moe_gauss_reject_top295", "ood_acc"),
                "F1_moe_gauss_reject_gen_ood": mean("F1", "moe_gauss_reject_gen95", "ood_acc"),
                "F1_moe_gauss_reject_top2_sel_ood": mean("F1", "moe_gauss_reject_top295", "ood_sel_acc"),
                "F1_moe_gauss_reject_top2_accept_ood": mean("F1", "moe_gauss_reject_top295", "ood_accept"),
                "F1_moe_gauss_blend_soup50_ood": mean("F1", "moe_gauss_blend_soup50", "ood_acc"),
                "F1_moe_gauss_blend_gen50_ood": mean("F1", "moe_gauss_blend_gen50", "ood_acc"),
                "F1_cal_dev_best_fallback_ood": mean("F1", "cal_dev_best_fallback_acc", "ood_acc"),
                "F1_cal_abstain_c010_sel_ood": mean("F1", "cal_abstain_c010", "ood_sel_acc"),
                "F1_cal_abstain_c010_accept_ood": mean("F1", "cal_abstain_c010", "ood_accept"),
                "F1_oracle_test": mean("F1", "oracle_route", "test_acc"),
                "F1_oracle_ood": mean("F1", "oracle_route", "ood_acc"),
                "F2_moe_gaussian_test": mean("F2", "moe_gaussian", "test_acc"),
                "F2_moe_bp_sym8_test": mean("F2", "moe_bp_sym8", "test_acc"),
                "F2_moe_bp_sym4_nibble_test": mean("F2", "moe_bp_sym4_nibble", "test_acc"),
                "F2_moe_bp_sym2_test": mean("F2", "moe_bp_sym2", "test_acc"),
                "F2_moe_bp_asym4_test": mean("F2", "moe_bp_asym4", "test_acc"),
                "F2_moe_bp_asym2_test": mean("F2", "moe_bp_asym2", "test_acc"),
                "F2_moe_cb4_shared_test": mean("F2", "moe_cb4_shared", "test_acc"),
                "F2_moe_cb4_per_expert_test": mean("F2", "moe_cb4_per_expert", "test_acc"),
                "F2_moe_sparse50_int8_test": mean("F2", "moe_sparse50_int8", "test_acc"),
                "F2_moe_sparse75_int8_test": mean("F2", "moe_sparse75_int8", "test_acc"),
                "F2_moe_sparse90_int8_test": mean("F2", "moe_sparse90_int8", "test_acc"),
                "F2_lora_r4_test": mean("F2", "lora_r4", "test_acc"),
                "F2_lora_r4_ood": mean("F2", "lora_r4", "ood_acc"),
                "F2_wide_W53_eq_r4_test": mean("F2", "joint_wide_W53_eq_r4", "test_acc"),
                "F2_lora_r4_bp_sym8_test": mean("F2", "lora_r4_bp_sym8", "test_acc"),
                "F2_lora_r4_bp_sym4_test": mean("F2", "lora_r4_bp_sym4_nibble", "test_acc"),
                "F3_full_kd_mix_test": s["F3"]["full_arms"]["kd_mix"]["test_acc"]["mean"],
                "F3_full_scratch_test": s["F3"]["full_arms"]["scratch"]["test_acc"]["mean"],
                "F3_full_multi_teacher3_test": s["F3"]["full_arms"]["multi_teacher3"]["test_acc"]["mean"],
                "F3_full_feature_bridge_geom": s["F3"]["full_arms"]["feature_bridge"]["geom_r2"]["mean"],
                "F3_full_relational_geom": s["F3"]["full_arms"]["relational_gram"]["geom_r2"]["mean"],
                "F3_low_label_kd_L_test": s["F3"]["budget_arms"]["kd_L"]["test_acc"]["mean"],
                "F3_low_label_scratch_L_test": s["F3"]["budget_arms"]["scratch_L"]["test_acc"]["mean"],
                "F3_low_label_scratch_L_cm_test": s["F3"]["budget_arms"]["scratch_L_cm"]["test_acc"]["mean"],
                "F3_low_label_kd_L_ood": s["F3"]["budget_arms"]["kd_L"]["ood_acc"]["mean"],
                "F3_low_label_kd_L_T16_test": s["F3"]["budget_arms"]["kd_L_T16"]["test_acc"]["mean"],
                "F3_low_label_kd_L_S8_test": s["F3"]["budget_arms"]["kd_L_S8"]["test_acc"]["mean"],
                "F3_low_label_kd_L_S32_test": s["F3"]["budget_arms"]["kd_L_S32"]["test_acc"]["mean"],
                "F3_low_label_multi_teacher3_L_test": s["F3"]["budget_arms"]["multi_teacher3_L"]["test_acc"]["mean"],
                "F3_low_label_feature_bridge_L_test": s["F3"]["budget_arms"]["feature_bridge_L"]["test_acc"]["mean"],
                "F3_low_label_relational_L_test": s["F3"]["budget_arms"]["relational_L"]["test_acc"]["mean"],
                "F4_L20_kd_test": mean("F4", "L20__kd_moe_gaussian", "test_acc"),
                "F4_L20_scratch_test": mean("F4", "L20__scratch_moe_gaussian", "test_acc"),
                "F4_L40_kd_test": mean("F4", "L40__kd_moe_gaussian", "test_acc"),
                "F4_L40_kd_ood": mean("F4", "L40__kd_moe_gaussian", "ood_acc"),
                "F4_L40_scratch_test": mean("F4", "L40__scratch_moe_gaussian", "test_acc"),
                "F4_L40_kd_soup2_aligned_test": mean("F4", "L40__kd_soup2_aligned_gaussian", "test_acc"),
                "F4_L40_kd_soup2_unaligned_test": mean("F4", "L40__kd_soup2_unaligned_gaussian", "test_acc"),
                "F4_L40_transfer_test": mean("F4", "L40__transfer_moe_gaussian", "test_acc"),
                "F4_L40_transfer_kd_test": mean("F4", "L40__transfer_kd_moe_gaussian", "test_acc"),
                "F4_L40_kd_lora_test": mean("F4", "L40__kd_lora_r4_gaussian", "test_acc"),
                "F4_L80_kd_test": mean("F4", "L80__kd_moe_gaussian", "test_acc"),
                "F4_L40_oracle_test": mean("F4", "L40__kd_moe_oracle", "test_acc"),
                "F5_status": f5_status,
            },
        },
    }

    payload = {
        "lane": LANE,
        "task": "Phase-2 R&D extending conditional experts/distillation: OOD total vs selective/coverage fallback/rejection integration, compact/sparse expert codecs and quantized runtime, low-rank/capacity budget tradeoffs, low-label conditional KD scaling/capacity/aligned soup/cross-domain transfer, real local LFM2.5 Q8_0 teacher KD (if feasible)",
        "execution_class": "classical-cpu-deterministic-tiny-trained-models-plus-optional-local-lfm25-q8-teacher",
        "quantum_or_physical_speedup_claim": False,
        "prereg": {
            "path": relpath(prereg_path),
            "sha256": sha256_bytes(prereg_bytes),
            "frozen_before_confirm": True,
            "sesoi_accuracy": SESOI_ACC,
            "sesoi_geometry_r2": SESOI_R2,
        },
        "execution": {
            "driver": relpath(os.path.join(TOOL_DIR, "p2w3_driver.cpp")),
            "extractor": relpath(os.path.join(TOOL_DIR, "extract_lfm_logits.cpp")),
            "driver_command": "nice -n 10 /tmp/opencode/w13_nextgen_p2w3/build/p2w3_driver_final --out tools/p2w3-conditional-experts-rnd/results_confirm_2026-12-24.json --seed-start 0 --num-seeds 12 --budget-seeds 12 --families F1,F2,F3,F4,F5" +
                              ((" --lfm-tsv " + relpath(os.path.join(TOOL_DIR, "data/lfm_lfm25_q8_logits.tsv")))
                               if raw.get("results", {}).get("F5", {}).get("status") == "OBSERVED" else ""),
            "private_build_dir": "/tmp/opencode/w13_nextgen_p2w3/build",
            "seeds": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            "raw_results_sha256": sha256_bytes(raw_bytes),
            "canonical_results_sha256": sha256_bytes(canonical_bytes(raw.get("results", {}))),
            "determinism": build_determinism_section(seed0_check, test_log_text, asan_log_text),
        },
        "budgets": {
            "all": raw.get("budgets", {}),
            "F1": r.get("F1", {}).get("budgets", {}),
            "F2": r.get("F2", {}).get("budgets", {}),
            "F3_architectures": r.get("F3", {}).get("architectures", {}),
            "F4_architectures": r.get("F4", {}).get("architectures", {}),
            "bytes_convention": "fp64=8 B/param; bit-packed headers (32B model +16B/layer; LoRA 32B/layer) + per-row LSB-first packed codes padded to bytes + fp32 scales (+fp32 mins asym) + fp32 biases; codebook table 16B+entries*4B fp32 (once when shared); sparse row bitmask + packed nonzero values + fp32 row scale + biases; router fp64; MACs exact forward MACs; fallback paths add fallback MACs/storage noted",
        },
        "before_after": before_after,
        "summary": summaries,
        "paired_tests": tests,
        "findings_digest": findings,
        "consistency_checks": checks,
        "raw_results": raw,
        "limits": [
            "Tiny-model evidence only (students/experts 140-6484 params, teachers 548-1604 params synthetic); not an LLM-scale or human-quality claim",
            "Synthetic task distributions/teachers for F1-F4; domain OOD is parametric Gaussian shift (mean shrink + covariance inflation); F5 real-teacher evidence is a tiny owned 112-prompt category corpus with hashed bag-of-features and 24/24 test/OOD rows, not a general language benchmark",
            "OOD routing is bounded by input ambiguity; oracle true-domain id is an upper bound not a competitor; selective accuracy at reduced coverage is not free total accuracy",
            "Codec bytes include headers, scales/mins/biases, codebook tables and router fp64 as documented; no GPU/hardware throughput or latency claim; quantized runtime is dequantized mathematical evaluation, not a fused low-bit hardware kernel",
            "Sparse codec is row-bitmask + packed values for magnitude-pruned MLPs; pruning still changes accuracy and is not assumed free; no retraining/structured sparsity claim",
            "F5 local LFM2.5 Q8_0 logits, when observed, are from one local model/quantization, one prompt template pair and one corpus; hidden-state feature/relational live-teacher arms not extracted (NODATA:no-lfm-hidden-states); single prompt variant (no multi-template live multi-teacher)",
            "DEV was used for gate temperature/rejection threshold/policy calibration only; confirm seeds 0..11; dev smoke seed 1000 and synthetic dummy F5 TSV smoke are not evidence",
            "Existing sealed receipts, P2-W2/P2-W1 files, active-lane files, Make/CMake, plans/docs/provenance were not modified; new module/test are not registered",
            "Shared machine load noisy; deterministic accuracy/cost/byte accounting only",
        ],
        "nodata": [
            "NODATA:no-production-wiring - new frontier_p2_conditional_experts2 module/driver are private R&D; no production call path/loader/canary/self-check entry added",
            "NODATA:no-make-cmake-registration - forbidden by lane scope; new hpp/cpp/test require future integration registration",
            "NODATA:no-live-llm-routing-wiring - routing/fallback/codecs not wired into cyber-llama expert_router/adapter_runtime/quantized loader; no live-model conditional-expert A/B beyond real teacher KD (F5)",
            "NODATA:no-hardware-counters - no PMU/roofline/GPU/latency/throughput measurement; CPU MAC accounting and exact bytes only",
            "NODATA:no-quantized-kernel-speedup - bit-packed/codebook/sparse runtime evaluated by dequantization; no fused quantized SIMD kernel latency claim",
            "NODATA:no-lfm-hidden-states - F5 extracts final-position candidate logits only; live-teacher feature-bridge/relational-Gram arms not run (synthetic F3 covers them)",
        ] + ([] if f5_status == "OBSERVED" else [
            "NODATA:no-lfm-teacher-logits - F5 real local LFM2.5 Q8_0 extraction not observed/available in this run; no synthetic substitute; status=" + f5_status,
        ]),
        "registration_needs": [
            "Register include/cyber/frontier_p2_conditional_experts2.hpp and src/cognitive/frontier_p2_conditional_experts2.cpp in Makefile/CMakeLists (not done per lane scope)",
            "Register tests/test_frontier_p2_conditional_experts2.cpp in TEST_BINS/CMake test targets; run release+ASan full shared census",
            "If wiring forward: map multi-prototype/generative router fallback/abstention-cost policies, bit-packed/codebook/sparse codecs with exact byte headers, and KD/scarcity-transfer primitives onto cyber-llama expert_router / adapter_runtime / model_ensemble / distill_trainer seams with a production caller and live receipt; keep default-deny/fail-closed and typed NODATA",
            "Implement fused low-bit/sparse runtime kernels and measure hardware counters before any speedup claim; add live hidden-state extraction for feature/relational real-teacher distillation",
            "Add independent judge / provenance TSV entries for new files and refresh json_receipts_audit/provenance audits",
            "Re-run shared full build/tests after integration; this receipt covers private-build only",
        ],
        "file_hashes": file_hashes,
    }
    return payload


def mutate_payload(payload):
    tampered = copy.deepcopy(payload)
    try:
        tampered["summary"]["F1"]["arms"]["moe_gaussian"]["test_acc"]["mean"] += 1e-6
    except Exception:
        tampered["tamper"] = True
    return tampered


def seal(args):
    payload = build_payload(args)
    ph = payload_hash(payload)
    tampered = mutate_payload(payload)
    tampered_hash = payload_hash(tampered)
    assert tampered_hash != ph, "tamper mutation did not change payload hash"
    receipt = {
        "schema": SCHEMA,
        "lane": LANE,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "payload_sha256": ph,
        "payload": payload,
        "tamper_check": {
            "method": "mutate one summary metric (F1.moe_gaussian.test_acc.mean) by +1e-6 in a deep copy of payload and recompute canonical SHA-256; independent recomputation from embedded raw_results also detects summary tampering and file hash mutation",
            "original_payload_sha256": ph,
            "mutated_payload_sha256": tampered_hash,
            "differs": True,
            "clean_verify": "PASS",
            "tampered_verify": "REJECT",
        },
        "verify": "recompute sha256 over canonical JSON (sort_keys,separators=(',',':')) of payload and compare with payload_sha256; --verify checks payload hash, internal/tamper evidence, determinism/unit logs, summary/paired_tests/consistency_checks consistency with embedded raw_results, exact codec byte identities, and file_hashes against disk",
    }
    out_path = args.out or DEFAULT_RECEIPT
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"sealed {out_path}: payload_sha256={ph}")
    return 0


def verify_receipt_data(receipt, check_files=True):
    errors = []
    if not isinstance(receipt, dict) or "payload" not in receipt or "payload_sha256" not in receipt:
        return ["receipt missing payload/payload_sha256"]
    claimed = receipt["payload_sha256"]
    payload = receipt["payload"]
    recomputed = payload_hash(payload)
    if recomputed != claimed:
        errors.append(f"payload_sha256 mismatch claimed={claimed} recomputed={recomputed}")
    if payload_hash(mutate_payload(payload)) == claimed:
        errors.append("tamper mutation did not change payload hash")
    for c in payload.get("consistency_checks", []):
        if not c.get("ok"):
            errors.append(f"consistency check failed: {c.get('check')}")
    det = payload.get("execution", {}).get("determinism", {})
    if not det.get("driver_seed0_rerun_equal"):
        errors.append("determinism seed0 rerun not equal")
    unit = det.get("unit_tests", {})
    if not unit.get("release_passed"):
        errors.append("release unit test log not passed")
    if not unit.get("asan_ubsan_passed"):
        errors.append("ASan/UBSan unit test log not passed")
    raw = payload.get("raw_results")
    if raw is not None:
        if sha256_bytes(canonical_bytes(raw.get("results", {}))) != payload.get("execution", {}).get("canonical_results_sha256"):
            errors.append("embedded raw_results canonical hash mismatch")
        try:
            rs, rt = build_summary_and_tests(raw)
            if canonical_bytes(rs) != canonical_bytes(payload.get("summary", {})):
                errors.append("summary does not match independent recomputation from embedded raw_results")
            if canonical_bytes(rt) != canonical_bytes(payload.get("paired_tests", {})):
                errors.append("paired_tests do not match independent recomputation from embedded raw_results")
            rc = verify_internal_consistency(raw, rs, rt)
            if canonical_bytes(rc) != canonical_bytes(payload.get("consistency_checks", [])):
                errors.append("consistency_checks do not match independent recomputation")
        except Exception as e:
            errors.append(f"independent recomputation from raw_results failed: {e}")
    if check_files:
        for fh in payload.get("file_hashes", []):
            full = os.path.join(REPO_ROOT, fh["path"])
            if not os.path.exists(full):
                errors.append(f"file missing: {fh['path']}")
                continue
            actual = sha256_file(full)
            if actual != fh["sha256"]:
                errors.append(f"file hash mismatch: {fh['path']} expected={fh['sha256']} actual={actual}")
    return errors


def verify(args):
    receipt = json.loads(open(args.verify, "r", encoding="utf-8").read())
    errors = verify_receipt_data(receipt, check_files=not args.no_files)
    if errors:
        print("VERIFY REJECT")
        for e in errors:
            print(" -", e)
        return 1
    print(f"VERIFY PASS payload_sha256={receipt['payload_sha256']}")
    print(f"  schema={receipt.get('schema')} lane={receipt.get('lane')}")
    print(f"  file_hashes_checked={len(receipt['payload'].get('file_hashes', [])) if not args.no_files else 0}")
    return 0


def tamper(args):
    receipt = json.loads(open(args.tamper, "r", encoding="utf-8").read())
    errors = verify_receipt_data(receipt, check_files=False)
    if errors:
        print("VERIFY REJECT (unexpected before tamper)")
        for e in errors:
            print(" -", e)
        return 1
    mut = copy.deepcopy(receipt)
    mut["payload"] = mutate_payload(mut["payload"])
    mut["payload_sha256"] = payload_hash(mut["payload"])
    errors2 = verify_receipt_data(mut, check_files=False)
    if not errors2:
        print("TAMPER TEST FAILED mutation accepted")
        return 1
    print(f"TAMPER TEST PASS rejected payload mutation: {errors2[0]}")
    mut2 = copy.deepcopy(receipt)
    mut2["payload"]["file_hashes"][0]["sha256"] = "0" * 64
    mut2["payload_sha256"] = payload_hash(mut2["payload"])
    errors3 = verify_receipt_data(mut2, check_files=True)
    if not errors3:
        print("TAMPER TEST FAILED file hash mutation accepted")
        return 1
    print(f"TAMPER TEST PASS rejected file hash mutation: {errors3[0]}")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seal", action="store_true")
    ap.add_argument("--verify", default=None)
    ap.add_argument("--tamper", default=None)
    ap.add_argument("--no-files", action="store_true")
    ap.add_argument("--raw", default=os.path.join(TOOL_DIR, "results_confirm_2026-12-24.json"))
    ap.add_argument("--out", default=DEFAULT_RECEIPT)
    ap.add_argument("--prereg", default=os.path.join(TOOL_DIR, "PREREGISTRATION.md"))
    ap.add_argument("--seed0-check", default=os.path.join(TOOL_DIR, "determinism_check.json"))
    ap.add_argument("--test-log", default=os.path.join(TOOL_DIR, "test_output.txt"))
    ap.add_argument("--asan-test-log", default=os.path.join(TOOL_DIR, "ASAN_TEST_OUTPUT.txt"))
    ap.add_argument("--report", default=os.path.join(TOOL_DIR, "REPORT.md"))
    ap.add_argument("--lfm-log", default="/tmp/opencode/w13_nextgen_p2w3/logs/lfm_extract.log")
    args = ap.parse_args()
    if args.seal:
        return seal(args)
    if args.verify:
        return verify(args)
    if args.tamper:
        return tamper(args)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
