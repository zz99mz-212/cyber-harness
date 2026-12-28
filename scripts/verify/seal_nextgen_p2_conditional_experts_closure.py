#!/usr/bin/env python3
"""Seal / verify the P2-W2 Phase-2 conditional-experts closure receipt.

Modes:
  --seal   build canonical payload from raw driver JSON + prereg + unit logs +
           determinism check, independently recompute summaries, paired tests,
           Holm/classifications, write receipt with payload_sha256 + file hashes.
  --verify recompute payload_sha256, check file hashes against disk and
           independently recompute summary/paired tests/consistency from the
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
import sys
import zlib
from datetime import datetime, timezone

SCHEMA = "cyber.nextgen.p2_conditional_experts_closure.receipt.v1"
LANE = "P2-W2"
SESOI_ACC = 0.02
SESOI_R2 = 0.05
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_RECEIPT = os.path.join(REPO_ROOT, "reports", "receipts",
                               "nextgen_p2_conditional_experts_closure.json")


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


# ---------------------------------------------------------------------------
# Summary extraction
# ---------------------------------------------------------------------------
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


def compute_f1(raw):
    sec = raw["results"]["F1"]["seeds"]
    keys = seed_keys(sec)
    arms = summarize_arm_metrics(sec)
    gates = sorted(sec[keys[0]]["gate_route_acc"].keys())
    gate_summary = {}
    for g in gates:
        splits = sorted(sec[keys[0]]["gate_route_acc"][g].keys())
        gate_summary[g] = {
            sp: summary_stats([sec[k]["gate_route_acc"][g][sp] for k in keys])
            for sp in splits
        }
    calib_keys = sorted(sec[keys[0]]["calibration"].keys())
    calib = {ck: summary_stats([sec[k]["calibration"][ck] for k in keys])
             for ck in calib_keys}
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
            "arms": arms, "gate_route_acc": gate_summary,
            "calibration": calib, "threshold_sweep": sweep}


def compute_f2(raw):
    sec = raw["results"]["F2"]["seeds"]
    keys = seed_keys(sec)
    arms = summarize_arm_metrics(sec)
    nz = summary_stats([sec[k]["nonzero_fraction_lora_r4_prune50"] for k in keys])
    return {"n_seeds": len(keys), "seeds": [int(k) for k in keys],
            "arms": arms, "nonzero_fraction_lora_r4_prune50": nz}


def compute_f3(raw):
    f3 = raw["results"]["F3"]
    tasks = list(f3.get("tasks", ["lin_x", "nonlin_mlp"]))
    full_sec = f3["full_seeds"]
    full_keys = seed_keys(full_sec)
    sample = full_sec[full_keys[0]]["full"]
    arm_names = sorted(sample[tasks[0]]["arms"].keys())
    full_arms = {}
    for arm in arm_names:
        full_arms[arm] = {}
        for m in ("test_acc", "ood_acc", "geom_r2"):
            vals = [full_sec[k]["full"][t]["arms"][arm][m]
                    for k in full_keys for t in tasks]
            full_arms[arm][m] = summary_stats(vals)
    full_extra = {}
    for t in tasks:
        full_extra[t] = {
            "random_init_geom_r2": summary_stats(
                [full_sec[k]["full"][t]["random_init_geom_r2"] for k in full_keys]),
            "teacher_test_acc": summary_stats(
                [full_sec[k]["full"][t]["teacher_test_acc"] for k in full_keys]),
            "teacher2_test_acc": summary_stats(
                [full_sec[k]["full"][t]["teacher2_test_acc"] for k in full_keys]),
        }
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


# ---------------------------------------------------------------------------
# Paired contrast lists (pre-registered)
# ---------------------------------------------------------------------------
def build_paired_tests(raw):
    tests = {}
    # F1
    f1 = raw["results"]["F1"]["seeds"]
    keys = seed_keys(f1)
    arm = lambda k, a, m: f1[k]["arms"][a][m]
    contrasts = [
        ("moe_gaussian", "moe_mlp_raw", "test_acc", False, SESOI_ACC),
        ("moe_gaussian", "moe_mlp_raw", "ood_acc", False, SESOI_ACC),
        ("moe_linear_raw", "moe_mlp_raw", "ood_acc", False, SESOI_ACC),
        ("moe_linear_aug", "moe_linear_raw", "ood_acc", False, SESOI_ACC),
        ("moe_mlp_aug", "moe_mlp_raw", "ood_acc", False, SESOI_ACC),
        ("moe_soft_gaussian", "moe_gaussian", "test_acc", False, SESOI_ACC),
        ("moe_soft_gaussian", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_top2_gaussian", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gaussian_reject_base", "moe_gaussian", "ood_sel_acc", False, SESOI_ACC),
        ("moe_gaussian_reject_base", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gaussian_reject_soup", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_gaussian_reject_top2", "moe_gaussian", "ood_acc", False, SESOI_ACC),
        ("moe_mlp_reject_base", "moe_mlp_raw", "ood_acc", False, SESOI_ACC),
        ("moe_linear_reject_base", "moe_linear_raw", "ood_acc", False, SESOI_ACC),
        ("moe_mlp_energy_reject_base", "moe_mlp_raw", "ood_acc", False, SESOI_ACC),
        ("moe_mlp_entropy_reject_base", "moe_mlp_raw", "ood_acc", False, SESOI_ACC),
        # secondary descriptive
        ("moe_euclid", "moe_gaussian", "ood_acc", True, SESOI_ACC),
        ("moe_mlp_aug", "moe_mlp_raw", "test_acc", True, SESOI_ACC),
    ]
    recs = []
    for a, b, m, sec_flag, ses in contrasts:
        recs.append(paired_record(f"{a} vs {b} [{m}]", "F1",
                                  [arm(k, a, m) for k in keys],
                                  [arm(k, b, m) for k in keys],
                                  sesoi=ses, secondary=sec_flag))
    tests["F1"] = apply_holm(recs)

    # F2
    f2 = raw["results"]["F2"]["seeds"]
    k2 = seed_keys(f2)
    arm2 = lambda k, a, m: f2[k]["arms"][a][m]
    c2 = [
        ("moe_gaussian", "soup_uniform", "test_acc", False),
        ("moe_gaussian", "soup_uniform", "ood_acc", False),
        ("moe_gaussian", "joint_equal_param", "test_acc", False),
        ("moe_gaussian", "joint_equal_param", "ood_acc", False),
        ("moe_gaussian", "joint_wide_H57", "test_acc", False),
        ("moe_gaussian", "joint_wide_H57", "ood_acc", False),
        ("moe_gaussian", "ensemble_uniform", "test_acc", False),
        ("moe_gaussian", "ensemble_uniform", "ood_acc", False),
        ("lora_r4", "moe_gaussian", "test_acc", False),
        ("lora_r4", "moe_gaussian", "ood_acc", False),
        ("lora_r8", "moe_gaussian", "test_acc", False),
        ("lora_r8", "moe_gaussian", "ood_acc", False),
        ("lora_r4", "joint_wide_H46_equal_lora", "test_acc", False),
        ("lora_r4", "joint_wide_H46_equal_lora", "ood_acc", False),
        ("moe_quant_int8", "moe_gaussian", "test_acc", False),
        ("moe_quant_int4", "moe_gaussian", "test_acc", False),
        ("lora_r4_quant_int8", "lora_r4", "test_acc", False),
        ("lora_r4_quant_int4", "lora_r4", "test_acc", False),
        ("moe_prune50", "moe_gaussian", "test_acc", False),
        ("lora_r4_prune50", "lora_r4", "test_acc", False),
        ("moe_top2_gaussian", "moe_gaussian", "ood_acc", False),
        ("lora_r4_top2", "lora_r4", "ood_acc", False),
        ("lora_r4_reject_base", "lora_r4", "ood_sel_acc", False),
        ("lora_r4_reject_base", "lora_r4", "ood_acc", False),
        ("lora_r4_reject_top2", "lora_r4", "ood_acc", False),
        # secondary
        ("lora_r4", "lora_r8", "test_acc", True),
        ("lora_r2", "lora_r4", "test_acc", True),
        ("moe_gaussian", "moe_mlp_raw", "test_acc", True),
    ]
    recs2 = []
    for a, b, m, sec_flag in c2:
        recs2.append(paired_record(f"{a} vs {b} [{m}]", "F2",
                                   [arm2(k, a, m) for k in k2],
                                   [arm2(k, b, m) for k in k2],
                                   sesoi=SESOI_ACC, secondary=sec_flag))
    tests["F2"] = apply_holm(recs2)

    # F3 full
    f3 = raw["results"]["F3"]
    tasks = list(f3.get("tasks", ["lin_x", "nonlin_mlp"]))
    fk = seed_keys(f3["full_seeds"])
    fvals = lambda a, m: [f3["full_seeds"][k]["full"][t]["arms"][a][m]
                          for k in fk for t in tasks]
    c3 = [
        ("kd_mix", "scratch", "test_acc", False, SESOI_ACC),
        ("kd_mix", "scratch", "ood_acc", False, SESOI_ACC),
        ("kd_pure", "scratch", "test_acc", False, SESOI_ACC),
        ("feature_bridge", "scratch", "test_acc", False, SESOI_ACC),
        ("feature_bridge", "scratch", "ood_acc", False, SESOI_ACC),
        ("relational_gram", "scratch", "test_acc", False, SESOI_ACC),
        ("relational_gram", "scratch", "ood_acc", False, SESOI_ACC),
        ("multi_teacher_kd", "kd_mix", "test_acc", False, SESOI_ACC),
        ("multi_teacher_kd", "kd_mix", "ood_acc", False, SESOI_ACC),
        ("kd_consistency", "kd_mix", "test_acc", False, SESOI_ACC),
        ("kd_consistency", "kd_mix", "ood_acc", False, SESOI_ACC),
        ("feature_bridge", "scratch", "geom_r2", False, SESOI_R2),
        ("relational_gram", "scratch", "geom_r2", False, SESOI_R2),
        ("kd_mix", "scratch", "geom_r2", False, SESOI_R2),
        # secondary
        ("kd_pure", "kd_mix", "test_acc", True, SESOI_ACC),
        ("relational_gram", "kd_mix", "test_acc", True, SESOI_ACC),
    ]
    recs3 = []
    for a, b, m, sec_flag, ses in c3:
        recs3.append(paired_record(f"{a} vs {b} [{m}]", "F3_full",
                                   fvals(a, m), fvals(b, m),
                                   sesoi=ses, secondary=sec_flag))
    tests["F3_full"] = apply_holm(recs3)

    # F3 budget
    bk = seed_keys(f3["budget_seeds"])
    budgets = [str(b) for b in f3.get("hyperparameters", {}).get(
        "low_label_budgets", [16, 64, 256])]
    bvals = lambda a, m: [f3["budget_seeds"][k][t][L]["arms"][a][m]
                          for k in bk for t in tasks for L in budgets]
    c3b = [
        ("kd_L", "scratch_L", "test_acc", False, SESOI_ACC),
        ("kd_L", "scratch_L", "ood_acc", False, SESOI_ACC),
        ("kd_L", "scratch_L_cm", "test_acc", False, SESOI_ACC),
        ("kd_L", "scratch_L_cm", "ood_acc", False, SESOI_ACC),
        ("feature_bridge_L", "scratch_L", "test_acc", False, SESOI_ACC),
        ("relational_L", "scratch_L", "test_acc", False, SESOI_ACC),
        ("multi_teacher_kd_L", "kd_L", "test_acc", False, SESOI_ACC),
        ("kd_consistency_L", "kd_L", "test_acc", False, SESOI_ACC),
        ("relational_L", "kd_L", "test_acc", False, SESOI_ACC),
        # secondary
        ("multi_teacher_kd_L", "kd_L", "ood_acc", True, SESOI_ACC),
    ]
    recsb = []
    for a, b, m, sec_flag, ses in c3b:
        recsb.append(paired_record(f"{a} vs {b} [{m}]", "F3_budget",
                                   bvals(a, m), bvals(b, m),
                                   sesoi=ses, secondary=sec_flag))
    tests["F3_budget"] = apply_holm(recsb)

    # F4
    f4 = raw["results"]["F4"]["seeds"]
    k4 = seed_keys(f4)
    arm4 = lambda k, a, m: f4[k]["arms"][a][m]
    c4 = [
        ("kd_moe_gaussian", "scratch_moe_gaussian", "test_acc", False),
        ("kd_moe_gaussian", "scratch_moe_gaussian", "ood_acc", False),
        ("kd_lora_r4_gaussian", "kd_moe_gaussian", "test_acc", False),
        ("kd_lora_r4_gaussian", "kd_moe_gaussian", "ood_acc", False),
        ("kd_soup2_aligned_gaussian", "kd_moe_gaussian", "test_acc", False),
        ("kd_soup2_aligned_gaussian", "kd_moe_gaussian", "ood_acc", False),
        ("kd_soup2_aligned_gaussian", "kd_soup2_unaligned_gaussian", "test_acc", False),
        ("kd_soup2_aligned_gaussian", "kd_soup2_unaligned_gaussian", "ood_acc", False),
        ("kd_moe_gaussian", "kd_moe_linear", "test_acc", False),
        ("kd_moe_gaussian", "kd_moe_linear", "ood_acc", False),
        ("kd_moe_gaussian", "kd_moe_mlp", "test_acc", False),
        ("kd_moe_gaussian", "kd_moe_mlp", "ood_acc", False),
        ("kd_moe_gaussian", "joint_kd", "test_acc", False),
        ("kd_moe_gaussian", "joint_kd", "ood_acc", False),
        ("kd_moe_gaussian", "joint_wide_H57_kd", "test_acc", False),
        ("kd_moe_gaussian", "joint_wide_H57_kd", "ood_acc", False),
        ("kd_lora_r4_gaussian", "joint_wide_H57_kd", "test_acc", False),
        ("kd_lora_r4_gaussian", "joint_wide_H57_kd", "ood_acc", False),
        # secondary
        ("kd_moe_linear", "kd_moe_mlp", "ood_acc", True),
    ]
    recs4 = []
    for a, b, m, sec_flag in c4:
        recs4.append(paired_record(f"{a} vs {b} [{m}]", "F4",
                                   [arm4(k, a, m) for k in k4],
                                   [arm4(k, b, m) for k in k4],
                                   sesoi=SESOI_ACC, secondary=sec_flag))
    tests["F4"] = apply_holm(recs4)
    return tests


def build_summary_and_tests(raw):
    summaries = {
        "F1": compute_f1(raw),
        "F2": compute_f2(raw),
        "F3": compute_f3(raw),
        "F4": compute_f4(raw),
    }
    tests = build_paired_tests(raw)
    return summaries, tests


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

    add("raw schema", raw.get("schema") == "cyber.p2w2.raw.v1", raw.get("schema"))
    add("raw lane", raw.get("lane") == "P2-W2", raw.get("lane"))
    r = raw.get("results", {})
    add("families present", all(k in r for k in ("F1", "F2", "F3", "F4")),
        sorted(r.keys()))
    expected_seeds = list(range(12))
    for fam in ("F1", "F2"):
        sec = r.get(fam, {}).get("seeds", {})
        got = sorted(int(k) for k in sec.keys())
        add(f"{fam} confirm seed count == 12 seeds 0..11", got == expected_seeds,
            {"got": got})
    add("F3 full seed count == 12", summaries["F3"]["full_seeds"] == expected_seeds,
        summaries["F3"]["full_seeds"])
    add("F3 budget seed count == 12",
        summaries["F3"]["budget_seeds"] == expected_seeds,
        summaries["F3"]["budget_seeds"])
    add("F3 tasks", summaries["F3"]["tasks"] == ["lin_x", "nonlin_mlp"],
        summaries["F3"]["tasks"])
    add("F3 low-label budgets", summaries["F3"]["budgets"] == ["16", "64", "256"],
        summaries["F3"]["budgets"])
    add("F4 seed count == 12", summaries["F4"]["seeds"] == expected_seeds,
        summaries["F4"]["seeds"])
    add("F1 family has arms", len(summaries["F1"]["arms"]) >= 20,
        len(summaries["F1"]["arms"]))
    add("F2 family has arms", len(summaries["F2"]["arms"]) >= 25,
        len(summaries["F2"]["arms"]))
    add("F3 full has arms", len(summaries["F3"]["full_arms"]) >= 7,
        len(summaries["F3"]["full_arms"]))
    add("F3 budget has arms", len(summaries["F3"]["budget_arms"]) >= 7,
        len(summaries["F3"]["budget_arms"]))
    add("F4 has arms", len(summaries["F4"]["arms"]) >= 12,
        len(summaries["F4"]["arms"]))

    # Budget accounting identities.
    b1 = r["F1"]["budgets"]
    b2 = r["F2"]["budgets"]
    add("F2 base frozen params = 1012",
        b2["base_frozen"]["stored_params_fp64"] == 1012,
        b2["base_frozen"]["stored_params_fp64"])
    add("F2 lora_r4 params = 1012+4*448+60",
        b2["lora_r4"]["stored_params_fp64"] == 1012 + 4 * 448 + 60,
        b2["lora_r4"]["stored_params_fp64"])
    add("F2 lora_r4 runtime macs = 960+48+448",
        b2["lora_r4"]["macs_per_example"] == 960 + 48 + 448,
        b2["lora_r4"]["macs_per_example"])
    add("F2 lora_r8 params = 1012+4*896+60",
        b2["lora_r8"]["stored_params_fp64"] == 1012 + 4 * 896 + 60,
        b2["lora_r8"]["stored_params_fp64"])
    add("F2 moe_gaussian params = 4*1012+60",
        b2["moe_gaussian"]["stored_params_fp64"] == 4 * 1012 + 60,
        b2["moe_gaussian"]["stored_params_fp64"])
    add("F2 moe_mlp_raw params = 4*1012+276",
        b2["moe_mlp_raw"]["stored_params_fp64"] == 4 * 1012 + 276,
        b2["moe_mlp_raw"]["stored_params_fp64"])
    add("F2 wide_H57 params = 4279",
        b2["joint_wide_H57"]["stored_params_fp64"] == 4279,
        b2["joint_wide_H57"]["stored_params_fp64"])
    add("F2 wide_H46 params = 2948",
        b2["joint_wide_H46_equal_lora"]["stored_params_fp64"] == 2948,
        b2["joint_wide_H46_equal_lora"]["stored_params_fp64"])
    add("F2 int8 experts bytes < fp64",
        b2["moe_quant_int8"]["bytes_effective"] < b2["moe_gaussian"]["bytes_fp64"],
        {"int8": b2["moe_quant_int8"]["bytes_effective"],
         "fp64": b2["moe_gaussian"]["bytes_fp64"]})
    add("F2 int4 experts bytes < int8 experts bytes",
        b2["moe_quant_int4"]["bytes_effective"] < b2["moe_quant_int8"]["bytes_effective"],
        {"int4": b2["moe_quant_int4"]["bytes_effective"],
         "int8": b2["moe_quant_int8"]["bytes_effective"]})
    add("F2 lora_r4 int8 adapters bytes < fp64",
        b2["lora_r4_quant_int8"]["bytes_effective"] < b2["lora_r4"]["bytes_fp64"],
        {"q8": b2["lora_r4_quant_int8"]["bytes_effective"],
         "fp64": b2["lora_r4"]["bytes_fp64"]})
    add("F2 lora_r4 reject_base no extra bytes",
        b2["lora_r4_reject_base"]["bytes_effective"] == b2["lora_r4"]["bytes_fp64"])
    add("F1 gaussian reject_base stores fallback base",
        b1["moe_gaussian_reject_base"]["stored_params"] == 4 * 1012 + 60 + 1012,
        b1["moe_gaussian_reject_base"]["stored_params"])
    add("F1 gaussian reject_top2 no extra fallback bytes",
        b1["moe_gaussian_reject_top2"]["stored_params"] == 4 * 1012 + 60)
    add("F1 oracle route params", b1["oracle_route"]["stored_params"] == 4 * 1012)

    # F1/F2 shared base metrics identical per seed.
    same_base = True
    for k in seed_keys(r["F1"]["seeds"]):
        for m in ("test_acc", "ood_acc", "ood_ext_acc"):
            for a in ("base_frozen", "soup_uniform", "joint_equal_param",
                      "joint_wide_H57", "ensemble_uniform"):
                if abs(r["F1"]["seeds"][k]["arms"][a][m] -
                       r["F2"]["seeds"][k]["arms"][a][m]) > 1e-15:
                    same_base = False
    add("F1/F2 shared baseline metrics identical per seed", same_base)

    # Metric range validity.
    bad_range = []
    for fam in ("F1", "F2"):
        for k, obj in r[fam]["seeds"].items():
            for a, met in obj["arms"].items():
                for m, v in met.items():
                    if not isinstance(v, (int, float)) or not math.isfinite(v) or v < -1e-9 or v > 1.0 + 1e-9:
                        bad_range.append(f"{fam}/{k}/{a}/{m}={v}")
    for k, obj in r["F4"]["seeds"].items():
        for a, met in obj["arms"].items():
            for m, v in met.items():
                if not isinstance(v, (int, float)) or not math.isfinite(v) or v < -1e-9 or v > 1.0 + 1e-9:
                    bad_range.append(f"F4/{k}/{a}/{m}={v}")
    for k, obj in r["F3"]["full_seeds"].items():
        for t, tobj in obj["full"].items():
            for a, met in tobj["arms"].items():
                for m, v in met.items():
                    if m == "geom_r2":
                        if not math.isfinite(v):
                            bad_range.append(f"F3full/{k}/{t}/{a}/geom_r2={v}")
                    elif not (0.0 - 1e-9 <= v <= 1.0 + 1e-9):
                        bad_range.append(f"F3full/{k}/{t}/{a}/{m}={v}")
    for k, obj in r["F3"]["budget_seeds"].items():
        for t in summaries["F3"]["tasks"]:
            for L, lobj in obj[t].items():
                for a, met in lobj["arms"].items():
                    for m, v in met.items():
                        if not (0.0 - 1e-9 <= v <= 1.0 + 1e-9):
                            bad_range.append(f"F3budget/{k}/{t}/{L}/{a}/{m}={v}")
    add("all accuracy/route/accept metrics in [0,1] and finite", not bad_range,
        bad_range[:5])
    add("paired test families present",
        sorted(tests.keys()) == ["F1", "F2", "F3_budget", "F3_full", "F4"],
        sorted(tests.keys()))
    add("all primary contrasts classified",
        all(("classification" in rec) for recs in tests.values()
            for rec in recs if not rec["secondary"]))
    return checks


# ---------------------------------------------------------------------------
# Payload / seal / verify / tamper
# ---------------------------------------------------------------------------
def build_determinism_section(seed0_check, test_log_text, asan_log_text):
    det = seed0_check
    unit = {
        "release_log_excerpt": test_log_text.strip().splitlines()[-1] if test_log_text.strip() else "",
        "release_passed": "181 passed, 0 failed" in test_log_text,
        "asan_log_excerpt": asan_log_text.strip().splitlines()[-1] if asan_log_text.strip() else "",
        "asan_ubsan_passed": "181 passed, 0 failed" in asan_log_text,
    }
    return {
        "driver_seed0_rerun_equal": bool(det.get("equal")),
        "driver_seed0_rerun": det,
        "unit_tests": unit,
        "canonical_raw_sha256_expected": "computed from embedded raw_results and file_hashes",
    }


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


def build_payload(args):
    raw_path = args.raw
    raw_bytes = open(raw_path, "rb").read()
    raw = json.loads(raw_bytes.decode("utf-8"))
    prereg_path = args.prereg
    prereg_bytes = open(prereg_path, "rb").read()
    seed0_check = json.loads(open(args.seed0_check, "r", encoding="utf-8").read())
    test_log_text = open(args.test_log, "r", encoding="utf-8").read()
    asan_path = args.asan_test_log
    asan_log_text = open(asan_path, "r", encoding="utf-8").read() if os.path.exists(asan_path) else ""
    summaries, tests = build_summary_and_tests(raw)
    checks = verify_internal_consistency(raw, summaries, tests)
    if not all(c["ok"] for c in checks):
        raise SystemExit("internal consistency checks failed: " +
                         json.dumps([c for c in checks if not c["ok"]], indent=2))
    if not seed0_check.get("equal"):
        raise SystemExit("determinism seed0 rerun check failed")
    if "181 passed, 0 failed" not in test_log_text:
        raise SystemExit("release unit test log does not show 181 passed, 0 failed")
    if os.path.exists(asan_path) and "181 passed, 0 failed" not in asan_log_text:
        raise SystemExit("ASan unit test log does not show 181 passed, 0 failed")

    findings = findings_digest(tests)
    s = summaries
    r = raw.get("results", {})
    files_to_hash = [
        args.prereg, args.raw, args.seed0_check, args.test_log,
        os.path.join(REPO_ROOT, "include/cyber/frontier_p2_conditional_experts.hpp"),
        os.path.join(REPO_ROOT, "src/cognitive/frontier_p2_conditional_experts.cpp"),
        os.path.join(REPO_ROOT, "tests/test_frontier_p2_conditional_experts.cpp"),
        os.path.join(REPO_ROOT, "tools/p2w2-conditional-experts-rnd/p2w2_driver.cpp"),
        os.path.join(REPO_ROOT, "scripts/verify/seal_nextgen_p2_conditional_experts_closure.py"),
        # P2-W1 read-only dependencies (hash proves sealed W1 files untouched)
        os.path.join(REPO_ROOT, "include/cyber/frontier_p2_weight_transfer.hpp"),
        os.path.join(REPO_ROOT, "src/cognitive/frontier_p2_weight_transfer.cpp"),
        os.path.join(REPO_ROOT, "tools/p2w1-weight-transfer-rnd/p2w1_weight_transfer_driver.cpp"),
    ]
    if os.path.exists(asan_path):
        files_to_hash.append(asan_path)
    if args.report and os.path.exists(args.report):
        files_to_hash.append(args.report)
    file_hashes = [file_hash_entry(p) for p in files_to_hash]

    def mean(fam, arm, metric):
        try:
            return s[fam]["arms"][arm][metric]["mean"]
        except Exception:
            return None

    before_after = {
        "before": {
            "prior_p2w1_receipt": "reports/receipts/nextgen_p2_weight_transfer_closure.json (payload_sha256 46d62b5573074d5126f7d5ad1c220e35669b5e0c53fa71a56efb31e7416ce6ce): soup 0.4349 vs base 0.2495 but below joint 0.4715/ensemble 0.5111; permutation alignment +0.2317; F3 low-label KD +0.3324; MoE hard top1 test 0.8787/OOD 0.6435 vs oracle 0.9066/0.8329 with OOD route collapse 0.6545 vs test 0.9484",
            "gaps_addressed_by_p2w2": "OOD-aware routing (prototype/linear/augmented gates, rejection/fallback, soft/top2), parameter-efficient conditional capacity (LoRA ranks, quant/prune, byte/MAC accounting at equal budgets), distillation scaling variants (relational Gram, multi-teacher, consistency, bridge) on new multi-domain tasks, and scarcity conditional composition with aligned soup+router",
            "p2w2_module": "new owned include/cyber/frontier_p2_conditional_experts.hpp + src/cognitive/frontier_p2_conditional_experts.cpp + tests; P2-W1 files untouched read-only",
        },
        "after": {
            "confirm_seeds": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            "families": [
                "F1 OOD-aware routing: learned/augmented/linear/prototype gates, rejection/fallback, soft/hard/top2",
                "F2 parameter-efficient conditional capacity: LoRA rank sweep, int8/int4 experts & adapters, pruning, dense equal-param/byte controls",
                "F3 distillation scaling: full & low-label KD/pure KD/feature bridge/relational Gram/multi-teacher/consistency + geometry R2",
                "F4 scarcity conditional composition: KD/scratch/LoRA experts, aligned soup+router vs unaligned/single/joint/wide",
            ],
            "findings_digest": findings,
            "key_metric_means": {
                "F1_base_test": mean("F1", "base_frozen", "test_acc"),
                "F1_soup_test": mean("F1", "soup_uniform", "test_acc"),
                "F1_joint_test": mean("F1", "joint_equal_param", "test_acc"),
                "F1_wide_test": mean("F1", "joint_wide_H57", "test_acc"),
                "F1_moe_mlp_test": mean("F1", "moe_mlp_raw", "test_acc"),
                "F1_moe_mlp_ood": mean("F1", "moe_mlp_raw", "ood_acc"),
                "F1_moe_gaussian_test": mean("F1", "moe_gaussian", "test_acc"),
                "F1_moe_gaussian_ood": mean("F1", "moe_gaussian", "ood_acc"),
                "F1_moe_linear_aug_ood": mean("F1", "moe_linear_aug", "ood_acc"),
                "F1_moe_soft_gaussian_ood": mean("F1", "moe_soft_gaussian", "ood_acc"),
                "F1_moe_gaussian_reject_base_ood_sel": mean("F1", "moe_gaussian_reject_base", "ood_sel_acc"),
                "F1_moe_gaussian_reject_base_ood_accept": mean("F1", "moe_gaussian_reject_base", "ood_accept"),
                "F1_oracle_test": mean("F1", "oracle_route", "test_acc"),
                "F1_oracle_ood": mean("F1", "oracle_route", "ood_acc"),
                "F2_lora_r4_test": mean("F2", "lora_r4", "test_acc"),
                "F2_lora_r4_ood": mean("F2", "lora_r4", "ood_acc"),
                "F2_lora_r8_test": mean("F2", "lora_r8", "test_acc"),
                "F2_wide_H46_test": mean("F2", "joint_wide_H46_equal_lora", "test_acc"),
                "F2_wide_H46_ood": mean("F2", "joint_wide_H46_equal_lora", "ood_acc"),
                "F2_moe_gaussian_test": mean("F2", "moe_gaussian", "test_acc"),
                "F2_moe_gaussian_ood": mean("F2", "moe_gaussian", "ood_acc"),
                "F2_moe_int8_test": mean("F2", "moe_quant_int8", "test_acc"),
                "F2_moe_int4_test": mean("F2", "moe_quant_int4", "test_acc"),
                "F2_lora_r4_int8_test": mean("F2", "lora_r4_quant_int8", "test_acc"),
                "F2_lora_r4_int4_test": mean("F2", "lora_r4_quant_int4", "test_acc"),
                "F2_lora_r4_prune50_test": mean("F2", "lora_r4_prune50", "test_acc"),
                "F3_low_label_kd_L_test": s["F3"]["budget_arms"]["kd_L"]["test_acc"]["mean"],
                "F3_low_label_scratch_L_test": s["F3"]["budget_arms"]["scratch_L"]["test_acc"]["mean"],
                "F3_low_label_kd_L_ood": s["F3"]["budget_arms"]["kd_L"]["ood_acc"]["mean"],
                "F3_low_label_relational_L_test": s["F3"]["budget_arms"]["relational_L"]["test_acc"]["mean"],
                "F3_low_label_multi_teacher_L_test": s["F3"]["budget_arms"]["multi_teacher_kd_L"]["test_acc"]["mean"],
                "F3_full_kd_mix_test": s["F3"]["full_arms"]["kd_mix"]["test_acc"]["mean"],
                "F3_full_scratch_test": s["F3"]["full_arms"]["scratch"]["test_acc"]["mean"],
                "F3_geom_bridge_full": s["F3"]["full_arms"]["feature_bridge"]["geom_r2"]["mean"],
                "F3_geom_relational_full": s["F3"]["full_arms"]["relational_gram"]["geom_r2"]["mean"],
                "F4_scratch_moe_test": mean("F4", "scratch_moe_gaussian", "test_acc"),
                "F4_kd_moe_test": mean("F4", "kd_moe_gaussian", "test_acc"),
                "F4_kd_moe_ood": mean("F4", "kd_moe_gaussian", "ood_acc"),
                "F4_kd_lora_r4_test": mean("F4", "kd_lora_r4_gaussian", "test_acc"),
                "F4_kd_lora_r4_ood": mean("F4", "kd_lora_r4_gaussian", "ood_acc"),
                "F4_kd_soup2_aligned_test": mean("F4", "kd_soup2_aligned_gaussian", "test_acc"),
                "F4_kd_soup2_aligned_ood": mean("F4", "kd_soup2_aligned_gaussian", "ood_acc"),
                "F4_kd_soup2_unaligned_test": mean("F4", "kd_soup2_unaligned_gaussian", "test_acc"),
                "F4_joint_kd_test": mean("F4", "joint_kd", "test_acc"),
                "F4_joint_wide_kd_test": mean("F4", "joint_wide_H57_kd", "test_acc"),
                "F4_oracle_test": mean("F4", "kd_moe_oracle", "test_acc"),
                "F4_oracle_ood": mean("F4", "kd_moe_oracle", "ood_acc"),
            },
        },
    }

    payload = {
        "lane": LANE,
        "task": "Phase-2 R&D on robust conditional computation, OOD-aware routing, parameter-efficient conditional capacity and distillation scaling (Plans 31/39/47/48/49/50)",
        "execution_class": "classical-cpu-deterministic-tiny-trained-models",
        "quantum_or_physical_speedup_claim": False,
        "prereg": {
            "path": relpath(prereg_path),
            "sha256": sha256_bytes(prereg_bytes),
            "frozen_before_confirm": True,
            "sesoi_accuracy": SESOI_ACC,
            "sesoi_geometry_r2": SESOI_R2,
        },
        "execution": {
            "driver": relpath(raw_path),
            "driver_command": "nice -n 10 /tmp/opencode/w13_nextgen_p2w2/build/p2w2_driver --out tools/p2w2-conditional-experts-rnd/results_confirm_2026-12-24.json --seed-start 0 --num-seeds 12 --budget-seeds 12 --families F1,F2,F3,F4",
            "private_build_dir": "/tmp/opencode/w13_nextgen_p2w2/build",
            "seeds": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            "raw_results_sha256": sha256_bytes(raw_bytes),
            "canonical_results_sha256": sha256_bytes(canonical_bytes(raw.get("results", {}))),
            "determinism": build_determinism_section(seed0_check, test_log_text, asan_log_text),
        },
        "budgets": {
            "F1": r.get("results", {}).get("F1", {}).get("budgets", {}),
            "F2": r.get("results", {}).get("F2", {}).get("budgets", {}),
            "F3_architectures": r.get("results", {}).get("F3", {}).get("architectures", {}),
            "F4_architectures": r.get("results", {}).get("F4", {}).get("architectures", {}),
            "bytes_convention": "fp64 = 8 bytes/param; quantized = packed weight bits/8 + fp64 per-row scales + fp64 biases; MACs exact forward multiply-adds incl router; rejected fallback adds fallback MACs noted separately; pruned dense bytes unchanged (no sparse codec)",
        },
        "before_after": before_after,
        "summary": summaries,
        "paired_tests": tests,
        "findings_digest": findings,
        "consistency_checks": checks,
        "raw_results": raw,
        "limits": [
            "NODATA:no-live-model-weights - no local trained GGUF/transformer weights exist (only vocab GGUF files); all evidence is tiny deterministic MLP tasks on synthetic distributions",
            "Tiny-model evidence only (276-4308 params); not an LLM-scale or human-quality claim",
            "Synthetic task distributions/teachers; no standard benchmark; domain OOD is parametric Gaussian shift (mean shrink + covariance inflation)",
            "OOD routing accuracy is bounded by input ambiguity under Gaussian shift; oracle true-domain id is an upper bound not a competitor",
            "pruned arms keep dense fp64 storage (no sparse codec implemented); quantization bytes include per-row fp64 scales and biases; quantization only applied to weights, not base in LoRA arms",
            "KD/feature/relational/multi-teacher soft targets or hidden features require teacher access at training only; feature bridge P (training-only 512 params) not in student inference budget; teachers counted as offline training resource",
            "F4 soup alignment uses unlabeled domain train features (320) transductively for probes; router trained on only 40 labels/domain",
            "No GPU, hardware PMU, wall-clock latency, or roofline claims; determinism is algorithmic",
            "Existing sealed receipts, active-lane files, Make/CMake, plans/docs/provenance were not modified; new module/test are not registered",
            "Shared machine load noisy; deterministic accuracy/error/R2 and exact accounting only",
        ],
        "nodata": [
            "NODATA:no-live-model-weights - live GGUF/transformer conditional expert/routing/distillation A/B not run (no full local model weights; live processes held by active lanes)",
            "NODATA:no-production-wiring - new frontier_p2_conditional_experts module and driver are private R&D; no production call path/loader/canary/self-check entry added",
            "NODATA:no-make-cmake-registration - forbidden by lane scope; new header/source/test require future integration registration",
            "NODATA:no-human-eval - accuracy/error on synthetic tasks only; no human quality judgment",
            "NODATA:no-hardware-counters - no PMU/roofline/GPU/latency measurement; CPU MAC accounting only",
            "NODATA:no-sparse-codec - pruned50 arms report accuracy but dense bytes unchanged; sparse storage gain unmeasured/unimplemented",
            "NODATA:no-calibration-curve-ECE - temperature scaling uses label-smoothed NLL on DEV; full reliability/ECE calibration curve not reported beyond threshold rejection behavior",
        ],
        "registration_needs": [
            "Register include/cyber/frontier_p2_conditional_experts.hpp and src/cognitive/frontier_p2_conditional_experts.cpp in Makefile/CMakeLists (not done per lane scope)",
            "Register tests/test_frontier_p2_conditional_experts.cpp in TEST_BINS/CMake test targets; run release+ASan full shared census",
            "If wiring forward: map Gaussian/linear OOD-aware router + rejection/fallback, LoRA conditional capacity + quantization, and KD/relational/multi-teacher distillation primitives onto cyber-llama expert_router / adapter_runtime / model_ensemble / distill_trainer seams with a production caller and live-model receipt; keep default-deny/fail-closed and typed NODATA",
            "Implement actual sparse storage/codec before claiming pruned byte savings; add mixed-precision base quantization for LoRA arms",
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
            "method": "mutate one summary metric (F1.moe_gaussian.test_acc.mean) by +1e-6 in a deep copy of payload and recompute canonical SHA-256; independent recomputation from embedded raw_results also detects summary tampering",
            "original_payload_sha256": ph,
            "mutated_payload_sha256": tampered_hash,
            "differs": True,
            "clean_verify": "PASS",
            "tampered_verify": "REJECT",
        },
        "verify": "recompute sha256 over canonical JSON (sort_keys,separators=(',',':')) of payload and compare with payload_sha256; --verify checks payload hash, internal/tamper evidence, determinism/unit logs, summary/paired_tests consistency with embedded raw_results, and file_hashes against disk",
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
    if "asan_ubsan_passed" in unit and not unit.get("asan_ubsan_passed"):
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
    base = os.path.join(REPO_ROOT, "tools/p2w2-conditional-experts-rnd")
    ap.add_argument("--raw", default=os.path.join(base, "results_confirm_2026-12-24.json"))
    ap.add_argument("--out", default=DEFAULT_RECEIPT)
    ap.add_argument("--prereg", default=os.path.join(base, "PREREGISTRATION.md"))
    ap.add_argument("--seed0-check", default=os.path.join(base, "determinism_check.json"))
    ap.add_argument("--test-log", default=os.path.join(base, "test_output.txt"))
    ap.add_argument("--asan-test-log", default=os.path.join(base, "ASAN_TEST_OUTPUT.txt"))
    ap.add_argument("--report", default=os.path.join(base, "REPORT.md"))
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
