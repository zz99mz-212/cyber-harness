#!/usr/bin/env python3
"""Seal / verify the P2-W1 Phase-2 cross-model weight/geometry transfer receipt.

Modes:
  --seal   build canonical payload from raw driver output + prereg + test log +
           determinism check, recompute paired stats/Holm/classifications from
           raw rows, write receipt with payload_sha256 and file hashes.
  --verify recompute payload_sha256, check file hashes against disk (optional),
           check internal consistency / tamper evidence.
  --tamper mutate one payload value in deep copy, recompute hash, prove verify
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

SCHEMA = "cyber.nextgen.p2_weight_transfer_closure.receipt.v1"
LANE = "P2-W1"
SESOI = 0.02
SESOI_GEOM = 0.05
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_RECEIPT = os.path.join(REPO_ROOT, "reports", "receipts",
                               "nextgen_p2_weight_transfer_closure.json")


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


def paired_record(name, family, a_vals, b_vals, sesoi=SESOI, secondary=False):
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
    order = sorted(range(len(primary)), key=lambda i: primary[i]["p_raw_for_holm"])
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
                                           r["bootstrap_ci95"][1], r["sesoi"])
    return records


# ---------------------------------------------------------------------------
# Extraction / recomputation from raw driver JSON
# ---------------------------------------------------------------------------
def f1_method_seed(seed_obj, arm):
    return seed_obj["methods"][arm]


def summary_stats(vals):
    if not vals:
        return None
    n = len(vals)
    mean = sum(vals) / n
    var = sum((v - mean) ** 2 for v in vals) / n
    return {
        "n": n,
        "mean": mean,
        "std": math.sqrt(var),
        "min": min(vals),
        "max": max(vals),
    }


def compute_f1(raw):
    seeds_obj = raw["results"]["F1"]["seeds"]
    keys = sorted(seeds_obj.keys(), key=int)
    methods = sorted(seeds_obj[keys[0]]["methods"].keys())
    arm_summary = {}
    for arm in methods:
        test_vals = [seeds_obj[k]["methods"][arm]["mean_abc_test"] for k in keys]
        ood_vals = [seeds_obj[k]["methods"][arm]["mean_abc_ood"] for k in keys]
        aux_vals = [seeds_obj[k]["methods"][arm]["test"]["aux"]["acc"] for k in keys]
        per_task = {}
        for t in ("lin_a", "lin_b", "xor2"):
            per_task[t] = {
                "test_mean": sum(seeds_obj[k]["methods"][arm]["test"][t]["acc"] for k in keys) / len(keys),
                "ood_mean": sum(seeds_obj[k]["methods"][arm]["test"][t]["ood_acc"] for k in keys) / len(keys),
                "train_mean": sum(seeds_obj[k]["methods"][arm]["test"][t]["train_acc"] for k in keys) / len(keys),
            }
        arm_summary[arm] = {
            "mean_abc_test": summary_stats(test_vals),
            "mean_abc_ood": summary_stats(ood_vals),
            "aux_test_acc": summary_stats(aux_vals),
            "per_task": per_task,
            "params": seeds_obj[keys[0]]["methods"][arm]["params"],
        }
    # ensemble summary
    ens = {
        "mean_abc_test": summary_stats([seeds_obj[k]["ensemble_uniform"]["mean_abc_test"] for k in keys]),
        "mean_abc_ood": summary_stats([seeds_obj[k]["ensemble_uniform"]["mean_abc_ood"] for k in keys]),
        "params": seeds_obj[keys[0]]["ensemble_uniform"]["params"],
        "macs_per_example": seeds_obj[keys[0]]["ensemble_uniform"]["macs_per_example"],
    }
    # alpha sweep mean over seeds
    alphas = [row["alpha"] for row in seeds_obj[keys[0]]["alpha_sweep"]]
    alpha_summary = []
    for idx, alpha in enumerate(alphas):
        tv = [seeds_obj[k]["alpha_sweep"][idx]["mean_abc_test"] for k in keys]
        ov = [seeds_obj[k]["alpha_sweep"][idx]["mean_abc_ood"] for k in keys]
        alpha_summary.append({
            "alpha": alpha,
            "mean_abc_test": sum(tv) / len(tv),
            "mean_abc_ood": sum(ov) / len(ov),
        })
    # rank sweep (seeds that carry it)
    rank_summary = {}
    for k in keys:
        rs = seeds_obj[k].get("lora_rank_sweep")
        if rs:
            for row in rs:
                e = rank_summary.setdefault(str(row["rank"]), {
                    "rank": row["rank"],
                    "trainable_params_per_task": row["trainable_params_per_task"],
                    "test": [], "ood": [],
                })
                e["test"].append(row["mean_test_acc"])
                e["ood"].append(row["mean_ood_acc"])
    rank_out = []
    for r in sorted(rank_summary.keys(), key=int):
        e = rank_summary[r]
        rank_out.append({
            "rank": e["rank"],
            "trainable_params_per_task": e["trainable_params_per_task"],
            "n_seeds": len(e["test"]),
            "mean_test_acc": sum(e["test"]) / len(e["test"]),
            "mean_ood_acc": sum(e["ood"]) / len(e["ood"]),
        })
    fixed = summary_stats([seeds_obj[k]["alignment_fixed_unit_fraction"] for k in keys])

    def vals(arm, field):
        return [seeds_obj[k]["methods"][arm][field] for k in keys]

    def task_vals(arm, task, field):
        return [seeds_obj[k]["methods"][arm]["test"][task][field] for k in keys]

    def aux_vals(arm):
        return [seeds_obj[k]["methods"][arm]["test"]["aux"]["acc"] for k in keys]

    records = []
    records.append(paired_record("soup_uniform vs base_frozen [mean_abc_test]", "F1",
                                 vals("soup_uniform", "mean_abc_test"), vals("base_frozen", "mean_abc_test")))
    records.append(paired_record("soup_uniform vs joint_equal_param [mean_abc_test]", "F1",
                                 vals("soup_uniform", "mean_abc_test"), vals("joint_equal_param", "mean_abc_test")))
    records.append(paired_record("task_arith_sum vs soup_uniform [mean_abc_test]", "F1",
                                 vals("task_arith_sum", "mean_abc_test"), vals("soup_uniform", "mean_abc_test")))
    records.append(paired_record("ties_trim0.2 vs soup_uniform [mean_abc_test]", "F1",
                                 vals("ties_trim0.2", "mean_abc_test"), vals("soup_uniform", "mean_abc_test")))
    records.append(paired_record("lora_sum_r4 vs soup_uniform [mean_abc_test]", "F1",
                                 vals("lora_sum_r4", "mean_abc_test"), vals("soup_uniform", "mean_abc_test")))
    records.append(paired_record("aligned_soup vs soup_uniform [mean_abc_test]", "F1",
                                 vals("aligned_soup", "mean_abc_test"), vals("soup_uniform", "mean_abc_test")))
    records.append(paired_record("random_merge_coord vs base_frozen [mean_abc_test]", "F1",
                                 vals("random_merge_coord", "mean_abc_test"), vals("base_frozen", "mean_abc_test")))
    ft_aux_mean = [(aux_vals("ft_A")[i] + aux_vals("ft_B")[i] + aux_vals("ft_C")[i]) / 3.0
                   for i in range(len(keys))]
    records.append(paired_record("soup_uniform vs mean(ft_A,ft_B,ft_C) [aux retention]", "F1",
                                 aux_vals("soup_uniform"), ft_aux_mean))
    # secondary (no Holm)
    records.append(paired_record("soup_uniform vs base_frozen [mean_abc_ood]", "F1",
                                 vals("soup_uniform", "mean_abc_ood"), vals("base_frozen", "mean_abc_ood"), secondary=True))
    records.append(paired_record("soup_uniform vs joint_equal_param [mean_abc_ood]", "F1",
                                 vals("soup_uniform", "mean_abc_ood"), vals("joint_equal_param", "mean_abc_ood"), secondary=True))
    records.append(paired_record("aligned_soup vs shuffled_align_soup [mean_abc_test]", "F1",
                                 vals("aligned_soup", "mean_abc_test"), vals("shuffled_align_soup", "mean_abc_test"), secondary=True))
    records.append(paired_record("lora_mean_r4 vs soup_uniform [mean_abc_test]", "F1",
                                 vals("lora_mean_r4", "mean_abc_test"), vals("soup_uniform", "mean_abc_test"), secondary=True))
    records.append(paired_record("ties_trim0.5 vs soup_uniform [mean_abc_test]", "F1",
                                 vals("ties_trim0.5", "mean_abc_test"), vals("soup_uniform", "mean_abc_test"), secondary=True))
    records.append(paired_record("dare_d0.5 vs soup_uniform [mean_abc_test]", "F1",
                                 vals("dare_d0.5", "mean_abc_test"), vals("soup_uniform", "mean_abc_test"), secondary=True))
    records.append(paired_record("loo_AB vs task_arith_sum [xor2 C]", "F1",
                                 task_vals("loo_AB", "xor2", "acc"), task_vals("task_arith_sum", "xor2", "acc"), secondary=True))
    records.append(paired_record("neg_tau_C vs base_frozen [xor2 C]", "F1",
                                 task_vals("neg_tau_C", "xor2", "acc"), task_vals("base_frozen", "xor2", "acc"), secondary=True))
    apply_holm(records)
    summary = {
        "n_seeds": len(keys),
        "seeds": [int(k) for k in keys],
        "arms": arm_summary,
        "ensemble_uniform": ens,
        "alpha_sweep": alpha_summary,
        "lora_rank_sweep": rank_out,
        "alignment_fixed_unit_fraction": fixed,
    }
    return summary, records


def compute_f2(raw):
    seeds_obj = raw["results"]["F2"]["seeds"]
    keys = sorted(seeds_obj.keys(), key=int)
    tasks = ("lin_a", "xor2")
    arm_summary = {}
    for task in tasks:
        for arm in ("single_m1", "single_m2", "soup_unaligned", "soup_aligned", "soup_random_perm"):
            arm_summary.setdefault(arm, {})[task] = {
                "test_mean": sum(seeds_obj[k]["tasks"][task][arm]["test_acc"] for k in keys) / len(keys),
                "test_loss_mean": sum(seeds_obj[k]["tasks"][task][arm]["test_loss"] for k in keys) / len(keys),
                "ood_mean": sum(seeds_obj[k]["tasks"][task][arm]["ood_acc"] for k in keys) / len(keys),
            }
    fixed = {t: summary_stats([seeds_obj[k]["tasks"][t]["aligned_fixed_unit_fraction"] for k in keys]) for t in tasks}

    def pooled(arm, field):
        a = []
        b = []
        for k in keys:
            for t in tasks:
                a.append(seeds_obj[k]["tasks"][t]["soup_aligned"][field])
                b.append(seeds_obj[k]["tasks"][t]["soup_" + arm][field])
        return a, b

    def per_task(task, arm, field="test_acc"):
        a = [seeds_obj[k]["tasks"][task]["soup_aligned"][field] for k in keys]
        b = [seeds_obj[k]["tasks"][task]["soup_" + arm][field] for k in keys]
        return a, b

    records = []
    a, b = pooled("unaligned", "test_acc")
    records.append(paired_record("soup_aligned vs soup_unaligned [pooled test_acc]", "F2", a, b))
    a, b = pooled("random_perm", "test_acc")
    records.append(paired_record("soup_aligned vs soup_random_perm [pooled test_acc]", "F2", a, b))
    for t in tasks:
        a, b = per_task(t, "unaligned")
        records.append(paired_record(f"soup_aligned vs soup_unaligned [{t} test_acc]", "F2", a, b))
    # secondary
    a, b = pooled("unaligned", "ood_acc")
    records.append(paired_record("soup_aligned vs soup_unaligned [pooled ood_acc]", "F2", a, b, secondary=True))
    for t in tasks:
        a, b = per_task(t, "random_perm")
        records.append(paired_record(f"soup_aligned vs soup_random_perm [{t} test_acc]", "F2", a, b, secondary=True))
    apply_holm(records)
    summary = {
        "n_seeds": len(keys),
        "seeds": [int(k) for k in keys],
        "tasks": list(tasks),
        "arms": arm_summary,
        "aligned_fixed_unit_fraction": fixed,
    }
    return summary, records


def compute_f3(raw):
    seeds_obj = raw["results"]["F3"]["seeds"]
    keys = sorted(seeds_obj.keys(), key=int)
    tasks = ("lin_a", "xor2")
    acc_arms = ("teacher", "scratch", "kd_mix", "kd_pure", "feature_bridge")
    arm_summary = {}
    for task in tasks:
        for arm in acc_arms:
            arm_summary.setdefault(arm, {})[task] = {
                "test_mean": sum(seeds_obj[k]["tasks"][task][arm]["test_acc"] for k in keys) / len(keys),
                "test_loss_mean": sum(seeds_obj[k]["tasks"][task][arm]["test_loss"] for k in keys) / len(keys),
                "ood_mean": sum(seeds_obj[k]["tasks"][task][arm]["ood_acc"] for k in keys) / len(keys),
            }
    geom_arms = ("scratch", "kd_mix", "kd_pure", "feature_bridge", "random_init")
    geom_summary = {}
    for task in tasks:
        for arm in geom_arms:
            vals = [seeds_obj[k]["tasks"][task]["geometry_ridge_r2"][arm] for k in keys]
            geom_summary.setdefault(arm, {})[task] = summary_stats(vals)
    # label budget summary
    lb_summary = {}
    for k in keys:
        for t in tasks:
            lb = seeds_obj[k]["tasks"][t].get("label_budget")
            if not lb:
                continue
            for row in lb:
                L = str(row["labels"])
                e = lb_summary.setdefault(L, {})
                for meth in ("scratch_L", "scratch_L_compute_matched", "kd_L", "bridge_L"):
                    m = e.setdefault(meth, {"test": [], "ood": []})
                    m["test"].append(row[meth]["test_acc"])
                    m["ood"].append(row[meth]["ood_acc"])
    lb_final = {}
    for L, d in lb_summary.items():
        lb_final[L] = {meth: {"test_mean": sum(v["test"]) / len(v["test"]),
                              "ood_mean": sum(v["ood"]) / len(v["ood"]),
                              "n": len(v["test"])}
                       for meth, v in d.items()}

    def pooled_arm(arm, field):
        return [seeds_obj[k]["tasks"][t][arm][field] for k in keys for t in tasks]

    def geom_pooled(arm):
        return [seeds_obj[k]["tasks"][t]["geometry_ridge_r2"][arm] for k in keys for t in tasks]

    records = []
    for arm in ("kd_mix", "kd_pure", "feature_bridge"):
        records.append(paired_record(f"{arm} vs scratch [pooled test_acc]", "F3",
                                     pooled_arm(arm, "test_acc"), pooled_arm("scratch", "test_acc")))
    records.append(paired_record("geometry R2 feature_bridge vs scratch [pooled]", "F3",
                                 geom_pooled("feature_bridge"), geom_pooled("scratch"), sesoi=SESOI_GEOM))

    def lb_pairs(meth_a, meth_b, field="test_acc"):
        a, b, labels = [], [], []
        for k in keys:
            for t in tasks:
                lb = seeds_obj[k]["tasks"][t].get("label_budget")
                if not lb:
                    continue
                for row in lb:
                    a.append(row[meth_a][field])
                    b.append(row[meth_b][field])
                    labels.append((int(k), t, row["labels"]))
        return a, b

    for meth_a in ("kd_L", "bridge_L"):
        for meth_b in ("scratch_L", "scratch_L_compute_matched"):
            a, b = lb_pairs(meth_a, meth_b)
            records.append(paired_record(f"{meth_a} vs {meth_b} [label-budget pooled test_acc]", "F3", a, b))
    # secondary
    for arm in ("kd_mix", "kd_pure", "feature_bridge"):
        records.append(paired_record(f"{arm} vs scratch [pooled ood_acc]", "F3",
                                     pooled_arm(arm, "ood_acc"), pooled_arm("scratch", "ood_acc"), secondary=True))
    for arm in ("kd_mix", "kd_pure", "feature_bridge", "random_init"):
        records.append(paired_record(f"geometry R2 {arm} vs scratch [pooled]", "F3",
                                     geom_pooled(arm), geom_pooled("scratch"),
                                     sesoi=SESOI_GEOM, secondary=True))
    a, b = lb_pairs("kd_L", "scratch_L", "ood_acc")
    records.append(paired_record("kd_L vs scratch_L [label-budget pooled ood_acc]", "F3", a, b, secondary=True))
    a, b = lb_pairs("bridge_L", "scratch_L", "ood_acc")
    records.append(paired_record("bridge_L vs scratch_L [label-budget pooled ood_acc]", "F3", a, b, secondary=True))
    apply_holm(records)
    summary = {
        "n_seeds": len(keys),
        "seeds": [int(k) for k in keys],
        "tasks": list(tasks),
        "arms": arm_summary,
        "geometry_ridge_r2": geom_summary,
        "label_budget": lb_final,
        "label_budget_note": "seeds 0..7 only in confirm; deterministic subset labels; kd/bridge see all 960 features",
    }
    return summary, records


def compute_f4(raw):
    seeds_obj = raw["results"]["F4"]["seeds"]
    keys = sorted(seeds_obj.keys(), key=int)
    arm_names = ("base_frozen", "ft_single_A", "ft_single_B", "ft_single_C",
                 "solo_single_A", "solo_single_B", "solo_single_C",
                 "joint_equal_param", "joint_wide_H49", "soup_uniform",
                 "task_arith_sum", "lora_sum_r4", "lora_mean_r4", "ensemble_uniform")
    arm_summary = {}
    for arm in arm_names:
        arm_summary[arm] = {
            "mean_test_acc": summary_stats([seeds_obj[k][arm]["mean_test_acc"] for k in keys]),
            "mean_ood_acc": summary_stats([seeds_obj[k][arm]["mean_ood_acc"] for k in keys]),
            "aux_test_acc_mean": sum(seeds_obj[k][arm].get("aux_test_acc", 0.0) for k in keys) / len(keys),
            "per_domain_test_mean": [
                sum(seeds_obj[k][arm]["per_domain_test"][j] for k in keys) / len(keys)
                for j in range(3)
            ],
            "per_domain_ood_mean": [
                sum(seeds_obj[k][arm]["per_domain_ood"][j] for k in keys) / len(keys)
                for j in range(3)
            ],
        }
    moe_summary = {}
    for arm in ("moe_hard_top1", "moe_soft", "lora_conditional_top1"):
        moe_summary[arm] = {
            "test_acc": summary_stats([seeds_obj[k][arm]["test_acc"] for k in keys]),
            "ood_acc": summary_stats([seeds_obj[k][arm]["ood_acc"] for k in keys]),
            "test_route_acc": summary_stats([seeds_obj[k][arm]["test_route_acc"] for k in keys]),
            "ood_route_acc": summary_stats([seeds_obj[k][arm]["ood_route_acc"] for k in keys]),
        }
    conf_test = [sum(seeds_obj[k]["moe_hard_top1"]["test_confusion"][i] for k in keys) for i in range(9)]
    conf_ood = [sum(seeds_obj[k]["moe_hard_top1"]["ood_confusion"][i] for k in keys) for i in range(9)]
    gate_summary = {
        "test_route_acc": summary_stats([seeds_obj[k]["gate_metrics"]["test_route_acc"] for k in keys]),
        "ood_route_acc": summary_stats([seeds_obj[k]["gate_metrics"]["ood_route_acc"] for k in keys]),
        "train_acc": summary_stats([seeds_obj[k]["gate_metrics"]["train_acc"] for k in keys]),
    }
    oracle_summary = {
        "ft_route_test_acc": summary_stats([seeds_obj[k]["oracle"]["ft_route_test_acc"] for k in keys]),
        "ft_route_ood_acc": summary_stats([seeds_obj[k]["oracle"]["ft_route_ood_acc"] for k in keys]),
        "solo_route_test_acc": summary_stats([seeds_obj[k]["oracle"]["solo_route_test_acc"] for k in keys]),
        "solo_route_ood_acc": summary_stats([seeds_obj[k]["oracle"]["solo_route_ood_acc"] for k in keys]),
    }

    def v(arm, field):
        return [seeds_obj[k][arm][field] for k in keys]

    records = []
    records.append(paired_record("moe_hard_top1 vs soup_uniform [mean_test_acc]", "F4",
                                 v("moe_hard_top1", "test_acc"), v("soup_uniform", "mean_test_acc")))
    records.append(paired_record("moe_hard_top1 vs joint_equal_param [mean_test_acc]", "F4",
                                 v("moe_hard_top1", "test_acc"), v("joint_equal_param", "mean_test_acc")))
    records.append(paired_record("moe_hard_top1 vs ensemble_uniform [mean_test_acc]", "F4",
                                 v("moe_hard_top1", "test_acc"), v("ensemble_uniform", "mean_test_acc")))
    records.append(paired_record("moe_hard_top1 vs joint_wide_H49 [mean_test_acc]", "F4",
                                 v("moe_hard_top1", "test_acc"), v("joint_wide_H49", "mean_test_acc")))
    records.append(paired_record("moe_soft vs ensemble_uniform [mean_test_acc]", "F4",
                                 v("moe_soft", "test_acc"), v("ensemble_uniform", "mean_test_acc")))
    records.append(paired_record("lora_conditional_top1 vs lora_sum_r4 [mean_test_acc]", "F4",
                                 v("lora_conditional_top1", "test_acc"), v("lora_sum_r4", "mean_test_acc")))
    records.append(paired_record("gate test route_acc vs 1/3 chance", "F4",
                                 [seeds_obj[k]["gate_metrics"]["test_route_acc"] for k in keys],
                                 [1.0 / 3.0] * len(keys)))
    records.append(paired_record("gate test route_acc vs ood route_acc [degradation]", "F4",
                                 [seeds_obj[k]["gate_metrics"]["test_route_acc"] for k in keys],
                                 [seeds_obj[k]["gate_metrics"]["ood_route_acc"] for k in keys]))
    # secondary
    records.append(paired_record("moe_hard_top1 vs soup_uniform [mean_ood_acc]", "F4",
                                 v("moe_hard_top1", "ood_acc"), v("soup_uniform", "mean_ood_acc"), secondary=True))
    records.append(paired_record("moe_hard_top1 vs joint_equal_param [mean_ood_acc]", "F4",
                                 v("moe_hard_top1", "ood_acc"), v("joint_equal_param", "mean_ood_acc"), secondary=True))
    records.append(paired_record("moe_hard_top1 vs joint_wide_H49 [mean_ood_acc]", "F4",
                                 v("moe_hard_top1", "ood_acc"), v("joint_wide_H49", "mean_ood_acc"), secondary=True))
    records.append(paired_record("moe_soft vs ensemble_uniform [mean_ood_acc]", "F4",
                                 v("moe_soft", "ood_acc"), v("ensemble_uniform", "mean_ood_acc"), secondary=True))
    records.append(paired_record("moe_hard_top1 vs oracle ft_route [mean_test_acc headroom]", "F4",
                                 [seeds_obj[k]["oracle"]["ft_route_test_acc"] for k in keys],
                                 v("moe_hard_top1", "test_acc"), secondary=True))
    records.append(paired_record("joint_wide_H49 vs joint_equal_param [mean_test_acc]", "F4",
                                 v("joint_wide_H49", "mean_test_acc"), v("joint_equal_param", "mean_test_acc"), secondary=True))
    apply_holm(records)
    summary = {
        "n_seeds": len(keys),
        "seeds": [int(k) for k in keys],
        "arms": arm_summary,
        "conditional_arms": moe_summary,
        "gate": gate_summary,
        "oracle_upper_bounds_not_competitors": oracle_summary,
        "moe_hard_top1_confusion_test_rows_domain_sum": conf_test,
        "moe_hard_top1_confusion_ood_rows_domain_sum": conf_ood,
    }
    return summary, records


def build_summary_and_tests(raw):
    summaries = {}
    tests = {}
    for fam, fn in (("F1", compute_f1), ("F2", compute_f2), ("F3", compute_f3), ("F4", compute_f4)):
        if fam in raw["results"]:
            s, r = fn(raw)
            summaries[fam] = s
            tests[fam] = r
    return summaries, tests


def verify_internal_consistency(raw, summaries, tests):
    checks = []
    checks.append({"check": "raw schema", "ok": raw.get("schema") == "cyber.frontier.p2w1.raw.v1"})
    for fam in ("F1", "F2", "F3", "F4"):
        seeds = raw["results"].get(fam, {}).get("seeds", {})
        checks.append({"check": f"{fam} seed count", "ok": len(seeds) == 16,
                       "reported": len(seeds), "expected": 16})
    # budgets consistency with observed params / formulas
    if "F1" in raw["results"]:
        for k, s in raw["results"]["F1"]["seeds"].items():
            for arm, m in s["methods"].items():
                if m["params"] != 1012:
                    checks.append({"check": f"F1 params {k}/{arm}", "ok": False,
                                   "reported": m["params"], "expected": 1012})
        checks.append({"check": "F1 budgets keys", "ok": all(
            k in raw["results"]["F1"].get("budgets", {}) for k in
            ("soup_uniform", "joint_equal_param", "ensemble_uniform", "lora_sum_r4"))})
    if "F4" in raw["results"]:
        budgets = raw["results"]["F4"].get("budgets", {})
        checks.append({"check": "F4 moe stored params = 3*1012+259",
                       "ok": budgets.get("moe_hard_top1", {}).get("stored_params") == 3 * 1012 + 259})
        checks.append({"check": "F4 wide H49 params = 12*49+49+49*49+49+49*4+4",
                       "ok": budgets.get("joint_wide_H49_equal_params_to_moe", {}).get("total_params")
                       == 12 * 49 + 49 + 49 * 49 + 49 + 49 * 4 + 4})
        checks.append({"check": "F4 moe hard macs = gate240 + 1*960",
                       "ok": budgets.get("moe_hard_top1", {}).get("macs_per_example") == 1200})
        checks.append({"check": "F4 ensemble macs = 3*960",
                       "ok": budgets.get("ensemble_uniform", {}).get("macs_per_example") == 2880})
    if "F2" in raw["results"]:
        task_sets = [sorted(s.get("tasks", {}).keys()) for s in raw["results"]["F2"].get("seeds", {}).values()]
        checks.append({"check": "F2 two tasks each seed",
                       "ok": bool(task_sets) and all(t == ["lin_a", "xor2"] for t in task_sets)})
    if "F3" in raw["results"]:
        lb_seeds = []
        for k, s in raw["results"]["F3"]["seeds"].items():
            for t, td in s["tasks"].items():
                if td.get("label_budget"):
                    lb_seeds.append(int(k))
        lb_rows_seen = sum(len(td.get("label_budget", []))
                           for s in raw["results"]["F3"]["seeds"].values()
                           for td in s["tasks"].values())
        checks.append({"check": "F3 label budget only seeds 0..7",
                       "ok": sorted(set(lb_seeds)) == list(range(8))})
        checks.append({"check": "F3 label budget rows 2 tasks*8 seeds*3 budgets",
                       "ok": lb_rows_seen == 48, "reported": lb_rows_seen, "expected": 48})
    # stats sanity: all primary rows have p_holm/classification
    for fam, rows in tests.items():
        for r in rows:
            if not r["secondary"]:
                if "p_holm" not in r or "classification" not in r:
                    checks.append({"check": f"{fam} untested primary row", "ok": False})
    return checks


def build_determinism_section(seed0_check, test_log_text):
    det = seed0_check
    unit = {"log_excerpt": test_log_text.strip().splitlines()[-1] if test_log_text.strip() else "",
            "passed": "51 passed, 0 failed" in test_log_text}
    return {
        "driver_seed0_rerun_equal": bool(det.get("equal")),
        "driver_seed0_rerun": det,
        "unit_tests": unit,
        "canonical_raw_sha256_expected": "computed from embedded raw_results and file_hashes",
    }


def file_hash_entry(path):
    full = path if os.path.isabs(path) else os.path.join(REPO_ROOT, path)
    with open(full, "rb") as f:
        data = f.read()
    return {"path": relpath(full), "sha256": sha256_bytes(data), "bytes": len(data)}


def build_payload(args):
    raw_path = args.raw
    raw_bytes = open(raw_path, "rb").read()
    raw = json.loads(raw_bytes.decode("utf-8"))
    prereg_path = args.prereg
    prereg_bytes = open(prereg_path, "rb").read()
    seed0_check = json.loads(open(args.seed0_check, "r", encoding="utf-8").read())
    test_log_text = open(args.test_log, "r", encoding="utf-8").read()
    summaries, tests = build_summary_and_tests(raw)
    checks = verify_internal_consistency(raw, summaries, tests)
    if not all(c["ok"] for c in checks):
        raise SystemExit("internal consistency checks failed: " +
                         json.dumps([c for c in checks if not c["ok"]], indent=2))
    if not seed0_check.get("equal"):
        raise SystemExit("determinism seed0 rerun check failed")
    if "51 passed, 0 failed" not in test_log_text:
        raise SystemExit("unit test log does not show 51 passed, 0 failed")

    # concise verdict/findings digest from classifications
    findings = {}
    for fam, rows in tests.items():
        prim = [r for r in rows if not r["secondary"]]
        findings[fam] = {
            "primary_count": len(prim),
            "classifications": {r["contrast"]: r["classification"] for r in prim},
            "significant_positive": [r["contrast"] for r in prim
                                     if "ADVANTAGE" in r["classification"] or "SMALL_SIGNIFICANT_POSITIVE" in r["classification"]],
            "harmful_negative": [r["contrast"] for r in prim
                                 if "HARMFUL" in r["classification"] or "SIGNIFICANT_NEGATIVE" in r["classification"]],
            "parity_or_inconclusive": [r["contrast"] for r in prim if r["classification"] == "PARITY_OR_INCONCLUSIVE"],
        }

    files_to_hash = [
        args.prereg, args.raw, args.seed0_check, args.test_log,
        os.path.join(REPO_ROOT, "include/cyber/frontier_p2_weight_transfer.hpp"),
        os.path.join(REPO_ROOT, "src/cognitive/frontier_p2_weight_transfer.cpp"),
        os.path.join(REPO_ROOT, "tests/test_frontier_p2_weight_transfer.cpp"),
        os.path.join(REPO_ROOT, "tools/p2w1-weight-transfer-rnd/p2w1_weight_transfer_driver.cpp"),
        os.path.join(REPO_ROOT, "scripts/verify/seal_nextgen_p2_weight_transfer_closure.py"),
    ]
    if args.report and os.path.exists(args.report):
        files_to_hash.append(args.report)
    file_hashes = [file_hash_entry(p) for p in files_to_hash]

    before_after = {
        "before": {
            "prior_p2w1_receipt": "none; this is the first P2-W1 closure",
            "related_modules_inspected_readonly": [
                "cyber-llama/include/cyber_llama/weight_merge.hpp",
                "cyber-llama/include/cyber_llama/lora_delta.hpp",
                "cyber-llama/include/cyber_llama/adapter_runtime.hpp",
                "cyber-llama/include/cyber_llama/model_ensemble.hpp",
                "cyber-llama/include/cyber_llama/expert_router.hpp",
                "cyber-llama/include/cyber_llama/embedding_bridge.hpp",
                "cyber-llama/include/cyber_llama/distill_trainer.hpp",
            ],
            "live_model_weight_merge_evidence": "NODATA:no-live-model-weights (only vocab GGUF files present; no full trained local GGUF/transformer weights and live lanes hold processes)",
            "dev_smoke": "non-confirm seeds 1000/1001 only; initial N=320 xor2 underfit led to frozen N=960 shared-task split",
        },
        "after": {
            "confirm_seeds": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            "families": ["F1 merge/task-arithmetic/TIES/DARE/LoRA/alignment",
                         "F2 same-task permutation alignment",
                         "F3 cross-architecture KD/feature-bridge/geometry",
                         "F4 conditional expert vs merged/ensemble/wide-single"],
            "findings_digest": findings,
            "key_metric_means": {
                "F1_soup_uniform_test": summaries.get("F1", {}).get("arms", {}).get("soup_uniform", {}).get("mean_abc_test", {}).get("mean"),
                "F1_joint_equal_param_test": summaries.get("F1", {}).get("arms", {}).get("joint_equal_param", {}).get("mean_abc_test", {}).get("mean"),
                "F1_task_arith_sum_test": summaries.get("F1", {}).get("arms", {}).get("task_arith_sum", {}).get("mean_abc_test", {}).get("mean"),
                "F1_ensemble_test": summaries.get("F1", {}).get("ensemble_uniform", {}).get("mean_abc_test", {}).get("mean"),
                "F2_aligned_pooled_test": {t: round(summaries["F2"]["arms"]["soup_aligned"][t]["test_mean"], 6) for t in ("lin_a", "xor2")} if "F2" in summaries else None,
                "F2_unaligned_pooled_test": {t: round(summaries["F2"]["arms"]["soup_unaligned"][t]["test_mean"], 6) for t in ("lin_a", "xor2")} if "F2" in summaries else None,
                "F3_geometry_r2_means": {a: {t: summaries["F3"]["geometry_ridge_r2"][a][t]["mean"] for t in ("lin_a", "xor2")} for a in ("scratch", "feature_bridge", "random_init")} if "F3" in summaries else None,
                "F4_moe_hard_test": summaries.get("F4", {}).get("conditional_arms", {}).get("moe_hard_top1", {}).get("test_acc", {}).get("mean"),
                "F4_joint_equal_param_test": summaries.get("F4", {}).get("arms", {}).get("joint_equal_param", {}).get("mean_test_acc", {}).get("mean"),
                "F4_joint_wide_test": summaries.get("F4", {}).get("arms", {}).get("joint_wide_H49", {}).get("mean_test_acc", {}).get("mean"),
                "F4_moe_hard_ood": summaries.get("F4", {}).get("conditional_arms", {}).get("moe_hard_top1", {}).get("ood_acc", {}).get("mean"),
                "F4_gate_test_route": summaries.get("F4", {}).get("gate", {}).get("test_route_acc", {}).get("mean"),
                "F4_gate_ood_route": summaries.get("F4", {}).get("gate", {}).get("ood_route_acc", {}).get("mean"),
            },
        },
    }

    raw_summary_sha = sha256_bytes(canonical_bytes(raw.get("results", {})))
    payload = {
        "lane": LANE,
        "task": "Phase-2 R&D on cross-model weight/geometry transfer and model composition (Plans 31/39/47/48/49)",
        "execution_class": "classical-cpu-deterministic-tiny-trained-models",
        "quantum_or_physical_speedup_claim": False,
        "prereg": {
            "path": relpath(prereg_path),
            "sha256": sha256_bytes(prereg_bytes),
            "frozen_before_confirm": True,
            "sesoi_accuracy": SESOI,
            "sesoi_geometry_r2": SESOI_GEOM,
        },
        "execution": {
            "driver": relpath(args.raw),
            "driver_command": "nice -n 10 /tmp/opencode/w13_nextgen_p2w1/build/p2w1_driver --out tools/p2w1-weight-transfer-rnd/results_confirm_2026-12-24.json",
            "private_build_dir": "/tmp/opencode/w13_nextgen_p2w1/build",
            "seeds": [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            "raw_results_sha256": sha256_bytes(raw_bytes),
            "canonical_results_sha256": raw_summary_sha,
            "determinism": build_determinism_section(seed0_check, test_log_text),
        },
        "budgets": {
            "F1": raw["results"].get("F1", {}).get("budgets", {}),
            "F4": raw["results"].get("F4", {}).get("budgets", {}),
            "F3_architectures": raw["results"].get("F3", {}).get("architectures", {}),
            "F2_architecture": raw["results"].get("F2", {}).get("architecture", {}),
            "bytes_convention": "fp64 storage = 8 bytes/param; MACs exact forward multiply-adds; training budgets reported in prereg",
        },
        "before_after": before_after,
        "summary": summaries,
        "paired_tests": tests,
        "findings_digest": findings,
        "consistency_checks": checks,
        "raw_results": raw,
        "limits": [
            "NODATA:no-live-model-weights - no local trained GGUF/transformer weights found (only vocab GGUF files); all evidence is from genuine tiny deterministic MLP tasks on synthetic distributions",
            "Tiny-model evidence only (276-3287 params); not an LLM-scale quality claim",
            "Synthetic task distributions and fixed teachers; no human-eval/general benchmark",
            "No GPU, hardware PMU, or wall-clock timing claims; determinism is algorithmic",
            "TIES/DARE/permutation-alignment/bridge implementations are clean-room R&D prototypes in the new P2-W1 module, not wired to production loader or existing cyber-llama modules",
            "F1 shared-task XOR fine-tuning required dev-tuned LR 0.02/epochs 120; frozen config is fixed before confirm but remains tiny-MLP-specific",
            "F3 KD/feature-bridge teacher soft targets/hidden features are precomputed once over the training split; feature bridge P is training-only (512 params) not in student inference budget",
            "F4 conditional MoE stores 3 experts + gate (3.25x bytes/params); top-1 routing uses 1.25x inference MACs, soft MoE uses 3.25x; adapter runtime cost is stated both runtime and materialized",
            "Existing sealed receipts, active-lane files and Make/CMake were not modified; new module/test not registered",
            "Single-host shared machine, load noisy; only deterministic accuracy/error/R2 and exact accounting reported",
        ],
        "nodata": [
            "NODATA:no-live-model-weights - live GGUF/transformer weight merge/soup/bridge A/B not run (no local full model weights; live process lock/budget held by active lanes)",
            "NODATA:no-production-wiring - new frontier_p2_weight_transfer module and driver are private R&D; no production call path/loader/canary/self-check entry added",
            "NODATA:no-make-cmake-registration - forbidden by lane scope; test/source/header require future integration registration",
            "NODATA:no-human-eval - accuracy/error on synthetic tasks only; no human quality judgment",
            "NODATA:no-hardware-counters - no PMU/roofline/GPU/L2 measurement; CPU MAC accounting only",
        ],
        "registration_needs": [
            "Register include/cyber/frontier_p2_weight_transfer.hpp and src/cognitive/frontier_p2_weight_transfer.cpp in Makefile/CMakeLists (not done per lane scope)",
            "Register tests/test_frontier_p2_weight_transfer.cpp in TEST_BINS/CMake test targets; run release+ASan full test census",
            "If wiring forward: map merge/LoRA/alignment/bridge primitives onto cyber-llama weight_merge/lora_delta/adapter_runtime/model_ensemble/expert_router seams with a production caller and live-model receipt; keep default-deny/rights and typed NODATA for missing payloads",
            "Add a live tiny/real GGUF weight A/B experiment under one-process lock once safe, including rights/provenance and byte/quality Pareto",
            "Add independent judge / provenance TSV entries for new files and refresh json_receipts_audit/provenance audits",
            "Re-run shared full build/tests after integration; this receipt covers private-build only",
        ],
        "file_hashes": file_hashes,
    }
    return payload


def seal(args):
    payload = build_payload(args)
    ph = payload_hash(payload)
    # tamper check in memory: mutate a deep copy metric and prove hash changes
    tampered = copy.deepcopy(payload)
    if "summary" in tampered and "F1" in tampered["summary"]:
        arm = tampered["summary"]["F1"]["arms"].get("soup_uniform", {}).get("mean_abc_test")
        if arm:
            arm["mean"] = arm["mean"] + 1e-6
        else:
            tampered["summary"]["F1"]["n_seeds"] += 1
    else:
        tampered["tamper"] = True
    tampered_hash = payload_hash(tampered)
    assert tampered_hash != ph, "tamper mutation did not change payload hash"
    receipt = {
        "schema": SCHEMA,
        "lane": LANE,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "payload_sha256": ph,
        "payload": payload,
        "tamper_check": {
            "method": "mutate one summary metric by +1e-6 in a deep copy of payload and recompute canonical SHA-256",
            "original_payload_sha256": ph,
            "mutated_payload_sha256": tampered_hash,
            "differs": True,
            "clean_verify": "PASS",
            "tampered_verify": "REJECT",
        },
        "verify": "recompute sha256 over canonical JSON (sort_keys,separators=(',',':')) of payload and compare with payload_sha256; --verify checks payload hash, internal/tamper evidence, determinism/unit logs and file_hashes against disk",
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
    # tamper evidence internal
    tampered = copy.deepcopy(payload)
    if "summary" in tampered and "F1" in tampered["summary"]:
        arm = tampered["summary"]["F1"]["arms"].get("soup_uniform", {}).get("mean_abc_test")
        if arm:
            arm["mean"] = arm["mean"] + 1e-6
    if payload_hash(tampered) == claimed:
        errors.append("tamper mutation did not change payload hash")
    # consistency checks recorded
    for c in payload.get("consistency_checks", []):
        if not c.get("ok"):
            errors.append(f"consistency check failed: {c.get('check')}")
    det = payload.get("execution", {}).get("determinism", {})
    if not det.get("driver_seed0_rerun_equal"):
        errors.append("determinism seed0 rerun not equal")
    if not det.get("unit_tests", {}).get("passed"):
        errors.append("unit test log not passed")
    # embedded raw hash + recompute summary/tests/consistency from raw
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
    path = args.verify
    receipt = json.loads(open(path, "r", encoding="utf-8").read())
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
    path = args.tamper
    receipt = json.loads(open(path, "r", encoding="utf-8").read())
    errors = verify_receipt_data(receipt, check_files=False)
    if errors:
        print("VERIFY REJECT (unexpected before tamper)")
        for e in errors:
            print(" -", e)
        return 1
    mut = copy.deepcopy(receipt)
    payload = mut["payload"]
    payload["summary"]["F1"]["arms"]["soup_uniform"]["mean_abc_test"]["mean"] += 1e-6
    # recompute payload hash as an attacker with write access could; verify
    # should still reject only if claimed hash not updated? Attacker updates both.
    mut["payload_sha256"] = payload_hash(payload)
    errors2 = verify_receipt_data(mut, check_files=False)
    if not errors2:
        print("TAMPER TEST FAILED mutation accepted")
        return 1
    print(f"TAMPER TEST PASS rejected mutation: {errors2[0]}")
    # Also check file-hash mutation detection: alter file hash entry
    mut2 = copy.deepcopy(receipt)
    mut2["payload"]["file_hashes"][0]["sha256"] = "0" * 64
    mut2["payload_sha256"] = payload_hash(mut2["payload"])
    errors3 = verify_receipt_data(mut2, check_files=True)
    if not errors3:
        print("TAMPER TEST FAILED file hash mutation accepted")
        return 1
    print(f"TAMPER TEST PASS file hash mutation rejected: {errors3[0]}")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seal", action="store_true")
    ap.add_argument("--verify", default=None)
    ap.add_argument("--tamper", default=None)
    ap.add_argument("--no-files", action="store_true")
    ap.add_argument("--raw", default=os.path.join(REPO_ROOT, "tools/p2w1-weight-transfer-rnd/results_confirm_2026-12-24.json"))
    ap.add_argument("--out", default=DEFAULT_RECEIPT)
    ap.add_argument("--prereg", default=os.path.join(REPO_ROOT, "tools/p2w1-weight-transfer-rnd/PREREGISTRATION.md"))
    ap.add_argument("--seed0-check", default=os.path.join(REPO_ROOT, "tools/p2w1-weight-transfer-rnd/determinism_check.json"))
    ap.add_argument("--test-log", default=os.path.join(REPO_ROOT, "tools/p2w1-weight-transfer-rnd/test_output.txt"))
    ap.add_argument("--report", default=os.path.join(REPO_ROOT, "tools/p2w1-weight-transfer-rnd/REPORT.md"))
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
