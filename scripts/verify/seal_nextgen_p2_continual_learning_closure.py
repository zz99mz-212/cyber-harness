#!/usr/bin/env python3
"""Seal / verify the P2-CL1 Phase-2 continual-learning closure receipt.

Modes:
  --seal   build canonical payload from raw driver JSON + prereg + dev selection
           + determinism + unit logs + report, independently recompute all
           summaries, paired tests, Holm/classifications, budget identities and
           consistency checks, write receipt with payload_sha256 + file hashes.
  --verify recompute payload_sha256, verify file hashes, independently recompute
           summaries/tests/budgets from embedded raw_results and compare against
           embedded payload summary/paired tests/findings/consistency checks.
  --tamper mutate payload summary metric / raw metric / file hash in deep
           copies and prove verify rejects every mutation.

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

SCHEMA = "cyber.nextgen.p2_continual_learning_closure.receipt.v1"
LANE = "P2-CL1"
RAW_SCHEMA = "cyber.p2cl1.raw.v1"
SESOI = 0.02
UNIT_PASS_LINE = "P2-CL1 tests: 89 passed, 0 failed"
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOL_DIR = os.path.join(REPO_ROOT, "tools", "p2cl1-continual-learning-rnd")
DEFAULT_RECEIPT = os.path.join(REPO_ROOT, "reports", "receipts",
                               "nextgen_p2_continual_learning_closure.json")

METHODS = [
    "naive", "replay_balanced", "replay_random", "replay_kd", "ewc", "si",
    "lora_iso_r2", "lora_iso_r4", "shared_lora", "prefix_prompt",
    "frozen_probe", "frozen_no_adapt", "moe_gated", "progressive_taskid",
    "soup", "joint_multitask", "fresh_single_task",
    "dense_matched_lora_h40", "dense_matched_lora_h40_replay",
    "dense_matched_lora_h54", "dense_matched_prompt_h26",
    "wide_naive_h70", "wide_naive_h66",
]
PRIMARY_PAIRS = [
    ("replay_balanced", "naive"),
    ("replay_random", "replay_balanced"),
    ("replay_kd", "replay_balanced"),
    ("replay_kd", "naive"),
    ("ewc", "naive"),
    ("si", "naive"),
    ("lora_iso_r2", "dense_matched_lora_h40"),
    ("lora_iso_r2", "prefix_prompt"),
    ("prefix_prompt", "dense_matched_prompt_h26"),
    ("moe_gated", "naive"),
    ("moe_gated", "wide_naive_h70"),
    ("progressive_taskid", "naive"),
    ("progressive_taskid", "wide_naive_h66"),
    ("soup", "naive"),
    ("soup", "joint_multitask"),
    ("soup", "fresh_single_task"),
    ("shared_lora", "naive"),
    ("shared_lora", "lora_iso_r2"),
]
FORGETTING_PAIRS = [
    ("replay_balanced", "naive"), ("replay_kd", "naive"),
    ("replay_kd", "replay_balanced"), ("ewc", "naive"), ("si", "naive"),
    ("lora_iso_r2", "dense_matched_lora_h40"),
    ("progressive_taskid", "naive"),
]
ECE_PAIRS = [
    ("replay_kd", "naive"), ("ewc", "naive"), ("si", "naive"),
    ("lora_iso_r2", "dense_matched_lora_h40"),
    ("prefix_prompt", "dense_matched_prompt_h26"),
    ("moe_gated", "naive"), ("progressive_taskid", "naive"),
    ("soup", "naive"),
]
SEEDS = [str(s) for s in range(12)]
ORDERS = ["0", "1", "2"]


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


def paired_record(name, family, metric, a_vals, b_vals, sesoi=SESOI,
                  secondary=False, direction="positive_better"):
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
        "contrast": name, "family": family, "metric": metric,
        "direction": direction, "secondary": secondary, "n_pairs": n,
        "mean_a": mean_a, "mean_b": mean_b, "mean_delta": mean_d,
        "wins": wins, "losses": losses, "ties": ties,
        "sign_p": sign_p, "sign_flip_p": flip_p, "bootstrap_ci95": ci,
        "sesoi": sesoi, "p_raw_for_holm": flip_p if flip_p is not None else sign_p,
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
                                           r["bootstrap_ci95"][1], r["sesoi"])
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
# Raw extraction / summary recomputation
# ---------------------------------------------------------------------------
def seed_order_obj(raw, seed, order):
    return raw["results"]["seeds"][seed]["orders"][order]["methods"]


def per_seed_metric_means(raw, method, metric):
    out = []
    for seed in SEEDS:
        vals = [seed_order_obj(raw, seed, o)[method][metric] for o in ORDERS]
        out.append(sum(vals) / len(vals))
    return out


def compute_summary(raw):
    if raw.get("schema") != RAW_SCHEMA or raw.get("lane") != LANE:
        raise ValueError("raw schema/lane mismatch")
    methods = sorted(seed_order_obj(raw, "0", "0").keys())
    metrics = ["test_avg", "ood_avg", "forgetting", "bwt", "ece_test", "ece_ood"]
    summary_methods = {}
    for m in methods:
        entry = {}
        for metric in metrics:
            entry[metric] = summary_stats(
                per_seed_metric_means(raw, m, metric))
        if m == "moe_gated":
            entry["gate_route_acc"] = summary_stats(
                per_seed_metric_means(raw, m, "gate_route_acc"))
        # per-task means over all seeds/orders
        for key, name in (("task_test_score", "task_test_score_mean"),
                          ("task_ood_score", "task_ood_score_mean")):
            arr = []
            for t in range(8):
                vals = [seed_order_obj(raw, s, o)[m][key][t]
                        for s in SEEDS for o in ORDERS]
                arr.append(sum(vals) / len(vals))
            entry[name] = arr
        summary_methods[m] = entry
    per_order = {}
    for o in ORDERS:
        per_order[o] = {}
        for m in methods:
            entry = {}
            for metric in ("test_avg", "ood_avg", "forgetting", "bwt",
                           "ece_test"):
                vals = [seed_order_obj(raw, s, o)[m][metric] for s in SEEDS]
                entry[metric] = summary_stats(vals)
            per_order[o][m] = entry
    tasks = raw.get("tasks", [])
    return {
        "n_seeds": len(SEEDS),
        "seeds": [int(s) for s in SEEDS],
        "orders": [int(o) for o in ORDERS],
        "n_methods": len(methods),
        "methods": summary_methods,
        "per_order": per_order,
        "tasks": tasks,
    }


def metric_values(raw, method, metric):
    return per_seed_metric_means(raw, method, metric)


def build_paired_tests(raw):
    primary = []
    for a, b in PRIMARY_PAIRS:
        primary.append(paired_record(
            f"{a} vs {b}", "primary_test_avg", "test_avg",
            metric_values(raw, a, "test_avg"),
            metric_values(raw, b, "test_avg"), SESOI, secondary=False))
    ood = []
    for a, b in PRIMARY_PAIRS:
        ood.append(paired_record(
            f"{a} vs {b}", "secondary_ood_avg", "ood_avg",
            metric_values(raw, a, "ood_avg"),
            metric_values(raw, b, "ood_avg"), SESOI, secondary=True))
    forget = []
    for a, b in FORGETTING_PAIRS:
        # positive delta = first forgets less than second
        va = metric_values(raw, a, "forgetting")
        vb = metric_values(raw, b, "forgetting")
        diffs_a = [-x for x in va]
        diffs_b = [-x for x in vb]
        forget.append(paired_record(
            f"{a} vs {b}", "secondary_forgetting_reduction",
            "forgetting_reduction", diffs_a, diffs_b, SESOI, secondary=True))
    ece = []
    for a, b in ECE_PAIRS:
        va = metric_values(raw, a, "ece_test")
        vb = metric_values(raw, b, "ece_test")
        ece.append(paired_record(
            f"{a} vs {b}", "secondary_ece_reduction", "ece_test_reduction",
            [-x for x in va], [-x for x in vb], SESOI, secondary=True))
    apply_holm(primary + ood + forget + ece)
    # order-level descriptive (n=12 seeds per order, no Holm)
    order_level = []
    for a, b in PRIMARY_PAIRS:
        per_order = {}
        for o in ORDERS:
            diffs = [seed_order_obj(raw, s, o)[a]["test_avg"] -
                     seed_order_obj(raw, s, o)[b]["test_avg"] for s in SEEDS]
            wins = sum(1 for d in diffs if d > 1e-12)
            losses = sum(1 for d in diffs if d < -1e-12)
            per_order[o] = {
                "mean_delta": sum(diffs) / len(diffs),
                "wins": wins, "losses": losses,
                "sign_p": sign_test_p(wins, losses),
            }
        order_level.append({"contrast": f"{a} vs {b}", "per_order": per_order})
    descriptive = {
        "order_level_primary": order_level,
        "gate_route_acc_moe_gated": summary_stats(
            per_seed_metric_means(raw, "moe_gated", "gate_route_acc")),
        "order_means_test_avg": {
            m: {o: summary_stats([seed_order_obj(raw, s, o)[m]["test_avg"]
                                  for s in SEEDS])
                for o in ORDERS} for m in ("naive", "replay_balanced",
                                           "replay_kd", "ewc", "si",
                                           "progressive_taskid")},
        "label_shift_task2_minus_task0": {
            m: {
                "test_task0_mean": compute_summary(raw)["methods"][m]["task_test_score_mean"][0],
                "test_task2_mean": compute_summary(raw)["methods"][m]["task_test_score_mean"][2],
                "delta_task2_minus_task0": compute_summary(raw)["methods"][m]["task_test_score_mean"][2] -
                compute_summary(raw)["methods"][m]["task_test_score_mean"][0],
            } for m in ("naive", "replay_balanced", "replay_kd", "ewc", "si")
        },
    }
    return {
        "primary": primary, "secondary_ood": ood,
        "secondary_forgetting_reduction": forget,
        "secondary_ece_reduction": ece,
        "descriptive": descriptive,
    }


def findings_digest(tests):
    d = {"primary_classifications": {}, "secondary_ood_classifications": {},
         "secondary_forgetting_classifications": {},
         "secondary_ece_classifications": {}}
    for key, src in (("primary_classifications", "primary"),
                     ("secondary_ood_classifications", "secondary_ood"),
                     ("secondary_forgetting_classifications",
                      "secondary_forgetting_reduction"),
                     ("secondary_ece_classifications",
                      "secondary_ece_reduction")):
        for r in tests[src]:
            d[key][r["contrast"]] = r["classification"]
    return d


# ---------------------------------------------------------------------------
# Budget identities (independent recomputation)
# ---------------------------------------------------------------------------
def expected_budgets():
    D, H, O = 8, 20, 8
    P = D * H + H + H * H + H + H * O + O
    base_macs = D * H + H * H + H * O
    lora = lambda r: r * (D + H + H + H + H + O)
    lora_macs = lambda r: base_macs + r * (D + H + H + H + H + O)
    promptP = H + H + O
    headP = H * O + O
    hidden_no_head = (D * H + H) + (H * H + H)
    gateP = 8 * 8 + 8
    gateBuf = 32 * 8 * D * 8
    buf = 24 * 8 * (D + O) * 8
    slot0 = (8 * H + H) + (H * O + O)
    slotn = ((8 + H) * H + H) + (H * O + O)
    prog_stored = slot0 + 7 * slotn
    prog_active = 180 + 7 * 580 + 168
    prog_macs = 160 + 7 * 560 + 160
    dense_params = lambda h: h * h + 18 * h + 8
    dense_macs = lambda h: h * h + 16 * h
    b = {}

    def add(name, stored, active, macs, buffer=0, extra=0):
        b[name] = {
            "stored_params": stored,
            "active_params_max": active,
            "macs_max": macs,
            "param_bytes": stored * 8,
            "buffer_bytes": buffer,
            "extra_state_bytes": extra,
            "total_bytes": stored * 8 + buffer + extra,
        }

    add("naive", P, P, base_macs)
    add("replay_balanced", P, P, base_macs, buffer=buf)
    add("replay_random", P, P, base_macs, buffer=buf)
    add("replay_kd", P, P, base_macs, buffer=buf, extra=P * 8)
    add("ewc", P, P, base_macs, extra=2 * P * 8 * 8)
    add("si", P, P, base_macs, extra=3 * P * 8)
    add("lora_iso_r2", P + 8 * lora(2), P + lora(2), lora_macs(2))
    add("lora_iso_r4", P + 8 * lora(4), P + lora(4), lora_macs(4))
    add("shared_lora", P + 8 * lora(2), P + lora(2), lora_macs(2))
    add("prefix_prompt", P + 8 * promptP, P + promptP, base_macs)
    add("frozen_probe", hidden_no_head + 8 * headP, hidden_no_head + headP,
        base_macs)
    add("frozen_no_adapt", P, P, base_macs)
    add("moe_gated", 8 * P + gateP, P + gateP, base_macs + 8 * 8,
        buffer=gateBuf)
    add("progressive_taskid", prog_stored, prog_active, prog_macs)
    add("soup", P, P, base_macs)
    add("joint_multitask", P, P, base_macs)
    add("fresh_single_task", 8 * P, P, base_macs)
    add("dense_matched_lora_h40", dense_params(40), dense_params(40),
        dense_macs(40))
    add("dense_matched_lora_h40_replay", dense_params(40), dense_params(40),
        dense_macs(40), buffer=buf)
    add("dense_matched_lora_h54", dense_params(54), dense_params(54),
        dense_macs(54))
    add("dense_matched_prompt_h26", dense_params(26), dense_params(26),
        dense_macs(26))
    add("wide_naive_h70", dense_params(70), dense_params(70), dense_macs(70))
    add("wide_naive_h66", dense_params(66), dense_params(66), dense_macs(66))
    return b


# ---------------------------------------------------------------------------
# Deterministic order verification (SplitMix64 mirror)
# ---------------------------------------------------------------------------
MASK64 = (1 << 64) - 1


def splitmix_next(state):
    state = (state + 0x9E3779B97F4A7C15) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    z = z ^ (z >> 31)
    return state, z & MASK64


def expected_order(order_idx):
    order = list(range(8))
    if order_idx == 0:
        return order
    seed = 0x51A7E001 if order_idx == 1 else 0x51A7E002
    state = seed
    for i in range(7, 0, -1):
        state, z = splitmix_next(state)
        j = z % (i + 1)
        order[i], order[j] = order[j], order[i]
    return order


# ---------------------------------------------------------------------------
# Consistency checks (independent recomputation from embedded raw)
# ---------------------------------------------------------------------------
def consistency_checks(raw, summary, tests, payload_budgets, prereg_sha=None,
                       dev_sel=None):
    checks = []

    def chk(name, ok, detail=None):
        checks.append({"check": name, "ok": bool(ok),
                       "detail": detail if detail is not None else ""})

    chk("raw schema", raw.get("schema") == RAW_SCHEMA, raw.get("schema"))
    chk("raw lane", raw.get("lane") == LANE, raw.get("lane"))
    seeds = sorted(raw.get("results", {}).get("seeds", {}).keys(), key=int)
    chk("confirm seed count == 12 seeds 0..11", seeds == SEEDS, seeds)
    orders_ok = True
    for s in seeds:
        ords = sorted(raw["results"]["seeds"][s]["orders"].keys())
        if ords != ORDERS:
            orders_ok = False
        for o in ORDERS:
            data = raw["results"]["seeds"][s]["orders"][o]
            if data.get("order") != expected_order(int(o)):
                orders_ok = False
    chk("orders 0,1,2 match deterministic splitmix shuffles", orders_ok)
    tasks = raw.get("tasks", [])
    names = [t.get("name") for t in tasks]
    chk("8 tasks with expected names",
        len(tasks) == 8 and names == ["cls_xor4", "cls_mixed3", "cls_shift4",
                                      "reg_linear4", "reg_quad4", "alg_parity6",
                                      "alg_majority5", "reg_interact4"], names)
    hp = raw.get("hyperparameters", {})
    chk("hyperparameters match DEV selection (ewc=1000,si=1,kd=2)",
        hp.get("ewc_lambda") == 1000.0 and hp.get("si_lambda") == 1.0 and
        hp.get("kd_alpha") == 2.0, {k: hp.get(k) for k in
                                     ("ewc_lambda", "si_lambda", "kd_alpha")})
    chk("fixed hyperparameters lr/steps/batch/hidden",
        hp.get("lr") == 0.01 and hp.get("gate_lr") == 0.02 and
        hp.get("steps_per_task") == 100 and hp.get("batch") == 64 and
        hp.get("hidden") == 20 and hp.get("replay_cap_per_task") == 24 and
        hp.get("gate_buffer_per_task") == 32 and
        hp.get("lora_rank") == 2 and hp.get("lora_rank_secondary") == 4)
    methods_expected = sorted(METHODS)
    methods_raw = sorted(seed_order_obj(raw, "0", "0").keys())
    chk("method set == 23 pre-registered methods",
        methods_raw == methods_expected, methods_raw)
    # budgets exact identities
    eb = expected_budgets()
    budgets_ok = True
    bad_budget = []
    for m, exp in eb.items():
        got = raw.get("budgets", {}).get(m, {})
        for key, val in exp.items():
            if got.get(key) != val:
                budgets_ok = False
                bad_budget.append(f"{m}.{key}: got {got.get(key)} exp {val}")
    chk("budget identities exact for all 23 methods (params/bytes/MACs)",
        budgets_ok, bad_budget[:10])
    # embedded payload budgets match raw budgets
    payload_budgets_ok = True
    if payload_budgets is not None:
        for m in eb:
            if payload_budgets.get(m) != raw.get("budgets", {}).get(m):
                payload_budgets_ok = False
    chk("payload budgets equal raw budgets", payload_budgets_ok)
    # per-row numeric/array checks
    rows_ok = True
    row_bad = []
    for s in seeds:
        for o in ORDERS:
            methods = raw["results"]["seeds"][s]["orders"][o]["methods"]
            for m in METHODS:
                a = methods.get(m)
                if not isinstance(a, dict):
                    rows_ok = False
                    row_bad.append(f"missing {s}/{o}/{m}")
                    continue
                for key in ("task_test_score", "task_ood_score", "task_test_raw",
                            "task_ood_raw", "task_test_mse", "task_ood_mse"):
                    v = a.get(key)
                    if not isinstance(v, list) or len(v) != 8:
                        rows_ok = False
                        row_bad.append(f"bad array {s}/{o}/{m}/{key}")
                for i in range(8):
                    if not (0.0 <= a["task_test_score"][i] <= 1.0 and
                            0.0 <= a["task_ood_score"][i] <= 1.0):
                        rows_ok = False
                        row_bad.append(f"score bounds {s}/{o}/{m}/{i}")
                if abs(a["test_avg"] - sum(a["task_test_score"]) / 8) > 1e-9:
                    rows_ok = False
                    row_bad.append(f"test_avg mismatch {s}/{o}/{m}")
                if abs(a["ood_avg"] - sum(a["task_ood_score"]) / 8) > 1e-9:
                    rows_ok = False
                    row_bad.append(f"ood_avg mismatch {s}/{o}/{m}")
                if a["forgetting"] < -1e-12 or a["forgetting"] > 1.0:
                    rows_ok = False
                    row_bad.append(f"forgetting bounds {s}/{o}/{m}")
                if not (0.0 <= a["ece_test"] <= 1.0 and
                        0.0 <= a["ece_ood"] <= 1.0):
                    rows_ok = False
                    row_bad.append(f"ece bounds {s}/{o}/{m}")
                if m == "moe_gated":
                    if not (0.0 <= a["gate_route_acc"] <= 1.0):
                        rows_ok = False
                elif a["gate_route_acc"] != -1.0:
                    rows_ok = False
    chk("per-seed/order/method arrays, averages and bounds valid",
        rows_ok, row_bad[:10])
    check_methods = sorted(summary["methods"].keys())
    chk("summary has all 23 methods", check_methods == methods_expected)
    chk("primary contrasts 18 and Holm applied",
        len(tests["primary"]) == 18 and
        all("p_holm" in r and "classification" in r
            for r in tests["primary"]))
    chk("secondary contrasts present",
        len(tests["secondary_ood"]) == 18 and
        len(tests["secondary_forgetting_reduction"]) == 7 and
        len(tests["secondary_ece_reduction"]) == 8)
    if prereg_sha is not None:
        pexists = os.path.exists(os.path.join(REPO_ROOT,
                                              "tools/p2cl1-continual-learning-rnd/PREREGISTRATION.md"))
        psha = sha256_file(os.path.join(
            REPO_ROOT,
            "tools/p2cl1-continual-learning-rnd/PREREGISTRATION.md")) if pexists else ""
        chk("PREREGISTRATION sha matches frozen hash",
            pexists and psha == prereg_sha, psha)
    if dev_sel is not None:
        chk("dev_selection matches confirm hyperparameters",
            dev_sel.get("selected", {}).get("ewc_lambda") == hp.get("ewc_lambda") and
            dev_sel.get("selected", {}).get("si_lambda") == hp.get("si_lambda") and
            dev_sel.get("selected", {}).get("kd_alpha") == hp.get("kd_alpha"))
        dg_path = os.path.join(REPO_ROOT, dev_sel.get("dev_grid_path", ""))
        if os.path.exists(dg_path):
            chk("dev_grid sha matches dev_selection",
                sha256_file(dg_path) == dev_sel.get("dev_grid_sha256"),
                sha256_file(dg_path))
        else:
            chk("dev_grid exists", False, dg_path)
    return checks


# ---------------------------------------------------------------------------
# Seal / verify
# ---------------------------------------------------------------------------
def load_file_hashes(include_report):
    files = [
        "tools/p2cl1-continual-learning-rnd/PREREGISTRATION.md",
        "tools/p2cl1-continual-learning-rnd/dev_grid_2026-12-24.json",
        "tools/p2cl1-continual-learning-rnd/dev_selection.json",
        "tools/p2cl1-continual-learning-rnd/results_confirm_2026-12-24.json",
        "tools/p2cl1-continual-learning-rnd/determinism_check.json",
        "tools/p2cl1-continual-learning-rnd/test_output.txt",
        "tools/p2cl1-continual-learning-rnd/ASAN_TEST_OUTPUT.txt",
        "tools/p2cl1-continual-learning-rnd/p2cl1_driver.cpp",
        "include/cyber/frontier_p2_continual_learning.hpp",
        "src/cognitive/frontier_p2_continual_learning.cpp",
        "tests/test_frontier_p2_continual_learning.cpp",
        "scripts/verify/seal_nextgen_p2_continual_learning_closure.py",
    ]
    if include_report:
        files.insert(7, "tools/p2cl1-continual-learning-rnd/REPORT.md")
    out = []
    for rel in files:
        full = os.path.join(REPO_ROOT, rel)
        if not os.path.exists(full):
            raise FileNotFoundError(f"missing file for hash: {rel}")
        out.append({"path": rel, "bytes": os.path.getsize(full),
                    "sha256": sha256_file(full)})
    return out


def build_payload(raw, prereg_sha, dev_sel, det, report_exists):
    summary = compute_summary(raw)
    tests = build_paired_tests(raw)
    file_hashes = load_file_hashes(report_exists)
    consistency = consistency_checks(raw, summary, tests, raw.get("budgets", {}),
                                     prereg_sha, dev_sel)
    test_log = open(os.path.join(TOOL_DIR, "test_output.txt")).read()
    asan_log = open(os.path.join(TOOL_DIR, "ASAN_TEST_OUTPUT.txt")).read()
    unit_ok = UNIT_PASS_LINE in test_log and UNIT_PASS_LINE in asan_log
    consistency.append({"check": "unit tests release+ASan exact expected pass line",
                        "ok": bool(unit_ok), "detail": UNIT_PASS_LINE})
    consistency.append({
        "check": "determinism seed0 rerun equal parsed JSON",
        "ok": bool(det.get("equal") is True and
                   all(det.get("per_order_equal", {}).values())),
        "detail": {"seed0_sha": det.get("confirm_seed0_sha256"),
                   "rerun_sha": det.get("rerun_seed0_sha256")},
    })
    raw_sha = sha256_file(os.path.join(TOOL_DIR,
                                       "results_confirm_2026-12-24.json"))
    consistency.append({
        "check": "raw_results sha matches determinism confirm raw sha",
        "ok": raw_sha == det.get("confirm_raw_sha256"), "detail": raw_sha,
    })
    digest = findings_digest(tests)
    payload = {
        "lane": LANE,
        "task": ("P2-CL1 Phase-2 R&D on continual/lifelong adaptation and "
                 "catastrophic forgetting: deterministic 8-task heterogeneous "
                 "tiny-model sequence; naive vs replay balanced/random/KD, "
                 "EWC, SI, LoRA isolation/shared, prefix prompts, frozen probe, "
                 "gated MoE, progressive lateral slots, soup, joint/fresh "
                 "controls with parameter/byte matched dense controls; "
                 "DEV-selected lambdas; 12 confirm seeds x 3 task orders."),
        "before_after": {
            "before": {
                "phase2_corpus": ("Phase-2 synthesis (nextgen_frontier_phase2_synthesis.md) "
                                  "contained no continual-learning/catastrophic-forgetting lane or "
                                  "receipt; weight-transfer/conditional-experts/memory lanes tested "
                                  "static/conditional/distillation properties, not sequential "
                                  "heterogeneous task sequences with forgetting metrics and "
                                  "replay/EWC/SI/LoRA/progressive/soup/KD + budget-matched controls."),
                "registration": "No P2-CL1 module/test/driver registered or wired; existing adapter_runtime/lora_delta/experience_store/episodic_memory/model_ensemble/model_catalog/weight_merge-like seams were inspected read-only where present.",
                "no_sealed_claim": True,
            },
            "after": {
                "new_owned_files": [h["path"] for h in file_hashes],
                "confirm_seeds": [int(s) for s in SEEDS],
                "orders": [int(o) for o in ORDERS],
                "n_methods": len(METHODS),
                "methods": sorted(METHODS),
                "selected_hyperparameters": {
                    "ewc_lambda": raw["hyperparameters"]["ewc_lambda"],
                    "si_lambda": raw["hyperparameters"]["si_lambda"],
                    "kd_alpha": raw["hyperparameters"]["kd_alpha"],
                },
                "receipt_status": ("self-sealed receipt-reported results only; "
                                   "producer and sealer co-located; no independent "
                                   "judge; private build; unregistered/unwired; no "
                                   "Phase-2 GREEN claim."),
                "findings_digest_summary": {
                    "primary_le_18": sum(
                        1 for r in tests["primary"]
                        if r["classification"] == "HARMFUL_NEGATIVE_SESOI"),
                    "primary_adv_sesoi": sum(
                        1 for r in tests["primary"]
                        if r["classification"] == "ADVANTAGE_SESOI"),
                    "primary_small_pos": sum(
                        1 for r in tests["primary"]
                        if r["classification"] == "SMALL_SIGNIFICANT_POSITIVE"),
                    "primary_parity_or_inconclusive": sum(
                        1 for r in tests["primary"]
                        if r["classification"] in
                        ("PARITY_OR_INCONCLUSIVE",
                         "POSITIVE_INCONCLUSIVE_CI_EXCLUDES_ZERO",
                         "NEGATIVE_INCONCLUSIVE_CI_EXCLUDES_ZERO")),
                },
            },
        },
        "execution_class": "classical-cpu-deterministic-tiny-trained-models-synthetic",
        "prereg": {
            "path": "tools/p2cl1-continual-learning-rnd/PREREGISTRATION.md",
            "sha256": prereg_sha,
            "frozen_before_confirm": True,
            "sesoi": SESOI,
            "dev_seeds": dev_sel.get("dev_seeds"),
            "dev_orders": dev_sel.get("dev_orders"),
            "dev_selection": dev_sel.get("selected"),
        },
        "execution": {
            "driver": "tools/p2cl1-continual-learning-rnd/p2cl1_driver.cpp",
            "driver_command": ("nice -n 10 /tmp/opencode/w13_nextgen_p2cl1/build/p2cl1_driver "
                               "--mode confirm --out tools/p2cl1-continual-learning-rnd/"
                               "results_confirm_2026-12-24.json --seed-start 0 --num-seeds 12 "
                               "--orders 0,1,2 --ewc-lambda 1000 --si-lambda 1 --kd-alpha 2"),
            "private_build_dir": "/tmp/opencode/w13_nextgen_p2cl1/build",
            "seeds": [int(s) for s in SEEDS],
            "orders": [int(o) for o in ORDERS],
            "hyperparameters": raw.get("hyperparameters"),
            "raw_results_sha256": raw_sha,
            "canonical_raw_sha256": sha256_bytes(canonical_bytes(raw)),
            "determinism": det,
            "unit_tests": {
                "release_log": "tools/p2cl1-continual-learning-rnd/test_output.txt",
                "asan_log": "tools/p2cl1-continual-learning-rnd/ASAN_TEST_OUTPUT.txt",
                "expected_line": UNIT_PASS_LINE,
                "verified": bool(unit_ok),
            },
            "wall_notes": "confirm wall ~7m25s under shared load; determinism rerun ~34s; single-process nice 10.",
        },
        "budgets": raw.get("budgets"),
        "summary": summary,
        "paired_tests": tests,
        "findings_digest": digest,
        "consistency_checks": consistency,
        "limits": [
            "Synthetic tiny-model tasks only (552-3896 params; 768-param H20 shared MLP); no live LLM/GGUF/model-quality claim.",
            "Task-incremental routing by true task id is used for LoRA/prefix/frozen-probe/progressive/fresh methods; this is an easier setting than task-agnostic inference and is reported explicitly; dense matched controls are task-agnostic.",
            "Methods are matched where possible by stored params/bytes with dense controls (within 0.0-1.5%/1.8% as documented) but are NOT compute/wall-time matched: replay/EWC/SI/KD/wide-dense have extra compute/storage; joint ceiling receives equal sample steps and may underfit heterogeneous tasks.",
            "Recognition scores use regression R2 clipped to [0,1] and classification accuracy; clipping hides negative R2 magnitude (raw R2 also stored per row). ECE is 10-bin test/OOD confidence calibration over active classes only.",
            "DEV (seeds 1000-1003, orders 0/1) was used only to select EWC/SI/KD lambdas; confirm uses frozen settings; no test-set tuning.",
            "Only replay variants with hard labels / logit-MSE KD were tested; EWC/SI use diagonal/online approximations; LoRA applies to all three weight matrices; progressive uses frozen lateral columns and task-id heads; no generative/latent replay or optimizer-state replay.",
            "No independent judge/lab or human evaluation; producer (C++ driver) and Python sealer are co-located; all results are self-sealed receipt-reported claims, not independently replicated capabilities.",
            "No production wiring, loader, canary, Make/CMake registration, or shared-build test run; single CPU host with deterministic arithmetic only, no PMU/GPU/latency measurement.",
            "Synthetic OOD is Gaussian mean-offset/scale shift only; task rules fixed across seeds with seed-varying data; no class-incremental/domain-incremental label-space growth study.",
        ],
        "nodata": [
            "NODATA:no-production-wiring - new frontier_p2_continual_learning module/driver/tests are private R&D; no production call path/loader/canary/self-check entry added.",
            "NODATA:no-make-cmake-registration - forbidden by lane scope; new hpp/cpp/test require future integration registration.",
            "NODATA:no-live-llm-continual-adaptation - no live GGUF/adapter/runtime continual update was run; all evidence is synthetic tiny models.",
            "NODATA:no-independent-judge - sealer is co-located with producer; independent replication/review absent.",
            "NODATA:no-hardware-counters - no PMU/latency/throughput/GPU measurement; CPU MAC/byte accounting only.",
            "NODATA:no-real-continual-benchmark - no real dataset/corpus continual-learning benchmark or human labels.",
            "NODATA:no-generative-latent-replay - only sample replay/KD tested; generative replay, parameter isolation via quantization/pruning, and optimizer-state replay not tested.",
            "NODATA:no-task-agnostic-routing-for-adapter-arms - task-aware methods use true task id at eval; no learned/input-only routing except moe_gated.",
            "NODATA:no-compute-matched-wall-time - no FLOP/time normalization beyond sample-step accounting; replay/EWC/SI/KD extra compute not equalized.",
        ],
        "registration_needs": [
            "Register include/cyber/frontier_p2_continual_learning.hpp and src/cognitive/frontier_p2_continual_learning.cpp in Makefile/CMakeLists (not done per lane scope).",
            "Register tests/test_frontier_p2_continual_learning.cpp in TEST_BINS/CMake test targets; run release+ASan shared census.",
            "If wiring forward: map replay buffer/EWC/SI/LoRA isolation/prefix prompt/gated experts/progressive slots/soup-primitives into cyber-llama adapter_runtime / lora_delta / experience_store / model_ensemble / weight_merge-like seams behind opt-in default-off flag with reserved byte budgets and fail-closed typed NODATA; add canary/cutwire and live-model A/B before any capability claim.",
            "Add independent judge / provenance TSV entries for new files and refresh json_receipts_audit/provenance audits.",
            "Re-run full shared build/tests after integration; this receipt covers private-build only.",
        ],
        "quantum_or_physical_speedup_claim": False,
        "raw_results": raw,
        "file_hashes": file_hashes,
    }
    return payload


def verify_receipt_data(receipt, check_files=True, check_disk_evidence=True):
    errors = []
    if receipt.get("schema") != SCHEMA:
        errors.append(f"schema mismatch: {receipt.get('schema')}")
    if receipt.get("lane") != LANE:
        errors.append(f"lane mismatch: {receipt.get('lane')}")
    payload = receipt.get("payload", {})
    if payload_hash(payload) != receipt.get("payload_sha256"):
        errors.append("payload_sha256 mismatch")
    raw = payload.get("raw_results")
    if not isinstance(raw, dict):
        errors.append("missing embedded raw_results")
        return errors
    try:
        summary = compute_summary(raw)
        tests = build_paired_tests(raw)
        digest = findings_digest(tests)
    except Exception as e:  # noqa: BLE001
        errors.append(f"recomputation failed: {e}")
        return errors
    # compare summary exactly (tolerance for floats)
    if canonical_bytes(summary) != canonical_bytes(payload.get("summary")):
        # allow tiny tolerance comparison
        def approx_equal(a, b, path=""):
            if isinstance(a, dict) and isinstance(b, dict):
                if set(a.keys()) != set(b.keys()):
                    return f"summary keys differ at {path}"
                for k in a:
                    r = approx_equal(a[k], b[k], path + "/" + str(k))
                    if r:
                        return r
                return None
            if isinstance(a, list) and isinstance(b, list):
                if len(a) != len(b):
                    return f"summary list len differs at {path}"
                for i, (x, y) in enumerate(zip(a, b)):
                    r = approx_equal(x, y, path + f"[{i}]")
                    if r:
                        return r
                return None
            if isinstance(a, (int, float)) and isinstance(b, (int, float)):
                if abs(a - b) > 1e-9:
                    return f"summary numeric differs at {path}: {a} vs {b}"
                return None
            if a != b:
                return f"summary value differs at {path}: {a} vs {b}"
            return None
        res = approx_equal(summary, payload.get("summary"))
        if res:
            errors.append(res)
    if canonical_bytes(tests) != canonical_bytes(payload.get("paired_tests")):
        # compare classifications and deltas
        def cmp_tests(a, b, path="paired_tests"):
            if isinstance(a, dict) and isinstance(b, dict):
                if set(a.keys()) != set(b.keys()):
                    return f"{path} keys differ"
                for k in a:
                    r = cmp_tests(a[k], b[k], path + "/" + str(k))
                    if r:
                        return r
                return None
            if isinstance(a, list) and isinstance(b, list):
                if len(a) != len(b):
                    return f"{path} len differs"
                for i, (x, y) in enumerate(zip(a, b)):
                    r = cmp_tests(x, y, f"{path}[{i}]")
                    if r:
                        return r
                return None
            if isinstance(a, (int, float)) and isinstance(b, (int, float)):
                if abs(a - b) > 1e-9:
                    return f"{path} value differs"
                return None
            if a != b:
                return f"{path} value differs: {a} vs {b}"
            return None
        res = cmp_tests(tests, payload.get("paired_tests"))
        if res:
            errors.append(res)
    if canonical_bytes(digest) != canonical_bytes(payload.get("findings_digest")):
        errors.append("findings_digest mismatch vs recomputation")
    # independent consistency checks
    prereg = payload.get("prereg", {})
    dev_sel = None
    try:
        dev_sel = json.load(open(os.path.join(
            TOOL_DIR, "dev_selection.json")))
    except Exception:  # noqa: BLE001
        pass
    recomputed_checks = consistency_checks(raw, summary, tests,
                                           payload.get("budgets", {}),
                                           prereg.get("sha256"), dev_sel)
    det = payload.get("execution", {}).get("determinism", {})
    recomputed_checks.append({
        "check": "unit tests release+ASan exact expected pass line",
        "ok": bool(os.path.exists(os.path.join(TOOL_DIR, "test_output.txt")) and
                   os.path.exists(os.path.join(TOOL_DIR, "ASAN_TEST_OUTPUT.txt")) and
                   UNIT_PASS_LINE in open(os.path.join(TOOL_DIR, "test_output.txt")).read() and
                   UNIT_PASS_LINE in open(os.path.join(TOOL_DIR, "ASAN_TEST_OUTPUT.txt")).read()),
        "detail": "",
    })
    recomputed_checks.append({
        "check": "determinism seed0 rerun equal parsed JSON",
        "ok": bool(det.get("equal") is True and
                   all(det.get("per_order_equal", {}).values())),
        "detail": "",
    })
    raw_path = os.path.join(TOOL_DIR, "results_confirm_2026-12-24.json")
    disk_raw_sha = sha256_file(raw_path) if os.path.exists(raw_path) else ""
    recomputed_checks.append({
        "check": "raw_results sha matches determinism confirm raw sha",
        "ok": disk_raw_sha == det.get("confirm_raw_sha256"),
        "detail": "",
    })
    payload_checks = payload.get("consistency_checks", [])
    if len(payload_checks) != len(recomputed_checks):
        errors.append(f"consistency_checks count mismatch: {len(payload_checks)} vs {len(recomputed_checks)}")
    else:
        for i, (a, b) in enumerate(zip(payload_checks, recomputed_checks)):
            if a.get("check") != b.get("check") or a.get("ok") != b.get("ok"):
                errors.append(f"consistency check {i} mismatch/reject: {a.get('check')} ok={a.get('ok')} expected ok={b.get('ok')}")
    if not all(c.get("ok") is True for c in payload_checks):
        bad = [c["check"] for c in payload_checks if not c.get("ok")]
        errors.append(f"failed consistency checks: {bad}")
    if check_files:
        for fh in payload.get("file_hashes", []):
            full = os.path.join(REPO_ROOT, fh["path"])
            if not os.path.exists(full):
                errors.append(f"file missing: {fh['path']}")
                continue
            actual = sha256_file(full)
            if actual != fh["sha256"]:
                errors.append(f"file hash mismatch: {fh['path']} expected={fh['sha256']} actual={actual}")
            if os.path.getsize(full) != fh.get("bytes"):
                errors.append(f"file size mismatch: {fh['path']}")
    return errors


def seal(args):
    raw = json.load(open(args.raw))
    prereg_sha = sha256_file(args.prereg)
    dev_sel = json.load(open(os.path.join(TOOL_DIR, "dev_selection.json")))
    det = json.load(open(args.seed0_check))
    # ensure determinism confirm raw file matches current raw file
    raw_sha = sha256_file(args.raw)
    if det.get("confirm_raw_sha256") != raw_sha:
        print(f"SEAL REJECT determinism check raw sha mismatch: {det.get('confirm_raw_sha256')} vs {raw_sha}")
        return 1
    report_exists = os.path.exists(args.report)
    payload = build_payload(raw, prereg_sha, dev_sel, det, report_exists)
    receipt = {
        "schema": SCHEMA,
        "lane": LANE,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "payload": payload,
        "payload_sha256": payload_hash(payload),
        "verify": ("recompute sha256 over canonical JSON (sort_keys,separators=(',',':')) "
                   "of payload, compare file hashes on disk, independently recompute "
                   "summary/paired tests/Holm/budget identities/consistency checks from "
                   "embedded raw_results"),
        "tamper_check": None,
    }
    # self-check clean before writing
    errs = verify_receipt_data(receipt, check_files=True, check_disk_evidence=True)
    if errs:
        print("SEAL REJECT")
        for e in errs:
            print(" -", e)
        return 1
    # tamper tests in memory
    mut = copy.deepcopy(receipt)
    mut["payload"]["summary"]["methods"]["naive"]["test_avg"]["mean"] += 1e-6
    mut["payload_sha256"] = payload_hash(mut["payload"])
    tamper_summary_errs = verify_receipt_data(mut, check_files=False,
                                              check_disk_evidence=False)
    mut2 = copy.deepcopy(receipt)
    mut2["payload"]["file_hashes"][0]["sha256"] = "0" * 64
    mut2["payload_sha256"] = payload_hash(mut2["payload"])
    tamper_file_errs = verify_receipt_data(mut2, check_files=True,
                                           check_disk_evidence=False)
    if not tamper_summary_errs or not tamper_file_errs:
        print("SEAL REJECT tamper test failed to reject")
        return 1
    receipt["tamper_check"] = {
        "clean_verify": "PASS",
        "method": ("mutate summary metric (naive.test_avg.mean +1e-6) and file hash "
                   "in deep copies, recompute payload_sha256, require verify reject"),
        "summary_mutation_rejected": True,
        "summary_mutation_reason": tamper_summary_errs[0],
        "file_hash_mutation_rejected": True,
        "file_hash_mutation_reason": tamper_file_errs[0],
        "original_payload_sha256": receipt["payload_sha256"],
        "mutated_summary_payload_sha256": mut["payload_sha256"],
        "mutated_filehash_payload_sha256": mut2["payload_sha256"],
        "differs": mut["payload_sha256"] != receipt["payload_sha256"],
    }
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(json.dumps(receipt, indent=1, sort_keys=True, allow_nan=False) + "\n")
    print(f"SEAL PASS {relpath(args.out)}")
    print(f"  payload_sha256={receipt['payload_sha256']}")
    print(f"  file_sha256={sha256_file(args.out)}")
    print(f"  methods={len(METHODS)} seeds={len(SEEDS)} orders={len(ORDERS)}")
    print(f"  consistency_checks={len(payload['consistency_checks'])} all_ok={all(c['ok'] for c in payload['consistency_checks'])}")
    return 0


def verify(args):
    path = args.verify or args.out
    receipt = json.load(open(path, "r", encoding="utf-8"))
    errors = verify_receipt_data(receipt, check_files=not args.no_files)
    if errors:
        print("VERIFY REJECT")
        for e in errors:
            print(" -", e)
        return 1
    print(f"VERIFY PASS payload_sha256={receipt['payload_sha256']}")
    print(f"  file_sha256={sha256_file(path)}")
    print(f"  schema={receipt.get('schema')} lane={receipt.get('lane')}")
    print(f"  file_hashes_checked={0 if args.no_files else len(receipt['payload'].get('file_hashes', []))}")
    print(f"  consistency_checks={len(receipt['payload'].get('consistency_checks', []))}")
    return 0


def tamper(args):
    path = args.tamper or args.out
    receipt = json.load(open(path, "r", encoding="utf-8"))
    errors = verify_receipt_data(receipt, check_files=True)
    if errors:
        print("VERIFY REJECT (unexpected before tamper)")
        for e in errors:
            print(" -", e)
        return 1
    mut = copy.deepcopy(receipt)
    mut["payload"]["summary"]["methods"]["naive"]["test_avg"]["mean"] += 1e-6
    mut["payload_sha256"] = payload_hash(mut["payload"])
    errs2 = verify_receipt_data(mut, check_files=False,
                                check_disk_evidence=False)
    if not errs2:
        print("TAMPER TEST FAILED summary mutation accepted")
        return 1
    print(f"TAMPER TEST PASS rejected summary mutation: {errs2[0]}")
    mut2 = copy.deepcopy(receipt)
    mut2["payload"]["file_hashes"][0]["sha256"] = "0" * 64
    mut2["payload_sha256"] = payload_hash(mut2["payload"])
    errs3 = verify_receipt_data(mut2, check_files=True,
                                check_disk_evidence=False)
    if not errs3:
        print("TAMPER TEST FAILED file hash mutation accepted")
        return 1
    print(f"TAMPER TEST PASS rejected file hash mutation: {errs3[0]}")
    mut3 = copy.deepcopy(receipt)
    mut3["payload"]["raw_results"]["results"]["seeds"]["0"]["orders"]["0"]["methods"]["naive"]["test_avg"] += 0.01
    mut3["payload_sha256"] = payload_hash(mut3["payload"])
    errs4 = verify_receipt_data(mut3, check_files=False,
                                check_disk_evidence=False)
    if not errs4:
        print("TAMPER TEST FAILED raw mutation accepted")
        return 1
    print(f"TAMPER TEST PASS rejected raw mutation: {errs4[0]}")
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
    ap.add_argument("--report", default=os.path.join(TOOL_DIR, "REPORT.md"))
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
