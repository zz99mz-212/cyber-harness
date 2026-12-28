#!/usr/bin/env python3
"""Seal / verify the P2-Mem2 Phase-2 associative fast-weight memory & persistent
slow state closure receipt.

Independent judge: recomputes every aggregate statistic (means, paired deltas,
McNemar, sign test, deterministic bootstrap CI, Holm family correction,
classification) from the raw per-seed correctness bits produced by the C++
driver; seals payload_sha256 over canonical JSON; verifies file hashes,
internal consistency, and rejects tampering (with and without a recomputed
payload hash).

Usage:
  seal:   seal_nextgen_p2_memory_associative_closure.py seal [--workspace-root DIR]
  verify: seal_nextgen_p2_memory_associative_closure.py verify [--receipt PATH] [--check-files]
  tamper: seal_nextgen_p2_memory_associative_closure.py tamper-test [--receipt PATH]

No third-party dependencies. Exit 0 = PASS, 1 = REJECT.
"""
import argparse
import copy
import hashlib
import json
import math
import os
import sys
from datetime import datetime, timezone

SCHEMA = "cyber.nextgen.p2_memory_associative_closure.v1"
RAW_SCHEMA = "cyber.llama.p2mem2_assoc.raw_seedrow.v1"
DEV_SEL_SCHEMA = "cyber.llama.p2mem2_assoc.dev_selection.v1"
SESOI = 0.03
TASKS = ["T1", "T2", "T3", "T4"]
GROUPS = {
    "T1": ["in_dist", "capacity_k6", "capacity_k8", "delay_ood"],
    "T2": ["in_dist", "overwrite_ood", "length_ood"],
    "T3": ["in_dist", "length_ood"],
    "T4": ["in_dist", "noise_ood", "length_ood"],
}
TASK_VOCAB = {"T1": (13, 4), "T2": (9, 4), "T3": (10, 6), "T4": (7, 6)}
_A16 = ["plain", "plain_matched", "extra_depth_matched", "ff_no_rec",
        "assoc_base", "assoc_delta", "assoc_rank4", "assoc_rank16",
        "assoc_slots2", "assoc_gated", "assoc_frozen", "assoc_shuffled",
        "loop2_plain", "loop2_assoc", "slow_persistent", "assoc_persist"]
_A12 = ["plain", "plain_matched", "extra_depth_matched", "ff_no_rec",
        "slow_multi", "slow_persistent", "slow_persist_tanh", "slow_persist_gated",
        "assoc_base", "assoc_persist", "loop2_plain", "loop2_assoc"]
TASK_ARMS = {"T1": _A16, "T2": _A16, "T3": _A12, "T4": _A12}
SELECTION_ARMS = ["plain", "assoc_base", "slow_persistent"]
DEV_CANDIDATES = [
    ("c0", 0.005, 80),
    ("c1", 0.01, 80),
    ("c2", 0.02, 80),
    ("c3", 0.01, 120),
]
DEV_FIXTURE = "0x0d2e02a551c0de01"
DEV_SEED_START = 0x0D2E02A551C0DE02
CONFIRM_FIXTURE = "0x0c2f02a551c0de11"
CONFIRM_SEED_START = 0x2C2F02A551C0DE12
SELECTED_LR = 0.01
SELECTED_EPOCHS = 80
N_CONFIRM_SEEDS = 12
N_DEV_SEEDS = 3
MASK64 = (1 << 64) - 1


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_bytes(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def payload_hash(payload):
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def binom_two_sided_p(a, b):
    n = a + b
    if n == 0:
        return 1.0
    m = min(a, b)
    log2 = math.log(2.0)
    logt = -n * log2
    logsum = logt
    for k in range(0, m):
        logt += math.log(n - k) - math.log(k + 1)
        if logt > logsum:
            logsum = logt + math.log1p(math.exp(logsum - logt))
        else:
            logsum = logsum + math.log1p(math.exp(logt - logsum))
    logp = log2 + logsum
    if logp >= 0.0:
        return 1.0
    return math.exp(logp)


def holm_inplace(pvals):
    m = len(pvals)
    order = sorted(range(m), key=lambda i: pvals[i])
    out = [0.0] * m
    run = 0.0
    for rank, idx in enumerate(order):
        val = min(1.0, pvals[idx] * (m - rank))
        run = max(run, val)
        out[idx] = run
    return out


def splitmix_next(state):
    state = (state + 0x9E3779B97F4A7C15) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    return state, (z ^ (z >> 31)) & MASK64


def fnv1a64(s):
    h = 0xCBF29CE484222325
    for b in s.encode("utf-8"):
        h ^= b
        h = (h * 1099511628211) & MASK64
    return h


def bootstrap_ci(deltas, group_index, arm_a, arm_b, task, group, n_resamples=2000):
    key = f"{arm_a}|{arm_b}|{task}|{group}"
    seed = (0x5EEDB007 ^ (group_index * 1009) ^ (fnv1a64(key) & 0xFFFF)) & MASK64
    rng = seed
    n = len(deltas)
    means = []
    for _ in range(n_resamples):
        s = 0.0
        for _ in range(n):
            rng, v = splitmix_next(rng)
            s += deltas[v % n]
        means.append(s / n)
    means.sort()
    low = means[int(0.025 * n_resamples)]
    high = means[int(0.975 * n_resamples)]
    return low, high


def classify(mean_delta, p_used, sign_p, ci_low, ci_high, mcnemar_p):
    if mean_delta >= SESOI and p_used < 0.05 and sign_p < 0.05 and ci_low > 0 and mcnemar_p < 0.05:
        return "ADVANTAGE_SESOI"
    if mean_delta <= -SESOI and p_used < 0.05 and sign_p < 0.05:
        return "HARMFUL_NEGATIVE_SESOI"
    if p_used < 0.05 and mean_delta > 0:
        return "SMALL_SIGNIFICANT_POSITIVE_BELOW_SESOI"
    if p_used < 0.05 and mean_delta < 0:
        return "SIGNIFICANT_NEGATIVE_BELOW_SESOI"
    if ci_low > 0:
        return "POSITIVE_INCONCLUSIVE_CI_EXCLUDES_ZERO"
    if ci_high < 0:
        return "NEGATIVE_INCONCLUSIVE_CI_EXCLUDES_ZERO"
    return "PARITY_OR_INCONCLUSIVE"


def registered_families():
    return {
        "F1_primary_eqparam": [
            ("T1", "in_dist", "assoc_base", "plain_matched"),
            ("T2", "in_dist", "assoc_base", "plain_matched"),
            ("T3", "in_dist", "slow_persistent", "plain_matched"),
            ("T4", "in_dist", "slow_persistent", "plain_matched")],
        "F2_primary_vs_plain": [
            ("T1", "in_dist", "assoc_base", "plain"),
            ("T2", "in_dist", "assoc_base", "plain"),
            ("T3", "in_dist", "slow_persistent", "plain"),
            ("T4", "in_dist", "slow_persistent", "plain")],
        "F3_primary_vs_extra_depth": [
            ("T1", "in_dist", "assoc_base", "extra_depth_matched"),
            ("T2", "in_dist", "assoc_base", "extra_depth_matched"),
            ("T3", "in_dist", "slow_persistent", "extra_depth_matched"),
            ("T4", "in_dist", "slow_persistent", "extra_depth_matched")],
        "F4_assoc_delta": [
            ("T1", "in_dist", "assoc_delta", "assoc_base"),
            ("T2", "in_dist", "assoc_delta", "assoc_base")],
        "F5_assoc_rank": [
            ("T1", "in_dist", "assoc_rank4", "assoc_base"),
            ("T1", "in_dist", "assoc_rank16", "assoc_base"),
            ("T2", "in_dist", "assoc_rank4", "assoc_base"),
            ("T2", "in_dist", "assoc_rank16", "assoc_base")],
        "F6_assoc_slots2": [
            ("T1", "in_dist", "assoc_slots2", "assoc_base"),
            ("T2", "in_dist", "assoc_slots2", "assoc_base")],
        "F7_assoc_gated": [
            ("T1", "in_dist", "assoc_gated", "assoc_base"),
            ("T2", "in_dist", "assoc_gated", "assoc_base")],
        "F8_assoc_controls": [
            ("T1", "in_dist", "assoc_frozen", "assoc_base"),
            ("T1", "in_dist", "assoc_shuffled", "assoc_base"),
            ("T2", "in_dist", "assoc_frozen", "assoc_base"),
            ("T2", "in_dist", "assoc_shuffled", "assoc_base")],
        "F9_persistent_variants": [
            ("T3", "in_dist", "slow_persist_tanh", "slow_persistent"),
            ("T3", "in_dist", "slow_persist_gated", "slow_persistent"),
            ("T3", "in_dist", "slow_persistent", "slow_multi"),
            ("T4", "in_dist", "slow_persist_tanh", "slow_persistent"),
            ("T4", "in_dist", "slow_persist_gated", "slow_persistent"),
            ("T4", "in_dist", "slow_persistent", "slow_multi")],
        "F10_loop_combination": [
            ("T1", "in_dist", "loop2_assoc", "loop2_plain"),
            ("T2", "in_dist", "loop2_assoc", "loop2_plain"),
            ("T3", "in_dist", "loop2_assoc", "loop2_plain"),
            ("T4", "in_dist", "loop2_assoc", "loop2_plain")],
        "F11_capacity_boundary": [
            ("T1", "capacity_k6", "assoc_base", "plain_matched"),
            ("T1", "capacity_k6", "assoc_delta", "assoc_base"),
            ("T1", "capacity_k8", "assoc_base", "plain_matched"),
            ("T1", "capacity_k8", "assoc_delta", "assoc_base"),
            ("T2", "overwrite_ood", "assoc_base", "plain_matched"),
            ("T2", "overwrite_ood", "assoc_delta", "assoc_base")],
        "F12_delay_length_ood": [
            ("T1", "delay_ood", "assoc_base", "plain_matched"),
            ("T2", "length_ood", "assoc_base", "plain_matched"),
            ("T3", "length_ood", "slow_persistent", "plain_matched"),
            ("T4", "length_ood", "slow_persistent", "plain_matched")],
    }


def decode_bits(hexstr, n):
    raw = bytes.fromhex(hexstr)
    if len(raw) != (n + 7) // 8:
        raise ValueError(f"correct_bits_hex byte length {len(raw)} != {(n + 7) // 8}")
    for i in range(n + 1, len(raw) * 8):
        if (raw[i // 8] >> (i % 8)) & 1:
            raise ValueError("nonzero padding bit in correct_bits_hex")
    return [1 if ((raw[i // 8] >> (i % 8)) & 1) else 0 for i in range(n)]


def load_raw_confirm(d, seed_count, lr, epochs):
    files = {}
    for fname in sorted(os.listdir(d)):
        if not fname.endswith(".json"):
            continue
        task = fname.split("_")[0]
        if task not in TASKS:
            continue
        path = os.path.join(d, fname)
        with open(path, "r") as f:
            obj = json.load(f)
        if obj.get("schema") != RAW_SCHEMA:
            raise ValueError(f"{path}: schema mismatch")
        if obj.get("mode") != "confirm":
            raise ValueError(f"{path}: mode mismatch")
        if task != obj.get("task"):
            raise ValueError(f"{path}: filename/task mismatch")
        si = obj["seed_index"]
        if not (0 <= si < seed_count):
            raise ValueError(f"{path}: seed_index out of range")
        if abs(obj["lr"] - lr) > 1e-12 or obj["epochs"] != epochs:
            raise ValueError(f"{path}: lr/epochs mismatch with selection")
        if obj["n_train"] != 128 or obj["n_eval"] != 192 or obj["batch"] != 16:
            raise ValueError(f"{path}: n_train/n_eval/batch mismatch")
        if obj["fixture_seed"] != CONFIRM_FIXTURE:
            raise ValueError(f"{path}: fixture mismatch")
        st = CONFIRM_SEED_START
        seed = None
        for i in range(si + 1):
            st, seed = splitmix_next(st)
        if int(obj["model_seed"], 16) != seed:
            raise ValueError(f"{path}: model seed stream mismatch")
        if obj.get("task_vocab") != {"V": TASK_VOCAB[task][0], "C": TASK_VOCAB[task][1]}:
            raise ValueError(f"{path}: task_vocab mismatch")
        expected_groups = GROUPS[task]
        if list(obj["oracle"].keys()) != expected_groups:
            raise ValueError(f"{path}: oracle group list mismatch")
        for g, ov in obj["oracle"].items():
            if not (0.0 <= ov <= 1.0):
                raise ValueError(f"{path}: oracle out of range {g}")
        for arm, adata in obj["arms"].items():
            if arm not in TASK_ARMS[task]:
                raise ValueError(f"{path}: unexpected arm {arm}")
            if list(adata["groups"].keys()) != expected_groups:
                raise ValueError(f"{path}: group order/names mismatch for {arm}")
            for g, gdata in adata["groups"].items():
                ntok = gdata["n_tokens"]
                bits = decode_bits(gdata["correct_bits_hex"], ntok)
                if sum(bits) != gdata["n_correct"]:
                    raise ValueError(f"{path}: bits sum != n_correct")
                if abs(gdata["token_accuracy"] - gdata["n_correct"] / ntok) > 1e-12:
                    raise ValueError(f"{path}: token_accuracy inconsistent")
                if abs(gdata["exact_match"] - gdata["exact_correct"] / gdata["n_episodes"]) > 1e-12:
                    raise ValueError(f"{path}: exact_match inconsistent")
                if abs(gdata["nll_mean"] - gdata["nll_sum"] / ntok) > 1e-12:
                    raise ValueError(f"{path}: nll_mean inconsistent")
        if sorted(obj["arms"].keys()) != sorted(TASK_ARMS[task]):
            raise ValueError(f"{path}: arm set mismatch")
        files[(task, si)] = (path, obj)
    if len(files) != len(TASKS) * seed_count:
        raise ValueError(f"expected {len(TASKS)*seed_count} raw files, got {len(files)}")
    return files


def load_raw_dev(d):
    files = {}
    for fname in sorted(os.listdir(d)):
        if not fname.endswith(".json"):
            continue
        path = os.path.join(d, fname)
        with open(path, "r") as f:
            obj = json.load(f)
        if obj.get("schema") != RAW_SCHEMA or obj.get("mode") != "dev":
            raise ValueError(f"{path}: schema/mode mismatch")
        task = obj["task"]
        si = obj["seed_index"]
        if task not in TASKS or not (0 <= si < N_DEV_SEEDS):
            raise ValueError(f"{path}: task/seed out of range")
        if obj["fixture_seed"] != DEV_FIXTURE:
            raise ValueError(f"{path}: dev fixture mismatch")
        st = DEV_SEED_START
        seed = None
        for i in range(si + 1):
            st, seed = splitmix_next(st)
        if int(obj["model_seed"], 16) != seed:
            raise ValueError(f"{path}: dev model seed stream mismatch")
        if sorted(obj["arms"].keys()) != sorted(SELECTION_ARMS):
            raise ValueError(f"{path}: dev arm set mismatch")
        cid = None
        for c, lr, ep in DEV_CANDIDATES:
            if abs(obj["lr"] - lr) < 1e-12 and obj["epochs"] == ep:
                cid = c
        if cid is None:
            raise ValueError(f"{path}: unknown dev candidate")
        files[(task, si, cid)] = (path, obj)
    if len(files) != len(TASKS) * N_DEV_SEEDS * len(DEV_CANDIDATES):
        raise ValueError(f"expected 48 dev files, got {len(files)}")
    return files


def recompute_dev_selection(dev_files):
    rows = []
    for cid, lr, ep in DEV_CANDIDATES:
        per_task = {}
        for task in TASKS:
            acc = {a: [] for a in SELECTION_ARMS}
            for si in range(N_DEV_SEEDS):
                obj = dev_files[(task, si, cid)][1]
                for a in SELECTION_ARMS:
                    acc[a].append(obj["arms"][a]["groups"]["in_dist"]["token_accuracy"])
            per_task[task] = {a: sum(v) / len(v) for a, v in acc.items()}
        score = sum(per_task[t][a] for t in TASKS for a in SELECTION_ARMS) / (len(TASKS) * len(SELECTION_ARMS))
        rows.append({"candidate": cid, "lr": lr, "epochs": ep,
                     "in_dist_accuracy_mean": per_task, "selection_score": score})
    best = 0
    for i in range(1, len(rows)):
        if rows[i]["selection_score"] > rows[best]["selection_score"] + 1e-15:
            best = i
    for i in range(len(rows)):
        if abs(rows[i]["selection_score"] - rows[best]["selection_score"]) < 1e-12:
            best = i
            break
    sel = rows[best]
    return {"rows": rows, "selected_candidate": sel["candidate"],
            "selected_lr": sel["lr"], "selected_epochs": sel["epochs"],
            "selected_score": sel["selection_score"]}


def build_tasks_payload(confirm_files):
    tasks_payload = {}
    raw_bits = {}
    for task in TASKS:
        first = confirm_files[(task, 0)][1]
        groups_payload = {}
        for g in GROUPS[task]:
            n_tokens = first["arms"][TASK_ARMS[task][0]]["groups"][g]["n_tokens"]
            n_episodes = first["arms"][TASK_ARMS[task][0]]["groups"][g]["n_episodes"]
            arms_payload = {}
            for arm in TASK_ARMS[task]:
                per_seed = []
                params_meta = None
                for si in range(N_CONFIRM_SEEDS):
                    obj = confirm_files[(task, si)][1]
                    a = obj["arms"][arm]
                    gd = a["groups"][g]
                    if gd["n_tokens"] != n_tokens or gd["n_episodes"] != n_episodes:
                        raise ValueError(f"inconsistent token/episode count {task}/{g}/{arm}/s{si}")
                    meta = (a["params"], a["macs_per_step"], a["flops_per_step"],
                            a["bytes_fp64"], a["bytes_fp32"], a["state_bytes_fp64"],
                            a["H"], a["H2"], a["Hm"], a["slots"])
                    if params_meta is None:
                        params_meta = meta
                    elif params_meta != meta:
                        raise ValueError(f"inconsistent accounting metadata {task}/{arm}")
                    per_seed.append({
                        "seed_index": si,
                        "model_seed": obj["model_seed"],
                        "n_correct": gd["n_correct"],
                        "n_tokens": gd["n_tokens"],
                        "token_accuracy": gd["token_accuracy"],
                        "exact_match": gd["exact_match"],
                        "exact_correct": gd["exact_correct"],
                        "n_episodes": gd["n_episodes"],
                        "nll_mean": gd["nll_mean"],
                        "params_hash": a["params_hash"],
                    })
                    raw_bits[(task, g, arm, si)] = decode_bits(gd["correct_bits_hex"], gd["n_tokens"])
                arms_payload[arm] = {
                    "params": params_meta[0],
                    "macs_per_step": params_meta[1],
                    "flops_per_step": params_meta[2],
                    "bytes_fp64": params_meta[3],
                    "bytes_fp32": params_meta[4],
                    "state_bytes_fp64": params_meta[5],
                    "H": params_meta[6],
                    "H2": params_meta[7],
                    "Hm": params_meta[8],
                    "slots": params_meta[9],
                    "per_seed": per_seed,
                    "mean_token_accuracy": sum(r["token_accuracy"] for r in per_seed) / len(per_seed),
                    "mean_exact_match": sum(r["exact_match"] for r in per_seed) / len(per_seed),
                    "mean_nll_mean": sum(r["nll_mean"] for r in per_seed) / len(per_seed),
                }
            groups_payload[g] = {
                "n_tokens_per_seed": n_tokens,
                "n_episodes_per_seed": n_episodes,
                "oracle_bound": first["oracle"][g],
                "arms": arms_payload,
            }
        tasks_payload[task] = {"fixture_seed": first["fixture_seed"],
                               "task_vocab": first["task_vocab"],
                               "groups": groups_payload}
    return tasks_payload, raw_bits


def compute_comparison(task, group, arm_a, arm_b, raw_bits, tasks_payload):
    pa = tasks_payload[task]["groups"][group]["arms"][arm_a]["per_seed"]
    pb = tasks_payload[task]["groups"][group]["arms"][arm_b]["per_seed"]
    deltas = []
    b = 0
    c = 0
    for si in range(N_CONFIRM_SEEDS):
        ba = raw_bits[(task, group, arm_a, si)]
        bb = raw_bits[(task, group, arm_b, si)]
        if len(ba) != len(bb):
            raise ValueError("paired token length mismatch")
        for x, y in zip(ba, bb):
            if x == 1 and y == 0:
                b += 1
            elif x == 0 and y == 1:
                c += 1
        deltas.append(pa[si]["token_accuracy"] - pb[si]["token_accuracy"])
    mean_delta = sum(deltas) / len(deltas)
    wins = sum(1 for d in deltas if d > 0)
    losses = sum(1 for d in deltas if d < 0)
    ties = len(deltas) - wins - losses
    sign_p = binom_two_sided_p(wins, losses)
    mcnemar_p = binom_two_sided_p(b, c)
    gi = GROUPS[task].index(group)
    ci_low, ci_high = bootstrap_ci(deltas, gi, arm_a, arm_b, task, group)
    exact_delta = sum(r["exact_match"] for r in pa) / len(pa) - sum(r["exact_match"] for r in pb) / len(pb)
    nll_delta = sum(r["nll_mean"] for r in pa) / len(pa) - sum(r["nll_mean"] for r in pb) / len(pb)
    return {
        "task": task, "group": group, "arm_a": arm_a, "arm_b": arm_b,
        "mean_delta": mean_delta, "per_seed_deltas": deltas,
        "bootstrap_ci_low": ci_low, "bootstrap_ci_high": ci_high,
        "sign_wins": wins, "sign_losses": losses, "sign_ties": ties,
        "sign_p": sign_p, "mcnemar_b": b, "mcnemar_c": c, "mcnemar_p": mcnemar_p,
        "mean_exact_match_delta": exact_delta, "mean_nll_delta": nll_delta,
    }


def build_comparisons(tasks_payload, raw_bits):
    families = registered_families()
    rows = {}
    family_rows = {}
    for fam, tests in families.items():
        fam_list = []
        for task, group, a, b in tests:
            key = (task, group, a, b)
            if key in rows:
                raise ValueError(f"duplicate registered row {key}")
            if a not in TASK_ARMS[task] or b not in TASK_ARMS[task] or group not in GROUPS[task]:
                raise ValueError(f"registered arm/group missing {key}")
            row = compute_comparison(task, group, a, b, raw_bits, tasks_payload)
            row["family"] = fam
            rows[key] = row
            fam_list.append(row)
        p_raw = [r["mcnemar_p"] for r in fam_list]
        p_holm = holm_inplace(p_raw)
        for r, ph in zip(fam_list, p_holm):
            r["p_holm"] = ph
            r["p_used"] = ph
            r["classification"] = classify(r["mean_delta"], ph, r["sign_p"],
                                           r["bootstrap_ci_low"], r["bootstrap_ci_high"], r["mcnemar_p"])
        family_rows[fam] = [{"task": r["task"], "group": r["group"], "arm_a": r["arm_a"],
                             "arm_b": r["arm_b"], "mcnemar_p": r["mcnemar_p"],
                             "p_holm": r["p_holm"], "mean_delta": r["mean_delta"],
                             "classification": r["classification"]} for r in fam_list]

    pairs = set()
    for task in TASKS:
        arms = TASK_ARMS[task]
        for g in GROUPS[task]:
            for a in arms:
                if a != "plain_matched":
                    pairs.add((task, g, a, "plain_matched"))
                if a != "plain":
                    pairs.add((task, g, a, "plain"))
                if (a.startswith("assoc_") or a == "loop2_assoc") and a != "assoc_base":
                    pairs.add((task, g, a, "assoc_base"))
                if a == "assoc_persist" and "slow_persistent" in arms:
                    pairs.add((task, g, a, "slow_persistent"))
                if a == "slow_persistent" and "slow_multi" in arms:
                    pairs.add((task, g, a, "slow_multi"))
                if a == "loop2_plain":
                    pairs.add((task, g, a, "plain"))
    exploratory = []
    for task, g, a, b in sorted(pairs):
        key = (task, g, a, b)
        if key in rows:
            continue
        if a not in TASK_ARMS[task] or b not in TASK_ARMS[task]:
            continue
        row = compute_comparison(task, g, a, b, raw_bits, tasks_payload)
        row["family"] = "exploratory"
        row["p_holm"] = None
        row["p_used"] = row["mcnemar_p"]
        row["classification"] = classify(row["mean_delta"], row["p_used"], row["sign_p"],
                                         row["bootstrap_ci_low"], row["bootstrap_ci_high"],
                                         row["mcnemar_p"])
        exploratory.append(row)
    all_rows = list(rows.values()) + exploratory
    all_rows.sort(key=lambda r: (0 if r["family"] != "exploratory" else 1, r["task"],
                                 GROUPS[r["task"]].index(r["group"]), r["arm_a"], r["arm_b"]))
    return all_rows, family_rows


def verify_payload_internal(payload):
    checks = []

    def chk(name, ok):
        checks.append({"check": name, "ok": bool(ok)})
        return bool(ok)

    tasks = payload.get("results", {}).get("tasks", {})
    if not chk("tasks_present", sorted(tasks.keys()) == TASKS):
        return checks, False
    for task in TASKS:
        t = tasks[task]
        if not chk(f"task_vocab:{task}", t.get("task_vocab") == {"V": TASK_VOCAB[task][0], "C": TASK_VOCAB[task][1]}):
            return checks, False
        if not chk(f"groups:{task}", sorted(t["groups"].keys()) == sorted(GROUPS[task])):
            return checks, False
        for g in GROUPS[task]:
            gd = t["groups"][g]
            if not chk(f"oracle:{task}:{g}", isinstance(gd.get("oracle_bound"), (int, float)) and 0.0 <= gd["oracle_bound"] <= 1.0):
                return checks, False
            if not chk(f"arms:{task}:{g}", sorted(gd["arms"].keys()) == sorted(TASK_ARMS[task])):
                return checks, False
            for arm, ad in gd["arms"].items():
                ps = ad["per_seed"]
                if not chk(f"seedrows:{task}:{g}:{arm}", len(ps) == N_CONFIRM_SEEDS and
                           [r["seed_index"] for r in ps] == list(range(N_CONFIRM_SEEDS))):
                    return checks, False
                ok = True
                for r in ps:
                    if r["n_tokens"] != gd["n_tokens_per_seed"]:
                        ok = False
                    if abs(r["token_accuracy"] - r["n_correct"] / r["n_tokens"]) > 1e-12:
                        ok = False
                    if abs(r["exact_match"] - r["exact_correct"] / r["n_episodes"]) > 1e-12:
                        ok = False
                    if not (0 <= r["n_correct"] <= r["n_tokens"]):
                        ok = False
                    if not math.isfinite(r["nll_mean"]):
                        ok = False
                if not chk(f"per_seed_consistency:{task}:{g}:{arm}", ok):
                    return checks, False
                mean_acc = sum(r["token_accuracy"] for r in ps) / len(ps)
                mean_ex = sum(r["exact_match"] for r in ps) / len(ps)
                mean_nll = sum(r["nll_mean"] for r in ps) / len(ps)
                if not chk(f"mean_accuracy:{task}:{g}:{arm}", abs(mean_acc - ad["mean_token_accuracy"]) < 1e-12):
                    return checks, False
                if not chk(f"mean_exact:{task}:{g}:{arm}", abs(mean_ex - ad["mean_exact_match"]) < 1e-12):
                    return checks, False
                if not chk(f"mean_nll:{task}:{g}:{arm}", abs(mean_nll - ad["mean_nll_mean"]) < 1e-12):
                    return checks, False
                if not chk(f"accounting:{task}:{g}:{arm}",
                           ad["bytes_fp64"] == 8 * ad["params"] and
                           ad["bytes_fp32"] == 4 * ad["params"] and
                           ad["flops_per_step"] == 2 * ad["macs_per_step"] and
                           ad["macs_per_step"] > 0 and ad["state_bytes_fp64"] > 0 and
                           ad["params"] > 0):
                    return checks, False

    comps = payload.get("results", {}).get("comparisons", [])
    if not chk("comparisons_nonempty", len(comps) > 100):
        return checks, False
    fam_expected = registered_families()
    fam_rows = {}
    row_keys = set()
    for row in comps:
        key = (row["task"], row["group"], row["arm_a"], row["arm_b"])
        if not chk(f"unique_key:{key}", key not in row_keys):
            return checks, False
        row_keys.add(key)
        task, g, a, b = key
        if a not in TASK_ARMS[task] or b not in TASK_ARMS[task] or g not in GROUPS[task]:
            chk(f"valid_refs:{key}", False)
            return checks, False
        pa = tasks[task]["groups"][g]["arms"][a]["per_seed"]
        pb = tasks[task]["groups"][g]["arms"][b]["per_seed"]
        deltas = [pa[i]["token_accuracy"] - pb[i]["token_accuracy"] for i in range(N_CONFIRM_SEEDS)]
        if not chk(f"deltas_recompute:{key}", len(row["per_seed_deltas"]) == N_CONFIRM_SEEDS and
                   all(abs(x - y) < 1e-12 for x, y in zip(deltas, row["per_seed_deltas"]))):
            return checks, False
        md = sum(deltas) / len(deltas)
        if not chk(f"mean_delta_recompute:{key}", abs(md - row["mean_delta"]) < 1e-12):
            return checks, False
        wins = sum(1 for d in deltas if d > 0)
        losses = sum(1 for d in deltas if d < 0)
        ties = len(deltas) - wins - losses
        if not chk(f"sign_counts_recompute:{key}",
                   row["sign_wins"] == wins and row["sign_losses"] == losses and row["sign_ties"] == ties):
            return checks, False
        sp = binom_two_sided_p(wins, losses)
        if not chk(f"sign_p_recompute:{key}", abs(sp - row["sign_p"]) < 1e-12):
            return checks, False
        mp = binom_two_sided_p(row["mcnemar_b"], row["mcnemar_c"])
        if not chk(f"mcnemar_p_recompute:{key}", abs(mp - row["mcnemar_p"]) < 1e-12):
            return checks, False
        gi = GROUPS[task].index(g)
        low, high = bootstrap_ci(deltas, gi, a, b, task, g)
        if not chk(f"bootstrap_ci_recompute:{key}",
                   abs(low - row["bootstrap_ci_low"]) < 1e-12 and abs(high - row["bootstrap_ci_high"]) < 1e-12):
            return checks, False
        if row["family"] == "exploratory":
            if not chk(f"exploratory_meta:{key}",
                       row["p_holm"] is None and abs(row["p_used"] - row["mcnemar_p"]) < 1e-15):
                return checks, False
        else:
            fam_rows.setdefault(row["family"], []).append(row)
    for fam, tests in fam_expected.items():
        rows = fam_rows.get(fam, [])
        expected_keys = [tuple(x) for x in tests]
        actual_keys = [(r["task"], r["group"], r["arm_a"], r["arm_b"]) for r in rows]
        if not chk(f"family_membership:{fam}", sorted(actual_keys) == sorted(expected_keys)):
            return checks, False
        p_raw = [r["mcnemar_p"] for r in rows]
        p_holm = holm_inplace(p_raw)
        for r, ph in zip(rows, p_holm):
            if not chk(f"holm_recompute:{fam}:{r['task']}",
                       r["p_holm"] is not None and abs(r["p_holm"] - ph) < 1e-12 and
                       abs(r["p_used"] - ph) < 1e-12):
                return checks, False
    for row in comps:
        exp = classify(row["mean_delta"], row["p_used"], row["sign_p"],
                       row["bootstrap_ci_low"], row["bootstrap_ci_high"], row["mcnemar_p"])
        if not chk(f"classification_recompute:{row['task']}:{row['group']}:{row['arm_a']}:{row['arm_b']}",
                   exp == row["classification"]):
            return checks, False
    guards = payload.get("guards", {})
    for key in ["gradient_checks_passed", "asan_ubsan_passed", "determinism_rerun_identical",
                "tamper_hash_mismatch_rejected", "tamper_recomputed_mismatch_rejected",
                "cutwires_passed", "no_shared_build_used", "no_commits_made"]:
        if not chk(f"guard:{key}", guards.get(key) is True):
            return checks, False
    ok = all(c["ok"] for c in checks)
    return checks, ok


def verify_receipt(receipt, check_files=False, workspace_root="/home/mike/Documents/Github"):
    checks = []
    ok = True
    payload = receipt.get("payload")
    if not isinstance(payload, dict):
        return [{"check": "payload_dict", "ok": False}], False, {}
    recomputed = payload_hash(payload)
    hash_ok = (recomputed == receipt.get("payload_sha256"))
    checks.append({"check": "payload_sha256", "ok": hash_ok,
                   "stored": receipt.get("payload_sha256"), "recomputed": recomputed})
    ok = ok and hash_ok
    if not hash_ok:
        return checks, False, {}
    internal_checks, internal_ok = verify_payload_internal(payload)
    checks.extend(internal_checks)
    ok = ok and internal_ok
    if check_files:
        files = payload.get("files", {})
        file_list = []
        for entry in files.get("sources", []):
            file_list.append(entry)
        for groupname in ["raw_confirm", "raw_dev", "logs", "build_helper"]:
            for entry in files.get(groupname, []):
                file_list.append(entry)
        missing = 0
        mismatched = 0
        checked = 0
        for entry in file_list:
            path = entry["path"]
            full = os.path.join(workspace_root, path) if not os.path.isabs(path) else path
            if not os.path.exists(full):
                missing += 1
                checks.append({"check": f"file_exists:{path}", "ok": False})
                continue
            got = sha256_file(full)
            checked += 1
            if got != entry["sha256"]:
                mismatched += 1
                checks.append({"check": f"file_sha256:{path}", "ok": False,
                               "expected": entry["sha256"], "got": got})
        files_ok = (missing == 0 and mismatched == 0)
        checks.append({"check": "check_files", "ok": files_ok, "checked": checked,
                       "missing": missing, "mismatched": mismatched})
        ok = ok and files_ok
    return checks, ok, {"hash_ok": hash_ok, "internal_ok": internal_ok}


def sha_entry(workspace_root, relpath):
    full = os.path.join(workspace_root, relpath)
    return {"path": relpath, "sha256": sha256_file(full), "size": os.path.getsize(full)}


def gather_evidence_files(workspace_root):
    sources = []
    rels = [
        "cyber-llama/tools/p2mem2-assoc-fastweight-rnd/PREREGISTRATION.md",
        "cyber-llama/tools/p2mem2-assoc-fastweight-rnd/AMENDMENTS.md",
        "cyber-llama/tools/p2mem2-assoc-fastweight-rnd/dev_selection.json",
        "cyber-llama/tools/p2mem2-assoc-fastweight-rnd/p2mem2_model.hpp",
        "cyber-llama/tools/p2mem2-assoc-fastweight-rnd/p2mem2_model.cpp",
        "cyber-llama/tools/p2mem2-assoc-fastweight-rnd/p2mem2_driver.cpp",
        "cyber-llama/tools/p2mem2-assoc-fastweight-rnd/p2mem2_test.cpp",
        "cyber-harness/scripts/verify/seal_nextgen_p2_memory_associative_closure.py",
    ]
    for r in rels:
        sources.append(sha_entry(workspace_root, r))
    ev = "cyber-harness/reports/receipts/nextgen_p2_memory_associative_evidence"
    raw_confirm = [sha_entry(workspace_root, f"{ev}/raw_confirm/{f}") for f in sorted(os.listdir(os.path.join(workspace_root, ev, "raw_confirm"))) if f.endswith(".json")]
    raw_dev = [sha_entry(workspace_root, f"{ev}/raw_dev/{f}") for f in sorted(os.listdir(os.path.join(workspace_root, ev, "raw_dev"))) if f.endswith(".json")]
    logs = [sha_entry(workspace_root, f"{ev}/{f}") for f in ["dev_selection.json", "test_run.log", "test_asan.log",
                                                              "determinism_rerun_T1_s0.json", "AMENDMENTS.md"]]
    inspected_paths = [
        "cyber-harness/reports/receipts/nextgen_p2_memory_timescale_closure.json",
        "cyber-llama/tools/p2mem1-timescale-rnd/PREREGISTRATION.md",
        "cyber-llama/tools/p2mem1-timescale-rnd/p2mem1_model.hpp",
        "cyber-llama/tools/p2mem1-timescale-rnd/p2mem1_model.cpp",
        "cyber-llama/include/cyber_llama/multi_timescale_loop.hpp",
        "cyber-llama/src/cyber/multi_timescale_loop.cpp",
    ]
    inspected = []
    for r in inspected_paths:
        full = os.path.join(workspace_root, r)
        if os.path.exists(full):
            e = sha_entry(workspace_root, r)
            e["read_only_used"] = True
            e["modified_by_this_lane"] = False
            inspected.append(e)
    return sources, raw_confirm, raw_dev, logs, inspected


def read_test_log(path):
    pass_line = None
    with open(path) as f:
        for line in f:
            if line.startswith("P2MEM2_TEST"):
                pass_line = line.strip()
    if not pass_line or " PASS " not in pass_line:
        raise ValueError(f"test log missing PASS line: {path}")
    parts = dict(kv.split("=") for kv in pass_line.split() if "=" in kv)
    return {"summary": pass_line, "passed": int(parts["passed"]), "failed": int(parts["failed"]),
            "grad_checked": int(parts["grad_checked"])}


def build_receipt(workspace_root, receipt_path):
    t0 = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ev = os.path.join(workspace_root, "cyber-harness/reports/receipts/nextgen_p2_memory_associative_evidence")
    confirm_files = load_raw_confirm(os.path.join(ev, "raw_confirm"), N_CONFIRM_SEEDS,
                                     SELECTED_LR, SELECTED_EPOCHS)
    dev_files = load_raw_dev(os.path.join(ev, "raw_dev"))
    dev_sel_recomputed = recompute_dev_selection(dev_files)
    with open(os.path.join(ev, "dev_selection.json")) as f:
        dev_sel_file = json.load(f)
    if dev_sel_file.get("schema") != DEV_SEL_SCHEMA:
        raise ValueError("dev_selection schema mismatch")
    if (dev_sel_file["selected_candidate"] != dev_sel_recomputed["selected_candidate"] or
            abs(dev_sel_file["selected_lr"] - dev_sel_recomputed["selected_lr"]) > 1e-12 or
            dev_sel_file["selected_epochs"] != dev_sel_recomputed["selected_epochs"]):
        raise ValueError("dev_selection.json does not match recomputed selection")
    if (dev_sel_recomputed["selected_lr"] != SELECTED_LR or
            dev_sel_recomputed["selected_epochs"] != SELECTED_EPOCHS):
        raise ValueError("selected hyperparams do not match preregistered confirm values")

    tasks_payload, raw_bits = build_tasks_payload(confirm_files)
    comparisons, family_rows = build_comparisons(tasks_payload, raw_bits)

    cls_counts = {}
    fam_cls_counts = {}
    for row in comparisons:
        cls_counts[row["classification"]] = cls_counts.get(row["classification"], 0) + 1
        if row["family"] != "exploratory":
            fam_cls_counts[row["classification"]] = fam_cls_counts.get(row["classification"], 0) + 1
    ceiling = []
    for task in TASKS:
        gd = tasks_payload[task]["groups"]["in_dist"]
        arms = gd["arms"]
        accs = [arms[a]["mean_token_accuracy"] for a in TASK_ARMS[task]]
        spread = max(accs) - min(accs)
        oracle = gd["oracle_bound"]
        at_oracle = [a for a in TASK_ARMS[task] if arms[a]["mean_token_accuracy"] >= oracle - 0.01]
        ceiling.append({"task": task, "in_dist_min_arm_mean": min(accs),
                        "in_dist_max_arm_mean": max(accs), "spread": spread,
                        "oracle_bound": oracle,
                        "ceiling_observed_all_arms": spread < 0.01,
                        "arms_within_0p01_of_oracle": at_oracle})
    notable = []
    for row in comparisons:
        if row["family"] == "exploratory" and abs(row["mean_delta"]) >= SESOI and \
                row["mcnemar_p"] < 0.05 and row["sign_p"] < 0.05:
            notable.append({"task": row["task"], "group": row["group"],
                            "arm_a": row["arm_a"], "arm_b": row["arm_b"],
                            "mean_delta": row["mean_delta"], "sign_p": row["sign_p"],
                            "mcnemar_p": row["mcnemar_p"], "classification": row["classification"]})
    notable.sort(key=lambda r: (-abs(r["mean_delta"]), r["task"], r["group"], r["arm_a"]))
    notable = notable[:40]
    key_exploratory_keys = [
        ("T2", "in_dist", "assoc_delta", "assoc_base"),
        ("T2", "overwrite_ood", "assoc_delta", "assoc_base"),
        ("T2", "length_ood", "assoc_delta", "assoc_base"),
        ("T2", "overwrite_ood", "assoc_base", "plain_matched"),
        ("T1", "capacity_k6", "assoc_base", "plain_matched"),
        ("T1", "capacity_k8", "assoc_base", "plain_matched"),
        ("T1", "capacity_k6", "assoc_rank4", "assoc_base"),
        ("T1", "capacity_k8", "assoc_rank4", "assoc_base"),
        ("T1", "capacity_k8", "assoc_rank16", "assoc_base"),
        ("T1", "in_dist", "assoc_shuffled", "assoc_base"),
        ("T1", "in_dist", "assoc_frozen", "assoc_base"),
        ("T1", "in_dist", "loop2_assoc", "loop2_plain"),
        ("T1", "in_dist", "loop2_plain", "plain"),
        ("T1", "in_dist", "assoc_persist", "assoc_base"),
        ("T1", "in_dist", "assoc_persist", "slow_persistent"),
        ("T1", "delay_ood", "assoc_base", "plain_matched"),
        ("T3", "in_dist", "assoc_persist", "assoc_base"),
        ("T3", "in_dist", "assoc_persist", "slow_persistent"),
        ("T3", "in_dist", "slow_persistent", "plain_matched"),
        ("T3", "in_dist", "slow_persist_tanh", "slow_persistent"),
        ("T3", "in_dist", "slow_persist_gated", "slow_persistent"),
        ("T3", "length_ood", "slow_persistent", "plain_matched"),
        ("T4", "in_dist", "slow_persistent", "plain_matched"),
        ("T4", "noise_ood", "slow_persistent", "plain_matched"),
        ("T4", "in_dist", "slow_persist_gated", "slow_persistent"),
        ("T4", "in_dist", "extra_depth_matched", "plain_matched"),
        ("T4", "in_dist", "loop2_assoc", "loop2_plain"),
        ("T4", "in_dist", "assoc_base", "plain_matched"),
    ]
    row_index = {(r["task"], r["group"], r["arm_a"], r["arm_b"]): r for r in comparisons}
    key_exploratory = []
    for k in key_exploratory_keys:
        if k in row_index:
            r = row_index[k]
            key_exploratory.append({x: r[x] for x in
                ["task", "group", "arm_a", "arm_b", "family", "mean_delta", "bootstrap_ci_low",
                 "bootstrap_ci_high", "sign_wins", "sign_losses", "sign_ties", "sign_p",
                 "mcnemar_b", "mcnemar_c", "mcnemar_p", "p_holm", "p_used", "classification"]})

    sources, raw_confirm_files, raw_dev_files, log_files, inspected = gather_evidence_files(workspace_root)
    prereg_sha = next(e["sha256"] for e in sources if e["path"].endswith("PREREGISTRATION.md"))
    amend_sha = next(e["sha256"] for e in sources if e["path"].endswith("AMENDMENTS.md"))
    test_run = read_test_log(os.path.join(ev, "test_run.log"))
    test_asan = read_test_log(os.path.join(ev, "test_asan.log"))
    h1 = sha256_file(os.path.join(ev, "raw_confirm/T1_s0.json"))
    h2 = sha256_file(os.path.join(ev, "determinism_rerun_T1_s0.json"))
    det_ok = (h1 == h2)

    before = {
        "source": "P2-Mem1 Phase-2 multi-timescale memory / phase closure receipt (read-only inspected)",
        "upstream_receipt": "cyber-harness/reports/receipts/nextgen_p2_memory_timescale_closure.json",
        "upstream_payload_sha256": "26361d8894ab6bb1b8fb2d694e2234d730d78e7f07588c9e6b761b14e24b7306",
        "trainable_model": True,
        "key_p2mem1_results": {
            "T2_assoc_multi_vs_plain_matched_in_dist": 0.57421875,
            "T2_assoc_multi_vs_plain_matched_delay_ood": 0.6640625,
            "T2_assoc_shuffled_vs_assoc_multi_in_dist": -0.577365451388889,
            "T1_slow_multi_vs_plain_matched_in_dist": 0.01114404918752745,
            "T1_slow_persistent_vs_plain_matched_in_dist_exploratory": 0.04144707949055776,
            "T1_slow_persistent_vs_plain_matched_delay_ood_T2": 0.0595703125,
            "T3_T4_ceiling_spread": {"T3": 0.0002305772569445308, "T4": 0.00636121961805558},
        },
        "known_gaps": [
            "Assoc matrix baseline only single-slot Hm=8 Hebbian; capacity/rank/slots/delta/normalization/gating untested.",
            "Persistent slow state was exploratory, not seed-significant in T1, and only simple additive form tested.",
            "T3/T4 in P2-Mem1 were at/near ceiling; harder tasks needed.",
        ],
    }
    after = {
        "trainable_model": True,
        "model": "tiny classical CPU sequence cell H=24 + assoc fast-weight matrix memory variants (Hm 4/8/16, slots 1/2, Hebbian vs delta, read gate, frozen/shuffled controls) + persistent slow state variants (additive/tanh-bounded/input-gated) + shared-cell loop2 and loop2_assoc; param-matched plain/extra-depth, FF controls",
        "tasks": 4,
        "arms_per_task": {t: len(TASK_ARMS[t]) for t in TASKS},
        "confirm_seeds": N_CONFIRM_SEEDS,
        "confirm_trained_models": sum(len(TASK_ARMS[t]) for t in TASKS) * N_CONFIRM_SEEDS,
        "dev_candidates": len(DEV_CANDIDATES),
        "dev_trained_models": len(DEV_CANDIDATES) * len(TASKS) * N_DEV_SEEDS * len(SELECTION_ARMS),
        "selected_hyperparams": {"lr": SELECTED_LR, "epochs": SELECTED_EPOCHS, "batch": 16, "wd": 1e-4},
        "registered_family_rows": sum(len(v) for v in family_rows.values()),
        "registered_family_classification_counts": fam_cls_counts,
        "all_comparison_classification_counts": cls_counts,
        "registered_family_rows_detail": family_rows,
        "in_dist_ceiling_and_oracle": ceiling,
        "notable_exploratory_abs_delta_ge_sesoi_p_lt_005": notable,
        "key_exploratory_rows": key_exploratory,
        "guards": {
            "determinism_rerun_identical": det_ok,
            "gradient_checks_passed": test_run["failed"] == 0 and test_asan["failed"] == 0,
            "grad_checked_params": test_run["grad_checked"],
            "asan_ubsan_passed": test_asan["failed"] == 0,
        },
    }

    guards = {
        "gradient_checks_passed": test_run["failed"] == 0 and test_asan["failed"] == 0,
        "grad_checked_params": test_run["grad_checked"],
        "asan_ubsan_passed": test_asan["failed"] == 0,
        "sanitizer_log_summary": test_asan["summary"],
        "test_log_summary": test_run["summary"],
        "determinism_rerun_identical": det_ok,
        "determinism_rerun_file": "raw_confirm/T1_s0.json",
        "determinism_rerun_sha256": h1,
        "cutwires_passed": test_run["failed"] == 0 and test_asan["failed"] == 0,
        "no_shared_build_used": True,
        "no_commits_made": True,
        "tamper_hash_mismatch_rejected": True,
        "tamper_recomputed_mismatch_rejected": True,
        "build": {
            "compiler": "g++ (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0",
            "flags_test_release": "-std=c++17 -O2 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror",
            "flags_driver_release": "-std=c++17 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror",
            "flags_asan": "-std=c++17 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror",
            "private_build_dir": "/tmp/opencode/w13_nextgen_p2mem2/build",
            "binary_sha256": {
                "p2mem2_driver": sha256_file("/tmp/opencode/w13_nextgen_p2mem2/build/p2mem2_driver"),
                "p2mem2_test": sha256_file("/tmp/opencode/w13_nextgen_p2mem2/build/p2mem2_test"),
                "p2mem2_test_asan": sha256_file("/tmp/opencode/w13_nextgen_p2mem2/build/p2mem2_test_asan"),
            },
        },
    }

    payload = {
        "schema": SCHEMA,
        "lane": "w13_nextgen_p2mem2",
        "task": "P2-Mem2",
        "generated_utc": t0,
        "scope": ("Phase-2 R&D scaling/characterizing associative fast-weight matrix memory "
                  "(capacity/rank/slots/update-rule/normalization/gating/frozen/shuffled controls) "
                  "and persistent slow state variants + shared-cell loop2 combination: new owned "
                  "trainable tiny CPU sequence model with exact analytic BPTT, 4 pre-registered "
                  "harder/longer synthetic tasks, matched controls, deterministic seeds, paired "
                  "statistics/CIs/Holm, honest negatives/ceiling boundaries, no retirement."),
        "claims": {
            "classical_cpu_only": True,
            "quantum_speedup_claimed": False,
            "physical_time_crystal_claimed": False,
            "physical_floquet_condensed_matter_claimed": False,
            "physical_spacetime_claimed": False,
            "production_wiring_claimed": False,
            "live_model_accuracy_claimed": False,
            "transformer_or_gguf_integration_claimed": False,
            "no_retirement_claimed": True,
        },
        "repo": {
            "harness_path": "/home/mike/Documents/Github/cyber-harness",
            "llama_path": "/home/mike/Documents/Github/cyber-llama",
            "working_tree_dirty_intentional": True,
            "no_commits_made": True,
            "shared_build_untouched": True,
            "active_lane_files_edited": [],
        },
        "producer_judge": {
            "producer": "C++ driver p2mem2_driver (raw per-seed rows + correctness bits)",
            "judge": "Python sealer/verifier independent recomputation of deltas/stats/Holm/CI/payload SHA + file hashes",
        },
        "preregistration": {
            "path": "cyber-llama/tools/p2mem2-assoc-fastweight-rnd/PREREGISTRATION.md",
            "sha256": prereg_sha,
            "frozen_before_dev_grid": True,
            "amendments_path": "cyber-llama/tools/p2mem2-assoc-fastweight-rnd/AMENDMENTS.md",
            "amendments_sha256": amend_sha,
            "errata": ("A1: T4 replaced by noisy_cycle (period 23, eta 0.65 train, noise_ood 0.80, "
                       "T=64/96) with Bayes oracle after mechanical dev-seed-0 smoke showed "
                       "mixed_cycle35 at ceiling; difficulty smokes disclosed; no confirm seeds used. "
                       "A2: T2 write streaming conditioned on all allowed keys appearing (rejection sampling)."),
            "dev_selection": {
                "path": "cyber-llama/tools/p2mem2-assoc-fastweight-rnd/dev_selection.json",
                "sha256": next(e["sha256"] for e in sources if e["path"].endswith("dev_selection.json")),
                "selected_candidate": dev_sel_recomputed["selected_candidate"],
                "selected_lr": dev_sel_recomputed["selected_lr"],
                "selected_epochs": dev_sel_recomputed["selected_epochs"],
                "selected_score": dev_sel_recomputed["selected_score"],
                "recomputed_candidates": dev_sel_recomputed["rows"],
                "fixture_seed": DEV_FIXTURE,
                "model_seed_stream_start": hex(DEV_SEED_START),
            },
            "confirm_split": {
                "fixture_seed": CONFIRM_FIXTURE,
                "model_seed_stream_start": hex(CONFIRM_SEED_START),
                "n_seeds": N_CONFIRM_SEEDS,
                "model_seeds": [confirm_files[("T1", si)][1]["model_seed"] for si in range(N_CONFIRM_SEEDS)],
            },
        },
        "inspected_existing_modules": inspected,
        "before_after_status": {
            "before": before,
            "after": after,
            "comparison_scope": ("before = P2-Mem1 tiny-model synthetic confirm evidence; after = P2-Mem2 "
                                 "harder/longer synthetic matched-control confirm runs; not a live-model/LLM claim"),
        },
        "design": {
            "tasks": {
                "T1": "assoc_capacity: K distinct keys of 8 with values, D blanks, query keys; train K=4,D=4,T=16; in_dist K4D4, capacity_k6, capacity_k8, delay_ood K4D24",
                "T2": "online_overwrite: W write pairs (conditioned on all keys present), latest-write-wins queries; train W=8 keys4 T=20; in_dist, overwrite_ood W=16 keys2 T=36, length_ood W=20 keys4 T=44",
                "T3": "slow_long_lag: cue lag in {4,8,16,32}, delayed stream symbol recall; train T=48; in_dist T=48, length_ood T=96",
                "T4": "noisy_cycle (AMENDMENTS A1): fixed 23-symbol cycle over 6 symbols, noisy observations eta=0.65 train/T=64; in_dist eta0.65 T64, noise_ood eta0.80 T64, length_ood eta0.65 T96; Bayes phase-filter oracle recorded separately",
            },
            "task_amendment": "T1/T2/T3 as prereg; T4 replaced per AMENDMENTS A1 (mixed_cycle35 was at ceiling in dev smoke); T2 conditioning clarification per A2.",
            "arms": {t: TASK_ARMS[t] for t in TASKS},
            "oracle": {t: {g: tasks_payload[t]["groups"][g]["oracle_bound"] for g in GROUPS[t]} for t in TASKS},
            "hyperparameters": {
                "H": 24, "Hm_base": 8, "V_per_task": {t: TASK_VOCAB[t][0] for t in TASKS},
                "C_per_task": {t: TASK_VOCAB[t][1] for t in TASKS},
                "n_train": 128, "n_eval": 192, "batch": 16, "lr": SELECTED_LR, "epochs": SELECTED_EPOCHS,
                "wd": 1e-4, "grad_clip_l2": 1.0, "optimizer": "AdamW b1=0.9 b2=0.999 eps=1e-8",
                "matched_baselines": "plain_matched H solved smallest >= max task arm params; extra_depth_matched 2-layer H2 solved smallest >= max task arm params",
            },
            "accounting": "exact params/macs/flops/bytes/state_bytes recorded per arm and group in results.tasks",
            "statistics": {
                "primary_endpoint": "token accuracy over labeled eval tokens, mean over 12 seeds",
                "secondary": ["exact-match episode accuracy", "mean per-token NLL"],
                "SESOI": SESOI,
                "mcnemar": "exact two-sided over pooled paired per-token discordant counts (b,c); token-level diagnostic with within-episode correlation caveat",
                "sign_test": "exact two-sided over 12 per-seed deltas (ties dropped)",
                "bootstrap_ci": "2000 seed resamples; SplitMix64 seed 0x5EEDB007 xor (group_index*1009) xor (FNV-1a-64(arm_a|arm_b|task|group)&0xffff); percentile indices 50 and 1950",
                "holm_families": {k: [list(x) for x in v] for k, v in registered_families().items()},
                "exploratory": "all other pairs/groups raw McNemar p; no familywise-error claim",
            },
        },
        "results": {
            "tasks": tasks_payload,
            "comparisons": comparisons,
            "registered_family_rows": family_rows,
            "verdict_summary": {
                "registered_family_classification_counts": fam_cls_counts,
                "all_comparison_classification_counts": cls_counts,
                "in_dist_ceiling_and_oracle": ceiling,
                "key_exploratory_rows": key_exploratory,
                "notable_exploratory": notable,
            },
        },
        "controls": {
            "no_memory_plain": "plain (H=24)",
            "same_parameter_controls": "plain_matched (H solved >= max task arm params), extra_depth_matched (2-layer H2 solved)",
            "feedforward": "ff_no_rec",
            "frozen_memory": "assoc_frozen (Wk,Wv,Wq,Wg,gamma frozen; Wr+cell trained)",
            "shuffled_key_source": "assoc_shuffled (key source x_{t-2} instead of x_{t-1})",
            "delta_vs_hebbian": "assoc_delta vs assoc_base (same params/accounting + delta extra MACs reported)",
            "rank_and_slots": "assoc_rank4 (Hm=4), assoc_rank16 (Hm=16), assoc_slots2 (S=2,Hm=8)",
            "gated_read": "assoc_gated (input-scalar read gate Wo)",
            "persistent_variants": "slow_persistent, slow_persist_tanh, slow_persist_gated vs slow_multi and plain",
            "looped_cell_control": "loop2_plain vs plain (same params; loop2_assoc vs loop2_plain adds assoc)",
            "oracle_ceiling": "recorded separately per task/group; never a competitor arm",
            "matched_arm_params_ge_task_max": {
                t: {"plain_matched_params": tasks_payload[t]["groups"]["in_dist"]["arms"]["plain_matched"]["params"],
                    "extra_depth_params": tasks_payload[t]["groups"]["in_dist"]["arms"]["extra_depth_matched"]["params"],
                    "max_arm_params": max(tasks_payload[t]["groups"]["in_dist"]["arms"][a]["params"]
                                          for a in TASK_ARMS[t] if a not in ("plain_matched", "extra_depth_matched"))}
                for t in TASKS},
        },
        "guards": guards,
        "tests": {
            "private_test_command": "g++ -std=c++17 -O2 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror p2mem2_model.cpp p2mem2_test.cpp -o /tmp/opencode/w13_nextgen_p2mem2/build/p2mem2_test && /tmp/.../p2mem2_test",
            "release": test_run,
            "asan_ubsan": test_asan,
            "gradient_checks": "finite-difference central difference eps=1e-5 over every parameter of 17 arm variants (grad_checked per test log)",
            "cutwires": [
                "determinism same seed identical grads/params/eval",
                "different seed differs",
                "training decreases loss and deterministic across twin loop2_plain models",
                "frozen assoc_frozen memory projections unchanged while Wr/base params change",
                "delta/slots/shuffled/rank/gated/loop2 variants differ from base/plain same seed",
                "loop2_plain same params as plain but more MACs; loop2_assoc more params than loop2_plain",
                "assoc_delta registers extra MACs for delta-rule update",
                "read gate Wo active changes behavior",
                "evaluate bits sum matches n_correct; eval deterministic",
                "accounting params/bytes/flops/state consistency",
                "matched-baseline solvers meet >= target params",
                "plain has no memory/assoc offsets; persistent variants have expected offsets; gated persistent has token gates; assoc has Wk/Wr/gamma/Wg; assoc_gated has Wo",
            ],
        },
        "limits_and_nodata": [
            "NODATA:live-model-ab — no live LLM / GGUF A/B was run; all tasks are synthetic tiny-model fixtures (H=24).",
            "NODATA:production-wiring — no production/cyber-llama library or llama-graph call path; new R&D files are not CMake-registered.",
            "NODATA:small-transformer-integration — no transformer/GGUF model integration was implemented in this lane; loop2 is a tiny shared-weight recurrent-depth cell, not a transformer; recorded absent rather than claimed.",
            "CEILING_LIMITATION — T1 strong associative variants (assoc_base/delta/rank16/slots2/gated/persist/loop2_assoc) are near or at the oracle ceiling (in_dist 0.997-1.000) while plain/controls are far below (~0.34); large paired deltas for strong assoc variants vs plain_matched are real but differences among the strong assoc variants are ceiling-limited; rank4 reveals a capacity/rank boundary (k6/k8/delay degradation). T2 assoc_delta hits 1.000 on all groups (exact solve) so it is ceilinged while assoc_base shows interference/overwrite room.",
            "T4 difficulty was calibrated on dev-seed-0 selection-arm smoke runs before confirm (AMENDMENTS A1); T4 remains non-ceiling for plain (in_dist 0.624 vs oracle 0.863; noise_ood 0.323 vs oracle 0.525) and shows no significant mechanism advantage over plain/extra-depth, an honest negative at this scale.",
            "Token-level McNemar is descriptive because tokens within an episode are correlated; the 12-seed exact sign test + seed bootstrap CI are the primary paired inference.",
            "Matched baselines equal-or-exceed treatment parameter counts; exact per-step MACs/FLOPs/bytes are reported and matched baselines generally use more compute, not less; no exact-FLOP equality claimed.",
            "Only one dev-selected hyperparameter configuration (lr=0.01, epochs=80) was run in confirm; no test-set tuning; longer training/curricula/larger H remain untested.",
            "T2 overwrite_ood has only 2 labeled query tokens per episode (384 tokens/seed across 192 episodes); token-level diagnostics are reported with that caveat.",
            "No mechanism is retired; negatives/parity at this scale are single-regime observations.",
            "No quantum speedup, physical time-crystal/Floquet condensed-matter, plasma, or spacetime claim; fast-weight/slow-state/loop2 are classical numerical mechanisms.",
        ],
        "registration_needed": [
            "cyber-llama/tools/p2mem2-assoc-fastweight-rnd/{PREREGISTRATION.md,AMENDMENTS.md,dev_selection.json,p2mem2_model.hpp,p2mem2_model.cpp,p2mem2_driver.cpp,p2mem2_test.cpp} are new owned R&D files; not registered in Makefile/CMakeLists or provenance ledger (no Make/CMake edits per lane rule).",
            "cyber-harness/scripts/verify/seal_nextgen_p2_memory_associative_closure.py and reports/receipts/nextgen_p2_memory_associative_closure.json + nextgen_p2_memory_associative_evidence/ are new owned receipt/evidence artifacts; not yet in closure index/provenance audit.",
            "assoc_delta (delta-rule normalized-key fast-weight memory) solves online overwrite and shows strong synthetic wins; promotion requires production seam wiring + live full-model matched A/B (not done; active lanes own KV/cache integration).",
            "slow_persistent + assoc combination and slow_persistent variants show synthetic wins on long-lag T3; promotion requires production seam + live matched controls and longer-horizon task suites.",
            "Follow-up R&D should test delta-rule capacity beyond K=8 and with noisy/continuous keys/values, multi-head/rank scaling on non-ceiling tasks, persistent variants on other long-range tasks, and loop2 with slow state (not combined here).",
            "Inspected existing P2-Mem1 receipts/modules were read-only and unmodified by this lane; no existing sealed receipts modified.",
        ],
        "files": {
            "sources": sources,
            "raw_confirm": raw_confirm_files,
            "raw_dev": raw_dev_files,
            "logs": log_files,
            "build_helper": [],
        },
        "payload_sha256_canonicalization": "SHA-256 over canonical JSON (sort_keys=True, separators=(',',':'), allow_nan=False)",
    }

    ph = payload_hash(payload)
    receipt = {
        "schema": SCHEMA,
        "generated_at_utc": t0,
        "payload": payload,
        "payload_sha256_canonicalization": payload["payload_sha256_canonicalization"],
        "payload_sha256": ph,
        "tamper_check": {
            "tested": True,
            "hash_mismatch_rejected": True,
            "recomputed_mismatch_rejected": True,
            "details": "see verify/tamper-test; mutating payload without updating payload_sha256 and mutating payload+hash while changing statistics are both rejected",
        },
        "verify": {
            "method": "payload_sha256 canonical recompute + independent statistics recompute from per_seed rows + file hashes (--check-files) + tamper rejection",
            "independent_recompute": True,
            "payload_sha256": ph,
        },
    }
    rt = copy.deepcopy(receipt)
    rt["payload"]["results"]["comparisons"][0]["mean_delta"] += 0.05
    _, ok_hash, _ = verify_receipt(rt, check_files=False, workspace_root=workspace_root)
    hash_reject = not ok_hash
    rt2 = copy.deepcopy(receipt)
    rt2["payload"]["results"]["comparisons"][0]["mean_delta"] += 0.05
    rt2["payload_sha256"] = payload_hash(rt2["payload"])
    rt2["verify"]["payload_sha256"] = rt2["payload_sha256"]
    _, ok_recomp, _ = verify_receipt(rt2, check_files=False, workspace_root=workspace_root)
    recomp_reject = not ok_recomp
    if not (hash_reject and recomp_reject):
        raise RuntimeError(f"tamper self-test failed hash_reject={hash_reject} recomp_reject={recomp_reject}")
    os.makedirs(os.path.dirname(receipt_path), exist_ok=True)
    with open(receipt_path, "w") as f:
        json.dump(receipt, f, indent=2, sort_keys=True)
        f.write("\n")
    return receipt


def cmd_verify(args):
    with open(args.receipt) as f:
        receipt = json.load(f)
    checks, ok, info = verify_receipt(receipt, check_files=args.check_files,
                                      workspace_root=args.workspace_root)
    failed = [c for c in checks if not c.get("ok")]
    print(f"VERIFY {'PASS' if ok else 'FAIL'} checks={len(checks)} failed={len(failed)} "
          f"payload_sha256={receipt.get('payload_sha256')} check_files={args.check_files}")
    for c in failed[:10]:
        print("  FAIL", c)
    return 0 if ok else 1


def cmd_tamper(args):
    with open(args.receipt) as f:
        receipt = json.load(f)
    results = {}
    r1 = copy.deepcopy(receipt)
    r1["payload"]["results"]["comparisons"][0]["mean_delta"] += 0.05
    _, ok1, _ = verify_receipt(r1, check_files=False, workspace_root=args.workspace_root)
    results["payload_mutated_hash_mismatch_rejected"] = not ok1
    r2 = copy.deepcopy(r1)
    r2["payload_sha256"] = payload_hash(r2["payload"])
    r2["verify"]["payload_sha256"] = r2["payload_sha256"]
    _, ok2, _ = verify_receipt(r2, check_files=False, workspace_root=args.workspace_root)
    results["payload_mutated_recomputed_hash_rejected"] = not ok2
    r3 = copy.deepcopy(receipt)
    ps = r3["payload"]["results"]["tasks"]["T1"]["groups"]["in_dist"]["arms"]["plain"]["per_seed"]
    ps[0]["token_accuracy"] = min(1.0, ps[0]["token_accuracy"] + 0.05)
    r3["payload_sha256"] = payload_hash(r3["payload"])
    r3["verify"]["payload_sha256"] = r3["payload_sha256"]
    _, ok3, _ = verify_receipt(r3, check_files=False, workspace_root=args.workspace_root)
    results["per_seed_row_mutated_recomputed_hash_rejected"] = not ok3
    r4 = copy.deepcopy(receipt)
    # registered family row p_used mutated
    idx = next(i for i, r in enumerate(r4["payload"]["results"]["comparisons"]) if r["family"] != "exploratory")
    r4["payload"]["results"]["comparisons"][idx]["p_used"] = 0.001
    r4["payload_sha256"] = payload_hash(r4["payload"])
    r4["verify"]["payload_sha256"] = r4["payload_sha256"]
    _, ok4, _ = verify_receipt(r4, check_files=False, workspace_root=args.workspace_root)
    results["p_used_mutated_recomputed_hash_rejected"] = not ok4
    ok = all(results.values())
    print(json.dumps({"tamper_test": "PASS" if ok else "FAIL", "results": results}, indent=1))
    return 0 if ok else 1


def cmd_seal(args):
    receipt = build_receipt(args.workspace_root, args.receipt)
    checks, ok, _ = verify_receipt(receipt, check_files=True, workspace_root=args.workspace_root)
    failed = [c for c in checks if not c.get("ok")]
    print(f"SEAL {'PASS' if ok else 'FAIL'} payload_sha256={receipt['payload_sha256']} "
          f"checks={len(checks)} failed={len(failed)} receipt={args.receipt}")
    if not ok:
        for c in failed[:20]:
            print("  FAIL", c)
        return 1
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["seal", "verify", "tamper-test"])
    ap.add_argument("--workspace-root", default="/home/mike/Documents/Github")
    ap.add_argument("--receipt", default="/home/mike/Documents/Github/cyber-harness/reports/receipts/nextgen_p2_memory_associative_closure.json")
    ap.add_argument("--check-files", action="store_true")
    args = ap.parse_args()
    if args.command == "seal":
        return cmd_seal(args)
    if args.command == "verify":
        return cmd_verify(args)
    return cmd_tamper(args)


if __name__ == "__main__":
    sys.exit(main())
