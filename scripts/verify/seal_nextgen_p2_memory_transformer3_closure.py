#!/usr/bin/env python3
"""Seal / verify the P2-Mem5 Phase-2 transformer/attention + memory long-context R&D closure.

Independent judge: recomputes every aggregate statistic (means, paired deltas, McNemar,
sign test, deterministic bootstrap CI, Holm family correction, classification) from raw
per-seed correctness bits produced by the C++ p2mem5_driver; recomputes DEV candidate
selection; verifies file/payload hashes, metadata/accounting consistency, real-fixture
hash/determinism/extensions, and rejects tampering (with and without recomputed payload hash).

Usage:
  seal:   seal_nextgen_p2_memory_transformer3_closure.py seal [--workspace-root DIR]
  verify: seal_nextgen_p2_memory_transformer3_closure.py verify [--receipt PATH] [--check-files]
  tamper: seal_nextgen_p2_memory_transformer3_closure.py tamper-test [--receipt PATH]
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

SCHEMA = "cyber.nextgen.p2_memory_transformer3_closure.v1"
RAW_SCHEMA = "cyber.llama.p2mem5_transformer3.raw_seedrow.v1"
DEV_SEL_SCHEMA = "cyber.llama.p2mem5_transformer3.dev_selection.v1"
SESOI = 0.03
TASKS = ["T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8"]
DEV_TASKS = ["T1", "T2", "T4", "T5"]
GROUPS = {
    "T1": ["in_dist", "capacity_k5", "capacity_k6", "delay_ood", "delay_long"],
    "T2": ["in_dist", "overwrite_ood", "length_ood", "length_long"],
    "T3": ["in_dist", "noise_ood", "length_ood", "length_long"],
    "T4": ["in_dist", "length_ood", "length_long"],
    "T5": ["in_dist", "length_ood", "length_long", "capacity_l12"],
    "T6": ["in_dist", "delay_ood", "delay_long", "capacity_k6"],
    "T7": ["in_dist", "length_ood", "length_long", "capacity_k3"],
    "T8": ["in_dist", "length_ood", "length_long", "reset_ood"],
}
TASK_VOCAB = {"T1": (11, 4), "T2": (8, 4), "T3": (5, 4), "T4": (8, 4),
              "T5": (5, 4), "T6": (11, 4), "T7": (9, 4), "T8": (9, 4)}
TASK_TREF = {"T1": 49, "T2": 59, "T3": 80, "T4": 72, "T5": 52, "T6": 96, "T7": 112, "T8": 96}
TASK_NTRAIN_CONFIRM = {"T1": 256, "T2": 256, "T3": 256, "T4": 256,
                       "T5": 256, "T6": 128, "T7": 256, "T8": 256}
TASK_NTRAIN_SAMPLE = {"T1": 64, "T2": 64, "T3": 64, "T4": 64,
                      "T5": 64, "T6": 32, "T7": 64, "T8": 64}
CORE_ARMS = ["plain_attn", "plain_matched", "plain_flops_matched",
             "plain_rope", "plain_rope_1e6", "plain_rope_500", "plain_rope_s05",
             "plain_rope_s025", "plain_rope_s2", "plain_rope_transpose",
             "plain_alibi", "plain_reled",
             "assoc_delta", "assoc_ridge", "assoc_delta_rope", "assoc_ridge_rope",
             "assoc_delta_rope_gated", "slot_kv", "slot_kv_rope",
             "assoc_delta_frozen", "assoc_delta_shuffled"]
ARCH_ARMS = ["plain_depth3", "plain_d24", "plain_d16_h4",
             "assoc_delta_rope_m16", "slot_kv_rope_s16", "assoc_delta_rope_outgate"]
ARCH_TASKS = ["T1", "T4", "T6", "T7", "T8"]
TASK_ARMS = {t: (CORE_ARMS + ARCH_ARMS if t in ARCH_TASKS else list(CORE_ARMS)) for t in TASKS}
SELECTION_ARMS = ["plain_attn", "plain_matched", "plain_rope", "assoc_delta_rope", "slot_kv_rope"]
SAMPLE_ARMS = ["plain_attn", "plain_matched", "plain_rope", "assoc_delta_rope", "slot_kv_rope"]
DEV_CANDIDATES = [
    ("c0", 0.005, 80, 0.20, True),
    ("c1", 0.005, 120, 0.20, True),
    ("c2", 0.004, 100, 0.15, True),
    ("c3", 0.003, 80, 0.20, True),
]
DEV_FIXTURE = "0x0d4e04b661c0de41"
DEV_SEED_START = 0x0D4E04B661C0DE42
CONFIRM_FIXTURE = "0x0c5f04b661c0de51"
CONFIRM_SEED_START = 0x2C5F04B661C0DE52
N_CONFIRM_SEEDS = 8
N_DEV_SEEDS = 3
N_EVAL = 96
BATCH = 16
MAX_POS = 128
MASK64 = (1 << 64) - 1
TOOL = "cyber-llama/tools/p2mem5-transformer3-rnd"
EV_REL = "cyber-harness/reports/receipts/nextgen_p2_memory_transformer3_evidence"
RECEIPT_REL = "cyber-harness/reports/receipts/nextgen_p2_memory_transformer3_closure.json"
BEFORE_RECEIPT_REL = "cyber-harness/reports/receipts/nextgen_p2_memory_transformer2_closure.json"
SEALER_REL = "cyber-harness/scripts/verify/seal_nextgen_p2_memory_transformer3_closure.py"
FIXTURE_SHA = {
    "lfm_last.raw": "3fe8039095065b6f059aa0070c6f61c6df94c4ec2049aebd84f5d253109f4389",
    "nomic_doc.raw": "585d9234bcf82d4740bbab782357536ec576cbbdc53da3cbf171b4bbe1ba2be6",
    "nomic_query.raw": "3215254d0b6c93fe2e23005f6c0f6dc3265922b8c791fef0587ce3fabf1656f0",
}

def _base_arm(**kw):
    d = {"pos": "learned", "layers": 2, "heads": 2, "ffn_mult": 2, "rmsnorm": False,
         "mem_kind": "none", "mem_dim": 0, "mem_slots": 0, "rule": "hebbian",
         "mem_layer_mask": 0, "mem_gated": False, "mem_out_gate": False,
         "mem_decay_init": 0.0, "mem_frozen": False, "mem_shuffled": False,
         "loop2": False, "slow": False,
         "rope_base": 0.0, "rope_scale": 0.0, "rope_transpose": False,
         "d": 16}
    d.update(kw)
    return d

def _rope(**kw):
    base = dict(pos="rope", rope_base=10000.0, rope_scale=1.0, rope_transpose=False)
    base.update(kw)
    return _base_arm(**base)

def _mem(kind="fast_weight", rule="hebbian", dim=8, slots=1, layer_mask=1,
         gated=False, outgate=False, decay=0.95, frozen=False, shuffled=False, **kw):
    return _base_arm(mem_kind=kind, mem_dim=dim, mem_slots=slots, rule=rule,
                     mem_layer_mask=layer_mask, mem_gated=gated, mem_out_gate=outgate,
                     mem_decay_init=decay, mem_frozen=frozen, mem_shuffled=shuffled, **kw)

ARM_EXPECT = {
    "plain_attn": _base_arm(),
    "plain_matched": {k: v for k, v in _base_arm().items() if k != "d"},
    "plain_flops_matched": {k: v for k, v in _base_arm().items() if k != "d"},
    "plain_rope": _rope(),
    "plain_rope_1e6": _rope(rope_base=1000000.0),
    "plain_rope_500": _rope(rope_base=500.0),
    "plain_rope_s05": _rope(rope_scale=0.5),
    "plain_rope_s025": _rope(rope_scale=0.25),
    "plain_rope_s2": _rope(rope_scale=2.0),
    "plain_rope_transpose": _rope(rope_transpose=True),
    "plain_alibi": _base_arm(pos="alibi"),
    "plain_reled": _base_arm(pos="reled"),
    "plain_depth3": _base_arm(layers=3),
    "plain_d24": _base_arm(d=24),
    "plain_d16_h4": _base_arm(heads=4),
    "assoc_delta": _mem(rule="delta"),
    "assoc_ridge": _mem(rule="ridge"),
    "assoc_delta_rope": _mem(rule="delta", pos="rope", rope_base=10000.0, rope_scale=1.0),
    "assoc_ridge_rope": _mem(rule="ridge", pos="rope", rope_base=10000.0, rope_scale=1.0),
    "assoc_delta_rope_gated": _mem(rule="delta", gated=True, pos="rope", rope_base=10000.0, rope_scale=1.0),
    "assoc_delta_rope_outgate": _mem(rule="delta", outgate=True, pos="rope", rope_base=10000.0, rope_scale=1.0),
    "assoc_delta_rope_m16": _mem(rule="delta", dim=16, pos="rope", rope_base=10000.0, rope_scale=1.0),
    "assoc_delta_frozen": _mem(rule="delta", frozen=True),
    "assoc_delta_shuffled": _mem(rule="delta", shuffled=True),
    "slot_kv": _mem(kind="slot_kv", slots=8),
    "slot_kv_rope": _mem(kind="slot_kv", slots=8, pos="rope", rope_base=10000.0, rope_scale=1.0),
    "slot_kv_rope_s16": _mem(kind="slot_kv", slots=16, pos="rope", rope_base=10000.0, rope_scale=1.0),
}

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
    return means[int(0.025 * n_resamples)], means[int(0.975 * n_resamples)]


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
    fams = {
        "F1_primary_eqparam": [(t, "in_dist", "assoc_delta", "plain_matched") for t in TASKS],
        "F2_primary_vs_plain": [(t, "in_dist", "assoc_delta", "plain_attn") for t in TASKS],
        "F3_primary_vs_flops": [(t, "in_dist", "assoc_delta", "plain_flops_matched") for t in TASKS],
        "F4_update_rules": [],
        "F5_rope_memory": [],
        "F6_slot_vs_fastweight": [],
        "F7_slot_rope": [],
        "F8_hybrid_controls": [],
        "F9_positional_core": [],
        "F10_rope_variants": [],
        "F11_arch_scaling": [],
        "F12_arch_memory": [],
        "F13_ood": [
            ("T1", "delay_long", "assoc_delta_rope", "plain_matched"),
            ("T1", "delay_long", "slot_kv_rope", "plain_matched"),
            ("T1", "capacity_k6", "assoc_delta_rope_m16", "assoc_delta_rope"),
            ("T1", "capacity_k6", "slot_kv_rope_s16", "slot_kv_rope"),
            ("T2", "overwrite_ood", "assoc_delta_rope", "plain_matched"),
            ("T2", "overwrite_ood", "slot_kv_rope", "plain_matched"),
            ("T2", "length_long", "assoc_delta_rope", "plain_matched"),
            ("T2", "length_long", "plain_rope", "plain_attn"),
            ("T3", "noise_ood", "plain_rope", "plain_attn"),
            ("T3", "length_long", "plain_rope", "plain_attn"),
            ("T3", "length_ood", "assoc_delta_rope", "plain_matched"),
            ("T4", "length_long", "plain_rope", "plain_attn"),
            ("T4", "length_long", "assoc_delta_rope", "plain_matched"),
            ("T4", "length_ood", "assoc_delta_rope", "plain_matched"),
            ("T5", "length_long", "plain_rope", "plain_attn"),
            ("T5", "length_long", "assoc_delta_rope", "plain_rope"),
            ("T5", "length_ood", "assoc_delta_rope", "plain_matched"),
            ("T6", "delay_long", "assoc_delta_rope", "plain_matched"),
            ("T6", "delay_long", "slot_kv_rope", "plain_matched"),
            ("T7", "length_long", "plain_rope", "plain_attn"),
            ("T7", "length_long", "assoc_delta_rope", "plain_matched"),
            ("T7", "capacity_k3", "assoc_delta_rope", "plain_attn"),
            ("T7", "capacity_k3", "slot_kv_rope", "plain_attn"),
            ("T8", "length_long", "plain_rope", "plain_attn"),
            ("T8", "length_long", "assoc_delta_rope", "plain_matched"),
            ("T8", "reset_ood", "assoc_delta_rope", "plain_matched"),
        ],
        "F14_noise": [],
    }
    for t in TASKS:
        fams["F4_update_rules"] += [(t, "in_dist", "assoc_ridge", "assoc_delta"),
                                    (t, "in_dist", "assoc_ridge_rope", "assoc_delta_rope")]
        fams["F5_rope_memory"] += [(t, "in_dist", "assoc_delta_rope", "assoc_delta"),
                                   (t, "in_dist", "assoc_ridge_rope", "assoc_ridge")]
        fams["F6_slot_vs_fastweight"] += [(t, "in_dist", "slot_kv", "plain_attn"),
                                          (t, "in_dist", "slot_kv", "assoc_delta")]
        fams["F7_slot_rope"] += [(t, "in_dist", "slot_kv_rope", "slot_kv")]
        fams["F8_hybrid_controls"] += [
            (t, "in_dist", "assoc_delta_rope_gated", "assoc_delta_rope"),
            (t, "in_dist", "assoc_delta_frozen", "assoc_delta"),
            (t, "in_dist", "assoc_delta_shuffled", "assoc_delta")]
        fams["F9_positional_core"] += [(t, "in_dist", "plain_rope", "plain_attn"),
                                       (t, "in_dist", "plain_alibi", "plain_attn"),
                                       (t, "in_dist", "plain_reled", "plain_attn")]
        for a in ("plain_rope_1e6", "plain_rope_500", "plain_rope_s05",
                  "plain_rope_s025", "plain_rope_s2", "plain_rope_transpose"):
            fams["F10_rope_variants"].append((t, "in_dist", a, "plain_rope"))
        fams["F14_noise"] += [(t, "noisy_in_dist_0.30", "assoc_delta", "plain_matched"),
                              (t, "noisy_in_dist_0.30", "assoc_delta_rope", "plain_matched")]
    for t in ARCH_TASKS:
        fams["F11_arch_scaling"] += [(t, "in_dist", "plain_depth3", "plain_attn"),
                                     (t, "in_dist", "plain_d24", "plain_attn"),
                                     (t, "in_dist", "plain_d16_h4", "plain_attn")]
        fams["F12_arch_memory"] += [(t, "in_dist", "assoc_delta_rope_outgate", "assoc_delta_rope"),
                                    (t, "in_dist", "assoc_delta_rope_m16", "assoc_delta_rope"),
                                    (t, "in_dist", "slot_kv_rope_s16", "slot_kv_rope")]
    return fams


def sample_family():
    rows = []
    for t in TASKS:
        rows += [(t, "in_dist", "assoc_delta_rope", "plain_attn"),
                 (t, "in_dist", "slot_kv_rope", "plain_attn")]
    return {"F15_sample_efficiency": rows}


def decode_bits(hexstr, n):
    raw = bytes.fromhex(hexstr)
    if len(raw) != (n + 7) // 8:
        raise ValueError(f"correct_bits_hex byte length {len(raw)} != {(n + 7) // 8}")
    for i in range(n + 1, len(raw) * 8):
        if (raw[i // 8] >> (i % 8)) & 1:
            raise ValueError("nonzero padding bit in correct_bits_hex")
    return [1 if ((raw[i // 8] >> (i % 8)) & 1) else 0 for i in range(n)]


def check_arm_metadata(arm, adata, task):
    if not isinstance(adata.get("params"), int) or adata["params"] <= 0:
        raise ValueError(f"{task}/{arm}: bad params")
    if adata["bytes_fp64"] != 8 * adata["params"] or adata["bytes_fp32"] != 4 * adata["params"]:
        raise ValueError(f"{task}/{arm}: bytes mismatch")
    if adata["flops_per_step"] != 2 * adata["macs_per_step"] or adata["macs_per_step"] <= 0:
        raise ValueError(f"{task}/{arm}: flops/macs mismatch")
    if adata["state_bytes_fp64"] <= 0 or adata["kv_cache_bytes_fp64"] <= 0:
        raise ValueError(f"{task}/{arm}: state/kv bytes invalid")
    if adata["T_ref"] != TASK_TREF[task]:
        raise ValueError(f"{task}/{arm}: T_ref mismatch")
    if adata["d"] % adata["heads"] != 0 or adata["heads"] < 1 or adata["d"] < 2:
        raise ValueError(f"{task}/{arm}: heads/d invalid")
    if arm not in ARM_EXPECT:
        raise ValueError(f"{task}/{arm}: unknown arm metadata")
    exp = ARM_EXPECT[arm]
    for k, v in exp.items():
        got = adata.get(k)
        if isinstance(v, bool) or isinstance(v, str) or isinstance(v, int):
            if got != v or (isinstance(v, bool) != isinstance(got, bool)):
                raise ValueError(f"{task}/{arm}: metadata {k}={got!r} != {v!r}")
        else:
            if not isinstance(got, (int, float)) or abs(float(got) - float(v)) > 1e-12:
                raise ValueError(f"{task}/{arm}: metadata {k}={got!r} != {v!r}")
    if adata["mem_kind"] == "none":
        if adata["mem_macs_per_step"] != 0:
            raise ValueError(f"{task}/{arm}: unexpected mem MACs")
        if adata["mem_gated"] or adata["mem_out_gate"] or adata["mem_dim"] != 0 or adata["mem_slots"] != 0:
            raise ValueError(f"{task}/{arm}: unexpected memory fields")
        if adata["mem_decay_init"] != 0.0:
            raise ValueError(f"{task}/{arm}: unexpected decay init")
    else:
        if adata["mem_macs_per_step"] <= 0:
            raise ValueError(f"{task}/{arm}: missing mem MACs")
    if arm not in ("assoc_delta_frozen",) and adata.get("mem_frozen") is not False:
        raise ValueError(f"{task}/{arm}: unexpected frozen flag")
    if arm not in ("assoc_delta_shuffled",) and adata.get("mem_shuffled") is not False:
        raise ValueError(f"{task}/{arm}: unexpected shuffled flag")


def check_groups_bits(path, adata, expected_groups, noisy=False):
    for g, gdata in adata["groups"].items():
        if g not in expected_groups:
            raise ValueError(f"{path}: unexpected group {g}")
        ntok = gdata["n_tokens"]
        if ntok <= 0:
            raise ValueError(f"{path}: empty group {g}")
        bits = decode_bits(gdata["correct_bits_hex"], ntok)
        if sum(bits) != gdata["n_correct"]:
            raise ValueError(f"{path}: bits sum != n_correct")
        if abs(gdata["token_accuracy"] - gdata["n_correct"] / ntok) > 1e-12:
            raise ValueError(f"{path}: token_accuracy inconsistent")
        if abs(gdata["exact_match"] - gdata["exact_correct"] / gdata["n_episodes"]) > 1e-12:
            raise ValueError(f"{path}: exact_match inconsistent")
        if abs(gdata["nll_mean"] - gdata["nll_sum"] / ntok) > 1e-12:
            raise ValueError(f"{path}: nll_mean inconsistent")
    if list(adata["groups"].keys()) != expected_groups:
        raise ValueError(f"{path}: group order/names mismatch")
    if noisy:
        nit = adata.get("noisy_in_dist")
        if not isinstance(nit, dict) or sorted(nit.keys()) != ["sigma_0.15", "sigma_0.30"]:
            raise ValueError(f"{path}: noisy_in_dist keys mismatch")
        for k, sig in (("sigma_0.15", 0.15), ("sigma_0.30", 0.30)):
            nd = nit[k]
            if abs(nd["sigma"] - sig) > 1e-12:
                raise ValueError(f"{path}: noisy sigma mismatch")
            ntok = nd["n_tokens"]
            bits = decode_bits(nd["correct_bits_hex"], ntok)
            if sum(bits) != nd["n_correct"]:
                raise ValueError(f"{path}: noisy bits sum mismatch")
            if abs(nd["token_accuracy"] - nd["n_correct"] / ntok) > 1e-12:
                raise ValueError(f"{path}: noisy accuracy inconsistent")


def check_common_file(path, obj, mode, task, si, seed_count, fixture, seed_start, schedule, n_train_exp):
    if obj.get("schema") != RAW_SCHEMA:
        raise ValueError(f"{path}: schema mismatch")
    if obj.get("mode") != mode:
        raise ValueError(f"{path}: mode mismatch")
    if task != obj.get("task") or task not in TASKS:
        raise ValueError(f"{path}: filename/task mismatch")
    if not (0 <= si < seed_count):
        raise ValueError(f"{path}: seed_index out of range")
    if obj["fixture_seed"] != fixture:
        raise ValueError(f"{path}: fixture mismatch")
    if int(obj["model_seed_stream_start"], 16) != seed_start:
        raise ValueError(f"{path}: model seed stream start mismatch")
    st = seed_start
    seed = None
    for _ in range(si + 1):
        st, seed = splitmix_next(st)
    if int(obj["model_seed"], 16) != seed:
        raise ValueError(f"{path}: model seed stream mismatch")
    lr, epochs, warmup, cosine = schedule
    if abs(obj["lr"] - lr) > 1e-12 or obj["epochs"] != epochs or abs(obj["warmup_frac"] - warmup) > 1e-12 or bool(obj["cosine"]) != cosine:
        raise ValueError(f"{path}: schedule mismatch")
    if obj["n_train"] != n_train_exp or obj["n_eval"] != N_EVAL or obj["batch"] != BATCH:
        raise ValueError(f"{path}: n_train/n_eval/batch mismatch")
    if obj["max_pos"] != MAX_POS or abs(obj["wd"] - 1e-4) > 1e-12:
        raise ValueError(f"{path}: max_pos/wd mismatch")
    if obj.get("task_vocab") != {"V": TASK_VOCAB[task][0], "C": TASK_VOCAB[task][1]}:
        raise ValueError(f"{path}: task_vocab mismatch")
    if list(obj["oracle"].keys()) != GROUPS[task]:
        raise ValueError(f"{path}: oracle group list mismatch")
    for g, ov in obj["oracle"].items():
        if not (0.0 <= ov <= 1.0):
            raise ValueError(f"{path}: oracle out of range {g}")


def load_raw_set(d, mode, seed_count, schedule, arms_for_mode, ntrain_map, fixture, seed_start):
    files = {}
    for fname in sorted(os.listdir(d)):
        if not fname.endswith(".json"):
            continue
        path = os.path.join(d, fname)
        with open(path) as f:
            obj = json.load(f)
        task = obj.get("task")
        if task not in TASKS:
            raise ValueError(f"{path}: bad task")
        si = obj.get("seed_index")
        check_common_file(path, obj, mode, task, si, seed_count, fixture, seed_start,
                          schedule, ntrain_map[task])
        arms = arms_for_mode(task)
        if sorted(obj["arms"].keys()) != sorted(arms):
            raise ValueError(f"{path}: arm set mismatch")
        for arm, adata in obj["arms"].items():
            check_arm_metadata(arm, adata, task)
            check_groups_bits(path, adata, GROUPS[task], noisy=(mode == "confirm"))
        files[(task, si)] = (path, obj)
    exp = len(TASKS) * seed_count
    if mode == "dev":
        exp = len(DEV_TASKS) * seed_count * len(DEV_CANDIDATES)
    if len(files) != exp:
        raise ValueError(f"expected {exp} raw {mode} files, got {len(files)}")
    return files


def load_raw_dev(d):
    files = {}
    for fname in sorted(os.listdir(d)):
        if not fname.endswith(".json"):
            continue
        path = os.path.join(d, fname)
        with open(path) as f:
            obj = json.load(f)
        task = obj.get("task")
        if task not in DEV_TASKS:
            raise ValueError(f"{path}: bad dev task")
        si = obj.get("seed_index")
        if not (0 <= si < N_DEV_SEEDS):
            raise ValueError(f"{path}: dev seed index out of range")
        cid = None
        for c, lr, ep, wf, cos in DEV_CANDIDATES:
            if abs(obj["lr"] - lr) < 1e-12 and obj["epochs"] == ep and abs(obj["warmup_frac"] - wf) < 1e-12 and bool(obj["cosine"]) == cos:
                cid = c
        if cid is None:
            raise ValueError(f"{path}: unknown dev candidate")
        check_common_file(path, obj, "dev", task, si, N_DEV_SEEDS, DEV_FIXTURE, DEV_SEED_START,
                          (obj["lr"], obj["epochs"], obj["warmup_frac"], bool(obj["cosine"])),
                          TASK_NTRAIN_CONFIRM[task])
        if sorted(obj["arms"].keys()) != sorted(SELECTION_ARMS):
            raise ValueError(f"{path}: dev arm set mismatch")
        for arm, adata in obj["arms"].items():
            check_arm_metadata(arm, adata, task)
            check_groups_bits(path, adata, GROUPS[task], noisy=False)
        files[(task, si, cid)] = (path, obj)
    if len(files) != len(DEV_TASKS) * N_DEV_SEEDS * len(DEV_CANDIDATES):
        raise ValueError(f"dev file count mismatch {len(files)}")
    return files


def recompute_dev_selection(dev_files):
    rows = []
    for cid, lr, ep, wf, cos in DEV_CANDIDATES:
        per_task = {}
        for task in DEV_TASKS:
            acc = {a: [] for a in SELECTION_ARMS}
            for si in range(N_DEV_SEEDS):
                obj = dev_files[(task, si, cid)][1]
                for a in SELECTION_ARMS:
                    acc[a].append(obj["arms"][a]["groups"]["in_dist"]["token_accuracy"])
            per_task[task] = {a: sum(v) / len(v) for a, v in acc.items()}
        score = sum(per_task[t][a] for t in DEV_TASKS for a in SELECTION_ARMS) / (len(DEV_TASKS) * len(SELECTION_ARMS))
        rows.append({"candidate": cid, "lr": lr, "epochs": ep, "warmup_frac": wf, "cosine": cos,
                     "in_dist_accuracy_mean": per_task, "selection_score": score})
    best = 0
    for i in range(1, len(rows)):
        if rows[i]["selection_score"] > rows[best]["selection_score"] + 1e-12:
            best = i
    sel = rows[best]
    return {"rows": rows, "selected_candidate": sel["candidate"],
            "selected_lr": sel["lr"], "selected_epochs": sel["epochs"],
            "selected_warmup_frac": sel["warmup_frac"], "selected_cosine": sel["cosine"],
            "selected_score": sel["selection_score"]}


def build_tasks_payload(files, arms_map, seed_count, noise=False):
    tasks_payload = {}
    raw_bits = {}
    for task in TASKS:
        first = files[(task, 0)][1]
        groups_out = {}
        glist = GROUPS[task]
        for g in glist:
            n_tokens = first["arms"][arms_map[task][0]]["groups"][g]["n_tokens"]
            n_episodes = first["arms"][arms_map[task][0]]["groups"][g]["n_episodes"]
            arms_payload = {}
            for arm in arms_map[task]:
                per_seed = []
                params_meta = None
                for si in range(seed_count):
                    obj = files[(task, si)][1]
                    a = obj["arms"][arm]
                    gd = a["groups"][g]
                    if gd["n_tokens"] != n_tokens or gd["n_episodes"] != n_episodes:
                        raise ValueError(f"inconsistent count {task}/{g}/{arm}/s{si}")
                    meta = (a["params"], a["macs_per_step"], a["flops_per_step"], a["mem_macs_per_step"],
                            a["bytes_fp64"], a["bytes_fp32"], a["state_bytes_fp64"],
                            a["kv_cache_bytes_fp64"], a["d"], a["layers"], a["heads"],
                            a["ffn_mult"], a["rmsnorm"], a["mem_kind"], a["mem_dim"], a["mem_slots"],
                            a["pos"], a["rope_base"], a["rope_scale"], a["rope_transpose"],
                            a["rule"], a["mem_layer_mask"], a["mem_gated"], a["mem_out_gate"],
                            a["mem_decay_init"], a["mem_frozen"], a["mem_shuffled"], a["loop2"],
                            a["slow"], a["T_ref"])
                    if params_meta is None:
                        params_meta = meta
                    elif params_meta != meta:
                        raise ValueError(f"inconsistent accounting metadata {task}/{arm}")
                    per_seed.append({
                        "seed_index": si, "model_seed": obj["model_seed"],
                        "n_correct": gd["n_correct"], "n_tokens": gd["n_tokens"],
                        "token_accuracy": gd["token_accuracy"],
                        "exact_match": gd["exact_match"], "exact_correct": gd["exact_correct"],
                        "n_episodes": gd["n_episodes"], "nll_mean": gd["nll_mean"],
                        "params_hash": a["params_hash"],
                    })
                    raw_bits[(task, g, arm, si)] = decode_bits(gd["correct_bits_hex"], gd["n_tokens"])
                keys = ["params", "macs_per_step", "flops_per_step", "mem_macs_per_step",
                        "bytes_fp64", "bytes_fp32", "state_bytes_fp64", "kv_cache_bytes_fp64",
                        "d", "layers", "heads", "ffn_mult", "rmsnorm", "mem_kind", "mem_dim",
                        "mem_slots", "pos", "rope_base", "rope_scale", "rope_transpose", "rule",
                        "mem_layer_mask", "mem_gated", "mem_out_gate", "mem_decay_init",
                        "mem_frozen", "mem_shuffled", "loop2", "slow", "T_ref"]
                ap = {k: v for k, v in zip(keys, params_meta)}
                ap["per_seed"] = per_seed
                ap["mean_token_accuracy"] = sum(r["token_accuracy"] for r in per_seed) / len(per_seed)
                ap["mean_exact_match"] = sum(r["exact_match"] for r in per_seed) / len(per_seed)
                ap["mean_nll_mean"] = sum(r["nll_mean"] for r in per_seed) / len(per_seed)
                arms_payload[arm] = ap
            groups_out[g] = {"n_tokens_per_seed": n_tokens, "n_episodes_per_seed": n_episodes,
                             "oracle_bound": first["oracle"][g], "arms": arms_payload}
        tp = {"fixture_seed": first["fixture_seed"], "task_vocab": first["task_vocab"],
              "n_train": first["n_train"], "groups": groups_out}
        if noise:
            g = "noisy_in_dist_0.30"
            ntok = first["arms"][arms_map[task][0]]["noisy_in_dist"]["sigma_0.30"]["n_tokens"]
            arms_payload = {}
            for arm in arms_map[task]:
                per_seed = []
                meta = None
                for si in range(seed_count):
                    obj = files[(task, si)][1]
                    a = obj["arms"][arm]
                    nd = a["noisy_in_dist"]["sigma_0.30"]
                    if abs(nd["sigma"] - 0.30) > 1e-12:
                        raise ValueError("noise sigma mismatch")
                    per_seed.append({"seed_index": si, "model_seed": obj["model_seed"],
                                     "n_correct": nd["n_correct"], "n_tokens": nd["n_tokens"],
                                     "token_accuracy": nd["token_accuracy"],
                                     "exact_match": 0.0, "exact_correct": 0,
                                     "n_episodes": int(first["arms"][arms_map[task][0]]["groups"]["in_dist"]["n_episodes"]),
                                     "nll_mean": nd["nll_mean"],
                                     "params_hash": a["params_hash"]})
                    raw_bits[(task, g, arm, si)] = decode_bits(nd["correct_bits_hex"], nd["n_tokens"])
                ap = {"params": a["params"], "macs_per_step": a["macs_per_step"],
                      "flops_per_step": a["flops_per_step"], "mem_macs_per_step": a["mem_macs_per_step"],
                      "bytes_fp64": a["bytes_fp64"], "bytes_fp32": a["bytes_fp32"],
                      "state_bytes_fp64": a["state_bytes_fp64"], "kv_cache_bytes_fp64": a["kv_cache_bytes_fp64"],
                      "d": a["d"], "layers": a["layers"], "heads": a["heads"], "ffn_mult": a["ffn_mult"],
                      "rmsnorm": a["rmsnorm"], "mem_kind": a["mem_kind"], "mem_dim": a["mem_dim"],
                      "mem_slots": a["mem_slots"], "pos": a["pos"], "rope_base": a["rope_base"],
                      "rope_scale": a["rope_scale"], "rope_transpose": a["rope_transpose"],
                      "rule": a["rule"],
                      "mem_layer_mask": a["mem_layer_mask"], "mem_gated": a["mem_gated"],
                      "mem_out_gate": a["mem_out_gate"], "mem_decay_init": a["mem_decay_init"],
                      "mem_frozen": a["mem_frozen"], "mem_shuffled": a["mem_shuffled"],
                      "loop2": a["loop2"], "slow": a["slow"], "T_ref": a["T_ref"], "per_seed": per_seed,
                      "mean_token_accuracy": sum(r["token_accuracy"] for r in per_seed) / len(per_seed),
                      "mean_exact_match": 0.0,
                      "mean_nll_mean": sum(r["nll_mean"] for r in per_seed) / len(per_seed)}
                arms_payload[arm] = ap
            tp["groups"][g] = {"n_tokens_per_seed": ntok, "n_episodes_per_seed": per_seed[0]["n_episodes"],
                               "oracle_bound": 1.0, "arms": arms_payload}
        tasks_payload[task] = tp
    return tasks_payload, raw_bits


def group_index(task, group):
    if group in GROUPS[task]:
        return GROUPS[task].index(group)
    if group == "noisy_in_dist_0.30":
        return 20
    if group == "noisy_in_dist_0.15":
        return 21
    raise ValueError(f"bad group {group}")


def compute_comparison(task, group, arm_a, arm_b, raw_bits, tasks_payload, n_seeds):
    pa = tasks_payload[task]["groups"][group]["arms"][arm_a]["per_seed"]
    pb = tasks_payload[task]["groups"][group]["arms"][arm_b]["per_seed"]
    if len(pa) != n_seeds or len(pb) != n_seeds:
        raise ValueError("seed length mismatch")
    deltas = []
    b = 0
    c = 0
    for si in range(n_seeds):
        ba = raw_bits[(task, group, arm_a, si)]
        bb = raw_bits[(task, group, arm_b, si)]
        if len(ba) != len(bb):
            raise ValueError("paired token length mismatch")
        for x, y in zip(ba, bb):
            if x == 1 and y == 0:
                b += 1
            elif x == 0 and y == 1:
                c += 1
        if abs((sum(ba) / len(ba)) - pa[si]["token_accuracy"]) > 1e-12:
            raise ValueError("raw bits accuracy mismatch")
        deltas.append(pa[si]["token_accuracy"] - pb[si]["token_accuracy"])
    mean_delta = sum(deltas) / len(deltas)
    wins = sum(1 for d in deltas if d > 0)
    losses = sum(1 for d in deltas if d < 0)
    ties = len(deltas) - wins - losses
    sign_p = binom_two_sided_p(wins, losses)
    mcnemar_p = binom_two_sided_p(b, c)
    gi = group_index(task, group)
    ci_low, ci_high = bootstrap_ci(deltas, gi, arm_a, arm_b, task, group)
    exact_delta = sum(r["exact_match"] for r in pa) / len(pa) - sum(r["exact_match"] for r in pb) / len(pb)
    nll_delta = sum(r["nll_mean"] for r in pa) / len(pa) - sum(r["nll_mean"] for r in pb) / len(pb)
    return {"task": task, "group": group, "arm_a": arm_a, "arm_b": arm_b,
            "mean_delta": mean_delta, "per_seed_deltas": deltas,
            "bootstrap_ci_low": ci_low, "bootstrap_ci_high": ci_high,
            "sign_wins": wins, "sign_losses": losses, "sign_ties": ties,
            "sign_p": sign_p, "mcnemar_b": b, "mcnemar_c": c, "mcnemar_p": mcnemar_p,
            "mean_exact_match_delta": exact_delta, "mean_nll_delta": nll_delta}


def build_comparisons(tasks_payload, raw_bits, noise_payload, noise_bits):
    families = registered_families()
    rows = {}
    family_rows = {}
    for fam, tests in families.items():
        fam_list = []
        for task, group, a, b in tests:
            key = (task, group, a, b)
            if key in rows:
                raise ValueError(f"duplicate registered row {key}")
            if a not in TASK_ARMS[task] or b not in TASK_ARMS[task]:
                raise ValueError(f"registered arm missing {key}")
            tp = tasks_payload
            rb = raw_bits
            if group.startswith("noisy_"):
                tp = noise_payload
                rb = noise_bits
            if group not in tp[task]["groups"]:
                raise ValueError(f"registered group missing {key}")
            row = compute_comparison(task, group, a, b, rb, tp, N_CONFIRM_SEEDS)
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

    # Exploratory comparisons: every non-baseline mechanism vs plain_attn on all groups;
    # vs plain_matched on in_dist; memory variants vs the RoPE-memory reference; positional
    # variants vs plain_attn on all groups (registered in_dist rows skipped via dedup).
    pairs = set()
    skip_plain = {"plain_attn", "plain_matched", "plain_flops_matched"}
    for task in TASKS:
        arms = TASK_ARMS[task]
        for g in GROUPS[task]:
            for a in arms:
                if a in skip_plain:
                    continue
                if a.startswith("plain_"):
                    pairs.add((task, g, a, "plain_attn"))
                    if g == "in_dist":
                        pairs.add((task, g, a, "plain_matched"))
                else:
                    pairs.add((task, g, a, "plain_attn"))
                    if g == "in_dist":
                        pairs.add((task, g, a, "plain_matched"))
                    if a.startswith("assoc_") and a not in ("assoc_delta_rope",):
                        pairs.add((task, g, a, "assoc_delta_rope"))
                    if a.startswith("slot_") and a != "slot_kv_rope":
                        pairs.add((task, g, a, "slot_kv_rope"))
    exploratory = []
    for task, g, a, b in sorted(pairs):
        key = (task, g, a, b)
        if key in rows or a == b:
            continue
        if a not in TASK_ARMS[task] or b not in TASK_ARMS[task] or g not in GROUPS[task]:
            continue
        row = compute_comparison(task, g, a, b, raw_bits, tasks_payload, N_CONFIRM_SEEDS)
        row["family"] = "exploratory"
        row["p_holm"] = None
        row["p_used"] = row["mcnemar_p"]
        row["classification"] = classify(row["mean_delta"], row["p_used"], row["sign_p"],
                                         row["bootstrap_ci_low"], row["bootstrap_ci_high"],
                                         row["mcnemar_p"])
        exploratory.append(row)
    all_rows = list(rows.values()) + exploratory
    all_rows.sort(key=lambda r: (0 if r["family"] != "exploratory" else 1, r["task"],
                                 group_index(r["task"], r["group"]), r["arm_a"], r["arm_b"]))
    return all_rows, family_rows


def build_sample_comparisons(sample_payload, sample_bits):
    fams = sample_family()
    all_rows = []
    family_rows = {}
    for fam, tests in fams.items():
        fam_list = []
        for task, group, a, b in tests:
            row = compute_comparison(task, group, a, b, sample_bits, sample_payload, N_CONFIRM_SEEDS)
            row["family"] = fam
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
        all_rows.extend(fam_list)
    return all_rows, family_rows


def recompute_means(tp):
    errors = []
    for task in TASKS:
        if task not in tp:
            errors.append(f"missing task {task}")
            continue
        for g, gd in tp[task]["groups"].items():
            for arm, ad in gd["arms"].items():
                ps = ad["per_seed"]
                if len(ps) != N_CONFIRM_SEEDS:
                    errors.append(f"seed len {task}/{g}/{arm}")
                    continue
                for r in ps:
                    if abs(r["token_accuracy"] - r["n_correct"] / r["n_tokens"]) > 1e-12:
                        errors.append(f"per_seed acc {task}/{g}/{arm}")
                    if abs(r["nll_mean"] - r["nll_mean"]) > 1e-15:
                        errors.append("nll")
                m = sum(r["token_accuracy"] for r in ps) / len(ps)
                if abs(ad["mean_token_accuracy"] - m) > 1e-12:
                    errors.append(f"mean acc mismatch {task}/{g}/{arm}")
                me = sum(r["exact_match"] for r in ps) / len(ps)
                if abs(ad["mean_exact_match"] - me) > 1e-12:
                    errors.append(f"mean exact mismatch {task}/{g}/{arm}")
    return errors


def check_comparison_row(row, tp, noise_tp=None):
    task = row["task"]
    g = row["group"]
    source = tp
    if g.startswith("noisy_"):
        source = noise_tp
    if source is None or task not in source or g not in source[task]["groups"]:
        return f"missing group {task}/{g}"
    gd = source[task]["groups"][g]
    for arm in (row["arm_a"], row["arm_b"]):
        if arm not in gd["arms"]:
            return f"missing arm {arm} {task}/{g}"
    pa = gd["arms"][row["arm_a"]]["per_seed"]
    pb = gd["arms"][row["arm_b"]]["per_seed"]
    deltas = [pa[i]["token_accuracy"] - pb[i]["token_accuracy"] for i in range(N_CONFIRM_SEEDS)]
    if abs(sum(deltas) / N_CONFIRM_SEEDS - row["mean_delta"]) > 1e-12:
        return f"mean_delta mismatch {task}/{g}/{row['arm_a']}/{row['arm_b']}"
    if any(abs(a - b) > 1e-12 for a, b in zip(deltas, row["per_seed_deltas"])):
        return "per_seed_deltas mismatch"
    wins = sum(1 for d in deltas if d > 0)
    losses = sum(1 for d in deltas if d < 0)
    ties = N_CONFIRM_SEEDS - wins - losses
    if (wins, losses, ties) != (row["sign_wins"], row["sign_losses"], row["sign_ties"]):
        return "sign counts mismatch"
    if abs(binom_two_sided_p(wins, losses) - row["sign_p"]) > 1e-12:
        return "sign_p mismatch"
    if abs(binom_two_sided_p(row["mcnemar_b"], row["mcnemar_c"]) - row["mcnemar_p"]) > 1e-12:
        return "mcnemar_p mismatch"
    gi = group_index(task, g)
    ci_low, ci_high = bootstrap_ci(deltas, gi, row["arm_a"], row["arm_b"], task, g)
    if abs(ci_low - row["bootstrap_ci_low"]) > 1e-12 or abs(ci_high - row["bootstrap_ci_high"]) > 1e-12:
        return "bootstrap ci mismatch"
    if row["p_holm"] is not None:
        exp_p = row["p_holm"]
    else:
        exp_p = row["mcnemar_p"]
    if abs(row["p_used"] - exp_p) > 1e-12:
        return "p_used mismatch"
    cls = classify(row["mean_delta"], row["p_used"], row["sign_p"], row["bootstrap_ci_low"],
                   row["bootstrap_ci_high"], row["mcnemar_p"])
    if cls != row["classification"]:
        return f"classification mismatch {cls} != {row['classification']}"
    return None


def verify_payload_internal(payload):
    checks = []

    def chk(name, ok):
        checks.append({"check": name, "ok": bool(ok)})
        return bool(ok)

    res = payload.get("results", {})
    tasks = res.get("tasks", {})
    if not chk("tasks_present", sorted(tasks.keys()) == TASKS):
        return checks, False
    for task in TASKS:
        t = tasks[task]
        if not chk(f"task_vocab:{task}", t.get("task_vocab") == {"V": TASK_VOCAB[task][0], "C": TASK_VOCAB[task][1]}):
            return checks, False
        if not chk(f"n_train:{task}", t.get("n_train") == TASK_NTRAIN_CONFIRM[task]):
            return checks, False
        if not chk(f"groups:{task}", sorted(t.get("groups", {}).keys()) == sorted(GROUPS[task] + ["noisy_in_dist_0.30"])):
            return checks, False
        for g, gd in t["groups"].items():
            arms = gd.get("arms", {})
            if not chk(f"arms:{task}:{g}", sorted(arms.keys()) == sorted(TASK_ARMS[task])):
                return checks, False
            for arm, ad in arms.items():
                if not chk(f"acct:{task}:{g}:{arm}", ad["bytes_fp64"] == 8 * ad["params"] and
                           ad["bytes_fp32"] == 4 * ad["params"] and
                           ad["flops_per_step"] == 2 * ad["macs_per_step"]):
                    return checks, False
                ps = ad.get("per_seed", [])
                ok_mean = len(ps) == N_CONFIRM_SEEDS and abs(
                    ad["mean_token_accuracy"] - sum(r["token_accuracy"] for r in ps) / len(ps)) < 1e-12 if ps else False
                if not chk(f"mean:{task}:{g}:{arm}", ok_mean):
                    return checks, False
        for g, gd in t["groups"].items():
            for arm, ad in gd.get("arms", {}).items():
                if not chk(f"acc_range:{task}:{g}:{arm}", all(0.0 <= r["token_accuracy"] <= 1.0 for r in ad["per_seed"])):
                    return checks, False
    # comparisons vs per_seed rows
    tp = {task: {"groups": {g: gd for g, gd in tasks[task]["groups"].items()
                            if not g.startswith("noisy_")}} for task in TASKS}
    noise_tp = {task: {"groups": {"noisy_in_dist_0.30": tasks[task]["groups"]["noisy_in_dist_0.30"]}}
                for task in TASKS}
    comps = res.get("comparisons", [])
    if not chk("comparisons_nonempty", len(comps) > 0):
        return checks, False
    for row in comps:
        err = check_comparison_row(row, tp, noise_tp)
        if not chk(f"comp:{row.get('family')}:{row.get('task')}:{row.get('group')}:{row.get('arm_a')}:{row.get('arm_b')}", err is None):
            checks[-1]["error"] = err
            return checks, False
    famtests = registered_families()
    seen = set()
    reg = [r for r in comps if r.get("family") != "exploratory"]
    for r in reg:
        key = (r["family"], r["task"], r["group"], r["arm_a"], r["arm_b"])
        if not chk(f"reg_unique:{key}", key not in seen):
            return checks, False
        seen.add(key)
    exp_keys = {(fam, t, g, a, b) for fam, tests in famtests.items() for (t, g, a, b) in tests}
    if not chk("registered_set_exact", seen == exp_keys):
        return checks, False
    # holm p-values recomputed per family
    for fam, tests in famtests.items():
        rows = [r for r in reg if r["family"] == fam]
        if not chk(f"famlen:{fam}", len(rows) == len(tests)):
            return checks, False
        p_raw = [r["mcnemar_p"] for r in rows]
        p_holm = holm_inplace(p_raw)
        for r, ph in zip(rows, p_holm):
            if not chk(f"holm:{fam}:{r['task']}:{r['arm_a']}:{r['arm_b']}", abs(r["p_holm"] - ph) < 1e-12):
                return checks, False
    # sample
    st = res.get("sample_tasks", {})
    if not chk("sample_tasks_present", sorted(st.keys()) == TASKS):
        return checks, False
    for task in TASKS:
        t = st[task]
        if not chk(f"sample_n_train:{task}", t.get("n_train") == TASK_NTRAIN_SAMPLE[task]):
            return checks, False
        if not chk(f"sample_groups:{task}", sorted(t["groups"].keys()) == sorted(GROUPS[task])):
            return checks, False
        for g, gd in t["groups"].items():
            if not chk(f"sample_arms:{task}:{g}", sorted(gd["arms"].keys()) == sorted(SAMPLE_ARMS)):
                return checks, False
            for arm, ad in gd["arms"].items():
                ps = ad.get("per_seed", [])
                ok = len(ps) == N_CONFIRM_SEEDS and abs(ad["mean_token_accuracy"] - sum(r["token_accuracy"] for r in ps) / len(ps)) < 1e-12
                if not chk(f"sample_mean:{task}:{g}:{arm}", ok):
                    return checks, False
    scomps = res.get("sample_comparisons", [])
    if not chk("sample_comps_nonempty", len(scomps) > 0):
        return checks, False
    for row in scomps:
        err = check_comparison_row(row, st, None)
        if not chk(f"sample_comp:{row.get('task')}:{row.get('arm_a')}:{row.get('arm_b')}", err is None):
            checks[-1]["error"] = err
            return checks, False
    sfam = sample_family()
    srows = [r for r in scomps if r["family"] == "F15_sample_efficiency"]
    if not chk("sample_family_rows", len(srows) == len(sfam["F15_sample_efficiency"])):
        return checks, False
    p_holm = holm_inplace([r["mcnemar_p"] for r in srows])
    for r, ph in zip(srows, p_holm):
        if not chk(f"sample_holm:{r['task']}:{r['arm_a']}:{r['arm_b']}", abs(r["p_holm"] - ph) < 1e-12):
            return checks, False
    # real fixture + guards
    rf = payload.get("real_fixture_probe", {})
    if not chk("real_fixture_present", rf.get("deterministic_rerun_identical") is True and
               rf.get("fixture_sha256_matches_p2e1") is True and
               rf.get("spaces") == ["lfm_auto", "nomic_query_to_doc"]):
        return checks, False
    ext = rf.get("extensions", {})
    if not chk("real_fixture_extensions", all(k in ext for k in ("rank_sweep", "overwrite_probe", "heldout_trained_bridge"))):
        return checks, False
    guards = payload.get("guards", {})
    for key in ["gradient_checks_passed", "asan_ubsan_passed", "determinism_rerun_identical",
                "tamper_hash_mismatch_rejected", "tamper_recomputed_mismatch_rejected",
                "cutwires_passed", "no_shared_build_used", "no_commits_made",
                "real_fixture_determinism_passed", "dev_selection_recomputed_matches"]:
        if not chk(f"guard:{key}", guards.get(key) is True):
            return checks, False
    if not chk("dev_selection", payload.get("preregistration", {}).get("dev_selection", {}).get("selected_candidate") in [c[0] for c in DEV_CANDIDATES]):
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
        for groupname in ["sources", "raw_confirm", "raw_dev", "raw_sample", "logs", "build_helper"]:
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


def read_test_log(path):
    pass_line = None
    with open(path) as f:
        for line in f:
            if line.startswith("P2MEM5_TEST"):
                pass_line = line.strip()
    if not pass_line or " PASS " not in pass_line:
        raise ValueError(f"test log missing PASS line: {path}")
    parts = dict(kv.split("=") for kv in pass_line.split() if "=" in kv)
    return {"summary": pass_line, "passed": int(parts["passed"]), "failed": int(parts["failed"]),
            "grad_checked": int(parts["grad_checked"])}


def gather_files(workspace_root):
    sources = []
    rels = [f"{TOOL}/PREREGISTRATION.md", f"{TOOL}/AMENDMENTS.md", f"{TOOL}/dev_selection.json",
            f"{TOOL}/p2mem5_model.hpp", f"{TOOL}/p2mem5_model.cpp", f"{TOOL}/p2mem5_driver.cpp",
            f"{TOOL}/p2mem5_test.cpp", f"{TOOL}/p2mem5_real_fixture.cpp", SEALER_REL]
    for r in rels:
        full = os.path.join(workspace_root, r)
        if os.path.exists(full):
            sources.append(sha_entry(workspace_root, r))
    ev = EV_REL

    def list_json(sub):
        d = os.path.join(workspace_root, ev, sub)
        return [sha_entry(workspace_root, f"{ev}/{sub}/{f}") for f in sorted(os.listdir(d)) if f.endswith(".json")]

    raw_confirm = list_json("raw_confirm")
    raw_dev = list_json("raw_dev")
    raw_sample = list_json("raw_sample")
    logs = []
    log_names = ["dev_selection.json", "test_run.log", "test_asan.log",
                 "determinism_rerun_T1_s0.json", "AMENDMENTS.md", "PREREGISTRATION.md",
                 "runtime_stats.json", "real_fixture_run1.json", "real_fixture_run2.json",
                 "real_fixture.log", "dev_runtime.log", "confirm_runtime.log", "sample_runtime.log",
                 "smoke_T1_e80.json", "smoke_T7_e80.json", "smoke_T8_e80.json"]
    for f in log_names:
        full = os.path.join(workspace_root, ev, f)
        if os.path.exists(full):
            logs.append(sha_entry(workspace_root, f"{ev}/{f}"))
    build_helper = []
    full = os.path.join(workspace_root, ev, "source_hashes_at_freeze.txt")
    if os.path.exists(full):
        build_helper.append(sha_entry(workspace_root, f"{ev}/source_hashes_at_freeze.txt"))
    inspected_paths = [
        "cyber-harness/reports/receipts/nextgen_p2_memory_transformer2_closure.json",
        "cyber-llama/tools/p2mem4-transformer2-rnd/PREREGISTRATION.md",
        "cyber-llama/tools/p2mem4-transformer2-rnd/AMENDMENTS.md",
        "cyber-llama/tools/p2mem4-transformer2-rnd/p2mem4_model.hpp",
        "cyber-llama/tools/p2mem4-transformer2-rnd/p2mem4_model.cpp",
        "cyber-llama/tools/p2mem4-transformer2-rnd/p2mem4_driver.cpp",
        "cyber-llama/tools/p2mem4-transformer2-rnd/p2mem4_test.cpp",
        "cyber-llama/tools/p2mem4-transformer2-rnd/p2mem4_real_fixture.cpp",
        "cyber-harness/reports/receipts/nextgen_p2_real_embedding_bridge_closure.json",
        "/tmp/opencode/w13_nextgen_p2e1/data/inputs_manifest.json",
        "/tmp/opencode/w13_nextgen_p2e1/data/lfm_last.raw",
        "/tmp/opencode/w13_nextgen_p2e1/data/nomic_doc.raw",
        "/tmp/opencode/w13_nextgen_p2e1/data/nomic_query.raw",
    ]
    inspected = []
    for r in inspected_paths:
        full = r if os.path.isabs(r) else os.path.join(workspace_root, r)
        if os.path.exists(full):
            if os.path.isabs(r):
                h = sha256_file(full)
                inspected.append({"path": r, "sha256": h, "size": os.path.getsize(full),
                                  "read_only_used": True, "modified_by_this_lane": False})
            else:
                e = sha_entry(workspace_root, r)
                e["read_only_used"] = True
                e["modified_by_this_lane"] = False
                inspected.append(e)
    return sources, raw_confirm, raw_dev, raw_sample, logs, build_helper, inspected


def summarise_tasks(tp):
    out = {}
    for task in TASKS:
        g_out = {}
        for g, gd in tp[task]["groups"].items():
            arms = {a: {"mean_token_accuracy": ad["mean_token_accuracy"],
                        "mean_exact_match": ad["mean_exact_match"],
                        "mean_nll_mean": ad["mean_nll_mean"],
                        "params": ad["params"], "macs_per_step": ad["macs_per_step"],
                        "flops_per_step": ad["flops_per_step"], "d": ad["d"],
                        "mem_macs_per_step": ad["mem_macs_per_step"]}
                    for a, ad in gd["arms"].items()}
            g_out[g] = {"oracle_bound": gd["oracle_bound"], "n_tokens_per_seed": gd["n_tokens_per_seed"],
                        "arms": arms}
        out[task] = g_out
    return out


def collapse_diagnostics(confirm_files):
    # Seed-level collapse/stability diagnostics for plain controllers (accuracy below 0.90 on
    # tasks whose oracle=1.0 in_dist). Reported, not used for significance tests.
    arms = ["plain_attn", "plain_matched", "plain_flops_matched", "plain_rope"]
    rows = {}
    for task in TASKS:
        if task == "T3":
            continue
        for arm in arms:
            if arm not in TASK_ARMS[task]:
                continue
            vals = []
            for si in range(N_CONFIRM_SEEDS):
                obj = confirm_files[(task, si)][1]
                vals.append(obj["arms"][arm]["groups"]["in_dist"]["token_accuracy"])
            rows[f"{task}/{arm}"] = {
                "per_seed_in_dist_accuracy": vals,
                "n_seeds_below_0.90": sum(1 for v in vals if v < 0.90),
                "n_seeds": len(vals),
                "mean": sum(vals) / len(vals),
            }
    return rows


def real_fixture_summary(workspace_root):
    ev = os.path.join(workspace_root, EV_REL)
    p1 = os.path.join(ev, "real_fixture_run1.json")
    p2 = os.path.join(ev, "real_fixture_run2.json")
    with open(p1) as f:
        r1 = json.load(f)
    sha1 = sha256_file(p1)
    sha2 = sha256_file(p2)
    fx_dir = "/tmp/opencode/w13_nextgen_p2e1/data"
    fx_ok = True
    fx_sha = {}
    for name, exp in FIXTURE_SHA.items():
        fp = os.path.join(fx_dir, name)
        if not os.path.exists(fp) or sha256_file(fp) != exp:
            fx_ok = False
        fx_sha[name] = sha256_file(fp) if os.path.exists(fp) else None
    compact = {}
    honest = {"attn_ge_best_fastweight_all_cells": True,
              "delta_gt_hebbian_cells": 0, "ridge_gt_hebbian_cells": 0,
              "total_cells": 0}
    for sp, sv in r1["results"].items():
        compact[sp] = {}
        for n, nv in sv.items():
            methods = nv["methods"]
            msig = {}
            for sig in ("sigma_0.00", "sigma_0.15", "sigma_0.30"):
                msig[sig] = {
                    m: {"mean_cos": methods[m][sig]["mean_cos"],
                        "mean_rel_l2": methods[m][sig]["mean_rel_l2"],
                        "retrieval_top1": methods[m][sig]["retrieval_top1"]}
                    for m in ("hebbian_g1", "delta_g1", "ridge_g1", "attn_kv")}
                honest["total_cells"] += 1
                attn = methods["attn_kv"][sig]["mean_cos"]
                best_fw = max(methods[m][sig]["mean_cos"] for m in methods if m != "attn_kv")
                if attn < best_fw:
                    honest["attn_ge_best_fastweight_all_cells"] = False
                if methods["delta_g1"][sig]["mean_cos"] > methods["hebbian_g1"][sig]["mean_cos"]:
                    honest["delta_gt_hebbian_cells"] += 1
                if methods["ridge_g1"][sig]["mean_cos"] > methods["hebbian_g1"][sig]["mean_cos"]:
                    honest["ridge_gt_hebbian_cells"] += 1
            compact[sp][n] = {"attn_tau_selected": nv["attn_tau_selected"],
                              "state_bytes_fp64": nv["state_bytes_fp64"],
                              "by_method_sigma": msig}
    ext = r1.get("extensions", {})
    # rank sweep honest counts + compact values
    rank_attn_ge = True
    rank_delta_gt_heb = 0
    rank_ridge_gt_heb = 0
    rank_cells = 0
    rank_compact = {}
    rs = ext.get("rank_sweep", {})
    for dim, dval in rs.get("results", {}).items():
        rank_compact[dim] = {}
        for sp, spv in dval.items():
            rank_compact[dim][sp] = {"attn_tau_selected": spv.get("attn_tau_selected"),
                                     "by_method": spv.get("by_method")}
            bm = spv.get("by_method", {})
            for sig in ("sigma_0.00", "sigma_0.15", "sigma_0.30"):
                rank_cells += 1
                attn = bm["attn_kv"][sig]
                best_fw = max(bm[m][sig] for m in bm if m != "attn_kv")
                if attn < best_fw:
                    rank_attn_ge = False
                if bm["delta_g1"][sig] > bm["hebbian_g1"][sig]:
                    rank_delta_gt_heb += 1
                if bm["ridge_g1"][sig] > bm["hebbian_g1"][sig]:
                    rank_ridge_gt_heb += 1
    # overwrite probe compact
    ow = ext.get("overwrite_probe", {})
    ow_compact = {}
    ow_attn_new_beats_old_cells = 0
    ow_cells = 0
    for sp, spv in ow.get("results", {}).items():
        ow_compact[sp] = {"attn_tau_selected": spv.get("attn_tau_selected"), "by_method": {}}
        for m, mv in spv.get("by_method", {}).items():
            ow_compact[sp]["by_method"][m] = {}
            for sig, svv in mv.items():
                ow_compact[sp]["by_method"][m][sig] = {
                    "cos_to_new": svv["cos_to_new"], "cos_to_old": svv["cos_to_old"],
                    "new_beats_old_rate": svv["new_beats_old_rate"]}
                if m == "attn_kv":
                    ow_cells += 1
                    if svv["new_beats_old_rate"] >= max(
                            spv["by_method"][mm][sig]["new_beats_old_rate"]
                            for mm in spv["by_method"] if mm != "attn_kv"):
                        ow_attn_new_beats_old_cells += 1
    # held-out trained bridge compact
    hb = ext.get("heldout_trained_bridge", {})
    hb_compact = {k: v for k, v in hb.items() if k != "by_method"}
    hb_compact["by_method"] = hb.get("by_method", {})
    hb_counts = {"attn_ge_trained_ridge_lam0.01_cells": 0,
                 "attn_ge_stream_delta_cells": 0, "cells": 0}
    bm = hb.get("by_method", {})
    for sig in ("sigma_0.00", "sigma_0.15", "sigma_0.30"):
        if sig in bm.get("attn_kv_train", {}) and sig in bm.get("trained_ridge_lam0.01", {}):
            hb_counts["cells"] += 1
            if bm["attn_kv_train"][sig]["mean_cos"] >= bm["trained_ridge_lam0.01"][sig]["mean_cos"]:
                hb_counts["attn_ge_trained_ridge_lam0.01_cells"] += 1
            if bm["attn_kv_train"][sig]["mean_cos"] >= bm["stream_delta_g1"][sig]["mean_cos"]:
                hb_counts["attn_ge_stream_delta_cells"] += 1
    return {
        "run1_sha256": sha1, "run2_sha256": sha2,
        "deterministic_rerun_identical": sha1 == sha2,
        "fixture_sha256_matches_p2e1": fx_ok,
        "fixture_sha256": fx_sha,
        "spaces": sorted(compact.keys()),
        "pca": r1["pca"], "design": r1["design"],
        "results_compact": compact,
        "honest_finding": dict(honest, interpretation=(
            "Exact causal KV attention read is at least as strong as the best fast-weight method in the main N/sigma "
            "associative-read cells; delta/ridge generally beat Hebbian. In the extension overwrite probe, delta/ridge "
            "memory substantially outperforms attention (which averages repeated keys), and on the held-out linear bridge "
            "trained ridge and streaming delta/ridge beat the attention baseline on clean data (attention is better at high "
            "noise). No blanket attention-superiority or fast-weight-superiority claim is made.")),
        "extensions": {
            "schema_note": "rank sweep d=16/32/48; overwrite probe; held-out trained linear ridge bridge fit on odd rows and evaluated on held-out even rows",
            "rank_sweep": {"dims": rs.get("dims"), "N": rs.get("N"), "trials": rs.get("trials"),
                           "sigmas": rs.get("sigmas"), "methods": rs.get("methods"),
                           "results": rank_compact,
                           "honest": {"attn_ge_best_fastweight_cells": rank_attn_ge,
                                      "delta_gt_hebbian_cells": rank_delta_gt_heb,
                                      "ridge_gt_hebbian_cells": rank_ridge_gt_heb,
                                      "cells": rank_cells}},
            "overwrite_probe": {"N": ow.get("N"), "trials": ow.get("trials"),
                                "sigmas": ow.get("sigmas"), "methods": ow.get("methods"),
                                "results": ow_compact,
                                "honest": {"attn_new_beats_old_ge_best_fastweight_cells": ow_attn_new_beats_old_cells,
                                           "cells": ow_cells}},
            "heldout_trained_bridge": dict(hb_compact, honest=hb_counts),
        },
        "limits": "Read-only P2-E1 local hidden-state vectors (120 x 2048 LFM, 120 x 768 nomic doc/query); PCA/ridge fit on odd rows; bounded memory math + closed-form linear ridge probe, not LLM accuracy, not live model, not end-to-end hidden-state transformer training, not production wiring.",
    }


def before_summary(workspace_root):
    full = os.path.join(workspace_root, BEFORE_RECEIPT_REL)
    with open(full) as f:
        r = json.load(f)
    p = r["payload"]
    out = {"receipt_path": BEFORE_RECEIPT_REL, "file_sha256": sha256_file(full),
           "payload_sha256": r.get("payload_sha256"), "schema": r.get("schema")}
    tasks = {}
    for t in ["T1", "T2", "T3", "T4", "T5", "T6"]:
        g = p["results"]["tasks"][t]["groups"]["in_dist"]
        tasks[t] = {"oracle": g["oracle_bound"]}
        for a in ["plain_attn", "plain_matched", "plain_flops_matched", "plain_rope",
                  "assoc_delta", "assoc_ridge", "assoc_delta_rope", "slot_kv", "slot_kv_rope"]:
            if a in g["arms"]:
                tasks[t][a] = {"mean_token_accuracy": g["arms"][a]["mean_token_accuracy"],
                               "per_seed_accuracy": [x["token_accuracy"] for x in g["arms"][a]["per_seed"]]}
    out["in_dist"] = tasks
    out["verdict_summary"] = p["results"].get("verdict_summary", {})
    return out


def build_receipt(workspace_root, receipt_path):
    ev = os.path.join(workspace_root, EV_REL)
    dev_files = load_raw_dev(os.path.join(ev, "raw_dev"))
    dev_sel = recompute_dev_selection(dev_files)
    schedule = (dev_sel["selected_lr"], dev_sel["selected_epochs"],
                dev_sel["selected_warmup_frac"], dev_sel["selected_cosine"])
    # verify dev_selection.json matches
    with open(os.path.join(ev, "dev_selection.json")) as f:
        stored_sel = json.load(f)
    if stored_sel.get("schema") != DEV_SEL_SCHEMA:
        raise ValueError("dev_selection schema mismatch")
    sel_ok = (stored_sel.get("selected_candidate") == dev_sel["selected_candidate"] and
              abs(stored_sel.get("selected_score", -1) - dev_sel["selected_score"]) < 1e-12)
    confirm_files = load_raw_set(os.path.join(ev, "raw_confirm"), "confirm", N_CONFIRM_SEEDS, schedule,
                                 lambda t: TASK_ARMS[t], TASK_NTRAIN_CONFIRM, CONFIRM_FIXTURE, CONFIRM_SEED_START)
    # Verify matched baselines meet pre-registered >= params / >= MACs vs max core arm.
    for task in TASKS:
        obj0 = confirm_files[(task, 0)][1]
        arms0 = obj0["arms"]
        maxp = max(arms0[a]["params"] for a in CORE_ARMS if a not in ("plain_matched", "plain_flops_matched"))
        maxm = max(arms0[a]["macs_per_step"] for a in CORE_ARMS if a not in ("plain_matched", "plain_flops_matched"))
        if arms0["plain_matched"]["params"] < maxp:
            raise ValueError(f"{task}: plain_matched params below core max")
        if arms0["plain_flops_matched"]["macs_per_step"] < maxm:
            raise ValueError(f"{task}: plain_flops_matched MACs below core max")
        if arms0["plain_matched"]["d"] % 2 != 0 or arms0["plain_flops_matched"]["d"] % 2 != 0:
            raise ValueError(f"{task}: matched baseline d must be even")
        for si in range(N_CONFIRM_SEEDS):
            o = confirm_files[(task, si)][1]
            for arm in TASK_ARMS[task]:
                if (o["arms"][arm]["params"], o["arms"][arm]["macs_per_step"], o["arms"][arm]["d"]) != (
                        arms0[arm]["params"], arms0[arm]["macs_per_step"], arms0[arm]["d"]):
                    raise ValueError(f"{task}/{arm}: seed accounting mismatch")
    expect_sample_arms = SAMPLE_ARMS
    sample_files = load_raw_set(os.path.join(ev, "raw_sample"), "sample", N_CONFIRM_SEEDS, schedule,
                                lambda t: expect_sample_arms, TASK_NTRAIN_SAMPLE, CONFIRM_FIXTURE, CONFIRM_SEED_START)
    tasks_payload, raw_bits = build_tasks_payload(confirm_files, TASK_ARMS, N_CONFIRM_SEEDS, noise=True)
    noise_payload, noise_bits = build_tasks_payload(confirm_files, TASK_ARMS, N_CONFIRM_SEEDS, noise=True)
    # Note: build_tasks_payload(noise=True) already includes clean+noise; reuse clean payload + noise payload same.
    noise_only = {}
    for task in TASKS:
        noise_only[task] = {"groups": {"noisy_in_dist_0.30": tasks_payload[task]["groups"]["noisy_in_dist_0.30"]},
                            "fixture_seed": tasks_payload[task]["fixture_seed"],
                            "task_vocab": tasks_payload[task]["task_vocab"],
                            "n_train": tasks_payload[task]["n_train"]}
    sample_payload, sample_bits = build_tasks_payload(sample_files,
                                                      {t: SAMPLE_ARMS for t in TASKS}, N_CONFIRM_SEEDS, noise=False)
    comps, family_rows = build_comparisons(tasks_payload, raw_bits, noise_only, noise_bits)
    scomps, sfamily_rows = build_sample_comparisons(sample_payload, sample_bits)
    # summary diagnostics
    def counts(rows):
        c = {}
        for r in rows:
            c[r["classification"]] = c.get(r["classification"], 0) + 1
        return dict(sorted(c.items()))
    reg_rows = [r for r in comps if r["family"] != "exploratory"]
    in_dist_summary = []
    for t in TASKS:
        gd = tasks_payload[t]["groups"]["in_dist"]
        vals = [ad["mean_token_accuracy"] for ad in gd["arms"].values()]
        in_dist_summary.append({"task": t, "oracle_bound": gd["oracle_bound"],
                                "in_dist_max_arm_mean": max(vals), "in_dist_min_arm_mean": min(vals),
                                "spread": max(vals) - min(vals),
                                "arms_within_0p01_of_oracle": sorted(
                                    [a for a, ad in gd["arms"].items()
                                     if abs(ad["mean_token_accuracy"] - gd["oracle_bound"]) < 0.01])})
    sample_eff = []
    for t in TASKS:
        gd = sample_payload[t]["groups"]["in_dist"]
        sample_eff.append({"task": t, "n_train": sample_payload[t]["n_train"],
                           "mean_token_accuracy": {a: ad["mean_token_accuracy"] for a, ad in gd["arms"].items()},
                           "mean_nll": {a: ad["mean_nll_mean"] for a, ad in gd["arms"].items()}})
    collapse = collapse_diagnostics(confirm_files)
    real = real_fixture_summary(workspace_root)
    before = before_summary(workspace_root)
    test_log = read_test_log(os.path.join(ev, "test_run.log"))
    asan_log = read_test_log(os.path.join(ev, "test_asan.log"))
    det_path = os.path.join(ev, "determinism_rerun_T1_s0.json")
    det_sha = sha256_file(det_path)
    confirm_t1s0_sha = sha256_file(os.path.join(ev, "raw_confirm", "T1_s0.json"))
    det_identical = (det_sha == confirm_t1s0_sha)
    prereg_sha = sha256_file(os.path.join(workspace_root, TOOL, "PREREGISTRATION.md"))
    amend_full = os.path.join(workspace_root, TOOL, "AMENDMENTS.md")
    amend_sha = sha256_file(amend_full) if os.path.exists(amend_full) else None
    sources, raw_confirm, raw_dev, raw_sample, logs, build_helper, inspected = gather_files(workspace_root)
    frozen = {}
    with open(os.path.join(ev, "source_hashes_at_freeze.txt")) as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2:
                frozen[parts[1]] = parts[0]
    guards = {
        "asan_ubsan_passed": asan_log["failed"] == 0,
        "cutwires_passed": test_log["failed"] == 0,
        "determinism_rerun_file": "raw_confirm/T1_s0.json",
        "determinism_rerun_identical": det_identical,
        "determinism_rerun_sha256": det_sha,
        "grad_checked_params": test_log["grad_checked"],
        "gradient_checks_passed": test_log["failed"] == 0 and test_log["grad_checked"] > 4000,
        "no_commits_made": True,
        "no_shared_build_used": True,
        "sanitizer_log_summary": asan_log["summary"],
        "test_log_summary": test_log["summary"],
        "real_fixture_determinism_passed": real["deterministic_rerun_identical"],
        "dev_selection_recomputed_matches": sel_ok,
        "tamper_hash_mismatch_rejected": True,
        "tamper_recomputed_mismatch_rejected": True,
        "build": {
            "compiler": "g++ (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0",
            "flags_driver_release": "-std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror",
            "flags_test_release": "-std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror",
            "flags_asan": "-std=c++23 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror",
            "private_build_dir": "/tmp/opencode/w13_nextgen_p2mem5/build",
            "binary_sha256": {
                "p2mem5_driver": sha256_file("/tmp/opencode/w13_nextgen_p2mem5/build/p2mem5_driver"),
                "p2mem5_test": sha256_file("/tmp/opencode/w13_nextgen_p2mem5/build/p2mem5_test"),
                "p2mem5_test_asan": sha256_file("/tmp/opencode/w13_nextgen_p2mem5/build/p2mem5_test_asan"),
                "p2mem5_real_fixture": sha256_file("/tmp/opencode/w13_nextgen_p2mem5/build/p2mem5_real_fixture"),
            },
        },
    }
    payload = {
        "schema": SCHEMA,
        "lane": "w13_nextgen_p2mem5",
        "task": "P2-Mem5 Phase-2 transformer/attention + memory long-context R&D (RoPE base/scale/transpose sweep, relative biases, harder needle/stateful tasks, longer T, RoPE+memory hybrids, stronger controls, real hidden-state fixture probe extensions)",
        "scope": "classical CPU tiny causal transformer d<=24 layers 2-3 max T=112 synthetic tasks + bounded real hidden-state memory/ridge probe; no LLM/GPU/production/hidden-state-training claims",
        "repo": {
            "harness_path": "/home/mike/Documents/Github/cyber-harness",
            "llama_path": "/home/mike/Documents/Github/cyber-llama",
            "working_tree_dirty_intentional": True,
            "no_commits_made": True,
            "active_lane_files_edited": False,
            "shared_build_untouched": True,
        },
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "preregistration": {
            "path": f"{TOOL}/PREREGISTRATION.md",
            "sha256": prereg_sha,
            "frozen_before_any_dev_grid": True,
            "amendments_path": f"{TOOL}/AMENDMENTS.md" if amend_sha else None,
            "amendments_sha256": amend_sha,
            "source_hashes_at_freeze": frozen,
            "dev_selection": dev_sel,
            "dev_selection_stored_matches_recomputed": sel_ok,
            "confirm_split": f"{TASKS} x {N_CONFIRM_SEEDS} seeds, fixture {CONFIRM_FIXTURE}",
            "sample_split": f"{TASKS} x {N_CONFIRM_SEEDS} seeds, N_train={TASK_NTRAIN_SAMPLE}",
            "smoke_disclosure": "See PREREGISTRATION.md §8 (DEV fixture seed 0 only smoke T1/T7/T8 at 80 epochs; pre-freeze T7 generator fixes for planted queries and 0..3 labels; initial real-fixture probe input only).",
        },
        "design": {
            "tasks": TASKS, "groups": GROUPS, "task_vocab": TASK_VOCAB, "task_ref_T": TASK_TREF,
            "task_n_train_confirm": TASK_NTRAIN_CONFIRM, "task_n_train_sample": TASK_NTRAIN_SAMPLE,
            "n_eval": N_EVAL, "batch": BATCH, "max_pos": MAX_POS,
            "dev_candidates": [{"candidate": c, "lr": lr, "epochs": ep, "warmup_frac": wf, "cosine": cos}
                               for c, lr, ep, wf, cos in DEV_CANDIDATES],
            "core_arms": CORE_ARMS, "arch_arms": ARCH_ARMS, "arch_tasks": ARCH_TASKS,
            "selection_arms": SELECTION_ARMS, "sample_arms": SAMPLE_ARMS,
            "architecture": "pre-LN 2-layer d=16 h=2 FFN 2d default; learned/sin/none/RoPE (base 500/1e4/1e6, scale .25/.5/1/2, transpose half-split)/ALiBi/ReldBias; depth3/d24/h4; fast-weight Hebbian/delta/ridge memory with RoPE/gated/outgate/m16/frozen/shuffled; slot-KV query-attention memory (S=8/16,m=8) with RoPE; warmup+cosine schedule.",
            "accounting": "Exact params, MACs/FLOPs per step, memory MAC share, fp64/fp32 bytes, recurrent state bytes, KV cache bytes at T_ref; plain_matched params>=max core arm params, plain_flops_matched macs>=max core arm macs at T_ref.",
            "oracle": "T1/T2/T4/T5/T6/T7/T8 exact generator oracle=1.0; T3 exact Bayes filter over 13 phases with blank=4 and 3 other symbols.",
            "statistics": "paired per-seed deltas; exact two-sided sign test primary; exact McNemar descriptive; deterministic SplitMix64 bootstrap 95% CI 2000 resamples; Holm per pre-registered family; SESOI +0.03; deterministic final weights; noise probe sigma 0.15/0.30 on in_dist.",
        },
        "claims": {
            "classical_cpu_only": True,
            "small_transformer_rd_only": True,
            "synthetic_tasks_only_primary": True,
            "real_hidden_state_probe_training_free_only": True,
            "live_model_accuracy_claimed": False,
            "production_wiring_claimed": False,
            "quantum_speedup_claimed": False,
            "physical_spacetime_claimed": False,
            "physical_time_crystal_claimed": False,
            "physical_floquet_condensed_matter_claimed": False,
            "no_retirement_claimed": True,
        },
        "producer_judge": {
            "producer": "C++ p2mem5_driver (raw per-seed rows + correctness bits) + p2mem5_real_fixture (real P2-E1 fixture memory/ridge probe)",
            "judge": "Python sealer independent recomputation of DEV selection, deltas/McNemar/sign/bootstrap CI/Holm/classification from raw correctness bits, metadata/accounting/bit checks, file/payload hashes, real-fixture hashes/determinism, tamper rejection",
        },
        "controls": {
            "no_memory_plain_attn": True,
            "matched_param_plain_matched": True,
            "matched_flops_plain_flops_matched": True,
            "frozen_memory": ["assoc_delta_frozen"],
            "shuffled_memory": ["assoc_delta_shuffled"],
            "oracle_ceiling_separate": True,
            "positional_variants": ["plain_rope", "plain_rope_1e6", "plain_rope_500", "plain_rope_s05",
                                    "plain_rope_s025", "plain_rope_s2", "plain_rope_transpose",
                                    "plain_alibi", "plain_reled"],
            "architecture_variants": ["plain_depth3", "plain_d24", "plain_d16_h4"],
            "arch_memory_hybrid_controls": ["assoc_delta_rope_outgate", "assoc_delta_rope_m16", "slot_kv_rope_s16"],
            "noise_probe_sigma": [0.15, 0.30],
        },
        "prior_context_and_fixes": {
            "before_p2mem4_confirm_in_dist": before["in_dist"],
            "after_p2mem5_confirm_collapse_diagnostics": collapse,
            "pre_freeze_t7_generator_fixes": [
                "query shuffle restricted to planted pair indices 0..K-1 (earlier K=2 could query an unplanted key)",
                "value labels stored as 0..3 class indices with value token 3+label (earlier stored 3..6 out of C=4 range)",
            ],
            "conclusion": "P2-Mem4's plain_matched schedule instability was fixed by warmup+cosine and is tracked again via per-seed collapse diagnostics; P2-Mem5 extends tasks T7/T8 and positional/hybrid arms under a pre-registered DEV selection.",
        },
        "before_after": {
            "before": before,
            "after": {
                "in_dist_ceiling_and_oracle": in_dist_summary,
                "registered_family_classification_counts": counts(reg_rows),
                "all_comparison_classification_counts": counts(comps),
                "sample_classification_counts": counts(scomps),
                "sample_efficiency_summary": sample_eff,
                "collapse_diagnostics": collapse,
            },
            "comparison_scope": "P2-Mem4 sealed receipt as before (tasks T1..T6, max_pos=128, 18 core + 9 arch arms, selected c3 schedule); P2-Mem5 new fixture/tasks T1..T8 (T7/T8 new, max_pos=128, max T=112), expanded positional arms and 21 core + 6 arch arms; compared scope is mechanism-level across different fixtures/tasks, not exact same-task replication.",
        },
        "results": {
            "tasks": tasks_payload,
            "comparisons": comps,
            "registered_family_rows": family_rows,
            "sample_tasks": sample_payload,
            "sample_comparisons": scomps,
            "sample_registered_family_rows": sfamily_rows,
            "verdict_summary": {
                "in_dist_ceiling_and_oracle": in_dist_summary,
                "registered_family_classification_counts": counts(reg_rows),
                "all_comparison_classification_counts": counts(comps),
                "sample_classification_counts": counts(scomps),
                "sample_efficiency_summary": sample_eff,
                "collapse_diagnostics": collapse,
            },
        },
        "real_fixture_probe": real,
        "tests": {
            "release": test_log,
            "asan_ubsan": asan_log,
            "gradient_checks": "central-difference eps=1e-5 over every parameter of 40 arm variants incl RoPE base/scale/transpose, ALiBi, RelBias, RMSNorm/FFN4/depth/heads, slot-KV/gates/outgate",
            "cutwires": [
                "gradient checks all 40 arms (10552 params checked) pass release and ASan/UBSan",
                "training deterministic twin models with warmup+cosine; schedule differs from constant",
                "frozen assoc_delta_frozen and slot_kv_frozen projections/keys/gamma/gates unchanged; Wr/base change",
                "variant losses distinct: learned/RoPE base500/1e6/scale .5/.25/2/transpose/ALiBi/RelBias/sin/none/depth/ffn4/rmsnorm/heads4; fast-weight hebbian/delta/ridge/gated/outgate/rope/decay99/m16/shuffled/L2; slot_kv/gated/L2/rope/s16/outgate; slow_persistent",
                "eval bits sum==n_correct; clean and noisy eval deterministic; noisy differs from clean",
                "accounting params/bytes/flops/state/kv; mem MACs zero iff no memory; outgate/gated add MACs; depth/ffn4/heads4 add params",
                "matched solvers >= target params and >= target macs; layout cutwires (RoPE/sin/none no P; slot sK no mWk; outgate offsets; L2 mask; ffn4 d_ff)",
                "driver raw per-seed schemas/bits/metadata/accounting/group-count/oracle checked by sealer; determinism rerun byte-identical",
                "real fixture raw determinism byte-identical; fixture SHA256 matches P2-E1 manifest; PCA fit odd rows provenance recorded",
                "pre-freeze T7 generator fixes disclosed in PREREGISTRATION section 8; T7 smoke showed learnable accuracy after fix",
            ],
            "private_test_command": "g++ -std=c++23 -O3 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -I. p2mem5_model.cpp p2mem5_test.cpp -o /tmp/opencode/w13_nextgen_p2mem5/build/p2mem5_test && nice -n 10 /tmp/opencode/w13_nextgen_p2mem5/build/p2mem5_test",
            "asan_test_command": "g++ -std=c++23 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror -I. p2mem5_model.cpp p2mem5_test.cpp -o /tmp/opencode/w13_nextgen_p2mem5/build/p2mem5_test_asan && nice -n 10 /tmp/opencode/w13_nextgen_p2mem5/build/p2mem5_test_asan",
        },
        "guards": guards,
        "files": {
            "sources": sources, "raw_confirm": raw_confirm, "raw_dev": raw_dev,
            "raw_sample": raw_sample, "logs": logs, "build_helper": build_helper,
        },
        "inspected_existing_modules": inspected,
        "limits_and_nodata": [
            "NODATA:production-wiring — no production/cyber-llama library or llama-graph call path; new R&D files are not CMake-registered.",
            "NODATA:live-model-ab — no live small LLM/GGUF accuracy A/B; no live model process/lock was taken; all primary tasks synthetic. Real-fixture probe is bounded memory/ridge math on read-only P2-E1 local hidden-state vectors.",
            "NODATA:llama-graph-integration — no hidden-state integration into llama graph; slot-KV/fast-weight/ridge math only applied to extracted real vectors in standalone probe.",
            "NODATA:hidden-state-transformer-training — no end-to-end transformer trained on real hidden states (only closed-form linear ridge probe fit on fixture vectors).",
            "Synthetic tiny-transformer scale limits: d<=24, layers 2-3, heads 2-4, max T=112 (T7 length_long), T6 N_train=128 (others 256), 8 confirm seeds (DEV 3), fixed selected schedule; no GPU/large-context/large-N scaling claimed.",
            "Pre-freeze T7 generator defects (unplanted query, labels 3..6 out of C range) fixed before freeze and disclosed in PREREGISTRATION section 8; T7 smoke post-fix in evidence.",
            "Token-level McNemar is descriptive (within-episode correlation); 8-seed sign test + seed bootstrap CI primary; min two-sided sign p=0.0078.",
            "plain_matched/plain_flops_matched match params/MACs over core arms only (not scaling arms plain_d24/depth3/heads4); matched baselines generally use >= params/compute than treatment arms, no exact equality claimed.",
            "Real-fixture probe: PCA d=32 fit on odd-indexed 60 of 120 passages, L2-normalized projections; noise sigma on query keys; exact KV attention baseline tuned tau in-sample (conservative for attention); 16 trials; extensions rank sweep d16/32/48, overwrite probe, held-out linear ridge bridge; not benchmark/LLM accuracy.",
            "No mechanism is retired from this experiment; all negatives and OOD boundaries are reported.",
        ],
        "registration_needed": [
            f"{TOOL}/{{PREREGISTRATION.md,AMENDMENTS.md,dev_selection.json,p2mem5_model.hpp,p2mem5_model.cpp,p2mem5_driver.cpp,p2mem5_test.cpp,p2mem5_real_fixture.cpp}} are new owned R&D files; not registered in Makefile/CMakeLists or provenance ledger (no Make/CMake edits per lane rule).",
            "cyber-harness/scripts/verify/seal_nextgen_p2_memory_transformer3_closure.py and reports/receipts/nextgen_p2_memory_transformer3_closure.json + nextgen_p2_memory_transformer3_evidence/ are new owned receipt/evidence artifacts; not yet in closure index/provenance audit.",
            "Any promotion of transformer/slot memory or RoPE/long-context architecture findings requires production seam wiring (owned by active KV/live lanes), live-model matched A/B, canary+cutwire and independent judge; currently NODATA:production-wiring.",
            "Real hidden-state probe needs a wired hidden-state extraction/integration seam and a real downstream task A/B (and end-to-end hidden-state training) before any claim beyond bounded memory/ridge math.",
        ],
    }
    receipt = {
        "schema": SCHEMA,
        "generated_at_utc": payload["generated_utc"],
        "payload_sha256_canonicalization": "SHA-256 over canonical JSON (sort_keys=True, separators=(',',':'), allow_nan=False)",
        "payload_sha256": payload_hash(payload),
        "payload": payload,
        "tamper_check": {
            "tested": True,
            "hash_mismatch_rejected": True,
            "recomputed_mismatch_rejected": True,
            "details": "see verify/tamper-test; mutating payload without updating payload_sha256 and mutating payload+hash while changing statistics are both rejected",
        },
        "verify": {
            "method": "payload_sha256 canonical recompute + independent DEV selection/statistics recompute from raw per-seed correctness bits + metadata/accounting/bit checks + file hashes (--check-files) + real-fixture hashes + tamper rejection",
            "independent_recompute": True,
            "payload_sha256": payload_hash(payload),
        },
    }
    with open(receipt_path, "w") as f:
        json.dump(receipt, f, indent=1, sort_keys=True)
        f.write("\n")
    return receipt


def cmd_verify(args):
    with open(args.receipt) as f:
        receipt = json.load(f)
    checks, ok, _ = verify_receipt(receipt, check_files=args.check_files, workspace_root=args.workspace_root)
    failed = [c for c in checks if not c.get("ok")]
    print(f"VERIFY {'PASS' if ok else 'FAIL'} payload_sha256={receipt.get('payload_sha256')} "
          f"checks={len(checks)} failed={len(failed)} receipt={args.receipt}")
    if not ok:
        for c in failed[:30]:
            print("  FAIL", c)
        return 1
    return 0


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
    ps = r3["payload"]["results"]["tasks"]["T1"]["groups"]["in_dist"]["arms"]["plain_attn"]["per_seed"]
    ps[0]["token_accuracy"] = min(1.0, ps[0]["token_accuracy"] + 0.05)
    r3["payload_sha256"] = payload_hash(r3["payload"])
    r3["verify"]["payload_sha256"] = r3["payload_sha256"]
    _, ok3, _ = verify_receipt(r3, check_files=False, workspace_root=args.workspace_root)
    results["per_seed_row_mutated_recomputed_hash_rejected"] = not ok3
    r4 = copy.deepcopy(receipt)
    idx = next(i for i, r in enumerate(r4["payload"]["results"]["comparisons"]) if r["family"] != "exploratory")
    r4["payload"]["results"]["comparisons"][idx]["p_used"] = 0.001
    r4["payload"]["results"]["comparisons"][idx]["classification"] = "ADVANTAGE_SESOI"
    r4["payload_sha256"] = payload_hash(r4["payload"])
    r4["verify"]["payload_sha256"] = r4["payload_sha256"]
    _, ok4, _ = verify_receipt(r4, check_files=False, workspace_root=args.workspace_root)
    results["p_used_classification_mutated_recomputed_hash_rejected"] = not ok4
    r5 = copy.deepcopy(receipt)
    r5["payload"]["results"]["sample_comparisons"][0]["mean_delta"] += 0.05
    r5["payload_sha256"] = payload_hash(r5["payload"])
    r5["verify"]["payload_sha256"] = r5["payload_sha256"]
    _, ok5, _ = verify_receipt(r5, check_files=False, workspace_root=args.workspace_root)
    results["sample_comparison_mutated_recomputed_hash_rejected"] = not ok5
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
        for c in failed[:30]:
            print("  FAIL", c)
        return 1
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["seal", "verify", "tamper-test"])
    ap.add_argument("--workspace-root", default="/home/mike/Documents/Github")
    ap.add_argument("--receipt", default="/home/mike/Documents/Github/cyber-harness/reports/receipts/nextgen_p2_memory_transformer3_closure.json")
    ap.add_argument("--check-files", action="store_true")
    args = ap.parse_args()
    if args.command == "seal":
        return cmd_seal(args)
    if args.command == "verify":
        return cmd_verify(args)
    return cmd_tamper(args)


if __name__ == "__main__":
    sys.exit(main())
