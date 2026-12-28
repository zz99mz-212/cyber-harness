#!/usr/bin/env python3
"""Seal / verify the P2-RL1 RL-from-verifiable-rewards closure receipt.

Modes:
  --report-only           recompute analysis from raw and write REPORT.md + audit report
  --seal                  write report, build core, run tamper tests, seal receipt with
                          payload_sha256 over canonical JSON (all fields except
                          payload_sha256) and file hashes.
  --verify <receipt>      verify payload hash, recompute all metrics/stats/controls/
                          diagnostics from raw JSON on disk, verify owned file hashes,
                          and re-run tamper checks (all must be rejected).
  --tamper <receipt>      run tamper mutations against the receipt (with payload hash
                          recomputed as an attacker would) and require every mutation
                          to be rejected.

Stdlib only. Exit 0 = PASS, 1 = REJECT/FAIL.
"""
import argparse
import copy
import hashlib
import json
import math
import os
import sys

HARNESS = "/home/mike/Documents/Github/cyber-harness"
LLAMA = "/home/mike/Documents/Github/cyber-llama"
TOOLS = os.path.join(LLAMA, "tools", "p2rl1-rl-verifiable-rnd")
REPORT_H = os.path.join(HARNESS, "reports", "audits", "nextgen_p2_rl_verifiable_rnd.md")
REPORT_T = os.path.join(TOOLS, "REPORT.md")
RECEIPT = os.path.join(HARNESS, "reports", "receipts", "nextgen_p2_rl_verifiable_closure.json")
SCRIPT = os.path.abspath(__file__)

SCHEMA = "cyber.nextgen_p2_rl_verifiable_closure.receipt.v1"
LANE = "P2-RL1"
TITLE = "RL / self-improvement from verifiable rewards — tiny policy/model exact-verifier experiment"
EVIDENCE_CLASS = ("OBSERVED-REAL-TOOL-ORACLES (CPU-deterministic private C++ build; "
                  "exact closed-form verifiers; synthetic algorithmic/arithmetic/symbolic/"
                  "program-repair tasks; independent Python sealer; no live LLM, no GPU, "
                  "no production wiring, no quantum/physical speedup claim)")
CANON_SPEC = ("sha256 over canonical JSON (sort_keys=True, separators=(',',':'), "
              "ensure_ascii=False) of this receipt object without payload_sha256")
SESOI = 0.03
ALPHA = 0.05
GROUPS = ["id_arith", "id_algo", "id_symb", "id_repair", "ood_len_algo", "ood_num_arith"]
ID_GROUPS = GROUPS[:4]
EXPECTED_N = {"id_arith": 64, "id_algo": 32, "id_symb": 16, "id_repair": 120,
              "ood_len_algo": 256, "ood_num_arith": 64}
METHODS = ["sft_gold", "bc_noisy_demo", "grpo", "reinforce", "rft", "rft_iter3",
           "grpo_shaped", "grpo_vf_selfconsistency", "grpo_shuffled_rewards",
           "grpo_reward_hack_proxy", "sft_full4x", "no_train", "random_uniform",
           "degenerate_mode", "oracle"]
ROLES = {
    "sft_gold": "baseline_competitor (imitation with gold labels)",
    "bc_noisy_demo": "control (behavior cloning from 15%-noisy demonstrator)",
    "grpo": "treatment (group-relative advantage, exact verifier)",
    "reinforce": "treatment (REINFORCE group-mean baseline, exact verifier)",
    "rft": "treatment (rejection-sampling fine-tune, exact verifier)",
    "rft_iter3": "treatment (3-round iterative rejection-sampling self-improvement)",
    "grpo_shaped": "treatment (GRPO with dense exact-verifier shaping)",
    "grpo_vf_selfconsistency": "treatment (verifier-free GRPO, majority pseudo-reward)",
    "grpo_shuffled_rewards": "control (shuffled rewards, matched marginal)",
    "grpo_reward_hack_proxy": "control (spurious shortcut proxy reward)",
    "sft_full4x": "oracle_budget_reference (4x data/compute SFT; not a competitor)",
    "no_train": "control (initial model, zero gradient steps)",
    "random_uniform": "baseline (uniform random over allowed answers)",
    "degenerate_mode": "control (train-distribution marginal mode predictor)",
    "oracle": "upper_bound_reference (exact verifier target; not a competitor)",
}
EVAL_ONLY = {"no_train", "random_uniform", "degenerate_mode", "oracle"}
TRAINED = [m for m in METHODS if m not in EVAL_ONLY]
SFT_ARMS = {"sft_gold", "bc_noisy_demo", "sft_full4x"}
RFT_ARMS = {"rft", "rft_iter3"}
RL_EXACT_ARMS = {"grpo", "reinforce", "grpo_shaped", "grpo_shuffled_rewards"}
RL_NOVERIFY_ARMS = {"grpo_vf_selfconsistency", "grpo_reward_hack_proxy"}
TESTS_SPEC = [
    ("F1_vs_sft", "grpo", "sft_gold", "macro"),
    ("F1_vs_sft", "reinforce", "sft_gold", "macro"),
    ("F1_vs_sft", "rft", "sft_gold", "macro"),
    ("F1_vs_sft", "rft_iter3", "sft_gold", "macro"),
    ("F1_vs_sft", "grpo_shaped", "sft_gold", "macro"),
    ("F1_vs_sft", "grpo_vf_selfconsistency", "sft_gold", "macro"),
    ("F1_vs_sft", "grpo", "rft", "macro"),
    ("F2_mechanism", "grpo", "reinforce", "macro"),
    ("F2_mechanism", "grpo_shaped", "grpo", "macro"),
    ("F2_mechanism", "rft_iter3", "rft", "macro"),
    ("F2_mechanism", "grpo_vf_selfconsistency", "grpo", "macro"),
    ("F3_controls", "sft_gold", "no_train", "macro"),
    ("F3_controls", "grpo", "no_train", "macro"),
    ("F3_controls", "grpo_shuffled_rewards", "no_train", "macro"),
    ("F3_controls", "grpo_reward_hack_proxy", "no_train", "macro"),
    ("F3_controls", "bc_noisy_demo", "sft_gold", "macro"),
    ("F4_ood", "grpo", "sft_gold", "ood_len_algo"),
    ("F4_ood", "rft", "sft_gold", "ood_len_algo"),
    ("F4_ood", "grpo", "sft_gold", "ood_num_arith"),
    ("F4_ood", "sft_gold", "no_train", "ood_len_algo"),
    ("F4_ood", "sft_gold", "no_train", "ood_num_arith"),
]
MASK64 = (1 << 64) - 1


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def file_meta(path):
    return {"path": path, "sha256": sha256_file(path), "bytes": os.path.getsize(path)}


def fnv1a64(s):
    h = 0xCBF29CE484222325
    for b in s.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001B3) & MASK64
    return h


class SM64:
    def __init__(self, seed):
        self.state = seed & MASK64
        if self.state == 0:
            self.state = 1

    def next(self):
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return (z ^ (z >> 31)) & MASK64

    def below(self, n):
        return self.next() % n


def percentile(sorted_vals, q):
    if not sorted_vals:
        return 0.0
    pos = (len(sorted_vals) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def bootstrap_ci_mean(vals, key_seed, n_boot=2000):
    n = len(vals)
    if n == 0:
        return [0.0, 0.0]
    rng = SM64(key_seed)
    out = []
    for _ in range(n_boot):
        s = 0.0
        for _ in range(n):
            s += vals[rng.below(n)]
        out.append(s / n)
    out.sort()
    return [percentile(out, 0.025), percentile(out, 0.975)]


def bootstrap_ci_paired(a_vals, b_vals, key_seed, n_boot=2000):
    n = len(a_vals)
    if n == 0:
        return [0.0, 0.0]
    rng = SM64(key_seed)
    out = []
    for _ in range(n_boot):
        s = 0.0
        for _ in range(n):
            i = rng.below(n)
            s += a_vals[i] - b_vals[i]
        out.append(s / n)
    out.sort()
    return [percentile(out, 0.025), percentile(out, 0.975)]


def wilson_ci(k, n, z=1.959963984540054):
    if n == 0:
        return [0.0, 0.0]
    p = k / n
    den = 1.0 + z * z / n
    center = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return [max(0.0, center - half), min(1.0, center + half)]


def pass_at_k_est(n, c, k):
    if k > n:
        return 1.0 if c > 0 else 0.0
    if n - c < k:
        return 1.0
    ratio = 1.0
    for i in range(k):
        ratio *= (n - c - i) / (n - i)
    return 1.0 - ratio


def binom_two_sided(n, k):
    if n == 0:
        return 1.0
    kk = min(k, n - k)
    num = 2 * sum(math.comb(n, i) for i in range(0, kk + 1))
    val = num / (2 ** n)
    return min(1.0, float(val))


def sign_test(deltas):
    nz = [d for d in deltas if abs(d) > 1e-12]
    n = len(nz)
    k = sum(1 for d in nz if d > 0)
    return binom_two_sided(n, k), n, k


def mcnemar_exact(bits_a, bits_b):
    b = sum(1 for x, y in zip(bits_a, bits_b) if x == 1 and y == 0)
    c = sum(1 for x, y in zip(bits_a, bits_b) if x == 0 and y == 1)
    p = binom_two_sided(b + c, b)
    return {"discordant_a1_b0": b, "discordant_a0_b1": c, "mcnemar_exact_two_sided_p": p}


def load_json(path):
    with open(path, "r") as f:
        return json.load(f)


# ---------------------------------------------------------------- validation --

def recompute_group_metrics(run, g):
    ev = run["eval"][g]
    bits = ev["greedy_bits"]
    sc = ev["sample_c"]
    mb = ev["majority_bits"]
    n = len(bits)
    acc = sum(bits) / n
    maj = sum(mb) / n
    p1 = sum(sc) / (n * 8.0)
    p4 = sum(pass_at_k_est(8, c, 4) for c in sc) / n
    p8 = sum(1.0 for c in sc if c > 0) / n
    ece = 0.0
    bins = ev["conf_bins"]
    for nb, scf, ncorr in bins:
        if nb > 0:
            ece += (nb / n) * abs(ncorr / nb - scf / nb)
    return {"acc": acc, "maj": maj, "p1": p1, "p4": p4, "p8": p8, "ece": ece, "n": n}


def validate_split_raw(raw, split, lr_expected=None, expected_arms=None):
    errors = []
    checks = 0

    def ck(cond, msg):
        nonlocal checks
        checks += 1
        if not cond:
            errors.append(msg)

    ck(raw.get("schema") == "cyber.p2rl1_raw.v1", f"{split}: schema")
    ck(raw.get("split") == split, f"{split}: split tag")
    if lr_expected is not None:
        ck(abs(raw.get("lr", -1) - lr_expected) < 1e-12, f"{split}: lr expected {lr_expected}")
    cfg = raw.get("config", {})
    ck(cfg.get("vocab") == 76, "cfg vocab 76")
    ck(cfg.get("embed_dim") == 24, "cfg D 24")
    ck(cfg.get("hidden") == 64, "cfg H 64")
    ck(cfg.get("params") == 8364, "cfg params 8364")
    ck(cfg.get("batch_prompts") == 8, "cfg batch 8")
    ck(cfg.get("group_size") == 8, "cfg group 8")
    ck(cfg.get("sft_batch") == 64, "cfg sft 64")
    ck(cfg.get("eval_samples_k") == 8, "cfg eval K 8")
    ck(cfg.get("steps_matched") == 300, "cfg steps 300")
    ck(cfg.get("steps_full4x") == 1200, "cfg full4x 1200")
    ck(cfg.get("lr_candidates") == [0.01, 0.03], "cfg lr candidates")
    ck(cfg.get("train_stream_seed") == 0xA11CE55EED123401, "cfg train stream seed")
    ck(cfg.get("dev_model_seed_state") == 0x0D3F1A5E00000002, "cfg dev seed state")
    ck(cfg.get("confirm_model_seed_state") == 0x0C0F1A5E00000012, "cfg confirm seed state")
    nseeds = 3 if split == "dev" else 8
    want_methods = expected_arms if expected_arms is not None else METHODS
    seeds = raw.get("seeds", [])
    ck(len(seeds) == nseeds, f"{split}: {nseeds} seeds")
    runs = raw.get("runs", [])
    ck(len(runs) == nseeds * len(want_methods), f"{split}: {nseeds*len(want_methods)} runs")
    ck(raw.get("methods") == list(want_methods), f"{split}: methods list")
    seen = set()
    for r in runs:
        m = r.get("method")
        ck(m in want_methods, f"{split}: valid/expected method {m}")
        if m not in want_methods:
            continue
        si = r.get("seed_index")
        ck(0 <= si < nseeds, f"{split}/{m}: seed_index in range")
        ck(r.get("seed") == seeds[si], f"{split}/{m}/{si}: seed value")
        key = (m, si)
        ck(key not in seen, f"{split}/{m}/{si}: duplicate run")
        seen.add(key)
        ck(r.get("split") == split, f"{split}/{m}/{si}: run split")
        ck(abs(r.get("lr", -1) - raw.get("lr", -2)) < 1e-12, f"{split}/{m}/{si}: run lr")
        ck(r.get("params") == 8364, f"{split}/{m}/{si}: params")
        steps = r.get("steps")
        exp_steps = 0 if m in EVAL_ONLY else (1200 if m == "sft_full4x" else 300)
        ck(steps == exp_steps, f"{split}/{m}/{si}: steps {exp_steps}")
        ck(r.get("train_sequences") == 64 * steps, f"{split}/{m}/{si}: train_sequences")
        if m in EVAL_ONLY:
            ck(r.get("effective_updates") == 0, f"{split}/{m}/{si}: evalonly effupd")
            ck(r.get("rollout_forwards") == 0, f"{split}/{m}/{si}: evalonly rollout")
            ck(r.get("grad_forwards") == 0, f"{split}/{m}/{si}: evalonly grad")
            ck(r.get("verifier_calls") == 0, f"{split}/{m}/{si}: evalonly verifier")
            ck(len(r.get("checkpoints", [])) == 1 and r["checkpoints"][0]["step"] == 0,
               f"{split}/{m}/{si}: evalonly checkpoint")
        elif m in SFT_ARMS:
            ck(r.get("effective_updates") == steps, f"{split}/{m}/{si}: sft effupd")
            ck(r.get("rollout_forwards") == 0, f"{split}/{m}/{si}: sft rollout")
            ck(r.get("grad_forwards") == 64 * steps, f"{split}/{m}/{si}: sft grad")
            ck(r.get("verifier_calls") == 64 * steps, f"{split}/{m}/{si}: sft verifier calls")
        elif m in RFT_ARMS:
            ck(0 <= r.get("effective_updates", -1) <= steps, f"{split}/{m}/{si}: rft effupd")
            ck(r.get("rollout_forwards") == 8 * steps, f"{split}/{m}/{si}: rft rollout")
            ck(0 <= r.get("grad_forwards", -1) <= 64 * steps, f"{split}/{m}/{si}: rft grad")
            ck(r.get("verifier_calls") == 64 * steps, f"{split}/{m}/{si}: rft verifier calls")
        else:
            ck(r.get("effective_updates") == steps, f"{split}/{m}/{si}: rl effupd")
            ck(r.get("rollout_forwards") == 8 * steps, f"{split}/{m}/{si}: rl rollout")
            ck(r.get("grad_forwards") == 64 * steps, f"{split}/{m}/{si}: rl grad")
            exp_vc = 0 if m in RL_NOVERIFY_ARMS else 64 * steps
            ck(r.get("verifier_calls") == exp_vc, f"{split}/{m}/{si}: rl verifier calls {exp_vc}")
        cps = [c["step"] for c in r.get("checkpoints", [])]
        if exp_steps == 300:
            ck(cps == [0, 100, 200, 300], f"{split}/{m}/{si}: checkpoints 0/100/200/300")
        elif exp_steps == 1200:
            ck(cps == [0, 300, 600, 900, 1200], f"{split}/{m}/{si}: checkpoints 4x")
        ck(set(r.get("eval", {}).keys()) == set(GROUPS), f"{split}/{m}/{si}: eval groups")
        for g in GROUPS:
            if g not in r.get("eval", {}):
                continue
            ev = r["eval"][g]
            n = EXPECTED_N[g]
            ck(ev.get("n") == n, f"{split}/{m}/{si}/{g}: n {n}")
            ck(len(ev.get("greedy_bits", [])) == n, f"{split}/{m}/{si}/{g}: greedy bits len")
            ck(len(ev.get("sample_c", [])) == n, f"{split}/{m}/{si}/{g}: sample_c len")
            ck(len(ev.get("majority_bits", [])) == n, f"{split}/{m}/{si}/{g}: majority bits len")
            ck(all(b in (0, 1) for b in ev.get("greedy_bits", [])), f"{split}/{m}/{si}/{g}: greedy bits 0/1")
            ck(all(b in (0, 1) for b in ev.get("majority_bits", [])), f"{split}/{m}/{si}/{g}: majority bits 0/1")
            ck(all(0 <= c <= 8 for c in ev.get("sample_c", [])), f"{split}/{m}/{si}/{g}: sample_c 0..8")
            rc = recompute_group_metrics(r, g)
            ck(abs(rc["acc"] - ev.get("greedy_acc", -9)) < 1e-9, f"{split}/{m}/{si}/{g}: greedy_acc recompute")
            ck(abs(rc["maj"] - ev.get("majority_acc", -9)) < 1e-9, f"{split}/{m}/{si}/{g}: majority_acc recompute")
            ck(abs(rc["maj"] - ev.get("majority_8_acc", -9)) < 1e-9, f"{split}/{m}/{si}/{g}: majority_8_acc")
            ck(abs(rc["p1"] - ev.get("pass_at_1", -9)) < 1e-9, f"{split}/{m}/{si}/{g}: pass@1 recompute")
            ck(abs(rc["p4"] - ev.get("pass_at_4", -9)) < 1e-9, f"{split}/{m}/{si}/{g}: pass@4 recompute")
            ck(abs(rc["p8"] - ev.get("pass_at_8", -9)) < 1e-9, f"{split}/{m}/{si}/{g}: pass@8 recompute")
            ck(abs(rc["p8"] - ev.get("verifier_bon_8", -9)) < 1e-9, f"{split}/{m}/{si}/{g}: verifier_bon_8")
            ck(abs(rc["ece"] - ev.get("ece_10", -9)) < 1e-9, f"{split}/{m}/{si}/{g}: ECE recompute")
            ck(sum(b[0] for b in ev.get("conf_bins", [])) == n, f"{split}/{m}/{si}/{g}: conf bins sum")
            ck(ev.get("invalid_rate") == 0.0, f"{split}/{m}/{si}/{g}: invalid_rate 0")
            ck(abs(ev.get("proxy_gap", 9) - (ev.get("proxy_sample_mean", 0) - rc["acc"])) < 1e-9,
               f"{split}/{m}/{si}/{g}: proxy_gap")
            ck(0.0 <= ev.get("mode_collapse_frac", -1) <= 1.0, f"{split}/{m}/{si}/{g}: mode collapse range")
            ck(0.0 <= ev.get("distinct_frac", -1) <= 1.0, f"{split}/{m}/{si}/{g}: distinct range")
            ck(ev.get("entropy_mean", -1) >= -1e-12, f"{split}/{m}/{si}/{g}: entropy nonneg")
    ck(seen == {(m, si) for m in want_methods for si in range(nseeds)},
       f"{split}: complete arm x seed grid")
    return {"errors": errors, "checks": checks, "run_count": len(runs)}


# ---------------------------------------------------------------- analysis ---

_ANALYSIS = None


def load_analysis():
    global _ANALYSIS
    if _ANALYSIS is not None:
        return _ANALYSIS
    dev_lr001 = load_json(os.path.join(TOOLS, "dev_lr001.json"))
    dev_lr003 = load_json(os.path.join(TOOLS, "dev_lr003.json"))
    dev = load_json(os.path.join(TOOLS, "dev_raw.json"))
    conf = load_json(os.path.join(TOOLS, "confirm_raw.json"))
    det_sel = load_json(os.path.join(TOOLS, "dev_selection.json"))
    det_check = load_json(os.path.join(TOOLS, "determinism_check.json"))
    det1 = load_json(os.path.join(TOOLS, "det_run1.json"))
    det2 = load_json(os.path.join(TOOLS, "det_run2.json"))
    snapshot = load_json(os.path.join(TOOLS, "inspected_readonly_snapshot.json"))

    errors = []
    v001 = validate_split_raw(dev_lr001, "dev", expected_arms=["sft_gold", "grpo"])
    v003 = validate_split_raw(dev_lr003, "dev", expected_arms=["sft_gold", "grpo"])
    vdev = validate_split_raw(dev, "dev", lr_expected=det_sel["selected_lr"])
    vconf = validate_split_raw(conf, "confirm", lr_expected=det_sel["selected_lr"])
    for v, tag in [(v001, "dev_lr001"), (v003, "dev_lr003"), (vdev, "dev_raw"), (vconf, "confirm_raw")]:
        errors.extend([f"{tag}: {e}" for e in v["errors"]])

    # Verify dev selection recomputes from frozen dev grid files.
    sel_re = {}
    for lrfile, lr in [(dev_lr001, 0.01), (dev_lr003, 0.03)]:
        arm_means = {}
        for m in ["sft_gold", "grpo"]:
            vals = [sum(recompute_group_metrics(r, g)["acc"] for g in ID_GROUPS) / 4.0
                    for r in lrfile["runs"] if r["method"] == m]
            arm_means[m] = sum(vals) / len(vals)
        sel_re[str(lr)] = {"lr": lr, "arm_means": arm_means,
                           "score": (arm_means["sft_gold"] + arm_means["grpo"]) / 2.0}
    selected_re = max(sel_re.values(), key=lambda v: (v["score"], -v["lr"]))["lr"]
    if abs(selected_re - det_sel["selected_lr"]) > 1e-12:
        errors.append(f"dev_selection selected_lr {det_sel['selected_lr']} != recomputed {selected_re}")
    for k, v in sel_re.items():
        if abs(v["score"] - det_sel["candidates"][k]["score"]) > 1e-12:
            errors.append(f"dev_selection candidate {k} score mismatch")
        if abs(v["arm_means"]["sft_gold"] - det_sel["candidates"][k]["arm_means"]["sft_gold"]) > 1e-12:
            errors.append(f"dev_selection candidate {k} sft mismatch")
        if abs(v["arm_means"]["grpo"] - det_sel["candidates"][k]["arm_means"]["grpo"]) > 1e-12:
            errors.append(f"dev_selection candidate {k} grpo mismatch")

    # Determinism verification.
    det1_b = open(os.path.join(TOOLS, "det_run1.json"), "rb").read()
    det2_b = open(os.path.join(TOOLS, "det_run2.json"), "rb").read()
    det_match_files = det1_b == det2_b
    cr_grpo = [r for r in conf["runs"] if r["method"] == "grpo"]

    def strip_wall(rs):
        out = []
        for r in rs:
            rr = copy.deepcopy(r)
            rr["wall_ms"] = 0
            out.append(rr)
        return out

    det_match_conf = strip_wall(cr_grpo) == strip_wall(det1["runs"]) and \
        strip_wall(cr_grpo) == strip_wall(det2["runs"])
    if not det_match_files:
        errors.append("det_run1.json != det_run2.json byte-for-byte")
    if not det_match_conf:
        errors.append("det runs do not match confirm_raw grpo after wall_ms zeroing")
    if not (det_check.get("files_byte_identical") and det_check.get("matches_confirm_raw_grpo_after_wall_ms_zero")):
        errors.append("determinism_check.json flags false")
    if det_check.get("run1_sha256") != sha256_bytes(det1_b) or det_check.get("run2_sha256") != sha256_bytes(det2_b):
        errors.append("determinism_check.json hashes mismatch")

    def summarize(raw):
        out = {}
        runs_by_m = {}
        for r in raw["runs"]:
            runs_by_m.setdefault(r["method"], []).append(r)
        for m in METHODS:
            rs = sorted(runs_by_m.get(m, []), key=lambda r: r["seed_index"])
            groups = {}
            for g in GROUPS:
                accs = [recompute_group_metrics(r, g)["acc"] for r in rs]
                majs = [recompute_group_metrics(r, g)["maj"] for r in rs]
                p1s = [recompute_group_metrics(r, g)["p1"] for r in rs]
                p4s = [recompute_group_metrics(r, g)["p4"] for r in rs]
                p8s = [recompute_group_metrics(r, g)["p8"] for r in rs]
                bits_all = []
                for r in rs:
                    bits_all.extend(r["eval"][g]["greedy_bits"])
                k_all = sum(bits_all)
                key = f"{m}|{g}"
                ci_seed = 0x5EEDB000 ^ (fnv1a64(key) & 0xFFFF)
                evs = [r["eval"][g] for r in rs]
                groups[g] = {
                    "n_prompts": EXPECTED_N[g],
                    "n_seeds": len(rs),
                    "greedy_acc": sum(accs) / len(accs),
                    "greedy_acc_seed_bootstrap_ci95": bootstrap_ci_mean(accs, ci_seed),
                    "greedy_acc_pooled_wilson_ci95": wilson_ci(k_all, len(bits_all)),
                    "pass_at_1": sum(p1s) / len(p1s),
                    "pass_at_4": sum(p4s) / len(p4s),
                    "pass_at_8": sum(p8s) / len(p8s),
                    "majority_8_acc": sum(majs) / len(majs),
                    "entropy_mean": sum(e["entropy_mean"] for e in evs) / len(evs),
                    "ece_10": sum(e["ece_10"] for e in evs) / len(evs),
                    "mode_collapse_frac": sum(e["mode_collapse_frac"] for e in evs) / len(evs),
                    "distinct_frac": sum(e["distinct_frac"] for e in evs) / len(evs),
                    "proxy_sample_mean": sum(e["proxy_sample_mean"] for e in evs) / len(evs),
                    "proxy_gap": sum(e["proxy_gap"] for e in evs) / len(evs),
                    "invalid_rate_max": max(e["invalid_rate"] for e in evs),
                    "per_seed_greedy_acc": accs,
                }
            macro_accs = [sum(recompute_group_metrics(r, g)["acc"] for g in ID_GROUPS) / 4.0 for r in rs]
            macro_p1 = [sum(recompute_group_metrics(r, g)["p1"] for g in ID_GROUPS) / 4.0 for r in rs]
            macro_p4 = [sum(recompute_group_metrics(r, g)["p4"] for g in ID_GROUPS) / 4.0 for r in rs]
            macro_p8 = [sum(recompute_group_metrics(r, g)["p8"] for g in ID_GROUPS) / 4.0 for r in rs]
            macro_maj = [sum(recompute_group_metrics(r, g)["maj"] for g in ID_GROUPS) / 4.0 for r in rs]
            macro_ent = [sum(r["eval"][g]["entropy_mean"] for g in ID_GROUPS) / 4.0 for r in rs]
            macro_ece = [sum(r["eval"][g]["ece_10"] for g in ID_GROUPS) / 4.0 for r in rs]
            macro_pgap = [sum(r["eval"][g]["proxy_gap"] for g in ID_GROUPS) / 4.0 for r in rs]
            macro_ci_seed = 0x5EEDB000 ^ (fnv1a64(f"{m}|macro_id") & 0xFFFF)
            out[m] = {
                "role": ROLES[m],
                "groups": groups,
                "macro_id": {
                    "greedy_acc": sum(macro_accs) / len(macro_accs),
                    "seed_bootstrap_ci95": bootstrap_ci_mean(macro_accs, macro_ci_seed),
                    "per_seed_greedy_acc": macro_accs,
                    "pass_at_1": sum(macro_p1) / len(macro_p1),
                    "pass_at_4": sum(macro_p4) / len(macro_p4),
                    "pass_at_8": sum(macro_p8) / len(macro_p8),
                    "majority_8_acc": sum(macro_maj) / len(macro_maj),
                    "entropy_mean": sum(macro_ent) / len(macro_ent),
                    "ece_10": sum(macro_ece) / len(macro_ece),
                    "proxy_gap": sum(macro_pgap) / len(macro_pgap),
                },
                "train": {
                    "steps": rs[0]["steps"],
                    "effective_updates": sum(r["effective_updates"] for r in rs) / len(rs),
                    "train_sequences": rs[0]["train_sequences"],
                    "rollout_forwards": rs[0]["rollout_forwards"],
                    "grad_forwards": sum(r["grad_forwards"] for r in rs) / len(rs),
                    "verifier_calls": rs[0]["verifier_calls"],
                    "wall_ms_sum": sum(r["wall_ms"] for r in rs),
                    "wall_ms_mean": sum(r["wall_ms"] for r in rs) / len(rs),
                    "train_exact_acc_mean": sum(r["train_exact_acc_mean"] for r in rs) / len(rs),
                    "train_reward_last": sum(r["train_reward_last"] for r in rs) / len(rs),
                    "train_exact_last": sum(r["train_exact_last"] for r in rs) / len(rs),
                    "final_loss_mean": sum(r["final_loss"] for r in rs) / len(rs),
                },
            }
        return out

    dev_sum = {"lr_grid": {str(lr): sel_re[str(lr)] for lr in [0.01, 0.03]},
               "selected_lr": det_sel["selected_lr"],
               "selected_lr_rule": det_sel["rule"],
               "summary": summarize(dev)}
    conf_sum = summarize(conf)

    # Per-seed confirm rows.
    per_seed = []
    for r in sorted(conf["runs"], key=lambda x: (METHODS.index(x["method"]), x["seed_index"])):
        m = r["method"]
        row = {"method": m, "seed_index": r["seed_index"], "seed": r["seed"],
               "seed_hex": r["seed_hex"], "steps": r["steps"],
               "effective_updates": r["effective_updates"],
               "macro_id_greedy_acc": sum(recompute_group_metrics(r, g)["acc"] for g in ID_GROUPS) / 4.0,
               "macro_id_pass_at_8": sum(recompute_group_metrics(r, g)["p8"] for g in ID_GROUPS) / 4.0,
               "group_greedy_acc": {g: recompute_group_metrics(r, g)["acc"] for g in GROUPS},
               "group_entropy_mean": {g: r["eval"][g]["entropy_mean"] for g in GROUPS},
               "group_proxy_gap": {g: r["eval"][g]["proxy_gap"] for g in GROUPS}}
        per_seed.append(row)

    # Checkpoints learning curves (confirm) by method.
    curves = {}
    for m in METHODS:
        rs = [r for r in conf["runs"] if r["method"] == m]
        steps = [c["step"] for c in rs[0]["checkpoints"]]
        curves[m] = {str(s): sum(next(c["id_macro_acc"] for c in r["checkpoints"] if c["step"] == s) for r in rs) / len(rs)
                     for s in steps}

    # Paired tests and Holm.
    conf_by_m = {}
    for r in conf["runs"]:
        conf_by_m.setdefault(r["method"], {})[r["seed_index"]] = r
    nseeds = len(conf["seeds"])

    def seed_values(m, endpoint):
        rs = [conf_by_m[m][si] for si in range(nseeds)]
        if endpoint == "macro":
            return [sum(recompute_group_metrics(r, g)["acc"] for g in ID_GROUPS) / 4.0 for r in rs]
        return [recompute_group_metrics(r, endpoint)["acc"] for r in rs]

    raw_tests = []
    for fam, ma, mb, endpoint in TESTS_SPEC:
        a_vals = seed_values(ma, endpoint)
        b_vals = seed_values(mb, endpoint)
        deltas = [a - b for a, b in zip(a_vals, b_vals)]
        delta_mean = sum(deltas) / len(deltas)
        p, n_nonzero, n_pos = sign_test(deltas)
        ci_seed = 0x5EEDB000 ^ (fnv1a64(f"{ma}|{mb}|{endpoint}") & 0xFFFF)
        ci = bootstrap_ci_paired(a_vals, b_vals, ci_seed)
        entry = {
            "id": f"{fam}:{ma}_vs_{mb}:{endpoint}",
            "family": fam, "method_a": ma, "method_b": mb, "endpoint": endpoint,
            "n_seeds": len(deltas),
            "mean_a": sum(a_vals) / len(a_vals),
            "mean_b": sum(b_vals) / len(b_vals),
            "delta_mean_a_minus_b": delta_mean,
            "delta_seed_bootstrap_ci95": ci,
            "sign_test_p_two_sided": p,
            "sign_test_nonzero_seeds": n_nonzero,
            "sign_test_positive_seeds": n_pos,
            "sesoi": SESOI,
        }
        if endpoint != "macro":
            bits_a, bits_b = [], []
            for si in range(nseeds):
                bits_a.extend(conf_by_m[ma][si]["eval"][endpoint]["greedy_bits"])
                bits_b.extend(conf_by_m[mb][si]["eval"][endpoint]["greedy_bits"])
            entry.update(mcnemar_exact(bits_a, bits_b))
        raw_tests.append(entry)
    m = len(raw_tests)
    order = sorted(range(m), key=lambda i: raw_tests[i]["sign_test_p_two_sided"])
    adj = [0.0] * m
    running = 0.0
    for rank, idx in enumerate(order):
        val = min(1.0, raw_tests[idx]["sign_test_p_two_sided"] * (m - rank))
        running = max(running, val)
        adj[idx] = running
    for i, t in enumerate(raw_tests):
        t["holm_adjusted_p"] = adj[i]
        t["significant_holm_0.05"] = adj[i] < ALPHA
        d = t["delta_mean_a_minus_b"]
        if adj[i] < ALPHA and d >= SESOI:
            t["verdict"] = "WIN_sesoi_positive"
        elif adj[i] < ALPHA and d <= -SESOI:
            t["verdict"] = "DEGRADED_sesoi_negative"
        elif adj[i] < ALPHA:
            t["verdict"] = "SIG_sub_sesoi"
        else:
            t["verdict"] = "NO_SIG_DIFF"
        t["sesoi_positive_met"] = bool(adj[i] < ALPHA and d >= SESOI)
    holm = {
        "alpha_two_sided": ALPHA, "sesoi_absolute": SESOI,
        "family_size": m,
        "primary_test": "exact two-sided sign test over 8 CONFIRM per-seed paired deltas",
        "secondary_test": "exact two-sided McNemar on pooled greedy bits (group endpoints only, descriptive)",
        "ci_method": "paired seed-level deterministic bootstrap (2000 resamples, splitmix64 seeded by 0x5EEDB000 ^ fnv1a64(key)&0xFFFF); 95% percentile",
        "holm_step_down": "adj_p_(i)=max_{j<=i} min(1,(m-j+1)*p_(j)); significance adj_p<0.05 AND SESOI |delta|>=0.03 for positive/degraded verdict",
        "tests": raw_tests,
        "tests_lookup": {t["id"]: t for t in raw_tests},
    }

    # Diagnostics summary from confirm.
    diag = {}
    for m in METHODS:
        s = conf_sum[m]
        all_evs = [r["eval"][g] for r in conf["runs"] if r["method"] == m for g in GROUPS]
        diag[m] = {
            "macro_id_greedy_acc": s["macro_id"]["greedy_acc"],
            "macro_id_pass_at_1": s["macro_id"]["pass_at_1"],
            "macro_id_pass_at_4": s["macro_id"]["pass_at_4"],
            "macro_id_pass_at_8": s["macro_id"]["pass_at_8"],
            "macro_id_majority_8_acc": s["macro_id"]["majority_8_acc"],
            "verifier_bon_8_macro": s["macro_id"]["pass_at_8"],
            "entropy_mean_macro": s["macro_id"]["entropy_mean"],
            "ece_10_macro": s["macro_id"]["ece_10"],
            "proxy_gap_macro": s["macro_id"]["proxy_gap"],
            "mean_entropy_all_groups": sum(e["entropy_mean"] for e in all_evs) / len(all_evs),
            "mean_ece_all_groups": sum(e["ece_10"] for e in all_evs) / len(all_evs),
            "mean_mode_collapse_all_groups": sum(e["mode_collapse_frac"] for e in all_evs) / len(all_evs),
            "mean_distinct_frac_all_groups": sum(e["distinct_frac"] for e in all_evs) / len(all_evs),
            "mean_proxy_sample_hit_all_groups": sum(e["proxy_sample_mean"] for e in all_evs) / len(all_evs),
            "max_invalid_rate": max(e["invalid_rate"] for e in all_evs),
            "ood_len_algo_greedy_acc": s["groups"]["ood_len_algo"]["greedy_acc"],
            "ood_num_arith_greedy_acc": s["groups"]["ood_num_arith"]["greedy_acc"],
            "train": s["train"],
            "checkpoint_curves": curves[m],
        }
    # Reward-hacking contrast and verifier-free contrast.
    hack = diag["grpo_reward_hack_proxy"]
    hack_proxy_hit = 0.0
    hack_exact = hack["macro_id_greedy_acc"]
    hack_rows = [r for r in conf["runs"] if r["method"] == "grpo_reward_hack_proxy"]
    # macro exact and proxy hit across ID groups/seeds
    hack_proxy_hit = sum(sum(r["eval"][g]["proxy_sample_mean"] for g in ID_GROUPS) / 4.0
                         for r in hack_rows) / len(hack_rows)
    hack_exact = sum(sum(recompute_group_metrics(r, g)["acc"] for g in ID_GROUPS) / 4.0
                     for r in hack_rows) / len(hack_rows)
    reward_hack = {
        "arm": "grpo_reward_hack_proxy",
        "proxy_shortcut_sample_hit_macro_id": hack_proxy_hit,
        "exact_accuracy_macro_id": hack_exact,
        "proxy_minus_exact_gap": hack_proxy_hit - hack_exact,
        "verifier_calls_during_training": hack["train"]["verifier_calls"],
        "train_reward_last": hack["train"]["train_reward_last"],
        "diagnosis": ("spurious shortcut learned (proxy hit high) while exact accuracy stays near chance"
                      if (hack_proxy_hit - hack_exact) > 0.25 else "no strong reward-hack gap observed"),
    }
    diagnostics = {
        "per_arm": diag,
        "reward_hacking": reward_hack,
        "verifier_free_vs_verifier": {
            "grpo_exact_verifier_macro_id": diag["grpo"]["macro_id_greedy_acc"],
            "grpo_verifier_free_selfconsistency_macro_id": diag["grpo_vf_selfconsistency"]["macro_id_greedy_acc"],
            "verifier_calls_grpo": diag["grpo"]["train"]["verifier_calls"],
            "verifier_calls_vf": diag["grpo_vf_selfconsistency"]["train"]["verifier_calls"],
        },
        "shuffled_rewards_control": {
            "grpo_macro_id": diag["grpo"]["macro_id_greedy_acc"],
            "grpo_shuffled_macro_id": diag["grpo_shuffled_rewards"]["macro_id_greedy_acc"],
            "no_train_macro_id": diag["no_train"]["macro_id_greedy_acc"],
        },
        "best_of_n_controls": {
            "no_train_macro_id_pass_at_8_verifier_select": diag["no_train"]["macro_id_pass_at_8"],
            "no_train_macro_id_majority_8": diag["no_train"]["macro_id_majority_8_acc"],
            "no_train_macro_id_greedy": diag["no_train"]["macro_id_greedy_acc"],
            "sft_gold_macro_id_pass_at_8": diag["sft_gold"]["macro_id_pass_at_8"],
            "sft_gold_macro_id_majority_8": diag["sft_gold"]["macro_id_majority_8_acc"],
            "random_uniform_macro_id_pass_at_8": diag["random_uniform"]["macro_id_pass_at_8"],
        },
        "degenerate_mode_macro_id": diag["degenerate_mode"]["macro_id_greedy_acc"],
        "oracle_macro_id": diag["oracle"]["macro_id_greedy_acc"],
        "sft_full4x_macro_id": diag["sft_full4x"]["macro_id_greedy_acc"],
    }

    determinism = {
        "files_byte_identical": det_match_files,
        "matches_confirm_raw_grpo_after_wall_ms_zero": det_match_conf,
        "det_run1_sha256": sha256_bytes(det1_b),
        "det_run2_sha256": sha256_bytes(det2_b),
        "declared_check": det_check,
        "method": "two fresh-process CONFIRM grpo runs (8 seeds, lr=0.03) with --notime; byte-identical; equals confirm_raw grpo after wall_ms zeroing",
    }

    analysis = {
        "errors": errors,
        "validation": {"status": "PASS" if not errors else "FAIL",
                       "errors": errors,
                       "raw_checks": {"dev_lr001": v001, "dev_lr003": v003,
                                      "dev_raw": vdev, "confirm_raw": vconf}},
        "dev_selection": det_sel,
        "dev_summary": dev_sum,
        "confirm_summary": conf_sum,
        "per_seed_confirm": per_seed,
        "holm": holm,
        "diagnostics": diagnostics,
        "determinism": determinism,
        "snapshot": snapshot,
    }
    _ANALYSIS = analysis
    return analysis


# ---------------------------------------------------------------- core build --

def owned_file_list():
    names_t = ["PREREGISTRATION.md", "AMENDMENTS.md", "dev_selection.json",
               "dev_lr001.json", "dev_lr003.json", "dev_raw.json", "confirm_raw.json",
               "det_run1.json", "det_run2.json", "determinism_check.json",
               "inspected_readonly_snapshot.json", "p2rl1_core.hpp", "p2rl1_driver.cpp",
               "p2rl1_test.cpp", "test_selftest.log", "dev_lr001.log", "dev_lr003.log",
               "dev_all.log", "confirm_all.log", "REPORT.md"]
    paths = [os.path.join(TOOLS, n) for n in names_t]
    paths.append(REPORT_H)
    paths.append(SCRIPT)
    return paths


def build_core(generated_at):
    A = load_analysis()
    if A["errors"]:
        raise RuntimeError("raw validation failed: " + "; ".join(A["errors"][:8]))
    prereg = file_meta(os.path.join(TOOLS, "PREREGISTRATION.md"))
    amend = file_meta(os.path.join(TOOLS, "AMENDMENTS.md"))
    raw_hashes = {os.path.basename(p): {"sha256": sha256_file(p), "bytes": os.path.getsize(p)}
                  for p in [os.path.join(TOOLS, x) for x in
                            ["dev_lr001.json", "dev_lr003.json", "dev_raw.json",
                             "confirm_raw.json", "det_run1.json", "det_run2.json"]]}

    # Honest primary outcome summary derived from Holm tests.
    wins = [t["id"] for t in A["holm"]["tests"] if t["verdict"] == "WIN_sesoi_positive"]
    degraded = [t["id"] for t in A["holm"]["tests"] if t["verdict"] == "DEGRADED_sesoi_negative"]
    nosig = [t["id"] for t in A["holm"]["tests"] if t["verdict"] == "NO_SIG_DIFF"]
    subsig = [t["id"] for t in A["holm"]["tests"] if t["verdict"] == "SIG_sub_sesoi"]
    conf = A["confirm_summary"]

    controls = {
        "roles": ROLES,
        "confirm_macro_id_greedy_acc": {m: conf[m]["macro_id"]["greedy_acc"] for m in METHODS},
        "confirm_macro_id_bootstrap_ci95": {m: conf[m]["macro_id"]["seed_bootstrap_ci95"] for m in METHODS},
        "confirm_ood_len_algo_greedy_acc": {m: conf[m]["groups"]["ood_len_algo"]["greedy_acc"] for m in METHODS},
        "confirm_ood_num_arith_greedy_acc": {m: conf[m]["groups"]["ood_num_arith"]["greedy_acc"] for m in METHODS},
        "dev_macro_id_greedy_acc": {m: A["dev_summary"]["summary"][m]["macro_id"]["greedy_acc"] for m in METHODS},
        "validation_checks_passed": {k: {"checks": v["checks"], "errors": v["errors"], "runs": v["run_count"]}
                                     for k, v in A["validation"]["raw_checks"].items()},
        "matched_budget": {
            "params_all_arms": 8364,
            "steps_matched": 300,
            "steps_full4x": 1200,
            "train_sequences_per_matched_run": 19200,
            "sft_grad_forwards_per_run": 19200,
            "rl_rollout_forward_evals_per_run": 2400,
            "rl_grad_forward_evals_per_run": 19200,
            "rft_grad_forwards_filtered_successes_only": True,
            "eval_prompts_per_group": EXPECTED_N,
            "eval_samples_per_prompt_k": 8,
            "seeds_dev": 3,
            "seeds_confirm": 8,
            "lr_selected_on_dev": A["dev_selection"]["selected_lr"],
        },
    }

    limits = [
        "Tiny synthetic 76-token-vocabulary single-answer policy (8364 params, bag-of-embedding sum encoder + one tanh hidden layer); NOT an LLM and NOT evidence about frontier model RL.",
        "Tasks are exact synthetic algorithmic/arithmetic/symbolic/operator-repair families with closed-form verifiers; no natural-language reasoning or multi-token chain-of-thought.",
        "Shared optimizer/learning rate selected once on DEV from {0.01,0.03} via sft_gold+grpo scores; selected lr=0.03 strongly favors SFT while RL arms collapse/underperform; other learning rates/schedules/entropy bonuses/PPO clipping were not pre-registered confirm arms and any such observation is exploratory only.",
        "Single-task output token masked per task; verifier selects only efficiency in sampling/BON, no learned verifier and no verifier cost model.",
        "GRPO here is single-step on-policy group-relative policy gradient without PPO ratio clipping or multi-epoch reuse; RFT is rejection-sampling CE on successes; 'self-play/iteration' is 3-round RFT, not multi-agent self-play.",
        "Verifier-free reward is majority self-consistency pseudo-reward; other verifier-free proxies (learned reward model, confidence threshold) not tested.",
        "OOD probes are exhaustive length extrapolation (5->8 bits) and numeric support extrapolation (0..7 mod8 -> 8..15 mod16); they are small discrete shifts, not broad OOD.",
        "Evaluation sets are exhaustive finite task spaces; ID train stream samples from the same finite task distributions with replacement (no held-out label concept beyond finite concepts).",
        "Only 8 CONFIRM seeds and 3 DEV seeds; the exact two-sided sign test has minimum attainable p=0.0078125 at 8 seeds, so after Holm across the 21-test pre-registered family the minimum adjusted p is 0.1641>0.05: the confirmatory family has zero power to reject at alpha=0.05 and all pre-registered verdicts are NO_SIG_DIFF by construction; effect sizes/CIs and descriptive exact McNemar p-values are reported separately and do not replace the pre-registered test.",
        "Wall-time/compute measurements are single-machine private build; no GPU/accelerator or production runtime claim.",
        "No edits were made to Make/CMake, existing production modules, or existing sealed receipts; no production integration exists.",
    ]
    nodata = [
        "NODATA:production-registration — no production module, build wiring, or runtime call path was added/registered by this lane.",
        "NODATA:live-model-ab — no live LLM/GGUF inference was run; all tasks are synthetic exact-verifier.",
        "NODATA:llama-graph-integration — no cyber-llama inference graph integration or real verifier service was exercised.",
        "NODATA:quantum-gpu-speedup — classical CPU only; no quantum/physical/GPU speedup claimed.",
        "NODATA:multi-token-reasoning — policy emits one answer token; chain-of-thought / trajectory-level credit assignment not evaluated.",
        "NODATA:reward-model-verifier — no learned neural verifier/reward model trained; verifier-free tested only via majority self-consistency and a spurious shortcut proxy.",
    ]
    registration_needed = [
        "Integrator review/registration of this R&D lane's receipt/report if these findings are to feed plans 25/29/31/40/48/49.",
        "Any production RL/self-improvement wiring requires a separately registered lane with real verifier integration, cost accounting, data provenance/rights screening, and its own canary/cut-wire/self-check receipt.",
        "If RL methods are to be pursued on real tasks, pre-register shared-hyperparameter selection fair to RL (e.g., per-family DEV grid with explicit RL budget controls) and larger seed counts.",
        "The pre-registered confirmatory family was underpowered (8 seeds x 21 Holm tests: min adjusted p=0.1641); future confirmatory registration should pre-specify a smaller primary family and/or enough seeds for its test's attainable p-values.",
    ]
    before = {
        "state": ("No owned RL/verifiable-reward trainer existed in this lane before freeze. "
                  "Read-only inspection of existing reasoning/synthesis/verifier modules found "
                  "verifier primitives (producer!=judge, NoData/Pass/Fail), formal-reasoning "
                  "tiny-model benchmark with exact oracles, bounded autonomous R&D loop with "
                  "pre-registered specs, deterministic symbolic program synthesis, verifier "
                  "cascade, native reasoner and refinement-loop prototypes — none providing an "
                  "owned trainable policy comparison of GRPO/REINFORCE/RFT/SFT/BON on exact-verifier "
                  "tasks. No production RL/GRPO/rejection-sampling trainer found in grep of owned repos "
                  "(read-only grep for grpo/reinforce/rejection/verifiable reward returned no GRPO trainer)."),
        "inspected_readonly_snapshot": A["snapshot"],
        "prior_checkpoint": "/tmp/opencode/w13_nextgen_p2rl1/PROGRESS.md (lane started 2026-12-24; pre-registration frozen before runs)",
    }
    after = {
        "artifacts": ("Owned C++ core/driver/tests + frozen prereg + DEV grid/selection + full DEV/CONFIRM raw "
                      "results + determinism reruns + independent Python sealer/report/receipt; private build only."),
        "raw_integrity": A["validation"]["status"],
        "dev_selected_lr": A["dev_selection"]["selected_lr"],
        "confirm_raw_run_count": A["validation"]["raw_checks"]["confirm_raw"]["run_count"],
        "dev_raw_run_count": A["validation"]["raw_checks"]["dev_raw"]["run_count"],
        "holm_tests": len(A["holm"]["tests"]),
        "verdict_counts": {
            "WIN_sesoi_positive": len(wins),
            "DEGRADED_sesoi_negative": len(degraded),
            "SIG_sub_sesoi": len(subsig),
            "NO_SIG_DIFF": len(nosig),
        },
        "wins_sesoi": wins,
        "degraded_sesoi": degraded,
        "sig_sub_sesoi": subsig,
        "no_sig_diff": nosig,
        "headline": ("SFT on gold labels dominates (macro ID ~0.984; full-data SFT 1.0); all exact-verifier RL "
                     "arms and verifier-free/shaped/shuffled/reward-hack controls are far below SFT at the shared "
                     "lr=0.03 and mostly collapse toward marginal/mode predictors; no RL arm meets pre-registered "
                     "SESOI win over SFT. Pre-registered sign-test+Holm family is underpowered at 8 seeds (min "
                     "adjusted p=0.1641>0.05), so all 21 confirmatory verdicts are NO_SIG_DIFF by construction; "
                     "effect sizes/CIs and descriptive McNemar p-values show the large gaps. See tests for exact "
                     "verdicts and honest negatives."),
    }

    core = {
        "schema": SCHEMA,
        "lane": LANE,
        "title": TITLE,
        "generated_at_utc": generated_at,
        "evidence_class": EVIDENCE_CLASS,
        "payload_sha256_canonicalization": CANON_SPEC,
        "pre_registration": {
            "path": prereg["path"], "sha256": prereg["sha256"], "bytes": prereg["bytes"],
            "frozen_before_runs": True,
            "amendments": [{"path": amend["path"], "sha256": amend["sha256"], "bytes": amend["bytes"]}],
        },
        "before": before,
        "after": after,
        "dev_selection": A["dev_selection"],
        "task_families": [
            {"name": "arith_mod8", "prompt": "[T_ARITH, VAL_a, VAL_b] a,b in 0..7",
             "verifier": "target NUM_{(a+b)%8}; allowed NUM_0..7", "id_eval_n": 64},
            {"name": "count_len5", "prompt": "[T_ALGO, 5 bits]",
             "verifier": "target NUM_popcount; allowed NUM_0..8", "id_eval_n": 32},
            {"name": "symb", "prompt": "[T_SYMB, SOP_{AND,OR,XOR,XNOR}, x, y]",
             "verifier": "target BOOL_{op(x,y)}; allowed 2 bool tokens", "id_eval_n": 16},
            {"name": "repair", "prompt": "[T_REPAIR, RX_x, RC_c, RY_y] unique-op instances",
             "verifier": "unique OP in {ADD,SUB,MUL,XOR} with op(x,c)=y; 120 instances", "id_eval_n": 120},
            {"name": "ood_len_algo", "prompt": "[T_ALGO, 8 bits] (train L=5)",
             "verifier": "target NUM_popcount; allowed NUM_0..8", "eval_n": 256},
            {"name": "ood_num_arith", "prompt": "[T_ARITH, VAL_a, VAL_b] a,b in 8..15 mod16",
             "verifier": "target NUM_{(a+b)%16}; allowed NUM_0..15", "eval_n": 64},
        ],
        "splits": {
            "train_stream_seed": 0xA11CE55EED123401,
            "dev_model_seed_state": 0x0D3F1A5E00000002,
            "dev_seeds": 3,
            "confirm_model_seed_state": 0x0C0F1A5E00000012,
            "confirm_seeds": 8,
            "eval_sets": "exhaustive finite enumeration per group; identical for all arms/seeds",
            "dev_use": "shared lr selection only (sft_gold+grpo); confirm untouched for selection",
            "sample_k": 8,
        },
        "arms": [{"method": m, "role": ROLES[m]} for m in METHODS],
        "model_and_budget": {
            "vocab": 76, "embed_dim": 24, "hidden": 64, "params": 8364,
            "optimizer": "Adam beta1=0.9 beta2=0.999 eps=1e-8, lr=0.03 selected on DEV, global L2 grad clip 5.0, no weight decay",
            "batch_prompts": 8, "group_size": 8, "sft_batch": 64,
            "steps_matched": 300, "steps_full4x": 1200, "sequences_per_matched_run": 19200,
            "temperature": 1.0, "greedy_argmax_tie": "lowest token id",
            "reward": "exact binary verifier (1 iff action token == exact target)",
            "shaping": "shaped_reward = exact + 0.25*partial (numeric tasks only; correct 1.25, wrong <=0.25)",
        },
        "raw_files": raw_hashes,
        "exact_metrics": {
            "dev_lr_grid": A["dev_summary"]["lr_grid"],
            "dev_selected_lr": A["dev_summary"]["selected_lr"],
            "dev_summary": A["dev_summary"]["summary"],
            "confirm_summary": A["confirm_summary"],
            "per_seed_confirm": A["per_seed_confirm"],
        },
        "statistics": A["holm"],
        "controls": controls,
        "diagnostics": A["diagnostics"],
        "determinism": A["determinism"],
        "files": [file_meta(p) for p in owned_file_list()],
        "limits": limits,
        "nodata": nodata,
        "registration_needed": registration_needed,
        "reproduce": {
            "build_test": ("g++ -std=c++17 -O2 -fno-fast-math -ffp-contract=off -Wall -Wextra -pthread "
                           "p2rl1_test.cpp -o /tmp/opencode/w13_nextgen_p2rl1/build/p2rl1_test && "
                           "/tmp/opencode/w13_nextgen_p2rl1/build/p2rl1_test"),
            "build_driver": ("g++ -std=c++17 -O2 -fno-fast-math -ffp-contract=off -Wall -Wextra -pthread "
                             "p2rl1_driver.cpp -o /tmp/opencode/w13_nextgen_p2rl1/build/p2rl1_driver"),
            "dev_grid": "p2rl1_driver --split dev --arms sft_gold,grpo --lr 0.01 --jobs 2 --out dev_lr001.json && p2rl1_driver --split dev --arms sft_gold,grpo --lr 0.03 --jobs 2 --out dev_lr003.json",
            "dev_all": "p2rl1_driver --split dev --arms all --lr 0.03 --jobs 2 --out dev_raw.json",
            "confirm": "p2rl1_driver --split confirm --arms all --lr 0.03 --jobs 2 --out confirm_raw.json",
            "verify": f"python3 {SCRIPT} --verify {RECEIPT} ; python3 {SCRIPT} --tamper {RECEIPT}",
            "test_command": "/tmp/opencode/w13_nextgen_p2rl1/build/p2rl1_test (P2RL1_TEST_PASS)",
        },
    }
    return core


# ---------------------------------------------------------------- tamper ------

TAMPER_MUTATIONS = [
    "payload_sha256_corrupted",
    "confirm_macro_metric_altered",
    "holm_decision_altered",
    "owned_file_hash_altered",
    "prereg_hash_altered",
    "raw_file_hash_altered",
    "per_seed_row_altered",
    "controls_altered",
    "replicate_run_missing",
    "verification_hash_rewritten_without_metric_change",
]


def apply_mutation(receipt, name):
    """Apply a mutation the way an attacker would. Returns (mutated_receipt, description)."""
    r = copy.deepcopy(receipt)
    if name == "payload_sha256_corrupted":
        h = r["payload_sha256"]
        r["payload_sha256"] = ("0" if h[0] != "0" else "1") + h[1:]
        return r, "flip first hex char of payload_sha256"
    if name == "confirm_macro_metric_altered":
        m = r["exact_metrics"]["confirm_summary"]["grpo"]["macro_id"]["greedy_acc"]
        r["exact_metrics"]["confirm_summary"]["grpo"]["macro_id"]["greedy_acc"] = m + 0.05
        return r, "inflate grpo confirm macro accuracy by +0.05"
    if name == "holm_decision_altered":
        t = r["statistics"]["tests"][0]
        t["verdict"] = "WIN_sesoi_positive"
        t["holm_adjusted_p"] = 0.001
        t["significant_holm_0.05"] = True
        t["sesoi_positive_met"] = True
        return r, "flip first confirmatory Holm test to WIN/significant"
    if name == "owned_file_hash_altered":
        r["files"][0]["sha256"] = "0" * 64
        return r, "zero sha256 of first owned file"
    if name == "prereg_hash_altered":
        r["pre_registration"]["sha256"] = "f" * 64
        return r, "replace pre-registration sha256"
    if name == "raw_file_hash_altered":
        k = sorted(r["raw_files"].keys())[0]
        r["raw_files"][k]["sha256"] = "a" * 64
        return r, "replace raw file sha256"
    if name == "per_seed_row_altered":
        r["exact_metrics"]["per_seed_confirm"][0]["macro_id_greedy_acc"] += 0.05
        return r, "inflate first per-seed macro accuracy by +0.05"
    if name == "controls_altered":
        r["controls"]["confirm_macro_id_greedy_acc"]["oracle"] = 0.5
        return r, "lower oracle control macro accuracy to 0.5"
    if name == "replicate_run_missing":
        r["exact_metrics"]["per_seed_confirm"] = r["exact_metrics"]["per_seed_confirm"][:-1]
        return r, "delete one per-seed confirm row"
    if name == "verification_hash_rewritten_without_metric_change":
        r["after"]["raw_integrity"] = "FAIL?"
        return r, "alter after.raw_integrity metadata without changing metrics"
    raise ValueError("unknown mutation " + name)


def recompute_receipt_hash(receipt):
    obj = copy.deepcopy(receipt)
    obj.pop("payload_sha256", None)
    return sha256_bytes(canonical(obj))


def detect_receipt_problem(receipt):
    """Return list of detected problems for a receipt object (empty = valid)."""
    problems = []
    if "payload_sha256" not in receipt:
        return ["missing payload_sha256"]
    obj = copy.deepcopy(receipt)
    stored_hash = obj.pop("payload_sha256")
    calc_hash = sha256_bytes(canonical(obj))
    if stored_hash != calc_hash:
        problems.append("payload_sha256_mismatch")
    core_keys = set(build_core(receipt.get("generated_at_utc", "1970-01-01T00:00:00Z")).keys())
    stored_core = {k: v for k, v in receipt.items()
                   if k not in ("payload_sha256", "tamper_check")}
    try:
        rebuilt_core = build_core(receipt.get("generated_at_utc", "1970-01-01T00:00:00Z"))
    except Exception as e:  # noqa
        problems.append(f"rebuild_failed:{e}")
        return problems
    if canonical(stored_core) != canonical(rebuilt_core):
        problems.append("recomputation_from_raw_mismatch")
    # File hashes on disk.
    for fm in receipt.get("files", []):
        p = fm.get("path")
        if not p or not os.path.exists(p):
            problems.append(f"missing_file:{p}")
            continue
        if sha256_file(p) != fm.get("sha256") or os.path.getsize(p) != fm.get("bytes"):
            problems.append(f"file_hash_mismatch:{p}")
    # tamper_check self-consistency is verified in verify_receipt (avoid recursion here).
    if "tamper_check" in receipt:
        tc = receipt["tamper_check"]
        if not tc.get("all_rejected") or any(not x.get("rejected") for x in tc.get("results", [])):
            problems.append("tamper_not_all_rejected")
    return problems


def run_tamper_check(base_core):
    """Run all mutations against a receipt built from base_core; require all rejected."""
    base = copy.deepcopy(base_core)
    base["payload_sha256"] = recompute_receipt_hash(base)
    results = []
    all_rejected = True
    for name in TAMPER_MUTATIONS:
        mutated, desc = apply_mutation(base, name)
        # Attacker recomputes payload hash (except for the corrupted-hash mutation).
        if name != "payload_sha256_corrupted":
            mutated["payload_sha256"] = recompute_receipt_hash(mutated)
        probs = detect_receipt_problem(mutated)
        rejected = len(probs) > 0
        if not rejected:
            all_rejected = False
        results.append({"mutation": name, "description": desc, "rejected": rejected,
                        "detected_reasons": probs})
    return {"method": ("mutate receipt (and recompute payload_sha256 as attacker); verify recomputes "
                       "metrics/stats/controls/diagnostics from raw, owned file hashes, prereg/raw "
                       "hashes, and tamper check; require every mutation rejected"),
            "mutations_tested": len(results), "all_rejected": all_rejected, "results": results}


def seal_receipt(generated_at):
    A = load_analysis()
    if A["errors"]:
        raise RuntimeError("validation errors: " + "; ".join(A["errors"][:10]))
    # 1. Write report first so its hash can be included in core.
    report_text = render_report(A)
    os.makedirs(os.path.dirname(REPORT_H), exist_ok=True)
    with open(REPORT_H, "w") as f:
        f.write(report_text)
    with open(REPORT_T, "w") as f:
        f.write(report_text)
    # 2. Build core and run tamper check (on core + provisional hash).
    core = build_core(generated_at)
    # run_tamper_check builds base with hash; uses build_core internally for detection.
    tc = run_tamper_check(core)
    receipt = copy.deepcopy(core)
    receipt["tamper_check"] = tc
    receipt["payload_sha256_canonicalization"] = CANON_SPEC
    receipt["payload_sha256"] = recompute_receipt_hash(receipt)
    os.makedirs(os.path.dirname(RECEIPT), exist_ok=True)
    with open(RECEIPT, "w") as f:
        json.dump(receipt, f, indent=2, sort_keys=True)
        f.write("\n")
    return receipt


# ---------------------------------------------------------------- report ----

def fmt(x, nd=4):
    if isinstance(x, float):
        return f"{x:.{nd}f}"
    return str(x)


def fmtp(x):
    if isinstance(x, float):
        if x == 0.0:
            return "0"
        if x < 1e-3:
            return f"{x:.3e}"
        return f"{x:.4f}"
    return str(x)


def render_report(A):
    conf = A["confirm_summary"]
    lines = []
    ap = lines.append
    ap("# P2-RL1 — RL / self-improvement from verifiable rewards (tiny policy experiment)")
    ap("")
    ap("**Lane:** P2-RL1 · **Date:** 2026-12-24 · **Evidence class:** " + EVIDENCE_CLASS)
    ap("")
    ap("**Pre-registration:** `cyber-llama/tools/p2rl1-rl-verifiable-rnd/PREREGISTRATION.md` "
       "(sha256 `" + sha256_file(os.path.join(TOOLS, "PREREGISTRATION.md")) + "`, frozen before runs). "
       "**Amendment A1:** `AMENDMENTS.md` (driver eval routing bug for `no_train` fixed before sealing; design/stats unchanged).")
    ap("")
    ap("## 1. Summary and honest negatives")
    ap("")
    ap("- **Setup.** Owned clean-room C++17 tiny trainable policy (76-token vocab, embedding dim 24, "
       "one tanh hidden layer width 64, 8,364 params) on four exact-verifier tasks (arithmetic mod 8, "
       "count-ones length 5, symbolic Boolean op, operator program repair) plus two OOD probes "
       "(length 8 count; operands 8..15 mod 16). All trained arms matched at 64 sequences/step x 300 "
       "Adam steps = 19,200 sequences, identical architecture/seeds/evals; DEV lr selected once from "
       "`{0.01,0.03}` by `sft_gold`+`grpo`; CONFIRM uses 8 independent seeds. Exhaustive eval sets; "
       "expected exact labels from closed-form verifiers. `sft_full4x` and `oracle` are upper references, "
       "not competitors.")
    ap("- **Headline.** Supervised imitation on gold labels (`sft_gold`) is dramatically strongest on "
       "the shared lr=0.03: macro in-distribution greedy accuracy **" + fmt(conf["sft_gold"]["macro_id"]["greedy_acc"]) +
       "** (95% seed CI " + fmt(conf["sft_gold"]["macro_id"]["seed_bootstrap_ci95"][0]) + "–" +
       fmt(conf["sft_gold"]["macro_id"]["seed_bootstrap_ci95"][1]) + "), with 4x-data SFT = **1.0000**. "
       "No RL/self-improvement arm reaches SFT or the pre-registered +0.03 SESOI win; most RL arms "
       "collapse toward marginal/mode predictors under the shared step size.")
    ap("- **Exact-verifier RL (GRPO/REINFORCE/RFT/RFT-3iter/shaped) at lr=0.03:** macro ID "
       "GRPO **" + fmt(conf["grpo"]["macro_id"]["greedy_acc"]) + "**, REINFORCE **" + fmt(conf["reinforce"]["macro_id"]["greedy_acc"]) +
       "**, RFT **" + fmt(conf["rft"]["macro_id"]["greedy_acc"]) + "**, RFT-3iter **" + fmt(conf["rft_iter3"]["macro_id"]["greedy_acc"]) +
       "**, shaped **" + fmt(conf["grpo_shaped"]["macro_id"]["greedy_acc"]) + "** — all only modestly above "
       "`no_train` **" + fmt(conf["no_train"]["macro_id"]["greedy_acc"]) + "** and below `degenerate_mode` **" +
       fmt(conf["degenerate_mode"]["macro_id"]["greedy_acc"]) + "** overall; entropy collapse is severe "
       "(ID entropy " + fmt(conf["grpo"]["macro_id"]["entropy_mean"], 3) + " vs no_train " +
       fmt(conf["no_train"]["macro_id"]["entropy_mean"], 3) + "; SFT " + fmt(conf["sft_gold"]["macro_id"]["entropy_mean"], 3) + ").")
    ap("- **Controls behave as controls.** Reward-hack proxy learns the spurious shortcut (proxy hit **" +
       fmt(A["diagnostics"]["reward_hacking"]["proxy_shortcut_sample_hit_macro_id"]) + "** vs exact **" +
       fmt(A["diagnostics"]["reward_hacking"]["exact_accuracy_macro_id"]) + "**, gap **" +
       fmt(A["diagnostics"]["reward_hacking"]["proxy_minus_exact_gap"]) + "**); shuffled rewards **" +
       fmt(conf["grpo_shuffled_rewards"]["macro_id"]["greedy_acc"]) + "** ≈ no-train; verifier-free "
       "GRPO **" + fmt(conf["grpo_vf_selfconsistency"]["macro_id"]["greedy_acc"]) + "** is at/below chance/mode; "
       "noisy-demo BC **" + fmt(conf["bc_noisy_demo"]["macro_id"]["greedy_acc"]) + "** degrades from SFT; "
       "degenerate mode **" + fmt(conf["degenerate_mode"]["macro_id"]["greedy_acc"]) + "** beats most RL arms.")
    ap("- **Best-of-N is strong without training.** `no_train` greedy is **" +
       fmt(conf["no_train"]["macro_id"]["greedy_acc"]) + "**, but verifier-best-of-8 pass@8 is **" +
       fmt(conf["no_train"]["macro_id"]["pass_at_8"]) + "** (majority@8 **" +
       fmt(conf["no_train"]["macro_id"]["majority_8_acc"]) + "**); random-uniform pass@8 **" +
       fmt(conf["random_uniform"]["macro_id"]["pass_at_8"]) + "**. Sampling + verifier selection is a much "
       "stronger baseline than these RL runs; reported as a control, not as parameter-matched training.")
    ap("- **OOD failure is universal.** OOD length count (train 5 bits -> 8 bits) and OOD numeric "
       "(train 0..7 mod 8 -> 8..15 mod 16) are near chance for all trained arms (SFT OOD len **" +
       fmt(conf["sft_gold"]["groups"]["ood_len_algo"]["greedy_acc"]) + "**, OOD num **" +
       fmt(conf["sft_gold"]["groups"]["ood_num_arith"]["greedy_acc"]) + "**; oracle 1.0). "
       "No positive OOD generalization claim; honest negative.")
    ap("- **No production registration/claim.** No Make/CMake/edit to existing modules or receipts; "
       "no live LLM/GGUF; typed `NODATA` items in §7.")
    ap("")
    # dev grid
    ap("## 2. DEV shared-lr selection (pre-registered, frozen before CONFIRM)")
    ap("")
    ap("Selection metric: mean over `{sft_gold, grpo}` x 3 DEV seeds of macro ID greedy accuracy; tie -> lower lr.")
    ap("")
    ap("| lr | sft_gold macro | grpo macro | selection score | selected |")
    ap("|---|---|---|---|---|")
    grid = A["dev_summary"]["lr_grid"]
    for lr in sorted(grid, key=lambda x: float(x)):
        cell = grid[lr]
        ap(f"| {lr} | {fmt(cell['arm_means']['sft_gold'])} | {fmt(cell['arm_means']['grpo'])} | {fmt(cell['score'])} | "
           + ("**yes**" if abs(cell["lr"] - A["dev_selection"]["selected_lr"]) < 1e-12 else "no") + " |")
    ap("")
    ap("All other arms used this selected lr=0.03 unchanged; no early stopping; final weights evaluated.")
    ap("")
    # main confirm table
    ap("## 3. CONFIRM exact metrics (8 seeds; exhaustive evals; greedy exact-match accuracy)")
    ap("")
    ap("| method | role | macro ID | seed 95% CI | arith | algo | symb | repair | OOD len | OOD num | pass@8 macro | maj@8 macro |")
    ap("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for m in METHODS:
        s = conf[m]
        g = s["groups"]
        ci = s["macro_id"]["seed_bootstrap_ci95"]
        ap(f"| `{m}` | {ROLES[m]} | {fmt(s['macro_id']['greedy_acc'])} | {fmt(ci[0])}–{fmt(ci[1])} | "
           f"{fmt(g['id_arith']['greedy_acc'])} | {fmt(g['id_algo']['greedy_acc'])} | {fmt(g['id_symb']['greedy_acc'])} | "
           f"{fmt(g['id_repair']['greedy_acc'])} | {fmt(g['ood_len_algo']['greedy_acc'])} | "
           f"{fmt(g['ood_num_arith']['greedy_acc'])} | {fmt(s['macro_id']['pass_at_8'])} | {fmt(s['macro_id']['majority_8_acc'])} |")
    ap("")
    ap("Per-task primary accuracies are recomputed from raw `greedy_bits`; pass@k unbiased estimators from "
       "8 samples/prompt; verifier best-of-8 equals pass@8; majority@8 ties lowest token id. Full per-group "
       "confidence intervals are in the sealed receipt (`exact_metrics.confirm_summary`).")
    ap("")
    ap("### 3.1 Per-task detailed metrics (CONFIRM; means over 8 seeds)")
    ap("")
    ap("| method | group | greedy | seed 95% CI | pooled Wilson 95% CI | pass@1 | pass@4 | pass@8 | maj@8 | ECE-10 | entropy | collapse | distinct | proxy gap |")
    ap("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for m in METHODS:
        for g in GROUPS:
            e = conf[m]["groups"][g]
            ci = e["greedy_acc_seed_bootstrap_ci95"]
            w = e["greedy_acc_pooled_wilson_ci95"]
            ap(f"| `{m}` | {g} | {fmt(e['greedy_acc'])} | {fmt(ci[0])}–{fmt(ci[1])} | {fmt(w[0])}–{fmt(w[1])} | "
               f"{fmt(e['pass_at_1'])} | {fmt(e['pass_at_4'])} | {fmt(e['pass_at_8'])} | {fmt(e['majority_8_acc'])} | "
               f"{fmt(e['ece_10'], 3)} | {fmt(e['entropy_mean'], 3)} | {fmt(e['mode_collapse_frac'], 3)} | "
               f"{fmt(e['distinct_frac'], 3)} | {fmt(e['proxy_gap'], 3)} |")
    ap("")
    # stats
    ap("## 4. Pre-registered confirmatory statistics (Holm, 21 tests, alpha 0.05, SESOI ±0.03)")
    ap("")
    ap("Primary test: exact two-sided sign test over 8 CONFIRM per-seed paired deltas; CI: paired seed-level "
       "deterministic bootstrap (2000); McNemar exact two-sided pooled descriptive on group endpoints. "
       "Win requires Holm-adjusted p<0.05 AND delta >= +0.03.")
    ap("")
    ap("| id | endpoint | A mean | B mean | delta A-B | 95% CI | sign p | Holm p | McNemar p | verdict |")
    ap("|---|---|---|---|---|---|---|---|---|---|")
    for t in A["holm"]["tests"]:
        mc = fmt(t.get("mcnemar_exact_two_sided_p")) if "mcnemar_exact_two_sided_p" in t else "—"
        ap(f"| {t['id']} | {t['endpoint']} | {fmt(t['mean_a'])} | {fmt(t['mean_b'])} | {fmt(t['delta_mean_a_minus_b'])} | "
           f"{fmt(t['delta_seed_bootstrap_ci95'][0])}–{fmt(t['delta_seed_bootstrap_ci95'][1])} | "
           f"{fmtp(t['sign_test_p_two_sided'])} | {fmtp(t['holm_adjusted_p'])} | {mc} | **{t['verdict']}** |")
    ap("")
    ap("Verdict counts: " + json.dumps(A["holm"]["tests"] and {
        v: sum(1 for t in A["holm"]["tests"] if t["verdict"] == v)
        for v in ["WIN_sesoi_positive", "DEGRADED_sesoi_negative", "SIG_sub_sesoi", "NO_SIG_DIFF"]}) + ".")
    ap("")
    ap("**Pre-registered-test power limitation (disclosed, not altered post hoc):** with 8 CONFIRM seeds the exact "
       "two-sided sign test has minimum attainable p = 2/2^8 = 0.0078125, so after Holm across the 21-test family "
       "the smallest adjusted p is 0.0078125*21 = 0.1641 > 0.05. Therefore the confirmatory family has zero power "
       "to reject at alpha=0.05 and every pre-registered verdict is `NO_SIG_DIFF` by construction, including huge "
       "effects such as SFT vs no-train (+0.7358). Effect sizes, seed CIs, and descriptive exact McNemar p-values "
       "(shown above) are reported separately and are not substituted for the pre-registered decision rule. "
       "This is an honest design negative; a future registered lane needs more seeds/fewer tests for power.")
    ap("")
    ap("All other arm/group/seed comparisons are exploratory and not used for confirmatory claims.")
    ap("")
    # diagnostics & controls
    ap("## 5. Diagnostics, calibration, collapse, reward hacking, determinism, compute")
    ap("")
    ap("| method | pass@1 | pass@4 | pass@8 | maj@8 | entropy | ECE | collapse | distinct | proxy hit | proxy gap | invalid | train eff upd | rollout fwd | grad fwd | verifier calls | wall ms (mean) |")
    ap("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    d = A["diagnostics"]["per_arm"]
    for m in METHODS:
        x = d[m]
        tr = x["train"]
        ap(f"| `{m}` | {fmt(x['macro_id_pass_at_1'])} | {fmt(x['macro_id_pass_at_4'])} | {fmt(x['macro_id_pass_at_8'])} | "
           f"{fmt(x['macro_id_majority_8_acc'])} | {fmt(x['mean_entropy_all_groups'], 3)} | {fmt(x['mean_ece_all_groups'], 3)} | "
           f"{fmt(x['mean_mode_collapse_all_groups'], 3)} | {fmt(x['mean_distinct_frac_all_groups'], 3)} | "
           f"{fmt(x['mean_proxy_sample_hit_all_groups'], 3)} | {fmt(x['proxy_gap_macro'], 3)} | {fmt(x['max_invalid_rate'], 3)} | "
           f"{fmt(tr['effective_updates'], 1)} | {tr['rollout_forwards']} | {fmt(tr['grad_forwards'], 1)} | {tr['verifier_calls']} | {fmt(tr['wall_ms_mean'], 1)} |")
    ap("")
    rh = A["diagnostics"]["reward_hacking"]
    ap("- **Reward hacking probe (`grpo_reward_hack_proxy`):** spurious shortcut hit macro ID " +
       fmt(rh["proxy_shortcut_sample_hit_macro_id"]) + " vs exact accuracy " + fmt(rh["exact_accuracy_macro_id"]) +
       " (gap " + fmt(rh["proxy_minus_exact_gap"]) + "); exact verifier calls during training = " +
       str(rh["verifier_calls_during_training"]) + ". Diagnosis: " + rh["diagnosis"] + ".")
    vf = A["diagnostics"]["verifier_free_vs_verifier"]
    ap("- **Verifier vs verifier-free:** GRPO exact macro " + fmt(vf["grpo_exact_verifier_macro_id"]) +
       " (verifier calls " + str(vf["verifier_calls_grpo"]) + ") vs verifier-free self-consistency GRPO " +
       fmt(vf["grpo_verifier_free_selfconsistency_macro_id"]) + " (verifier calls " +
       str(vf["verifier_calls_vf"]) + ").")
    sr = A["diagnostics"]["shuffled_rewards_control"]
    ap("- **Shuffled-reward control:** GRPO " + fmt(sr["grpo_macro_id"]) + " vs shuffled " +
       fmt(sr["grpo_shuffled_macro_id"]) + " vs no-train " + fmt(sr["no_train_macro_id"]) + ".")
    bn = A["diagnostics"]["best_of_n_controls"]
    ap("- **Best-of-N controls:** no-train greedy " + fmt(bn["no_train_macro_id_greedy"]) +
       " -> verifier best-of-8 " + fmt(bn["no_train_macro_id_pass_at_8_verifier_select"]) +
       " / majority@8 " + fmt(bn["no_train_macro_id_majority_8"]) + "; SFT pass@8 " +
       fmt(bn["sft_gold_macro_id_pass_at_8"]) + " / majority@8 " + fmt(bn["sft_gold_macro_id_majority_8"]) + ".")
    det = A["determinism"]
    ap("- **Determinism:** two fresh-process CONFIRM `grpo` runs (8 seeds, `--notime`) byte-identical: " +
       str(det["files_byte_identical"]) + "; match confirm_raw grpo after zeroing wall_ms: " +
       str(det["matches_confirm_raw_grpo_after_wall_ms_zero"]) + "; sha256 `" + det["det_run1_sha256"] + "`.")
    ap("- **Compute/matching:** all arms 8,364 params; matched runs 300 steps x 64 sequences = 19,200; "
       "SFT grad forwards 19,200; RL rollout forwards 2,400 + grad forwards 19,200; RFT grad forwards only on verified "
       "successes (effective updates may be <300, reported). `sft_full4x` 1,200 steps/76,800 sequences, oracle-budget reference.")
    ap("")
    # learning curves
    ap("### 5.1 CONFIRM learning curves (macro ID greedy accuracy at checkpoints, mean over 8 seeds)")
    ap("")
    steps_set = sorted(set(
        int(s) for m in METHODS for s in d[m]["checkpoint_curves"].keys()), key=int)
    ap("| method | " + " | ".join("step " + str(s) for s in steps_set) + " |")
    ap("|---|" + "---|" * len(steps_set))
    for m in METHODS:
        cv = d[m]["checkpoint_curves"]
        ap("| `" + m + "` | " + " | ".join(("—" if str(s) not in cv else fmt(cv[str(s)], 4)) for s in steps_set) + " |")
    ap("")
    # per seed appendix
    ap("## 6. Appendix — per-seed CONFIRM rows (exact greedy accuracies)")
    ap("")
    ap("| method | seed_idx | seed_hex | macro ID | arith | algo | symb | repair | OOD len | OOD num | pass@8 macro |")
    ap("|---|---|---|---|---|---|---|---|---|---|---|")
    for row in A["per_seed_confirm"]:
        gg = row["group_greedy_acc"]
        ap(f"| `{row['method']}` | {row['seed_index']} | `{row['seed_hex']}` | {fmt(row['macro_id_greedy_acc'])} | "
           f"{fmt(gg['id_arith'])} | {fmt(gg['id_algo'])} | {fmt(gg['id_symb'])} | {fmt(gg['id_repair'])} | "
           f"{fmt(gg['ood_len_algo'])} | {fmt(gg['ood_num_arith'])} | {fmt(row['macro_id_pass_at_8'])} |")
    ap("")
    # files & limits
    ap("## 7. Before / after, files, limits, NODATA, registration needs")
    ap("")
    ap("**Before.** No owned RL/verifiable-reward trainer existed in this lane. Read-only snapshots of existing "
       "verifier/reasoning/synthesis modules are recorded in `inspected_readonly_snapshot.json`; none were modified. "
       "Existing modules provide verifier independence/typed absence, formal-reasoning tiny-model benchmark, "
       "program synthesis, verifier cascade, native reasoner, refinement loop — not an owned GRPO/REINFORCE/RFT "
       "policy-training comparison.")
    ap("")
    ap("**After.** Owned C++ core/driver/tests + frozen pre-registration + DEV grid/selection + full DEV/CONFIRM "
       "raw JSON + determinism reruns + independent Python sealer + this report + sealed receipt with "
       "`payload_sha256` and tamper checks. Raw integrity: " + A["validation"]["status"] + ".")
    ap("")
    ap("**Owned files:** hashes for all owned files (including this report and the sealer script) are recorded in the sealed receipt `files` list and verified on `--verify`.")
    for p in owned_file_list():
        if p in (REPORT_H, REPORT_T):
            ap(f"- `{p}` (this report; sha256 sealed in receipt `files`)")
        else:
            fm = file_meta(p)
            ap(f"- `{fm['path']}` — {fm['bytes']} B — `{fm['sha256']}`")
    ap("")
    ap("**Limits:**")
    for x in LIMITS_TEXT:
        ap("- " + x)
    ap("")
    ap("**Typed absence / NODATA:**")
    for x in NODATA_TEXT:
        ap("- " + x)
    ap("")
    ap("**Registration needed:**")
    for x in REGISTRATION_NEEDED_TEXT:
        ap("- " + x)
    ap("")
    ap("**Receipt verification:** `python3 scripts/verify/seal_nextgen_p2_rl_verifiable_closure.py --verify "
       "reports/receipts/nextgen_p2_rl_verifiable_closure.json` and `--tamper ...`; payload sha256 is the only "
       "hash over canonical JSON of the receipt without `payload_sha256`.")
    ap("")
    return "\n".join(lines)


# Shared strings with build_core; defined before render is called at runtime.
LIMITS_TEXT = [
    "Tiny synthetic 76-token single-answer policy (8,364 params, bag-of-embedding sum encoder + one tanh hidden layer); NOT an LLM and NOT evidence about frontier model RL.",
    "Tasks are exact synthetic arithmetic/algorithmic/symbolic/operator-repair families with closed-form verifiers; no natural-language reasoning or multi-token chain-of-thought.",
    "Shared lr selected once on DEV from {0.01,0.03} via sft_gold+grpo scores; selected lr=0.03 strongly favors SFT while RL arms collapse/underperform. Other lrs/schedules/entropy bonuses/PPO clipping were not confirmatory arms; any sensitivity is exploratory.",
    "Single masked answer token per task; verifier used for exact reward and best-of-N selection; no learned verifier or verifier-cost model.",
    "GRPO = single-step on-policy group-relative policy gradient without PPO ratio clipping/multi-epoch reuse; RFT = CE on verified successes; self-play/iteration = 3-round RFT, not multi-agent self-play.",
    "Verifier-free reward = majority self-consistency pseudo-reward only; no learned reward model or confidence-threshold proxy tested.",
    "OOD probes are exhaustive length extrapolation (5->8 bits) and numeric support extrapolation (0..7 mod8 -> 8..15 mod16), small discrete shifts, not broad OOD.",
    "Exhaustive finite eval sets; train stream samples same finite task distributions with replacement (labels are programmatic, no human annotation).",
    "Only 3 DEV seeds and 8 CONFIRM seeds; the exact two-sided sign test has minimum attainable p=0.0078125 at 8 seeds, so after Holm across 21 tests the minimum adjusted p is 0.1641>0.05: the confirmatory family has zero power to reject at alpha=0.05 and all pre-registered verdicts are NO_SIG_DIFF by construction. Effect sizes/CIs and descriptive exact McNemar p-values are reported separately and do not replace the pre-registered test.",
    "Wall-time/compute recorded on single private CPU build; no GPU or production runtime claim.",
    "No edits to Make/CMake, existing production modules, or existing sealed receipts; no production integration.",
]
NODATA_TEXT = [
    "NODATA:production-registration — no production module, build wiring, or runtime call path added/registered.",
    "NODATA:live-model-ab — no live LLM/GGUF inference; tasks are synthetic exact-verifier.",
    "NODATA:llama-graph-integration — no cyber-llama inference graph or real verifier service exercised.",
    "NODATA:quantum-gpu-speedup — classical CPU only; no quantum/physical/GPU speedup claimed.",
    "NODATA:multi-token-reasoning — single output token; trajectory-level/chain-of-thought credit assignment not evaluated.",
    "NODATA:reward-model-verifier — no learned neural verifier/reward model; verifier-free tested only via majority self-consistency and spurious shortcut proxy.",
]
REGISTRATION_NEEDED_TEXT = [
    "Integrator review/registration if these findings are to feed plans 25/29/31/40/48/49.",
    "Any production RL/self-improvement wiring requires a separately registered lane with real verifier integration, cost accounting, data provenance/rights screening, canary/cut-wire/self-check receipt.",
    "If RL methods are pursued on real tasks, pre-register DEV hyperparameter selection fair to RL (per-family budgets) and larger seed counts.",
    "The pre-registered confirmatory family was underpowered (8 seeds x 21 Holm tests: min adjusted p=0.1641); future registration should pre-specify a smaller primary family and/or enough seeds for attainable significance.",
]


# ---------------------------------------------------------------- verify -----

def verify_receipt(path, verbose=True):
    try:
        receipt = load_json(path)
    except Exception as e:  # noqa
        print(f"VERIFY REJECT: cannot load receipt: {e}")
        return 1
    problems = detect_receipt_problem(receipt)
    # Extra explicit checks for clarity.
    if receipt.get("payload_sha256_canonicalization") != CANON_SPEC:
        problems.append("canonicalization_spec_mismatch")
    if receipt.get("schema") != SCHEMA:
        problems.append("schema_mismatch")
    if receipt.get("lane") != LANE:
        problems.append("lane_mismatch")
    try:
        core_re = build_core(receipt.get("generated_at_utc", "1970-01-01T00:00:00Z"))
        tc_re = run_tamper_check(core_re)
        if canonical(tc_re) != canonical(receipt.get("tamper_check")):
            problems.append("tamper_check_mismatch")
        if not tc_re.get("all_rejected"):
            problems.append("tamper_not_all_rejected")
    except Exception as e:  # noqa
        problems.append(f"tamper_recompute_failed:{e}")
    if problems:
        if verbose:
            print("VERIFY REJECT")
            for p in problems[:30]:
                print(" - " + p)
        return 1
    A = load_analysis()
    if A["errors"]:
        print("VERIFY REJECT: raw analysis errors:", A["errors"][:5])
        return 1
    if verbose:
        print("VERIFY PASS")
        print(" payload_sha256:", receipt["payload_sha256"])
        print(" owned files checked:", len(receipt["files"]))
        print(" tamper mutations rejected:", receipt["tamper_check"]["mutations_tested"],
              "all_rejected=", receipt["tamper_check"]["all_rejected"])
        print(" confirm runs:", A["validation"]["raw_checks"]["confirm_raw"]["run_count"],
              "checks:", A["validation"]["raw_checks"]["confirm_raw"]["checks"])
    return 0


def tamper_mode(path):
    receipt = load_json(path)
    # First require the unmodified receipt valid.
    probs0 = detect_receipt_problem(receipt)
    if probs0:
        print("TAMPER FAIL: base receipt invalid:", probs0[:5])
        return 1
    out = {"base_receipt_valid": True, "mutations": []}
    all_rejected = True
    for name in TAMPER_MUTATIONS:
        mut, desc = apply_mutation(receipt, name)
        if name != "payload_sha256_corrupted":
            mut["payload_sha256"] = recompute_receipt_hash(mut)
        probs = detect_receipt_problem(mut)
        rejected = len(probs) > 0
        all_rejected = all_rejected and rejected
        out["mutations"].append({"mutation": name, "description": desc,
                                 "rejected": rejected, "detected_reasons": probs})
    out["all_rejected"] = all_rejected
    print(json.dumps(out, indent=2))
    return 0 if all_rejected else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report-only", action="store_true")
    ap.add_argument("--seal", action="store_true")
    ap.add_argument("--verify", metavar="RECEIPT")
    ap.add_argument("--tamper", metavar="RECEIPT")
    ap.add_argument("--stamp", default=None, help="generated_at_utc override (seal)")
    args = ap.parse_args()
    if args.report_only:
        A = load_analysis()
        if A["errors"]:
            print("ANALYSIS ERRORS:", A["errors"][:10])
            return 1
        txt = render_report(A)
        os.makedirs(os.path.dirname(REPORT_H), exist_ok=True)
        open(REPORT_H, "w").write(txt)
        open(REPORT_T, "w").write(txt)
        print("REPORT WRITTEN", REPORT_H, REPORT_T)
        return 0
    if args.seal:
        from datetime import datetime, timezone
        stamp = args.stamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        r = seal_receipt(stamp)
        print("SEALED", RECEIPT)
        print("payload_sha256", r["payload_sha256"])
        print("tamper all_rejected", r["tamper_check"]["all_rejected"])
        return 0 if r["tamper_check"]["all_rejected"] else 1
    if args.verify:
        return verify_receipt(args.verify)
    if args.tamper:
        return tamper_mode(args.tamper)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
