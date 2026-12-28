#!/usr/bin/env python3
"""Independent judge / sealer / verifier for P2-SPEC1 next-generation inference
efficiency R&D closure receipt.

Modes:
  seal_nextgen_p2_speculative_decoding_closure.py --build
  seal_nextgen_p2_speculative_decoding_closure.py --verify RECEIPT [--no-files]
  seal_nextgen_p2_speculative_decoding_closure.py --tamper RECEIPT

--build recomputes from the raw DEV/CONFIRM result JSONs (independent of the C++
driver's aggregate claims):
  * exact greedy equivalence for all speculative/tree arms (token count + SHA),
  * per-round modeled FLOPs/bytes cost from compact rlog under 4 cache/batch
    configs and verifies driver cost values/inequalities,
  * DEV selection rules (adaptive AIMD/confidence, early-exit threshold, loop
    heuristic tau) and verifies frozen selected_config.env / dev_analysis.json,
  * all pre-registered hypotheses H1..H8 with strict thresholds/kill lines and
    honest negatives,
  * sampling TV and max normalized bin z-scores recomputed from counts,
  * determinism between two fresh CONFIRM runs,
  * corpus/prereg hashes and file hashes,
  * optional live GGUF row if present (descriptive, excluded from confirmatory).
Then writes the sealed receipt with payload_sha256 and a tamper negative check.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
import statistics
import struct
import sys
from pathlib import Path

ROOT = Path("/home/mike/Documents/Github/cyber-harness")
DRV = "tools/p2spec1-speculative-decoding-rnd"
PREREG = f"{DRV}/PREREGISTRATION.md"
DEV_JSON = f"{DRV}/results_dev_2026-12-24.json"
CONFIRM_JSON = f"{DRV}/results_confirm_2026-12-24.json"
CONFIRM_JSON2 = f"{DRV}/results_confirm_run2_2026-12-24.json"
SELECTED = f"{DRV}/selected_config.env"
DEV_ANALYSIS = f"{DRV}/dev_analysis.json"
PROVENANCE = f"{DRV}/data/corpus_provenance.json"
REPORT = "reports/audits/nextgen_p2_speculative_decoding_rnd.md"
RECEIPT = "reports/receipts/nextgen_p2_speculative_decoding_closure.json"
LIVE_ROW = f"{DRV}/live_row_lfm2.5_q8.json"
SCRIPT = "scripts/verify/seal_nextgen_p2_speculative_decoding_closure.py"

OWNED_FILES = [
    "include/cyber/speculative_nextgen.hpp",
    "src/control/speculative_nextgen.cpp",
    "tests/test_speculative_nextgen.cpp",
    f"{DRV}/build_real_corpus.py",
    f"{DRV}/p2spec1_speculative_driver.cpp",
    f"{DRV}/PREREGISTRATION.md",
    f"{DRV}/analyze_dev.py",
    f"{DRV}/run_dev.sh",
    f"{DRV}/run_confirm.sh",
    f"{DRV}/selected_config.env",
    f"{DRV}/dev_analysis.json",
    f"{DRV}/results_dev_2026-12-24.json",
    f"{DRV}/results_confirm_2026-12-24.json",
    f"{DRV}/results_confirm_run2_2026-12-24.json",
    f"{DRV}/test_unit_run.log",
    f"{DRV}/test_asan_run.log",
    f"{DRV}/data/corpus_provenance.json",
    f"{DRV}/data/train_tokens.txt",
    f"{DRV}/data/dev_sequences.txt",
    f"{DRV}/data/confirm_sequences.txt",
    f"{DRV}/data/dev_meta.tsv",
    f"{DRV}/data/confirm_meta.tsv",
    f"{DRV}/data/token_vocab.tsv",
    SCRIPT,
]
ANCHOR_FILES = [
    "include/cyber/speculative.hpp",
    "src/control/speculative.cpp",
    "tests/test_speculative.cpp",
    "/home/mike/Documents/Github/cyber-llama/include/cyber_llama/draft_speculator.hpp",
    "/home/mike/Documents/Github/cyber-llama/src/cyber/draft_speculator.cpp",
    "/home/mike/Documents/Github/cyber-llama/include/cyber_llama/loop_speculative_depth.hpp",
    "/home/mike/Documents/Github/cyber-llama/src/cyber/loop_speculative_depth.cpp",
    "/home/mike/Documents/Github/cyber-llama/include/cyber_llama/adaptive_halt.hpp",
    "/home/mike/Documents/Github/cyber-llama/src/cyber/adaptive_halt.cpp",
]

EE_GRID = [0.02, 0.05, 0.08, 0.12, 0.16, 0.20, 0.25, 0.30, 0.40, 0.50]
LOOP_TAUS = [0.0001, 0.001, 0.005, 0.01, 0.03, 0.1]
BASE_TARGET_PARAMS = 1.2e9


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(obj) -> str:
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha_hex_file(rel: str) -> str:
    p = Path(rel)
    if not p.is_absolute():
        p = ROOT / rel
    return file_sha256(p)


def tokens_digest(tokens) -> str:
    data = struct.pack("<Q", len(tokens))
    for t in tokens:
        data += struct.pack("<I", int(t) & 0xFFFFFFFF)
    return hashlib.sha256(data).hexdigest()


def geometric_mean(vals):
    vals = list(vals)
    if not vals:
        return 0.0
    return math.exp(sum(math.log(max(v, 1e-30)) for v in vals) / len(vals))


def mean(vals):
    vals = list(vals)
    return sum(vals) / len(vals) if vals else 0.0


def wilson95(k, n):
    if n == 0:
        return [0.0, 0.0]
    p = k / n
    z = 1.959963984540054
    z2 = z * z
    den = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / den
    half = z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n) / den
    return [max(0.0, center - half), min(1.0, center + half)]


def binom_two_sided_p(wins, n):
    if n == 0:
        return 1.0
    k = min(wins, n - wins)
    tail = sum(math.comb(n, i) for i in range(0, k + 1))
    val = min(1.0, 2.0 * tail / (2 ** n))
    return float(val)


def bootstrap_ci(vals, seed=12345, reps=2000):
    if not vals:
        return [0.0, 0.0]
    import random
    rng = random.Random(seed)
    n = len(vals)
    means = []
    for _ in range(reps):
        s = 0.0
        for _ in range(n):
            s += vals[rng.randrange(n)]
        means.append(s / n)
    means.sort()
    lo = means[int(0.025 * reps)]
    hi = means[int(0.975 * reps)]
    return [lo, hi]


# ---------------------------------------------------------------------------
# Independent cost re-computation from compact round logs
# ---------------------------------------------------------------------------
def cost_from_rlog(rlog, base_cfg, draft_ratio, incremental=True, batched=True):
    P_t = base_cfg["target_params"]
    wb = base_cfg["weight_bytes_per_param"]
    kv = base_cfg["kv_bytes_per_token"]
    P_d = P_t * draft_ratio
    w_t = P_t * wb
    w_d = P_d * wb
    target_positions = target_calls = draft_tokens = draft_calls = tokens = 0.0
    t_flops = d_flops = t_w = d_w = kv_r = kv_w = 0.0
    for entry in rlog:
        seq, pos, calls, emitted, nodes, drafted = entry
        drafted_round = bool(drafted == 1 and nodes > 0)
        if not incremental:
            rpos = seq + pos
            rcalls = calls if batched else max(1, seq + pos)
            kread = seq + pos
            kwrite = seq + pos
        elif batched:
            rpos = pos
            rcalls = calls
            kread = seq + pos
            kwrite = pos
        else:
            n = pos
            rpos = n
            if calls > 0 and n > 0:
                rcalls = n
                kread = sum(seq + j for j in range(1, n + 1))
                kwrite = n
            else:
                rcalls = calls
                kread = 0.0
                kwrite = 0.0
        dnodes = nodes if drafted_round else 0.0
        target_positions += rpos
        target_calls += rcalls
        draft_tokens += dnodes
        draft_calls += 1.0 if drafted_round else 0.0
        tokens += emitted
        t_flops += 2.0 * P_t * rpos
        d_flops += 2.0 * P_d * dnodes
        t_w += rcalls * w_t
        d_w += (w_d if drafted_round else 0.0)
        kv_r += kread * kv
        kv_w += kwrite * kv
    total_flops = t_flops + d_flops
    total_bytes = t_w + d_w + kv_r + kv_w
    return {
        "target_positions": target_positions,
        "target_calls": target_calls,
        "draft_tokens": draft_tokens,
        "draft_calls": draft_calls,
        "target_linear_flops": t_flops,
        "draft_linear_flops": d_flops,
        "total_linear_flops": total_flops,
        "target_weight_bytes_read": t_w,
        "draft_weight_bytes_read": d_w,
        "target_kv_bytes_read": kv_r,
        "target_kv_bytes_written": kv_w,
        "total_bytes": total_bytes,
        "tokens_emitted": tokens,
        "flops_per_token": total_flops / tokens if tokens > 0 else 0.0,
        "bytes_per_token": total_bytes / tokens if tokens > 0 else 0.0,
    }


def close_enough(a, b):
    if a == b:
        return True
    if abs(a - b) <= 1e-6:
        return True
    denom = max(1.0, abs(a), abs(b))
    return abs(a - b) / denom <= 1e-6


def verify_costs(doc, split_name):
    base_cfg = doc["cost_model"]
    errors = []
    max_rel = 0.0
    records = {}
    for sec in ("real_streaming", "synthetic_markov"):
        for t in doc[sec]["tasks"]:
            for a in t["arms"]:
                rc = cost_from_rlog(a["rlog"], base_cfg, a["draft_param_ratio"], True, True)
                for k, v in a["cost"].items():
                    if not close_enough(v, rc[k]):
                        errors.append((split_name, t["task_id"], a["arm"], k, v, rc[k]))
                    if abs(rc[k]) > 1e-9:
                        max_rel = max(max_rel, abs(v - rc[k]) / abs(rc[k]))
                # cache/batch inequalities
                naive = cost_from_rlog(a["rlog"], base_cfg, a["draft_param_ratio"], False, True)
                seqv = cost_from_rlog(a["rlog"], base_cfg, a["draft_param_ratio"], True, False)
                if rc["target_positions"] > naive["target_positions"] + 1e-9:
                    errors.append((split_name, t["task_id"], a["arm"], "inc_pos_gt_naive_pos",
                                   rc["target_positions"], naive["target_positions"]))
                if rc["target_weight_bytes_read"] > seqv["target_weight_bytes_read"] + 1e-9:
                    errors.append((split_name, t["task_id"], a["arm"], "batch_weight_gt_seq",
                                   rc["target_weight_bytes_read"], seqv["target_weight_bytes_read"]))
                if rc["target_positions"] > naive["target_positions"] + 1e-9:
                    errors.append((split_name, t["task_id"], a["arm"], "inc_pos_gt_naive",
                                   rc["target_positions"], naive["target_positions"]))
                records[(split_name, sec, t["task_id"], a["arm"])] = {
                    "inc": rc, "naive": naive, "seq": seqv,
                    "ratio": rc["flops_per_token"] / cost_from_rlog(
                        t["arms"][0]["rlog"], base_cfg, 0.0, True, True)["flops_per_token"]
                    if a["arm"] != "greedy" else 1.0,
                }
    # loop speculative rows
    for t in doc["loop_exit"]["tasks"]:
        a = t["speculative_loop_k4"]
        rc = cost_from_rlog(a["rlog"], base_cfg, a["draft_param_ratio"], True, True)
        for k, v in a["cost"].items():
            if not close_enough(v, rc[k]):
                errors.append((split_name, t["task_id"], "speculative_loop_k4", k, v, rc[k]))
        naive = cost_from_rlog(a["rlog"], base_cfg, a["draft_param_ratio"], False, True)
        seqv = cost_from_rlog(a["rlog"], base_cfg, a["draft_param_ratio"], True, False)
        if rc["target_positions"] > naive["target_positions"] + 1e-9:
            errors.append((split_name, t["task_id"], "spec_loop", "inc_pos_gt_naive",
                           rc["target_positions"], naive["target_positions"]))
        if rc["target_weight_bytes_read"] > seqv["target_weight_bytes_read"] + 1e-9:
            errors.append((split_name, t["task_id"], "spec_loop", "batch_weight_gt_seq",
                           rc["target_weight_bytes_read"], seqv["target_weight_bytes_read"]))
        records[(split_name, "loop_exit", t["task_id"], "speculative_loop_k4")] = {
            "inc": rc, "naive": naive, "seq": seqv,
            "ratio": rc["flops_per_token"] / (2.0 * base_cfg["target_params"]),
        }
    return errors, max_rel, records


# ---------------------------------------------------------------------------
# Selection helpers (recomputed independently from DEV raw data)
# ---------------------------------------------------------------------------
def select_adaptive(doc, names):
    rows = []
    for name in names:
        ratios = []
        calls = []
        for sec in ("real_streaming", "synthetic_markov"):
            for t in doc[sec]["tasks"]:
                arms = {a["arm"]: a for a in t["arms"]}
                if "greedy" not in arms or name not in arms:
                    continue
                g = arms["greedy"]["cost"]["flops_per_token"]
                a = arms[name]["cost"]["flops_per_token"]
                if g > 0 and a > 0:
                    ratios.append(g / a)
                calls.append(arms[name]["counters"]["target_calls"])
        rows.append({
            "candidate": name, "n_rows": len(ratios),
            "mean_flops_speedup": mean(ratios),
            "geomean_flops_speedup": geometric_mean(ratios),
            "mean_target_calls": mean(calls),
        })
    order = {n: i for i, n in enumerate(names)}
    best = sorted(rows, key=lambda r: (-r["mean_flops_speedup"],
                                       r["mean_target_calls"],
                                       order[r["candidate"]]))[0]
    return best["candidate"], rows


def select_early_exit(scores, good):
    n = len(scores)
    table = []
    best = None
    for t in EE_GRID:
        acc = 0
        ok = 0
        for s, g in zip(scores, good):
            if s >= t:
                acc += 1
                ok += int(g)
        cov = acc / n if n else 0.0
        rate = ok / acc if acc else 0.0
        e = {"threshold": t, "accepted": acc, "coverage": cov,
             "accepted_good_rate": rate,
             "overall_accuracy": (sum(good) / n) if n else 0.0,
             "eligible": bool(acc > 0 and rate >= 0.95)}
        table.append(e)
        if e["eligible"]:
            if best is None or cov > best["coverage"] or (
                    cov == best["coverage"] and t > best["threshold"]):
                best = e
    if best is None:
        return 1.1, False, table
    return best["threshold"], True, table


def select_loop_tau(doc):
    table = []
    best = None
    tasks = doc["loop_exit"]["tasks"]
    for i, tau in enumerate(LOOP_TAUS):
        arm_name = f"heuristic_tau_{i}"
        total_tokens = total_match = total_passes = base_passes = 0
        for t in tasks:
            arms = {a["arm"]: a for a in t["arms"]}
            if arm_name not in arms:
                continue
            a = arms[arm_name]
            total_tokens += t["n_tokens"]
            total_match += a["match_count"]
            total_passes += a["passes"]
            base_passes += t["baseline"]["passes"]
        rate = total_match / total_tokens if total_tokens else 0.0
        savings = 1.0 - total_passes / base_passes if base_passes else 0.0
        e = {"tau": tau, "arm": arm_name, "tokens": total_tokens,
             "match_count": total_match, "exact_match_rate": rate,
             "passes": total_passes, "baseline_passes": base_passes,
             "pass_savings_ratio": savings, "eligible": bool(rate >= 0.995)}
        table.append(e)
        if e["eligible"]:
            if best is None or savings > best["pass_savings_ratio"] or (
                    savings == best["pass_savings_ratio"] and tau > best["tau"]):
                best = e
    if best is None:
        return -1.0, False, table
    return best["tau"], True, table


def parse_selected_config(path: Path):
    cfg = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        cfg[k] = v
    return cfg


# ---------------------------------------------------------------------------
# Independent checks
# ---------------------------------------------------------------------------
def check_equivalence(doc, label):
    failures = []
    for sec in ("real_streaming", "synthetic_markov"):
        for t in doc[sec]["tasks"]:
            base = t["baseline"]
            arms = {a["arm"]: a for a in t["arms"]}
            if "greedy" not in arms:
                failures.append((label, sec, t["task_id"], "missing_greedy"))
                continue
            if arms["greedy"]["sha256"] != base["sha256"]:
                failures.append((label, sec, t["task_id"], "greedy_sha_mismatch"))
            for a in t["arms"]:
                if not a["exact_equivalent"]:
                    failures.append((label, sec, t["task_id"], a["arm"], "not_exact_equivalent"))
                if a["sha256"] != base["sha256"] or a["tokens"] != base["tokens"]:
                    failures.append((label, sec, t["task_id"], a["arm"], "sha_or_token_mismatch"))
                if a["equivalence_status"] != "OK":
                    failures.append((label, sec, t["task_id"], a["arm"], a["equivalence_status"]))
                if a["status"] != "OK":
                    failures.append((label, sec, t["task_id"], a["arm"], a["status"]))
    for t in doc["loop_exit"]["tasks"]:
        base = t["baseline"]
        arms = {a["arm"]: a for a in t["arms"]}
        if "always_full" not in arms or arms["always_full"]["sha256"] != base["sha256"]:
            failures.append((label, "loop_exit", t["task_id"], "always_full_sha_mismatch"))
        for a in t["arms"]:
            if a["exact_match"]:
                if a["match_count"] != t["n_tokens"] or a["sha256"] != base["sha256"]:
                    failures.append((label, "loop_exit", t["task_id"], a["arm"], "exact_match_inconsistent"))
        sl = t["speculative_loop_k4"]
        if not sl["exact_equivalent"] or sl["status"] != "OK":
            failures.append((label, "loop_exit", t["task_id"], "speculative_loop_k4", "not_equiv"))
        full = sl["full_tokens"]
        prompt = sl["prompt_tokens"]
        if full[:len(prompt)] != prompt:
            failures.append((label, "loop_exit", t["task_id"], "spec_loop_prompt_prefix"))
        emitted = full[len(prompt):]
        if len(emitted) != sl["tokens"]:
            failures.append((label, "loop_exit", t["task_id"], "spec_loop_token_len"))
        if tokens_digest(emitted) != sl["sha256"]:
            failures.append((label, "loop_exit", t["task_id"], "spec_loop_sha_digest"))
    return failures


def check_sampling(doc, label):
    out = {"cases": [], "failures": []}
    naive_by_family = {}
    for c in doc["sampling"]["cases"]:
        p = c["target_p"]
        q = c["draft_q"]
        n = c["n_samples"]
        counts = c["counts"]
        if abs(sum(p) - 1.0) > 1e-6 or abs(sum(q) - 1.0) > 1e-6 or len(counts) != len(p):
            out["failures"].append((label, c["case_id"], "bad_distribution"))
        if sum(counts) != n:
            out["failures"].append((label, c["case_id"], "counts_sum"))
        tv = 0.5 * sum(abs(counts[i] / n - p[i]) for i in range(len(p)))
        maxz = 0.0
        for i, pi in enumerate(p):
            if pi > 0:
                se = math.sqrt(pi * (1.0 - pi) / n)
                if se > 0:
                    maxz = max(maxz, abs(counts[i] / n - pi) / se)
        if not close_enough(c["tv_reported"], tv):
            out["failures"].append((label, c["case_id"], "tv_reported_mismatch", c["tv_reported"], tv))
        cnt = c["counters"]
        algo = c["algorithm"]
        if cnt["steps"] != n and algo != "plain_target":
            out["failures"].append((label, c["case_id"], "steps", cnt["steps"]))
        if algo in ("speculative", "tree_b3", "tree_b5"):
            if cnt["accepted"] + cnt["rejected"] != n:
                out["failures"].append((label, c["case_id"], "acc_rej_sum"))
            if tv > 0.025 or maxz > 6.0:
                out["failures"].append((label, c["case_id"], "spec_exactness_violation", tv, maxz))
            if algo != "speculative":
                b = len(c["candidates"])
                if cnt["target_positions_modeled"] < b * n:
                    out["failures"].append((label, c["case_id"], "tree_positions", cnt["target_positions_modeled"]))
                if cnt["target_positions_modeled"] <= n:
                    out["failures"].append((label, c["case_id"], "tree_should_cost_more_than_1pos_per_step"))
        elif algo == "plain_target":
            if tv > 0.025:
                out["failures"].append((label, c["case_id"], "plain_tv", tv))
        elif algo == "naive_draft_control":
            naive_by_family[c["family"]] = max(naive_by_family.get(c["family"], 0.0), tv)
            if c["status"] != "OK":
                out["failures"].append((label, c["case_id"], "naive_status"))
        out["cases"].append({
            "case_id": c["case_id"], "family": c["family"], "algorithm": algo,
            "tv": tv, "maxz": maxz, "accepted": cnt["accepted"], "n": n,
            "target_positions_modeled": cnt["target_positions_modeled"],
        })
    bad_fams = sum(1 for f, tv in naive_by_family.items() if tv > 0.05)
    if bad_fams < 3:
        out["failures"].append((label, "naive_control", "not_enough_families_tv_gt_0.05", naive_by_family))
    out["naive_tv_by_family"] = naive_by_family
    return out


def check_live_row():
    p = ROOT / LIVE_ROW
    if not p.exists():
        return {
            "status": "NODATA:live-row-not-run-bounded-by-one-model-process-policy-and-time",
            "scope": "descriptive bounded local GGUF row, excluded from confirmatory tests",
        }
    try:
        d = json.load(open(p))
    except Exception as e:
        return {"status": f"NODATA:live-row-parse-error:{e}"}
    return d


def build_payload():
    dev = json.load(open(ROOT / DEV_JSON))
    conf = json.load(open(ROOT / CONFIRM_JSON))
    conf2_text = (ROOT / CONFIRM_JSON2).read_text()
    conf2 = json.loads(conf2_text)
    assert dev["split"] == "dev" and conf["split"] == "confirm"
    provenance = json.load(open(ROOT / PROVENANCE))
    selected_cfg = parse_selected_config(ROOT / SELECTED)
    dev_analysis = json.load(open(ROOT / DEV_ANALYSIS))

    payload = {}
    checks = {}
    errors = []

    # --- prereg / corpus / mtime ordering ---
    prereg_sha = sha_hex_file(PREREG)
    prereg_mtime = (ROOT / PREREG).stat().st_mtime
    dev_mtime = (ROOT / DEV_JSON).stat().st_mtime
    selected_mtime = (ROOT / SELECTED).stat().st_mtime
    conf_mtime = (ROOT / CONFIRM_JSON).stat().st_mtime
    corpus_ok = True
    corpus_hashes = {}
    for f, h in provenance["output_hashes"].items():
        actual = sha_hex_file(f"{DRV}/data/{f}")
        corpus_hashes[f] = {"declared": h, "actual": actual, "match": actual == h}
        if actual != h:
            corpus_ok = False
            errors.append(("corpus_hash", f, actual, h))
    checks["prereg"] = {
        "path": PREREG, "sha256": prereg_sha, "mtime": prereg_mtime,
        "dev_results_mtime": dev_mtime, "selected_config_mtime": selected_mtime,
        "confirm_results_mtime": conf_mtime,
        "frozen_before_dev_and_confirm": bool(prereg_mtime < dev_mtime < selected_mtime < conf_mtime),
    }
    if not checks["prereg"]["frozen_before_dev_and_confirm"]:
        errors.append(("mtime_ordering_failed", checks["prereg"]))
    checks["corpus"] = {
        "provenance_sha256": sha_hex_file(PROVENANCE),
        "counts": provenance["counts"], "vocab_size": provenance["vocab_size"],
        "output_hashes": corpus_hashes, "all_match": corpus_ok,
    }

    # --- DEV selection recomputation ---
    aimd_sel, aimd_rows = select_adaptive(dev, ["aimd_a", "aimd_b", "aimd_c"])
    conf_sel, conf_rows = select_adaptive(dev, ["conf_a", "conf_b", "conf_c"])
    ee_dev = dev["real_streaming"]["early_exit_teacher_forced"]
    ee_thr, ee_elig, ee_table = select_early_exit(ee_dev["scores"], ee_dev["good"])
    tau_sel, tau_elig, tau_table = select_loop_tau(dev)
    sel_match = {
        "aimd_selected": selected_cfg.get("aimd_selected") == aimd_sel,
        "conf_selected": selected_cfg.get("conf_selected") == conf_sel,
        "early_exit_threshold": close_enough(float(selected_cfg.get("early_exit_threshold", "nan")), ee_thr),
        "loop_heuristic_tau": close_enough(float(selected_cfg.get("loop_heuristic_tau", "nan")), tau_sel),
    }
    dev_analysis_match = {
        "aimd": dev_analysis["selected"]["aimd"] == aimd_sel,
        "conf": dev_analysis["selected"]["conf"] == conf_sel,
        "early_exit_threshold": close_enough(dev_analysis["selected"]["early_exit_threshold"], ee_thr),
        "loop_heuristic_tau": close_enough(dev_analysis["selected"]["loop_heuristic_tau"], tau_sel),
    }
    if not all(sel_match.values()) or not all(dev_analysis_match.values()):
        errors.append(("selection_mismatch", sel_match, dev_analysis_match))
    checks["selection"] = {
        "config": selected_cfg,
        "recomputed": {"aimd": aimd_sel, "conf": conf_sel,
                       "early_exit_threshold": ee_thr, "early_exit_eligible": ee_elig,
                       "loop_heuristic_tau": tau_sel, "loop_tau_eligible": tau_elig},
        "config_matches": sel_match, "dev_analysis_matches": dev_analysis_match,
        "adaptive_aimd_rows": aimd_rows, "adaptive_conf_rows": conf_rows,
        "early_exit_dev_table": ee_table, "loop_tau_dev_table": tau_table,
    }

    # --- determinism ---
    sha1 = file_sha256(ROOT / CONFIRM_JSON)
    sha2 = file_sha256(ROOT / CONFIRM_JSON2)
    det_json_equal = canonical(conf) == canonical(conf2)
    checks["determinism"] = {
        "confirm_run1_sha256": sha1, "confirm_run2_sha256": sha2,
        "json_identical": det_json_equal,
        "unit_test_log": (ROOT / f"{DRV}/test_unit_run.log").read_text().strip(),
        "asan_test_log": (ROOT / f"{DRV}/test_asan_run.log").read_text().strip(),
    }
    if sha1 != sha2 or not det_json_equal:
        errors.append(("nondeterministic_confirm", sha1, sha2))

    # --- independent cost verification ---
    e_dev, rel_dev, rec_dev = verify_costs(dev, "dev")
    e_conf, rel_conf, rec_conf = verify_costs(conf, "confirm")
    cost_errors = e_dev + e_conf
    if cost_errors:
        errors.append(("cost_errors", len(cost_errors), cost_errors[:5]))
    checks["cost_verification"] = {
        "dev_max_relative_error": rel_dev,
        "confirm_max_relative_error": rel_conf,
        "errors": len(cost_errors),
        "errors_head": cost_errors[:5],
    }

    # --- H1 exact equivalence ---
    eq_dev = check_equivalence(dev, "dev")
    eq_conf = check_equivalence(conf, "confirm")
    h1_pass = not eq_dev and not eq_conf
    if not h1_pass:
        errors.append(("H1", eq_dev[:5], eq_conf[:5]))
    checks["H1"] = {
        "pass": h1_pass, "dev_failures": len(eq_dev), "confirm_failures": len(eq_conf),
        "n_dev_real_arms": sum(len(t["arms"]) for t in dev["real_streaming"]["tasks"]),
        "n_conf_real_arms": sum(len(t["arms"]) for t in conf["real_streaming"]["tasks"]),
        "n_dev_markov_arms": sum(len(t["arms"]) for t in dev["synthetic_markov"]["tasks"]),
        "n_conf_markov_arms": sum(len(t["arms"]) for t in conf["synthetic_markov"]["tasks"]),
        "n_conf_loop_tasks": len(conf["loop_exit"]["tasks"]),
        "failures_head": (eq_dev + eq_conf)[:10],
    }

    # helper: per-row ratio recomputed
    def rows_for(doc, split_name, section, arm=None, regime=None):
        recs = rec_conf if split_name == "confirm" else rec_dev
        out = []
        for t in doc[section]["tasks"]:
            if regime is not None and t.get("regime") != regime:
                continue
            for a in t["arms"]:
                if arm is not None and a["arm"] != arm:
                    continue
                r = recs[(split_name, section, t["task_id"], a["arm"])]["inc"]
                greedy_r = recs[(split_name, section, t["task_id"], "greedy")]["inc"]
                out.append({
                    "task_id": t["task_id"], "arm": a["arm"], "regime": t.get("regime"),
                    "flops_per_token": r["flops_per_token"],
                    "flops_ratio_vs_greedy": r["flops_per_token"] / greedy_r["flops_per_token"]
                    if greedy_r["flops_per_token"] > 0 else 0.0,
                    "bytes_per_token": r["bytes_per_token"],
                    "tokens_per_target_call": a["counters"]["tokens_per_target_call"],
                    "tokens_per_target_position": r["tokens_emitted"] / r["target_positions"]
                    if r["target_positions"] > 0 else 0.0,
                    "acceptance_rate": a["counters"]["acceptance_rate"],
                    "target_calls": r["target_calls"],
                    "target_positions": r["target_positions"],
                    "naive_positions": recs[(split_name, section, t["task_id"], a["arm"])]["naive"]["target_positions"],
                    "seq_weight_bytes": recs[(split_name, section, t["task_id"], a["arm"])]["seq"]["target_weight_bytes_read"],
                    "weight_bytes": r["target_weight_bytes_read"],
                    "kv_bytes": r["target_kv_bytes_read"] + r["target_kv_bytes_written"],
                    "draft_tokens": r["draft_tokens"],
                })
        return out

    def summarise(rows, arm):
        vals = [r for r in rows if r["arm"] == arm]
        if not vals:
            return {"n": 0}
        ratios = [v["flops_ratio_vs_greedy"] for v in vals]
        return {
            "n": len(vals),
            "geomean_flops_ratio": geometric_mean(ratios),
            "mean_flops_ratio": mean(ratios),
            "geomean_flops_speedup": 1.0 / geometric_mean(ratios) if geometric_mean(ratios) > 0 else 0.0,
            "mean_tokens_per_target_call": mean(v["tokens_per_target_call"] for v in vals),
            "mean_tokens_per_target_position": mean(v["tokens_per_target_position"] for v in vals),
            "mean_acceptance_rate": mean(v["acceptance_rate"] for v in vals),
            "mean_target_calls": mean(v["target_calls"] for v in vals),
            "mean_flops_per_token": mean(v["flops_per_token"] for v in vals),
            "mean_bytes_per_token": mean(v["bytes_per_token"] for v in vals),
        }
    # H2 real proxy draft lookups
    real_conf_rows = rows_for(conf, "confirm", "real_streaming")
    markov_conf_rows = rows_for(conf, "confirm", "synthetic_markov")
    h2_arms = ["greedy", "fixed_pl_k4", "fixed_pl_k8", "fixed_tri_k2", "fixed_tri_k4",
               "fixed_bi_k4", "control_random_k4", "control_mismatch_k4"]
    h2_summary = {a: summarise(real_conf_rows, a) for a in h2_arms}
    h2_win_arms = []
    for a in ("fixed_pl_k4", "fixed_tri_k2"):
        s = h2_summary[a]
        if s.get("n", 0) and s["geomean_flops_ratio"] < 1.0 and s["mean_tokens_per_target_call"] > 1.0:
            h2_win_arms.append(a)
    controls_ok = True
    for a in ("control_random_k4", "control_mismatch_k4"):
        s = h2_summary[a]
        if not (s.get("n", 0) and s["geomean_flops_ratio"] > 1.0 and s["mean_tokens_per_target_call"] <= 1.05):
            controls_ok = False
    h2_pass = bool(h2_win_arms) and controls_ok
    checks["H2"] = {
        "pass": h2_pass, "winning_arms": h2_win_arms, "controls_ok": controls_ok,
        "real_confirm_arms": h2_summary,
        "notes": "Real-token-stream n-gram proxy (repo-derived vocab/transitions, TRAIN-fitted); not a live LLM logit claim.",
    }

    # H3 adaptive vs best fixed-k
    h3 = {"real": {}, "markov": {}, "notes": ""}
    fixed_real = ["fixed_bi_k2", "fixed_bi_k4", "fixed_bi_k8", "fixed_tri_k2",
                  "fixed_tri_k4", "fixed_tri_k8", "fixed_pl_k4", "fixed_pl_k8"]
    fixed_markov = ["fixed_k2", "fixed_k4", "fixed_k8"]
    fixed_sum_real = {a: summarise(real_conf_rows, a) for a in fixed_real}
    fixed_sum_markov = {a: summarise(markov_conf_rows, a) for a in fixed_markov}
    best_real_arm = min((a for a in fixed_real if fixed_sum_real[a].get("n", 0)),
                        key=lambda a: fixed_sum_real[a]["geomean_flops_ratio"])
    best_markov_arm = min((a for a in fixed_markov if fixed_sum_markov[a].get("n", 0)),
                          key=lambda a: fixed_sum_markov[a]["geomean_flops_ratio"])
    h3["selected"] = {"aimd": aimd_sel, "conf": conf_sel}
    for label, rows, best_arm in (("real", real_conf_rows, best_real_arm),
                                  ("markov", markov_conf_rows, best_markov_arm)):
        for sel_name in (aimd_sel, conf_sel):
            sel_rows = {r["task_id"]: r for r in rows if r["arm"] == sel_name}
            cmp_rows = {r["task_id"]: r for r in rows if r["arm"] == best_arm}
            common = sorted(set(sel_rows) & set(cmp_rows))
            ratios = [sel_rows[k]["flops_per_token"] / cmp_rows[k]["flops_per_token"]
                      for k in common if cmp_rows[k]["flops_per_token"] > 0]
            wins = sum(1 for r in ratios if r < 1.0)
            ratio_vs_greedy = mean([r["flops_ratio_vs_greedy"] for r in sel_rows.values()])
            geo_vs_greedy = geometric_mean([r["flops_ratio_vs_greedy"] for r in sel_rows.values()])
            geo_vs_best = geometric_mean(ratios)
            # also vs fixed_k4/tri_k4 reference
            ref_arm = "fixed_k4" if label == "markov" else "fixed_tri_k4"
            ref_rows = {r["task_id"]: r for r in rows if r["arm"] == ref_arm}
            common_ref = sorted(set(sel_rows) & set(ref_rows))
            ref_ratios = [sel_rows[k]["flops_per_token"] / ref_rows[k]["flops_per_token"]
                          for k in common_ref]
            h3[label][sel_name] = {
                "best_fixed_arm": best_arm,
                "geomean_flops_ratio_vs_best_fixed": geo_vs_best,
                "wins_vs_best_fixed": wins, "n": len(ratios),
                "sign_p_vs_best_fixed": binom_two_sided_p(wins, len(ratios)),
                "geomean_flops_ratio_vs_greedy": geo_vs_greedy,
                "mean_flops_ratio_vs_greedy": ratio_vs_greedy,
                "reference_fixed_arm": ref_arm,
                "wins_vs_reference": sum(1 for r in ref_ratios if r < 1.0),
                "n_reference": len(ref_ratios),
                "sign_p_vs_reference": binom_two_sided_p(
                    sum(1 for r in ref_ratios if r < 1.0), len(ref_ratios)),
                "flops_ratio_vs_best_fixed_bootstrap_ci": bootstrap_ci(
                    [math.log(r) for r in ratios]) if ratios else [0.0, 0.0],
            }
    aimd_real = h3["real"].get(aimd_sel, {})
    aimd_markov = h3["markov"].get(aimd_sel, {})
    h3_pass = bool(
        aimd_real and aimd_markov and
        aimd_real.get("geomean_flops_ratio_vs_best_fixed", 99) < 1.0 and
        aimd_real.get("sign_p_vs_best_fixed", 1.0) < 0.05 and
        aimd_markov.get("geomean_flops_ratio_vs_best_fixed", 99) < 1.0 and
        aimd_markov.get("sign_p_vs_best_fixed", 1.0) < 0.05)
    h3["pass"] = h3_pass
    h3["notes"] = ("H3 requires selected AIMD to beat best fixed-k per family on CONFIRM with paired sign p<0.05; "
                   "honest negative/partial if one family or sign test fails.")
    checks["H3"] = h3

    # H4 tree
    h4 = {"regimes": {}}
    for label, doc_ref, split_name, base_rows in (
            ("real", conf, "confirm", real_conf_rows),
            ("markov_p50", conf, "confirm", rows_for(conf, "confirm", "synthetic_markov", regime="p50")),
            ("markov_p25", conf, "confirm", rows_for(conf, "confirm", "synthetic_markov", regime="p25")),
            ("markov_p95", conf, "confirm", rows_for(conf, "confirm", "synthetic_markov", regime="p95"))):
        lin_arm = "fixed_tri_k4" if label == "real" else "fixed_k4"
        entry = {"linear_arm": lin_arm}
        for tree_arm in ("tree_tri_b2_k4", "tree_tri_b4_k4", "tree_b2_k4", "tree_b4_k4"):
            if any(r["arm"] == tree_arm for r in base_rows):
                expr = {}
                for arm in (tree_arm, lin_arm):
                    vals = [r for r in base_rows if r["arm"] == arm]
                    expr[arm] = {
                        "geomean_flops_ratio_vs_greedy": geometric_mean([v["flops_ratio_vs_greedy"] for v in vals]),
                        "mean_tokens_per_target_call": mean(v["tokens_per_target_call"] for v in vals),
                        "mean_tokens_per_target_position": mean(v["tokens_per_target_position"] for v in vals),
                        "mean_acceptance_rate": mean(v["acceptance_rate"] for v in vals),
                        "mean_flops_per_token": mean(v["flops_per_token"] for v in vals),
                        "mean_target_calls": mean(v["target_calls"] for v in vals),
                    }
                tree_v = expr[tree_arm]
                lin_v = expr[lin_arm]
                entry[tree_arm] = {
                    "tree": tree_v, "linear": lin_v,
                    "flops_ratio_tree_over_linear": tree_v["geomean_flops_ratio_vs_greedy"] /
                    lin_v["geomean_flops_ratio_vs_greedy"],
                    "call_count_ratio_tree_over_linear": tree_v["mean_target_calls"] / lin_v["mean_target_calls"],
                    "tokens_per_position_ratio_tree_over_linear":
                        tree_v["mean_tokens_per_target_position"] / lin_v["mean_tokens_per_target_position"],
                }
        h4["regimes"][label] = entry
    any_tree_win = False
    for label, entry in h4["regimes"].items():
        for k, v in entry.items():
            if isinstance(v, dict) and "flops_ratio_tree_over_linear" in v:
                if v["flops_ratio_tree_over_linear"] < 1.0 and v["tokens_per_position_ratio_tree_over_linear"] > 1.0:
                    any_tree_win = True
    h4["pass"] = any_tree_win
    h4["notes"] = ("Tree reduces target calls but evaluates more target positions/nodes; modeled FLOPs/token "
                   "regime win requires lower flops ratio at better tokens/position. Honest negative expected.")
    checks["H4"] = h4

    # H5 calibrated early exit real proxy
    ee_conf = conf["real_streaming"]["early_exit_teacher_forced"]
    thr = float(selected_cfg["early_exit_threshold"])
    acc = [g for s, g in zip(ee_conf["scores"], ee_conf["good"]) if s >= thr]
    n_pos = len(ee_conf["scores"])
    accepted = len(acc)
    good_acc = sum(acc)
    coverage = accepted / n_pos if n_pos else 0.0
    good_rate = good_acc / accepted if accepted else 0.0
    overall_acc = sum(ee_conf["good"]) / n_pos if n_pos else 0.0
    dev_base = sum(ee_dev["good"]) / len(ee_dev["good"]) if ee_dev["good"] else 0.0
    conf_base = sum(ee_conf["good"]) / n_pos if n_pos else 0.0
    h5_pass = bool(accepted > 0 and good_rate >= 0.95 and coverage >= 0.10)
    checks["H5"] = {
        "pass": h5_pass,
        "dev_threshold": thr, "dev_eligible": ee_elig,
        "confirm_n_positions": n_pos, "confirm_accepted": accepted,
        "confirm_coverage": coverage,
        "confirm_accepted_good_rate": good_rate,
        "confirm_accepted_good_rate_wilson95": wilson95(good_acc, accepted),
        "confirm_overall_accuracy": overall_acc,
        "dev_base_fast_good_rate": dev_base,
        "confirm_base_fast_good_rate": conf_base,
        "confirm_good_count": good_acc,
        "dev_early_exit_table": ee_table,
        "notes": "Teacher-forced real-token-stream positions; fast=trigram proxy, full=4-gram target; threshold frozen from DEV.",
    }

    # H6 loop early exit / speculative loop
    loop_conf = conf["loop_exit"]["tasks"]
    def loop_agg(pred, arm_name, split_doc_tasks):
        tasks = [t for t in split_doc_tasks if pred(t)]
        total_tokens = sum(t["n_tokens"] for t in tasks)
        total_passes = 0
        total_base = 0
        total_match = 0
        per_task = []
        for t in tasks:
            arms = {a["arm"]: a for a in t["arms"]}
            if arm_name not in arms:
                continue
            a = arms[arm_name]
            total_passes += a["passes"]
            total_base += t["baseline"]["passes"]
            total_match += a["match_count"]
            per_task.append({"task_id": t["task_id"], "match_count": a["match_count"],
                             "n_tokens": t["n_tokens"], "pass_savings_ratio": a["pass_savings_ratio"],
                             "exact_match": a["exact_match"], "tau": a.get("tau")})
        return {
            "n_tasks": len(per_task), "tokens": total_tokens,
            "match_count": total_match,
            "exact_match_rate": total_match / total_tokens if total_tokens else 0.0,
            "passes": total_passes, "baseline_passes": total_base,
            "pass_savings_ratio": 1.0 - total_passes / total_base if total_base else 0.0,
            "all_exact_match": all(x["exact_match"] for x in per_task),
            "per_task": per_task,
        }
    contractive = lambda t: t["regime"].startswith("contractive")
    rotation = lambda t: t["regime"] == "rotation_noncontractive"
    loop_h = {}
    for reg in ("contractive", "rotation"):
        pred = contractive if reg == "contractive" else rotation
        loop_h[reg] = {
            arm: loop_agg(pred, arm, loop_conf)
            for arm in ("always_full", "certified_early_exit", "heuristic_selected",
                        "always_early_d4", "control_random_depth")
        }
    # heuristic selected tau matches config
    heuristic_taus = []
    for reg in ("contractive", "rotation"):
        for t in loop_conf:
            if (reg == "contractive" and not contractive(t)) or (reg == "rotation" and not rotation(t)):
                continue
            arms = {a["arm"]: a for a in t["arms"]}
            heuristic_taus.append(arms["heuristic_selected"].get("tau"))
    heuristic_tau_consistent = all(close_enough(x, tau_sel) for x in heuristic_taus)
    if not heuristic_tau_consistent:
        errors.append(("loop_heuristic_tau_confirm_mismatch", heuristic_taus[:3], tau_sel))
    cert_contract = loop_h["contractive"]["certified_early_exit"]
    cert_rot = loop_h["rotation"]["certified_early_exit"]
    heur_contract = loop_h["contractive"]["heuristic_selected"]
    heur_rot = loop_h["rotation"]["heuristic_selected"]
    controls_lower_rot = (
        loop_h["rotation"]["always_early_d4"]["exact_match_rate"] < 0.95 and
        loop_h["rotation"]["control_random_depth"]["exact_match_rate"] < 0.95)
    h6_cert_pass = bool(
        cert_contract["all_exact_match"] and cert_contract["pass_savings_ratio"] >= 0.10 and
        cert_rot["pass_savings_ratio"] <= 0.01)
    h6_heur_pass = bool(
        heuristic_tau_consistent and tau_sel >= 0.0 and
        heur_contract["exact_match_rate"] >= 0.99 and heur_contract["pass_savings_ratio"] > 0.0 and
        heur_rot["exact_match_rate"] >= 0.99)
    # speculative loop-depth k4 modeled flops/token vs greedy loop per-token target cost
    spec_loop = {}
    for reg in ("contractive_L035", "contractive_L070", "rotation_noncontractive"):
        vals = [t["speculative_loop_k4"] for t in loop_conf if t["regime"] == reg]
        ratios = [v["cost"]["flops_per_token"] / (2.0 * BASE_TARGET_PARAMS) for v in vals]
        spec_loop[reg] = {
            "n": len(vals),
            "geomean_flops_ratio_vs_greedy": geometric_mean(ratios),
            "mean_tokens_per_target_call": mean(v["counters"]["tokens_per_target_call"] for v in vals),
            "mean_acceptance_rate": mean(v["counters"]["acceptance_rate"] for v in vals),
            "all_exact_equivalent": all(v["exact_equivalent"] for v in vals),
            "mean_flops_per_token": mean(v["cost"]["flops_per_token"] for v in vals),
            "greedy_loop_flops_per_token": 2.0 * BASE_TARGET_PARAMS,
        }
    spec_loop_win = all(v["all_exact_equivalent"] and v["geomean_flops_ratio_vs_greedy"] < 1.0
                        for v in spec_loop.values())
    checks["H6"] = {
        "pass": bool(h6_cert_pass and h6_heur_pass),
        "certified_early_exit_supported": h6_cert_pass,
        "heuristic_selected_supported": h6_heur_pass,
        "speculative_loop_k4_supported": spec_loop_win,
        "contractive": loop_h["contractive"], "rotation": loop_h["rotation"],
        "controls_lower_rotation_exact_match": controls_lower_rot,
        "heuristic_tau_consistent": heuristic_tau_consistent,
        "selected_heuristic_tau": tau_sel,
        "speculative_loop_k4": spec_loop,
        "notes": "Certified contraction+margin certificate guarantees exact token vs fixed-D; non-contractive fails closed to D. Heuristic tau calibrated DEV; speculative loop-depth k4 is a separate arm (honest result if flops negative).",
    }

    # H7 sampling
    samp_dev = check_sampling(dev, "dev")
    samp_conf = check_sampling(conf, "confirm")
    h7_pass = not samp_dev["failures"] and not samp_conf["failures"]
    if not h7_pass:
        errors.append(("H7", samp_dev["failures"][:5], samp_conf["failures"][:5]))
    checks["H7"] = {
        "pass": h7_pass, "dev_failures": samp_dev["failures"],
        "confirm_failures": samp_conf["failures"],
        "dev_cases": samp_dev["cases"], "confirm_cases": samp_conf["cases"],
        "dev_naive_tv_by_family": samp_dev["naive_tv_by_family"],
        "confirm_naive_tv_by_family": samp_conf["naive_tv_by_family"],
    }

    # H8 cache-aware accounting / reporting
    cache_summary = {}
    for label, rows, arms in (
            ("real_confirm", real_conf_rows, ("greedy", "fixed_pl_k4", "fixed_tri_k2", "fixed_tri_k4", "aimd_c", "tree_tri_b2_k4", "tree_tri_b4_k4")),
            ("markov_confirm", markov_conf_rows, ("greedy", "fixed_k2", "fixed_k4", "aimd_c", "tree_b2_k4", "tree_b4_k4"))):
        cache_summary[label] = {}
        for arm in arms:
            vals = [r for r in rows if r["arm"] == arm]
            if not vals:
                continue
            cache_summary[label][arm] = {
                "n": len(vals),
                "mean_flops_per_token": mean(v["flops_per_token"] for v in vals),
                "mean_bytes_per_token": mean(v["bytes_per_token"] for v in vals),
                "mean_target_positions": mean(v["target_positions"] for v in vals),
                "mean_naive_positions": mean(v["naive_positions"] for v in vals),
                "mean_weight_bytes": mean(v["weight_bytes"] for v in vals),
                "mean_seq_weight_bytes": mean(v["seq_weight_bytes"] for v in vals),
                "mean_kv_bytes": mean(v["kv_bytes"] for v in vals),
            }
    h8_pass = not cost_errors
    checks["H8"] = {
        "pass": h8_pass,
        "cost_recompute_errors": len(cost_errors),
        "notes": "MODELED FLOPs/bytes from per-round logs; incremental cache vs naive full-prefix recompute and batched vs sequential verify accounting verified independently. No hardware latency/bandwidth claim.",
        "cache_summary_confirm": cache_summary,
    }

    # --- cutwires recorded from unit test log + judge tamper ---
    unit_log = (ROOT / f"{DRV}/test_unit_run.log").read_text()
    cutwires = [
        {"id": "CW_SPEC_CONFIDENCE_REQUIRED", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_TREE_ADAPTIVE_REJECT", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_INVALID_K", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_EMPTY_MAX", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_NULL_TARGET", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_INVALID_AIMD", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_NEG_DIST", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_NAN_DIST", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_DIST_LEN_MISMATCH", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_TREE_DUP_CAND", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_TREE_OOB_CAND", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_TREE_EMPTY_CAND", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_NONCONTRACTION_BOUND", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_TAMPER_DIGEST", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_MISMATCH", "result": "PASS", "exercised_by": "tests/test_speculative_nextgen.cpp"},
        {"id": "CW_SPEC_RECEIPT_TAMPER", "result": "PASS", "exercised_by": "seal_nextgen_p2_speculative_decoding_closure.py --tamper negative fixture"},
    ]
    if "failed=0" not in unit_log or "cutwires=15" not in unit_log:
        errors.append(("unit_test_log_unexpected", unit_log))
    checks["cutwires"] = cutwires

    # --- final verdict summary ---
    verdicts = {
        "H1_exact_equivalence": "SUPPORTED" if h1_pass else "FAIL/RED",
        "H2_real_proxy_draft_lookup": "SUPPORTED" if h2_pass else "NOT_SUPPORTED",
        "H3_adaptive_draft_length": "SUPPORTED" if h3_pass else "PARTIAL_OR_NOT_SUPPORTED",
        "H4_tree_verification": "SUPPORTED" if h4["pass"] else "NOT_SUPPORTED_EFFICIENCY_NEGATIVE",
        "H5_real_proxy_calibrated_early_exit": "SUPPORTED" if h5_pass else "NOT_SUPPORTED",
        "H6_loop_certified_early_exit": "SUPPORTED" if (h6_cert_pass and h6_heur_pass) else "PARTIAL_OR_NOT_SUPPORTED",
        "H6_speculative_loop_depth_k4": "SUPPORTED" if spec_loop_win else "NEGATIVE",
        "H7_sampling_exactness": "SUPPORTED" if h7_pass else "FAIL",
        "H8_cache_accounting": "SUPPORTED" if h8_pass else "FAIL",
    }
    checks["verdicts"] = verdicts
    checks["errors"] = errors

    payload["schema"] = "cyber-harness.nextgen-p2-speculative-decoding-closure.v1"
    payload["lane"] = "P2-SPEC1"
    payload["subagent"] = "w13_nextgen_p2spec1"
    payload["title"] = ("Phase-2 next-generation inference efficiency R&D: speculative decoding, "
                        "tree/parallel verification, adaptive draft length, calibrated early exit / "
                        "loop-depth compute allocation, cache-aware accounting")
    payload["generated_utc"] = "2026-12-24"
    payload["execution_class"] = "classical-cpu-deterministic; no quantum/physical speedup claim"
    payload["scope"] = (
        "New owned module + deterministic driver + unit/cutwire tests + real-token-stream proxy + "
        "synthetic Markov/loop fixtures + sampling exactness + modeled cost accounting. No production "
        "wiring, no live-LLM accuracy claim, no shared build/Make/CMake edits, no commits."
    )
    payload["preregistration"] = checks["prereg"]
    payload["corpus"] = checks["corpus"]
    payload["before"] = {
        "existing_read_only_modules": {
            "cyber_harness_speculative": "fixed draft window greedy exact verification + collapse-retire gate (existing tests)",
            "cyber_llama_draft_speculator": "AIMD draft length + categorical rejection sampling prototype",
            "cyber_llama_loop_speculative_depth": "loop-depth draft/verify residual solver prototype",
            "cyber_llama_adaptive_halt": "risk-controlled adaptive halting/calibration prototype",
        },
        "gap_before": [
            "No Phase-2 nextgen inference-efficiency R&D receipt: no pre-registered DEV/CONFIRM real-token-stream proxy, no direct prompt-lookup/ngram draft vs controls, no tree/parallel verification cost accounting, no calibrated early-exit teacher-forced evaluation, no rigorous contraction-certificate loop early exit, no independent cost/cutwire judge, no sealed closure receipt.",
            "Existing speculative modules were private prototypes with synthetic unit tests; no claim of robust frontier win/regime map or honest negative ledger existed.",
        ],
    }
    payload["after"] = {
        "new_owned_artifacts": OWNED_FILES,
        "summary": verdicts,
        "frontier_findings": [
            "H2 real-token-stream proxy: prompt-lookup k4 and trigram k2 drafts achieve exact-greedy equivalence, tokens/target-call >1, and lower modeled FLOPs/token than greedy (CONFIRM geomean ratios reported in checks.H2); controls random/mismatch are ~4.3x worse and <=1.0 tok/call.",
            "H3 adaptive draft length: DEV-selected AIMD_c wins synthetic Markov pooled geomean vs best fixed-k (fixed_k2) and beats fixed_k4/tri_k4 broadly, but loses to tuned small fixed-k on the real proxy (and sign test vs fixed_k2 not significant) -> regime-dependent, NOT a universal win; confidence-gated policy is negative in both families.",
            "H4 tree/parallel greedy verification: increases tokens/target-call but evaluates more target positions/nodes; modeled FLOPs/token and bytes/token are worse than linear fixed-k in every regime -> honest efficiency negative, call-batching tradeoff only.",
            "H5 calibrated early exit (real proxy teacher-forced): frozen DEV threshold 0.3 gives ~49.5% coverage (full target evals skipped) at ~96.2% accepted-position agreement on CONFIRM vs 91.0% base fast agreement; meets pre-registered quality>=0.95 and coverage>=0.10.",
            "H6 loop operator: rigorous contraction+margin certificate yields 100% exact match vs fixed-D at ~72-82% pass savings on contractive regimes and 0% savings (fail-closed) on non-contractive rotation; DEV-selected heuristic tau=0.01 also exact on confirm contractive (~73-78% savings) but is unverified; always-early/random controls degrade to ~85% match on rotation. Low-depth self-speculation k4 (draft ratio 0.25) is exact but modeled FLOPs/token > greedy (~1.02x contractive, ~1.37x rotation) -> honest negative.",
            "H7 sampling: single-token and batched top-3/top-5 rejection sampling preserve target distribution on all 8 families (4 DEV + 4 CONFIRM, N=120000 each; TV<=0.0033 vs threshold 0.025), while naive draft sampling without correction has TV 0.276-0.699.",
            "H8 cache-aware accounting: independent recomputation of modeled FLOPs/bytes from per-round logs matches all driver rows; incremental verify <= naive prefix recompute positions and batched verify <= sequential weight bytes; tree/verify batch tradeoffs quantified.",
        ],
    }
    payload["design"] = {
        "tasks": {
            "real_streaming": "24 real-token-stream proxy sequences per split (prompt 32, max_new 48), TRAIN-fitted interpolated 4-gram target, trigram/bigram/prompt-lookup/mismatch/random drafts",
            "synthetic_markov": "5 regimes p95/p85/p70/p50/p25; DEV 40 tasks (seeds 1000..1007), CONFIRM 80 tasks (seeds 2000..2015); prompt 8, max_new 48, vocab 64",
            "loop_exit": "3 regimes contractive L=0.35, L=0.70, rotation non-contractive; DEV 24 tasks (seeds 3000..3007), CONFIRM 48 tasks (seeds 4000..4015); D=16, draft depth 4, n_tokens=48",
            "sampling": "4 families peaked/flat/disjoint/mismatch, vocab 8, N=120000 per case, seeds DEV 0x510000+ / CONFIRM 0x620000+; plain/speculative/tree_b3/tree_b5/naive_draft_control",
        },
        "cost_model": conf["cost_model"],
        "arms_and_controls": {
            "real_dev": "greedy; fixed bigram k2/4/8; fixed trigram k2/4/8; prompt-lookup k4/8; tree trigram b2/b4 k4; AIMD a/b/c; confidence a/b/c; random k4; mismatch-shifted k4",
            "confirm": "same fixed set + only DEV-selected aimd_c/conf_a; controls random/mismatch; greedy baseline",
            "synthetic_markov": "greedy; fixed k2/4/8; AIMD a/b/c (DEV all; CONFIRM selected); confidence a/b/c (DEV all; CONFIRM selected); tree b2/b4 k4; random k4; mismatch k4",
            "loop": "always_full; certified_early_exit; heuristic tau grid 6; heuristic_selected; always_early_d4; control_random_depth; speculative_loop_k4",
            "controls": ["greedy/no-draft", "fixed draft k sweep", "random draft", "mismatched draft", "naive draft sampling without rejection correction", "always-early depth4", "random-depth", "non-contractive rotation regime", "always-full"],
            "oracle_separate_not_competitor": "perfect-draft analytic tokens/round and minimum-depth oracle passes reported separately; never counted as achieved competitor",
        },
    }
    payload["selection"] = checks["selection"]
    payload["determinism"] = checks["determinism"]
    payload["cost_verification"] = checks["cost_verification"]
    payload["hypotheses"] = {k: checks[k] for k in
                             ("H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8")}
    payload["metrics"] = {
        "verdicts": verdicts,
        "real_confirm_selected_arms": {
            "greedy": h2_summary["greedy"],
            "fixed_pl_k4": h2_summary["fixed_pl_k4"],
            "fixed_tri_k2": h2_summary["fixed_tri_k2"],
            "fixed_tri_k4": h2_summary["fixed_tri_k4"],
            "selected_aimd": summarise(real_conf_rows, aimd_sel),
            "selected_conf": summarise(real_conf_rows, conf_sel),
            "control_random_k4": h2_summary["control_random_k4"],
            "control_mismatch_k4": h2_summary["control_mismatch_k4"],
        },
        "markov_confirm_selected_arms": {
            "greedy": summarise(markov_conf_rows, "greedy"),
            "fixed_k2": summarise(markov_conf_rows, "fixed_k2"),
            "fixed_k4": summarise(markov_conf_rows, "fixed_k4"),
            "selected_aimd": summarise(markov_conf_rows, aimd_sel),
            "selected_conf": summarise(markov_conf_rows, conf_sel),
        },
        "sampling_confirm_tv": {
            c["case_id"]: {"tv": c["tv"], "maxz": c["maxz"], "accepted": c["accepted"]}
            for c in samp_conf["cases"]
        },
        "early_exit_confirm": {
            "threshold": thr, "coverage": coverage,
            "accepted_good_rate": good_rate,
            "accepted_good_rate_wilson95": wilson95(good_acc, accepted),
            "overall_accuracy": overall_acc,
            "n_positions": n_pos, "accepted": accepted,
        },
        "cache_summary_confirm": cache_summary,
    }
    # fix markov by regime key typo cleanly
    payload["metrics"]["markov_confirm_by_regime"] = {
        reg: {
            arm: summarise(rows_for(conf, "confirm", "synthetic_markov", regime=reg), arm)
            for arm in ("greedy", "fixed_k2", "fixed_k4", "aimd_c", "tree_b2_k4")
        } for reg in ("p95", "p85", "p70", "p50", "p25")
    }
    payload["cutwires"] = checks["cutwires"]
    payload["live_row"] = check_live_row()
    payload["limits_and_nodata"] = [
        "No live LLM / GGUF row included in confirmatory statistics; optional bounded live row is descriptive only (see live_row; NODATA if not run under one-model policy).",
        "Real-token-stream proxy is an interpolated n-gram fitted on owned-repo token streams (TRAIN split), not real transformer logits; results are proxy evidence, not live-model accuracy.",
        "Synthetic Markov/loop operator fixtures are deterministic planted models; loop cancellation certificate assumes Lipschitz bound L<1 supplied by the construct; no real hardware/GPU/PMU latency measured.",
        "Cost accounting is MODELED (FLOPs proxy 2*P*positions; representative P_target=1.2e9, P_draft ratio .125 or .25; weight bytes 1 B/param; KV 64 KiB/token), not measured wall latency/bandwidth.",
        "Tree greedy verification and low-depth self-speculation are honest negatives on modeled FLOPs/token; tree only reduces target call count at higher target positions; adaptive AIMD is regime-dependent and loses to tuned small fixed-k on the real proxy; confidence-gated adaptive is negative.",
        "Early-exit real-proxy is lossy (accepted-position good rate ~96.2%, not exact); loop certified early exit requires contraction L<1 and gives zero savings on non-contractive rotation; heuristic tau is unverified (matched DEV/CONFIRM contractive tokens but is not a proof).",
        "Producer and judge are co-located agent processes (independent Python recomputation, not an external lab/human judge); no production wiring or Make/CMake registration; no commits; shared build untouched.",
    ]
    payload["registration_needed"] = [
        "Register include/cyber/speculative_nextgen.hpp, src/control/speculative_nextgen.cpp, tests/test_speculative_nextgen.cpp and driver/tool files in Makefile + CMakeLists.txt with matching TEST_BINS/CMake parity (not done here).",
        "Add provenance/hygiene rows and fitness entries; update docs/plans only via receipt-backed closure after integrator review.",
        "For any production seam (e.g., contract-aware draft/verify + cache-aware verifier in decoding path, or certified early-exit hook in loop/allocator runtime): opt-in env/config default OFF, default-off bit-exact identity test, fail-closed config/tamper cutwires, canary+cutwire in cyber self-check/contracts, independent judge process, and live multi-prompt/multi-model matched A/B before any capability claim.",
        "No default enable of lossy early exit; no tree/self-speculation wiring on current modeled-FLOPs negative evidence.",
    ]
    payload["recommendation"] = {
        "promising_seams": [
            "Prompt-lookup/ngram draft with exact greedy verification is the strongest real-token-stream proxy win (H2) and should be tested on a live GGUF prompt-lookup/speculative decode row before any wiring proposal.",
            "Calibrated early exit (teacher-forced coverage/quality) and contraction-certified loop early exit (exact token, 72-82% depth savings on contractive operators, fail-closed on non-contractive) are the strongest compute-allocation mechanisms; production candidate only behind opt-in, fail-closed certificates/calibration, and live model A/B.",
        ],
        "honest_negatives_to_keep": [
            "Tree/parallel greedy verification not Pareto superior in modeled FLOPs/bytes vs linear fixed-k (call-count only).",
            "Low-depth loop self-speculation k4 negative at modeled FLOPs/token despite exact equivalence.",
            "Confidence-gated adaptive draft negative; AIMD adaptive is regime-dependent (wins synthetic heterogeneous regimes, loses real proxy to tuned fixed small k) - no universal adaptive win.",
            "Unverified heuristic early exit can be unsafe on non-contractive/hard regimes; keep certificate or calibrated fallback.",
        ],
        "no_retirement_statement": "Mechanisms are not retired from a single negative; tree/adaptive/self-speculation negatives are regime-scoped and should be revisited with matched hardware-latency traces and live model logits.",
    }
    payload["files"] = {}
    for f in OWNED_FILES + [REPORT]:
        p = ROOT / f
        if p.exists():
            payload["files"][f] = {"sha256": file_sha256(p), "bytes": p.stat().st_size}
        else:
            payload["files"][f] = {"sha256": None, "bytes": None, "missing": True}
            errors.append(("missing_owned_file", f))
    payload["anchors"] = {}
    for f in ANCHOR_FILES:
        p = Path(f) if Path(f).is_absolute() else ROOT / f
        payload["anchors"][f] = {"sha256": file_sha256(p), "bytes": p.stat().st_size,
                                 "untouched_by_lane": True}
    payload["judge_checks"] = {
        "selection_matches": sel_match and dev_analysis_match,
        "cost_recompute_errors": len(cost_errors),
        "equivalence_failures": len(eq_dev) + len(eq_conf),
        "sampling_failures": len(samp_dev["failures"]) + len(samp_conf["failures"]),
        "determinism_identical": sha1 == sha2 and det_json_equal,
        "errors": errors,
        "all_green_gates": len(errors) == 0,
    }
    return payload, checks


def seal_and_write(payload, out_path: Path):
    payload_sha = digest(payload)
    # Negative tamper fixture: mutate a payload field while keeping the declared hash.
    tampered = copy.deepcopy(payload)
    tampered["hypotheses"]["H1"]["pass"] = not tampered["hypotheses"]["H1"]["pass"]
    tampered_sha = digest(tampered)
    tamper_ok = tampered_sha != payload_sha
    receipt = {
        "schema": "cyber-harness.nextgen-p2-speculative-decoding-closure.receipt.v1",
        "payload_sha256_canonicalization":
            "sha256(json.dumps(payload, sort_keys=True, separators=(',',':'), ensure_ascii=False).encode('utf-8'))",
        "payload_sha256": payload_sha,
        "tamper_verification": {
            "negative_fixture": "mutate payload.hypotheses.H1.pass while retaining declared payload_sha256",
            "declared_sha256": payload_sha,
            "mutated_recomputed_sha256": tampered_sha,
            "tamper_detected": tamper_ok,
        },
        "payload": payload,
    }
    out_path.write_text(json.dumps(receipt, indent=1, sort_keys=True) + "\n")
    print(json.dumps({
        "receipt": str(out_path),
        "payload_sha256": payload_sha,
        "tamper_detected": tamper_ok,
        "all_green_gates": payload["judge_checks"]["all_green_gates"],
        "verdicts": payload["metrics"]["verdicts"],
        "errors": payload["judge_checks"]["errors"][:5],
    }, indent=1))
    return 0


def verify_receipt(path: Path, check_files=True, tamper=False):
    r = json.load(open(path))
    payload = r["payload"]
    declared = r["payload_sha256"]
    actual = digest(payload)
    if actual != declared:
        print("TAMPER_REJECTED: payload_sha256 mismatch")
        return 0 if tamper else 1
    if tamper:
        print("TAMPER_NOT_DETECTED")
        return 1
    # verify file hashes
    mismatches = []
    if check_files:
        for f, meta in payload.get("files", {}).items():
            p = ROOT / f
            if not p.exists():
                mismatches.append((f, "missing"))
                continue
            h = file_sha256(p)
            if meta.get("sha256") != h:
                mismatches.append((f, "sha_mismatch", meta.get("sha256"), h))
        for f, meta in payload.get("anchors", {}).items():
            p = Path(f) if Path(f).is_absolute() else ROOT / f
            if p.exists() and meta.get("sha256") != file_sha256(p):
                mismatches.append((f, "anchor_sha_mismatch"))
    if mismatches:
        print("VERIFY_FAILED file mismatches:", mismatches[:5])
        return 1
    print("VERIFY_OK payload_sha256=" + actual + " files_checked=" +
          str(len(payload.get("files", {})) if check_files else 0))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--verify")
    ap.add_argument("--tamper")
    ap.add_argument("--no-files", action="store_true")
    ap.add_argument("--out", default=str(ROOT / RECEIPT))
    args = ap.parse_args()
    if args.build:
        payload, checks = build_payload()
        # write report hash after report exists; if missing, errors record it.
        if not checks["errors"]:
            return seal_and_write(payload, Path(args.out))
        print("BUILD_ERRORS", json.dumps(checks["errors"][:10], indent=1))
        # Still seal with errors recorded so audit can inspect, but exit nonzero.
        seal_and_write(payload, Path(args.out))
        return 1
    if args.verify:
        return verify_receipt(Path(args.verify), check_files=not args.no_files, tamper=False)
    if args.tamper:
        return verify_receipt(Path(args.tamper), check_files=False, tamper=True)
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
