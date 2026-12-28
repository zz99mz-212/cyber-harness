#!/usr/bin/env python3
"""Seal / verify the P2-CL3 Phase-2 continual-learning closure receipt.

Modes:
  --seal                  build receipt from raw driver JSON files + prereg +
                          dev selection + determinism + tests + report; recompute
                          summaries / paired stats / Holm / budgets / consistency
                          from embedded raw rows; add payload_sha256 + file hashes
                          + tamper verification.
  --verify <receipt>      recompute payload hash, check file hashes, re-read raw
                          JSON files, recompute summaries + paired stats + Holm
                          + consistency checks from raw and compare with payload.
  --tamper <receipt>      deep-copy mutations (summary metric / raw metric /
                          file hash), recompute payload hash, require verify to
                          reject every mutation.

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
from datetime import datetime, timezone

SCHEMA = "cyber.nextgen.p2_continual_learning3_closure.receipt.v1"
LANE = "P2-CL3"
SESOI = 0.02
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOL_DIR = os.path.join(REPO_ROOT, "tools", "p2cl3-continual-learning-rnd")
DEFAULT_RECEIPT = os.path.join(
    REPO_ROOT, "reports", "receipts",
    "nextgen_p2_continual_learning3_closure.json")
DEFAULT_REPORT = os.path.join(TOOL_DIR, "REPORT.md")
DEFAULT_PREREG = os.path.join(TOOL_DIR, "PREREGISTRATION.md")
DEFAULT_DEV_SEL = os.path.join(TOOL_DIR, "dev_selection.json")
DEFAULT_DET = os.path.join(TOOL_DIR, "determinism_check.json")

SUITE_FILES = {
    "hetero_shift": "results_hetero_shift.json",
    "same_domain": "results_same_domain.json",
    "imbalanced_stream": "results_imbalanced_stream.json",
    "real_corpus": "results_real_corpus.json",
    "real_embed_nomic": "results_real_embed_nomic.json",
    "owned_hard": "results_owned_hard.json",
    "interleaved_shift": "results_interleaved_shift.json",
}
SUITE_SEEDS = {
    "hetero_shift": list(range(0, 10)),
    "same_domain": list(range(0, 8)),
    "imbalanced_stream": list(range(0, 8)),
    "real_corpus": list(range(0, 8)),
    "real_embed_nomic": list(range(0, 8)),
    "owned_hard": list(range(0, 8)),
    "interleaved_shift": list(range(0, 6)),
}
SUITE_ORDERS = {
    "hetero_shift": ["0", "1", "2"],
    "same_domain": ["0", "1"],
    "imbalanced_stream": ["0", "1"],
    "real_corpus": ["0", "1"],
    "real_embed_nomic": ["0", "1"],
    "owned_hard": ["0", "1"],
    "interleaved_shift": ["0", "1"],
}
SUITE_METHODS = {
    "hetero_shift": [
        "naive", "replay_balanced", "replay_kd", "replay_random_kd", "si",
        "ewc", "generative_replay", "generative_fullcov",
        "generative_fullcov_kd", "frozen_no_adapt", "joint_multitask",
        "dense_matched_lora_h40", "oracle_lora_iso_r2",
        "proto_route_lora_r2", "centroid_route_lora_r2",
        "random_route_lora_r2", "avg_adapter_lora_r2",
        "stream_segment_lora_r2", "stream_adaptive_lora_r2",
        "stream_em_lora_r2", "guarded_stream_lora_r2",
        "auto_segment_lora_r2", "fresh_single_task"],
    "same_domain": [
        "naive", "replay_kd", "si", "oracle_lora_iso_r2",
        "proto_route_lora_r2", "stream_segment_lora_r2",
        "stream_adaptive_lora_r2", "stream_em_lora_r2",
        "guarded_stream_lora_r2", "fresh_single_task"],
    "imbalanced_stream": [
        "naive", "replay_kd", "si", "oracle_lora_iso_r2",
        "proto_route_lora_r2", "stream_segment_lora_r2",
        "stream_adaptive_lora_r2", "stream_em_lora_r2",
        "guarded_stream_lora_r2"],
    "real_corpus": [
        "naive", "replay_kd", "si", "ewc", "generative_fullcov_kd",
        "oracle_lora_iso_r2", "proto_route_lora_r2",
        "random_route_lora_r2", "stream_segment_lora_r2",
        "stream_adaptive_lora_r2", "stream_em_lora_r2",
        "guarded_stream_lora_r2", "auto_segment_lora_r2",
        "fresh_single_task"],
    "real_embed_nomic": [
        "naive", "replay_kd", "si", "ewc", "generative_fullcov_kd",
        "oracle_lora_iso_r2", "proto_route_lora_r2",
        "random_route_lora_r2", "stream_segment_lora_r2",
        "stream_adaptive_lora_r2", "stream_em_lora_r2",
        "guarded_stream_lora_r2", "auto_segment_lora_r2",
        "fresh_single_task"],
    "owned_hard": [
        "naive", "replay_kd", "si", "ewc", "generative_fullcov_kd",
        "oracle_lora_iso_r2", "proto_route_lora_r2",
        "random_route_lora_r2", "stream_segment_lora_r2",
        "stream_adaptive_lora_r2", "stream_em_lora_r2",
        "guarded_stream_lora_r2", "auto_segment_lora_r2",
        "fresh_single_task"],
    "interleaved_shift": [
        "naive_interleaved", "auto_segment_lora_r2",
        "adaptive_segment_lora_r2", "segment_protocol_lora_r2",
        "oracle_lora_iso_r2", "proto_route_lora_r2"],
}
PRIMARY_PAIRS = [
    ("stream_em_lora_r2", "stream_adaptive_lora_r2"),
    ("stream_em_lora_r2", "naive"),
    ("stream_em_lora_r2", "replay_kd"),
    ("stream_em_lora_r2", "si"),
    ("stream_em_lora_r2", "oracle_lora_iso_r2"),
    ("stream_em_lora_r2", "proto_route_lora_r2"),
    ("guarded_stream_lora_r2", "naive"),
    ("guarded_stream_lora_r2", "replay_kd"),
    ("guarded_stream_lora_r2", "stream_em_lora_r2"),
    ("stream_adaptive_lora_r2", "stream_segment_lora_r2"),
    ("generative_fullcov", "generative_replay"),
    ("generative_fullcov_kd", "replay_kd"),
    ("replay_random_kd", "replay_kd"),
    ("si", "naive"),
    ("ewc", "naive"),
    ("joint_multitask", "naive"),
    ("fresh_single_task", "naive"),
    ("oracle_lora_iso_r2", "naive"),
    ("random_route_lora_r2", "naive"),
    ("auto_segment_lora_r2", "naive"),
]
EXTRA_PAIRS = {
    "same_domain": [
        ("guarded_stream_lora_r2", "naive"),
        ("stream_adaptive_lora_r2", "naive"),
        ("oracle_lora_iso_r2", "naive"),
    ],
    "imbalanced_stream": [
        ("stream_em_lora_r2", "stream_adaptive_lora_r2"),
        ("stream_em_lora_r2", "stream_segment_lora_r2"),
        ("stream_em_lora_r2", "naive"),
        ("guarded_stream_lora_r2", "naive"),
        ("stream_adaptive_lora_r2", "naive"),
    ],
    "real_corpus": [
        ("stream_adaptive_lora_r2", "stream_segment_lora_r2"),
        ("stream_em_lora_r2", "naive"),
        ("guarded_stream_lora_r2", "naive"),
        ("guarded_stream_lora_r2", "replay_kd"),
        ("guarded_stream_lora_r2", "stream_em_lora_r2"),
        ("stream_em_lora_r2", "oracle_lora_iso_r2"),
    ],
    "real_embed_nomic": [
        ("stream_adaptive_lora_r2", "stream_segment_lora_r2"),
        ("stream_em_lora_r2", "naive"),
        ("guarded_stream_lora_r2", "naive"),
        ("guarded_stream_lora_r2", "oracle_lora_iso_r2"),
        ("stream_em_lora_r2", "oracle_lora_iso_r2"),
    ],
    "owned_hard": [
        ("stream_em_lora_r2", "naive"),
        ("guarded_stream_lora_r2", "naive"),
        ("guarded_stream_lora_r2", "oracle_lora_iso_r2"),
        ("si", "naive"),
        ("guarded_stream_lora_r2", "stream_em_lora_r2"),
    ],
    "interleaved_shift": [
        ("segment_protocol_lora_r2", "naive_interleaved"),
        ("segment_protocol_lora_r2", "auto_segment_lora_r2"),
        ("oracle_lora_iso_r2", "naive_interleaved"),
        ("adaptive_segment_lora_r2", "auto_segment_lora_r2"),
    ],
}
SECONDARY_METRICS = ["ood_avg", "forgetting", "ece_test", "route_acc",
                     "route_acc_ood"]

EXPECTED_STORED = {
    "naive": 768, "replay_balanced": 768, "replay_random": 768,
    "replay_kd": 768, "replay_random_kd": 768, "si": 768, "ewc": 768,
    "generative_replay": 768, "generative_fullcov": 768,
    "generative_fullcov_kd": 768, "frozen_no_adapt": 768,
    "joint_multitask": 768, "dense_matched_lora_h40": 2328,
    "dense_matched_total_h41": 2427, "oracle_lora_iso_r2": 2304,
    "proto_route_lora_r2": 2304, "centroid_route_lora_r2": 2304,
    "knn_route_lora_r2": 2304, "random_route_lora_r2": 2304,
    "avg_adapter_lora_r2": 2304, "stream_segment_lora_r2": 2304,
    "stream_adaptive_lora_r2": 2304, "stream_em_lora_r2": 2304,
    "guarded_stream_lora_r2": 3072, "auto_segment_lora_r2": 2304,
    "adaptive_segment_lora_r2": 2304, "segment_protocol_lora_r2": 2304,
    "oracle_prefix_prompt": 1152, "proto_route_prefix_prompt": 1152,
    "oracle_frozen_probe": 1944, "proto_route_frozen_probe": 1944,
    "fresh_single_task": 6144, "proto_route_fresh_mlp": 6144,
}
EXPECTED_TOTAL_BYTES = {
    "naive": 6144, "replay_balanced": 30720, "replay_random": 30720,
    "replay_kd": 36864, "replay_random_kd": 36864, "si": 24576,
    "ewc": 104448, "generative_replay": 16960,
    "generative_fullcov": 60736, "generative_fullcov_kd": 66880,
    "frozen_no_adapt": 6144, "joint_multitask": 6144,
    "dense_matched_lora_h40": 18624, "dense_matched_total_h41": 19416,
    "oracle_lora_iso_r2": 18432, "proto_route_lora_r2": 19456,
    "centroid_route_lora_r2": 19456, "knn_route_lora_r2": 22528,
    "random_route_lora_r2": 18432, "avg_adapter_lora_r2": 18432,
    "stream_segment_lora_r2": 21376,
    "stream_adaptive_lora_r2": 21504, "stream_em_lora_r2": 21632,
    "guarded_stream_lora_r2": 58496, "auto_segment_lora_r2": 19456,
    "adaptive_segment_lora_r2": 20736, "segment_protocol_lora_r2": 20736,
    "oracle_prefix_prompt": 9216, "proto_route_prefix_prompt": 10240,
    "oracle_frozen_probe": 15552, "proto_route_frozen_probe": 16576,
    "fresh_single_task": 49152, "proto_route_fresh_mlp": 50176,
}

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


# ---------------------------------------------------------------- statistics
def stem_leaf(pairs, key):
    return [p[key] for p in pairs]


def bootstrap_ci(diffs, seed=12345, reps=4096, alpha=0.05):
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
    lo = int((alpha / 2.0) * (reps - 1))
    hi = int((1.0 - alpha / 2.0) * (reps - 1))
    return [vals[lo], vals[hi]]


def sign_flip_p(diffs):
    n = len(diffs)
    if n == 0:
        return 1.0
    if n > 20:
        return None
    target = abs(sum(diffs))
    count = 0
    for mask in range(1 << n):
        s = 0.0
        for i in range(n):
            s += diffs[i] if (mask >> i) & 1 else -diffs[i]
        if abs(s) >= target - 1e-12:
            count += 1
    return count / float(1 << n)


def classify(delta, p_holm, ci_lo, ci_hi, sesoi=SESOI):
    if delta <= -sesoi and p_holm is not None and p_holm < 0.05:
        return "HARMFUL_NEGATIVE_SESOI"
    if delta >= sesoi and p_holm is not None and p_holm < 0.05:
        return "ADVANTAGE_SESOI" if ci_lo > 0 else "POSITIVE_SESOI_CI_BOUNDARY"
    if p_holm is not None and p_holm < 0.05:
        return "SMALL_SIGNIFICANT_POSITIVE" if delta > 0 else "SMALL_SIGNIFICANT_NEGATIVE"
    if ci_lo > 0 and delta > 0:
        return "POSITIVE_INCONCLUSIVE_CI_EXCLUDES_ZERO"
    if ci_hi < 0 and delta < 0:
        return "NEGATIVE_INCONCLUSIVE_CI_EXCLUDES_ZERO"
    return "PARITY_OR_INCONCLUSIVE"


def apply_holm(records):
    valid = [r for r in records if r.get("p_exact") is not None]
    valid.sort(key=lambda r: (r["p_exact"], r["contrast"]))
    m = len(valid)
    run_max = 0.0
    for i, r in enumerate(valid):
        adj = min(1.0, (m - i) * r["p_exact"])
        run_max = max(run_max, adj)
        r["p_holm"] = min(1.0, run_max)
        r["classification"] = classify(
            r["delta"], r["p_holm"], r["ci95"][0], r["ci95"][1])
    for r in records:
        if r.get("p_exact") is None:
            r["p_holm"] = None
            r["classification"] = "PARITY_OR_INCONCLUSIVE"
    return records


# ------------------------------------------------------------ raw accessors
def metric_map(raw):
    out = {}  # method -> list of (seed, order, metrics)
    seeds = raw["results"]["seeds"]
    for sk, sv in seeds.items():
        orders = sv["orders"]
        for ok, ov in orders.items():
            methods = ov["methods"]
            for mk, mv in methods.items():
                out.setdefault(mk, []).append((int(sk), ok, mv))
    return out


def metric_valid(metric, v):
    if v is None or not isinstance(v, (int, float)):
        return False
    if not math.isfinite(v):
        return False
    if metric in ("forgetting", "bwt", "route_acc", "route_acc_ood",
                  "boundary_true", "boundary_detected", "boundary_matched",
                  "boundary_mae", "segments", "guard_coverage",
                  "guard_abstain_rate", "guard_margin_mean",
                  "guard_sep_ratio"):
        return v >= -0.5
    return True


def mean_sd(vals):
    n = len(vals)
    if n == 0:
        return {"n": 0, "mean": None, "std": None, "min": None, "max": None}
    m = sum(vals) / n
    sd = math.sqrt(sum((v - m) ** 2 for v in vals) / (n - 1)) if n > 1 else 0.0
    return {"n": n, "mean": m, "std": sd, "min": min(vals), "max": max(vals)}


def summary_suite(raw):
    mm = metric_map(raw)
    metrics = ["test_avg", "ood_avg", "forgetting", "bwt", "ece_test",
               "ece_ood", "route_acc", "route_acc_ood", "segments",
               "boundary_true", "boundary_detected", "boundary_matched",
               "boundary_mae", "guard_coverage", "guard_abstain_rate",
               "guard_margin_mean", "guard_sep_ratio"]
    summary = {}
    for method, rows in sorted(mm.items()):
        entry = {}
        for metric in metrics:
            vals = [r[2].get(metric) for r in rows
                    if metric_valid(metric, r[2].get(metric))]
            nodata = len(rows) - len(vals)
            st = mean_sd(vals)
            st["nodata"] = nodata
            entry[metric] = st
        # dynamic auto-segment storage (base + segments * lora adapter params)
        segs = [r[2].get("segments") for r in rows
                if isinstance(r[2].get("segments"), (int, float)) and r[2]["segments"] >= 0]
        if method in ("auto_segment_lora_r2", "adaptive_segment_lora_r2",
                      "segment_protocol_lora_r2") and segs:
            smax = max(segs)
            entry["dynamic_stored_params_max"] = int(768 + round(smax) * 192)
            entry["dynamic_param_bytes_max"] = int((768 + round(smax) * 192) * 8)
            entry["segments_n"] = len(segs)
        summary[method] = entry
    return summary


def seed_diffs(raw, a, b, metric):
    mm = metric_map(raw)
    by_seed_a = {}
    by_seed_b = {}
    for seed, order, mv in mm.get(a, []):
        if metric_valid(metric, mv.get(metric)):
            by_seed_a.setdefault(seed, []).append(mv[metric])
        else:
            by_seed_a.setdefault(seed, []).append(None)
    for seed, order, mv in mm.get(b, []):
        if metric_valid(metric, mv.get(metric)):
            by_seed_b.setdefault(seed, []).append(mv[metric])
        else:
            by_seed_b.setdefault(seed, []).append(None)
    diffs = []
    for seed in sorted(set(by_seed_a) | set(by_seed_b)):
        va = by_seed_a.get(seed, [])
        vb = by_seed_b.get(seed, [])
        if not va or len(va) != len(vb) or any(x is None for x in va) or any(x is None for x in vb):
            return None, None
        da = sum(va) / len(va)
        db = sum(vb) / len(vb)
        diffs.append(da - db)
    return diffs, sorted(set(by_seed_a) | set(by_seed_b))


def paired_record(raw, a, b, metric, label=None):
    diffs, seeds = seed_diffs(raw, a, b, metric)
    name = f"{a} vs {b}" if label is None else label
    if diffs is None or not diffs:
        return {
            "contrast": name, "metric": metric, "pair": [a, b],
            "delta": None, "ci95": None, "p_exact": None, "status": "NODATA",
        }
    # Lower-is-better metrics are oriented as improvement (positive = first
    # method has lower forgetting / ECE than second), matching P2-CL1 report.
    if metric in ("forgetting", "ece_test", "ece_ood"):
        diffs = [-d for d in diffs]
    delta = sum(diffs) / len(diffs)
    wins = sum(1 for d in diffs if d > 1e-12)
    losses = sum(1 for d in diffs if d < -1e-12)
    ci = bootstrap_ci(diffs, seed=12345)
    p = sign_flip_p(diffs)
    return {
        "contrast": name, "metric": metric, "pair": [a, b],
        "delta": delta, "ci95": ci, "p_exact": p, "p_holm": None,
        "wins": wins, "losses": losses, "n": len(diffs),
        "diffs": [round(x, 12) for x in diffs],
        "status": "OK", "classification": None,
    }


def paired_tests_for(raw, pairs, secondary=True):
    recs = []
    for a, b in pairs:
        rec = paired_record(raw, a, b, "test_avg")
        rec["family"] = "primary"
        recs.append(rec)
    apply_holm([r for r in recs if r["family"] == "primary"])
    if secondary:
        sec = []
        for a, b in pairs:
            for metric in SECONDARY_METRICS:
                r = paired_record(raw, a, b, metric)
                r["family"] = "secondary"
                sec.append(r)
        # Holm across valid secondary records per metric family
        for metric in SECONDARY_METRICS:
            sub = [r for r in sec if r["metric"] == metric]
            valid = [r for r in sub if r["status"] == "OK"]
            apply_holm(valid)
            for r in sub:
                if r["status"] != "OK":
                    r["p_holm"] = None
                    r["classification"] = "PARITY_OR_INCONCLUSIVE"
        recs.extend(sec)
    return recs


# ------------------------------------------------------- consistency checks
def check_suite_raw(name, raw):
    errors = []
    checks = []

    def ck(ok, msg):
        checks.append({"check": msg, "ok": bool(ok)})
        if not ok:
            errors.append(f"{name}: {msg}")

    inter = name == "interleaved_shift"
    expected_schema = "cyber.p2cl3.interleaved.v1" if inter else "cyber.p2cl3.raw.v1"
    ck(raw.get("schema") == expected_schema, "schema")
    ck(raw.get("lane") == LANE, "lane")
    if not inter:
        ck(raw.get("suite") == name, "suite name")
    seeds = raw.get("results", {}).get("seeds", {})
    ck(sorted(int(k) for k in seeds.keys()) == SUITE_SEEDS[name], "seed set")
    methods_expected = SUITE_METHODS[name]
    for sk, sv in seeds.items():
        orders = sv.get("orders", {})
        ck(sorted(orders.keys()) == sorted(SUITE_ORDERS[name]),
           f"seed {sk} orders")
        for ok, ov in orders.items():
            methods = ov.get("methods", {})
            ck(sorted(methods.keys()) == sorted(methods_expected),
               f"seed {sk} order {ok} methods")
            if not inter:
                ck(len(ov.get("order", [])) == 8, f"seed {sk} order {ok} order array")
            for mk, mv in methods.items():
                req = ["task_test_score", "task_ood_score", "test_avg",
                       "ood_avg", "forgetting", "bwt", "ece_test", "ece_ood",
                       "route_acc", "route_acc_ood", "segments",
                       "boundary_true", "boundary_detected",
                       "boundary_matched", "boundary_mae",
                       "guard_coverage", "guard_abstain_rate",
                       "guard_margin_mean", "guard_sep_ratio"]
                ck(all(k in mv for k in req), f"{mk} required keys")
                if all(k in mv for k in req):
                    tt = mv["task_test_score"]
                    to = mv["task_ood_score"]
                    ck(len(tt) == 8 and len(to) == 8, f"{mk} task arrays len 8")
                    ck(abs(sum(tt) / 8.0 - mv["test_avg"]) < 1e-6,
                       f"{mk} test_avg identity")
                    ck(abs(sum(to) / 8.0 - mv["ood_avg"]) < 1e-6,
                       f"{mk} ood_avg identity")
                    for fld in ("test_avg", "ood_avg", "ece_test", "ece_ood"):
                        ck(math.isfinite(mv[fld]) and 0.0 <= mv[fld] <= 1.0000001,
                           f"{mk} {fld} range")
                    ck(all(math.isfinite(x) and -1e-9 <= x <= 1.0000001 for x in tt + to),
                       f"{mk} task scores finite/range")
                    if mv["boundary_true"] >= 0:
                        ck(mv["boundary_matched"] <= mv["boundary_true"] + 1e-9,
                           f"{mk} boundary matched<=true")
                        ck(mv["boundary_matched"] <= mv["boundary_detected"] + 1e-9,
                           f"{mk} boundary matched<=detected")
                    if inter and mk != "naive_interleaved":
                        ck(mv["forgetting"] == -1.0, f"{mk} interleaved forgetting NODATA")
                    if mk == "guarded_stream_lora_r2":
                        ck(0.0 <= mv["guard_coverage"] <= 1.0000001 and
                           0.0 <= mv["guard_abstain_rate"] <= 1.0000001,
                           f"{mk} guard coverage/abstain range")
                        ck(abs(mv["guard_coverage"] + mv["guard_abstain_rate"] - 1.0) < 1e-6,
                           f"{mk} guard coverage+abstain identity")
                        ck(math.isfinite(mv["guard_margin_mean"]) and
                           mv["guard_margin_mean"] >= -1e-9,
                           f"{mk} guard margin finite")
                        ck(math.isfinite(mv["guard_sep_ratio"]) and
                           mv["guard_sep_ratio"] >= -1e-9,
                           f"{mk} guard sep finite")
                    else:
                        ck(mv["guard_coverage"] == -1.0 and
                           mv["guard_abstain_rate"] == -1.0 and
                           mv["guard_margin_mean"] == -1.0 and
                           mv["guard_sep_ratio"] == -1.0,
                           f"{mk} guard fields NODATA sentinel")
    budgets = raw.get("budgets", {})
    for mk in methods_expected:
        if mk in EXPECTED_STORED:
            ck(mk in budgets, f"budget present {mk}")
    for mk, b in budgets.items():
        ck(b["param_bytes"] == b["stored_params"] * 8,
           f"budget param_bytes {mk}")
        ck(b["total_bytes"] == b["param_bytes"] + b["buffer_bytes"] + b["extra_state_bytes"],
           f"budget total_bytes {mk}")
        if mk in EXPECTED_STORED:
            ck(b["stored_params"] == EXPECTED_STORED[mk],
               f"budget stored_params {mk}")
        if mk in EXPECTED_TOTAL_BYTES:
            ck(b["total_bytes"] == EXPECTED_TOTAL_BYTES[mk],
               f"budget total_bytes expected {mk}")
    if not inter:
        hp = raw.get("hyperparameters", {})
        ck(hp.get("replay_spec_fix") == "per-sample source task spec (P2-CL2)",
           "replay spec fix documented")
        ck(hp.get("proto_var_floor") == 1.0 and hp.get("knn_k") == 5 and
           hp.get("key_count") == 8, "inherited router hyperparameters")
        ck(hp.get("steps") == 100 and hp.get("lora_rank") == 2 and
           hp.get("hidden") == 20 and hp.get("replay_cap_per_task") == 24,
           "inherited training hyperparameters")
        ck(hp.get("boundary_window") == 24 and hp.get("boundary_threshold") == 14.0
           and hp.get("boundary_hop") == 4 and hp.get("boundary_min_segment") == 24,
           "P2CL2 baseline seq boundary hyperparameters")
        ck(hp.get("adapt_window") == 24 and hp.get("adapt_hop") == 4 and
           hp.get("adapt_threshold") == 16.0 and
           hp.get("adapt_min_segment") == 24 and
           hp.get("adapt_var_floor") == 0.25,
           "selected adaptive seq boundary hyperparameters")
        ck(hp.get("guard_margin") == 0.05 and
           hp.get("guard_sep_threshold") == 0.16,
           "selected guard hyperparameters")
    else:
        hp = raw.get("hyperparameters", {})
        ck(hp.get("boundary_window") == 12 and hp.get("boundary_threshold") == 10.0
           and hp.get("boundary_hop") == 2 and hp.get("boundary_min_segment") == 12,
           "P2CL2 baseline interleaved boundary hyperparameters")
        ck(hp.get("adapt_window") == 12 and hp.get("adapt_hop") == 2 and
           hp.get("adapt_threshold") == 8.0 and
           hp.get("adapt_min_segment") == 12 and
           hp.get("adapt_var_floor") == 0.25,
           "selected adaptive interleaved hyperparameters")
        ck(hp.get("guard_margin") == 0.05 and
           hp.get("guard_sep_threshold") == 0.16,
           "selected guard hyperparameters")
    return errors, checks


def check_determinism(raw_main, raw_rerun, det):
    errors = []
    checks = []

    def ck(ok, msg):
        checks.append({"check": msg, "ok": bool(ok)})
        if not ok:
            errors.append(f"determinism: {msg}")

    ck(raw_rerun.get("schema") == "cyber.p2cl3.raw.v1", "rerun schema")
    ck(raw_rerun.get("seed_start") == 0 and raw_rerun.get("num_seeds") == 1,
       "rerun seed range")
    s0_main = raw_main["results"]["seeds"]["0"]
    s0_rerun = raw_rerun["results"]["seeds"]["0"]
    ck(s0_main == s0_rerun, "seed0 parsed-JSON exact equality")
    h_main = sha256_bytes(canonical_bytes(s0_main))
    h_rerun = sha256_bytes(canonical_bytes(s0_rerun))
    ck(h_main == h_rerun, "seed0 canonical sha")
    ck(det.get("seed0_confirm_canonical_sha256") == h_main,
       "determinism file seed0 confirm sha")
    ck(det.get("seed0_rerun_canonical_sha256") == h_rerun,
       "determinism file seed0 rerun sha")
    ck(det.get("seed0_equal") is True, "determinism file seed0_equal")
    ck(det.get("confirm_raw_sha256") == sha256_file(
        os.path.join(TOOL_DIR, SUITE_FILES["hetero_shift"])),
       "determinism confirm raw file sha")
    return errors, checks, {"seed0_confirm_canonical_sha256": h_main,
                            "seed0_rerun_canonical_sha256": h_rerun,
                            "seed0_equal": h_main == h_rerun,
                            "confirm_raw_sha256": det.get("confirm_raw_sha256"),
                            "rerun_raw_sha256": det.get("rerun_raw_sha256")}


# ------------------------------------------------------------ file hashes
def collect_file_hashes():
    paths = [
        "include/cyber/frontier_p2_continual_learning3.hpp",
        "src/cognitive/frontier_p2_continual_learning3.cpp",
        "tests/test_frontier_p2_continual_learning3.cpp",
        "tools/p2cl3-continual-learning-rnd/PREREGISTRATION.md",
        "tools/p2cl3-continual-learning-rnd/dev_grid_adaptive.json",
        "tools/p2cl3-continual-learning-rnd/dev_grid_guard.json",
        "tools/p2cl3-continual-learning-rnd/dev_selection.json",
        "tools/p2cl3-continual-learning-rnd/build_corpora.py",
        "tools/p2cl3-continual-learning-rnd/run_confirm.sh",
        "tools/p2cl3-continual-learning-rnd/data/provenance_real_nomic.json",
        "tools/p2cl3-continual-learning-rnd/data/provenance_owned_hard.json",
        "tools/p2cl3-continual-learning-rnd/data/corpus_real_nomic.tsv",
        "tools/p2cl3-continual-learning-rnd/data/corpus_owned_hard.tsv",
        "tools/p2cl3-continual-learning-rnd/data/corpus_owned_hard_text.tsv",
        "tools/p2cl3-continual-learning-rnd/p2cl3_driver.cpp",
        "tools/p2cl3-continual-learning-rnd/test_output.txt",
        "tools/p2cl3-continual-learning-rnd/ASAN_TEST_OUTPUT.txt",
        "tools/p2cl3-continual-learning-rnd/determinism_check.json",
        "tools/p2cl3-continual-learning-rnd/determinism_rerun_seed0.json",
        "tools/p2cl3-continual-learning-rnd/REPORT.md",
        "reports/receipts/nextgen_p2_continual_learning2_closure.json",
        "tools/p2cl2-continual-learning-rnd/corpus/corpus_real.tsv",
        "scripts/verify/seal_nextgen_p2_continual_learning3_closure.py",
    ]
    for fn in SUITE_FILES.values():
        paths.append(os.path.join("tools/p2cl3-continual-learning-rnd", fn))
    out = []
    for rp in paths:
        full = os.path.join(REPO_ROOT, rp)
        if not os.path.exists(full):
            raise FileNotFoundError(f"missing file for hash: {rp}")
        out.append({"path": rp, "sha256": sha256_file(full),
                    "bytes": os.path.getsize(full)})
    return out


# ------------------------------------------------------------ build payload
def build_payload():
    raw_main = json.load(open(os.path.join(TOOL_DIR, SUITE_FILES["hetero_shift"])))
    raw_rerun = json.load(open(os.path.join(
        TOOL_DIR, "determinism_rerun_seed0.json")))
    det = json.load(open(DEFAULT_DET))
    prereg_sha = sha256_file(DEFAULT_PREREG)
    dev_sel = json.load(open(DEFAULT_DEV_SEL))
    # dev file hashes match dev_selection
    dev_check = []
    for fn, rec in dev_sel.get("dev_files", {}).items():
        p = os.path.join(TOOL_DIR, fn)
        ok = os.path.exists(p) and sha256_file(p) == rec["sha256"]
        dev_check.append({"file": fn, "ok": ok,
                          "sha256": sha256_file(p) if os.path.exists(p) else None})
    if not all(x["ok"] for x in dev_check):
        raise RuntimeError("DEV file hash mismatch")

    errors = []
    checks = []
    suites_payload = {}
    findings = {}
    for name, fn in SUITE_FILES.items():
        raw_path = os.path.join(TOOL_DIR, fn)
        raw = json.load(open(raw_path))
        errs, cks = check_suite_raw(name, raw)
        errors.extend(errs)
        checks.extend(cks)
        summary = summary_suite(raw)
        pairs = PRIMARY_PAIRS if name == "hetero_shift" else EXTRA_PAIRS.get(name, [])
        ptests = paired_tests_for(raw, pairs, secondary=(name == "hetero_shift"))
        class_counts = {}
        for r in ptests:
            if r.get("family") == "primary" or name != "hetero_shift":
                c = r.get("classification", "NODATA")
                class_counts[c] = class_counts.get(c, 0) + 1
        findings[name] = class_counts
        suites_payload[name] = {
            "raw_file": relpath(raw_path),
            "raw_sha256": sha256_file(raw_path),
            "canonical_raw_sha256": sha256_bytes(canonical_bytes(raw)),
            "summary": summary,
            "paired_tests": ptests,
            "contrasts": [f"{a} vs {b}" for a, b in pairs],
            "classification_counts": class_counts,
            "budgets": raw.get("budgets", {}),
            "hyperparameters": raw.get("hyperparameters", {}),
            "suite_meta": raw.get("suite_meta", {}),
        }
    det_errs, det_checks, det_summary = check_determinism(
        raw_main, raw_rerun, det)
    errors.extend(det_errs)
    checks.extend(det_checks)
    if errors:
        raise RuntimeError("consistency failed: " + "; ".join(errors[:12]))

    # file hashes (report must already exist)
    if not os.path.exists(DEFAULT_REPORT):
        raise RuntimeError("REPORT.md missing before seal")
    report_text = open(DEFAULT_REPORT, encoding="utf-8").read()
    if "P2-CL3" not in report_text or len(report_text) < 200:
        raise RuntimeError("REPORT.md missing P2-CL3 content")
    file_hashes = collect_file_hashes()

    data_prov = {}
    for k, rel in [
        ("real_nomic", "tools/p2cl3-continual-learning-rnd/data/provenance_real_nomic.json"),
        ("owned_hard", "tools/p2cl3-continual-learning-rnd/data/provenance_owned_hard.json"),
    ]:
        p = os.path.join(REPO_ROOT, rel)
        data_prov[k] = {"path": rel, "sha256": sha256_file(p),
                        "content": json.load(open(p))}
    payload = {
        "lane": LANE,
        "evidence_class": (
            "SYNTH+REAL-EMBEDDINGS+OLDER-OWNED-CORPUS deterministic tiny-model "
            "CPU R&D; producer/sealer co-located, no independent judge; private "
            "build; unregistered/unwired; no production/live-model GREEN claim"),
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "before_after": {
            "before": {
                "no_sealed_p2cl3_claim": True,
                "p2cl2_limitations": [
                    "real_corpus frozen shift detector found 0/7 boundaries; stream .3438 vs naive .4145 (negative)",
                    "interleaved boundary recall .935 but per-segment 32-row LoRA with per-sample eval routing only +.0074",
                    "same_domain ceiling: no abstention guard, stream arm emitted adapters despite route ~.15",
                    "balanced-mixture assumption in stream shift correction; no imbalanced-mixture suite",
                    "real corpus used handcrafted 8-d text features only; no real nomic/LFM embeddings",
                    "generative replay only diagonal Gaussian; no full-covariance or generative+KD variants",
                ],
                "registration": "no P2-CL3 module/test/driver/receipt existed; no Make/CMake or production wiring",
            },
            "after": {
                "new_module": "frontier_p2_continual_learning3.{hpp,cpp}: AdaptiveBoundaryDetector, MixtureShiftRouter (EM shift+mixture), FullCovGenerativeReplay, feature-TSV loader",
                "driver_additions": "adaptive stream, EM mixture stream, guarded stream with replay_kd fallback, full-cov generative replay +/-KD, uniform-reservoir+KD, imbalanced_stream suite, real_embed_nomic suite, owned_hard suite, interleaved segment-protocol vs sample-routing variants, dev3 grids",
                "selected_hyperparameters": dev_sel.get("selected_hyperparameters", {}),
                "selected_dev_metrics": dev_sel.get("dev_metrics", {}),
                "suites": list(SUITE_FILES.keys()),
                "methods_main": SUITE_METHODS["hetero_shift"],
                "consistency_checks_ok": len(checks),
                "consistency_errors": len(errors),
                "data_provenance": {k: {"path": v["path"], "sha256": v["sha256"]}
                                    for k, v in data_prov.items()},
                "receipt_status": "self-sealed receipt-reported results only; producer and sealer co-located; no independent judge; private build; unregistered/unwired; no Phase-2 GREEN claim",
                "dev_file_check": dev_check,
                "p2cl2_receipt_untouched": True,
            },
        },
        "data_provenance": data_prov,
        "preregistration": {
            "path": relpath(DEFAULT_PREREG), "sha256": prereg_sha},
        "dev_selection": dev_sel,
        "determinism": det_summary,
        "file_hashes": file_hashes,
        "suites": suites_payload,
        "findings_digest_summary": findings,
        "consistency_checks": checks,
        "limits": [
            "tiny-model synthetic suites + one 1024-snippet real corpus (handcrafted and nomic PCA8 features) + one newly extracted owned hard corpus; not a live-LLM/GGUF continual benchmark",
            "nomic embeddings extracted once under exclusive model-slot lock with --no-escape; train-only deterministic PCA8 projection and train standardization; PCA8 discards most 768-d geometry; raw text feature and embedding information loss is a confound",
            "stream methods are transductive over the unlabeled test stream; stream_adaptive still assumes a roughly balanced task mixture; stream_em relaxes it with EM but uses a fixed isotropic segment-mean noise model (sigma2=1) and can be locally biased under short/missed segments",
            "guard uses detected boundary count, centroid separation ratio (vs seen-task train std) and segment distance margin; same_domain is rejected almost totally by design and guard fallback is shared replay_kd, not a solution to unidentifiable label-function shift",
            "same_domain tasks share identical input marginals; no input-only or segment router can recover label shifts (expected failure/NODATA ceiling); oracle shows headroom only",
            "adaptive detector selected on DEV overall F1 across mixed suites; real_corpus and real_embed_nomic still miss some boundaries (recall <1) and short tasks (12-16 rows) in imbalanced_stream fall below window/min_segment",
            "interleaved segment_protocol is transductive over chunked held-out test streams; per-segment adapters train on 32-row chunks with inferred specs and dynamic storage; not comparable to full-task oracle without oracle gap report",
            "full-covariance generative replay stores ~54.6 KB summary and uses shrunk covariance + deterministic Cholesky; crude for non-Gaussian real features; more experiments needed",
            "replay/generative/EWC/SI/KD/stream/guard methods do extra forward/backward work; compute/wall-time not matched, only exact parameter/state/storage budgets are matched and accounted",
            "producer and sealer co-located; no independent lab/human judge; no production wiring; no real GGUF/live harness validation; registration deferred",
            "all results are deterministic arithmetic on CPU only; no independent replication",
        ],
        "nodata": [
            "NODATA:production-wiring (no production call path/canary/cut-wire in shipped binaries)",
            "NODATA:live-LLM/GGUF continual adaptation (tiny synthetic/tabular models and frozen nomic feature extraction only)",
            "NODATA:independent-judge/independent-lab replication",
            "NODATA:compute-wall-time-matched comparison",
            "NODATA:forgetting for auto_segment_lora_r2 and interleaved routed methods (raw value -1)",
            "NODATA:route_acc for shared/averaged task-agnostic methods (raw value -1)",
            "NODATA:guard coverage/abstain/margin/sep for non-guarded methods (raw value -1 sentinel)",
            "NODATA:Make/CMake registration and independent provenance/fitness entries (not edited in this lane)",
        ],
        "registration_wiring_needs": [
            "register frontier_p2_continual_learning3.{hpp,cpp} and test in Makefile/CMakeLists/TEST_BINS/CMake if promoted (not edited here)",
            "add provenance TSV entries for the nomic feature corpus, owned hard corpus, raw nomic embeddings hash and extractor/model hashes; add independent judge/lab",
            "map adaptive stream segmentation + EM mixture router + guard/fallback behind adapter_runtime/lora_delta/experience_store seams with default OFF, byte budgets, fail-closed NODATA:unknown-regime/abstain, and tested rollback",
            "require live-model/GGUF A/B, production caller, canary/cut-wire, and independent verification before capability GREEN",
            "do not edit existing P2-CL1/P2-CL2 sealed receipts or active-lane files",
        ],
    }
    return payload, suites_payload, checks


# ------------------------------------------- payload/summary verification
def recompute_from_disk():
    out = {}
    for name, fn in SUITE_FILES.items():
        p = os.path.join(TOOL_DIR, fn)
        raw = json.load(open(p))
        out[name] = {
            "raw": raw,
            "sha256": sha256_file(p),
            "summary": summary_suite(raw),
            "pairs": PRIMARY_PAIRS if name == "hetero_shift" else EXTRA_PAIRS.get(name, []),
            "paired_tests": paired_tests_for(
                raw,
                PRIMARY_PAIRS if name == "hetero_shift" else EXTRA_PAIRS.get(name, []),
                secondary=(name == "hetero_shift")),
        }
    return out


def verify_data(receipt, check_files=True):
    errors = []
    payload = receipt.get("payload")
    if not isinstance(payload, dict):
        return ["missing payload"]
    if payload_hash(payload) != receipt.get("payload_sha256"):
        errors.append("payload_sha256 mismatch")
    if receipt.get("schema") != SCHEMA or receipt.get("lane") != LANE:
        errors.append("receipt schema/lane mismatch")
    if payload.get("lane") != LANE:
        errors.append("payload lane mismatch")
    # structural requirements
    for key in ("before_after", "preregistration", "dev_selection",
                "determinism", "file_hashes", "suites", "findings_digest_summary",
                "limits", "nodata", "registration_wiring_needs"):
        if key not in payload:
            errors.append(f"payload missing {key}")
    if not payload.get("limits") or not payload.get("nodata"):
        errors.append("limits/nodata must be non-empty")
    if "GREEN" in json.dumps(payload.get("before_after", {})).upper() and \
       "NO PHASE-2 GREEN CLAIM" not in json.dumps(payload.get("before_after", {})).upper() and \
       "NO PRODUCTION/LIVE-MODEL GREEN CLAIM" not in json.dumps(payload.get("evidence_class", "")).upper() and \
       "NO PRODUCTION/LIVE-MODEL GREEN CLAIM" not in json.dumps(payload.get("before_after", {})).upper():
        errors.append("suspicious GREEN claim")
    # prereg / dev hashes
    prereg_p = os.path.join(REPO_ROOT, payload.get("preregistration", {}).get("path", ""))
    if not os.path.exists(prereg_p) or sha256_file(prereg_p) != payload.get("preregistration", {}).get("sha256"):
        errors.append("prereg sha mismatch")
    for fn, rec in payload.get("dev_selection", {}).get("dev_files", {}).items():
        p = os.path.join(TOOL_DIR, fn)
        if not os.path.exists(p) or sha256_file(p) != rec.get("sha256"):
            errors.append(f"dev file sha mismatch: {fn}")
    # recompute all suite summaries / paired tests from raw on disk
    try:
        disk = recompute_from_disk()
    except Exception as e:
        return errors + [f"raw recompute error: {e}"]
    for name, d in disk.items():
        if name not in payload.get("suites", {}):
            errors.append(f"missing suite payload {name}")
            continue
        ps = payload["suites"][name]
        if ps.get("raw_sha256") != d["sha256"]:
            errors.append(f"{name} raw sha mismatch")
        if ps.get("canonical_raw_sha256") != sha256_bytes(canonical_bytes(d["raw"])):
            errors.append(f"{name} canonical raw sha mismatch")
        if canonical_bytes(ps.get("summary")) != canonical_bytes(d["summary"]):
            errors.append(f"{name} summary mismatch vs recomputed")
        if canonical_bytes(ps.get("paired_tests")) != canonical_bytes(d["paired_tests"]):
            errors.append(f"{name} paired_tests mismatch vs recomputed")
        errs, cks = check_suite_raw(name, d["raw"])
        if errs:
            errors.extend(errs[:5])
        cc = {}
        for r in d["paired_tests"]:
            if r.get("family") == "primary" or name != "hetero_shift":
                c = r.get("classification", "NODATA")
                cc[c] = cc.get(c, 0) + 1
        if canonical_bytes(cc) != canonical_bytes(
                payload.get("findings_digest_summary", {}).get(name)):
            errors.append(f"{name} findings digest mismatch")
    # determinism recompute
    try:
        raw_main = disk["hetero_shift"]["raw"]
        raw_rerun = json.load(open(os.path.join(
            TOOL_DIR, "determinism_rerun_seed0.json")))
        det = payload.get("determinism", {})
        if raw_main["results"]["seeds"]["0"] != raw_rerun["results"]["seeds"]["0"]:
            errors.append("determinism seed0 mismatch")
        h = sha256_bytes(canonical_bytes(raw_main["results"]["seeds"]["0"]))
        if det.get("seed0_confirm_canonical_sha256") != h or \
           det.get("seed0_rerun_canonical_sha256") != h or not det.get("seed0_equal"):
            errors.append("determinism payload mismatch")
        if det.get("confirm_raw_sha256") != disk["hetero_shift"]["sha256"]:
            errors.append("determinism confirm raw sha mismatch")
    except Exception as e:
        errors.append(f"determinism recompute error: {e}")
    # file hashes
    if check_files:
        for fh in payload.get("file_hashes", []):
            full = os.path.join(REPO_ROOT, fh.get("path", ""))
            if not os.path.exists(full):
                errors.append(f"file missing: {fh.get('path')}")
                continue
            actual = sha256_file(full)
            if actual != fh.get("sha256"):
                errors.append(f"file hash mismatch: {fh.get('path')}")
    return errors


def verify_receipt_file(path):
    try:
        receipt = json.load(open(path))
    except Exception as e:
        return False, [f"cannot parse receipt: {e}"], None
    errors = verify_data(receipt, check_files=True)
    ok = len(errors) == 0
    return ok, errors, receipt


def verify_in_memory(receipt):
    return verify_data(receipt, check_files=True)


def tamper_tests(receipt):
    results = []
    # 1) mutate summary metric in payload, recompute payload hash
    mut = copy.deepcopy(receipt)
    try:
        m = mut["payload"]["suites"]["hetero_shift"]["summary"][
            "stream_em_lora_r2"]["test_avg"]["mean"]
        mut["payload"]["suites"]["hetero_shift"]["summary"][
            "stream_em_lora_r2"]["test_avg"]["mean"] = m + 0.123
    except Exception:
        pass
    mut["payload_sha256"] = payload_hash(mut["payload"])
    errs1 = verify_in_memory(mut)
    results.append({
        "mutation": "summary.test_avg.mean+0.123",
        "mutated_payload_sha256": mut["payload_sha256"],
        "verify_ok": len(errs1) == 0,
        "errors": errs1[:5],
        "rejected": len(errs1) > 0,
    })
    # 2) mutate raw file hash field in payload (file hash tamper)
    mut2 = copy.deepcopy(receipt)
    mut2["payload"]["file_hashes"][0]["sha256"] = "0" * 64
    mut2["payload_sha256"] = payload_hash(mut2["payload"])
    errs2 = verify_in_memory(mut2)
    results.append({
        "mutation": "file_hashes[0].sha256=0",
        "mutated_payload_sha256": mut2["payload_sha256"],
        "verify_ok": len(errs2) == 0,
        "errors": errs2[:5],
        "rejected": len(errs2) > 0,
    })
    # 3) mutate raw metric on disk? cannot alter disk; simulate raw embedded
    # canonical hash mutation in suite metadata.
    mut3 = copy.deepcopy(receipt)
    mut3["payload"]["suites"]["hetero_shift"]["canonical_raw_sha256"] = "f" * 64
    mut3["payload_sha256"] = payload_hash(mut3["payload"])
    errs3 = verify_in_memory(mut3)
    results.append({
        "mutation": "suite.canonical_raw_sha256=f",
        "mutated_payload_sha256": mut3["payload_sha256"],
        "verify_ok": len(errs3) == 0,
        "errors": errs3[:5],
        "rejected": len(errs3) > 0,
    })
    return results


def seal(args):
    payload, suites, checks = build_payload()
    receipt = {
        "schema": SCHEMA,
        "lane": LANE,
        "payload": payload,
        "payload_sha256": payload_hash(payload),
        "verify": (
            "recompute sha256 over canonical JSON (sort_keys,separators=(',',':')) "
            "and recompute summaries/paired tests/budgets/determinism from raw JSON "
            "on disk; tamper rejections checked separately"),
    }
    # internal tamper verification before finalizing payload fields
    tts = tamper_tests(receipt)
    if not all(t["rejected"] for t in tts):
        raise RuntimeError("tamper verification failed: " + json.dumps(tts))
    payload["tamper_verification"] = {
        "mutated_payload_sha256s_differ": all(
            t["mutated_payload_sha256"] != receipt["payload_sha256"] for t in tts),
        "all_rejected": all(t["rejected"] for t in tts),
        "tests": tts,
    }
    receipt["payload"] = payload
    receipt["payload_sha256"] = payload_hash(payload)
    # recompute tamper mutations with final payload hash? tests record earlier hash;
    # rerun all rejections against final receipt to be strict.
    tts2 = tamper_tests(receipt)
    if not all(t["rejected"] for t in tts2):
        raise RuntimeError("final tamper verification failed")
    payload["tamper_verification"] = {
        "mutated_payload_sha256s_differ": all(
            t["mutated_payload_sha256"] != receipt["payload_sha256"] for t in tts2),
        "all_rejected": all(t["rejected"] for t in tts2),
        "tests": tts2,
    }
    receipt["payload_sha256"] = payload_hash(payload)
    errors = verify_data(receipt, check_files=True)
    if errors:
        print("SEAL REJECT: " + "; ".join(errors[:8]))
        return 1
    out = args.seal if isinstance(args.seal, str) and args.seal else DEFAULT_RECEIPT
    with open(out, "w", encoding="utf-8") as f:
        json.dump(receipt, f, indent=1, sort_keys=True)
        f.write("\n")
    # verify file written
    ok, errs, rec = verify_receipt_file(out)
    if not ok:
        print("SEAL VERIFY REJECT: " + "; ".join(errs[:8]))
        return 1
    print("SEAL PASS receipt=" + relpath(out))
    print("  payload_sha256=" + rec["payload_sha256"])
    print("  file_sha256=" + sha256_file(out))
    print(f"  suites={len(payload['suites'])} checks={len(payload['consistency_checks'])} tamper_tests={len(tts2)}")
    print(f"  findings={json.dumps(payload['findings_digest_summary'], sort_keys=True)}")
    return 0


def verify(args):
    path = args.verify if args.verify else DEFAULT_RECEIPT
    ok, errors, receipt = verify_receipt_file(path)
    if not ok:
        print("VERIFY REJECT: " + "; ".join(errors[:12]))
        return 1
    print("VERIFY PASS payload_sha256=" + receipt["payload_sha256"])
    print("  file_sha256=" + sha256_file(path))
    print(f"  checks={len(receipt['payload'].get('consistency_checks', []))}")
    return 0


def tamper(args):
    path = args.tamper if args.tamper else DEFAULT_RECEIPT
    try:
        receipt = json.load(open(path))
    except Exception as e:
        print(f"TAMPER REJECT: cannot load receipt: {e}")
        return 1
    ok, errors, _ = verify_receipt_file(path)
    if not ok:
        print("TAMPER baseline receipt invalid: " + "; ".join(errors[:5]))
        return 1
    results = tamper_tests(receipt)
    for t in results:
        print(f"mutation={t['mutation']} rejected={t['rejected']} "
              f"mutated_payload_sha256={t['mutated_payload_sha256']}")
        if not t["rejected"]:
            print("TAMPER FAIL: mutation was accepted")
            return 1
    print("TAMPER PASS all mutations rejected; original payload_sha256=" +
          receipt["payload_sha256"])
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seal", nargs="?", const=DEFAULT_RECEIPT, default=None)
    ap.add_argument("--verify", nargs="?", const=DEFAULT_RECEIPT, default=None)
    ap.add_argument("--tamper", nargs="?", const=DEFAULT_RECEIPT, default=None)
    args = ap.parse_args()
    if args.seal is not None:
        return seal(args)
    if args.verify is not None:
        return verify(args)
    if args.tamper is not None:
        return tamper(args)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
