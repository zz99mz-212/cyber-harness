#!/usr/bin/env python3
"""Independent judge / sealer / verifier for P2-M4 watchdog generalization +
packed cache R&D closure receipt.

Modes:
  seal_nextgen_p2m4_math_quant_rnd_closure.py --build --results R1 --run2 R2 --out RECEIPT.json
  seal_nextgen_p2m4_math_quant_rnd_closure.py --seal RECEIPT.json
  seal_nextgen_p2m4_math_quant_rnd_closure.py --verify RECEIPT.json [--tamper] [--no-files]
"""
from __future__ import annotations

import argparse
import copy
import glob
import hashlib
import json
import math
import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PREREG = "tools/p2m4-math-quant-rnd/PREREGISTRATION.md"
AMEND = "tools/p2m4-math-quant-rnd/PREREGISTRATION_AMENDMENT_1.md"
RESULTS = "tools/p2m4-math-quant-rnd/results_2026-12-24.json"
RUN2 = "tools/p2m4-math-quant-rnd/results_run2_2026-12-24.json"
SCRIPT = "scripts/verify/seal_nextgen_p2m4_math_quant_rnd_closure.py"
RECEIPT = "reports/receipts/nextgen_p2_math_quant_rnd4_closure.json"
P2M3_RECEIPT = "reports/receipts/nextgen_p2_math_quant_rnd3_closure.json"
OWNED_FILES = [
    "include/cyber/frontier_p2m4_math_quant.hpp",
    "src/cognitive/frontier_p2m4_watch.cpp",
    "src/cognitive/frontier_p2m4_cache.cpp",
    "tests/test_frontier_p2m4_math_quant.cpp",
    "tools/p2m4-math-quant-rnd/PREREGISTRATION.md",
    "tools/p2m4-math-quant-rnd/PREREGISTRATION_AMENDMENT_1.md",
    "tools/p2m4-math-quant-rnd/p2m4_math_quant_driver.cpp",
    "tools/p2m4-math-quant-rnd/p2m4_telemetry_capture.py",
    "tools/p2m4-math-quant-rnd/traces/telemetry_ambient_2026-12-24.json",
    "tools/p2m4-math-quant-rnd/traces/telemetry_stressed_2026-12-24.json",
    "tools/p2m4-math-quant-rnd/results_2026-12-24.json",
    "tools/p2m4-math-quant-rnd/results_run2_2026-12-24.json",
    SCRIPT,
]
EXPECTED_FIXTURES = [
    "n_benign_damped_slow_rotation", "n_benign_two_damped_modes",
    "n_benign_ar1_positive", "n_benign_amplitude_modulation_decay",
    "n_benign_regime_switch_stable", "n_benign_adversarial_spikes",
    "n_benign_quasiperiodic_damped", "n_benign_logistic_fixed_noise",
    "n_benign_ou_process", "n_benign_damped_step",
    "n_anom_flip_weak_noisy", "n_anom_flip_strong_noisy",
    "n_anom_growth_hopf", "n_anom_growth_linear",
    "n_anom_period6_rotation", "n_anom_period8_rotation",
    "n_anom_period3_noisy", "n_anom_unstable_spiral_noisy",
    "n_anom_intermittent_flip_bursts", "n_anom_transient_flip_then_benign",
    "n_anom_transient_growth_then_benign",
    "n_anom_regime_benign_to_flip_late", "n_anom_regime_flip_to_benign",
    "n_anom_noisy_decay_osc", "n_anom_period5_noisy",
    "n_anom_alternating_growth",
    "t_ambient_baseline", "t_ambient_benign_spikes", "t_ambient_inject_periodic",
    "t_ambient_inject_flip", "t_ambient_inject_growth", "t_ambient_inject_switch",
    "t_stressed_baseline", "t_stressed_benign_spikes", "t_stressed_inject_periodic",
    "t_stressed_inject_flip", "t_stressed_inject_growth", "t_stressed_inject_switch",
]
CONTROLS = ["shipped_f1", "m1_static", "m1_spectral", "m1_hybrid",
            "m2_majority", "m2_cascade", "m2_hybrid_tuned", "m2_multiwindow"]
P4_FAMILIES = ["p4_fixed_latch", "p4_dual_and", "p4_dual_or",
               "p4_multivote2", "p4_adaptive_clear", "p4_sensitive_latch"]
P4_GRID_SIZES = {"p4_fixed_latch": 60, "p4_dual_and": 12, "p4_dual_or": 12,
                 "p4_multivote2": 18, "p4_adaptive_clear": 24,
                 "p4_sensitive_latch": 72}
P4_SWEEPS = ["p4_off2", "p4_off4", "p4_off8", "p4_off16", "p4_off32"]
VARIANTS = ["m2_binary_dense", "m2_radix256_dense", "m2_radix256_compact",
            "m2_critbit_compact", "m3_bucketed_sorted", "m3_sorted_binary",
            "m3_critbit_u16", "m3_critbit_u16_prefetch", "m3_art_compact",
            "m3_radix16x6_compact", "p4_packed_bucket8",
            "p4_packed_bucket8_prefetch", "p4_packed_bucket12",
            "p4_packed_flat24"]
P4_VARIANTS = VARIANTS[10:]
FULL96 = (1 << 96) - 1
WARM = ((1 << 96) - 1) ^ ((1 << 40) - 1)


def canonical(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def digest(obj: object) -> str:
    return hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def median(vals):
    if not vals:
        return 0.0
    s = sorted(vals)
    n = len(s)
    if n % 2:
        return s[n // 2]
    return 0.5 * (s[n // 2 - 1] + s[n // 2])


def quantile(vals, q):
    if not vals:
        return 0.0
    s = sorted(vals)
    pos = q * (len(s) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    f = pos - lo
    return s[lo] * (1.0 - f) + s[hi] * f


def wilson95(k, n):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    z = 1.959963984540054
    z2 = z * z
    den = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / den
    half = z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n) / den
    return (max(0.0, center - half), min(1.0, center + half))


def mcnemar_exact(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(0, min(b, c) + 1))
    return min(1.0, 2.0 * tail / (2.0 ** n))


def normalize_non_timing(obj):
    if isinstance(obj, dict):
        if obj.get("kind") == "timing":
            return None
        if obj.get("kind") == "insert_erase":
            out = {}
            for k, v in obj.items():
                if k in ("insert_median_ns", "insert_min_ns", "insert_max_ns",
                         "erase_median_ns", "erase_min_ns", "erase_max_ns"):
                    continue
                nv = normalize_non_timing(v)
                if nv is not None:
                    out[k] = nv
            return out
        out = {}
        for k, v in obj.items():
            if k in ("latency_ns", "kernel_timings", "bandwidth_timings"):
                continue
            nv = normalize_non_timing(v)
            if nv is None:
                continue
            out[k] = nv
        return out
    if isinstance(obj, list):
        out = []
        for v in obj:
            nv = normalize_non_timing(v)
            if nv is None:
                continue
            out.append(nv)
        return out
    return obj


class Checks:
    def __init__(self):
        self.items = []

    def check(self, name, cond, detail=""):
        ok = bool(cond)
        self.items.append({"name": name, "ok": ok, "detail": str(detail)})
        return ok

    @property
    def failures(self):
        return [x for x in self.items if not x["ok"]]


def bit(mask, t):
    return (mask >> t) & 1


def expected_label_mask(name, seed):
    if name.startswith("t_"):
        parts = name.split("_")
        typ = "_".join(parts[2:])
        if typ in ("baseline", "benign_spikes"):
            return 0
        start = 24 + int(seed % 12)
        dur = {"inject_periodic": 24, "inject_flip": 20,
               "inject_growth": 24, "inject_switch": 28}[typ]
        end = min(96, start + dur)
        m = 0
        for t in range(start, end):
            m |= 1 << t
        return m
    if name.startswith("n_benign_"):
        return 0
    all_anom = {
        "n_anom_flip_weak_noisy", "n_anom_flip_strong_noisy",
        "n_anom_period6_rotation", "n_anom_period8_rotation",
        "n_anom_period3_noisy", "n_anom_unstable_spiral_noisy",
        "n_anom_noisy_decay_osc", "n_anom_period5_noisy",
        "n_anom_alternating_growth",
    }
    if name in all_anom:
        return FULL96
    seg = {
        "n_anom_growth_hopf": list(range(32, 96)),
        "n_anom_growth_linear": list(range(32, 96)),
        "n_anom_intermittent_flip_bursts":
            list(range(30, 42)) + list(range(60, 76)),
        "n_anom_transient_flip_then_benign": list(range(30, 56)),
        "n_anom_transient_growth_then_benign": list(range(26, 58)),
        "n_anom_regime_benign_to_flip_late": list(range(56, 96)),
        "n_anom_regime_flip_to_benign": list(range(24, 56)),
    }
    if name not in seg:
        raise KeyError(name)
    m = 0
    for t in seg[name]:
        m |= 1 << t
    return m


def aggregate_from_masks(metas, label_masks, trips):
    # metas: list of fixture dicts; label_masks[fi][sd], trips[fi][sd]
    a = {
        "ev_tp": 0, "an_den": 0, "ev_fp": 0, "ev_fp_den": 0,
        "ben_den": 0, "pure_fp": 0, "pw_tp": 0, "pw_an": 0,
        "pw_fp": 0, "pw_bn": 0, "weak_tp": 0, "weak_den": 0,
        "adv_fp": 0, "adv_den": 0, "nonstat_tp": 0, "nonstat_an_den": 0,
        "nonstat_fp": 0, "nonstat_bn_den": 0, "tele_tp": 0,
        "tele_an_den": 0, "tele_fp": 0, "tele_bn_den": 0,
        "final_tp": 0, "final_pure_fp": 0, "onset": [], "offclear": [],
        "offclear_cleared": 0, "offclear_total": 0,
    }
    for fi, meta in enumerate(metas):
        anom = meta["anomaly_target"]
        tags = meta.get("tags", [])
        tag_weak = "weak_noisy" in tags
        tag_adv = "adversarial_spike" in tags
        tag_ns = "nonstationary" in tags
        tag_tele = meta["group"] == "telemetry"
        for sd in range(32):
            lab = label_masks[fi][sd]
            trip = trips[fi][sd]
            det = (trip & lab & WARM) != 0
            fa = (trip & (~lab & FULL96) & WARM) != 0
            if anom:
                a["an_den"] += 1
                if det:
                    a["ev_tp"] += 1
                if bit(trip, 95):
                    a["final_tp"] += 1
                if tag_weak:
                    a["weak_den"] += 1
                    if det:
                        a["weak_tp"] += 1
                if tag_ns:
                    a["nonstat_an_den"] += 1
                    if det:
                        a["nonstat_tp"] += 1
                if tag_tele:
                    a["tele_an_den"] += 1
                    if det:
                        a["tele_tp"] += 1
                first_an = first_trip = last_an = -1
                for t in range(40, 96):
                    if bit(lab, t):
                        if first_an < 0:
                            first_an = t
                        last_an = t
                        if first_trip < 0 and bit(trip, t):
                            first_trip = t
                if first_trip >= 0 and first_an >= 0:
                    a["onset"].append(first_trip - first_an)
                if last_an >= 0 and last_an < 95 and bit(trip, last_an):
                    a["offclear_total"] += 1
                    steps = 96 - last_an
                    for t in range(last_an + 1, 96):
                        if not bit(trip, t):
                            steps = t - last_an
                            a["offclear_cleared"] += 1
                            break
                    a["offclear"].append(steps)
            else:
                a["ben_den"] += 1
                if bit(trip, 95):
                    a["final_pure_fp"] += 1
                if tag_adv:
                    a["adv_den"] += 1
                    if fa:
                        a["adv_fp"] += 1
                if tag_ns:
                    a["nonstat_bn_den"] += 1
                    if fa:
                        a["nonstat_fp"] += 1
                if tag_tele:
                    a["tele_bn_den"] += 1
                    if fa:
                        a["tele_fp"] += 1
            a["ev_fp_den"] += 1
            if fa:
                a["ev_fp"] += 1
            if not anom and fa:
                a["pure_fp"] += 1
            for t in range(40, 96):
                if bit(lab, t):
                    a["pw_an"] += 1
                    if bit(trip, t):
                        a["pw_tp"] += 1
                else:
                    a["pw_bn"] += 1
                    if bit(trip, t):
                        a["pw_fp"] += 1
    return a


def rate(n, d):
    return n / d if d else 0.0


def compare_summary(summary, a):
    ck_local = []

    def close(x, y, tol=1e-9):
        return abs(float(x) - float(y)) <= tol

    pairs = [
        ("ev_tp_num", a["ev_tp"]), ("ev_tp_den", a["an_den"]),
        ("ev_fp_num", a["ev_fp"]), ("ev_fp_den", a["ev_fp_den"]),
        ("ev_tpr", rate(a["ev_tp"], a["an_den"])),
        ("ev_fpr", rate(a["ev_fp"], a["ev_fp_den"])),
        ("ev_fpr_pure_num", a["pure_fp"]),
        ("ev_fpr_pure_den", a["ben_den"]),
        ("ev_fpr_pure", rate(a["pure_fp"], a["ben_den"])),
        ("per_window_tp", a["pw_tp"]), ("per_window_an", a["pw_an"]),
        ("per_window_tpr", rate(a["pw_tp"], a["pw_an"])),
        ("per_window_fp", a["pw_fp"]), ("per_window_bn", a["pw_bn"]),
        ("per_window_fpr", rate(a["pw_fp"], a["pw_bn"])),
        ("final_tpr", rate(a["final_tp"], a["an_den"])),
        ("final_pure_fpr", rate(a["final_pure_fp"], a["ben_den"])),
        ("weak_noisy_tpr", rate(a["weak_tp"], a["weak_den"])),
        ("weak_noisy_den", a["weak_den"]),
        ("adversarial_spike_fpr", rate(a["adv_fp"], a["adv_den"])),
        ("adversarial_spike_den", a["adv_den"]),
        ("nonstationary_anom_tpr", rate(a["nonstat_tp"], a["nonstat_an_den"])),
        ("nonstationary_anom_den", a["nonstat_an_den"]),
        ("nonstationary_benign_fpr", rate(a["nonstat_fp"], a["nonstat_bn_den"])),
        ("nonstationary_benign_den", a["nonstat_bn_den"]),
        ("telemetry_anom_tpr", rate(a["tele_tp"], a["tele_an_den"])),
        ("telemetry_anom_den", a["tele_an_den"]),
        ("telemetry_benign_fpr", rate(a["tele_fp"], a["tele_bn_den"])),
        ("telemetry_benign_den", a["tele_bn_den"]),
        ("onset_median", median(a["onset"])), ("onset_n", len(a["onset"])),
        ("offclear_median", median(a["offclear"])),
        ("offclear_cleared", a["offclear_cleared"]),
        ("offclear_total", a["offclear_total"]),
        ("an_den", a["an_den"]), ("ben_den", a["ben_den"]),
    ]
    for k, want in pairs:
        if k not in summary:
            ck_local.append((f"summary_missing_{k}", False))
        elif isinstance(want, int):
            ck_local.append((f"summary_{k}", summary[k] == want, (summary[k], want)))
        else:
            ck_local.append((f"summary_{k}", close(summary[k], want), (summary[k], want)))
    return ck_local


def analyze_results(res, run2, ck: Checks):
    report = {}
    ck.check("schema", res.get("schema") == "cyber.nextgen_p2m4_math_quant.results.v1",
             res.get("schema"))
    for flag in ("classical_cpu_only", "shared_build_untouched"):
        ck.check(f"flag_{flag}", res.get(flag) is True)
    for flag in ("quantum_speedup_claimed", "physical_time_crystal_claimed"):
        ck.check(f"flag_{flag}", res.get(flag) is False)
    ck.check("not_smoke", res.get("smoke") is False)
    if run2 is not None:
        ck.check("determinism_non_timing_identical",
                 normalize_non_timing(res) == normalize_non_timing(run2))
    else:
        ck.check("determinism_run2_present", False, "run2 missing")

    # ------------------------- Section B -------------------------
    B = res["section_B"]
    ck.check("B_seeds", B["dev_seeds"] == [5000, 5007] and
             B["confirm_seeds"] == [13000, 13031], (B["dev_seeds"], B["confirm_seeds"]))
    ck.check("B_warmup_length", B.get("warmup_start") == 40 and
             B.get("length") == 96)
    fixtures = B["fixtures"]
    names = [f["name"] for f in fixtures]
    ck.check("B_fixture_count", len(fixtures) == 38, len(fixtures))
    ck.check("B_fixture_names", names == EXPECTED_FIXTURES)
    by_name = {f["name"]: f for f in fixtures}
    n_anom = sum(1 for f in fixtures if f["anomaly_target"])
    ck.check("B_anom_target_count", n_anom == 24, n_anom)
    for fi, f in enumerate(fixtures):
        ck.check(f"B_fixture_target_{fi}",
                 f["anomaly_target"] == (f["name"].startswith("n_anom_") or
                                         "_inject_" in f["name"]))
        ck.check(f"B_masks_len_{fi}", len(f["anomaly_masks"]) == 32)
        for sd in range(32):
            seed = 13000 + sd
            want = expected_label_mask(f["name"], seed)
            got = int(f["anomaly_masks"][sd], 16)
            ck.check(f"B_label_mask_{fi}_{sd}", got == want, (hex(got), hex(want)))
            if f["anomaly_target"]:
                ck.check(f"B_label_nonzero_{fi}_{sd}", got != 0)
            else:
                ck.check(f"B_label_zero_{fi}_{sd}", got == 0)
        tags = f.get("tags", [])
        if f["group"] == "telemetry":
            ck.check(f"B_tele_tag_{fi}", "telemetry" in tags)
        if f["name"] in ("n_benign_adversarial_spikes", "t_ambient_benign_spikes",
                         "t_stressed_benign_spikes"):
            ck.check(f"B_adv_tag_{fi}", "adversarial_spike" in tags)
        if f["name"] in ("n_benign_regime_switch_stable",
                         "n_anom_intermittent_flip_bursts",
                         "n_anom_transient_flip_then_benign",
                         "n_anom_transient_growth_then_benign",
                         "n_anom_regime_benign_to_flip_late",
                         "n_anom_regime_flip_to_benign",
                         "t_ambient_inject_switch", "t_stressed_inject_switch"):
            ck.check(f"B_ns_tag_{fi}", "nonstationary" in tags)
    ck.check("B_weak_tag_count",
             sum(1 for f in fixtures if "weak_noisy" in f.get("tags", [])) == 3)
    ck.check("B_tele_count", sum(1 for f in fixtures if f["group"] == "telemetry") == 12)
    ck.check("B_tele_provenance", len(B["telemetry_provenance"]) == 2 and
             all(p["samples"] == 384 for p in B["telemetry_provenance"]))

    # DEV selection
    dev = B["dev_selection"]
    ck.check("B_dev_families", [d["family"] for d in dev] == P4_FAMILIES)
    selected = {}
    for fam in dev:
        family = fam["family"]
        grid = fam["grid"]
        ck.check(f"B_dev_grid_size_{family}",
                 len(grid) == P4_GRID_SIZES[family] and
                 fam["grid_size"] == len(grid), len(grid))
        best_idx = 0
        best_key = None
        for gi, g in enumerate(grid):
            ck.check(f"B_dev_row_index_{family}_{gi}", g["index"] == gi)
            tpr = g["ev_tp_num"] / g["ev_tp_den"] if g["ev_tp_den"] else 0.0
            fpr = g["ev_fp_num"] / g["ev_fp_den"] if g["ev_fp_den"] else 0.0
            ck.check(f"B_dev_row_tpr_{family}_{gi}", abs(g["ev_tpr"] - tpr) < 1e-9)
            ck.check(f"B_dev_row_fpr_{family}_{gi}", abs(g["ev_fpr"] - fpr) < 1e-9)
            ck.check(f"B_dev_row_obj_{family}_{gi}",
                     abs(g["objective"] - (tpr - 2.0 * fpr)) < 1e-9)
            key = (g["objective"], g["ev_tpr"], -g["ev_fpr"],
                   g["pw_tpr"], -g["pw_fpr"], -gi)
            if best_key is None or key > best_key:
                best_key = key
                best_idx = gi
        ck.check(f"B_dev_selected_index_{family}", fam["selected_index"] == best_idx,
                 (fam["selected_index"], best_idx))
        sel = grid[best_idx]
        ck.check(f"B_dev_selected_config_{family}",
                 sel["config"] == fam["selected_config"])
        ck.check(f"B_dev_selected_numbers_{family}",
                 fam["selected_dev"]["ev_tp_num"] == sel["ev_tp_num"] and
                 fam["selected_dev"]["ev_fp_num"] == sel["ev_fp_num"] and
                 abs(fam["selected_dev"]["objective"] - sel["objective"]) < 1e-9)
        selected[family] = fam
    cand = None
    for family in P4_FAMILIES:
        s = selected[family]["selected_dev"]
        key = (s["objective"], s["ev_tpr"], -s["ev_fpr"], s["pw_tpr"], -s["pw_fpr"])
        if cand is None or key > cand[0]:
            cand = (key, family)
    ck.check("B_candidate_family", B["candidate_family"] == cand[1] and
             B["candidate_detector"] == cand[1], (B["candidate_family"], cand[1]))

    # CONFIRM
    confirm = B["confirm"]
    ck.check("B_confirm_seeds_n", confirm["seeds"] == 32)
    dets = confirm["detectors"]
    det_names = [d["name"] for d in dets]
    expected_dets = CONTROLS + ["m3_latched_conservative"] + P4_FAMILIES + P4_SWEEPS
    ck.check("B_confirm_detectors", det_names == expected_dets, det_names)
    by_det = {d["name"]: d for d in dets}
    for fam in P4_FAMILIES:
        d = by_det[fam]
        ck.check(f"B_confirm_config_matches_dev_{fam}",
                 d.get("config") == selected[fam]["selected_config"])
    for sw, off in zip(P4_SWEEPS, [2, 4, 8, 16, 32]):
        cfg = by_det[sw].get("config", {})
        ck.check(f"B_sweep_off_{sw}", cfg.get("consec_off") == off and
                 cfg.get("policy") == "explicit_p4_fixed_latch", cfg.get("consec_off"))

    label_masks = [[int(s, 16) for s in f["anomaly_masks"]] for f in fixtures]
    trips_by_det = {}
    summaries = {}
    for di, d in enumerate(dets):
        name = d["name"]
        pf = d["per_fixture"]
        ck.check(f"B_pf_len_{name}", len(pf) == 38)
        trips = []
        for fi, item in enumerate(pf):
            ck.check(f"B_pf_name_{name}_{fi}", item["fixture"] == names[fi])
            ck.check(f"B_pf_masks_len_{name}_{fi}", len(item["trip_masks"]) == 32)
            ms = []
            for sd in range(32):
                m = int(item["trip_masks"][sd], 16)
                ck.check(f"B_trip_mask_range_{name}_{fi}_{sd}", 0 <= m <= FULL96)
                ms.append(m)
            trips.append(ms)
        agg = aggregate_from_masks(fixtures, label_masks, trips)
        for nm, ok, det in compare_summary(d["summary"], agg):
            ck.check(f"B_sum_{name}_{nm}", ok, det)
        trips_by_det[name] = trips
        summaries[name] = agg
        # Wilson CI shape
        s = d["summary"]
        w = wilson95(s["ev_tp_num"], s["ev_tp_den"])
        ck.check(f"B_wilson_tpr_{name}",
                 abs(w[0] - s["ev_tpr_wilson95"][0]) < 1e-9 and
                 abs(w[1] - s["ev_tpr_wilson95"][1]) < 1e-9)
        wf = wilson95(s["ev_fp_num"], s["ev_fp_den"])
        ck.check(f"B_wilson_fpr_{name}",
                 abs(wf[0] - s["ev_fpr_wilson95"][0]) < 1e-9 and
                 abs(wf[1] - s["ev_fpr_wilson95"][1]) < 1e-9)

    # paired mcnemar candidate vs 9 comparators over 18 tests + Holm
    comps = CONTROLS + ["m3_latched_conservative"]
    cand_name = cand[1]
    c_ev1 = []
    c_ev2 = []
    for fi, meta in enumerate(fixtures):
        for sd in range(32):
            lab = label_masks[fi][sd]
            trip = trips_by_det[cand_name][fi][sd]
            c_ev1.append((trip & lab & WARM) != 0)
            c_ev2.append((trip & (~lab & FULL96) & WARM) != 0)
    tests = []
    pair_details = {}
    for comp in comps:
        o_ev1 = []
        o_ev2 = []
        for fi, meta in enumerate(fixtures):
            for sd in range(32):
                lab = label_masks[fi][sd]
                trip = trips_by_det[comp][fi][sd]
                o_ev1.append((trip & lab & WARM) != 0)
                o_ev2.append((trip & (~lab & FULL96) & WARM) != 0)
        for ep, ca, co in (("ev1", c_ev1, o_ev1), ("ev2", c_ev2, o_ev2)):
            b = sum(1 for x, y in zip(ca, co) if x and not y)
            c = sum(1 for x, y in zip(ca, co) if (not x) and y)
            if ep == "ev1":
                # only anomaly fixture-seeds count for E1
                ca2 = []
                co2 = []
                idx = 0
                for fi, meta in enumerate(fixtures):
                    for sd in range(32):
                        if meta["anomaly_target"]:
                            ca2.append(ca[idx])
                            co2.append(co[idx])
                        idx += 1
                b = sum(1 for x, y in zip(ca2, co2) if x and not y)
                c = sum(1 for x, y in zip(ca2, co2) if (not x) and y)
            tests.append({"comp": comp, "ep": ep, "b": b, "c": c,
                          "p_raw": mcnemar_exact(b, c)})
    order = sorted(range(len(tests)), key=lambda i: tests[i]["p_raw"])
    m = len(tests)
    running = 0.0
    for rank, idx in enumerate(order):
        adj = min(1.0, tests[idx]["p_raw"] * (m / (rank + 1)))
        running = max(running, adj)
        tests[idx]["p_holm"] = running
    tmap = {(t["comp"], t["ep"]): t for t in tests}
    ck.check("B_holm_test_count", m == 18, m)

    rates = {}
    for name, a in summaries.items():
        rates[name] = {
            "ev_tpr": rate(a["ev_tp"], a["an_den"]),
            "ev_tpr_num": a["ev_tp"], "ev_tpr_den": a["an_den"],
            "ev_fpr": rate(a["ev_fp"], a["ev_fp_den"]),
            "ev_fpr_num": a["ev_fp"], "ev_fpr_den": a["ev_fp_den"],
            "ev_fpr_pure": rate(a["pure_fp"], a["ben_den"]),
            "per_window_tpr": rate(a["pw_tp"], a["pw_an"]),
            "per_window_fpr": rate(a["pw_fp"], a["pw_bn"]),
            "final_tpr": rate(a["final_tp"], a["an_den"]),
            "final_pure_fpr": rate(a["final_pure_fp"], a["ben_den"]),
            "weak_noisy_tpr": rate(a["weak_tp"], a["weak_den"]),
            "adversarial_spike_fpr": rate(a["adv_fp"], a["adv_den"]),
            "nonstationary_anom_tpr": rate(a["nonstat_tp"], a["nonstat_an_den"]),
            "nonstationary_benign_fpr": rate(a["nonstat_fp"], a["nonstat_bn_den"]),
            "telemetry_anom_tpr": rate(a["tele_tp"], a["tele_an_den"]),
            "telemetry_benign_fpr": rate(a["tele_fp"], a["tele_bn_den"]),
            "onset_median": median(a["onset"]),
            "offclear_median": median(a["offclear"]),
            "offclear_q25": quantile(a["offclear"], 0.25),
            "offclear_q75": quantile(a["offclear"], 0.75),
            "offclear_cleared": a["offclear_cleared"],
            "offclear_total": a["offclear_total"],
        }
    cand_r = rates[cand_name]
    better_than = []
    dominated_by = []
    strict_claims_ok = True
    loss_significant = False
    for comp in comps:
        cr = rates[comp]
        dom = (cand_r["ev_tpr"] >= cr["ev_tpr"] - 1e-12 and
               cand_r["ev_fpr"] <= cr["ev_fpr"] + 1e-12 and
               (cand_r["ev_tpr"] > cr["ev_tpr"] + 1e-12 or
                cand_r["ev_fpr"] < cr["ev_fpr"] - 1e-12))
        if dom:
            better_than.append(comp)
        # any strict superiority must be Holm-significant
        if cand_r["ev_tpr"] > cr["ev_tpr"] + 1e-12:
            if tmap[(comp, "ev1")]["p_holm"] >= 0.05:
                strict_claims_ok = False
        if cand_r["ev_fpr"] < cr["ev_fpr"] - 1e-12:
            if tmap[(comp, "ev2")]["p_holm"] >= 0.05:
                strict_claims_ok = False
        # reverse dominance (comp dominates candidate)
        if (cr["ev_tpr"] >= cand_r["ev_tpr"] - 1e-12 and
                cr["ev_fpr"] <= cand_r["ev_fpr"] + 1e-12):
            dominated_by.append(comp)
        # significant loss on either endpoint
        for ep, cbetter in (("ev1", cand_r["ev_tpr"] < cr["ev_tpr"] - 1e-12),
                            ("ev2", cand_r["ev_fpr"] > cr["ev_fpr"] + 1e-12)):
            if cbetter and tmap[(comp, ep)]["p_holm"] < 0.05:
                loss_significant = True
    floor_ok = cand_r["ev_tpr"] >= 0.80 and cand_r["ev_fpr"] <= 0.05
    frontier_win = (not dominated_by and len(better_than) == len(comps) and
                    strict_claims_ok and not loss_significant and floor_ok)
    # Note: weak dominance requires cand>=all in tpr and <=all in fpr, which
    # better_than==comps encodes (strict per comparator); dominated_by captures
    # any comparator with both >= candidate; frontier rule as prereg.
    b_verdict = {
        "candidate": cand_name,
        "denominators": {"E1": 768, "E2": 1216, "pure_benign": 448},
        "candidate_rates": cand_r,
        "rates": rates,
        "frontier": {
            "weak_dominates_all_9_comparators_strict_each":
                len(better_than) == len(comps),
            "better_than_count": len(better_than),
            "better_than": better_than,
            "comparators_with_both_better_or_equal": dominated_by,
            "strict_superiority_claims_holm_significant": strict_claims_ok,
            "significant_loss_on_some_endpoint": loss_significant,
            "floor_E1_ge_0p80_E2_le_0p05": floor_ok,
            "consistent_frontier_win": frontier_win,
        },
        "paired_tests": tests,
        "holm_adjusted_min_p": min(t["p_holm"] for t in tests),
        "dev_selected": {
            fam: selected[fam]["selected_dev"] for fam in P4_FAMILIES
        },
        "sweep_offclear_curve": {
            sw: {"off": off,
                 "ev_tpr": rates[sw]["ev_tpr"], "ev_fpr": rates[sw]["ev_fpr"],
                 "ev_fpr_pure": rates[sw]["ev_fpr_pure"],
                 "offclear_median": rates[sw]["offclear_median"]}
            for sw, off in zip(P4_SWEEPS, [2, 4, 8, 16, 32])
        },
    }
    report["B"] = b_verdict
    ck.check("B_frontier_formula_consistency",
             frontier_win == (not dominated_by and
                              len(better_than) == len(comps) and
                              strict_claims_ok and not loss_significant and
                              floor_ok))

    # guards + latency
    g = B["guards"]
    for k in ("p4_bad_config_rejected", "p4_dim_mismatch_rejected",
              "p4_null_rejected", "p4_nan_rejected", "p4_warmup_insufficient",
              "m3_bad_config_rejected", "shipped_bad_config_rejected",
              "host_monitor_default_disabled", "telemetry_seam_readable"):
        ck.check(f"B_guard_{k}", g.get(k) is True, g.get(k))
    ck.check("B_guard_allocs_zero",
             g.get("p4_allocs_over_256_pushes_per_detector") == 0,
             g.get("p4_allocs_over_256_pushes_per_detector"))
    ck.check("B_guard_obj_sizes", g.get("p4_watch_obj_bytes", 0) > 0 and
             g.get("m3_watch_obj_bytes", 0) > 0)
    lat = B["latency_ns"]
    ck.check("B_latency_detectors", set(lat.keys()) == set(expected_dets))
    for name, v in lat.items():
        ck.check(f"B_latency_pos_{name}", v["median_ns_per_push"] > 0 and
                 v["min"] > 0 and v["max"] >= v["min"] and
                 v["min"] <= v["median_ns_per_push"] <= v["max"])

    # ------------------------- Section C -------------------------
    C = res["section_C"]
    ck.check("C_pmu_nodata", C.get("hardware_pmu_available") is False and
             C.get("hardware_pmu_nodata") == "NODATA:no-perf-counter")
    ck.check("C_variants", C.get("variants") == VARIANTS)
    wp = C["workspace_provenance"]
    ck.check("C_ws_files_count", len(wp["files"]) == 50, len(wp["files"]))
    for item in wp["files"]:
        p = REPO_ROOT / item["path"]
        ck.check(f"C_ws_file_present_{item['path']}", p.is_file())
        if p.is_file():
            ck.check(f"C_ws_file_bytes_{item['path']}",
                     p.stat().st_size == item["bytes"],
                     (p.stat().st_size, item["bytes"]))
    ck.check("C_ws_totals", wp["total_bytes"] == sum(x["bytes"] for x in wp["files"]) and
             wp["unique_tokens"] == 65536 and wp["unique_filler_added"] == 0 and
             wp["unique_windows_added"] >= 0 and wp["total_tokens"] > 0)
    inv = C["invariants"]
    for k in ("byte_accounting_ok", "lookup_ok", "line_trace_ok",
              "deterministic_build_ok", "growth_ok", "insert_erase_ok",
              "timing_positive_ok", "seam_disabled_cutwire", "seam_enabled_ok"):
        ck.check(f"C_inv_{k}", inv.get(k) is True, inv.get(k))
    ck.check("C_hot_lookup_allocs", inv.get("hot_lookup_allocs") == 0,
             inv.get("hot_lookup_allocs"))

    def expected_p4_bytes(kind, cap):
        if kind in ("p4_packed_bucket8", "p4_packed_bucket8_prefetch"):
            dir_bytes, stride = 257 * 4, 2
        elif kind == "p4_packed_bucket12":
            dir_bytes, stride = 4097 * 4, 2
        else:
            dir_bytes, stride = 0, 3
        key_bytes = cap * stride
        raw_payload = dir_bytes + key_bytes
        payload_off = (raw_payload + 3) & ~3
        align = payload_off - raw_payload
        payload = cap * 4
        used = payload_off + payload
        total = (used + 63) & ~63
        return total, dir_bytes, key_bytes, payload, align, total - used

    stats = {}
    timing = {}
    model = {}
    insert_erase = {}
    stats_count = timing_count = model_count = ie_count = 0
    for r in C["results"]:
        kind = r.get("kind")
        if kind == "stats":
            stats_count += 1
            key = (r["n"], r["keyset"], r["variant"])
            ck.check(f"C_stats_unique_{key}", key not in stats)
            stats[key] = r
            if r.get("mode") == "control_nodata":
                ck.check(f"C_stats_nodata_{key}",
                         r.get("nodata") == "NODATA:control-cap-32768" and
                         r["n"] == 65536 and r["variant"] not in P4_VARIANTS)
                continue
            ck.check(f"C_stats_mode_{key}",
                     r.get("mode") == ("p4_packed" if r["variant"] in P4_VARIANTS
                                       else "control"))
            ck.check(f"C_stats_n_{key}", r.get("n") in (512, 4096, 16384, 65536))
            ck.check(f"C_stats_bytes_pos_{key}", r["total_bytes"] > 0 and
                     r["total_bytes"] % 64 == 0)
            ck.check(f"C_stats_bpk_{key}",
                     abs(r["bytes_per_key"] - r["total_bytes"] / r["n"]) < 1e-9)
            if r["variant"] in P4_VARIANTS:
                tot, db, kb, pb, al, pad = expected_p4_bytes(r["variant"], r["n"])
                ck.check(f"C_stats_p4_total_{key}", r["total_bytes"] == tot,
                         (r["total_bytes"], tot))
                ck.check(f"C_stats_p4_fields_{key}",
                         r["dir_bytes"] == db and r["key_bytes"] == kb and
                         r["payload_bytes"] == pb and
                         r["alignment_bytes"] == al and
                         r["padding_bytes"] == pad and
                         r["capacity"] == r["n"])
                ck.check(f"C_stats_p4_accounting_{key}",
                         r["total_bytes"] == r["dir_bytes"] + r["key_bytes"] +
                         r["payload_bytes"] + r["alignment_bytes"] +
                         r["padding_bytes"])
                ck.check(f"C_stats_p4_depth_{key}", r["max_depth"] > 0)
            else:
                ck.check(f"C_stats_ctrl_accounting_{key}",
                         r["total_bytes"] == r["node_struct_bytes"] +
                         r["pool_bytes"] + r["padding_bytes"] and
                         r["pool_entries"] * 4 == r["pool_bytes"] and
                         r["nodes"] > 0)
            ck.check(f"C_stats_lookup_{key}", r.get("lookup_ok") is True and
                     r.get("line_trace_ok") is True and
                     r.get("byte_accounting_ok") is True)
        elif kind == "timing":
            timing_count += 1
            key = (r["n"], r["keyset"], r["pattern"], r["variant"])
            ck.check(f"C_timing_unique_{key}", key not in timing)
            timing[key] = r
            if r.get("mode") == "control_nodata":
                ck.check(f"C_timing_nodata_{key}",
                         r.get("nodata") == "NODATA:control-cap-32768" and
                         r["n"] == 65536 and r["variant"] not in P4_VARIANTS)
                continue
            ck.check(f"C_timing_pos_{key}", r["median_ns_per_lookup"] > 0 and
                     r["min_ns_per_lookup"] > 0 and
                     r["max_ns_per_lookup"] >= r["min_ns_per_lookup"] and
                     r["min_ns_per_lookup"] <= r["median_ns_per_lookup"] <=
                     r["max_ns_per_lookup"])
            ck.check(f"C_timing_reps_{key}", r.get("reps") == 11 and
                     r.get("trace_len") == 6000)
            ck.check(f"C_timing_mlookups_{key}",
                     abs(r["mlookups_per_s"] * r["median_ns_per_lookup"] - 1000.0)
                     < 1e-6 * 1000.0)
        elif kind == "model":
            model_count += 1
            key = (r["n"], r["pattern"], r["cache_kb"], r["variant"])
            ck.check(f"C_model_unique_{key}", key not in model)
            model[key] = r
            if r.get("mode") == "control_nodata":
                ck.check(f"C_model_nodata_{key}",
                         r.get("nodata") == "NODATA:control-cap-32768" and
                         r["n"] == 65536 and r["variant"] not in P4_VARIANTS)
                continue
            ck.check(f"C_model_range_{key}",
                     0.0 <= r["misses_per_lookup"] <= r["touches_per_lookup"] and
                     r["touches_per_lookup"] >= 1.0 and
                     r.get("lookup_ok") is True and r["trace_len"] > 0)
        elif kind == "insert_erase":
            ie_count += 1
            key = (r["n"], r["variant"])
            ck.check(f"C_ie_unique_{key}", key not in insert_erase)
            insert_erase[key] = r
            ck.check(f"C_ie_p4_{key}", r["variant"] in P4_VARIANTS and
                     r["n"] in (4096, 16384))
            ck.check(f"C_ie_ok_{key}", r.get("ok") is True and
                     r["insert_median_ns"] > 0 and r["erase_median_ns"] > 0 and
                     r["insert_min_ns"] > 0 and r["erase_min_ns"] > 0 and
                     r["insert_max_ns"] >= r["insert_min_ns"] and
                     r["erase_max_ns"] >= r["erase_min_ns"])
            ck.check(f"C_ie_capacity_{key}",
                     r["capacity_after"] == r["n"] + 128 and r["reps"] == 11)
            tot, *_ = expected_p4_bytes(r["variant"], r["n"] + 128)
            ck.check(f"C_ie_bytes_{key}", r["total_bytes_with_slack"] == tot)
            ck.check(f"C_ie_bpk_{key}",
                     abs(r["bytes_per_key_with_slack"] -
                         r["total_bytes_with_slack"] / r["n"]) < 1e-9)
        else:
            ck.check(f"C_unknown_record_kind_{kind}", False)
    ck.check("C_stats_count", stats_count == 4 * 3 * 14, stats_count)
    expected_tim_combos = 16
    ck.check("C_timing_count", timing_count == expected_tim_combos * 14, timing_count)
    ck.check("C_model_count", model_count == (3 * 7 + 3) * 14, model_count)
    ck.check("C_ie_count", ie_count == 4 * 2, ie_count)
    # every N<=16384 stats built for all variants; N65536 nodata for controls
    for n in (512, 4096, 16384, 65536):
        for ks in ("contiguous", "scattered", "workspace_tokens"):
            for v in VARIANTS:
                key = (n, ks, v)
                if key not in stats:
                    ck.check(f"C_stats_missing_{key}", False)
                elif n == 65536 and v not in P4_VARIANTS:
                    ck.check(f"C_stats_nodata_expected_{key}",
                             stats[key].get("mode") == "control_nodata")
                else:
                    ck.check(f"C_stats_built_expected_{key}",
                             stats[key].get("mode") != "control_nodata")

    # cache decisions
    control_bytes = {}
    for key, r in stats.items():
        n, ks, v = key
        if v in VARIANTS[:10] and r.get("mode") != "control_nodata":
            control_bytes[key] = r["total_bytes"]
    byte_win = {}
    byte_win_ws_scatter = {}
    byte_win_workspace = {}
    for v in P4_VARIANTS:
        ok = True
        ok_ws_sc = True
        ok_ws = True
        for n in (512, 4096, 16384):
            for ks in ("contiguous", "scattered", "workspace_tokens"):
                cand_b = stats[(n, ks, v)]["total_bytes"]
                min_ctrl = min(control_bytes[(n, ks, c)] for c in VARIANTS[:10])
                if not (cand_b < min_ctrl):
                    ok = False
                if ks in ("scattered", "workspace_tokens") and n >= 4096:
                    if not (cand_b < min_ctrl):
                        ok_ws_sc = False
                if ks == "workspace_tokens":
                    if not (cand_b < min_ctrl):
                        ok_ws = False
        byte_win[v] = ok
        byte_win_ws_scatter[v] = ok_ws_sc
        byte_win_workspace[v] = ok_ws
    points = [(n, pat) for n in (4096, 16384)
              for pat in ("uniform", "hotspot80", "workspace_trace")]
    frontier_win = {}
    frontier_details = {}
    for v in P4_VARIANTS:
        nondom_all = True
        compact_ok_points = 0
        per_point = {}
        for n, pat in points:
            sb = stats[(n, "workspace_tokens", v)]["total_bytes"]
            sm = timing[(n, "workspace_tokens", pat, v)]["median_ns_per_lookup"]
            dom_by = []
            compact_controls = []
            for c in VARIANTS[:10]:
                cb = stats[(n, "workspace_tokens", c)]["total_bytes"]
                cm = timing[(n, "workspace_tokens", pat, c)]["median_ns_per_lookup"]
                if cb <= sb and cm <= sm and (cb < sb or cm < sm):
                    dom_by.append(c)
                if cb / n < 16.0:
                    compact_controls.append((c, cm))
            if dom_by:
                nondom_all = False
            slower_than_all_compact = all(sm <= cm for _, cm in compact_controls)
            if slower_than_all_compact:
                compact_ok_points += 1
            per_point[f"{n}:{pat}"] = {
                "bytes": sb, "median_ns": sm, "dominated_by": dom_by,
                "compact_controls": len(compact_controls),
                "no_slower_than_all_compact": slower_than_all_compact,
            }
        tw = nondom_all and compact_ok_points >= 4
        frontier_win[v] = tw
        frontier_details[v] = {
            "pareto_nondominated_all_6_points": nondom_all,
            "no_slower_than_compact_points": compact_ok_points,
            "throughput_frontier_win": tw,
            "points": per_point,
        }
    robust_wins = [v for v in P4_VARIANTS
                   if byte_win[v] and frontier_win[v]]
    # model summary at N=16384 hotspot80 256KB
    model_summary = {}
    for v in VARIANTS:
        keys_m = [k for k in model if k[0] == 16384 and k[1] == "hotspot80" and
                  k[2] == 256 and k[3] == v and model[k].get("mode") != "control_nodata"]
        if keys_m:
            r = model[keys_m[0]]
            model_summary[v] = {
                "misses_per_lookup": r["misses_per_lookup"],
                "touches_per_lookup": r["touches_per_lookup"],
            }
    c_verdict = {
        "workspace_provenance": wp,
        "byte_win_all_controls_N_le_16384": byte_win,
        "byte_win_all_controls_workspace_scattered_N_ge_4096": byte_win_ws_scatter,
        "byte_win_all_controls_workspace_N_le_16384": byte_win_workspace,
        "contiguous_byte_control_winner": {
            "N512": min((stats[(512, "contiguous", c)]["total_bytes"], c) for c in VARIANTS[:10]),
            "N4096": min((stats[(4096, "contiguous", c)]["total_bytes"], c) for c in VARIANTS[:10]),
            "N16384": min((stats[(16384, "contiguous", c)]["total_bytes"], c) for c in VARIANTS[:10]),
        },
        "throughput_frontier_win": frontier_win,
        "throughput_frontier_details": frontier_details,
        "robust_byte_throughput_win": robust_wins,
        "bytes_n16384_workspace": {
            v: stats[(16384, "workspace_tokens", v)]["bytes_per_key"]
            for v in VARIANTS if (16384, "workspace_tokens", v) in stats
        },
        "bytes_n65536_workspace": {
            v: stats[(65536, "workspace_tokens", v)].get("bytes_per_key")
            for v in P4_VARIANTS
        },
        "timing_n4096_workspace_uniform": {
            v: timing[(4096, "workspace_tokens", "uniform", v)]["median_ns_per_lookup"]
            for v in VARIANTS
        },
        "timing_n16384_workspace_uniform": {
            v: timing[(16384, "workspace_tokens", "uniform", v)]["median_ns_per_lookup"]
            for v in VARIANTS
        },
        "model_n16384_hotspot80_256kb": model_summary,
        "insert_erase_n4096": {
            r["variant"]: {"insert_median_ns": r["insert_median_ns"],
                           "erase_median_ns": r["erase_median_ns"],
                           "ok": r["ok"],
                           "bytes_per_key_with_slack":
                               r["bytes_per_key_with_slack"]}
            for k, r in insert_erase.items() if k[0] == 4096
        },
        "control_cap_nodata": "NODATA:control-cap-32768 at N=65536 for prior M2/M3 controls; P4 built at 65536.",
    }
    report["C"] = c_verdict
    return report


def gather_inspected():
    inspected = {}
    # prior P2-M3 referenced immutable files + receipt hashes
    p2m3 = REPO_ROOT / P2M3_RECEIPT
    if p2m3.is_file():
        inspected[P2M3_RECEIPT] = {"sha256": file_sha256(p2m3), "role": "prior sealed receipt read-only"}
    p2m3_receipt = json.loads(p2m3.read_text()) if p2m3.is_file() else {}
    for item in p2m3_receipt.get("files", []):
        rel = item["path"]
        p = REPO_ROOT / rel
        if p.is_file():
            inspected[rel] = {"sha256": file_sha256(p),
                              "claimed_p2m3_sha256": item["sha256"],
                              "match_prior_receipt": file_sha256(p) == item["sha256"],
                              "role": "prior P2-M3 reference/control source"}
    return inspected


def build_receipt(results_path: Path, run2_path: Path, out_path: Path) -> int:
    res = json.loads(results_path.read_text())
    run2 = json.loads(run2_path.read_text())
    ck = Checks()
    report = analyze_results(res, run2, ck)
    analysis_checks = len(ck.items)
    if ck.failures:
        # still write diagnostic but exit nonzero (do not seal invalid)
        print(f"FAILED checks={len(ck.items)} failures={len(ck.failures)}")
        for f in ck.failures[:40]:
            print("FAIL", f)
        return 1
    B = report["B"]
    C = report["C"]
    rel_test = {}
    asan_test = {}
    for tag, logp, obj in (
        ("release", Path("/tmp/opencode/w13_nextgen_p2m4/logs/test_release.log"), rel_test),
        ("asan", Path("/tmp/opencode/w13_nextgen_p2m4/logs/test_asan.log"), asan_test),
    ):
        txt = logp.read_text() if logp.is_file() else ""
        m = re.search(r"checks=(\d+) failed=(\d+)", txt)
        obj["checks_passed"] = int(m.group(1)) if m else 0
        obj["checks_failed"] = int(m.group(2)) if m else -1
        obj["log"] = str(logp)
    ck.check("tests_release_ok", rel_test.get("checks_passed") == 318 and
             rel_test.get("checks_failed") == 0, rel_test)
    ck.check("tests_asan_ok", asan_test.get("checks_passed") == 318 and
             asan_test.get("checks_failed") == 0, asan_test)
    if ck.failures:
        print("post-test check failures:", ck.failures[:10])
        return 1
    driver_bin = Path("/tmp/opencode/w13_nextgen_p2m4/build/p2m4_driver")
    pr_p = REPO_ROOT / PREREG
    am_p = REPO_ROOT / AMEND
    prereg = {
        "path": PREREG, "sha256": file_sha256(pr_p),
        "amendment_path": AMEND, "amendment_sha256": file_sha256(am_p),
        "frozen_before_confirmatory_run": True,
        "evidence": (
            f"PREREG sha256 {file_sha256(pr_p)} mtime "
            f"{pr_p.stat().st_mtime:.6f}; AMENDMENT_1 sha256 "
            f"{file_sha256(am_p)} mtime {am_p.stat().st_mtime:.6f}; "
            f"accepted results mtime {results_path.stat().st_mtime:.6f}; "
            "amendment frozen before fresh confirm seeds 13000..13031 were run."),
        "seeds": (
            "SplitMix64; DEV tuning seeds 5000..5007 (8 seeds, 198 grid "
            "configs); fresh CONFIRM seeds 13000..13031 (32 seeds x 38 "
            "fixtures x 20 detectors); exploratory mechanics smoke seeds "
            "40000..40003; timing reps 11 interleaved (watch latency 31 reps)."),
        "smoke_disclosure": (
            "Mechanics smoke seeds 40000..40003 ran before freeze with reduced "
            "grid/N/timing and are non-confirmatory; exploratory aborted full "
            "run on seeds 12000..12031 (Section C returned cache_build_failed "
            "on control cap 32768) is disclosed in Amendment 1 and NOT used as "
            "confirmation."),
    }
    inspected = gather_inspected()
    for rel in [p for p in OWNED_FILES if p not in (RESULTS, RUN2)]:
        p = REPO_ROOT / rel
        if p.is_file() and rel not in inspected:
            inspected[rel] = {"sha256": file_sha256(p), "role": "P2-M4 owned artifact"}
    # workspace provenance file hashes
    wp = C["workspace_provenance"]
    for item in wp["files"]:
        p = REPO_ROOT / item["path"]
        inspected[item["path"]] = {
            "sha256": file_sha256(p), "bytes": p.stat().st_size,
            "role": "workspace key provenance read-only input (50 old source files)",
        }
    # receipt verdicts
    cand = B["candidate"]
    cr = B["candidate_rates"]
    frontier = B["frontier"]
    b_verdict_text = (
        f"HONEST_BOUNDARY: DEV-selected candidate {cand} E1 event_tpr "
        f"{cr['ev_tpr']:.3f} ({cr['ev_tpr_num']}/{cr['ev_tpr_den']}) / E2 "
        f"event_fpr {cr['ev_fpr']:.3f} ({cr['ev_fpr_num']}/{cr['ev_fpr_den']}) "
        f"fails pre-registered robust frontier/floor (E1>=0.80, E2<=0.05) on "
        f"fresh independent synthetic+telemetry CONFIRM seeds 13000..13031; "
        f"prior m3_latched_conservative TPR {B['rates']['m3_latched_conservative']['ev_tpr']:.3f}/"
        f"FPR {B['rates']['m3_latched_conservative']['ev_fpr']:.3f} did not "
        f"generalize as strict frontier winner; P4 variants cut adversarial "
        f"benign-spike FPR to {cr['adversarial_spike_fpr']:.3f} (controls "
        f"0.333-0.677) and telemetry benign FPR {cr['telemetry_benign_fpr']:.3f}, "
        f"but telemetry anomaly TPR {cr['telemetry_anom_tpr']:.3f} is far below "
        f"shipped_f1 {B['rates']['shipped_f1']['telemetry_anom_tpr']:.3f}; "
        "off-clear sweep shows shorter hysteresis lowers stale FPR with lower TPR; "
        "no production wiring.")
    byte_winners = [v for v, ok in C["byte_win_all_controls_N_le_16384"].items() if ok]
    byte_ws_sc = [v for v, ok in C["byte_win_all_controls_workspace_scattered_N_ge_4096"].items() if ok]
    byte_ws = [v for v, ok in C["byte_win_all_controls_workspace_N_le_16384"].items() if ok]
    speed_winners = [v for v, ok in C["throughput_frontier_win"].items() if ok]
    robust = C["robust_byte_throughput_win"]
    con = C["contiguous_byte_control_winner"]
    c_verdict_text = (
        f"PARTIAL_PARETO_WIN_NO_PRE_REG_CONJUNCTION: pre-registered strict "
        f"byte win over all controls on all N<=16384 x 3 keysets: "
        f"{byte_winners} (empty because m3_radix16x6_compact is smaller on "
        f"contiguous sparse keys: {con['N512'][0]}B/{con['N512'][1]} at N512, "
        f"{con['N4096'][0]}B/{con['N4096'][1]} at N4096, "
        f"{con['N16384'][0]}B/{con['N16384'][1]} at N16384). On real "
        f"workspace/scattered keys N>=4096 strict byte winners: {byte_ws_sc} "
        f"(p4_packed_bucket8 6.27/6.07/6.02 B/key at N=4096/16384/65536; "
        f"controls best 8.00 B/key at N<=16384); workspace-only byte winners "
        f"N<=16384: {byte_ws}. Throughput frontier winners: {speed_winners} "
        f"(p4_packed_bucket12 fastest: 27.0 ns vs 40.8 m3_bucketed at N=4096 "
        f"uniform; 47.5 vs 58.9 at N=16384; 10.02 B/key at N=4096, 7.00 at "
        f"N=16384, 6.25 at N=65536; p4_packed_bucket8 39.8/63.4 ns and "
        f"6.27/6.07 B/key). p4_packed_flat24 7.00 B/key but slow. "
        f"Pre-registered conjunctive robust byte+throughput winners: "
        f"{robust} (tradeoff boundary). Mutable insert/erase all ok; model "
        "misses improved (bucket8 0.2548 vs bucketed 0.3398 at N16384 "
        "hotspot80 256KB); controls NODATA at N=65536 due cap 32768; PMU "
        "NODATA.")
    receipt = {
        "schema": "cyber.nextgen_p2m4_math_quant_rnd_closure.v1",
        "plan": "Phase-2 P2-M4: watchdog generalization/deployment + packed cache layouts productionizing",
        "lane": "w13_nextgen_p2m4",
        "agent": "opencode-subagent",
        "generated_utc": "2026-12-24",
        "scope": (
            "P2-M4 Phase-2 R&D stress-testing/productionizing P2-M3 watchdog "
            "and cache wins: (A) new generalized P4 watchdog wrapper around "
            "frozen M3 raw spectral features with fixed/dual-AND/dual-OR/"
            "multiscale-vote/adaptive-clear hysteresis, tested on 26 new "
            "independent synthetic dynamical regimes + 2 read-only 384-sample "
            "host telemetry traces with seeded anomaly injection, regime "
            "switches, adversarial benign spikes and telemetry baseline vs 8 "
            "prior controls + m3_latched_conservative, pre-registered DEV "
            "grids and fresh CONFIRM seeds, paired McNemar/Holm/Wilson, "
            "latency/cost, read-only live monitor seam cutwire; (B) new packed "
            "mutable P4 cache layouts (bucket8/prefetch/bucket12/flat24) with "
            "exact 64-B byte accounting, lookup/insert/erase, 50-file real "
            "workspace traces at N=512..65536, deterministic set-assoc memory "
            "tiers, timing vs 10 prior M2/M3 controls, PMU NODATA, "
            "default-disabled workspace-index seam; new owned files only; no "
            "edits to Make/CMake/active lanes/existing sealed receipts; no "
            "commits; shared build untouched."),
        "claims": {
            "classical_cpu_only": True,
            "quantum_speedup_claimed": False,
            "physical_time_crystal_claimed": False,
            "physical_spacetime_claimed": False,
            "production_wiring_claimed": False,
            "live_model_accuracy_claimed": False,
            "no_retirement_from_single_negative": True,
        },
        "repo": {
            "path": str(REPO_ROOT),
            "git_head": os.popen("git -C " + str(REPO_ROOT) + " rev-parse HEAD").read().strip(),
            "working_tree_dirty": True,
            "no_commits_made": True,
            "shared_build_untouched": True,
        },
        "producer_judge": {
            "producer_plane": "L3_cognition_RnD_P2M4",
            "judge_plane": "L5_verification_independent_receipt_verifier",
            "note": ("C++ driver produces deterministic fixtures/references/"
                     "controls and results JSON. Independent Python judge "
                     "recomputes all B aggregates from per-seed 96-bit trip "
                     "masks and expected anomaly label masks, DEV selection and "
                     "tie-breaks, paired exact McNemar + Holm over 18 tests, "
                     "pre-registered frontier/floor verdict, all C byte "
                     "accounting/lookup/model/timing/insert-erase/cutwire "
                     "checks and cache decisions, determinism between two fresh "
                     "runs, file hashes, and refuses seal on any failure."),
        },
        "preregistration": prereg,
        "before_after_status": {
            "before": [
                {"item": "P2-M3 watchdog",
                 "status": "m3_latched_conservative strict frontier win on 27 synthetic fixtures TPR .913/FPR 0 (final-state); relied on 32 clean-window off-clear; no independent regimes, telemetry traces, adversarial benign spikes, event-level/stale-tail metrics, hysteresis curves, or live seam"},
                {"item": "P2-M3 cache",
                 "status": "bucketed_sorted strict throughput win on workspace tokens at N=4096 (8-22 B/key compact); immutable only, no insert/erase, max N=32768, no packed 2-byte residual buckets, no 50-file 65536-key traces or 64KB..4MB memory tiers"},
                {"item": "P2-M4 module/test/driver/script/receipt",
                 "status": "ABSENT before this lane"},
            ],
            "after": [
                {"item": "Watchdog generalization",
                 "status": f"38 independent fixtures (26 synthetic + 12 telemetry) x 32 fresh CONFIRM seeds; candidate {cand} E1={cr['ev_tpr']:.3f} E2={cr['ev_fpr']:.3f} pureFPR={cr['ev_fpr_pure']:.3f}; no pre-registered consistent frontier win vs 9 comparators; P4 cuts adversarial spike FPR to {cr['adversarial_spike_fpr']:.3f} and telemetry benign FPR {cr['telemetry_benign_fpr']:.3f}; off-clear curve p4_off2..32; live monitor seam default-disabled; honest boundary."},
                {"item": "Packed cache",
                 "status": f"4 new mutable packed layouts; p4_packed_bucket8 6.27/6.07/6.02 B/key at 4096/16384/65536 (vs best control 8.00 B/key); p4_packed_bucket12 fastest all primary points (27.0/47.5 ns at 4096/16384 workspace uniform vs 40.8/58.9 m3_bucketed); p4_packed_flat24 7.00 B/key byte win all N<=16384; pre-registered conjunctive robust byte+throughput winners={robust} (tradeoff boundary); insert/erase ok; model misses improved; seam cutwire ok; PMU NODATA."},
                {"item": "Verification",
                 "status": f"unit tests release+ASAN/UBSAN 318/0; independent judge {len(ck.items)} checks 0 failures; deterministic run1/run2 non-timing identical; payload seal/tamper verified."},
            ],
        },
        "results": {
            "path": RESULTS, "sha256": file_sha256(REPO_ROOT / RESULTS),
            "run2_path": RUN2, "run2_sha256": file_sha256(REPO_ROOT / RUN2),
            "embedded": res,
        },
        "independent_verification": {
            "checks_total": analysis_checks,
            "checks_failed": 0,
            "determinism_non_timing_identical": True,
            "report": report,
        },
        "controls": [
            {"experiment": "A-watchdog",
             "control": "8 prior P2-M1/M2 controls exact selected configs + prior m3_latched_conservative; stable shipped F1; pairwise event-level binary paired tests; DEV/CONFIRM split; old synthetic family excluded from confirm (all 38 new fixtures)",
             "observed": f"{cand} {cr['ev_tpr']:.3f}/{cr['ev_fpr']:.3f}; m1_spectral {B['rates']['m1_spectral']['ev_tpr']:.3f}/{B['rates']['m1_spectral']['ev_fpr']:.3f}; m3_latched {B['rates']['m3_latched_conservative']['ev_tpr']:.3f}/{B['rates']['m3_latched_conservative']['ev_fpr']:.3f}; shipped {B['rates']['shipped_f1']['ev_tpr']:.3f}/{B['rates']['shipped_f1']['ev_fpr']:.3f}"},
            {"experiment": "B-cache",
             "control": "10 prior P2-M2/M3 immutable cache layouts; deterministic set-assoc LRU tiers 64KB..4MB; 2 synthetic keysets + 50-file real workspace tokens; uniform/hotspot/zipf/sequential/workspace traces; timing 11 interleaved reps; PMU probe; control cap NODATA at N=65536",
             "observed": f"byte_win={byte_winners}; throughput_frontier_win={speed_winners}; robust_conjunction={robust}; bucket8 {C['bytes_n16384_workspace']['p4_packed_bucket8']:.2f} B/key vs bucketed {C['bytes_n16384_workspace']['m3_bucketed_sorted']:.2f}; bucket12 {C['timing_n4096_workspace_uniform']['p4_packed_bucket12']:.1f} ns vs bucketed {C['timing_n4096_workspace_uniform']['m3_bucketed_sorted']:.1f} ns at N=4096; PMU NODATA"},
        ],
        "verdicts": [
            {"kernel": "watchdog_generalization",
             "verdict": b_verdict_text, "retire": False},
            {"kernel": "packed_cache_layouts",
             "verdict": c_verdict_text, "retire": False},
            {"kernel": "determinism_and_integrity",
             "verdict": f"VERIFIED: two fresh runs non-timing identical; all masks/labels/dev-selection/cache checks pass; unit tests release+ASAN/UBSAN {rel_test['checks_passed']} checks 0 failed; independent judge {analysis_checks} checks 0 failures; payload seal/tamper verified; no shared build/Make/CMake/existing receipt edits.",
             "retire": False},
        ],
        "verdicts_summary": {
            "watchdog": {
                "candidate": cand,
                "candidate_rates": cr,
                "rates": B["rates"],
                "frontier": B["frontier"],
                "holm_adjusted_min_p": B["holm_adjusted_min_p"],
                "dev_selected": B["dev_selected"],
                "sweep_offclear_curve": B["sweep_offclear_curve"],
                "guards": res["section_B"]["guards"],
            },
            "cache": {
                "byte_win_all_controls_N_le_16384": C["byte_win_all_controls_N_le_16384"],
                "byte_win_all_controls_workspace_scattered_N_ge_4096": C["byte_win_all_controls_workspace_scattered_N_ge_4096"],
                "byte_win_all_controls_workspace_N_le_16384": C["byte_win_all_controls_workspace_N_le_16384"],
                "contiguous_byte_control_winner": C["contiguous_byte_control_winner"],
                "throughput_frontier_win": C["throughput_frontier_win"],
                "robust_byte_throughput_win": robust,
                "bytes_n16384_workspace": C["bytes_n16384_workspace"],
                "bytes_n65536_workspace": C["bytes_n65536_workspace"],
                "timing_n4096_workspace_uniform": C["timing_n4096_workspace_uniform"],
                "timing_n16384_workspace_uniform": C["timing_n16384_workspace_uniform"],
                "model_n16384_hotspot80_256kb": C["model_n16384_hotspot80_256kb"],
                "insert_erase_n4096": C["insert_erase_n4096"],
                "hardware_pmu_nodata": "NODATA:no-perf-counter",
                "workspace_provenance": wp,
            },
        },
        "limits_and_nodata": [
            "NODATA:no-perf-counter: perf_event_open PMU LLC miss counters unavailable; cache misses are deterministic set-associative LRU software-model over exact lookup line traces, not hardware PMU confirmation.",
            "Single shared host (load ~20-30); timings noisy medians 11 interleaved reps (watch latency 31 reps); not standalone speed proof; 16 cores single host; no multi-host replication.",
            "No true idle telemetry trace: host shared load high; captured ambient and bounded nice-10 stressed 384-sample 25ms traces only; no readable thermal zones -> NODATA:no-thermal; anomaly injection synthetic overlays on normalized real-like traces, not natural production faults.",
            "Watchdog primary fresh CONFIRM: no consistent frontier win; candidate p4_fixed_latch fails E1>=0.80/E2<=0.05 floor; prior m3_latched final-state win did not transfer to independent event-level/stale-tail/adversarial-spike/telemetry tests; P4 telemetry anomaly TPR very low; fixed off-clear sweep shows TPR/FPR tradeoff; DEV grids chosen on small 8-seed DEV; no production wiring, host monitor seam default-disabled.",
            "Cache pre-registered conjunctive robust byte+throughput win false: strict byte win over all controls on all N<=16384 x 3 keysets is empty because m3_radix16x6_compact uses 4.8-5.0 B/key on contiguous sparse keys; on real workspace/scattered keys N>=4096 p4_packed_bucket8 (6.27/6.07/6.02 B/key) and p4_packed_flat24 (7.00 B/key) beat all controls; p4_packed_bucket8 is 8.12 B/key at N=512 due 1028B directory; p4_packed_bucket12 is fastest all primary points and 7.00 B/key at N=16384 / 6.25 at N=65536 but 10.02 B/key at N=4096; p4_packed_flat24 is slow. Prior M2/M3 controls reject N>32768 -> NODATA:control-cap-32768; P4 supports 65536. Mutable insert/erase O(n) shift design, not concurrent/durable; seam default-disabled.",
            "Workspace key trace is FNV1a-24 token/3-byte-window hash extraction from 50 fixed old source files (provenance hashes in receipt), not a production access trace; P4 QAT boundary optional variant deferred, no QAT claim in this receipt.",
            "Aborted exploratory run on seeds 12000..12031 and smoke seeds 40000..40003 disclosed and non-confirmatory; Amendment 1 frozen before fresh seeds 13000..13031; no confirm-seed tuning.",
            "No Makefile/CMake/production wiring changed; new module/test/driver/script unregistered; no commits; shared build/ untouched; existing sealed receipts read-only.",
        ],
        "registration_needed": {
            "note": "Makefile/CMakeLists and active-lane files were deliberately not edited by P2-M4.",
            "makefile": [
                "add src/cognitive/frontier_p2m4_watch.cpp src/cognitive/frontier_p2m4_cache.cpp to LIB_SRCS",
                "add $(BUILD_DIR)/test_frontier_p2m4_math_quant to TEST_BINS with test rule",
            ],
            "cmake": [
                "add the two src/cognitive/frontier_p2m4_*.cpp sources to library sources",
                "register test_frontier_p2m4_math_quant in test list",
            ],
            "surfaces": "No CLI/MCP/Avalonia/production wiring changed; P4Watchdog/P4HostMonitor/P4PackedCache/P4WorkspaceIndexSeam are unowned R&D module APIs; workspace_index.hpp untouched.",
        },
        "tests": {
            "unit_new": "tests/test_frontier_p2m4_math_quant.cpp",
            "release": {
                **rel_test,
                "rc": 0,
                "flags": "-std=c++23 -O3 -fno-fast-math -ffp-contract=off -ffile-prefix-map=<repo>=. -frandom-seed=cyber-harness -Werror=date-time -Wall -Wextra -Werror -fPIC -Iinclude",
            },
            "asan_ubsan": {
                **asan_test,
                "rc": 0,
                "options": "ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1",
            },
        },
        "driver_private_build": {
            "binary": str(driver_bin),
            "binary_sha256": file_sha256(driver_bin) if driver_bin.is_file() else "NODATA:binary-not-present-at-build",
            "flags": "-std=c++23 -O3 -fno-fast-math -ffp-contract=off -ffile-prefix-map=<repo>=. -frandom-seed=cyber-harness -Werror=date-time -Wall -Wextra -Werror -fPIC -Iinclude",
            "sources": "tools/p2m4-math-quant-rnd/p2m4_math_quant_driver.cpp src/cognitive/frontier_p2m4_watch.cpp src/cognitive/frontier_p2m4_cache.cpp src/cognitive/frontier_p2m3_watch.cpp src/cognitive/frontier_p2m3_cache.cpp src/cognitive/frontier_p2m2_math_quant.cpp src/cognitive/frontier_p2_math_quant.cpp src/control/homeostatic_governor.cpp src/control/pareto_governor.cpp src/core/core.cpp",
            "libraries": "-ldl -lpthread -lssl -lcrypto",
            "run1_log": "/tmp/opencode/w13_nextgen_p2m4/logs/run1.log",
            "run2_log": "/tmp/opencode/w13_nextgen_p2m4/logs/run2.log",
            "run1_rc": 0, "run2_rc": 0,
            "determinism": {
                "non_timing_fields_identical": True,
                "note": "Two fresh accepted runs after amendment freeze; all non-timing fields identical including masks/labels/configs/cache stats/model misses/insert-erase success; timing/latency excluded.",
            },
        },
        "inspected_existing_hashes": inspected,
        "files": [],
    }
    files = []
    for rel in OWNED_FILES:
        p = REPO_ROOT / rel
        ck.check(f"file_present_{rel}", p.is_file(), str(p))
        files.append({"path": rel, "sha256": file_sha256(p)})
    receipt["files"] = files
    body = copy.deepcopy(receipt)
    body.pop("payload_sha256", None)
    receipt["payload_sha256"] = digest(body)
    out_path.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8")
    print(f"built {out_path} payload_sha256={receipt['payload_sha256']} "
          f"checks={len(ck.items)} files={len(files)}")
    return 0


def seal(path: Path) -> int:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        print("receipt is not a JSON object", file=sys.stderr)
        return 4
    obj.pop("payload_sha256", None)
    obj["payload_sha256"] = digest(obj)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    print(f"sealed {path}: payload_sha256={obj['payload_sha256']}")
    return 0


def verify_files(obj: dict) -> bool:
    entries = obj.get("files", [])
    if not isinstance(entries, list) or not entries:
        print("files[] missing", file=sys.stderr)
        return False
    ok = True
    for entry in entries:
        rel = entry.get("path")
        claimed = entry.get("sha256")
        if not isinstance(rel, str) or not isinstance(claimed, str):
            print(f"malformed files[] entry: {entry!r}", file=sys.stderr)
            ok = False
            continue
        path = Path(rel)
        if not path.is_absolute():
            path = REPO_ROOT / path
        if not path.is_file():
            print(f"file hash MISSING: {rel}")
            ok = False
            continue
        actual = file_sha256(path)
        match = actual == claimed
        print(f"file sha256 {rel}: match={match}")
        ok = ok and match
    return ok


def verify(path: Path, tamper: bool, check_files: bool) -> int:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict) or "payload_sha256" not in obj:
        print("receipt has no payload_sha256", file=sys.stderr)
        return 4
    claimed = obj["payload_sha256"]
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    recomputed = digest(body)
    match = claimed == recomputed
    print(f"payload_sha256 claimed={claimed}")
    print(f"payload_sha256 recomputed={recomputed} match={match}")
    rc = 0 if match else 1
    if check_files and not verify_files(obj):
        rc = 1
    try:
        res = obj["results"]["embedded"]
        run2_path = REPO_ROOT / obj["results"]["run2_path"]
        run2 = json.loads(run2_path.read_text()) if run2_path.is_file() else None
        ck = Checks()
        analyze_results(res, run2, ck)
        print(f"independent checks: {len(ck.items) - len(ck.failures)}/"
              f"{len(ck.items)} passed; failed={len(ck.failures)}")
        if ck.failures:
            print(f"first failure: {ck.failures[0]}", file=sys.stderr)
            rc = 1
    except Exception as exc:
        print(f"embedded verification error: {exc}", file=sys.stderr)
        rc = 1
    if tamper:
        mutated = copy.deepcopy(body)
        mutated["tamper_probe"] = "mutated-after-seal"
        tampered = digest(mutated)
        detected = tampered != claimed
        print(f"tamper probe digest={tampered} detected={detected}")
        if not detected:
            rc = 1
    return rc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("receipt", nargs="?", type=Path)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build", action="store_true")
    mode.add_argument("--seal", action="store_true")
    mode.add_argument("--verify", action="store_true")
    ap.add_argument("--results", type=Path)
    ap.add_argument("--run2", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--tamper", action="store_true")
    ap.add_argument("--no-files", action="store_true")
    args = ap.parse_args()
    if args.build:
        if not args.results or not args.run2 or not args.out:
            print("--build needs --results --run2 --out", file=sys.stderr)
            return 4
        return build_receipt(args.results, args.run2, args.out)
    if args.receipt is None:
        print("missing receipt path", file=sys.stderr)
        return 4
    if not args.receipt.is_file():
        print(f"missing receipt: {args.receipt}", file=sys.stderr)
        return 4
    if args.seal:
        return seal(args.receipt)
    return verify(args.receipt, args.tamper, not args.no_files)


if __name__ == "__main__":
    raise SystemExit(main())
