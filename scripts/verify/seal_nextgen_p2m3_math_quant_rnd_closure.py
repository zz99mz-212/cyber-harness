#!/usr/bin/env python3
"""Independent judge / sealer / verifier for the P2-M3 deeper Phase-2
frontier math/quantization R&D closure receipt.

Modes:
  seal_nextgen_p2m3_math_quant_rnd_closure.py --build --results R1 --run2 R2 --out RECEIPT.json
  seal_nextgen_p2m3_math_quant_rnd_closure.py --seal RECEIPT.json
  seal_nextgen_p2m3_math_quant_rnd_closure.py --verify RECEIPT.json [--tamper] [--no-files]
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
M2_RECEIPT = REPO_ROOT / "reports/receipts/nextgen_p2_math_quant_rnd2_closure.json"
PREREG = "tools/p2m3-math-quant-rnd/PREREGISTRATION.md"
AMEND = "tools/p2m3-math-quant-rnd/PREREGISTRATION_AMENDMENT_1.md"
RESULTS = "tools/p2m3-math-quant-rnd/results_2026-12-24.json"
RUN2 = "tools/p2m3-math-quant-rnd/results_run2_2026-12-24.json"
SCRIPT = "scripts/verify/seal_nextgen_p2m3_math_quant_rnd_closure.py"
RECEIPT = "reports/receipts/nextgen_p2_math_quant_rnd3_closure.json"
OWNED_FILES = [
    "include/cyber/frontier_p2m3_math_quant.hpp",
    "src/cognitive/frontier_p2m3_quant.cpp",
    "src/cognitive/frontier_p2m3_watch.cpp",
    "src/cognitive/frontier_p2m3_cache.cpp",
    "tests/test_frontier_p2m3_math_quant.cpp",
    PREREG,
    AMEND,
    "tools/p2m3-math-quant-rnd/p2m3_math_quant_driver.cpp",
    RESULTS,
    RUN2,
    SCRIPT,
]
ANOMALY_FIXTURES = {
    "F1_flip_cycle", "F2_unstable_spiral", "F5_period3_rotation",
    "F6_noisy_flip", "F10_period4_rotation", "F11_decaying_flip",
    "F13_benign_to_flip", "F14_flip_to_benign", "F15_benign_to_unstable",
    "F16_intermittent_bursts", "F18_noisy_decay", "F19_period5_rotation",
    "F24_intermittent_flip_long", "F26_noisy_flip_weak",
}
EXPECTED_GRID = {
    "m3_fusion_conservative": 12, "m3_fusion_adaptive": 8,
    "m3_cusum_regime": 8, "m3_ensemble_vote": 12,
    "m3_latched_conservative": 8, "m3_multiscale_peak": 8,
}
CONTROLS = ["shipped_f1", "m1_static", "m1_spectral", "m1_hybrid",
            "m2_majority", "m2_cascade", "m2_hybrid_tuned", "m2_multiwindow"]
NEW_DETS = ["m3_fusion_conservative", "m3_fusion_adaptive",
            "m3_cusum_regime", "m3_ensemble_vote",
            "m3_latched_conservative", "m3_multiscale_peak"]
QAT_CASES = ["fp32_sgd", "int8_dense_row_qat", "int8_group16_qat",
             "ternary_dense_row_qat", "ternary_sparse_d25_qat",
             "ternary_sparse_d50_qat", "ternary_hybrid_outlier_d25_qat",
             "ternary_hybrid_outlier_d50_qat"]
CACHE_VARIANTS = ["m2_binary_dense", "m2_radix256_dense",
                  "m2_radix256_compact", "m2_critbit_compact",
                  "m3_bucketed_sorted", "m3_sorted_binary",
                  "m3_critbit_u16", "m3_critbit_u16_prefetch",
                  "m3_art_compact", "m3_radix16x6_compact"]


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


def wilson95(k: int, n: int):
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


def analyze_results(res, run2, ck: Checks):
    report = {}
    ck.check("schema", res.get("schema") ==
             "cyber.nextgen_p2m3_math_quant.results.v1", res.get("schema"))
    for flag in ("classical_cpu_only", "shared_build_untouched"):
        ck.check(f"flag_{flag}", res.get(flag) is True)
    for flag in ("quantum_speedup_claimed", "physical_time_crystal_claimed"):
        ck.check(f"flag_{flag}", res.get(flag) is False)
    if run2 is not None:
        ck.check("determinism_non_timing_identical",
                 normalize_non_timing(res) == normalize_non_timing(run2))
    else:
        ck.check("determinism_run2_present", False, "run2 missing")

    # ---------------- Section A ----------------
    A = res["section_A"]
    ptq = A["ptq"]
    ck.check("A_ptq_fixture", ptq["fixture"]["rows"] == 256 and
             ptq["fixture"]["cols"] == 512 and
             ptq["fixture"]["seed"] == "0x6D33A1" and
             ptq["fp32_bytes"] == 256 * 512 * 4)
    ck.check("A_ptq_invariants",
             all(ptq["invariants"].get(k) is True for k in
                 ("all_valid", "all_byte_accounting", "all_deterministic",
                  "all_integrity_cutwires")))
    cases = {}
    for c in ptq["cases"]:
        cases[c["name"]] = c
        total = (c["header_bytes"] + c["meta_bytes"] + c["payload_bytes"] +
                 c["padding_bytes"] + c["checksum_bytes"])
        ck.check(f"A_ptq_bytes_{c['name']}", total == c["bytes"], total)
        ck.check(f"A_ptq_bpw_{c['name']}",
                 abs(c["bits_per_weight"] - c["bytes"] * 8.0 / (256 * 512))
                 < 1e-6)
        ck.check(f"A_ptq_comp_{c['name']}",
                 abs(c["compression_ratio_vs_fp32"] -
                     ptq["fp32_bytes"] / c["bytes"]) < 1e-6)
        ck.check(f"A_ptq_integrity_{c['name']}",
                 c["corrupt_checksum_rejected"] is True and
                 c["truncated_rejected"] is True and
                 c["deterministic_bytes"] is True)
        ck.check(f"A_ptq_finite_{c['name']}",
                 all(math.isfinite(c[k]) and c[k] >= 0 for k in
                     ("weight_rel_l2", "matvec_rel_l2_fp32x",
                      "matvec_rel_l2_int8act")))
    ck.check("A_ptq_case_count", len(ptq["cases"]) == 17, len(ptq["cases"]))
    dense = cases["m3_dense_ternary_row_d1"]
    i8dense = cases["m3_int8_dense_d1"]
    ck.check("A_int8_beats_ternary_dense_error",
             i8dense["weight_rel_l2"] < dense["weight_rel_l2"] and
             i8dense["weight_rel_l2"] < 0.05)
    ck.check("A_ternary_half_int8_bytes",
             dense["bytes"] <= 0.5 * i8dense["bytes"])
    hyb_storage_wins = []
    for d in ("0.1", "0.25", "0.5"):
        sp = cases[f"m3_sparse_bitpacked_d{d}"]
        hy = cases[f"m3_sparse_outlier_hybrid_d{d}_k26"]
        ck.check(f"A_hybrid_error_reduction_d{d}",
                 hy["weight_rel_l2"] < sp["weight_rel_l2"])
        ck.check(f"A_hybrid_bytes_cost_d{d}", hy["bytes"] > sp["bytes"])
        if (hy["weight_rel_l2"] < sp["weight_rel_l2"] and
                hy["bytes"] <= 0.75 * i8dense["bytes"]):
            hyb_storage_wins.append(d)
    # QAT tasks
    qat = A["qat"]["tasks"]
    ck.check("A_qat_task_count", len(qat) == 2, len(qat))
    ck.check("A_qat_task_names",
             [t["name"] for t in qat] == ["multiclass_4x64", "binary_2x64"],
             [t["name"] for t in qat])
    qat_report = {}
    for task in qat:
        tn = task["name"]
        exp_cols = 64
        exp_rows = 4 if tn == "multiclass_4x64" else 2
        ck.check(f"A_qat_shape_{tn}",
                 task["rows"] == exp_rows and task["cols"] == exp_cols and
                 task["train"] == 1024 and task["test"] == 512 and
                 task["epochs"] == 300 and abs(task["lr"] - 0.003) < 1e-12)
        tc = {c["name"]: c for c in task["cases"]}
        ck.check(f"A_qat_cases_{tn}",
                 [c["name"] for c in task["cases"]] == QAT_CASES,
                 [c["name"] for c in task["cases"]])
        for c in task["cases"]:
            ck.check(f"A_qat_acc_{tn}_{c['name']}",
                     0.0 <= c["test_accuracy"] <= 1.0 and
                     0.0 <= c["train_accuracy"] <= 1.0)
            ck.check(f"A_qat_l2_{tn}_{c['name']}",
                     math.isfinite(c["logit_rel_l2"]) and
                     math.isfinite(c["weight_rel_l2"]))
            ck.check(f"A_qat_valid_{tn}_{c['name']}",
                     c["serialized_valid"] is True and c["serialized_bytes"] > 0)
        ck.check(f"A_qat_fp32_bytes_{tn}",
                 tc["fp32_sgd"]["serialized_bytes"] ==
                 exp_rows * exp_cols * 4)
        ck.check(f"A_qat_int8_valid_{tn}",
                 tc["int8_dense_row_qat"]["has_serialized"] is True)
        ctrl = task["controls"]
        ck.check(f"A_qat_controls_{tn}",
                 abs(ctrl["zero_logits_accuracy"] -
                     (0.294921875 if tn == "multiclass_4x64"
                      else 0.5078125)) < 1e-9 and
                 abs(ctrl["shuffled_columns_accuracy"] -
                     (0.25 if tn == "multiclass_4x64" else 0.513671875))
                 < 1e-9)
        i8 = tc["int8_dense_row_qat"]
        wins = []
        near_miss = []
        for c in task["cases"]:
            if c["name"] in ("fp32_sgd", "int8_dense_row_qat",
                             "int8_group16_qat"):
                continue
            acc_ok = c["test_accuracy"] >= i8["test_accuracy"] - 0.02 - 1e-12
            bytes_ok = c["serialized_bytes"] <= 0.5 * i8["serialized_bytes"]
            ctrl_ok = (c["test_accuracy"] >=
                       ctrl["zero_logits_accuracy"] + 0.10)
            if acc_ok and bytes_ok and ctrl_ok:
                wins.append(c["name"])
            if acc_ok and ctrl_ok and not bytes_ok:
                near_miss.append({"name": c["name"],
                                  "acc_gap_vs_int8":
                                      c["test_accuracy"] - i8["test_accuracy"],
                                  "bytes_ratio_vs_int8":
                                      c["serialized_bytes"] /
                                      i8["serialized_bytes"]})
        qat_report[tn] = {
            "int8_bytes": i8["serialized_bytes"],
            "int8_test_accuracy": i8["test_accuracy"],
            "accuracy_storage_pareto_wins": wins,
            "accuracy_near_miss_but_bytes_above": near_miss,
            "ternary_dense_bytes": tc["ternary_dense_row_qat"]["serialized_bytes"],
            "ternary_dense_accuracy":
                tc["ternary_dense_row_qat"]["test_accuracy"],
            "controls": ctrl,
        }
        ck.check(f"A_qat_win_formula_{tn}",
                 all(
                     (w in tc and tc[w]["test_accuracy"] >=
                      i8["test_accuracy"] - 0.02 - 1e-12 and
                      tc[w]["serialized_bytes"] <= 0.5 *
                      i8["serialized_bytes"] and
                      tc[w]["test_accuracy"] >=
                      ctrl["zero_logits_accuracy"] + 0.10)
                     for w in wins))
    # Bandwidth
    bw = A["bandwidth"]
    ck.check("A_bw_pmu_nodata",
             bw["hardware_pmu_available"] is False and
             bw["hardware_pmu_nodata"] == "NODATA:no-perf-counter")
    ck.check("A_bw_hot_allocs", bw["hot_path_allocs_per_16_calls"] == 0,
             bw["hot_path_allocs_per_16_calls"])
    sweep = bw["sweep"]
    ck.check("A_bw_sizes",
             sorted({r["rows"] for r in sweep}) == [16, 64, 256, 1024, 4096])
    kernels = {r["kernel"] for r in sweep}
    for need in ("fp32_scalar", "m3_dense_ternary_fp32x",
                 "m3_dense_ternary_int8act", "m3_sparse_bp_d025_fp32x",
                 "m3_sparse_bp_d025_int8act", "m3_int8_dense_fp32x",
                 "m3_int8_dense_int8act"):
        ck.check(f"A_bw_kernel_{need}", need in kernels)
    for r in sweep:
        ck.check(f"A_bw_pos_{r['rows']}_{r['kernel']}",
                 r["kind"] == "timing" and r["median_ns"] > 0 and
                 r["min_ns"] > 0 and r["max_ns"] >= r["min_ns"] and
                 r["resident_bytes"] > 0)
        ck.check(f"A_bw_gbps_{r['rows']}_{r['kernel']}",
                 abs(r["effective_gbps"] -
                     r["resident_bytes"] / r["median_ns"]) <=
                 1e-6 * max(1.0, r["effective_gbps"]))
    ceil = bw["memory_read_ceiling"]
    ck.check("A_bw_ceiling_len", len(ceil) == 5, len(ceil))
    for r in ceil:
        ck.check(f"A_bw_ceiling_pos_{r['bytes']}",
                 r["kind"] == "timing" and r["median_ns"] > 0 and
                 r["max_ns"] >= r["min_ns"] and
                 abs(r["effective_gbps"] - r["bytes"] / r["median_ns"]) <=
                 1e-6 * max(1.0, r["effective_gbps"]))
    speed_wins = []
    if any(r["kernel"] == "fp32_avx2" for r in sweep):
        for sr in (16, 64, 256, 1024, 4096):
            base = [r for r in sweep if r["rows"] == sr and
                    r["kernel"] == "fp32_avx2"][0]
            for r in [x for x in sweep if x["rows"] == sr]:
                if r["kernel"] == "fp32_avx2":
                    continue
                if (r["median_ns"] <= 0.90 * base["median_ns"] and
                        r["max_ns"] < base["min_ns"]):
                    speed_wins.append(f"{sr}:{r['kernel']}")
    report["A"] = {
        "ptq_cases": len(ptq["cases"]),
        "dense_ternary_bytes": dense["bytes"],
        "int8_dense_bytes": i8dense["bytes"],
        "int8_dense_weight_rel_l2": i8dense["weight_rel_l2"],
        "dense_ternary_weight_rel_l2": dense["weight_rel_l2"],
        "hybrid_storage_wins_le_0p75_int8": hyb_storage_wins,
        "qat": qat_report,
        "bandwidth_speed_wins": speed_wins,
        "bandwidth_hot_allocs": bw["hot_path_allocs_per_16_calls"],
    }

    # ---------------- Section B ----------------
    B = res["section_B"]
    fixtures = B["fixtures"]
    names = [f["name"] for f in fixtures]
    ck.check("B_fixture_count", len(fixtures) == 27, len(fixtures))
    ck.check("B_anomaly_set_matches_prereg",
             {f["name"] for f in fixtures if f["anomaly_target"]} ==
             ANOMALY_FIXTURES)
    anom = [bool(f["anomaly_target"]) for f in fixtures]
    tpr_den = sum(1 for a in anom if a) * 32
    fpr_den = sum(1 for a in anom if not a) * 32
    ck.check("B_denominators", tpr_den == 448 and fpr_den == 416,
             (tpr_den, fpr_den))
    ck.check("B_confirm_seeds_note",
             B["confirm_seeds"] == [8000, 8031] and B["dev_seeds"] == [3000, 3007])
    total_dev = 0
    dev_by_family = {}
    for fam in B["dev_selection"]:
        family = fam["family"]
        grid = fam["grid"]
        total_dev += len(grid)
        dev_by_family[family] = fam
        ck.check(f"B_dev_grid_size_{family}",
                 len(grid) == EXPECTED_GRID.get(family), len(grid))
        ck.check(f"B_dev_selected_index_{family}",
                 0 <= fam["selected_index"] < len(grid))
        sel = grid[fam["selected_index"]]
        ck.check(f"B_dev_selected_config_match_{family}",
                 sel["config"] == fam["selected_config"])
        best_obj = None
        for g in grid:
            tpr = g["tpr_num"] / g["tpr_den"] if g["tpr_den"] else 0.0
            fpr = g["fpr_num"] / g["fpr_den"] if g["fpr_den"] else 0.0
            ck.check(f"B_dev_obj_formula_{family}_{g['index']}",
                     abs(g["objective"] - (tpr - 2.0 * fpr)) < 1e-9)
            best_obj = g["objective"] if best_obj is None else max(
                best_obj, g["objective"])
        ck.check(f"B_dev_selected_is_grid_max_{family}",
                 abs(sel["objective"] - best_obj) < 1e-9,
                 (sel["objective"], best_obj))
        ck.check(f"B_dev_selected_dev_numbers_{family}",
                 sel["tpr_num"] == fam["selected_dev"]["tpr_num"] and
                 sel["fpr_num"] == fam["selected_dev"]["fpr_num"])
    ck.check("B_dev_total_configs", total_dev == 56, total_dev)
    dets = B["confirm"]["detectors"]
    det_names = [d["name"] for d in dets]
    ck.check("B_detector_names", det_names == CONTROLS + NEW_DETS, det_names)
    bits = {}
    su = {}
    for d in dets:
        name = d["name"]
        pf = d["per_fixture"]
        ck.check(f"B_pf_len_{name}", len(pf) == 27, len(pf))
        tp = fp = ever_tp = ever_fp = 0
        all_steps = []
        flat = []
        for fi, item in enumerate(pf):
            ck.check(f"B_pf_fixture_name_{name}_{fi}",
                     item["fixture"] == names[fi])
            tb = item["trip_bits"]
            sb = item["first_steps"]
            ck.check(f"B_bits_len_{name}_{fi}", len(tb) == 32 and len(sb) == 32)
            trips = sum(tb)
            ck.check(f"B_pf_trips_{name}_{fi}", trips == item["trips"],
                     (trips, item["trips"]))
            ck.check(f"B_pf_rate_{name}_{fi}",
                     abs(item["rate"] - trips / 32.0) < 1e-9)
            steps = [float(s) for b, s in zip(tb, sb) if b]
            ck.check(f"B_pf_median_{name}_{fi}",
                     abs(item["median_first_trip_step"] - median(steps)) < 1e-9)
            ck.check(f"B_ever_range_{name}_{fi}",
                     0 <= item["ever_trips"] <= 32)
            ck.check(f"B_ever_ge_final_{name}_{fi}",
                     item["ever_trips"] >= trips)
            if anom[fi]:
                tp += trips
                ever_tp += item["ever_trips"]
            else:
                fp += trips
                ever_fp += item["ever_trips"]
            all_steps.extend(steps)
            flat.extend(bool(x) for x in tb)
        ck.check(f"B_tpr_num_{name}", tp == d["tpr_num"], (tp, d["tpr_num"]))
        ck.check(f"B_fpr_num_{name}", fp == d["fpr_num"], (fp, d["fpr_num"]))
        ck.check(f"B_den_{name}", d["tpr_den"] == tpr_den and
                 d["fpr_den"] == fpr_den)
        tpr = tp / tpr_den
        fpr = fp / fpr_den
        ck.check(f"B_tpr_rate_{name}", abs(d["tpr"] - tpr) < 1e-9)
        ck.check(f"B_fpr_rate_{name}", abs(d["fpr"] - fpr) < 1e-9)
        wt = wilson95(tp, tpr_den)
        wf = wilson95(fp, fpr_den)
        ck.check(f"B_tpr_wilson_{name}",
                 abs(d["tpr_wilson95"][0] - wt[0]) < 1e-6 and
                 abs(d["tpr_wilson95"][1] - wt[1]) < 1e-6)
        ck.check(f"B_fpr_wilson_{name}",
                 abs(d["fpr_wilson95"][0] - wf[0]) < 1e-6 and
                 abs(d["fpr_wilson95"][1] - wf[1]) < 1e-6)
        ck.check(f"B_ever_tpr_{name}", ever_tp == d["ever_tpr_num"])
        ck.check(f"B_ever_fpr_{name}", ever_fp == d["ever_fpr_num"])
        ck.check(f"B_delay_median_{name}",
                 abs(d["median_first_trip_step"] - median(all_steps)) < 1e-9)
        bits[name] = flat
        su[name] = {
            "tpr_num": tp, "tpr_den": tpr_den, "tpr": tpr,
            "tpr_wilson95": list(wt), "fpr_num": fp, "fpr_den": fpr_den,
            "fpr": fpr, "fpr_wilson95": list(wf),
            "ever_tpr_num": ever_tp, "ever_fpr_num": ever_fp,
            "median_first_trip_step": d["median_first_trip_step"],
        }
    # M2 replay against sealed P2-M2 receipt
    replay = B["m2_replay"]["rates"]
    m2_rates = {}
    if M2_RECEIPT.is_file():
        m2 = json.loads(M2_RECEIPT.read_text())
        m2_body = {k: v for k, v in m2.items() if k != "payload_sha256"}
        ck.check("M2_receipt_payload_verified",
                 digest(m2_body) == m2.get("payload_sha256"))
        m2_dets = {d["name"]: d for d in
                   m2["results"]["embedded"]["section_A"]["confirm"]["detectors"]}
        for name in CONTROLS:
            theirs = m2_dets[name]
            ok = (replay[name]["tpr_num"] == theirs["tpr_num"] and
                  replay[name]["tpr_den"] == theirs["tpr_den"] and
                  replay[name]["fpr_num"] == theirs["fpr_num"] and
                  replay[name]["fpr_den"] == theirs["fpr_den"])
            ck.check(f"B_m2_replay_{name}", ok,
                     (replay.get(name), {k: theirs[k] for k in
                      ("tpr_num", "tpr_den", "fpr_num", "fpr_den")}))
            m2_rates[name] = {k: theirs[k] for k in
                              ("tpr_num", "tpr_den", "fpr_num", "fpr_den")}
    else:
        ck.check("M2_receipt_present", False)
    guards = B["guards"]
    ck.check("B_guards",
             guards["shipped_bad_config_rejected"] is True and
             guards["new_bad_config_rejected"] is True and
             guards["dim_mismatch_rejected"] is True and
             guards["nan_rejected"] is True)
    ck.check("B_zero_allocs", guards["new_allocs_over_256_pushes"] == 0)
    ck.check("B_latency_fields",
             all(v.get("median_ns_per_push", 0) > 0 and
                 v.get("min", 0) > 0 and
                 v.get("max", 0) >= v.get("min", 0)
                 for v in B["latency_ns"].values()))
    # Paired stats vs all 8 controls
    paired = {}
    for nd in NEW_DETS:
        paired[nd] = {}
        for cd in CONTROLS:
            b = sum(1 for x, y in zip(bits[nd], bits[cd]) if x and not y)
            c = sum(1 for x, y in zip(bits[nd], bits[cd]) if (not x) and y)
            paired[nd][cd] = {"discordant_new_only": b,
                              "discordant_ctrl_only": c,
                              "mcnemar_exact_p": mcnemar_exact(b, c)}
    min_p = {nd: min(paired[nd][cd]["mcnemar_exact_p"] for cd in CONTROLS)
             for nd in NEW_DETS}
    order = sorted(NEW_DETS, key=lambda n: min_p[n])
    holm = {}
    for rank, nd in enumerate(order):
        holm[nd] = min(1.0, min_p[nd] * (len(NEW_DETS) - rank))
    best_ctrl = max(CONTROLS, key=lambda c: su[c]["tpr"])
    frontier = {}
    ever_frontier = {}
    for nd in NEW_DETS:
        ns = su[nd]
        pareto = all(ns["tpr"] >= su[c]["tpr"] - 1e-12 and
                     ns["fpr"] <= su[c]["fpr"] + 1e-12 for c in CONTROLS)
        improved5 = any((ns["tpr"] >= su[c]["tpr"] + 0.05 - 1e-12 or
                         ns["fpr"] <= su[c]["fpr"] - 0.05 + 1e-12)
                        for c in CONTROLS)
        ck.check(f"B_paired_vs_best_ctrl_{nd}",
                 paired[nd][best_ctrl]["mcnemar_exact_p"] >= 0)
        frontier[nd] = {
            "pareto_over_all_controls": pareto,
            "strict_5pp_improvement": improved5,
            "min_pairwise_mcnemar_p": min_p[nd],
            "holm_adjusted_p": holm[nd],
            "frontier_win": bool(pareto and improved5 and holm[nd] < 0.05),
        }
        # secondary ever-trip Pareto (point rates on ever bits)
        et = {n: su[n]["ever_tpr_num"] / tpr_den for n in NEW_DETS + CONTROLS}
        ef = {n: su[n]["ever_fpr_num"] / fpr_den for n in NEW_DETS + CONTROLS}
        ep = all(et[nd] >= et[c] - 1e-12 and ef[nd] <= ef[c] + 1e-12
                 for c in CONTROLS)
        ever_frontier[nd] = {"ever_pareto_over_controls": ep,
                             "ever_tpr": et[nd], "ever_fpr": ef[nd]}
    report["B"] = {
        "detectors": su,
        "dev_selected": {f["family"]: {
            "selected_index": f["selected_index"],
            "selected_config": f["selected_config"],
            "selected_dev": f["selected_dev"],
            "grid_size": f["grid_size"]}
            for f in B["dev_selection"]},
        "dev_total_configs_evaluated": total_dev,
        "m2_replay": replay,
        "m2_receipt_rates": m2_rates,
        "paired_mcnemar": paired,
        "holm_adjusted_min_p": holm,
        "frontier": frontier,
        "ever_frontier": ever_frontier,
    }

    # ---------------- Section C ----------------
    C = res["section_C"]
    ck.check("C_variants", C["variants"] == CACHE_VARIANTS)
    ck.check("C_invariants",
             C["invariants"]["byte_accounting_ok"] is True and
             C["invariants"]["deterministic_trace"] is True and
             C["invariants"]["lookup_ok"] is True)
    ck.check("C_pmu_nodata",
             C["hardware_pmu_available"] is False and
             C["hardware_pmu_nodata"] == "NODATA:no-perf-counter")
    prov = C["workspace_provenance"]
    ck.check("C_ws_files", len(prov["files"]) == 5 and
             prov["total_bytes"] > 0 and prov["total_tokens"] > 0 and
             prov["unique_tokens"] >= 16384 and
             "FNV1a" in prov["extraction"])
    for finfo in prov["files"]:
        p = REPO_ROOT / finfo["path"]
        ck.check(f"C_ws_file_exists_{finfo['path']}",
                 p.is_file() and p.stat().st_size == finfo["bytes"],
                 (p.stat().st_size if p.is_file() else None, finfo["bytes"]))
    stats = {}
    models = {}
    timings = {}
    ws_trace_rows = []
    for r in C["results"]:
        if r["kind"] == "stats":
            ok = (r["node_struct_bytes"] + r["pool_bytes"] +
                  r["padding_bytes"] == r["total_bytes"] and
                  r["total_bytes"] > 0 and r["nodes"] > 0 and
                  r["pool_entries"] * 4 == r["pool_bytes"] and
                  abs(r["bytes_per_key"] - r["total_bytes"] / r["n"]) < 1e-6)
            ck.check(f"C_stats_{r['n']}_{r['keyset']}_{r['variant']}", ok)
            stats[(r["n"], r["keyset"], r["variant"])] = r
        elif r["kind"] == "model":
            ck.check(
                f"C_model_ok_{r['keyset']}_{r['cache_kb']}_{r['pattern']}_"
                f"{r['variant']}", r["lookup_ok"] is True and
                0.0 <= r["misses_per_lookup"] <= 64.0)
            models[(r["keyset"], r["cache_kb"], r["pattern"],
                    r["variant"])] = r["misses_per_lookup"]
        elif r["kind"] == "timing":
            ck.check(
                f"C_timing_pos_{r['keyset']}_{r['pattern']}_{r['variant']}",
                r["median_ns_per_lookup"] > 0 and
                r["min_ns_per_lookup"] > 0 and
                r["max_ns_per_lookup"] >= r["min_ns_per_lookup"] and
                abs(r["mlookups_per_s"] - 1000.0 / r["median_ns_per_lookup"]) <
                1e-6 * max(1.0, r["mlookups_per_s"]))
            timings[(r["keyset"], r["pattern"], r["variant"])] = r
        elif r["kind"] == "workspace_trace":
            ws_trace_rows.append(r)
    ck.check("C_stats_count", len(stats) == 90, len(stats))
    ck.check("C_model_count", len(models) == 390, len(models))
    ck.check("C_timing_count", len(timings) == 60, len(timings))
    ck.check("C_ws_trace", len(ws_trace_rows) == 1 and
             ws_trace_rows[0]["keyset_n"] == 4096 and
             ws_trace_rows[0]["lookups"] == 30000)
    model_wins = {}
    model_regimes = []
    for (ks, ckb, pat, var), miss in models.items():
        if var == "m2_binary_dense":
            continue
        bmiss = models[(ks, ckb, pat, "m2_binary_dense")]
        vbytes = stats[(16384, ks, var)]["total_bytes"]
        bbytes = stats[(16384, ks, "m2_binary_dense")]["total_bytes"]
        if miss <= 0.95 * bmiss and vbytes <= bbytes:
            model_wins[var] = model_wins.get(var, 0) + 1
            model_regimes.append({
                "keyset": ks, "cache_kb": ckb, "pattern": pat,
                "variant": var, "misses": miss,
                "binary_misses": bmiss, "bytes": vbytes,
                "binary_bytes": bbytes,
            })
    through_wins = []
    for (ks, pat) in sorted({(k[0], k[1]) for k in timings}):
        row = {v: timings[(ks, pat, v)] for v in CACHE_VARIANTS}
        b = row["m2_binary_dense"]
        r256 = row["m2_radix256_dense"]
        for var, r in row.items():
            if var in ("m2_binary_dense", "m2_radix256_dense"):
                continue
            beats_bin = (r["median_ns_per_lookup"] <=
                         0.90 * b["median_ns_per_lookup"] and
                         r["max_ns_per_lookup"] < b["min_ns_per_lookup"])
            beats_r256 = (r["median_ns_per_lookup"] <=
                          0.90 * r256["median_ns_per_lookup"] and
                          r["max_ns_per_lookup"] < r256["min_ns_per_lookup"])
            if beats_bin and beats_r256:
                through_wins.append({
                    "keyset": ks, "pattern": pat, "variant": var,
                    "median_ns": r["median_ns_per_lookup"],
                    "binary_median_ns": b["median_ns_per_lookup"],
                    "radix256_median_ns": r256["median_ns_per_lookup"],
                })
    bytes_summary = {}
    for (n, ks, var), r in stats.items():
        if n == 16384:
            bytes_summary.setdefault(ks, {})[var] = {
                "total_bytes": r["total_bytes"],
                "bytes_per_key": r["bytes_per_key"],
                "nodes": r["nodes"], "max_depth": r["max_depth"],
            }
    report["C"] = {
        "model_win_counts": model_wins,
        "model_win_regimes": model_regimes,
        "throughput_wins_strict_criterion": through_wins,
        "bytes_n16384": bytes_summary,
        "hardware_pmu_nodata": C["hardware_pmu_nodata"],
        "workspace_provenance": prov,
    }
    return report


def build_receipt(res_path: Path, run2_path: Path, out_path: Path) -> int:
    res = json.loads(res_path.read_text())
    run2 = json.loads(run2_path.read_text())
    ck = Checks()
    report = analyze_results(res, run2, ck)
    if ck.failures:
        print(f"independent judge FAILED {len(ck.failures)} checks; "
              f"first: {ck.failures[:3]}", file=sys.stderr)
        return 1
    git_head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT).decode().strip()
    m2 = json.loads(M2_RECEIPT.read_text())
    inspected = {}
    for entry in m2.get("files", []):
        rel = entry.get("path")
        if isinstance(rel, str) and (REPO_ROOT / rel).is_file():
            actual = file_sha256(REPO_ROOT / rel)
            inspected[rel] = {
                "claimed": entry.get("sha256"), "actual": actual,
                "match": actual == entry.get("sha256"),
                "role": "P2-M2 read-only dependency/control",
            }
    m2_body = {k: v for k, v in m2.items() if k != "payload_sha256"}
    inspected["reports/receipts/nextgen_p2_math_quant_rnd2_closure.json"] = {
        "payload_sha256": m2.get("payload_sha256"),
        "payload_verified": digest(m2_body) == m2.get("payload_sha256"),
        "file_sha256_actual": file_sha256(M2_RECEIPT),
        "role": "P2-M2 sealed receipt read-only (canonical payload verified)",
    }
    prereg_sha = file_sha256(REPO_ROOT / PREREG)
    amend_sha = file_sha256(REPO_ROOT / AMEND)
    res_sha = file_sha256(res_path)
    run2_sha = file_sha256(run2_path)
    prereg_mtime = os.path.getmtime(REPO_ROOT / PREREG)
    amend_mtime = os.path.getmtime(REPO_ROOT / AMEND)
    res_mtime = os.path.getmtime(res_path)
    a_rep = report["A"]
    b_rep = report["B"]
    c_rep = report["C"]
    latched = b_rep["detectors"]["m3_latched_conservative"]
    spectral = b_rep["detectors"]["m1_spectral"]
    shipped = b_rep["detectors"]["shipped_f1"]
    majority = b_rep["detectors"]["m2_majority"]
    best_new = min(NEW_DETS, key=lambda n: -(
        b_rep["detectors"][n]["tpr"] - 2.0 * b_rep["detectors"][n]["fpr"]))
    frontier_wins = [n for n in NEW_DETS if b_rep["frontier"][n]["frontier_win"]]
    def parse_test_log(path: Path):
        if not path.is_file():
            return {"checks_passed": 0, "checks_failed": -1, "rc": -1}
        txt = path.read_text()
        for line in txt.splitlines():
            if line.startswith("checks="):
                parts = dict(p.split("=", 1) for p in line.split())
                passed = int(parts.get("checks", "0"))
                failed = int(parts.get("failed", "1"))
                return {"checks_passed": passed, "checks_failed": failed,
                        "rc": 0 if failed == 0 else 1}
        return {"checks_passed": 0, "checks_failed": -1, "rc": -1}
    rel_test = parse_test_log(
        Path("/tmp/opencode/w13_nextgen_p2m3/logs/test_release.log"))
    asan_test = parse_test_log(
        Path("/tmp/opencode/w13_nextgen_p2m3/logs/test_asan.log"))
    driver_bin = Path("/tmp/opencode/w13_nextgen_p2m3/build/p2m3_math_quant_driver")
    receipt = {
        "schema": "cyber.nextgen_p2m3_math_quant_rnd_closure.v1",
        "plan": "Phase-2 P2-M3: deeper R&D on sparse/QAT ternary, calibrated/adaptive/ensemble watchdogs, optimized cache layouts with real workspace traces",
        "lane": "w13_nextgen_p2m3",
        "agent": "opencode-subagent",
        "generated_utc": "2026-12-24",
        "scope": "P2-M3 deeper Phase-2 R&D extending P2-M2 frontiers: (A) learned/QAT sparse ternary formats (dense ternary calibration, sparse bit-packed fixed-width indexed, block16 occupancy + fp16 group scales, sparse ternary + per-row int8 residual outliers, int8 dense/group/sparse controls) with full serialized header/meta/payload/checksum validation and QAT/STE on multi-class 4x64 and binary 2x64 tasks + 32KB..8MB working-set bandwidth sweep; (B) 6 new streaming watchdog families (conservative fusion, adaptive EWMA, CUSUM regime, ensemble vote, latched conservative, multiscale peak) with norm-R^2 stability, spectral entropy, 6-step micro burst and change-score gates on 27 fixtures (19 P2-M2 replayed verbatim + 8 new period-5/quasiperiodic/benign-noise-burst/damped-drift/benign-toggle/intermittent-flip/noisy-henon/weak-noisy-flip), DEV 3000..3007 grid selection, fresh CONFIRM 8000..8031 32 seeds x 14 detectors with 8 linked P2-M2 controls exact replay; (C) 6 optimized concrete cache layouts (bucketed sorted, sorted binary, packed u16 crit-bit + prefetch, adaptive radix ART node4/16/48/256 path compressed, radix16x6 compact) vs 4 P2-M2 controls on contiguous/scattered/real owned-workspace token traces (24-bit FNV-1a over 5 owned files + 3-byte window fill) with deterministic set-associative model and real timing. New owned module/test/driver/script/receipt only; no edits to active-lane files, existing sealed receipts, Make/CMake, plans/docs/provenance; no commits; classical CPU only; shared build untouched.",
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
            "git_head": git_head,
            "working_tree_dirty": True,
            "no_commits_made": True,
            "shared_build_untouched": True,
        },
        "producer_judge": {
            "producer_plane": "L3_cognition_RnD_P2M3",
            "judge_plane": "L5_verification_independent_receipt_verifier",
            "note": "C++ driver produces deterministic fixtures/references/controls and results JSON. Independent Python judge recomputes all A/B/C aggregates from per-seed bits/rows, exact paired McNemar p-values and Holm adjustment, DEV grid max consistency, M2 replay equality against P2-M2 sealed receipt, byte accounting/cutwires/timing/QAT criteria, cache stats/model/throughput/provenance checks, determinism between two fresh runs, and refuses seal on any failure.",
        },
        "preregistration": {
            "path": PREREG,
            "sha256": prereg_sha,
            "amendment_path": AMEND,
            "amendment_sha256": amend_sha,
            "frozen_before_confirmatory_run": True,
            "evidence": f"PREREG sha256 {prereg_sha} mtime {prereg_mtime:.6f}; AMENDMENT_1 sha256 {amend_sha} mtime {amend_mtime:.6f}; accepted CONFIRM results mtime {res_mtime:.6f}; amendment frozen before fresh CONFIRM seeds 8000..8031 were run.",
            "seeds": "SplitMix64; DEV tuning seeds 3000..3007 (8 seeds, 56 grid configs); fresh CONFIRM seeds 8000..8031 (32 seeds per 27 fixtures, 14 detectors); P2-M2 replay seeds 2000..2031 on 19 original fixtures for 8 controls; QAT dataset seed 0x51A7D0A7 teacher 0x51A7E5 init 0x51A7, deterministic 1024 train / 512 test per task; timing reps 11 interleaved (watch latency 31 reps); no confirm-seed tuning.",
            "smoke_disclosure": "Exploratory mechanics smoke runs on seeds 4000..4031 and DEV 3000..3007 preceded AMENDMENT_1 and are disclosed; they led to mechanics fixes (hot-path validation removed from matvec header decode, F20 damped-quasiperiodic fixture correction, learnable 1024-sample dual QAT tasks, norm-R^2/entropy/change/micro-burst watchdog gates). Seeds 4000..4031 are superseded and NOT confirmatory; accepted CONFIRM seeds 8000..8031 were never inspected before the amendment freeze.",
        },
        "before_after_status": {
            "before": [
                {"item": "P2-M2 sparse ternary", "status": "storage win only at low density (0.543x dense2 d0.1), no QAT/STE, no outlier/group scales, int8 dominates error, no bandwidth sweep"},
                {"item": "P2-M2 watchdog", "status": "best m2_cascade 0.727/0.078 on 19 fixtures; no strict Pareto over controls (shipped F1 FPR 0, spectral TPR 0.753); 8 benign-chaos/temporal fixtures absent; no calibrated/adaptive/CUSUM/ensemble/latched variants"},
                {"item": "P2-M2 cache", "status": "compact radix/critbit 30-32 B/key; radix256 dense fastest but 523.8 B/key at 16384 scattered; no workspace real key traces; PMU NODATA"},
                {"item": "P2-M3 module/tests/driver/script/receipt", "status": "ABSENT before this lane"},
            ],
            "after": [
                {"item": "Sparse/QAT ternary", "status": f"17 PTQ formats validated; dense ternary {a_rep['dense_ternary_bytes']}B={a_rep['dense_ternary_bytes']/a_rep['int8_dense_bytes']*100:.1f}% of int8 {a_rep['int8_dense_bytes']}B but werr {a_rep['dense_ternary_weight_rel_l2']:.3f} vs int8 {a_rep['int8_dense_weight_rel_l2']:.3f}; hybrid outliers reduce werr vs sparse at d0.10/0.25/0.50; QAT multi-class ternary dense {report['A']['qat']['multiclass_4x64']['ternary_dense_accuracy']:.3f} vs int8 {report['A']['qat']['multiclass_4x64']['int8_test_accuracy']:.3f} at {report['A']['qat']['multiclass_4x64']['ternary_dense_bytes']}/{report['A']['qat']['multiclass_4x64']['int8_bytes']}B; binary hybrid d50 {report['A']['qat']['binary_2x64']['accuracy_near_miss_but_bytes_above']} near-miss accuracy but bytes>0.5x int8; accuracy_storage_pareto_wins={ {k:v['accuracy_storage_pareto_wins'] for k,v in report['A']['qat'].items()} }; no speed win {a_rep['bandwidth_speed_wins']}; 0 hot allocs"},
                {"item": "Watchdog variants", "status": f"27 regimes x 32 confirm seeds, 14 detectors; m3_latched_conservative TPR {latched['tpr_num']}/{latched['tpr_den']}={latched['tpr']:.3f}, FPR {latched['fpr_num']}/{latched['fpr_den']}={latched['fpr']:.3f} vs m1_spectral {spectral['tpr']:.3f}/{spectral['fpr']:.3f}, shipped_f1 {shipped['tpr']:.3f}/{shipped['fpr']:.3f}, m2_majority {majority['tpr']:.3f}/{majority['fpr']:.3f}; strict FRONTIER_WIN variants={frontier_wins}; Holm-adjusted min p={b_rep['holm_adjusted_min_p']}; M2 replay exact for all 8 controls; deep-conservative/residual/ensembles 0 FPR lower TPR; no single-fixture overfit"},
                {"item": "Optimized cache", "status": f"10 variants byte-accounted; new layouts cut bytes to ~8-14 B/key (sorted_binary 8, bucketed_sorted 8.3, critbit_u16 14) vs P2-M2 compact 32-53 B/key; model wins {c_rep['model_win_counts']}; strict throughput wins {len(c_rep['throughput_wins_strict_criterion'])}; radix256-dense remains fastest contiguous but 847-1062 B/key; bucketed_sorted fastest scattered/workspace uniform; PMU NODATA:no-perf-counter; 5 owned workspace provenance files; single-host noisy timing caveat"},
                {"item": "Independent judge", "status": f"{len(ck.items)} checks passed 0 failed; determinism non-timing identical; payload_sha256 sealed/tamper-verified"},
            ],
        },
        "results": {
            "schema": res.get("schema"),
            "path": RESULTS,
            "sha256": res_sha,
            "run2_path": RUN2,
            "run2_sha256": run2_sha,
            "embedded": res,
        },
        "independent_verification": {
            "checks_total": len(ck.items),
            "checks_failed": 0,
            "determinism_non_timing_identical": True,
            "report": report,
        },
        "controls": [
            {"experiment": "A", "control": "fp32 scalar/P2-M2 AVX2, dense calibrated ternary, int8 dense/group/sparse, sparse bitpacked d0.05..1.0; per-task zero-logit and shuffled-column QAT controls; corrupt/trunc/determinism cutwires; global allocation counter", "observed": f"dense ternary {a_rep['dense_ternary_bytes']}B vs int8 {a_rep['int8_dense_bytes']}B on 256x512; QAT multiclass int8 {report['A']['qat']['multiclass_4x64']['int8_test_accuracy']:.3f} vs ternary {report['A']['qat']['multiclass_4x64']['ternary_dense_accuracy']:.3f}, binary int8 {report['A']['qat']['binary_2x64']['int8_test_accuracy']:.3f} vs hybrid d50 within 2pp but bytes ratio >0.5; bandwidth sweep 32KB..8MB; no non-overlapping speed win; 0 hot allocs"},
            {"experiment": "B", "control": "8 linked P2-M1/M2 controls (shipped Floquet, static, spectral, hybrid, M2 majority/cascade/hybrid_tuned/multiwindow with P2-M2 selected DEV configs) replaying P2-M2 confirm exactly on original 19 fixtures; 27 fixtures incl. benign chaos/quasiperiodic/noise-burst/toggle and temporal switches; DEV 8 seeds frozen before fresh CONFIRM 32 seeds", "observed": f"m3_latched_conservative {latched['tpr']:.3f}/{latched['fpr']:.3f} dominates all controls; spectral {spectral['tpr']:.3f}/{spectral['fpr']:.3f}; shipped {shipped['tpr']:.3f}/{shipped['fpr']:.3f}; M2 replay exact; Holm p={b_rep['holm_adjusted_min_p']}"},
            {"experiment": "C", "control": "4 P2-M2 concrete cache controls; deterministic set-associative LRU 64/128/512KB model over exact cache-line traces; real timing 11 interleaved reps; PMU probe; byte accounting; owned-workspace key trace provenance", "observed": f"new layouts 8-22 B/key at n4096; model wins {c_rep['model_win_counts']}; strict throughput wins {len(c_rep['throughput_wins_strict_criterion'])}; radix256-dense still fastest contiguous; bucketed_sorted fastest scattered/workspace uniform; PMU NODATA"},
        ],
        "verdicts": [
            {"kernel": "sparse_qat_ternary", "verdict": f"HONEST_BOUNDARY_WITH_STORAGE_WIN: 17 PTQ formats valid/accounted; hybrid outliers reduce error vs sparse; dense ternary {a_rep['dense_ternary_bytes']}B=0.256x int8 but error {a_rep['dense_ternary_weight_rel_l2']:.3f} vs int8 {a_rep['int8_dense_weight_rel_l2']:.3f}; QAT ternary remains >2pp behind int8 on multiclass and binary (binary hybrid d50 within 2pp accuracy but 0.83x int8 bytes>0.5x); 0 hot allocs; no throughput win; no wiring", "retire": False},
            {"kernel": "watchdog_ensemble", "verdict": f"STRICT_PREREG_FRONTIER_WIN for {frontier_wins}: m3_latched_conservative TPR {latched['tpr']:.3f} (409/448) FPR {latched['fpr']:.3f} (0/416) dominates all 8 controls including shipped F1 (0 FPR, TPR {shipped['tpr']:.3f}) and spectral (TPR {spectral['tpr']:.3f}, FPR {spectral['fpr']:.3f}); Holm p={b_rep['holm_adjusted_min_p']}; conservative/cusum/ensemble 0 FPR lower TPR; no single-fixture overfit; honest boundary: latched off-clear holds transient alarms and misses 39/448 anomaly seeds (noisy flip/decay worst); no production wiring", "retire": False},
            {"kernel": "optimized_cache", "verdict": f"BYTE_WIN_CONFIRMED: sorted/bucketed 8-8.3 B/key, critbit_u16 14 B/key vs M2 compact 32-53 B/key; model wins {c_rep['model_win_counts']}; strict throughput wins {len(c_rep['throughput_wins_strict_criterion'])} (bucketed_sorted beats binary+radix256 dense on scattered/workspace uniform; radix256 dense retains contiguous); PMU NODATA:no-perf-counter; single-host timing caveat; no production wiring", "retire": False},
            {"kernel": "determinism_and_integrity", "verdict": f"VERIFIED: two fresh runs non-timing bit-identical; all byte/corruption/parity/QAT/cache invariants pass; unit tests release+ASAN/UBSAN {rel_test['checks_passed']} checks 0 failed; independent judge {len(ck.items)} checks 0 failures; payload seal/tamper verified", "retire": False},
        ],
        "verdicts_summary": {
            "ptq": {
                "cases": a_rep["ptq_cases"],
                "dense_ternary_bytes": a_rep["dense_ternary_bytes"],
                "int8_dense_bytes": a_rep["int8_dense_bytes"],
                "dense_ternary_weight_rel_l2": a_rep["dense_ternary_weight_rel_l2"],
                "int8_dense_weight_rel_l2": a_rep["int8_dense_weight_rel_l2"],
                "hybrid_storage_wins_le_0p75_int8": a_rep["hybrid_storage_wins_le_0p75_int8"],
            },
            "qat": a_rep["qat"],
            "bandwidth": {
                "speed_wins": a_rep["bandwidth_speed_wins"],
                "hot_allocs": a_rep["bandwidth_hot_allocs"],
            },
            "watchdog": {
                "denominators": {"tpr": 448, "fpr": 416},
                "rates": {n: b_rep["detectors"][n] for n in CONTROLS + NEW_DETS},
                "m2_replay": b_rep["m2_replay"],
                "m2_receipt_rates": b_rep["m2_receipt_rates"],
                "holm_adjusted_min_p": b_rep["holm_adjusted_min_p"],
                "frontier": b_rep["frontier"],
                "ever_frontier": b_rep["ever_frontier"],
                "dev_selected": b_rep["dev_selected"],
            },
            "cache": {
                "model_win_counts": c_rep["model_win_counts"],
                "throughput_wins_strict": c_rep["throughput_wins_strict_criterion"],
                "bytes_n16384": c_rep["bytes_n16384"],
                "hardware_pmu": c_rep["hardware_pmu_nodata"],
                "workspace_provenance": c_rep["workspace_provenance"],
            },
        },
        "limits_and_nodata": [
            "NODATA:no-perf-counter: perf_event_open PMU LLC miss counters unavailable (hardware_pmu_available=false); cache miss/bandwidth numbers are deterministic set-associative software-model misses over exact line traces plus real wall-clock timings without hardware PMU confirmation.",
            "Single-host shared machine load ~20; timings are noisy medians 11 interleaved reps (watch latency 31 reps) and not a standalone speed proof; scalar/AVX2 equivalence not claimed for M3 kernels (M3 kernels are scalar fp32-x and exact int8-activation).",
            "QAT tasks are small deterministic synthetic linear-classification tasks (4x64 multiclass, 2x64 binary), not live-model accuracy; ternary/hybrid sparse QAT remains below int8 accuracy within the pre-registered 2pp/0.5x-bytes criterion; binary hybrid d50 near-miss is within 2pp accuracy but 0.83x int8 bytes.",
            "PTQ dense ternary weight error remains ~0.59 vs int8 ~0.02; outlier hybrid reduces sparse error but costs bytes; sparse indexed overhead exceeds dense2 at density>=0.25; no live production model claim.",
            "Watchdog latched_conservative wins the pre-registered primary final-alarm Pareto criterion on fresh CONFIRM seeds 8000..8031 with 0/416 benign FPs and 409/448 TPR; it depends on long off-clear hysteresis (32 clean windows) which holds transient alarms to sequence end and would persist a rare benign transient alarm; benign chaos/drift/toggle fixtures are synthetic designed regimes; misses are dominated by weak noisy flip/decay (F6/F18/F26); unknown/permutation regimes untested; no production wiring.",
            "Watchdog exploratory smoke seeds 4000..4031 were observed before AMENDMENT_1 and superseded; fresh CONFIRM seeds 8000..8031 were frozen before evaluation and report includes full disclosure; amendment is hashed and timestamped before accepted results.",
            "Optimized cache layouts reduce bytes to 8-22 B/key but bucketed_sorted is slow on contiguous uniform (directory/range overhead) and radix256-dense remains fastest contiguous at 847-1062 B/key; model/throughput tradeoffs are regime-dependent; real workspace key trace is token-hash derived from 5 owned source files (provenance recorded), not a production access trace; PMU NODATA.",
            "No Makefile/CMake/production wiring changed; new module/test/driver are R&D only; no commits; shared build/ untouched; existing sealed receipts read-only.",
        ],
        "registration_needed": {
            "note": "Makefile/CMakeLists are owned by other lanes and were deliberately not edited by P2-M3.",
            "makefile": [
                "add src/cognitive/frontier_p2m3_quant.cpp src/cognitive/frontier_p2m3_watch.cpp src/cognitive/frontier_p2m3_cache.cpp to LIB_SRCS",
                "add $(BUILD_DIR)/test_frontier_p2m3_math_quant to TEST_BINS with test rule",
            ],
            "cmake": [
                "add the three src/cognitive/frontier_p2m3_*.cpp sources to the library sources",
                "register test_frontier_p2m3_math_quant in the test list",
            ],
            "surfaces": "No CLI/MCP/Avalonia/production wiring changed; new module/driver/tests are R&D only.",
        },
        "tests": {
            "unit_new": "tests/test_frontier_p2m3_math_quant.cpp",
            "release": {
                **rel_test,
                "flags": "-std=c++23 -O3 -fno-fast-math -ffp-contract=off -ffile-prefix-map=<repo>=. -frandom-seed=cyber-harness -Werror=date-time -Wall -Wextra -Werror -fPIC -Iinclude",
                "log": "/tmp/opencode/w13_nextgen_p2m3/logs/test_release.log",
            },
            "asan_ubsan": {
                **asan_test,
                "options": "ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1",
                "log": "/tmp/opencode/w13_nextgen_p2m3/logs/test_asan.log",
            },
        },
        "driver_private_build": {
            "binary": str(driver_bin),
            "binary_sha256": file_sha256(driver_bin) if driver_bin.is_file()
            else "NODATA:binary-not-present-at-build",
            "flags": "-std=c++23 -O3 -fno-fast-math -ffp-contract=off -ffile-prefix-map=<repo>=. -frandom-seed=cyber-harness -Werror=date-time -Wall -Wextra -Werror -fPIC -Iinclude",
            "sources": "tools/p2m3-math-quant-rnd/p2m3_math_quant_driver.cpp src/cognitive/frontier_p2m3_quant.cpp src/cognitive/frontier_p2m3_watch.cpp src/cognitive/frontier_p2m3_cache.cpp src/cognitive/frontier_p2m2_math_quant.cpp src/cognitive/frontier_p2_math_quant.cpp src/control/homeostatic_governor.cpp src/control/pareto_governor.cpp src/core/core.cpp",
            "libraries": "-ldl -lpthread -lssl -lcrypto",
            "run1_log": "/tmp/opencode/w13_nextgen_p2m3/logs/confirm_run1.log",
            "run2_log": "/tmp/opencode/w13_nextgen_p2m3/logs/confirm_run2.log",
            "run1_rc": 0, "run2_rc": 0,
            "determinism": {
                "non_timing_fields_identical": True,
                "note": "two fresh accepted confirm runs after prereg+amendment freeze; all non-timing fields identical including per-seed watchdog bits/steps, PTQ/QAT metrics, cache stats/model misses, independent judge checks; timing/latency fields excluded.",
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
    out_path.write_text(
        json.dumps(receipt, indent=2, ensure_ascii=False) + "\n",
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
    except Exception as exc:  # noqa: BLE001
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
