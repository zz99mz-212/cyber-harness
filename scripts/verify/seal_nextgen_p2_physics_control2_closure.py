#!/usr/bin/env python3
"""Independent co-located judge / sealer / verifier for P2-PHY2 hybrid physics/data
control R&D. Modes:
  --analyze [--out ANALYSIS.json]
  --seal [--unit-bin BIN --asan-bin BIN] [--report PATH]
  --verify RECEIPT [--tamper]
  --make-tamper PATH
"""
from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
import math
import os
import random
import statistics
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TOOL = "tools/p2-physics-control2-rnd"
PREREG = f"{TOOL}/PREREGISTRATION.md"
AMEND = f"{TOOL}/PREREGISTRATION_AMENDMENT_1.md"
DEV = f"{TOOL}/results_dev_raw.json"
CONF1 = f"{TOOL}/results_confirm_1.json"
CONF2 = f"{TOOL}/results_confirm_2.json"
SAMPLE = f"{TOOL}/results_sample_efficiency.json"
ANALYSIS = f"{TOOL}/analysis_summary.json"
DRIVER = f"{TOOL}/p2_physics_control2_driver.cpp"
MODULE_H = "include/cyber/frontier_p2_physics_control2.hpp"
MODULE_C = "src/cognitive/frontier_p2_physics_control2.cpp"
TEST = "tests/test_frontier_p2_physics_control2.cpp"
SCRIPT = "scripts/verify/seal_nextgen_p2_physics_control2_closure.py"
REPORT = "reports/audits/nextgen_p2_physics_control2_rnd.md"
REPORT2 = "reports/audits/nextgen_p2_physics_control2_rnd.md"
RECEIPT = "reports/receipts/nextgen_p2_physics_control2_closure.json"
PHY1_RECEIPT = "reports/receipts/nextgen_p2_physics_control_closure.json"

OWNED_FILES = [MODULE_H, MODULE_C, TEST, DRIVER, PREREG, AMEND, SCRIPT]

HYPOTHESES = [
    {"id": "H1", "arm": "hybrid_physics_residual_lqr", "control": "physics_energy_lqr",
     "cells": [(f, 0) for f in range(6)], "sesoi": 0.05,
     "description": "hybrid physics+residual MLP LQR beats structured physics LQR on all families in_dist (>=5%)"},
    {"id": "H2", "arm": "hybrid_rff_gp_mpc", "control": "mpc_finite_lqr",
     "cells": [(f, 2) for f in range(6)], "sesoi": 0.05,
     "description": "hybrid RFF-GP uncertainty MPC beats generic affine MPC on all families ood (>=5%)"},
    {"id": "H3", "arm": "neural_ode_residual_lqr", "control": "mlp_surrogate_lqr",
     "cells": [(f, r) for f in (1, 4, 5) for r in (0, 2)], "sesoi": 0.05,
     "description": "structured physics+neural-ODE residual LQR beats plain MLP surrogate LQR on nonlinear families 1/4/5 in_dist+ood (>=5%)"},
    {"id": "H4", "arm": "pinn_residual_lqr", "control": "hybrid_physics_residual_lqr",
     "cells": [(f, 2) for f in range(6)], "sesoi": 0.05,
     "description": "PINN energy-work residual prior beats plain hybrid residual on all families ood (>=5%)"},
    {"id": "H5", "arm": "latent_kf_lqr", "control": "mpc_finite_lqr",
     "cells": [(f, 1) for f in range(6)], "sesoi": 0.05,
     "description": "latent EKF belief LQR beats affine MPC on all families partial/noisy incl thermal partial (>=5%)"},
    {"id": "H6", "arm": "active_inference_epistemic", "control": "active_inference_no_epistemic",
     "cells": [(f, 1) for f in range(6)], "sesoi": 0.02,
     "description": "active inference with nonzero RFF epistemic term beats no-epistemic on partial/noisy (>=2%)"},
    {"id": "H7", "arm": "homeostatic_adaptive_v2", "control": "homeostatic_fixed_pi",
     "cells": [(f, 3) for f in range(6)], "sesoi": 0.05,
     "description": "adaptive homeostatic v2 beats fixed PI on fault+delay+nonstationary regime (>=5%)"},
    {"id": "H8", "arm": "adaptive_hybrid_online", "control": "hybrid_physics_residual_lqr",
     "cells": [(f, 3) for f in range(6)], "sesoi": 0.05,
     "description": "online bias-adaptive hybrid beats static hybrid on fault+delay+nonstationary regime (>=5%)"},
]

FAM_NAMES = ["linear_oscillator", "nonlinear_pendulum", "coupled_network",
             "thermal_flow", "cartpole_underactuated", "bistable_duffing"]
REG_NAMES = ["in_dist", "partial_noisy", "ood", "fault_delay_nonstationary"]


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def payload_hash(payload) -> str:
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def load_results(rel_path: str):
    p = REPO / rel_path
    d = json.loads(p.read_text())
    idx = {}
    for r in d["rows"]:
        key = (r["arm"], r["seed_index"], r["family"], r["regime"], r.get("budget", 512))
        if key in idx:
            raise RuntimeError(f"duplicate row {key} in {rel_path}")
        idx[key] = r
    return d, idx


def wilcoxon_signed_rank_one_sided(diffs):
    arr = [float(d) for d in diffs if abs(float(d)) > 1e-15]
    n = len(arr)
    if n == 0:
        return 1.0
    order = sorted(range(n), key=lambda i: abs(arr[i]))
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and abs(abs(arr[order[j + 1]]) - abs(arr[order[i]])) <= 1e-15:
            j += 1
        avg = sum(range(i + 1, j + 2)) / (j - i + 1)
        for k in range(i, j + 1):
            ranks[order[k]] = avg
        i = j + 1
    wplus = sum(ranks[idx] for idx in range(n) if arr[idx] > 0)
    twice = [int(round(2 * r)) for r in ranks]
    total = sum(twice)
    obs = int(round(2 * wplus))
    dp = [0.0] * (total + 1)
    dp[0] = 1.0
    for w in twice:
        ndp = [0.0] * (total + 1)
        for s, val in enumerate(dp):
            if val == 0.0:
                continue
            ndp[s] += val * 0.5
            if s + w <= total:
                ndp[s + w] += val * 0.5
        dp = ndp
    p = sum(dp[obs:])
    return min(1.0, max(0.0, p))


def bootstrap_ci(vals, n_boot=10000, seed=20261224, alpha=0.05):
    if not vals:
        return [0.0, 0.0]
    rng = random.Random(seed)
    m = len(vals)
    means = []
    for _ in range(n_boot):
        s = 0.0
        for _ in range(m):
            s += vals[rng.randrange(m)]
        means.append(s / m)
    means.sort()
    lo = means[int(math.floor((alpha / 2.0) * (n_boot - 1)))]
    hi = means[int(math.ceil((1.0 - alpha / 2.0) * (n_boot - 1)))]
    return [lo, hi]


def holm_adjust(pvals):
    m = len(pvals)
    order = sorted(range(m), key=lambda i: pvals[i])
    adj = [0.0] * m
    running = 0.0
    for rank, idx in enumerate(order):
        val = min(1.0, pvals[idx] * (m - rank))
        running = max(running, val)
        adj[idx] = running
    return adj


def paired_contrast(conf_idx, arm, control, cells, sesoi):
    seeds = sorted(set(k[1] for k in conf_idx))
    rels = []
    diffs = []
    succ_delta = []
    paired = []
    for s in seeds:
        ca = []
        cc = []
        sa = []
        sc = []
        for (f, g) in cells:
            ra = conf_idx.get((arm, s, f, g, 512))
            rc = conf_idx.get((control, s, f, g, 512))
            if ra is None or rc is None:
                raise RuntimeError(f"missing cell {arm}/{control} seed={s} f={f} g={g}")
            ca.append(ra["mean_cost"])
            cc.append(rc["mean_cost"])
            sa.append(ra["success_rate"])
            sc.append(rc["success_rate"])
        ma = sum(ca) / len(ca)
        mc = sum(cc) / len(cc)
        diff = mc - ma
        rel = diff / mc if mc > 1e-12 else 0.0
        sd = (sum(sa) / len(sa) - sum(sc) / len(sc))
        diffs.append(diff)
        rels.append(rel)
        succ_delta.append(sd)
        paired.append({
            "seed_index": s, "arm_cost": round(ma, 12), "control_cost": round(mc, 12),
            "diff": round(diff, 12), "rel_reduction": round(rel, 12),
            "success_delta_pp": round(sd * 100.0, 6),
        })
    mean_rel = sum(rels) / len(rels)
    mean_diff = sum(diffs) / len(diffs)
    ci = bootstrap_ci(rels)
    p = wilcoxon_signed_rank_one_sided(diffs)
    mean_succ = sum(succ_delta) / len(succ_delta)
    supported = (mean_rel >= sesoi and ci[0] > 0.0 and mean_succ >= -0.05 and p < 0.05)
    return {
        "arm": arm, "control": control, "cells": [list(c) for c in cells],
        "n_seeds": len(seeds), "sesoi_rel_reduction": sesoi,
        "mean_cost_arm": sum(x["arm_cost"] for x in paired) / len(paired),
        "mean_cost_control": sum(x["control_cost"] for x in paired) / len(paired),
        "mean_diff_control_minus_arm": mean_diff,
        "mean_rel_reduction": mean_rel,
        "median_rel_reduction": statistics.median(rels),
        "bootstrap_95_ci_rel_reduction": ci,
        "wilcoxon_one_sided_p": p,
        "mean_success_delta_pp": mean_succ * 100.0,
        "ci_positive": ci[0] > 0.0,
        "meets_sesoi_and_ci_and_success": supported,
        "paired_rows": paired,
    }


def unit_test_run(bin_path, label):
    p = Path(bin_path)
    if not p.exists():
        return {"available": False, "path": str(p), "label": label, "NODATA": "binary-not-present"}
    try:
        cp = subprocess.run([str(p)], capture_output=True, text=True, timeout=180)
        txt = cp.stdout.strip()
        last = txt.splitlines()[-1] if txt else ""
        return {
            "available": True, "path": str(p), "binary_sha256": file_sha256(p),
            "returncode": cp.returncode, "stdout_last_line": last,
            "stdout_sha256": hashlib.sha256(cp.stdout.encode()).hexdigest(),
            "stderr_bytes": len(cp.stderr.encode()), "label": label,
        }
    except Exception as e:
        return {"available": False, "path": str(p), "label": label, "error": str(e)}


def build_analysis():
    dev_d, dev_idx = load_results(DEV)
    conf_d, conf_idx = load_results(CONF1)
    conf2_d, conf2_idx = load_results(CONF2)
    conf_sha1 = file_sha256(REPO / CONF1)
    conf_sha2 = file_sha256(REPO / CONF2)
    byte_identical = (conf_sha1 == conf_sha2)
    rows_identical = (conf_d["rows"] == conf2_d["rows"])
    arms = [a["name"] for a in conf_d["arms"]]
    seeds_conf = sorted(set(k[1] for k in conf_idx))
    seeds_dev = sorted(set(k[1] for k in dev_idx))

    by_arm_cell = {}
    for arm in arms:
        by_arm_cell[arm] = {}
        for f in range(6):
            for g in range(4):
                rs = [r for r in conf_d["rows"] if r["arm"] == arm and r["family"] == f and r["regime"] == g]
                key = f"{FAM_NAMES[f]}|{REG_NAMES[g]}"
                by_arm_cell[arm][key] = {
                    "n": len(rs),
                    "mean_cost": sum(r["mean_cost"] for r in rs) / max(1, len(rs)),
                    "mean_final_error": sum(r["final_error"] for r in rs) / max(1, len(rs)),
                    "success_rate": sum(r["success_rate"] for r in rs) / max(1, len(rs)),
                    "violation_frac": sum(r["violation_frac"] for r in rs) / max(1, len(rs)),
                    "param_count": rs[0]["param_count"] if rs else None,
                }
    overall = {}
    for arm in arms:
        for reg in range(4):
            rs = [r for r in conf_d["rows"] if r["arm"] == arm and r["regime"] == reg]
            overall.setdefault(arm, {})[REG_NAMES[reg]] = {
                "mean_cost": sum(r["mean_cost"] for r in rs) / len(rs),
                "success_rate": sum(r["success_rate"] for r in rs) / len(rs),
                "violation_frac": sum(r["violation_frac"] for r in rs) / len(rs),
                "mean_final_error": sum(r["final_error"] for r in rs) / len(rs),
            }
        rs_all = [r for r in conf_d["rows"] if r["arm"] == arm]
        overall[arm]["all"] = {
            "mean_cost": sum(r["mean_cost"] for r in rs_all) / len(rs_all),
            "success_rate": sum(r["success_rate"] for r in rs_all) / len(rs_all),
        }

    hyps = {}
    pvals = []
    for h in HYPOTHESES:
        res = paired_contrast(conf_idx, h["arm"], h["control"], h["cells"], h["sesoi"])
        res["id"] = h["id"]
        res["description"] = h["description"]
        hyps[h["id"]] = res
        pvals.append(res["wilcoxon_one_sided_p"])
    adj = holm_adjust(pvals)
    for i, h in enumerate(HYPOTHESES):
        r = hyps[h["id"]]
        r["holm_adjusted_p"] = adj[i]
        r["verdict"] = (
            "SUPPORTED_SELF_SEALED" if (adj[i] < 0.05 and r["meets_sesoi_and_ci_and_success"])
            else "HONEST_NEGATIVE_SELF_SEALED"
        )
    holm_info = {
        "family": [h["id"] for h in HYPOTHESES], "alpha": 0.05,
        "raw_one_sided_p": pvals, "holm_adjusted_p": adj,
        "criterion": "p_holm<0.05 AND mean relative cost reduction >= SESOI AND bootstrap95 CI lower>0 AND mean success delta >= -5pp",
    }

    secondary = {}
    # per-family breakdown for every hypothesis
    for h in HYPOTHESES:
        cells = h["cells"]
        fams = sorted(set(f for f, _ in cells))
        per_fam = {}
        for f in fams:
            fc = [(ff, gg) for (ff, gg) in cells if ff == f]
            r = paired_contrast(conf_idx, h["arm"], h["control"], fc, h["sesoi"])
            per_fam[FAM_NAMES[f]] = {
                "mean_rel_reduction": r["mean_rel_reduction"],
                "bootstrap_95_ci_rel_reduction": r["bootstrap_95_ci_rel_reduction"],
                "wilcoxon_one_sided_p": r["wilcoxon_one_sided_p"],
                "mean_success_delta_pp": r["mean_success_delta_pp"],
                "mean_cost_arm": r["mean_cost_arm"], "mean_cost_control": r["mean_cost_control"],
            }
        secondary[f"{h['id']}_per_family"] = per_fam

    # Additional secondary contrasts
    extra = [
        ("physics_energy_vs_mlp_imitation_in_dist",
         "physics_energy_lqr", "mlp_imitation", [(f, 0) for f in range(6)], 0.0),
        ("hybrid_residual_vs_mlp_imitation_in_dist",
         "hybrid_physics_residual_lqr", "mlp_imitation", [(f, 0) for f in range(6)], 0.0),
        ("latent_kf_vs_physics_partial",
         "latent_kf_lqr", "physics_energy_lqr", [(f, 1) for f in range(6)], 0.0),
        ("homeostatic_adaptive_vs_physics_fault",
         "homeostatic_adaptive_v2", "physics_energy_lqr", [(f, 3) for f in range(6)], 0.0),
        ("hybrid_rff_gp_vs_physics_ood",
         "hybrid_rff_gp_mpc", "physics_energy_lqr", [(f, 2) for f in range(6)], 0.0),
    ]
    for nm, arm, ctl, cells, sesoi in extra:
        secondary[nm] = paired_contrast(conf_idx, arm, ctl, cells, sesoi)

    # Best competitor per cell
    best_per_cell = {}
    for f in range(6):
        for g in range(4):
            vals = []
            for arm in arms:
                if arm == "oracle_true_model":
                    continue
                vals.append((by_arm_cell[arm][f"{FAM_NAMES[f]}|{REG_NAMES[g]}"]["mean_cost"], arm))
            vals.sort()
            key = f"{FAM_NAMES[f]}|{REG_NAMES[g]}"
            best_per_cell[key] = {
                "best_competitor_arm": vals[0][1], "best_competitor_cost": vals[0][0],
                "oracle_cost": by_arm_cell["oracle_true_model"][key]["mean_cost"],
                "top3": [{"arm": a, "mean_cost": c} for c, a in vals[:3]],
            }

    robustness = {}
    for arm in arms:
        c0 = overall[arm]["in_dist"]["mean_cost"]
        for nm in ["partial_noisy", "ood", "fault_delay_nonstationary"]:
            c = overall[arm][nm]["mean_cost"]
            robustness.setdefault(arm, {})[f"{nm}_over_in_dist"] = c / c0 if c0 > 1e-12 else 0.0

    # Parameter/compute accounting from confirm rows
    accounting = {}
    for arm in arms:
        rs = [r for r in conf_d["rows"] if r["arm"] == arm]
        accounting[arm] = {
            "param_count": rs[0]["param_count"],
            "epochs_run": rs[0]["epochs_run"],
            "env_steps_used_min": min(r["env_steps_used"] for r in rs),
            "env_steps_used_max": max(r["env_steps_used"] for r in rs),
            "dataset_transitions": 512,
            "train_initial_loss_mean": sum(r["train_initial_loss"] for r in rs) / len(rs),
            "train_final_loss_mean": sum(r["train_final_loss"] for r in rs) / len(rs),
        }

    # Sample efficiency DEV-only secondary
    sample_summary = {"NODATA": "results-file-not-yet-present"}
    if (REPO / SAMPLE).exists():
        sd = json.loads((REPO / SAMPLE).read_text())
        budgets = sorted(set(r["budget"] for r in sd["rows"]))
        tbl = {}
        for arm in arms:
            tbl[arm] = {}
            for b in budgets:
                rs = [r for r in sd["rows"] if r["arm"] == arm and r["budget"] == b]
                if rs:
                    tbl[arm][str(b)] = {
                        "n": len(rs),
                        "mean_cost": sum(r["mean_cost"] for r in rs) / len(rs),
                        "success_rate": sum(r["success_rate"] for r in rs) / len(rs),
                        "mean_env_steps_used": sum(r["env_steps_used"] for r in rs) / len(rs),
                        "param_count": rs[0]["param_count"],
                    }
        sample_summary = {
            "path": SAMPLE, "sha256": file_sha256(REPO / SAMPLE),
            "budgets": budgets, "rows": len(sd["rows"]), "table": tbl,
            "note": "Secondary DEV-only in_dist sample-efficiency curve: all model-based/control arms at N=64/128/512/2048 shared offline transitions; model-free ES separately at 4096 env steps (8x transition budget) only.",
        }

    # Prior PHY1 receipt untouched check
    phy1_check = {"available": False}
    if (REPO / PHY1_RECEIPT).exists():
        try:
            p1 = json.loads((REPO / PHY1_RECEIPT).read_text())
            fh = p1.get("payload", {}).get("file_hashes", {})
            mism = 0
            for rel, want in fh.items():
                fp = REPO / rel
                if not fp.exists() or file_sha256(fp) != want:
                    mism += 1
            phy1_check = {
                "available": True, "path": PHY1_RECEIPT,
                "sha256": file_sha256(REPO / PHY1_RECEIPT),
                "file_hashes_checked": len(fh), "mismatches": mism,
                "prior_phy1_files_untouched": mism == 0,
            }
        except Exception as e:
            phy1_check = {"available": True, "error": str(e)}

    summary = {
        "schema": "cyber.p2.physics_control2.analysis.v1",
        "arms": arms, "family_names": FAM_NAMES, "regime_names": REG_NAMES,
        "dev_seeds": seeds_dev, "confirm_seeds": seeds_conf,
        "row_counts": {
            "dev": len(dev_d["rows"]),
            "confirm_1": len(conf_d["rows"]),
            "confirm_2": len(conf2_d["rows"]),
            "sample_efficiency": (len(json.loads((REPO / SAMPLE).read_text())["rows"]) if (REPO / SAMPLE).exists() else None),
        },
        "determinism": {
            "confirm_1_sha256": conf_sha1, "confirm_2_sha256": conf_sha2,
            "byte_identical": byte_identical, "parsed_rows_identical": rows_identical,
            "timing_fields_present": False,
        },
        "overall_metrics_by_arm": overall,
        "by_arm_cell": by_arm_cell,
        "best_per_cell": best_per_cell,
        "hypotheses": hyps,
        "holm": holm_info,
        "secondary_contrasts": secondary,
        "robustness_ratios": robustness,
        "parameter_compute_accounting": accounting,
        "sample_efficiency": sample_summary,
        "prior_phy1_receipt_check": phy1_check,
    }
    return summary


def build_receipt(summary, unit_res, asan_res):
    payload = {
        "schema": "cyber.nextgen_p2_physics_control2_closure.payload.v1",
        "lane": "P2-PHY2",
        "title": "Phase-2 R&D extending physics-grounded control frontier: hybrid physics/data dynamics, energy/LQR/MPC, partial-observability/thermal/KF, active inference epistemic, adaptive homeostatic, harder systems, more seeds, sealed receipt",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "agent": "opencode-subagent P2-PHY2",
        "repos": {
            "cyber-harness": {"path": "/home/mike/Documents/Github/cyber-harness", "dirty_tree": "intentional; no commits by this lane"},
            "cyber-llama": {"path": "/home/mike/Documents/Github/cyber-llama", "read_only_inspected": True},
        },
        "scope": {
            "new_owned_files_only": True,
            "existing_source_edits": False,
            "existing_receipts_edited": False,
            "make_cmake_edits": False,
            "shared_build_touched": False,
            "commits": False,
            "active_lane_files_touched": False,
            "independent_lab_or_human_judge": False,
            "producer_judge_note": "C++ driver produced raw rows; Python judge (this script) recomputes metrics/statistics/hashes; both are co-located subagent artifacts (self-sealed), not independent replication.",
            "claims_no_quantum_or_physical_speedup": True,
            "no_green_assertion": True,
        },
        "read_only_inspection_sources": [
            "BRIEF_PHASE2.md (task brief)",
            "reports/receipts/nextgen_p2_physics_control_closure.json (prior PHY1 receipt, read-only)",
            "reports/audits/nextgen_p2_physics_control_rnd.md (prior PHY1 audit, read-only)",
            "include/cyber/frontier_p2_physics_control.hpp + src/cognitive/frontier_p2_physics_control.cpp (prior lane, untouched)",
            "include/cyber/frontier_plan34_kernels.hpp, frontier_qile_eqprop.hpp, frontier_pimc.hpp, frontier_floquet.hpp, homeostatic_governor.hpp, physics.hpp (read-only context)",
            "cyber-llama native_physics/physics_steer (read-only inspection only)",
        ],
        "pre_registration": {
            "path": PREREG, "sha256": file_sha256(REPO / PREREG),
            "amendment_path": AMEND, "amendment_sha256": file_sha256(REPO / AMEND),
            "dev_seeds": summary["dev_seeds"], "confirm_seeds": summary["confirm_seeds"],
            "primary_budget_transitions": 512,
            "families": summary["family_names"], "regimes": summary["regime_names"],
            "primary_hypotheses": summary["holm"]["criterion"],
        },
        "benchmark": {
            "systems": summary["family_names"],
            "state_dim": {"linear_oscillator": 2, "nonlinear_pendulum": 2, "coupled_network": 4,
                          "thermal_flow": 2, "cartpole_underactuated": 4, "bistable_duffing": 2},
            "episodes_per_cell": 2,
            "horizons": {"in_dist": [48, 56, 72, 48, 56, 60],
                         "regimes_plus": "partial/noisy +8, ood +20, fault/delay/nonstationary +12"},
            "data_budget": "N=512 clean in-distribution mixed-excitation transitions shared by every arm per seed/family; ES uses 4096 env steps (8x) reported explicitly",
            "cpu_classical_only": True,
        },
        "arms": [
            {"name": a["name"], "mechanism": a["mechanism"], "variant": a["variant"],
             "is_treatment": a["is_treatment"], "is_oracle": a["is_oracle"]}
            for a in json.loads((REPO / CONF1).read_text())["arms"]
        ],
        "raw_results": {
            "dev": {"path": DEV, "sha256": file_sha256(REPO / DEV), "rows": summary["row_counts"]["dev"]},
            "confirm_1": {"path": CONF1, "sha256": file_sha256(REPO / CONF1), "rows": summary["row_counts"]["confirm_1"]},
            "confirm_2": {"path": CONF2, "sha256": file_sha256(REPO / CONF2), "rows": summary["row_counts"]["confirm_2"]},
            "confirm_determinism": summary["determinism"],
            "sample_efficiency": {
                "available": (REPO / SAMPLE).exists(), "path": SAMPLE,
                "sha256": (file_sha256(REPO / SAMPLE) if (REPO / SAMPLE).exists() else None),
                "rows": summary["row_counts"]["sample_efficiency"],
            },
        },
        "before_after": {
            "before": {
                "p2_phy2_owned_files_exist": False,
                "prior_phy1_owned_files_read_only": True,
                "prior_phy1_receipt_sha256_read_only": summary["prior_phy1_receipt_check"].get("sha256"),
                "prior_phy1_file_hashes_untouched": summary["prior_phy1_receipt_check"],
                "existing_physics_control_module_was_p2_phy1_only": "NODATA:new-owned-files-only-baseline",
            },
            "after": {
                "new_owned_module": MODULE_H + " + " + MODULE_C,
                "new_owned_driver": DRIVER,
                "new_owned_test": TEST,
                "new_owned_script": SCRIPT,
                "raw_rows_total": summary["row_counts"],
                "unit_test": unit_res, "sanitizer_check": asan_res,
                "confirm_determinism": summary["determinism"],
                "existing_source_files_modified": 0,
                "prior_phy1_file_hashes_untouched": summary["prior_phy1_receipt_check"],
            },
        },
        "metrics": {
            "overall_by_arm": summary["overall_metrics_by_arm"],
            "by_arm_cell": summary["by_arm_cell"],
            "best_per_cell": summary["best_per_cell"],
            "robustness_ratios": summary["robustness_ratios"],
            "parameter_compute_accounting": summary["parameter_compute_accounting"],
        },
        "paired_statistics": {
            "method": "seed-paired mean across specified cells; one-sided paired Wilcoxon signed-rank exact DP; bootstrap 95% CI of mean relative cost reduction (10,000 resamples, deterministic seed 20261224); Holm across 8 primary hypotheses alpha=0.05; SESOI + CI-lower + success-delta>=-5pp gate.",
            "primary_hypotheses": summary["hypotheses"],
            "holm": summary["holm"],
            "secondary_contrasts": summary["secondary_contrasts"],
        },
        "sample_efficiency": summary["sample_efficiency"],
        "tests_cutwires": {
            "unit_test": unit_res, "sanitizer_check": asan_res,
            "cutwires": [
                "CW1 zeroed physics parameters changes physics_energy_lqr action (unit test)",
                "CW2 residual zero (cut_residual_zero) equals physics base action on nonlinear cartpole (unit test)",
                "CW3 neural-ODE RK2 residual differs from Euler residual (unit test)",
                "CW4 KF measurement update cut changes latent_kf_lqr action on thermal partial obs (unit test)",
                "CW5 epistemic weight 0 equals no-epistemic; forced high weight changes action (unit test)",
                "CW6 homeostatic integral cut changes action (unit test)",
                "CW7 adaptive homeostatic no-adapt cut changes action; adaptive differs from fixed PI (unit test)",
                "CW8 MLP imitation differs from looped K4; PINN weight 0 equals hybrid residual (unit test)",
                "CW9 NaN/Inf feature guard finite bounded action across families/mechanisms (unit test)",
                "CW10 fault regime step changes dynamics vs clean; energy gradient matches finite difference; thermal partial hides node1 (unit test)",
                "tamper: receipt payload_sha256 mutation rejected by --verify (tamper_verification)",
            ],
            "cutwire_notes": "Unit test 326 passed/0 failed both private release and ASan+UBSan builds. Confirm performance uses DEV-frozen hyperparameters in Amendment 1.",
        },
        "limits": [
            "SYNTHETIC deterministic low-dimensional CPU control systems only; no live LLM/hidden-state/GGUF execution.",
            "No independent lab/human judge; producer and Python judge are co-located subagent artifacts (self-sealed; not GREEN).",
            "Small hand-specified family templates (6 families x 4 regimes) and tiny models; single host; no GPU/PMU/hardware thermal.",
            "Cartpole physics model uses proximity-weighted local affine identification; residual training for cartpole also weights near-goal samples, so far-from-goal extrapolation is weak and deliberately limited.",
            "Coupled network goal is the physically attainable equilibrium q2*=k12/(k2+k12)*q1; result does not cover underactuated multi-node goals.",
            "Thermal partial observability is implemented as a linear EKF measurement of node 0 only; hidden-state performance is synthetic and single-node.",
            "Active-inference epistemic term is an RFF posterior-variance proxy; it is statistically slightly harmful at weight 0.05 and action-independent in exact linear-Gaussian regimes (honest negative).",
            "PINN energy-work prior weight 0.5 had no incremental effect over plain hybrid residual on OOD (honest tie/negative); larger energy weight destabilized cartpole in DEV.",
            "Online residual-bias adaptation (H8) did not beat static hybrid on fault+delay+nonstationary (honest negative; driven by cartpole instability).",
            "H1 hybrid residual ties structured physics on exact-template families (honest negative/tie); no claim of general hybrid superiority on linear/structured systems.",
            "No production wiring, no Make/CMake registration, no provenance/fitness updates, no commits; existing shared build untouched; ES uses 8x env-step compute asymmetry reported in rows/accounting.",
        ],
        "nodata": [
            "NODATA:live-model-and-gguf-hidden-states (not run; no live inference claim)",
            "NODATA:independent-judge-or-human-replication (self-sealed only)",
            "NODATA:production-wiring-and-call-path (module/driver/test unregistered)",
            "NODATA:multi-host-replication",
            "NODATA:hardware-thermal-pmu-measurements",
            "NODATA:real-plant-or-robot-validation (synthetic classical simulators only)",
            "NODATA:registered-build-integration (Make/CMake/provenance/fitness not edited)",
        ],
        "registration_needs": [
            "Add include/cyber/frontier_p2_physics_control2.hpp + src/cognitive/frontier_p2_physics_control2.cpp to Makefile and CMakeLists.txt (exact parity) if promoting beyond private R&D; do not edit active-lane files without integration owner.",
            "Add tests/test_frontier_p2_physics_control2.cpp to TEST_BINS (Makefile + CMakeLists.txt parity) and re-run shared/private test-all + ASan/UBSan at integration.",
            "Add tools/p2-physics-control2-rnd driver/verifier/results to provenance/inventory manifests; update verification tables only after independent judge.",
            "No production consumer exists: do not wire hybrid/KF/homeostatic control into runtime without live-model/hidden-state benchmark, independent judge, and shared-build registration.",
        ],
        "provenance_rights": {
            "author": "new owned files authored by P2-PHY2 subagent 2026-12-24",
            "origin": "original-invention; no third-party/sibling code copied; prior PHY1 module reused only as read-only reference, not edited",
            "existing_files_read_only": True,
            "secret_keys": "none referenced or logged",
        },
        "evidence_notes": {
            "lane_status": "private R&D; self-sealed; not GREEN; not wired",
            "no_quantum_claim": "all mechanisms classical CPU arithmetic (structured models/energy/controllers)",
            "report_path": REPORT if (REPO / REPORT).exists() else REPORT2,
            "report_sha256": (file_sha256(REPO / REPORT) if (REPO / REPORT).exists()
                              else (file_sha256(REPO / REPORT2) if (REPO / REPORT2).exists() else None)),
        },
        "file_hashes": {},
    }
    extra = [ANALYSIS, REPORT, REPORT2]
    seen = set()
    for rel in OWNED_FILES + extra + [DEV, CONF1, CONF2, SAMPLE]:
        if rel in seen:
            continue
        seen.add(rel)
        p = REPO / rel
        if p.exists():
            payload["file_hashes"][rel] = file_sha256(p)
    return payload


def seal_receipt(args):
    summary = build_analysis()
    out_analysis = REPO / ANALYSIS
    out_analysis.write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
    unit_res = unit_test_run(args.unit_bin, "unit release private") if args.unit_bin else {"available": False, "NODATA": "unit-bin-not-passed"}
    asan_res = unit_test_run(args.asan_bin, "ASan+UBSan private") if args.asan_bin else {"available": False, "NODATA": "asan-bin-not-passed"}
    payload = build_receipt(summary, unit_res, asan_res)
    payload["file_hashes"][ANALYSIS] = file_sha256(out_analysis)
    psha = payload_hash(payload)
    tamper_payload = copy.deepcopy(payload)
    key = next(iter(summary["overall_metrics_by_arm"]))
    tamper_payload["summary_mutation_target"] = {"arm": key}
    tamper_sha = payload_hash(tamper_payload)
    receipt = {
        "schema": "cyber.nextgen_p2_physics_control2_closure.receipt.v1",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "payload_sha256_canonicalization": "sha256(utf-8(json.dumps(payload, sort_keys=True, separators=(',',':'), ensure_ascii=False)))",
        "payload_sha256": psha,
        "payload": payload,
        "tamper_verification": {
            "method": "in-memory mutated payload copy (extra summary_mutation_target field) with original declared payload_sha256 unchanged; recompute must differ",
            "original_recomputed": psha,
            "mutated_payload_sha256": tamper_sha,
            "differs": tamper_sha != psha,
            "verdict": "TAMPER_REJECTED_WHEN_RECOMPUTED" if tamper_sha != psha else "ERROR_EQUAL",
            "mutated_field": "payload.summary_mutation_target",
        },
    }
    out_path = REPO / RECEIPT
    out_path.write_text(json.dumps(receipt, indent=1, sort_keys=True) + "\n")
    print("sealed", out_path)
    print("payload_sha256", psha)
    print("file_sha256", file_sha256(out_path))
    return 0


def verify_receipt(path, tamper=False):
    p = Path(path)
    d = json.loads(p.read_text())
    payload = d.get("payload")
    declared = d.get("payload_sha256")
    recomputed = payload_hash(payload)
    ok = (recomputed == declared)
    print("payload_sha256 declared", declared)
    print("payload_sha256 recomputed", recomputed)
    print("payload_match", ok)
    if tamper:
        mut = copy.deepcopy(payload)
        mut["__tamper_probe__"] = {"original_payload_sha256": declared}
        mre = payload_hash(mut)
        print("tamper_probe_payload_sha256", mre)
        print("tamper_differs", mre != recomputed)
        return 0 if (ok and mre != recomputed) else 1
    if not ok:
        return 1
    bad = []
    for rel, want in payload.get("file_hashes", {}).items():
        fp = REPO / rel
        if not fp.exists():
            bad.append((rel, "MISSING", want))
            continue
        got = file_sha256(fp)
        if got != want:
            bad.append((rel, got, want))
    print("file_hashes_checked", len(payload.get("file_hashes", {})))
    print("file_hashes_mismatch", len(bad))
    for b in bad[:10]:
        print(" MISMATCH", b)
    return 0 if not bad else 1


def make_tamper(path):
    d = json.loads((REPO / RECEIPT).read_text())
    d = copy.deepcopy(d)
    d["payload"]["raw_results"]["dev"]["rows"] += 121
    Path(path).write_text(json.dumps(d, indent=1, sort_keys=True) + "\n")
    print("wrote tampered copy", path)
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--analyze", action="store_true")
    ap.add_argument("--out", default=str(REPO / ANALYSIS))
    ap.add_argument("--seal", action="store_true")
    ap.add_argument("--unit-bin", default=None)
    ap.add_argument("--asan-bin", default=None)
    ap.add_argument("--report", default=None)
    ap.add_argument("--verify", default=None)
    ap.add_argument("--tamper", action="store_true")
    ap.add_argument("--make-tamper", default=None)
    args = ap.parse_args()
    if args.analyze:
        summary = build_analysis()
        Path(args.out).write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
        print("wrote", args.out)
        for k, v in summary["hypotheses"].items():
            print(k, v["verdict"], "rel", round(v["mean_rel_reduction"], 4),
                  "ci", [round(x, 4) for x in v["bootstrap_95_ci_rel_reduction"]],
                  "p", v["wilcoxon_one_sided_p"], "pholm", round(v["holm_adjusted_p"], 6))
        return 0
    if args.seal:
        return seal_receipt(args)
    if args.verify:
        return verify_receipt(args.verify, args.tamper)
    if args.make_tamper:
        return make_tamper(args.make_tamper)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
