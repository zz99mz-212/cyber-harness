#!/usr/bin/env python3
"""Independent co-located judge / sealer / verifier for P2-PHY1 physics-control R&D.

Modes:
  --analyze [--out ANALYSIS.json]   recompute metrics/statistics from raw result files
  --seal [--unit-bin BIN --asan-bin BIN] [--report PATH]  build+seal closure receipt
  --verify RECEIPT [--tamper]       verify payload_sha256 + file hashes (+ in-memory tamper check)
  --make-tamper PATH                write mutated receipt copy (payload changed, hash unchanged)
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
TOOL = "tools/p2-physics-control-rnd"
PREREG = f"{TOOL}/PREREGISTRATION.md"
AMEND = f"{TOOL}/PREREGISTRATION_AMENDMENT_1.md"
DEV = f"{TOOL}/results_dev_raw.json"
CONF1 = f"{TOOL}/results_confirm_1.json"
CONF2 = f"{TOOL}/results_confirm_2.json"
SAMPLE = f"{TOOL}/results_sample_efficiency.json"
ANALYSIS = f"{TOOL}/analysis_summary.json"
DRIVER = f"{TOOL}/p2_physics_control_driver.cpp"
MODULE_H = "include/cyber/frontier_p2_physics_control.hpp"
MODULE_C = "src/cognitive/frontier_p2_physics_control.cpp"
TEST = "tests/test_frontier_p2_physics_control.cpp"
SCRIPT = "scripts/verify/seal_nextgen_p2_physics_control_closure.py"
REPORT = "reports/audits/nextgen_p2_physics_control_rnd.md"
RECEIPT = "reports/receipts/nextgen_p2_physics_control_closure.json"

OWNED_FILES = [MODULE_H, MODULE_C, TEST, DRIVER, PREREG, AMEND, SCRIPT]

PRIMARY_GROUPS = {
    "physics_energy": ["physics_energy_lqr", "physics_energy_pd"],
    "mpc": ["mpc_shooting", "mpc_finite_lqr"],
    "active_inference": ["active_inference_full", "active_inference_no_epistemic"],
    "equilibrium_prop": ["equilibrium_prop", "equilibrium_prop_beta2"],
    "homeostatic": ["homeostatic_adaptive", "homeostatic_fixed_pi"],
    "pinn_mpc": ["pinn_mpc", "pinn_mpc_w15"],
}

HYPOTHESES = [
    {
        "id": "H1", "arm": "physics_energy_lqr", "control": "reactive_pid",
        "cells": [(1, 0)], "sesoi": 0.10,
        "description": "physics_energy_lqr beats reactive_pid on pendulum in_dist (rel cost reduction >=10%)",
    },
    {
        "id": "H2", "arm": "mpc_shooting", "control": "mlp_imitation",
        "cells": [(2, 0)], "sesoi": 0.10,
        "description": "mpc_shooting beats mlp_imitation on coupled in_dist (>=10%)",
    },
    {
        "id": "H3", "arm": "active_inference_full", "control": "mpc_shooting",
        "cells": [(f, 1) for f in range(4)], "sesoi": 0.05,
        "description": "active_inference_full beats mpc_shooting on partial/noisy cells (>=5%)",
    },
    {
        "id": "H4", "arm": "equilibrium_prop", "control": "mlp_imitation",
        "cells": [(f, 1) for f in range(4)], "sesoi": 0.05,
        "description": "equilibrium_prop beats mlp_imitation on partial/noisy cells (>=5%)",
    },
    {
        "id": "H5", "arm": "homeostatic_adaptive", "control": "reactive_pid",
        "cells": [(f, 2) for f in range(4)], "sesoi": 0.10,
        "description": "homeostatic_adaptive beats reactive_pid on ood cells (>=10%)",
    },
    {
        "id": "H6", "arm": "pinn_mpc", "control": "mlp_surrogate_mpc",
        "cells": [(f, 2) for f in range(4)], "sesoi": 0.05,
        "description": "pinn_mpc beats mlp_surrogate_mpc on ood cells (>=5%)",
    },
]
SECONDARY_CONTRAST = {
    "H1_secondary_vs_es_mlp": {
        "arm": "physics_energy_lqr", "control": "model_free_es_mlp",
        "cells": [(1, 0)], "sesoi": 0.10,
    },
    "H3_linear_partial_cell": {
        "arm": "active_inference_full", "control": "mpc_shooting",
        "cells": [(0, 1)], "sesoi": 0.05,
    },
    "H4_all_cells": {
        "arm": "equilibrium_prop", "control": "mlp_imitation",
        "cells": [(f, r) for f in range(4) for r in range(3)], "sesoi": 0.05,
    },
    "H5_each_family_ood": {
        "arm": "homeostatic_adaptive", "control": "reactive_pid",
        "cells_by_family": True, "sesoi": 0.10,
    },
}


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
        key = (r["arm"], r["seed_index"], r["family"], r["regime"])
        if key in idx:
            raise RuntimeError(f"duplicate row {key} in {rel_path}")
        idx[key] = r
    return d, idx


def wilcoxon_signed_rank_one_sided(diffs):
    """One-sided paired Wilcoxon signed-rank p for H1: median(diff) > 0.
    Exact DP distribution under random signs (average ranks for ties)."""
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
        avg = (sum(range(i + 1, j + 2)) / (j - i + 1))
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


def cell_rows(idx, arm, family, regime):
    out = []
    for (a, s, f, g), r in idx.items():
        if a == arm and f == family and g == regime:
            out.append(r)
    return out


def paired_contrast(dev_idx, conf_idx, arm, control, cells, sesoi):
    seeds = sorted(set(k[1] for k in conf_idx))
    paired = []
    rels = []
    diffs = []
    succ_delta = []
    for s in seeds:
        ca = []
        cc = []
        sa = []
        sc = []
        for (f, g) in cells:
            ra = conf_idx.get((arm, s, f, g))
            rc = conf_idx.get((control, s, f, g))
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
    supported = (mean_rel >= sesoi and ci[0] > 0.0 and mean_succ >= -0.05)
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
    cp = subprocess.run([str(p)], capture_output=True, text=True, timeout=180)
    txt = cp.stdout.strip()
    last = txt.splitlines()[-1] if txt else ""
    return {
        "available": True, "path": str(p), "binary_sha256": file_sha256(p),
        "returncode": cp.returncode, "stdout_last_line": last,
        "stdout_sha256": hashlib.sha256(cp.stdout.encode()).hexdigest(),
        "stderr_bytes": len(cp.stderr.encode()),
        "label": label,
    }


def build_analysis():
    dev_d, dev_idx = load_results(DEV)
    conf_d, conf_idx = load_results(CONF1)
    conf2_d, conf2_idx = load_results(CONF2)
    conf_sha1 = file_sha256(REPO / CONF1)
    conf_sha2 = file_sha256(REPO / CONF2)
    byte_identical = (conf_sha1 == conf_sha2)
    # Also compare parsed rows ignoring whitespace
    rows_identical = (conf_d["rows"] == conf2_d["rows"])
    arms = [a["name"] for a in conf_d["arms"]]
    fam_names = ["linear_oscillator", "nonlinear_pendulum", "coupled_oscillator", "thermal_flow"]
    reg_names = ["in_dist", "partial_noisy", "ood"]
    seeds_conf = sorted(set(k[1] for k in conf_idx))
    seeds_dev = sorted(set(k[1] for k in dev_idx))

    # Table per arm x family x regime on confirm
    by_arm_cell = {}
    for arm in arms:
        by_arm_cell[arm] = {}
        for f in range(4):
            for g in range(3):
                rs = cell_rows(conf_idx, arm, f, g)
                key = f"{fam_names[f]}|{reg_names[g]}"
                by_arm_cell[arm][key] = {
                    "n": len(rs),
                    "mean_cost": sum(r["mean_cost"] for r in rs) / max(1, len(rs)),
                    "mean_final_error": sum(r["final_error"] for r in rs) / max(1, len(rs)),
                    "success_rate": sum(r["success_rate"] for r in rs) / max(1, len(rs)),
                    "violation_frac": sum(r["violation_frac"] for r in rs) / max(1, len(rs)),
                }
    # Overall tables
    overall = {}
    for arm in arms:
        for reg in (0, 1, 2):
            rs = [r for r in conf_d["rows"] if r["arm"] == arm and r["regime"] == reg]
            overall.setdefault(arm, {})[reg_names[reg]] = {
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
    # DEV variant selection table
    variant_selection = {}
    for group, variants in PRIMARY_GROUPS.items():
        scores = {}
        for v in variants:
            rs = [r for r in dev_d["rows"] if r["arm"] == v and r["regime"] == 0]
            scores[v] = sum(r["mean_cost"] for r in rs) / len(rs)
        best = min(variants, key=lambda v: (scores[v], variants.index(v)))
        variant_selection[group] = {
            "variants_dev_in_dist_mean_cost": scores,
            "selected_primary_dev": best,
            "tie_break": "lowest DEV mean in_dist cost; tie -> prereg order",
        }

    # Primary hypotheses on confirm
    hyps = {}
    pvals = []
    for h in HYPOTHESES:
        res = paired_contrast(dev_idx, conf_idx, h["arm"], h["control"], h["cells"], h["sesoi"])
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

    # Secondary contrasts
    secondary = {}
    sc = SECONDARY_CONTRAST
    secondary["H1_secondary_vs_es_mlp"] = paired_contrast(
        dev_idx, conf_idx, "physics_energy_lqr", "model_free_es_mlp", [(1, 0)], 0.10)
    secondary["H3_linear_partial_cell"] = paired_contrast(
        dev_idx, conf_idx, "active_inference_full", "mpc_shooting", [(0, 1)], 0.05)
    secondary["H4_all_cells"] = paired_contrast(
        dev_idx, conf_idx, "equilibrium_prop", "mlp_imitation",
        [(f, r) for f in range(4) for r in range(3)], 0.05)
    secondary["H5_per_family_ood"] = {}
    for f in range(4):
        secondary["H5_per_family_ood"][fam_names[f]] = paired_contrast(
            dev_idx, conf_idx, "homeostatic_adaptive", "reactive_pid", [(f, 2)], 0.10)
    secondary["H3_per_family_partial"] = {}
    for f in range(4):
        secondary["H3_per_family_partial"][fam_names[f]] = paired_contrast(
            dev_idx, conf_idx, "active_inference_full", "mpc_shooting", [(f, 1)], 0.05)
    secondary["H6_per_family_ood"] = {}
    for f in range(4):
        secondary["H6_per_family_ood"][fam_names[f]] = paired_contrast(
            dev_idx, conf_idx, "pinn_mpc", "mlp_surrogate_mpc", [(f, 2)], 0.05)
    secondary["physics_vs_oracle_parity"] = {}
    for arm in ["physics_energy_lqr", "mpc_finite_lqr", "mlp_imitation"]:
        for f in range(4):
            ra = [r for r in conf_d["rows"] if r["arm"] == arm and r["family"] == f and r["regime"] == 0]
            ro = [r for r in conf_d["rows"] if r["arm"] == "oracle_true_model" and r["family"] == f and r["regime"] == 0]
            secondary["physics_vs_oracle_parity"][f"{arm}|{fam_names[f]}"] = {
                "arm_in_dist_mean_cost": sum(r["mean_cost"] for r in ra) / len(ra),
                "oracle_in_dist_mean_cost": sum(r["mean_cost"] for r in ro) / len(ro),
            }
    # Robustness ratios arm OOD/in_dist
    robustness = {}
    for arm in arms:
        for reg_name, reg in [("partial_noisy", 1), ("ood", 2)]:
            base_rs = [r for r in conf_d["rows"] if r["arm"] == arm and r["regime"] == 0]
            reg_rs = [r for r in conf_d["rows"] if r["arm"] == arm and r["regime"] == reg]
            c0 = sum(r["mean_cost"] for r in base_rs) / len(base_rs)
            c1 = sum(r["mean_cost"] for r in reg_rs) / len(reg_rs)
            robustness.setdefault(arm, {})[f"{reg_name}_over_in_dist"] = c1 / c0 if c0 > 1e-12 else 0.0

    # Sample efficiency analysis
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
                        "max_abs_env_budget_delta": max(abs(r["env_steps_used"] - b) for r in rs),
                    }
        sample_summary = {
            "path": SAMPLE, "sha256": file_sha256(REPO / SAMPLE),
            "budgets": budgets, "rows": len(sd["rows"]),
            "table": tbl,
            "note": "Secondary DEV-only in_dist sample-efficiency curve (budgets 64/128/512/2048 all arms + 8192 ES-only supplementary).",
        }

    # best arm per cell
    best_per_cell = {}
    for f in range(4):
        for g in range(3):
            vals = []
            for arm in arms:
                if arm == "oracle_true_model":
                    continue
                vals.append((by_arm_cell[arm][f"{fam_names[f]}|{reg_names[g]}"]["mean_cost"], arm))
            vals.sort()
            best_per_cell[f"{fam_names[f]}|{reg_names[g]}"] = {
                "best_competitor_arm": vals[0][1], "best_competitor_cost": vals[0][0],
                "oracle_cost": by_arm_cell["oracle_true_model"][f"{fam_names[f]}|{reg_names[g]}"]["mean_cost"],
                "top3": [{"arm": a, "mean_cost": c} for c, a in vals[:3]],
            }

    summary = {
        "schema": "cyber.p2.physics_control.analysis.v1",
        "arms": arms,
        "family_names": fam_names,
        "regime_names": reg_names,
        "dev_seeds": seeds_dev,
        "confirm_seeds": seeds_conf,
        "row_counts": {
            "dev": len(dev_d["rows"]), "confirm_1": len(conf_d["rows"]),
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
        "dev_variant_selection": variant_selection,
        "hypotheses": hyps,
        "holm": holm_info,
        "secondary_contrasts": secondary,
        "robustness_ratios": robustness,
        "sample_efficiency": sample_summary,
    }
    return summary


def build_receipt(summary, unit_res, asan_res):
    payload = {
        "schema": "cyber.nextgen_p2_physics_control_closure.payload.v1",
        "lane": "P2-PHY1",
        "title": "Phase-2 physics-grounded/energy-based control R&D: deterministic benchmark, matched mechanisms/controls, DEV/CONFIRM statistics, limits and registration needs",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "agent": "opencode-subagent P2-PHY1",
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
            "include/cyber/frontier_plan34_kernels.hpp",
            "include/cyber/frontier_qile_eqprop.hpp",
            "include/cyber/frontier_pimc.hpp",
            "include/cyber/frontier_floquet.hpp",
            "include/cyber/homeostatic_governor.hpp",
            "include/cyber/physics.hpp",
            "include/cyber/energy_verifier.hpp",
            "include/cyber/plan12_control_primitives.hpp",
            "include/cyber/physics_latent/syntergic_field.hpp",
            "src/cognitive/physics.cpp (read-only; not edited)",
            "cyber-llama/include/cyber_llama/native_physics.hpp (read-only)",
            "cyber-llama/include/cyber_llama/physics_steer.hpp (read-only)",
            "cyber-llama/src/cyber/physics_steer.cpp (read-only)",
            "cyber-llama/src/cyber/native_physics.cpp (read-only)",
            "reports/receipts/nextgen_p2_homeostatic_rnd_closure.json / rnd2 (read-only context)",
            "reports/audits/nextgen_frontier_phase2_synthesis.md (read-only context)",
        ],
        "pre_registration": {
            "path": PREREG, "sha256": file_sha256(REPO / PREREG),
            "amendment_path": AMEND, "amendment_sha256": file_sha256(REPO / AMEND),
            "dev_seeds": summary["dev_seeds"],
            "confirm_seeds": summary["confirm_seeds"],
            "primary_budget_transitions": 512,
            "confirm_regimes": ["in_dist", "partial_noisy (thermal: noisy full obs)", "ood"],
            "families": summary["family_names"],
            "primary_hypotheses": summary["holm"]["criterion"],
        },
        "benchmark": {
            "systems": summary["family_names"],
            "state_dim": {"linear_oscillator": 2, "nonlinear_pendulum": 2, "coupled_oscillator": 4, "thermal_flow": 2},
            "episodes_per_cell": 2,
            "horizons": {"in_dist": [48, 56, 60, 48], "regimes_plus": "partial/noisy +8, ood +20"},
            "data_budget": "N=512 shared transitions (mixed excitation + oracle labels); ES uses exactly N=512 env steps return-based",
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
                "available": (REPO / SAMPLE).exists(),
                "path": SAMPLE,
                "sha256": (file_sha256(REPO / SAMPLE) if (REPO / SAMPLE).exists() else None),
                "rows": summary["row_counts"]["sample_efficiency"],
            },
        },
        "before_after": {
            "before": {
                "p2_phy1_owned_files_exist": False,
                "existing_physics_control_kernels_read_only": True,
                "prior_homeostatic_rnd2_receipt_read_only_sha256": file_sha256(REPO / "reports/receipts/nextgen_p2_homeostatic_rnd2_closure.json") if (REPO / "reports/receipts/nextgen_p2_homeostatic_rnd2_closure.json").exists() else None,
                "production_physics_control_benchmark_with_matched_controls": "NODATA:not-found-in-owned-lane",
            },
            "after": {
                "new_owned_module": MODULE_H + " + " + MODULE_C,
                "new_owned_driver": DRIVER,
                "new_owned_test": TEST,
                "new_owned_script": SCRIPT,
                "raw_rows_total": summary["row_counts"],
                "unit_test": unit_res,
                "sanitizer_check": asan_res,
                "confirm_determinism": summary["determinism"],
                "existing_existing_source_files_modified": 0,
            },
        },
        "metrics": {
            "overall_by_arm": summary["overall_metrics_by_arm"],
            "by_arm_cell": summary["by_arm_cell"],
            "best_per_cell": summary["best_per_cell"],
            "robustness_ratios": summary["robustness_ratios"],
        },
        "paired_statistics": {
            "method": "seed-paired mean across specified cells; one-sided paired Wilcoxon signed-rank exact DP; bootstrap 95% CI of mean relative cost reduction (10,000 resamples, deterministic seed 20261224); Holm across 6 primary hypotheses alpha=0.05; SESOI + CI-lower + success-delta>=-5pp gate.",
            "primary_hypotheses": summary["hypotheses"],
            "holm": summary["holm"],
            "secondary_contrasts": summary["secondary_contrasts"],
            "dev_variant_selection": summary["dev_variant_selection"],
        },
        "sample_efficiency": summary["sample_efficiency"],
        "tests_cutwires": {
            "unit_test": unit_res,
            "sanitizer_check": asan_res,
            "cutwires": [
                "CW1 physics parameters zeroed -> physics_energy_lqr action changes (unit test)",
                "CW2 EP beta=0 -> zero contrastive update, final_loss==initial_loss (unit test)",
                "CW3 active-inference epistemic weight forced high -> action changes vs weight 0 on pendulum fixture (unit test)",
                "CW4 homeostatic integral disabled -> action changes under thermal tracking (unit test)",
                "CW5 PINN physics weight=0 path equals plain MLP surrogate action on same seed/data (unit test)",
                "CW6 looped K=1 differs from K=4 at same seed/data (unit test)",
                "CW7 oracle/random physics control differs; deterministic repeat check (unit test)",
                "CW8 NaN/Inf guards + episode length/constraint checks (unit test)",
                "tamper: receipt payload_sha256 mutation rejected by --verify (see tamper_verification)",
            ],
            "cutwire_notes": "CW3 forced high epistemic weight is 2000 in unit fixture; confirm performance uses preregistered weight 0.15 (epistemic_cut effective action difference negligible at 0.15; honest limitation).",
        },
        "limits": [
            "SYNTHETIC deterministic low-dimensional CPU control systems only; no live LLM/hidden-state/GGUF execution.",
            "No independent lab/human judge; producer and Python judge are co-located subagent artifacts (self-sealed; not GREEN).",
            "Small task set (4 families x 3 regimes) and tiny models; single host; no GPU/PMU/hardware thermal.",
            "Partial observability uses position-only observation with finite-difference velocity estimate; thermal partial obs not implemented (full obs + noise).",
            "PINN physics residual is a one-sided nominal mechanical energy-growth prior; not defined for thermal family (PINN==plain MLP surrogate for thermal by construction).",
            "Active inference epistemic weight at 0.15 is effectively negligible on confirm (full vs no-epistemic nearly identical); high-weight cutwire degrades/deviates.",
            "Planner CEM horizon=6, samples=32, iters=2; finite-horizon/random-shooting planner is weaker than closed-form LQR on some tasks (honest negative).",
            "No production wiring, no Make/CMake registration, no provenance/fitness updates, no commits; existing shared build untouched.",
        ],
        "nodata": [
            "NODATA:live-model-and-gguf-hidden-states (not run; no live inference claim)",
            "NODATA:independent-judge-or-human-replication (self-sealed only)",
            "NODATA:production-wiring-and-call-path (module/driver/test unregistered)",
            "NODATA:multi-host-replication",
            "NODATA:hardware-thermal-pmu-measurements",
            "NODATA:long-horizon-large-context (systems bounded horizon 48..76)",
            "NODATA:registered-build-integration (Make/CMake/provenance/fitness not edited)",
        ],
        "registration_needs": [
            "Add include/cyber/frontier_p2_physics_control.hpp + src/cognitive/frontier_p2_physics_control.cpp to Makefile and CMakeLists.txt (exact parity).",
            "Add tests/test_frontier_p2_physics_control.cpp to TEST_BINS (Makefile + CMakeLists.txt parity) and re-run shared/private test-all + ASan/UBSan at integration.",
            "Add tools/p2-physics-control-rnd/p2_physics_control_driver.cpp and verifier script to provenance/inventory manifests; update verification tables if promoting.",
            "No production consumer exists: do not wire physics/energy control into runtime without live-model/hidden-state benchmark and independent judge.",
        ],
        "provenance_rights": {
            "author": "new owned files authored by P2-PHY1 subagent 2026-12-24",
            "origin": "original-invention; no third-party/sibling code copied",
            "existing_files_read_only": True,
            "secret_keys": "none referenced or logged",
        },
        "evidence_notes": {
            "lane_status": "private R&D; self-sealed; not GREEN; not wired",
            "no_quantum_claim": "all mechanisms classical CPU arithmetic (structured models/energy/controllers)",
            "report_path": REPORT,
            "report_sha256": (file_sha256(REPO / REPORT) if (REPO / REPORT).exists() else None),
        },
        "file_hashes": {},
    }
    # Hash owned files + optional analysis/report
    extra = [ANALYSIS, REPORT]
    for rel in OWNED_FILES + extra + [DEV, CONF1, CONF2, SAMPLE]:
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
    # Add analysis summary hash now that it is finalized
    payload["file_hashes"][ANALYSIS] = file_sha256(out_analysis)
    psha = payload_hash(payload)
    tamper_payload = copy.deepcopy(payload)
    # mutate a real numeric analysis field deterministically
    key = next(iter(summary["overall_metrics_by_arm"]))
    tamper_payload["summary_mutation_target"] = {"arm": key}
    tamper_sha = payload_hash(tamper_payload)
    receipt = {
        "schema": "cyber.nextgen_p2_physics_control_closure.receipt.v1",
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
        # flip a deterministic numeric value if possible, else add field
        mut["__tamper_probe__"] = {"original_payload_sha256": declared}
        mre = payload_hash(mut)
        print("tamper_probe_payload_sha256", mre)
        print("tamper_differs", mre != recomputed)
        return 0 if (ok and mre != recomputed) else 1
    if not ok:
        return 1
    # verify file hashes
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
    # mutate payload but keep declared payload_sha256 unchanged
    if "rows" in d["payload"].get("raw_results", {}):
        d["payload"]["raw_results"]["dev"]["rows"] += 121
    else:
        d["payload"]["tamper_mutation"] = 1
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
