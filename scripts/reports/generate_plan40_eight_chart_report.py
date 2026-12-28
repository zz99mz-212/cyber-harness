#!/usr/bin/env python3
"""
generate_plan40_eight_chart_report.py - Plan 40 8-chart layered SVG + 2x retina PNG report.

This is a NEW, non-destructive report pipeline that binds multiple ACTUAL sealed receipts
(no fabricated values, typed NODATA for absent measurements):
  * plan40_live_full_bench.json                  (672 rows, 96 tasks x 7 stages, payload seal)
  * archive/lmstudio_ab_v2_24task.jsonl          (144 rows, 2026-12-21 baseline, row seals)
  * ablation_ladder.jsonl                        (154 rows, legacy 22-task ladder, row seals)
  * cpu_kernels_bench.jsonl                      (GHRR/4-energy/syntergic kernels, row seals)
  * eval_v2_kernels.jsonl                        (plan40 E-V17..E-V23 + mutants, row seals)
  * cyber_llama_hpc_sweep.jsonl                  (GPU/CPU throughput + VRAM, row seals)
  * tier_a_libllama_bench.jsonl                  (native wilson/vRAM/settle, row seals)
  * daemon_rss.json                              (self-sealed RSS observation)
  * rx6600_vulkan_long_context_sweep.json        (self-sealed TTFT/VRAM sweep)
  * plan40_manifest_honoring_static.json         (trailing-sealed static plan gate checks)
  * wave12_plan_closure_recheck.json             (self-sealed independent recheck)

It writes ONLY new artifacts under reports/plan40_eight_chart/ and never edits source,
tests, Make/CMake, plans, docs or existing receipts. It never builds or runs a model.

Usage: python3 scripts/reports/generate_plan40_eight_chart_report.py [--no-png]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

REPO = Path(__file__).resolve().parents[2]
OUT_DIR = REPO / "reports/plan40_eight_chart"
SVG_DIR = OUT_DIR / "svg"
PNG_DIR = OUT_DIR / "png"
PNG_RENDERER = REPO / "scripts/reports/render_png_exports.py"

# ---------------------------------------------------------------------------
# shared constants / palette
# ---------------------------------------------------------------------------
W, H = 1400, 850
FOOTER_Y = 744
FONT = "DejaVu Sans, Arial, sans-serif"

C_TEXT = "#1f2933"
C_MUTED = "#5b6770"
C_GRID = "#e3e8ef"
C_ACCENT = "#1f5fa8"
C_CAND = "#1f77b4"
C_CTRL = "#d97706"
C_GOOD = "#2f855a"
C_BAD = "#c53030"
C_NODATA = "#9aa5b1"
C_NODATA_BG = "#eef1f5"
C_BAND = "#e8f5e9"
C_ZONE_RED = "#fde8e8"
C_ZERO = "#111111"

CHART_DEFS = [
    ("01", "baseline_vs_plan40_model_family_matrix",
     "Baseline vs Plan 40 Model x Family Matrix"),
    ("02", "six_stage_ablation_ladder", "6-Stage Ablation Ladder L0..L5"),
    ("03", "matched_controls_panel", "Matched Controls Panel C0..C3 + depth=0"),
    ("04", "four_energy_settling", "4-Energy Settling & Contraction Trajectories"),
    ("05", "recursive_depth_compute_pareto", "Recursive Depth vs Compute Pareto Front"),
    ("06", "ghrr_commutativity_ood", "GHRR 4x4 Non-Commutative vs Commutative & OOD"),
    ("07", "vulkan_roofline", "Vulkan cyber-llama RX 6600 vs CPU Roofline"),
    ("08", "cutwire_mutant_scorecard", "Cut-Wire & Mutant Catch Scorecard CW_40_01..18"),
]

SOURCE_PATHS = {
    "baseline_v2": "reports/receipts/archive/lmstudio_ab_v2_24task.jsonl",
    "plan40_full": "reports/receipts/plan40_live_full_bench.json",
    "ablation22": "reports/receipts/ablation_ladder.jsonl",
    "cpu_kernels": "reports/receipts/cpu_kernels_bench.jsonl",
    "eval_v2": "reports/receipts/eval_v2_kernels.jsonl",
    "hpc_sweep": "reports/receipts/cyber_llama_hpc_sweep.jsonl",
    "tier_a": "reports/receipts/tier_a_libllama_bench.jsonl",
    "daemon_rss": "reports/receipts/daemon_rss.json",
    "longctx": "reports/receipts/rx6600_vulkan_long_context_sweep.json",
    "manifest_static": "reports/receipts/plan40_manifest_honoring_static.json",
    "wave12_recheck": "reports/receipts/wave12_plan_closure_recheck.json",
}

# ---------------------------------------------------------------------------
# hashing / seal verification
# ---------------------------------------------------------------------------
def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    return sha256_bytes(p.read_bytes())


def canonical_json_bytes(obj, ensure_ascii=True) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=ensure_ascii).encode("ascii" if ensure_ascii else "utf-8")


def canonical_sha(obj, exclude=("payload_sha256",), ensure_ascii=True) -> str:
    clone = {k: v for k, v in obj.items() if k not in exclude}
    return sha256_bytes(canonical_json_bytes(clone, ensure_ascii=ensure_ascii))


def verify_jsonl_source(name: str):
    path = REPO / SOURCE_PATHS[name]
    raw = path.read_bytes()
    rows = []
    verified = 0
    bad = []
    for lineno, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        s = line.rstrip(b"\r")
        obj = json.loads(s.decode("utf-8"))
        claim = obj.get("receipt_sha256")
        if not claim:
            bad.append(f"line {lineno}: missing receipt_sha256")
            continue
        ok = False
        key = b',"receipt_sha256":"'
        idx = s.rfind(key)
        if idx != -1 and s.endswith(b'"}'):
            suffix = s[idx + len(key):-2].decode("ascii", "replace")
            if suffix == claim:
                body = s[:idx] + b"}"
                ok = sha256_bytes(body) == claim
        if not ok:
            # canonical fallback (sorted compact excluding receipt_sha256)
            clone = {k: v for k, v in obj.items() if k != "receipt_sha256"}
            for asc in (True, False):
                if sha256_bytes(canonical_json_bytes(clone, asc)) == claim:
                    ok = True
                    break
        if ok:
            verified += 1
        else:
            bad.append(f"line {lineno}: receipt_sha256 mismatch")
        rows.append(obj)
    # tamper probe on first row raw bytes
    probe_ok = False
    probe_desc = "mutate first-row body byte; trailing receipt_sha256 recompute must differ"
    raw_lines = [ln for ln in raw.splitlines() if ln.strip()]
    if raw_lines:
        s0 = raw_lines[0].rstrip(b"\r")
        idx = s0.rfind(b',"receipt_sha256":"')
        if idx != -1:
            body = s0[:idx] + b"}"
            claim0 = s0[idx + len(b',"receipt_sha256":"'):-2].decode()
            tampered = bytearray(body)
            # flip a printable byte in the body (not the final '}')
            changed = False
            for j in range(len(tampered) - 2, 0, -1):
                if 48 <= tampered[j] <= 57:
                    tampered[j] = ord("0") if tampered[j] != ord("0") else ord("1")
                    changed = True
                    break
            if not changed:
                tampered[1] = tampered[1] ^ 1
            probe_ok = sha256_bytes(bytes(tampered)) != claim0
    return {
        "path": SOURCE_PATHS[name],
        "kind": "jsonl",
        "bytes": len(raw),
        "file_sha256": sha256_bytes(raw),
        "rows": len(rows),
        "row_seals_verified": verified,
        "row_seals_bad": len(bad),
        "row_seal_errors": bad[:5],
        "seal_scheme": "per-row trailing receipt_sha256 (original-order body) with sorted-canonical fallback",
        "tamper_probe": {"description": probe_desc, "rejected": probe_ok},
        "data": rows,
    }


def verify_payload_json(name: str, exclude, ensure_ascii: bool, check_key: str, mutator):
    path = REPO / SOURCE_PATHS[name]
    raw = path.read_bytes()
    obj = json.loads(raw.decode("utf-8"))
    claimed = obj.get("payload_sha256")
    recomputed = canonical_sha(obj, exclude=exclude, ensure_ascii=ensure_ascii)
    seal_ok = claimed == recomputed
    seal_block = obj.get(check_key)
    if isinstance(seal_block, dict):
        if "payload_sha256_verified" in seal_block:
            declared_true = bool(seal_block.get("payload_sha256_verified"))
        else:
            declared_true = seal_block.get("field") == "payload_sha256"
        declared_tamper = bool(seal_block.get("tamper_rejected", seal_block.get("tamper_check") is not None))
    else:
        declared_true = False
        declared_tamper = False
    copy_obj = json.loads(json.dumps(obj))
    mutator(copy_obj)
    tampered_sha = canonical_sha(copy_obj, exclude=exclude, ensure_ascii=ensure_ascii)
    tamper_rejected = tampered_sha != claimed
    return {
        "path": SOURCE_PATHS[name],
        "kind": "json",
        "bytes": len(raw),
        "file_sha256": sha256_bytes(raw),
        "rows": len(obj.get("rows", [])) if isinstance(obj.get("rows"), list) else None,
        "payload_sha256": claimed,
        "payload_sha256_recomputed": recomputed,
        "payload_sha256_verified": seal_ok and declared_true,
        "declared_payload_sha256_verified": declared_true,
        "declared_tamper_rejected": declared_tamper,
        "seal_scheme": f"sha256(sorted compact canonical JSON excluding {exclude}, ensure_ascii={ensure_ascii})",
        "tamper_probe": {
            "description": "deep-copy mutation of measured field; recomputed canonical payload_sha256 must differ",
            "tampered_payload_sha256": tampered_sha,
            "rejected": tamper_rejected,
        },
        "data": obj,
    }


def verify_trailing_json(name: str, mutate_text):
    path = REPO / SOURCE_PATHS[name]
    raw = path.read_bytes()
    s = raw.rstrip(b"\r\n")
    key = b',"receipt_sha256":"'
    idx = s.rfind(key)
    if idx == -1 or not s.endswith(b'"}'):
        raise SystemExit(f"{path}: no trailing receipt_sha256 seal")
    claimed = s[idx + len(key):-2].decode("ascii")
    body = s[:idx] + b"}"
    computed = sha256_bytes(body)
    tampered_body = mutate_text(body)
    tamper_rejected = sha256_bytes(tampered_body) != claimed
    return {
        "path": SOURCE_PATHS[name],
        "kind": "json",
        "bytes": len(raw),
        "file_sha256": sha256_bytes(raw),
        "payload_sha256": claimed,
        "payload_sha256_recomputed": computed,
        "payload_sha256_verified": claimed == computed,
        "seal_scheme": "sha256 over exact unsealed raw bytes before trailing ,\"receipt_sha256\":\"<hex>\"}",
        "tamper_probe": {
            "description": "mutate body bytes (plan 40 -> 41); trailing seal recompute must differ",
            "rejected": tamper_rejected,
        },
        "data": json.loads(raw.decode("utf-8")),
    }


def verify_daemon_rss():
    return verify_payload_json(
        "daemon_rss", exclude=("payload_sha256", "seal_verification"), ensure_ascii=False,
        check_key="seal_verification",
        mutator=lambda o: o.__setitem__("max_rss_mib", float(o["max_rss_mib"]) + 1.0),
    )


def verify_longctx():
    def mutate(o):
        g = o.get("gpu")
        if isinstance(g, dict):
            g["visible_device"] = str(g.get("visible_device", "")) + " (tamper-probe)"
        else:
            o["tamper"] = True
    return verify_payload_json(
        "longctx", exclude=("payload_sha256", "verification"), ensure_ascii=True,
        check_key="verification", mutator=mutate,
    )


def verify_manifest_static():
    def mutate(b: bytes):
        return b.replace(b'"plan":40', b'"plan":41', 1) if b'"plan":40' in b else b[:-1] + b" "
    return verify_trailing_json("manifest_static", mutate)


def verify_wave12_recheck():
    def mutate(o):
        o["overall_verdict"] = str(o.get("overall_verdict", "")) + " (tamper-probe)"
    return verify_payload_json(
        "wave12_recheck", exclude=("payload_sha256",), ensure_ascii=True,
        check_key="self_seal_method", mutator=mutate,
    )


def verify_plan40_full():
    def mutate(o):
        o["rows"][0]["pass"] = 1 - int(o["rows"][0]["pass"])
    return verify_payload_json(
        "plan40_full", exclude=("payload_sha256",), ensure_ascii=True,
        check_key="seal_verification", mutator=mutate,
    )


def load_all_sources():
    sources = {}
    for name in ("baseline_v2", "ablation22", "cpu_kernels", "eval_v2", "hpc_sweep", "tier_a"):
        sources[name] = verify_jsonl_source(name)
    sources["plan40_full"] = verify_plan40_full()
    sources["daemon_rss"] = verify_daemon_rss()
    sources["longctx"] = verify_longctx()
    sources["manifest_static"] = verify_manifest_static()
    sources["wave12_recheck"] = verify_wave12_recheck()
    for name, s in sources.items():
        if "row_seals_bad" in s and s["row_seals_bad"] != 0:
            raise SystemExit(f"source {name}: bad row seals: {s['row_seal_errors']}")
        if s["kind"] == "json" and s.get("payload_sha256_verified") is not True:
            raise SystemExit(f"source {name}: payload seal not verified")
        if s.get("tamper_probe", {}).get("rejected") is not True:
            raise SystemExit(f"source {name}: source tamper probe was not rejected")
    return sources


def public_source_meta(s: dict) -> dict:
    out = {k: v for k, v in s.items() if k != "data"}
    return out


# ---------------------------------------------------------------------------
# deterministic statistics
# ---------------------------------------------------------------------------
def percentile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return float("nan")
    q = max(0.0, min(1.0, q))
    idx = q * (len(sorted_vals) - 1)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return sorted_vals[lo]
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def bootstrap_stats(values: list[float], seed: int, n: int = 4000):
    if not values:
        return {"mean": 0.0, "ci95": [0.0, 0.0], "means": []}
    rng = random.Random(seed)
    m = len(values)
    means = []
    for _ in range(n):
        s = 0.0
        for _ in range(m):
            s += values[rng.randrange(m)]
        means.append(s / m)
    means.sort()
    return {
        "mean": sum(values) / m,
        "ci95": [percentile(means, 0.025), percentile(means, 0.975)],
        "means": means,
    }


def sign_test(values: list[float]):
    nz = [v for v in values if v != 0]
    n = len(nz)
    if n == 0:
        return {"p": 1.0, "pos": 0, "neg": 0, "nonzero": 0}
    pos = sum(1 for v in nz if v > 0)
    neg = sum(1 for v in nz if v < 0)
    k = min(pos, neg)
    p = min(1.0, 2.0 * sum(math.comb(n, j) for j in range(k + 1)) / (2 ** n))
    return {"p": p, "pos": pos, "neg": neg, "nonzero": n}


def stage_stats(rows):
    tasks = sorted({r["task_id"] for r in rows})
    stages = ["L0_RawNaive", "L1_ContextOs", "L2_ReasoningEngine", "L3_QuantumSyntergic",
              "L4_Recursive", "L4_FlatControl", "L5_TierAVulkanLatent"]
    fams = sorted({r["family"] for r in rows})
    pass_by = {(r["stage"], r["task_id"]): int(r["pass"]) for r in rows}
    fam_of = {r["task_id"]: r["family"] for r in rows}
    return tasks, stages, fams, pass_by, fam_of


def compute_all_data(src: dict):
    data = {}

    # ----- plan40 full bench -----
    p40 = src["plan40_full"]["data"]
    rows = p40["rows"]
    tasks, stages, fams, pass_by, fam_of = stage_stats(rows)
    if len(tasks) != 96 or len(rows) != 672:
        raise SystemExit("unexpected plan40_live_full_bench shape")
    per_stage = {}
    for st in stages:
        rs = [r for r in rows if r["stage"] == st]
        p = sum(int(r["pass"]) for r in rs)
        n = len(rs)
        lat = sorted(float(r["latency_ms"]) for r in rs)
        per_stage[st] = {
            "rows": n,
            "pass": p,
            "accuracy": p / n,
            "latency_ms_mean": sum(lat) / n,
            "latency_ms_median": percentile(lat, 0.5),
            "prompt_tokens_api_sum": sum(int(r["prompt_tokens_api"]) for r in rs),
            "prompt_tokens_api_mean": sum(int(r["prompt_tokens_api"]) for r in rs) / n,
            "completion_tokens_api_sum": sum(int(r["completion_tokens_api"]) for r in rs),
            "completion_tokens_api_mean": sum(int(r["completion_tokens_api"]) for r in rs) / n,
            "total_tokens_api_mean": sum(int(r["prompt_tokens_api"]) + int(r["completion_tokens_api"]) for r in rs) / n,
            "truncated_rows": sum(1 for r in rs if r.get("truncated")),
        }
    per_family = {}
    for f in fams:
        ts = [t for t in tasks if fam_of[t] == f]
        cell = {}
        for st in stages:
            p = sum(pass_by[(st, t)] for t in ts)
            cell[st] = {"pass": p, "n": len(ts), "accuracy": p / len(ts)}
        per_family[f] = {"n": len(ts), "stages": cell}
    # depth buckets for L4_Recursive and L4_FlatControl
    depth_buckets = []
    for st in ("L4_Recursive", "L4_FlatControl"):
        by = {}
        for r in rows:
            if r["stage"] == st:
                by.setdefault(int(r["recursive_depth_reached"]), []).append(r)
        for dep in sorted(by):
            rs = by[dep]
            depth_buckets.append({
                "stage": st,
                "depth": dep,
                "n": len(rs),
                "pass": sum(int(r["pass"]) for r in rs),
                "accuracy": sum(int(r["pass"]) for r in rs) / len(rs),
                "latency_ms_mean": sum(float(r["latency_ms"]) for r in rs) / len(rs),
                "total_tokens_mean": sum(int(r["prompt_tokens_api"]) + int(r["completion_tokens_api"]) for r in rs) / len(rs),
                "prompt_tokens_mean": sum(int(r["prompt_tokens_api"]) for r in rs) / len(rs),
                "completion_tokens_mean": sum(int(r["completion_tokens_api"]) for r in rs) / len(rs),
            })
    # paired L4 recursive vs flat
    pairs = []
    for t in tasks:
        pairs.append(pass_by[("L4_Recursive", t)] - pass_by[("L4_FlatControl", t)])
    pair_stats = {
        "pairs": len(pairs),
        "delta_sum": sum(pairs),
        "mean": sum(pairs) / len(pairs),
        "delta_counts": {
            "plus1": sum(1 for x in pairs if x == 1),
            "zero": sum(1 for x in pairs if x == 0),
            "minus1": sum(1 for x in pairs if x == -1),
        },
        "sign_test": sign_test(pairs),
    }
    # prompt/completion/latency delta sums
    prompt_delta_sum = 0
    comp_delta_sum = 0
    lat_delta_sum = 0.0
    equal_prompt = 0
    equal_comp = 0
    by_task_rec = {r["task_id"]: r for r in rows if r["stage"] == "L4_Recursive"}
    by_task_flat = {r["task_id"]: r for r in rows if r["stage"] == "L4_FlatControl"}
    for t in tasks:
        rr, ff = by_task_rec[t], by_task_flat[t]
        prompt_delta_sum += int(rr["prompt_tokens_api"]) - int(ff["prompt_tokens_api"])
        comp_delta_sum += int(rr["completion_tokens_api"]) - int(ff["completion_tokens_api"])
        lat_delta_sum += float(rr["latency_ms"]) - float(ff["latency_ms"])
        equal_prompt += int(int(rr["prompt_tokens_api"]) == int(ff["prompt_tokens_api"]))
        equal_comp += int(int(rr["completion_tokens_api"]) == int(ff["completion_tokens_api"]))
    pair_stats.update({
        "prompt_tokens_api_delta_sum": prompt_delta_sum,
        "completion_tokens_api_delta_sum": comp_delta_sum,
        "latency_ms_delta_sum": lat_delta_sum,
        "pairs_prompt_tokens_api_equal": equal_prompt,
        "pairs_completion_tokens_api_equal": equal_comp,
    })
    # ladder steps (L0..L5)
    ladder = ["L0_RawNaive", "L1_ContextOs", "L2_ReasoningEngine", "L3_QuantumSyntergic",
              "L4_Recursive", "L5_TierAVulkanLatent"]
    ladder_steps = []
    prev_stage = None
    prev_acc = 0.0
    for i, st in enumerate(ladder):
        acc = per_stage[st]["accuracy"]
        if i == 0:
            vals = [pass_by[(st, t)] for t in tasks]
            bs = bootstrap_stats(vals, 0x40C000 + i)
            lo, hi = bs["ci95"]
            delta = acc
        else:
            vals = [pass_by[(st, t)] - pass_by[(prev_stage, t)] for t in tasks]
            bs = bootstrap_stats(vals, 0x40C000 + i)
            lo, hi = bs["ci95"]
            delta = acc - prev_acc
        no_lift = (lo <= 0.0 <= hi)
        ladder_steps.append({
            "stage": st,
            "accuracy": acc,
            "delta_pp": delta * 100.0,
            "ci95_delta_pp": [lo * 100.0, hi * 100.0],
            "ci95_delta_bounds_pp": [(prev_acc + lo) * 100.0, (prev_acc + hi) * 100.0],
            "no_lift": no_lift,
        })
        prev_stage = st
        prev_acc = acc
    # family Holm
    fam_tests = []
    for fi, f in enumerate(fams):
        ts = [t for t in tasks if fam_of[t] == f]
        vals = [pass_by[("L4_Recursive", t)] - pass_by[("L4_FlatControl", t)] for t in ts]
        bs = bootstrap_stats(vals, 0x40D100 + fi)
        st = sign_test(vals)
        fam_tests.append({
            "family": f,
            "n": len(ts),
            "mean": bs["mean"],
            "mean_pp": bs["mean"] * 100.0,
            "ci95_pp": [bs["ci95"][0] * 100.0, bs["ci95"][1] * 100.0],
            "sign_p": st["p"],
            "pos": st["pos"],
            "neg": st["neg"],
            "nonzero": st["nonzero"],
            "_means": bs["means"],
            "_seed": 0x40D100 + fi,
        })
    order = sorted(range(len(fam_tests)), key=lambda i: (fam_tests[i]["sign_p"], fam_tests[i]["family"]))
    m = len(fam_tests)
    running = 0.0
    for rank, idx in enumerate(order, start=1):
        ft = fam_tests[idx]
        adj = min(1.0, (m - rank + 1) * ft["sign_p"])
        running = max(running, adj)
        alpha = 0.05 / (m - rank + 1)
        ft["holm_rank"] = rank
        ft["holm_adj_p"] = running
        ft["holm_alpha"] = alpha
        means = sorted(ft["_means"])
        ft["holm_ci_pp"] = [percentile(means, alpha / 2.0) * 100.0, percentile(means, 1.0 - alpha / 2.0) * 100.0]
    for ft in fam_tests:
        ft.pop("_means", None)
        ft.pop("_seed", None)
    overall_bs = bootstrap_stats(pairs, 0x40D000)
    families_surviving_holm = sum(1 for ft in fam_tests if ft["holm_adj_p"] < 0.05)
    overall = {
        "pairs": len(pairs),
        "delta_sum": pair_stats["delta_sum"],
        "mean_pp": overall_bs["mean"] * 100.0,
        "ci95_pp": [overall_bs["ci95"][0] * 100.0, overall_bs["ci95"][1] * 100.0],
        "sign_p": pair_stats["sign_test"]["p"],
        "pos": pair_stats["sign_test"]["pos"],
        "neg": pair_stats["sign_test"]["neg"],
        "nonzero": pair_stats["sign_test"]["nonzero"],
        # KG-40-5 requires BOTH the paired 95% CI to exclude 0 and
        # Holm-corrected evidence; keep the gate conservative.
        "kg40_5_met": (overall_bs["ci95"][0] > 0.0 and families_surviving_holm > 0),
        "kg40_5_ci_excludes_zero": overall_bs["ci95"][0] > 0.0,
        "min_holm_adj_p": min(ft["holm_adj_p"] for ft in fam_tests),
        "families_surviving_holm": families_surviving_holm,
    }
    p40_data = {
        "rows": len(rows),
        "tasks": len(tasks),
        "stages": stages,
        "families": fams,
        "per_stage": per_stage,
        "per_family": per_family,
        "depth_buckets": depth_buckets,
        "paired_l4": pair_stats,
        "ladder_steps": ladder_steps,
        "overall_pair": overall,
        "family_pair_tests": fam_tests,
        "energy": {
            "per_stage": {
                st: {
                    "mean": sum(float(r["syntergic_dirichlet_energy"]) for r in rows if r["stage"] == st) / len([r for r in rows if r["stage"] == st]),
                    "max": max(float(r["syntergic_dirichlet_energy"]) for r in rows if r["stage"] == st),
                    "nonzero": sum(1 for r in rows if r["stage"] == st and float(r["syntergic_dirichlet_energy"]) != 0.0),
                } for st in stages
            },
            "nonzero_total": sum(1 for r in rows if float(r["syntergic_dirichlet_energy"]) != 0.0),
            "holonomy_nonzero_total": sum(1 for r in rows if float(r["plaquette_holonomy"]) != 0.0),
            "h1_nonzero_total": sum(1 for r in rows if int(r["sheaf_h1_obstructions"]) != 0),
            "h1_sum_by_stage": {st: sum(int(r["sheaf_h1_obstructions"]) for r in rows if r["stage"] == st) for st in stages},
            "h1_nonzero_by_stage": {st: sum(1 for r in rows if r["stage"] == st and int(r["sheaf_h1_obstructions"]) != 0) for st in stages},
        },
        "truncated": sum(1 for r in rows if r.get("truncated")),
        "statuses": {},
        "no_raw_prompts": p40.get("no_raw_prompts"),
    }
    for r in rows:
        p40_data["statuses"][str(r.get("status"))] = p40_data["statuses"].get(str(r.get("status")), 0) + 1
    data["plan40_full"] = p40_data

    # ----- baseline v2 -----
    brows = src["baseline_v2"]["data"]
    bmodels = sorted({r["model"] for r in brows})
    bfams = sorted({r["family"] for r in brows})
    bcond = ["baseline_naive", "cyber_harness_enhanced"]
    cells = {}
    for model in bmodels:
        for fam in bfams:
            c = {}
            for cond in bcond:
                rs = [r for r in brows if r["model"] == model and r["family"] == fam and r["condition"] == cond]
                c[cond] = {
                    "rows": len(rs),
                    "ok": sum(1 for r in rs if r.get("status") == "OK"),
                    "pass": sum(int(bool(r.get("pass"))) for r in rs),
                    "nodata": sum(1 for r in rs if r.get("status") != "OK"),
                }
            b_ok = c["baseline_naive"]["ok"]
            e_ok = c["cyber_harness_enhanced"]["ok"]
            c["delta_pp"] = ((c["cyber_harness_enhanced"]["pass"] - c["baseline_naive"]["pass"]) / c["baseline_naive"]["rows"] * 100.0) if b_ok > 0 and e_ok > 0 else None
            c["comparable"] = b_ok > 0 and e_ok > 0
            c["regression"] = bool(c["comparable"] and c["cyber_harness_enhanced"]["pass"] < c["baseline_naive"]["pass"])
            cells[f"{model}|{fam}"] = c
    comparable = [v for v in cells.values() if v["comparable"]]
    baseline_data = {
        "rows": len(brows),
        "truncated": sum(1 for r in brows if r.get("truncated")),
        "models": bmodels,
        "families": bfams,
        "cells": cells,
        "comparable_cells": len(comparable),
        "regressions": sum(1 for c in comparable if c["regression"]),
        "nodata_cells": [k for k, v in cells.items() if not v["comparable"]],
        "nodata_rows": sum(1 for r in brows if r.get("status") != "OK"),
        "model_totals": {
            model: {
                cond: {
                    "rows": len([r for r in brows if r["model"] == model and r["condition"] == cond]),
                    "ok": sum(1 for r in brows if r["model"] == model and r["condition"] == cond and r.get("status") == "OK"),
                    "pass": sum(int(bool(r.get("pass"))) for r in brows if r["model"] == model and r["condition"] == cond),
                    "nodata": sum(1 for r in brows if r["model"] == model and r["condition"] == cond and r.get("status") != "OK"),
                } for cond in bcond
            } for model in bmodels
        },
        "timestamps": [min(r.get("timestamp_utc", "") for r in brows), max(r.get("timestamp_utc", "") for r in brows)],
    }
    data["baseline_v2"] = baseline_data

    # ----- ablation 22 legacy ladder -----
    arows = src["ablation22"]["data"]
    atasks = sorted({r["task_id"] for r in arows})
    afams = sorted({r["family"] for r in arows})
    astages = ["L0_RawNaive", "L1_ContextOs", "L2_ReasoningEngine", "L3_QuantumSyntergic",
               "L4_Recursive", "L4_FlatControl", "L5_TierAVulkanLatent"]
    astage = {}
    for st in astages:
        rs = [r for r in arows if r["stage"] == st]
        p = sum(int(r["pass"]) for r in rs)
        astage[st] = {"rows": len(rs), "pass": p, "accuracy": p / len(rs)}
    data["ablation22"] = {
        "rows": len(arows), "tasks": len(atasks), "families": afams,
        "stages": astage, "truncated": sum(1 for r in arows if r.get("truncated")),
        "depth_counts": {
            st: {
                str(d): sum(1 for r in arows if r["stage"] == st and int(r.get("recursive_depth_reached", 0)) == d)
                for d in sorted({int(r.get("recursive_depth_reached", 0)) for r in arows if r["stage"] == st})
            } for st in ("L4_Recursive", "L4_FlatControl")
        },
    }

    # ----- cpu kernels selected -----
    crows = src["cpu_kernels"]["data"]
    cpu_sel = {r["kernel"]: r for r in crows if r["kernel"] in (
        "ghrr_4x4_ablation", "wilson_plaquette_and_4energy_settle", "syntergic_field_fas_mg")}
    data["cpu_kernels"] = cpu_sel

    # ----- eval_v2 selected plan40 + key mutants -----
    erows = src["eval_v2"]["data"]
    eval_sel = {}
    for r in erows:
        pid = str(r.get("plan16_id", ""))
        rid = str(r.get("id", ""))
        if pid.startswith("plan40:") or rid in (
            "MUT_14_SHEAF_TAMPERED_DUAL_CERT", "MUT_15_REASON_CERT_TAMPER",
            "MUT_16_GHRR_CONTRADICTORY_CYCLE", "MUT_17_SETTLE_NON_CONTRACTIVE",
            "MUT_18_RECURSIVE_CYCLE_BLOCK", "MUT_21_FRACTAL_SHEAF_ABI_CONFLICT",
            "MUT_10_DM_VNE_DUPLICATION", "MUT_13_CTQW_PHI0_ABLATION",
        ):
            eval_sel[rid or f"{pid}:{r.get('knob')}"] = r
    data["eval_v2"] = eval_sel

    # ----- tier_a selected -----
    trows = src["tier_a"]["data"]
    tier_sel = {}
    for r in trows:
        m = r.get("metric")
        if m in ("wilson_plaquette_native", "vulkan_vram_probe", "recursive_latent_settle_tier_a",
                 "ckv1_kv_compression_roundtrip", "ckv2_adaptive_snapshot"):
            tier_sel[m] = r
    data["tier_a"] = tier_sel

    # ----- hpc sweep selected -----
    hrows = src["hpc_sweep"]["data"]
    hpc = {"cpu_pinning": [], "vulkan_batch": [], "kv_flash": [], "long_context": [], "parallel": [],
           "matched_controls": [], "ckv": [], "beyond_ar": [], "physics": []}
    for r in hrows:
        sw = r.get("sweep")
        if sw == "A_cpu_ccx_pinning":
            hpc["cpu_pinning"].append({k: r.get(k) for k in ("config", "n_threads", "prefill_tok_s", "decode_tok_s", "prefill_ms", "decode_ms")})
        elif sw == "B_vulkan_batch_ubatch":
            hpc["vulkan_batch"].append({k: r.get(k) for k in ("config", "n_batch", "n_ubatch", "prefill_tok_s", "decode_tok_s", "vram_free_after_bytes", "vram_total_bytes")})
        elif sw == "C_kv_type_flash_attn":
            hpc["kv_flash"].append({k: r.get(k) for k in ("config", "kv_type", "flash_attn", "kv_state_bytes", "compressed_bytes", "compression_ratio", "prefill_tok_s", "decode_tok_s", "restore_max_diff", "tamper_rejected")})
        elif sw == "D_long_context_scaling":
            hpc["long_context"].append({k: r.get(k) for k in ("config", "n_ctx", "prefill_tok_s", "decode_tok_s", "vram_free_after_bytes", "vram_total_bytes")})
        elif sw == "E_parallel_sessions":
            hpc["parallel"].append({k: r.get(k) for k in ("config", "parallel_sessions", "agg_decode_tok_s", "prefill_speedup_vs_unshared", "vram_free_after_bytes")})
        elif sw == "F_matched_controls":
            hpc["matched_controls"].append({k: r.get(k) for k in ("config", "agg_decode_tok_s", "prefill_speedup_vs_unshared", "fork_total_us")})
        elif sw == "G_ckv2_vs_ckv1":
            hpc["ckv"].append({k: r.get(k) for k in ("codec", "raw_bytes", "compressed_bytes", "compression_ratio", "compress_ms", "restore_ms", "restore_max_diff", "tamper_rejected")})
        elif sw == "H_beyond_ar_speculative_and_tree":
            hpc["beyond_ar"].append({k: r.get(k) for k in ("metric", "n_accepted", "n_draft", "acceptance_rate", "speedup_vs_ar", "depth", "n_branches", "tree_ms", "steps_taken", "contraction_rho", "max_steps")})
        elif sw == "I_native_physics_wilson_and_fft":
            hpc["physics"].append({k: r.get(k) for k in ("metric", "flat_defect", "contradiction_defect", "u4_flat_defect", "u4_opp_defect", "kl_divergence", "kl_within_budget", "entropy_before", "entropy_after", "basin_trap_detected")})
    data["hpc_sweep"] = hpc

    # ----- daemon rss -----
    dr = src["daemon_rss"]["data"]
    data["daemon_rss"] = {k: dr.get(k) for k in ("schema", "metric", "max_rss_kb", "max_rss_mib", "cap_mib", "within_cap", "timestamp_utc")}

    # ----- longctx best per context -----
    lc = src["longctx"]["data"]
    lc_best = {}
    for ctx, v in lc.get("metrics", {}).get("best_per_context", {}).items():
        lc_best[str(ctx)] = {
            "prefill_tok_s": v["prefill"]["value"], "prefill_ttft_ms": v["prefill"]["ttft_ms"],
            "prefill_vram_peak_bytes": v["prefill"]["vram_peak"],
            "decode_tok_s": v["decode"]["value"], "decode_ttft_ms": v["decode"]["ttft_ms"],
            "decode_vram_peak_bytes": v["decode"]["vram_peak"],
            "prefill_config": v["prefill"].get("config"), "decode_config": v["decode"].get("config"),
        }
    data["longctx"] = {
        "gpu": lc.get("gpu"),
        "vram_total_bytes": (lc.get("gpu") or {}).get("vram_total_bytes"),
        "vram_total_mib": (lc.get("gpu") or {}).get("vram_total_mib"),
        "best_per_context": lc_best,
        "max_feasible": lc.get("max_feasible"),
        "limits": lc.get("limits"),
        "nodata": lc.get("nodata"),
    }

    # ----- static plan gate checks -----
    ms = src["manifest_static"]["data"]
    data["manifest_static"] = {
        "schema": ms.get("schema"), "plan": ms.get("plan"), "synthetic": ms.get("synthetic"),
        "live_model_evidence": ms.get("live_model_evidence"), "status": ms.get("status"),
        "verdict": ms.get("verdict"), "checks_total": ms.get("checks", {}).get("total"),
        "checks_failures": ms.get("checks", {}).get("failures"),
        "key_checks": {c["name"]: c for c in ms.get("checks", {}).get("results", [])
                       if c["name"] in ("controls-missing-fail-closed", "controls-tampered-label-fail-closed",
                                        "controls-budget-mismatch-fail-closed", "verifier-depth0-ok",
                                        "manifest-plan-depth0-pairs", "manifest-plan-matched-controls-all-four")},
    }

    # ----- wave12 recheck plan40 finding -----
    wr = src["wave12_recheck"]["data"]
    plan40_findings = []
    for c in wr.get("checks", []):
        det = str(c.get("detail", ""))
        if "plan40" in str(c.get("id", "")) or "missing-depth0-control" in det or "missing-matched-control" in det:
            plan40_findings.append({"id": c.get("id"), "status": c.get("status"), "detail": det[:500]})
    data["wave12_recheck"] = {
        "schema": wr.get("schema"),
        "overall_verdict": wr.get("overall_verdict"),
        "plan40_findings": plan40_findings,
    }
    return data


# ---------------------------------------------------------------------------
# SVG primitives
# ---------------------------------------------------------------------------
def t(x, y, s, size=12, anchor="start", fill=C_TEXT, weight="normal", italic=False):
    extra = ' font-style="italic"' if italic else ""
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-family="{FONT}" font-size="{size:.1f}" '
        f'text-anchor="{anchor}" fill="{fill}" font-weight="{weight}"{extra}>{escape(str(s))}</text>'
    )


def rect(x, y, w, h, fill, stroke="none", sw=1, extra=""):
    return (
        f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" fill="{fill}" '
        f'stroke="{stroke}" stroke-width="{sw}"{extra}/>'
    )


def line(x1, y1, x2, y2, stroke=C_GRID, sw=1, dash=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return (
        f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
        f'stroke="{stroke}" stroke-width="{sw}"{d}/>'
    )


def circle(cx, cy, r, fill, stroke="none", sw=1):
    return f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>'


def square(cx, cy, s, fill, stroke="none", sw=1):
    return rect(cx - s / 2, cy - s / 2, s, s, fill, stroke, sw)


def cross(cx, cy, s, stroke, sw=2.0):
    return line(cx - s, cy - s, cx + s, cy + s, stroke, sw) + "\n" + line(cx - s, cy + s, cx + s, cy - s, stroke, sw)


def polyline(points, stroke, sw=2, dash=None):
    pts = " ".join(f"{x:.1f},{y:.1f}" for x, y in points)
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return f'<polyline points="{pts}" fill="none" stroke="{stroke}" stroke-width="{sw}"{d}/>'


def nodata_box(x, y, w, h, label, reason, size=11):
    return [
        rect(x, y, w, h, "url(#nodataHatch)", C_NODATA, 1),
        t(x + w / 2, y + h / 2 - 4, label, size=size, anchor="middle", fill=C_MUTED, weight="bold"),
        t(x + w / 2, y + h / 2 + 13, reason, size=size - 1.5, anchor="middle", fill=C_MUTED),
    ]


def defs_layer():
    return (
        '<g id="defs"><defs>'
        '<pattern id="nodataHatch" width="8" height="8" patternUnits="userSpaceOnUse" '
        'patternTransform="rotate(45)">'
        f'<rect width="8" height="8" fill="{C_NODATA_BG}"/>'
        f'<line x1="0" y1="0" x2="0" y2="8" stroke="{C_NODATA}" stroke-width="2"/>'
        '</pattern></defs></g>'
    )


def bg_grid():
    out = [rect(0, 0, W, H, "#ffffff")]
    for x in range(0, W + 1, 100):
        out.append(line(x, 96, x, FOOTER_Y, C_GRID, 0.5))
    for y in range(96, FOOTER_Y + 1, 50):
        out.append(line(0, y, W, y, C_GRID, 0.5))
    return "\n".join(out)


def blues(v: float) -> str:
    v = max(0.0, min(1.0, v))
    lo = (247, 251, 255)
    hi = (8, 48, 107)
    rgb = tuple(round(lo[i] + (hi[i] - lo[i]) * v) for i in range(3))
    return "#{:02x}{:02x}{:02x}".format(*rgb)


def render_svg(chart_id, title, subtitle, layers, source_specs, summary_line, nodata_lines):
    src_txt = ", ".join(f"{name} {sha[:12]}" for name, sha in source_specs)
    nodata_txt = " | ".join(nodata_lines) if nodata_lines else "none in this chart"
    if len(nodata_txt) > 180:
        nodata_txt = nodata_txt[:177] + "..."
    footer_lines = [
        f"Plan 40 chart {chart_id}/08 - {title}",
        f"sources (sha256 prefix): {src_txt}",
        summary_line,
        f"NODATA: {nodata_txt}",
        "OBSERVED / NODATA (no GREEN claim) | 8 SVG + 8x 2x retina PNG contract | figures derived only from sealed sources above",
    ]
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
        f'role="img" aria-labelledby="title{chart_id} desc{chart_id}">',
        f'<title id="title{chart_id}">{escape(title)}</title>',
        f'<desc id="desc{chart_id}">{escape(subtitle)}</desc>',
        defs_layer(),
        '<g id="bg-grid">',
        bg_grid(),
        t(40, 44, f"Plan 40 - {title}", size=22, weight="bold"),
        t(40, 86, subtitle, size=12.5, fill=C_MUTED),
        t(1360, 44, f"chart {chart_id}/08", size=14, anchor="end", fill=C_MUTED),
        t(1360, 66, "OBSERVED / NODATA (no GREEN claim)", size=11.5, anchor="end", fill=C_MUTED),
        "</g>",
    ]
    for layer_id, body in layers:
        parts.append(f'<g id="{layer_id}">\n{body}\n</g>')
    parts.append('<g id="footer">')
    parts.append(rect(0, FOOTER_Y, W, H - FOOTER_Y, "#f7f9fb"))
    parts.append(line(0, FOOTER_Y, W, FOOTER_Y, C_GRID, 1))
    for i, s in enumerate(footer_lines):
        parts.append(t(24, FOOTER_Y + 17 + i * 20, s, size=9.4, fill=C_MUTED))
    parts.append("</g>")
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# chart implementations
# ---------------------------------------------------------------------------
def chart01(src, d):
    base = d["baseline_v2"]
    p40 = d["plan40_full"]
    out = []
    models = base["models"]
    bfams = base["families"]
    fam_short = {
        "bitemporal_conflict": "bitemp",
        "chatinject_defense": "chatinj",
        "knowledge_overshadowing": "knowl",
        "long_context_needle_rot": "longctx",
        "multi_hop_reversal": "multihop",
        "physics_math_writeback": "physmath",
    }
    # Panel A baseline 3 x 6
    ax0, ay0, acw, ach = 160, 176, 86, 72
    out.append(t(48, 114, "A. 2026-12-21 baseline receipt: 3 models x 6 families", size=13, weight="bold"))
    out.append(t(48, 132, "cell = enhanced pass/total and delta vs baseline; hatched = baseline NODATA", size=10, fill=C_MUTED))
    for j, fam in enumerate(bfams):
        out.append(t(ax0 + j * acw + acw / 2, ay0 - 9, fam_short.get(fam, fam), size=10, anchor="middle", weight="bold"))
    for i, model in enumerate(models):
        y = ay0 + i * ach
        out.append(t(ax0 - 14, y + ach / 2 + 4, model, size=9.5, anchor="end"))
        for j, fam in enumerate(bfams):
            c = base["cells"][f"{model}|{fam}"]
            x = ax0 + j * acw
            enh = c["cyber_harness_enhanced"]
            if not c["comparable"]:
                out.append(rect(x, y + 2, acw - 4, ach - 6, "url(#nodataHatch)", C_NODATA, 1))
                out.append(t(x + (acw - 4) / 2, y + 26, "base NODATA", size=8.5, anchor="middle", fill=C_MUTED, weight="bold"))
                out.append(t(x + (acw - 4) / 2, y + 46, f"enh {enh['pass']}/{enh['rows']}", size=9.5, anchor="middle"))
                out.append(t(x + (acw - 4) / 2, y + 62, f"{enh['nodata']} HTTP-400", size=8, anchor="middle", fill=C_MUTED))
            else:
                b = c["baseline_naive"]
                frac = enh["pass"] / enh["rows"] if enh["rows"] else 0.0
                out.append(rect(x, y + 2, acw - 4, ach - 6, blues(frac), "#ffffff", 1))
                txtfill = "#ffffff" if frac > 0.55 else C_TEXT
                out.append(t(x + (acw - 4) / 2, y + 27, f"{enh['pass']}/{enh['rows']}", size=11, anchor="middle", fill=txtfill, weight="bold"))
                out.append(t(x + (acw - 4) / 2, y + 46, f"{c['delta_pp']:+.0f}pp", size=9.5, anchor="middle", fill=txtfill))
                out.append(t(x + (acw - 4) / 2, y + 62, f"base {b['pass']}/{b['rows']}", size=8, anchor="middle", fill=txtfill))
    out.append(t(48, 424, "Legend A: bitemp=bitemporal_conflict, chatinj=chatinject_defense, knowl=knowledge_overshadowing,", size=8.8, fill=C_MUTED))
    out.append(t(48, 439, "longctx=long_context_needle_rot, multihop=multi_hop_reversal, physmath=physics_math_writeback.", size=8.8, fill=C_MUTED))
    mt = base["model_totals"]
    out.append(t(48, 466, f"Model totals (pass/rows): rnj-1 {mt['essentialai/rnj-1']['baseline_naive']['pass']}/{mt['essentialai/rnj-1']['baseline_naive']['rows']} -> {mt['essentialai/rnj-1']['cyber_harness_enhanced']['pass']}/{mt['essentialai/rnj-1']['cyber_harness_enhanced']['rows']}; "
                          f"gemma-4-e4b {mt['google/gemma-4-e4b']['baseline_naive']['pass']}/{mt['google/gemma-4-e4b']['baseline_naive']['rows']} (ok {mt['google/gemma-4-e4b']['baseline_naive']['ok']}) -> {mt['google/gemma-4-e4b']['cyber_harness_enhanced']['pass']}/{mt['google/gemma-4-e4b']['cyber_harness_enhanced']['rows']}; "
                          f"lfm2.5 {mt['liquid/lfm2.5-1.2b']['baseline_naive']['pass']}/{mt['liquid/lfm2.5-1.2b']['baseline_naive']['rows']} -> {mt['liquid/lfm2.5-1.2b']['cyber_harness_enhanced']['pass']}/{mt['liquid/lfm2.5-1.2b']['cyber_harness_enhanced']['rows']}.", size=8.5, fill=C_MUTED))
    out.append(t(48, 486, f"0-regression audit: {base['regressions']} regressions across {base['comparable_cells']} comparable cells; {len(base['nodata_cells'])} baseline NODATA cell (gemma-4-e4b x long_context_needle_rot; 4 HTTP-400).", size=8.8, fill=C_MUTED))
    out.append(t(48, 504, f"Baseline rows {base['rows']}; truncated {base['truncated']}; NODATA rows {base['nodata_rows']}; timestamps {base['timestamps'][0]} .. {base['timestamps'][1]}.", size=8.5, fill=C_MUTED))

    # Panel B plan40 live 10 families x 4 stages
    bx0, by0, bcw, bch = 900, 176, 104, 33
    stages_b = ["L0_RawNaive", "L4_Recursive", "L4_FlatControl", "L5_TierAVulkanLatent"]
    labels_b = ["L0", "L4R", "L4F", "L5"]
    out.append(t(720, 114, "B. Plan 40 live 96-task model x 10-family matrix", size=13, weight="bold"))
    out.append(t(720, 132, "LFM2.5-1.2B-Instruct Q8_0; cell = pass/n per family at L0, L4R, L4F, L5", size=9.8, fill=C_MUTED))
    for j, lab in enumerate(labels_b):
        out.append(t(bx0 + j * bcw + bcw / 2, by0 - 9, lab, size=10, anchor="middle", weight="bold"))
    for i, fam in enumerate(p40["families"]):
        y = by0 + i * bch
        out.append(t(bx0 - 12, y + bch / 2 + 3, fam, size=8.8, anchor="end"))
        for j, st in enumerate(stages_b):
            c = p40["per_family"][fam]["stages"][st]
            x = bx0 + j * bcw
            frac = c["accuracy"]
            out.append(rect(x, y + 2, bcw - 3, bch - 5, blues(frac), "#ffffff", 1))
            txtfill = "#ffffff" if frac > 0.55 else C_TEXT
            out.append(t(x + (bcw - 3) / 2, y + bch / 2 + 3, f"{c['pass']}/{c['n']}", size=9.3, anchor="middle", fill=txtfill, weight="bold"))
    p40 = d["plan40_full"]
    bucket_depths = "/".join(str(b["depth"]) for b in p40["depth_buckets"] if b["stage"] == "L4_Recursive")
    token_equality = ("measured tokens equal"
                      if p40["paired_l4"]["pairs_prompt_tokens_api_equal"] == p40["paired_l4"]["pairs"] and
                      p40["paired_l4"]["pairs_completion_tokens_api_equal"] == p40["paired_l4"]["pairs"]
                      else "measured tokens unequal")
    out.append(t(720, 526, f"L4R/L4F = paired C2 equal-request-budget depth-0 arm; {token_equality}.", size=8.8, fill=C_MUTED))
    out.append(t(720, 544, "Not a controlled head-to-head: baseline = LM Studio 24-task panel; Plan 40 = local GGUF 96-task panel.", size=8.8, fill=C_MUTED))

    out.append(t(48, 584, f"Plan 40 live pass rows: L0 {p40['per_stage']['L0_RawNaive']['pass']}/96 -> L4R {p40['per_stage']['L4_Recursive']['pass']}/96 -> L5 {p40['per_stage']['L5_TierAVulkanLatent']['pass']}/96; C2 depth-0 flat control {p40['per_stage']['L4_FlatControl']['pass']}/96.", size=10, fill=C_TEXT))
    out.append(t(48, 608, "No C0/C1/C3 live arms are part of the 7-stage ladder (typed NODATA, not fabricated).", size=9.5, fill=C_MUTED))
    out.append(t(48, 632, "Heat: white 0% -> dark blue 100% accuracy. Delta in pp = enhanced minus baseline pass/rows (baseline absent => NODATA).", size=9.5, fill=C_MUTED))
    out.append(t(48, 656, "NODATA: controlled model-vs-model head-to-head; baseline 4 HTTP-400 rows; Plan40 C0/C1/C3 live arms; single Plan40 model (no cross-model claim).", size=9.5, fill=C_MUTED))
    out.append(t(48, 680, "Sources: archive/lmstudio_ab_v2_24task.jsonl (144 row-sealed) + plan40_live_full_bench.json (672 rows, payload seal).", size=9.5, fill=C_MUTED))
    return (
        "Baseline vs Plan 40 Model x Family Matrix",
        "2026-12-21 3-model baseline matrix alongside Plan 40 live single-model 10-family matrix; all values from sealed receipts.",
        [("bands-and-fills", ""), ("control-baseline", ""), ("candidate-data", "\n".join(out)), ("annotations", "")],
        ["baseline-vs-plan40-not-controlled-headtohead", "baseline-4-HTTP400-NODATA-cell", "C0/C1/C3-live-arms-not-in-ladder", "single-Plan40-model"],
        "No fabricated values; 0/17 baseline comparable cells regressed; 1 baseline cell NODATA; Plan40 single model.",
        ["baseline-vs-Plan40-not-controlled-headtohead", "gemma-longctx-baseline-NODATA-4-rows", "C0/C1/C3-live-arms-absent", "single-Plan40-model"],
    )


def chart02(src, d):
    p40 = d["plan40_full"]
    ab = d["ablation22"]
    left, right, top, bottom = 100, 1000, 180, 570
    ymax = 0.80
    ladder = [x for x in p40["ladder_steps"]]
    out = []
    out.append(t(60, 112, "Cumulative L0..L5 accuracy with paired bootstrap step CIs (96 tasks)", size=13, weight="bold"))
    out.append(t(60, 130, "bars = step delta from previous stage; whiskers = 95% percentile bootstrap CI (4000 resamples, fixed seed)", size=10, fill=C_MUTED))
    def yv(v):
        return bottom - (v / ymax) * (bottom - top)
    for v in [0.0, 0.2, 0.4, 0.6, 0.8]:
        out.append(line(left, yv(v), right, yv(v), C_GRID, 1))
        out.append(t(left - 10, yv(v) + 4, f"{v * 100:.0f}%", size=10.5, anchor="end", fill=C_MUTED))
    flat = p40["per_stage"]["L4_FlatControl"]["accuracy"]
    out.append(line(left, yv(flat), right, yv(flat), C_CTRL, 2, "7 5"))
    out.append(t(right, yv(flat) - 8, f"C2 depth-0 anchor L4_FlatControl {flat * 100:.2f}%", size=10.5, anchor="end", fill=C_CTRL))
    centers = [150 + i * 140 for i in range(6)]
    prev_acc = 0.0
    for i, step in enumerate(ladder):
        st = step["stage"]
        acc = step["accuracy"]
        delta = step["delta_pp"] / 100.0
        lo_b, hi_b = step["ci95_delta_bounds_pp"]
        lo = lo_b / 100.0
        hi = hi_b / 100.0
        cx = centers[i]
        bw = 68
        y_top = yv(max(prev_acc, acc))
        y_bot = yv(min(prev_acc, acc))
        if i == 0:
            color = C_CAND
        elif step["no_lift"]:
            color = C_NODATA
        elif delta > 0:
            color = C_GOOD
        elif delta < 0:
            color = C_BAD
        else:
            color = C_NODATA
        out.append(rect(cx - bw / 2, y_top, bw, max(2.0, y_bot - y_top), color, "#ffffff", 1))
        # CI whisker plotted in cumulative-accuracy coordinates around the step
        cap_lo = max(0.0, min(1.0, lo))
        cap_hi = max(0.0, min(1.0, hi))
        wx = cx + bw / 2 + 10
        out.append(line(wx, yv(cap_lo), wx, yv(cap_hi), C_TEXT, 1.8))
        out.append(line(wx - 6, yv(cap_lo), wx + 6, yv(cap_lo), C_TEXT, 1.8))
        out.append(line(wx - 6, yv(cap_hi), wx + 6, yv(cap_hi), C_TEXT, 1.8))
        if i == 0:
            lab_y = yv(acc) - 14
            out.append(t(cx, lab_y, f"{acc * 100:.2f}%", size=11, anchor="middle", weight="bold"))
        else:
            lab_y = yv(max(prev_acc, acc)) - 14
            out.append(t(cx, lab_y, f"{delta * 100:+.2f}pp", size=11, anchor="middle", weight="bold"))
            if step["no_lift"]:
                out.append(t(cx, lab_y - 15, "NO-LIFT", size=9, anchor="middle", fill=C_MUTED, weight="bold"))
            else:
                out.append(t(cx, lab_y - 15, "lift" if delta > 0 else "negative", size=9, anchor="middle", fill=C_MUTED))
        out.append(t(cx, bottom + 22, st.replace("_", " "), size=9.5, anchor="middle", weight="bold"))
        out.append(t(cx, bottom + 40, f"acc {acc * 100:.2f}%", size=9.5, anchor="middle", fill=C_MUTED))
        prev_acc = acc
    out.append(t(60, 640, "Step CIs: L0 base 95% CI; L1..L5 paired bootstrap of (stage - previous stage) over 96 tasks; NO-LIFT when CI includes 0.", size=9.8, fill=C_MUTED))
    out.append(t(60, 660, "Unadjusted for multiplicity (per-step CIs); L0->L1, L2->L3 and L4R->L5 include 0 -> NO-LIFT. L0->L5 total delta is descriptive only.", size=9.8, fill=C_MUTED))
    out.append(t(60, 680, f"L4_FlatControl depth-0 anchor = {flat * 100:.2f}% (not a ladder stage); source plan40_live_full_bench.json (672 rows).", size=9.8, fill=C_MUTED))
    out.append(t(60, 700, "NODATA: C0/C1/C3 live arms not in ladder; CIs unadjusted; single model (LFM2.5-1.2B-Instruct Q8_0).", size=9.8, fill=C_MUTED))

    # right legacy panel
    lx, ly, lw = 1070, 162, 150
    out.append(t(1058, 112, "Legacy 22-task ladder", size=13, weight="bold"))
    out.append(t(1058, 130, "ablation_ladder.jsonl (11 families, 154 rows, 0 truncated)", size=8.8, fill=C_MUTED))
    legacy_order = ["L0_RawNaive", "L1_ContextOs", "L2_ReasoningEngine", "L3_QuantumSyntergic",
                    "L4_Recursive", "L4_FlatControl", "L5_TierAVulkanLatent"]
    for i, st in enumerate(legacy_order):
        y = ly + i * 42
        val = ab["stages"][st]["accuracy"]
        p = ab["stages"][st]["pass"]
        n = ab["stages"][st]["rows"]
        out.append(t(1058, y + 4, st.replace("_", " "), size=8.8))
        out.append(rect(lx, y - 8, max(1.0, lw * val), 12, C_ACCENT if st != "L4_FlatControl" else C_CTRL, "#ffffff", 0.8))
        out.append(t(1058 + 300, y + 4, f"{p}/{n} {val * 100:.1f}%", size=8.8, anchor="end", fill=C_MUTED))
    out.append(t(1058, 478, "Legacy ladder has no depth-0 pairing columns /", size=8.5, fill=C_MUTED))
    out.append(t(1058, 494, "manifest coverage -> depth-0/controls NODATA in", size=8.5, fill=C_MUTED))
    out.append(t(1058, 510, "verify_plan40_manifest_depth0.py (see closure).", size=8.5, fill=C_MUTED))
    out.append(t(1058, 546, "Legend: green=CI>0 lift; red=CI<0; grey/hatched=NO-LIFT.", size=8.6, fill=C_MUTED))
    return (
        "6-Stage Ablation Ladder L0..L5",
        "96-task paired bootstrap step CIs with NO-LIFT labels; legacy 22-task ladder shown as a separate, non-merged sealed source.",
        [("bands-and-fills", ""), ("control-baseline", ""), ("candidate-data", "\n".join(out)), ("annotations", "")],
        ["CIs-unadjusted", "C0/C1/C3-live-arms-absent", "single-model"],
        "4/5 step CIs computed; NO-LIFT marked honestly; legacy 22-task ladder separate.",
        ["CIs-unadjusted-for-multiplicity", "C0/C1/C3-live-arms-not-in-ladder", "legacy-22task-ladder-no-depth0-columns"],
    )


def chart03(src, d):
    p40 = d["plan40_full"]
    ov = p40["overall_pair"]
    fams = p40["family_pair_tests"]
    out = []
    x0, x1 = 300, 880
    zero = (x0 + x1) / 2
    half = (x1 - x0) / 2
    pp_max = 80.0
    def xv(v):
        return zero + (v / pp_max) * half
    y = 170
    row_h = 32
    out.append(t(48, 112, "Paired difference forest (L4_Recursive - L4_FlatControl, 96 tasks)", size=13, weight="bold"))
    out.append(t(48, 130, "solid = 95% bootstrap CI; dashed = Holm-step-down adjusted CI (alpha_i=0.05/(m-rank+1)); p = exact paired sign test", size=9.6, fill=C_MUTED))
    for v in [-80, -40, 0, 40, 80]:
        out.append(line(xv(v), y - 16, xv(v), y + 14 * row_h + 6, C_ZERO if v == 0 else C_GRID, 2 if v == 0 else 1))
        out.append(t(xv(v), y - 22, f"{v:+d}pp", size=9.5, anchor="middle", fill=C_MUTED))
    # overall row
    cy = y + row_h / 2
    out.append(t(x0 - 12, cy + 4, "overall L4R - L4F (n=96)", size=10, anchor="end", weight="bold"))
    out.append(line(xv(ov["ci95_pp"][0]), cy, xv(ov["ci95_pp"][1]), cy, C_ACCENT, 2.2))
    out.append(line(xv(ov["ci95_pp"][0]), cy - 5, xv(ov["ci95_pp"][0]), cy + 5, C_ACCENT, 2))
    out.append(line(xv(ov["ci95_pp"][1]), cy - 5, xv(ov["ci95_pp"][1]), cy + 5, C_ACCENT, 2))
    out.append(circle(xv(ov["mean_pp"]), cy, 5, C_ACCENT))
    out.append(t(x1 + 12, cy + 4, f"{ov['mean_pp']:+.2f} [{ov['ci95_pp'][0]:+.1f},{ov['ci95_pp'][1]:+.1f}] p={ov['sign_p']:.3f}", size=9.2, fill=C_TEXT, weight="bold"))
    y += row_h
    for ft in fams:
        cy = y + row_h / 2
        out.append(t(x0 - 12, cy + 4, f"{ft['family']} (n={ft['n']})", size=9.4, anchor="end"))
        # holm dashed wider
        out.append(line(xv(ft["holm_ci_pp"][0]), cy + 5, xv(ft["holm_ci_pp"][1]), cy + 5, C_CTRL, 1.4, "4 3"))
        out.append(line(xv(ft["ci95_pp"][0]), cy - 2, xv(ft["ci95_pp"][1]), cy - 2, C_CAND, 2))
        out.append(line(xv(ft["ci95_pp"][0]), cy - 7, xv(ft["ci95_pp"][0]), cy + 3, C_CAND, 2))
        out.append(line(xv(ft["ci95_pp"][1]), cy - 7, xv(ft["ci95_pp"][1]), cy + 3, C_CAND, 2))
        out.append(circle(xv(ft["mean_pp"]), cy - 2, 4, C_CAND))
        out.append(t(x1 + 12, cy + 4, f"{ft['mean_pp']:+.1f} [{ft['ci95_pp'][0]:+.1f},{ft['ci95_pp'][1]:+.1f}] p={ft['sign_p']:.3f} a={ft['holm_adj_p']:.3f}", size=8.7, fill=C_MUTED))
        y += row_h
    # C0 C1 C3 NODATA rows
    for cid in ("C0", "C1", "C3"):
        cy = y + row_h / 2
        out.append(t(x0 - 12, cy + 4, f"{cid} matched control (live)", size=9.6, anchor="end"))
        out.append(rect(x0, y + 5, x1 - x0, row_h - 10, "url(#nodataHatch)", C_NODATA, 1))
        out.append(t((x0 + x1) / 2, cy + 4, "NODATA:live-arm-not-in-7-stage-ladder", size=9.5, anchor="middle", fill=C_MUTED, weight="bold"))
        y += row_h
    # right verdict panel
    bx, by, bw, bh = 1110, 170, 250, 382
    kg_met = bool(ov.get("kg40_5_met"))
    kg_verdict = "MET (CI excludes 0; Holm families > 0)" if kg_met else "NOT MET (typed NODATA)"
    kg_color = C_GOOD if kg_met else C_BAD
    ci_excludes = bool(ov.get("kg40_5_ci_excludes_zero", ov["ci95_pp"][0] > 0.0))
    ci_phrase = "excludes 0" if ci_excludes else "includes 0"
    out.append(rect(bx, by, bw, bh, "#f7f9fb", C_GRID, 1))
    out.append(t(bx + 12, by + 22, "KG-40-5 verdict", size=11.5, weight="bold"))
    out.append(t(bx + 12, by + 44, kg_verdict, size=10.5, fill=kg_color, weight="bold"))
    out.append(t(bx + 12, by + 68, f"overall 95% CI [{ov['ci95_pp'][0]:+.1f},{ov['ci95_pp'][1]:+.1f}] {ci_phrase};", size=8.8, fill=C_TEXT))
    out.append(t(bx + 12, by + 84, f"exact sign p={ov['sign_p']:.3f}; min Holm adj p={ov['min_holm_adj_p']:.3f};", size=8.8, fill=C_TEXT))
    out.append(t(bx + 12, by + 100, f"families surviving Holm: {ov['families_surviving_holm']}/10.", size=8.8, fill=C_TEXT))
    for i, line_s in enumerate([
        "C2 = L4_FlatControl depth-0 arm;",
        "same request cap by construction, but",
        "measured prompt-token delta sum =",
        f"+{ov.get('prompt_delta_sum', p40['paired_l4']['prompt_tokens_api_delta_sum']):,} (unequal).",
        "C0/C1/C3 live arms: NODATA.",
        "CIs: 4000 deterministic bootstrap",
        "resamples; sign test exact binomial on",
        "nonzero paired deltas; Holm over 10",
        "families. No multiple-comparison-free",
        "significance claimed. Dashed CIs are",
        "bootstrap multiplicity-adjusted and",
        "can differ from the exact sign p-value.",
    ]):
        out.append(t(bx + 12, by + 130 + i * 18, line_s, size=8.4, fill=C_MUTED))
    top_fam = max(p40["family_pair_tests"], key=lambda f: f["mean_pp"])
    out.append(t(48, 646, "KG-40-5 threshold: lower 95% CI > 0 and Holm-corrected evidence required to claim recursion lift over equal-budget depth=0;", size=9.5, fill=C_MUTED))
    out.append(t(48, 666, f"observed overall delta {ov['mean_pp']:+.2f}pp (CI {ci_phrase}); {top_fam['family']} raw p={top_fam['sign_p']:.3f} but Holm adj p={top_fam['holm_adj_p']:.3f} -> {'significant' if top_fam['holm_adj_p'] < 0.05 else 'not significant'}.", size=9.5, fill=C_MUTED))
    out.append(t(48, 686, "C0/C1/C3 live arms are absent from the 7-stage ladder (plan-only metadata exists in plan40_manifest_honoring_static.json; not live evidence).", size=9.5, fill=C_MUTED))
    out.append(t(48, 706, "NODATA: C0/C1/C3 live arms; budget-equality not serialized; CIs unadjusted in chart 02; Holm-adjusted CIs use bootstrap alpha thresholds.", size=9.5, fill=C_MUTED))
    return (
        "Matched Controls Panel C0..C3 + depth=0",
        "C2 depth-0 paired forest with exact sign-test + Holm step-down adjustment and bootstrap CIs; C0/C1/C3 live arms typed NODATA.",
        [("bands-and-fills", ""), ("control-baseline", ""), ("candidate-data", "\n".join(out)), ("annotations", "")],
        ["C0/C1/C3-live-arms-absent", "budget-equality-not-serialized", "single-model", "KG-40-5", "Holm"],
        f"{ov['mean_pp']:+.2f}pp overall CI {ci_phrase}; {ov['families_surviving_holm']}/10 families survive Holm; KG-40-5 {'met' if kg_met else 'not met'}.",
        ["C0/C1/C3-live-arms-absent-from-ladder", "budget-equality-not-serialized", "bootstrap-CI-vs-exact-sign-test-method-difference"],
    )


def chart04(src, d):
    p40 = d["plan40_full"]
    ck = d["cpu_kernels"]
    settle = ck["wilson_plaquette_and_4energy_settle"]
    syn = ck["syntergic_field_fas_mg"]
    ev = d["eval_v2"]
    mut17 = ev["MUT_17_SETTLE_NON_CONTRACTIVE"]
    mut21 = ev["MUT_21_FRACTAL_SHEAF_ABI_CONFLICT"]
    out = []
    # Panel A
    out.append(t(48, 112, "A. 4-energy settle: scalar energy_init -> energy_final", size=12.5, weight="bold"))
    out.append(t(48, 130, "cpu_kernels_bench.jsonl: wilson_plaquette_and_4energy_settle (status OK)", size=9.3, fill=C_MUTED))
    px0, py0, py1 = 150, 160, 318
    def yA(v):
        return py1 - ((v + 60.0) / 200.0) * (py1 - py0)
    for v in [-50, 0, 50, 100]:
        out.append(line(120, yA(v), 640, yA(v), C_ZERO if v == 0 else C_GRID, 1.4 if v == 0 else 1))
        out.append(t(112, yA(v) + 4, f"{v}", size=9.5, anchor="end", fill=C_MUTED))
    out.append(rect(240, yA(float(settle["energy_init"])), 80, yA(0) - yA(float(settle["energy_init"])), C_CAND, "#ffffff", 1))
    out.append(rect(400, yA(0), 80, yA(float(settle["energy_final"])) - yA(0), C_CTRL, "#ffffff", 1))
    out.append(t(280, yA(float(settle["energy_init"])) - 8, f"{settle['energy_init']:.3f}", size=10.5, anchor="middle", weight="bold"))
    out.append(t(440, yA(float(settle["energy_final"])) + 18, f"{settle['energy_final']:.3f}", size=10.5, anchor="middle", weight="bold"))
    out.append(t(280, py1 + 18, "energy_init", size=9.5, anchor="middle"))
    out.append(t(440, py1 + 18, "energy_final", size=9.5, anchor="middle"))
    out.append(t(150, 358, f"delta = {float(settle['energy_final']) - float(settle['energy_init']):+.3f}; k_used={settle['k_used']}; res_final={settle['res_final']}; settle_status={settle['settle_status']}; rho={settle['rho']}", size=8.9, fill=C_MUTED))
    out.append(t(150, 376, "Only scalar init/final energy and final rho are serialized; per-term / per-step trajectories are NODATA.", size=8.9, fill=C_MUTED))
    # Panel B
    out.append(t(720, 112, "B. Syntergic FAS-MG field: speedups and residual", size=12.5, weight="bold"))
    out.append(t(720, 130, "cpu_kernels_bench.jsonl: syntergic_field_fas_mg (status OK)", size=9.3, fill=C_MUTED))
    bx0, bx1 = 930, 1320
    def xB(v):
        return bx0 + (v / 7.0) * (bx1 - bx0)
    for v in [0, 2, 4, 6]:
        out.append(line(xB(v), 160, xB(v), 260, C_GRID, 1))
        out.append(t(xB(v), 276, f"{v}", size=9, anchor="middle", fill=C_MUTED))
    for i, (lab, val, col) in enumerate([("work_speedup", float(syn["work_speedup"]), C_CAND), ("wall_speedup", float(syn["wall_speedup"]), C_ACCENT)]):
        y = 178 + i * 42
        out.append(t(722, y + 12, lab, size=9.5))
        out.append(rect(bx0, y, xB(val) - bx0, 18, col, "#ffffff", 1))
        out.append(t(xB(val) + 6, y + 13, f"{val:.3f}x", size=9.5, weight="bold"))
    out.append(t(720, 304, f"dirichlet_energy={syn['dirichlet_energy']}; levels={syn['levels']}; vcycles={syn['vcycles']}; rhat_wh={syn['rhat_wh']}", size=8.8))
    out.append(t(720, 322, f"residual={syn['residual']} (>1e-6 TARGET); AVX2 vs scalar max diff={syn['avx2_vs_scalar_max_diff']}", size=8.8))
    out.append(t(720, 340, "Observed residual exceeds the stated 1e-6 target; not claimed as target-met.", size=8.8, fill=C_MUTED))
    # Panel C contraction
    out.append(t(48, 394, "C. Banach contraction guard (rho) and halting status", size=12.5, weight="bold"))
    out.append(t(48, 412, "rho band rho<1 contractive; >=1 non-contractive; final rho only, no per-step rho trace", size=9.3, fill=C_MUTED))
    cx0, cx1, cy = 110, 630, 470
    def xC(v):
        return cx0 + (v / 1.4) * (cx1 - cx0)
    out.append(rect(xC(0), cy - 34, xC(1.0) - xC(0), 68, C_BAND, "none"))
    out.append(rect(xC(1.0), cy - 34, xC(1.4) - xC(1.0), 68, C_ZONE_RED, "none"))
    out.append(line(cx0, cy, cx1, cy, C_TEXT, 1.5))
    for v in [0.0, 0.25, 0.5, 0.75, 1.0, 1.25, 1.4]:
        out.append(line(xC(v), cy - 6, xC(v), cy + 6, C_MUTED, 1))
        out.append(t(xC(v), cy + 24, f"{v:.2f}", size=8.6, anchor="middle", fill=C_MUTED))
    out.append(circle(xC(0.75), cy, 7, C_GOOD, "#ffffff", 2))
    out.append(t(xC(0.75), cy - 46, "kernel rho=0.75 (settle_status=1)", size=9.2, anchor="middle", fill=C_GOOD, weight="bold"))
    out.append(cross(xC(1.25), cy, 7, C_BAD, 2.2))
    out.append(t(xC(1.25), cy - 46, "MUT_17 rho=1.25 (status=2, HELD)", size=9.2, anchor="middle", fill=C_BAD, weight="bold"))
    out.append(t(48, 548, f"Settled kernel: k_used={settle['k_used']}, res_final={settle['res_final']}; halting step index: NODATA:per-step-index-not-serialized.", size=8.9))
    out.append(t(48, 566, f"MUT_17 ev_v2 detail: {mut17['detail']} red_token={mut17['red_token']} verdict={mut17['verdict']}.", size=8.7, fill=C_MUTED))
    out.append(t(48, 584, "Per-step rho trajectory: NODATA:not-in-receipt. Only final rho values 0.75 (contractive) and 1.25 (rejected) are observed.", size=8.7, fill=C_MUTED))
    # Panel D live context energy
    out.append(t(720, 394, "D. Plan 40 live context-level Dirichlet energy by stage", size=12.5, weight="bold"))
    out.append(t(720, 412, "plan40_live_full_bench.json (96 rows/stage); context-level scalar, NOT settling", size=9.3, fill=C_MUTED))
    ex0, ex1, ey0, ey1 = 760, 1330, 438, 556
    def yD(v):
        return ey1 - (v / 5.2) * (ey1 - ey0)
    for v in [0, 2.5, 5.0]:
        out.append(line(ex0, yD(v), ex1, yD(v), C_GRID, 1))
        out.append(t(ex0 - 8, yD(v) + 4, f"{v:g}", size=8.8, anchor="end", fill=C_MUTED))
    step = (ex1 - ex0) / 7.0
    for i, st in enumerate(p40["stages"]):
        e = p40["energy"]["per_stage"][st]
        x = ex0 + i * step + step * 0.2
        bw = step * 0.6
        out.append(rect(x, yD(e["mean"]), bw, max(1.0, ey1 - yD(e["mean"])), C_CAND, "#ffffff", 1))
        out.append(line(x, yD(e["max"]), x + bw, yD(e["max"]), C_BAD, 2.2))
        out.append(t(x + bw / 2, ey1 + 16, st.split("_")[0] if st.startswith("L") else st, size=8.3, anchor="middle"))
        if e["mean"] > 0:
            out.append(t(x + bw / 2, yD(e["mean"]) - 5, f"{e['mean']:.3f}", size=8.2, anchor="middle", fill=C_MUTED))
    out.append(t(760, 592, f"nonzero rows {p40['energy']['nonzero_total']}/672 (L3/L4R/L4F/L5 each 13/96 nonzero; max 4.914097613); mean 0.428; max red cap.", size=8.6, fill=C_MUTED))
    out.append(t(760, 610, f"sheaf_h1_obstructions nonzero {p40['energy']['h1_nonzero_total']}/672 (L4R 11, L5 11; sum 36 max 2); holonomy nonzero {p40['energy']['holonomy_nonzero_total']}/672.", size=8.6, fill=C_MUTED))
    out.append(t(760, 628, f"MUT_21 sheaf ABI conflict: {mut21['detail']} ({mut21['verdict']}).", size=8.4, fill=C_MUTED))
    out.append(t(760, 644, f"E-V23 work ratio detail: {ev['E-V23']['detail']}.", size=8.2, fill=C_MUTED))
    # callout boxes
    for i, label in enumerate(["FEP trajectory", "Hopfield trajectory", "GHRR_Unbind trajectory", "Wilson_Plaquette trajectory"]):
        bx = 48 + i * 325
        out.extend(nodata_box(bx, 676, 305, 46, label, "NODATA:per-step-not-in-receipt", size=9.5))
    return (
        "4-Energy Settling & Contraction Trajectories",
        "Observed scalar settle energies, syntergic field speedups/residual, final rho contraction guard and live context-level Dirichlet fields; four per-term trajectories typed NODATA.",
        [("bands-and-fills", ""), ("control-baseline", ""), ("candidate-data", "\n".join(out)), ("annotations", "")],
        ["FEP/Hopfield/GHRR_Unbind/Wilson_Plaquette-per-step-trajectories-absent", "per-step-halting-index-absent", "target-residual-1e-6-not-met"],
        "kernel energy 112.142->-31.966, rho 0.75; syntergic residual 1.351e-6 (>1e-6 target); per-term trajectories NODATA.",
        ["per-term-4-energy-trajectories-not-in-receipt", "per-step-halting-index-not-in-receipt", "syntergic-residual-above-target", "plan40-live-energy-context-level-not-settling"],
    )


def chart05(src, d):
    p40 = d["plan40_full"]
    out = []
    # build points: L4 depth buckets + flat anchor + stage context points
    buckets = p40["depth_buckets"]
    l4r_buckets = [b for b in buckets if b["stage"] == "L4_Recursive"]
    flat_b = [b for b in buckets if b["stage"] == "L4_FlatControl"][0]
    stage_points = []
    for st in ["L0_RawNaive", "L1_ContextOs", "L2_ReasoningEngine", "L3_QuantumSyntergic",
               "L4_Recursive", "L4_FlatControl", "L5_TierAVulkanLatent"]:
        s = p40["per_stage"][st]
        stage_points.append({"stage": st, "acc": s["accuracy"], "total_tokens": s["total_tokens_api_mean"],
                             "latency_ms": s["latency_ms_mean"], "depth": None, "kind": "stage"})
    core = []
    for b in l4r_buckets:
        core.append({"label": f"L4 d{b['depth']}", "acc": b["accuracy"], "total_tokens": b["total_tokens_mean"],
                     "latency_ms": b["latency_ms_mean"], "n": b["n"], "depth": b["depth"], "kind": "bucket", "stage": "L4_Recursive"})
    core.append({"label": "C2 flat d0", "acc": flat_b["accuracy"], "total_tokens": flat_b["total_tokens_mean"],
                 "latency_ms": flat_b["latency_ms_mean"], "n": flat_b["n"], "depth": 0, "kind": "anchor", "stage": "L4_FlatControl"})

    def draw_panel(px0, px1, py0, py1, xmax, xlabel, xkey):
        out.append(t(px0, py0 - 40, xlabel, size=12.5, weight="bold"))
        def xv(v):
            return px0 + 48 + (v / xmax) * (px1 - px0 - 70)
        def yv(v):
            return py1 - v * (py1 - py0)
        for v in [0.0, 0.25, 0.5, 0.75, 1.0]:
            out.append(line(px0 + 48, yv(v), px1 - 20, yv(v), C_GRID, 1))
            out.append(t(px0 + 40, yv(v) + 4, f"{v * 100:.0f}%", size=8.8, anchor="end", fill=C_MUTED))
        ticks = [0, xmax * 0.25, xmax * 0.5, xmax * 0.75, xmax]
        for v in ticks:
            out.append(line(xv(v), py0, xv(v), py1, C_GRID, 0.5))
            out.append(t(xv(v), py1 + 18, f"{v:.0f}", size=8.5, anchor="middle", fill=C_MUTED))
        pts = sorted([(p["acc"], p[xkey]) for p in core], key=lambda q: (q[1], -q[0]))
        front = []
        best = -1.0
        for acc, xval in pts:
            if acc > best + 1e-12:
                front.append((xv(xval), yv(acc)))
                best = acc
        if len(front) > 1:
            out.append(polyline(front, C_ACCENT, 1.5, "5 4"))
        placed: list[tuple[float, float, float, float]] = []
        def text_box(x, y, s, size, anchor):
            w = len(s) * size * 0.58
            h = size * 1.05
            if anchor == "start":
                x0, x1 = x, x + w
            elif anchor == "middle":
                x0, x1 = x - w / 2, x + w / 2
            else:
                x0, x1 = x - w, x
            return (x0, y - h * 0.85, x1, y + h * 0.15)
        for v in [0.0, 0.25, 0.5, 0.75, 1.0]:
            placed.append(text_box(px0 + 40, yv(v) + 4, f"{v * 100:.0f}%", 8.8, "end"))
        for v in ticks:
            placed.append(text_box(xv(v), py1 + 18, f"{v:.0f}", 8.5, "middle"))
        def overlaps_box(b, other):
            return (b[0] < other[2] - 1 and other[0] < b[2] - 1 and
                    b[1] < other[3] - 1 and other[1] < b[3] - 1)
        def choose_label(cx, cy, lines, prefer_right):
            sides = ["right", "left"] if prefer_right else ["left", "right"]
            sides += ["above", "below"]
            for side in sides:
                for dy in (0, -18, 18, -36, 36, -54, 54):
                    if side in ("right", "left"):
                        ax = cx + 10 if side == "right" else cx - 10
                        anchor = "start" if side == "right" else "end"
                        xs = [ax, ax]
                        ys = [cy - 4 + dy, cy + 10 + dy]
                    elif side == "above":
                        anchor = "middle"
                        xs = [cx, cx]
                        ys = [cy - 26 + dy, cy - 12 + dy]
                    else:
                        anchor = "middle"
                        xs = [cx, cx]
                        ys = [cy + 18 + dy, cy + 32 + dy]
                    boxes = []
                    ok = True
                    for xx, yy, (s, size) in zip(xs, ys, lines):
                        b = text_box(xx, yy, s, size, anchor)
                        if b[0] < 0 or b[2] > 1400 or b[1] < 0 or b[3] > 850:
                            ok = False
                            break
                        if any(overlaps_box(b, pb) for pb in placed) or any(overlaps_box(b, pb) for pb in boxes):
                            ok = False
                            break
                        boxes.append(b)
                    if ok:
                        return anchor, xs, ys, boxes
            return "start", [cx + 10, cx + 10], [cy - 4, cy + 10], []
        for p in core:
            cx, cy = xv(p[xkey]), yv(p["acc"])
            if p["kind"] == "anchor":
                out.append(square(cx, cy, 13, C_CTRL, "#ffffff", 2))
                lines = [(f"{p['label']} (n={p['n']})", 8.8),
                         (f"{p['acc']*100:.2f}% tok {p['total_tokens']:.0f} lat {p['latency_ms']:.0f}ms", 7.6)]
                anchor, xs, ys, bxs = choose_label(cx, cy, lines, True)
                out.append(t(xs[0], ys[0], lines[0][0], size=lines[0][1], anchor=anchor, fill=C_CTRL, weight="bold"))
                out.append(t(xs[1], ys[1], lines[1][0], size=lines[1][1], anchor=anchor, fill=C_MUTED))
                placed.extend(bxs)
            else:
                out.append(circle(cx, cy, 7, C_CAND, "#ffffff", 2))
                lines = [(f"{p['label']} n={p['n']} {p['acc']*100:.1f}%", 8.5),
                         (f"tok {p['total_tokens']:.0f} lat {p['latency_ms']:.0f}ms", 7.4)]
                anchor, xs, ys, bxs = choose_label(cx, cy, lines, p["depth"] not in (0, 3))
                out.append(t(xs[0], ys[0], lines[0][0], size=lines[0][1], anchor=anchor, fill=C_TEXT))
                out.append(t(xs[1], ys[1], lines[1][0], size=lines[1][1], anchor=anchor, fill=C_MUTED))
                placed.extend(bxs)
        out.append(t(px0, py1 + 42, "dashed = dominance frontier over core points; core = L4_Recursive depth buckets + C2 flat anchor.", size=8.3, fill=C_MUTED))
    draw_panel(50, 680, 190, 460, 18000, "Mean total tokens (prompt+completion) vs accuracy (96 tasks)", "total_tokens")
    draw_panel(720, 1350, 190, 460, 15000, "Mean latency (ms) vs accuracy (96 tasks)", "latency_ms")
    # table
    ty = 540
    cols = [(60, "L4 bucket"), (230, "n"), (300, "accuracy"), (430, "total tok"), (560, "latency ms")]
    out.append(t(50, ty, "Depth/compute table (observed L4 buckets + C2 depth-0 anchor)", size=11, weight="bold"))
    ty += 24
    for x, lab in cols:
        out.append(t(x, ty, lab, size=9.3, weight="bold"))
    rows_tbl = []
    for b in l4r_buckets:
        rows_tbl.append((f"L4_Recursive depth={b['depth']}", b["n"], b["accuracy"], b["total_tokens_mean"], b["latency_ms_mean"], ""))
    rows_tbl.append(("L4_FlatControl depth=0 (C2)", flat_b["n"], flat_b["accuracy"], flat_b["total_tokens_mean"], flat_b["latency_ms_mean"], "anchor"))
    for i, (lab, n, acc, tok, lat, note) in enumerate(rows_tbl):
        y = ty + 22 + i * 22
        out.append(t(60, y, lab, size=9.2))
        out.append(t(230, y, str(n), size=9.2))
        out.append(t(300, y, f"{acc * 100:.2f}%", size=9.2))
        out.append(t(430, y, f"{tok:.1f}", size=9.2))
        out.append(t(560, y, f"{lat:.1f}", size=9.2))
        if note:
            out.append(t(700, y, note, size=9.2, fill=C_CTRL))
    prompt_delta = p40["paired_l4"]["prompt_tokens_api_delta_sum"]
    observed_depths = "/".join(str(b["depth"]) for b in p40["depth_buckets"] if b["stage"] == "L4_Recursive")
    out.append(t(50, 664, f"NODATA: no rows at depth=2; equal-budget anchor curve NODATA:budget-equality-not-enforced (request caps equal by construction; measured prompt delta {prompt_delta:+,} tokens).", size=9.2, fill=C_MUTED))
    out.append(t(50, 684, f"Depth buckets are observed recursive_depth_reached values ({observed_depths}), not requested max_depth; C2 anchor is L4_FlatControl (C2 mapped, not separate run).", size=9.2, fill=C_MUTED))
    out.append(t(50, 704, "Pareto frontier is descriptive and does not claim equal-budget dominance; single model only (LFM2.5-1.2B-Instruct Q8_0).", size=9.2, fill=C_MUTED))
    stage_means = " | ".join(
        f"{lab} {p40['per_stage'][st]['accuracy'] * 100:.2f}%"
        for lab, st in [("L0", "L0_RawNaive"), ("L1", "L1_ContextOs"),
                        ("L2", "L2_ReasoningEngine"), ("L3", "L3_QuantumSyntergic"),
                        ("L4R", "L4_Recursive"), ("L4F", "L4_FlatControl"),
                        ("L5", "L5_TierAVulkanLatent")])
    out.append(t(50, 724, f"Stage means for reference: {stage_means} (chart 02).", size=8.8, fill=C_MUTED))
    return (
        "Recursive Depth vs Compute Pareto Front",
        "L4 recursive rows bucketed by observed depth reached, with C2 depth-0 equal-request-budget anchor; no depth-2 rows exist.",
        [("bands-and-fills", ""), ("control-baseline", ""), ("candidate-data", "\n".join(out)), ("annotations", "")],
        ["no-rows-at-depth-2", "equal-budget-anchor-curve-NODATA", "single-model", "KG-40-5"],
        f"Observed depth buckets {observed_depths}; C2 depth-0 anchor square; depth=2 and equal-budget curve NODATA.",
        ["no-rows-at-depth-2", "equal-budget-anchor-curve-not-enforced", "depth-buckets-observed-not-requested-max-depth"],
    )


def chart06(src, d):
    ck = d["cpu_kernels"]
    ev = d["eval_v2"]
    tier = d["tier_a"]
    g = ck["ghrr_4x4_ablation"]
    w = ck["wilson_plaquette_and_4energy_settle"]
    p40 = d["plan40_full"]
    out = []
    # Panel A ordering sensitivity
    out.append(t(48, 112, "A. Ordering sensitivity sim(bind(A,B), bind(B,A))", size=12.5, weight="bold"))
    out.append(t(48, 130, "lower = more non-commutative; eval_v2 E-V19 ON/OFF and cpu kernel noncomm_sim", size=9.2, fill=C_MUTED))
    ax0, ay0, ay1 = 105, 170, 320
    vals = [
        ("E-V19 GHRR ON", float(ev["E-V19"]["knob_on"]), C_CAND),
        ("E-V19 commutative OFF", float(ev["E-V19"]["knob_off"]), C_CTRL),
        ("cpu kernel noncomm_sim", float(g["noncomm_sim"]), C_ACCENT),
    ]
    step = (640 - ax0) / len(vals)
    for i, (lab, val, col) in enumerate(vals):
        x = ax0 + i * step + step * 0.2
        bw = step * 0.56
        h = val * (ay1 - ay0)
        out.append(rect(x, ay1 - h, bw, max(1.0, h), col, "#ffffff", 1))
        out.append(t(x + bw / 2, ay1 - h - 8, f"{val:.4f}", size=9.4, anchor="middle", weight="bold"))
        out.append(t(x + bw / 2, ay1 + 18, lab, size=8.2, anchor="middle"))
    for v in [0, 0.5, 1.0]:
        out.append(line(ax0, ay1 - v * (ay1 - ay0), 640, ay1 - v * (ay1 - ay0), C_GRID, 1))
        out.append(t(ax0 - 8, ay1 - v * (ay1 - ay0) + 4, f"{v:.1f}", size=8.5, anchor="end", fill=C_MUTED))
    out.append(t(48, 352, f"E-V19 delta={ev['E-V19']['delta']} ({ev['E-V19']['verdict']}); kernel unbind_l={g['unbind_l']} max_unitarity_error={g['max_unitarity_error']}.", size=8.7, fill=C_MUTED))
    # Panel B ablation deltas
    out.append(t(720, 112, "B. GHRR ablation deltas (cpu_kernels_bench: ghrr_4x4_ablation)", size=12.5, weight="bold"))
    out.append(t(720, 130, "delta when each term is disabled; higher = larger measured effect", size=9.2, fill=C_MUTED))
    bx0, bx1 = 920, 1320
    deltas = [
        ("disable_ghrr", float(g["delta_disable_ghrr"])),
        ("disable_fhrr", float(g["delta_disable_fhrr"])),
        ("disable_permute", float(g["delta_disable_permute"])),
        ("disable_residual", float(g["delta_disable_residual"])),
    ]
    for i, (lab, val) in enumerate(deltas):
        y = 175 + i * 38
        out.append(t(722, y + 13, lab, size=9.2))
        out.append(rect(bx0, y, max(1.0, val * (bx1 - bx0)), 18, C_CTRL if "residual" in lab else C_CAND, "#ffffff", 1))
        out.append(t(min(bx1 + 8, 1310), y + 13, f"{val:.4f}", size=8.8, anchor="end" if val > 0.9 else "start", weight="bold"))
    out.append(t(720, 344, f"full_us={g['full_us']}; k_used/settle_status from chart 04; E-V19/E-V20 held.", size=8.7, fill=C_MUTED))
    # Panel C plaquettes holonomy
    out.append(t(48, 396, "C. Plaquette holonomy & contradictory cycle (log scale)", size=12.5, weight="bold"))
    out.append(t(48, 414, "consistent/flat near zero vs contradictory finite; values from sealed receipts", size=9.2, fill=C_MUTED))
    lx0, lx1, ly0, ly1 = 150, 600, 440, 630
    def logy(v):
        v = max(1e-9, v)
        return ly1 - ((math.log10(v) - (-8.0)) / 10.0) * (ly1 - ly0)
    for exp in [-8, -6, -4, -2, 0]:
        y = ly0 + ((0 - exp) / 10.0) * (ly1 - ly0) if False else ly1 - ((exp + 8) / 10.0) * (ly1 - ly0)
        out.append(line(lx0, y, lx1, y, C_GRID, 1))
        out.append(t(lx0 - 8, y + 4, f"1e{exp}", size=8.2, anchor="end", fill=C_MUTED))
    bars = [
        ("kernel consistent", float(w["holonomy_consistent"]), C_GOOD),
        ("E-V20 consistent", float(ev["E-V20"]["knob_on"]), C_GOOD),
        ("kernel contradictory", float(w["holonomy_contradictory"]), C_BAD),
        ("E-V20 contradictory", float(ev["E-V20"]["knob_off"]), C_BAD),
        ("MUT_16 frob error", float(ev["MUT_16_GHRR_CONTRADICTORY_CYCLE"]["detail"].split("=")[-1]), C_ACCENT),
    ]
    step = (lx1 - lx0) / len(bars)
    for i, (lab, val, col) in enumerate(bars):
        x = lx0 + i * step + step * 0.18
        bw = step * 0.62
        h = ly1 - logy(val)
        out.append(rect(x, logy(val), bw, max(1.2, h), col, "#ffffff", 1))
        out.append(t(x + bw / 2, logy(val) - 7, f"{val:.3g}", size=7.8, anchor="middle", weight="bold"))
        out.append(t(x + bw / 2, ly1 + 16, lab.split()[0], size=7.4, anchor="middle"))
        out.append(t(x + bw / 2, ly1 + 29, lab.split()[-1][:10], size=7.4, anchor="middle", fill=C_MUTED))
    nat = tier["wilson_plaquette_native"]
    out.append(t(48, 690, f"native wilson: flat_defect={nat['flat_defect']}, contradiction_defect={nat['contradiction_defect']}, flat_trace={nat['flat_holonomy_trace']}, contra_trace={nat['contradiction_holonomy_trace']}.", size=8.5, fill=C_MUTED))
    out.append(t(48, 708, f"MUT_16 detail: {ev['MUT_16_GHRR_CONTRADICTORY_CYCLE']['detail']} ({ev['MUT_16_GHRR_CONTRADICTORY_CYCLE']['verdict']}); kernel contradictory={w['holonomy_contradictory']}.", size=8.5, fill=C_MUTED))
    # Panel D G1 / OOD / histogram NODATA
    out.append(t(720, 396, "D. G1_NORM band [0.8x,1.2x], OOD & norm-radius histogram", size=12.5, weight="bold"))
    bx, by, bw, bh = 760, 450, 560, 70
    out.append(t(720, 430, "G1_NORM band: NODATA:no-norm-radius-samples-in-receipts", size=8.8, fill=C_MUTED))
    out.append(rect(bx + bw * 0.2 / 1.4, by, bw * 0.8 / 1.4, bh, C_BAND, "none"))
    out.append(line(bx, by + bh / 2, bx + bw, by + bh / 2, C_TEXT, 1.5))
    for v in [0.0, 0.8, 1.0, 1.2, 1.4]:
        x = bx + bw * (v / 1.4)
        out.append(line(x, by + bh - 6, x, by + bh + 6, C_MUTED, 1))
        out.append(t(x, by + bh + 20, f"{v:.1f}x", size=8.2, anchor="middle", fill=C_MUTED))
    out.append(t(bx + bw / 2, by + bh / 2 - 5, "NODATA:no-norm-radius-histogram", size=9, anchor="middle", fill=C_MUTED, weight="bold"))
    out.extend(nodata_box(720, 560, 270, 62, "OOD diagnostics", "NODATA:ood-not-in-receipts"))
    out.extend(nodata_box(1020, 560, 300, 62, "Confusion / OOD table", "NODATA:no-labelled-ood-rows"))
    out.append(t(720, 650, f"plan40 live plaquette_holonomy field: {p40['energy']['holonomy_nonzero_total']}/672 nonzero (all zero; not a GHRR/OOD measurement).", size=8.5, fill=C_MUTED))
    out.append(t(720, 668, "No G1 norm-radius samples, OOD abstention labels or confusion matrix exist in the sealed receipts.", size=8.5, fill=C_MUTED))
    out.append(t(720, 688, "Evidence is ordering/plaquette/ablation only; no GHRR OOD or norm-band claim is made.", size=8.5, fill=C_MUTED))
    out.append(t(48, 730, "Legend: blue=GHRR/consistent/ablation; orange=commutative; red=contradictory/rejected; log scale in panel C.", size=8.5, fill=C_MUTED))
    return (
        "GHRR 4x4 Non-Commutative vs Commutative & OOD Diagnostics",
        "Ordering asymmetry, GHRR ablation deltas and plaquette holonomy from sealed kernel receipts; OOD/G1 norm histogram absent.",
        [("bands-and-fills", ""), ("control-baseline", ""), ("candidate-data", "\n".join(out)), ("annotations", "")],
        ["OOD-not-in-receipt", "G1_NORM-norm-radius-histogram-not-in-receipt", "confusion-matrix-not-in-receipt"],
        "GHRR ON sim 0.0720 vs commutative OFF 1.0000; plaquette consistent ~2e-7 vs contradictory ~2.83; OOD/G1 NODATA.",
        ["OOD-abstention-not-in-receipt", "G1_NORM-norm-radius-histogram-not-in-receipt", "plan40-live-holonomy-all-zero"],
    )


def chart07(src, d):
    h = d["hpc_sweep"]
    rss = d["daemon_rss"]
    lc = d["longctx"]
    tier = d["tier_a"]
    out = []
    # Panel A throughput horizontal bars
    out.append(t(48, 112, "A. Throughput tok/s (log scale) — observed sealed rows", size=12.5, weight="bold"))
    out.append(t(48, 130, "cyber_llama_hpc_sweep.jsonl: CPU pinning A, Vulkan batch B, KV/flash C; separate configs, not matched pairs", size=8.8, fill=C_MUTED))
    cpu = {r["config"]: r for r in h["cpu_pinning"]}
    vb = {r["config"]: r for r in h["vulkan_batch"]}
    kf = {r["config"]: r for r in h["kv_flash"]}
    entries = [
        ("CPU 4t single_ccx", cpu["single_ccx_4"]["prefill_tok_s"], cpu["single_ccx_4"]["decode_tok_s"]),
        ("CPU 8t all_phys", cpu["all_phys_8"]["prefill_tok_s"], cpu["all_phys_8"]["decode_tok_s"]),
        ("CPU 16t SMT", cpu["all_smt_16"]["prefill_tok_s"], cpu["all_smt_16"]["decode_tok_s"]),
        ("GPU nb512/512", vb["nb512_nub512"]["prefill_tok_s"], vb["nb512_nub512"]["decode_tok_s"]),
        ("GPU q8_0 fa1 8K", kf["q8_0_fa1"]["prefill_tok_s"], kf["q8_0_fa1"]["decode_tok_s"]),
        ("GPU f16 fa0 8K", kf["f16_fa0"]["prefill_tok_s"], kf["f16_fa0"]["decode_tok_s"]),
    ]
    ax0, ax1 = 260, 660
    ay0 = 168
    def xLog(v):
        v = max(1.0, v)
        return ax0 + (math.log10(v) / 4.0) * (ax1 - ax0)
    for v in [1, 10, 100, 1000, 10000]:
        out.append(line(xLog(v), ay0 - 10, xLog(v), ay0 + len(entries) * 34 + 4, C_GRID, 1))
        out.append(t(xLog(v), ay0 + len(entries) * 34 + 20, str(v), size=8.2, anchor="middle", fill=C_MUTED))
    for i, (lab, pre, dec) in enumerate(entries):
        y = ay0 + i * 34
        out.append(t(48, y + 13, lab, size=9.0))
        out.append(rect(ax0, y, max(1.0, xLog(pre) - ax0), 10, C_CAND, "#ffffff", 0.8))
        out.append(rect(ax0, y + 13, max(1.0, xLog(dec) - ax0), 10, C_CTRL, "#ffffff", 0.8))
        out.append(t(xLog(pre) + 4, y + 9, f"{pre:.0f}", size=7.6, fill=C_CAND))
        out.append(t(xLog(dec) + 4, y + 22, f"{dec:.1f}", size=7.6, fill=C_CTRL))
    p8 = [r for r in h["parallel"] if r["parallel_sessions"] == 8][0]
    out.append(t(48, 404, f"Parallel P8 aggregate decode {p8['agg_decode_tok_s']:.1f} tok/s; prefill speedup vs unshared {p8['prefill_speedup_vs_unshared']:.1f}x (E_parallel_sessions).", size=8.4, fill=C_MUTED))
    out.append(t(48, 422, f"Speculative verify honest negative: {[r for r in h['beyond_ar'] if r.get('metric')=='speculative_verify'][0]['n_accepted']}/{ [r for r in h['beyond_ar'] if r.get('metric')=='speculative_verify'][0]['n_draft']} accepted, {[r for r in h['beyond_ar'] if r.get('metric')=='speculative_verify'][0]['speedup_vs_ar']:.4f}x vs AR.", size=8.4, fill=C_MUTED))
    # Panel B RSS & VRAM gauges
    out.append(t(720, 112, "B. Daemon RSS cap & VRAM headroom (mandatory lines)", size=12.5, weight="bold"))
    out.append(t(720, 130, "daemon_rss.json (self-sealed) + hpc sweep VRAM free + tier_a probe", size=9.0, fill=C_MUTED))
    # RSS gauge scale 0..300 MiB
    gx0, gx1 = 800, 1320
    def xR(v):
        return gx0 + (v / 300.0) * (gx1 - gx0)
    y = 180
    out.append(t(720, y - 10, f"Peak RSS {rss['max_rss_mib']:.2f} MiB vs 250 MiB cap", size=9.4, weight="bold"))
    out.append(rect(gx0, y, gx1 - gx0, 26, "#f3f4f6", C_GRID, 1))
    out.append(rect(gx0, y, xR(float(rss["max_rss_mib"])) - gx0, 26, C_GOOD, "none"))
    out.append(line(xR(float(rss["cap_mib"])), y - 8, xR(float(rss["cap_mib"])), y + 34, C_BAD, 2.2, "5 4"))
    out.append(t(xR(float(rss["cap_mib"])), y + 48, "cap 250 MiB", size=8.5, anchor="middle", fill=C_BAD))
    out.append(t(xR(float(rss["max_rss_mib"])) - 4, y + 17, f"{rss['max_rss_mib']:.2f} MiB", size=8.8, anchor="end", fill="#ffffff", weight="bold"))
    out.append(t(720, y + 52, f"within_cap={rss['within_cap']}; max_rss_kb={rss['max_rss_kb']}; observed {rss['timestamp_utc']}", size=8.4, fill=C_MUTED))
    # VRAM gauge: 0..9000 MiB total 8176, min free_after etc
    vram_total = float(lc["vram_total_mib"])
    free_vals = [float(r["vram_free_after_bytes"]) / 1048576.0 for r in h["long_context"] if r.get("vram_free_after_bytes")]
    lc_peaks = [max(float(v["prefill_vram_peak_bytes"]), float(v["decode_vram_peak_bytes"])) / 1048576.0 for v in lc["best_per_context"].values()]
    max_peak = max(lc_peaks)
    headroom = 512.0
    y2 = 280
    out.append(t(720, y2 - 10, f"VRAM: total {vram_total:.0f} MiB; max observed peak {max_peak:.0f} MiB; headroom vs 512 MiB required", size=9.2, weight="bold"))
    def xV(v):
        return gx0 + (v / 8500.0) * (gx1 - gx0)
    out.append(rect(gx0, y2, gx1 - gx0, 26, "#f3f4f6", C_GRID, 1))
    out.append(rect(gx0, y2, xV(vram_total) - gx0, 26, "#dbeafe", "none"))
    out.append(rect(gx0, y2, xV(max_peak) - gx0, 26, C_CTRL, "none"))
    # 512 MiB headroom required means free >=512; draw threshold line at 512 MiB free (near left) and label
    out.append(line(xV(512.0), y2 - 8, xV(512.0), y2 + 34, C_BAD, 2.2, "5 4"))
    out.append(t(xV(512.0), y2 + 48, "512 MiB headroom line (free >=512)", size=8.2, fill=C_BAD))
    out.append(t(xV(max_peak) + 6, y2 + 18, f"peak {max_peak:.0f} MiB", size=8.3, weight="bold"))
    out.append(t(720, y2 + 66, f"observed free-after min {min(free_vals):.1f} MiB (D nctx_32768); tier_a probe free {float(tier['vulkan_vram_probe']['free_bytes'])/1048576:.1f} MiB.", size=8.4, fill=C_MUTED))
    out.append(t(720, y2 + 82, "Shared GPU card: free/peak observed; process-attributed VRAM NODATA; halo from other lanes possible.", size=8.3, fill=C_MUTED))
    # Panel C TTFT longctx
    out.append(t(48, 454, "C. Long-context TTFT (ms, log scale) — long_context_sweep best_per_context", size=12.5, weight="bold"))
    out.append(t(48, 472, "single observed leaders per context; not replicated medians; host load 70-90, shared GPU", size=8.8, fill=C_MUTED))
    ctxs = sorted(lc["best_per_context"].keys(), key=lambda s: int(s))
    px0, px1, py0, py1 = 100, 660, 510, 670
    def xCtx(i):
        return px0 + (i / (len(ctxs) - 1)) * (px1 - px0)
    def yMs(v):
        v = max(1e3, v)
        return py1 - ((math.log10(v) - 3.0) / 2.0) * (py1 - py0)
    for v in [1000, 3000, 10000, 30000, 100000]:
        out.append(line(px0, yMs(v), px1, yMs(v), C_GRID, 1))
        out.append(t(px0 - 8, yMs(v) + 4, f"{v}", size=8.2, anchor="end", fill=C_MUTED))
    pre_pts, dec_pts = [], []
    for i, c in enumerate(ctxs):
        v = lc["best_per_context"][c]
        x = xCtx(i)
        pre_pts.append((x, yMs(float(v["prefill_ttft_ms"]))))
        dec_pts.append((x, yMs(float(v["decode_ttft_ms"]))))
        out.append(t(x, py1 + 18, f"{int(c)//1024 if int(c)>=1024 else c}{'K' if int(c)>=1024 else ''}", size=8.5, anchor="middle"))
    out.append(polyline(pre_pts, C_CAND, 2))
    out.append(polyline(dec_pts, C_CTRL, 2))
    for i, c in enumerate(ctxs):
        v = lc["best_per_context"][c]
        x = xCtx(i)
        yp = yMs(float(v["prefill_ttft_ms"]))
        yd = yMs(float(v["decode_ttft_ms"]))
        out.append(circle(x, yp, 4, C_CAND))
        out.append(circle(x, yd, 4, C_CTRL))
        out.append(t(x + 4, yp - 10, f"{float(v['prefill_ttft_ms']):.0f}", size=7.2, anchor="start", fill=C_CAND))
        out.append(t(x + 4, yd + 16, f"{float(v['decode_ttft_ms']):.0f}", size=7.2, anchor="start", fill=C_CTRL))
    out.append(t(48, 704, "Legend: blue = prefill TTFT; orange = decode TTFT (ms); black values = observed ms; x = context (4096..65536).", size=8.5, fill=C_MUTED))
    out.append(t(48, 720, "NODATA: paired GPU-vs-CPU same-prompt arm; hpc sweep TTFT field; process-attributed VRAM; clean clock regime.", size=8.5, fill=C_MUTED))
    # Panel D VRAM peak per context bars
    out.append(t(720, 454, "D. VRAM peak by context (MiB) & rss/vram feasibility", size=12.5, weight="bold"))
    out.append(t(720, 472, "best_per_context prefill peak; total 8176 MiB; threshold line = 512 MiB headroom (total-512)", size=8.8, fill=C_MUTED))
    bx0, by0, by1 = 820, 520, 660
    def yVp(v):
        return by1 - (v / 3000.0) * (by1 - by0)
    for v in [0, 1000, 2000, 3000]:
        out.append(line(bx0 - 10, yVp(v), 1330, yVp(v), C_GRID, 1))
        out.append(t(bx0 - 18, yVp(v) + 4, str(v), size=8.2, anchor="end", fill=C_MUTED))
    step = (1330 - bx0) / len(ctxs)
    for i, c in enumerate(ctxs):
        v = lc["best_per_context"][c]
        peak = float(v["prefill_vram_peak_bytes"]) / 1048576.0
        x = bx0 + i * step + step * 0.2
        bw = step * 0.58
        out.append(rect(x, yVp(peak), bw, max(1.0, by1 - yVp(peak)), C_CAND, "#ffffff", 1))
        out.append(t(x + bw / 2, yVp(peak) - 6, f"{peak:.0f}", size=8.0, anchor="middle"))
        out.append(t(x + bw / 2, by1 + 16, c, size=8.0, anchor="middle"))
    out.append(line(820, yVp(vram_total - 512.0), 1330, yVp(vram_total - 512.0), C_BAD, 2, "5 4"))
    out.append(t(1328, yVp(vram_total - 512.0) - 8, "min headroom 512 MiB (total-512)", size=8.0, anchor="end", fill=C_BAD))
    out.append(t(720, 696, f"VRAM headroom = total {vram_total:.0f} - max peak {max_peak:.0f} = {vram_total - max_peak:.0f} MiB >> 512 MiB; daemon RSS within 250 cap.", size=8.5, fill=C_MUTED))
    return (
        "Vulkan cyber-llama RX 6600 vs CPU Roofline",
        "Observed CPU/Vulkan throughput, long-context TTFT/VRAM peeks, RSS cap and VRAM headroom lines; no paired GPU-vs-CPU arm.",
        [("bands-and-fills", ""), ("control-baseline", ""), ("candidate-data", "\n".join(out)), ("annotations", "")],
        ["no-paired-gpu-vs-cpu-arm", "hpc-sweep-ttft-absent", "process-vram-attribution-absent", "clean-clock-regime-absent"],
        "RSS 199.81<=250; max VRAM peak 2296/8176 MiB; throughput observed (not paired); TTFT from longctx; paired roofline NODATA.",
        ["no-paired-gpu-vs-cpu-same-prompt-arm", "TTFT-only-in-long-context-receipt", "process-attributed-VRAM-absent", "shared-GPU-and-load-contention"],
    )


def chart08(src, d):
    ck = d["cpu_kernels"]
    ev = d["eval_v2"]
    tier = d["tier_a"]
    w12 = d["wave12_recheck"]
    ms = d["manifest_static"]
    p40 = d["plan40_full"]
    out = []
    # CW matrix entries (status, short evidence)
    cws = [
        ("CW_40_01", "clean-room token gate", "NODATA", "no gate outcome in sealed receipts"),
        ("CW_40_02", "unknown relation predicate", "NODATA", "no unknown-predicate outcome in receipts"),
        ("CW_40_03", "reasoning mode knob", "OBSERVED", f"E-V17 d={ev['E-V17']['delta']} HELD; E-V18 d={ev['E-V18']['delta']} HELD"),
        ("CW_40_04", "perspective conflict guard", "PARTIAL", f"E-V22 anti-pop d={ev['E-V22']['delta']} HELD"),
        ("CW_40_05", "syntergic field convergence", "PARTIAL", f"residual {ck['syntergic_field_fas_mg']['residual']:.3g} >1e-6; AVX2==scalar 0"),
        ("CW_40_06", "GHRR non-commutativity", "OBSERVED", f"noncomm_sim={ck['ghrr_4x4_ablation']['noncomm_sim']:.4f}; E-V19 d={ev['E-V19']['delta']:.3f}"),
        ("CW_40_07", "4-energy term sensitivity", "PARTIAL", f"ablation d ghrr={ck['ghrr_4x4_ablation']['delta_disable_ghrr']:.3f} fhrr={ck['ghrr_4x4_ablation']['delta_disable_fhrr']:.3f}"),
        ("CW_40_08", "RLS zero-alloc update", "NODATA", "no allocation counter in receipts"),
        ("CW_40_09", "RecursionBudget caps", "NODATA", "no over-budget cap outcome in receipts"),
        ("CW_40_10", "cycle_hash_set trap", "OBSERVED", f"MUT_18 {ev['MUT_18_RECURSIVE_CYCLE_BLOCK']['detail']} HELD"),
        ("CW_40_11", "Banach rho<1 guard", "OBSERVED", f"kernel rho={ck['wilson_plaquette_and_4energy_settle']['rho']}; MUT_17 {ev['MUT_17_SETTLE_NON_CONTRACTIVE']['detail']} HELD"),
        ("CW_40_12", "masked subtree corrupt SHA", "NODATA", "no corrupted-handle outcome in receipts"),
        ("CW_40_13", "cyber-llama dlopen absence", "NODATA", "no absent-library outcome in receipts"),
        ("CW_40_14", "cyber_llama_ext ABI mismatch", "NODATA", "no mismatched-ABI outcome in receipts"),
        ("CW_40_15", "matched depth=0 enforcement", "OBSERVED", "wave12 recheck on old ladder -> NODATA:missing-depth0-control"),
        ("CW_40_16", "C0..C3 matched-control gate", "PARTIAL", "static receipt: missing->NODATA:missing-matched-control; tamper->RED:invalid-matched-control"),
        ("CW_40_17", "PNG/SVG receipt tamper check", "PARTIAL", "source seal tamper probes rejected; report artifact tamper in closure verifier"),
        ("CW_40_18", "producer != judge commit", "NODATA", "no WAL producer/judge outcome in receipts"),
    ]
    # summary counts
    st_count = {"OBSERVED": sum(1 for c in cws if c[2] == "OBSERVED"),
                "PARTIAL": sum(1 for c in cws if c[2] == "PARTIAL"),
                "NODATA": sum(1 for c in cws if c[2] == "NODATA")}
    out.append(t(48, 112, "Cut-wire matrix (3 cols x 6 rows): status derived only from cited sealed receipts", size=12.5, weight="bold"))
    out.append(t(48, 130, f"OBSERVED={st_count['OBSERVED']}  PARTIAL={st_count['PARTIAL']}  NODATA={st_count['NODATA']}  (no GREEN / no fabricated CW pass)", size=9.6, fill=C_MUTED))
    x0, y0, cw, ch = 40, 150, 283, 76
    fill_by = {"OBSERVED": "#e8f5ee", "PARTIAL": "#fef3c7", "NODATA": "url(#nodataHatch)"}
    stroke_by = {"OBSERVED": C_GOOD, "PARTIAL": C_CTRL, "NODATA": C_NODATA}
    for idx, (cid, label, status, evid) in enumerate(cws):
        col = idx % 3
        row = idx // 3
        x = x0 + col * cw
        y = y0 + row * ch
        out.append(rect(x, y, cw - 6, ch - 5, fill_by[status], stroke_by[status], 1.2))
        out.append(t(x + 8, y + 16, f"{cid}  {label}", size=9.3, weight="bold"))
        out.append(t(x + 8, y + 32, status, size=8.8, fill=stroke_by[status], weight="bold"))
        # wrap evidence into up to 3 lines <= 50 chars, preserving every word
        words = evid.split()
        lines_w = []
        cur = ""
        for wd in words:
            cand = (cur + " " + wd).strip()
            if len(cand) <= 50 or not cur:
                cur = cand
            elif len(lines_w) < 2:
                lines_w.append(cur)
                cur = wd
            else:
                lines_w.append(cur)
                cur = wd
        if cur:
            lines_w.append(cur)
        for li, line_s in enumerate(lines_w[:3]):
            out.append(t(x + 8, y + 47 + li * 11, line_s, size=7.2, fill=C_TEXT))
    # right verification panel
    rx, ry, rw = 920, 150, 440
    out.append(t(910, 112, "Seal & tamper verification (OBSERVED)", size=12.5, weight="bold"))
    out.append(t(910, 130, "all cited sources self-sealed; tamper probes recomputed on deep copies", size=8.8, fill=C_MUTED))
    out.append(rect(rx, ry, rw, 465, "#f7f9fb", C_GRID, 1))
    lines = [
        f"plan40_live_full_bench: payload seal verified=True; rows=672",
        f"  tamper probe rejected={src['plan40_full']['tamper_probe']['rejected']}; file {src['plan40_full']['file_sha256'][:16]}...",
        f"JSONL row seals: total verified={sum(src[k]['row_seals_verified'] for k in ('baseline_v2','ablation22','cpu_kernels','eval_v2','hpc_sweep','tier_a'))}, bad=0",
        f"baseline_v2 rows={src['baseline_v2']['rows']} tamper_ok={src['baseline_v2']['tamper_probe']['rejected']}",
        f"ablation22 rows={src['ablation22']['rows']} tamper_ok={src['ablation22']['tamper_probe']['rejected']}",
        f"cpu_kernels rows={src['cpu_kernels']['rows']} tamper_ok={src['cpu_kernels']['tamper_probe']['rejected']}",
        f"eval_v2 rows={src['eval_v2']['rows']} tamper_ok={src['eval_v2']['tamper_probe']['rejected']}",
        f"hpc_sweep rows={src['hpc_sweep']['rows']} tamper_ok={src['hpc_sweep']['tamper_probe']['rejected']}",
        f"tier_a rows={src['tier_a']['rows']} tamper_ok={src['tier_a']['tamper_probe']['rejected']}",
        f"daemon_rss payload seal verified=True; tamper_ok={src['daemon_rss']['tamper_probe']['rejected']}",
        f"longctx payload seal verified=True; tamper_ok={src['longctx']['tamper_probe']['rejected']}",
        f"manifest_static trailing seal verified=True; tamper_ok={src['manifest_static']['tamper_probe']['rejected']}",
        f"wave12_recheck payload seal verified=True; tamper_ok={src['wave12_recheck']['tamper_probe']['rejected']}",
        f"plan40 static checks: total={ms['checks_total']} failures={ms['checks_failures']}; synthetic={ms['synthetic']}",
        f"plan40 live rows: {p40['rows']} tasks={p40['tasks']} truncated={p40['truncated']}",
        f"wave12 depth0/control finding: {[f['id'] for f in w12['plan40_findings'] if f.get('status')=='FAIL'][:2]}",
        "No CW outcome claimed beyond the cited sealed receipts or",
        "structural report checks; NODATA is never rendered as pass.",
    ]
    for i, s in enumerate(lines):
        out.append(t(rx + 12, ry + 22 + i * 22, s, size=8.2 if len(s) > 80 else 8.7, fill=C_MUTED if "NODATA" in s or "No CW" in s else C_TEXT))
    out.append(t(48, 640, "Legend: green=OBSERVED evidence; yellow=PARTIAL evidence; hatched=NODATA (no recorded outcome).", size=9.2, fill=C_MUTED))
    out.append(t(48, 662, "No fault-injection campaign was run by this report; statuses map existing sealed receipt outcomes only.", size=9.2, fill=C_MUTED))
    out.append(t(48, 684, "CW_40_15/16 evidence is a static/legacy verifier receipt, not a live model arm; CW_40_17 artifact tamper is sealed in the closure receipt.", size=9.2, fill=C_MUTED))
    out.append(t(48, 706, "NODATA: CW_40_01/02/08/09/12/13/14/18 outcome not in any cited sealed receipt; partial cells lack full described fault-injection.", size=9.2, fill=C_MUTED))
    return (
        "Cut-Wire & Mutant Catch Scorecard CW_40_01..18",
        "18-cell scorecard mapping only actual sealed receipt outcomes; typed NODATA where no cutwire outcome exists.",
        [("bands-and-fills", ""), ("control-baseline", ""), ("candidate-data", "\n".join(out)), ("annotations", "")],
        ["CW_40_01/02/08/09/12/13/14/18-outcomes-absent", "partial-cells-not-full-fault-injection"],
        f"OBSERVED={st_count['OBSERVED']} PARTIAL={st_count['PARTIAL']} NODATA={st_count['NODATA']}; source seals tamper-probed.",
        ["CW-outcomes-absent-for-8-cells", "partial-cells-lack-full-fault-injection", "no-live-cutwire-campaign-run"],
    )


CHART_FUNCS = {
    "01": chart01, "02": chart02, "03": chart03, "04": chart04,
    "05": chart05, "06": chart06, "07": chart07, "08": chart08,
}


# ---------------------------------------------------------------------------
# report + manifest
# ---------------------------------------------------------------------------
def build_report(src, d, data, svg_hashes, png_hashes, identical_text):
    p40 = d["plan40_full"]
    md = []
    md.append("# Plan 40 eight-chart report (sealed multi-source)")
    md.append("")
    md.append("Status: **OBSERVED:8-chart-report-hash-bound-with-typed-nodata**. No GREEN or quality claim is made; "
              "missing measurements are typed `NODATA`. This is a NEW report (`reports/plan40_eight_chart/`); "
              "the prior `reports/plan40/` set and its sealed closure receipt are left untouched.")
    md.append("")
    md.append("## Why this new report exists")
    md.append("")
    md.append("- Independent verification flagged `P40-CHART-REPORT` (`8-chart SVG+PNG report requirement partial`), "
              "because the prior 8 charts were bound to a single receipt and several mandatory overlays were NODATA.")
    md.append("- This report binds 8 SVG + 8 PNG (2x retina, 2800x1700) to multiple ACTUAL sealed receipts, "
              "populates mandatory overlays where measurements exist, and leaves only genuinely absent data as typed NODATA.")
    md.append("- It does not edit existing sealed receipts, charts, source, tests, Make/CMake, plans or docs.")
    md.append("")
    md.append("## Source receipts (seals verified before render)")
    md.append("")
    md.append("| key | path | bytes | sha256 | seal | rows |")
    md.append("|---|---|---:|---|---|---:|")
    for key, meta in src.items():
        rows = meta.get("rows")
        rows_s = "-" if rows is None else str(rows)
        if meta["kind"] == "jsonl":
            seal_s = f"row seals {meta['row_seals_verified']}/{meta['rows']} (bad {meta['row_seals_bad']}); tamper rejected {meta['tamper_probe']['rejected']}"
        elif "trailing" in meta.get("seal_scheme", ""):
            seal_s = f"trailing receipt_sha256 verified {meta.get('payload_sha256_verified')}; tamper rejected {meta['tamper_probe']['rejected']}"
        else:
            seal_s = f"payload_sha256 verified {meta.get('payload_sha256_verified')}; tamper rejected {meta['tamper_probe']['rejected']}"
        md.append(f"| `{key}` | `{meta['path']}` | {meta['bytes']} | `{meta['file_sha256']}` | {seal_s} | {rows_s} |")
    md.append("")
    md.append("## Chart contract (8 SVG + 8 PNG, 2x retina)")
    md.append("")
    md.append("| # | chart | sources | SVG sha256 | PNG sha256 | NODATA |")
    md.append("|---|---|---|---|---|---|")
    chart_sources = {
        "01": ["baseline_v2", "plan40_full"],
        "02": ["plan40_full", "ablation22"],
        "03": ["plan40_full", "manifest_static"],
        "04": ["cpu_kernels", "eval_v2", "plan40_full"],
        "05": ["plan40_full"],
        "06": ["cpu_kernels", "eval_v2", "tier_a", "plan40_full"],
        "07": ["hpc_sweep", "tier_a", "daemon_rss", "longctx"],
        "08": ["cpu_kernels", "eval_v2", "tier_a", "wave12_recheck", "manifest_static", "plan40_full"],
    }
    chart_nodata = {
        "01": "baseline-vs-Plan40-not-controlled; baseline gemma-longctx NODATA; C0/C1/C3 live arms; single Plan40 model",
        "02": "CIs unadjusted; C0/C1/C3 live arms absent; legacy 22-task no depth0 columns",
        "03": "C0/C1/C3 live arms; budget equality not serialized",
        "04": "per-term FEP/Hopfield/GHRR_Unbind/Wilson_Plaquette trajectories; halting step index; residual above 1e-6 target",
        "05": "no depth=2 rows; equal-budget anchor curve not enforced",
        "06": "OOD abstention; G1 norm-radius histogram; confusion matrix; live holonomy all zero",
        "07": "no paired GPU-vs-CPU arm; hpc TTFT absent; process VRAM attribution; clean clock regime",
        "08": "CW_40_01/02/08/09/12/13/14/18 outcomes absent; partial cells lack full fault injection",
    }
    for cid, slug, title in CHART_DEFS:
        md.append(f"| {cid} | {title} | {', '.join(chart_sources[cid])} | `{svg_hashes[cid]}` | `{png_hashes.get(cid, 'NODATA:no-png')}` | {chart_nodata[cid]} |")
    md.append("")
    md.append("## Baseline vs Plan 40 matrix (chart 01)")
    md.append("")
    md.append("Baseline source: `reports/receipts/archive/lmstudio_ab_v2_24task.jsonl` (144 rows; 3 models; 6 families; "
              "24 tasks/model x 2 conditions; timestamps 2026-12-21T22:55Z..23:00Z). `NODATA:lmstudio-http-400` = 4 rows in "
              "gemma-4-e4b baseline; cell is hatched and excluded from comparable cells/deltas.")
    md.append("")
    md.append(f"- comparable cells: {d['baseline_v2']['comparable_cells']}; regressions: {d['baseline_v2']['regressions']}; "
              f"baseline NODATA cells: {d['baseline_v2']['nodata_cells']}")
    md.append("- model totals (pass/rows; baseline -> enhanced): " + "; ".join(
        f"{m} {v['baseline_naive']['pass']}/{v['baseline_naive']['rows']} (ok {v['baseline_naive']['ok']}) -> "
        f"{v['cyber_harness_enhanced']['pass']}/{v['cyber_harness_enhanced']['rows']}"
        for m, v in d['baseline_v2']['model_totals'].items()))
    md.append("- Plan 40 live 96-task matrix (single model LFM2.5-1.2B-Instruct Q8_0): L0/L4R/L4F/L5 per-family pass/n shown in chart 01; "
              "not a controlled head-to-head with baseline because serving stack and task panel differ.")
    md.append("")
    md.append("## Plan 40 live 96-task ladder and matched depth-0 pair (charts 02/03)")
    md.append("")
    md.append("| stage | pass/rows | accuracy | mean latency ms | total tokens mean |")
    md.append("|---|---:|---:|---:|---:|")
    for st in p40["stages"]:
        s = p40["per_stage"][st]
        md.append(f"| `{st}` | {s['pass']}/{s['rows']} | {s['accuracy']*100:.2f}% | {s['latency_ms_mean']:.1f} | {s['total_tokens_api_mean']:.1f} |")
    md.append("")
    md.append("Ladder steps (paired bootstrap 4000 resamples, fixed seed; NO-LIFT when CI includes 0):")
    md.append("")
    md.append("| stage | delta pp | 95% CI delta (pp) | verdict |")
    md.append("|---|---:|---|---|")
    for step in p40["ladder_steps"]:
        md.append(f"| `{step['stage']}` | {step['delta_pp']:+.2f} | [{step['ci95_delta_pp'][0]:+.2f}, {step['ci95_delta_pp'][1]:+.2f}] | {'NO-LIFT' if step['no_lift'] else 'lift'} |")
    md.append("")
    ov = p40["overall_pair"]
    md.append(f"C2 depth-0 paired L4_Recursive - L4_FlatControl: {ov['pairs']} pairs; delta sum {ov['delta_sum']:+d}; "
              f"mean {ov['mean_pp']:+.2f} pp (95% CI [{ov['ci95_pp'][0]:+.2f}, {ov['ci95_pp'][1]:+.2f}] pp); "
              f"exact sign p={ov['sign_p']:.4f}; KG-40-5 met={ov['kg40_5_met']}; min Holm adj p={ov['min_holm_adj_p']:.4f}; "
              f"families surviving Holm={ov['families_surviving_holm']}/10.")
    md.append("")
    md.append("| family | n | mean pp | 95% CI pp | exact sign p | Holm rank | Holm adj p | Holm CI pp |")
    md.append("|---|---:|---:|---|---:|---:|---:|---|")
    for ft in p40["family_pair_tests"]:
        md.append(f"| {ft['family']} | {ft['n']} | {ft['mean_pp']:+.2f} | [{ft['ci95_pp'][0]:+.1f}, {ft['ci95_pp'][1]:+.1f}] | {ft['sign_p']:.4f} | {ft['holm_rank']} | {ft['holm_adj_p']:.4f} | [{ft['holm_ci_pp'][0]:+.1f}, {ft['holm_ci_pp'][1]:+.1f}] |")
    md.append("")
    md.append(f"Pair budget observed deltas: prompt tokens {p40['paired_l4']['prompt_tokens_api_delta_sum']:+d} sum "
              f"(equal in {p40['paired_l4']['pairs_prompt_tokens_api_equal']}/96 pairs); completion tokens "
              f"{p40['paired_l4']['completion_tokens_api_delta_sum']:+d} sum (equal in {p40['paired_l4']['pairs_completion_tokens_api_equal']}/96); "
              f"latency {p40['paired_l4']['latency_ms_delta_sum']:+.1f} ms sum. Request caps equal by construction, measured consumption unequal -> "
              "`NODATA:budget-equality-not-enforced`.")
    md.append("")
    md.append("C0/C1/C3 live arms: `NODATA:live-arm-not-in-7-stage-ladder`; static plan-only checks in "
              "`plan40_manifest_honoring_static.json` are synthetic (`synthetic=true`, `live_model_evidence=false`) and are not treated as live evidence.")
    md.append("")
    md.append("## Four-energy / contraction / GHRR / plaquette (charts 04/06)")
    md.append("")
    md.append(f"- `wilson_plaquette_and_4energy_settle`: energy_init {ck_val(d,'energy_init')}, energy_final {ck_val(d,'energy_final')}, rho {ck_val(d,'rho')}, k_used {ck_val(d,'k_used')}, res_final {ck_val(d,'res_final')}, settle_status {ck_val(d,'settle_status')}.")
    md.append(f"- `syntergic_field_fas_mg`: dirichlet_energy {ck_val(d,'dirichlet_energy')}, residual {ck_val(d,'residual')} (above 1e-6 TARGET), levels {ck_val(d,'levels')}, vcycles {ck_val(d,'vcycles')}, AVX2-vs-scalar max diff {ck_val(d,'avx2_vs_scalar_max_diff')}.")
    md.append(f"- `ghrr_4x4_ablation`: noncomm_sim {ck_val(d,'noncomm_sim')}, unbind_l {ck_val(d,'unbind_l')}, max_unitarity_error {ck_val(d,'max_unitarity_error')}, delta_disable_ghrr {ck_val(d,'delta_disable_ghrr')}, delta_disable_fhrr {ck_val(d,'delta_disable_fhrr')}, delta_disable_permute {ck_val(d,'delta_disable_permute')}, delta_disable_residual {ck_val(d,'delta_disable_residual')}.")
    md.append(f"- `eval_v2_kernels`: E-V19 GHRR ON {d['eval_v2']['E-V19']['knob_on']} vs OFF {d['eval_v2']['E-V19']['knob_off']} (`{d['eval_v2']['E-V19']['verdict']}`); E-V20 holonomy ON {d['eval_v2']['E-V20']['knob_on']} vs OFF {d['eval_v2']['E-V20']['knob_off']} (`{d['eval_v2']['E-V20']['verdict']}`); MUT_16 {d['eval_v2']['MUT_16_GHRR_CONTRADICTORY_CYCLE']['detail']}; MUT_17 {d['eval_v2']['MUT_17_SETTLE_NON_CONTRACTIVE']['detail']}.")
    md.append(f"- plan40 live context-level `syntergic_dirichlet_energy`: {p40['energy']['nonzero_total']}/672 nonzero (L3/L4R/L4F/L5 each 13/96; max 4.914097613); "
              f"`plaquette_holonomy`: {p40['energy']['holonomy_nonzero_total']}/672 nonzero (all zero); `sheaf_h1_obstructions`: {p40['energy']['h1_nonzero_total']}/672 nonzero.")
    md.append("- Per-term trajectories (FEP, Hopfield, GHRR_Unbind, Wilson_Plaquette), per-step halting index, per-step rho trajectory, OOD labels, G1 norm-radius histogram and confusion matrix: typed NODATA.")
    md.append("")
    md.append("## Vulkan / CPU roofline, RSS and VRAM (chart 07)")
    md.append("")
    md.append(f"- daemon RSS: {d['daemon_rss']['max_rss_mib']} MiB vs cap {d['daemon_rss']['cap_mib']} MiB; within_cap={d['daemon_rss']['within_cap']}; kb={d['daemon_rss']['max_rss_kb']}; {d['daemon_rss']['timestamp_utc']}.")
    md.append(f"- long-context best_per_context (observed leaders, not replicated medians) TTFT ms / VRAM peak MiB: " + "; ".join(
        f"{ctx}: prefill {v['prefill_ttft_ms']} ms ({v['prefill_vram_peak_bytes']/1048576:.1f} MiB), decode {v['decode_ttft_ms']} ms ({v['decode_vram_peak_bytes']/1048576:.1f} MiB)"
        for ctx, v in d['longctx']['best_per_context'].items()))
    md.append(f"- HPC sweep throughput rows (selected): CPU 4t {d['hpc_sweep']['cpu_pinning'][0]['prefill_tok_s']:.1f}/{d['hpc_sweep']['cpu_pinning'][0]['decode_tok_s']:.1f} tok/s prefill/decode; "
              f"Vulkan nb512_nub512 {d['hpc_sweep']['vulkan_batch'][2]['prefill_tok_s']:.1f}/{d['hpc_sweep']['vulkan_batch'][2]['decode_tok_s']:.1f}; "
              f"q8_0_fa1 {d['hpc_sweep']['kv_flash'][2]['prefill_tok_s']:.1f}/{d['hpc_sweep']['kv_flash'][2]['decode_tok_s']:.1f}; "
              f"P8 aggregate decode {d['hpc_sweep']['parallel'][3]['agg_decode_tok_s']:.1f}; "
              f"VRAM total {d['longctx']['vram_total_mib']:.0f} MiB.")
    md.append("- No paired same-prompt GPU-vs-CPU control, no process-attributed VRAM, no hpc-sweep TTFT field, shared-card/host contention; honest negative speculative verify 0/5 accepted (0.3465x vs AR).")
    md.append("")
    md.append("## Cut-wire scorecard (chart 08)")
    md.append("")
    md.append("Statuses map actual sealed receipt outcomes only; no fault-injection campaign was run by this report. "
              "Cells with no receipt outcome are `NODATA`; partial cells lack the full described fault-injection.")
    md.append("")
    md.append("| CW | facet | status | evidence |")
    md.append("|---|---|---|---|")
    cw_rows = manifest_cw_rows(src, d)
    for cid, label, status, evid in cw_rows:
        md.append(f"| {cid} | {label} | {status} | {evid} |")
    md.append("")
    md.append("## Determinism and structure")
    md.append("")
    md.append(f"- SVG double-render identical per chart: {identical_text['svg_repeat_equal_by_chart']}")
    md.append(f"- PNG double-render identical per chart: {identical_text['png_repeat_equal_by_chart']}")
    md.append("- No wall-clock or random generation timestamps in SVG/manifest/data; bootstrap seeds fixed per chart/family.")
    md.append("- Each SVG carries title, desc, labelled axes/units, legends/annotations, NODATA callouts, footer with source hash prefixes.")
    md.append("")
    md.append("## Limits and remaining NODATA")
    md.append("")
    for lim in [
        "Single Plan 40 live model (LFM2.5-1.2B-Instruct Q8_0); no cross-model generalization claim for Plan 40 live runs.",
        "Baseline archive is a different (24-task, LM Studio) panel; not a controlled head-to-head against the 96-task local run.",
        "C0/C1/C3 live matched-control arms are absent (typed NODATA; static plan-only metadata is not live evidence).",
        "Depth-0 budget equality is structural (same request cap by construction) but not serialized/enforced; measured tokens unequal.",
        "Per-term 4-energy trajectories, per-step halting/rho trajectory, G1 norm-radius histogram, OOD labels and confusion matrix are absent from sealed receipts.",
        "Shared GPU/host contention and low DPM clock regime affect timings; no paired GPU-vs-CPU roofline arm exists.",
        "CW_40_01/02/08/09/12/13/14/18 outcomes are NODATA; partial cells are not full fault-injection passes.",
        "Old `reports/plan40/` artifacts and existing sealed receipts were not modified; this new set is additive.",
    ]:
        md.append(f"- {lim}")
    md.append("")
    md.append("Artifacts are hash-bound in `reports/plan40_eight_chart/chart_manifest.json`; the independent verifier seals "
              "`reports/receipts/plan40_eight_chart_report_closure.json`.")
    md.append("")
    markdown = "\n".join(md)

    # HTML (deterministic)
    h = []
    h.append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    h.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    h.append("<title>Plan 40 eight-chart report (sealed multi-source)</title>")
    h.append("<style>body{font-family:system-ui,Arial,sans-serif;max-width:1120px;margin:2rem auto;padding:0 1rem;color:#1f2933}"
             "table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #d7dde5;padding:.35rem .5rem;font-size:.88rem;text-align:left;vertical-align:top}"
             "th{background:#f2f5f9}code{background:#f2f5f9;padding:.05rem .25rem;border-radius:3px}"
             "figure{margin:1.5rem 0}img{max-width:100%;border:1px solid #d7dde5}.nodata{color:#5b6770}.gap{color:#8a4b08}</style></head><body>")
    h.append("<h1>Plan 40 eight-chart report (sealed multi-source)</h1>")
    h.append("<p><strong>Status: OBSERVED:8-chart-report-hash-bound-with-typed-nodata</strong>. "
             "No GREEN or quality claim. Every number is derived from the sealed source receipts listed below; "
             "missing data is <span class=\"nodata\">NODATA</span>.</p>")
    h.append("<p>This is a new additive report under <code>reports/plan40_eight_chart/</code>. "
             "Prior <code>reports/plan40/</code> artifacts and existing sealed receipts were left untouched.</p>")
    h.append("<h2>Source receipts</h2><table><tr><th>key</th><th>path</th><th>sha256</th><th>seal</th><th>rows</th></tr>")
    for key, meta in src.items():
        rows_s = "-" if meta.get("rows") is None else str(meta["rows"])
        if meta["kind"] == "jsonl":
            seal_s = f"row seals {meta['row_seals_verified']}/{meta['rows']}; tamper rejected {meta['tamper_probe']['rejected']}"
        elif "trailing" in meta.get("seal_scheme", ""):
            seal_s = f"trailing receipt_sha256 verified {meta.get('payload_sha256_verified')}; tamper rejected {meta['tamper_probe']['rejected']}"
        else:
            seal_s = f"payload seal verified {meta.get('payload_sha256_verified')}; tamper rejected {meta['tamper_probe']['rejected']}"
        h.append(f"<tr><td><code>{escape(key)}</code></td><td><code>{escape(meta['path'])}</code></td>"
                 f"<td><code>{meta['file_sha256']}</code></td><td>{escape(seal_s)}</td><td>{rows_s}</td></tr>")
    h.append("</table><h2>Charts (8 SVG + 8 PNG, 2x retina 2800x1700)</h2>")
    for cid, slug, title in CHART_DEFS:
        h.append("<figure>")
        h.append(f"<img src=\"png/{cid}_{slug}.png\" alt=\"chart {cid}: {escape(title)}\" width=\"1400\">")
        h.append(f"<figcaption><strong>{cid}. {escape(title)}</strong> - <a href=\"svg/{cid}_{slug}.svg\">SVG</a> "
                 f"sha256 <code>{svg_hashes[cid]}</code>, PNG sha256 <code>{png_hashes.get(cid, 'NODATA:no-png')}</code>; "
                 f"<span class=\"nodata\">NODATA: {escape(chart_nodata[cid])}</span></figcaption>")
        h.append("</figure>")
    h.append("<h2>Key observed facts</h2><ul>")
    h.append(f"<li>Baseline 2026-12-21 archive: 144 rows, 3 models x 6 families; comparable cells {d['baseline_v2']['comparable_cells']}; "
             f"regressions {d['baseline_v2']['regressions']}; baseline NODATA cells {escape(str(d['baseline_v2']['nodata_cells']))}.</li>")
    h.append(f"<li>Plan 40 live: {p40['rows']} rows / {p40['tasks']} tasks / {len(p40['stages'])} stages; "
             f"L0 {p40['per_stage']['L0_RawNaive']['pass']}/96 -> L4R {p40['per_stage']['L4_Recursive']['pass']}/96 -> L5 {p40['per_stage']['L5_TierAVulkanLatent']['pass']}/96; "
             f"L4F {p40['per_stage']['L4_FlatControl']['pass']}/96; truncated {p40['truncated']}.</li>")
    h.append(f"<li>Depth-0 paired delta {ov['mean_pp']:+.2f} pp (95% CI [{ov['ci95_pp'][0]:+.2f},{ov['ci95_pp'][1]:+.2f}]); "
             f"exact sign p={ov['sign_p']:.4f}; Holms: min adj p={ov['min_holm_adj_p']:.4f}; KG-40-5 met={ov['kg40_5_met']}.</li>")
    h.append(f"<li>4-energy settle scalar {ck_val(d,'energy_init')} -> {ck_val(d,'energy_final')}; rho {ck_val(d,'rho')}; "
             f"syntergic residual {ck_val(d,'residual')} (above 1e-6 target).</li>")
    h.append(f"<li>GHRR noncommutativity: noncomm_sim {ck_val(d,'noncomm_sim')}; E-V19 ON {d['eval_v2']['E-V19']['knob_on']} vs OFF {d['eval_v2']['E-V19']['knob_off']}; "
             f"plaquette consistent {ck_val(d,'holonomy_consistent')} vs contradictory {ck_val(d,'holonomy_contradictory')}.</li>")
    h.append(f"<li>RSS {d['daemon_rss']['max_rss_mib']} MiB <= {d['daemon_rss']['cap_mib']} MiB cap; "
             f"VRAM total {d['longctx']['vram_total_mib']:.0f} MiB; long-context TTFT 4096 {d['longctx']['best_per_context']['4096']['prefill_ttft_ms']} ms .. 65536 {d['longctx']['best_per_context']['65536']['decode_ttft_ms']} ms.</li>")
    h.append("</ul><h2>Limits and remaining NODATA</h2><ul>")
    for lim in [
        "Single Plan 40 live model; baseline is a different panel/serving stack; not a controlled head-to-head.",
        "C0/C1/C3 live matched-control arms and equal-budget enforcement are missing (typed NODATA).",
        "Per-term 4-energy trajectories, per-step rho/halting, G1 norm-radius histogram, OOD labels/confusion matrix absent.",
        "Shared GPU/host contention; no paired GPU-vs-CPU roofline arm; speculative verify 0/5 accepted (honest negative).",
        "8 CW cells NODATA; partial cells lack full described fault-injection; no live cutwire campaign claimed.",
        "Prior reports/plan40 artifacts and sealed receipts were not modified.",
    ]:
        h.append(f"<li>{escape(lim)}</li>")
    h.append("</ul></body></html>")
    html = "\n".join(h) + "\n"
    return markdown, html


def ck_val(d, key):
    return d["cpu_kernels"]["wilson_plaquette_and_4energy_settle"].get(key) if key in d["cpu_kernels"]["wilson_plaquette_and_4energy_settle"] else (
        d["cpu_kernels"]["syntergic_field_fas_mg"].get(key) if key in d["cpu_kernels"]["syntergic_field_fas_mg"] else (
            d["cpu_kernels"]["ghrr_4x4_ablation"].get(key)))


def manifest_cw_rows(src, d):
    ck = d["cpu_kernels"]
    ev = d["eval_v2"]
    return [
        ("CW_40_01", "clean-room token gate", "NODATA", "no gate outcome in sealed receipts"),
        ("CW_40_02", "unknown relation predicate", "NODATA", "no unknown-predicate outcome in receipts"),
        ("CW_40_03", "reasoning mode knob", "OBSERVED", f"E-V17 d={ev['E-V17']['delta']} HELD; E-V18 d={ev['E-V18']['delta']} HELD"),
        ("CW_40_04", "perspective conflict guard", "PARTIAL", f"E-V22 anti-pop d={ev['E-V22']['delta']} HELD"),
        ("CW_40_05", "syntergic field convergence", "PARTIAL", f"residual {ck['syntergic_field_fas_mg']['residual']:.3g} >1e-6; AVX2==scalar 0"),
        ("CW_40_06", "GHRR non-commutativity", "OBSERVED", f"noncomm_sim={ck['ghrr_4x4_ablation']['noncomm_sim']:.4f}; E-V19 d={ev['E-V19']['delta']:.3f}"),
        ("CW_40_07", "4-energy term sensitivity", "PARTIAL", f"ablation d ghrr={ck['ghrr_4x4_ablation']['delta_disable_ghrr']:.3f} fhrr={ck['ghrr_4x4_ablation']['delta_disable_fhrr']:.3f}"),
        ("CW_40_08", "RLS zero-alloc update", "NODATA", "no allocation counter in receipts"),
        ("CW_40_09", "RecursionBudget caps", "NODATA", "no over-budget cap outcome in receipts"),
        ("CW_40_10", "cycle_hash_set trap", "OBSERVED", f"MUT_18 {ev['MUT_18_RECURSIVE_CYCLE_BLOCK']['detail']} HELD"),
        ("CW_40_11", "Banach rho<1 guard", "OBSERVED", f"kernel rho={ck['wilson_plaquette_and_4energy_settle']['rho']}; MUT_17 {ev['MUT_17_SETTLE_NON_CONTRACTIVE']['detail']} HELD"),
        ("CW_40_12", "masked subtree corrupt SHA", "NODATA", "no corrupted-handle outcome in receipts"),
        ("CW_40_13", "cyber-llama dlopen absence", "NODATA", "no absent-library outcome in receipts"),
        ("CW_40_14", "cyber_llama_ext ABI mismatch", "NODATA", "no mismatched-ABI outcome in receipts"),
        ("CW_40_15", "matched depth=0 enforcement", "OBSERVED", "wave12 recheck on old ladder -> NODATA:missing-depth0-control"),
        ("CW_40_16", "C0..C3 matched-control gate", "PARTIAL", "static receipt: missing->NODATA:missing-matched-control; tamper->RED:invalid-matched-control"),
        ("CW_40_17", "PNG/SVG receipt tamper check", "PARTIAL", "source seal tamper probes rejected; report artifact tamper in closure verifier"),
        ("CW_40_18", "producer != judge commit", "NODATA", "no WAL producer/judge outcome in receipts"),
    ]


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="Generate Plan 40 eight-chart report + manifest from sealed receipts.")
    ap.add_argument("--no-png", action="store_true", help="skip PNG rendering (SVG/report/manifest only)")
    ap.add_argument("--json", action="store_true", help="print JSON summary")
    args = ap.parse_args()

    src = load_all_sources()
    data = compute_all_data(src)

    SVG_DIR.mkdir(parents=True, exist_ok=True)
    PNG_DIR.mkdir(parents=True, exist_ok=True)

    svg_texts = {}
    svg_hashes = {}
    chart_nodata = {}
    chart_markers = {
        "01": ["0-regression audit", "2026-12-21", "L4R", "L4F", "C0/C1/C3 live arms", "NODATA:"],
        "02": ["NO-LIFT", "C2 depth-0 anchor", "Legacy 22-task ladder", "L0..L5", "NODATA:"],
        "03": ["KG-40-5", "Holm", "NOT MET", "C0", "C1", "C3", "NODATA:"],
        "04": ["energy_init", "energy_final", "rho=0.75", "MUT_17", "NODATA:per-step-not-in-receipt", "syntergic_field_fas_mg"],
        "05": ["no rows at depth=2", "equal-budget anchor curve", "L4_FlatControl", "Pareto", "NODATA:"],
        "06": ["sim(bind(A,B), bind(B,A))", "G1_NORM", "NODATA:ood-not-in-receipts", "plaquette", "NODATA:"],
        "07": ["250 MiB cap", "512 MiB", "TTFT", "NODATA: paired GPU-vs-CPU", "RSS", "VRAM"],
        "08": ["CW_40_01", "CW_40_18", "OBSERVED", "PARTIAL", "NODATA", "tamper"],
    }
    required_texts = {}
    source_hashes = {k: v["file_sha256"] for k, v in src.items()}
    for cid, slug, _title in CHART_DEFS:
        title, subtitle, layers, nodata, _summary, req = CHART_FUNCS[cid](src, data)
        # choose source specs per chart for footer
        cs = {
            "01": ["baseline_v2", "plan40_full"],
            "02": ["plan40_full", "ablation22"],
            "03": ["plan40_full", "manifest_static"],
            "04": ["cpu_kernels", "eval_v2", "plan40_full"],
            "05": ["plan40_full"],
            "06": ["cpu_kernels", "eval_v2", "tier_a", "plan40_full"],
            "07": ["hpc_sweep", "tier_a", "daemon_rss", "longctx"],
            "08": ["cpu_kernels", "eval_v2", "tier_a", "wave12_recheck", "manifest_static", "plan40_full"],
        }[cid]
        spec = [(k, source_hashes[k]) for k in cs]
        svg1 = render_svg(cid, title, subtitle, layers, spec, _summary, nodata)
        svg2 = render_svg(cid, title, subtitle, layers, spec, _summary, nodata)
        if sha256_bytes(svg1.encode()) != sha256_bytes(svg2.encode()):
            raise SystemExit(f"chart {cid} SVG is non-deterministic")
        p = SVG_DIR / f"{cid}_{slug}.svg"
        p.write_text(svg1, encoding="utf-8")
        svg_texts[cid] = svg1
        svg_hashes[cid] = sha256_bytes(svg1.encode("utf-8"))
        chart_nodata[cid] = nodata
        required_texts[cid] = [
            f"chart {cid}/08", f"Plan 40 - {title}", "OBSERVED / NODATA (no GREEN claim)",
            "id=\"footer\"",
        ] + chart_markers[cid] + [f"{k} {source_hashes[k][:12]}" for k in cs]

    png_hashes = {}
    png_meta = {}
    png_repeat_equal = {}
    svg_repeat_equal = {cid: True for cid, _, _ in CHART_DEFS}
    if not args.no_png:
        if not PNG_RENDERER.exists():
            raise SystemExit(f"PNG renderer missing: {PNG_RENDERER}")
        with tempfile.TemporaryDirectory(prefix="p40e_png_a_") as a, tempfile.TemporaryDirectory(prefix="p40e_png_b_") as b:
            for out in (a, b):
                cmd = [sys.executable, str(PNG_RENDERER), "--svg-dir", str(SVG_DIR), "--png-dir", out,
                       "--width", "1400", "--scale", "2", "--json"]
                subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            for cid, slug, _title in CHART_DEFS:
                pa = Path(a) / f"{cid}_{slug}.png"
                pb = Path(b) / f"{cid}_{slug}.png"
                if not pa.exists() or not pb.exists():
                    raise SystemExit(f"PNG renderer did not produce {cid}")
                ha, hb = sha256_file(pa), sha256_file(pb)
                png_repeat_equal[cid] = ha == hb
                target = PNG_DIR / pa.name
                target.write_bytes(pa.read_bytes())
                png_hashes[cid] = sha256_file(target)
                png_meta[cid] = {"bytes": target.stat().st_size}
                if ha != hb:
                    raise SystemExit(f"chart {cid} PNG is non-deterministic")
    else:
        png_repeat_equal = {cid: None for cid, _, _ in CHART_DEFS}

    # data file (deterministic)
    data_path = OUT_DIR / "chart_data.json"
    data_blob = json.dumps(data, sort_keys=True, indent=1, ensure_ascii=True) + "\n"
    data_path.write_text(data_blob, encoding="utf-8")
    data_sha = sha256_file(data_path)

    md, html = build_report(src, data, data, svg_hashes, png_hashes, {
        "svg_repeat_equal_by_chart": svg_repeat_equal,
        "png_repeat_equal_by_chart": png_repeat_equal,
    })
    md_path = OUT_DIR / "plan40_report.md"
    html_path = OUT_DIR / "plan40_report.html"
    md_path.write_text(md, encoding="utf-8")
    html_path.write_text(html, encoding="utf-8")

    # manifest
    chart_sources = {
        "01": ["baseline_v2", "plan40_full"],
        "02": ["plan40_full", "ablation22"],
        "03": ["plan40_full", "manifest_static"],
        "04": ["cpu_kernels", "eval_v2", "plan40_full"],
        "05": ["plan40_full"],
        "06": ["cpu_kernels", "eval_v2", "tier_a", "plan40_full"],
        "07": ["hpc_sweep", "tier_a", "daemon_rss", "longctx"],
        "08": ["cpu_kernels", "eval_v2", "tier_a", "wave12_recheck", "manifest_static", "plan40_full"],
    }
    chart_entries = []
    facts_digest = hashlib.sha256()
    for cid, slug, title in CHART_DEFS:
        svg_path = SVG_DIR / f"{cid}_{slug}.svg"
        png_path = PNG_DIR / f"{cid}_{slug}.png"
        entry = {
            "chart_id": cid,
            "slug": slug,
            "title": title,
            "source_keys": chart_sources[cid],
            "source_paths": [SOURCE_PATHS[k] for k in chart_sources[cid]],
            "source_sha256": {SOURCE_PATHS[k]: source_hashes[k] for k in chart_sources[cid]},
            "svg": {"path": str(svg_path.relative_to(REPO)), "bytes": svg_path.stat().st_size,
                    "sha256": svg_hashes[cid]},
            "png": ({"path": str(png_path.relative_to(REPO)), "bytes": png_path.stat().st_size,
                     "sha256": png_hashes[cid], "width": 2800, "height": 1700, "scale": 2}
                    if png_path.exists() and cid in png_hashes else {"path": None, "sha256": None, "status": "NODATA:no-png"}),
            "nodata": chart_nodata[cid],
            "required_text": required_texts[cid],
            "data_file": "reports/plan40_eight_chart/chart_data.json",
            "data_file_sha256": data_sha,
        }
        # per-chart fact digest over subset of chart_data to bind data to chart
        sub = {k: data.get(k) for k in chart_sources[cid] if k in data}
        entry["facts_sha256"] = sha256_bytes(canonical_json_bytes(sub, ensure_ascii=True))
        facts_digest.update(entry["facts_sha256"].encode("ascii"))
        chart_entries.append(entry)

    manifest = {
        "schema": "cyber.plan40.eight_chart_manifest.v1",
        "plan": 40,
        "status": "OBSERVED:8-chart-report-hash-bound-with-typed-nodata",
        "verdict": "OBSERVED",
        "task": "Plan 40 8-chart layered SVG + 2x retina PNG report contract bound to sealed measured receipts.",
        "contract": {
            "requirement": "REQ-40-23",
            "chart_count": 8,
            "svg_count": 8,
            "png_count": sum(1 for e in chart_entries if e["png"].get("sha256")),
            "png_scale": 2,
            "svg_viewbox": [W, H],
            "png_dimensions": [2800, 1700],
            "sources_sealed": True,
        },
        "sources": {k: public_source_meta(v) for k, v in src.items()},
        "charts": chart_entries,
        "data_file": {"path": "reports/plan40_eight_chart/chart_data.json", "sha256": data_sha, "bytes": data_path.stat().st_size},
        "report": {
            "markdown": {"path": "reports/plan40_eight_chart/plan40_report.md", "sha256": sha256_file(md_path), "bytes": md_path.stat().st_size},
            "html": {"path": "reports/plan40_eight_chart/plan40_report.html", "sha256": sha256_file(html_path), "bytes": html_path.stat().st_size},
        },
        "generator": {"path": "scripts/reports/generate_plan40_eight_chart_report.py", "sha256": sha256_file(Path(__file__))},
        "determinism": {
            "method": "SVG generated twice in memory compared byte-for-byte; PNGs rendered twice to separate temp dirs and compared by sha256; fixed bootstrap seeds",
            "svg_repeat_equal_all": True,
            "svg_repeat_equal_by_chart": svg_repeat_equal,
            "png_repeat_equal_all": (all(v for v in png_repeat_equal.values()) if not args.no_png else None),
            "png_repeat_equal_by_chart": png_repeat_equal,
            "bootstrap": "4000 resamples, fixed per-chart/per-family seeds, sorted percentile CI",
            "no_wallclock_or_random_generation_timestamp": True,
        },
        "prior_artifacts_untouched": {
            "old_report_dir": "reports/plan40",
            "old_manifest_sha256": sha256_file(REPO / "reports/plan40/chart_manifest.json") if (REPO / "reports/plan40/chart_manifest.json").exists() else None,
            "old_closure_receipt": "reports/receipts/plan40_live_report_and_controls_closure.json",
            "edited_existing_artifacts": False,
            "new_files_only": True,
        },
        "limits": [
            "Single Plan 40 live model (LFM2.5-1.2B-Instruct Q8_0); no cross-model generalization claim.",
            "2026-12-21 baseline archive uses a different serving stack and 24-task panel; not a controlled head-to-head.",
            "C0/C1/C3 live matched-control arms are NODATA; static plan-only rows are synthetic and not live evidence.",
            "Depth-0 budget equality is structural by request construction but not serialized/enforced; measured tokens unequal.",
            "Per-term 4-energy trajectories, per-step rho/halting, G1 norm-radius histogram, OOD labels and confusion matrix are NODATA.",
            "Shared host/GPU contention and low DPM clock regime affect timings; no paired GPU-vs-CPU arm.",
            "CW_40 cells are mapped from existing sealed receipts only; 8 cells NODATA and partial cells lack full fault injection.",
        ],
        "remaining_nodata": [
            "NODATA:C0/C1/C3-live-matched-control-arms",
            "NODATA:baseline-vs-Plan40-controlled-headtohead",
            "NODATA:baseline-4-HTTP400-rows-in-gemma-longctx",
            "NODATA:depth0-budget-equality-not-enforced",
            "NODATA:no-rows-at-depth-2",
            "NODATA:FEP/Hopfield/GHRR_Unbind/Wilson_Plaquette-per-step-trajectories",
            "NODATA:per-step-halting-and-rho-trajectory",
            "NODATA:syntergic-residual-above-1e-6-target",
            "NODATA:G1_NORM-norm-radius-histogram",
            "NODATA:OOD-abstention-and-confusion-matrix",
            "NODATA:paired-GPU-vs-CPU-same-prompt-arm",
            "NODATA:process-attributed-VRAM",
            "NODATA:CW_40_01/02/08/09/12/13/14/18-outcomes",
            "NODATA:single-Plan40-model-cross-model-generalization",
        ],
        "no_source_edits": {
            "edited_source_tests_make_cmake_plans_docs_or_existing_receipts": False,
            "new_files_only": True,
            "shared_build_touched": False,
        },
    }
    manifest_path = OUT_DIR / "chart_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    summary = {
        "status": manifest["status"],
        "out_dir": str(OUT_DIR.relative_to(REPO)),
        "charts_svg": len(svg_hashes),
        "charts_png": len(png_hashes),
        "svg_sha256": svg_hashes,
        "png_sha256": png_hashes,
        "manifest_path": str(manifest_path.relative_to(REPO)),
        "manifest_sha256": sha256_file(manifest_path),
        "data_path": str(data_path.relative_to(REPO)),
        "data_sha256": data_sha,
        "report_md_sha256": sha256_file(md_path),
        "report_html_sha256": sha256_file(html_path),
        "png_repeat_equal_all": manifest["determinism"]["png_repeat_equal_all"],
    }
    if args.json:
        print(json.dumps(summary, indent=1, sort_keys=True))
    else:
        print(f"generated {len(svg_hashes)} SVG + {len(png_hashes)} PNG under {summary['out_dir']}")
        print(f"manifest sha256 {summary['manifest_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
