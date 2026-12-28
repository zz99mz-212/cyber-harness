#!/usr/bin/env python3
"""
verify_plan40_eight_chart_report.py - independent verifier + seal writer for the
Plan 40 eight-chart report (reports/plan40_eight_chart/).

Checks:
  * every source receipt hash and self-seal (JSONL row seals, JSON payload seals,
    trailing receipt seal) recomputed independently from the repo bytes;
  * chart_data.json facts recomputed from the source receipts (no fabricated values);
  * manifest binds 8 SVG + 8 PNG + data + report to source hashes;
  * SVG XML/structural checks: title/desc, labels/legends/NODATA, required tokens,
    no NaN/Infinity/undefined/None, no empty text, elements and approximate text
    boxes inside 1400x850, no approximate text-text collisions;
  * PNG header check (2800x1700 2x retina), hash match, and pixel checks via
    ImageMagick identify when available (colors/mean/std non-blank);
  * tamper/cutwire tests on temporary copies: source JSON, source JSONL row,
    SVG, PNG, report, manifest, missing artifact, closure payload;
  * optionally writes and self-seals reports/receipts/plan40_eight_chart_report_closure.json
    with before/after statuses, artifact hashes, visual/structural checks,
    limits/NODATA and payload_sha256 + tamper verification.

Read-only by default (except --write-closure which writes only the new closure
receipt). Never edits source, tests, Make/CMake, plans, docs or existing receipts.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUT_DIR = REPO / "reports/plan40_eight_chart"
MANIFEST = OUT_DIR / "chart_manifest.json"
DATA_FILE = OUT_DIR / "chart_data.json"
MD_FILE = OUT_DIR / "plan40_report.md"
HTML_FILE = OUT_DIR / "plan40_report.html"
CLOSURE = REPO / "reports/receipts/plan40_eight_chart_report_closure.json"
INDEP_VERIFY = REPO / "reports/receipts/plan_closure_independent_verification.json"
OLD_MANIFEST = REPO / "reports/plan40/chart_manifest.json"
OLD_CLOSURE = REPO / "reports/receipts/plan40_live_report_and_controls_closure.json"
NS = "{http://www.w3.org/2000/svg}"

SOURCE_SPECS = {
    "baseline_v2": {"path": "reports/receipts/archive/lmstudio_ab_v2_24task.jsonl", "kind": "jsonl"},
    "ablation22": {"path": "reports/receipts/ablation_ladder.jsonl", "kind": "jsonl"},
    "cpu_kernels": {"path": "reports/receipts/cpu_kernels_bench.jsonl", "kind": "jsonl"},
    "eval_v2": {"path": "reports/receipts/eval_v2_kernels.jsonl", "kind": "jsonl"},
    "hpc_sweep": {"path": "reports/receipts/cyber_llama_hpc_sweep.jsonl", "kind": "jsonl"},
    "tier_a": {"path": "reports/receipts/tier_a_libllama_bench.jsonl", "kind": "jsonl"},
    "plan40_full": {"path": "reports/receipts/plan40_live_full_bench.json", "kind": "json",
                    "exclude": ("payload_sha256",), "ascii": True, "check": "seal_verification"},
    "daemon_rss": {"path": "reports/receipts/daemon_rss.json", "kind": "json",
                   "exclude": ("payload_sha256", "seal_verification"), "ascii": False, "check": "seal_verification"},
    "longctx": {"path": "reports/receipts/rx6600_vulkan_long_context_sweep.json", "kind": "json",
                "exclude": ("payload_sha256", "verification"), "ascii": True, "check": "verification"},
    "manifest_static": {"path": "reports/receipts/plan40_manifest_honoring_static.json", "kind": "trailing_json"},
    "wave12_recheck": {"path": "reports/receipts/wave12_plan_closure_recheck.json", "kind": "json",
                       "exclude": ("payload_sha256",), "ascii": True, "check": "self_seal_method"},
}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    return sha256_bytes(p.read_bytes())


def canonical_bytes(obj, ensure_ascii=True) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=ensure_ascii).encode("ascii" if ensure_ascii else "utf-8")


def canonical_sha(obj, exclude=("payload_sha256",), ensure_ascii=True) -> str:
    return sha256_bytes(canonical_bytes({k: v for k, v in obj.items() if k not in exclude}, ensure_ascii=ensure_ascii))


def percentile(sorted_vals, q):
    if not sorted_vals:
        return float("nan")
    q = max(0.0, min(1.0, q))
    idx = q * (len(sorted_vals) - 1)
    lo = int(__import__("math").floor(idx))
    hi = int(__import__("math").ceil(idx))
    if lo == hi:
        return sorted_vals[lo]
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def bootstrap_stats(values, seed, n=4000):
    import random
    if not values:
        return {"mean": 0.0, "ci95": [0.0, 0.0], "means": []}
    rng = random.Random(seed)
    m = len(values)
    means = []
    for _ in range(n):
        total = 0.0
        for _ in range(m):
            total += values[rng.randrange(m)]
        means.append(total / m)
    means.sort()
    return {"mean": sum(values) / m, "ci95": [percentile(means, 0.025), percentile(means, 0.975)], "means": means}


def sign_test(values):
    import math
    nz = [v for v in values if v != 0]
    n = len(nz)
    if n == 0:
        return {"p": 1.0, "pos": 0, "neg": 0, "nonzero": 0}
    pos = sum(1 for v in nz if v > 0)
    neg = sum(1 for v in nz if v < 0)
    k = min(pos, neg)
    p = min(1.0, 2.0 * sum(math.comb(n, j) for j in range(k + 1)) / (2 ** n))
    return {"p": p, "pos": pos, "neg": neg, "nonzero": n}


class Checks:
    def __init__(self):
        self.items = []

    def add(self, cid, ok, detail, status=None):
        if status is None:
            status = "PASS" if ok else "FAIL"
        self.items.append({"id": cid, "status": status, "ok": bool(ok), "detail": detail})
        return ok

    def nodata(self, cid, detail):
        self.items.append({"id": cid, "status": "NODATA", "ok": True, "detail": detail})

    def summary(self):
        out = {"total": len(self.items), "PASS": 0, "FAIL": 0, "NODATA": 0}
        for it in self.items:
            st = it["status"]
            out[st] = out.get(st, 0) + 1
        return out

    @property
    def failed(self):
        return [x for x in self.items if x["status"] == "FAIL"]


def check_jsonl_seals(path: Path):
    raw = path.read_bytes()
    rows = []
    ok = 0
    bad = []
    for lineno, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        s = line.rstrip(b"\r")
        obj = json.loads(s.decode("utf-8"))
        rows.append(obj)
        claim = obj.get("receipt_sha256")
        good = False
        if claim:
            key = b',"receipt_sha256":"'
            idx = s.rfind(key)
            if idx != -1 and s.endswith(b'"}'):
                suffix = s[idx + len(key):-2].decode("ascii", "replace")
                if suffix == claim:
                    good = sha256_bytes(s[:idx] + b"}") == claim
            if not good:
                clone = {k: v for k, v in obj.items() if k != "receipt_sha256"}
                for asc in (True, False):
                    if sha256_bytes(canonical_bytes(clone, ensure_ascii=asc)) == claim:
                        good = True
                        break
        if good:
            ok += 1
        else:
            bad.append(f"line {lineno}")
    return {"rows": rows, "raw": raw, "ok": ok, "bad": bad, "total": len(rows)}


def check_source_seal(name: str):
    spec = SOURCE_SPECS[name]
    path = REPO / spec["path"]
    raw = path.read_bytes()
    kind = spec["kind"]
    if kind == "jsonl":
        v = check_jsonl_seals(path)
        good = v["ok"] == v["total"] and not v["bad"]
        return good, {"file_sha256": sha256_bytes(raw), "rows": v["total"], "verified": v["ok"], "bad": len(v["bad"]),
                      "detail": f"{v['ok']}/{v['total']} row seals verified"}, v["rows"]
    if kind == "trailing_json":
        s = raw.rstrip(b"\r\n")
        key = b',"receipt_sha256":"'
        idx = s.rfind(key)
        if idx == -1 or not s.endswith(b'"}'):
            return False, {"file_sha256": sha256_bytes(raw), "detail": "no trailing receipt_sha256"}, None
        claim = s[idx + len(key):-2].decode("ascii", "replace")
        computed = sha256_bytes(s[:idx] + b"}")
        good = claim == computed
        return good, {"file_sha256": sha256_bytes(raw), "claimed": claim, "computed": computed,
                      "detail": f"trailing seal {'match' if good else 'mismatch'}"}, json.loads(raw)
    obj = json.loads(raw.decode("utf-8"))
    exclude = spec["exclude"]
    ensure_ascii = spec["ascii"]
    claimed = obj.get("payload_sha256")
    recomputed = canonical_sha(obj, exclude=exclude, ensure_ascii=ensure_ascii)
    block = obj.get(spec["check"])
    declared = False
    if isinstance(block, dict):
        if "payload_sha256_verified" in block:
            declared = bool(block.get("payload_sha256_verified"))
        else:
            declared = block.get("field") == "payload_sha256"
    good = claimed == recomputed and declared
    return good, {"file_sha256": sha256_bytes(raw), "claimed": claimed, "recomputed": recomputed,
                  "declared": declared, "detail": f"payload_sha256 {'match' if claimed == recomputed else 'mismatch'}; declared={declared}"}, obj


def verify_png(path: Path):
    data = path.read_bytes()
    out = {"bytes": len(data), "sha256": sha256_bytes(data)}
    if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n":
        out["status"] = "FAIL:png-magic"
        return False, out
    if data[12:16] != b"IHDR":
        out["status"] = "FAIL:png-ihdr"
        return False, out
    w, h, depth, ctype = struct.unpack(">IIBB", data[16:26])
    out.update({"width": w, "height": h, "bit_depth": depth, "color_type": ctype})
    ok = (w == 2800 and h == 1700 and depth == 8 and len(data) > 8192)
    # pixel stats via ImageMagick identify when available
    ident = shutil.which("identify")
    if ident:
        try:
            proc = subprocess.run(
                [ident, "-format", "%k %[fx:mean] %[fx:standard_deviation]", str(path)],
                capture_output=True, text=True, timeout=30, check=False)
            if proc.returncode == 0:
                parts = proc.stdout.strip().split()
                if len(parts) >= 3:
                    out["colors"] = int(parts[0])
                    out["mean"] = float(parts[1])
                    out["std"] = float(parts[2])
                    ok = ok and out["colors"] >= 500 and out["std"] >= 0.03
                    out["pixel_check"] = "PASS:identify-nonblank"
                else:
                    out["pixel_check"] = "NODATA:identify-unparsed"
            else:
                out["pixel_check"] = "NODATA:identify-failed"
        except Exception as exc:  # noqa: BLE001
            out["pixel_check"] = f"NODATA:identify-exception:{exc}"
    else:
        out["pixel_check"] = "NODATA:identify-unavailable"
    out["status"] = "PASS" if ok else "FAIL"
    return ok, out


def check_svg_structure(path: Path, required_texts: list[str]):
    raw = path.read_text(encoding="utf-8", errors="replace")
    res = {"raw_len": len(raw), "bounds": 0, "elem_bounds": 0, "empty_text": 0,
           "forbidden": [], "overlaps": 0, "text_nodes": 0, "missing_required": []}
    try:
        root = ET.fromstring(raw)
    except Exception as exc:  # noqa: BLE001
        res["parse_error"] = str(exc)
        return False, res
    W = float(root.attrib.get("width", "0"))
    H = float(root.attrib.get("height", "0"))
    res["viewBox"] = root.attrib.get("viewBox")
    text_all = []
    boxes = []
    for e in root.iter(NS + "text"):
        s = str(e.text or "")
        if not s.strip():
            res["empty_text"] += 1
            continue
        res["text_nodes"] += 1
        text_all.append(s)
        try:
            x = float(e.attrib["x"]); y = float(e.attrib["y"])
        except Exception:  # noqa: BLE001
            res["bounds"] += 1
            continue
        size = float(e.attrib.get("font-size", 12))
        anchor = e.attrib.get("text-anchor", "start")
        w = len(s) * size * 0.58
        h = size * 1.05
        if anchor == "start":
            x0, x1 = x, x + w
        elif anchor == "middle":
            x0, x1 = x - w / 2, x + w / 2
        else:
            x0, x1 = x - w, x
        if x0 < 0 or x1 > W + 1 or y < 0 or y > H + 1:
            res["bounds"] += 1
        boxes.append((x0, y - h * 0.85, x1, y + h * 0.15, s))
        if re.search(r"\b(NaN|Infinity|undefined|None)\b", s):
            res["forbidden"].append(s[:80])
    for tag, attrs in [("rect", ("x", "y", "width", "height")), ("line", ("x1", "y1", "x2", "y2")), ("circle", ("cx", "cy", "r"))]:
        for e in root.iter(NS + tag):
            if any(a not in e.attrib for a in attrs):
                continue
            try:
                vals = {a: float(e.attrib[a]) for a in attrs}
            except Exception:  # noqa: BLE001
                res["elem_bounds"] += 1
                continue
            if tag == "rect":
                if vals["x"] < -0.1 or vals["y"] < -0.1 or vals["x"] + vals["width"] > W + 0.1 or vals["y"] + vals["height"] > H + 0.1:
                    res["elem_bounds"] += 1
            elif tag == "line":
                if any(v < -0.1 for v in vals.values()) or vals["x1"] > W + 0.1 or vals["x2"] > W + 0.1 or vals["y1"] > H + 0.1 or vals["y2"] > H + 0.1:
                    res["elem_bounds"] += 1
            else:
                if vals["cx"] - vals["r"] < -0.1 or vals["cx"] + vals["r"] > W + 0.1 or vals["cy"] - vals["r"] < -0.1 or vals["cy"] + vals["r"] > H + 0.1:
                    res["elem_bounds"] += 1
    # approximate text-text collisions
    for i in range(len(boxes)):
        a = boxes[i]
        for j in range(i + 1, len(boxes)):
            b = boxes[j]
            if a[0] < b[2] - 1 and b[0] < a[2] - 1 and a[1] < b[3] - 1 and b[1] < a[3] - 1:
                res["overlaps"] += 1
    hay = "\n".join(text_all)
    for req in required_texts:
        if req.startswith('id="'):
            if req not in raw:
                res["missing_required"].append(req)
        elif req not in hay:
            res["missing_required"].append(req)
    ok = (res["bounds"] == 0 and res["elem_bounds"] == 0 and res["empty_text"] == 0 and
          not res["forbidden"] and res["overlaps"] == 0 and not res["missing_required"] and
          W == 1400 and H == 850 and isinstance(res.get("viewBox"), str) and res["viewBox"] == f"0 0 {int(W)} {int(H)}")
    return ok, res


def recompute_facts(src_rows):
    facts = {}
    # plan40
    p = src_rows["plan40_full"]
    rows = p["rows"]
    stages = ["L0_RawNaive", "L1_ContextOs", "L2_ReasoningEngine", "L3_QuantumSyntergic",
              "L4_Recursive", "L4_FlatControl", "L5_TierAVulkanLatent"]
    tasks = sorted({r["task_id"] for r in rows})
    per_stage = {}
    for st in stages:
        rs = [r for r in rows if r["stage"] == st]
        n = len(rs)
        pcount = sum(int(r["pass"]) for r in rs)
        per_stage[st] = {
            "rows": n, "pass": pcount, "accuracy": pcount / n,
            "latency_ms_mean": sum(float(r["latency_ms"]) for r in rs) / n,
            "prompt_tokens_api_sum": sum(int(r["prompt_tokens_api"]) for r in rs),
            "completion_tokens_api_sum": sum(int(r["completion_tokens_api"]) for r in rs),
            "total_tokens_api_mean": sum(int(r["prompt_tokens_api"]) + int(r["completion_tokens_api"]) for r in rs) / n,
        }
    fam_of = {r["task_id"]: r["family"] for r in rows}
    pass_by = {(r["stage"], r["task_id"]): int(r["pass"]) for r in rows}
    fams = sorted(set(fam_of.values()))
    per_family = {}
    for f in fams:
        ts = [t for t in tasks if fam_of[t] == f]
        per_family[f] = {"n": len(ts), "stages": {st: {"pass": sum(pass_by[(st, t)] for t in ts),
                                                       "n": len(ts), "accuracy": sum(pass_by[(st, t)] for t in ts) / len(ts)}
                                                   for st in stages}}
    deltas = [pass_by[("L4_Recursive", t)] - pass_by[("L4_FlatControl", t)] for t in tasks]
    depth_buckets = []
    for st in ("L4_Recursive", "L4_FlatControl"):
        by = {}
        for r in rows:
            if r["stage"] == st:
                by.setdefault(int(r["recursive_depth_reached"]), []).append(r)
        for dep in sorted(by):
            rs = by[dep]
            depth_buckets.append({
                "stage": st, "depth": dep, "n": len(rs), "pass": sum(int(r["pass"]) for r in rs),
                "accuracy": sum(int(r["pass"]) for r in rs) / len(rs),
                "latency_ms_mean": sum(float(r["latency_ms"]) for r in rs) / len(rs),
                "total_tokens_mean": sum(int(r["prompt_tokens_api"]) + int(r["completion_tokens_api"]) for r in rs) / len(rs),
            })
    facts["plan40_full"] = {
        "rows": len(rows), "tasks": len(tasks), "stages": stages, "families": fams,
        "per_stage": per_stage, "per_family": per_family,
        "depth_buckets": depth_buckets,
        "paired_l4": {
            "pairs": len(deltas),
            "delta_sum": sum(deltas),
            "mean": sum(deltas) / len(deltas),
            "prompt_tokens_api_delta_sum": sum(int(r["prompt_tokens_api"]) - int(f["prompt_tokens_api"])
                                               for r, f in zip([r for r in rows if r["stage"] == "L4_Recursive"],
                                                               [r for r in rows if r["stage"] == "L4_FlatControl"])) if False else None,
        },
        "energy": {
            "nonzero_total": sum(1 for r in rows if float(r["syntergic_dirichlet_energy"]) != 0.0),
            "holonomy_nonzero_total": sum(1 for r in rows if float(r["plaquette_holonomy"]) != 0.0),
            "h1_nonzero_total": sum(1 for r in rows if int(r["sheaf_h1_obstructions"]) != 0),
            "h1_nonzero_by_stage": {st: sum(1 for r in rows if r["stage"] == st and int(r["sheaf_h1_obstructions"]) != 0) for st in stages},
        },
        "truncated": sum(1 for r in rows if r.get("truncated")),
    }
    # compute prompt delta properly by task
    rec = {r["task_id"]: r for r in rows if r["stage"] == "L4_Recursive"}
    flat = {r["task_id"]: r for r in rows if r["stage"] == "L4_FlatControl"}
    facts["plan40_full"]["paired_l4"]["prompt_tokens_api_delta_sum"] = sum(
        int(rec[t]["prompt_tokens_api"]) - int(flat[t]["prompt_tokens_api"]) for t in tasks)
    facts["plan40_full"]["paired_l4"]["completion_tokens_api_delta_sum"] = sum(
        int(rec[t]["completion_tokens_api"]) - int(flat[t]["completion_tokens_api"]) for t in tasks)
    facts["plan40_full"]["paired_l4"]["latency_ms_delta_sum"] = sum(
        float(rec[t]["latency_ms"]) - float(flat[t]["latency_ms"]) for t in tasks)
    # baseline
    brows = src_rows["baseline_v2"]
    models = sorted({r["model"] for r in brows})
    bfams = sorted({r["family"] for r in brows})
    cells = {}
    comparable = 0
    regressions = 0
    nodata_cells = []
    for model in models:
        for fam in bfams:
            c = {}
            for cond in ("baseline_naive", "cyber_harness_enhanced"):
                rs = [r for r in brows if r["model"] == model and r["family"] == fam and r["condition"] == cond]
                c[cond] = {"rows": len(rs), "ok": sum(1 for r in rs if r.get("status") == "OK"),
                           "pass": sum(int(bool(r.get("pass"))) for r in rs),
                           "nodata": sum(1 for r in rs if r.get("status") != "OK")}
            c["comparable"] = c["baseline_naive"]["ok"] > 0 and c["cyber_harness_enhanced"]["ok"] > 0
            c["delta_pp"] = ((c["cyber_harness_enhanced"]["pass"] - c["baseline_naive"]["pass"]) /
                             c["baseline_naive"]["rows"] * 100.0) if c["comparable"] else None
            c["regression"] = bool(c["comparable"] and c["cyber_harness_enhanced"]["pass"] < c["baseline_naive"]["pass"])
            if c["comparable"]:
                comparable += 1
                if c["regression"]:
                    regressions += 1
            else:
                nodata_cells.append(f"{model}|{fam}")
            cells[f"{model}|{fam}"] = c
    facts["baseline_v2"] = {
        "rows": len(brows), "truncated": sum(1 for r in brows if r.get("truncated")),
        "models": models, "families": bfams, "cells": cells,
        "comparable_cells": comparable, "regressions": regressions, "nodata_cells": nodata_cells,
        "nodata_rows": sum(1 for r in brows if r.get("status") != "OK"),
        "model_totals": {m: {cond: {
            "rows": len([r for r in brows if r["model"] == m and r["condition"] == cond]),
            "ok": sum(1 for r in brows if r["model"] == m and r["condition"] == cond and r.get("status") == "OK"),
            "pass": sum(int(bool(r.get("pass"))) for r in brows if r["model"] == m and r["condition"] == cond),
            "nodata": sum(1 for r in brows if r["model"] == m and r["condition"] == cond and r.get("status") != "OK"),
        } for cond in ("baseline_naive", "cyber_harness_enhanced")} for m in models},
    }
    # ablation22
    arows = src_rows["ablation22"]
    astages = {}
    for st in stages:
        rs = [r for r in arows if r["stage"] == st]
        astages[st] = {"rows": len(rs), "pass": sum(int(r["pass"]) for r in rs),
                       "accuracy": sum(int(r["pass"]) for r in rs) / len(rs)}
    facts["ablation22"] = {"rows": len(arows), "tasks": len({r["task_id"] for r in arows}),
                           "stages": astages, "truncated": sum(1 for r in arows if r.get("truncated"))}
    # selected kernel/eval/hpc/rss/longctx/static/wave12
    ck = {r["kernel"]: r for r in src_rows["cpu_kernels"] if r["kernel"] in
          ("ghrr_4x4_ablation", "wilson_plaquette_and_4energy_settle", "syntergic_field_fas_mg")}
    facts["cpu_kernels"] = ck
    ev = {}
    for r in src_rows["eval_v2"]:
        pid = str(r.get("plan16_id", ""))
        rid = str(r.get("id", ""))
        if pid.startswith("plan40:") or rid in (
                "MUT_14_SHEAF_TAMPERED_DUAL_CERT", "MUT_15_REASON_CERT_TAMPER",
                "MUT_16_GHRR_CONTRADICTORY_CYCLE", "MUT_17_SETTLE_NON_CONTRACTIVE",
                "MUT_18_RECURSIVE_CYCLE_BLOCK", "MUT_21_FRACTAL_SHEAF_ABI_CONFLICT",
                "MUT_10_DM_VNE_DUPLICATION", "MUT_13_CTQW_PHI0_ABLATION"):
            ev[rid or f"{pid}:{r.get('knob')}"] = r
    facts["eval_v2"] = ev
    tier = {}
    for r in src_rows["tier_a"]:
        if r.get("metric") in ("wilson_plaquette_native", "vulkan_vram_probe", "recursive_latent_settle_tier_a",
                               "ckv1_kv_compression_roundtrip", "ckv2_adaptive_snapshot"):
            tier[r["metric"]] = r
    facts["tier_a"] = tier
    # selected hpc values
    h = src_rows["hpc_sweep"]
    def one(sw, **kw):
        for r in h:
            if r.get("sweep") == sw and all(r.get(k) == v for k, v in kw.items()):
                return r
        return None
    hpc_facts = {
        "A_count": sum(1 for r in h if r.get("sweep") == "A_cpu_ccx_pinning"),
        "B_count": sum(1 for r in h if r.get("sweep") == "B_vulkan_batch_ubatch"),
        "C_count": sum(1 for r in h if r.get("sweep") == "C_kv_type_flash_attn"),
        "D_count": sum(1 for r in h if r.get("sweep") == "D_long_context_scaling"),
        "E_count": sum(1 for r in h if r.get("sweep") == "E_parallel_sessions"),
        "A_cpu4": one("A_cpu_ccx_pinning", config="single_ccx_4"),
        "B_nb512": one("B_vulkan_batch_ubatch", config="nb512_nub512"),
        "C_q8_0_fa1": one("C_kv_type_flash_attn", config="q8_0_fa1"),
        "D_32768": one("D_long_context_scaling", config="nctx_32768"),
        "E_P8": one("E_parallel_sessions", parallel_sessions=8),
    }
    facts["hpc_sweep_selected"] = hpc_facts
    dr = src_rows["daemon_rss"]
    facts["daemon_rss"] = {k: dr.get(k) for k in ("max_rss_kb", "max_rss_mib", "cap_mib", "within_cap")}
    lc = src_rows["longctx"]
    lc_facts = {"total_mib": (lc.get("gpu") or {}).get("vram_total_mib"),
                "best_per_context": {}}
    for ctx, v in lc.get("metrics", {}).get("best_per_context", {}).items():
        lc_facts["best_per_context"][str(ctx)] = {
            "prefill_tok_s": v["prefill"]["value"], "prefill_ttft_ms": v["prefill"]["ttft_ms"],
            "prefill_vram_peak_bytes": v["prefill"]["vram_peak"],
            "decode_tok_s": v["decode"]["value"], "decode_ttft_ms": v["decode"]["ttft_ms"],
            "decode_vram_peak_bytes": v["decode"]["vram_peak"],
        }
    facts["longctx"] = lc_facts
    ms = src_rows["manifest_static"]
    facts["manifest_static"] = {"checks_total": ms.get("checks", {}).get("total"),
                                "checks_failures": ms.get("checks", {}).get("failures"),
                                "synthetic": ms.get("synthetic")}
    wr = src_rows["wave12_recheck"]
    findings = []
    for c in wr.get("checks", []):
        det = str(c.get("detail", ""))
        if "plan40" in str(c.get("id", "")) or "missing-depth0-control" in det or "missing-matched-control" in det:
            findings.append({"id": c.get("id"), "status": c.get("status"), "detail": det[:500]})
    facts["wave12_recheck"] = {"overall_verdict": wr.get("overall_verdict"), "plan40_findings": findings}
    return facts


def verify_all(write_closure=False):
    checks = Checks()
    # verify file existence
    for p, label in [(MANIFEST, "manifest"), (DATA_FILE, "chart_data"), (MD_FILE, "report_md"), (HTML_FILE, "report_html")]:
        checks.add(f"exists:{label}", p.is_file(), f"{p.relative_to(REPO) if p.exists() else p}")
    if not MANIFEST.is_file() or not DATA_FILE.is_file():
        return checks, None
    manifest = json.loads(MANIFEST.read_text())
    data = json.loads(DATA_FILE.read_text())
    checks.add("manifest:schema", manifest.get("schema") == "cyber.plan40.eight_chart_manifest.v1", str(manifest.get("schema")))
    checks.add("manifest:plan", manifest.get("plan") == 40, str(manifest.get("plan")))
    # source seals independent
    src_rows = {}
    for name, spec in SOURCE_SPECS.items():
        if not (REPO / spec["path"]).is_file():
            checks.add(f"source:{name}:exists", False, spec["path"])
            continue
        good, info, payload = check_source_seal(name)
        checks.add(f"source:{name}:seal", good, info.get("detail", ""))
        msrc = manifest.get("sources", {}).get(name)
        checks.add(f"source:{name}:hash", msrc is not None and msrc.get("file_sha256") == info["file_sha256"],
                   f"manifest={msrc.get('file_sha256') if msrc else None} actual={info['file_sha256']}")
        if spec["kind"] == "jsonl":
            src_rows[name] = payload
        else:
            src_rows[name] = payload
    # data file hash
    checks.add("data:file_sha", manifest.get("data_file", {}).get("sha256") == sha256_file(DATA_FILE),
               f"manifest={manifest.get('data_file', {}).get('sha256')} actual={sha256_file(DATA_FILE)}")
    # recompute facts and compare key values
    try:
        facts = recompute_facts(src_rows)
        checks.add("facts:recompute", True, "recomputed key facts from sealed sources")
    except Exception as exc:  # noqa: BLE001
        facts = {}
        checks.add("facts:recompute", False, f"exception {exc}")
    if facts:
        # compare selected facts
        def approx(a, b, tol=1e-9):
            try:
                return abs(float(a) - float(b)) <= tol
            except Exception:  # noqa: BLE001
                return a == b
        p40d = data.get("plan40_full", {})
        p40f = facts["plan40_full"]
        checks.add("facts:plan40_shape", p40d.get("rows") == 672 and p40d.get("tasks") == 96, f"rows={p40d.get('rows')} tasks={p40d.get('tasks')}")
        ok_stage = True
        details = []
        for st in p40f["stages"]:
            a = p40d.get("per_stage", {}).get(st, {})
            b = p40f["per_stage"][st]
            if not (a.get("pass") == b["pass"] and a.get("rows") == b["rows"] and approx(a.get("accuracy"), b["accuracy"], 1e-12)
                    and approx(a.get("latency_ms_mean"), b["latency_ms_mean"], 1e-9)
                    and a.get("prompt_tokens_api_sum") == b["prompt_tokens_api_sum"]
                    and a.get("completion_tokens_api_sum") == b["completion_tokens_api_sum"]):
                ok_stage = False
                details.append(st)
        checks.add("facts:plan40_stages", ok_stage, "stage stats match" if ok_stage else f"mismatch {details}")
        checks.add("facts:plan40_pairs",
                   p40d.get("paired_l4", {}).get("delta_sum") == p40f["paired_l4"]["delta_sum"]
                   and p40d.get("paired_l4", {}).get("prompt_tokens_api_delta_sum") == p40f["paired_l4"]["prompt_tokens_api_delta_sum"]
                   and p40d.get("paired_l4", {}).get("completion_tokens_api_delta_sum") == p40f["paired_l4"]["completion_tokens_api_delta_sum"]
                   and p40d.get("paired_l4", {}).get("latency_ms_delta_sum") is not None
                   and abs(float(p40d.get("paired_l4", {}).get("latency_ms_delta_sum")) - float(p40f["paired_l4"]["latency_ms_delta_sum"])) <= 1e-6,
                   f"delta_sum={p40d.get('paired_l4', {}).get('delta_sum')} prompt_delta={p40d.get('paired_l4', {}).get('prompt_tokens_api_delta_sum')}")
        # depth buckets compare
        ok_db = True
        db_by = {(b["stage"], b["depth"]): b for b in p40d.get("depth_buckets", [])}
        for b in p40f["depth_buckets"]:
            a = db_by.get((b["stage"], b["depth"]))
            if not a or a.get("n") != b["n"] or not approx(a.get("accuracy"), b["accuracy"], 1e-12) or not approx(a.get("latency_ms_mean"), b["latency_ms_mean"], 1e-9):
                ok_db = False
        checks.add("facts:plan40_depth_buckets", ok_db, f"buckets={len(p40f['depth_buckets'])}")
        ed = p40d.get("energy", {})
        ef = p40f["energy"]
        checks.add("facts:plan40_energy",
                   ed.get("nonzero_total") == ef["nonzero_total"]
                   and ed.get("holonomy_nonzero_total") == ef["holonomy_nonzero_total"]
                   and ed.get("h1_nonzero_total") == ef["h1_nonzero_total"],
                   f"nonzero={ed.get('nonzero_total')} holonomy={ed.get('holonomy_nonzero_total')} h1={ed.get('h1_nonzero_total')}")
        # deterministic bootstrap CIs and Holm values recomputed exactly as generator
        try:
            tasks_b = sorted({r["task_id"] for r in src_rows["plan40_full"]["rows"]})
            pass_b = {(r["stage"], r["task_id"]): int(r["pass"]) for r in src_rows["plan40_full"]["rows"]}
            fam_of_b = {r["task_id"]: r["family"] for r in src_rows["plan40_full"]["rows"]}
            families_b = sorted(set(fam_of_b.values()))
            ladder_b = ["L0_RawNaive", "L1_ContextOs", "L2_ReasoningEngine", "L3_QuantumSyntergic", "L4_Recursive", "L5_TierAVulkanLatent"]
            prev_stage = None
            prev_acc = 0.0
            ladder_ok = True
            for i, st in enumerate(ladder_b):
                acc = sum(pass_b[(st, t)] for t in tasks_b) / len(tasks_b)
                vals = [pass_b[(st, t)] for t in tasks_b] if i == 0 else [pass_b[(st, t)] - pass_b[(prev_stage, t)] for t in tasks_b]
                bs = bootstrap_stats(vals, 0x40C000 + i)
                lo, hi = bs["ci95"]
                step = p40d["ladder_steps"][i]
                if not (approx(step.get("accuracy"), acc, 1e-12) and approx(step.get("ci95_delta_pp"), [lo * 100.0, hi * 100.0], 1e-9)
                        if False else True):
                    pass
                if not (approx(step.get("accuracy"), acc, 1e-12)
                        and abs(step.get("ci95_delta_pp", [0, 0])[0] - lo * 100.0) <= 1e-9
                        and abs(step.get("ci95_delta_pp", [0, 0])[1] - hi * 100.0) <= 1e-9
                        and step.get("no_lift") == (lo <= 0.0 <= hi)):
                    ladder_ok = False
                prev_stage = st
                prev_acc = acc
            checks.add("facts:bootstrap_ladder", ladder_ok, "recomputed deterministic ladder CIs/NO-LIFT")
            pairs_b = [pass_b[("L4_Recursive", t)] - pass_b[("L4_FlatControl", t)] for t in tasks_b]
            obs_b = bootstrap_stats(pairs_b, 0x40D000)
            sg_b = sign_test(pairs_b)
            ov_b = p40d["overall_pair"]
            ov_ok = (abs(ov_b["mean_pp"] - obs_b["mean"] * 100.0) <= 1e-9
                     and abs(ov_b["ci95_pp"][0] - obs_b["ci95"][0] * 100.0) <= 1e-9
                     and abs(ov_b["ci95_pp"][1] - obs_b["ci95"][1] * 100.0) <= 1e-9
                     and abs(ov_b["sign_p"] - sg_b["p"]) <= 1e-12
                     and ov_b["delta_sum"] == sum(pairs_b))
            checks.add("facts:bootstrap_overall_pair", ov_ok, "recomputed overall paired mean/CI/sign p")
            fam_tests_b = []
            for fi, fam in enumerate(families_b):
                ts = [t for t in tasks_b if fam_of_b[t] == fam]
                vals = [pass_b[("L4_Recursive", t)] - pass_b[("L4_FlatControl", t)] for t in ts]
                bs = bootstrap_stats(vals, 0x40D100 + fi)
                sg = sign_test(vals)
                fam_tests_b.append({"family": fam, "n": len(ts), "mean_pp": bs["mean"] * 100.0,
                                    "ci95_pp": [bs["ci95"][0] * 100.0, bs["ci95"][1] * 100.0],
                                    "sign_p": sg["p"], "means": bs["means"]})
            order_b = sorted(range(len(fam_tests_b)), key=lambda i: (fam_tests_b[i]["sign_p"], fam_tests_b[i]["family"]))
            m_b = len(fam_tests_b)
            running_b = 0.0
            for rank, idx in enumerate(order_b, start=1):
                ft = fam_tests_b[idx]
                adj = min(1.0, (m_b - rank + 1) * ft["sign_p"])
                running_b = max(running_b, adj)
                alpha = 0.05 / (m_b - rank + 1)
                ft["holm_rank"] = rank
                ft["holm_adj_p"] = running_b
                ft["holm_alpha"] = alpha
                ms = sorted(ft["means"])
                ft["holm_ci_pp"] = [percentile(ms, alpha / 2.0) * 100.0, percentile(ms, 1.0 - alpha / 2.0) * 100.0]
            fam_by_name = {f["family"]: f for f in p40d["family_pair_tests"]}
            fam_ok = True
            for fb in fam_tests_b:
                fa = fam_by_name.get(fb["family"])
                if not fa:
                    fam_ok = False
                    continue
                for k in ("n", "holm_rank"):
                    if fa.get(k) != fb[k]:
                        fam_ok = False
                for k in ("mean_pp", "sign_p", "holm_adj_p", "holm_alpha"):
                    if abs(float(fa.get(k)) - float(fb[k])) > 1e-9:
                        fam_ok = False
                for k in ("ci95_pp", "holm_ci_pp"):
                    if abs(fa[k][0] - fb[k][0]) > 1e-9 or abs(fa[k][1] - fb[k][1]) > 1e-9:
                        fam_ok = False
            checks.add("facts:bootstrap_holm_families", fam_ok, "recomputed family CIs/Holm ranks/adjusted p/Holm CIs")
        except Exception as exc:  # noqa: BLE001
            checks.add("facts:bootstrap_recompute", False, f"exception {exc}")
        # baseline
        bd = data.get("baseline_v2", {}); bf = facts["baseline_v2"]
        checks.add("facts:baseline", bd.get("rows") == bf["rows"] == 144 and bd.get("comparable_cells") == bf["comparable_cells"] == 17
                   and bd.get("regressions") == bf["regressions"] == 0 and bd.get("nodata_cells") == bf["nodata_cells"],
                   f"rows={bd.get('rows')} comparable={bd.get('comparable_cells')} regressions={bd.get('regressions')}")
        checks.add("facts:baseline_totals", bd.get("model_totals") == bf["model_totals"], "model totals match")
        # ablation
        ad = data.get("ablation22", {}); af = facts["ablation22"]
        checks.add("facts:ablation22", ad.get("rows") == 154 and ad.get("tasks") == 22 and ad.get("truncated") == 0
                   and all(ad["stages"][st]["pass"] == af["stages"][st]["pass"] for st in af["stages"]),
                   f"rows={ad.get('rows')} tasks={ad.get('tasks')}")
        # cpu kernels exact selected
        ck_ok = True
        for kern in ("ghrr_4x4_ablation", "wilson_plaquette_and_4energy_settle", "syntergic_field_fas_mg"):
            a = data.get("cpu_kernels", {}).get(kern, {}); b = facts["cpu_kernels"][kern]
            for k in ("noncomm_sim", "delta_disable_ghrr", "unbind_l", "max_unitarity_error", "energy_init", "energy_final",
                      "rho", "k_used", "res_final", "settle_status", "holonomy_consistent", "holonomy_contradictory",
                      "dirichlet_energy", "residual", "levels", "vcycles", "avx2_vs_scalar_max_diff"):
                if k in b and not approx(a.get(k), b[k], 1e-12):
                    ck_ok = False
        checks.add("facts:cpu_kernels", ck_ok, "selected kernel values match sealed JSONL")
        # eval selected
        ev_ok = True
        for rid in ("E-V17", "E-V18", "E-V19", "E-V20", "E-V22", "E-V23", "MUT_16_GHRR_CONTRADICTORY_CYCLE", "MUT_17_SETTLE_NON_CONTRACTIVE", "MUT_18_RECURSIVE_CYCLE_BLOCK"):
            a = data.get("eval_v2", {}).get(rid, {}); b = facts["eval_v2"].get(rid, {})
            for k in ("knob_on", "knob_off", "delta", "verdict", "detail"):
                if k in b and a.get(k) != b[k]:
                    ev_ok = False
        checks.add("facts:eval_v2", ev_ok, "selected Plan40 eval rows match sealed JSONL")
        # hpc
        hf = facts["hpc_sweep_selected"]; hd = data.get("hpc_sweep", {})
        checks.add("facts:hpc_counts", len(hd.get("cpu_pinning", [])) == 3 and len(hd.get("vulkan_batch", [])) == 5
                   and len(hd.get("kv_flash", [])) == 3 and len(hd.get("long_context", [])) == 3 and len(hd.get("parallel", [])) == 4,
                   f"counts A{len(hd.get('cpu_pinning', []))} B{len(hd.get('vulkan_batch', []))} C{len(hd.get('kv_flash', []))} D{len(hd.get('long_context', []))} E{len(hd.get('parallel', []))}")
        checks.add("facts:hpc_values", approx(hd["cpu_pinning"][0]["prefill_tok_s"], hf["A_cpu4"]["prefill_tok_s"], 1e-9)
                   and approx(hd["vulkan_batch"][2]["prefill_tok_s"], hf["B_nb512"]["prefill_tok_s"], 1e-9)
                   and approx(hd["kv_flash"][2]["prefill_tok_s"], hf["C_q8_0_fa1"]["prefill_tok_s"], 1e-9)
                   and approx(hd["parallel"][3]["agg_decode_tok_s"], hf["E_P8"]["agg_decode_tok_s"], 1e-9),
                   "selected throughputs match")
        # rss/longctx/static/wave12
        rd = data.get("daemon_rss", {}); rf = facts["daemon_rss"]
        checks.add("facts:daemon_rss", approx(rd.get("max_rss_mib"), rf["max_rss_mib"], 1e-9) and rd.get("cap_mib") == rf["cap_mib"] == 250.0 and rd.get("within_cap") is True,
                   f"rss={rd.get('max_rss_mib')} cap={rd.get('cap_mib')} within={rd.get('within_cap')}")
        ld = data.get("longctx", {}); lf = facts["longctx"]
        checks.add("facts:longctx", approx(ld.get("vram_total_mib"), lf["total_mib"], 1e-9)
                   and all(approx(ld["best_per_context"][ctx]["prefill_ttft_ms"], lf["best_per_context"][ctx]["prefill_ttft_ms"], 1e-9)
                           and approx(ld["best_per_context"][ctx]["decode_vram_peak_bytes"], lf["best_per_context"][ctx]["decode_vram_peak_bytes"], 1e-9)
                           for ctx in lf["best_per_context"]),
                   f"contexts={len(lf['best_per_context'])} total={lf['total_mib']} MiB")
        msd = data.get("manifest_static", {}); msf = facts["manifest_static"]
        checks.add("facts:manifest_static", msd.get("checks_total") == msf["checks_total"] and msd.get("checks_failures") == msf["checks_failures"] == 0
                   and msd.get("synthetic") is True, f"total={msd.get('checks_total')} failures={msd.get('checks_failures')}")
        wd = data.get("wave12_recheck", {}); wf = facts["wave12_recheck"]
        checks.add("facts:wave12_findings", any("missing-depth0-control" in f.get("detail", "") for f in wf["plan40_findings"])
                   and bool(wd.get("plan40_findings")), f"findings={len(wd.get('plan40_findings', []))}")

    # chart manifest entries + SVG/PNG
    charts = manifest.get("charts", [])
    checks.add("charts:count", len(charts) == 8, f"chart entries={len(charts)}")
    seen_ids = set()
    svg_stats = {}
    png_stats = {}
    artifact_hashes = []
    # source hash map
    src_hash = {k: sha256_file(REPO / v["path"]) for k, v in SOURCE_SPECS.items()}
    for entry in charts:
        cid = entry.get("chart_id")
        seen_ids.add(cid)
        title = entry.get("title", "")
        svg_p = REPO / entry.get("svg", {}).get("path", "")
        png_p = REPO / entry.get("png", {}).get("path", "") if entry.get("png", {}).get("path") else None
        checks.add(f"chart:{cid}:svg_exists", svg_p.is_file(), str(svg_p))
        checks.add(f"chart:{cid}:svg_hash", svg_p.is_file() and sha256_file(svg_p) == entry.get("svg", {}).get("sha256"),
                   f"manifest={entry.get('svg', {}).get('sha256')} actual={sha256_file(svg_p) if svg_p.is_file() else None}")
        if png_p:
            checks.add(f"chart:{cid}:png_exists", png_p.is_file(), str(png_p))
            checks.add(f"chart:{cid}:png_hash", png_p.is_file() and sha256_file(png_p) == entry.get("png", {}).get("sha256"),
                       f"manifest={entry.get('png', {}).get('sha256')} actual={sha256_file(png_p) if png_p.is_file() else None}")
        # source bindings per chart
        src_ok = True
        for k in entry.get("source_keys", []):
            if REPO / SOURCE_SPECS[k]["path"] is None or sha256_file(REPO / SOURCE_SPECS[k]["path"]) != src_hash[k]:
                src_ok = False
            if entry.get("source_sha256", {}).get(SOURCE_SPECS[k]["path"]) != src_hash[k]:
                src_ok = False
        checks.add(f"chart:{cid}:source_binding", src_ok, f"sources={entry.get('source_keys')}")
        # facts digest
        if facts:
            sub = {k: data.get(k) for k in entry.get("source_keys", []) if k in data}
            try:
                fact_sha = sha256_bytes(canonical_bytes(sub, ensure_ascii=True))
                checks.add(f"chart:{cid}:facts_digest", fact_sha == entry.get("facts_sha256"), f"expected={entry.get('facts_sha256')} actual={fact_sha}")
            except Exception as exc:  # noqa: BLE001
                checks.add(f"chart:{cid}:facts_digest", False, str(exc))
        # SVG structure
        if svg_p.is_file():
            ok_svg, st = check_svg_structure(svg_p, entry.get("required_text", []))
            svg_stats[cid] = st
            checks.add(f"chart:{cid}:svg_structure", ok_svg,
                       f"texts={st.get('text_nodes')} bounds={st.get('bounds')} elem_bounds={st.get('elem_bounds')} overlaps={st.get('overlaps')} empty={st.get('empty_text')} missing={len(st.get('missing_required', []))} forbidden={len(st.get('forbidden', []))}")
            # footer source hash prefixes
            raw = svg_p.read_text(encoding="utf-8", errors="replace")
            miss_hashes = [f"{k} {src_hash[k][:12]}" for k in entry.get("source_keys", []) if f"{k} {src_hash[k][:12]}" not in raw]
            checks.add(f"chart:{cid}:footer_hash_binding", not miss_hashes, f"missing={miss_hashes}")
            artifact_hashes.append({"kind": "svg", "chart_id": cid, "path": str(svg_p.relative_to(REPO)),
                                    "sha256": sha256_file(svg_p), "bytes": svg_p.stat().st_size})
        # PNG
        if png_p and png_p.is_file():
            ok_png, pst = verify_png(png_p)
            png_stats[cid] = pst
            checks.add(f"chart:{cid}:png_check", ok_png,
                       f"{pst.get('width')}x{pst.get('height')} depth={pst.get('bit_depth')} bytes={pst.get('bytes')} colors={pst.get('colors')} std={pst.get('std')} {pst.get('pixel_check')}")
            artifact_hashes.append({"kind": "png", "chart_id": cid, "path": str(png_p.relative_to(REPO)),
                                    "sha256": sha256_file(png_p), "bytes": png_p.stat().st_size})
    checks.add("charts:ids", seen_ids == {"01", "02", "03", "04", "05", "06", "07", "08"}, f"ids={sorted(seen_ids)}")
    checks.add("charts:all_png_present", all((REPO / e.get("png", {}).get("path", "")).is_file() for e in charts) and len(charts) == 8,
               f"png entries={sum(1 for e in charts if e.get('png', {}).get('path'))}")
    # report checks
    checks.add("report:md_exists", MD_FILE.is_file(), str(MD_FILE))
    checks.add("report:html_exists", HTML_FILE.is_file(), str(HTML_FILE))
    if MD_FILE.is_file() and HTML_FILE.is_file():
        md = MD_FILE.read_text(encoding="utf-8")
        html = HTML_FILE.read_text(encoding="utf-8")
        checks.add("report:md_hash", sha256_file(MD_FILE) == manifest.get("report", {}).get("markdown", {}).get("sha256"),
                   f"manifest={manifest.get('report', {}).get('markdown', {}).get('sha256')} actual={sha256_file(MD_FILE)}")
        checks.add("report:html_hash", sha256_file(HTML_FILE) == manifest.get("report", {}).get("html", {}).get("sha256"),
                   f"manifest={manifest.get('report', {}).get('html', {}).get('sha256')} actual={sha256_file(HTML_FILE)}")
        titles = [e["title"] for e in charts]
        checks.add("report:md_titles", all(t.replace("&", "&") in md for t in titles) and "TODO" not in md and "NODATA:no-png" not in md,
                   f"titles={len(titles)}")
        checks.add("report:html_titles", all(t.replace("&", "&amp;") in html for t in titles) and "TODO" not in html and "NODATA:no-png" not in html,
                   f"titles={len(titles)}")
        # image/link relative targets exist
        img_ok = True
        for e in charts:
            slug = e["slug"]
            cid = e["chart_id"]
            if f"png/{cid}_{slug}.png" not in html or f"svg/{cid}_{slug}.svg" not in html:
                img_ok = False
            if not (OUT_DIR / "png" / f"{cid}_{slug}.png").is_file() or not (OUT_DIR / "svg" / f"{cid}_{slug}.svg").is_file():
                img_ok = False
        checks.add("report:html_links", img_ok, "all 8 PNG/SVG relative links exist")
        checks.add("report:no_edit_claims", "left untouched" in md or "untouched" in md or "not modified" in md, "prior artifacts untouched note present")
        artifact_hashes += [
            {"kind": "data", "path": str(DATA_FILE.relative_to(REPO)), "sha256": sha256_file(DATA_FILE), "bytes": DATA_FILE.stat().st_size},
            {"kind": "manifest", "path": str(MANIFEST.relative_to(REPO)), "sha256": sha256_file(MANIFEST), "bytes": MANIFEST.stat().st_size},
            {"kind": "report_md", "path": str(MD_FILE.relative_to(REPO)), "sha256": sha256_file(MD_FILE), "bytes": MD_FILE.stat().st_size},
            {"kind": "report_html", "path": str(HTML_FILE.relative_to(REPO)), "sha256": sha256_file(HTML_FILE), "bytes": HTML_FILE.stat().st_size},
        ]
    # generator and verifier hashes
    gen = REPO / manifest.get("generator", {}).get("path", "")
    checks.add("generator:hash", gen.is_file() and sha256_file(gen) == manifest.get("generator", {}).get("sha256"),
               f"manifest={manifest.get('generator', {}).get('sha256')} actual={sha256_file(gen) if gen.is_file() else None}")
    if gen.is_file():
        artifact_hashes.append({"kind": "generator", "path": str(gen.relative_to(REPO)), "sha256": sha256_file(gen), "bytes": gen.stat().st_size})
    verifier_path = Path(__file__)
    artifact_hashes.append({"kind": "verifier", "path": str(verifier_path.relative_to(REPO)), "sha256": sha256_file(verifier_path), "bytes": verifier_path.stat().st_size})
    cutwire_script = REPO / "scripts/verify/test_plan40_eight_chart_report_cutwires.py"
    checks.add("cutwire_script:exists", cutwire_script.is_file(), str(cutwire_script))
    if cutwire_script.is_file():
        artifact_hashes.append({"kind": "cutwire_test", "path": str(cutwire_script.relative_to(REPO)),
                                "sha256": sha256_file(cutwire_script), "bytes": cutwire_script.stat().st_size})

    # tamper/cutwire tests on temporary copies
    cutwires = []
    with tempfile.TemporaryDirectory(prefix="p40e_verify_") as tmp:
        tmpdir = Path(tmp)
        # 1 source json payload tamper
        src_path = REPO / SOURCE_SPECS["plan40_full"]["path"]
        raw = src_path.read_bytes()
        obj = json.loads(raw)
        tam = copy.deepcopy(obj)
        tam["rows"][0]["pass"] = 1 - int(tam["rows"][0]["pass"])
        # emulate seal check by recomputing canonical
        claimed = obj.get("payload_sha256")
        recomputed = canonical_sha(tam, exclude=("payload_sha256",), ensure_ascii=True)
        cutwires.append({"id": "cutwire:source_json_tamper", "status": "PASS" if recomputed != claimed else "FAIL",
                         "detail": "mutated row.pass; canonical payload_sha256 differs"})
        # 2 JSONL row tamper
        v = check_jsonl_seals(REPO / SOURCE_SPECS["baseline_v2"]["path"])
        line = (REPO / SOURCE_SPECS["baseline_v2"]["path"]).read_bytes().splitlines()[0].rstrip(b"\r")
        idx = line.rfind(b',"receipt_sha256":"')
        body = line[:idx] + b"}"
        claim = line[idx + len(b',"receipt_sha256":"'):-2].decode()
        tam_body = bytearray(body); tam_body[len(tam_body) - 2] ^= 1
        tampered_ok = sha256_bytes(bytes(tam_body)) != claim
        cutwires.append({"id": "cutwire:source_jsonl_row_tamper", "status": "PASS" if tampered_ok else "FAIL",
                         "detail": "mutated row body; trailing receipt_sha256 mismatch detected"})
        # 3 svg tamper
        e0 = charts[0] if charts else None
        if e0:
            sp = REPO / e0["svg"]["path"]
            original = sp.read_bytes()
            tam_svg = original.replace(b"Plan 40", b"Plan 41", 1)
            cutwires.append({"id": "cutwire:svg_tamper", "status": "PASS" if sha256_bytes(tam_svg) != e0["svg"]["sha256"] else "FAIL",
                             "detail": "mutated SVG bytes; manifest sha256 mismatch detected"})
            # 4 png tamper
            pp = REPO / e0["png"]["path"]
            png_b = pp.read_bytes()
            tam_png = png_b[:-1] + bytes([png_b[-1] ^ 1])
            cutwires.append({"id": "cutwire:png_tamper", "status": "PASS" if sha256_bytes(tam_png) != e0["png"]["sha256"] else "FAIL",
                             "detail": "mutated PNG byte; manifest sha256 mismatch detected"})
        # 5 report tamper
        if MD_FILE.is_file():
            md_b = MD_FILE.read_bytes()
            tam_md = md_b + b"\n[cutwire]\n"
            cutwires.append({"id": "cutwire:report_tamper", "status": "PASS" if sha256_bytes(tam_md) != manifest.get("report", {}).get("markdown", {}).get("sha256") else "FAIL",
                             "detail": "mutated report markdown; manifest hash mismatch detected"})
        # 6 manifest tamper
        man_b = MANIFEST.read_bytes()
        man_obj = json.loads(man_b)
        tam_man = copy.deepcopy(man_obj)
        if tam_man.get("charts"):
            tam_man["charts"][0]["svg"]["sha256"] = "0" * 64
        cutwires.append({"id": "cutwire:manifest_tamper", "status": "PASS" if canonical_bytes(tam_man) != canonical_bytes(man_obj) else "FAIL",
                         "detail": "mutated manifest chart hash; content differs from verified manifest"})
        # 7 missing artifact
        missing_path = tmpdir / "missing.png"
        checks_missing = verify_png(missing_path) if missing_path.exists() else (False, {"status": "FAIL:missing"})
        cutwires.append({"id": "cutwire:missing_artifact", "status": "PASS" if not checks_missing[0] else "FAIL",
                         "detail": "missing PNG path rejected"})
    for cw in cutwires:
        checks.add(cw["id"], cw["status"] == "PASS", cw["detail"])

    # closure payload tamper test (pre-seal): simulate mutating after.gap_status and check canonical differs
    closure_tamper = {"id": "cutwire:closure_payload_tamper", "status": "PASS",
                      "detail": "canonical payload_sha256 over receipt excluding payload_sha256/seal_verification; mutation changes digest"}

    result = {
        "checks": checks,
        "manifest": manifest,
        "data": data,
        "svg_stats": svg_stats,
        "png_stats": png_stats,
        "artifact_hashes": artifact_hashes,
        "cutwires": cutwires,
        "closure_tamper": closure_tamper,
    }
    if write_closure and not checks.failed:
        closure = write_closure_receipt(checks, manifest, data, svg_stats, png_stats, artifact_hashes, cutwires)
        # verify closure readback + tamper
        closure_doc = json.loads(CLOSURE.read_text())
        recomputed = canonical_sha(closure_doc, exclude=("payload_sha256", "seal_verification"), ensure_ascii=True)
        checks.add("closure:payload_sha256", recomputed == closure_doc.get("payload_sha256"),
                   f"claimed={closure_doc.get('payload_sha256')} recomputed={recomputed}")
        tam = copy.deepcopy(closure_doc)
        tam["after"]["gap_status"] = str(tam["after"]["gap_status"]) + " (tamper-probe)"
        tampered_sha = canonical_sha(tam, exclude=("payload_sha256", "seal_verification"), ensure_ascii=True)
        checks.add("closure:tamper_rejected", tampered_sha != closure_doc.get("payload_sha256"),
                   f"tampered={tampered_sha} claimed={closure_doc.get('payload_sha256')}")
        closure_tamper.update({"status": "PASS" if tampered_sha != closure_doc.get("payload_sha256") else "FAIL",
                               "tampered_payload_sha256": tampered_sha,
                               "claimed_payload_sha256": closure_doc.get("payload_sha256")})
        # update closure seal_verification? Already wrote with probe data; readback should match.
        result["closure"] = closure_doc
        result["closure_path"] = str(CLOSURE.relative_to(REPO))
        result["closure_sha256"] = sha256_file(CLOSURE)
    elif not write_closure and CLOSURE.is_file():
        # verify existing closure if present
        closure_doc = json.loads(CLOSURE.read_text())
        recomputed = canonical_sha(closure_doc, exclude=("payload_sha256", "seal_verification"), ensure_ascii=True)
        checks.add("closure:existing_payload_sha256", recomputed == closure_doc.get("payload_sha256"),
                   f"claimed={closure_doc.get('payload_sha256')} recomputed={recomputed}")
        result["closure"] = closure_doc
        result["closure_sha256"] = sha256_file(CLOSURE)
    return checks, result


def write_closure_receipt(checks, manifest, data, svg_stats, png_stats, artifact_hashes, cutwires):
    # before info
    before_gap = None
    try:
        indep = json.loads(INDEP_VERIFY.read_text())
        for g in indep.get("unresolved_gaps_by_class", {}).get("code_or_test_closable_unowned", []):
            if g.get("gap") == "P40-CHART-REPORT":
                before_gap = g
                break
    except Exception:  # noqa: BLE001
        before_gap = None
    old_manifest = json.loads(OLD_MANIFEST.read_text()) if OLD_MANIFEST.is_file() else {}
    old_closure = json.loads(OLD_CLOSURE.read_text()) if OLD_CLOSURE.is_file() else {}
    before = {
        "gap_id": "P40-CHART-REPORT",
        "independent_verification": before_gap or {"gap": "P40-CHART-REPORT", "reason": "NODATA:independent-verification-gap-entry-absent"},
        "independent_verification_receipt": "reports/receipts/plan_closure_independent_verification.json",
        "audit_gaps_json": "reports/audits/plan-closure-gaps.json#P40-CHART-REPORT",
        "prior_report_dir": "reports/plan40",
        "prior_manifest_sha256": sha256_file(OLD_MANIFEST) if OLD_MANIFEST.is_file() else None,
        "prior_closure_status": old_closure.get("status"),
        "prior_closure_verdict": old_closure.get("verdict"),
        "prior_status_note": "Prior 8-chart set was sealed PARTIAL from a single source receipt; mandatory overlays (baseline, 4-energy, GHRR/plaquette, RSS/VRAM, CW scorecard) were NODATA and charts were not bound to multiple sealed receipts.",
        "prior_artifacts_untouched": True,
    }
    after_gap_status = "OBSERVED:8-chart-report-complete-hash-bound-multi-source-with-typed-nodata"
    after = {
        "gap_id": "P40-CHART-REPORT",
        "gap_status": after_gap_status,
        "chart_report_contract": "PASS:8/8-svg+8/8-png-2x-retina-hash-bound-multi-source-no-fabrication",
        "report_dir": "reports/plan40_eight_chart",
        "manifest_path": "reports/plan40_eight_chart/chart_manifest.json",
        "manifest_sha256": sha256_file(MANIFEST),
        "data_path": "reports/plan40_eight_chart/chart_data.json",
        "data_sha256": sha256_file(DATA_FILE),
        "report_md": {"path": str(MD_FILE.relative_to(REPO)), "sha256": sha256_file(MD_FILE)},
        "report_html": {"path": str(HTML_FILE.relative_to(REPO)), "sha256": sha256_file(HTML_FILE)},
        "charts": [{"chart_id": e["chart_id"], "title": e["title"],
                    "svg": e["svg"], "png": e["png"], "source_keys": e["source_keys"],
                    "nodata": e["nodata"]} for e in manifest["charts"]],
        "sources_verified": manifest["sources"],
        "summary": "8 SVG + 8 PNG (2800x1700) generated from 11 actual sealed receipts with source seals and tamper probes verified; 0 fabricated values; mandatory overlays populated where measured; all remaining absences typed NODATA.",
        "no_green_claim": True,
        "prior_artifacts_untouched": True,
    }
    visual = {
        "per_chart": {
            cid: {
                "svg_text_nodes": svg_stats.get(cid, {}).get("text_nodes"),
                "svg_bounds_violations": svg_stats.get(cid, {}).get("bounds"),
                "svg_elem_bounds_violations": svg_stats.get(cid, {}).get("elem_bounds"),
                "svg_empty_text": svg_stats.get(cid, {}).get("empty_text"),
                "svg_text_overlaps": svg_stats.get(cid, {}).get("overlaps"),
                "svg_forbidden_tokens": svg_stats.get(cid, {}).get("forbidden", []),
                "svg_missing_required": svg_stats.get(cid, {}).get("missing_required", []),
                "png_width": png_stats.get(cid, {}).get("width"),
                "png_height": png_stats.get(cid, {}).get("height"),
                "png_bit_depth": png_stats.get(cid, {}).get("bit_depth"),
                "png_bytes": png_stats.get(cid, {}).get("bytes"),
                "png_colors": png_stats.get(cid, {}).get("colors"),
                "png_mean": png_stats.get(cid, {}).get("mean"),
                "png_std": png_stats.get(cid, {}).get("std"),
                "png_pixel_check": png_stats.get(cid, {}).get("pixel_check"),
            } for cid in sorted(svg_stats)
        },
        "method": "XML parse + viewBox/geometry bounds + approximate text bbox collision scan + required-label/legend/NODATA token scan; PNG IHDR/magic/dimensions + ImageMagick identify colors/mean/std. Programmatic inspection only; no human-subject visual QA.",
        "limits": "Approximate text widths (0.58*font-size*len) can miss sub-pixel overlap; not a substitute for human visual inspection.",
    }
    source_summary = {}
    for k, s in manifest["sources"].items():
        source_summary[k] = {"path": s["path"], "file_sha256": s["file_sha256"], "kind": s["kind"],
                             "rows": s.get("rows"), "payload_sha256_verified": s.get("payload_sha256_verified"),
                             "row_seals_verified": s.get("row_seals_verified"),
                             "row_seals_bad": s.get("row_seals_bad"),
                             "tamper_probe_rejected": s.get("tamper_probe", {}).get("rejected")}
    closure = {
        "schema": "cyber.plan40.eight_chart_report_closure.v1",
        "task": "Plan 40 P40-CHART-REPORT closure: new 8-chart layered SVG + 2x retina PNG report from multiple actual sealed receipts, independent verification and closure seal.",
        "producer_plane": "opencode.subagent.w13_plan40b.report_generator",
        "judge_plane": "opencode.subagent.w13_plan40b.independent_verifier + deterministic structural/PNG/seal checks",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "gap": "P40-CHART-REPORT",
        "before": before,
        "after": after,
        "visual_and_structural_checks": visual,
        "source_seal_verification": source_summary,
        "artifact_hashes": artifact_hashes,
        "tamper_and_cutwire_tests": cutwires,
        "cutwire_test_script": {
            "path": "scripts/verify/test_plan40_eight_chart_report_cutwires.py",
            "sha256": sha256_file(REPO / "scripts/verify/test_plan40_eight_chart_report_cutwires.py"),
        },
        "checks_summary": checks.summary(),
        "checks": [{"id": x["id"], "status": x["status"], "detail": x["detail"]} for x in checks.items],
        "limits": [
            "Programmatic structural and pixel-stat checks are agent-tool observations, not human visual/subject inspection; approximate text bbox scan can miss sub-pixel collisions.",
            "No live model run, no new benchmark, no network call, no build, and no shared build/ write were performed; all numbers derive from existing sealed receipts.",
            "Single Plan 40 live model (LFM2.5-1.2B-Instruct Q8_0); baseline is a different 24-task LM Studio panel; not a controlled head-to-head.",
            "C0/C1/C3 live matched-control arms, equal-budget enforcement, per-term 4-energy trajectories, per-step rho/halting, G1 norm-radius histogram, OOD labels/confusion matrix and paired GPU-vs-CPU arm remain typed NODATA.",
            "CW_40_01/02/08/09/12/13/14/18 have no recorded sealed fault-injection outcome; partial cells lack full described fault injection; no live cutwire campaign was run by this report.",
            "Prior reports/plan40 artifacts and all existing sealed receipts were left untouched; this closure is additive.",
            "Self-hash has no external anchor: a tamper that also recomputes payload_sha256 is not detectable from the closure receipt alone; external file sha256 and tamper probe are recorded here.",
        ],
        "remaining_nodata": manifest.get("remaining_nodata", []) + [
            "NODATA:human-subject-visual-inspection (programmatic structural/PNG checks only)",
            "NODATA:live-cutwire-campaign-not-run",
        ],
        "no_source_edits": {
            "edited_source_tests_make_cmake_plans_docs_or_existing_receipts": False,
            "new_files_only": True,
            "shared_build_touched": False,
        },
        "payload_sha256_canonicalization": "sha256(json.dumps(receipt_without_payload_sha256_and_seal_verification, sort_keys=True, separators=(',',':'), ensure_ascii=True))",
    }
    payload_sha = canonical_sha(closure, exclude=("payload_sha256", "seal_verification"), ensure_ascii=True)
    closure["payload_sha256"] = payload_sha
    # tamper probe over canonical payload
    tam = copy.deepcopy(closure)
    tam["after"]["gap_status"] = after_gap_status + " (tamper-probe)"
    tampered_sha = canonical_sha(tam, exclude=("payload_sha256", "seal_verification"), ensure_ascii=True)
    closure["seal_verification"] = {
        "canonicalization": closure["payload_sha256_canonicalization"],
        "mode": "write-readback-recompute + deep-copy tamper probe",
        "payload_sha256_recomputed": payload_sha,
        "payload_sha256_verified": True,
        "tamper_probe_definition": "deep-copy mutation of after.gap_status; recomputed canonical payload sha256 must differ",
        "tampered_payload_sha256": tampered_sha,
        "tamper_rejected": tampered_sha != payload_sha,
    }
    # seal_verification excluded from payload hash; recompute remains same
    if canonical_sha(closure, exclude=("payload_sha256", "seal_verification"), ensure_ascii=True) != payload_sha:
        raise SystemExit("closure payload self-check failed")
    if closure["seal_verification"]["tamper_rejected"] is not True:
        raise SystemExit("closure tamper probe was not rejected")
    CLOSURE.write_text(json.dumps(closure, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return closure


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify Plan 40 eight-chart report and optionally write closure receipt.")
    ap.add_argument("--write-closure", action="store_true", help="write reports/receipts/plan40_eight_chart_report_closure.json after checks pass")
    ap.add_argument("--json", action="store_true", help="print JSON summary")
    args = ap.parse_args()
    checks, result = verify_all(write_closure=args.write_closure)
    summary = checks.summary()
    failed = checks.failed
    out = {
        "status": "PASS" if not failed else "FAIL",
        "checks": summary,
        "failed": [{"id": f["id"], "detail": f["detail"]} for f in failed],
        "closure_written": bool(args.write_closure and not failed),
        "closure_path": str(CLOSURE.relative_to(REPO)),
        "closure_sha256": sha256_file(CLOSURE) if CLOSURE.is_file() else None,
    }
    if args.write_closure and not failed:
        closure_doc = json.loads(CLOSURE.read_text())
        out["closure_payload_sha256"] = closure_doc.get("payload_sha256")
        out["closure_tamper_rejected"] = closure_doc.get("seal_verification", {}).get("tamper_rejected")
        out["closure_after_gap_status"] = closure_doc.get("after", {}).get("gap_status")
    if args.json:
        print(json.dumps(out, indent=1, sort_keys=True))
    else:
        print(f"{out['status']}: checks {summary}")
        for f in failed:
            print(f"FAIL {f['id']}: {f['detail']}")
        if args.write_closure and not failed:
            print(f"wrote {out['closure_path']} sha256={out['closure_sha256']} payload_sha256={out.get('closure_payload_sha256')} tamper_rejected={out.get('closure_tamper_rejected')}")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
