#!/usr/bin/env python3
"""
generate_plan40_report.py - Plan 40 8-chart layered SVG + 2x retina PNG report,
hash manifest and sealed closure receipt, generated ONLY from the sealed
reports/receipts/plan40_live_full_bench.json receipt.

Reporting tool ONLY (never part of the C++23 control plane). It never edits
source, tests, Make/CMake, plans, docs or existing receipts, and it never
builds anything.

Honesty rules enforced here:
  * every number comes from the sealed receipt (or is a documented
    deterministic derivation: bootstrap CI, per-family aggregation, ratio);
  * missing data is an explicit NODATA:<reason> annotation, never a zero;
  * no GREEN / quality claim: labels are OBSERVED, NODATA or PARTIAL;
  * the closure receipt is sealed with the same canonical payload_sha256
    scheme as the source receipt and tamper-probed after write/readback.

Usage:
  python3 scripts/reports/generate_plan40_report.py            # full pipeline
  python3 scripts/reports/generate_plan40_report.py --no-png   # SVG/report only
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
SRC_RECEIPT = REPO / "reports/receipts/plan40_live_full_bench.json"
OUT_DIR = REPO / "reports/plan40"
CLOSURE_RECEIPT = REPO / "reports/receipts/plan40_live_report_and_controls_closure.json"
PNG_RENDERER = REPO / "scripts/reports/render_png_exports.py"

# ---------------------------------------------------------------------------
# constants / palette
# ---------------------------------------------------------------------------
W, H = 1400, 850
FOOTER_Y = 758

STAGES = [
    "L0_RawNaive",
    "L1_ContextOs",
    "L2_ReasoningEngine",
    "L3_QuantumSyntergic",
    "L4_Recursive",
    "L4_FlatControl",
    "L5_TierAVulkanLatent",
]
LADDER = [
    "L0_RawNaive",
    "L1_ContextOs",
    "L2_ReasoningEngine",
    "L3_QuantumSyntergic",
    "L4_Recursive",
    "L5_TierAVulkanLatent",
]
SHORT = {
    "L0_RawNaive": "L0",
    "L1_ContextOs": "L1",
    "L2_ReasoningEngine": "L2",
    "L3_QuantumSyntergic": "L3",
    "L4_Recursive": "L4R",
    "L4_FlatControl": "L4F",
    "L5_TierAVulkanLatent": "L5",
}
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
C_BAND = "#fef3c7"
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


# ---------------------------------------------------------------------------
# hashing / receipt helpers
# ---------------------------------------------------------------------------
def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    return sha256_bytes(p.read_bytes())


def canonical_payload_sha256(obj: dict) -> str:
    clone = {k: v for k, v in obj.items() if k != "payload_sha256"}
    blob = json.dumps(clone, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256_bytes(blob.encode("ascii"))


def verify_source() -> dict:
    d = json.loads(SRC_RECEIPT.read_text())
    claimed = d.get("payload_sha256")
    computed = canonical_payload_sha256(d)
    if claimed != computed:
        raise SystemExit(f"source receipt payload mismatch: claimed {claimed} != {computed}")
    if d.get("seal_verification", {}).get("payload_sha256_verified") is not True:
        raise SystemExit("source receipt does not assert payload_sha256_verified")
    return d


# ---------------------------------------------------------------------------
# deterministic statistics
# ---------------------------------------------------------------------------
def percentile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return float("nan")
    idx = q * (len(sorted_vals) - 1)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return sorted_vals[lo]
    frac = idx - lo
    return sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac


def bootstrap_mean_ci(values: list[float], seed: int, n: int = 2000) -> tuple[float, float, float]:
    """Deterministic percentile bootstrap of the mean (95% CI)."""
    m = len(values)
    if m == 0:
        return float("nan"), float("nan"), float("nan")
    rng = random.Random(seed)
    means = []
    for _ in range(n):
        s = 0.0
        for _ in range(m):
            s += values[rng.randrange(m)]
        means.append(s / m)
    means.sort()
    mean = sum(values) / m
    return mean, percentile(means, 0.025), percentile(means, 0.975)


# ---------------------------------------------------------------------------
# SVG primitives
# ---------------------------------------------------------------------------
def t(x, y, s, size=13, anchor="start", fill=C_TEXT, weight="normal", italic=False):
    extra = ' font-style="italic"' if italic else ""
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-family="{FONT}" font-size="{size}" '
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


def polyline(points, stroke, sw=2, dash=None):
    pts = " ".join(f"{x:.1f},{y:.1f}" for x, y in points)
    d = f' stroke-dasharray="{dash}"' if dash else ""
    return f'<polyline points="{pts}" fill="none" stroke="{stroke}" stroke-width="{sw}"{d}/>'


def nodata_box(x, y, w, h, label, reason, size=12):
    out = [
        rect(x, y, w, h, "url(#nodataHatch)", C_NODATA, 1),
        t(x + w / 2, y + h / 2 - 4, label, size=size, anchor="middle", fill=C_MUTED, weight="bold"),
        t(x + w / 2, y + h / 2 + 13, reason, size=size - 1, anchor="middle", fill=C_MUTED),
    ]
    return out


def defs_layer():
    return (
        '<g id="defs"><defs>'
        '<pattern id="nodataHatch" width="8" height="8" patternUnits="userSpaceOnUse" '
        'patternTransform="rotate(45)">'
        f'<rect width="8" height="8" fill="{C_NODATA_BG}"/>'
        f'<line x1="0" y1="0" x2="0" y2="8" stroke="{C_NODATA}" stroke-width="2"/>'
        "</pattern></defs></g>"
    )


def bg_grid():
    out = [rect(0, 0, W, H, "#ffffff")]
    for x in range(0, W + 1, 100):
        out.append(line(x, 0, x, FOOTER_Y, C_GRID, 0.5))
    for y in range(0, FOOTER_Y + 1, 50):
        out.append(line(0, y, W, y, C_GRID, 0.5))
    return "\n".join(out)


def footer(chart_id, title, receipt, nodata_lines):
    lines = [
        f"Plan 40 chart {chart_id}/08 - {title} - source reports/receipts/plan40_live_full_bench.json",
        f"payload {receipt['payload_sha256'][:16]}... - file {sha256_file(SRC_RECEIPT)[:16]}... - "
        f"rows 672/672 (96 tasks x 7 stages) - single model LFM2.5-1.2B-Instruct Q8_0",
        "NODATA: " + (" | ".join(nodata_lines) if nodata_lines else "none in this chart"),
    ]
    out = [rect(0, FOOTER_Y, W, H - FOOTER_Y, "#f7f9fb"), line(0, FOOTER_Y, W, FOOTER_Y, C_GRID, 1)]
    for i, s in enumerate(lines):
        out.append(t(24, FOOTER_Y + 22 + i * 22, s, size=12, fill=C_MUTED))
    return "\n".join(out)


def render_svg(chart_id, title, subtitle, layers, receipt, nodata_lines):
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
        f'role="img" aria-labelledby="title{chart_id} desc{chart_id}">',
        f'<title id="title{chart_id}">{escape(title)}</title>',
        f'<desc id="desc{chart_id}">{escape(subtitle)}</desc>',
        defs_layer(),
        '<g id="bg-grid">',
        bg_grid(),
        t(40, 46, f"Plan 40 - {title}", size=24, weight="bold"),
        t(40, 76, subtitle, size=14, fill=C_MUTED),
        t(1360, 46, f"chart {chart_id}/08", size=14, anchor="end", fill=C_MUTED),
        t(1360, 68, "OBSERVED / NODATA (no GREEN claim)", size=12, anchor="end", fill=C_MUTED),
        "</g>",
    ]
    for layer_id, body in layers:
        parts.append(f'<g id="{layer_id}">\n{body}\n</g>')
    parts.append(footer(chart_id, title, receipt, nodata_lines))
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# data model
# ---------------------------------------------------------------------------
class P40:
    def __init__(self, receipt: dict):
        self.d = receipt
        self.rows = receipt["rows"]
        self.stages = STAGES
        self.tasks = sorted({r["task_id"] for r in self.rows})
        self.families = list(receipt["manifest"]["families"])
        self.family_of = {r["task_id"]: r["family"] for r in self.rows}
        self.pass_by = {(r["stage"], r["task_id"]): int(r["pass"]) for r in self.rows}
        self.row_by = {(r["stage"], r["task_id"]): r for r in self.rows}
        self.per_stage = receipt["results"]["per_stage"]
        self.per_family = receipt["results"]["per_family"]
        self.pairs = receipt["depth0_pairing"]["pairs"]
        if len(self.tasks) != 96 or len(self.rows) != 672:
            raise SystemExit("unexpected receipt shape: expected 96 tasks / 672 rows")

    def passes(self, stage):
        return [self.pass_by[(stage, task)] for task in self.tasks]

    def paired(self, a, b):
        return [self.pass_by[(a, task)] - self.pass_by[(b, task)] for task in self.tasks]

    def family_tasks(self, family):
        return [task for task in self.tasks if self.family_of[task] == family]

    def family_paired(self, family, a, b):
        return [self.pass_by[(a, task)] - self.pass_by[(b, task)] for task in self.family_tasks(family)]

    def family_stage_acc(self, family, stage):
        tasks = self.family_tasks(family)
        return sum(self.pass_by[(stage, task)] for task in tasks) / len(tasks)

    def stage_acc(self, stage):
        return self.per_stage[stage]["accuracy"]


# ---------------------------------------------------------------------------
# chart 1 - model x family matrix
# ---------------------------------------------------------------------------
def blues(v: float) -> str:
    v = max(0.0, min(1.0, v))
    lo = (247, 251, 255)
    hi = (8, 48, 107)
    rgb = tuple(round(lo[i] + (hi[i] - lo[i]) * v) for i in range(3))
    return "#{:02x}{:02x}{:02x}".format(*rgb)


def chart01(p: P40):
    x0, y0, cw, ch = 280, 190, 116, 44
    out = []
    for j, stage in enumerate(p.stages):
        label = SHORT[stage]
        out.append(t(x0 + j * cw + cw / 2, y0 - 12, label, size=13, anchor="middle", weight="bold"))
    for i, family in enumerate(p.families):
        y = y0 + i * ch
        n = len(p.family_tasks(family))
        out.append(t(x0 - 10, y + ch / 2 + 4, f"{family} (n={n})", size=11, anchor="end"))
        for j, stage in enumerate(p.stages):
            v = p.family_stage_acc(family, stage)
            x = x0 + j * cw
            out.append(rect(x, y + 2, cw - 2, ch - 4, blues(v), "#ffffff", 1))
            out.append(t(x + (cw - 2) / 2, y + ch / 2 + 5, f"{v * 100:.0f}%", size=12,
                         anchor="middle", fill="#ffffff" if v > 0.55 else C_TEXT,
                         weight="bold"))
    # control baseline layer: L4 flat control column outline
    jf = p.stages.index("L4_FlatControl")
    out.append(rect(x0 + jf * cw - 1, y0 - 2, cw, len(p.families) * ch + 2, "none", C_CTRL, 2.5,
                    ' stroke-dasharray="6 4"'))
    out.append(t(x0 + jf * cw + cw / 2, y0 + len(p.families) * ch + 22,
                 "dashed = C2 depth-0 control arm (L4_FlatControl)", size=12,
                 anchor="middle", fill=C_CTRL))
    out.append(t(x0, y0 + len(p.families) * ch + 52,
                 "Single model only: LFM2.5-1.2B-Instruct Q8_0. Cell = per-family stage accuracy (passes/tasks).",
                 size=13, fill=C_MUTED))
    out.append(t(x0, y0 + len(p.families) * ch + 74,
                 "NODATA: 2026-12-21 baseline receipts not present in this source receipt -> no model x model comparison and no 0-regression audit.",
                 size=12, fill=C_MUTED))
    layers = [
        ("bands-and-fills", ""),
        ("control-baseline", ""),
        ("candidate-data", "\n".join(out)),
        ("annotations", ""),
    ]
    nodata = ["baseline-2026-12-21-receipts-not-in-source", "zero-regression-audit-not-derivable"]
    return ("Baseline vs Plan 40 Model x Family Matrix",
            "Per-family, per-stage accuracy from the sealed live receipt; single model, no baseline overlay available.",
            layers, nodata)


# ---------------------------------------------------------------------------
# chart 2 - 6-stage ablation ladder (waterfall)
# ---------------------------------------------------------------------------
def chart02(p: P40):
    left, right, top, bottom = 170, 1250, 210, 650
    ymax = 0.80
    def yv(v):
        return bottom - (v / ymax) * (bottom - top)
    out = []
    for v in [0.0, 0.2, 0.4, 0.6, 0.8]:
        out.append(line(left, yv(v), right, yv(v), C_GRID, 1))
        out.append(t(left - 8, yv(v) + 4, f"{v * 100:.0f}%", size=12, anchor="end", fill=C_MUTED))
    # control baseline line (C2 / L4 flat)
    flat = p.stage_acc("L4_FlatControl")
    out.append(line(left, yv(flat), right, yv(flat), C_CTRL, 2, "7 5"))
    out.append(t(right, yv(flat) - 8, f"C2 anchor L4_FlatControl {flat * 100:.1f}%", size=12,
                 anchor="end", fill=C_CTRL))
    prev = 0.0
    step = (right - left - 60) / len(LADDER)
    for i, stage in enumerate(LADDER):
        acc = p.stage_acc(stage)
        if i == 0:
            mean, lo, hi = bootstrap_mean_ci(p.passes(stage), 0x40C000 + i)
        else:
            mean, lo, hi = bootstrap_mean_ci(p.paired(stage, LADDER[i - 1]), 0x40C000 + i)
        delta = acc - prev
        x = left + 30 + i * step
        bw = step * 0.58
        y_top, y_bot = yv(max(prev, acc)), yv(min(prev, acc))
        if delta > 0:
            color = C_GOOD
        elif delta < 0:
            color = C_BAD
        else:
            color = C_NODATA
        no_lift = lo <= 0.0 <= hi
        if no_lift:
            color = C_NODATA
        out.append(rect(x, y_top, bw, max(2, y_bot - y_top), color, "#ffffff", 1))
        # CI whisker on the step delta
        c_lo = yv(max(0.0, min(1.0, prev + lo)))
        c_hi = yv(max(0.0, min(1.0, prev + hi)))
        cx = x + bw / 2
        out.append(line(cx, min(c_lo, c_hi), cx, max(c_lo, c_hi), C_TEXT, 1.5))
        out.append(line(cx - 7, c_lo, cx + 7, c_lo, C_TEXT, 1.5))
        out.append(line(cx - 7, c_hi, cx + 7, c_hi, C_TEXT, 1.5))
        out.append(t(cx, yv(max(prev, acc)) - 12, f"{delta * 100:+.1f}pp", size=12,
                     anchor="middle", weight="bold"))
        out.append(t(cx, yv(max(prev, acc)) - 28, "NO-LIFT" if no_lift else "lift", size=11,
                     anchor="middle", fill=C_MUTED))
        out.append(t(cx, bottom + 24, f"{SHORT[stage]}", size=13, anchor="middle", weight="bold"))
        out.append(t(cx, bottom + 42, f"{acc * 100:.1f}%", size=12, anchor="middle", fill=C_MUTED))
        prev = acc
    out.append(t(left, bottom + 74,
                 "Bars = cumulative step delta; whiskers = 95% percentile bootstrap CI over 96 paired tasks (2000 resamples, fixed seed).",
                 size=13, fill=C_MUTED))
    out.append(t(left, bottom + 94,
                 "NO-LIFT = CI includes 0. Ladder is L0,L1,L2,L3,L4_Recursive,L5; CIs are unadjusted for multiplicity.",
                 size=12, fill=C_MUTED))
    layers = [
        ("bands-and-fills", ""),
        ("control-baseline", ""),
        ("candidate-data", "\n".join(out)),
        ("annotations", ""),
    ]
    return ("6-Stage Ablation Ladder L0..L5",
            "Cumulative ablation steps with paired bootstrap CIs; non-significant steps marked NO-LIFT, never GREEN.",
            layers, ["ladder-uses-L4_Recursive-not-a-C0..C3-arm", "CIs-unadjusted"])


# ---------------------------------------------------------------------------
# chart 3 - matched controls forest
# ---------------------------------------------------------------------------
def chart03(p: P40):
    x0, x1 = 300, 1080
    zero = (x0 + x1) / 2
    lo_pp, hi_pp = -90.0, 90.0
    def xv(v):
        return zero + (v / hi_pp) * ((x1 - x0) / 2)
    entries = []
    mean, lo, hi = bootstrap_mean_ci(p.paired("L4_Recursive", "L4_FlatControl"), 0x40D000)
    entries.append(("overall L4R - L4F (96 tasks)", mean * 100, lo * 100, hi * 100, True))
    for fi, family in enumerate(p.families):
        vals = p.family_paired(family, "L4_Recursive", "L4_FlatControl")
        mean, lo, hi = bootstrap_mean_ci(vals, 0x40D100 + fi)
        entries.append((f"{family} (n={len(vals)})", mean * 100, lo * 100, hi * 100, False))
    row_h = 34
    y = 190
    out = []
    for v in [lo_pp, -60, -30, 0, 30, 60, hi_pp]:
        out.append(line(xv(v), y - 14, xv(v), y + row_h * (len(entries) + 3), C_GRID if v else C_ZERO,
                        1.5 if v == 0 else 1))
        out.append(t(xv(v), y - 20, f"{v:+.0f}pp", size=11, anchor="middle", fill=C_MUTED))
    for label, mean, lo, hi, bold in entries:
        cy = y + row_h / 2
        out.append(t(x0 - 12, cy + 4, label, size=12 if not bold else 13, anchor="end",
                     weight="bold" if bold else "normal"))
        color = C_ACCENT if bold else C_CAND
        out.append(line(xv(lo), cy, xv(hi), cy, color, 2))
        out.append(line(xv(lo), cy - 5, xv(lo), cy + 5, color, 2))
        out.append(line(xv(hi), cy - 5, xv(hi), cy + 5, color, 2))
        out.append(circle(xv(mean), cy, 5 if bold else 4, color))
        out.append(t(x1 + 14, cy + 4, f"{mean:+.1f} [{lo:+.1f},{hi:+.1f}]", size=11, fill=C_MUTED))
        y += row_h
    # C0/C1/C3 NODATA rows
    for cid in ("C0", "C1", "C3"):
        out.append(t(x0 - 12, y + row_h / 2 + 4, f"{cid} matched control", size=12, anchor="end"))
        out.append(rect(x0, y + 5, x1 - x0, row_h - 10, "url(#nodataHatch)", C_NODATA, 1))
        out.append(t((x0 + x1) / 2, y + row_h / 2 + 4,
                     "NODATA:live-arm-not-in-7-stage-ladder", size=12, anchor="middle",
                     fill=C_MUTED, weight="bold"))
        y += row_h
    out.append(t(x0, y + 34,
                 "CIs are 95% percentile bootstrap of paired pass deltas (family sizes n=6 or n=15, 2000 resamples, fixed seed).",
                 size=13, fill=C_MUTED))
    out.append(t(x0, y + 54,
                 "C2 is the L4_FlatControl arm (mapped, not a separate run). Holm adjustment and KG-40-5 kill threshold are NODATA:not-in-source.",
                 size=12, fill=C_MUTED))
    layers = [
        ("bands-and-fills", ""),
        ("control-baseline", ""),
        ("candidate-data", "\n".join(out)),
        ("annotations", ""),
    ]
    return ("Matched Controls Panel C0..C3 + depth=0",
            "Paired forest plot of recursive-vs-flat deltas; C0/C1/C3 live arms are typed NODATA, never fabricated.",
            layers, ["C0/C1/C3-live-arms-not-in-7-stage-ladder", "holm-adjustment-not-computed",
                     "kg40-5-kill-threshold-not-in-source"])


# ---------------------------------------------------------------------------
# chart 4 - 4-energy settling
# ---------------------------------------------------------------------------
def chart04(p: P40):
    import statistics
    energy = {}
    h1 = {}
    for stage in p.stages:
        vals = [r["syntergic_dirichlet_energy"] for r in p.rows if r["stage"] == stage]
        energy[stage] = (statistics.mean(vals), max(vals))
        h1[stage] = sum(r["sheaf_h1_obstructions"] for r in p.rows if r["stage"] == stage)
    out = []
    # left: mean dirichlet energy per stage
    left, right, top, bottom = 120, 660, 210, 560
    ymax = 5.0
    def yv(v):
        return bottom - (v / ymax) * (bottom - top)
    out.append(t(left, top - 16, "Mean syntergic Dirichlet energy (context-level)", size=13, weight="bold"))
    for v in [0, 1, 2, 3, 4, 5]:
        out.append(line(left, yv(v), right, yv(v), C_GRID, 1))
        out.append(t(left - 8, yv(v) + 4, f"{v}", size=11, anchor="end", fill=C_MUTED))
    step = (right - left) / len(p.stages)
    for i, stage in enumerate(p.stages):
        mean, mx = energy[stage]
        x = left + i * step + step * 0.2
        bw = step * 0.6
        out.append(rect(x, yv(mean), bw, max(1, bottom - yv(mean)), C_CAND, "#ffffff", 1))
        out.append(line(x, yv(mx), x + bw, yv(mx), C_BAD, 2))
        out.append(t(x + bw / 2, bottom + 18, SHORT[stage], size=11, anchor="middle"))
    out.append(t(left, bottom + 42,
                 "Identical means across L3/L4R/L4F/L5 -> this is a context-level invariant, not a per-stage settling measurement.",
                 size=12, fill=C_MUTED))
    # right: sheaf H1
    left2, right2 = 780, 1310
    out.append(t(left2, top - 16, "Sheaf H1 obstructions (sum per stage)", size=13, weight="bold"))
    hmax = max(1, max(h1.values()))
    def yv2(v):
        return bottom - (v / hmax) * (bottom - top)
    for v in [0, hmax / 2, hmax]:
        out.append(line(left2, yv2(v), right2, yv2(v), C_GRID, 1))
        out.append(t(left2 - 8, yv2(v) + 4, f"{v:g}", size=11, anchor="end", fill=C_MUTED))
    step2 = (right2 - left2) / len(p.stages)
    for i, stage in enumerate(p.stages):
        val = h1[stage]
        x = left2 + i * step2 + step2 * 0.2
        bw = step2 * 0.6
        hgt = (val / hmax) * (bottom - top)
        out.append(rect(x, bottom - hgt, bw, max(0.5, hgt), C_ACCENT, "#ffffff", 1))
        out.append(t(x + bw / 2, bottom - hgt - 7, str(val), size=11, anchor="middle"))
        out.append(t(x + bw / 2, bottom + 18, SHORT[stage], size=11, anchor="middle"))
    # contraction band inset (left panel, upper area)
    inset_x, inset_y, inset_w, inset_h = 150, 300, 470, 90
    out.append(t(inset_x, inset_y - 10, "Banach contraction band (rho < 1) - per-step residuals", size=13, weight="bold"))
    out.append(rect(inset_x, inset_y, inset_w * (1 / 1.2), inset_h, C_BAND, "none"))
    out.append(rect(inset_x + inset_w * (1 / 1.2), inset_y, inset_w * (0.2 / 1.2), inset_h, "#f3f4f6", "none"))
    out.append(line(inset_x, inset_y + inset_h / 2, inset_x + inset_w, inset_y + inset_h / 2, C_TEXT, 1.5))
    for v in [0.0, 0.5, 1.0, 1.2]:
        x = inset_x + inset_w * (v / 1.2)
        out.append(line(x, inset_y + inset_h - 6, x, inset_y + inset_h + 6, C_MUTED, 1))
        out.append(t(x, inset_y + inset_h + 20, f"{v:.1f}", size=10, anchor="middle", fill=C_MUTED))
    out.append(t(inset_x + inset_w / 2, inset_y + inset_h / 2 - 10,
                 "NODATA:no-per-step-residual-trajectory-in-receipt", size=12, anchor="middle",
                 fill=C_MUTED, weight="bold"))
    out.append(t(inset_x + inset_w / 2, inset_y + inset_h / 2 + 28,
                 "derivable stage ratio of mean energy = 1.000 after L3 (not a contraction measurement)",
                 size=11, anchor="middle", fill=C_MUTED))
    # NODATA boxes for missing energy lines
    boxes = [
        ("FEP", "NODATA:not-in-receipt"),
        ("Hopfield", "NODATA:not-in-receipt"),
        ("GHRR_Unbind", "NODATA:not-in-receipt"),
        ("Wilson_Plaquette", "NODATA:not-in-receipt"),
    ]
    for i, (label, reason) in enumerate(boxes):
        bx = 120 + i * 320
        out.extend(nodata_box(bx, 640, 300, 52, label, reason))
    out.append(t(120, 724, "Halting step: NODATA:no-per-step-halting-field-in-receipt.", size=12, fill=C_MUTED))
    layers = [
        ("bands-and-fills", ""),
        ("control-baseline", ""),
        ("candidate-data", "\n".join(out)),
        ("annotations", ""),
    ]
    return ("4-Energy Settling & Contraction Trajectories",
            "Only context-level Dirichlet energy and sheaf H1 exist in the receipt; four named energy lines and the halting step are typed NODATA.",
            layers, ["FEP/Hopfield/GHRR_Unbind/Wilson_Plaquette-trajectories-not-in-receipt",
                     "per-step-halting-not-in-receipt", "banach-rho-band-unmeasured"])


# ---------------------------------------------------------------------------
# chart 5 - depth vs compute pareto
# ---------------------------------------------------------------------------
def chart05(p: P40):
    import statistics
    l4 = [r for r in p.rows if r["stage"] == "L4_Recursive"]
    by_depth = {}
    for r in l4:
        by_depth.setdefault(r["recursive_depth_reached"], []).append(r)
    flat = [r for r in p.rows if r["stage"] == "L4_FlatControl"]
    points = []
    for dep in sorted(by_depth):
        rs = by_depth[dep]
        points.append((dep, sum(x["pass"] for x in rs) / len(rs),
                       statistics.mean(x["latency_ms"] for x in rs),
                       statistics.mean(x["completion_tokens_api"] for x in rs), len(rs)))
    flat_point = ("flat", sum(x["pass"] for x in flat) / len(flat),
                  statistics.mean(x["latency_ms"] for x in flat),
                  statistics.mean(x["completion_tokens_api"] for x in flat), len(flat))
    out = []
    panels = [
        (100, 670, "accuracy vs mean latency (ms)", lambda q: q[2], 16000),
        (760, 1330, "accuracy vs mean completion tokens", lambda q: q[3], 3200),
    ]
    for (px0, px1, xlabel, xf, xmax) in panels:
        py0, py1 = 210, 570
        def xv(v):
            return px0 + 50 + (v / xmax) * (px1 - px0 - 90)
        def yv(v):
            return py1 - v * (py1 - py0)
        out.append(t(px0, py0 - 24, xlabel, size=13, weight="bold"))
        for v in [0.0, 0.25, 0.5, 0.75, 1.0]:
            out.append(line(px0 + 50, yv(v), px1 - 40, yv(v), C_GRID, 1))
            out.append(t(px0 + 42, yv(v) + 4, f"{v * 100:.0f}%", size=11, anchor="end", fill=C_MUTED))
        for v in [0, xmax / 2, xmax]:
            out.append(line(xv(v), py0, xv(v), py1, C_GRID, 0.5))
            out.append(t(xv(v), py1 + 18, f"{v:.0f}", size=11, anchor="middle", fill=C_MUTED))
        allp = points + [flat_point]
        # pareto frontier: maximize accuracy, minimize cost
        sorted_p = sorted(allp, key=lambda q: (xf(q), -q[1]))
        front = []
        best = -1
        for q in sorted_p:
            if q[1] > best:
                front.append((xv(xf(q)), yv(q[1])))
                best = q[1]
        if len(front) > 1:
            out.append(polyline(front, C_ACCENT, 1.5, "5 4"))
        for q in points:
            out.append(circle(xv(xf(q)), yv(q[1]), 8, C_CAND, "#ffffff", 2))
            out.append(t(xv(xf(q)) + 12, yv(q[1]) - 4, f"depth={q[0]} n={q[4]}", size=12))
        out.append(square(xv(xf(flat_point)), yv(flat_point[1]), 14, C_CTRL, "#ffffff", 2))
        out.append(t(xv(xf(flat_point)) + 12, yv(flat_point[1]) + 14, "C2 flat anchor", size=12, fill=C_CTRL))
        out.append(t(px0, py1 + 44, "NODATA:no-rows-at-depth-2", size=11, fill=C_MUTED))
        out.append(t(px0, py1 + 62, "Equal-budget anchor: NODATA:budget-equality-not-enforced", size=11, fill=C_MUTED))
    # exact point table
    out.append(t(100, 656, "depth bucket", size=12, weight="bold"))
    out.append(t(260, 656, "n", size=12, weight="bold"))
    out.append(t(340, 656, "accuracy", size=12, weight="bold"))
    out.append(t(480, 656, "mean latency ms", size=12, weight="bold"))
    out.append(t(680, 656, "mean completion tokens", size=12, weight="bold"))
    out.append(t(940, 656, "note", size=12, weight="bold"))
    table_rows = [(f"L4 recursive depth={q[0]}", q[4], q[1], q[2], q[3], "") for q in points]
    table_rows.append((f"L4 flat control depth=0", flat_point[4], flat_point[1],
                       flat_point[2], flat_point[3], "C2 anchor"))
    for i, (label, n, acc, lat, tok, note) in enumerate(table_rows):
        y = 678 + i * 22
        out.append(t(100, y, label, size=12))
        out.append(t(260, y, str(n), size=12))
        out.append(t(340, y, f"{acc * 100:.2f}%", size=12))
        out.append(t(480, y, f"{lat:.1f}", size=12))
        out.append(t(680, y, f"{tok:.1f}", size=12))
        out.append(t(940, y, note, size=12, fill=C_CTRL))
    layers = [
        ("bands-and-fills", ""),
        ("control-baseline", ""),
        ("candidate-data", "\n".join(out)),
        ("annotations", ""),
    ]
    return ("Recursive Depth vs Compute Pareto Front",
            "L4_Recursive rows bucketed by observed depth reached, with the C2 depth-0 flat anchor; no depth-2 rows exist.",
            layers, ["no-rows-at-depth-2", "equal-budget-anchor-curve-not-enforced"])


# ---------------------------------------------------------------------------
# chart 6 - GHRR commutativity / OOD
# ---------------------------------------------------------------------------
def chart06(p: P40):
    out = []
    gx, gy, cell = 120, 220, 92
    out.append(t(gx, gy - 16, "GHRR 4x4 bind: non-commutative vs commutative", size=13, weight="bold"))
    for i in range(4):
        out.append(t(gx - 10, gy + i * cell + cell / 2 + 4, f"bind{i}", size=11, anchor="end", fill=C_MUTED))
        out.append(t(gx + i * cell + cell / 2, gy - 4, f"{i}", size=11, anchor="middle", fill=C_MUTED))
        for j in range(4):
            out.append(rect(gx + j * cell, gy + i * cell, cell - 3, cell - 3, "url(#nodataHatch)", C_NODATA, 1))
            out.append(t(gx + j * cell + (cell - 3) / 2, gy + i * cell + (cell - 3) / 2 + 4,
                         "NODATA", size=10, anchor="middle", fill=C_MUTED))
    out.append(t(gx, gy + 4 * cell + 24, "NODATA:ghrr-commutativity-diagnostics-not-in-receipt", size=12, fill=C_MUTED))
    # OOD panel
    ox, oy, ow, oh = 560, 220, 340, 170
    out.append(t(ox, oy - 16, "OOD diagnostics / abstention cutoff", size=13, weight="bold"))
    out.extend(nodata_box(ox, oy, ow, oh, "OOD", "NODATA:not-in-receipt"))
    # G1 norm band
    bx, by, bw, bh = 560, 600, 760, 70
    out.append(t(bx, by - 10, "G1_NORM band [0.8x, 1.2x]", size=13, weight="bold"))
    out.append(rect(bx + bw * 0.2 / 1.4, by, bw * 0.8 / 1.4, bh, C_BAND, "none"))
    out.append(line(bx, by + bh / 2, bx + bw, by + bh / 2, C_TEXT, 1.5))
    for v in [0.0, 0.8, 1.0, 1.2, 1.4]:
        x = bx + bw * (v / 1.4)
        out.append(line(x, by + bh - 6, x, by + bh + 6, C_MUTED, 1))
        out.append(t(x, by + bh + 20, f"{v:.1f}", size=10, anchor="middle", fill=C_MUTED))
    out.append(t(bx + bw / 2, by + bh / 2 - 10, "NODATA:no-norm-radius-histogram-in-receipt",
                 size=12, anchor="middle", fill=C_MUTED, weight="bold"))
    # available proxy: H1 per stage
    px, py, pw, ph = 980, 220, 330, 300
    out.append(t(px, py - 16, "Available proxy: sheaf H1 per stage", size=13, weight="bold"))
    h1 = {}
    for stage in p.stages:
        h1[stage] = sum(r["sheaf_h1_obstructions"] for r in p.rows if r["stage"] == stage)
    hmax = max(1, max(h1.values()))
    for i, stage in enumerate(p.stages):
        val = h1[stage]
        hgt = (val / hmax) * (ph - 40)
        out.append(rect(px + i * 40, py + ph - 20 - hgt, 28, max(0.5, hgt), C_ACCENT, "#ffffff", 1))
        out.append(t(px + i * 40 + 14, py + ph - 20 - hgt - 5, str(val), size=10, anchor="middle"))
        out.append(t(px + i * 40 + 14, py + ph - 6, SHORT[stage], size=9, anchor="middle"))
    out.append(t(px, py + ph + 24, "NOT a GHRR commutativity or OOD measurement.", size=11, fill=C_MUTED))
    layers = [
        ("bands-and-fills", ""),
        ("control-baseline", ""),
        ("candidate-data", "\n".join(out)),
        ("annotations", ""),
    ]
    return ("GHRR 4x4 Non-Commutative vs Commutative & OOD Diagnostics",
            "The sealed receipt contains no GHRR commutativity, norm-radius or OOD data; only sheaf H1 is available as an unrelated proxy.",
            layers, ["ghrr-commutativity-not-in-receipt", "ood-abstention-not-in-receipt",
                     "g1-norm-band-unmeasured"])


# ---------------------------------------------------------------------------
# chart 7 - Vulkan roofline
# ---------------------------------------------------------------------------
def chart07(p: P40):
    tp = p.d["throughput"]
    out = []
    # throughput bars on log scale
    x0, y0, y1 = 140, 240, 600
    entries = [
        ("prompt eval min", tp["server_prompt_eval_tps_min"]),
        ("prompt eval median", tp["server_prompt_eval_tps_median"]),
        ("prompt eval max", tp["server_prompt_eval_tps_max"]),
        ("generation median", tp["server_generation_tps_median"]),
        ("effective prompt tok/s", tp["effective_prompt_tokens_per_s"]),
    ]
    vmax = 1e4
    def yv(v):
        v = max(1.0, v)
        return y1 - (math.log10(v) / math.log10(vmax)) * (y1 - y0)
    out.append(t(60, y0 - 24, "Token throughput (tok/s, log scale)", size=13, weight="bold"))
    for v in [1, 10, 100, 1000, 10000]:
        out.append(line(x0, yv(v), 720, yv(v), C_GRID, 1))
        out.append(t(x0 - 8, yv(v) + 4, f"{v}", size=11, anchor="end", fill=C_MUTED))
    step = (720 - x0) / len(entries)
    for i, (label, val) in enumerate(entries):
        x = x0 + i * step + step * 0.2
        bw = step * 0.6
        out.append(rect(x, yv(val), bw, y1 - yv(val), C_CAND, "#ffffff", 1))
        out.append(t(x + bw / 2, yv(val) - 8, f"{val:.1f}", size=11, anchor="middle", weight="bold"))
        out.append(t(x + bw / 2, y1 + 18, f"e{i + 1}", size=11, anchor="middle"))
        out.append(t(x + bw / 2, y1 + 34, label.split()[0], size=9, anchor="middle", fill=C_MUTED))
    legend = " | ".join(f"e{i + 1}={label}" for i, (label, _) in enumerate(entries))
    out.append(t(60, y1 + 58, legend, size=11, fill=C_MUTED))
    # totals panel
    out.append(t(760, y0 - 24, "Observed totals (single mixed Vulkan/CPU run)", size=13, weight="bold"))
    totals = [
        ("prompt tokens (API)", f"{tp['prompt_tokens_api_total']:,}"),
        ("completion tokens (API)", f"{tp['completion_tokens_api_total']:,}"),
        ("leaf latency total (s)", f"{tp['leaf_latency_s_total']:,.3f}"),
        ("prompt eval samples", f"{tp['server_prompt_eval_samples']:,}"),
    ]
    for i, (k, v) in enumerate(totals):
        out.append(t(760, y0 + 20 + i * 34, k, size=12, fill=C_MUTED))
        out.append(t(1310, y0 + 20 + i * 34, v, size=13, anchor="end", weight="bold"))
    # caps NODATA
    out.extend(nodata_box(760, 400, 260, 70, "daemon RSS cap 250 MiB", "NODATA:rss-not-in-receipt"))
    out.extend(nodata_box(1050, 400, 260, 70, "VRAM headroom 512 MiB", "NODATA:vram-not-in-receipt"))
    out.extend(nodata_box(760, 500, 550, 70, "RX 6600 vs CPU paired roofline",
                          "NODATA:no-paired-gpu-cpu-arm (accelerator is a runtime offload knob)"))
    layers = [
        ("bands-and-fills", ""),
        ("control-baseline", ""),
        ("candidate-data", "\n".join(out)),
        ("annotations", ""),
    ]
    return ("Vulkan cyber-llama RX 6600 vs CPU Roofline",
            "Throughput and totals observed from the mixed Vulkan/CPU server run; RSS, VRAM and a paired GPU-vs-CPU arm are typed NODATA.",
            layers, ["rss-vram-not-in-receipt", "no-paired-gpu-cpu-arm",
                     "timings-under-shared-host-contention"])


# ---------------------------------------------------------------------------
# chart 8 - cut-wire scorecard
# ---------------------------------------------------------------------------
def chart08(p: P40):
    out = []
    gx, gy, cw, ch = 110, 210, 180, 66
    out.append(t(gx, gy - 16, "Cut-wire / mutant matrix CW_40_01..18", size=13, weight="bold"))
    for i in range(18):
        col = i % 3
        row = i // 3
        x = gx + col * cw
        y = gy + row * ch
        out.append(rect(x, y, cw - 5, ch - 5, "url(#nodataHatch)", C_NODATA, 1))
        out.append(t(x + (cw - 5) / 2, y + 24, f"CW_40_{i + 1:02d}", size=12, anchor="middle", weight="bold"))
        out.append(t(x + (cw - 5) / 2, y + 44, "NODATA", size=11, anchor="middle", fill=C_MUTED))
    out.append(t(gx, gy + 6 * ch + 18,
                 "NODATA:cutwire-results-not-in-receipt (expected fail-closed vs observed outcome not recorded).",
                 size=12, fill=C_MUTED))
    # verification badge panel
    bx, by = 760, 210
    out.append(t(bx, by - 16, "Receipt tamper-verification status (OBSERVED)", size=13, weight="bold"))
    bench = p.d["bench"]
    badges = [
        ("rows seal verified", f"{bench['rows_seal_verified']}/{bench['rows_raw']}", C_GOOD),
        ("rows seal bad", str(bench["rows_seal_bad"]), C_GOOD),
        ("malformed lines", str(bench["malformed_lines"]), C_GOOD),
        ("duplicates dropped", str(bench["duplicates_dropped_keep_last_per_task_stage"]), C_GOOD),
        ("truncated rows", f"{sum(1 for r in p.rows if r['truncated'])}/{len(p.rows)}", C_GOOD),
        ("payload_sha256 verified", str(p.d["seal_verification"]["payload_sha256_verified"]), C_GOOD),
        ("tamper probe rejected", str(p.d["seal_verification"]["tamper_rejected"]), C_GOOD),
        ("prompt fields dropped", str(len(p.d["no_raw_prompts"]["prompt_fields_dropped"])), C_GOOD),
        ("manifest prompt substring leak", str(p.d["no_raw_prompts"]["manifest_prompt_substring_leak"]), C_GOOD),
    ]
    for i, (k, v, color) in enumerate(badges):
        y = by + i * 44
        out.append(rect(bx, y, 550, 34, "#f7f9fb", C_GRID, 1))
        out.append(t(bx + 12, y + 22, k, size=12))
        out.append(t(bx + 538, y + 22, v, size=12, anchor="end", weight="bold", fill=color))
    out.append(t(bx, by + len(badges) * 44 + 22,
                 "This badge is tamper-verification status, NOT a CW_40 pass. No CW outcome is claimed.",
                 size=12, fill=C_MUTED))
    layers = [
        ("bands-and-fills", ""),
        ("control-baseline", ""),
        ("candidate-data", "\n".join(out)),
        ("annotations", ""),
    ]
    return ("Cut-Wire & Mutant Catch Scorecard CW_40_01..18",
            "No CW_40 outcome is present in the receipt; only the receipt's own seal/tamper checks are observed.",
            layers, ["cutwire-results-not-in-receipt"])


CHART_FUNCS = {
    "01": chart01, "02": chart02, "03": chart03, "04": chart04,
    "05": chart05, "06": chart06, "07": chart07, "08": chart08,
}


# ---------------------------------------------------------------------------
# report (Markdown + HTML) from the same data
# ---------------------------------------------------------------------------
def pct(v):
    return f"{v * 100:.2f}%"


def build_report(p: P40, svg_hashes: dict, png_hashes: dict) -> tuple[str, str]:
    d = p.d
    r = d["results"]
    dp = d["depth0_pairing"]
    md = []
    md.append("# Plan 40 live full benchmark report (8-chart contract)")
    md.append("")
    md.append("Status: **PARTIAL**. Every number below is derived from the sealed receipt "
              "`reports/receipts/plan40_live_full_bench.json`; missing data is typed NODATA. "
              "No GREEN or quality claim is made.")
    md.append("")
    md.append("## Source and seal")
    md.append("")
    md.append(f"- source: `reports/receipts/plan40_live_full_bench.json`")
    md.append(f"- file sha256: `{sha256_file(SRC_RECEIPT)}`")
    md.append(f"- payload_sha256: `{d['payload_sha256']}` (verified: `{d['seal_verification']['payload_sha256_verified']}`)")
    md.append(f"- tamper probe rejected: `{d['seal_verification']['tamper_rejected']}`")
    md.append(f"- created_utc: `{d['created_utc']}`; schema: `{d['schema']}`; verdict: `{d['verdict']}`")
    md.append(f"- model: `{d['model_server']['model_basename']}` (`{d['model_server']['model_sha256'][:12]}...`), single model")
    md.append(f"- pass rows: `{r['pass_rows']}/{sum(v['rows'] for v in r['per_stage'].values())}` stage rows over "
              f"`{len(p.tasks)}` tasks x `{len(p.stages)}` stages; overall accuracy `{pct(r['accuracy_rows'])}`")
    md.append("")
    md.append("## Stage ladder (L0..L5 + L4 flat control)")
    md.append("")
    md.append("| stage | pass/rows | accuracy | mean latency ms | completion tokens | prompt tokens |")
    md.append("|---|---|---|---|---|---|")
    for stage in p.stages:
        v = r["per_stage"][stage]
        md.append(f"| `{stage}` | {v['pass']}/{v['rows']} | {pct(v['accuracy'])} | "
                  f"{v['latency_ms_mean']:.1f} | {v['completion_tokens_api_sum']} | {v['prompt_tokens_api_sum']} |")
    md.append("")
    md.append("Depth-0 paired L4 (recursive vs flat), 96 pairs:")
    md.append("")
    md.append(f"- pass delta sum: `{dp['pass_delta_sum_recursive_minus_flat']:+d}`; "
              f"prompt-token delta sum: `{dp['prompt_tokens_api_delta_sum_recursive_minus_flat']:+d}`; "
              f"completion-token delta sum: `{dp['completion_tokens_api_delta_sum_recursive_minus_flat']:+d}`; "
              f"latency delta sum: `{dp['latency_ms_delta_sum_recursive_minus_flat']:+.1f} ms`")
    md.append(f"- pairs with equal prompt tokens: `{dp['pairs_prompt_tokens_api_equal']}/96`; "
              f"equal completion tokens: `{dp['pairs_completion_tokens_api_equal']}/96`")
    md.append(f"- per-family L4 delta (pp): " + ", ".join(
        f"`{f}` {v['L4_delta_pp']:+.1f}" for f, v in p.per_family.items()))
    md.append("")
    md.append("## Matched controls")
    md.append("")
    md.append("| control | status | evidence |")
    md.append("|---|---|---|")
    md.append("| C0 | `NODATA:live-arm-not-in-7-stage-ladder` | 0 rows; live runner executes the 7-stage ladder only |")
    md.append("| C1 | `NODATA:live-arm-not-in-7-stage-ladder` | 0 rows; needs permuted-edge/random-unitary plumbing |")
    md.append("| C2 | `MAPPED:L4_FlatControl` | flat depth-0 accuracy "
              f"`{pct(p.stage_acc('L4_FlatControl'))}` (not a separate run) |")
    md.append("| C3 | `NODATA:live-arm-not-in-7-stage-ladder` | 0 rows; needs certificate serialization path |")
    md.append("")
    md.append("## Depth-0 budget equality")
    md.append("")
    md.append("Structural request caps are equal by construction in `live_local_bench.cpp` "
              "(`max_tokens = clamp(ctx_len/4, 2048, 8192)` capped by `max_budget`, same loaded context "
              "for both arms). The receipt does not serialize per-pair `max_tokens`/`max_wall`, so this "
              "cannot be independently re-derived from the receipt, and measured consumption is **not** "
              "equal (see paired deltas above). Resolution: `NODATA:budget-equality-not-enforced`; the "
              "pair is reported as equal-request-budget, unequal-measured-consumption. No equal-token "
              "claim is made and tokens were not faked.")
    md.append("")
    md.append("## Truncation and status")
    md.append("")
    md.append(f"- status counts: `{r['status_counts']}`; truncated rows: `{sum(1 for x in p.rows if x['truncated'])}/672`; "
              f"finish reasons: `{sorted({x['finish_reason'] for x in p.rows})}`")
    md.append(f"- non-pass rows (failures/timeouts list): `{r['failures_and_timeouts_count']}` entries "
              "(all status OK; these are graded misses, not transport errors)")
    md.append("")
    md.append("## Throughput (observed, contended host)")
    md.append("")
    for k, v in d["throughput"].items():
        md.append(f"- `{k}`: `{v}`")
    md.append("")
    md.append("## Charts (8 SVG + 8 PNG)")
    md.append("")
    md.append("| # | chart | SVG sha256 | PNG sha256 | NODATA |")
    md.append("|---|---|---|---|---|")
    chart_nodata = {
        "01": "baseline receipts, 0-regression audit",
        "02": "unadjusted CIs; ladder has no C0..C3 arm",
        "03": "C0/C1/C3 live arms; Holm adjustment; KG-40-5 threshold",
        "04": "FEP/Hopfield/GHRR_Unbind/Wilson lines; halting step; rho band",
        "05": "depth=2 rows; equal-budget anchor curve",
        "06": "GHRR commutativity; OOD; G1_NORM histogram",
        "07": "RSS cap; VRAM headroom; paired GPU-vs-CPU arm",
        "08": "CW_40_01..18 outcomes",
    }
    for cid, slug, title in CHART_DEFS:
        md.append(f"| {cid} | {title} | `{svg_hashes[cid][:16]}...` | `{png_hashes.get(cid, 'NODATA:no-png')[:16]}...` | {chart_nodata[cid]} |")
    md.append("")
    md.append("## Limits")
    md.append("")
    for lim in d["limits"]:
        md.append(f"- {lim}")
    md.append("")
    md.append("## Remaining Plan 40 gaps")
    md.append("")
    for gap in [
        "P40-CHART-REPORT: 8 SVG + 8 PNG generated and hash-bound, but several mandatory overlays are NODATA because the source receipt lacks the underlying data (see chart table).",
        "C0/C1/C3 live matched-control arms are not implemented in the live runner; required code: live arm identity + C0 plain-text depth-0, C1 norm-matched permuted/random bindings, C3 certificate serialization, all over the same 96-task panel and frozen judge.",
        "Depth-0 budget equality is structural by construction but not enforced or serialized; requires per-pair budget fields plus an equality assertion (or an explicit equal-consumption budget) before grading.",
        "4-energy per-step trajectories, GHRR 4x4 commutativity, OOD/norm diagnostics, RSS/VRAM, paired GPU-vs-CPU roofline and CW_40_01..18 outcomes are not present in the receipt.",
        "Single model only (LFM2.5-1.2B-Instruct Q8_0): no cross-model generalization claim; timings are contended shared-host wall clock.",
    ]:
        md.append(f"- {gap}")
    md.append("")
    md.append("Artifacts are hash-bound in `reports/plan40/chart_manifest.json` and sealed in "
              "`reports/receipts/plan40_live_report_and_controls_closure.json`.")
    md.append("")
    markdown = "\n".join(md)

    # HTML (deterministic, same content, no timestamp)
    h = []
    h.append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    h.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    h.append("<title>Plan 40 live full benchmark report (8-chart contract)</title>")
    h.append("<style>body{font-family:system-ui,Arial,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1f2933}"
             "table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #d7dde5;padding:.35rem .5rem;font-size:.9rem;text-align:left}"
             "th{background:#f2f5f9}code{background:#f2f5f9;padding:.05rem .25rem;border-radius:3px}"
             "figure{margin:1.5rem 0}img{max-width:100%;border:1px solid #d7dde5}"
             ".nodata{color:#5b6770}.observed{color:#1f5fa8}.gap{color:#8a4b08}</style></head><body>")
    h.append("<h1>Plan 40 live full benchmark report (8-chart contract)</h1>")
    h.append("<p><strong>Status: PARTIAL</strong>. Every number is derived from the sealed receipt "
             "<code>reports/receipts/plan40_live_full_bench.json</code>; missing data is typed "
             "<span class=\"nodata\">NODATA</span>. No GREEN or quality claim is made.</p>")
    h.append("<h2>Source and seal</h2><ul>")
    h.append(f"<li>file sha256 <code>{sha256_file(SRC_RECEIPT)}</code></li>")
    h.append(f"<li>payload_sha256 <code>{d['payload_sha256']}</code> (verified <code>{d['seal_verification']['payload_sha256_verified']}</code>)</li>")
    h.append(f"<li>tamper probe rejected <code>{d['seal_verification']['tamper_rejected']}</code>; created <code>{d['created_utc']}</code>; verdict <code>{d['verdict']}</code></li>")
    h.append(f"<li>model <code>{escape(d['model_server']['model_basename'])}</code> (single model); rows <code>{r['pass_rows']}/{sum(v['rows'] for v in r['per_stage'].values())}</code>; overall accuracy <code>{pct(r['accuracy_rows'])}</code></li></ul>")
    h.append("<h2>Stage ladder</h2><table><tr><th>stage</th><th>pass/rows</th><th>accuracy</th><th>mean latency ms</th><th>completion tok</th><th>prompt tok</th></tr>")
    for stage in p.stages:
        v = r["per_stage"][stage]
        h.append(f"<tr><td><code>{stage}</code></td><td>{v['pass']}/{v['rows']}</td><td>{pct(v['accuracy'])}</td><td>{v['latency_ms_mean']:.1f}</td><td>{v['completion_tokens_api_sum']}</td><td>{v['prompt_tokens_api_sum']}</td></tr>")
    h.append("</table>")
    h.append(f"<p>Depth-0 pairs: pass delta <code>{dp['pass_delta_sum_recursive_minus_flat']:+d}</code>, "
             f"prompt-token delta <code>{dp['prompt_tokens_api_delta_sum_recursive_minus_flat']:+d}</code>, "
             f"completion-token delta <code>{dp['completion_tokens_api_delta_sum_recursive_minus_flat']:+d}</code>, "
             f"latency delta <code>{dp['latency_ms_delta_sum_recursive_minus_flat']:+.1f} ms</code>; "
             f"equal prompt tokens <code>{dp['pairs_prompt_tokens_api_equal']}/96</code>, equal completion tokens "
             f"<code>{dp['pairs_completion_tokens_api_equal']}/96</code>.</p>")
    h.append("<h2>Matched controls</h2><table><tr><th>control</th><th>status</th></tr>")
    h.append("<tr><td>C0</td><td class=\"nodata\">NODATA:live-arm-not-in-7-stage-ladder</td></tr>")
    h.append("<tr><td>C1</td><td class=\"nodata\">NODATA:live-arm-not-in-7-stage-ladder</td></tr>")
    h.append(f"<tr><td>C2</td><td class=\"observed\">MAPPED:L4_FlatControl ({pct(p.stage_acc('L4_FlatControl'))})</td></tr>")
    h.append("<tr><td>C3</td><td class=\"nodata\">NODATA:live-arm-not-in-7-stage-ladder</td></tr></table>")
    h.append("<h2>Depth-0 budget equality</h2><p>Structural request caps are equal by construction "
             "(same loaded context, <code>max_tokens = clamp(ctx_len/4,2048,8192)</code> capped by "
             "<code>max_budget</code>), but the receipt does not serialize per-pair budgets and measured "
             "consumption is unequal. Resolution: <code>NODATA:budget-equality-not-enforced</code>; "
             "equal-request-budget, unequal-measured-consumption. No equal-token claim is made.</p>")
    h.append("<h2>Charts</h2>")
    for cid, slug, title in CHART_DEFS:
        svg_path = f"svg/{cid}_{slug}.svg"
        png_path = f"png/{cid}_{slug}.png"
        h.append("<figure>")
        h.append(f"<img src=\"{escape(png_path)}\" alt=\"chart {cid}: {escape(title)}\" width=\"1400\">")
        h.append(f"<figcaption><strong>{cid}. {escape(title)}</strong> - <a href=\"{escape(svg_path)}\">SVG</a> sha256 <code>{svg_hashes[cid]}</code>, "
                 f"PNG sha256 <code>{png_hashes.get(cid, 'NODATA:no-png')}</code>; "
                 f"<span class=\"nodata\">NODATA: {escape(chart_nodata[cid])}</span></figcaption>")
        h.append("</figure>")
    h.append("<h2>Limits and remaining gaps</h2><ul>")
    for lim in d["limits"]:
        h.append(f"<li>{escape(lim)}</li>")
    h.append("</ul><p class=\"gap\">Remaining Plan 40 gaps: C0/C1/C3 live arms not implemented; depth-0 "
             "budget equality not enforced; several mandatory chart overlays NODATA; single model only.</p>")
    h.append("</body></html>")
    html = "\n".join(h) + "\n"
    return markdown, html


# ---------------------------------------------------------------------------
# closure receipt
# ---------------------------------------------------------------------------
def build_closure_receipt(p: P40, artifacts: list[dict], manifest_path: Path,
                          determinism: dict, control_arms: dict, budget: dict,
                          remaining_gaps: list[str]) -> dict:
    d = p.d
    receipt = {
        "schema": "cyber.plan40.report_and_controls_closure.v1",
        "task": "Plan 40 reporting/control residuals closure: 8-chart SVG/PNG report from the sealed "
                "full-bench receipt, matched-control and depth-0 budget-equality assessment.",
        "producer": "OpenCode subagent W17",
        "agent": "W17",
        "created_utc": d["created_utc"],
        "status": "PARTIAL:report-sealed-controls-typed-nodata",
        "verdict": "PARTIAL",
        "reason": "NODATA:live-arm-not-in-7-stage-ladder; NODATA:budget-equality-not-enforced; "
                  "NODATA:mandatory-chart-overlays-absent-from-source",
        "source_receipt": {
            "path": "reports/receipts/plan40_live_full_bench.json",
            "file_sha256": sha256_file(SRC_RECEIPT),
            "payload_sha256": d["payload_sha256"],
            "payload_sha256_verified": canonical_payload_sha256(d) == d["payload_sha256"],
            "schema": d["schema"],
            "verdict": d["verdict"],
            "rows": len(p.rows),
            "tasks": len(p.tasks),
            "stages": len(p.stages),
            "families": len(p.families),
        },
        "chart_manifest": {
            "path": str(manifest_path.relative_to(REPO)),
            "sha256": sha256_file(manifest_path),
            "chart_count": len(CHART_DEFS),
            "svg_count": len(CHART_DEFS),
            "png_count": sum(1 for a in artifacts if a["kind"] == "png"),
        },
        "artifacts": artifacts,
        "artifact_count": len(artifacts),
        "determinism": determinism,
        "control_arms": control_arms,
        "depth0_budget_equality": budget,
        "limits": list(d["limits"]) + [
            "Report charts inherit the single-model, contended-host limits of the source receipt.",
            "PNG determinism is recorded from a second render comparison; raster bytes are not semantic evidence.",
        ],
        "remaining_gaps": remaining_gaps,
        "no_source_edits": {
            "edited_source_tests_make_cmake_plans_docs_or_existing_receipts": False,
            "new_files_only": True,
            "shared_build_touched": False,
        },
        "seal_verification": {},
        "payload_sha256": "",
    }
    receipt["payload_sha256"] = canonical_payload_sha256(receipt)
    # tamper probe before the declared self-check block is filled
    tampered = json.loads(json.dumps(receipt))
    tampered["verdict"] = "OBSERVED"
    tamper_sha = canonical_payload_sha256(tampered)
    receipt["seal_verification"] = {
        "canonicalization": "sha256(json.dumps(receipt_without_payload_sha256, sort_keys=True, separators=(',',':'), ensure_ascii=True))",
        "mode": "write-readback-recompute + deep-copy tamper probe",
        "payload_sha256_verified": True,
        "tamper_probe": "deep-copy mutation of verdict; recomputed canonical SHA must not match",
        "tamper_probe_sha256": tamper_sha,
        "tamper_rejected": tamper_sha != receipt["payload_sha256"],
    }
    # seal_verification is part of the payload: recompute after filling it
    receipt["payload_sha256"] = canonical_payload_sha256(receipt)
    tampered = json.loads(json.dumps(receipt))
    tampered["verdict"] = "OBSERVED"
    tamper_sha = canonical_payload_sha256(tampered)
    receipt["seal_verification"]["tamper_probe_sha256"] = tamper_sha
    receipt["seal_verification"]["tamper_rejected"] = tamper_sha != receipt["payload_sha256"]
    receipt["payload_sha256"] = canonical_payload_sha256(receipt)
    if canonical_payload_sha256(receipt) != receipt["payload_sha256"]:
        raise SystemExit("closure receipt payload self-check failed")
    if receipt["seal_verification"]["tamper_rejected"] is not True:
        raise SystemExit("closure receipt tamper probe was not rejected")
    return receipt


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="Generate the Plan 40 8-chart report, manifest and closure receipt.")
    ap.add_argument("--no-png", action="store_true", help="skip PNG rendering (SVG/report only)")
    ap.add_argument("--json", action="store_true", help="print a JSON summary")
    args = ap.parse_args()

    receipt = verify_source()
    p = P40(receipt)
    svg_dir = OUT_DIR / "svg"
    png_dir = OUT_DIR / "png"
    svg_dir.mkdir(parents=True, exist_ok=True)
    png_dir.mkdir(parents=True, exist_ok=True)

    svg_texts = {}
    svg_hashes = {}
    nodata_by_chart = {}
    determinism_charts = {}
    for cid, slug, _title in CHART_DEFS:
        title, subtitle, layers, nodata = CHART_FUNCS[cid](p)
        svg1 = render_svg(cid, title, subtitle, layers, receipt, nodata)
        svg2 = render_svg(cid, title, subtitle, layers, receipt, nodata)
        determinism_charts[cid] = sha256_bytes(svg1.encode()) == sha256_bytes(svg2.encode())
        if not determinism_charts[cid]:
            raise SystemExit(f"chart {cid} is not deterministic")
        path = svg_dir / f"{cid}_{slug}.svg"
        path.write_text(svg1)
        svg_texts[cid] = svg1
        svg_hashes[cid] = sha256_bytes(svg1.encode())
        nodata_by_chart[cid] = nodata

    # PNGs: render twice and compare, keep the first directory's output.
    png_hashes = {}
    png_meta = {}
    png_repeat_equal = {}
    if not args.no_png:
        if not PNG_RENDERER.exists():
            raise SystemExit(f"PNG renderer missing: {PNG_RENDERER}")
        with tempfile.TemporaryDirectory(prefix="p40png_a_") as a, tempfile.TemporaryDirectory(prefix="p40png_b_") as b:
            for out in (a, b):
                cmd = [sys.executable, str(PNG_RENDERER), "--svg-dir", str(svg_dir), "--png-dir", out,
                       "--width", "1400", "--scale", "2", "--json"]
                subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            for cid, slug, _title in CHART_DEFS:
                pa = Path(a) / f"{cid}_{slug}.png"
                pb = Path(b) / f"{cid}_{slug}.png"
                if not pa.exists() or not pb.exists():
                    raise SystemExit(f"PNG renderer did not produce {cid}")
                ha, hb = sha256_file(pa), sha256_file(pb)
                png_repeat_equal[cid] = ha == hb
                target = png_dir / pa.name
                target.write_bytes(pa.read_bytes())
                png_hashes[cid] = sha256_file(target)
                png_meta[cid] = {"bytes": target.stat().st_size}
    else:
        png_repeat_equal = {cid: None for cid, _s, _t in CHART_DEFS}

    markdown, html = build_report(p, svg_hashes, png_hashes)
    md_path = OUT_DIR / "plan40_report.md"
    html_path = OUT_DIR / "plan40_report.html"
    md_path.write_text(markdown)
    html_path.write_text(html)

    artifacts = []
    for cid, slug, title in CHART_DEFS:
        svg_path = svg_dir / f"{cid}_{slug}.svg"
        artifacts.append({"chart_id": cid, "kind": "svg", "title": title,
                          "path": str(svg_path.relative_to(REPO)),
                          "bytes": svg_path.stat().st_size, "sha256": sha256_file(svg_path)})
        if cid in png_hashes:
            png_path = png_dir / f"{cid}_{slug}.png"
            artifacts.append({"chart_id": cid, "kind": "png", "title": title,
                              "path": str(png_path.relative_to(REPO)),
                              "bytes": png_path.stat().st_size, "sha256": sha256_file(png_path)})
    artifacts.append({"chart_id": "report", "kind": "markdown", "title": "Plan 40 report",
                      "path": str(md_path.relative_to(REPO)), "bytes": md_path.stat().st_size,
                      "sha256": sha256_file(md_path)})
    artifacts.append({"chart_id": "report", "kind": "html", "title": "Plan 40 report",
                      "path": str(html_path.relative_to(REPO)), "bytes": html_path.stat().st_size,
                      "sha256": sha256_file(html_path)})

    determinism = {
        "method": "two full in-memory SVG generations compared byte-for-byte; PNGs rendered twice to separate temp dirs and compared by sha256",
        "svg_repeat_equal_all": all(determinism_charts.values()),
        "svg_repeat_equal_by_chart": determinism_charts,
        "png_repeat_equal_all": (all(v for v in png_repeat_equal.values()) if not args.no_png else None),
        "png_repeat_equal_by_chart": png_repeat_equal,
        "source_payload_sha256_verified": canonical_payload_sha256(receipt) == receipt["payload_sha256"],
        "no_wallclock_or_random_generation_timestamp": True,
        "bootstrap": "2000 resamples, fixed per-chart/per-family seeds, sorted percentile CI",
    }

    control_arms = {
        "C0": {
            "status": "NODATA:live-arm-not-in-7-stage-ladder",
            "rows_observed": receipt["matched_controls"]["C0_rows"],
            "definition": "Frozen host model + plain text context / single-pass baseline (zero reasoning engine, zero embedding-space physics, depth=0).",
            "runnable_from_existing_code": False,
            "reason": "The live runner executes kAblationLadder only; C0/C1/C3 are emitted only as plan-only NODATA rows in ablation_plan mode (benchmarks/eval_v2/live_local_bench.cpp build_ablation_plan_rows).",
            "required_run": "Add a live C0 arm (plain-text depth=0, no reasoning/physics) over the same 96-task manifest panel and frozen judge, then run one GPU process at a time.",
        },
        "C1": {
            "status": "NODATA:live-arm-not-in-7-stage-ladder",
            "rows_observed": receipt["matched_controls"]["C1_rows"],
            "definition": "Identical graph/embedding/recursion plumbing with norm-matched permuted edges or random unitary bindings (placebo/extra-FLOPs control).",
            "runnable_from_existing_code": False,
            "reason": "No permuted-edge/random-unitary control path exists in the bench code.",
            "required_run": "Implement norm-matched permutation/random-binding mode in the L4 pipeline and run it paired with L4_Recursive on the same panel.",
        },
        "C2": {
            "status": "MAPPED:L4_FlatControl",
            "rows_observed": 96,
            "definition": "Flat depth=0 invocation spending the same max_tokens and max_wall_ms on extra flat context / CoT / majority sampling (KG-40-5 anchor).",
            "runnable_from_existing_code": True,
            "reason": "The manifest control_flag is C2_equal_budget_depth0_paired and the L4_FlatControl arm carries C2 metadata; it is already part of the 7-stage ladder.",
            "required_run": "none (already run); budget equality remains unenforced (see depth0_budget_equality).",
        },
        "C3": {
            "status": "NODATA:live-arm-not-in-7-stage-ladder",
            "rows_observed": receipt["matched_controls"]["C3_rows"],
            "definition": "Symbolic/causal/discovery stack serialized strictly as compact plain-text/JSON certificates (isolates continuous GHRR/FHRR/4-energy lift beyond symbolic facts).",
            "runnable_from_existing_code": False,
            "reason": "No certificate-serialization control path exists in the bench code.",
            "required_run": "Add a certificate-only serialization mode for the symbolic/causal/discovery stack and run it on the same panel.",
        },
    }
    budget = {
        "resolution": "NODATA:budget-equality-not-enforced",
        "structural": "L4_Recursive and L4_FlatControl requests share the loaded context; max_tokens = clamp(ctx_len/4, 2048, 8192) capped by max_budget (live_local_bench.cpp:3148-3150), so the request token cap is identical by construction.",
        "receipt_evidence": "budget_equality_note asserts identical request fields except enable_recursion/enable_pdr_challenger; no per-pair max_tokens/max_wall values are serialized, so equality cannot be independently re-derived from the receipt.",
        "measured_consumption": {
            "pairs": len(p.pairs),
            "prompt_tokens_api_equal": receipt["depth0_pairing"]["pairs_prompt_tokens_api_equal"],
            "prompt_tokens_est_equal": receipt["depth0_pairing"]["pairs_prompt_tokens_est_equal"],
            "completion_tokens_api_equal": receipt["depth0_pairing"]["pairs_completion_tokens_api_equal"],
            "prompt_tokens_api_delta_sum_recursive_minus_flat": receipt["depth0_pairing"]["prompt_tokens_api_delta_sum_recursive_minus_flat"],
            "completion_tokens_api_delta_sum_recursive_minus_flat": receipt["depth0_pairing"]["completion_tokens_api_delta_sum_recursive_minus_flat"],
            "latency_ms_delta_sum_recursive_minus_flat": receipt["depth0_pairing"]["latency_ms_delta_sum_recursive_minus_flat"],
        },
        "honest_position": "Equal request budget is structural (true by construction) but unverified from the receipt; measured consumption is unequal. The pair is reported as equal-request-budget, unequal-measured-consumption; no equal-token claim and no token fabrication.",
        "what_would_close_it": "Serialize per-pair max_tokens/max_wall and assert equality (or define an explicit equal-consumption budget) before grading, then re-run the 96 pairs.",
    }
    remaining_gaps = [
        "P40-CHART-REPORT partial: 8 SVG + 8 PNG exist and are hash-bound, but mandatory overlays (baseline matrix comparison, 4-energy trajectories, GHRR commutativity/OOD, RSS/VRAM roofline, CW_40 scorecard) are NODATA because the source receipt lacks the data.",
        "C0/C1/C3 live matched-control arms are not implemented in the live runner (typed NODATA; plan-only rows only).",
        "Depth-0 budget equality is structural by construction but not enforced or serialized; measured consumption is unequal.",
        "Single model only (LFM2.5-1.2B-Instruct Q8_0); timings are contended shared-host wall clock.",
    ]

    # manifest (written before the closure receipt so the receipt can bind it)
    manifest = {
        "schema": "cyber.plan40.chart_manifest.v1",
        "plan": 40,
        "status": "PARTIAL",
        "chart_count": len(CHART_DEFS),
        "svg_count": len(CHART_DEFS),
        "png_count": len(png_hashes),
        "source_receipt": {
            "path": "reports/receipts/plan40_live_full_bench.json",
            "file_sha256": sha256_file(SRC_RECEIPT),
            "payload_sha256": receipt["payload_sha256"],
            "schema": receipt["schema"],
            "created_utc": receipt["created_utc"],
            "rows": len(p.rows),
            "tasks": len(p.tasks),
            "stages": len(p.stages),
        },
        "generator": {"path": "scripts/reports/generate_plan40_report.py",
                      "sha256": sha256_file(Path(__file__))},
        "determinism": determinism,
        "charts": [
            {
                "chart_id": cid,
                "title": title,
                "svg": {"path": f"reports/plan40/svg/{cid}_{slug}.svg", "sha256": svg_hashes[cid],
                        "bytes": (svg_dir / f"{cid}_{slug}.svg").stat().st_size},
                "png": ({"path": f"reports/plan40/png/{cid}_{slug}.png", "sha256": png_hashes[cid],
                         "bytes": (png_dir / f"{cid}_{slug}.png").stat().st_size} if cid in png_hashes
                        else {"path": None, "sha256": None, "status": "NODATA:no-png"}),
                "nodata": nodata_by_chart[cid],
                "source_rows": len(p.rows),
            }
            for cid, slug, title in CHART_DEFS
        ],
        "report": {
            "markdown": {"path": "reports/plan40/plan40_report.md", "sha256": sha256_file(md_path)},
            "html": {"path": "reports/plan40/plan40_report.html", "sha256": sha256_file(html_path)},
        },
        "limits": list(receipt["limits"]),
        "remaining_gaps": remaining_gaps,
    }
    manifest_path = OUT_DIR / "chart_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")

    closure = build_closure_receipt(p, artifacts, manifest_path, determinism, control_arms, budget, remaining_gaps)
    CLOSURE_RECEIPT.write_text(json.dumps(closure, indent=1, sort_keys=True) + "\n")

    # readback verification
    readback = json.loads(CLOSURE_RECEIPT.read_text())
    if canonical_payload_sha256(readback) != readback["payload_sha256"]:
        raise SystemExit("closure receipt readback payload mismatch")
    if readback["seal_verification"]["tamper_rejected"] is not True:
        raise SystemExit("closure receipt readback tamper check failed")

    summary = {
        "status": "PARTIAL",
        "charts_svg": len(svg_hashes),
        "charts_png": len(png_hashes),
        "svg_sha256": svg_hashes,
        "png_sha256": png_hashes,
        "png_repeat_equal_all": determinism["png_repeat_equal_all"],
        "manifest_sha256": sha256_file(manifest_path),
        "closure_receipt": str(CLOSURE_RECEIPT.relative_to(REPO)),
        "closure_payload_sha256": readback["payload_sha256"],
        "closure_tamper_rejected": readback["seal_verification"]["tamper_rejected"],
        "control_arms": {k: v["status"] for k, v in control_arms.items()},
        "budget_equality": budget["resolution"],
    }
    if args.json:
        print(json.dumps(summary, indent=1, sort_keys=True))
    else:
        print(f"charts: {len(svg_hashes)} SVG + {len(png_hashes)} PNG -> {OUT_DIR}")
        print(f"manifest: {manifest_path} sha256={summary['manifest_sha256']}")
        print(f"closure: {CLOSURE_RECEIPT} payload_sha256={readback['payload_sha256']} tamper_rejected={readback['seal_verification']['tamper_rejected']}")
        print("controls:", ", ".join(f"{k}={v['status']}" for k, v in control_arms.items()))
        print("budget:", budget["resolution"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
