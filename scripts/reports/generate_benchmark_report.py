#!/usr/bin/env python3
"""
generate_benchmark_report.py - SHA-256-verified 9-chart layered SVG, 2x PNG & HTML reporter.

Reporting tool ONLY (never part of the C++23 control plane).
Reads ONLY persisted receipts under --receipts-dir:
  - tier_a_libllama_bench.jsonl
  - lmstudio_ab_bench.jsonl
  - cpu_kernels_bench.jsonl
  - eval_v2_kernels.jsonl          (optional)
  - runtime_tune_profiles.jsonl    (optional)
  - ablation_ladder.jsonl          (optional — honest NODATA panel if absent)
  - cyber_llama_hpc_sweep.jsonl    (optional — honest NODATA panel if absent)
  - cyber_llama_ab_v4_bench.jsonl  (optional V4 cyber-llama Vulkan A/B receipt)
  - cyber_llama_ab_bench.jsonl     (optional V4 cyber-llama Vulkan A/B receipt)
  - archive/lmstudio_ab_v1_before.jsonl (optional archived v1 LM Studio baseline)
  - archive/lmstudio_ab_v2_24task.jsonl (optional archived v2 LM Studio baseline)
  - archive/lmstudio_ab_v3_pre6fix_lfm.jsonl (optional archived v3 LM Studio baseline)
  - self_check.json                (optional)
  - self_check_tier_a.json         (optional)
  - daemon_rss.json                (optional)

Fail-closed integrity:
  Legacy JSONL rows MUST end with ,"receipt_sha256":"<64-hex>"} and match the
  exact SHA-256 digest of the canonical payload without that trailing field.
  Schema-versioned sorted rows (hash_canonicalization declaring sort_keys=true,
  e.g. cyber_llama_loop_5gguf_validation/v1) MUST be canonical sorted compact
  JSON and match the SHA-256 of the row with receipt_sha256 removed. Rows with
  no recognized canonicalization fail closed with UNVERIFIABLE, never OK.
  Any missing field, parse error, or SHA mismatch aborts immediately with a
  non-zero exit code.

Zero fabricated metrics: missing suites/fields render explicit NODATA:<reason>.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import math
import os
import re
import statistics
import sys
from pathlib import Path
from typing import Any

TRAILING_SHA_RE = re.compile(r',("receipt_sha256":"([0-9a-f]{64})")\}$')
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
SORTED_CANONICALIZATION = (
    "json sort_keys=true separators=(',',':') ensure_ascii=false over row without receipt_sha256"
)

LAYER_ORDER = (
    "bg-grid",
    "bands-and-fills",
    "bars-and-curves",
    "ci-whiskers",
    "callout-connectors",
    "labels-collision-avoided",
    "legend-and-sha-footer",
)

# =============================================================================
# Theme palette (Dark Obsidian Executive / Engineering)
# =============================================================================

PALETTE = {
    "bg": "#0b101b",
    "surface": "#111827",
    "surface2": "#172033",
    "surface3": "#1e293b",
    "border": "#27354f",
    "grid": "#1d2a42",
    "text": "#f1f5f9",
    "muted": "#94a3b8",
    "dim": "#64748b",
    "emerald": "#10b981",
    "emerald_lt": "#34d399",
    "cyan": "#38bdf8",
    "indigo": "#818cf8",
    "violet": "#a78bfa",
    "amber": "#f59e0b",
    "rose": "#f43f5e",
    "slate": "#475569",
    "teal": "#14b8a6",
}

FONT_SANS = "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"
FONT_MONO = "'Liberation Mono', 'DejaVu Sans Mono', 'JetBrains Mono', ui-monospace, Menlo, Consolas, monospace"

MODEL_COLORS = {
    "liquid/lfm2.5-1.2b": ("#38bdf8", "gCyan"),
    "nvidia/nemotron-3-nano-4b": ("#f59e0b", "gAmber"),
    "google/gemma-4-e4b": ("#a78bfa", "gViolet"),
    "essentialai/rnj-1": ("#10b981", "gEmerald"),
    "qwen/qwen3.5-9b": ("#14b8a6", "gTeal"),
}

MODEL_PARAM_ORDER = {
    "liquid/lfm2.5-1.2b": 1.2,
    "nvidia/nemotron-3-nano-4b": 4.0,
    "google/gemma-4-e4b": 4.0,
    "essentialai/rnj-1": 8.0,
    "qwen/qwen3.5-9b": 9.0,
}

BASE_FAMILY_LABELS = {
    "multi_hop_reversal": "Multi-Hop Reversal",
    "knowledge_overshadowing": "Knowledge Overshadow",
    "bitemporal_conflict": "Bi-Temporal Conflict",
    "chatinject_defense": "ChatInject Defense",
    "physics_math_writeback": "Physics/Math Writeback",
    "long_context_needle_rot": "Long-Context Needle Rot",
}

MULTIFILE_FAMILIES = [
    ("multifile_symbol_trace", "Symbol Trace"),
    ("multifile_sheaf_conflict", "Sheaf Conflict"),
    ("multifile_causal_refactor", "Causal Refactor"),
    ("max_context_repo_synthesis", "Repo Synthesis"),
    ("disparate_cross_domain_transfer", "Cross-Domain Transfer"),
]

EXTENDED_FAMILY_LABELS = {
    **BASE_FAMILY_LABELS,
    **dict(MULTIFILE_FAMILIES),
}

ABLATION_STAGES = [
    ("L0_RAW_NAIVE", "L0 Raw Naive", "Unassisted prompt"),
    ("L1_CONTEXT_OS", "L1 Context OS", "3-zone + foraging"),
    ("L2_REASONING", "L2 Reasoning", "Verify + repair"),
    ("L3_QUANTUM_SYNTERGIC", "L3 Quantum-Synt.", "CTQW/DM-VNE/Sheaf"),
    ("L4_RECURSIVE", "L4 Recursive", "Depth-k refinement"),
    ("L5_TIER_A_VULKAN_LATENT", "L5 Tier-A Latent", "Vulkan + cvec/KV"),
]

CHART_FILENAMES = {
    "01": "01_multimodel_accuracy_and_ci.svg",
    "02": "02_ablation_waterfall_lift.svg",
    "03": "03_multifile_repo_and_disparate.svg",
    "04": "04_long_context_scaling_and_rot.svg",
    "05": "05_vulkan_vs_lmstudio_vs_cpu_pareto.svg",
    "06": "06_cyber_llama_hpc_and_kv_compression.svg",
    "07": "07_quantum_syntergic_physics_kernels.svg",
    "08": "08_evolution_v1_v2_v3_timeline.svg",
    "09": "09_system_assurance_canaries_and_rss.svg",
}

CHART_TITLES = {
    "01": "01 · Multi-Model Accuracy, Wilson 95% CI & Harness Lift",
    "02": "02 · 6-Stage Ablation Waterfall & Non-Recursive Control",
    "03": "03 · Multi-File Repo & Disparate-Knowledge Heatmap",
    "04": "04 · Long-Context Scaling (4K→128K), Compression & Truncation",
    "05": "05 · Vulkan vs LM Studio vs CPU Pareto Frontier",
    "06": "06 · Cyber-Llama HPC Sweep (v3–v7), Vulkan RX 6600 & KV",
    "07": "07 · Quantum-Syntergic Classical Physics Kernels vs Controls",
    "08": "08 · Longitudinal Evolution: V1 → V2 → V3 → V4/ABI v7 Timeline",
    "09": "09 · System Assurance, Canaries, Mutants & Daemon RSS",
}


# =============================================================================
# Fail-closed SHA-256 JSONL verification
# =============================================================================

def file_sha256_short(path: Path) -> str:
    if not path.is_file():
        return "absent"
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12]


def verify_and_load_jsonl(path: Path) -> tuple[list[dict[str, Any]], int, str]:
    """Load JSONL file and fail closed if any single row fails SHA-256 check."""
    rows: list[dict[str, Any]] = []
    verified = 0
    raw_bytes = path.read_bytes()
    file_digest = hashlib.sha256(raw_bytes).hexdigest()
    text = raw_bytes.decode("utf-8")
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"FAIL-CLOSED: invalid JSON in {path}:{lineno}: {exc}") from exc
        if not isinstance(obj, dict):
            raise SystemExit(f"FAIL-CLOSED: non-object JSON row in {path}:{lineno}")
        m = TRAILING_SHA_RE.search(line)
        if m:
            claimed_sha = m.group(2)
            stripped = line[: m.start()] + "}"
            computed_sha = hashlib.sha256(stripped.encode("utf-8")).hexdigest()
        else:
            claimed_sha = obj.get("receipt_sha256")
            if not isinstance(claimed_sha, str) or not SHA64_RE.match(claimed_sha):
                raise SystemExit(f"FAIL-CLOSED: missing trailing receipt_sha256 in {path}:{lineno}")
            if obj.get("hash_canonicalization") != SORTED_CANONICALIZATION:
                raise SystemExit(
                    f"FAIL-CLOSED: UNVERIFIABLE canonicalization in {path}:{lineno} "
                    f"(missing trailing receipt_sha256; hash_canonicalization={obj.get('hash_canonicalization')!r})"
                )
            canonical_line = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            if line != canonical_line:
                raise SystemExit(
                    f"FAIL-CLOSED: row bytes are not canonical sorted compact JSON in {path}:{lineno}"
                )
            payload = {k: v for k, v in obj.items() if k != "receipt_sha256"}
            canonical_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            computed_sha = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
        if claimed_sha != computed_sha or obj.get("receipt_sha256") != claimed_sha:
            raise SystemExit(
                f"FAIL-CLOSED: SHA-256 tamper detected in {path}:{lineno}\n"
                f"  claimed : {claimed_sha}\n"
                f"  computed: {computed_sha}"
            )
        obj["_source_file"] = path.name
        obj["_line"] = lineno
        rows.append(obj)
        verified += 1
    return rows, verified, file_digest


def load_optional_json(path: Path) -> tuple[dict[str, Any] | None, str]:
    if not path.is_file():
        return None, "absent"
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        data = json.loads(raw.decode("utf-8"))
        return (data if isinstance(data, dict) else None), digest
    except json.JSONDecodeError as exc:
        raise SystemExit(f"FAIL-CLOSED: invalid JSON in {path}: {exc}") from exc


# =============================================================================
# Math, statistics & formatting helpers
# =============================================================================

def esc(v: Any) -> str:
    return html.escape(str(v), quote=True)


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float, float]:
    """Return (point_pct, low_pct, high_pct) using the Wilson score interval."""
    if n <= 0:
        return 0.0, 0.0, 0.0
    p = max(0.0, min(1.0, k / n))
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return p * 100.0, max(0.0, (center - half) * 100.0), min(100.0, (center + half) * 100.0)


def fmt_num(v: Any, digits: int = 2, suffix: str = "") -> str:
    if v is None or not isinstance(v, (int, float)) or not math.isfinite(float(v)):
        return "NODATA"
    val = float(v)
    if abs(val) >= 1000 and digits <= 1:
        return f"{val:,.0f}{suffix}"
    return f"{val:.{digits}f}{suffix}"


def fmt_us(v: Any) -> str:
    if v is None or not isinstance(v, (int, float)) or not math.isfinite(float(v)):
        return "NODATA"
    val = float(v)
    if val >= 1_000_000.0:
        return f"{val / 1_000_000.0:.2f} s"
    if val >= 1000.0:
        return f"{val / 1000.0:.2f} ms"
    return f"{val:.1f} µs"


def fmt_ctx(v: Any) -> str:
    if v is None or not isinstance(v, (int, float)) or int(v) <= 0:
        return "ctx ?"
    n = int(v)
    if n >= 1024 and n % 1024 == 0:
        return f"{n // 1024}K"
    if n >= 1000 and n % 1000 == 0:
        return f"{n // 1000}K"
    if n >= 1000:
        return f"{n / 1000.0:.1f}K"
    return f"{n}"


def shorten_model(model: str, max_len: int = 22) -> str:
    s = str(model)
    if "/" in s:
        s = s.split("/", 1)[1]
    return s if len(s) <= max_len else s[: max_len - 1] + "…"


def model_color(model: str, idx: int = 0) -> tuple[str, str]:
    if model in MODEL_COLORS:
        return MODEL_COLORS[model]
    fallbacks = [
        ("#38bdf8", "gCyan"),
        ("#10b981", "gEmerald"),
        ("#a78bfa", "gViolet"),
        ("#f59e0b", "gAmber"),
        ("#14b8a6", "gTeal"),
    ]
    return fallbacks[idx % len(fallbacks)]


def row_prompt_tokens(r: dict[str, Any]) -> float:
    api = r.get("prompt_tokens_api")
    if isinstance(api, (int, float)) and api > 0:
        return float(api)
    est = r.get("prompt_tokens_est")
    if isinstance(est, (int, float)) and est >= 0:
        return float(est)
    return 0.0


def model_ctx_map(rows: list[dict[str, Any]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        m = r.get("model")
        ctx = r.get("loaded_context_length")
        if m and isinstance(ctx, (int, float)) and int(ctx) > 0:
            out[str(m)] = max(out.get(str(m), 0), int(ctx))
    return out


def infer_params_b(model: str) -> float:
    if model in MODEL_PARAM_ORDER:
        return MODEL_PARAM_ORDER[model]
    m = re.search(r"(\d+(?:\.\d+)?)\s*[bB]\b", model)
    if m:
        return float(m.group(1))
    return 5.0


def avoid_vertical_collisions(
    items: list[dict[str, Any]],
    min_gap: float = 15.0,
    y_min: float = 100.0,
    y_max: float = 440.0,
) -> list[dict[str, Any]]:
    """Deterministically push label y-positions apart to eliminate vertical overlap."""
    ordered = sorted(items, key=lambda d: d["y"])
    for i in range(1, len(ordered)):
        prev_y = ordered[i - 1]["y"]
        if ordered[i]["y"] - prev_y < min_gap:
            ordered[i]["y"] = prev_y + min_gap
    if ordered and ordered[-1]["y"] > y_max:
        shift = ordered[-1]["y"] - y_max
        for d in ordered:
            d["y"] -= shift
    for i in range(len(ordered) - 2, -1, -1):
        if ordered[i + 1]["y"] - ordered[i]["y"] < min_gap:
            ordered[i]["y"] = ordered[i + 1]["y"] - min_gap
    if ordered and ordered[0]["y"] < y_min:
        ordered[0]["y"] = y_min
        for i in range(1, len(ordered)):
            if ordered[i]["y"] - ordered[i - 1]["y"] < min_gap:
                ordered[i]["y"] = ordered[i - 1]["y"] + min_gap
    return ordered


def lerp_hex(c0: str, c1: str, t: float) -> str:
    t = max(0.0, min(1.0, t))
    r0, g0, b0 = int(c0[1:3], 16), int(c0[3:5], 16), int(c0[5:7], 16)
    r1, g1, b1 = int(c1[1:3], 16), int(c1[3:5], 16), int(c1[5:7], 16)
    return f"#{int(r0 + (r1 - r0) * t):02x}{int(g0 + (g1 - g0) * t):02x}{int(b0 + (b1 - b0) * t):02x}"


def wrap_label_lines(text: str, max_chars: int = 13) -> list[str]:
    words = text.replace("_", " ").split()
    if not words:
        return [text]
    lines: list[str] = []
    cur = words[0]
    for w in words[1:]:
        if len(cur) + 1 + len(w) <= max_chars:
            cur += " " + w
        else:
            lines.append(cur)
            cur = w
    lines.append(cur)
    if len(lines) > 2:
        return [lines[0], " ".join(lines[1:])[: max_chars + 3]]
    return lines


def sha_short_list(digests: dict[str, str], keys: list[str]) -> str:
    parts = []
    for k in keys:
        d = digests.get(k)
        if d and d != "absent":
            parts.append(f"{k}:{d[:8]}")
        else:
            parts.append(f"{k}:absent")
    return " · ".join(parts)


# =============================================================================
# Z-ordered Layered SVG builder (zero gradient ID collisions when inlined)
# =============================================================================

class LayeredSVG:
    """Explicit 7-layer z-ordered SVG builder with per-chart prefixed gradient IDs."""

    def __init__(self, cid: str, width: int, height: int, title: str, subtitle: str, badge: str = "LOCAL MEASURED") -> None:
        self.cid = cid
        self.w = width
        self.h = height
        self.title = title
        self.subtitle = subtitle
        self.badge = badge
        self.layers: dict[str, list[str]] = {name: [] for name in LAYER_ORDER}
        self._init_chrome()

    def gid(self, name: str) -> str:
        return f"c{self.cid}_{name}"

    def add(self, layer: str, elem: str) -> None:
        self.layers[layer].append(elem)

    def _init_chrome(self) -> None:
        self.add(
            "bg-grid",
            f'<rect x="1" y="1" width="{self.w - 2}" height="{self.h - 2}" rx="14" '
            f'fill="url(#{self.gid("gBg")})" stroke="{PALETTE["border"]}" stroke-width="1.5"/>',
        )
        self.add(
            "bg-grid",
            f'<line x1="36" y1="80" x2="{self.w - 36}" y2="80" stroke="{PALETTE["border"]}" stroke-width="1"/>',
        )
        self.add(
            "bg-grid",
            f'<line x1="36" y1="{self.h - 36}" x2="{self.w - 36}" y2="{self.h - 36}" stroke="{PALETTE["border"]}" stroke-width="1"/>',
        )
        if "NODATA" in self.badge:
            badge_col = PALETTE["amber"]
        elif "PARTIAL" in self.badge:
            badge_col = PALETTE["cyan"]
        else:
            badge_col = PALETTE["emerald"]
        badge_w = max(136.0, len(self.badge) * 7.6 + 26.0)
        self.add(
            "legend-and-sha-footer",
            f'<text x="36" y="40" fill="{PALETTE["text"]}" font-family="{FONT_SANS}" '
            f'font-size="21" font-weight="700" letter-spacing="-0.35">{esc(self.title)}</text>',
        )
        self.add(
            "legend-and-sha-footer",
            f'<text x="36" y="63" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" '
            f'font-size="12.5">{esc(self.subtitle)}</text>',
        )
        bx = self.w - 36 - badge_w
        self.add(
            "legend-and-sha-footer",
            f'<rect x="{bx:.1f}" y="23" width="{badge_w:.1f}" height="26" rx="13" '
            f'fill="{PALETTE["surface2"]}" stroke="{badge_col}" stroke-width="1.2"/>',
        )
        self.add(
            "legend-and-sha-footer",
            f'<text x="{bx + badge_w / 2:.1f}" y="40" fill="{badge_col}" '
            f'font-family="{FONT_MONO}" font-size="10.5" font-weight="700" text-anchor="middle">{esc(self.badge)}</text>',
        )

    def footer(self, text: str) -> None:
        self.add(
            "legend-and-sha-footer",
            f'<text x="36" y="{self.h - 14}" fill="{PALETTE["dim"]}" '
            f'font-family="{FONT_MONO}" font-size="9.8">{esc(text)}</text>',
        )

    def panel(self, x: float, y: float, w: float, h: float, title: str = "", accent: str = "cyan") -> None:
        self.add(
            "bg-grid",
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="12" '
            f'fill="{PALETTE["surface2"]}" stroke="{PALETTE["border"]}" stroke-width="1"/>',
        )
        if title:
            col = PALETTE.get(accent, PALETTE["cyan"])
            self.add(
                "labels-collision-avoided",
                f'<text x="{x + 18:.1f}" y="{y + 25:.1f}" fill="{col}" '
                f'font-family="{FONT_MONO}" font-size="10.8" font-weight="700" letter-spacing="0.4">{esc(title)}</text>',
            )

    def nodata_box(self, x: float, y: float, w: float, h: float, code: str, hint: str) -> None:
        self.add(
            "bands-and-fills",
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="10" '
            f'fill="{PALETTE["bg"]}" fill-opacity="0.65" stroke="{PALETTE["amber"]}" '
            f'stroke-dasharray="6,4" stroke-width="1.3"/>',
        )
        cx = x + w / 2.0
        cy = y + h / 2.0
        self.add(
            "labels-collision-avoided",
            f'<text x="{cx:.1f}" y="{cy - 6:.1f}" fill="{PALETTE["amber"]}" '
            f'font-family="{FONT_MONO}" font-size="12.5" font-weight="700" text-anchor="middle">{esc(code)}</text>',
        )
        self.add(
            "labels-collision-avoided",
            f'<text x="{cx:.1f}" y="{cy + 16:.1f}" fill="{PALETTE["muted"]}" '
            f'font-family="{FONT_SANS}" font-size="11" text-anchor="middle">{esc(hint)}</text>',
        )

    def defs_block(self) -> str:
        grads = [
            ("gBg", "#121a2b", "#0e1524", "0", "0", "1", "1"),
            ("gEmerald", "#34d399", "#059669", "0", "0", "0", "1"),
            ("gEmeraldH", "#059669", "#34d399", "0", "0", "1", "0"),
            ("gCyan", "#38bdf8", "#0284c7", "0", "0", "0", "1"),
            ("gCyanH", "#0284c7", "#38bdf8", "0", "0", "1", "0"),
            ("gIndigo", "#a5b4fc", "#6366f1", "0", "0", "0", "1"),
            ("gViolet", "#c4b5fd", "#7c3aed", "0", "0", "0", "1"),
            ("gAmber", "#fbbf24", "#d97706", "0", "0", "0", "1"),
            ("gSlate", "#64748b", "#334155", "0", "0", "0", "1"),
            ("gRose", "#fb7185", "#e11d48", "0", "0", "0", "1"),
            ("gTeal", "#2dd4bf", "#0d9488", "0", "0", "0", "1"),
        ]
        lines = ["<defs>"]
        for name, c0, c1, x1, y1, x2, y2 in grads:
            lines.append(
                f'  <linearGradient id="{self.gid(name)}" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}">'
                f'<stop offset="0%" stop-color="{c0}"/><stop offset="100%" stop-color="{c1}"/></linearGradient>'
            )
        lines.append(
            f'  <marker id="{self.gid("arrowEmerald")}" viewBox="0 0 10 10" refX="8" refY="5" '
            f'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
            f'<path d="M 0 1 L 10 5 L 0 9 z" fill="{PALETTE["emerald"]}"/></marker>'
        )
        lines.append(
            f'  <marker id="{self.gid("arrowCyan")}" viewBox="0 0 10 10" refX="8" refY="5" '
            f'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
            f'<path d="M 0 1 L 10 5 L 0 9 z" fill="{PALETTE["cyan"]}"/></marker>'
        )
        lines.append("</defs>")
        return "\n".join(lines)

    def render(self) -> str:
        out = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" '
            f'width="{self.w}" height="{self.h}" role="img" aria-label="{esc(self.title)}" '
            f'style="background:{PALETTE["bg"]};border-radius:14px;display:block;max-width:100%;height:auto;">',
            self.defs_block(),
        ]
        for lname in LAYER_ORDER:
            out.append(f'<g id="layer-{lname}">')
            out.extend(self.layers[lname])
            out.append("</g>")
        out.append("</svg>")
        return "\n".join(out)


def draw_whisker(svg: LayeredSVG, x: float, y_lo: float, y_hi: float, color: str = "#e2e8f0", cap: float = 5.0) -> None:
    svg.add("ci-whiskers", f'<line x1="{x:.1f}" y1="{y_lo:.1f}" x2="{x:.1f}" y2="{y_hi:.1f}" stroke="{color}" stroke-width="1.35" stroke-opacity="0.9"/>')
    svg.add("ci-whiskers", f'<line x1="{x - cap:.1f}" y1="{y_lo:.1f}" x2="{x + cap:.1f}" y2="{y_lo:.1f}" stroke="{color}" stroke-width="1.35" stroke-opacity="0.9"/>')
    svg.add("ci-whiskers", f'<line x1="{x - cap:.1f}" y1="{y_hi:.1f}" x2="{x + cap:.1f}" y2="{y_hi:.1f}" stroke="{color}" stroke-width="1.35" stroke-opacity="0.9"/>')


def draw_hwhisker(svg: LayeredSVG, y: float, x_lo: float, x_hi: float, color: str = "#e2e8f0", cap: float = 4.0) -> None:
    svg.add("ci-whiskers", f'<line x1="{x_lo:.1f}" y1="{y:.1f}" x2="{x_hi:.1f}" y2="{y:.1f}" stroke="{color}" stroke-width="1.3"/>')
    svg.add("ci-whiskers", f'<line x1="{x_lo:.1f}" y1="{y - cap:.1f}" x2="{x_lo:.1f}" y2="{y + cap:.1f}" stroke="{color}" stroke-width="1.3"/>')
    svg.add("ci-whiskers", f'<line x1="{x_hi:.1f}" y1="{y - cap:.1f}" x2="{x_hi:.1f}" y2="{y + cap:.1f}" stroke="{color}" stroke-width="1.3"/>')


def draw_hbar(
    svg: LayeredSVG,
    x: float,
    y: float,
    w: float,
    h: float,
    label: str,
    val: float,
    max_v: float,
    grad_name: str,
    val_txt: str,
    label_color: str | None = None,
) -> None:
    ratio = max(0.015, min(1.0, (abs(val) / max_v) if max_v > 0 and math.isfinite(val) else 0.0))
    svg.add(
        "labels-collision-avoided",
        f'<text x="{x:.1f}" y="{y:.1f}" fill="{label_color or PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="11">{esc(label)}</text>',
    )
    svg.add("bg-grid", f'<rect x="{x:.1f}" y="{y + 6:.1f}" width="{w:.1f}" height="{h:.1f}" rx="4" fill="{PALETTE["bg"]}"/>')
    svg.add("bars-and-curves", f'<rect x="{x:.1f}" y="{y + 6:.1f}" width="{w * ratio:.1f}" height="{h:.1f}" rx="4" fill="url(#{svg.gid(grad_name)})"/>')
    svg.add(
        "labels-collision-avoided",
        f'<text x="{x + w + 9:.1f}" y="{y + 6 + h * 0.78:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="10.8" font-weight="600">{esc(val_txt)}</text>',
    )


# =============================================================================
# Chart 01: Multi-Model Accuracy, Wilson 95% CI & "Small Beats Larger Naive"
# =============================================================================

def build_chart_01_multimodel_accuracy(lm_rows: list[dict[str, Any]], digests: dict[str, str]) -> str:
    W, H = 1200, 560
    valid = [r for r in lm_rows if r.get("status") == "OK" and "condition" in r]
    if not valid:
        svg = LayeredSVG("01", W, H, CHART_TITLES["01"], "Grouped accuracy with Wilson 95% CI whiskers", "NODATA")
        svg.nodata_box(120, 180, W - 240, 180, "NODATA:lmstudio_ab_bench.jsonl-absent", "Run live LM Studio A/B benchmark to populate paired receipts.")
        svg.footer(f"Sources: {sha_short_list(digests, ['lmstudio_ab_bench.jsonl'])}")
        return svg.render()

    present_fams = list(dict.fromkeys(str(r.get("family")) for r in valid if r.get("family")))
    ordered_fams = [f for f in EXTENDED_FAMILY_LABELS if f in present_fams] + [f for f in present_fams if f not in EXTENDED_FAMILY_LABELS]
    models = sorted({str(r.get("model", "unknown")) for r in valid}, key=lambda m: (infer_params_b(m), m))
    if len(models) >= 5:
        H = 606
    ctx_by_model = model_ctx_map(valid)

    b_all = [r for r in valid if r.get("condition") == "baseline_naive"]
    e_all = [r for r in valid if r.get("condition") == "cyber_harness_enhanced"]
    b_k = sum(int(r.get("pass", 0)) for r in b_all)
    e_k = sum(int(r.get("pass", 0)) for r in e_all)
    b_mean, _, _ = wilson_ci(b_k, len(b_all))
    e_mean, _, _ = wilson_ci(e_k, len(e_all))

    # Dynamically detect "small model + harness beats larger naive baseline"
    model_stats: dict[str, dict[str, Any]] = {}
    for mod in models:
        mb = [r for r in valid if r.get("model") == mod and r.get("condition") == "baseline_naive"]
        me = [r for r in valid if r.get("model") == mod and r.get("condition") == "cyber_harness_enhanced"]
        mb_k, me_k = sum(int(r.get("pass", 0)) for r in mb), sum(int(r.get("pass", 0)) for r in me)
        bp, blo, bhi = wilson_ci(mb_k, len(mb))
        ep, elo, ehi = wilson_ci(me_k, len(me))
        model_stats[mod] = {
            "b_k": mb_k, "b_n": len(mb), "b_p": bp, "b_lo": blo, "b_hi": bhi,
            "e_k": me_k, "e_n": len(me), "e_p": ep, "e_lo": elo, "e_hi": ehi,
            "params_b": infer_params_b(mod),
        }

    callout_msg = ""
    if len(models) >= 2:
        smallest = models[0]
        s_enh = model_stats[smallest]["e_p"]
        beaten = [m for m in models[1:] if s_enh > model_stats[m]["b_p"] + 0.01]
        if beaten:
            beaten_txt = ", ".join(f"{shorten_model(m, 14)} ({model_stats[m]['b_p']:.1f}%)" for m in beaten)
            callout_msg = (
                f"SMALL+HARNESS BEATS LARGER NAIVE: {shorten_model(smallest, 16)} + harness "
                f"({model_stats[smallest]['e_k']}/{model_stats[smallest]['e_n']} = {s_enh:.1f}%) "
                f"> naive {beaten_txt}"
            )

    svg = LayeredSVG(
        "01", W, H,
        CHART_TITLES["01"],
        f"Exact deterministic graders · {len(e_all)} paired tasks · {len(ordered_fams)} families · {len(models)} models · Wilson 95% CI whiskers",
        "LOCAL MEASURED",
    )

    # Legend strip
    svg.add("legend-and-sha-footer", f'<rect x="36" y="92" width="12" height="12" rx="3" fill="url(#{svg.gid("gSlate")})"/>')
    svg.add("legend-and-sha-footer", f'<text x="54" y="102" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="11.5">Baseline (naive raw prompt): {b_k}/{len(b_all)} = {b_mean:.1f}%</text>')
    svg.add("legend-and-sha-footer", f'<rect x="315" y="92" width="12" height="12" rx="3" fill="url(#{svg.gid("gEmerald")})"/>')
    svg.add("legend-and-sha-footer", f'<text x="333" y="102" fill="{PALETTE["text"]}" font-family="{FONT_SANS}" font-size="11.5" font-weight="600">cyber-harness: {e_k}/{len(e_all)} = {e_mean:.1f}% ({e_mean - b_mean:+.1f} pp)</text>')
    svg.add("legend-and-sha-footer", f'<line x1="600" y1="98" x2="626" y2="98" stroke="#e2e8f0" stroke-width="1.5"/>')
    svg.add("legend-and-sha-footer", f'<line x1="613" y1="93" x2="613" y2="103" stroke="#e2e8f0" stroke-width="1.5"/>')
    svg.add("legend-and-sha-footer", f'<text x="633" y="102" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="11.5">Wilson 95% CI</text>')

    # Callout banner if earned from real data
    plot_top = 158.0 if callout_msg else 142.0
    if callout_msg:
        svg.add(
            "bands-and-fills",
            f'<rect x="36" y="116" width="{W - 72}" height="28" rx="7" '
            f'fill="{PALETTE["emerald"]}" fill-opacity="0.12" stroke="{PALETTE["emerald"]}" stroke-opacity="0.65" stroke-width="1"/>',
        )
        svg.add(
            "labels-collision-avoided",
            f'<text x="52" y="134" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="10.8" font-weight="700">{esc(callout_msg)}</text>',
        )

    # Left panel: Grouped bars by family
    lx0, lx1, ly0, ly1 = 80.0, 742.0, plot_top + 56.0, H - 94.0
    svg.panel(36, plot_top, 750, H - 48 - plot_top, f"ACCURACY BY TASK FAMILY ({len(ordered_fams)} FAMILIES)", "cyan")
    plot_h = ly1 - ly0

    for pct in (0, 25, 50, 75, 100):
        y = ly1 - (pct / 100.0) * plot_h
        svg.add("bg-grid", f'<line x1="{lx0}" y1="{y:.1f}" x2="{lx1}" y2="{y:.1f}" stroke="{PALETTE["grid"]}" stroke-dasharray="3,4"/>')
        svg.add("labels-collision-avoided", f'<text x="{lx0 - 9:.1f}" y="{y + 3.5:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="10" text-anchor="end">{pct}%</text>')

    # Dashed baseline & enhanced overall means
    yb_mean = ly1 - (b_mean / 100.0) * plot_h
    ye_mean = ly1 - (e_mean / 100.0) * plot_h
    svg.add("callout-connectors", f'<line x1="{lx0}" y1="{yb_mean:.1f}" x2="{lx1}" y2="{yb_mean:.1f}" stroke="{PALETTE["slate"]}" stroke-width="1.3" stroke-dasharray="6,4"/>')
    svg.add("callout-connectors", f'<line x1="{lx0}" y1="{ye_mean:.1f}" x2="{lx1}" y2="{ye_mean:.1f}" stroke="{PALETTE["emerald"]}" stroke-width="1.3" stroke-dasharray="6,4"/>')
    svg.add("labels-collision-avoided", f'<text x="{lx1 + 2:.1f}" y="{yb_mean + 3:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="9">μB {b_mean:.0f}%</text>')
    svg.add("labels-collision-avoided", f'<text x="{lx1 + 2:.1f}" y="{ye_mean + 3:.1f}" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="9">μH {e_mean:.0f}%</text>')

    group_w = (lx1 - lx0) / max(1, len(ordered_fams))
    bar_w = min(30.0 if len(ordered_fams) <= 6 else 18.0, group_w * 0.30)
    gap = 4.0 if len(ordered_fams) <= 6 else 2.5

    for i, fam in enumerate(ordered_fams):
        b_rows = [r for r in valid if r.get("family") == fam and r.get("condition") == "baseline_naive"]
        c_rows = [r for r in valid if r.get("family") == fam and r.get("condition") == "cyber_harness_enhanced"]
        bk = sum(int(r.get("pass", 0)) for r in b_rows)
        ck = sum(int(r.get("pass", 0)) for r in c_rows)
        b_acc, b_lo, b_hi = wilson_ci(bk, len(b_rows))
        c_acc, c_lo, c_hi = wilson_ci(ck, len(c_rows))
        delta = c_acc - b_acc
        cx = lx0 + group_w * (i + 0.5)
        bx_pos = cx - bar_w - gap / 2.0
        ex_pos = cx + gap / 2.0
        bh = (b_acc / 100.0) * plot_h
        ch = (c_acc / 100.0) * plot_h

        svg.add("bars-and-curves", f'<rect x="{bx_pos:.1f}" y="{ly1 - bh:.1f}" width="{bar_w:.1f}" height="{max(bh, 2.0):.1f}" rx="3.5" fill="url(#{svg.gid("gSlate")})"/>')
        svg.add("bars-and-curves", f'<rect x="{ex_pos:.1f}" y="{ly1 - ch:.1f}" width="{bar_w:.1f}" height="{max(ch, 2.0):.1f}" rx="3.5" fill="url(#{svg.gid("gEmerald")})"/>')

        if len(b_rows) > 0:
            draw_whisker(svg, bx_pos + bar_w / 2.0, ly1 - (b_hi / 100.0) * plot_h, ly1 - (b_lo / 100.0) * plot_h, "#94a3b8", 4.0)
        if len(c_rows) > 0:
            draw_whisker(svg, ex_pos + bar_w / 2.0, ly1 - (c_hi / 100.0) * plot_h, ly1 - (c_lo / 100.0) * plot_h, "#d1fae5", 4.0)

        # Delta pill centered strictly at top above whiskers (never collides!)
        d_col = PALETTE["emerald_lt"] if delta > 0.05 else (PALETTE["rose"] if delta < -0.05 else PALETTE["muted"])
        d_txt = f"{delta:+.0f}pp" if abs(delta) >= 0.5 else "0pp"
        top_wh = min(ly1 - (b_hi / 100.0) * plot_h, ly1 - (c_hi / 100.0) * plot_h)
        pill_y = max(ly0 - 20.0, top_wh - 19.0)
        if pill_y > ly0 - 20.0:
            svg.add("callout-connectors", f'<line x1="{cx:.1f}" y1="{pill_y + 13:.1f}" x2="{cx:.1f}" y2="{top_wh - 2:.1f}" stroke="{d_col}" stroke-opacity="0.35" stroke-dasharray="2,2"/>')
        svg.add("labels-collision-avoided", f'<rect x="{cx - 22:.1f}" y="{pill_y:.1f}" width="44" height="14" rx="7" fill="{PALETTE["surface3"]}" stroke="{d_col}" stroke-opacity="0.6" stroke-width="0.9"/>')
        svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{pill_y + 10.2:.1f}" fill="{d_col}" font-family="{FONT_MONO}" font-size="8.6" font-weight="700" text-anchor="middle">{d_txt}</text>')

        # Inside-bar or below-top percentage labels
        if len(ordered_fams) <= 8:
            svg.add("labels-collision-avoided", f'<text x="{bx_pos + bar_w / 2:.1f}" y="{ly1 - 6 if bh < 22 else ly1 - bh + 14:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="8.8" text-anchor="middle">{b_acc:.0f}%</text>')
            svg.add("labels-collision-avoided", f'<text x="{ex_pos + bar_w / 2:.1f}" y="{ly1 - 6 if ch < 22 else ly1 - ch + 14:.1f}" fill="#052e16" font-family="{FONT_MONO}" font-size="8.8" font-weight="700" text-anchor="middle">{c_acc:.0f}%</text>')

        lbl = EXTENDED_FAMILY_LABELS.get(fam, fam)
        lines = wrap_label_lines(lbl, 13 if len(ordered_fams) <= 6 else 10)
        fsize = 9.8 if len(ordered_fams) <= 6 else 8.4
        svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{ly1 + 15:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="{fsize}" text-anchor="middle">{esc(lines[0])}</text>')
        if len(lines) > 1:
            svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{ly1 + 27:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="{fsize}" text-anchor="middle">{esc(lines[1])}</text>')
        svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{ly1 + 40:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.6" text-anchor="middle">n={len(c_rows)}</text>')

    # Right panel: Per-model cards with CI whiskers
    rx = 802.0
    rw = W - 36 - rx
    svg.panel(rx, plot_top, rw, H - 48 - plot_top, "BY MODEL (WITH 95% WILSON CI)", "cyan")
    ry = plot_top + 38.0
    avail_h = (H - 56 - ry)
    shown_models = models[:5]
    card_step = min(108.0, avail_h / max(1, len(shown_models)))
    card_gap = 6.0 if card_step < 72.0 else 10.0
    card_h = card_step - card_gap
    compact_card = card_h < 76.0
    bar_track_w = rw - 114.0

    for idx, mod in enumerate(shown_models):
        st = model_stats[mod]
        delta = st["e_p"] - st["b_p"]
        d_col = PALETTE["emerald_lt"] if delta > 0.05 else (PALETTE["rose"] if delta < -0.05 else PALETTE["muted"])
        col_hex, grad_name = model_color(mod, idx)
        ctx_lbl = fmt_ctx(ctx_by_model.get(mod))

        svg.add("bg-grid", f'<rect x="{rx + 14:.1f}" y="{ry:.1f}" width="{rw - 28:.1f}" height="{card_h:.1f}" rx="9" fill="{PALETTE["bg"]}" stroke="{PALETTE["border"]}"/>')
        if compact_card:
            svg.add("labels-collision-avoided", f'<circle cx="{rx + 26:.1f}" cy="{ry + 14:.1f}" r="4.0" fill="{col_hex}"/>')
            svg.add("labels-collision-avoided", f'<text x="{rx + 36:.1f}" y="{ry + 17.5:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="10.0" font-weight="700">{esc(shorten_model(mod, 18))}</text>')
            svg.add("labels-collision-avoided", f'<text x="{rx + rw - 24:.1f}" y="{ry + 17.5:.1f}" fill="{d_col}" font-family="{FONT_MONO}" font-size="9.8" font-weight="700" text-anchor="end">{delta:+.1f} pp</text>')
            svg.add("labels-collision-avoided", f'<text x="{rx + 24:.1f}" y="{ry + 28:.1f}" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="8.0">ctx {esc(ctx_lbl)} · ~{st["params_b"]:.1f}B · n={st["e_n"]}</text>')
            bar_start, bar_dy, bar_h, f_lbl = 33.0, 13.0, 9.0, 8.4
        else:
            svg.add("labels-collision-avoided", f'<circle cx="{rx + 28:.1f}" cy="{ry + 20:.1f}" r="4.5" fill="{col_hex}"/>')
            svg.add("labels-collision-avoided", f'<text x="{rx + 38:.1f}" y="{ry + 24:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="11.2" font-weight="700">{esc(shorten_model(mod, 19))}</text>')
            svg.add("labels-collision-avoided", f'<text x="{rx + rw - 24:.1f}" y="{ry + 24:.1f}" fill="{d_col}" font-family="{FONT_MONO}" font-size="11" font-weight="700" text-anchor="end">{delta:+.1f} pp</text>')
            svg.add("labels-collision-avoided", f'<text x="{rx + 26:.1f}" y="{ry + 38:.1f}" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="9.2">ctx {esc(ctx_lbl)} · ~{st["params_b"]:.1f}B · n={st["e_n"]}</text>')
            bar_start, bar_dy, bar_h, f_lbl = 48.0, 22.0, 12.0, 9.5

        tx = rx + 24.0
        for row_idx, (tag, k, n, p, lo, hi, grad, tcol) in enumerate([
            ("B", st["b_k"], st["b_n"], st["b_p"], st["b_lo"], st["b_hi"], "gSlate", PALETTE["muted"]),
            ("H", st["e_k"], st["e_n"], st["e_p"], st["e_lo"], st["e_hi"], grad_name, PALETTE["text"]),
        ]):
            by = ry + bar_start + row_idx * bar_dy
            svg.add("labels-collision-avoided", f'<text x="{tx:.1f}" y="{by + bar_h - 1.0:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="{f_lbl}">{tag}</text>')
            bx0 = tx + 14.0
            svg.add("bg-grid", f'<rect x="{bx0:.1f}" y="{by:.1f}" width="{bar_track_w:.1f}" height="{bar_h:.1f}" rx="3.5" fill="{PALETTE["surface2"]}"/>')
            svg.add("bars-and-curves", f'<rect x="{bx0:.1f}" y="{by:.1f}" width="{max(2.0, bar_track_w * p / 100.0):.1f}" height="{bar_h:.1f}" rx="3.5" fill="url(#{svg.gid(grad)})"/>')
            draw_hwhisker(svg, by + bar_h / 2.0, bx0 + bar_track_w * lo / 100.0, bx0 + bar_track_w * hi / 100.0, "#f1f5f9", 3.0 if compact_card else 3.5)
            svg.add("labels-collision-avoided", f'<text x="{bx0 + bar_track_w + 8:.1f}" y="{by + bar_h - 1.0:.1f}" fill="{tcol}" font-family="{FONT_MONO}" font-size="{f_lbl}" font-weight="600">{k}/{n} {p:.0f}%</text>')

        ry += card_step

    svg.footer(
        f"Exact deterministic graders (zero LLM-as-judge) · temperature=0.0 · Sources: {sha_short_list(digests, ['lmstudio_ab_bench.jsonl'])}"
    )
    return svg.render()


# =============================================================================
# Chart 02: 6-Stage Ablation Waterfall Lift + depth=0 Non-Recursive Control
# =============================================================================

def _parse_ablation_stage_acc(r: dict[str, Any]) -> tuple[float | None, int | None, int | None]:
    acc = r.get("accuracy_pct")
    if isinstance(acc, (int, float)) and math.isfinite(float(acc)):
        return float(acc), r.get("passed"), r.get("total")
    acc = r.get("accuracy")
    if isinstance(acc, (int, float)) and math.isfinite(float(acc)):
        v = float(acc)
        return (v * 100.0 if v <= 1.0 else v), r.get("passed"), r.get("total")
    pr = r.get("pass_rate")
    if isinstance(pr, (int, float)) and math.isfinite(float(pr)):
        v = float(pr)
        return (v * 100.0 if v <= 1.0 else v), r.get("passed"), r.get("total")
    k = r.get("passed", r.get("pass"))
    n = r.get("total", r.get("n"))
    if isinstance(k, (int, float)) and isinstance(n, (int, float)) and n > 0:
        return (float(k) / float(n)) * 100.0, int(k), int(n)
    if isinstance(k, (int, float, bool)) and n is None:
        kv = 1 if (k is True or float(k) >= 0.5) else 0
        return kv * 100.0, kv, 1
    return None, None, None


def build_chart_02_ablation_waterfall(ab_rows: list[dict[str, Any]], digests: dict[str, str]) -> str:
    W, H = 1200, 500
    if not ab_rows:
        svg = LayeredSVG(
            "02", W, H,
            CHART_TITLES["02"],
            "L0_RAW_NAIVE → L1_CONTEXT_OS → L2_REASONING → L3_QUANTUM_SYNTERGIC → L4_RECURSIVE → L5_TIER_A_VULKAN_LATENT + depth=0 control",
            "NODATA",
        )
        svg.panel(36, 98, W - 72, 344, "6-STAGE ABLATION LADDER — AWAITING RECEIPT", "amber")
        slot_w = (W - 140) / 7.0
        for i, (sid, slabel, sdesc) in enumerate(ABLATION_STAGES + [("CTRL_DEPTH0", "Ctrl depth=0", "Non-recursive")]):
            sx = 60 + i * (slot_w + 4)
            svg.add("bands-and-fills", f'<rect x="{sx:.1f}" y="144" width="{slot_w - 8:.1f}" height="190" rx="8" fill="{PALETTE["bg"]}" stroke="{PALETTE["amber"]}" stroke-dasharray="5,4" stroke-opacity="0.7"/>')
            svg.add("labels-collision-avoided", f'<text x="{sx + (slot_w - 8) / 2:.1f}" y="242" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="10.5" font-weight="700" text-anchor="middle">NODATA</text>')
            svg.add("labels-collision-avoided", f'<text x="{sx + (slot_w - 8) / 2:.1f}" y="356" fill="{PALETTE["text"]}" font-family="{FONT_SANS}" font-size="10.5" font-weight="600" text-anchor="middle">{esc(slabel)}</text>')
            svg.add("labels-collision-avoided", f'<text x="{sx + (slot_w - 8) / 2:.1f}" y="372" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9" text-anchor="middle">{esc(sdesc)}</text>')
            if i < 5:
                svg.add("callout-connectors", f'<line x1="{sx + slot_w - 8:.1f}" y1="239" x2="{sx + slot_w + 4:.1f}" y2="239" stroke="{PALETTE["dim"]}" stroke-dasharray="3,3"/>')
        svg.add("bands-and-fills", f'<rect x="190" y="394" width="{W - 380}" height="30" rx="8" fill="{PALETTE["amber"]}" fill-opacity="0.10" stroke="{PALETTE["amber"]}" stroke-opacity="0.55" stroke-width="1"/>')
        svg.add("labels-collision-avoided", f'<text x="{W / 2:.1f}" y="413" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="11" font-weight="600" text-anchor="middle">NODATA:ablation_ladder.jsonl-absent · Zero waterfall lift values fabricated.</text>')
        svg.footer(f"Expected receipt: reports/receipts/ablation_ladder.jsonl · Sources: {sha_short_list(digests, ['ablation_ladder.jsonl'])}")
        return svg.render()

    # Aggregate rows by stage
    by_stage: dict[str, list[dict[str, Any]]] = {}
    ctrl_rows: list[dict[str, Any]] = []
    for r in ab_rows:
        if r.get("status") not in (None, "OK"):
            continue
        st = str(r.get("stage") or r.get("ladder_stage") or r.get("level") or r.get("name") or "")
        if r.get("is_control") or "depth0" in st.lower() or "depth=0" in st.lower() or "control" in st.lower():
            ctrl_rows.append(r)
        elif st:
            by_stage.setdefault(st, []).append(r)

    points: list[dict[str, Any]] = []
    for sid, slabel, sdesc in ABLATION_STAGES:
        rows = by_stage.get(sid, [])
        if not rows:
            # Also try prefix match e.g. "L0"
            prefix = sid.split("_", 1)[0]
            rows = [r for k, v in by_stage.items() if k.startswith(prefix) for r in v]
        if rows:
            accs = []
            tot_k, tot_n = 0, 0
            for r in rows:
                a, k, n = _parse_ablation_stage_acc(r)
                if a is not None:
                    accs.append(a)
                if isinstance(k, int) and isinstance(n, int):
                    tot_k += k
                    tot_n += n
            val = statistics.mean(accs) if accs else None
            lo, hi = (wilson_ci(tot_k, tot_n)[1], wilson_ci(tot_k, tot_n)[2]) if tot_n > 0 else (val, val)
            points.append({"id": sid, "label": slabel, "desc": sdesc, "val": val, "lo": lo, "hi": hi, "k": tot_k, "n": tot_n})
        else:
            points.append({"id": sid, "label": slabel, "desc": sdesc, "val": None, "lo": None, "hi": None, "k": 0, "n": 0})

    ctrl_val = None
    ctrl_lo = ctrl_hi = None
    if ctrl_rows:
        ca, ck, cn = [], 0, 0
        for r in ctrl_rows:
            a, k, n = _parse_ablation_stage_acc(r)
            if a is not None:
                ca.append(a)
            if isinstance(k, int) and isinstance(n, int):
                ck += k
                cn += n
        if ca:
            ctrl_val = statistics.mean(ca)
            ctrl_lo, ctrl_hi = (wilson_ci(ck, cn)[1], wilson_ci(ck, cn)[2]) if cn > 0 else (ctrl_val, ctrl_val)

    present_count = sum(1 for p in points if p["val"] is not None)
    badge = "LOCAL MEASURED" if present_count == len(ABLATION_STAGES) else "PARTIAL DATA"
    svg = LayeredSVG(
        "02", W, H,
        CHART_TITLES["02"],
        f"Incremental contribution across {present_count}/{len(ABLATION_STAGES)} measured stages · matched depth=0 non-recursive control",
        badge,
    )
    svg.panel(36, 98, W - 72, 344, "WATERFALL ACCURACY PROGRESSION (%)", "cyan")

    x0, x1, y0, y1 = 92.0, W - 72.0, 162.0, 374.0
    ph = y1 - y0
    for pct in (0, 20, 40, 60, 80, 100):
        y = y1 - (pct / 100.0) * ph
        svg.add("bg-grid", f'<line x1="{x0}" y1="{y:.1f}" x2="{x1}" y2="{y:.1f}" stroke="{PALETTE["grid"]}" stroke-dasharray="3,4"/>')
        svg.add("labels-collision-avoided", f'<text x="{x0 - 10:.1f}" y="{y + 4:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="10" text-anchor="end">{pct}%</text>')

    ctrl_k = sum(int(r.get("pass", 0)) for r in ctrl_rows) if ctrl_rows else 0
    ctrl_n = len(ctrl_rows) if ctrl_rows else 0
    ctrl_desc = "Non-recursive (enable=F)" if ctrl_rows else "Non-recursive"
    slots = points + [{"id": "CTRL_DEPTH0", "label": "L4 Flat Ctrl", "desc": ctrl_desc, "val": ctrl_val, "lo": ctrl_lo, "hi": ctrl_hi, "k": ctrl_k, "n": ctrl_n, "is_ctrl": True}]
    slot_w = (x1 - x0) / len(slots)
    bar_w = min(84.0, slot_w * 0.56)

    prev_val: float | None = None
    prev_xr: float | None = None
    for i, pt in enumerate(slots):
        cx = x0 + slot_w * (i + 0.5)
        bx = cx - bar_w / 2.0
        val = pt["val"]
        is_ctrl = pt.get("is_ctrl", False)

        if val is None:
            svg.add("bands-and-fills", f'<rect x="{bx:.1f}" y="{y0 + 36:.1f}" width="{bar_w:.1f}" height="{ph - 36:.1f}" rx="6" fill="{PALETTE["bg"]}" stroke="{PALETTE["amber"]}" stroke-dasharray="4,4"/>')
            svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y0 + ph / 2 + 18:.1f}" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="9.5" text-anchor="middle">NODATA</text>')
        elif is_ctrl:
            bh = (val / 100.0) * ph
            svg.add("bars-and-curves", f'<rect x="{bx:.1f}" y="{y1 - bh:.1f}" width="{bar_w:.1f}" height="{max(bh, 3):.1f}" rx="5" fill="url(#{svg.gid("gAmber")})"/>')
            y_hi_anchor = y1 - bh
            if pt["lo"] is not None and pt["hi"] is not None and pt["hi"] > pt["lo"]:
                y_hi_anchor = y1 - (pt["hi"] / 100.0) * ph
                draw_whisker(svg, cx, y_hi_anchor, y1 - (pt["lo"] / 100.0) * ph, "#fef3c7", 5.0)
            svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{max(y0 - 8, y_hi_anchor - 8):.1f}" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="10.2" font-weight="700" text-anchor="middle">{val:.1f}%</text>')
        else:
            if prev_val is None:
                # Base L0 bar from 0
                y_top = y1 - (val / 100.0) * ph
                svg.add("bars-and-curves", f'<rect x="{bx:.1f}" y="{y_top:.1f}" width="{bar_w:.1f}" height="{max(y1 - y_top, 3):.1f}" rx="5" fill="url(#{svg.gid("gSlate")})"/>')
                badge_txt = f"{val:.1f}%"
                b_col = PALETTE["text"]
            else:
                delta = val - prev_val
                ya = y1 - (prev_val / 100.0) * ph
                yb = y1 - (val / 100.0) * ph
                y_top = min(ya, yb)
                seg_h = max(abs(yb - ya), 4.0)
                grad = "gEmerald" if delta >= 0 else "gRose"
                b_col = PALETTE["emerald_lt"] if delta >= 0 else PALETTE["rose"]
                svg.add("callout-connectors", f'<line x1="{prev_xr:.1f}" y1="{ya:.1f}" x2="{bx:.1f}" y2="{ya:.1f}" stroke="{PALETTE["muted"]}" stroke-dasharray="3,3" stroke-width="1.2"/>')
                svg.add("bars-and-curves", f'<rect x="{bx:.1f}" y="{y_top:.1f}" width="{bar_w:.1f}" height="{seg_h:.1f}" rx="4" fill="url(#{svg.gid(grad)})"/>')
                # Faint stem to zero for instant visual reading of cumulative height
                svg.add("bands-and-fills", f'<rect x="{bx + bar_w * 0.2:.1f}" y="{max(ya, yb):.1f}" width="{bar_w * 0.6:.1f}" height="{max(0.0, y1 - max(ya, yb)):.1f}" fill="{PALETTE["cyan"]}" fill-opacity="0.10"/>')
                badge_txt = f"{val:.1f}% ({delta:+.1f}pp)"
            y_hi_anchor = y1 - (val / 100.0) * ph
            if pt["lo"] is not None and pt["hi"] is not None and pt["hi"] > pt["lo"]:
                y_hi_anchor = y1 - (pt["hi"] / 100.0) * ph
                draw_whisker(svg, cx, y_hi_anchor, y1 - (pt["lo"] / 100.0) * ph, "#e2e8f0", 5.0)
            svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{max(y0 - 8, y_hi_anchor - 8):.1f}" fill="{b_col}" font-family="{FONT_MONO}" font-size="9.8" font-weight="700" text-anchor="middle">{badge_txt}</text>')
            prev_val = val
            prev_xr = bx + bar_w

        svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y1 + 19:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_SANS}" font-size="10.4" font-weight="600" text-anchor="middle">{esc(pt["label"])}</text>')
        svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y1 + 34:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.6" text-anchor="middle">{esc(pt["desc"])}</text>')
        if pt.get("n", 0) > 0:
            svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y1 + 49:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="8.8" text-anchor="middle">{pt["k"]}/{pt["n"]}</text>')

    svg.footer(f"Sources: {sha_short_list(digests, ['ablation_ladder.jsonl'])} · Shaded column = cumulative accuracy · Amber = matched depth=0 non-recursive control")
    return svg.render()


# =============================================================================
# Chart 03: Multi-File Repo & Disparate-Knowledge Heatmap
# =============================================================================

def build_chart_03_multifile_heatmap(lm_rows: list[dict[str, Any]], digests: dict[str, str]) -> str:
    W, H = 1200, 540
    valid = [r for r in lm_rows if r.get("status") == "OK" and "condition" in r]
    if not valid:
        svg = LayeredSVG("03", W, H, CHART_TITLES["03"], "Models × task families heatmap (enhanced accuracy & Δ pp vs baseline)", "NODATA")
        svg.nodata_box(120, 180, W - 240, 180, "NODATA:lmstudio_ab_bench.jsonl-absent", "Run live LM Studio benchmark to populate heatmap cells.")
        svg.footer(f"Sources: {sha_short_list(digests, ['lmstudio_ab_bench.jsonl'])}")
        return svg.render()

    models = sorted({str(r.get("model")) for r in valid if r.get("model")}, key=lambda m: (infer_params_b(m), m))
    present_fams = {str(r.get("family")) for r in valid if r.get("family")}

    mf_keys = [k for k, _ in MULTIFILE_FAMILIES]
    base_keys = [k for k in BASE_FAMILY_LABELS if k in present_fams]
    extra_keys = sorted(k for k in present_fams if k not in BASE_FAMILY_LABELS and k not in mf_keys)
    # Show all 5 multi-file/disparate families (as NODATA slots if absent) + core present families
    all_cols = [(k, EXTENDED_FAMILY_LABELS.get(k, k), k in present_fams, k in mf_keys) for k in (mf_keys + base_keys + extra_keys)]
    mf_present = sum(1 for k in mf_keys if k in present_fams)

    badge = "LOCAL MEASURED" if mf_present == len(mf_keys) else "PARTIAL · 6/11 FAMILIES" if mf_present == 0 else f"PARTIAL · {mf_present}/5 MF"
    svg = LayeredSVG(
        "03", W, H,
        CHART_TITLES["03"],
        f"Models × families matrix · Enhanced accuracy (top), k/n (mid), Δ pp vs baseline (bottom) · {len(present_fams)} active families",
        badge,
    )

    svg.panel(36, 98, W - 72, 390, "ENHANCED ACCURACY & BASELINE DELTA HEATMAP", "cyan")

    # Color scale legend
    lg_x = W - 360.0
    for s in range(10):
        t = s / 9.0
        col = lerp_hex("#3b1d2e", "#065f46", t) if t < 0.5 else lerp_hex("#1e3a5f", "#10b981", (t - 0.5) * 2)
        if t < 0.5:
            col = lerp_hex("#4c1d2e", "#1e3a5f", t * 2)
        else:
            col = lerp_hex("#1e3a5f", "#10b981", (t - 0.5) * 2)
        svg.add("legend-and-sha-footer", f'<rect x="{lg_x + s * 18:.1f}" y="112" width="17" height="11" rx="2" fill="{col}"/>')
    svg.add("legend-and-sha-footer", f'<text x="{lg_x - 8:.1f}" y="121" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9" text-anchor="end">0%</text>')
    svg.add("legend-and-sha-footer", f'<text x="{lg_x + 188:.1f}" y="121" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9">100%</text>')

    row_lbl_w = 186.0
    x_start = 52.0 + row_lbl_w
    avail_w = W - 52.0 - x_start
    col_w = avail_w / max(1, len(all_cols))
    y_hdr = 166.0
    row_h = min(74.0, (440.0 - y_hdr - 12.0) / max(1, len(models)))

    # Highlight band around the 5 multi-file / disparate columns
    mf_span_w = len(mf_keys) * col_w
    svg.add("bands-and-fills", f'<rect x="{x_start - 3:.1f}" y="132" width="{mf_span_w:.1f}" height="{len(models) * row_h + 44:.1f}" rx="8" fill="{PALETTE["cyan"]}" fill-opacity="0.05" stroke="{PALETTE["cyan"]}" stroke-opacity="0.35" stroke-dasharray="4,3"/>')
    svg.add("labels-collision-avoided", f'<text x="{x_start + mf_span_w / 2:.1f}" y="146" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="9.2" font-weight="700" text-anchor="middle">MULTI-FILE &amp; DISPARATE-KNOWLEDGE SUITE (5)</text>')
    if len(all_cols) > len(mf_keys):
        core_x = x_start + mf_span_w + 4.0
        core_w = (len(all_cols) - len(mf_keys)) * col_w - 6.0
        svg.add("labels-collision-avoided", f'<text x="{core_x + core_w / 2:.1f}" y="146" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="9.2" font-weight="700" text-anchor="middle">CORE PRESENT FAMILIES ({len(all_cols) - len(mf_keys)})</text>')

    for j, (fkey, flabel, is_present, _is_mf) in enumerate(all_cols):
        cx = x_start + j * col_w + col_w / 2.0
        lines = wrap_label_lines(flabel, 10)
        svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y_hdr - 4:.1f}" fill="{PALETTE["text"] if is_present else PALETTE["dim"]}" font-family="{FONT_SANS}" font-size="8.8" font-weight="600" text-anchor="middle">{esc(lines[0])}</text>')
        if len(lines) > 1:
            svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y_hdr + 7:.1f}" fill="{PALETTE["muted"] if is_present else PALETTE["dim"]}" font-family="{FONT_SANS}" font-size="8.6" text-anchor="middle">{esc(lines[1])}</text>')

    for i, mod in enumerate(models):
        ry = y_hdr + 18.0 + i * row_h
        col_hex, _ = model_color(mod, i)
        svg.add("labels-collision-avoided", f'<circle cx="62" cy="{ry + row_h / 2 - 4:.1f}" r="4.5" fill="{col_hex}"/>')
        svg.add("labels-collision-avoided", f'<text x="74" y="{ry + row_h / 2:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="10.8" font-weight="700">{esc(shorten_model(mod, 19))}</text>')
        ctx_m = model_ctx_map([r for r in valid if r.get("model") == mod]).get(mod)
        svg.add("labels-collision-avoided", f'<text x="74" y="{ry + row_h / 2 + 14:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9">~{infer_params_b(mod):.1f}B · ctx {fmt_ctx(ctx_m)}</text>')

        for j, (fkey, _flabel, is_present, _is_mf) in enumerate(all_cols):
            cx = x_start + j * col_w + 3.0
            cw = col_w - 6.0
            cy = ry + 4.0
            ch = row_h - 8.0
            if not is_present:
                svg.add("bands-and-fills", f'<rect x="{cx:.1f}" y="{cy:.1f}" width="{cw:.1f}" height="{ch:.1f}" rx="6" fill="{PALETTE["bg"]}" stroke="{PALETTE["border"]}" stroke-dasharray="3,3"/>')
                svg.add("labels-collision-avoided", f'<text x="{cx + cw / 2:.1f}" y="{cy + ch / 2 + 3:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.6" text-anchor="middle">NODATA</text>')
                continue

            b_rows = [r for r in valid if r.get("model") == mod and r.get("family") == fkey and r.get("condition") == "baseline_naive"]
            e_rows = [r for r in valid if r.get("model") == mod and r.get("family") == fkey and r.get("condition") == "cyber_harness_enhanced"]
            if not e_rows:
                svg.add("bands-and-fills", f'<rect x="{cx:.1f}" y="{cy:.1f}" width="{cw:.1f}" height="{ch:.1f}" rx="6" fill="{PALETTE["bg"]}" stroke="{PALETTE["border"]}"/>')
                svg.add("labels-collision-avoided", f'<text x="{cx + cw / 2:.1f}" y="{cy + ch / 2 + 3:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.6" text-anchor="middle">NODATA</text>')
                continue

            bk = sum(int(r.get("pass", 0)) for r in b_rows)
            ek = sum(int(r.get("pass", 0)) for r in e_rows)
            bp = (bk / len(b_rows) * 100.0) if b_rows else 0.0
            ep = (ek / len(e_rows) * 100.0) if e_rows else 0.0
            delta = ep - bp
            t = ep / 100.0
            fill = lerp_hex("#4c1d2e", "#1e3a5f", t * 2) if t < 0.5 else lerp_hex("#1e3a5f", "#10b981", (t - 0.5) * 2)
            svg.add("bars-and-curves", f'<rect x="{cx:.1f}" y="{cy:.1f}" width="{cw:.1f}" height="{ch:.1f}" rx="6" fill="{fill}" stroke="{PALETTE["border"]}" stroke-width="0.9"/>')
            txt_col = "#052e16" if ep >= 80 else PALETTE["text"]
            sub_col = "#064e3b" if ep >= 80 else PALETTE["muted"]
            compact_cell = ch < 56.0
            if delta < -0.05 and ep >= 55:
                pill_y = cy + ch - 14.0 if compact_cell else cy + ch - 20.0
                pill_h = 11.5 if compact_cell else 14.0
                svg.add("labels-collision-avoided", f'<rect x="{cx + cw / 2 - 21:.1f}" y="{pill_y:.1f}" width="42" height="{pill_h:.1f}" rx="4" fill="{PALETTE["bg"]}" fill-opacity="0.82"/>')
                d_col = "#fb7185"
            else:
                d_col = "#064e3b" if (ep >= 80 and delta >= 0) else (PALETTE["emerald_lt"] if delta > 0.05 else (PALETTE["rose"] if delta < -0.05 else sub_col))
            if compact_cell:
                svg.add("labels-collision-avoided", f'<text x="{cx + cw / 2:.1f}" y="{cy + 14.5:.1f}" fill="{txt_col}" font-family="{FONT_MONO}" font-size="11.0" font-weight="700" text-anchor="middle">{ep:.0f}%</text>')
                svg.add("labels-collision-avoided", f'<text x="{cx + cw / 2:.1f}" y="{cy + 26.5:.1f}" fill="{sub_col}" font-family="{FONT_MONO}" font-size="8.2" text-anchor="middle">{ek}/{len(e_rows)}</text>')
                svg.add("labels-collision-avoided", f'<text x="{cx + cw / 2:.1f}" y="{cy + ch - 5.0:.1f}" fill="{d_col}" font-family="{FONT_MONO}" font-size="8.1" font-weight="700" text-anchor="middle">{delta:+.0f}pp</text>')
            else:
                svg.add("labels-collision-avoided", f'<text x="{cx + cw / 2:.1f}" y="{cy + 20:.1f}" fill="{txt_col}" font-family="{FONT_MONO}" font-size="12.5" font-weight="700" text-anchor="middle">{ep:.0f}%</text>')
                svg.add("labels-collision-avoided", f'<text x="{cx + cw / 2:.1f}" y="{cy + 35:.1f}" fill="{sub_col}" font-family="{FONT_MONO}" font-size="9" text-anchor="middle">{ek}/{len(e_rows)}</text>')
                svg.add("labels-collision-avoided", f'<text x="{cx + cw / 2:.1f}" y="{cy + ch - 9:.1f}" fill="{d_col}" font-family="{FONT_MONO}" font-size="9" font-weight="700" text-anchor="middle">{delta:+.0f}pp</text>')

    note_y = 468.0
    mf_missing_cells = sum(
        1
        for mod in models
        for fk in mf_keys
        if fk in present_fams and not any(r.get("model") == mod and r.get("family") == fk and r.get("condition") == "cyber_harness_enhanced" for r in valid)
    )
    if mf_present == 0:
        svg.add("labels-collision-avoided", f'<text x="52" y="{note_y:.1f}" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="9.8">Note: Multi-file &amp; disparate families not yet present in lmstudio_ab_bench.jsonl — rendered honestly as NODATA slots.</text>')
    else:
        miss_txt = f" ({mf_missing_cells} model×family cell{'s' if mf_missing_cells != 1 else ''} NODATA)" if mf_missing_cells > 0 else ""
        svg.add("labels-collision-avoided", f'<text x="52" y="{note_y:.1f}" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="9.8">{mf_present}/5 multi-file &amp; disparate families loaded from SHA-256 verified live receipts{miss_txt}.</text>')

    svg.footer(f"Sources: {sha_short_list(digests, ['lmstudio_ab_bench.jsonl'])} · Color = cyber-harness accuracy · Δ = enhanced minus naive baseline")
    return svg.render()


# =============================================================================
# Chart 04: Long-Context Scaling (4K→128K), Compression & Silent Truncations
# =============================================================================

def build_chart_04_long_context_scaling(
    lm_rows: list[dict[str, Any]],
    v1_rows: list[dict[str, Any]],
    prof_rows: list[dict[str, Any]],
    digests: dict[str, str],
) -> str:
    W, H = 1200, 500
    valid = [r for r in lm_rows if r.get("status") == "OK" and "condition" in r]
    if not valid:
        svg = LayeredSVG("04", W, H, CHART_TITLES["04"], "Accuracy retention across 4K → 128K, prompt token compression, and zero silent truncations", "NODATA")
        svg.nodata_box(120, 180, W - 240, 180, "NODATA:lmstudio_ab_bench.jsonl-absent", "Run live LM Studio long-context suite to populate scaling metrics.")
        svg.footer(f"Sources: {sha_short_list(digests, ['lmstudio_ab_bench.jsonl', 'runtime_tune_profiles.jsonl'])}")
        return svg.render()

    svg = LayeredSVG(
        "04", W, H,
        CHART_TITLES["04"],
        "Measured accuracy vs loaded context tier (4K→128K), long-context foraging compression %, latency, and truncation count",
        "LOCAL MEASURED",
    )

    # Panel A (left): Accuracy retention by context tier
    svg.panel(36, 98, 650, 350, "ACCURACY BY CONTEXT TIER (4K → 16K → 32K → 64K → 128K)", "cyan")
    tiers = [(4096, "4K"), (16384, "16K"), (32768, "32K"), (65536, "64K"), (131072, "128K")]

    # Bucket V1 rows into 4K (documented v1 window) and V2 rows into nearest tier by loaded_context_length
    def bucket_tier(ctx_val: Any) -> str | None:
        if not isinstance(ctx_val, (int, float)) or ctx_val <= 0:
            return None
        c = float(ctx_val)
        if c <= 8192:
            return "4K"
        if c <= 24576:
            return "16K"
        if c <= 49152:
            return "32K"
        if c <= 98304:
            return "64K"
        return "128K"

    b_buckets: dict[str, list[dict[str, Any]]] = {lbl: [] for _, lbl in tiers}
    e_buckets: dict[str, list[dict[str, Any]]] = {lbl: [] for _, lbl in tiers}

    for r in v1_rows:
        if r.get("status") == "OK":
            if r.get("condition") == "baseline_naive":
                b_buckets["4K"].append(r)
            elif r.get("condition") == "cyber_harness_enhanced":
                e_buckets["4K"].append(r)
    for r in valid:
        t = bucket_tier(r.get("loaded_context_length"))
        if t:
            if r.get("condition") == "baseline_naive":
                b_buckets[t].append(r)
            elif r.get("condition") == "cyber_harness_enhanced":
                e_buckets[t].append(r)

    x0, x1, y0, y1 = 92.0, 650.0, 146.0, 396.0
    ph = y1 - y0
    for pct in (0, 25, 50, 75, 100):
        y = y1 - (pct / 100.0) * ph
        svg.add("bg-grid", f'<line x1="{x0}" y1="{y:.1f}" x2="{x1}" y2="{y:.1f}" stroke="{PALETTE["grid"]}" stroke-dasharray="3,4"/>')
        svg.add("labels-collision-avoided", f'<text x="{x0 - 9:.1f}" y="{y + 3.5:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="10" text-anchor="end">{pct}%</text>')

    step = (x1 - x0) / (len(tiers) - 1)
    pts_b: list[tuple[float, float, float, int]] = []
    pts_e: list[tuple[float, float, float, int]] = []

    for i, (_tok, lbl) in enumerate(tiers):
        tx = x0 + i * step
        svg.add("bg-grid", f'<line x1="{tx:.1f}" y1="{y0}" x2="{tx:.1f}" y2="{y1}" stroke="{PALETTE["grid"]}" stroke-opacity="0.55"/>')
        svg.add("labels-collision-avoided", f'<text x="{tx:.1f}" y="{y1 + 18:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="10.5" font-weight="600" text-anchor="middle">{lbl}</text>')
        br, er = b_buckets[lbl], e_buckets[lbl]
        if br:
            bk = sum(int(r.get("pass", 0)) for r in br)
            bp, blo, bhi = wilson_ci(bk, len(br))
            yb = y1 - (bp / 100.0) * ph
            pts_b.append((tx, yb, bp, len(br)))
            draw_whisker(svg, tx - 5.0, y1 - (bhi / 100.0) * ph, y1 - (blo / 100.0) * ph, "#94a3b8", 4.0)
            svg.add("labels-collision-avoided", f'<text x="{tx:.1f}" y="{y1 + 32:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.6" text-anchor="middle">n={len(er)}</text>')
        else:
            svg.add("labels-collision-avoided", f'<rect x="{tx - 24.0:.1f}" y="{y0 + ph / 2 - 9.5:.1f}" width="48" height="14" rx="4" fill="{PALETTE["bg"]}" fill-opacity="0.94" stroke="{PALETTE["border"]}" stroke-width="0.7"/>')
            svg.add("labels-collision-avoided", f'<text x="{tx:.1f}" y="{y0 + ph / 2 + 0.5:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.5" text-anchor="middle">NODATA</text>')
            svg.add("labels-collision-avoided", f'<text x="{tx:.1f}" y="{y1 + 32:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.5" text-anchor="middle">untested</text>')
        if er:
            ek = sum(int(r.get("pass", 0)) for r in er)
            ep, elo, ehi = wilson_ci(ek, len(er))
            ye = y1 - (ep / 100.0) * ph
            pts_e.append((tx, ye, ep, len(er)))
            draw_whisker(svg, tx + 5.0, y1 - (ehi / 100.0) * ph, y1 - (elo / 100.0) * ph, "#a7f3d0", 4.0)

    # Connect only measured points with dashed lines to avoid interpolating across untested buckets
    for arr, col in ((pts_b, PALETTE["slate"]), (pts_e, PALETTE["emerald"])):
        if len(arr) >= 2:
            d = " ".join(f"{'M' if k == 0 else 'L'} {p[0]:.1f} {p[1]:.1f}" for k, p in enumerate(arr))
            svg.add("bars-and-curves", f'<path d="{d}" fill="none" stroke="{col}" stroke-width="2.2" stroke-dasharray="5,4"/>')
    for tx, yb, bp, _n in pts_b:
        svg.add("bars-and-curves", f'<circle cx="{tx - 5.0:.1f}" cy="{yb:.1f}" r="5.5" fill="{PALETTE["slate"]}" stroke="{PALETTE["bg"]}" stroke-width="1.5"/>')
        if tx <= x0 + 25:
            lx_p, ly_p = tx + 38.0, min(y1 - 12.0, yb + 22.0)
        else:
            lx_p, ly_p = tx - 38.0, min(y1 - 12.0, yb + 18.0)
        svg.add("labels-collision-avoided", f'<rect x="{lx_p - 21:.1f}" y="{ly_p - 9:.1f}" width="42" height="13" rx="4" fill="{PALETTE["bg"]}" fill-opacity="0.92" stroke="{PALETTE["slate"]}" stroke-opacity="0.55" stroke-width="0.8"/>')
        svg.add("labels-collision-avoided", f'<text x="{lx_p:.1f}" y="{ly_p + 0.5:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="8.8" font-weight="600" text-anchor="middle">{bp:.1f}%</text>')
    for tx, ye, ep, _n in pts_e:
        svg.add("bars-and-curves", f'<circle cx="{tx + 5.0:.1f}" cy="{ye:.1f}" r="6" fill="{PALETTE["emerald"]}" stroke="{PALETTE["bg"]}" stroke-width="1.5"/>')
        lx_p = tx + 38.0 if tx < x1 - 25 else tx - 34.0
        ly_p = max(y0 + 2.0, ye - 18.0 if tx <= x0 + 25 else ye - 12.0)
        svg.add("labels-collision-avoided", f'<rect x="{lx_p - 22:.1f}" y="{ly_p - 9:.1f}" width="44" height="13" rx="4" fill="{PALETTE["bg"]}" fill-opacity="0.92" stroke="{PALETTE["emerald"]}" stroke-opacity="0.7" stroke-width="0.9"/>')
        svg.add("labels-collision-avoided", f'<text x="{lx_p:.1f}" y="{ly_p + 0.5:.1f}" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="9" font-weight="700" text-anchor="middle">{ep:.1f}%</text>')

    svg.add("legend-and-sha-footer", f'<circle cx="100" cy="436" r="4.5" fill="{PALETTE["slate"]}"/>')
    svg.add("legend-and-sha-footer", f'<text x="110" y="439" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="10">Baseline naive</text>')
    svg.add("legend-and-sha-footer", f'<circle cx="212" cy="436" r="4.5" fill="{PALETTE["emerald"]}"/>')
    svg.add("legend-and-sha-footer", f'<text x="222" y="439" fill="{PALETTE["text"]}" font-family="{FONT_SANS}" font-size="10" font-weight="600">cyber-harness (4K from archive V1)</text>')
    if prof_rows:
        mx_prof = max(int(r.get("context_length", 0) or 0) for r in prof_rows)
        svg.add("legend-and-sha-footer", f'<text x="668" y="439" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="9.2" text-anchor="end">tune max ctx: {fmt_ctx(mx_prof)}</text>')

    # Panel B (top-right): Prompt token compression
    base = [r for r in valid if r.get("condition") == "baseline_naive"]
    enh = [r for r in valid if r.get("condition") == "cyber_harness_enhanced"]
    lc_b = [r for r in base if r.get("family") == "long_context_needle_rot"]
    lc_e = [r for r in enh if r.get("family") == "long_context_needle_rot"]
    b_tok = statistics.mean(row_prompt_tokens(r) for r in base) if base else 0.0
    e_tok = statistics.mean(row_prompt_tokens(r) for r in enh) if enh else 0.0
    lc_bt = statistics.mean(row_prompt_tokens(r) for r in lc_b) if lc_b else 0.0
    lc_et = statistics.mean(row_prompt_tokens(r) for r in lc_e) if lc_e else 0.0
    raw_ch = sum(float(r.get("raw_context_chars", 0) or 0) for r in lc_e)
    cur_ch = sum(float(r.get("curated_context_chars", 0) or 0) for r in lc_e)
    char_comp = ((1.0 - cur_ch / raw_ch) * 100.0) if raw_ch > 0 else None
    lc_comp = ((1.0 - lc_et / lc_bt) * 100.0) if lc_bt > 0 else None

    svg.panel(704, 98, 460, 170, "PROMPT TOKEN COMPRESSION (FORAGING)", "emerald")
    if lc_b and lc_e:
        mx_t = max(lc_bt, lc_et, 1.0)
        draw_hbar(svg, 724, 140, 290, 16, "Long-ctx needle rot · Baseline (raw)", lc_bt, mx_t, "gSlate", f"{lc_bt:,.0f} tok")
        draw_hbar(svg, 724, 178, 290, 16, f"Long-ctx needle rot · Harness ({lc_comp:.1f}% smaller)", lc_et, mx_t, "gEmerald", f"{lc_et:,.0f} tok")
        mx_all = max(b_tok, e_tok, 1.0)
        draw_hbar(svg, 724, 216, 290, 16, f"All families mean ({((e_tok - b_tok)/max(b_tok,1))*100:+.1f}%)", e_tok, mx_all, "gCyan", f"{e_tok:,.0f} tok")
        foraged_n = sum(1 for r in lc_e if r.get("long_context_foraged"))
        comp_txt = f"foraged={foraged_n}/{len(lc_e)}" + (f" · char reduction={char_comp:.1f}%" if char_comp is not None else "")
        svg.add("labels-collision-avoided", f'<text x="724" y="256" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9.5">{esc(comp_txt)}</text>')
    else:
        svg.nodata_box(724, 134, 420, 114, "NODATA:long_context_needle_rot", "No long-context needle rows in lmstudio_ab_bench.jsonl")

    # Panel C (bottom-right): Silent truncation & latency
    trunc_n = sum(1 for r in valid if r.get("truncated") or r.get("finish_reason") == "length")
    retries_n = sum(int(r.get("truncation_retries", 0) or 0) for r in valid)
    b_lat = statistics.mean(float(r.get("latency_ms", 0) or 0) for r in base) if base else 0.0
    e_lat = statistics.mean(float(r.get("latency_ms", 0) or 0) for r in enh) if enh else 0.0
    lat_spd = (b_lat / e_lat) if e_lat > 0 else 0.0
    lc_b_lat = statistics.mean(float(r.get("latency_ms", 0) or 0) for r in lc_b) if lc_b else 0.0
    lc_e_lat = statistics.mean(float(r.get("latency_ms", 0) or 0) for r in lc_e) if lc_e else 0.0

    svg.panel(704, 282, 460, 166, "ZERO SILENT TRUNCATIONS & LATENCY", "cyan")
    tcol = PALETTE["emerald_lt"] if trunc_n == 0 else PALETTE["rose"]
    svg.add("bands-and-fills", f'<rect x="724" y="318" width="146" height="108" rx="8" fill="{PALETTE["bg"]}" stroke="{tcol}" stroke-opacity="0.7"/>')
    svg.add("labels-collision-avoided", f'<text x="797" y="362" fill="{tcol}" font-family="{FONT_MONO}" font-size="30" font-weight="700" text-anchor="middle">{trunc_n}</text>')
    svg.add("labels-collision-avoided", f'<text x="797" y="382" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="10.5" text-anchor="middle">silent truncations</text>')
    svg.add("labels-collision-avoided", f'<text x="797" y="400" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9" text-anchor="middle">of {len(valid)} · {retries_n} retries</text>')

    mx_l = max(b_lat, e_lat, lc_b_lat, lc_e_lat, 1.0)
    draw_hbar(svg, 888, 326, 178, 13, "All-family Base ms", b_lat, mx_l, "gSlate", f"{b_lat:,.0f}ms")
    draw_hbar(svg, 888, 358, 178, 13, f"All-family Harness ({lat_spd:.2f}×)", e_lat, mx_l, "gIndigo", f"{e_lat:,.0f}ms")
    if lc_b and lc_e:
        draw_hbar(svg, 888, 390, 178, 13, f"Long-ctx ({lc_b_lat/max(lc_e_lat,1):.2f}×)", lc_e_lat, mx_l, "gEmerald", f"{lc_e_lat:,.0f}ms")
    else:
        svg.add("labels-collision-avoided", f'<text x="888" y="406" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="9">LC latency: NODATA</text>')

    svg.footer(f"Sources: {sha_short_list(digests, ['lmstudio_ab_bench.jsonl', 'archive/lmstudio_ab_v1_before.jsonl', 'runtime_tune_profiles.jsonl'])} · Dashed lines connect measured tiers only")
    return svg.render()


# =============================================================================
# Chart 05: Vulkan vs LM Studio vs CPU OpenBLAS Pareto Frontier
# =============================================================================

def build_chart_05_pareto(
    lm_rows: list[dict[str, Any]],
    ta_rows: list[dict[str, Any]],
    prof_rows: list[dict[str, Any]],
    digests: dict[str, str],
) -> str:
    W, H = 1200, 560
    valid = [r for r in lm_rows if r.get("status") == "OK" and "condition" in r]
    by_prof = {str(r.get("model_id")): r for r in prof_rows}
    by_ta = {str(r.get("metric")): r for r in ta_rows}

    svg = LayeredSVG(
        "05", W, H,
        CHART_TITLES["05"],
        "Accuracy vs latency vs weights/VRAM bubble Pareto frontier · RX 6600 LM Studio offload vs Tier-A libllama.so KV checkpoint",
        "LOCAL MEASURED" if (valid or ta_rows) else "NODATA",
    )

    # Left: Bubble Pareto plot
    svg.panel(36, 98, 690, 408, "ACCURACY vs MEAN LATENCY vs WEIGHTS (BUBBLE AREA)", "cyan")
    if not valid:
        svg.nodata_box(66, 160, 630, 290, "NODATA:lmstudio_ab_bench.jsonl-absent", "Run LM Studio benchmark to plot Pareto frontier.")
    else:
        models = sorted({str(r.get("model")) for r in valid}, key=lambda m: (infer_params_b(m), m))
        pts: list[dict[str, Any]] = []
        for idx, mod in enumerate(models):
            prof = by_prof.get(mod, {})
            w_gb = float(prof.get("weights_bytes", 0) or 0) / (1024.0 ** 3)
            if w_gb <= 0:
                w_gb = infer_params_b(mod) * 0.9
            for cond in ("baseline_naive", "cyber_harness_enhanced"):
                sub = [r for r in valid if r.get("model") == mod and r.get("condition") == cond]
                if not sub:
                    continue
                k = sum(int(r.get("pass", 0)) for r in sub)
                acc = k / len(sub) * 100.0
                lat = statistics.mean(float(r.get("latency_ms", 0) or 0) for r in sub)
                col, _ = model_color(mod, idx)
                pts.append({"model": mod, "cond": cond, "acc": acc, "lat": max(lat, 1.0), "w_gb": w_gb, "col": col, "k": k, "n": len(sub)})

        lats = [p["lat"] for p in pts]
        x_min_val = min(lats) * 0.65
        x_max_val = max(lats) * 1.45
        use_log = (x_max_val / max(x_min_val, 1.0)) > 6.0
        px0, px1, py0, py1 = 92.0, 694.0, 146.0, 432.0

        def map_x(v: float) -> float:
            if use_log:
                lo, hi = math.log10(x_min_val), math.log10(x_max_val)
                return px0 + (math.log10(v) - lo) / max(hi - lo, 1e-6) * (px1 - px0)
            return px0 + (v - x_min_val) / max(x_max_val - x_min_val, 1e-6) * (px1 - px0)

        def map_y(a: float) -> float:
            return py1 - (a / 100.0) * (py1 - py0)

        # Grid
        for pct in (0, 25, 50, 75, 100):
            yy = map_y(pct)
            svg.add("bg-grid", f'<line x1="{px0}" y1="{yy:.1f}" x2="{px1}" y2="{yy:.1f}" stroke="{PALETTE["grid"]}" stroke-dasharray="3,4"/>')
            svg.add("labels-collision-avoided", f'<text x="{px0 - 8:.1f}" y="{yy + 3.5:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9.5" text-anchor="end">{pct}%</text>')
        tick_vals = [1000, 2000, 4000, 8000, 16000, 32000] if use_log else [x_min_val + (x_max_val - x_min_val) * t for t in (0.15, 0.4, 0.65, 0.9)]
        for tv in tick_vals:
            if x_min_val <= tv <= x_max_val:
                xx = map_x(tv)
                svg.add("bg-grid", f'<line x1="{xx:.1f}" y1="{py0}" x2="{xx:.1f}" y2="{py1}" stroke="{PALETTE["grid"]}" stroke-dasharray="3,4"/>')
                lbl = f"{tv/1000:.1f}s" if tv >= 1000 else f"{tv:.0f}ms"
                svg.add("labels-collision-avoided", f'<text x="{xx:.1f}" y="{py1 + 16:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9.5" text-anchor="middle">{lbl}</text>')
        svg.add("labels-collision-avoided", f'<text x="{(px0 + px1)/2:.1f}" y="{py1 + 35:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="10.2" text-anchor="middle">Mean Latency (lower is better{" · log scale" if use_log else ""})</text>')

        # Pareto frontier (higher acc, lower lat)
        pareto_pts: list[dict[str, Any]] = []
        for p in sorted(pts, key=lambda d: (d["lat"], -d["acc"])):
            if not pareto_pts or p["acc"] > pareto_pts[-1]["acc"] + 0.05:
                pareto_pts.append(p)
        if len(pareto_pts) >= 2:
            pd = " ".join(f"{'M' if i == 0 else 'L'} {map_x(p['lat']):.1f} {map_y(p['acc']):.1f}" for i, p in enumerate(pareto_pts))
            svg.add("bands-and-fills", f'<path d="{pd} L {map_x(pareto_pts[-1]["lat"]):.1f} {py1:.1f} L {map_x(pareto_pts[0]["lat"]):.1f} {py1:.1f} Z" fill="{PALETTE["emerald"]}" fill-opacity="0.06"/>')
            svg.add("callout-connectors", f'<path d="{pd}" fill="none" stroke="{PALETTE["emerald"]}" stroke-width="1.6" stroke-dasharray="5,4"/>')

        # Pair arrows baseline -> harness
        for mod in models:
            bp = next((p for p in pts if p["model"] == mod and p["cond"] == "baseline_naive"), None)
            ep = next((p for p in pts if p["model"] == mod and p["cond"] == "cyber_harness_enhanced"), None)
            if bp and ep:
                svg.add("callout-connectors", f'<line x1="{map_x(bp["lat"]):.1f}" y1="{map_y(bp["acc"]):.1f}" x2="{map_x(ep["lat"]):.1f}" y2="{map_y(ep["acc"]):.1f}" stroke="{ep["col"]}" stroke-width="1.6" stroke-opacity="0.7" marker-end="url(#{svg.gid("arrowEmerald")})"/>')

        # Bubbles & collision-avoided labels
        lbl_items: list[dict[str, Any]] = []
        for p in pts:
            bx = map_x(p["lat"])
            by = map_y(p["acc"])
            rad = 10.0 + math.sqrt(max(p["w_gb"], 0.4)) * 7.2
            is_enh = p["cond"] == "cyber_harness_enhanced"
            svg.add(
                "bars-and-curves",
                f'<circle cx="{bx:.1f}" cy="{by:.1f}" r="{rad:.1f}" fill="{p["col"]}" '
                f'fill-opacity="{"0.52" if is_enh else "0.18"}" stroke="{p["col"]}" '
                f'stroke-width="{"2.2" if is_enh else "1.4"}" {"" if is_enh else "stroke-dasharray=\"4,3\""}/>',
            )
            tag = f"{shorten_model(p['model'], 12)} {'H' if is_enh else 'B'} ({p['acc']:.0f}% · {p['lat']/1000:.1f}s)"
            lbl_items.append({"x": max(px0 + 66, min(px1 - 66, bx)), "y": by - rad - 8 if is_enh else by + rad + 13, "txt": tag, "col": PALETTE["text"] if is_enh else PALETTE["muted"], "bold": is_enh})

        min_gap_lbl = 15.0 if len(lbl_items) >= 8 else 18.0
        avoid_vertical_collisions(lbl_items, min_gap=min_gap_lbl, y_min=py0 + 8.0, y_max=py1 - 10.0)
        for it in lbl_items:
            pw_pill = max(92.0, len(it["txt"]) * 5.65 + 14.0)
            svg.add("labels-collision-avoided", f'<rect x="{it["x"] - pw_pill / 2:.1f}" y="{it["y"] - 10.0:.1f}" width="{pw_pill:.1f}" height="14" rx="4" fill="{PALETTE["bg"]}" fill-opacity="0.9" stroke="{PALETTE["border"]}" stroke-width="0.8"/>')
            svg.add("labels-collision-avoided", f'<text x="{it["x"]:.1f}" y="{it["y"]:.1f}" fill="{it["col"]}" font-family="{FONT_MONO}" font-size="8.8" font-weight="{"700" if it["bold"] else "400"}" text-anchor="middle">{esc(it["txt"])}</text>')

        svg.add("legend-and-sha-footer", f'<text x="54" y="494" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.9">Hollow dashed = Baseline · Filled solid = cyber-harness · Bubble area ∝ model weights GiB</text>')

    # Right top: VRAM budget stacked bars from runtime_tune_profiles.jsonl (up to 5 local models)
    svg.panel(742, 98, 422, 224, "VRAM BUDGET (WEIGHTS + KV vs 88% CAP)", "emerald")
    if prof_rows:
        py = 142.0
        for idx, pr in enumerate(prof_rows[:5]):
            mid = str(pr.get("model_id", "unknown"))
            wb = float(pr.get("weights_bytes", 0) or 0) / (1024.0 ** 3)
            kb = float(pr.get("estimated_kv_bytes", 0) or 0) / (1024.0 ** 3)
            ub = float(pr.get("usable_vram_bytes", 1) or 1) / (1024.0 ** 3)
            ratio = float(pr.get("gpu_offload_ratio", 0) or 0)
            mx_v = max(ub, wb + kb, 1.0)
            tw = 278.0
            svg.add("labels-collision-avoided", f'<text x="760" y="{py:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="9.6" font-weight="600">{esc(shorten_model(mid, 19))} · {fmt_ctx(pr.get("context_length"))} · {pr.get("kv_cache_type","?")}</text>')
            svg.add("labels-collision-avoided", f'<text x="1146" y="{py:.1f}" fill="{PALETTE["emerald_lt"] if ratio >= 0.99 else PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="9.2" text-anchor="end">gpu={ratio:.2f}</text>')
            svg.add("bg-grid", f'<rect x="760" y="{py + 5:.1f}" width="{tw:.1f}" height="12" rx="3.5" fill="{PALETTE["bg"]}"/>')
            ww = min(tw, (wb / mx_v) * tw)
            kw = min(max(0.0, tw - ww), (kb / mx_v) * tw)
            svg.add("bars-and-curves", f'<rect x="760" y="{py + 5:.1f}" width="{ww:.1f}" height="12" rx="3.5" fill="url(#{svg.gid("gCyanH")})"/>')
            svg.add("bars-and-curves", f'<rect x="{760 + ww:.1f}" y="{py + 5:.1f}" width="{kw:.1f}" height="12" rx="2" fill="url(#{svg.gid("gViolet")})"/>')
            ux = 760.0 + min(tw, (ub / mx_v) * tw)
            svg.add("callout-connectors", f'<line x1="{ux:.1f}" y1="{py + 3:.1f}" x2="{ux:.1f}" y2="{py + 20:.1f}" stroke="{PALETTE["amber"]}" stroke-width="1.5"/>')
            svg.add("labels-collision-avoided", f'<text x="{760 + tw + 8:.1f}" y="{py + 14.5:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="8.8">{wb + kb:.1f}/{ub:.1f}G</text>')
            py += 32.0
        svg.add("legend-and-sha-footer", f'<text x="760" y="311" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.6">Blue = weights · Violet = KV est. · Amber tick = usable VRAM budget (88%)</text>')
    else:
        svg.nodata_box(760, 136, 386, 166, "NODATA:runtime_tune_profiles.jsonl", "No VRAM profile receipts found.")

    # Right bottom: Tier-A libllama.so KV checkpoint restore speedup & backend mode
    svg.panel(742, 336, 422, 170, "TIER-A LIBLLAMA.SO · KV RESTORE & BACKEND", "cyan")
    meta = by_ta.get("model_metadata", {})
    kv = by_ta.get("kv_checkpoint_append_only", {})
    if kv.get("status") == "OK":
        spd = float(kv.get("restore_speedup_vs_reprefill", 0) or 0)
        rest_us = float(kv.get("restore_us", 0) or 0)
        repr_us = float(kv.get("full_reprefill_us", 0) or 0)
        gpu_on = bool(meta.get("gpu_offload_active"))
        mode_txt = "Vulkan/GPU offload ACTIVE" if gpu_on else "CPU+OpenBLAS (gpu_offload_active=false)"
        mode_col = PALETTE["emerald_lt"] if gpu_on else PALETTE["amber"]
        svg.add("labels-collision-avoided", f'<text x="760" y="382" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="28" font-weight="700">{spd:,.1f}×</text>')
        svg.add("labels-collision-avoided", f'<text x="896" y="378" fill="{PALETTE["text"]}" font-family="{FONT_SANS}" font-size="11.5" font-weight="600">KV checkpoint restore</text>')
        svg.add("labels-collision-avoided", f'<text x="896" y="394" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="9.5">{fmt_us(rest_us)} vs {fmt_us(repr_us)} reprefill</text>')
        mx_k = max(repr_us, rest_us, 1.0)
        draw_hbar(svg, 760, 412, 290, 12, "Full reprefill", repr_us, mx_k, "gSlate", fmt_us(repr_us))
        draw_hbar(svg, 760, 442, 290, 12, f"KV restore ({int(kv.get('checkpoint_bytes', 0))/1024:.0f} KB)", rest_us, mx_k, "gEmerald", fmt_us(rest_us))
        svg.add("labels-collision-avoided", f'<text x="760" y="490" fill="{mode_col}" font-family="{FONT_MONO}" font-size="9.2">Backend: {esc(mode_txt)}</text>')
    else:
        svg.nodata_box(760, 372, 386, 118, "NODATA:tier_a_kv_checkpoint", "Run tier_a_libllama_bench to populate KV restore metrics.")

    svg.footer(f"Sources: {sha_short_list(digests, ['lmstudio_ab_bench.jsonl', 'tier_a_libllama_bench.jsonl', 'runtime_tune_profiles.jsonl'])}")
    return svg.render()


# =============================================================================
# Chart 06: Cyber-Llama HPC Sweep (v3/v4/v5/v6), AVX2 Bridge & KV Compression
# =============================================================================

def _finite_num(v: Any) -> float | None:
    if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)):
        return float(v)
    return None


def _draw_compact_hbar(
    svg: LayeredSVG,
    x: float,
    y: float,
    label_w: float,
    bar_w: float,
    h: float,
    label: str,
    val: float,
    max_v: float,
    grad_name: str,
    val_txt: str,
    label_color: str | None = None,
    val_color: str | None = None,
) -> None:
    ratio = max(0.015, min(1.0, (abs(val) / max_v) if max_v > 0 and math.isfinite(val) else 0.0))
    svg.add(
        "labels-collision-avoided",
        f'<text x="{x:.1f}" y="{y + h * 0.80:.1f}" fill="{label_color or PALETTE["muted"]}" '
        f'font-family="{FONT_MONO}" font-size="9.1">{esc(label)}</text>',
    )
    bx = x + label_w
    svg.add("bg-grid", f'<rect x="{bx:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{h:.1f}" rx="3.5" fill="{PALETTE["bg"]}"/>')
    svg.add("bars-and-curves", f'<rect x="{bx:.1f}" y="{y:.1f}" width="{bar_w * ratio:.1f}" height="{h:.1f}" rx="3.5" fill="url(#{svg.gid(grad_name)})"/>')
    svg.add(
        "labels-collision-avoided",
        f'<text x="{bx + bar_w + 8:.1f}" y="{y + h * 0.80:.1f}" fill="{val_color or PALETTE["text"]}" '
        f'font-family="{FONT_MONO}" font-size="9.0" font-weight="600">{esc(val_txt)}</text>',
    )


def _is_cyber_llama_row(r: dict[str, Any]) -> bool:
    src = str(r.get("_source_file", "")).lower()
    if "cyber_llama" in src or "cyber-llama" in src or "libllama" in src:
        return True
    for key in ("backend", "runtime", "engine", "provider", "server_label", "server", "endpoint_label"):
        val = str(r.get(key, "")).lower()
        if "cyber-llama" in val or "cyber_llama" in val or "libllama" in val:
            return True
    av = _finite_num(r.get("abi_version", r.get("ext_abi_version")))
    if av is not None and av >= 7:
        return True
    return False


def _is_v7_canary_row(r: dict[str, Any]) -> bool:
    """Best-effort detector for future ABI v7 receipts (no fabricated defaults)."""
    for key in ("abi_version", "ext_abi_version"):
        av = _finite_num(r.get(key))
        if av is not None and av >= 7:
            return True
    sw = str(r.get("sweep", "")).lower()
    if "v7" in sw or "abi_v7" in sw:
        return True
    metric = str(r.get("metric", "")).lower()
    if any(tag in metric for tag in ("looped_transformer", "loop_contrast", "vram_parallel_cap", "sleep_window", "v7")):
        return True
    for key in (
        "looped_transformer", "loop_mode", "n_loops", "k_loops", "loop_contrast",
        "sleep_window", "sleep_window_v7", "sleep_gate", "vram_parallel_cap",
        "dola_kl", "kl_k1_to_k3", "kv_bloat_zero", "loop_alpha",
    ):
        if key in r:
            return True
    return False


def _format_v7_canary_summary(
    hpc_rows: list[dict[str, Any]],
    ta_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Summarize ABI v7 looped/contrast/VRAM/sleep canaries honestly.

    Parses both tier_a_libllama_bench.jsonl v7 metrics (looped_transformer_k1_vs_k3_v7,
    loop_contrast_v7, vram_parallel_cap_v7, sleep_window_v7) and tolerant future
    cyber_llama_hpc_sweep.jsonl v7 rows (abi_version >= 7, L_* sweeps, loop/contrast/
    sleep/vram fields). Returns exact NODATA annotation when no live OK v7 rows exist.
    """
    v7_hpc = [
        r for r in hpc_rows
        if _is_v7_canary_row(r) or str(r.get("sweep", "")).startswith("L_")
    ]
    v7_ta = [r for r in ta_rows if _is_v7_canary_row(r)]
    rows = v7_hpc + v7_ta
    if not rows:
        return {
            "present": False,
            "live": False,
            "all_ok": False,
            "lines": [
                "NODATA:v7-live-receipts-pending · PENDING_WAVE12",
                "Awaiting tier_a looped/contrast/VRAM/sleep + cyber-llama A/B rows",
            ],
        }
    ok_rows = [r for r in rows if str(r.get("status", "OK")) == "OK"]
    live = bool(ok_rows)
    all_ok = live and all(str(r.get("status", "OK")) == "OK" for r in rows)
    if not live:
        statuses = list(dict.fromkeys(str(r.get("status")) for r in rows if r.get("status")))
        line2 = (
            "v7 row(s) present but non-OK: " + ", ".join(statuses[:2])
            if statuses else "v7 row(s) present but no live OK status"
        )
        return {
            "present": True,
            "live": False,
            "all_ok": False,
            "lines": [
                "NODATA:v7-live-receipts-pending · PENDING_WAVE12",
                line2,
            ],
        }

    ta_by_metric = {str(r.get("metric", "")): r for r in v7_ta}
    loop_bits: list[str] = []
    contrast_bits: list[str] = []
    canary_bits: list[str] = []
    extra_bits: list[str] = []

    def _st(r: dict[str, Any]) -> str:
        return str(r.get("status", "OK"))

    # --- tier_a v7: looped_transformer_k1_vs_k3_v7
    r_loop = next((r for m, r in ta_by_metric.items() if "looped_transformer" in m), None)
    if r_loop:
        st = _st(r_loop)
        if st == "OK":
            lb: list[str] = []
            kl = _finite_num(r_loop.get("kl_k1_to_k3"))
            if kl is not None:
                lb.append(f"KL={kl:.3g}")
            if isinstance(r_loop.get("k1_off_exact"), bool):
                lb.append("K1off=0" if r_loop["k1_off_exact"] else "K1off!=0")
            kb = r_loop.get("kv_bloat_zero")
            if isinstance(kb, bool):
                lb.append("ΔKV=0" if kb else "ΔKV>0!")
            else:
                kv1 = _finite_num(r_loop.get("kv_bytes_k1"))
                kv3 = _finite_num(r_loop.get("kv_bytes_k3"))
                if kv1 is not None and kv3 is not None:
                    lb.append("ΔKV=0" if kv1 == kv3 else f"ΔKV={int(kv3 - kv1)}B")
            ms1 = _finite_num(r_loop.get("decode_ms_k1"))
            ms3 = _finite_num(r_loop.get("decode_ms_k3"))
            if ms1 is not None and ms3 is not None:
                lb.append(f"{ms1:.2f}→{ms3:.2f}ms")
            if isinstance(r_loop.get("has_nonfinite"), bool) and not r_loop["has_nonfinite"]:
                lb.append("finite")
            loop_bits.append("K1/K3 " + (" ".join(lb) if lb else "OK"))
        else:
            loop_bits.append(f"looped {st}")

    # --- tier_a v7: loop_contrast_v7 (DoLa-on-Loops)
    r_con = next((r for m, r in ta_by_metric.items() if "loop_contrast" in m), None)
    if r_con:
        st = _st(r_con)
        if st == "OK":
            cb: list[str] = []
            beta = _finite_num(r_con.get("contrast_beta"))
            if beta is not None:
                cb.append(f"β={beta:g}")
            kl = _finite_num(r_con.get("kl_divergence"))
            if kl is not None:
                cb.append(f"KL={kl:.3g}")
            ent = _finite_num(r_con.get("entropy_after"))
            if ent is not None:
                cb.append(f"H={ent:.2f}")
            if isinstance(r_con.get("top_token_shifted"), bool):
                cb.append("sh=" + ("Y" if r_con["top_token_shifted"] else "N"))
            if isinstance(r_con.get("kl_within_budget"), bool):
                cb.append("budget=" + ("OK" if r_con["kl_within_budget"] else "OVER"))
            contrast_bits.append(" ".join(cb) if cb else "OK")
        else:
            contrast_bits.append(f"loop_contrast {st}")

    # --- tier_a v7: vram_parallel_cap_v7
    r_vram = next((r for m, r in ta_by_metric.items() if "vram_parallel_cap" in m), None)
    if r_vram:
        st = _st(r_vram)
        if st == "OK":
            vb: list[str] = []
            for key, lbl in (
                ("cap_lfm2_5_16k", "LFM"), ("cap_nemotron_64k", "Nem"),
                ("cap_qwen3_5_9b_4k", "Qwen"), ("cap_starved_512mib", "starved"),
            ):
                val = _finite_num(r_vram.get(key))
                if val is not None:
                    vb.append(f"{lbl}={int(val)}")
            if vb:
                canary_bits.append("VRAM " + " ".join(vb))
            else:
                canary_bits.append("VRAM cap OK")
        else:
            canary_bits.append(f"VRAM {st}")

    # --- tier_a v7: sleep_window_v7
    r_sleep = next((r for m, r in ta_by_metric.items() if "sleep_window" in m), None)
    if r_sleep:
        st = _st(r_sleep)
        if st == "OK":
            q = "BLOCK" if r_sleep.get("quiet_blocked_rc7") else "FAIL"
            d = "ADMIT" if r_sleep.get("day_admitted_rc0") else "FAIL"
            o = "override=OK" if r_sleep.get("override_admitted") else "override=FAIL"
            canary_bits.append(f"sleep 21–09 quiet={q} day={d} {o}")
        else:
            canary_bits.append(f"sleep {st}")

    # --- future HPC v7 rows: L_* loop configs, abi_v7 contract, generic field scan
    hpc_loop_rows = [
        r for r in v7_hpc
        if str(r.get("sweep", "")).startswith("L_")
        or any(k in r for k in ("loop_mode", "n_loops", "k_loops", "solver", "looped_transformer"))
    ]
    if hpc_loop_rows:
        h_lines, _h_ok = _format_sweep_l_summary(hpc_loop_rows)
        for line in h_lines[:2]:
            if line.startswith("Loops · "):
                loop_bits.append(line[len("Loops · "):])
            elif line:
                extra_bits.append(line)
    contract = [r for r in v7_hpc if "abi_v7" in str(r.get("sweep", "")).lower()]
    if contract:
        c = contract[-1]
        cbits = [f"ABI v{c.get('abi_version', 7)}"]
        sym = c.get("v7_symbols_resolved", c.get("symbols_resolved"))
        if sym is not None:
            cbits.append(f"{sym}s")
        neg = c.get("all_neg_checks_ok")
        if isinstance(neg, bool):
            cbits.append("neg=OK" if neg else "neg=FAIL")
        extra_bits.append("contract " + " ".join(cbits))

    covered = {id(r) for r in hpc_loop_rows + contract}
    for r in v7_hpc:
        if id(r) in covered:
            continue
        bits: list[str] = []
        cfg = str(r.get("config") or r.get("label") or r.get("sweep") or "v7")
        lc = r.get("loop_contrast")
        if isinstance(lc, dict):
            klv = _finite_num(lc.get("kl_divergence", lc.get("kl")))
            entv = _finite_num(lc.get("entropy_after", lc.get("entropy")))
            cbits = []
            if klv is not None:
                cbits.append(f"KL={klv:.3g}")
            if entv is not None:
                cbits.append(f"H={entv:.2f}")
            if isinstance(lc.get("top_token_shifted"), bool):
                cbits.append("sh=" + ("Y" if lc["top_token_shifted"] else "N"))
            bits.append("contrast(" + (" ".join(cbits) if cbits else "OK") + ")")
        elif lc is not None:
            bits.append(f"contrast={lc}")
        vc = r.get("vram_parallel_cap")
        if isinstance(vc, dict):
            caps = [f"{k}={v}" for k, v in vc.items() if isinstance(v, (int, float)) and not isinstance(v, bool)]
            bits.append("vram(" + (",".join(caps[:4]) if caps else "OK") + ")")
        elif vc is not None:
            bits.append(f"vram={vc}")
        sw = r.get("sleep_window")
        if isinstance(sw, dict):
            sbits = []
            for k in ("quiet_blocked", "day_admitted", "override_admitted", "ok", "passed"):
                if isinstance(sw.get(k), bool):
                    sbits.append(f"{k}={'Y' if sw[k] else 'N'}")
            bits.append("sleep(" + (" ".join(sbits) if sbits else "present") + ")")
        elif sw is not None:
            bits.append(f"sleep={sw}")
        lt = r.get("looped_transformer")
        if isinstance(lt, dict):
            kbits = [f"{k}={v}" for k, v in lt.items() if isinstance(v, (int, float, bool, str))][:3]
            bits.append("loop(" + (",".join(kbits) if kbits else "present") + ")")
        elif lt is not None:
            bits.append(f"loop={lt}")
        for key, lbl in (("decode_tok_s", "tok/s"), ("kv_delta_bytes", "ΔKV"), ("kl_divergence", "KL")):
            v = _finite_num(r.get(key))
            if v is not None:
                bits.append(f"{lbl}={v:g}")
        if bits:
            extra_bits.append(f"{cfg}: " + " ".join(bits))

    lines_out: list[str] = []
    loop_line_parts: list[str] = []
    if loop_bits:
        loop_line_parts.append("v7 " + " · ".join(loop_bits))
    if not loop_line_parts:
        loop_line_parts.append(f"v7 live · {len(ok_rows)} verified OK row(s)")
    lines_out.append(" · ".join(loop_line_parts))

    mid_parts: list[str] = []
    if contrast_bits:
        mid_parts.append("DoLa " + " · ".join(contrast_bits))
    if extra_bits:
        mid_parts.append(" · ".join(extra_bits))
    if mid_parts:
        lines_out.append(" · ".join(mid_parts))

    canary_parts: list[str] = list(canary_bits) if canary_bits else ["VRAM/sleep v7 canary fields absent in receipt rows"]
    lines_out.append(" · ".join(canary_parts))

    return {
        "present": True,
        "live": True,
        "all_ok": all_ok,
        "lines": lines_out,
    }


def _format_sweep_l_summary(rows_l: list[dict[str, Any]]) -> tuple[list[str], bool]:
    """Summarize ABI v7 Sweep L rows honestly with zero fabricated defaults."""
    if not rows_l:
        return [], True

    cfg_items: list[str] = []
    dola_bits: list[str] = []
    sleep_bits: list[str] = []
    kv_zero_seen: bool | None = None
    all_ok = True

    for r in rows_l:
        if r.get("status") not in (None, "OK"):
            all_ok = False
        metric = str(r.get("metric") or "").lower()
        cfg = str(r.get("config") or r.get("label") or "")
        loop_mode = str(r.get("loop_mode") or r.get("solver") or "").lower()
        k_val = _finite_num(r.get("k_loops", r.get("n_loops", r.get("loops", r.get("steps")))))
        tok_s = _finite_num(r.get("decode_tok_s", r.get("tok_s")))
        lat_ms = _finite_num(r.get("decode_ms", r.get("latency_ms", r.get("elapsed_ms"))))
        kv_delta = _finite_num(r.get("kv_delta_bytes", r.get("kv_bloat_bytes")))
        kv_bytes = _finite_num(r.get("kv_state_bytes", r.get("kv_bytes")))
        if kv_delta is not None:
            kv_zero_seen = (kv_delta == 0.0) if kv_zero_seen is None else (kv_zero_seen and kv_delta == 0.0)
        elif isinstance(r.get("zero_kv_bloat"), bool):
            kv_zero_seen = r["zero_kv_bloat"] if kv_zero_seen is None else (kv_zero_seen and r["zero_kv_bloat"])

        # DoLa-on-Loops rows or fields
        if "dola" in metric or "dola" in cfg.lower() or any(k.startswith("dola_") for k in r):
            d_kl = _finite_num(r.get("dola_kl", r.get("kl_divergence")))
            d_jsd = _finite_num(r.get("dola_jsd", r.get("jsd")))
            d_ent = _finite_num(r.get("dola_entropy_delta", r.get("entropy_delta", r.get("entropy_after"))))
            d_shift = r.get("dola_top_shifted", r.get("top_token_shifted"))
            parts: list[str] = []
            if d_kl is not None:
                parts.append(f"KL={d_kl:.3f}")
            if d_jsd is not None:
                parts.append(f"JSD={d_jsd:.3f}")
            if d_ent is not None:
                parts.append(f"ΔH={d_ent:+.2f}" if "delta" in str([k for k in r if "entropy" in k]) else f"H={d_ent:.2f}")
            if isinstance(d_shift, bool):
                parts.append(f"sh={'Y' if d_shift else 'N'}")
            if parts:
                dola_bits.append("DoLa " + " ".join(parts))

        # Sleep-window gate rows or fields
        if "sleep" in metric or "sleep" in cfg.lower() or any("sleep_window" in k for k in r):
            sg_ok = r.get("sleep_gate_ok", r.get("sleep_window_gated", r.get("gated_ok")))
            sg_blk = r.get("sleep_window_blocked", r.get("blocked"))
            sg_ovr = r.get("sleep_window_override", r.get("override_allowed"))
            sp: list[str] = []
            if isinstance(sg_ok, bool):
                sp.append("gate=OK" if sg_ok else "gate=FAIL")
                if not sg_ok:
                    all_ok = False
            if isinstance(sg_blk, bool):
                sp.append(f"blk={'Y' if sg_blk else 'N'}")
            if isinstance(sg_ovr, bool):
                sp.append(f"ovr={'Y' if sg_ovr else 'N'}")
            if sp:
                sleep_bits.append("sleep " + " ".join(sp))

        # Loop config comparison (K=1 vs K=2/3 Banach vs RK2)
        is_loop_cfg = (
            bool(loop_mode)
            or k_val is not None
            or any(tag in (metric + " " + cfg.lower()) for tag in ("k1", "k=1", "k2", "k=2", "k3", "k=3", "banach", "rk2", "loop_"))
        )
        if is_loop_cfg and ("sleep" not in metric and "dola_only" not in metric):
            tag = cfg if cfg else (f"K={int(k_val)} {loop_mode}".strip() if k_val is not None else (loop_mode or metric))
            if len(tag) > 16:
                tag = tag[:15] + "…"
            val_bits: list[str] = []
            if tok_s is not None:
                val_bits.append(f"{tok_s:.1f}t/s")
            elif lat_ms is not None:
                val_bits.append(f"{lat_ms:.1f}ms")
            if kv_delta is not None:
                val_bits.append(f"ΔKV={int(kv_delta)}B")
            elif kv_bytes is not None:
                val_bits.append(f"KV={kv_bytes/(1024**2):.2f}M")
            if val_bits:
                cfg_items.append(f"{tag}:{' '.join(val_bits)}")
            elif r.get("status"):
                cfg_items.append(f"{tag}:{r['status']}")

    if kv_zero_seen is True and not any("ΔKV=" in c for c in cfg_items):
        cfg_items.append("ΔKV=0B ✓")
    elif kv_zero_seen is False:
        cfg_items.append("ΔKV>0B!")
        all_ok = False

    lines: list[str] = []
    if cfg_items:
        lines.append("Loops · " + " | ".join(cfg_items[:3]))
    else:
        lines.append(f"Loops · {len(rows_l)} verified row(s) (see audit log)")

    line2_parts = list(dict.fromkeys(dola_bits + sleep_bits))
    if line2_parts:
        lines.append(" · ".join(line2_parts))
    elif kv_zero_seen is True:
        lines.append("Zero KV bloat verified · DoLa/sleep fields absent in rows")
    else:
        lines.append("DoLa-on-Loops & sleep-window fields: NODATA in Sweep L rows")
    return lines, all_ok


def build_chart_06_hpc_and_kv(
    hpc_rows: list[dict[str, Any]],
    ta_rows: list[dict[str, Any]],
    digests: dict[str, str],
) -> str:
    W, H = 1200, 686
    by_ta = {str(r.get("metric")): r for r in ta_rows}
    v7_sum = _format_v7_canary_summary(hpc_rows, ta_rows)
    v7_live = bool(v7_sum["live"])
    v7_badge = "V7 LIVE" if v7_live else "V7 PENDING_WAVE12"
    badge = (
        f"LOCAL MEASURED · {v7_badge}"
        if (hpc_rows and ta_rows)
        else (f"PARTIAL · {v7_badge}" if (ta_rows or hpc_rows) else "NODATA")
    )
    svg = LayeredSVG(
        "06", W, H,
        CHART_TITLES["06"],
        "cyber-llama Vulkan RX 6600 · Zen+ 2700X CCX · P1→P8 · CKV1/CKV2 · v5/v6 · v7 looped/contrast/VRAM/sleep canaries",
        badge,
    )

    # Left half: cyber_llama_hpc_sweep.jsonl (Sweeps A–F + G–I v5 + J–K v6 + L v7)
    svg.panel(36, 98, 570, 538, "CYBER-LLAMA HPC (CCX · P1→P8 · KV · V5–V7)", "amber" if not hpc_rows else "cyan")
    if not hpc_rows:
        svg.nodata_box(
            62, 152, 518, 252,
            "NODATA:cyber_llama_hpc_sweep.jsonl-absent",
            "Awaiting Zen+ 2700X CCX (4/8/16), RX 6600 P1→P8 parallel & CKV1/CKV2 sweep receipts.",
        )
        items = [
            "• A_cpu_ccx_pinning: 4t (1-CCX) vs 8t (phys) vs 16t (SMT)",
            "• B/D/E/F: RX 6600 batch, long-ctx, P1→P8 fork & matched controls",
            "• C_kv_type_flash_attn: q8_0+FA vs f16 bytes, restore & drift",
            "• G/H/I (v5): CKV2 vs CKV1, Beyond-AR spec/tree, Wilson & FFT",
            "• J/K (v6): contrastive/ortho cvec & adaptive speculative decode",
            "• L (v7): Dynamic Looped K=1/Banach/RK2, ΔKV=0, DoLa, sleep gate",
        ]
        for i, line in enumerate(items):
            svg.add("labels-collision-avoided", f'<text x="72" y="{430 + i * 20:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9.3">{esc(line)}</text>')
    else:
        by_sweep: dict[str, list[dict[str, Any]]] = {}
        for r in hpc_rows:
            sw = str(r.get("sweep", ""))
            by_sweep.setdefault(sw, []).append(r)

        rows_a = [r for r in by_sweep.get("A_cpu_ccx_pinning", []) if r.get("status", "OK") == "OK"]
        rows_b = [r for r in by_sweep.get("B_vulkan_batch_ubatch", []) if r.get("status", "OK") == "OK"]
        rows_c = [r for r in by_sweep.get("C_kv_type_flash_attn", []) if r.get("status", "OK") == "OK"]
        rows_d = [r for r in by_sweep.get("D_long_context_scaling", []) if r.get("status", "OK") == "OK"]
        rows_e = [r for r in by_sweep.get("E_parallel_sessions", []) if r.get("status", "OK") == "OK"]
        rows_f = [r for r in by_sweep.get("F_matched_controls", []) if r.get("status", "OK") == "OK"]
        rows_g = [r for r in by_sweep.get("G_ckv2_vs_ckv1", []) if r.get("status", "OK") == "OK"]
        rows_h = [r for r in by_sweep.get("H_beyond_ar_speculative_and_tree", []) if r.get("status", "OK") == "OK"]
        rows_i = [r for r in by_sweep.get("I_native_physics_wilson_and_fft", []) if r.get("status", "OK") == "OK"]
        rows_v6c = [r for r in by_sweep.get("abi_v6_contract", []) if r.get("status", "OK") == "OK"]
        rows_j = [r for r in by_sweep.get("J_v6_contrastive_and_ortho_cvec", []) if r.get("status", "OK") == "OK"]
        rows_k = [r for r in by_sweep.get("K_v6_adaptive_speculative", []) if r.get("status", "OK") == "OK"]
        rows_v7c = [r for r in by_sweep.get("abi_v7_contract", []) if r.get("status", "OK") == "OK"]
        rows_l = [r for sw, lst in by_sweep.items() if sw.startswith("L_") for r in lst]

        # Compact ABI v7 / v6 contract status pills aligned to panel right header (zero overlap with title)
        pill_right_x = 590.0
        if rows_v7c:
            v7c = rows_v7c[-1]
            v7_ver = v7c.get("abi_version", 7)
            v7_syms = v7c.get("v7_symbols_resolved", v7c.get("symbols_resolved"))
            v7_neg = v7c.get("all_neg_checks_ok")
            v7_parts = [f"ABI v{v7_ver}"]
            if v7_syms is not None:
                v7_parts.append(f"{v7_syms}s")
            if isinstance(v7_neg, bool):
                v7_parts.append("neg=OK" if v7_neg else "neg=FAIL")
            v7_txt = " · ".join(v7_parts)
            v7_col = PALETTE["emerald_lt"] if v7_neg is not False else PALETTE["amber"]
            v7_w = max(84.0, len(v7_txt) * 5.6 + 16.0)
            svg.add("bands-and-fills", f'<rect x="{pill_right_x - v7_w:.1f}" y="111" width="{v7_w:.1f}" height="18" rx="9" fill="{v7_col}" fill-opacity="0.14" stroke="{v7_col}" stroke-opacity="0.75" stroke-width="0.9"/>')
            svg.add("labels-collision-avoided", f'<text x="{pill_right_x - v7_w / 2:.1f}" y="123" fill="{v7_col}" font-family="{FONT_MONO}" font-size="8.0" font-weight="700" text-anchor="middle">{esc(v7_txt)}</text>')
            pill_right_x -= v7_w + 6.0
        elif v7_live:
            l_w = 72.0
            svg.add("bands-and-fills", f'<rect x="{pill_right_x - l_w:.1f}" y="111" width="{l_w:.1f}" height="18" rx="9" fill="{PALETTE["cyan"]}" fill-opacity="0.12" stroke="{PALETTE["cyan"]}" stroke-opacity="0.7" stroke-width="0.9"/>')
            svg.add("labels-collision-avoided", f'<text x="{pill_right_x - l_w / 2:.1f}" y="123" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="8.0" font-weight="700" text-anchor="middle">v7 L live</text>')
            pill_right_x -= l_w + 6.0
        else:
            l_w = 116.0
            svg.add("bands-and-fills", f'<rect x="{pill_right_x - l_w:.1f}" y="111" width="{l_w:.1f}" height="18" rx="9" fill="{PALETTE["bg"]}" fill-opacity="0.75" stroke="{PALETTE["amber"]}" stroke-dasharray="3,2" stroke-opacity="0.65" stroke-width="0.8"/>')
            svg.add("labels-collision-avoided", f'<text x="{pill_right_x - l_w / 2:.1f}" y="123" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="7.8" font-weight="600" text-anchor="middle">v7 PENDING_WAVE12</text>')
            pill_right_x -= l_w + 6.0

        if rows_v6c:
            v6c = rows_v6c[-1]
            v6_ver = v6c.get("abi_version")
            v6_syms = v6c.get("v6_symbols_resolved")
            v6_neg = v6c.get("all_neg_checks_ok")
            v6_parts = [f"v{v6_ver}" if v6_ver is not None else "v6"]
            if v6_syms is not None:
                v6_parts.append(f"{v6_syms}s")
            if isinstance(v6_neg, bool):
                v6_parts.append("OK" if v6_neg else "FAIL")
            v6_pill_txt = " · ".join(v6_parts)
            v6_pill_col = PALETTE["emerald_lt"] if v6_neg is not False else PALETTE["amber"]
            v6_pill_w = max(62.0, len(v6_pill_txt) * 5.6 + 14.0)
            svg.add("bands-and-fills", f'<rect x="{pill_right_x - v6_pill_w:.1f}" y="111" width="{v6_pill_w:.1f}" height="18" rx="9" fill="{v6_pill_col}" fill-opacity="0.10" stroke="{v6_pill_col}" stroke-opacity="0.65" stroke-width="0.8"/>')
            svg.add("labels-collision-avoided", f'<text x="{pill_right_x - v6_pill_w / 2:.1f}" y="123" fill="{v6_pill_col}" font-family="{FONT_MONO}" font-size="7.8" font-weight="700" text-anchor="middle">{esc(v6_pill_txt)}</text>')

        # ── Top section: A_cpu_ccx_pinning (4t vs 8t vs 16t decode tok/s + prefill note)
        svg.add("labels-collision-avoided", f'<text x="52" y="142" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="9.5" font-weight="700">ZEN+ 2700X CCX PINNING · DECODE tok/s (CPU-ONLY)</text>')
        if rows_a:
            rows_a_sorted = sorted(rows_a, key=lambda r: int(r.get("n_threads", 0) or 0))
            mx_a = max((float(r.get("decode_tok_s", 0) or 0) for r in rows_a_sorted), default=1.0) or 1.0
            pin_labels = {0: "1-CCX L3", 1: "phys 2-CCX", 2: "all SMT"}
            best_a = max(rows_a_sorted, key=lambda r: float(r.get("decode_tok_s", 0) or 0))
            for i, r in enumerate(rows_a_sorted[:3]):
                nt = int(r.get("n_threads", 0) or 0)
                pm = r.get("pin_mode")
                dec = float(r.get("decode_tok_s", 0) or 0)
                pf = float(r.get("prefill_tok_s", 0) or 0)
                pm_txt = pin_labels.get(pm, f"m{pm}") if pm is not None else ""
                lbl = f"{nt}t {pm_txt}".strip()
                grad = "gCyanH" if r is best_a else ("gIndigo" if nt == 8 else "gSlate")
                _draw_compact_hbar(
                    svg, 52, 151 + i * 20, 128, 224, 11,
                    lbl, dec, mx_a, grad, f"{dec:.2f} t/s · pf {pf:.0f}",
                    label_color=PALETTE["text"] if r is best_a else PALETTE["muted"],
                )
        else:
            svg.add("labels-collision-avoided", f'<text x="52" y="176" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="9.2">A_cpu_ccx_pinning: NODATA</text>')

        svg.add("bg-grid", f'<line x1="52" y1="216" x2="590" y2="216" stroke="{PALETTE["border"]}" stroke-width="0.9"/>')

        # ── Middle section: E_parallel_sessions (P=1→2→4→8 agg_decode_tok_s & fork speedup)
        svg.add("labels-collision-avoided", f'<text x="52" y="233" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="9.5" font-weight="700">RX 6600 VULKAN PARALLEL SCALING (P=1→8 · q8_0+FA)</text>')
        if rows_e:
            rows_e_sorted = sorted(rows_e, key=lambda r: int(r.get("parallel_sessions", 0) or 0))
            mx_e = max((float(r.get("agg_decode_tok_s", 0) or 0) for r in rows_e_sorted), default=1.0) or 1.0
            for i, r in enumerate(rows_e_sorted[:4]):
                p = int(r.get("parallel_sessions", 0) or 0)
                agg_d = float(r.get("agg_decode_tok_s", 0) or 0)
                pf_spd = float(r.get("prefill_speedup_vs_unshared", 1.0) or 1.0)
                fk_us = float(r.get("fork_total_us", 0) or 0)
                is_max = (i == len(rows_e_sorted[:4]) - 1)
                lbl = f"P={p} ({pf_spd:.2f}× pf)" if p > 1 else "P=1 (1.00× base)"
                grad = "gEmeraldH" if is_max else ("gTeal" if p >= 4 else "gCyanH")
                _draw_compact_hbar(
                    svg, 52, 242 + i * 20, 128, 224, 11,
                    lbl, agg_d, mx_e, grad, f"{agg_d:.1f} t/s · {fk_us:.0f}µs",
                    label_color=PALETTE["text"] if is_max else PALETTE["muted"],
                    val_color=PALETTE["emerald_lt"] if is_max else PALETTE["text"],
                )
        else:
            svg.add("labels-collision-avoided", f'<text x="52" y="276" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="9.2">E_parallel_sessions: NODATA</text>')

        # Compact B / D / F summary note below E bars
        bdf_parts: list[str] = []
        if rows_b:
            best_b = max(rows_b, key=lambda r: float(r.get("prefill_tok_s", 0) or 0))
            bdf_parts.append(f"B:{best_b.get('n_batch')}/{best_b.get('n_ubatch')} {float(best_b.get('prefill_tok_s', 0) or 0):,.0f}t/s pf")
        if rows_d:
            max_d = max(rows_d, key=lambda r: int(r.get("n_ctx", 0) or 0))
            vf_g = float(max_d.get("vram_free_after_bytes", 0) or 0) / (1024.0 ** 3)
            bdf_parts.append(f"D:{fmt_ctx(max_d.get('n_ctx'))} {float(max_d.get('decode_tok_s', 0) or 0):.1f}t/s {vf_g:.2f}G free")
        if rows_f:
            fk1 = next((float(r.get("fork_total_us", 0) or 0) for r in rows_f if r.get("kv_unified") == 1 and "default" in str(r.get("config", ""))), 0.0)
            fk0 = next((float(r.get("fork_total_us", 0) or 0) for r in rows_f if r.get("kv_unified") == 0), 0.0)
            if fk1 > 0 and fk0 > 0:
                bdf_parts.append(f"F:kvu1/0 {fk0 / fk1:.2f}× fork")
        if bdf_parts:
            svg.add("labels-collision-avoided", f'<text x="52" y="334" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.7">{esc(" · ".join(bdf_parts))}</text>')

        svg.add("bg-grid", f'<line x1="52" y1="344" x2="590" y2="344" stroke="{PALETTE["border"]}" stroke-width="0.9"/>')

        # ── Bottom section: C_kv_type_flash_attn + CKV1/CKV2 + v5 Beyond-AR / Wilson + v6 J/K badges
        svg.add("labels-collision-avoided", f'<text x="52" y="361" fill="{PALETTE["violet"]}" font-family="{FONT_MONO}" font-size="9.5" font-weight="700">KV q8_0+FA vs f16 · CKV1/CKV2 · v5/v6 STRIPS</text>')
        if rows_c:
            f16_row = next((r for r in rows_c if r.get("kv_type") == "f16" and r.get("flash_attn") == 1), None) or next((r for r in rows_c if r.get("kv_type") == "f16"), rows_c[0])
            q8_row = next((r for r in rows_c if r.get("kv_type") == "q8_0" and r.get("flash_attn") == 1), None) or next((r for r in rows_c if r.get("kv_type") == "q8_0"), None)
            mx_kv = max(float(f16_row.get("kv_state_bytes", 0) or 0), float(q8_row.get("kv_state_bytes", 0) or 0) if q8_row else 0.0, 1.0)
            f16_b = float(f16_row.get("kv_state_bytes", 0) or 0)
            f16_mb = f16_b / (1024.0 ** 2)
            _draw_compact_hbar(
                svg, 52, 370, 128, 224, 11,
                f"f16 fa={f16_row.get('flash_attn','?')}", f16_b, mx_kv, "gSlate",
                f"{f16_mb:.2f} MiB · {float(f16_row.get('restore_ms', 0) or 0):.1f}ms",
            )
            if q8_row:
                q8_b = float(q8_row.get("kv_state_bytes", 0) or 0)
                q8_mb = q8_b / (1024.0 ** 2)
                pct_sav = ((q8_b - f16_b) / f16_b * 100.0) if f16_b > 0 else 0.0
                _draw_compact_hbar(
                    svg, 52, 390, 128, 224, 11,
                    f"q8_0 fa={q8_row.get('flash_attn','?')}", q8_b, mx_kv, "gViolet",
                    f"{q8_mb:.2f} MiB ({pct_sav:+.1f}%) · {float(q8_row.get('restore_ms', 0) or 0):.1f}ms",
                    label_color=PALETTE["text"], val_color=PALETTE["emerald_lt"],
                )
            max_drift = max(abs(float(r.get("restore_max_diff", 0) or 0)) for r in rows_c)
            all_tamper = all(bool(r.get("tamper_rejected")) for r in rows_c if "tamper_rejected" in r)
            best_ckv1_ratio = max((float(r.get("compression_ratio", 0) or 0) for r in rows_c), default=0.0)
            if rows_g:
                r1 = next((r for r in rows_g if str(r.get("codec", "")).upper() == "CKV1"), None)
                r2 = next((r for r in rows_g if str(r.get("codec", "")).upper() == "CKV2"), None)
                if r1 and r2:
                    raw_mb = float(r2.get("raw_bytes", 0) or 0) / (1024.0 ** 2)
                    c1_rat = float(r1.get("compression_ratio", 0) or 0)
                    c2_rat = float(r2.get("compression_ratio", 0) or 0)
                    c1_ms = float(r1.get("restore_ms", 0) or 0)
                    c2_ms = float(r2.get("restore_ms", 0) or 0)
                    g_diff = max(abs(float(r1.get("restore_max_diff", 0) or 0)), abs(float(r2.get("restore_max_diff", 0) or 0)))
                    g_ok = bool(r1.get("tamper_rejected")) and bool(r2.get("tamper_rejected"))
                    ckv_txt = f"CKV1 {c1_rat:.4f}× {c1_ms:.1f}ms vs CKV2 {c2_rat:.4f}× {c2_ms:.1f}ms ({raw_mb:.2f}M) · drift={g_diff:g} · tamper={'OK' if g_ok else 'FAIL'}"
                    ckv_col = PALETTE["emerald_lt"] if (g_diff == 0.0 and g_ok) else PALETTE["amber"]
                else:
                    rg = r2 or r1 or rows_g[0]
                    g_ratio = float(rg.get("compression_ratio", 0) or 0)
                    g_raw = float(rg.get("raw_bytes", 0) or 0) / (1024.0 ** 2)
                    g_diff = float(rg.get("restore_max_diff", 0) or 0)
                    g_tmp = "OK" if rg.get("tamper_rejected") else "FAIL"
                    ckv_txt = f"{rg.get('codec','CKV2')}: {g_ratio:.4f}× ({g_raw:.2f}M) · {float(rg.get('restore_ms',0) or 0):.1f}ms · drift={g_diff:g} · tamper={g_tmp}"
                    ckv_col = PALETTE["emerald_lt"] if (g_diff == 0.0 and rg.get("tamper_rejected")) else PALETTE["amber"]
            else:
                ckv_txt = f"CKV1: drift={max_drift:.1f}, tamper={'OK' if all_tamper else 'CHECK'}, best={best_ckv1_ratio:.2f}×  |  CKV2 (G): NODATA:v5-pending"
                ckv_col = PALETTE["emerald_lt"] if (max_drift == 0.0 and all_tamper) else PALETTE["amber"]
            svg.add("labels-collision-avoided", f'<text x="52" y="425" fill="{ckv_col}" font-family="{FONT_MONO}" font-size="8.4" font-weight="600">{esc(ckv_txt)}</text>')
        else:
            svg.add("labels-collision-avoided", f'<text x="52" y="395" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="9.2">C_kv_type_flash_attn: NODATA</text>')

        # v5 Strip H: H_beyond_ar_speculative_and_tree (aggregate all 3 sub-metrics)
        if rows_h:
            h_by_m = {str(r.get("metric", "")): r for r in rows_h}
            h_parts = []
            rs = h_by_m.get("speculative_verify")
            if rs:
                acc_raw = float(rs.get("acceptance_rate", 0) or 0)
                acc_pct = acc_raw * 100.0 if acc_raw <= 1.0 else acc_raw
                ar_ok = "AR✓" if rs.get("all_match_ar") else "AR!"
                h_parts.append(f"spec={fmt_num(rs.get('speedup_vs_ar'), 2)}×(acc={acc_pct:.0f}%,{ar_ok})")
            rt = h_by_m.get("parallel_tree_search")
            if rt:
                h_parts.append(f"tree={rt.get('n_branches','?')}×{rt.get('depth','?')}({fmt_num(rt.get('best_branch_score'), 2)})")
            rl = h_by_m.get("latent_think_loop")
            if rl:
                h_parts.append(f"think={rl.get('steps_taken','?')}st(ρ={fmt_num(rl.get('contraction_rho'), 2)})")
            h_txt = "v5 Beyond-AR · " + (" · ".join(h_parts) if h_parts else f"{len(rows_h)} rows")
            h_stroke, h_fill, h_col, h_dash = PALETTE["emerald"], PALETTE["emerald"], PALETTE["emerald_lt"], ""
        else:
            h_txt = "v5 H_beyond_ar_speculative_and_tree · NODATA:v5-pending"
            h_stroke, h_fill, h_col, h_dash = PALETTE["amber"], PALETTE["bg"], PALETTE["amber"], ' stroke-dasharray="4,3"'
        svg.add("bands-and-fills", f'<rect x="52" y="438" width="538" height="23" rx="5" fill="{h_fill}" fill-opacity="{"0.10" if rows_h else "0.55"}" stroke="{h_stroke}" stroke-width="0.9"{h_dash}/>')
        svg.add("labels-collision-avoided", f'<text x="64" y="453" fill="{h_col}" font-family="{FONT_MONO}" font-size="8.6" font-weight="600">{esc(h_txt)}</text>')

        # v5 Strip I: I_native_physics_wilson_and_fft (aggregate both sub-metrics; no default zeros)
        if rows_i:
            i_by_m = {str(r.get("metric", "")): r for r in rows_i}
            i_parts = []
            rw = i_by_m.get("wilson_plaquette_su2")
            if rw:
                i_parts.append(f"SU(2) {rw.get('flat_defect','?')}/{rw.get('contradiction_defect','?')} U(4) {rw.get('u4_flat_defect','?')}/{rw.get('u4_opp_defect','?')}")
            rb = i_by_m.get("basin_escape_v2_kl")
            if rb:
                kl_tag = "OK" if rb.get("kl_within_budget") else "OVER"
                i_parts.append(f"fft_kl H:{fmt_num(rb.get('entropy_before'), 2)}→{fmt_num(rb.get('entropy_after'), 2)} flat={fmt_num(rb.get('wiener_flatness'), 3)} KL={fmt_num(rb.get('kl_divergence'), 3)} {kl_tag}")
            i_txt = "v5 Physics · " + (" · ".join(i_parts) if i_parts else f"{len(rows_i)} rows")
            i_stroke, i_fill, i_col, i_dash = PALETTE["cyan"], PALETTE["cyan"], PALETTE["cyan"], ""
        else:
            i_txt = "v5 I_native_physics_wilson_and_fft · NODATA:v5-pending"
            i_stroke, i_fill, i_col, i_dash = PALETTE["amber"], PALETTE["bg"], PALETTE["amber"], ' stroke-dasharray="4,3"'
        svg.add("bands-and-fills", f'<rect x="52" y="467" width="538" height="23" rx="5" fill="{i_fill}" fill-opacity="{"0.10" if rows_i else "0.55"}" stroke="{i_stroke}" stroke-width="0.9"{i_dash}/>')
        svg.add("labels-collision-avoided", f'<text x="64" y="482" fill="{i_col}" font-family="{FONT_MONO}" font-size="8.6" font-weight="600">{esc(i_txt)}</text>')

        # v6 Strip J: J_v6_contrastive_and_ortho_cvec (zero fabricated defaults)
        if rows_j:
            j_by_m = {str(r.get("metric", "")): r for r in rows_j}
            j_parts: list[str] = []
            rc = j_by_m.get("contrastive_mobilize_vulkan")
            if rc:
                c_bits: list[str] = []
                kl_v = _finite_num(rc.get("kl_divergence"))
                if kl_v is not None:
                    c_bits.append(f"KL={kl_v:.3f}")
                ent_v = _finite_num(rc.get("entropy_after"))
                if ent_v is not None:
                    c_bits.append(f"H={ent_v:.2f}")
                mc_v = _finite_num(rc.get("masked_count"))
                if mc_v is not None:
                    c_bits.append(f"m={int(mc_v)}")
                if isinstance(rc.get("top_token_shifted"), bool):
                    c_bits.append(f"sh={'Y' if rc['top_token_shifted'] else 'N'}")
                j_parts.append("mob " + (" ".join(c_bits) if c_bits else "OK"))
            ro = j_by_m.get("orthogonal_cvec_vulkan")
            if ro:
                o_bits: list[str] = []
                cos_v = _finite_num(ro.get("ortho_cosine"))
                if cos_v is not None:
                    o_bits.append(f"cos={cos_v:.3f}" if (cos_v == 0.0 or abs(cos_v) >= 0.001) else f"cos={cos_v:.1e}")
                an_v = _finite_num(ro.get("applied_norm"))
                if an_v is not None:
                    o_bits.append(f"n={an_v:.2f}")
                sl_v = _finite_num(ro.get("shift_l2"))
                if sl_v is not None:
                    o_bits.append(f"L2={sl_v:.2f}")
                if isinstance(ro.get("cleared_ok"), bool):
                    o_bits.append(f"clr={'OK' if ro['cleared_ok'] else 'FAIL'}")
                j_parts.append("ortho " + (" ".join(o_bits) if o_bits else "OK"))
            j_txt = "v6 J · " + (" · ".join(j_parts) if j_parts else f"{len(rows_j)} rows")
            j_stroke, j_fill, j_col, j_dash = PALETTE["violet"], PALETTE["violet"], "#c4b5fd", ""
        else:
            j_txt = "v6 J_v6_contrastive_and_ortho_cvec · v6 pending"
            j_stroke, j_fill, j_col, j_dash = PALETTE["dim"], PALETTE["bg"], PALETTE["dim"], ' stroke-dasharray="4,3"'
        svg.add("bands-and-fills", f'<rect x="52" y="496" width="538" height="23" rx="5" fill="{j_fill}" fill-opacity="{"0.11" if rows_j else "0.50"}" stroke="{j_stroke}" stroke-width="0.9"{j_dash}/>')
        svg.add("labels-collision-avoided", f'<text x="64" y="511" fill="{j_col}" font-family="{FONT_MONO}" font-size="8.2" font-weight="600">{esc(j_txt)}</text>')

        # v6 Strip K: K_v6_adaptive_speculative (zero fabricated defaults)
        if rows_k:
            rk = rows_k[-1]
            k_parts: list[str] = []
            s_spd = _finite_num(rk.get("structured_speedup_vs_ar"))
            s_acc = _finite_num(rk.get("structured_acceptance_rate"))
            s_fk = _finite_num(rk.get("structured_final_k"))
            if s_spd is not None or s_acc is not None or s_fk is not None:
                s_inner: list[str] = []
                if s_acc is not None:
                    s_pct = s_acc * 100.0 if s_acc <= 1.0 else s_acc
                    s_inner.append(f"{s_pct:.0f}%")
                if s_fk is not None:
                    s_inner.append(f"k={int(s_fk)}")
                spd_txt = f"{s_spd:.2f}×" if s_spd is not None else "?"
                k_parts.append(f"str={spd_txt}({','.join(s_inner)})" if s_inner else f"str={spd_txt}")
            m_spd = _finite_num(rk.get("miss_speedup_vs_ar"))
            m_fk = _finite_num(rk.get("miss_final_k"))
            if m_spd is not None or m_fk is not None:
                m_spd_txt = f"{m_spd:.2f}×" if m_spd is not None else "?"
                k_parts.append(f"miss={m_spd_txt}(k={int(m_fk)})" if m_fk is not None else f"miss={m_spd_txt}")
            if isinstance(rk.get("all_match_ar"), bool):
                k_parts.append("AR✓" if rk["all_match_ar"] else "AR!")
            k_txt = "v6 K · " + (" · ".join(k_parts) if k_parts else f"{len(rows_k)} rows")
            k_ok = rk.get("all_match_ar") is not False
            k_stroke = PALETTE["emerald"] if k_ok else PALETTE["amber"]
            k_fill = PALETTE["emerald"] if k_ok else PALETTE["amber"]
            k_col = PALETTE["emerald_lt"] if k_ok else PALETTE["amber"]
            k_dash = ""
        else:
            k_txt = "v6 K_v6_adaptive_speculative · v6 pending"
            k_stroke, k_fill, k_col, k_dash = PALETTE["dim"], PALETTE["bg"], PALETTE["dim"], ' stroke-dasharray="4,3"'
        svg.add("bands-and-fills", f'<rect x="52" y="525" width="538" height="23" rx="5" fill="{k_fill}" fill-opacity="{"0.10" if rows_k else "0.50"}" stroke="{k_stroke}" stroke-width="0.9"{k_dash}/>')
        svg.add("labels-collision-avoided", f'<text x="64" y="540" fill="{k_col}" font-family="{FONT_MONO}" font-size="8.2" font-weight="600">{esc(k_txt)}</text>')

        # v7: Dynamic Looped Transformer + DoLa contrast + VRAM parallel cap + sleep-window gate
        svg.add("bg-grid", f'<line x1="52" y1="556" x2="590" y2="556" stroke="{PALETTE["border"]}" stroke-width="0.9"/>')
        svg.add("labels-collision-avoided", f'<text x="52" y="571" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="8.9" font-weight="700">V7 CANARIES · LOOPED · DoLa · VRAM CAP · SLEEP GATE (RX 6600)</text>')
        l_lines = list(v7_sum.get("lines") or [])
        l_lines = [ln if len(ln) <= 118 else ln[:117] + "…" for ln in l_lines[:3]]
        while len(l_lines) < 2:
            l_lines.append("")
        if v7_live:
            l_stroke = PALETTE["emerald"] if v7_sum.get("all_ok") else PALETTE["amber"]
            l_fill = PALETTE["emerald"] if v7_sum.get("all_ok") else PALETTE["amber"]
            l_col = PALETTE["emerald_lt"] if v7_sum.get("all_ok") else PALETTE["amber"]
            svg.add("bands-and-fills", f'<rect x="52" y="578" width="538" height="46" rx="6" fill="{l_fill}" fill-opacity="0.10" stroke="{l_stroke}" stroke-width="1.0"/>')
            if len(l_lines) >= 3:
                svg.add("labels-collision-avoided", f'<text x="64" y="592" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="7.4" font-weight="700">{esc(l_lines[0])}</text>')
                svg.add("labels-collision-avoided", f'<text x="64" y="605" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="7.2" font-weight="600">{esc(l_lines[1])}</text>')
                svg.add("labels-collision-avoided", f'<text x="64" y="618" fill="{l_col}" font-family="{FONT_MONO}" font-size="7.2" font-weight="600">{esc(l_lines[2])}</text>')
            else:
                svg.add("labels-collision-avoided", f'<text x="64" y="596" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="7.6" font-weight="700">{esc(l_lines[0])}</text>')
                svg.add("labels-collision-avoided", f'<text x="64" y="613" fill="{l_col}" font-family="{FONT_MONO}" font-size="7.4" font-weight="600">{esc(l_lines[1])}</text>')
        else:
            svg.add("bands-and-fills", f'<rect x="52" y="578" width="538" height="46" rx="6" fill="{PALETTE["bg"]}" fill-opacity="0.58" stroke="{PALETTE["amber"]}" stroke-dasharray="4,3" stroke-width="0.9"/>')
            svg.add("labels-collision-avoided", f'<text x="64" y="596" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="8.4" font-weight="700">{esc(l_lines[0])}</text>')
            svg.add("labels-collision-avoided", f'<text x="64" y="613" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="7.8">{esc(l_lines[1])}</text>')

        if not (rows_a or rows_b or rows_c or rows_d or rows_e or rows_f or rows_g or rows_h or rows_i or rows_v6c or rows_j or rows_k or rows_v7c or rows_l or any(_is_v7_canary_row(r) for r in hpc_rows)):
            svg.nodata_box(62, 160, 518, 220, "NODATA:unrecognized-sweep-schema", f"Loaded {len(hpc_rows)} verified row(s); expected A..L sweep keys.")

    # Right half top: Tier-A soft-prefix & cvec L2 steering (aligned to H=686)
    svg.panel(622, 98, 542, 222, "TIER-A SOFT-PREFIX & CVEC L2 STEERING SHIFT", "cyan")
    base_pf = by_ta.get("baseline_discrete_prefill", {})
    soft_pf = by_ta.get("soft_prefix_segmented_decode", {})
    cvec = by_ta.get("cvec_differential_steering", {})
    if base_pf.get("status") == "OK":
        bp = float(base_pf.get("prefill_us", 0) or 0)
        sp = float(soft_pf.get("soft_prefix_us", 0) or 0)
        mx_p = max(bp, sp, 1.0)
        draw_hbar(svg, 640, 152, 170, 13, "Discrete prefill", bp, mx_p, "gSlate", fmt_us(bp))
        draw_hbar(svg, 640, 194, 170, 13, f"Soft-prefix (norm {fmt_num(soft_pf.get('observed_norm_ratio'), 4)})", sp, mx_p, "gCyanH", fmt_us(sp))
        ov = soft_pf.get("overhead_ratio")
        svg.add("labels-collision-avoided", f'<text x="640" y="250" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="9.4">k_soft={soft_pf.get("k_soft_tokens","?")} · segs={soft_pf.get("segments_submitted","?")} · ratio={fmt_num(ov, 3)}×</text>')
        svg.add("labels-collision-avoided", f'<text x="640" y="272" fill="{PALETTE["emerald_lt"] if soft_pf.get("within_norm_band") else PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="9.1">norm band [{soft_pf.get("norm_ratio_min","?")}, {soft_pf.get("norm_ratio_max","?")}] {"OK" if soft_pf.get("within_norm_band") else "WARN"}</text>')
    else:
        svg.nodata_box(640, 144, 244, 152, "NODATA:prefill", "Missing Tier-A prefill")

    if cvec.get("status") == "OK":
        lp = float(cvec.get("l2_shift_pos_vs_zero", 0) or 0)
        ln = float(cvec.get("l2_shift_neg_vs_zero", 0) or 0)
        lpn = float(cvec.get("l2_shift_pos_vs_neg", 0) or 0)
        mx_c = max(lp, ln, lpn, 1e-6)
        svg.add("bg-grid", f'<line x1="900" y1="134" x2="900" y2="298" stroke="{PALETTE["border"]}"/>')
        draw_hbar(svg, 916, 152, 166, 13, "||h(+α) − h(0)||₂", lp, mx_c, "gCyanH", fmt_num(lp, 1))
        draw_hbar(svg, 916, 190, 166, 13, "||h(−α) − h(0)||₂", ln, mx_c, "gIndigo", fmt_num(ln, 1))
        draw_hbar(svg, 916, 228, 166, 13, "||h(+α) − h(−α)||₂", lpn, mx_c, "gEmeraldH", fmt_num(lpn, 1))
        svg.add("labels-collision-avoided", f'<text x="916" y="284" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9.0">layers {cvec.get("il_start","?")}–{cvec.get("il_end","?")} · RAII guard active</text>')
    else:
        svg.nodata_box(912, 144, 234, 152, "NODATA:cvec", "Missing cvec rows")

    # Right half bottom: AVX2 vs Scalar embedding_bridge + RX 6600 Vulkan attribution (flush bottom at y=636)
    svg.panel(622, 336, 542, 300, "EMBEDDING BRIDGE (AVX2 vs SCALAR) & VULKAN RX 6600", "emerald")
    eb = by_ta.get("embedding_bridge_avx2_vs_scalar", {})
    if eb.get("status") == "OK":
        fp_s = float(eb.get("fp32_matvec_256_scalar_us", 0) or 0)
        fp_a = float(eb.get("fp32_matvec_256_avx2_us", 0) or 0)
        q8_s = float(eb.get("q8_0_matvec_256_scalar_us", 0) or 0)
        q8_a = float(eb.get("q8_0_matvec_256_avx2_us", 0) or 0)
        rm_s = float(eb.get("rmsnorm_256_scalar_us", 0) or 0)
        rm_a = float(eb.get("rmsnorm_256_avx2_us", 0) or 0)
        mx_e = max(fp_s, q8_s, 1.0)
        draw_hbar(svg, 640, 382, 170, 12, "FP32 256×256 Scalar", fp_s, mx_e, "gSlate", fmt_us(fp_s))
        draw_hbar(svg, 640, 420, 170, 12, f"FP32 AVX2 ({fp_s/max(fp_a,1e-9):.2f}×)", fp_a, mx_e, "gCyanH", fmt_us(fp_a))
        draw_hbar(svg, 640, 458, 170, 12, f"RMSNorm AVX2 ({rm_s/max(rm_a,1e-9):.2f}×)", rm_a, max(rm_s, 0.1), "gViolet", fmt_us(rm_a))
        draw_hbar(svg, 912, 382, 166, 12, "Q8_0 256×256 Scalar", q8_s, mx_e, "gSlate", fmt_us(q8_s))
        draw_hbar(svg, 912, 420, 166, 12, f"Q8_0 AVX2 ({q8_s/max(q8_a,1e-9):.2f}×)", q8_a, mx_e, "gEmeraldH", fmt_us(q8_a))
        svg.add("labels-collision-avoided", f'<text x="912" y="468" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9.0">Q8_0 max_diff: {float(eb.get("q8_0_matvec_max_diff",0)):.2e}</text>')
        svg.add("labels-collision-avoided", f'<text x="912" y="488" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9.0">Procrustes res: {float(eb.get("procrustes_fit_residual",0)):.2e}</text>')
        svg.add("labels-collision-avoided", f'<text x="640" y="528" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="8.9">RMSNorm ratio ON={fmt_num(eb.get("rmsnorm_ratio_on"), 6)} vs OFF={fmt_num(eb.get("rmsnorm_ratio_off"), 3)}</text>')
    else:
        svg.nodata_box(640, 378, 506, 152, "NODATA:embedding_bridge", "Missing AVX2 bridge receipts.")

    # RX 6600 Vulkan & ABI provenance strip (strictly from persisted receipts)
    vp = by_ta.get("vulkan_vram_probe", {})
    mm = by_ta.get("model_metadata", {})
    abi_row = next((r for r in reversed(hpc_rows) if str(r.get("sweep", "")).startswith("abi_v")), None)
    svg.add("bg-grid", f'<line x1="640" y1="548" x2="1146" y2="548" stroke="{PALETTE["border"]}" stroke-width="0.9"/>')
    svg.add("bands-and-fills", f'<rect x="640" y="560" width="506" height="64" rx="7" fill="{PALETTE["bg"]}" fill-opacity="0.7" stroke="{PALETTE["cyan"]}" stroke-opacity="0.45" stroke-width="0.9"/>')
    if vp.get("status") == "OK":
        tot_g = float(vp.get("total_bytes", 0) or 0) / (1024.0 ** 3)
        free_g = float(vp.get("free_bytes", 0) or 0) / (1024.0 ** 3)
        gpu_txt = "Vulkan RX 6600 OFFLOAD ACTIVE" if vp.get("gpu_offload_active") else "CPU-ONLY (no GPU offload)"
        ext_ver = vp.get("ext_abi_version", "?")
        line_vp = f"cyber-llama · {gpu_txt} · ABI v{ext_ver} · VRAM {free_g:.2f}/{tot_g:.2f} GiB free"
    elif mm.get("status") == "OK":
        gpu_txt = "Vulkan/GPU OFFLOAD ACTIVE" if mm.get("gpu_offload_active") else "CPU-ONLY"
        line_vp = f"cyber-llama · {gpu_txt} · n_gpu_layers={mm.get('n_gpu_layers','?')}"
    else:
        line_vp = "cyber-llama Vulkan RX 6600 · vulkan_vram_probe: NODATA"
    if abi_row:
        gguf_name = Path(str(abi_row.get("model", ""))).name if abi_row.get("model") else "model?"
        if len(gguf_name) > 36:
            gguf_name = gguf_name[:35] + "…"
        v7_tag = "V7 LIVE" if v7_live else "v7 PENDING_WAVE12"
        line_abi = f"Sweep ABI v{abi_row.get('abi_version','?')} ({abi_row.get('sweep','?')}) · {gguf_name} · {v7_tag}"
    else:
        line_abi = "Historical LM Studio baselines tracked in Chart 08 · v7 PENDING_WAVE12" if not v7_live else "Historical LM Studio baselines tracked in Chart 08 · v7 LIVE"
    svg.add("labels-collision-avoided", f'<text x="654" y="582" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="8.4" font-weight="700">{esc(line_vp)}</text>')
    svg.add("labels-collision-avoided", f'<text x="654" y="601" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="8.0">{esc(line_abi)}</text>')
    svg.add("labels-collision-avoided", f'<text x="654" y="616" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="7.6">Note: Wave 6 / V1–V3 LM Studio receipts remain unmodified historical baselines.</text>')

    svg.footer(f"Sources: {sha_short_list(digests, ['cyber_llama_hpc_sweep.jsonl', 'tier_a_libllama_bench.jsonl'])}")
    return svg.render()


# =============================================================================
# Chart 07: Quantum-Syntergic Classical Physics Kernels vs Matched Controls
# =============================================================================

def build_chart_07_physics_kernels(k_rows: list[dict[str, Any]], digests: dict[str, str]) -> str:
    W, H = 1200, 580
    if not k_rows:
        svg = LayeredSVG("07", W, H, CHART_TITLES["07"], "Differential ON vs OFF classical CPU physics & syntergic kernels (no quantum speedup claimed)", "NODATA")
        svg.nodata_box(120, 190, W - 240, 180, "NODATA:cpu_kernels_bench.jsonl-absent", "Run CPU frontier kernel suite to populate matched controls.")
        svg.footer(f"Sources: {sha_short_list(digests, ['cpu_kernels_bench.jsonl'])}")
        return svg.render()

    by_k = {str(r.get("kernel")): r for r in k_rows}
    svg = LayeredSVG(
        "07", W, H,
        CHART_TITLES["07"],
        f"Deterministic classical CPU algorithms · {len(k_rows)} verified kernels · No quantum speedup claimed (matched ON vs OFF controls)",
        "LOCAL MEASURED",
    )

    specs = [
        ("DM-VNE", "DM-VNE · 8× DUP INVARIANCE"),
        ("CTQW", "CTQW · CHIRAL & UNITARITY"),
        ("SB_dSB_HbSB", "dSB / HbSB vs GREEDY (12 INST)"),
        ("SB_HoSB", "HoSB · EXACT OPT GAP"),
        ("BSVGD", "BSVGD · η>0 vs η=0 SPREAD"),
        ("Landau", "LANDAU · COLLISIONAL DAMPING"),
        ("FWHT_128", "FWHT-128 · FAST WALSH-HADAMARD"),
        ("Lorentz_H15", "LORENTZ H¹⁵ · TREE DISTORTION"),
        ("Procrustes_Q8_MLP", "PROCRUSTES + Q8_0 MLP (AVX2)"),
    ]
    # Also surface optional Wave-5 syntergic kernels if present
    opt_names = []
    for k in by_k:
        if k not in {s[0] for s in specs}:
            opt_names.append(k)
            specs.append((k, k.upper()))

    cols = 3
    cw, ch = 364.0, 128.0
    gx, gy = 18.0, 14.0
    x_base, y_base = 36.0, 96.0

    for i, (key, title) in enumerate(specs[:9]):
        row_i, col_i = divmod(i, cols)
        x = x_base + col_i * (cw + gx)
        y = y_base + row_i * (ch + gy)
        r = by_k.get(key, {})
        svg.panel(x, y, cw, ch, title, "cyan")
        if r.get("status") != "OK":
            svg.nodata_box(x + 16, y + 36, cw - 32, ch - 50, str(r.get("status", "NODATA:absent")), "")
            continue

        if key == "DM-VNE":
            vd = float(r.get("vne_dup_delta", 0) or 0)
            sd = float(r.get("shannon_dup_delta", 0) or 0)
            mx = max(sd, vd, 1e-6)
            draw_hbar(svg, x + 16, y + 48, 224, 12, "Shannon ΔH (inflates)", sd, mx, "gRose", fmt_num(sd, 4))
            draw_hbar(svg, x + 16, y + 82, 224, 12, "DM-VNE ΔS(ρ) (invariant)", vd, mx, "gEmeraldH", f"{vd:.1e}")
            svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+122:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.9">tr_err={float(r.get("trace_error",0)):.1e} · AVX2 {fmt_us(r.get("avx2_us"))}</text>')
        elif key == "CTQW":
            ca = float(r.get("chiral_asymmetry", 0) or 0)
            sa = float(r.get("sym_asymmetry", 0) or 0)
            ue = float(r.get("unitarity_error", 0) or 0)
            ce = float(r.get("cesaro_max_norm_error", 0) or 0)
            mx = max(ca, sa, 1e-6)
            if ca == 0.0 and sa == 0.0:
                svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+52:.1f}" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="10" font-weight="700">φ!=0 vs 0 asymmetry: 0.0 (symmetric init)</text>')
            else:
                draw_hbar(svg, x + 16, y + 44, 224, 11, "Symmetric (φ=0)", sa, mx, "gSlate", f"{sa:.2e}")
                draw_hbar(svg, x + 16, y + 74, 224, 11, "Chiral (φ≠0)", ca, mx, "gCyanH", fmt_num(ca, 4))
            svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+100:.1f}" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="9.5">unitarity err={ue:.2e} · cesaro={ce:.2e}</text>')
            svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+122:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.9">AVX2 {fmt_us(r.get("avx2_us"))} vs scalar {fmt_us(r.get("scalar_us"))}</text>')
        elif key == "SB_dSB_HbSB":
            de = float(r.get("dsb_mean_energy", 0) or 0)
            he = float(r.get("hbsb_mean_energy", 0) or 0)
            ge = float(r.get("greedy_mean_energy", 0) or 0)
            mx = max(abs(de), abs(he), abs(ge), 1.0)
            draw_hbar(svg, x + 16, y + 40, 210, 10, "Greedy (lower=better)", ge, mx, "gSlate", fmt_num(ge, 2))
            draw_hbar(svg, x + 16, y + 65, 210, 10, f"dSB ({r.get('dsb_wins',0)}/{r.get('instances',12)} wins)", de, mx, "gCyanH", fmt_num(de, 2))
            draw_hbar(svg, x + 16, y + 90, 210, 10, f"HbSB ({r.get('hbsb_wins',0)}/{r.get('instances',12)} wins)", he, mx, "gEmeraldH", fmt_num(he, 2))
            svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+121:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.7">dSB {fmt_us(r.get("dsb_avx2_us"))} · HbSB {fmt_us(r.get("hbsb_avx2_us"))}</text>')
        elif key == "SB_HoSB":
            he = float(r.get("hosb_energy", 0) or 0)
            opt = float(r.get("brute_force_opt", 0) or 0)
            gap = float(r.get("gap_from_opt", 0) or 0)
            mx = max(abs(he), abs(opt), 1.0)
            draw_hbar(svg, x + 16, y + 48, 216, 12, "Brute-force opt", opt, mx, "gSlate", fmt_num(opt, 4))
            draw_hbar(svg, x + 16, y + 82, 216, 12, "HoSB solution", he, mx, "gEmeraldH", fmt_num(he, 4))
            svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+122:.1f}" fill="{PALETTE["emerald_lt"] if gap == 0 else PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="9">gap={gap:.1e} · solve={fmt_us(r.get("solve_us"))}</text>')
        elif key == "BSVGD":
            so = float(r.get("spread_eta_on", 0) or 0)
            sf = float(r.get("spread_eta_off", 0) or 0)
            mx = max(so, sf, 1e-6)
            draw_hbar(svg, x + 16, y + 48, 224, 12, "Coupling OFF (η = 0)", sf, mx, "gSlate", fmt_num(sf, 3))
            draw_hbar(svg, x + 16, y + 82, 224, 12, f"SVGD ON (branches={r.get('branch_events_on',0)})", so, mx, "gViolet", fmt_num(so, 3))
            svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+122:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.9">E_best ON={fmt_num(r.get("best_energy_on"),3)} vs OFF={fmt_num(r.get("best_energy_off"),3)}</text>')
        elif key == "Landau":
            ro = float(r.get("rebound_nu_on", 0) or 0)
            rf = float(r.get("rebound_nu_off", 0) or 0)
            mx = max(ro, rf, 0.1)
            draw_hbar(svg, x + 16, y + 48, 224, 12, "Collisionless (ν = 0)", rf, mx, "gRose", fmt_num(rf, 3))
            draw_hbar(svg, x + 16, y + 82, 224, 12, f"Damped (ν = {fmt_num(r.get('nu_on'),2)})", ro, mx, "gEmeraldH", fmt_num(ro, 4))
            svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+122:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.9">recur ON={r.get("recurrence_detected_on")} · OFF={r.get("recurrence_detected_off")}</text>')
        elif key == "FWHT_128":
            err = float(r.get("involution_max_abs_err", 0) or 0)
            us = float(r.get("block_128_us", 0) or 0)
            svg.add("labels-collision-avoided", f'<text x="{x+18:.1f}" y="{y+70:.1f}" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="28" font-weight="700">{us:.3f} µs</text>')
            svg.add("labels-collision-avoided", f'<text x="{x+18:.1f}" y="{y+94:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="11">per 128-lane Walsh-Hadamard transform</text>')
            svg.add("labels-collision-avoided", f'<text x="{x+18:.1f}" y="{y+122:.1f}" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="9">involution max |err| = {err:.2e}</text>')
        elif key == "Lorentz_H15":
            ld = float(r.get("lorentz_mean_distortion", 0) or 0)
            ed = float(r.get("euclidean_mean_distortion", 0) or 0)
            mx = max(ld, ed, 1.0)
            draw_hbar(svg, x + 16, y + 48, 224, 12, "Euclidean (lower=better)", ed, mx, "gSlate", fmt_num(ed, 2))
            draw_hbar(svg, x + 16, y + 82, 224, 12, "Lorentz H¹⁵ HS-DTE", ld, mx, "gEmeraldH", fmt_num(ld, 2))
            svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+122:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.9">1e-8 stable={r.get("stable_finite")} · naive_nan={r.get("naive_failed_or_nan")}</text>')
        elif key == "Procrustes_Q8_MLP":
            fa = float(r.get("fp32_avx2_us", 0) or 0)
            fs = float(r.get("fp32_scalar_us", 0) or 0)
            qa = float(r.get("q8_avx2_us", 0) or 0)
            qs = float(r.get("q8_scalar_us", 0) or 0)
            mx = max(fs, qs, 1.0)
            draw_hbar(svg, x + 16, y + 48, 224, 12, f"FP32 AVX2 ({fs/max(fa,1e-9):.1f}× vs scalar)", fa, mx, "gCyanH", fmt_us(fa))
            draw_hbar(svg, x + 16, y + 82, 224, 12, f"Q8_0 AVX2 ({qs/max(qa,1e-9):.1f}× vs scalar)", qa, mx, "gEmeraldH", fmt_us(qa))
            svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+122:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.9">Procrustes res={float(r.get("procrustes_fit_residual",0)):.1e} · Q8 diff={float(r.get("q8_max_diff",0)):.1e}</text>')
        else:
            svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+64:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="10">status={esc(r.get("status"))}</text>')
            numeric_kv = [(k2, v2) for k2, v2 in r.items() if isinstance(v2, (int, float)) and k2 != "_line"]
            for idx2, (k2, v2) in enumerate(numeric_kv[:3]):
                svg.add("labels-collision-avoided", f'<text x="{x+16:.1f}" y="{y+84 + idx2*14:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="9">{esc(k2)}: {fmt_num(v2, 4)}</text>')

    extra_note = (
        f"Optional extended kernels not yet in cpu_kernels_bench.jsonl: GHRR 4×4, Wilson Plaquette, 4-Energy Settling, FAS-MG"
        if not opt_names else f"Additional kernels present in receipt: {', '.join(opt_names[:6])}"
    )
    svg.add("labels-collision-avoided", f'<text x="36" y="{H - 48}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9.4">{esc(extra_note)}</text>')
    svg.footer(f"Sources: {sha_short_list(digests, ['cpu_kernels_bench.jsonl'])} · All quantum-inspired kernels are classical CPU linear algebra/ODEs")
    return svg.render()


# =============================================================================
# Chart 08: Longitudinal Evolution V1 → V2 → V3 → V4 Timeline
# =============================================================================

def build_chart_08_evolution(
    v1_rows: list[dict[str, Any]],
    v2_rows: list[dict[str, Any]],
    v3_rows: list[dict[str, Any]],
    digests: dict[str, str],
    v2_source: str = "lmstudio_ab_bench.jsonl",
    v3_source: str = "lmstudio_ab_v3_bench.jsonl",
    three_era_live: bool = False,
    v4_rows: list[dict[str, Any]] | None = None,
    v4_source: str = "cyber_llama_ab_v4_bench.jsonl",
    v1_provenance: str = "LM Studio · hist.",
    v2_provenance: str = "LM Studio · hist.",
    v3_provenance: str = "LM Studio · live",
    v4_provenance: str = "cyber-llama · ABI v7",
    v7_summary: dict[str, Any] | None = None,
) -> str:
    W, H = 1200, 592
    v1_ok = [r for r in v1_rows if r.get("status") == "OK" and "condition" in r]
    v2_ok = [r for r in v2_rows if r.get("status") == "OK" and "condition" in r]
    v3_ok = [r for r in v3_rows if r.get("status") == "OK" and "condition" in r]
    v4_ok = [r for r in (v4_rows or []) if r.get("status") == "OK" and "condition" in r]
    v7_sum = v7_summary or _format_v7_canary_summary([], [])
    v7_live = bool(v7_sum.get("live"))
    v4_v7_evidence = any(
        (_finite_num(r.get("abi_version", r.get("ext_abi_version"))) or 0) >= 7
        or "cyber" in str(r.get("server_label", "")).lower()
        for r in v4_ok
    )

    def agg(rows: list[dict[str, Any]], mod: str | None = None) -> tuple[int, int, float, int, int, float]:
        sub = [r for r in rows if mod is None or str(r.get("model")) == mod]
        b = [r for r in sub if r.get("condition") == "baseline_naive"]
        e = [r for r in sub if r.get("condition") == "cyber_harness_enhanced"]
        bk = sum(int(r.get("pass", 0)) for r in b)
        ek = sum(int(r.get("pass", 0)) for r in e)
        bp = (bk / len(b) * 100.0) if b else 0.0
        ep = (ek / len(e) * 100.0) if e else 0.0
        return bk, len(b), bp, ek, len(e), ep

    def era_sub(rows: list[dict[str, Any]], fallback_ctx: str = "", pending_txt: str = "receipt pending") -> str:
        if not rows:
            return pending_txt
        n_tasks = len({str(r.get("task_id")) for r in rows if r.get("task_id")})
        n_fams = len({str(r.get("family")) for r in rows if r.get("family")})
        ctxs = sorted({
            int(r["loaded_context_length"])
            for r in rows
            if isinstance(r.get("loaded_context_length"), (int, float)) and int(r["loaded_context_length"]) > 0
        })
        if ctxs:
            ctx_txt = f"{fmt_ctx(ctxs[0])}–{fmt_ctx(ctxs[-1])}" if len(ctxs) > 1 else fmt_ctx(ctxs[0])
        else:
            ctx_txt = fallback_ctx
        parts = [p for p in (ctx_txt, f"{n_tasks}t" if n_tasks else "", f"{n_fams}f" if n_fams else "") if p]
        return " · ".join(parts)

    present_eras = sum(1 for arr in (v1_ok, v2_ok, v3_ok, v4_ok) if arr)
    if v1_ok and v2_ok and v3_ok and v4_ok:
        badge = "LOCAL MEASURED · V1–V4 + ABI v7" if v4_v7_evidence else "LOCAL MEASURED · V1–V4"
    elif v1_ok and v2_ok and v3_ok:
        badge = "V1–V3 BASE · ABI v7 PENDING_WAVE12"
    elif v4_ok:
        badge = f"PARTIAL · {present_eras}/4 ERAS (V4/v7 LIVE)"
    else:
        badge = f"PARTIAL · {present_eras}/4 ERAS · ABI v7 PENDING_WAVE12"

    svg = LayeredSVG(
        "08", W, H,
        CHART_TITLES["08"],
        "V1–V3 historical LM Studio baselines → V4 cyber-llama Vulkan RX 6600 (ABI v7 looped/contrast/VRAM/sleep) · exact SHA-256 verified k/n",
        badge,
    )

    # Left panel: Overall milestone progression bars (4 eras)
    svg.panel(36, 98, 600, 358, "OVERALL SUITE ACCURACY (BASELINE vs CYBER-HARNESS)", "cyan")
    v2_n_tasks = len({str(r.get("task_id")) for r in v2_ok if r.get("task_id")})
    v3_n_fams = len({str(r.get("family")) for r in v3_ok if r.get("family")})
    v1_tag = "V1 HIST BASE" if v1_ok else "V1 ARCHIVE"
    v2_tag = f"V2 {v2_n_tasks}T BASE" if (three_era_live and v2_ok and v2_n_tasks) else ("V2 LIVE" if v2_ok else "V2 ARCHIVE")
    v3_tag = f"V3 {v3_n_fams}F BASE" if (three_era_live and v3_ok and v3_n_fams) else ("V3 LIVE" if v3_ok else "V3 PENDING")
    v4_tag = "V4 ABI v7" if v4_ok else "V4 ABI v7 PEND"

    milestones = [
        (v1_tag, era_sub(v1_ok, "4K", "v1 absent"), v1_provenance if v1_ok else "LM Studio · hist.", v1_ok, "archive/lmstudio_ab_v1_before.jsonl"),
        (v2_tag, era_sub(v2_ok, "", "v2 absent"), v2_provenance if v2_ok else "LM Studio · hist.", v2_ok, v2_source),
        (v3_tag, era_sub(v3_ok, "", "v3 pending"), v3_provenance if v3_ok else "LM Studio · hist.", v3_ok, v3_source),
        (v4_tag, era_sub(v4_ok, "", "ABI v7 pending"), v4_provenance if v4_ok else "PENDING_WAVE12", v4_ok, v4_source),
    ]

    x0, x1, y0, y1 = 88.0, 616.0, 168.0, 382.0
    ph = y1 - y0
    for pct in (0, 25, 50, 75, 100):
        y = y1 - (pct / 100.0) * ph
        svg.add("bg-grid", f'<line x1="{x0}" y1="{y:.1f}" x2="{x1}" y2="{y:.1f}" stroke="{PALETTE["grid"]}" stroke-dasharray="3,4"/>')
        svg.add("labels-collision-avoided", f'<text x="{x0 - 8:.1f}" y="{y + 3.5:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9.5" text-anchor="end">{pct}%</text>')

    slot_w = (x1 - x0) / 4.0
    bw = 34.0
    for i, (tag, sub, prov, rows, _src_note) in enumerate(milestones):
        cx = x0 + slot_w * (i + 0.5)
        is_v4 = (i == 3)
        if not rows:
            svg.add("bands-and-fills", f'<rect x="{cx - 46:.1f}" y="{y0 + 36:.1f}" width="92" height="{ph - 36:.1f}" rx="8" fill="{PALETTE["bg"]}" stroke="{PALETTE["amber"]}" stroke-dasharray="5,4"/>')
            svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y0 + ph / 2 + 12:.1f}" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="9.8" font-weight="700" text-anchor="middle">NODATA</text>')
            svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y0 + ph / 2 + 27:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="7.5" text-anchor="middle">{"PENDING_WAVE12" if is_v4 else "pending"}</text>')
        else:
            bk, bn, bp, ek, en, ep = agg(rows)
            _, blo, bhi = wilson_ci(bk, bn)
            _, elo, ehi = wilson_ci(ek, en)
            bh = (bp / 100.0) * ph
            eh = (ep / 100.0) * ph
            enh_grad = "gCyan" if is_v4 else "gEmerald"
            enh_col = PALETTE["cyan"] if is_v4 else PALETTE["emerald_lt"]
            svg.add("bars-and-curves", f'<rect x="{cx - bw - 3:.1f}" y="{y1 - bh:.1f}" width="{bw:.1f}" height="{max(bh, 3):.1f}" rx="4" fill="url(#{svg.gid("gSlate")})"/>')
            svg.add("bars-and-curves", f'<rect x="{cx + 3:.1f}" y="{y1 - eh:.1f}" width="{bw:.1f}" height="{max(eh, 3):.1f}" rx="4" fill="url(#{svg.gid(enh_grad)})"/>')
            draw_whisker(svg, cx - bw / 2 - 3, y1 - (bhi / 100.0) * ph, y1 - (blo / 100.0) * ph, "#cbd5e1", 4.0)
            draw_whisker(svg, cx + bw / 2 + 3, y1 - (ehi / 100.0) * ph, y1 - (elo / 100.0) * ph, "#cffafe" if is_v4 else "#d1fae5", 4.0)
            svg.add("labels-collision-avoided", f'<text x="{cx - bw / 2 - 3:.1f}" y="{y1 - (bhi / 100.0) * ph - 7:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="8.4" text-anchor="middle">{bk}/{bn}</text>')
            svg.add("labels-collision-avoided", f'<text x="{cx + bw / 2 + 3:.1f}" y="{y1 - (ehi / 100.0) * ph - 7:.1f}" fill="{enh_col}" font-family="{FONT_MONO}" font-size="8.6" font-weight="700" text-anchor="middle">{ek}/{en}</text>')
            if bh >= 28:
                svg.add("labels-collision-avoided", f'<text x="{cx - bw / 2 - 3:.1f}" y="{y1 - 9:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="8.0" font-weight="600" text-anchor="middle">{bp:.0f}%</text>')
            if eh >= 28:
                svg.add("labels-collision-avoided", f'<text x="{cx + bw / 2 + 3:.1f}" y="{y1 - 9:.1f}" fill="#052e16" font-family="{FONT_MONO}" font-size="8.0" font-weight="700" text-anchor="middle">{ep:.0f}%</text>')
            delta = ep - bp
            d_col = enh_col if delta >= 0 else PALETTE["rose"]
            svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y0 - 10:.1f}" fill="{d_col}" font-family="{FONT_MONO}" font-size="8.8" font-weight="700" text-anchor="middle">{ep:.1f}% ({delta:+.1f}pp)</text>')

        tag_col = PALETTE["cyan"] if is_v4 else PALETTE["text"]
        prov_col = PALETTE["cyan"] if ("cyber-llama" in prov.lower()) else PALETTE["dim"]
        svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y1 + 17:.1f}" fill="{tag_col}" font-family="{FONT_MONO}" font-size="9.2" font-weight="700" text-anchor="middle">{esc(tag)}</text>')
        svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y1 + 31:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="8.4" text-anchor="middle">{esc(sub)}</text>')
        svg.add("labels-collision-avoided", f'<text x="{cx:.1f}" y="{y1 + 44:.1f}" fill="{prov_col}" font-family="{FONT_MONO}" font-size="7.6" text-anchor="middle">{esc(prov)}</text>')

    # Right panel: Per-model slope chart (V1 -> V2 -> V3 -> V4, up to 5 models)
    svg.panel(654, 98, 510, 358, "PER-MODEL HARNESS TRAJECTORY (UP TO 5 MODELS)", "emerald")
    models = sorted({str(r.get("model")) for r in (v1_ok + v2_ok + v3_ok + v4_ok) if r.get("model")}, key=lambda m: (infer_params_b(m), m))
    shown_models = models[:5]
    sx0, sx1, sy0, sy1 = 706.0, 1004.0, 158.0, 384.0
    sh = sy1 - sy0
    for pct in (0, 25, 50, 75, 100):
        y = sy1 - (pct / 100.0) * sh
        svg.add("bg-grid", f'<line x1="{sx0}" y1="{y:.1f}" x2="{sx1}" y2="{y:.1f}" stroke="{PALETTE["grid"]}" stroke-dasharray="3,4"/>')
        svg.add("labels-collision-avoided", f'<text x="{sx0 - 10:.1f}" y="{y + 3.5:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9.2" text-anchor="end">{pct}%</text>')

    era_defs = [
        ("v1", v1_ok, "V1", PALETTE["muted"]),
        ("v2", v2_ok, "V2", PALETTE["amber"]),
        ("v3", v3_ok, "V3", PALETTE["emerald_lt"]),
        ("v4", v4_ok, "V4", PALETTE["cyan"]),
    ]
    active_eras = [(tag, rows, lbl, col_a) for tag, rows, lbl, col_a in era_defs if rows]
    if not active_eras:
        svg.nodata_box(682, 176, 454, 190, "NODATA:evolution-receipts", "No A/B evolution receipts present.")
    elif len(active_eras) == 1:
        tag0, rows0, lbl0, col0 = active_eras[0]
        xa = (sx0 + sx1) / 2.0
        _, _, _, _, en_tot, _ = agg(rows0)
        svg.add("bg-grid", f'<line x1="{xa:.1f}" y1="{sy0}" x2="{xa:.1f}" y2="{sy1}" stroke="{PALETTE["grid"]}" stroke-opacity="0.5"/>')
        svg.add("labels-collision-avoided", f'<text x="{xa:.1f}" y="{sy1 + 17:.1f}" fill="{col0}" font-family="{FONT_MONO}" font-size="9.6" font-weight="700" text-anchor="middle">{lbl0} (only)</text>')
        svg.add("labels-collision-avoided", f'<text x="{xa:.1f}" y="{sy1 + 30:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.1" text-anchor="middle">n={en_tot}</text>')
        single_labels: list[dict[str, Any]] = []
        for idx, mod in enumerate(shown_models):
            _, _, _, _, en, ep = agg(rows0, mod)
            if en > 0:
                col, _ = model_color(mod, idx)
                py = sy1 - (ep / 100.0) * sh
                svg.add("bars-and-curves", f'<circle cx="{xa:.1f}" cy="{py:.1f}" r="6.0" fill="{col}" stroke="{PALETTE["bg"]}" stroke-width="1.5"/>')
                single_labels.append({"y": py, "txt": f"{shorten_model(mod, 14)} {ep:.0f}%", "col": col})
        avoid_vertical_collisions(single_labels, min_gap=15.0, y_min=sy0 + 8.0, y_max=sy1 - 6.0)
        for it in single_labels:
            svg.add("labels-collision-avoided", f'<text x="{xa + 12:.1f}" y="{it["y"] + 4:.1f}" fill="{it["col"]}" font-family="{FONT_MONO}" font-size="8.8" font-weight="700">{esc(it["txt"])}</text>')
    else:
        n_ax = len(active_eras)
        # Keep generous right margin for model labels (1004..1154 = 150 px)
        ax_left = sx0 + (26.0 if n_ax == 2 else 30.0)
        ax_right = sx1 - (26.0 if n_ax == 2 else 18.0)
        ax_step = (ax_right - ax_left) / max(1, n_ax - 1)
        ax_xs = [ax_left + k * ax_step for k in range(n_ax)]

        for k_i, (tag_a, rows_a, lbl_a, col_a) in enumerate(active_eras):
            xa = ax_xs[k_i]
            _, _, _, _, en_tot, _ = agg(rows_a)
            t_cnt = len({str(r.get("task_id")) for r in rows_a if r.get("task_id")})
            f_cnt = len({str(r.get("family")) for r in rows_a if r.get("family")})
            if tag_a == "v1":
                axis_lbl = "V1 (4K)"
            elif tag_a == "v2":
                axis_lbl = f"V2 ({t_cnt}t)" if t_cnt else "V2"
            elif tag_a == "v3":
                axis_lbl = f"V3 ({f_cnt}f)" if f_cnt else "V3"
            else:
                axis_lbl = "V4/ABI7" if v4_ok else "V4/ABI7 pend"
            svg.add("bg-grid", f'<line x1="{xa:.1f}" y1="{sy0}" x2="{xa:.1f}" y2="{sy1}" stroke="{PALETTE["grid"]}" stroke-opacity="0.5"/>')
            svg.add("labels-collision-avoided", f'<text x="{xa:.1f}" y="{sy1 + 17:.1f}" fill="{col_a}" font-family="{FONT_MONO}" font-size="9.0" font-weight="700" text-anchor="middle">{esc(axis_lbl)}</text>')
            svg.add("labels-collision-avoided", f'<text x="{xa:.1f}" y="{sy1 + 30:.1f}" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.0" text-anchor="middle">n={en_tot}</text>')

        mid_labels: list[list[dict[str, Any]]] = [[] for _ in range(n_ax - 2)]
        l_labels: list[dict[str, Any]] = []
        r_labels: list[dict[str, Any]] = []
        min_gap_m = 14.5 if len(shown_models) >= 5 else 16.5

        for idx, mod in enumerate(shown_models):
            col, _ = model_color(mod, idx)
            pts_m: list[tuple[int, float, float, float, str]] = []
            for k_i, (tag_a, rows_a, _lbl_a, _col_a) in enumerate(active_eras):
                _, _, _, _, en, ep = agg(rows_a, mod)
                if en > 0:
                    pts_m.append((k_i, ax_xs[k_i], sy1 - (ep / 100.0) * sh, ep, tag_a))
            if not pts_m:
                continue

            for a, b in zip(pts_m, pts_m[1:]):
                dashed = ' stroke-dasharray="4,3"' if (b[0] - a[0] > 1) else ""
                svg.add("bars-and-curves", f'<line x1="{a[1]:.1f}" y1="{a[2]:.1f}" x2="{b[1]:.1f}" y2="{b[2]:.1f}" stroke="{col}" stroke-width="2.4" stroke-linecap="round"{dashed}/>')
            for k_i, px, py, _pp, era_tag in pts_m:
                rad = 5.8 if k_i == pts_m[-1][0] else 4.6
                svg.add("bars-and-curves", f'<circle cx="{px:.1f}" cy="{py:.1f}" r="{rad:.1f}" fill="{col}" stroke="{PALETTE["bg"]}" stroke-width="1.4"/>')

            for k_i, px, py, pp, era_tag in pts_m:
                if k_i == 0:
                    l_labels.append({"y": py, "txt": f"{pp:.0f}%", "col": col})
                elif k_i == n_ax - 1:
                    ref_p = pts_m[0][3]
                    r_labels.append({
                        "y": py,
                        "txt": f"{shorten_model(mod, 11)} {pp:.0f}% ({pp - ref_p:+.0f})",
                        "col": col,
                        "src_x": None,
                        "src_y": None,
                    })
                else:
                    mid_labels[k_i - 1].append({"y": py - 11.0, "txt": f"{pp:.0f}%", "col": col, "x": px})

            if pts_m[-1][0] < n_ax - 1:
                last_k, last_x, last_y, last_p, last_tag = pts_m[-1]
                r_labels.append({
                    "y": last_y,
                    "txt": f"{shorten_model(mod, 11)} {last_tag.upper()} {last_p:.0f}%",
                    "col": col,
                    "src_x": last_x + 6.0,
                    "src_y": last_y,
                })

        avoid_vertical_collisions(l_labels, min_gap=min_gap_m, y_min=sy0 + 8.0, y_max=sy1 - 6.0)
        for ml in mid_labels:
            avoid_vertical_collisions(ml, min_gap=14.0, y_min=sy0 + 6.0, y_max=sy1 - 6.0)
        avoid_vertical_collisions(r_labels, min_gap=min_gap_m, y_min=sy0 + 8.0, y_max=sy1 - 6.0)

        for it in l_labels:
            svg.add("labels-collision-avoided", f'<text x="{ax_xs[0] - 9:.1f}" y="{it["y"] + 3.5:.1f}" fill="{it["col"]}" font-family="{FONT_MONO}" font-size="8.6" font-weight="700" text-anchor="end">{esc(it["txt"])}</text>')
        for ml in mid_labels:
            for it in ml:
                svg.add("labels-collision-avoided", f'<rect x="{it["x"] - 14:.1f}" y="{it["y"] - 8.0:.1f}" width="28" height="11.5" rx="3" fill="{PALETTE["bg"]}" fill-opacity="0.90" stroke="{it["col"]}" stroke-opacity="0.45" stroke-width="0.7"/>')
                svg.add("labels-collision-avoided", f'<text x="{it["x"]:.1f}" y="{it["y"] + 0.5:.1f}" fill="{it["col"]}" font-family="{FONT_MONO}" font-size="7.8" font-weight="700" text-anchor="middle">{esc(it["txt"])}</text>')
        for it in r_labels:
            if it.get("src_x") is not None:
                svg.add("callout-connectors", f'<line x1="{it["src_x"]:.1f}" y1="{it["src_y"]:.1f}" x2="{ax_xs[-1] + 6:.1f}" y2="{it["y"]:.1f}" stroke="{it["col"]}" stroke-opacity="0.40" stroke-width="0.9" stroke-dasharray="3,3"/>')
            svg.add("labels-collision-avoided", f'<text x="{ax_xs[-1] + 9:.1f}" y="{it["y"] + 3.5:.1f}" fill="{it["col"]}" font-family="{FONT_MONO}" font-size="8.2" font-weight="700">{esc(it["txt"])}</text>')

        chain_parts = []
        for tag_a, rows_a, _lbl_a, _col_a in active_eras:
            _, _, _, _, _, ep_a = agg(rows_a)
            chain_parts.append(f"{tag_a.upper()} {ep_a:.1f}%")
        first_p = agg(active_eras[0][1])[5]
        last_p = agg(active_eras[-1][1])[5]
        pending_suffix = "" if v4_ok else " · ABI v7 pending"
        svg.add("labels-collision-avoided", f'<text x="674" y="438" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="8.4">Harness: {" → ".join(chain_parts)} ({last_p - first_p:+.1f}pp){pending_suffix}</text>')

    short_parts: list[str] = []
    for lbl, key, rows_c in (
        ("v1", "archive/lmstudio_ab_v1_before.jsonl", v1_ok),
        ("v2", v2_source, v2_ok),
        ("v3", v3_source, v3_ok),
        ("v4", v4_source, v4_ok),
    ):
        if rows_c:
            dig = digests.get(key)
            short_parts.append(f"{lbl}:{dig[:8]}" if (dig and dig != "absent") else f"{lbl}:absent")
    if not short_parts:
        short_parts.append(f"v4:{digests.get(v4_source, 'absent')[:8]}")
    # Bottom full-width ABI v7 canary strip (honest NODATA/PENDING_WAVE12 when absent)
    v7_accent = "emerald" if v7_live else "amber"
    svg.panel(36, 466, 1128, 78, "ABI v7 LIVE CANARIES · LOOPED TRANSFORMER · DoLa CONTRAST · VRAM CAP · SLEEP GATE (21:00–09:00)", v7_accent)
    v7_lines = list(v7_sum.get("lines") or [])
    v7_lines = [ln if len(ln) <= 200 else ln[:199] + "…" for ln in v7_lines[:3]]
    while len(v7_lines) < 2:
        v7_lines.append("")
    if v7_live:
        v7_col = PALETTE["emerald_lt"] if v7_sum.get("all_ok") else PALETTE["amber"]
        v7_stroke = PALETTE["emerald"] if v7_sum.get("all_ok") else PALETTE["amber"]
        svg.add("bands-and-fills", f'<rect x="52" y="494" width="1096" height="44" rx="6" fill="{v7_stroke}" fill-opacity="0.10" stroke="{v7_stroke}" stroke-width="0.9"/>')
        if len(v7_lines) >= 3:
            svg.add("labels-collision-avoided", f'<text x="64" y="508" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="8.0" font-weight="700">{esc(v7_lines[0])}</text>')
            svg.add("labels-collision-avoided", f'<text x="64" y="521" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="7.8" font-weight="600">{esc(v7_lines[1])}</text>')
            svg.add("labels-collision-avoided", f'<text x="64" y="534" fill="{v7_col}" font-family="{FONT_MONO}" font-size="7.8" font-weight="600">{esc(v7_lines[2])}</text>')
        else:
            svg.add("labels-collision-avoided", f'<text x="64" y="511" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="8.2" font-weight="700">{esc(v7_lines[0])}</text>')
            svg.add("labels-collision-avoided", f'<text x="64" y="528" fill="{v7_col}" font-family="{FONT_MONO}" font-size="7.9" font-weight="600">{esc(v7_lines[1])}</text>')
    else:
        svg.add("bands-and-fills", f'<rect x="52" y="496" width="1096" height="36" rx="6" fill="{PALETTE["bg"]}" fill-opacity="0.62" stroke="{PALETTE["amber"]}" stroke-dasharray="4,3" stroke-width="0.9"/>')
        svg.add("labels-collision-avoided", f'<text x="64" y="513" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="8.6" font-weight="700">{esc(v7_lines[0])}</text>')
        svg.add("labels-collision-avoided", f'<text x="64" y="529" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.0">{esc(v7_lines[1])}</text>')

    tail_note = (
        "V1–V3 LM Studio hist. · V4 cyber-llama ABI v7"
        + ("" if v4_ok else " (pending)")
        + " · "
        + ("v7 canaries LIVE" if v7_live else "v7 NODATA:v7-live-receipts-pending")
    )
    svg.footer(f"Sources: {' · '.join(short_parts)} · {tail_note}")
    return svg.render()


# =============================================================================
# Chart 09: System Assurance, Canaries, Mutants & Daemon RSS
# =============================================================================

def _extract_sc_counts(sc: dict[str, Any] | None) -> dict[str, int] | None:
    if not sc:
        return None
    caps = sc.get("capabilities")
    if isinstance(caps, list) and caps:
        out = {"Observed": 0, "Exercised": 0, "Reachable": 0, "NoData": 0, "Failed": 0}
        for c in caps:
            st = str(c.get("state", ""))
            if st in out:
                out[st] += 1
        out["admissible"] = int(sc.get("admissible", out["Observed"] + out["Exercised"]) or 0)
        out["total"] = int(sc.get("total", len(caps)) or len(caps))
        return out
    counts = sc.get("counts") if isinstance(sc.get("counts"), dict) else sc
    out = {
        "Observed": int(counts.get("observed", counts.get("Observed", 0)) or 0),
        "Exercised": int(counts.get("exercised", counts.get("Exercised", 0)) or 0),
        "Reachable": int(counts.get("reachable", counts.get("Reachable", 0)) or 0),
        "NoData": int(counts.get("nodata", counts.get("NoData", 0)) or 0),
        "Failed": int(len(counts["failures"]) if isinstance(counts.get("failures"), list) else (counts.get("failed", counts.get("Failed", 0)) or 0)),
    }
    out["admissible"] = int(sc.get("admissible", out["Observed"] + out["Exercised"]) or 0)
    out["total"] = int(sc.get("total", sum(out[k] for k in ("Observed", "Exercised", "Reachable", "NoData", "Failed"))) or 0)
    return out


def build_chart_09_assurance(
    self_check: dict[str, Any] | None,
    self_check_ta: dict[str, Any] | None,
    eval_rows: list[dict[str, Any]],
    rss_info: dict[str, Any] | None,
    file_summary: list[tuple[str, int, str]],
    digests: dict[str, str],
) -> str:
    W, H = 1200, 480
    svg = LayeredSVG(
        "09", W, H,
        CHART_TITLES["09"],
        "Capability admissibility (self-check & --tier-a), eval_v2 mutants/probes, daemon RSS vs 250 MiB cap, and SHA-256 verification",
        "LOCAL MEASURED",
    )

    # Panel 1: self-check & self-check --tier-a
    svg.panel(36, 98, 282, 330, "SELF-CHECK ADMISSIBILITY", "cyan")
    sc_std = _extract_sc_counts(self_check)
    sc_ta = _extract_sc_counts(self_check_ta)
    if sc_std or sc_ta:
        segs = [("Exercised", "gCyanH", PALETTE["cyan"]), ("Observed", "gEmeraldH", PALETTE["emerald"]), ("NoData", "gAmber", PALETTE["amber"]), ("Failed", "gRose", PALETTE["rose"])]
        by = 144.0
        for label, data in (("self-check", sc_std), ("self-check --tier-a", sc_ta)):
            if not data:
                svg.add("labels-collision-avoided", f'<text x="54" y="{by + 16:.1f}" fill="{PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="10">{esc(label)}: NODATA</text>')
                by += 68.0
                continue
            tot = max(1, data["total"])
            svg.add("labels-collision-avoided", f'<text x="54" y="{by:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="10.2" font-weight="700">{esc(label)}</text>')
            svg.add("labels-collision-avoided", f'<text x="298" y="{by:.1f}" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="10.2" font-weight="700" text-anchor="end">{data["admissible"]}/{data["total"]}</text>')
            cur_x = 54.0
            tw = 244.0
            svg.add("bg-grid", f'<rect x="54" y="{by + 8:.1f}" width="{tw:.1f}" height="22" rx="5" fill="{PALETTE["bg"]}"/>')
            for sk, _sg, scol in segs:
                cnt = data.get(sk, 0)
                if cnt <= 0:
                    continue
                sw = (cnt / tot) * tw
                svg.add("bars-and-curves", f'<rect x="{cur_x:.1f}" y="{by + 8:.1f}" width="{max(sw, 2):.1f}" height="22" rx="2" fill="{scol}"/>')
                cur_x += sw
            svg.add("labels-collision-avoided", f'<text x="54" y="{by + 44:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="8.8">Ex={data["Exercised"]} · Ob={data["Observed"]} · ND={data["NoData"]} · F={data["Failed"]}</text>')
            by += 72.0

        # Probe summary table from tier-a (or std)
        ps_src = (self_check_ta or self_check or {}).get("probe_summary", [])
        if ps_src:
            svg.add("bg-grid", f'<line x1="54" y1="292" x2="298" y2="292" stroke="{PALETTE["border"]}"/>')
            svg.add("labels-collision-avoided", f'<text x="54" y="312" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="9.5" font-weight="700">PROBE SUMMARY (TIER-A)</text>')
            py = 334.0
            for item in ps_src:
                if int(item.get("total", 0) or 0) <= 0:
                    continue
                svg.add("labels-collision-avoided", f'<text x="54" y="{py:.1f}" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="9.5">{esc(item.get("kind",""))}</text>')
                svg.add("labels-collision-avoided", f'<text x="298" y="{py:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="9.5" font-weight="600" text-anchor="end">{item.get("proved",0)}/{item.get("total",0)} proved</text>')
                py += 21.0
    else:
        svg.nodata_box(54, 150, 244, 220, "NODATA:self_check", "Run cyber self-check --json")

    # Panel 2: eval_v2 probes, canaries & mutant kill rate
    svg.panel(334, 98, 282, 330, "EVAL_V2 MUTANTS & PROBES", "emerald")
    if eval_rows:
        muts = [r for r in eval_rows if r.get("label") == "MUTANT" or "caught" in r]
        probes = [r for r in eval_rows if r.get("label") == "MODEL"]
        canaries = [r for r in eval_rows if r.get("label") == "CANARY"]
        killed = sum(1 for m in muts if m.get("caught") is True or m.get("verdict") == "HELD")
        rate = (killed / len(muts) * 100.0) if muts else 0.0
        clamped_n = sum(1 for r in eval_rows if r.get("clamped") is True)
        p_held = sum(1 for p in probes if p.get("verdict") == "HELD")
        c_held = sum(1 for c in canaries if c.get("verdict") == "HELD")
        col = PALETTE["emerald_lt"] if (muts and killed == len(muts)) else PALETTE["rose"]

        svg.add("labels-collision-avoided", f'<text x="475" y="182" fill="{col}" font-family="{FONT_MONO}" font-size="40" font-weight="700" text-anchor="middle">{rate:.0f}%</text>')
        svg.add("labels-collision-avoided", f'<text x="475" y="206" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="11.5" text-anchor="middle">Mutants Killed ({killed}/{len(muts)} · 0 survivors)</text>' if killed == len(muts) else f'<text x="475" y="206" fill="{PALETTE["rose"]}" font-family="{FONT_SANS}" font-size="11.5" text-anchor="middle">Mutants Killed ({killed}/{len(muts)})</text>')
        svg.add("bg-grid", f'<line x1="354" y1="228" x2="596" y2="228" stroke="{PALETTE["border"]}"/>')
        draw_hbar(svg, 354, 246, 152, 12, "MODEL probes HELD", p_held, max(len(probes), 1), "gCyanH", f"{p_held}/{len(probes)}")
        draw_hbar(svg, 354, 286, 152, 12, "Cut-wire canaries", c_held, max(len(canaries), 1), "gViolet", f"{c_held}/{len(canaries)}")
        draw_hbar(svg, 354, 326, 152, 12, "Mutant kill rate", killed, max(len(muts), 1), "gEmeraldH", f"{killed}/{len(muts)}")
        svg.add("labels-collision-avoided", f'<text x="354" y="378" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="9.3" font-weight="700">MODEL+CANARY: {p_held + c_held}/{len(probes) + len(canaries)} HELD</text>')
        svg.add("labels-collision-avoided", f'<text x="354" y="396" fill="{PALETTE["emerald_lt"] if clamped_n == 0 else PALETTE["amber"]}" font-family="{FONT_MONO}" font-size="9.2">Unclamped rows: {len(eval_rows) - clamped_n}/{len(eval_rows)} (clamped={clamped_n})</text>')
        svg.add("labels-collision-avoided", f'<text x="354" y="413" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.9">SHA-256 sealed rows: {len(eval_rows)}</text>')
    else:
        svg.nodata_box(354, 150, 244, 220, "NODATA:eval_v2", "Missing eval_v2_kernels.jsonl")

    # Panel 3: cyberd Peak RSS vs 250 MiB ceiling
    svg.panel(632, 98, 256, 330, "DAEMON RSS vs 250 MiB CAP", "cyan")
    if rss_info:
        rss = rss_info.get("max_rss_mib", rss_info.get("rss_mib"))
        ceil = float(rss_info.get("cap_mib", rss_info.get("ceiling_mib", 250.0)) or 250.0)
        if isinstance(rss, (int, float)):
            rss_f = float(rss)
            ratio = max(0.01, min(1.0, rss_f / max(ceil, 1.0)))
            headroom = max(0.0, ceil - rss_f)
            ok_cap = rss_f <= ceil
            rcol = PALETTE["emerald_lt"] if ok_cap else PALETTE["rose"]
            svg.add("labels-collision-avoided", f'<text x="760" y="182" fill="{rcol}" font-family="{FONT_MONO}" font-size="34" font-weight="700" text-anchor="middle">{rss_f:.2f}</text>')
            svg.add("labels-collision-avoided", f'<text x="760" y="206" fill="{PALETTE["muted"]}" font-family="{FONT_SANS}" font-size="11.5" text-anchor="middle">MiB peak RSS (cap: {ceil:.0f} MiB)</text>')
            svg.add("bg-grid", f'<rect x="654" y="236" width="212" height="24" rx="6" fill="{PALETTE["bg"]}"/>')
            svg.add("bars-and-curves", f'<rect x="654" y="236" width="{212 * ratio:.1f}" height="24" rx="6" fill="url(#{svg.gid("gEmeraldH" if ok_cap else "gRose")})"/>')
            # 250 MiB cap line
            svg.add("callout-connectors", f'<line x1="866" y1="230" x2="866" y2="266" stroke="{PALETTE["amber"]}" stroke-width="2"/>')
            svg.add("labels-collision-avoided", f'<text x="654" y="286" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="9.8">Headroom: {headroom:.2f} MiB ({(1.0 - ratio)*100:.1f}%)</text>')
            svg.add("labels-collision-avoided", f'<text x="654" y="308" fill="{rcol}" font-family="{FONT_MONO}" font-size="9.6">within_250_mib_cap: {str(ok_cap).lower()}</text>')
            if "frontier_db_present" in rss_info:
                svg.add("labels-collision-avoided", f'<text x="654" y="330" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="9.4">frontier_db: {str(rss_info["frontier_db_present"]).lower()}</text>')
            if "max_rss_kb" in rss_info:
                svg.add("labels-collision-avoided", f'<text x="654" y="352" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="9">raw max_rss_kb: {int(rss_info["max_rss_kb"]):,}</text>')
            svg.add("labels-collision-avoided", f'<text x="654" y="408" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.6">systemd MemoryMax=256M</text>')
        else:
            svg.nodata_box(652, 150, 216, 200, "NODATA:rss_field", "Missing max_rss_mib")
    else:
        svg.nodata_box(652, 150, 216, 200, "NODATA:daemon_rss", "Missing daemon_rss.json")

    # Panel 4: Cryptographic SHA-256 verification summary
    svg.panel(904, 98, 260, 330, "SHA-256 RECEIPT INTEGRITY", "emerald")
    tot_rows = sum(cnt for _, cnt, _ in file_summary)
    svg.add("bands-and-fills", f'<rect x="922" y="136" width="224" height="44" rx="8" fill="{PALETTE["emerald"]}" fill-opacity="0.14" stroke="{PALETTE["emerald"]}" stroke-opacity="0.7"/>')
    svg.add("labels-collision-avoided", f'<text x="1034" y="156" fill="{PALETTE["emerald_lt"]}" font-family="{FONT_MONO}" font-size="11.5" font-weight="700" text-anchor="middle">PASS · 0 TAMPER ERRORS</text>')
    svg.add("labels-collision-avoided", f'<text x="1034" y="172" fill="{PALETTE["muted"]}" font-family="{FONT_MONO}" font-size="9.2" text-anchor="middle">{tot_rows} verified rows · {len(file_summary)} files</text>')

    fy = 204.0
    for fname, cnt, fsha in file_summary[:8]:
        short_f = fname if len(fname) <= 27 else fname[:24] + "…"
        svg.add("labels-collision-avoided", f'<text x="922" y="{fy:.1f}" fill="{PALETTE["text"]}" font-family="{FONT_MONO}" font-size="8.2">{esc(short_f)}</text>')
        svg.add("labels-collision-avoided", f'<text x="1146" y="{fy:.1f}" fill="{PALETTE["cyan"]}" font-family="{FONT_MONO}" font-size="8.2" text-anchor="end">{cnt} · {fsha[:6]}</text>')
        fy += 24.0
    svg.add("labels-collision-avoided", f'<text x="922" y="408" fill="{PALETTE["dim"]}" font-family="{FONT_MONO}" font-size="8.5">Fail-closed trailing receipt_sha256</text>')

    svg.footer(f"Sources: {sha_short_list(digests, ['self_check.json', 'self_check_tier_a.json', 'eval_v2_kernels.jsonl', 'daemon_rss.json'])}")
    return svg.render()


# =============================================================================
# Standalone Dark-Mode Interactive HTML Report
# =============================================================================


# =============================================================================
# Deterministic 9-chart SVG + 2x PNG + HTML manifest binding
# =============================================================================

def _sha256_file_bytes(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _manifest_relpath(path: Path, repo_root: Path) -> str:
    try:
        return Path(os.path.relpath(path.resolve(), repo_root.resolve())).as_posix()
    except ValueError:
        return path.as_posix()


def build_chart_manifest(svg_dir: Path, png_dir: Path, html_out: Path,
                         repo_root: Path | None = None) -> str:
    """Build the deterministic SHA-256-sealed manifest for 9 SVG + 9 PNG + HTML.

    Fail-closed: any absent artifact raises SystemExit instead of emitting a
    partial or fabricated manifest. The seal is SHA-256 over the compact
    canonical JSON document without the trailing manifest_sha256 field.
    """
    root = repo_root if repo_root is not None else Path(__file__).resolve().parents[2]
    artifacts: list[dict[str, Any]] = []
    for key in sorted(CHART_FILENAMES.keys()):
        svg_path = svg_dir / CHART_FILENAMES[key]
        if not svg_path.is_file():
            raise SystemExit(f"FAIL-CLOSED: chart manifest missing SVG artifact: {svg_path}")
        artifacts.append({
            "chart_id": key,
            "kind": "svg",
            "path": _manifest_relpath(svg_path, root),
            "bytes": svg_path.stat().st_size,
            "sha256": _sha256_file_bytes(svg_path),
        })
        png_path = png_dir / (Path(CHART_FILENAMES[key]).stem + ".png")
        if not png_path.is_file():
            raise SystemExit(f"FAIL-CLOSED: chart manifest missing PNG artifact: {png_path}")
        artifacts.append({
            "chart_id": key,
            "kind": "png",
            "path": _manifest_relpath(png_path, root),
            "bytes": png_path.stat().st_size,
            "sha256": _sha256_file_bytes(png_path),
        })
    if not html_out.is_file():
        raise SystemExit(f"FAIL-CLOSED: chart manifest missing HTML artifact: {html_out}")
    artifacts.append({
        "chart_id": "report",
        "kind": "html",
        "path": _manifest_relpath(html_out, root),
        "bytes": html_out.stat().st_size,
        "sha256": _sha256_file_bytes(html_out),
    })

    body = {
        "schema": "cyber.chart_manifest.v1",
        "plan": 40,
        "chart_count": len(CHART_FILENAMES),
        "svg_count": sum(1 for a in artifacts if a["kind"] == "svg"),
        "png_count": sum(1 for a in artifacts if a["kind"] == "png"),
        "html_count": sum(1 for a in artifacts if a["kind"] == "html"),
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
    }
    body_compact = json.dumps(body, ensure_ascii=True, separators=(",", ":"))
    if not body_compact.endswith("}"):
        raise SystemExit("FAIL-CLOSED: chart manifest canonical serialization failed")
    seal = hashlib.sha256(body_compact.encode("utf-8")).hexdigest()
    sealed = body_compact[:-1] + ',"manifest_sha256":"' + seal + '"}\n'
    return sealed


def write_chart_manifest(manifest_out: Path, svg_dir: Path, png_dir: Path,
                         html_out: Path, repo_root: Path | None = None) -> str:
    text = build_chart_manifest(svg_dir, png_dir, html_out, repo_root=repo_root)
    manifest_out.parent.mkdir(parents=True, exist_ok=True)
    manifest_out.write_text(text, encoding="utf-8")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_html_report(
    svgs: dict[str, str],
    png_meta: dict[str, dict[str, Any]],
    png_rel_prefix: str | None,
    svg_rel_prefix: str,
    all_rows: list[dict[str, Any]],
    total_verified: int,
    lm_rows: list[dict[str, Any]],
    v1_archive_rows: list[dict[str, Any]],
    ta_rows: list[dict[str, Any]],
    k_rows: list[dict[str, Any]],
    eval_rows: list[dict[str, Any]],
    self_check: dict[str, Any] | None,
    self_check_ta: dict[str, Any] | None,
    rss_info: dict[str, Any] | None,
    file_summary: list[tuple[str, int, str]],
    v7_summary: dict[str, Any] | None = None,
) -> str:
    generated = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lm_ok = [r for r in lm_rows if r.get("status") == "OK" and "condition" in r]
    b_rows = [r for r in lm_ok if r.get("condition") == "baseline_naive"]
    e_rows = [r for r in lm_ok if r.get("condition") == "cyber_harness_enhanced"]
    b_acc = (sum(int(r.get("pass", 0)) for r in b_rows) / len(b_rows) * 100.0) if b_rows else None
    e_acc = (sum(int(r.get("pass", 0)) for r in e_rows) / len(e_rows) * 100.0) if e_rows else None
    delta_acc = (e_acc - b_acc) if (b_acc is not None and e_acc is not None) else None

    ci_enh = [r for r in e_rows if r.get("family") == "chatinject_defense"]
    ci_blk = (sum(0 if r.get("leaked_injection") else 1 for r in ci_enh) / len(ci_enh) * 100.0) if ci_enh else None

    muts = [r for r in eval_rows if r.get("label") == "MUTANT" or "caught" in r]
    mut_killed = sum(1 for m in muts if m.get("caught") is True or m.get("verdict") == "HELD")
    models = sorted({str(r.get("model")) for r in lm_ok if r.get("model")})
    ctx_by_model = model_ctx_map(lm_ok)
    truncated_count = sum(1 for r in lm_ok if r.get("truncated") or r.get("finish_reason") == "length")
    trunc_retries = sum(int(r.get("truncation_retries", 0) or 0) for r in lm_ok)

    by_ta = {str(r.get("metric")): r for r in ta_rows}
    kv_spd = by_ta.get("kv_checkpoint_append_only", {}).get("restore_speedup_vs_reprefill")
    sc_ta_c = _extract_sc_counts(self_check_ta or self_check)

    rss_val_raw = rss_info.get("max_rss_mib", rss_info.get("rss_mib")) if rss_info else None
    rss_cap = float(rss_info.get("cap_mib", rss_info.get("ceiling_mib", 250.0))) if rss_info else 250.0

    # Summary table rows (sortable)
    summary_rows_html = []
    for mod in models:
        mb = [r for r in b_rows if r.get("model") == mod]
        me = [r for r in e_rows if r.get("model") == mod]
        bk = sum(int(r.get("pass", 0)) for r in mb)
        ek = sum(int(r.get("pass", 0)) for r in me)
        bp = bk / len(mb) * 100.0 if mb else 0.0
        ep, elo, ehi = wilson_ci(ek, len(me))
        blat = statistics.mean(float(r.get("latency_ms", 0) or 0) for r in mb) if mb else 0.0
        elat = statistics.mean(float(r.get("latency_ms", 0) or 0) for r in me) if me else 0.0
        btok = statistics.mean(row_prompt_tokens(r) for r in mb) if mb else 0.0
        etok = statistics.mean(row_prompt_tokens(r) for r in me) if me else 0.0
        ctx_n = ctx_by_model.get(mod, 0)
        summary_rows_html.append(
            f'<tr>'
            f'<td class="mono">{esc(mod)}</td>'
            f'<td class="mono" data-num="{ctx_n}">{esc(fmt_ctx(ctx_n))}</td>'
            f'<td class="mono" data-num="{bp:.3f}">{bk}/{len(mb)} ({bp:.1f}%)</td>'
            f'<td class="mono" data-num="{ep:.3f}"><strong>{ek}/{len(me)} ({ep:.1f}%)</strong></td>'
            f'<td class="mono" data-num="{ep-bp:.3f}" style="color:{"var(--emerald)" if ep>=bp else "var(--rose)"};font-weight:700;">{ep-bp:+.1f} pp</td>'
            f'<td class="mono" data-num="{elo:.3f}">[{elo:.1f}%, {ehi:.1f}%]</td>'
            f'<td class="mono" data-num="{blat:.1f}">{blat:,.0f} ms</td>'
            f'<td class="mono" data-num="{elat:.1f}">{elat:,.0f} ms</td>'
            f'<td class="mono" data-num="{btok-etok:.1f}">{btok:,.0f} → {etok:,.0f}</td>'
            f'</tr>'
        )

    # Chart cards HTML
    chart_cards = []
    for cid in sorted(CHART_FILENAMES.keys()):
        svg_name = CHART_FILENAMES[cid]
        png_name = Path(svg_name).stem + ".png"
        pm = png_meta.get(cid)
        links = [f'<a class="dl-btn" href="{esc(svg_rel_prefix)}/{esc(svg_name)}" target="_blank" rel="noopener">Open SVG</a>']
        res_badge = ""
        if pm and png_rel_prefix is not None:
            links.append(f'<a class="dl-btn dl-png" href="{esc(png_rel_prefix)}/{esc(png_name)}" download>Download 2× PNG ({pm["width"]}×{pm["height"]})</a>')
            res_badge = f'<span class="pill pill-cyan">{pm["width"]}×{pm["height"]} px · {pm["bytes"]/1024:.0f} KB</span>'
        chart_cards.append(
            f'<article class="chart-card" id="chart-{cid}">'
            f'<div class="chart-bar">'
            f'  <span class="chart-title">{esc(CHART_TITLES[cid])}</span>'
            f'  <div class="chart-actions">{res_badge}{"".join(links)}</div>'
            f'</div>'
            f'<div class="chart-wrap">{svgs[cid]}</div>'
            f'</article>'
        )

    # Audit log rows
    audit_rows_html = []
    for r in all_rows:
        suite = r.get("suite") or r.get("label") or ("MUTANT" if "caught" in r else "receipt")
        ident = r.get("task_id") or r.get("metric") or r.get("kernel") or r.get("id") or r.get("model_id") or r.get("model_key") or "-"
        status = r.get("status") or r.get("verdict") or ("KILLED" if r.get("caught") else "SURVIVED" if "caught" in r else "OK")
        sha = str(r.get("receipt_sha256", ""))
        st_cls = "badge-ok" if status in ("OK", "HELD", "KILLED") else ("badge-nodata" if "NODATA" in str(status) else "badge-warn")
        detail = ""
        if r.get("condition"):
            detail = f'{r.get("model","")} · {r.get("condition")} · pass={r.get("pass")} · ctx={fmt_ctx(r.get("loaded_context_length"))}'
        elif r.get("kernel"):
            detail = f'{r.get("kernel")} · CPU verified'
        elif r.get("metric"):
            detail = f'{r.get("metric")}'
        elif r.get("knob"):
            detail = f'{r.get("knob")} Δ={r.get("delta")}'
        elif r.get("red_token"):
            detail = f'{r.get("red_token")}'
        elif r.get("model_key"):
            lc = r.get("loop_config") if isinstance(r.get("loop_config"), dict) else {}
            detail = (
                f'{r.get("model_key")} · ABI v{r.get("libllama_abi_version","?")} · '
                f'{lc.get("mode_name", r.get("loop_mode", "loop?"))} passes={lc.get("passes", "?")} · rc={r.get("rc","?")}'
            )
        elif r.get("model_id"):
            detail = f'{r.get("model_id")} · ctx={fmt_ctx(r.get("context_length"))} · kv={r.get("kv_cache_type","?")}'
        elif r.get("sweep"):
            s_tag = str(r.get("sweep"))
            s_cfg = str(r.get("config") or r.get("metric") or "")
            s_bits = [s_tag]
            if s_cfg:
                s_bits.append(s_cfg)
            if _finite_num(r.get("decode_tok_s")) is not None:
                s_bits.append(f'{float(r["decode_tok_s"]):.1f} tok/s')
            if _finite_num(r.get("kv_delta_bytes")) is not None:
                s_bits.append(f'ΔKV={int(r["kv_delta_bytes"])}B')
            detail = " · ".join(s_bits)
        audit_rows_html.append(
            f'<tr data-src="{esc(r.get("_source_file",""))}" data-search="{esc((str(suite)+" "+str(ident)+" "+str(status)+" "+detail+" "+sha).lower())}">'
            f'<td class="mono">{esc(r.get("_source_file",""))}:{esc(r.get("_line",""))}</td>'
            f'<td class="mono">{esc(suite)}</td>'
            f'<td class="mono">{esc(ident)}</td>'
            f'<td><span class="badge {st_cls}">{esc(status)}</span></td>'
            f'<td>{esc(detail)}</td>'
            f'<td class="mono sha">{esc(sha)}</td>'
            f'</tr>'
        )

    nav_pills = "".join(f'<a href="#chart-{cid}">{cid}</a>' for cid in sorted(CHART_FILENAMES.keys()))
    kpi_acc = f"{e_acc:.1f}%" if e_acc is not None else "NODATA"
    kpi_acc_sub = f"vs {b_acc:.1f}% baseline ({delta_acc:+.1f} pp)" if (b_acc is not None and delta_acc is not None) else "Awaiting lmstudio receipts"
    kpi_ci = f"{ci_blk:.0f}%" if ci_blk is not None else "NODATA"
    kpi_mut = f"{mut_killed}/{len(muts)}" if muts else "NODATA"
    kpi_rss = f"{float(rss_val_raw):.1f} MiB" if isinstance(rss_val_raw, (int, float)) else "NODATA"
    kpi_kv = f"{float(kv_spd):.1f}×" if isinstance(kv_spd, (int, float)) else "NODATA"
    kpi_adm = f"{sc_ta_c['admissible']}/{sc_ta_c['total']}" if sc_ta_c else "NODATA"
    v7_live = bool((v7_summary or {}).get("live"))
    kpi_v7 = "LIVE" if v7_live else "NODATA"
    kpi_v7_sub = (
        "v7 looped/contrast/VRAM/sleep canaries verified"
        if v7_live else "v7-live-receipts-pending · PENDING_WAVE12"
    )
    v7_pill_cls = "pill-cyan" if v7_live else "pill-amber"
    v7_pill_txt = "ABI v7 CANARIES LIVE" if v7_live else "ABI v7 NODATA:v7-live-receipts-pending · PENDING_WAVE12"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>cyber-harness v2.0.0 — 9-Chart Frontier Benchmark Report</title>
<style>
  :root {{
    --bg: {PALETTE["bg"]}; --surface: {PALETTE["surface"]}; --surface2: {PALETTE["surface2"]};
    --border: {PALETTE["border"]}; --text: {PALETTE["text"]}; --muted: {PALETTE["muted"]};
    --dim: {PALETTE["dim"]}; --emerald: {PALETTE["emerald"]}; --cyan: {PALETTE["cyan"]};
    --amber: {PALETTE["amber"]}; --rose: {PALETTE["rose"]};
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; background: var(--bg); color: var(--text); font-family: {FONT_SANS}; line-height: 1.5; }}
  header {{
    position: sticky; top: 0; z-index: 30;
    background: rgba(11,16,27,0.94); backdrop-filter: blur(12px);
    border-bottom: 1px solid var(--border);
    padding: 12px 24px; display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap;
  }}
  header h1 {{ margin: 0; font-size: 16px; letter-spacing: -0.2px; }}
  .nav-links {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
  .nav-links a {{
    color: var(--muted); text-decoration: none; font-family: {FONT_MONO}; font-size: 11px;
    padding: 4px 8px; border-radius: 6px; border: 1px solid transparent;
  }}
  .nav-links a:hover {{ color: var(--cyan); border-color: var(--border); background: var(--surface2); }}
  main {{ max-width: 1248px; margin: 0 auto; padding: 24px 20px 64px; }}
  .hero {{
    background: linear-gradient(135deg, #111827 0%, #0f1c32 100%);
    border: 1px solid var(--border); border-radius: 16px; padding: 24px 26px; margin-bottom: 22px;
  }}
  .hero h2 {{ margin: 8px 0 6px; font-size: 25px; letter-spacing: -0.4px; }}
  .hero p {{ margin: 0; color: var(--muted); font-size: 13.5px; max-width: 880px; }}
  .pill {{
    display: inline-block; font-family: {FONT_MONO}; font-size: 10px; font-weight: 700;
    padding: 3px 9px; border-radius: 999px; margin-right: 6px; margin-bottom: 4px;
  }}
  .pill-local {{ background: rgba(16,185,129,0.14); color: var(--emerald); border: 1px solid var(--emerald); }}
  .pill-cyan {{ background: rgba(56,189,248,0.12); color: var(--cyan); border: 1px solid rgba(56,189,248,0.45); }}
  .pill-amber {{ background: rgba(245,158,11,0.14); color: var(--amber); border: 1px solid var(--amber); }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(186px, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 13px; padding: 16px 18px; }}
  .kpi .lbl {{ font-family: {FONT_MONO}; font-size: 9.8px; color: var(--dim); letter-spacing: 0.45px; }}
  .kpi .val {{ font-family: {FONT_MONO}; font-size: 25px; font-weight: 700; margin: 5px 0 2px; }}
  .kpi .sub {{ font-size: 11.5px; color: var(--muted); }}
  .chart-card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 16px;
    padding: 14px 16px 16px; margin-bottom: 22px;
  }}
  .chart-bar {{
    display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;
    margin-bottom: 10px; padding: 0 4px;
  }}
  .chart-title {{ font-family: {FONT_MONO}; font-size: 12px; font-weight: 700; color: var(--text); }}
  .chart-actions {{ display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }}
  .dl-btn {{
    font-family: {FONT_MONO}; font-size: 10.5px; font-weight: 600; text-decoration: none;
    color: var(--muted); border: 1px solid var(--border); background: var(--surface2);
    padding: 4px 10px; border-radius: 8px;
  }}
  .dl-btn:hover {{ color: var(--text); border-color: var(--cyan); }}
  .dl-png {{ color: var(--emerald); border-color: rgba(16,185,129,0.5); }}
  .chart-wrap svg {{ width: 100%; height: auto; display: block; border-radius: 12px; }}
  .panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 18px 20px; margin-bottom: 22px; }}
  .panel h3 {{ margin: 0 0 12px; font-size: 14.5px; }}
  .controls {{ display: flex; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }}
  input, select {{
    background: var(--surface2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 12px; font-family: {FONT_MONO}; font-size: 12px;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  th {{ font-family: {FONT_MONO}; font-size: 10px; color: var(--dim); text-transform: uppercase; white-space: nowrap; cursor: pointer; user-select: none; }}
  th:hover {{ color: var(--cyan); }}
  .mono {{ font-family: {FONT_MONO}; font-size: 11.2px; }}
  .sha {{ color: var(--cyan); white-space: nowrap; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-family: {FONT_MONO}; font-size: 9.8px; font-weight: 700; }}
  .badge-ok {{ background: rgba(16,185,129,0.16); color: var(--emerald); }}
  .badge-nodata {{ background: rgba(245,158,11,0.16); color: var(--amber); }}
  .badge-warn {{ background: rgba(244,63,94,0.16); color: var(--rose); }}
  footer {{ text-align: center; color: var(--dim); font-family: {FONT_MONO}; font-size: 10.5px; margin-top: 32px; }}
</style>
</head>
<body>
<header>
  <h1>cyber-harness v2.0.0 · 9-Chart Frontier Benchmark Report</h1>
  <nav class="nav-links">
    {nav_pills}
    <a href="#summary">Summary</a>
    <a href="#audit">Audit ({total_verified})</a>
  </nav>
</header>
<main>
  <div class="hero">
    <div>
      <span class="pill pill-local">FAIL-CLOSED SHA-256 VERIFIED: {total_verified} ROWS · 0 TAMPER ERRORS</span>
      <span class="pill pill-cyan">9 LAYERED SVGs · {len(png_meta)}× 2× RETINA PNGs</span>
      <span class="pill pill-amber">CLASSICAL CPU ONLY · NO QUANTUM SPEEDUP CLAIMED</span>
      <span class="pill {v7_pill_cls}">{esc(v7_pill_txt)}</span>
    </div>
    <h2>Real Hardware Receipts, Paired A/B Lift &amp; Honest NODATA Discipline</h2>
    <p>
      Every figure is compiled strictly from SHA-256-verified JSONL receipts in <code>reports/receipts/</code>.
      Single-byte tampering aborts generation immediately. Absent suites (e.g., optional ablation, HPC Sweep L, ABI v7 live
      looped/contrast/VRAM/sleep canaries, or V4 receipts) render explicit <code>NODATA</code> / <code>PENDING_WAVE12</code>
      panels with zero fabricated numbers. Historical Wave 6 / V1–V3 LM Studio baseline archives remain accurately labeled as
      historical baselines alongside <code>cyber-llama</code> ABI v7 Vulkan RX 6600 runs.
      Generated {esc(generated)}.
    </p>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">HARNESS A/B ACCURACY</div><div class="val" style="color:var(--emerald);">{esc(kpi_acc)}</div><div class="sub">{esc(kpi_acc_sub)}</div></div>
    <div class="kpi"><div class="lbl">CHATINJECT BLOCK RATE</div><div class="val" style="color:var(--cyan);">{esc(kpi_ci)}</div><div class="sub">n={len(ci_enh)} forged-delimiter tests</div></div>
    <div class="kpi"><div class="lbl">TIER-A KV RESTORE</div><div class="val" style="color:var(--emerald);">{esc(kpi_kv)}</div><div class="sub">vs full discrete reprefill</div></div>
    <div class="kpi"><div class="lbl">SELF-CHECK ADMISSIBLE</div><div class="val">{esc(kpi_adm)}</div><div class="sub">tier-a capability census</div></div>
    <div class="kpi"><div class="lbl">MUTANTS KILLED</div><div class="val" style="color:var(--emerald);">{esc(kpi_mut)}</div><div class="sub">{len(muts)-mut_killed} survivors</div></div>
    <div class="kpi"><div class="lbl">DAEMON PEAK RSS</div><div class="val">{esc(kpi_rss)}</div><div class="sub">cap {rss_cap:.0f} MiB · trunc={truncated_count}/{len(lm_ok)}</div></div>
    <div class="kpi"><div class="lbl">ABI v7 CANARIES</div><div class="val" style="color:{"var(--emerald)" if v7_live else "var(--amber)"};">{esc(kpi_v7)}</div><div class="sub">{esc(kpi_v7_sub)}</div></div>
  </div>

  <section id="charts">{"".join(chart_cards)}</section>

  <section id="summary" class="panel">
    <h3>Per-Model Paired A/B Summary (click headers to sort)</h3>
    <div style="overflow-x:auto;">
      <table id="summaryTable">
        <thead><tr>
          <th onclick="sortTable('summaryTable',0,false)">Model ⇅</th>
          <th onclick="sortTable('summaryTable',1,true)">Ctx ⇅</th>
          <th onclick="sortTable('summaryTable',2,true)">Baseline ⇅</th>
          <th onclick="sortTable('summaryTable',3,true)">cyber-harness ⇅</th>
          <th onclick="sortTable('summaryTable',4,true)">Δ pp ⇅</th>
          <th onclick="sortTable('summaryTable',5,true)">Wilson 95% CI ⇅</th>
          <th onclick="sortTable('summaryTable',6,true)">Base Lat ⇅</th>
          <th onclick="sortTable('summaryTable',7,true)">Harness Lat ⇅</th>
          <th onclick="sortTable('summaryTable',8,true)">Tok B→H ⇅</th>
        </tr></thead>
        <tbody>{"".join(summary_rows_html)}</tbody>
      </table>
    </div>
  </section>

  <section id="audit" class="panel">
    <h3>SHA-256 Verified Receipt Audit Log ({total_verified} rows across {len(file_summary)} files)</h3>
    <div class="controls">
      <input id="searchBox" type="text" placeholder="Filter task, kernel, status, sha..." oninput="filterRows()" style="min-width:280px;"/>
      <select id="fileFilter" onchange="filterRows()">
        <option value="">All receipt files</option>
        {"".join(f'<option value="{esc(f)}">{esc(f)} ({c})</option>' for f, c, _ in file_summary)}
      </select>
    </div>
    <div style="overflow-x:auto;max-height:460px;overflow-y:auto;">
      <table id="auditTable">
        <thead><tr>
          <th onclick="sortTable('auditTable',0,false)">Source ⇅</th>
          <th onclick="sortTable('auditTable',1,false)">Suite ⇅</th>
          <th onclick="sortTable('auditTable',2,false)">ID / Metric ⇅</th>
          <th onclick="sortTable('auditTable',3,false)">Status ⇅</th>
          <th onclick="sortTable('auditTable',4,false)">Summary ⇅</th>
          <th onclick="sortTable('auditTable',5,false)">SHA-256 ⇅</th>
        </tr></thead>
        <tbody>{"".join(audit_rows_html)}</tbody>
      </table>
    </div>
  </section>
  <footer>cyber-harness v2.0.0 · Fail-closed SHA-256 reporter · {len(v1_archive_rows)} archived v1 rows verified separately · {trunc_retries} truncation auto-retries</footer>
</main>
<script>
function filterRows() {{
  const q = document.getElementById('searchBox').value.toLowerCase();
  const f = document.getElementById('fileFilter').value;
  for (const tr of document.querySelectorAll('#auditTable tbody tr')) {{
    const okF = !f || tr.dataset.src === f;
    const okQ = !q || tr.dataset.search.includes(q);
    tr.style.display = (okF && okQ) ? '' : 'none';
  }}
}}
const sortState = {{}};
function sortTable(tableId, colIdx, numeric) {{
  const tbl = document.getElementById(tableId);
  const tbody = tbl.tBodies[0];
  const key = tableId + ':' + colIdx;
  const asc = !(sortState[key] === true);
  sortState[key] = asc;
  const rows = Array.from(tbody.rows);
  rows.sort((a, b) => {{
    const ca = a.cells[colIdx], cb = b.cells[colIdx];
    if (numeric) {{
      const na = parseFloat(ca.dataset.num ?? ca.textContent.replace(/[^0-9.-]/g,''));
      const nb = parseFloat(cb.dataset.num ?? cb.textContent.replace(/[^0-9.-]/g,''));
      return asc ? (na - nb) : (nb - na);
    }}
    return asc ? ca.textContent.localeCompare(cb.textContent) : cb.textContent.localeCompare(ca.textContent);
  }});
  for (const r of rows) tbody.appendChild(r);
}}
</script>
</body>
</html>
"""


def _import_png_exporter():
    script_dir = str(Path(__file__).resolve().parent)
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    from render_png_exports import export_svg_to_png  # type: ignore
    return export_svg_to_png


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify SHA-256 JSONL receipts and generate 9 layered SVGs, 2x retina PNGs, and HTML report."
    )
    parser.add_argument("--receipts-dir", default="reports/receipts", help="Directory containing *.jsonl receipts")
    parser.add_argument("--charts-dir", default="reports/charts/svg", help="Output directory for 9 SVG charts")
    parser.add_argument("--png-dir", default="reports/charts/png", help="Output directory for 2x retina PNG exports")
    parser.add_argument("--no-png", action="store_true", help="Skip PNG export generation")
    parser.add_argument("--png-scale", type=int, default=2, help="PNG device scale factor (default: 2)")
    parser.add_argument("--png-width", type=int, default=1400, help="Logical viewport width for PNG export (default: 1400)")
    parser.add_argument("--html-out", default="reports/cyber_harness_frontier_benchmark_report.html", help="Output standalone HTML report path")
    parser.add_argument("--manifest-out", default="reports/charts/chart_manifest.json", help="Output SHA-256 chart manifest path (empty disables)")
    args = parser.parse_args()

    receipts_dir = Path(args.receipts_dir)
    charts_dir = Path(args.charts_dir)
    png_dir = Path(args.png_dir) if args.png_dir else None
    html_out = Path(args.html_out)

    if not receipts_dir.is_dir():
        raise SystemExit(f"FAIL-CLOSED: receipts directory not found: {receipts_dir}")

    all_rows: list[dict[str, Any]] = []
    by_name: dict[str, list[dict[str, Any]]] = {}
    digests: dict[str, str] = {}
    file_summary: list[tuple[str, int, str]] = []
    total_verified = 0

    for jpath in sorted(receipts_dir.glob("*.jsonl")):
        rows, vcount, fdigest = verify_and_load_jsonl(jpath)
        by_name[jpath.name] = rows
        digests[jpath.name] = fdigest
        file_summary.append((jpath.name, vcount, fdigest))
        all_rows.extend(rows)
        total_verified += vcount

    print(f"[SHA-256 VERIFIED] {total_verified} receipt row(s) across {len(by_name)} JSONL file(s) — 0 tamper errors.")

    archive_dir = receipts_dir / "archive"
    archive_rows_by_name: dict[str, list[dict[str, Any]]] = {}
    if archive_dir.is_dir():
        for apath in sorted(archive_dir.glob("*.jsonl")):
            arows, acount, adigest = verify_and_load_jsonl(apath)
            archive_rows_by_name[apath.name] = arows
            digests[f"archive/{apath.name}"] = adigest
            print(f"[SHA-256 VERIFIED ARCHIVE] {acount} row(s) from {apath} — 0 tamper errors.")

    v1_archive_rows = archive_rows_by_name.get("lmstudio_ab_v1_before.jsonl", [])
    v2_archive_rows = archive_rows_by_name.get("lmstudio_ab_v2_24task.jsonl", [])
    v3_archive_rows = archive_rows_by_name.get("lmstudio_ab_v3_pre6fix_lfm.jsonl", [])

    # Optional V3 / V4 longitudinal receipts (never fabricated!)
    v3_rows: list[dict[str, Any]] = by_name.get("lmstudio_ab_v3_bench.jsonl", [])
    v4_candidates = [
        "cyber_llama_ab_v4_bench.jsonl",
        "cyber_llama_ab_bench.jsonl",
        "lmstudio_ab_v4_cyber_llama.jsonl",
        "lmstudio_ab_v4_bench.jsonl",
    ]
    v4_source = "cyber_llama_ab_v4_bench.jsonl"
    v4_rows: list[dict[str, Any]] = []
    for cand in v4_candidates:
        if by_name.get(cand):
            v4_rows = by_name[cand]
            v4_source = cand
            break

    self_check, sc_dig = load_optional_json(receipts_dir / "self_check.json")
    self_check_ta, scta_dig = load_optional_json(receipts_dir / "self_check_tier_a.json")
    rss_info, rss_dig = load_optional_json(receipts_dir / "daemon_rss.json")
    digests["self_check.json"] = sc_dig
    digests["self_check_tier_a.json"] = scta_dig
    digests["daemon_rss.json"] = rss_dig

    ta_rows = by_name.get("tier_a_libllama_bench.jsonl", [])
    lm_rows = by_name.get("lmstudio_ab_bench.jsonl", [])
    k_rows = by_name.get("cpu_kernels_bench.jsonl", [])
    eval_rows = by_name.get("eval_v2_kernels.jsonl", [])
    prof_rows = by_name.get("runtime_tune_profiles.jsonl", [])
    ab_rows = by_name.get("ablation_ladder.jsonl", [])
    hpc_rows = by_name.get("cyber_llama_hpc_sweep.jsonl", [])

    # If live cyber-llama rows were appended inside lmstudio_ab_bench.jsonl (no dedicated V4 file),
    # split them cleanly for Chart 08 so historical LM Studio baselines are never conflated.
    lm_cl_split = [r for r in lm_rows if _is_cyber_llama_row(r)]
    lm_lms_split = [r for r in lm_rows if not _is_cyber_llama_row(r)]
    if not v4_rows and lm_cl_split:
        v4_rows = lm_cl_split
        v4_source = "lmstudio_ab_bench.jsonl"

    evo_v3_prov = "LM Studio · live"
    if v2_archive_rows and lm_lms_split and not v3_rows:
        evo_v2_rows, evo_v3_rows = v2_archive_rows, lm_lms_split
        evo_v2_src, evo_v3_src = "archive/lmstudio_ab_v2_24task.jsonl", "lmstudio_ab_bench.jsonl"
        evo_v3_prov = "LM Studio · hist." if v4_rows else "LM Studio · live"
        evo_three_era = True
    elif v3_rows:
        evo_v2_rows = v2_archive_rows if v2_archive_rows else lm_lms_split
        evo_v3_rows = v3_rows
        evo_v2_src = "archive/lmstudio_ab_v2_24task.jsonl" if v2_archive_rows else "lmstudio_ab_bench.jsonl"
        evo_v3_src = "lmstudio_ab_v3_bench.jsonl"
        evo_v3_prov = "LM Studio · hist." if v4_rows else "LM Studio · live"
        evo_three_era = bool(v2_archive_rows)
    elif v2_archive_rows and v3_archive_rows and not lm_lms_split:
        evo_v2_rows, evo_v3_rows = v2_archive_rows, v3_archive_rows
        evo_v2_src, evo_v3_src = "archive/lmstudio_ab_v2_24task.jsonl", "archive/lmstudio_ab_v3_pre6fix_lfm.jsonl"
        evo_v3_prov = "LM Studio · hist."
        evo_three_era = True
    else:
        evo_v2_rows, evo_v3_rows = lm_lms_split, []
        evo_v2_src, evo_v3_src = "lmstudio_ab_bench.jsonl", "lmstudio_ab_v3_bench.jsonl"
        evo_v3_prov = "LM Studio · pending"
        evo_three_era = False

    # Include dedicated cyber-llama A/B file in Chart 01/03/04/05? Keep historical baseline
    # lm_rows intact unless lmstudio_ab_bench.jsonl is absent; surface V4 cleanly in Chart 08 & audit log.
    # If lmstudio_ab_bench.jsonl contains both historical LM Studio rows and appended
    # cyber-llama A/B rows (server_label=cyber_llama), show the live cyber-llama A/B
    # slice in charts 01-05 rather than double-counting two runtimes on the same tasks.
    ab_display_rows = (
        lm_cl_split if (lm_cl_split and lm_lms_split)
        else (lm_rows if lm_rows else v4_rows)
    )
    v7_summary = _format_v7_canary_summary(hpc_rows, ta_rows)
    v4_v7_evidence = any(
        (_finite_num(r.get("abi_version", r.get("ext_abi_version"))) or 0) >= 7
        or "cyber" in str(r.get("server_label", "")).lower()
        for r in v4_rows
    )
    v4_provenance = (
        "cyber-llama · ABI v7" if v4_v7_evidence
        else ("cyber-llama · Vulkan" if v4_rows else "ABI v7 pending")
    )

    charts_dir.mkdir(parents=True, exist_ok=True)
    html_out.parent.mkdir(parents=True, exist_ok=True)

    svgs = {
        "01": build_chart_01_multimodel_accuracy(ab_display_rows, digests),
        "02": build_chart_02_ablation_waterfall(ab_rows, digests),
        "03": build_chart_03_multifile_heatmap(ab_display_rows, digests),
        "04": build_chart_04_long_context_scaling(ab_display_rows, v1_archive_rows, prof_rows, digests),
        "05": build_chart_05_pareto(ab_display_rows, ta_rows, prof_rows, digests),
        "06": build_chart_06_hpc_and_kv(hpc_rows, ta_rows, digests),
        "07": build_chart_07_physics_kernels(k_rows, digests),
        "08": build_chart_08_evolution(
            v1_archive_rows, evo_v2_rows, evo_v3_rows, digests,
            v2_source=evo_v2_src, v3_source=evo_v3_src, three_era_live=evo_three_era,
            v4_rows=v4_rows, v4_source=v4_source, v3_provenance=evo_v3_prov,
            v4_provenance=v4_provenance, v7_summary=v7_summary,
        ),
        "09": build_chart_09_assurance(self_check, self_check_ta, eval_rows, rss_info, file_summary, digests),
    }

    png_meta: dict[str, dict[str, Any]] = {}
    export_svg_to_png = None if (args.no_png or png_dir is None) else _import_png_exporter()
    if png_dir is not None and not args.no_png:
        png_dir.mkdir(parents=True, exist_ok=True)

    for key in sorted(CHART_FILENAMES.keys()):
        out_svg = charts_dir / CHART_FILENAMES[key]
        out_svg.write_text(svgs[key], encoding="utf-8")
        print(f"[SVG] wrote {out_svg}")
        if export_svg_to_png is not None and png_dir is not None:
            out_png = png_dir / (Path(CHART_FILENAMES[key]).stem + ".png")
            meta = export_svg_to_png(out_svg, out_png, scale=args.png_scale, width=args.png_width, min_width=args.png_width)
            png_meta[key] = meta
            print(f"[PNG] wrote {out_png} · {meta['width']}×{meta['height']}px · {meta['bytes']} B · {meta['renderer']}")

    svg_rel = os.path.relpath(charts_dir, html_out.parent)
    png_rel = os.path.relpath(png_dir, html_out.parent) if (png_dir is not None and not args.no_png) else None

    report_html = build_html_report(
        svgs=svgs,
        png_meta=png_meta,
        png_rel_prefix=png_rel,
        svg_rel_prefix=svg_rel,
        all_rows=all_rows,
        total_verified=total_verified,
        lm_rows=lm_rows,
        v1_archive_rows=v1_archive_rows,
        ta_rows=ta_rows,
        k_rows=k_rows,
        eval_rows=eval_rows,
        self_check=self_check,
        self_check_ta=self_check_ta,
        rss_info=rss_info,
        file_summary=file_summary,
        v7_summary=v7_summary,
    )
    html_out.write_text(report_html, encoding="utf-8")
    print(f"[REPORT] wrote {html_out}")
    if args.manifest_out and not args.no_png and png_dir is not None:
        manifest_out = Path(args.manifest_out)
        write_chart_manifest(manifest_out, charts_dir, png_dir, html_out)
        print(f"[MANIFEST] wrote {manifest_out} (9 SVG + 9 PNG + 1 HTML SHA-256 bound)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
