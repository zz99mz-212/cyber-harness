#!/usr/bin/env python3
"""
generate_kv_compression_report.py - reproducible KV-compression report/chart generator.

Reporting tool ONLY (never part of the C++23 control plane). Python3 stdlib only.
No network. Reads persisted receipts under --receipts-dir:

  cyber_llama_kv_compression_showdown.json    (R214: 1 captured LFM2 model + SYNTHETIC fixtures)
  cyber_llama_kv_compression_multimodel.json  (R239: 5 captured models, aggregates only)
  cyber_llama_kv_compression_round2.json      (R235: KVRE round-2 rows on the R214 capture; NODATA when absent)

Every series is labelled OBSERVED (captured from a real model), SYNTHETIC (fixture
registry) or NODATA:<reason>. Nothing is promoted to GREEN: no perplexity or
generation-quality claim is made, and the attention/value numbers are proxies.

Outputs (all under --charts-dir unless overridden):
  6 self-contained SVGs, 6 headless-Chrome PNGs (when a renderer exists),
  kv_chart_manifest.json (per-artifact SHA-256/bytes + manifest_sha256),
  and a standalone HTML report (--html-out).

Usage:
  python3 scripts/reports/generate_kv_compression_report.py
  python3 scripts/reports/generate_kv_compression_report.py --no-png
  python3 scripts/reports/generate_kv_compression_report.py --verify-only
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

# =============================================================================
# Theme
# =============================================================================

BG = "#0b101b"
SURFACE = "#111827"
SURFACE2 = "#172033"
SURFACE3 = "#1e293b"
BORDER = "#27354f"
GRID = "#1d2a42"
TEXT = "#f1f5f9"
MUTED = "#94a3b8"
DIM = "#64748b"
CYAN = "#38bdf8"
EMERALD = "#10b981"
AMBER = "#f59e0b"
VIOLET = "#a78bfa"
ROSE = "#f43f5e"
TEAL = "#14b8a6"
INDIGO = "#818cf8"
SLATE = "#64748b"
KVRE_COLOR = "#fb7185"

FONT_SANS = "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"
FONT_MONO = "'Liberation Mono', 'DejaVu Sans Mono', ui-monospace, Menlo, Consolas, monospace"

FAMILY_COLORS = {
    "control": "#94a3b8",
    "kv_quant_ladder": CYAN,
    "kv_entropy_codec": TEAL,
    "kv_error_compensation": AMBER,
    "kv_quality_eval": VIOLET,
    "kv_head_sharing": ROSE,
    "kv_mps": INDIGO,
    "kv_rot_entropy": KVRE_COLOR,
    "spectral_tensor_kv": INDIGO,
    "shard_kv": TEAL,
    "unknown": DIM,
}

LABEL_COLORS = {
    "OBSERVED": EMERALD,
    "SYNTHETIC": AMBER,
    "NODATA": SLATE,
    "MIXED": CYAN,
}

# =============================================================================
# Small helpers
# =============================================================================


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def esc(value: object) -> str:
    return html.escape(str(value), quote=False)


def n(v: float | int) -> str:
    """Compact numeric formatting for SVG coordinates/attributes."""
    if isinstance(v, int) or float(v).is_integer():
        return str(int(v))
    return f"{float(v):.3f}".rstrip("0").rstrip(".")


def tick_fmt(v: float) -> str:
    av = abs(v)
    if av >= 1000:
        return f"{v:.0f}"
    if av >= 100:
        return f"{v:.0f}"
    if av >= 10:
        return f"{v:.1f}".rstrip("0").rstrip(".")
    if av >= 1:
        return f"{v:.2f}".rstrip("0").rstrip(".")
    if av == 0:
        return "0"
    return f"{v:.3g}"


def pct(v: float) -> str:
    return f"{v * 100:.2f}%"


def kib(v: float) -> str:
    return f"{v / 1024:.1f} KiB"


def nice_ticks(lo: float, hi: float, target: int = 5) -> list[float]:
    if not math.isfinite(lo) or not math.isfinite(hi) or hi <= lo:
        hi = lo + 1.0
    raw = (hi - lo) / max(1, target)
    mag = 10 ** math.floor(math.log10(raw)) if raw > 0 else 1
    step = mag * 10
    for m in (1, 2, 2.5, 5, 10):
        if raw <= m * mag:
            step = m * mag
            break
    start = math.ceil(lo / step - 1e-9) * step
    ticks: list[float] = []
    v = start
    while v <= hi + step * 1e-9 and len(ticks) < 40:
        ticks.append(round(v, 10))
        v += step
    return ticks


class Scale:
    def __init__(self, d0: float, d1: float, r0: float, r1: float):
        self.d0, self.d1, self.r0, self.r1 = d0, d1, r0, r1

    def __call__(self, v: float) -> float:
        if self.d1 == self.d0:
            return (self.r0 + self.r1) / 2
        return self.r0 + (v - self.d0) / (self.d1 - self.d0) * (self.r1 - self.r0)


# =============================================================================
# SVG builder
# =============================================================================


class SVG:
    def __init__(self, w: int, h: int):
        self.w, self.h = w, h
        self._parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
            f'width="{w}" height="{h}" role="img" font-family="{FONT_SANS}">',
            f'<rect x="0" y="0" width="{w}" height="{h}" fill="{BG}"/>',
        ]

    def add(self, raw: str) -> None:
        self._parts.append(raw)

    def rect(self, x, y, w, h, fill, stroke="none", sw=1, rx=0, opacity=None):
        o = "" if opacity is None else f' opacity="{n(opacity)}"'
        self.add(
            f'<rect x="{n(x)}" y="{n(y)}" width="{n(w)}" height="{n(h)}" rx="{n(rx)}" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="{n(sw)}"{o}/>'
        )

    def line(self, x1, y1, x2, y2, stroke, sw=1, dash=None, opacity=None):
        d = "" if not dash else f' stroke-dasharray="{dash}"'
        o = "" if opacity is None else f' opacity="{n(opacity)}"'
        self.add(
            f'<line x1="{n(x1)}" y1="{n(y1)}" x2="{n(x2)}" y2="{n(y2)}" '
            f'stroke="{stroke}" stroke-width="{n(sw)}"{d}{o}/>'
        )

    def text(self, x, y, s, size=12, fill=TEXT, anchor="start", weight="normal", opacity=None, family=None, extra=""):
        o = "" if opacity is None else f' opacity="{n(opacity)}"'
        fam = family or FONT_SANS
        self.add(
            f'<text x="{n(x)}" y="{n(y)}" font-size="{n(size)}" fill="{fill}" '
            f'text-anchor="{anchor}" font-weight="{weight}" font-family="{fam}"{o}{extra}>{esc(s)}</text>'
        )

    def circle(self, cx, cy, r, fill="none", stroke="none", sw=1, opacity=None):
        o = "" if opacity is None else f' opacity="{n(opacity)}"'
        self.add(
            f'<circle cx="{n(cx)}" cy="{n(cy)}" r="{n(r)}" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="{n(sw)}"{o}/>'
        )

    def polygon(self, points, fill="none", stroke="none", sw=1, opacity=None):
        p = " ".join(f"{n(x)},{n(y)}" for x, y in points)
        o = "" if opacity is None else f' opacity="{n(opacity)}"'
        self.add(f'<polygon points="{p}" fill="{fill}" stroke="{stroke}" stroke-width="{n(sw)}"{o}/>')

    def polyline(self, points, stroke, sw=1.5, dash=None, opacity=None):
        p = " ".join(f"{n(x)},{n(y)}" for x, y in points)
        d = "" if not dash else f' stroke-dasharray="{dash}"'
        o = "" if opacity is None else f' opacity="{n(opacity)}"'
        self.add(f'<polyline points="{p}" fill="none" stroke="{stroke}" stroke-width="{n(sw)}"{d}{o}/>')

    def arrow(self, x1, y1, x2, y2, color=MUTED, sw=1.5, dash=None):
        self.line(x1, y1, x2, y2, color, sw, dash)
        ang = math.atan2(y2 - y1, x2 - x1)
        size = 8
        p1 = (x2 - size * math.cos(ang - 0.45), y2 - size * math.sin(ang - 0.45))
        p2 = (x2 - size * math.cos(ang + 0.45), y2 - size * math.sin(ang + 0.45))
        self.polygon([(x2, y2), p1, p2], fill=color)

    def render(self) -> str:
        return "\n".join(self._parts) + "\n</svg>\n"


def draw_marker(svg: SVG, cx, cy, shape, color, r=5, filled=True, stroke=None):
    fill = color if filled else "none"
    stroke = stroke or (color if not filled else "none")
    if shape == "circle":
        svg.circle(cx, cy, r, fill, stroke, 1.4)
    elif shape == "square":
        svg.rect(cx - r, cy - r, 2 * r, 2 * r, fill, stroke, 1.4, rx=1)
    elif shape == "diamond":
        svg.polygon([(cx, cy - r * 1.25), (cx + r * 1.25, cy), (cx, cy + r * 1.25), (cx - r * 1.25, cy)], fill, stroke, 1.4)
    elif shape == "diamond_ring":
        svg.polygon([(cx, cy - r * 1.25), (cx + r * 1.25, cy), (cx, cy + r * 1.25), (cx - r * 1.25, cy)], "none", color, 1.8)
    elif shape == "triangle":
        svg.polygon([(cx, cy - r * 1.2), (cx + r * 1.1, cy + r * 0.9), (cx - r * 1.1, cy + r * 0.9)], fill, stroke, 1.4)
    elif shape == "ring":
        svg.circle(cx, cy, r, "none", color, 1.8)
    elif shape == "cross":
        svg.line(cx - r, cy - r, cx + r, cy + r, color, 2)
        svg.line(cx - r, cy + r, cx + r, cy - r, color, 2)
    elif shape == "line":
        svg.line(cx - r, cy, cx + r, cy, color, 2)
    else:
        svg.circle(cx, cy, r, fill, stroke, 1.4)


def draw_legend(svg: SVG, entries, x, y, max_width, line_h=22, size=11):
    """entries: (label, color, shape). Returns the y after the legend."""
    cx, cy = x, y
    for label, color, shape in entries:
        est = 24 + len(label) * size * 0.56 + 20
        if cx + est > x + max_width and cx > x:
            cx = x
            cy += line_h
        draw_marker(svg, cx + 6, cy - 3, shape, color, r=4.5)
        svg.text(cx + 17, cy, label, size, MUTED)
        cx += est
    return cy + line_h


def title_block(svg: SVG, title, subtitle, label=None):
    svg.text(40, 48, title, 24, TEXT, weight="bold")
    svg.text(40, 76, subtitle, 13, MUTED)
    if label:
        color = LABEL_COLORS.get(label.split(":")[0], SLATE)
        width = 30 + len(label) * 6.8
        svg.rect(svg.w - 40 - width, 26, width, 28, SURFACE2, color, 1, 14)
        svg.circle(svg.w - 40 - width + 15, 40, 4, color)
        svg.text(svg.w - 40 - width + 26, 44, label, 11, color, weight="bold")


def footer(svg: SVG, lines):
    y = svg.h - 20 - (len(lines) - 1) * 16
    svg.line(40, y - 18, svg.w - 40, y - 18, BORDER)
    for i, line in enumerate(lines):
        svg.text(40, y + i * 16, line, 10.5, DIM)


def place_label(svg: SVG, x, y, text, size, occupied, color=TEXT, family=FONT_MONO, bounds=None):
    """Place a small label near (x,y) avoiding already-occupied boxes."""
    w = max(18.0, len(text) * size * 0.56)
    h = size + 3
    candidates = [(10, -8, "start"), (10, 16, "start"), (-10, -8, "end"), (-10, 16, "end"),
                  (10, 30, "start"), (-10, 30, "end"), (10, -22, "start"), (-10, -22, "end")]
    chosen = None
    for dx, dy, anchor in candidates:
        lx, ly = x + dx, y + dy
        bx = lx if anchor == "start" else lx - w
        box = (bx, ly - size, bx + w, ly + 3)
        if bounds and not (bounds[0] <= box[0] and box[2] <= bounds[2] and bounds[1] <= box[1] and box[3] <= bounds[3]):
            continue
        if not any(not (box[2] < o[0] or box[0] > o[2] or box[3] < o[1] or box[1] > o[3]) for o in occupied):
            chosen = (lx, ly, anchor, box)
            break
    if chosen is None:
        lx, ly, anchor = x + 10, y + 16, "start"
        chosen = (lx, ly, anchor, (lx, ly - size, lx + w, ly + 3))
    lx, ly, anchor, box = chosen
    occupied.append(box)
    svg.text(lx, ly, text, size, color, anchor=anchor, opacity=0.88, family=family)
    return box


def seed_occupied(points, r=6):
    return [(x - r, y - r, x + r, y + r) for x, y in points]


def draw_axes(svg, x0, y0, x1, y1, xs, ys, xticks, yticks, xlabel, ylabel, y_fmt=tick_fmt, x_fmt=tick_fmt):
    svg.rect(x0, y0, x1 - x0, y1 - y0, SURFACE, BORDER, 1, 8)
    for t in yticks:
        py = ys(t)
        svg.line(x0, py, x1, py, GRID, 1)
        svg.text(x0 - 10, py + 4, y_fmt(t), 11, MUTED, anchor="end")
    for t in xticks:
        px = xs(t)
        svg.line(px, y0, px, y1, GRID, 1)
        svg.text(px, y1 + 20, x_fmt(t), 11, MUTED, anchor="middle")
    svg.line(x0, y1, x1, y1, BORDER, 1.2)
    svg.line(x0, y0, x0, y1, BORDER, 1.2)
    svg.text((x0 + x1) / 2, y1 + 44, xlabel, 12, MUTED, anchor="middle")
    svg.text(x0 - 52, (y0 + y1) / 2, ylabel, 12, MUTED, anchor="middle", extra=f' transform="rotate(-90 {n(x0 - 52)} {n((y0 + y1) / 2)})"')


def note_box(svg, x, y, w, h, title, lines, color=MUTED, fill=SURFACE2):
    svg.rect(x, y, w, h, fill, BORDER, 1, 8)
    svg.rect(x, y, 4, h, color, "none", 0, 2)
    svg.text(x + 14, y + 22, title, 12, color, weight="bold")
    for i, line in enumerate(lines):
        svg.text(x + 14, y + 42 + i * 15, line, 10.5, MUTED)


# =============================================================================
# Receipt loading
# =============================================================================


class Sources:
    def __init__(self, receipts_dir: Path, root: Path | None = None):
        self.dir = receipts_dir
        self.root = root
        self.showdown_path = receipts_dir / "cyber_llama_kv_compression_showdown.json"
        self.multimodel_path = receipts_dir / "cyber_llama_kv_compression_multimodel.json"
        self.round2_path = receipts_dir / "cyber_llama_kv_compression_round2.json"
        if not self.round2_path.is_file():
            self.round2_path = receipts_dir / "kv_compression_round2.json"
        self.showdown = self._load(self.showdown_path)
        self.multimodel = self._load(self.multimodel_path)
        self.round2 = self._load(self.round2_path)

    @staticmethod
    def _load(path: Path):
        if not path.is_file():
            return None
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    def meta(self, path: Path, data, label: str, status: str) -> dict:
        display = str(path.relative_to(self.root)) if self.root and path.is_relative_to(self.root) else str(path)
        if data is None:
            return {
                "path": display,
                "status": status,
                "label": "NODATA",
                "sha256": None,
                "schema": None,
                "generated_utc": None,
                "payload_sha256": None,
            }
        return {
            "path": display,
            "status": status,
            "label": label,
            "sha256": sha256_file(path),
            "schema": data.get("receipt_schema"),
            "generated_utc": data.get("generated_utc"),
            "payload_sha256": data.get("payload_sha256"),
        }

    def source_entries(self) -> list[dict]:
        return [
            self.meta(self.showdown_path, self.showdown, "OBSERVED", "OBSERVED"),
            self.meta(self.multimodel_path, self.multimodel, "OBSERVED", "OBSERVED"),
            self.meta(self.round2_path, self.round2, "OBSERVED",
                      "OBSERVED" if self.round2 else "NODATA:receipt-absent"),
        ]

    # ---- convenience views -------------------------------------------------

    def showdown_showdown(self) -> dict:
        return self.showdown["showdown"] if self.showdown else {}

    def flat_suite(self) -> dict:
        return self.showdown_showdown().get("flat_block_suite", {})

    def layer_suite(self) -> dict:
        return self.showdown_showdown().get("layer_suite", {})

    def synthetic_fixtures(self) -> list[dict]:
        if not self.showdown:
            return []
        for holder in (self.showdown_showdown(), self.showdown):
            fixtures = holder.get("synthetic_reference", {}).get("fixtures")
            if fixtures:
                return fixtures
        return self.showdown.get("showcase", {}).get("synthetic_reference_fixtures", [])

    def mm_flat_means(self) -> list[dict]:
        if not self.multimodel:
            return []
        return self.multimodel.get("cross_model_summary", {}).get("flat_codec_means", [])

    def captured_model(self) -> dict:
        if not self.showdown:
            return {}
        return self.showdown.get("capture_provenance", {}).get("model", {})

    def round2_flat(self) -> list[dict]:
        if not self.round2:
            return []
        return self.round2.get("benchmark", {}).get("flat_block_suite", {}).get("codecs", [])

    def round2_layer(self) -> list[dict]:
        if not self.round2:
            return []
        return self.round2.get("benchmark", {}).get("layer_suite", {}).get("codecs", [])


# =============================================================================
# Chart 01 - flat-block quality vs compression Pareto
# =============================================================================


def chart_01(src: Sources):
    w, h = 1280, 800
    svg = SVG(w, h)
    s = src.flat_suite()
    aggs = s.get("codec_aggregates", [])
    frontier = set(s.get("pareto", {}).get("frontier_ids", []))
    fixtures = src.synthetic_fixtures()
    means = src.mm_flat_means()
    r2 = [c for c in src.round2_flat() if c.get("family") == "kv_rot_entropy"]

    title_block(
        svg,
        "KV compression: quality vs ratio (flat blocks)",
        "R214 captured LFM2 blocks (OBSERVED), R239 5-model mean, R235 KVRE round-2 rows, and SYNTHETIC fixture references",
        "MIXED" if fixtures and means else "OBSERVED",
    )

    all_y = [a["global_rel_frobenius"] for a in aggs]
    all_x = [a["compression_ratio"] for a in aggs]
    for fx in fixtures:
        all_y += [r["rel_frobenius"] for r in fx.get("rows", [])]
        all_x += [r["compression_ratio"] for r in fx.get("rows", [])]
    all_y += [m["mean_global_rel_frobenius"] for m in means]
    all_x += [m["mean_compression_ratio"] for m in means]
    all_y += [c["global_rel_frobenius_error"] for c in r2]
    all_x += [c["compression_ratio"] for c in r2]

    xmax = max(all_x) * 1.08 if all_x else 1
    ymax = max(all_y) * 1.12 if all_y else 1
    x0, y0, x1, y1 = 100, 150, 1200, 660
    xs = Scale(0, xmax, x0, x1)
    ys = Scale(0, ymax, y1, y0)
    draw_axes(svg, x0, y0, x1, y1, xs, ys, nice_ticks(0, xmax), nice_ticks(0, ymax),
              "compression ratio  (raw bytes / encoded bytes)", "relative Frobenius error")

    # Pareto staircase for the captured suite.
    fpts = sorted(
        [(a["compression_ratio"], a["global_rel_frobenius"]) for a in aggs if a["codec_id"] in frontier]
    )
    if fpts:
        pts = [(xs(fpts[0][0]), ys(fpts[0][1]))]
        prev_y = fpts[0][1]
        for rx, ry in fpts[1:]:
            pts.append((xs(rx), ys(prev_y)))
            pts.append((xs(rx), ys(ry)))
            prev_y = ry
        svg.polyline(pts, TEXT, 1.2, dash="4 5", opacity=0.55)

    # Captured codec points.
    for a in aggs:
        color = FAMILY_COLORS.get(a.get("family", "unknown"), DIM)
        cx, cy = xs(a["compression_ratio"]), ys(a["global_rel_frobenius"])
        on_front = a["codec_id"] in frontier
        draw_marker(svg, cx, cy, "circle", color, r=5.5 if on_front else 4)
        if on_front:
            draw_marker(svg, cx, cy, "diamond", TEXT, r=6, filled=False)
    # Synthetic fixtures (separate naming space from captured codecs).
    fixture_styles = [("triangle", AMBER), ("square", VIOLET)]
    for i, fx in enumerate(fixtures):
        shape, color = fixture_styles[i % len(fixture_styles)]
        for r in fx.get("rows", []):
            draw_marker(svg, xs(r["compression_ratio"]), ys(r["rel_frobenius"]), shape, color, r=4, filled=False)

    # 5-model mean.
    for m in means:
        draw_marker(svg, xs(m["mean_compression_ratio"]), ys(m["mean_global_rel_frobenius"]), "square", EMERALD, r=3.5)

    # R235 KVRE round-2 rows on the same R214 capture (distinct cross markers).
    for c in r2:
        draw_marker(svg, xs(c["compression_ratio"]), ys(c["global_rel_frobenius_error"]), "cross", KVRE_COLOR, r=5)

    # Frontier labels (placed to avoid markers and each other).
    occupied = seed_occupied(
        [(xs(a["compression_ratio"]), ys(a["global_rel_frobenius"])) for a in aggs]
        + [(xs(m["mean_compression_ratio"]), ys(m["mean_global_rel_frobenius"])) for m in means]
        + [(xs(c["compression_ratio"]), ys(c["global_rel_frobenius_error"])) for c in r2]
    )
    seen = set()
    for rx, ry in sorted(fpts):
        if ry < 1e-9:
            continue  # lossless fp16/none controls share the origin; skip the label pile-up
        key = (round(rx, 3), round(ry, 5))
        if key in seen:
            continue
        seen.add(key)
        name = next(a["codec_id"] for a in aggs if a["codec_id"] in frontier
                    and abs(a["compression_ratio"] - rx) < 1e-9
                    and abs(a["global_rel_frobenius"] - ry) < 1e-12)
        place_label(svg, xs(rx), ys(ry), name, 9.5, occupied, bounds=(x0, y0, x1, y1))

    for cid in ("kvre_fixed8_b32_log8", "kvre_fixed4_b32_log8"):
        c = next((x for x in r2 if x["codec_id"] == cid), None)
        if c:
            place_label(svg, xs(c["compression_ratio"]), ys(c["global_rel_frobenius_error"]), cid, 9, occupied,
                        color=KVRE_COLOR, bounds=(x0, y0, x1, y1))

    legend = [
        ("OBSERVED LFM2 flat", CYAN, "circle"),
        ("Pareto frontier", TEXT, "diamond_ring"),
    ]
    if r2:
        legend.append(("OBSERVED KVRE round-2", KVRE_COLOR, "cross"))
    if fixtures:
        legend.append(("SYNTHETIC clustered", AMBER, "triangle"))
        legend.append(("SYNTHETIC outlier", VIOLET, "square"))
    if means:
        legend.append(("OBSERVED 5-model mean", EMERALD, "square"))
    draw_legend(svg, legend, x0, 122, x1 - x0)

    row_note = f"n={len(aggs)} codec aggregates on {len(s['rows'])} captured rows" if s.get("rows") else f"n={len(aggs)} codec aggregates"
    svg.text(x1, 100, row_note, 11, MUTED, anchor="end")
    footer(svg, [
        "SOURCE: reports/receipts/cyber_llama_kv_compression_showdown.json (R214), cyber_llama_kv_compression_multimodel.json (R239), cyber_llama_kv_compression_round2.json (R235).",
        "LABELS: OBSERVED = captured from a real GGUF via llama_state_seq_get_data (KVRE round-2 reuses the same R214 capture); SYNTHETIC = kv_quality_eval fixture registry, not live-model evidence.",
        "No perplexity or generation-quality claim. Every value is read from the receipts; missing data would be NODATA:<reason>, never a fabricated bar.",
    ])
    return svg.render(), {
        "id": "01",
        "slug": "01_flat_pareto_quality_vs_ratio",
        "title": "Flat-block quality vs compression Pareto",
        "caption": "Relative Frobenius error against compression ratio. R214 captured LFM2 aggregates and measured frontier, R235 KVRE round-2 rows (crosses), SYNTHETIC fixture references and the R239 cross-model mean are separate series.",
        "source": "R214 showdown flat_block_suite + synthetic_reference; R239 cross_model_summary.flat_codec_means; R235 round2 benchmark.flat_block_suite.codecs",
        "label": "MIXED:OBSERVED+SYNTHETIC",
        "w": w,
        "h": h,
    }


# =============================================================================
# Chart 02 - layer attention / value proxies
# =============================================================================


def chart_02(src: Sources):
    w, h = 1280, 800
    svg = SVG(w, h)
    ls = src.layer_suite()
    k_aggs = ls.get("k_aggregates", [])
    v_aggs = ls.get("v_aggregates", [])
    k_front = set(ls.get("k_pareto", {}).get("frontier_ids", []))
    v_front = set(ls.get("v_pareto", {}).get("frontier_ids", []))

    title_block(
        svg,
        "Layer K/V proxies: attention sensitivity vs compression",
        "R214 captured LFM2 full-layer K/V rows; K uses self-key queries and V uses reference-key attention (proxies, not perplexity)",
        "OBSERVED",
    )

    panels = [
        (90, 600, k_aggs, "mean_attention_logit_rel_frobenius", k_front,
         "K: attention-logit relative error", "attention-logit relative Frobenius error"),
        (690, 1200, v_aggs, "mean_value_output_rel_frobenius", v_front,
         "V: value-output relative error", "value-output relative Frobenius error"),
    ]
    for pi, (x0, x1, aggs, field, front, ptitle, ylabel) in enumerate(panels):
        y0, y1 = 170, 630
        if not aggs:
            svg.rect(x0, y0, x1 - x0, y1 - y0, SURFACE, BORDER, 1, 8)
            svg.text((x0 + x1) / 2, (y0 + y1) / 2, "NODATA:layer-suite-absent", 14, MUTED, anchor="middle")
            continue
        svg.text((x0 + x1) / 2, 128, ptitle, 14, TEXT, anchor="middle", weight="bold")
        xmax = max(a["compression_ratio"] for a in aggs) * 1.08
        ymax = max(a[field] for a in aggs) * 1.15
        xs = Scale(0, xmax, x0, x1)
        ys = Scale(0, ymax, y1, y0)
        draw_axes(svg, x0, y0, x1, y1, xs, ys, nice_ticks(0, xmax, 4), nice_ticks(0, ymax, 5),
                  "compression ratio", ylabel)

        for a in aggs:
            color = FAMILY_COLORS.get(a.get("family", "unknown"), DIM)
            cx, cy = xs(a["compression_ratio"]), ys(a[field])
            on_front = a["codec_id"] in front
            draw_marker(svg, cx, cy, "circle", color, r=5.5 if on_front else 4)
            if on_front:
                draw_marker(svg, cx, cy, "diamond", TEXT, r=6, filled=False)

        # Annotate a few notable codecs per panel, avoiding markers.
        occupied = seed_occupied([(xs(a["compression_ratio"]), ys(a[field])) for a in aggs])
        notable = ["kvql_8b_rot_sym", "control_naive_int8", "kvqe_rotate_int4", "kvql_2b_rot_sym"]
        for name in notable:
            a = next((x for x in aggs if x["codec_id"] == name), None)
            if not a:
                continue
            place_label(svg, xs(a["compression_ratio"]), ys(a[field]), name, 9, occupied, color=MUTED,
                        bounds=(x0 + 4, y0 + 4, x1 - 4, y1 - 4))
        svg.text(x0 + 12, y0 + 18, f"frontier: {len(front)} codecs" if front else "frontier: NODATA", 10, DIM)

    draw_legend(svg, [
        ("control", FAMILY_COLORS["control"], "circle"),
        ("quant ladder", FAMILY_COLORS["kv_quant_ladder"], "circle"),
        ("entropy codec", FAMILY_COLORS["kv_entropy_codec"], "circle"),
        ("error feedback", FAMILY_COLORS["kv_error_compensation"], "circle"),
        ("quality eval / MPS", FAMILY_COLORS["kv_quality_eval"], "circle"),
        ("head sharing", FAMILY_COLORS["kv_head_sharing"], "circle"),
        ("Pareto frontier", TEXT, "diamond_ring"),
    ], 90, 700, 1100)

    footer(svg, [
        "SOURCE: reports/receipts/cyber_llama_kv_compression_showdown.json -> showdown.layer_suite (K/V aggregates and Pareto frontier ids).",
        "PROXY LIMIT: the public state API exposes no Q or attention weights; K uses captured last-token K rows as queries, V uses softmax(K_ref K_ref^T/sqrt(d)).",
        "These are not full-model perplexity, generation quality, or a GREEN capability claim.",
    ])
    return svg.render(), {
        "id": "02",
        "slug": "02_layer_attention_value_proxies",
        "title": "Layer K/V attention and value-output proxies",
        "caption": "Attention-logit error for K and value-output error for V against compression ratio, with the measured Pareto frontier highlighted. Both are proxies because Q/attention weights are not exposed by the state API.",
        "source": "R214 showdown.layer_suite.k_aggregates / v_aggregates / k_pareto / v_pareto",
        "label": "OBSERVED",
        "w": w,
        "h": h,
    }


# =============================================================================
# Chart 03 - per-codec bar comparison
# =============================================================================


def chart_03(src: Sources):
    w, h = 1280, 760
    svg = SVG(w, h)
    aggs = sorted(src.flat_suite().get("codec_aggregates", []), key=lambda a: a["global_rel_frobenius"])
    title_block(
        svg,
        "Codec comparison at 32-element block size",
        "R214 captured LFM2 flat blocks: compression ratio and relative Frobenius error per codec (sorted by error)",
        "OBSERVED",
    )
    if not aggs:
        svg.text(w / 2, h / 2, "NODATA:flat-block-suite-absent", 14, MUTED, anchor="middle")
        return svg.render(), {"id": "03", "slug": "03_codec_bars", "title": "Codec bars",
                              "caption": "NODATA", "source": "R214", "label": "NODATA", "w": w, "h": h}

    top = 170
    row_h = 27
    label_x = 40
    ratio_x0, ratio_x1 = 300, 750
    err_x0, err_x1 = 810, 1240
    max_ratio = max(a["compression_ratio"] for a in aggs) * 1.02
    max_err = max(a["global_rel_frobenius"] for a in aggs) * 1.02
    rs = Scale(0, max_ratio, ratio_x0, ratio_x1)
    es = Scale(0, max_err, err_x0, err_x1)

    svg.text(ratio_x0, 140, "compression ratio (x)", 12, MUTED, weight="bold")
    svg.text(err_x0, 140, "relative Frobenius error", 12, MUTED, weight="bold")
    svg.text(label_x, 140, "codec / family", 12, MUTED, weight="bold")
    svg.line(ratio_x0, top - 10, ratio_x0, top + row_h * len(aggs) + 4, BORDER, 1)
    svg.line(err_x0, top - 10, err_x0, top + row_h * len(aggs) + 4, BORDER, 1)

    for i, a in enumerate(aggs):
        y = top + i * row_h
        color = FAMILY_COLORS.get(a.get("family", "unknown"), DIM)
        svg.text(label_x, y + 15, a["codec_id"], 11, TEXT, family=FONT_MONO)
        svg.text(label_x, y + 25, a.get("family", "unknown"), 8.5, DIM)
        # ratio bar
        rw = max(1, rs(a["compression_ratio"]) - ratio_x0)
        svg.rect(ratio_x0, y + 4, rw, 14, color, "none", 0, 2, opacity=0.85)
        svg.text(ratio_x0 + rw + 6, y + 15, f"{a['compression_ratio']:.2f}x", 10, MUTED)
        # error bar
        ew = max(1, es(a["global_rel_frobenius"]) - err_x0)
        svg.rect(err_x0, y + 4, ew, 14, color, "none", 0, 2, opacity=0.85)
        svg.text(err_x0 + ew + 6, y + 15, f"{a['global_rel_frobenius']:.5f}", 10, MUTED)

    legend = [
        ("control", FAMILY_COLORS["control"], "square"),
        ("quant ladder", FAMILY_COLORS["kv_quant_ladder"], "square"),
        ("entropy codec", FAMILY_COLORS["kv_entropy_codec"], "square"),
        ("error feedback", FAMILY_COLORS["kv_error_compensation"], "square"),
        ("quality eval", FAMILY_COLORS["kv_quality_eval"], "square"),
    ]
    draw_legend(svg, legend, 40, top + row_h * len(aggs) + 26, 1100)

    footer(svg, [
        "SOURCE: reports/receipts/cyber_llama_kv_compression_showdown.json -> showdown.flat_block_suite.codec_aggregates (36 blocks x 18 codecs).",
        "Bars are measured aggregates over captured LFM2 token rows; ratio = raw_bytes/encoded_bytes, error = global relative Frobenius norm.",
    ])
    return svg.render(), {
        "id": "03",
        "slug": "03_codec_bars",
        "title": "Per-codec ratio and error bars",
        "caption": "Every codec in the captured flat-block suite, sorted by relative Frobenius error. Ratio and error are drawn on separate axes; colours identify the codec family.",
        "source": "R214 showdown.flat_block_suite.codec_aggregates",
        "label": "OBSERVED",
        "w": w,
        "h": h,
    }


# =============================================================================
# Chart 04 - captured LFM2 codec ranking / attention proxy
# =============================================================================


def chart_04(src: Sources):
    w, h = 1280, 760
    svg = SVG(w, h)
    ls = src.layer_suite()
    aggs = ls.get("combined_aggregates", [])
    k_front = set(ls.get("k_pareto", {}).get("frontier_ids", []))
    r2 = [c for c in src.round2_layer() if c.get("family") == "kv_rot_entropy"]
    pool = aggs + r2
    model = src.captured_model()
    title_block(
        svg,
        "Captured LFM2 codec ranking (attention proxy)",
        "Top-k overlap against attention-logit error; bubble size follows compression ratio. OBSERVED on LFM2.5-1.2B, proxy only.",
        "OBSERVED",
    )
    x0, y0, x1, y1 = 100, 150, 880, 640
    if pool:
        xmax = max(a["mean_attention_logit_rel_frobenius"] for a in pool) * 1.08
        xs = Scale(0, xmax, x0, x1)
        ys = Scale(0, 1.02, y1, y0)
        draw_axes(svg, x0, y0, x1, y1, xs, ys, nice_ticks(0, xmax, 5), [0, 0.25, 0.5, 0.75, 1.0],
                  "mean attention-logit relative error", "mean top-k overlap")
        svg.line(x0, ys(0.9), x1, ys(0.9), AMBER, 1, dash="4 5", opacity=0.5)
        svg.text(x1 - 4, ys(0.9) - 6, "top-k overlap = 0.90", 9, AMBER, anchor="end")
        for a in aggs:
            color = FAMILY_COLORS.get(a.get("family", "unknown"), DIM)
            cx = xs(a["mean_attention_logit_rel_frobenius"])
            cy = ys(a["mean_attention_topk_overlap"])
            r = 4 + 2.2 * math.log10(max(1.0, a["compression_ratio"]))
            svg.circle(cx, cy, r, color, "none", 0, opacity=0.75)
            if a["codec_id"] in k_front:
                draw_marker(svg, cx, cy, "ring", TEXT, r=r + 2)
        for a in r2:
            draw_marker(svg, xs(a["mean_attention_logit_rel_frobenius"]), ys(a["mean_attention_topk_overlap"]),
                        "cross", KVRE_COLOR, r=4.5)
        occupied = seed_occupied([(xs(a["mean_attention_logit_rel_frobenius"]), ys(a["mean_attention_topk_overlap"])) for a in pool], r=9)
        for name in ["kvql_4b_rot_sym", "kvql_2b_rot_sym"]:
            a = next((x for x in pool if x["codec_id"] == name), None)
            if not a or a["mean_attention_logit_rel_frobenius"] < 0.002:
                continue
            place_label(svg, xs(a["mean_attention_logit_rel_frobenius"]), ys(a["mean_attention_topk_overlap"]), name, 9, occupied,
                        bounds=(x0, y0, x1, y1), color=KVRE_COLOR if name.startswith("kvre_") else TEXT)

        # Side reading guide: best overlap among actually-compressing codecs.
        ranked = sorted([a for a in pool if a["compression_ratio"] > 2.0],
                        key=lambda a: (a["mean_attention_topk_overlap"], -a["mean_attention_logit_rel_frobenius"]), reverse=True)
        svg.rect(930, 150, 310, 490, SURFACE, BORDER, 1, 8)
        svg.text(948, 178, "Top-8 by top-k overlap", 13, TEXT, weight="bold")
        svg.text(948, 198, "ratio > 2.0 (fp16/lossless excluded)", 9, DIM)
        svg.text(948, 214, "codec", 9, DIM, family=FONT_MONO)
        svg.text(1160, 214, "ratio", 9, DIM, anchor="end", family=FONT_MONO)
        svg.text(1216, 214, "logit-err", 9, DIM, anchor="end", family=FONT_MONO)
        svg.text(1252, 214, "top-k", 9, DIM, anchor="end", family=FONT_MONO)
        for i, a in enumerate(ranked[:8]):
            y = 238 + i * 33
            svg.text(948, y, a["codec_id"][:28], 10, FAMILY_COLORS.get(a.get("family", "unknown"), DIM), family=FONT_MONO)
            svg.text(1160, y, f"{a['compression_ratio']:.2f}x", 10, MUTED, anchor="end", family=FONT_MONO)
            svg.text(1220, y, f"{a['mean_attention_logit_rel_frobenius']:.4f}", 10, MUTED, anchor="end", family=FONT_MONO)
            svg.text(1248, y, f"{a['mean_attention_topk_overlap']:.2f}", 10, MUTED, anchor="end", family=FONT_MONO)
        svg.text(948, 520, f"model: {model.get('basename', 'NODATA')}", 9.5, MUTED, family=FONT_MONO)
        svg.text(948, 538, f"arch: {model.get('arch', 'NODATA')}  layers: {model.get('n_layer', 'NODATA')}", 9.5, MUTED, family=FONT_MONO)
        svg.text(948, 556, f"head_dim hint: {src.showdown.get('showdown', {}).get('extract', {}).get('head_dim', 'NODATA')}", 9.5, MUTED, family=FONT_MONO)
        svg.text(948, 574, "ring = R214 K Pareto frontier", 9.5, DIM)
        svg.text(948, 592, "bubble = ratio; cross = R235 KVRE", 9.5, DIM)
        svg.text(948, 610, "PROXY: self-key queries (no Q exposed)", 9.5, AMBER)
    else:
        svg.text(w / 2, h / 2, "NODATA:layer-suite-absent", 14, MUTED, anchor="middle")

    footer(svg, [
        "SOURCE: cyber_llama_kv_compression_showdown.json -> showdown.layer_suite.combined_aggregates + k_pareto; cyber_llama_kv_compression_round2.json -> benchmark.layer_suite.codecs.",
        "PROXY LIMIT: top-k overlap is computed against the captured K attention proxy, not a full model forward pass; no perplexity claim.",
    ])
    return svg.render(), {
        "id": "04",
        "slug": "04_lfm2_codec_ranking",
        "title": "Captured LFM2 codec ranking",
        "caption": "Attention-proxy ranking on the captured LFM2 model: top-k overlap vs attention-logit error, with compression ratio as bubble size and the R214 K Pareto frontier ringed. Crosses are R235 KVRE round-2 rows.",
        "source": "R214 showdown.layer_suite.combined_aggregates + k_pareto; R235 round2 benchmark.layer_suite.codecs",
        "label": "OBSERVED",
        "w": w,
        "h": h,
    }


# =============================================================================
# Chart 05 - multi-model bytes / error summary
# =============================================================================


def chart_05(src: Sources):
    w, h = 1280, 760
    svg = SVG(w, h)
    mm = src.multimodel
    title_block(
        svg,
        "Multi-model KV suite: bytes and reconstruction error",
        "R239 five captured models, aggregates only (no per-row data in the receipt). All models OBSERVED.",
        "OBSERVED",
    )
    if not mm:
        svg.text(w / 2, h / 2, "NODATA:multimodel-receipt-absent", 14, MUTED, anchor="middle")
        return svg.render(), {"id": "05", "slug": "05_model_suite_summary", "title": "Multi-model summary",
                              "caption": "NODATA: multimodel receipt absent.", "source": "R239", "label": "NODATA", "w": w, "h": h}

    models = mm.get("models", [])
    short = {"lfm2": "LFM2", "nemotron_h": "Nemotron", "gemma3": "rnj-1", "gemma4": "gemma-4", "qwen35": "Qwen3.5"}
    codecs = ["control_naive_int8", "kvql_8b_rot_sym", "control_naive_int4"]
    raw_color = "#cbd5e1"
    byte_colors = [SLATE, CYAN]
    err_colors = [SLATE, CYAN, AMBER]

    def agg(model, codec):
        for a in model.get("flat_block_suite", {}).get("codec_aggregates", []):
            if a["codec_id"] == codec:
                return a
        return None

    # Left panel: bytes per model (raw + encoded for three codecs).
    lx0, lx1, ly0, ly1 = 90, 620, 180, 590
    max_kib = max([m["flat_block_suite"]["codec_aggregates"][0]["raw_bytes"] / 1024 for m in models] + [1])
    ls = Scale(0, max_kib * 1.05, ly1, ly0)
    svg.rect(lx0, ly0, lx1 - lx0, ly1 - ly0, SURFACE, BORDER, 1, 8)
    svg.text((lx0 + lx1) / 2, 160, "captured KV bytes per model (KiB)", 12, TEXT, anchor="middle", weight="bold")
    group_w = (lx1 - lx0 - 40) / max(1, len(models))
    bar_w = group_w / 5.0
    for gi, m in enumerate(models):
        gx = lx0 + 20 + gi * group_w
        raw = m["flat_block_suite"]["codec_aggregates"][0]["raw_bytes"] / 1024
        vals = [(raw, raw_color, "raw")] + [((agg(m, c) or {}).get("encoded_bytes", 0) / 1024, byte_colors[i], c) for i, c in enumerate(codecs[:2])]
        for bi, (val, color, _) in enumerate(vals):
            bx = gx + bi * bar_w * 1.15
            bh = max(1, ly1 - ls(val))
            svg.rect(bx, ly1 - bh, bar_w, bh, color, "none", 0, 2, opacity=0.9)
        svg.text(gx + group_w / 2 - 8, ly1 + 18, short.get(m["model"]["arch"], m["model"]["arch"][:9]), 10, TEXT, anchor="middle")
        svg.text(gx + group_w / 2 - 8, ly1 + 32, f"{m['flat_block_suite']['n_blocks']} blk", 8.5, DIM, anchor="middle")
    for t in nice_ticks(0, max_kib * 1.05, 5):
        py = ls(t)
        svg.line(lx0, py, lx1, py, GRID, 1)
        svg.text(lx0 - 8, py + 4, f"{t:.0f}", 10, MUTED, anchor="end")
    svg.text(lx0 - 52, (ly0 + ly1) / 2, "KiB", 11, MUTED, anchor="middle", extra=f' transform="rotate(-90 {n(lx0 - 52)} {n((ly0 + ly1) / 2)})"')

    # Right panel: error per model for the same codecs (log scale spans the 8-bit cluster and int4).
    rx0, rx1, ry0, ry1 = 680, 1210, 180, 590
    emin, emax = 0.003, 0.2
    rs = Scale(math.log10(emin), math.log10(emax), ry1, ry0)
    svg.rect(rx0, ry0, rx1 - rx0, ry1 - ry0, SURFACE, BORDER, 1, 8)
    svg.text((rx0 + rx1) / 2, 160, "flat-block relative Frobenius error per model (log)", 12, TEXT, anchor="middle", weight="bold")
    group_w = (rx1 - rx0 - 40) / max(1, len(models))
    bar_w = group_w / 4.2
    for gi, m in enumerate(models):
        gx = rx0 + 20 + gi * group_w
        for ci, c in enumerate(codecs):
            a = agg(m, c)
            val = a["global_rel_frobenius"] if a else 0
            bx = gx + ci * bar_w * 1.12
            bh = max(0.5, ry1 - rs(math.log10(max(val, emin))))
            svg.rect(bx, ry1 - bh, bar_w, bh, err_colors[ci], "none", 0, 2, opacity=0.9)
            if val > 0:
                svg.text(bx + bar_w / 2, ry1 - bh - 5, f"{val:.4f}", 7.5, MUTED, anchor="middle")
        svg.text(gx + group_w / 2 - 8, ry1 + 18, short.get(m["model"]["arch"], m["model"]["arch"][:9]), 10, TEXT, anchor="middle")
        svg.text(gx + group_w / 2 - 8, ry1 + 32, f"{m['flat_block_suite']['row_count']} rows", 8.5, DIM, anchor="middle")
    for t in (0.005, 0.01, 0.02, 0.05, 0.1, 0.2):
        py = rs(math.log10(t))
        svg.line(rx0, py, rx1, py, GRID, 1)
        svg.text(rx0 - 8, py + 4, tick_fmt(t), 10, MUTED, anchor="end")

    draw_legend(svg, [
        ("raw f32 bytes", raw_color, "square"),
        ("naive int8 (bytes + error)", SLATE, "square"),
        ("KVQL 8-bit rotated (bytes + error)", CYAN, "square"),
        ("naive int4 (error only)", AMBER, "square"),
    ], 90, 650, 1100)

    statuses = mm.get("cross_model_summary", {}).get("model_statuses", [])
    svg.text(90, 692, f"models OBSERVED: {mm.get('cross_model_summary', {}).get('observed_models', 'NODATA')} | "
                      f"NODATA models: {mm.get('cross_model_summary', {}).get('nodata_models', 'NODATA')} | "
                      f"pareto-listed models: {len(statuses)}", 10.5, MUTED)

    footer(svg, [
        "SOURCE: reports/receipts/cyber_llama_kv_compression_multimodel.json (R239) -> models[].flat_block_suite.codec_aggregates.",
        "LIMIT: the R239 receipt stores aggregates only; per-row distributions and confidence intervals are not in the receipt. No perplexity claim.",
    ])
    return svg.render(), {
        "id": "05",
        "slug": "05_model_suite_summary",
        "title": "Multi-model bytes and error summary",
        "caption": "Captured KV bytes and flat-block reconstruction error for the five R239 models across raw f32, naive int8/int4 and KVQL 8-bit rotated. The error panel is log-scaled. The receipt exposes aggregates only.",
        "source": "R239 multimodel models[].flat_block_suite.codec_aggregates",
        "label": "OBSERVED",
        "w": w,
        "h": h,
    }


# =============================================================================
# Chart 06 - method architecture / decision diagram
# =============================================================================


def chart_06(src: Sources):
    w, h = 1400, 1060
    svg = SVG(w, h)
    title_block(
        svg,
        "KV compression method map",
        "How the classical codec families in this showdown relate to the quality gates that produce the Pareto frontier",
        "MIXED",
    )

    def box(x, y, bw, bh, title, lines, color):
        svg.rect(x, y, bw, bh, SURFACE2, BORDER, 1, 8)
        svg.rect(x, y, 4, bh, color, "none", 0, 2)
        svg.text(x + 16, y + 24, title, 13, color, weight="bold")
        for i, line in enumerate(lines):
            svg.text(x + 16, y + 44 + i * 15, line, 10.5, MUTED)

    # Input.
    box(400, 100, 600, 64, "Captured KV blocks (K/V float rows)",
        ["llama_state_seq_get_data(seq_id=0) - R214 LFM2, R239 5 models - OBSERVED"], CYAN)

    # Family container.
    fx, fy, fw, fh = 100, 210, 1200, 422
    svg.rect(fx, fy, fw, fh, SURFACE, BORDER, 1, 10)
    svg.text(fx + 20, fy + 26, "Codec families (classical CPU, deterministic, no quantum speedup claimed)", 13, TEXT, weight="bold")

    items = [
        ("Control baseline", ["f32 / fp16 roundtrip", "naive int8/int4, per-32 symmetric scale"], FAMILY_COLORS["control"]),
        ("KVQL - quantization ladder", ["symmetric bits 8 / 4 / 2", "optional FWHT rotation; 3D per-head variant"], FAMILY_COLORS["kv_quant_ladder"]),
        ("KVEN - entropy codec", ["per-32 quantizer + entropy-coded codes", "explicit f32 scale side bytes on the wire"], FAMILY_COLORS["kv_entropy_codec"]),
        ("KVEC - error feedback", ["residual feedback gain/decay", "auto lossless fallback"], FAMILY_COLORS["kv_error_compensation"]),
        ("KVSHARE - head sharing", ["shared basis r2 / r4 / r8", "error-budget clamp; strict budgets fall back to raw"], FAMILY_COLORS["kv_head_sharing"]),
        ("KVQE-3D / MPS", ["matrix-product-state rank 2 / 4", "per-head low-rank factorization"], FAMILY_COLORS["kv_mps"]),
        ("KVRE - round 2 (R235)", ["rotated block quant + rowlog8 scales", "adaptive bits; entropy/outlier selectors"], KVRE_COLOR),
        ("ASTR / SHARD probes", ["spectral-tensor and grouped-residual KV", "single-point configs in round 2"], INDIGO),
    ]
    for i, (title, lines, color) in enumerate(items):
        col, row = i % 2, i // 2
        box(fx + 30 + col * 580, fy + 44 + row * 92, 550, 78, title, lines, color)

    # Arrows down the pipeline.
    svg.arrow(700, 164, 700, 210, MUTED)
    svg.arrow(700, 632, 700, 684, MUTED)

    box(250, 684, 900, 66, "Reconstruction metrics",
        ["relative Frobenius error (global / max), cosine similarity, MAE, max abs error, encoded bytes"], EMERALD)
    svg.arrow(700, 750, 700, 800, MUTED)
    box(250, 800, 900, 66, "Attention / value proxies",
        ["top-k overlap, attention-logit rel error, softmax JS/KL, value-output rel error"], VIOLET)
    svg.arrow(700, 866, 700, 916, MUTED)

    box(250, 916, 560, 66, "Pareto frontier (per suite)",
        ["min error vs max compression ratio - receipt labels OBSERVED / SYNTHETIC / NODATA"], AMBER)

    round2 = src.round2 is not None
    note_box(svg, 840, 916, 220, 66, "SYNTHETIC reference",
             ["kv_quality_eval fixture registry", "NOT live-model quality evidence"], AMBER)
    if round2:
        r2_lines = [f"OBSERVED - {len(src.round2_flat())} flat + {len(src.round2_layer())} layer rows",
                    "cyber_llama_kv_compression_round2.json"]
    else:
        r2_lines = ["NODATA:receipt-absent", "cyber_llama_kv_compression_round2.json"]
    note_box(svg, 1080, 916, 280, 66, "round-2 KVRE", r2_lines, EMERALD if round2 else SLATE)

    footer(svg, [
        "This diagram is a method map, not a measured result. Only the receipts supply numbers; absent data stays NODATA:<reason>.",
        "Head-sharing rows with strict error budgets select lossless raw fallback (ratio < 1 in the single-model receipt), which is why they sit at the far left of the Pareto plots.",
    ])
    return svg.render(), {
        "id": "06",
        "slug": "06_method_map",
        "title": "KV compression method map",
        "caption": "Codec families in the showdown and the metric/proxy gates that feed the Pareto frontier, including the R235 KVRE round-2 family when its receipt is present.",
        "source": "codec families and metrics from the R214/R239/R235 receipts",
        "label": "MIXED:OBSERVED+SYNTHETIC",
        "w": w,
        "h": h,
    }


CHART_FUNCS = [chart_01, chart_02, chart_03, chart_04, chart_05, chart_06]


# =============================================================================
# PNG rendering (headless Chrome; no network)
# =============================================================================


def find_chrome() -> str | None:
    for cand in ("/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser"):
        p = Path(cand)
        if p.is_file() and p.stat().st_mode & 0o111:
            return str(p)
    for cand in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        found = shutil.which(cand)
        if found:
            return found
    return None


def wrapper_html(svg_text: str, w: int, h: int) -> str:
    body = re.sub(r"^\s*<\?xml[^>]*\?>\s*", "", svg_text)
    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"/><style>\n"
        f"html,body{{margin:0;padding:0;width:{w}px;height:{h}px;overflow:hidden;background:{BG};}}\n"
        f".frame{{width:{w}px;height:{h}px;overflow:hidden;}}\n"
        f".frame>svg{{width:{w}px !important;height:{h}px !important;display:block;}}\n"
        "</style></head><body><div class=\"frame\">" + body + "</div></body></html>\n"
    )


def render_png(svg_text: str, png_path: Path, w: int, h: int, scale: int = 2, timeout: int = 90) -> tuple[bool, str]:
    chrome = find_chrome()
    if not chrome:
        return False, "NODATA:renderer-unavailable"
    png_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="r270_png_") as td:
        tmp = Path(td)
        page = tmp / "chart.html"
        profile = tmp / "chrome_profile"
        profile.mkdir()
        page.write_text(wrapper_html(svg_text, w, h), encoding="utf-8")
        cmd = [
            chrome, "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
            "--disable-dev-shm-usage", "--disable-extensions", "--disable-background-networking",
            "--no-first-run", f"--user-data-dir={profile}", f"--force-device-scale-factor={scale}",
            f"--window-size={w},{h}", f"--screenshot={png_path.resolve()}", page.resolve().as_uri(),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"NODATA:renderer-error:{type(exc).__name__}"
        if proc.returncode != 0:
            return False, f"NODATA:renderer-rc-{proc.returncode}"
        if not png_path.is_file() or png_path.stat().st_size == 0:
            return False, "NODATA:renderer-no-output"
        return True, f"google-chrome@{scale}x"


def png_size(path: Path) -> tuple[int, int] | None:
    try:
        with path.open("rb") as fh:
            head = fh.read(24)
        if head[:8] != b"\x89PNG\r\n\x1a\n" or head[12:16] != b"IHDR":
            return None
        return struct.unpack(">II", head[16:24])
    except OSError:
        return None


# =============================================================================
# HTML report
# =============================================================================

CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; background: #0b101b; color: #f1f5f9; font-family: Inter, -apple-system, 'Segoe UI', Roboto, sans-serif; line-height: 1.55; }
main { max-width: 1500px; margin: 0 auto; padding: 40px 32px 80px; }
h1 { font-size: 30px; margin: 0 0 6px; }
h2 { font-size: 20px; margin: 44px 0 10px; color: #f1f5f9; border-bottom: 1px solid #27354f; padding-bottom: 8px; }
h3 { font-size: 15px; margin: 26px 0 8px; color: #cbd5e1; }
p, li { color: #cbd5e1; font-size: 14px; }
.sub { color: #94a3b8; font-size: 14px; margin: 0 0 22px; }
.badges { display: flex; gap: 8px; flex-wrap: wrap; margin: 18px 0 8px; }
.badge { border: 1px solid #27354f; background: #172033; border-radius: 999px; padding: 3px 11px; font-size: 12px; color: #cbd5e1; }
.badge.obs { border-color: #10b981; color: #10b981; }
.badge.syn { border-color: #f59e0b; color: #f59e0b; }
.badge.nodata { border-color: #64748b; color: #94a3b8; }
.card { background: #111827; border: 1px solid #27354f; border-radius: 12px; padding: 18px 20px; margin: 18px 0; }
.chart { background: #111827; border: 1px solid #27354f; border-radius: 12px; padding: 10px; margin: 20px 0; overflow: hidden; }
.chart svg { width: 100%; height: auto; display: block; border-radius: 8px; }
.caption { color: #94a3b8; font-size: 13px; padding: 10px 10px 4px; }
.caption b { color: #cbd5e1; }
table { border-collapse: collapse; width: 100%; font-size: 12.5px; margin: 10px 0 6px; }
th { text-align: left; color: #94a3b8; font-weight: 600; border-bottom: 1px solid #27354f; padding: 7px 10px; white-space: nowrap; }
td { border-bottom: 1px solid #172033; padding: 6px 10px; color: #cbd5e1; font-variant-numeric: tabular-nums; }
td.mono, th.mono { font-family: 'Liberation Mono', 'DejaVu Sans Mono', monospace; }
tr:hover td { background: #172033; }
.table-wrap { overflow-x: auto; }
.note { border-left: 3px solid #f59e0b; background: #172033; padding: 10px 14px; border-radius: 0 8px 8px 0; margin: 12px 0; font-size: 13px; color: #cbd5e1; }
.note.bad { border-left-color: #64748b; }
.note.ok { border-left-color: #10b981; }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 18px; }
code { font-family: 'Liberation Mono', 'DejaVu Sans Mono', monospace; font-size: 12px; color: #7dd3fc; background: #172033; padding: 1px 5px; border-radius: 4px; }
.small { font-size: 12px; color: #94a3b8; }
ul { margin: 6px 0 6px 20px; padding: 0; }
li { margin: 4px 0; }
footer { margin-top: 50px; border-top: 1px solid #27354f; padding-top: 16px; color: #64748b; font-size: 12px; }
"""


def table(headers, rows, mono_cols=()) -> str:
    def th(i, h):
        cls = ' class="mono"' if i in mono_cols else ""
        return f"<th{cls}>{esc(h)}</th>"

    def td(i, c):
        cls = ' class="mono"' if i in mono_cols else ""
        return f"<td{cls}>{esc(c)}</td>"

    head = "".join(th(i, hh) for i, hh in enumerate(headers))
    body = "".join("<tr>" + "".join(td(i, c) for i, c in enumerate(r)) + "</tr>" for r in rows)
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def build_html(src: Sources, chart_meta: list[dict], svg_texts: dict[str, str], png_status: dict[str, str],
               manifest: dict, manifest_path: str) -> str:
    model = src.captured_model()
    observed_models = ((src.multimodel or {}).get("cross_model_summary", {}).get("observed_models")) or (1 if src.showdown else 0)
    provenance_rows = []
    for entry in src.source_entries():
        provenance_rows.append([
            Path(entry["path"]).name,
            entry["schema"] or "-",
            entry["generated_utc"] or "-",
            entry["status"],
            (entry["sha256"] or "-")[:16],
            (entry["payload_sha256"] or "-")[:16],
        ])

    flat = src.flat_suite().get("codec_aggregates", [])
    flat_rows = [[
        a["codec_id"], a.get("family", ""), a.get("config", ""), f"{a['compression_ratio']:.3f}",
        f"{a['global_rel_frobenius']:.5f}", f"{a['mean_cosine_similarity']:.6f}",
        f"{a['mean_mae']:.5f}", str(a["encoded_bytes"]),
    ] for a in sorted(flat, key=lambda x: x["global_rel_frobenius"])]

    ls = src.layer_suite()
    k_rows = [[
        a["codec_id"], f"{a['compression_ratio']:.3f}", f"{a['global_rel_frobenius']:.5f}",
        f"{a.get('mean_attention_logit_rel_frobenius', 0):.5f}", f"{a.get('mean_attention_topk_overlap', 0):.3f}",
        f"{a['mean_cosine_similarity']:.6f}",
    ] for a in sorted(ls.get("k_aggregates", []), key=lambda x: x.get("mean_attention_logit_rel_frobenius", 0))]
    v_rows = [[
        a["codec_id"], f"{a['compression_ratio']:.3f}", f"{a['global_rel_frobenius']:.5f}",
        f"{a.get('mean_value_output_rel_frobenius', 0):.5f}", f"{a['mean_cosine_similarity']:.6f}",
    ] for a in sorted(ls.get("v_aggregates", []), key=lambda x: x.get("mean_value_output_rel_frobenius", 0))]

    mm_rows, mm_mean_rows = [], []
    if src.multimodel:
        for m in src.multimodel.get("models", []):
            mm_rows.append([
                m["model_id"], m["model"]["arch"], str(m["flat_block_suite"]["n_blocks"]),
                str(m["flat_block_suite"]["row_count"]), str(m["flat_block_suite"]["codec_aggregates"][0]["raw_bytes"]),
                m["capture_status"],
            ])
        for r in src.mm_flat_means():
            mm_mean_rows.append([r["codec_id"], f"{r['mean_compression_ratio']:.3f}",
                                 f"{r['mean_global_rel_frobenius']:.5f}", str(r["n_models"])])

    r2_flat = src.round2_flat()
    r2_layer = src.round2_layer()
    r2_flat_rows = [[
        c["codec_id"], c.get("family", ""), c.get("config", ""), f"{c['compression_ratio']:.3f}",
        f"{c['global_rel_frobenius_error']:.5f}", str(c.get("wire_bytes", "")),
        str(c.get("entropy_rows", "")), str(c.get("outlier_blocks", "")), str(c.get("raw_rows", "")),
    ] for c in sorted(r2_flat, key=lambda x: x["global_rel_frobenius_error"])]
    r2_layer_rows = [[
        c["codec_id"], f"{c['compression_ratio']:.3f}", f"{c['global_rel_frobenius_error']:.5f}",
        f"{c.get('mean_attention_logit_rel_frobenius', 0):.5f}", f"{c.get('mean_attention_topk_overlap', 0):.3f}",
        f"{c.get('mean_value_output_rel_frobenius', 0):.5f}", str(c.get("wire_bytes", "")), str(c.get("raw_rows", "")),
    ] for c in sorted(r2_layer, key=lambda x: x.get("mean_attention_logit_rel_frobenius", 0))]

    syn_rows = []
    for fx in src.synthetic_fixtures():
        for r in fx.get("rows", []):
            syn_rows.append([fx.get("pattern", ""), fx.get("fixture_label", "SYNTHETIC"), r["codec_id"],
                             f"{r['compression_ratio']:.3f}", f"{r['rel_frobenius']:.5f}",
                             f"{r.get('attention_topk_overlap', 0):.3f}", r.get("status", "")])

    limitations = []
    if src.showdown:
        for item in src.showdown.get("remaining_limits", []):
            if item not in limitations:
                limitations.append(item)
    if src.multimodel:
        for item in src.multimodel.get("remaining_limits", []):
            if item not in limitations:
                limitations.append(item)
    if src.round2:
        for item in src.round2.get("remaining_limits", []):
            if item not in limitations:
                limitations.append(item)
    extra_limits = []
    if src.round2:
        extra_limits += [
            "R235 KVRE rows are aggregates over the same single LFM2 capture (no new model or prompt); the round-2 gains are specific to that capture.",
            "KVRE wire bytes include its 32-byte header and 32-byte SHA-256 trailer; naive controls in the same receipt use the R214 no-header convention.",
            "Entropy coding selected zero rows and outlier split selected zero blocks on the main dense block=32 captured configs; they are not the source of the main KVRE gain.",
        ]
    else:
        extra_limits.append("cyber_llama_kv_compression_round2.json: NODATA:receipt-absent - no round-2 numbers are shown.")
    extra_limits += [
        "No perplexity, task accuracy, or generation-quality evaluation is performed or claimed; reconstruction error and attention/value proxies are the only quality signals.",
        "The R239 multi-model receipt exposes aggregates only; per-row distributions and confidence intervals are not available from it.",
        "The synthetic fixture registry is labelled SYNTHETIC and is not evidence of live-model quality.",
        "PNG is a headless-Chrome rasterization of the same SVG; the SVG is the source of truth. If the renderer is unavailable the PNG slot is NODATA.",
        "Nothing here is GREEN: each series is OBSERVED, SYNTHETIC, or NODATA:<reason>.",
    ]
    for item in extra_limits:
        if item not in limitations:
            limitations.append(item)

    chart_sections = []
    artifact_by_path = {a["path"]: a for a in manifest["artifacts"]}
    for meta in chart_meta:
        svg_rel = f"{manifest['charts_dir']}/{meta['slug']}.svg"
        png_rel = f"{manifest['charts_dir']}/{meta['slug']}.png"
        svg_art = artifact_by_path.get(svg_rel)
        png_art = artifact_by_path.get(png_rel)
        svg_fp = svg_art["sha256"][:12] if svg_art else "NODATA"
        png_line = (f"PNG {png_art['bytes']} B - sha256 {png_art['sha256'][:12]}"
                    if png_art else f"PNG NODATA ({png_status.get(meta['slug'], 'not-rendered')})")
        chart_sections.append(
            f'<div class="chart" id="chart-{meta["id"]}">{svg_texts[meta["slug"]]}'
            f'<div class="caption"><b>{meta["id"]} - {esc(meta["title"])}</b> [{esc(meta["label"])}]<br/>{esc(meta["caption"])}<br/>'
            f'<span class="small">source: {esc(meta["source"])} | SVG sha256 {svg_fp} | {esc(png_line)}</span></div></div>'
        )

    html_doc = (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"/>"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"/>"
        "<title>KV compression report - cyber-harness</title><style>" + CSS + "</style></head><body><main>"
        "<h1>KV compression report</h1>"
        "<p class=\"sub\">Plan 50 / R214 / R235 / R239 evidence, generated reproducibly from persisted receipts by "
        "<code>scripts/reports/generate_kv_compression_report.py</code>.</p>"
        f"<div class=\"badges\"><span class=\"badge obs\">OBSERVED: {observed_models} captured model(s)</span>"
        "<span class=\"badge syn\">SYNTHETIC: kv_quality_eval fixtures</span>"
        + (f"<span class=\"badge obs\">round-2 KVRE: OBSERVED ({len(r2_flat)} flat / {len(r2_layer)} layer)</span>"
           if src.round2 else "<span class=\"badge nodata\">round-2 receipt: NODATA</span>") +
        "<span class=\"badge\">no GREEN claim</span></div>"
        "<div class=\"card\"><h3 style=\"margin-top:0\">At a glance</h3><ul>"
        f"<li>Captured model in the single-model receipt: <code>{esc(model.get('basename', 'NODATA'))}</code> "
        f"({esc(model.get('arch', 'NODATA'))}, {model.get('n_layer', 'NODATA')} layers, {model.get('n_head', 'NODATA')} heads, "
        f"{model.get('n_head_kv', 'NODATA')} KV heads).</li>"
        f"<li>Single-model flat suite: {len(flat)} codec aggregates; layer suite: {len(ls.get('rows', []))} K/V rows.</li>"
        f"<li>Multi-model receipt: {((src.multimodel or {}).get('cross_model_summary', {}).get('observed_models', 'NODATA'))} models OBSERVED, "
        f"{((src.multimodel or {}).get('cross_model_summary', {}).get('nodata_models', 'NODATA'))} NODATA.</li>"
        + (f"<li>Round-2 KVRE (R235): {len(r2_flat)} flat and {len(r2_layer)} layer codec aggregates OBSERVED on the same R214 capture.</li>"
           if src.round2 else "<li>Round-2 KVRE (R235): NODATA:receipt-absent.</li>") +
        "<li>Metrics are reconstruction error and attention/value proxies - not perplexity or generation quality.</li>"
        "</ul></div>"
        "<h2>1. Provenance</h2>"
        "<p>Only persisted receipts under <code>reports/receipts/</code> are read. File SHA-256 and the receipts' own payload SHA-256 are recorded in the manifest; no metric is retyped by hand.</p>"
        + table(["receipt", "schema", "generated_utc", "status", "file sha256", "payload sha256"], provenance_rows, (0, 1))
        + "<div class=\"note ok\">OBSERVED means the KV data was captured from a real GGUF through <code>llama_state_seq_get_data(seq_id=0)</code> and parsed by the linked build. SYNTHETIC is the fixture registry. NODATA is typed absence, never zero.</div>"
        "<h2>2. Methods</h2>"
        "<div class=\"grid2\"><div class=\"card\"><h3 style=\"margin-top:0\">Codec families</h3><ul>"
        "<li><b>Control</b>: f32 / fp16 roundtrip, naive per-32-block symmetric int8 and int4.</li>"
        "<li><b>KVQL (quantization ladder)</b>: symmetric 8/4/2-bit blocks with an optional per-row FWHT rotation; a 3D per-head variant is also measured.</li>"
        "<li><b>KVEN (entropy codec)</b>: per-32 quantizer + entropy-coded integer codes, with explicit f32 scale side bytes counted on the wire.</li>"
        "<li><b>KVEC (error feedback)</b>: residual feedback with gain/decay and automatic lossless fallback.</li>"
        "<li><b>KVSHARE (head sharing)</b>: shared basis at rank 2/4/8 with an error-budget clamp; strict budgets select lossless raw fallback.</li>"
        "<li><b>MPS</b>: matrix-product-state low-rank factorization at rank 2/4 per head.</li>"
        "<li><b>KVRE (round 2)</b>: rotated block quantization with fp16 or per-row log8 scales, adaptive bit water-fill, optional entropy coding and outlier split, sealed with a 64-byte header/trailer.</li>"
        "<li><b>ASTR / SHARD</b>: spectral-tensor and grouped-residual KV probes (single-point configs in the round-2 receipt).</li></ul></div>"
        "<div class=\"card\"><h3 style=\"margin-top:0\">Metrics and proxies</h3><ul>"
        "<li><b>Reconstruction</b>: relative Frobenius error (global and max), cosine similarity, MAE, max abs error, encoded wire bytes.</li>"
        "<li><b>K attention proxy</b>: captured last-token K rows are used as queries (the public state API exposes no Q), giving attention-logit error, top-k overlap and softmax JS/KL.</li>"
        "<li><b>V proxy</b>: value-output reconstruction under reference-key attention weights.</li>"
        "<li><b>Pareto</b>: minimize error while maximizing compression ratio, per suite; frontier ids come from the receipts.</li></ul></div></div>"
        "<h2>3. Charts</h2>" + "".join(chart_sections)
        + "<h2>4. Results tables</h2>"
        "<h3>4.1 Flat-block aggregates - captured LFM2 (OBSERVED)</h3>"
        + table(["codec", "family", "config", "ratio", "rel Frobenius", "cosine", "MAE", "encoded B"], flat_rows, (0, 2))
        + "<h3>4.2 Layer K aggregates - captured LFM2 (OBSERVED)</h3>"
        + table(["codec", "ratio", "rel Frobenius", "attention-logit err", "top-k overlap", "cosine"], k_rows, (0,))
        + "<h3>4.3 Layer V aggregates - captured LFM2 (OBSERVED)</h3>"
        + table(["codec", "ratio", "rel Frobenius", "value-output err", "cosine"], v_rows, (0,))
        + "<h3>4.4 Multi-model suite (R239, OBSERVED aggregates)</h3>"
        + table(["model", "arch", "blocks", "rows", "raw bytes", "capture"], mm_rows, (0, 1))
        + "<h3>4.5 Cross-model flat codec means</h3>"
        + table(["codec", "mean ratio", "mean rel Frobenius", "models"], mm_mean_rows, (0,))
        + "<h3>4.6 Synthetic reference fixtures (SYNTHETIC - not live-model evidence)</h3>"
        + table(["pattern", "label", "codec", "ratio", "rel Frobenius", "top-k overlap", "status"], syn_rows, (0, 2))
        + (("<h3>4.7 Round-2 KVRE flat aggregates (R235, OBSERVED)</h3>"
            + table(["codec", "family", "config", "ratio", "rel Frobenius", "wire B", "entropy rows", "outlier blocks", "raw rows"],
                    r2_flat_rows, (0, 2))
            + "<h3>4.8 Round-2 KVRE layer aggregates (R235, OBSERVED)</h3>"
            + table(["codec", "ratio", "rel Frobenius", "attention-logit err", "top-k overlap", "value-output err", "wire B", "raw rows"],
                    r2_layer_rows, (0,)))
           if src.round2 else
           ("<h3>4.7 Round-2 KVRE</h3><div class=\"note bad\">NODATA:receipt-absent - cyber_llama_kv_compression_round2.json is not present.</div>"))
        + "<h2>5. Limitations</h2><ul>"
        + "".join(f"<li>{esc(item)}</li>" for item in limitations)
        + "</ul>"
        "<h2>6. Reproducibility</h2>"
        "<div class=\"card\"><p style=\"margin-top:0\">Regenerate from the repository root:</p>"
        "<p><code>python3 scripts/reports/generate_kv_compression_report.py</code><br/>"
        "<code>python3 scripts/reports/generate_kv_compression_report.py --verify-only</code></p>"
        f"<p class=\"small\">Manifest: <code>{esc(manifest_path)}</code> - {manifest['artifact_count']} artifacts. "
        "The manifest records every artifact's SHA-256 and byte count plus <code>manifest_sha256</code>; "
        "<code>--verify-only</code> re-checks them.</p></div>"
        "<footer>Generated by scripts/reports/generate_kv_compression_report.py (Python3 stdlib). "
        "Receipts are the evidence; this report adds no fabricated metrics and no GREEN status.</footer>"
        "</main></body></html>\n"
    )
    return html_doc


# =============================================================================
# Manifest
# =============================================================================


def artifact_entry(chart_id: str, kind: str, path: Path, root: Path) -> dict:
    data = path.read_bytes()
    return {
        "chart_id": chart_id,
        "kind": kind,
        "path": str(path.relative_to(root)) if path.is_relative_to(root) else str(path),
        "bytes": len(data),
        "sha256": sha256_bytes(data),
    }


def canonical_manifest(manifest: dict) -> str:
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def finalize_manifest(manifest: dict) -> dict:
    manifest = dict(manifest)
    manifest.pop("manifest_sha256", None)
    manifest["manifest_sha256"] = sha256_bytes(canonical_manifest(manifest).encode("utf-8"))
    return manifest


def verify_manifest(manifest: dict, root: Path) -> list[str]:
    errors = []
    declared = manifest.get("manifest_sha256")
    recomputed = sha256_bytes(canonical_manifest(manifest).encode("utf-8"))
    if declared != recomputed:
        errors.append(f"manifest_sha256 mismatch: declared {declared} recomputed {recomputed}")
    for art in manifest.get("artifacts", []):
        p = root / art["path"]
        if not p.is_file():
            errors.append(f"missing artifact: {art['path']}")
            continue
        data = p.read_bytes()
        if len(data) != art["bytes"]:
            errors.append(f"bytes mismatch: {art['path']} ({len(data)} != {art['bytes']})")
        if sha256_bytes(data) != art["sha256"]:
            errors.append(f"sha256 mismatch: {art['path']}")
    return errors


# =============================================================================
# Main
# =============================================================================


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1] if __doc__ else "KV compression report generator")
    ap.add_argument("--root", default=None, help="repository root (default: two levels above this script)")
    ap.add_argument("--receipts-dir", default=None)
    ap.add_argument("--charts-dir", default=None)
    ap.add_argument("--html-out", default=None)
    ap.add_argument("--no-png", action="store_true", help="write SVGs only; PNG slots become NODATA")
    ap.add_argument("--png-scale", type=int, default=2)
    ap.add_argument("--verify-only", action="store_true", help="re-verify the existing manifest and artifacts")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parents[2]
    receipts_dir = Path(args.receipts_dir) if args.receipts_dir else root / "reports/receipts"
    charts_dir = Path(args.charts_dir) if args.charts_dir else root / "reports/charts/kv"
    html_out = Path(args.html_out) if args.html_out else root / "reports/kv_compression_report.html"
    manifest_path = charts_dir / "kv_chart_manifest.json"

    if args.verify_only:
        if not manifest_path.is_file():
            print(f"NODATA:manifest-absent:{manifest_path}")
            return 2
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        errors = verify_manifest(manifest, root)
        if errors:
            print("RED: manifest verification failed")
            for e in errors:
                print("  -", e)
            return 1
        print(f"OK: {manifest['artifact_count']} artifacts verified; manifest_sha256={manifest['manifest_sha256']}")
        return 0

    src = Sources(receipts_dir, root)
    if not src.showdown and not src.multimodel:
        print("NODATA:no-kv-compression-receipts-found in", receipts_dir)
        return 2

    charts_dir.mkdir(parents=True, exist_ok=True)
    svg_texts: dict[str, str] = {}
    chart_meta: list[dict] = []
    artifacts: list[dict] = []
    png_status: dict[str, str] = {}

    for fn in CHART_FUNCS:
        svg_text, meta = fn(src)
        slug = meta["slug"]
        svg_path = charts_dir / f"{slug}.svg"
        svg_path.write_text(svg_text, encoding="utf-8")
        svg_texts[slug] = svg_text
        chart_meta.append(meta)
        artifacts.append(artifact_entry(meta["id"], "svg", svg_path, root))

        png_path = charts_dir / f"{slug}.png"
        if args.no_png:
            png_status[slug] = "NODATA:png-disabled"
            continue
        ok, info = render_png(svg_text, png_path, meta["w"], meta["h"], scale=args.png_scale)
        png_status[slug] = info
        if ok:
            artifacts.append(artifact_entry(meta["id"], "png", png_path, root))
        else:
            print(f"WARN {slug}: {info}")

    # Placeholder manifest so the HTML can reference artifact hashes; finalized after the HTML.
    manifest = {
        "schema": "cyber.kv_chart_manifest.v1",
        "plan": 50,
        "charts_dir": str(charts_dir.relative_to(root)) if charts_dir.is_relative_to(root) else str(charts_dir),
        "chart_count": len(chart_meta),
        "svg_count": sum(1 for a in artifacts if a["kind"] == "svg"),
        "png_count": sum(1 for a in artifacts if a["kind"] == "png"),
        "html_count": 1,
        "artifact_count": len(artifacts) + 1,
        "png_status": png_status,
        "sources": src.source_entries(),
        "charts": [{"id": m["id"], "slug": m["slug"], "title": m["title"], "label": m["label"], "source": m["source"]} for m in chart_meta],
        "artifacts": artifacts,
    }
    html_doc = build_html(src, chart_meta, svg_texts, png_status, manifest,
                          str(manifest_path.relative_to(root)) if manifest_path.is_relative_to(root) else str(manifest_path))
    html_out.parent.mkdir(parents=True, exist_ok=True)
    html_out.write_text(html_doc, encoding="utf-8")
    manifest["artifacts"].append(artifact_entry("report", "html", html_out, root))
    manifest["artifact_count"] = len(manifest["artifacts"])
    manifest = finalize_manifest(manifest)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    errors = verify_manifest(manifest, root)
    if errors:
        print("RED: post-write verification failed")
        for e in errors:
            print("  -", e)
        return 1
    print(f"OK: {manifest['chart_count']} charts ({manifest['svg_count']} SVG, {manifest['png_count']} PNG), "
          f"{manifest['artifact_count']} artifacts; manifest_sha256={manifest['manifest_sha256']}")
    print(f"     charts:  {manifest['charts_dir']}")
    print(f"     report:  {html_out}")
    print(f"     manifest:{manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
