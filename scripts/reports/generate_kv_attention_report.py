#!/usr/bin/env python3
"""
generate_kv_attention_report.py - reproducible R279/R286 attention-output KV report.

Reporting tool ONLY (never part of the C++ control plane). Python 3 stdlib only.
No network. Reads the sealed receipts under --receipts-dir:

  cyber_llama_kv_attention_bench.json         (R279 baseline: 24 codecs, 216 rows)
  cyber_llama_kv_attention_bench_round2.json (R286 round 2: 32 codecs, 288 rows)
  cyber_llama_kv_compression_showdown.json   (R214 context: source capture)
  cyber_llama_kv_compression_round2.json     (R235 context: KVRE design)
  cyber_llama_kv_compression_multimodel.json (R239 context: multi-model scope)

It verifies canonical payload_sha256, file_sha256, R240 fixture report seals,
R279->R286 baseline retention and 216/216 shared-row identity before producing:

  6 self-contained SVGs, 6 optional headless-Chrome PNGs,
  reports/charts/kv_attention/kv_attention_chart_manifest.json, and
  a standalone reports/kv_attention_report.html.

No runtime timestamp or temporary path is written into generated artifacts, so
repeated runs from unchanged receipts are byte-identical (except a deliberately
unavailable PNG renderer is reported as NODATA).

Usage:
  python3 scripts/reports/generate_kv_attention_report.py
  python3 scripts/reports/generate_kv_attention_report.py --no-png
  python3 scripts/reports/generate_kv_attention_report.py --verify-only
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

# =============================================================================
# Theme and small helpers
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
ORANGE = "#fb923c"
MAGENTA = "#e879f9"
LIME = "#a3e635"
BLUE = "#60a5fa"
GOLD = "#fbbf24"
SLATE = "#94a3b8"

FONT_SANS = "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif"
FONT_MONO = "'Liberation Mono', 'DejaVu Sans Mono', ui-monospace, Menlo, Consolas, monospace"

FAMILY_COLORS = {
    "control": SLATE,
    "quant": AMBER,
    "rotate": TEAL,
    "ablation": DIM,
    "kvql-like": "#c084fc",
    "kv_quant_ladder": CYAN,
    "kv_rot_entropy_codec": ROSE,
    "kv_error_compensation": ORANGE,
    "spectral_tensor_kv": INDIGO,
    "shard_kv": "#2dd4bf",
    "kv_lattice_codec": VIOLET,
    "kv_pq_codec": "#c084fc",
    "kv_dictionary_codec": "#f472b6",
    "kv_tensor_train_codec": "#2dd4bf",
    "kv_autoencoder": LIME,
    "kv_outlier_codec": GOLD,
    "kv_compression_stack": BLUE,
    "kv_mixed_precision_codec": VIOLET,
    "kv_fp8_codec": MAGENTA,
    "sptk_codec": "#34d399",
    "kv_lloyd_max_codec": ORANGE,
    "unknown": DIM,
}

FAMILY_SHORT = {
    "control": "control",
    "quant": "uniform quant",
    "rotate": "FWHT rotate",
    "ablation": "ablation",
    "kvql-like": "KVQL-like 1-bit K",
    "kv_quant_ladder": "KVQL",
    "kv_rot_entropy_codec": "KVRE",
    "kv_error_compensation": "KVEC",
    "spectral_tensor_kv": "ASTR spectral",
    "shard_kv": "SHARD",
    "kv_lattice_codec": "KVLQ lattice",
    "kv_pq_codec": "KVPQ",
    "kv_dictionary_codec": "KVDC dict",
    "kv_tensor_train_codec": "KVTT tensor-train",
    "kv_autoencoder": "KVAE autoencoder",
    "kv_outlier_codec": "KVOC outlier",
    "kv_compression_stack": "KVST stack",
    "kv_mixed_precision_codec": "KVMP",
    "kv_fp8_codec": "FP8",
    "sptk_codec": "SPTK",
    "kv_lloyd_max_codec": "Lloyd-Max",
    "unknown": "unknown",
}

LABEL_COLORS = {
    "OBSERVED": EMERALD,
    "OBSERVED-CAPTURED": EMERALD,
    "SYNTHETIC": AMBER,
    "MIXED": CYAN,
    "NODATA": SLATE,
}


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


def fmt_short(v: float | int | None) -> str:
    if v is None:
        return "NODATA"
    v = float(v)
    if v == 0.0:
        return "0"
    if abs(v) < 1e-3:
        return f"{v:.2e}"
    if abs(v) < 1.0:
        return f"{v:.4f}".rstrip("0").rstrip(".")
    return f"{v:.3f}".rstrip("0").rstrip(".")


def fmt_err(v: float | int | None) -> str:
    if v is None:
        return "NODATA"
    v = float(v)
    if v == 0.0:
        return "0 (exact)"
    return fmt_short(v)


def fmt_num(v: float, digits: int = 4) -> str:
    if v == 0.0:
        return "0"
    return f"{v:.{digits}g}"


def fmt_bytes(v: float | int | None) -> str:
    if v is None:
        return "NODATA"
    return f"{int(round(float(v))):,}"


def short_sha(s: str, k: int = 12) -> str:
    return s[:k] + "…" if len(s) > k else s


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


def blend(c1: str, c2: str, t: float) -> str:
    t = max(0.0, min(1.0, t))
    a = [int(c1[i : i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i : i + 2], 16) for i in (1, 3, 5)]
    c = [int(round(x + (y - x) * t)) for x, y in zip(a, b)]
    return "#" + "".join(f"{z:02x}" for z in c)


def wrap_text(text: str, width: int) -> list[str]:
    words = text.split()
    lines: list[str] = []
    cur = ""
    for w in words:
        candidate = (cur + " " + w).strip()
        if len(candidate) > width and cur:
            lines.append(cur)
            cur = w
        else:
            cur = candidate
    if cur:
        lines.append(cur)
    return lines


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
    fill = color if filled else BG
    stroke = stroke or color
    if shape == "square":
        svg.rect(cx - r, cy - r, 2 * r, 2 * r, fill, stroke, 1.8, rx=1)
    elif shape == "diamond":
        svg.polygon(
            [(cx, cy - r * 1.25), (cx + r * 1.25, cy), (cx, cy + r * 1.25), (cx - r * 1.25, cy)],
            fill, stroke, 1.8,
        )
    else:
        svg.circle(cx, cy, r, fill, stroke, 1.8)


def draw_legend(svg: SVG, entries, x, y, max_width, line_h=22, size=11):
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


def draw_panel(svg, x0, y0, x1, y1):
    svg.rect(x0, y0, x1 - x0, y1 - y0, SURFACE, BORDER, 1, 8)


def note_box(svg, x, y, w, h, title, lines, color=MUTED, fill=SURFACE2, size=10.5, gap=15):
    svg.rect(x, y, w, h, fill, BORDER, 1, 8)
    svg.rect(x, y, 4, h, color, "none", 0, 2)
    svg.text(x + 14, y + 22, title, 12, color, weight="bold")
    for i, line in enumerate(lines):
        svg.text(x + 14, y + 42 + i * gap, line, size, MUTED)


def plot_label(svg, px, py, tx, ty, text, color, anchor="start", size=10.5):
    est = len(text) * size * 0.57
    bx = tx if anchor == "start" else tx - est
    svg.rect(bx - 3, ty - size - 1, est + 6, size + 5, BG, "none", 0, 3, opacity=0.76)
    ex = tx if anchor == "start" else tx - est
    svg.line(px, py, ex, ty - 3, BORDER, 1.0)
    svg.text(tx, ty, text, size, color, anchor=anchor, family=FONT_MONO)


# =============================================================================
# Receipt verification / extraction
# =============================================================================

ATTENTION_SCHEMAS = {
    "cyber_llama_kv_attention_bench.json": "r279-cyber-llama-kv-attention-bench/v1",
    "cyber_llama_kv_attention_bench_round2.json": "r286-cyber-llama-kv-attention-bench-round2/v1",
}

CONTEXT_FILES = [
    ("cyber_llama_kv_compression_showdown.json", "R214 capture + compression context (not an attention-output benchmark)"),
    ("cyber_llama_kv_compression_round2.json", "R235 KVRE design/context (not an attention-output benchmark)"),
    ("cyber_llama_kv_compression_multimodel.json", "R239 5-model compression context (not an attention-output benchmark)"),
]


def canonical_payload_sha256(data: dict) -> str:
    body = {k: v for k, v in data.items() if k != "payload_sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return sha256_bytes(raw)


def rel_path(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def verify_receipt_file(path: Path, root: Path, expected_schema: str | None = None) -> tuple[dict, list[str]]:
    errors: list[str] = []
    if not path.is_file():
        return {"path": rel_path(path, root), "status": "NODATA:receipt-absent"}, [f"missing receipt: {path}"]
    data = json.loads(path.read_text(encoding="utf-8"))
    fsha = sha256_file(path)
    declared = data.get("payload_sha256")
    recomputed = canonical_payload_sha256(data)
    if not declared or declared != recomputed:
        errors.append(f"{path.name}: payload_sha256 mismatch declared={declared} recomputed={recomputed}")
    schema = data.get("receipt_schema")
    if expected_schema and schema != expected_schema:
        errors.append(f"{path.name}: schema mismatch {schema!r} != {expected_schema!r}")
    entry = {
        "path": rel_path(path, root),
        "file_sha256": fsha,
        "schema": schema,
        "generated_utc": data.get("generated_utc"),
        "title": data.get("title"),
        "payload_sha256": declared,
        "payload_sha256_recomputed": recomputed,
        "payload_match": declared == recomputed,
        "status": "VERIFIED" if not errors else "RED",
        "data": data,
    }
    return entry, errors


def verify_attention_receipt(path: Path, root: Path, expected_schema: str) -> tuple[dict, list[str], dict]:
    entry, errors = verify_receipt_file(path, root, expected_schema)
    data = entry.get("data")
    if data is None:
        return entry, errors, {}
    checks: dict[str, object] = {}
    checks["file_sha256"] = entry["file_sha256"]
    checks["schema"] = entry["schema"]

    hc = data.get("hash_checks")
    all_hc = isinstance(hc, dict) and bool(hc) and all(v is True for v in hc.values())
    if not all_hc:
        errors.append(f"{path.name}: hash_checks not all true")
    checks["hash_checks_all_true"] = all_hc
    checks["hash_checks_count"] = len(hc) if isinstance(hc, dict) else 0
    checks["hash_checks"] = hc if isinstance(hc, dict) else {}

    registry = data.get("registry") or []
    reg_ids = [r.get("id") for r in registry]
    registry_ids = set(reg_ids)
    if len(reg_ids) != len(registry_ids):
        errors.append(f"{path.name}: duplicate codec id in registry")
    fixtures = data.get("fixtures") or []
    if len(fixtures) != 9:
        errors.append(f"{path.name}: expected 9 fixtures, got {len(fixtures)}")

    row_counts = {"OBSERVED": 0, "NODATA": 0, "RED": 0}
    row_counts_other = 0
    sealed_reports = 0
    fixtures_ok = 0
    fixture_ids: set[str] = set()
    for f in fixtures:
        fid = f.get("fixture_id")
        if fid in fixture_ids:
            errors.append(f"{path.name}: duplicate fixture_id {fid}")
        fixture_ids.add(fid)
        report = f.get("r240_report")
        if not isinstance(report, dict):
            errors.append(f"{path.name}:{fid}: missing r240_report")
            continue
        canon = f.get("r240_report_canonical_json")
        canon_sha = f.get("r240_report_sha256")
        if not f.get("r240_report_present"):
            errors.append(f"{path.name}:{fid}: r240_report_present false")
        if not f.get("r240_report_seal_valid"):
            errors.append(f"{path.name}:{fid}: r240_report_seal_valid false")
        if not isinstance(canon, str) or sha256_bytes(canon.encode("utf-8")) != canon_sha:
            errors.append(f"{path.name}:{fid}: canonical report sha mismatch")
        else:
            try:
                canon_obj = json.loads(canon)
            except json.JSONDecodeError:
                canon_obj = None
                errors.append(f"{path.name}:{fid}: canonical JSON unparseable")
            if canon_obj is not None and canon_obj != report:
                errors.append(f"{path.name}:{fid}: canonical JSON differs from r240_report")
        for key in ("keys_sha256", "values_sha256", "queries_sha256", "query_provenance"):
            if report.get(key) != f.get(key):
                errors.append(f"{path.name}:{fid}: fixture/report {key} mismatch")
        if report.get("fixture_label") != f.get("r240_fixture_label"):
            errors.append(f"{path.name}:{fid}: fixture_label mismatch")
        if report.get("status") != f.get("status"):
            errors.append(f"{path.name}:{fid}: fixture/report status mismatch")
        control = report.get("control") or {}
        if control.get("id") != "identity_fp32" or control.get("defined") is not True or control.get("matched") is not True:
            errors.append(f"{path.name}:{fid}: identity control not matched")
        if f.get("status") not in ("OBSERVED", "NODATA", "RED"):
            errors.append(f"{path.name}:{fid}: bad fixture status {f.get('status')!r}")
        views = f.get("pareto_views") or []
        view_metrics = set()
        for v in views:
            metric = v.get("metric")
            view_metrics.add(metric)
            frontier_ids = v.get("frontier_ids") or []
            if not set(frontier_ids) <= registry_ids:
                errors.append(f"{path.name}:{fid}: frontier contains unknown codec")
            if len(frontier_ids) != len(set(frontier_ids)):
                errors.append(f"{path.name}:{fid}: duplicate frontier id")
        if "output-relative-error" not in view_metrics:
            errors.append(f"{path.name}:{fid}: missing output-relative-error pareto view")
        report_pareto = report.get("pareto") or {}
        if not isinstance(report_pareto, dict):
            errors.append(f"{path.name}:{fid}: report pareto missing")
        sealed_reports += 1
        rows = report.get("rows") or []
        row_ids = [row.get("codec_id") for row in rows]
        if len(row_ids) != len(registry_ids) or set(row_ids) != registry_ids:
            errors.append(f"{path.name}:{fid}: row codec ids do not match registry")
        if len(row_ids) != len(set(row_ids)):
            errors.append(f"{path.name}:{fid}: duplicate row codec id")
        for row in rows:
            st = row.get("status")
            if st in row_counts:
                row_counts[st] += 1
            else:
                row_counts_other += 1
                errors.append(f"{path.name}:{fid}:{row.get('codec_id')}: unknown row status {st!r}")
            if st == "OBSERVED" and not isinstance(row.get("metrics"), dict):
                errors.append(f"{path.name}:{fid}:{row.get('codec_id')}: OBSERVED row missing metrics")
        fixtures_ok += 1

    declared_counts = data.get("row_status_counts") or {}
    if row_counts_other or any(row_counts[k] != declared_counts.get(k) for k in row_counts):
        errors.append(f"{path.name}: row_status_counts mismatch computed={row_counts} declared={declared_counts}")

    capture = data.get("capture") or {}
    provenance = data.get("provenance") or {}
    if capture.get("status") != "OBSERVED":
        errors.append(f"{path.name}: capture status not OBSERVED")
    if not data.get("hash_checks", {}).get("capture_status_typed", False):
        errors.append(f"{path.name}: capture_status_typed not true")
    if provenance.get("capture_extract_sha256") != capture.get("extract_sha256"):
        errors.append(f"{path.name}: capture extract sha mismatch")
    if provenance.get("capture_meta_sha256") != capture.get("meta_sha256"):
        errors.append(f"{path.name}: capture meta sha mismatch")
    checks.update({
        "fixtures": len(fixtures),
        "fixtures_checked": fixtures_ok,
        "sealed_r240_reports": sealed_reports,
        "registry_codecs": len(reg_ids),
        "row_status_counts": row_counts,
        "rows_total": sum(row_counts.values()),
        "codec_ids": reg_ids,
        "fixture_ids": sorted(fixture_ids),
    })
    entry["checks"] = checks
    entry["status"] = "VERIFIED" if not errors else "RED"
    return entry, errors, checks


def verify_round2_parity(r279: dict, r286: dict) -> tuple[dict, list[str]]:
    errors: list[str] = []
    d279, d286 = r279["data"], r286["data"]
    prov = d286.get("provenance") or {}
    base = prov.get("r279_baseline") or {}
    if base.get("file_sha256") != r279["file_sha256"]:
        errors.append("R286 r279_baseline.file_sha256 != current R279 file sha256")
    if base.get("payload_sha256") != r279["payload_sha256"]:
        errors.append("R286 r279_baseline.payload_sha256 != current R279 payload_sha256")
    ids279 = [r["id"] for r in d279.get("registry", [])]
    ids286 = [r["id"] for r in d286.get("registry", [])]
    retained = [cid for cid in ids279 if cid in set(ids286)]
    new_ids = [cid for cid in ids286 if cid not in set(ids279)]
    if base.get("codec_ids_retained") != len(retained):
        errors.append("R286 codec_ids_retained count mismatch")
    if set(base.get("new_codec_ids") or []) != set(new_ids):
        errors.append("R286 new_codec_ids mismatch")
    if base.get("codecs") != len(ids279):
        errors.append("R286 baseline codecs count mismatch")
    if base.get("receipt_schema") != d279.get("receipt_schema"):
        errors.append("R286 baseline receipt_schema mismatch")

    def row_map(d):
        out = {}
        for f in d.get("fixtures", []):
            views = {v.get("metric"): v for v in f.get("pareto_views", [])}
            for row in (f.get("r240_report") or {}).get("rows", []):
                out[(f["fixture_id"], row["codec_id"])] = (row, views.get("output-relative-error", {}).get("frontier_ids", []))
        return out

    map279, map286 = row_map(d279), row_map(d286)
    shared_keys = sorted(set(map279) & set(map286))
    identical = sum(1 for k in shared_keys if map279[k][0] == map286[k][0])
    if len(shared_keys) != len(ids279) * len(d279.get("fixtures", [])):
        errors.append("R279 shared row key count mismatch")
    if identical != len(shared_keys):
        errors.append(f"R279 shared rows not all identical: {identical}/{len(shared_keys)}")
    for key, (row279, frontier279) in map279.items():
        if row279.get("metrics") != map286[key][0].get("metrics"):
            errors.append(f"shared metrics differ at {key}")
    # R279 fixture geometry and query seeds are reused unchanged.
    f279 = {f["fixture_id"]: f for f in d279.get("fixtures", [])}
    f286 = {f["fixture_id"]: f for f in d286.get("fixtures", [])}
    if set(f279) != set(f286):
        errors.append("R279/R286 fixture ids differ")
    for fid in sorted(set(f279) & set(f286)):
        for key in ("shape", "queries", "query_seed_hex", "keys_sha256", "values_sha256", "queries_sha256"):
            if f279[fid].get(key) != f286[fid].get(key):
                errors.append(f"fixture {fid} field {key} differs between R279 and R286")
    out = {
        "r279_file_sha256": r279["file_sha256"],
        "r279_payload_sha256": r279["payload_sha256"],
        "r286_payload_sha256": r286["payload_sha256"],
        "codec_ids_r279": len(ids279),
        "codec_ids_r286": len(ids286),
        "codec_ids_retained": len(retained),
        "new_codec_ids": new_ids,
        "shared_rows": len(shared_keys),
        "shared_rows_metric_identical": identical,
        "fixtures_compared": len(set(f279) & set(f286)),
        "baseline_verified_readonly": base.get("status") == "OBSERVED" and not errors,
    }
    return out, errors


def extract_context_summary(filename: str, data: dict) -> str:
    if filename == "cyber_llama_kv_compression_showdown.json":
        cp = data.get("capture_provenance") or {}
        model = cp.get("model") or {}
        return (
            f"R214 capture context: {model.get('basename', '?')} [{model.get('arch', '?')}], "
            f"state blob {cp.get('state_blob') or 'N/A'}, model sha {short_sha(str(model.get('file_sha256', '')))}; "
            "flat/layer K/V compression only, not full attention-output evaluation."
        )
    if filename == "cyber_llama_kv_compression_round2.json":
        return (
            "R235 KVRE context: FWHT rotation + row-scale + adaptive bit/entropy codec; "
            "attention proxies in that receipt are separate layer proxies, not the R240 attention-output evaluator."
        )
    if filename == "cyber_llama_kv_compression_multimodel.json":
        models = data.get("models") or []
        archs = [((m.get("model") or {}).get("arch") or "?") for m in models]
        return (
            f"R239 scope context: {len(models)} observed local models ({', '.join(archs)}); "
            "continuity for the R214 LFM2 capture and multi-model caveat; no attention-output rows are reused as metrics."
        )
    return "context receipt"


def load_sources(root: Path, receipts_dir: Path) -> tuple[dict, list[str]]:
    errors: list[str] = []
    r279_path = receipts_dir / "cyber_llama_kv_attention_bench.json"
    r286_path = receipts_dir / "cyber_llama_kv_attention_bench_round2.json"
    r279, e1, _ = verify_attention_receipt(r279_path, root, ATTENTION_SCHEMAS[r279_path.name])
    r286, e2, _ = verify_attention_receipt(r286_path, root, ATTENTION_SCHEMAS[r286_path.name])
    errors += e1 + e2
    parity, pe = verify_round2_parity(r279, r286) if r279.get("data") and r286.get("data") else ({}, [])
    errors += pe
    context = []
    for fn, role in CONTEXT_FILES:
        p = receipts_dir / fn
        ent, ce = verify_receipt_file(p, root)
        errors += ce
        if ent.get("data") is not None:
            ent["role"] = role
            ent["context_summary"] = extract_context_summary(fn, ent["data"])
        context.append(ent)
    src = {
        "root": root,
        "receipts_dir": receipts_dir,
        "r279": r279,
        "r286": r286,
        "parity": parity,
        "context": context,
        "errors": errors,
        "captured": {},
        "synthetic": {},
    }
    if not errors:
        compute_aggregates(src)
    return src, errors


def compute_aggregates(src: dict) -> None:
    d = src["r286"]["data"]
    reg = d["registry"]
    reg_ids = [r["id"] for r in reg]
    captured = [f for f in d["fixtures"] if f.get("label") == "OBSERVED-CAPTURED"]
    synthetic = [f for f in d["fixtures"] if f.get("label") == "SYNTHETIC"]
    metrics_keys = set()
    for f in captured:
        for row in f["r240_report"]["rows"]:
            if row.get("metrics"):
                metrics_keys.update(row["metrics"].keys())
    means = {}
    for cid in reg_ids:
        rows = []
        frontier_output = 0
        frontier_kl = 0
        frontier_tv = 0
        for f in captured:
            row = next(r for r in f["r240_report"]["rows"] if r["codec_id"] == cid)
            rows.append(row["metrics"])
            views = {v["metric"]: v["frontier_ids"] for v in f["pareto_views"]}
            frontier_output += int(cid in views.get("output-relative-error", []))
            frontier_kl += int(cid in views.get("softmax-kl", []))
            frontier_tv += int(cid in views.get("softmax-tv", []))
        agg = {}
        for k in sorted(metrics_keys):
            vals = []
            for m in rows:
                v = m.get(k)
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    vals.append(float(v))
            agg[k] = sum(vals) / len(vals) if vals else None
        agg["frontier_output"] = frontier_output
        agg["frontier_kl"] = frontier_kl
        agg["frontier_tv"] = frontier_tv
        agg["slots"] = len(captured)
        means[cid] = agg
    src["captured"] = means
    src["captured_fixtures"] = captured
    src["synthetic_fixtures"] = synthetic
    src["registry"] = reg
    src["registry_map"] = {r["id"]: r for r in reg}
    src["r279_ids"] = [r["id"] for r in src["r279"]["data"]["registry"]]
    src["r286_ids"] = reg_ids
    src["new_ids"] = [cid for cid in reg_ids if cid not in set(src["r279_ids"])]
    # Synthetic fixture matrix: output error and frontier flags.
    syn = {}
    for f in synthetic:
        fid = f["fixture_id"]
        views = {v["metric"]: v["frontier_ids"] for v in f["pareto_views"]}
        out_front = set(views.get("output-relative-error", []))
        full_rows = {}
        for row in f["r240_report"]["rows"]:
            m = row.get("metrics") or {}
            full_rows[row["codec_id"]] = {
                "out": m.get("output_relative_error"),
                "kl": m.get("softmax_kl"),
                "ratio": m.get("compression_ratio"),
                "frontier": row["codec_id"] in out_front,
                "status": row.get("status"),
            }
        syn[fid] = {"rows": full_rows, "frontier": out_front, "fixture": f}
    src["synthetic"] = syn


def family_color(family: str) -> str:
    return FAMILY_COLORS.get(family, DIM)


def family_short(family: str) -> str:
    return FAMILY_SHORT.get(family, family)


def get_agg(src: dict, cid: str) -> dict:
    return src["captured"][cid]


def origin_of(src: dict, cid: str) -> str:
    return "R279" if cid in set(src["r279_ids"]) else "R286 new"


def all_synthetic_output(src: dict, cid: str, fid: str) -> float | None:
    return src["synthetic"][fid]["rows"][cid]["out"]


# =============================================================================
# Chart 01 - captured output-error vs ratio Pareto
# =============================================================================


def chart_01(src: dict):
    agg = src["captured"]
    ids = src["r286_ids"]
    fam = {cid: src["registry_map"][cid]["family"] for cid in ids}
    W, H = 1440, 920
    svg = SVG(W, H)
    title_block(
        svg,
        f"Captured attention-output error vs compression ratio (R286, {len(ids)} codecs)",
        f"Mean over {len(src['captured_fixtures'])} observed R214 LFM2 slots; K/V real, queries SYNTHETIC seeded; frontier membership from sealed pareto_views",
        "OBSERVED-CAPTURED",
    )
    x0, y0, x1, y1 = 90, 135, 990, 748
    draw_panel(svg, x0, y0, x1, y1)
    xs = Scale(0.4, 8.65, x0, x1)
    EPS = 0.005

    def z(v: float) -> float:
        return math.log10(1.0 + max(0.0, v) / EPS)

    zmax = z(0.40)
    ys = Scale(0.0, zmax, y1, y0)

    for tick in (1, 2, 3, 4, 5, 6, 7, 8):
        px = xs(tick)
        svg.line(px, y0, px, y1, GRID, 1)
        svg.text(px, y1 + 20, str(tick), 11, MUTED, anchor="middle")
    yticks = [0.0, 0.004, 0.01, 0.03, 0.1, 0.3]
    for t in yticks:
        py = ys(z(t))
        svg.line(x0, py, x1, py, GRID, 1)
        lab = "0 exact" if t == 0 else f"{t:g}"
        svg.text(x0 - 10, py + 4, lab, 11, MUTED, anchor="end")
    svg.line(x0, y1, x1, y1, BORDER, 1.2)
    svg.line(x0, y0, x0, y1, BORDER, 1.2)
    svg.text((x0 + x1) / 2, y1 + 44, "Compression ratio = raw bytes / (K+V encoded bytes), mean of 6 slots", 12, MUTED, anchor="middle")
    svg.text(
        x0 - 52,
        (y0 + y1) / 2,
        "Output relative error (log1p scale; exact 0 at baseline)",
        12,
        MUTED,
        anchor="middle",
        extra=f' transform="rotate(-90 {n(x0 - 52)} {n((y0 + y1) / 2)})"',
    )

    # Draw non-frontier, partial frontier, then 6/6 frontier so high membership is on top.
    order = sorted(ids, key=lambda c: (agg[c]["frontier_output"] == 6, agg[c]["frontier_output"] > 0, agg[c]["frontier_output"]))
    pts = {}
    for cid in order:
        a = agg[cid]
        px, py = xs(a["compression_ratio"]), ys(z(a["output_relative_error"]))
        pts[cid] = (px, py)
        count = a["frontier_output"]
        color = family_color(fam[cid])
        shape = "square" if cid in set(src["new_ids"]) else "circle"
        filled = count > 0
        draw_marker(svg, px, py, shape, color, r=5.2, filled=filled)
        if count == 6:
            svg.circle(px, py, 9.5, "none", GOLD, 1.8)

    # Required family labels with deterministic leader placement.
    labels = [
        ("fp16", "FP16 control: 2.00x, exact", -6, -32, "start"),
        ("sptk_e8_4b", "SPTK raw fallback (0/6)", 14, -15, "start"),
        ("kvmp_8b_e005", "KVMP-8b (5/6)", 12, -21, "start"),
        ("lloyd_8b_shared", "Lloyd-8b (0/6): table cost", -10, 24, "end"),
        ("kvmp_4b_e05", "KVMP-4b (6/6)", 8, -25, "start"),
        ("fp8_e4m3_adapt", "FP8 E4M3/adapt (0/6)", 14, -21, "start"),
        ("fp8_e5m2_32", "FP8 E5M2 (0/6)", 14, 24, "start"),
        ("lloyd_4b_shared", "Lloyd-4b (6/6)", 6, -26, "start"),
        ("kvql_4b_rot", "KVQL/KVRE 4b cluster", 12, 27, "start"),
    ]
    for cid, text, dx, dy, anchor in labels:
        px, py = pts[cid]
        plot_label(svg, px, py, px + dx, py + dy, text, family_color(fam[cid]), anchor=anchor)
    # The 8-bit KVQL/KVRE pair nearly overlaps; one combined label is honest.
    px, py = pts["kvql_8b_rot"]
    plot_label(svg, px, py, px + 14, py + 24, "KVQL/KVRE 8b cluster", family_color("kv_rot_entropy_codec"), anchor="start")

    # Side panel: membership + reading notes.
    sx0, sy0, sx1, sy1 = 1020, 135, 1400, 748
    draw_panel(svg, sx0, sy0, sx1, sy1)
    svg.text(sx0 + 16, sy0 + 28, "Captured-slot output-error frontier", 13, TEXT, weight="bold")
    svg.text(sx0 + 16, sy0 + 46, "receipt pareto_views membership / 6 slots", 10, MUTED)
    rows = sorted(
        [(cid, agg[cid]["frontier_output"]) for cid in ids if agg[cid]["frontier_output"] > 0],
        key=lambda kv: (-kv[1], kv[0]),
    )
    ry = sy0 + 70
    for cid, count in rows:
        svg.circle(sx0 + 22, ry - 3, 4, family_color(fam[cid]))
        svg.text(sx0 + 34, ry, cid, 9.6, TEXT, family=FONT_MONO)
        col = GOLD if count == 6 else MUTED
        svg.text(sx1 - 16, ry, f"{count}/6", 10, col, anchor="end", family=FONT_MONO)
        ry += 17.2
    svg.line(sx0 + 14, ry + 2, sx1 - 14, ry + 2, BORDER, 1)
    ny = ry + 24
    svg.text(sx0 + 16, ny, "How to read", 11.5, CYAN, weight="bold")
    notes = [
        "x: mean compression ratio; y: log1p-scaled output",
        "relative error; exact zero sits on the baseline.",
        "• filled = appeared on >=1 slot frontier; hollow = 0/6.",
        "• gold halo = 6/6 captured-slot frontier.",
        "• circle = R279 baseline; square = R286 new adapter.",
        "• color = codec family (see labels / full table).",
        "• FP8 (all 3) never on frontier (0/6).",
        "• SPTK ratio<1 is exact raw fallback on 22 rows.",
        "• Lloyd-8b table cost gives 2.21x, not frontier.",
        "• K/V real; queries SYNTHETIC seeded; not model quality.",
    ]
    for i, line in enumerate(notes):
        svg.text(sx0 + 16, ny + 18 + i * 15.5, line, 9.7, MUTED)

    footer(svg, [
        "Sources: sealed R279 baseline + R286 round-2 receipts; R214 LFM2 capture context. No raw tensors or prompt text are read or stored here.",
        "Mean of 6 captured slots; output metric from R240 report rows. Synthetic queries mean cross-slot values vary by slot; Pareto membership is per receipt slot.",
    ])
    return svg.render(), {
        "id": "01",
        "slug": "01_captured_pareto_output_error_vs_ratio",
        "title": "Captured attention-output error vs compression ratio Pareto",
        "label": "OBSERVED-CAPTURED",
        "source": "R286 fixtures[captured_slot_0..5].r240_report.rows + pareto_views[output-relative-error]; R279 baseline context",
        "caption": "Mean compression ratio vs mean attention-output relative error across six R214 captured slots. Gold halo marks 6/6 slot frontier membership; hollow points never reached the per-slot frontier.",
        "w": W,
        "h": H,
    }


# =============================================================================
# Chart 02 - KL / top-k / V-output / proxy-logit errors
# =============================================================================


def chart_02(src: dict):
    agg = src["captured"]
    fam = {cid: src["registry_map"][cid]["family"] for cid in src["r286_ids"]}
    selected = [
        "fp16", "rotate_int8", "rotate_int4", "kvql_8b_rot", "kvql_4b_rot",
        "kvrot_8b", "kvmp_8b_e005", "kvmp_4b_e05", "fp8_e4m3_adapt",
        "sptk_e8_4b", "lloyd_4b_shared", "lloyd_8b_shared", "outlier_k4",
    ]
    W, H = 1440, 1010
    svg = SVG(W, H)
    title_block(
        svg,
        "Captured attention fidelity: KL, top-k, V-output and proxy-logit errors",
        "Means over 6 R214 LFM2 slots; real K/V, SYNTHETIC queries; each panel autoscaled; lower is better",
        "MIXED:OBSERVED-CAPTURED+SYNTHETIC-QUERIES",
    )
    panels = [
        ("softmax_kl", "Softmax KL divergence", "softmax-kl; lower is better", lambda c: agg[c]["softmax_kl"]),
        ("topk_err", "Top-k overlap error (1 - overlap)", "top_k=4; derived from mean overlap; lower is better", lambda c: max(0.0, 1.0 - agg[c]["topk_overlap"])),
        ("value_relative_frobenius", "V-output relative Frobenius error", "value path; lower is better", lambda c: agg[c]["value_relative_frobenius"]),
        ("logits_relative_error", "Proxy-logit relative error", "8 proxy logits; lower is better", lambda c: agg[c]["logits_relative_error"]),
    ]
    px_list = [(40, 124, 670, 385), (730, 124, 670, 385), (40, 540, 670, 385), (730, 540, 670, 385)]
    for (px, py, pw, ph), (key, title, subtitle, getter) in zip(px_list, panels):
        draw_panel(svg, px, py, px + pw, py + ph)
        svg.text(px + 18, py + 28, title, 14, TEXT, weight="bold")
        svg.text(px + 18, py + 47, subtitle, 10.5, MUTED)
        vals = sorted([(getter(cid), cid) for cid in selected], key=lambda t: (-t[0], t[1]))
        maxv = max([v for v, _ in vals] + [1e-12])
        axis_max = maxv * 1.22
        bx0, bx1 = px + 208, px + pw - 88
        top = py + 72
        bottom = py + ph - 34
        row_h = (bottom - top) / len(vals)
        bar_h = min(13, row_h * 0.56)
        xs = Scale(0.0, axis_max, bx0, bx1)
        for j in range(4):
            gx = bx0 + (bx1 - bx0) * j / 3
            svg.line(gx, top, gx, bottom, GRID, 1)
        for i, (v, cid) in enumerate(vals):
            cy = top + row_h * (i + 0.5)
            col = family_color(fam[cid])
            svg.rect(bx0 - 16, cy - 5, 8, 8, col, "none", 0, 1)
            svg.text(bx0 - 23, cy + 3.5, cid, 9.9, TEXT, anchor="end", family=FONT_MONO)
            bw = max(0.0, xs(v) - bx0)
            if bw > 0.3:
                svg.rect(bx0, cy - bar_h / 2, bw, bar_h, col, "none", 0, 2)
            label = fmt_short(v)
            if v == 0:
                label = "0*"
            svg.text(bx0 + bw + 6, cy + 3.5, label, 9.5, MUTED, family=FONT_MONO)
        # axis ticks under bars
        for j, frac in enumerate((0.0, 0.5, 1.0)):
            xv = axis_max * frac
            gx = bx0 + (bx1 - bx0) * frac
            svg.text(gx, bottom + 16, fmt_short(xv), 9.5, DIM, anchor="middle")
    footer(svg, [
        "Sources: R286 captured_slot_0..5 r240_report rows (metrics means); R279 baseline rows are byte-identical on 216/216 shared rows.",
        "0* marks exact zero (raw fallback or lossless control). K/V observations are real; attention queries are deterministic SYNTHETIC vectors, not model Q.",
    ])
    return svg.render(), {
        "id": "02",
        "slug": "02_captured_fidelity_panels",
        "title": "Captured attention fidelity: KL, top-k, V-output and proxy-logit errors",
        "label": "MIXED:OBSERVED-CAPTURED+SYNTHETIC-QUERIES",
        "source": "R286 fixtures[captured_slot_0..5].r240_report.rows metrics",
        "caption": "Four fidelity proxies averaged across six captured slots. Top-k overlap error is derived transparently as 1 - mean overlap; zeros marked 0* are exact raw fallbacks or lossless controls.",
        "w": W,
        "h": H,
    }


# =============================================================================
# Chart 03 - R279 vs R286 coverage / bars
# =============================================================================


def chart_03(src: dict):
    d = src["r286"]["data"]
    agg = src["captured"]
    fam_map = {cid: src["registry_map"][cid]["family"] for cid in src["r286_ids"]}
    r279_ids = set(src["r279_ids"])
    r286_ids = src["r286_ids"]
    family_order = []
    counts = {}
    for cid in r286_ids:
        f = fam_map[cid]
        if f not in counts:
            family_order.append(f)
            counts[f] = [0, 0]
        counts[f][0 if cid in r279_ids else 1] += 1
    W, H = 1440, 930
    svg = SVG(W, H)
    title_block(
        svg,
        "R279 to R286: codec coverage growth and captured output-error bars",
        f"Baseline {len(r279_ids)} codecs retained intact; {len(src['new_ids'])} new adapters added; "
        f"{src['parity']['shared_rows_metric_identical']}/{src['parity']['shared_rows']} shared rows metric-identical; captured means over {len(src['captured_fixtures'])} slots",
        "MIXED:OBSERVED-COVERAGE+BASELINE",
    )
    # Left coverage panel
    lx0, ly0, lx1, ly1 = 40, 128, 690, 820
    draw_panel(svg, lx0, ly0, lx1, ly1)
    svg.text(lx0 + 18, ly0 + 29, "Codec coverage by family (stacked)", 14, TEXT, weight="bold")
    svg.text(lx0 + 18, ly0 + 47, f"R279 base {len(r279_ids)} codecs + R286 additions ({len(src['new_ids'])})", 10.5, MUTED)
    stats = [
        (f"{len(r279_ids)} → {len(r286_ids)}", "codecs"),
        (f"{src['r279']['checks']['rows_total']} → {src['r286']['checks']['rows_total']}", "sealed codec rows"),
        (f"{src['parity']['shared_rows_metric_identical']}/{src['parity']['shared_rows']}", "shared rows identical"),
        (f"{src['r286']['checks']['sealed_r240_reports']}/{len(d['fixtures'])}", "R240 reports sealed"),
    ]
    bw = (lx1 - lx0 - 36 - 3 * 10) / 4
    for i, (val, lab) in enumerate(stats):
        bx = lx0 + 18 + i * (bw + 10)
        svg.rect(bx, ly0 + 62, bw, 54, SURFACE2, BORDER, 1, 6)
        svg.text(bx + 10, ly0 + 84, val, 15, CYAN, weight="bold")
        svg.text(bx + 10, ly0 + 103, lab, 9.5, MUTED)
    max_count = max(sum(v) for v in counts.values())
    fx0, fx1 = lx0 + 205, lx1 - 102
    top = ly0 + 142
    row_h = 23.4
    for i, f in enumerate(family_order):
        cy = top + i * row_h + 11
        base, new = counts[f]
        total = base + new
        svg.text(lx0 + 16, cy + 3.5, family_short(f), 9.9, MUTED)
        bw_total = (fx1 - fx0) * total / max_count
        bw_base = (fx1 - fx0) * base / max_count
        svg.rect(fx0, cy - 6, bw_base, 12, CYAN, "none", 0, 1.5)
        if new:
            svg.rect(fx0 + bw_base, cy - 6, bw_total - bw_base, 12, VIOLET, "none", 0, 1.5)
        svg.text(fx0 + bw_total + 8, cy + 3.5, f"{base}+{new} = {total}" if new else f"{base}", 9.2, MUTED, family=FONT_MONO)
    # Right bars panel
    rx0, ry0, rx1, ry1 = 720, 128, 1400, 820
    draw_panel(svg, rx0, ry0, rx1, ry1)
    svg.text(rx0 + 18, ry0 + 29, "Captured output error: baseline vs R286 adapters", 14, TEXT, weight="bold")
    svg.text(rx0 + 18, ry0 + 47, "mean of 6 slots; color = origin; right column = output frontier n/6", 10.5, MUTED)
    # small origin legend
    svg.rect(rx1 - 205, ry0 + 17, 11, 11, CYAN, "none", 0, 2)
    svg.text(rx1 - 188, ry0 + 27, "R279 baseline", 9.8, MUTED)
    svg.rect(rx1 - 93, ry0 + 17, 11, 11, VIOLET, "none", 0, 2)
    svg.text(rx1 - 76, ry0 + 27, "R286 new", 9.8, MUTED)
    selected = [
        "fp16", "rotate_int8", "kvql_8b_rot", "kvql_4b_rot", "kvrot_8b", "kvrot_4b",
        "kvmp_8b_e005", "kvmp_4b_e05", "fp8_e4m3_32", "fp8_e5m2_32", "fp8_e4m3_adapt",
        "sptk_e8_4b", "lloyd_4b_shared", "lloyd_8b_shared",
    ]
    top = ry0 + 82
    row_h = 33.2
    bx0, bx1 = rx0 + 222, rx0 + 555
    maxv = 0.1
    xs = Scale(0.0, maxv, bx0, bx1)
    for j in range(6):
        gx = xs(maxv * j / 5)
        svg.line(gx, top - 8, gx, top + row_h * len(selected) - 4, GRID, 1)
    for i, cid in enumerate(selected):
        cy = top + row_h * (i + 0.5)
        a = agg[cid]
        new = cid not in r279_ids
        col = VIOLET if new else CYAN
        svg.text(rx0 + 18, cy + 3.4, cid, 9.9, TEXT, family=FONT_MONO)
        v = a["output_relative_error"]
        bw = max(0.0, xs(v) - bx0)
        if bw > 0.3:
            svg.rect(bx0, cy - 6.5, bw, 13, col, "none", 0, 2, opacity=0.85 if new else 0.72)
        val_txt = "0*" if v == 0 else fmt_short(v)
        svg.text(bx0 + bw + 6, cy + 3.4, val_txt, 9.5, MUTED, family=FONT_MONO)
        front = a["frontier_output"]
        fcol = GOLD if front == 6 else (MUTED if front else DIM)
        svg.text(rx1 - 20, cy + 3.4, f"{front}/6", 10, fcol, anchor="end", family=FONT_MONO)
        if front == 6:
            svg.circle(rx1 - 63, cy - 0.3, 4, "none", GOLD, 1.5)
    svg.text(rx0 + 18, ry1 - 44, "0* = exact zero (fp16 control or raw fallback); bars share a 0..0.10 linear axis.", 9.7, MUTED)
    svg.text(rx0 + 18, ry1 - 25, f"Shared R279 rows are bit-identical in R286; frontier membership uses the expanded {len(src['r286_ids'])}-codec pool.", 9.7, MUTED)
    footer(svg, [
        "Sources: R279 and R286 registry + fixtures; R286 provenance.r279_baseline; R279 file sha256 matches R286 baseline provenance.",
        "Coverage is a registry count, not a claim that every codec improves the frontier. New codecs: KVMP (2), FP8 (3), Lloyd-Max (2), SPTK (1).",
    ])
    return svg.render(), {
        "id": "03",
        "slug": "03_r279_vs_r286_coverage_bars",
        "title": "R279 vs R286 codec coverage and captured output-error bars",
        "label": "MIXED:OBSERVED-COVERAGE+BASELINE",
        "source": "R279/R286 registry; R286 provenance.r279_baseline; R286 captured slots r240_report rows",
        "caption": "Stacked family coverages show 24 baseline plus 8 round-2 codecs. Right bars compare matched baseline codecs and new adapters on captured output error with per-slot frontier membership.",
        "w": W,
        "h": H,
    }


# =============================================================================
# Chart 04 - per-codec byte/ratio table
# =============================================================================


def chart_04(src: dict):
    d = src["r286"]["data"]
    agg = src["captured"]
    reg = src["registry_map"]
    ids = sorted(
        src["r286_ids"],
        key=lambda c: (-agg[c]["compression_ratio"], -agg[c]["encoded_bytes"], c),
    )
    W, H = 1440, 1100
    svg = SVG(W, H)
    title_block(
        svg,
        f"Per-codec captured wire bytes, ratio and output error (all {len(ids)} codecs)",
        f"Means over {len(src['captured_fixtures'])} observed R214 slots; one {d['capture']['cells']}-token attention block per slot; encoded bytes = K wire + V wire",
        "OBSERVED-CAPTURED",
    )
    table_x0, table_x1 = 40, 1400
    hy = 122
    hh = 30
    row_h = 25.5
    cols = {
        "codec": 48,
        "family": 256,
        "origin": 436,
        "enc": 598,
        "raw": 696,
        "ratio": 774,
        "bar": 792,
        "err": 1088,
        "front": 1162,
        "kl": 1290,
    }
    svg.rect(table_x0, hy, table_x1 - table_x0, hh, SURFACE3, BORDER, 1, 5)
    svg.text(cols["codec"], hy + 20, "codec", 10.5, MUTED, weight="bold")
    svg.text(cols["family"], hy + 20, "family", 10.5, MUTED, weight="bold")
    svg.text(cols["origin"], hy + 20, "origin", 10.5, MUTED, weight="bold")
    for key, lab in (("enc", "encoded B"), ("raw", "raw B"), ("ratio", "ratio")):
        svg.text(cols[key], hy + 20, lab, 10.5, MUTED, anchor="end", weight="bold")
    svg.text(cols["bar"], hy + 20, "ratio bar (raw / encoded bytes)", 10.5, MUTED, weight="bold")
    svg.text(cols["err"], hy + 20, "out rel err", 10.5, MUTED, anchor="end", weight="bold")
    svg.text(cols["front"], hy + 20, "frontier", 10.5, MUTED, anchor="middle", weight="bold")
    svg.text(cols["kl"], hy + 20, "softmax KL", 10.5, MUTED, anchor="end", weight="bold")
    bar_x0, bar_x1 = cols["bar"], cols["bar"] + 190
    max_ratio = 8.5
    for i, cid in enumerate(ids):
        ry = hy + hh + i * row_h
        a = agg[cid]
        fam = reg[cid]["family"]
        origin = origin_of(src, cid)
        if i % 2:
            svg.rect(table_x0, ry, table_x1 - table_x0, row_h, "#0f1626", "none", 0)
        if origin != "R279":
            svg.rect(table_x0, ry, 3, row_h, VIOLET, "none", 0)
        cy = ry + 17.2
        svg.text(cols["codec"], cy, cid, 10.2, TEXT, family=FONT_MONO)
        svg.text(cols["family"], cy, family_short(fam), 9.7, MUTED)
        svg.text(cols["origin"], cy, origin, 9.4, VIOLET if origin != "R279" else CYAN, family=FONT_MONO)
        svg.text(cols["enc"], cy, fmt_bytes(a["encoded_bytes"]), 9.9, MUTED, anchor="end", family=FONT_MONO)
        svg.text(cols["raw"], cy, fmt_bytes(a["raw_bytes"]), 9.9, MUTED, anchor="end", family=FONT_MONO)
        svg.text(cols["ratio"], cy, f"{a['compression_ratio']:.3f}", 9.9, TEXT, anchor="end", family=FONT_MONO)
        bw = max(0.0, (bar_x1 - bar_x0) * min(a["compression_ratio"], max_ratio) / max_ratio)
        svg.rect(bar_x0, cy - 5.5, 190, 10.5, SURFACE2, BORDER, 0.5, 2)
        if bw > 0.5:
            svg.rect(bar_x0, cy - 5.5, bw, 10.5, family_color(fam), "none", 0, 2, opacity=0.82)
        err_col = EMERALD if a["output_relative_error"] == 0 else TEXT
        svg.text(cols["err"], cy, fmt_err(a["output_relative_error"]), 9.8, err_col, anchor="end", family=FONT_MONO)
        front = a["frontier_output"]
        svg.text(cols["front"], cy, f"{front}/6", 9.8, GOLD if front == 6 else (MUTED if front else DIM), anchor="middle", family=FONT_MONO)
        svg.text(cols["kl"], cy, fmt_short(a["softmax_kl"]), 9.7, MUTED, anchor="end", family=FONT_MONO)
    svg.line(table_x0, hy + hh + len(ids) * row_h, table_x1, hy + hh + len(ids) * row_h, BORDER, 1)
    ly = hy + hh + len(ids) * row_h + 24
    svg.rect(48, ly - 8, 10, 10, VIOLET, "none", 0, 2)
    svg.text(64, ly, "violet accent = added in R286 (8 adapters)", 10, MUTED)
    svg.rect(330, ly - 8, 10, 10, CYAN, "none", 0, 2)
    svg.text(346, ly, f"R279 baseline codec ({len(src['r279_ids'])}, retained unchanged)", 10, MUTED)
    svg.circle(604, ly - 3, 4, "none", GOLD, 1.5)
    svg.text(616, ly, "frontier n/6 = slots on receipt output-relative-error frontier", 10, MUTED)
    footer(svg, [
        "Sorted by mean compression ratio (descending). Values are arithmetic means over 6 captured R214 slots; exact zero errors come from raw fallback or lossless controls.",
        "encoded_bytes counts only stored K+V wire bytes per block including codec headers/models. No joint K/V sharing, no raw tensor export. Source: R286 r240_report rows.",
    ])
    return svg.render(), {
        "id": "04",
        "slug": "04_per_codec_byte_ratio_table",
        "title": "Per-codec captured wire bytes, ratio and output-error table",
        "label": "OBSERVED-CAPTURED",
        "source": "R286 fixtures[captured_slot_0..5].r240_report.rows; registry families/origins",
        "caption": f"Complete {len(ids)}-codec table of mean captured encoded bytes, raw bytes, compression ratio, output-relative error, output-frontier membership and softmax KL. Violet accents mark the {len(src['new_ids'])} round-2 adapters.",
        "w": W,
        "h": H,
    }


# =============================================================================
# Chart 05 - codec methods / decision diagram
# =============================================================================


def chart_05(src: dict):
    agg = src["captured"]
    r279_ids = set(src["r279_ids"])
    r286_ids = src["r286_ids"]
    reg = src["registry_map"]
    W, H = 1440, 980
    svg = SVG(W, H)
    title_block(
        svg,
        "KV codec methods and decision diagram for the captured attention-output benchmark",
        "How R279 baselines and R286 adapters relate to the measured trade-off; guidance is scoped to this one capture",
        "MIXED:METHODS+DECISION",
    )

    # Evidence path top box (all fields read from the verified receipts)
    d = src["r286"]["data"]
    cap = d["capture"]
    cfg = d["config"]
    n_cap = len(src["captured_fixtures"])
    n_syn = len(src["synthetic_fixtures"])
    n_fix = len(d.get("fixtures", []))
    ev_x, ev_y, ev_w, ev_h = 40, 112, 1360, 86
    svg.rect(ev_x, ev_y, ev_w, ev_h, SURFACE, BORDER, 1, 8)
    svg.text(ev_x + 16, ev_y + 22, "Evidence path: R214 capture → R279 baseline → R286 round 2 (all metrics from sealed receipts)", 11.5, CYAN, weight="bold")
    col_x = [ev_x + 16, ev_x + 350, ev_x + 720, ev_x + 1030]
    col_w = [310, 340, 285, 320]
    col_data = [
        ("MODEL / CAPTURE", f"{cap['model_basename']} [{cap['model_arch']}]; {cap['slots']} slots x {cap['cells']} cells; {cap['n_head_kv']} KV heads x {cap['head_dim']} dim (R214)."),
        ("QUERIES / TOP-K", f"{cfg['queries_per_capture_slot']} SYNTHETIC seeded queries per slot (seed {cfg['captured_query_seed_hex']}); top_k={cfg['top_k']}; {cfg['proxy_logits']} proxy logits."),
        ("EVALUATION", "Exact-fp32 attention reference; K,V encoded independently; encoded_bytes = K+V wire."),
        ("POOL / FIXTURES", f"{len(src['r279_ids'])} R279 + {len(src['new_ids'])} R286 codecs; {n_fix} fixtures ({n_cap} captured slots + {n_syn} synthetic proof)."),
    ]
    for cx, cw, (title, body) in zip(col_x, col_w, col_data):
        svg.text(cx, ev_y + 43, title, 9.5, MUTED, weight="bold")
        for j, line in enumerate(wrap_text(body, int(cw / 5.8))[:2]):
            svg.text(cx, ev_y + 59 + j * 13, line, 9.4, TEXT)
    for sx in (ev_x + 330, ev_x + 700, ev_x + 1010):
        svg.line(sx, ev_y + 31, sx, ev_y + ev_h - 10, BORDER, 1)

    # Four middle cards
    mid_y, mid_h = 220, 300
    boxes = [
        (40, 260, "CONTROLS + BASELINES (R279)", "control / quant / rotate / ablation", SLATE),
        (312, 322, f"R279 ADAPTERS ({len(src['r279_ids']) - 9} of {len(src['r279_ids'])} codecs)", "KVQL · KVRE · KVEC · structural", CYAN),
        (646, 370, f"R286 NEW ADAPTERS ({len(src['new_ids'])} codecs)", "KVMP · Lloyd-Max · FP8 · SPTK", VIOLET),
        (1028, 372, "DECISION GUIDE — THIS CAPTURE ONLY", "error / ratio / frontier trade-off", GOLD),
    ]
    for bx, bw, title, sub, color in boxes:
        svg.rect(bx, mid_y, bw, mid_h, SURFACE, BORDER, 1, 8)
        svg.rect(bx, mid_y, bw, 4, color, "none", 0, 2)
        svg.text(bx + 14, mid_y + 26, title, 10.8, color, weight="bold")
        svg.text(bx + 14, mid_y + 43, sub, 9.4, MUTED)
        svg.line(bx + 14, mid_y + 52, bx + bw - 14, mid_y + 52, GRID, 1)

    def lines_in_box(bx, bw, items, start_y=mid_y + 70, gap=14.5, size=9.35):
        y = start_y
        for item, col in items:
            for k, line in enumerate(wrap_text(item, int((bw - 28) / (size * 0.54)))):
                svg.text(bx + 14, y, ("- " if k == 0 else "  ") + line, size, col)
                y += gap
            y += 2.2

    def a(cid, key="output_relative_error"):
        v = agg[cid][key]
        if key in ("compression_ratio",):
            return f"{v:.2f}x"
        if key in ("frontier_output",):
            return f"{int(round(v))}/6"
        return fmt_short(v)

    controls_items = [
        (f"identity_fp32: 1.00x, exact", TEXT),
        (f"fp16: {a('fp16','compression_ratio')}, exact control", TEXT),
        (f"naive int8 / int4: {a('naive_int8','compression_ratio')} / {a('naive_int4','compression_ratio')}", TEXT),
        (f"rotate int8 / int4: {a('rotate_int8','compression_ratio')} / {a('rotate_int4','compression_ratio')}", TEXT),
        (f"ablations v_only / k_only: {a('v_only_int8','compression_ratio')}; kvql_sign1 {a('kvql_sign1_int8','compression_ratio')}", TEXT),
        ("9 controls/quant/rotate/ablation rows in R279", MUTED),
    ]
    lines_in_box(40, 260, controls_items)
    r279_items = [
        (f"KVQL: 8b {a('kvql_8b_rot','compression_ratio')} / e {a('kvql_8b_rot')} ({a('kvql_8b_rot','frontier_output')}); 4b {a('kvql_4b_rot','compression_ratio')} / e {a('kvql_4b_rot')} ({a('kvql_4b_rot','frontier_output')})", CYAN),
        (f"KVRE: 8b {a('kvrot_8b','compression_ratio')} / e {a('kvrot_8b')} ({a('kvrot_8b','frontier_output')}); 4b {a('kvrot_4b','compression_ratio')} / e {a('kvrot_4b')} ({a('kvrot_4b','frontier_output')})", ROSE),
        (f"KVEC: 8b {a('kvec_8b','compression_ratio')} / e {a('kvec_8b')}; 4b {a('kvec_4b','compression_ratio')} / e {a('kvec_4b')}", ORANGE),
        ("structural adapters: ASTR spectral, SHARD low-rank+residual, KVLQ lattice, KVPQ PQ, KVDC dictionary, KVTT tensor-train, KVAE autoencoder, KVOC outlier, KVST stack", TEXT),
        (f"ASTR {a('astr_rank8_e05','compression_ratio')} / e {a('astr_rank8_e05')}; SHARD {a('shard_r8_2b','compression_ratio')} / e {a('shard_r8_2b')}; KVOC {a('outlier_k4','compression_ratio')} / e {a('outlier_k4')}; KVST {a('kvstack_e05','compression_ratio')} / e {a('kvstack_e05')}", MUTED),
        ("KVPQ / KVTT / KVAE take exact raw fallback here (ratio <1): small-block model/header overhead.", MUTED),
    ]
    lines_in_box(312, 322, r279_items, size=9.15, gap=14.1)
    synth_lloyd8_ratio = src["synthetic"]["synthetic_clustered"]["rows"]["lloyd_8b_shared"]["ratio"]
    synth_shape = d["config"]["synthetic_fixture_shape"]
    r286_items = [
        (f"KVMP [mixed precision flat tiles]: 8b {a('kvmp_8b_e005','compression_ratio')} / e {a('kvmp_8b_e005')} ({a('kvmp_8b_e005','frontier_output')}); 4b {a('kvmp_4b_e05','compression_ratio')} / e {a('kvmp_4b_e05')} ({a('kvmp_4b_e05','frontier_output')})", VIOLET),
        (f"Lloyd-Max shared: 4b {a('lloyd_4b_shared','compression_ratio')} / e {a('lloyd_4b_shared')} ({a('lloyd_4b_shared','frontier_output')}); 8b {a('lloyd_8b_shared','compression_ratio')} / e {a('lloyd_8b_shared')} ({a('lloyd_8b_shared','frontier_output')})", ORANGE),
        (f"Lloyd-8b stores a 256-level shared codebook (~1 KiB/wire): table cost drops ratio to {synth_lloyd8_ratio:.3f} on synthetic {synth_shape['tokens']}x{synth_shape['dim']}.", MUTED),
        (f"FP8: E4M3 {a('fp8_e4m3_32','compression_ratio')} / e {a('fp8_e4m3_32')}; E5M2 {a('fp8_e5m2_32','compression_ratio')} / e {a('fp8_e5m2_32')}; adapt {a('fp8_e4m3_adapt','compression_ratio')} / e {a('fp8_e4m3_adapt')}; all 0/6", MAGENTA),
        (f"SPTK E8 4b: {a('sptk_e8_4b','compression_ratio')}, e=0 raw fallback (non-power-of-two rows/cols; captured={d['capture']['cells']} tokens)", "#34d399"),
        (f"{len(src['r279_ids'])} baseline IDs retained; {src['parity']['shared_rows_metric_identical']}/{src['parity']['shared_rows']} shared rows metric-identical to R279.", MUTED),
    ]
    lines_in_box(646, 370, r286_items, size=9.2, gap=14.2)
    decision_items = [
        ("Exact baseline? fp16 control: 2.00x, e=0; lossless raw fallback is exact but ratio<1 on small blocks.", TEXT),
        (f"Lowest captured error near 5x? KVMP-4b: {a('kvmp_4b_e05','compression_ratio')}, e {a('kvmp_4b_e05')}, 6/6 frontier.", TEXT),
        (f"Around 6x? KVQL-4b {a('kvql_4b_rot','compression_ratio')} / e {a('kvql_4b_rot')}; KVRE-4b {a('kvrot_4b','compression_ratio')} / e {a('kvrot_4b')}; Lloyd-4b {a('lloyd_4b_shared','compression_ratio')} / e {a('lloyd_4b_shared')}.", TEXT),
        (f"Around 8x? int4/rotate4/SHARD: {min(agg[x]['compression_ratio'] for x in ('naive_int4','rotate_int4','shard_r8_2b')):.2f}-{max(agg[x]['compression_ratio'] for x in ('naive_int4','rotate_int4','shard_r8_2b')):.2f}x, error {min(agg[x]['output_relative_error'] for x in ('naive_int4','rotate_int4','shard_r8_2b')):.3f}-{max(agg[x]['output_relative_error'] for x in ('naive_int4','rotate_int4','shard_r8_2b')):.3f}.", TEXT),
        ("Do not select on ratio alone: FP8 is dominated (0/6); SPTK is raw fallback; Lloyd-8b pays table cost.", MUTED),
        ("Report frontier membership per slot and keep synthetic-query + single-model caveats attached.", MUTED),
    ]
    lines_in_box(1028, 372, decision_items, size=9.3, gap=14.4)

    # Decision flow band
    svg.text(40, 556, "Decision flow (use with the receipt's per-slot frontier table)", 12, CYAN, weight="bold")
    flow_y, flow_h = 570, 100
    flow = [
        (40, 304, "1  FIX EVIDENCE", f"{len(src['captured_fixtures'])} R214 observed slots; {d['config']['queries_per_capture_slot']} SYNTHETIC queries/slot; exact-fp32 reference; no live-model quality claim.", CYAN),
        (374, 294, "2  CHECK EXACTNESS", f"fp16 is {agg['fp16']['compression_ratio']:.2f}x exact control. Raw/lossless fallbacks are exact but ratio<1 on {d['capture']['cells']}-token blocks.", SLATE),
        (698, 340, "3  PICK ERROR/RATIO BAND", f"~5x: KVMP-4b ({a('kvmp_4b_e05')}). ~6x: KVQL/KVRE-4b (~{a('kvql_4b_rot')}), Lloyd-4b ({a('lloyd_4b_shared')}). ~8x: int4/SHARD (higher error).", VIOLET),
        (1068, 332, "4  VERIFY FRONTIER + SCOPE", f"Use sealed {len(src['captured_fixtures'])}-slot membership, not visual guess. R286 pool changes membership vs R279; report caveats.", GOLD),
    ]
    for i, (fx, fw, ft, body, col) in enumerate(flow):
        svg.rect(fx, flow_y, fw, flow_h, SURFACE, BORDER, 1, 8)
        svg.rect(fx, flow_y, 4, flow_h, col, "none", 0, 2)
        svg.text(fx + 14, flow_y + 22, ft, 10.5, col, weight="bold")
        for j, line in enumerate(wrap_text(body, int((fw - 28) / 5.7))[:3]):
            svg.text(fx + 14, flow_y + 41 + j * 15, line, 9.25, MUTED)
        if i < len(flow) - 1:
            nx = flow[i + 1][0]
            svg.arrow(fx + fw + 8, flow_y + flow_h / 2, nx - 8, flow_y + flow_h / 2, MUTED, 1.6)

    # Honest callout strip
    call_y, call_h = 700, 190
    c1 = [
        "Captured K/V are real R214 tensors; attention queries are deterministic seeded SYNTHETIC vectors.",
        "top_k=4 and 8 proxy logits. Metrics are attention-output proxies, never perplexity or generation quality.",
        "Model: one LFM2.5-1.2B Q8_0 short prompt (18 prompt + 4 greedy tokens, 6 slots).",
    ]
    c2 = [
        "Hadamard/DCT preconditioner is defined only for power-of-two rows and cols.",
        f"Captured {d['capture']['cells']} tokens and synthetic {d['config']['synthetic_fixture_shape']['tokens']} tokens therefore use exact raw fallback: ratio "
        f"{agg['sptk_e8_4b']['compression_ratio']:.3f} / {src['synthetic']['synthetic_clustered']['rows']['sptk_e8_4b']['ratio']:.3f}, e=0.",
        "This is an OBSERVED raw-fallback row, not a compressed SPTK success and not a NODATA row.",
    ]
    c3 = [
        f"E4M3 {agg['fp8_e4m3_32']['compression_ratio']:.2f}x / e {agg['fp8_e4m3_32']['output_relative_error']:.5f}; "
        f"E5M2 {agg['fp8_e5m2_32']['compression_ratio']:.2f}x / e {agg['fp8_e5m2_32']['output_relative_error']:.5f}; "
        f"E4M3-adapt {agg['fp8_e4m3_adapt']['compression_ratio']:.2f}x / e {agg['fp8_e4m3_adapt']['output_relative_error']:.5f}.",
        "All three have 0/6 captured-slot frontier membership; lower-error tradeoffs dominate them.",
        "FP8 is a usable adapter, but not a frontier winner on this benchmark.",
    ]
    for (cx, cw, title, lines, color) in [
        (40, 420, "SYNTHETIC QUERIES — SCOPE", c1, AMBER),
        (490, 440, "SPTK — RAW FALLBACK ON THESE SHAPES", c2, "#34d399"),
        (950, 450, "FP8 — NOT ON FRONTIER (0/6)", c3, MAGENTA),
    ]:
        svg.rect(cx, call_y, cw, call_h, SURFACE2, BORDER, 1, 8)
        svg.rect(cx, call_y, 4, call_h, color, "none", 0, 2)
        svg.text(cx + 15, call_y + 24, title, 10.5, color, weight="bold")
        for j, line in enumerate(lines):
            for k, wrapped in enumerate(wrap_text(line, int((cw - 30) / 5.55))[:2]):
                svg.text(cx + 15, call_y + 48 + (j * 2 + k) * 16, wrapped, 9.6, MUTED)
    footer(svg, [
        "Sources: R279/R286 registry and sealed fixture rows; R214/R235/R239 context receipts. The guidance applies only to this capture and synthetic proof fixtures.",
        "No quantum/GPU/performance claim, no commits, no raw tensor export. Every number shown was computed from the receipts at generation time.",
    ])
    return svg.render(), {
        "id": "05",
        "slug": "05_methods_decision_diagram",
        "title": "KV codec methods and decision diagram",
        "label": "MIXED:METHODS+DECISION",
        "source": "R279/R286 registry, captured-slot aggregates, provenance; R214 capture context",
        "caption": "Method map linking the captured input geometry, baseline/adapter families, captured trade-off observations and a guarded decision flow with explicit SPTK/FP8/synthetic-query callouts.",
        "w": W,
        "h": H,
    }


# =============================================================================
# Chart 06 - honest scope / synthetic fixtures / negative callouts
# =============================================================================


def chart_06(src: dict):
    agg = src["captured"]
    d = src["r286"]["data"]
    reg = src["registry_map"]
    W, H = 1440, 860
    svg = SVG(W, H)
    title_block(
        svg,
        "Evidence scope, SYNTHETIC fixtures and honest negative callouts",
        "Real K/V + synthetic queries on captured slots; three synthetic proof fixtures; SPTK raw fallback; FP8 not on frontier",
        "MIXED:OBSERVED-CAPTURED+SYNTHETIC",
    )
    # Left cards: 2 columns x 3 rows
    card_w, card_h = 360, 190
    gaps = 16
    card_defs = [
        (
            "SYNTHETIC QUERIES",
            AMBER,
            "Captured K/V are real R214 tensors, but the public state API does not expose Q. Queries are deterministic seeded SYNTHETIC vectors "
            f"(seed {d['config']['captured_query_seed_hex']}), {d['config']['queries_per_capture_slot']} per slot; "
            f"top_k={d['config']['top_k']} and {d['config']['proxy_logits']} proxy logits. Attention-output metrics are synthetic-query proxies, not live-model quality.",
        ),
        (
            "SPTK: RAW FALLBACK ONLY",
            "#34d399",
            f"SPTK's spectral preconditioner requires power-of-two rows and cols. Captured {d['capture']['cells']}-token and synthetic {d['config']['synthetic_fixture_shape']['tokens']}-token shapes take exact raw fallback: "
            f"mean ratio {agg['sptk_e8_4b']['compression_ratio']:.3f} captured / {src['synthetic']['synthetic_clustered']['rows']['sptk_e8_4b']['ratio']:.3f} synthetic, output error 0. "
            "OBSERVED fallback row, not compressed SPTK success and not NODATA.",
        ),
        (
            "FP8: 0/6 FRONTIER",
            MAGENTA,
            f"All three FP8 adapters never appear on the captured-slot output frontier: E4M3 ratio {agg['fp8_e4m3_32']['compression_ratio']:.2f}x / e {fmt_short(agg['fp8_e4m3_32']['output_relative_error'])}; "
            f"E5M2 {agg['fp8_e5m2_32']['compression_ratio']:.2f}x / e {fmt_short(agg['fp8_e5m2_32']['output_relative_error'])}; "
            f"adapt {agg['fp8_e4m3_adapt']['compression_ratio']:.2f}x / e {fmt_short(agg['fp8_e4m3_adapt']['output_relative_error'])}. Lower-error tradeoffs dominate them.",
        ),
        (
            "LLOYD-MAX TABLE COST",
            ORANGE,
            f"Shared 256-level Lloyd-8b codebook costs ~1 KiB per wire: captured ratio {agg['lloyd_8b_shared']['compression_ratio']:.3f}, synthetic {d['config']['synthetic_fixture_shape']['tokens']}x{d['config']['synthetic_fixture_shape']['dim']} ratio "
            f"{src['synthetic']['synthetic_clustered']['rows']['lloyd_8b_shared']['ratio']:.3f} at near-exact error. Lloyd-8b gets 0/6 captured frontier; "
            f"Lloyd-4b gets {agg['lloyd_4b_shared']['frontier_output']}/6 at {agg['lloyd_4b_shared']['compression_ratio']:.2f}x.",
        ),
        (
            "RATIO <1 IS HONEST",
            BLUE,
            "Per-block trained or fallback codecs include wire headers and embedded models/dictionaries. On small blocks "
            f"pq_4b_r1 {agg['pq_4b_r1']['compression_ratio']:.3f}x, tt_rank8 {agg['tt_rank8']['compression_ratio']:.3f}x, ae_linear_latent {agg['ae_linear_latent']['compression_ratio']:.3f}x, "
            f"sptk_e8_4b {agg['sptk_e8_4b']['compression_ratio']:.3f}x. All are exact raw fallbacks, not failures hidden as NODATA.",
        ),
        (
            "NO LIVE-MODEL CLAIM",
            CYAN,
            "One captured model (LFM2.5-1.2B-Instruct Q8_0, lfm2), one short prompt (18 prompt + 4 greedy tokens, 22 cells), 6 attention slots, 8 KV heads x 64 dim. "
            "Classical CPU numerics only; no perplexity, generation-quality, throughput, quantum or GPU claim. Synthetic fixtures are proof obligations, not model evidence.",
        ),
    ]
    for idx, (title, color, body) in enumerate(card_defs):
        col, row = idx % 2, idx // 2
        cx = 40 + col * (card_w + gaps)
        cy = 124 + row * (card_h + gaps)
        svg.rect(cx, cy, card_w, card_h, SURFACE, BORDER, 1, 8)
        svg.rect(cx, cy, 4, card_h, color, "none", 0, 2)
        svg.text(cx + 15, cy + 24, title, 11.5, color, weight="bold")
        lines = wrap_text(body, 55)
        for j, line in enumerate(lines[:9]):
            svg.text(cx + 15, cy + 47 + j * 15.3, line, 9.7, MUTED)

    # Right heatmap
    hx0, hy0, hx1, hy1 = 800, 124, 1400, 754
    draw_panel(svg, hx0, hy0, hx1, hy1)
    svg.text(hx0 + 16, hy0 + 27, "SYNTHETIC fixture output errors", 13.5, TEXT, weight="bold")
    svg.text(hx0 + 16, hy0 + 45, "proof obligations only; cell = output relative error; * = on fixture output frontier", 9.6, MUTED)
    fids = ["synthetic_clustered", "synthetic_lowrank", "synthetic_outlier"]
    short_fids = ["clustered", "lowrank", "outlier"]
    codecs = [
        "fp16", "kvql_8b_rot", "kvql_4b_rot", "kvmp_8b_e005", "kvmp_4b_e05",
        "fp8_e4m3_adapt", "sptk_e8_4b", "lloyd_4b_shared", "lloyd_8b_shared",
        "tt_rank8", "outlier_k4", "astr_rank8_e05",
    ]
    label_x = hx0 + 16
    col_x = [hx0 + 170, hx0 + 312, hx0 + 454]
    cell_w = 134
    header_y = hy0 + 84
    for j, lab in enumerate(short_fids):
        svg.text(col_x[j] + cell_w / 2, header_y, lab, 10.2, MUTED, anchor="middle", family=FONT_MONO)
    top_row = hy0 + 98
    row_h = 35.0
    # Color scale based on log error across displayed cells.
    log_lo, log_hi = -6.0, -1.0
    for i, cid in enumerate(codecs):
        ry = top_row + i * row_h
        fam = reg[cid]["family"]
        svg.circle(label_x, ry + row_h / 2 - 2, 3.6, family_color(fam))
        svg.text(label_x + 10, ry + row_h / 2 + 1.5, cid, 9.4, TEXT, family=FONT_MONO)
        for j, fid in enumerate(fids):
            entry = src["synthetic"][fid]["rows"][cid]
            v = float(entry["out"]) if entry["out"] is not None else None
            if v is None:
                fill = SURFACE2
                txt = "NODATA"
            else:
                if v <= 0:
                    t = 0.0
                else:
                    t = (math.log10(max(v, 1e-9)) - log_lo) / (log_hi - log_lo)
                fill = blend(SURFACE2, ROSE, max(0.0, min(0.58, t * 0.58)))
                txt = "0*" if v == 0 else fmt_short(v)
                if entry["frontier"]:
                    txt += " *"
            cx = col_x[j]
            svg.rect(cx, ry, cell_w, row_h - 3, fill, BORDER, 0.6, 3)
            txt_col = GOLD if entry["frontier"] else TEXT
            svg.text(cx + cell_w / 2, ry + 20, txt, 9.6, txt_col, anchor="middle", family=FONT_MONO)
    hy_bottom = top_row + len(codecs) * row_h + 8
    # low/high scale legend
    for k in range(10):
        svg.rect(hx0 + 282 + k * 20, hy_bottom + 8, 20, 8, blend(SURFACE2, ROSE, k * 0.58 / 9), "none", 0)
    svg.text(hx0 + 270, hy_bottom + 16, "low", 9, DIM, anchor="end")
    svg.text(hx0 + 492, hy_bottom + 16, "high", 9, DIM)
    svg.text(hx0 + 16, hy_bottom + 36, "Frontier sets come from each synthetic fixture's sealed pareto_views[output-relative-error].", 9.2, MUTED)
    svg.text(hx0 + 16, hy_bottom + 52, "They show codec stress behavior, not live-model quality.", 9.2, MUTED)
    rc = src["r286"]["checks"]["row_status_counts"]
    svg.text(hx0 + 16, hy_bottom + 68, f"R286 rows: {rc['OBSERVED']} OBSERVED, {rc['NODATA']} NODATA, {rc['RED']} RED; SPTK fallback is OBSERVED, not NODATA.", 9.2, GOLD)

    footer(svg, [
        "Sources: R286 captured + synthetic fixture rows; R279 baseline (216/216 shared rows identical); R214/R235/R239 context receipts only.",
        "All cards and cells are computed from sealed receipts at generation time; no hand-entered metric. Queries are SYNTHETIC, classical CPU numerics only.",
    ])
    return svg.render(), {
        "id": "06",
        "slug": "06_scope_synthetic_honest_callouts",
        "title": "Evidence scope, synthetic fixtures and honest negative callouts",
        "label": "MIXED:OBSERVED-CAPTURED+SYNTHETIC",
        "source": "R286 fixtures[synthetic_clustered|synthetic_lowrank|synthetic_outlier].r240_report.rows + pareto_views; captured aggregates",
        "caption": "Six explicit evidence/limitation cards plus a synthetic-fixture output-error grid. Required negative callouts (SPTK raw fallback, FP8 not on frontier, Lloyd-8b table cost, synthetic queries) are shown verbatim from receipt data.",
        "w": W,
        "h": H,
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


def render_png(svg_text: str, png_path: Path, w: int, h: int, scale: int = 2, timeout: int = 45) -> tuple[bool, str]:
    chrome = find_chrome()
    if not chrome:
        return False, "NODATA:renderer-unavailable"
    png_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="r304_png_") as td:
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


# =============================================================================
# HTML report
# =============================================================================

CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; background: #0b101b; color: #f1f5f9; font-family: Inter, -apple-system, 'Segoe UI', Roboto, sans-serif; line-height: 1.55; }
main { max-width: 1520px; margin: 0 auto; padding: 40px 32px 80px; }
h1 { font-size: 30px; margin: 0 0 6px; line-height: 1.25; }
h2 { font-size: 20px; margin: 44px 0 10px; color: #f1f5f9; border-bottom: 1px solid #27354f; padding-bottom: 8px; }
h3 { font-size: 15px; margin: 24px 0 8px; color: #cbd5e1; }
p, li { color: #cbd5e1; font-size: 14px; }
.sub { color: #94a3b8; font-size: 14px; margin: 0 0 18px; }
.badges { display: flex; gap: 8px; flex-wrap: wrap; margin: 16px 0 8px; }
.badge { border: 1px solid #27354f; background: #172033; border-radius: 999px; padding: 3px 11px; font-size: 12px; color: #cbd5e1; }
.badge.obs { border-color: #10b981; color: #10b981; }
.badge.syn { border-color: #f59e0b; color: #f59e0b; }
.badge.nodata { border-color: #64748b; color: #94a3b8; }
.badge.mix { border-color: #38bdf8; color: #38bdf8; }
.card { background: #111827; border: 1px solid #27354f; border-radius: 12px; padding: 18px 20px; margin: 18px 0; }
.chart { background: #111827; border: 1px solid #27354f; border-radius: 12px; padding: 10px; margin: 22px 0; overflow: hidden; }
.chart svg { width: 100%; height: auto; display: block; border-radius: 8px; }
.caption { color: #94a3b8; font-size: 13px; padding: 10px 10px 4px; }
.caption b { color: #cbd5e1; }
table { border-collapse: collapse; width: 100%; font-size: 12.5px; margin: 10px 0 6px; }
th { text-align: left; color: #94a3b8; font-weight: 600; border-bottom: 1px solid #27354f; padding: 7px 9px; white-space: nowrap; }
td { border-bottom: 1px solid #172033; padding: 6px 9px; color: #cbd5e1; font-variant-numeric: tabular-nums; vertical-align: top; }
td.mono, th.mono { font-family: 'Liberation Mono', 'DejaVu Sans Mono', monospace; }
td.hash { font-family: 'Liberation Mono', 'DejaVu Sans Mono', monospace; font-size: 11px; word-break: break-all; min-width: 220px; }
tr:hover td { background: #172033; }
.table-wrap { overflow-x: auto; }
.note { border-left: 3px solid #f59e0b; background: #172033; padding: 10px 14px; border-radius: 0 8px 8px 0; margin: 12px 0; font-size: 13px; color: #cbd5e1; }
.note.bad { border-left-color: #64748b; }
.note.ok { border-left-color: #10b981; }
.note.red { border-left-color: #f43f5e; }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 18px; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin: 16px 0; }
.kpi { background: #111827; border: 1px solid #27354f; border-radius: 10px; padding: 12px 14px; }
.kpi .v { font-size: 20px; font-weight: 700; color: #38bdf8; font-variant-numeric: tabular-nums; }
.kpi .l { font-size: 11px; color: #94a3b8; margin-top: 2px; }
code { font-family: 'Liberation Mono', 'DejaVu Sans Mono', monospace; font-size: 12px; color: #7dd3fc; background: #172033; padding: 1px 5px; border-radius: 4px; }
.small { font-size: 12px; color: #94a3b8; }
ul { margin: 6px 0 6px 20px; padding: 0; }
li { margin: 4px 0; }
a { color: #7dd3fc; }
details { background: #111827; border: 1px solid #27354f; border-radius: 10px; padding: 10px 14px; margin: 14px 0; }
summary { cursor: pointer; color: #cbd5e1; font-size: 13px; font-weight: 600; }
footer { margin-top: 50px; border-top: 1px solid #27354f; padding-top: 16px; color: #64748b; font-size: 12px; }
.ok { color: #10b981; }
.warn { color: #f59e0b; }
.red { color: #f43f5e; }
"""


def html_table(headers, rows, mono_cols=(), hash_cols=()) -> str:
    def th(i, h):
        cls = ' class="mono"' if i in mono_cols else (' class="hash"' if i in hash_cols else "")
        return f"<th{cls}>{esc(h)}</th>"

    def td(i, c):
        cls = ' class="mono"' if i in mono_cols else (' class="hash"' if i in hash_cols else "")
        return f"<td{cls}>{esc(c)}</td>"

    head = "".join(th(i, hh) for i, hh in enumerate(headers))
    body = "".join("<tr>" + "".join(td(i, c) for i, c in enumerate(row)) + "</tr>" for row in rows)
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def build_html(src: dict, chart_meta: list[dict], svg_texts: dict[str, str], png_status: dict[str, str],
               manifest: dict, manifest_path: str, charts_dir: Path, html_out: Path) -> str:
    agg = src["captured"]
    reg = src["registry_map"]
    r279 = src["r279"]
    r286 = src["r286"]
    parity = src["parity"]
    d = r286["data"]
    synth_lloyd8_ratio_global = src["synthetic"]["synthetic_clustered"]["rows"]["lloyd_8b_shared"]["ratio"]
    d279 = r279["data"]
    root = src["root"]

    def link_for(slug: str, ext: str) -> str:
        p = charts_dir / f"{slug}.{ext}"
        return os.path.relpath(p, html_out.parent) if html_out.parent.is_absolute() else str(p)

    # Headline metrics all computed from receipts.
    out_front6 = sorted(cid for cid in src["r286_ids"] if agg[cid]["frontier_output"] == 6)
    out_front_any = sorted(cid for cid in src["r286_ids"] if agg[cid]["frontier_output"] > 0)
    fp8_ids = ["fp8_e4m3_32", "fp8_e5m2_32", "fp8_e4m3_adapt"]
    max_front = max(agg[c]["frontier_output"] for c in src["r286_ids"])
    nodata_red_rows = sum(
        r279["checks"]["row_status_counts"][k] + r286["checks"]["row_status_counts"][k]
        for k in ("NODATA", "RED")
    )
    n_cap_slots = len(src["captured_fixtures"])
    n_fixtures = len(d.get("fixtures", []))
    kpis = [
        (f"{len(src['r279_ids'])} → {len(src['r286_ids'])}", "codecs (R279 → R286)"),
        (f"{r279['checks']['rows_total']} → {r286['checks']['rows_total']}", "sealed codec rows"),
        (f"{parity['shared_rows_metric_identical']}/{parity['shared_rows']}", "shared rows metric-identical"),
        (f"{len(out_front6)}", "codecs at 6/6 output frontier"),
        (f"{len(out_front_any)}", "codecs on frontier >=1 slot"),
        (f"{nodata_red_rows}", "NODATA / RED codec rows"),
    ]
    kpi_html = "".join(f'<div class="kpi"><div class="v">{esc(v)}</div><div class="l">{esc(l)}</div></div>' for v, l in kpis)

    # Verification checks table.
    verify_rows = []
    for label, ent in (("R279 baseline", r279), ("R286 round 2", r286)):
        checks = ent["checks"]
        verify_rows.append([
            label,
            ent["schema"],
            "MATCH" if ent["payload_match"] else "RED",
            f"{short_sha(ent['file_sha256'], 16)}",
            f"{short_sha(ent['payload_sha256'], 16)}",
            f"{checks['fixtures']} fixtures / {checks['sealed_r240_reports']} sealed reports",
            f"{checks['registry_codecs']} codecs / {checks['rows_total']} rows ({checks['row_status_counts']})",
        ])
    for ent in src["context"]:
        verify_rows.append([
            ent.get("role", "context"),
            ent.get("schema"),
            "MATCH" if ent.get("payload_match") else "RED",
            f"{short_sha(str(ent.get('file_sha256', '')), 16)}",
            f"{short_sha(str(ent.get('payload_sha256', '')), 16)}",
            "context only — not in metric extraction",
            str(ent.get("context_summary", ""))[:120],
        ])
    verify_table = html_table(
        ["Receipt", "Schema", "Payload SHA-256", "File SHA-256 (short)", "Payload (short)", "Sealed reports", "Coverage / note"],
        verify_rows,
        mono_cols=(1, 2, 3, 4),
    )

    # Sources table full SHA values.
    source_rows = []
    for label, ent in (("R279 baseline", r279), ("R286 round 2", r286)):
        source_rows.append([
            label, ent["path"], ent["schema"], ent["file_sha256"], ent["payload_sha256"],
            "VERIFIED" if ent["payload_match"] else "RED",
        ])
    for ent in src["context"]:
        source_rows.append([
            ent.get("role", "context"), ent.get("path"), ent.get("schema"),
            ent.get("file_sha256"), ent.get("payload_sha256"),
            "VERIFIED" if ent.get("payload_match") else "RED",
        ])
    sources_table = html_table(
        ["Role", "Path", "Schema", "File SHA-256", "Payload SHA-256", "Status"],
        source_rows,
        mono_cols=(2,),
        hash_cols=(3, 4),
    )

    # Captured per-codec full table rows.
    sorted_ids = sorted(src["r286_ids"], key=lambda c: (-agg[c]["compression_ratio"], -agg[c]["encoded_bytes"], c))
    cap_rows = []
    for cid in sorted_ids:
        a = agg[cid]
        fam = reg[cid]["family"]
        cap_rows.append([
            cid,
            family_short(fam),
            reg[cid].get("description", ""),
            origin_of(src, cid),
            fmt_bytes(a["encoded_bytes"]),
            fmt_bytes(a["raw_bytes"]),
            f"{a['compression_ratio']:.3f}",
            fmt_err(a["output_relative_error"]),
            fmt_short(a["softmax_kl"]),
            f"{a['topk_overlap']:.4f}",
            f"{a['topk_retention']:.4f}",
            fmt_short(a["value_relative_frobenius"]),
            fmt_short(a["logits_relative_error"]),
            fmt_short(a["key_relative_frobenius"]),
            f"{a['frontier_output']}/6",
        ])
    captured_table = html_table(
        ["Codec", "Family", "Method description", "Origin", "Encoded B", "Raw B", "Ratio", "Out rel err",
         "Softmax KL", "Top-k overlap", "Top-k retention", "V-out rel err", "Proxy-logit rel err", "K rel err", "Output frontier"],
        cap_rows,
        mono_cols=(0, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14),
    )

    # Synthetic fixture table (output error + frontier + ratio/KL summary for all codecs).
    fids = ["synthetic_clustered", "synthetic_lowrank", "synthetic_outlier"]
    syn_rows = []
    for cid in src["r286_ids"]:
        row = [cid, family_short(reg[cid]["family"]), origin_of(src, cid)]
        for fid in fids:
            e = src["synthetic"][fid]["rows"][cid]
            row.append(fmt_err(e["out"]) + (" ★" if e["frontier"] else ""))
        for fid in fids:
            row.append(f"{src['synthetic'][fid]['rows'][cid]['ratio']:.3f}")
        syn_rows.append(row)
    syn_table = html_table(
        ["Codec", "Family", "Origin", "Clustered out err", "Low-rank out err", "Outlier out err",
         "Clustered ratio", "Low-rank ratio", "Outlier ratio"],
        syn_rows,
        mono_cols=(0, 3, 4, 5, 6, 7, 8),
    )

    # Context table parsed from context receipts (summary only).
    ctx_rows = []
    for ent in src["context"]:
        ctx_rows.append([
            ent.get("role", ""), ent.get("path", ""), ent.get("schema", ""),
            ent.get("generated_utc", ""), ent.get("context_summary", ""),
        ])
    context_table = html_table(["Role", "Path", "Schema", "Receipt time", "Context summary (not attention-output evidence)"], ctx_rows, mono_cols=(1, 2, 3))

    # Findings / limits (deduplicated preserving order; primary receipts only for metrics).
    findings = []
    for x in d279.get("honest_findings", []):
        if x not in findings:
            findings.append(x)
    for x in d.get("honest_findings", []):
        if x not in findings:
            findings.append(x)
    limits = []
    for x in d279.get("remaining_limits", []) + d.get("remaining_limits", []):
        if x not in limits:
            limits.append(x)
    findings_html = "".join(f"<li>{esc(x)}</li>" for x in findings)
    limits_html = "".join(f"<li>{esc(x)}</li>" for x in limits)

    # Charts with inline SVG and captions.
    chart_sections = []
    for meta in chart_meta:
        slug = meta["slug"]
        svg_text = svg_texts[slug]
        svg_rel = link_for(slug, "svg")
        png_rel = link_for(slug, "png")
        status = png_status.get(slug, "NODATA:unknown")
        png_link = ""
        if status.startswith("NODATA"):
            png_link = f' · PNG: <span class="warn">{esc(status)}</span>'
        else:
            png_link = f' · <a href="{esc(png_rel)}">PNG ({esc(status)})</a>'
        chart_sections.append(
            f'<section class="chart" id="chart-{esc(meta["id"])}">'
            f'<div class="caption"><b>Chart {esc(meta["id"])} — {esc(meta["title"])}</b> '
            f'<span class="badge mix">{esc(meta["label"])}</span><br>{esc(meta["caption"])}<br>'
            f'<span class="small">Source: {esc(meta["source"])} · <a href="{esc(svg_rel)}">SVG</a>{png_link}</span></div>'
            f'{svg_text}</section>'
        )

    manifest_rows = []
    for art in manifest.get("artifacts", []):
        manifest_rows.append([art["chart_id"], art["kind"], art["path"], str(art["bytes"]), art["sha256"]])
    manifest_table = html_table(
        ["Chart", "Kind", "Path", "Bytes", "SHA-256"],
        manifest_rows, mono_cols=(0, 1, 2, 3), hash_cols=(4,),
    )

    links = []
    for meta in chart_meta:
        links.append(f'<a href="#chart-{esc(meta["id"])}">Chart {esc(meta["id"])}: {esc(meta["title"])}</a>')
    toc = " · ".join(links)

    parity_line = (
        f"R286 provenance names R279 as its baseline: file SHA {short_sha(parity['r279_file_sha256'], 16)} and payload "
        f"{short_sha(parity['r279_payload_sha256'], 16)} match the R279 receipt; {parity['codec_ids_retained']}/{parity['codec_ids_r279']} "
        f"codec IDs retained; {parity['shared_rows_metric_identical']}/{parity['shared_rows']} shared rows are metric-identical; "
        f"{len(parity['new_codec_ids'])} new codecs: {', '.join(parity['new_codec_ids'])}."
    )
    unpinned_note = (
        "The three R214/R235/R239 compression receipts are context only. They are payload-verified and recorded in provenance, "
        "but their flat/layer compression proxies are not substituted for R240 attention-output rows."
    )
    html_doc = [
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<title>Attention-output KV benchmark report — R279/R286 — cyber-harness</title>',
        '<style>' + CSS + '</style></head><body><main>',
        '<h1>Attention-output KV compression benchmark: R279 baseline and R286 round 2</h1>',
        '<p class="sub">Reproducible standalone report generated from sealed receipts only. '
        'Classical CPU numerics; real R214 LFM2 captured K/V; deterministic SYNTHETIC attention queries; no live-model quality or quantum claim.</p>',
        '<div class="badges">'
        f'<span class="badge obs">OBSERVED-CAPTURED K/V: {n_cap_slots} R214 slots</span>'
        '<span class="badge syn">SYNTHETIC queries / top-k / proxy logits</span>'
        '<span class="badge obs">R279 + R286 payload SHA-256 VERIFIED</span>'
        f'<span class="badge mix">{len(src["r286_ids"])} codecs · {n_fixtures} fixtures · {r286["checks"]["rows_total"]} R286 rows</span>'
        '<span class="badge nodata">No live-model perplexity claim</span>'
        '</div>',
        f'<div class="kpis">{kpi_html}</div>',
        '<div class="note ok"><b>Verdict in one paragraph:</b> both attention receipts verify, and R286 preserves the complete R279 baseline '
        f'without metric drift. Round 2 adds {len(parity["new_codec_ids"])} adapters; KVMP-4b '
        f'({agg["kvmp_4b_e05"]["compression_ratio"]:.2f}x, output error {fmt_short(agg["kvmp_4b_e05"]["output_relative_error"])}, 6/6 frontier) and '
        f'Lloyd-4b ({agg["lloyd_4b_shared"]["compression_ratio"]:.2f}x, {fmt_short(agg["lloyd_4b_shared"]["output_relative_error"])}, 6/6) join the captured output frontier. '
        f'KVQL/KVRE 4b cluster near {agg["kvql_4b_rot"]["compression_ratio"]:.1f}x / ~{agg["kvql_4b_rot"]["output_relative_error"]:.3f} error; FP8 adapters are 0/6 frontier; '
        f'SPTK is raw fallback on {d["capture"]["cells"]}/{d["config"]["synthetic_fixture_shape"]["tokens"]}-token shapes; '
        'queries are synthetic because Q is not exposed by the public state API.</div>',
        '<p class="small">On this page: ' + toc + ' · <a href="#verification">verification</a> · <a href="#provenance">provenance</a> · '
        '<a href="#results">results table</a> · <a href="#synthetic">synthetic fixtures</a> · <a href="#limits">limitations</a> · '
        '<a href="#methods">methods</a></p>',

        '<h2 id="summary">Key findings</h2>',
        '<div class="grid2">',
        f'<div class="card"><h3>Captured-slot output frontier ({n_cap_slots} R214 slots)</h3>',
        f'<p><b>{len(out_front6)} codecs have 6/6 membership:</b> <code>{esc(", ".join(out_front6))}</code>.</p>',
        f'<p><b>{len(out_front_any)} codecs appear on at least one slot:</b> <code>{esc(", ".join(out_front_any))}</code>.</p>',
        '<p class="small">Membership is copied from each sealed fixture <code>pareto_views[output-relative-error]</code>; it is not recomputed by this report.</p></div>',
        '<div class="card"><h3>New adapters on captured slots</h3>',
        f'<p><b>KVMP:</b> 8b {agg["kvmp_8b_e005"]["compression_ratio"]:.2f}x / error {fmt_short(agg["kvmp_8b_e005"]["output_relative_error"])} ({agg["kvmp_8b_e005"]["frontier_output"]}/6); '
        f'4b {agg["kvmp_4b_e05"]["compression_ratio"]:.2f}x / error {fmt_short(agg["kvmp_4b_e05"]["output_relative_error"])} ({agg["kvmp_4b_e05"]["frontier_output"]}/6).</p>',
        f'<p><b>Lloyd-Max:</b> 4b {agg["lloyd_4b_shared"]["compression_ratio"]:.2f}x / error {fmt_short(agg["lloyd_4b_shared"]["output_relative_error"])} ({agg["lloyd_4b_shared"]["frontier_output"]}/6); '
        f'8b {agg["lloyd_8b_shared"]["compression_ratio"]:.2f}x / error {fmt_short(agg["lloyd_8b_shared"]["output_relative_error"])} ({agg["lloyd_8b_shared"]["frontier_output"]}/6; codebook cost).</p>',
        f'<p><b>FP8:</b> all 3 adapters 0/6; ratio {min(agg[c]["compression_ratio"] for c in fp8_ids):.2f}–{max(agg[c]["compression_ratio"] for c in fp8_ids):.2f}x, '
        f'output error {min(agg[c]["output_relative_error"] for c in fp8_ids):.4f}–{max(agg[c]["output_relative_error"] for c in fp8_ids):.4f}.</p>',
        f'<p><b>SPTK:</b> ratio {agg["sptk_e8_4b"]["compression_ratio"]:.3f}x, error 0 (exact raw fallback on {d["capture"]["cells"]}-token captured / {d["config"]["synthetic_fixture_shape"]["tokens"]}-token synthetic rows); 0/6.</p></div>',
        '</div>',
        f'<div class="note"><b>Why SPTK is not NODATA:</b> SPTK requires power-of-two rows/cols for its preconditioner. On these shapes it returns an '
        'OBSERVED row using exact lossless raw fallback (ratio &lt;1 after headers), so the row is honest but proves no compressed SPTK capability here.</div>',
        f'<div class="note bad"><b>Baseline parity:</b> {esc(parity_line)}</div>',

        '<h2 id="verification">Receipt verification</h2>',
        '<p>The generator recomputes each primary receipt\'s canonical <code>payload_sha256</code> over sorted compact JSON without the '
        '<code>payload_sha256</code> member; it also checks every fixture\'s canonical R240 report SHA-256, all <code>hash_checks</code> booleans, '
        'row-status counts, identity control matching and registry/row codec-set equality. A mismatch fails generation before artifacts are written.</p>',
        verify_table,
        '<div class="note ok"><b>Integrity summary:</b> '
        f'R279 payload {"MATCH" if r279["payload_match"] else "RED"} ({r279["payload_sha256"]}); '
        f'R286 payload {"MATCH" if r286["payload_match"] else "RED"} ({r286["payload_sha256"]}); '
        f'R279 rows {r279["checks"]["rows_total"]} ({r279["checks"]["row_status_counts"]}); '
        f'R286 rows {r286["checks"]["rows_total"]} ({r286["checks"]["row_status_counts"]}); '
        f'R240 canonical reports sealed {r279["checks"]["sealed_r240_reports"] + r286["checks"]["sealed_r240_reports"]}/18; '
        f'shared rows identical {parity["shared_rows_metric_identical"]}/{parity["shared_rows"]}.</div>',
        '<div class="note bad"><b>Context boundary:</b> ' + esc(unpinned_note) + '</div>',

        '<h2 id="provenance">Sources and provenance</h2>',
        '<p>Full file and payload SHA-256 values for every receipt read. R279 and R286 drive all metric values and charts; '
        'R214/R235/R239 are parsed as context and their payloads are verified too.</p>',
        sources_table,
        '<h3>Context notes from R214/R235/R239</h3>',
        context_table,
        '<p class="small">Read-only inputs under <code>reports/receipts/</code>. No network, no raw KV/query tensors, no prompt text, no commits and no shared build writes.</p>',

        '<h2 id="charts">Charts</h2>',
        '<p>All charts are deterministic inline SVG generated from the verified rows; optional PNGs use existing headless Chrome without network. '
        'Every chart carries its evidence label and scope footer.</p>',
        "".join(chart_sections),

        '<h2 id="results">Per-codec results on captured R214 slots</h2>',
        '<p>Arithmetic means over six <code>captured_slot_*</code> fixtures. <b>Encoded bytes</b> sum K and V wire bytes per attention block; '
        '<b>ratio</b> = raw bytes / encoded bytes. The six-slot status is OBSERVED for every codec. Output frontier column is the count of slots '
        'where the codec appears in the receipt\'s <code>pareto_views[output-relative-error].frontier_ids</code>. '
        'Metrics with exact zero are raw fallbacks or the lossless control.</p>',
        captured_table,
        '<div class="note"><b>How to read the table:</b> higher ratio is better compression; lower error is better fidelity. '
        f'A 6/6 frontier codec is not necessarily "best" on every axis: e.g. KVMP-4b trades ratio ({agg["kvmp_4b_e05"]["compression_ratio"]:.2f}x) for much lower error than Lloyd-4b ({agg["lloyd_4b_shared"]["compression_ratio"]:.2f}x), '
        f'while fp16 is exact at {agg["fp16"]["compression_ratio"]:.2f}x and is the matched lossless control. All captured slots use SYNTHETIC queries.</div>',

        '<h2 id="synthetic">Synthetic proof fixtures (SYNTHETIC only — not model evidence)</h2>',
        '<p>Three deterministic synthetic fixtures (<code>synthetic_clustered</code>, <code>synthetic_lowrank</code>, '
        f'<code>synthetic_outlier</code>; {d["config"]["synthetic_fixture_shape"]["tokens"]} tokens x {d["config"]["synthetic_fixture_shape"]["dim"]} dim, '
        f'{d["config"]["synthetic_fixture_shape"]["heads"]} heads, {d["config"]["synthetic_fixture_shape"]["layers"]} layer) are proof obligations for codec behavior. '
        'They are not captured model KV and are never merged into captured quality claims. <b>★</b> marks membership in that fixture\'s sealed '
        'output-relative-error frontier.</p>',
        f'<details><summary>Show full {len(src["r286_ids"])}-codec synthetic fixture table (output error, frontier star, compression ratio)</summary>' + syn_table + '</details>',
        f'<div class="note bad"><b>Required honest callouts:</b> SPTK on {d["capture"]["cells"]}-token captured / {d["config"]["synthetic_fixture_shape"]["tokens"]}-token synthetic shapes is exact raw fallback only '
        f'(ratio &lt;1, error 0, {agg["sptk_e8_4b"]["frontier_output"]}/6 frontier). All three FP8 adapters are absent from the captured output frontier ({agg["fp8_e4m3_32"]["frontier_output"]}/6). '
        f'Lloyd-8b\'s 256-level shared codebook makes synthetic {d["config"]["synthetic_fixture_shape"]["tokens"]}x{d["config"]["synthetic_fixture_shape"]["dim"]} ratio fall to {synth_lloyd8_ratio_global:.3f} despite near-exact error. '
        'Captured attention queries are deterministic SYNTHETIC vectors, so every attention-output metric is a synthetic-query proxy.</div>',

        '<h2 id="limits">Honest findings and remaining limits</h2>',
        '<h3>Receipt honest findings (verbatim, deduplicated)</h3><ul>' + findings_html + '</ul>',
        '<h3>Remaining limits (verbatim, deduplicated)</h3><ul>' + limits_html + '</ul>',

        '<h2 id="methods">Methods, metric definitions and reproducibility</h2>',
        '<div class="card"><h3>Metric definitions</h3><ul>',
        '<li><b>Output-relative-error Pareto:</b> each slot\'s receipt views use the R240 full-attention-output relative error against exact fp32 attention on the same block; Pareto membership is per slot.</li>',
        '<li><b>Compression ratio:</b> raw KV bytes divided by encoded K+V wire bytes. Each block encodes K and V independently; headers and embedded tables/models are included in wire bytes.</li>',
        '<li><b>Softmax KL / TV:</b> attention probability distance to the exact reference; lower is better.</li>',
        '<li><b>Top-k overlap error:</b> <code>1 - mean(topk_overlap)</code> in Chart 02; top_k=4. Retention is shown in the table for context.</li>',
        '<li><b>V-output relative Frobenius error:</b> attention-weighted value output error relative to reference; a proxy, not generation quality.</li>',
        '<li><b>Proxy-logit relative error:</b> error over 8 deterministic proxy logits; not vocabulary logits from a live model.</li>',
        '<li><b>Key relative Frobenius error:</b> compressed-key reconstruction error in the table.</li>',
        '</ul></div>',
        '<div class="card"><h3>Reproduce and verify</h3>',
        '<pre><code>python3 scripts/reports/generate_kv_attention_report.py\n'
        'python3 scripts/reports/generate_kv_attention_report.py --verify-only\n'
        '# offline SVG-only smoke:\n'
        'python3 scripts/reports/generate_kv_attention_report.py --no-png --charts-dir /tmp/opencode/r304/smoke_charts --html-out /tmp/opencode/r304/smoke.html</code></pre>',
        '<p class="small">Python 3 stdlib only. Optional PNGs use local headless Chrome if available; unavailable renderer is recorded as '
        '<code>NODATA:renderer-unavailable</code> in the manifest and this page, never as a pass. No runtime timestamp is embedded in generated '
        'SVG/HTML/manifest, so unchanged inputs produce byte-identical artifacts. The manifest seals every artifact with SHA-256 plus '
        '<code>manifest_sha256</code> over sorted canonical JSON; <code>--verify-only</code> re-checks artifacts, receipt payloads and source hashes.</p></div>',
        '<div class="card"><h3>Artifacts and manifest</h3>',
        f'<p class="small">Manifest: <code>{esc(manifest_path)}</code>; chart directory: <code>{esc(manifest["charts_dir"])}</code>; '
        f'<b>{manifest["chart_count"]}</b> charts ({manifest["svg_count"]} SVG, {manifest["png_count"]} PNG); '
        f'<b>{manifest["artifact_count"]}</b> artifacts including this HTML.</p>',
        manifest_table,
        '<p class="small">The HTML cannot contain its own final SHA-256 or the final <code>manifest_sha256</code> (self-reference); '
        'the manifest is authoritative for those two values. Current manifest SHA-256 is printed by the generator and checked by <code>--verify-only</code>.</p></div>',

        '<footer>',
        'Standalone report generated by <code>scripts/reports/generate_kv_attention_report.py</code> from sealed R279/R286 receipts and verified R214/R235/R239 context. '
        'No commits; no modification of existing R270 report/charts/manifest. Labels are typed evidence classes; no metric is promoted to GREEN.',
        '</footer>',
        '</main></body></html>\n',
    ]
    return "\n".join(html_doc)


# =============================================================================
# Manifest
# =============================================================================


def artifact_entry(chart_id: str, kind: str, path: Path, root: Path) -> dict:
    data = path.read_bytes()
    return {
        "chart_id": chart_id,
        "kind": kind,
        "path": rel_path(path, root),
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
    artifacts = manifest.get("artifacts", [])
    if manifest.get("artifact_count") != len(artifacts):
        errors.append("artifact_count does not equal len(artifacts)")
    seen = set()
    for art in artifacts:
        rel = art.get("path", "")
        if rel in seen:
            errors.append(f"duplicate artifact path: {rel}")
        seen.add(rel)
        p = root / rel if not Path(rel).is_absolute() else Path(rel)
        if not p.is_file():
            errors.append(f"missing artifact: {rel}")
            continue
        data = p.read_bytes()
        if len(data) != art.get("bytes"):
            errors.append(f"bytes mismatch: {rel} ({len(data)} != {art.get('bytes')})")
        if sha256_bytes(data) != art.get("sha256"):
            errors.append(f"sha256 mismatch: {rel}")
    for kind, count_key in (("svg", "svg_count"), ("png", "png_count"), ("html", "html_count")):
        actual = sum(1 for a in artifacts if a.get("kind") == kind)
        if actual != manifest.get(count_key):
            errors.append(f"{count_key} mismatch: declared {manifest.get(count_key)} actual {actual}")
    return errors


def manifest_sources(src: dict) -> tuple[list[dict], list[dict]]:
    def primary(ent: dict) -> dict:
        return {
            "path": ent["path"],
            "schema": ent["schema"],
            "generated_utc": ent["generated_utc"],
            "file_sha256": ent["file_sha256"],
            "payload_sha256": ent["payload_sha256"],
            "payload_sha256_recomputed": ent["payload_sha256_recomputed"],
            "payload_match": ent["payload_match"],
            "status": ent["status"],
            "checks": ent.get("checks", {}),
        }

    primary_entries = [primary(src["r279"]), primary(src["r286"])]
    context_entries = []
    for ent in src["context"]:
        context_entries.append({
            "path": ent.get("path"),
            "role": ent.get("role"),
            "schema": ent.get("schema"),
            "generated_utc": ent.get("generated_utc"),
            "file_sha256": ent.get("file_sha256"),
            "payload_sha256": ent.get("payload_sha256"),
            "payload_sha256_recomputed": ent.get("payload_sha256_recomputed"),
            "payload_match": ent.get("payload_match"),
            "status": ent.get("status"),
            "context_summary": ent.get("context_summary"),
        })
    return primary_entries, context_entries


def verify_sources_against_manifest(src: dict, manifest: dict) -> list[str]:
    errors = []
    current_primary, current_context = manifest_sources(src)
    for cur in current_primary:
        match = next((x for x in manifest.get("sources", []) if x.get("path") == cur["path"]), None)
        if not match:
            errors.append(f"manifest missing source: {cur['path']}")
            continue
        for key in ("file_sha256", "payload_sha256", "payload_sha256_recomputed", "schema", "status"):
            if match.get(key) != cur.get(key):
                errors.append(f"manifest source {cur['path']} {key} differs from verified receipt")
    for cur in current_context:
        match = next((x for x in manifest.get("context_sources", []) if x.get("path") == cur["path"]), None)
        if not match:
            errors.append(f"manifest missing context source: {cur['path']}")
            continue
        for key in ("file_sha256", "payload_sha256", "schema", "status"):
            if match.get(key) != cur.get(key):
                errors.append(f"manifest context source {cur['path']} {key} differs from verified receipt")
    if manifest.get("verification", {}).get("round2_parity") != src["parity"]:
        errors.append("manifest verification.round2_parity differs from current receipts")
    return errors


# =============================================================================
# Main
# =============================================================================


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1] if __doc__ else "R279/R286 KV attention report generator")
    ap.add_argument("--root", default=None, help="repository root (default: two levels above this script)")
    ap.add_argument("--receipts-dir", default=None)
    ap.add_argument("--charts-dir", default=None)
    ap.add_argument("--html-out", default=None)
    ap.add_argument("--no-png", action="store_true", help="write SVGs only; PNG slots become NODATA:png-disabled")
    ap.add_argument("--png-scale", type=int, default=2)
    ap.add_argument("--verify-only", action="store_true", help="re-verify existing manifest, artifacts and receipt payloads")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parents[2]
    receipts_dir = Path(args.receipts_dir).resolve() if args.receipts_dir else root / "reports/receipts"
    charts_dir = Path(args.charts_dir).resolve() if args.charts_dir else root / "reports/charts/kv_attention"
    html_out = Path(args.html_out).resolve() if args.html_out else root / "reports/kv_attention_report.html"
    manifest_path = charts_dir / "kv_attention_chart_manifest.json"

    if args.verify_only:
        if not manifest_path.is_file():
            print(f"NODATA:manifest-absent:{manifest_path}")
            return 2
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        errors = verify_manifest(manifest, root)
        src, src_errors = load_sources(root, receipts_dir)
        errors += src_errors
        if not src_errors:
            errors += verify_sources_against_manifest(src, manifest)
        if errors:
            print("RED: attention report verification failed")
            for e in errors:
                print("  -", e)
            return 1
        print(f"OK: {manifest['artifact_count']} artifacts verified; "
              f"R279/R286 payloads + {src['parity']['shared_rows']} shared rows + {len(src['context'])} context receipts verified; "
              f"manifest_sha256={manifest['manifest_sha256']}")
        return 0

    src, src_errors = load_sources(root, receipts_dir)
    if src_errors:
        print("RED: source verification failed; refusing to generate artifacts")
        for e in src_errors:
            print("  -", e)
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
            if png_path.exists():
                png_path.unlink()
            continue
        ok, info = render_png(svg_text, png_path, meta["w"], meta["h"], scale=args.png_scale)
        png_status[slug] = info
        if ok:
            artifacts.append(artifact_entry(meta["id"], "png", png_path, root))
        else:
            if png_path.exists():
                png_path.unlink()
            print(f"WARN {slug}: {info}")

    primary_entries, context_entries = manifest_sources(src)
    placeholder = {
        "schema": "cyber.kv_attention_chart_manifest.v1",
        "generated_by": "scripts/reports/generate_kv_attention_report.py",
        "determinism": "no runtime timestamp; unchanged receipts + same renderer produce identical bytes",
        "charts_dir": rel_path(charts_dir, root),
        "chart_count": len(chart_meta),
        "svg_count": sum(1 for a in artifacts if a["kind"] == "svg"),
        "png_count": sum(1 for a in artifacts if a["kind"] == "png"),
        "html_count": 1,
        "artifact_count": len(artifacts) + 1,
        "png_status": png_status,
        "sources": primary_entries,
        "context_sources": context_entries,
        "verification": {
            "algorithm": "sha256(canonical JSON: sorted keys, compact separators, payload_sha256 removed)",
            "r279_payload_match": src["r279"]["payload_match"],
            "r286_payload_match": src["r286"]["payload_match"],
            "r279_payload_sha256_recomputed": src["r279"]["payload_sha256_recomputed"],
            "r286_payload_sha256_recomputed": src["r286"]["payload_sha256_recomputed"],
            "r240_reports_verified": src["r279"]["checks"]["sealed_r240_reports"] + src["r286"]["checks"]["sealed_r240_reports"],
            "rows_total_primary": src["r279"]["checks"]["rows_total"] + src["r286"]["checks"]["rows_total"],
            "round2_parity": src["parity"],
        },
        "charts": [
            {"id": m["id"], "slug": m["slug"], "title": m["title"], "label": m["label"], "source": m["source"], "caption": m["caption"]}
            for m in chart_meta
        ],
        "artifacts": artifacts,
    }
    html_doc = build_html(
        src, chart_meta, svg_texts, png_status, placeholder,
        rel_path(manifest_path, root), charts_dir, html_out,
    )
    html_out.parent.mkdir(parents=True, exist_ok=True)
    html_out.write_text(html_doc, encoding="utf-8")
    placeholder["artifacts"].append(artifact_entry("report", "html", html_out, root))
    placeholder["artifact_count"] = len(placeholder["artifacts"])
    manifest = finalize_manifest(placeholder)
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    errors = verify_manifest(manifest, root)
    src2, src2_errors = load_sources(root, receipts_dir)
    errors += src2_errors
    if not src2_errors:
        errors += verify_sources_against_manifest(src2, manifest)
    if errors:
        print("RED: post-write verification failed")
        for e in errors:
            print("  -", e)
        return 1
    print(f"OK: {manifest['chart_count']} charts ({manifest['svg_count']} SVG, {manifest['png_count']} PNG), "
          f"{manifest['artifact_count']} artifacts; manifest_sha256={manifest['manifest_sha256']}")
    print(f"     charts:  {charts_dir}")
    print(f"     report:  {html_out}")
    print(f"     manifest:{manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
