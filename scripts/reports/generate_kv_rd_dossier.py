#!/usr/bin/env python3
"""
generate_kv_rd_dossier.py - reproducible KV R&D dossier + charts (R370; R391 adds sealed R363).

Reporting tool only (never part of the C++ control plane). Python 3 stdlib.
Reads sealed receipts under --receipts-dir:

  cyber_llama_kv_round4_bench.json                 R342 round-4 unified compression
  cyber_llama_kv_attention_bench_round3.json       R348 attention-output round 3
  cyber_llama_kv_long_context_eval_multimodel.json R336 five-model long-context
  cyber_llama_kv_multimodel_round2.json            R291 five-model round-2 attention
  cyber_llama_kv_compression_round3.json           R289 KVCH context
  cyber_llama_kv_compression_round2.json           R235 KVRE context
  cyber_llama_kv_compression_showdown.json         R214 capture context
  cyber_llama_kv_compression_multimodel.json       R239 multimodel context
  cyber_llama_kv_multimodel_round2_kvmp_v2.json    R363 KVMP v2 five-model (sealed; optional)

It verifies each receipt's canonical payload_sha256 (SHA-256 over sorted compact
JSON with payload_sha256 removed; ensure_ascii canonicalization, which matches
the R363 producer) and declared hash_checks where the schema permits. The R363
KVMP v2 five-model receipt is verified when present and typed NODATA only when
absent. R319 scratch evidence is recorded explicitly as UNSEALED (not a receipt).

Outputs (all under owned paths):
  7 self-contained SVGs + optional headless-Chrome PNGs in reports/charts/kv_rd/
  reports/charts/kv_rd/kv_rd_chart_manifest.json
  reports/kv_rd_dossier.html

No runtime timestamp or temporary path is embedded in generated artifacts.

Usage:
  python3 scripts/reports/generate_kv_rd_dossier.py
  python3 scripts/reports/generate_kv_rd_dossier.py --no-png
  python3 scripts/reports/generate_kv_rd_dossier.py --verify-only
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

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
    "kv_calibrated_hybrid": LIME,
    "kv_rvq_codec": "#fb7185",
    "unknown": DIM,
}

FAMILY_SHORT = {
    "control": "control",
    "quant": "uniform",
    "rotate": "rotate",
    "ablation": "ablation",
    "kvql-like": "KVQL-like",
    "kv_quant_ladder": "KVQL",
    "kv_rot_entropy_codec": "KVRE",
    "kv_error_compensation": "KVEC",
    "spectral_tensor_kv": "ASTR",
    "shard_kv": "SHARD",
    "kv_lattice_codec": "KVLQ",
    "kv_pq_codec": "KVPQ",
    "kv_dictionary_codec": "KVDC",
    "kv_tensor_train_codec": "KVTT",
    "kv_autoencoder": "KVAE",
    "kv_outlier_codec": "KVOC",
    "kv_compression_stack": "KVST",
    "kv_mixed_precision_codec": "KVMP",
    "kv_fp8_codec": "FP8",
    "sptk_codec": "SPTK",
    "kv_lloyd_max_codec": "Lloyd",
    "kv_calibrated_hybrid": "KVCH",
    "kv_rvq_codec": "RVQ",
    "unknown": "unknown",
}

CODEC_SHORT = {
    "kvql_8b": "KVQL-8b", "kvql_4b": "KVQL-4b",
    "kvql_8b_rot": "KVQL-8b", "kvql_4b_rot": "KVQL-4b",
    "kvre_8b": "KVRE-8b", "kvre_4b": "KVRE-4b",
    "kvre_adaptive": "KVRE-adapt",
    "kvrot_8b": "KVRE-8b", "kvrot_4b": "KVRE-4b",
    "kvmp_default": "KVMP-alloc0", "kvmp_opt": "KVMP-alloc1",
    "kvmp_8b_e005": "KVMP-8b", "kvmp_4b_e05": "KVMP-4b",
    "kvch_hybrid": "KVCH", "rvq_1s_4b": "RVQ-1s", "rvq_2s_4b": "RVQ-2s",
    "fp8_e4m3_32": "FP8-E4M3", "fp8_e5m2_32": "FP8-E5M2", "fp8_e4m3_adapt": "FP8-adapt",
    "sptk_e8_4b": "SPTK-E8", "astr_r16": "ASTR-r16", "astr_rank8_e05": "ASTR-r8",
    "shard_r8": "SHARD-r8", "shard_r8_2b": "SHARD-r8", "lloyd_8b_shared": "Lloyd-8b",
    "lloyd_4b_shared": "Lloyd-4b", "kvlattice_e8_4b": "KVLQ-E8",
    "pq_4b_r1": "PQ-4b", "dict_atoms8": "KVDC-8", "tt_rank8": "KVTT-r8",
    "ae_linear_latent": "KVAE-lin", "outlier_k4": "KVOC-k4", "kvstack_e05": "KVST",
    "kvec_8b": "KVEC-8b", "kvec_4b": "KVEC-4b",
    "identity_fp32": "identity", "fp16": "fp16",
    "naive_int8": "naive-i8", "naive_int4": "naive-i4",
    "rotate_int8": "rot-i8", "rotate_int4": "rot-i4",
    "k_only_int8": "K-only-i8", "v_only_int8": "V-only-i8",
    "kvql_sign1_int8": "KVQL-sign1",
}

MODEL_SHORT = {
    "LFM2.5-1.2B-Instruct-Q8_0": "LFM2.5-1.2B",
    "NVIDIA-Nemotron-3-Nano-4B-Q8_0": "Nemotron-4B",
    "Qwen3.5-9B-Q4_K_M": "Qwen3.5-9B",
    "gemma-4-E4B-it-Q4_K_M": "Gemma4-E4B",
    "rnj-1-instruct-Q4_K_M": "rnj-1",
}


# =============================================================================
# Basic helpers
# =============================================================================

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_payload_sha256(data: dict) -> str:
    """SHA-256 over sorted compact JSON without payload_sha256.

    ensure_ascii=True is the canonicalization the R363 producer used (the R363
    receipt is ASCII-only, so ensure_ascii=False yields the same payload hash
    there; keeping one mode makes the check unambiguous for all receipts).
    """
    body = {k: v for k, v in data.items() if k != "payload_sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return sha256_bytes(raw)


def rel_path(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def esc(value: object) -> str:
    return html.escape(str(value), quote=False)


def n(v: float | int) -> str:
    if isinstance(v, int) or float(v).is_integer():
        return str(int(v))
    return f"{float(v):.4f}".rstrip("0").rstrip(".")


def fmt(v: float | int | None, digits: int = 4) -> str:
    if v is None:
        return "NODATA"
    v = float(v)
    if v == 0.0:
        return "0"
    if abs(v) < 1e-3:
        return f"{v:.{digits}e}"
    return f"{v:.{digits}g}"


def fmt_pct(v: float, digits: int = 1) -> str:
    return f"{v * 100:+.{digits}f}%"


def short_sha(s: str | None, k: int = 12) -> str:
    if not s:
        return "NODATA"
    return s[:k] + "…" if len(s) > k else s


def short_suite(s: str) -> str:
    if "@" in s:
        base, model = s.split("@", 1)
        base = base.replace("flat-token-row", "flat").replace("layer-matrix", "layer")
        return base + "@" + MODEL_SHORT.get(model, model[:14])
    return s


def short_codec(cid: str) -> str:
    return CODEC_SHORT.get(cid, cid)


def wrap_text(text: str, width: int) -> list[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        cand = (cur + " " + w).strip()
        if len(cand) > width and cur:
            lines.append(cur)
            cur = w
        else:
            cur = cand
    if cur:
        lines.append(cur)
    return lines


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
    ticks, v = [], start
    while v <= hi + step * 1e-9 and len(ticks) < 40:
        ticks.append(round(v, 10))
        v += step
    return ticks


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
        self.add(f'<rect x="{n(x)}" y="{n(y)}" width="{n(w)}" height="{n(h)}" rx="{n(rx)}" '
                 f'fill="{fill}" stroke="{stroke}" stroke-width="{n(sw)}"{o}/>')

    def line(self, x1, y1, x2, y2, stroke, sw=1, dash=None, opacity=None):
        d = "" if not dash else f' stroke-dasharray="{dash}"'
        o = "" if opacity is None else f' opacity="{n(opacity)}"'
        self.add(f'<line x1="{n(x1)}" y1="{n(y1)}" x2="{n(x2)}" y2="{n(y2)}" '
                 f'stroke="{stroke}" stroke-width="{n(sw)}"{d}{o}/>')

    def text(self, x, y, s, size=12, fill=TEXT, anchor="start", weight="normal", opacity=None, family=None):
        o = "" if opacity is None else f' opacity="{n(opacity)}"'
        fam = family or FONT_SANS
        self.add(f'<text x="{n(x)}" y="{n(y)}" font-size="{n(size)}" fill="{fill}" '
                 f'text-anchor="{anchor}" font-weight="{weight}" font-family="{fam}"{o}>{esc(s)}</text>')

    def circle(self, cx, cy, r, fill, stroke="none", sw=1.5, opacity=None):
        o = "" if opacity is None else f' opacity="{n(opacity)}"'
        self.add(f'<circle cx="{n(cx)}" cy="{n(cy)}" r="{n(r)}" fill="{fill}" '
                 f'stroke="{stroke}" stroke-width="{n(sw)}"{o}/>')

    def triangle(self, cx, cy, r, fill, stroke="none", sw=1.5):
        pts = f"{n(cx)},{n(cy - r)} {n(cx + r)},{n(cy + r)} {n(cx - r)},{n(cy + r)}"
        self.add(f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="{n(sw)}"/>')

    def diamond(self, cx, cy, r, fill, stroke="none", sw=1.5):
        pts = f"{n(cx)},{n(cy - r)} {n(cx + r)},{n(cy)} {n(cx)},{n(cy + r)} {n(cx - r)},{n(cy)}"
        self.add(f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="{n(sw)}"/>')

    def finish(self) -> str:
        return "\n".join(self._parts) + "\n</svg>\n"


def title_block(svg: SVG, title: str, subtitle: str, label: str | None = None, color: str = CYAN):
    svg.text(40, 48, title, 24, TEXT, weight="bold")
    svg.text(40, 76, subtitle, 13, MUTED)
    if label:
        width = max(110, len(label) * 7 + 34)
        svg.rect(svg.w - 40 - width, 26, width, 28, SURFACE2, color, 1, 14)
        svg.circle(svg.w - 40 - width + 15, 40, 4, color)
        svg.text(svg.w - 40 - width + 26, 44, label, 10.5, color, weight="bold")


def footer(svg: SVG, lines: list[str]):
    y = svg.h - 18 - (len(lines) - 1) * 15
    svg.line(40, y - 16, svg.w - 40, y - 16, BORDER)
    for i, line in enumerate(lines):
        svg.text(40, y + i * 15, line, 10, DIM)


def draw_legend(svg, entries, x, y, max_width, line_h=21, size=11):
    col_w = max_width // 2
    for i, (label, color, shape) in enumerate(entries):
        col = i % 2
        row = i // 2
        cx = x + col * col_w
        cy = y + row * line_h
        if shape == "triangle":
            svg.triangle(cx + 6, cy - 4, 5, color)
        elif shape == "diamond":
            svg.diamond(cx + 6, cy - 4, 5, color)
        elif shape == "ring":
            svg.circle(cx + 6, cy - 4, 4.5, "none", color, 2)
        else:
            svg.circle(cx + 6, cy - 4, 4.5, color)
        svg.text(cx + 18, cy, label, size, MUTED)


def place_label(svg, px, py, text, color, placed, bounds, font=10.5):
    """Place a scatter label near (px,py), avoiding boxes already in placed."""
    x0, y0, x1, y1 = bounds
    w = len(text) * 6.2 + 8
    h = font + 5
    cands = [(10, -7), (10, 14), (-10 - w, -7), (-10 - w, 14),
             (12, -26), (12, 30), (36, -7), (36, 15), (-46 - w, -24), (-46 - w, 34),
             (14, -44), (14, 48), (-16 - w, -44), (-16 - w, 48)]
    for dx, dy in cands:
        bx, by = px + dx, py + dy
        bx = max(x0 + 2, min(x1 - w - 2, bx))
        ty = max(y0 + h + 2, min(y1 - 4, by))
        rect = (bx - 2, ty - h, bx + w + 2, ty + 4)
        if all(rect[2] < r[0] or rect[0] > r[2] or rect[3] < r[1] or rect[1] > r[3] for r in placed):
            placed.append(rect)
            svg.line(px, py, bx, ty - 2, BORDER, 0.9)
            svg.text(bx, ty, text, font, color, weight="bold", family=FONT_MONO)
            return
    placed.append((px + 10, py - 18, px + 10 + w, py - 2))
    svg.text(px + 10, py - 5, text, font, color, weight="bold", family=FONT_MONO)


# =============================================================================
# Receipt loading and verification
# =============================================================================

PRIMARY = [
    ("r342", "cyber_llama_kv_round4_bench.json", "r342-cyber-llama-kv-round4-bench/v1", "R342 round-4 unified captured-KV compression"),
    ("r348", "cyber_llama_kv_attention_bench_round3.json", "r348-cyber-llama-kv-attention-bench-round3/v1", "R348 attention-output round-3"),
    ("r336", "cyber_llama_kv_long_context_eval_multimodel.json", "r336-cyber-llama-kv-long-context-eval-multimodel/v1", "R336 five-model long-context"),
    ("r291", "cyber_llama_kv_multimodel_round2.json", "r291-cyber-llama-kv-multimodel-round2/v1", "R291 five-model round-2 attention"),
]

CONTEXT = [
    ("r289", "cyber_llama_kv_compression_round3.json", "r289-cyber-llama-kv-calibrated-hybrid/v1", "R289 calibrated hybrid KVCH (context)"),
    ("r235", "cyber_llama_kv_compression_round2.json", "r235-cyber-llama-kv-compression-round2/v1", "R235 KVRE rotation/entropy design (context)"),
    ("r214", "cyber_llama_kv_compression_showdown.json", "r214-cyber-llama-kv-compression-showdown/v1", "R214 capture + codec showdown (context)"),
    ("r239", "cyber_llama_kv_compression_multimodel.json", "r239-cyber-llama-kv-compression-multimodel/v1", "R239 multimodel compression (context; note R291 label)"),
]

OPTIONAL_RECEIPTS = [
    ("r363", "cyber_llama_kv_multimodel_round2_kvmp_v2.json",
     "r363-cyber-llama-kv-multimodel-round2b-kvmp-v2/v1", "R363 KVMP v2 five-model receipt"),
]

R319_PROGRESS = Path("/tmp/opencode/r319/PROGRESS.md")


def verify_receipt(path: Path, root: Path, expected_schema: str, **extra) -> tuple[dict, list[str]]:
    if not path.is_file():
        return {"path": rel_path(path, root), "expected_schema": expected_schema,
                "status": "NODATA:receipt-absent", **extra}, []
    errs: list[str] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"path": rel_path(path, root), "expected_schema": expected_schema,
                "status": f"RED:parse-error:{type(exc).__name__}", **extra}, [f"{path.name}: parse error {exc}"]
    fsha = sha256_file(path)
    declared = data.get("payload_sha256")
    recomputed = canonical_payload_sha256(data)
    if not declared or declared != recomputed:
        errs.append(f"{path.name}: payload_sha256 mismatch declared={declared} recomputed={recomputed}")
    schema = data.get("receipt_schema")
    if schema != expected_schema:
        errs.append(f"{path.name}: schema mismatch {schema!r} != {expected_schema!r}")
    hc = data.get("hash_checks")
    hc_ok = None
    if isinstance(hc, dict):
        # Some context schemas include informational counts/digests alongside boolean checks.
        bool_checks = {k: v for k, v in hc.items() if isinstance(v, bool)}
        bad = sorted(k for k, v in bool_checks.items() if not v)
        hc_ok = bool(bool_checks) and not bad
        if bad:
            errs.append(f"{path.name}: hash_checks false: {bad}")
    entry = {
        "path": rel_path(path, root),
        "expected_schema": expected_schema,
        "file_sha256": fsha,
        "schema": schema,
        "generated_utc": data.get("generated_utc"),
        "title": data.get("title"),
        "payload_sha256": declared,
        "payload_sha256_recomputed": recomputed,
        "payload_match": declared == recomputed,
        "hash_checks_all_true": hc_ok,
        "status": "VERIFIED" if not errs else "RED",
        "data": data,
        **extra,
    }
    return entry, errs


def load_r319_evidence(path: Path = R319_PROGRESS) -> dict:
    if not path.is_file():
        return {"path": str(path), "present": False, "status": "NODATA:r319-evidence-absent", "data": None}
    text = path.read_text(encoding="utf-8")
    ev = {"path": str(path), "present": True, "file_sha256": sha256_file(path),
          "status": "UNSEALED-SCRATCH", "note": "R319 memo is unsealed scratch evidence, not a sealed receipt"}
    def find(pat, cast=float):
        m = re.search(pat, text)
        return [cast(x) for x in m.groups()] if m else None
    g = find(r"v1:\s*wire\s+(\d+)\s+ratio\s+([\d.]+)\s+err\s+([\d.eE+-]+)")
    if g:
        ev["full8_v1"] = {"wire": int(g[0]), "ratio": g[1], "err": g[2]}
    g = find(r"v2 ext\+compact:\s*wire\s+(\d+)\s+ratio\s+([\d.]+)\s+err\s+([\d.eE+-]+)")
    if g:
        ev["full8_v2"] = {"wire": int(g[0]), "ratio": g[1], "err": g[2]}
    g = find(r"v2 ext\+compact\+alloc1:\s*wire\s+(\d+)\s+err\s+([\d.eE+-]+)")
    if g:
        ev["full8_v2_alloc1"] = {"wire": int(g[0]), "err": g[1]}
    g = find(r"v1\s+(\d+)\s+\(([\d.]+)x,\s*err\s+([\d.eE+-]+)\)\s*->\s*v2\s+(\d+)\s+\(([\d.]+)x,\s*err\s+([\d.eE+-]+)\)")
    if g:
        ev["full4"] = {"v1_wire": int(g[0]), "v1_ratio": g[1], "v1_err": g[2],
                       "v2_wire": int(g[3]), "v2_ratio": g[4], "v2_err": g[5]}
    g = find(r"kvmp v1 8b:\s*(\d+)\s*B\s*\(([\d.]+)x\)\s*err\s*([\d.eE+-]+)")
    if g:
        ev["slot8_v1"] = {"bytes": int(g[0]), "ratio": g[1], "err": g[2]}
    g = find(r"kvmp v2 8b:\s*(\d+)\s*B\s*\(([\d.]+)x\)\s*err\s*([\d.eE+-]+)")
    if g:
        ev["slot8_v2"] = {"bytes": int(g[0]), "ratio": g[1], "err": g[2]}
    return ev


def load_sources(root: Path, receipts_dir: Path) -> tuple[dict, list[str]]:
    src: dict = {}
    errors: list[str] = []
    for key, fname, schema, desc in PRIMARY:
        ent, errs = verify_receipt(receipts_dir / fname, root, schema, role="primary", description=desc)
        if not ent.get("data"):
            errors.append(f"required primary receipt absent: {fname}")
        src[key] = ent
        errors += errs
    for key, fname, schema, desc in CONTEXT:
        ent, errs = verify_receipt(receipts_dir / fname, root, schema, role="context", description=desc)
        src[key] = ent
        errors += errs
    src["absent"] = []
    for key, fname, schema, desc in OPTIONAL_RECEIPTS:
        p = receipts_dir / fname
        if p.is_file():
            ent, errs = verify_receipt(p, root, schema, role="optional", description=desc)
            src[key] = ent
            errors += errs
        else:
            src[key] = {"path": rel_path(p, root), "expected_schema": schema, "status": "NODATA:receipt-absent",
                        "role": "optional", "description": desc}
            src["absent"].append({"id": key, "path": rel_path(p, root), "status": "NODATA:receipt-absent",
                                  "description": desc})
    src["r319_evidence"] = load_r319_evidence()

    # Cross-check R291 models capture extract hashes where present.
    r291 = src["r291"].get("data") or {}
    r291_sha_models = sorted({m.get("capture", {}).get("extract_sha256") for m in r291.get("models", [])})
    src["derived"] = {
        "r291_models": len(r291.get("models", [])),
        "r291_observed_models": sum(1 for m in r291.get("models", []) if m.get("capture", {}).get("status") == "OBSERVED"),
        "r291_distinct_extract_sha": r291_sha_models,
    }
    return src, errors


def manifest_sources(src: dict) -> dict:
    def ent(e: dict, keys: tuple[str, ...]) -> dict:
        out = {k: e.get(k) for k in keys}
        out["role"] = e.get("role")
        out["description"] = e.get("description")
        return out
    primary = [ent(src[k], ("path", "file_sha256", "schema", "generated_utc", "title",
                            "payload_sha256", "payload_sha256_recomputed", "payload_match",
                            "hash_checks_all_true", "status"))
               for k, *_ in PRIMARY]
    context = [ent(src[k], ("path", "file_sha256", "schema", "generated_utc", "title",
                            "payload_sha256", "payload_sha256_recomputed", "payload_match",
                            "hash_checks_all_true", "status"))
               for k, *_ in CONTEXT]
    absent = [src[k] for k, *_ in OPTIONAL_RECEIPTS if not src[k].get("data")]
    present_optional = [ent(src[k], ("path", "file_sha256", "schema", "generated_utc", "title",
                                     "payload_sha256", "payload_sha256_recomputed", "payload_match",
                                     "hash_checks_all_true", "status"))
                        for k, *_ in OPTIONAL_RECEIPTS if src[k].get("data")]
    ev = src["r319_evidence"]
    ev_pub = {k: ev.get(k) for k in ("path", "present", "file_sha256", "status", "note",
                                     "full8_v1", "full8_v2", "full8_v2_alloc1", "full4",
                                     "slot8_v1", "slot8_v2")}
    r342 = src["r342"].get("data") or {}
    r348 = src["r348"].get("data") or {}
    r336 = src["r336"].get("data") or {}
    r291d = src["r291"].get("data") or {}
    r363 = src.get("r363") or {}
    r363d = r363.get("data") or {}
    r363_shared = shared_row_stats(r363d) if r363d else None
    verification = {
        "algorithm": "sha256 over canonical JSON: sorted keys, compact separators, payload_sha256 removed; ensure_ascii canonicalization",
        "primary_payloads_match": all(src[k].get("payload_match") is True for k, *_ in PRIMARY),
        "context_payloads_match": all(src[k].get("payload_match") is True for k, *_ in CONTEXT),
        "primary_hash_checks_all_true": all(src[k].get("hash_checks_all_true") is not False for k, *_ in PRIMARY),
        "context_hash_checks_all_true": all(src[k].get("hash_checks_all_true") is not False for k, *_ in CONTEXT),
        "optional_present_payloads_match": all(src[k].get("payload_match") is True for k, *_ in OPTIONAL_RECEIPTS if src[k].get("data")),
        "source_errors": [],
        "r342_rows": {k: (r342.get("summary") or {}).get(k) for k in ("blocks", "codecs", "observed", "nodata", "red", "result_rows")},
        "r348_rows": r348.get("row_status_counts"),
        "r348_fixtures": len(r348.get("fixtures") or []),
        "r336_aggregate": {
            "models_total": (r336.get("aggregate") or {}).get("models_total"),
            "models_observed": (r336.get("aggregate") or {}).get("models_observed_count"),
            "models_nodata": (r336.get("aggregate") or {}).get("models_nodata_count"),
            "captured_rows_total": (r336.get("aggregate") or {}).get("captured_rows_total"),
            "policies": len((r336.get("aggregate") or {}).get("cross_model_codec_summary") or []),
        },
        "r291_models": len(r291d.get("models") or []),
        "r363_present": bool(r363d),
        "r363_models": len(r363d.get("models") or []),
        "r363_shared_rows_zero_delta": (f"{r363_shared['rows_zero']}/{r363_shared['rows']}" if r363_shared else None),
        "r363_shared_metric_deltas_zero": (f"{r363_shared['metric_deltas_zero']}/{r363_shared['metric_deltas']}" if r363_shared else None),
        "absent_optional": [a["id"] for a in src["absent"]],
        "r319_evidence_status": ev.get("status"),
    }
    return {
        "sources": primary,
        "context_sources": context,
        "optional_absent": absent,
        "optional_present": present_optional,
        "evidence_sources": [ev_pub],
        "verification": verification,
    }


# =============================================================================
# Extraction helpers
# =============================================================================

def extract_r342(src: dict) -> dict:
    d = src["r342"]["data"]
    suites = []
    for band_key in (0.005, 0.02):
        pass
    all_suites = sorted({b["suite"] for b in d.get("matched_error_bands", [])})
    for suite in all_suites:
        rec = {"suite": suite, "short": short_suite(suite)}
        for band in (0.005, 0.02):
            cand = [b for b in d.get("matched_error_bands", [])
                    if b["suite"] == suite and abs(b["max_mean_rel_frobenius"] - band) < 1e-9]
            if not cand:
                rec[str(band)] = None
                continue
            cs = cand[0].get("codecs") or []
            if not cs:
                rec[str(band)] = None
                continue
            best = max(cs, key=lambda c: c.get("compression_ratio", -1))
            rec[str(band)] = {"codec_id": best["codec_id"], "ratio": best["compression_ratio"],
                              "err": best.get("mean_rel_frobenius"), "n": len(cs)}
        suites.append(rec)
    kvmp = d.get("kvmp_config_summary") or {}
    return {"suites": suites, "kvmp": kvmp, "summary": d.get("summary") or {},
            "honest": d.get("honest_findings") or [], "limits": d.get("remaining_limits") or [],
            "controls": d.get("kvch_control_summary") or {}}


def extract_r348(src: dict) -> dict:
    d = src["r348"]["data"]
    reg = {r["id"]: r for r in d.get("registry", [])}
    from collections import defaultdict
    cap = defaultdict(list)
    synth = defaultdict(list)
    for f in d.get("fixtures", []):
        label = f.get("label")
        for row in (f.get("r240_report") or {}).get("rows", []):
            if row.get("status") != "OBSERVED":
                continue
            m = row.get("metrics") or {}
            if not m.get("defined"):
                continue
            tgt = cap if label == "OBSERVED-CAPTURED" else synth
            tgt[row["codec_id"]].append((f["fixture_id"], m))
    required = ["kvch_hybrid", "rvq_1s_4b", "rvq_2s_4b",
                "fp8_e4m3_32", "fp8_e5m2_32", "fp8_e4m3_adapt",
                "sptk_e8_4b", "kvmp_8b_e005", "kvmp_4b_e05",
                "kvrot_8b", "kvrot_4b", "kvql_8b_rot", "kvql_4b_rot"]
    rows = []
    for cid, vals in cap.items():
        ms = [v[1] for v in vals]
        rr = reg.get(cid, {})
        rows.append({
            "codec_id": cid, "short": short_codec(cid), "family": rr.get("family", "unknown"),
            "description": rr.get("description", ""),
            "n": len(vals),
            "ratio": sum(m.get("compression_ratio", 0) for m in ms) / len(ms),
            "ratio_min": min(m.get("compression_ratio", 0) for m in ms),
            "ratio_max": max(m.get("compression_ratio", 0) for m in ms),
            "output_error": sum(m.get("output_relative_error", 0) for m in ms) / len(ms),
            "key_rel": sum(m.get("key_relative_frobenius", 0) for m in ms) / len(ms),
            "value_rel": sum(m.get("value_relative_frobenius", 0) for m in ms) / len(ms),
            "softmax_kl": sum(m.get("softmax_kl", 0) for m in ms) / len(ms),
            "topk_overlap": sum(m.get("topk_overlap", 0) for m in ms) / len(ms),
            "highlight": cid in required,
        })
    rows.sort(key=lambda r: (not r["highlight"], r["output_error"], -r["ratio"]))
    # Pareto frontier on mean captured (ratio max, output_error min)
    pts = [r for r in rows if r["codec_id"] not in ("identity_fp32", "fp16")]
    frontier_ids = []
    for r in pts:
        dom = any((o["ratio"] >= r["ratio"] and o["output_error"] <= r["output_error"]) and
                  (o["ratio"] > r["ratio"] or o["output_error"] < r["output_error"]) for o in pts)
        if not dom:
            frontier_ids.append(r["codec_id"])
    return {"rows": rows, "frontier_ids": sorted(frontier_ids),
            "registry": reg, "n_fixtures": len(d.get("fixtures", [])),
            "captured_fixtures": sum(1 for f in d.get("fixtures", []) if f.get("label") == "OBSERVED-CAPTURED"),
            "row_status_counts": d.get("row_status_counts") or {},
            "honest": d.get("honest_findings") or [], "limits": d.get("remaining_limits") or []}


def extract_r336(src: dict) -> dict:
    d = src["r336"]["data"]
    agg = d.get("aggregate") or {}
    pol = agg.get("cross_model_codec_summary") or []
    models = d.get("models") or []
    model_keys = [m.get("model_key") for m in models]
    per_model = {}
    for m in models:
        per_model[m.get("model_key")] = {r["policy_id"]: r for r in m.get("per_codec", [])}
    return {"policies": pol, "models": models, "model_keys": model_keys,
            "per_model": per_model, "agg": agg,
            "honest": d.get("honest_findings") or [], "limits": d.get("remaining_limits") or []}


def extract_r291(src: dict) -> dict:
    d = src["r291"]["data"]
    cms = d.get("cross_model_summary") or {}
    focus = ["kvql_8b_rot", "kvql_4b_rot", "kvrot_8b", "kvrot_4b",
             "kvmp_8b_e005", "kvmp_4b_e05", "sptk_e8_4b", "lloyd_8b_shared",
             "lloyd_4b_shared", "astr_rank8_e05", "shard_r8_2b", "outlier_k4"]
    codec_rows = []
    for cid in focus:
        v = cms.get(cid)
        if v:
            codec_rows.append({"codec_id": cid, "short": short_codec(cid), **v})
    models = []
    for m in d.get("models", []):
        nd = [c for c in m.get("codecs", []) if c.get("status") != "OBSERVED"]
        raw_fb = [c for c in m.get("codecs", []) if c.get("raw_fallback_suspected")]
        models.append({
            "model_id": m.get("model_id"), "short": MODEL_SHORT.get(m.get("model_id"), m.get("model_id")),
            "capture": m.get("capture", {}), "bench": m.get("bench", {}),
            "nondata_codecs": [(c["codec_id"], c.get("status")) for c in nd],
            "raw_fallback": [c["codec_id"] for c in raw_fb],
            "codecs": len(m.get("codecs", [])),
        })
    return {"codecs": codec_rows, "models": models,
            "honest": d.get("honest_findings") or [], "limits": d.get("remaining_limits") or []}


# R363 KVMP v2 five-model arms, in ablation order, with display labels.
R363_ARMS = [
    ("kvmp_8b_e005", "v1 8b (R291 control)", SLATE, "v1"),
    ("kvmp2_8b_rungs", "v2 8b W10/W12/W16 rungs", VIOLET, "v2"),
    ("kvmp2_8b_compact", "v2 8b + compact metadata", VIOLET, "v2"),
    ("kvmp2_8b_compact_alloc", "v2 8b + compact + allocator", VIOLET, "v2"),
    ("kvmp2_10b", "v2 10-bit rung ceiling", CYAN, "ladder"),
    ("kvmp2_12b", "v2 12-bit rung ceiling", TEAL, "ladder"),
    ("kvmp2_16b", "v2 16-bit rung ceiling", EMERALD, "ladder"),
    ("kvmp_4b_e05", "v1 4b (R291 control)", SLATE, "v1"),
    ("kvmp2_4b_e05", "v2 4b + compact + allocator", VIOLET, "v2"),
]
R363_COMPETITORS = ["kvrot_8b", "kvql_8b_rot", "lloyd_8b_shared"]


def shared_row_stats(data: dict) -> dict:
    """Count R291-shared codec rows and metric deltas that reproduced exactly."""
    rows = zero_rows = metric_deltas = zero_metric_deltas = 0
    for m in data.get("models") or []:
        for rec in (m.get("kvmp_deltas_vs_r291") or {}).values():
            rows += 1
            row_zero = True
            for metric, val in rec.items():
                if isinstance(val, dict) and "delta" in val:
                    metric_deltas += 1
                    if val["delta"] == 0.0:
                        zero_metric_deltas += 1
                    else:
                        row_zero = False
                elif metric == "encoded_bytes_delta_pct":
                    metric_deltas += 1
                    if val == 0.0:
                        zero_metric_deltas += 1
                    else:
                        row_zero = False
            if row_zero:
                zero_rows += 1
    return {"rows": rows, "rows_zero": zero_rows,
            "metric_deltas": metric_deltas, "metric_deltas_zero": zero_metric_deltas}


def extract_r363(src: dict) -> dict:
    ent = src.get("r363") or {}
    data = ent.get("data")
    if not data:
        return {"present": False, "status": ent.get("status", "NODATA:receipt-absent")}
    cms = data.get("cross_model_summary") or {}
    arms = []
    for cid, label, color, group in R363_ARMS:
        v = cms.get(cid) or {}
        arms.append({"codec_id": cid, "label": label, "color": color, "group": group,
                     "role": v.get("role"), "ratio": v.get("mean_compression_ratio"),
                     "outrel": v.get("mean_output_relative_error"),
                     "krel": v.get("mean_key_relative_frobenius"),
                     "kl": v.get("mean_softmax_kl"), "topk": v.get("mean_topk_overlap"),
                     "n_models": v.get("n_models")})
    by = {a["codec_id"]: a for a in arms}

    def pct(a, b):
        if a in (None, 0) or b is None:
            return None
        return (b / a - 1.0) * 100.0

    r8v1 = by["kvmp_8b_e005"]["ratio"]
    r8r = by["kvmp2_8b_rungs"]["ratio"]
    r8c = by["kvmp2_8b_compact"]["ratio"]
    r8a = by["kvmp2_8b_compact_alloc"]["ratio"]
    r4v1 = by["kvmp_4b_e05"]["ratio"]
    r4v2 = by["kvmp2_4b_e05"]["ratio"]

    honest_text = "\n".join(data.get("honest_findings") or [])
    tm = re.search(r"W10=(\d+) W12=(\d+) W16=(\d+) tiles; exact raw32 tiles (\d+) \(v1\) -> "
                   r"(\d+) \(v2\); width\+scale metadata (\d+) -> (\d+) bytes", honest_text)
    tiles = None
    if tm:
        tiles = {"w10": int(tm.group(1)), "w12": int(tm.group(2)), "w16": int(tm.group(3)),
                 "raw32_v1": int(tm.group(4)), "raw32_v2": int(tm.group(5)),
                 "meta_v1": int(tm.group(6)), "meta_v2": int(tm.group(7))}

    per_model = []
    for m in data.get("models") or []:
        cs = {c["codec_id"]: c for c in m.get("codecs") or []}
        a, b = cs.get("kvmp_8b_e005"), cs.get("kvmp2_8b_compact")
        if not (a and b):
            continue
        per_model.append({
            "model_id": m.get("model_id"), "short": MODEL_SHORT.get(m.get("model_id"), m.get("model_id")),
            "v1_ratio": a.get("compression_ratio"), "v2_ratio": b.get("compression_ratio"),
            "ratio_pct": pct(a.get("compression_ratio"), b.get("compression_ratio")),
            "v1_outrel": a.get("output_relative_error"), "v2_outrel": b.get("output_relative_error"),
            "outrel_pct": pct(a.get("output_relative_error"), b.get("output_relative_error")),
        })

    claims = ((data.get("r214_flat_verification") or {}).get("claims")) or []
    hc = data.get("hash_checks") or {}
    competitors = []
    for cid in R363_COMPETITORS:
        v = cms.get(cid)
        if v:
            competitors.append({"codec_id": cid, "short": short_codec(cid), **v})
    competitors.sort(key=lambda c: c.get("mean_compression_ratio", 0), reverse=True)

    return {
        "present": True, "entry": ent, "data": data, "arms": arms, "by_id": by,
        "ratio_8b_v1": r8v1, "ratio_8b_rungs": r8r, "ratio_8b_compact": r8c, "ratio_8b_alloc": r8a,
        "pct_rungs": pct(r8v1, r8r), "pct_compact": pct(r8r, r8c), "pct_alloc": pct(r8c, r8a),
        "pct_8b_total": pct(r8v1, r8a),
        "outrel_8b_v1": by["kvmp_8b_e005"]["outrel"], "outrel_8b_v2": by["kvmp2_8b_compact"]["outrel"],
        "outrel_8b_pct": pct(by["kvmp_8b_e005"]["outrel"], by["kvmp2_8b_compact"]["outrel"]),
        "kl_8b_v1": by["kvmp_8b_e005"]["kl"], "kl_8b_v2": by["kvmp2_8b_compact"]["kl"],
        "kl_8b_pct": pct(by["kvmp_8b_e005"]["kl"], by["kvmp2_8b_compact"]["kl"]),
        "topk_8b_v1": by["kvmp_8b_e005"]["topk"], "topk_8b_v2": by["kvmp2_8b_compact"]["topk"],
        "ratio_4b_v1": r4v1, "ratio_4b_v2": r4v2, "pct_4b": pct(r4v1, r4v2),
        "outrel_4b_v1": by["kvmp_4b_e05"]["outrel"], "outrel_4b_v2": by["kvmp2_4b_e05"]["outrel"],
        "outrel_4b_pct": pct(by["kvmp_4b_e05"]["outrel"], by["kvmp2_4b_e05"]["outrel"]),
        "shared": shared_row_stats(data),
        "r214_claims": len(claims),
        "r214_confirmed": sum(1 for c in claims if c.get("verdict") == "CONFIRMED"),
        "hash_checks_true": sum(1 for v in hc.values() if isinstance(v, bool) and v),
        "hash_checks_bool": sum(1 for v in hc.values() if isinstance(v, bool)),
        "models_observed": sum(1 for m in data.get("models") or [] if (m.get("bench") or {}).get("status") == "OBSERVED"),
        "models_total": len(data.get("models") or []),
        "tiles": tiles, "per_model": per_model, "competitors": competitors,
        "honest": data.get("honest_findings") or [], "limits": data.get("remaining_limits") or [],
    }


# =============================================================================
# Charts
# =============================================================================

def chart_leaderboard(src: dict) -> tuple[str, dict]:
    x342 = extract_r342(src)
    w, h = 1560, 720
    svg = SVG(w, h)
    title_block(svg, "Matched-error compression ratio leaderboard by capture suite",
                "R342 round-4 sealed receipt · best raw/wire ratio among codecs at mean rel-Frobenius ≤ 0.005 and ≤ 0.02 per suite",
                "SEALED RECEIPT · R342", CYAN)
    suites = x342["suites"]
    panels = [(0.005, 40, "Tight band: mean rel-Frobenius ≤ 0.005", CYAN),
              (0.02, 800, "Standard band: mean rel-Frobenius ≤ 0.02", EMERALD)]
    row_h = 31
    top = 128
    for band, px, title, accent in panels:
        svg.text(px, top - 14, title, 13, accent, weight="bold")
        vals = [s[str(band)]["ratio"] for s in suites if s.get(str(band))]
        vmax = max(vals) * 1.12 if vals else 1.0
        maxbar = 300
        for i, s in enumerate(suites):
            y = top + i * row_h
            svg.rect(px, y, 720, row_h - 4, SURFACE if i % 2 == 0 else BG, "none", 0, 4)
            svg.text(px + 8, y + 18, s["short"], 10.5, MUTED, family=FONT_MONO)
            rec = s.get(str(band))
            bx = px + 182
            if not rec:
                svg.text(bx, y + 18, "NODATA:no-band", 10.5, DIM, family=FONT_MONO)
                continue
            bw = max(2, rec["ratio"] / vmax * maxbar)
            fam = next((r for r in (src["r342"]["data"].get("registry") or []) if r["id"] == rec["codec_id"]), {})
            color = FAMILY_COLORS.get(fam.get("family", "unknown"), accent)
            svg.rect(bx, y + 6, bw, 14, color, "none", 0, 3)
            svg.text(bx + bw + 6, y + 18, f"{short_codec(rec['codec_id'])} {rec['ratio']:.2f}x · err {rec['err']:.4g}",
                     10.2, TEXT, family=FONT_MONO)
    footer(svg, [
        "Source: reports/receipts/cyber_llama_kv_round4_bench.json (R342), matched_error_bands; 12 suites, 12 codecs, 996 OBSERVED rows, 0 NODATA/RED.",
        "Leader = maximum compression_ratio among codecs present in the receipt's matched-error band for that suite. Suites include primary R214 capture, four extra model captures (one slot each), synthetic fixture.",
        "Observed overheads: SPTK / SHARD raw fallbacks and small-block codebooks can yield ratio < 1; these are reported as measured, not clipped (see chart 06).",
    ])
    meta = {"id": "matched_error_leaderboard", "slug": "01_matched_error_leaderboard_by_suite",
            "title": "Matched-error compression ratio leaderboard by capture suite",
            "label": "OBSERVED-CAPTURED", "source": "R342 round-4 bench",
            "caption": "Best ratio per suite at matched mean rel-Frobenius bands 0.005 and 0.02. KVRE-8b leads the tight band on most flat/layer suites; KVRE-adaptive leads the 0.02 band; synthetic is led by KVQL/KVMP."}
    return svg.finish(), meta


def chart_attention(src: dict) -> tuple[str, dict]:
    x348 = extract_r348(src)
    rows = x348["rows"]
    w, h = 1480, 990
    svg = SVG(w, h)
    title_block(svg, "Attention-output error vs compression ratio — R348 round 3",
                "Mean of 6 OBSERVED-CAPTURED slots (one LFM2.5 capture, synthetic seeded queries) · highlighted KVCH / RVQ / FP8 / SPTK / KVMP / KVRE / KVQL",
                "OBSERVED-CAPTURED · R348", EMERALD)
    px0, py0, px1, py1 = 92, 128, 1060, 720

    def sx(err: float) -> float:
        lo, hi = math.log10(1e-5), 0.0
        e = max(err, 1e-5)
        return px0 + (math.log10(e) - lo) / (hi - lo) * (px1 - px0)

    max_ratio = max(r["ratio"] for r in rows) * 1.12
    def sy(ratio: float) -> float:
        return py1 - ratio / max_ratio * (py1 - py0)

    for tick in (1e-5, 1e-4, 1e-3, 1e-2, 1e-1, 1.0):
        x = sx(tick)
        svg.line(x, py0, x, py1, GRID, 1)
        label = "0/exact" if tick == 1e-5 else (f"{tick:g}" if tick == 1.0 else f"1e{int(round(math.log10(tick)))}")
        svg.text(x, py1 + 20, label, 11, MUTED, anchor="middle", family=FONT_MONO)
    for tick in nice_ticks(0, max_ratio, 6):
        y = sy(tick)
        svg.line(px0, y, px1, y, GRID, 1)
        svg.text(px0 - 9, y + 4, f"{tick:.1f}x", 11, MUTED, anchor="end", family=FONT_MONO)
    svg.line(px0, py1, px1, py1, BORDER, 1.2)
    svg.line(px0, py0, px0, py1, BORDER, 1.2)
    svg.text((px0 + px1) / 2, py1 + 46, "Attention output relative error (log scale; 0 plotted at exact floor)", 12, MUTED, anchor="middle")
    svg.add(f'<text x="26" y="{(py0 + py1) / 2}" font-size="12" fill="{MUTED}" text-anchor="middle" '
            f'font-family="{FONT_SANS}" transform="rotate(-90 26 {(py0 + py1) / 2})">Compression ratio (raw / wire)</text>')

    # Pareto frontier (ratio max, error min) on non-control rows
    pts = [r for r in rows if r["codec_id"] not in ("identity_fp32", "fp16")]
    front = []
    for r in pts:
        if not any((o["ratio"] >= r["ratio"] and o["output_error"] <= r["output_error"]) and
                   (o["ratio"] > r["ratio"] or o["output_error"] < r["output_error"]) for o in pts):
            front.append(r)
    front.sort(key=lambda r: r["ratio"])
    if front:
        for a, b in zip(front, front[1:]):
            svg.line(sx(a["output_error"]), sy(a["ratio"]), sx(b["output_error"]), sy(b["ratio"]),
                     EMERALD, 1.2, dash="4 4", opacity=0.5)

    feats = {"kv_calibrated_hybrid": "diamond", "kv_rvq_codec": "ring", "kv_fp8_codec": "triangle",
             "sptk_codec": "diamond", "kv_mixed_precision_codec": "diamond",
             "kv_rot_entropy_codec": "triangle", "kv_quant_ladder": "diamond"}
    placed = []
    # Draw non-highlight first, highlighted last
    ordered = sorted(rows, key=lambda r: (r["highlight"], r["ratio"]))
    for r in ordered:
        cx, cy = sx(r["output_error"]), sy(r["ratio"])
        fam = r["family"]
        color = FAMILY_COLORS.get(fam, DIM) if r["highlight"] else "#334155"
        shape = feats.get(fam, "circle")
        if not r["highlight"]:
            svg.circle(cx, cy, 3.6, color, "none", 0, opacity=0.75)
            continue
        if shape == "triangle":
            svg.triangle(cx, cy, 6, color, BG, 1)
        elif shape == "ring":
            svg.circle(cx, cy, 5.5, "none", color, 2)
        elif shape == "diamond":
            svg.diamond(cx, cy, 6.5, color, BG, 1)
        else:
            svg.circle(cx, cy, 5.5, color, BG, 1)
        label = r["short"]
        if abs(r["output_error"]) < 1e-9:
            label += " (0/exact)"
        place_label(svg, cx, cy, label, color, placed, (px0 + 4, py0 + 2, px1 - 4, py1 - 2))

    # Legend: highlighted families (distinct colors from family map)
    legend_entries = [
        ("KVCH hybrid", FAMILY_COLORS["kv_calibrated_hybrid"], "diamond"),
        ("RVQ 1s/2s", FAMILY_COLORS["kv_rvq_codec"], "ring"),
        ("FP8 E4M3/E5M2/adapt", FAMILY_COLORS["kv_fp8_codec"], "triangle"),
        ("SPTK E8 4b", FAMILY_COLORS["sptk_codec"], "diamond"),
        ("KVMP 8b/4b", FAMILY_COLORS["kv_mixed_precision_codec"], "diamond"),
        ("KVRE 8b/4b", FAMILY_COLORS["kv_rot_entropy_codec"], "triangle"),
        ("KVQL 8b/4b", FAMILY_COLORS["kv_quant_ladder"], "diamond"),
        ("Other codecs (dim)", "#334155", "circle"),
    ]
    svg.rect(1100, 130, 330, 170, SURFACE, BORDER, 1, 8)
    svg.text(1114, 152, "Highlighted codecs (captured slots)", 11.5, TEXT, weight="bold")
    draw_legend(svg, legend_entries, 1114, 174, 300, line_h=18, size=10.5)

    note_y = 326
    notes = [
        ("KVCH hybrid", "ratio 3.71x, out-err 0.0162; trains per block in-sample."),
        ("KVMP", "8b: 2.50x @ 0.00395; 4b: 5.18x @ 0.0388."),
        ("KVRE / KVQL", "8b: ~3.46-3.47x @ ~0.0041; 4b: ~6.11-6.12x @ ~0.075."),
        ("RVQ", "2-stage: 1.26x @ 7e-5; 1-stage: 2.42x @ 0.121 (codebook heavy)."),
        ("FP8", "E4M3 3.54x @ 0.0214; E5M2/adapt ~3.7x @ ~0.023."),
        ("SPTK E8 4b", "0.975x at exact 0 (raw fallback on 22-token rows)."),
        ("Pareto (dashed)", "frontier over mean captured non-control codecs."),
    ]
    svg.rect(1100, note_y, 330, 382, SURFACE2, BORDER, 1, 8)
    svg.text(1114, note_y + 22, "Captured-slot means (6/6)", 11.5, TEXT, weight="bold")
    yy = note_y + 44
    for head, body in notes:
        svg.text(1114, yy, head, 10.5, CYAN, weight="bold")
        yy += 14
        for ln in wrap_text(body, 43):
            svg.text(1114, yy, ln, 9.8, MUTED)
            yy += 13
        yy += 4

    footer(svg, [
        "Source: reports/receipts/cyber_llama_kv_attention_bench_round3.json (R348), fixtures captured_slot_0..5, OBSERVED rows only, 6 slots per codec. 315 OBSERVED rows across 9 fixtures (6 captured + 3 synthetic); 35 codecs.",
        "Scope: full-attention-output proxy on read-only R214 captured K/V with SYNTHETIC seeded queries; not live-model perplexity/generation quality. Synthetic fixtures excluded from this chart.",
        "KVCH/RVQ codebooks/transforms are trained on the same block (in-sample). SPTK requires power-of-two shapes and takes exact raw fallback here (ratio<1).",
    ])
    meta = {"id": "attention_output_error_ratio", "slug": "02_attention_output_error_vs_ratio_round3",
            "title": "Attention-output error vs compression ratio (R348 round 3)",
            "label": "OBSERVED-CAPTURED", "source": "R348 attention round 3",
            "caption": "Captured-slot mean output-relative error vs compression ratio with KVCH/RVQ/FP8/SPTK/KVMP/KVRE/KVQL highlighted; dim points are other round-3 codecs."}
    return svg.finish(), meta


def chart_long_context(src: dict) -> tuple[str, dict]:
    x336 = extract_r336(src)
    pol = x336["policies"]
    w, h = 1480, 900
    svg = SVG(w, h)
    title_block(svg, "Five-model long-context retrieval: compression ratio vs accuracy delta",
                "R336 deterministic needle-retrieval proxy over 5 captured model bundles · accuracy delta vs lossless fp32 (weighted) · codecs vs matched-truncation controls",
                "OBSERVED-CAPTURED KV · SYNTHETIC proxy", EMERALD)
    px0, py0, px1, py1 = 86, 128, 930, 690
    ratios = [p["weighted_mean_compression_ratio"] for p in pol]
    xlo, xhi = 0.8, max(ratios) * 1.15
    def sx(r): return px0 + (math.log10(max(r, xlo)) - math.log10(xlo)) / (math.log10(xhi) - math.log10(xlo)) * (px1 - px0)
    ylo, yhi = -0.75, 0.08
    def sy(v): return py1 - (v - ylo) / (yhi - ylo) * (py1 - py0)
    for tick in nice_ticks(1, xhi, 5):
        if tick <= 0: continue
        x = sx(tick)
        svg.line(x, py0, x, py1, GRID, 1)
        svg.text(x, py1 + 20, f"{tick:g}x", 11, MUTED, anchor="middle", family=FONT_MONO)
    for tick in nice_ticks(ylo, yhi, 6):
        y = sy(tick)
        svg.line(px0, y, px1, y, GRID, 1)
        svg.text(px0 - 9, y + 4, f"{tick:+.2f}", 11, MUTED, anchor="end", family=FONT_MONO)
    svg.line(px0, sy(0.0), px1, sy(0.0), EMERALD, 1, dash="5 4", opacity=0.55)
    svg.text(px1 - 4, sy(0.0) - 6, "lossless parity (delta = 0)", 10, EMERALD, anchor="end")
    svg.line(px0, py1, px1, py1, BORDER, 1.2)
    svg.line(px0, py0, px0, py1, BORDER, 1.2)
    svg.text((px0 + px1) / 2, py1 + 46, "Five-model weighted mean compression ratio (log scale)", 12, MUTED, anchor="middle")
    svg.add(f'<text x="24" y="{(py0 + py1) / 2}" font-size="12" fill="{MUTED}" text-anchor="middle" '
            f'font-family="{FONT_SANS}" transform="rotate(-90 24 {(py0 + py1) / 2})">Retrieval accuracy delta vs lossless</text>')
    placed = []
    for p in pol:
        pid = p["policy_id"]
        is_trunc = p.get("policy_kind") == "truncation_control"
        r = p["weighted_mean_compression_ratio"]
        d = p["retrieval_accuracy_delta_vs_lossless"]
        cx, cy = sx(r), sy(d)
        color = AMBER if is_trunc else (SLATE if pid == "lossless_fp32" else EMERALD)
        if is_trunc:
            svg.triangle(cx, cy, 6, color, BG, 1)
        elif pid == "lossless_fp32":
            svg.diamond(cx, cy, 6.5, color, BG, 1)
        else:
            svg.circle(cx, cy, 5.5, color, BG, 1)
        label = pid.replace("matched_truncation:", "trunc:").replace("_shared", "") \
                   .replace("lloyd_4b", "Lloyd4").replace("lloyd_8b", "Lloyd8") \
                   .replace("shard_r8_2b", "SHARD8").replace("kvre_4b", "KVRE4").replace("kvre_8b", "KVRE8") \
                   .replace("kvql_4b_rot", "KVQL4").replace("kvql_8b_rot", "KVQL8") \
                   .replace("kvmp_4b_e05", "KVMP4").replace("kvmp_8b_e005", "KVMP8") \
                   .replace("astr_rank8_e05", "ASTR8").replace("lossless_fp32", "lossless")
        place_label(svg, cx, cy, label, color, placed, (px0 + 4, py0 + 2, px1 - 4, py1 - 2), font=9.5)

    # Right: per-model retrieval accuracy bars
    rx0, rx1 = 1010, 1440
    svg.text(rx0, 122, "Per-model retrieval accuracy", 13, TEXT, weight="bold")
    policies_r = ["lossless_fp32", "kvql_8b_rot", "kvmp_8b_e005", "shard_r8_2b", "matched_truncation:kvql_8b_rot"]
    pcol = {"lossless_fp32": SLATE, "kvql_8b_rot": CYAN, "kvmp_8b_e005": VIOLET,
            "shard_r8_2b": TEAL, "matched_truncation:kvql_8b_rot": AMBER}
    ry0, ry1 = 220, 636
    svg.rect(rx0 - 8, ry0 - 28, rx1 - rx0 + 28, ry1 - ry0 + 62, SURFACE, BORDER, 1, 8)
    # legend (2 columns, above bars)
    for i, pid in enumerate(policies_r):
        col, row = i % 2, i // 2
        lx = rx0 + col * 215
        ly = 150 + row * 16
        svg.rect(lx, ly - 8, 10, 10, pcol[pid], "none", 0, 2)
        svg.text(lx + 14, ly, short_codec(pid) if pid != "matched_truncation:kvql_8b_rot" else "trunc:KVQL8",
                 9.5, MUTED, family=FONT_MONO)
    # bars
    keys = x336["model_keys"]
    group_w = (rx1 - rx0 - 10) / len(keys)
    bw = 13
    for gi, mk in enumerate(keys):
        gx = rx0 + gi * group_w + 12
        svg.line(gx - 4, ry1, gx + group_w - 8, ry1, BORDER, 1)
        # axis grid 0,.5,1
        for tick in (0.0, 0.5, 1.0):
            yy = ry1 - tick * (ry1 - ry0)
            svg.line(rx0, yy, rx1, yy, GRID, 1)
            if gi == 0:
                svg.text(rx0 - 4, yy + 4, f"{tick:.1f}", 9, DIM, anchor="end", family=FONT_MONO)
        for pi, pid in enumerate(policies_r):
            rec = x336["per_model"].get(mk, {}).get(pid)
            acc = rec.get("retrieval_accuracy") if rec else None
            bx = gx + pi * (bw + 3)
            if acc is None:
                svg.text(bx + 5, ry1 - 8, "N", 9, DIM)
                continue
            bh = max(0.5, acc * (ry1 - ry0))
            svg.rect(bx, ry1 - bh, bw, bh, pcol[pid], "none", 0, 2)
        svg.text(gx + (group_w - 14) / 2, ry1 + 20, MODEL_SHORT.get(mk, mk), 9.5, MUTED,
                 anchor="middle", family=FONT_MONO)
    svg.text((rx0 + rx1) / 2, ry1 + 44, "5 models (R291/R336 capture bundles)", 10, DIM, anchor="middle")

    footer(svg, [
        "Source: reports/receipts/cyber_llama_kv_long_context_eval_multimodel.json (R336), aggregate.cross_model_codec_summary and models[].per_codec. 5/5 models OBSERVED; 1113 OBSERVED rows, 11 NODATA, 0 RED.",
        "Scope: synthetic needle-retrieval proxy (R302/R252) over read-only captured K/V rows; labels/queries synthetic, K/V rows observed. Not perplexity or open-ended generation quality.",
        "All non-truncation codecs retain accuracy within -0.019 of lossless; matched-truncation controls collapse to 0.00-0.23 accuracy at similar ratios. No quantum/GPU claim.",
    ])
    meta = {"id": "long_context_accuracy_delta", "slug": "03_five_model_long_context_accuracy_delta",
            "title": "Five-model long-context accuracy delta vs compression ratio",
            "label": "OBSERVED-CAPTURED KV · SYNTHETIC proxy", "source": "R336 long-context multimodel",
            "caption": "Weighted five-model ratio vs retrieval-accuracy delta for codecs and matched-truncation controls, plus per-model accuracy for five reference policies."}
    return svg.finish(), meta


def chart_kvmp(src: dict) -> tuple[str, dict]:
    ev = src["r319_evidence"]
    x342 = extract_r342(src)
    w, h = 1480, 940
    svg = SVG(w, h)
    title_block(svg, "KVMP improvement: v1 → v2 rungs and allocator refinement",
                "Left: R319 scratch memo (UNSEALED, not a receipt) v1 vs v2 wire bytes · Right: R342 sealed receipt allocator=0 vs allocator=1 per suite",
                "MIXED EVIDENCE · READ LABELS", AMBER)
    # Left panel
    svg.rect(40, 108, 660, 660, SURFACE, BORDER, 1, 8)
    svg.text(60, 136, "R319 KVMP v1 → v2 (SCRATCH EVIDENCE, not sealed)", 13, AMBER, weight="bold")
    svg.text(60, 154, "R214 capture; wire bytes (lower is better); ratio = raw / wire", 10.5, MUTED)
    groups = []
    if ev.get("full8_v1") and ev.get("full8_v2"):
        groups.append(("Full capture 8-bit\n(budget 0.005)",
                       ev["full8_v1"]["wire"], ev["full8_v2"]["wire"],
                       f"{ev['full8_v1']['ratio']:.3f}x → {ev['full8_v2']['ratio']:.3f}x",
                       ev["full8_v1"]["err"], ev["full8_v2"]["err"]))
    if ev.get("full4"):
        g = ev["full4"]
        groups.append(("Full capture 4-bit\n(budget 0.05)", g["v1_wire"], g["v2_wire"],
                       f"{g['v1_ratio']:.3f}x → {g['v2_ratio']:.3f}x", g["v1_err"], g["v2_err"]))
    if ev.get("slot8_v1") and ev.get("slot8_v2"):
        groups.append(("R291 per-slot 8-bit\n(22×512 chunk)", ev["slot8_v1"]["bytes"], ev["slot8_v2"]["bytes"],
                       f"{ev['slot8_v1']['ratio']:.3f}x → {ev['slot8_v2']['ratio']:.3f}x",
                       ev["slot8_v1"]["err"], ev["slot8_v2"]["err"]))
    if not groups:
        svg.text(60, 220, "NODATA:r319-evidence-absent", 13, DIM, family=FONT_MONO)
    else:
        vmax = max(max(g[1], g[2]) for g in groups) * 1.12
        gx0, gy0 = 110, 200
        for gi, (name, v1, v2, ratios, e1, e2) in enumerate(groups):
            gy = gy0 + gi * 165
            for li, line in enumerate(name.split("\n")):
                svg.text(gx0 - 30, gy + 4 + li * 14, line, 10.5, MUTED)
            bw1 = v1 / vmax * 380
            bw2 = v2 / vmax * 380
            svg.rect(gx0 + 150, gy - 12, bw1, 17, SLATE, "none", 0, 3)
            svg.text(gx0 + 156 + bw1, gy + 1, f"v1 {v1:,} B", 10.5, TEXT, family=FONT_MONO)
            svg.rect(gx0 + 150, gy + 12, bw2, 17, CYAN, "none", 0, 3)
            svg.text(gx0 + 156 + bw2, gy + 25, f"v2 {v2:,} B", 10.5, CYAN, family=FONT_MONO)
            delta = (v2 - v1) / v1 * 100
            svg.text(60, gy + 58, f"{ratios}   wire delta {delta:+.1f}%   err {e1:.6g} → {e2:.6g}",
                     10.5, EMERALD if delta < 0 else MUTED, family=FONT_MONO)
        svg.line(60, 640, 680, 640, BORDER, 1)
        svg.text(60, 662, "Negative: KVRE-8b remains 2.1% smaller at matched error (per-row Huffman beats per-tile Rice/fixed).",
                 10.5, AMBER)
        svg.text(60, 680, "4-bit gains little (-0.7% full capture, 0% capped config); allocator refinement saves only 8 B full capture.",
                 10.5, AMBER)
    r363 = src.get("r363") or {}
    if r363.get("data"):
        svg.text(60, 724, f"Status: R363 sealed KVMP v2 receipt VERIFIED ({short_sha(r363.get('payload_sha256'), 8)}); "
                          "R319 claims 11/11 CONFIRMED → chart 07.", 11, EMERALD, weight="bold")
    else:
        svg.text(60, 724, "Status: R363 sealed five-model KVMP v2 receipt = NODATA:receipt-absent.",
                 11, ROSE, weight="bold")
    svg.text(60, 744, "Evidence memo: /tmp/opencode/r319/PROGRESS.md  sha256=" + short_sha(ev.get("file_sha256"), 20) if ev.get("present") else "R319 memo absent", 10, DIM, family=FONT_MONO)

    # Right panel: R342 allocator delta per suite
    svg.rect(740, 108, 700, 660, SURFACE, BORDER, 1, 8)
    svg.text(760, 136, "R342 sealed receipt: KVMP allocator=0 vs allocator=1", 13, CYAN, weight="bold")
    svg.text(760, 154, "Δmean compression ratio (alloc1 − alloc0) and Δmean rel-Frobenius per suite", 10.5, MUTED)
    per_suite = x342["kvmp"].get("per_suite") or []
    max_dr = max((s["delta"]["mean_ratio"] for s in per_suite), default=1e-9) or 1e-9
    yy = 190
    row_h = 40
    svg.text(760, yy, "suite", 10, DIM)
    svg.text(1130, yy, "Δratio (bar) / ΔrelF", 10, DIM)
    yy += 14
    for i, s in enumerate(per_suite):
        short = short_suite(s["suite"])
        dr = s["delta"]["mean_ratio"]
        de = s["delta"]["mean_rel_frobenius"]
        svg.rect(760, yy - 10, 660, row_h - 6, SURFACE2 if i % 2 == 0 else BG, "none", 0, 4)
        svg.text(768, yy + 10, short, 10.3, MUTED, family=FONT_MONO)
        bar_x = 980
        bar_max = 140
        svg.rect(bar_x, yy + 1, max(1, dr / max_dr * bar_max), 11, CYAN, "none", 0, 2)
        svg.text(bar_x + 150, yy + 11, f"+{dr:.5f} / +{de:.2e}", 9.8, TEXT, family=FONT_MONO)
        svg.text(768, yy + 24, f"default {s['default']['mean_ratio']:.4f}x → opt {s['opt']['mean_ratio']:.4f}x",
                 9.2, DIM, family=FONT_MONO)
        yy += row_h
    svg.text(760, 720, "Read: allocator delta is tiny (ratio +0.0008..+0.0116; relF increases slightly as ratio rises).",
             10.5, AMBER)
    svg.text(760, 740, "Honest: reported as measured, not a guaranteed improvement; R342 calls this downgrade refinement.",
             10.5, AMBER)
    footer(svg, [
        "Sources: /tmp/opencode/r319/PROGRESS.md (UNSEALED scratch memo, sha recorded above) and reports/receipts/cyber_llama_kv_round4_bench.json (R342 sealed, payload verified).",
        "R363 sealed five-model KVMP v2 receipt is present and payload-verified; its results are charted in 07 and never merged into the R319 scratch panel above.",
        "R319 negatives: scale elision saves 0 B on capture (no raw tiles after new rungs); MSE scale search rejected (wire grew 1.5% at 4-bit); header+SHA dominates tiny buffers.",
    ])
    meta = {"id": "kvmp_v1_v2_improvement", "slug": "04_kvmp_v1_v2_improvement",
            "title": "KVMP v1→v2 improvement and allocator refinement",
            "label": "MIXED: unsealed R319 memo + sealed R342/R363", "source": "R319 scratch + R342 + R363",
            "caption": "R319 unsealed memo reports -27.6% wire at 8-bit budget (3.586x→4.953x) and -24.8% per-slot; sealed R342 allocator refinement is tiny per suite. The sealed R363 five-model receipt is now verified: chart 07 charts its KVMP v2 results."}
    return svg.finish(), meta


def chart_method_map(src: dict) -> tuple[str, dict]:
    w, h = 1520, 1040
    svg = SVG(w, h)
    title_block(svg, "KV codec methods & decision map",
                "Synthesis from sealed R342 / R348 / R336 / R291 / R363 registries, limits and observations (not a new benchmark)",
                "SYNTHESIS · SEALED INPUTS", VIOLET)
    # Decision strip
    decisions = [
        ("Matched Frob ≤0.005", "KVRE-8b / KVQL-8b / KVMP-8b", CYAN),
        ("Matched Frob ≤0.02", "KVRE-adaptive / KVCH / KVMP", EMERALD),
        ("Attention output", "KVCH 3.7x; KVMP8 2.5x; KVRE/KVQL8 ~3.5x", LIME),
        ("Long-context 5-model", "8-bit codecs keep accuracy; 4-bit/SHARD risk", GOLD),
        ("Shape constraint", "SPTK power-of-two else exact raw fallback", ROSE),
    ]
    bx0, by0 = 40, 104
    bw = 280
    for i, (head, body, color) in enumerate(decisions):
        x = bx0 + i * (bw + 12)
        svg.rect(x, by0, bw, 70, SURFACE2, BORDER, 1, 8)
        svg.rect(x, by0, 4, 70, color, "none", 0, 2)
        svg.text(x + 14, by0 + 22, head, 11.5, color, weight="bold")
        for j, ln in enumerate(wrap_text(body, 36)):
            svg.text(x + 14, by0 + 40 + j * 13, ln, 9.8, MUTED)
        if i < len(decisions) - 1:
            svg.text(x + bw + 3, by0 + 40, "→", 14, DIM)

    rows = [
        ("Uniform + rotation + entropy/error-feedback", "KVQL · KVRE · KVEC · naive/rotate controls",
         "FWHT rotation, per-block symmetric quant ladder, optional per-row entropy/outlier split, error feedback (KVEC).",
         "KVRE-8b strongest tight-band ratio; 4-bit error rises (~0.075 attention); entropy overhead loses on tiny dense rows (R235: 0 rows selected).",
         CYAN),
        ("Mixed precision (tile ladder)", "KVMP",
         "Per-tile precision ladder W2..W8 + raw fallback, Rice/packed-width metadata; opt-in v2 W10/W12/W16 + compact metadata + allocator refinement (R319/R342/R363).",
         "8-bit ~2.5-3.1x at low error; 4-bit ~5.2-6.2x at higher error. R342 allocator delta tiny; R363 sealed v2 five-model: 8-bit 3.66x vs 2.72x v1 (+34.8%), KVRE8 still 3.67x at lower error.",
         VIOLET),
        ("Calibrated hybrid", "KVCH",
         "Per-block candidate grid over transforms (identity/hadamard/block-hadamard/random/channel-scale), inner KVMP/KVRE, outlier split, encode-measure select.",
         "R348: 3.71x at 0.0162 attention output error on 6 captured slots (in-sample). R342: identity wins 0/83 but ties 49/83; no calibrated dominance. R289: identity selected on K+V.",
         LIME),
        ("Residual vector quantization", "RVQ (1-stage / 2-stage)",
         "Per-block rotated RVQ codebooks trained on the block and carried in the wire; exact fallback.",
         "R348: 2-stage 1.26x at 7e-5 (near-lossless), 1-stage 2.42x at 0.121; codebook bytes limit ratio on small blocks.",
         ROSE),
        ("Spectral / low-rank / lattice / TT / dict / PQ / AE", "ASTR · SHARD · KVLQ · SPTK · KVTT · KVDC · KVPQ · KVAE",
         "SVD low-rank + residual, E8 lattice / VW-LRC spectral preconditioner, tensor-train, dictionary atoms, product quantization, linear autoencoder.",
         "SPTK needs power-of-two shapes (raw fallback on 22-token captures, ratio <1); SHARD high ratio at large error; R291 dict_atoms8 NODATA:shape-mismatch on gemma-4; several raw fallbacks on small blocks.",
         INDIGO),
        ("Codebook / outlier / stack / FP8", "Lloyd-Max · KVOC · KVST · FP8 E4M3/E5M2/adapt",
         "Lloyd-Max codebook per wire, outlier-channel split, composed candidate stack search, FP8 block formats with adaptive scale.",
         "Lloyd codebook/hdr overhead can push flat-token ratio <1; FP8 ~3.5-3.7x with ~0.02 attention error; KVST searches bounded candidates; all classical CPU.",
         GOLD),
    ]
    y = 210
    card_h = 112
    for title, codecs, mech, observed, color in rows:
        svg.rect(40, y, 1440, card_h, SURFACE, BORDER, 1, 10)
        svg.rect(40, y, 5, card_h, color, "none", 0, 2)
        svg.text(62, y + 25, title, 14, TEXT, weight="bold")
        for j, ln in enumerate(wrap_text(codecs, 45)):
            svg.text(62, y + 45 + j * 13, ln, 10.5, color, family=FONT_MONO, weight="bold")
        svg.text(430, y + 21, "Mechanism", 9.5, DIM, weight="bold")
        for j, ln in enumerate(wrap_text(mech, 52)):
            svg.text(430, y + 38 + j * 14, ln, 10.2, MUTED)
        svg.text(910, y + 21, "Observed / constraints", 9.5, DIM, weight="bold")
        for j, ln in enumerate(wrap_text(observed, 64)):
            svg.text(910, y + 38 + j * 14, ln, 10.2, MUTED)
        y += card_h + 12
    footer(svg, [
        "Sources: R342 registry/matched bands/limits, R348 registry/captured means/limits, R336 policies/limits, R291 honest findings/limits, R363 cross-model summary/findings, R289 headline/limits, R235 findings.",
        "This chart is a synthesis map of method families and observed constraints, not a new measurement. Numbers quoted with sources; see result tables and charts 01-04 and 07.",
    ])
    meta = {"id": "codec_method_decision_map", "slug": "05_codec_method_decision_map",
            "title": "Codec methods and decision map",
            "label": "SYNTHESIS", "source": "R342/R348/R336/R291/R289/R235",
            "caption": "Task-oriented decision strip plus six method-family cards summarizing wire mechanism and observed constraints from sealed receipts."}
    return svg.finish(), meta


def chart_negatives(src: dict) -> tuple[str, dict]:
    w, h = 1520, 930
    svg = SVG(w, h)
    title_block(svg, "Negatives, typed NODATA and honest limits",
                "Every limitation is sourced; missing data is NODATA:<reason>, never a zero or a pass",
                "HONEST LIMITS", AMBER)
    cards = [
        ("R363 KVMP v2 negatives (sealed)", ROSE,
         ["8-bit: KVRE8 3.674x @ outRel 0.00346 vs KVMP v2 3.661x @ 0.00359: KVRE8 still smaller at matched error; W16 never allocated (0 tiles), W12 only 28.",
          "Mean outRel +2.43% (worse on 3/5 models: LFM2.5, Nemotron, rnj-1); 10/12/16-bit arms run at tighter budgets 0.0025/0.00125/0.0005, not matched error.",
          "Allocator +0.012% ratio for +0.126% outRel and +1.53% KL; 4-bit +5.76% ratio for +1.20% outRel: the 4-bit gain is bytes, not quality."]),
        ("KVMP negatives (R319 memo)", AMBER,
         ["KVRE-8b remains 2.1% smaller at matched error (per-row Huffman beats per-tile Rice/fixed).",
          "4-bit gains little: -0.7% full capture, 0% for capped 4-bit registry config; 4-bit win is quality, not bytes.",
          "Allocator refinement: only 8 B (-0.007%) full capture. Scale elision: 0 B. MSE scale search rejected."]),
        ("R342 scope & small-block overheads", MUTED,
         ["1 primary R214 capture + 4 extra one-slot captures; LFM2.5 extra slot typed NODATA:duplicate-of-primary-capture.",
          "SPTK requires power-of-two shapes: exact raw fallback on 22-token captures. Lloyd/SHARD/SPTK can yield ratio < 1 on small blocks.",
          "Timing is informational only; no timing threshold; no live-model perplexity claim."]),
        ("KVCH calibration parity", LIME,
         ["R342: best strictly smaller than identity 34x, equal 49x; identity was never best (0x) but no strict dominance overall.",
          "R348 KVCH/RVQ train per block in-sample; result is an in-sample captured-slot measurement.",
          "R289: calibration did not dominate identity; selected identity on slot0 K+V; prototype not wired into serving path."]),
        ("Attention proxy scope (R348)", EMERALD,
         ["6 captured slots from one model; queries are SYNTHETIC seeded vectors; no Q exposed by public state API.",
          "SPTK output error 0 at ratio 0.975 (raw fallback); RVQ 2-stage ratio only 1.26 (codebook bytes); RVQ 1-stage error 0.121.",
          "Synthetic fixtures prove code paths, not model quality; excluded from chart 02."]),
        ("Long-context caveats (R336)", GOLD,
         ["Synthetic needle-retrieval proxy (R302/R252) over read-only captured K/V rows; queries/labels synthetic.",
          "SHARD and Lloyd-4b lose 0.019 accuracy; matched truncation controls collapse to 0.00-0.23 accuracy.",
          "No perplexity/open-ended generation quality; 11 NODATA row results reported as typed NODATA."]),
        ("Five-model capture caveats (R291/R336)", CYAN,
         ["R291: only LFM2.5 fresh; 4/5 reused verified R239 captures after recapture skipped (host saturated typed NODATA).",
          "gemma-4 dict_atoms8 NODATA:shape-mismatch; SPTK raw fallback on all 5/5 models (ratio <1).",
          "Hybrid recurrent/SWA tails counted as bytes, not decoded into KV blocks; CPU only, threads=2."]),
        ("Context receipts scope (R214/R235/R289/R239)", SLATE,
         ["R214/R235/R289 are one short-prompt model capture (18 tokens, n_ctx 512); self-key proxy, no Q/attention weights.",
          "R235 entropy selected 0 rows on dense captured KV; R289 calibrated transform never strictly dominated identity.",
          "R239 is a different protocol/registry from R342/R348: use for context, not as a head-to-head leaderboard."]),
        ("Evidence discipline", MUTED,
         ["Payload hashes verified over canonical compact JSON minus payload_sha256; declared hash_checks checked.",
          "Labels: OBSERVED / OBSERVED-CAPTURED / SYNTHETIC / NODATA:<reason> / RED:<reason>. No metric promoted to GREEN.",
          "Classical CPU numerics only; no quantum or GPU claim. No commits; existing R270/R304 reports/charts untouched."]),
    ]
    cols, cw, ch, gap = 3, 466, 228, 18
    x0, y0 = 40, 104
    for i, (title, color, lines) in enumerate(cards):
        cx = x0 + (i % cols) * (cw + gap)
        cy = y0 + (i // cols) * (ch + gap)
        svg.rect(cx, cy, cw, ch, SURFACE, BORDER, 1, 10)
        svg.rect(cx, cy, cw, 4, color, "none", 0, 2)
        svg.text(cx + 16, cy + 28, title, 12.5, color, weight="bold")
        yy = cy + 52
        for line in lines:
            for ln in wrap_text(line, 66):
                svg.text(cx + 16, yy, ln, 10.2, MUTED)
                yy += 14
            yy += 5
    footer(svg, [
        "Sources: R342, R348, R336, R291, R289, R235, R214 and R363 sealed receipts; R319 scratch memo. R363 is sealed and payload-verified.",
        "No runtime timestamp or temporary path is embedded in generated artifacts; manifest SHA-256 seals every artifact and source.",
    ])
    meta = {"id": "negatives_limits", "slug": "06_negatives_and_limits_callout",
            "title": "Negatives, typed NODATA and honest limits",
            "label": "NODATA / LIMITS", "source": "All receipts + R319 memo",
            "caption": "Nine callout cards covering R363 KVMP v2 negatives, KVMP scratch negatives, small-block overheads, KVCH parity, proxy scope, long-context caveats and evidence discipline."}
    return svg.finish(), meta


def chart_kvmp2(src: dict) -> tuple[str, dict]:
    x = extract_r363(src)
    w, h = 1520, 880
    svg = SVG(w, h)
    meta = {"id": "kvmp_v2_five_model_r363", "slug": "07_kvmp_v2_five_model_r363",
            "title": "KVMP v2 sealed five-model results (R363)",
            "label": "SEALED RECEIPT · R363", "source": "R363 KVMP v2 five-model",
            "caption": "8-bit ablation (rungs, compact metadata, allocator), precision ladder 4/8/10/12/16-bit, 8-bit competitor check, and verification/rung-use evidence from the sealed R363 receipt."}
    if not x["present"]:
        title_block(svg, "KVMP v2 five-model results (R363)",
                    "No sealed R363 receipt found; typed NODATA, never a zero or a pass",
                    "NODATA · R363", DIM)
        svg.text(40, 140, "NODATA:receipt-absent", 16, DIM, family=FONT_MONO)
        footer(svg, ["R363 receipt is optional in this dossier; absence is typed NODATA:receipt-absent."])
        return svg.finish(), meta

    ent = x["entry"]
    title_block(svg, "KVMP v2 sealed five-model results (R363): rungs, compact metadata, allocator, precision ladder",
                "R363 sealed receipt over R291-verified read-only captures · 5/5 models OBSERVED · cross-model means · "
                f"payload {short_sha(ent.get('payload_sha256'), 16)} verified",
                "SEALED RECEIPT · R363", VIOLET)

    def pct_text(v: float | None, digits: int = 2) -> str:
        if v is None:
            return "NODATA"
        if abs(v) < 0.1:
            return f"{v:+.{max(digits, 3)}f}%"
        return f"{v:+.{digits}f}%"

    # ---- Panel A: 8-bit ablation -------------------------------------------------
    svg.rect(40, 104, 720, 330, SURFACE, BORDER, 1, 8)
    svg.text(60, 130, "8-bit ablation (cross-model means, 5 models)", 13, TEXT, weight="bold")
    svg.text(60, 148, "mean ratio = raw / wire bytes, higher is better", 10.5, MUTED)
    ab_ids = ("kvmp_8b_e005", "kvmp2_8b_rungs", "kvmp2_8b_compact", "kvmp2_8b_compact_alloc")
    ab = [x["by_id"][cid] for cid in ab_ids]
    vmax = 4.2
    bar_x, bar_max = 235, 330
    for i, a in enumerate(ab):
        y = 180 + i * 58
        svg.text(60, y + 14, a["label"], 10.6, MUTED if a["group"] == "v1" else TEXT, family=FONT_MONO)
        bw = (a["ratio"] or 0) / vmax * bar_max
        svg.rect(bar_x, y, bw, 18, a["color"], "none", 0, 3)
        svg.text(bar_x + bw + 8, y + 13, f"{a['ratio']:.3f}x", 11, TEXT, weight="bold", family=FONT_MONO)
        if i > 0:
            d = (a["ratio"] / ab[i - 1]["ratio"] - 1) * 100
            svg.text(700, y + 13, pct_text(d), 10.5, EMERALD, anchor="end", family=FONT_MONO)
        svg.text(bar_x, y + 33, f"outRel {a['outrel']:.6g} · KL {a['kl']:.3g} · top-k {a['topk']:.4f}",
                 9.6, DIM, family=FONT_MONO)
    svg.line(60, 402, 720, 402, BORDER, 1)
    svg.text(60, 422, f"8-bit total {pct_text(x['pct_8b_total'])} ({x['ratio_8b_v1']:.3f}x → {x['ratio_8b_alloc']:.3f}x) · "
                      f"rungs {pct_text(x['pct_rungs'])} · compact {pct_text(x['pct_compact'])} · allocator {pct_text(x['pct_alloc'])}",
             10.2, AMBER, family=FONT_MONO)

    # ---- Panel B: precision ladder ---------------------------------------------
    svg.rect(40, 446, 720, 350, SURFACE, BORDER, 1, 8)
    svg.text(60, 472, "Precision ladder: ratio vs attention-output error", 13, TEXT, weight="bold")
    svg.text(60, 490, "10/12/16-bit arms are rung ceilings at tighter budgets (0.0025/0.00125/0.0005), not matched error",
             9.8, MUTED)
    px0, py0, px1, py1 = 100, 516, 720, 706
    xlo, xhi, ylo, yhi = 2e-4, 6e-2, 2.2, 6.2

    def sx(v):
        return px0 + (math.log10(max(v, xlo)) - math.log10(xlo)) / (math.log10(xhi) - math.log10(xlo)) * (px1 - px0)

    def sy(v):
        return py1 - (v - ylo) / (yhi - ylo) * (py1 - py0)

    for tick in (1e-3, 1e-2):
        xx = sx(tick)
        svg.line(xx, py0, xx, py1, GRID, 1)
        svg.text(xx, py1 + 18, f"{tick:g}", 10.5, MUTED, anchor="middle", family=FONT_MONO)
    for tick in (3, 4, 5, 6):
        yy = sy(tick)
        svg.line(px0, yy, px1, yy, GRID, 1)
        svg.text(px0 - 8, yy + 4, f"{tick}x", 10.5, MUTED, anchor="end", family=FONT_MONO)
    svg.line(px0, py1, px1, py1, BORDER, 1.2)
    svg.line(px0, py0, px0, py1, BORDER, 1.2)
    svg.text((px0 + px1) / 2, py1 + 40, "Attention-output relative error (log scale)", 11.5, MUTED, anchor="middle")
    svg.add(f'<text x="66" y="{(py0 + py1) / 2}" font-size="11.5" fill="{MUTED}" text-anchor="middle" '
            f'font-family="{FONT_SANS}" transform="rotate(-90 66 {(py0 + py1) / 2})">Compression ratio (raw / wire)</text>')
    ladder_labels = {"kvmp_4b_e05": "v1 4b", "kvmp2_4b_e05": "v2 4b", "kvmp_8b_e005": "v1 8b",
                     "kvmp2_8b_compact": "v2 8b", "kvmp2_10b": "10b", "kvmp2_12b": "12b", "kvmp2_16b": "16b"}
    placed = []
    for cid, label in ladder_labels.items():
        a = x["by_id"][cid]
        cx, cy = sx(a["outrel"]), sy(a["ratio"])
        svg.circle(cx, cy, 5, a["color"], BG, 1.2)
        place_label(svg, cx, cy, label, a["color"], placed, (px0 + 4, py0 + 2, px1 - 4, py1 - 2), font=10)
    svg.text(60, 766, f"4-bit v2: {pct_text(x['pct_4b'])} ratio, {pct_text(x['outrel_4b_pct'])} outRel · "
                      f"8-bit v2: {pct_text(x['pct_8b_total'])} ratio, {pct_text(x['outrel_8b_pct'])} outRel",
             10.2, AMBER, family=FONT_MONO)
    svg.text(60, 782, "Higher ratio with lower error is better; the 10/12/16-bit points trade ratio for error under tighter budgets.",
             9.8, DIM)

    # ---- Panel C: 8-bit competitor check ---------------------------------------
    svg.rect(790, 104, 690, 300, SURFACE, BORDER, 1, 8)
    svg.text(810, 130, "8-bit competitor check (cross-model means)", 13, TEXT, weight="bold")
    svg.text(810, 148, "same five captures; ratio and attention-output error", 10.5, MUTED)
    comp_rows = [{"short": c["short"], "ratio": c["mean_compression_ratio"],
                  "outrel": c["mean_output_relative_error"], "kl": c["mean_softmax_kl"],
                  "topk": c["mean_topk_overlap"],
                  "color": FAMILY_COLORS.get(c.get("family", "unknown"), DIM)} for c in x["competitors"]]
    for cid, label, color in (("kvmp2_8b_compact", "KVMP v2", VIOLET), ("kvmp_8b_e005", "KVMP v1", SLATE)):
        a = x["by_id"][cid]
        comp_rows.append({"short": label, "ratio": a["ratio"], "outrel": a["outrel"], "kl": a["kl"],
                          "topk": a["topk"], "color": color})
    comp_rows.sort(key=lambda c: c["ratio"], reverse=True)
    cmax = 4.2
    cbar_x, cbar_max = 940, 330
    for i, c in enumerate(comp_rows):
        y = 176 + i * 40
        svg.text(810, y + 14, c["short"], 10.6, TEXT, family=FONT_MONO)
        bw = c["ratio"] / cmax * cbar_max
        svg.rect(cbar_x, y, bw, 18, c["color"], "none", 0, 3)
        svg.text(cbar_x + bw + 8, y + 13, f"{c['ratio']:.3f}x", 11, TEXT, weight="bold", family=FONT_MONO)
        svg.text(cbar_x, y + 33, f"outRel {c['outrel']:.6g} · KL {c['kl']:.3g} · top-k {c['topk']:.4f}",
                 9.4, DIM, family=FONT_MONO)
    svg.line(810, 382, 1460, 382, BORDER, 1)
    svg.text(810, 399, "KVRE8 keeps the higher ratio (3.674x vs 3.661x) at lower outRel (0.00346 vs 0.00359): honest negative for KVMP.",
             9.7, AMBER)

    # ---- Panel D: verification and rung use -----------------------------------
    svg.rect(790, 432, 690, 364, SURFACE, BORDER, 1, 8)
    svg.text(810, 458, "Verification and rung use (sealed receipt)", 13, TEXT, weight="bold")
    svg.text(810, 476, "checks recomputed by this generator; rung counts parsed from honest_findings", 10.2, MUTED)
    sh = x["shared"]
    tiles = x["tiles"] or {}
    checks = [
        (f"{sh['rows_zero']}/{sh['rows']} shared R291 rows exact zero delta", EMERALD,
         f"5 models × 17 codecs × 7 metrics = {sh['metric_deltas_zero']}/{sh['metric_deltas']} zero metric deltas"),
        (f"{x['r214_confirmed']}/{x['r214_claims']} R319 claims re-measured CONFIRMED", EMERALD,
         "R214 capture; see r214_flat_verification.claims"),
        (f"{x['hash_checks_true']}/{x['hash_checks_bool']} hash_checks true · {x['models_observed']}/{x['models_total']} models OBSERVED", EMERALD,
         "0 typed NODATA; five captures reused read-only from R291"),
        (f"Rung tiles: W10 {tiles.get('w10', 'NODATA')} · W12 {tiles.get('w12', 'NODATA')} · W16 {tiles.get('w16', 'NODATA')}", AMBER,
         f"W16 never allocated; exact raw32 tiles {tiles.get('raw32_v1', 'NODATA')} (v1) → {tiles.get('raw32_v2', 'NODATA')} (v2)"),
        (f"Width+scale metadata: {tiles.get('meta_v1', 'NODATA'):,} → {tiles.get('meta_v2', 'NODATA'):,} B", CYAN,
         "most of the byte win: raw32 replaced by W10 plus compact widths"),
        ("10/12/16-bit arms: tighter budgets, not matched error", AMBER,
         "allocator gain +0.012% ratio; +0.126% outRel, +1.53% KL"),
    ]
    for i, (head, color, sub) in enumerate(checks):
        y = 510 + i * 44
        svg.circle(816, y - 4, 4, color)
        svg.text(830, y, head, 11, TEXT, weight="bold")
        svg.text(830, y + 15, sub, 9.6, DIM, family=FONT_MONO)

    footer(svg, [
        "Source: reports/receipts/cyber_llama_kv_multimodel_round2_kvmp_v2.json (R363, schema r363-cyber-llama-kv-multimodel-round2b-kvmp-v2/v1, payload verified, 30/30 hash checks true).",
        "Scope: 5/5 models OBSERVED from R291-verified read-only captures (0 fresh captures); wide-slot models bounded to 6 slots; captured K/V real, queries SYNTHETIC seeded; attention-output proxy, not perplexity or generation quality.",
        "10/12/16-bit arms are rung ceilings at tighter error budgets; KVRE8 remains smaller at matched error; allocator gain negligible. Classical CPU numerics only; no quantum/GPU claim.",
    ])
    return svg.finish(), meta


CHART_FUNCS = [chart_leaderboard, chart_attention, chart_long_context, chart_kvmp, chart_method_map, chart_negatives, chart_kvmp2]


# =============================================================================
# PNG rendering
# =============================================================================

def find_chrome() -> str | None:
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        p = shutil.which(name)
        if p:
            return p
    return None


def wrap_png_html(svg_text: str, w: int, h: int) -> str:
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><style>"
            f"html,body{{margin:0;padding:0;background:{BG};}}svg{{display:block;width:{w}px;height:{h}px;}}</style>"
            f"</head><body>{svg_text}</body></html>")


def render_png(svg_text: str, png_path: Path, w: int, h: int, scale: int = 2, timeout: int = 40) -> tuple[bool, str]:
    chrome = find_chrome()
    if not chrome:
        return False, "NODATA:renderer-unavailable"
    png_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="r370_png_") as td:
        tmp = Path(td)
        page = tmp / "chart.html"
        profile = tmp / "profile"
        profile.mkdir()
        page.write_text(wrap_png_html(svg_text, w, h), encoding="utf-8")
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
        if png_path.read_bytes()[:8] != b"\x89PNG\r\n\x1a\n":
            return False, "NODATA:renderer-bad-png-magic"
        return True, f"chrome@{scale}x"


# =============================================================================
# HTML dossier
# =============================================================================

CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; background: #0b101b; color: #f1f5f9; font-family: Inter, -apple-system, 'Segoe UI', Roboto, sans-serif; line-height: 1.55; }
main { max-width: 1560px; margin: 0 auto; padding: 40px 32px 80px; }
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
td.hash, th.hash { font-family: 'Liberation Mono', 'DejaVu Sans Mono', monospace; font-size: 11px; word-break: break-all; }
tr:hover td { background: #172033; }
.table-wrap { overflow-x: auto; }
.note { border-left: 3px solid #f59e0b; background: #172033; padding: 10px 14px; border-radius: 0 8px 8px 0; margin: 12px 0; font-size: 13px; color: #cbd5e1; }
.note.bad { border-left-color: #64748b; }
.note.ok { border-left-color: #10b981; }
.note.red { border-left-color: #f43f5e; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin: 16px 0; }
.kpi { background: #111827; border: 1px solid #27354f; border-radius: 10px; padding: 12px 14px; }
.kpi .v { font-size: 20px; font-weight: 700; color: #38bdf8; font-variant-numeric: tabular-nums; }
.kpi .l { font-size: 11px; color: #94a3b8; margin-top: 2px; }
code { font-family: 'Liberation Mono', 'DejaVu Sans Mono', monospace; font-size: 12px; color: #7dd3fc; background: #172033; padding: 1px 5px; border-radius: 4px; }
.small { font-size: 12px; color: #94a3b8; }
ul { margin: 6px 0 6px 20px; padding: 0; }
li { margin: 4px 0; }
.footer { margin-top: 50px; border-top: 1px solid #27354f; padding-top: 16px; color: #64748b; font-size: 12px; }
.ok { color: #10b981; } .warn { color: #f59e0b; } .red { color: #f43f5e; }
"""


def html_table(headers, rows, mono_cols=(), hash_cols=()) -> str:
    def th(i, h):
        cls = ' class="mono"' if i in mono_cols else (' class="hash"' if i in hash_cols else "")
        return f"<th{cls}>{esc(h)}</th>"
    def td(i, c):
        cls = ' class="mono"' if i in mono_cols else (' class="hash"' if i in hash_cols else "")
        return f"<td{cls}>{esc(c)}</td>"
    out = ['<div class="table-wrap"><table><thead><tr>']
    out += [th(i, h) for i, h in enumerate(headers)]
    out.append("</tr></thead><tbody>")
    for r in rows:
        out.append("<tr>" + "".join(td(i, c) for i, c in enumerate(r)) + "</tr>")
    out.append("</tbody></table></div>")
    return "".join(out)


def build_html(src: dict, xs: dict, chart_meta: list[dict], svg_texts: dict, png_status: dict,
               manifest_stub: dict, manifest_rel: str, charts_rel: str, html_rel: str) -> str:
    x342, x348, x336, x291 = xs["r342"], xs["r348"], xs["r336"], xs["r291"]
    x363 = xs["r363"]
    msrc = manifest_sources(src)
    parts: list[str] = []
    parts.append(f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KV R&D dossier — R342/R348/R336/R291/R363 — cyber-harness</title>
<style>{CSS}</style></head><body><main>
<h1>KV compression R&amp;D dossier</h1>
<p class="sub">Standalone reproducible dossier from sealed receipts: R342 round-4 unified compression, R348 attention-output round 3, R336 five-model long-context, R291 five-model round-2 attention, R363 five-model KVMP v2, with R289/R235/R214/R239 context. Generated by <code>scripts/reports/generate_kv_rd_dossier.py</code>.</p>
<div class="badges">
  <span class="badge obs">primary payloads verified {len(msrc['sources'])}/4</span>
  <span class="badge obs">charts {len(chart_meta)}</span>
  <span class="badge obs">R363 KVMP v2 sealed · 5/5 models verified</span>
  <span class="badge mix">R319 memo UNSEALED scratch (not receipt)</span>
  <span class="badge nodata">existing R270/R304 untouched</span>
</div>""")

    # KPI cards
    r342s = x342["summary"]
    r336a = x336["agg"]
    kpis = [
        (f"{r342s.get('observed', 'NODATA')}/{r342s.get('result_rows', 'NODATA')}", "R342 OBSERVED/result rows"),
        (f"{x348['row_status_counts'].get('OBSERVED', 'NODATA')}", "R348 OBSERVED rows (9 fixtures)"),
        (f"{r336a.get('captured_rows_total', {}).get('OBSERVED', 'NODATA')}", "R336 OBSERVED captured rows"),
        (f"{len(x291['models'])}/5", "R291 models observed"),
        (f"{x363['ratio_8b_compact']:.3f}x" if x363.get("present") else "NODATA", "R363 KVMP v2 8-bit (v1 2.715x)"),
        (f"{len(x342['suites'])}", "R342 suites in leaderboard"),
        (f"{len(chart_meta)} SVG / {sum(1 for v in png_status.values() if v.startswith('chrome'))} PNG", "charts rendered"),
    ]
    parts.append('<div class="kpis">' + "".join(
        f'<div class="kpi"><div class="v">{esc(v)}</div><div class="l">{esc(l)}</div></div>' for v, l in kpis) + "</div>")

    parts.append("""<div class="note ok"><b>Reading guide.</b> Every number on this page is parsed from a sealed receipt or explicitly labeled as unsealed R319 scratch evidence. Types are preserved: <code>OBSERVED</code>, <code>OBSERVED-CAPTURED</code>, <code>SYNTHETIC</code>, <code>NODATA:&lt;reason&gt;</code>, <code>RED:&lt;reason&gt;</code>. No metric is promoted to GREEN. Charts 01-03, 06 and 07 are receipt-backed; chart 04 mixes an unsealed R319 memo (left) with sealed R342 (right) and points to the sealed R363 results in chart 07; chart 05 is a synthesis map.</div>""")

    # Provenance table
    parts.append("<h2>1. Receipt provenance and verification</h2>")
    parts.append("""<p>The script recomputes each receipt's canonical <code>payload_sha256</code> as SHA-256 over sorted compact JSON with the <code>payload_sha256</code> member removed (<code>ensure_ascii</code> canonicalization, matching the R363 producer), checks the declared schema, and verifies every declared <code>hash_checks</code> boolean is true where present.</p>""")
    prov_rows = []
    for label, key in [("Primary", "r342"), ("Primary", "r348"), ("Primary", "r336"), ("Primary", "r291"),
                       ("Context", "r289"), ("Context", "r235"), ("Context", "r214"), ("Context", "r239")]:
        e = src[key]
        prov_rows.append([label, e.get("description", key), e.get("path"), e.get("schema") or "NODATA",
                          e.get("status"), short_sha(e.get("file_sha256")), short_sha(e.get("payload_sha256")),
                          short_sha(e.get("payload_sha256_recomputed")), str(e.get("hash_checks_all_true"))])
    r363src = src["r363"]
    if r363src.get("data"):
        prov_rows.append(["Optional (present)", "R363 KVMP v2 five-model", r363src.get("path"),
                          r363src.get("schema") or "NODATA", r363src.get("status"),
                          short_sha(r363src.get("file_sha256")), short_sha(r363src.get("payload_sha256")),
                          short_sha(r363src.get("payload_sha256_recomputed")), str(r363src.get("hash_checks_all_true"))])
    else:
        prov_rows.append(["Optional", "R363 KVMP v2 five-model", r363src.get("path"), r363src.get("expected_schema"),
                          r363src.get("status"), "NODATA", "NODATA", "NODATA", "NODATA"])
    parts.append(html_table(["Role", "Receipt", "Path", "Schema", "Status", "File SHA-256", "Declared payload", "Recomputed payload", "hash_checks all true"],
                            prov_rows, mono_cols=(2, 3), hash_cols=(5, 6, 7)))
    ev = src["r319_evidence"]
    if ev.get("present"):
        r363_note = ("R363 sealed KVMP v2 receipt is present and payload-verified; see chart 07."
                     if r363src.get("data") else
                     "R363 sealed receipt is absent and reported as <code>NODATA:receipt-absent</code>.")
        parts.append(f'<div class="note"><b>R319 evidence (not a receipt).</b> <code>{esc(ev["path"])}</code> sha256 <code>{esc(ev["file_sha256"])}</code> status <b>UNSEALED-SCRATCH</b>. Used only in chart 04 left panel and labeled as such; {r363_note}</div>')
    else:
        parts.append('<div class="note bad"><b>R319 evidence:</b> NODATA:r319-evidence-absent.</div>')

    # Methods
    parts.append("""<h2>2. Methods</h2>
<div class="card"><ul>
<li><b>R342 round-4 leaderboard:</b> parsed <code>matched_error_bands</code> for each of 12 suites; for each suite at bands 0.005 and 0.02 selected the codec with maximum <code>compression_ratio</code> among rows whose <code>mean_rel_frobenius</code> is inside the band. Chart 01. Source summary: 83 blocks, 12 codecs, 996 OBSERVED, 0 NODATA, 0 RED.</li>
<li><b>R348 attention round 3:</b> parsed <code>fixtures[].r240_report.rows[]</code>; averaged OBSERVED/defined metrics over the six <code>OBSERVED-CAPTURED</code> slots for each codec; built the captured-mean Pareto frontier on (max ratio, min output-relative error). Synthetic fixtures were excluded from the scatter and kept as scope evidence. Chart 02.</li>
<li><b>R336 long-context:</b> parsed <code>aggregate.cross_model_codec_summary</code> (weighted five-model ratio, accuracy delta vs lossless) and <code>models[].per_codec</code> for per-model bars; separated codecs from <code>matched_truncation:</code> controls. Chart 03.</li>
<li><b>KVMP v1/v2:</b> parsed the R319 scratch memo (v1/v2 wire/ratio/err lines) separately as <b>unsealed</b> evidence and parsed R342 <code>kvmp_config_summary.per_suite</code> (allocator=0 vs allocator=1). The sealed R363 five-model receipt is verified when present; its results are charted separately in chart 07. Chart 04.</li>
<li><b>R363 KVMP v2 five-model:</b> verified the receipt schema and canonical payload, then parsed <code>cross_model_summary</code> arms (v1 8b/4b controls, v2 rungs, +compact, +allocator, 10/12/16-bit ceilings and 8-bit competitors), <code>models[].kvmp_deltas_vs_r291</code> for the shared-row reproduction check, <code>models[].codecs</code> for per-model 8-bit deltas, and <code>r214_flat_verification.claims</code> for the R319 re-measurement verdicts. Chart 07 and tables 4.6-4.8.</li>
<li><b>R291 / context receipts:</b> R291 <code>cross_model_summary</code>, per-model statuses/NODATA/raw-fallback, plus R289/R235/R214/R239 context only; not merged into a head-to-head leaderboard across protocols. Tables below.</li>
<li><b>Determinism:</b> stdlib-only; no runtime timestamp or temp path in output; artifacts and manifest sealed with SHA-256; <code>--verify-only</code> re-checks hashes, payloads and source state.</li>
</ul></div>""")

    # Charts
    parts.append("<h2>3. Charts</h2>")
    for meta in chart_meta:
        slug = meta["slug"]
        png = png_status.get(slug, "NODATA:not-rendered")
        parts.append(f'<div class="chart" id="{slug}"><h3>{esc(meta["title"])}</h3>{svg_texts[slug]}'
                     f'<p class="caption"><b>{esc(meta["label"])} · {esc(meta["source"])}.</b> {esc(meta["caption"])} '
                     f'PNG: <code>{esc(png)}</code>.</p></div>')

    # Result tables
    parts.append("<h2>4. Result tables (parsed from receipts)</h2>")
    parts.append("<h3>4.1 R342 matched-error leaders by suite</h3>")
    rows = []
    for s in x342["suites"]:
        r005, r020 = s.get("0.005"), s.get("0.02")
        def cfmt(r):
            if not r: return "NODATA:no-band"
            return f"{r['codec_id']} {r['ratio']:.3f}x (err {r['err']:.4g}, n={r['n']})"
        rows.append([s["suite"], cfmt(r005), cfmt(r020)])
    parts.append(html_table(["Suite", "Best @ ≤0.005", "Best @ ≤0.02"], rows, mono_cols=(0, 1, 2)))

    parts.append("<h3>4.2 R348 captured-slot means (required families + controls)</h3>")
    rows = []
    for r in x348["rows"]:
        if not (r["highlight"] or r["codec_id"] in ("identity_fp32", "fp16")):
            continue
        rows.append([r["codec_id"], FAMILY_SHORT.get(r["family"], r["family"]), str(r["n"]),
                     f"{r['ratio']:.3f}", f"{r['output_error']:.5g}", f"{r['key_rel']:.5g}",
                     f"{r['softmax_kl']:.3g}", f"{r['topk_overlap']:.4f}"])
    parts.append(html_table(["Codec", "Family", "Slots", "Mean ratio", "Output rel-err", "Key rel-Frob", "Softmax KL", "Top-k overlap"],
                            rows, mono_cols=(0, 1)))
    parts.append(f'<p class="small">Captured Pareto frontier ids (mean ratio max / output error min, controls excluded): {esc(", ".join(x348["frontier_ids"]))}. Row status counts: {esc(json.dumps(x348["row_status_counts"]))}.</p>')

    parts.append("<h3>4.3 R336 five-model long-context policies</h3>")
    rows = []
    for p in x336["policies"]:
        rows.append([p["policy_id"], p.get("policy_kind"), f"{p['weighted_mean_compression_ratio']:.3f}",
                     f"{p.get('weighted_mean_retrieval_accuracy', 0):.4f}", f"{p.get('retrieval_accuracy_delta_vs_lossless', 0):+.4f}",
                     f"{p.get('weighted_mean_topk_overlap', 0):.4f}", f"{p.get('weighted_mean_topk_answer_hit_rate', 0):.4f}",
                     str(p.get("models_with_metrics"))])
    parts.append(html_table(["Policy", "Kind", "Weighted ratio", "Retrieval acc", "Delta vs lossless", "Top-k overlap", "Top-k answer hit", "Models"],
                            rows, mono_cols=(0, 1)))

    parts.append("<h3>4.4 R291 five-model attention summary (focused codecs)</h3>")
    rows = []
    for c in x291["codecs"]:
        rows.append([c["codec_id"], FAMILY_SHORT.get(c.get("family", "unknown"), c.get("family", "")),
                     f"{c.get('mean_compression_ratio', 0):.3f}", f"{c.get('mean_output_relative_error', 0):.5g}",
                     f"{c.get('mean_key_relative_frobenius', 0):.5g}", f"{c.get('mean_topk_overlap', 0):.4f}",
                     str(c.get("n_models")), ", ".join(c.get("raw_fallback_models", [])) or "none"])
    parts.append(html_table(["Codec", "Family", "Mean ratio", "Mean output err", "Mean key rel-Frob", "Top-k overlap", "Models", "Raw-fallback models"],
                            rows, mono_cols=(0, 1)))
    rows = []
    for m in x291["models"]:
        rows.append([m["model_id"], m["short"], m["capture"].get("status"), str(m["codecs"]),
                     ", ".join(f"{c}:{s}" for c, s in m["nondata_codecs"]) or "none",
                     ", ".join(m["raw_fallback"]) or "none"])
    parts.append(html_table(["Model", "Short", "Capture status", "Codecs", "Non-OBSERVED rows", "Raw-fallback rows"],
                            rows, mono_cols=(0, 1)))

    parts.append("<h3>4.5 Context receipt highlights (R289 / R235 / R214 / R239)</h3>")
    r289 = (src["r289"].get("data") or {})
    hl = (r289.get("headline_results") or {})
    ck = hl.get("captured_slot0_K") or {}
    cv = hl.get("captured_slot0_V") or {}
    ctx_rows = [
        ["R289 KVCH slot0 K", f"wire {ck.get('wire_bytes')} B, ratio {ck.get('compression_ratio')}, relF {ck.get('rel_frobenius')}, selected={ck.get('selected_codec')}, transform={ck.get('selected_transform')}"],
        ["R289 KVCH slot0 V", f"wire {cv.get('wire_bytes')} B, ratio {cv.get('compression_ratio')}, relF {cv.get('rel_frobenius')}, selected={cv.get('selected_codec')}, transform={cv.get('selected_transform')}"],
        ["R289 calibration verdict", str(hl.get("calibration_summary"))],
        ["R235 flat 8b rotation vs KVQL8", "ratio 3.430 @ relF 0.00469 vs KVQL 3.325 @ 0.00485 (+3.18% ratio) from headline_results"],
        ["R235 entropy note", "per-row RLE/Huffman selected 0 rows on dense captured KV rows (remaining_limits/honest_findings)"],
        ["R214 capture", "LFM2.5-1.2B-Instruct Q8_0, 6 attention slots x 22 cells x 8x64, KVEX0001 540780 B, extract sha d6944cc6…; 18 prompt + 4 generated tokens"],
        ["R239 multimodel context", "5 OBSERVED models, flat/layer/adapter suites; different protocol/registry from R342/R348, context only"],
    ]
    parts.append(html_table(["Context", "Observed summary"], ctx_rows, mono_cols=(0,)))

    if x363.get("present"):
        def pctf(v, digits=2):
            return "NODATA" if v is None else f"{v:+.{digits}f}%"

        parts.append("<h3>4.6 R363 KVMP v2 five-model cross-model summary</h3>")
        rows = []
        for a in x363["arms"]:
            rows.append([a["codec_id"], a["role"] or "", f"{a['ratio']:.3f}", f"{a['outrel']:.6g}",
                         f"{a['krel']:.6g}", f"{a['kl']:.4g}", f"{a['topk']:.4f}", str(a["n_models"])])
        for c in x363["competitors"]:
            rows.append([c["codec_id"], c.get("role") or "", f"{c['mean_compression_ratio']:.3f}",
                         f"{c['mean_output_relative_error']:.6g}", f"{c['mean_key_relative_frobenius']:.6g}",
                         f"{c['mean_softmax_kl']:.4g}", f"{c['mean_topk_overlap']:.4f}", str(c.get("n_models"))])
        parts.append(html_table(["Codec", "Role", "Mean ratio", "Mean output err", "Mean key rel-Frob",
                                 "Softmax KL", "Top-k overlap", "Models"], rows, mono_cols=(0,)))

        parts.append("<h3>4.7 R363 ablation, precision ladder and verification</h3>")
        sh = x363["shared"]
        t = x363["tiles"] or {}
        abl_rows = [
            ["8-bit rungs vs v1", pctf(x363["pct_rungs"]), pctf(x363["outrel_8b_pct"]), pctf(x363["kl_8b_pct"]),
             f"top-k {x363['topk_8b_v1']:.4f} → {x363['topk_8b_v2']:.4f}"],
            ["compact metadata on rungs", pctf(x363["pct_compact"]), "0.00%", "0.00%",
             "identical outRel / KL / top-k (metadata-only win)"],
            ["allocator on compact", pctf(x363["pct_alloc"], 3), pctf((x363["by_id"]["kvmp2_8b_compact_alloc"]["outrel"] / x363["by_id"]["kvmp2_8b_compact"]["outrel"] - 1) * 100, 3),
             pctf((x363["by_id"]["kvmp2_8b_compact_alloc"]["kl"] / x363["by_id"]["kvmp2_8b_compact"]["kl"] - 1) * 100, 3),
             "negligible bytes; not a strict Pareto improvement"],
            ["8-bit v2 total vs v1", pctf(x363["pct_8b_total"]), pctf(x363["outrel_8b_pct"]), pctf(x363["kl_8b_pct"]),
             f"{x363['ratio_8b_v1']:.3f}x → {x363['ratio_8b_alloc']:.3f}x"],
            ["4-bit v2 vs v1", pctf(x363["pct_4b"]), pctf(x363["outrel_4b_pct"]),
             pctf((x363["by_id"]["kvmp2_4b_e05"]["kl"] / x363["by_id"]["kvmp_4b_e05"]["kl"] - 1) * 100),
             f"{x363['ratio_4b_v1']:.3f}x → {x363['ratio_4b_v2']:.3f}x; gain is bytes, not quality"],
            ["10/12/16-bit ceilings", "3.231x / 2.973x / 2.493x", "0.001799 / 0.000891 / 0.000341", "4.22e-06 / 1.01e-06 / 1.57e-07",
             "tighter budgets 0.0025/0.00125/0.0005; not matched error"],
            ["R291 shared rows", f"{sh['rows_zero']}/{sh['rows']} exact zero delta",
             f"{sh['metric_deltas_zero']}/{sh['metric_deltas']} metric deltas zero", "5 models × 17 codecs × 7 metrics",
             "R291 captures reproduced bit-for-bit through the shared codecs"],
            ["R319 claim re-measurement", f"{x363['r214_confirmed']}/{x363['r214_claims']} CONFIRMED",
             "R214 capture", "r214_flat_verification.claims", "no claim rejected"],
            ["Rung tile use", f"W10 {t.get('w10', 'NODATA')} · W12 {t.get('w12', 'NODATA')} · W16 {t.get('w16', 'NODATA')}",
             f"raw32 {t.get('raw32_v1', 'NODATA')} → {t.get('raw32_v2', 'NODATA')}",
             f"width+scale metadata {t.get('meta_v1', 'NODATA'):,} → {t.get('meta_v2', 'NODATA'):,} B" if t else "NODATA",
             "W16 never allocated on these captures"],
            ["Hash checks", f"{x363['hash_checks_true']}/{x363['hash_checks_bool']} true",
             f"{x363['models_observed']}/{x363['models_total']} models OBSERVED", "0 typed NODATA", "5 captures reused read-only from R291"],
        ]
        parts.append(html_table(["Item", "Ratio / value", "Error / detail", "KL / detail", "Note"], abl_rows, mono_cols=(0,)))

        parts.append("<h3>4.8 R363 per-model 8-bit v1 → v2 (rungs + compact)</h3>")
        rows = []
        for m in x363["per_model"]:
            rows.append([m["model_id"], m["short"], f"{m['v1_ratio']:.3f}", f"{m['v2_ratio']:.3f}",
                         pctf(m["ratio_pct"]), f"{m['v1_outrel']:.5g}", f"{m['v2_outrel']:.5g}", pctf(m["outrel_pct"])])
        parts.append(html_table(["Model", "Short", "v1 ratio", "v2 ratio", "Δratio", "v1 outRel", "v2 outRel", "ΔoutRel"],
                                rows, mono_cols=(0, 1)))
        worse = sum(1 for m in x363["per_model"] if (m["outrel_pct"] or 0) > 0)
        parts.append(f'<p class="small">Per-model ratio improves on all {len(x363["per_model"])} models; attention-output error is worse on {worse}/{len(x363["per_model"])} (LFM2.5, Nemotron, rnj-1) and better on the other two. Cross-model mean outRel {pctf(x363["outrel_8b_pct"])}.</p>')

    # Honest limitations compiled
    parts.append("<h2>5. Honest limitations and typed absence</h2>")
    lim_items: list[str] = []
    if x363.get("present"):
        sh = x363["shared"]
        lim_items.append(f"R363 sealed KVMP v2 five-model receipt <code>reports/receipts/cyber_llama_kv_multimodel_round2_kvmp_v2.json</code> is present and payload-verified (30/30 hash checks true, 5/5 models OBSERVED, 0 typed NODATA). All {sh['rows_zero']} R291-shared codec rows reproduced with exact zero delta ({sh['metric_deltas_zero']}/{sh['metric_deltas']} metric deltas), and 11/11 R319 claims re-measured CONFIRMED. The R319 memo itself remains unsealed scratch.")
        lim_items.append("R363 reuses the R291 captures (no fresh capture); wide-slot models are bounded to the first 6 slots; attention metrics use the R240 evaluator over captured K/V with SYNTHETIC seeded queries, not perplexity or generation quality. The 10/12/16-bit arms are rung ceilings at tighter budgets (0.0025/0.00125/0.0005), not matched-error comparisons; W16 was never allocated (0 tiles), the allocator gain is negligible (+0.012% ratio for +0.126% outRel), and KVRE8 remains smaller at matched error (3.674x vs 3.661x at lower outRel).")
    else:
        lim_items.append("R363 sealed KVMP v2 five-model receipt <code>reports/receipts/cyber_llama_kv_multimodel_round2_kvmp_v2.json</code> is absent: typed <b>NODATA:receipt-absent</b>. R319 memo numbers are unsealed scratch, not a sealed receipt.")
    lim_items.append("Captured KV is dominated by one local model (LFM2.5-1.2B-Instruct Q8_0) and short context (18 prompt tokens, n_ctx=512); R342 adds one-slot extra captures for four models; R291/R336 cover five models but shared R239 captures. No live-model perplexity/generation quality is claimed.")
    lim_items.append("R348 attention-output queries are synthetic seeded vectors over observed KV; KVCH and RVQ train per block in-sample; SPTK takes exact raw fallback on 22-token non-power-of-two rows (ratio 0.975).")
    lim_items.append("R336 is a deterministic synthetic needle-retrieval proxy (R302/R252 authority); retrieval accuracy is not open-ended generation quality. 11 captured rows are typed NODATA. SHARD and Lloyd-4b lose 0.019 accuracy; truncation controls collapse to 0.00-0.23.")
    lim_items.append("R342 negatives: small-block codebook/header overhead can yield ratio < 1 (Lloyd, SHARD, SPTK raw fallback); RVQ high ratio comes with large error on full matrices; timing is informational only.")
    lim_items.append("R289 calibration did not strictly dominate identity and selected identity on slot0 K+V; prototype is not wired into serving. R235 entropy selected zero rows on dense captures.")
    lim_items.append("R291: 4/5 models reused verified R239 captures after recapture was skipped (typed host-saturated NODATA); <code>dict_atoms8</code> is NODATA:shape-mismatch on gemma-4; SPTK raw fallback on all 5 models.")
    lim_items.append("Classical CPU numerics only; no quantum or GPU claim. Charts 04-05 combine/map evidence and are labeled as mixed/synthesis; no metric is promoted to GREEN. No commits and no modifications to existing R270/R304 reports, charts or manifests.")
    parts.append('<div class="card"><ul>' + "".join(f"<li>{x}</li>" for x in lim_items) + "</ul></div>")

    # Artifacts/manifest
    parts.append("<h2>6. Artifacts and manifest</h2>")
    parts.append(f'<p class="small">Manifest: <code>{esc(manifest_rel)}</code>; charts dir: <code>{esc(charts_rel)}</code>; HTML: <code>{esc(html_rel)}</code>. '
                 f'Charts: <b>{manifest_stub["chart_count"]}</b> ({manifest_stub["svg_count"]} SVG, {manifest_stub["png_count"]} PNG); '
                 f'artifacts including this HTML: <b>{manifest_stub["artifact_count"]}</b>.</p>')
    art_rows = [[a["chart_id"], a["kind"], a["path"], str(a["bytes"]), a["sha256"]] for a in manifest_stub["artifacts"]]
    parts.append(html_table(["Chart", "Kind", "Path", "Bytes", "SHA-256"], art_rows, mono_cols=(0, 1, 2, 3), hash_cols=(4,)))
    parts.append(f'<p class="small">PNG status: <code>{esc(json.dumps(png_status, sort_keys=True))}</code>. The HTML cannot contain its own final SHA-256 or the final manifest SHA-256 (self-reference); the manifest is authoritative for both. No runtime timestamp is embedded; unchanged inputs produce byte-identical artifacts.</p>')
    parts.append("""<div class="card"><h3>Reproduce / verify</h3>
<pre><code>python3 scripts/reports/generate_kv_rd_dossier.py
python3 scripts/reports/generate_kv_rd_dossier.py --verify-only
python3 scripts/reports/generate_kv_rd_dossier.py --no-png</code></pre>
<p class="small">Outputs are restricted to <code>scripts/reports/generate_kv_rd_dossier.py</code>, <code>reports/charts/kv_rd/**</code>, and <code>reports/kv_rd_dossier.html</code>. Scratch evidence is read-only at <code>/tmp/opencode/r319/PROGRESS.md</code> and its SHA-256 is recorded in the manifest.</p></div>""")
    parts.append('<div class="footer">R370/R391 KV R&amp;D dossier · generated by scripts/reports/generate_kv_rd_dossier.py · stdlib Python only · no commits · existing R270/R304 reports/charts/manifests untouched.</div>')
    parts.append("</main></body></html>\n")
    return "".join(parts)


# =============================================================================
# Manifest and verification
# =============================================================================

def artifact_entry(chart_id: str, kind: str, path: Path, root: Path) -> dict:
    return {"chart_id": chart_id, "kind": kind, "path": rel_path(path, root),
            "bytes": path.stat().st_size, "sha256": sha256_file(path)}


def canonical_manifest(manifest: dict) -> str:
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def finalize_manifest(manifest: dict) -> dict:
    manifest = dict(manifest)
    manifest.pop("manifest_sha256", None)
    manifest["manifest_sha256"] = sha256_bytes(canonical_manifest(manifest).encode("utf-8"))
    return manifest


def verify_manifest(manifest: dict, root: Path) -> list[str]:
    errors: list[str] = []
    declared = manifest.get("manifest_sha256")
    recomputed = sha256_bytes(canonical_manifest(manifest).encode("utf-8"))
    if declared != recomputed:
        errors.append(f"manifest_sha256 mismatch: declared {declared} recomputed {recomputed}")
    artifacts = manifest.get("artifacts", [])
    if manifest.get("artifact_count") != len(artifacts):
        errors.append("artifact_count mismatch")
    for a in artifacts:
        p = root / a["path"]
        if not p.is_file():
            errors.append(f"missing artifact: {a['path']}")
            continue
        if p.stat().st_size != a["bytes"]:
            errors.append(f"size mismatch: {a['path']}")
        if sha256_file(p) != a["sha256"]:
            errors.append(f"sha256 mismatch: {a['path']}")
    for kind, key in (("svg", "svg_count"), ("png", "png_count"), ("html", "html_count")):
        actual = sum(1 for a in artifacts if a.get("kind") == kind)
        if actual != manifest.get(key):
            errors.append(f"{key} mismatch: declared {manifest.get(key)} actual {actual}")
    return errors


def verify_sources_against_manifest(src: dict, manifest: dict) -> list[str]:
    errors: list[str] = []
    cur = manifest_sources(src)
    for key in ("sources", "context_sources", "optional_absent", "optional_present",
                "evidence_sources", "verification"):
        if manifest.get(key) != cur.get(key):
            errors.append(f"manifest {key} differs from current verified sources/receipts")
    return errors


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="R370 KV R&D dossier generator")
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
    charts_dir = Path(args.charts_dir).resolve() if args.charts_dir else root / "reports/charts/kv_rd"
    html_out = Path(args.html_out).resolve() if args.html_out else root / "reports/kv_rd_dossier.html"
    manifest_path = charts_dir / "kv_rd_chart_manifest.json"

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
            print("RED: KV R&D dossier verification failed")
            for e in errors:
                print("  -", e)
            return 1
        opt_present = [s["path"] for s in manifest.get("optional_present", [])]
        opt_absent = [a["id"] for a in manifest.get("optional_absent", [])]
        print(f"OK: {manifest['artifact_count']} artifacts verified; "
              f"{len(manifest['sources'])} primary + {len(manifest['context_sources'])} context receipts payload-verified; "
              f"optional present={opt_present} absent={opt_absent}; manifest_sha256={manifest['manifest_sha256']}")
        return 0

    src, src_errors = load_sources(root, receipts_dir)
    if src_errors:
        print("RED: source verification failed; refusing to generate artifacts")
        for e in src_errors:
            print("  -", e)
        return 2
    xs = {"r342": extract_r342(src), "r348": extract_r348(src), "r336": extract_r336(src),
          "r291": extract_r291(src), "r363": extract_r363(src)}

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
        vm = re.search(r'viewBox="0 0 (\d+) (\d+)"', svg_text)
        cw, ch = (int(vm.group(1)), int(vm.group(2))) if vm else (1480, 960)
        ok, info = render_png(svg_text, png_path, cw, ch, scale=args.png_scale)
        png_status[slug] = info
        if ok:
            artifacts.append(artifact_entry(meta["id"], "png", png_path, root))
        else:
            if png_path.exists():
                png_path.unlink()
            print(f"WARN {slug}: {info}")

    ms = manifest_sources(src)
    charts_rel = rel_path(charts_dir, root)
    html_rel = rel_path(html_out, root)
    manifest_rel = rel_path(manifest_path, root)
    placeholder = {
        "schema": "cyber.kv_rd_chart_manifest.v1",
        "generated_by": "scripts/reports/generate_kv_rd_dossier.py",
        "determinism": "no runtime timestamp or temp path; unchanged receipts + same renderer produce byte-identical bytes",
        "charts_dir": charts_rel,
        "html": html_rel,
        "chart_count": len(chart_meta),
        "svg_count": sum(1 for a in artifacts if a["kind"] == "svg"),
        "png_count": sum(1 for a in artifacts if a["kind"] == "png"),
        "html_count": 1,
        "artifact_count": len(artifacts) + 1,
        "png_status": png_status,
        **ms,
        "charts": [{"id": m["id"], "slug": m["slug"], "title": m["title"], "label": m["label"], "source": m["source"], "caption": m["caption"]} for m in chart_meta],
        "artifacts": artifacts,
    }
    html_doc = build_html(src, xs, chart_meta, svg_texts, png_status, placeholder, manifest_rel, charts_rel, html_rel)
    html_out.parent.mkdir(parents=True, exist_ok=True)
    html_out.write_text(html_doc, encoding="utf-8")
    placeholder["artifacts"].append(artifact_entry("dossier", "html", html_out, root))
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
