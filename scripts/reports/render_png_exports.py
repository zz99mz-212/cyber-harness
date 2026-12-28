#!/usr/bin/env python3
"""
render_png_exports.py - High-fidelity 2x retina SVG -> PNG exporter and integrity verifier.

Primary renderer:
  Headless Google Chrome (--headless=new) reading exact SVG viewBox dimensions
  so gradients, fonts, filters, and text render with crisp 2x device-scale fidelity
  and zero clipping.

Automatic fallback chain:
  1. rsvg-convert
  2. cairosvg (Python package, if installed)
  3. ImageMagick (magick / convert)

Also provides verify_png_file(path, min_width=1400) checking the 8-byte PNG
magic signature, IHDR width/height/bit_depth, and minimum file size (> 8 KB).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MIN_PNG_BYTES = 8192

VIEWBOX_RE = re.compile(
    r'viewBox\s*=\s*["\']\s*([+-]?\d*\.?\d+(?:[eE][+-]?\d+)?)'
    r'[\s,]+([+-]?\d*\.?\d+(?:[eE][+-]?\d+)?)'
    r'[\s,]+([+-]?\d*\.?\d+(?:[eE][+-]?\d+)?)'
    r'[\s,]+([+-]?\d*\.?\d+(?:[eE][+-]?\d+)?)\s*["\']'
)
WIDTH_ATTR_RE = re.compile(r'<svg[^>]*\bwidth\s*=\s*["\']\s*(\d+(?:\.\d+)?)(?:px)?\s*["\']')
HEIGHT_ATTR_RE = re.compile(r'<svg[^>]*\bheight\s*=\s*["\']\s*(\d+(?:\.\d+)?)(?:px)?\s*["\']')
XML_PROLOG_RE = re.compile(r'^\s*(?:<\?xml[^>]*\?>\s*)?(?:<!DOCTYPE[^>]*>\s*)?', re.IGNORECASE)


def parse_svg_viewbox(svg_text: str) -> tuple[float, float]:
    """Return (width, height) from SVG viewBox, falling back to numeric width/height attrs."""
    m = VIEWBOX_RE.search(svg_text[:4096])
    if m:
        w = float(m.group(3))
        h = float(m.group(4))
        if w > 0 and h > 0:
            return w, h
    mw = WIDTH_ATTR_RE.search(svg_text[:4096])
    mh = HEIGHT_ATTR_RE.search(svg_text[:4096])
    if mw and mh:
        w = float(mw.group(1))
        h = float(mh.group(1))
        if w > 0 and h > 0:
            return w, h
    raise ValueError("Unable to determine positive SVG dimensions from viewBox or width/height attributes")


def verify_png_file(path: str | Path, min_width: int = 1400, min_bytes: int = MIN_PNG_BYTES) -> dict[str, Any]:
    """Programmatically verify PNG magic bytes, IHDR dimensions, and non-trivial file size."""
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"PNG file does not exist: {p}")
    size = p.stat().st_size
    if size <= min_bytes:
        raise ValueError(f"PNG file too small ({size} bytes <= {min_bytes} bytes): {p}")
    with p.open("rb") as fh:
        header = fh.read(33)
    if len(header) < 29:
        raise ValueError(f"PNG file truncated ({len(header)} bytes): {p}")
    if header[:8] != PNG_SIGNATURE:
        raise ValueError(f"Invalid PNG magic signature in {p}: {header[:8]!r}")
    ihdr_len = struct.unpack(">I", header[8:12])[0]
    ihdr_type = header[12:16]
    if ihdr_len != 13 or ihdr_type != b"IHDR":
        raise ValueError(f"Invalid PNG IHDR chunk in {p}: len={ihdr_len}, type={ihdr_type!r}")
    width, height, bit_depth, color_type, compression, filter_method, interlace = struct.unpack(
        ">IIBBBBB", header[16:29]
    )
    if width < min_width:
        raise ValueError(f"PNG width {width}px < required min_width {min_width}px in {p}")
    if height <= 0:
        raise ValueError(f"Invalid PNG height {height}px in {p}")
    return {
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "bytes": size,
        "renderer": "verified",
    }


def _find_chrome_binary() -> str | None:
    preferred = "/usr/bin/google-chrome"
    if os.path.isfile(preferred) and os.access(preferred, os.X_OK):
        return preferred
    for cand in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(cand)
        if found:
            return found
    return None


def _build_html_wrapper(svg_text: str, win_w: int, win_h: int, bg: str = "#0b101b") -> str:
    body_svg = XML_PROLOG_RE.sub("", svg_text, count=1)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8"/>\n'
        "<style>\n"
        f"  html, body {{ margin: 0; padding: 0; width: {win_w}px; height: {win_h}px; "
        f"overflow: hidden; background: {bg}; }}\n"
        f"  .frame {{ width: {win_w}px; height: {win_h}px; margin: 0; padding: 0; overflow: hidden; }}\n"
        f"  .frame > svg {{ width: {win_w}px !important; height: {win_h}px !important; display: block; border-radius: 0 !important; }}\n"
        "</style>\n"
        "</head>\n"
        f'<body><div class="frame">{body_svg}</div></body>\n'
        "</html>\n"
    )


def _render_with_chrome(
    chrome_bin: str,
    svg_text: str,
    png_path: Path,
    win_w: int,
    win_h: int,
    scale: int,
) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="cyber_svg2png_") as tmpdir:
        tmp = Path(tmpdir)
        wrapper = tmp / "chart.html"
        profile_dir = tmp / "chrome_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        wrapper.write_text(_build_html_wrapper(svg_text, win_w, win_h), encoding="utf-8")
        cmd = [
            chrome_bin,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--hide-scrollbars",
            "--disable-dev-shm-usage",
            "--disable-extensions",
            "--disable-background-networking",
            "--no-first-run",
            f"--user-data-dir={profile_dir}",
            f"--force-device-scale-factor={scale}",
            f"--window-size={win_w},{win_h}",
            f"--screenshot={png_path.resolve()}",
            wrapper.resolve().as_uri(),
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            if proc.returncode != 0:
                return False, f"chrome rc={proc.returncode}: {proc.stderr.strip()[:300]}"
            if not png_path.is_file() or png_path.stat().st_size == 0:
                return False, "chrome produced no PNG file"
            return True, f"google-chrome ({scale}x)"
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"chrome error: {exc}"


def _render_with_rsvg(svg_path: Path, png_path: Path, out_w: int, out_h: int) -> tuple[bool, str]:
    rsvg = shutil.which("rsvg-convert")
    if not rsvg:
        return False, "rsvg-convert not found"
    try:
        proc = subprocess.run(
            [rsvg, "-w", str(out_w), "-h", str(out_h), "-o", str(png_path), str(svg_path)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode == 0 and png_path.is_file() and png_path.stat().st_size > 0:
            return True, "rsvg-convert"
        return False, f"rsvg-convert rc={proc.returncode}: {proc.stderr.strip()[:200]}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"rsvg-convert error: {exc}"


def _render_with_cairosvg(svg_path: Path, png_path: Path, out_w: int, out_h: int) -> tuple[bool, str]:
    try:
        import cairosvg  # type: ignore
    except ImportError:
        return False, "cairosvg not installed"
    try:
        cairosvg.svg2png(
            url=str(svg_path),
            write_to=str(png_path),
            output_width=out_w,
            output_height=out_h,
        )
        if png_path.is_file() and png_path.stat().st_size > 0:
            return True, "cairosvg"
        return False, "cairosvg produced no output"
    except Exception as exc:  # noqa: BLE001
        return False, f"cairosvg error: {exc}"


def _render_with_imagemagick(svg_path: Path, png_path: Path, out_w: int, out_h: int, scale: int) -> tuple[bool, str]:
    magick = shutil.which("magick") or shutil.which("convert")
    if not magick:
        return False, "imagemagick not found"
    density = max(96, int(96 * scale * 2))
    cmd = [
        magick,
        "-background", "#0b101b",
        "-density", str(density),
        str(svg_path),
        "-resize", f"{out_w}x{out_h}!",
        str(png_path),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45, check=False)
        if proc.returncode == 0 and png_path.is_file() and png_path.stat().st_size > 0:
            return True, Path(magick).name
        return False, f"{Path(magick).name} rc={proc.returncode}: {proc.stderr.strip()[:200]}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"imagemagick error: {exc}"


def export_svg_to_png(
    svg_path: str | Path,
    png_path: str | Path,
    scale: int = 2,
    width: int | None = 1400,
    height: int | None = None,
    min_width: int = 1400,
) -> dict[str, Any]:
    """
    Export an SVG file to a crisp high-DPI PNG and verify PNG integrity.

    Returns dict: {"width": int, "height": int, "bit_depth": int, "bytes": int, "renderer": str}.
    """
    sp = Path(svg_path)
    pp = Path(png_path)
    if not sp.is_file():
        raise FileNotFoundError(f"SVG file not found: {sp}")
    if scale < 1:
        raise ValueError(f"scale must be >= 1, got {scale}")

    svg_text = sp.read_text(encoding="utf-8")
    vb_w, vb_h = parse_svg_viewbox(svg_text)

    if width is not None and height is not None:
        win_w, win_h = int(round(width)), int(round(height))
    elif width is not None:
        win_w = int(round(width))
        win_h = max(1, int(round(width * vb_h / vb_w)))
    elif height is not None:
        win_h = int(round(height))
        win_w = max(1, int(round(height * vb_w / vb_h)))
    else:
        win_w, win_h = int(round(vb_w)), int(round(vb_h))

    out_w = win_w * scale
    out_h = win_h * scale
    pp.parent.mkdir(parents=True, exist_ok=True)
    if pp.exists():
        pp.unlink()

    errors: list[str] = []
    renderer_used = ""

    chrome = _find_chrome_binary()
    if chrome:
        ok, info = _render_with_chrome(chrome, svg_text, pp, win_w, win_h, scale)
        if ok:
            renderer_used = info
        else:
            errors.append(info)
    else:
        errors.append("google-chrome not found")

    if not renderer_used:
        for fn in (
            lambda: _render_with_rsvg(sp, pp, out_w, out_h),
            lambda: _render_with_cairosvg(sp, pp, out_w, out_h),
            lambda: _render_with_imagemagick(sp, pp, out_w, out_h, scale),
        ):
            ok, info = fn()
            if ok:
                renderer_used = info
                break
            errors.append(info)

    if not renderer_used:
        raise RuntimeError(f"All SVG->PNG renderers failed for {sp}: " + " | ".join(errors))

    effective_min_w = min(min_width, out_w) if min_width > out_w else min_width
    meta = verify_png_file(pp, min_width=effective_min_w)
    meta["renderer"] = renderer_used
    meta["source_svg"] = str(sp)
    meta["png_path"] = str(pp)
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description="Export SVG charts to verified 2x retina PNGs via headless Chrome.")
    parser.add_argument("--svg", help="Single input SVG path")
    parser.add_argument("--png", help="Single output PNG path")
    parser.add_argument("--svg-dir", default="reports/charts/svg", help="Input directory of *.svg files")
    parser.add_argument("--png-dir", default="reports/charts/png", help="Output directory for *.png files")
    parser.add_argument("--scale", type=int, default=2, help="Device scale factor (default: 2)")
    parser.add_argument("--width", type=int, default=1400, help="Logical viewport width in CSS px (default: 1400)")
    parser.add_argument("--height", type=int, default=None, help="Optional fixed logical height in CSS px")
    parser.add_argument("--min-width", type=int, default=1400, help="Minimum verified PNG pixel width (default: 1400)")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    args = parser.parse_args()

    results: list[dict[str, Any]] = []
    if args.svg:
        out_png = Path(args.png) if args.png else Path(args.svg).with_suffix(".png")
        meta = export_svg_to_png(args.svg, out_png, scale=args.scale, width=args.width, height=args.height, min_width=args.min_width)
        results.append(meta)
        if not args.json:
            print(f"[PNG] {meta['png_path']} · {meta['width']}x{meta['height']}px · {meta['bytes']} B · {meta['renderer']}")
    else:
        svg_dir = Path(args.svg_dir)
        png_dir = Path(args.png_dir)
        if not svg_dir.is_dir():
            raise SystemExit(f"ERROR: SVG directory not found: {svg_dir}")
        svgs = sorted(svg_dir.glob("*.svg"))
        if not svgs:
            raise SystemExit(f"ERROR: No *.svg files found in {svg_dir}")
        png_dir.mkdir(parents=True, exist_ok=True)
        for sp in svgs:
            out_png = png_dir / (sp.stem + ".png")
            meta = export_svg_to_png(sp, out_png, scale=args.scale, width=args.width, height=args.height, min_width=args.min_width)
            results.append(meta)
            if not args.json:
                print(f"[PNG] {meta['png_path']} · {meta['width']}x{meta['height']}px · {meta['bytes']} B · {meta['renderer']}")

    if args.json:
        print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
