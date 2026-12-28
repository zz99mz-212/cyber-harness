#!/usr/bin/env python3
"""run_gui_runtime_gate.py - Plan 10 GUI runtime gate (headless render, SLO, WCAG, images).

Closes the three runtime NODATA checks left by the static gate
(scripts/verify/gui_gate_artifacts.py -> reports/gui_gate/gui_gate_status.json):

  gui_runtime_headless_render
  gui_runtime_slo_measurement
  gui_screenshots_and_golden_images

It runs the *existing* CPU-only Avalonia.Headless tests with `dotnet test --no-build`
(no source edits, no GPU inference), in bounded private scratch under /tmp/opencode:

  * GuiSloReceiptEmit                      -> frame/RSS/VRAM/WCAG/Dyson 50k receipt
  * HeadlessVisionQaGoldenTests live case  -> real MainWindow render at 1920x1080
                                             and 2560x1440, automation audit,
                                             frame latency, test-time golden PNGs
  * HeadlessVisionQaTests accessibility    -> named controls + keyboard traversal
  * HeadlessVisionQaTests token palette    -> WCAG 2.2 / APCA pairs
  * HeadlessVisionQaTests frame/RSS SLO    -> pre-registered p95 + RSS budget

When Xvfb and an X capture tool are installed it also launches the built cockpit
under a private Xvfb display and captures the compositor root window. That is a
live-window screenshot, not a golden: it is recorded with its own SHA-256 and is
allowed to be timing-dependent.

It writes ONLY:
  reports/gui_gate/runtime/**                     (PNGs, logs, measured SLO JSON)
  reports/receipts/cyber_harness_gui_runtime_gate.json

The receipt is canonical JSON (sort_keys, compact separators, UTF-8) sealed with
SHA-256 over the payload minus the `seal` object. `--verify` recomputes the seal
and every artifact hash: a mutated byte is TAMPER. It never writes a bare pass
token, never invents a number, and every unmeasured field is NODATA:<reason>.

Exit codes:
  0  receipt written (or verify OK)
  1  a runtime leg failed / stale test assembly (receipt is still written)
  2  dotnet or the test project is missing (receipt is still written)
  3  verify found a tampered/missing artifact or a broken seal
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEFAULT_RECEIPT = REPO / "reports" / "receipts" / "cyber_harness_gui_runtime_gate.json"
DEFAULT_RUNTIME_DIR = REPO / "reports" / "gui_gate" / "runtime"
TEST_PROJ = REPO / "gui" / "avalonia" / "Tests" / "TestProject.csproj"
TEST_DLL = REPO / "gui/avalonia/Tests/bin/Debug/net10.0/TestProject.dll"
APP_DLL = REPO / "gui/avalonia/bin/Debug/net10.0/CyberMissionControl.dll"
APP_BIN = REPO / "gui/avalonia/bin/Debug/net10.0/CyberMissionControl"

SCHEMA = "cyber.gui_runtime_gate.receipt.v1"
PRODUCER = "scripts.verify.run_gui_runtime_gate"
JUDGE = "cyber.control.operator"
CANONICALIZATION = "json sort_keys=true separators=(',',':') ensure_ascii=false"

LIMITS = {
    "private_build_timeout_s": 300,
    "slo_command_timeout_s": 300,
    "suite_command_timeout_s": 600,
    "xvfb_capture_timeout_s": 40,
    "frame_p95_budget_ms": 250.0,
    "frame_p99_plan_target_ms": 50.0,
    "rss_budget_mib": 300,
    "dyson_target_nodes": 50000,
    "golden_rerender_ssim_floor": 0.95,
    "golden_rerender_max_changed_fraction": 0.02,
    "wcag_aa_normal_text_ratio": 4.5,
    "wcag_aa_large_text_ratio": 3.0,
    "apca_large_text_floor": 45,
    "resolutions": ["1920x1080", "2560x1440"],
}

SUITE_FILTER = (
    "FullyQualifiedName~LiveDbAndRingFixture_AtBothResolutions"
    "|FullyQualifiedName~Accessibility_RealTreeHasNamedInteractiveControls"
    "|FullyQualifiedName~TokenPalette_MeetsWcag22"
    "|FullyQualifiedName~FrameLatency_AndRss_MeetPreRegisteredSlo"
    "|FullyQualifiedName~VramProbe_PerProcessIsMeasuredOrTypedNoData_NeverZeroFabricated"
    "|FullyQualifiedName~VramProbe_ParsesUnits_DeduplicatesClientFds_AndFailsClosed"
    "|FullyQualifiedName~Dyson50kTabularEquivalent_HasAccessibleNameEightLayerTable_NoSilentLodDrop"
    "|FullyQualifiedName~Dyson50kPointCache_HitsSteadyFrames_AndInvalidatesOnSizeOrBudget"
)


# --------------------------------------------------------------------- helpers


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def png_size(path: Path) -> tuple[int, int] | str:
    try:
        raw = path.read_bytes()[:24]
        if raw[:8] != b"\x89PNG\r\n\x1a\n" or raw[12:16] != b"IHDR":
            return "NODATA:not-a-png"
        return int.from_bytes(raw[16:20], "big"), int.from_bytes(raw[20:24], "big")
    except OSError as exc:
        return f"NODATA:png-read-failed:{exc}"


def image_stats(path: Path) -> dict:
    """Distinct-colour count + mean via ImageMagick; a 1-colour black PNG is blank."""
    tool = shutil.which("identify")
    if not tool:
        return {"status": "NODATA:identify-missing"}
    try:
        proc = subprocess.run(
            [tool, "-format", "%k %[fx:mean]", str(path)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if proc.returncode != 0:
            return {"status": f"NODATA:identify-failed:rc={proc.returncode}"}
        parts = proc.stdout.split()
        colors = int(parts[0])
        mean = float(parts[1])
        return {
            "status": "Observed",
            "distinct_colors": colors,
            "mean": round(mean, 6),
            "blank": colors <= 1 or mean == 0.0,
        }
    except (OSError, subprocess.TimeoutExpired, ValueError, IndexError) as exc:
        return {"status": f"NODATA:identify-error:{exc}"}


def rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO))
    except ValueError:
        return str(path)


def tail(text_path: Path, lines: int = 4, width: int = 300) -> str:
    try:
        rows = text_path.read_text(errors="replace").splitlines()
    except OSError:
        return ""
    return " ".join(rows[-lines:])[:width]


def run_logged(
    command: list[str], env: dict[str, str], timeout_s: int, log_path: Path
) -> dict:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    timed_out = False
    rc = -1
    with log_path.open("wb") as log:
        try:
            proc = subprocess.run(
                command,
                cwd=REPO,
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=timeout_s,
            )
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            rc = 124
        except OSError as exc:
            log.write(f"\nNODATA:spawn-failed:{exc}\n".encode())
            rc = 127
    return {
        "command": command,
        "rc": rc,
        "timed_out": timed_out,
        "duration_s": round(time.monotonic() - started, 3),
        "timeout_s": timeout_s,
        "log_path": rel(log_path),
        "log_sha256": sha256_file(log_path),
    }


def newest_source_mtime() -> tuple[float, str]:
    newest = (0.0, "NODATA:no-sources")
    for path in (REPO / "gui" / "avalonia").rglob("*"):
        if not path.is_file() or path.suffix not in {".cs", ".csproj", ".axaml"}:
            continue
        parts = set(path.parts)
        if "bin" in parts or "obj" in parts:
            continue
        mtime = path.stat().st_mtime
        if mtime > newest[0]:
            newest = (mtime, rel(path))
    return newest


def parse_png_artifacts(dirs: list[Path]) -> list[Path]:
    found: list[Path] = []
    for directory in dirs:
        found.extend(sorted(directory.glob("*.png")))
    return found


def find_free_display(start: int = 77, stop: int = 99) -> int | None:
    for number in range(start, stop + 1):
        if not Path(f"/tmp/.X{number}-lock").exists():
            return number
    return None


def git_head_sha() -> str:
    """HEAD commit of the measured tree, marked dirty when the GUI sources differ.

    The SLO emitter records this instead of NODATA:head-unknown. A dirty marker is
    honest: the receipt names the commit the run was based on, and says the working
    tree was not that commit.
    """
    try:
        head = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if head.returncode != 0 or not head.stdout.strip():
            return "NODATA:not-a-git-checkout"
        sha = head.stdout.strip()
        dirty = subprocess.run(
            ["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=no", "--",
             "gui/avalonia", "scripts/verify/run_gui_runtime_gate.py"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        return sha + ("-dirty" if dirty.stdout.strip() else "")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"NODATA:git-head-probe-failed:{exc}"


# ----------------------------------------------------------------------- gate


def build_receipt(args: argparse.Namespace) -> tuple[dict, int]:
    load_start = os.getloadavg() if hasattr(os, "getloadavg") else None
    scratch = Path(tempfile.mkdtemp(prefix="gui_runtime_gate.", dir="/tmp/opencode"))
    runtime_dir = Path(args.runtime_dir)
    runtime_dir.mkdir(parents=True, exist_ok=True)
    logs_dir = runtime_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["DOTNET_ROOT"] = str(Path.home() / ".dotnet")
    env["PATH"] = f"{env['DOTNET_ROOT']}:{env.get('PATH', '')}"
    head_sha = git_head_sha()
    # The SLO emitter records this in the receipt instead of NODATA:head-unknown.
    env["R81_HEAD_SHA"] = head_sha

    dotnet = ""
    for candidate in (Path.home() / ".dotnet" / "dotnet", Path("/usr/bin/dotnet")):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            dotnet = str(candidate)
            break
    if not dotnet:
        dotnet = shutil.which("dotnet") or ""

    dotnet_version = "NODATA:dotnet-missing"
    dotnet_sdks = "NODATA:dotnet-missing"
    if dotnet:
        try:
            dotnet_version = subprocess.run(
                [dotnet, "--version"], capture_output=True, text=True, timeout=60
            ).stdout.strip() or "NODATA:empty-version"
            dotnet_sdks = subprocess.run(
                [dotnet, "--list-sdks"], capture_output=True, text=True, timeout=60
            ).stdout.strip() or "NODATA:no-sdks"
        except (OSError, subprocess.TimeoutExpired) as exc:
            dotnet_version = f"NODATA:dotnet-probe-failed:{exc}"

    source_mtime, source_path = newest_source_mtime()
    artifacts_dir = Path(args.artifacts_path) if args.artifacts_path else scratch / "artifacts"
    run_test_dll = TEST_DLL
    run_app_dll = APP_DLL

    commands: list[dict] = []
    nodata: list[str] = []
    notes: list[str] = []
    slo: dict | None = None
    suite_log: Path | None = None
    slo_log: Path | None = None
    golden_pngs: list[Path] = []
    golden_dirs: list[Path] = []

    assembly_mtime = run_test_dll.stat().st_mtime if run_test_dll.is_file() else 0.0
    fresh = bool(run_test_dll.is_file() and assembly_mtime >= source_mtime)
    build_ok = True
    if dotnet and TEST_PROJ.is_file() and (not fresh or args.build_private):
        build_log = logs_dir / "dotnet_private_build.log"
        commands.append(
            run_logged(
                [
                    dotnet,
                    "build",
                    str(TEST_PROJ),
                    "--artifacts-path",
                    str(artifacts_dir),
                ],
                env,
                args.timeout_build,
                build_log,
            )
        )
        candidate = artifacts_dir / "bin/TestProject/debug/TestProject.dll"
        app_candidate = artifacts_dir / "bin/CyberMissionControl/debug/CyberMissionControl.dll"
        if commands[-1]["rc"] == 0 and candidate.is_file():
            run_test_dll = candidate
            if app_candidate.is_file():
                run_app_dll = app_candidate
            assembly_mtime = run_test_dll.stat().st_mtime
            fresh = assembly_mtime >= source_mtime
            notes.append(
                "Private dotnet build used --artifacts-path under /tmp/opencode; "
                "no source file and no shared gui bin/obj was written."
            )
        else:
            build_ok = False
            nodata.append(
                f"NODATA:private-build-failed:rc={commands[-1]['rc']}:{tail(build_log)}"
            )

    inputs: list[dict] = []
    for path in (
        TEST_PROJ,
        run_test_dll,
        run_app_dll,
        APP_BIN,
        REPO / "reports/receipts/gui_slo.json",
        REPO / "reports/gui_gate/gui_gate_status.json",
    ):
        if path.is_file():
            inputs.append(
                {
                    "path": rel(path),
                    "bytes": path.stat().st_size,
                    "sha256": sha256_file(path),
                    "mtime_utc": datetime.fromtimestamp(
                        path.stat().st_mtime, timezone.utc
                    ).isoformat(),
                }
            )
        else:
            inputs.append({"path": rel(path), "status": "NODATA:absent"})

    can_run = bool(dotnet and TEST_PROJ.is_file() and fresh and build_ok)
    if not dotnet:
        nodata.append("NODATA:dotnet-missing")
    if not TEST_PROJ.is_file():
        nodata.append("NODATA:test-project-missing")
    if run_test_dll.is_file() and not fresh:
        nodata.append(
            f"NODATA:test-assembly-stale:assembly_mtime={assembly_mtime:.0f}"
            f"<newest_source={source_mtime:.0f}:{source_path}"
        )
    if not run_test_dll.is_file():
        nodata.append("NODATA:test-assembly-missing")

    test_base = [dotnet, "test", str(TEST_PROJ), "--no-build"]
    if run_test_dll != TEST_DLL:
        test_base += ["--artifacts-path", str(artifacts_dir)]

    # ---- SLO leg
    if can_run:
        slo_out = scratch / "slo"
        slo_out.mkdir(parents=True, exist_ok=True)
        slo_env = dict(env, R29_GUI_SLO_OUT=str(slo_out))
        slo_log = logs_dir / "dotnet_slo.log"
        commands.append(
            run_logged(
                [
                    *test_base,
                    "--filter",
                    "FullyQualifiedName~GuiSloReceiptEmit",
                    "--logger",
                    "console;verbosity=normal",
                ],
                slo_env,
                args.timeout_slo,
                slo_log,
            )
        )
        emitted = slo_out / "gui_slo.json"
        if commands[-1]["rc"] == 0 and emitted.is_file():
            try:
                slo = json.loads(emitted.read_text())
            except json.JSONDecodeError as exc:
                nodata.append(f"NODATA:slo-receipt-malformed:{exc}")
            if slo is not None and slo.get("schema") != "cyber.gui_slo.receipt.v1":
                nodata.append(
                    f"NODATA:slo-receipt-schema-mismatch:{slo.get('schema')}"
                )
                slo = None
            if slo is not None:
                persisted = runtime_dir / "gui_slo_measured.json"
                persisted.write_bytes(emitted.read_bytes())
                notes.append(
                    "SLO numbers are this run's measurements; the pre-existing "
                    "reports/receipts/gui_slo.json was NOT regenerated or replaced."
                )
        else:
            reason = (
                "NODATA:dotnet-test-timeout"
                if commands[-1]["timed_out"]
                else f"NODATA:dotnet-test-failed:rc={commands[-1]['rc']}"
            )
            nodata.append(f"{reason}:{tail(slo_log)}")

    # ---- headless render / WCAG / automation / golden leg
    suite_ok = False
    passed_tests: list[str] = []
    if can_run:
        before = set(Path("/tmp/opencode").glob("p30g10h_*"))
        suite_log = logs_dir / "dotnet_headless_wcag_golden.log"
        commands.append(
            run_logged(
                [
                    *test_base,
                    "--filter",
                    SUITE_FILTER,
                    "--logger",
                    "console;verbosity=detailed",
                ],
                env,
                args.timeout_suite,
                suite_log,
            )
        )
        suite_ok = commands[-1]["rc"] == 0
        text = suite_log.read_text(errors="replace") if suite_log.is_file() else ""
        passed_tests = re.findall(r"Passed CyberMissionControl\.Tests\.([\w.]+)", text)
        after = set(Path("/tmp/opencode").glob("p30g10h_*"))
        golden_dirs = sorted(after - before)
        golden_pngs = parse_png_artifacts(golden_dirs)
        if not suite_ok:
            reason = (
                "NODATA:headless-suite-timeout"
                if commands[-1]["timed_out"]
                else f"NODATA:headless-suite-failed:rc={commands[-1]['rc']}"
            )
            nodata.append(f"{reason}:{tail(suite_log)}")
        if suite_ok and not golden_pngs:
            nodata.append("NODATA:no-golden-png-emitted-by-golden-test")

    suite_text = (
        suite_log.read_text(errors="replace") if suite_log and suite_log.is_file() else ""
    )
    live_lines = [
        line.strip() for line in suite_text.splitlines() if " live -> " in line
    ]
    automation_lines = [
        line.strip() for line in suite_text.splitlines() if " automation -> " in line
    ]
    latency_lines = [
        line.strip()
        for line in suite_text.splitlines()
        if " frame latency " in line or line.strip().startswith("frame latency ")
    ]
    rss_lines = [
        line.strip() for line in suite_text.splitlines() if "process RSS" in line
    ]
    rerender_lines = [
        line.strip() for line in suite_text.splitlines() if "golden-vs-rerender" in line
    ]
    rerender_checks: list[dict] = []
    for line in rerender_lines:
        match = re.search(
            r"(\d+x\d+) golden-vs-rerender -> ssim=([\d.]+) changed=(\d+)px \(([\d.]+)\s*%\)",
            line,
        )
        if match:
            ssim = float(match.group(2))
            changed_fraction = float(match.group(4)) / 100.0
            rerender_checks.append(
                {
                    "resolution": match.group(1),
                    "ssim": ssim,
                    "changed_fraction": round(changed_fraction, 6),
                    "ssim_floor": LIMITS["golden_rerender_ssim_floor"],
                    "max_changed_fraction": LIMITS["golden_rerender_max_changed_fraction"],
                    "within_pre_registered_bounds": (
                        ssim >= LIMITS["golden_rerender_ssim_floor"]
                        and changed_fraction
                        <= LIMITS["golden_rerender_max_changed_fraction"]
                    ),
                }
            )
    rerender_within_bounds = (
        all(check["within_pre_registered_bounds"] for check in rerender_checks)
        if rerender_checks
        else "NODATA:no-rerender-evidence"
    )
    wcag_pairs: list[dict] = []
    apca_note = "NODATA:no-apca-note"
    for line in suite_text.splitlines():
        match = re.search(r"(\S+)\s+on\s+(\S+)\s+WCAG\s+([\d.]+):1\s+APCA Lc\s+(-?[\d.]+)", line)
        if match:
            wcag_pairs.append(
                {
                    "foreground": match.group(1),
                    "background": match.group(2),
                    "wcag_ratio": float(match.group(3)),
                    "apca_lc": float(match.group(4)),
                }
            )
        if "APCA below the 45 large-text floor" in line:
            apca_note = line.strip()

    # ---- live compositor capture (Xvfb)
    xvfb_capture: dict = {"status": "NODATA:skipped"}
    xvfb_path: Path | None = None
    xvfb_available = bool(shutil.which("Xvfb"))
    import_available = bool(shutil.which("import"))
    if args.skip_xvfb:
        xvfb_capture = {"status": "NODATA:xvfb-capture-skipped-by-flag"}
    elif not (xvfb_available and import_available and run_app_dll.is_file()):
        reasons = []
        if not xvfb_available:
            reasons.append("Xvfb-missing")
        if not import_available:
            reasons.append("import-missing")
        if not run_app_dll.is_file():
            reasons.append("app-dll-missing")
        xvfb_capture = {"status": "NODATA:compositor-capture-unavailable:" + "+".join(reasons)}
    else:
        display = find_free_display()
        if display is None:
            xvfb_capture = {"status": "NODATA:no-free-x-display:77-99"}
        else:
            xvfb_log = logs_dir / "xvfb.log"
            app_log = logs_dir / "xvfb_app.log"
            capture_path = runtime_dir / f"xvfb-root-{display}.png"
            capture_path.unlink(missing_ok=True)
            started = time.monotonic()
            with xvfb_log.open("wb") as xlog:
                server = subprocess.Popen(
                    [
                        "Xvfb",
                        f":{display}",
                        "-screen",
                        "0",
                        "1920x1080x24",
                        "-nolisten",
                        "tcp",
                    ],
                    stdout=xlog,
                    stderr=subprocess.STDOUT,
                )
            app = None
            capture_rc = 127
            try:
                time.sleep(1.0)
                app_env = dict(env, DISPLAY=f":{display}")
                with app_log.open("wb") as alog:
                    app = subprocess.Popen(
                        [dotnet or "dotnet", str(run_app_dll)],
                        cwd=REPO,
                        env=app_env,
                        stdout=alog,
                        stderr=subprocess.STDOUT,
                    )
                # Poll for non-blank content instead of racing a fixed sleep: the
                # cockpit can take longer than one wait under host load, and a
                # black root window is not a screenshot of anything.
                stats: dict = {"status": "NODATA:no-capture-file"}
                waited = 0.0
                while waited < args.xvfb_wait and app.poll() is None:
                    time.sleep(1.0)
                    waited += 1.0
                    capture_rc = subprocess.run(
                        ["import", "-window", "root", str(capture_path)],
                        env=app_env,
                        capture_output=True,
                        timeout=30,
                    ).returncode
                    if capture_rc != 0 or not capture_path.is_file():
                        stats = {"status": "NODATA:no-capture-file"}
                        continue
                    stats = image_stats(capture_path)
                    if stats.get("status") == "Observed" and not stats.get("blank"):
                        break
                alive = app.poll() is None
                if (
                    capture_rc == 0
                    and capture_path.is_file()
                    and stats.get("status") == "Observed"
                    and not stats.get("blank")
                ):
                    xvfb_path = capture_path
                    xvfb_capture = {
                        "status": "Observed",
                        "display": f":{display}",
                        "app_alive_at_capture": True,
                        "capture_tool": "import -window root",
                        "scope": "live-compositor-root-window-not-golden",
                        "distinct_colors": stats["distinct_colors"],
                        "mean": stats["mean"],
                        "wait_s": waited,
                    }
                elif stats.get("status") == "Observed" and stats.get("blank"):
                    capture_path.unlink(missing_ok=True)
                    xvfb_capture = {
                        "status": "NODATA:compositor-capture-blank",
                        "distinct_colors": stats["distinct_colors"],
                        "mean": stats["mean"],
                        "wait_s": waited,
                    }
                else:
                    xvfb_capture = {
                        "status": (
                            "NODATA:compositor-capture-failed:"
                            f"rc={capture_rc}:app_alive={alive}:"
                            f"stats={stats.get('status')}"
                        )
                    }
                    capture_path.unlink(missing_ok=True)
            except (OSError, subprocess.TimeoutExpired) as exc:
                xvfb_capture = {"status": f"NODATA:compositor-capture-error:{exc}"}
            finally:
                if app is not None and app.poll() is None:
                    app.terminate()
                    try:
                        app.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        app.kill()
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                lock = Path(f"/tmp/.X{display}-lock")
                if lock.exists():
                    try:
                        lock.unlink()
                    except OSError:
                        pass
            xvfb_capture["duration_s"] = round(time.monotonic() - started, 3)
            if xvfb_capture["status"] != "Observed":
                nodata.append(xvfb_capture["status"])

    # ---- artifacts
    artifacts: list[dict] = []
    for png in golden_pngs:
        width, height = png_size(png)
        target = runtime_dir / png.name
        shutil.copyfile(png, target)
        artifacts.append(
            {
                "path": rel(target),
                "kind": "headless-golden-png",
                "bytes": target.stat().st_size,
                "sha256": sha256_file(target),
                "width": width,
                "height": height,
                "origin": rel(png),
            }
        )
    if xvfb_path is not None:
        width, height = png_size(xvfb_path)
        artifacts.append(
            {
                "path": rel(xvfb_path),
                "kind": "xvfb-compositor-png",
                "bytes": xvfb_path.stat().st_size,
                "sha256": sha256_file(xvfb_path),
                "width": width,
                "height": height,
            }
        )
    slo_artifact = runtime_dir / "gui_slo_measured.json"
    if slo_artifact.is_file():
        artifacts.append(
            {
                "path": rel(slo_artifact),
                "kind": "measured-slo-json",
                "bytes": slo_artifact.stat().st_size,
                "sha256": sha256_file(slo_artifact),
            }
        )

    # ---- statuses
    golden_test_passed = any("LiveDbAndRingFixture" in name for name in passed_tests)
    a11y_passed = any("Accessibility_RealTree" in name for name in passed_tests)
    token_passed = any("TokenPalette_MeetsWcag22" in name for name in passed_tests)
    frame_slo_passed = any("FrameLatency_AndRss" in name for name in passed_tests)

    if suite_ok and golden_test_passed and golden_pngs:
        headless_status = "Observed"
    else:
        headless_status = "NODATA:headless-render-not-observed"

    if slo is not None:
        slo_status = "Observed"
    else:
        slo_status = "NODATA:slo-not-measured"

    if suite_ok and a11y_passed and token_passed:
        a11y_status = "Observed"
    else:
        a11y_status = "NODATA:accessibility-runtime-not-observed"

    if golden_pngs:
        screenshots_status = "Observed"
    else:
        screenshots_status = "NODATA:no-screenshots-produced"

    wcag_live_unknown = "NODATA:wcag-aa-not-measured"
    automation_reasons: list[str] = ["NODATA:automation-not-measured"]
    automation_nodata = "NODATA:automation-not-measured"
    if slo:
        accessibility = slo.get("accessibility") or {}
        wcag_audit = slo.get("wcag_aa_contrast_audit") or {}
        wcag_live_unknown = str(
            accessibility.get("wcag_aa_contrast")
            or wcag_audit.get("overall_status")
            or wcag_live_unknown
        )
        automation = slo.get("automation_inventory") or {}
        automation_reasons = [
            str(reason) for reason in (automation.get("nodata_reasons") or [])
        ]
        authored_ids = automation.get("automation_ids")
        if isinstance(authored_ids, int) and authored_ids > 0:
            automation_nodata = f"MEASURED:automation-ids:{authored_ids}"
        elif automation_reasons:
            automation_nodata = automation_reasons[0]
        else:
            automation_nodata = "NODATA:automation-id-not-authored"

    residual_nodata: list[str] = []
    if slo:
        for key in (
            "head_sha",
            "vram_per_process_status",
            "process_dedicated_vram_mib",
        ):
            value = slo.get(key)
            if isinstance(value, str) and value.startswith("NODATA:"):
                residual_nodata.append(f"{key}:{value}")
        if wcag_live_unknown.startswith("NODATA:"):
            residual_nodata.append(f"wcag_aa_contrast:{wcag_live_unknown}")
        residual_nodata.extend(f"automation:{reason}" for reason in automation_reasons)
    if xvfb_capture["status"].startswith("NODATA:"):
        residual_nodata.append(f"compositor_capture:{xvfb_capture['status']}")
    residual_nodata = list(dict.fromkeys(residual_nodata))

    checks = [
        {
            "name": "gui_runtime_headless_render",
            "status": headless_status,
            "evidence": {
                "test": "HeadlessVisionQaGoldenTests.LiveDbAndRingFixture_AtBothResolutions_MatchesTestTimeGolden_AutomationAndLatencyMeasured",
                "test_passed": golden_test_passed,
                "resolutions": ["1920x1080", "2560x1440"],
                "platform": "Avalonia.Headless + Avalonia.Skia RenderTargetBitmap",
                "live_verdicts": live_lines,
                "rerender_stability": rerender_lines,
                "command": "dotnet test --no-build --filter ...",
            },
        },
        {
            "name": "gui_runtime_slo_measurement",
            "status": slo_status,
            "evidence": {
                "emitter": "GuiSloReceiptEmit",
                "receipt": rel(slo_artifact) if slo_artifact.is_file() else "NODATA:absent",
                "verdict": slo.get("verdict") if slo else "NODATA:not-measured",
                "frame_p95_ms": slo.get("frame_p95_ms") if slo else "NODATA:not-measured",
                "frame_p95_budget_ms": slo.get("frame_p95_budget_ms") if slo else LIMITS["frame_p95_budget_ms"],
                "frame_p95_within_budget": slo.get("frame_p95_within_budget") if slo else "NODATA:not-measured",
                "frame_p99_ms": slo.get("frame_p99_ms") if slo else "NODATA:not-measured",
                "frame_p99_plan_target_ms": slo.get("frame_p99_plan_target_ms") if slo else LIMITS["frame_p99_plan_target_ms"],
                "frame_p99_within_plan_target": slo.get("frame_p99_within_plan_target") if slo else "NODATA:not-measured",
                "dyson_50k_window_p99_ms": slo.get("dyson_50k_window_p99_ms") if slo else "NODATA:not-measured",
                "dyson_50k_window_p99_within_plan_target": slo.get("dyson_50k_window_p99_within_plan_target") if slo else "NODATA:not-measured",
                "dyson_50k_direct_p99_ms": slo.get("dyson_50k_direct_p99_ms") if slo else "NODATA:not-measured",
                "dyson_50k_direct_p99_within_plan_target": slo.get("dyson_50k_direct_p99_within_plan_target") if slo else "NODATA:not-measured",
                "process_rss_mib": slo.get("process_rss_mib") if slo else "NODATA:not-measured",
                "rss_budget_mib": slo.get("rss_budget_mib") if slo else LIMITS["rss_budget_mib"],
                "rss_within_budget": slo.get("rss_within_budget") if slo else "NODATA:not-measured",
            },
        },
        {
            "name": "gui_accessibility_wcag_automation",
            "status": a11y_status,
            "evidence": {
                "tests_passed": {
                    "Accessibility_RealTreeHasNamedInteractiveControls_AndKeyboardNavigationWorks": a11y_passed,
                    "TokenPalette_MeetsWcag22_AndApca": token_passed,
                    "FrameLatency_AndRss_MeetPreRegisteredSlo": frame_slo_passed,
                },
                "automation": automation_lines,
                "wcag_pairs": wcag_pairs,
                "wcag_live_controls": wcag_live_unknown,
                "automation_ids": automation_nodata,
                "apca_note": apca_note,
                "runtime_note": "Runtime accessibility is measured on the real headless visual tree; unknown live-control backgrounds stay NODATA, never PASS.",
            },
        },
        {
            "name": "gui_screenshots_and_golden_images",
            "status": screenshots_status,
            "evidence": {
                "golden_png_count": len([a for a in artifacts if a["kind"] == "headless-golden-png"]),
                "golden_sha256": {
                    a["path"]: a["sha256"]
                    for a in artifacts
                    if a["kind"] == "headless-golden-png"
                },
                "rerender_stability": rerender_checks
                or "NODATA:no-rerender-evidence",
                "rerender_within_pre_registered_bounds": rerender_within_bounds,
                "bit_determinism_claimed": False,
                "compositor_capture": xvfb_capture,
                "note": "The golden PNGs are rendered at test time from the live surface and compared with a windowed SSIM + exact pixel diff; no image is fabricated or checked in as a hand-made golden. The cockpit has time-dependent paint, so the PNGs are stable within the pre-registered bounds, not bit-identical across runs.",
            },
        },
    ]

    observed = sum(1 for c in checks if c["status"] == "Observed")
    verdict = (
        "MEASURED:runtime-observed"
        if observed == len(checks) and not nodata and not residual_nodata
        else "MEASURED:runtime-observed-with-residual-nodata"
        if observed > 0
        else "NODATA:runtime-not-observed"
    )

    receipt = {
        "schema": SCHEMA,
        "producer_plane": PRODUCER,
        "judge_plane": JUDGE,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "verdict": verdict,
        "mode": "runtime-headless-dotnet-test",
        "checks": checks,
        "counts": {
            "checks_total": len(checks),
            "observed": observed,
            "nodata": len(checks) - observed,
            "residual_nodata": len(residual_nodata),
            "red": 0 if suite_ok or not can_run else 1,
        },
        "environment": {
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "host_loadavg_start": [round(v, 2) for v in load_start] if load_start else "NODATA:loadavg-unavailable",
            "host_loadavg_end": (
                [round(v, 2) for v in os.getloadavg()]
                if hasattr(os, "getloadavg") else "NODATA:loadavg-unavailable"
            ),
            "host_loadavg_note": "1/5/15-minute load average of the shared host; the p99 frame target is a tail measurement and is contended by other work on the same machine.", 
            "dotnet_bin": dotnet or "NODATA:dotnet-missing",
            "dotnet_version": dotnet_version,
            "dotnet_sdks": dotnet_sdks,
            "target_framework": "net10.0",
            "test_project": rel(TEST_PROJ),
            "avalonia": "Avalonia.Headless 12.0.4 + Avalonia.Skia 12.0.4 (tests); Avalonia 12.0.0 (app)",
            "display": "Avalonia.Headless (no X server required); optional Xvfb compositor capture",
            "xvfb_available": xvfb_available,
            "import_available": import_available,
            "git_head": head_sha,
        },
        "source_freshness": {
            "private_artifacts_path": str(artifacts_dir),
            "test_assembly": rel(run_test_dll) if run_test_dll.is_file() else "NODATA:absent",
            "test_assembly_mtime_utc": (
                datetime.fromtimestamp(assembly_mtime, timezone.utc).isoformat()
                if assembly_mtime
                else "NODATA:absent"
            ),
            "newest_source": source_path,
            "newest_source_mtime_utc": (
                datetime.fromtimestamp(source_mtime, timezone.utc).isoformat()
                if source_mtime
                else "NODATA:absent"
            ),
            "assembly_not_older_than_sources": fresh,
            "note": "Tests run with --no-build against the private artifacts build; a stale assembly is typed NODATA instead of being trusted.",
        },
        "inputs": inputs,
        "commands": commands,
        "limits": LIMITS,
        "measurements": {
            "slo": slo or "NODATA:not-measured",
            "wcag_apca_pairs": wcag_pairs,
            "automation": automation_lines,
            "frame_latency": latency_lines,
            "rss": rss_lines,
            "apca_note": apca_note,
        },
        "artifacts": artifacts,
        "nodata": nodata,
        "residual_nodata": residual_nodata,
        "notes": notes
        + [
            "Producer != judge: this script records measurements; acceptance stays with the operator/control plane.",
            "SLO plan targets that are exceeded stay EXCEEDED in the receipt; they are not rounded into a pass.",
            "No source, test, existing gate artifact or existing receipt was edited by this run.",
        ],
    }

    payload = {key: value for key, value in receipt.items() if key != "seal"}
    receipt["seal"] = {
        "algorithm": "sha256",
        "canonicalization": CANONICALIZATION,
        "payload_sha256": hashlib.sha256(canonical_bytes(payload)).hexdigest(),
    }

    if not can_run:
        return receipt, 2
    if not suite_ok or slo is None:
        return receipt, 1
    return receipt, 0


# --------------------------------------------------------------------- verify


def verify(receipt_path: Path) -> int:
    try:
        receipt = json.loads(receipt_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"verify: cannot read receipt: {exc}")
        return 3
    seal = receipt.get("seal")
    if not isinstance(seal, dict):
        print("verify: TAMPER:missing-seal")
        return 3
    payload = {key: value for key, value in receipt.items() if key != "seal"}
    actual = hashlib.sha256(canonical_bytes(payload)).hexdigest()
    if actual != seal.get("payload_sha256"):
        print(f"verify: TAMPER:payload seal {actual} != {seal.get('payload_sha256')}")
        return 3
    bad = 0
    for artifact in receipt.get("artifacts", []):
        path = REPO / artifact["path"]
        if not path.is_file():
            print(f"verify: TAMPER:missing artifact {artifact['path']}")
            bad += 1
            continue
        digest = sha256_file(path)
        if digest != artifact["sha256"] or path.stat().st_size != artifact["bytes"]:
            print(f"verify: TAMPER:artifact {artifact['path']} {digest}")
            bad += 1
    for command in receipt.get("commands", []):
        path = REPO / command["log_path"]
        if not path.is_file():
            print(f"verify: TAMPER:missing command log {command['log_path']}")
            bad += 1
        elif sha256_file(path) != command["log_sha256"]:
            print(f"verify: TAMPER:command log {command['log_path']}")
            bad += 1
    if bad:
        return 3
    print(
        f"verify: OK seal={seal['payload_sha256']} "
        f"artifacts={len(receipt.get('artifacts', []))} "
        f"command_logs={len(receipt.get('commands', []))}"
    )
    return 0


# ----------------------------------------------------------------------- main


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(DEFAULT_RECEIPT))
    parser.add_argument("--runtime-dir", default=str(DEFAULT_RUNTIME_DIR))
    parser.add_argument(
        "--build-private",
        action="store_true",
        help="Force a private --artifacts-path build even when the shared assembly looks fresh.",
    )
    parser.add_argument(
        "--artifacts-path",
        default="",
        help="Stable private dotnet --artifacts-path for the build (default: per-run scratch).",
    )
    parser.add_argument("--timeout-build", type=int, default=LIMITS["private_build_timeout_s"])
    parser.add_argument("--timeout-slo", type=int, default=LIMITS["slo_command_timeout_s"])
    parser.add_argument("--timeout-suite", type=int, default=LIMITS["suite_command_timeout_s"])
    parser.add_argument("--xvfb-wait", type=float, default=30.0)
    parser.add_argument("--skip-xvfb", action="store_true")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args(argv)

    if args.verify:
        return verify(Path(args.out))

    Path("/tmp/opencode").mkdir(parents=True, exist_ok=True)
    receipt, rc = build_receipt(args)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    seal = receipt["seal"]["payload_sha256"]
    print(f"gui_runtime_gate: verdict={receipt['verdict']}")
    for check in receipt["checks"]:
        print(f"  {check['name']}: {check['status']}")
    for reason in receipt["nodata"]:
        print(f"  {reason}")
    print(f"gui_runtime_gate: receipt -> {rel(out)} seal={seal}")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
