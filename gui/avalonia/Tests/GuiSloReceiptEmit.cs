// gui/avalonia/Tests/GuiSloReceiptEmit.cs
//
// Plan 10 GUI SLO / accessibility receipt emitter (R29 additive, R81 extended).
//
// Activated only when R29_GUI_SLO_OUT points at an output directory, so normal
// test runs do not write artifacts. When active it measures the real headless
// cockpit (real Avalonia visual tree + RenderTargetBitmap), real SPSC fixture
// consumption, frame latency, RSS, global and per-process VRAM attribution,
// WCAG 2.2 AA contrast audit (theme + live controls), Dyson 50k node scene
// latency and non-visual tabular equivalent, then writes gui_slo.json. Every
// number is measured before the JSON is emitted; no constant is fabricated and
// no field claims PASS/GREEN without a measurement. Unmeasured capabilities are
// written as NODATA:<reason> strings.

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using CyberMissionControl.Interop;
using CyberMissionControl.Rendering;
using CyberMissionControl.Services;
using CyberMissionControl.ViewModels;
using CyberMissionControl.Views;
using CyberMissionControl.VisionQa;
using SkiaSharp;
using Xunit;

namespace CyberMissionControl.Tests;

[Collection("HeadlessVisionQa")]
public sealed class GuiSloReceiptEmit
{
    private const string ScratchDir = "/tmp/opencode/r81_gui_slo";
    private const int FrameSamples = 40;
    private const int DysonSamples = 40;
    private const double FrameGateP95BudgetMs = 250.0; // one telemetry tick (existing gate)
    private const double PlanFrameP99TargetMs = 50.0;
    private const long RssBudgetMiB = 300;
    private const int DysonTargetNodes = 50000;

    private readonly HeadlessAvaloniaFixture _fixture;

    public GuiSloReceiptEmit(HeadlessAvaloniaFixture fixture)
    {
        _fixture = fixture;
    }

    [Fact]
    public void EmitGuiSloReceipt()
    {
        string? outDir = Environment.GetEnvironmentVariable("R29_GUI_SLO_OUT");
        if (string.IsNullOrEmpty(outDir))
        {
            // Not in gate mode: the existing HeadlessVisionQa suite is the assertion.
            return;
        }
        Directory.CreateDirectory(outDir);
        _fixture.Run(() => Emit(outDir));
    }

    private static CyberTelemetryFrame Frame(int i)
    {
        uint[] kinds = { 1u, 5u, 4u, 6u, 2u };
        return new CyberTelemetryFrame
        {
            LamportSeq = (ulong)(2000 + i),
            TsNs = 1_700_000_000_000_000_000UL + (ulong)i,
            EventKind = kinds[i % kinds.Length],
            SourceCid = (uint)i,
            TargetCid = (uint)(i + 10),
            Flags = i % 3 == 0 ? 1u : 0u,
            MetricQ16 = i * 65536L,
            PayloadOffset = (ulong)(i * 16),
            PayloadLen = 16,
            Crc32c = (uint)(0xC0DE0000 + i),
        };
    }

    private static void WriteRingFixture(string path, int frameCount)
    {
        byte[] bytes = new byte[SpscRingReader.RingBytes];
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(NativeInterop.RingHeadOffset), (ulong)frameCount);
        BinaryPrimitives.WriteUInt64LittleEndian(
            bytes.AsSpan(NativeInterop.RingTailOffset), 0);
        for (int i = 0; i < frameCount; i++)
        {
            CyberTelemetryFrame f = Frame(i);
            Span<byte> slot = bytes.AsSpan(
                NativeInterop.RingSlotsOffset + i * Marshal.SizeOf<CyberTelemetryFrame>(), 64);
            slot.Clear();
            BinaryPrimitives.WriteUInt64LittleEndian(slot[0..], f.LamportSeq);
            BinaryPrimitives.WriteUInt64LittleEndian(slot[8..], f.TsNs);
            BinaryPrimitives.WriteUInt32LittleEndian(slot[16..], f.EventKind);
            BinaryPrimitives.WriteUInt32LittleEndian(slot[20..], f.SourceCid);
            BinaryPrimitives.WriteUInt32LittleEndian(slot[24..], f.TargetCid);
            BinaryPrimitives.WriteUInt32LittleEndian(slot[28..], f.Flags);
            BinaryPrimitives.WriteInt64LittleEndian(slot[32..], f.MetricQ16);
            BinaryPrimitives.WriteUInt64LittleEndian(slot[40..], f.PayloadOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(slot[48..], f.PayloadLen);
            BinaryPrimitives.WriteUInt32LittleEndian(slot[52..], f.Crc32c);
        }
        File.WriteAllBytes(path, bytes);
    }

    private static MainWindow NewWindow(int width, int height)
    {
        var window = new MainWindow { Width = width, Height = height, WindowState = WindowState.Normal };
        window.Show();
        Dispatcher.UIThread.RunJobs();
        return window;
    }

    private static void Close(Window window)
    {
        window.Close();
        Dispatcher.UIThread.RunJobs();
    }

    private static void Emit(string outDir)
    {
        string measuredRing = Path.Combine(ScratchDir, $"r81_measured_{Guid.NewGuid():N}.shm");
        string windowRing = Path.Combine(ScratchDir, $"r81_window_{Guid.NewGuid():N}.shm");
        Directory.CreateDirectory(ScratchDir);
        string? previousRing = Environment.GetEnvironmentVariable("CYBER_RING_SHM");
        Environment.SetEnvironmentVariable("CYBER_RING_SHM", windowRing);
        try
        {
            WriteRingFixture(windowRing, SpscRingReader.SlotCount - 56);
            WriteRingFixture(measuredRing, SpscRingReader.SlotCount - 56);

            string vramPath = VramProbe.FindGlobalVramProbePath();
            long? vramBefore = VramProbe.ReadLong(vramPath);

            MainWindow window = NewWindow(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
            try
            {
                // --- live SPSC fixture consumed by the shipped reader ----------
                using var service = new TelemetryRefreshService(measuredRing);
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                int streamed = 0;
                bool ringPresent = false;
                for (int poll = 0; poll < 64; poll++)
                {
                    TelemetryPollSnapshot snapshot =
                        service.PollOnceAsync(cts.Token).GetAwaiter().GetResult();
                    ringPresent |= snapshot.RingPresent;
                    streamed += snapshot.Count;
                    window.ViewModel.ApplyTelemetrySnapshot(snapshot);
                    if (snapshot.Count == 0)
                    {
                        break;
                    }
                }
                Dispatcher.UIThread.RunJobs();
                Assert.True(ringPresent, "the SPSC fixture must be present");
                Assert.True(streamed > 0, "the SPSC fixture must yield frames");

                // --- real render QA -------------------------------------------
                using SKBitmap live = VisionQaRunner.Capture(
                    window, VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                RenderQaMetrics liveMetrics = VisionQaRunner.Measure(live, null);
                QaVerdict liveVerdict =
                    VisionQaRunner.Evaluate(liveMetrics, liveDataPresent: true, out string liveReason);
                Assert.Equal(QaVerdict.Pass, liveVerdict);
                Assert.True(liveMetrics.NonBackgroundFraction > 0.02,
                    $"live non-background fraction too low: {liveReason}");

                // --- accessibility inventory (real visual tree) ----------------
                AccessibilityAudit audit = VisionQaRunner.AuditAccessibility(window);
                AutomationInventory automation = VisionQaRunner.AuditAutomationProperties(window);
                Assert.True(audit.InteractiveControls > 0, "interactive controls must be present");
                Assert.True(automation.Controls > 0, "automation inventory must cover controls");

                // --- WCAG 2.2 AA contrast audits (theme + live controls) -------
                string repoRoot = TelemetryRefreshService.ResolveRepoRoot();
                ContrastAuditResult themeContrast = GuiAccessibilityAudit.AuditThemeColors(repoRoot);
                ContrastAuditResult liveContrast = GuiAccessibilityAudit.AuditLiveControls(window, live);
                int contrastPassed = themeContrast.PassedCount + liveContrast.PassedCount;
                int contrastFailed = themeContrast.FailedCount + liveContrast.FailedCount;
                int contrastUnknown = themeContrast.UnknownCount + liveContrast.UnknownCount;
                string contrastStatus = contrastFailed > 0
                    ? $"FAIL:wcag-aa-contrast-violations:{contrastFailed}"
                    : contrastUnknown > 0
                        ? $"NODATA:wcag-aa-unknown-pairs:{contrastUnknown}"
                        : $"PASS:wcag-aa-contrast:{contrastPassed}-pairs";
                var contrastFailing = new List<string>();
                contrastFailing.AddRange(themeContrast.Pairs.Where(p => !p.Passed)
                    .Select(p => GuiAccessibilityAudit.CompactFailingPairs(
                        new ContrastAuditResult { Pairs = new[] { p } }, 1)));
                contrastFailing.AddRange(liveContrast.Pairs.Where(p => !p.Passed)
                    .Select(p => GuiAccessibilityAudit.CompactFailingPairs(
                        new ContrastAuditResult { Pairs = new[] { p } }, 1)));

                // --- keyboard-only interactions -------------------------------
                window.KeyPress(Key.K, RawInputModifiers.Control, PhysicalKey.K, null);
                Dispatcher.UIThread.RunJobs();
                bool paletteOpened = window.ViewModel.IsPaletteOpen;
                window.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);
                Dispatcher.UIThread.RunJobs();
                bool paletteClosed = !window.ViewModel.IsPaletteOpen;
                Assert.True(paletteOpened, "Ctrl+K must open the command palette");
                Assert.True(paletteClosed, "Escape must close the command palette");

                IFocusManager? focus = TopLevel.GetTopLevel(window)?.FocusManager;
                Assert.NotNull(focus);
                var focusTargets = new HashSet<object>();
                for (int i = 0; i < 16; i++)
                {
                    window.KeyPress(Key.Tab, RawInputModifiers.None, PhysicalKey.Tab, null);
                    Dispatcher.UIThread.RunJobs();
                    if (focus!.GetFocusedElement() is { } element)
                    {
                        focusTargets.Add(element);
                    }
                }
                Assert.True(focusTargets.Count >= 5,
                    $"Tab reached only {focusTargets.Count} distinct focus targets");

                // --- real frame latency + RSS ---------------------------------
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                long baselineRss = VisionQaRunner.RssMiB();
                using var target = new RenderTargetBitmap(
                    new PixelSize(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight),
                    new Vector(96, 96));
                target.Render(window); // warm-up
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                LatencyStats latency = VisionQaRunner.MeasureFrames(FrameSamples, () => target.Render(window));
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                GC.WaitForPendingFinalizers();
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                long rss = VisionQaRunner.RssMiB();
                long cockpitRss = rss - baselineRss;
                Assert.Equal(FrameSamples, latency.Samples);
                Assert.True(latency.P95Ms <= FrameGateP95BudgetMs,
                    $"p95 {latency.P95Ms:F2} ms exceeds pre-registered {FrameGateP95BudgetMs} ms budget");
                Assert.True(cockpitRss <= RssBudgetMiB,
                    $"cockpit RSS {cockpitRss} MiB exceeds {RssBudgetMiB} MiB");

                // --- Dyson 50k node scene: window + direct-scene latency ------
                DysonUniverseView? dysonView = window.GetVisualDescendants()
                    .OfType<DysonUniverseView>().FirstOrDefault();
                DysonSceneStats? dysonStats = null;
                LatencyStats? dysonWindowLatency = null;
                DysonTabularSummary? tabular = null;
                string? dysonAccessibleName = null;
                if (dysonView != null)
                {
                    dysonView.RequestedNodeCount = DysonTargetNodes;
                    Dispatcher.UIThread.RunJobs();
                    target.Render(window); // warm-up with 50k node budget
                    Dispatcher.UIThread.RunJobs();
                    dysonWindowLatency = VisionQaRunner.MeasureFrames(
                        DysonSamples, () => target.Render(window));
                    Dispatcher.UIThread.RunJobs();
                    dysonStats = dysonView.LastSceneStats;
                    tabular = dysonView.GetTabularSummary();
                    dysonAccessibleName = AutomationProperties.GetName(dysonView);
                }

                LatencyStats? dysonDirectLatency = null;
                DysonSceneStats? dysonDirectStats = null;
                using (SKSurface? dysonSurface = SKSurface.Create(
                           new SKImageInfo(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight,
                               SKColorType.Bgra8888, SKAlphaType.Premul)))
                {
                    if (dysonSurface != null)
                    {
                        var directHandler = new DysonUniverseVisualHandler();
                        directHandler.OnMessage(new DysonNodeLimitMessage(DysonTargetNodes));
                        dysonSurface.Canvas.Clear(SKColors.Black);
                        dysonDirectStats = directHandler.RenderScene(
                            dysonSurface.Canvas, VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                        dysonDirectLatency = VisionQaRunner.MeasureFrames(DysonSamples,
                            () => directHandler.RenderScene(
                                dysonSurface.Canvas, VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight));
                        dysonDirectStats = directHandler.LastStats;
                    }
                }

                long? vramAfter = VramProbe.ReadLong(vramPath);
                VramAttribution vram = VramProbe.ProbeProcess(
                    Environment.ProcessId, vramPath, vramBefore, vramAfter);

                // --- write measured receipt after all assertions ----------------
                WriteReceipt(Path.Combine(outDir, "gui_slo.json"), streamed, audit, automation,
                    latency, rss, baselineRss, cockpitRss, liveMetrics, liveReason,
                    paletteOpened, paletteClosed, focusTargets.Count,
                    vram, themeContrast, liveContrast, contrastStatus, contrastPassed,
                    contrastFailed, contrastUnknown, contrastFailing,
                    dysonView != null, dysonStats, dysonWindowLatency, dysonDirectStats,
                    dysonDirectLatency, tabular, dysonAccessibleName);
            }
            finally
            {
                Close(window);
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("CYBER_RING_SHM", previousRing);
            File.Delete(measuredRing);
            File.Delete(windowRing);
        }
    }

    private static string TokenOrNoData(long? value, string unit)
    {
        return value.HasValue
            ? $"{value.Value} {unit}"
            : "NODATA:vram-probe-unreadable";
    }

    private static void WriteReceipt(
        string path, int streamed, AccessibilityAudit audit, AutomationInventory automation,
        LatencyStats latency, long rssMiB, long baselineRssMiB, long cockpitRssMiB,
        RenderQaMetrics liveMetrics, string liveReason,
        bool paletteOpened, bool paletteClosed, int tabDistinctTargets,
        VramAttribution vram, ContrastAuditResult themeContrast, ContrastAuditResult liveContrast,
        string contrastStatus, int contrastPassed, int contrastFailed, int contrastUnknown,
        List<string> contrastFailing, bool dysonViewPresent, DysonSceneStats? dysonStats,
        LatencyStats? dysonWindowLatency, DysonSceneStats? dysonDirectStats,
        LatencyStats? dysonDirectLatency, DysonTabularSummary? tabular,
        string? dysonAccessibleName)
    {
        using FileStream stream = File.Create(path);
        using var json = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true });
        json.WriteStartObject();
        json.WriteString("schema", "cyber.gui_slo.receipt.v1");
        json.WriteString("producer_plane", "gui.avalonia.tests.GuiSloReceiptEmit");
        json.WriteString("judge_plane", "cyber.control.operator");
        string? headSha = Environment.GetEnvironmentVariable("R81_HEAD_SHA")
                          ?? Environment.GetEnvironmentVariable("R29_HEAD_SHA")
                          ?? Environment.GetEnvironmentVariable("G10_HEAD_SHA");
        json.WriteString("head_sha",
            string.IsNullOrEmpty(headSha) ? "NODATA:head-unknown" : headSha);
        json.WriteString("verdict", "MEASURED");
        json.WriteString("measurement_scope",
            "headless-1920x1080-real-window-render-with-50k-dyson-scene-plus-direct-scene-skia-render");
        json.WriteNumber("resolution_width", VisionQaRunner.HeadlessWidth);
        json.WriteNumber("resolution_height", VisionQaRunner.HeadlessHeight);
        json.WriteNumber("spsc_frames_streamed", streamed);

        // Frame latency: measured Stopwatch samples of RenderTargetBitmap.Render(window).
        json.WriteNumber("frame_samples", latency.Samples);
        json.WriteNumber("frame_p50_ms", Math.Round(latency.P50Ms, 4));
        json.WriteNumber("frame_p95_ms", Math.Round(latency.P95Ms, 4));
        json.WriteNumber("frame_p99_ms", Math.Round(latency.P99Ms, 4));
        json.WriteNumber("frame_max_ms", Math.Round(latency.MaxMs, 4));
        json.WriteNumber("frame_p95_budget_ms", FrameGateP95BudgetMs);
        json.WriteBoolean("frame_p95_within_budget", latency.P95Ms <= FrameGateP95BudgetMs);
        json.WriteNumber("frame_p99_plan_target_ms", PlanFrameP99TargetMs);
        json.WriteBoolean("frame_p99_within_plan_target", latency.P99Ms <= PlanFrameP99TargetMs);

        // Dyson 50k node scene: whole-window frame latency and direct Skia scene render.
        if (dysonStats != null && dysonWindowLatency != null && dysonViewPresent)
        {
            json.WriteString("scene_nodes_50k_lod",
                $"MEASURED:requested={dysonStats.NodesRequested},projected={dysonStats.NodesProjected}," +
                $"dropped={dysonStats.LodDropped},backend={dysonStats.ProjectionBackend}");
            json.WriteNumber("dyson_50k_requested_nodes", dysonStats.NodesRequested);
            json.WriteNumber("dyson_50k_projected_nodes", dysonStats.NodesProjected);
            json.WriteNumber("dyson_50k_lod_dropped_nodes", dysonStats.LodDropped);
            json.WriteString("dyson_50k_projection_backend", dysonStats.ProjectionBackend);
            json.WriteNumber("dyson_50k_window_samples", dysonWindowLatency.Samples);
            json.WriteNumber("dyson_50k_window_p50_ms", Math.Round(dysonWindowLatency.P50Ms, 4));
            json.WriteNumber("dyson_50k_window_p95_ms", Math.Round(dysonWindowLatency.P95Ms, 4));
            json.WriteNumber("dyson_50k_window_p99_ms", Math.Round(dysonWindowLatency.P99Ms, 4));
            json.WriteNumber("dyson_50k_window_max_ms", Math.Round(dysonWindowLatency.MaxMs, 4));
            json.WriteNumber("dyson_50k_p99_target_ms", PlanFrameP99TargetMs);
            bool windowWithin = dysonWindowLatency.P99Ms <= PlanFrameP99TargetMs;
            json.WriteBoolean("dyson_50k_window_p99_within_plan_target", windowWithin);
            json.WriteString("dyson_50k_window_verdict",
                windowWithin
                    ? $"MEASURED:within-50ms:p99={dysonWindowLatency.P99Ms:F4}ms"
                    : $"EXCEEDED:50ms-target:p99={dysonWindowLatency.P99Ms:F4}ms");
        }
        else
        {
            json.WriteString("scene_nodes_50k_lod", "NODATA:dyson-view-not-in-visual-tree");
            json.WriteString("dyson_50k_requested_nodes", "NODATA:dyson-view-not-found");
            json.WriteString("dyson_50k_projected_nodes", "NODATA:dyson-view-not-found");
            json.WriteString("dyson_50k_lod_dropped_nodes", "NODATA:dyson-view-not-found");
            json.WriteString("dyson_50k_projection_backend", "NODATA:dyson-view-not-found");
            json.WriteString("dyson_50k_window_samples", "NODATA:dyson-view-not-found");
            json.WriteString("dyson_50k_window_p50_ms", "NODATA:dyson-view-not-found");
            json.WriteString("dyson_50k_window_p95_ms", "NODATA:dyson-view-not-found");
            json.WriteString("dyson_50k_window_p99_ms", "NODATA:dyson-view-not-found");
            json.WriteString("dyson_50k_window_max_ms", "NODATA:dyson-view-not-found");
            json.WriteString("dyson_50k_window_p99_within_plan_target", "NODATA:dyson-view-not-found");
            json.WriteString("dyson_50k_window_verdict", "NODATA:dyson-view-not-found");
        }
        if (dysonDirectStats != null && dysonDirectLatency != null)
        {
            json.WriteString("dyson_50k_direct_scene_scope",
                "direct-SKCanvas-render-of-DysonUniverseVisualHandler-not-compositor-window-frame");
            json.WriteString("dyson_50k_direct_projection_backend", dysonDirectStats.ProjectionBackend);
            json.WriteNumber("dyson_50k_direct_projected_nodes", dysonDirectStats.NodesProjected);
            json.WriteNumber("dyson_50k_direct_samples", dysonDirectLatency.Samples);
            json.WriteNumber("dyson_50k_direct_p50_ms", Math.Round(dysonDirectLatency.P50Ms, 4));
            json.WriteNumber("dyson_50k_direct_p95_ms", Math.Round(dysonDirectLatency.P95Ms, 4));
            json.WriteNumber("dyson_50k_direct_p99_ms", Math.Round(dysonDirectLatency.P99Ms, 4));
            json.WriteNumber("dyson_50k_direct_max_ms", Math.Round(dysonDirectLatency.MaxMs, 4));
            bool directWithin = dysonDirectLatency.P99Ms <= PlanFrameP99TargetMs;
            json.WriteBoolean("dyson_50k_direct_p99_within_plan_target", directWithin);
            json.WriteString("dyson_50k_direct_verdict",
                directWithin
                    ? $"MEASURED:within-50ms:p99={dysonDirectLatency.P99Ms:F4}ms"
                    : $"EXCEEDED:50ms-target:p99={dysonDirectLatency.P99Ms:F4}ms");
        }
        else
        {
            json.WriteString("dyson_50k_direct_scene_scope", "NODATA:skia-surface-unavailable");
            json.WriteString("dyson_50k_direct_p99_ms", "NODATA:skia-surface-unavailable");
            json.WriteString("dyson_50k_direct_p99_within_plan_target", "NODATA:skia-surface-unavailable");
            json.WriteString("dyson_50k_direct_verdict", "NODATA:skia-surface-unavailable");
        }

        // RSS: process working set before/after measured renders.
        json.WriteNumber("process_rss_mib", rssMiB);
        json.WriteNumber("baseline_rss_mib", baselineRssMiB);
        json.WriteNumber("cockpit_rss_mib", cockpitRssMiB);
        json.WriteNumber("rss_budget_mib", RssBudgetMiB);
        json.WriteBoolean("rss_within_budget", cockpitRssMiB <= RssBudgetMiB);

        // VRAM: global sysfs delta + per-process DRM fdinfo attribution (or NODATA).
        if (vram.GlobalDeltaBytes.HasValue && vram.GlobalBeforeBytes.HasValue && vram.GlobalAfterBytes.HasValue)
        {
            json.WriteString("vram_probe_path", vram.GlobalProbePath);
            json.WriteString("vram_scope", "global-amdgpu-sysfs-not-per-process-attribution");
            json.WriteNumber("vram_before_bytes", vram.GlobalBeforeBytes.Value);
            json.WriteNumber("vram_after_bytes", vram.GlobalAfterBytes.Value);
            json.WriteNumber("vram_delta_bytes", vram.GlobalDeltaBytes.Value);
            json.WriteNumber("vram_delta_mib",
                Math.Round(vram.GlobalDeltaBytes.Value / (1024.0 * 1024.0), 4));
        }
        else
        {
            json.WriteString("vram_probe_path",
                string.IsNullOrEmpty(vram.GlobalProbePath)
                    ? "NODATA:no-gpu-vram-sysfs-probe" : vram.GlobalProbePath);
            json.WriteString("vram_scope", "global-amdgpu-sysfs-not-per-process-attribution");
            json.WriteString("vram_before_bytes", "NODATA:vram-probe-unreadable");
            json.WriteString("vram_after_bytes", "NODATA:vram-probe-unreadable");
            json.WriteString("vram_delta_bytes", "NODATA:vram-probe-unreadable");
            json.WriteString("vram_delta_mib", "NODATA:vram-probe-unreadable");
        }
        json.WriteString("vram_per_process_probe", vram.PerProcessProbe);
        json.WriteString("vram_per_process_scope", vram.PerProcessScope);
        json.WriteString("vram_per_process_status", vram.PerProcessStatus);
        json.WriteString("vram_per_process_reason", vram.PerProcessReason);
        json.WriteNumber("vram_per_process_pid", vram.ProcessId);
        json.WriteNumber("vram_per_process_drm_fd_count", vram.DrmVramFdCount);
        json.WriteString("vram_per_process_clients",
            vram.OtherClients.Count == 0 ? "NODATA:no-drm-client-fds" : string.Join(";", vram.OtherClients));
        if (vram.ProcessVramBytes.HasValue)
        {
            json.WriteNumber("process_dedicated_vram_mib", vram.ProcessVramMiB!.Value);
        }
        else
        {
            json.WriteString("process_dedicated_vram_mib", vram.PerProcessStatus);
        }

        // Render QA measured fields.
        json.WriteBoolean("render_qa_live_data_present", true);
        json.WriteString("render_qa_reason", liveReason);
        json.WriteNumber("render_qa_non_background_fraction",
            Math.Round(liveMetrics.NonBackgroundFraction, 6));
        json.WriteNumber("render_qa_distinct_colors", liveMetrics.DistinctColors);

        // Accessibility inventory from the real visual tree.
        json.WriteStartObject("accessibility");
        json.WriteNumber("interactive_controls", audit.InteractiveControls);
        json.WriteNumber("named_explicitly", audit.NamedExplicitly);
        json.WriteNumber("named_from_content", audit.NamedFromContent);
        json.WriteNumber("unnamed_controls_count", audit.Unnamed.Count);
        WriteStringArray(json, "unnamed_controls", audit.Unnamed);
        WriteStringArray(json, "custom_surfaces", audit.CustomSurfaces);
        json.WriteBoolean("keyboard_palette_opened", paletteOpened);
        json.WriteBoolean("keyboard_palette_closed", paletteClosed);
        json.WriteNumber("tab_traversal_distinct_targets", tabDistinctTargets);
        json.WriteString("keyboard_only_verdict",
            paletteOpened && paletteClosed && tabDistinctTargets >= 5
                ? "MEASURED:keyboard-subset-exercised"
                : "NODATA:keyboard-subset-not-satisfied");
        json.WriteString("wcag_aa_contrast", contrastStatus);
        json.WriteString("dyson_tabular_equivalent",
            tabular is { Available: true }
                ? $"MEASURED:tabular-8-layers-nodes={tabular.TotalNodes},visible={tabular.VisibleNodes}," +
                  $"lod_dropped={tabular.LodDropped},backend={tabular.ProjectionBackend}"
                : "NODATA:dyson-tabular-not-rendered");
        json.WriteString("dyson_accessible_name",
            string.IsNullOrWhiteSpace(dysonAccessibleName)
                ? "NODATA:dyson-accessible-name-absent"
                : $"MEASURED:{dysonAccessibleName}");
        json.WriteString("unnamed_controls_token",
            audit.Unnamed.Count == 0
                ? "MEASURED:zero-unnamed-interactive-controls"
                : "NODATA:unnamed-interactive-controls:" +
                  string.Join(",", audit.Unnamed.Distinct().OrderBy(s => s, StringComparer.Ordinal)));
        json.WriteEndObject();

        // Structured WCAG AA contrast audit (per-pair counts + failing pairs).
        json.WriteStartObject("wcag_aa_contrast_audit");
        json.WriteString("overall_status", contrastStatus);
        json.WriteNumber("pairs_total",
            themeContrast.Pairs.Count + liveContrast.Pairs.Count);
        json.WriteNumber("passed", contrastPassed);
        json.WriteNumber("failed", contrastFailed);
        json.WriteNumber("unknown", contrastUnknown);
        json.WriteNumber("required_ratio_normal_text", GuiAccessibilityAudit.WcagAaNormalText);
        json.WriteStartObject("theme");
        json.WriteNumber("pairs", themeContrast.Pairs.Count);
        json.WriteNumber("passed", themeContrast.PassedCount);
        json.WriteNumber("failed", themeContrast.FailedCount);
        json.WriteNumber("unknown", themeContrast.UnknownCount);
        json.WriteString("status", themeContrast.OverallStatus);
        json.WriteEndObject();
        json.WriteStartObject("live_controls");
        json.WriteNumber("pairs", liveContrast.Pairs.Count);
        json.WriteNumber("passed", liveContrast.PassedCount);
        json.WriteNumber("failed", liveContrast.FailedCount);
        json.WriteNumber("unknown", liveContrast.UnknownCount);
        json.WriteString("status", liveContrast.OverallStatus);
        json.WriteEndObject();
        WriteStringArray(json, "failing_pairs", contrastFailing.Take(48));
        json.WriteEndObject();

        // Structured Dyson tabular equivalent (non-visual audit).
        json.WriteStartObject("dyson_tabular_audit");
        json.WriteBoolean("available", tabular is { Available: true });
        if (tabular is { Available: true })
        {
            json.WriteNumber("total_nodes", tabular.TotalNodes);
            json.WriteNumber("visible_nodes", tabular.VisibleNodes);
            json.WriteNumber("lod_dropped", tabular.LodDropped);
            json.WriteString("projection_backend", tabular.ProjectionBackend);
            json.WriteString("selected_cid", tabular.SelectedCid.ToString(CultureInfo.InvariantCulture));
            json.WriteString("lamport_seq", tabular.LamportSeq.ToString(CultureInfo.InvariantCulture));
            json.WriteNumber("layer_rows", tabular.Layers.Count);
            json.WriteString("non_visual_table",
                tabular.ToNonVisualText().Replace("\r\n", "\n", StringComparison.Ordinal));
        }
        else
        {
            json.WriteString("reason", "NODATA:dyson-tabular-not-rendered");
        }
        json.WriteEndObject();

        json.WriteStartObject("automation_inventory");
        json.WriteNumber("controls", automation.Controls);
        json.WriteNumber("explicit_names", automation.ExplicitNames);
        json.WriteNumber("automation_ids", automation.AutomationIds);
        json.WriteNumber("help_texts", automation.HelpTexts);
        json.WriteNumber("duplicate_names_count", automation.DuplicateNames.Count);
        json.WriteNumber("duplicate_automation_ids_count", automation.DuplicateAutomationIds.Count);
        json.WriteNumber("blank_explicit_names_count", automation.BlankExplicitNames.Count);
        json.WriteNumber("unnamed_interactive_count", automation.UnnamedInteractive.Count);
        WriteStringArray(json, "unnamed_interactive", automation.UnnamedInteractive);
        WriteStringArray(json, "nodata_reasons", automation.NoDataReasons);
        json.WriteEndObject();

        json.WriteNumber("checks_emitted", 1);
        json.WriteEndObject();
    }

    private static void WriteStringArray(Utf8JsonWriter json, string name,
        IEnumerable<string> values)
    {
        json.WriteStartArray(name);
        foreach (string value in values)
        {
            json.WriteStringValue(value);
        }
        json.WriteEndArray();
    }
}
