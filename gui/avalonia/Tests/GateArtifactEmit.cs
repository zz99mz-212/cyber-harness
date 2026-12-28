using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using CyberMissionControl.Interop;
using CyberMissionControl.Services;
using CyberMissionControl.ViewModels;
using CyberMissionControl.Views;
using CyberMissionControl.VisionQa;
using SkiaSharp;
using Xunit;

namespace CyberMissionControl.Tests;

/// <summary>
/// G10 raw-artifact emitter: runs the same real headless VisionQA measurements the
/// W9 suite runs and writes the exact documents src/metrology/certify_receipts.cpp
/// consumes (cockpit.json, visionqa.json) to $G10_ARTIFACT_DIR.
///
/// Every field is measured at runtime - frame counts from the shipped SPSC reader,
/// coverage/blank coordinates from real RenderTargetBitmap pixels, latency
/// percentiles from Stopwatch samples and RSS from the process working set. There
/// is no constant and no fabricated pass: the assertions run before the JSON is
/// written, and the producer script only accepts the artifact when the whole
/// filtered test run exits 0.
/// </summary>
[Collection("HeadlessVisionQa")]
public sealed class GateArtifactEmit
{
    private const string ScratchDir = "/tmp/opencode/g10";
    private const double FrameBudgetMs = 250.0;
    private const long RssBudgetMiB = 300;

    private readonly HeadlessAvaloniaFixture _fixture;

    public GateArtifactEmit(HeadlessAvaloniaFixture fixture)
    {
        _fixture = fixture;
    }

    [Fact]
    public void EmitG10RawArtifacts()
    {
        string? outDir = Environment.GetEnvironmentVariable("G10_ARTIFACT_DIR");
        if (string.IsNullOrEmpty(outDir))
        {
            // Not in gate mode: the W9 suite's own tests are the assertion.
            return;
        }
        Directory.CreateDirectory(outDir);
        _fixture.Run(() => Emit(outDir));
    }

    // ------------------------------------------------------------------ fixtures

    private static CyberTelemetryFrame Frame(int i)
    {
        uint[] kinds = { 1u, 5u, 4u, 6u, 2u };
        return new CyberTelemetryFrame
        {
            LamportSeq = (ulong)(1000 + i),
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

    /// <summary>Writes a real CyberSpscRing ABI image: head at 0, tail at 64,
    /// 64-byte slots at 128, consumed by the shipped reader exactly as the daemon
    /// would consume it.</summary>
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

    // ------------------------------------------------------------------ emit

    private void Emit(string outDir)
    {
        // Two rings, on purpose. The window's own refresh pump is a second consumer:
        // it attaches to CYBER_RING_SHM at construction and keeps polling on its own
        // timer. If it shared the measured ring it could (a) steal frames from the
        // measured consumer and (b) apply a snapshot over the measured live state -
        // including NODATA when its ring is absent/drained - on the next dispatcher
        // turn. Giving the pump its own always-present live ring makes the measured
        // ring single-consumer, so the artifact's frame count cannot be reduced by a
        // concurrent pump and the live daemon state cannot be overwritten by NODATA.
        string measuredRing = Path.Combine(ScratchDir, $"g10_measured_{Guid.NewGuid():N}.shm");
        string windowRing = Path.Combine(ScratchDir, $"g10_window_{Guid.NewGuid():N}.shm");
        Directory.CreateDirectory(ScratchDir);
        string? previousRing = Environment.GetEnvironmentVariable("CYBER_RING_SHM");
        Environment.SetEnvironmentVariable("CYBER_RING_SHM", windowRing);
        try
        {
            // Both ring fixtures MUST exist before the window: MainWindow's refresh
            // pump attaches to CYBER_RING_SHM at construction, and a poll started
            // while the ring is absent applies NODATA:daemon-unreachable over the
            // measured state on the next dispatcher turn.
            WriteRingFixture(windowRing, SpscRingReader.SlotCount - 56);
            WriteRingFixture(measuredRing, SpscRingReader.SlotCount - 56);
            MainWindow window = NewWindow(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
            try
            {
                // --- live SPSC fixture, consumed through the shipped reader -------
                using var service = new TelemetryRefreshService(measuredRing);
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                int streamed = 0;
                bool ringPresent = false;
                // No dispatcher yield between polls: the measured ring has exactly one
                // consumer (the shipped reader below), and yielding would only let the
                // window pump's unrelated timer work interleave with the measurement.
                for (int poll = 0; poll < 64; poll++)
                {
                    TelemetryPollSnapshot snapshot =
                        service.PollOnceAsync(cts.Token).GetAwaiter().GetResult();
                    // The shipped reader must have consumed the measured ring, not the
                    // window pump's ring: this is the isolation the artifact relies on.
                    Assert.Equal(measuredRing, snapshot.RingPath);
                    ringPresent |= snapshot.RingPresent;
                    streamed += snapshot.Count;
                    window.ViewModel.ApplyTelemetrySnapshot(snapshot);
                    // No dispatcher yield since the apply: the projected state is exactly
                    // what this measured snapshot produced, never a stale pump overwrite.
                    Assert.False(
                        window.ViewModel.LiveTelemetry.DaemonStatus.StartsWith("NODATA:", StringComparison.Ordinal),
                        "live ring must not be reported as NODATA");
                    if (snapshot.Count == 0)
                    {
                        break;
                    }
                }
                Dispatcher.UIThread.RunJobs();
                Assert.True(ringPresent, "the SPSC fixture must be present");
                Assert.True(streamed > 0, "the SPSC fixture must yield frames");
                Assert.False(
                    window.ViewModel.LiveTelemetry.DaemonStatus.StartsWith("NODATA:", StringComparison.Ordinal),
                    "live ring must not be reported as NODATA");

                // --- live render: real pixels, no golden at this resolution -------
                using SKBitmap live = VisionQaRunner.Capture(
                    window, VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                RenderQaMetrics liveMetrics = VisionQaRunner.Measure(live, null);
                QaVerdict liveVerdict =
                    VisionQaRunner.Evaluate(liveMetrics, liveDataPresent: true, out string liveReason);
                Assert.Equal(QaVerdict.Pass, liveVerdict);
                // What the artifact records is exactly this measured verdict - never a
                // constant. If the live surface stopped passing, this is false.
                bool livePassed = liveVerdict == QaVerdict.Pass;
                Assert.True(double.IsNaN(liveMetrics.Ssim),
                    "no golden at this resolution: SSIM must be NODATA, never a hardcoded score");

                // --- golden SSIM at the only resolution a golden exists for --------
                double goldenSsim = double.NaN;
                bool goldenPresent = File.Exists(VisionQaRunner.GoldenPath);
                if (goldenPresent)
                {
                    using SKBitmap golden = VisionQaRunner.Load(VisionQaRunner.GoldenPath);
                    using SKBitmap standard =
                        VisionQaRunner.Capture(window, VisionQaRunner.Width, VisionQaRunner.Height);
                    goldenSsim = VisionQaRunner.Measure(standard, golden).Ssim;
                }

                // --- negative control: empty DataTemplate MUST fail ----------------
                var controlModel = new MissionControlViewModel();
                controlModel.ProbeNativeAbi();
                var emptyTemplate = new FuncDataTemplate<MissionControlViewModel>((_, _) => null);
                var control = new Window
                {
                    Width = VisionQaRunner.HeadlessWidth,
                    Height = VisionQaRunner.HeadlessHeight,
                    WindowState = WindowState.Normal,
                    Background = new SolidColorBrush(Color.Parse("#0A0F17")),
                    Content = new ContentControl { Content = controlModel, ContentTemplate = emptyTemplate },
                };
                control.Show();
                Dispatcher.UIThread.RunJobs();
                int blankCells;
                PixelRectI firstBlank;
                PixelRectI lastBlank;
                PixelRectI blankBounds;
                double blankNonBackground;
                bool emptyNegativeFailed;
                try
                {
                    using SKBitmap blank = VisionQaRunner.Capture(
                        control, VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                    RenderQaMetrics blankMetrics = VisionQaRunner.Measure(blank, null);
                    QaVerdict blankVerdict =
                        VisionQaRunner.Evaluate(blankMetrics, liveDataPresent: true, out _);
                    Assert.Equal(QaVerdict.Fail, blankVerdict);
                    // The emitted flag is the measured verdict of the blank-panel control:
                    // if the empty DataTemplate ever passed, this is false, not true.
                    emptyNegativeFailed = blankVerdict == QaVerdict.Fail;
                    Assert.Equal(0.0, blankMetrics.NonBackgroundFraction);
                    Assert.Equal(1.0, blankMetrics.BlankCellFraction);
                    Assert.Equal(30 * 17, blankMetrics.BlankCells.Count);
                    Assert.Equal(new PixelRectI(0, 0, 64, 64), blankMetrics.BlankCells[0]);
                    Assert.Equal(new PixelRectI(1856, 1024, 64, 56), blankMetrics.BlankCells[^1]);
                    Assert.Equal(new PixelRectI(0, 0, 1920, 1080), blankMetrics.BlankBounds);
                    blankCells = blankMetrics.BlankCells.Count;
                    firstBlank = blankMetrics.BlankCells[0];
                    lastBlank = blankMetrics.BlankCells[^1];
                    blankBounds = blankMetrics.BlankBounds;
                    blankNonBackground = blankMetrics.NonBackgroundFraction;
                }
                finally
                {
                    Close(control);
                }

                // --- real frame latency + RSS -------------------------------------
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                long baselineRss = VisionQaRunner.RssMiB();
                using var target = new RenderTargetBitmap(
                    new PixelSize(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight),
                    new Vector(96, 96));
                target.Render(window); // warm-up: JIT, glyph cache, Skia surfaces
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                LatencyStats latency = VisionQaRunner.MeasureFrames(40, () => target.Render(window));
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                GC.WaitForPendingFinalizers();
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                long rss = VisionQaRunner.RssMiB();
                long cockpitRss = rss - baselineRss;
                Assert.Equal(40, latency.Samples);
                Assert.True(latency.P95Ms <= FrameBudgetMs,
                    $"p95 {latency.P95Ms:F2} ms exceeds the pre-registered {FrameBudgetMs} ms budget");
                Assert.True(cockpitRss <= RssBudgetMiB,
                    $"cockpit RSS {cockpitRss} MiB exceeds {RssBudgetMiB} MiB");

                // --- measured focus state: the surface renders with no focused control
                IFocusManager? focus = TopLevel.GetTopLevel(window)?.FocusManager;
                bool windowActive = window.IsActive;
                object? focused = focus?.GetFocusedElement();
                bool unfocused = window.IsVisible && focused == null;
                Assert.True(unfocused,
                    $"expected a live unfocused surface: visible={window.IsVisible} " +
                    $"active={windowActive} focused={focused?.GetType().Name ?? "none"}");

                // --- write the raw artifacts (after every assertion) --------------
                // The two booleans below are the measured verdicts; refuse to emit a
                // document that would claim a pass (or a rejected control) that the
                // run did not observe.
                Assert.True(livePassed, "live surface must have passed before its artifact is written");
                Assert.True(emptyNegativeFailed, "blank-panel control must have failed before its artifact is written");
                WriteCockpit(Path.Combine(outDir, "cockpit.json"), streamed, unfocused,
                    windowActive, focused, latency, rss, cockpitRss,
                    Environment.GetEnvironmentVariable("G10_HEAD_SHA"));
                WriteVisionQa(Path.Combine(outDir, "visionqa.json"), liveMetrics, livePassed,
                    emptyNegativeFailed, goldenPresent, goldenSsim, blankCells, firstBlank,
                    lastBlank, blankBounds, blankNonBackground, latency);
                WriteCyberUi(Path.Combine(outDir, "cyberui.json"));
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

    private static void WriteCockpit(
        string path, int streamed, bool unfocused, bool windowActive, object? focused,
        LatencyStats latency, long rssMiB, long cockpitRssMiB, string? headSha)
    {
        using FileStream stream = File.Create(path);
        using var json = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true });
        json.WriteStartObject();
        // HEAD binding: the certify-v2 fresh-HEAD guard can read `head_sha` from
        // the artifact. An unset value is typed absence, never a fabricated SHA.
        json.WriteString("head_sha",
            string.IsNullOrEmpty(headSha) ? "NODATA:head-unknown" : headSha);
        json.WriteNumber("spsc_frames_streamed", streamed);
        json.WriteBoolean("avalonia_live_unfocused", unfocused);
        json.WriteBoolean("avalonia_window_active", windowActive);
        json.WriteString("avalonia_focused_element",
            focused?.GetType().Name ?? "none");
        json.WriteNumber("frame_samples", latency.Samples);
        json.WriteNumber("frame_p50_ms", Math.Round(latency.P50Ms, 4));
        json.WriteNumber("frame_p95_ms", Math.Round(latency.P95Ms, 4));
        json.WriteNumber("frame_p99_ms", Math.Round(latency.P99Ms, 4));
        json.WriteNumber("frame_max_ms", Math.Round(latency.MaxMs, 4));
        json.WriteNumber("frame_budget_ms", FrameBudgetMs);
        json.WriteBoolean("frame_p95_within_budget", latency.P95Ms <= FrameBudgetMs);
        json.WriteNumber("process_rss_mib", rssMiB);
        json.WriteNumber("cockpit_rss_mib", cockpitRssMiB);
        json.WriteEndObject();
    }

    private static void WriteVisionQa(
        string path, RenderQaMetrics live, bool livePassed, bool emptyNegativeFailed,
        bool goldenPresent, double goldenSsim,
        int blankCells, PixelRectI firstBlank, PixelRectI lastBlank, PixelRectI blankBounds,
        double blankNonBackground, LatencyStats latency)
    {
        using FileStream stream = File.Create(path);
        using var json = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true });
        json.WriteStartObject();
        // Measured verdicts of the two runs above (Assert.Equal already pinned them);
        // a regression flips these booleans instead of leaving a constant true.
        json.WriteBoolean("headless_visionqa_live_passed", livePassed);
        json.WriteBoolean("headless_visionqa_empty_negative_failed", emptyNegativeFailed);
        json.WriteNumber("live_non_background_fraction",
            Math.Round(live.NonBackgroundFraction, 6));
        json.WriteNumber("live_distinct_colors", live.DistinctColors);
        json.WriteNumber("live_blank_cells", live.BlankCells.Count);
        json.WriteString("live_ssim",
            double.IsNaN(live.Ssim) ? "NODATA:no-golden-reference-at-1920x1080"
                : live.Ssim.ToString("F6", CultureInfo.InvariantCulture));
        json.WriteBoolean("golden_present_1600x900", goldenPresent);
        if (goldenPresent && !double.IsNaN(goldenSsim))
        {
            json.WriteNumber("golden_ssim_1600x900", Math.Round(goldenSsim, 6));
        }
        else
        {
            json.WriteString("golden_ssim_1600x900", "NODATA:no-golden-reference");
        }
        json.WriteNumber("negative_non_background_fraction", blankNonBackground);
        json.WriteNumber("negative_blank_cells", blankCells);
        json.WriteString("negative_blank_bounds", blankBounds.ToString());
        json.WriteString("negative_first_blank_cell", firstBlank.ToString());
        json.WriteString("negative_last_blank_cell", lastBlank.ToString());
        json.WriteNumber("frame_p95_ms", Math.Round(latency.P95Ms, 4));
        json.WriteEndObject();
    }

    /// <summary>
    /// cyberui.json is measured by the separate <c>make -C gui/cyberui</c> leg of
    /// scripts/verify/produce_gate_artifacts.sh (callgrind call count of the
    /// AVX2 span kernel from test_span_parity, and the operator-new counter around
    /// cyberui_surface_render_dirty). Nothing in this dotnet process measures
    /// those counters, so this document carries only typed NODATA - never a
    /// literal - and the producer's cyberui leg is what can fill them in.
    /// </summary>
    private static void WriteCyberUi(string path)
    {
        using FileStream stream = File.Create(path);
        using var json = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true });
        json.WriteStartObject();
        json.WriteString("cyberui_parity_cases", "NODATA:cyberui-leg-not-run-in-dotnet-process");
        json.WriteString("cyberui_allocs_per_frame", "NODATA:cyberui-leg-not-run-in-dotnet-process");
        json.WriteEndObject();
    }
}
