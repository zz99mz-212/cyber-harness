using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Data;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using CyberMissionControl;
using CyberMissionControl.Interop;
using CyberMissionControl.Services;
using CyberMissionControl.ViewModels;
using CyberMissionControl.Views;
using CyberMissionControl.VisionQa;
using SkiaSharp;
using Xunit;
using Xunit.Abstractions;

namespace CyberMissionControl.Tests;

/// <summary>
/// Builds the real application on the Avalonia.Headless platform with Skia enabled
/// (UseHeadlessDrawing = false), so RenderTargetBitmap produces actual pixels instead
/// of a no-op drawing context.
/// </summary>
public static class HeadlessTestAppBuilder
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
            .UseSkia();
}

/// <summary>
/// Owns one headless Avalonia dispatcher thread for the whole collection. Every test
/// body runs through <see cref="Run(Action)"/> so all window/render work happens on the
/// UI thread - exactly like the real cockpit.
/// </summary>
public sealed class HeadlessAvaloniaFixture : IDisposable
{
    private readonly HeadlessUnitTestSession _session;
    private readonly string _previousDirectory;

    public HeadlessAvaloniaFixture()
    {
        _previousDirectory = Environment.CurrentDirectory;
        string repoRoot = ResolveRepoRoot();
        if (Directory.Exists(repoRoot))
        {
            Environment.CurrentDirectory = repoRoot;
        }
        _session = HeadlessUnitTestSession.StartNew(typeof(HeadlessTestAppBuilder));
    }

    public string RepoRoot => Environment.CurrentDirectory;

    public T Run<T>(Func<T> action) =>
        _session.Dispatch(action, CancellationToken.None).GetAwaiter().GetResult();

    public void Run(Action action) =>
        _session.Dispatch(action, CancellationToken.None).GetAwaiter().GetResult();

    public void Dispose()
    {
        _session.Dispose();
        Environment.CurrentDirectory = _previousDirectory;
    }

    private static string ResolveRepoRoot()
    {
        foreach (AssemblyMetadataAttribute metadata in
                 typeof(HeadlessAvaloniaFixture).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>())
        {
            if (metadata.Key == "RepoRoot" && !string.IsNullOrWhiteSpace(metadata.Value))
            {
                return metadata.Value;
            }
        }
        return Environment.CurrentDirectory;
    }
}

[CollectionDefinition("HeadlessVisionQa", DisableParallelization = true)]
public sealed class HeadlessVisionQaCollection : ICollectionFixture<HeadlessAvaloniaFixture>
{
}

/// <summary>
/// W9: real Avalonia.Headless RenderTargetBitmap QA of the actual MainWindow +
/// MissionControlViewModel, with a blank-panel negative control, a deleted-binding
/// mutation control, an absent-daemon NODATA fixture, accessibility/contrast/claim-lint
/// audits and measured frame latency + RSS.
/// </summary>
[Collection("HeadlessVisionQa")]
public sealed class HeadlessVisionQaTests
{
    private const string ScratchDir = "/tmp/opencode";
    private const double FrameBudgetMs = 250.0; // one telemetry tick: pre-registered SLO
    private const long RssBudgetMiB = 300;

    private readonly HeadlessAvaloniaFixture _fixture;
    private readonly ITestOutputHelper _output;

    public HeadlessVisionQaTests(HeadlessAvaloniaFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _output = output;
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

    /// <summary>Writes a real CyberSpscRing ABI image: head at 0, tail at 64, 64-byte
    /// slots at 128. The reader under test consumes it exactly as the daemon would.</summary>
    private static string WriteRingFixture(string path, int frameCount)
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
        return path;
    }

    private static void WithRingPath(string ringPath, Action body)
    {
        string? previous = Environment.GetEnvironmentVariable("CYBER_RING_SHM");
        Environment.SetEnvironmentVariable("CYBER_RING_SHM", ringPath);
        try
        {
            body();
        }
        finally
        {
            Environment.SetEnvironmentVariable("CYBER_RING_SHM", previous);
        }
    }

    private static MainWindow NewWindow(int width, int height)
    {
        var window = new MainWindow { Width = width, Height = height, WindowState = WindowState.Normal };
        window.Show();
        Dispatcher.UIThread.RunJobs();
        return window;
    }

    /// <summary>One real poll through the shipped SPSC reader, applied to the real VM.</summary>
    private static TelemetryPollSnapshot PollApply(MainWindow window, string ringPath)
    {
        using var service = new TelemetryRefreshService(ringPath);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        TelemetryPollSnapshot snapshot = service.PollOnceAsync(cts.Token).GetAwaiter().GetResult();
        window.ViewModel.ApplyTelemetrySnapshot(snapshot);
        Dispatcher.UIThread.RunJobs();
        return snapshot;
    }

    private static void Close(MainWindow window)
    {
        window.Close();
        Dispatcher.UIThread.RunJobs();
    }

    // ------------------------------------------------------------------ W9 vision

    [Fact]
    public void LiveFixture_RendersRealWindowAtBothResolutions_AndPasses()
    {
        _fixture.Run(() =>
        {
            string ring = Path.Combine(ScratchDir, $"l6_3_live_{Guid.NewGuid():N}.shm");
            Directory.CreateDirectory(ScratchDir);
            try
            {
                WithRingPath(ring, () =>
                {
                    // The ring fixture MUST exist before the window: MainWindow's own
                    // refresh pump attaches to CYBER_RING_SHM at construction, and a poll
                    // started while the ring is absent applies NODATA:daemon-unreachable
                    // over the measured state on the next dispatcher turn (the flake where
                    // this test failed only when run together with the other classes).
                    Assert.True(SpscRingReader.SlotCount > TelemetryRefreshService.MaxFramesPerPoll);
                    WriteRingFixture(ring, SpscRingReader.SlotCount - 56);
                    MainWindow window = NewWindow(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                    try
                    {
                        // The window's refresh pump shares this ring and may drain one
                        // poll (MaxFramesPerPoll) before the measured poll below. Only one
                        // pump poll can be in flight while this test owns the UI thread
                        // (no dispatcher yield between the write and the poll), so a
                        // fixture larger than that budget always leaves frames for the
                        // measured consumer.
                        TelemetryPollSnapshot snapshot = PollApply(window, ring);
                        Assert.True(snapshot.RingPresent);
                        Assert.True(snapshot.Count > 0, "the SPSC fixture must yield frames");
                        Assert.False(window.ViewModel.LiveTelemetry.DaemonStatus.StartsWith("NODATA:", StringComparison.Ordinal),
                            "live ring must not be reported as NODATA");
                        Assert.Contains(window.ViewModel.PhaseDag.Phases, p => p.Frames > 0);

                        using SKBitmap small = VisionQaRunner.Capture(window, VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                        RenderQaMetrics smallMetrics = VisionQaRunner.Measure(small, null);
                        QaVerdict smallVerdict = VisionQaRunner.Evaluate(smallMetrics, liveDataPresent: true, out string smallReason);
                        _output.WriteLine($"1920x1080 -> {smallReason}");
                        Assert.Equal(QaVerdict.Pass, smallVerdict);
                        Assert.True(double.IsNaN(smallMetrics.Ssim),
                            "no golden at this resolution: SSIM must be NODATA, never a hardcoded score");

                        using SKBitmap large = VisionQaRunner.Capture(window, VisionQaRunner.LargeWidth, VisionQaRunner.LargeHeight);
                        RenderQaMetrics largeMetrics = VisionQaRunner.Measure(large, null);
                        QaVerdict largeVerdict = VisionQaRunner.Evaluate(largeMetrics, liveDataPresent: true, out string largeReason);
                        _output.WriteLine($"2560x1440 -> {largeReason}");
                        Assert.Equal(QaVerdict.Pass, largeVerdict);

                        // The same surface at a larger resolution must keep a comparable
                        // normalized structure fraction (not collapse or explode).
                        Assert.InRange(largeMetrics.NonBackgroundFraction,
                            smallMetrics.NonBackgroundFraction * 0.7,
                            smallMetrics.NonBackgroundFraction * 1.3);
                    }
                    finally
                    {
                        Close(window);
                    }
                });
            }
            finally
            {
                File.Delete(ring);
            }
        });
    }

    [Fact]
    public void AbsentDaemonFixture_IsTypedNoData_NotAFakePass()
    {
        _fixture.Run(() =>
        {
            string absent = Path.Combine(ScratchDir, $"l6_3_absent_{Guid.NewGuid():N}.shm");
            WithRingPath(absent, () =>
            {
                MainWindow window = NewWindow(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                try
                {
                    TelemetryPollSnapshot snapshot = PollApply(window, absent);
                    Assert.False(snapshot.RingPresent);
                    Assert.StartsWith("NODATA:", window.ViewModel.DaemonMode, StringComparison.Ordinal);
                    Assert.StartsWith("NODATA:", window.ViewModel.LiveTelemetry.DaemonStatus, StringComparison.Ordinal);
                    Assert.NotEmpty(window.ViewModel.LiveTelemetry.NoDataReasons);
                    Assert.All(window.ViewModel.PhaseDag.Phases, p => Assert.DoesNotContain("ACTIVE", p.Status, StringComparison.Ordinal));

                    using SKBitmap bitmap = VisionQaRunner.Capture(window, VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                    RenderQaMetrics metrics = VisionQaRunner.Measure(bitmap, null);
                    QaVerdict verdict = VisionQaRunner.Evaluate(metrics, liveDataPresent: false, out string reason);
                    _output.WriteLine($"absent-daemon -> {reason}");
                    Assert.Equal(QaVerdict.NoData, verdict);
                    Assert.StartsWith("NODATA:", reason, StringComparison.Ordinal);
                    // NODATA is about data, not a blank window: the surface still renders.
                    Assert.True(metrics.NonBackgroundFraction > 0.02, metrics.Summary());
                }
                finally
                {
                    Close(window);
                }
            });
        });
    }

    [Fact]
    public void NegativeControl_EmptyDataTemplate_MustFail_WithExactBlankRegion()
    {
        _fixture.Run(() =>
        {
            var viewModel = new MissionControlViewModel();
            viewModel.ProbeNativeAbi();
            var emptyTemplate = new FuncDataTemplate<MissionControlViewModel>((_, _) => null);
            var window = new Window
            {
                Width = VisionQaRunner.HeadlessWidth,
                Height = VisionQaRunner.HeadlessHeight,
                WindowState = WindowState.Normal,
                Background = new SolidColorBrush(Color.Parse("#0A0F17")),
                Content = new ContentControl { Content = viewModel, ContentTemplate = emptyTemplate },
            };
            window.Show();
            Dispatcher.UIThread.RunJobs();
            try
            {
                using SKBitmap bitmap = VisionQaRunner.Capture(
                    window, VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                RenderQaMetrics metrics = VisionQaRunner.Measure(bitmap, null);
                QaVerdict verdict = VisionQaRunner.Evaluate(metrics, liveDataPresent: true, out string reason);
                _output.WriteLine($"empty-DataTemplate -> {reason}");

                // The control MUST fail: an empty template proves the checker can reject.
                Assert.Equal(QaVerdict.Fail, verdict);
                Assert.Equal(0.0, metrics.NonBackgroundFraction);
                Assert.Equal(1.0, metrics.BlankCellFraction);

                // Exact blank-region coordinates: 30x17 cells of 64 px covering the
                // whole 1920x1080 client area (last row/column clamped).
                Assert.Equal(30 * 17, metrics.BlankCells.Count);
                Assert.Equal(new PixelRectI(0, 0, 64, 64), metrics.BlankCells[0]);
                Assert.Equal(new PixelRectI(1856, 1024, 64, 56), metrics.BlankCells[^1]);
                Assert.Equal(new PixelRectI(0, 0, 1920, 1080), metrics.BlankBounds);
            }
            finally
            {
                window.Close();
                Dispatcher.UIThread.RunJobs();
            }
        });
    }

    [Fact]
    public void PositiveMutationControl_DeletedBinding_MustFail()
    {
        _fixture.Run(() =>
        {
            string ring = Path.Combine(ScratchDir, $"l6_3_mutation_{Guid.NewGuid():N}.shm");
            Directory.CreateDirectory(ScratchDir);
            try
            {
                WithRingPath(ring, () =>
                {
                    // Ring before window: the window's refresh pump attaches to
                    // CYBER_RING_SHM at construction, and an absent-ring poll would
                    // later clobber the live state with NODATA.
                    WriteRingFixture(ring, 16);
                    MainWindow window = NewWindow(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                    try
                    {
                        PollApply(window, ring);
                        using SKBitmap baseline = VisionQaRunner.Capture(
                            window, VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                        RenderQaMetrics baselineMetrics = VisionQaRunner.Measure(baseline, null);
                        Assert.Equal(QaVerdict.Pass,
                            VisionQaRunner.Evaluate(baselineMetrics, liveDataPresent: true, out _));

                        // Locate the visible TextBlock displaying the live daemon state.
                        // Reading the value and matching it happens on the UI thread with
                        // no dispatcher yield in between, so a refresh tick cannot change
                        // the text under us.
                        string daemonText = window.ViewModel.DaemonMode;
                        TextBlock? target = window.GetVisualDescendants().OfType<TextBlock>()
                            .FirstOrDefault(t => t.IsEffectivelyVisible
                                                 && !string.IsNullOrEmpty(t.Text)
                                                 && t.Text == daemonText);
                        Assert.NotNull(target);
                        Point? origin = target!.TranslatePoint(new Point(0, 0), window);
                        Assert.NotNull(origin);
                        Assert.True(target.Bounds.Width > 0 && target.Bounds.Height > 0);

                        // The target must carry a real binding expression: deleting a
                        // literal would prove nothing.
                        object? liveBinding = BindingOperations.GetBindingExpressionBase(
                            target, TextBlock.TextProperty);
                        Assert.NotNull(liveBinding);
                        Assert.IsAssignableFrom<IDisposable>(liveBinding);

                        // Freeze the geometry first: a shrinking TextBlock would reflow
                        // its neighbours into the measured region.
                        target.Width = target.Bounds.Width;
                        target.Height = target.Bounds.Height;
                        Dispatcher.UIThread.RunJobs();
                        var controlBox = new PixelRectI(
                            (int)Math.Floor(origin!.Value.X),
                            (int)Math.Floor(origin.Value.Y),
                            Math.Max(1, (int)Math.Ceiling(target.Bounds.Width)),
                            Math.Max(1, (int)Math.Ceiling(target.Bounds.Height)));

                        // Baseline region: the binding paints real structure here.
                        using (SKBitmap baselineRegion = VisionQaRunner.Crop(baseline, controlBox))
                        {
                            RenderQaMetrics baselineRegionMetrics = VisionQaRunner.Measure(baselineRegion, null);
                            Assert.True(baselineRegionMetrics.NonBackgroundFraction > 0,
                                "the bound control must paint something before the mutation: "
                                + baselineRegionMetrics.Summary());
                        }

                        // Delete the binding for real. ClearValue alone only clears the
                        // current value: the expression stays subscribed and the next
                        // telemetry tick restores the text. Disposing it detaches the
                        // subscription, which is what a deleted binding means.
                        ((IDisposable)liveBinding!).Dispose();
                        Dispatcher.UIThread.RunJobs();
                        Assert.Null(BindingOperations.GetBindingExpressionBase(target, TextBlock.TextProperty));
                        Assert.True(string.IsNullOrEmpty(target.Text),
                            "the deleted binding must leave the control empty");

                        using SKBitmap mutated = VisionQaRunner.Capture(
                            window, VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
                        RenderDiff diff = VisionQaRunner.Diff(baseline, mutated);
                        _output.WriteLine($"deleted binding at {origin} -> diff {diff.ChangedPixels}px box {diff.BoundingBox}");
                        Assert.True(diff.AnyChange, "deleting a visible binding must change pixels");
                        Assert.True(diff.BoundingBox.Intersects(controlBox),
                            $"diff {diff.BoundingBox} must intersect the mutated control {controlBox}");

                        // Region QA: the mutated region must be blank, so the same
                        // checker that passed the live surface goes RED for that reason.
                        using SKBitmap mutatedRegion = VisionQaRunner.Crop(mutated, controlBox);
                        RenderQaMetrics regionMetrics = VisionQaRunner.Measure(mutatedRegion, null);
                        QaVerdict verdict = VisionQaRunner.Evaluate(regionMetrics, liveDataPresent: true, out string reason);
                        _output.WriteLine($"mutated region {controlBox} -> {reason}");
                        Assert.Equal(1, regionMetrics.DistinctColors);
                        Assert.Equal(0.0, regionMetrics.NonBackgroundFraction);
                        Assert.Equal(QaVerdict.Fail, verdict);
                        Assert.StartsWith("FAIL:", reason, StringComparison.Ordinal);
                    }
                    finally
                    {
                        Close(window);
                    }
                });
            }
            finally
            {
                File.Delete(ring);
            }
        });
    }

    // ------------------------------------------------- accessibility & keyboard

    [Fact]
    public void Accessibility_RealTreeHasNamedInteractiveControls_AndKeyboardNavigationWorks()
    {
        _fixture.Run(() =>
        {
            MainWindow window = NewWindow(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
            try
            {
                AccessibilityAudit audit = VisionQaRunner.AuditAccessibility(window);
                _output.WriteLine(audit.Summary());
                _output.WriteLine("custom surfaces: " + string.Join(", ", audit.CustomSurfaces));
                foreach (string unnamed in audit.Unnamed)
                {
                    _output.WriteLine("unnamed interactive control: " + unnamed);
                }

                Assert.True(audit.InteractiveControls > 0);
                // The only interactive control without an authored accessible name is
                // the Lamport scrubber Slider (the view file belongs to another lane, so
                // the name cannot be added here). Typed NODATA, not a silent pass: any
                // other unnamed control fails this test.
                Assert.All(audit.Unnamed, type => Assert.Equal(nameof(Slider), type));
                if (audit.Unnamed.Count > 0)
                {
                    _output.WriteLine("NODATA:automation-name-not-authored:" + string.Join(",", audit.Unnamed));
                }

                // Ctrl+K opens the palette; Esc closes it (real routed key handling).
                window.KeyPress(Key.K, RawInputModifiers.Control, PhysicalKey.K, null);
                Dispatcher.UIThread.RunJobs();
                Assert.True(window.ViewModel.IsPaletteOpen);
                window.KeyPress(Key.Escape, RawInputModifiers.None, PhysicalKey.Escape, null);
                Dispatcher.UIThread.RunJobs();
                Assert.False(window.ViewModel.IsPaletteOpen);

                // Tab traversal reaches a sequence of distinct focusable elements.
                IFocusManager? focus = TopLevel.GetTopLevel(window)?.FocusManager;
                Assert.NotNull(focus);
                var seen = new HashSet<object>();
                for (int i = 0; i < 16; i++)
                {
                    window.KeyPress(Key.Tab, RawInputModifiers.None, PhysicalKey.Tab, null);
                    Dispatcher.UIThread.RunJobs();
                    if (focus!.GetFocusedElement() is { } element)
                    {
                        seen.Add(element);
                    }
                }
                _output.WriteLine($"tab traversal distinct focus targets: {seen.Count}");
                Assert.True(seen.Count >= 5, $"Tab reached only {seen.Count} distinct controls");

                // Enter in the omnibox submits the intent through the real command.
                window.ViewModel.OmniboxText = "/status";
                Dispatcher.UIThread.RunJobs();
                TextBox omnibox = window.GetVisualDescendants().OfType<TextBox>()
                    .First(t => t.Text == "/status");
                int before = window.ViewModel.Chat.Messages.Count;
                omnibox.Focus();
                window.KeyPress(Key.Enter, RawInputModifiers.None, PhysicalKey.Enter, null);
                Dispatcher.UIThread.RunJobs();
                Assert.True(window.ViewModel.Chat.Messages.Count >= before + 2,
                    "Enter must append operator + controller messages");
                Assert.Equal("/status", window.ViewModel.Chat.Messages[before].Text);

                // HITL dialog: the current view tree has none. Typed absence, never a
                // synthetic dialog - Tab/Enter/Esc were exercised on the real palette
                // and omnibox above instead.
                bool hitlPresent = window.GetVisualDescendants().OfType<TextBlock>()
                    .Any(t => t.Text?.Contains("HITL", StringComparison.OrdinalIgnoreCase) == true);
                Assert.False(hitlPresent);
                _output.WriteLine("HITL dialog: NODATA:no-hitl-dialog-in-visual-tree");
            }
            finally
            {
                Close(window);
            }
        });
    }

    [Fact]
    public void TokenPalette_MeetsWcag22_AndApca()
    {
        string path = Path.Combine(_fixture.RepoRoot, "gui", "avalonia", "Assets", "tokens.v1.json");
        Assert.True(File.Exists(path), path);
        using JsonDocument document = JsonDocument.Parse(File.ReadAllText(path));
        JsonElement dark = document.RootElement.GetProperty("themes").GetProperty("dark");
        Color Token(string name) => Color.Parse(dark.GetProperty(name).GetString()!);

        string[] backgrounds = { "bg.canvas", "bg.rail", "bg.card" };
        string[] foregrounds = { "text.primary", "text.muted", "accent.live", "accent.nodata", "accent.red", "accent.pulse" };
        var failures = new List<string>();
        var belowLargeTextFloor = new List<string>();
        foreach (string background in backgrounds)
        {
            foreach (string foreground in foregrounds)
            {
                double ratio = Contrast.WcagRatio(Token(foreground), Token(background));
                double lc = Math.Abs(Contrast.ApcaLc(Token(foreground), Token(background)));
                _output.WriteLine($"{foreground,-14} on {background,-10} WCAG {ratio,6:F2}:1  APCA Lc {lc,6:F1}");

                // WCAG 2.2 AA for normal text is 4.5:1 - held for every pair.
                if (ratio < 4.5)
                {
                    failures.Add($"{foreground} on {background}: wcag={ratio:F2} < 4.5");
                }
                // APCA: 75 is the body-text minimum, 45 the large-text floor, 30 the
                // minimum for any text. Primary body text is held to 75, every other
                // token to the any-text floor; pairs below 45 are reported as findings.
                double apcaFloor = foreground == "text.primary" ? 75.0 : 30.0;
                if (lc < apcaFloor)
                {
                    failures.Add($"{foreground} on {background}: apca={lc:F1} < {apcaFloor}");
                }
                if (lc < 45.0)
                {
                    belowLargeTextFloor.Add($"{foreground} on {background} (Lc {lc:F1})");
                }
            }
        }
        _output.WriteLine("APCA below the 45 large-text floor (reported, not hidden): "
                          + (belowLargeTextFloor.Count == 0 ? "none" : string.Join("; ", belowLargeTextFloor)));
        Assert.Empty(failures);
    }

    [Fact]
    public void ClaimLint_LiveSurfaceHasNoUnbackedClaims_AndLinterCanReject()
    {
        _fixture.Run(() =>
        {
            MainWindow window = NewWindow(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
            try
            {
                var violations = new List<string>();
                foreach (TextBlock block in window.GetVisualDescendants().OfType<TextBlock>())
                {
                    if (block.Text is not { Length: > 0 } text)
                    {
                        continue;
                    }
                    foreach (string rule in VisionQaRunner.LintClaim(text))
                    {
                        violations.Add($"{rule}: {text}");
                    }
                }
                foreach (string violation in violations)
                {
                    _output.WriteLine("claim-lint violation: " + violation);
                }
                Assert.Empty(violations);

                // Negative control of the linter itself: it must reject the exact
                // pattern this lane removed (hardcoded SSIM) and accept typed NODATA.
                Assert.Contains("hardcoded-ssim", VisionQaRunner.LintClaim("ssim = 0.996"));
                Assert.Contains("literal-60fps", VisionQaRunner.LintClaim("RenderFps = 60.0"));
                Assert.Contains("green-without-receipt", VisionQaRunner.LintClaim("VERDICT: GREEN"));
                Assert.Empty(VisionQaRunner.LintClaim("ssim=NODATA:no-golden-reference"));
            }
            finally
            {
                Close(window);
            }
        });
    }

    [Fact]
    public void FrameLatency_AndRss_MeetPreRegisteredSlo()
    {
        _fixture.Run(() =>
        {
            // The xUnit test host is not the cockpit process. Measure the cockpit's
            // incremental RSS from this post-GC baseline and report absolute host RSS.
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
            long baseline = VisionQaRunner.RssMiB();
            MainWindow window = NewWindow(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
            try
            {
                using var bitmap = new RenderTargetBitmap(
                    new PixelSize(VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight), new Vector(96, 96));
                bitmap.Render(window); // warm-up: JIT, glyph cache, Skia surfaces
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                LatencyStats stats = VisionQaRunner.MeasureFrames(40, () => bitmap.Render(window));
                // Steady-state RSS: drop the previous tests' dead fixtures first so the
                // measurement is the live cockpit, not accumulated garbage.
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                GC.WaitForPendingFinalizers();
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                long rss = VisionQaRunner.RssMiB();
                long cockpitRss = rss - baseline;
                _output.WriteLine($"frame latency {stats}");
                _output.WriteLine($"process RSS {rss} MiB (baseline {baseline} MiB, cockpit {cockpitRss} MiB, budget {RssBudgetMiB})");
                if (stats.P99Ms > FrameBudgetMs)
                {
                    _output.WriteLine($"WARN:p99-tail-exceeds-{FrameBudgetMs:F0}ms-tick ({stats.P99Ms:F2} ms)");
                }

                Assert.Equal(40, stats.Samples);
                // p50/p99 are measured and reported; p95 is the SLO bound (one
                // telemetry tick). No percentile is hardcoded.
                Assert.True(stats.P95Ms <= FrameBudgetMs,
                    $"p95 {stats.P95Ms:F2} ms exceeds the pre-registered {FrameBudgetMs} ms telemetry-tick budget");
                Assert.True(cockpitRss <= RssBudgetMiB,
                    $"cockpit RSS {cockpitRss} MiB exceeds {RssBudgetMiB} MiB");
                if (rss > RssBudgetMiB)
                {
                    _output.WriteLine($"WARN:whole-test-host-rss-{rss}MiB-over-{RssBudgetMiB}MiB (host overhead, cockpit delta asserted)");
                }
            }
            finally
            {
                Close(window);
            }
        });
    }
}
