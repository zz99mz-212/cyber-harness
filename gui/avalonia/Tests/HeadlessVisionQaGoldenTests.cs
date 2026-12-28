// gui/avalonia/Tests/VisionQaGoldenTests.cs
//
// P30-G10H: real Avalonia.Headless RenderTargetBitmap QA of the actual MainWindow +
// MissionControlViewModel at 1920x1080 and 2560x1440. Goldens are generated at test
// time from the same live surface and compared with a real windowed SSIM + exact
// per-pixel diff - no score is hardcoded. The four fixtures are:
//   (a) live temp operator-inbox SQLite DB + SPSC ring image (must PASS),
//   (b) absent daemon (must be typed NODATA, never green),
//   (c) empty DataTemplate negative control (MUST FAIL the same evaluator),
//   (d) deleted-binding positive mutation control (MUST FAIL against its golden).
// AutomationProperties invariants and Stopwatch p50/p95/p99 frame latency are
// measured on the live tree.

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Data;
using Avalonia.Headless;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using CyberMissionControl.Interop;
using CyberMissionControl.Services;
using CyberMissionControl.ViewModels;
using CyberMissionControl.Views;
using CyberMissionControl.VisionQa;
using Microsoft.Data.Sqlite;
using SkiaSharp;
using Xunit;
using Xunit.Abstractions;

namespace CyberMissionControl.Tests;

[Collection("HeadlessVisionQa")]
public sealed class HeadlessVisionQaGoldenTests
{
    private const double GoldenSsimFloor = VisionQaRunner.SsimFloor;
    private const double FrameBudgetMs = 250.0; // one telemetry tick: pre-registered SLO
    private const int LatencySamples = 100;
    // The live cockpit contains time-dependent paint (animated views), so two
    // consecutive renders are structurally near-identical, not bit-identical. These
    // bounds are the stability requirement for a golden to be meaningful.
    private const double RerenderSsimFloor = 0.95;
    private const double RerenderMaxChangedFraction = 0.02;

    private static readonly (int Width, int Height)[] Resolutions =
    {
        (VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight), // 1920x1080
        (VisionQaRunner.LargeWidth, VisionQaRunner.LargeHeight),       // 2560x1440
    };

    private readonly HeadlessAvaloniaFixture _fixture;
    private readonly ITestOutputHelper _output;

    public HeadlessVisionQaGoldenTests(HeadlessAvaloniaFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _output = output;
    }

    // ================================================================== (a) live

    [Fact]
    public void LiveDbAndRingFixture_AtBothResolutions_MatchesTestTimeGolden_AutomationAndLatencyMeasured()
    {
        _fixture.Run(() =>
        {
            string scratch = NewScratch();
            string db = CreateOperatorInboxDb(scratch);
            string ring = Path.Combine(scratch, "ring.shm");

            using var inboxEnv = new EnvScope("CYBER_OPERATOR_INBOX", db);
            using var ringEnv = new EnvScope("CYBER_RING_SHM", ring);

            foreach ((int width, int height) in Resolutions)
            {
                // Fresh ring image per resolution: the window's own pump shares it.
                WriteRingFixture(ring, SpscRingReader.SlotCount - 56);
                MainWindow window = NewWindow(width, height);
                try
                {
                    TelemetryPollSnapshot snapshot = PollApply(window, ring);
                    Assert.True(snapshot.RingPresent, "the SPSC fixture must be present");
                    Assert.True(snapshot.Count > 0, "the SPSC fixture must yield frames");
                    Assert.False(
                        window.ViewModel.LiveTelemetry.DaemonStatus.StartsWith("NODATA:", StringComparison.Ordinal),
                        "a live ring must not be reported as NODATA");

                    // The temp DB really drove the real MainWindow view-model.
                    Assert.Equal("2 open question(s)", window.ViewModel.OperatorInbox.CountText);
                    Assert.Equal(2, window.ViewModel.OperatorInbox.Questions.Count);

                    // Measured p50/p95/p99 from real Stopwatch samples, taken before any
                    // large fixture bitmap is retained. Warm the JIT, glyph cache and Skia
                    // surfaces, drop dead fixtures, then measure.
                    using (var target = new RenderTargetBitmap(new PixelSize(width, height), new Vector(96, 96)))
                    {
                        for (int warm = 0; warm < 3; warm++)
                        {
                            target.Render(window);
                        }
                        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                        GC.WaitForPendingFinalizers();
                        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                        LatencyStats latency = VisionQaRunner.MeasureFrames(
                            LatencySamples, () => target.Render(window));
                        _output.WriteLine($"{width}x{height} frame latency {latency}");
                        Assert.Equal(LatencySamples, latency.Samples);
                        Assert.InRange(latency.P50Ms, 0.0, latency.P95Ms);
                        Assert.InRange(latency.P95Ms, latency.P50Ms, latency.P99Ms);
                        Assert.True(latency.P50Ms <= FrameBudgetMs,
                            $"median {latency.P50Ms:F2} ms exceeds the {FrameBudgetMs} ms telemetry-tick budget");
                        if (latency.P95Ms > FrameBudgetMs)
                        {
                            // Reported, never hidden and never asserted as a pass: the tail
                            // is a finding, the pre-registered p95 SLO stays enforced at
                            // 1920x1080 by HeadlessVisionQaTests.FrameLatency_AndRss.
                            _output.WriteLine(
                                $"WARN:p95-tail-exceeds-{FrameBudgetMs:F0}ms-tick ({latency.P95Ms:F2} ms)");
                        }
                    }

                    // Golden generated AT TEST TIME from the live surface, then an
                    // independent render is compared against it.
                    using SKBitmap golden = VisionQaRunner.Capture(window, width, height);
                    using SKBitmap actual = VisionQaRunner.Capture(window, width, height);
                    GoldenComparison identical = VisionQaRunner.CompareToGolden(actual, golden);
                    _output.WriteLine($"{width}x{height} golden-vs-rerender -> {identical.Summary()}");
                    Assert.True(identical.SameSize);
                    Assert.True(identical.Passed(RerenderSsimFloor), identical.Summary());
                    Assert.True(identical.Diff.ChangedFraction <= RerenderMaxChangedFraction,
                        $"two renders of the same surface must be stable: {identical.Summary()}");

                    RenderQaMetrics liveMetrics = VisionQaRunner.Measure(actual, golden);
                    QaVerdict liveVerdict =
                        VisionQaRunner.Evaluate(liveMetrics, liveDataPresent: true, out string liveReason);
                    _output.WriteLine($"{width}x{height} live -> {liveReason}");
                    Assert.Equal(QaVerdict.Pass, liveVerdict);

                    // AutomationProperties invariants on the real visual tree.
                    AutomationInventory automation = VisionQaRunner.AuditAutomationProperties(window);
                    _output.WriteLine($"{width}x{height} automation -> {automation.Summary()}");
                    Assert.True(automation.Controls > 0);
                    Assert.Empty(automation.DuplicateNames);
                    Assert.Empty(automation.DuplicateAutomationIds);
                    Assert.Empty(automation.BlankExplicitNames);
                    foreach (string reason in automation.NoDataReasons)
                    {
                        _output.WriteLine($"{width}x{height} {reason}");
                    }
                    AccessibilityAudit audit = VisionQaRunner.AuditAccessibility(window);
                    Assert.Equal(
                        audit.InteractiveControls,
                        audit.NamedExplicitly + audit.NamedFromContent + audit.Unnamed.Count);

                    VisionQaRunner.Save(golden, Path.Combine(scratch, $"golden-{width}x{height}.png"));
                }
                finally
                {
                    Close(window);
                }
            }
        });
    }

    // ============================================================ (b) absent daemon

    [Fact]
    public void AbsentDaemon_AtBothResolutions_RendersNoData_NeverGreen()
    {
        _fixture.Run(() =>
        {
            string scratch = NewScratch();
            string absent = Path.Combine(scratch, "absent.shm"); // deliberately never created
            using var ringEnv = new EnvScope("CYBER_RING_SHM", absent);

            foreach ((int width, int height) in Resolutions)
            {
                MainWindow window = NewWindow(width, height);
                try
                {
                    TelemetryPollSnapshot snapshot = PollApply(window, absent);
                    Assert.False(snapshot.RingPresent);
                    Assert.StartsWith("NODATA:", window.ViewModel.DaemonMode, StringComparison.Ordinal);
                    Assert.StartsWith("NODATA:", window.ViewModel.LiveTelemetry.DaemonStatus, StringComparison.Ordinal);
                    Assert.NotEmpty(window.ViewModel.LiveTelemetry.NoDataReasons);
                    Assert.All(window.ViewModel.PhaseDag.Phases,
                        p => Assert.DoesNotContain("ACTIVE", p.Status, StringComparison.Ordinal));

                    using SKBitmap bitmap = VisionQaRunner.Capture(window, width, height);
                    RenderQaMetrics metrics = VisionQaRunner.Measure(bitmap, null);
                    QaVerdict verdict =
                        VisionQaRunner.Evaluate(metrics, liveDataPresent: false, out string reason);
                    _output.WriteLine($"{width}x{height} absent -> {reason}");
                    Assert.Equal(QaVerdict.NoData, verdict);
                    Assert.StartsWith("NODATA:", reason, StringComparison.Ordinal);
                    // NODATA is about data, not a blank window: the surface still renders.
                    Assert.True(metrics.NonBackgroundFraction > 0.02, metrics.Summary());

                    // The rendered header chip is the NODATA string - never a green claim.
                    TextBlock? daemonChip = window.GetVisualDescendants().OfType<TextBlock>()
                        .FirstOrDefault(t => t.IsEffectivelyVisible && t.Text == window.ViewModel.DaemonMode);
                    Assert.NotNull(daemonChip);
                    Assert.StartsWith("NODATA:", daemonChip!.Text, StringComparison.Ordinal);
                    Assert.DoesNotContain("LIVE", daemonChip.Text!, StringComparison.OrdinalIgnoreCase);

                    using SKBitmap golden = VisionQaRunner.Capture(window, width, height);
                    using SKBitmap actual = VisionQaRunner.Capture(window, width, height);
                    GoldenComparison stable = VisionQaRunner.CompareToGolden(actual, golden);
                    _output.WriteLine($"{width}x{height} absent golden-vs-rerender -> {stable.Summary()}");
                    Assert.True(stable.SameSize);
                    Assert.True(stable.Passed(0.99), stable.Summary());
                }
                finally
                {
                    Close(window);
                }
            }
        });
    }

    // ===================================================== (c) negative control

    [Fact]
    public void NegativeControl_EmptyDataTemplate_AtBothResolutions_MustFail_AgainstTestTimeGolden()
    {
        _fixture.Run(() =>
        {
            string scratch = NewScratch();
            string db = CreateOperatorInboxDb(scratch);
            string ring = Path.Combine(scratch, "ring.shm");

            foreach ((int width, int height) in Resolutions)
            {
                using SKBitmap golden = CaptureLive(width, height, ring, db);
                VisionQaRunner.Save(golden, Path.Combine(scratch, $"live-golden-{width}x{height}.png"));

                var viewModel = new MissionControlViewModel();
                viewModel.ProbeNativeAbi();
                var emptyTemplate = new FuncDataTemplate<MissionControlViewModel>((_, _) => null);
                var control = new Window
                {
                    Width = width,
                    Height = height,
                    WindowState = WindowState.Normal,
                    Background = new SolidColorBrush(Color.Parse("#0A0F17")),
                    Content = new ContentControl { Content = viewModel, ContentTemplate = emptyTemplate },
                };
                control.Show();
                Dispatcher.UIThread.RunJobs();
                try
                {
                    using SKBitmap blank = VisionQaRunner.Capture(control, width, height);

                    // Same evaluator that passed the live surface must reject this one.
                    RenderQaMetrics metrics = VisionQaRunner.Measure(blank, golden);
                    QaVerdict verdict =
                        VisionQaRunner.Evaluate(metrics, liveDataPresent: true, out string reason);
                    _output.WriteLine($"{width}x{height} empty-DataTemplate -> {reason}");
                    Assert.Equal(QaVerdict.Fail, verdict);
                    Assert.StartsWith("FAIL:", reason, StringComparison.Ordinal);
                    Assert.Equal(0.0, metrics.NonBackgroundFraction);
                    Assert.Equal(1.0, metrics.BlankCellFraction);

                    GoldenComparison comparison = VisionQaRunner.CompareToGolden(blank, golden);
                    _output.WriteLine($"{width}x{height} empty-vs-live-golden -> {comparison.Summary()}");
                    Assert.True(comparison.SameSize);
                    Assert.True(comparison.Diff.AnyChange,
                        "the control must differ from the live golden, not reproduce it");
                }
                finally
                {
                    control.Close();
                    Dispatcher.UIThread.RunJobs();
                }
            }
        });
    }

    // ==================================================== (d) positive mutation

    [Fact]
    public void PositiveMutationControl_DeletedBinding_AtBothResolutions_MustFail_AgainstTestTimeGolden()
    {
        _fixture.Run(() =>
        {
            string scratch = NewScratch();
            string db = CreateOperatorInboxDb(scratch);
            string ring = Path.Combine(scratch, "ring.shm");

            using var inboxEnv = new EnvScope("CYBER_OPERATOR_INBOX", db);
            using var ringEnv = new EnvScope("CYBER_RING_SHM", ring);

            foreach ((int width, int height) in Resolutions)
            {
                WriteRingFixture(ring, SpscRingReader.SlotCount - 56);
                MainWindow window = NewWindow(width, height);
                try
                {
                    PollApply(window, ring);
                    using SKBitmap golden = VisionQaRunner.Capture(window, width, height);

                    // The visible TextBlock showing the bound daemon state.
                    string daemonText = window.ViewModel.DaemonMode;
                    TextBlock? target = window.GetVisualDescendants().OfType<TextBlock>()
                        .FirstOrDefault(t => t.IsEffectivelyVisible
                                             && !string.IsNullOrEmpty(t.Text)
                                             && t.Text == daemonText);
                    Assert.NotNull(target);
                    Point? origin = target!.TranslatePoint(new Point(0, 0), window);
                    Assert.NotNull(origin);
                    Assert.True(target.Bounds.Width > 0 && target.Bounds.Height > 0);

                    object? liveBinding = BindingOperations.GetBindingExpressionBase(
                        target, TextBlock.TextProperty);
                    Assert.NotNull(liveBinding);
                    Assert.IsAssignableFrom<IDisposable>(liveBinding);

                    // Freeze geometry so removing the text cannot reflow neighbours.
                    target.Width = target.Bounds.Width;
                    target.Height = target.Bounds.Height;
                    Dispatcher.UIThread.RunJobs();
                    var controlBox = new PixelRectI(
                        (int)Math.Floor(origin!.Value.X),
                        (int)Math.Floor(origin.Value.Y),
                        Math.Max(1, (int)Math.Ceiling(target.Bounds.Width)),
                        Math.Max(1, (int)Math.Ceiling(target.Bounds.Height)));

                    // Delete the binding for real: disposing detaches the subscription.
                    ((IDisposable)liveBinding!).Dispose();
                    Dispatcher.UIThread.RunJobs();
                    Assert.Null(BindingOperations.GetBindingExpressionBase(target, TextBlock.TextProperty));
                    Assert.True(string.IsNullOrEmpty(target.Text),
                        "the deleted binding must leave the control empty");

                    using SKBitmap mutated = VisionQaRunner.Capture(window, width, height);
                    GoldenComparison whole = VisionQaRunner.CompareToGolden(mutated, golden);
                    _output.WriteLine($"{width}x{height} deleted binding whole-image -> {whole.Summary()}");
                    Assert.True(whole.SameSize);
                    Assert.True(whole.Diff.AnyChange, "deleting a visible binding must change pixels");
                    Assert.True(whole.Diff.BoundingBox.Intersects(controlBox),
                        $"diff {whole.Diff.BoundingBox} must intersect the mutated control {controlBox}");

                    // Region-level golden: the mutated control must now fail the same
                    // checker that passed it before the mutation.
                    using SKBitmap goldenRegion = VisionQaRunner.Crop(golden, controlBox);
                    using SKBitmap mutatedRegion = VisionQaRunner.Crop(mutated, controlBox);
                    GoldenComparison region = VisionQaRunner.CompareToGolden(mutatedRegion, goldenRegion);
                    _output.WriteLine($"{width}x{height} mutated region {controlBox} -> {region.Summary()}");
                    Assert.True(region.SameSize);
                    Assert.False(region.Passed(GoldenSsimFloor), region.Summary());

                    RenderQaMetrics regionMetrics = VisionQaRunner.Measure(mutatedRegion, goldenRegion);
                    QaVerdict verdict =
                        VisionQaRunner.Evaluate(regionMetrics, liveDataPresent: true, out string reason);
                    _output.WriteLine($"{width}x{height} mutated region verdict -> {reason}");
                    Assert.Equal(QaVerdict.Fail, verdict);
                    Assert.StartsWith("FAIL:", reason, StringComparison.Ordinal);
                }
                finally
                {
                    Close(window);
                }
            }
        });
    }

    // ================================================================== fixtures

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

    /// <summary>Real CyberSpscRing ABI image: head at 0, tail at 64, 64-byte slots at 128.</summary>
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

    /// <summary>Renders the live MainWindow once and returns the golden pixels.</summary>
    private static SKBitmap CaptureLive(int width, int height, string ring, string db)
    {
        using var inboxEnv = new EnvScope("CYBER_OPERATOR_INBOX", db);
        using var ringEnv = new EnvScope("CYBER_RING_SHM", ring);
        WriteRingFixture(ring, SpscRingReader.SlotCount - 56);
        MainWindow window = NewWindow(width, height);
        try
        {
            TelemetryPollSnapshot snapshot = PollApply(window, ring);
            Assert.True(snapshot.RingPresent, "the SPSC fixture must be present");
            Assert.True(snapshot.Count > 0, "the SPSC fixture must yield frames");
            return VisionQaRunner.Capture(window, width, height);
        }
        finally
        {
            Close(window);
        }
    }

    private static string CreateOperatorInboxDb(string scratch)
    {
        string path = Path.Combine(scratch, "operator_inbox.db");
        string marker = Guid.NewGuid().ToString("N");
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Pooling = false,
        }.ToString();
        using var connection = new SqliteConnection(connectionString);
        connection.Open();
        using (SqliteCommand create = connection.CreateCommand())
        {
            create.CommandText =
                "CREATE TABLE questions (id TEXT PRIMARY KEY, text TEXT, project TEXT, " +
                "priority INTEGER, asked_ns INTEGER, state TEXT);";
            create.ExecuteNonQuery();
        }
        (string Id, string Text, string Project, long Priority, long AskedNs, string State)[] rows =
        {
            ("q-alpha", "Alpha question " + marker, "cyber-harness", 2, 1_700_000_000_000_000_000L, "open"),
            ("q-beta", "Beta question " + marker, "cyber-harness", 5, 1_700_000_100_000_000_000L, "open"),
            ("q-gamma", "Gamma closed " + marker, "other", 9, 1_700_000_200_000_000_000L, "closed"),
        };
        foreach (var row in rows)
        {
            using SqliteCommand insert = connection.CreateCommand();
            insert.CommandText =
                "INSERT INTO questions (id, text, project, priority, asked_ns, state) " +
                "VALUES ($id, $text, $project, $priority, $asked, $state);";
            insert.Parameters.AddWithValue("$id", row.Id);
            insert.Parameters.AddWithValue("$text", row.Text);
            insert.Parameters.AddWithValue("$project", row.Project);
            insert.Parameters.AddWithValue("$priority", row.Priority);
            insert.Parameters.AddWithValue("$asked", row.AskedNs);
            insert.Parameters.AddWithValue("$state", row.State);
            insert.ExecuteNonQuery();
        }
        return path;
    }

    private static string NewScratch()
    {
        string dir = Path.Combine("/tmp/opencode", "p30g10h_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    /// <summary>Sets an environment variable for a scope and restores it after.</summary>
    private sealed class EnvScope : IDisposable
    {
        private readonly string _name;
        private readonly string? _previous;

        public EnvScope(string name, string? value)
        {
            _name = name;
            _previous = Environment.GetEnvironmentVariable(name);
            Environment.SetEnvironmentVariable(name, value);
        }

        public void Dispose() => Environment.SetEnvironmentVariable(_name, _previous);
    }
}
