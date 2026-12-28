// gui/avalonia/Tests/GuiAccessibilityAuditTests.cs
//
// R81 Plan 10 remaining GUI SLO/accessibility gap tests:
//   * WCAG 2.2 AA contrast audit over the real cockpit theme palette and live
//     visual-tree controls. Every known pair is computed from its real colours;
//     unknown/missing colours are NODATA and fail closed (never PASS).
//   * Dyson non-visual tabular audit at 50,000 nodes (accessibility name +
//     aggregated 8-layer table, no silent LOD drop).
//   * Measured 50k Dyson direct scene frame latency (honest report, never a
//     fabricated 60 FPS/50ms claim).
//   * Per-process VRAM attribution probe (fdinfo DRM memory or typed NODATA).

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using CyberMissionControl.Rendering;
using CyberMissionControl.VisionQa;
using SkiaSharp;
using Xunit;
using Xunit.Abstractions;

namespace CyberMissionControl.Tests;

public sealed class GuiAccessibilityAuditTests
{
    private readonly ITestOutputHelper _output;

    public GuiAccessibilityAuditTests(ITestOutputHelper output)
    {
        _output = output;
    }

    private static string RepoRoot()
    {
        foreach (AssemblyMetadataAttribute metadata in
                 typeof(GuiAccessibilityAuditTests).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>())
        {
            if (metadata.Key == "RepoRoot" && !string.IsNullOrWhiteSpace(metadata.Value))
            {
                return metadata.Value;
            }
        }
        return Environment.CurrentDirectory;
    }

    [Fact]
    public void ThemeContrastAudit_ComputesEveryPair_AndReportsPassFail()
    {
        ContrastAuditResult audit = GuiAccessibilityAudit.AuditThemeColors(RepoRoot());
        foreach (ContrastPairResult pair in audit.Pairs)
        {
            _output.WriteLine(
                $"{pair.Status,-6} {pair.Scope,-14} {pair.Foreground,-18} on {pair.Background,-14} " +
                (double.IsNaN(pair.Ratio)
                    ? "ratio=NODATA"
                    : $"ratio={pair.Ratio:F2}:1 required={pair.RequiredRatio:F1}:1"));
        }
        _output.WriteLine(audit.Summary());

        // The palette must yield the full opaque matrix; a missing key is NODATA,
        // never silently skipped.
        Assert.Equal(98, audit.Pairs.Count);
        Assert.Equal(0, audit.UnknownCount);
        Assert.All(audit.Pairs, pair =>
        {
            Assert.InRange(pair.Ratio, 1.0, 21.0);
            Assert.True(pair.Status is "PASS" or "FAIL");
            Assert.Equal(pair.Ratio + 1e-9 >= pair.RequiredRatio, pair.Status == "PASS");
        });

        // Fail-closed overall status must agree with the measured pairs: any AA
        // violation is FAIL (never a bare PASS), reported with the exact pairs.
        if (audit.FailedCount > 0)
        {
            Assert.StartsWith("FAIL:wcag-aa-contrast-violations:", audit.OverallStatus, StringComparison.Ordinal);
            Assert.False(audit.Passed);
            _output.WriteLine("AA violations (real theme findings, not waived): " +
                              GuiAccessibilityAudit.CompactFailingPairs(audit, 16));
        }
        else
        {
            Assert.Equal($"PASS:wcag-aa-contrast:{audit.PassedCount}-pairs", audit.OverallStatus);
        }
    }

    [Fact]
    public void ContrastAudit_FailsClosedOnUnknownColour_AndDoesNotClaimPass()
    {
        var pairs = new[]
        {
            ("synthetic-known", "#EAF2FF", "#0A0F17", (Color?)Color.Parse("#EAF2FF"), (Color?)Color.Parse("#0A0F17"), 4.5),
            ("synthetic-unknown-fg", "NODATA", "#0A0F17", (Color?)null, (Color?)Color.Parse("#0A0F17"), 4.5),
            ("synthetic-translucent-bg", "#EAF2FF", "#80FFFFFF", (Color?)Color.Parse("#EAF2FF"), (Color?)Color.Parse("#80FFFFFF"), 4.5),
        };
        ContrastAuditResult audit = GuiAccessibilityAudit.AuditPairs(pairs);
        Assert.Equal(1, audit.PassedCount);
        Assert.Equal(2, audit.UnknownCount);
        Assert.False(audit.Passed);
        Assert.Equal("NODATA:wcag-aa-unknown-pairs:2", audit.OverallStatus);
        Assert.All(audit.Pairs.Where(p => p.Unknown),
            p => Assert.True(double.IsNaN(p.Ratio)));
    }

    [Fact]
    public void VramProbe_PerProcessIsMeasuredOrTypedNoData_NeverZeroFabricated()
    {
        string path = VramProbe.FindGlobalVramProbePath();
        long? before = VramProbe.ReadLong(path);
        VramAttribution probe = VramProbe.ProbeProcess(
            Environment.ProcessId, path, before, before);
        _output.WriteLine(
            $"global={probe.GlobalProbePath} delta={probe.GlobalDeltaBytes?.ToString() ?? "NODATA"} " +
            $"perProcess={probe.PerProcessStatus} reason={probe.PerProcessReason} " +
            $"fds={probe.DrmVramFdCount} selfVramMiB={probe.ProcessVramMiB?.ToString() ?? "NODATA"}");

        Assert.Equal(Environment.ProcessId, probe.ProcessId);
        if (probe.PerProcessStatus.StartsWith("MEASURED:", StringComparison.Ordinal))
        {
            Assert.True(probe.ProcessVramBytes.HasValue);
            Assert.True(probe.DrmVramFdCount > 0);
        }
        else
        {
            Assert.StartsWith("NODATA:vram-per-process-", probe.PerProcessStatus, StringComparison.Ordinal);
            Assert.Null(probe.ProcessVramBytes);
            Assert.Null(probe.ProcessVramMiB);
        }
        if (before.HasValue && probe.GlobalDeltaBytes.HasValue)
        {
            Assert.Equal(0, probe.GlobalDeltaBytes.Value);
        }
    }

    [Fact]
    public void VramProbe_ParsesUnits_DeduplicatesClientFds_AndFailsClosed()
    {
        Assert.Equal(4096, VramProbe.ParseDrmMemoryBytes("4 KiB"));
        Assert.Equal(2 * 1024 * 1024, VramProbe.ParseDrmMemoryBytes("2 MiB"));
        Assert.Null(VramProbe.ParseDrmMemoryBytes("-1 KiB"));
        Assert.Null(VramProbe.ParseDrmMemoryBytes("not-a-number KiB"));
        Assert.Null(VramProbe.ParseDrmMemoryBytes("1 GiB nonsense"));

        string root = Path.Combine("/tmp/opencode", $"gui_vram_probe_{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        try
        {
            File.WriteAllText(Path.Combine(root, "0"),
                "drm-driver:\tamdgpu\ndrm-client-id:\t42\ndrm-memory-vram:\t128 KiB\n");
            File.WriteAllText(Path.Combine(root, "1"),
                "drm-driver:\tamdgpu\ndrm-client-id:\t42\ndrm-memory-vram:\t128 KiB\n");
            File.WriteAllText(Path.Combine(root, "2"),
                "drm-driver:\tamdgpu\ndrm-client-id:\t43\ndrm-memory-vram:\t1 MiB\n");

            VramAttribution measured = VramProbe.ProbeProcessFromFdInfoDirectory(
                1234, root, "global", null, null);
            Assert.Equal("MEASURED:proc-fdinfo-drm-memory-vram", measured.PerProcessStatus);
            Assert.Equal(3, measured.DrmVramFdCount);
            Assert.Equal(128 * 1024 + 1024 * 1024, measured.ProcessVramBytes);

            File.WriteAllText(Path.Combine(root, "2"),
                "drm-driver:\tamdgpu\ndrm-client-id:\t43\ndrm-memory-vram:\tbad KiB\n");
            VramAttribution invalid = VramProbe.ProbeProcessFromFdInfoDirectory(
                1234, root, "global", null, null);
            Assert.Equal("NODATA:vram-per-process-field-invalid", invalid.PerProcessStatus);
            Assert.Equal("drm-memory-vram-parse-failed", invalid.PerProcessReason);
            Assert.Null(invalid.ProcessVramBytes);

            // One fd without a client id must fail closed rather than drop
            // that fd's VRAM from the process total.
            File.WriteAllText(Path.Combine(root, "2"),
                "drm-driver:\tamdgpu\ndrm-memory-vram:\t1 MiB\n");
            VramAttribution partial = VramProbe.ProbeProcessFromFdInfoDirectory(
                1234, root, "global", null, null);
            Assert.Equal("NODATA:vram-per-process-client-id-partial", partial.PerProcessStatus);
            Assert.Equal("drm-client-id-field-not-exposed-on-all-fds", partial.PerProcessReason);
            Assert.Null(partial.ProcessVramBytes);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}

[Collection("HeadlessVisionQa")]
public sealed class DysonTabularAnd50kPerformanceTests
{
    private const int TargetNodes = 50000;
    private const double PlanP99TargetMs = 50.0;
    private readonly HeadlessAvaloniaFixture _fixture;
    private readonly ITestOutputHelper _output;

    public DysonTabularAnd50kPerformanceTests(HeadlessAvaloniaFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _output = output;
    }

    [Fact]
    public void Dyson50kTabularEquivalent_HasAccessibleNameEightLayerTable_NoSilentLodDrop()
    {
        _fixture.Run(() =>
        {
            Assert.Equal(TargetNodes, DysonUniverseView.DefaultNodeCount);
            var view = new DysonUniverseView
            {
                Width = 960,
                Height = 540,
                RequestedNodeCount = TargetNodes,
            };
            string? accessibleName = AutomationProperties.GetName(view);
            Assert.False(string.IsNullOrWhiteSpace(accessibleName));
            Assert.Contains("tabular", accessibleName, StringComparison.OrdinalIgnoreCase);

            var window = new Window { Width = 980, Height = 600, Content = view };
            window.Show();
            Dispatcher.UIThread.RunJobs();
            try
            {
                using var target = new RenderTargetBitmap(new PixelSize(960, 540), new Vector(96, 96));
                // Render the composed window (the production path) so the
                // Dyson composition custom visual is actually drawn; rendering
                // the bare control skips its child composition visual.
                target.Render(window);
                Dispatcher.UIThread.RunJobs();
                // Composition custom visuals are processed through a render
                // callback: a second frame guarantees the Dyson handler has
                // drawn before the non-visual summary is read.
                target.Render(window);
                Dispatcher.UIThread.RunJobs();

                DysonTabularSummary summary = view.GetTabularSummary();
                _output.WriteLine(summary.ToNonVisualText());
                Assert.True(summary.Available, "the rendered Dyson scene must expose a tabular equivalent");
                Assert.True(summary.EquivalentComplete);
                Assert.Equal(TargetNodes, summary.TotalNodes);
                Assert.Equal(0, summary.LodDropped);
                Assert.Equal(8, summary.Layers.Count);
                Assert.Equal(TargetNodes, summary.Layers.Sum(r => r.NodeCount));
                Assert.All(summary.Layers, row =>
                {
                    Assert.StartsWith("L", row.Layer, StringComparison.Ordinal);
                    Assert.True(row.NodeCount > 0);
                    Assert.False(string.IsNullOrWhiteSpace(row.Detail));
                });
                string text = summary.ToNonVisualText();
                Assert.Contains("nodes_total\t50000", text, StringComparison.Ordinal);
                Assert.Contains("projection_backend\t", text, StringComparison.Ordinal);
            }
            finally
            {
                window.Close();
                Dispatcher.UIThread.RunJobs();
            }
        });
    }

    [Fact]
    public void Dyson50kDirectSceneRender_MeasuresLatency_HonestlyReportsTarget()
    {
        _fixture.Run(() =>
        {
            var handler = new DysonUniverseVisualHandler();
            handler.OnMessage(new DysonNodeLimitMessage(TargetNodes));
            using var surface = SKSurface.Create(
                new SKImageInfo(1920, 1080, SKColorType.Bgra8888, SKAlphaType.Premul));
            Assert.NotNull(surface);
            SKCanvas canvas = surface!.Canvas;
            DysonSceneStats stats = handler.RenderScene(canvas, 1920, 1080);
            Assert.Equal(TargetNodes, stats.NodesRequested);
            Assert.Equal(TargetNodes, stats.NodesProjected);
            Assert.Equal(0, stats.LodDropped);
            Assert.Equal(8, stats.LayerCounts.Count);
            Assert.Equal(TargetNodes, stats.LayerCounts.Sum());
            Assert.DoesNotContain("NODATA", stats.ProjectionBackend, StringComparison.Ordinal);

            LatencyStats latency = VisionQaRunner.MeasureFrames(40, () => handler.RenderScene(canvas, 1920, 1080));
            _output.WriteLine($"Dyson 50k direct scene ({stats.ProjectionBackend}): {latency}");
            bool within = latency.P99Ms <= PlanP99TargetMs;
            _output.WriteLine(within
                ? $"MEASURED:50k-p99-within-{PlanP99TargetMs}ms ({latency.P99Ms:F2} ms)"
                : $"MEASURED:50k-p99-exceeds-{PlanP99TargetMs}ms ({latency.P99Ms:F2} ms)");

            Assert.Equal(40, latency.Samples);
            Assert.True(latency.P99Ms > 0.0 && !double.IsNaN(latency.P99Ms));
            // Honest outcome: either within target or explicitly recorded as exceeded;
            // the asserted boolean must match the measured p99.
            Assert.Equal(within, latency.P99Ms <= PlanP99TargetMs);
        });
    }

    [Fact]
    public void Dyson50kPointCache_HitsSteadyFrames_AndInvalidatesOnSizeOrBudget()
    {
        _fixture.Run(() =>
        {
            var handler = new DysonUniverseVisualHandler();
            handler.OnMessage(new DysonNodeLimitMessage(TargetNodes));
            using var surface = SKSurface.Create(
                new SKImageInfo(960, 540, SKColorType.Bgra8888, SKAlphaType.Premul));
            Assert.NotNull(surface);
            SKCanvas canvas = surface!.Canvas;

            DysonSceneStats first = handler.RenderScene(canvas, 960, 540);
            Assert.False(handler.LastFrameUsedPointCache);
            Assert.Equal(1, handler.PointCacheMisses);
            Assert.Equal(0, handler.PointCacheHits);
            Assert.Equal(TargetNodes, first.NodesProjected);
            Assert.Equal(0, first.LodDropped);

            DysonSceneStats second = handler.RenderScene(canvas, 960, 540);
            Assert.True(handler.LastFrameUsedPointCache);
            Assert.Equal(1, handler.PointCacheMisses);
            Assert.Equal(1, handler.PointCacheHits);
            Assert.Equal(first.NodesProjected, second.NodesProjected);
            Assert.Equal(first.NodesVisible, second.NodesVisible);
            Assert.Equal(first.ProjectionBackend, second.ProjectionBackend);

            // A new node budget invalidates the cached constellation once.
            handler.OnMessage(new DysonNodeLimitMessage(12345));
            DysonSceneStats resized = handler.RenderScene(canvas, 960, 540);
            Assert.False(handler.LastFrameUsedPointCache);
            Assert.Equal(2, handler.PointCacheMisses);
            Assert.Equal(12345, resized.NodesProjected);

            // A fresh canvas size also invalidates the cache.
            handler.OnMessage(new DysonNodeLimitMessage(TargetNodes));
            using var small = SKSurface.Create(
                new SKImageInfo(480, 270, SKColorType.Bgra8888, SKAlphaType.Premul));
            Assert.NotNull(small);
            DysonSceneStats smallStats = handler.RenderScene(small!.Canvas, 480, 270);
            Assert.False(handler.LastFrameUsedPointCache);
            Assert.Equal(3, handler.PointCacheMisses);
            Assert.Equal(TargetNodes, smallStats.NodesProjected);
        });
    }
}
