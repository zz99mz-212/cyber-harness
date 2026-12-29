// gui/avalonia/Tests/CockpitLayoutRegressionTests.cs
//
// Plan 45 VQA-01 regression: the Avalonia left rail used an unscrolled
// Auto,*,Auto grid. At 1920x1080 the middle row's DISCOVERY lines painted over
// the CONTEXT/INGEST/RECEIPTS footer row. The rail is now one vertical
// ScrollViewer; this test pins the real visual-tree geometry at two sizes and
// fails if any two named rail controls intersect.

using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Threading;
using Avalonia.VisualTree;
using CyberMissionControl.Views;
using Xunit;

namespace CyberMissionControl.Tests;

[Collection("HeadlessVisionQa")]
public sealed class CockpitLayoutRegressionTests
{
    private readonly HeadlessAvaloniaFixture _fixture;

    public CockpitLayoutRegressionTests(HeadlessAvaloniaFixture fixture)
    {
        _fixture = fixture;
    }

    private static Control RequireById(Visual root, string automationId)
    {
        Control? control = root.GetVisualDescendants()
            .OfType<Control>()
            .FirstOrDefault(c => string.Equals(
                AutomationProperties.GetAutomationId(c), automationId, StringComparison.Ordinal));
        Assert.True(control != null, $"missing AutomationId '{automationId}'");
        return control!;
    }

    [Theory]
    [InlineData(1920, 1080)]
    [InlineData(1600, 900)]
    public void LeftRail_IsScrollable_AndNamedControlsDoNotOverlap(int width, int height)
    {
        _fixture.Run(() =>
        {
            var window = new MainWindow
            {
                Width = width,
                Height = height,
                WindowState = WindowState.Normal
            };
            window.Show();
            Dispatcher.UIThread.RunJobs();
            try
            {
                Control scrollControl = RequireById(window, "cyber.shell.rail.scroll");
                Assert.IsType<ScrollViewer>(scrollControl);
                ScrollViewer scroll = (ScrollViewer)scrollControl;
                Assert.True(scroll.Bounds.Height > 0, "rail scroll viewport must be laid out");

                var ids = new List<string>
                {
                    "cyber.shell.rail.project-repo-path",
                    "cyber.shell.rail.discovery"
                };
                for (int i = 0; i <= 16; i++)
                {
                    ids.Add($"cyber.shell.rail.panel.{i}");
                }
                ids.AddRange(new[]
                {
                    "cyber.shell.rail.context",
                    "cyber.shell.rail.ingest",
                    "cyber.shell.rail.receipts"
                });

                var rects = new List<(string Id, Rect Rect)>();
                foreach (string id in ids)
                {
                    Control control = RequireById(window, id);
                    Assert.Contains(
                        scroll.GetVisualDescendants().OfType<Control>(),
                        c => ReferenceEquals(c, control));
                    Point? origin = control.TranslatePoint(new Point(0, 0), window);
                    Assert.True(origin.HasValue, $"{id}: no origin in window coordinates");
                    var rect = new Rect(origin!.Value, control.Bounds.Size);
                    Assert.True(rect.Width > 0 && rect.Height > 0,
                        $"{id}: non-positive laid-out bounds {rect}");
                    rects.Add((id, rect));
                }

                for (int i = 0; i < rects.Count; i++)
                {
                    for (int j = i + 1; j < rects.Count; j++)
                    {
                        Assert.False(
                            rects[i].Rect.Intersects(rects[j].Rect),
                            $"{width}x{height}: left-rail overlap {rects[i].Id} {rects[i].Rect} " +
                            $"vs {rects[j].Id} {rects[j].Rect}");
                    }
                }

                // The footer summary row must sit below the discovery row in the
                // scrolled content order (positive layout control, not just
                // 'no intersection' from collapsing everything to zero height).
                Rect discovery = rects.Single(r => r.Id == "cyber.shell.rail.discovery").Rect;
                Rect context = rects.Single(r => r.Id == "cyber.shell.rail.context").Rect;
                Rect ingest = rects.Single(r => r.Id == "cyber.shell.rail.ingest").Rect;
                Rect receipts = rects.Single(r => r.Id == "cyber.shell.rail.receipts").Rect;
                Assert.True(context.Top >= discovery.Bottom,
                    $"{width}x{height}: CONTEXT must be below discovery summary");
                Assert.True(ingest.Top >= context.Bottom,
                    $"{width}x{height}: INGEST must be below CONTEXT");
                Assert.True(receipts.Top >= ingest.Bottom,
                    $"{width}x{height}: RECEIPTS must be below INGEST");
            }
            finally
            {
                window.Close();
                Dispatcher.UIThread.RunJobs();
            }
        });
    }
}
