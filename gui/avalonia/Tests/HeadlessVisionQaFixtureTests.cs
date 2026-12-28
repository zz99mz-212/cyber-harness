using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Headless;
using Avalonia.Markup.Xaml;
using Avalonia.Markup.Xaml.Templates;
using Avalonia.Media;
using Avalonia.Threading;
using CyberMissionControl.ViewModels;
using CyberMissionControl.VisionQa;
using SkiaSharp;
using Xunit;
using Xunit.Abstractions;

namespace CyberMissionControl.Tests;

/// <summary>
/// CW_30_27: the file-backed negative control for the VisionQA detector.
///
/// The fixture <c>Tests/Fixtures/EmptyDataTemplateNegativeControl.axaml</c> is real
/// AXAML compiled into this test assembly. It holds an intentionally empty
/// DataTemplate (a blank Panel) and a matched populated one. Both are rendered
/// through the SAME host window, the SAME pixels path and the SAME evaluator:
/// the empty one MUST fail with an exact blank-region map, the populated one MUST
/// pass. That pair is the non-vacuity proof - a checker that cannot reject a blank
/// panel proves nothing.
/// </summary>
[Collection("HeadlessVisionQa")]
public sealed class HeadlessVisionQaFixtureTests
{
    private const string EmptyTemplateKey = "EmptyPanelDataTemplate";
    private const string PopulatedTemplateKey = "PopulatedPanelDataTemplate";

    private readonly HeadlessAvaloniaFixture _fixture;
    private readonly ITestOutputHelper _output;

    public HeadlessVisionQaFixtureTests(HeadlessAvaloniaFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _output = output;
    }

    /// <summary>Loads the shipped fixture AXAML from the test assembly's resources.</summary>
    private static ResourceDictionary LoadFixture()
    {
        string assemblyName = typeof(HeadlessVisionQaFixtureTests).Assembly.GetName().Name!;
        var uri = new Uri($"avares://{assemblyName}/Fixtures/EmptyDataTemplateNegativeControl.axaml");
        object loaded = AvaloniaXamlLoader.Load(uri);
        return Assert.IsType<ResourceDictionary>(loaded);
    }

    private static T Resource<T>(ResourceDictionary resources, string key) where T : class
    {
        Assert.True(resources.TryGetResource(key, null, out object? value),
            $"fixture resource '{key}' is missing from EmptyDataTemplateNegativeControl.axaml");
        return Assert.IsType<T>(value);
    }

    /// <summary>Applies one fixture template to the real ViewModel in a real window
    /// and runs the shipped VisionQA measure/evaluate path over the rendered pixels.</summary>
    private static QaVerdict RenderAndEvaluate(
        DataTemplate template, out RenderQaMetrics metrics, out string reason)
    {
        var viewModel = new MissionControlViewModel();
        viewModel.ProbeNativeAbi();

        var window = new Window
        {
            Width = VisionQaRunner.HeadlessWidth,
            Height = VisionQaRunner.HeadlessHeight,
            WindowState = WindowState.Normal,
            Background = new SolidColorBrush(Color.Parse("#0A0F17")),
            Content = new ContentControl { Content = viewModel, ContentTemplate = template },
        };
        window.Show();
        Dispatcher.UIThread.RunJobs();
        try
        {
            using SKBitmap bitmap = VisionQaRunner.Capture(
                window, VisionQaRunner.HeadlessWidth, VisionQaRunner.HeadlessHeight);
            metrics = VisionQaRunner.Measure(bitmap, null);
            return VisionQaRunner.Evaluate(metrics, liveDataPresent: true, out reason);
        }
        finally
        {
            window.Close();
            Dispatcher.UIThread.RunJobs();
        }
    }

    [Fact]
    public void EmptyDataTemplateFixture_MustFail_WithExactBlankRegion()
    {
        _fixture.Run(() =>
        {
            ResourceDictionary resources = LoadFixture();
            var emptyTemplate = Resource<DataTemplate>(resources, EmptyTemplateKey);

            // The fixture itself is empty: a single Panel with no children.
            var viewModel = new MissionControlViewModel();
            Panel shell = Assert.IsType<Panel>(emptyTemplate.Build(viewModel));
            Assert.Empty(shell.Children);

            QaVerdict verdict = RenderAndEvaluate(emptyTemplate, out RenderQaMetrics metrics, out string reason);
            _output.WriteLine($"empty fixture DataTemplate -> {reason}");

            // The control MUST fail: an empty template proves the checker can reject.
            Assert.Equal(QaVerdict.Fail, verdict);
            Assert.StartsWith("FAIL:", reason, StringComparison.Ordinal);
            Assert.Equal(0.0, metrics.NonBackgroundFraction);
            Assert.Equal(1.0, metrics.BlankCellFraction);

            // Exact blank-region coordinates: 30x17 cells of 64 px covering the whole
            // 1920x1080 client area (last row clamped to 56 px).
            Assert.Equal(30 * 17, metrics.BlankCells.Count);
            Assert.Equal(new PixelRectI(0, 0, 64, 64), metrics.BlankCells[0]);
            Assert.Equal(new PixelRectI(1856, 1024, 64, 56), metrics.BlankCells[^1]);
            Assert.Equal(new PixelRectI(0, 0, 1920, 1080), metrics.BlankBounds);
        });
    }

    [Fact]
    public void PopulatedDataTemplateFixture_MustPass_SameEvaluator()
    {
        _fixture.Run(() =>
        {
            ResourceDictionary resources = LoadFixture();
            var populatedTemplate = Resource<DataTemplate>(resources, PopulatedTemplateKey);

            QaVerdict verdict = RenderAndEvaluate(populatedTemplate, out RenderQaMetrics metrics, out string reason);
            _output.WriteLine($"populated fixture DataTemplate -> {reason}");

            // Matched positive control: same host, same evaluator, real structure.
            Assert.Equal(QaVerdict.Pass, verdict);
            Assert.StartsWith("PASS:", reason, StringComparison.Ordinal);
            Assert.True(metrics.NonBackgroundFraction >= 0.02, metrics.Summary());
            Assert.True(metrics.DistinctColors >= 32, metrics.Summary());
            Assert.True(metrics.BlankCellFraction <= VisionQaRunner.MaxBlankCellFraction, metrics.Summary());
        });
    }
}
