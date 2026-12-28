using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using CyberMissionControl.Services;
using CyberMissionControl.Views;
using SkiaSharp;

namespace CyberMissionControl.VisionQa;

/// <summary>An exact pixel rectangle (half-open: [X, X+Width) x [Y, Y+Height)).</summary>
public readonly record struct PixelRectI(int X, int Y, int Width, int Height)
{
    public bool IsEmpty => Width <= 0 || Height <= 0;
    public int Right => X + Width;
    public int Bottom => Y + Height;

    public bool Intersects(PixelRectI other) =>
        !IsEmpty && !other.IsEmpty &&
        X < other.Right && other.X < Right && Y < other.Bottom && other.Y < Bottom;

    public override string ToString() => $"({X},{Y} {Width}x{Height})";
}

/// <summary>Per-pixel difference between two renders of the same size.</summary>
public readonly record struct RenderDiff(int ChangedPixels, PixelRectI BoundingBox, double ChangedFraction)
{
    public bool AnyChange => ChangedPixels > 0;
}

/// <summary>
/// Real similarity of a render against an expected golden: windowed SSIM plus the
/// exact per-pixel diff. <see cref="SameSize"/> is false (typed NODATA) when the two
/// images cannot be compared; no score is ever fabricated for a missing reference.
/// </summary>
public readonly record struct GoldenComparison(double Ssim, RenderDiff Diff, bool SameSize)
{
    public bool Passed(double ssimFloor) =>
        SameSize && !double.IsNaN(Ssim) && Ssim >= ssimFloor;

    public string Summary() => SameSize
        ? $"ssim={Ssim:F4} changed={Diff.ChangedPixels}px ({Diff.ChangedFraction:P2}) box={Diff.BoundingBox}"
        : "NODATA:golden-size-mismatch";
}

public sealed class RenderQaMetrics
{
    public int Width { get; init; }
    public int Height { get; init; }
    public double NonBackgroundFraction { get; init; }
    public int DistinctColors { get; init; }
    public double Ssim { get; init; } = double.NaN;
    public double TopRegionFraction { get; init; }
    public double ContentRegionFraction { get; init; }

    /// <summary>Grid cells (64 px) that are 100% background: an exact blank-region map.</summary>
    public IReadOnlyList<PixelRectI> BlankCells { get; init; } = Array.Empty<PixelRectI>();

    /// <summary>Union bounding box of every blank cell (exact only when BlankCells is a
    /// solid rectangle; consumers assert both).</summary>
    public PixelRectI BlankBounds
    {
        get
        {
            if (BlankCells.Count == 0)
            {
                return default;
            }
            int x0 = BlankCells.Min(c => c.X);
            int y0 = BlankCells.Min(c => c.Y);
            int x1 = BlankCells.Max(c => c.Right);
            int y1 = BlankCells.Max(c => c.Bottom);
            return new PixelRectI(x0, y0, x1 - x0, y1 - y0);
        }
    }

    public double BlankCellFraction
    {
        get
        {
            int cols = (Width + VisionQaRunner.BlankCell - 1) / VisionQaRunner.BlankCell;
            int rows = (Height + VisionQaRunner.BlankCell - 1) / VisionQaRunner.BlankCell;
            int total = Math.Max(1, cols * rows);
            return BlankCells.Count / (double)total;
        }
    }

    /// <summary>
    /// A render passes only when it has real structure: enough non-background pixels,
    /// enough distinct colors (text, borders, antialiasing), populated top strip and
    /// content regions, and a real SSIM against the golden reference when one exists.
    /// No score is ever hardcoded: an absent golden reference is NaN (NODATA), and a
    /// blank-region budget rejects a mostly empty surface even without a golden.
    /// </summary>
    public bool Passed(double ssimFloor, double maxBlankCellFraction = 0.20) =>
        NonBackgroundFraction >= 0.02 &&
        DistinctColors >= 32 &&
        TopRegionFraction >= 0.005 &&
        ContentRegionFraction >= 0.02 &&
        BlankCellFraction <= maxBlankCellFraction &&
        (double.IsNaN(Ssim) || Ssim >= ssimFloor);

    public string Summary() =>
        $"nonBackground={NonBackgroundFraction:F4} colors={DistinctColors} " +
        $"ssim={(double.IsNaN(Ssim) ? "NODATA:no-golden-reference" : Ssim.ToString("F4"))} " +
        $"top={TopRegionFraction:F4} content={ContentRegionFraction:F4} " +
        $"blankCells={BlankCells.Count} ({BlankCellFraction:P1}) blankBounds={BlankBounds}";
}

public enum QaVerdict
{
    Pass,
    Fail,
    NoData,
}

/// <summary>Latency percentiles computed from real Stopwatch samples (never literals).</summary>
public sealed class LatencyStats
{
    public int Samples { get; init; }
    public double P50Ms { get; init; }
    public double P95Ms { get; init; }
    public double P99Ms { get; init; }
    public double MaxMs { get; init; }

    public static LatencyStats FromSamples(IReadOnlyList<double> samples)
    {
        if (samples.Count == 0)
        {
            return new LatencyStats();
        }
        double[] sorted = samples.OrderBy(v => v).ToArray();
        double P(double p) => sorted[Math.Min(sorted.Length - 1, (int)Math.Ceiling(p / 100.0 * sorted.Length) - 1)];
        return new LatencyStats
        {
            Samples = sorted.Length,
            P50Ms = P(50),
            P95Ms = P(95),
            P99Ms = P(99),
            MaxMs = sorted[^1],
        };
    }

    public override string ToString() =>
        $"n={Samples} p50={P50Ms:F2}ms p95={P95Ms:F2}ms p99={P99Ms:F2}ms max={MaxMs:F2}ms";
}

/// <summary>
/// WCAG 2.2 contrast ratio and APCA (0.1.9) lightness contrast, computed from real
/// colours. Both are implemented from their published formulae - no constants are
/// returned as measurements.
/// </summary>
public static class Contrast
{
    public static double RelativeLuminance(Color c)
    {
        static double Channel(byte v)
        {
            double s = v / 255.0;
            return s <= 0.04045 ? s / 12.92 : Math.Pow((s + 0.055) / 1.055, 2.4);
        }
        return 0.2126 * Channel(c.R) + 0.7152 * Channel(c.G) + 0.0722 * Channel(c.B);
    }

    /// <summary>WCAG 2.2 contrast ratio (1..21). AA normal text needs 4.5, large 3.0.</summary>
    public static double WcagRatio(Color a, Color b)
    {
        double la = RelativeLuminance(a);
        double lb = RelativeLuminance(b);
        (double hi, double lo) = la >= lb ? (la, lb) : (lb, la);
        return (hi + 0.05) / (lo + 0.05);
    }

    // APCA 0.1.9 reference constants.
    private const double ApcaMainTrc = 2.4;
    private const double ApcaRco = 0.2126729;
    private const double ApcaGco = 0.7151522;
    private const double ApcaBco = 0.0721750;
    private const double ApcaNormBg = 0.56;
    private const double ApcaNormTxt = 0.57;
    private const double ApcaRevTxt = 0.62;
    private const double ApcaRevBg = 0.65;
    private const double ApcaBlkThrs = 0.022;
    private const double ApcaBlkClmp = 1.414;
    private const double ApcaScaleBoW = 1.14;
    private const double ApcaScaleWoB = 1.14;
    private const double ApcaLoBoWoffset = 0.027;
    private const double ApcaLoWoBoffset = 0.027;
    private const double ApcaDeltaYmin = 0.0005;

    private static double ApcaY(Color c) =>
        ApcaRco * Math.Pow(c.R / 255.0, ApcaMainTrc) +
        ApcaGco * Math.Pow(c.G / 255.0, ApcaMainTrc) +
        ApcaBco * Math.Pow(c.B / 255.0, ApcaMainTrc);

    /// <summary>APCA Lc (signed: negative = light text on dark). Consuming code
    /// compares the absolute value against the APCA use-case threshold.</summary>
    public static double ApcaLc(Color text, Color background)
    {
        double txtY = ApcaY(text);
        double bgY = ApcaY(background);
        if (Math.Min(txtY, bgY) < 0)
        {
            return 0;
        }
        txtY = txtY > ApcaBlkThrs ? txtY : txtY + Math.Pow(ApcaBlkThrs - txtY, ApcaBlkClmp);
        bgY = bgY > ApcaBlkThrs ? bgY : bgY + Math.Pow(ApcaBlkThrs - bgY, ApcaBlkClmp);
        if (Math.Abs(bgY - txtY) < ApcaDeltaYmin)
        {
            return 0;
        }
        if (bgY > txtY)
        {
            double sapc = (Math.Pow(bgY, ApcaNormBg) - Math.Pow(txtY, ApcaNormTxt)) * ApcaScaleBoW;
            return sapc < ApcaLoBoWoffset ? 0 : (sapc - ApcaLoBoWoffset) * 100;
        }
        else
        {
            double sapc = (Math.Pow(bgY, ApcaRevBg) - Math.Pow(txtY, ApcaRevTxt)) * ApcaScaleWoB;
            return sapc > -ApcaLoWoBoffset ? 0 : (sapc + ApcaLoWoBoffset) * 100;
        }
    }
}

/// <summary>Runtime accessibility inventory of the real visual tree.</summary>
public sealed class AccessibilityAudit
{
    public int InteractiveControls { get; init; }
    public int NamedExplicitly { get; init; }
    public int NamedFromContent { get; init; }
    public IReadOnlyList<string> Unnamed { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> CustomSurfaces { get; init; } = Array.Empty<string>();

    public string Summary() =>
        $"interactive={InteractiveControls} explicitName={NamedExplicitly} " +
        $"contentName={NamedFromContent} unnamed={Unnamed.Count} " +
        $"customSurfaces={CustomSurfaces.Count}";
}

/// <summary>
/// Runtime inventory of the AutomationProperties attached to the real visual tree.
/// Absence is reported as a count of zero and named by <see cref="NoDataReasons"/> -
/// never silently treated as accessible.
/// </summary>
public sealed class AutomationInventory
{
    public int Controls { get; init; }
    public int ExplicitNames { get; init; }
    public int AutomationIds { get; init; }
    public int HelpTexts { get; init; }
    public int ControlTypeOverrides { get; init; }
    public int LiveSettings { get; init; }
    public IReadOnlyList<string> DuplicateNames { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> DuplicateAutomationIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> BlankExplicitNames { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> UnnamedInteractive { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> NoDataReasons { get; init; } = Array.Empty<string>();

    public string Summary() =>
        $"controls={Controls} names={ExplicitNames} automationIds={AutomationIds} " +
        $"helpTexts={HelpTexts} controlTypes={ControlTypeOverrides} liveSettings={LiveSettings} " +
        $"dupNames={DuplicateNames.Count} dupIds={DuplicateAutomationIds.Count} " +
        $"blankNames={BlankExplicitNames.Count} unnamedInteractive={UnnamedInteractive.Count} " +
        $"nodata=[{string.Join(";", NoDataReasons)}]";
}

/// <summary>
/// Real render QA and cockpit accessibility/SLO measurement.
///
/// There is no synthetic Skia shape drawing and no hardcoded score: every metric is
/// computed from the pixels of a real Avalonia visual tree rendered through
/// <see cref="RenderTargetBitmap"/>, and every control is inspected from the real
/// logical/visual tree. The negative controls in the test suite (empty DataTemplate,
/// deleted binding) MUST fail the same checks - a harness that cannot fail proves
/// nothing.
/// </summary>
public static class VisionQaRunner
{
    public const int Width = 1600;
    public const int Height = 900;
    public const int HeadlessWidth = 1920;
    public const int HeadlessHeight = 1080;
    public const int LargeWidth = 2560;
    public const int LargeHeight = 1440;
    public const double SsimFloor = 0.90;
    public const int BlankCell = 64;
    public const double MaxBlankCellFraction = 0.20;

    public static string GoldenPath
    {
        get
        {
            string root = TelemetryRefreshService.ResolveRepoRoot();
            return Path.Combine(root, "gui", "avalonia", "VisionQa", "golden", $"main-window-{Width}x{Height}.png");
        }
    }

    /// <summary>
    /// CLI entry point used by <c>cyber --vision-qa</c>. It runs against the desktop
    /// (X11/Xvfb) backend; the xUnit suite drives the same metrics headlessly.
    /// </summary>
    public static int Run(bool updateGolden)
    {
        if (OperatingSystem.IsLinux() && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DISPLAY")))
        {
            Console.WriteLine("RENDER QA: NODATA:no-display-session (run under xvfb-run or set DISPLAY)");
            return 2;
        }
        Directory.CreateDirectory("/tmp/opencode");
        Program.BuildAvaloniaApp().SetupWithoutStarting();
        App.ConfigureStyles(Application.Current!);

        using SKBitmap actual = Capture(new MainWindow { Width = Width, Height = Height }, Width, Height);
        using SKBitmap negative = Capture(new Window
        {
            Width = Width,
            Height = Height,
            Background = new SolidColorBrush(Color.Parse("#0B101A")),
            Content = null,
        }, Width, Height);

        SKBitmap? golden = File.Exists(GoldenPath) ? Load(GoldenPath) : null;
        try
        {
            if (updateGolden)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(GoldenPath)!);
                Save(actual, GoldenPath);
                golden?.Dispose();
                golden = (SKBitmap)actual.Copy();
            }

            RenderQaMetrics actualMetrics = Measure(actual, golden);
            RenderQaMetrics negativeMetrics = Measure(negative, golden);
            bool goldenPresent = File.Exists(GoldenPath);
            bool actualPassed = actualMetrics.Passed(SsimFloor);
            bool negativeRejected = !negativeMetrics.Passed(SsimFloor);
            bool passed = actualPassed && negativeRejected && goldenPresent;

            Console.WriteLine();
            Console.WriteLine("=== RENDER QA (real XAML visual tree) ===");
            Console.WriteLine($"resolution: {Width}x{Height}  golden: {(goldenPresent ? GoldenPath : "NODATA:no-golden-reference")}");
            Console.WriteLine($"actual:   {actualMetrics.Summary()} -> {(actualPassed ? "PASS" : "FAIL")}");
            Console.WriteLine($"negative: {negativeMetrics.Summary()} -> {(negativeRejected ? "FAIL (expected negative control)" : "PASS (UNEXPECTED)")}");
            Console.WriteLine($"RESULT: {(passed ? "PASS" : "FAIL")} (ssimFloor={SsimFloor:F2})");
            return passed ? 0 : 1;
        }
        finally
        {
            golden?.Dispose();
        }
    }

    /// <summary>
    /// Renders a real, shown window into a <see cref="RenderTargetBitmap"/> at the exact
    /// requested pixel size and returns the decoded BGRA pixels. Runs on the Avalonia UI
    /// thread (the caller dispatches).
    /// </summary>
    public static SKBitmap Capture(Window window, int width, int height)
    {
        if (!window.IsVisible)
        {
            window.Show();
        }
        if (window.Width != width || window.Height != height)
        {
            window.Width = width;
            window.Height = height;
        }
        window.Measure(new Size(width, height));
        window.Arrange(new Rect(0, 0, width, height));
        Dispatcher.UIThread.RunJobs();

        var bitmap = new RenderTargetBitmap(new PixelSize(width, height), new Vector(96, 96));
        bitmap.Render(window);
        using var stream = new MemoryStream();
        bitmap.Save(stream);
        stream.Position = 0;
        using SKBitmap decoded = SKBitmap.Decode(stream)
            ?? throw new InvalidOperationException("RenderTargetBitmap produced no decodable pixels");
        return decoded.Copy(SKColorType.Bgra8888);
    }

    public static void Save(SKBitmap bitmap, string path)
    {
        using var stream = File.Create(path);
        using var image = SKImage.FromBitmap(bitmap);
        using var data = image.Encode(SKEncodedImageFormat.Png, 100);
        data.SaveTo(stream);
    }

    public static SKBitmap Load(string path)
    {
        using FileStream stream = File.OpenRead(path);
        using SKBitmap decoded = SKBitmap.Decode(stream)
            ?? throw new InvalidOperationException($"cannot decode {path}");
        return decoded.Copy(SKColorType.Bgra8888);
    }

    /// <summary>
    /// Exact pixel copy of a region (clamped to the bitmap). Consumers use it to
    /// adjudicate one control's rendered area instead of the whole window.
    /// </summary>
    public static SKBitmap Crop(SKBitmap bitmap, PixelRectI rect)
    {
        int x = Math.Clamp(rect.X, 0, Math.Max(0, bitmap.Width - 1));
        int y = Math.Clamp(rect.Y, 0, Math.Max(0, bitmap.Height - 1));
        int w = Math.Clamp(rect.Width, 1, bitmap.Width - x);
        int h = Math.Clamp(rect.Height, 1, bitmap.Height - y);

        var cropped = new SKBitmap(new SKImageInfo(w, h, SKColorType.Bgra8888, SKAlphaType.Premul));
        ReadOnlySpan<byte> source = bitmap.GetPixelSpan();
        Span<byte> destination = cropped.GetPixelSpan();
        for (int row = 0; row < h; row++)
        {
            source.Slice((y + row) * bitmap.RowBytes + x * 4, w * 4)
                .CopyTo(destination.Slice(row * cropped.RowBytes, w * 4));
        }
        return cropped;
    }

    /// <summary>
    /// Measures structure and blank-region coverage from real pixels. When a golden
    /// reference of the same size is supplied, a true windowed SSIM is computed; when it
    /// is absent SSIM is NaN (NODATA), never a fabricated high score.
    /// </summary>
    public static RenderQaMetrics Measure(SKBitmap bitmap, SKBitmap? golden)
    {
        int w = bitmap.Width;
        int h = bitmap.Height;
        int stride = bitmap.RowBytes;
        ReadOnlySpan<byte> pixels = bitmap.GetPixelSpan();
        SKColor background = bitmap.GetPixel(0, 0);

        int nonBackground = 0;
        int topNonBackground = 0;
        int contentNonBackground = 0;
        int contentPixels = Math.Max(1, (h - 180)) * w;
        var colors = new HashSet<uint>();
        var blankCells = new List<PixelRectI>();

        for (int y = 0; y < h; y += BlankCell)
        {
            for (int x = 0; x < w; x += BlankCell)
            {
                int cw = Math.Min(BlankCell, w - x);
                int ch = Math.Min(BlankCell, h - y);
                bool blank = true;
                for (int dy = 0; dy < ch && blank; dy++)
                {
                    int row = (y + dy) * stride;
                    for (int dx = 0; dx < cw; dx++)
                    {
                        int p = row + (x + dx) * 4;
                        if (Math.Abs(pixels[p + 2] - background.Red) +
                            Math.Abs(pixels[p + 1] - background.Green) +
                            Math.Abs(pixels[p] - background.Blue) > 12)
                        {
                            blank = false;
                            break;
                        }
                    }
                }
                if (blank)
                {
                    blankCells.Add(new PixelRectI(x, y, cw, ch));
                }
            }
        }

        for (int y = 0; y < h; y++)
        {
            int row = y * stride;
            for (int x = 0; x < w; x++)
            {
                int p = row + x * 4;
                byte b = pixels[p];
                byte g = pixels[p + 1];
                byte r = pixels[p + 2];
                colors.Add((uint)((r << 16) | (g << 8) | b));
                bool differs = Math.Abs(r - background.Red) + Math.Abs(g - background.Green) + Math.Abs(b - background.Blue) > 12;
                if (!differs)
                {
                    continue;
                }
                nonBackground++;
                if (y < 70)
                {
                    topNonBackground++;
                }
                if (y >= 90 && y < h - 90)
                {
                    contentNonBackground++;
                }
            }
        }

        double ssim = double.NaN;
        if (golden != null && golden.Width == w && golden.Height == h)
        {
            ssim = ComputeSsim(Grayscale(pixels, stride, w, h), Grayscale(golden.GetPixelSpan(), golden.RowBytes, w, h), w, h);
        }

        return new RenderQaMetrics
        {
            Width = w,
            Height = h,
            NonBackgroundFraction = nonBackground / (double)(w * h),
            DistinctColors = colors.Count,
            Ssim = ssim,
            TopRegionFraction = topNonBackground / (double)(w * 70),
            ContentRegionFraction = contentNonBackground / (double)contentPixels,
            BlankCells = blankCells,
        };
    }

    /// <summary>
    /// Compares a render against a golden of the same size: real windowed SSIM plus an
    /// exact per-pixel diff. A size mismatch is typed NODATA (<c>SameSize=false</c>),
    /// never a fabricated score.
    /// </summary>
    public static GoldenComparison CompareToGolden(SKBitmap actual, SKBitmap golden)
    {
        if (actual.Width != golden.Width || actual.Height != golden.Height)
        {
            return new GoldenComparison(double.NaN, default, false);
        }
        RenderQaMetrics metrics = Measure(actual, golden);
        return new GoldenComparison(metrics.Ssim, Diff(actual, golden), true);
    }

    /// <summary>
    /// Typed verdict. Absent live data is NODATA (honest, never a fake PASS); a
    /// structurally blank surface is FAIL; only a structured surface with live data
    /// PASSes.
    /// </summary>
    public static QaVerdict Evaluate(RenderQaMetrics metrics, bool liveDataPresent, out string reason,
                                     double maxBlankCellFraction = MaxBlankCellFraction)
    {
        if (!liveDataPresent)
        {
            reason = "NODATA:daemon-absent";
            return QaVerdict.NoData;
        }
        if (!metrics.Passed(SsimFloor, maxBlankCellFraction))
        {
            reason = "FAIL:" + metrics.Summary();
            return QaVerdict.Fail;
        }
        reason = "PASS:" + metrics.Summary();
        return QaVerdict.Pass;
    }

    /// <summary>Per-pixel diff of two same-size renders; the bounding box is exact.</summary>
    public static RenderDiff Diff(SKBitmap a, SKBitmap b)
    {
        if (a.Width != b.Width || a.Height != b.Height)
        {
            throw new ArgumentException($"size mismatch {a.Width}x{a.Height} vs {b.Width}x{b.Height}");
        }
        int w = a.Width;
        int h = a.Height;
        ReadOnlySpan<byte> pa = a.GetPixelSpan();
        ReadOnlySpan<byte> pb = b.GetPixelSpan();
        int sa = a.RowBytes;
        int sb = b.RowBytes;
        int minX = int.MaxValue, minY = int.MaxValue, maxX = -1, maxY = -1;
        int changed = 0;
        for (int y = 0; y < h; y++)
        {
            int ra = y * sa;
            int rb = y * sb;
            for (int x = 0; x < w; x++)
            {
                int ia = ra + x * 4;
                int ib = rb + x * 4;
                int delta = Math.Max(
                    Math.Abs(pa[ia] - pb[ib]),
                    Math.Max(Math.Abs(pa[ia + 1] - pb[ib + 1]), Math.Abs(pa[ia + 2] - pb[ib + 2])));
                if (delta <= 16)
                {
                    continue;
                }
                changed++;
                minX = Math.Min(minX, x);
                minY = Math.Min(minY, y);
                maxX = Math.Max(maxX, x);
                maxY = Math.Max(maxY, y);
            }
        }
        PixelRectI box = changed == 0
            ? default
            : new PixelRectI(minX, minY, maxX - minX + 1, maxY - minY + 1);
        return new RenderDiff(changed, box, changed / (double)(w * h));
    }

    /// <summary>
    /// Measures real per-frame render latency with a Stopwatch. The callback performs
    /// one full RenderTargetBitmap render of the live window; no value is precomputed.
    /// </summary>
    public static LatencyStats MeasureFrames(int iterations, Action render)
    {
        var samples = new List<double>(iterations);
        for (int i = 0; i < iterations; i++)
        {
            var sw = Stopwatch.StartNew();
            render();
            sw.Stop();
            samples.Add(sw.Elapsed.TotalMilliseconds);
        }
        return LatencyStats.FromSamples(samples);
    }

    /// <summary>Resident set size of the current process in MiB (typed measurement).</summary>
    public static long RssMiB() => Environment.WorkingSet / (1024 * 1024);

    /// <summary>
    /// Inventories the real visual tree. Interactive = focusable input controls that are
    /// visible and enabled. An accessible name is either an explicit
    /// AutomationProperties.Name or the UIA content fallback (button content, tab
    /// header, text-box placeholder). Anything else is reported by exact type - never
    /// silently treated as accessible.
    /// </summary>
    public static AccessibilityAudit AuditAccessibility(Visual root)
    {
        int interactive = 0;
        int explicitName = 0;
        int contentName = 0;
        var unnamed = new List<string>();
        var custom = new List<string>();

        foreach (Control control in root.GetVisualDescendants().OfType<Control>())
        {
            if (control is CyberMissionControl.Rendering.DysonUniverseView or CyberMissionControl.Controls.Rotor12DView)
            {
                custom.Add(control.GetType().Name);
            }
            if (!control.Focusable || !control.IsEffectivelyVisible || !control.IsEffectivelyEnabled)
            {
                continue;
            }
            if (control is ScrollViewer or ListBoxItem or ContentPresenter)
            {
                continue;
            }
            interactive++;

            string? name = AutomationProperties.GetName(control);
            if (!string.IsNullOrWhiteSpace(name))
            {
                explicitName++;
                continue;
            }
            string? content = ContentDerivedName(control);
            if (!string.IsNullOrWhiteSpace(content))
            {
                contentName++;
                continue;
            }
            unnamed.Add(control.GetType().Name);
        }

        return new AccessibilityAudit
        {
            InteractiveControls = interactive,
            NamedExplicitly = explicitName,
            NamedFromContent = contentName,
            Unnamed = unnamed,
            CustomSurfaces = custom.Distinct().OrderBy(s => s, StringComparer.Ordinal).ToArray(),
        };
    }

    /// <summary>
    /// UIA content fallback: the accessible name a control exposes without an explicit
    /// AutomationProperties.Name (button/tab content, text-box placeholder or text).
    /// </summary>
    private static string? ContentDerivedName(Control control) => control switch
    {
        TextBox box => string.IsNullOrWhiteSpace(box.PlaceholderText) ? box.Text : box.PlaceholderText,
        TabItem tab => tab.Header?.ToString(),
        ContentControl cc => cc.Content?.ToString(),
        _ => null,
    };

    /// <summary>
    /// Inventories the AutomationProperties actually attached to the real visual tree
    /// and enforces their invariants: explicit names and automation ids must be
    /// non-blank and unique. Properties the view does not author are reported as typed
    /// NODATA reasons instead of being treated as present.
    /// </summary>
    public static AutomationInventory AuditAutomationProperties(Visual root)
    {
        var names = new List<string>();
        var ids = new List<string>();
        var blankNames = new List<string>();
        var unnamedInteractive = new List<string>();
        int controls = 0;
        int helpTexts = 0;
        int controlTypes = 0;
        int liveSettings = 0;

        foreach (Control control in root.GetVisualDescendants().OfType<Control>())
        {
            controls++;

            string? name = AutomationProperties.GetName(control);
            if (name != null)
            {
                if (string.IsNullOrWhiteSpace(name))
                {
                    blankNames.Add(control.GetType().Name);
                }
                else
                {
                    names.Add(name);
                }
            }

            string? automationId = AutomationProperties.GetAutomationId(control);
            if (!string.IsNullOrWhiteSpace(automationId))
            {
                ids.Add(automationId);
            }
            if (!string.IsNullOrWhiteSpace(AutomationProperties.GetHelpText(control)))
            {
                helpTexts++;
            }
            if (AutomationProperties.GetControlTypeOverride(control) is not null)
            {
                controlTypes++;
            }
            if (AutomationProperties.GetLiveSetting(control) != AutomationLiveSetting.Off)
            {
                liveSettings++;
            }

            if (control.Focusable && control.IsEffectivelyVisible && control.IsEffectivelyEnabled &&
                control is not ScrollViewer and not ListBoxItem and not ContentPresenter &&
                string.IsNullOrWhiteSpace(name) && string.IsNullOrWhiteSpace(ContentDerivedName(control)))
            {
                // Name the exact control, not just its type: automation work needs to
                // know which instance is missing an accessible name.
                unnamedInteractive.Add(control switch
                {
                    Button button when button.Content is string label => $"Button({label})",
                    TextBox box => $"TextBox({box.PlaceholderText ?? box.Text})",
                    _ => control.GetType().Name,
                });
            }
        }

        var nodata = new List<string>();
        if (names.Count == 0)
        {
            nodata.Add("NODATA:automation-name-not-authored");
        }
        if (ids.Count == 0)
        {
            nodata.Add("NODATA:automation-id-not-authored");
        }
        if (helpTexts == 0)
        {
            nodata.Add("NODATA:help-text-not-authored");
        }

        return new AutomationInventory
        {
            Controls = controls,
            ExplicitNames = names.Count,
            AutomationIds = ids.Count,
            HelpTexts = helpTexts,
            ControlTypeOverrides = controlTypes,
            LiveSettings = liveSettings,
            DuplicateNames = names.GroupBy(n => n, StringComparer.Ordinal)
                .Where(g => g.Count() > 1).Select(g => g.Key).OrderBy(n => n, StringComparer.Ordinal).ToArray(),
            DuplicateAutomationIds = ids.GroupBy(n => n, StringComparer.Ordinal)
                .Where(g => g.Count() > 1).Select(g => g.Key).OrderBy(n => n, StringComparer.Ordinal).ToArray(),
            BlankExplicitNames = blankNames.Distinct().OrderBy(n => n, StringComparer.Ordinal).ToArray(),
            UnnamedInteractive = unnamedInteractive.Distinct().OrderBy(n => n, StringComparer.Ordinal).ToArray(),
            NoDataReasons = nodata,
        };
    }

    /// <summary>
    /// UI claim-lint: rejects assertion-shaped text that is not backed by a measurement
    /// or a receipt. Returns rule ids, never a boolean-only verdict.
    /// </summary>
    public static IReadOnlyList<string> LintClaim(string text)
    {
        var violations = new List<string>();
        string t = text.Trim();
        if (t.Length == 0)
        {
            return violations;
        }
        if (Regex.IsMatch(t, @"\bssim\s*[=:]\s*0?\.\d{2,}", RegexOptions.IgnoreCase))
        {
            violations.Add("hardcoded-ssim");
        }
        if (Regex.IsMatch(t, @"(?<![\d.])(?:60(?:\.0)?\s*(?:fps|hz)|(?:fps|hz)\s*[=:]?\s*60(?:\.0)?)", RegexOptions.IgnoreCase))
        {
            violations.Add("literal-60fps");
        }
        if (Regex.IsMatch(t, @"\bGREEN\b") &&
            !t.Contains("receipt", StringComparison.OrdinalIgnoreCase) &&
            !t.Contains("sha", StringComparison.OrdinalIgnoreCase))
        {
            violations.Add("green-without-receipt");
        }
        if (Regex.IsMatch(t, @"\bPASS\b") && t.Contains("NODATA", StringComparison.OrdinalIgnoreCase))
        {
            violations.Add("pass-and-nodata-in-one-claim");
        }
        return violations;
    }

    private static byte[] Grayscale(ReadOnlySpan<byte> bgra, int stride, int w, int h)
    {
        var gray = new byte[w * h];
        for (int y = 0; y < h; y++)
        {
            int row = y * stride;
            for (int x = 0; x < w; x++)
            {
                int p = row + x * 4;
                // BGRA8888
                gray[y * w + x] = (byte)((bgra[p + 2] * 299 + bgra[p + 1] * 587 + bgra[p] * 114) / 1000);
            }
        }
        return gray;
    }

    /// <summary>
    /// Windowed SSIM over 8x8 blocks with the standard constants
    /// C1=(0.01*255)^2, C2=(0.03*255)^2. This is a real computation, not a constant.
    /// </summary>
    private static double ComputeSsim(byte[] a, byte[] b, int w, int h)
    {
        const int win = 8;
        const double c1 = 6.5025;
        const double c2 = 58.5225;
        double total = 0.0;
        int windows = 0;
        for (int y = 0; y + win <= h; y += win)
        {
            for (int x = 0; x + win <= w; x += win)
            {
                double meanA = 0, meanB = 0;
                for (int dy = 0; dy < win; dy++)
                {
                    int row = (y + dy) * w + x;
                    for (int dx = 0; dx < win; dx++)
                    {
                        meanA += a[row + dx];
                        meanB += b[row + dx];
                    }
                }
                double n = win * win;
                meanA /= n;
                meanB /= n;

                double varA = 0, varB = 0, cov = 0;
                for (int dy = 0; dy < win; dy++)
                {
                    int row = (y + dy) * w + x;
                    for (int dx = 0; dx < win; dx++)
                    {
                        double da = a[row + dx] - meanA;
                        double db = b[row + dx] - meanB;
                        varA += da * da;
                        varB += db * db;
                        cov += da * db;
                    }
                }
                varA /= n;
                varB /= n;
                cov /= n;

                double numerator = (2 * meanA * meanB + c1) * (2 * cov + c2);
                double denominator = (meanA * meanA + meanB * meanB + c1) * (varA + varB + c2);
                total += numerator / denominator;
                windows++;
            }
        }
        return windows == 0 ? 0.0 : total / windows;
    }
}
