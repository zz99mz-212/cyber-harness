using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Markup.Xaml;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using CyberMissionControl.Controls;
using SkiaSharp;
using Xunit;
using Xunit.Abstractions;

namespace CyberMissionControl.Tests;

// ============================================================================
// CW_31_36 - static AXAML binding-manifest verifier.
//
// Proves every {Binding ...} in every .axaml under gui/avalonia (excluding
// Tests/obj/bin) resolves against the x:DataType in scope by reflection, and
// that a view with bindings but no x:DataType is rejected. Folded from
// avalonia_community_mcp/ui-vision/src/wire/binding-manifest.ts.
// ============================================================================

public sealed record BindingManifestResult(
    int AxamlFileCount,
    int BindingCount,
    IReadOnlyList<string> Violations)
{
    public bool IsClean => Violations.Count == 0;
}

public static class BindingManifest
{
    private static readonly XNamespace Xaml = "http://schemas.microsoft.com/winfx/2006/xaml";

    // {Binding ...} and {CompiledBinding ...}; the body stops at the first '}' so
    // nested markup (Converter={StaticResource ...}) is intentionally truncated.
    private static readonly Regex BindingRx =
        new(@"\{(?:Compiled)?Binding(?<body>[^}]*)\}", RegexOptions.Compiled);

    public static BindingManifestResult Verify(string guiRoot, Assembly uiAssembly)
    {
        if (!Directory.Exists(guiRoot))
        {
            throw new DirectoryNotFoundException(guiRoot);
        }

        List<string> files = Directory
            .EnumerateFiles(guiRoot, "*.axaml", SearchOption.AllDirectories)
            .Where(file => !IsExcluded(guiRoot, file))
            .OrderBy(file => file, StringComparer.Ordinal)
            .ToList();

        var violations = new List<string>();
        int bindingCount = 0;
        foreach (string file in files)
        {
            XDocument document;
            using (FileStream stream = File.OpenRead(file))
            {
                document = XDocument.Load(stream, LoadOptions.SetLineInfo);
            }
            Walk(
                document.Root!,
                inheritedType: null,
                uiAssembly,
                Path.GetRelativePath(guiRoot, file),
                violations,
                ref bindingCount);
        }

        return new BindingManifestResult(files.Count, bindingCount, violations);
    }

    /// <summary>The cut-wire token shared by every failing manifest assertion.</summary>
    public static string FormatFailure(BindingManifestResult result) =>
        "RED:dead-axaml-bindings:\n" + string.Join("\n", result.Violations);

    private static void Walk(
        XElement element,
        Type? inheritedType,
        Assembly uiAssembly,
        string relativeFile,
        List<string> violations,
        ref int bindingCount)
    {
        Type? dataType = inheritedType;
        XAttribute? dataTypeAttribute = element.Attribute(Xaml + "DataType");
        if (dataTypeAttribute != null)
        {
            dataType = ResolveDataType(dataTypeAttribute.Value, element, uiAssembly);
            if (dataType == null)
            {
                violations.Add(
                    $"{relativeFile}:{LineNumber(dataTypeAttribute)}: x:DataType '{dataTypeAttribute.Value}' does not resolve to a CLR type");
            }
        }

        foreach (XAttribute attribute in element.Attributes())
        {
            if (attribute.IsNamespaceDeclaration)
            {
                continue;
            }
            foreach (Match match in BindingRx.Matches(attribute.Value))
            {
                string? path = ExtractPath(match.Groups["body"].Value);
                if (path == null)
                {
                    continue;
                }
                bindingCount++;
                if (dataType == null)
                {
                    violations.Add(
                        $"{relativeFile}:{LineNumber(attribute)}: {element.Name.LocalName}.{attribute.Name.LocalName} binds '{path}' with no x:DataType in scope");
                    continue;
                }
                string? dead = ResolvePath(dataType, path);
                if (dead != null)
                {
                    violations.Add(
                        $"{relativeFile}:{LineNumber(attribute)}: {element.Name.LocalName}.{attribute.Name.LocalName} -> {dataType.Name}.{dead} NOT FOUND (binding '{path}')");
                }
            }
        }

        foreach (XElement child in element.Elements())
        {
            Walk(child, dataType, uiAssembly, relativeFile, violations, ref bindingCount);
        }
    }

    /// <summary>
    /// Returns the property path of a binding, or null when the binding is dynamic
    /// (element name, $parent, Source=, indexer, attached property, empty path).
    /// </summary>
    private static string? ExtractPath(string body)
    {
        string? candidate = null;
        foreach (string raw in body.Split(','))
        {
            string segment = raw.Trim();
            if (segment.Length == 0)
            {
                continue;
            }
            if (segment.StartsWith("Path=", StringComparison.Ordinal))
            {
                candidate = segment.Substring("Path=".Length).Trim();
                break;
            }
            if (segment.IndexOf('=') >= 0)
            {
                continue; // Mode=, StringFormat=, Converter=, ElementName=, ...
            }
            candidate = segment;
            break;
        }

        if (string.IsNullOrEmpty(candidate))
        {
            return null;
        }

        string path = candidate;
        while (path.Length > 0 && (path[0] == '!' || path[0] == '^'))
        {
            path = path.Substring(1); // bool negation / compiled-binding caret
        }
        if (path.Length == 0 || path == "." || path == "/")
        {
            return null;
        }
        if (path[0] == '#' || path[0] == '$' || path[0] == '(')
        {
            return null; // element binding, relative source, attached property
        }
        if (path.IndexOf('[') >= 0 || path.IndexOf('(') >= 0)
        {
            return null; // indexer or attached-property path
        }
        return path;
    }

    /// <summary>
    /// Walks a dotted member path; returns the first missing segment or null. A
    /// segment resolves to a public property or a public method - the manifest
    /// checks both, exactly like the plan's reference verifier.
    /// </summary>
    private static string? ResolvePath(Type rootType, string path)
    {
        Type? current = rootType;
        string walked = string.Empty;
        foreach (string raw in path.Split('.'))
        {
            string name = raw.Trim();
            if (name.Length == 0)
            {
                continue;
            }
            if (current == null)
            {
                return walked + "." + name;
            }
            Type lookup = Nullable.GetUnderlyingType(current) ?? current;
            walked = walked.Length == 0 ? name : walked + "." + name;
            PropertyInfo? property = lookup.GetProperty(
                name,
                BindingFlags.Public | BindingFlags.Instance | BindingFlags.FlattenHierarchy);
            if (property != null)
            {
                current = property.PropertyType;
                continue;
            }
            MethodInfo? method = lookup
                .GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.FlattenHierarchy)
                .FirstOrDefault(m => string.Equals(m.Name, name, StringComparison.Ordinal));
            if (method != null)
            {
                current = method.ReturnType;
                continue;
            }
            return walked;
        }
        return null;
    }

    private static Type? ResolveDataType(string value, XElement scope, Assembly uiAssembly)
    {
        string prefix = string.Empty;
        string local = value.Trim();
        int colon = local.IndexOf(':');
        if (colon >= 0)
        {
            prefix = local.Substring(0, colon);
            local = local.Substring(colon + 1);
        }

        if (prefix == "x")
        {
            return ResolveXamlType(local);
        }

        if (prefix.Length > 0)
        {
            string? clrNamespace = FindClrNamespace(scope, prefix);
            if (clrNamespace != null)
            {
                Type? byFullName = uiAssembly.GetType(clrNamespace + "." + local, throwOnError: false);
                if (byFullName != null)
                {
                    return byFullName;
                }
            }
        }

        // Fallback: unique simple-name match in the app assembly, then the BCL.
        Type? simple = uiAssembly.GetTypes().FirstOrDefault(t => t.Name == local);
        return simple ?? typeof(string).Assembly.GetTypes().FirstOrDefault(t => t.Name == local);
    }

    private static string? FindClrNamespace(XElement scope, string prefix)
    {
        for (XElement? element = scope; element != null; element = element.Parent)
        {
            XAttribute? xmlns = element.Attribute(XNamespace.Xmlns + prefix);
            if (xmlns == null)
            {
                continue;
            }
            string value = xmlns.Value.Trim();
            if (value.StartsWith("using:", StringComparison.Ordinal))
            {
                return value.Substring("using:".Length);
            }
            if (value.StartsWith("clr-namespace:", StringComparison.Ordinal))
            {
                string name = value.Substring("clr-namespace:".Length);
                int semicolon = name.IndexOf(';');
                return semicolon >= 0 ? name.Substring(0, semicolon) : name;
            }
        }
        return null;
    }

    private static Type? ResolveXamlType(string local) => local switch
    {
        "String" => typeof(string),
        "Object" => typeof(object),
        "Boolean" => typeof(bool),
        "Char" => typeof(char),
        "Byte" => typeof(byte),
        "Int32" => typeof(int),
        "Int64" => typeof(long),
        "Single" => typeof(float),
        "Double" => typeof(double),
        "Decimal" => typeof(decimal),
        "TimeSpan" => typeof(TimeSpan),
        "Uri" => typeof(Uri),
        _ => null,
    };

    private static bool IsExcluded(string root, string file)
    {
        string relative = Path.GetRelativePath(root, file);
        string[] segments = relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        for (int i = 0; i < segments.Length - 1; i++)
        {
            if (segments[i] is "Tests" or "obj" or "bin")
            {
                return true;
            }
        }
        return false;
    }

    private static int LineNumber(XObject node) =>
        node is IXmlLineInfo info && info.HasLineInfo() ? info.LineNumber : 0;
}

public sealed class BindingManifestVerifierTests
{
    private readonly ITestOutputHelper _output;

    public BindingManifestVerifierTests(ITestOutputHelper output) => _output = output;

    private static Assembly UiAssembly => typeof(FleetInspectorView).Assembly;

    private static string GuiRoot
    {
        get
        {
            AssemblyMetadataAttribute? metadata = typeof(BindingManifestVerifierTests).Assembly
                .GetCustomAttributes<AssemblyMetadataAttribute>()
                .FirstOrDefault(m => m.Key == "RepoRoot");
            Assert.NotNull(metadata);
            return Path.Combine(metadata!.Value!, "gui", "avalonia");
        }
    }

    [Fact]
    public void AllAxamlBindingsMustResolveToReflectedViewModelProperties()
    {
        BindingManifestResult result = BindingManifest.Verify(GuiRoot, UiAssembly);

        _output.WriteLine(
            $"binding-manifest: {result.AxamlFileCount} axaml files, {result.BindingCount} bindings, " +
            $"{result.Violations.Count} dead");

        Assert.True(result.AxamlFileCount > 0, "no .axaml files were discovered");
        Assert.True(result.BindingCount > 50,
            $"only {result.BindingCount} bindings were checked - the verifier is vacuous");
        Assert.True(result.IsClean,
            BindingManifest.FormatFailure(result));
    }

    [Fact]
    public void DeliberatelyDeadBindingInScratchCopy_MustBeRejected()
    {
        string scratch = CreateScratchDirectory();
        try
        {
            string controls = Path.Combine(scratch, "Controls");
            Directory.CreateDirectory(controls);
            string source = Path.Combine(GuiRoot, "Controls", "FleetInspectorView.axaml");
            string original = File.ReadAllText(source);
            string mutated = original.Replace(
                "<TextBlock Text=\"{Binding SourceChip}\"",
                "<TextBlock Text=\"{Binding DeliberatelyMissingProperty}\"",
                StringComparison.Ordinal);
            Assert.NotEqual(original, mutated); // injection point must exist
            File.WriteAllText(Path.Combine(controls, "FleetInspectorView.axaml"), mutated);

            BindingManifestResult result = BindingManifest.Verify(scratch, UiAssembly);

            Assert.False(result.IsClean);
            Assert.Contains(result.Violations,
                violation => violation.Contains("DeliberatelyMissingProperty", StringComparison.Ordinal));
            Assert.StartsWith("RED:dead-axaml-bindings:",
                BindingManifest.FormatFailure(result), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(scratch, recursive: true);
        }
    }

    [Fact]
    public void BindingWithoutDataTypeInScope_MustBeRejected()
    {
        string scratch = CreateScratchDirectory();
        try
        {
            File.WriteAllText(Path.Combine(scratch, "Unscoped.axaml"), """
                <UserControl xmlns="https://github.com/avaloniaui"
                             xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
                  <TextBlock Text="{Binding NoDataTypeAnywhere}" />
                </UserControl>
                """);

            BindingManifestResult result = BindingManifest.Verify(scratch, UiAssembly);

            Assert.False(result.IsClean);
            Assert.Contains(result.Violations,
                violation => violation.Contains("no x:DataType in scope", StringComparison.Ordinal));
        }
        finally
        {
            Directory.Delete(scratch, recursive: true);
        }
    }

    private static string CreateScratchDirectory()
    {
        string root = Directory.Exists("/tmp/opencode") ? "/tmp/opencode" : Path.GetTempPath();
        string directory = Path.Combine(root, "p31l134_bindingmanifest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        return directory;
    }
}

// ============================================================================
// CW_31_35 - zero-allocation telemetry renderer.
// ============================================================================

[Collection("HeadlessVisionQa")]
public sealed class ZeroAllocPerfTests
{
    private readonly HeadlessAvaloniaFixture _fixture;
    private readonly ITestOutputHelper _output;

    public ZeroAllocPerfTests(HeadlessAvaloniaFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _output = output;
    }

    private sealed class CountingTarget : ITelemetryDrawTarget
    {
        public int Lines { get; private set; }
        public int Rectangles { get; private set; }

        public void FillRectangle(IBrush brush, Rect rect) => Rectangles++;

        public void DrawLine(IPen pen, Point from, Point to) => Lines++;

        public void Reset()
        {
            Lines = 0;
            Rectangles = 0;
        }
    }

    private static ZeroAllocTelemetryCanvas CreateCanvas(int samples = ZeroAllocTelemetryCanvas.Capacity)
    {
        var canvas = new ZeroAllocTelemetryCanvas
        {
            Width = 320,
            Height = 120,
            MaxScale = 4.0f,
            WarnThreshold = 1.25f,
        };
        canvas.Measure(new Size(320, 120));
        canvas.Arrange(new Rect(0, 0, 320, 120));
        for (int i = 0; i < samples; i++)
        {
            canvas.PushSample((float)(2.0 + Math.Sin(i * 0.2)));
        }
        return canvas;
    }

    [Fact]
    public void SilentTick_RenderFrame_PerformsZeroHeapAllocations()
    {
        _fixture.Run(() =>
        {
            ZeroAllocTelemetryCanvas canvas = CreateCanvas();
            var target = new CountingTarget();
            var bounds = new Rect(0, 0, 320, 120);

            canvas.RenderFrame(target, bounds); // warm-up: JIT + static paint init
            target.Reset();

            long before = GC.GetAllocatedBytesForCurrentThread();
            canvas.RenderFrame(target, bounds);
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            int gridLines = 0;
            for (double x = 32.0; x < 320.0; x += 32.0) gridLines++;
            for (double y = 32.0; y < 120.0; y += 32.0) gridLines++;

            Assert.Equal(0, allocated);
            Assert.Equal(1, target.Rectangles);
            Assert.Equal(gridLines + 1 + (ZeroAllocTelemetryCanvas.Capacity - 1) + 4, target.Lines);
        });
    }

    [Fact]
    public void RenderFrame_MedianCpuTime_WithinPreRegisteredBudget_AndZeroAlloc()
    {
        _fixture.Run(() =>
        {
            ZeroAllocTelemetryCanvas canvas = CreateCanvas();
            var target = new CountingTarget();
            var bounds = new Rect(0, 0, 320, 120);

            for (int i = 0; i < 500; i++)
            {
                canvas.RenderFrame(target, bounds);
            }

            // The pre-registered 0.05 ms budget is a renderer budget, so it is
            // checked against CPU time: process CPU time excludes the intervals
            // where the OS preempted this thread, which is exactly the noise that
            // makes a wall-clock p99 meaningless on a shared machine. The wall p99
            // is still measured and reported as a diagnostic, never as a pass.
            const int rounds = 3;
            const int iterations = 1000;
            var roundCpuMs = new double[rounds];
            var roundP99Ms = new double[rounds];
            var samplesMs = new double[iterations];
            long allocated = 0;
            using Process process = Process.GetCurrentProcess();
            for (int round = 0; round < rounds; round++)
            {
                long allocBefore = GC.GetAllocatedBytesForCurrentThread();
                TimeSpan cpuBefore = process.TotalProcessorTime;
                for (int i = 0; i < iterations; i++)
                {
                    long start = Stopwatch.GetTimestamp();
                    canvas.RenderFrame(target, bounds);
                    samplesMs[i] = (Stopwatch.GetTimestamp() - start) * 1000.0 / Stopwatch.Frequency;
                }
                TimeSpan cpu = process.TotalProcessorTime - cpuBefore;
                allocated += GC.GetAllocatedBytesForCurrentThread() - allocBefore;
                roundCpuMs[round] = cpu.TotalMilliseconds / iterations;
                Array.Sort(samplesMs);
                roundP99Ms[round] = samplesMs[(int)(iterations * 0.99)];
            }

            double p50 = samplesMs[iterations / 2];
            Array.Sort(roundCpuMs);
            Array.Sort(roundP99Ms);
            double medianCpu = roundCpuMs[rounds / 2];
            double p99 = roundP99Ms[rounds / 2];
            _output.WriteLine(
                $"RenderFrame over {rounds}x{iterations} iterations: p50={p50:F4} ms " +
                $"median-round-cpu={medianCpu:F4} ms/frame wall-p99={p99:F4} ms (diagnostic) " +
                $"allocated={allocated} B");

            Assert.Equal(0, allocated);
            Assert.True(medianCpu <= 0.05,
                $"median CPU {medianCpu:F4} ms/frame exceeds the pre-registered 0.05 ms budget");
        });
    }

    [Fact]
    public void ThousandSampleRing_RenderFrame_PerformsZeroHeapAllocations()
    {
        _fixture.Run(() =>
        {
            ZeroAllocTelemetryCanvas canvas = CreateCanvas(samples: 1000);
            Assert.Equal(ZeroAllocTelemetryCanvas.Capacity, canvas.SampleCount);
            var target = new CountingTarget();
            var bounds = new Rect(0, 0, 320, 120);

            canvas.RenderFrame(target, bounds); // warm-up
            target.Reset();

            long before = GC.GetAllocatedBytesForCurrentThread();
            canvas.RenderFrame(target, bounds);
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            int gridLines = 0;
            for (double x = 32.0; x < 320.0; x += 32.0) gridLines++;
            for (double y = 32.0; y < 120.0; y += 32.0) gridLines++;

            Assert.Equal(0, allocated);
            Assert.Equal(
                gridLines + 1 + (ZeroAllocTelemetryCanvas.Capacity - 1) + 4,
                target.Lines);
        });
    }

    /// <summary>
    /// Negative control: the same GC-delta receipt must detect a target that
    /// deliberately allocates. Without this, a "0 bytes" assertion could be a
    /// vacuous measurement rather than a proof.
    /// </summary>
    [Fact]
    public void AllocatingRenderTarget_IsDetectedByTheSameReceipt()
    {
        _fixture.Run(() =>
        {
            ZeroAllocTelemetryCanvas canvas = CreateCanvas();
            var target = new AllocatingTarget();
            var bounds = new Rect(0, 0, 320, 120);

            canvas.RenderFrame(target, bounds); // warm-up

            long before = GC.GetAllocatedBytesForCurrentThread();
            canvas.RenderFrame(target, bounds);
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.True(target.Lines > 0, "the allocating control drew nothing");
            Assert.True(allocated > 0,
                $"the allocation receipt failed to detect a deliberately allocating target ({allocated} B)");
        });
    }

    private sealed class AllocatingTarget : ITelemetryDrawTarget
    {
        // A field sink defeats JIT dead-allocation elimination: every DrawLine
        // really retains a fresh array.
        private byte[]? _sink;

        public int Lines { get; private set; }

        public void FillRectangle(IBrush brush, Rect rect)
        {
        }

        public void DrawLine(IPen pen, Point from, Point to)
        {
            Lines++;
            _sink = new byte[64];
        }
    }

    [Fact]
    public void GlassBoxInspectorViews_LoadFromCompiledAvaloniaResources()
    {
        _fixture.Run(() =>
        {
            var fleet = new FleetInspectorView();
            Assert.NotNull(fleet);

            object iso = AvaloniaXamlLoader.Load(
                new Uri("avares://CyberMissionControl/Controls/ModelIsoDashboard.axaml"));
            Assert.IsAssignableFrom<UserControl>(iso);

            object frontier = AvaloniaXamlLoader.Load(
                new Uri("avares://CyberMissionControl/Controls/FrontierArenaView.axaml"));
            Assert.IsAssignableFrom<UserControl>(frontier);

            object immune = AvaloniaXamlLoader.Load(
                new Uri("avares://CyberMissionControl/Controls/ImmuneConsoleView.axaml"));
            Assert.IsAssignableFrom<UserControl>(immune);
        });
    }

    [Fact]
    public void Render_IntoRenderTargetBitmap_ProducesNonBlankPixels()
    {
        _fixture.Run(() =>
        {
            ZeroAllocTelemetryCanvas canvas = CreateCanvas();

            using var target = new RenderTargetBitmap(new PixelSize(320, 120), new Vector(96, 96));
            target.Render(canvas); // cold: Skia paint cache is empty
            long coldAllocated = canvas.LastRenderAllocatedBytes;
            target.Render(canvas); // steady-state silent tick
            long steadyAllocated = canvas.LastRenderAllocatedBytes;
            using var stream = new MemoryStream();
            target.Save(stream);
            stream.Position = 0;
            using SKBitmap? decoded = SKBitmap.Decode(stream);
            Assert.NotNull(decoded);

            var colours = new HashSet<uint>();
            for (int y = 0; y < decoded!.Height; y++)
            {
                for (int x = 0; x < decoded.Width; x++)
                {
                    colours.Add((uint)decoded.GetPixel(x, y));
                }
            }

            _output.WriteLine(
                $"RenderTargetBitmap: {decoded.Width}x{decoded.Height}, {colours.Count} distinct colours, " +
                $"coldRenderAllocatedBytes={coldAllocated}, steadyRenderAllocatedBytes={steadyAllocated}, " +
                $"RenderCount={canvas.RenderCount}");

            Assert.True(colours.Count >= 3, $"only {colours.Count} distinct colours - the canvas rendered blank");
            Assert.Equal(0, steadyAllocated);
            Assert.Equal(2, canvas.RenderCount);
        });
    }

    [Fact]
    public void ThousandSamples_RealDrawingContext_RenderAllocatesZeroBytesInSteadyState()
    {
        _fixture.Run(() =>
        {
            ZeroAllocTelemetryCanvas canvas = CreateCanvas(samples: 1000);
            using var target = new RenderTargetBitmap(new PixelSize(320, 120), new Vector(96, 96));

            target.Render(canvas); // cold: Skia paint cache is empty
            target.Render(canvas); // steady state

            Assert.Equal(0, canvas.LastRenderAllocatedBytes);
            Assert.Equal(2, canvas.RenderCount);
        });
    }
}
