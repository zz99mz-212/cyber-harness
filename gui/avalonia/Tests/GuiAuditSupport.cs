// gui/avalonia/Tests/GuiAuditSupport.cs
//
// R81 Plan 10 accessibility / resource probes used by both the audit tests and
// the GuiSloReceiptEmit receipt writer:
//   * WCAG 2.2 AA contrast audit over the cockpit's real theme colours + live
//     visual-tree controls (per-pair PASS/FAIL, unknown colour pairs fail closed
//     as NODATA instead of passing).
//   * Per-process VRAM attribution from /proc/<pid>/fdinfo DRM client memory
//     (drm-memory-vram / drm-client-id); typed NODATA when unavailable.
// No value is fabricated: absent data is always NODATA:<reason>.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Xml.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Media;
using Avalonia.VisualTree;
using CyberMissionControl.VisionQa;
using SkiaSharp;

namespace CyberMissionControl.Tests;

public sealed record ContrastPairResult(
    string Scope,
    string Foreground,
    string Background,
    double Ratio,
    double RequiredRatio,
    string Status)
{
    public bool Passed => Status == "PASS";
    public bool Unknown => Status == "NODATA";
}

public sealed class ContrastAuditResult
{
    public IReadOnlyList<ContrastPairResult> Pairs { get; init; } = Array.Empty<ContrastPairResult>();
    public int PassedCount => Pairs.Count(p => p.Passed);
    public int FailedCount => Pairs.Count(p => p.Status == "FAIL");
    public int UnknownCount => Pairs.Count(p => p.Unknown);

    /// <summary>Fail-closed overall status: FAIL > NODATA (unknown) > PASS.</summary>
    public string OverallStatus =>
        FailedCount > 0
            ? $"FAIL:wcag-aa-contrast-violations:{FailedCount}"
            : UnknownCount > 0
                ? $"NODATA:wcag-aa-unknown-pairs:{UnknownCount}"
                : PassedCount > 0
                    ? $"PASS:wcag-aa-contrast:{PassedCount}-pairs"
                    : "NODATA:no-contrast-pairs-audited";

    public bool Passed => FailedCount == 0 && UnknownCount == 0 && PassedCount > 0;

    public string Summary() =>
        $"pairs={Pairs.Count} pass={PassedCount} fail={FailedCount} unknown={UnknownCount} overall={OverallStatus}";
}

public static class GuiAccessibilityAudit
{
    public const double WcagAaNormalText = 4.5;
    public const double WcagAaLargeText = 3.0;

    private static readonly string[] DesignBackgroundKeys =
    {
        "BgBase", "BgDeep", "Surface1", "Surface2", "SurfaceInset", "SurfaceRaised",
        "Rail", "Inspector",
    };

    private static readonly string[] DesignForegroundKeys =
    {
        "TextPrimary", "TextSecondary", "TextMuted", "AccentPrimary", "AccentSaffron",
        "Success", "Warning", "Danger", "Info", "AccentBlue",
    };

    private static readonly string[] TokenBackgroundKeys = { "bg.canvas", "bg.rail", "bg.card" };

    private static readonly string[] TokenForegroundKeys =
    {
        "text.primary", "text.muted", "accent.live", "accent.nodata", "accent.red", "accent.pulse",
    };

    public static string ToHex(Color c) => $"#{c.A:X2}{c.R:X2}{c.G:X2}{c.B:X2}";

    private static bool TryReadSolidColorBrush(XElement element, out string key, out Color color)
    {
        // x:Key lives in the XAML namespace; unprefixed Key is accepted as fallback.
        key = element.Attribute(XName.Get("Key", "http://schemas.microsoft.com/winfx/2006/xaml"))?.Value
              ?? element.Attribute("Key")?.Value ?? string.Empty;
        color = default;
        if (element.Name.LocalName != "SolidColorBrush" || string.IsNullOrEmpty(key))
        {
            return false;
        }
        string? raw = element.Attribute("Color")?.Value;
        if (string.IsNullOrWhiteSpace(raw) || !Color.TryParse(raw, out color))
        {
            return false;
        }
        return true;
    }

    /// <summary>Loads the real opaque theme brushes from Design/Colors.axaml.</summary>
    public static IReadOnlyDictionary<string, Color> LoadDesignThemeColors(string repoRoot)
    {
        string path = Path.Combine(repoRoot, "gui", "avalonia", "Design", "Colors.axaml");
        if (!File.Exists(path))
        {
            return new Dictionary<string, Color>();
        }
        XDocument doc = XDocument.Load(path);
        var result = new Dictionary<string, Color>(StringComparer.Ordinal);
        foreach (XElement element in doc.Descendants())
        {
            if (!TryReadSolidColorBrush(element, out string key, out Color color))
            {
                continue;
            }
            const string prefix = "Theme.Brush.";
            if (key.StartsWith(prefix, StringComparison.Ordinal))
            {
                // Translucent glass brushes are composited surfaces, not opaque text bases.
                if (color.A == 0xFF)
                {
                    result[key[prefix.Length..]] = color;
                }
            }
        }
        return result;
    }

    /// <summary>Loads the real opaque Window.Resources token brushes from MainWindow.axaml.</summary>
    public static IReadOnlyDictionary<string, Color> LoadWindowTokenColors(string repoRoot)
    {
        string path = Path.Combine(repoRoot, "gui", "avalonia", "Views", "MainWindow.axaml");
        if (!File.Exists(path))
        {
            return new Dictionary<string, Color>();
        }
        XDocument doc = XDocument.Load(path);
        var result = new Dictionary<string, Color>(StringComparer.Ordinal);
        XElement? resources = doc.Descendants()
            .FirstOrDefault(e => e.Name.LocalName == "Window.Resources");
        if (resources == null)
        {
            return result;
        }
        foreach (XElement element in resources.Descendants())
        {
            if (TryReadSolidColorBrush(element, out string key, out Color color) && color.A == 0xFF)
            {
                const string prefix = "Token.";
                result[key.StartsWith(prefix, StringComparison.Ordinal) ? key[prefix.Length..] : key] = color;
            }
        }
        return result;
    }

    /// <summary>
    /// Audits every opaque theme foreground/background pair from the real cockpit
    /// palette. Missing keys are reported as NODATA pairs (fail-closed), never passed.
    /// </summary>
    public static ContrastAuditResult AuditThemeColors(string repoRoot)
    {
        IReadOnlyDictionary<string, Color> design = LoadDesignThemeColors(repoRoot);
        IReadOnlyDictionary<string, Color> tokens = LoadWindowTokenColors(repoRoot);
        var pairs = new List<ContrastPairResult>();

        foreach (string bgKey in DesignBackgroundKeys)
        {
            foreach (string fgKey in DesignForegroundKeys)
            {
                string scope = "design-colors";
                if (!design.TryGetValue(bgKey, out Color bg) || !design.TryGetValue(fgKey, out Color fg))
                {
                    pairs.Add(new ContrastPairResult(scope, fgKey, bgKey, double.NaN,
                        WcagAaNormalText, "NODATA"));
                    continue;
                }
                pairs.Add(Evaluate(scope, fgKey, bgKey, fg, bg, WcagAaNormalText));
            }
        }

        foreach (string bgKey in TokenBackgroundKeys)
        {
            foreach (string fgKey in TokenForegroundKeys)
            {
                string scope = "window-token";
                if (!tokens.TryGetValue(bgKey, out Color bg) || !tokens.TryGetValue(fgKey, out Color fg))
                {
                    pairs.Add(new ContrastPairResult(scope, fgKey, bgKey, double.NaN,
                        WcagAaNormalText, "NODATA"));
                    continue;
                }
                pairs.Add(Evaluate(scope, fgKey, bgKey, fg, bg, WcagAaNormalText));
            }
        }

        return new ContrastAuditResult { Pairs = pairs };
    }

    public static ContrastAuditResult AuditPairs(
        IEnumerable<(string Scope, string Foreground, string Background, Color? Fg, Color? Bg, double Required)> source)
    {
        var pairs = new List<ContrastPairResult>();
        foreach (var item in source)
        {
            if (item.Fg is not { } fg || item.Bg is not { } bg || fg.A != 0xFF || bg.A != 0xFF)
            {
                pairs.Add(new ContrastPairResult(item.Scope, item.Foreground, item.Background,
                    double.NaN, item.Required, "NODATA"));
                continue;
            }
            pairs.Add(Evaluate(item.Scope, item.Foreground, item.Background, fg, bg, item.Required));
        }
        return new ContrastAuditResult { Pairs = pairs };
    }

    private static ContrastPairResult Evaluate(
        string scope, string fgName, string bgName, Color fg, Color bg, double required)
    {
        double ratio = Contrast.WcagRatio(fg, bg);
        string status = ratio + 1e-9 >= required ? "PASS" : "FAIL";
        return new ContrastPairResult(scope, fgName, bgName, ratio, required, status);
    }

    // ---------------------------------------------------------------- live controls

    private static Color? ResolveBrushColor(IBrush? brush)
    {
        if (brush is ISolidColorBrush solid)
        {
            return solid.Color.A == 0xFF ? solid.Color : null;
        }
        return null;
    }

    private static Color? ResolveBackground(Visual visual)
    {
        for (Visual? current = visual; current != null; current = current.GetVisualParent())
        {
            IBrush? brush = current switch
            {
                Border border => border.Background,
                Panel panel => panel.Background,
                TemplatedControl templated => templated.Background,
                _ => null,
            };
            if (brush == null)
            {
                continue;
            }
            // Transparent means "look through" to the parent surface.
            if (brush is ISolidColorBrush s && s.Color.A == 0)
            {
                continue;
            }
            return ResolveBrushColor(brush);
        }
        return null;
    }

    private static string? ControlText(Control control) => control switch
    {
        TextBlock tb when !string.IsNullOrWhiteSpace(tb.Text) => tb.Text,
        Button button when button.Content is string s && !string.IsNullOrWhiteSpace(s) => s,
        TextBox box when !string.IsNullOrWhiteSpace(box.Text) => box.Text,
        TextBox box when !string.IsNullOrWhiteSpace(box.PlaceholderText) => box.PlaceholderText,
        _ => null,
    };

    /// <summary>
    /// Effective foreground of a control: its own foreground, else the nearest
    /// ancestor that paints text (Avalonia inherits Foreground down the tree).
    /// </summary>
    private static Color? ControlForeground(Control control)
    {
        for (Visual? current = control; current != null; current = current.GetVisualParent())
        {
            IBrush? brush = current switch
            {
                TextBlock tb => tb.Foreground,
                TemplatedControl tc => tc.Foreground,
                _ => null,
            };
            if (brush is ISolidColorBrush { Color.A: 0xFF } solid)
            {
                return solid.Color;
            }
        }
        return null;
    }

    /// <summary>
    /// Exact background behind a control, sampled from an already rendered frame:
    /// the dominant pixel colour inside the control's bounds is the surface the text
    /// is painted on (glyph pixels are a sparse minority). Null when the control has
    /// no on-screen area, so the pair stays NODATA instead of guessing.
    /// </summary>
    private static Color? SampleBackground(SKBitmap frame, Visual root, Visual control)
    {
        Point? origin = control.TranslatePoint(new Point(0, 0), root);
        if (origin is null)
        {
            return null;
        }
        int left = Math.Max(0, (int)Math.Floor(origin.Value.X) + 1);
        int top = Math.Max(0, (int)Math.Floor(origin.Value.Y) + 1);
        int right = Math.Min(frame.Width, (int)Math.Ceiling(origin.Value.X + control.Bounds.Width) - 1);
        int bottom = Math.Min(frame.Height, (int)Math.Ceiling(origin.Value.Y + control.Bounds.Height) - 1);
        int width = right - left;
        int height = bottom - top;
        if (width <= 0 || height <= 0)
        {
            return null;
        }
        int step = Math.Max(1, (int)Math.Sqrt(width * (double)height / 20000.0));
        var counts = new Dictionary<uint, int>();
        ReadOnlySpan<byte> pixels = frame.GetPixelSpan();
        int stride = frame.RowBytes;
        for (int y = top; y < bottom; y += step)
        {
            int row = y * stride;
            for (int x = left; x < right; x += step)
            {
                int p = row + (x * 4);
                uint key = (uint)((pixels[p + 2] << 16) | (pixels[p + 1] << 8) | pixels[p]);
                counts[key] = counts.TryGetValue(key, out int seen) ? seen + 1 : 1;
            }
        }
        if (counts.Count == 0)
        {
            return null;
        }
        uint dominant = counts.OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key).First().Key;
        return Color.FromRgb((byte)(dominant >> 16), (byte)(dominant >> 8), (byte)dominant);
    }

    /// <summary>
    /// Audits foreground/background pairs of visible text-bearing controls in a real
    /// visual tree. When a rendered frame is supplied the background is the measured
    /// dominant pixel colour behind each control (exact composite of every translucent
    /// layer); without it the visual-parent chain is used. Pairs whose colour cannot
    /// be resolved are emitted as NODATA and fail the overall audit (fail-closed).
    /// Duplicate (type, fg, bg) triples are aggregated with a count to keep the
    /// receipt bounded.
    /// </summary>
    public static ContrastAuditResult AuditLiveControls(Visual root, SKBitmap? frame = null)
    {
        var grouped = new Dictionary<string, (string Scope, string FgName, string BgName, Color? Fg, Color? Bg, int Count)>(
            StringComparer.Ordinal);
        foreach (Control control in root.GetVisualDescendants().OfType<Control>())
        {
            if (!control.IsEffectivelyVisible || ControlText(control) == null)
            {
                continue;
            }
            string type = control.GetType().Name;
            Color? fg = ControlForeground(control);
            Color? bg = frame != null ? SampleBackground(frame, root, control) : ResolveBackground(control);
            string area = $"{control.Bounds.Width:F0}x{control.Bounds.Height:F0}";
            Point? at = control.TranslatePoint(new Point(0, 0), root);
            string where = at is { } o ? $"@{area}+({o.X:F0},{o.Y:F0})" : $"@{area}+no-origin";
            string fgName = fg is { } f ? ToHex(f) : $"NODATA:unknown-foreground:{type}{where}";
            string bgName = bg is { } b ? ToHex(b) : $"NODATA:unknown-background:{type}{where}";
            string key = $"{type}|{fgName}|{bgName}";
            if (grouped.TryGetValue(key, out var existing))
            {
                grouped[key] = (existing.Scope, existing.FgName, existing.BgName, existing.Fg, existing.Bg,
                    existing.Count + 1);
            }
            else
            {
                grouped[key] = ($"live:{type}", fgName, bgName, fg, bg, 1);
            }
        }

        var source = grouped.Values
            .OrderBy(v => v.Scope, StringComparer.Ordinal)
            .ThenBy(v => v.FgName, StringComparer.Ordinal)
            .ThenBy(v => v.BgName, StringComparer.Ordinal)
            .Select(v => (v.Scope, v.FgName, v.BgName, v.Fg, v.Bg, WcagAaNormalText));
        return AuditPairs(source);
    }

    /// <summary>Parses the live controls audit into a compact JSON-serializable summary.</summary>
    public static string CompactFailingPairs(ContrastAuditResult result, int max)
    {
        return string.Join(";", result.Pairs
            .Where(p => !p.Passed)
            .Take(max)
            .Select(p => $"{p.Scope}:{p.Foreground}_on_{p.Background}=" +
                         (p.Unknown ? "NODATA" : $"{p.Ratio:F2}<{p.RequiredRatio:F1}")));
    }
}

// ---------------------------------------------------------------- VRAM probe

public sealed class VramAttribution
{
    public string GlobalProbePath { get; init; } = "NODATA:no-gpu-vram-sysfs-probe";
    public long? GlobalBeforeBytes { get; init; }
    public long? GlobalAfterBytes { get; init; }
    public long? GlobalDeltaBytes { get; init; }
    public string PerProcessProbe { get; init; } = "NODATA:vram-per-process-unavailable";
    public string PerProcessScope { get; init; } = "proc-fdinfo-drm-memory-vram";
    public string PerProcessStatus { get; init; } = "NODATA:vram-per-process-unavailable";
    public string PerProcessReason { get; init; } = "no-drm-fdinfo-client-memory";
    public int ProcessId { get; init; }
    public int DrmVramFdCount { get; init; }
    public long? ProcessVramBytes { get; init; }
    public long? ProcessVramMiB => ProcessVramBytes.HasValue
        ? (long)Math.Round(ProcessVramBytes.Value / (1024.0 * 1024.0), MidpointRounding.AwayFromZero)
        : null;
    public IReadOnlyList<string> OtherClients { get; init; } = Array.Empty<string>();
}

public static class VramProbe
{
    public static string FindGlobalVramProbePath()
    {
        const string dir = "/sys/class/drm";
        if (!Directory.Exists(dir))
        {
            return string.Empty;
        }
        foreach (string card in Directory.GetDirectories(dir, "card*").OrderBy(p => p, StringComparer.Ordinal))
        {
            string candidate = Path.Combine(card, "device", "mem_info_vram_used");
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }
        return string.Empty;
    }

    public static long? ReadLong(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return null;
        }
        try
        {
            return long.TryParse(File.ReadAllText(path).Trim(), NumberStyles.Integer,
                CultureInfo.InvariantCulture, out long value)
                ? value
                : null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Parse the kernel's DRM fdinfo memory value.  The amdgpu fdinfo ABI uses
    /// a numeric value followed by a binary unit (normally KiB).  Invalid,
    /// negative and non-finite values are typed absence rather than a zero or
    /// a fabricated measurement.
    /// </summary>
    public static long? ParseDrmMemoryBytes(string raw)
    {
        string[] parts = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0 || parts.Length > 2 ||
            !double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out double value))
        {
            return null;
        }
        if (!double.IsFinite(value) || value < 0.0)
        {
            return null;
        }
        string unit = parts.Length > 1 ? parts[1].ToLowerInvariant() : "bytes";
        double multiplier = unit switch
        {
            "b" or "bytes" => 1.0,
            "kib" or "kb" => 1024.0,
            "mib" or "mb" => 1024.0 * 1024.0,
            "gib" or "gb" => 1024.0 * 1024.0 * 1024.0,
            _ => double.NaN,
        };
        double bytes = value * multiplier;
        return double.IsFinite(bytes) && bytes >= 0.0 && bytes <= long.MaxValue
            ? (long)bytes
            : null;
    }

    /// <summary>
    /// Reads DRM client memory for one process from /proc/<pid>/fdinfo/*. Kernels
    /// with per-client DRM accounting expose drm-driver, drm-client-id and
    /// drm-memory-vram; without those keys this returns typed NODATA, never zero.
    /// </summary>
    public static VramAttribution ProbeProcess(int pid, string globalProbePath,
        long? globalBefore, long? globalAfter)
    {
        return ProbeProcessFromFdInfoDirectory(
            pid, $"/proc/{pid}/fdinfo", globalProbePath, globalBefore, globalAfter);
    }

    /// <summary>
    /// Probe a specific fdinfo directory.  The directory overload keeps the
    /// production path bound to /proc while allowing the parser and its
    /// fail-closed behavior to be tested with deterministic kernel fixtures.
    /// </summary>
    public static VramAttribution ProbeProcessFromFdInfoDirectory(
        int pid, string fddir, string globalProbePath, long? globalBefore, long? globalAfter)
    {
        long? delta = globalBefore.HasValue && globalAfter.HasValue
            ? globalAfter.Value - globalBefore.Value
            : null;
        if (!Directory.Exists(fddir))
        {
            return new VramAttribution
            {
                GlobalProbePath = string.IsNullOrEmpty(globalProbePath)
                    ? "NODATA:no-gpu-vram-sysfs-probe" : globalProbePath,
                GlobalBeforeBytes = globalBefore,
                GlobalAfterBytes = globalAfter,
                GlobalDeltaBytes = delta,
                ProcessId = pid,
                PerProcessStatus = "NODATA:vram-per-process-unavailable",
                PerProcessReason = "proc-fdinfo-absent",
            };
        }

        int drmFds = 0;
        int memoryKeys = 0;
        int invalidMemoryKeys = 0;
        int clientIds = 0;
        int missingClientIds = 0;
        long processBytes = 0;
        var countedClients = new HashSet<string>(StringComparer.Ordinal);
        var clients = new List<string>();
        try
        {
            foreach (string file in Directory.EnumerateFiles(fddir).OrderBy(f => f, StringComparer.Ordinal))
            {
                string? driver = null;
                string? clientId = null;
                long? vram = null;
                bool anyDrm = false;
                try
                {
                    foreach (string line in File.ReadLines(file))
                    {
                        int colon = line.IndexOf(':');
                        if (colon <= 0)
                        {
                            continue;
                        }
                        string key = line[..colon].Trim();
                        string val = line[(colon + 1)..].Trim();
                        if (key == "drm-driver")
                        {
                            driver = val;
                            anyDrm = true;
                        }
                        else if (key == "drm-client-id")
                        {
                            clientId = val;
                            anyDrm = true;
                        }
                        else if (key == "drm-memory-vram")
                        {
                            memoryKeys++;
                            vram = ParseDrmMemoryBytes(val);
                            if (!vram.HasValue)
                            {
                                invalidMemoryKeys++;
                            }
                        }
                    }
                }
                catch (IOException)
                {
                    continue;
                }
                catch (UnauthorizedAccessException)
                {
                    continue;
                }
                if (anyDrm)
                {
                    drmFds++;
                    if (clientId != null)
                    {
                        clientIds++;
                    }
                    else
                    {
                        // Mixed client-id exposure cannot be deduplicated
                        // safely: fail closed instead of silently dropping the
                        // unidentified fd from the process total.
                        missingClientIds++;
                    }
                    // A process commonly has several DRM fds for one client;
                    // amdgpu reports the same per-client VRAM on each fd.  Sum
                    // each (driver, client-id) once or the result is inflated
                    // by the number of duplicate handles.
                    string? clientKey = clientId == null
                        ? null
                        : $"{driver ?? "NODATA"}:{clientId}";
                    if (vram.HasValue && clientKey != null && countedClients.Add(clientKey))
                    {
                        processBytes += vram.Value;
                    }
                    string label = $"pid={pid}:fd={Path.GetFileName(file)}:driver={driver ?? "NODATA"}:client={clientId ?? "NODATA"}:vram={(vram.HasValue ? (vram.Value / (1024.0 * 1024.0)).ToString("F2", CultureInfo.InvariantCulture) + "MiB" : "NODATA:field-absent")}";
                    clients.Add(label);
                }
            }
        }
        catch (IOException)
        {
            // fall through to typed status below
        }
        catch (UnauthorizedAccessException)
        {
            // fall through to typed status below
        }

        string probe = "proc-fdinfo-drm-memory-vram";
        if (drmFds == 0)
        {
            return new VramAttribution
            {
                GlobalProbePath = string.IsNullOrEmpty(globalProbePath)
                    ? "NODATA:no-gpu-vram-sysfs-probe" : globalProbePath,
                GlobalBeforeBytes = globalBefore,
                GlobalAfterBytes = globalAfter,
                GlobalDeltaBytes = delta,
                PerProcessProbe = probe,
                PerProcessStatus = "NODATA:vram-per-process-unavailable",
                PerProcessReason = "no-drm-fdinfo-client-fds",
                ProcessId = pid,
                DrmVramFdCount = 0,
                OtherClients = clients,
            };
        }
        if (memoryKeys == 0)
        {
            return new VramAttribution
            {
                GlobalProbePath = string.IsNullOrEmpty(globalProbePath)
                    ? "NODATA:no-gpu-vram-sysfs-probe" : globalProbePath,
                GlobalBeforeBytes = globalBefore,
                GlobalAfterBytes = globalAfter,
                GlobalDeltaBytes = delta,
                PerProcessProbe = probe,
                PerProcessStatus = "NODATA:vram-per-process-field-absent",
                PerProcessReason = "drm-memory-vram-field-not-exposed",
                ProcessId = pid,
                DrmVramFdCount = drmFds,
                OtherClients = clients,
            };
        }
        if (invalidMemoryKeys > 0)
        {
            return new VramAttribution
            {
                GlobalProbePath = string.IsNullOrEmpty(globalProbePath)
                    ? "NODATA:no-gpu-vram-sysfs-probe" : globalProbePath,
                GlobalBeforeBytes = globalBefore,
                GlobalAfterBytes = globalAfter,
                GlobalDeltaBytes = delta,
                PerProcessProbe = probe,
                PerProcessStatus = "NODATA:vram-per-process-field-invalid",
                PerProcessReason = "drm-memory-vram-parse-failed",
                ProcessId = pid,
                DrmVramFdCount = drmFds,
                OtherClients = clients,
            };
        }
        if (clientIds == 0)
        {
            return new VramAttribution
            {
                GlobalProbePath = string.IsNullOrEmpty(globalProbePath)
                    ? "NODATA:no-gpu-vram-sysfs-probe" : globalProbePath,
                GlobalBeforeBytes = globalBefore,
                GlobalAfterBytes = globalAfter,
                GlobalDeltaBytes = delta,
                PerProcessProbe = probe,
                PerProcessStatus = "NODATA:vram-per-process-client-id-absent",
                PerProcessReason = "drm-client-id-field-not-exposed",
                ProcessId = pid,
                DrmVramFdCount = drmFds,
                OtherClients = clients,
            };
        }
        if (missingClientIds > 0)
        {
            return new VramAttribution
            {
                GlobalProbePath = string.IsNullOrEmpty(globalProbePath)
                    ? "NODATA:no-gpu-vram-sysfs-probe" : globalProbePath,
                GlobalBeforeBytes = globalBefore,
                GlobalAfterBytes = globalAfter,
                GlobalDeltaBytes = delta,
                PerProcessProbe = probe,
                PerProcessStatus = "NODATA:vram-per-process-client-id-partial",
                PerProcessReason = "drm-client-id-field-not-exposed-on-all-fds",
                ProcessId = pid,
                DrmVramFdCount = drmFds,
                OtherClients = clients,
            };
        }
        return new VramAttribution
        {
            GlobalProbePath = string.IsNullOrEmpty(globalProbePath)
                ? "NODATA:no-gpu-vram-sysfs-probe" : globalProbePath,
            GlobalBeforeBytes = globalBefore,
            GlobalAfterBytes = globalAfter,
            GlobalDeltaBytes = delta,
            PerProcessProbe = probe,
            PerProcessStatus = "MEASURED:proc-fdinfo-drm-memory-vram",
            PerProcessReason = "measured",
            ProcessId = pid,
            DrmVramFdCount = drmFds,
            ProcessVramBytes = processBytes,
            OtherClients = clients,
        };
    }
}
