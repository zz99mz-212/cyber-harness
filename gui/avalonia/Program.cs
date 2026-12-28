using System;
using System.Collections.Generic;
using System.Threading;
using Avalonia;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using CyberMissionControl.Interop;
using CyberMissionControl.Services;
using CyberMissionControl.ViewModels;
using CyberMissionControl.Views;
using CyberMissionControl.VisionQa;

namespace CyberMissionControl;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // Enforce 0 MB dedicated GPU VRAM usage (strict CPU software rasterization)
        Environment.SetEnvironmentVariable("LIBGL_ALWAYS_SOFTWARE", "1");
        Environment.SetEnvironmentVariable("GALLIUM_DRIVER", "llvmpipe");

        if (args.Length > 0 && string.Equals(args[0], "--selftest-render", StringComparison.OrdinalIgnoreCase))
        {
            return RenderSelfTest.Run();
        }

        if (args.Length > 0 && (string.Equals(args[0], "--vision-qa", StringComparison.OrdinalIgnoreCase)
                               || string.Equals(args[0], "--qa-render", StringComparison.OrdinalIgnoreCase)))
        {
            bool updateGolden = Array.Exists(args, a => string.Equals(a, "--update-golden", StringComparison.OrdinalIgnoreCase));
            return VisionQaRunner.Run(updateGolden);
        }

        if (args.Length > 0 && string.Equals(args[0], "--headless-telemetry", StringComparison.OrdinalIgnoreCase))
        {
            return RunHeadlessTelemetry(args);
        }

        BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        return 0;
    }

    /// <summary>
    /// Headless proof of the refresh path: poll the ring once, apply the snapshot to the
    /// ViewModel and print the exact panel text. No window is created.
    /// </summary>
    private static int RunHeadlessTelemetry(string[] args)
    {
        string? ringPath = null;
        for (int i = 1; i < args.Length; i++)
        {
            if (args[i] == "--ring" && i + 1 < args.Length)
            {
                ringPath = args[++i];
            }
        }

        var viewModel = new MissionControlViewModel();
        viewModel.ProbeNativeAbi();
        using var service = new TelemetryRefreshService(TelemetryRefreshService.ResolveRingPath(ringPath));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        TelemetryPollSnapshot snapshot = service.PollOnceAsync(cts.Token).GetAwaiter().GetResult();
        viewModel.ApplyTelemetrySnapshot(snapshot);

        Console.WriteLine(viewModel.LiveTelemetry.PanelText);
        Console.WriteLine();
        Console.WriteLine("=== 7-PHASE DAG ===");
        Console.WriteLine(viewModel.PhaseDag.SourceChip);
        Console.WriteLine("DAG: " + viewModel.PhaseDag.SyncStatus);
        foreach (PhaseDagNode phase in viewModel.PhaseDag.Phases)
        {
            Console.WriteLine($"  {phase.PhaseId} {phase.Name,-30} {phase.Status,-28} n={phase.Frames} last={phase.LastEvent} [{phase.Source}]");
        }
        Console.WriteLine($"  receipts={viewModel.PhaseDag.Receipts.Count}");
        Console.WriteLine();
        Console.WriteLine("=== CAPABILITY / NODATA DASHBOARD ===");
        Console.WriteLine(viewModel.CapabilityDashboard.SourceChip);
        Console.WriteLine("CAPABILITY: " + viewModel.CapabilityDashboard.Summary);
        foreach (CapabilityRow row in viewModel.CapabilityDashboard.Rows)
        {
            Console.WriteLine($"  {row.Id,-42} {row.StateChip,-12} probe={row.Probe,-5} {row.Detail}");
        }
        long rssMiB = Environment.WorkingSet / (1024 * 1024);
        Console.WriteLine($"RSS: {rssMiB} MiB (managed process working set)");
        return 0;
    }

    public static AppBuilder BuildAvaloniaApp()
    {
        return AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .With(new X11PlatformOptions
            {
                RenderingMode = new List<X11RenderingMode> { X11RenderingMode.Software }
            })
            .With(new Win32PlatformOptions
            {
                RenderingMode = new List<Win32RenderingMode> { Win32RenderingMode.Software }
            })
            .LogToTrace();
    }
}

public sealed class App : Application
{
    public override void OnFrameworkInitializationCompleted()
    {
        ConfigureStyles(this);
        if (ApplicationLifetime is Avalonia.Controls.ApplicationLifetimes.IClassicDesktopStyleApplicationLifetime desktop)
        {
            desktop.MainWindow = new MainWindow();
        }
        base.OnFrameworkInitializationCompleted();
    }

    /// <summary>
    /// Installs the Fluent control theme. Without it every templated control
    /// (TabControl, TabItem, ListBox, Button, ScrollViewer, ...) has no control
    /// template and renders nothing, leaving the cockpit visually blank even
    /// though the ViewModel and bindings are healthy.
    /// Idempotent so the deterministic self-test can assert it.
    /// </summary>
    public static void ConfigureStyles(Application app)
    {
        app.RequestedThemeVariant = ThemeVariant.Dark;
        AddThemeStyles(app.Styles);
    }

    /// <summary>
    /// Adds the Fluent control theme to a style collection. Returns true when the
    /// theme was added, false when it was already present. Kept separate from the
    /// Application so the deterministic self-test can exercise it without a display.
    /// </summary>
    public static bool AddThemeStyles(Styles styles)
    {
        foreach (IStyle style in styles)
        {
            if (style is FluentTheme)
            {
                return false;
            }
        }
        styles.Add(new FluentTheme());
        return true;
    }
}
