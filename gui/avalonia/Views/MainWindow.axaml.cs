using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Data;
using Avalonia.Input;
using Avalonia.LogicalTree;
using Avalonia.Markup.Xaml;
using Avalonia.Media;
using Avalonia.Threading;
using CyberMissionControl.Interop;
using CyberMissionControl.Rendering;
using CyberMissionControl.Services;
using CyberMissionControl.ViewModels;

namespace CyberMissionControl.Views;

public partial class MainWindow : Window
{
    private const int BudgetControlsPerView = 500;
    private const int BudgetBindingsPerView = 200;
    private int _budgetControls = BudgetControlsPerView;
    private int _budgetBindings = BudgetBindingsPerView;
    private static readonly TimeSpan ActiveInterval = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan BackoffInterval = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan MaxBackoffInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan IdleInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan FileRefreshInterval = TimeSpan.FromSeconds(1);

    /// <summary>Drain cadence used only while the ring is at capacity. The producer drops
    /// frames once the ring is full, so consumption takes priority over the poll budget
    /// until pending drops below capacity, regardless of visibility.</summary>
    private static readonly TimeSpan CatchUpInterval = TimeSpan.FromMilliseconds(16);

    /// <summary>Pending frames above this sustained level mean the poll budget cannot
    /// keep up; the timer backs off instead of burning CPU.</summary>
    private const int HighPendingThreshold = 128;

    /// <summary>Applying one poll for longer than this (10% of the 250 ms tick) is
    /// sustained overload: the timer backs off rather than saturating one core.</summary>
    private const double ApplyBudgetMs = 25.0;

    private readonly DispatcherTimer _timer;
    private readonly CancellationTokenSource _cts = new();
    private readonly TelemetryPump _pump;
    private readonly DysonUniverseView? _dysonView;
    private bool _pollInFlight;
    private bool _lastPollHadFrames;
    private int _overloadStreak;
    private int _framesArrivedStreak;
    private int _dysonPublishCountdown;
    private ulong _lastDysonLamport;
    private readonly Stopwatch _applyWatch = new();
    private readonly Stopwatch _fileRefreshWatch = Stopwatch.StartNew();
    private double _applyMsAverage;

    /// <summary>Monotonic stale-paint guard: a slow poll that finishes after a newer one
    /// started must never paint its older snapshot over the newer state.</summary>
    private long _pollVersion;

    /// <summary>Only the newest poll owns the UI; superseding a poll cancels it.</summary>
    private CancellationTokenSource? _activePollCts;

    public MissionControlViewModel ViewModel { get; }

    public MainWindow()
    {
        InitializeComponent();
        KeyDown += OnWindowKeyDown;
        ViewModel = new MissionControlViewModel();
        LoadDesignTokens();
        ViewModel.ProbeNativeAbi();
        ViewModel.RefreshFileBackedPanels();
        if (string.Equals(Environment.GetEnvironmentVariable("CYBER_GUI_WORKSPACE"), "1", StringComparison.Ordinal))
        {
            ViewModel.IsWorkspaceOpen = true;
        }
        DataContext = ViewModel;

        _dysonView = this.FindControl<DysonUniverseView>("DysonView");
        if (_dysonView != null)
        {
            ViewModel.DysonKg.BlastRadiusRequested += cid => _dysonView.SelectSymbol(cid);
            ViewModel.DysonKg.OrbitRequested += yawDelta => _dysonView.Orbit(yawDelta);
            ViewModel.DysonKg.LamportScrubbed += seq => _dysonView.SetLamportSeq(seq);
            _lastDysonLamport = ViewModel.LamportSeq;
            _dysonView.SetLamportSeq(_lastDysonLamport);
        }

        string repoRoot = TelemetryRefreshService.ResolveRepoRoot();
        Func<CancellationToken, Task<string>>? mcpProbe = null;
        bool mcpEnabled = string.Equals(
            Environment.GetEnvironmentVariable("CYBER_GUI_MCP_FALLBACK"),
            "1",
            StringComparison.Ordinal);
        string? mcpExecutable = mcpEnabled ? McpStatusProbe.ResolveExecutable(repoRoot) : null;
        if (mcpExecutable != null)
        {
            mcpProbe = ct => McpStatusProbe.QueryAsync(mcpExecutable, repoRoot, TimeSpan.FromSeconds(2), ct);
        }

        _pump = new TelemetryPump(
            TelemetryRefreshService.ResolveRingPath(),
            snapshot => ViewModel.ApplyTelemetrySnapshot(snapshot),
            mcpProbe);

        // Adaptive refresh loop. CONSUMPTION always runs: 250 ms while frames arrive,
        // 1 s while hidden/minimized (so a late daemon is still picked up and the ring
        // is always drained), 16 ms while the ring is full. RENDERING is gated
        // separately in OnTimerTick on visibility alone - an unfocused window stays live.
        _timer = new DispatcherTimer { Interval = IdleInterval };
        _timer.Tick += OnTimerTick;
        PropertyChanged += OnWindowPropertyChanged;
        Closed += (_, _) => StopRefreshLoop();
        Loaded += (_, _) => AuditPerfBudget();
        UpdateTimerState();
    }

    private void OnWindowKeyDown(object? sender, KeyEventArgs e)
    {
        if ((e.KeyModifiers & (KeyModifiers.Meta | KeyModifiers.Control)) != 0 && e.Key == Key.K)
        {
            ViewModel.TogglePaletteCommand.Execute(null);
            e.Handled = true;
            return;
        }
        if (e.Key == Key.Escape)
        {
            if (ViewModel.IsPaletteOpen)
            {
                ViewModel.TogglePaletteCommand.Execute(null);
                e.Handled = true;
                return;
            }
            if (ViewModel.IsFocusMode)
            {
                ViewModel.ToggleFocusModeCommand.Execute(null);
                e.Handled = true;
                return;
            }
        }
        if (ViewModel.IsFocusMode)
        {
            switch (e.Key)
            {
                case Key.Left: ViewModel.CameraLeftCommand.Execute(null); e.Handled = true; return;
                case Key.Right: ViewModel.CameraRightCommand.Execute(null); e.Handled = true; return;
                case Key.Up: ViewModel.CameraUpCommand.Execute(null); e.Handled = true; return;
                case Key.Down: ViewModel.CameraDownCommand.Execute(null); e.Handled = true; return;
            }
        }
        if (e.Key != Key.F11)
        {
            return;
        }
        WindowState = WindowState == WindowState.FullScreen
            ? WindowState.Normal
            : WindowState.FullScreen;
        e.Handled = true;
    }

    private void OnOmniboxKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter)
        {
            return;
        }
        ViewModel.OmniboxSubmitCommand.Execute(null);
        e.Handled = true;
    }

    private void OnWindowPropertyChanged(object? sender, Avalonia.AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == WindowStateProperty || e.Property == IsVisibleProperty)
        {
            UpdateTimerState();
        }
    }

    private void UpdateTimerState()
    {
        if (_cts.IsCancellationRequested)
        {
            return;
        }
        // Presentation is gated on visibility only: focus must never freeze the cockpit.
        bool renderActive = IsVisible && WindowState != WindowState.Minimized;

        // Never leave the ring full: if the last poll found it at capacity, drain again
        // immediately no matter whether the window is visible or hidden.
        TimeSpan desired;
        if (_pump.RingFull)
        {
            desired = CatchUpInterval;
        }
        else if (!renderActive)
        {
            // Always drain while hidden: low-rate consumption, no rendering.
            desired = IdleInterval;
        }
        // Sustained load = pending/apply overload, or frames arriving on every poll for
        // long enough that the UI cannot usefully redraw faster. Back off, never drop:
        // frames stay in the ring and the per-poll cap bounds the catch-up.
        else if (_overloadStreak >= 8 || _framesArrivedStreak >= 24)
        {
            desired = MaxBackoffInterval;
        }
        else if (_overloadStreak >= 3 || _framesArrivedStreak >= 8)
        {
            desired = BackoffInterval;
        }
        else
        {
            desired = _lastPollHadFrames ? ActiveInterval : IdleInterval;
        }
        if (_timer.Interval != desired)
        {
            _timer.Interval = desired;
        }
        if (!_timer.IsEnabled)
        {
            _timer.Start();
        }
    }

    private async void OnTimerTick(object? sender, EventArgs e)
    {
        if (_pollInFlight || _cts.IsCancellationRequested)
        {
            return;
        }
        _pollInFlight = true;

        var nextCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        CancellationTokenSource? previousCts = Interlocked.Exchange(ref _activePollCts, nextCts);
        previousCts?.Cancel();
        previousCts?.Dispose();
        long myVersion = Interlocked.Increment(ref _pollVersion);
        CancellationToken token = nextCts.Token;

        try
        {
            TelemetryPollSnapshot snapshot = await Task.Run(() => _pump.PollAsync(token), token);
            if (token.IsCancellationRequested)
            {
                return;
            }
            // Stale-paint guard: a superseded poll discards its snapshot instead of
            // painting older state over a newer one.
            if (Interlocked.Read(ref _pollVersion) != myVersion)
            {
                return;
            }

            // CONSUMPTION already happened on the worker (the tail was advanced for the
            // copied frames). RENDERING is gated independently on visibility, never on
            // focus: an unfocused side-by-side window stays live.
            bool render = IsVisible && WindowState != WindowState.Minimized;
            if (render)
            {
                _applyWatch.Restart();
            }
            _pump.Consume(snapshot, render);
            if (render)
            {
                if (ViewModel.LamportSeq != _lastDysonLamport)
                {
                    // The Dyson visual re-renders on every message: send real changes at most
                    // once a second (immediately when the stream goes quiet).
                    if (_dysonPublishCountdown <= 0 || snapshot.Count == 0)
                    {
                        _lastDysonLamport = ViewModel.LamportSeq;
                        _dysonView?.SetLamportSeq(_lastDysonLamport);
                        _dysonPublishCountdown = 4;
                    }
                    else
                    {
                        _dysonPublishCountdown--;
                    }
                }

                // Throttled 1 s file-backed refresh: stamp-gated JSON/JSONL reads plus a
                // read-only SQLite inbox open (Mode=ReadOnly, no -wal/-shm mutation).
                if (_fileRefreshWatch.Elapsed >= FileRefreshInterval)
                {
                    _fileRefreshWatch.Restart();
                    ViewModel.RefreshFileBackedPanels();
                }

                _applyWatch.Stop();
                double applyMs = _applyWatch.Elapsed.TotalMilliseconds;
                ViewModel.RecordMeasuredFrameMs(applyMs);
                _applyMsAverage = _applyMsAverage <= 0 ? applyMs : (_applyMsAverage * 0.8) + (applyMs * 0.2);
            }
            _lastPollHadFrames = snapshot.Count > 0;
            bool overloaded = snapshot.Pending > HighPendingThreshold
                              || (render && _applyMsAverage > ApplyBudgetMs);
            _overloadStreak = overloaded ? _overloadStreak + 1 : 0;
            _framesArrivedStreak = snapshot.Count > 0 ? _framesArrivedStreak + 1 : 0;
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            _pollInFlight = false;
            UpdateTimerState();
        }
    }

    /// <summary>
    /// Loads Assets/tokens.v1.json from the repo and pushes every dark-theme colour
    /// into Window.Resources (DynamicResource consumers update live). The XAML literals
    /// are only design-time fallbacks: when the file is absent the chip says NODATA.
    /// </summary>
    private void LoadDesignTokens()
    {
        try
        {
            string root = TelemetryRefreshService.ResolveRepoRoot();
            if (string.IsNullOrWhiteSpace(root))
            {
                ViewModel.DesignTokenStatus = "TOKENS · NODATA:repo-root-unresolved";
                return;
            }
            string path = Path.Combine(root, "gui", "avalonia", "Assets", "tokens.v1.json");
            if (!File.Exists(path))
            {
                ViewModel.DesignTokenStatus = "TOKENS · NODATA:tokens-file-absent";
                return;
            }
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(path));
            if (!doc.RootElement.TryGetProperty("themes", out JsonElement themes) ||
                !themes.TryGetProperty("dark", out JsonElement dark))
            {
                ViewModel.DesignTokenStatus = "TOKENS · NODATA:dark-theme-absent";
                return;
            }
            int applied = 0;
            foreach (JsonProperty token in dark.EnumerateObject())
            {
                if (token.Value.ValueKind != JsonValueKind.String)
                {
                    continue;
                }
                string? hex = token.Value.GetString();
                if (hex == null || !Color.TryParse(hex, out Color color))
                {
                    continue;
                }
                Resources["Token." + token.Name] = new SolidColorBrush(color);
                applied++;
            }
            if (doc.RootElement.TryGetProperty("perf_budget", out JsonElement budget))
            {
                if (budget.TryGetProperty("max_controls_per_view", out JsonElement maxControls) && maxControls.TryGetInt32(out int controls))
                {
                    _budgetControls = controls;
                }
                if (budget.TryGetProperty("max_bindings_per_view", out JsonElement maxBindings) && maxBindings.TryGetInt32(out int bindings))
                {
                    _budgetBindings = bindings;
                }
            }
            ViewModel.DesignTokenStatus = $"TOKENS · LIVE {applied} from tokens.v1.json";
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            ViewModel.DesignTokenStatus = "TOKENS · ERROR:" + ex.Message;
        }
    }

    /// <summary>
    /// Per-view budget audit against tokens.v1.json (500 controls / 200 bindings). The
    /// AXAML source is the only truthful place to count authored bindings: the runtime
    /// property store also contains theme/template bindings, which are Avalonia's, not
    /// this view's. Each TabItem is a view; the shell is the document minus the tabs.
    /// When the source is not shipped, the control count still comes from the live
    /// logical tree and the binding count is typed NODATA.
    /// </summary>
    private void AuditPerfBudget()
    {
        bool log = Environment.GetEnvironmentVariable("CYBER_GUI_PERF_LOG") == "1";
        string root = TelemetryRefreshService.ResolveRepoRoot();
        string source = string.IsNullOrWhiteSpace(root)
            ? string.Empty
            : Path.Combine(root, "gui", "avalonia", "Views", "MainWindow.axaml");
        if (File.Exists(source))
        {
            try
            {
                XDocument doc = XDocument.Load(source);
                XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
                XElement? tabs = doc.Descendants()
                    .FirstOrDefault(e => (string?)e.Attribute(x + "Name") == "WorkspaceTabs");
                int worstControls = 0;
                int worstBindings = 0;
                string worstView = "shell";
                int tabControls = 0;
                int tabBindings = 0;
                if (tabs != null)
                {
                    foreach (XElement tab in tabs.Elements().Where(e => e.Name.LocalName == "TabItem"))
                    {
                        int controls = tab.DescendantsAndSelf().Count();
                        int bindings = CountSourceBindings(tab);
                        tabControls += controls;
                        tabBindings += bindings;
                        string header = (string?)tab.Attribute("Header") ?? "tab";
                        if (controls > worstControls || bindings > worstBindings)
                        {
                            worstControls = Math.Max(worstControls, controls);
                            worstBindings = Math.Max(worstBindings, bindings);
                            worstView = header;
                        }
                    }
                }
                int totalControls = doc.Root!.DescendantsAndSelf().Count();
                int totalBindings = CountSourceBindings(doc.Root);
                int shellControls = Math.Max(1, totalControls - tabControls);
                int shellBindings = Math.Max(0, totalBindings - tabBindings);
                if (shellControls > worstControls || shellBindings > worstBindings)
                {
                    worstControls = Math.Max(worstControls, shellControls);
                    worstBindings = Math.Max(worstBindings, shellBindings);
                    worstView = "shell";
                }
                ViewModel.ReportPerfBudget(worstControls, worstBindings, _budgetControls, _budgetBindings);
                if (log)
                {
                    Console.Error.WriteLine(
                        $"[perf] worst view '{worstView}' {ViewModel.PerfBudgetText} | " +
                        $"shell={shellControls}c/{shellBindings}b tabs={tabControls}c/{tabBindings}b " +
                        $"total={totalControls}c/{totalBindings}b | {ViewModel.DesignTokenStatus}");
                }
                return;
            }
            catch (Exception ex) when (ex is IOException or System.Xml.XmlException or UnauthorizedAccessException)
            {
                if (log)
                {
                    Console.Error.WriteLine("[perf] source audit failed: " + ex.Message);
                }
            }
        }

        // Source not available: controls are still countable from the live tree; the
        // authored-binding count is not, so it is NODATA rather than a guess.
        ViewModel.ReportPerfBudget(CountControls(this), -1, _budgetControls, _budgetBindings);
        if (log)
        {
            Console.Error.WriteLine("[perf] " + ViewModel.PerfBudgetText);
        }
    }

    private static int CountSourceBindings(XElement root)
    {
        int count = 0;
        foreach (XElement element in root.DescendantsAndSelf())
        {
            foreach (XAttribute attribute in element.Attributes())
            {
                if (attribute.Value.Contains("{Binding", StringComparison.Ordinal) ||
                    attribute.Value.Contains("{CompiledBinding", StringComparison.Ordinal))
                {
                    count++;
                }
            }
        }
        return count;
    }

    private static int CountControls(ILogical root)
    {
        // Template-instantiated controls are Avalonia's, not this view's authored tree.
        int count = root is Control control && control.TemplatedParent != null ? 0 : 1;
        foreach (ILogical child in root.GetLogicalChildren())
        {
            count += CountControls(child);
        }
        return count;
    }

    private void StopRefreshLoop()
    {
        _timer.Stop();
        _cts.Cancel();
        Interlocked.Exchange(ref _activePollCts, null)?.Cancel();
        _pump.Dispose();
    }

    private void InitializeComponent()
    {
        AvaloniaXamlLoader.Load(this);
    }
}
