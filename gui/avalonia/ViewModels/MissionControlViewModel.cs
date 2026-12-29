using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using System.Windows.Input;
using CyberMissionControl.Controls;
using CyberMissionControl.Interop;
using CyberMissionControl.Services;

namespace CyberMissionControl.ViewModels;

public sealed class MissionPanelDescriptor
{
    public int Index { get; init; }
    public string Title { get; init; } = string.Empty;
    public string Status { get; init; } = "READY";
}

public sealed class MissionControlViewModel : INotifyPropertyChanged
{
    private string _abiBanner = "ABI: UNPROBED";
    private AbiNegotiationState _abiState = AbiNegotiationState.Unprobed;
    private string _abiStatusToken = "NODATA:abi-unprobed";
    private bool _isNativeAbiUsable;
    private string _daemonMode = Nodata.DaemonUnreachable;
    private ulong _lamportSeq;
    private int _wipLimit = 1;
    private double _plasmaQ;
    private string _sideChatReply = "NODATA:conversation-store-not-connected";
    private int _selectedTabIndex;
    private bool _isWorkspaceOpen;
    private string _vramInvariantBanner = "GUI VRAM: NODATA:vram-probe-absent (CPU SOFTWARE SKIA)";
    private readonly string _repoRoot = TelemetryRefreshService.ResolveRepoRoot();

    // Measured frame latency (never a literal 60.0).
    private double _measuredFrameMs;
    private int _frameSamples;
    private string _perfBudgetText = "PERF BUDGET: NODATA:not-audited";
    private string _designTokenStatus = "TOKENS · NODATA:not-loaded";

    // Cosmic cockpit shell state.
    private bool _leftRailCollapsed;
    private bool _rightRailCollapsed;
    private bool _isFocusMode;
    private bool _isPaletteOpen;
    private bool _isTranscriptOpen = true;
    private bool _isMoreOpen;
    private string _omniboxText = string.Empty;
    private string _omniboxPreview = "OMNIBOX · NODATA:no-input";
    private PaletteCommand? _selectedPaletteCommand;

    // Live 12-D covariance window (real ring frames only).
    private const int RotorWindow = 96;
    private readonly double[,] _featureWindow = new double[RotorWindow, 12];
    private int _featureCount;
    private int _featureNext;
    private double[]? _rotorCovariance;
    private string _rotorParticipationText = "PR: NODATA:no-covariance-window";

    public event PropertyChangedEventHandler? PropertyChanged;

    public MissionControlViewModel()
    {
        Fleet = new FleetCockpitViewModel(SubmitSignedControlCommand);
        PhaseDag = new PhaseDagEditorViewModel(SubmitSignedControlCommand);
        AllSeeingEye = new AllSeeingEyeTostViewModel(SubmitSignedControlCommand);
        TaskQueue = new TaskQueueReplayViewModel(
            SubmitSignedControlCommand,
            wip => WipLimit = wip,
            q => PlasmaQ = q);
        SideChat = new OperatorSideChatViewModel(ResolveDeterministicIntent);
        MissionSsot = new MissionSsotEditorViewModel(SubmitSignedControlCommand);
        DysonKg = new DysonKgInspectorViewModel(SubmitSignedControlCommand, QueryNativeBlastRadius);
        CognitiveBrain = new CognitiveBrainViewModel(SubmitSignedControlCommand);
        Fortress = new AntiSabotageFortressViewModel(SubmitSignedControlCommand);
        Onboarding = new OnboardingSpinoutViewModel(SubmitSignedControlCommand);
        LiveTelemetry = new LiveTelemetryViewModel();
        CapabilityDashboard = new CapabilityDashboardViewModel();
        MagExplorer = new MagExplorerViewModel();
        ReceiptReplay = new ReceiptReplayViewModel();
        ChatController = new ChatControllerViewModel(ResolveIntentQueuePath());
        SnapshotPanels = new SnapshotPanelsViewModel();
        SelfEvolution = new SelfEvolutionViewModel();
        OperatorInbox = new OperatorInboxViewModel();
        Chat = new ChatSurfaceViewModel(_repoRoot, query => SideChat.RunDeterministic(query));

        ActiveLanes = new ObservableCollection<LaneNodeItem>();
        for (int i = 0; i < 7; i++)
        {
            double angle = (i * 2.0 * Math.PI / 7.0) - (Math.PI * 0.5);
            ActiveLanes.Add(new LaneNodeItem
            {
                PhaseId = $"P{i}",
                Label = PhaseCatalog.Seven[i].Name,
                X = 50.0 + (Math.Cos(angle) * 38.0),
                Y = 50.0 + (Math.Sin(angle) * 38.0)
            });
        }

        PaletteCommands = new ObservableCollection<PaletteCommand>
        {
            new() { Command = "/status", Label = "Fleet & ABI", Description = "ABI version, daemon mode, active slots" },
            new() { Command = "/vram", Label = "VRAM & thermal", Description = "GUI VRAM invariant + LLM headroom" },
            new() { Command = "/dag", Label = "7-phase DAG", Description = "P0..P6 workflow state" },
            new() { Command = "/tost", Label = "TOST bars", Description = "Frontier gates and receipts" },
            new() { Command = "/wip", Label = "WIP & plasma q", Description = "Little's Law rope and confinement q" },
            new() { Command = "/blast", Label = "Blast radius", Description = "Latest AVX2 counterfactual impact" },
            new() { Command = "/proofs", Label = "Proof families", Description = "Non-LLM proof tree status" },
            new() { Command = "/honeypots", Label = "Honeypots", Description = "Anti-sabotage fortress telemetry" },
            new() { Command = "/quarantine", Label = "Quarantine", Description = "Quarantined diffs and undo status" },
            new() { Command = "/replay", Label = "Lamport replay", Description = "Latest deterministic replay digest" },
            new() { Command = "/spinout", Label = "Spinout", Description = "Cut-wire and commercial export gate" },
            new() { Command = "@symbol", Label = "Symbol focus", Description = "MAG k-hop focus by symbol name" },
            new() { Command = "receipt:<sha>", Label = "Receipt focus", Description = "U22 HMAC verification status for a receipt" },
            new() { Command = "path: A -> B", Label = "Path query", Description = "Workspace index path between two files" }
        };
        MoreActions = new ObservableCollection<PaletteCommand>
        {
            new() { Command = "/levi", Label = "Rebalance LEVI", Description = "Request the 90/10 split rebalance" },
            new() { Command = "/quarantine", Label = "Quarantine undo", Description = "Open the quarantine undo console" },
            new() { Command = "receipt:<sha>", Label = "Verify receipt", Description = "U22 HMAC status for one receipt" },
            new() { Command = "/replay", Label = "Lamport replay", Description = "Open the replay console" }
        };
        SelectedPaletteCommand = null;

        OpenWorkspaceCommand = new RelayCommand(() => OpenPanel(0));
        CloseWorkspaceCommand = new RelayCommand(() => IsWorkspaceOpen = false);
        OpenPanelCommand = new RelayCommand(OpenPanel);

        ToggleLeftRailCommand = new RelayCommand(ToggleLeftRail);
        ToggleRightRailCommand = new RelayCommand(ToggleRightRail);
        ToggleFocusModeCommand = new RelayCommand(ToggleFocusMode);
        TogglePaletteCommand = new RelayCommand(TogglePalette);
        ToggleTranscriptCommand = new RelayCommand(() => IsTranscriptOpen = !IsTranscriptOpen);
        ToggleMoreCommand = new RelayCommand(() => IsMoreOpen = !IsMoreOpen);
        RunPaletteCommand = new RelayCommand(RunPalette);
        OmniboxSubmitCommand = new RelayCommand(ExecuteOmnibox);
        CameraLeftCommand = new RelayCommand(() => DysonKg.OrbitLeftCommand.Execute(null));
        CameraRightCommand = new RelayCommand(() => DysonKg.OrbitRightCommand.Execute(null));
        CameraUpCommand = new RelayCommand(() => DysonKg.StepLamportForwardCommand.Execute(null));
        CameraDownCommand = new RelayCommand(() => DysonKg.StepLamportBackCommand.Execute(null));

        DysonKg.LamportScrubbed += seq => LamportSeq = seq;
    }

    public FleetCockpitViewModel Fleet { get; }
    public PhaseDagEditorViewModel PhaseDag { get; }
    public AllSeeingEyeTostViewModel AllSeeingEye { get; }
    public TaskQueueReplayViewModel TaskQueue { get; }
    public OperatorSideChatViewModel SideChat { get; }
    public MissionSsotEditorViewModel MissionSsot { get; }
    public DysonKgInspectorViewModel DysonKg { get; }
    public CognitiveBrainViewModel CognitiveBrain { get; }
    public AntiSabotageFortressViewModel Fortress { get; }
    public OnboardingSpinoutViewModel Onboarding { get; }
    public LiveTelemetryViewModel LiveTelemetry { get; }
    public CapabilityDashboardViewModel CapabilityDashboard { get; }
    public MagExplorerViewModel MagExplorer { get; }
    public ReceiptReplayViewModel ReceiptReplay { get; }
    public ChatControllerViewModel ChatController { get; }
    public SnapshotPanelsViewModel SnapshotPanels { get; }
    public SelfEvolutionViewModel SelfEvolution { get; }
    public OperatorInboxViewModel OperatorInbox { get; }
    public ChatSurfaceViewModel Chat { get; }
    public ObservableCollection<LaneNodeItem> ActiveLanes { get; }
    public ObservableCollection<PaletteCommand> PaletteCommands { get; }
    public ObservableCollection<PaletteCommand> MoreActions { get; }

    public ICommand OpenWorkspaceCommand { get; }
    public ICommand CloseWorkspaceCommand { get; }
    public ICommand OpenPanelCommand { get; }
    public ICommand ToggleLeftRailCommand { get; }
    public ICommand ToggleRightRailCommand { get; }
    public ICommand ToggleFocusModeCommand { get; }
    public ICommand TogglePaletteCommand { get; }
    public ICommand ToggleTranscriptCommand { get; }
    public ICommand ToggleMoreCommand { get; }
    public ICommand RunPaletteCommand { get; }
    public ICommand OmniboxSubmitCommand { get; }
    public ICommand CameraLeftCommand { get; }
    public ICommand CameraRightCommand { get; }
    public ICommand CameraUpCommand { get; }
    public ICommand CameraDownCommand { get; }

    public bool IsWorkspaceOpen
    {
        get => _isWorkspaceOpen;
        set
        {
            if (_isWorkspaceOpen == value)
            {
                return;
            }
            _isWorkspaceOpen = value;
            OnPropertyChanged();
        }
    }

    private void OpenPanel(object? parameter)
    {
        if (parameter is string text && int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int index))
        {
            SelectedTabIndex = index;
        }
        IsWorkspaceOpen = true;
    }

    public string RenderFpsText => _frameSamples == 0
        ? "FPS: NODATA:no-frames-measured"
        : $"FPS: {1000.0 / _measuredFrameMs:F1} (measured {_measuredFrameMs:F2} ms, n={_frameSamples})";

    public string PerfBudgetText
    {
        get => _perfBudgetText;
        private set => SetMissionProperty(ref _perfBudgetText, value);
    }

    public string DesignTokenStatus
    {
        get => _designTokenStatus;
        set => SetMissionProperty(ref _designTokenStatus, value);
    }

    public bool LeftRailCollapsed
    {
        get => _leftRailCollapsed;
        private set
        {
            if (SetMissionProperty(ref _leftRailCollapsed, value))
            {
                OnPropertyChanged(nameof(ShowLeftRail));
            }
        }
    }

    public bool RightRailCollapsed
    {
        get => _rightRailCollapsed;
        private set
        {
            if (SetMissionProperty(ref _rightRailCollapsed, value))
            {
                OnPropertyChanged(nameof(ShowRightRail));
            }
        }
    }

    public bool IsFocusMode
    {
        get => _isFocusMode;
        private set
        {
            if (SetMissionProperty(ref _isFocusMode, value))
            {
                OnPropertyChanged(nameof(ShowLeftRail));
                OnPropertyChanged(nameof(ShowRightRail));
                OnPropertyChanged(nameof(FocusModeLabel));
            }
        }
    }

    public bool IsPaletteOpen
    {
        get => _isPaletteOpen;
        private set => SetMissionProperty(ref _isPaletteOpen, value);
    }

    public bool IsTranscriptOpen
    {
        get => _isTranscriptOpen;
        private set => SetMissionProperty(ref _isTranscriptOpen, value);
    }

    public bool IsMoreOpen
    {
        get => _isMoreOpen;
        private set => SetMissionProperty(ref _isMoreOpen, value);
    }

    public bool ShowLeftRail => !_leftRailCollapsed && !_isFocusMode;
    public bool ShowRightRail => !_rightRailCollapsed && !_isFocusMode;
    public string FocusModeLabel => _isFocusMode ? "EXIT FOCUS" : "FOCUS MODE";
    public string MoreActionsLabel => $"⋮ More ({MoreActions.Count})";

    public string OmniboxText
    {
        get => _omniboxText;
        set
        {
            if (SetMissionProperty(ref _omniboxText, value))
            {
                RefreshOmniboxPreview();
            }
        }
    }

    public string OmniboxPreview
    {
        get => _omniboxPreview;
        private set => SetMissionProperty(ref _omniboxPreview, value);
    }

    public PaletteCommand? SelectedPaletteCommand
    {
        get => _selectedPaletteCommand;
        set
        {
            if (SetMissionProperty(ref _selectedPaletteCommand, value) && value != null)
            {
                OmniboxText = value.Command;
            }
        }
    }

    public double[]? RotorCovariance
    {
        get => _rotorCovariance;
        private set => SetMissionProperty(ref _rotorCovariance, value);
    }

    public string RotorParticipationText
    {
        get => _rotorParticipationText;
        private set => SetMissionProperty(ref _rotorParticipationText, value);
    }

    /// <summary>Records one measured UI frame duration. No literal frame rate is ever
    /// displayed: before the first measurement the FPS chip is NODATA.</summary>
    public void RecordMeasuredFrameMs(double milliseconds)
    {
        if (double.IsNaN(milliseconds) || milliseconds <= 0.0)
        {
            return;
        }
        _measuredFrameMs = _frameSamples == 0 ? milliseconds : (_measuredFrameMs * 0.8) + (milliseconds * 0.2);
        _frameSamples++;
        OnPropertyChanged(nameof(RenderFpsText));
        DysonKg.RenderFpsText = RenderFpsText;
    }

    /// <summary>Receipt from the compiled-binding / control budget audit. Passive counts
    /// are honest: an over-budget view is ERROR, an un-instrumented count is NODATA.</summary>
    public void ReportPerfBudget(int controls, int bindings, int budgetControls, int budgetBindings)
    {
        if (bindings < 0)
        {
            PerfBudgetText = controls <= budgetControls
                ? $"PERF BUDGET: NODATA:bindings-not-instrumented ({controls}/{budgetControls} controls)"
                : $"PERF BUDGET: ERROR:over-controls {controls}/{budgetControls} (bindings NODATA)";
            return;
        }
        bool over = controls > budgetControls || bindings > budgetBindings;
        PerfBudgetText = over
            ? $"PERF BUDGET: ERROR:over {controls}/{budgetControls} controls, {bindings}/{budgetBindings} bindings"
            : $"PERF BUDGET: LIVE {controls}/{budgetControls} controls, {bindings}/{budgetBindings} bindings";
    }

    private void ToggleLeftRail() => LeftRailCollapsed = !LeftRailCollapsed;
    private void ToggleRightRail() => RightRailCollapsed = !RightRailCollapsed;

    private void ToggleFocusMode()
    {
        IsFocusMode = !IsFocusMode;
        if (IsFocusMode)
        {
            IsWorkspaceOpen = false;
            IsPaletteOpen = false;
        }
    }

    private void TogglePalette() => IsPaletteOpen = !IsPaletteOpen;

    private void RunPalette()
    {
        if (SelectedPaletteCommand == null)
        {
            return;
        }
        OmniboxText = SelectedPaletteCommand.Command;
        ExecuteOmnibox();
    }

    private void RefreshOmniboxPreview()
    {
        string text = _omniboxText.Trim();
        if (text.Length == 0)
        {
            OmniboxPreview = "OMNIBOX · NODATA:no-input";
        }
        else if (text.StartsWith('/'))
        {
            OmniboxPreview = $"INTENT · {text} → deterministic cockpit intent (0 LLM tokens)";
        }
        else if (text.StartsWith('@'))
        {
            OmniboxPreview = $"SYMBOL · {text[1..]} → MAG focus (bounded k-hop)";
        }
        else if (text.StartsWith("receipt:", StringComparison.OrdinalIgnoreCase))
        {
            OmniboxPreview = $"RECEIPT · {text} → U22 HMAC status (fail-closed)";
        }
        else if (text.StartsWith("path:", StringComparison.OrdinalIgnoreCase))
        {
            OmniboxPreview = $"PATH · {text} → workspace index query";
        }
        else
        {
            OmniboxPreview = $"FREE TEXT · {text} → cyber chat CLI (not simulated)";
        }
    }

    private void ExecuteOmnibox()
    {
        string text = _omniboxText.Trim();
        if (text.Length == 0)
        {
            return;
        }
        if (text.StartsWith('@'))
        {
            string needle = text[1..].Trim();
            MagExplorer.SelectedRow = MagExplorer.OutlineRows.FirstOrDefault(row =>
                row.Name.Contains(needle, StringComparison.OrdinalIgnoreCase) ||
                row.NodeId.Contains(needle, StringComparison.OrdinalIgnoreCase));
        }
        else if (text.StartsWith("receipt:", StringComparison.OrdinalIgnoreCase))
        {
            ReceiptReplay.HighlightReceipt(text);
        }
        else if (text.StartsWith("path:", StringComparison.OrdinalIgnoreCase))
        {
            OmniboxPreview = $"PATH · NODATA:workspace-index-not-attached ({text})";
            return;
        }
        else
        {
            Chat.Input = text;
            if (Chat.SendCommand.CanExecute(null))
            {
                Chat.SendCommand.Execute(null);
            }
        }
        OmniboxText = string.Empty;
    }

    private bool SetMissionProperty<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }
        field = value;
        OnPropertyChanged(name);
        return true;
    }

    public ObservableCollection<MissionPanelDescriptor> Panels { get; } = new ObservableCollection<MissionPanelDescriptor>
    {
        new MissionPanelDescriptor { Index = 0,  Title = "0. Live Telemetry (SPSC Ring)" },
        new MissionPanelDescriptor { Index = 1,  Title = "1. Fleet, VRAM/Thermal & LEVI 90/10 Cockpit" },
        new MissionPanelDescriptor { Index = 2,  Title = "2. Visual 7-Phase DAG & Custom Workflow Editor" },
        new MissionPanelDescriptor { Index = 3,  Title = "3. Dynamic All-Seeing Eye Matrix & TOST Frontier Bars" },
        new MissionPanelDescriptor { Index = 4,  Title = "4. Task Queue, WIP Rope & Lamport Replay Console" },
        new MissionPanelDescriptor { Index = 5,  Title = "5. Grounded Operator Side-Chat & Live Flight Log" },
        new MissionPanelDescriptor { Index = 6,  Title = "6. Mission, Objectives & Reward Weights SSOT Editor" },
        new MissionPanelDescriptor { Index = 7,  Title = "7. 3D/4D Dyson KG Universe & Blast-Radius Inspector" },
        new MissionPanelDescriptor { Index = 8,  Title = "8. Non-LLM Cognitive Brain (GNN / Proofs / MAP-Elites)" },
        new MissionPanelDescriptor { Index = 9,  Title = "9. Anti-Sabotage Fortress, Mull Mutation & Quarantine" },
        new MissionPanelDescriptor { Index = 10, Title = "10. First-Run Project Onboarding & Private Spinout Wizard" },
        new MissionPanelDescriptor { Index = 11, Title = "11. Macro Architecture Graph (MAG) Explorer" },
        new MissionPanelDescriptor { Index = 12, Title = "12. Receipt Chain / Replay Viewer" },
        new MissionPanelDescriptor { Index = 13, Title = "13. Chat-as-Controller (ConductorIntent Composer)" },
        new MissionPanelDescriptor { Index = 14, Title = "14. KG Bridge (snapshot)" },
        new MissionPanelDescriptor { Index = 15, Title = "15. Snapshot Panels (seal/discovery/goals/plans/synthesis/tunables/providers)" },
        new MissionPanelDescriptor { Index = 16, Title = "16. Self-Evolution (live campaigns: cyber-harness / cyber-llama)" }
    };

    public string AbiBanner
    {
        get => _abiBanner;
        private set
        {
            if (string.Equals(_abiBanner, value, StringComparison.Ordinal)) return;
            _abiBanner = value;
            OnPropertyChanged();
        }
    }

    public AbiNegotiationState AbiState
    {
        get => _abiState;
        private set => SetMissionProperty(ref _abiState, value);
    }

    public string AbiStatusToken
    {
        get => _abiStatusToken;
        private set
        {
            if (string.Equals(_abiStatusToken, value, StringComparison.Ordinal)) return;
            _abiStatusToken = value;
            OnPropertyChanged();
        }
    }

    /// <summary>False until cyber_negotiate_abi() returns a validated CYBER_ABI_OK.</summary>
    public bool IsNativeAbiUsable
    {
        get => _isNativeAbiUsable;
        private set => SetMissionProperty(ref _isNativeAbiUsable, value);
    }

    public string DaemonMode
    {
        get => _daemonMode;
        private set
        {
            if (string.Equals(_daemonMode, value, StringComparison.Ordinal)) return;
            _daemonMode = value;
            OnPropertyChanged();
        }
    }

    public string VramInvariantBanner
    {
        get => _vramInvariantBanner;
        private set
        {
            if (string.Equals(_vramInvariantBanner, value, StringComparison.Ordinal)) return;
            _vramInvariantBanner = value;
            OnPropertyChanged();
        }
    }

    public ulong LamportSeq
    {
        get => _lamportSeq;
        set { _lamportSeq = value; OnPropertyChanged(); OnPropertyChanged(nameof(LamportText)); }
    }

    public string LamportText => LamportSeq == 0 ? "Lamport: NODATA:no-frames-yet" : $"Lamport: {LamportSeq}";

    public int WipLimit
    {
        get => _wipLimit;
        set { _wipLimit = Math.Clamp(value, 1, 32); OnPropertyChanged(); OnPropertyChanged(nameof(WipText)); }
    }

    public string WipText => $"WIP Rope: {_wipLimit} (operator-set)";

    public double PlasmaQ
    {
        get => _plasmaQ;
        set { _plasmaQ = value; OnPropertyChanged(); OnPropertyChanged(nameof(PlasmaText)); }
    }

    public string PlasmaText => $"Plasma q: {_plasmaQ:F2} (operator-set)";

    public string SideChatReply
    {
        get => _sideChatReply;
        set { _sideChatReply = value; OnPropertyChanged(); }
    }

    public int SelectedTabIndex
    {
        get => _selectedTabIndex;
        set { _selectedTabIndex = Math.Clamp(value, 0, Panels.Count - 1); OnPropertyChanged(); }
    }

    public void ProbeNativeAbi()
    {
        AbiProbeResult result = AbiNegotiation.Probe();
        AbiState = result.State;
        AbiStatusToken = result.Token;
        IsNativeAbiUsable = result.IsUsable;
        AbiBanner = result.Banner;
        // Liveness comes only from observed telemetry, never from a successful dlopen.
        DaemonMode = LiveTelemetry.DaemonStatus;
        // No VRAM probe exists yet: 0 is absence, not a measured zero.
        VramInvariantBanner = Fleet.GuiVramMiB > 0
            ? $"GUI VRAM: {Fleet.GuiVramMiB} MB (CPU SOFTWARE SKIA)"
            : "GUI VRAM: NODATA:vram-probe-absent (CPU SOFTWARE SKIA)";
    }

    /// <summary>Applies one background poll on the UI thread and syncs shared cockpit state.</summary>
    public void ApplyTelemetrySnapshot(TelemetryPollSnapshot snapshot)
    {
        LiveTelemetry.Apply(snapshot);
        PhaseDag.Apply(snapshot);
        CapabilityDashboard.Refresh(_repoRoot);
        DaemonMode = LiveTelemetry.DaemonStatus;
        if (LiveTelemetry.LatestLamportSeq > LamportSeq)
        {
            LamportSeq = LiveTelemetry.LatestLamportSeq;
            if (LamportSeq > DysonKg.LamportMaxSeq)
            {
                DysonKg.LamportMaxSeq = LamportSeq;
            }
        }

        // Active lane diamonds: activity is only ever an observed frame count.
        for (int i = 0; i < ActiveLanes.Count && i < PhaseDag.Phases.Count; i++)
        {
            PhaseDagNode phase = PhaseDag.Phases[i];
            ActiveLanes[i].Frames = phase.Frames;
            ActiveLanes[i].IsActive = phase.Frames > 0;
        }

        // 2 Hz operator-inbox pulse is driven by OperatorInboxViewModel's own
        // presentation timer (it runs only while a question is pending).

        // 12-D rotor covariance from the real frame window (never synthetic).
        if (snapshot.Count > 0)
        {
            IngestRotorFrames(snapshot.Frames.AsSpan(0, snapshot.Count));
            RecomputeRotorCovariance();
        }
    }

    private void IngestRotorFrames(ReadOnlySpan<CyberTelemetryFrame> frames)
    {
        for (int i = 0; i < frames.Length; i++)
        {
            CyberTelemetryFrame f = frames[i];
            int slot = _featureNext % RotorWindow;
            _featureWindow[slot, 0] = f.LamportSeq;
            _featureWindow[slot, 1] = f.TsNs;
            _featureWindow[slot, 2] = f.EventKind;
            _featureWindow[slot, 3] = f.SourceCid;
            _featureWindow[slot, 4] = f.TargetCid;
            _featureWindow[slot, 5] = f.Flags;
            _featureWindow[slot, 6] = f.MetricQ16 / 65536.0;
            _featureWindow[slot, 7] = f.PayloadLen;
            _featureWindow[slot, 8] = f.Crc32c;
            _featureWindow[slot, 9] = f.PayloadOffset;
            _featureWindow[slot, 10] = System.Numerics.BitOperations.PopCount(f.Flags);
            _featureWindow[slot, 11] = f.EventKind == 0 ? 0.0 : (f.MetricQ16 / 65536.0) / f.EventKind;
            _featureNext++;
            if (_featureCount < RotorWindow)
            {
                _featureCount++;
            }
        }
    }

    private void RecomputeRotorCovariance()
    {
        int n = _featureCount;
        if (n < 12)
        {
            RotorCovariance = null;
            RotorParticipationText = $"PR: NODATA:insufficient-window (n={n}/12)";
            return;
        }

        Span<double> mean = stackalloc double[12];
        foreach (int slot in FilledRotorSlots())
        {
            for (int j = 0; j < 12; j++)
            {
                mean[j] += _featureWindow[slot, j];
            }
        }
        for (int j = 0; j < 12; j++)
        {
            mean[j] /= n;
        }

        var cov = new double[144];
        foreach (int slot in FilledRotorSlots())
        {
            for (int a = 0; a < 12; a++)
            {
                double da = _featureWindow[slot, a] - mean[a];
                for (int b = a; b < 12; b++)
                {
                    double value = da * (_featureWindow[slot, b] - mean[b]);
                    cov[a * 12 + b] += value;
                    if (a != b)
                    {
                        cov[b * 12 + a] += value;
                    }
                }
            }
        }
        double denom = Math.Max(1, n - 1);
        for (int k = 0; k < 144; k++)
        {
            cov[k] /= denom;
        }
        RotorCovariance = cov;
        double pr = Rotor12DView.ComputeParticipationRatio12(cov);
        RotorParticipationText = double.IsNaN(pr)
            ? "PR: NODATA:jacobi-failed"
            : $"PR {pr:F2}/12 (n={n}, live window)";
    }

    private IEnumerable<int> FilledRotorSlots()
    {
        for (int i = 0; i < _featureCount; i++)
        {
            yield return i;
        }
    }

    public void ApplyTelemetryFrames(ReadOnlySpan<CyberTelemetryFrame> frames)
    {
        if (frames.IsEmpty)
        {
            return;
        }
        CyberTelemetryFrame[] copy = frames.ToArray();
        ApplyTelemetrySnapshot(new TelemetryPollSnapshot
        {
            RingPresent = true,
            RingPath = "(frames-only)",
            RingMode = "frames-only",
            Head = (ulong)copy.Length,
            Cursor = (ulong)copy.Length,
            Count = copy.Length,
            Frames = copy
        });
    }

    /// <summary>
    /// One-shot load of the file-backed panels (MAG JSON, receipt JSONL, intent queue).
    /// It is deliberately not called from the telemetry tick: these panels never rebuild
    /// per tick, and each read is stamp-gated so an unchanged file does no work.
    /// </summary>
    public void RefreshFileBackedPanels()
    {
        MagExplorer.Refresh(null);
        ReceiptReplay.Refresh(null);
        ChatController.RefreshQueue();
        DysonKg.KgBridge.Refresh(null);
        SnapshotPanels.Refresh(null);
        SelfEvolution.Refresh(null);
        OperatorInbox.Refresh(null);
    }

    private string ResolveIntentQueuePath()
    {
        string? env = Environment.GetEnvironmentVariable("CYBER_INTENT_QUEUE");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return env;
        }
        return System.IO.Path.Combine(_repoRoot, ".cyber", "conductor_intents.jsonl");
    }

    private unsafe string SubmitSignedControlCommand(string commandJson)
    {
        if (!IsNativeAbiUsable)
        {
            return $"NODATA:control-submit-unavailable (abi-not-accepted:{AbiStatusToken})";
        }
        byte[] payload = Encoding.UTF8.GetBytes(commandJson);
        byte* outBuf = stackalloc byte[512];
        try
        {
            fixed (byte* pCmd = payload)
            {
                int written = NativeInterop.cyber_control_submit(pCmd, (uint)payload.Length, outBuf, 512u);
                if (written > 0)
                {
                    return Encoding.UTF8.GetString(outBuf, Math.Min(written, 512));
                }
            }
        }
        catch (DllNotFoundException)
        {
            return "NODATA:control-submit-unavailable (native-library-absent)";
        }
        catch (EntryPointNotFoundException)
        {
            return "NODATA:control-submit-unavailable (abi-entrypoint-absent)";
        }
        return "NODATA:control-submit-unavailable (no-receipt-returned)";
    }

    private unsafe uint[] QueryNativeBlastRadius(uint rootCid, uint maxHops)
    {
        if (!IsNativeAbiUsable)
        {
            return Array.Empty<uint>();
        }
        uint* outBuf = stackalloc uint[256];
        try
        {
            int count = NativeInterop.cyber_kg_blast_radius_avx2(rootCid, maxHops, outBuf, 256u);
            if (count > 0)
            {
                var result = new uint[Math.Min(count, 256)];
                for (int i = 0; i < result.Length; i++)
                {
                    result[i] = outBuf[i];
                }
                return result;
            }
        }
        catch (DllNotFoundException)
        {
            return Array.Empty<uint>();
        }
        catch (EntryPointNotFoundException)
        {
            return Array.Empty<uint>();
        }
        return Array.Empty<uint>();
    }

    private string ResolveDeterministicIntent(string query)
    {
        string q = query.Trim().ToLowerInvariant();
        string reply = q switch
        {
            "/status"     => $"{AbiBanner} | Mode={DaemonMode} | ActiveModel={Fleet.ActiveModelId} ({Fleet.LmStudioEndpoint})",
            "/vram"       => $"{VramInvariantBanner} | {Fleet.LlmVramText} | {Fleet.GpuTempText} | {Fleet.KvHeadroomText}",
            "/levi"       => Fleet.LeviTargetSummary,
            "/dag"        => $"{PhaseDag.Phases.Count} phase row(s) loaded from {PhaseDag.DagConfigPath} | {PhaseDag.SyncStatus}",
            "/tost"       => $"{AllSeeingEye.EyeMatrix.Count} TOST gate(s) | {AllSeeingEye.TostAlphaText} | Last={AllSeeingEye.LastReceiptSummary}",
            "/wip"        => $"{TaskQueue.LittlesLawStatus} | {TaskQueue.PlasmaState}",
            "/blast"      => $"Root cid={DysonKg.SelectedCid} ({DysonKg.SelectedSymbolName}) -> {DysonKg.ImpactedNodeCount} impacted node(s) | {DysonKg.BlastLatencyText}",
            "/proofs"     => $"{CognitiveBrain.ProofFamiliesVerified}/{CognitiveBrain.ProofFamiliesActive} proof families | MAP-Elites={CognitiveBrain.MapElitesFilledCells}/{CognitiveBrain.MapElitesTotalCells}",
            "/honeypots"  => $"{Fortress.HoneypotSummary} | {Fortress.MullMutationKillRateText} | {Fortress.ProviderHealthSummary}",
            "/quarantine" => $"{Fortress.QuarantineItems.Count} quarantined diff(s) available for operator undo | Last={Fortress.LastFortressReceipt}",
            "/replay"     => $"{TaskQueue.ReplayStatus} (L={TaskQueue.ReplayStartSeq}..{TaskQueue.ReplayEndSeq})",
            "/spinout"    => $"{Onboarding.CutWireZeroLeakStatus} | License={Onboarding.LicenseMode} | {Onboarding.SpinoutStatus}",
            _             => $"Deterministic intent '{query}' routed at L={LamportSeq} (0 LLM tokens used). Try /status, /vram, /levi, /dag, /tost, /wip, /blast, /proofs, /honeypots, /quarantine, /replay, or /spinout."
        };
        SideChatReply = reply;
        return reply;
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
