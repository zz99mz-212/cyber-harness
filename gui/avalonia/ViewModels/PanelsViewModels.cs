using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Windows.Input;
using CyberMissionControl.Interop;
using CyberMissionControl.Services;
using Microsoft.Data.Sqlite;

namespace CyberMissionControl.ViewModels;

public abstract class ObservableObject : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }
        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}

public sealed class RelayCommand : ICommand
{
    private readonly Action<object?> _execute;
    private readonly Func<object?, bool>? _canExecute;

    public RelayCommand(Action execute, Func<bool>? canExecute = null)
        : this(_ => execute(), canExecute == null ? null : _ => canExecute())
    {
    }

    public RelayCommand(Action<object?> execute, Func<object?, bool>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => _canExecute?.Invoke(parameter) ?? true;

    public void Execute(object? parameter) => _execute(parameter);

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public delegate string ControlSubmitDelegate(string commandJson);

/// <summary>
/// Typed absence vocabulary. Every displayed value that has not been received from a
/// real source is one of these strings, never a plausible-looking number. See
/// plans/recon/R35-cockpit-ux-upgrade-ideation.md (U01 truth purge).
/// </summary>
public static class Nodata
{
    public const string NativeLibraryAbsent = "NODATA:native-library-absent";
    public const string DaemonUnreachable = "NODATA:daemon-unreachable";
    public const string NotInstrumented = "NODATA:not-yet-instrumented";
    public const string NoReceipt = "NODATA:no-receipt";
    public const string SignatureUnavailable = "NODATA:signature-verification-unavailable";
}

/// <summary>
/// The four admissible source states. A chip is never a fifth, vaguer word: it starts
/// with exactly one of these tokens so an operator can scan a rail and see which panels
/// are live, which are attached but quiet, which have no data and which failed.
/// </summary>
public enum SourceStatus
{
    NoData = 0,
    Live = 1,
    Stale = 2,
    Error = 3
}

/// <summary>
/// Base for every panel view-model: carries the visible SOURCE chip. The chip is the
/// panel's honest label (LIVE | STALE | NODATA | ERROR) and names the source that would
/// feed it. Direct assignments are normalised, so legacy call sites cannot invent a
/// fifth state.
/// </summary>
public abstract class PanelViewModelBase : ObservableObject
{
    private string _sourceChip;

    protected PanelViewModelBase(string sourceChip)
    {
        _sourceChip = NormalizeChip(sourceChip);
    }

    public string SourceChip
    {
        get => _sourceChip;
        set
        {
            if (SetProperty(ref _sourceChip, NormalizeChip(value)))
            {
                OnPropertyChanged(nameof(SourceBadge));
            }
        }
    }

    public string SourceBadge => ChipToken(_sourceChip);

    public bool IsLive => ChipToken(_sourceChip) == "LIVE";

    protected void SetSource(SourceStatus status, string detail)
    {
        SourceChip = $"{StatusToken(status)} · {detail}";
    }

    protected void SetSource(string token, string detail)
    {
        SourceChip = $"{token} · {detail}";
    }

    public static string StatusToken(SourceStatus status) => status switch
    {
        SourceStatus.Live => "LIVE",
        SourceStatus.Stale => "STALE",
        SourceStatus.Error => "ERROR",
        _ => "NODATA"
    };

    public static string ChipToken(string? chip)
    {
        if (string.IsNullOrEmpty(chip))
        {
            return "NODATA";
        }
        if (chip.StartsWith("LIVE", StringComparison.Ordinal)) return "LIVE";
        if (chip.StartsWith("STALE", StringComparison.Ordinal)) return "STALE";
        if (chip.StartsWith("ERROR", StringComparison.Ordinal)) return "ERROR";
        return "NODATA";
    }

    private static string NormalizeChip(string? chip)
    {
        if (string.IsNullOrWhiteSpace(chip))
        {
            return "NODATA · unset";
        }
        string token = ChipToken(chip);
        if (chip.StartsWith(token, StringComparison.Ordinal))
        {
            return chip;
        }
        return $"{token} · {chip}";
    }
}

// ============================================================================
// PANEL 1: Fleet, LM Studio (127.0.0.1:1234), VRAM/Thermal & LEVI 90/10 Cockpit
// ============================================================================
public sealed class FleetModelSlot : ObservableObject
{
    private string _state = "NODATA:not-loaded";
    private int _vramMiB;
    private double _tokPerSec;

    public string SlotId { get; init; } = string.Empty;
    public string ModelId { get; init; } = string.Empty;
    public string Endpoint { get; init; } = string.Empty;
    public string Quantization { get; init; } = string.Empty;
    public int ContextLength { get; init; }

    public string State
    {
        get => _state;
        set => SetProperty(ref _state, value);
    }

    public int VramMiB
    {
        get => _vramMiB;
        set => SetProperty(ref _vramMiB, value);
    }

    public double TokPerSec
    {
        get => _tokPerSec;
        set => SetProperty(ref _tokPerSec, value);
    }
}

public sealed class WilsonModelRank
{
    public string ModelName { get; init; } = string.Empty;
    public string Role { get; init; } = string.Empty;
    public double PassRatePct { get; init; }
    public double WilsonLowerBound { get; init; }
    public double LatencyMs { get; init; }
    public int Samples { get; init; }
}

public sealed class FleetCockpitViewModel : PanelViewModelBase
{
    private readonly ControlSubmitDelegate _submit;
    private string _lmStudioEndpoint = "127.0.0.1:1234";
    private string _lmStudioStatus = "NODATA:fleet-probe-not-wired";
    private string _activeModelId = "NODATA:no-model-loaded";
    private string _gpuName = "NODATA:gpu-probe-absent";
    private int _guiVramMiB;
    private string _llmVramText = "LLM VRAM: NODATA:fleet-probe-not-wired";
    private string _gpuTempText = "Temp: NODATA:gpu-probe-absent";
    private string _kvHeadroomText = "KV Headroom: NODATA:fleet-probe-not-wired";
    private string _kvTokensText = "Free KV Tokens: NODATA:fleet-probe-not-wired";
    private bool _quietHoursActive;
    private string _quietHoursCountdown = "NODATA:quiet-hours-not-configured";
    private string _leviTargetSummary = "NODATA:levi-split-not-measured";
    private string _lastFleetReceipt = "NODATA:no-fleet-receipt";
    private FleetModelSlot? _selectedModelSlot;

    public FleetCockpitViewModel(ControlSubmitDelegate submit)
        : base("NODATA:fleet-probe-not-wired | SOURCE: LM Studio /api/v0/models @ 127.0.0.1:1234")
    {
        _submit = submit;

        LoadedModels = new ObservableCollection<FleetModelSlot>();
        WilsonLeaderboard = new ObservableCollection<WilsonModelRank>();

        LoadModelCommand = new RelayCommand(ExecuteLoadModel);
        UnloadModelCommand = new RelayCommand(ExecuteUnloadModel);
        ToggleQuietHoursCommand = new RelayCommand(ExecuteToggleQuietHours);
        RebalanceLeviCommand = new RelayCommand(ExecuteRebalanceLevi);
    }

    public ObservableCollection<FleetModelSlot> LoadedModels { get; }
    public ObservableCollection<WilsonModelRank> WilsonLeaderboard { get; }

    public string LmStudioEndpoint { get => _lmStudioEndpoint; set => SetProperty(ref _lmStudioEndpoint, value); }
    public string LmStudioStatus { get => _lmStudioStatus; set => SetProperty(ref _lmStudioStatus, value); }
    public string ActiveModelId { get => _activeModelId; set => SetProperty(ref _activeModelId, value); }
    public string GpuName { get => _gpuName; set => SetProperty(ref _gpuName, value); }
    public int GuiVramMiB { get => _guiVramMiB; set => SetProperty(ref _guiVramMiB, value); }
    public string LlmVramText { get => _llmVramText; set => SetProperty(ref _llmVramText, value); }
    public string GpuTempText { get => _gpuTempText; set => SetProperty(ref _gpuTempText, value); }
    public bool QuietHoursActive { get => _quietHoursActive; set => SetProperty(ref _quietHoursActive, value); }
    public string QuietHoursCountdown { get => _quietHoursCountdown; set => SetProperty(ref _quietHoursCountdown, value); }
    public string KvHeadroomText { get => _kvHeadroomText; set => SetProperty(ref _kvHeadroomText, value); }
    public string KvTokensText { get => _kvTokensText; set => SetProperty(ref _kvTokensText, value); }
    public string LeviTargetSummary { get => _leviTargetSummary; set => SetProperty(ref _leviTargetSummary, value); }
    public string LastFleetReceipt { get => _lastFleetReceipt; set => SetProperty(ref _lastFleetReceipt, value); }
    public FleetModelSlot? SelectedModelSlot { get => _selectedModelSlot; set => SetProperty(ref _selectedModelSlot, value); }

    public ICommand LoadModelCommand { get; }
    public ICommand UnloadModelCommand { get; }
    public ICommand ToggleQuietHoursCommand { get; }
    public ICommand RebalanceLeviCommand { get; }

    private void ExecuteLoadModel()
    {
        FleetModelSlot? slot = SelectedModelSlot;
        if (slot == null)
        {
            LastFleetReceipt = "NODATA:no-model-slot-loaded";
            return;
        }
        ActiveModelId = slot.ModelId;
        LastFleetReceipt = _submit($"{{\"op\":\"fleet_load_model\",\"endpoint\":\"{LmStudioEndpoint}\",\"model\":\"{slot.ModelId}\"}}");
    }

    private void ExecuteUnloadModel()
    {
        FleetModelSlot? slot = SelectedModelSlot;
        if (slot == null)
        {
            LastFleetReceipt = "NODATA:no-model-slot-loaded";
            return;
        }
        LastFleetReceipt = _submit($"{{\"op\":\"fleet_unload_model\",\"endpoint\":\"{LmStudioEndpoint}\",\"model\":\"{slot.ModelId}\"}}");
    }

    private void ExecuteToggleQuietHours()
    {
        QuietHoursActive = !QuietHoursActive;
        LastFleetReceipt = _submit($"{{\"op\":\"fleet_quiet_hours\",\"enabled\":{(QuietHoursActive ? "true" : "false")}}}");
    }

    private void ExecuteRebalanceLevi()
    {
        LastFleetReceipt = _submit("{\"op\":\"fleet_rebalance_levi\",\"target_local_pct\":90.0}");
    }
}

// ============================================================================
// PANEL 2: Visual 7-Phase DAG & Custom Workflow Editor (.cyber/phase_dags.toml)
// ============================================================================
public sealed class PhaseDagNode : ObservableObject
{
    private bool _isEnabled = true;
    private string _status = "NODATA:not-loaded";
    private int _timeoutSec;
    private int _frames;
    private ulong _lastLamport;
    private string _lastEvent = "--";
    private string _lastMetric = "--";
    private string _source = "NODATA:no-frames";

    public string PhaseId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string StageKind { get; init; } = string.Empty;
    public string UpstreamDeps { get; init; } = string.Empty;
    public string GatePolicy { get; init; } = string.Empty;
    public double AvgDurationMs { get; init; }
    public string Mapping { get; init; } = string.Empty;
    public int[] EventKinds { get; init; } = Array.Empty<int>();

    /// <summary>True for the canonical P0..P6 rows fed by ring frames. Operator-authored
    /// rows are false and are never overwritten by telemetry.</summary>
    public bool IsLive { get; init; }

    public bool IsEnabled
    {
        get => _isEnabled;
        set => SetProperty(ref _isEnabled, value);
    }

    public string Status
    {
        get => _status;
        set => SetProperty(ref _status, value);
    }

    public int TimeoutSec
    {
        get => _timeoutSec;
        set => SetProperty(ref _timeoutSec, Math.Clamp(value, 10, 3600));
    }

    public int Frames
    {
        get => _frames;
        private set => SetProperty(ref _frames, value);
    }

    public ulong LastLamport
    {
        get => _lastLamport;
        private set => SetProperty(ref _lastLamport, value);
    }

    public string LastEvent
    {
        get => _lastEvent;
        private set => SetProperty(ref _lastEvent, value);
    }

    public string LastMetric
    {
        get => _lastMetric;
        private set => SetProperty(ref _lastMetric, value);
    }

    /// <summary>Per-row SOURCE chip: names the frame (and Lamport seq) the row came from,
    /// or the explicit NODATA reason when no frame has been attributed.</summary>
    public string Source
    {
        get => _source;
        set => SetProperty(ref _source, value);
    }

    /// <summary>
    /// Applies one poll's worth of matching frames at once: counts are added from the
    /// delta and every observable property is written once, from the newest frame.
    /// </summary>
    public void AddFrames(int count, in CyberTelemetryFrame last)
    {
        if (count == 0)
        {
            return;
        }
        Frames = _frames + count;
        LastLamport = last.LamportSeq;
        LastEvent = PhaseCatalog.EventKindName(last.EventKind);
        LastMetric = (last.MetricQ16 / 65536.0).ToString("F3", CultureInfo.InvariantCulture);
        Source = $"SOURCE: ring L={last.LamportSeq} {LastEvent}";
        Status = $"ACTIVE ({_frames} frame{(_frames == 1 ? string.Empty : "s")})";
    }

    public void SetNoData(string reason)
    {
        if (_frames > 0)
        {
            return;
        }
        Status = reason;
        Source = reason;
    }
}

public sealed class PhaseDagEditorViewModel : PanelViewModelBase
{
    public const int MaxReceipts = 200;

    private readonly ControlSubmitDelegate _submit;
    private string _dagConfigPath = ".cyber/phase_dags.toml";
    private string _syncStatus = "NODATA:phase-registry-not-read";
    private string _selectedWorkflowPreset = "NODATA:no-preset";
    private PhaseDagNode? _selectedPhase;
    private string _customPhaseName = string.Empty;
    private string _customPhaseDeps = string.Empty;
    private string _tomlPreview = string.Empty;
    private string _lastDagReceipt = "NODATA:no-dag-receipt";
    private int _liveFrames;
    private ulong _liveLamport;
    private int _previewSignature;
    private int[] _nodeDelta = Array.Empty<int>();
    private CyberTelemetryFrame[] _nodeLast = Array.Empty<CyberTelemetryFrame>();

    public PhaseDagEditorViewModel(ControlSubmitDelegate submit)
        : base("NODATA:daemon-unreachable | SOURCE: SPSC ring frames (phase activity, SEAL receipts)")
    {
        _submit = submit;
        Phases = new ObservableCollection<PhaseDagNode>();
        Receipts = new ObservableCollection<string>();
        foreach (PhaseDescriptor descriptor in PhaseCatalog.CopySeven())
        {
            var node = new PhaseDagNode
            {
                PhaseId = descriptor.PhaseId,
                Name = descriptor.Name,
                StageKind = descriptor.StageKind,
                UpstreamDeps = descriptor.UpstreamDeps,
                GatePolicy = descriptor.GatePolicy,
                Mapping = descriptor.Mapping,
                EventKinds = descriptor.EventKinds,
                TimeoutSec = 120,
                IsLive = true,
                Status = descriptor.EventKinds.Length == 0
                    ? "NODATA:phase-id-not-in-frame-abi"
                    : "NODATA:no-frames"
            };
            Phases.Add(node);
        }
        RebuildTomlPreview();

        AddPhaseCommand = new RelayCommand(ExecuteAddPhase);
        ToggleSelectedPhaseCommand = new RelayCommand(ExecuteToggleSelectedPhase);
        SyncTomlCommand = new RelayCommand(ExecuteSyncToml);
        ValidateDagCommand = new RelayCommand(ExecuteValidateDag);
    }

    public ObservableCollection<PhaseDagNode> Phases { get; }

    /// <summary>SEAL frames observed on the ring, newest first, capped so an unbounded
    /// stream cannot grow the cockpit's memory.</summary>
    public ObservableCollection<string> Receipts { get; }

    public string DagConfigPath { get => _dagConfigPath; set => SetProperty(ref _dagConfigPath, value); }
    public string SyncStatus { get => _syncStatus; set => SetProperty(ref _syncStatus, value); }
    public string SelectedWorkflowPreset { get => _selectedWorkflowPreset; set => SetProperty(ref _selectedWorkflowPreset, value); }
    public PhaseDagNode? SelectedPhase { get => _selectedPhase; set => SetProperty(ref _selectedPhase, value); }
    public string CustomPhaseName { get => _customPhaseName; set => SetProperty(ref _customPhaseName, value); }
    public string CustomPhaseDeps { get => _customPhaseDeps; set => SetProperty(ref _customPhaseDeps, value); }
    public string TomlPreview { get => _tomlPreview; set => SetProperty(ref _tomlPreview, value); }
    public string LastDagReceipt { get => _lastDagReceipt; set => SetProperty(ref _lastDagReceipt, value); }

    public int LiveFrames => _liveFrames;
    public ulong LiveLamport => _liveLamport;

    public ICommand AddPhaseCommand { get; }
    public ICommand ToggleSelectedPhaseCommand { get; }
    public ICommand SyncTomlCommand { get; }
    public ICommand ValidateDagCommand { get; }

    /// <summary>
    /// Projects one telemetry poll onto the P0..P6 rows. Every displayed value comes
    /// from an observed frame; when the ring is absent the rows are explicit NODATA.
    /// Operator-authored rows are never touched.
    /// </summary>
    public void Apply(TelemetryPollSnapshot snapshot)
    {
        if (!snapshot.RingPresent)
        {
            SetSource(SourceStatus.NoData, "daemon-unreachable | SOURCE: SPSC ring " + snapshot.RingPath);
            if (SyncStatus != "NODATA:daemon-unreachable")
            {
                SyncStatus = "NODATA:daemon-unreachable";
            }
            foreach (PhaseDagNode node in Phases)
            {
                if (!node.IsLive) continue;
                node.SetNoData(node.EventKinds.Length == 0
                    ? "NODATA:phase-id-not-in-frame-abi"
                    : "NODATA:no-frames");
            }
            // The TOML preview only carries static/operator fields; telemetry never changes it.
            if (ComputePreviewSignature() != _previewSignature)
            {
                RebuildTomlPreview();
            }
            return;
        }

        string liveChip = $"{snapshot.RingPath} [{snapshot.RingMode}] | SOURCE: SPSC ring frames";
        bool stale = snapshot.Count == 0 && _liveFrames > 0;
        SetSource(stale ? SourceStatus.Stale : SourceStatus.Live, liveChip);
        Ingest(snapshot.Frames.AsSpan(0, snapshot.Count));
        string sync = snapshot.Count > 0
            ? $"LIVE: {snapshot.Count} frame(s) this poll, {_liveFrames} total, last L={_liveLamport}"
            : "ATTACHED / NO NEW FRAMES";
        if (SyncStatus != sync)
        {
            SyncStatus = sync;
        }

        foreach (PhaseDagNode node in Phases)
        {
            if (!node.IsLive) continue;
            node.SetNoData(node.EventKinds.Length == 0
                ? "NODATA:phase-id-not-in-frame-abi"
                : "NODATA:no-frames");
        }
        if (ComputePreviewSignature() != _previewSignature)
        {
            RebuildTomlPreview();
        }
    }

    private int ComputePreviewSignature()
    {
        // Deterministic change token, not a cryptographic signature: the U22 HMAC
        // verification status lives on the receipt surface, never on a preview hash.
        long h = ContentSignature.Seed;
        h = ContentSignature.Add(h, Phases.Count);
        h = ContentSignature.Add(h, SelectedWorkflowPreset);
        h = ContentSignature.Add(h, DagConfigPath);
        foreach (PhaseDagNode p in Phases)
        {
            h = ContentSignature.Add(h, p.IsEnabled);
            h = ContentSignature.Add(h, p.TimeoutSec);
            h = ContentSignature.Add(h, p.PhaseId);
            h = ContentSignature.Add(h, p.Name);
            h = ContentSignature.Add(h, p.UpstreamDeps);
        }
        return unchecked((int)(h ^ (h >> 32)));
    }

    private void Ingest(ReadOnlySpan<CyberTelemetryFrame> frames)
    {
        if (frames.IsEmpty)
        {
            return;
        }
        EnsureNodeBuffers();
        Array.Clear(_nodeDelta, 0, Phases.Count);

        for (int i = 0; i < frames.Length; i++)
        {
            CyberTelemetryFrame frame = frames[i];
            _liveFrames++;
            if (frame.LamportSeq > _liveLamport)
            {
                _liveLamport = frame.LamportSeq;
            }
            if (frame.EventKind is < 1 or > 7)
            {
                continue;
            }
            int kind = (int)frame.EventKind;
            for (int p = 0; p < Phases.Count; p++)
            {
                PhaseDagNode node = Phases[p];
                if (!node.IsLive) continue;
                int[] mappedKinds = node.EventKinds;
                for (int k = 0; k < mappedKinds.Length; k++)
                {
                    if (mappedKinds[k] == kind)
                    {
                        _nodeDelta[p]++;
                        _nodeLast[p] = frame;
                        break;
                    }
                }
            }
            if (frame.EventKind == 2)
            {
                Receipts.Insert(0,
                    $"L={frame.LamportSeq} SEAL src={frame.SourceCid} dst={frame.TargetCid} " +
                    $"metric={(frame.MetricQ16 / 65536.0).ToString("F3", CultureInfo.InvariantCulture)} " +
                    $"flags=[{LiveTelemetryViewModel.FlagsText(frame.Flags)}]");
                while (Receipts.Count > MaxReceipts)
                {
                    Receipts.RemoveAt(Receipts.Count - 1);
                }
            }
        }

        // One phase-row pass per poll.
        for (int p = 0; p < Phases.Count; p++)
        {
            if (_nodeDelta[p] > 0)
            {
                Phases[p].AddFrames(_nodeDelta[p], in _nodeLast[p]);
            }
        }
    }

    private void EnsureNodeBuffers()
    {
        if (_nodeDelta.Length < Phases.Count)
        {
            _nodeDelta = new int[Phases.Count];
            _nodeLast = new CyberTelemetryFrame[Phases.Count];
        }
    }

    private void ExecuteAddPhase()
    {
        string id = $"P{Phases.Count}";
        string name = string.IsNullOrWhiteSpace(CustomPhaseName) ? $"{id} Custom Stage" : CustomPhaseName.Trim();
        string deps = string.IsNullOrWhiteSpace(CustomPhaseDeps) ? $"P{Math.Max(0, Phases.Count - 1)}" : CustomPhaseDeps.Trim();
        var node = new PhaseDagNode
        {
            PhaseId = id,
            Name = name,
            StageKind = "Custom",
            UpstreamDeps = deps,
            GatePolicy = "Signed Gate",
            TimeoutSec = 120,
            Status = "OPERATOR-AUTHORED",
            Source = "SOURCE: operator"
        };
        Phases.Add(node);
        SelectedPhase = node;
        RebuildTomlPreview();
        LastDagReceipt = _submit($"{{\"op\":\"harness_phase_dag_set\",\"action\":\"add\",\"phase\":\"{id}\",\"deps\":\"{deps}\"}}");
    }

    private void ExecuteToggleSelectedPhase()
    {
        if (SelectedPhase == null)
        {
            LastDagReceipt = "NODATA:no-phase-selected";
            return;
        }
        SelectedPhase.IsEnabled = !SelectedPhase.IsEnabled;
        SelectedPhase.Status = SelectedPhase.IsEnabled ? "OPERATOR-ENABLED" : "OPERATOR-SKIPPED";
        RebuildTomlPreview();
        LastDagReceipt = _submit($"{{\"op\":\"harness_phase_dag_set\",\"phase\":\"{SelectedPhase.PhaseId}\",\"enabled\":{(SelectedPhase.IsEnabled ? "true" : "false")}}}");
    }

    private void ExecuteSyncToml()
    {
        RebuildTomlPreview();
        SyncStatus = $"operator view of {Phases.Count} phase row(s) -> {DagConfigPath}";
        LastDagReceipt = _submit($"{{\"op\":\"harness_phase_dag_set\",\"path\":\"{DagConfigPath}\",\"count\":{Phases.Count}}}");
    }

    private void ExecuteValidateDag()
    {
        LastDagReceipt = _submit("{\"op\":\"harness_phase_dag_validate\"}");
        SyncStatus = $"validation requested for {Phases.Count} node(s) -> {LastDagReceipt}";
    }

    private void RebuildTomlPreview()
    {
        var sb = new StringBuilder();
        sb.AppendLine("# NODATA:phase-registry-not-read | SOURCE: .cyber/phase_dags.toml");
        sb.AppendLine("[workflow]");
        sb.AppendLine($"preset = \"{SelectedWorkflowPreset}\"");
        sb.AppendLine($"path = \"{DagConfigPath}\"");
        foreach (PhaseDagNode p in Phases)
        {
            sb.AppendLine($"[[phase]] id = \"{p.PhaseId}\" name = \"{p.Name}\" deps = \"{p.UpstreamDeps}\" enabled = {(p.IsEnabled ? "true" : "false")} timeout_s = {p.TimeoutSec}");
        }
        TomlPreview = sb.ToString();
        _previewSignature = ComputePreviewSignature();
    }
}

// ============================================================================
// PANEL 3: Dynamic All-Seeing Eye Matrix & TOST Frontier Bars Editor
// ============================================================================
public sealed class EyeMatrixCell : ObservableObject
{
    private string _frontierBar = "NODATA:not-loaded";
    private bool _stopPointActive;
    private string _status = "NODATA:not-loaded";

    public string Domain { get; init; } = string.Empty;
    public string MetricName { get; init; } = string.Empty;
    public string BaselineValue { get; init; } = "NODATA:not-loaded";
    public string CurrentValue { get; init; } = "NODATA:not-loaded";
    public string TostPValue { get; init; } = "NODATA:not-loaded";

    public string FrontierBar
    {
        get => _frontierBar;
        set => SetProperty(ref _frontierBar, value);
    }

    public bool StopPointActive
    {
        get => _stopPointActive;
        set => SetProperty(ref _stopPointActive, value);
    }

    public string Status
    {
        get => _status;
        set => SetProperty(ref _status, value);
    }
}

public sealed class MutationReceipt
{
    public string ReceiptId { get; init; } = string.Empty;
    public string TimestampUtc { get; init; } = string.Empty;
    public string TargetMetric { get; init; } = string.Empty;
    public string OldBar { get; init; } = "NODATA:not-loaded";
    public string NewBar { get; init; } = "NODATA:not-loaded";
    public string SignatureHex { get; init; } = Nodata.SignatureUnavailable;
    public string Status { get; init; } = "UNAVAILABLE";
}

public sealed class AllSeeingEyeTostViewModel : PanelViewModelBase
{
    public const int MaxReceipts = 100;

    private readonly ControlSubmitDelegate _submit;
    private EyeMatrixCell? _selectedCell;
    private string _editFrontierBarValue = string.Empty;
    private bool _editStopPointEnabled;
    private string _editorReason = string.Empty;
    private string _tostAlphaText = "alpha: NODATA:tost-bars-not-read";
    private string _equivalenceMarginText = "margin: NODATA:tost-bars-not-read";
    private string _lastReceiptSummary = "NODATA:no-receipt";
    private int _receiptSeq;

    public AllSeeingEyeTostViewModel(ControlSubmitDelegate submit)
        : base("NODATA:tost-bars-not-read | SOURCE: .cyber/tost_bars.toml + control.db mutation_receipts")
    {
        _submit = submit;

        EyeMatrix = new ObservableCollection<EyeMatrixCell>();
        Receipts = new ObservableCollection<MutationReceipt>();

        ApplyFrontierBarCommand = new RelayCommand(ExecuteApplyFrontierBar);
        ToggleStopPointCommand = new RelayCommand(ExecuteToggleStopPoint);
        ResetToGoldenBarsCommand = new RelayCommand(ExecuteResetToGoldenBars);
    }

    public ObservableCollection<EyeMatrixCell> EyeMatrix { get; }
    public ObservableCollection<MutationReceipt> Receipts { get; }

    public EyeMatrixCell? SelectedCell
    {
        get => _selectedCell;
        set
        {
            if (SetProperty(ref _selectedCell, value) && value != null)
            {
                EditFrontierBarValue = value.FrontierBar;
                EditStopPointEnabled = value.StopPointActive;
            }
        }
    }

    public string EditFrontierBarValue { get => _editFrontierBarValue; set => SetProperty(ref _editFrontierBarValue, value); }
    public bool EditStopPointEnabled { get => _editStopPointEnabled; set => SetProperty(ref _editStopPointEnabled, value); }
    public string EditorReason { get => _editorReason; set => SetProperty(ref _editorReason, value); }
    public string TostAlphaText { get => _tostAlphaText; set => SetProperty(ref _tostAlphaText, value); }
    public string EquivalenceMarginText { get => _equivalenceMarginText; set => SetProperty(ref _equivalenceMarginText, value); }
    public string LastReceiptSummary { get => _lastReceiptSummary; set => SetProperty(ref _lastReceiptSummary, value); }

    public ICommand ApplyFrontierBarCommand { get; }
    public ICommand ToggleStopPointCommand { get; }
    public ICommand ResetToGoldenBarsCommand { get; }

    private void ExecuteApplyFrontierBar()
    {
        if (SelectedCell == null)
        {
            LastReceiptSummary = "NODATA:no-metric-selected";
            return;
        }
        if (!double.TryParse(EditFrontierBarValue, NumberStyles.Float, CultureInfo.InvariantCulture, out double newBar))
        {
            LastReceiptSummary = "NODATA:frontier-bar-not-a-number";
            return;
        }
        string oldBar = SelectedCell.FrontierBar;
        SelectedCell.FrontierBar = newBar.ToString("F1", CultureInfo.InvariantCulture);
        SelectedCell.StopPointActive = EditStopPointEnabled;
        string raw = _submit($"{{\"op\":\"tost_frontier_bar_set\",\"metric\":\"{SelectedCell.MetricName}\",\"bar\":{newBar.ToString(CultureInfo.InvariantCulture)},\"stop_point\":{(EditStopPointEnabled ? "true" : "false")}}}");
        _receiptSeq++;
        var receipt = new MutationReceipt
        {
            ReceiptId = raw,
            TimestampUtc = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
            TargetMetric = SelectedCell.MetricName,
            OldBar = oldBar,
            NewBar = newBar.ToString("F1", CultureInfo.InvariantCulture),
            SignatureHex = Nodata.SignatureUnavailable,
            Status = raw.StartsWith("NODATA:", StringComparison.Ordinal) ? "UNAVAILABLE" : "SUBMITTED"
        };
        Receipts.Insert(0, receipt);
        while (Receipts.Count > MaxReceipts)
        {
            Receipts.RemoveAt(Receipts.Count - 1);
        }
        LastReceiptSummary = $"{raw} ({SelectedCell.MetricName}: {oldBar} -> {newBar:F1})";
    }

    private void ExecuteToggleStopPoint()
    {
        if (SelectedCell == null)
        {
            LastReceiptSummary = "NODATA:no-metric-selected";
            return;
        }
        SelectedCell.StopPointActive = !SelectedCell.StopPointActive;
        EditStopPointEnabled = SelectedCell.StopPointActive;
        LastReceiptSummary = _submit($"{{\"op\":\"tost_stop_point\",\"metric\":\"{SelectedCell.MetricName}\",\"active\":{(SelectedCell.StopPointActive ? "true" : "false")}}}");
    }

    private void ExecuteResetToGoldenBars()
    {
        LastReceiptSummary = _submit("{\"op\":\"tost_reset_golden\"}");
    }
}

// ============================================================================
// PANEL 4: Task Queue, Little's Law WIP Rope Slider, Plasma q & Lamport Replay
// ============================================================================
public sealed class QueuedTaskItem
{
    public string TaskId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Phase { get; init; } = string.Empty;
    public string Priority { get; init; } = string.Empty;
    public string AssignedSlot { get; init; } = string.Empty;
    public string State { get; init; } = "NODATA:not-loaded";
    public ulong LamportOrigin { get; init; }
}

public sealed class TaskQueueReplayViewModel : PanelViewModelBase
{
    public const int MaxReplayLog = 500;

    private readonly ControlSubmitDelegate _submit;
    private readonly Action<int>? _onWipChanged;
    private readonly Action<double>? _onPlasmaChanged;
    private int _wipLimit = 1;
    private int _activeWipCount;
    private string _throughputText = "Throughput: NODATA:no-throughput-measurement";
    private string _avgCycleText = "Avg cycle: NODATA:no-throughput-measurement";
    private string _littlesLawStatus = "NODATA:no-throughput-measurement";
    private double _plasmaQ;
    private double _plasmaQuenchThreshold = 1.50;
    private string _plasmaState = "NODATA:no-plasma-measurement";
    private ulong _replayStartSeq;
    private ulong _replayEndSeq;
    private int _replayCycles = 1;
    private string _replayStatus = "NODATA:no-replay-receipt";
    private bool _queuePaused;

    public TaskQueueReplayViewModel(
        ControlSubmitDelegate submit,
        Action<int>? onWipChanged = null,
        Action<double>? onPlasmaChanged = null)
        : base("NODATA:task-table-not-read | SOURCE: control.db task table + Lamport replay")
    {
        _submit = submit;
        _onWipChanged = onWipChanged;
        _onPlasmaChanged = onPlasmaChanged;

        TaskQueue = new ObservableCollection<QueuedTaskItem>();
        ReplayLog = new ObservableCollection<string>();

        TriggerReplayCommand = new RelayCommand(ExecuteTriggerReplay);
        PauseQueueCommand = new RelayCommand(ExecutePauseQueue);
        DrainCompletedCommand = new RelayCommand(ExecuteDrainCompleted);
    }

    public ObservableCollection<QueuedTaskItem> TaskQueue { get; }
    public ObservableCollection<string> ReplayLog { get; }

    public int WipLimit
    {
        get => _wipLimit;
        set
        {
            int clamped = Math.Clamp(value, 1, 32);
            if (SetProperty(ref _wipLimit, clamped))
            {
                LittlesLawStatus = "NODATA:no-throughput-measurement";
                _onWipChanged?.Invoke(clamped);
                _submit($"{{\"op\":\"wip_rope_set\",\"limit\":{clamped}}}");
            }
        }
    }

    public int ActiveWipCount { get => _activeWipCount; set => SetProperty(ref _activeWipCount, value); }
    public string ThroughputText { get => _throughputText; set => SetProperty(ref _throughputText, value); }
    public string AvgCycleText { get => _avgCycleText; set => SetProperty(ref _avgCycleText, value); }
    public string LittlesLawStatus { get => _littlesLawStatus; set => SetProperty(ref _littlesLawStatus, value); }

    public double PlasmaQ
    {
        get => _plasmaQ;
        set
        {
            if (SetProperty(ref _plasmaQ, value))
            {
                PlasmaState = $"OPERATOR-SET q = {value:F2} (NODATA:no-plasma-measurement)";
                _onPlasmaChanged?.Invoke(value);
            }
        }
    }

    public double PlasmaQuenchThreshold { get => _plasmaQuenchThreshold; set => SetProperty(ref _plasmaQuenchThreshold, value); }
    public string PlasmaState { get => _plasmaState; set => SetProperty(ref _plasmaState, value); }
    public ulong ReplayStartSeq { get => _replayStartSeq; set => SetProperty(ref _replayStartSeq, value); }
    public ulong ReplayEndSeq { get => _replayEndSeq; set => SetProperty(ref _replayEndSeq, value); }
    public int ReplayCycles { get => _replayCycles; set => SetProperty(ref _replayCycles, Math.Clamp(value, 1, 10000)); }
    public string ReplayStatus { get => _replayStatus; set => SetProperty(ref _replayStatus, value); }
    public bool QueuePaused { get => _queuePaused; set => SetProperty(ref _queuePaused, value); }

    public ICommand TriggerReplayCommand { get; }
    public ICommand PauseQueueCommand { get; }
    public ICommand DrainCompletedCommand { get; }

    private void ExecuteTriggerReplay()
    {
        string rcpt = _submit($"{{\"op\":\"cyber_replay\",\"start_seq\":{ReplayStartSeq},\"end_seq\":{ReplayEndSeq},\"cycles\":{ReplayCycles}}}");
        ReplayStatus = rcpt;
        ReplayLog.Insert(0, $"[L={ReplayStartSeq}..{ReplayEndSeq}] cyber replay ({ReplayCycles} cycles) -> {rcpt}");
        while (ReplayLog.Count > MaxReplayLog)
        {
            ReplayLog.RemoveAt(ReplayLog.Count - 1);
        }
    }

    private void ExecutePauseQueue()
    {
        QueuePaused = !QueuePaused;
        ReplayStatus = QueuePaused ? "QUEUE PAUSED BY OPERATOR" : "QUEUE RESUMED BY OPERATOR";
        _submit($"{{\"op\":\"queue_pause\",\"paused\":{(QueuePaused ? "true" : "false")}}}");
    }

    private void ExecuteDrainCompleted()
    {
        ReplayStatus = "NODATA:drain-not-confirmed";
    }
}

// ============================================================================
// PANEL 5: Grounded Operator Side-Chat & Live Flight Log (12 deterministic intents)
// ============================================================================
public sealed class DeterministicIntentChip
{
    public string Command { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
}

public sealed class FlightLogEntry
{
    public ulong LamportSeq { get; init; }
    public string Timestamp { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public string Message { get; init; } = string.Empty;
    public string ReceiptId { get; init; } = string.Empty;
    public string TargetFile { get; init; } = string.Empty;
}

public sealed class OperatorSideChatViewModel : PanelViewModelBase
{
    public const int MaxFlightLog = 500;

    private readonly Func<string, string> _intentResolver;
    private string _chatInput = "/status";
    private string _lastReply = "NODATA:conversation-store-not-connected";
    private string _avgIntentLatencyText = "NODATA:latency-not-measured";
    private FlightLogEntry? _selectedFlightEntry;
    private string _selectedReceiptDetail = "NODATA:no-receipt-selected";

    public OperatorSideChatViewModel(Func<string, string> intentResolver)
        : base("NODATA:conversation-store-not-connected | SOURCE: .cyber/conversation.db + cyber chat intents")
    {
        _intentResolver = intentResolver;

        Intents = new ObservableCollection<DeterministicIntentChip>
        {
            new DeterministicIntentChip { Command = "/status",     Label = "Fleet & ABI",      Description = "ABI version, daemon mode, and active slots" },
            new DeterministicIntentChip { Command = "/vram",       Label = "VRAM & Thermal",   Description = "GUI VRAM invariant + LLM GPU headroom" },
            new DeterministicIntentChip { Command = "/levi",       Label = "LEVI 90/10",       Description = "Local vs cloud inference split" },
            new DeterministicIntentChip { Command = "/dag",        Label = "7-Phase DAG",      Description = "Current P0..P6 workflow state" },
            new DeterministicIntentChip { Command = "/tost",       Label = "TOST Bars",        Description = "Frontier gates and receipts" },
            new DeterministicIntentChip { Command = "/wip",        Label = "WIP & Plasma q",   Description = "Little's Law WIP rope and confinement q" },
            new DeterministicIntentChip { Command = "/blast",      Label = "Blast Radius",     Description = "Latest AVX2 counterfactual impact" },
            new DeterministicIntentChip { Command = "/proofs",     Label = "40 Proofs",        Description = "Non-LLM 40-family proof tree status" },
            new DeterministicIntentChip { Command = "/honeypots",  Label = "Honeypots",        Description = "Anti-sabotage fortress telemetry" },
            new DeterministicIntentChip { Command = "/quarantine", Label = "Quarantine",       Description = "Quarantined diffs and undo status" },
            new DeterministicIntentChip { Command = "/replay",     Label = "Lamport Replay",   Description = "Latest deterministic replay digest" },
            new DeterministicIntentChip { Command = "/spinout",    Label = "Spinout Ready",    Description = "Cut-wire & commercial export gate" }
        };

        FlightLog = new ObservableCollection<FlightLogEntry>();

        SendChatCommand = new RelayCommand(ExecuteSendChat);
        RunIntentCommand = new RelayCommand(ExecuteRunIntent);
        InspectReceiptCommand = new RelayCommand(ExecuteInspectReceipt);
    }

    public ObservableCollection<DeterministicIntentChip> Intents { get; }
    public ObservableCollection<FlightLogEntry> FlightLog { get; }

    public string ChatInput { get => _chatInput; set => SetProperty(ref _chatInput, value); }
    public string LastReply { get => _lastReply; set => SetProperty(ref _lastReply, value); }
    public string AvgIntentLatencyText { get => _avgIntentLatencyText; set => SetProperty(ref _avgIntentLatencyText, value); }

    public FlightLogEntry? SelectedFlightEntry
    {
        get => _selectedFlightEntry;
        set
        {
            if (SetProperty(ref _selectedFlightEntry, value))
            {
                UpdateReceiptDetail(value);
            }
        }
    }

    public string SelectedReceiptDetail { get => _selectedReceiptDetail; set => SetProperty(ref _selectedReceiptDetail, value); }

    public ICommand SendChatCommand { get; }
    public ICommand RunIntentCommand { get; }
    public ICommand InspectReceiptCommand { get; }

    /// <summary>Runs one deterministic intent from outside the panel (e.g. the cockpit
    /// chat composer) and returns the exact reply string it produced.</summary>
    public string RunDeterministic(string query)
    {
        RunDeterministicQuery(query);
        return LastReply;
    }

    private void ExecuteSendChat()
    {
        string query = string.IsNullOrWhiteSpace(ChatInput) ? "/status" : ChatInput.Trim();
        RunDeterministicQuery(query);
    }

    private void ExecuteRunIntent(object? param)
    {
        string cmd = param as string ?? "/status";
        ChatInput = cmd;
        RunDeterministicQuery(cmd);
    }

    private void ExecuteInspectReceipt(object? param)
    {
        if (param is FlightLogEntry entry)
        {
            SelectedFlightEntry = entry;
        }
        else
        {
            UpdateReceiptDetail(SelectedFlightEntry);
        }
    }

    private void RunDeterministicQuery(string query)
    {
        string reply = _intentResolver(query);
        LastReply = reply;
        var entry = new FlightLogEntry
        {
            LamportSeq = 0,
            Timestamp = DateTime.UtcNow.ToString("HH:mm:ss", CultureInfo.InvariantCulture),
            Category = "CHAT_INTENT",
            Message = $"{query} -> {reply}",
            ReceiptId = Nodata.NoReceipt,
            TargetFile = string.Empty
        };
        FlightLog.Insert(0, entry);
        while (FlightLog.Count > MaxFlightLog)
        {
            FlightLog.RemoveAt(FlightLog.Count - 1);
        }
        SelectedFlightEntry = entry;
    }

    private void UpdateReceiptDetail(FlightLogEntry? entry)
    {
        if (entry == null)
        {
            SelectedReceiptDetail = "NODATA:no-receipt-selected";
            return;
        }
        SelectedReceiptDetail = $"Receipt {entry.ReceiptId} | L={entry.LamportSeq} | File: {entry.TargetFile} | {entry.Message}";
    }
}

// ============================================================================
// PANEL 6: Mission, Objectives & Reward Weights SSOT Editor
// ============================================================================
public sealed class MissionObjectiveItem
{
    public string ObjectiveId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string MetricKey { get; init; } = string.Empty;
    public string TargetThreshold { get; init; } = string.Empty;
    public string Priority { get; init; } = string.Empty;
    public string Status { get; init; } = "NODATA:not-loaded";
}

public sealed class RewardWeightItem : ObservableObject
{
    private double _weight;

    public string WeightKey { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;

    public double Weight
    {
        get => _weight;
        set => SetProperty(ref _weight, Math.Clamp(Math.Round(value, 3), 0.0, 1.0));
    }
}

public sealed class MissionSsotEditorViewModel : PanelViewModelBase
{
    private readonly ControlSubmitDelegate _submit;
    private string _missionTitle = "NODATA:mission-clauses-not-read";
    private string _missionStatement = "NODATA:mission-clauses-not-read";
    private string _ssotRevision = "NODATA:no-revision";
    private string _ssotSha256 = "NODATA:no-hash";
    private double _totalWeightSum;
    private string _weightsNormalizedStatus = "NODATA:reward-weights-not-read";
    private string _newObjectiveTitle = string.Empty;

    public MissionSsotEditorViewModel(ControlSubmitDelegate submit)
        : base("NODATA:mission-clauses-not-read | SOURCE: mission_clauses + control.db")
    {
        _submit = submit;

        Objectives = new ObservableCollection<MissionObjectiveItem>();
        RewardWeights = new ObservableCollection<RewardWeightItem>();

        NormalizeWeightsCommand = new RelayCommand(ExecuteNormalizeWeights);
        CommitSsotCommand = new RelayCommand(ExecuteCommitSsot);
        AddObjectiveCommand = new RelayCommand(ExecuteAddObjective);
    }

    public ObservableCollection<MissionObjectiveItem> Objectives { get; }
    public ObservableCollection<RewardWeightItem> RewardWeights { get; }

    public string MissionTitle { get => _missionTitle; set => SetProperty(ref _missionTitle, value); }
    public string MissionStatement { get => _missionStatement; set => SetProperty(ref _missionStatement, value); }
    public string SsotRevision { get => _ssotRevision; set => SetProperty(ref _ssotRevision, value); }
    public string SsotSha256 { get => _ssotSha256; set => SetProperty(ref _ssotSha256, value); }
    public double TotalWeightSum { get => _totalWeightSum; set => SetProperty(ref _totalWeightSum, value); }
    public string WeightsNormalizedStatus { get => _weightsNormalizedStatus; set => SetProperty(ref _weightsNormalizedStatus, value); }
    public string NewObjectiveTitle { get => _newObjectiveTitle; set => SetProperty(ref _newObjectiveTitle, value); }

    public ICommand NormalizeWeightsCommand { get; }
    public ICommand CommitSsotCommand { get; }
    public ICommand AddObjectiveCommand { get; }

    private void RecalculateWeightSum()
    {
        double sum = 0.0;
        foreach (RewardWeightItem w in RewardWeights)
        {
            sum += w.Weight;
        }
        TotalWeightSum = Math.Round(sum, 3);
        if (RewardWeights.Count == 0)
        {
            WeightsNormalizedStatus = "NODATA:reward-weights-not-read";
            return;
        }
        WeightsNormalizedStatus = Math.Abs(TotalWeightSum - 1.0) <= 0.005
            ? $"operator weights sum = {TotalWeightSum:F3} (normalized)"
            : $"operator weights sum = {TotalWeightSum:F3} (unbalanced)";
    }

    private void ExecuteNormalizeWeights()
    {
        double sum = 0.0;
        foreach (RewardWeightItem w in RewardWeights) sum += w.Weight;
        if (sum <= 0.0001) return;
        foreach (RewardWeightItem w in RewardWeights)
        {
            w.Weight = Math.Round(w.Weight / sum, 3);
        }
        RecalculateWeightSum();
    }

    private void ExecuteCommitSsot()
    {
        string rcpt = _submit($"{{\"op\":\"mission_ssot_commit\",\"rev\":\"{SsotRevision}\",\"weight_sum\":{TotalWeightSum.ToString(CultureInfo.InvariantCulture)}}}");
        WeightsNormalizedStatus = rcpt;
    }

    private void ExecuteAddObjective()
    {
        if (string.IsNullOrWhiteSpace(NewObjectiveTitle)) return;
        Objectives.Add(new MissionObjectiveItem
        {
            ObjectiveId = $"OBJ-{Objectives.Count + 1:D2}",
            Title = NewObjectiveTitle.Trim(),
            MetricKey = "custom.objective",
            TargetThreshold = "operator-authored",
            Priority = "P1",
            Status = "OPERATOR-ADDED"
        });
        NewObjectiveTitle = string.Empty;
    }
}

// ============================================================================
// PANEL 7: 3D/4D Dyson KG Universe & Counterfactual Blast-Radius Inspector
// ============================================================================
public sealed class BlastNodeItem
{
    public uint Cid { get; init; }
    public string SymbolName { get; init; } = string.Empty;
    public int MitLayer { get; init; }
    public int HopDistance { get; init; }
    public string CouplingSeverity { get; init; } = string.Empty;
}

public sealed class MitLayerLegendItem
{
    public int Layer { get; init; }
    public string Name { get; init; } = string.Empty;
    public int NodeCount { get; init; }
    public string AccentHex { get; init; } = "#58D6FF";
}

public sealed class DysonKgInspectorViewModel : PanelViewModelBase
{
    public const int MaxImpactedNodes = 5000;

    private readonly ControlSubmitDelegate _submit;
    private readonly Func<uint, uint, uint[]> _blastQuery;
    private int _totalNodes;
    private int _visibleNodes;
    private string _renderFpsText = "NODATA:render-fps-not-measured";
    private int _guiVramMiB;
    private int _activeModelBeamsCount;
    private int _v49CouplingArcsCount;
    private uint _selectedCid;
    private string _selectedSymbolName = "NODATA:no-symbol-selected";
    private int _selectedMitLayer;
    private uint _blastRadiusHops = 1;
    private int _impactedNodeCount;
    private string _blastLatencyText = "NODATA:no-blast-query";
    private string _counterfactualPatchSpec = string.Empty;
    private string _counterfactualRiskText = "NODATA:no-counterfactual";
    private string _counterfactualVerdict = "NODATA:no-counterfactual";
    private ulong _lamportMinSeq;
    private ulong _lamportMaxSeq;
    private ulong _lamportScrubSeq;
    private string _scrubEventSummary = "NODATA:no-lamport-range";

    public event Action<uint>? BlastRadiusRequested;
    public event Action<float>? OrbitRequested;
    public event Action<ulong>? LamportScrubbed;

    public DysonKgInspectorViewModel(ControlSubmitDelegate submit, Func<uint, uint, uint[]> blastQuery)
        : base("NODATA:kg-not-attached | SOURCE: libcyber_harness.so harness_kg_query / harness_multihop_query")
    {
        _submit = submit;
        _blastQuery = blastQuery;
        KgBridge = new CockpitKgBridgeViewModel();

        MitLayers = new ObservableCollection<MitLayerLegendItem>();
        ImpactedNodes = new ObservableCollection<BlastNodeItem>();

        RunBlastRadiusCommand = new RelayCommand(ExecuteRunBlastRadius);
        RunCounterfactualCommand = new RelayCommand(ExecuteRunCounterfactual);
        OrbitLeftCommand = new RelayCommand(() => OrbitRequested?.Invoke(-0.18f));
        OrbitRightCommand = new RelayCommand(() => OrbitRequested?.Invoke(0.18f));
        StepLamportBackCommand = new RelayCommand(() =>
        {
            if (LamportScrubSeq > LamportMinSeq) LamportScrubSeq--;
        });
        StepLamportForwardCommand = new RelayCommand(() =>
        {
            if (LamportScrubSeq < LamportMaxSeq) LamportScrubSeq++;
        });
    }

    public ObservableCollection<MitLayerLegendItem> MitLayers { get; }
    public ObservableCollection<BlastNodeItem> ImpactedNodes { get; }

    /// <summary>Real KG/MAG/receipts/context/ingest snapshot produced by the
    /// C++ cyber::bridge adapter and polled as bounded JSON.</summary>
    public CockpitKgBridgeViewModel KgBridge { get; }

    public int TotalNodes { get => _totalNodes; set => SetProperty(ref _totalNodes, value); }
    public int VisibleNodes { get => _visibleNodes; set => SetProperty(ref _visibleNodes, value); }
    public string RenderFpsText { get => _renderFpsText; set => SetProperty(ref _renderFpsText, value); }
    public int GuiVramMiB { get => _guiVramMiB; set => SetProperty(ref _guiVramMiB, value); }
    public int ActiveModelBeamsCount { get => _activeModelBeamsCount; set => SetProperty(ref _activeModelBeamsCount, value); }
    public int V49CouplingArcsCount { get => _v49CouplingArcsCount; set => SetProperty(ref _v49CouplingArcsCount, value); }
    public uint SelectedCid { get => _selectedCid; set => SetProperty(ref _selectedCid, value); }
    public string SelectedSymbolName { get => _selectedSymbolName; set => SetProperty(ref _selectedSymbolName, value); }
    public int SelectedMitLayer { get => _selectedMitLayer; set => SetProperty(ref _selectedMitLayer, value); }
    public uint BlastRadiusHops { get => _blastRadiusHops; set => SetProperty(ref _blastRadiusHops, Math.Clamp(value, 1u, 8u)); }
    public int ImpactedNodeCount { get => _impactedNodeCount; set => SetProperty(ref _impactedNodeCount, value); }
    public string BlastLatencyText { get => _blastLatencyText; set => SetProperty(ref _blastLatencyText, value); }
    public string CounterfactualPatchSpec { get => _counterfactualPatchSpec; set => SetProperty(ref _counterfactualPatchSpec, value); }
    public string CounterfactualRiskText { get => _counterfactualRiskText; set => SetProperty(ref _counterfactualRiskText, value); }
    public string CounterfactualVerdict { get => _counterfactualVerdict; set => SetProperty(ref _counterfactualVerdict, value); }
    public ulong LamportMinSeq { get => _lamportMinSeq; set => SetProperty(ref _lamportMinSeq, value); }
    public ulong LamportMaxSeq { get => _lamportMaxSeq; set => SetProperty(ref _lamportMaxSeq, value); }

    public ulong LamportScrubSeq
    {
        get => _lamportScrubSeq;
        set
        {
            ulong clamped = Math.Clamp(value, LamportMinSeq, LamportMaxSeq);
            if (SetProperty(ref _lamportScrubSeq, clamped))
            {
                ScrubEventSummary = $"L={clamped} | NODATA:event-summary-not-read";
                LamportScrubbed?.Invoke(clamped);
            }
        }
    }

    public string ScrubEventSummary { get => _scrubEventSummary; set => SetProperty(ref _scrubEventSummary, value); }

    public ICommand RunBlastRadiusCommand { get; }
    public ICommand RunCounterfactualCommand { get; }
    public ICommand OrbitLeftCommand { get; }
    public ICommand OrbitRightCommand { get; }
    public ICommand StepLamportBackCommand { get; }
    public ICommand StepLamportForwardCommand { get; }

    private void ExecuteRunBlastRadius()
    {
        var sw = Stopwatch.StartNew();
        uint[] cids = _blastQuery(SelectedCid, BlastRadiusHops);
        sw.Stop();
        ImpactedNodes.Clear();
        if (cids.Length == 0)
        {
            ImpactedNodeCount = 0;
            BlastLatencyText = "NODATA:no-blast-result";
            return;
        }
        int limit = Math.Min(cids.Length, MaxImpactedNodes);
        for (int i = 0; i < limit; i++)
        {
            uint c = cids[i];
            ImpactedNodes.Add(new BlastNodeItem
            {
                Cid = c,
                SymbolName = i == 0 ? SelectedSymbolName : $"symbol_cid_{c}",
                MitLayer = (int)(c % 8u) + 1,
                HopDistance = i == 0 ? 0 : Math.Min((int)BlastRadiusHops, (i % (int)BlastRadiusHops) + 1),
                CouplingSeverity = i == 0 ? "ROOT" : (c % 5u == 0 ? "V49_CHECK" : "LOW")
            });
        }
        ImpactedNodeCount = limit;
        BlastLatencyText = $"{sw.Elapsed.TotalMilliseconds:F2} ms (measured, {limit} node(s))";
        BlastRadiusRequested?.Invoke(SelectedCid);
    }

    private void ExecuteRunCounterfactual()
    {
        string rcpt = _submit($"{{\"op\":\"kg_counterfactual\",\"root_cid\":{SelectedCid},\"hops\":{BlastRadiusHops}}}");
        CounterfactualRiskText = "NODATA:no-counterfactual-receipt";
        CounterfactualVerdict = rcpt;
    }
}

// ============================================================================
// PANEL 8: Non-LLM Cognitive Brain (MetaGNN, 40-Family Proofs, MAP-Elites, Antibodies)
// ============================================================================
public sealed class GnnSalienceItem
{
    public string NodeSymbol { get; init; } = string.Empty;
    public int MitLayer { get; init; }
    public double SalienceScore { get; init; }
    public int AttentionRank { get; init; }
    public string Reason { get; init; } = string.Empty;
}

public sealed class ProofFamilyNode
{
    public string FamilyId { get; init; } = string.Empty;
    public string FamilyName { get; init; } = string.Empty;
    public string Status { get; init; } = "NODATA:not-loaded";
    public int AxiomsChecked { get; init; }
    public double RuntimeMs { get; init; }
}

public sealed class MapElitesCellItem
{
    public string CellId { get; init; } = string.Empty;
    public string NicheLabel { get; init; } = string.Empty;
    public double Fitness { get; init; }
    public double Complexity { get; init; }
    public string PatchHash { get; init; } = string.Empty;
}

public sealed class CrashAntibodyItem
{
    public string AntibodyId { get; init; } = string.Empty;
    public string Signature { get; init; } = string.Empty;
    public int BlockedCount { get; init; }
    public ulong LastSeenSeq { get; init; }
    public string State { get; init; } = "NODATA:not-loaded";
}

public sealed class CognitiveBrainViewModel : PanelViewModelBase
{
    private readonly ControlSubmitDelegate _submit;
    private int _metaGnnEpoch;
    private string _metaGnnSalienceText = "NODATA:brain-snapshot-not-read";
    private int _proofFamiliesActive;
    private int _proofFamiliesVerified;
    private int _mapElitesFilledCells;
    private int _mapElitesTotalCells;
    private string _mapElitesQdText = "NODATA:brain-snapshot-not-read";
    private int _antibodiesActiveCount;
    private string _brainStatusSummary = "NODATA:brain-snapshot-not-read";

    public CognitiveBrainViewModel(ControlSubmitDelegate submit)
        : base("NODATA:brain-snapshot-not-read | SOURCE: cognitive brain snapshot (proofs, MAP-Elites, antibodies)")
    {
        _submit = submit;

        SalienceHeatmap = new ObservableCollection<GnnSalienceItem>();
        ProofTree = new ObservableCollection<ProofFamilyNode>();
        MapElitesArchive = new ObservableCollection<MapElitesCellItem>();
        CrashAntibodies = new ObservableCollection<CrashAntibodyItem>();

        RefreshBrainSnapshotCommand = new RelayCommand(ExecuteRefreshBrainSnapshot);
        PruneArchiveCommand = new RelayCommand(ExecutePruneArchive);
    }

    public ObservableCollection<GnnSalienceItem> SalienceHeatmap { get; }
    public ObservableCollection<ProofFamilyNode> ProofTree { get; }
    public ObservableCollection<MapElitesCellItem> MapElitesArchive { get; }
    public ObservableCollection<CrashAntibodyItem> CrashAntibodies { get; }

    public int MetaGnnEpoch { get => _metaGnnEpoch; set => SetProperty(ref _metaGnnEpoch, value); }
    public string MetaGnnSalienceText { get => _metaGnnSalienceText; set => SetProperty(ref _metaGnnSalienceText, value); }
    public int ProofFamiliesActive { get => _proofFamiliesActive; set => SetProperty(ref _proofFamiliesActive, value); }
    public int ProofFamiliesVerified { get => _proofFamiliesVerified; set => SetProperty(ref _proofFamiliesVerified, value); }
    public int MapElitesFilledCells { get => _mapElitesFilledCells; set => SetProperty(ref _mapElitesFilledCells, value); }
    public int MapElitesTotalCells { get => _mapElitesTotalCells; set => SetProperty(ref _mapElitesTotalCells, value); }
    public string MapElitesQdText { get => _mapElitesQdText; set => SetProperty(ref _mapElitesQdText, value); }
    public int AntibodiesActiveCount { get => _antibodiesActiveCount; set => SetProperty(ref _antibodiesActiveCount, value); }
    public string BrainStatusSummary { get => _brainStatusSummary; set => SetProperty(ref _brainStatusSummary, value); }

    public ICommand RefreshBrainSnapshotCommand { get; }
    public ICommand PruneArchiveCommand { get; }

    private void ExecuteRefreshBrainSnapshot()
    {
        string rcpt = _submit($"{{\"op\":\"brain_snapshot\",\"epoch\":{MetaGnnEpoch}}}");
        BrainStatusSummary = rcpt;
    }

    private void ExecutePruneArchive()
    {
        string rcpt = _submit("{\"op\":\"map_elites_prune\"}");
        BrainStatusSummary = rcpt;
    }
}

// ============================================================================
// PANEL 9: Anti-Sabotage Fortress (honeypots), Mull Mutation & Quarantine
// ============================================================================
public sealed class SabotageEventItem
{
    public string EventId { get; init; } = string.Empty;
    public ulong LamportSeq { get; init; }
    public string HoneypotName { get; init; } = string.Empty;
    public string ViolationCode { get; init; } = string.Empty;
    public string ActionTaken { get; init; } = string.Empty;
    public string SourceSlot { get; init; } = string.Empty;
}

public sealed class QuarantineItem : ObservableObject
{
    private string _state = "NODATA:not-loaded";

    public string QuarantineId { get; init; } = string.Empty;
    public string FilePath { get; init; } = string.Empty;
    public string DiffSummary { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public string QuarantinedAt { get; init; } = string.Empty;
    public bool CanUndo { get; init; }

    public string State
    {
        get => _state;
        set => SetProperty(ref _state, value);
    }
}

public sealed class AntiSabotageFortressViewModel : PanelViewModelBase
{
    private readonly ControlSubmitDelegate _submit;
    private int _honeypotsArmed;
    private int _honeypotsTotal;
    private string _honeypotSummary = "NODATA:fortress-tables-not-read";
    private int _sabotageBlocksTotal;
    private string _mullMutationKillRateText = "Mull Kill Rate: NODATA:mull-report-not-read";
    private string _providerHealthSummary = "NODATA:provider-health-not-probed";
    private QuarantineItem? _selectedQuarantineItem;
    private string _lastFortressReceipt = "NODATA:no-fortress-receipt";

    public AntiSabotageFortressViewModel(ControlSubmitDelegate submit)
        : base("NODATA:fortress-tables-not-read | SOURCE: fortress honeypot tables + control.db")
    {
        _submit = submit;

        SabotageBlocks = new ObservableCollection<SabotageEventItem>();
        QuarantineItems = new ObservableCollection<QuarantineItem>();

        RunHoneypotSweepCommand = new RelayCommand(ExecuteRunHoneypotSweep);
        RestoreQuarantinedCommand = new RelayCommand(ExecuteRestoreQuarantined);
        PurgeQuarantinedCommand = new RelayCommand(ExecutePurgeQuarantined);
        RunMullMutationAuditCommand = new RelayCommand(ExecuteRunMullMutationAudit);
    }

    public ObservableCollection<SabotageEventItem> SabotageBlocks { get; }
    public ObservableCollection<QuarantineItem> QuarantineItems { get; }

    public int HoneypotsArmed { get => _honeypotsArmed; set => SetProperty(ref _honeypotsArmed, value); }
    public int HoneypotsTotal { get => _honeypotsTotal; set => SetProperty(ref _honeypotsTotal, value); }
    public string HoneypotSummary { get => _honeypotSummary; set => SetProperty(ref _honeypotSummary, value); }
    public int SabotageBlocksTotal { get => _sabotageBlocksTotal; set => SetProperty(ref _sabotageBlocksTotal, value); }
    public string MullMutationKillRateText { get => _mullMutationKillRateText; set => SetProperty(ref _mullMutationKillRateText, value); }
    public string ProviderHealthSummary { get => _providerHealthSummary; set => SetProperty(ref _providerHealthSummary, value); }
    public QuarantineItem? SelectedQuarantineItem { get => _selectedQuarantineItem; set => SetProperty(ref _selectedQuarantineItem, value); }
    public string LastFortressReceipt { get => _lastFortressReceipt; set => SetProperty(ref _lastFortressReceipt, value); }

    public ICommand RunHoneypotSweepCommand { get; }
    public ICommand RestoreQuarantinedCommand { get; }
    public ICommand PurgeQuarantinedCommand { get; }
    public ICommand RunMullMutationAuditCommand { get; }

    private void ExecuteRunHoneypotSweep()
    {
        LastFortressReceipt = _submit("{\"op\":\"fortress_honeypot_sweep\"}");
        HoneypotSummary = LastFortressReceipt;
    }

    private void ExecuteRestoreQuarantined()
    {
        if (SelectedQuarantineItem == null || !SelectedQuarantineItem.CanUndo)
        {
            LastFortressReceipt = "NODATA:no-quarantine-selected";
            return;
        }
        SelectedQuarantineItem.State = "RESTORE_REQUESTED";
        LastFortressReceipt = _submit($"{{\"op\":\"quarantine_undo\",\"id\":\"{SelectedQuarantineItem.QuarantineId}\"}}");
    }

    private void ExecutePurgeQuarantined()
    {
        if (SelectedQuarantineItem == null)
        {
            LastFortressReceipt = "NODATA:no-quarantine-selected";
            return;
        }
        SelectedQuarantineItem.State = "PURGE_REQUESTED";
        LastFortressReceipt = _submit($"{{\"op\":\"quarantine_purge\",\"id\":\"{SelectedQuarantineItem.QuarantineId}\"}}");
    }

    private void ExecuteRunMullMutationAudit()
    {
        LastFortressReceipt = _submit("{\"op\":\"mull_mutation_audit\"}");
        MullMutationKillRateText = LastFortressReceipt;
    }
}

// ============================================================================
// PANEL 10: First-Run Project Onboarding (cyber init), LM Studio & Spinout Wizard
// ============================================================================
public sealed class OnboardingStepItem : ObservableObject
{
    private string _status = "NODATA:not-loaded";

    public int StepNumber { get; init; }
    public string Title { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;

    public string Status
    {
        get => _status;
        set => SetProperty(ref _status, value);
    }
}

public sealed class OnboardingSpinoutViewModel : PanelViewModelBase
{
    private readonly ControlSubmitDelegate _submit;
    private string _projectRepoPath = string.Empty;
    private string _detectedLanguagePack = string.Empty;
    private string _initStatus = "NODATA:no-project-selected";
    private string _lmStudioHost = "127.0.0.1:1234";
    private string _lmStudioDefaultModel = string.Empty;
    private int _lmStudioContextLen;
    private string _lmStudioConfigStatus = "NODATA:fleet-probe-not-wired";
    private string _spinoutOutputPath = string.Empty;
    private string _licenseMode = "NODATA:license-state-not-read";
    private bool _privateRemoteEnforced;
    private string _cutWireZeroLeakStatus = "NODATA:spinout-not-run";
    private string _spinoutStatus = "NODATA:spinout-not-run";

    public OnboardingSpinoutViewModel(ControlSubmitDelegate submit)
        : base("NODATA:no-project-selected | SOURCE: project.toml registry + .cyber/license")
    {
        _submit = submit;

        AvailableLanguagePacks = new ObservableCollection<string>
        {
            "cpp23-cmake",
            "dotnet10-avalonia12",
            "rust-cargo",
            "typescript-node",
            "go-mod"
        };

        InitChecklist = new ObservableCollection<OnboardingStepItem>();

        RunCyberInitCommand = new RelayCommand(ExecuteRunCyberInit);
        VerifyLmStudioSetupCommand = new RelayCommand(ExecuteVerifyLmStudioSetup);
        RunCommercialSpinoutCommand = new RelayCommand(ExecuteRunCommercialSpinout);
    }

    public ObservableCollection<string> AvailableLanguagePacks { get; }
    public ObservableCollection<OnboardingStepItem> InitChecklist { get; }

    public string ProjectRepoPath { get => _projectRepoPath; set => SetProperty(ref _projectRepoPath, value); }
    public string DetectedLanguagePack { get => _detectedLanguagePack; set => SetProperty(ref _detectedLanguagePack, value); }
    public string InitStatus { get => _initStatus; set => SetProperty(ref _initStatus, value); }
    public string LmStudioHost { get => _lmStudioHost; set => SetProperty(ref _lmStudioHost, value); }
    public string LmStudioDefaultModel { get => _lmStudioDefaultModel; set => SetProperty(ref _lmStudioDefaultModel, value); }
    public int LmStudioContextLen { get => _lmStudioContextLen; set => SetProperty(ref _lmStudioContextLen, Math.Clamp(value, 0, 262144)); }
    public string LmStudioConfigStatus { get => _lmStudioConfigStatus; set => SetProperty(ref _lmStudioConfigStatus, value); }
    public string SpinoutOutputPath { get => _spinoutOutputPath; set => SetProperty(ref _spinoutOutputPath, value); }
    public string LicenseMode { get => _licenseMode; set => SetProperty(ref _licenseMode, value); }
    public bool PrivateRemoteEnforced { get => _privateRemoteEnforced; set => SetProperty(ref _privateRemoteEnforced, value); }
    public string CutWireZeroLeakStatus { get => _cutWireZeroLeakStatus; set => SetProperty(ref _cutWireZeroLeakStatus, value); }
    public string SpinoutStatus { get => _spinoutStatus; set => SetProperty(ref _spinoutStatus, value); }

    public ICommand RunCyberInitCommand { get; }
    public ICommand VerifyLmStudioSetupCommand { get; }
    public ICommand RunCommercialSpinoutCommand { get; }

    private void ExecuteRunCyberInit()
    {
        string rcpt = _submit($"{{\"op\":\"cyber_init\",\"repo\":\"{ProjectRepoPath}\",\"pack\":\"{DetectedLanguagePack}\"}}");
        InitStatus = rcpt;
    }

    private void ExecuteVerifyLmStudioSetup()
    {
        string rcpt = _submit($"{{\"op\":\"lmstudio_verify\",\"host\":\"{LmStudioHost}\",\"model\":\"{LmStudioDefaultModel}\",\"ctx\":{LmStudioContextLen}}}");
        LmStudioConfigStatus = rcpt;
    }

    private void ExecuteRunCommercialSpinout()
    {
        string rcpt = _submit($"{{\"op\":\"cyber_export_product\",\"out\":\"{SpinoutOutputPath}\",\"license\":\"{LicenseMode}\",\"private_only\":{(PrivateRemoteEnforced ? "true" : "false")}}}");
        SpinoutStatus = rcpt;
    }
}

// ============================================================================
// PANEL 14: KG Bridge - real knowledge-graph / MAG / receipts / context / ingest
// snapshot produced by the C++ cyber::bridge adapter (bounded, NODATA-typed).
// ============================================================================
public sealed class KgBridgeNodeRow
{
    public string Id { get; init; } = string.Empty;
    public string Kind { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public int Degree { get; init; }
    public string DegreeText => Degree.ToString(CultureInfo.InvariantCulture);
}

public sealed class KgBridgeBudgetRow
{
    public string Name { get; init; } = string.Empty;
    public ulong Value { get; init; }
    public double Percent { get; init; }
    public string ValueText => Value.ToString(CultureInfo.InvariantCulture);
}

public sealed class CockpitKgBridgeViewModel : PanelViewModelBase
{
    public const int MaxTopNodes = 20;
    public const long MaxSnapshotBytes = 8L * 1024 * 1024;

    private string _snapshotPath = string.Empty;
    private string _summary = "NODATA:snapshot-absent";
    private string _nodeCountText = Nodata.NotInstrumented;
    private string _edgeCountText = Nodata.NotInstrumented;
    private string _truncationText = Nodata.NotInstrumented;
    private string _shaText = Nodata.NoReceipt;
    private string _ingestSummary = Nodata.NotInstrumented;
    private string _magSummary = Nodata.NotInstrumented;

    public CockpitKgBridgeViewModel()
        : base("NODATA:snapshot-absent | SOURCE: cyber::bridge snapshot ($CYBER_COCKPIT_SNAPSHOT)")
    {
        TopNodes = new ObservableCollection<KgBridgeNodeRow>();
        Receipts = new ObservableCollection<string>();
        ContextBudget = new ObservableCollection<KgBridgeBudgetRow>();
        NodataLines = new ObservableCollection<string>();
        RefreshCommand = new RelayCommand(() => Refresh(null));
    }

    public ObservableCollection<KgBridgeNodeRow> TopNodes { get; }
    public ObservableCollection<string> Receipts { get; }
    public ObservableCollection<KgBridgeBudgetRow> ContextBudget { get; }
    public ObservableCollection<string> NodataLines { get; }
    public ICommand RefreshCommand { get; }

    public string SnapshotPath { get => _snapshotPath; private set => SetProperty(ref _snapshotPath, value); }
    public string Summary { get => _summary; private set => SetProperty(ref _summary, value); }
    public string NodeCountText { get => _nodeCountText; private set => SetProperty(ref _nodeCountText, value); }
    public string EdgeCountText { get => _edgeCountText; private set => SetProperty(ref _edgeCountText, value); }
    public string TruncationText { get => _truncationText; private set => SetProperty(ref _truncationText, value); }
    public string ShaText { get => _shaText; private set => SetProperty(ref _shaText, value); }
    public string IngestSummary { get => _ingestSummary; private set => SetProperty(ref _ingestSummary, value); }
    public string MagSummary { get => _magSummary; private set => SetProperty(ref _magSummary, value); }

    /// <summary>Explicit path, else $CYBER_COCKPIT_SNAPSHOT, else the repo's
    /// .cyber/cockpit/kg_snapshot.json. Nothing is guessed beyond that.</summary>
    public static string? ResolvePath(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            return explicitPath;
        }
        string? env = Environment.GetEnvironmentVariable("CYBER_COCKPIT_SNAPSHOT");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return env;
        }
        string root = TelemetryRefreshService.ResolveRepoRoot();
        return string.IsNullOrWhiteSpace(root) ? null : Path.Combine(root, ".cyber", "cockpit", "kg_snapshot.json");
    }

    public void Refresh(string? path)
    {
        string? resolved = ResolvePath(path);
        if (resolved == null)
        {
            Apply(CockpitBridgeSnapshot.Absent(string.Empty, CockpitBridgeSnapshot.NodataAbsent));
            return;
        }
        Apply(CockpitBridgeSnapshot.ReadFile(resolved, MaxSnapshotBytes));
    }

    private void Apply(CockpitBridgeSnapshot snapshot)
    {
        SnapshotPath = snapshot.SourcePath;
        SetSource(
            snapshot.State == "LIVE" ? SourceStatus.Live :
            snapshot.State.StartsWith("ERROR", StringComparison.Ordinal) ? SourceStatus.Error : SourceStatus.NoData,
            $"cyber::bridge snapshot ({snapshot.State})");

        NodeCountText = snapshot.Nodes.Count.ToString(CultureInfo.InvariantCulture);
        EdgeCountText = snapshot.Edges.Count.ToString(CultureInfo.InvariantCulture);
        TruncationText = snapshot.Truncated
            ? "TRUNCATED (caps applied; dropped counts below)"
            : "complete (no cap applied)";
        ShaText = snapshot.Sha256.Length > 16 ? snapshot.Sha256[..16] : snapshot.Sha256;
        Summary = $"{NodeCountText} node(s) / {EdgeCountText} edge(s) / {snapshot.Receipts.Count} receipt(s)";

        var magParts = new List<string>();
        foreach (KeyValuePair<string, string> kv in snapshot.Mag)
        {
            magParts.Add($"{kv.Key}={kv.Value}");
        }
        MagSummary = magParts.Count == 0 ? "NODATA:mag-absent" : string.Join(" ", magParts);

        var ingestParts = new List<string>();
        foreach (KeyValuePair<string, ulong> kv in snapshot.Ingest)
        {
            ingestParts.Add($"{kv.Key}={kv.Value.ToString(CultureInfo.InvariantCulture)}");
        }
        IngestSummary = ingestParts.Count == 0 ? "NODATA:ingest-absent" : string.Join(" ", ingestParts);

        TopNodes.Clear();
        foreach (KgBridgeNodeRow row in RankTopNodes(snapshot))
        {
            TopNodes.Add(row);
        }

        Receipts.Clear();
        foreach (string receipt in snapshot.Receipts)
        {
            Receipts.Add(receipt);
        }

        ContextBudget.Clear();
        ulong max = 0;
        foreach (KeyValuePair<string, ulong> kv in snapshot.ContextBudget)
        {
            max = Math.Max(max, kv.Value);
        }
        foreach (KeyValuePair<string, ulong> kv in snapshot.ContextBudget)
        {
            ContextBudget.Add(new KgBridgeBudgetRow
            {
                Name = kv.Key,
                Value = kv.Value,
                Percent = max == 0 ? 0.0 : (100.0 * kv.Value) / max
            });
        }

        NodataLines.Clear();
        foreach (string line in snapshot.Nodata)
        {
            NodataLines.Add(line);
        }
        foreach (KeyValuePair<string, ulong> kv in snapshot.Dropped)
        {
            NodataLines.Add($"DROPPED {kv.Key}={kv.Value.ToString(CultureInfo.InvariantCulture)}");
        }
    }

    private static IEnumerable<KgBridgeNodeRow> RankTopNodes(CockpitBridgeSnapshot snapshot)
    {
        var degree = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (CockpitKgEdge edge in snapshot.Edges)
        {
            degree.TryGetValue(edge.From, out int from);
            degree[edge.From] = from + 1;
            degree.TryGetValue(edge.To, out int to);
            degree[edge.To] = to + 1;
        }
        var rows = new List<KgBridgeNodeRow>(snapshot.Nodes.Count);
        foreach (CockpitKgNode node in snapshot.Nodes)
        {
            degree.TryGetValue(node.Id, out int d);
            rows.Add(new KgBridgeNodeRow
            {
                Id = node.Id,
                Kind = node.Kind,
                Label = node.Label,
                Degree = d
            });
        }
        rows.Sort((a, b) =>
        {
            int byDegree = b.Degree.CompareTo(a.Degree);
            return byDegree != 0 ? byDegree : string.CompareOrdinal(a.Id, b.Id);
        });
        return rows.Count <= MaxTopNodes ? rows : rows.GetRange(0, MaxTopNodes);
    }
}

// ============================================================================
// PANEL 15: Wave-9 backend-backed snapshot areas - seal census, discovery,
// prerequisites, goals, plans, synthesis attempts, tunables and providers.
// Every row comes from the C++ cyber::bridge snapshot; a missing field is a
// typed NODATA string, never a fabricated value.
// ============================================================================
public sealed class SnapshotPanelsViewModel : PanelViewModelBase
{
    public const long MaxSnapshotBytes = 8L * 1024 * 1024;

    private string _sealSummary = "NODATA:seal-absent";
    private string _discoverySummary = "NODATA:discovery-absent";
    private string _prerequisiteSummary = "NODATA:prerequisites-absent";
    private string _providerSummary = "NODATA:providers-absent";
    private string _providerReason = "NODATA:selection-not-run";
    private string _providerFailoverText = "NODATA:failover-absent";

    public SnapshotPanelsViewModel()
        : base("NODATA:snapshot-absent | SOURCE: cyber::bridge snapshot ($CYBER_COCKPIT_SNAPSHOT)")
    {
        SealReasons = new ObservableCollection<SnapshotCounterRow>();
        Goals = new ObservableCollection<SnapshotCounterRow>();
        Plans = new ObservableCollection<SnapshotCounterRow>();
        Synthesis = new ObservableCollection<SynthesisAttemptRow>();
        Tunables = new ObservableCollection<TunableRow>();
        Providers = new ObservableCollection<ProviderRow>();
        NodataLines = new ObservableCollection<string>();
        RefreshCommand = new RelayCommand(() => Refresh(null));
    }

    public ObservableCollection<SnapshotCounterRow> SealReasons { get; }
    public ObservableCollection<SnapshotCounterRow> Goals { get; }
    public ObservableCollection<SnapshotCounterRow> Plans { get; }
    public ObservableCollection<SynthesisAttemptRow> Synthesis { get; }
    public ObservableCollection<TunableRow> Tunables { get; }
    public ObservableCollection<ProviderRow> Providers { get; }
    public ObservableCollection<string> NodataLines { get; }
    public ICommand RefreshCommand { get; }

    public string SealSummary { get => _sealSummary; private set => SetProperty(ref _sealSummary, value); }
    public string DiscoverySummary { get => _discoverySummary; private set => SetProperty(ref _discoverySummary, value); }
    public string PrerequisiteSummary { get => _prerequisiteSummary; private set => SetProperty(ref _prerequisiteSummary, value); }
    public string ProviderSummary { get => _providerSummary; private set => SetProperty(ref _providerSummary, value); }
    public string ProviderReason { get => _providerReason; private set => SetProperty(ref _providerReason, value); }
    public string ProviderFailoverText { get => _providerFailoverText; private set => SetProperty(ref _providerFailoverText, value); }

    public void Refresh(string? path)
    {
        string? resolved = CockpitKgBridgeViewModel.ResolvePath(path);
        if (resolved == null)
        {
            Apply(CockpitPanelsSnapshot.Absent(string.Empty, CockpitPanelsSnapshot.NodataAbsent));
            return;
        }
        Apply(CockpitPanelsSnapshot.ReadFile(resolved, MaxSnapshotBytes));
    }

    public void Apply(CockpitPanelsSnapshot snapshot)
    {
        SetSource(
            snapshot.State == "LIVE" ? SourceStatus.Live :
            snapshot.State.StartsWith("ERROR", StringComparison.Ordinal) ? SourceStatus.Error : SourceStatus.NoData,
            $"cyber::bridge snapshot panels ({snapshot.State})");

        SealSummary =
            $"rate={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Seal, "seal_rate")} " +
            $"sealed={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Seal, "sealed")}/" +
            $"{CockpitPanelsSnapshot.ValueOrNoData(snapshot.Seal, "cycles")} " +
            $"refused={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Seal, "refused")} " +
            $"truncated={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Seal, "truncated")}";
        SealReasons.Clear();
        foreach (KeyValuePair<string, string> kv in snapshot.Seal)
        {
            const string prefix = "per_reason:";
            if (kv.Key.StartsWith(prefix, StringComparison.Ordinal))
            {
                SealReasons.Add(new SnapshotCounterRow
                {
                    Name = kv.Key[prefix.Length..],
                    ValueText = kv.Value
                });
            }
        }

        DiscoverySummary =
            $"hypotheses={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Discovery, "hypotheses")} " +
            $"winner={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Discovery, "winner")} " +
            $"fitness={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Discovery, "winner_fitness")}";
        PrerequisiteSummary =
            $"created={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Prerequisites, "created")} " +
            $"resumed={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Prerequisites, "resumed")} " +
            $"parked={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Prerequisites, "parked")}";

        Replace(Goals, snapshot.Goals);
        Replace(Plans, snapshot.Plans);

        Synthesis.Clear();
        foreach (SynthesisAttemptRow row in snapshot.Synthesis)
        {
            Synthesis.Add(row);
        }
        Tunables.Clear();
        foreach (TunableRow row in snapshot.Tunables)
        {
            Tunables.Add(row);
        }
        Providers.Clear();
        foreach (ProviderRow row in snapshot.ProviderRows)
        {
            Providers.Add(row);
        }

        ProviderSummary = $"selected={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Providers, "selected")} " +
                          $"state={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Providers, "state")}";
        ProviderReason = CockpitPanelsSnapshot.ValueOrNoData(snapshot.Providers, "reason");
        ProviderFailoverText = snapshot.ProviderFailover.Count == 0
            ? "NODATA:failover-absent"
            : string.Join(" -> ", snapshot.ProviderFailover);

        NodataLines.Clear();
        foreach (string line in snapshot.Nodata)
        {
            NodataLines.Add(line);
        }
    }

    private static void Replace(ObservableCollection<SnapshotCounterRow> target,
                                IReadOnlyList<SnapshotCounterRow> rows)
    {
        target.Clear();
        foreach (SnapshotCounterRow row in rows)
        {
            target.Add(row);
        }
    }
}

// ============================================================================
// COSMIC COCKPIT: operator inbox (read-only SQLite), active-lane nodes, palette.
// Every row is file/DB backed; an absent source is a typed NODATA chip.
// ============================================================================
public sealed class OperatorInboxQuestion
{
    public string Id { get; init; } = string.Empty;
    public string Text { get; init; } = string.Empty;
    public string Project { get; init; } = string.Empty;
    public string PriorityText { get; init; } = string.Empty;
    public string AskedText { get; init; } = string.Empty;
    public string State { get; init; } = "open";
}

/// <summary>
/// Read-only view of the harness operator inbox (SQLite questions table). The connection
/// is opened with Mode=ReadOnly + query_only so a cockpit refresh can never mutate the
/// database, its -wal or its -shm. The 2 Hz pulse is a presentation cadence driven by the
/// cockpit tick, not telemetry: it stops whenever there is no pending question.
/// </summary>
public sealed class OperatorInboxViewModel : PanelViewModelBase
{
    public const int MaxQuestions = 8;
    private const long PulsePeriodMs = 500; // 2 Hz

    private readonly string? _explicitPath;
    private readonly ObservableCollection<OperatorInboxQuestion> _questions = new();
    private readonly Avalonia.Threading.DispatcherTimer _pulseTimer;
    private bool _pulseOn;
    private long _lastPulseMs;
    private string _countText = "NODATA:operator-inbox-absent";
    private string _walStampText = "NODATA:wal-not-observed";
    private string? _stampPath;
    private long _stampTicks = -1;
    private long _stampLength = -1;

    public OperatorInboxViewModel(string? explicitPath = null)
        : base("NODATA:operator-inbox-absent | SOURCE: .cyber/operator_inbox.db (questions)")
    {
        _explicitPath = explicitPath;
        RefreshCommand = new RelayCommand(() => Refresh(null));
        // Presentation cadence only: exactly 2 Hz while a question is pending.
        _pulseTimer = new Avalonia.Threading.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(PulsePeriodMs) };
        _pulseTimer.Tick += (_, _) =>
        {
            PulseOn = !PulseOn;
            OnPropertyChanged(nameof(PulseGlyph));
        };
    }

    public ObservableCollection<OperatorInboxQuestion> Questions => _questions;
    public ICommand RefreshCommand { get; }
    public bool HasQuestions => _questions.Count > 0;
    public bool PulseOn { get => _pulseOn; private set => SetProperty(ref _pulseOn, value); }
    public string PulseGlyph => !HasQuestions ? "NODATA" : (PulseOn ? "●" : "○");
    public string CountText { get => _countText; private set => SetProperty(ref _countText, value); }
    public string WalStampText { get => _walStampText; private set => SetProperty(ref _walStampText, value); }

    public static string? ResolvePath(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            return explicitPath;
        }
        string? env = Environment.GetEnvironmentVariable("CYBER_OPERATOR_INBOX");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return env;
        }
        string root = TelemetryRefreshService.ResolveRepoRoot();
        return string.IsNullOrWhiteSpace(root) ? null : Path.Combine(root, ".cyber", "operator_inbox.db");
    }

    /// <summary>Advances the 2 Hz question pulse. Called from the cockpit tick with a
    /// monotonic millisecond clock; no timer is allocated per question.</summary>
    public void Pulse(long nowMs)
    {
        if (!HasQuestions)
        {
            if (PulseOn)
            {
                PulseOn = false;
                OnPropertyChanged(nameof(PulseGlyph));
            }
            return;
        }
        if (nowMs - _lastPulseMs < PulsePeriodMs)
        {
            return;
        }
        _lastPulseMs = nowMs;
        PulseOn = !PulseOn;
        OnPropertyChanged(nameof(PulseGlyph));
    }

    public void Refresh(string? path)
    {
        string? resolved = ResolvePath(path ?? _explicitPath);
        if (resolved == null || !File.Exists(resolved))
        {
            _stampPath = null;
            _questions.Clear();
            CountText = "NODATA:operator-inbox-absent";
            WalStampText = "NODATA:wal-not-observed";
            SetSource(SourceStatus.NoData, $"operator-inbox-absent | SOURCE: {resolved ?? "(unset)"}");
            OnPropertyChanged(nameof(HasQuestions));
            OnPropertyChanged(nameof(PulseGlyph));
            SyncPulseTimer();
            return;
        }

        try
        {
            var info = new FileInfo(resolved);
            long ticks = info.LastWriteTimeUtc.Ticks;
            long length = info.Length;
            // WAL commits do not touch the main DB file: fold the -wal stamp in so a
            // new question is observed without waiting for a checkpoint.
            var wal = new FileInfo(resolved + "-wal");
            if (wal.Exists)
            {
                ticks = Math.Max(ticks, wal.LastWriteTimeUtc.Ticks);
                length += wal.Length;
            }
            if (_stampPath == resolved && ticks == _stampTicks && length == _stampLength)
            {
                return;
            }

            long walBefore = StampTicks(resolved + "-wal");
            long shmBefore = StampTicks(resolved + "-shm");

            var rows = new List<OperatorInboxQuestion>();
            using (var connection = new SqliteConnection($"Data Source={resolved};Mode=ReadOnly;Pooling=false"))
            {
                connection.Open();
                using SqliteCommand pragma = connection.CreateCommand();
                pragma.CommandText = "PRAGMA query_only=ON; PRAGMA busy_timeout=250;";
                pragma.ExecuteNonQuery();
                using SqliteCommand cmd = connection.CreateCommand();
                cmd.CommandText =
                    "SELECT id, text, project, priority, asked_ns, state FROM questions " +
                    "WHERE state = 'open' ORDER BY priority DESC, asked_ns ASC LIMIT $limit";
                cmd.Parameters.AddWithValue("$limit", MaxQuestions);
                using SqliteDataReader reader = cmd.ExecuteReader();
                while (reader.Read())
                {
                    rows.Add(new OperatorInboxQuestion
                    {
                        Id = reader.IsDBNull(0) ? string.Empty : reader.GetString(0),
                        Text = reader.IsDBNull(1) ? string.Empty : reader.GetString(1),
                        Project = reader.IsDBNull(2) ? string.Empty : reader.GetString(2),
                        PriorityText = reader.IsDBNull(3) ? "p0" : $"p{reader.GetInt64(3)}",
                        AskedText = reader.IsDBNull(4) ? "NODATA:asked-ns" : FormatAsked(reader.GetInt64(4)),
                        State = reader.IsDBNull(5) ? "open" : reader.GetString(5)
                    });
                }
            }

            long walAfter = StampTicks(resolved + "-wal");
            long shmAfter = StampTicks(resolved + "-shm");
            WalStampText = walBefore == walAfter && shmBefore == shmAfter
                ? "wal/shm mtime unchanged (Mode=ReadOnly)"
                : "ERROR:wal-or-shm-mtime-mutated";

            _stampPath = resolved;
            _stampTicks = ticks;
            _stampLength = length;

            _questions.Clear();
            foreach (OperatorInboxQuestion row in rows)
            {
                _questions.Add(row);
            }
            CountText = $"{_questions.Count} open question(s)";
            SetSource(
                WalStampText.StartsWith("ERROR", StringComparison.Ordinal) ? SourceStatus.Error : SourceStatus.Live,
                $"{resolved} | {_questions.Count} open");
            if (_questions.Count == 0)
            {
                CountText = "LIVE:0 open question(s)";
            }
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException)
        {
            _stampPath = null;
            _questions.Clear();
            CountText = "ERROR:operator-inbox-read-failed";
            WalStampText = "NODATA:wal-not-observed";
            SetSource(SourceStatus.Error, $"operator-inbox-read-failed: {ex.Message}");
        }
        OnPropertyChanged(nameof(HasQuestions));
        OnPropertyChanged(nameof(PulseGlyph));
        SyncPulseTimer();
    }

    private void SyncPulseTimer()
    {
        bool shouldRun = HasQuestions;
        if (_pulseTimer.IsEnabled != shouldRun)
        {
            _pulseTimer.IsEnabled = shouldRun;
        }
        if (!shouldRun && PulseOn)
        {
            PulseOn = false;
            OnPropertyChanged(nameof(PulseGlyph));
        }
    }

    private static long StampTicks(string path)
    {
        try
        {
            return File.Exists(path) ? File.GetLastWriteTimeUtc(path).Ticks : -1;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return -2;
        }
        catch (ArgumentException)
        {
            return -3;
        }
    }

    private static string FormatAsked(long askedNs)
    {
        if (askedNs <= 0)
        {
            return "NODATA:asked-ns";
        }
        long ms = askedNs / 1_000_000;
        try
        {
            return DateTimeOffset.FromUnixTimeMilliseconds(ms).ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        }
        catch (ArgumentOutOfRangeException)
        {
            return "NODATA:asked-ns-range";
        }
    }
}

/// <summary>One active lane diamond on the Dyson canvas. Position is deterministic
/// layout; activity and frame counts come only from the telemetry ring.</summary>
public sealed class LaneNodeItem : ObservableObject
{
    private bool _isActive;
    private int _frames;

    public string PhaseId { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public double X { get; init; }
    public double Y { get; init; }

    public bool IsActive { get => _isActive; set => SetProperty(ref _isActive, value); }
    public int Frames
    {
        get => _frames;
        set
        {
            if (SetProperty(ref _frames, value))
            {
                OnPropertyChanged(nameof(StatusText));
            }
        }
    }

    public string StatusText => IsActive ? $"{PhaseId} · {Label} · n={Frames}" : $"{PhaseId} · NODATA:no-frames";
}

/// <summary>One entry in the Cmd+K command palette. Static operator grammar, never
/// telemetry: selecting one only fills the omnibox.</summary>
public sealed class PaletteCommand
{
    public string Command { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
}
