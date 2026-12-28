using System;
using CyberMissionControl.Interop;

namespace CyberMissionControl.ViewModels;

/// <summary>
/// Observable collection with a single-notification bulk replace. Bound lists would
/// otherwise receive one CollectionChanged per frame; ReplaceAll raises one Reset per
/// poll instead, so UI work is per-poll rather than per-frame.
/// </summary>
public sealed class BatchObservableCollection<T> : System.Collections.ObjectModel.ObservableCollection<T>
{
    public void ReplaceAll(System.Collections.Generic.IReadOnlyList<T> items)
    {
        Items.Clear();
        for (int i = 0; i < items.Count; i++)
        {
            Items.Add(items[i]);
        }
        OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs("Count"));
        OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new System.Collections.Specialized.NotifyCollectionChangedEventArgs(
            System.Collections.Specialized.NotifyCollectionChangedAction.Reset));
    }
}

public sealed class TelemetryFrameRow
{
    public ulong LamportSeq { get; init; }
    public string Timestamp { get; init; } = string.Empty;
    public string EventKind { get; init; } = string.Empty;
    public string Flags { get; init; } = string.Empty;
    public uint SourceCid { get; init; }
    public uint TargetCid { get; init; }
    public long MetricQ16 { get; init; }
    public double Metric { get; init; }

    public string Summary =>
        $"L={LamportSeq} {Timestamp} {EventKind} flags=[{Flags}] src={SourceCid} dst={TargetCid} metric={Metric:F3} (q16={MetricQ16})";
}

public sealed class PhaseActivityRow : ObservableObject
{
    private int _frames;
    private string _status = "NO FRAMES";

    public string PhaseId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public int[] EventKinds { get; init; } = Array.Empty<int>();
    public string Mapping { get; init; } = string.Empty;

    public int Frames => _frames;

    public string Status => _status;

    public void AddFrames(int count)
    {
        if (count == 0)
        {
            return;
        }
        _frames += count;
        _status = $"ACTIVE ({_frames} frame{(_frames == 1 ? string.Empty : "s")})";
        OnPropertyChanged(nameof(Frames));
        OnPropertyChanged(nameof(Status));
    }

    public void SetStatus(string status)
    {
        _status = status;
        OnPropertyChanged(nameof(Status));
    }
}

/// <summary>
/// Honest live-telemetry projection of the SPSC ring. Every value shown is derived from
/// a real CyberTelemetryFrame or is an explicit NODATA reason. Nothing is pre-seeded.
/// The recent-frame list is capped so memory stays bounded for an unbounded stream.
/// </summary>
public sealed class LiveTelemetryViewModel : ObservableObject
{
    public const int MaxRecentFrames = 200;

    /// <summary>Rows actually bound to the list control. The model keeps the full
    /// <see cref="MaxRecentFrames"/> history; the view is bounded so per-update UI work
    /// stays small under a busy ring.</summary>
    public const int MaxDisplayFrames = 8;

    private const int MaxNoDataReasons = 16;

    private readonly int[] _eventCounts = new int[8];
    private readonly int[] _phaseFrameDelta = new int[7];
    private readonly int[] _kindToPhase = new int[8];
    private readonly System.Collections.Generic.List<string> _pendingReasons = new(MaxNoDataReasons);
    private readonly System.Collections.Generic.List<TelemetryFrameRow> _recent = new(MaxRecentFrames);
    private ulong _lastHead;
    private ulong _lastTail;
    private ulong _lastCursor;
    private bool _countersValid;
    private bool _recentDirty;
    private int _recentPublishCountdown;
    private ulong _recentPublishedTotal;
    private ulong _framesConsumed;
    private ulong _latestLamport;
    private string _daemonStatus = "NODATA:daemon-unreachable";
    private string _sourceLine = "NO RING ATTACHED";
    private string _ringCounters = "head=-- tail=-- pending=--";
    private string _latestFrameSummary = "NODATA:no-frames-yet";
    private string _totalsSummary = "PHASE=0 SEAL=0 SABOTAGE=0 BEAM=0 BLAST=0 MUTATION=0 QUENCH=0";
    private string _panelText = string.Empty;
    private string _statusLine = "DAEMON: NODATA:daemon-unreachable | frames=0 | lastL=0 | NODATA=0";

    public LiveTelemetryViewModel()
    {
        Phases = new[]
        {
            NewPhase("P0", "Intake & Scope Lock", Array.Empty<int>(), "no event kind maps to intake"),
            NewPhase("P1", "KG Slice & Grounding", new[] { 5 }, "BLAST_WAVE"),
            NewPhase("P2", "Hypothesis & Proof Plan", Array.Empty<int>(), "no event kind maps to planning"),
            NewPhase("P3", "Patch & Sandboxed Build", new[] { 4 }, "MODEL_BEAM"),
            NewPhase("P4", "Verification & TOST Gate", new[] { 6, 7 }, "MUTATION|PLASMA_QUENCH"),
            NewPhase("P5", "Adversarial & Mull Audit", new[] { 3 }, "SABOTAGE_BLOCK"),
            NewPhase("P6", "Seal & Lamport Commit", new[] { 2 }, "SEAL")
        };
        for (int i = 0; i < _kindToPhase.Length; i++)
        {
            _kindToPhase[i] = -1;
        }
        for (int p = 0; p < Phases.Length; p++)
        {
            foreach (int kind in Phases[p].EventKinds)
            {
                if (kind is >= 1 and <= 7)
                {
                    _kindToPhase[kind] = p;
                }
            }
            if (Phases[p].EventKinds.Length == 0)
            {
                Phases[p].SetStatus("NODATA:phase-id-not-in-frame-abi");
            }
        }
        RebuildPanelText();
    }

    public PhaseActivityRow[] Phases { get; }

    /// <summary>Full bounded history (model side, not bound to a control).</summary>
    public BatchObservableCollection<TelemetryFrameRow> RecentFrames { get; } = new();

    /// <summary>Bounded list the ListBox binds to; updated incrementally, at most once
    /// per second, so the control is not re-realized on every poll.</summary>
    public System.Collections.ObjectModel.ObservableCollection<TelemetryFrameRow> RecentFramesDisplay { get; } = new();

    public System.Collections.ObjectModel.ObservableCollection<string> NoDataReasons { get; } =
        new System.Collections.ObjectModel.ObservableCollection<string>();

    public string DaemonStatus
    {
        get => _daemonStatus;
        private set => SetProperty(ref _daemonStatus, value);
    }

    public string SourceLine
    {
        get => _sourceLine;
        private set => SetProperty(ref _sourceLine, value);
    }

    public string RingCounters
    {
        get => _ringCounters;
        private set => SetProperty(ref _ringCounters, value);
    }

    public string LatestFrameSummary
    {
        get => _latestFrameSummary;
        private set => SetProperty(ref _latestFrameSummary, value);
    }

    public string TotalsSummary
    {
        get => _totalsSummary;
        private set => SetProperty(ref _totalsSummary, value);
    }

    public ulong FramesConsumed => _framesConsumed;

    public ulong LatestLamportSeq => _latestLamport;

    public string PanelText
    {
        get => _panelText;
        private set => SetProperty(ref _panelText, value);
    }

    /// <summary>
    /// One-line always-visible summary (daemon state, frames consumed, last Lamport,
    /// NODATA count). It is populated in the constructor, before the first poll, so the
    /// window is never blank even if the timer has not ticked yet.
    /// </summary>
    public string StatusLine
    {
        get => _statusLine;
        private set => SetProperty(ref _statusLine, value);
    }

    /// <summary>
    /// Applies one poll. Every observable property is compared before it is raised, the
    /// NODATA list is only rewritten when its contents actually change, phase rows get
    /// one update per poll (not one per frame), and the panel text is rebuilt only when
    /// something changed. An idle tick therefore does no collection churn and no render.
    /// </summary>
    public void Apply(TelemetryPollSnapshot snapshot)
    {
        bool dirty = false;
        _pendingReasons.Clear();

        if (!snapshot.RingPresent)
        {
            dirty |= SetProperty(ref _daemonStatus, "NODATA:daemon-unreachable", nameof(DaemonStatus));
            dirty |= SetProperty(ref _sourceLine, "NO RING: " + snapshot.RingPath, nameof(SourceLine));
            dirty |= SetProperty(ref _ringCounters, "head=-- tail=-- pending=--", nameof(RingCounters));
            _countersValid = false;
            AddNoData("daemon-unreachable: ring absent at " + snapshot.RingPath);
            if (!string.IsNullOrEmpty(snapshot.Error))
            {
                AddNoData("ring-open: " + snapshot.Error);
            }
        }
        else
        {
            dirty |= SetProperty(ref _sourceLine, $"RING {snapshot.RingPath} [{snapshot.RingMode}]", nameof(SourceLine));
            if (!_countersValid || snapshot.Head != _lastHead || snapshot.Tail != _lastTail || snapshot.Cursor != _lastCursor)
            {
                _lastHead = snapshot.Head;
                _lastTail = snapshot.Tail;
                _lastCursor = snapshot.Cursor;
                _countersValid = true;
                dirty |= SetProperty(
                    ref _ringCounters,
                    $"head={snapshot.Head} tail={snapshot.Tail} cursor={snapshot.Cursor} pending={snapshot.Pending}",
                    nameof(RingCounters));
            }

            if (snapshot.Count > 0)
            {
                string status = snapshot.Backpressured
                    ? $"REACHABLE / BACKPRESSURE (pending={snapshot.Pending}, budget={snapshot.FrameBudget}/poll)"
                    : "REACHABLE (ring frames observed)";
                dirty |= SetProperty(ref _daemonStatus, status, nameof(DaemonStatus));
            }
            else if (snapshot.Head == snapshot.Cursor)
            {
                if (_framesConsumed > 0)
                {
                    dirty |= SetProperty(ref _daemonStatus, $"ATTACHED / IDLE (last L={_latestLamport})", nameof(DaemonStatus));
                }
                else
                {
                    dirty |= SetProperty(ref _daemonStatus, "ATTACHED / NO FRAMES", nameof(DaemonStatus));
                    AddNoData("no-frames-yet: ring is empty (head == cursor)");
                }
            }
            else
            {
                dirty |= SetProperty(ref _daemonStatus, "ATTACHED / NO NEW FRAMES", nameof(DaemonStatus));
                AddNoData("no-new-frames: producer has not advanced head");
            }
        }

        if (snapshot.McpAttempted)
        {
            AddNoData("mcp-harness_status: " + (snapshot.McpStatus ?? "NODATA:no-response"));
        }
        else
        {
            AddNoData("mcp-harness_status: NODATA:fallback-not-attempted (set CYBER_GUI_MCP_FALLBACK=1)");
        }
        AddNoData("phase-attribution: CyberTelemetryFrame carries no phase id; phase rows are event-kind derived");
        AddNoData("daemon-liveness: shared memory proves a ring, not a live process");

        dirty |= SyncReasons();
        dirty |= Ingest(snapshot.Frames.AsSpan(0, snapshot.Count));

        // The bound frame list is republished at most once a second (immediately when the
        // stream goes quiet), so list re-realization cannot run on every poll.
        if (_recentDirty)
        {
            if (_recentPublishCountdown <= 0 || snapshot.Count == 0)
            {
                PublishRecent();
                _recentDirty = false;
                _recentPublishCountdown = 4;
            }
            else
            {
                _recentPublishCountdown--;
            }
        }

        if (dirty)
        {
            RebuildPanelText();
        }
    }

    /// <summary>Returns true when the bounded NODATA list actually changed.</summary>
    private bool SyncReasons()
    {
        if (NoDataReasons.Count == _pendingReasons.Count)
        {
            bool identical = true;
            for (int i = 0; i < _pendingReasons.Count; i++)
            {
                if (!string.Equals(NoDataReasons[i], _pendingReasons[i], StringComparison.Ordinal))
                {
                    identical = false;
                    break;
                }
            }
            if (identical)
            {
                return false;
            }
        }

        NoDataReasons.Clear();
        for (int i = 0; i < _pendingReasons.Count; i++)
        {
            NoDataReasons.Add(_pendingReasons[i]);
        }
        return true;
    }

    private bool Ingest(ReadOnlySpan<CyberTelemetryFrame> frames)
    {
        if (frames.IsEmpty)
        {
            return false;
        }

        Array.Clear(_phaseFrameDelta);
        TelemetryFrameRow? newest = null;
        for (int i = 0; i < frames.Length; i++)
        {
            CyberTelemetryFrame frame = frames[i];
            _framesConsumed++;
            if (frame.LamportSeq > _latestLamport)
            {
                _latestLamport = frame.LamportSeq;
            }

            int kind = frame.EventKind is >= 1 and <= 7 ? (int)frame.EventKind : 0;
            if (kind != 0)
            {
                _eventCounts[kind]++;
                int phase = _kindToPhase[kind];
                if (phase >= 0)
                {
                    _phaseFrameDelta[phase]++;
                }
            }

            var row = new TelemetryFrameRow
            {
                LamportSeq = frame.LamportSeq,
                Timestamp = FormatTimestamp(frame.TsNs),
                EventKind = EventKindName(frame.EventKind),
                Flags = FlagsText(frame.Flags),
                SourceCid = frame.SourceCid,
                TargetCid = frame.TargetCid,
                MetricQ16 = frame.MetricQ16,
                Metric = frame.MetricQ16 / 65536.0
            };
            _recent.Insert(0, row);
            newest = row;
        }

        if (_recent.Count > MaxRecentFrames)
        {
            _recent.RemoveRange(MaxRecentFrames, _recent.Count - MaxRecentFrames);
        }
        // Published by the caller at a bounded rate, never per frame.
        _recentDirty = true;

        for (int p = 0; p < Phases.Length; p++)
        {
            if (_phaseFrameDelta[p] > 0)
            {
                Phases[p].AddFrames(_phaseFrameDelta[p]);
            }
        }

        if (newest != null)
        {
            LatestFrameSummary = newest.Summary;
        }
        TotalsSummary =
            $"PHASE={_eventCounts[1]} SEAL={_eventCounts[2]} SABOTAGE={_eventCounts[3]} " +
            $"BEAM={_eventCounts[4]} BLAST={_eventCounts[5]} MUTATION={_eventCounts[6]} QUENCH={_eventCounts[7]}";
        return true;
    }

    /// <summary>
    /// Publishes the accumulated frames once: the model history is replaced in one
    /// notification (it is not bound to a control), and the bound display list receives
    /// only the newest rows as incremental inserts, bounded by <see cref="MaxDisplayFrames"/>.
    /// </summary>
    private void PublishRecent()
    {
        RecentFrames.ReplaceAll(_recent);

        ulong newRows = _framesConsumed - _recentPublishedTotal;
        int available = (int)Math.Min(newRows, (ulong)_recent.Count);
        int toInsert = Math.Min(available, MaxDisplayFrames);
        for (int i = toInsert - 1; i >= 0; i--)
        {
            RecentFramesDisplay.Insert(0, _recent[i]);
        }
        while (RecentFramesDisplay.Count > MaxDisplayFrames)
        {
            RecentFramesDisplay.RemoveAt(RecentFramesDisplay.Count - 1);
        }
        _recentPublishedTotal = _framesConsumed;
    }

    private void AddNoData(string reason)
    {
        if (_pendingReasons.Count >= MaxNoDataReasons)
        {
            return;
        }
        _pendingReasons.Add(reason);
    }

    private void RebuildPanelText()
    {
        StatusLine = $"DAEMON: {_daemonStatus} | frames={_framesConsumed} | lastL={_latestLamport} | NODATA={NoDataReasons.Count}";

        var sb = new System.Text.StringBuilder();
        sb.AppendLine("=== CYBER MISSION CONTROL :: LIVE TELEMETRY ===");
        sb.AppendLine("DAEMON: " + DaemonStatus);
        sb.AppendLine("STATUS: " + StatusLine);
        sb.AppendLine("SOURCE: " + SourceLine);
        sb.AppendLine("RING:   " + RingCounters);
        sb.AppendLine($"FRAMES CONSUMED: {_framesConsumed}  LATEST LAMPORT: {_latestLamport}");
        sb.AppendLine("EVENTS: " + TotalsSummary);
        sb.AppendLine("LATEST: " + LatestFrameSummary);
        sb.AppendLine("PHASES (event-kind derived; frame ABI carries no phase id):");
        foreach (PhaseActivityRow phase in Phases)
        {
            sb.AppendLine($"  {phase.PhaseId} {phase.Name,-30} {phase.Status}  [{phase.Mapping}]");
        }
        sb.AppendLine("NODATA / LIMITATIONS:");
        if (NoDataReasons.Count == 0)
        {
            sb.AppendLine("  (none)");
        }
        else
        {
            foreach (string reason in NoDataReasons)
            {
                sb.AppendLine("  - " + reason);
            }
        }
        sb.AppendLine($"RECENT FRAMES (newest first, capped at {MaxRecentFrames}):");
        int shown = Math.Min(RecentFrames.Count, 8);
        for (int i = 0; i < shown; i++)
        {
            sb.AppendLine("  " + RecentFrames[i].Summary);
        }
        if (RecentFrames.Count == 0)
        {
            sb.AppendLine("  NODATA:no-frames-yet");
        }
        PanelText = sb.ToString();
    }

    private static PhaseActivityRow NewPhase(string id, string name, int[] kinds, string mapping) =>
        new() { PhaseId = id, Name = name, EventKinds = kinds, Mapping = mapping };

    public static string EventKindName(uint kind) => kind switch
    {
        1 => "PHASE",
        2 => "SEAL",
        3 => "SABOTAGE_BLOCK",
        4 => "MODEL_BEAM",
        5 => "BLAST_WAVE",
        6 => "MUTATION",
        7 => "PLASMA_QUENCH",
        _ => $"UNKNOWN({kind})"
    };

    public static string FlagsText(uint flags)
    {
        if (flags == 0)
        {
            return "none";
        }
        var parts = new System.Collections.Generic.List<string>(5);
        if ((flags & (1u << 0)) != 0) parts.Add("NODATA");
        if ((flags & (1u << 1)) != 0) parts.Add("QUARANTINE");
        if ((flags & (1u << 2)) != 0) parts.Add("QUIET_HOURS");
        if ((flags & (1u << 3)) != 0) parts.Add("AVX2_PARITY");
        if ((flags & (1u << 4)) != 0) parts.Add("PLASMA_QUENCH");
        if (parts.Count == 0) parts.Add($"0x{flags:X}");
        return string.Join(",", parts);
    }

    private static string FormatTimestamp(ulong tsNs)
    {
        if (tsNs == 0)
        {
            return "--:--:--";
        }
        try
        {
            long ticks = (long)(tsNs / 100);
            return new DateTime(ticks, DateTimeKind.Utc).ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (ArgumentOutOfRangeException)
        {
            return "ts:" + tsNs;
        }
    }
}
