using System;
using System.Collections.ObjectModel;
using CyberMissionControl.Interop;

namespace CyberMissionControl.ViewModels;

/// <summary>One bound capability row. State is the registry's own word; NODATA is
/// rendered as NODATA, never dressed up as a pass.</summary>
public sealed class CapabilityRow
{
    public string Id { get; init; } = string.Empty;
    public string State { get; init; } = string.Empty;
    public string Probe { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;

    public bool IsNoData =>
        State.StartsWith("NODATA", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(State, "NoData", StringComparison.OrdinalIgnoreCase);

    public string StateChip => IsNoData ? "NODATA" : State;
}

/// <summary>
/// Capability / NODATA dashboard. It displays exactly what the capability registry
/// JSON says (self-check report or canonical registry), with the SOURCE chip naming
/// the file it was read from. With no registry file it is explicit NODATA - it never
/// invents capabilities or a green count.
/// </summary>
public sealed class CapabilityDashboardViewModel : PanelViewModelBase
{
    public const int MaxRows = 200;

    private string _summary = "NODATA:capability-registry-absent";
    private int _total;
    private int _admissible;
    private int _noData;
    private bool _ok;
    private string? _stampPath;
    private long _stampTicks;
    private long _stampLength;

    public CapabilityDashboardViewModel()
        : base("NODATA:capability-registry-absent | SOURCE: $CYBER_CAPABILITY_JSON / build/self-check.json / .cyber/self-check.json")
    {
    }

    public ObservableCollection<CapabilityRow> Rows { get; } = new();

    public ObservableCollection<string> Failures { get; } = new();

    public string Summary
    {
        get => _summary;
        private set => SetProperty(ref _summary, value);
    }

    public int Total
    {
        get => _total;
        private set => SetProperty(ref _total, value);
    }

    public int Admissible
    {
        get => _admissible;
        private set => SetProperty(ref _admissible, value);
    }

    public int NoData
    {
        get => _noData;
        private set => SetProperty(ref _noData, value);
    }

    public bool Ok
    {
        get => _ok;
        private set => SetProperty(ref _ok, value);
    }

    /// <summary>
    /// Bounded re-read of the registry file, gated on the file's identity (path, mtime,
    /// length): an unchanged file is not read or parsed again, so the idle poll does no
    /// disk I/O or JSON work. Every value still keeps its SOURCE chip.
    /// </summary>
    public void Refresh(string repoRoot)
    {
        string? path = CapabilityRegistryProbe.ResolveExisting(repoRoot);
        if (path == null)
        {
            if (_stampPath == null)
            {
                return;
            }
            _stampPath = null;
            Apply(CapabilityRegistryProbe.Read(repoRoot));
            return;
        }

        long ticks = 0;
        long length = 0;
        try
        {
            var info = new System.IO.FileInfo(path);
            ticks = info.LastWriteTimeUtc.Ticks;
            length = info.Length;
        }
        catch (Exception ex) when (ex is System.IO.IOException or UnauthorizedAccessException)
        {
            // Let the probe surface the read error rather than caching a half-stamp.
            _stampPath = null;
            Apply(CapabilityRegistryProbe.Read(repoRoot));
            return;
        }

        if (path == _stampPath && ticks == _stampTicks && length == _stampLength)
        {
            return;
        }
        _stampPath = path;
        _stampTicks = ticks;
        _stampLength = length;
        Apply(CapabilityRegistryProbe.Read(repoRoot));
    }

    public void Apply(CapabilityRegistrySnapshot snapshot)
    {
        Rows.Clear();
        Failures.Clear();
        Total = snapshot.Total;
        Admissible = snapshot.Admissible;
        NoData = snapshot.NoData;
        Ok = snapshot.Ok;

        if (!snapshot.Present)
        {
            SourceChip = (snapshot.Error == null
                              ? CapabilityRegistryProbe.AbsentReason
                              : "NODATA:" + snapshot.Error) +
                         " | SOURCE: $CYBER_CAPABILITY_JSON / build/self-check.json / .cyber/self-check.json";
            Summary = "NODATA:capability-registry-absent";
            return;
        }

        SourceChip = $"LIVE {snapshot.Source} | SOURCE: cyber self-check --json";
        Summary = $"total={snapshot.Total} admissible={snapshot.Admissible} nodata={snapshot.NoData} ok={(snapshot.Ok ? "true" : "false")}";

        int shown = 0;
        foreach (CapabilityEntry entry in snapshot.Capabilities)
        {
            if (shown >= MaxRows)
            {
                break;
            }
            Rows.Add(new CapabilityRow
            {
                Id = entry.Id,
                State = entry.State,
                Probe = entry.Probe,
                Detail = entry.Detail
            });
            shown++;
        }
        foreach (string failure in snapshot.Failures)
        {
            if (Failures.Count >= MaxRows)
            {
                break;
            }
            Failures.Add(failure);
        }
    }
}
