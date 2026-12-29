using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Input;
using CyberMissionControl.Services;

namespace CyberMissionControl.ViewModels;

// ============================================================================
// PANEL 16: Self-Evolution campaigns (cyber-harness + cyber-llama)
//
// Reads the two live campaign directories under CYBER_EVOLUTION_ROOT (default
// /tmp/opencode/v1_evolution/live_evolution). Every metric is either observed
// from a file/DB on disk or a typed NODATA:<reason>; an absent source never
// displays a fabricated zero. The view-model keeps only strings/collections so
// the 1 s file refresh can stamp-gate/cache in the reader and skip unchanged
// UI updates.
// ============================================================================

public sealed class SelfEvolutionEventRow
{
    public string SeqText { get; init; } = "NODATA:no-seq";
    public string Action { get; init; } = "NODATA:no-action";
    public string WorkId { get; init; } = "NODATA:no-work-id";
    public string GoalId { get; init; } = "NODATA:no-goal-id";
    public string Reason { get; init; } = "NODATA:no-reason";
    public string ReceiptSha { get; init; } = "NODATA:no-receipt";
    public string ClosureText { get; init; } = "closure=false";
}

public sealed class SelfEvolutionEscalationRow
{
    public string WorkId { get; init; } = "NODATA:no-work-id";
    public string Status { get; init; } = "NODATA:no-status";
    public string ModelTransition { get; init; } = "NODATA:no-model";
    public string Reason { get; init; } = "NODATA:no-reason";
    public string AttemptsText { get; init; } = "attempts=NODATA:no-attempts";
    public string UpdatedText { get; init; } = "NODATA:no-updated-ns";
    public string ReceiptSha { get; init; } = "NODATA:no-receipt";
}

public sealed class SelfEvolutionGoalRow
{
    public string Id { get; init; } = "NODATA:no-id";
    public string Target { get; init; } = "NODATA:no-target";
    public string StateText { get; init; } = "NODATA:no-state";
    public string ParkedText { get; init; } = "parked=0";
    public string ParkReason { get; init; } = "NODATA:no-park-reason";
}

public sealed class SelfEvolutionCampaignViewModel : ObservableObject
{
    private readonly SelfEvolutionCampaignReader _reader;
    private string _sourceChip;
    private string _sourceBadge = "NODATA";
    private string _directoryPath = string.Empty;
    private string _ledgerSummary = "NODATA:ledger-absent";
    private string _actionsSummary = "NODATA:ledger-absent";
    private string _latestEventSummary = "NODATA:ledger-absent";
    private string _goalsSummary = "NODATA:goals-db-absent";
    private string _escalationSummary = "NODATA:escalations-absent";
    private string _sealedSummary = "NODATA:sealed-state-absent";
    private string _p6Summary = "NODATA:p6-ledger-absent";
    private string _supervisorSummary = "NODATA:supervisor-log-absent";
    private string _runLogLine = "NODATA:run-log-absent";
    private string _fileTimesSummary = "NODATA:no-file-mtimes";
    private string _notesText = "notes=none";
    private string _lastFingerprint = string.Empty;

    public SelfEvolutionCampaignViewModel(string campaignName)
    {
        CampaignName = campaignName;
        _reader = new SelfEvolutionCampaignReader(campaignName);
        _sourceChip = "NODATA · campaign-not-refreshed (" + campaignName + ")";
        RecentEvents = new ObservableCollection<SelfEvolutionEventRow>();
        Escalations = new ObservableCollection<SelfEvolutionEscalationRow>();
        Goals = new ObservableCollection<SelfEvolutionGoalRow>();
    }

    public string CampaignName { get; }
    public ObservableCollection<SelfEvolutionEventRow> RecentEvents { get; }
    public ObservableCollection<SelfEvolutionEscalationRow> Escalations { get; }
    public ObservableCollection<SelfEvolutionGoalRow> Goals { get; }

    public string SourceChip
    {
        get => _sourceChip;
        private set
        {
            if (SetProperty(ref _sourceChip, value))
            {
                OnPropertyChanged(nameof(SourceBadge));
            }
        }
    }

    public string SourceBadge
    {
        get => _sourceBadge;
        private set => SetProperty(ref _sourceBadge, value);
    }

    public string DirectoryPath { get => _directoryPath; private set => SetProperty(ref _directoryPath, value); }
    public string LedgerSummary { get => _ledgerSummary; private set => SetProperty(ref _ledgerSummary, value); }
    public string ActionsSummary { get => _actionsSummary; private set => SetProperty(ref _actionsSummary, value); }
    public string LatestEventSummary { get => _latestEventSummary; private set => SetProperty(ref _latestEventSummary, value); }
    public string GoalsSummary { get => _goalsSummary; private set => SetProperty(ref _goalsSummary, value); }
    public string EscalationSummary { get => _escalationSummary; private set => SetProperty(ref _escalationSummary, value); }
    public string SealedSummary { get => _sealedSummary; private set => SetProperty(ref _sealedSummary, value); }
    public string P6Summary { get => _p6Summary; private set => SetProperty(ref _p6Summary, value); }
    public string SupervisorSummary { get => _supervisorSummary; private set => SetProperty(ref _supervisorSummary, value); }
    public string RunLogLine { get => _runLogLine; private set => SetProperty(ref _runLogLine, value); }
    public string FileTimesSummary { get => _fileTimesSummary; private set => SetProperty(ref _fileTimesSummary, value); }
    public string NotesText { get => _notesText; private set => SetProperty(ref _notesText, value); }

    public void Refresh(string campaignDirectory, DateTime? nowUtc = null)
    {
        SelfEvolutionCampaignSnapshot snap = _reader.Refresh(campaignDirectory, nowUtc);

        var events = new List<SelfEvolutionEventRow>(snap.Ledger.RecentEvents.Count);
        foreach (SelfEvolutionEvent ev in snap.Ledger.RecentEvents)
        {
            events.Add(new SelfEvolutionEventRow
            {
                SeqText = ev.SeqText,
                Action = ev.ActionText,
                WorkId = ev.WorkIdText,
                GoalId = ev.GoalIdText,
                Reason = Truncate(ev.ReasonText, 220),
                ReceiptSha = Truncate(ev.ReceiptShaText, 24),
                ClosureText = ev.ClosureText
            });
        }

        var escalations = new List<SelfEvolutionEscalationRow>(snap.Escalations.Entries.Count);
        foreach (SelfEvolutionEscalationEntry entry in snap.Escalations.Entries)
        {
            escalations.Add(new SelfEvolutionEscalationRow
            {
                WorkId = entry.WorkIdText,
                Status = entry.StatusText,
                ModelTransition = entry.CurrentModelText + " -> " + entry.RequestedModelText,
                Reason = Truncate(entry.ReasonText, 220),
                AttemptsText = "attempts=" + entry.Attempts.ToString(CultureInfo.InvariantCulture),
                UpdatedText = FormatNs(entry.UpdatedNs),
                ReceiptSha = string.IsNullOrWhiteSpace(entry.ReceiptSha)
                    ? "NODATA:no-receipt"
                    : Truncate(entry.ReceiptSha, 24)
            });
        }

        var goals = new List<SelfEvolutionGoalRow>(snap.Goals.Goals.Count);
        foreach (SelfEvolutionGoal goal in snap.Goals.Goals)
        {
            goals.Add(new SelfEvolutionGoalRow
            {
                Id = string.IsNullOrWhiteSpace(goal.Id) ? "NODATA:no-goal-id" : goal.Id,
                Target = goal.TargetText,
                StateText = goal.StateText,
                ParkedText = goal.ParkedText,
                ParkReason = goal.ParkReasonText
            });
        }

        string sourceChip = snap.SourceState + " · " + snap.SourceDetail;
        string ledgerSummary = snap.Ledger.Present
            ? "entries=" + snap.Ledger.TotalEntries.ToString(CultureInfo.InvariantCulture) +
              " malformed=" + snap.Ledger.MalformedLines.ToString(CultureInfo.InvariantCulture) +
              " sealed_closures=" + snap.Ledger.SealedClosureCount.ToString(CultureInfo.InvariantCulture) +
              " range=" + (snap.Ledger.TailOnly ? "NODATA:tail-only-last-256KB" : "full")
            : snap.Ledger.StateToken;
        string actionsSummary = !snap.Ledger.Present
            ? snap.Ledger.StateToken
            : snap.Ledger.ActionCounts.Count == 0
                ? "actions=NODATA:no-actions-recorded"
                : string.Join("  ", snap.Ledger.ActionCounts.Take(8).Select(a =>
                    a.Name + ":" + a.Count.ToString(CultureInfo.InvariantCulture)));
        string latestEventSummary;
        if (!snap.Ledger.Present)
        {
            latestEventSummary = snap.Ledger.StateToken;
        }
        else if (snap.Ledger.LastEvent == null)
        {
            latestEventSummary = "NODATA:no-ledger-events";
        }
        else
        {
            SelfEvolutionEvent last = snap.Ledger.LastEvent;
            latestEventSummary =
                "seq=" + last.SeqText +
                " action=" + last.ActionText +
                " work=" + last.WorkIdText +
                " goal=" + last.GoalIdText +
                " receipt=" + Truncate(last.ReceiptShaText, 24) +
                " closure=" + last.ClosureText +
                " reason=" + Truncate(last.ReasonText, 160);
        }
        string goalsSummary = snap.Goals.Ok
            ? "active=" + snap.Goals.ActiveCount.ToString(CultureInfo.InvariantCulture) +
              " retired=" + snap.Goals.RetiredCount.ToString(CultureInfo.InvariantCulture) +
              " parked=" + snap.Goals.ParkedCount.ToString(CultureInfo.InvariantCulture) +
              " total=" + snap.Goals.TotalCount.ToString(CultureInfo.InvariantCulture)
            : snap.Goals.StateToken;
        string escalationSummary = !snap.Escalations.Present
            ? snap.Escalations.StateToken
            : "entries=" + snap.Escalations.TotalEntries.ToString(CultureInfo.InvariantCulture) +
              " pending=" + snap.Escalations.PendingCount.ToString(CultureInfo.InvariantCulture) +
              " claimed=" + snap.Escalations.ClaimedCount.ToString(CultureInfo.InvariantCulture) +
              " exhausted=" + snap.Escalations.ExhaustedCount.ToString(CultureInfo.InvariantCulture) +
              " sealed=" + snap.Escalations.SealedCount.ToString(CultureInfo.InvariantCulture) +
              " malformed=" + snap.Escalations.MalformedRows.ToString(CultureInfo.InvariantCulture) +
              (snap.Escalations.TailOnly ? " range=NODATA:tail-only" : string.Empty);
        string sealedSummary = snap.Sealed.Present
            ? snap.Sealed.Source +
              ": committed=" + snap.Sealed.CommittedCount.ToString(CultureInfo.InvariantCulture) +
              " processed=" + snap.Sealed.ProcessedCount.ToString(CultureInfo.InvariantCulture) +
              " latest=" + snap.Sealed.LatestTarget +
              " commit=" + snap.Sealed.LatestCommitSha +
              " ts=" + snap.Sealed.LatestTimestamp +
              " p6=" + snap.Sealed.LatestReceiptId
            : snap.Sealed.StateToken;
        string p6Summary = snap.P6.Present
            ? "entries=" + snap.P6.EntryCount.ToString(CultureInfo.InvariantCulture) +
              " valid=" + snap.P6.ValidEntries.ToString(CultureInfo.InvariantCulture) +
              " malformed=" + snap.P6.MalformedLines.ToString(CultureInfo.InvariantCulture) +
              " latest=" + snap.P6.LatestReceiptId +
              (snap.P6.TailOnly ? " range=NODATA:tail-only-last-256KB" : string.Empty)
            : snap.P6.StateToken;
        string supervisorSummary = snap.Sealed.SupervisorPresent
            ? "committed=" + snap.Sealed.SupervisorCommittedCount.ToString(CultureInfo.InvariantCulture) +
              " last=" + snap.Sealed.SupervisorLastLine
            : "NODATA:supervisor-log-absent";
        string runLogLine = snap.RunLog.Present ? snap.RunLog.SelectedLine : snap.RunLog.StateToken;
        string fileTimesSummary =
            "ledger_mtime=" + FormatTime(snap.Ledger.ModifiedUtc, "ledger-absent") +
            " run_log_mtime=" + FormatTime(snap.RunLog.ModifiedUtc, "run-log-absent") +
            " sealed_mtime=" + FormatTime(snap.Sealed.StateModifiedUtc, "sealed-state-absent") +
            " p6_mtime=" + FormatTime(snap.P6.ModifiedUtc, "p6-ledger-absent");
        string notesText = snap.Notes.Count == 0 ? "notes=none" : string.Join(" | ", snap.Notes);

        var fp = new StringBuilder();
        fp.Append(sourceChip).Append('|').Append(snap.DirectoryPath).Append('|')
            .Append(ledgerSummary).Append('|').Append(actionsSummary).Append('|')
            .Append(latestEventSummary).Append('|').Append(goalsSummary).Append('|')
            .Append(escalationSummary).Append('|').Append(sealedSummary).Append('|')
            .Append(p6Summary).Append('|').Append(supervisorSummary).Append('|')
            .Append(runLogLine).Append('|').Append(fileTimesSummary).Append('|')
            .Append(notesText);
        foreach (SelfEvolutionEventRow row in events)
        {
            fp.Append('|').Append(row.SeqText).Append(':').Append(row.Action).Append(':')
                .Append(row.WorkId).Append(':').Append(row.GoalId).Append(':').Append(row.Reason).Append(':')
                .Append(row.ReceiptSha).Append(':').Append(row.ClosureText);
        }
        foreach (SelfEvolutionEscalationRow row in escalations)
        {
            fp.Append('|').Append(row.WorkId).Append(':').Append(row.Status).Append(':')
                .Append(row.ModelTransition).Append(':').Append(row.Reason).Append(':')
                .Append(row.AttemptsText).Append(':').Append(row.UpdatedText);
        }
        foreach (SelfEvolutionGoalRow row in goals)
        {
            fp.Append('|').Append(row.Id).Append(':').Append(row.Target).Append(':')
                .Append(row.StateText).Append(':').Append(row.ParkedText).Append(':').Append(row.ParkReason);
        }
        string fingerprint = fp.ToString();
        if (string.Equals(fingerprint, _lastFingerprint, StringComparison.Ordinal))
        {
            return;
        }
        _lastFingerprint = fingerprint;

        SourceChip = sourceChip;
        SourceBadge = PanelViewModelBase.ChipToken(sourceChip);
        DirectoryPath = snap.DirectoryPath;
        LedgerSummary = ledgerSummary;
        ActionsSummary = actionsSummary;
        LatestEventSummary = latestEventSummary;
        GoalsSummary = goalsSummary;
        EscalationSummary = escalationSummary;
        SealedSummary = sealedSummary;
        P6Summary = p6Summary;
        SupervisorSummary = supervisorSummary;
        RunLogLine = runLogLine;
        FileTimesSummary = fileTimesSummary;
        NotesText = notesText;

        Replace(RecentEvents, events);
        Replace(Escalations, escalations);
        Replace(Goals, goals);
    }

    private static void Replace<T>(ObservableCollection<T> target, IReadOnlyList<T> rows)
    {
        target.Clear();
        foreach (T row in rows)
        {
            target.Add(row);
        }
    }

    private static string Truncate(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value)) return "NODATA:none";
        if (value.Length <= maxLength) return value;
        return value.Substring(0, maxLength) + "...";
    }

    private static string FormatTime(DateTime? utc, string absentReason)
    {
        return utc.HasValue
            ? utc.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture)
            : "NODATA:" + absentReason;
    }

    private static string FormatNs(long ns)
    {
        if (ns <= 0) return "NODATA:no-updated-ns";
        try
        {
            return DateTimeOffset.FromUnixTimeMilliseconds(ns / 1_000_000L)
                .UtcDateTime
                .ToString("yyyy-MM-dd HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        }
        catch (ArgumentOutOfRangeException)
        {
            return "NODATA:updated-ns-out-of-range";
        }
    }
}

public sealed class SelfEvolutionViewModel : PanelViewModelBase
{
    public const string DefaultRoot = "/tmp/opencode/v1_evolution/live_evolution";

    private readonly string? _explicitRoot;
    private string _rootSummary = "NODATA:not-refreshed";

    public SelfEvolutionViewModel(string? rootOverride = null)
        : base("NODATA:self-evolution-not-refreshed | SOURCE: $CYBER_EVOLUTION_ROOT or " + DefaultRoot)
    {
        _explicitRoot = rootOverride;
        Harness = new SelfEvolutionCampaignViewModel("cyber-harness");
        Llama = new SelfEvolutionCampaignViewModel("cyber-llama");
        Campaigns = new ObservableCollection<SelfEvolutionCampaignViewModel>();
        RefreshCommand = new RelayCommand(() => Refresh(null));
    }

    public SelfEvolutionCampaignViewModel Harness { get; }
    public SelfEvolutionCampaignViewModel Llama { get; }
    public ObservableCollection<SelfEvolutionCampaignViewModel> Campaigns { get; }
    public ICommand RefreshCommand { get; }

    public string RootSummary { get => _rootSummary; private set => SetProperty(ref _rootSummary, value); }

    public static string ResolveRoot(string? explicitRoot = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitRoot)) return explicitRoot!;
        string? env = Environment.GetEnvironmentVariable("CYBER_EVOLUTION_ROOT");
        return string.IsNullOrWhiteSpace(env) ? DefaultRoot : env;
    }

    public void Refresh(string? rootOverride = null)
    {
        string root = ResolveRoot(rootOverride ?? _explicitRoot);
        if (Campaigns.Count == 0)
        {
            Campaigns.Add(Harness);
            Campaigns.Add(Llama);
        }
        Harness.Refresh(Path.Combine(root, "harness"));
        Llama.Refresh(Path.Combine(root, "llama"));
        RootSummary = "root=" + root + " | harness=" + Harness.SourceBadge + " | llama=" + Llama.SourceBadge;

        string hToken = PanelViewModelBase.ChipToken(Harness.SourceChip);
        string lToken = PanelViewModelBase.ChipToken(Llama.SourceChip);
        SourceStatus status;
        string detail;
        if (hToken == "ERROR" || lToken == "ERROR")
        {
            status = SourceStatus.Error;
            detail = "self-evolution source-read-failed (" + root + ")";
        }
        else if (hToken == "LIVE" || lToken == "LIVE")
        {
            status = SourceStatus.Live;
            detail = "self-evolution campaigns (" + root + ") harness=" + hToken + " llama=" + lToken;
        }
        else if (hToken == "STALE" || lToken == "STALE")
        {
            status = SourceStatus.Stale;
            detail = "self-evolution campaigns stale (" + root + ") harness=" + hToken + " llama=" + lToken;
        }
        else
        {
            status = SourceStatus.NoData;
            detail = "self-evolution campaigns absent (" + root + ") harness=" + hToken + " llama=" + lToken;
        }
        SetSource(status, detail);
    }
}
