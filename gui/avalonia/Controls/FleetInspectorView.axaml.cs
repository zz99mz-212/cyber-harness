using System;
using System.Collections.Generic;
using Avalonia.Controls;
using CyberMissionControl.Interop;

namespace CyberMissionControl.Controls;

/// <summary>
/// Glass-box fleet inspector (Plan 31 L13.4). Runtime rows come from the real
/// <c>.cyber/cockpit/kg_snapshot.json</c> when it exists; an absent file is an
/// explicit NODATA string, never a fabricated zero or a green status.
/// </summary>
public partial class FleetInspectorView : UserControl
{
    public FleetInspectorView()
    {
        InitializeComponent();
        DataContext = FleetInspectorViewModel.FromRepo();
    }
}

// ============================================================================
// DataContext types for the four Glass-Box inspector views.
// Every numeric field is a display string whose default is NODATA:<reason> -
// absence is typed, not zero. The FromRoot factories are the only place that
// reads a file; the AXAML never invents a value.
// ============================================================================

public sealed class FleetLaneRow
{
    public string LaneId { get; init; } = "NODATA:lane";
    public string State { get; init; } = "NODATA:no-state";
    public string PidText { get; init; } = "NODATA";
    public string DiffSummary { get; init; } = "NODATA";
    public string ResumeAttemptsText { get; init; } = "NODATA";
    public string PeakRssText { get; init; } = "NODATA";
    public string StatusNote { get; init; } = "NODATA:no-heartbeat";
}

public sealed class FleetInspectorViewModel
{
    public string ActiveLaneSummary { get; init; } = "NODATA:fleet-lane-source-not-wired";
    public string TokamakSafetyText { get; init; } = "Tokamak: NODATA:not-measured";
    public string FloquetOrderText { get; init; } = "Floquet: NODATA:not-measured";
    public string CmbeiScoreText { get; init; } = "CMBEI: NODATA:not-measured";
    public string SourceChip { get; init; } = "NODATA:fleet-snapshot-absent";
    public float TelemetryMaxScale { get; init; } = 4.0f;
    public float TelemetryWarnThreshold { get; init; } = 1.25f;
    public IReadOnlyList<FleetLaneRow> Lanes { get; init; } = Array.Empty<FleetLaneRow>();
    public string LanesEmptyText => Lanes.Count == 0
        ? "NODATA:no-fleet-lanes"
        : $"{Lanes.Count} lane(s)";

    public static FleetInspectorViewModel FromRepo() => FromRoot(null);

    public static FleetInspectorViewModel FromRoot(string? root)
    {
        string repoRoot = GlassBoxPaths.Root(root);
        string snapshotPath = GlassBoxPaths.FullPath(repoRoot, GlassBoxPaths.CockpitSnapshot);
        CockpitPanelsSnapshot snapshot = CockpitPanelsSnapshot.ReadFile(snapshotPath, GlassBoxPaths.MaxFileBytes);
        CertifyReceipt receipt = CertifyReceipt.Read(repoRoot);

        bool live = snapshot.State == "LIVE";
        var lanes = new List<FleetLaneRow>();
        foreach (SynthesisAttemptRow attempt in snapshot.Synthesis)
        {
            lanes.Add(new FleetLaneRow
            {
                LaneId = attempt.TaskClass,
                State = attempt.Outcome,
                PidText = "NODATA:no-pid",
                DiffSummary = "NODATA:no-diff",
                ResumeAttemptsText = attempt.Recovered,
                PeakRssText = "NODATA:no-rss",
                StatusNote = $"{attempt.Provider}/{attempt.Model} finish={attempt.FinishReason} tokens={attempt.TokensText}"
            });
        }

        return new FleetInspectorViewModel
        {
            ActiveLaneSummary = live
                ? $"seal={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Seal, "state")} " +
                  $"sealed={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Seal, "sealed")}/" +
                  $"{CockpitPanelsSnapshot.ValueOrNoData(snapshot.Seal, "cycles")} " +
                  $"refused={CockpitPanelsSnapshot.ValueOrNoData(snapshot.Seal, "refused")}"
                : "NODATA:fleet-lane-source-not-wired",
            TokamakSafetyText = "Tokamak: NODATA:not-measured",
            FloquetOrderText = "Floquet: NODATA:not-measured",
            CmbeiScoreText = receipt.State == "LIVE"
                ? $"CMBEI: {receipt.GateStatus("G17")} (certify G17)"
                : "CMBEI: NODATA:not-measured",
            SourceChip = live
                ? GlassBoxPaths.Chip("LIVE", GlassBoxPaths.CockpitSnapshot)
                : GlassBoxPaths.Chip(snapshot.State, GlassBoxPaths.CockpitSnapshot),
            Lanes = lanes
        };
    }
}

public sealed class ModelIsoRow
{
    public string ModelId { get; init; } = "NODATA:model";
    public string CapabilityLcbText { get; init; } = "NODATA";
    public string EffectiveCliffText { get; init; } = "NODATA";
    public string CmbeiText { get; init; } = "NODATA";
    public string StatusNote { get; init; } = "NODATA:no-iso-probe";
}

public sealed class ModelIsoDashboardViewModel
{
    public string Summary { get; init; } = "NODATA:iso-probe-suite-not-wired";
    public string SourceChip { get; init; } = "NODATA:certify-receipt-absent";
    public string LcbFloorText { get; init; } = "LCB floor: NODATA:not-measured";
    public string CliffSummaryText { get; init; } = "Effective cliff: NODATA:not-measured";
    public string CmbeiSummaryText { get; init; } = "CMBEI: NODATA:not-measured";
    public IReadOnlyList<ModelIsoRow> Models { get; init; } = Array.Empty<ModelIsoRow>();
    public string ModelsEmptyText => Models.Count == 0
        ? "NODATA:no-model-iso-rows"
        : $"{Models.Count} model(s)";

    public static ModelIsoDashboardViewModel FromRepo() => FromRoot(null);

    public static ModelIsoDashboardViewModel FromRoot(string? root)
    {
        CertifyReceipt receipt = CertifyReceipt.Read(GlassBoxPaths.Root(root));
        if (receipt.State != "LIVE")
        {
            return new ModelIsoDashboardViewModel
            {
                Summary = receipt.State,
                SourceChip = receipt.Chip,
                LcbFloorText = "LCB floor: NODATA:certify-receipt-absent",
                CliffSummaryText = "Effective cliff: NODATA:certify-receipt-absent",
                CmbeiSummaryText = "CMBEI: NODATA:certify-receipt-absent"
            };
        }

        var rows = new List<ModelIsoRow>();
        foreach (string id in new[] { "G17", "G22" })
        {
            CertifyGateRow? gate = receipt.Gate(id);
            rows.Add(gate == null
                ? new ModelIsoRow { ModelId = id, StatusNote = "NODATA:gate-" + id + "-absent" }
                : new ModelIsoRow
                {
                    ModelId = $"{gate.Id} {gate.Title}",
                    CapabilityLcbText = gate.Status,
                    EffectiveCliffText = "wall " + gate.WallText + " ms",
                    CmbeiText = "exit " + gate.ExitText,
                    StatusNote = gate.Artifact
                });
        }

        return new ModelIsoDashboardViewModel
        {
            Summary = receipt.Summary,
            SourceChip = receipt.Chip,
            LcbFloorText = "LCB floor: " + receipt.GateStatus("G17"),
            CliffSummaryText = "Effective cliff: " + receipt.GateStatus("G22"),
            CmbeiSummaryText = "CMBEI: " + receipt.GateStatus("G17"),
            Models = rows
        };
    }
}

public sealed class FrontierEngineRow
{
    public string EngineId { get; init; } = "NODATA:engine";
    public string Status { get; init; } = "NODATA:no-arena-state";
    public string OraclePassText { get; init; } = "NODATA";
    public string NullPassText { get; init; } = "NODATA";
    public string TostEffectText { get; init; } = "NODATA";
    public string Note { get; init; } = "NODATA:no-receipt";
}

public sealed class FrontierArenaViewModel
{
    public string ArenaSummary { get; init; } = "NODATA:frontier-arena-not-wired";
    public string SourceChip { get; init; } = "NODATA:frontier-bars-absent";
    public string ActiveEngineText { get; init; } = "Active: NODATA:not-measured";
    public IReadOnlyList<FrontierEngineRow> Engines { get; init; } = Array.Empty<FrontierEngineRow>();
    public string EnginesEmptyText => Engines.Count == 0
        ? "NODATA:no-frontier-engines"
        : $"{Engines.Count} engine(s)";

    public static FrontierArenaViewModel FromRepo() => FromRoot(null);

    public static FrontierArenaViewModel FromRoot(string? root)
    {
        string repoRoot = GlassBoxPaths.Root(root);
        FrontierBars bars = FrontierBars.Read(repoRoot);
        CertifyReceipt receipt = CertifyReceipt.Read(repoRoot);

        var engines = new List<FrontierEngineRow>();
        foreach (FrontierBarRow bar in bars.Bars)
        {
            engines.Add(new FrontierEngineRow
            {
                EngineId = bar.MetricId,
                Status = bar.Direction + " · " + bar.Dimension,
                OraclePassText = "T0 " + bar.T0FloorText,
                NullPassText = "T2 " + bar.T2FrontierText,
                TostEffectText = "T3 " + bar.T3StretchText,
                Note = bar.ProducerRule
            });
        }

        return new FrontierArenaViewModel
        {
            ArenaSummary = bars.State == "LIVE"
                ? $"{bars.Bars.Count} frontier bar(s) · certify G19: {receipt.GateStatus("G19")}"
                : bars.State,
            ActiveEngineText = "Active: NODATA:no-active-engine-reported",
            SourceChip = bars.Chip,
            Engines = engines
        };
    }
}

public sealed class ImmuneGateRow
{
    public string Id { get; init; } = "NODATA:gate";
    public string Title { get; init; } = "NODATA:title";
    public string Status { get; init; } = "NODATA:status";
    public string ValueText { get; init; } = "NODATA";
    public string Note { get; init; } = "NODATA:no-receipt";
}

public sealed class ImmuneConsoleViewModel
{
    public string Summary { get; init; } = "NODATA:immune-console-not-wired";
    public string SourceChip { get; init; } = "NODATA:certify-receipt-absent";
    public string CanaryCatchText { get; init; } = "Canary catch: NODATA:not-reported";
    public string FreezeStateText { get; init; } = "Immune freeze: NODATA:not-reported";
    public string AuditSummaryText { get; init; } = "Lockdown audit: NODATA:absent";
    public IReadOnlyList<ImmuneGateRow> Rows { get; init; } = Array.Empty<ImmuneGateRow>();
    public string RowsEmptyText => Rows.Count == 0
        ? "NODATA:no-immune-rows"
        : $"{Rows.Count} row(s)";

    public static ImmuneConsoleViewModel FromRepo() => FromRoot(null);

    public static ImmuneConsoleViewModel FromRoot(string? root)
    {
        string repoRoot = GlassBoxPaths.Root(root);
        CertifyReceipt receipt = CertifyReceipt.Read(repoRoot);
        GlassBoxFile audit = GlassBoxFile.Read(repoRoot, GlassBoxPaths.LockdownAudit);

        var rows = new List<ImmuneGateRow>();
        if (receipt.State == "LIVE")
        {
            foreach (string id in new[] { "G22", "G14", "G24" })
            {
                CertifyGateRow? gate = receipt.Gate(id);
                rows.Add(gate == null
                    ? new ImmuneGateRow { Id = id, Title = "NODATA:gate-" + id + "-absent" }
                    : new ImmuneGateRow
                    {
                        Id = gate.Id,
                        Title = gate.Title,
                        Status = gate.Status,
                        ValueText = "exit " + gate.ExitText + " · wall " + gate.WallText + " ms",
                        Note = gate.Artifact
                    });
            }
        }
        if (audit.IsLive && audit.Text != null)
        {
            int lines = audit.Text.Split('\n').Length;
            rows.Add(new ImmuneGateRow
            {
                Id = "lockdown-audit",
                Title = "Read-only lockdown audit",
                Status = "PRESENT",
                ValueText = lines + " line(s)",
                Note = GlassBoxPaths.LockdownAudit
            });
        }

        return new ImmuneConsoleViewModel
        {
            Summary = receipt.State == "LIVE"
                ? receipt.Summary
                : receipt.State,
            SourceChip = receipt.State == "LIVE"
                ? GlassBoxPaths.Chip("LIVE", GlassBoxPaths.CertifyReceipt)
                : receipt.Chip,
            CanaryCatchText = "Canary catch: " + receipt.GateStatus("G22"),
            FreezeStateText = "Immune freeze: NODATA:not-reported-by-receipt",
            AuditSummaryText = audit.IsLive
                ? "Lockdown audit: PRESENT (" + GlassBoxPaths.LockdownAudit + ")"
                : "Lockdown audit: " + audit.State,
            Rows = rows
        };
    }
}
