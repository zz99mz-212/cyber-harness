using System;

namespace CyberMissionControl.ViewModels;

/// <summary>
/// Static description of the 7-phase autonomous pipeline (P0..P6). This is the
/// SHAPE of the DAG only: it carries no runtime state and no receipt. Live state is
/// projected from the SPSC ring frames by <see cref="PhaseDagEditorViewModel"/> and
/// by <see cref="LiveTelemetryViewModel"/>.
///
/// The frame ABI (<c>include/cyber/harness_abi.h</c>) carries an event kind, not a
/// phase id, so a phase row is only ACTIVE when a frame with a mapped event kind was
/// actually observed. Phases with no mapped event kind stay explicit NODATA.
/// </summary>
public sealed class PhaseDescriptor
{
    public string PhaseId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string StageKind { get; init; } = string.Empty;
    public string UpstreamDeps { get; init; } = string.Empty;
    public string GatePolicy { get; init; } = "Signed Gate";
    public string Mapping { get; init; } = string.Empty;
    public int[] EventKinds { get; init; } = Array.Empty<int>();
}

public static class PhaseCatalog
{
    /// <summary>
    /// The canonical P0..P6 pipeline. Event-kind mapping mirrors the daemon's
    /// telemetry pushes in src/control/autonomous_pipeline.cpp:
    /// BLAST_WAVE (P1), MODEL_BEAM (P3), MUTATION/PLASMA_QUENCH (P4),
    /// SABOTAGE_BLOCK (P5), SEAL (P6). P0/P2 push no distinguishable event kind.
    /// </summary>
    public static readonly PhaseDescriptor[] Seven =
    {
        new() { PhaseId = "P0", Name = "Intake & Scope Lock", StageKind = "Intake",
                UpstreamDeps = "-", Mapping = "no event kind maps to intake" },
        new() { PhaseId = "P1", Name = "KG Slice & Grounding", StageKind = "Research",
                UpstreamDeps = "P0", Mapping = "BLAST_WAVE", EventKinds = new[] { 5 } },
        new() { PhaseId = "P2", Name = "Hypothesis & Proof Plan", StageKind = "Plan",
                UpstreamDeps = "P1", Mapping = "no event kind maps to planning" },
        new() { PhaseId = "P3", Name = "Patch & Sandboxed Build", StageKind = "Synthesize",
                UpstreamDeps = "P2", Mapping = "MODEL_BEAM", EventKinds = new[] { 4 } },
        new() { PhaseId = "P4", Name = "Verification & TOST Gate", StageKind = "Verify",
                UpstreamDeps = "P3", Mapping = "MUTATION|PLASMA_QUENCH", EventKinds = new[] { 6, 7 } },
        new() { PhaseId = "P5", Name = "Adversarial & Mull Audit", StageKind = "Adversarial",
                UpstreamDeps = "P4", Mapping = "SABOTAGE_BLOCK", EventKinds = new[] { 3 } },
        new() { PhaseId = "P6", Name = "Seal & Lamport Commit", StageKind = "Seal",
                UpstreamDeps = "P5", Mapping = "SEAL", EventKinds = new[] { 2 } }
    };

    public static PhaseDescriptor[] CopySeven()
    {
        var copy = new PhaseDescriptor[Seven.Length];
        for (int i = 0; i < Seven.Length; i++)
        {
            PhaseDescriptor source = Seven[i];
            copy[i] = new PhaseDescriptor
            {
                PhaseId = source.PhaseId,
                Name = source.Name,
                StageKind = source.StageKind,
                UpstreamDeps = source.UpstreamDeps,
                GatePolicy = source.GatePolicy,
                Mapping = source.Mapping,
                EventKinds = (int[])source.EventKinds.Clone()
            };
        }
        return copy;
    }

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
}
