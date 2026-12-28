using System;

namespace CyberMissionControl.Interop;

/// <summary>
/// Immutable result of one telemetry poll. Produced on a background thread and consumed
/// on the UI thread so the ViewModel is only ever mutated by the dispatcher.
/// </summary>
public sealed class TelemetryPollSnapshot
{
    public bool RingPresent { get; init; }
    public string RingPath { get; init; } = string.Empty;
    public string RingMode { get; init; } = string.Empty;
    public string? Error { get; init; }
    public ulong Head { get; init; }
    public ulong Tail { get; init; }
    public ulong Cursor { get; init; }
    public int Count { get; init; }
    public CyberTelemetryFrame[] Frames { get; init; } = Array.Empty<CyberTelemetryFrame>();
    public bool McpAttempted { get; init; }
    public string? McpStatus { get; init; }

    /// <summary>Per-poll frame budget the reader was drained with (0 when not a capped
    /// ring read, e.g. a synthetic or absent snapshot).</summary>
    public int FrameBudget { get; init; }

    public ulong Pending => Head > Cursor ? Head - Cursor : 0;

    /// <summary>True when the budget was exhausted and frames remain queued: honest
    /// backpressure (the rest is left for the next poll), never a silent drop.</summary>
    public bool Backpressured => FrameBudget > 0 && Count >= FrameBudget && Pending > 0;

    public static TelemetryPollSnapshot Absent(string path, string? error) => new()
    {
        RingPresent = false,
        RingPath = path,
        Error = error
    };
}
