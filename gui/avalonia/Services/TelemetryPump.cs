using System;
using System.Threading;
using System.Threading.Tasks;
using CyberMissionControl.Interop;

namespace CyberMissionControl.Services;

/// <summary>
/// Separates CONSUMPTION from RENDERING for the SPSC telemetry ring.
///
/// Polling always drains the ring (the reader advances the consumer tail), so a hidden,
/// minimized or deactivated cockpit can never let the ring fill and silently fail the
/// daemon's heartbeat pushes. Rendering is an explicit, caller-controlled step that runs
/// on the UI thread and may be skipped entirely: when it is skipped, only the
/// counters/backpressure observation is updated and zero UI notifications are raised.
/// </summary>
public sealed class TelemetryPump : IDisposable
{
    private readonly TelemetryRefreshService _telemetry;
    private readonly Action<TelemetryPollSnapshot>? _render;
    private TelemetryPollSnapshot? _last;

    public TelemetryPump(string ringPath,
                         Action<TelemetryPollSnapshot>? render = null,
                         Func<CancellationToken, Task<string>>? mcpProbe = null)
    {
        _telemetry = new TelemetryRefreshService(ringPath, mcpProbe);
        _render = render;
    }

    public string RingPath => _telemetry.RingPath;

    /// <summary>Most recent observation, updated by <see cref="Consume"/>.</summary>
    public TelemetryPollSnapshot? Last => _last;

    /// <summary>True when the last observation left the ring at capacity (producer will
    /// start dropping frames): the caller must drain again immediately.</summary>
    public bool RingFull => _last is { RingPresent: true } && _last.Pending >= (ulong)SpscRingReader.SlotCount;

    /// <summary>
    /// Drains one poll. Always consumes (advances the consumer tail for the copied
    /// frames); never touches the UI. Run this off the UI thread.
    /// </summary>
    public Task<TelemetryPollSnapshot> PollAsync(CancellationToken cancellationToken) =>
        _telemetry.PollOnceAsync(cancellationToken);

    /// <summary>
    /// Records a poll and, only when <paramref name="render"/> is true, applies it to the
    /// view. Must be called on the UI thread. With render=false this updates the
    /// counters/backpressure observation only and raises zero UI notifications.
    /// </summary>
    public void Consume(TelemetryPollSnapshot snapshot, bool render)
    {
        _last = snapshot;
        if (render)
        {
            _render?.Invoke(snapshot);
        }
    }

    public void Dispose() => _telemetry.Dispose();
}
