using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using CyberMissionControl.Interop;

namespace CyberMissionControl.Services;

/// <summary>
/// Polls the telemetry ring off the UI thread and returns an immutable snapshot.
/// Re-entrancy is prevented by the caller (one poll in flight at a time); Dispose is
/// serialized with an in-flight Drain so the mapped pointer is never released mid-read.
/// </summary>
public sealed class TelemetryRefreshService : IDisposable
{
    /// <summary>
    /// Hard per-poll frame budget. The ring holds 256 slots; draining at most 64 per poll
    /// bounds the UI work of one tick. The remainder stays queued (the consumer tail is
    /// advanced only for the frames actually copied) and is reported as pending.
    /// </summary>
    public const int MaxFramesPerPoll = 64;

    private readonly string _ringPath;
    private readonly Func<CancellationToken, Task<string>>? _mcpProbe;
    private readonly CyberTelemetryFrame[] _buffer = new CyberTelemetryFrame[SpscRingReader.SlotCount];
    private readonly object _gate = new();
    private SpscRingReader? _reader;
    private string? _openError;
    private DateTime _lastMcpAttemptUtc = DateTime.MinValue;
    private string _lastMcpStatus = "NODATA:not-attempted";
    private bool _disposed;

    public TelemetryRefreshService(string ringPath, Func<CancellationToken, Task<string>>? mcpProbe = null)
    {
        _ringPath = ringPath;
        _mcpProbe = mcpProbe;
    }

    public string RingPath => _ringPath;

    public async Task<TelemetryPollSnapshot> PollOnceAsync(CancellationToken cancellationToken)
    {
        TelemetryPollSnapshot? ringSnapshot = null;
        lock (_gate)
        {
            if (_disposed)
            {
                return TelemetryPollSnapshot.Absent(_ringPath, "service-disposed");
            }
            EnsureOpenLocked();
            if (_reader == null || !_reader.IsOpen)
            {
                ringSnapshot = TelemetryPollSnapshot.Absent(_ringPath, _openError);
            }
            else
            {
                SpscRingReader reader = _reader;
                int count = reader.Drain(_buffer.AsSpan(0, MaxFramesPerPoll));
                CyberTelemetryFrame[] frames;
                if (count == 0)
                {
                    frames = Array.Empty<CyberTelemetryFrame>();
                }
                else
                {
                    frames = new CyberTelemetryFrame[count];
                    Array.Copy(_buffer, frames, count);
                }
                ringSnapshot = new TelemetryPollSnapshot
                {
                    RingPresent = true,
                    RingPath = reader.Path,
                    RingMode = reader.Mode,
                    Head = reader.Head,
                    Tail = reader.SharedTail,
                    Cursor = reader.Cursor,
                    Count = count,
                    Frames = frames,
                    FrameBudget = MaxFramesPerPoll
                };
            }
        }

        string? mcpStatus = null;
        bool mcpAttempted = false;
        if (ringSnapshot.Count == 0)
        {
            mcpStatus = await MaybeProbeMcpAsync(cancellationToken).ConfigureAwait(false);
            mcpAttempted = mcpStatus != null;
        }

        if (!mcpAttempted)
        {
            // No MCP fallback data: the ring snapshot already carries everything.
            return ringSnapshot;
        }

        return new TelemetryPollSnapshot
        {
            RingPresent = ringSnapshot.RingPresent,
            RingPath = ringSnapshot.RingPath,
            RingMode = ringSnapshot.RingMode,
            Error = ringSnapshot.Error,
            Head = ringSnapshot.Head,
            Tail = ringSnapshot.Tail,
            Cursor = ringSnapshot.Cursor,
            Count = ringSnapshot.Count,
            Frames = ringSnapshot.Frames,
            FrameBudget = ringSnapshot.FrameBudget,
            McpAttempted = mcpAttempted,
            McpStatus = mcpStatus
        };
    }

    private void EnsureOpenLocked()
    {
        if (_reader is { IsOpen: true })
        {
            return;
        }
        _reader?.Dispose();
        _reader = null;
        if (SpscRingReader.TryOpen(_ringPath, out SpscRingReader? reader, out string error))
        {
            _reader = reader;
            _openError = null;
        }
        else
        {
            _openError = error;
        }
    }

    private async Task<string?> MaybeProbeMcpAsync(CancellationToken cancellationToken)
    {
        if (_mcpProbe == null)
        {
            return null;
        }
        if (DateTime.UtcNow - _lastMcpAttemptUtc < TimeSpan.FromSeconds(15))
        {
            return _lastMcpStatus;
        }
        _lastMcpAttemptUtc = DateTime.UtcNow;
        try
        {
            _lastMcpStatus = await _mcpProbe(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            _lastMcpStatus = "NODATA:cancelled";
        }
        return _lastMcpStatus;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _reader?.Dispose();
            _reader = null;
        }
    }

    /// <summary>
    /// Resolves the ring path: explicit override, CYBER_RING_SHM, then
    /// &lt;repo-root&gt;/build/cyberd_ring.shm found by walking up from the binary.
    /// </summary>
    public static string ResolveRingPath(string? explicitPath = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            return explicitPath;
        }
        string? env = Environment.GetEnvironmentVariable("CYBER_RING_SHM");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return env;
        }
        string root = ResolveRepoRoot();
        return Path.Combine(root, "build", "cyberd_ring.shm");
    }

    public static string ResolveRepoRoot()
    {
        string? dir = AppContext.BaseDirectory;
        for (int i = 0; i < 10 && !string.IsNullOrEmpty(dir); i++)
        {
            if (Directory.Exists(Path.Combine(dir, ".git")) || File.Exists(Path.Combine(dir, "AGENTS.md")))
            {
                return dir;
            }
            dir = Directory.GetParent(dir)?.FullName;
        }
        dir = Environment.CurrentDirectory;
        for (int i = 0; i < 10 && !string.IsNullOrEmpty(dir); i++)
        {
            if (Directory.Exists(Path.Combine(dir, ".git")) || File.Exists(Path.Combine(dir, "AGENTS.md")))
            {
                return dir;
            }
            dir = Directory.GetParent(dir)?.FullName;
        }
        return Environment.CurrentDirectory;
    }
}
