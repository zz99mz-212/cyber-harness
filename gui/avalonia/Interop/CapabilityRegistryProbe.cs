using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;

namespace CyberMissionControl.Interop;

/// <summary>One capability row from the self-check report or the canonical registry.</summary>
public sealed class CapabilityEntry
{
    public string Id { get; init; } = string.Empty;
    public string State { get; init; } = "NODATA:state-absent";
    public string Probe { get; init; } = "NODATA:probe-absent";
    public string Detail { get; init; } = string.Empty;

    public bool IsNoData =>
        State.StartsWith("NODATA", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(State, "NoData", StringComparison.OrdinalIgnoreCase);
}

/// <summary>
/// Immutable capability-registry reading. Either real parsed JSON (<see cref="Present"/>)
/// or typed absence with a reason. It never synthesizes a capability.
/// </summary>
public sealed class CapabilityRegistrySnapshot
{
    public bool Present { get; init; }
    public string Source { get; init; } = string.Empty;
    public string? Error { get; init; }
    public int Total { get; init; }
    public int Admissible { get; init; }
    public int NoData { get; init; }
    public bool Ok { get; init; }
    public CapabilityEntry[] Capabilities { get; init; } = Array.Empty<CapabilityEntry>();
    public string[] Failures { get; init; } = Array.Empty<string>();

    public static CapabilityRegistrySnapshot Absent(string source, string error) => new()
    {
        Present = false,
        Source = source,
        Error = error
    };
}

/// <summary>
/// Bounded, read-only reader of the capability registry / self-check JSON.
///
/// The cockpit never runs <c>cyber self-check</c> itself: the probe is a bounded file
/// read (max <see cref="MaxBytes"/>) of a JSON the operator or a build step produced.
/// Two shapes are accepted:
///   - the self-check report: {"admissible","capabilities":[{"id","probe","state"}],
///     "failures","nodata","ok","total"}
///   - the canonical registry: {"capabilities":[{"id","state","nodata_reason",...}],
///     "schema":"cyber.capability_registry.v1"}
/// Anything else is NODATA with a reason, never an empty success.
/// </summary>
public static class CapabilityRegistryProbe
{
    public const long MaxBytes = 4 * 1024 * 1024;
    public const string AbsentReason = "NODATA:capability-registry-absent";

    public static string[] CandidatePaths(string repoRoot) => new[]
    {
        Path.Combine(repoRoot, "build", "self-check.json"),
        Path.Combine(repoRoot, ".cyber", "self-check.json"),
        Path.Combine(repoRoot, "build", "capability_registry.json"),
        Path.Combine(repoRoot, ".cyber", "capability_registry.json")
    };

    /// <summary>First existing candidate in the exact order <see cref="Read"/> would use,
    /// or null when none exists. Lets a caller cheaply detect "nothing to re-read".</summary>
    public static string? ResolveExisting(string repoRoot)
    {
        string? explicitPath = Environment.GetEnvironmentVariable("CYBER_CAPABILITY_JSON");
        if (!string.IsNullOrWhiteSpace(explicitPath) && File.Exists(explicitPath))
        {
            return explicitPath;
        }
        foreach (string candidate in CandidatePaths(repoRoot))
        {
            if (!string.IsNullOrWhiteSpace(candidate) && File.Exists(candidate))
            {
                return candidate;
            }
        }
        return null;
    }

    public static CapabilityRegistrySnapshot Read(string repoRoot)
    {
        string? explicitPath = Environment.GetEnvironmentVariable("CYBER_CAPABILITY_JSON");
        IEnumerable<string> candidates = string.IsNullOrWhiteSpace(explicitPath)
            ? CandidatePaths(repoRoot)
            : Prepend(explicitPath, CandidatePaths(repoRoot));

        foreach (string candidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(candidate) || !File.Exists(candidate))
            {
                continue;
            }
            if (!TryReadBounded(candidate, out string json, out string? readError))
            {
                return CapabilityRegistrySnapshot.Absent(candidate, readError ?? "capability-read-failed");
            }
            CapabilityRegistrySnapshot parsed = Parse(json, candidate);
            if (!parsed.Present && readError != null && parsed.Error != null)
            {
                // Keep the read error (e.g. truncated) visible instead of hiding it.
                return CapabilityRegistrySnapshot.Absent(candidate, readError + ":" + parsed.Error);
            }
            return parsed;
        }
        return CapabilityRegistrySnapshot.Absent(AbsentReason, "no-self-check-json-present");
    }

    private static IEnumerable<string> Prepend(string first, IEnumerable<string> rest)
    {
        yield return first;
        foreach (string item in rest)
        {
            yield return item;
        }
    }

    private static bool TryReadBounded(string path, out string text, out string? error)
    {
        text = string.Empty;
        error = null;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            long length = stream.Length;
            if (length <= 0)
            {
                error = "capability-json-empty";
                return false;
            }
            int toRead = (int)Math.Min(length, MaxBytes);
            byte[] buffer = new byte[toRead];
            int read = 0;
            while (read < toRead)
            {
                int chunk = stream.Read(buffer, read, toRead - read);
                if (chunk <= 0)
                {
                    break;
                }
                read += chunk;
            }
            if (length > MaxBytes)
            {
                error = "capability-json-truncated";
            }
            text = Encoding.UTF8.GetString(buffer, 0, read);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            error = "capability-read-failed:" + ex.GetType().Name;
            return false;
        }
    }

    /// <summary>Parses either accepted JSON shape. A blank or malformed document is
    /// explicit absence, never zero capabilities presented as success.</summary>
    public static CapabilityRegistrySnapshot Parse(string json, string source)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return CapabilityRegistrySnapshot.Absent(source, "capability-json-empty");
        }
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json);
        }
        catch (JsonException)
        {
            return CapabilityRegistrySnapshot.Absent(source, "capability-json-invalid");
        }

        using (document)
        {
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return CapabilityRegistrySnapshot.Absent(source, "capability-json-not-object");
            }
            if (!root.TryGetProperty("capabilities", out JsonElement caps) || caps.ValueKind != JsonValueKind.Array)
            {
                return CapabilityRegistrySnapshot.Absent(source, "capability-json-no-capabilities-array");
            }

            var entries = new List<CapabilityEntry>();
            foreach (JsonElement cap in caps.EnumerateArray())
            {
                if (cap.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }
                string id = GetString(cap, "id");
                if (string.IsNullOrWhiteSpace(id))
                {
                    continue;
                }
                string state = GetString(cap, "state");
                string probe = GetString(cap, "probe");
                string detail = GetString(cap, "nodata_reason");
                if (string.IsNullOrEmpty(detail))
                {
                    detail = GetString(cap, "telemetry");
                }
                if (string.IsNullOrEmpty(detail))
                {
                    detail = GetString(cap, "entry_point");
                }
                entries.Add(new CapabilityEntry
                {
                    Id = id,
                    State = string.IsNullOrEmpty(state) ? "NODATA:state-absent" : state,
                    Probe = string.IsNullOrEmpty(probe) ? "NODATA:probe-absent" : probe,
                    Detail = detail
                });
            }

            int computedNoData = 0;
            int computedAdmissible = 0;
            foreach (CapabilityEntry entry in entries)
            {
                if (entry.IsNoData)
                {
                    computedNoData++;
                }
                else if (IsAdmissible(entry.State))
                {
                    computedAdmissible++;
                }
            }

            return new CapabilityRegistrySnapshot
            {
                Present = true,
                Source = source,
                Total = GetInt(root, "total", entries.Count),
                Admissible = GetInt(root, "admissible", computedAdmissible),
                NoData = GetInt(root, "nodata", computedNoData),
                Ok = GetBool(root, "ok", GetStringArray(root, "failures").Length == 0),
                Capabilities = entries.ToArray(),
                Failures = GetStringArray(root, "failures")
            };
        }
    }

    private static bool IsAdmissible(string state) =>
        string.Equals(state, "Reachable", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(state, "Exercised", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(state, "Observed", StringComparison.OrdinalIgnoreCase);

    private static string GetString(JsonElement element, string name) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty
            : string.Empty;

    private static int GetInt(JsonElement element, string name, int fallback) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int parsed)
            ? parsed
            : fallback;

    private static bool GetBool(JsonElement element, string name, bool fallback) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? value.GetBoolean()
            : fallback;

    private static string[] GetStringArray(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out JsonElement value) || value.ValueKind != JsonValueKind.Array)
        {
            return Array.Empty<string>();
        }
        var items = new List<string>();
        foreach (JsonElement item in value.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String)
            {
                items.Add(item.GetString() ?? string.Empty);
            }
        }
        return items.ToArray();
    }
}
