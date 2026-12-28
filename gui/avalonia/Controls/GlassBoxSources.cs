using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.Json;
using CyberMissionControl.Services;
using CyberMissionControl.ViewModels;

namespace CyberMissionControl.Controls;

/// <summary>
/// File-backed probes shared by the four glass-box inspector panels.
///
/// Every panel is wired to a real artifact when it exists and degrades to a typed
/// <c>NODATA:&lt;reason&gt;</c> source chip when it does not. Nothing here invents a
/// row, a counter or a green state: a missing or malformed file yields an empty row
/// set and an explicit absence string.
/// </summary>
public static class GlassBoxPaths
{
    public const string CertifyReceipt = ".cyber/certify-v2/receipt.json";
    public const string CockpitSnapshot = ".cyber/cockpit/kg_snapshot.json";
    public const string FrontierBars = ".cyber/frontier_bars.toml";
    public const string LockdownAudit = ".cyber/lockdown_audit.md";

    public const long MaxFileBytes = 8L * 1024 * 1024;

    /// <summary>Repo root: an explicit test root wins, else the shared resolver.</summary>
    public static string Root(string? explicitRoot) =>
        string.IsNullOrWhiteSpace(explicitRoot)
            ? TelemetryRefreshService.ResolveRepoRoot()
            : explicitRoot!;

    public static string FullPath(string root, string relativePath) =>
        Path.Combine(root, relativePath.Replace('/', Path.DirectorySeparatorChar));

    /// <summary>
    /// LIVE/STALE/NODATA/ERROR chip. The token is always first so a rail can be
    /// scanned without parsing prose.
    /// </summary>
    public static string Chip(string state, string relativePath) =>
        state == "LIVE" ? $"LIVE · {relativePath}"
        : state.StartsWith("ERROR", StringComparison.Ordinal) ? $"ERROR · {relativePath}"
        : $"{state} · {relativePath}";

    public static string Token(string? chip) => PanelViewModelBase.ChipToken(chip);
}

/// <summary>One bounded read: state plus the exact bytes read, never a guess.</summary>
public sealed record GlassBoxFile(
    string RelativePath,
    string FullPath,
    string State,
    string? Text,
    long Bytes,
    DateTimeOffset ModifiedUtc)
{
    public bool IsLive => State == "LIVE";

    public string Chip => GlassBoxPaths.Chip(State, RelativePath);

    public static GlassBoxFile Read(string root, string relativePath, long maxBytes = GlassBoxPaths.MaxFileBytes)
    {
        string full = GlassBoxPaths.FullPath(root, relativePath);
        try
        {
            var info = new FileInfo(full);
            if (!info.Exists)
            {
                return new GlassBoxFile(relativePath, full, "NODATA:file-absent", null, 0, default);
            }
            if (info.Length > maxBytes)
            {
                return new GlassBoxFile(relativePath, full, "NODATA:file-too-large", null, info.Length, info.LastWriteTimeUtc);
            }
            return new GlassBoxFile(
                relativePath,
                full,
                "LIVE",
                File.ReadAllText(full),
                info.Length,
                info.LastWriteTimeUtc);
        }
        catch (IOException)
        {
            return new GlassBoxFile(relativePath, full, "ERROR:read-failed", null, 0, default);
        }
        catch (UnauthorizedAccessException)
        {
            return new GlassBoxFile(relativePath, full, "ERROR:access-denied", null, 0, default);
        }
    }
}

/// <summary>One gate row from <c>.cyber/certify-v2/receipt.json</c>.</summary>
public sealed class CertifyGateRow
{
    public string Id { get; init; } = "NODATA:gate-id";
    public string Title { get; init; } = "NODATA:gate-title";
    public string Status { get; init; } = "NODATA:gate-status";
    public string ExitText { get; init; } = "NODATA:exit-code";
    public string WallText { get; init; } = "NODATA:wall-ms";
    public string Artifact { get; init; } = "NODATA:artifact";
}

/// <summary>
/// Defensive reader for the certify-v2 receipt. A missing file, a malformed
/// document or an absent field is a typed NODATA string; counts are nullable so
/// they can never masquerade as zero.
/// </summary>
public sealed class CertifyReceipt
{
    public const string NodataAbsent = "NODATA:certify-receipt-absent";
    public const string NodataParseError = "NODATA:certify-receipt-parse-error";

    private static readonly IReadOnlyList<CertifyGateRow> EmptyGates = Array.Empty<CertifyGateRow>();

    public string State { get; init; } = NodataAbsent;
    public string SourcePath { get; init; } = string.Empty;
    public string Schema { get; init; } = "NODATA:schema-absent";
    public int? BlocksPassed { get; init; }
    public int? BlocksTotal { get; init; }
    public int? Failed { get; init; }
    public int? NoDataCount { get; init; }
    public bool? AllGatesPassed { get; init; }
    public bool? CertifiedV2 { get; init; }
    public IReadOnlyList<CertifyGateRow> Gates { get; init; } = EmptyGates;

    public string Chip => GlassBoxPaths.Chip(State, GlassBoxPaths.CertifyReceipt);

    public string Summary => State == "LIVE"
        ? $"certify-v2 {Text(BlocksPassed)}/{Text(BlocksTotal)} blocks · " +
          $"failed={Text(Failed)} · nodata={Text(NoDataCount)} · certified={Bool(CertifiedV2)}"
        : State;

    public CertifyGateRow? Gate(string id)
    {
        foreach (CertifyGateRow gate in Gates)
        {
            if (string.Equals(gate.Id, id, StringComparison.OrdinalIgnoreCase))
            {
                return gate;
            }
        }
        return null;
    }

    public string GateStatus(string id) => Gate(id)?.Status ?? "NODATA:gate-" + id + "-absent";

    public static CertifyReceipt Read(string root)
    {
        GlassBoxFile file = GlassBoxFile.Read(root, GlassBoxPaths.CertifyReceipt);
        if (!file.IsLive || file.Text == null)
        {
            return new CertifyReceipt { State = file.State, SourcePath = file.FullPath };
        }
        return Parse(file.Text, file.FullPath);
    }

    public static CertifyReceipt Parse(string json, string path)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return new CertifyReceipt { State = NodataAbsent, SourcePath = path };
        }
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 32
            });
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return new CertifyReceipt { State = NodataParseError, SourcePath = path };
            }

            var gates = new List<CertifyGateRow>();
            if (root.TryGetProperty("gates", out JsonElement gateArray) &&
                gateArray.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in gateArray.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }
                    gates.Add(new CertifyGateRow
                    {
                        Id = Field(item, "id", "NODATA:gate-id"),
                        Title = Field(item, "title", "NODATA:gate-title"),
                        Status = Field(item, "status", "NODATA:gate-status"),
                        ExitText = Field(item, "exit_code", "NODATA:exit-code"),
                        WallText = Field(item, "wall_ms", "NODATA:wall-ms"),
                        Artifact = Field(item, "artifact", "NODATA:artifact")
                    });
                }
            }

            return new CertifyReceipt
            {
                State = "LIVE",
                SourcePath = path,
                Schema = Field(root, "schema", "NODATA:schema-absent"),
                BlocksPassed = Int(root, "blocks_passed"),
                BlocksTotal = Int(root, "blocks_total"),
                Failed = Int(root, "failed"),
                NoDataCount = Int(root, "nodata"),
                AllGatesPassed = BoolOrNull(root, "all_gates_passed"),
                CertifiedV2 = BoolOrNull(root, "certified_v2"),
                Gates = gates
            };
        }
        catch (JsonException)
        {
            return new CertifyReceipt { State = NodataParseError, SourcePath = path };
        }
        catch (InvalidOperationException)
        {
            return new CertifyReceipt { State = NodataParseError, SourcePath = path };
        }
    }

    private static string Field(JsonElement obj, string name, string fallback)
    {
        if (!obj.TryGetProperty(name, out JsonElement value))
        {
            return fallback;
        }
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() ?? fallback,
            JsonValueKind.Number => value.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => fallback
        };
    }

    private static int? Int(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement value) &&
        value.ValueKind == JsonValueKind.Number &&
        value.TryGetInt32(out int parsed)
            ? parsed
            : null;

    private static bool? BoolOrNull(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? value.GetBoolean()
            : null;

    private static string Text(int? value) =>
        value.HasValue ? value.Value.ToString(CultureInfo.InvariantCulture) : "NODATA";

    private static string Bool(bool? value) =>
        value.HasValue ? (value.Value ? "true" : "false") : "NODATA";
}

/// <summary>One <c>[[bars]]</c> entry from <c>.cyber/frontier_bars.toml</c>.</summary>
public sealed class FrontierBarRow
{
    public string Dimension { get; init; } = "NODATA:dimension";
    public string MetricId { get; init; } = "NODATA:metric-id";
    public string Direction { get; init; } = "NODATA:direction";
    public string T0FloorText { get; init; } = "NODATA:t0";
    public string T2FrontierText { get; init; } = "NODATA:t2";
    public string T3StretchText { get; init; } = "NODATA:t3";
    public string ProducerRule { get; init; } = "NODATA:producer-rule";
}

/// <summary>
/// Minimal, defensive reader for the frontier-bars TOML subset this repo writes
/// (<c>[[bars]]</c> tables of scalar keys). It is not a general TOML parser; any
/// unparsed line is simply not turned into a row.
/// </summary>
public sealed class FrontierBars
{
    public const string NodataAbsent = "NODATA:frontier-bars-absent";

    private static readonly IReadOnlyList<FrontierBarRow> Empty = Array.Empty<FrontierBarRow>();

    public string State { get; init; } = NodataAbsent;
    public string SourcePath { get; init; } = string.Empty;
    public IReadOnlyList<FrontierBarRow> Bars { get; init; } = Empty;

    public string Chip => GlassBoxPaths.Chip(State, GlassBoxPaths.FrontierBars);

    public static FrontierBars Read(string root)
    {
        GlassBoxFile file = GlassBoxFile.Read(root, GlassBoxPaths.FrontierBars);
        if (!file.IsLive || file.Text == null)
        {
            return new FrontierBars { State = file.State, SourcePath = file.FullPath };
        }
        return Parse(file.Text, file.FullPath);
    }

    public static FrontierBars Parse(string text, string path)
    {
        var bars = new List<FrontierBarRow>();
        var current = new Dictionary<string, string>(StringComparer.Ordinal);
        bool inBar = false;

        void Flush()
        {
            if (!inBar)
            {
                return;
            }
            bars.Add(new FrontierBarRow
            {
                Dimension = Value(current, "dimension"),
                MetricId = Value(current, "metric_id"),
                Direction = Value(current, "direction"),
                T0FloorText = Value(current, "t0_floor"),
                T2FrontierText = Value(current, "t2_frontier"),
                T3StretchText = Value(current, "t3_stretch"),
                ProducerRule = Value(current, "producer_rule")
            });
            current.Clear();
        }

        foreach (string rawLine in text.Split('\n'))
        {
            string line = StripComment(rawLine).Trim();
            if (line.Length == 0)
            {
                continue;
            }
            if (line == "[[bars]]")
            {
                Flush();
                inBar = true;
                continue;
            }
            if (!inBar)
            {
                continue;
            }
            int equals = line.IndexOf('=');
            if (equals <= 0)
            {
                continue;
            }
            string key = line[..equals].Trim();
            string value = line[(equals + 1)..].Trim().Trim('"');
            current[key] = value;
        }
        Flush();

        return new FrontierBars
        {
            State = "LIVE",
            SourcePath = path,
            Bars = bars
        };
    }

    private static string StripComment(string line)
    {
        bool quoted = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                quoted = !quoted;
            }
            else if (c == '#' && !quoted)
            {
                return line[..i];
            }
        }
        return line;
    }

    private static string Value(IReadOnlyDictionary<string, string> map, string key) =>
        map.TryGetValue(key, out string? value) && !string.IsNullOrWhiteSpace(value)
            ? value
            : "NODATA:" + key.Replace('_', '-');
}
