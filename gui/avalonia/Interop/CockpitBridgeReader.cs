using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.Json;

namespace CyberMissionControl.Interop;

/// <summary>One KG node from the cockpit bridge snapshot.</summary>
public sealed class CockpitKgNode
{
    public string Id { get; init; } = NodataNotAvailable;
    public string Kind { get; init; } = NodataNotAvailable;
    public string Label { get; init; } = NodataNotAvailable;
    public IReadOnlyDictionary<string, string> Attrs { get; init; } =
        new Dictionary<string, string>(StringComparer.Ordinal);

    public const string NodataNotAvailable = "NODATA:node-field-absent";
}

/// <summary>One directed KG edge from the cockpit bridge snapshot.</summary>
public sealed class CockpitKgEdge
{
    public string From { get; init; } = string.Empty;
    public string To { get; init; } = string.Empty;
    public string Kind { get; init; } = string.Empty;
    public double Weight { get; init; }
}

/// <summary>
/// Defensive reader for the C++ <c>cyber::bridge</c> snapshot JSON. A missing,
/// malformed or partial document degrades to typed NODATA strings; it never
/// throws and never fabricates a node, receipt or counter.
/// </summary>
public sealed class CockpitBridgeSnapshot
{
    public const string NodataPrefix = "NODATA:";
    public const string NodataAbsent = "NODATA:snapshot-absent";
    public const string NodataParseError = "NODATA:snapshot-parse-error";
    public const string NodataTooLarge = "NODATA:snapshot-too-large";
    public const string NodataReadError = "NODATA:snapshot-read-error";

    private static readonly IReadOnlyList<CockpitKgNode> EmptyNodes = Array.Empty<CockpitKgNode>();
    private static readonly IReadOnlyList<CockpitKgEdge> EmptyEdges = Array.Empty<CockpitKgEdge>();
    private static readonly IReadOnlyList<string> EmptyStrings = Array.Empty<string>();
    private static readonly IReadOnlyDictionary<string, string> EmptyStringMap =
        new Dictionary<string, string>(StringComparer.Ordinal);
    private static readonly IReadOnlyDictionary<string, ulong> EmptyCounterMap =
        new Dictionary<string, ulong>();

    public string State { get; init; } = NodataAbsent;
    public string SourcePath { get; init; } = string.Empty;
    public IReadOnlyList<CockpitKgNode> Nodes { get; init; } = EmptyNodes;
    public IReadOnlyList<CockpitKgEdge> Edges { get; init; } = EmptyEdges;
    public IReadOnlyDictionary<string, string> Mag { get; init; } = EmptyStringMap;
    public IReadOnlyList<string> Receipts { get; init; } = EmptyStrings;
    public IReadOnlyDictionary<string, ulong> ContextBudget { get; init; } = EmptyCounterMap;
    public IReadOnlyDictionary<string, ulong> Ingest { get; init; } = EmptyCounterMap;
    public IReadOnlyDictionary<string, ulong> Dropped { get; init; } = EmptyCounterMap;
    public IReadOnlyList<string> Nodata { get; init; } = EmptyStrings;
    public bool Truncated { get; init; }
    public string Sha256 { get; init; } = NodataPrefix + "sha-not-computed";

    public static CockpitBridgeSnapshot Absent(string path, string reason) => new()
    {
        State = reason,
        SourcePath = path
    };

    /// <summary>Bounded read + parse. An oversized or unreadable file is typed NODATA.</summary>
    public static CockpitBridgeSnapshot ReadFile(string path, long maxBytes)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return Absent(path, NodataAbsent);
        }
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                return Absent(path, NodataAbsent);
            }
            if (info.Length > maxBytes)
            {
                return Absent(path, NodataTooLarge);
            }
            string json = File.ReadAllText(path);
            return Parse(json, path);
        }
        catch (IOException)
        {
            return Absent(path, NodataReadError);
        }
        catch (UnauthorizedAccessException)
        {
            return Absent(path, NodataReadError);
        }
    }

    public static CockpitBridgeSnapshot Parse(string json, string path)
    {
        var nodata = new List<string>();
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
                return Absent(path, NodataParseError);
            }

            var nodes = new List<CockpitKgNode>();
            if (TryArray(root, "nodes", out JsonElement nodeArr))
            {
                foreach (JsonElement item in nodeArr.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }
                    nodes.Add(new CockpitKgNode
                    {
                        Id = TryString(item, "id", NodataPrefix + "node-id-absent"),
                        Kind = TryString(item, "kind", NodataPrefix + "node-kind-absent"),
                        Label = TryString(item, "label", NodataPrefix + "node-label-absent"),
                        Attrs = TryStringMap(item, "attrs")
                    });
                }
            }
            else
            {
                nodata.Add(NodataPrefix + "field:nodes-absent");
            }

            var edges = new List<CockpitKgEdge>();
            if (TryArray(root, "edges", out JsonElement edgeArr))
            {
                foreach (JsonElement item in edgeArr.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }
                    edges.Add(new CockpitKgEdge
                    {
                        From = TryString(item, "from", string.Empty),
                        To = TryString(item, "to", string.Empty),
                        Kind = TryString(item, "kind", NodataPrefix + "edge-kind-absent"),
                        Weight = TryDouble(item, "weight")
                    });
                }
            }
            else
            {
                nodata.Add(NodataPrefix + "field:edges-absent");
            }

            var receipts = new List<string>();
            if (TryArray(root, "receipts", out JsonElement receiptArr))
            {
                foreach (JsonElement item in receiptArr.EnumerateArray())
                {
                    receipts.Add(item.ValueKind == JsonValueKind.String
                        ? item.GetString() ?? string.Empty
                        : item.GetRawText());
                }
            }

            if (TryArray(root, "nodata", out JsonElement nodataArr))
            {
                foreach (JsonElement item in nodataArr.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        nodata.Add(item.GetString() ?? string.Empty);
                    }
                }
            }

            string sha = TryString(root, "sha256", NodataPrefix + "sha-not-computed");
            return new CockpitBridgeSnapshot
            {
                State = "LIVE",
                SourcePath = path,
                Nodes = nodes,
                Edges = edges,
                Mag = TryStringMap(root, "mag"),
                Receipts = receipts,
                ContextBudget = TryCounterMap(root, "context_budget"),
                Ingest = TryCounterMap(root, "ingest"),
                Dropped = TryCounterMap(root, "dropped"),
                Nodata = nodata,
                Truncated = TryBool(root, "truncated"),
                Sha256 = sha
            };
        }
        catch (JsonException)
        {
            return Absent(path, NodataParseError);
        }
        catch (InvalidOperationException)
        {
            return Absent(path, NodataParseError);
        }
    }

    private static bool TryArray(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.TryGetProperty(name, out value) && value.ValueKind == JsonValueKind.Array)
        {
            return true;
        }
        value = default;
        return false;
    }

    private static string TryString(JsonElement obj, string name, string fallback)
    {
        if (!obj.TryGetProperty(name, out JsonElement value))
        {
            return fallback;
        }
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() ?? fallback,
            JsonValueKind.Number => value.GetRawText(),
            _ => fallback
        };
    }

    private static double TryDouble(JsonElement obj, string name)
    {
        if (obj.TryGetProperty(name, out JsonElement value) &&
            value.ValueKind == JsonValueKind.Number &&
            value.TryGetDouble(out double parsed))
        {
            return parsed;
        }
        return 0.0;
    }

    private static bool TryBool(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.True;

    private static IReadOnlyDictionary<string, string> TryStringMap(JsonElement obj, string name)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!obj.TryGetProperty(name, out JsonElement value) || value.ValueKind != JsonValueKind.Object)
        {
            return result;
        }
        foreach (JsonProperty p in value.EnumerateObject())
        {
            result[p.Name] = p.Value.ValueKind == JsonValueKind.String
                ? p.Value.GetString() ?? string.Empty
                : p.Value.GetRawText();
        }
        return result;
    }

    private static IReadOnlyDictionary<string, ulong> TryCounterMap(JsonElement obj, string name)
    {
        var result = new Dictionary<string, ulong>(StringComparer.Ordinal);
        if (!obj.TryGetProperty(name, out JsonElement value) || value.ValueKind != JsonValueKind.Object)
        {
            return result;
        }
        foreach (JsonProperty p in value.EnumerateObject())
        {
            if (p.Value.ValueKind == JsonValueKind.Number && p.Value.TryGetUInt64(out ulong n))
            {
                result[p.Name] = n;
            }
            // Non-numeric values are typed absences: they are omitted, never
            // coerced to a plausible-looking zero.
        }
        return result;
    }

    public static string FormatCounter(ulong value) =>
        value.ToString(CultureInfo.InvariantCulture);
}
