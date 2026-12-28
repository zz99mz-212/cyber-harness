using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.Json;

namespace CyberMissionControl.Interop;

/// <summary>One name/value row rendered from a snapshot counter map.</summary>
public sealed class SnapshotCounterRow
{
    public string Name { get; init; } = string.Empty;
    public string ValueText { get; init; } = string.Empty;
}

/// <summary>One bounded synthesis/repair attempt from the snapshot.</summary>
public sealed class SynthesisAttemptRow
{
    public string TaskClass { get; init; } = CockpitPanelsSnapshot.NodataField;
    public string Provider { get; init; } = CockpitPanelsSnapshot.NodataField;
    public string Model { get; init; } = CockpitPanelsSnapshot.NodataField;
    public string FinishReason { get; init; } = CockpitPanelsSnapshot.NodataField;
    public string TokensText { get; init; } = CockpitPanelsSnapshot.NodataField;
    public string Recovered { get; init; } = CockpitPanelsSnapshot.NodataField;
    public string Outcome { get; init; } = CockpitPanelsSnapshot.NodataField;
}

/// <summary>One effective tunable from the snapshot.</summary>
public sealed class TunableRow
{
    public string Name { get; init; } = CockpitPanelsSnapshot.NodataField;
    public string Value { get; init; } = CockpitPanelsSnapshot.NodataField;
    public string Source { get; init; } = CockpitPanelsSnapshot.NodataField;
}

/// <summary>One provider entry and its lease state.</summary>
public sealed class ProviderRow
{
    public string Name { get; init; } = CockpitPanelsSnapshot.NodataField;
    public string Kind { get; init; } = CockpitPanelsSnapshot.NodataField;
    public string State { get; init; } = CockpitPanelsSnapshot.NodataField;
    public string PriorityText { get; init; } = CockpitPanelsSnapshot.NodataField;
}

/// <summary>
/// Defensive reader for the Wave-9 cockpit snapshot areas (seal census,
/// discovery, prerequisites, goals, plans, synthesis attempts, tunables and
/// provider selection). It shares the same document as
/// <see cref="CockpitBridgeSnapshot"/> but never throws: an absent field is a
/// typed NODATA string, never a zero or a plausible-looking value.
/// </summary>
public sealed class CockpitPanelsSnapshot
{
    public const string NodataPrefix = "NODATA:";
    public const string NodataField = "NODATA:field-absent";
    public const string NodataAbsent = "NODATA:snapshot-absent";
    public const string NodataParseError = "NODATA:snapshot-parse-error";
    public const string NodataTooLarge = "NODATA:snapshot-too-large";
    public const string NodataReadError = "NODATA:snapshot-read-error";

    private static readonly IReadOnlyDictionary<string, string> EmptyMap =
        new Dictionary<string, string>(StringComparer.Ordinal);
    private static readonly IReadOnlyList<string> EmptyStrings = Array.Empty<string>();
    private static readonly IReadOnlyList<SnapshotCounterRow> EmptyCounters =
        Array.Empty<SnapshotCounterRow>();
    private static readonly IReadOnlyList<SynthesisAttemptRow> EmptyAttempts =
        Array.Empty<SynthesisAttemptRow>();
    private static readonly IReadOnlyList<TunableRow> EmptyTunables = Array.Empty<TunableRow>();
    private static readonly IReadOnlyList<ProviderRow> EmptyProviders = Array.Empty<ProviderRow>();

    public string State { get; init; } = NodataAbsent;
    public string SourcePath { get; init; } = string.Empty;
    public IReadOnlyDictionary<string, string> Seal { get; init; } = EmptyMap;
    public IReadOnlyDictionary<string, string> Discovery { get; init; } = EmptyMap;
    public IReadOnlyDictionary<string, string> Prerequisites { get; init; } = EmptyMap;
    public IReadOnlyList<SnapshotCounterRow> Goals { get; init; } = EmptyCounters;
    public IReadOnlyList<SnapshotCounterRow> Plans { get; init; } = EmptyCounters;
    public IReadOnlyList<SynthesisAttemptRow> Synthesis { get; init; } = EmptyAttempts;
    public IReadOnlyList<TunableRow> Tunables { get; init; } = EmptyTunables;
    public IReadOnlyDictionary<string, string> Providers { get; init; } = EmptyMap;
    public IReadOnlyList<string> ProviderFailover { get; init; } = EmptyStrings;
    public IReadOnlyList<ProviderRow> ProviderRows { get; init; } = EmptyProviders;
    public IReadOnlyList<string> Nodata { get; init; } = EmptyStrings;

    /// <summary>A map value or the typed NODATA string for that key.</summary>
    public static string ValueOrNoData(IReadOnlyDictionary<string, string> map, string key)
    {
        if (map.TryGetValue(key, out string? value) && !string.IsNullOrEmpty(value))
        {
            return value;
        }
        return NodataPrefix + key + "-absent";
    }

    public static CockpitPanelsSnapshot Absent(string path, string reason) => new()
    {
        State = reason,
        SourcePath = path
    };

    public static CockpitPanelsSnapshot ReadFile(string path, long maxBytes)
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
            return Parse(File.ReadAllText(path), path);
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

    public static CockpitPanelsSnapshot Parse(string json, string path)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return Absent(path, NodataAbsent);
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
                return Absent(path, NodataParseError);
            }

            var nodata = new List<string>();
            if (root.TryGetProperty("nodata", out JsonElement nodataArr) &&
                nodataArr.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in nodataArr.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        nodata.Add(item.GetString() ?? string.Empty);
                    }
                }
            }

            var seal = new Dictionary<string, string>(StringComparer.Ordinal);
            FlattenObject(root, "seal", seal);
            var discovery = new Dictionary<string, string>(StringComparer.Ordinal);
            FlattenObject(root, "discovery", discovery);
            var prerequisites = new Dictionary<string, string>(StringComparer.Ordinal);
            FlattenObject(root, "prerequisites", prerequisites);

            var providers = new Dictionary<string, string>(StringComparer.Ordinal);
            FlattenObject(root, "providers", providers, skipNestedArrays: true);
            var failover = new List<string>();
            var providerRows = new List<ProviderRow>();
            if (root.TryGetProperty("providers", out JsonElement provObj) &&
                provObj.ValueKind == JsonValueKind.Object)
            {
                if (provObj.TryGetProperty("failover", out JsonElement failArr) &&
                    failArr.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement item in failArr.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String)
                        {
                            failover.Add(item.GetString() ?? string.Empty);
                        }
                    }
                }
                if (provObj.TryGetProperty("providers", out JsonElement provArr) &&
                    provArr.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement item in provArr.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.Object)
                        {
                            continue;
                        }
                        providerRows.Add(new ProviderRow
                        {
                            Name = FieldString(item, "name"),
                            Kind = FieldString(item, "kind"),
                            State = FieldString(item, "state"),
                            PriorityText = FieldRaw(item, "priority")
                        });
                    }
                }
            }

            var synthesis = new List<SynthesisAttemptRow>();
            if (root.TryGetProperty("synthesis", out JsonElement synthArr) &&
                synthArr.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in synthArr.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }
                    synthesis.Add(new SynthesisAttemptRow
                    {
                        TaskClass = FieldString(item, "task_class"),
                        Provider = FieldString(item, "provider"),
                        Model = FieldString(item, "model"),
                        FinishReason = FieldString(item, "finish_reason"),
                        TokensText = FieldRaw(item, "tokens_in") + "/" + FieldRaw(item, "tokens_out"),
                        Recovered = FieldString(item, "recovered"),
                        Outcome = FieldString(item, "outcome")
                    });
                }
            }

            var tunables = new List<TunableRow>();
            if (root.TryGetProperty("tunables", out JsonElement tuneArr) &&
                tuneArr.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in tuneArr.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }
                    tunables.Add(new TunableRow
                    {
                        Name = FieldString(item, "name"),
                        Value = FieldString(item, "value"),
                        Source = FieldString(item, "source")
                    });
                }
            }

            return new CockpitPanelsSnapshot
            {
                State = "LIVE",
                SourcePath = path,
                Seal = seal,
                Discovery = discovery,
                Prerequisites = prerequisites,
                Goals = CounterRows(root, "goals"),
                Plans = CounterRows(root, "plans"),
                Synthesis = synthesis,
                Tunables = tunables,
                Providers = providers,
                ProviderFailover = failover,
                ProviderRows = providerRows,
                Nodata = nodata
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

    private static void FlattenObject(JsonElement root, string name,
                                      Dictionary<string, string> map,
                                      bool skipNestedArrays = false)
    {
        if (!root.TryGetProperty(name, out JsonElement obj) || obj.ValueKind != JsonValueKind.Object)
        {
            return;
        }
        Flatten(obj, map, string.Empty, skipNestedArrays);
    }

    private static void Flatten(JsonElement obj, Dictionary<string, string> map,
                                string prefix, bool skipNestedArrays)
    {
        foreach (JsonProperty p in obj.EnumerateObject())
        {
            string key = prefix.Length == 0 ? p.Name : prefix + ":" + p.Name;
            switch (p.Value.ValueKind)
            {
                case JsonValueKind.Object:
                    Flatten(p.Value, map, key, skipNestedArrays);
                    break;
                case JsonValueKind.Array:
                    if (!skipNestedArrays)
                    {
                        map[key] = "[" + p.Value.GetArrayLength().ToString(CultureInfo.InvariantCulture) + "]";
                    }
                    break;
                case JsonValueKind.String:
                    map[key] = p.Value.GetString() ?? string.Empty;
                    break;
                case JsonValueKind.Number:
                case JsonValueKind.True:
                case JsonValueKind.False:
                    map[key] = p.Value.GetRawText();
                    break;
                default:
                    break;
            }
        }
    }

    private static IReadOnlyList<SnapshotCounterRow> CounterRows(JsonElement root, string name)
    {
        var rows = new List<SnapshotCounterRow>();
        if (!root.TryGetProperty(name, out JsonElement obj) || obj.ValueKind != JsonValueKind.Object)
        {
            return rows;
        }
        foreach (JsonProperty p in obj.EnumerateObject())
        {
            if (p.Value.ValueKind != JsonValueKind.Number)
            {
                continue;
            }
            rows.Add(new SnapshotCounterRow
            {
                Name = p.Name,
                ValueText = p.Value.GetRawText()
            });
        }
        return rows;
    }

    private static string FieldString(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out JsonElement value))
        {
            return NodataField;
        }
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() ?? NodataField,
            JsonValueKind.Number => value.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => NodataField
        };
    }

    private static string FieldRaw(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out JsonElement value))
        {
            return NodataField;
        }
        return value.ValueKind switch
        {
            JsonValueKind.Number => value.GetRawText(),
            JsonValueKind.String => value.GetString() ?? NodataField,
            _ => NodataField
        };
    }
}
