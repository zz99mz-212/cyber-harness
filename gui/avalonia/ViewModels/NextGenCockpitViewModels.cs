using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows.Input;
using CyberMissionControl.Services;

namespace CyberMissionControl.ViewModels;

/// <summary>
/// Small deterministic signature helper. It lets a panel detect "the parsed content is
/// byte-for-byte the same as last time" and skip rebuilding its observable collections,
/// so an unchanged refresh raises zero PropertyChanged / CollectionChanged events.
/// </summary>
internal static class ContentSignature
{
    public const long Seed = 17;

    public static long Add(long hash, string? value)
    {
        hash = unchecked((hash * 31) + (value == null ? 0 : 1));
        if (value == null)
        {
            return hash;
        }
        foreach (char c in value)
        {
            hash = unchecked((hash * 31) + c);
        }
        return hash;
    }

    public static long Add(long hash, int value) => unchecked((hash * 31) + value);

    public static long Add(long hash, bool value) => unchecked((hash * 31) + (value ? 1 : 0));

    public static string ShortSha(string sha) =>
        string.IsNullOrEmpty(sha) ? "NODATA" : (sha.Length <= 12 ? sha : sha[..12]);
}

// ============================================================================
// PANEL 11: Macro Architecture Graph (MAG) explorer
// ============================================================================

/// <summary>One MAG node exactly as the graph JSON declares it. No field is invented:
/// a missing evidence value stays "NoData", never "Observed".</summary>
public sealed class MagNodeItem
{
    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Kind { get; init; } = string.Empty;
    public string Evidence { get; init; } = "NoData";
    public string MasterPlane { get; init; } = string.Empty;
    public string OwningPlan { get; init; } = string.Empty;
    public string EvidenceReason { get; init; } = string.Empty;

    public bool IsNoData =>
        Evidence.StartsWith("NoData", StringComparison.OrdinalIgnoreCase) ||
        Evidence.StartsWith("NODATA", StringComparison.OrdinalIgnoreCase);

    public string EvidenceTag =>
        string.IsNullOrEmpty(EvidenceReason) ? $"[{Evidence}]" : $"[{Evidence}:{EvidenceReason}]";
}

public sealed class MagEdgeItem
{
    public string From { get; init; } = string.Empty;
    public string To { get; init; } = string.Empty;
    public string Kind { get; init; } = string.Empty;
}

/// <summary>Immutable MAG reading: real parsed nodes/edges or typed absence.</summary>
public sealed class MagSnapshot
{
    public bool Present { get; init; }
    public string Source { get; init; } = string.Empty;
    public string? Error { get; init; }
    public MagNodeItem[] Nodes { get; init; } = Array.Empty<MagNodeItem>();
    public MagEdgeItem[] Edges { get; init; } = Array.Empty<MagEdgeItem>();
    public int NodeTotal { get; init; }
    public int EdgeTotal { get; init; }
    public int DroppedEdges { get; init; }
    public bool Truncated { get; init; }

    public static MagSnapshot Absent(string source, string reason) => new()
    {
        Present = false,
        Source = source,
        Error = reason
    };
}

public sealed class MagOutlineRow
{
    public int Depth { get; init; }
    public string Plane { get; init; } = string.Empty;
    public string Plan { get; init; } = string.Empty;
    public string NodeId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Kind { get; init; } = string.Empty;
    public string EvidenceTag { get; init; } = string.Empty;
    public bool IsNoData { get; init; }
    public MagNodeItem? Node { get; init; }

    public string DepthLabel => Depth switch
    {
        0 => "PLANE",
        1 => "  PLAN",
        _ => "    NODE"
    };
}

public sealed class MagFocusRow
{
    public int Hop { get; init; }
    public string NodeId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Kind { get; init; } = string.Empty;
    public string Plane { get; init; } = string.Empty;
    public string Plan { get; init; } = string.Empty;
    public string EvidenceTag { get; init; } = string.Empty;
    public bool IsNoData { get; init; }
}

/// <summary>
/// Bounded, read-only MAG explorer. It reads the MacroArchGraph to_json shape
/// (nodes/edges arrays) from $CYBER_MAG_JSON or a path, projects the Outline view
/// (plane -> owning plan -> node with evidence tag) and a bounded k-hop Focus view.
/// Absent/invalid input is explicit NODATA; it never fabricates a node.
/// </summary>
public sealed class MagExplorerViewModel : PanelViewModelBase
{
    public const int MaxNodes = 5000;
    public const int MaxEdges = 20000;
    public const int MaxOutlineRows = 2000;
    public const int MaxFocusNodes = 200;
    public const int DefaultFocusHops = 2;
    public const int MaxFocusHops = 4;
    public const long MaxBytes = 32L * 1024 * 1024;

    private readonly Dictionary<string, MagNodeItem> _nodesById = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<MagEdgeItem>> _outgoing = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<MagEdgeItem>> _incoming = new(StringComparer.Ordinal);

    private MagSnapshot? _snapshot;
    private long _signature = long.MinValue;
    private string? _stampPath;
    private long _stampTicks;
    private long _stampLength;
    private MagNodeItem? _selectedNode;
    private MagOutlineRow? _selectedRow;
    private int _focusHops = DefaultFocusHops;
    private string _summary = "NODATA:mag-json-absent";
    private string _focusStatus = "NODATA:no-focus-node";

    public MagExplorerViewModel()
        : base("NODATA:mag-json-absent | SOURCE: $CYBER_MAG_JSON")
    {
        OutlineRows = new ObservableCollection<MagOutlineRow>();
        FocusRows = new ObservableCollection<MagFocusRow>();
        FocusHopOptions = new[] { 1, 2, 3, 4 };
        ReloadCommand = new RelayCommand(() => Refresh(null));
        FocusCommand = new RelayCommand(RecomputeFocus);
    }

    public ObservableCollection<MagOutlineRow> OutlineRows { get; }
    public ObservableCollection<MagFocusRow> FocusRows { get; }
    public int[] FocusHopOptions { get; }
    public ICommand ReloadCommand { get; }
    public ICommand FocusCommand { get; }

    public string Summary
    {
        get => _summary;
        private set => SetProperty(ref _summary, value);
    }

    public string FocusStatus
    {
        get => _focusStatus;
        private set => SetProperty(ref _focusStatus, value);
    }

    public int FocusHops
    {
        get => _focusHops;
        set
        {
            int clamped = Math.Clamp(value, 1, MaxFocusHops);
            if (SetProperty(ref _focusHops, clamped))
            {
                RecomputeFocus();
            }
        }
    }

    public MagNodeItem? SelectedNode
    {
        get => _selectedNode;
        private set
        {
            if (SetProperty(ref _selectedNode, value))
            {
                RecomputeFocus();
            }
        }
    }

    public MagOutlineRow? SelectedRow
    {
        get => _selectedRow;
        set
        {
            if (SetProperty(ref _selectedRow, value))
            {
                SelectedNode = value?.Node;
            }
        }
    }

    public static string? ResolvePath(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            return explicitPath;
        }
        string? env = Environment.GetEnvironmentVariable("CYBER_MAG_JSON");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return env;
        }
        string root = TelemetryRefreshService.ResolveRepoRoot();
        return string.IsNullOrWhiteSpace(root) ? null : Path.Combine(root, ".cyber", "mag.json");
    }

    /// <summary>Bounded, stamp-gated read. An unchanged file is not read or parsed again.</summary>
    public void Refresh(string? path)
    {
        string? resolved = ResolvePath(path);
        if (resolved == null)
        {
            Apply(MagSnapshot.Absent("(unset)", "mag-json-absent"));
            return;
        }

        if (!File.Exists(resolved))
        {
            ClearStamp();
            Apply(MagSnapshot.Absent(resolved, "mag-json-absent"));
            return;
        }

        try
        {
            var info = new FileInfo(resolved);
            long ticks = info.LastWriteTimeUtc.Ticks;
            long length = info.Length;
            if (resolved == _stampPath && ticks == _stampTicks && length == _stampLength)
            {
                return;
            }
            _stampPath = resolved;
            _stampTicks = ticks;
            _stampLength = length;

            if (length > MaxBytes)
            {
                Apply(MagSnapshot.Absent(resolved, "mag-json-too-large"));
                return;
            }
            Apply(Parse(File.ReadAllText(resolved), resolved));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ClearStamp();
            Apply(MagSnapshot.Absent(resolved, "mag-json-read-failed"));
        }
    }

    private void ClearStamp()
    {
        _stampPath = null;
        _stampTicks = 0;
        _stampLength = 0;
    }

    public void Apply(MagSnapshot snapshot)
    {
        long sig = Signature(snapshot);
        if (sig == _signature)
        {
            return;
        }
        _signature = sig;
        _snapshot = snapshot;

        string? selectedId = _selectedNode?.Id;
        OutlineRows.Clear();
        FocusRows.Clear();
        _nodesById.Clear();
        _outgoing.Clear();
        _incoming.Clear();

        if (!snapshot.Present)
        {
            SourceStatus status = snapshot.Error != null && snapshot.Error.EndsWith("read-failed", StringComparison.Ordinal)
                ? SourceStatus.Error
                : SourceStatus.NoData;
            SetSource(status, $"{snapshot.Error} | SOURCE: {snapshot.Source}");
            Summary = $"NODATA:{snapshot.Error}";
            SelectedNode = null;
            FocusStatus = $"NODATA:{snapshot.Error}";
            return;
        }

        SetSource(SourceStatus.Live, $"{snapshot.Source} | SOURCE: MacroArchGraph::to_json");
        foreach (MagNodeItem node in snapshot.Nodes)
        {
            _nodesById[node.Id] = node;
        }
        foreach (MagEdgeItem edge in snapshot.Edges)
        {
            if (!_outgoing.TryGetValue(edge.From, out List<MagEdgeItem>? outs))
            {
                outs = new List<MagEdgeItem>();
                _outgoing[edge.From] = outs;
            }
            outs.Add(edge);
            if (!_incoming.TryGetValue(edge.To, out List<MagEdgeItem>? ins))
            {
                ins = new List<MagEdgeItem>();
                _incoming[edge.To] = ins;
            }
            ins.Add(edge);
        }

        BuildOutline(snapshot);
        int planeCount = snapshot.Nodes
            .Select(n => n.MasterPlane)
            .Where(p => !string.IsNullOrEmpty(p))
            .Distinct(StringComparer.Ordinal)
            .Count();
        Summary = $"nodes={snapshot.Nodes.Length}/{snapshot.NodeTotal} edges={snapshot.Edges.Length}/{snapshot.EdgeTotal} " +
                  $"planes={planeCount} outlineRows={OutlineRows.Count}" +
                  (snapshot.Truncated ? " TRUNCATED" : string.Empty) +
                  (snapshot.DroppedEdges > 0 ? $" droppedEdges={snapshot.DroppedEdges}" : string.Empty);

        MagNodeItem? restore = selectedId != null && _nodesById.TryGetValue(selectedId, out MagNodeItem? found)
            ? found
            : null;
        _selectedRow = OutlineRows.FirstOrDefault(r => ReferenceEquals(r.Node, restore));
        OnPropertyChanged(nameof(SelectedRow));
        SelectedNode = restore;
        if (restore == null)
        {
            FocusStatus = "NODATA:no-focus-node";
        }
    }

    private void BuildOutline(MagSnapshot snapshot)
    {
        var groups = new SortedDictionary<string, SortedDictionary<string, List<MagNodeItem>>>(StringComparer.Ordinal);
        var planeNodes = new Dictionary<string, MagNodeItem>(StringComparer.Ordinal);

        foreach (MagNodeItem node in snapshot.Nodes)
        {
            string planeKey = string.Equals(node.Kind, "Plane", StringComparison.Ordinal)
                ? node.Id
                : node.MasterPlane;
            if (string.IsNullOrEmpty(planeKey))
            {
                planeKey = string.Empty;
            }
            if (string.Equals(node.Kind, "Plane", StringComparison.Ordinal))
            {
                planeNodes[planeKey] = node;
            }
            if (!groups.TryGetValue(planeKey, out SortedDictionary<string, List<MagNodeItem>>? plans))
            {
                plans = new SortedDictionary<string, List<MagNodeItem>>(StringComparer.Ordinal);
                groups[planeKey] = plans;
            }
            string planKey = node.OwningPlan ?? string.Empty;
            if (!plans.TryGetValue(planKey, out List<MagNodeItem>? list))
            {
                list = new List<MagNodeItem>();
                plans[planKey] = list;
            }
            list.Add(node);
        }

        int rows = 0;
        foreach (KeyValuePair<string, SortedDictionary<string, List<MagNodeItem>>> planeGroup in groups)
        {
            if (rows >= MaxOutlineRows)
            {
                break;
            }
            string planeKey = planeGroup.Key;
            string planeDisplay = string.IsNullOrEmpty(planeKey) ? "(unassigned)" : planeKey;
            planeNodes.TryGetValue(planeKey, out MagNodeItem? planeNode);
            OutlineRows.Add(new MagOutlineRow
            {
                Depth = 0,
                Plane = planeDisplay,
                Name = planeNode?.Name ?? "(undeclared)",
                NodeId = planeNode?.Id ?? planeKey,
                Kind = "Plane",
                EvidenceTag = planeNode?.EvidenceTag ?? "[NoData:plane-node-missing]",
                IsNoData = planeNode?.IsNoData ?? true,
                Node = planeNode
            });
            rows++;

            foreach (KeyValuePair<string, List<MagNodeItem>> planGroup in planeGroup.Value)
            {
                if (rows >= MaxOutlineRows)
                {
                    break;
                }
                string planDisplay = string.IsNullOrEmpty(planGroup.Key) ? "(none)" : planGroup.Key;
                OutlineRows.Add(new MagOutlineRow
                {
                    Depth = 1,
                    Plane = planeDisplay,
                    Plan = planDisplay,
                    Name = planDisplay,
                    Kind = "Plan",
                    EvidenceTag = $"[{planGroup.Value.Count} node(s)]"
                });
                rows++;

                planGroup.Value.Sort((a, b) => string.CompareOrdinal(a.Id, b.Id));
                foreach (MagNodeItem node in planGroup.Value)
                {
                    if (rows >= MaxOutlineRows)
                    {
                        break;
                    }
                    OutlineRows.Add(new MagOutlineRow
                    {
                        Depth = 2,
                        Plane = planeDisplay,
                        Plan = planDisplay,
                        NodeId = node.Id,
                        Name = node.Name,
                        Kind = node.Kind,
                        EvidenceTag = node.EvidenceTag,
                        IsNoData = node.IsNoData,
                        Node = node
                    });
                    rows++;
                }
            }
        }
    }

    private void RecomputeFocus()
    {
        FocusRows.Clear();
        if (_snapshot is not { Present: true })
        {
            FocusStatus = "NODATA:mag-json-absent";
            return;
        }
        if (_selectedNode == null)
        {
            FocusStatus = "NODATA:no-focus-node";
            return;
        }

        int hops = Math.Clamp(_focusHops, 1, MaxFocusHops);
        var visited = new Dictionary<string, int>(StringComparer.Ordinal) { [_selectedNode.Id] = 0 };
        var frontier = new List<string> { _selectedNode.Id };
        bool bounded = false;

        for (int hop = 0; hop < hops && frontier.Count > 0; hop++)
        {
            var next = new List<string>();
            foreach (string current in frontier)
            {
                if (_outgoing.TryGetValue(current, out List<MagEdgeItem>? outs))
                {
                    foreach (MagEdgeItem edge in outs)
                    {
                        bounded |= AddFocusNeighbour(visited, next, edge.To, hop + 1);
                    }
                }
                if (_incoming.TryGetValue(current, out List<MagEdgeItem>? ins))
                {
                    foreach (MagEdgeItem edge in ins)
                    {
                        bounded |= AddFocusNeighbour(visited, next, edge.From, hop + 1);
                    }
                }
            }
            frontier = next;
        }

        foreach (KeyValuePair<string, int> entry in visited
                     .OrderBy(kv => kv.Value)
                     .ThenBy(kv => kv.Key, StringComparer.Ordinal))
        {
            MagNodeItem node = _nodesById[entry.Key];
            FocusRows.Add(new MagFocusRow
            {
                Hop = entry.Value,
                NodeId = node.Id,
                Name = node.Name,
                Kind = node.Kind,
                Plane = string.IsNullOrEmpty(node.MasterPlane) ? "(unassigned)" : node.MasterPlane,
                Plan = string.IsNullOrEmpty(node.OwningPlan) ? "(none)" : node.OwningPlan,
                EvidenceTag = node.EvidenceTag,
                IsNoData = node.IsNoData
            });
        }

        FocusStatus = $"focus {_selectedNode.Id} hops={hops} nodes={visited.Count}" +
                      (bounded ? " BOUNDED" : string.Empty);
    }

    private static bool AddFocusNeighbour(Dictionary<string, int> visited, List<string> next, string id, int hop)
    {
        if (visited.ContainsKey(id))
        {
            return false;
        }
        if (visited.Count >= MaxFocusNodes)
        {
            return true;
        }
        visited[id] = hop;
        next.Add(id);
        return false;
    }

    private static long Signature(MagSnapshot snapshot)
    {
        long h = ContentSignature.Add(ContentSignature.Seed, snapshot.Present);
        h = ContentSignature.Add(h, snapshot.Source);
        h = ContentSignature.Add(h, snapshot.Error);
        h = ContentSignature.Add(h, snapshot.NodeTotal);
        h = ContentSignature.Add(h, snapshot.EdgeTotal);
        h = ContentSignature.Add(h, snapshot.DroppedEdges);
        h = ContentSignature.Add(h, snapshot.Truncated);
        foreach (MagNodeItem node in snapshot.Nodes)
        {
            h = ContentSignature.Add(h, node.Id);
            h = ContentSignature.Add(h, node.Name);
            h = ContentSignature.Add(h, node.Kind);
            h = ContentSignature.Add(h, node.Evidence);
            h = ContentSignature.Add(h, node.MasterPlane);
            h = ContentSignature.Add(h, node.OwningPlan);
            h = ContentSignature.Add(h, node.EvidenceReason);
        }
        foreach (MagEdgeItem edge in snapshot.Edges)
        {
            h = ContentSignature.Add(h, edge.From);
            h = ContentSignature.Add(h, edge.To);
            h = ContentSignature.Add(h, edge.Kind);
        }
        return h;
    }

    /// <summary>Parses the MacroArchGraph to_json document. Anything malformed is typed
    /// absence, never a partial graph presented as complete.</summary>
    public static MagSnapshot Parse(string json, string source)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return MagSnapshot.Absent(source, "mag-json-empty");
        }
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return MagSnapshot.Absent(source, "mag-json-not-object");
            }
            if (!root.TryGetProperty("nodes", out JsonElement nodesElement) || nodesElement.ValueKind != JsonValueKind.Array)
            {
                return MagSnapshot.Absent(source, "mag-json-nodes-missing");
            }

            int nodeTotal = nodesElement.GetArrayLength();
            int takeNodes = Math.Min(nodeTotal, MaxNodes);
            var nodes = new List<MagNodeItem>(takeNodes);
            var ids = new HashSet<string>(StringComparer.Ordinal);
            int seen = 0;
            foreach (JsonElement element in nodesElement.EnumerateArray())
            {
                if (seen++ >= takeNodes)
                {
                    break;
                }
                if (element.ValueKind != JsonValueKind.Object)
                {
                    return MagSnapshot.Absent(source, "mag-json-node-not-object");
                }
                string id = Str(element, "id");
                if (string.IsNullOrEmpty(id))
                {
                    return MagSnapshot.Absent(source, "mag-json-node-id-missing");
                }
                if (!ids.Add(id))
                {
                    return MagSnapshot.Absent(source, "mag-json-duplicate-node-id");
                }
                nodes.Add(new MagNodeItem
                {
                    Id = id,
                    Name = Str(element, "name"),
                    Kind = Str(element, "kind"),
                    Evidence = Fallback(Str(element, "evidence"), "NoData"),
                    MasterPlane = Str(element, "master_plane"),
                    OwningPlan = Str(element, "owning_plan"),
                    EvidenceReason = Str(element, "evidence_reason")
                });
            }

            var edges = new List<MagEdgeItem>();
            int edgeTotal = 0;
            int dropped = 0;
            if (root.TryGetProperty("edges", out JsonElement edgesElement) && edgesElement.ValueKind == JsonValueKind.Array)
            {
                edgeTotal = edgesElement.GetArrayLength();
                int takeEdges = Math.Min(edgeTotal, MaxEdges);
                int edgeSeen = 0;
                foreach (JsonElement element in edgesElement.EnumerateArray())
                {
                    if (edgeSeen++ >= takeEdges)
                    {
                        break;
                    }
                    if (element.ValueKind != JsonValueKind.Object)
                    {
                        return MagSnapshot.Absent(source, "mag-json-edge-not-object");
                    }
                    string from = Str(element, "from");
                    string to = Str(element, "to");
                    if (!ids.Contains(from) || !ids.Contains(to))
                    {
                        dropped++;
                        continue;
                    }
                    edges.Add(new MagEdgeItem { From = from, To = to, Kind = Str(element, "kind") });
                }
            }

            return new MagSnapshot
            {
                Present = true,
                Source = source,
                Nodes = nodes.ToArray(),
                Edges = edges.ToArray(),
                NodeTotal = nodeTotal,
                EdgeTotal = edgeTotal,
                DroppedEdges = dropped,
                Truncated = nodeTotal > takeNodes || edgeTotal > MaxEdges
            };
        }
        catch (JsonException)
        {
            return MagSnapshot.Absent(source, "mag-json-invalid");
        }
    }

    private static string Str(JsonElement element, string name) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty
            : string.Empty;

    private static string Fallback(string value, string fallback) => string.IsNullOrEmpty(value) ? fallback : value;
}

// ============================================================================
// PANEL 12: Receipt chain / replay viewer
// ============================================================================

public sealed class ReceiptRow
{
    public int Index { get; init; }
    public string Phase { get; init; } = string.Empty;
    public string Verdict { get; init; } = string.Empty;
    public string ReceiptSha { get; init; } = string.Empty;
    public string PrevSha { get; init; } = string.Empty;
    public string ProducerPlane { get; init; } = string.Empty;
    public string JudgePlane { get; init; } = string.Empty;
    public string HmacSha256 { get; init; } = string.Empty;
    public string KeyId { get; init; } = string.Empty;
    public string SignedPayload { get; init; } = string.Empty;

    public string ReceiptShaShort => ContentSignature.ShortSha(ReceiptSha);
    public string PlanePair => $"{ProducerPlane} -> {JudgePlane}";
    public string U22Chip => string.IsNullOrEmpty(HmacSha256)
        ? "U22 HMAC: NODATA:signature-absent"
        : HmacSha256.StartsWith("NODATA:", StringComparison.Ordinal)
            ? "U22 HMAC: " + HmacSha256
            : $"U22 HMAC: {(string.IsNullOrEmpty(KeyId) ? "key?" : KeyId)} {ContentSignature.ShortSha(HmacSha256)}";
}

public sealed class ReceiptSnapshot
{
    public bool Present { get; init; }
    public string Source { get; init; } = string.Empty;
    public string? Error { get; init; }
    public ReceiptRow[] Rows { get; init; } = Array.Empty<ReceiptRow>();
    public int Total { get; init; }
    public int Malformed { get; init; }
    public bool Truncated { get; init; }

    public static ReceiptSnapshot Absent(string source, string reason) => new()
    {
        Present = false,
        Source = source,
        Error = reason
    };
}

public sealed class ReceiptChainResult
{
    public bool Ok { get; init; }
    public int BadIndex { get; init; } = -1;
    public string Reason { get; init; } = string.Empty;
    public int Checked { get; init; }
    public string Head { get; init; } = string.Empty;
    public bool Partial { get; init; }
    public string HmacStatus { get; init; } = "NODATA:signature-verification-unavailable";

    public string Summary => (Ok
        ? $"OK: {Checked} link(s){(Partial ? " (bounded view)" : string.Empty)} head={ContentSignature.ShortSha(Head)}"
        : BadIndex >= 0
            ? $"BAD at index {BadIndex}: {Reason}"
            : $"NODATA:{Reason}") + $" | U22 HMAC: {HmacStatus}";
}

/// <summary>
/// Bounded receipt JSONL viewer with a local prev_sha chain replay. It reads
/// $CYBER_RECEIPT_JSONL or a path and reports OK or the first bad index. It does not
/// claim to re-verify the receipt content hash (that needs the C++ canonical payload);
/// that limitation is stated, not hidden.
/// </summary>
public sealed class ReceiptReplayViewModel : PanelViewModelBase
{
    public const int MaxRows = 500;
    public const long MaxBytes = 32L * 1024 * 1024;

    private ReceiptSnapshot? _snapshot;
    private long _signature = long.MinValue;
    private string? _stampPath;
    private long _stampTicks;
    private long _stampLength;
    private string _summary = "NODATA:receipt-jsonl-absent";
    private string _replayStatus = "NODATA:not-replayed";
    private string _hmacStatusText = "U22 HMAC: NODATA:signature-verification-unavailable";
    private string _selectedReceipt = "NODATA:no-receipt-selected";

    public ReceiptReplayViewModel()
        : base("NODATA:receipt-jsonl-absent | SOURCE: $CYBER_RECEIPT_JSONL")
    {
        Rows = new ObservableCollection<ReceiptRow>();
        ReplayCommand = new RelayCommand(() => ReplayStatus = VerifyChain().Summary);
        ReloadCommand = new RelayCommand(() => Refresh(null));
    }

    public ObservableCollection<ReceiptRow> Rows { get; }
    public ICommand ReplayCommand { get; }
    public ICommand ReloadCommand { get; }

    public string Summary
    {
        get => _summary;
        private set => SetProperty(ref _summary, value);
    }

    public string ReplayStatus
    {
        get => _replayStatus;
        private set => SetProperty(ref _replayStatus, value);
    }

    public string HmacStatusText
    {
        get => _hmacStatusText;
        private set => SetProperty(ref _hmacStatusText, value);
    }

    public string SelectedReceipt
    {
        get => _selectedReceipt;
        private set => SetProperty(ref _selectedReceipt, value);
    }

    public static string? ResolvePath(string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            return explicitPath;
        }
        string? env = Environment.GetEnvironmentVariable("CYBER_RECEIPT_JSONL");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return env;
        }
        string root = TelemetryRefreshService.ResolveRepoRoot();
        if (string.IsNullOrWhiteSpace(root))
        {
            return null;
        }
        string chain = Path.Combine(root, ".cyber", "mcp_clients", "stdio", "receipts.v3.jsonl");
        if (File.Exists(chain))
        {
            return chain;
        }
        return Path.Combine(root, ".cyber", "meta_ledger.jsonl");
    }

    public void Refresh(string? path)
    {
        string? resolved = ResolvePath(path);
        if (resolved == null)
        {
            Apply(ReceiptSnapshot.Absent("(unset)", "receipt-jsonl-absent"));
            return;
        }
        if (!File.Exists(resolved))
        {
            ClearStamp();
            Apply(ReceiptSnapshot.Absent(resolved, "receipt-jsonl-absent"));
            return;
        }
        try
        {
            var info = new FileInfo(resolved);
            long ticks = info.LastWriteTimeUtc.Ticks;
            long length = info.Length;
            if (resolved == _stampPath && ticks == _stampTicks && length == _stampLength)
            {
                return;
            }
            _stampPath = resolved;
            _stampTicks = ticks;
            _stampLength = length;
            if (length > MaxBytes)
            {
                Apply(ReceiptSnapshot.Absent(resolved, "receipt-jsonl-too-large"));
                return;
            }
            Apply(Parse(File.ReadAllText(resolved), resolved));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ClearStamp();
            Apply(ReceiptSnapshot.Absent(resolved, "receipt-jsonl-read-failed"));
        }
    }

    private void ClearStamp()
    {
        _stampPath = null;
        _stampTicks = 0;
        _stampLength = 0;
    }

    public void Apply(ReceiptSnapshot snapshot)
    {
        long sig = Signature(snapshot);
        if (sig == _signature)
        {
            return;
        }
        _signature = sig;
        _snapshot = snapshot;
        Rows.Clear();

        if (!snapshot.Present)
        {
            SetSource(SourceStatus.NoData, $"{snapshot.Error} | SOURCE: {snapshot.Source}");
            Summary = $"NODATA:{snapshot.Error}";
            ReplayStatus = "NODATA:not-replayed";
            HmacStatusText = "U22 HMAC: NODATA:signature-verification-unavailable";
            return;
        }

        SetSource(SourceStatus.Live, $"{snapshot.Source} | SOURCE: receipt JSONL");
        foreach (ReceiptRow row in snapshot.Rows)
        {
            Rows.Add(row);
        }
        Summary = $"receipts={snapshot.Rows.Length}/{snapshot.Total}" +
                  (snapshot.Malformed > 0 ? $" malformed={snapshot.Malformed}" : string.Empty) +
                  (snapshot.Truncated ? " TRUNCATED" : string.Empty);
        HmacStatusText = DescribeHmac(snapshot.Rows);
        ReplayStatus = "READY: press Replay to verify the prev_sha chain and U22 HMAC status";
    }

    /// <summary>
    /// Walks the append-only chain locally: row 0 must link to genesis (64 zeros), and
    /// each later row's prev_sha must equal the previous row's receipt sha. Returns the
    /// first mismatch. Bounded rows mean a partial verification, reported as such.
    /// </summary>
    public ReceiptChainResult VerifyChain()
    {
        if (_snapshot is not { Present: true })
        {
            string reason = _snapshot?.Error ?? "receipt-jsonl-absent";
            HmacStatusText = "U22 HMAC: NODATA:" + reason;
            return new ReceiptChainResult { Ok = false, Reason = reason, HmacStatus = "NODATA:" + reason };
        }

        string expected = new string('0', 64);
        int checkedCount = 0;
        bool hasReceiptFields = false;
        foreach (ReceiptRow row in _snapshot.Rows)
        {
            hasReceiptFields |= !string.IsNullOrEmpty(row.ReceiptSha) || !string.IsNullOrEmpty(row.PrevSha);
        }
        if (!hasReceiptFields)
        {
            const string noFields = "NODATA:receipt-fields-absent (not a receipt.v3 chain)";
            HmacStatusText = "U22 HMAC: " + noFields;
            return new ReceiptChainResult { Ok = false, Reason = "receipt-fields-absent", HmacStatus = noFields };
        }
        foreach (ReceiptRow row in _snapshot.Rows)
        {
            if (!IsHex64(row.PrevSha))
            {
                return Fail(row.Index, "PREV_SHA_NOT_HEX64", checkedCount);
            }
            if (!string.Equals(row.PrevSha, expected, StringComparison.OrdinalIgnoreCase))
            {
                return Fail(row.Index, "PREV_HASH_MISMATCH", checkedCount);
            }
            if (!IsHex64(row.ReceiptSha))
            {
                return Fail(row.Index, "RECEIPT_SHA_NOT_HEX64", checkedCount);
            }
            expected = row.ReceiptSha;
            checkedCount++;
        }

        string hmac = VerifyHmac(_snapshot.Rows);
        HmacStatusText = "U22 HMAC: " + hmac;
        return new ReceiptChainResult
        {
            Ok = true,
            Checked = checkedCount,
            Head = expected,
            Partial = _snapshot.Truncated,
            HmacStatus = hmac
        };
    }

    private ReceiptChainResult Fail(int index, string reason, int checkedCount)
    {
        string hmac = "NODATA:chain-invalid";
        HmacStatusText = "U22 HMAC: " + hmac;
        return new ReceiptChainResult { Ok = false, BadIndex = index, Reason = reason, Checked = checkedCount, HmacStatus = hmac };
    }

    /// <summary>
    /// U22: verifies HMAC-SHA256 over the canonical signed payload when the receipt carries
    /// both a signature and that payload, using the operator key from
    /// $CYBER_OPERATOR_KEY_FILE or ~/.config/cyber-harness/operator.key. Missing key or
    /// payload is typed absence (fail-closed), never a pass. The key is never displayed.
    /// </summary>
    private static string VerifyHmac(IReadOnlyList<ReceiptRow> rows)
    {
        int signed = 0;
        string? unsignedReason = null;
        foreach (ReceiptRow row in rows)
        {
            if (string.IsNullOrEmpty(row.HmacSha256))
            {
                continue;
            }
            if (row.HmacSha256.StartsWith("NODATA:", StringComparison.Ordinal))
            {
                unsignedReason ??= row.HmacSha256;
                continue;
            }
            signed++;
        }
        if (signed == 0)
        {
            return unsignedReason ?? "NODATA:signature-absent";
        }

        byte[]? key = LoadOperatorKey();
        if (key is null)
        {
            return "NODATA:key-unavailable";
        }

        int verified = 0;
        foreach (ReceiptRow row in rows)
        {
            if (string.IsNullOrEmpty(row.HmacSha256) ||
                row.HmacSha256.StartsWith("NODATA:", StringComparison.Ordinal))
            {
                continue;
            }
            if (string.IsNullOrEmpty(row.SignedPayload))
            {
                return "NODATA:canonical-payload-unavailable";
            }
            if (!IsHex64(row.HmacSha256))
            {
                return $"ERROR:hmac-not-hex64@{row.Index}";
            }
            byte[] computed = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(row.SignedPayload));
            byte[] claimed = Convert.FromHexString(row.HmacSha256);
            if (!CryptographicOperations.FixedTimeEquals(computed, claimed))
            {
                return $"ERROR:hmac-mismatch@{row.Index}";
            }
            verified++;
        }
        return $"VERIFIED {verified}/{signed}";
    }

    private static string DescribeHmac(IReadOnlyList<ReceiptRow> rows)
    {
        int signed = 0;
        string? unsignedReason = null;
        foreach (ReceiptRow row in rows)
        {
            if (string.IsNullOrEmpty(row.HmacSha256))
            {
                continue;
            }
            if (row.HmacSha256.StartsWith("NODATA:", StringComparison.Ordinal))
            {
                unsignedReason ??= row.HmacSha256;
                continue;
            }
            signed++;
        }
        return signed == 0
            ? (unsignedReason ?? "NODATA:signature-absent")
            : $"PRESENT {signed}/{rows.Count} field(s); press Replay to verify";
    }

    private static byte[]? LoadOperatorKey()
    {
        string? path = Environment.GetEnvironmentVariable("CYBER_OPERATOR_KEY_FILE");
        if (string.IsNullOrWhiteSpace(path))
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            path = Path.Combine(home, ".config", "cyber-harness", "operator.key");
        }
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }
            string text = File.ReadAllText(path).Trim();
            if (text.Length == 0)
            {
                return null;
            }
            if (text.Length % 2 == 0)
            {
                bool hex = true;
                foreach (char c in text)
                {
                    if (!Uri.IsHexDigit(c))
                    {
                        hex = false;
                        break;
                    }
                }
                if (hex)
                {
                    return Convert.FromHexString(text);
                }
            }
            return Encoding.UTF8.GetBytes(text);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>Omnibox receipt focus: selects a row by sha prefix without claiming
    /// that its signature verified.</summary>
    public void HighlightReceipt(string shaPrefix)
    {
        string needle = shaPrefix.Trim();
        if (needle.StartsWith("receipt:", StringComparison.OrdinalIgnoreCase))
        {
            needle = needle["receipt:".Length..].Trim();
        }
        if (needle.Length == 0)
        {
            SelectedReceipt = "NODATA:no-receipt-selected";
            return;
        }
        foreach (ReceiptRow row in Rows)
        {
            if (row.ReceiptSha.StartsWith(needle, StringComparison.OrdinalIgnoreCase))
            {
                SelectedReceipt = $"#{row.Index} {row.Phase} {row.Verdict} sha={ContentSignature.ShortSha(row.ReceiptSha)} | {row.PlanePair} | {row.U22Chip}";
                return;
            }
        }
        SelectedReceipt = $"NODATA:receipt-not-in-bounded-view ({needle})";
    }

    private static bool IsHex64(string value)
    {
        if (value.Length != 64)
        {
            return false;
        }
        foreach (char c in value)
        {
            if (!Uri.IsHexDigit(c))
            {
                return false;
            }
        }
        return true;
    }

    private static long Signature(ReceiptSnapshot snapshot)
    {
        long h = ContentSignature.Add(ContentSignature.Seed, snapshot.Present);
        h = ContentSignature.Add(h, snapshot.Source);
        h = ContentSignature.Add(h, snapshot.Error);
        h = ContentSignature.Add(h, snapshot.Total);
        h = ContentSignature.Add(h, snapshot.Malformed);
        h = ContentSignature.Add(h, snapshot.Truncated);
        foreach (ReceiptRow row in snapshot.Rows)
        {
            h = ContentSignature.Add(h, row.Index);
            h = ContentSignature.Add(h, row.Phase);
            h = ContentSignature.Add(h, row.Verdict);
            h = ContentSignature.Add(h, row.ReceiptSha);
            h = ContentSignature.Add(h, row.PrevSha);
            h = ContentSignature.Add(h, row.ProducerPlane);
            h = ContentSignature.Add(h, row.JudgePlane);
        }
        return h;
    }

    /// <summary>Parses receipt JSONL. Malformed lines are skipped and counted; a file
    /// with no valid receipt is typed absence, never an empty success.</summary>
    public static ReceiptSnapshot Parse(string jsonl, string source)
    {
        if (string.IsNullOrWhiteSpace(jsonl))
        {
            return ReceiptSnapshot.Absent(source, "receipt-jsonl-empty");
        }

        var rows = new List<ReceiptRow>();
        int total = 0;
        int malformed = 0;
        using var reader = new StringReader(jsonl);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }
            total++;
            if (rows.Count >= MaxRows)
            {
                continue;
            }
            try
            {
                using JsonDocument doc = JsonDocument.Parse(line);
                JsonElement element = doc.RootElement;
                if (element.ValueKind != JsonValueKind.Object)
                {
                    malformed++;
                    continue;
                }
                rows.Add(new ReceiptRow
                {
                    Index = rows.Count,
                    Phase = Str(element, "phase"),
                    Verdict = Str(element, "verdict"),
                    ReceiptSha = FirstNonEmpty(Str(element, "receipt_sha256"), Str(element, "receipt_sha"), Str(element, "sha256")),
                    PrevSha = FirstNonEmpty(Str(element, "prev_receipt_sha256"), Str(element, "prev_sha"), Str(element, "prev_sha256")),
                    ProducerPlane = Str(element, "producer_plane"),
                    JudgePlane = Str(element, "judge_plane"),
                    HmacSha256 = FirstNonEmpty(Str(element, "hmac_sha256"), Str(element, "hmac"), Str(element, "signature")),
                    KeyId = FirstNonEmpty(Str(element, "key_id"), Str(element, "signing_key_id")),
                    SignedPayload = FirstNonEmpty(Str(element, "signed_payload"), Str(element, "canonical_payload"), Str(element, "canonical_receipt_bytes"))
                });
            }
            catch (JsonException)
            {
                malformed++;
            }
        }

        if (rows.Count == 0)
        {
            return ReceiptSnapshot.Absent(source, malformed > 0 ? "receipt-jsonl-malformed" : "receipt-jsonl-empty");
        }

        return new ReceiptSnapshot
        {
            Present = true,
            Source = source,
            Rows = rows.ToArray(),
            Total = total,
            Malformed = malformed,
            Truncated = total > MaxRows
        };
    }

    private static string Str(JsonElement element, string name) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty
            : string.Empty;

    private static string FirstNonEmpty(params string[] values) =>
        values.FirstOrDefault(v => !string.IsNullOrEmpty(v)) ?? string.Empty;
}

// ============================================================================
// PANEL 13: Chat-as-controller (ConductorIntent composer)
// ============================================================================

public sealed class ConductorIntentItem
{
    public int LineNumber { get; init; }
    public string Kind { get; init; } = string.Empty;
    public string Narrative { get; init; } = string.Empty;
    public bool RequiresSignedApproval { get; init; }
    public string Raw { get; init; } = string.Empty;

    public string KindChip => RequiresSignedApproval
        ? Kind.ToUpperInvariant() + " (PROPOSED)"
        : Kind.ToUpperInvariant();
}

/// <summary>
/// Chat-as-controller: composes the documented ConductorIntent JSON line
/// (kind, narrative, slots, anchors, requires_signed_approval), previews it, and appends
/// it to the JSONL queue only on an explicit operator command. A mutating kind
/// (dispatch) renders a PROPOSED card; the GUI never executes any intent.
/// </summary>
public sealed class ChatControllerViewModel : PanelViewModelBase
{
    public const int MaxQueueRows = 50;
    public const int MaxSlots = 16;
    public const int MaxAnchors = 16;
    public const long MaxQueueBytes = 8L * 1024 * 1024;

    private readonly string _queuePath;
    private string _selectedKind = "status";
    private string _narrative = string.Empty;
    private string _slotsInput = string.Empty;
    private string _anchorsInput = string.Empty;
    private bool _requiresSignedApproval;
    private string _previewJson = string.Empty;
    private string _proposalCard = string.Empty;
    private string _appendStatus = "NODATA:not-appended";
    private string _queueSummary = "NODATA:queue-absent";
    private long _queueSignature = long.MinValue;
    private bool _queueAbsent;
    private string? _stampPath;
    private long _stampTicks = -1;
    private long _stampLength = -1;

    public ChatControllerViewModel(string queuePath)
        : base("NODATA:queue-absent | SOURCE: ConductorIntent JSONL queue")
    {
        _queuePath = queuePath;
        QueueItems = new ObservableCollection<ConductorIntentItem>();
        Kinds = new[] { "research", "plan", "audit", "simulate", "dispatch", "status" };
        AppendIntentCommand = new RelayCommand(AppendIntent);
        RefreshQueueCommand = new RelayCommand(() => RefreshQueue(force: true));
        RefreshPreview();
    }

    public ObservableCollection<ConductorIntentItem> QueueItems { get; }
    public string[] Kinds { get; }
    public ICommand AppendIntentCommand { get; }
    public ICommand RefreshQueueCommand { get; }

    public string QueuePath => _queuePath;

    public string SelectedKind
    {
        get => _selectedKind;
        set
        {
            if (SetProperty(ref _selectedKind, value))
            {
                OnPropertyChanged(nameof(IsMutating));
                OnPropertyChanged(nameof(EffectiveRequiresApproval));
                RefreshPreview();
            }
        }
    }

    public string Narrative
    {
        get => _narrative;
        set
        {
            if (SetProperty(ref _narrative, value))
            {
                RefreshPreview();
            }
        }
    }

    public string SlotsInput
    {
        get => _slotsInput;
        set
        {
            if (SetProperty(ref _slotsInput, value))
            {
                RefreshPreview();
            }
        }
    }

    public string AnchorsInput
    {
        get => _anchorsInput;
        set
        {
            if (SetProperty(ref _anchorsInput, value))
            {
                RefreshPreview();
            }
        }
    }

    public bool RequiresSignedApproval
    {
        get => _requiresSignedApproval;
        set
        {
            if (SetProperty(ref _requiresSignedApproval, value))
            {
                OnPropertyChanged(nameof(EffectiveRequiresApproval));
                RefreshPreview();
            }
        }
    }

    public bool IsMutating => string.Equals(_selectedKind, "dispatch", StringComparison.Ordinal);

    public bool EffectiveRequiresApproval => IsMutating || _requiresSignedApproval;

    public string PreviewJson
    {
        get => _previewJson;
        private set => SetProperty(ref _previewJson, value);
    }

    public string ProposalCard
    {
        get => _proposalCard;
        private set => SetProperty(ref _proposalCard, value);
    }

    public string AppendStatus
    {
        get => _appendStatus;
        private set => SetProperty(ref _appendStatus, value);
    }

    public string QueueSummary
    {
        get => _queueSummary;
        private set => SetProperty(ref _queueSummary, value);
    }

    private void RefreshPreview()
    {
        if (!TryCompose(out string line, out string error))
        {
            PreviewJson = "NODATA:" + error;
            ProposalCard = "NODATA:" + error;
            return;
        }
        PreviewJson = line;
        string clause = Sha256Hex(line);
        string kindUpper = _selectedKind.ToUpperInvariant();
        if (IsMutating)
        {
            var sb = new StringBuilder();
            sb.AppendLine("PROPOSAL (requires operator signature)");
            sb.AppendLine("  kind        " + kindUpper);
            sb.AppendLine("  target      conductor." + _selectedKind);
            sb.AppendLine("  narrative   " + _narrative);
            sb.AppendLine("  slots       " + SlotsText());
            sb.AppendLine("  clause      sha256:" + clause);
            sb.AppendLine("  diff        enqueue " + _selectedKind + " work; no project state is written");
            sb.AppendLine("  risk        HIGH");
            sb.AppendLine("  rollback    drop the intent from the queue before the Conductor claims it");
            sb.AppendLine("  scope       project:local");
            sb.AppendLine("  status      PROPOSED");
            sb.Append("  signed_command  cyber control submit --kind " + kindUpper +
                          " --clause sha256:" + clause + " --signature <operator-signature>");
            ProposalCard = sb.ToString();
        }
        else
        {
            ProposalCard = "PREVIEW (non-mutating)\n" +
                           "  kind        " + kindUpper + "\n" +
                           "  status      READY (enqueue only; the GUI never executes it)\n" +
                           "  clause      sha256:" + clause;
        }
    }

    private string SlotsText()
    {
        var parts = new List<string>();
        foreach (string token in _slotsInput.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = token.Trim();
            int eq = trimmed.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }
            parts.Add(trimmed[..eq].Trim() + "=" + trimmed[(eq + 1)..].Trim());
        }
        return string.Join("; ", parts);
    }

    /// <summary>Builds the canonical JSONL line, identical in shape to
    /// cyber::control::serialize_conductor_intent (slots sorted by key).</summary>
    public bool TryCompose(out string line, out string error)
    {
        line = string.Empty;
        error = string.Empty;

        var slots = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (string token in _slotsInput.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = token.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }
            int eq = trimmed.IndexOf('=');
            if (eq <= 0)
            {
                error = "slot-format-invalid";
                return false;
            }
            string key = trimmed[..eq].Trim();
            string value = trimmed[(eq + 1)..].Trim();
            if (key.Length == 0)
            {
                error = "slot-key-empty";
                return false;
            }
            if (slots.Count >= MaxSlots)
            {
                error = "slot-limit";
                return false;
            }
            slots[key] = value;
        }

        var anchors = new List<string>();
        foreach (string token in _anchorsInput.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = token.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }
            if (anchors.Count >= MaxAnchors)
            {
                error = "anchor-limit";
                return false;
            }
            anchors.Add(trimmed);
        }

        var sb = new StringBuilder();
        sb.Append("{\"kind\":\"").Append(JsonEscape(_selectedKind))
          .Append("\",\"narrative\":\"").Append(JsonEscape(_narrative))
          .Append("\",\"slots\":{");
        bool first = true;
        foreach (KeyValuePair<string, string> slot in slots)
        {
            if (!first)
            {
                sb.Append(',');
            }
            first = false;
            sb.Append('"').Append(JsonEscape(slot.Key)).Append("\":\"").Append(JsonEscape(slot.Value)).Append('"');
        }
        sb.Append("},\"anchors\":[");
        for (int i = 0; i < anchors.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }
            sb.Append('"').Append(JsonEscape(anchors[i])).Append('"');
        }
        sb.Append("],\"requires_signed_approval\":").Append(EffectiveRequiresApproval ? "true" : "false").Append('}');
        line = sb.ToString();
        return true;
    }

    /// <summary>Explicit operator action: append one line to the queue. It never
    /// executes the intent; a mutating kind stays a PROPOSED card.</summary>
    public void AppendIntent()
    {
        if (!TryCompose(out string line, out string error))
        {
            AppendStatus = "NODATA:" + error;
            return;
        }
        try
        {
            string? dir = Path.GetDirectoryName(_queuePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
            File.AppendAllText(_queuePath, line + "\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            AppendStatus = IsMutating
                ? "PROPOSED: dispatch intent appended to queue (requires signed approval); GUI did NOT execute it"
                : "QUEUED: intent appended to queue; GUI does not execute it";
            _stampPath = null;
            RefreshQueue(force: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppendStatus = "NODATA:queue-write-failed";
        }
    }

    /// <summary>Reads the tail of the queue (last <see cref="MaxQueueRows"/> intents),
    /// stamp-gated so an unchanged file produces no property or collection events.</summary>
    public void RefreshQueue() => RefreshQueue(force: false);

    public void RefreshQueue(bool force)
    {
        if (!File.Exists(_queuePath))
        {
            if (!force && _queueAbsent && _stampPath == _queuePath)
            {
                return;
            }
            _queueAbsent = true;
            _stampPath = _queuePath;
            _stampTicks = -1;
            _stampLength = -1;
            ApplyQueue(Array.Empty<ConductorIntentItem>(), 0, "NODATA:queue-absent");
            return;
        }

        try
        {
            var info = new FileInfo(_queuePath);
            long ticks = info.LastWriteTimeUtc.Ticks;
            long length = info.Length;
            if (!force && _stampPath == _queuePath && ticks == _stampTicks && length == _stampLength)
            {
                return;
            }
            _stampPath = _queuePath;
            _stampTicks = ticks;
            _stampLength = length;
            _queueAbsent = false;

            if (length > MaxQueueBytes)
            {
                ApplyQueue(Array.Empty<ConductorIntentItem>(), 0, "NODATA:queue-too-large");
                return;
            }

            string[] lines = File.ReadAllLines(_queuePath);
            var items = new List<ConductorIntentItem>();
            int malformed = 0;
            int lineNo = 0;
            foreach (string line in lines)
            {
                lineNo++;
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }
                try
                {
                    using JsonDocument doc = JsonDocument.Parse(line);
                    JsonElement element = doc.RootElement;
                    if (element.ValueKind != JsonValueKind.Object)
                    {
                        malformed++;
                        continue;
                    }
                    items.Add(new ConductorIntentItem
                    {
                        LineNumber = lineNo,
                        Kind = Str(element, "kind"),
                        Narrative = Str(element, "narrative"),
                        RequiresSignedApproval = element.TryGetProperty("requires_signed_approval", out JsonElement rsa)
                                                     && rsa.ValueKind == JsonValueKind.True,
                        Raw = line
                    });
                }
                catch (JsonException)
                {
                    malformed++;
                }
            }

            int skip = Math.Max(0, items.Count - MaxQueueRows);
            List<ConductorIntentItem> tail = items.Skip(skip).Reverse().ToList();
            string summary = $"queue={_queuePath} intents={items.Count} shown={tail.Count}" +
                             (malformed > 0 ? $" malformed={malformed}" : string.Empty);
            ApplyQueue(tail, malformed, summary);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ApplyQueue(Array.Empty<ConductorIntentItem>(), 0, "NODATA:queue-read-failed");
        }
    }

    private void ApplyQueue(IReadOnlyList<ConductorIntentItem> items, int malformed, string summary)
    {
        long sig = ContentSignature.Add(ContentSignature.Seed, summary);
        sig = ContentSignature.Add(sig, malformed);
        foreach (ConductorIntentItem item in items)
        {
            sig = ContentSignature.Add(sig, item.LineNumber);
            sig = ContentSignature.Add(sig, item.Kind);
            sig = ContentSignature.Add(sig, item.Narrative);
            sig = ContentSignature.Add(sig, item.RequiresSignedApproval);
            sig = ContentSignature.Add(sig, item.Raw);
        }
        if (sig == _queueSignature)
        {
            return;
        }
        _queueSignature = sig;
        QueueItems.Clear();
        foreach (ConductorIntentItem item in items)
        {
            QueueItems.Add(item);
        }
        QueueSummary = summary;
        if (summary.StartsWith("NODATA:", StringComparison.Ordinal))
        {
            SetSource(SourceStatus.NoData, summary + " | SOURCE: ConductorIntent JSONL queue");
        }
        else
        {
            SetSource(SourceStatus.Live, $"{_queuePath} | SOURCE: ConductorIntent JSONL queue");
        }
    }

    private static string Str(JsonElement element, string name) =>
        element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
            ? value.GetString() ?? string.Empty
            : string.Empty;

    private static string Sha256Hex(string value)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    /// <summary>Matches cyber::control::json_escape: quote, backslash, \n, \r, \t and
    /// control characters as lowercase \u00xx.</summary>
    private static string JsonEscape(string value)
    {
        var sb = new StringBuilder(value.Length + 2);
        foreach (char c in value)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20)
                    {
                        sb.Append("\\u00").Append(((int)c).ToString("x2", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        sb.Append(c);
                    }
                    break;
            }
        }
        return sb.ToString();
    }
}
