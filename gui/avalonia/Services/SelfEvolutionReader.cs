// gui/avalonia/Services/SelfEvolutionReader.cs
//
// Read-only, defensive readers for the two live self-evolution campaigns
// (cyber-harness -> <root>/harness, cyber-llama -> <root>/llama).
//
// Every source is optional and every absence or parse failure is typed
// (NODATA:<reason>); no reader invents a zero for an absent source. The
// meta_ledger reader is incremental and bounded (full scan only up to 8 MiB;
// larger files are tailed to the last 256 KiB and then followed by offset), so
// a 1 Hz cockpit refresh never reads an unbounded file.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace CyberMissionControl.Services;

public sealed class SelfEvolutionActionCount
{
    public string Name { get; init; } = string.Empty;
    public int Count { get; init; }
}

public sealed class SelfEvolutionEvent
{
    public long? Seq { get; init; }
    public string Action { get; init; } = string.Empty;
    public string GoalId { get; init; } = string.Empty;
    public string WorkId { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public string ReceiptSha { get; init; } = string.Empty;
    public bool Closure { get; init; }

    public string SeqText => Seq.HasValue
        ? Seq.Value.ToString(CultureInfo.InvariantCulture)
        : "NODATA:no-seq";
    public string ActionText => string.IsNullOrWhiteSpace(Action) ? "NODATA:no-action" : Action;
    public string GoalIdText => string.IsNullOrWhiteSpace(GoalId) ? "NODATA:no-goal-id" : GoalId;
    public string WorkIdText => string.IsNullOrWhiteSpace(WorkId) ? "NODATA:no-work-id" : WorkId;
    public string ReasonText => string.IsNullOrWhiteSpace(Reason) ? "NODATA:no-reason" : Reason;
    public string ReceiptShaText => string.IsNullOrWhiteSpace(ReceiptSha) ? "NODATA:no-receipt" : ReceiptSha;
    public string ClosureText => Closure ? "closure=SEALED" : "closure=false";
}

public sealed class SelfEvolutionLedgerSnapshot
{
    public bool Present { get; init; }
    public bool ReadError { get; init; }
    public string StateToken { get; init; } = "NODATA:ledger-absent";
    public string FilePath { get; init; } = string.Empty;
    public DateTime? ModifiedUtc { get; init; }
    public long FileLengthBytes { get; init; }
    public bool TailOnly { get; init; }
    public long TotalEntries { get; init; }
    public long MalformedLines { get; init; }
    public long SealedClosureCount { get; init; }
    public SelfEvolutionEvent? LastEvent { get; init; }
    public IReadOnlyList<SelfEvolutionEvent> RecentEvents { get; init; } = Array.Empty<SelfEvolutionEvent>();
    public IReadOnlyList<SelfEvolutionActionCount> ActionCounts { get; init; } = Array.Empty<SelfEvolutionActionCount>();

    public string LastSeqText => LastEvent?.SeqText ?? "NODATA:no-seq";
    public string LastAction => LastEvent?.ActionText ?? "NODATA:no-action";
    public string LastWorkId => LastEvent?.WorkIdText ?? "NODATA:no-work-id";
    public string LastGoalId => LastEvent?.GoalIdText ?? "NODATA:no-goal-id";
    public string LastReason => LastEvent?.ReasonText ?? "NODATA:no-reason";
    public string LastReceiptSha => LastEvent?.ReceiptShaText ?? "NODATA:no-receipt";
    public string LastClosure => LastEvent?.ClosureText ?? "NODATA:no-closure";

    public static SelfEvolutionLedgerSnapshot Absent(string path, string stateToken, bool readError = false) => new()
    {
        Present = false,
        ReadError = readError,
        StateToken = stateToken,
        FilePath = path,
        TotalEntries = 0,
        MalformedLines = 0,
        SealedClosureCount = 0,
        LastEvent = null,
        RecentEvents = Array.Empty<SelfEvolutionEvent>(),
        ActionCounts = Array.Empty<SelfEvolutionActionCount>()
    };
}

public sealed class SelfEvolutionEscalationEntry
{
    public string Id { get; init; } = string.Empty;
    public string GoalId { get; init; } = string.Empty;
    public string WorkId { get; init; } = string.Empty;
    public string TargetFile { get; init; } = string.Empty;
    public string TargetSymbol { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public string CurrentModel { get; init; } = string.Empty;
    public string RequestedModel { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
    public string ReceiptSha { get; init; } = string.Empty;
    public long Attempts { get; init; }
    public long CreatedNs { get; init; }
    public long UpdatedNs { get; init; }

    public string WorkIdText => string.IsNullOrWhiteSpace(WorkId) ? "NODATA:no-work-id" : WorkId;
    public string StatusText => string.IsNullOrWhiteSpace(Status) ? "NODATA:no-status" : Status;
    public string CurrentModelText => string.IsNullOrWhiteSpace(CurrentModel) ? "NODATA:no-model" : CurrentModel;
    public string RequestedModelText => string.IsNullOrWhiteSpace(RequestedModel) ? "NODATA:no-model" : RequestedModel;
    public string ReasonText => string.IsNullOrWhiteSpace(Reason) ? "NODATA:no-reason" : Reason;
}

public sealed class SelfEvolutionEscalationSnapshot
{
    public bool Present { get; init; }
    public string StateToken { get; init; } = "NODATA:escalations-absent";
    public DateTime? ModifiedUtc { get; init; }
    public bool TailOnly { get; init; }
    public long TotalEntries { get; init; }
    public long MalformedRows { get; init; }
    public int PendingCount { get; init; }
    public int ClaimedCount { get; init; }
    public int ExhaustedCount { get; init; }
    public int SealedCount { get; init; }
    public int OtherCount { get; init; }
    public IReadOnlyList<SelfEvolutionEscalationEntry> Entries { get; init; } = Array.Empty<SelfEvolutionEscalationEntry>();

    public static SelfEvolutionEscalationSnapshot Absent(string stateToken = "NODATA:escalations-absent", DateTime? modifiedUtc = null) => new()
    {
        Present = false,
        StateToken = stateToken,
        ModifiedUtc = modifiedUtc,
        Entries = Array.Empty<SelfEvolutionEscalationEntry>()
    };
}

public sealed class SelfEvolutionGoal
{
    public string Id { get; init; } = string.Empty;
    public string TargetFile { get; init; } = string.Empty;
    public string TargetSymbol { get; init; } = string.Empty;
    public string State { get; init; } = string.Empty;
    public bool Parked { get; init; }
    public string ParkReason { get; init; } = string.Empty;

    public string TargetText
    {
        get
        {
            bool hasFile = !string.IsNullOrWhiteSpace(TargetFile);
            bool hasSymbol = !string.IsNullOrWhiteSpace(TargetSymbol);
            if (hasFile && hasSymbol) return TargetFile + "::" + TargetSymbol;
            if (hasFile) return TargetFile;
            if (hasSymbol) return TargetSymbol;
            return "NODATA:no-target";
        }
    }

    public string StateText => string.IsNullOrWhiteSpace(State) ? "NODATA:no-state" : State;
    public string ParkedText => Parked ? "parked=1" : "parked=0";
    public string ParkReasonText => string.IsNullOrWhiteSpace(ParkReason) ? "NODATA:no-park-reason" : ParkReason;
}

public sealed class SelfEvolutionGoalsSnapshot
{
    public bool Ok { get; init; }
    public string StateToken { get; init; } = "NODATA:goals-db-absent";
    public DateTime? ModifiedUtc { get; init; }
    public long ActiveCount { get; init; }
    public long RetiredCount { get; init; }
    public long ParkedCount { get; init; }
    public long TotalCount { get; init; }
    public IReadOnlyList<SelfEvolutionGoal> Goals { get; init; } = Array.Empty<SelfEvolutionGoal>();

    public static SelfEvolutionGoalsSnapshot Absent(string stateToken, DateTime? modifiedUtc = null) => new()
    {
        Ok = false,
        StateToken = stateToken,
        ModifiedUtc = modifiedUtc,
        Goals = Array.Empty<SelfEvolutionGoal>()
    };
}

public sealed class SelfEvolutionRunLogSnapshot
{
    public bool Present { get; init; }
    public string StateToken { get; init; } = "NODATA:run-log-absent";
    public DateTime? ModifiedUtc { get; init; }
    public string SelectedLine { get; init; } = "NODATA:run-log-absent";

    public static SelfEvolutionRunLogSnapshot Absent(string stateToken = "NODATA:run-log-absent") => new()
    {
        Present = false,
        StateToken = stateToken,
        SelectedLine = stateToken
    };
}

public sealed class SelfEvolutionSealedSnapshot
{
    public bool Present { get; init; }
    public string StateToken { get; init; } = "NODATA:sealed-state-absent";
    public string Source { get; init; } = "none";
    public DateTime? StateModifiedUtc { get; init; }
    public DateTime? LogModifiedUtc { get; init; }
    public long CommittedCount { get; init; }
    public long ProcessedCount { get; init; }
    public string LatestTarget { get; init; } = "NODATA:sealed-state-absent";
    public string LatestCommitSha { get; init; } = "NODATA:sealed-state-absent";
    public string LatestTimestamp { get; init; } = "NODATA:sealed-state-absent";
    public string LatestReceiptId { get; init; } = "NODATA:sealed-state-absent";

    public bool SupervisorPresent { get; init; }
    public string SupervisorStateToken { get; init; } = "NODATA:supervisor-log-absent";
    public long SupervisorCommittedCount { get; init; }
    public string SupervisorLastLine { get; init; } = "NODATA:supervisor-log-absent";

    public static SelfEvolutionSealedSnapshot Absent() => new()
    {
        Present = false,
        StateToken = "NODATA:sealed-state-absent",
        SupervisorPresent = false,
        SupervisorStateToken = "NODATA:supervisor-log-absent",
        SupervisorLastLine = "NODATA:supervisor-log-absent",
        LatestTarget = "NODATA:sealed-state-absent",
        LatestCommitSha = "NODATA:sealed-state-absent",
        LatestTimestamp = "NODATA:sealed-state-absent",
        LatestReceiptId = "NODATA:sealed-state-absent"
    };
}

public sealed class SelfEvolutionP6Snapshot
{
    public bool Present { get; init; }
    public string StateToken { get; init; } = "NODATA:p6-ledger-absent";
    public DateTime? ModifiedUtc { get; init; }
    public bool TailOnly { get; init; }
    public long EntryCount { get; init; }
    public long ValidEntries { get; init; }
    public long MalformedLines { get; init; }
    public string LatestReceiptId { get; init; } = "NODATA:p6-ledger-absent";

    public static SelfEvolutionP6Snapshot Absent(string stateToken = "NODATA:p6-ledger-absent") => new()
    {
        Present = false,
        StateToken = stateToken,
        LatestReceiptId = stateToken
    };
}

public sealed class SelfEvolutionCampaignSnapshot
{
    public string CampaignName { get; init; } = string.Empty;
    public string DirectoryPath { get; init; } = string.Empty;
    public bool DirectoryPresent { get; init; }
    public string SourceState { get; init; } = "NODATA";
    public string SourceDetail { get; init; } = string.Empty;
    public DateTime? NewestModifiedUtc { get; init; }
    public SelfEvolutionLedgerSnapshot Ledger { get; init; } = SelfEvolutionLedgerSnapshot.Absent(string.Empty, "NODATA:ledger-absent");
    public SelfEvolutionEscalationSnapshot Escalations { get; init; } = SelfEvolutionEscalationSnapshot.Absent();
    public SelfEvolutionGoalsSnapshot Goals { get; init; } = SelfEvolutionGoalsSnapshot.Absent("NODATA:goals-db-absent");
    public SelfEvolutionRunLogSnapshot RunLog { get; init; } = SelfEvolutionRunLogSnapshot.Absent();
    public SelfEvolutionSealedSnapshot Sealed { get; init; } = SelfEvolutionSealedSnapshot.Absent();
    public SelfEvolutionP6Snapshot P6 { get; init; } = SelfEvolutionP6Snapshot.Absent();
    public IReadOnlyList<string> Notes { get; init; } = Array.Empty<string>();
}

public static class SelfEvolutionParser
{
    public const long MaxFullReadBytes = 8L * 1024 * 1024;
    public const int TailReadBytes = 256 * 1024;
    public const int MaxIncrementalReadBytes = 1024 * 1024;
    public const int MaxRecentEvents = 40;
    public const int MaxGoalsSample = 12;
    public const int MaxEscalationEntries = 40;
    public const int MaxRunLogTailBytes = 64 * 1024;
    public const int MaxLineDisplayLength = 400;

    private static readonly string[] RunLogKeywords =
    {
        "research_phase",
        "model_escalation",
        "meta_cycle",
        "pipeline_cycle",
        "meta_survey"
    };

    private static readonly UTF8Encoding Utf8Lenient = new(false, false);

    public static string Truncate(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        if (value.Length <= maxLength) return value;
        return value.Substring(0, maxLength) + "...";
    }

    private static string GetString(JsonElement obj, string name)
    {
        if (obj.ValueKind != JsonValueKind.Object) return string.Empty;
        if (!obj.TryGetProperty(name, out JsonElement value)) return string.Empty;
        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString() ?? string.Empty,
            JsonValueKind.Number => value.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => string.Empty
        };
    }

    private static bool GetBool(JsonElement obj, string name)
    {
        if (obj.ValueKind != JsonValueKind.Object) return false;
        if (!obj.TryGetProperty(name, out JsonElement value)) return false;
        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.String => string.Equals(value.GetString(), "true", StringComparison.OrdinalIgnoreCase),
            JsonValueKind.Number => value.TryGetInt64(out long n) && n != 0,
            _ => false
        };
    }

    /// <summary>
    /// Parses one meta_ledger.jsonl record defensively. Blank lines return null with
    /// <paramref name="malformed"/> false; a line that is not a JSON object returns
    /// null with <paramref name="malformed"/> true and never throws.
    /// </summary>
    public static SelfEvolutionEvent? ParseLedgerEvent(string line, out bool malformed)
    {
        malformed = false;
        if (string.IsNullOrWhiteSpace(line)) return null;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(line);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                malformed = true;
                return null;
            }

            long? seq = null;
            if (root.TryGetProperty("seq", out JsonElement seqEl))
            {
                if (seqEl.ValueKind == JsonValueKind.Number && seqEl.TryGetInt64(out long s))
                {
                    seq = s;
                }
                else if (seqEl.ValueKind == JsonValueKind.String &&
                         long.TryParse(seqEl.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long s2))
                {
                    seq = s2;
                }
            }

            string action = GetString(root, "action");
            JsonElement nested = default;
            bool hasNested = false;
            if (string.IsNullOrWhiteSpace(action))
            {
                foreach (JsonProperty prop in root.EnumerateObject())
                {
                    if (string.Equals(prop.Name, "seq", StringComparison.Ordinal)) continue;
                    action = prop.Name;
                    if (prop.Value.ValueKind == JsonValueKind.Object)
                    {
                        nested = prop.Value;
                        hasNested = true;
                    }
                    break;
                }
            }
            else if (root.TryGetProperty(action, out JsonElement maybeNested) &&
                     maybeNested.ValueKind == JsonValueKind.Object)
            {
                nested = maybeNested;
                hasNested = true;
            }

            string goalId = GetString(root, "goal_id");
            if (string.IsNullOrEmpty(goalId) && hasNested) goalId = GetString(nested, "goal_id");
            if (string.IsNullOrEmpty(goalId) && root.TryGetProperty("prerequisite", out JsonElement prereq) &&
                prereq.ValueKind == JsonValueKind.Object)
            {
                goalId = GetString(prereq, "goal_id");
            }

            string workId = GetString(root, "work_id");
            if (string.IsNullOrEmpty(workId) && hasNested) workId = GetString(nested, "work_id");

            string reason = GetString(root, "reason");
            if (string.IsNullOrEmpty(reason) && hasNested) reason = GetString(nested, "reason");

            string receiptSha = GetString(root, "receipt_sha");
            if (string.IsNullOrEmpty(receiptSha) && hasNested) receiptSha = GetString(nested, "receipt_sha");
            if (string.IsNullOrEmpty(receiptSha) && hasNested &&
                string.Equals(action, "design_plan", StringComparison.Ordinal))
            {
                receiptSha = GetString(nested, "sha");
            }

            return new SelfEvolutionEvent
            {
                Seq = seq,
                Action = action,
                GoalId = goalId,
                WorkId = workId,
                Reason = reason,
                ReceiptSha = receiptSha,
                Closure = GetBool(root, "closure")
            };
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException or FormatException or NotSupportedException)
        {
            malformed = true;
            return null;
        }
    }

    /// <summary>Pure text parser for a mini ledger fixture (also used by tests).</summary>
    public static SelfEvolutionLedgerSnapshot ParseLedgerText(string text, bool tailOnly = false)
    {
        var acc = new LedgerAccumulator();
        foreach (string raw in (text ?? string.Empty).Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
        {
            acc.ApplyLine(raw);
        }
        return acc.ToSnapshot(present: true, readError: false, stateToken: "ok", path: string.Empty,
            modifiedUtc: null, lengthBytes: (text ?? string.Empty).Length, tailOnly: tailOnly);
    }

    private sealed class LedgerAccumulator
    {
        private long _totalEntries;
        private long _malformedLines;
        private long _sealedClosures;
        private readonly Dictionary<string, int> _actionCounts = new(StringComparer.Ordinal);
        private readonly LinkedList<SelfEvolutionEvent> _recent = new();
        private SelfEvolutionEvent? _lastEvent;

        public void Reset()
        {
            _totalEntries = 0;
            _malformedLines = 0;
            _sealedClosures = 0;
            _actionCounts.Clear();
            _recent.Clear();
            _lastEvent = null;
        }

        public void ApplyLine(string line)
        {
            if (string.IsNullOrWhiteSpace(line)) return;
            SelfEvolutionEvent? ev = ParseLedgerEvent(line, out bool malformed);
            if (malformed)
            {
                _malformedLines++;
                return;
            }
            if (ev == null) return;
            _totalEntries++;
            if (ev.Closure) _sealedClosures++;
            string key = ev.ActionText;
            _actionCounts.TryGetValue(key, out int count);
            _actionCounts[key] = count + 1;
            _lastEvent = ev;
            _recent.AddLast(ev);
            if (_recent.Count > MaxRecentEvents) _recent.RemoveFirst();
        }

        public SelfEvolutionLedgerSnapshot ToSnapshot(bool present, bool readError, string stateToken,
            string path, DateTime? modifiedUtc, long lengthBytes, bool tailOnly)
        {
            var events = new List<SelfEvolutionEvent>(_recent.Count);
            for (LinkedListNode<SelfEvolutionEvent>? node = _recent.Last; node != null; node = node.Previous)
            {
                events.Add(node.Value);
            }
            var actions = _actionCounts
                .OrderByDescending(kv => kv.Value)
                .ThenBy(kv => kv.Key, StringComparer.Ordinal)
                .Select(kv => new SelfEvolutionActionCount { Name = kv.Key, Count = kv.Value })
                .ToArray();
            return new SelfEvolutionLedgerSnapshot
            {
                Present = present,
                ReadError = readError,
                StateToken = stateToken,
                FilePath = path,
                ModifiedUtc = modifiedUtc,
                FileLengthBytes = lengthBytes,
                TailOnly = tailOnly,
                TotalEntries = _totalEntries,
                MalformedLines = _malformedLines,
                SealedClosureCount = _sealedClosures,
                LastEvent = _lastEvent,
                RecentEvents = events,
                ActionCounts = actions
            };
        }
    }

    public static string UnescapeTsvField(string field)
    {
        if (string.IsNullOrEmpty(field) || field.IndexOf('\\') < 0) return field;
        var sb = new StringBuilder(field.Length);
        for (int i = 0; i < field.Length; i++)
        {
            char c = field[i];
            if (c != '\\' || i + 1 >= field.Length)
            {
                sb.Append(c);
                continue;
            }
            char n = field[++i];
            sb.Append(n switch
            {
                't' => '\t',
                'n' => '\n',
                'r' => '\r',
                _ => n
            });
        }
        return sb.ToString();
    }

    /// <summary>
    /// Parses the persistent model escalation queue (cyber.escalation.v1, 19 tab
    /// separated columns). Comments/blank lines are skipped; malformed rows are
    /// counted and ignored rather than aborting the panel or throwing.
    /// </summary>
    public static SelfEvolutionEscalationSnapshot ParseEscalationsText(string text, DateTime? modifiedUtc = null, bool tailOnly = false)
    {
        long total = 0;
        long malformed = 0;
        int pending = 0, claimed = 0, exhausted = 0, sealedCount = 0, other = 0;
        var entries = new List<SelfEvolutionEscalationEntry>();
        string normalized = (text ?? string.Empty).Replace("\r\n", "\n").Replace('\r', '\n');
        int lineNo = 0;
        foreach (string raw in normalized.Split('\n'))
        {
            lineNo++;
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string trimmed = raw.TrimStart();
            if (trimmed.StartsWith("#", StringComparison.Ordinal)) continue;
            string[] cols = raw.Split('\t');
            if (cols.Length != 19)
            {
                malformed++;
                continue;
            }
            if (!long.TryParse(cols[16].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long attempts) ||
                !long.TryParse(cols[17].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long createdNs) ||
                !long.TryParse(cols[18].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long updatedNs))
            {
                malformed++;
                continue;
            }
            string status = UnescapeTsvField(cols[11]).Trim();
            switch (status.ToLowerInvariant())
            {
                case "pending": pending++; break;
                case "claimed": claimed++; break;
                case "exhausted": exhausted++; break;
                case "sealed": sealedCount++; break;
                default: other++; break;
            }
            total++;
            entries.Add(new SelfEvolutionEscalationEntry
            {
                Id = UnescapeTsvField(cols[0]),
                GoalId = UnescapeTsvField(cols[1]),
                WorkId = UnescapeTsvField(cols[2]),
                TargetFile = UnescapeTsvField(cols[3]),
                TargetSymbol = UnescapeTsvField(cols[4]),
                Status = status,
                CurrentModel = UnescapeTsvField(cols[12]),
                RequestedModel = UnescapeTsvField(cols[13]),
                Reason = UnescapeTsvField(cols[14]),
                ReceiptSha = UnescapeTsvField(cols[15]),
                Attempts = attempts,
                CreatedNs = createdNs,
                UpdatedNs = updatedNs
            });
        }
        List<SelfEvolutionEscalationEntry> latest = entries
            .OrderByDescending(e => e.UpdatedNs)
            .ThenBy(e => e.Id, StringComparer.Ordinal)
            .Take(MaxEscalationEntries)
            .ToList();
        _ = lineNo;
        return new SelfEvolutionEscalationSnapshot
        {
            Present = true,
            StateToken = "ok",
            ModifiedUtc = modifiedUtc,
            TailOnly = tailOnly,
            TotalEntries = total,
            MalformedRows = malformed,
            PendingCount = pending,
            ClaimedCount = claimed,
            ExhaustedCount = exhausted,
            SealedCount = sealedCount,
            OtherCount = other,
            Entries = latest
        };
    }

    /// <summary>Reads goals.db read-only (Mode=ReadOnly + query_only) and counts states.</summary>
    public static SelfEvolutionGoalsSnapshot ReadGoalsDb(string? path, DateTime? modifiedUtc = null)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return SelfEvolutionGoalsSnapshot.Absent("NODATA:goals-db-absent", modifiedUtc);
        }
        try
        {
            using var connection = new SqliteConnection($"Data Source={path};Mode=ReadOnly;Pooling=false");
            connection.Open();
            using (SqliteCommand pragma = connection.CreateCommand())
            {
                pragma.CommandText = "PRAGMA query_only=ON; PRAGMA busy_timeout=250;";
                pragma.ExecuteNonQuery();
            }
            using (SqliteCommand exists = connection.CreateCommand())
            {
                exists.CommandText = "SELECT 1 FROM sqlite_master WHERE type='table' AND name='goals' LIMIT 1";
                object? found = exists.ExecuteScalar();
                if (found == null || found == DBNull.Value)
                {
                    return SelfEvolutionGoalsSnapshot.Absent("NODATA:goals-table-absent", modifiedUtc);
                }
            }

            long parked = 0, active = 0, retired = 0, total = 0;
            using (SqliteCommand counts = connection.CreateCommand())
            {
                counts.CommandText =
                    "SELECT " +
                    "COALESCE(SUM(CASE WHEN COALESCE(parked,0)=1 OR LOWER(COALESCE(state,''))='parked' THEN 1 ELSE 0 END),0), " +
                    "COALESCE(SUM(CASE WHEN COALESCE(parked,0)=0 AND LOWER(COALESCE(state,''))='active' THEN 1 ELSE 0 END),0), " +
                    "COALESCE(SUM(CASE WHEN COALESCE(parked,0)=0 AND LOWER(COALESCE(state,''))='retired' THEN 1 ELSE 0 END),0), " +
                    "COUNT(*) FROM goals";
                using SqliteDataReader reader = counts.ExecuteReader();
                if (reader.Read())
                {
                    parked = reader.IsDBNull(0) ? 0 : reader.GetInt64(0);
                    active = reader.IsDBNull(1) ? 0 : reader.GetInt64(1);
                    retired = reader.IsDBNull(2) ? 0 : reader.GetInt64(2);
                    total = reader.IsDBNull(3) ? 0 : reader.GetInt64(3);
                }
            }

            var goals = new List<SelfEvolutionGoal>();
            using (SqliteCommand sample = connection.CreateCommand())
            {
                sample.CommandText =
                    "SELECT id, COALESCE(target_file,''), COALESCE(target_symbol,''), " +
                    "COALESCE(state,''), COALESCE(parked,0), COALESCE(park_reason,'') " +
                    "FROM goals " +
                    "WHERE COALESCE(parked,0)=1 OR LOWER(COALESCE(state,'')) IN ('active','parked') " +
                    "ORDER BY COALESCE(parked,0) DESC, COALESCE(updated_ns,0) DESC, id ASC LIMIT $limit";
                sample.Parameters.AddWithValue("$limit", MaxGoalsSample);
                using SqliteDataReader reader = sample.ExecuteReader();
                while (reader.Read())
                {
                    goals.Add(new SelfEvolutionGoal
                    {
                        Id = reader.IsDBNull(0) ? string.Empty : reader.GetString(0),
                        TargetFile = reader.IsDBNull(1) ? string.Empty : reader.GetString(1),
                        TargetSymbol = reader.IsDBNull(2) ? string.Empty : reader.GetString(2),
                        State = reader.IsDBNull(3) ? string.Empty : reader.GetString(3),
                        Parked = !reader.IsDBNull(4) && reader.GetInt64(4) != 0,
                        ParkReason = reader.IsDBNull(5) ? string.Empty : reader.GetString(5)
                    });
                }
            }

            return new SelfEvolutionGoalsSnapshot
            {
                Ok = true,
                StateToken = "ok",
                ModifiedUtc = modifiedUtc,
                ActiveCount = active,
                RetiredCount = retired,
                ParkedCount = parked,
                TotalCount = total,
                Goals = goals
            };
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
        {
            return SelfEvolutionGoalsSnapshot.Absent("NODATA:goals-db-read-failed", modifiedUtc);
        }
    }

    public static SelfEvolutionRunLogSnapshot ReadRunLogTail(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return SelfEvolutionRunLogSnapshot.Absent();
        }
        try
        {
            DateTime modified = File.GetLastWriteTimeUtc(path);
            string? text = ReadTextBounded(path, MaxRunLogTailBytes, out _, out _);
            if (text == null)
            {
                return SelfEvolutionRunLogSnapshot.Absent("NODATA:run-log-unreadable");
            }
            string? lastNonEmpty = null;
            string? matched = null;
            string[] lines = text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
            for (int i = lines.Length - 1; i >= 0; i--)
            {
                string line = lines[i].Trim();
                if (line.Length == 0) continue;
                lastNonEmpty ??= line;
                if (RunLogKeywords.Any(k => line.Contains(k, StringComparison.OrdinalIgnoreCase)))
                {
                    matched = line;
                    break;
                }
            }
            string selected = matched ?? lastNonEmpty ?? "NODATA:run-log-empty";
            return new SelfEvolutionRunLogSnapshot
            {
                Present = true,
                StateToken = "ok",
                ModifiedUtc = modified,
                SelectedLine = Truncate(selected, MaxLineDisplayLength)
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
        {
            return SelfEvolutionRunLogSnapshot.Absent("NODATA:run-log-unreadable");
        }
    }

    public static SelfEvolutionSealedSnapshot ReadSealedCommit(string? statePath, string? logPath)
    {
        bool stateExists = !string.IsNullOrWhiteSpace(statePath) && File.Exists(statePath);
        bool logExists = !string.IsNullOrWhiteSpace(logPath) && File.Exists(logPath);
        DateTime? stateModified = null;
        DateTime? logModified = null;
        if (stateExists) stateModified = SafeLastWriteUtc(statePath!);
        if (logExists) logModified = SafeLastWriteUtc(logPath!);

        bool supervisorPresent = false;
        long supervisorCommitted = 0;
        string supervisorLastLine = "NODATA:supervisor-log-absent";
        string supervisorLatestTarget = string.Empty;
        string supervisorLatestSha = string.Empty;
        string supervisorLatestTs = string.Empty;
        string supervisorLatestReceipt = string.Empty;
        if (logExists)
        {
            try
            {
                string? logText = ReadTextBounded(logPath!, TailReadBytes, out bool logTailOnly, out _);
                if (logText != null)
                {
                    supervisorPresent = true;
                    string? lastRaw = null;
                    string? latestTs = null;
                    foreach (string raw in logText.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
                    {
                        if (string.IsNullOrWhiteSpace(raw)) continue;
                        lastRaw = raw.Trim();
                        if (!TryParseJsonObject(raw, out JsonElement record)) continue;
                        if (!string.Equals(GetString(record, "status"), "committed", StringComparison.Ordinal)) continue;
                        supervisorCommitted++;
                        string ts = GetString(record, "ts");
                        if (latestTs == null || string.CompareOrdinal(ts, latestTs) >= 0)
                        {
                            latestTs = ts;
                            supervisorLatestTs = ts;
                            supervisorLatestTarget = GetString(record, "target_path");
                            supervisorLatestSha = GetString(record, "commit_sha");
                            supervisorLatestReceipt = GetString(record, "p6_receipt_id");
                        }
                    }
                    supervisorLastLine = lastRaw == null
                        ? "NODATA:supervisor-log-empty"
                        : Truncate(lastRaw, MaxLineDisplayLength);
                    if (logTailOnly && logText.Length == 0)
                    {
                        supervisorLastLine = "NODATA:supervisor-log-tail-unparsed";
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
            {
                supervisorPresent = false;
                supervisorLastLine = "NODATA:supervisor-log-unreadable";
            }
        }

        // Primary source: sealed_commit_state.json {"processed": {hns: record}}.
        if (stateExists)
        {
            try
            {
                string stateText = ReadAllTextBounded(statePath!, 4 * 1024 * 1024);
                using JsonDocument doc = JsonDocument.Parse(stateText);
                JsonElement root = doc.RootElement;
                if (root.ValueKind == JsonValueKind.Object &&
                    root.TryGetProperty("processed", out JsonElement processed) &&
                    processed.ValueKind == JsonValueKind.Object)
                {
                    long processedCount = 0;
                    long committedCount = 0;
                    string latestTarget = string.Empty;
                    string latestSha = string.Empty;
                    string latestTs = string.Empty;
                    string latestReceipt = string.Empty;
                    bool sawCommitted = false;
                    foreach (JsonProperty prop in processed.EnumerateObject())
                    {
                        processedCount++;
                        if (prop.Value.ValueKind != JsonValueKind.Object) continue;
                        if (!string.Equals(GetString(prop.Value, "status"), "committed", StringComparison.Ordinal)) continue;
                        committedCount++;
                        string ts = GetString(prop.Value, "ts");
                        if (!sawCommitted || string.CompareOrdinal(ts, latestTs) >= 0)
                        {
                            sawCommitted = true;
                            latestTs = ts;
                            latestTarget = GetString(prop.Value, "target_path");
                            latestSha = GetString(prop.Value, "commit_sha");
                            latestReceipt = GetString(prop.Value, "p6_receipt_id");
                        }
                    }
                    return new SelfEvolutionSealedSnapshot
                    {
                        Present = true,
                        StateToken = "ok",
                        Source = "sealed-state.json",
                        StateModifiedUtc = stateModified,
                        LogModifiedUtc = logModified,
                        ProcessedCount = processedCount,
                        CommittedCount = committedCount,
                        LatestTarget = latestTarget.Length > 0 ? latestTarget : "NODATA:no-committed-seal",
                        LatestCommitSha = latestSha.Length > 0 ? latestSha : "NODATA:no-committed-seal",
                        LatestTimestamp = latestTs.Length > 0 ? latestTs : "NODATA:no-committed-seal",
                        LatestReceiptId = latestReceipt.Length > 0 ? latestReceipt : "NODATA:no-committed-seal",
                        SupervisorPresent = supervisorPresent,
                        SupervisorStateToken = supervisorPresent ? "ok" : "NODATA:supervisor-log-absent",
                        SupervisorCommittedCount = supervisorCommitted,
                        SupervisorLastLine = supervisorLastLine
                    };
                }
                // State exists but is not the expected object: fall through to supervisor log
                // below, carrying the typed state malformed token.
                stateExists = false;
                stateModified = null;
                statePath = "NODATA:sealed-state-malformed";
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException)
            {
                stateExists = false;
                stateModified = null;
                statePath = "NODATA:sealed-state-malformed";
            }
        }

        if (supervisorPresent)
        {
            string fallbackToken = statePath != null && statePath.StartsWith("NODATA:", StringComparison.Ordinal)
                ? statePath
                : "NODATA:sealed-state-absent";
            return new SelfEvolutionSealedSnapshot
            {
                Present = true,
                StateToken = "ok-supervisor-log",
                Source = "supervisor-log; state=" + fallbackToken,
                StateModifiedUtc = null,
                LogModifiedUtc = logModified,
                ProcessedCount = supervisorCommitted,
                CommittedCount = supervisorCommitted,
                LatestTarget = supervisorLatestTarget.Length > 0 ? supervisorLatestTarget : "NODATA:no-committed-seal",
                LatestCommitSha = supervisorLatestSha.Length > 0 ? supervisorLatestSha : "NODATA:no-committed-seal",
                LatestTimestamp = supervisorLatestTs.Length > 0 ? supervisorLatestTs : "NODATA:no-committed-seal",
                LatestReceiptId = supervisorLatestReceipt.Length > 0 ? supervisorLatestReceipt : "NODATA:no-committed-seal",
                SupervisorPresent = true,
                SupervisorStateToken = "ok",
                SupervisorCommittedCount = supervisorCommitted,
                SupervisorLastLine = supervisorLastLine
            };
        }

        string absentToken = statePath != null && statePath.StartsWith("NODATA:", StringComparison.Ordinal)
            ? statePath
            : "NODATA:sealed-state-absent";
        return new SelfEvolutionSealedSnapshot
        {
            Present = false,
            StateToken = absentToken,
            Source = "none",
            StateModifiedUtc = null,
            LogModifiedUtc = logModified,
            LatestTarget = absentToken,
            LatestCommitSha = absentToken,
            LatestTimestamp = absentToken,
            LatestReceiptId = absentToken,
            SupervisorPresent = supervisorPresent,
            SupervisorStateToken = supervisorPresent ? "ok" : "NODATA:supervisor-log-absent",
            SupervisorCommittedCount = supervisorCommitted,
            SupervisorLastLine = supervisorLastLine
        };
    }

    public static SelfEvolutionP6Snapshot ReadP6Ledger(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return SelfEvolutionP6Snapshot.Absent();
        }
        try
        {
            DateTime modified = File.GetLastWriteTimeUtc(path);
            string? text = ReadTextBounded(path, MaxFullReadBytes, out bool tailOnly, out _);
            if (text == null)
            {
                return SelfEvolutionP6Snapshot.Absent("NODATA:p6-ledger-unreadable");
            }
            long entries = 0;
            long valid = 0;
            long malformed = 0;
            string latestId = string.Empty;
            foreach (string raw in text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                entries++;
                if (!TryParseJsonObject(raw, out JsonElement obj))
                {
                    malformed++;
                    continue;
                }
                valid++;
                string id = GetString(obj, "id");
                if (!string.IsNullOrWhiteSpace(id)) latestId = id;
            }
            return new SelfEvolutionP6Snapshot
            {
                Present = true,
                StateToken = "ok",
                ModifiedUtc = modified,
                TailOnly = tailOnly,
                EntryCount = entries,
                ValidEntries = valid,
                MalformedLines = malformed,
                LatestReceiptId = latestId.Length > 0 ? latestId : "NODATA:no-receipt-id"
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
        {
            return SelfEvolutionP6Snapshot.Absent("NODATA:p6-ledger-unreadable");
        }
    }

    private static bool TryParseJsonObject(string line, out JsonElement root)
    {
        root = default;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(line);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;
            root = doc.RootElement.Clone();
            return true;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException or NotSupportedException)
        {
            return false;
        }
    }

    private static string ReadAllTextBounded(string path, int maxBytes)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        long len = fs.Length;
        if (len > maxBytes)
        {
            throw new IOException("file-exceeds-bound");
        }
        byte[] buf = new byte[(int)len];
        int read = 0;
        while (read < buf.Length)
        {
            int n = fs.Read(buf, read, buf.Length - read);
            if (n <= 0) break;
            read += n;
        }
        return Encoding.UTF8.GetString(buf, 0, read);
    }

    private static string? ReadTextBounded(string path, long maxBytes, out bool tailOnly, out string? error)
    {
        tailOnly = false;
        error = null;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            long len = fs.Length;
            long start = 0;
            if (len > maxBytes)
            {
                start = len - maxBytes;
                tailOnly = true;
            }
            int toRead = (int)Math.Min(len - start, int.MaxValue);
            byte[] buf = new byte[toRead];
            if (toRead > 0)
            {
                fs.Seek(start, SeekOrigin.Begin);
                int read = 0;
                while (read < toRead)
                {
                    int n = fs.Read(buf, read, toRead - read);
                    if (n <= 0) break;
                    read += n;
                }
                if (read != toRead) Array.Resize(ref buf, read);
            }
            string text = Encoding.UTF8.GetString(buf);
            if (tailOnly)
            {
                int nl = text.IndexOf('\n');
                text = nl >= 0 ? text[(nl + 1)..] : string.Empty;
            }
            return text;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
        {
            error = "NODATA:read-failed";
            return null;
        }
    }

    private static DateTime? SafeLastWriteUtc(string path)
    {
        try
        {
            return File.Exists(path) ? File.GetLastWriteTimeUtc(path) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}

/// <summary>
/// Incremental, bounded cursor for one meta_ledger.jsonl file. It re-reads only
/// bytes appended since the last complete newline-terminated line and returns
/// the cached snapshot when length and mtime are unchanged.
/// </summary>
public sealed class SelfEvolutionLedgerCursor
{
    private readonly long _maxFullReadBytes;
    private readonly int _tailReadBytes;
    private readonly int _maxIncrementalReadBytes;
    private readonly LedgerAccumulator _accumulator = new();

    private string? _path;
    private long _length = -1;
    private long _mtimeTicks = -1;
    private long _processedOffset;
    private bool _initialized;
    private bool _tailOnly;
    private SelfEvolutionLedgerSnapshot? _last;

    private sealed class LedgerAccumulator
    {
        private long _totalEntries;
        private long _malformedLines;
        private long _sealedClosures;
        private readonly Dictionary<string, int> _actionCounts = new(StringComparer.Ordinal);
        private readonly LinkedList<SelfEvolutionEvent> _recent = new();
        private SelfEvolutionEvent? _lastEvent;

        public void Reset()
        {
            _totalEntries = 0;
            _malformedLines = 0;
            _sealedClosures = 0;
            _actionCounts.Clear();
            _recent.Clear();
            _lastEvent = null;
        }

        public void ApplyLine(string line)
        {
            if (string.IsNullOrWhiteSpace(line)) return;
            SelfEvolutionEvent? ev = SelfEvolutionParser.ParseLedgerEvent(line, out bool malformed);
            if (malformed)
            {
                _malformedLines++;
                return;
            }
            if (ev == null) return;
            _totalEntries++;
            if (ev.Closure) _sealedClosures++;
            string key = ev.ActionText;
            _actionCounts.TryGetValue(key, out int count);
            _actionCounts[key] = count + 1;
            _lastEvent = ev;
            _recent.AddLast(ev);
            if (_recent.Count > SelfEvolutionParser.MaxRecentEvents) _recent.RemoveFirst();
        }

        public SelfEvolutionLedgerSnapshot ToSnapshot(bool present, bool readError, string stateToken,
            string path, DateTime? modifiedUtc, long lengthBytes, bool tailOnly)
        {
            var events = new List<SelfEvolutionEvent>(_recent.Count);
            for (LinkedListNode<SelfEvolutionEvent>? node = _recent.Last; node != null; node = node.Previous)
            {
                events.Add(node.Value);
            }
            var actions = _actionCounts
                .OrderByDescending(kv => kv.Value)
                .ThenBy(kv => kv.Key, StringComparer.Ordinal)
                .Select(kv => new SelfEvolutionActionCount { Name = kv.Key, Count = kv.Value })
                .ToArray();
            return new SelfEvolutionLedgerSnapshot
            {
                Present = present,
                ReadError = readError,
                StateToken = stateToken,
                FilePath = path,
                ModifiedUtc = modifiedUtc,
                FileLengthBytes = lengthBytes,
                TailOnly = tailOnly,
                TotalEntries = _totalEntries,
                MalformedLines = _malformedLines,
                SealedClosureCount = _sealedClosures,
                LastEvent = _lastEvent,
                RecentEvents = events,
                ActionCounts = actions
            };
        }
    }

    public SelfEvolutionLedgerCursor(
        long maxFullReadBytes = SelfEvolutionParser.MaxFullReadBytes,
        int tailReadBytes = SelfEvolutionParser.TailReadBytes,
        int maxIncrementalReadBytes = SelfEvolutionParser.MaxIncrementalReadBytes)
    {
        _maxFullReadBytes = maxFullReadBytes;
        _tailReadBytes = tailReadBytes;
        _maxIncrementalReadBytes = maxIncrementalReadBytes;
        _accumulator = new LedgerAccumulator();
    }

    public void Reset()
    {
        _path = null;
        _length = -1;
        _mtimeTicks = -1;
        _processedOffset = 0;
        _initialized = false;
        _tailOnly = false;
        _accumulator.Reset();
        _last = null;
    }

    public SelfEvolutionLedgerSnapshot Refresh(string? path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                Reset();
                return SelfEvolutionLedgerSnapshot.Absent(path ?? string.Empty, "NODATA:ledger-absent");
            }
            FileInfo info = new FileInfo(path);
            long length = info.Length;
            long mtime = info.LastWriteTimeUtc.Ticks;
            if (_last != null && _initialized &&
                string.Equals(_path, path, StringComparison.Ordinal) &&
                _length == length && _mtimeTicks == mtime)
            {
                return _last;
            }

            bool samePath = string.Equals(_path, path, StringComparison.Ordinal);
            bool needsReset = !_initialized || !samePath || length < _processedOffset ||
                              (length == _processedOffset && mtime != _mtimeTicks);
            if (needsReset)
            {
                Reset();
                _path = path;
                if (length > _maxFullReadBytes)
                {
                    long start = Math.Max(0, length - _tailReadBytes);
                    bool boundary = start == 0 || ByteBeforeIsNewline(path, start);
                    byte[] chunk = ReadRange(path, start, length - start);
                    int offset = 0;
                    if (start > 0 && !boundary)
                    {
                        int nl = Array.IndexOf(chunk, (byte)'\n');
                        offset = nl >= 0 ? nl + 1 : chunk.Length;
                    }
                    if (offset < chunk.Length)
                    {
                        int consumed = ProcessCompleteLines(chunk, offset);
                        _processedOffset = start + offset + consumed;
                    }
                    else
                    {
                        _processedOffset = start + offset;
                    }
                    _tailOnly = true;
                    if (_processedOffset < length)
                    {
                        // Avoid re-scanning an unterminated partial tail forever; the next
                        // append will be read from EOF and the truncated marker stays set.
                        _processedOffset = length;
                    }
                }
                else
                {
                    byte[] chunk = ReadRange(path, 0, length);
                    int consumed = ProcessCompleteLines(chunk, 0);
                    _processedOffset = consumed;
                    _tailOnly = false;
                }
                _initialized = true;
            }
            else if (length > _processedOffset)
            {
                int toRead = (int)Math.Min(length - _processedOffset, _maxIncrementalReadBytes);
                byte[] chunk = ReadRange(path, _processedOffset, toRead);
                int consumed = ProcessCompleteLines(chunk, 0);
                _processedOffset += consumed;
            }

            _length = length;
            _mtimeTicks = mtime;
            _last = _accumulator.ToSnapshot(present: true, readError: false, stateToken: "ok", path: path,
                modifiedUtc: info.LastWriteTimeUtc, lengthBytes: length, tailOnly: _tailOnly);
            return _last;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
        {
            Reset();
            return SelfEvolutionLedgerSnapshot.Absent(path ?? string.Empty, "ERROR:ledger-read-failed", readError: true);
        }
    }

    private static bool ByteBeforeIsNewline(string path, long position)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (position <= 0 || position > fs.Length) return false;
        fs.Seek(position - 1, SeekOrigin.Begin);
        return fs.ReadByte() == '\n';
    }

    private static byte[] ReadRange(string path, long offset, long count)
    {
        if (count <= 0) return Array.Empty<byte>();
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        fs.Seek(offset, SeekOrigin.Begin);
        byte[] buffer = new byte[(int)Math.Min(count, int.MaxValue)];
        int read = 0;
        while (read < buffer.Length)
        {
            int n = fs.Read(buffer, read, buffer.Length - read);
            if (n <= 0) break;
            read += n;
        }
        if (read != buffer.Length) Array.Resize(ref buffer, read);
        return buffer;
    }

    private int ProcessCompleteLines(byte[] chunk, int start)
    {
        int lineStart = start;
        for (int i = start; i < chunk.Length; i++)
        {
            if (chunk[i] != (byte)'\n') continue;
            int len = i - lineStart;
            if (len > 0)
            {
                string line = _utf8.GetString(chunk, lineStart, len);
                _accumulator.ApplyLine(line.TrimEnd('\r'));
            }
            lineStart = i + 1;
        }
        return lineStart - start;
    }

    private static readonly UTF8Encoding _utf8 = new(false, false);
}

public sealed class SelfEvolutionCampaignReader
{
    public const double FreshnessThresholdSeconds = 120.0;
    private const int MaxSideFileBytes = 8 * 1024 * 1024;

    private readonly string _name;
    private readonly SelfEvolutionLedgerCursor _ledger;

    private string _escKey = string.Empty;
    private SelfEvolutionEscalationSnapshot? _escCache;
    private string _goalsKey = string.Empty;
    private SelfEvolutionGoalsSnapshot? _goalsCache;
    private string _runLogKey = string.Empty;
    private SelfEvolutionRunLogSnapshot? _runLogCache;
    private string _sealedKey = string.Empty;
    private SelfEvolutionSealedSnapshot? _sealedCache;
    private string _p6Key = string.Empty;
    private SelfEvolutionP6Snapshot? _p6Cache;

    public SelfEvolutionCampaignReader(string campaignName)
    {
        _name = campaignName;
        _ledger = new SelfEvolutionLedgerCursor();
    }

    private static string FileStampKey(string path)
    {
        try
        {
            if (!File.Exists(path)) return path + "|absent";
            FileInfo info = new FileInfo(path);
            return path + "|" + info.Length.ToString(CultureInfo.InvariantCulture) + "|" +
                   info.LastWriteTimeUtc.Ticks.ToString(CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return path + "|error";
        }
    }

    private static string GoalsStampKey(string path)
    {
        string key = FileStampKey(path);
        key += "#" + FileStampKey(path + "-wal");
        key += "#" + FileStampKey(path + "-shm");
        return key;
    }

    private static DateTime? StampMtime(string path)
    {
        try
        {
            return File.Exists(path) ? File.GetLastWriteTimeUtc(path) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    private static DateTime? MaxTime(params DateTime?[] values)
    {
        DateTime? best = null;
        foreach (DateTime? value in values)
        {
            if (!value.HasValue) continue;
            if (!best.HasValue || value.Value > best.Value) best = value;
        }
        return best;
    }

    private static string DescribeAge(DateTime? newest, DateTime nowUtc)
    {
        if (!newest.HasValue) return "newest=NODATA:no-file-mtime";
        double ageSeconds = (nowUtc - newest.Value).TotalSeconds;
        if (ageSeconds <= FreshnessThresholdSeconds) return "fresh";
        return ageSeconds.ToString("F0", CultureInfo.InvariantCulture) + "s-old";
    }

    public SelfEvolutionCampaignSnapshot Refresh(string campaignDirectory, DateTime? nowUtc = null)
    {
        string dir = campaignDirectory ?? string.Empty;
        DateTime now = (nowUtc ?? DateTime.UtcNow).ToUniversalTime();
        bool dirExists = !string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir);
        if (!dirExists)
        {
            _ledger.Reset();
            _escKey = string.Empty; _escCache = null;
            _goalsKey = string.Empty; _goalsCache = null;
            _runLogKey = string.Empty; _runLogCache = null;
            _sealedKey = string.Empty; _sealedCache = null;
            _p6Key = string.Empty; _p6Cache = null;
            string ledgerPath = string.IsNullOrWhiteSpace(dir) ? string.Empty : Path.Combine(dir, "meta_ledger.jsonl");
            return new SelfEvolutionCampaignSnapshot
            {
                CampaignName = _name,
                DirectoryPath = dir,
                DirectoryPresent = false,
                SourceState = "NODATA",
                SourceDetail = "campaign-directory-absent (" + (dir.Length > 0 ? dir : "(unset)") + ")",
                NewestModifiedUtc = null,
                Ledger = SelfEvolutionLedgerSnapshot.Absent(ledgerPath, "NODATA:ledger-absent"),
                Escalations = SelfEvolutionEscalationSnapshot.Absent(),
                Goals = SelfEvolutionGoalsSnapshot.Absent("NODATA:goals-db-absent"),
                RunLog = SelfEvolutionRunLogSnapshot.Absent(),
                Sealed = SelfEvolutionSealedSnapshot.Absent(),
                P6 = SelfEvolutionP6Snapshot.Absent(),
                Notes = new[] { "NODATA:campaign-directory-absent:" + _name }
            };
        }

        string ledgerPathFull = Path.Combine(dir, "meta_ledger.jsonl");
        string escPath = Path.Combine(dir, "model_escalations.tsv");
        string goalsPath = Path.Combine(dir, "goals.db");
        string runLogPath = Path.Combine(dir, "run.log");
        string sealedStatePath = Path.Combine(dir, "sealed_commit_state.json");
        string sealedLogPath = Path.Combine(dir, "sealed_commit_supervisor.log");
        string p6Path = Path.Combine(dir, "p6_independent_receipts.jsonl");

        SelfEvolutionLedgerSnapshot ledger = _ledger.Refresh(ledgerPathFull);

        SelfEvolutionEscalationSnapshot escalations;
        string escKey = FileStampKey(escPath);
        if (_escCache != null && escKey == _escKey)
        {
            escalations = _escCache;
        }
        else
        {
            _escKey = escKey;
            if (!File.Exists(escPath))
            {
                escalations = SelfEvolutionEscalationSnapshot.Absent();
            }
            else
            {
                DateTime modified = File.GetLastWriteTimeUtc(escPath);
                string? text = ReadSideFile(escPath, MaxSideFileBytes, out bool tailOnly, out _);
                escalations = text == null
                    ? SelfEvolutionEscalationSnapshot.Absent("NODATA:escalations-unreadable", modified)
                    : SelfEvolutionParser.ParseEscalationsText(text, modified, tailOnly);
            }
            _escCache = escalations;
        }

        SelfEvolutionGoalsSnapshot goals;
        string goalsKey = GoalsStampKey(goalsPath);
        if (_goalsCache != null && goalsKey == _goalsKey)
        {
            goals = _goalsCache;
        }
        else
        {
            _goalsKey = goalsKey;
            if (!File.Exists(goalsPath))
            {
                goals = SelfEvolutionGoalsSnapshot.Absent("NODATA:goals-db-absent");
            }
            else
            {
                DateTime? goalsModified = MaxTime(StampMtime(goalsPath), StampMtime(goalsPath + "-wal"));
                goals = SelfEvolutionParser.ReadGoalsDb(goalsPath, goalsModified);
            }
            _goalsCache = goals;
        }

        SelfEvolutionRunLogSnapshot runLog;
        string runLogKey = FileStampKey(runLogPath);
        if (_runLogCache != null && runLogKey == _runLogKey)
        {
            runLog = _runLogCache;
        }
        else
        {
            _runLogKey = runLogKey;
            runLog = SelfEvolutionParser.ReadRunLogTail(runLogPath);
            _runLogCache = runLog;
        }

        SelfEvolutionSealedSnapshot sealedSnap;
        string sealedKey = FileStampKey(sealedStatePath) + "##" + FileStampKey(sealedLogPath);
        if (_sealedCache != null && sealedKey == _sealedKey)
        {
            sealedSnap = _sealedCache;
        }
        else
        {
            _sealedKey = sealedKey;
            sealedSnap = SelfEvolutionParser.ReadSealedCommit(sealedStatePath, sealedLogPath);
            _sealedCache = sealedSnap;
        }

        SelfEvolutionP6Snapshot p6;
        string p6Key = FileStampKey(p6Path);
        if (_p6Cache != null && p6Key == _p6Key)
        {
            p6 = _p6Cache;
        }
        else
        {
            _p6Key = p6Key;
            p6 = SelfEvolutionParser.ReadP6Ledger(p6Path);
            _p6Cache = p6;
        }

        var notes = new List<string>();
        if (ledger.MalformedLines > 0)
        {
            notes.Add("NODATA:ledger-malformed-lines-skipped:" + ledger.MalformedLines.ToString(CultureInfo.InvariantCulture));
        }
        if (ledger.TailOnly)
        {
            notes.Add("NODATA:ledger-tail-only-last-256KB");
        }
        if (escalations.MalformedRows > 0 && escalations.Present)
        {
            notes.Add("NODATA:escalation-malformed-rows-skipped:" + escalations.MalformedRows.ToString(CultureInfo.InvariantCulture));
        }
        if (escalations.TailOnly && escalations.Present)
        {
            notes.Add("NODATA:escalations-tail-only");
        }
        if (!ledger.Present) notes.Add(ledger.StateToken);
        if (!escalations.Present) notes.Add(escalations.StateToken);
        if (!goals.Ok) notes.Add(goals.StateToken);
        if (!runLog.Present) notes.Add(runLog.StateToken);
        if (!sealedSnap.Present) notes.Add(sealedSnap.StateToken);
        if (!p6.Present) notes.Add(p6.StateToken);
        if (p6.MalformedLines > 0 && p6.Present)
        {
            notes.Add("NODATA:p6-malformed-lines-skipped:" + p6.MalformedLines.ToString(CultureInfo.InvariantCulture));
        }
        if (p6.TailOnly && p6.Present)
        {
            notes.Add("NODATA:p6-tail-only-last-256KB");
        }

        DateTime? newest = MaxTime(ledger.ModifiedUtc, escalations.ModifiedUtc, goals.ModifiedUtc,
            runLog.ModifiedUtc, sealedSnap.StateModifiedUtc, sealedSnap.LogModifiedUtc, p6.ModifiedUtc);
        bool anyPresent = ledger.Present || escalations.Present || goals.Ok || runLog.Present ||
                          sealedSnap.Present || p6.Present;
        bool anyReadError = ledger.ReadError ||
                            goals.StateToken.StartsWith("ERROR:", StringComparison.Ordinal) ||
                            runLog.StateToken.StartsWith("ERROR:", StringComparison.Ordinal);

        string sourceState;
        string sourceDetail;
        if (!anyPresent)
        {
            sourceState = "NODATA";
            sourceDetail = "campaign-sources-absent (" + dir + ")";
        }
        else if (anyReadError)
        {
            sourceState = "ERROR";
            sourceDetail = "source-read-failed (" + dir + ")";
        }
        else if (newest.HasValue && (now - newest.Value).TotalSeconds <= FreshnessThresholdSeconds)
        {
            sourceState = "LIVE";
            sourceDetail = "fresh (" + DescribeAge(newest, now) + ") " + dir;
        }
        else
        {
            sourceState = "STALE";
            sourceDetail = DescribeAge(newest, now) + " " + dir;
        }

        return new SelfEvolutionCampaignSnapshot
        {
            CampaignName = _name,
            DirectoryPath = dir,
            DirectoryPresent = true,
            SourceState = sourceState,
            SourceDetail = sourceDetail,
            NewestModifiedUtc = newest,
            Ledger = ledger,
            Escalations = escalations,
            Goals = goals,
            RunLog = runLog,
            Sealed = sealedSnap,
            P6 = p6,
            Notes = notes
        };
    }

    private static string? ReadSideFile(string path, int maxBytes, out bool tailOnly, out string? error)
    {
        tailOnly = false;
        error = null;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            long len = fs.Length;
            long start = 0;
            if (len > maxBytes)
            {
                start = len - maxBytes;
                tailOnly = true;
            }
            int toRead = (int)Math.Min(len - start, int.MaxValue);
            byte[] buf = new byte[toRead];
            if (toRead > 0)
            {
                fs.Seek(start, SeekOrigin.Begin);
                int read = 0;
                while (read < toRead)
                {
                    int n = fs.Read(buf, read, toRead - read);
                    if (n <= 0) break;
                    read += n;
                }
                if (read != toRead) Array.Resize(ref buf, read);
            }
            string text = Encoding.UTF8.GetString(buf);
            if (tailOnly)
            {
                int nl = text.IndexOf('\n');
                text = nl >= 0 ? text[(nl + 1)..] : string.Empty;
            }
            return text;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
        {
            error = "NODATA:read-failed";
            return null;
        }
    }
}
