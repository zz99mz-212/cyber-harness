// gui/avalonia/Tests/SelfEvolutionReaderTests.cs
//
// Pure-reader and view-model coverage for the Self-Evolution panel (panel 16).
// Fixtures are written under /tmp/opencode; every assertion is against the
// exact fixture values or an explicit typed NODATA token.

using System;
using System.IO;
using System.Linq;
using CyberMissionControl.Services;
using CyberMissionControl.ViewModels;
using Microsoft.Data.Sqlite;
using Xunit;

namespace CyberMissionControl.Tests;

public sealed class SelfEvolutionReaderTests
{
    private static string NewTempRoot(string label)
    {
        string dir = Path.Combine("/tmp/opencode", $"selfevo_{label}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static string EscalationRow(
        string id, string workId, string status, string currentModel, string requestedModel,
        string reason, string receipt, long attempts, long updatedNs)
    {
        string[] cols =
        {
            id, "goal:g", workId, "src/file.cpp", "symbol", "statement", "plan", "L2",
            "compile", "test", "bench", status, currentModel, requestedModel, reason, receipt,
            attempts.ToString(), (updatedNs - 1000).ToString(), updatedNs.ToString()
        };
        return string.Join("\t", cols);
    }

    private static void CreateGoalsDb(string path)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Pooling = false
        }.ToString());
        connection.Open();
        using (SqliteCommand create = connection.CreateCommand())
        {
            create.CommandText =
                "CREATE TABLE goals (id TEXT, target_file TEXT, target_symbol TEXT, state TEXT, " +
                "parked INTEGER, park_reason TEXT, updated_ns INTEGER);";
            create.ExecuteNonQuery();
        }
        (string Id, string File, string Symbol, string State, int Parked, string Reason, long Updated)[] rows =
        {
            ("g1", "src/a.cpp", "alpha", "active", 0, "", 100),
            ("g2", "src/b.cpp", "beta", "active", 0, "", 200),
            ("g3", "src/c.cpp", "gamma", "active", 1, "waiting-on-g1", 300),
            ("g4", "src/d.cpp", "delta", "retired", 0, "", 50)
        };
        foreach (var row in rows)
        {
            using SqliteCommand insert = connection.CreateCommand();
            insert.CommandText =
                "INSERT INTO goals (id, target_file, target_symbol, state, parked, park_reason, updated_ns) " +
                "VALUES ($id, $file, $symbol, $state, $parked, $reason, $updated);";
            insert.Parameters.AddWithValue("$id", row.Id);
            insert.Parameters.AddWithValue("$file", row.File);
            insert.Parameters.AddWithValue("$symbol", row.Symbol);
            insert.Parameters.AddWithValue("$state", row.State);
            insert.Parameters.AddWithValue("$parked", row.Parked);
            insert.Parameters.AddWithValue("$reason", row.Reason);
            insert.Parameters.AddWithValue("$updated", row.Updated);
            insert.ExecuteNonQuery();
        }
    }

    [Fact]
    public void MissingRoot_IsTypedNoData_NeverFabricatedZeros()
    {
        string scratch = NewTempRoot("missing");
        string absent = Path.Combine(scratch, "does-not-exist");

        var reader = new SelfEvolutionCampaignReader("cyber-harness");
        SelfEvolutionCampaignSnapshot snap = reader.Refresh(absent);
        Assert.False(snap.DirectoryPresent);
        Assert.Equal("NODATA", snap.SourceState);
        Assert.False(snap.Ledger.Present);
        Assert.Equal("NODATA:ledger-absent", snap.Ledger.StateToken);
        Assert.False(snap.Goals.Ok);
        Assert.Equal("NODATA:goals-db-absent", snap.Goals.StateToken);
        Assert.False(snap.Sealed.Present);
        Assert.Equal("NODATA:sealed-state-absent", snap.Sealed.StateToken);
        Assert.False(snap.P6.Present);
        Assert.Equal("NODATA:p6-ledger-absent", snap.P6.StateToken);

        var vm = new SelfEvolutionViewModel();
        vm.Refresh(absent);
        Assert.Equal("NODATA", PanelViewModelBase.ChipToken(vm.SourceChip));
        Assert.Equal(2, vm.Campaigns.Count);
        foreach (SelfEvolutionCampaignViewModel campaign in new[] { vm.Harness, vm.Llama })
        {
            Assert.Equal("NODATA", PanelViewModelBase.ChipToken(campaign.SourceChip));
            Assert.StartsWith("NODATA:", campaign.LedgerSummary, StringComparison.Ordinal);
            Assert.StartsWith("NODATA:", campaign.ActionsSummary, StringComparison.Ordinal);
            Assert.StartsWith("NODATA:", campaign.LatestEventSummary, StringComparison.Ordinal);
            Assert.StartsWith("NODATA:", campaign.GoalsSummary, StringComparison.Ordinal);
            Assert.StartsWith("NODATA:", campaign.EscalationSummary, StringComparison.Ordinal);
            Assert.StartsWith("NODATA:", campaign.SealedSummary, StringComparison.Ordinal);
            Assert.StartsWith("NODATA:", campaign.P6Summary, StringComparison.Ordinal);
            Assert.StartsWith("NODATA:", campaign.SupervisorSummary, StringComparison.Ordinal);
            Assert.StartsWith("NODATA:", campaign.RunLogLine, StringComparison.Ordinal);
            Assert.Empty(campaign.RecentEvents);
            Assert.Empty(campaign.Escalations);
            Assert.Empty(campaign.Goals);
        }
    }

    [Fact]
    public void FixtureCampaign_ParsesLedgerEscalationsGoalsSealedP6RunLog_WithExactValues()
    {
        string root = NewTempRoot("full");
        string harness = Path.Combine(root, "harness");
        Directory.CreateDirectory(harness);

        File.WriteAllText(Path.Combine(harness, "meta_ledger.jsonl"),
            "{\"seq\":1,\"design_plan\":{\"goal_id\":\"goal:g1\",\"sha\":\"aaa\",\"path\":\"/tmp/x\"}}\n" +
            "not-json-at-all\n" +
            "{\"seq\":2,\"goal_id\":\"goal:g2\",\"work_id\":\"w:g2\",\"action\":\"Dispatch\",\"reason\":\"first dispatch\",\"receipt_sha\":\"1111\",\"closure\":true}\n" +
            "{\"seq\":3,\"goal_id\":\"goal:g3\",\"work_id\":\"w:g3\",\"action\":\"Replan\",\"reason\":\"second\",\"receipt_sha\":\"\"}\n");

        File.WriteAllText(Path.Combine(harness, "model_escalations.tsv"),
            "# cyber.escalation.v1\n" +
            EscalationRow("e1", "w:pending", "pending", "Qwen3.5-9B", "Llama-Small", "retry budget exhausted", "", 1, 200) + "\n" +
            "malformed\trow\n" +
            EscalationRow("e2", "w:seal", "sealed", "Qwen3.5-9B", "Llama-Large", "sealed by esca", "2222", 2, 300) + "\n");

        CreateGoalsDb(Path.Combine(harness, "goals.db"));

        File.WriteAllText(Path.Combine(harness, "run.log"),
            "noise before\nmeta_survey goal=goal:g1 patches=9\nlater noise without keyword\n");

        File.WriteAllText(Path.Combine(harness, "sealed_commit_state.json"),
            "{\"processed\":{" +
            "\"hns_1\":{\"status\":\"committed\",\"target_path\":\"src/a.cpp\",\"commit_sha\":\"deadbeef\",\"ts\":\"2026-12-29T01:02:03Z\",\"p6_receipt_id\":\"RCP-1\"}," +
            "\"hns_2\":{\"status\":\"NODATA:target-sha-mismatch\",\"ts\":\"2026-12-29T02:00:00Z\"}}}");
        File.WriteAllText(Path.Combine(harness, "sealed_commit_supervisor.log"),
            "{\"ts\":\"2026-12-29T01:02:03Z\",\"status\":\"committed\",\"commit_sha\":\"deadbeef\",\"target_path\":\"src/a.cpp\"}\n");

        File.WriteAllText(Path.Combine(harness, "p6_independent_receipts.jsonl"),
            "{\"id\":\"RCP-1\",\"payload\":\"p1\"}\n" +
            "{\"id\":\"RCP-2\",\"payload\":\"p2\"}\n" +
            "not-json-p6\n");

        var reader = new SelfEvolutionCampaignReader("cyber-harness");
        SelfEvolutionCampaignSnapshot snap = reader.Refresh(harness);
        Assert.True(snap.DirectoryPresent);
        Assert.Equal("LIVE", snap.SourceState);

        SelfEvolutionLedgerSnapshot ledger = snap.Ledger;
        Assert.True(ledger.Present);
        Assert.False(ledger.TailOnly);
        Assert.Equal(3, ledger.TotalEntries);
        Assert.Equal(1, ledger.MalformedLines);
        Assert.Equal(1, ledger.SealedClosureCount);
        Assert.Equal(3, ledger.RecentEvents.Count);
        Assert.Equal("3", ledger.RecentEvents[0].SeqText);
        Assert.Equal("Replan", ledger.RecentEvents[0].ActionText);
        Assert.Equal("2", ledger.RecentEvents[1].SeqText);
        Assert.True(ledger.RecentEvents[1].Closure);
        Assert.Equal("1", ledger.RecentEvents[2].SeqText);
        Assert.Equal("design_plan", ledger.RecentEvents[2].ActionText);
        Assert.Equal("aaa", ledger.RecentEvents[2].ReceiptShaText);
        Assert.Equal("3", ledger.LastSeqText);
        Assert.Equal("Replan", ledger.LastAction);
        Assert.Equal("NODATA:no-receipt", ledger.LastReceiptSha);
        Assert.Equal(3, ledger.ActionCounts.Count);
        Assert.Contains(ledger.ActionCounts, a => a.Name == "Dispatch" && a.Count == 1);
        Assert.Contains(ledger.ActionCounts, a => a.Name == "design_plan" && a.Count == 1);
        Assert.Contains(ledger.ActionCounts, a => a.Name == "Replan" && a.Count == 1);

        SelfEvolutionEscalationSnapshot esc = snap.Escalations;
        Assert.True(esc.Present);
        Assert.Equal(2, esc.TotalEntries);
        Assert.Equal(1, esc.MalformedRows);
        Assert.Equal(1, esc.PendingCount);
        Assert.Equal(1, esc.SealedCount);
        Assert.Equal(0, esc.ClaimedCount);
        Assert.Equal(2, esc.Entries.Count);
        Assert.Equal("w:seal", esc.Entries[0].WorkId);
        Assert.Equal("sealed", esc.Entries[0].Status);
        Assert.Equal("Qwen3.5-9B", esc.Entries[0].CurrentModel);
        Assert.Equal("Llama-Large", esc.Entries[0].RequestedModel);

        Assert.True(snap.Goals.Ok);
        Assert.Equal(2, snap.Goals.ActiveCount);
        Assert.Equal(1, snap.Goals.RetiredCount);
        Assert.Equal(1, snap.Goals.ParkedCount);
        Assert.Equal(4, snap.Goals.TotalCount);
        Assert.Equal(3, snap.Goals.Goals.Count);
        Assert.True(snap.Goals.Goals[0].Parked);
        Assert.Equal("g3", snap.Goals.Goals[0].Id);
        Assert.Equal("src/c.cpp::gamma", snap.Goals.Goals[0].TargetText);
        Assert.Equal("waiting-on-g1", snap.Goals.Goals[0].ParkReasonText);

        Assert.True(snap.RunLog.Present);
        Assert.Equal("meta_survey goal=goal:g1 patches=9", snap.RunLog.SelectedLine);

        Assert.True(snap.Sealed.Present);
        Assert.Equal("sealed-state.json", snap.Sealed.Source);
        Assert.Equal(1, snap.Sealed.CommittedCount);
        Assert.Equal(2, snap.Sealed.ProcessedCount);
        Assert.Equal("src/a.cpp", snap.Sealed.LatestTarget);
        Assert.Equal("deadbeef", snap.Sealed.LatestCommitSha);
        Assert.Equal("2026-12-29T01:02:03Z", snap.Sealed.LatestTimestamp);
        Assert.Equal("RCP-1", snap.Sealed.LatestReceiptId);
        Assert.True(snap.Sealed.SupervisorPresent);
        Assert.Equal(1, snap.Sealed.SupervisorCommittedCount);
        Assert.Contains("deadbeef", snap.Sealed.SupervisorLastLine, StringComparison.Ordinal);

        Assert.True(snap.P6.Present);
        Assert.False(snap.P6.TailOnly);
        Assert.Equal(3, snap.P6.EntryCount);
        Assert.Equal(2, snap.P6.ValidEntries);
        Assert.Equal(1, snap.P6.MalformedLines);
        Assert.Equal("RCP-2", snap.P6.LatestReceiptId);

        var vm = new SelfEvolutionViewModel();
        vm.Refresh(root);
        Assert.Equal(2, vm.Campaigns.Count);
        Assert.Equal("LIVE", PanelViewModelBase.ChipToken(vm.SourceChip));
        Assert.Equal("LIVE", PanelViewModelBase.ChipToken(vm.Harness.SourceChip));
        Assert.Equal("NODATA", PanelViewModelBase.ChipToken(vm.Llama.SourceChip));
        Assert.Contains("entries=3", vm.Harness.LedgerSummary, StringComparison.Ordinal);
        Assert.Contains("malformed=1", vm.Harness.LedgerSummary, StringComparison.Ordinal);
        Assert.Contains("sealed_closures=1", vm.Harness.LedgerSummary, StringComparison.Ordinal);
        Assert.Contains("design_plan:1", vm.Harness.ActionsSummary, StringComparison.Ordinal);
        Assert.Contains("seq=3", vm.Harness.LatestEventSummary, StringComparison.Ordinal);
        Assert.Contains("Replan", vm.Harness.LatestEventSummary, StringComparison.Ordinal);
        Assert.Equal("active=2 retired=1 parked=1 total=4", vm.Harness.GoalsSummary);
        Assert.Contains("pending=1", vm.Harness.EscalationSummary, StringComparison.Ordinal);
        Assert.Contains("sealed=1", vm.Harness.EscalationSummary, StringComparison.Ordinal);
        Assert.Contains("malformed=1", vm.Harness.EscalationSummary, StringComparison.Ordinal);
        Assert.Contains("committed=1", vm.Harness.SealedSummary, StringComparison.Ordinal);
        Assert.Contains("deadbeef", vm.Harness.SealedSummary, StringComparison.Ordinal);
        Assert.Contains("entries=3", vm.Harness.P6Summary, StringComparison.Ordinal);
        Assert.Contains("latest=RCP-2", vm.Harness.P6Summary, StringComparison.Ordinal);
        Assert.Equal("meta_survey goal=goal:g1 patches=9", vm.Harness.RunLogLine);
        Assert.Contains("NODATA:ledger-malformed-lines-skipped:1", vm.Harness.NotesText, StringComparison.Ordinal);
        Assert.Contains("NODATA:escalation-malformed-rows-skipped:1", vm.Harness.NotesText, StringComparison.Ordinal);
        Assert.Equal(3, vm.Harness.RecentEvents.Count);
        Assert.Equal("3", vm.Harness.RecentEvents[0].SeqText);
        Assert.Equal(2, vm.Harness.Escalations.Count);
        Assert.Equal("w:seal", vm.Harness.Escalations[0].WorkId);
        Assert.Equal(3, vm.Harness.Goals.Count);
    }

    [Fact]
    public void MalformedJsonlOnly_IsCountedHonestly_AndNeverThrows()
    {
        string root = NewTempRoot("malformed");
        string harness = Path.Combine(root, "harness");
        Directory.CreateDirectory(harness);
        File.WriteAllText(Path.Combine(harness, "meta_ledger.jsonl"), "{broken\n[]\n");

        var reader = new SelfEvolutionCampaignReader("cyber-harness");
        SelfEvolutionCampaignSnapshot snap = reader.Refresh(harness);
        Assert.True(snap.Ledger.Present);
        Assert.Equal(0, snap.Ledger.TotalEntries);
        Assert.Equal(2, snap.Ledger.MalformedLines);
        Assert.Empty(snap.Ledger.RecentEvents);
        Assert.Contains("NODATA:ledger-malformed-lines-skipped:2", snap.Notes);

        SelfEvolutionLedgerSnapshot pure = SelfEvolutionParser.ParseLedgerText("{bad\n{\"seq\":1,\"action\":\"Ok\"}\n");
        Assert.Equal(1, pure.MalformedLines);
        Assert.Equal(1, pure.TotalEntries);
        Assert.Equal("Ok", pure.LastAction);

        SelfEvolutionEscalationSnapshot esc = SelfEvolutionParser.ParseEscalationsText("# header\nonly\ttwo\n");
        Assert.True(esc.Present);
        Assert.Equal(0, esc.TotalEntries);
        Assert.Equal(1, esc.MalformedRows);
    }

    [Fact]
    public void LedgerCursor_IsIncremental_AndTailsLargeFiles_ThenCatchesAppendAndTruncation()
    {
        string root = NewTempRoot("cursor");
        string ledgerPath = Path.Combine(root, "meta_ledger.jsonl");

        // Small thresholds exercise the >8 MiB tail path without writing 8 MiB.
        var cursor = new SelfEvolutionLedgerCursor(
            maxFullReadBytes: 512,
            tailReadBytes: 256,
            maxIncrementalReadBytes: 256);

        var lines = new System.Collections.Generic.List<string>();
        for (int i = 1; i <= 20; i++)
        {
            lines.Add("{\"seq\":" + i + ",\"action\":\"Tick\",\"goal_id\":\"goal:g\",\"work_id\":\"w:" + i +
                      "\",\"reason\":\"padding-padding-padding-padding\"}");
        }
        File.WriteAllText(ledgerPath, string.Join("\n", lines) + "\n");

        SelfEvolutionLedgerSnapshot first = cursor.Refresh(ledgerPath);
        Assert.True(first.Present);
        Assert.True(first.TailOnly);
        Assert.True(first.TotalEntries > 0);
        Assert.True(first.TotalEntries < 20);
        Assert.Equal("20", first.LastSeqText);
        Assert.Equal("20", first.RecentEvents[0].SeqText);
        long beforeAppend = first.TotalEntries;

        File.AppendAllText(ledgerPath, "{\"seq\":21,\"action\":\"Append\",\"work_id\":\"w:21\",\"reason\":\"new\"}\n");
        SelfEvolutionLedgerSnapshot second = cursor.Refresh(ledgerPath);
        Assert.Equal(beforeAppend + 1, second.TotalEntries);
        Assert.Equal("21", second.LastSeqText);
        Assert.Equal("Append", second.LastAction);
        Assert.True(second.TailOnly);

        // Same length/mtime returns the cached instance without reparsing.
        SelfEvolutionLedgerSnapshot cached = cursor.Refresh(ledgerPath);
        Assert.Same(second, cached);

        // Rotation/truncation resets the accumulator and loses the tail marker for a small file.
        File.WriteAllText(ledgerPath, "{\"seq\":1,\"action\":\"Rotated\"}\n");
        SelfEvolutionLedgerSnapshot rotated = cursor.Refresh(ledgerPath);
        Assert.False(rotated.TailOnly);
        Assert.Equal(1, rotated.TotalEntries);
        Assert.Equal("Rotated", rotated.LastAction);
        Assert.Single(rotated.RecentEvents);

        // Normal (non-tailed) file append on a fresh cursor.
        var smallCursor = new SelfEvolutionLedgerCursor();
        File.WriteAllText(ledgerPath,
            "{\"seq\":1,\"action\":\"First\"}\n{\"seq\":2,\"action\":\"Second\"}\n");
        SelfEvolutionLedgerSnapshot small = smallCursor.Refresh(ledgerPath);
        Assert.Equal(2, small.TotalEntries);
        File.AppendAllText(ledgerPath, "{\"seq\":3,\"action\":\"Third\"}\n");
        SelfEvolutionLedgerSnapshot grown = smallCursor.Refresh(ledgerPath);
        Assert.Equal(3, grown.TotalEntries);
        Assert.Equal("Third", grown.LastAction);
        Assert.Equal(3, grown.RecentEvents.Count);
    }

    [Fact]
    public void PresentDirectoryWithNoSources_IsTypedNoData()
    {
        string root = NewTempRoot("empty");
        string harness = Path.Combine(root, "harness");
        Directory.CreateDirectory(harness);

        var reader = new SelfEvolutionCampaignReader("cyber-harness");
        SelfEvolutionCampaignSnapshot snap = reader.Refresh(harness);
        Assert.True(snap.DirectoryPresent);
        Assert.Equal("NODATA", snap.SourceState);
        Assert.False(snap.Ledger.Present);
        Assert.False(snap.Escalations.Present);
        Assert.False(snap.Goals.Ok);
        Assert.False(snap.RunLog.Present);
        Assert.False(snap.Sealed.Present);
        Assert.False(snap.P6.Present);
        Assert.Contains("NODATA:ledger-absent", snap.Notes);
        Assert.Contains("NODATA:goals-db-absent", snap.Notes);
        Assert.Contains("NODATA:p6-ledger-absent", snap.Notes);

        var vm = new SelfEvolutionViewModel();
        vm.Refresh(root);
        Assert.Equal("NODATA", PanelViewModelBase.ChipToken(vm.SourceChip));
        Assert.Equal("NODATA:ledger-absent", vm.Harness.LedgerSummary);
        Assert.Equal("NODATA:goals-db-absent", vm.Harness.GoalsSummary);
        Assert.Equal("NODATA:escalations-absent", vm.Harness.EscalationSummary);
        Assert.Equal("NODATA:p6-ledger-absent", vm.Harness.P6Summary);
        Assert.Equal("NODATA:run-log-absent", vm.Harness.RunLogLine);
    }

    [Fact]
    public void SealedSupervisorLogFallback_AndCorruptGoalsDb_AreHonest()
    {
        string root = NewTempRoot("fallback");
        string harness = Path.Combine(root, "harness");
        Directory.CreateDirectory(harness);

        File.WriteAllText(Path.Combine(harness, "sealed_commit_supervisor.log"),
            "{\"ts\":\"2026-12-29T03:04:05Z\",\"status\":\"committed\",\"target_path\":\"src/b.cpp\"," +
            "\"commit_sha\":\"cafebabe\",\"p6_receipt_id\":\"RCP-9\"}\n" +
            "{\"ts\":\"2026-12-29T04:00:00Z\",\"status\":\"NODATA:target-missing\"}\n");

        SelfEvolutionSealedSnapshot sealedSnap = SelfEvolutionParser.ReadSealedCommit(
            Path.Combine(harness, "sealed_commit_state.json"),
            Path.Combine(harness, "sealed_commit_supervisor.log"));
        Assert.True(sealedSnap.Present);
        Assert.Contains("supervisor-log", sealedSnap.Source, StringComparison.Ordinal);
        Assert.Equal(1, sealedSnap.CommittedCount);
        Assert.Equal("src/b.cpp", sealedSnap.LatestTarget);
        Assert.Equal("cafebabe", sealedSnap.LatestCommitSha);
        Assert.Equal("2026-12-29T03:04:05Z", sealedSnap.LatestTimestamp);
        Assert.Equal("RCP-9", sealedSnap.LatestReceiptId);

        string corrupt = Path.Combine(harness, "goals.db");
        File.WriteAllText(corrupt, "this is not a sqlite database");
        SelfEvolutionGoalsSnapshot goals = SelfEvolutionParser.ReadGoalsDb(corrupt);
        Assert.False(goals.Ok);
        Assert.Equal("NODATA:goals-db-read-failed", goals.StateToken);
        Assert.Empty(goals.Goals);
    }

    [Fact]
    public void StaleCampaign_IsStale_WhenNewestFileIsOld()
    {
        string root = NewTempRoot("stale");
        string harness = Path.Combine(root, "harness");
        Directory.CreateDirectory(harness);
        string ledger = Path.Combine(harness, "meta_ledger.jsonl");
        File.WriteAllText(ledger, "{\"seq\":1,\"action\":\"Old\"}\n");
        DateTime old = DateTime.UtcNow.AddMinutes(-30);
        File.SetLastWriteTimeUtc(ledger, old);

        var reader = new SelfEvolutionCampaignReader("cyber-harness");
        SelfEvolutionCampaignSnapshot snap = reader.Refresh(harness, old.AddSeconds(301));
        Assert.Equal("STALE", snap.SourceState);
    }
}
