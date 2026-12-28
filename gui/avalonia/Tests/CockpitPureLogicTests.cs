// gui/avalonia/Tests/CockpitPureLogicTests.cs
//
// Plan 10 C# test registration: genuine unit coverage for cockpit and
// model-facing pure logic that previously had no direct test in the xUnit
// project (phase catalog, chat surface, telemetry snapshot/pump backpressure,
// chat/MCP backend resolution, snapshot-panels parser, bulk collection).

using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using CyberMissionControl.Interop;
using CyberMissionControl.Services;
using CyberMissionControl.ViewModels;
using Xunit;

namespace CyberMissionControl.Tests;

[Collection("HeadlessVisionQa")]
public sealed class CockpitPureLogicTests
{
    private static string NewTempDir(string label)
    {
        string dir = Path.Combine("/tmp/opencode", $"plan10_{label}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private sealed class EnvScope : IDisposable
    {
        private readonly string _name;
        private readonly string? _previous;

        public EnvScope(string name, string? value)
        {
            _name = name;
            _previous = Environment.GetEnvironmentVariable(name);
            Environment.SetEnvironmentVariable(name, value);
        }

        public void Dispose() => Environment.SetEnvironmentVariable(_name, _previous);
    }

    private static bool WaitUntil(Func<bool> condition, int timeoutMs = 3000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (DateTime.UtcNow < deadline)
        {
            if (condition())
            {
                return true;
            }
            Thread.Sleep(10);
        }
        return condition();
    }

    // ---------------------------------------------------------- PhaseCatalog

    [Fact]
    public void PhaseCatalog_SevenPhaseShape_AndEventKindNames_AreExact()
    {
        Assert.Equal(7, PhaseCatalog.Seven.Length);
        Assert.Equal(
            new[] { "P0", "P1", "P2", "P3", "P4", "P5", "P6" },
            PhaseCatalog.Seven.Select(p => p.PhaseId).ToArray());
        Assert.All(PhaseCatalog.Seven, p =>
        {
            Assert.False(string.IsNullOrWhiteSpace(p.Name));
            Assert.False(string.IsNullOrWhiteSpace(p.StageKind));
            Assert.False(string.IsNullOrWhiteSpace(p.UpstreamDeps));
            Assert.False(string.IsNullOrWhiteSpace(p.Mapping));
            Assert.Equal("Signed Gate", p.GatePolicy);
        });

        Assert.Empty(PhaseCatalog.Seven[0].EventKinds);              // P0 unmapped
        Assert.Equal(new[] { 5 }, PhaseCatalog.Seven[1].EventKinds); // P1 BLAST_WAVE
        Assert.Empty(PhaseCatalog.Seven[2].EventKinds);              // P2 unmapped
        Assert.Equal(new[] { 4 }, PhaseCatalog.Seven[3].EventKinds); // P3 MODEL_BEAM
        Assert.Equal(new[] { 6, 7 }, PhaseCatalog.Seven[4].EventKinds);
        Assert.Equal(new[] { 3 }, PhaseCatalog.Seven[5].EventKinds);
        Assert.Equal(new[] { 2 }, PhaseCatalog.Seven[6].EventKinds);

        Assert.Equal("PHASE", PhaseCatalog.EventKindName(1));
        Assert.Equal("SEAL", PhaseCatalog.EventKindName(2));
        Assert.Equal("SABOTAGE_BLOCK", PhaseCatalog.EventKindName(3));
        Assert.Equal("MODEL_BEAM", PhaseCatalog.EventKindName(4));
        Assert.Equal("BLAST_WAVE", PhaseCatalog.EventKindName(5));
        Assert.Equal("MUTATION", PhaseCatalog.EventKindName(6));
        Assert.Equal("PLASMA_QUENCH", PhaseCatalog.EventKindName(7));
        Assert.Equal("UNKNOWN(42)", PhaseCatalog.EventKindName(42));
    }

    [Fact]
    public void PhaseCatalog_CopySeven_IsDeepAndMutatingCopyDoesNotLeak()
    {
        PhaseDescriptor[] copy = PhaseCatalog.CopySeven();
        Assert.Equal(PhaseCatalog.Seven.Length, copy.Length);
        Assert.NotSame(PhaseCatalog.Seven[0], copy[0]);
        Assert.NotSame(PhaseCatalog.Seven[1].EventKinds, copy[1].EventKinds);

        copy[1].EventKinds[0] = 99;

        Assert.NotSame(PhaseCatalog.Seven[0], copy[0]);
        Assert.NotSame(PhaseCatalog.Seven[6], copy[6]);
        Assert.Equal("Intake & Scope Lock", PhaseCatalog.Seven[0].Name);
        Assert.Equal(new[] { 5 }, PhaseCatalog.Seven[1].EventKinds);
        Assert.Equal(new[] { 2 }, PhaseCatalog.Seven[6].EventKinds);
    }

    // ------------------------------------------------------- ChatSurface

    [Fact]
    public void ChatMessage_Header_FormatsRoleTimestampAndTypedReceipt()
    {
        var message = new ChatMessage
        {
            Role = "OPERATOR",
            Timestamp = "12:34:56"
        };
        Assert.Equal(Nodata.NoReceipt, message.ReceiptId);
        Assert.Equal("OPERATOR  12:34:56  NODATA:no-receipt", message.Header);
        Assert.False(message.IsOperator);
    }

    [Fact]
    public void ChatSurface_DeterministicSlashIntent_ResolvesLocally()
    {
        string root = NewTempDir("chat_slash");
        var received = new List<string>();
        var vm = new ChatSurfaceViewModel(root, query =>
        {
            received.Add(query);
            return "RESOLVED:" + query;
        });

        Assert.Single(vm.Messages);
        Assert.Equal("SYSTEM", vm.Messages[0].Role);
        Assert.Equal(Nodata.NoReceipt, vm.Messages[0].ReceiptId);
        Assert.Contains(vm.BackendStatus, vm.Messages[0].Text, StringComparison.Ordinal);

        vm.Input = "  /status  ";
        vm.SendCommand.Execute(null);

        Assert.Equal(new[] { "/status" }, received);
        Assert.Equal(3, vm.Messages.Count);
        Assert.Equal(string.Empty, vm.Input);

        ChatMessage operatorMessage = vm.Messages[1];
        Assert.Equal("OPERATOR", operatorMessage.Role);
        Assert.Equal(">", operatorMessage.Glyph);
        Assert.True(operatorMessage.IsOperator);
        Assert.Equal("/status", operatorMessage.Text);
        Assert.Equal(Nodata.NoReceipt, operatorMessage.ReceiptId);

        ChatMessage controllerMessage = vm.Messages[2];
        Assert.Equal("CONTROLLER", controllerMessage.Role);
        Assert.Equal("<", controllerMessage.Glyph);
        Assert.False(controllerMessage.IsOperator);
        Assert.Equal("RESOLVED:/status", controllerMessage.Text);
        Assert.Equal(Nodata.NoReceipt, controllerMessage.ReceiptId);

        Assert.Contains("deterministic intent resolved", vm.StreamingStatus, StringComparison.Ordinal);
        Assert.Contains("0 LLM tokens", vm.StreamingStatus, StringComparison.Ordinal);
        Assert.False(vm.IsBusy);
        Assert.Equal("TRANSMIT", vm.SendLabel);
    }

    [Fact]
    public void ChatSurface_EmptyInput_IsIgnored()
    {
        string root = NewTempDir("chat_empty");
        int calls = 0;
        var vm = new ChatSurfaceViewModel(root, _ =>
        {
            calls++;
            return "unexpected";
        });

        vm.Input = "   ";
        vm.SendCommand.Execute(null);

        Assert.Equal(0, calls);
        Assert.Single(vm.Messages);
        Assert.Equal("   ", vm.Input);
    }

    [Fact]
    public void ChatSurface_FreeText_AbsentBackendReturnsTypedNoData()
    {
        string root = NewTempDir("chat_nodata");
        string emptyPath = NewTempDir("chat_empty_path");
        string missingExe = Path.Combine(root, "does-not-exist");
        using var cliEnv = new EnvScope("CYBER_CLI_PATH", missingExe);
        using var pathEnv = new EnvScope("PATH", emptyPath);

        bool deterministicCalled = false;
        var vm = new ChatSurfaceViewModel(root, _ =>
        {
            deterministicCalled = true;
            return "unexpected";
        });

        Assert.StartsWith(ChatBackendService.BackendNotConnected, vm.BackendStatus, StringComparison.Ordinal);
        vm.Input = "hello";
        vm.SendCommand.Execute(null);

        Assert.True(WaitUntil(() => vm.Messages.Count >= 3 && !vm.IsBusy));
        Assert.False(deterministicCalled);
        Assert.Equal(3, vm.Messages.Count);
        Assert.True(vm.Messages[1].IsOperator);
        Assert.Equal("hello", vm.Messages[1].Text);
        Assert.StartsWith(ChatBackendService.BackendNotConnected, vm.Messages[2].Text, StringComparison.Ordinal);
        Assert.Contains("cyber CLI not found", vm.Messages[2].Text, StringComparison.Ordinal);
        Assert.Contains("typed absence", vm.StreamingStatus, StringComparison.Ordinal);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public void ChatSurface_MessageHistory_IsCappedAtMaxMessages()
    {
        string root = NewTempDir("chat_cap");
        var vm = new ChatSurfaceViewModel(root, query => "R:" + query);

        for (int i = 0; i < 250; i++)
        {
            vm.Input = "/q" + i;
            vm.SendCommand.Execute(null);
        }

        Assert.Equal(ChatSurfaceViewModel.MaxMessages, vm.Messages.Count);
        Assert.Equal("R:/q249", vm.Messages[^1].Text);
        Assert.Equal("/q249", vm.Messages[^2].Text);
        Assert.True(vm.Messages[^2].IsOperator);
        Assert.DoesNotContain(vm.Messages, m => m.Role == "SYSTEM");
        Assert.DoesNotContain(vm.Messages, m => string.IsNullOrEmpty(m.Text));
    }

    // ---------------------------------------------- Telemetry snapshot / pump

    [Fact]
    public void TelemetryPollSnapshot_PendingAndBackpressure_AreDerivedHonestly()
    {
        var idle = new TelemetryPollSnapshot { Head = 10, Cursor = 4 };
        Assert.Equal(6ul, idle.Pending);
        Assert.False(idle.Backpressured);
        Assert.False(idle.RingPresent);

        var lagging = new TelemetryPollSnapshot
        {
            RingPresent = true,
            Head = 100,
            Cursor = 10,
            Count = TelemetryRefreshService.MaxFramesPerPoll,
            FrameBudget = TelemetryRefreshService.MaxFramesPerPoll
        };
        Assert.Equal(90ul, lagging.Pending);
        Assert.True(lagging.Backpressured);

        var partial = new TelemetryPollSnapshot
        {
            RingPresent = true,
            Head = 100,
            Cursor = 10,
            Count = TelemetryRefreshService.MaxFramesPerPoll - 1,
            FrameBudget = TelemetryRefreshService.MaxFramesPerPoll
        };
        Assert.False(partial.Backpressured);

        var caughtUp = new TelemetryPollSnapshot
        {
            RingPresent = true,
            Head = 10,
            Cursor = 10,
            Count = TelemetryRefreshService.MaxFramesPerPoll,
            FrameBudget = TelemetryRefreshService.MaxFramesPerPoll
        };
        Assert.Equal(0ul, caughtUp.Pending);
        Assert.False(caughtUp.Backpressured);

        TelemetryPollSnapshot absent = TelemetryPollSnapshot.Absent("/tmp/no-ring.shm", "file-missing");
        Assert.False(absent.RingPresent);
        Assert.Equal("/tmp/no-ring.shm", absent.RingPath);
        Assert.Equal("file-missing", absent.Error);
        Assert.Equal(0ul, absent.Pending);
        Assert.False(absent.Backpressured);
    }

    [Fact]
    public void TelemetryPump_Consume_RendersOnlyWhenRequested_AndReportsRingFull()
    {
        string ringPath = Path.Combine(NewTempDir("pump"), "missing.shm");
        var rendered = new List<TelemetryPollSnapshot>();
        using var pump = new TelemetryPump(ringPath, snapshot => rendered.Add(snapshot));
        Assert.Equal(ringPath, pump.RingPath);
        Assert.Null(pump.Last);
        Assert.False(pump.RingFull);

        var full = new TelemetryPollSnapshot
        {
            RingPresent = true,
            Head = (ulong)SpscRingReader.SlotCount + 40,
            Cursor = 0
        };
        pump.Consume(full, render: false);
        Assert.Same(full, pump.Last);
        Assert.Empty(rendered);
        Assert.True(pump.RingFull);

        var drained = new TelemetryPollSnapshot
        {
            RingPresent = true,
            Head = 10,
            Cursor = 10
        };
        pump.Consume(drained, render: true);
        Assert.Same(drained, pump.Last);
        Assert.Single(rendered);
        Assert.Same(drained, rendered[0]);
        Assert.False(pump.RingFull);
    }

    // ------------------------------------------------------- Batch collection

    [Fact]
    public void BatchObservableCollection_ReplaceAll_RaisesSingleReset()
    {
        var collection = new BatchObservableCollection<string>();
        var actions = new List<NotifyCollectionChangedAction>();
        var properties = new List<string?>();
        collection.CollectionChanged += (_, e) => actions.Add(e.Action);
        ((System.ComponentModel.INotifyPropertyChanged)collection).PropertyChanged +=
            (_, e) => properties.Add(e.PropertyName);

        collection.ReplaceAll(new[] { "a", "b", "c" });
        Assert.Equal(new[] { "a", "b", "c" }, collection.ToArray());
        Assert.Equal(new[] { NotifyCollectionChangedAction.Reset }, actions);
        Assert.Contains("Count", properties);
        Assert.Contains("Item[]", properties);

        actions.Clear();
        properties.Clear();
        collection.ReplaceAll(new[] { "d" });
        Assert.Equal(new[] { "d" }, collection.ToArray());
        Assert.Equal(new[] { NotifyCollectionChangedAction.Reset }, actions);
        Assert.Contains("Count", properties);
        Assert.Contains("Item[]", properties);

        actions.Clear();
        collection.ReplaceAll(Array.Empty<string>());
        Assert.Empty(collection);
        Assert.Equal(new[] { NotifyCollectionChangedAction.Reset }, actions);
    }

    // -------------------------------------------------- Snapshot panels parser

    [Fact]
    public void CockpitPanelsSnapshot_MissingOversizedMalformed_AreTypedNoData()
    {
        string dir = NewTempDir("panels");
        string missing = Path.Combine(dir, "missing.json");
        string oversized = Path.Combine(dir, "big.json");
        string malformed = Path.Combine(dir, "bad.json");
        File.WriteAllText(oversized, "0123456789");
        File.WriteAllText(malformed, "{\"seal\":");

        CockpitPanelsSnapshot absent = CockpitPanelsSnapshot.ReadFile(missing, 1024);
        Assert.Equal(CockpitPanelsSnapshot.NodataAbsent, absent.State);
        Assert.Equal(missing, absent.SourcePath);
        Assert.Empty(absent.Seal);

        CockpitPanelsSnapshot tooLarge = CockpitPanelsSnapshot.ReadFile(oversized, 5);
        Assert.Equal(CockpitPanelsSnapshot.NodataTooLarge, tooLarge.State);

        CockpitPanelsSnapshot bad = CockpitPanelsSnapshot.ReadFile(malformed, 1024);
        Assert.Equal(CockpitPanelsSnapshot.NodataParseError, bad.State);

        Assert.Equal(CockpitPanelsSnapshot.NodataAbsent,
            CockpitPanelsSnapshot.Parse("   ", "synthetic").State);
        Assert.Equal(CockpitPanelsSnapshot.NodataParseError,
            CockpitPanelsSnapshot.Parse("[1,2,3]", "synthetic").State);
    }

    [Fact]
    public void CockpitPanelsSnapshot_Parse_PopulatesKnownFields_AndTypesMissingOnes()
    {
        string json = """
        {
          "nodata": ["provider-warning"],
          "seal": {"status": "SEALED", "hash": "abc", "nested": {"k": 1}},
          "discovery": {"nodes": 12, "detail": "present"},
          "prerequisites": {"ready": true},
          "providers": {
            "name": "lmstudio",
            "providers": [
              {"name": "p1", "kind": "local", "state": "idle", "priority": 2},
              {"name": "p2"}
            ],
            "failover": ["p1", "p2"]
          },
          "goals": {"g1": 3, "g2": "ignored"},
          "synthesis": [
            {"task_class": "t", "provider": "pr", "model": "m", "tokens_in": 10, "tokens_out": 20}
          ],
          "tunables": [{"name": "n", "value": "v", "source": "s"}]
        }
        """;

        CockpitPanelsSnapshot snap = CockpitPanelsSnapshot.Parse(json, "fixture.json");
        Assert.Equal("LIVE", snap.State);
        Assert.Equal(new[] { "provider-warning" }, snap.Nodata.ToArray());
        Assert.Equal("SEALED", snap.Seal["status"]);
        Assert.Equal("1", snap.Seal["nested:k"]);
        Assert.Equal("12", snap.Discovery["nodes"]);
        Assert.Equal("present", snap.Discovery["detail"]);
        Assert.Equal("true", snap.Prerequisites["ready"]);

        Assert.Equal("lmstudio", snap.Providers["name"]);
        Assert.Equal(new[] { "p1", "p2" }, snap.ProviderFailover.ToArray());
        Assert.Equal(2, snap.ProviderRows.Count);
        Assert.Equal("p1", snap.ProviderRows[0].Name);
        Assert.Equal("idle", snap.ProviderRows[0].State);
        Assert.Equal("2", snap.ProviderRows[0].PriorityText);
        Assert.Equal(CockpitPanelsSnapshot.NodataField, snap.ProviderRows[1].Kind);
        Assert.Equal(CockpitPanelsSnapshot.NodataField, snap.ProviderRows[1].State);
        Assert.Equal(CockpitPanelsSnapshot.NodataField, snap.ProviderRows[1].PriorityText);

        SnapshotCounterRow goal = Assert.Single(snap.Goals);
        Assert.Equal("g1", goal.Name);
        Assert.Equal("3", goal.ValueText);

        SynthesisAttemptRow synth = Assert.Single(snap.Synthesis);
        Assert.Equal("t", synth.TaskClass);
        Assert.Equal("pr", synth.Provider);
        Assert.Equal("m", synth.Model);
        Assert.Equal("10/20", synth.TokensText);
        Assert.Equal(CockpitPanelsSnapshot.NodataField, synth.FinishReason);
        Assert.Equal(CockpitPanelsSnapshot.NodataField, synth.Outcome);

        TunableRow tunable = Assert.Single(snap.Tunables);
        Assert.Equal("n", tunable.Name);
        Assert.Equal("v", tunable.Value);
        Assert.Equal("s", tunable.Source);

        Assert.Equal("present", CockpitPanelsSnapshot.ValueOrNoData(snap.Discovery, "detail"));
        Assert.Equal("NODATA:missing-absent", CockpitPanelsSnapshot.ValueOrNoData(snap.Discovery, "missing"));
    }

    // ------------------------------------------- Chat / MCP backend resolution

    [Fact]
    public async Task ChatBackendService_ResolvesExplicitThenRepoBuild_ElseTypedNoData()
    {
        string root = NewTempDir("chat_service");
        string emptyPath = NewTempDir("chat_service_path");
        string explicitExe = Path.Combine(root, "explicit-cyber");
        string builtExe = Path.Combine(root, "build", "cyber");
        Directory.CreateDirectory(Path.GetDirectoryName(builtExe)!);
        File.WriteAllText(builtExe, "fixture");
        File.WriteAllText(explicitExe, "fixture");

        using var cliEnv = new EnvScope("CYBER_CLI_PATH", Path.Combine(root, "missing"));
        using var pathEnv = new EnvScope("PATH", emptyPath);

        var service = new ChatBackendService(root);
        Assert.Equal(builtExe, ChatBackendService.ResolveExecutable(root));
        Assert.StartsWith("LINKED: " + builtExe, service.DescribeAvailability(), StringComparison.Ordinal);
        Assert.EndsWith(" chat", service.DescribeAvailability(), StringComparison.Ordinal);

        Environment.SetEnvironmentVariable("CYBER_CLI_PATH", explicitExe);
        Assert.Equal(explicitExe, ChatBackendService.ResolveExecutable(root));
        Assert.StartsWith("LINKED: " + explicitExe, service.DescribeAvailability(), StringComparison.Ordinal);

        Environment.SetEnvironmentVariable("CYBER_CLI_PATH", Path.Combine(root, "missing"));
        File.Delete(builtExe);
        Assert.Null(ChatBackendService.ResolveExecutable(root));
        Assert.StartsWith(ChatBackendService.BackendNotConnected, service.DescribeAvailability(), StringComparison.Ordinal);

        string reply = await service.SendAsync("hello", CancellationToken.None);
        Assert.StartsWith(ChatBackendService.BackendNotConnected, reply, StringComparison.Ordinal);
        Assert.Contains("cyber CLI not found", reply, StringComparison.Ordinal);
    }

    [Fact]
    public void McpStatusProbe_ResolvesExplicitThenRepoBuild_ElseNull()
    {
        string root = NewTempDir("mcp_probe");
        string explicitExe = Path.Combine(root, "explicit-cyber-mcp");
        string builtExe = Path.Combine(root, "build", "cyber-mcp");
        Directory.CreateDirectory(Path.GetDirectoryName(builtExe)!);
        File.WriteAllText(builtExe, "fixture");
        File.WriteAllText(explicitExe, "fixture");

        using var mcpEnv = new EnvScope("CYBER_MCP_PATH", Path.Combine(root, "missing"));
        Assert.Equal(builtExe, McpStatusProbe.ResolveExecutable(root));

        Environment.SetEnvironmentVariable("CYBER_MCP_PATH", explicitExe);
        Assert.Equal(explicitExe, McpStatusProbe.ResolveExecutable(root));

        Environment.SetEnvironmentVariable("CYBER_MCP_PATH", Path.Combine(root, "missing"));
        File.Delete(builtExe);
        Assert.Null(McpStatusProbe.ResolveExecutable(root));
    }

    [Fact]
    public async Task McpStatusProbe_QueryAsync_ParsesHarnessStatusOrTypedNoData()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string dir = NewTempDir("mcp_query");
        string success = Path.Combine(dir, "mcp-success.sh");
        string silent = Path.Combine(dir, "mcp-silent.sh");
        File.WriteAllText(success,
            "#!/bin/sh\n" +
            "IFS= read -r first\n" +
            "IFS= read -r second\n" +
            "echo 'rss_mib=42 rss_peak_mib=64'\n");
        File.WriteAllText(silent,
            "#!/bin/sh\n" +
            "IFS= read -r first\n" +
            "IFS= read -r second\n" +
            "exit 0\n");
        File.SetUnixFileMode(success,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        File.SetUnixFileMode(silent,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        string ok = await McpStatusProbe.QueryAsync(
            success, dir, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal("OK rss_mib=42 rss_peak_mib=64", ok);

        string nodata = await McpStatusProbe.QueryAsync(
            silent, dir, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal("NODATA:cyber-mcp-no-harness_status", nodata);

        string missing = await McpStatusProbe.QueryAsync(
            Path.Combine(dir, "missing.sh"), dir, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.StartsWith("NODATA:cyber-mcp-", missing, StringComparison.Ordinal);
    }
}
