using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading;
using CyberMissionControl.Interop;
using CyberMissionControl.Services;
using CyberMissionControl.ViewModels;

namespace CyberMissionControl.VisionQa;

/// <summary>
/// Deterministic, display-free self-test of the live-telemetry panel and its binding
/// chain. It fails if the panel would be blank (no status line / ring counters / phase
/// rows) after a synthetic snapshot, and it fails if the observable properties the XAML
/// binds to do not raise PropertyChanged. Explicit NODATA is treated as honest output,
/// never as a failure.
/// </summary>
public static class RenderSelfTest
{
    private static readonly List<(string Name, bool Passed)> Results = new();

    public static int Run()
    {
        Results.Clear();
        bool themePassed = CheckTheme();
        bool panelPassed = CheckTelemetryPanel();
        bool bindingPassed = CheckBindingChain();
        bool nodataPassed = CheckNoDataIsHonest();
        bool boundedPassed = CheckBoundedHistory();
        bool quietPassed = CheckIdleTicksAreQuiet();
        bool capPassed = CheckPerTickCapAndPending();
        bool hiddenDrainPassed = CheckHiddenDrainAdvancesTailWithoutUi();
        bool dagPassed = CheckLiveDagFromFrames();
        bool capabilityPassed = CheckCapabilityDashboardFromFixture();
        bool magPassed = CheckMagExplorerFromFixture();
        bool receiptPassed = CheckReceiptReplayChain();
        bool chatPassed = CheckChatControllerCompose();
        bool cockpitChatPassed = CheckCockpitChatSurface();
        bool snapshotPanelsPassed = CheckSnapshotPanels();
        bool negativePassed = CheckNegativeControls();

        int failed = Results.Count(r => !r.Passed);
        Console.WriteLine();
        Console.WriteLine("=== RENDER SELF-TEST ===");
        foreach ((string name, bool passed) in Results)
        {
            Console.WriteLine($"  [{(passed ? "PASS" : "FAIL")}] {name}");
        }
        bool all = failed == 0 && themePassed && panelPassed && bindingPassed && nodataPassed
                   && boundedPassed && capPassed && hiddenDrainPassed && dagPassed
                   && capabilityPassed && magPassed && receiptPassed && chatPassed
                   && cockpitChatPassed && snapshotPanelsPassed && negativePassed;
        Console.WriteLine($"RESULT: {(all ? "PASS" : "FAIL")} checks={Results.Count} failed={failed}");
        return failed == 0 ? 0 : 1;
    }

    private static void Check(string name, bool condition)
    {
        Results.Add((name, condition));
    }

    private static bool CheckTheme()
    {
        // Exercise the same entry point the desktop app uses, on a fresh Application,
        // so removing the ConfigureStyles() call or the theme itself fails this test.
        var app = new App();
        bool emptyBefore = app.Styles.Count == 0;
        app.OnFrameworkInitializationCompleted();
        bool present = app.Styles.OfType<Avalonia.Themes.Fluent.FluentTheme>().Any();
        int countAfterFirst = app.Styles.Count;
        app.OnFrameworkInitializationCompleted();
        bool idempotent = app.Styles.OfType<Avalonia.Themes.Fluent.FluentTheme>().Count() == 1
                          && app.Styles.Count == countAfterFirst;
        Check("theme: app lifecycle installs Fluent exactly once", emptyBefore && present && idempotent);
        return emptyBefore && present && idempotent;
    }

    private static MissionControlViewModel NewViewModel()
    {
        var vm = new MissionControlViewModel();
        vm.ProbeNativeAbi();
        return vm;
    }

    private static TelemetryPollSnapshot SyntheticSnapshot(int frameCount = 5)
    {
        uint[] kinds = { 1u, 5u, 4u, 6u, 2u };
        var frames = new CyberTelemetryFrame[frameCount];
        for (int i = 0; i < frameCount; i++)
        {
            frames[i] = new CyberTelemetryFrame
            {
                LamportSeq = (ulong)(1000 + i),
                TsNs = 0,
                EventKind = kinds[i % kinds.Length],
                SourceCid = (uint)i,
                TargetCid = (uint)(i + 10),
                Flags = i == 3 ? 1u : 0u,
                MetricQ16 = i * 65536L
            };
        }
        return new TelemetryPollSnapshot
        {
            RingPresent = true,
            RingPath = "/tmp/opencode/selftest_ring.shm",
            RingMode = "synthetic",
            Head = (ulong)frameCount,
            Tail = 0,
            Cursor = 0,
            Count = frameCount,
            Frames = frames
        };
    }

    private static bool CheckTelemetryPanel()
    {
        MissionControlViewModel vm = NewViewModel();
        vm.ApplyTelemetrySnapshot(SyntheticSnapshot());
        string text = vm.LiveTelemetry.PanelText;

        bool statusLine = vm.LiveTelemetry.StatusLine.Contains("DAEMON:", StringComparison.Ordinal)
                          && vm.LiveTelemetry.StatusLine.Contains("frames=5", StringComparison.Ordinal)
                          && vm.LiveTelemetry.StatusLine.Contains("lastL=1004", StringComparison.Ordinal)
                          && vm.LiveTelemetry.StatusLine.Contains("NODATA=", StringComparison.Ordinal);
        bool counters = text.Contains("RING:", StringComparison.Ordinal)
                        && text.Contains("head=5", StringComparison.Ordinal)
                        && text.Contains("pending=5", StringComparison.Ordinal);
        bool frames = text.Contains("FRAMES CONSUMED: 5", StringComparison.Ordinal)
                      && text.Contains("LATEST LAMPORT: 1004", StringComparison.Ordinal);
        bool phaseRow = text.Contains("P1 ", StringComparison.Ordinal)
                        && text.Contains("ACTIVE (1 frame)", StringComparison.Ordinal)
                        && text.Contains("P3 ", StringComparison.Ordinal)
                        && text.Contains("P4 ", StringComparison.Ordinal)
                        && text.Contains("P6 ", StringComparison.Ordinal);
        bool reachable = text.Contains("DAEMON: REACHABLE", StringComparison.Ordinal);
        bool notBlank = text.Contains("=== CYBER MISSION CONTROL :: LIVE TELEMETRY ===", StringComparison.Ordinal)
                        && text.Length > 400;

        Check("panel: status line populated before/after poll", statusLine);
        Check("panel: ring counters rendered", counters);
        Check("panel: frame + Lamport counters rendered", frames);
        Check("panel: at least one phase row is ACTIVE", phaseRow);
        Check("panel: daemon REACHABLE when ring frames observed", reachable);
        Check("panel: not blank (header + body)", notBlank);

        Console.WriteLine();
        Console.WriteLine(text);
        return statusLine && counters && frames && phaseRow && reachable && notBlank;
    }

    private static bool CheckBindingChain()
    {
        MissionControlViewModel vm = NewViewModel();
        var raised = new HashSet<string>(StringComparer.Ordinal);
        vm.PropertyChanged += (_, e) => raised.Add("vm:" + e.PropertyName);
        vm.LiveTelemetry.PropertyChanged += (_, e) => raised.Add("lt:" + e.PropertyName);

        vm.ApplyTelemetrySnapshot(SyntheticSnapshot());

        string[] required =
        {
            "vm:DaemonMode",
            "lt:DaemonStatus",
            "lt:StatusLine",
            "lt:SourceLine",
            "lt:RingCounters",
            "lt:TotalsSummary",
            "lt:LatestFrameSummary",
            "lt:PanelText"
        };
        var missing = required.Where(r => !raised.Contains(r)).ToArray();
        Check("binding: every XAML-bound property raised PropertyChanged", missing.Length == 0);
        if (missing.Length != 0)
        {
            Console.WriteLine("  missing PropertyChanged: " + string.Join(", ", missing));
        }
        Check("binding: RecentFrames is observable", vm.LiveTelemetry.RecentFrames is ObservableCollection<TelemetryFrameRow>);
        Check("binding: Phases rows are observable", vm.LiveTelemetry.Phases.Length == 7
                                                     && vm.LiveTelemetry.Phases.All(p => p is ObservableObject));
        return missing.Length == 0;
    }

    private static bool CheckNoDataIsHonest()
    {
        MissionControlViewModel vm = NewViewModel();
        vm.ApplyTelemetrySnapshot(TelemetryPollSnapshot.Absent("/tmp/opencode/does-not-exist.shm", "ring-absent"));
        bool typedAbsence = vm.LiveTelemetry.DaemonStatus.StartsWith("NODATA:", StringComparison.Ordinal)
                            && vm.LiveTelemetry.PanelText.Contains("NODATA / LIMITATIONS:", StringComparison.Ordinal)
                            && vm.LiveTelemetry.NoDataReasons.Count > 0;
        // NODATA is honest output, not a failure: this check passes when it is typed and visible.
        Check("nodata: absent ring is explicit NODATA (not a blank panel)", typedAbsence);
        return typedAbsence;
    }

    private static bool CheckBoundedHistory()
    {
        MissionControlViewModel vm = NewViewModel();
        vm.ApplyTelemetrySnapshot(SyntheticSnapshot(250));
        bool capped = vm.LiveTelemetry.RecentFrames.Count == LiveTelemetryViewModel.MaxRecentFrames;
        bool displayCapped = vm.LiveTelemetry.RecentFramesDisplay.Count <= LiveTelemetryViewModel.MaxDisplayFrames;
        Check($"memory: recent-frame history capped at {LiveTelemetryViewModel.MaxRecentFrames} (display {LiveTelemetryViewModel.MaxDisplayFrames})", capped && displayCapped);
        return capped && displayCapped;
    }

    /// <summary>
    /// Diffing guard: once the panel state is settled, re-applying the same idle poll must
    /// raise no PropertyChanged and no collection change. This is the regression check for
    /// "rebuild the whole panel every tick".
    /// </summary>
    private static bool CheckIdleTicksAreQuiet()
    {
        MissionControlViewModel vm = NewViewModel();
        vm.ApplyTelemetrySnapshot(SyntheticSnapshot());
        var idle = new TelemetryPollSnapshot
        {
            RingPresent = true,
            RingPath = "/tmp/opencode/selftest_ring.shm",
            RingMode = "synthetic",
            Head = 5,
            Tail = 5,
            Cursor = 5,
            Count = 0,
            Frames = Array.Empty<CyberTelemetryFrame>()
        };
        vm.ApplyTelemetrySnapshot(idle);

        int propertyEvents = 0;
        int collectionEvents = 0;
        vm.LiveTelemetry.PropertyChanged += (_, _) => propertyEvents++;
        vm.LiveTelemetry.NoDataReasons.CollectionChanged += (_, _) => collectionEvents++;
        vm.ApplyTelemetrySnapshot(idle);

        bool quiet = propertyEvents == 0 && collectionEvents == 0;
        Check("perf: unchanged poll raises zero PropertyChanged / collection events", quiet);
        if (!quiet)
        {
            Console.WriteLine($"  idle re-apply raised propertyEvents={propertyEvents} collectionEvents={collectionEvents}");
        }
        return quiet;
    }

    /// <summary>
    /// A full ring burst (head=200) must be drained at most MaxFramesPerPoll per poll, with
    /// the consumer tail advanced only for the copied frames, and the remainder must be
    /// reported honestly as pending/backpressure - never silently dropped.
    /// </summary>
    private static bool CheckPerTickCapAndPending()
    {
        const string path = "/tmp/opencode/selftest-cap-ring.shm";
        Directory.CreateDirectory("/tmp/opencode");
        byte[] bytes = new byte[SpscRingReader.RingBytes];
        _ = BitConverter.TryWriteBytes(bytes.AsSpan(0, 8), 200UL);  // head
        _ = BitConverter.TryWriteBytes(bytes.AsSpan(64, 8), 0UL);   // tail
        File.WriteAllBytes(path, bytes);

        bool capped;
        ulong pendingAfter;
        ulong tailAfter;
        if (!SpscRingReader.TryOpen(path, out SpscRingReader? reader, out _) || reader == null)
        {
            File.Delete(path);
            Check("cap: ring burst drained within MaxFramesPerPoll", false);
            return false;
        }
        try
        {
            Span<CyberTelemetryFrame> buffer = stackalloc CyberTelemetryFrame[TelemetryRefreshService.MaxFramesPerPoll];
            int drained = reader.Drain(buffer);
            pendingAfter = reader.Pending;
            tailAfter = reader.SharedTail;
            capped = drained == TelemetryRefreshService.MaxFramesPerPoll
                     && reader.Cursor == TelemetryRefreshService.MaxFramesPerPoll
                     && pendingAfter == 200 - (ulong)TelemetryRefreshService.MaxFramesPerPoll
                     && tailAfter == TelemetryRefreshService.MaxFramesPerPoll;
        }
        finally
        {
            reader.Dispose();
            File.Delete(path);
        }

        var vm = NewViewModel();
        vm.ApplyTelemetrySnapshot(new TelemetryPollSnapshot
        {
            RingPresent = true,
            RingPath = path,
            RingMode = "synthetic-capped",
            Head = 200,
            Tail = TelemetryRefreshService.MaxFramesPerPoll,
            Cursor = TelemetryRefreshService.MaxFramesPerPoll,
            Count = TelemetryRefreshService.MaxFramesPerPoll,
            Frames = new CyberTelemetryFrame[TelemetryRefreshService.MaxFramesPerPoll],
            FrameBudget = TelemetryRefreshService.MaxFramesPerPoll
        });
        bool reported = vm.LiveTelemetry.DaemonStatus.Contains("BACKPRESSURE", StringComparison.Ordinal)
                        && vm.LiveTelemetry.DaemonStatus.Contains("pending=136", StringComparison.Ordinal)
                        && vm.LiveTelemetry.RingCounters.Contains("pending=136", StringComparison.Ordinal);

        Check($"cap: full ring burst drained at most {TelemetryRefreshService.MaxFramesPerPoll}/poll, tail advanced only for copied frames", capped);
        Check("cap: remaining frames reported as pending/backpressure", reported);
        return capped && reported;
    }

    /// <summary>
    /// Regression for the telemetry-drop defect: with a synthetic FULL ring and the window
    /// not visible (render=false), the pump must still advance the consumer tail and raise
    /// zero UI events. The render path is then exercised once to prove the gate is real.
    /// </summary>
    private static bool CheckHiddenDrainAdvancesTailWithoutUi()
    {
        const string path = "/tmp/opencode/selftest-hidden-drain-ring.shm";
        Directory.CreateDirectory("/tmp/opencode");
        byte[] bytes = new byte[SpscRingReader.RingBytes];
        _ = BitConverter.TryWriteBytes(bytes.AsSpan(0, 8), (ulong)SpscRingReader.SlotCount); // head = capacity
        _ = BitConverter.TryWriteBytes(bytes.AsSpan(64, 8), 0UL);                            // tail
        File.WriteAllBytes(path, bytes);

        var vm = NewViewModel();
        int propertyEvents = 0;
        int collectionEvents = 0;
        vm.LiveTelemetry.PropertyChanged += (_, _) => propertyEvents++;
        vm.LiveTelemetry.NoDataReasons.CollectionChanged += (_, _) => collectionEvents++;

        bool tailAdvanced;
        bool drainedToEmpty;
        bool zeroUiWhileHidden;
        bool renderStillRaises;
        using var pump = new TelemetryPump(path, vm.ApplyTelemetrySnapshot);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            TelemetryPollSnapshot first = pump.PollAsync(cts.Token).GetAwaiter().GetResult();
            pump.Consume(first, render: false);
            tailAdvanced = first.Tail == TelemetryRefreshService.MaxFramesPerPoll
                           && first.Cursor == TelemetryRefreshService.MaxFramesPerPoll
                           && first.Pending == (ulong)(SpscRingReader.SlotCount - TelemetryRefreshService.MaxFramesPerPoll);

            // Keep draining exactly as the full-ring catch-up path does, still not visible.
            int guard = 0;
            TelemetryPollSnapshot last = first;
            while (last.Pending > 0 && guard++ < SpscRingReader.SlotCount)
            {
                last = pump.PollAsync(cts.Token).GetAwaiter().GetResult();
                pump.Consume(last, render: false);
            }
            drainedToEmpty = last.Tail == (ulong)SpscRingReader.SlotCount
                             && last.Pending == 0
                             && !pump.RingFull;
            zeroUiWhileHidden = propertyEvents == 0 && collectionEvents == 0;

            // Render gate: the same path, now visible, must reach the view model.
            TelemetryPollSnapshot rendered = pump.PollAsync(cts.Token).GetAwaiter().GetResult();
            pump.Consume(rendered, render: true);
            renderStillRaises = propertyEvents > 0;
        }
        finally
        {
            pump.Dispose();
            File.Delete(path);
        }

        Check("hidden: full ring tail advances while not visible", tailAdvanced);
        Check("hidden: ring drained below capacity with zero UI events", drainedToEmpty && zeroUiWhileHidden);
        Check("hidden: render gate still reaches the view model when visible", renderStillRaises);
        return tailAdvanced && drainedToEmpty && zeroUiWhileHidden && renderStillRaises;
    }

    /// <summary>
    /// The 7-phase DAG panel must be populated from a real frame set: P1 from
    /// BLAST_WAVE, P3 from MODEL_BEAM, P4 from MUTATION, P6 from SEAL (and its receipt).
    /// P0/P2 have no mapped event kind and must stay NODATA.
    /// </summary>
    private static bool CheckLiveDagFromFrames()
    {
        MissionControlViewModel vm = NewViewModel();
        vm.ApplyTelemetrySnapshot(SyntheticSnapshot());

        PhaseDagNode? p0 = vm.PhaseDag.Phases.FirstOrDefault(p => p.PhaseId == "P0");
        PhaseDagNode? p1 = vm.PhaseDag.Phases.FirstOrDefault(p => p.PhaseId == "P1");
        PhaseDagNode? p3 = vm.PhaseDag.Phases.FirstOrDefault(p => p.PhaseId == "P3");
        PhaseDagNode? p4 = vm.PhaseDag.Phases.FirstOrDefault(p => p.PhaseId == "P4");
        PhaseDagNode? p6 = vm.PhaseDag.Phases.FirstOrDefault(p => p.PhaseId == "P6");

        bool sevenRows = vm.PhaseDag.Phases.Count == 7;
        bool p1Live = p1 != null && p1.Frames == 1 && p1.Status.StartsWith("ACTIVE", StringComparison.Ordinal)
                      && p1.LastLamport == 1001 && p1.Source.Contains("SOURCE: ring", StringComparison.Ordinal);
        bool p3Live = p3 != null && p3.Frames == 1 && p3.LastEvent == "MODEL_BEAM";
        bool p4Live = p4 != null && p4.Frames == 1 && p4.LastEvent == "MUTATION";
        bool p6Receipt = p6 != null && p6.Frames == 1
                         && vm.PhaseDag.Receipts.Count == 1
                         && vm.PhaseDag.Receipts[0].Contains("SEAL", StringComparison.Ordinal);
        bool unmappedHonest = p0 != null && p0.Frames == 0 && p0.Status.StartsWith("NODATA:", StringComparison.Ordinal);
        bool sourceChip = vm.PhaseDag.SourceChip.StartsWith("LIVE", StringComparison.Ordinal);

        Check("dag: 7 canonical phase rows from SPSC frames", sevenRows && sourceChip);
        Check("dag: P1 ACTIVE from BLAST_WAVE frame with SOURCE chip", p1Live);
        Check("dag: P3/P4 ACTIVE from MODEL_BEAM/MUTATION frames", p3Live && p4Live);
        Check("dag: P6 SEAL frame produces a receipt row", p6Receipt);
        Check("dag: unmapped P0 stays explicit NODATA (no fabrication)", unmappedHonest);
        return sevenRows && sourceChip && p1Live && p3Live && p4Live && p6Receipt && unmappedHonest;
    }

    private const string CapabilityFixtureJson =
        "{\"admissible\":1,\"capabilities\":[" +
        "{\"id\":\"storage.wal\",\"probe\":\"pass\",\"state\":\"Reachable\"}," +
        "{\"id\":\"surface.self_check\",\"probe\":\"pass\",\"state\":\"Exercised\"}," +
        "{\"id\":\"upgrade.self\",\"probe\":\"fail\",\"state\":\"NoData\"}]," +
        "\"failures\":[],\"nodata\":1,\"ok\":true,\"total\":3}";

    /// <summary>Capability dashboard populated from a fixture registry JSON, including a
    /// NoData row rendered as NODATA and the SOURCE chip naming the fixture.</summary>
    private static bool CheckCapabilityDashboardFromFixture()
    {
        MissionControlViewModel vm = NewViewModel();
        CapabilityRegistrySnapshot snapshot =
            CapabilityRegistryProbe.Parse(CapabilityFixtureJson, "/tmp/opencode/fixture-capability.json");
        vm.CapabilityDashboard.Apply(snapshot);

        bool parsed = snapshot.Present && snapshot.Total == 3 && snapshot.NoData == 1 && snapshot.Admissible == 1;
        bool rows = vm.CapabilityDashboard.Rows.Count == 3;
        bool nodataRow = vm.CapabilityDashboard.Rows.Any(r => r.Id == "upgrade.self" && r.IsNoData && r.StateChip == "NODATA");
        bool passRow = vm.CapabilityDashboard.Rows.Any(r => r.Id == "surface.self_check" && r.StateChip == "Exercised");
        bool summary = vm.CapabilityDashboard.Summary.Contains("total=3", StringComparison.Ordinal)
                       && vm.CapabilityDashboard.Summary.Contains("nodata=1", StringComparison.Ordinal);
        bool chip = vm.CapabilityDashboard.SourceChip.Contains("fixture-capability.json", StringComparison.Ordinal);
        bool bounded = vm.CapabilityDashboard.Rows.Count <= CapabilityDashboardViewModel.MaxRows;

        Check("capability: fixture JSON parsed (total/nodata/admissible)", parsed);
        Check("capability: one row per capability + NODATA row kept typed", rows && nodataRow && passRow);
        Check("capability: summary and SOURCE chip name the fixture", summary && chip);
        Check($"capability: rows bounded at {CapabilityDashboardViewModel.MaxRows}", bounded);
        return parsed && rows && nodataRow && passRow && summary && chip && bounded;
    }

    private const string MagFixtureJson =
        "{\"schema\":\"cyber.mag.v1\",\"nodes\":[" +
        "{\"id\":\"L2\",\"name\":\"Control Plane\",\"kind\":\"Plane\",\"evidence\":\"Observed\",\"master_plane\":\"\",\"owning_plan\":\"\",\"evidence_reason\":\"\"}," +
        "{\"id\":\"C1\",\"name\":\"Conductor\",\"kind\":\"Component\",\"evidence\":\"Observed\",\"master_plane\":\"L2\",\"owning_plan\":\"18\",\"evidence_reason\":\"\"}," +
        "{\"id\":\"W1\",\"name\":\"Intent Queue\",\"kind\":\"WorkItem\",\"evidence\":\"NoData\",\"master_plane\":\"L2\",\"owning_plan\":\"18\",\"evidence_reason\":\"not-yet-instrumented\"}," +
        "{\"id\":\"U1\",\"name\":\"conversation.cpp\",\"kind\":\"SourceUnit\",\"evidence\":\"Observed\",\"master_plane\":\"L2\",\"owning_plan\":\"\",\"evidence_reason\":\"\"}]," +
        "\"edges\":[{\"from\":\"C1\",\"to\":\"U1\",\"kind\":\"Implements\"},{\"from\":\"W1\",\"to\":\"C1\",\"kind\":\"DependsOn\"}]}";

    /// <summary>MAG explorer: fixture parse, plane -> plan -> node outline with evidence
    /// tags, bounded k-hop focus, unchanged refresh quiet, and NODATA for absent/invalid.</summary>
    private static bool CheckMagExplorerFromFixture()
    {
        var vm = new MagExplorerViewModel();
        MagSnapshot snapshot = MagExplorerViewModel.Parse(MagFixtureJson, "/tmp/opencode/fixture-mag.json");
        vm.Apply(snapshot);

        bool parsed = snapshot.Present && snapshot.Nodes.Length == 4 && snapshot.Edges.Length == 2
                      && snapshot.DroppedEdges == 0 && !snapshot.Truncated;
        bool planeHeader = vm.OutlineRows.Any(r => r.Depth == 0 && r.Plane == "L2" && r.EvidenceTag == "[Observed]");
        bool planHeader = vm.OutlineRows.Any(r => r.Depth == 1 && r.Plan == "18");
        bool nodeRow = vm.OutlineRows.Any(r => r.Depth == 2 && r.NodeId == "C1" && r.EvidenceTag == "[Observed]");
        bool nodataRow = vm.OutlineRows.Any(r => r.Depth == 2 && r.NodeId == "W1"
                                                && r.EvidenceTag.Contains("NoData:not-yet-instrumented", StringComparison.Ordinal)
                                                && r.IsNoData);
        bool bounded = vm.OutlineRows.Count <= MagExplorerViewModel.MaxOutlineRows;

        vm.SelectedRow = vm.OutlineRows.FirstOrDefault(r => r.NodeId == "W1");
        vm.FocusHops = 1;
        bool focus = vm.FocusRows.Count == 2
                     && vm.FocusRows.Any(r => r.NodeId == "W1" && r.Hop == 0)
                     && vm.FocusRows.Any(r => r.NodeId == "C1" && r.Hop == 1)
                     && vm.FocusStatus.Contains("nodes=2", StringComparison.Ordinal);

        int propertyEvents = 0;
        int collectionEvents = 0;
        vm.PropertyChanged += (_, _) => propertyEvents++;
        vm.OutlineRows.CollectionChanged += (_, _) => collectionEvents++;
        vm.Apply(snapshot);
        bool quiet = propertyEvents == 0 && collectionEvents == 0;

        var absentVm = new MagExplorerViewModel();
        absentVm.Apply(MagExplorerViewModel.Parse(string.Empty, "/tmp/opencode/no-mag.json"));
        bool absent = absentVm.SourceChip.StartsWith("NODATA:", StringComparison.Ordinal)
                      && absentVm.OutlineRows.Count == 0;
        absentVm.Apply(MagExplorerViewModel.Parse("{not-json", "bad-mag.json"));
        bool invalid = absentVm.SourceChip.StartsWith("NODATA:", StringComparison.Ordinal)
                       && absentVm.OutlineRows.Count == 0
                       && absentVm.FocusRows.Count == 0;

        Check("mag: fixture parsed (4 nodes, 2 edges)", parsed);
        Check("mag: outline groups plane -> plan -> node with evidence tags", planeHeader && planHeader && nodeRow);
        Check("mag: NoData node stays typed NoData (no fabrication)", nodataRow);
        Check("mag: 1-hop focus is bounded and complete for the fixture", focus);
        Check($"mag: outline bounded at {MagExplorerViewModel.MaxOutlineRows} rows", bounded);
        Check("mag: unchanged refresh raises zero PropertyChanged / collection events", quiet);
        Check("negative control: absent/invalid MAG JSON => NODATA, zero fabricated rows", absent && invalid);
        return parsed && planeHeader && planHeader && nodeRow && nodataRow && focus && bounded && quiet && absent && invalid;
    }

    private static string ReceiptLine(string phase, string verdict, string prev, string sha, string producer, string judge) =>
        $"{{\"phase\":\"{phase}\",\"verdict\":\"{verdict}\",\"prev_receipt_sha256\":\"{prev}\"," +
        $"\"receipt_sha256\":\"{sha}\",\"producer_plane\":\"{producer}\",\"judge_plane\":\"{judge}\"}}";

    /// <summary>Receipt viewer: a valid prev_sha chain verifies, a tampered link is
    /// rejected at the first bad index, absent/malformed input is NODATA.</summary>
    private static bool CheckReceiptReplayChain()
    {
        string sha0 = new string('0', 64);
        string sha1 = new string('a', 64);
        string sha2 = new string('b', 64);
        string sha3 = new string('c', 64);
        string valid = ReceiptLine("P0", "GREEN", sha0, sha1, "L3", "L7") + "\n" +
                       ReceiptLine("P1", "GREEN", sha1, sha2, "L4", "L7") + "\n" +
                       ReceiptLine("P2", "MEASURED", sha2, sha3, "L5", "L7");

        var vm = new ReceiptReplayViewModel();
        vm.Apply(ReceiptReplayViewModel.Parse(valid, "/tmp/opencode/fixture-receipt.jsonl"));
        ReceiptChainResult ok = vm.VerifyChain();
        bool verified = ok.Ok && ok.Checked == 3 && ok.Head == sha3 && ok.BadIndex == -1;

        string tamperedPrev = ReceiptLine("P0", "GREEN", sha0, sha1, "L3", "L7") + "\n" +
                              ReceiptLine("P1", "GREEN", sha3, sha2, "L4", "L7") + "\n" +
                              ReceiptLine("P2", "MEASURED", sha2, sha3, "L5", "L7");
        var tamperedVm = new ReceiptReplayViewModel();
        tamperedVm.Apply(ReceiptReplayViewModel.Parse(tamperedPrev, "/tmp/opencode/tampered-prev.jsonl"));
        ReceiptChainResult badPrev = tamperedVm.VerifyChain();
        bool rejectedPrev = !badPrev.Ok && badPrev.BadIndex == 1 && badPrev.Reason == "PREV_HASH_MISMATCH";

        string tamperedSha = ReceiptLine("P0", "GREEN", sha0, sha1, "L3", "L7") + "\n" +
                             ReceiptLine("P1", "GREEN", sha1, sha2, "L4", "L7") + "\n" +
                             ReceiptLine("P2", "MEASURED", sha2, sha3, "L5", "L7");
        tamperedSha = tamperedSha.Replace(sha2 + "\",\"producer_plane", new string('d', 64) + "\",\"producer_plane", StringComparison.Ordinal);
        var shaVm = new ReceiptReplayViewModel();
        shaVm.Apply(ReceiptReplayViewModel.Parse(tamperedSha, "/tmp/opencode/tampered-sha.jsonl"));
        ReceiptChainResult badSha = shaVm.VerifyChain();
        bool rejectedSha = !badSha.Ok && badSha.BadIndex == 2 && badSha.Reason == "PREV_HASH_MISMATCH";

        var absentVm = new ReceiptReplayViewModel();
        absentVm.Apply(ReceiptReplayViewModel.Parse(string.Empty, "/tmp/opencode/no-receipt.jsonl"));
        ReceiptChainResult absentResult = absentVm.VerifyChain();
        bool absent = absentVm.Rows.Count == 0
                      && absentVm.SourceChip.StartsWith("NODATA:", StringComparison.Ordinal)
                      && absentResult.Summary.StartsWith("NODATA:", StringComparison.Ordinal);
        var malformedVm = new ReceiptReplayViewModel();
        malformedVm.Apply(ReceiptReplayViewModel.Parse("{not-json", "bad-receipt.jsonl"));
        bool malformed = malformedVm.Rows.Count == 0
                         && malformedVm.SourceChip.StartsWith("NODATA:", StringComparison.Ordinal);

        int propertyEvents = 0;
        int collectionEvents = 0;
        vm.PropertyChanged += (_, _) => propertyEvents++;
        vm.Rows.CollectionChanged += (_, _) => collectionEvents++;
        vm.Apply(ReceiptReplayViewModel.Parse(valid, "/tmp/opencode/fixture-receipt.jsonl"));
        bool quiet = propertyEvents == 0 && collectionEvents == 0;

        Check("receipt: valid prev_sha chain verifies OK (3 links, head matches)", verified);
        Check("receipt: tampered prev_sha rejected at first bad index", rejectedPrev);
        Check("receipt: tampered receipt sha breaks the next link (index 2)", rejectedSha);
        Check("receipt: unchanged refresh raises zero PropertyChanged / collection events", quiet);
        Check("negative control: absent/malformed receipt JSONL => NODATA, zero rows", absent && malformed);
        return verified && rejectedPrev && rejectedSha && quiet && absent && malformed;
    }

    /// <summary>Chat controller: canonical JSONL composition (sorted slots), explicit
    /// append, dispatch is PROPOSED and never executed, malformed slots refused.</summary>
    private static bool CheckChatControllerCompose()
    {
        const string queuePath = "/tmp/opencode/selftest-intent-queue.jsonl";
        Directory.CreateDirectory("/tmp/opencode");
        if (File.Exists(queuePath))
        {
            File.Delete(queuePath);
        }

        var vm = new ChatControllerViewModel(queuePath);
        vm.SelectedKind = "audit";
        vm.Narrative = "check the cockpit";
        vm.SlotsInput = "b=2; a=1";
        vm.AnchorsInput = "src/a.cpp, sha256_hex";
        vm.RequiresSignedApproval = false;

        const string expected =
            "{\"kind\":\"audit\",\"narrative\":\"check the cockpit\",\"slots\":{\"a\":\"1\",\"b\":\"2\"}," +
            "\"anchors\":[\"src/a.cpp\",\"sha256_hex\"],\"requires_signed_approval\":false}";
        bool composed = vm.PreviewJson == expected;

        vm.AppendIntent();
        string[] afterAudit = File.Exists(queuePath) ? File.ReadAllLines(queuePath) : Array.Empty<string>();
        bool appended = afterAudit.Length == 1 && afterAudit[0] == expected
                        && vm.QueueItems.Count == 1
                        && vm.AppendStatus.StartsWith("QUEUED:", StringComparison.Ordinal);

        vm.SelectedKind = "dispatch";
        bool mutating = vm.IsMutating && vm.EffectiveRequiresApproval
                        && vm.PreviewJson.Contains("\"requires_signed_approval\":true", StringComparison.Ordinal);
        bool proposedCard = vm.ProposalCard.StartsWith("PROPOSAL (requires operator signature)", StringComparison.Ordinal)
                            && vm.ProposalCard.Contains("status      PROPOSED", StringComparison.Ordinal)
                            && vm.ProposalCard.Contains("clause      sha256:", StringComparison.Ordinal);
        vm.AppendIntent();
        string[] afterDispatch = File.ReadAllLines(queuePath);
        bool proposed = afterDispatch.Length == 2
                        && afterDispatch[1].Contains("\"kind\":\"dispatch\"", StringComparison.Ordinal)
                        && afterDispatch[1].Contains("\"requires_signed_approval\":true", StringComparison.Ordinal)
                        && vm.AppendStatus.Contains("PROPOSED", StringComparison.Ordinal)
                        && vm.AppendStatus.Contains("did NOT execute", StringComparison.Ordinal)
                        && vm.QueueItems.Count == 2;

        vm.SlotsInput = "broken";
        bool refusedCompose = !vm.TryCompose(out _, out string error) && error == "slot-format-invalid"
                              && vm.PreviewJson.StartsWith("NODATA:", StringComparison.Ordinal);
        int before = File.ReadAllLines(queuePath).Length;
        vm.AppendIntent();
        bool refusedAppend = File.ReadAllLines(queuePath).Length == before
                             && vm.AppendStatus.StartsWith("NODATA:", StringComparison.Ordinal);

        vm.SlotsInput = "a=1";
        int propertyEvents = 0;
        int collectionEvents = 0;
        vm.PropertyChanged += (_, _) => propertyEvents++;
        vm.QueueItems.CollectionChanged += (_, _) => collectionEvents++;
        vm.RefreshQueue();
        bool quiet = propertyEvents == 0 && collectionEvents == 0;

        File.Delete(queuePath);

        Check("chat: canonical JSONL line (slots sorted) composed exactly", composed);
        Check("chat: explicit append writes one line and refreshes the queue", appended);
        Check("chat: dispatch is PROPOSED (requires approval), never executed", mutating && proposedCard && proposed);
        Check("chat: malformed slot refused (no line written)", refusedCompose && refusedAppend);
        Check("chat: unchanged queue refresh raises zero PropertyChanged / collection events", quiet);
        return composed && appended && mutating && proposedCard && proposed && refusedCompose && refusedAppend && quiet;
    }

    /// <summary>
    /// Primary cockpit composer: a "/" intent is resolved in-process and the exact reply is
    /// appended; the backend chip is always a typed LINKED/NODATA state, never a promise.
    /// </summary>
    private static bool CheckCockpitChatSurface()
    {
        var vm = new ChatSurfaceViewModel("/tmp/opencode/no-such-repo", q => "DETERMINISTIC:" + q);
        int initial = vm.Messages.Count;
        vm.Input = "/status";
        vm.SendCommand.Execute(null);

        bool appended = vm.Messages.Count == initial + 2
                        && vm.Messages[initial].IsOperator
                        && vm.Messages[initial].Text == "/status"
                        && vm.Messages[initial + 1].Role == "CONTROLLER"
                        && vm.Messages[initial + 1].Text == "DETERMINISTIC:/status";
        bool typedBackend = vm.BackendStatus.StartsWith("LINKED:", StringComparison.Ordinal)
                            || vm.BackendStatus.StartsWith("NODATA:backend-not-connected", StringComparison.Ordinal);
        bool idle = !vm.IsBusy && vm.StreamingStatus.StartsWith("IDLE:", StringComparison.Ordinal);

        Check("chat: cockpit composer resolves a / intent and appends the exact reply", appended);
        Check("chat: backend chip is typed LINKED/NODATA (no fabricated reply)", typedBackend && idle);
        return appended && typedBackend && idle;
    }

    /// <summary>
    /// Wave-9 snapshot panels: a populated document fills every panel from the
    /// snapshot, and a blank document yields typed NODATA strings and zero rows
    /// (the seeded-blank-panel negative control) instead of fabricated values.
    /// </summary>
    private static bool CheckSnapshotPanels()
    {
        const string fixture =
            "{\"schema\":\"cyber.cockpit.snapshot.v2\"," +
            "\"seal\":{\"state\":\"OK\",\"seal_rate\":0.5,\"cycles\":4,\"sealed\":2," +
            "\"refused\":2,\"truncated\":0,\"per_reason\":{\"rejected\":1,\"NODATA:failover\":1}}," +
            "\"discovery\":{\"state\":\"OK\",\"hypotheses\":3,\"cells\":3," +
            "\"winner\":\"math/periodic\",\"winner_fitness\":0.9}," +
            "\"prerequisites\":{\"state\":\"OK\",\"created\":2,\"resumed\":1,\"parked\":1}," +
            "\"goals\":{\"active\":3,\"retired\":1},\"plans\":{\"L2\":1,\"L3\":2}," +
            "\"synthesis\":[{\"task_class\":\"pipeline.synthesis\",\"provider\":\"offline\"," +
            "\"model\":\"d\",\"finish_reason\":\"sealed\",\"tokens_in\":7,\"tokens_out\":3," +
            "\"recovered\":\"false\",\"outcome\":\"sealed\"}]," +
            "\"tunables\":[{\"name\":\"conductor.parallelism\",\"value\":\"4\",\"source\":\"Operator\"}]," +
            "\"providers\":{\"state\":\"OK\",\"selected\":\"local-a\",\"reason\":\"priority-failover\"," +
            "\"skipped\":\"\",\"failover\":[\"local-a\"],\"providers\":[{\"name\":\"local-a\"," +
            "\"kind\":\"lmstudio\",\"state\":\"available\",\"priority\":10}]}," +
            "\"nodata\":[\"NODATA:kg:store-missing\"]}";

        var vm = new SnapshotPanelsViewModel();
        vm.Apply(CockpitPanelsSnapshot.Parse(fixture, "/tmp/opencode/fixture-panels.json"));
        bool seal = vm.SealSummary.Contains("rate=0.5", StringComparison.Ordinal)
                    && vm.SealSummary.Contains("sealed=2/4", StringComparison.Ordinal)
                    && vm.SealReasons.Count == 2;
        bool discovery = vm.DiscoverySummary.Contains("winner=math/periodic", StringComparison.Ordinal);
        bool prerequisites = vm.PrerequisiteSummary.Contains("created=2", StringComparison.Ordinal)
                             && vm.PrerequisiteSummary.Contains("parked=1", StringComparison.Ordinal);
        bool counters = vm.Goals.Count == 2 && vm.Plans.Count == 2;
        bool synthesis = vm.Synthesis.Count == 1 && vm.Synthesis[0].TokensText == "7/3";
        bool tunables = vm.Tunables.Count == 1 && vm.Tunables[0].Source == "Operator";
        bool providers = vm.Providers.Count == 1
                         && vm.ProviderSummary.Contains("selected=local-a", StringComparison.Ordinal)
                         && vm.ProviderFailoverText == "local-a";
        bool nodata = vm.NodataLines.Count == 1;

        var blank = new SnapshotPanelsViewModel();
        blank.Apply(CockpitPanelsSnapshot.Parse("{}", "/tmp/opencode/blank-panels.json"));
        bool blankIsNoData = blank.SealSummary.Contains("NODATA:seal_rate-absent", StringComparison.Ordinal)
                             && blank.DiscoverySummary.Contains("NODATA:hypotheses-absent", StringComparison.Ordinal)
                             && blank.PrerequisiteSummary.Contains("NODATA:created-absent", StringComparison.Ordinal)
                             && blank.ProviderSummary.Contains("NODATA:selected-absent", StringComparison.Ordinal)
                             && blank.ProviderFailoverText.StartsWith("NODATA:", StringComparison.Ordinal)
                             && blank.SealReasons.Count == 0 && blank.Goals.Count == 0
                             && blank.Plans.Count == 0 && blank.Synthesis.Count == 0
                             && blank.Tunables.Count == 0 && blank.Providers.Count == 0;

        var absent = new SnapshotPanelsViewModel();
        absent.Apply(CockpitPanelsSnapshot.Parse(string.Empty, "/tmp/opencode/no-panels.json"));
        bool absentIsNoData = absent.SourceChip.StartsWith("NODATA:", StringComparison.Ordinal);

        Check("snapshot panels: seal/discovery/prereq/goals/plans/synthesis/tunables/providers populated", seal && discovery && prerequisites && counters && synthesis && tunables && providers && nodata);
        Check("negative control: blank snapshot panels stay typed NODATA with zero rows", blankIsNoData);
        Check("negative control: absent snapshot document is NODATA", absentIsNoData);
        return seal && discovery && prerequisites && counters && synthesis && tunables && providers && nodata
               && blankIsNoData && absentIsNoData;
    }

    /// <summary>
    /// Negative control: with a blank source the panels must say NODATA and contain no
    /// fabricated ACTIVE row or capability. This is the check that would catch a
    /// hardcoded green dashboard.
    /// </summary>
    private static bool CheckNegativeControls()
    {
        MissionControlViewModel vm = NewViewModel();
        vm.ApplyTelemetrySnapshot(TelemetryPollSnapshot.Absent("/tmp/opencode/blank-ring.shm", "ring-absent"));

        bool dagNoData = vm.PhaseDag.SourceChip.StartsWith("NODATA:", StringComparison.Ordinal)
                         && vm.PhaseDag.Phases.All(p => p.Frames == 0)
                         && vm.PhaseDag.Phases.All(p => p.Status.StartsWith("NODATA:", StringComparison.Ordinal))
                         && vm.PhaseDag.Receipts.Count == 0
                         && !vm.PhaseDag.Phases.Any(p => p.Status.Contains("ACTIVE", StringComparison.Ordinal));

        CapabilityRegistrySnapshot blank = CapabilityRegistryProbe.Parse(string.Empty, "blank-source");
        vm.CapabilityDashboard.Apply(blank);
        bool capNoData = !blank.Present
                         && vm.CapabilityDashboard.SourceChip.StartsWith("NODATA:", StringComparison.Ordinal)
                         && vm.CapabilityDashboard.Rows.Count == 0
                         && vm.CapabilityDashboard.Summary.StartsWith("NODATA:", StringComparison.Ordinal);

        CapabilityRegistrySnapshot malformed = CapabilityRegistryProbe.Parse("{not-json", "bad-source");
        vm.CapabilityDashboard.Apply(malformed);
        bool capMalformed = !malformed.Present
                            && vm.CapabilityDashboard.Rows.Count == 0
                            && vm.CapabilityDashboard.SourceChip.StartsWith("NODATA:", StringComparison.Ordinal);

        Check("negative control: blank ring => DAG NODATA, no fabricated ACTIVE row", dagNoData);
        Check("negative control: blank capability source => NODATA, zero rows", capNoData);
        Check("negative control: malformed capability JSON => NODATA, zero rows", capMalformed);
        return dagNoData && capNoData && capMalformed;
    }
}
