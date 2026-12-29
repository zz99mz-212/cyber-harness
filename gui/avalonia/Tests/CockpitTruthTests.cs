// gui/avalonia/Tests/CockpitTruthTests.cs
//
// Plan 30 lane AVALONIA-TRUTH-PURGE-E2E: independent truth audit of the Avalonia
// cockpit after the R35 T1-T8 / U01 truth purge. This test is the judge, not the
// producer: it must go RED if any seeded/mock metric survives or if a panel can
// show LIVE without a live source.
//
// It has four legs:
//   1. STATIC SCAN of gui/avalonia/ViewModels/*.cs for literal frame rates and
//      metric assignments, hardcoded counts presented as measurements,
//      GetHashCode()-as-signature, non-deterministic seeds and measurement-bearing
//      string literals. Every hit reports file:line.
//   2. CHIP COVERAGE: every concrete PanelViewModelBase subclass is constructed;
//      its SourceChip must be one of the four admissible tokens and, with no data
//      source, must be NODATA (never LIVE). Constructor-seeded collections are
//      audited: only static operator grammar may be non-empty, and it may carry no
//      measurement.
//   3. FIXTURE E2E: a fixture SQLite DB and fixture files drive the file/DB-backed
//      panels to LIVE, and the displayed values must equal the fixture's exact
//      values (a constant would not match a per-run fixture).
//   4. NON-VACUITY: the scanner is run against known-bad snippets (must hit) and
//      honest snippets (must not), so leg 1 cannot silently pass.
//
// There is no Avalonia.Headless.XUnit in this project (it is xUnit v3-only), so
// render-threaded work reuses the existing HeadlessAvaloniaFixture /
// HeadlessUnitTestSession collection instead of an [AvaloniaFact] attribute.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using CyberMissionControl.Interop;
using CyberMissionControl.ViewModels;
using Microsoft.Data.Sqlite;
using Xunit;
using Xunit.Abstractions;

namespace CyberMissionControl.Tests;

[Collection("HeadlessVisionQa")]
public sealed class CockpitTruthTests
{
    private readonly HeadlessAvaloniaFixture _fixture;
    private readonly ITestOutputHelper _output;

    public CockpitTruthTests(HeadlessAvaloniaFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _output = output;
    }

    // ========================================================================
    // LEG 1: STATIC SCAN
    // ========================================================================

    [Fact]
    public void ViewModelSource_ContainsNoSeededMetrics()
    {
        string dir = Path.Combine(RepoRoot(), "gui", "avalonia", "ViewModels");
        Assert.True(Directory.Exists(dir), $"NODATA:viewmodels-source-absent ({dir})");

        string[] files = Directory.GetFiles(dir, "*.cs", SearchOption.TopDirectoryOnly);
        Assert.True(files.Length >= 6, $"expected the cockpit view-model sources, found {files.Length} file(s)");

        var violations = new List<Violation>();
        int lines = 0;
        foreach (string file in files.OrderBy(f => f, StringComparer.Ordinal))
        {
            string[] content = File.ReadAllLines(file);
            lines += content.Length;
            violations.AddRange(ScanSource(Path.GetFileName(file), string.Join("\n", content)));
        }

        // Anti-vacuity: the scan really covered the cockpit sources, not an empty dir.
        Assert.True(lines >= 3000, $"scan covered only {lines} line(s); expected the full view-model tree");

        if (violations.Count > 0)
        {
            var message = new StringBuilder();
            message.AppendLine($"{violations.Count} seeded/mock metric hit(s):");
            foreach (Violation v in violations)
            {
                message.AppendLine($"  {v.File}:{v.Line} [{v.Rule}] {v.Code.Trim()}");
            }
            Assert.Fail(message.ToString());
        }
    }

    [Fact]
    public void Scanner_FlagsKnownBadSnippets()
    {
        // Every rule must fire on a known-bad snippet: this is the cut-wire for leg 1.
        string[] bad =
        {
            "private double RenderFps = 60.0;",
            "private string _chip = \"RenderFps = 60 fps\";",
            "public int ImpactedNodeCount { get; set; } = 42;",
            "var slot = new FleetModelSlot { VramMiB = 8192, TokPerSec = 42.5 };",
            "private string _banner = \"GUI VRAM: 512 MB (measured)\";",
            "public string Signature => GetHashCode().ToString(\"X8\");",
            "var noise = new Random(7);",
            "double latencyMs = 12.5;"
        };

        var rules = new HashSet<string>(StringComparer.Ordinal);
        foreach (string snippet in bad)
        {
            IReadOnlyList<Violation> hits = ScanSource("<bad>", snippet);
            Assert.True(hits.Count > 0, $"scanner missed known-bad snippet: {snippet}");
            foreach (Violation hit in hits)
            {
                rules.Add(hit.Rule);
            }
        }

        Assert.Contains("literal-fps", rules);
        Assert.Contains("metric-literal", rules);
        Assert.Contains("count-literal", rules);
        Assert.Contains("measurement-string", rules);
        Assert.Contains("gethashcode-signature", rules);
        Assert.Contains("nondeterministic-seed", rules);
    }

    [Fact]
    public void Scanner_AcceptsHonestSnippets()
    {
        // No false positive on the honest vocabulary the cockpit actually uses.
        string[] good =
        {
            "private string _renderFpsText = \"NODATA:render-fps-not-measured\";",
            "private string _vram = \"GUI VRAM: NODATA:vram-probe-absent (CPU SOFTWARE SKIA)\";",
            "public const int MaxRecentFrames = 200;",
            "private double _plasmaQuenchThreshold = 1.50;",
            "private int _wipLimit = 1;",
            "private int _focusHops = DefaultFocusHops;",
            "for (int i = 0; i < 7; i++) { }",
            "Total = snapshot.Total;",
            "Summary = $\"nodes={snapshot.Nodes.Length}/{snapshot.NodeTotal}\";",
            "SourceChip = \"LIVE \" + path + \" | SOURCE: ring\";"
        };
        foreach (string snippet in good)
        {
            IReadOnlyList<Violation> hits = ScanSource("<good>", snippet);
            Assert.True(hits.Count == 0,
                $"false positive on honest snippet: {snippet} -> {string.Join(", ", hits.Select(h => h.Rule))}");
        }
    }

    // ========================================================================
    // LEG 2: CHIP COVERAGE + CONSTRUCTOR SEED AUDIT
    // ========================================================================

    [Fact]
    public void EveryPanel_HasAdmissibleChip_AndNoDataSourceIsNoData()
    {
        string scratch = NewScratch();
        _fixture.Run(() =>
        {
            PanelViewModelBase[] panels = ConstructPanels(scratch).ToArray();

            // Factory completeness: a new panel type must be added here, so this
            // audit can never silently skip one.
            string[] declared = typeof(PanelViewModelBase).Assembly.GetTypes()
                .Where(t => t.IsSubclassOf(typeof(PanelViewModelBase)) && !t.IsAbstract)
                .Select(t => t.Name)
                .OrderBy(n => n, StringComparer.Ordinal)
                .ToArray();
            string[] constructed = panels.Select(p => p.GetType().Name)
                .OrderBy(n => n, StringComparer.Ordinal)
                .ToArray();
            Assert.Equal(declared, constructed);

            foreach (PanelViewModelBase panel in panels)
            {
                string name = panel.GetType().Name;
                AssertChip(panel.SourceChip, name);
                Assert.Equal("NODATA", PanelViewModelBase.ChipToken(panel.SourceChip));
                Assert.False(panel.IsLive, $"{name}: no data source yet must not be IsLive");
            }
        });
    }

    [Fact]
    public void PanelConstructors_SeedOnlyStaticGrammar_WithNoMeasurement()
    {
        string scratch = NewScratch();
        _fixture.Run(() =>
        {
            var observedNonEmpty = new List<(string Type, string Property)>();
            foreach (PanelViewModelBase panel in ConstructPanels(scratch))
            {
                foreach (PropertyInfo property in panel.GetType()
                             .GetProperties(BindingFlags.Public | BindingFlags.Instance))
                {
                    if (!IsObservableCollection(property.PropertyType))
                    {
                        continue;
                    }
                    var items = ((IEnumerable)property.GetValue(panel)!).Cast<object>().ToList();
                    if (items.Count == 0)
                    {
                        continue;
                    }
                    observedNonEmpty.Add((panel.GetType().Name, property.Name));
                }
            }

            // Only static operator grammar may be pre-populated; everything else is
            // a seeded row and must be empty until a real source feeds it.
            var expected = StaticGrammarCollections
                .OrderBy(k => k.Type, StringComparer.Ordinal)
                .ThenBy(k => k.Property, StringComparer.Ordinal)
                .ToArray();
            var observed = observedNonEmpty
                .OrderBy(k => k.Type, StringComparer.Ordinal)
                .ThenBy(k => k.Property, StringComparer.Ordinal)
                .ToArray();
            Assert.Equal(expected, observed);

            // ...and the allowed grammar carries no measurement.
            var mission = new MissionControlViewModel();
            var dag = mission.PhaseDag;
            Assert.All(dag.Phases, phase =>
            {
                Assert.Equal(0, phase.Frames);
                Assert.StartsWith("NODATA", phase.Status, StringComparison.Ordinal);
                Assert.DoesNotContain("LIVE", phase.Source, StringComparison.Ordinal);
            });
            Assert.All(mission.SideChat.Intents,
                intent => Assert.StartsWith("/", intent.Command, StringComparison.Ordinal));
            Assert.All(mission.Onboarding.AvailableLanguagePacks,
                pack => Assert.DoesNotContain("NODATA", pack, StringComparison.Ordinal));
        });
    }

    [Fact]
    public void PanelConstructors_HaveNoSeededNumericMeasurement()
    {
        string scratch = NewScratch();
        _fixture.Run(() =>
        {
            foreach (PanelViewModelBase panel in ConstructPanels(scratch))
            {
                foreach (PropertyInfo property in panel.GetType()
                             .GetProperties(BindingFlags.Public | BindingFlags.Instance))
                {
                    if (!IsNumeric(property.PropertyType) || !IsMeasurementName(property.Name))
                    {
                        continue;
                    }
                    object? value = property.GetValue(panel);
                    double number = value == null ? 0.0 : Convert.ToDouble(value, CultureInfo.InvariantCulture);
                    Assert.True(number == 0.0,
                        $"{panel.GetType().Name}.{property.Name} is seeded with {number}; a measurement must start absent");
                }
            }
        });
    }

    [Fact]
    public void MissionControlShell_ExposesNoUnprobedMetric()
    {
        _fixture.Run(() =>
        {
            var vm = new MissionControlViewModel();

            Assert.Equal("FPS: NODATA:no-frames-measured", vm.RenderFpsText);
            Assert.Equal("Lamport: NODATA:no-frames-yet", vm.LamportText);
            Assert.StartsWith("NODATA", vm.DaemonMode, StringComparison.Ordinal);
            Assert.Contains("NODATA", vm.PerfBudgetText, StringComparison.Ordinal);
            Assert.Contains("NODATA", vm.VramInvariantBanner, StringComparison.Ordinal);
            Assert.DoesNotContain("0 MB", vm.VramInvariantBanner, StringComparison.Ordinal);

            Assert.All(vm.ActiveLanes, lane =>
            {
                Assert.False(lane.IsActive);
                Assert.Equal(0, lane.Frames);
                Assert.Contains("NODATA", lane.StatusText, StringComparison.Ordinal);
            });

            // A deterministic intent must not turn an unprobed zero into a reading.
            string vramReply = vm.SideChat.RunDeterministic("/vram");
            Assert.DoesNotContain("VRAM=0", vramReply, StringComparison.Ordinal);
            Assert.Contains("NODATA", vramReply, StringComparison.Ordinal);
        });
    }

    // ========================================================================
    // LEG 3: FIXTURE E2E (exact values, LIVE only when a source exists)
    // ========================================================================

    [Fact]
    public void FixtureSqliteDb_DrivesOperatorInboxLive_WithExactValues()
    {
        string scratch = NewScratch();
        string marker = Guid.NewGuid().ToString("N");
        string dbPath = Path.Combine(scratch, "operator_inbox.db");
        CreateOperatorInbox(dbPath,
            ("q-alpha", "Alpha question " + marker, "cyber-harness", 2, 1_700_000_000_000_000_000L, "open"),
            ("q-beta", "Beta question " + marker, "cyber-harness", 5, 1_700_000_100_000_000_000L, "open"),
            ("q-gamma", "Gamma closed " + marker, "other", 9, 1_700_000_200_000_000_000L, "closed"));

        _fixture.Run(() =>
        {
            var vm = new OperatorInboxViewModel(dbPath);
            vm.Refresh(null);

            Assert.Equal("LIVE", PanelViewModelBase.ChipToken(vm.SourceChip));
            Assert.Equal("2 open question(s)", vm.CountText);
            Assert.Equal(2, vm.Questions.Count);
            Assert.Equal("q-beta", vm.Questions[0].Id);
            Assert.Equal("Beta question " + marker, vm.Questions[0].Text);
            Assert.Equal("p5", vm.Questions[0].PriorityText);
            Assert.Equal("q-alpha", vm.Questions[1].Id);
            Assert.Equal("Alpha question " + marker, vm.Questions[1].Text);
            Assert.DoesNotContain("ERROR", vm.WalStampText, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void FixtureMagJson_DrivesMagExplorerLive_WithExactValues()
    {
        string scratch = NewScratch();
        string path = Path.Combine(scratch, "mag.json");
        File.WriteAllText(path, """
{
  "nodes": [
    {"id": "n1", "name": "Node One", "kind": "Module", "evidence": "Observed", "master_plane": "L2", "owning_plan": "Plan 02"},
    {"id": "n2", "name": "Node Two", "kind": "Module", "evidence": "NoData", "master_plane": "L2", "owning_plan": "Plan 02"}
  ],
  "edges": [
    {"from": "n1", "to": "n2", "kind": "CALLS"}
  ]
}
""");

        _fixture.Run(() =>
        {
            var vm = new MagExplorerViewModel();
            vm.Refresh(path);

            Assert.Equal("LIVE", PanelViewModelBase.ChipToken(vm.SourceChip));
            Assert.Equal("nodes=2/2 edges=1/1 planes=1 outlineRows=4", vm.Summary);
            MagOutlineRow one = vm.OutlineRows.Single(r => r.Name == "Node One");
            Assert.Equal("n1", one.NodeId);
            Assert.Equal("[Observed]", one.EvidenceTag);
            Assert.Equal("PLANE", vm.OutlineRows[0].DepthLabel);
            Assert.Equal("  PLAN", vm.OutlineRows[1].DepthLabel);
        });
    }

    [Fact]
    public void FixtureReceiptJsonl_DrivesReceiptReplayLive_AndChainReplays()
    {
        string scratch = NewScratch();
        string shaA = new string('a', 64);
        string shaB = new string('b', 64);
        string genesis = new string('0', 64);
        string path = Path.Combine(scratch, "meta_ledger.jsonl");
        File.WriteAllText(path, $$"""
{"phase":"P1","verdict":"SEAL","receipt_sha256":"{{shaA}}","prev_receipt_sha256":"{{genesis}}","producer_plane":"L2","judge_plane":"L7"}
{"phase":"P6","verdict":"SEAL","receipt_sha256":"{{shaB}}","prev_receipt_sha256":"{{shaA}}","producer_plane":"L6","judge_plane":"L7"}
""");

        _fixture.Run(() =>
        {
            var vm = new ReceiptReplayViewModel();
            vm.Refresh(path);

            Assert.Equal("LIVE", PanelViewModelBase.ChipToken(vm.SourceChip));
            Assert.Equal(2, vm.Rows.Count);
            Assert.Equal("receipts=2/2", vm.Summary);
            Assert.Equal(shaA, vm.Rows[0].ReceiptSha);
            Assert.Equal(shaB, vm.Rows[1].ReceiptSha);

            ReceiptChainResult chain = vm.VerifyChain();
            Assert.True(chain.Ok, chain.Summary);
            Assert.Equal(2, chain.Checked);
            Assert.Equal(shaB, chain.Head);
            Assert.Equal("NODATA:signature-absent", chain.HmacStatus);
        });
    }

    [Fact]
    public void FixtureIntentQueue_DrivesChatControllerLive_WithExactValues()
    {
        string scratch = NewScratch();
        string path = Path.Combine(scratch, "conductor_intents.jsonl");
        File.WriteAllText(path, """
{"kind":"status","narrative":"first intent","slots":{},"anchors":[],"requires_signed_approval":false}
{"kind":"dispatch","narrative":"second intent","slots":{"a":"b"},"anchors":["x"],"requires_signed_approval":true}
""");

        _fixture.Run(() =>
        {
            var vm = new ChatControllerViewModel(path);
            vm.RefreshQueue(force: true);

            Assert.Equal("LIVE", PanelViewModelBase.ChipToken(vm.SourceChip));
            Assert.Equal(2, vm.QueueItems.Count);
            Assert.Equal("dispatch", vm.QueueItems[0].Kind); // tail first
            Assert.Equal("second intent", vm.QueueItems[0].Narrative);
            Assert.Equal("status", vm.QueueItems[1].Kind);
            Assert.Equal($"queue={path} intents=2 shown=2", vm.QueueSummary);

            vm.SelectedKind = "dispatch";
            Assert.True(vm.IsMutating);
            Assert.True(vm.EffectiveRequiresApproval);
            Assert.Contains("PROPOSED", vm.ProposalCard, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void FixtureCockpitSnapshot_DrivesKgBridgeAndSnapshotPanelsLive_WithExactValues()
    {
        string scratch = NewScratch();
        string path = Path.Combine(scratch, "kg_snapshot.json");
        File.WriteAllText(path, """
{
  "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "nodes": [
    {"id": "n1", "kind": "Module", "label": "Alpha"},
    {"id": "n2", "kind": "Module", "label": "Beta"},
    {"id": "n3", "kind": "Plane", "label": "Gamma"}
  ],
  "edges": [
    {"from": "n1", "to": "n2", "kind": "CALLS"},
    {"from": "n2", "to": "n3", "kind": "PART_OF"}
  ],
  "mag": {"planes": "11", "plans": "28"},
  "receipts": ["rcpt-1"],
  "context_budget": {"prompt": 1024, "output": 512},
  "ingest": {"frames": 9},
  "seal": {"seal_rate": "0.5", "sealed": 2, "cycles": 4, "refused": 1, "truncated": 0, "per_reason:quarantine": 3},
  "discovery": {"hypotheses": 5, "winner": "h2", "winner_fitness": "0.75"},
  "prerequisites": {"created": 1, "resumed": 2, "parked": 0},
  "goals": {"alpha": 7},
  "plans": {"beta": 2},
  "synthesis": [{"task_class": "repair", "provider": "subq", "model": "savant", "finish_reason": "stop", "tokens_in": 10, "tokens_out": 20, "recovered": "true", "outcome": "ok"}],
  "tunables": [{"name": "wip", "value": "4", "source": "operator"}],
  "providers": {"selected": "local", "state": "LIVE", "reason": "least-priority", "failover": ["a", "b"], "providers": [{"name": "lmstudio", "kind": "local", "state": "ready", "priority": 1}]},
  "nodata": ["field:optional-absent"]
}
""");

        _fixture.Run(() =>
        {
            var bridge = new CockpitKgBridgeViewModel();
            bridge.Refresh(path);

            Assert.Equal("LIVE", PanelViewModelBase.ChipToken(bridge.SourceChip));
            Assert.Equal("3", bridge.NodeCountText);
            Assert.Equal("2", bridge.EdgeCountText);
            Assert.Equal("3 node(s) / 2 edge(s) / 1 receipt(s)", bridge.Summary);
            Assert.Equal("0123456789abcdef", bridge.ShaText);
            Assert.Equal(new[] { "n2", "n1", "n3" }, bridge.TopNodes.Select(n => n.Id).ToArray());
            Assert.Equal("planes=11 plans=28", bridge.MagSummary);
            Assert.Equal("frames=9", bridge.IngestSummary);
            Assert.Equal(100.0, bridge.ContextBudget.Single(r => r.Name == "prompt").Percent, 6);
            Assert.Equal(50.0, bridge.ContextBudget.Single(r => r.Name == "output").Percent, 6);

            var panels = new SnapshotPanelsViewModel();
            panels.Refresh(path);

            Assert.Equal("LIVE", PanelViewModelBase.ChipToken(panels.SourceChip));
            Assert.Equal("rate=0.5 sealed=2/4 refused=1 truncated=0", panels.SealSummary);
            Assert.Equal("quarantine", panels.SealReasons.Single().Name);
            Assert.Equal("3", panels.SealReasons.Single().ValueText);
            Assert.Equal("hypotheses=5 winner=h2 fitness=0.75", panels.DiscoverySummary);
            Assert.Equal("created=1 resumed=2 parked=0", panels.PrerequisiteSummary);
            Assert.Equal("7", panels.Goals.Single().ValueText);
            Assert.Equal("2", panels.Plans.Single().ValueText);
            Assert.Equal("10/20", panels.Synthesis.Single().TokensText);
            Assert.Equal("4", panels.Tunables.Single().Value);
            Assert.Equal("selected=local state=LIVE", panels.ProviderSummary);
            Assert.Equal("least-priority", panels.ProviderReason);
            Assert.Equal("a -> b", panels.ProviderFailoverText);
            Assert.Equal("lmstudio", panels.Providers.Single().Name);
            Assert.Contains("field:optional-absent", panels.NodataLines);
        });
    }

    [Fact]
    public void FixtureCapabilityRegistry_DrivesCapabilityDashboardLive_WithExactValues()
    {
        string scratch = NewScratch();
        string path = Path.Combine(scratch, "self-check.json");
        File.WriteAllText(path, """
{
  "total": 3,
  "admissible": 1,
  "nodata": 2,
  "ok": false,
  "capabilities": [
    {"id": "cap-a", "state": "Observed", "probe": "probe-a"},
    {"id": "cap-b", "state": "NODATA:not-wired", "probe": "probe-b", "nodata_reason": "no call path"},
    {"id": "cap-c", "state": "Reachable", "probe": "probe-c"}
  ],
  "failures": ["cap-b: no call path"]
}
""");

        _fixture.Run(() =>
        {
            string? previous = Environment.GetEnvironmentVariable("CYBER_CAPABILITY_JSON");
            Environment.SetEnvironmentVariable("CYBER_CAPABILITY_JSON", path);
            try
            {
                var vm = new CapabilityDashboardViewModel();
                vm.Refresh(scratch);

                Assert.Equal("LIVE", PanelViewModelBase.ChipToken(vm.SourceChip));
                // admissible=1 is what the fixture says (entries alone would give 2):
                // the exact value proves the panel reads the file, not a constant.
                Assert.Equal("total=3 admissible=1 nodata=2 ok=false", vm.Summary);
                Assert.Equal(3, vm.Rows.Count);
                Assert.Equal("NODATA:not-wired", vm.Rows[1].State);
                Assert.Equal("no call path", vm.Rows[1].Detail);
                Assert.Single(vm.Failures);
            }
            finally
            {
                Environment.SetEnvironmentVariable("CYBER_CAPABILITY_JSON", previous);
            }
        });
    }

    [Fact]
    public void FixtureRingFrames_DrivePhaseDagLive_ThenStale()
    {
        _fixture.Run(() =>
        {
            var vm = new PhaseDagEditorViewModel(_ => "NODATA:test-submit");
            CyberTelemetryFrame[] frames =
            {
                Frame(11, 2), Frame(12, 2), Frame(13, 2)
            };
            vm.Apply(new TelemetryPollSnapshot
            {
                RingPresent = true,
                RingPath = "/tmp/opencode/atp/ring",
                RingMode = "fixture",
                Head = 3,
                Cursor = 3,
                Count = frames.Length,
                Frames = frames
            });

            Assert.Equal("LIVE", PanelViewModelBase.ChipToken(vm.SourceChip));
            PhaseDagNode p6 = vm.Phases.Single(p => p.PhaseId == "P6");
            Assert.Equal(3, p6.Frames);
            Assert.Equal(13UL, p6.LastLamport);
            Assert.Contains("3 frame(s) this poll, 3 total, last L=13", vm.SyncStatus, StringComparison.Ordinal);
            Assert.Equal(3, vm.Receipts.Count);

            // An attached ring that produced no new frames is STALE, not LIVE.
            vm.Apply(new TelemetryPollSnapshot
            {
                RingPresent = true,
                RingPath = "/tmp/opencode/atp/ring",
                RingMode = "fixture",
                Head = 3,
                Cursor = 3,
                Count = 0,
                Frames = Array.Empty<CyberTelemetryFrame>()
            });
            Assert.Equal("STALE", PanelViewModelBase.ChipToken(vm.SourceChip));
        });
    }

    [Fact]
    public void ChipStates_AreReachable_ButNeverFabricateLive()
    {
        string scratch = NewScratch();
        string corruptDb = Path.Combine(scratch, "corrupt.db");
        File.WriteAllText(corruptDb, "this is not a sqlite database");

        _fixture.Run(() =>
        {
            // NODATA: no source.
            var missing = new OperatorInboxViewModel(Path.Combine(scratch, "missing.db"));
            missing.Refresh(null);
            Assert.Equal("NODATA", PanelViewModelBase.ChipToken(missing.SourceChip));

            // ERROR: a source that exists but cannot be read is never green.
            var broken = new OperatorInboxViewModel(corruptDb);
            broken.Refresh(null);
            Assert.Equal("ERROR", PanelViewModelBase.ChipToken(broken.SourceChip));
            Assert.Equal("ERROR:operator-inbox-read-failed", broken.CountText);
        });
    }

    // ========================================================================
    // LEG 4: XAML CHIP BINDING COVERAGE (read-only)
    // ========================================================================

    [Fact]
    public void EveryWorkspaceTab_BindsAChip()
    {
        string xaml = Path.Combine(RepoRoot(), "gui", "avalonia", "Views", "MainWindow.axaml");
        Assert.True(File.Exists(xaml), $"NODATA:mainwindow-axaml-absent ({xaml})");

        XDocument doc = XDocument.Load(xaml);
        XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
        XElement tabs = doc.Descendants()
            .Single(e => (string?)e.Attribute(x + "Name") == "WorkspaceTabs");
        XElement[] tabItems = tabs.Elements().Where(e => e.Name.LocalName == "TabItem").ToArray();
        Assert.True(tabItems.Length >= 17, $"expected the full workspace tab set, found {tabItems.Length}");

        foreach (XElement tab in tabItems)
        {
            string header = (string?)tab.Attribute("Header") ?? "?";
            string[] bindings = tab.DescendantsAndSelf()
                .Attributes()
                .Select(a => a.Value)
                .Where(v => v.Contains("{Binding", StringComparison.Ordinal) ||
                            v.Contains("{CompiledBinding", StringComparison.Ordinal))
                .ToArray();

            bool chip = bindings.Any(b => b.Contains("SourceChip", StringComparison.Ordinal));
            // Tab 0 is the live-telemetry surface: its honest chip is DaemonStatus
            // (NODATA while the ring is absent), not a PanelViewModelBase chip.
            bool liveTelemetryStatus = header.StartsWith("0.", StringComparison.Ordinal) &&
                                       bindings.Any(b => b.Contains("LiveTelemetry.DaemonStatus", StringComparison.Ordinal));
            Assert.True(chip || liveTelemetryStatus,
                $"tab '{header}' binds no SourceChip (or LiveTelemetry.DaemonStatus for tab 0)");
        }
        _output.WriteLine($"chip-binding audit: {tabItems.Length} tab(s) covered");
    }

    // ========================================================================
    // SCANNER
    // ========================================================================

    private sealed record Violation(string Rule, string File, int Line, string Code);

    private static readonly Regex FrameRateLiteral = new(
        @"(?<![\w.])(?:60(?:\.0)?\s*(?:fps|hz)|(?:fps|hz)\s*[=:]?\s*60(?:\.0)?)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex FpsAssignment = new(
        @"\b\w*Fps\w*\s*=\s*-?[0-9]",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    // A numeric literal assigned to a measurement-named member, either directly
    // (`x = 12`) or through an auto-property accessor block (`x { get; set; } = 12`).
    private static readonly Regex MetricLiteral = new(
        @"\b(?:Latency|Throughput|Vram|GpuTemp|Temperature|Percent|Score|Fitness|Salience|PassRate|TokPerSec|TokensPerSec|Utilization|FrameMs|Epoch|PlasmaQ)\w*\s*(?:\{[^}]*\}\s*)?(?:=>|=)\s*-?[0-9]+(?:\.[0-9]+)?[fFdD]?\s*(?:[;,)]|$)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex CountLiteral = new(
        @"\b(?:Total|Active|Armed|Verified|Filled|Blocked|Impacted|Consumed|Samples|Count|Admissible|NoData|Sum)\w*\s*(?:\{[^}]*\}\s*)?(?:=>|=)\s*[1-9][0-9]*\s*(?:[;,)]|$)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex MeasurementString = new(
        "\"[^\"]*[0-9]+(?:\\.[0-9]+)?\\s*(?:ms|fps|hz|MB|MiB|GB|%|tok/s|tokens/s|nodes|rows|frames)[^\"]*\"",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex NonDeterministicSeed = new(
        @"\bnew\s+Random\s*\(|\bRandom\.Shared\b",
        RegexOptions.Compiled);

    private static readonly string[] MetricLineExclusions =
    {
        "const ", "Max", "Min", "Budget", "Threshold", "Limit", "Clamp", "Interval",
        "Period", "Timeout", "Hops", "Cycles", "Len", "Length", "Seq", "Index",
        "Countdown", "Window", "Slots", "Capacity", "Version", "Abi", "Port"
    };

    private static readonly string[] StringLineExclusions =
    {
        "NODATA", "SOURCE", "{", "sha", "SHA", "hex", "v1", "0x"
    };

    private static string[] MetricWords =
    {
        "Fps", "Hz", "Latency", "Throughput", "Rate", "Percent", "Score", "Fitness",
        "Salience", "Temp", "Vram", "MiB", "Ms", "Millis", "Tokens", "TokPerSec",
        "Tps", "Util", "Load", "Total", "Active", "Armed", "Verified", "Filled",
        "Blocked", "Impacted", "Consumed", "Samples", "Count", "Epoch", "Sum",
        "Frames", "Wip", "PlasmaQ", "Admissible", "NoData", "Nodes"
    };

    private static string[] MetricNameExclusions =
    {
        "Max", "Min", "Budget", "Threshold", "Limit", "Interval", "Period", "Timeout",
        "Hops", "Cycles", "Len", "Length", "Seq", "Index", "Countdown", "Window",
        "Slots", "Capacity", "Version", "Port", "Paused", "Options", "Summary",
        "Text", "Path", "Status", "Glyph", "Label"
    };

    private static readonly (string Type, string Property)[] StaticGrammarCollections =
    {
        ("OperatorSideChatViewModel", "Intents"),
        ("OnboardingSpinoutViewModel", "AvailableLanguagePacks"),
        ("PhaseDagEditorViewModel", "Phases")
    };

    private static IReadOnlyList<Violation> ScanSource(string file, string text)
    {
        var hits = new List<Violation>();
        bool inBlock = false;
        string[] lines = text.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string code = StripComments(lines[i], ref inBlock);
            if (string.IsNullOrWhiteSpace(code))
            {
                continue;
            }
            int line = i + 1;
            // Identifier rules run on code with string literals blanked, so a
            // message like "rate=0.5" is never mistaken for a metric assignment.
            string codeOnly = BlankStrings(code);

            if (FrameRateLiteral.IsMatch(code) || FpsAssignment.IsMatch(codeOnly))
            {
                hits.Add(new Violation("literal-fps", file, line, code));
            }
            if (MetricLiteral.IsMatch(codeOnly) && !Excluded(code, MetricLineExclusions))
            {
                hits.Add(new Violation("metric-literal", file, line, code));
            }
            if (CountLiteral.IsMatch(codeOnly) && !Excluded(code, MetricLineExclusions))
            {
                hits.Add(new Violation("count-literal", file, line, code));
            }
            if (codeOnly.Contains("GetHashCode(", StringComparison.Ordinal))
            {
                hits.Add(new Violation("gethashcode-signature", file, line, code));
            }
            if (NonDeterministicSeed.IsMatch(codeOnly))
            {
                hits.Add(new Violation("nondeterministic-seed", file, line, code));
            }
            if (!Excluded(code, StringLineExclusions))
            {
                foreach (Match match in MeasurementString.Matches(code))
                {
                    hits.Add(new Violation("measurement-string", file, line, match.Value));
                }
            }
        }
        return hits;
    }

    private static bool Excluded(string code, IEnumerable<string> exclusions) =>
        exclusions.Any(word => code.Contains(word, StringComparison.Ordinal));

    /// <summary>Replaces every string literal (quotes included) with spaces so
    /// identifier-shaped rules cannot match text that an operator merely sees.</summary>
    private static string BlankStrings(string code)
    {
        var sb = new StringBuilder(code.Length);
        bool inString = false;
        bool escape = false;
        foreach (char c in code)
        {
            if (inString)
            {
                sb.Append(' ');
                if (escape) escape = false;
                else if (c == '\\') escape = true;
                else if (c == '"') inString = false;
                continue;
            }
            if (c == '"')
            {
                inString = true;
                sb.Append(' ');
                continue;
            }
            sb.Append(c);
        }
        return sb.ToString();
    }

    private static string StripComments(string line, ref bool inBlock)
    {
        var sb = new StringBuilder(line.Length);
        bool inString = false;
        bool inChar = false;
        bool escape = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (inBlock)
            {
                if (c == '*' && i + 1 < line.Length && line[i + 1] == '/')
                {
                    inBlock = false;
                    i++;
                }
                continue;
            }
            if (inString)
            {
                sb.Append(c);
                if (escape) escape = false;
                else if (c == '\\') escape = true;
                else if (c == '"') inString = false;
                continue;
            }
            if (inChar)
            {
                sb.Append(c);
                if (escape) escape = false;
                else if (c == '\\') escape = true;
                else if (c == '\'') inChar = false;
                continue;
            }
            if (c == '"') { inString = true; sb.Append(c); continue; }
            if (c == '\'') { inChar = true; sb.Append(c); continue; }
            if (c == '/' && i + 1 < line.Length && line[i + 1] == '/') break;
            if (c == '/' && i + 1 < line.Length && line[i + 1] == '*') { inBlock = true; i++; continue; }
            sb.Append(c);
        }
        return sb.ToString();
    }

    // ========================================================================
    // HELPERS
    // ========================================================================

    private static IEnumerable<PanelViewModelBase> ConstructPanels(string scratch)
    {
        static string Submit(string _) => "NODATA:submit-unavailable";
        string absent = Path.Combine(scratch, "absent");

        yield return new FleetCockpitViewModel(Submit);
        yield return new PhaseDagEditorViewModel(Submit);
        yield return new AllSeeingEyeTostViewModel(Submit);
        yield return new TaskQueueReplayViewModel(Submit);
        yield return new OperatorSideChatViewModel(_ => "NODATA:test-resolver");
        yield return new MissionSsotEditorViewModel(Submit);
        yield return new DysonKgInspectorViewModel(Submit, (_, _) => Array.Empty<uint>());
        yield return new CognitiveBrainViewModel(Submit);
        yield return new AntiSabotageFortressViewModel(Submit);
        yield return new OnboardingSpinoutViewModel(Submit);
        yield return new CapabilityDashboardViewModel();
        yield return new MagExplorerViewModel();
        yield return new ReceiptReplayViewModel();
        yield return new ChatControllerViewModel(Path.Combine(absent, "conductor_intents.jsonl"));
        yield return new SnapshotPanelsViewModel();
        yield return new SelfEvolutionViewModel();
        yield return new OperatorInboxViewModel(Path.Combine(absent, "operator_inbox.db"));
        yield return new CockpitKgBridgeViewModel();
    }

    private static void AssertChip(string chip, string name)
    {
        Assert.False(string.IsNullOrWhiteSpace(chip), $"{name}: SourceChip is empty");
        string token = PanelViewModelBase.ChipToken(chip);
        Assert.True(token is "LIVE" or "STALE" or "NODATA" or "ERROR",
            $"{name}: SourceChip '{chip}' is not one of LIVE|STALE|NODATA|ERROR");
        Assert.StartsWith(token, chip, StringComparison.Ordinal);
    }

    private static bool IsObservableCollection(Type type) =>
        type.IsGenericType && type.GetGenericTypeDefinition() == typeof(ObservableCollection<>);

    private static bool IsNumeric(Type type) =>
        type == typeof(int) || type == typeof(uint) || type == typeof(long) ||
        type == typeof(ulong) || type == typeof(double) || type == typeof(float) ||
        type == typeof(decimal) || type == typeof(short) || type == typeof(ushort);

    private static bool IsMeasurementName(string name)
    {
        if (MetricNameExclusions.Any(word => name.Contains(word, StringComparison.Ordinal)))
        {
            return false;
        }
        return MetricWords.Any(word => name.Contains(word, StringComparison.Ordinal));
    }

    private static CyberTelemetryFrame Frame(ulong lamport, uint eventKind) => new()
    {
        LamportSeq = lamport,
        TsNs = lamport * 1_000_000UL,
        EventKind = eventKind,
        SourceCid = 11,
        TargetCid = 22,
        Flags = 0,
        MetricQ16 = 1 << 16,
        PayloadOffset = 0,
        PayloadLen = 0,
        Crc32c = 0
    };

    private static void CreateOperatorInbox(
        string path,
        params (string Id, string Text, string Project, long Priority, long AskedNs, string State)[] rows)
    {
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Pooling = false
        }.ToString();
        using var connection = new SqliteConnection(connectionString);
        connection.Open();
        using (SqliteCommand create = connection.CreateCommand())
        {
            create.CommandText =
                "CREATE TABLE questions (id TEXT PRIMARY KEY, text TEXT, project TEXT, " +
                "priority INTEGER, asked_ns INTEGER, state TEXT);";
            create.ExecuteNonQuery();
        }
        foreach (var row in rows)
        {
            using SqliteCommand insert = connection.CreateCommand();
            insert.CommandText =
                "INSERT INTO questions (id, text, project, priority, asked_ns, state) " +
                "VALUES ($id, $text, $project, $priority, $asked, $state);";
            insert.Parameters.AddWithValue("$id", row.Id);
            insert.Parameters.AddWithValue("$text", row.Text);
            insert.Parameters.AddWithValue("$project", row.Project);
            insert.Parameters.AddWithValue("$priority", row.Priority);
            insert.Parameters.AddWithValue("$asked", row.AskedNs);
            insert.Parameters.AddWithValue("$state", row.State);
            insert.ExecuteNonQuery();
        }
    }

    private static string NewScratch()
    {
        string dir = Path.Combine("/tmp/opencode/atp", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static string RepoRoot()
    {
        foreach (AssemblyMetadataAttribute metadata in
                 typeof(CockpitTruthTests).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>())
        {
            if (metadata.Key == "RepoRoot" && !string.IsNullOrWhiteSpace(metadata.Value))
            {
                return metadata.Value;
            }
        }
        return Environment.CurrentDirectory;
    }
}
