using System;
using System.IO;
using System.Linq;
using System.Reflection;
using CyberMissionControl.Controls;
using CyberMissionControl.ViewModels;
using Xunit;

namespace CyberMissionControl.Tests;

// ============================================================================
// CW_31_36 (panel half) - the four glass-box inspector panels are file-backed:
// a real artifact yields a LIVE chip and real rows; an absent artifact yields a
// typed NODATA chip and no rows. Nothing is fabricated in either direction.
// ============================================================================
public sealed class GlassBoxPanelsTests
{
    private static string RepoRoot
    {
        get
        {
            AssemblyMetadataAttribute? metadata = typeof(GlassBoxPanelsTests).Assembly
                .GetCustomAttributes<AssemblyMetadataAttribute>()
                .FirstOrDefault(m => m.Key == "RepoRoot");
            Assert.NotNull(metadata);
            return metadata!.Value!;
        }
    }

    private static string ScratchDirectory()
    {
        string root = Directory.Exists("/tmp/opencode") ? "/tmp/opencode" : Path.GetTempPath();
        string directory = Path.Combine(root, "p31l134_glassbox_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        return directory;
    }

    [Fact]
    public void RealRepo_EachPanelChipMatchesItsBackingFilePresence()
    {
        string root = RepoRoot;

        var fleet = FleetInspectorViewModel.FromRoot(root);
        AssertChipMatchesFile(fleet.SourceChip, root, GlassBoxPaths.CockpitSnapshot);
        if (File.Exists(GlassBoxPaths.FullPath(root, GlassBoxPaths.CockpitSnapshot)))
        {
            Assert.DoesNotContain("NODATA", fleet.ActiveLaneSummary, StringComparison.Ordinal);
            Assert.False(string.IsNullOrWhiteSpace(fleet.LanesEmptyText));
        }

        var iso = ModelIsoDashboardViewModel.FromRoot(root);
        AssertChipMatchesFile(iso.SourceChip, root, GlassBoxPaths.CertifyReceipt);
        if (File.Exists(GlassBoxPaths.FullPath(root, GlassBoxPaths.CertifyReceipt)))
        {
            Assert.NotEmpty(iso.Models);
            Assert.DoesNotContain("NODATA", iso.Summary, StringComparison.Ordinal);
        }

        var frontier = FrontierArenaViewModel.FromRoot(root);
        AssertChipMatchesFile(frontier.SourceChip, root, GlassBoxPaths.FrontierBars);
        if (File.Exists(GlassBoxPaths.FullPath(root, GlassBoxPaths.FrontierBars)))
        {
            Assert.NotEmpty(frontier.Engines);
        }

        var immune = ImmuneConsoleViewModel.FromRoot(root);
        AssertChipMatchesFile(immune.SourceChip, root, GlassBoxPaths.CertifyReceipt);
        if (File.Exists(GlassBoxPaths.FullPath(root, GlassBoxPaths.CertifyReceipt)))
        {
            Assert.NotEmpty(immune.Rows);
            Assert.DoesNotContain("NODATA", immune.CanaryCatchText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void AbsentRoot_AllPanelsAreTypedNoData_AndFabricateNothing()
    {
        string scratch = ScratchDirectory();
        try
        {
            var fleet = FleetInspectorViewModel.FromRoot(scratch);
            Assert.Equal("NODATA", PanelViewModelBase.ChipToken(fleet.SourceChip));
            Assert.Empty(fleet.Lanes);
            Assert.Equal("NODATA:no-fleet-lanes", fleet.LanesEmptyText);
            Assert.StartsWith("NODATA", fleet.ActiveLaneSummary, StringComparison.Ordinal);
            Assert.StartsWith("CMBEI: NODATA", fleet.CmbeiScoreText, StringComparison.Ordinal);

            var iso = ModelIsoDashboardViewModel.FromRoot(scratch);
            Assert.Equal("NODATA", PanelViewModelBase.ChipToken(iso.SourceChip));
            Assert.Empty(iso.Models);
            Assert.Equal("NODATA:no-model-iso-rows", iso.ModelsEmptyText);
            Assert.StartsWith("NODATA", iso.Summary, StringComparison.Ordinal);

            var frontier = FrontierArenaViewModel.FromRoot(scratch);
            Assert.Equal("NODATA", PanelViewModelBase.ChipToken(frontier.SourceChip));
            Assert.Empty(frontier.Engines);
            Assert.StartsWith("NODATA", frontier.ArenaSummary, StringComparison.Ordinal);
            Assert.Contains("NODATA", frontier.ActiveEngineText, StringComparison.Ordinal);

            var immune = ImmuneConsoleViewModel.FromRoot(scratch);
            Assert.Equal("NODATA", PanelViewModelBase.ChipToken(immune.SourceChip));
            Assert.Empty(immune.Rows);
            Assert.StartsWith("NODATA", immune.Summary, StringComparison.Ordinal);
            Assert.Contains("NODATA", immune.CanaryCatchText, StringComparison.Ordinal);
            Assert.Contains("NODATA", immune.AuditSummaryText, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(scratch, recursive: true);
        }
    }

    [Fact]
    public void MalformedReceipt_IsTypedNoData_NotAnException()
    {
        string scratch = ScratchDirectory();
        try
        {
            string dir = Path.Combine(scratch, ".cyber", "certify-v2");
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "receipt.json"), "{ this is not json");

            CertifyReceipt receipt = CertifyReceipt.Read(scratch);
            Assert.Equal(CertifyReceipt.NodataParseError, receipt.State);

            var iso = ModelIsoDashboardViewModel.FromRoot(scratch);
            Assert.Equal("NODATA", PanelViewModelBase.ChipToken(iso.SourceChip));
            Assert.Empty(iso.Models);

            var immune = ImmuneConsoleViewModel.FromRoot(scratch);
            Assert.Equal("NODATA", PanelViewModelBase.ChipToken(immune.SourceChip));
            Assert.Empty(immune.Rows);
        }
        finally
        {
            Directory.Delete(scratch, recursive: true);
        }
    }

    [Fact]
    public void MalformedFrontierBars_YieldsNoRows_NotInventedEngines()
    {
        string scratch = ScratchDirectory();
        try
        {
            string dir = Path.Combine(scratch, ".cyber");
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "frontier_bars.toml"), "this is not a bars table\n");

            FrontierBars bars = FrontierBars.Read(scratch);
            Assert.Equal("LIVE", bars.State); // the file was read...
            Assert.Empty(bars.Bars);          // ...but it contained no [[bars]] table

            var frontier = FrontierArenaViewModel.FromRoot(scratch);
            Assert.Empty(frontier.Engines);
            Assert.Equal("NODATA:no-frontier-engines", frontier.EnginesEmptyText);
        }
        finally
        {
            Directory.Delete(scratch, recursive: true);
        }
    }

    [Fact]
    public void GlassBoxViews_UseCompiledDataTypes_AndNeverOptOut()
    {
        string root = RepoRoot;
        string[] views =
        {
            "FleetInspectorView.axaml",
            "ModelIsoDashboard.axaml",
            "FrontierArenaView.axaml",
            "ImmuneConsoleView.axaml"
        };
        foreach (string view in views)
        {
            string path = Path.Combine(root, "gui", "avalonia", "Controls", view);
            Assert.True(File.Exists(path), path + " is missing");
            string text = File.ReadAllText(path);
            Assert.Contains("x:DataType=", text, StringComparison.Ordinal);
            Assert.DoesNotContain("CompileBindings=\"False\"", text, StringComparison.Ordinal);
        }
    }

    private static void AssertChipMatchesFile(string chip, string root, string relativePath)
    {
        bool exists = File.Exists(GlassBoxPaths.FullPath(root, relativePath));
        string token = PanelViewModelBase.ChipToken(chip);
        Assert.Equal(exists ? "LIVE" : "NODATA", token);
    }
}
