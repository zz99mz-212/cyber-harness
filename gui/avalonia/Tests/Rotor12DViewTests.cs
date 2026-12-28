using System;
using System.Collections.Generic;
using System.IO;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using CyberMissionControl.Controls;
using SkiaSharp;
using Xunit;
using Xunit.Abstractions;

namespace CyberMissionControl.Tests;

/// <summary>Deterministic synthetic covariance windows shared by both test classes.</summary>
internal static class Rotor12DFixtures
{
    public const int Dimensions = 12;

    /// <summary>
    /// A <paramref name="dim"/>-dimensional isotropic covariance (all nonzero eigenvalues
    /// equal 1) embedded in 12-D through a rotated orthonormal basis. Its participation
    /// ratio is exactly <paramref name="dim"/> - never 12.
    /// </summary>
    public static double[] EmbeddedSubspace(int dim)
    {
        var basis = new double[dim][];
        for (int k = 0; k < dim; k++)
        {
            var vector = new double[Dimensions];
            for (int a = 0; a < Dimensions; a++)
            {
                vector[a] = Math.Sin((k + 1) * (a + 1) * 0.7) + (a == k ? 1.0 : 0.0);
            }
            for (int previous = 0; previous < k; previous++)
            {
                double dot = 0.0;
                for (int a = 0; a < Dimensions; a++)
                {
                    dot += vector[a] * basis[previous][a];
                }
                for (int a = 0; a < Dimensions; a++)
                {
                    vector[a] -= dot * basis[previous][a];
                }
            }
            double norm = 0.0;
            for (int a = 0; a < Dimensions; a++)
            {
                norm += vector[a] * vector[a];
            }
            norm = Math.Sqrt(norm);
            for (int a = 0; a < Dimensions; a++)
            {
                vector[a] /= norm;
            }
            basis[k] = vector;
        }

        var covariance = new double[Dimensions * Dimensions];
        for (int k = 0; k < dim; k++)
        {
            for (int a = 0; a < Dimensions; a++)
            {
                for (int b = 0; b < Dimensions; b++)
                {
                    covariance[(a * Dimensions) + b] += basis[k][a] * basis[k][b];
                }
            }
        }
        return covariance;
    }

    /// <summary>Isotropic 12-D covariance: twelve equal eigenvalues.</summary>
    public static double[] Isotropic(double variance)
    {
        var covariance = new double[Dimensions * Dimensions];
        for (int i = 0; i < Dimensions; i++)
        {
            covariance[(i * Dimensions) + i] = variance;
        }
        return covariance;
    }

    /// <summary>Rank-1 covariance v v^T for a deterministic non-axis-aligned v.</summary>
    public static double[] RankOne()
    {
        var vector = new double[Dimensions];
        double norm = 0.0;
        for (int a = 0; a < Dimensions; a++)
        {
            vector[a] = Math.Cos((a + 1) * 0.37) + (a % 3) - 1.0;
            norm += vector[a] * vector[a];
        }
        norm = Math.Sqrt(norm);
        var covariance = new double[Dimensions * Dimensions];
        for (int a = 0; a < Dimensions; a++)
        {
            for (int b = 0; b < Dimensions; b++)
            {
                covariance[(a * Dimensions) + b] = vector[a] * vector[b] / (norm * norm);
            }
        }
        return covariance;
    }
}

public sealed class Rotor12DMathTests
{
    private const double Tolerance = 0.25;

    private static bool WithinTolerance(double measured, double expected) =>
        Math.Abs(measured - expected) <= Tolerance;

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    public void Embedded2DOr3D_RecoversItsDimension_AndNeverClaimsTwelve(int dim)
    {
        double participation = Rotor12DView.ComputeParticipationRatio12(
            Rotor12DFixtures.EmbeddedSubspace(dim));

        Assert.False(double.IsNaN(participation));
        Assert.InRange(participation, dim - Tolerance, dim + Tolerance);
        Assert.False(WithinTolerance(participation, 12.0));
    }

    [Fact]
    public void Isotropic12D_RecoversTwelve()
    {
        double participation = Rotor12DView.ComputeParticipationRatio12(
            Rotor12DFixtures.Isotropic(3.0));

        Assert.InRange(participation, 12.0 - Tolerance, 12.0 + Tolerance);
    }

    [Fact]
    public void RankOne_RecoversOne()
    {
        double participation = Rotor12DView.ComputeParticipationRatio12(
            Rotor12DFixtures.RankOne());

        Assert.InRange(participation, 1.0 - Tolerance, 1.0 + Tolerance);
    }

    [Fact]
    public void ShortWindow_IsTypedNoData_NeverAZeroOrAGuess()
    {
        Assert.True(double.IsNaN(Rotor12DView.ComputeParticipationRatio12(ReadOnlySpan<double>.Empty)));
        Assert.True(double.IsNaN(Rotor12DView.ComputeParticipationRatio12(new double[143])));
    }

    [Fact]
    public void ZeroVariance_IsTypedNoData()
    {
        Assert.True(double.IsNaN(Rotor12DView.ComputeParticipationRatio12(new double[144])));
    }

    /// <summary>
    /// Non-vacuity receipt: a constant-12 implementation cannot pass the 2-D or 3-D
    /// assertions above, because 12 lies outside both +/-0.25 bands.
    /// </summary>
    [Fact]
    public void NonVacuity_ConstantTwelve_IsRejectedForEmbedded2DAnd3D()
    {
        Assert.False(WithinTolerance(12.0, 2.0));
        Assert.False(WithinTolerance(12.0, 3.0));
        Assert.True(WithinTolerance(12.0, 12.0));
    }
}

[Collection("HeadlessVisionQa")]
public sealed class Rotor12DRenderTests
{
    private readonly HeadlessAvaloniaFixture _fixture;
    private readonly ITestOutputHelper _output;

    public Rotor12DRenderTests(HeadlessAvaloniaFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _output = output;
    }

    [Fact]
    public void Render_Headless_NonBlank_Deterministic_AndZeroAllocSteadyState()
    {
        _fixture.Run(() =>
        {
            var view = new Rotor12DView
            {
                Width = 480,
                Height = 240,
                Covariance12x12 = Rotor12DFixtures.EmbeddedSubspace(3),
            };
            view.Measure(new Size(480, 240));
            view.Arrange(new Rect(0, 0, 480, 240));

            using var target = new RenderTargetBitmap(new PixelSize(480, 240), new Vector(96, 96));
            target.Render(view); // cold: JIT + cached badge layout
            double first = view.MeasuredParticipationRatio;
            target.Render(view); // steady state
            double second = view.MeasuredParticipationRatio;
            long steadyAllocated = view.LastRenderAllocatedBytes;
            int trailFrames = view.LastRenderTrailFrames;

            using var stream = new MemoryStream();
            target.Save(stream);
            stream.Position = 0;
            using SKBitmap? decoded = SKBitmap.Decode(stream);
            Assert.NotNull(decoded);

            var colours = new HashSet<uint>();
            for (int y = 0; y < decoded!.Height; y++)
            {
                for (int x = 0; x < decoded.Width; x++)
                {
                    colours.Add((uint)decoded.GetPixel(x, y));
                }
            }

            _output.WriteLine(
                $"Rotor12DView: {decoded.Width}x{decoded.Height}, {colours.Count} distinct colours, " +
                $"PR={second:F6}, badge='{view.DimensionBadge}', trailFrames={trailFrames}, " +
                $"steadyRenderAllocatedBytes={steadyAllocated}, renders={view.RenderCount}");

            Assert.True(colours.Count >= 3, $"only {colours.Count} distinct colours - the view rendered blank");
            Assert.Equal(first, second); // identical covariance -> bit-identical PR
            Assert.InRange(second, 2.75, 3.25);
            Assert.Equal(Rotor12DView.TrailFrames, trailFrames);
            Assert.Equal(0, steadyAllocated);
        });
    }

    [Fact]
    public void Lifecycle_HiddenPausesTrail_AndReducedMotionCollapsesIt()
    {
        _fixture.Run(() =>
        {
            var view = new Rotor12DView
            {
                Width = 480,
                Height = 240,
                Covariance12x12 = Rotor12DFixtures.EmbeddedSubspace(2),
            };
            var window = new Window { Width = 500, Height = 300, Content = view };
            window.Show();
            Dispatcher.UIThread.RunJobs();

            using var target = new RenderTargetBitmap(new PixelSize(480, 240), new Vector(96, 96));

            target.Render(view);
            Assert.False(view.IsRenderPaused);
            Assert.Equal(Rotor12DView.TrailFrames, view.LastRenderTrailFrames);

            view.ReducedMotion = true;
            target.Render(view);
            Assert.Equal(1, view.LastRenderTrailFrames);

            view.IsVisible = false;
            Dispatcher.UIThread.RunJobs();
            Assert.True(view.IsRenderPaused);
            target.Render(view);
            Assert.Equal(0, view.LastRenderTrailFrames);

            window.Close();
            Dispatcher.UIThread.RunJobs();
        });
    }

    [Fact]
    public void NoCovariance_ReportsNoDataBadge()
    {
        _fixture.Run(() =>
        {
            var view = new Rotor12DView { Width = 320, Height = 160 };
            view.Measure(new Size(320, 160));
            view.Arrange(new Rect(0, 0, 320, 160));
            using var target = new RenderTargetBitmap(new PixelSize(320, 160), new Vector(96, 96));

            target.Render(view);

            Assert.True(double.IsNaN(view.MeasuredParticipationRatio));
            Assert.Equal("dim NODATA", view.DimensionBadge);
        });
    }
}
