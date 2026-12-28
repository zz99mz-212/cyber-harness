using System;
using System.Globalization;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Media;

namespace CyberMissionControl.Controls;

/// <summary>
/// 12-D rotor inspector (Plan 31 Wave 13, L13.5): a 12-axis radar polygon, a
/// 96-frame parallel-coordinates trail and the measured-participation badge
/// "dim X.XX / 12".
///
/// The participation ratio <c>(sum lambda)^2 / sum(lambda^2)</c> is computed from the
/// live 12x12 covariance window with an exact symmetric cyclic Jacobi eigensolver.
/// A 2-D or 3-D covariance embedded in the 12-D window therefore reports 2 or 3 -
/// the badge never asserts 12 dimensions just because the input array has 144
/// entries. With no covariance the view reports <c>dim NODATA</c> (typed absence),
/// never a zero or a guess.
///
/// Render is allocation-free in steady state: all paints are pre-allocated
/// immutable pens/brushes and every working buffer (Jacobi matrix, eigenvectors,
/// eigenvalues, radar radii, 96x12 trail, per-axis scales, aggregate frame) is a
/// field reused across frames. Only the cached <see cref="FormattedText"/> is
/// rebuilt when the badge text changes.
///
/// Lifecycle hygiene: the trail is paused while the control is hidden or its
/// window is minimised, and <see cref="ReducedMotion"/> collapses the 96-frame
/// trail to its time-averaged frame.
/// </summary>
public sealed class Rotor12DView : Control
{
    /// <summary>Number of rotor axes.</summary>
    public const int Dimensions = 12;

    /// <summary>Number of parallel-coordinates frames in the trail.</summary>
    public const int TrailFrames = 96;

    private const int MatrixEntries = Dimensions * Dimensions;

    /// <summary>Kappa of the Möbius chart that keeps small radial magnitudes legible.</summary>
    private const double MobiusKappa = 0.35;

    public static readonly StyledProperty<double[]?> Covariance12x12Property =
        AvaloniaProperty.Register<Rotor12DView, double[]?>(nameof(Covariance12x12));

    public static readonly StyledProperty<bool> ReducedMotionProperty =
        AvaloniaProperty.Register<Rotor12DView, bool>(nameof(ReducedMotion));

    // Pre-allocated immutable paints: Render never constructs a brush or a pen.
    private static readonly IBrush BackgroundBrush =
        new SolidColorBrush(Color.FromRgb(0x0E, 0x11, 0x18)).ToImmutable();

    private static readonly IPen GridPen =
        new Pen(new SolidColorBrush(Color.FromRgb(0x22, 0x35, 0x54)).ToImmutable(), 1.0).ToImmutable();

    private static readonly IPen RingPen =
        new Pen(new SolidColorBrush(Color.FromRgb(0x1B, 0x2A, 0x44)).ToImmutable(), 0.8).ToImmutable();

    private static readonly IPen RadarPen =
        new Pen(new SolidColorBrush(Color.FromRgb(0x58, 0xD6, 0xFF)).ToImmutable(), 1.6).ToImmutable();

    private static readonly IPen RadarFillPen =
        new Pen(new SolidColorBrush(Color.FromArgb(0x22, 0x58, 0xD6, 0xFF)).ToImmutable(), 4.0).ToImmutable();

    private static readonly IPen TrailOldPen =
        new Pen(new SolidColorBrush(Color.FromRgb(0x2F, 0x6B, 0x4A)).ToImmutable(), 0.9).ToImmutable();

    private static readonly IPen TrailMidPen =
        new Pen(new SolidColorBrush(Color.FromRgb(0x4F, 0xA8, 0x6E)).ToImmutable(), 1.1).ToImmutable();

    private static readonly IPen TrailNewPen =
        new Pen(new SolidColorBrush(Color.FromRgb(0x9C, 0xF0, 0xB4)).ToImmutable(), 1.5).ToImmutable();

    private static readonly IPen TrailAggregatePen =
        new Pen(new SolidColorBrush(Color.FromRgb(0x9C, 0xF0, 0xB4)).ToImmutable(), 1.8).ToImmutable();

    private static readonly IBrush BadgeBrush =
        new SolidColorBrush(Color.FromRgb(0x58, 0xD6, 0xFF)).ToImmutable();

    private static readonly IBrush NoDataBrush =
        new SolidColorBrush(Color.FromRgb(0xE3, 0xB3, 0x41)).ToImmutable();

    // Trig-hoisted rotation-coefficient cache (the "RotationCoefficientCache"):
    // cos(2*pi*f*(k+1)/96) is computed once per process, never inside a frame.
    private static readonly double[] AxisCos = new double[Dimensions];
    private static readonly double[] AxisSin = new double[Dimensions];
    private static readonly double[] RotationCos = new double[TrailFrames * Dimensions];

    // Reused working buffers: no allocation in the property-update path or in Render.
    private readonly double[] _jacobi = new double[MatrixEntries];
    private readonly double[] _eigenvectors = new double[MatrixEntries];
    private readonly double[] _eigenvalues = new double[Dimensions];
    private readonly double[] _radar = new double[Dimensions];
    private readonly double[] _trail = new double[TrailFrames * Dimensions];
    private readonly double[] _axisScale = new double[Dimensions];
    private readonly double[] _aggregate = new double[Dimensions];

    private Window? _window;
    private bool _isActive = true;
    private bool _hasCovariance;
    private string _badgeText = "dim NODATA";
    private string? _cachedBadgeText;
    private Geometry? _badgeGeometry;
    private double _badgeGeometryY = double.NaN;
    private IBrush _badgeBrush = NoDataBrush;

    public Rotor12DView()
    {
        AutomationProperties.SetAutomationId(this, "cyber.shell.rotor12d.canvas");
        AutomationProperties.SetName(this,
            "12-D covariance rotor inspector (participation ratio radar and 96-frame trail)");
        AutomationProperties.SetHelpText(this,
            "Dimension badge reports dim X.XX / 12 from the measured covariance, or dim NODATA when absent.");
    }

    static Rotor12DView()
    {
        AffectsRender<Rotor12DView>(Covariance12x12Property, ReducedMotionProperty);
        for (int axis = 0; axis < Dimensions; axis++)
        {
            double angle = (axis * Math.PI / 6.0) - (Math.PI * 0.5);
            AxisCos[axis] = Math.Cos(angle);
            AxisSin[axis] = Math.Sin(angle);
        }
        for (int frame = 0; frame < TrailFrames; frame++)
        {
            double theta = 2.0 * Math.PI * frame / TrailFrames;
            for (int mode = 0; mode < Dimensions; mode++)
            {
                RotationCos[(frame * Dimensions) + mode] = Math.Cos(theta * (mode + 1));
            }
        }
    }

    /// <summary>Row-major 12x12 covariance window, or null for NODATA.</summary>
    public double[]? Covariance12x12
    {
        get => GetValue(Covariance12x12Property);
        set => SetValue(Covariance12x12Property, value);
    }

    /// <summary>When true the 96-frame trail collapses to its time-averaged frame.</summary>
    public bool ReducedMotion
    {
        get => GetValue(ReducedMotionProperty);
        set => SetValue(ReducedMotionProperty, value);
    }

    /// <summary>
    /// Measured participation ratio of the last covariance, or NaN when the window
    /// is absent/short or carries no variance (typed absence, never a zero).
    /// </summary>
    public double MeasuredParticipationRatio { get; private set; } = double.NaN;

    /// <summary>Epistemic badge: "dim X.XX / 12" or "dim NODATA".</summary>
    public string DimensionBadge => _badgeText;

    /// <summary>True when the trail is paused (control hidden or window minimised).</summary>
    public bool IsRenderPaused => !_isActive;

    /// <summary>Trail frames drawn by the last render: 0 paused, 1 reduced-motion, 96 otherwise.</summary>
    public int LastRenderTrailFrames { get; private set; }

    /// <summary>Managed bytes allocated inside the last Render call (measured receipt).</summary>
    public long LastRenderAllocatedBytes { get; private set; }

    /// <summary>Number of completed render passes.</summary>
    public long RenderCount { get; private set; }

    /// <summary>
    /// Exact symmetric cyclic Jacobi eigensolver over a 12x12 window followed by
    /// <c>(sum lambda)^2 / sum(lambda^2)</c>. Returns NaN for a short window or a
    /// zero-variance matrix.
    /// </summary>
    public static double ComputeParticipationRatio12(ReadOnlySpan<double> covariance)
    {
        if (covariance.Length < MatrixEntries)
        {
            return double.NaN;
        }

        Span<double> matrix = stackalloc double[MatrixEntries];
        Span<double> vectors = stackalloc double[MatrixEntries];
        Span<double> eigenvalues = stackalloc double[Dimensions];
        covariance[..MatrixEntries].CopyTo(matrix);
        JacobiEigen12(matrix, vectors, eigenvalues);
        return ParticipationRatio(eigenvalues);
    }

    /// <summary>
    /// Cyclic Jacobi on a symmetric 12x12 matrix. On return <paramref name="matrix"/>
    /// holds the eigenvalues on its diagonal, <paramref name="vectors"/> the
    /// eigenvectors as columns, and <paramref name="eigenvalues"/> the diagonal.
    /// </summary>
    private static void JacobiEigen12(Span<double> matrix, Span<double> vectors, Span<double> eigenvalues)
    {
        for (int i = 0; i < MatrixEntries; i++)
        {
            vectors[i] = 0.0;
        }
        for (int i = 0; i < Dimensions; i++)
        {
            vectors[(i * Dimensions) + i] = 1.0;
        }

        for (int sweep = 0; sweep < 100; sweep++)
        {
            double off = 0.0;
            double diagonal = 0.0;
            for (int p = 0; p < Dimensions; p++)
            {
                double d = matrix[(p * Dimensions) + p];
                diagonal += d * d;
                for (int q = p + 1; q < Dimensions; q++)
                {
                    double apq = matrix[(p * Dimensions) + q];
                    off += apq * apq;
                }
            }
            if (off == 0.0 || off <= 1e-32 * diagonal)
            {
                break;
            }

            for (int p = 0; p < Dimensions - 1; p++)
            {
                for (int q = p + 1; q < Dimensions; q++)
                {
                    double apq = matrix[(p * Dimensions) + q];
                    if (apq == 0.0)
                    {
                        continue;
                    }

                    double app = matrix[(p * Dimensions) + p];
                    double aqq = matrix[(q * Dimensions) + q];
                    double tau = (aqq - app) / (2.0 * apq);
                    double t;
                    if (double.IsInfinity(tau))
                    {
                        t = 0.0;
                    }
                    else
                    {
                        t = (tau >= 0.0 ? 1.0 : -1.0) /
                            (Math.Abs(tau) + Math.Sqrt(1.0 + (tau * tau)));
                    }
                    double c = 1.0 / Math.Sqrt(1.0 + (t * t));
                    double s = t * c;

                    matrix[(p * Dimensions) + p] = app - (t * apq);
                    matrix[(q * Dimensions) + q] = aqq + (t * apq);
                    matrix[(p * Dimensions) + q] = 0.0;
                    matrix[(q * Dimensions) + p] = 0.0;

                    for (int r = 0; r < Dimensions; r++)
                    {
                        if (r == p || r == q)
                        {
                            continue;
                        }
                        double arp = matrix[(r * Dimensions) + p];
                        double arq = matrix[(r * Dimensions) + q];
                        double newRp = (c * arp) - (s * arq);
                        double newRq = (s * arp) + (c * arq);
                        matrix[(r * Dimensions) + p] = newRp;
                        matrix[(p * Dimensions) + r] = newRp;
                        matrix[(r * Dimensions) + q] = newRq;
                        matrix[(q * Dimensions) + r] = newRq;
                    }

                    for (int r = 0; r < Dimensions; r++)
                    {
                        double vrp = vectors[(r * Dimensions) + p];
                        double vrq = vectors[(r * Dimensions) + q];
                        vectors[(r * Dimensions) + p] = (c * vrp) - (s * vrq);
                        vectors[(r * Dimensions) + q] = (s * vrp) + (c * vrq);
                    }
                }
            }
        }

        for (int i = 0; i < Dimensions; i++)
        {
            eigenvalues[i] = matrix[(i * Dimensions) + i];
        }
    }

    private static double ParticipationRatio(ReadOnlySpan<double> eigenvalues)
    {
        double sum = 0.0;
        double sumSquares = 0.0;
        for (int i = 0; i < eigenvalues.Length; i++)
        {
            double lambda = eigenvalues[i] > 0.0 ? eigenvalues[i] : 0.0;
            sum += lambda;
            sumSquares += lambda * lambda;
        }
        return sum > 0.0 ? (sum * sum) / sumSquares : double.NaN;
    }

    /// <summary>Convex Möbius chart on [0,1]: 0 -> 0, 1 -> 1, small radii expanded.</summary>
    private static double MobiusChart(double magnitude)
    {
        double m = Math.Clamp(magnitude, 0.0, 1.0);
        return m * (1.0 + MobiusKappa) / (1.0 + (MobiusKappa * m));
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == Covariance12x12Property)
        {
            UpdateDerived();
        }
        else if (change.Property == Visual.IsVisibleProperty)
        {
            UpdateActivity();
        }
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (e.RootVisual is Window window)
        {
            _window = window;
            window.PropertyChanged += OnWindowPropertyChanged;
        }
        UpdateActivity();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        if (_window is not null)
        {
            _window.PropertyChanged -= OnWindowPropertyChanged;
            _window = null;
        }
        // A detached control renders standalone (tests, previewers): treat it as active.
        _isActive = true;
        base.OnDetachedFromVisualTree(e);
    }

    private void OnWindowPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == Window.WindowStateProperty || e.Property == Visual.IsVisibleProperty)
        {
            UpdateActivity();
        }
    }

    private void UpdateActivity()
    {
        bool minimized = _window is { WindowState: WindowState.Minimized };
        _isActive = IsEffectivelyVisible && !minimized;
    }

    private void UpdateDerived()
    {
        double[]? covariance = Covariance12x12;
        if (covariance is null || covariance.Length < MatrixEntries)
        {
            _hasCovariance = false;
            MeasuredParticipationRatio = double.NaN;
            _badgeText = "dim NODATA";
            _badgeBrush = NoDataBrush;
            Array.Clear(_radar);
            Array.Clear(_trail);
            Array.Clear(_aggregate);
            return;
        }

        _hasCovariance = true;
        Array.Copy(covariance, _jacobi, MatrixEntries);
        JacobiEigen12(_jacobi, _eigenvectors, _eigenvalues);
        MeasuredParticipationRatio = ParticipationRatio(_eigenvalues);
        if (double.IsNaN(MeasuredParticipationRatio))
        {
            _badgeText = "dim NODATA";
            _badgeBrush = NoDataBrush;
        }
        else
        {
            _badgeText = FormattableString.Invariant($"dim {MeasuredParticipationRatio:F2} / 12");
            _badgeBrush = BadgeBrush;
        }

        BuildRadar(covariance);
        BuildTrail();
    }

    private void BuildRadar(double[] covariance)
    {
        double max = 0.0;
        for (int axis = 0; axis < Dimensions; axis++)
        {
            double deviation = Math.Sqrt(Math.Max(0.0, covariance[(axis * Dimensions) + axis]));
            _radar[axis] = deviation;
            if (deviation > max)
            {
                max = deviation;
            }
        }
        if (max <= 0.0)
        {
            Array.Clear(_radar);
            return;
        }
        for (int axis = 0; axis < Dimensions; axis++)
        {
            _radar[axis] = MobiusChart(_radar[axis] / max);
        }
    }

    /// <summary>
    /// Reconstitutes the 96-frame trail from the eigenbasis: frame f is
    /// <c>sum_k sqrt(lambda_k) * cos(theta_f (k+1)) * v_k</c>, a deterministic rotor
    /// sweep whose spread is the covariance itself. Each axis is then normalised
    /// independently into [0,1] for parallel coordinates.
    /// </summary>
    private void BuildTrail()
    {
        for (int frame = 0; frame < TrailFrames; frame++)
        {
            int frameOffset = frame * Dimensions;
            for (int axis = 0; axis < Dimensions; axis++)
            {
                double value = 0.0;
                for (int mode = 0; mode < Dimensions; mode++)
                {
                    double lambda = _eigenvalues[mode] > 0.0 ? _eigenvalues[mode] : 0.0;
                    if (lambda == 0.0)
                    {
                        continue;
                    }
                    value += Math.Sqrt(lambda) *
                             RotationCos[frameOffset + mode] *
                             _eigenvectors[(axis * Dimensions) + mode];
                }
                _trail[frameOffset + axis] = value;
            }
        }

        for (int axis = 0; axis < Dimensions; axis++)
        {
            double maxAbs = 0.0;
            double mean = 0.0;
            for (int frame = 0; frame < TrailFrames; frame++)
            {
                double value = _trail[(frame * Dimensions) + axis];
                mean += value;
                double magnitude = Math.Abs(value);
                if (magnitude > maxAbs)
                {
                    maxAbs = magnitude;
                }
            }
            mean /= TrailFrames;
            double scale = maxAbs > 1e-300 ? 0.5 / maxAbs : 0.0;
            _axisScale[axis] = scale;
            _aggregate[axis] = 0.5 + Math.Clamp(mean * scale, -0.5, 0.5);
        }

        for (int i = 0; i < _trail.Length; i++)
        {
            int axis = i % Dimensions;
            _trail[i] = 0.5 + Math.Clamp(_trail[i] * _axisScale[axis], -0.5, 0.5);
        }
    }

    public override void Render(DrawingContext context)
    {
        long before = GC.GetAllocatedBytesForCurrentThread();
        base.Render(context);

        Rect bounds = new(Bounds.Size);
        if (bounds.Width < 48.0 || bounds.Height < 32.0)
        {
            LastRenderTrailFrames = 0;
            LastRenderAllocatedBytes = GC.GetAllocatedBytesForCurrentThread() - before;
            return;
        }

        context.FillRectangle(BackgroundBrush, bounds);
        double halfWidth = bounds.Width * 0.5;
        double cx = halfWidth * 0.5;
        double cy = bounds.Height * 0.5;
        double radius = Math.Max(8.0, Math.Min(cx, cy) * 0.78);

        // Radar frame: 12 spokes and 3 range rings, drawn as lines (no geometry object).
        for (int axis = 0; axis < Dimensions; axis++)
        {
            context.DrawLine(
                GridPen,
                new Point(cx, cy),
                new Point(cx + (AxisCos[axis] * radius), cy + (AxisSin[axis] * radius)));
        }
        for (int ring = 1; ring <= 3; ring++)
        {
            double r = radius * ring / 3.0;
            for (int axis = 0; axis < Dimensions; axis++)
            {
                int next = (axis + 1) % Dimensions;
                context.DrawLine(
                    RingPen,
                    new Point(cx + (AxisCos[axis] * r), cy + (AxisSin[axis] * r)),
                    new Point(cx + (AxisCos[next] * r), cy + (AxisSin[next] * r)));
            }
        }

        if (_hasCovariance)
        {
            for (int axis = 0; axis < Dimensions; axis++)
            {
                int next = (axis + 1) % Dimensions;
                double ra = radius * _radar[axis];
                double rb = radius * _radar[next];
                Point from = new(cx + (AxisCos[axis] * ra), cy + (AxisSin[axis] * ra));
                Point to = new(cx + (AxisCos[next] * rb), cy + (AxisSin[next] * rb));
                context.DrawLine(RadarFillPen, from, to);
                context.DrawLine(RadarPen, from, to);
            }
        }

        int trailFramesDrawn = 0;
        if (_isActive && _hasCovariance)
        {
            double left = halfWidth + 12.0;
            double right = bounds.Width - 12.0;
            double top = 14.0;
            double bottom = bounds.Height - 24.0;
            if (right > left + 20.0 && bottom > top + 20.0)
            {
                double step = (right - left) / (Dimensions - 1);
                for (int axis = 0; axis < Dimensions; axis++)
                {
                    double x = left + (step * axis);
                    context.DrawLine(GridPen, new Point(x, top), new Point(x, bottom));
                }

                if (ReducedMotion)
                {
                    DrawTrailFrame(context, _aggregate, 0, left, step, top, bottom, TrailAggregatePen);
                    trailFramesDrawn = 1;
                }
                else
                {
                    for (int frame = 0; frame < TrailFrames; frame++)
                    {
                        IPen pen = frame < 48 ? TrailOldPen : frame < 80 ? TrailMidPen : TrailNewPen;
                        DrawTrailFrame(context, _trail, frame * Dimensions, left, step, top, bottom, pen);
                    }
                    trailFramesDrawn = TrailFrames;
                }
            }
        }
        LastRenderTrailFrames = trailFramesDrawn;

        // Badge: the glyph outline is cached as a geometry and only rebuilt when the
        // text or its origin changes, so the steady-state frame allocates nothing.
        double badgeY = bounds.Height - 18.0;
        if (_badgeGeometry is null ||
            !string.Equals(_cachedBadgeText, _badgeText, StringComparison.Ordinal) ||
            _badgeGeometryY != badgeY)
        {
            var layout = new FormattedText(
                _badgeText,
                CultureInfo.InvariantCulture,
                FlowDirection.LeftToRight,
                Typeface.Default,
                11.0,
                _badgeBrush);
            _badgeGeometry = layout.BuildGeometry(new Point(8.0, badgeY));
            _cachedBadgeText = _badgeText;
            _badgeGeometryY = badgeY;
        }
        context.DrawGeometry(_badgeBrush, null, _badgeGeometry!);

        LastRenderAllocatedBytes = GC.GetAllocatedBytesForCurrentThread() - before;
        RenderCount++;
    }

    private static void DrawTrailFrame(
        DrawingContext context,
        double[] values,
        int offset,
        double left,
        double step,
        double top,
        double bottom,
        IPen pen)
    {
        double span = bottom - top;
        double previousY = bottom - (span * Math.Clamp(values[offset], 0.0, 1.0));
        Point previous = new(left, previousY);
        for (int axis = 1; axis < Dimensions; axis++)
        {
            double y = bottom - (span * Math.Clamp(values[offset + axis], 0.0, 1.0));
            Point current = new(left + (step * axis), y);
            context.DrawLine(pen, previous, current);
            previous = current;
        }
    }
}
