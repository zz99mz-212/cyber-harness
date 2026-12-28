using System;
using System.Threading;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace CyberMissionControl.Controls;

/// <summary>
/// One draw target for the telemetry frame, so the renderer can be exercised by a
/// counting probe (zero-allocation receipt) and by the real <see cref="DrawingContext"/>
/// (pixel receipt) through the exact same code path.
/// </summary>
public interface ITelemetryDrawTarget
{
    void FillRectangle(IBrush brush, Rect rect);

    void DrawLine(IPen pen, Point from, Point to);
}

/// <summary>
/// H115-I-Linux zero-allocation telemetry renderer (Plan 31 L13.4, CW_31_35).
///
/// A fixed 512-sample float ring feeds a render pass that draws a grid, the warn
/// threshold line and the sample polyline using only pre-allocated immutable
/// brushes/pens (<c>ToImmutable()</c> - Avalonia's frozen paint equivalent). The
/// pass performs no heap allocation: no LINQ, no closures, no string formatting,
/// no geometry construction. <see cref="PushSample"/> is the single producer side
/// of the U35 SPMC ring; many consumers may call <see cref="Render"/>.
///
/// Honesty: <see cref="LastRenderAllocatedBytes"/> is a measured receipt, not a
/// claim - it is the thread-local GC allocation delta observed inside the last
/// <see cref="Render"/> call.
/// </summary>
public sealed class ZeroAllocTelemetryCanvas : Control
{
    /// <summary>Fixed ring capacity (power of two, masked indexing).</summary>
    public const int Capacity = 512;

    public static readonly StyledProperty<float> MaxScaleProperty =
        AvaloniaProperty.Register<ZeroAllocTelemetryCanvas, float>(nameof(MaxScale), 100.0f);

    public static readonly StyledProperty<float> WarnThresholdProperty =
        AvaloniaProperty.Register<ZeroAllocTelemetryCanvas, float>(nameof(WarnThreshold), 72.0f);

    public static readonly StyledProperty<float> GridSpacingProperty =
        AvaloniaProperty.Register<ZeroAllocTelemetryCanvas, float>(nameof(GridSpacing), 32.0f);

    // Pre-allocated immutable paints. Render never constructs a brush or a pen.
    private static readonly IBrush BackgroundBrush =
        new SolidColorBrush(Color.FromRgb(0x12, 0x15, 0x1D)).ToImmutable();

    private static readonly IPen GridPen =
        new Pen(new SolidColorBrush(Color.FromRgb(0x2A, 0x32, 0x42)).ToImmutable(), 1.0).ToImmutable();

    private static readonly IPen TracePen =
        new Pen(new SolidColorBrush(Color.FromRgb(0x38, 0xD2, 0xF2)).ToImmutable(), 1.75).ToImmutable();

    private static readonly IPen WarnPen =
        new Pen(new SolidColorBrush(Color.FromRgb(0xF5, 0xA8, 0x28)).ToImmutable(), 1.0).ToImmutable();

    private static readonly IPen FramePen =
        new Pen(new SolidColorBrush(Color.FromRgb(0x3A, 0x46, 0x5C)).ToImmutable(), 1.0).ToImmutable();

    private readonly float[] _ring = new float[Capacity];
    private int _head;
    private int _count;

    static ZeroAllocTelemetryCanvas()
    {
        AffectsRender<ZeroAllocTelemetryCanvas>(
            MaxScaleProperty,
            WarnThresholdProperty,
            GridSpacingProperty);
    }

    /// <summary>Value mapped to the top of the canvas.</summary>
    public float MaxScale
    {
        get => GetValue(MaxScaleProperty);
        set => SetValue(MaxScaleProperty, value);
    }

    /// <summary>Warning threshold drawn as a horizontal line.</summary>
    public float WarnThreshold
    {
        get => GetValue(WarnThresholdProperty);
        set => SetValue(WarnThresholdProperty, value);
    }

    /// <summary>Grid pitch in device-independent pixels.</summary>
    public float GridSpacing
    {
        get => GetValue(GridSpacingProperty);
        set => SetValue(GridSpacingProperty, value);
    }

    /// <summary>Samples currently held in the ring (0..<see cref="Capacity"/>).</summary>
    public int SampleCount => Volatile.Read(ref _count);

    /// <summary>Managed bytes allocated by the last <see cref="Render"/> call (measured).</summary>
    public long LastRenderAllocatedBytes { get; private set; }

    /// <summary>Number of completed render passes.</summary>
    public long RenderCount { get; private set; }

    /// <summary>
    /// Single-producer push: writes at the head, publishes the new head, then
    /// invalidates the visual. Consumers only ever read the ring.
    /// </summary>
    public void PushSample(float value)
    {
        int head = _head;
        _ring[head] = value;
        Volatile.Write(ref _head, (head + 1) & (Capacity - 1));
        int count = Volatile.Read(ref _count);
        if (count < Capacity)
        {
            Volatile.Write(ref _count, count + 1);
        }
        InvalidateVisual();
    }

    /// <summary>Push a batch of samples (still a single producer).</summary>
    public void PushSamples(ReadOnlySpan<float> values)
    {
        for (int i = 0; i < values.Length; i++)
        {
            PushSample(values[i]);
        }
    }

    public override void Render(DrawingContext context)
    {
        long before = GC.GetAllocatedBytesForCurrentThread();
        var target = new DrawingContextTarget(context);
        RenderFrame(target, new Rect(Bounds.Size));
        LastRenderAllocatedBytes = GC.GetAllocatedBytesForCurrentThread() - before;
        RenderCount++;
    }

    /// <summary>
    /// The allocation-free frame pass. Public so the zero-allocation receipt can drive
    /// it with a counting <see cref="ITelemetryDrawTarget"/>; production always passes a
    /// <see cref="DrawingContextTarget"/> struct (no boxing, no allocation).
    /// </summary>
    public void RenderFrame<TTarget>(TTarget target, Rect bounds)
        where TTarget : ITelemetryDrawTarget
    {
        double width = bounds.Width;
        double height = bounds.Height;
        if (width <= 2.0 || height <= 2.0)
        {
            return;
        }

        target.FillRectangle(BackgroundBrush, bounds);

        double spacing = GridSpacing;
        if (spacing < 8.0)
        {
            spacing = 8.0;
        }
        for (double x = spacing; x < width; x += spacing)
        {
            target.DrawLine(GridPen, new Point(x, 0.0), new Point(x, height));
        }
        for (double y = spacing; y < height; y += spacing)
        {
            target.DrawLine(GridPen, new Point(0.0, y), new Point(width, y));
        }

        double invScale = 1.0 / Math.Max((double)MaxScale, 1e-3);
        double warnY = height * (1.0 - Math.Clamp((double)WarnThreshold * invScale, 0.0, 1.0));
        target.DrawLine(WarnPen, new Point(0.0, warnY), new Point(width, warnY));

        int count = Volatile.Read(ref _count);
        if (count >= 2)
        {
            int head = Volatile.Read(ref _head);
            int start = (head - count) & (Capacity - 1);
            double dx = width / (count - 1);
            Point previous = new(0.0, height * (1.0 - Math.Clamp(_ring[start] * invScale, 0.0, 1.0)));
            for (int i = 1; i < count; i++)
            {
                float value = _ring[(start + i) & (Capacity - 1)];
                var current = new Point(i * dx, height * (1.0 - Math.Clamp(value * invScale, 0.0, 1.0)));
                target.DrawLine(TracePen, previous, current);
                previous = current;
            }
        }

        target.DrawLine(FramePen, new Point(0.0, 0.0), new Point(width, 0.0));
        target.DrawLine(FramePen, new Point(0.0, height), new Point(width, height));
        target.DrawLine(FramePen, new Point(0.0, 0.0), new Point(0.0, height));
        target.DrawLine(FramePen, new Point(width, 0.0), new Point(width, height));
    }

    /// <summary>Struct adapter over the real <see cref="DrawingContext"/> - no heap state.</summary>
    private readonly struct DrawingContextTarget : ITelemetryDrawTarget
    {
        private readonly DrawingContext _context;

        public DrawingContextTarget(DrawingContext context) => _context = context;

        public void FillRectangle(IBrush brush, Rect rect) => _context.FillRectangle(brush, rect);

        public void DrawLine(IPen pen, Point from, Point to) => _context.DrawLine(pen, from, to);
    }
}
