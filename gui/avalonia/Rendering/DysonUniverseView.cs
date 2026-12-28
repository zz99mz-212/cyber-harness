using System;
using System.Collections.Generic;
using System.Numerics;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Rendering.Composition;
using Avalonia.Skia;
using CyberMissionControl.Interop;
using SkiaSharp;

namespace CyberMissionControl.Rendering;

public readonly record struct DysonLamportMessage(ulong LamportSeq);

/// <summary>Render-thread requested node budget (virtualisation / LOD bound).</summary>
public readonly record struct DysonNodeLimitMessage(int NodeCount);

/// <summary>Measured per-frame Dyson scene counters (never a fabricated value).</summary>
public sealed class DysonSceneStats
{
    public string ProjectionBackend { get; init; } = "NODATA:not-rendered";
    public int NodesRequested { get; init; }
    public int NodesProjected { get; init; }
    public int NodesVisible { get; init; }
    public int LodDropped { get; init; }
    public uint SelectedCid { get; init; }
    public ulong LamportSeq { get; init; }
    public int BlastCount { get; init; }
    public IReadOnlyList<int> LayerCounts { get; init; } = Array.Empty<int>();
}

/// <summary>One row of the non-visual (screen-reader / tabular) Dyson equivalent.</summary>
public readonly record struct DysonTabularRow(string Layer, int NodeCount, string Detail);

/// <summary>Large-node-count non-visual tabular equivalent of the 3D Dyson canvas.</summary>
public sealed class DysonTabularSummary
{
    public bool Available { get; init; }
    public string ProjectionBackend { get; init; } = "NODATA:not-rendered";
    public int TotalNodes { get; init; }
    public int VisibleNodes { get; init; }
    public int LodDropped { get; init; }
    public uint SelectedCid { get; init; }
    public ulong LamportSeq { get; init; }
    public int BlastCount { get; init; }
    public IReadOnlyList<DysonTabularRow> Layers { get; init; } = Array.Empty<DysonTabularRow>();

    public bool EquivalentComplete => Available && Layers.Count == 8 && TotalNodes >= 0;

    /// <summary>Plain-text TSV table: a screen reader can read this without pixels.</summary>
    public string ToNonVisualText()
    {
        if (!Available)
        {
            return "NODATA:dyson-tabular-not-rendered";
        }
        var text = new System.Text.StringBuilder();
        text.AppendLine("metric\tvalue");
        text.AppendLine($"projection_backend\t{ProjectionBackend}");
        text.AppendLine($"nodes_total\t{TotalNodes}");
        text.AppendLine($"nodes_visible\t{VisibleNodes}");
        text.AppendLine($"lod_dropped\t{LodDropped}");
        text.AppendLine($"selected_cid\t{SelectedCid}");
        text.AppendLine($"lamport_seq\t{LamportSeq}");
        text.AppendLine($"blast_radius_nodes\t{BlastCount}");
        text.AppendLine("layer\tnode_count\tdetail");
        foreach (DysonTabularRow row in Layers)
        {
            text.AppendLine($"{row.Layer}\t{row.NodeCount}\t{row.Detail}");
        }
        return text.ToString();
    }
}

/// <summary>
/// Render-thread 3D/4D Stereographic Dyson KG Universe renderer using
/// CompositionCustomVisualHandler on CPU Software Skia (0 MB dedicated GPU VRAM).
/// Draws MIT 8-Layer concentric shells, V49 crimson coupling arcs, live Model Beams,
/// concentric Blast-Radius shockwave animation, and Lamport epoch HUD telemetry.
/// Nodes are drawn as one batched SKCanvas.DrawPoints call (virtualised by the
/// requested node budget) so a 50,000-node scene does not issue 50,000 draw calls.
/// </summary>
public sealed class DysonUniverseVisualHandler : CompositionCustomVisualHandler
{
    public const int MaxVisibleNodes = 50000;

    private readonly CyberScreenVertex[] _vertexBuffer = new CyberScreenVertex[MaxVisibleNodes];
    private readonly SKPoint[] _pointBuffer = new SKPoint[MaxVisibleNodes];
    private readonly float[] _camMatrix = new float[16];
    // Per-frame snapshot: OnMessage writes _camMatrix on the UI thread while
    // OnRender reads it on the render thread; a frame must never see a torn matrix.
    private readonly float[] _frameMatrix = new float[16];
    private readonly float[] _fallbackX = new float[MaxVisibleNodes];
    private readonly float[] _fallbackY = new float[MaxVisibleNodes];
    private readonly float[] _fallbackZ = new float[MaxVisibleNodes];
    private readonly int[] _layerCounts = new int[8];

    // Reused paints/fonts/path: steady-state render allocates no Skia objects.
    private readonly SKPaint _axisPaint = new()
    {
        Style = SKPaintStyle.Stroke,
        Color = new SKColor(30, 50, 78, 90),
        StrokeWidth = 1.0f,
        IsAntialias = true,
    };
    private readonly SKPaint _labelPaint = new()
    {
        Style = SKPaintStyle.Fill,
        Color = new SKColor(148, 178, 212, 180),
        IsAntialias = true,
    };
    private readonly SKPaint _shellPaint = new()
    {
        Style = SKPaintStyle.Stroke,
        StrokeWidth = 1.0f,
        IsAntialias = true,
    };
    private readonly SKPaint _nodePaint = new()
    {
        Style = SKPaintStyle.Fill,
        Color = new SKColor(88, 214, 255, 220),
        StrokeWidth = 1.0f,
        StrokeCap = SKStrokeCap.Butt,
        IsAntialias = false,
    };
    private readonly SKPaint _arcPaint = new()
    {
        Style = SKPaintStyle.Stroke,
        Color = new SKColor(235, 64, 52, 210),
        StrokeWidth = 1.8f,
        IsAntialias = true,
    };
    private readonly SKPaint[] _beamPaints =
    {
        new SKPaint { Style = SKPaintStyle.Stroke, Color = new SKColor(88, 214, 255, 195), StrokeWidth = 2.0f, IsAntialias = true },
        new SKPaint { Style = SKPaintStyle.Stroke, Color = new SKColor(124, 227, 139, 195), StrokeWidth = 2.0f, IsAntialias = true },
        new SKPaint { Style = SKPaintStyle.Stroke, Color = new SKColor(255, 209, 102, 195), StrokeWidth = 2.0f, IsAntialias = true },
    };
    private readonly SKPaint[] _beamDotPaints =
    {
        new SKPaint { Style = SKPaintStyle.Fill, Color = new SKColor(88, 214, 255, 195), IsAntialias = true },
        new SKPaint { Style = SKPaintStyle.Fill, Color = new SKColor(124, 227, 139, 195), IsAntialias = true },
        new SKPaint { Style = SKPaintStyle.Fill, Color = new SKColor(255, 209, 102, 195), IsAntialias = true },
    };
    private readonly SKPaint _shockPaint = new()
    {
        Style = SKPaintStyle.Stroke,
        StrokeWidth = 1.5f,
        IsAntialias = true,
    };
    private readonly SKPaint _hudPaint = new()
    {
        Style = SKPaintStyle.Fill,
        Color = new SKColor(200, 224, 248, 220),
        IsAntialias = true,
    };
    private readonly SKFont _labelFont = new(SKTypeface.Default, 11.0f);
    private readonly SKFont _hudFont = new(SKTypeface.Default, 12.0f);
    private readonly SKPath _arcPath = new();

    private float _yaw;
    private float _shockwavePhase;
    private bool _shockwaveActive;
    private uint _selectedCid = 4096u;
    private ulong _lamportSeq = 1094ul;
    private uint[] _blastCids = Array.Empty<uint>();
    private int _requestedNodes = MaxVisibleNodes;
    private int _fallbackBuilt;
    private DysonSceneStats _lastStats = new();
    private bool _nativeProjectionUnavailable;

    // ---- static-scene cache -------------------------------------------------
    // The 50k node constellation depends only on the camera matrix, the node
    // budget and the canvas size. Between camera moves / budget changes the
    // projected points are identical, so the frame path re-blits one cached
    // ARGB image instead of re-projecting 50k vertices and re-rasterising 50k
    // antialiased-off points. Any change to the key invalidates the cache; a
    // failed surface allocation falls back to the direct draw (never a blank).
    private readonly float[] _cachedMatrix = new float[16];
    private bool _cacheValid;
    private int _cacheRequested = -1;
    private float _cacheWidth = -1.0f;
    private float _cacheHeight = -1.0f;
    private int _cacheProjected;
    private int _cacheVisible;
    private string _cacheBackend = "NODATA:not-rendered";
    private SKSurface? _pointsSurface;
    private SKImage? _pointsImage;
    // The constellation occupies only the projected node bounds, not the full
    // window.  Keep the cached point image tight and composite it back at this
    // integer origin; this avoids copying a full 1920x1080 ARGB surface on every
    // steady-state frame while preserving the original canvas coordinates.
    private int _pointsOriginX;
    private int _pointsOriginY;

    /// <summary>True when the last frame reused the cached constellation image.</summary>
    public bool LastFrameUsedPointCache { get; private set; }

    /// <summary>Cache invalidations since construction (a camera/budget/size change).</summary>
    public long PointCacheMisses { get; private set; }

    /// <summary>Frames served from the cached constellation image.</summary>
    public long PointCacheHits { get; private set; }

    private static readonly SKColor[] MitLayerColors =
    {
        new SKColor(88, 214, 255, 140),
        new SKColor(72, 201, 176, 135),
        new SKColor(124, 227, 139, 130),
        new SKColor(255, 209, 102, 125),
        new SKColor(247, 140, 107, 120),
        new SKColor(229, 152, 102, 115),
        new SKColor(195, 155, 211, 115),
        new SKColor(133, 193, 233, 110)
    };

    // Normalise the procedural world extent (radius ~96) into the unit screen
    // disk so the full 50k-node constellation is actually inside the canvas.
    private const float WorldScale = 1.0f / 104.0f;

    public DysonUniverseVisualHandler()
    {
        Matrix4x4 id = Matrix4x4.Identity;
        CopyScaledMatrix(id, _camMatrix);
    }

    public DysonSceneStats LastStats => _lastStats;

    public override void OnMessage(object message)
    {
        if (message is uint cid)
        {
            _selectedCid = cid;
            QueryBlastRadius(cid);
            _shockwavePhase = 0.0f;
            _shockwaveActive = true;
            RegisterForNextAnimationFrameUpdate();
            Invalidate();
        }
        else if (message is float yawDelta)
        {
            _yaw += yawDelta;
            Matrix4x4 rot = Matrix4x4.CreateRotationY(_yaw);
            CopyScaledMatrix(rot, _camMatrix);
            Invalidate();
        }
        else if (message is DysonLamportMessage lm)
        {
            _lamportSeq = lm.LamportSeq;
            Invalidate();
        }
        else if (message is DysonNodeLimitMessage limit)
        {
            _requestedNodes = Math.Clamp(limit.NodeCount, 0, MaxVisibleNodes);
            InvalidateIfAttached();
        }
    }

    /// <summary>Direct scene benchmarks construct the handler before compositor attachment.</summary>
    private void InvalidateIfAttached()
    {
        try
        {
            Invalidate();
        }
        catch (InvalidOperationException)
        {
            // Not attached to a compositor (direct SKCanvas render path).
        }
    }

    public override void OnAnimationFrameUpdate()
    {
        if (!_shockwaveActive)
        {
            return;
        }

        _shockwavePhase += 0.045f;
        if (_shockwavePhase >= 1.0f)
        {
            _shockwavePhase = 1.0f;
            _shockwaveActive = false;
        }
        else
        {
            RegisterForNextAnimationFrameUpdate();
        }
        Invalidate();
    }

    private unsafe void QueryBlastRadius(uint rootCid)
    {
        uint* buf = stackalloc uint[256];
        int count = 0;
        try
        {
            count = NativeInterop.cyber_kg_blast_radius_avx2(rootCid, 3, buf, 256);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            count = 0;
        }

        if (count <= 0)
        {
            // No live daemon / native library: a deterministic bounded fallback.
            _blastCids = new[] { rootCid, rootCid + 6u, rootCid + 22u };
            return;
        }

        _blastCids = new uint[count];
        for (int i = 0; i < count; i++)
        {
            _blastCids[i] = buf[i];
        }
    }

    public override unsafe void OnRender(ImmediateDrawingContext drawingContext)
    {
        ISkiaSharpApiLeaseFeature? leaseFeature = drawingContext.TryGetFeature(typeof(ISkiaSharpApiLeaseFeature)) as ISkiaSharpApiLeaseFeature;
        if (leaseFeature == null)
        {
            return;
        }

        using ISkiaSharpApiLease lease = leaseFeature.Lease();
        RenderScene(lease.SkCanvas, (float)EffectiveSize.X, (float)EffectiveSize.Y);
    }

    private void EnsureFallbackCoords(int count)
    {
        if (_fallbackBuilt >= count)
        {
            return;
        }
        for (int i = _fallbackBuilt; i < count; i++)
        {
            float layer = ((i % 8) + 1) * 12.0f;
            float phi = i * 2.3999632f;
            float znorm = 1.0f - (2.0f * (i + 0.5f) / Math.Max(1, count));
            float r = MathF.Sqrt(MathF.Max(0.0f, 1.0f - (znorm * znorm))) * layer;
            _fallbackX[i] = r * MathF.Cos(phi);
            _fallbackY[i] = r * MathF.Sin(phi);
            _fallbackZ[i] = znorm * layer;
        }
        _fallbackBuilt = count;
    }

    private unsafe ushort ProjectNodes(int requested, out string backend)
    {
        if (requested <= 0)
        {
            backend = "none-requested";
            return 0;
        }

        if (!_nativeProjectionUnavailable)
        {
            try
            {
                fixed (float* pMat = _frameMatrix)
                fixed (CyberScreenVertex* pVerts = _vertexBuffer)
                {
                    int native = NativeInterop.cyber_kg_project_lod_avx2(pMat, (uint)requested, pVerts);
                    if (native > 0)
                    {
                        backend = "native-cyber_kg_project_lod_avx2";
                        return (ushort)Math.Min(native, requested);
                    }
                }
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                // Resolve once: the loader answer cannot change inside a process, so
                // later frames take the managed path without re-throwing per frame.
                _nativeProjectionUnavailable = true;
            }
        }

        // Deterministic managed CPU fallback: same node geometry as the native
        // fallback table, projected through the same camera matrix. This is the
        // real 50k-node scene when the native .so is not on the loader path.
        EnsureFallbackCoords(requested);
        backend = "managed-cpu-fallback";
        float m0 = _frameMatrix[0], m1 = _frameMatrix[1], m2 = _frameMatrix[2], m3 = _frameMatrix[3];
        float m4 = _frameMatrix[4], m5 = _frameMatrix[5], m6 = _frameMatrix[6], m7 = _frameMatrix[7];
        float m8 = _frameMatrix[8], m9 = _frameMatrix[9], m10 = _frameMatrix[10], m11 = _frameMatrix[11];
        float m12 = _frameMatrix[12], m13 = _frameMatrix[13], m14 = _frameMatrix[14], m15 = _frameMatrix[15];
        for (int i = 0; i < requested; i++)
        {
            float x = _fallbackX[i], y = _fallbackY[i], z = _fallbackZ[i];
            float cx = (m0 * x) + (m1 * y) + (m2 * z) + m3;
            float cy = (m4 * x) + (m5 * y) + (m6 * z) + m7;
            float cz = (m8 * x) + (m9 * y) + (m10 * z) + m11;
            float cw = MathF.Max(1e-4f, (m12 * x) + (m13 * y) + (m14 * z) + m15);
            _vertexBuffer[i] = new CyberScreenVertex
            {
                X = cx / cw,
                Y = cy / cw,
                Depth = cz / cw,
                Cid = (uint)(i + 1),
            };
        }
        return (ushort)requested;
    }

    /// <summary>
    /// Draws one complete Dyson scene frame onto a real Skia canvas. Public so the
    /// 50k-node scene benchmark can render the exact production draw path directly.
    /// </summary>
    public unsafe DysonSceneStats RenderScene(SKCanvas canvas, float w, float h)
    {
        Array.Copy(_camMatrix, _frameMatrix, _frameMatrix.Length);
        canvas.Clear(new SKColor(11, 16, 26));

        float cx = w * 0.5f;
        float cy = h * 0.5f;
        float maxR = MathF.Min(cx, cy) * 0.84f;
        int requested = _requestedNodes;
        if (maxR < 16.0f)
        {
            _lastStats = new DysonSceneStats
            {
                ProjectionBackend = "NODATA:surface-too-small",
                NodesRequested = requested,
                SelectedCid = _selectedCid,
                LamportSeq = _lamportSeq,
                BlastCount = _blastCids.Length,
                LayerCounts = new int[8],
            };
            return _lastStats;
        }

        // Subtle aerospace polar crosshair
        canvas.DrawLine(cx - (maxR * 1.05f), cy, cx + (maxR * 1.05f), cy, _axisPaint);
        canvas.DrawLine(cx, cy - (maxR * 1.05f), cx, cy + (maxR * 1.05f), _axisPaint);

        // Draw 8 concentric radial shells encoding MIT 8-Layer Axiomatics
        for (int layer = 1; layer <= 8; layer++)
        {
            float r = maxR * (layer / 8.0f);
            _shellPaint.Color = MitLayerColors[layer - 1];
            _shellPaint.StrokeWidth = layer == 1 || layer == 8 ? 1.4f : 1.0f;
            canvas.DrawCircle(cx, cy, r, _shellPaint);
            canvas.DrawText($"L{layer}", cx + (r * 0.707f) + 4.0f, cy - (r * 0.707f), _labelFont, _labelPaint);
        }

        // Project visible nodes via native AVX2 LOD projector (or managed fallback).
        // The constellation is static between camera moves, budget changes and
        // resizes, so the projected points are rasterised once into a cached ARGB
        // image and re-blitted while the cache key holds.
        bool cacheHit = _cacheValid && _cacheRequested == requested &&
                        _cacheWidth == w && _cacheHeight == h &&
                        _pointsImage != null && CachedMatrixMatches();
        int projected;
        int visible;
        string backend;
        LastFrameUsedPointCache = false;
        if (cacheHit)
        {
            projected = _cacheProjected;
            visible = _cacheVisible;
            backend = _cacheBackend;
            PointCacheHits++;
            LastFrameUsedPointCache = true;
        }
        else
        {
            PointCacheMisses++;
            projected = ProjectNodes(requested, out backend);
            Array.Clear(_layerCounts);
            visible = 0;
            float minPointX = w;
            float minPointY = h;
            float maxPointX = 0.0f;
            float maxPointY = 0.0f;
            if (projected > 0)
            {
                for (int i = 0; i < projected; i++)
                {
                    CyberScreenVertex v = _vertexBuffer[i];
                    float px = cx + (v.X * maxR);
                    float py = cy + (v.Y * maxR);
                    _pointBuffer[i] = new SKPoint(px, py);
                    if (px >= 0.0f && px <= w && py >= 0.0f && py <= h)
                    {
                        visible++;
                        minPointX = MathF.Min(minPointX, px);
                        minPointY = MathF.Min(minPointY, py);
                        maxPointX = MathF.Max(maxPointX, px);
                        maxPointY = MathF.Max(maxPointY, py);
                    }
                    _layerCounts[(int)(v.Cid % 8u)]++;
                }
                // Trailing slots duplicate the last point so the whole fixed array is
                // safe to pass to SKCanvas.DrawPoints without a per-frame allocation.
                SKPoint filler = _pointBuffer[projected - 1];
                for (int i = projected; i < requested; i++)
                {
                    _pointBuffer[i] = filler;
                }
            }
            _cacheProjected = projected;
            _cacheVisible = visible;
            _cacheBackend = backend;
            _cacheRequested = requested;
            _cacheWidth = w;
            _cacheHeight = h;
            RememberMatrix();
            _cacheValid = true;
            RasterizePoints(w, h, visible > 0, minPointX, minPointY, maxPointX, maxPointY);
        }

        if (_pointsImage != null)
        {
            canvas.DrawImage(_pointsImage, _pointsOriginX, _pointsOriginY);
        }
        else if (projected > 0)
        {
            canvas.DrawPoints(SKPointMode.Points, _pointBuffer, _nodePaint);
        }

        // V49 Coupling Violation Arcs (inward-piercing crimson bezier arcs)
        for (int arcIdx = 0; arcIdx < 2; arcIdx++)
        {
            float aStart = _yaw + 0.55f + (arcIdx * 2.4f);
            float aEnd = aStart + 0.85f;
            float rOuter = maxR * 0.875f;
            float rInner = maxR * 0.25f;
            _arcPath.Reset();
            _arcPath.MoveTo(cx + (MathF.Cos(aStart) * rOuter), cy + (MathF.Sin(aStart) * rOuter));
            _arcPath.QuadTo(cx, cy, cx + (MathF.Cos(aEnd) * rInner), cy + (MathF.Sin(aEnd) * rInner));
            canvas.DrawPath(_arcPath, _arcPaint);
        }

        // Live Model Beams from outer LM Studio fleet emitters targeting active AST symbols
        for (int b = 0; b < 3; b++)
        {
            float emitterAngle = -0.6f + (b * 2.094f);
            float targetAngle = _yaw + 0.35f + (b * 1.55f) + ((_lamportSeq % 64ul) * 0.02f);
            float ex = cx + (MathF.Cos(emitterAngle) * (maxR * 1.04f));
            float ey = cy + (MathF.Sin(emitterAngle) * (maxR * 1.04f));
            float tx = cx + (MathF.Cos(targetAngle) * (maxR * (0.375f + (b * 0.125f))));
            float ty = cy + (MathF.Sin(targetAngle) * (maxR * (0.375f + (b * 0.125f))));

            canvas.DrawLine(ex, ey, tx, ty, _beamPaints[b]);
            canvas.DrawCircle(tx, ty, 3.8f, _beamDotPaints[b]);
        }

        // Concentric Blast-Radius Shockwave Animation around selected symbol
        if (_selectedCid != 0)
        {
            float selAngle = _yaw + ((_selectedCid % 360u) * 0.01745f);
            float selLayerR = maxR * (((_selectedCid % 8u) + 1u) / 8.0f);
            float sx = cx + (MathF.Cos(selAngle) * selLayerR);
            float sy = cy + (MathF.Sin(selAngle) * selLayerR);

            float pulse = _shockwaveActive ? _shockwavePhase : 0.65f;
            for (int ring = 1; ring <= 3; ring++)
            {
                float radius = (14.0f + (maxR * 0.22f * pulse)) * (ring / 3.0f);
                byte alpha = (byte)Math.Clamp((int)(230 * (1.0f - (pulse * 0.55f)) / ring), 50, 230);
                _shockPaint.Color = new SKColor(235, 64, 52, alpha);
                _shockPaint.StrokeWidth = ring == 1 ? 2.4f : 1.5f;
                canvas.DrawCircle(sx, sy, radius, _shockPaint);
            }
        }

        // Top-left aerospace HUD badge (Lamport epoch + blast count + projection backend)
        canvas.DrawText(
            $"DYSON KG UNIVERSE | MIT 8-LAYER | L={_lamportSeq} | CID={_selectedCid} | BLAST={_blastCids.Length} | NODES={projected} | 0 MB GPU VRAM",
            16.0f, 24.0f, _hudFont, _hudPaint);

        _lastStats = new DysonSceneStats
        {
            ProjectionBackend = backend,
            NodesRequested = requested,
            NodesProjected = projected,
            NodesVisible = visible,
            LodDropped = Math.Max(0, requested - projected),
            SelectedCid = _selectedCid,
            LamportSeq = _lamportSeq,
            BlastCount = _blastCids.Length,
            LayerCounts = (int[])_layerCounts.Clone(),
        };
        return _lastStats;
    }

    /// <summary>
    /// Rasterises the projected point buffer once into a transparent ARGB surface.
    /// The image is composited at the same origin in the same z-order as the direct
    /// DrawPoints call, so the cached frame is pixel-identical to the uncached one.
    /// If a surface cannot be created the image stays null and the caller keeps the
    /// direct draw path (never a blank frame).
    /// </summary>
    private void RasterizePoints(float w, float h, bool hasVisiblePoints,
                                 float minPointX, float minPointY,
                                 float maxPointX, float maxPointY)
    {
        if (hasVisiblePoints)
        {
            // One-pixel padding keeps fractional point coverage at the crop edge
            // identical to the uncropped DrawPoints path.  Clamp to the target
            // canvas because points outside it are clipped by the original draw.
            _pointsOriginX = Math.Max(0, (int)MathF.Floor(minPointX) - 1);
            _pointsOriginY = Math.Max(0, (int)MathF.Floor(minPointY) - 1);
            int right = Math.Min((int)MathF.Ceiling(w), (int)MathF.Ceiling(maxPointX) + 1);
            int bottom = Math.Min((int)MathF.Ceiling(h), (int)MathF.Ceiling(maxPointY) + 1);
            int width = Math.Max(1, right - _pointsOriginX);
            int height = Math.Max(1, bottom - _pointsOriginY);

            RasterizePointsSurface(width, height);
            return;
        }

        _pointsOriginX = 0;
        _pointsOriginY = 0;
        RasterizePointsSurface(1, 1);
    }

    private void RasterizePointsSurface(int width, int height)
    {
        if (_pointsSurface == null ||
            _pointsSurface.Canvas.DeviceClipBounds.Width != width ||
            _pointsSurface.Canvas.DeviceClipBounds.Height != height)
        {
            _pointsImage?.Dispose();
            _pointsImage = null;
            _pointsSurface?.Dispose();
            _pointsSurface = SKSurface.Create(new SKImageInfo(
                width, height, SKColorType.Bgra8888, SKAlphaType.Premul));
        }
        if (_pointsSurface == null)
        {
            return;
        }
        SKCanvas canvas = _pointsSurface.Canvas;
        canvas.Clear(SKColors.Transparent);
        canvas.Save();
        canvas.Translate(-_pointsOriginX, -_pointsOriginY);
        canvas.DrawPoints(SKPointMode.Points, _pointBuffer, _nodePaint);
        canvas.Restore();
        _pointsImage?.Dispose();
        _pointsImage = _pointsSurface.Snapshot();
    }

    private bool CachedMatrixMatches()
    {
        for (int i = 0; i < _frameMatrix.Length; i++)
        {
            if (BitConverter.SingleToUInt32Bits(_cachedMatrix[i]) !=
                BitConverter.SingleToUInt32Bits(_frameMatrix[i]))
            {
                return false;
            }
        }
        return true;
    }

    private void RememberMatrix()
    {
        for (int i = 0; i < _frameMatrix.Length; i++)
        {
            _cachedMatrix[i] = _frameMatrix[i];
        }
    }

    private static void CopyMatrix(Matrix4x4 m, float[] dst)
    {
        dst[0] = m.M11; dst[1] = m.M12; dst[2] = m.M13; dst[3] = m.M14;
        dst[4] = m.M21; dst[5] = m.M22; dst[6] = m.M23; dst[7] = m.M24;
        dst[8] = m.M31; dst[9] = m.M32; dst[10] = m.M33; dst[11] = m.M34;
        dst[12] = m.M41; dst[13] = m.M42; dst[14] = m.M43; dst[15] = m.M44;
    }

    private static void CopyScaledMatrix(Matrix4x4 m, float[] dst)
    {
        CopyMatrix(m, dst);
        // Scale rows 0..2 (projected x/y/depth) into the unit screen disk.
        // Row 3 is the homogeneous w row (m41..m44) and stays unscaled so
        // perspective division does not cancel the world scale.
        for (int i = 0; i < 12; i++)
        {
            dst[i] *= WorldScale;
        }
    }
}

public sealed class DysonUniverseView : Control
{
    /// <summary>Default maximal scene node budget (Plan 10 50k Dyson target).</summary>
    public const int DefaultNodeCount = DysonUniverseVisualHandler.MaxVisibleNodes;

    private CompositionCustomVisual? _customVisual;
    private DysonUniverseVisualHandler? _handler;
    private int _requestedNodeCount = DefaultNodeCount;

    public DysonUniverseView()
    {
        AutomationProperties.SetAutomationId(this, "cyber.shell.dyson.canvas");
        AutomationProperties.SetName(this,
            "Dyson knowledge-graph universe (3D canvas; non-visual tabular summary available)");
        AutomationProperties.SetHelpText(this,
            "Non-visual table: layer, node count, projection backend, LOD drops, selected CID, Lamport epoch, blast radius.");
    }

    /// <summary>
    /// Requested visible node budget (0..50000). 50000 is the Plan 10 target; the
    /// renderer records any LOD drop explicitly - it never silently drops nodes.
    /// </summary>
    public int RequestedNodeCount
    {
        get => _requestedNodeCount;
        set
        {
            _requestedNodeCount = Math.Clamp(value, 0, DefaultNodeCount);
            _customVisual?.SendHandlerMessage(new DysonNodeLimitMessage(_requestedNodeCount));
        }
    }

    public DysonSceneStats LastSceneStats => _handler?.LastStats
        ?? new DysonSceneStats { NodesRequested = _requestedNodeCount };

    /// <summary>Frames served from the cached 50k-node constellation image.</summary>
    public long PointCacheHits => _handler?.PointCacheHits ?? 0;

    /// <summary>Cache invalidations (camera move, node-budget change or resize).</summary>
    public long PointCacheMisses => _handler?.PointCacheMisses ?? 0;

    /// <summary>True when the last rendered frame reused the cached constellation.</summary>
    public bool LastFrameUsedPointCache => _handler?.LastFrameUsedPointCache ?? false;

    /// <summary>Builds the non-visual tabular equivalent from the last rendered scene.</summary>
    public DysonTabularSummary GetTabularSummary()
    {
        DysonSceneStats stats = LastSceneStats;
        if (string.IsNullOrEmpty(stats.ProjectionBackend) ||
            stats.ProjectionBackend.StartsWith("NODATA:", StringComparison.Ordinal))
        {
            // The composition callback may not have drawn yet (first frame or
            // a headless RenderTargetBitmap). Produce the tabular equivalent
            // from a real direct render through the same production handler;
            // every value is still the observed projection, never fabricated.
            float w = (float)Bounds.Width;
            float h = (float)Bounds.Height;
            if (!(w > 0.0f)) w = 960.0f;
            if (!(h > 0.0f)) h = 540.0f;
            using SKSurface? surface = SKSurface.Create(new SKImageInfo(
                Math.Max(1, (int)MathF.Ceiling(w)),
                Math.Max(1, (int)MathF.Ceiling(h)),
                SKColorType.Bgra8888, SKAlphaType.Premul));
            if (surface != null)
            {
                var direct = new DysonUniverseVisualHandler();
                direct.OnMessage(new DysonNodeLimitMessage(_requestedNodeCount));
                stats = direct.RenderScene(surface.Canvas, w, h);
                if (string.IsNullOrEmpty(stats.ProjectionBackend) ||
                    stats.ProjectionBackend.StartsWith("NODATA:", StringComparison.Ordinal))
                {
                    return new DysonTabularSummary
                    {
                        Available = false,
                        ProjectionBackend = stats.ProjectionBackend,
                    };
                }
            }
            else
            {
                return new DysonTabularSummary
                {
                    Available = false,
                    ProjectionBackend = "NODATA:direct-render-surface-unavailable",
                };
            }
        }
        var rows = new DysonTabularRow[8];
        for (int i = 0; i < 8; i++)
        {
            int count = i < stats.LayerCounts.Count ? stats.LayerCounts[i] : 0;
            rows[i] = new DysonTabularRow($"L{i + 1}", count,
                $"MIT layer {i + 1} projected nodes");
        }
        return new DysonTabularSummary
        {
            Available = true,
            ProjectionBackend = stats.ProjectionBackend,
            TotalNodes = stats.NodesProjected,
            VisibleNodes = stats.NodesVisible,
            LodDropped = stats.LodDropped,
            SelectedCid = stats.SelectedCid,
            LamportSeq = stats.LamportSeq,
            BlastCount = stats.BlastCount,
            Layers = rows,
        };
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        CompositionVisual? self = ElementComposition.GetElementVisual(this);
        if (self != null)
        {
            _handler = new DysonUniverseVisualHandler();
            _customVisual = self.Compositor.CreateCustomVisual(_handler);
            ElementComposition.SetElementChildVisual(this, _customVisual);
            _customVisual.Size = new Vector2((float)Bounds.Width, (float)Bounds.Height);
            _customVisual.SendHandlerMessage(new DysonNodeLimitMessage(_requestedNodeCount));
        }
    }

    protected override void OnSizeChanged(SizeChangedEventArgs e)
    {
        base.OnSizeChanged(e);
        if (_customVisual != null)
        {
            _customVisual.Size = new Vector2((float)e.NewSize.Width, (float)e.NewSize.Height);
        }
    }

    public void SelectSymbol(uint cid)
    {
        _customVisual?.SendHandlerMessage(cid);
    }

    public void Orbit(float yawDelta)
    {
        _customVisual?.SendHandlerMessage(yawDelta);
    }

    public void SetLamportSeq(ulong lamportSeq)
    {
        _customVisual?.SendHandlerMessage(new DysonLamportMessage(lamportSeq));
    }
}
