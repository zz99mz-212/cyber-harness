using System;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Threading;

namespace CyberMissionControl.Interop;

/// <summary>
/// SPSC telemetry ring consumer over a memory-mapped file.
///
/// Layout is the exact C ABI from <c>include/cyber/harness_abi.h</c>:
/// head at offset 0, tail at offset 64, 256 slots of 64-byte CyberTelemetryFrame at
/// offset 128 (16512 bytes total).
///
/// Producer-owned state (head and slots) is only ever read. The shared tail is the
/// ABI-designated consumer cursor ("Written only by C# Avalonia consumer") and is the
/// single word advanced when the mapping is writable. If the file can only be opened
/// read-only, the reader keeps a private cursor instead and never mutates the ring.
/// </summary>
public sealed unsafe class SpscRingReader : IDisposable
{
    public const int SlotCount = (int)NativeInterop.SpscRingSlots;
    public static readonly int RingBytes = NativeInterop.RingSlotsOffset + SlotCount * sizeof(CyberTelemetryFrame);

    private readonly MemoryMappedFile? _mmf;
    private readonly MemoryMappedViewAccessor? _accessor;
    private byte* _basePtr;
    private ulong _cursor;
    private bool _disposed;

    private SpscRingReader(string path,
                           MemoryMappedFile mmf,
                           MemoryMappedViewAccessor accessor,
                           byte* basePtr,
                           bool canAdvanceTail,
                           string mode)
    {
        Path = path;
        _mmf = mmf;
        _accessor = accessor;
        _basePtr = basePtr;
        CanAdvanceTail = canAdvanceTail;
        Mode = mode;
        _cursor = ReadU64(NativeInterop.RingTailOffset);
    }

    public string Path { get; }
    public bool CanAdvanceTail { get; }
    public string Mode { get; }
    public bool IsOpen => _basePtr != null && !_disposed;

    public ulong Head => IsOpen ? ReadU64(NativeInterop.RingHeadOffset) : 0;
    public ulong SharedTail => IsOpen ? ReadU64(NativeInterop.RingTailOffset) : 0;
    public ulong Cursor => Volatile.Read(ref _cursor);
    public ulong Pending => Head > Cursor ? Head - Cursor : 0;

    public static bool TryOpen(string path, out SpscRingReader? reader, out string error)
    {
        reader = null;
        if (string.IsNullOrWhiteSpace(path))
        {
            error = "ring-path-empty";
            return false;
        }
        if (!File.Exists(path))
        {
            error = "ring-absent:" + path;
            return false;
        }

        MemoryMappedFile? mmf = null;
        MemoryMappedViewAccessor? accessor = null;
        try
        {
            var info = new FileInfo(path);
            if (info.Length < RingBytes)
            {
                error = $"ring-too-small:{info.Length}<{RingBytes}";
                return false;
            }

            bool writable = true;
            string mode = "tail-advance";
            try
            {
                mmf = MemoryMappedFile.CreateFromFile(path, FileMode.Open, null, 0, MemoryMappedFileAccess.ReadWrite);
                accessor = mmf.CreateViewAccessor(0, RingBytes, MemoryMappedFileAccess.ReadWrite);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                accessor?.Dispose();
                mmf?.Dispose();
                writable = false;
                mode = "private-cursor";
                mmf = MemoryMappedFile.CreateFromFile(path, FileMode.Open, null, info.Length, MemoryMappedFileAccess.Read);
                accessor = mmf.CreateViewAccessor(0, RingBytes, MemoryMappedFileAccess.Read);
            }

            byte* rawPtr = null;
            accessor.SafeMemoryMappedViewHandle.AcquirePointer(ref rawPtr);
            byte* basePtr = rawPtr + accessor.PointerOffset;
            reader = new SpscRingReader(path, mmf, accessor, basePtr, writable, mode);
            mmf = null;
            accessor = null;
            error = string.Empty;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            error = "ring-open-failed:" + ex.GetType().Name + ":" + ex.Message;
            return false;
        }
        finally
        {
            accessor?.Dispose();
            mmf?.Dispose();
        }
    }

    /// <summary>
    /// Copies up to <paramref name="destination"/>.Length available frames in producer
    /// order into <paramref name="destination"/> and advances the consumer cursor.
    /// Returns the number of frames copied (0 when the ring is empty).
    /// </summary>
    public int Drain(Span<CyberTelemetryFrame> destination)
    {
        if (_disposed || _basePtr == null || destination.IsEmpty)
        {
            return 0;
        }

        ulong head = ReadU64(NativeInterop.RingHeadOffset);
        ulong cursor = Volatile.Read(ref _cursor);
        ulong available = head > cursor ? head - cursor : 0;
        if (available == 0)
        {
            return 0;
        }

        // The producer may have lapped a slow consumer: slots older than one full ring
        // have already been overwritten, so skip forward to the oldest intact slot.
        if (available > SlotCount)
        {
            cursor = head - SlotCount;
            available = SlotCount;
        }

        int toRead = (int)Math.Min(available, (ulong)destination.Length);
        var slots = new ReadOnlySpan<CyberTelemetryFrame>(_basePtr + NativeInterop.RingSlotsOffset, SlotCount);
        for (int i = 0; i < toRead; i++)
        {
            destination[i] = slots[(int)((cursor + (ulong)i) & (NativeInterop.SpscRingSlots - 1u))];
        }

        ulong next = cursor + (ulong)toRead;
        Volatile.Write(ref _cursor, next);
        if (CanAdvanceTail)
        {
            WriteU64(NativeInterop.RingTailOffset, next);
        }
        return toRead;
    }

    private ulong ReadU64(int offset) => Volatile.Read(ref *(ulong*)(_basePtr + offset));

    private void WriteU64(int offset, ulong value) => Volatile.Write(ref *(ulong*)(_basePtr + offset), value);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        if (_basePtr != null && _accessor != null)
        {
            _accessor.SafeMemoryMappedViewHandle.ReleasePointer();
            _basePtr = null;
        }
        _accessor?.Dispose();
        _mmf?.Dispose();
    }
}
