using System;
using System.Runtime.InteropServices;

namespace CyberMissionControl.Interop;

[StructLayout(LayoutKind.Explicit, Size = 64)]
public unsafe struct CyberSessionId
{
    [FieldOffset(0)]  public fixed byte HnsId[32];
    [FieldOffset(32)] public fixed byte IssuerSha256[32];
}

[StructLayout(LayoutKind.Explicit, Size = 64)]
public struct CyberTelemetryFrame
{
    [FieldOffset(0)]  public ulong LamportSeq;
    [FieldOffset(8)]  public ulong TsNs;
    [FieldOffset(16)] public uint  EventKind;
    [FieldOffset(20)] public uint  SourceCid;
    [FieldOffset(24)] public uint  TargetCid;
    [FieldOffset(28)] public uint  Flags;
    [FieldOffset(32)] public long  MetricQ16;
    [FieldOffset(40)] public ulong PayloadOffset;
    [FieldOffset(48)] public uint  PayloadLen;
    [FieldOffset(52)] public uint  Crc32c;
}

// v2 flight recorder (Plan 30 §6.10 / REQ-30-35). Same 64-byte slot as the v1
// frame; a slot is v2 when EventKind has the LayoutV2 bit set. Unmeasured
// numeric fields carry U32Nodata / U64Nodata - never a zero.
[StructLayout(LayoutKind.Explicit, Size = 64)]
public struct CyberTelemetryFrameV2
{
    [FieldOffset(0)]  public ulong LamportSeq;
    [FieldOffset(8)]  public ulong TsMonoNs;
    [FieldOffset(16)] public uint  EventKind;
    [FieldOffset(20)] public uint  PhaseId;
    [FieldOffset(24)] public uint  RssMib;
    [FieldOffset(28)] public uint  VramUsedMib;
    [FieldOffset(32)] public uint  GpuTempDeciC;
    [FieldOffset(36)] public uint  TokensPerSecX10;
    [FieldOffset(40)] public ulong EnergyUjDelta;
    [FieldOffset(48)] public ulong HeapAllocCount;
    [FieldOffset(56)] public ulong PayloadHashLo;
}

[StructLayout(LayoutKind.Explicit, Size = 16)]
public struct CyberScreenVertex
{
    [FieldOffset(0)]  public float X;
    [FieldOffset(4)]  public float Y;
    [FieldOffset(8)]  public float Depth;
    [FieldOffset(12)] public uint  Cid;
}

// Result of cyber_negotiate_abi() (CyberAbiNegotiation in harness_abi.h).
// Always populated by the server, including on refusal, so the client can
// report the supported window without guessing it.
[StructLayout(LayoutKind.Explicit, Size = 16)]
public struct CyberAbiNegotiation
{
    [FieldOffset(0)]  public uint ServerMajor;
    [FieldOffset(4)]  public uint ServerMinor;
    [FieldOffset(8)]  public uint MinSupportedMinor;
    [FieldOffset(12)] public uint MaxSupportedMinor;
}

public static unsafe partial class NativeInterop
{
    public const uint ExpectedAbiVersion = 0x00020000u;
    public const uint ExpectedAbiMajor   = 0x0002u;
    public const uint ExpectedAbiMinor   = 0x0000u;
    public const uint SpscRingSlots      = 256u;
    public const int  RingHeadOffset     = 0;
    public const int  RingTailOffset     = 64;
    public const int  RingSlotsOffset    = 128;

    // CyberTelemetryFrameV2 self-describing layout tag and typed-absence sentinels.
    public const uint TelemetryLayoutV2   = 0x80000000u;
    public const uint TelemetryKindMask   = 0x7FFFFFFFu;
    public const uint TelemetryU32Nodata  = 0xFFFFFFFFu;
    public const ulong TelemetryU64Nodata = 0xFFFFFFFFFFFFFFFFul;

    // CyberAbiStatus typed return codes (never report a negative status as success).
    public const int CyberAbiOk        =  0;
    public const int CyberAbiEinval    = -1;
    public const int CyberAbiEbuffer   = -2;
    public const int CyberAbiEreject   = -3;
    public const int CyberAbiEmalformed = -4;
    public const int CyberAbiEmajor    = -5;
    public const int CyberAbiEminor    = -6;

    [LibraryImport("cyber_harness")]
    [SuppressGCTransition]
    public static partial uint cyber_abi_version();

    // The negotiated control entry point. `out` matches the C out-pointer; the
    // server fills the 16-byte struct on every parsed attempt, including refusal.
    [LibraryImport("cyber_harness")]
    [SuppressGCTransition]
    public static partial int cyber_negotiate_abi(int client_major, int client_minor,
                                                 out CyberAbiNegotiation out_negotiation);

    [LibraryImport("cyber_harness", StringMarshalling = StringMarshalling.Utf8)]
    [SuppressGCTransition]
    public static partial int cyber_shm_attach(string shm_name, out nint out_ring_ptr, out ulong out_bytes);

    [LibraryImport("cyber_harness")]
    [SuppressGCTransition]
    public static partial int cyber_shm_detach(nint ring_ptr, ulong bytes);

    [LibraryImport("cyber_harness")]
    [SuppressGCTransition]
    public static partial int cyber_ring_push(nint ring, in CyberTelemetryFrame frame);

    [LibraryImport("cyber_harness")]
    [SuppressGCTransition]
    public static partial int cyber_ring_pop_batch(nint ring, CyberTelemetryFrame* out_buf, uint max_frames);

    [LibraryImport("cyber_harness")]
    [SuppressGCTransition]
    public static partial int cyber_kg_blast_radius_avx2(uint root_cid, uint max_hops, uint* out_cids, uint cap);

    [LibraryImport("cyber_harness")]
    [SuppressGCTransition]
    public static partial int cyber_kg_project_lod_avx2(float* cam_mat16, uint max_nodes, CyberScreenVertex* out_screen_verts);

    [LibraryImport("cyber_harness")]
    [SuppressGCTransition]
    public static partial int cyber_control_submit(byte* signed_cmd_json, uint len, byte* out_receipt, uint cap);
}
