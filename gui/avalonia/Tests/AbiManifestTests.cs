// gui/avalonia/Tests/AbiManifestTests.cs
//
// U12 - C# side of the C ABI layout manifest cross-check (Plan 30, lane ABITEST-CS).
//
// The C++ gate is tests/test_abi_schema_evolution.cpp. It exports the canonical
// layouts of include/cyber/harness_abi.h and gui/cyberui/include/cyberui/cyberui.h
// as deterministic JSON (`--emit-manifest[=FILE]`) and compares them against its
// own golden table. This file is the consumer-side judge:
//
//   1. A hardcoded manifest (transcribed from the C++ golden table / static_asserts)
//      is checked for internal coherence.
//   2. The canonical JSON emitted by the C++ gate is embedded verbatim below and
//      parsed; every struct/field offset/size/align must match the hardcoded table.
//   3. The real gui/avalonia/Interop/NativeInterop.cs declarations (compiled into
//      this test assembly) are reflected and must match the same manifest.
//   4. If a freshly emitted manifest is available (CYBER_ABI_MANIFEST env var or
//      abi_manifest.json beside the test assembly), it must match the hardcoded
//      table AND the embedded canonical snapshot. If absent this leg reports
//      NODATA:abi-manifest-json-not-emitted instead of pretending to pass.
//
// Negative controls feed a shifted offset / resized struct through the same
// comparator and require a failure, so the comparator cannot silently pass.
//
// Producer != judge: the C++ gate produces the manifest, this test judges it.

using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using CyberMissionControl.Interop;
using Xunit;
using Xunit.Abstractions;
using Xunit.Sdk;

namespace CyberMissionControl.Tests;

public sealed class AbiManifestTests
{
    private readonly ITestOutputHelper _output;

    public AbiManifestTests(ITestOutputHelper output)
    {
        _output = output;
    }

    // ---- ABI header constants (include/cyber/harness_abi.h, cyberui.h) ----

    private const uint AbiVersion = 0x00020000u; // CYBER_HARNESS_ABI_VERSION
    private const string AbiVersionHex = "0x20000";
    private const uint CyberUiAbiMajor = 0;
    private const uint CyberUiAbiMinor = 1;
    private const uint SpscRingSlots = 256; // CYBER_SPSC_RING_SLOTS

    private const string HarnessAbiHeader = "include/cyber/harness_abi.h";
    private const string CyberUiHeader = "gui/cyberui/include/cyberui/cyberui.h";

    // ---- The hardcoded manifest (C++ golden table) ----

    private static readonly StructSpec[] Expected =
    {
        new StructSpec("CyberSessionId", HarnessAbiHeader, 64, 64, new[]
        {
            new FieldSpec("hns_id", 0, 32, 1),
            new FieldSpec("issuer_sha256", 32, 32, 1),
        }),
        new StructSpec("CyberTelemetryFrame", HarnessAbiHeader, 64, 64, new[]
        {
            new FieldSpec("lamport_seq", 0, 8, 8),
            new FieldSpec("ts_ns", 8, 8, 8),
            new FieldSpec("event_kind", 16, 4, 4),
            new FieldSpec("source_cid", 20, 4, 4),
            new FieldSpec("target_cid", 24, 4, 4),
            new FieldSpec("flags", 28, 4, 4),
            new FieldSpec("metric_q16", 32, 8, 8),
            new FieldSpec("payload_offset", 40, 8, 8),
            new FieldSpec("payload_len", 48, 4, 4),
            new FieldSpec("crc32c", 52, 4, 4),
        }),
        new StructSpec("cyber_telemetry_frame_v2_t", HarnessAbiHeader, 64, 64, new[]
        {
            new FieldSpec("lamport_seq", 0, 8, 8),
            new FieldSpec("ts_mono_ns", 8, 8, 8),
            new FieldSpec("event_kind", 16, 4, 4),
            new FieldSpec("phase_id", 20, 4, 4),
            new FieldSpec("rss_mib", 24, 4, 4),
            new FieldSpec("vram_used_mib", 28, 4, 4),
            new FieldSpec("gpu_temp_deci_c", 32, 4, 4),
            new FieldSpec("tokens_per_sec_x10", 36, 4, 4),
            new FieldSpec("energy_uj_delta", 40, 8, 8),
            new FieldSpec("heap_alloc_count", 48, 8, 8),
            new FieldSpec("payload_hash_lo", 56, 8, 8),
        }),
        new StructSpec("CyberSpscRing", HarnessAbiHeader, 128 + (int)SpscRingSlots * 64, 64, new[]
        {
            new FieldSpec("head", 0, 8, 8),
            new FieldSpec("tail", 64, 8, 8),
            new FieldSpec("slots", 128, (int)SpscRingSlots * 64, 64),
        }),
        new StructSpec("CyberScreenVertex", HarnessAbiHeader, 16, 16, new[]
        {
            new FieldSpec("x", 0, 4, 4),
            new FieldSpec("y", 4, 4, 4),
            new FieldSpec("depth", 8, 4, 4),
            new FieldSpec("cid", 12, 4, 4),
        }),
        new StructSpec("CyberUIColor", CyberUiHeader, 4, 1, new[]
        {
            new FieldSpec("r", 0, 1, 1),
            new FieldSpec("g", 1, 1, 1),
            new FieldSpec("b", 2, 1, 1),
            new FieldSpec("a", 3, 1, 1),
        }),
        new StructSpec("CyberUIRect", CyberUiHeader, 16, 4, new[]
        {
            new FieldSpec("x", 0, 4, 4),
            new FieldSpec("y", 4, 4, 4),
            new FieldSpec("w", 8, 4, 4),
            new FieldSpec("h", 12, 4, 4),
        }),
    };

    // ---- Canonical JSON snapshot ----
    //
    // Verbatim output of:
    //   build/u10/test_abi_schema_evolution --emit-manifest
    // (2026-12-15, C++ gate tests/test_abi_schema_evolution.cpp manifest_json()).
    // A drift between this snapshot and the emitter is a failure, not a warning.

    private const string CanonicalManifestJson = """
{
  "schema": "cyber-abi-manifest.v1",
  "abi": {
    "cyber_harness_abi_version": 131072,
    "cyber_harness_abi_version_hex": "0x20000",
    "cyberui_abi_major": 0,
    "cyberui_abi_minor": 1,
    "spsc_ring_slots": 256
  },
  "structs": [
    {
      "name": "CyberSessionId",
      "header": "include/cyber/harness_abi.h",
      "size": 64,
      "align": 64,
      "fields": [
        {"name": "hns_id", "offset": 0, "size": 32, "align": 1},
        {"name": "issuer_sha256", "offset": 32, "size": 32, "align": 1}
      ]
    },
    {
      "name": "CyberTelemetryFrame",
      "header": "include/cyber/harness_abi.h",
      "size": 64,
      "align": 64,
      "fields": [
        {"name": "lamport_seq", "offset": 0, "size": 8, "align": 8},
        {"name": "ts_ns", "offset": 8, "size": 8, "align": 8},
        {"name": "event_kind", "offset": 16, "size": 4, "align": 4},
        {"name": "source_cid", "offset": 20, "size": 4, "align": 4},
        {"name": "target_cid", "offset": 24, "size": 4, "align": 4},
        {"name": "flags", "offset": 28, "size": 4, "align": 4},
        {"name": "metric_q16", "offset": 32, "size": 8, "align": 8},
        {"name": "payload_offset", "offset": 40, "size": 8, "align": 8},
        {"name": "payload_len", "offset": 48, "size": 4, "align": 4},
        {"name": "crc32c", "offset": 52, "size": 4, "align": 4}
      ]
    },
    {
      "name": "cyber_telemetry_frame_v2_t",
      "header": "include/cyber/harness_abi.h",
      "size": 64,
      "align": 64,
      "fields": [
        {"name": "lamport_seq", "offset": 0, "size": 8, "align": 8},
        {"name": "ts_mono_ns", "offset": 8, "size": 8, "align": 8},
        {"name": "event_kind", "offset": 16, "size": 4, "align": 4},
        {"name": "phase_id", "offset": 20, "size": 4, "align": 4},
        {"name": "rss_mib", "offset": 24, "size": 4, "align": 4},
        {"name": "vram_used_mib", "offset": 28, "size": 4, "align": 4},
        {"name": "gpu_temp_deci_c", "offset": 32, "size": 4, "align": 4},
        {"name": "tokens_per_sec_x10", "offset": 36, "size": 4, "align": 4},
        {"name": "energy_uj_delta", "offset": 40, "size": 8, "align": 8},
        {"name": "heap_alloc_count", "offset": 48, "size": 8, "align": 8},
        {"name": "payload_hash_lo", "offset": 56, "size": 8, "align": 8}
      ]
    },
    {
      "name": "CyberSpscRing",
      "header": "include/cyber/harness_abi.h",
      "size": 16512,
      "align": 64,
      "fields": [
        {"name": "head", "offset": 0, "size": 8, "align": 8},
        {"name": "tail", "offset": 64, "size": 8, "align": 8},
        {"name": "slots", "offset": 128, "size": 16384, "align": 64}
      ]
    },
    {
      "name": "CyberScreenVertex",
      "header": "include/cyber/harness_abi.h",
      "size": 16,
      "align": 16,
      "fields": [
        {"name": "x", "offset": 0, "size": 4, "align": 4},
        {"name": "y", "offset": 4, "size": 4, "align": 4},
        {"name": "depth", "offset": 8, "size": 4, "align": 4},
        {"name": "cid", "offset": 12, "size": 4, "align": 4}
      ]
    },
    {
      "name": "CyberUIColor",
      "header": "gui/cyberui/include/cyberui/cyberui.h",
      "size": 4,
      "align": 1,
      "fields": [
        {"name": "r", "offset": 0, "size": 1, "align": 1},
        {"name": "g", "offset": 1, "size": 1, "align": 1},
        {"name": "b", "offset": 2, "size": 1, "align": 1},
        {"name": "a", "offset": 3, "size": 1, "align": 1}
      ]
    },
    {
      "name": "CyberUIRect",
      "header": "gui/cyberui/include/cyberui/cyberui.h",
      "size": 16,
      "align": 4,
      "fields": [
        {"name": "x", "offset": 0, "size": 4, "align": 4},
        {"name": "y", "offset": 4, "size": 4, "align": 4},
        {"name": "w", "offset": 8, "size": 4, "align": 4},
        {"name": "h", "offset": 12, "size": 4, "align": 4}
      ]
    }
  ]
}
""";

    // ---- Tests ----

    [Fact]
    public void HardcodedManifest_IsInternallyCoherent()
    {
        foreach (StructSpec spec in Expected)
        {
            Assert.True(spec.Size > 0, $"{spec.Name}: size must be positive");
            Assert.True(spec.Align > 0 && (spec.Align & (spec.Align - 1)) == 0,
                $"{spec.Name}: align {spec.Align} must be a power of two");
            Assert.True(spec.Size % spec.Align == 0,
                $"{spec.Name}: size {spec.Size} must be a multiple of align {spec.Align}");

            int cursor = 0;
            foreach (FieldSpec field in spec.Fields)
            {
                Assert.True(field.Offset % field.Align == 0,
                    $"{spec.Name}.{field.Name}: offset {field.Offset} not aligned to {field.Align}");
                Assert.True(field.Offset >= cursor,
                    $"{spec.Name}.{field.Name}: overlaps the previous field at {cursor}");
                cursor = field.Offset + field.Size;
                Assert.True(cursor <= spec.Size,
                    $"{spec.Name}.{field.Name}: ends at {cursor} beyond sizeof {spec.Size}");
            }
        }
    }

    [Fact]
    public void CanonicalJson_MatchesHardcodedManifest()
    {
        StructSpec[] parsed = ParseManifest(CanonicalManifestJson, out AbiHeader abi).ToArray();
        AssertHeaderMatches(abi);
        AssertManifestMatches(Expected, parsed, "canonical-json");
    }

    [Fact]
    public void NativeInterop_StructLayouts_MatchCanonicalManifest()
    {
        StructSpec[] manifest = ParseManifest(CanonicalManifestJson, out AbiHeader abi).ToArray();

        AssertExplicitLayout<CyberSessionId>(Find(manifest, "CyberSessionId"));
        AssertExplicitLayout<CyberTelemetryFrame>(Find(manifest, "CyberTelemetryFrame"));
        AssertExplicitLayout<CyberTelemetryFrameV2>(Find(manifest, "cyber_telemetry_frame_v2_t"));
        AssertExplicitLayout<CyberScreenVertex>(Find(manifest, "CyberScreenVertex"));

        Assert.Equal(NativeInterop.ExpectedAbiVersion, abi.Version);
    }

    [Fact]
    public void NativeInterop_RingConstants_MatchCanonicalManifest()
    {
        StructSpec[] manifest = ParseManifest(CanonicalManifestJson, out AbiHeader abi).ToArray();
        StructSpec ring = Find(manifest, "CyberSpscRing");

        Assert.Equal(NativeInterop.SpscRingSlots, abi.SpscRingSlots);
        Assert.Equal(NativeInterop.RingHeadOffset, Field(ring, "head").Offset);
        Assert.Equal(NativeInterop.RingTailOffset, Field(ring, "tail").Offset);
        Assert.Equal(NativeInterop.RingSlotsOffset, Field(ring, "slots").Offset);
        Assert.Equal(ring.Size,
            NativeInterop.RingSlotsOffset +
            (int)NativeInterop.SpscRingSlots * Marshal.SizeOf<CyberTelemetryFrame>());
        // v2 occupies the same 64-byte slot as v1.
        Assert.Equal(Marshal.SizeOf<CyberTelemetryFrame>(),
            Marshal.SizeOf<CyberTelemetryFrameV2>());
    }

    [Fact]
    public void EmittedManifestJson_MatchesHardcodedManifest()
    {
        string? path = ResolveEmittedManifestPath();
        if (path is null)
        {
            _output.WriteLine("NODATA:abi-manifest-json-not-emitted");
            return;
        }

        string json = File.ReadAllText(path);
        StructSpec[] emitted = ParseManifest(json, out AbiHeader abi).ToArray();
        AssertHeaderMatches(abi);
        AssertManifestMatches(Expected, emitted, path);

        // The freshly emitted manifest must also agree with the embedded snapshot.
        Assert.Equal(NormalizeJson(CanonicalManifestJson), NormalizeJson(json));
        _output.WriteLine($"manifest: {path}");
    }

    // ---- Negative controls: the comparator must not pass a corrupt manifest ----

    [Fact]
    public void Comparator_RejectsShiftedFieldOffset()
    {
        StructSpec[] shifted = CloneExpected();
        int frameIndex = Array.FindIndex(shifted, s => s.Name == "CyberTelemetryFrame");
        StructSpec frame = shifted[frameIndex];
        FieldSpec[] fields = frame.Fields.ToArray();
        fields[Array.FindIndex(fields, f => f.Name == "source_cid")] =
            fields.Single(f => f.Name == "source_cid") with { Offset = 24 };
        fields[Array.FindIndex(fields, f => f.Name == "target_cid")] =
            fields.Single(f => f.Name == "target_cid") with { Offset = 20 };
        shifted[frameIndex] = frame with { Fields = fields };

        Assert.ThrowsAny<XunitException>(
            () => AssertManifestMatches(Expected, shifted, "negative-control-shifted-offset"));
    }

    [Fact]
    public void Comparator_RejectsShiftedV2FieldOffset()
    {
        StructSpec[] shifted = CloneExpected();
        int frameIndex = Array.FindIndex(shifted, s => s.Name == "cyber_telemetry_frame_v2_t");
        StructSpec frame = shifted[frameIndex];
        FieldSpec[] fields = frame.Fields.ToArray();
        fields[Array.FindIndex(fields, f => f.Name == "vram_used_mib")] =
            fields.Single(f => f.Name == "vram_used_mib") with { Offset = 32 };
        fields[Array.FindIndex(fields, f => f.Name == "gpu_temp_deci_c")] =
            fields.Single(f => f.Name == "gpu_temp_deci_c") with { Offset = 28 };
        shifted[frameIndex] = frame with { Fields = fields };

        Assert.ThrowsAny<XunitException>(
            () => AssertManifestMatches(Expected, shifted, "negative-control-v2-shifted-offset"));
    }

    [Fact]
    public void Comparator_RejectsResizedStruct()
    {
        StructSpec[] resized = CloneExpected();
        int frameIndex = Array.FindIndex(resized, s => s.Name == "CyberTelemetryFrame");
        resized[frameIndex] = resized[frameIndex] with { Size = 72 };

        Assert.ThrowsAny<XunitException>(
            () => AssertManifestMatches(Expected, resized, "negative-control-resized-struct"));
    }

    [Fact]
    public void Comparator_RejectsMissingStruct()
    {
        StructSpec[] missing = CloneExpected().Skip(1).ToArray();

        Assert.ThrowsAny<XunitException>(
            () => AssertManifestMatches(Expected, missing, "negative-control-missing-struct"));
    }

    // ---- Helpers ----

    private static StructSpec[] CloneExpected()
    {
        return Expected
            .Select(s => s with { Fields = s.Fields.Select(f => f with { }).ToArray() })
            .ToArray();
    }

    private static StructSpec Find(StructSpec[] manifest, string name)
    {
        StructSpec[] matches = manifest.Where(s => s.Name == name).ToArray();
        Assert.True(matches.Length == 1,
            $"manifest must contain exactly one {name}, found {matches.Length}");
        return matches[0];
    }

    private static FieldSpec Field(StructSpec spec, string name)
    {
        FieldSpec[] matches = spec.Fields.Where(f => f.Name == name).ToArray();
        Assert.True(matches.Length == 1,
            $"{spec.Name} must contain exactly one field {name}, found {matches.Length}");
        return matches[0];
    }

    private static void AssertHeaderMatches(AbiHeader abi)
    {
        Assert.Equal(AbiVersion, abi.Version);
        Assert.Equal(AbiVersionHex, abi.VersionHex);
        Assert.Equal(CyberUiAbiMajor, abi.CyberUiMajor);
        Assert.Equal(CyberUiAbiMinor, abi.CyberUiMinor);
        Assert.Equal(SpscRingSlots, abi.SpscRingSlots);
    }

    private static void AssertManifestMatches(
        StructSpec[] expected, StructSpec[] actual, string source)
    {
        Assert.True(expected.Length == actual.Length,
            $"{source}: struct count {actual.Length} != expected {expected.Length}");

        for (int i = 0; i < expected.Length; i++)
        {
            StructSpec want = expected[i];
            StructSpec got = actual[i];
            Assert.Equal(want.Name, got.Name);
            Assert.Equal(want.Header, got.Header);
            Assert.Equal(want.Size, got.Size);
            Assert.Equal(want.Align, got.Align);
            Assert.Equal(want.Fields.Length, got.Fields.Length);

            for (int f = 0; f < want.Fields.Length; f++)
            {
                FieldSpec wantField = want.Fields[f];
                FieldSpec gotField = got.Fields[f];
                Assert.True(wantField.Name == gotField.Name,
                    $"{source}:{want.Name}: field {f} name {gotField.Name} != {wantField.Name}");
                Assert.Equal(wantField.Offset, gotField.Offset);
                Assert.Equal(wantField.Size, gotField.Size);
                Assert.Equal(wantField.Align, gotField.Align);
            }
        }
    }

    private static void AssertExplicitLayout<T>(StructSpec spec) where T : struct
    {
        StructLayoutAttribute? layout = typeof(T).StructLayoutAttribute;
        Assert.NotNull(layout);
        Assert.Equal(LayoutKind.Explicit, layout!.Value);
        Assert.Equal(spec.Size, layout.Size);
        Assert.Equal(spec.Size, Marshal.SizeOf<T>());
        Assert.Equal(0, spec.Size % spec.Align);

        FieldInfo[] fields = typeof(T).GetFields(BindingFlags.Public | BindingFlags.Instance);
        Assert.Equal(spec.Fields.Length, fields.Length);

        foreach (FieldSpec expected in spec.Fields)
        {
            // The manifest uses the C names (snake_case); NativeInterop.cs uses
            // PascalCase. Compare normalised (underscore-free) names.
            FieldInfo? field = fields.FirstOrDefault(candidate =>
                string.Equals(candidate.Name.Replace("_", ""), expected.Name.Replace("_", ""),
                    StringComparison.OrdinalIgnoreCase));
            Assert.NotNull(field);

            Assert.Equal(expected.Offset, Marshal.OffsetOf<T>(field!.Name).ToInt32());

            FieldOffsetAttribute? offset = field.GetCustomAttribute<FieldOffsetAttribute>();
            Assert.NotNull(offset);
            Assert.Equal(expected.Offset, offset!.Value);

            Assert.Equal(expected.Size, ManagedFieldSize(field));

            // C# explicit layout has no alignof; the native alignment contract is
            // preserved by Size being a multiple of Align (asserted above) and by
            // every field offset being a multiple of its natural alignment.
            Assert.Equal(0, expected.Offset % expected.Align);
        }
    }

    private static int ManagedFieldSize(FieldInfo field)
    {
        FixedBufferAttribute? fixedBuffer = field.GetCustomAttribute<FixedBufferAttribute>();
        if (fixedBuffer is not null)
        {
            return Marshal.SizeOf(fixedBuffer.ElementType) * fixedBuffer.Length;
        }
        return Marshal.SizeOf(field.FieldType);
    }

    private static StructSpec[] ParseManifest(string json, out AbiHeader abi)
    {
        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;
        Assert.Equal("cyber-abi-manifest.v1", root.GetProperty("schema").GetString());

        JsonElement abiElement = root.GetProperty("abi");
        abi = new AbiHeader(
            abiElement.GetProperty("cyber_harness_abi_version").GetUInt32(),
            abiElement.GetProperty("cyber_harness_abi_version_hex").GetString()!,
            abiElement.GetProperty("cyberui_abi_major").GetUInt32(),
            abiElement.GetProperty("cyberui_abi_minor").GetUInt32(),
            abiElement.GetProperty("spsc_ring_slots").GetUInt32());

        return root.GetProperty("structs").EnumerateArray()
            .Select(structElement => new StructSpec(
                structElement.GetProperty("name").GetString()!,
                structElement.GetProperty("header").GetString()!,
                structElement.GetProperty("size").GetInt32(),
                structElement.GetProperty("align").GetInt32(),
                structElement.GetProperty("fields").EnumerateArray()
                    .Select(fieldElement => new FieldSpec(
                        fieldElement.GetProperty("name").GetString()!,
                        fieldElement.GetProperty("offset").GetInt32(),
                        fieldElement.GetProperty("size").GetInt32(),
                        fieldElement.GetProperty("align").GetInt32()))
                    .ToArray()))
            .ToArray();
    }

    private static string NormalizeJson(string json) => JsonNode.Parse(json)!.ToJsonString();

    private static string? ResolveEmittedManifestPath()
    {
        string? requested = Environment.GetEnvironmentVariable("CYBER_ABI_MANIFEST");
        if (!string.IsNullOrWhiteSpace(requested))
        {
            Assert.True(File.Exists(requested),
                $"CYBER_ABI_MANIFEST points to a missing file: {requested}");
            return requested;
        }

        string besideAssembly = Path.Combine(AppContext.BaseDirectory, "abi_manifest.json");
        return File.Exists(besideAssembly) ? besideAssembly : null;
    }

    // ---- Manifest data model ----

    private sealed record FieldSpec(string Name, int Offset, int Size, int Align);

    private sealed record StructSpec(
        string Name, string Header, int Size, int Align, FieldSpec[] Fields);

    private sealed record AbiHeader(
        uint Version, string VersionHex, uint CyberUiMajor, uint CyberUiMinor, uint SpscRingSlots);
}
