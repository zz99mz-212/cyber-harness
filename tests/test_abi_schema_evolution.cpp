// tests/test_abi_schema_evolution.cpp
//
// U12 - ABI layout manifest gate, SQLite schema-evolution fuzz gate and
// torn-WAL recovery gate.
//
// Three legs, each with a positive and a negative control:
//
//   ABI manifest
//     The canonical layouts of include/cyber/harness_abi.h and
//     gui/cyberui/include/cyberui/cyberui.h are exported as deterministic JSON
//     (`--emit-manifest[=FILE]`) for the C# xUnit side to cross-check against
//     gui/avalonia/Interop/NativeInterop.cs. The same manifest is compared here
//     against a golden table, so a reordered/resized field fails RED before any
//     consumer sees it.
//     Negative control: a *shadow* copy of harness_abi.h with source_cid and
//     target_cid swapped (a 4-byte field shift, sizeof unchanged) is compiled
//     and probed; the gate MUST report the two shifted offsets as RED, while an
//     unmodified shadow copy matches exactly.
//
//   SQLite forward migration
//     A snapshotted v(N-1) fixture (schema_meta.version = 1, receipt chain) is
//     migrated forward to v2 in one transaction; every receipt survives and the
//     chain still replays Valid. Re-running is an idempotent no-op.
//     Negative control: a downgrade request fails closed with exactly
//     NODATA:schema-downgrade-refused and leaves the database byte-identical
//     in content (version, row count and every receipt digest unchanged).
//
//   Torn WAL
//     A WAL-mode database is checkpointed, then more receipt rows are written
//     and the live db + -wal pair is copied. The copied -wal is truncated
//     mid-frame. Reopening must recover the last valid checkpoint with every
//     sealed receipt intact (independent_verify::replay_chain), and a tampered
//     payload must be reported as RED by the same verifier.
//
// Exit codes: 0 = every leg passed, 1 = RED or a NODATA leg that prevents
// judging (never reported as a pass).

#include "cyber/harness_abi.h"

#include "cyber/core.hpp"
#include "cyber/independent_verify.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/license.hpp"
#include "cyber/sqlite_dyn.hpp"

#include "../gui/cyberui/include/cyberui/cyberui.h"

#include "fixtures/abi_4byte_padding_shift.h"
#include "harness_root.hpp"
#include "scratch_root.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool cond, const std::string& what) {
    ++g_checks;
    if (cond) return;
    std::fprintf(stderr, "RED:%s\n", what.c_str());
    ++g_failures;
}

void nodata(const std::string& reason) { std::printf("NODATA:%s\n", reason.c_str()); }

/* ===========================================================================
 * ABI layout manifest
 * ========================================================================= */

struct FieldLayout {
    const char* name;
    std::size_t offset;
    std::size_t size;
    std::size_t align;
};

struct StructLayout {
    const char*              name;
    const char*              header;
    std::size_t              size;
    std::size_t              align;
    std::vector<FieldLayout> fields;
};

#define ABI_FIELD(T, f) \
    FieldLayout{#f, offsetof(T, f), sizeof(((T*)nullptr)->f), alignof(decltype(((T*)nullptr)->f))}

std::vector<StructLayout> canonical_layouts() {
    std::vector<StructLayout> out;
    out.push_back(StructLayout{"CyberSessionId", "include/cyber/harness_abi.h",
                               sizeof(CyberSessionId), alignof(CyberSessionId),
                               {ABI_FIELD(CyberSessionId, hns_id),
                                ABI_FIELD(CyberSessionId, issuer_sha256)}});
    out.push_back(StructLayout{"CyberTelemetryFrame", "include/cyber/harness_abi.h",
                               sizeof(CyberTelemetryFrame), alignof(CyberTelemetryFrame),
                               {ABI_FIELD(CyberTelemetryFrame, lamport_seq),
                                ABI_FIELD(CyberTelemetryFrame, ts_ns),
                                ABI_FIELD(CyberTelemetryFrame, event_kind),
                                ABI_FIELD(CyberTelemetryFrame, source_cid),
                                ABI_FIELD(CyberTelemetryFrame, target_cid),
                                ABI_FIELD(CyberTelemetryFrame, flags),
                                ABI_FIELD(CyberTelemetryFrame, metric_q16),
                                ABI_FIELD(CyberTelemetryFrame, payload_offset),
                                ABI_FIELD(CyberTelemetryFrame, payload_len),
                                ABI_FIELD(CyberTelemetryFrame, crc32c)}});
    out.push_back(StructLayout{"cyber_telemetry_frame_v2_t", "include/cyber/harness_abi.h",
                               sizeof(cyber_telemetry_frame_v2_t),
                               alignof(cyber_telemetry_frame_v2_t),
                               {ABI_FIELD(cyber_telemetry_frame_v2_t, lamport_seq),
                                ABI_FIELD(cyber_telemetry_frame_v2_t, ts_mono_ns),
                                ABI_FIELD(cyber_telemetry_frame_v2_t, event_kind),
                                ABI_FIELD(cyber_telemetry_frame_v2_t, phase_id),
                                ABI_FIELD(cyber_telemetry_frame_v2_t, rss_mib),
                                ABI_FIELD(cyber_telemetry_frame_v2_t, vram_used_mib),
                                ABI_FIELD(cyber_telemetry_frame_v2_t, gpu_temp_deci_c),
                                ABI_FIELD(cyber_telemetry_frame_v2_t, tokens_per_sec_x10),
                                ABI_FIELD(cyber_telemetry_frame_v2_t, energy_uj_delta),
                                ABI_FIELD(cyber_telemetry_frame_v2_t, heap_alloc_count),
                                ABI_FIELD(cyber_telemetry_frame_v2_t, payload_hash_lo)}});
    out.push_back(StructLayout{"CyberSpscRing", "include/cyber/harness_abi.h",
                               sizeof(CyberSpscRing), alignof(CyberSpscRing),
                               {ABI_FIELD(CyberSpscRing, head),
                                ABI_FIELD(CyberSpscRing, tail),
                                ABI_FIELD(CyberSpscRing, slots)}});
    out.push_back(StructLayout{"CyberScreenVertex", "include/cyber/harness_abi.h",
                               sizeof(CyberScreenVertex), alignof(CyberScreenVertex),
                               {ABI_FIELD(CyberScreenVertex, x), ABI_FIELD(CyberScreenVertex, y),
                                ABI_FIELD(CyberScreenVertex, depth),
                                ABI_FIELD(CyberScreenVertex, cid)}});
    out.push_back(StructLayout{"CyberUIColor", "gui/cyberui/include/cyberui/cyberui.h",
                               sizeof(CyberUIColor), alignof(CyberUIColor),
                               {ABI_FIELD(CyberUIColor, r), ABI_FIELD(CyberUIColor, g),
                                ABI_FIELD(CyberUIColor, b), ABI_FIELD(CyberUIColor, a)}});
    out.push_back(StructLayout{"CyberUIRect", "gui/cyberui/include/cyberui/cyberui.h",
                               sizeof(CyberUIRect), alignof(CyberUIRect),
                               {ABI_FIELD(CyberUIRect, x), ABI_FIELD(CyberUIRect, y),
                                ABI_FIELD(CyberUIRect, w), ABI_FIELD(CyberUIRect, h)}});
    return out;
}

struct GoldenField {
    std::string_view name;
    std::size_t      offset;
    std::size_t      size;
};

struct GoldenStruct {
    std::string_view             name;
    std::size_t                  size;
    std::size_t                  align;
    std::vector<GoldenField>     fields;
};

/* The contract as consumed by gui/avalonia/Interop/NativeInterop.cs. A header
 * edit that is not mirrored here fails RED. */
const std::vector<GoldenStruct>& golden_layouts() {
    static const std::vector<GoldenStruct> kGolden = {
        {"CyberSessionId", 64, 64, {{"hns_id", 0, 32}, {"issuer_sha256", 32, 32}}},
        {"CyberTelemetryFrame", 64, 64,
         {{"lamport_seq", 0, 8}, {"ts_ns", 8, 8}, {"event_kind", 16, 4},
          {"source_cid", 20, 4}, {"target_cid", 24, 4}, {"flags", 28, 4},
          {"metric_q16", 32, 8}, {"payload_offset", 40, 8}, {"payload_len", 48, 4},
          {"crc32c", 52, 4}}},
        {"cyber_telemetry_frame_v2_t", 64, 64,
         {{"lamport_seq", 0, 8}, {"ts_mono_ns", 8, 8}, {"event_kind", 16, 4},
          {"phase_id", 20, 4}, {"rss_mib", 24, 4}, {"vram_used_mib", 28, 4},
          {"gpu_temp_deci_c", 32, 4}, {"tokens_per_sec_x10", 36, 4},
          {"energy_uj_delta", 40, 8}, {"heap_alloc_count", 48, 8},
          {"payload_hash_lo", 56, 8}}},
        {"CyberSpscRing", 128 + CYBER_SPSC_RING_SLOTS * 64, 64,
         {{"head", 0, 8}, {"tail", 64, 8}, {"slots", 128, CYBER_SPSC_RING_SLOTS * 64}}},
        {"CyberScreenVertex", 16, 16,
         {{"x", 0, 4}, {"y", 4, 4}, {"depth", 8, 4}, {"cid", 12, 4}}},
        {"CyberUIColor", 4, 1, {{"r", 0, 1}, {"g", 1, 1}, {"b", 2, 1}, {"a", 3, 1}}},
        {"CyberUIRect", 16, 4, {{"x", 0, 4}, {"y", 4, 4}, {"w", 8, 4}, {"h", 12, 4}}},
    };
    return kGolden;
}

/* Compare one observed layout against the golden contract. The returned
 * messages are the gate's verdict: empty means the layout is accepted, any
 * message means RED. Shared by the canonical manifest check and the
 * 4-byte-padding-shift negative control so both run the same gate. */
std::vector<std::string> layout_mismatches(const StructLayout& s, const GoldenStruct& g) {
    std::vector<std::string> out;
    if (s.size != g.size) {
        out.push_back("abi-size:" + std::string(g.name) + ":" + std::to_string(s.size) +
                      "!=" + std::to_string(g.size));
    }
    if (s.align != g.align) {
        out.push_back("abi-align:" + std::string(g.name) + ":" + std::to_string(s.align) +
                      "!=" + std::to_string(g.align));
    }
    if (s.fields.size() != g.fields.size()) {
        out.push_back("abi-field-count:" + std::string(g.name));
    }
    for (const GoldenField& gf : g.fields) {
        const FieldLayout* f = nullptr;
        for (const FieldLayout& candidate : s.fields) {
            if (gf.name == candidate.name) f = &candidate;
        }
        if (f == nullptr) {
            out.push_back("abi-missing-field:" + std::string(g.name) + "." +
                          std::string(gf.name));
            continue;
        }
        if (f->offset != gf.offset) {
            out.push_back("abi-offset:" + std::string(g.name) + "." + std::string(gf.name) +
                          ":" + std::to_string(f->offset) + "!=" + std::to_string(gf.offset));
        }
        if (f->size != gf.size) {
            out.push_back("abi-field-size:" + std::string(g.name) + "." +
                          std::string(gf.name) + ":" + std::to_string(f->size) + "!=" +
                          std::to_string(gf.size));
        }
    }
    return out;
}

std::string manifest_json() {
    const std::vector<StructLayout> layouts = canonical_layouts();
    std::ostringstream o;
    o << "{\n";
    o << "  \"schema\": \"cyber-abi-manifest.v1\",\n";
    o << "  \"abi\": {\n";
    o << "    \"cyber_harness_abi_version\": " << CYBER_HARNESS_ABI_VERSION << ",\n";
    o << "    \"cyber_harness_abi_version_hex\": \"0x" << std::hex << CYBER_HARNESS_ABI_VERSION
      << std::dec << "\",\n";
    o << "    \"cyberui_abi_major\": " << CYBERUI_ABI_MAJOR << ",\n";
    o << "    \"cyberui_abi_minor\": " << CYBERUI_ABI_MINOR << ",\n";
    o << "    \"spsc_ring_slots\": " << CYBER_SPSC_RING_SLOTS << "\n";
    o << "  },\n";
    o << "  \"structs\": [\n";
    for (std::size_t si = 0; si < layouts.size(); ++si) {
        const StructLayout& s = layouts[si];
        o << "    {\n";
        o << "      \"name\": \"" << s.name << "\",\n";
        o << "      \"header\": \"" << s.header << "\",\n";
        o << "      \"size\": " << s.size << ",\n";
        o << "      \"align\": " << s.align << ",\n";
        o << "      \"fields\": [\n";
        for (std::size_t fi = 0; fi < s.fields.size(); ++fi) {
            const FieldLayout& f = s.fields[fi];
            o << "        {\"name\": \"" << f.name << "\", \"offset\": " << f.offset
              << ", \"size\": " << f.size << ", \"align\": " << f.align << "}";
            o << (fi + 1 == s.fields.size() ? "\n" : ",\n");
        }
        o << "      ]\n";
        o << "    }" << (si + 1 == layouts.size() ? "\n" : ",\n");
    }
    o << "  ]\n";
    o << "}\n";
    return o.str();
}

void check_layouts() {
    const std::vector<StructLayout> layouts = canonical_layouts();
    const std::vector<GoldenStruct>& golden = golden_layouts();
    check(layouts.size() == golden.size(),
          "abi-manifest-struct-count:" + std::to_string(layouts.size()) + "!=" +
              std::to_string(golden.size()));
    for (const GoldenStruct& g : golden) {
        const StructLayout* s = nullptr;
        for (const StructLayout& candidate : layouts) {
            if (g.name == candidate.name) s = &candidate;
        }
        if (s == nullptr) {
            check(false, "abi-manifest-missing-struct:" + std::string(g.name));
            continue;
        }
        const std::vector<std::string> mismatches = layout_mismatches(*s, g);
        check(mismatches.empty(), "abi-layout-matches:" + std::string(g.name));
        for (const std::string& mismatch : mismatches) {
            std::fprintf(stderr, "  %s\n", mismatch.c_str());
        }
    }

    /* The exported JSON must round-trip through the strict reader. */
    const std::string json = manifest_json();
    const cyber::json::ParseResult parsed = cyber::json::parse(json);
    check(parsed.ok, "abi-manifest-json-parse:" +
                         std::string(cyber::json::parse_error_name(parsed.error)));
    if (parsed.ok) {
        std::string schema;
        check(cyber::json::read_string(parsed.value, "schema", &schema) &&
                  schema == "cyber-abi-manifest.v1",
              "abi-manifest-json-schema");
        const cyber::json::Value* structs = parsed.value.find("structs");
        check(structs != nullptr &&
                  structs->kind == cyber::json::Value::Kind::Array &&
                  structs->items.size() == golden.size(),
              "abi-manifest-json-structs");
    }
}

/* Plan 10 REQ-A10-03: version negotiation is fail-closed, never best-effort. */
void check_abi_negotiation() {
    const uint32_t major = CYBER_HARNESS_ABI_MAJOR;
    const uint32_t minor = CYBER_HARNESS_ABI_MINOR;
    CyberAbiNegotiation neg{};
    check(cyber_negotiate_abi(static_cast<int32_t>(major), static_cast<int32_t>(minor),
                              &neg) == CYBER_ABI_OK,
          "abi-negotiate-same-major-accepted");
    check(neg.server_major == major && neg.server_minor == minor &&
              neg.min_supported_minor == CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR &&
              neg.max_supported_minor == CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR,
          "abi-negotiate-reports-server-version-and-window");
    check(cyber_negotiate_abi(static_cast<int32_t>(major + 1u),
                              static_cast<int32_t>(minor), &neg) == CYBER_ABI_EMAJOR,
          "abi-negotiate-newer-major-refused");
    check(cyber_negotiate_abi(static_cast<int32_t>(major - 1u),
                              static_cast<int32_t>(minor), &neg) == CYBER_ABI_EMAJOR,
          "abi-negotiate-older-major-refused");
    check(cyber_negotiate_abi(
              static_cast<int32_t>(major),
              static_cast<int32_t>(CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR + 1u),
              &neg) == CYBER_ABI_EMINOR,
          "abi-negotiate-unsupported-minor-refused");
    check(cyber_negotiate_abi(-1, static_cast<int32_t>(minor), &neg) ==
              CYBER_ABI_EINVAL,
          "abi-negotiate-negative-major-invalid");
    check(cyber_negotiate_abi(static_cast<int32_t>(major), -1, &neg) ==
              CYBER_ABI_EINVAL,
          "abi-negotiate-negative-minor-invalid");
}

/* ===========================================================================
 * 4-byte padding-shift negative control
 * ========================================================================= */

/* The fixture is a real violating layout: same sizeof/alignof as the canonical
 * frame, one extra 4-byte word after event_kind. If the gate accepted it, a
 * silent ABI corruption would ship. */
void check_padding_shift_fixture() {
    const GoldenStruct* frame = nullptr;
    for (const GoldenStruct& g : golden_layouts()) {
        if (g.name == "CyberTelemetryFrame") frame = &g;
    }
    check(frame != nullptr, "abi-padding-shift-golden-frame-present");
    if (frame == nullptr) return;

    const StructLayout shifted{
        "CyberTelemetryFrame", "tests/fixtures/abi_4byte_padding_shift.h",
        sizeof(CyberTelemetryFramePadded), alignof(CyberTelemetryFramePadded),
        {ABI_FIELD(CyberTelemetryFramePadded, lamport_seq),
         ABI_FIELD(CyberTelemetryFramePadded, ts_ns),
         ABI_FIELD(CyberTelemetryFramePadded, event_kind),
         ABI_FIELD(CyberTelemetryFramePadded, injected_pad_4bytes),
         ABI_FIELD(CyberTelemetryFramePadded, source_cid),
         ABI_FIELD(CyberTelemetryFramePadded, target_cid),
         ABI_FIELD(CyberTelemetryFramePadded, flags),
         ABI_FIELD(CyberTelemetryFramePadded, metric_q16),
         ABI_FIELD(CyberTelemetryFramePadded, payload_offset),
         ABI_FIELD(CyberTelemetryFramePadded, payload_len),
         ABI_FIELD(CyberTelemetryFramePadded, crc32c)}};

    /* Size/align agree: only offsetof can catch this fixture. */
    check(shifted.size == frame->size && shifted.align == frame->align,
          "abi-padding-shift-fixture-keeps-sizeof-and-align");

    const std::vector<std::string> mismatches = layout_mismatches(shifted, *frame);
    check(!mismatches.empty(), "abi-padding-shift-fixture-must-fail-manifest-gate");
    bool saw_source = false;
    bool saw_target = false;
    for (const std::string& mismatch : mismatches) {
        saw_source = saw_source || mismatch.rfind("abi-offset:CyberTelemetryFrame.source_cid:", 0) == 0;
        saw_target = saw_target || mismatch.rfind("abi-offset:CyberTelemetryFrame.target_cid:", 0) == 0;
    }
    check(saw_source && saw_target,
          "abi-padding-shift-fixture-reports-both-shifted-offsets");
    if (!mismatches.empty()) {
        std::printf("ABI_PADDING_SHIFT_REJECTED:source_cid=%zu:target_cid=%zu:sizeof=%zu\n",
                    offsetof(CyberTelemetryFramePadded, source_cid),
                    offsetof(CyberTelemetryFramePadded, target_cid),
                    sizeof(CyberTelemetryFramePadded));
        for (const std::string& mismatch : mismatches) {
            std::printf("  %s\n", mismatch.c_str());
        }
    }
}

/* ===========================================================================
 * Shadow-header negative control
 * ========================================================================= */

std::string run_capture(const std::string& cmd) {
    std::string out;
    FILE* fp = ::popen(cmd.c_str(), "r");
    if (fp == nullptr) return out;
    char buf[4096];
    std::size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof buf, fp)) > 0) out.append(buf, n);
    ::pclose(fp);
    return out;
}

std::size_t probe_offset(const std::string& probe_output, const std::string& field) {
    const std::string needle = field + " ";
    const std::size_t pos = probe_output.find(needle);
    if (pos == std::string::npos) return SIZE_MAX;
    return static_cast<std::size_t>(std::strtoull(probe_output.c_str() + pos + needle.size(), nullptr, 10));
}

void check_shadow_header(const fs::path& work) {
    std::string header;
    {
        std::ifstream ifs(fs::path(test_support::harness_root()) / "include/cyber/harness_abi.h");
        if (!ifs) {
            nodata("harness-abi-header-unreadable");
            check(false, "abi-shadow-header-unreadable");
            return;
        }
        header.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
    }
    const std::string source_line = "    uint32_t source_cid;        /* Dense 32-bit PCSR node ID */\n";
    const std::string target_line = "    uint32_t target_cid;\n";
    check(header.find(source_line) != std::string::npos &&
              header.find(target_line) != std::string::npos,
          "abi-shadow-header-anchor-lines-present");

    /* A shifted header: swap two 4-byte fields. sizeof stays 64, so only the
     * offsets move - exactly the silent-corruption case this gate exists for. */
    std::string shifted = header;
    const std::size_t sp = shifted.find(source_line);
    const std::size_t tp = shifted.find(target_line);
    if (sp != std::string::npos && tp != std::string::npos) {
        shifted.replace(tp, target_line.size(), source_line);
        shifted.replace(sp, source_line.size(), target_line);
    }

    const std::string probe = R"(#include <cstddef>
#include <cstdio>
#include "harness_abi.h"
int main() {
    std::printf("source_cid %zu\n", offsetof(CyberTelemetryFrame, source_cid));
    std::printf("target_cid %zu\n", offsetof(CyberTelemetryFrame, target_cid));
    return 0;
}
)";

    const auto run_variant = [&](const std::string& name, const std::string& text,
                                 const std::string& probe_src) {
        const fs::path dir = work / ("shadow_" + name);
        std::error_code ec;
        fs::create_directories(dir, ec);
        std::ofstream(dir / "harness_abi.h") << text;
        std::ofstream(dir / "probe.cpp") << probe_src;
        const std::string cmd = "g++ -std=c++23 -I'" + dir.string() + "' '" +
                                (dir / "probe.cpp").string() + "' -o '" +
                                (dir / "probe").string() + "' 2>'" + (dir / "err.log").string() +
                                "' && '" + (dir / "probe").string() + "'";
        return run_capture(cmd);
    };

    const std::string identity = run_variant("identity", header, probe);
    check(probe_offset(identity, "source_cid") == offsetof(CyberTelemetryFrame, source_cid) &&
              probe_offset(identity, "target_cid") == offsetof(CyberTelemetryFrame, target_cid),
          "abi-shadow-identity-control-matches");

    const std::string shifted_out = run_variant("shifted", shifted, probe);
    const std::size_t shifted_source = probe_offset(shifted_out, "source_cid");
    const std::size_t shifted_target = probe_offset(shifted_out, "target_cid");
    const bool detected = shifted_source != offsetof(CyberTelemetryFrame, source_cid) ||
                          shifted_target != offsetof(CyberTelemetryFrame, target_cid);
    check(detected, "abi-shadow-shifted-field-must-fail-red");
    if (detected) {
        std::printf("SHADOW_ABI_SHIFT_DETECTED:source_cid=%zu->%zu:target_cid=%zu->%zu\n",
                    offsetof(CyberTelemetryFrame, source_cid), shifted_source,
                    offsetof(CyberTelemetryFrame, target_cid), shifted_target);
    }

    /* v2: a 4-byte shift between two u32 fields keeps sizeof == 64. The
     * header's own static_assert offset manifest rejects it at compile time;
     * the probe (if it compiles) would report the moved offsets. Either way
     * the gate is RED, never a silent pass. */
    const std::string v2_swap_a = "    uint32_t vram_used_mib;     /* Offset 28 */\n";
    const std::string v2_swap_b =
        "    uint32_t gpu_temp_deci_c;   /* Offset 32: 725 == 72.5 C (NODATA => U32 max) */\n";
    check(header.find(v2_swap_a) != std::string::npos &&
              header.find(v2_swap_b) != std::string::npos,
          "abi-shadow-v2-anchor-lines-present");
    std::string shifted_v2 = header;
    const std::size_t ap = shifted_v2.find(v2_swap_a);
    const std::size_t bp = shifted_v2.find(v2_swap_b);
    if (ap != std::string::npos && bp != std::string::npos) {
        shifted_v2.replace(bp, v2_swap_b.size(), v2_swap_a);
        shifted_v2.replace(ap, v2_swap_a.size(), v2_swap_b);
    }
    const std::string v2_probe = R"(#include <cstddef>
#include <cstdio>
#include "harness_abi.h"
int main() {
    std::printf("vram_used_mib %zu\n", offsetof(cyber_telemetry_frame_v2_t, vram_used_mib));
    std::printf("gpu_temp_deci_c %zu\n", offsetof(cyber_telemetry_frame_v2_t, gpu_temp_deci_c));
    return 0;
}
)";
    const std::string identity_v2 = run_variant("v2_identity", header, v2_probe);
    check(probe_offset(identity_v2, "vram_used_mib") ==
                  offsetof(cyber_telemetry_frame_v2_t, vram_used_mib) &&
              probe_offset(identity_v2, "gpu_temp_deci_c") ==
                  offsetof(cyber_telemetry_frame_v2_t, gpu_temp_deci_c),
          "abi-shadow-v2-identity-control-matches");
    const std::string shifted_v2_out = run_variant("v2_shifted", shifted_v2, v2_probe);
    const bool v2_detected =
        probe_offset(shifted_v2_out, "vram_used_mib") !=
            offsetof(cyber_telemetry_frame_v2_t, vram_used_mib) ||
        probe_offset(shifted_v2_out, "gpu_temp_deci_c") !=
            offsetof(cyber_telemetry_frame_v2_t, gpu_temp_deci_c);
    check(v2_detected, "abi-shadow-v2-shifted-field-must-fail-red");
    if (v2_detected) {
        std::printf("SHADOW_ABI_V2_SHIFT_REJECTED:vram=%zu->%zu:gpu_temp=%zu->%zu\n",
                    offsetof(cyber_telemetry_frame_v2_t, vram_used_mib),
                    probe_offset(shifted_v2_out, "vram_used_mib"),
                    offsetof(cyber_telemetry_frame_v2_t, gpu_temp_deci_c),
                    probe_offset(shifted_v2_out, "gpu_temp_deci_c"));
    }
}

/* ===========================================================================
 * v2 flight recorder: typed sentinels are NODATA, never 0
 * ========================================================================= */

void check_v2_flight_recorder() {
    using F = cyber_telemetry_frame_v2_t;

    check(!cyber_telemetry_u32_measured(CYBER_TELEMETRY_U32_NODATA),
          "v2-u32-sentinel-decodes-nodata");
    check(!cyber_telemetry_u64_measured(CYBER_TELEMETRY_U64_NODATA),
          "v2-u64-sentinel-decodes-nodata");
    check(cyber_telemetry_u32_measured(0), "v2-u32-zero-is-measured-not-nodata");
    check(cyber_telemetry_u64_measured(0), "v2-u64-zero-is-measured-not-nodata");

    CyberSpscRing ring{};
    F produced{};
    produced.lamport_seq        = 7;
    produced.ts_mono_ns         = 123456789;
    produced.event_kind         = CYBER_EVT_SEAL;
    produced.phase_id           = CYBER_TELEMETRY_U32_NODATA;
    produced.rss_mib            = 42;
    produced.vram_used_mib      = CYBER_TELEMETRY_U32_NODATA;
    produced.gpu_temp_deci_c    = CYBER_TELEMETRY_U32_NODATA;
    produced.tokens_per_sec_x10 = CYBER_TELEMETRY_U32_NODATA;
    produced.energy_uj_delta    = CYBER_TELEMETRY_U64_NODATA;
    produced.heap_alloc_count   = 0; /* a real zero: push must not overwrite it */
    produced.payload_hash_lo    = 0xDEADBEEFCAFEF00Dull;
    check(cyber_ring_push_v2(&ring, &produced) == 0, "v2-ring-push");

    /* A v1 reader can safely read the shared prefix and detect the layout. */
    const CyberTelemetryFrame& raw = ring.slots[0];
    check(cyber_frame_is_v2(&raw) == 1, "v2-tag-visible-to-v1-reader");
    check((raw.event_kind & CYBER_EVT_KIND_MASK) == CYBER_EVT_SEAL, "v2-event-kind-masked");
    check(raw.lamport_seq == produced.lamport_seq && raw.ts_ns == produced.ts_mono_ns,
          "v2-v1-shared-prefix-readable");

    F popped[4]{};
    check(cyber_ring_pop_batch_v2(&ring, popped, 4) == 1, "v2-ring-pop-count");
    check(!cyber_telemetry_u32_measured(popped[0].phase_id) &&
              popped[0].phase_id == CYBER_TELEMETRY_U32_NODATA,
          "v2-phase-sentinel-preserved-not-zeroed");
    check(!cyber_telemetry_u32_measured(popped[0].gpu_temp_deci_c),
          "v2-gpu-temp-sentinel-decodes-nodata");
    check(!cyber_telemetry_u64_measured(popped[0].energy_uj_delta),
          "v2-energy-sentinel-decodes-nodata");
    check(popped[0].heap_alloc_count == 0, "v2-real-zero-heap-count-preserved");
    check(popped[0].rss_mib == 42, "v2-measured-field-preserved");
    check(popped[0].payload_hash_lo == produced.payload_hash_lo,
          "v2-payload-hash-preserved");

    /* A v1 frame on the same ring is skipped by the v2 drain, never decoded as v2. */
    CyberTelemetryFrame legacy{};
    legacy.event_kind = CYBER_EVT_PHASE;
    check(cyber_ring_push(&ring, &legacy) == 0, "v1-ring-push");
    check(cyber_ring_pop_batch_v2(&ring, popped, 4) == 0, "v2-pop-skips-v1-frame");
}

/* ===========================================================================
 * SQLite fixture helpers
 * ========================================================================= */

namespace sql = cyber::sqlite;

struct Db {
    sqlite3* handle = nullptr;
    ~Db() {
        if (handle != nullptr) sql::Api::get().close_v2(handle);
    }
    Db() = default;
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
};

bool open_db(const fs::path& path, Db& out, std::string& err) {
    const auto& api = sql::Api::get();
    const int rc = api.open_v2(path.string().c_str(), &out.handle,
                              SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK || out.handle == nullptr) {
        err = "sqlite-open-failed:" + path.string() + ":" +
              (out.handle ? api.errmsg(out.handle) : std::to_string(rc));
        return false;
    }
    api.busy_timeout(out.handle, 5000);
    return true;
}

bool exec_sql(sqlite3* db, const std::string& sql_text, std::string& err) {
    const auto& api = sql::Api::get();
    char* errmsg = nullptr;
    const int rc = api.exec(db, sql_text.c_str(), nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        err = errmsg != nullptr ? errmsg : api.errmsg(db);
        err += ":";
        err += sql_text.substr(0, 120);
        if (errmsg != nullptr) api.free(errmsg);
        return false;
    }
    return true;
}

int64_t query_int(sqlite3* db, const std::string& sql_text) {
    const auto& api = sql::Api::get();
    sqlite3_stmt* stmt = nullptr;
    int64_t value = -1;
    if (api.prepare_v2(db, sql_text.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return -1;
    if (api.step(stmt) == SQLITE_ROW) value = api.column_int64(stmt, 0);
    api.finalize(stmt);
    return value;
}

std::string query_text(sqlite3* db, const std::string& sql_text) {
    const auto& api = sql::Api::get();
    sqlite3_stmt* stmt = nullptr;
    std::string value;
    if (api.prepare_v2(db, sql_text.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return value;
    if (api.step(stmt) == SQLITE_ROW) {
        const unsigned char* text = api.column_text(stmt, 0);
        if (text != nullptr) value.assign(reinterpret_cast<const char*>(text));
    }
    api.finalize(stmt);
    return value;
}

struct ReceiptRow {
    int64_t     seq = 0;
    std::string payload;
    std::string sha;
    std::string parent;
};

std::vector<ReceiptRow> build_receipt_chain(int count) {
    std::vector<ReceiptRow> rows;
    rows.reserve(static_cast<std::size_t>(count));
    std::string parent;
    for (int i = 0; i < count; ++i) {
        ReceiptRow row;
        row.seq = i;
        row.payload = "sealed-receipt-" + std::to_string(i) + "-" +
                      std::string(8, static_cast<char>('a' + (i % 26)));
        cyber::metrology::ReceiptEnvelope env;
        env.id = std::to_string(i);
        env.producer = "wal-fixture-producer";
        env.payload = row.payload;
        env.chain_parent = parent;
        row.sha = cyber::metrology::receipt_sha256(env);
        row.parent = parent;
        parent = row.sha;
        rows.push_back(std::move(row));
    }
    return rows;
}

bool insert_receipt(sqlite3* db, const ReceiptRow& row, std::string& err) {
    const auto& api = sql::Api::get();
    sqlite3_stmt* stmt = nullptr;
    const char* sql_text =
        "INSERT INTO events(seq, kind, payload, receipt_sha, chain_parent) VALUES(?,?,?,?,?)";
    if (api.prepare_v2(db, sql_text, -1, &stmt, nullptr) != SQLITE_OK) {
        err = "prepare-insert-failed";
        return false;
    }
    api.bind_int64(stmt, 1, row.seq);
    api.bind_text(stmt, 2, "SEAL", -1, CYBER_SQLITE_TRANSIENT);
    api.bind_text(stmt, 3, row.payload.c_str(), -1, CYBER_SQLITE_TRANSIENT);
    api.bind_text(stmt, 4, row.sha.c_str(), -1, CYBER_SQLITE_TRANSIENT);
    api.bind_text(stmt, 5, row.parent.c_str(), -1, CYBER_SQLITE_TRANSIENT);
    const int rc = api.step(stmt);
    api.finalize(stmt);
    if (rc != SQLITE_DONE) {
        err = "insert-receipt-failed:" + std::to_string(rc);
        return false;
    }
    return true;
}

std::vector<ReceiptRow> read_receipts(sqlite3* db) {
    const auto& api = sql::Api::get();
    std::vector<ReceiptRow> rows;
    sqlite3_stmt* stmt = nullptr;
    const char* sql_text =
        "SELECT seq, payload, receipt_sha, chain_parent FROM events ORDER BY seq";
    if (api.prepare_v2(db, sql_text, -1, &stmt, nullptr) != SQLITE_OK) return rows;
    while (api.step(stmt) == SQLITE_ROW) {
        ReceiptRow row;
        row.seq = api.column_int64(stmt, 0);
        if (const unsigned char* p = api.column_text(stmt, 1)) row.payload = reinterpret_cast<const char*>(p);
        if (const unsigned char* p = api.column_text(stmt, 2)) row.sha = reinterpret_cast<const char*>(p);
        if (const unsigned char* p = api.column_text(stmt, 3)) row.parent = reinterpret_cast<const char*>(p);
        rows.push_back(std::move(row));
    }
    api.finalize(stmt);
    return rows;
}

/* Replays the stored chain through the independent verifier. The producer is
 * the fixture, the judge is this test: producer != judge. */
cyber::metrology::VerifyOutcome replay_rows(const std::vector<ReceiptRow>& rows,
                                           std::vector<cyber::metrology::VerifyReport>& reports) {
    std::vector<cyber::metrology::ReceiptEnvelope> envelopes;
    envelopes.reserve(rows.size());
    for (const ReceiptRow& row : rows) {
        cyber::metrology::ReceiptEnvelope env;
        env.id = std::to_string(row.seq);
        env.producer = "wal-fixture-producer";
        env.payload = row.payload;
        env.sha256 = row.sha;
        env.chain_parent = row.parent;
        envelopes.push_back(std::move(env));
    }
    cyber::metrology::VerifyOptions options;
    options.judge_identity = "abi-test-judge";
    options.require_chain = true;
    reports = cyber::metrology::replay_chain(envelopes, options);
    if (reports.empty()) return cyber::metrology::VerifyOutcome::NoData;
    for (const auto& report : reports) {
        if (report.outcome != cyber::metrology::VerifyOutcome::Valid) return report.outcome;
    }
    return cyber::metrology::VerifyOutcome::Valid;
}

/* ===========================================================================
 * SQLite v1 -> v2 forward migration + fail-closed downgrade
 * ========================================================================= */

constexpr int kMigrationRows = 48;

bool create_v1_fixture(const fs::path& path, std::string& err) {
    Db db;
    if (!open_db(path, db, err)) return false;
    const std::string schema =
        "PRAGMA journal_mode=WAL;\n"
        "CREATE TABLE schema_meta (version INTEGER NOT NULL);\n"
        "INSERT INTO schema_meta(version) VALUES (1);\n"
        "CREATE TABLE events (\n"
        "  seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL,\n"
        "  receipt_sha TEXT NOT NULL, chain_parent TEXT NOT NULL);\n"
        "CREATE TABLE sealed_receipts (seq INTEGER PRIMARY KEY, receipt_sha TEXT NOT NULL);\n";
    if (!exec_sql(db.handle, schema, err)) return false;
    for (const ReceiptRow& row : build_receipt_chain(kMigrationRows)) {
        if (!insert_receipt(db.handle, row, err)) return false;
    }
    if (!exec_sql(db.handle, "INSERT INTO sealed_receipts(seq, receipt_sha) "
                             "SELECT seq, receipt_sha FROM events;", err)) {
        return false;
    }
    return true;
}

/* Returns the empty string on success, or a typed NODATA:<reason>. */
std::string migrate_schema(sqlite3* db, int target_version) {
    const int64_t current = query_int(db, "SELECT version FROM schema_meta LIMIT 1");
    if (current < 0) return "NODATA:schema-version-unreadable";
    if (target_version < current) {
        return "NODATA:schema-downgrade-refused:current=" + std::to_string(current) +
               ":target=" + std::to_string(target_version);
    }
    if (target_version == current) return {};
    if (target_version != 2) return "NODATA:schema-unknown-target:" + std::to_string(target_version);

    std::string err;
    const std::string migration =
        "BEGIN IMMEDIATE;\n"
        "ALTER TABLE events ADD COLUMN phase_id INTEGER NOT NULL DEFAULT 0;\n"
        "CREATE TABLE IF NOT EXISTS session_turns (\n"
        "  turn_id INTEGER PRIMARY KEY,\n"
        "  event_seq INTEGER NOT NULL REFERENCES events(seq),\n"
        "  summary TEXT NOT NULL);\n"
        "INSERT INTO session_turns(event_seq, summary)\n"
        "  SELECT seq, kind || ':' || substr(receipt_sha, 1, 8) FROM events;\n"
        "UPDATE events SET phase_id = 7 WHERE seq % 2 = 0;\n"
        "UPDATE schema_meta SET version = 2;\n"
        "PRAGMA user_version = 2;\n"
        "COMMIT;\n";
    if (!exec_sql(db, migration, err)) {
        (void)exec_sql(db, "ROLLBACK;", err);
        return "NODATA:schema-migration-failed:" + err;
    }
    return {};
}

void check_sqlite_forward_migration(const fs::path& work) {
    const fs::path fixture = work / "schema_v1.db";
    std::error_code ec;
    fs::remove(fixture, ec);
    fs::remove(fixture.string() + "-wal", ec);
    fs::remove(fixture.string() + "-shm", ec);

    std::string err;
    check(create_v1_fixture(fixture, err), "schema-v1-fixture-created:" + err);

    {
        Db db;
        check(open_db(fixture, db, err), "schema-v1-open:" + err);
        const int64_t version = query_int(db.handle, "SELECT version FROM schema_meta LIMIT 1");
        check(version == 1, "schema-v1-version-is-1:got=" + std::to_string(version));
        std::vector<cyber::metrology::VerifyReport> reports;
        check(replay_rows(read_receipts(db.handle), reports) ==
                  cyber::metrology::VerifyOutcome::Valid,
              "schema-v1-chain-valid");
        check(migrate_schema(db.handle, 2).empty(), "schema-forward-migrate-v1-to-v2");
        check(query_int(db.handle, "SELECT version FROM schema_meta LIMIT 1") == 2,
              "schema-v2-version-is-2");
        check(query_int(db.handle, "SELECT count(*) FROM events") == kMigrationRows,
              "schema-v2-preserves-every-event");
        check(query_int(db.handle, "SELECT count(*) FROM session_turns") == kMigrationRows,
              "schema-v2-backfills-session_turns");
        check(query_int(db.handle, "SELECT count(*) FROM events WHERE phase_id = 7") ==
                  kMigrationRows / 2,
              "schema-v2-backfills-phase_id");
    }

    /* Both forward re-entry and a downgrade attempt happen on the migrated db. */
    {
        Db db;
        check(open_db(fixture, db, err), "schema-v2-reopen:" + err);
        const std::string idempotent = migrate_schema(db.handle, 2);
        check(idempotent.empty(), "schema-forward-idempotent:" + idempotent);

        const std::vector<ReceiptRow> before = read_receipts(db.handle);
        const std::string downgrade = migrate_schema(db.handle, 1);
        check(downgrade.rfind("NODATA:schema-downgrade-refused", 0) == 0,
              "schema-downgrade-fails-closed:" + downgrade);
        const std::vector<ReceiptRow> after = read_receipts(db.handle);
        check(query_int(db.handle, "SELECT version FROM schema_meta LIMIT 1") == 2,
              "schema-downgrade-does-not-change-version");
        check(before.size() == after.size(), "schema-downgrade-does-not-drop-rows");
        bool identical = before.size() == after.size();
        for (std::size_t i = 0; identical && i < before.size(); ++i) {
            identical = before[i].seq == after[i].seq && before[i].sha == after[i].sha &&
                        before[i].payload == after[i].payload &&
                        before[i].parent == after[i].parent;
        }
        check(identical, "schema-downgrade-leaves-every-receipt-intact");
    }
}

/* ===========================================================================
 * Torn WAL recovery
 * ========================================================================= */

constexpr int kCheckpointRows = 32;
constexpr int kWallRows = 8;

void check_torn_wal(const fs::path& work) {
    const fs::path live = work / "torn_live.db";
    const fs::path copy = work / "torn_copy.db";
    std::error_code ec;
    for (const fs::path& p : {live, copy}) {
        fs::remove(p, ec);
        fs::remove(p.string() + "-wal", ec);
        fs::remove(p.string() + "-shm", ec);
    }
    const std::vector<ReceiptRow> chain = build_receipt_chain(kCheckpointRows + kWallRows);

    std::string checkpoint_head;
    {
        Db db;
        std::string err;
        check(open_db(live, db, err), "torn-open-live:" + err);
        check(exec_sql(db.handle,
                       "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;\n"
                       "CREATE TABLE events (\n"
                       "  seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL,\n"
                       "  receipt_sha TEXT NOT NULL, chain_parent TEXT NOT NULL);",
                       err),
              "torn-create-live-schema:" + err);
        check(query_text(db.handle, "PRAGMA journal_mode") == "wal",
              "torn-live-db-is-wal-mode");
        for (int i = 0; i < kCheckpointRows; ++i) {
            check(insert_receipt(db.handle, chain[static_cast<std::size_t>(i)], err),
                  "torn-insert-checkpoint-row:" + err);
        }
        check(exec_sql(db.handle, "PRAGMA wal_checkpoint(TRUNCATE);", err),
              "torn-checkpoint-truncate:" + err);
        checkpoint_head = chain[static_cast<std::size_t>(kCheckpointRows - 1)].sha;
        for (int i = kCheckpointRows; i < kCheckpointRows + kWallRows; ++i) {
            check(insert_receipt(db.handle, chain[static_cast<std::size_t>(i)], err),
                  "torn-insert-wal-row:" + err);
        }
        /* Copy the live pair while the frames are still only in the -wal. */
        fs::copy_file(live, copy, fs::copy_options::overwrite_existing, ec);
        check(!ec, "torn-copy-main-db:" + ec.message());
        const fs::path live_wal = fs::path(live.string() + "-wal");
        const fs::path copy_wal = fs::path(copy.string() + "-wal");
        check(fs::is_regular_file(live_wal, ec), "torn-live-wal-exists");
        fs::copy_file(live_wal, copy_wal, fs::copy_options::overwrite_existing, ec);
        check(!ec, "torn-copy-wal:" + ec.message());

        const uintmax_t wal_size = fs::file_size(copy_wal, ec);
        check(!ec && wal_size > 4096, "torn-wal-has-frames:" + std::to_string(wal_size));
        if (!ec && wal_size > 4096) {
            /* Cut inside the last frame: an incomplete trailing record. */
            fs::resize_file(copy_wal, wal_size - 1000, ec);
            check(!ec, "torn-truncate-wal-mid-frame:" + ec.message());
            std::printf("TORN_WAL_TRUNCATED:%ju->%ju\n", wal_size,
                        wal_size > 1000 ? wal_size - 1000 : 0);
        }
    }

    {
        Db db;
        std::string err;
        check(open_db(copy, db, err), "torn-reopen-copy:" + err);
        check(query_text(db.handle, "PRAGMA integrity_check") == "ok",
              "torn-recovered-integrity-ok");
        const std::vector<ReceiptRow> recovered = read_receipts(db.handle);
        check(recovered.size() >= static_cast<std::size_t>(kCheckpointRows),
              "torn-recovery-preserves-checkpoint-rows:got=" + std::to_string(recovered.size()));
        check(recovered.size() <= static_cast<std::size_t>(kCheckpointRows + kWallRows),
              "torn-recovery-never-invents-rows:got=" + std::to_string(recovered.size()));

        bool checkpoint_exact = recovered.size() >= static_cast<std::size_t>(kCheckpointRows);
        for (int i = 0; checkpoint_exact && i < kCheckpointRows; ++i) {
            const ReceiptRow& row = recovered[static_cast<std::size_t>(i)];
            const ReceiptRow& expected = chain[static_cast<std::size_t>(i)];
            checkpoint_exact = row.seq == expected.seq && row.sha == expected.sha &&
                               row.payload == expected.payload &&
                               row.parent == expected.parent;
        }
        check(checkpoint_exact, "torn-recovery-preserves-every-sealed-checkpoint-receipt");
        check(recovered.size() >= static_cast<std::size_t>(kCheckpointRows) &&
                  recovered[static_cast<std::size_t>(kCheckpointRows - 1)].sha == checkpoint_head,
              "torn-recovery-checkpoint-chain-head-intact");

        std::vector<cyber::metrology::VerifyReport> reports;
        check(replay_rows(recovered, reports) == cyber::metrology::VerifyOutcome::Valid,
              "torn-recovered-chain-replays-valid");

        /* Negative control: the same independent verifier rejects a tampered
         * payload - recovery must not launder corruption into a pass. */
        if (!recovered.empty()) {
            std::vector<ReceiptRow> tampered = recovered;
            tampered[0].payload += "-mutated";
            std::vector<cyber::metrology::VerifyReport> tampered_reports;
            check(replay_rows(tampered, tampered_reports) ==
                      cyber::metrology::VerifyOutcome::Tampered,
                  "torn-tampered-payload-detected-red");
        }
    }
}

/* ===========================================================================
 * SUP-09 release / spinout gate
 * ========================================================================= */

void write_text_file(const fs::path& path, std::string_view text) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream ofs(path);
    ofs << text;
}

std::string read_text_file(const fs::path& path) {
    std::ifstream ifs(path);
    return std::string(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
}

struct Sup09Case {
    fs::path    src;
    fs::path    out;
    cyber::license::SpinoutReport report;
};

Sup09Case run_sup09_case(const fs::path& work, const std::string& name,
                         std::string_view manifest_json,
                         const std::vector<std::pair<std::string, std::string>>& files) {
    Sup09Case c;
    c.src = work / ("sup09_" + name) / "src";
    c.out = work / ("sup09_" + name) / "out";
    std::error_code ec;
    fs::remove_all(c.src.parent_path(), ec);
    write_text_file(c.src / "include" / "clean.cpp", "int clean_helper() { return 1; }\n");
    for (const auto& [rel, content] : files) {
        write_text_file(c.src / rel, content);
    }
    if (!manifest_json.empty()) {
        write_text_file(c.src / ".cyber" / "rights_manifest.json", manifest_json);
    }
    cyber::license::SpinoutConfig cfg;
    cfg.enforce_private_only = true;
    c.report = cyber::license::export_private_product(c.src.string(), c.out.string(), cfg);
    return c;
}

void check_sup09_release_gate(const fs::path& work) {
    /* 1. Clean bundle: owner default + one fully attributed third-party dir. */
    {
        const Sup09Case c = run_sup09_case(
            work, "clean",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/vendor","rights":"ThirdParty","license":"MIT",
             "component":"vendor-x","attribution":"Vendor X, MIT, Copyright 2026"}],
 "attributions":[]})",
            {{"include/vendor/lib.cpp", "int vendor_helper() { return 2; }\n"}});
        check(c.report.success && c.report.error_code == "OK",
              "sup09-clean-export-ok:" + c.report.error_code + ":" + c.report.detail);
        check(fs::is_regular_file(c.out / ".cyber" / "THIRD_PARTY_ATTRIBUTION.json"),
              "sup09-clean-writes-attribution-manifest");
        check(fs::is_regular_file(c.out / ".cyber" / "RIGHTS_MANIFEST.json"),
              "sup09-clean-writes-rights-manifest");
        check(read_text_file(c.out / ".cyber" / "THIRD_PARTY_ATTRIBUTION.json")
                      .find("Vendor X") != std::string::npos,
              "sup09-clean-attribution-recorded");
    }

    /* 2. One quarantined file via the rights manifest. */
    {
        const Sup09Case c = run_sup09_case(
            work, "quarantine",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/bad.cpp","rights":"UnknownQuarantine"}]})",
            {{"include/bad.cpp", "int unknown_rights_helper() { return 3; }\n"}});
        check(!c.report.success && c.report.error_code == "SUP09_QUARANTINE_DENY",
              "sup09-one-quarantined-file-fails-red:" + c.report.error_code + ":" +
                  c.report.detail);
        check(!c.report.leaked_hits.empty(), "sup09-quarantine-finding-recorded");
        check(!fs::exists(c.out / ".cyber" / "RIGHTS_MANIFEST.json"),
              "sup09-failed-bundle-ships-no-manifest");
    }

    /* 2b. One quarantined file via an explicit QUARANTINE marker. */
    {
        const Sup09Case c = run_sup09_case(
            work, "quarantine_marker", {}, {{"include/marked/QUARANTINE", "deny\n"},
                                            {"include/marked/maybe.cpp", "int marked() { return 4; }\n"}});
        check(!c.report.success && c.report.error_code == "SUP09_QUARANTINE_DENY",
              "sup09-quarantine-marker-fails-red:" + c.report.error_code);
    }

    /* 3. One synthetic high-entropy sk- token. */
    {
        const Sup09Case c = run_sup09_case(
            work, "secret", {},
            {{"include/leak.cpp",
              "const char* api_key = \"sk-Ab3xK9Qm2Lp7Rt5Vw8Zc4Nd6Hf1Jg0Ue2Yi6Oa8Sl4Kt\";\n"}});
        check(!c.report.success && c.report.error_code == "SUP09_SECRET_SCAN_HIT",
              "sup09-one-synthetic-sk-token-fails-red:" + c.report.error_code + ":" +
                  c.report.detail);
        check(!c.report.leaked_hits.empty() &&
                  c.report.leaked_hits.front().matched_token.rfind("SECRET:", 0) == 0,
              "sup09-secret-hit-is-labelled-not-stored");
        check(c.report.detail.find("sk-Ab3xK9") == std::string::npos,
              "sup09-secret-value-never-echoed");
    }

    /* 3b. A low-entropy placeholder is not a secret: no false RED. */
    {
        const Sup09Case c = run_sup09_case(
            work, "placeholder", {},
            {{"include/placeholder.cpp",
              "const char* sample = \"sk-live-secret-key-9999\";\n"}});
        check(c.report.success && c.report.error_code == "OK",
              "sup09-low-entropy-placeholder-not-flagged:" + c.report.error_code + ":" +
                  c.report.detail);
    }

    /* 4. Third-party path without licence + attribution. */
    {
        const Sup09Case c = run_sup09_case(
            work, "attribution",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/vendor","rights":"ThirdParty"}]})",
            {{"include/vendor/lib.cpp", "int vendor_helper() { return 5; }\n"}});
        check(!c.report.success && c.report.error_code == "SUP09_ATTRIBUTION_MISSING",
              "sup09-third-party-without-attribution-fails-red:" + c.report.error_code);
    }

    /* 5. A malformed / unknown-schema manifest is a typed configuration error. */
    {
        const Sup09Case c = run_sup09_case(work, "schema", R"({"schema":"bogus"})", {});
        check(!c.report.success && c.report.error_code == "SUP09_RIGHTS_MANIFEST_ERROR",
              "sup09-unknown-manifest-schema-fails-closed:" + c.report.error_code);
        check(c.report.detail.rfind("NODATA:", 0) == 0,
              "sup09-manifest-error-is-typed-nodata:" + c.report.detail);
    }
}

} // namespace

int main(int argc, char** argv) {
    std::string emit_manifest;
    bool emit_to_stdout = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        const std::string prefix = "--emit-manifest";
        if (arg == prefix) {
            emit_to_stdout = true;
        } else if (arg.rfind(prefix + "=", 0) == 0) {
            emit_manifest = arg.substr(prefix.size() + 1);
        }
    }
    if (emit_to_stdout || !emit_manifest.empty()) {
        const std::string json = manifest_json();
        if (emit_to_stdout) {
            std::fputs(json.c_str(), stdout);
        } else {
            std::ofstream ofs(emit_manifest);
            ofs << json;
        }
        return 0;
    }

    test_support::ScratchRoot scratch;
    const fs::path work = scratch / "p30cwg_abi";
    std::error_code ec;
    fs::remove_all(work, ec);
    fs::create_directories(work, ec);

    const int abi_failures_before = g_failures;
    check_layouts();
    check_abi_negotiation();
    check_padding_shift_fixture();
    check_shadow_header(work);
    const bool abi_leg_failed = g_failures != abi_failures_before;
    check_v2_flight_recorder();
    check_sqlite_forward_migration(work);
    check_torn_wal(work);
    check_sup09_release_gate(work);

    fs::remove_all(work, ec);
    if (abi_leg_failed) {
        std::fprintf(stderr, "RED:rt:hotpath-heap-alloc-or-abi-offset-drift\n");
    }
    if (g_failures != 0) {
        std::fprintf(stderr, "TEST_ABI_SCHEMA_EVOLUTION_FAIL:%d/%d\n", g_failures, g_checks);
        return 1;
    }
    std::printf("TEST_ABI_SCHEMA_EVOLUTION_PASS:%d-checks\n", g_checks);
    std::printf("PASS:abi_schema_evolution\n");
    return 0;
}
