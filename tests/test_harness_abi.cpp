// tests/test_harness_abi.cpp
//
// U10/U12 ABI layout gate for the 64-byte SPSC flight recorder.
//
//   (a) sizeof/alignof/offsetof of cyber_telemetry_frame_v2_t, cross-checked
//       against the C# manifest in gui/avalonia/Interop/NativeInterop.cs. The
//       manifest is parsed read-only and a disagreement fails RED with BOTH
//       sides printed (never a silent pass).
//   (b) SPSC ring header: head at 0, tail at 64, slots at 128, every slot one
//       64-byte cache line apart - compile-time asserts live in harness_abi.h,
//       the runtime offsetof proof is repeated here.
//   (d) 1,000,000 frames through the 256-slot ring from two threads: strictly
//       monotonic lamport_seq and zero torn frames.
//
// Exit code 0 = every check passed; 1 = RED or a NODATA leg (never a pass).

#include "cyber/harness_abi.h"
#include "cyber/receipt_v3.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <sys/stat.h>

namespace {

int g_failures = 0;

void check(bool ok, const std::string& what) {
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", what.c_str());
    if (!ok) ++g_failures;
}

/* ------------------------------------------------------------------ (a) ABI */

#define CHECK_OFFSET(T, f, expected)                                            \
    do {                                                                       \
        const std::size_t got = offsetof(T, f);                                 \
        check(got == (expected), std::string(#T "." #f) + " offset " +          \
                                     std::to_string(got) + " == " +             \
                                     std::to_string(expected));                \
    } while (0)

void check_abi_layout() {
    check(sizeof(cyber_telemetry_frame_v2_t) == 64, "v2 sizeof == 64");
    check(alignof(cyber_telemetry_frame_v2_t) == 64, "v2 alignof == 64");

    CHECK_OFFSET(cyber_telemetry_frame_v2_t, lamport_seq, 0);
    CHECK_OFFSET(cyber_telemetry_frame_v2_t, ts_mono_ns, 8);
    CHECK_OFFSET(cyber_telemetry_frame_v2_t, event_kind, 16);
    CHECK_OFFSET(cyber_telemetry_frame_v2_t, phase_id, 20);
    CHECK_OFFSET(cyber_telemetry_frame_v2_t, rss_mib, 24);
    CHECK_OFFSET(cyber_telemetry_frame_v2_t, vram_used_mib, 28);
    CHECK_OFFSET(cyber_telemetry_frame_v2_t, gpu_temp_deci_c, 32);
    CHECK_OFFSET(cyber_telemetry_frame_v2_t, tokens_per_sec_x10, 36);
    CHECK_OFFSET(cyber_telemetry_frame_v2_t, energy_uj_delta, 40);
    CHECK_OFFSET(cyber_telemetry_frame_v2_t, heap_alloc_count, 48);
    CHECK_OFFSET(cyber_telemetry_frame_v2_t, payload_hash_lo, 56);

    std::printf("ABI_V2 sizeof=%zu align=%zu lamport_seq=%zu ts=%zu event_kind=%zu "
                "phase_id=%zu rss=%zu vram=%zu gpu_temp=%zu tok_s=%zu energy=%zu "
                "heap_alloc=%zu payload_hash=%zu\n",
                sizeof(cyber_telemetry_frame_v2_t), alignof(cyber_telemetry_frame_v2_t),
                offsetof(cyber_telemetry_frame_v2_t, lamport_seq),
                offsetof(cyber_telemetry_frame_v2_t, ts_mono_ns),
                offsetof(cyber_telemetry_frame_v2_t, event_kind),
                offsetof(cyber_telemetry_frame_v2_t, phase_id),
                offsetof(cyber_telemetry_frame_v2_t, rss_mib),
                offsetof(cyber_telemetry_frame_v2_t, vram_used_mib),
                offsetof(cyber_telemetry_frame_v2_t, gpu_temp_deci_c),
                offsetof(cyber_telemetry_frame_v2_t, tokens_per_sec_x10),
                offsetof(cyber_telemetry_frame_v2_t, energy_uj_delta),
                offsetof(cyber_telemetry_frame_v2_t, heap_alloc_count),
                offsetof(cyber_telemetry_frame_v2_t, payload_hash_lo));
}

/* ------------------------------------------------- C# NativeInterop manifest */

struct CsManifest {
    bool        readable = false;
    std::string reason;
    long        v2_size = -1;
    long        ring_slots = -1;
    long        ring_head = -1;
    long        ring_tail = -1;
    long        ring_slots_offset = -1;
    std::map<std::string, long> v2_offsets; // C# field name -> FieldOffset
};

std::string read_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/* Number following `key` and the next '='. */
long number_after(const std::string& text, std::string_view key) {
    const std::size_t at = text.find(key);
    if (at == std::string::npos) return -1;
    const std::size_t eq = text.find('=', at + key.size());
    if (eq == std::string::npos) return -1;
    std::size_t i = eq + 1;
    while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) ++i;
    long value = 0;
    bool any = false;
    while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
        value = value * 10 + (text[i] - '0');
        any = true;
        ++i;
    }
    return any ? value : -1;
}

CsManifest parse_cs_manifest(const std::string& text) {
    CsManifest m;
    const std::string struct_name = "public struct CyberTelemetryFrameV2";
    const std::size_t struct_at = text.find(struct_name);
    if (struct_at == std::string::npos) {
        m.reason = "v2-struct-not-found";
        return m;
    }
    const std::size_t open = text.find('{', struct_at);
    const std::size_t close = text.find('}', open == std::string::npos ? struct_at : open);
    if (open == std::string::npos || close == std::string::npos) {
        m.reason = "v2-struct-body-not-found";
        return m;
    }
    const std::size_t attr = text.rfind("[StructLayout", struct_at);
    if (attr != std::string::npos) {
        const std::string attrs = text.substr(attr, struct_at - attr);
        m.v2_size = number_after(attrs, "Size");
    }

    const std::string body = text.substr(open + 1, close - open - 1);
    std::size_t pos = 0;
    while ((pos = body.find("[FieldOffset(", pos)) != std::string::npos) {
        const std::size_t num_at = pos + std::strlen("[FieldOffset(");
        long offset = 0;
        std::size_t i = num_at;
        while (i < body.size() && body[i] >= '0' && body[i] <= '9') {
            offset = offset * 10 + (body[i] - '0');
            ++i;
        }
        const std::size_t semi = body.find(';', i);
        if (semi == std::string::npos) break;
        const std::string decl = body.substr(i, semi - i);
        const std::size_t name_end = decl.find_last_of(" \t");
        std::string name = name_end == std::string::npos ? decl : decl.substr(name_end + 1);
        while (!name.empty() && (name.back() == ' ' || name.back() == '\t')) name.pop_back();
        if (!name.empty()) m.v2_offsets[name] = offset;
        pos = semi;
    }

    m.ring_slots = number_after(text, "SpscRingSlots");
    m.ring_head = number_after(text, "RingHeadOffset");
    m.ring_tail = number_after(text, "RingTailOffset");
    m.ring_slots_offset = number_after(text, "RingSlotsOffset");
    m.readable = true;
    return m;
}

bool same_stat(const struct stat& a, const struct stat& b) {
    return a.st_size == b.st_size && a.st_mtim.tv_sec == b.st_mtim.tv_sec &&
           a.st_mtim.tv_nsec == b.st_mtim.tv_nsec;
}

void check_cs_manifest(const std::string& path) {
    struct stat before {};
    const bool stat_ok = ::stat(path.c_str(), &before) == 0;
    const std::string text = read_text(path);
    struct stat after {};
    const bool stat_after_ok = ::stat(path.c_str(), &after) == 0;

    if (text.empty() || !stat_ok || !stat_after_ok) {
        std::printf("NODATA:abi-cs:manifest-unreadable:%s\n", path.c_str());
        check(false, "C# manifest readable");
        return;
    }
    check(same_stat(before, after), "C# manifest read is read-only (mtime/size unchanged)");

    const CsManifest cs = parse_cs_manifest(text);
    if (!cs.readable) {
        std::printf("NODATA:abi-cs:%s\n", cs.reason.c_str());
        check(false, "C# manifest parsed");
        return;
    }

    struct Mapping {
        const char* cs;
        const char* cpp;
        std::size_t cpp_offset;
    };
    const Mapping mappings[] = {
        {"LamportSeq", "lamport_seq", offsetof(cyber_telemetry_frame_v2_t, lamport_seq)},
        {"TsMonoNs", "ts_mono_ns", offsetof(cyber_telemetry_frame_v2_t, ts_mono_ns)},
        {"EventKind", "event_kind", offsetof(cyber_telemetry_frame_v2_t, event_kind)},
        {"PhaseId", "phase_id", offsetof(cyber_telemetry_frame_v2_t, phase_id)},
        {"RssMib", "rss_mib", offsetof(cyber_telemetry_frame_v2_t, rss_mib)},
        {"VramUsedMib", "vram_used_mib", offsetof(cyber_telemetry_frame_v2_t, vram_used_mib)},
        {"GpuTempDeciC", "gpu_temp_deci_c", offsetof(cyber_telemetry_frame_v2_t, gpu_temp_deci_c)},
        {"TokensPerSecX10", "tokens_per_sec_x10",
         offsetof(cyber_telemetry_frame_v2_t, tokens_per_sec_x10)},
        {"EnergyUjDelta", "energy_uj_delta", offsetof(cyber_telemetry_frame_v2_t, energy_uj_delta)},
        {"HeapAllocCount", "heap_alloc_count",
         offsetof(cyber_telemetry_frame_v2_t, heap_alloc_count)},
        {"PayloadHashLo", "payload_hash_lo", offsetof(cyber_telemetry_frame_v2_t, payload_hash_lo)},
    };
    bool all_match = true;
    for (const Mapping& m : mappings) {
        const auto it = cs.v2_offsets.find(m.cs);
        if (it == cs.v2_offsets.end()) {
            std::printf("RED:abi-cs-missing:%s (C++ %s at %zu)\n", m.cs, m.cpp, m.cpp_offset);
            all_match = false;
            continue;
        }
        if (static_cast<std::size_t>(it->second) != m.cpp_offset) {
            std::printf("RED:abi-cs-mismatch:%s:cpp=%zu:cs=%ld\n", m.cpp, m.cpp_offset,
                        it->second);
            all_match = false;
        }
    }
    check(all_match, "C# v2 field offsets match C++ offsetof");

    if (cs.v2_size < 0) {
        std::printf("NODATA:abi-cs:v2-size-attribute-missing\n");
        check(false, "C# v2 Size attribute present");
    } else {
        check(static_cast<std::size_t>(cs.v2_size) == sizeof(cyber_telemetry_frame_v2_t),
              "C# v2 Size matches C++ sizeof");
        if (static_cast<std::size_t>(cs.v2_size) != sizeof(cyber_telemetry_frame_v2_t)) {
            std::printf("RED:abi-cs-size:cpp=%zu:cs=%ld\n",
                        sizeof(cyber_telemetry_frame_v2_t), cs.v2_size);
        }
    }

    const long expected[] = {
        static_cast<long>(offsetof(CyberSpscRing, head)),
        static_cast<long>(offsetof(CyberSpscRing, tail)),
        static_cast<long>(offsetof(CyberSpscRing, slots)),
        static_cast<long>(CYBER_SPSC_RING_SLOTS),
    };
    const long observed[] = {cs.ring_head, cs.ring_tail, cs.ring_slots_offset, cs.ring_slots};
    const char* names[] = {"RingHeadOffset", "RingTailOffset", "RingSlotsOffset", "SpscRingSlots"};
    for (std::size_t i = 0; i < 4; ++i) {
        if (observed[i] != expected[i]) {
            std::printf("RED:abi-cs-ring:%s:cpp=%ld:cs=%ld\n", names[i], expected[i],
                        observed[i]);
            check(false, std::string("C# ring constant ") + names[i] + " matches C++");
        } else {
            check(true, std::string("C# ring constant ") + names[i] + " matches C++");
        }
    }
}

/* -------------------------------------------------- (c) version negotiation */

void check_abi_negotiation() {
    const uint32_t major = CYBER_HARNESS_ABI_MAJOR;
    const uint32_t minor = CYBER_HARNESS_ABI_MINOR;
    check(cyber_abi_version() == CYBER_HARNESS_ABI_VERSION,
          "cyber_abi_version() returns the packed version");
    check((CYBER_HARNESS_ABI_VERSION >> 16) == major &&
              (CYBER_HARNESS_ABI_VERSION & 0xFFFFu) == minor,
          "packed ABI version is (major << 16) | minor");

    CyberAbiNegotiation neg{};
    check(cyber_negotiate_abi(static_cast<int32_t>(major), static_cast<int32_t>(minor),
                              &neg) == CYBER_ABI_OK,
          "same major and supported minor is accepted");
    check(neg.server_major == major && neg.server_minor == minor &&
              neg.min_supported_minor == CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR &&
              neg.max_supported_minor == CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR,
          "accepted negotiation reports the server version and window");

    neg = {};
    check(cyber_negotiate_abi(static_cast<int32_t>(major + 1u),
                              static_cast<int32_t>(minor), &neg) == CYBER_ABI_EMAJOR,
          "newer client major is refused");
    check(neg.server_major == major && neg.max_supported_minor ==
                                           CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR,
          "refused major mismatch still reports the server version and window");
    check(cyber_negotiate_abi(static_cast<int32_t>(major - 1u),
                              static_cast<int32_t>(minor), nullptr) == CYBER_ABI_EMAJOR,
          "older client major is refused");
    check(cyber_negotiate_abi(
              static_cast<int32_t>(major),
              static_cast<int32_t>(CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR + 1u),
              &neg) == CYBER_ABI_EMINOR,
          "unsupported same-major minor is refused");
    if (CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR > 0u) {
        check(cyber_negotiate_abi(
                  static_cast<int32_t>(major),
                  static_cast<int32_t>(CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR - 1u),
                  &neg) == CYBER_ABI_EMINOR,
              "minor below the supported window is refused");
    }
    check(cyber_negotiate_abi(-1, static_cast<int32_t>(minor), &neg) == CYBER_ABI_EINVAL,
          "negative client major is invalid");
    check(cyber_negotiate_abi(static_cast<int32_t>(major), -1, &neg) == CYBER_ABI_EINVAL,
          "negative client minor is invalid");
}

/* --------------------------------------------------- (e) control receipt v3 */

void check_control_receipt_v3() {
    char receipt[2048]{};
    const std::string unsigned_cmd = "{\"command\":\"PAUSE\",\"signer\":\"operator\"}";
    const int32_t rc = cyber_control_submit(
        unsigned_cmd.data(), static_cast<uint32_t>(unsigned_cmd.size()), receipt,
        static_cast<uint32_t>(sizeof receipt));
    check(rc == CYBER_ABI_EREJECT, "unsigned control command is refused");
    const std::string text(receipt);
    check(text.find("cyber.receipt.v3") != std::string::npos,
          "control NODATA receipt is cyber.receipt.v3");
    check(text.find("cyber.receipt.v2") == std::string::npos,
          "control NODATA receipt is not a v2 relabel");
    std::string err;
    check(cyber::metrology::validate_receipt_v3(text, &err),
          "control NODATA receipt validates as receipt.v3: " + err);

    std::string relabeled = text;
    const std::size_t at = relabeled.find("cyber.receipt.v3");
    if (at != std::string::npos) {
        relabeled.replace(at, std::strlen("cyber.receipt.v3"), "cyber.receipt.v2");
    }
    check(!cyber::metrology::validate_receipt_v3(relabeled, &err),
          "a v2 relabel of the control receipt is refused");
}

/* -------------------------------------------------------------- (b) ring */

void check_ring_header() {
    check(offsetof(CyberSpscRing, head) == 0, "ring head offset == 0");
    check(offsetof(CyberSpscRing, tail) == 64, "ring tail offset == 64");
    check(offsetof(CyberSpscRing, slots) == 128, "ring slots offset == 128");
    check(sizeof(CyberSpscRing) == 128 + CYBER_SPSC_RING_SLOTS * 64,
          "ring size == 128 + slots*64");

    static CyberSpscRing ring{};
    const auto addr = [](const void* p) { return reinterpret_cast<uintptr_t>(p); };
    check(addr(&ring) % 64 == 0, "ring base is 64B aligned");
    check(addr(&ring.head) % 64 == 0, "ring head is 64B aligned");
    check(addr(&ring.tail) % 64 == 0, "ring tail is 64B aligned");
    check(addr(&ring.slots[0]) % 64 == 0, "ring slot 0 is 64B aligned");
    check(addr(&ring.slots[1]) % 64 == 0, "ring slot 1 is 64B aligned");
    check(addr(&ring.tail) - addr(&ring.head) == 64, "head/tail are on different lines");
    check(addr(&ring.slots[0]) - addr(&ring.tail) == 64, "tail/slots are on different lines");
    check(addr(&ring.slots[1]) - addr(&ring.slots[0]) == 64, "slot stride is one cache line");
}

/* ------------------------------------------------------- (d) SPSC stress */

void check_spsc_stress() {
    constexpr uint64_t kFrames = 1000000ull;
    constexpr uint64_t kHashSalt = 0xA5A5A5A5A5A5A5A5ull;

    static CyberSpscRing ring{};
    ring.head.store(0, std::memory_order_relaxed);
    ring.tail.store(0, std::memory_order_relaxed);

    std::atomic<bool> start{false};
    std::atomic<uint64_t> torn{0};
    std::atomic<uint64_t> non_monotonic{0};
    std::atomic<uint64_t> consumed{0};

    std::thread producer([&] {
        while (!start.load(std::memory_order_acquire)) std::this_thread::yield();
        for (uint64_t seq = 1; seq <= kFrames; ++seq) {
            cyber_telemetry_frame_v2_t f{};
            f.lamport_seq = seq;
            f.ts_mono_ns = seq * 13u;
            f.event_kind = CYBER_EVT_PHASE;
            f.phase_id = static_cast<uint32_t>(seq);
            f.rss_mib = static_cast<uint32_t>(seq >> 32);
            f.vram_used_mib = static_cast<uint32_t>(seq ^ 0x5A5A5A5Au);
            f.gpu_temp_deci_c = CYBER_TELEMETRY_U32_NODATA;
            f.tokens_per_sec_x10 = static_cast<uint32_t>(seq * 7u);
            f.energy_uj_delta = seq * 11u;
            f.heap_alloc_count = seq * 3u;
            f.payload_hash_lo = seq ^ kHashSalt;
            while (cyber_ring_push_v2(&ring, &f) != 0) std::this_thread::yield();
        }
    });

    std::thread consumer([&] {
        std::vector<cyber_telemetry_frame_v2_t> batch(64);
        uint64_t expected = 1;
        while (!start.load(std::memory_order_acquire)) std::this_thread::yield();
        while (expected <= kFrames) {
            const int32_t n =
                cyber_ring_pop_batch_v2(&ring, batch.data(), static_cast<uint32_t>(batch.size()));
            if (n <= 0) {
                std::this_thread::yield();
                continue;
            }
            for (int32_t k = 0; k < n; ++k) {
                const cyber_telemetry_frame_v2_t& f = batch[static_cast<std::size_t>(k)];
                if (f.lamport_seq != expected) ++non_monotonic;
                const uint64_t seq = f.lamport_seq;
                if ((f.event_kind & CYBER_EVT_KIND_MASK) != CYBER_EVT_PHASE ||
                    f.ts_mono_ns != seq * 13u || f.phase_id != static_cast<uint32_t>(seq) ||
                    f.vram_used_mib != static_cast<uint32_t>(seq ^ 0x5A5A5A5Au) ||
                    f.tokens_per_sec_x10 != static_cast<uint32_t>(seq * 7u) ||
                    f.energy_uj_delta != seq * 11u || f.heap_alloc_count != seq * 3u ||
                    f.payload_hash_lo != (seq ^ kHashSalt)) {
                    ++torn;
                }
                ++expected;
            }
        }
        consumed.store(expected - 1, std::memory_order_release);
    });

    start.store(true, std::memory_order_release);
    producer.join();
    consumer.join();

    std::printf("SPSC_STRESS frames=%llu consumed=%llu torn=%llu non_monotonic=%llu\n",
                static_cast<unsigned long long>(kFrames),
                static_cast<unsigned long long>(consumed.load()),
                static_cast<unsigned long long>(torn.load()),
                static_cast<unsigned long long>(non_monotonic.load()));
    check(consumed.load() == kFrames, "1M frames pushed and popped");
    check(torn.load() == 0, "1M frames: 0 torn");
    check(non_monotonic.load() == 0, "1M frames: strict monotonic lamport_seq");
}

} // namespace

int main(int argc, char** argv) {
    std::string manifest = "gui/avalonia/Interop/NativeInterop.cs";
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--cs-manifest") manifest = argv[++i];
    }
    std::printf("CS_MANIFEST path=%s\n", manifest.c_str());

    check_abi_layout();
    check_abi_negotiation();
    check_control_receipt_v3();
    check_ring_header();
    check_cs_manifest(manifest);
    check_spsc_stress();

    std::printf("\n%s (%d failure(s))\n", g_failures == 0 ? "ALL PASS" : "FAILURES", g_failures);
    return g_failures == 0 ? 0 : 1;
}
