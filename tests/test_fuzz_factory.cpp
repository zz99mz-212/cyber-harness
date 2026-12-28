/*
 * Plan 31 W15/U24 (CW_31_02) - adversarial co-evolutionary fuzz/property
 * factory acceptance.
 *
 * The factory is only useful if it finds real defects.  This test plants two
 * independent defects in a scratch target TU under /tmp/opencode/w2fz (never
 * inside the repository):
 *
 *   1. a hidden 4-byte-trigger stack buffer overflow (ASan catches it), and
 *   2. a semantic round-trip serialization bug: one field is dropped on decode.
 *
 * It then requires the factory to
 *   - discover BOTH (as two distinct failure classes),
 *   - delta-shrink each to a minimal witness,
 *   - replay each witness deterministically outside the fuzzer (same input ->
 *     same crash/violation on every run),
 *   - miss the round-trip bug but still catch the overflow when the property
 *     check is compiled out (the differential ON/OFF that proves the property
 *     check is load-bearing),
 *   - and to emit typed NODATA (never a PASS) for budget_execs == 0 and for an
 *     unrunnable target.
 *
 * The property oracle generator is also required to clear the U02 power floor
 * (>= 0.67) for the RoundTrip / Idempotence / Monotonicity / TamperReject
 * template set; Monotonicity is not applicable to a serializer target and must
 * be reported as such, never as a passing check.
 */

#include "cyber/fuzz_factory.hpp"
#include "cyber/prop_fuzz_oracle.hpp"

#include "scratch_root.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::metrology::CoEvoFuzzConfig;
using cyber::metrology::CoEvoFuzzReceipt;
using cyber::metrology::GeneratedOracleDriver;
using cyber::metrology::OracleGenOptions;
using cyber::metrology::PropertyTemplate;
using cyber::metrology::ShrunkCounterexample;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& name) {
    if (cond) {
        ++g_passed;
        std::cout << "[PASS] " << name << "\n";
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << name << "\n";
    }
}

/* A sanitizer runtime reserves a huge shadow address range (ASan ~16 TiB), so
 * a finite RLIMIT_AS - e.g. a lane running under `ulimit -v` - makes the
 * instrumented fuzzer abort before main.  The factory then reports
 * NODATA:asan-unavailable-under-rlimit-as; cases whose verdict only a
 * sanitizer can judge are reported as NODATA here, never counted as passes or
 * as failures of the code under test. */
bool g_asan_possible = true;

void detect_sanitizer_headroom() {
    rlimit rl{};
    if (::getrlimit(RLIMIT_AS, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        g_asan_possible = false;
        std::cout << "NODATA:rlimit-as-incompatible-with-asan: RLIMIT_AS=" << rl.rlim_cur
                  << " bytes; ASan-dependent cases are skipped and the remaining fuzz rounds "
                     "run without the sanitizer\n";
    }
}

void write_file(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
}

int run_capture(const std::string& cmd, std::string* out) {
    if (out != nullptr) out->clear();
    FILE* pipe = popen((cmd + " 2>&1").c_str(), "r");
    if (pipe == nullptr) return -1;
    char buf[4096];
    size_t n = 0;
    while ((n = fread(buf, 1, sizeof(buf), pipe)) > 0) {
        if (out != nullptr) out->append(buf, n);
    }
    const int status = pclose(pipe);
    if (status == -1) return -1;
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}

std::string hex(const std::vector<uint8_t>& bytes) {
    static const char* const k = "0123456789abcdef";
    std::string s;
    for (uint8_t b : bytes) {
        s.push_back(k[b >> 4]);
        s.push_back(k[b & 0x0f]);
    }
    return s;
}

/* ------------------------------------------------------------------ */
/* Planted target                                                      */
/* ------------------------------------------------------------------ */

/* Record wire format: "R2" | id(4 LE) | flags(1) | len(1) | name(len).
 * decode() parses every field but never assigns flags (one field dropped). */
const char* kPlantedHeader = R"CPP(#pragma once
#include <cstdint>
#include <string>
#include <string_view>

namespace w2fz {

struct Record {
    uint32_t id = 0;
    uint8_t  flags = 0;
    std::string name;
};

inline std::string encode(const Record& r) {
    std::string out = "R2";
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>((r.id >> (8 * i)) & 0xff));
    out.push_back(static_cast<char>(r.flags));
    out.push_back(static_cast<char>(r.name.size()));
    out += r.name;
    return out;
}

inline bool decode(std::string_view in, Record& out) {
    if (in.size() < 8) return false;
    if (in[0] != 'R' || in[1] != '2') return false;
    uint32_t id = 0;
    for (int i = 0; i < 4; ++i) {
        id |= static_cast<uint32_t>(static_cast<uint8_t>(in[2 + i])) << (8 * i);
    }
    out.id = id;
    const uint8_t len = static_cast<uint8_t>(in[7]);
    if (in.size() != 8 + static_cast<size_t>(len)) return false;
    out.name.assign(in.data() + 8, len);
    // PLANTED BUG: the flags field at in[6] is never decoded into out.flags,
    // so encode(decode(x)) silently loses it.
    return true;
}

} // namespace w2fz
)CPP";

const char* kPlantedHarness = R"CPP(#include "target.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

extern "C" int fuzz_target(const uint8_t* data, size_t size) {
    // Hidden 4-byte trigger around a 4-byte stack buffer (ASan is the judge).
    if (size >= 12 && data[0] == 0xDE && data[1] == 0xAD && data[2] == 0xBE &&
        data[3] == 0xEF) {
        uint8_t guard[4] = {0, 0, 0, 0};
        std::memcpy(guard, data + 4, 8);
        return guard[0] == 0x7f ? 2 : 0;
    }
    w2fz::Record rec;
    if (!w2fz::decode(std::string_view(reinterpret_cast<const char*>(data), size), rec)) {
        return 0;
    }
#ifndef DISABLE_ROUNDTRIP_CHECK
    if (w2fz::encode(rec) != std::string(reinterpret_cast<const char*>(data), size)) return 1;
#endif
    return 0;
}
)CPP";

const char* kReplayMain = R"CPP(#include <cstdint>
#include <cstdio>
#include <string>

extern "C" int fuzz_target(const uint8_t* data, size_t size);

int main(int argc, char** argv) {
    if (argc < 2) return 9;
    FILE* f = std::fopen(argv[1], "rb");
    if (f == nullptr) return 9;
    std::string buf;
    int c = 0;
    while ((c = std::fgetc(f)) != EOF) buf.push_back(static_cast<char>(c));
    std::fclose(f);
    return fuzz_target(reinterpret_cast<const uint8_t*>(buf.data()), buf.size());
}
)CPP";

/* A valid seed whose dropped field (flags) is zero: the semantic bug is not
 * triggered by the seed itself, it has to be fuzzed for. */
std::string valid_seed() {
    std::string s = "R2";
    s.push_back(static_cast<char>(0x11));
    s.push_back(static_cast<char>(0x22));
    s.push_back(static_cast<char>(0x33));
    s.push_back(static_cast<char>(0x44));
    s.push_back(static_cast<char>(0x00));  // flags
    s.push_back(static_cast<char>(0x04));  // len
    s += "abcd";
    return s;
}

void write_corpus(const fs::path& corpus) {
    fs::create_directories(corpus);
    for (const auto& entry : fs::directory_iterator(corpus)) fs::remove(entry.path());
    write_file(corpus / "seed_record.bin", valid_seed());
}

CoEvoFuzzConfig fuzz_config(const fs::path& dir, const fs::path& corpus,
                            const std::string& work_name) {
    CoEvoFuzzConfig cfg;
    cfg.target_symbol_uid = "w2fz::fuzz_target";
    cfg.budget_execs = 2500;
    cfg.max_time_ms = 120000;
    cfg.seed = 0xC0FFEE;
    cfg.harness_cpp = "harness.cpp";
    cfg.corpus_dir = corpus.string();
    cfg.work_dir = (dir / work_name).string();
    cfg.property_names = {"RoundTripSerialize"};
    cfg.u02_calibration_power = 1.0;
    cfg.shrink_replays = 3;
    /* Only ask for the sanitizer when its runtime can actually start. */
    cfg.require_asan_ubsan = g_asan_possible;
    return cfg;
}

bool has_property(const CoEvoFuzzReceipt& r, const std::string& name,
                  ShrunkCounterexample* out = nullptr) {
    for (const auto& cx : r.counterexamples) {
        if (cx.violated_property == name) {
            if (out != nullptr) *out = cx;
            return true;
        }
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* (a) discover + shrink + deterministic replay of both planted bugs   */
/* ------------------------------------------------------------------ */

void test_planted_bugs_found_shrunk_replayed(const fs::path& base) {
    if (!g_asan_possible) {
        std::cout << "[NODATA] planted: RLIMIT_AS is finite, ASan cannot start, so the "
                     "memory-safety witness cannot be judged (retry without ulimit -v)\n";
        return;
    }
    const fs::path dir = base / "planted";
    fs::create_directories(dir);
    write_file(dir / "target.hpp", kPlantedHeader);
    write_file(dir / "harness.cpp", kPlantedHarness);
    write_file(dir / "replay_main.cpp", kReplayMain);
    const fs::path corpus = dir / "corpus";
    write_corpus(corpus);

    const auto r = cyber::metrology::run_coevo_fuzz_round(fuzz_config(dir, corpus, "scratch"), dir);
    check(r.verdict == "RED:fuzz-counterexample",
          "planted: verdict RED:fuzz-counterexample (got " + r.verdict + ")");
    check(r.nodata_reason.empty(), "planted: no NODATA reason on a real finding");
    check(r.execs_run > 0, "planted: executions were run (" + std::to_string(r.execs_run) + ")");
    check(r.edges_covered > 0,
          "planted: instrumented edges covered (" + std::to_string(r.edges_covered) + ")");
    check(r.receipt_sha256.size() == 64, "planted: receipt SHA-256 present");
    check(!r.time_capped, "planted: finished inside the time budget");

    ShrunkCounterexample mem;
    ShrunkCounterexample rt;
    check(has_property(r, "BoundsNoUb", &mem), "planted: hidden overflow found (BoundsNoUb)");
    check(has_property(r, "RoundTripSerialize", &rt),
          "planted: semantic round-trip bug found (RoundTripSerialize)");
    check(r.counterexamples.size() == 2,
          "planted: exactly two distinct failure classes (" +
              std::to_string(r.counterexamples.size()) + ")");

    check(mem.reproduces_deterministically,
          "planted: overflow witness reproduces deterministically (factory replay x" +
              std::to_string(3) + ")");
    check(rt.reproduces_deterministically,
          "planted: round-trip witness reproduces deterministically (factory replay)");
    check(mem.bytes.size() <= mem.original_size,
          "planted: overflow witness is no larger than the first crashing input (" +
              std::to_string(mem.bytes.size()) + " <= " + std::to_string(mem.original_size) + ")");
    check(rt.bytes.size() <= rt.original_size,
          "planted: round-trip witness is no larger than the first crashing input (" +
              std::to_string(rt.bytes.size()) + " <= " + std::to_string(rt.original_size) + ")");
    /* 12 == 4 trigger bytes + 8 bytes copied into the 4-byte buffer, i.e. the
     * exact minimum for the planted overflow. */
    check(mem.bytes.size() == 12,
          "planted: overflow witness is the exact minimum (12 bytes, got " +
              std::to_string(mem.bytes.size()) + ")");
    check(mem.bytes.size() >= 4 && mem.bytes[0] == 0xDE && mem.bytes[1] == 0xAD &&
              mem.bytes[2] == 0xBE && mem.bytes[3] == 0xEF,
          "planted: overflow witness keeps the hidden 4-byte trigger at offset 0");
    /* The record header is 8 bytes and the length-prefixed name is coupled to
     * the length field, so 12 bytes (len=4) is the minimum reachable witness. */
    check(rt.bytes.size() == 12,
          "planted: round-trip witness is the minimum reachable input (12 bytes, got " +
              std::to_string(rt.bytes.size()) + ")");
    check(rt.bytes.size() >= 2 && rt.bytes[0] == 'R' && rt.bytes[1] == '2',
          "planted: round-trip witness is a well-formed record prefix");

    /* Independent replay outside the fuzzer: a separately compiled ASan+UBSan
     * binary fed the shrunk bytes must fail the same way on every run. */
    const fs::path replay_bin = dir / "replay.bin";
    const std::string compile =
        "g++ -std=c++23 -O1 -g -I'" + dir.string() +
        "' -fsanitize=address,undefined -fno-sanitize-recover=all '" +
        (dir / "harness.cpp").string() + "' '" + (dir / "replay_main.cpp").string() + "' -o '" +
        replay_bin.string() + "'";
    std::string out;
    const int crc = run_capture(compile, &out);
    check(crc == 0, "planted: independent replay binary builds (" + out.substr(0, 300) + ")");
    if (crc != 0) return;

    auto replay = [&](const ShrunkCounterexample& cx, const std::string& name,
                      int* rc_out) -> bool {
        const fs::path cx_path = dir / ("replay_" + name + ".bin");
        write_file(cx_path, std::string(cx.bytes.begin(), cx.bytes.end()));
        int first = -1;
        for (int i = 0; i < 2; ++i) {
            std::string rout;
            const int rc = run_capture(
                "env ASAN_OPTIONS=detect_leaks=0:exitcode=99:abort_on_error=0 "
                "UBSAN_OPTIONS=halt_on_error=1:exitcode=98 '" +
                    replay_bin.string() + "' '" + cx_path.string() + "'",
                &rout);
            if (i == 0) first = rc;
            if (rc != first) return false;
        }
        *rc_out = first;
        return true;
    };

    int mem_rc = -1;
    int rt_rc = -1;
    const bool mem_stable = replay(mem, "overflow", &mem_rc);
    const bool rt_stable = replay(rt, "roundtrip", &rt_rc);
    check(mem_stable && mem_rc != 0,
          "planted: overflow replays identically twice outside the fuzzer (rc=" +
              std::to_string(mem_rc) + ")");
    check(rt_stable && rt_rc != 0,
          "planted: round-trip replays identically twice outside the fuzzer (rc=" +
              std::to_string(rt_rc) + ")");

    /* Delta-shrink is only meaningful if the witness is a local minimum: no
     * single byte may be removed or zeroed while the same failure survives.
     * This is checked here independently of the shrinker that produced it. */
    auto run_bytes = [&](const std::vector<uint8_t>& bytes) {
        const fs::path p = dir / "probe.bin";
        write_file(p, std::string(bytes.begin(), bytes.end()));
        std::string rout;
        return run_capture(
            "env ASAN_OPTIONS=detect_leaks=0:exitcode=99:abort_on_error=0 "
            "UBSAN_OPTIONS=halt_on_error=1:exitcode=98 '" +
                replay_bin.string() + "' '" + p.string() + "'",
            &rout);
    };
    auto same_class = [](int rc, int reference) {
        if (reference == 99 || reference >= 128) return rc == 99 || rc >= 128;
        return rc == reference;
    };
    auto locally_minimal = [&](const ShrunkCounterexample& cx, int reference,
                               std::string* why) -> bool {
        for (size_t i = 0; i < cx.bytes.size(); ++i) {
            std::vector<uint8_t> removed(cx.bytes);
            removed.erase(removed.begin() + static_cast<long>(i));
            if (same_class(run_bytes(removed), reference)) {
                *why = "byte " + std::to_string(i) + " is removable";
                return false;
            }
            if (cx.bytes[i] == 0) continue;
            std::vector<uint8_t> zeroed(cx.bytes);
            zeroed[i] = 0;
            if (same_class(run_bytes(zeroed), reference)) {
                *why = "byte " + std::to_string(i) + " is zeroable";
                return false;
            }
        }
        return true;
    };
    std::string mem_why;
    std::string rt_why;
    check(locally_minimal(mem, mem_rc, &mem_why),
          "planted: overflow witness is a local minimum (" +
              (mem_why.empty() ? std::string("no removable/zeroable byte") : mem_why) + ")");
    check(locally_minimal(rt, rt_rc, &rt_why),
          "planted: round-trip witness is a local minimum (" +
              (rt_why.empty() ? std::string("no removable/zeroable byte") : rt_why) + ")");
    check(mem_rc == 99 || mem_rc >= 128,
          "planted: overflow replay is a sanitizer/signal failure (rc=" +
              std::to_string(mem_rc) + ")");
    check(rt_rc == 1, "planted: round-trip replay is the property violation (rc=" +
                          std::to_string(rt_rc) + ")");
    check(mem.sha256.size() == 64 && rt.sha256.size() == 64,
          "planted: counterexample SHA-256 digests present");
    check(mem.execs_to_find > 0 && rt.execs_to_find > 0,
          "planted: both witnesses record execs_to_find (" + std::to_string(mem.execs_to_find) +
              ", " + std::to_string(rt.execs_to_find) + ")");
    std::cout << "  overflow witness: " << hex(mem.bytes) << " (" << mem.original_size << " -> "
              << mem.bytes.size() << " bytes, " << mem.execs_to_find << " execs)\n";
    std::cout << "  round-trip witness: " << hex(rt.bytes) << " (" << rt.original_size << " -> "
              << rt.bytes.size() << " bytes, " << rt.execs_to_find << " execs)\n";
}

/* ------------------------------------------------------------------ */
/* (b) differential ON/OFF: the property check is load-bearing         */
/* ------------------------------------------------------------------ */

void test_property_check_differential(const fs::path& base) {
    if (!g_asan_possible) {
        std::cout << "[NODATA] differential: RLIMIT_AS is finite, ASan cannot start, so the "
                     "memory class is unmeasurable (retry without ulimit -v)\n";
        return;
    }
    const fs::path dir = base / "differential";
    fs::create_directories(dir);
    write_file(dir / "target.hpp", kPlantedHeader);
    write_file(dir / "harness.cpp", kPlantedHarness);
    const fs::path corpus_on = dir / "corpus_on";
    const fs::path corpus_off = dir / "corpus_off";
    write_corpus(corpus_on);
    write_corpus(corpus_off);

    const auto on = cyber::metrology::run_coevo_fuzz_round(
        fuzz_config(dir, corpus_on, "scratch_on"), dir);

    CoEvoFuzzConfig off_cfg = fuzz_config(dir, corpus_off, "scratch_off");
    off_cfg.extra_cxxflags = "-DDISABLE_ROUNDTRIP_CHECK";
    const auto off = cyber::metrology::run_coevo_fuzz_round(off_cfg, dir);

    check(has_property(on, "RoundTripSerialize") && has_property(on, "BoundsNoUb"),
          "differential ON: both defects are reported");
    check(has_property(off, "BoundsNoUb"),
          "differential OFF: the memory overflow is still caught");
    check(!has_property(off, "RoundTripSerialize"),
          "differential OFF: disabling the property check misses the round-trip bug");
    check(off.counterexamples.size() == 1,
          "differential OFF: only the memory class remains (" +
              std::to_string(off.counterexamples.size()) + ")");
    check(off.verdict == "RED:fuzz-counterexample",
          "differential OFF: still a non-vacuous RED round (got " + off.verdict + ")");
    check(on.counterexamples.size() > off.counterexamples.size(),
          "differential: ON finds strictly more classes than OFF (" +
              std::to_string(on.counterexamples.size()) + " > " +
              std::to_string(off.counterexamples.size()) + ")");
}

/* ------------------------------------------------------------------ */
/* (b) property oracle calibration power over the template set         */
/* ------------------------------------------------------------------ */

/* A checksummed text record: every bit of the canonical payload is covered by
 * the checksum, so SingleBitTamperReject holds for the clean target. */
const char* kWireRecordHeader = R"CPP(#pragma once
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

inline uint32_t w2fz_fnv1a(std::string_view s) {
    uint32_t h = 2166136261u;
    for (unsigned char c : s) { h ^= c; h *= 16777619u; }
    return h;
}

inline bool w2fz_hex_digit(char c, uint32_t& v) {
    if (c >= '0' && c <= '9') { v = static_cast<uint32_t>(c - '0'); return true; }
    if (c >= 'a' && c <= 'f') { v = static_cast<uint32_t>(c - 'a' + 10); return true; }
    return false;
}

inline bool w2fz_parse_hex(std::string_view s, uint32_t& out) {
    uint32_t v = 0;
    for (char c : s) {
        uint32_t d = 0;
        if (!w2fz_hex_digit(c, d)) return false;
        v = (v << 4) | d;
    }
    out = v;
    return true;
}

struct WireRecord {
    uint32_t id = 0;
    uint16_t flags = 0;
    uint8_t  level = 0;

    static constexpr std::size_t kBody = 16;
    static constexpr std::size_t kTotal = 29;

    std::string serialize() const {
        char buf[64];
        std::snprintf(buf, sizeof buf, "%08x|%04x|%02x", id, flags, level);
        const std::string body(buf);
        char sum[16];
        std::snprintf(sum, sizeof sum, "%08x", w2fz_fnv1a("WR1|" + body));
        return "WR1|" + body + "|" + sum;
    }

    bool deserialize(std::string_view wire) {
        if (wire.size() != kTotal) return false;
        if (wire.substr(0, 4) != "WR1|") return false;
        if (wire[20] != '|') return false;
        const std::string_view body = wire.substr(4, kBody);
        if (body[8] != '|' || body[13] != '|') return false;
        uint32_t pid = 0, pflags = 0, plevel = 0, psum = 0;
        if (!w2fz_parse_hex(body.substr(0, 8), pid)) return false;
        if (!w2fz_parse_hex(body.substr(9, 4), pflags)) return false;
        if (!w2fz_parse_hex(body.substr(14, 2), plevel)) return false;
        if (!w2fz_parse_hex(wire.substr(21, 8), psum)) return false;
        if (psum != w2fz_fnv1a(wire.substr(0, 20))) return false;
        id = pid;
        flags = static_cast<uint16_t>(pflags);
        level = static_cast<uint8_t>(plevel);
        return true;
    }
};
)CPP";

OracleGenOptions oracle_options(const fs::path& scratch) {
    OracleGenOptions opt;
    opt.scratch_dir = scratch.string();
    opt.compile_flags = "-std=c++23 -O1";
    return opt;
}

void test_oracle_templates_power(const fs::path& base) {
    const fs::path dir = base / "oracle";
    fs::create_directories(dir);
    const fs::path header = dir / "wire_record.hpp";
    write_file(header, kWireRecordHeader);

    const std::vector<PropertyTemplate> props = {
        PropertyTemplate::RoundTripSerialize,
        PropertyTemplate::Idempotence,
        PropertyTemplate::Monotonicity,
        PropertyTemplate::SingleBitTamperReject,
    };
    const GeneratedOracleDriver drv = cyber::metrology::synthesize_property_fuzz_oracle(
        header, "WireRecord", props, oracle_options(dir / "scratch"));

    check(drv.admitted, "oracle: admitted (verdict " + drv.verdict + ")");
    check(drv.verdict == "CALIBRATED", "oracle: verdict CALIBRATED (got " + drv.verdict + ")");
    check(drv.u02_calibration_power >= cyber::metrology::kPropertyOraclePowerFloor,
          "oracle: U02 power >= 0.67 (got " + std::to_string(drv.u02_calibration_power) + ")");
    check(drv.u02_calibration_power == 1.0,
          "oracle: U02 power == 1.0 for the template set (got " +
              std::to_string(drv.u02_calibration_power) + ")");
    check(drv.calibration.killed_mask == 0x7,
          "oracle: all three U02 perturbations killed (mask=" +
              std::to_string(drv.calibration.killed_mask) + ")");
    check(drv.calibration.baseline_passed, "oracle: baseline driver passes");
    check(drv.calibration.receipt_sha256.size() == 64,
          "oracle: calibration receipt SHA-256 present");

    auto emitted = [&](PropertyTemplate p) {
        for (PropertyTemplate q : drv.properties) if (q == p) return true;
        return false;
    };
    check(emitted(PropertyTemplate::RoundTripSerialize), "oracle: RoundTrip template emitted");
    check(emitted(PropertyTemplate::Idempotence), "oracle: Idempotence template emitted");
    check(emitted(PropertyTemplate::SingleBitTamperReject), "oracle: TamperReject template emitted");
    check(!emitted(PropertyTemplate::Monotonicity),
          "oracle: Monotonicity is not claimed for a serializer target");
    bool monotonic_inapplicable = false;
    for (PropertyTemplate p : drv.requested_but_inapplicable) {
        if (p == PropertyTemplate::Monotonicity) monotonic_inapplicable = true;
    }
    check(monotonic_inapplicable,
          "oracle: Monotonicity reported in requested_but_inapplicable (typed NODATA, never a pass)");

    /* Independent build+run of the emitted driver (the generator is the
     * producer of the driver and must not be its only judge). */
    const fs::path bin = dir / "driver_check.bin";
    const std::string compile = "g++ -std=c++23 -O1 -DORACLE_TARGET_HEADER='\"" +
                                header.string() + "\"' '" + drv.driver_cpp_path.string() +
                                "' -o '" + bin.string() + "'";
    std::string out;
    const int crc = run_capture(compile, &out);
    check(crc == 0, "oracle: independent driver build (" + out.substr(0, 300) + ")");
    if (crc == 0) {
        const int rc = run_capture("'" + bin.string() + "'", &out);
        check(rc == 0, "oracle: independent driver run is clean (rc=" + std::to_string(rc) + ")");
        check(out.find("ORACLE-SUMMARY") != std::string::npos,
              "oracle: driver printed a summary (" + out.substr(0, 200) + ")");
    }
}

/* ------------------------------------------------------------------ */
/* (c) budget honesty: 0 execs or an unrunnable target is NODATA       */
/* ------------------------------------------------------------------ */

const char* kBrokenHarness = R"CPP(#include <cstddef>
#include <cstdint>
extern "C" int fuzz_target(const uint8_t*, std::size_t) {
    return this_symbol_does_not_exist();  // compile error, on purpose
}
)CPP";

const char* kNoTargetHarness = R"CPP(#include <cstddef>
#include <cstdint>
int not_the_fuzz_target(const uint8_t*, std::size_t) { return 0; }
)CPP";

const char* kTrivialHarness = R"CPP(#include <cstddef>
#include <cstdint>
extern "C" int fuzz_target(const uint8_t*, std::size_t) { return 0; }
)CPP";

void test_budget_honesty(const fs::path& base) {
    const fs::path dir = base / "honesty";
    fs::create_directories(dir);
    write_file(dir / "target.hpp", kPlantedHeader);
    write_file(dir / "harness.cpp", kPlantedHarness);
    write_file(dir / "broken_harness.cpp", kBrokenHarness);
    write_file(dir / "no_target_harness.cpp", kNoTargetHarness);
    write_file(dir / "trivial_harness.cpp", kTrivialHarness);
    const fs::path corpus = dir / "corpus";
    write_corpus(corpus);

    /* budget_execs == 0: nothing may be claimed. */
    CoEvoFuzzConfig zero = fuzz_config(dir, corpus, "scratch_zero");
    zero.budget_execs = 0;
    const auto z = cyber::metrology::run_coevo_fuzz_round(zero, dir);
    check(z.verdict.rfind("NODATA:", 0) == 0,
          "honesty: budget_execs=0 is typed NODATA (got " + z.verdict + ")");
    check(z.verdict == "NODATA:zero-exec-budget",
          "honesty: budget_execs=0 names the reason (got " + z.verdict + ")");
    check(z.verdict != "CoEvoConverged", "honesty: budget_execs=0 never converges");
    check(z.counterexamples.empty(), "honesty: budget_execs=0 reports no counterexamples");
    check(z.execs_run == 0, "honesty: budget_execs=0 ran zero executions");

    /* Unrunnable target: does not compile. */
    CoEvoFuzzConfig broken = fuzz_config(dir, corpus, "scratch_broken");
    broken.harness_cpp = "broken_harness.cpp";
    const auto b = cyber::metrology::run_coevo_fuzz_round(broken, dir);
    check(b.verdict == "NODATA:sanitizer-build-failed" ||
              b.verdict == "NODATA:harness-compile-failed",
          "honesty: uncompilable target is typed NODATA (got " + b.verdict + ")");
    check(b.verdict != "CoEvoConverged" && b.verdict.rfind("RED", 0) != 0,
          "honesty: uncompilable target is neither PASS nor RED");
    check(b.counterexamples.empty(), "honesty: uncompilable target reports no counterexamples");
    /* The compiler output is retained and its path travels in the receipt:
     * a typed NODATA is only useful if the failure can be diagnosed later. */
    check(!b.build_log_path.empty(),
          "honesty: uncompilable target retains its build log path (" + b.build_log_path + ")");
    check(!b.build_log_path.empty() && fs::exists(b.build_log_path) &&
              fs::file_size(b.build_log_path) > 0,
          "honesty: the retained build log exists and is non-empty");
    std::cout << "  broken target build log: " << b.build_log_path << "\n";

    /* Unrunnable target: compiles but does not define fuzz_target. */
    CoEvoFuzzConfig no_target = fuzz_config(dir, corpus, "scratch_no_target");
    no_target.harness_cpp = "no_target_harness.cpp";
    const auto n = cyber::metrology::run_coevo_fuzz_round(no_target, dir);
    check(n.verdict == "NODATA:runner-link-failed",
          "honesty: unlinkable target is typed NODATA (got " + n.verdict + ")");
    check(n.verdict != "CoEvoConverged", "honesty: unlinkable target never converges");
    check(n.counterexamples.empty(), "honesty: unlinkable target reports no counterexamples");
    check(!n.build_log_path.empty() && fs::exists(n.build_log_path) &&
              fs::file_size(n.build_log_path) > 0,
          "honesty: the link failure retains a non-empty build log (" + n.build_log_path + ")");

    /* Non-vacuity of the honesty rule: a real (if trivial) target that does
     * execute is allowed to converge; NODATA is not returned unconditionally. */
    CoEvoFuzzConfig trivial = fuzz_config(dir, corpus, "scratch_trivial");
    trivial.harness_cpp = "trivial_harness.cpp";
    trivial.budget_execs = 200;
    const auto t = cyber::metrology::run_coevo_fuzz_round(trivial, dir);
    check(t.verdict == "CoEvoConverged",
          "honesty: an executing clean target still converges (got " + t.verdict + ")");
    check(t.execs_run > 0, "honesty: the converging round ran executions (" +
                              std::to_string(t.execs_run) + ")");
    check(t.counterexamples.empty(), "honesty: the clean target has no counterexamples");
}

/* REQ-31-13: the production compile/run capture is a shell-mediated spawn
 * (run_capture). Wrap the real compiler so it records its environment: the
 * child must not inherit SKIP_FOO but must keep the control variable. */
void test_spawn_env_is_sanitized(const fs::path& base) {
    const fs::path dir = base / "spawn_env";
    fs::create_directories(dir);
    write_file(dir / "target.hpp", kPlantedHeader);
    write_file(dir / "harness.cpp", kPlantedHarness);
    const fs::path corpus = dir / "corpus";
    write_corpus(corpus);

    const fs::path bin = dir / "bin";
    std::error_code ec;
    fs::create_directories(bin, ec);
    const fs::path log = dir / "child_env.txt";
    {
        std::ofstream out(bin / "cc_wrap", std::ios::binary | std::ios::trunc);
        out << "#!/bin/sh\nenv >> '" << log.string() << "'\nexec g++ \"$@\"\n";
    }
    (void)::chmod((bin / "cc_wrap").c_str(), 0755);

    ::setenv("SKIP_FOO", "1", 1);
    ::setenv("W7_CONTROL", "present", 1);
    CoEvoFuzzConfig cfg = fuzz_config(dir, corpus, "scratch_spawn_env");
    cfg.compiler = (bin / "cc_wrap").string();
    cfg.budget_execs = 20;
    cfg.max_time_ms = 60000;
    (void)cyber::metrology::run_coevo_fuzz_round(cfg, dir);
    ::unsetenv("SKIP_FOO");
    ::unsetenv("W7_CONTROL");

    std::ifstream in(log);
    const std::string child_env((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
    check(!child_env.empty(), "spawn-env: the wrapped compiler ran");
    check(child_env.rfind("SKIP_FOO=", 0) != 0 &&
              child_env.find("\nSKIP_FOO=") == std::string::npos,
          "spawn-env: the compiler child does not inherit SKIP_FOO");
    check(child_env.find("W7_CONTROL=present") != std::string::npos,
          "spawn-env: the compiler child keeps the control variable");
}

} // namespace

int main(int argc, char** argv) {
    std::string only_case;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--case") only_case = argv[i + 1];
    }
    test_support::ScratchRoot scratch;
    const fs::path base = [&] {
        const char* root = std::getenv("CYBER_W2_FUZZ_TEST_ROOT");
        return root != nullptr && *root != '\0' ? fs::path(root)
                                               : scratch.path() / "w2fz";
    }();
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);
    detect_sanitizer_headroom();

    auto want = [&](const char* name) { return only_case.empty() || only_case == name; };
    if (want("planted_bugs_found_shrunk_replayed")) test_planted_bugs_found_shrunk_replayed(base);
    if (want("property_check_differential")) test_property_check_differential(base);
    if (want("oracle_templates_power")) test_oracle_templates_power(base);
    if (want("budget_honesty")) test_budget_honesty(base);
    if (want("spawn_env_is_sanitized")) test_spawn_env_is_sanitized(base);

    std::cout << "\n=== FUZZ FACTORY TEST SUMMARY: " << g_passed << " passed, " << g_failed
              << " failed ===\n";
    return g_failed == 0 ? 0 : 1;
}
