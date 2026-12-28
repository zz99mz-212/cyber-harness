/*
 * Plan 31 L8.4 (U24 + W15) - property/fuzz oracle generator and co-evolutionary
 * fuzz factory.
 *
 * Cut-wire CW_31_02: round-trip + tamper-reject oracle for a struct with a
 * serializer scores U02 power == 1.0; dropping one field from the deserializer
 * is caught immediately.
 */

#include "cyber/fuzz_factory.hpp"
#include "cyber/prop_fuzz_oracle.hpp"

#include "scratch_root.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using cyber::metrology::GeneratedOracleDriver;
using cyber::metrology::OracleGenOptions;
using cyber::metrology::PropertyTemplate;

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

/* Typed absence: a check that cannot be measured here is reported, never
 * counted as a pass (and never as a failure of the code under test). */
void nodata(const std::string& name) { std::cout << "[NODATA] " << name << "\n"; }

/* A sanitizer runtime reserves a huge shadow address range (ASan ~16 TiB), so
 * a finite RLIMIT_AS - the full-suite sweep runs every binary under
 * `ulimit -v 6291456` - kills the instrumented fuzzer before main.  The fuzz
 * round then runs without the sanitizers, and any leg that only a sanitizer
 * can judge is reported as NODATA:rlimit-as-incompatible-with-asan. */
bool g_asan_possible = true;

void detect_sanitizer_headroom() {
    rlimit rl{};
    if (::getrlimit(RLIMIT_AS, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        g_asan_possible = false;
        std::cout << "NODATA:rlimit-as-incompatible-with-asan: RLIMIT_AS=" << rl.rlim_cur
                  << " bytes; fuzz rounds run without ASan+UBSan, so the memory-safety "
                     "leg is judged only by the target's own hardening\n";
    }
}

/* Run one round, preferring ASan.  If the sanitizer turns out to be
 * unstartable (RLIMIT_AS, strict overcommit, ...) the round is retried once
 * without it and `asan_leg` records which one was measured. */
cyber::metrology::CoEvoFuzzReceipt run_round(cyber::metrology::CoEvoFuzzConfig cfg,
                                            const fs::path& wt_root, bool* asan_leg) {
    cfg.require_asan_ubsan = g_asan_possible;
    *asan_leg = g_asan_possible;
    auto r = cyber::metrology::run_coevo_fuzz_round(cfg, wt_root);
    if (*asan_leg && r.verdict == "NODATA:asan-unavailable-under-rlimit-as") {
        g_asan_possible = false;
        cfg.require_asan_ubsan = false;
        *asan_leg = false;
        r = cyber::metrology::run_coevo_fuzz_round(cfg, wt_root);
    }
    return r;
}

void write_file(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs << content;
}

std::string read_file(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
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
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}

/* A trivially-copyable record with a checksummed text wire format.  Every bit
 * of the canonical payload is covered by the checksum, so tamper-reject holds
 * for the clean target. */
const char* kWireRecordHeader = R"CPP(#pragma once
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

inline uint32_t wr_fnv1a(std::string_view s) {
    uint32_t h = 2166136261u;
    for (unsigned char c : s) { h ^= c; h *= 16777619u; }
    return h;
}

inline bool wr_hex_digit(char c, uint32_t& v) {
    if (c >= '0' && c <= '9') { v = static_cast<uint32_t>(c - '0'); return true; }
    if (c >= 'a' && c <= 'f') { v = static_cast<uint32_t>(c - 'a' + 10); return true; }
    return false;
}

inline bool wr_parse_hex(std::string_view s, uint32_t& out) {
    uint32_t v = 0;
    for (char c : s) {
        uint32_t d = 0;
        if (!wr_hex_digit(c, d)) return false;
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
        std::snprintf(sum, sizeof sum, "%08x", wr_fnv1a("WR1|" + body));
        return "WR1|" + body + "|" + sum;
    }

    bool deserialize(std::string_view wire) {
        if (wire.size() != kTotal) return false;
        if (wire.substr(0, 4) != "WR1|") return false;
        if (wire[20] != '|') return false;
        const std::string_view body = wire.substr(4, kBody);
        if (body[8] != '|' || body[13] != '|') return false;
        uint32_t pid = 0, pflags = 0, plevel = 0, psum = 0;
        if (!wr_parse_hex(body.substr(0, 8), pid)) return false;
        if (!wr_parse_hex(body.substr(9, 4), pflags)) return false;
        if (!wr_parse_hex(body.substr(14, 2), plevel)) return false;
        if (!wr_parse_hex(wire.substr(21, 8), psum)) return false;
        if (psum != wr_fnv1a(wire.substr(0, 20))) return false;
        id = pid;
        flags = static_cast<uint16_t>(pflags);
        level = static_cast<uint8_t>(plevel);
        return true;
    }
};
)CPP";

/* Same record, one field assignment dropped from the deserializer. */
const char* kWireRecordHeaderDroppedField = R"CPP(#pragma once
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

inline uint32_t wr_fnv1a(std::string_view s) {
    uint32_t h = 2166136261u;
    for (unsigned char c : s) { h ^= c; h *= 16777619u; }
    return h;
}

inline bool wr_hex_digit(char c, uint32_t& v) {
    if (c >= '0' && c <= '9') { v = static_cast<uint32_t>(c - '0'); return true; }
    if (c >= 'a' && c <= 'f') { v = static_cast<uint32_t>(c - 'a' + 10); return true; }
    return false;
}

inline bool wr_parse_hex(std::string_view s, uint32_t& out) {
    uint32_t v = 0;
    for (char c : s) {
        uint32_t d = 0;
        if (!wr_hex_digit(c, d)) return false;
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
        std::snprintf(sum, sizeof sum, "%08x", wr_fnv1a("WR1|" + body));
        return "WR1|" + body + "|" + sum;
    }

    bool deserialize(std::string_view wire) {
        if (wire.size() != kTotal) return false;
        if (wire.substr(0, 4) != "WR1|") return false;
        if (wire[20] != '|') return false;
        const std::string_view body = wire.substr(4, kBody);
        if (body[8] != '|' || body[13] != '|') return false;
        uint32_t pid = 0, pflags = 0, plevel = 0, psum = 0;
        if (!wr_parse_hex(body.substr(0, 8), pid)) return false;
        if (!wr_parse_hex(body.substr(9, 4), pflags)) return false;
        if (!wr_parse_hex(body.substr(14, 2), plevel)) return false;
        if (!wr_parse_hex(wire.substr(21, 8), psum)) return false;
        if (psum != wr_fnv1a(wire.substr(0, 20))) return false;
        id = pid;
        flags = static_cast<uint16_t>(pflags);
        /* level assignment dropped: the deserializer silently loses a field. */
        return true;
    }
};
)CPP";

/* A target whose serde makes every emitted check tautological: the serializer
 * has one constant output and the deserializer accepts everything while
 * assigning nothing.  The idempotence driver is the assert(true)-equivalent
 * oracle: it passes on the baseline but can never fail, so it must score 0.0
 * and be refused, never admitted as a calibrated oracle. */
const char* kWireVacuousHeader = R"CPP(#pragma once
#include <string>
#include <string_view>

struct VacuousRecord {
    int value = 0;

    std::string serialize() const {
        return std::string(1, static_cast<char>('0' + (value & 7)));
    }

    bool deserialize(std::string_view /*wire*/) {
        return true;  // accepts everything, assigns nothing: a vacuous oracle
    }
};
)CPP";

OracleGenOptions options_for(const fs::path& scratch) {    OracleGenOptions opt;
    opt.scratch_dir = scratch.string();
    opt.compile_flags = "-std=c++23 -O1";
    return opt;
}

/* Compile and run a generated driver against `header` (independently of the
 * generator, which is the producer of the driver and must not be its judge). */
int build_and_run_driver(const fs::path& driver, const fs::path& header, const fs::path& work,
                         std::string* output, const fs::path& bin) {
    const std::string define = "-DORACLE_TARGET_HEADER='\"" + header.string() + "\"'";
    const std::string compile = "g++ -std=c++23 -O1 " + define + " '" + driver.string() + "' -o '" +
                                bin.string() + "'";
    std::string compile_out;
    if (run_capture(compile, &compile_out) != 0) {
        if (output != nullptr) *output = compile_out;
        return -1;
    }
    (void)work;
    return run_capture("'" + bin.string() + "'", output);
}

void test_vacuous_oracle_refused(const fs::path& base) {
    const fs::path dir = base / "vacuous";
    fs::create_directories(dir);
    const fs::path header = dir / "vacuous_record.hpp";
    write_file(header, kWireVacuousHeader);

    const std::vector<PropertyTemplate> props = {PropertyTemplate::Idempotence};
    const GeneratedOracleDriver drv = cyber::metrology::synthesize_property_fuzz_oracle(
        header, "VacuousRecord", props, options_for(dir / "scratch"));

    check(!drv.admitted, "vacuous: not admitted");
    check(drv.verdict == "RED:weak-oracle",
          "vacuous: verdict RED:weak-oracle (got " + drv.verdict + ")");
    check(drv.u02_calibration_power == 0.0,
          "vacuous: power 0.0 (got " + std::to_string(drv.u02_calibration_power) + ")");
    check(drv.calibration.killed_mask == 0x0,
          "vacuous: no perturbation killed (mask=" +
              std::to_string(drv.calibration.killed_mask) + ")");
    check(drv.calibration.baseline_passed,
          "vacuous: the tautological driver does pass its own baseline");

    std::string out;
    const int rc = build_and_run_driver(drv.driver_cpp_path, header, dir, &out, dir / "driver_test.bin");
    check(rc == 0, "vacuous: independent driver run is green yet worthless (rc=" + std::to_string(rc) + ")");
}

void test_each_property_driver_compiles(const fs::path& base) {
    const fs::path dir = base / "per_property";
    fs::create_directories(dir);
    const fs::path header = dir / "wire_record.hpp";
    write_file(header, kWireRecordHeader);

    const PropertyTemplate applicable[] = {
        PropertyTemplate::RoundTripSerialize, PropertyTemplate::Idempotence,
        PropertyTemplate::DifferentialScalarParity, PropertyTemplate::BoundsNoUb,
        PropertyTemplate::SingleBitTamperReject,
    };
    for (PropertyTemplate prop : applicable) {
        OracleGenOptions opt = options_for(dir / "scratch");
        opt.run_calibration = false;  // compilation is what this case measures
        const std::vector<PropertyTemplate> props = {prop};
        const GeneratedOracleDriver drv = cyber::metrology::synthesize_property_fuzz_oracle(
            header, "WireRecord", props, opt);
        const std::string name = cyber::metrology::to_string(prop);
        check(fs::exists(drv.driver_cpp_path), "per-property: " + name + " driver emitted");
        std::string out;
        const int rc = build_and_run_driver(drv.driver_cpp_path, header, dir, &out,
                                          dir / (name + ".bin"));
        check(rc == 0, "per-property: " + name + " driver compiles and runs (rc=" +
                           std::to_string(rc) + ")");
    }
}

void test_roundtrip_tamper_power_1(const fs::path& base) {
    const fs::path dir = base / "power";
    fs::create_directories(dir);
    const fs::path header = dir / "wire_record.hpp";
    write_file(header, kWireRecordHeader);

    const std::vector<PropertyTemplate> props = {PropertyTemplate::RoundTripSerialize,
                                                 PropertyTemplate::SingleBitTamperReject};
    const GeneratedOracleDriver drv = cyber::metrology::synthesize_property_fuzz_oracle(
        header, "WireRecord", props, options_for(dir / "scratch"));

    check(drv.verdict == "CALIBRATED", "power: verdict CALIBRATED (got " + drv.verdict + ")");
    check(drv.admitted, "power: admitted");
    check(drv.u02_calibration_power == 1.0,
          "power: u02_calibration_power == 1.0 (got " + std::to_string(drv.u02_calibration_power) + ")");
    check(drv.calibration.killed_mask == 0x7,
          "power: all three U02 perturbations killed (mask=" +
              std::to_string(drv.calibration.killed_mask) + ")");
    check(drv.calibration.perturbation_evidence[0].find("flip") != std::string::npos,
          "power: P1 is a boundary/sign flip (" + drv.calibration.perturbation_evidence[0] + ")");
    check(drv.calibration.perturbation_evidence[1].find("early-return") != std::string::npos,
          "power: P2 is an early return (" + drv.calibration.perturbation_evidence[1] + ")");
    check(drv.calibration.perturbation_evidence[2].find("drop-statement") != std::string::npos,
          "power: P3 drops a field assignment (" + drv.calibration.perturbation_evidence[2] + ")");
    check(!drv.driver_sha256.empty() && drv.driver_sha256.size() == 64, "power: driver SHA-256 present");
    check(fs::exists(drv.driver_cpp_path), "power: driver written to disk");
    check(drv.properties.size() == 2, "power: two properties emitted");
    check(drv.requested_but_inapplicable.empty(), "power: nothing inapplicable");

    std::string out;
    const int rc = build_and_run_driver(drv.driver_cpp_path, header, dir, &out, dir / "driver_test.bin");
    check(rc == 0, "power: independent build+run of the driver is clean (rc=" + std::to_string(rc) + ")");
    check(out.find("ORACLE-SUMMARY") != std::string::npos,
          "power: driver printed a summary (" + out.substr(0, 200) + ")");
}

void test_dropped_field_caught(const fs::path& base) {
    const fs::path dir = base / "dropped";
    fs::create_directories(dir);
    const fs::path header = dir / "wire_record_buggy.hpp";
    write_file(header, kWireRecordHeaderDroppedField);

    const std::vector<PropertyTemplate> props = {PropertyTemplate::RoundTripSerialize,
                                                 PropertyTemplate::SingleBitTamperReject};
    const GeneratedOracleDriver drv = cyber::metrology::synthesize_property_fuzz_oracle(
        header, "WireRecord", props, options_for(dir / "scratch"));

    check(!drv.admitted, "dropped field: not admitted");
    check(drv.verdict == "RED:baseline-fails",
          "dropped field: verdict RED:baseline-fails (got " + drv.verdict + ")");
    check(drv.u02_calibration_power == 0.0, "dropped field: power 0.0");

    std::string out;
    const int rc = build_and_run_driver(drv.driver_cpp_path, header, dir, &out, dir / "driver_test.bin");
    check(rc != 0, "dropped field: independent driver run fails (rc=" + std::to_string(rc) + ")");
    check(out.find("RoundTripSerialize") != std::string::npos,
          "dropped field: the failure names RoundTripSerialize");
}

void test_inapplicable_templates(const fs::path& base) {
    const fs::path dir = base / "inapplicable";
    fs::create_directories(dir);
    const fs::path header = dir / "wire_record.hpp";
    write_file(header, kWireRecordHeader);

    const std::vector<PropertyTemplate> props = {PropertyTemplate::Commutativity,
                                                 PropertyTemplate::Monotonicity};
    const GeneratedOracleDriver drv = cyber::metrology::synthesize_property_fuzz_oracle(
        header, "WireRecord", props, options_for(dir / "scratch"));
    check(drv.verdict == "NODATA:no-applicable-property",
          "inapplicable: typed NODATA verdict (got " + drv.verdict + ")");
    check(drv.requested_but_inapplicable.size() == 2,
          "inapplicable: both templates reported as inapplicable, never as passing checks");
    check(drv.properties.empty(), "inapplicable: no property claimed");
}

void test_unsupported_target(const fs::path& base) {
    const fs::path dir = base / "unsupported";
    fs::create_directories(dir);
    const fs::path header = dir / "plain.hpp";
    write_file(header, "#pragma once\nstruct Plain { int x = 0; };\n");
    const std::vector<PropertyTemplate> props = {PropertyTemplate::RoundTripSerialize};
    const GeneratedOracleDriver drv = cyber::metrology::synthesize_property_fuzz_oracle(
        header, "Plain", props, options_for(dir / "scratch"));
    check(drv.verdict.find("NODATA:") == 0,
          "unsupported: typed NODATA (got " + drv.verdict + ")");
    check(!drv.admitted, "unsupported: not admitted");
}

void test_determinism(const fs::path& base) {
    const fs::path dir = base / "determinism";
    fs::create_directories(dir);
    const fs::path header = dir / "wire_record.hpp";
    write_file(header, kWireRecordHeader);
    const std::vector<PropertyTemplate> props = {PropertyTemplate::RoundTripSerialize};
    const auto a = cyber::metrology::synthesize_property_fuzz_oracle(
        header, "WireRecord", props, options_for(dir / "scratch"));
    const auto b = cyber::metrology::synthesize_property_fuzz_oracle(
        header, "WireRecord", props, options_for(dir / "scratch"));
    check(a.driver_sha256 == b.driver_sha256, "determinism: identical driver SHA-256 across runs");
    check(read_file(a.driver_cpp_path) == read_file(b.driver_cpp_path),
          "determinism: identical driver text across runs");
    check(a.symbol_uid == b.symbol_uid, "determinism: identical symbol UID");
}

/* ------------------------------------------------------------------ */
/* W15: co-evolutionary fuzz factory                                    */
/* ------------------------------------------------------------------ */

const char* kBuggyParserHeader = R"CPP(#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace cyber_test {

struct Record {
    uint32_t id = 0;
    uint8_t  len = 0;
    std::string name;
};

inline std::string encode(const Record& r) {
    std::string out = "R1";
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>((r.id >> (8 * i)) & 0xff));
    out.push_back(static_cast<char>(r.len));
    out += r.name;
    return out;
}

inline bool decode(std::string_view in, Record& out) {
    if (in.size() < 7) return false;
    if (in[0] != 'R' || in[1] != '1') return false;
    uint32_t id = 0;
    for (int i = 0; i < 4; ++i) {
        id |= static_cast<uint32_t>(static_cast<uint8_t>(in[2 + i])) << (8 * i);
    }
    out.id = id;
    out.len = static_cast<uint8_t>(in[6]);
    if (in.size() != 7 + static_cast<size_t>(out.len)) return false;
    // Deliberate bug: the name is truncated at the first NUL byte while the
    // length field keeps the wire length, so encode(decode(x)) != x.
    out.name.assign(in.data() + 7, ::strnlen(in.data() + 7, out.len));
    return true;
}

} // namespace cyber_test
)CPP";

const char* kFuzzHarness = R"CPP(#include "buggy_parser.hpp"

#include <cstdint>
#include <cstring>
#include <string>

extern "C" int fuzz_target(const uint8_t* data, size_t size) {
    // Hidden 4-byte trigger around a 4-byte stack buffer.
    if (size >= 12 && data[0] == 0xDE && data[1] == 0xAD && data[2] == 0xBE &&
        data[3] == 0xEF) {
        uint8_t guard[4] = {0, 0, 0, 0};
        std::memcpy(guard, data + 4, 8);
        return guard[0] == 0x7f ? 2 : 0;
    }
    cyber_test::Record rec;
    if (!cyber_test::decode(std::string_view(reinterpret_cast<const char*>(data), size), rec)) {
        return 0;
    }
    const std::string re = cyber_test::encode(rec);
#ifndef DISABLE_ROUNDTRIP_CHECK
    if (re != std::string(reinterpret_cast<const char*>(data), size)) return 1;
#endif
    return 0;
}
)CPP";

const char* kReplayMain = R"CPP(#include "buggy_parser.hpp"

#include <cstdint>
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

std::string valid_seed_record() {
    std::string s = "R1";
    s.push_back(static_cast<char>(0x11));
    s.push_back(static_cast<char>(0x22));
    s.push_back(static_cast<char>(0x33));
    s.push_back(static_cast<char>(0x44));
    s.push_back(static_cast<char>(4));
    s += "abcd";
    return s;
}

void write_corpus(const fs::path& corpus) {
    fs::create_directories(corpus);
    for (const auto& entry : fs::directory_iterator(corpus)) fs::remove(entry.path());
    write_file(corpus / "seed_record.bin", valid_seed_record());
}

cyber::metrology::CoEvoFuzzConfig fuzz_config(const fs::path& dir, const fs::path& corpus,
                                              const std::string& work_name) {
    cyber::metrology::CoEvoFuzzConfig cfg;
    cfg.target_symbol_uid = "cyber_test::fuzz_target";
    cfg.budget_execs = 1200;
    cfg.max_time_ms = 60000;
    cfg.seed = 0xC0FFEE;
    cfg.harness_cpp = "harness.cpp";
    cfg.corpus_dir = corpus.string();
    cfg.work_dir = (dir / work_name).string();
    cfg.property_names = {"RoundTripSerialize"};
    cfg.u02_calibration_power = 1.0;
    cfg.shrink_replays = 3;
    return cfg;
}

bool has_property(const cyber::metrology::CoEvoFuzzReceipt& r, const std::string& name,
                  cyber::metrology::ShrunkCounterexample* out = nullptr) {
    for (const auto& cx : r.counterexamples) {
        if (cx.violated_property == name) {
            if (out != nullptr) *out = cx;
            return true;
        }
    }
    return false;
}

void test_fuzz_finds_and_shrinks(const fs::path& base) {
    const fs::path dir = base / "fuzz";
    fs::create_directories(dir);
    write_file(dir / "buggy_parser.hpp", kBuggyParserHeader);
    write_file(dir / "harness.cpp", kFuzzHarness);
    const fs::path corpus = dir / "corpus";
    write_corpus(corpus);

    bool asan_leg = true;
    const auto r =
        run_round(fuzz_config(dir, corpus, "scratch_main"), dir, &asan_leg);
    check(r.verdict == "RED:fuzz-counterexample", "fuzz: verdict RED:fuzz-counterexample (got " + r.verdict + ")");
    check(r.execs_run > 0, "fuzz: executions were run (" + std::to_string(r.execs_run) + ")");
    check(r.edges_covered > 0, "fuzz: edges covered (" + std::to_string(r.edges_covered) + ")");
    check(r.new_corpus_seeds > 0, "fuzz: corpus grew (" + std::to_string(r.new_corpus_seeds) + ")");
    check(r.receipt_sha256.size() == 64, "fuzz: receipt SHA-256 present");
    check(!r.time_capped, "fuzz: finished inside the time budget");

    cyber::metrology::ShrunkCounterexample crash;
    cyber::metrology::ShrunkCounterexample roundtrip;
    if (has_property(r, "BoundsNoUb", &crash)) {
        check(true, "fuzz: hidden 4-byte trigger found as BoundsNoUb" +
                        std::string(asan_leg ? "" : " (target hardening, no sanitizer)"));
    } else if (asan_leg) {
        check(false, "fuzz: hidden 4-byte trigger found as BoundsNoUb");
    } else {
        nodata("fuzz: BoundsNoUb needs an ASan leg (NODATA:rlimit-as-incompatible-with-asan)");
    }
    check(has_property(r, "RoundTripSerialize", &roundtrip),
          "fuzz: semantic round-trip bug found");
    if (has_property(r, "BoundsNoUb")) {
        check(crash.reproduces_deterministically,
              "fuzz: crash counterexample reproduces deterministically");
        check(crash.bytes.size() < crash.original_size,
              "fuzz: crash counterexample was shrunk (" + std::to_string(crash.bytes.size()) +
                  " < " + std::to_string(crash.original_size) + ")");
    }
    check(has_property(r, "RoundTripSerialize") ? roundtrip.reproduces_deterministically : false,
          "fuzz: round-trip counterexample reproduces deterministically");
    check(has_property(r, "RoundTripSerialize") ? roundtrip.bytes.size() <= roundtrip.original_size : false,
          "fuzz: round-trip counterexample is minimal (" + std::to_string(roundtrip.bytes.size()) + " <= " +
              std::to_string(roundtrip.original_size) + ")");

    /* Independent replay: compile the harness and feed the shrunk bytes back
     * through fuzz_target, outside the fuzzer.  The sanitizer flags ride along
     * only when the sanitizer can actually start here; otherwise the target's
     * own hardening (fortify / stack protector) judges the memory witness. */
    const fs::path replay = dir / "replay.bin";
    const std::string san_flags =
        asan_leg ? " -fsanitize=address,undefined -fno-sanitize-recover=all" : "";
    const std::string compile =
        "g++ -std=c++23 -O1 -g -I'" + dir.string() + "'" + san_flags + " '" +
        (dir / "harness.cpp").string() + "' '" + (dir / "replay_main.cpp").string() + "' -o '" +
        replay.string() + "'";
    write_file(dir / "replay_main.cpp", kReplayMain);
    std::string out;
    const int crc = run_capture(compile, &out);
    check(crc == 0, "fuzz: replay binary builds (" + out.substr(0, 300) + ")");
    if (crc == 0) {
        for (const auto& cx : r.counterexamples) {
            const fs::path cx_path = dir / ("replay_" + cx.violated_property + ".bin");
            write_file(cx_path, std::string(cx.bytes.begin(), cx.bytes.end()));
            std::string rout;
            const int rc = run_capture("env ASAN_OPTIONS=detect_leaks=0:exitcode=99 '" +
                                           replay.string() + "' '" + cx_path.string() + "'",
                                       &rout);
            check(rc != 0, "fuzz: replay of " + cx.violated_property +
                               " fails outside the fuzzer (rc=" + std::to_string(rc) + ")");
        }
    }
}

void test_fuzz_non_vacuity(const fs::path& base) {
    const fs::path dir = base / "fuzz";
    fs::create_directories(dir);
    write_file(dir / "buggy_parser.hpp", kBuggyParserHeader);
    write_file(dir / "harness.cpp", kFuzzHarness);
    const fs::path corpus = dir / "corpus_novac";
    write_corpus(corpus);

    auto cfg = fuzz_config(dir, corpus, "scratch_novac");
    cfg.extra_cxxflags = "-DDISABLE_ROUNDTRIP_CHECK";
    bool asan_leg = true;
    const auto r = run_round(cfg, dir, &asan_leg);
    if (has_property(r, "BoundsNoUb")) {
        check(true, "non-vacuity: the crash is still found");
    } else if (asan_leg) {
        check(false, "non-vacuity: the crash is still found");
    } else {
        nodata("non-vacuity: the crash check needs an ASan leg "
               "(NODATA:rlimit-as-incompatible-with-asan)");
    }
    check(!has_property(r, "RoundTripSerialize"),
          "non-vacuity: disabling the property check misses the semantic round-trip bug");
    check(asan_leg ? r.counterexamples.size() == 1 : r.counterexamples.size() <= 1,
          std::string("non-vacuity: ") + (asan_leg ? "only one" : "at most one") +
              " counterexample class (" + std::to_string(r.counterexamples.size()) + ")");
}

void test_fuzz_determinism(const fs::path& base) {
    const fs::path dir = base / "fuzz";
    fs::create_directories(dir);
    write_file(dir / "buggy_parser.hpp", kBuggyParserHeader);
    write_file(dir / "harness.cpp", kFuzzHarness);
    const fs::path corpus_a = dir / "corpus_det_a";
    const fs::path corpus_b = dir / "corpus_det_b";
    write_corpus(corpus_a);
    write_corpus(corpus_b);

    bool asan_a = true;
    bool asan_b = true;
    const auto a = run_round(fuzz_config(dir, corpus_a, "scratch_det_a"), dir, &asan_a);
    const auto b = run_round(fuzz_config(dir, corpus_b, "scratch_det_b"), dir, &asan_b);
    check(asan_a == asan_b, "determinism: both runs measured the same sanitizer leg");
    check(a.receipt_sha256 == b.receipt_sha256,
          "determinism: identical receipt SHA-256 for the same seed");
    check(a.execs_run == b.execs_run, "determinism: identical exec count");
    check(a.edges_covered == b.edges_covered, "determinism: identical edge count");
    check(a.counterexamples.size() == b.counterexamples.size(),
          "determinism: identical counterexample count");
    bool same = a.counterexamples.size() == b.counterexamples.size();
    for (size_t i = 0; same && i < a.counterexamples.size(); ++i) {
        same = a.counterexamples[i].bytes == b.counterexamples[i].bytes &&
               a.counterexamples[i].violated_property == b.counterexamples[i].violated_property;
    }
    check(same, "determinism: identical counterexample bytes");
}

/* A target with no defect: a round must converge, not invent a crash. */
const char* kCleanHarness = R"CPP(#include <cstddef>
#include <cstdint>

extern "C" int fuzz_target(const uint8_t* data, size_t size) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < size; ++i) h = (h ^ data[i]) * 16777619u;
    (void)h;
    return 0;
}
)CPP";

void test_fuzz_clean_target_converges(const fs::path& base) {
    const fs::path dir = base / "clean";
    fs::create_directories(dir);
    write_file(dir / "clean_harness.cpp", kCleanHarness);
    const fs::path corpus = dir / "corpus";
    write_corpus(corpus);

    auto cfg = fuzz_config(dir, corpus, "scratch_clean");
    cfg.harness_cpp = "clean_harness.cpp";
    cfg.budget_execs = 400;
    bool asan_leg = true;
    const auto r = run_round(cfg, dir, &asan_leg);
    check(r.verdict == "CoEvoConverged", "clean: verdict CoEvoConverged (got " + r.verdict + ")");
    check(r.execs_run > 0, "clean: executions were run (" + std::to_string(r.execs_run) + ")");
    check(r.counterexamples.empty(), "clean: no counterexample invented");
}

/* REQ-31-13: the production compile/run capture is a shell-mediated spawn.
 * Wrap the real compiler so it records its environment: the child must not
 * inherit SKIP_FOO but must keep the control variable. */
void test_spawn_env_is_sanitized(const fs::path& base) {
    const fs::path dir = base / "spawn_env";
    fs::create_directories(dir);
    write_file(dir / "clean_harness.cpp", kCleanHarness);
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
    auto cfg = fuzz_config(dir, corpus, "scratch_spawn_env");
    cfg.harness_cpp = "clean_harness.cpp";
    cfg.compiler = (bin / "cc_wrap").string();
    cfg.budget_execs = 20;
    bool asan_leg = true;
    (void)run_round(cfg, dir, &asan_leg);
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

/* Compiles as a TU but not as a harness: the symbol does not exist. */
const char* kBrokenHarness = R"CPP(#include <cstddef>
#include <cstdint>
extern "C" int fuzz_target(const uint8_t*, std::size_t) {
    return this_symbol_does_not_exist();  // compile error, on purpose
}
)CPP";

void test_fuzz_gate_and_nodata(const fs::path& base) {
    const fs::path dir = base / "fuzz";
    fs::create_directories(dir);
    write_file(dir / "buggy_parser.hpp", kBuggyParserHeader);
    write_file(dir / "harness.cpp", kFuzzHarness);
    write_file(dir / "broken_harness.cpp", kBrokenHarness);
    const fs::path corpus = dir / "corpus_gate";
    write_corpus(corpus);

    auto cfg = fuzz_config(dir, corpus, "scratch_gate");
    cfg.u02_calibration_power = 0.5;  // below the 0.67 U02 floor
    const auto gated = cyber::metrology::run_coevo_fuzz_round(cfg, dir);
    check(gated.verdict == "NODATA:prop-oracle-not-admitted",
          "gate: a weak U02 power refuses the round (got " + gated.verdict + ")");

    cfg = fuzz_config(dir, corpus, "scratch_missing");
    cfg.harness_cpp.clear();
    const auto missing = cyber::metrology::run_coevo_fuzz_round(cfg, dir);
    check(missing.verdict == "NODATA:missing-harness",
          "gate: a missing harness is a typed NODATA (got " + missing.verdict + ")");

    /* Non-vacuity of the build-stage typing: a target that does not compile is
     * a typed NODATA (never a fake counterexample) and the receipt carries the
     * retained compiler log so the failure stays diagnosable. */
    cfg = fuzz_config(dir, corpus, "scratch_broken");
    cfg.harness_cpp = "broken_harness.cpp";
    bool asan_leg = true;
    const auto broken = run_round(cfg, dir, &asan_leg);
    check(broken.verdict.rfind("NODATA:", 0) == 0,
          "gate: uncompilable target is typed NODATA (got " + broken.verdict + ")");
    check(broken.verdict != "CoEvoConverged" && broken.verdict.rfind("RED", 0) != 0,
          "gate: uncompilable target is neither PASS nor RED");
    check(broken.counterexamples.empty(),
          "gate: uncompilable target reports no counterexamples");
    check(!broken.build_log_path.empty() && fs::exists(broken.build_log_path) &&
              fs::file_size(broken.build_log_path) > 0,
          "gate: the build failure retains a non-empty log (" + broken.build_log_path + ")");
    std::cout << "  broken target build log: " << broken.build_log_path << "\n";
}

} // namespace

int main(int argc, char** argv) {
    static constexpr const char* kKnownCases[] = {
        "roundtrip_tamper_power_1",
        "per_property_driver_compiles",
        "vacuous_oracle_refused",
        "dropped_field_caught",
        "inapplicable_templates",
        "unsupported_target",
        "determinism",
        "fuzz_finds_and_shrinks",
        "fuzz_non_vacuity",
        "fuzz_determinism",
        "fuzz_clean_target_converges",
        "spawn_env_is_sanitized",
        "fuzz_gate_and_nodata",
    };
    constexpr std::size_t kKnownCaseCount = sizeof(kKnownCases) / sizeof(kKnownCases[0]);
    std::string only_case;
    for (int i = 1; i < argc; ++i) {
        const std::string arg(argv[i]);
        if (arg == "--case") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "--case requires a value\n");
                return 1;
            }
            only_case = argv[++i];
            bool known = false;
            for (const char* name : kKnownCases) known = known || only_case == name;
            if (!known) {
                std::fprintf(stderr, "unknown --case '%s'\nknown cases (%zu):\n",
                             only_case.c_str(), kKnownCaseCount);
                for (const char* name : kKnownCases) std::fprintf(stderr, "  %s\n", name);
                return 1;
            }
        } else {
            std::fprintf(stderr, "unknown argument '%s'\nusage: %s [--case <name>]\n",
                         argv[i], argv[0]);
            return 1;
        }
    }
    test_support::ScratchRoot scratch;
    const fs::path base = [&] {
        const char* root = std::getenv("CYBER_P31L84_TEST_ROOT");
        return root != nullptr && *root != '\0'
                   ? fs::path(root)
                   : scratch.path() / "p31l84_prop_fuzz_test";
    }();
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);
    detect_sanitizer_headroom();

    auto want = [&](const char* name) { return only_case.empty() || only_case == name; };
    if (want("roundtrip_tamper_power_1")) test_roundtrip_tamper_power_1(base);
    if (want("per_property_driver_compiles")) test_each_property_driver_compiles(base);
    if (want("vacuous_oracle_refused")) test_vacuous_oracle_refused(base);
    if (want("dropped_field_caught")) test_dropped_field_caught(base);
    if (want("inapplicable_templates")) test_inapplicable_templates(base);
    if (want("unsupported_target")) test_unsupported_target(base);
    if (want("determinism")) test_determinism(base);
    if (want("fuzz_finds_and_shrinks")) test_fuzz_finds_and_shrinks(base);
    if (want("fuzz_non_vacuity")) test_fuzz_non_vacuity(base);
    if (want("fuzz_determinism")) test_fuzz_determinism(base);
    if (want("fuzz_clean_target_converges")) test_fuzz_clean_target_converges(base);
    if (want("spawn_env_is_sanitized")) test_spawn_env_is_sanitized(base);
    if (want("fuzz_gate_and_nodata")) test_fuzz_gate_and_nodata(base);

    std::cout << "\n=== PROP/FUZZ ORACLE TEST SUMMARY: " << g_passed << " passed, " << g_failed
              << " failed ===\n";
    return g_failed == 0 ? 0 : 1;
}
