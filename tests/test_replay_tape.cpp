/*
 * CW_30_37 / U11 - deterministic record/replay execution tape.
 *
 * Drives the real cyber::replay API over real zstd-compressed tapes written to
 * a scratch directory:
 *
 *   - a 50-event mixed tape (all five kinds, including a ~300 KiB HTTP
 *     provider response) is recorded once, then replayed in a *fresh process*
 *     with the network namespace dropped and GPU visibility cleared; the
 *     reconstructed event stream and the rolling MetaLedger SHA chain must be
 *     byte-identical to the recording, and no live source lambda may run;
 *   - a 1-byte flip at three distinct tape positions (frame header, mid
 *     payload, last record) is RED:tape-divergence:<seq> at exactly the
 *     expected sequence, never a silent success;
 *   - a consumer that expects ClockRead where the tape holds
 *     HttpProviderResp fails typed;
 *   - a tape truncated mid-record fails typed (RED:tape-truncated:<seq>), not
 *     a crash;
 *   - zstd actually compresses (compressed < raw) and two recordings of
 *     identical events produce identical tape bytes;
 *   - the clock/probe/runner/transport seams replay recorded values and never
 *     touch the live source in replay mode (negative control);
 *   - --stop-at-seq truncates exactly at the requested boundary;
 *   - wrong-kind reads, writes in replay mode and a non-tape file are typed
 *     errors, never silent best-effort answers.
 */
#include "cyber/replay_tape.hpp"

#include "cyber/core.hpp"

#include "harness_root.hpp"

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <sched.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using cyber::replay::ReplayTape;
using cyber::replay::SubprocessOutcome;
using cyber::replay::TapeClock;
using cyber::replay::TapeEventKind;
using cyber::replay::TapeProbe;
using cyber::replay::TapeRunner;
using cyber::replay::TapeStats;
using cyber::replay::TapeTransport;

namespace {

int failures = 0;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        if (!(cond)) {                                                               \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            ++failures;                                                              \
        }                                                                            \
    } while (0)

#define CHECK_EQ(a, b)                                                               \
    do {                                                                             \
        if ((a) != (b)) {                                                             \
            std::fprintf(stderr, "FAIL %s:%d: %s != %s\n", __FILE__, __LINE__, #a,    \
                         #b);                                                        \
            ++failures;                                                              \
        }                                                                            \
    } while (0)

bool starts_with(const std::string& s, std::string_view prefix) {
    return s.rfind(prefix, 0) == 0;
}

std::vector<uint8_t> bytes_of(std::string_view text) {
    return std::vector<uint8_t>(text.begin(), text.end());
}

void put_u32(std::vector<uint8_t>& out, uint32_t v) {
    const std::size_t at = out.size();
    out.resize(at + 4);
    for (int i = 0; i < 4; ++i) out[at + static_cast<std::size_t>(i)] = static_cast<uint8_t>(v >> (8 * i));
}

void put_u64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}

void append_str(std::vector<uint8_t>& out, std::string_view s) {
    put_u32(out, static_cast<uint32_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
}

std::vector<uint8_t> u64_payload(uint64_t v) {
    std::vector<uint8_t> out(8);
    put_u64(out.data(), v);
    return out;
}

uint64_t read_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

uint32_t read_u32(const uint8_t* p) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[i]) << (8 * i);
    return v;
}

std::string to_hex(const uint8_t* p, std::size_t n) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (std::size_t i = 0; i < n; ++i) {
        out.push_back(kDigits[p[i] >> 4]);
        out.push_back(kDigits[p[i] & 0x0f]);
    }
    return out;
}

/* ----------------------------- file helpers ------------------------------ */

std::vector<uint8_t> read_bytes(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
}

bool write_bytes(const fs::path& path, const std::vector<uint8_t>& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));
    return static_cast<bool>(out);
}

std::vector<std::string> read_lines(const fs::path& path) {
    std::vector<std::string> lines;
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty()) lines.push_back(line);
    }
    return lines;
}

void write_lines(const fs::path& path, const std::vector<std::string>& lines) {
    std::ofstream out(path, std::ios::trunc);
    for (const std::string& line : lines) out << line << '\n';
}

std::map<std::string, std::string> read_kv(const fs::path& path) {
    std::map<std::string, std::string> kv;
    for (const std::string& line : read_lines(path)) {
        const std::size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        kv[line.substr(0, eq)] = line.substr(eq + 1);
    }
    return kv;
}

/* ------------------------------- scratch --------------------------------- */

fs::path scratch_base() {
    std::error_code ec;
    if (fs::is_directory("/tmp/opencode", ec)) return fs::path("/tmp/opencode/rte");
    return fs::temp_directory_path(ec);
}

struct TempRoot {
    fs::path path;
    TempRoot() {
        std::error_code ec;
        path = scratch_base() / ("test_replay_tape_" + std::to_string(::getpid()));
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
        if (ec) path = fs::path("/tmp") / ("test_replay_tape_" + std::to_string(::getpid()));
    }
    ~TempRoot() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

/* --------------------------- on-disk frame layout ------------------------ */

struct FrameLoc {
    uint64_t seq = 0;
    std::size_t header_off = 0;
    std::size_t payload_off = 0;
    uint32_t raw_len = 0;
    uint32_t comp_len = 0;
};

std::vector<FrameLoc> parse_frames(const fs::path& tape) {
    std::vector<FrameLoc> frames;
    const std::vector<uint8_t> data = read_bytes(tape);
    constexpr std::size_t kPrefix = 12;
    constexpr std::size_t kHeader = 152;
    if (data.size() < kPrefix) return frames;
    if (std::string(reinterpret_cast<const char*>(data.data()), 8) != "CYBRTAPE") return frames;
    std::size_t off = kPrefix;
    while (off + kHeader <= data.size()) {
        FrameLoc loc;
        loc.header_off = off;
        loc.seq = read_u64(data.data() + off + 4);
        loc.raw_len = read_u32(data.data() + off + 16);
        loc.comp_len = read_u32(data.data() + off + 20);
        loc.payload_off = off + kHeader;
        if (loc.payload_off + loc.comp_len > data.size()) break;
        frames.push_back(loc);
        off = loc.payload_off + loc.comp_len;
    }
    return frames;
}

bool flip_byte_at(const fs::path& tape, std::size_t offset) {
    std::vector<uint8_t> data = read_bytes(tape);
    if (offset >= data.size()) return false;
    data[offset] ^= 0x01;
    return write_bytes(tape, data);
}

bool truncate_to(const fs::path& tape, std::size_t size) {
    std::vector<uint8_t> data = read_bytes(tape);
    if (size > data.size()) return false;
    data.resize(size);
    return write_bytes(tape, data);
}

/* ------------------------- mixed 50-event stream ------------------------- */

struct EventSpec {
    TapeEventKind kind = TapeEventKind::ClockRead;
    uint64_t clock_ns = 0;
    std::string probe;
    std::vector<std::string> argv;
    int exit_code = 0;
    std::string stdout_text;
    std::string stderr_text;
    std::string request;
    std::string response;
    std::string inbox;

    /* Exactly the wire payload the corresponding seam writes. */
    std::vector<uint8_t> payload() const {
        std::vector<uint8_t> out;
        switch (kind) {
            case TapeEventKind::ClockRead:
                out.resize(8);
                put_u64(out.data(), clock_ns);
                break;
            case TapeEventKind::HttpProviderResp:
                append_str(out, request);
                append_str(out, response);
                break;
            case TapeEventKind::SubprocessExit:
                put_u32(out, static_cast<uint32_t>(argv.size()));
                for (const std::string& a : argv) append_str(out, a);
                put_u32(out, static_cast<uint32_t>(exit_code));
                append_str(out, stdout_text);
                append_str(out, stderr_text);
                break;
            case TapeEventKind::HardwareProbe:
                append_str(out, probe);
                break;
            case TapeEventKind::OperatorInboxArrival:
                append_str(out, inbox);
                break;
        }
        return out;
    }
};

/* A ~300 KiB, zstd-friendly provider response: large enough that the
 * compressed frame must be far smaller than the raw payload. */
std::string large_http_response(unsigned seed) {
    constexpr std::size_t kTarget = 300u * 1024u;
    std::string s;
    s.reserve(kTarget + 128);
    s += "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
    for (unsigned i = 0; s.size() < kTarget; ++i) {
        s += "{\"tick\":";
        s += std::to_string(seed + i);
        s += ",\"route\":\"/v1/chat/completions\",\"status\":\"ok\","
             "\"detail\":\"deterministic replay payload line\"}\n";
    }
    return s;
}

std::vector<EventSpec> mixed_events() {
    static constexpr TapeEventKind kPattern[5] = {
        TapeEventKind::ClockRead, TapeEventKind::HttpProviderResp,
        TapeEventKind::SubprocessExit, TapeEventKind::HardwareProbe,
        TapeEventKind::OperatorInboxArrival};
    std::vector<EventSpec> out;
    out.reserve(50);
    for (int i = 0; i < 50; ++i) {
        EventSpec s;
        s.kind = kPattern[static_cast<std::size_t>(i) % 5];
        switch (s.kind) {
            case TapeEventKind::ClockRead:
                s.clock_ns = 0x0102030405060708ULL + static_cast<uint64_t>(i) * 4096ULL;
                break;
            case TapeEventKind::HttpProviderResp:
                s.request = "POST /v1/tick/" + std::to_string(i);
                /* i == 46 is the last HTTP event: the large payload. */
                s.response = (i == 46) ? large_http_response(static_cast<unsigned>(i))
                                      : ("HTTP/1.1 200 OK\r\n\r\ntick=" + std::to_string(i));
                break;
            case TapeEventKind::SubprocessExit:
                s.argv = {"cyber-tool", "--tick", std::to_string(i)};
                s.exit_code = i % 7;
                s.stdout_text = "stdout-" + std::to_string(i);
                s.stderr_text = (i % 3 == 0) ? ("warn-" + std::to_string(i)) : std::string();
                break;
            case TapeEventKind::HardwareProbe:
                s.probe = "cpu=avx2;cores=16;tick=" + std::to_string(i);
                break;
            case TapeEventKind::OperatorInboxArrival:
                s.inbox = "question:approve? tick=" + std::to_string(i);
                break;
        }
        out.push_back(std::move(s));
    }
    return out;
}

struct RecordResult {
    std::string final_ledger;
    TapeStats stats;
};

/* Records mixed_events() into `tape_path`. When `chain_path` is non-empty the
 * per-event rolling MetaLedger SHA chain is written there (one hex per line). */
RecordResult record_mixed(const fs::path& tape_path, const fs::path& chain_path) {
    RecordResult result;
    ReplayTape tape;
    std::string err;
    CHECK(tape.open_record(tape_path, &err));
    CHECK(err.empty());
    std::vector<std::string> chain;
    for (const EventSpec& ev : mixed_events()) {
        CHECK(tape.write_event(ev.kind, std::span<const uint8_t>(ev.payload()), &err));
        CHECK(err.empty());
        chain.push_back(tape.ledger_sha256());
    }
    result.final_ledger = tape.ledger_sha256();
    result.stats = tape.stats();
    CHECK(tape.close(&err));
    CHECK(err.empty());
    if (!chain_path.empty()) write_lines(chain_path, chain);
    return result;
}

/* --------------------------- fresh-process replay ------------------------ */

/* Drops the network namespace of the current (single-threaded) process by
 * creating a user namespace, mapping the caller to root inside it, then
 * unsharing the network namespace. Returns "ok" or a typed NODATA string. */
bool write_proc(const char* path, const std::string& text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(out);
}

std::string drop_network() {
    const uid_t uid = ::getuid();
    const gid_t gid = ::getgid();
    if (::unshare(CLONE_NEWUSER) != 0) {
        return "NODATA:unshare-user:" + std::to_string(errno);
    }
    if (!write_proc("/proc/self/setgroups", "deny\n")) return "NODATA:setgroups";
    if (!write_proc("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1\n")) {
        return "NODATA:uid-map";
    }
    if (!write_proc("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1\n")) {
        return "NODATA:gid-map";
    }
    if (::unshare(CLONE_NEWNET) != 0) {
        return "NODATA:unshare-net:" + std::to_string(errno);
    }
    /* /proc/self/net is per-netns: only loopback may remain. */
    std::ifstream dev("/proc/self/net/dev");
    std::string line;
    int interfaces = 0;
    while (std::getline(dev, line)) {
        if (line.find(':') != std::string::npos) ++interfaces;
    }
    if (interfaces != 1) {
        return "NODATA:net-namespace-not-isolated:" + std::to_string(interfaces);
    }
    return "ok";
}

/* Child entry point: replay the mixed tape in this fresh process. The live
 * source lambdas are sentinels that must never run in replay mode. */
int replay_child_main(int argc, char** argv) {
    if (argc != 5) {
        std::fprintf(stderr, "replay-child: bad argc %d\n", argc);
        return 2;
    }
    const fs::path tape_path = argv[2];
    const fs::path chain_path = argv[3];
    const fs::path result_path = argv[4];

    std::ofstream result(result_path, std::ios::trunc);
    auto emit = [&result](std::string_view key, std::string_view value) {
        result << key << '=' << value << '\n';
        result.flush();
    };

    ::setenv("CUDA_VISIBLE_DEVICES", "", 1);
    ::setenv("HIP_VISIBLE_DEVICES", "", 1);
    const char* gpu = ::getenv("CUDA_VISIBLE_DEVICES");
    emit("gpu", (gpu != nullptr && *gpu == '\0') ? "disabled" : "NOT-DISABLED");
    emit("net", drop_network());

    const std::vector<std::string> expected_chain = read_lines(chain_path);
    const std::vector<EventSpec> specs = mixed_events();

    ReplayTape tape;
    std::string err;
    if (!tape.open_replay(tape_path, UINT64_MAX, &err)) {
        emit("ok", "0");
        emit("open_error", err);
        return 1;
    }

    bool live_called = false;
    auto sentinel = [&live_called] { live_called = true; };
    int local_failures = 0;
    std::size_t delivered = 0;

    for (std::size_t i = 0; i < specs.size(); ++i) {
        const EventSpec& s = specs[i];
        bool ok = false;
        switch (s.kind) {
            case TapeEventKind::ClockRead: {
                TapeClock clock(tape);
                const auto value = clock.now_ns();
                ok = value.has_value() && *value == s.clock_ns;
                break;
            }
            case TapeEventKind::HardwareProbe: {
                TapeProbe probe(tape, [&sentinel] {
                    sentinel();
                    return std::string("LIVE");
                });
                const auto value = probe.read();
                ok = value.has_value() && *value == s.probe;
                break;
            }
            case TapeEventKind::SubprocessExit: {
                TapeRunner runner(tape, [&sentinel](const std::vector<std::string>&) {
                    sentinel();
                    return SubprocessOutcome{};
                });
                const auto outcome = runner.run(s.argv);
                ok = outcome.has_value() && outcome->exit_code == s.exit_code &&
                     outcome->stdout_text == s.stdout_text &&
                     outcome->stderr_text == s.stderr_text;
                break;
            }
            case TapeEventKind::HttpProviderResp: {
                TapeTransport transport(tape, [&sentinel](std::string_view) {
                    sentinel();
                    return std::string("LIVE");
                });
                const auto value = transport.exchange(s.request);
                ok = value.has_value() && *value == s.response;
                break;
            }
            case TapeEventKind::OperatorInboxArrival: {
                const auto bytes = tape.next_event(s.kind);
                ok = bytes.has_value() && *bytes == s.payload();
                break;
            }
        }
        if (!ok) {
            emit("stream_mismatch_at", std::to_string(i));
            ++local_failures;
            break;
        }
        if (i >= expected_chain.size() || tape.ledger_sha256() != expected_chain[i]) {
            emit("ledger_mismatch_at", std::to_string(i));
            ++local_failures;
            break;
        }
        ++delivered;
    }

    const auto end = tape.next_event(TapeEventKind::ClockRead);
    if (end.has_value() || end.error() != std::string("NODATA:tape-exhausted")) {
        emit("end_error", end.has_value() ? "unexpected-event" : end.error());
        ++local_failures;
    }

    emit("events", std::to_string(delivered));
    emit("live_called", live_called ? "1" : "0");
    emit("final_ledger", tape.ledger_sha256());
    emit("ok", local_failures == 0 ? "1" : "0");
    return local_failures == 0 ? 0 : 1;
}

int spawn_replay_child(const fs::path& tape, const fs::path& chain, const fs::path& result) {
    std::array<char, 4096> exe{};
    const ssize_t n = ::readlink("/proc/self/exe", exe.data(), exe.size() - 1);
    if (n <= 0) return -1;
    exe[static_cast<std::size_t>(n)] = '\0';
    const pid_t pid = ::fork();
    if (pid == 0) {
        ::execl(exe.data(), exe.data(), "--replay-child", tape.c_str(), chain.c_str(),
                result.c_str(), static_cast<char*>(nullptr));
        ::_exit(127);
    }
    if (pid < 0) return -1;
    int status = 0;
    if (::waitpid(pid, &status, 0) != pid) return -1;
    if (!WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

/* ------------------------------- tests ----------------------------------- */

struct RecordedEvent {
    TapeEventKind kind;
    std::vector<uint8_t> payload;
};

std::vector<RecordedEvent> fixed_events() {
    return {
        {TapeEventKind::ClockRead, u64_payload(0x0102030405060708ULL)},
        {TapeEventKind::HardwareProbe, bytes_of("cpu=avx2;cores=16")},
        {TapeEventKind::SubprocessExit, bytes_of("exit=3;stdout=ok;stderr=warn")},
        {TapeEventKind::OperatorInboxArrival, bytes_of("question:approve?")},
    };
}

void test_bit_exact_replay(const fs::path& dir) {
    const fs::path tape_path = dir / "fixed.zst";
    const std::vector<RecordedEvent> events = fixed_events();
    std::string recorded_ledger;

    {
        ReplayTape tape;
        std::string err;
        CHECK(tape.open_record(tape_path, &err));
        CHECK(err.empty());
        CHECK(tape.recording());
        /* Before any event the chain is the genesis SHA. */
        CHECK_EQ(tape.ledger_sha256(), cyber::core::sha256_hex("CYBRTAPE-LEDGER-V1"));

        for (const RecordedEvent& ev : events) {
            CHECK(tape.write_event(ev.kind, std::span<const uint8_t>(ev.payload), &err));
            CHECK(err.empty());
        }
        CHECK_EQ(tape.stats().records, static_cast<uint64_t>(events.size()));
        recorded_ledger = tape.ledger_sha256();
        CHECK(tape.close(&err));
        CHECK(err.empty());
    }

    /* Offline replay: no recording handle, identical stream and ledger. */
    {
        ReplayTape tape;
        std::string err;
        CHECK(tape.open_replay(tape_path, UINT64_MAX, &err));
        CHECK(err.empty());
        CHECK(tape.replaying());
        for (const RecordedEvent& ev : events) {
            const auto got = tape.next_event(ev.kind);
            CHECK(got.has_value());
            if (got) CHECK(*got == ev.payload);
        }
        CHECK_EQ(tape.ledger_sha256(), recorded_ledger);
        CHECK_EQ(tape.stats().records, static_cast<uint64_t>(events.size()));
        const auto exhausted = tape.next_event(TapeEventKind::ClockRead);
        CHECK(!exhausted.has_value());
        if (!exhausted) CHECK_EQ(exhausted.error(), std::string("NODATA:tape-exhausted"));
    }

    /* Negative control: the wrong expected kind is a divergence at seq 0. */
    {
        ReplayTape tape;
        std::string err;
        CHECK(tape.open_replay(tape_path, UINT64_MAX, &err));
        const auto wrong = tape.next_event(TapeEventKind::HttpProviderResp);
        CHECK(!wrong.has_value());
        if (!wrong) CHECK_EQ(wrong.error(), std::string("RED:tape-divergence:0"));
    }

    /* Writing to a replay tape is a mode error, not a silent no-op. */
    {
        ReplayTape tape;
        std::string err;
        CHECK(tape.open_replay(tape_path, UINT64_MAX, &err));
        const std::vector<uint8_t> payload = bytes_of("x");
        CHECK(!tape.write_event(TapeEventKind::ClockRead, payload, &err));
        CHECK_EQ(err, std::string("RED:tape-mode:write-requires-record-mode"));
    }
}

/* Replays `delivered` good mixed events, then requires the next read to fail
 * with exactly `expected_error`. */
void expect_replay_error_after(const fs::path& tape_path, std::size_t delivered,
                               const std::string& expected_error) {
    ReplayTape tape;
    std::string err;
    CHECK(tape.open_replay(tape_path, UINT64_MAX, &err));
    CHECK(err.empty());
    const std::vector<EventSpec> specs = mixed_events();
    for (std::size_t i = 0; i < delivered; ++i) {
        const auto got = tape.next_event(specs[i].kind);
        CHECK(got.has_value());
        if (got) CHECK(*got == specs[i].payload());
        if (!got) return;
    }
    const auto bad = tape.next_event(specs[delivered].kind);
    CHECK(!bad.has_value());
    if (!bad) CHECK_EQ(bad.error(), expected_error);
}

void test_mixed_50_fresh_process(const fs::path& dir) {
    const fs::path tape_path = dir / "mixed50.zst";
    const fs::path chain_path = dir / "mixed50.chain";
    const fs::path result_path = dir / "mixed50.result";
    const RecordResult recorded = record_mixed(tape_path, chain_path);
    CHECK_EQ(read_lines(chain_path).size(), std::size_t{50});

    const int rc = spawn_replay_child(tape_path, chain_path, result_path);
    CHECK_EQ(rc, 0);
    const auto kv = read_kv(result_path);
    CHECK_EQ(kv.at("ok"), std::string("1"));
    CHECK_EQ(kv.at("events"), std::string("50"));
    CHECK_EQ(kv.at("live_called"), std::string("0"));
    CHECK_EQ(kv.at("final_ledger"), recorded.final_ledger);
    CHECK_EQ(kv.at("gpu"), std::string("disabled"));
    /* Network isolation is typed absence when the kernel refuses a userns;
     * the sentinel (live_called=0) still proves no live transport was used. */
    const auto net = kv.find("net");
    CHECK(net != kv.end());
    if (net == kv.end() || net->second != "ok") {
        std::printf("test_replay_tape: NODATA:network-namespace-unavailable (%s)\n",
                    net == kv.end() ? "missing" : net->second.c_str());
    }
}

void test_corruption_positions(const fs::path& dir) {
    const fs::path good = dir / "corrupt_src.zst";
    record_mixed(good, {});

    const std::vector<FrameLoc> frames = parse_frames(good);
    CHECK_EQ(frames.size(), std::size_t{50});
    if (frames.size() != 50) return;

    /* (a) header byte of frame 10 (seq field): header checksum must catch it. */
    {
        const fs::path bad = dir / "corrupt_header.zst";
        CHECK(write_bytes(bad, read_bytes(good)));
        CHECK(flip_byte_at(bad, frames[10].header_off + 8));
        expect_replay_error_after(bad, 10, "RED:tape-divergence:10");
    }

    /* (b) middle byte of frame 25's compressed payload. */
    {
        const fs::path bad = dir / "corrupt_payload.zst";
        CHECK(write_bytes(bad, read_bytes(good)));
        CHECK(flip_byte_at(bad, frames[25].payload_off + frames[25].comp_len / 2));
        expect_replay_error_after(bad, 25, "RED:tape-divergence:25");
    }

    /* (c) middle byte of the last record's compressed payload. */
    {
        const fs::path bad = dir / "corrupt_last.zst";
        CHECK(write_bytes(bad, read_bytes(good)));
        CHECK(flip_byte_at(bad, frames[49].payload_off + frames[49].comp_len / 2));
        expect_replay_error_after(bad, 49, "RED:tape-divergence:49");
    }
}

void test_kind_mismatch(const fs::path& dir) {
    const fs::path tape_path = dir / "kind_mismatch.zst";
    EventSpec http;
    http.kind = TapeEventKind::HttpProviderResp;
    http.request = "GET /v1/status";
    http.response = "HTTP/1.1 200 OK";

    {
        ReplayTape tape;
        std::string err;
        CHECK(tape.open_record(tape_path, &err));
        CHECK(tape.write_event(http.kind, std::span<const uint8_t>(http.payload()), &err));
        CHECK(tape.close(&err));
    }

    ReplayTape tape;
    std::string err;
    CHECK(tape.open_replay(tape_path, UINT64_MAX, &err));
    /* The consumer expects a clock reading; the tape holds an HTTP response. */
    const auto wrong = tape.next_event(TapeEventKind::ClockRead);
    CHECK(!wrong.has_value());
    if (!wrong) CHECK_EQ(wrong.error(), std::string("RED:tape-divergence:0"));
}

void test_truncated_tape(const fs::path& dir) {
    const fs::path good = dir / "trunc_src.zst";
    record_mixed(good, {});
    const std::vector<FrameLoc> frames = parse_frames(good);
    CHECK_EQ(frames.size(), std::size_t{50});
    if (frames.size() != 50) return;

    /* Cut in the middle of frame 20's compressed payload. */
    {
        const fs::path cut = dir / "trunc_payload.zst";
        CHECK(write_bytes(cut, read_bytes(good)));
        CHECK(truncate_to(cut, frames[20].payload_off + frames[20].comp_len / 2));
        /* Typed failure, not a crash and not a silent short stream. */
        expect_replay_error_after(cut, 20, "RED:tape-truncated:20");
    }

    /* Cut in the middle of frame 21's 152-byte header. */
    {
        const fs::path cut = dir / "trunc_header.zst";
        CHECK(write_bytes(cut, read_bytes(good)));
        CHECK(truncate_to(cut, frames[21].header_off + 60));
        expect_replay_error_after(cut, 21, "RED:tape-truncated:21");
    }

    /* A file shorter than the 12-byte prefix is a typed open refusal. */
    {
        const fs::path cut = dir / "trunc_prefix.zst";
        CHECK(write_bytes(cut, read_bytes(good)));
        CHECK(truncate_to(cut, 8));
        ReplayTape tape;
        std::string err;
        CHECK(!tape.open_replay(cut, UINT64_MAX, &err));
        CHECK(starts_with(err, "NODATA:tape-open:not-a-cyber-tape:"));
    }
}

void test_compression_and_determinism(const fs::path& dir) {
    const fs::path a = dir / "det_a.zst";
    const fs::path b = dir / "det_b.zst";
    const RecordResult first = record_mixed(a, {});
    record_mixed(b, {});

    /* zstd is real: the compressed tape is smaller than the raw payloads. */
    CHECK(first.stats.records == 50);
    CHECK(first.stats.compressed_bytes < first.stats.payload_bytes);
    CHECK(first.stats.payload_bytes > (256u * 1024u));

    /* The large HTTP frame compresses substantially. */
    const std::vector<FrameLoc> frames = parse_frames(a);
    CHECK_EQ(frames.size(), std::size_t{50});
    if (frames.size() == 50) {
        std::size_t largest = 0;
        for (std::size_t i = 1; i < frames.size(); ++i) {
            if (frames[i].raw_len > frames[largest].raw_len) largest = i;
        }
        CHECK(frames[largest].raw_len > (256u * 1024u));
        CHECK(frames[largest].comp_len < frames[largest].raw_len);
        CHECK(frames[largest].comp_len * 4 < frames[largest].raw_len);
    }

    /* Identical events record byte-identical tapes (deterministic settings). */
    const std::vector<uint8_t> ta = read_bytes(a);
    const std::vector<uint8_t> tb = read_bytes(b);
    CHECK(!ta.empty());
    CHECK(ta == tb);
}

void test_stop_at_seq(const fs::path& dir) {
    const fs::path tape_path = dir / "fixed.zst";
    const std::vector<RecordedEvent> events = fixed_events();

    /* stop_at_seq = 1 delivers seq 0 and seq 1 (records with seq <= stop). */
    {
        ReplayTape tape;
        std::string err;
        CHECK(tape.open_replay(tape_path, 1, &err));
        CHECK_EQ(tape.stop_at_seq(), uint64_t{1});
        uint64_t delivered = 0;
        for (std::size_t i = 0; i < 2; ++i) {
            const auto got = tape.next_event(events[i].kind);
            CHECK(got.has_value());
            if (got) {
                CHECK(*got == events[i].payload);
                ++delivered;
            }
        }
        CHECK_EQ(delivered, uint64_t{2});
        const auto end = tape.next_event(events[2].kind);
        CHECK(!end.has_value());
        if (!end) CHECK_EQ(end.error(), std::string("END:stop-at-seq:1"));
    }

    /* stop_at_seq = 0 delivers exactly seq 0. */
    {
        ReplayTape tape;
        std::string err;
        CHECK(tape.open_replay(tape_path, 0, &err));
        const auto got = tape.next_event(events[0].kind);
        CHECK(got.has_value());
        if (got) CHECK(*got == events[0].payload);
        const auto end = tape.next_event(events[1].kind);
        CHECK(!end.has_value());
        if (!end) CHECK_EQ(end.error(), std::string("END:stop-at-seq:0"));
    }
}

void test_seams_never_call_live_source_in_replay(const fs::path& dir) {
    const fs::path tape_path = dir / "seams.zst";
    uint64_t recorded_ns = 0;
    SubprocessOutcome recorded_outcome;

    {
        ReplayTape tape;
        std::string err;
        CHECK(tape.open_record(tape_path, &err));

        TapeProbe probe(tape, [] { return std::string("cpu=avx2"); });
        const auto probe_value = probe.read();
        CHECK(probe_value.has_value());
        if (probe_value) CHECK_EQ(*probe_value, std::string("cpu=avx2"));

        TapeRunner runner(tape, [](const std::vector<std::string>& argv) {
            SubprocessOutcome outcome;
            outcome.exit_code = static_cast<int>(argv.size());
            outcome.stdout_text = "out:" + argv[0];
            outcome.stderr_text = "err";
            return outcome;
        });
        const auto run_result = runner.run({"tool", "arg"});
        CHECK(run_result.has_value());
        if (run_result) recorded_outcome = *run_result;

        TapeTransport transport(tape, [](std::string_view request) {
            return std::string("resp:") + std::string(request);
        });
        const auto response = transport.exchange("GET /status");
        CHECK(response.has_value());
        if (response) CHECK_EQ(*response, std::string("resp:GET /status"));

        TapeClock clock(tape);
        const auto now = clock.now_ns();
        CHECK(now.has_value());
        if (now) recorded_ns = *now;

        CHECK(tape.close(&err));
    }

    ReplayTape tape;
    std::string err;
    CHECK(tape.open_replay(tape_path, UINT64_MAX, &err));
    bool live_called = false;

    TapeProbe probe(tape, [&live_called] {
        live_called = true;
        return std::string("WRONG");
    });
    const auto probe_value = probe.read();
    CHECK(probe_value.has_value());
    if (probe_value) CHECK_EQ(*probe_value, std::string("cpu=avx2"));

    TapeRunner runner(tape, [&live_called](const std::vector<std::string>&) {
        live_called = true;
        return SubprocessOutcome{};
    });
    const auto run_result = runner.run({"tool", "arg"});
    CHECK(run_result.has_value());
    if (run_result) {
        CHECK_EQ(run_result->exit_code, recorded_outcome.exit_code);
        CHECK_EQ(run_result->stdout_text, recorded_outcome.stdout_text);
        CHECK_EQ(run_result->stderr_text, recorded_outcome.stderr_text);
    }

    TapeTransport transport(tape, [&live_called](std::string_view) {
        live_called = true;
        return std::string("WRONG");
    });
    const auto response = transport.exchange("GET /status");
    CHECK(response.has_value());
    if (response) CHECK_EQ(*response, std::string("resp:GET /status"));

    TapeClock clock(tape);
    const auto now = clock.now_ns();
    CHECK(now.has_value());
    if (now) CHECK_EQ(*now, recorded_ns);

    /* Negative control: in replay mode no live lambda may run. */
    CHECK(!live_called);
}

void test_open_refusals(const fs::path& dir) {
    const fs::path plain = dir / "not_a_tape.zst";
    {
        std::ofstream out(plain, std::ios::binary | std::ios::trunc);
        out << "this is not a cyber tape";
    }
    ReplayTape tape;
    std::string err;
    CHECK(!tape.open_replay(plain, UINT64_MAX, &err));
    CHECK(starts_with(err, "NODATA:tape-open:not-a-cyber-tape:"));

    const fs::path missing = dir / "does_not_exist.zst";
    CHECK(!tape.open_replay(missing, UINT64_MAX, &err));
    CHECK(starts_with(err, "NODATA:tape-open:cannot-open:"));
}

/* ------------------- CW_30_37 fixture-driven cut-wire -------------------- */

/*
 * tests/fixtures/tape_50tick_1byte_corrupt.zst is a real 50-event tape of
 * ClockRead records, payload_i = u64_le(0x0102030405060708 + i), with exactly
 * one byte flipped (XOR 0x01) in the middle of frame 25's compressed payload.
 * The convention is fixed here and in the generator that produced the file, so
 * the corruption can be undone and re-applied without guessing.
 */
constexpr uint64_t kFixtureClockBase = 0x0102030405060708ULL;
constexpr std::size_t kFixtureEvents = 50;
constexpr std::size_t kFixtureCorruptSeq = 25;

std::vector<uint8_t> fixture_clock_payload(std::size_t i) {
    return u64_payload(kFixtureClockBase + static_cast<uint64_t>(i));
}

fs::path replay_fixture_path() {
    /* $CYBER_REPLAY_FIXTURE lets the non-vacuity run point the same case at a
     * repaired tape: it must then FAIL, proving the fixture drives the check. */
    if (const char* env = std::getenv("CYBER_REPLAY_FIXTURE"); env != nullptr && env[0] != '\0') {
        return fs::path(env);
    }
    return fs::path(test_support::harness_root()) /
           "tests/fixtures/tape_50tick_1byte_corrupt.zst";
}

std::size_t fixture_corrupt_offset(const std::vector<FrameLoc>& frames) {
    return frames[kFixtureCorruptSeq].payload_off + frames[kFixtureCorruptSeq].comp_len / 2;
}

/* Replays `delivered` good clock events, then requires the next read to fail
 * with exactly `expected_error` - the seq in the error must be the real one. */
void expect_clock_replay_error_after(const fs::path& tape_path, std::size_t delivered,
                                     const std::string& expected_error) {
    ReplayTape tape;
    std::string err;
    CHECK(tape.open_replay(tape_path, UINT64_MAX, &err));
    CHECK(err.empty());
    for (std::size_t i = 0; i < delivered; ++i) {
        const auto got = tape.next_event(TapeEventKind::ClockRead);
        CHECK(got.has_value());
        if (got) CHECK(*got == fixture_clock_payload(i));
        if (!got) return;
    }
    const auto bad = tape.next_event(TapeEventKind::ClockRead);
    CHECK(!bad.has_value());
    if (!bad) CHECK_EQ(bad.error(), expected_error);
}

/* Replays all 50 events bit-exactly and returns the final MetaLedger SHA. */
std::string replay_fixture_expect_ok(const fs::path& tape_path) {
    ReplayTape tape;
    std::string err;
    CHECK(tape.open_replay(tape_path, UINT64_MAX, &err));
    CHECK(err.empty());
    for (std::size_t i = 0; i < kFixtureEvents; ++i) {
        const auto got = tape.next_event(TapeEventKind::ClockRead);
        CHECK(got.has_value());
        if (got) CHECK(*got == fixture_clock_payload(i));
        if (!got) return std::string();
    }
    const auto end = tape.next_event(TapeEventKind::ClockRead);
    CHECK(!end.has_value());
    if (!end) CHECK_EQ(end.error(), std::string("NODATA:tape-exhausted"));
    return tape.ledger_sha256();
}

/* Chain head sealed in the last frame header (offset 88 of a frame header). */
std::string last_frame_chain_head(const fs::path& tape_path) {
    const std::vector<uint8_t> data = read_bytes(tape_path);
    const std::vector<FrameLoc> frames = parse_frames(tape_path);
    if (frames.empty()) return std::string();
    const std::size_t off = frames.back().header_off + 88;
    if (off + 32 > data.size()) return std::string();
    return to_hex(data.data() + off, 32);
}

void test_bit_exact_replay_and_1byte_divergence(const fs::path& dir) {
    /* A. A freshly recorded 50-event mixed tape replays bit-exactly: every
     * payload and the rolling ledger chain match the recording step by step. */
    const fs::path tape_path = dir / "case50.zst";
    const fs::path chain_path = dir / "case50.chain";
    const RecordResult recorded = record_mixed(tape_path, chain_path);
    const std::vector<std::string> chain = read_lines(chain_path);
    CHECK_EQ(chain.size(), kFixtureEvents);
    {
        ReplayTape tape;
        std::string err;
        CHECK(tape.open_replay(tape_path, UINT64_MAX, &err));
        const std::vector<EventSpec> specs = mixed_events();
        for (std::size_t i = 0; i < specs.size(); ++i) {
            const auto got = tape.next_event(specs[i].kind);
            CHECK(got.has_value());
            if (got) CHECK(*got == specs[i].payload());
            if (i < chain.size()) CHECK_EQ(tape.ledger_sha256(), chain[i]);
        }
        const auto end = tape.next_event(TapeEventKind::ClockRead);
        CHECK(!end.has_value());
        if (!end) CHECK_EQ(end.error(), std::string("NODATA:tape-exhausted"));
        CHECK_EQ(tape.ledger_sha256(), recorded.final_ledger);
    }

    /* B. The checked-in fixture carries 50 events and diverges at exactly 25. */
    const fs::path fixture = replay_fixture_path();
    CHECK(fs::exists(fixture));
    if (!fs::exists(fixture)) return;
    const std::vector<FrameLoc> frames = parse_frames(fixture);
    CHECK_EQ(frames.size(), kFixtureEvents);
    if (frames.size() != kFixtureEvents) return;
    expect_clock_replay_error_after(fixture, kFixtureCorruptSeq, "RED:tape-divergence:25");

    /* C. Non-vacuity: undoing the single corrupt byte yields a tape that
     * replays all 50 events bit-exactly and whose final ledger equals the
     * chain head sealed in the file itself (no re-recording involved). */
    const fs::path repaired = dir / "tape_50tick_repaired.zst";
    CHECK(write_bytes(repaired, read_bytes(fixture)));
    CHECK(flip_byte_at(repaired, fixture_corrupt_offset(frames)));
    const std::string sealed_head = last_frame_chain_head(repaired);
    CHECK(!sealed_head.empty());
    const std::string ledger_first = replay_fixture_expect_ok(repaired);
    const std::string ledger_second = replay_fixture_expect_ok(repaired);
    CHECK_EQ(ledger_first, sealed_head);
    CHECK_EQ(ledger_first, ledger_second);

    /* D. Non-vacuity: corrupting a different frame is reported at that frame's
     * seq, so the expected seq is derived from the data, not echoed. */
    const fs::path other = dir / "tape_50tick_flip10.zst";
    CHECK(write_bytes(other, read_bytes(repaired)));
    CHECK(flip_byte_at(other, frames[10].payload_off + frames[10].comp_len / 2));
    expect_clock_replay_error_after(other, 10, "RED:tape-divergence:10");
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 2 && std::string_view(argv[1]) == "--replay-child") {
        return replay_child_main(argc, argv);
    }

    std::string case_name;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--case") case_name = argv[i + 1];
    }

    TempRoot root;

    if (!ReplayTape::zstd_available()) {
        /*
         * Typed absence: without libzstd the tape refuses to open rather than
         * writing a plain file under a .zst name. This is not a pass of the
         * replay capability; it is the honest NODATA branch.
         */
        std::printf("test_replay_tape: NODATA:zstd-unavailable (%s)\n",
                    ReplayTape::zstd_version().c_str());
        ReplayTape tape;
        std::string err;
        CHECK(!tape.open_record(root.path / "absent.zst", &err));
        CHECK_EQ(err, std::string("NODATA:zstd-unavailable"));
        if (!case_name.empty()) return 2; // a requested case is never a vacuous pass
        return failures == 0 ? 0 : 1;
    }

    if (!case_name.empty()) {
        if (case_name == "bit_exact_replay_and_1byte_divergence") {
            test_bit_exact_replay_and_1byte_divergence(root.path);
            if (failures != 0) {
                std::fprintf(stderr, "RED:replay:tape-divergence-missed\n");
                return 1;
            }
            std::printf("PASS:bit_exact_replay_and_1byte_divergence\n");
            return 0;
        }
        std::fprintf(stderr, "test_replay_tape: unknown --case %s\n", case_name.c_str());
        return 2;
    }

    test_bit_exact_replay(root.path);
    test_mixed_50_fresh_process(root.path);
    test_corruption_positions(root.path);
    test_kind_mismatch(root.path);
    test_truncated_tape(root.path);
    test_compression_and_determinism(root.path);
    test_stop_at_seq(root.path);
    test_seams_never_call_live_source_in_replay(root.path);
    test_open_refusals(root.path);

    if (failures == 0) {
        std::printf("test_replay_tape: PASS (zstd %s)\n", ReplayTape::zstd_version().c_str());
        return 0;
    }
    std::printf("test_replay_tape: %d FAILURE(S)\n", failures);
    return 1;
}
