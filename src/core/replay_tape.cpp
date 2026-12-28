/*
 * U11 - deterministic record/replay execution tape (Plan 30 §6.11).
 *
 * See include/cyber/replay_tape.hpp for the container format and the error
 * vocabulary.  Two invariants drive the implementation:
 *
 *  1. Replay never invents data.  Every frame is authenticated by a header
 *     checksum, a payload SHA-256 and a hash chain; any mismatch is a typed
 *     RED:tape-divergence:<seq>, never a best-effort partial answer.
 *  2. Compression is real zstd, loaded at runtime (dlopen "libzstd.so.1"), so
 *     the translation unit adds no link dependency.  Without zstd the tape
 *     refuses to open with NODATA:zstd-unavailable instead of writing a plain
 *     file with a .zst name.
 */

#include "cyber/replay_tape.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <limits>
#include <utility>

namespace cyber::replay {
namespace {

constexpr char kMagic[8] = {'C', 'Y', 'B', 'R', 'T', 'A', 'P', 'E'};
constexpr uint16_t kVersion = 1;
constexpr uint32_t kFrameMagic = 0x31505243u; /* "CRP1" */
constexpr size_t kPrefixBytes = 12;           /* magic + version + flags */
constexpr size_t kHeaderBytes = 152;
constexpr size_t kPayloadShaOff = 24;
constexpr size_t kPrevChainOff = 56;
constexpr size_t kChainOff = 88;
constexpr size_t kHeaderShaOff = 120;
constexpr size_t kMaxFrameBytes = 256u << 20; /* 256 MiB hard bound per record */
constexpr int kZstdLevel = 3;

/* ----------------------------- zstd (dlopen) ----------------------------- */

struct ZstdApi {
    void* handle = nullptr;
    size_t (*compress_bound)(size_t) = nullptr;
    size_t (*compress)(void*, size_t, const void*, size_t, int) = nullptr;
    size_t (*decompress)(void*, size_t, const void*, size_t) = nullptr;
    unsigned (*is_error)(size_t) = nullptr;
    const char* (*get_error_name)(size_t) = nullptr;
    const char* (*version_string)() = nullptr;

    bool ok() const noexcept {
        return handle != nullptr && compress_bound != nullptr && compress != nullptr &&
               decompress != nullptr && is_error != nullptr && get_error_name != nullptr;
    }
};

const ZstdApi& zstd_api() {
    static const ZstdApi api = [] {
        ZstdApi a;
        const char* candidates[] = {"libzstd.so.1", "libzstd.so"};
        for (const char* name : candidates) {
            a.handle = ::dlopen(name, RTLD_NOW | RTLD_LOCAL);
            if (a.handle != nullptr) break;
        }
        if (a.handle == nullptr) return a;
        auto load = [&](const char* sym) { return ::dlsym(a.handle, sym); };
        a.compress_bound =
            reinterpret_cast<size_t (*)(size_t)>(load("ZSTD_compressBound"));
        a.compress = reinterpret_cast<size_t (*)(void*, size_t, const void*, size_t, int)>(
            load("ZSTD_compress"));
        a.decompress = reinterpret_cast<size_t (*)(void*, size_t, const void*, size_t)>(
            load("ZSTD_decompress"));
        a.is_error = reinterpret_cast<unsigned (*)(size_t)>(load("ZSTD_isError"));
        a.get_error_name =
            reinterpret_cast<const char* (*)(size_t)>(load("ZSTD_getErrorName"));
        a.version_string =
            reinterpret_cast<const char* (*)()>(load("ZSTD_versionString"));
        return a;
    }();
    return api;
}

/* ------------------------------- encoding -------------------------------- */

void put_u16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}

void put_u32(uint8_t* p, uint32_t v) noexcept {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}

void put_u64(uint8_t* p, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}

uint16_t get_u16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t get_u32(const uint8_t* p) noexcept {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[i]) << (8 * i);
    return v;
}

uint64_t get_u64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

using Digest = std::array<uint8_t, 32>;

Digest digest_of(std::string_view bytes) noexcept {
    return core::sha256_scalar(bytes.data(), bytes.size());
}

Digest genesis_chain() noexcept {
    static constexpr std::string_view kGenesis = "CYBRTAPE-LEDGER-V1";
    return digest_of(kGenesis);
}

/* chain' = SHA-256(chain || seq_le || kind || payload_sha) */
Digest extend_chain(const Digest& chain, uint64_t seq, TapeEventKind kind,
                    const Digest& payload_sha) noexcept {
    uint8_t material[32 + 8 + 1 + 32];
    std::memcpy(material, chain.data(), 32);
    put_u64(material + 32, seq);
    material[40] = static_cast<uint8_t>(kind);
    std::memcpy(material + 41, payload_sha.data(), 32);
    return core::sha256_scalar(material, sizeof material);
}

void append_u32(std::vector<uint8_t>& out, uint32_t v) {
    const size_t at = out.size();
    out.resize(at + 4);
    put_u32(out.data() + at, v);
}

void append_str(std::vector<uint8_t>& out, std::string_view s) {
    append_u32(out, static_cast<uint32_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
}

bool take_u32(const std::vector<uint8_t>& in, size_t& off, uint32_t& v) {
    if (off + 4 > in.size()) return false;
    v = get_u32(in.data() + off);
    off += 4;
    return true;
}

bool take_str(const std::vector<uint8_t>& in, size_t& off, std::string& s) {
    uint32_t len = 0;
    if (!take_u32(in, off, len)) return false;
    if (off + len > in.size()) return false;
    s.assign(reinterpret_cast<const char*>(in.data() + off), len);
    off += len;
    return true;
}

std::string hex(const Digest& d) {
    return core::sha256_hex(core::Sha256Digest{d});
}

} // namespace

const char* to_string(TapeEventKind kind) noexcept {
    switch (kind) {
        case TapeEventKind::ClockRead: return "ClockRead";
        case TapeEventKind::HttpProviderResp: return "HttpProviderResp";
        case TapeEventKind::SubprocessExit: return "SubprocessExit";
        case TapeEventKind::HardwareProbe: return "HardwareProbe";
        case TapeEventKind::OperatorInboxArrival: return "OperatorInboxArrival";
    }
    return "Unknown";
}

ReplayTape::ReplayTape() { reset_state(); }

ReplayTape::~ReplayTape() { close(); }

void ReplayTape::reset_state() {
    chain_ = genesis_chain();
    next_seq_ = 0;
    last_delivered_seq_ = 0;
    have_delivered_ = false;
    stats_ = TapeStats{};
}

bool ReplayTape::zstd_available() noexcept { return zstd_api().ok(); }

std::string ReplayTape::zstd_version() {
    const ZstdApi& api = zstd_api();
    if (!api.ok() || api.version_string == nullptr) return "NODATA:zstd-unavailable";
    return api.version_string();
}

bool ReplayTape::open_record(const std::filesystem::path& tape_zst, std::string* err) {
    if (err) err->clear();
    if (!zstd_available()) {
        if (err) *err = "NODATA:zstd-unavailable";
        return false;
    }
    close();
    out_.open(tape_zst, std::ios::binary | std::ios::trunc);
    if (!out_) {
        if (err) *err = "NODATA:tape-open:cannot-create:" + tape_zst.string();
        return false;
    }
    char prefix[kPrefixBytes] = {};
    std::memcpy(prefix, kMagic, sizeof kMagic);
    put_u16(reinterpret_cast<uint8_t*>(prefix) + 8, kVersion);
    put_u16(reinterpret_cast<uint8_t*>(prefix) + 10, 0);
    out_.write(prefix, static_cast<std::streamsize>(kPrefixBytes));
    if (!out_) {
        if (err) *err = "NODATA:tape-open:write-failed:" + tape_zst.string();
        out_.close();
        return false;
    }
    reset_state();
    mode_ = Mode::Record;
    return true;
}

bool ReplayTape::open_replay(const std::filesystem::path& tape_zst, uint64_t stop_at_seq,
                            std::string* err) {
    if (err) err->clear();
    if (!zstd_available()) {
        if (err) *err = "NODATA:zstd-unavailable";
        return false;
    }
    close();
    in_.open(tape_zst, std::ios::binary);
    if (!in_) {
        if (err) *err = "NODATA:tape-open:cannot-open:" + tape_zst.string();
        return false;
    }
    char prefix[kPrefixBytes] = {};
    in_.read(prefix, static_cast<std::streamsize>(kPrefixBytes));
    if (in_.gcount() != static_cast<std::streamsize>(kPrefixBytes) ||
        std::memcmp(prefix, kMagic, sizeof kMagic) != 0) {
        if (err) *err = "NODATA:tape-open:not-a-cyber-tape:" + tape_zst.string();
        in_.close();
        return false;
    }
    const uint16_t version = get_u16(reinterpret_cast<const uint8_t*>(prefix) + 8);
    if (version != kVersion) {
        if (err) *err = "NODATA:tape-open:unsupported-version:" + std::to_string(version);
        in_.close();
        return false;
    }
    reset_state();
    stop_at_seq_ = stop_at_seq;
    mode_ = Mode::Replay;
    return true;
}

bool ReplayTape::write_frame(TapeEventKind kind, std::span<const uint8_t> bytes,
                            std::string* err) {
    const ZstdApi& api = zstd_api();
    if (bytes.size() > kMaxFrameBytes) {
        if (err) *err = "RED:tape-frame-too-large:" + std::to_string(bytes.size());
        return false;
    }
    const size_t bound = api.compress_bound(bytes.size());
    std::vector<uint8_t> compressed(bound);
    const uint8_t empty_source = 0;
    const void* source = bytes.empty() ? static_cast<const void*>(&empty_source) : bytes.data();
    const size_t comp_len =
        api.compress(compressed.data(), compressed.size(), source, bytes.size(), kZstdLevel);
    if (api.is_error(comp_len)) {
        if (err) *err = std::string("RED:tape-compress:") + api.get_error_name(comp_len);
        return false;
    }
    compressed.resize(comp_len);

    const uint64_t seq = next_seq_;
    const Digest payload_sha = core::sha256_scalar(bytes.data(), bytes.size());
    const Digest prev = chain_;
    const Digest chain = extend_chain(prev, seq, kind, payload_sha);

    uint8_t header[kHeaderBytes] = {};
    put_u32(header, kFrameMagic);
    put_u64(header + 4, seq);
    header[12] = static_cast<uint8_t>(kind);
    header[13] = 0;
    put_u16(header + 14, 0);
    put_u32(header + 16, static_cast<uint32_t>(bytes.size()));
    put_u32(header + 20, static_cast<uint32_t>(compressed.size()));
    std::memcpy(header + kPayloadShaOff, payload_sha.data(), 32);
    std::memcpy(header + kPrevChainOff, prev.data(), 32);
    std::memcpy(header + kChainOff, chain.data(), 32);
    const Digest header_sha = core::sha256_scalar(header, kHeaderShaOff);
    std::memcpy(header + kHeaderShaOff, header_sha.data(), 32);

    out_.write(reinterpret_cast<const char*>(header), static_cast<std::streamsize>(kHeaderBytes));
    out_.write(reinterpret_cast<const char*>(compressed.data()),
               static_cast<std::streamsize>(compressed.size()));
    if (!out_) {
        if (err) *err = "RED:tape-write-failed:" + std::to_string(seq);
        return false;
    }
    chain_ = chain;
    ++next_seq_;
    ++stats_.records;
    stats_.payload_bytes += bytes.size();
    stats_.compressed_bytes += compressed.size();
    return true;
}

bool ReplayTape::write_event(TapeEventKind kind, std::span<const uint8_t> bytes,
                            std::string* err) {
    if (err) err->clear();
    if (mode_ != Mode::Record) {
        if (err) *err = "RED:tape-mode:write-requires-record-mode";
        return false;
    }
    return write_frame(kind, bytes, err);
}

std::expected<ReplayTape::Frame, std::string> ReplayTape::read_frame() {
    if (stop_at_seq_ != std::numeric_limits<uint64_t>::max() && have_delivered_ &&
        last_delivered_seq_ >= stop_at_seq_) {
        return std::unexpected("END:stop-at-seq:" + std::to_string(stop_at_seq_));
    }

    uint8_t header[kHeaderBytes] = {};
    in_.read(reinterpret_cast<char*>(header), static_cast<std::streamsize>(kHeaderBytes));
    const std::streamsize got = in_.gcount();
    if (got == 0) {
        if (stop_at_seq_ != std::numeric_limits<uint64_t>::max() && have_delivered_ &&
            last_delivered_seq_ == stop_at_seq_) {
            return std::unexpected("END:stop-at-seq:" + std::to_string(stop_at_seq_));
        }
        return std::unexpected(std::string("NODATA:tape-exhausted"));
    }
    if (got != static_cast<std::streamsize>(kHeaderBytes)) {
        return std::unexpected("RED:tape-truncated:" + std::to_string(next_seq_));
    }

    const Digest header_sha = core::sha256_scalar(header, kHeaderShaOff);
    if (std::memcmp(header_sha.data(), header + kHeaderShaOff, 32) != 0) {
        return std::unexpected("RED:tape-divergence:" + std::to_string(next_seq_));
    }
    if (get_u32(header) != kFrameMagic) {
        return std::unexpected("RED:tape-truncated:" + std::to_string(next_seq_));
    }

    const uint64_t seq = get_u64(header + 4);
    const uint8_t kind_raw = header[12];
    if (kind_raw < 1 || kind_raw > 5) {
        return std::unexpected("RED:tape-divergence:" + std::to_string(seq));
    }
    const TapeEventKind kind = static_cast<TapeEventKind>(kind_raw);
    const uint32_t raw_len = get_u32(header + 16);
    const uint32_t comp_len = get_u32(header + 20);
    if (seq != next_seq_) {
        return std::unexpected("RED:tape-divergence:" + std::to_string(next_seq_));
    }
    if (raw_len > kMaxFrameBytes || comp_len > kMaxFrameBytes) {
        return std::unexpected("RED:tape-divergence:" + std::to_string(seq));
    }
    if (std::memcmp(header + kPrevChainOff, chain_.data(), 32) != 0) {
        return std::unexpected("RED:tape-divergence:" + std::to_string(seq));
    }

    std::vector<uint8_t> compressed(comp_len);
    in_.read(reinterpret_cast<char*>(compressed.data()),
             static_cast<std::streamsize>(comp_len));
    if (in_.gcount() != static_cast<std::streamsize>(comp_len)) {
        return std::unexpected("RED:tape-truncated:" + std::to_string(seq));
    }

    const ZstdApi& api = zstd_api();
    std::vector<uint8_t> payload(raw_len);
    uint8_t empty_target = 0;
    void* target = payload.empty() ? static_cast<void*>(&empty_target) : payload.data();
    const size_t produced =
        api.decompress(target, payload.size(), compressed.data(), compressed.size());
    if (api.is_error(produced) || produced != raw_len) {
        return std::unexpected("RED:tape-divergence:" + std::to_string(seq));
    }
    const Digest payload_sha = core::sha256_scalar(payload.data(), payload.size());
    if (std::memcmp(payload_sha.data(), header + kPayloadShaOff, 32) != 0) {
        return std::unexpected("RED:tape-divergence:" + std::to_string(seq));
    }
    const Digest chain = extend_chain(chain_, seq, kind, payload_sha);
    if (std::memcmp(chain.data(), header + kChainOff, 32) != 0) {
        return std::unexpected("RED:tape-divergence:" + std::to_string(seq));
    }

    chain_ = chain;
    next_seq_ = seq + 1;
    last_delivered_seq_ = seq;
    have_delivered_ = true;
    ++stats_.records;
    stats_.payload_bytes += payload.size();
    stats_.compressed_bytes += compressed.size();
    return Frame{seq, kind, std::move(payload)};
}

std::expected<std::vector<uint8_t>, std::string> ReplayTape::next_event(
    TapeEventKind expected) {
    if (mode_ != Mode::Replay) {
        return std::unexpected(std::string("RED:tape-mode:read-requires-replay-mode"));
    }
    auto frame = read_frame();
    if (!frame) return std::unexpected(frame.error());
    if (frame->kind != expected) {
        return std::unexpected("RED:tape-divergence:" + std::to_string(frame->seq));
    }
    return std::move(frame->payload);
}

std::string ReplayTape::ledger_sha256() const { return hex(chain_); }

bool ReplayTape::close(std::string* err) {
    if (err) err->clear();
    bool ok = true;
    if (out_.is_open()) {
        out_.flush();
        ok = ok && static_cast<bool>(out_);
        out_.close();
    }
    if (in_.is_open()) in_.close();
    mode_ = Mode::Closed;
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Seams                                                                     */
/* ------------------------------------------------------------------------- */

std::expected<uint64_t, std::string> TapeClock::now_ns() {
    if (tape_.recording()) {
        const uint64_t now = core::now_ns();
        std::vector<uint8_t> payload(8);
        put_u64(payload.data(), now);
        std::string err;
        if (!tape_.write_event(TapeEventKind::ClockRead, payload, &err)) {
            return std::unexpected(err);
        }
        return now;
    }
    auto bytes = tape_.next_event(TapeEventKind::ClockRead);
    if (!bytes) return std::unexpected(bytes.error());
    if (bytes->size() != 8) return std::unexpected(std::string("RED:tape-divergence:clock-payload"));
    return get_u64(bytes->data());
}

std::expected<SubprocessOutcome, std::string> TapeRunner::run(
    const std::vector<std::string>& argv) {
    std::vector<uint8_t> request;
    append_u32(request, static_cast<uint32_t>(argv.size()));
    for (const auto& a : argv) append_str(request, a);

    if (tape_.recording()) {
        if (!run_) return std::unexpected(std::string("NODATA:runner-unavailable"));
        const SubprocessOutcome outcome = run_(argv);
        std::vector<uint8_t> payload = request;
        append_u32(payload, static_cast<uint32_t>(outcome.exit_code));
        append_str(payload, outcome.stdout_text);
        append_str(payload, outcome.stderr_text);
        std::string err;
        if (!tape_.write_event(TapeEventKind::SubprocessExit, payload, &err)) {
            return std::unexpected(err);
        }
        return outcome;
    }

    auto bytes = tape_.next_event(TapeEventKind::SubprocessExit);
    if (!bytes) return std::unexpected(bytes.error());
    size_t off = 0;
    uint32_t argc = 0;
    if (!take_u32(*bytes, off, argc) || argc != argv.size()) {
        return std::unexpected(std::string("RED:tape-divergence:runner-argv"));
    }
    for (const auto& a : argv) {
        std::string recorded;
        if (!take_str(*bytes, off, recorded) || recorded != a) {
            return std::unexpected(std::string("RED:tape-divergence:runner-argv"));
        }
    }
    uint32_t exit_code = 0;
    SubprocessOutcome outcome;
    if (!take_u32(*bytes, off, exit_code) || !take_str(*bytes, off, outcome.stdout_text) ||
        !take_str(*bytes, off, outcome.stderr_text) || off != bytes->size()) {
        return std::unexpected(std::string("RED:tape-divergence:runner-payload"));
    }
    outcome.exit_code = static_cast<int>(exit_code);
    return outcome;
}

std::expected<std::string, std::string> TapeProbe::read() {
    if (tape_.recording()) {
        if (!probe_) return std::unexpected(std::string("NODATA:probe-unavailable"));
        std::string value = probe_();
        std::vector<uint8_t> payload;
        append_str(payload, value);
        std::string err;
        if (!tape_.write_event(TapeEventKind::HardwareProbe, payload, &err)) {
            return std::unexpected(err);
        }
        return value;
    }
    auto bytes = tape_.next_event(TapeEventKind::HardwareProbe);
    if (!bytes) return std::unexpected(bytes.error());
    size_t off = 0;
    std::string value;
    if (!take_str(*bytes, off, value) || off != bytes->size()) {
        return std::unexpected(std::string("RED:tape-divergence:probe-payload"));
    }
    return value;
}

std::expected<std::string, std::string> TapeTransport::exchange(std::string_view request) {
    if (tape_.recording()) {
        if (!send_) return std::unexpected(std::string("NODATA:transport-unavailable"));
        std::string response = send_(request);
        std::vector<uint8_t> payload;
        append_str(payload, request);
        append_str(payload, response);
        std::string err;
        if (!tape_.write_event(TapeEventKind::HttpProviderResp, payload, &err)) {
            return std::unexpected(err);
        }
        return response;
    }
    auto bytes = tape_.next_event(TapeEventKind::HttpProviderResp);
    if (!bytes) return std::unexpected(bytes.error());
    size_t off = 0;
    std::string recorded_request;
    std::string response;
    if (!take_str(*bytes, off, recorded_request) || !take_str(*bytes, off, response) ||
        off != bytes->size()) {
        return std::unexpected(std::string("RED:tape-divergence:transport-payload"));
    }
    if (recorded_request != request) {
        return std::unexpected(std::string("RED:tape-divergence:transport-request"));
    }
    return response;
}

} // namespace cyber::replay
