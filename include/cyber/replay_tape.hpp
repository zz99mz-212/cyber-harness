#pragma once

/*
 * U11 - deterministic record/replay execution tape (Plan 30 §6.11).
 *
 * A ReplayTape is an append-only, zstd-compressed log of every non-deterministic
 * input a cyberd tick consumes: clock readings, provider HTTP responses,
 * subprocess exits, hardware probes and operator-inbox arrivals. Recording a
 * run once is enough to reproduce a rare Conductor decision, race or P5 refusal
 * offline - no network, no GPU, no tokens.
 *
 * Container format (little-endian, one file):
 *
 *   magic    "CYBRTAPE"                       8 bytes
 *   version  u16 = 1, flags u16 = 0            4 bytes
 *   frame*   fixed 152-byte header + comp bytes
 *
 * Frame header:
 *   magic u32 | seq u64 | kind u8 | flags u8 | reserved u16
 *   raw_len u32 | comp_len u32
 *   payload_sha[32] | prev_chain[32] | chain[32] | header_sha[32]
 *
 *   - payload_sha is SHA-256 of the uncompressed payload.
 *   - chain_i = SHA-256(chain_{i-1} || seq_le || kind || payload_sha), with
 *     chain_{-1} = SHA-256("CYBRTAPE-LEDGER-V1").  The chain head is the tape's
 *     canonical MetaLedger SHA: replay reproduces it bit-for-bit.
 *   - header_sha covers every preceding header byte, so a flipped header byte
 *     is reported as a divergence at that seq, never silently re-interpreted.
 *
 * Compression is real zstd, loaded at runtime from libzstd.so.1 (dlopen), so
 * this translation unit adds no link dependency.  When zstd is absent, opening
 * a tape fails with the typed absence NODATA:zstd-unavailable - an uncompressed
 * file is never passed off as a .zst tape.
 *
 * Replay errors are typed strings:
 *   RED:tape-divergence:<seq>   kind/order/payload-sha/chain mismatch
 *   RED:tape-truncated:<seq>    short frame or bad frame magic at <seq>
 *   END:stop-at-seq:<N>        requested --stop-at-seq boundary reached
 *   NODATA:tape-exhausted      clean end of tape
 *   NODATA:tape-open:<why>     open/read failure
 *   RED:tape-mode:<why>        API used in the wrong mode
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::replay {

enum class TapeEventKind : uint8_t {
    ClockRead = 1,
    HttpProviderResp = 2,
    SubprocessExit = 3,
    HardwareProbe = 4,
    OperatorInboxArrival = 5,
};

const char* to_string(TapeEventKind kind) noexcept;

struct TapeRecord {
    uint64_t seq = 0;
    TapeEventKind kind = TapeEventKind::ClockRead;
    uint32_t payload_len = 0;
    std::array<uint8_t, 32> sha256{};
};

struct TapeStats {
    uint64_t records = 0;
    uint64_t payload_bytes = 0;
    uint64_t compressed_bytes = 0;
};

class ReplayTape {
public:
    ReplayTape();
    ~ReplayTape();
    ReplayTape(const ReplayTape&) = delete;
    ReplayTape& operator=(const ReplayTape&) = delete;

    /* Starts a fresh append-only tape at `tape_zst` (truncating any previous
     * file: one tape is one recorded run). */
    bool open_record(const std::filesystem::path& tape_zst, std::string* err = nullptr);

    /* Opens an existing tape for offline replay. Records with seq <=
     * `stop_at_seq` are delivered; the next call then yields
     * END:stop-at-seq:<N>. UINT64_MAX replays the whole tape. */
    bool open_replay(const std::filesystem::path& tape_zst,
                     uint64_t stop_at_seq = UINT64_MAX,
                     std::string* err = nullptr);

    bool write_event(TapeEventKind kind, std::span<const uint8_t> bytes,
                     std::string* err = nullptr);

    /* Replay one event. The caller states the kind it expects; a mismatch is a
     * divergence, not a guess. */
    std::expected<std::vector<uint8_t>, std::string> next_event(TapeEventKind expected);

    bool recording() const noexcept { return mode_ == Mode::Record; }
    bool replaying() const noexcept { return mode_ == Mode::Replay; }
    uint64_t next_seq() const noexcept { return next_seq_; }
    uint64_t stop_at_seq() const noexcept { return stop_at_seq_; }

    /* Canonical chain head as 64 lowercase hex chars. Before any event this is
     * the genesis chain SHA-256("CYBRTAPE-LEDGER-V1"). This is the tape's
     * MetaLedger SHA. */
    std::string ledger_sha256() const;

    TapeStats stats() const noexcept { return stats_; }
    bool close(std::string* err = nullptr);

    static bool zstd_available() noexcept;
    /* e.g. "1.5.5", or "NODATA:zstd-unavailable". */
    static std::string zstd_version();

private:
    enum class Mode { Closed, Record, Replay };

    struct Frame {
        uint64_t seq = 0;
        TapeEventKind kind = TapeEventKind::ClockRead;
        std::vector<uint8_t> payload;
    };

    std::expected<Frame, std::string> read_frame();
    bool write_frame(TapeEventKind kind, std::span<const uint8_t> bytes, std::string* err);
    void reset_state();

    Mode mode_ = Mode::Closed;
    std::ifstream in_;
    std::ofstream out_;
    uint64_t next_seq_ = 0;
    uint64_t stop_at_seq_ = UINT64_MAX;
    uint64_t last_delivered_seq_ = 0;
    bool have_delivered_ = false;
    std::array<uint8_t, 32> chain_{};
    TapeStats stats_{};
};

/* ------------------------------------------------------------------------- */
/* Tape seams.  Each helper records the real value once and replays exactly   */
/* the recorded one; in replay mode the live source is never called.         */
/* ------------------------------------------------------------------------- */

/* Clock injection (temporal.cpp seam): record a monotonic ns reading, replay
 * the same value. */
class TapeClock {
public:
    explicit TapeClock(ReplayTape& tape) : tape_(tape) {}
    std::expected<uint64_t, std::string> now_ns();

private:
    ReplayTape& tape_;
};

struct SubprocessOutcome {
    int exit_code = 0;
    std::string stdout_text;
    std::string stderr_text;
};

/* Subprocess seam (dev::Runner). In record mode `run` is invoked and its
 * outcome recorded; in replay mode it is never invoked. Passing an empty
 * function to a recording tape is an error, not a silent zero exit. */
class TapeRunner {
public:
    using RunFn = std::function<SubprocessOutcome(const std::vector<std::string>& argv)>;
    TapeRunner(ReplayTape& tape, RunFn run) : tape_(tape), run_(std::move(run)) {}
    std::expected<SubprocessOutcome, std::string> run(const std::vector<std::string>& argv);

private:
    ReplayTape& tape_;
    RunFn run_;
};

/* Hardware probe seam (hardware.cpp). `probe` returns a canonical text value. */
class TapeProbe {
public:
    using ProbeFn = std::function<std::string()>;
    TapeProbe(ReplayTape& tape, ProbeFn probe) : tape_(tape), probe_(std::move(probe)) {}
    std::expected<std::string, std::string> read();

private:
    ReplayTape& tape_;
    ProbeFn probe_;
};

/* Provider transport seam (ProviderTransport). The request is recorded with
 * the response, so a replay that asks a different request is a divergence
 * rather than a silently reused answer. */
class TapeTransport {
public:
    using SendFn = std::function<std::string(std::string_view request)>;
    TapeTransport(ReplayTape& tape, SendFn send) : tape_(tape), send_(std::move(send)) {}
    std::expected<std::string, std::string> exchange(std::string_view request);

private:
    ReplayTape& tape_;
    SendFn send_;
};

} // namespace cyber::replay
