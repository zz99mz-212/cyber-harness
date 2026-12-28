/* U27 - shadow traffic mirror implementation (Plan 31 Wave 11, CW_31_05).
 *
 * The production path (mirror_nonblocking) is deliberately tiny: one ring-full
 * check, one bounded slot copy, one release store. Nothing on it can block,
 * allocate or throw. The shadow path (pop/drain) is ordinary code.
 */

#include "cyber/shadow_mirror.hpp"

#include "cyber/core.hpp"
#include "cyber/immune_system.hpp"
#include "cyber/shadow_evolution.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstring>
#include <fstream>
#include <iterator>
#include <limits>
#include <system_error>
#include <utility>

namespace cyber::upgrade {

const char* to_string(MirroredEventKind kind) noexcept {
    switch (kind) {
        case MirroredEventKind::Tick: return "Tick";
        case MirroredEventKind::Intent: return "Intent";
        case MirroredEventKind::McpCall: return "McpCall";
        case MirroredEventKind::ProviderResp: return "ProviderResp";
        case MirroredEventKind::HardwareSample: return "HardwareSample";
    }
    return "Unknown";
}

bool ShadowTrafficMirror::attach_shadow(pid_t shadow_pid, const std::filesystem::path& shadow_ipc_sock) {
    if (shadow_pid <= 0 || shadow_ipc_sock.empty()) return false;
    if (attached_.load(std::memory_order_acquire)) return false;

    reset();
    {
        const std::lock_guard<std::mutex> lock(attach_mu_);
        shadow_ipc_sock_ = shadow_ipc_sock;
    }
    shadow_pid_.store(static_cast<int>(shadow_pid), std::memory_order_relaxed);
    attached_.store(true, std::memory_order_release);
    return true;
}

void ShadowTrafficMirror::detach_shadow() noexcept {
    attached_.store(false, std::memory_order_release);
    shadow_pid_.store(0, std::memory_order_relaxed);
}

bool ShadowTrafficMirror::shadow_attached() const noexcept {
    return attached_.load(std::memory_order_acquire);
}

pid_t ShadowTrafficMirror::shadow_pid() const noexcept {
    return static_cast<pid_t>(shadow_pid_.load(std::memory_order_relaxed));
}

std::filesystem::path ShadowTrafficMirror::shadow_ipc_sock() const {
    const std::lock_guard<std::mutex> lock(attach_mu_);
    return shadow_ipc_sock_;
}

bool ShadowTrafficMirror::mirror_nonblocking(const MirroredEvent& ev) noexcept {
    if (!attached_.load(std::memory_order_relaxed)) return false;

    const std::uint64_t head = head_.load(std::memory_order_relaxed);
    const std::uint64_t tail = tail_.load(std::memory_order_acquire);

    /* Fixed-slot capacity is the whole backpressure model: when the shadow has
     * not consumed enough, the event is refused and counted. The producer
     * never spins, yields or waits. */
    if (head - tail >= kRingCapacity) {
        dropped_backpressure_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    if (ev.payload.size() > kMaxPayloadBytes || ev.prod_decision_sha256.size() > 64) {
        dropped_oversize_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }

    Slot& slot = slots_[head & (kRingCapacity - 1)];
    slot.lamport_seq = ev.lamport_seq;
    slot.kind        = ev.kind;
    slot.payload_len = static_cast<std::uint32_t>(ev.payload.size());
    if (slot.payload_len != 0) {
        std::memcpy(slot.payload, ev.payload.data(), slot.payload_len);
    }
    std::memcpy(slot.prod_decision_sha256, ev.prod_decision_sha256.data(),
                ev.prod_decision_sha256.size());
    slot.prod_decision_sha256[ev.prod_decision_sha256.size()] = '\0';

    head_.store(head + 1, std::memory_order_release);
    mirrored_.fetch_add(1, std::memory_order_relaxed);
    return true;
}

bool ShadowTrafficMirror::pop_for_shadow(MirroredEvent* out) {
    if (out == nullptr) return false;

    const std::uint64_t tail = tail_.load(std::memory_order_relaxed);
    if (tail == head_.load(std::memory_order_acquire)) return false;

    const Slot& slot = slots_[tail & (kRingCapacity - 1)];
    MirroredEvent ev;
    ev.lamport_seq = slot.lamport_seq;
    ev.kind        = slot.kind;
    ev.payload.assign(slot.payload, slot.payload + slot.payload_len);
    ev.prod_decision_sha256.assign(slot.prod_decision_sha256);

    /* Publish the free slot only after the copy succeeded: if assign() throws,
     * tail is unchanged and the event is retried by the next pop. */
    tail_.store(tail + 1, std::memory_order_release);
    *out = std::move(ev);
    return true;
}

std::uint32_t ShadowTrafficMirror::drain_shadow(const ShadowVerdictFn& evaluate,
                                                std::uint32_t max_events) {
    if (!evaluate) return 0;

    std::uint32_t drained = 0;
    MirroredEvent ev;
    while (drained < max_events && pop_for_shadow(&ev)) {
        const ShadowVerdict verdict = evaluate(ev);
        record_shadow_tick(verdict.latency_ms, verdict.rss_mib);
        const bool matched = !verdict.decision_sha256.empty() &&
                             verdict.decision_sha256 == ev.prod_decision_sha256;
        if (matched) {
            matched_.fetch_add(1, std::memory_order_relaxed);
        } else {
            diverged_.fetch_add(1, std::memory_order_relaxed);
        }
        observe_parity(matched);
        ++drained;
    }
    return drained;
}

void ShadowTrafficMirror::observe_parity(bool matched) noexcept {
    /* One-sided sequential likelihood ratio for H0: divergence rate <=
     * kDivergenceNullRate against the fixed alternative kDivergenceAltRate.
     * Under H0 the expected factor is <= 1, so the running product is a
     * nonnegative supermartingale and e >= 20 is valid at any stopping time.
     * A faithful shadow (all matches) drives it toward 0; a diverging one
     * grows it. Consumer-thread only. */
    const double factor =
        matched ? (1.0 - kDivergenceAltRate) / (1.0 - kDivergenceNullRate)
                : kDivergenceAltRate / kDivergenceNullRate;
    e_log_value_ += std::log(factor);
    e_log_value_ = std::clamp(e_log_value_, -700.0, 700.0); /* exp(700) stays finite */
    e_value_bits_.store(double_bits(std::exp(e_log_value_)), std::memory_order_relaxed);
}

void ShadowTrafficMirror::record_latency(std::atomic<std::uint64_t>* samples,
                                         std::atomic<std::uint64_t>& count,
                                         double latency_ms) noexcept {
    const std::uint64_t idx = count.fetch_add(1, std::memory_order_relaxed);
    samples[idx & (kLatencySampleCapacity - 1)].store(double_bits(latency_ms),
                                                     std::memory_order_relaxed);
}

void ShadowTrafficMirror::record_prod_tick(double latency_ms, std::uint32_t rss_mib) noexcept {
    record_latency(prod_latency_.data(), prod_latency_count_, latency_ms);
    bump_max(prod_peak_rss_, rss_mib);
}

void ShadowTrafficMirror::record_shadow_tick(double latency_ms, std::uint32_t rss_mib) noexcept {
    record_latency(shadow_latency_.data(), shadow_latency_count_, latency_ms);
    bump_max(shadow_peak_rss_, rss_mib);
}

void ShadowTrafficMirror::bump_max(std::atomic<std::uint32_t>& target,
                                   std::uint32_t value) noexcept {
    std::uint32_t current = target.load(std::memory_order_relaxed);
    while (value > current &&
           !target.compare_exchange_weak(current, value, std::memory_order_relaxed)) {
    }
}

double ShadowTrafficMirror::p99_of(const std::atomic<std::uint64_t>* samples,
                                   const std::atomic<std::uint64_t>& count) {
    const std::uint64_t total = count.load(std::memory_order_acquire);
    const std::uint32_t n =
        static_cast<std::uint32_t>(std::min<std::uint64_t>(total, kLatencySampleCapacity));
    if (n == 0) return 0.0;

    /* Nearest-rank p99 over the most recent n samples. Fixed stack buffer: the
     * audit path allocates nothing either. */
    std::array<double, kLatencySampleCapacity> values{};
    for (std::uint32_t i = 0; i < n; ++i) {
        const std::uint64_t idx = total - n + i;
        values[i] = bits_double(
            samples[idx & (kLatencySampleCapacity - 1)].load(std::memory_order_relaxed));
    }
    std::sort(values.begin(), values.begin() + n);
    const std::uint32_t rank =
        static_cast<std::uint32_t>(std::ceil(0.99 * static_cast<double>(n)));
    const std::uint32_t idx = rank == 0 ? 0 : std::min(rank - 1, n - 1);
    return values[idx];
}

double ShadowTrafficMirror::prod_p99_ms() const {
    return p99_of(prod_latency_.data(), prod_latency_count_);
}

double ShadowTrafficMirror::shadow_p99_ms() const {
    return p99_of(shadow_latency_.data(), shadow_latency_count_);
}

std::uint64_t ShadowTrafficMirror::prod_latency_samples() const noexcept {
    return prod_latency_count_.load(std::memory_order_relaxed);
}

std::uint64_t ShadowTrafficMirror::shadow_latency_samples() const noexcept {
    return shadow_latency_count_.load(std::memory_order_relaxed);
}

std::uint32_t ShadowTrafficMirror::prod_peak_rss_mib() const noexcept {
    return prod_peak_rss_.load(std::memory_order_relaxed);
}

std::uint32_t ShadowTrafficMirror::shadow_peak_rss_mib() const noexcept {
    return shadow_peak_rss_.load(std::memory_order_relaxed);
}

void ShadowTrafficMirror::mark_shadow_crashed() noexcept {
    shadow_crashed_.store(true, std::memory_order_release);
}

bool ShadowTrafficMirror::shadow_crashed() const noexcept {
    return shadow_crashed_.load(std::memory_order_acquire);
}

ShadowTrafficMirror::ParitySummary ShadowTrafficMirror::summary() const noexcept {
    ParitySummary s;
    s.mirrored             = mirrored_.load(std::memory_order_relaxed);
    s.dropped_backpressure = dropped_backpressure_.load(std::memory_order_relaxed);
    s.matched              = matched_.load(std::memory_order_relaxed);
    s.diverged             = diverged_.load(std::memory_order_relaxed);
    s.e_value_divergence   = bits_double(e_value_bits_.load(std::memory_order_relaxed));
    s.dropped_oversize     = dropped_oversize_.load(std::memory_order_relaxed);
    s.shadow_attached      = attached_.load(std::memory_order_acquire);
    const std::uint64_t head = head_.load(std::memory_order_relaxed);
    const std::uint64_t tail = tail_.load(std::memory_order_relaxed);
    s.pending = head >= tail ? head - tail : 0;
    return s;
}

void ShadowTrafficMirror::reset() noexcept {
    head_.store(0, std::memory_order_relaxed);
    tail_.store(0, std::memory_order_relaxed);
    mirrored_.store(0, std::memory_order_relaxed);
    dropped_backpressure_.store(0, std::memory_order_relaxed);
    dropped_oversize_.store(0, std::memory_order_relaxed);
    matched_.store(0, std::memory_order_relaxed);
    diverged_.store(0, std::memory_order_relaxed);
    e_value_bits_.store(double_bits(1.0), std::memory_order_relaxed);
    shadow_crashed_.store(false, std::memory_order_relaxed);
    e_log_value_ = 0.0;
    prod_latency_count_.store(0, std::memory_order_relaxed);
    shadow_latency_count_.store(0, std::memory_order_relaxed);
    prod_peak_rss_.store(0, std::memory_order_relaxed);
    shadow_peak_rss_.store(0, std::memory_order_relaxed);
}

} // namespace cyber::upgrade

/* ==========================================================================
 * W17 - shadow canary policy audit and rc=42 gate.
 * ========================================================================== */

namespace cyber::upgrade {
namespace {

/* Shortest round-tripping decimal form: the receipt must not depend on the
 * platform's printf formatting. */
std::string fmt_double(double value) {
    char buf[64];
    const auto result = std::to_chars(buf, buf + sizeof(buf), value);
    if (result.ec != std::errc()) return "nan";
    return std::string(buf, result.ptr);
}

std::string shadow_receipt(const ShadowCanaryReport& r) {
    const std::string canonical =
        "SHADOW_CANARY_V1|candidate=" + r.candidate_sha256 +
        "|ticks=" + std::to_string(r.ticks_mirrored) +
        "|divergences=" + std::to_string(r.verdict_divergences) +
        "|prod_p99=" + fmt_double(r.prod_p99_ms) +
        "|shadow_p99=" + fmt_double(r.shadow_p99_ms) +
        "|prod_rss=" + std::to_string(r.prod_peak_rss_mib) +
        "|shadow_rss=" + std::to_string(r.shadow_peak_rss_mib) +
        "|touched=" + (r.shadow_touched_prod_tree ? "1" : "0") +
        "|drops=" + std::to_string(r.dropped_backpressure) +
        "|e=" + fmt_double(r.e_value_divergence) +
        "|verdict=" + r.verdict;
    return cyber::core::sha256_hex(canonical);
}

std::string hash_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    const std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (!in.good() && !in.eof()) return {};
    return cyber::core::sha256_hex(bytes);
}

std::uint32_t clamp_u32(std::uint64_t v) noexcept {
    return v > std::numeric_limits<std::uint32_t>::max()
               ? std::numeric_limits<std::uint32_t>::max()
               : static_cast<std::uint32_t>(v);
}

} // namespace

TreeSnapshot snapshot_tree(const std::filesystem::path& root) {
    TreeSnapshot snapshot;
    std::error_code ec;
    if (root.empty() || !std::filesystem::exists(root, ec)) return snapshot;

    const auto record = [&](const std::filesystem::directory_entry& entry) {
        std::error_code rec_ec;
        const std::filesystem::path rel =
            std::filesystem::relative(entry.path(), root, rec_ec);
        if (rec_ec) return;

        const std::filesystem::file_status st = entry.symlink_status(rec_ec);
        if (rec_ec) return;

        char type = 'o';
        if (std::filesystem::is_regular_file(st)) {
            type = 'f';
        } else if (std::filesystem::is_directory(st)) {
            type = 'd';
        } else if (std::filesystem::is_symlink(st)) {
            type = 'l';
        }

        std::uintmax_t size = 0;
        if (type == 'f') {
            size = std::filesystem::file_size(entry.path(), rec_ec);
            if (rec_ec) {
                size = 0;
                rec_ec.clear();
            }
        }

        std::string mtime = "0";
        const auto stamp = std::filesystem::last_write_time(entry.path(), rec_ec);
        if (!rec_ec) {
            mtime = std::to_string(stamp.time_since_epoch().count());
        } else {
            rec_ec.clear();
        }

        std::string target;
        if (type == 'l') {
            const std::filesystem::path link = std::filesystem::read_symlink(entry.path(), rec_ec);
            if (!rec_ec) target = link.generic_string();
            rec_ec.clear();
        }

        snapshot[rel.generic_string()] =
            std::string(1, type) + ":" + std::to_string(size) + ":" + mtime + ":" + target;
    };

    record(std::filesystem::directory_entry(root));
    for (std::filesystem::recursive_directory_iterator it(root, ec), end; it != end;
         it.increment(ec)) {
        if (ec) break;
        record(*it);
    }
    return snapshot;
}

bool tree_touched(const std::filesystem::path& root, const TreeSnapshot& before) {
    if (root.empty()) return false; /* unguarded is reported by the caller as NODATA */
    return snapshot_tree(root) != before;
}

ShadowCanaryReport audit_shadow_canary(std::string_view candidate_sha256,
                                       const ShadowCanaryPolicy& policy,
                                       const ShadowTrafficMirror& mirror,
                                       double elapsed_s,
                                       bool shadow_touched_prod_tree) {
    ShadowCanaryReport r;
    r.candidate_sha256 = std::string(candidate_sha256);

    const ShadowTrafficMirror::ParitySummary s = mirror.summary();
    r.ticks_mirrored          = clamp_u32(s.mirrored);
    r.verdict_divergences     = clamp_u32(s.diverged);
    r.dropped_backpressure    = s.dropped_backpressure;
    r.e_value_divergence      = s.e_value_divergence;
    r.prod_p99_ms             = mirror.prod_p99_ms();
    r.shadow_p99_ms           = mirror.shadow_p99_ms();
    r.prod_peak_rss_mib       = mirror.prod_peak_rss_mib();
    r.shadow_peak_rss_mib     = mirror.shadow_peak_rss_mib();
    r.shadow_touched_prod_tree = shadow_touched_prod_tree;

    /* A ratio is evidence only when both sides were observed. An unmeasured
     * ratio is not a pass: it simply cannot trigger the regression checks. */
    const bool rss_measured = r.prod_peak_rss_mib > 0 && r.shadow_peak_rss_mib > 0;
    const double rss_ratio =
        rss_measured ? static_cast<double>(r.shadow_peak_rss_mib) /
                           static_cast<double>(r.prod_peak_rss_mib)
                     : 1.0;

    const bool p99_measured =
        mirror.prod_latency_samples() > 0 && mirror.shadow_latency_samples() > 0;
    double p99_ratio = 1.0;
    if (p99_measured) {
        if (r.prod_p99_ms > 0.0) {
            p99_ratio = r.shadow_p99_ms / r.prod_p99_ms;
        } else {
            /* Production was measurably instant; any shadow cost is an
             * unbounded regression, both instant is parity. */
            p99_ratio = r.shadow_p99_ms > 0.0 ? std::numeric_limits<double>::infinity() : 1.0;
        }
    }

    if (shadow_touched_prod_tree) {
        r.verdict = "RED:shadow-crash"; /* containment breach: the shadow escaped its RO jail */
        r.nodata_reason = "shadow mutated the production tree";
    } else if (mirror.shadow_crashed()) {
        r.verdict = "RED:shadow-crash";
        r.nodata_reason = "shadow process crashed";
    } else if (r.verdict_divergences > policy.max_verdict_divergences) {
        r.verdict = "RED:shadow-divergence";
        r.nodata_reason = "verdict divergences exceed policy";
    } else if (rss_measured && rss_ratio > policy.max_rss_regression_ratio) {
        r.verdict = "RED:shadow-divergence";
        r.nodata_reason = "shadow peak RSS regression exceeds policy";
    } else if (p99_measured && p99_ratio > policy.max_p99_latency_ratio) {
        r.verdict = "RED:shadow-divergence";
        r.nodata_reason = "shadow p99 latency regression exceeds policy";
    } else if (r.candidate_sha256.empty()) {
        r.verdict = "NODATA:shadow-candidate-unidentified";
        r.nodata_reason = "candidate identity was not computed";
    } else if (elapsed_s > static_cast<double>(policy.max_duration_s)) {
        r.verdict = "NODATA:shadow-duration-exceeded";
        r.nodata_reason = "session exceeded max_duration_s before certification";
    } else if (r.ticks_mirrored < policy.min_mirrored_ticks) {
        r.verdict = "NODATA:insufficient-mirrored-ticks";
        r.nodata_reason = "fewer mirrored ticks than min_mirrored_ticks";
    } else {
        r.verdict = "SHADOW_CERTIFIED";
        r.nodata_reason.clear();
    }

    r.receipt_sha256 = shadow_receipt(r);
    return r;
}

ShadowCanaryReport run_shadow_canary(const std::filesystem::path& candidate_cyberd,
                                     const ShadowCanaryPolicy& policy) {
    (void)policy; /* no live session is reachable through this form */
    ShadowCanaryReport r;
    r.candidate_sha256 = hash_file(candidate_cyberd);
    if (r.candidate_sha256.empty()) {
        r.verdict = "NODATA:shadow-candidate-unreadable";
        r.nodata_reason = "candidate binary is not a readable file: " + candidate_cyberd.string();
    } else {
        r.verdict = "NODATA:shadow-not-attached";
        r.nodata_reason = "no U27 mirror session is attached; W12 owns process spawning";
    }
    r.receipt_sha256 = shadow_receipt(r);
    return r;
}

ShadowCanaryReport run_shadow_canary(const std::filesystem::path& candidate_cyberd,
                                     const ShadowCanaryPolicy& policy,
                                     ShadowTrafficMirror& mirror,
                                     const ShadowVerdictFn& evaluate,
                                     const std::filesystem::path& prod_tree_root,
                                     double elapsed_s) {
    ShadowCanaryReport r;
    r.candidate_sha256 = hash_file(candidate_cyberd);
    if (r.candidate_sha256.empty()) {
        r.verdict = "NODATA:shadow-candidate-unreadable";
        r.nodata_reason = "candidate binary is not a readable file: " + candidate_cyberd.string();
        r.receipt_sha256 = shadow_receipt(r);
        return r;
    }
    if (!mirror.shadow_attached()) {
        r.verdict = "NODATA:shadow-not-attached";
        r.nodata_reason = "mirror has no attached shadow consumer";
        r.receipt_sha256 = shadow_receipt(r);
        return r;
    }
    if (prod_tree_root.empty()) {
        r.verdict = "NODATA:prod-tree-unguarded";
        r.nodata_reason = "no production tree root was supplied for the RO audit";
        r.receipt_sha256 = shadow_receipt(r);
        return r;
    }

    const TreeSnapshot before = snapshot_tree(prod_tree_root);
    if (evaluate) {
        (void)mirror.drain_shadow(evaluate);
    }
    const bool touched = tree_touched(prod_tree_root, before);
    return audit_shadow_canary(r.candidate_sha256, policy, mirror, elapsed_s, touched);
}

bool blocks_rc42_swap(const ShadowCanaryReport& report) noexcept {
    return report.verdict != "SHADOW_CERTIFIED";
}

bool blocks_promotion(const ShadowCanaryReport& shadow,
                      const cyber::verify::ImmuneAuditReport& immune) noexcept {
    return blocks_rc42_swap(shadow) || cyber::verify::blocks_w12_w17_promotion(immune);
}

} // namespace cyber::upgrade
