#pragma once

/* ============================================================================
 * Next-gen Phase-2 (P2-M5) R&D module.
 *
 * Classical CPU arithmetic only.  New unowned R&D module; no production
 * wiring claim, no quantum/physical/spacetime/live-model claim.
 *
 *  A) Principled calibrated watchdog / anomaly detectors built on a frozen
 *     causal 2-D feature basis (flip rate, log-norm slope/growth, spectral
 *     concentration/entropy/correlation, OLS R^2, change score, period score):
 *     multivariate EWMA control chart, Page-Hinkley changepoint monitors,
 *     one-sided CUSUM monitors, spectral distance detector, DEV-trained
 *     logistic model, tiny deterministic Elman RNN, and calibrated max-rule
 *     hybrid.  Scores are quantized to int32 (x1e4) so threshold calibration
 *     and hysteresis decisions are exactly reproducible by an independent
 *     judge.  Typed guards for invalid config/dim/NaN; zero hot-path allocs.
 *
 *  B) Opt-in packed mutable workspace index integrating the winning P2-M4
 *     packed layouts (bucket8, bucket12, flat24) plus new 24-bit directory
 *     compact variants (bucket8/bucket12 dir24), exact 64-B aligned byte
 *     accounting, lookup/insert/erase/growth, deterministic set-associative
 *     line-trace model, and a default-disabled workspace seam.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "cyber/frontier_p2m3_math_quant.hpp"

namespace cyber::frontier::p2m5 {

/* ---------------------------------------------------------------------------
 * A) Calibrated watchdog variants
 * ------------------------------------------------------------------------- */
inline constexpr std::size_t kP5NumFeatures = 10u;
inline constexpr std::size_t kP5MaxHidden = 8u;
inline constexpr double kP5ScoreScale = 10000.0;
inline constexpr std::int32_t kP5ScoreSentinel = -1000000000;
inline constexpr double kP5ZClip = 25.0;

enum class P5WatchKind : std::uint8_t {
    Ewma = 0,
    PageHinkley,
    Cusum,
    Spectral,
    Logistic,
    Rnn,
    Hybrid,
    Random,
};

const char* p5_watch_kind_name(P5WatchKind kind) noexcept;

struct P5FeatureCalib {
    double mean[kP5NumFeatures]{};
    double scale[kP5NumFeatures]{};
};

struct P5WatchModel {
    P5WatchKind kind{P5WatchKind::Ewma};
    P5FeatureCalib calib{};
    /* EWMA alpha */
    double ewma_alpha{0.25};
    /* Page-Hinkley slack delta */
    double ph_delta{0.5};
    /* CUSUM reference k */
    double cusum_k{0.5};
    /* Logistic model score = b + sum_j w_j * z_j */
    double logit_w[kP5NumFeatures]{};
    double logit_b{0.0};
    /* Tiny Elman RNN: h_t = tanh(Wx z_t + Wh h_{t-1} + b),
     * score = wo . h_t + bo. */
    std::size_t hidden{8u};
    double rnn_wx[kP5MaxHidden][kP5NumFeatures]{};
    double rnn_wh[kP5MaxHidden][kP5MaxHidden]{};
    double rnn_b[kP5MaxHidden]{};
    double rnn_wo[kP5MaxHidden]{};
    double rnn_bo{0.0};
    /* Hybrid max-rule normalization for base kinds 0..5 (Ewma..Rnn). */
    double hyb_center[6]{};
    double hyb_scale[6]{};
    /* Random control seed (deterministic SplitMix64 stream). */
    std::uint64_t random_seed{0x9E3779B97F4A7C15ULL};
};

struct P5RawFeatures {
    double f[kP5NumFeatures]{};
    bool valid{false};
};

/* Causal feature extractor wrapping the frozen P2-M3 raw feature basis.
 * Window 24 / short 12; valid from the 24th sample onward. */
class P5FeatureExtractor {
public:
    P5FeatureExtractor() noexcept;
    ~P5FeatureExtractor();
    P5FeatureExtractor(const P5FeatureExtractor&) = delete;
    P5FeatureExtractor& operator=(const P5FeatureExtractor&) = delete;

    void reset() noexcept;
    std::size_t sample_count() const noexcept;
    bool push_pair(double x0, double x1, P5RawFeatures& out) noexcept;

private:
    struct Impl;
    Impl* impl_{nullptr};
};

struct P5WatchVerdict {
    bool trip{false};
    bool raw_hit{false};
    bool insufficient{true};
    bool invalid{false};
    bool nan_rejected{false};
    bool config_rejected{false};
    double score{0.0};
    std::int32_t score_q{kP5ScoreSentinel};
    std::int32_t threshold_q{0};
    std::size_t consec_hits{0};
    std::size_t consec_clean{0};
    const char* reason{"NODATA:watch-warmup"};
};

std::int32_t p5_quantize_score(double score) noexcept;
bool p5_model_valid(const P5WatchModel& m) noexcept;

class P5Watchdog {
public:
    P5Watchdog(const P5WatchModel& model, std::int32_t threshold_q,
               std::size_t consec_on = 2, std::size_t consec_off = 8) noexcept;
    ~P5Watchdog();
    P5Watchdog(const P5Watchdog&) = delete;
    P5Watchdog& operator=(const P5Watchdog&) = delete;
    P5Watchdog(P5Watchdog&&) noexcept;
    P5Watchdog& operator=(P5Watchdog&&) noexcept;

    void reset() noexcept;
    bool config_valid() const noexcept;
    std::size_t sample_count() const noexcept;
    std::int32_t threshold_q() const noexcept;
    P5WatchVerdict push_pair(double x0, double x1) noexcept;
    /* Push precomputed raw features (driver fast path; same semantics). */
    P5WatchVerdict push_raw_features(const P5RawFeatures& raw) noexcept;

private:
    struct Impl;
    Impl* impl_{nullptr};
};

/* Deterministic latch simulation used by driver and judge:
 * raw_hit_t = (score_q_t > threshold_q); trip latches after consec_on
 * consecutive raw hits and clears after consec_off consecutive raw-off
 * samples while tripped.  Writes 96-bit mask into out[lo,hi]. */
void p5_simulate_latch(const std::int32_t* score_q, std::size_t n,
                       std::int32_t threshold_q, std::size_t consec_on,
                       std::size_t consec_off, std::uint64_t& lo,
                       std::uint64_t& hi) noexcept;

/* Quantile threshold calibration: sorted ascending values v[0..n-1],
 * m = floor(alpha * n), threshold = v[n - 1 - m] (0-index).  Fraction of
 * values strictly greater than threshold is <= alpha. */
std::int32_t p5_calibrate_threshold(std::vector<std::int32_t> values,
                                    double alpha);

/* Read-only host telemetry seam: default-disabled returns
 * NODATA:monitor-disabled.  No production caller is wired. */
struct P5TelemetrySample {
    double load1{0.0};
    double busy_frac{0.0};
    bool load_ok{false};
    bool stat_ok{false};
    const char* nodata{"NODATA:not-sampled"};
};

bool p5_read_proc_telemetry(P5TelemetrySample& out) noexcept;

struct P5TelemetryNormalizer {
    double load_center{0.0};
    double load_scale{1.0};
    double busy_center{0.5};
    double busy_scale{0.25};
    void push(const P5TelemetrySample& s, double* state2) const noexcept;
};

class P5HostMonitor {
public:
    P5HostMonitor(const P5WatchModel& model, std::int32_t threshold_q,
                  const P5TelemetryNormalizer& norm) noexcept;
    void set_enabled(bool enabled) noexcept;
    bool enabled() const noexcept;
    bool config_valid() const noexcept;
    P5WatchVerdict poll() noexcept;

private:
    P5Watchdog wd_;
    P5TelemetryNormalizer norm_{};
    bool enabled_{false};
    bool valid_{false};
};

/* ---------------------------------------------------------------------------
 * B) Opt-in packed mutable workspace index / seam
 * ------------------------------------------------------------------------- */
inline constexpr std::uint32_t kP5KeyBits = 24u;
inline constexpr std::uint32_t kP5KeyLimit = 1u << kP5KeyBits;
inline constexpr std::size_t kP5LineBytes = 64u;

enum class P5CacheKind : std::uint8_t {
    Bucket8 = 0,
    Bucket8Prefetch,
    Bucket8Dir24,
    Bucket12,
    Bucket12Dir24,
    Flat24,
};

const char* p5_cache_kind_name(P5CacheKind kind) noexcept;

struct P5CacheStats {
    P5CacheKind kind{P5CacheKind::Bucket8};
    std::size_t keys{0};
    std::size_t capacity{0};
    std::size_t dir_entries{0};
    std::size_t dir_bytes{0};
    std::size_t key_bytes{0};
    std::size_t payload_bytes{0};
    std::size_t alignment_bytes{0};
    std::size_t padding_bytes{0};
    std::size_t total_bytes{0};
    std::size_t max_depth{0};
    std::uint64_t base_address{0};
};

class P5PackedIndex {
public:
    struct Impl;
    P5PackedIndex();
    ~P5PackedIndex();
    P5PackedIndex(P5PackedIndex&&) noexcept;
    P5PackedIndex& operator=(P5PackedIndex&&) noexcept;
    P5PackedIndex(const P5PackedIndex&) = delete;
    P5PackedIndex& operator=(const P5PackedIndex&) = delete;

    void clear();
    /* Build sorted unique keys with arbitrary u32 payloads (parallel arrays).
     * reserve_slack allocates extra capacity for inserts (accounted exactly). */
    bool build(P5CacheKind kind, const std::vector<std::uint32_t>& keys,
               const std::vector<std::uint32_t>& payloads,
               std::size_t reserve_slack = 0);
    bool build_ranked(P5CacheKind kind, const std::vector<std::uint32_t>& keys,
                      std::size_t reserve_slack = 0);
    bool empty() const noexcept;
    bool lookup(std::uint32_t key, std::uint32_t* payload,
                std::vector<std::uint64_t>* line_addrs = nullptr,
                std::uint32_t* node_visits = nullptr) const noexcept;
    bool insert(std::uint32_t key, std::uint32_t payload);
    bool erase(std::uint32_t key) noexcept;
    bool contains(std::uint32_t key) const noexcept;
    /* Grow capacity to at least min_capacity preserving keys/payloads. */
    bool reserve(std::size_t min_capacity);
    std::size_t capacity() const noexcept;
    std::size_t size() const noexcept;
    const P5CacheStats& stats() const noexcept { return stats_; }

private:
    Impl* impl_{nullptr};
    int kind_{-1};
    P5CacheStats stats_{};
};

/* Default-disabled workspace-index integration seam.  Owned adapter shape;
 * include/cyber/workspace_index.hpp is untouched and no production caller is
 * wired.  Returns false with a typed reason until explicitly enabled. */
class P5WorkspaceIndexSeam {
public:
    P5WorkspaceIndexSeam() = default;
    bool build(P5CacheKind kind, const std::vector<std::uint32_t>& keys,
               const std::vector<std::uint32_t>& payloads,
               std::size_t reserve_slack = 0);
    void set_enabled(bool enabled) noexcept { enabled_ = enabled; }
    bool enabled() const noexcept { return enabled_; }
    bool lookup_token(std::uint32_t token_hash, std::uint32_t* rank) const noexcept;
    bool insert_token(std::uint32_t token_hash, std::uint32_t rank);
    bool erase_token(std::uint32_t token_hash) noexcept;
    bool grow_to(std::size_t min_capacity);
    const P5CacheStats& stats() const noexcept { return index_.stats(); }
    const char* last_reason() const noexcept { return reason_; }

private:
    P5PackedIndex index_;
    bool enabled_{false};
    bool built_{false};
    mutable const char* reason_{"NODATA:seam-disabled"};
};

} // namespace cyber::frontier::p2m5
