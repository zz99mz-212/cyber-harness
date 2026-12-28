#pragma once

/* ============================================================================
 * Next-gen Phase-2 (P2-M4) watchdog generalization + productionizing R&D.
 *
 * Classical CPU arithmetic only.  New unowned R&D module; no production
 * wiring claim, no quantum/physical/spacetime claim.
 *
 *  A) Generalized watchdog wrapper around P2-M3 raw spectral features with
 *     pre-registered latch/hysteresis policies (fixed off-clear sweep,
 *     dual-window AND/OR, multiscale majority vote, adaptive two-stage clear,
 *     sensitivity tuning) plus a read-only host telemetry seam
 *     (/proc/loadavg, /proc/stat, cpufreq, optional thermal).
 *
 *  B) Packed mutable cache/index layouts for workspace key -> u32 payload:
 *     packed 8-bit and 12-bit top-byte bucket directories with 16-bit
 *     residual keys and u32 payloads, packed flat 24-bit sorted index,
 *     prefetch variant.  Exact 64-B aligned byte accounting; lookup emits
 *     exact cache-line touch traces; mutable insert/erase with capacity and
 *     exact accounting; default-disabled workspace integration seam.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "cyber/frontier_p2m3_math_quant.hpp"

namespace cyber::frontier::p2m4 {

/* ---------------------------------------------------------------------------
 * A) Watchdog policies + read-only telemetry seam
 * ------------------------------------------------------------------------- */
enum class P4WatchKind : std::uint8_t {
    FixedLatch = 0,
    DualAnd,
    DualOr,
    MultiVote2,
    AdaptiveClear,
};

const char* p4_watch_kind_name(P4WatchKind kind) noexcept;

struct P4WatchConfig {
    P4WatchKind policy{P4WatchKind::FixedLatch};
    /* Primary P2-M3 feature/threshold config.  Its kind is forced to
     * FusionConservative raw expression and its internal latch is bypassed;
     * P4 owns hysteresis. */
    cyber::frontier::p2m3::M3WatchConfig primary{};
    /* Auxiliary windows for DualAnd/DualOr/MultiVote2. */
    std::size_t aux_window{0};
    std::size_t aux_short{0};
    std::size_t aux2_window{0};
    std::size_t aux2_short{0};
    std::size_t consec_on{2};
    std::size_t consec_off{8};
    std::size_t off_short{4};
    std::size_t off_long{16};
};

struct P4WatchVerdict {
    bool trip{false};
    bool raw_hit{false};
    bool insufficient{true};
    bool invalid{false};
    bool nan_rejected{false};
    bool config_rejected{false};
    double flip_rate{0.0};
    double slope{0.0};
    double growth_ratio{0.0};
    double concentration{0.0};
    double entropy{0.0};
    double norm_r2{0.0};
    double score{0.0};
    std::size_t consec_hits{0};
    std::size_t consec_clean{0};
    const char* reason{"NODATA:watch-warmup"};
};

class P4Watchdog {
public:
    explicit P4Watchdog(const P4WatchConfig& cfg) noexcept;
    ~P4Watchdog();
    P4Watchdog(const P4Watchdog&) = delete;
    P4Watchdog& operator=(const P4Watchdog&) = delete;
    P4Watchdog(P4Watchdog&&) noexcept;
    P4Watchdog& operator=(P4Watchdog&&) noexcept;

    void reset() noexcept;
    bool config_valid() const noexcept;
    std::size_t sample_count() const noexcept;
    P4WatchVerdict push(const double* state, std::size_t dim) noexcept;
    P4WatchVerdict push_pair(double x0, double x1) noexcept;

private:
    struct Impl;
    Impl* impl_{nullptr};
};

/* Read-only host telemetry snapshot.  Returns false and sets a typed reason
 * when /proc is unavailable; never writes to /proc or /sys. */
struct P4TelemetrySample {
    double load1{0.0};
    double busy_frac{0.0};
    double idle_frac{1.0};
    double freq_mhz{0.0};
    double thermal_c{0.0};
    bool load_ok{false};
    bool stat_ok{false};
    bool freq_ok{false};
    bool thermal_ok{false};
    const char* nodata{"NODATA:not-sampled"};
};

bool p4_read_proc_telemetry(P4TelemetrySample& out) noexcept;

/* Deterministic 2-channel feature normalizer for telemetry (mean/scale fixed
 * from a calibration trace or explicit constants).  Produces signed state
 * centered at zero so sign-flip/concentration features are meaningful. */
struct P4TelemetryNormalizer {
    double load_center{0.0};
    double load_scale{1.0};
    double busy_center{0.5};
    double busy_scale{0.25};
    void push(const P4TelemetrySample& s, double* state2) const noexcept;
};

/* Read-only monitor seam: combines reader + normalizer + P4 watchdog.
 * Default-disabled cutwire: poll() returns NODATA:monitor-disabled until
 * enabled explicitly.  No production caller is wired. */
class P4HostMonitor {
public:
    P4HostMonitor(const P4WatchConfig& cfg,
                  const P4TelemetryNormalizer& norm) noexcept;
    void set_enabled(bool enabled) noexcept;
    bool enabled() const noexcept;
    bool config_valid() const noexcept;
    P4WatchVerdict poll() noexcept;

private:
    P4Watchdog wd_;
    P4TelemetryNormalizer norm_{};
    bool enabled_{false};
    bool valid_{false};
};

/* ---------------------------------------------------------------------------
 * B) Packed mutable cache / workspace index layouts
 * ------------------------------------------------------------------------- */
inline constexpr std::uint32_t kP4KeyBits = 24u;
inline constexpr std::uint32_t kP4KeyLimit = 1u << kP4KeyBits;
inline constexpr std::size_t kP4LineBytes = 64u;

enum class P4CacheKind : std::uint8_t {
    PackedBucket8 = 0,
    PackedBucket8Prefetch,
    PackedBucket12,
    PackedFlat24,
};

const char* p4_cache_kind_name(P4CacheKind kind) noexcept;

struct P4CacheStats {
    P4CacheKind kind{P4CacheKind::PackedBucket8};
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

class P4PackedCache {
public:
    struct Impl;
    P4PackedCache();
    ~P4PackedCache();
    P4PackedCache(P4PackedCache&&) noexcept;
    P4PackedCache& operator=(P4PackedCache&&) noexcept;
    P4PackedCache(const P4PackedCache&) = delete;
    P4PackedCache& operator=(const P4PackedCache&) = delete;

    void clear();
    /* Build sorted unique keys.  reserve_slack allocates extra capacity for
     * subsequent inserts (accounted exactly in stats). */
    bool build(P4CacheKind kind, const std::vector<std::uint32_t>& keys,
               std::size_t reserve_slack = 0);
    bool empty() const noexcept;
    bool lookup(std::uint32_t key, std::uint32_t* payload,
                std::vector<std::uint64_t>* line_addrs = nullptr,
                std::uint32_t* node_visits = nullptr) const noexcept;
    bool insert(std::uint32_t key, std::uint32_t payload);
    bool erase(std::uint32_t key) noexcept;
    bool contains(std::uint32_t key) const noexcept;
    std::size_t capacity() const noexcept;
    std::size_t size() const noexcept;
    const P4CacheStats& stats() const noexcept { return stats_; }

private:
    Impl* impl_{nullptr};
    int kind_{-1};
    P4CacheStats stats_{};
};

/* Default-disabled workspace-index integration seam.  This is a concrete
 * adapter shape (no edits to include/cyber/workspace_index.hpp): token hash ->
 * ranked payload with packed lookup, optionally enabled.  No production
 * caller is wired. */
class P4WorkspaceIndexSeam {
public:
    P4WorkspaceIndexSeam() = default;
    bool build(P4CacheKind kind, const std::vector<std::uint32_t>& keys);
    void set_enabled(bool enabled) noexcept { enabled_ = enabled; }
    bool enabled() const noexcept { return enabled_; }
    bool lookup_token(std::uint32_t token_hash, std::uint32_t* rank) const noexcept;
    bool insert_token(std::uint32_t token_hash, std::uint32_t rank);
    const P4CacheStats& stats() const noexcept { return cache_.stats(); }

private:
    P4PackedCache cache_;
    bool enabled_{false};
    bool built_{false};
};

} // namespace cyber::frontier::p2m4
