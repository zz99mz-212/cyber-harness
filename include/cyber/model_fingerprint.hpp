#pragma once

/*
 * U28 - Cross-model capability fingerprinter and drift sentinel (Plan 31).
 * =======================================================================
 *
 * A cloud or local model can be silently swapped, re-quantized or degraded
 * upstream, and a static routing table would then keep sending critical work
 * to a broken arm.  ModelDriftSentinel watches the outcome stream of every
 * (provider, model, task_class) arm and raises a deterministic drift alarm.
 *
 * Two independent detectors run per arm, both over the same seal outcome
 * y in {0,1} (sealed_ok):
 *
 *   1. Page-Hinkley downward shift
 *        ph_cum += (baseline - delta) - y,   delta = 0.05
 *        ph_min  = min(ph_min, ph_cum)
 *        stat    = ph_cum - ph_min
 *      A run of failures below the frozen baseline pushes ph_cum up against
 *      its running minimum; `stat > lambda` (lambda = 4.0) raises the alarm.
 *
 *   2. Anytime-valid e-process
 *        H0: p >= baseline,   alternative p1 = clamp(baseline - 0.30, ...)
 *        lr(y=1) = p1 / p0,    lr(y=0) = (1 - p1) / (1 - p0)
 *        e <- e * lr
 *      For a FIXED p0 this is a test martingale under p == p0 and a
 *      supermartingale for every p >= p0, so Ville's inequality makes
 *      `e >= 20` an anytime-valid alarm (it can be inspected after every
 *      observation without alpha spending).  p0 is the burn-in baseline,
 *      frozen at observation kBurnIn and never updated again: the e-process is
 *      valid conditional on that held-out calibration estimate.  Using a
 *      continuously re-estimated baseline would break the martingale.
 *
 * Burn-in: the first kBurnIn observations estimate the arm's own baseline
 * seal rate (clamped to [0.5, 0.95]).  Drift is therefore RELATIVE to the arm's
 * own healthy state; an arm that is broken from its first dispatch is caught
 * by the absolute seal-rate floors elsewhere, not here (documented limit).
 *
 * Determinism and bounds
 * ----------------------
 *   - No clocks, no randomness: the same observation sequence yields the same
 *     alarm index and the same fingerprint SHA-256.
 *   - Fixed-size state: kMaxArms arms, each with a fixed latency ring and ten
 *     fixed ECE bins.  Keys are truncated to kKeyChars for display and keyed
 *     by a 64-bit FNV-1a hash.  `state_bytes()` is the whole footprint and the
 *     tests assert it stays below 1 MiB.  When full, the least-recently-seen
 *     arm is replaced (documented, counted by evictions()).
 *   - ece is the 10-bin expected calibration error over predicted_prob; a
 *     non-finite prediction is typed absence and skipped (ece stays 1.0 when
 *     nothing valid was observed).
 *   - p50/p95 are nearest-rank percentiles over the last kLatencyWindow
 *     latencies; a non-finite or negative latency is skipped.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace cyber::fleet {

/* One arm's measured capability fingerprint. `has_data == false` means the
 * arm was never observed: the rates are then 0 and ece is the typed worst case
 * 1.0, never a fabricated healthy value. */
struct ModelFingerprint {
    std::string provider;
    std::string model_id;
    std::string task_class;
    double      schema_valid_rate{0.0};
    double      p6_seal_rate{0.0};
    double      ece{1.0};
    double      p50_latency_ms{0.0};
    double      p95_latency_ms{0.0};
    double      page_hinkley_stat{0.0};
    double      drift_e_value{1.0}; /* anytime-valid sequential drift detector */
    bool        drift_alarm{false};
    uint64_t    observations{0};
    bool        has_data{false};
    std::string fingerprint_sha256;
};

class ModelDriftSentinel {
public:
    static constexpr std::size_t kMaxArms       = 128;
    static constexpr std::size_t kKeyChars      = 48;
    static constexpr std::size_t kLatencyWindow = 128;
    static constexpr std::size_t kEceBins       = 10;
    static constexpr uint64_t    kBurnIn        = 30;
    static constexpr double      kPhDelta       = 0.05;
    static constexpr double      kPhLambda      = 4.0;
    static constexpr double      kDriftEAlarm   = 20.0;
    static constexpr double      kAltMargin     = 0.30;

    ModelDriftSentinel() = default;

    /* Feed one dispatch outcome. `predicted_prob` is the model's own predicted
     * probability of a P6 seal (for ECE); `latency_ms` is wall latency. */
    void observe(std::string_view provider, std::string_view model_id,
                 std::string_view task_class, bool schema_ok, bool sealed_ok,
                 double predicted_prob, double latency_ms);

    /* Deterministic snapshot of one arm. Unknown arm: has_data=false. */
    ModelFingerprint snapshot(std::string_view provider, std::string_view model_id,
                              std::string_view task_class) const;

    bool is_drifted(std::string_view provider, std::string_view model_id,
                    std::string_view task_class) const;

    /* Live arms (never above kMaxArms). */
    std::size_t tracked_arms() const;
    /* Arms replaced because the fixed table was full. */
    uint64_t evictions() const;

    /* Entire fixed footprint of the sentinel in bytes (< 1 MiB by test). */
    static std::size_t state_bytes();

    void reset();

private:
    struct Arm {
        uint64_t key_hash{0};
        uint64_t last_seen{0};
        std::array<char, kKeyChars> provider{};
        std::array<char, kKeyChars> model_id{};
        std::array<char, kKeyChars> task_class{};
        bool     used{false};

        uint64_t n{0};
        uint64_t schema_ok_count{0};
        uint64_t seal_count{0};

        double   baseline_seal{0.0};
        bool     baseline_frozen{false};

        double   ph_cum{0.0};
        double   ph_min{0.0};
        double   e_value{1.0};
        bool     drift_alarm{false};

        std::array<uint32_t, kEceBins> ece_count{};
        std::array<double, kEceBins>   ece_pred_sum{};
        std::array<double, kEceBins>   ece_actual_sum{};
        uint64_t                      ece_n{0};

        std::array<double, kLatencyWindow> latency{};
        uint32_t                          latency_pos{0};
        uint32_t                          latency_n{0};
    };

    Arm&       arm_for(std::string_view provider, std::string_view model_id,
                       std::string_view task_class, uint64_t tick);
    const Arm* find_arm(std::string_view provider, std::string_view model_id,
                        std::string_view task_class) const;

    std::array<Arm, kMaxArms> arms_{};
    uint64_t                 tick_{0};
    uint64_t                 evictions_{0};
};

} // namespace cyber::fleet
