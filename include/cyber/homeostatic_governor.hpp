#pragma once

/* ============================================================================
 * B294 - Three-timescale homeostatic governor (Plan 35 / B285 section 9-10)
 *
 *   L1 FAST (per tick, only loop that actuates):
 *     PI + back-calculation anti-windup + dead-band + dual abs/frac slew-rate
 *     clamp + HSMN Welford online scaler warmup + NaN-safe cyclic active-set
 *     CBF-QP safety shield + Stroboscopic Floquet Monodromy (F1) oscillation
 *     detector, inside a declared ViabilityBox.  Cut-wire brakes output toward
 *     the safe baseline anchor.
 *   L2 SLOW (per window):
 *     ConservativePresetBandit - UCB over PRE-DECLARED PRESET IDS ONLY.
 *     A preset is eligible only when pre-marked validated; every other id
 *     is a typed refusal.  It never writes raw gains.
 *   L3 OFFLINE (no production authority):
 *     QualityDiversityArchive - emits QdProposal values whose authority is
 *     statically Authority::None.
 *
 * Pre-tuning gate:
 *   Legacy 4-item MeasurementReceiptSet / evaluate_measurement_gate() preserved
 *   for backward compatibility; FullMeasurementReceiptSet /
 *   evaluate_full_measurement_gate() implements the full 9-point Plan 35 gate.
 *
 * WAL persistence:
 *   HomeostasisSnapshot / BanditArmSnapshot provide deterministic to_json() and
 *   fail-closed from_json() helpers matching frontier.db tables
 *   (homeostasis_ticks, preset_bandit_state).
 * ========================================================================== */

#include "cyber/pareto_governor.hpp" /* HomeostasisParams, frozen-env predicate */

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::control {

/* --------------------------------------------------------------------------
 * NaN-safe clamping & dual absolute/fractional control-step clamp
 * (std::clamp passes NaN through; safe_clamp always fails closed).
 * ------------------------------------------------------------------------ */
double safe_clamp(double value, double lo, double hi, double fallback) noexcept;

struct DualClampResult {
    double u_next{0.0};
    double du_applied{0.0};
    double limit_used{0.0};
    bool   clamped_abs{false};
    bool   clamped_frac{false};
    bool   nan_rejected{false};
};

/* Enforces min(|du|_abs, |du|_frac) where |du|_frac = frac_slew_max *
 * max(|current|, frac_ref) when frac_slew_max > 0.  Any non-finite input fails
 * closed to safe_clamp(fallback_anchor, u_min, u_max, 0.0). */
DualClampResult clamp_step_dual(double current, double target,
                                double u_min, double u_max,
                                double abs_slew_max,
                                double frac_slew_max,
                                double frac_ref,
                                double fallback_anchor) noexcept;

/* --------------------------------------------------------------------------
 * HSMN Welford online scaler with explicit warmup period (zero heap alloc).
 * Adaptive scaling stays frozen (normalize()=0, adaptive_scale()=1) until
 * count >= warmup_samples.  Non-finite samples are rejected without mutating
 * running statistics.
 * ------------------------------------------------------------------------ */
class WelfordScaler {
public:
    explicit WelfordScaler(std::size_t warmup_samples = 16,
                           double min_std = 1e-6,
                           double max_std = 1e6) noexcept;

    void   reset(std::size_t warmup_samples = 16) noexcept;
    bool   update(double x) noexcept;

    bool        warmed_up() const noexcept { return count_ >= warmup_samples_; }
    std::size_t count() const noexcept { return count_; }
    std::size_t warmup_samples() const noexcept { return warmup_samples_; }
    double      mean() const noexcept { return mean_; }
    double      variance() const noexcept;
    double      stddev() const noexcept;
    double      normalize(double x) const noexcept;
    double      adaptive_scale() const noexcept;

private:
    std::size_t warmup_samples_{16};
    double      min_std_{1e-6};
    double      max_std_{1e6};
    std::size_t count_{0};
    double      mean_{0.0};
    double      m2_{0.0};
};

/* --------------------------------------------------------------------------
 * NaN-safe cyclic active-set CBF-QP shield (zero heap alloc).
 * Adapted from syntergic_gateway/include/cyber/cbf_safety_governor.hpp:
 * projects nominal control u_nom onto box + slew + linearized barrier
 * halfspaces g[k] . u <= rhs[k] with fixed-pass cyclic projection and
 * guaranteed feasible fail-closed fallback anchor.
 * ------------------------------------------------------------------------ */
inline constexpr std::size_t kCbfMaxDim      = 8;
inline constexpr std::size_t kCbfMaxBarriers = 8;
inline constexpr int         kCbfMaxPasses   = 16;

struct CbfBarrierConstraint {
    std::array<double, kCbfMaxDim> g{};
    double                         rhs{0.0};
    double                         h_value{0.0}; /* >= 0 when barrier is satisfied */
};

struct CbfQpResult {
    std::array<double, kCbfMaxDim> u_safe{};
    std::size_t                    dim{0};
    std::uint8_t                   active_barrier_mask{0};
    double                         intervention_norm{0.0};
    bool                           hard_refusal{false};
    bool                           qp_converged{true};
    bool                           nan_rejected{false};
    bool                           used_fallback{false};
    const char*                    reason{"OK"};
};

class CbfQpShield {
public:
    CbfQpShield() noexcept = default;

    CbfQpResult filter(const std::array<double, kCbfMaxDim>& u_nom,
                       std::size_t dim,
                       const std::array<double, kCbfMaxDim>& u_min,
                       const std::array<double, kCbfMaxDim>& u_max,
                       const std::array<double, kCbfMaxDim>& slew_max,
                       const std::array<double, kCbfMaxDim>& prev_u,
                       const std::array<double, kCbfMaxDim>& safe_anchor,
                       const CbfBarrierConstraint* barriers,
                       std::size_t num_barriers) const noexcept;

    /* Convenience 1-D shield used on the L1 FastPiController hot path. */
    CbfQpResult filter_scalar(double u_nom, double u_min, double u_max,
                              double slew_max, double prev_u, double safe_anchor,
                              const CbfBarrierConstraint* barriers = nullptr,
                              std::size_t num_barriers = 0) const noexcept;
};

/* --------------------------------------------------------------------------
 * Stroboscopic Floquet Monodromy oscillation detector (F1, arXiv:2611.34901).
 * Classical operator stability diagnostic over bounded parameters:
 *   state dim d <= 16, sliding window W <= 64, candidate periods T in {2,3,4}.
 * Ridge-regularized monodromy matrix:
 *   M_T = X^{(+T)} X^{(0)T} (X^{(0)} X^{(0)T} + lambda I)^{-1}
 * Finite-time Lyapunov exponent:
 *   lambda_1 = (1/T) ln max |mu_j|
 * Detects:
 *   - Flip 2-cycles (|mu + 1| < delta on M_1 or M_T)
 *   - Neimark-Sacker drift (complex conjugate pair |mu| >= 1 - delta, |Im(mu)| > eps)
 *   - Instability (rho(M_T) > 1 + delta for k_consec >= consec_required)
 * Zero heap allocation; all working storage lives on the object/stack.
 * ------------------------------------------------------------------------ */
inline constexpr std::size_t kFloquetMaxDim    = 16;
inline constexpr std::size_t kFloquetMaxWindow = 64;

enum class FloquetMode : std::uint8_t {
    Benign = 0,
    InsufficientData,
    FlipCycle,
    NeimarkSacker,
    Instability,
    InvalidConfig,
    NonFiniteInput,
};

const char* floquet_mode_name(FloquetMode mode) noexcept;

struct FloquetConfig {
    std::size_t state_dim{2};          /* 1 <= state_dim <= 16 */
    std::size_t window{32};            /* 6 <= window <= 64 */
    double      ridge_lambda{1e-4};    /* Tikhonov ridge lambda > 0 */
    double      delta{0.05};           /* stability / flip tolerance */
    double      neimark_imag_eps{1e-3};/* min |Im(mu)| for Neimark-Sacker */
    std::size_t consec_required{3};    /* consecutive hits before trip */
    double      min_signal_range{1e-6};/* ignore flat/equilibrium noise */
};

struct FloquetVerdict {
    FloquetMode mode{FloquetMode::InsufficientData};
    bool        trip{false};               /* true => FLOQUET_OSCILLATION_TRIP */
    bool        flip_detected{false};
    bool        neimark_sacker{false};
    bool        instability_detected{false};
    bool        nan_rejected{false};
    std::size_t period{0};                 /* triggering period (1,2,3,4) */
    std::size_t consecutive_hits{0};
    double      spectral_radius{0.0};      /* rho(M_T) */
    double      lyapunov_exponent{0.0};    /* (1/T) ln max |mu_j| */
    double      leading_real{0.0};
    double      leading_imag{0.0};
    const char* flag{""};                  /* "" or "FLOQUET_OSCILLATION_TRIP" */
    const char* reason{"NODATA:floquet-warmup"};
};

class FloquetMonodromyDetector {
public:
    explicit FloquetMonodromyDetector(FloquetConfig config = FloquetConfig{}) noexcept;

    void reset() noexcept;
    bool config_valid() const noexcept { return valid_; }
    const FloquetConfig& config() const noexcept { return config_; }
    std::size_t sample_count() const noexcept { return count_; }
    std::size_t consecutive_hits() const noexcept { return consec_hits_; }
    bool tripped() const noexcept { return tripped_; }

    /* Push one state vector of length `dim` (must match config_.state_dim). */
    FloquetVerdict push(const double* state, std::size_t dim) noexcept;

    /* Convenience 2-D push (e.g., error & delta-control). */
    FloquetVerdict push_pair(double x0, double x1) noexcept;

private:
    FloquetConfig config_{};
    bool          valid_{false};
    std::array<std::array<double, kFloquetMaxDim>, kFloquetMaxWindow> ring_{};
    std::size_t   head_{0};
    std::size_t   count_{0};
    std::size_t   consec_hits_{0};
    bool          tripped_{false};
};

/* --------------------------------------------------------------------------
 * Viability box (B285 section 9): axis-aligned limits on MEASURED signals.
 * A NaN axis is missing data (NODATA), never a zero and never a pass.
 * ------------------------------------------------------------------------ */
struct ViabilityLimits {
    double queue_max{1000.0};
    double p95_latency_max{500.0};
    double error_rate_max{0.05};
    double cpu_fraction_max{0.95};
    double wal_lag_max{1000.0};
    double cost_max{1.0e9};
};

struct ViabilitySample {
    double queue_depth{0.0};
    double p95_latency{0.0};
    double error_rate{0.0};
    double cpu_fraction{0.0};
    double wal_lag{0.0};
    double cost_spent{0.0};
};

enum class ViabilityStatus : std::uint8_t { Inside = 0, Breach, NoData };

struct ViabilityVerdict {
    ViabilityStatus status{ViabilityStatus::Inside};
    std::string     axis;   /* breached/missing axis name, "" when inside */
    double          value{0.0};
    double          limit{0.0};
    std::string     reason; /* "" | "RED:viability-breach:<axis>" |
                               "NODATA:viability-missing:<axis>" */
    bool inside() const noexcept { return status == ViabilityStatus::Inside; }
};

ViabilityVerdict check_viability(const ViabilityLimits& limits,
                                 const ViabilitySample& sample) noexcept;

/* --------------------------------------------------------------------------
 * Measurement gate (Plan 35 section 2).
 * Legacy 4-item gate preserved for existing callers; Full 9-point gate
 * enforces all 9 mandatory pre-tuning measurements.
 * ------------------------------------------------------------------------ */
struct MeasurementReceiptSet {
    std::string noise_floor;          /* receipt sha: sensor noise floor */
    std::string loop_delay;           /* receipt sha: measured loop delay */
    std::string saturation_fraction;  /* receipt sha: baseline sat fraction */
    std::string baseline_trajectory;  /* receipt sha: baseline run trace */
};

struct FullMeasurementReceiptSet {
    std::string sensor_calibration;   /* 1. freshness, calibration, metric SHA-256 */
    std::string baseline_trajectory;  /* 2. frozen baseline run (>= N ticks) */
    std::string actuator_step_probe;  /* 3. gain g_hat sign & magnitude */
    std::string loop_delay;           /* 4. measured loop delay d_hat */
    std::string saturation_fraction;  /* 5. baseline saturation fraction */
    std::string judge_independence;   /* 6. producer_plane != judge_plane */
    std::string signed_viability_box; /* 7. signed budgets & viability box K */
    std::string cut_wire_exercised;   /* 8. cut-wire exercised in this build */
    std::string deterministic_replay; /* 9. deterministic replayability verified */

    MeasurementReceiptSet to_legacy_4() const;
};

struct MeasurementGateVerdict {
    bool                     tuning_enabled{false};
    std::vector<std::string> missing; /* named items, canonical order */
    std::string              reason;  /* "" | "NODATA:measurement-gate-missing:<csv>" */
};

/* Canonical required-item names, in the order `missing` reports them. */
extern const std::array<std::string_view, 4> kMeasurementGateItems;
extern const std::array<std::string_view, 9> kFullMeasurementGateItems;

MeasurementGateVerdict evaluate_measurement_gate(const MeasurementReceiptSet& receipts);
MeasurementGateVerdict evaluate_full_measurement_gate(
    const FullMeasurementReceiptSet& receipts);

/* --------------------------------------------------------------------------
 * L1 fast loop: scalar PI + anti-windup + Welford + dual clamp + CBF-QP +
 * Floquet monodromy watchdog.
 * ------------------------------------------------------------------------ */
struct PiConfig {
    double kp{0.5};
    double ki{0.05};
    double dt{1.0};
    double tracking_time_constant{1.0}; /* Tt: back-calculation rate; <=0 selects
                                           conditional integration instead */
    double u_min{0.0};
    double u_max{64.0};
    double u_base{8.0};                 /* safe default / brake target */
    double slew_max{4.0};               /* max absolute |du| per tick */
    double slew_frac_max{0.0};          /* max fractional |du| per tick (0 = disabled) */
    double slew_frac_ref{1.0};          /* min scale floor for fractional clamp */
    double deadband{0.05};              /* |e| inside this band => e_eff = 0 */
    double integral_min{-64.0};
    double integral_max{64.0};
    bool   enabled{true};               /* false = cut-wire */
    ViabilityLimits box{};
    std::size_t oscillation_window{24};
    std::size_t oscillation_trip_threshold{6}; /* sign flips in BOTH e and du */
    /* HSMN Welford online scaler */
    bool        enable_welford_scaling{false}; /* freeze gain scaling until warmed up */
    std::size_t welford_warmup_samples{16};
    /* Floquet monodromy watchdog (F1, arXiv:2611.34901) */
    bool          enable_floquet_watchdog{true};
    FloquetConfig floquet{};
};

struct PiReceipt {
    std::size_t tick{0};
    double      measured{0.0};
    double      setpoint{0.0};
    double      error{0.0};
    double      integral{0.0};
    double      u_desired{0.0}; /* pre-saturation PI demand */
    double      u_applied{0.0}; /* after CBF-QP + box + dual slew + braking */
    bool        saturated{false};
    bool        slew_limited{false};
    bool        slew_frac_limited{false};
    bool        deadband_hold{false};
    bool        applied{false}; /* true only when the PI tuning move applied */
    bool        cut_wire{false};
    bool        cbf_braked{false};
    bool        floquet_trip{false};
    double      floquet_lyapunov{0.0};
    double      floquet_spectral_radius{0.0};
    std::size_t floquet_period{0};
    double      energy_v{0.0};
    std::string reason;         /* typed, see step() */
    std::string receipt_sha256;
};

class FastPiController {
public:
    static constexpr std::size_t kSignHistoryCap = 128;

    explicit FastPiController(PiConfig config = PiConfig{});

    /* Legacy 4-item gate setter. */
    void set_measurement_receipts(MeasurementReceiptSet receipts);
    const MeasurementReceiptSet& measurement_receipts() const noexcept { return gate_receipts_; }

    /* Full 9-point pre-tuning gate setter (takes precedence once set). */
    void set_full_measurement_receipts(FullMeasurementReceiptSet receipts);
    const std::optional<FullMeasurementReceiptSet>& full_measurement_receipts() const noexcept {
        return full_gate_receipts_;
    }
    bool using_full_9point_gate() const noexcept { return full_gate_receipts_.has_value(); }

    MeasurementGateVerdict measurement_gate() const;

    /* One tick.  Internal control state (sign buffers, Welford, CBF-QP,
     * Floquet) performs zero heap allocations. */
    PiReceipt step(double measured, double setpoint, const ViabilitySample& sample);

    /* L2 application point: gains clamped to finite, non-negative values. */
    void set_gains(double kp, double ki) noexcept;
    void trip_cut_wire(std::string reason);
    bool clear_cut_wire(const MeasurementReceiptSet& receipts);
    bool clear_cut_wire(const FullMeasurementReceiptSet& receipts);

    double output() const noexcept { return u_prev_; }
    double integral() const noexcept { return integral_; }
    double last_energy_v() const noexcept { return last_energy_v_; }
    double allostatic_load() const noexcept { return allostatic_load_; }
    std::size_t tick_count() const noexcept { return tick_; }
    bool   cut_wire_tripped() const noexcept { return cut_wire_; }
    const PiConfig& config() const noexcept { return config_; }
    const WelfordScaler& scaler() const noexcept { return scaler_; }
    const FloquetMonodromyDetector& floquet() const noexcept { return floquet_; }

private:
    struct SignRing {
        std::array<int, kSignHistoryCap> data{};
        std::size_t                      head{0};
        std::size_t                      count{0};
        void clear() noexcept { head = 0; count = 0; }
        void push(int s, std::size_t max_window) noexcept;
        std::size_t count_flips() const noexcept;
    };

    PiConfig                                  config_;
    MeasurementReceiptSet                     gate_receipts_;
    std::optional<FullMeasurementReceiptSet>  full_gate_receipts_;
    double                                    integral_{0.0};
    double                                    u_prev_{0.0};
    double                                    last_energy_v_{0.0};
    double                                    allostatic_load_{0.0};
    std::size_t                               tick_{0};
    bool                                      cut_wire_{false};
    std::string                               cut_wire_reason_;
    SignRing                                  error_signs_{};
    SignRing                                  du_signs_{};
    WelfordScaler                             scaler_;
    CbfQpShield                               cbf_shield_{};
    FloquetMonodromyDetector                  floquet_;
};

/* --------------------------------------------------------------------------
 * L2 slow loop: conservative UCB bandit over validated presets only.
 * ------------------------------------------------------------------------ */
struct Preset {
    std::string id;
    double      kp{0.0};
    double      ki{0.0};
    bool        validated{false}; /* pre-marked; the ONLY eligibility key */
};

struct BanditSelection {
    bool        ok{false};
    std::string preset_id;
    double      score{0.0};
    std::string reason; /* "" | "REFUSE:unvalidated-preset:<id>" |
                           "REFUSE:unknown-preset:<id>" |
                           "NODATA:no-validated-preset" |
                           "CONSERVATIVE:baseline-floor" (ok, baseline forced) */
};

struct BanditConfig {
    std::uint64_t seed{42};            /* stored; UCB itself is deterministic */
    double        exploration_c{1.4142135623730951}; /* sqrt(2) */
    double        safety_epsilon{0.05};              /* CLUCB-style slack */
    std::string   baseline_id;         /* "" = first declared preset */
};

struct BanditArmSnapshot {
    std::string preset_id;
    double      kp{0.0};
    double      ki{0.0};
    bool        validated{false};
    std::size_t pulls{0};
    double      cum_reward{0.0};
    std::string validated_sha256;
    bool        active{true};
};

class ConservativePresetBandit {
public:
    ConservativePresetBandit(std::vector<Preset> presets, BanditConfig config = BanditConfig{});

    BanditSelection select() const;
    BanditSelection select_preset(std::string_view id) const;
    bool record_reward(std::string_view id, double reward, std::string* refusal = nullptr);

    std::size_t        pulls(std::string_view id) const;
    double             mean_reward(std::string_view id) const; /* NaN when unpulled/unknown */
    const Preset*      find(std::string_view id) const noexcept;
    std::size_t        preset_count() const noexcept { return arms_.size(); }
    const std::string& last_refusal() const noexcept { return last_refusal_; }

    /* WAL persistence helpers matching `preset_bandit_state` table. */
    std::vector<BanditArmSnapshot> export_state() const;
    bool restore_state(const std::vector<BanditArmSnapshot>& snapshot);

private:
    struct Arm { Preset preset; std::size_t pulls{0}; double reward_sum{0.0}; };
    std::vector<Arm> arms_;
    BanditConfig     config_;
    std::size_t      total_pulls_{0};
    double           cumulative_reward_{0.0};
    std::string      last_refusal_;
};

/* --------------------------------------------------------------------------
 * L3 offline archive: proposals only, authority statically NONE.
 * ------------------------------------------------------------------------ */
enum class ProposalAuthority : std::uint8_t { None = 0 };

struct QdProposal {
    std::string       id;
    HomeostasisParams candidate{};             /* proposed knob values (data) */
    double            kp{0.0};                 /* proposed preset gains (data) */
    double            ki{0.0};
    std::array<double, 2> behavior_descriptor{0.0, 0.0}; /* normalized [0,1]^2 */
    double            fitness{0.0};            /* offline fitness receipt value */
    ProposalAuthority authority{ProposalAuthority::None};

    bool production_authorized() const noexcept { return false; }
};

class QualityDiversityArchive {
public:
    explicit QualityDiversityArchive(std::size_t cells_per_axis = 8);

    bool add_candidate(const QdProposal& proposal);
    QdProposal mutate(const QdProposal& elite, std::uint64_t seed,
                      std::string_view child_id) const;

    std::optional<QdProposal> best_proposal() const;
    std::optional<QdProposal> elite_at(std::size_t cell_x, std::size_t cell_y) const;
    std::size_t               occupied_cells() const noexcept { return occupied_; }
    std::size_t               cells_per_axis() const noexcept { return cells_; }

private:
    std::size_t             cell_index(const QdProposal& p) const noexcept;
    std::size_t             cells_;
    std::vector<QdProposal> elites_;
    std::vector<char>       occupied_flags_;
    std::size_t             occupied_{0};
};

Preset preset_from_qd_proposal(const QdProposal& proposal, bool independently_validated);

/* --------------------------------------------------------------------------
 * WAL snapshot serialization matching frontier.db `homeostasis_ticks` and
 * `preset_bandit_state` tables (replaces `.homeostasis.jsonl` sidecar).
 * ------------------------------------------------------------------------ */
struct HomeostasisSnapshot {
    std::uint64_t tick_id{0};
    std::uint64_t cycle_id{0};
    std::string   head_sha;
    double        measured{0.0};
    double        setpoint{0.0};
    double        error{0.0};
    double        integral{0.0};
    double        u_desired{0.0};
    double        u_applied{0.0};
    double        kp{0.0};
    double        ki{0.0};
    std::string   preset_id;
    bool          cbf_braked{false};
    bool          cut_wire{false};
    bool          floquet_trip{false};
    double        floquet_lyapunov{0.0};
    double        floquet_spectral_radius{0.0};
    double        energy_v{0.0};
    double        energy_v_prev{0.0};
    double        allostatic_load{0.0};
    std::string   guard_status;
    std::string   receipt_sha256;
    std::string   ts_utc;
    bool          gate_9point_complete{false};
    double        welford_mean{0.0};
    double        welford_stddev{0.0};
    std::size_t   welford_count{0};
    std::vector<BanditArmSnapshot> bandit_arms;

    std::string to_json() const;
    static bool from_json(std::string_view json, HomeostasisSnapshot& out,
                          std::string* err = nullptr);
};

/* --------------------------------------------------------------------------
 * Facade: the three loops with separated authorities in one object.
 * ------------------------------------------------------------------------ */
class HomeostaticGovernor {
public:
    HomeostaticGovernor(FastPiController fast, ConservativePresetBandit bandit,
                        QualityDiversityArchive archive);

    PiReceipt       tick(double measured, double setpoint, const ViabilitySample& sample);
    BanditSelection choose_preset() const;
    bool            apply_selected_preset(const BanditSelection& selection);
    std::optional<QdProposal> qd_best() const;

    HomeostasisSnapshot snapshot(std::uint64_t cycle_id = 0,
                                 std::string_view head_sha = {},
                                 std::string_view ts_utc = {}) const;

    FastPiController&         fast() noexcept { return fast_; }
    const FastPiController&   fast() const noexcept { return fast_; }
    ConservativePresetBandit& bandit() noexcept { return bandit_; }
    const ConservativePresetBandit& bandit() const noexcept { return bandit_; }
    QualityDiversityArchive&  archive() noexcept { return archive_; }
    const QualityDiversityArchive& archive() const noexcept { return archive_; }

private:
    FastPiController         fast_;
    ConservativePresetBandit bandit_;
    QualityDiversityArchive  archive_;
    PiReceipt                last_receipt_{};
    double                   prev_energy_v_{0.0};
    std::string              active_preset_id_;
};

} // namespace cyber::control
