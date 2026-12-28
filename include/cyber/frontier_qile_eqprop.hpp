#pragma once

/* ============================================================================
 * Plan 31 Wave 12, lane P31-L12.5 (E11, CW_31_31, Appendix O.3):
 * reopened local-plasticity QILE copy-ring, Equilibrium Propagation and the
 * honest Learning Ladder L0-L4.
 *
 * This is classical CPU mathematics (bounded ring buffers, a tanh recurrent
 * predictor, a projected local weight update and a measurement classifier).
 * No quantum speedup is claimed and no physical process is asserted.
 *
 * Three separable pieces, each with its own receipt:
 *
 *   1. ExactCopyRing - a bounded store of exact payloads. Recall is exact or
 *      typed absent; it never returns another key's payload on a collision.
 *      Its needle-survival curve is measured and compared against the
 *      published exponential recall law
 *
 *          P_exact(D; K) = exp(-a D / K)          (Tessera-NX, Plan 30 Q11)
 *
 *      For the UniformReplace policy the exact expectation is
 *      (1 - 1/K)^D = exp(-a_eff D / K) with a_eff = -K ln(1 - 1/K) -> 1, so the
 *      published shape is reproduced with a = 1 for large K; the published
 *      empirical a = 3.63 from the source corpus is exposed but NOT claimed to
 *      be reproduced here. The Fifo policy is the hard capacity cliff.
 *
 *   2. Equilibrium Propagation - free phase vs nudged phase settling of
 *      s <- tanh(W s + x + beta * target), the local update
 *
 *          dW_ij = (eta / beta) (s_n_i s_n_j - s_f_i s_f_j)
 *
 *      and a Lyapunov/BIBO projection. With V(s) = 1/2 ||s||^2:
 *      ||F(s)|| <= ||W||_2 ||s|| + ||x||, tanh is 1-Lipschitz, so projecting
 *      ||W||_F <= rho < 1 makes the unforced map a strict contraction
 *      (V(F(s)) <= rho^2 V(s)) while |s_i| <= 1 bounds the output for any
 *      bounded input. Every update is element-wise clamped and then
 *      Frobenius-projected, so the bound holds by construction.
 *
 *   3. Learning Ladder L0-L4 - a classifier over measurements, not a claim.
 *      L0 is retrieval and is NEVER called learning. L2 requires a bare-model
 *      holdout bpb gain against a frozen control of at least the pre-set
 *      SESOI. Missing evidence is typed NODATA, never promoted.
 *
 * Lane P31-E11EXT extends the same file (the copy-ring, EqProp and ladder
 * behaviour above stays bit-identical) with two more classical CPU pieces:
 *
 *   4. Kanerva Sparse Distributed Memory - m random hard locations in
 *      {0,1}^n, Hamming-radius activation and ±1 integer counters. The
 *      mean-field recall law is derived from the address geometry and checked
 *      against measurement, including the capacity collapse.
 *
 *   5. 3-timescale Echo State Network + Recursive Least Squares readout -
 *      three leaky timescales over a spectral-radius-scaled reservoir, an RLS
 *      readout with a forgetting factor and a Lyapunov/BIBO output bound. Its
 *      evidence is tagged on the same L0-L4 ladder; a non-contractive
 *      reservoir is rejected, never run.
 * ========================================================================== */

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "cyber/capability.hpp"

namespace cyber::frontier {

/* ------------------------------------------------------------------------ */
/* Copy-ring recall law                                                     */
/* ------------------------------------------------------------------------ */

/* Decay of the analytic bounded-ring law: a_eff = -K ln(1 - 1/K) -> 1. */
inline constexpr double kCopyRingLawDecay = 1.0;

/* Empirical decay fitted by Tessera-NX on its own corpus (Plan 30 Q11). Exposed
 * for comparison only: this lane does not have that corpus and does not claim
 * to reproduce it. */
inline constexpr double kTesseraPublishedDecay = 3.63;

inline constexpr std::size_t kCopyRingDefaultCapacity = 256;

enum class CopyRingPolicy : std::uint8_t {
    UniformReplace = 0, /* hash slot replacement: (1 - 1/K)^D survival      */
    Fifo           = 1, /* oldest-first eviction: hard cliff at D = K        */
};

/* Published exponential recall law P_exact(D; K) = exp(-a D / K). */
double copy_ring_recall_law(double distance_over_capacity,
                            double decay_a = kCopyRingLawDecay) noexcept;

/* Exact needle-survival expectation of a policy, no approximation:
 *   UniformReplace: (1 - 1/K)^D
 *   Fifo:            D < K ? 1 : 0
 * D is the number of intervening writes, K the capacity. */
double copy_ring_analytic_recall(double distance, std::size_t capacity,
                                 CopyRingPolicy policy = CopyRingPolicy::UniformReplace) noexcept;

/*
 * Bounded exact copy-ring.
 *
 * UniformReplace stores an entry in slot mix64(key) % K. Fifo keeps insertion
 * order and evicts the oldest entry. A key that is present returns its exact
 * payload; a key that was evicted returns nullopt. On a slot collision the old
 * key is evicted - recall never returns the colliding key's payload, so a
 * miss is always a miss and never a silent corruption.
 */
class ExactCopyRing {
public:
    explicit ExactCopyRing(
        std::size_t capacity = kCopyRingDefaultCapacity,
        CopyRingPolicy policy = CopyRingPolicy::UniformReplace);

    /* Inserts or updates `key`. Returns false only for a zero capacity. */
    bool write(std::uint64_t key, std::string payload);

    std::optional<std::string> recall_exact(std::uint64_t key) const;
    bool contains(std::uint64_t key) const;

    /* Published law for this ring's capacity: exp(-a * distance / K). The
     * distance is in intervening writes; K is the capacity. */
    double predicted_exact_recall(double distance,
                                  double decay_a = kCopyRingLawDecay) const noexcept {
        const double k = static_cast<double>(capacity_ > 0 ? capacity_ : 1);
        return copy_ring_recall_law(distance / k, decay_a);
    }

    std::size_t capacity() const noexcept { return capacity_; }
    std::size_t size() const noexcept { return size_; }
    std::uint64_t writes() const noexcept { return writes_; }
    std::uint64_t evictions() const noexcept { return evictions_; }
    CopyRingPolicy policy() const noexcept { return policy_; }

private:
    struct Entry {
        std::uint64_t key = 0;
        std::string   payload;
        bool          occupied = false;
    };

    std::size_t slot_of(std::uint64_t key) const noexcept;
    std::size_t find_fifo(std::uint64_t key) const noexcept;

    std::size_t    capacity_ = 0;
    CopyRingPolicy policy_ = CopyRingPolicy::UniformReplace;
    std::vector<Entry> entries_;
    std::size_t    head_ = 0;
    std::size_t    size_ = 0;
    std::uint64_t  writes_ = 0;
    std::uint64_t  evictions_ = 0;
};

/* One measured point of the recall curve. `predicted` is the published law at
 * a = kCopyRingLawDecay, `analytic` is the exact policy expectation. */
struct CopyRingRecallPoint {
    double   distance_over_capacity = 0.0;
    double   measured = 0.0;
    double   predicted = 0.0;
    double   analytic = 0.0;
    double   control_measured = 0.0; /* unbounded hash map, must stay 1.0 */
    std::uint32_t trials = 0;
};

struct CopyRingRecallCurve {
    std::vector<CopyRingRecallPoint> points;
    double max_abs_error_vs_law = 0.0;
    double max_abs_error_vs_analytic = 0.0;
    bool   collapses_past_capacity = false; /* measured(D=0) ~ 1 and measured(max D) ~ 0 */
    bool   unbounded_control_recalls = false;
};

/*
 * Deterministic measurement: for every distance D and trial t, write one
 * needle, then D distractors, then attempt exact recall. The unbounded control
 * repeats the same stream in an std::unordered_map so a collapse can only be
 * attributed to the bounded ring.
 */
CopyRingRecallCurve measure_copy_ring_recall(
    std::size_t capacity, const std::vector<std::uint32_t>& distances,
    std::uint32_t trials, std::uint64_t seed,
    CopyRingPolicy policy = CopyRingPolicy::UniformReplace);

/* ------------------------------------------------------------------------ */
/* Equilibrium Propagation                                                  */
/* ------------------------------------------------------------------------ */

inline constexpr float kEqPropDefaultBiboRadius = 0.95f;
inline constexpr float kEqPropDefaultWeightClamp = 4.0f;

struct EqPropConfig {
    std::uint32_t n = 0;
    float   eta = 0.05f;
    float   beta = 0.1f;
    float   bibo_radius = kEqPropDefaultBiboRadius;
    float   weight_clamp = kEqPropDefaultWeightClamp;
    std::uint32_t settle_steps = 32;
};

struct EqPropPhase {
    std::vector<float> state;
    double lyapunov = 0.0; /* V(s) = 1/2 ||s||^2                        */
    double energy = 0.0;   /* Hopfield/EP energy (reported, not a bound) */
    bool   finite = true;
    bool   bounded = true; /* |s_i| <= 1                                */
};

/*
 * Settles s <- tanh(W s + x + beta * target) for `steps` steps (row-major W,
 * n x n). `init` may seed the state (e.g. the free phase seeds the nudged
 * phase). beta = 0 is the free phase; beta > 0 with a target is the nudged
 * phase. Null x/target/init are treated as zero.
 */
EqPropPhase eqprop_settle(const float* w, const float* x, std::uint32_t n,
                          std::uint32_t steps, float beta = 0.0f,
                          const float* target = nullptr,
                          const float* init = nullptr);

struct EqPropUpdateReport {
    double delta_norm = 0.0;
    double weight_frobenius = 0.0;
    double weight_spectral_estimate = 0.0;
    bool   elementwise_clamped = false;
    bool   spectral_projected = false;
    bool   finite = true; /* false if an input/update overflowed (W stays finite) */
    bool   bibo_ok = false;
};

/*
 * dW_ij = (eta / max(beta, 1e-4)) (s_n_i s_n_j - s_f_i s_f_j), then
 * element-wise clamp to +/- weight_clamp and Frobenius projection to
 * bibo_radius. A non-finite intermediate is reported (finite = false) and
 * written as 0, so W can never become NaN/Inf.
 */
EqPropUpdateReport eqprop_local_update(float* w, std::uint32_t n,
                                       const float* s_free, const float* s_nudged,
                                       const EqPropConfig& config);

/* Power-iteration estimate of ||W||_2 (deterministic start vector). */
double eqprop_spectral_norm_estimate(const float* w, std::uint32_t n,
                                    std::uint32_t iterations = 32) noexcept;

double eqprop_frobenius_norm(const float* w, std::uint32_t n) noexcept;

/* V(s) = 1/2 ||s||^2. */
double eqprop_lyapunov_energy(const float* s, std::uint32_t n) noexcept;

/* E(s) = -1/2 s^T W s - x^T s + sum_i 1/2[(1+s_i)ln(1+s_i)+(1-s_i)ln(1-s_i)].
 * Stationary exactly at s = tanh(W s + x). Reported only. */
double eqprop_hopfield_energy(const float* w, const float* x, const float* s,
                             std::uint32_t n) noexcept;

/* ------------------------------------------------------------------------ */
/* Kanerva Sparse Distributed Memory (SDM)                                   */
/* ------------------------------------------------------------------------ */

inline constexpr std::uint32_t kSdmDefaultAddressBits = 128;
inline constexpr std::uint32_t kSdmDefaultDataBits    = 32;
inline constexpr std::uint32_t kSdmDefaultLocations   = 256;
inline constexpr std::int32_t  kSdmDefaultCounterClamp = 32767;
inline constexpr double       kSdmDefaultActivation   = 8.0;

/* Hamming distance over a word array (least-significant bit of word 0 is bit 0). */
std::uint32_t sdm_hamming_distance(const std::uint64_t* a, const std::uint64_t* b,
                                  std::uint32_t words) noexcept;

/* Exact P(Bin(n, 1/2) <= r): the probability that a uniformly random address
 * lies within Hamming radius r of a fixed address. */
double sdm_activation_probability(std::uint32_t address_bits,
                                  std::uint32_t radius) noexcept;

/* Expected number of activated hard locations: m * P(Bin(n,1/2) <= r). */
double sdm_expected_activation(std::uint32_t locations, std::uint32_t address_bits,
                              std::uint32_t radius) noexcept;

/* Smallest radius whose expected activation is >= target (deterministic scan;
 * returns address_bits when even the full ball is below target). */
std::uint32_t sdm_radius_for_activation(std::uint32_t locations,
                                       std::uint32_t address_bits,
                                       double target_activation) noexcept;

/* Mean-field bit error and exact-word recall for one pattern written once and
 * probed at its exact address with `stored` patterns in the memory:
 *
 *   p        = P(Bin(n,1/2) <= r),  lambda = m p
 *   signal   = lambda
 *   variance = lambda (stored - 1) p
 *   e_bit    = Phi(-signal / sqrt(variance))
 *   P_exact  = (1 - e_bit)^d
 *
 * These are PREDICTIONS from the address geometry, never measurements, and
 * they never hide the capacity cliff: as `stored` grows the recall collapses. */
double sdm_predicted_bit_error(std::uint32_t stored_patterns,
                               std::uint32_t locations, std::uint32_t address_bits,
                               std::uint32_t radius) noexcept;
double sdm_predicted_recall(std::uint32_t stored_patterns, std::uint32_t locations,
                            std::uint32_t address_bits, std::uint32_t radius,
                            std::uint32_t data_bits) noexcept;

struct SdmConfig {
    std::uint32_t address_bits   = kSdmDefaultAddressBits;
    std::uint32_t data_bits      = kSdmDefaultDataBits;
    std::uint32_t locations      = kSdmDefaultLocations;
    std::uint32_t hamming_radius = 0; /* 0 => kSdmDefaultActivation */
    std::int32_t  counter_clamp  = kSdmDefaultCounterClamp;
    std::uint64_t seed           = 0x5D3A11ULL;
};

/*
 * Kanerva SDM: m random hard locations in {0,1}^n and integer counters over d
 * data bits. write adds +1/-1 to every counter of every activated location;
 * read thresholds the summed counters at zero (a tie reads 0). Both return the
 * number of activated locations, so a write that activates nothing is counted
 * in write_misses() - it is never silently stored. Buffers are word arrays:
 * address_words = ceil(n/64), data_words = ceil(d/64).
 */
class KanervaSdm {
public:
    explicit KanervaSdm(const SdmConfig& config = SdmConfig{});

    bool valid() const noexcept { return valid_; }
    const char* nodata_reason() const noexcept { return nodata_.c_str(); }

    std::uint32_t write(const std::uint64_t* address, const std::uint64_t* data);
    std::uint32_t read(const std::uint64_t* address, std::uint64_t* data_out) const;
    std::uint32_t activation_count(const std::uint64_t* address) const;

    double expected_activation() const noexcept;
    double saturation_fraction() const noexcept; /* |counter| == clamp */
    std::uint64_t writes() const noexcept { return writes_; }
    std::uint64_t write_misses() const noexcept { return write_misses_; }
    std::uint32_t address_words() const noexcept { return address_words_; }
    std::uint32_t data_words() const noexcept { return data_words_; }
    std::uint32_t effective_radius() const noexcept { return radius_; }
    const SdmConfig& config() const noexcept { return config_; }

private:
    SdmConfig config_{};
    std::vector<std::uint64_t> addresses_;
    std::vector<std::int32_t> counters_;
    std::uint32_t address_words_ = 0;
    std::uint32_t data_words_ = 0;
    std::uint32_t radius_ = 0;
    std::uint64_t writes_ = 0;
    std::uint64_t write_misses_ = 0;
    bool valid_ = false;
    std::string nodata_;
};

/* One measured point of the SDM recall curve. `predicted` is the mean-field
 * law above; `measured` is the fraction of exact data-word recalls. */
struct SdmRecallPoint {
    std::uint32_t stored_patterns = 0;
    double measured = 0.0;
    double predicted = 0.0;
    double measured_bit_error = 0.0;
    double predicted_bit_error = 0.0;
    double mean_activation = 0.0;
    std::uint32_t trials = 0;
};

struct SdmRecallCurve {
    std::vector<SdmRecallPoint> points;
    double max_abs_error = 0.0;
    double max_activation_relative_error = 0.0;
    bool   collapses_past_capacity = false; /* first measured > 0.99, last < 0.05 */
    double measured_half_recall_load = 0.0; /* interpolated in log2(P); 0 = uncrossed */
    double predicted_half_recall_load = 0.0;
};

/*
 * Deterministic measurement: for every load P and trial, build a fresh SDM,
 * write P random (address, data) patterns, then probe each pattern at its exact
 * address. A hit requires the whole data word to match, so a hit is never a
 * colliding key's payload. The half-recall capacity is the load where recall
 * crosses 0.5 (geometric interpolation), measured and predicted.
 */
SdmRecallCurve measure_sdm_recall(const SdmConfig& config,
                                  const std::vector<std::uint32_t>& loads,
                                  std::uint32_t trials, std::uint64_t seed);

/* ------------------------------------------------------------------------ */
/* Learning Ladder L0-L4                                                    */
/* ------------------------------------------------------------------------ */

enum class LearningLadderLevel : std::uint8_t {
    L0_Retrieval      = 0, /* exact recall / needle retrieval - NOT learning */
    L1_Plasticity     = 1, /* weights or train loss moved - NOT learning yet */
    L2_Holdout        = 2, /* bare-model holdout bpb gain vs frozen control  */
    L3_Transfer       = 3, /* L2 gain transfers to a second task holdout     */
    L4_Metacognitive  = 4, /* L3 plus a self-tuning gain over its control    */
};

const char* learning_ladder_level_name(LearningLadderLevel level) noexcept;

/* Learning begins at L2; L0 and L1 are never called learning. */
inline constexpr bool ladder_level_is_learning(LearningLadderLevel level) noexcept {
    return static_cast<std::uint8_t>(level) >=
           static_cast<std::uint8_t>(LearningLadderLevel::L2_Holdout);
}

/*
 * Measurements handed to the classifier. `holdout_bpb_*` are bits-per-byte on
 * the SAME held-out bytes: `frozen_control` is the bare model with no
 * plasticity, `candidate` is the model after the local update. A positive
 * gain is frozen - candidate.
 */
struct LadderMeasurement {
    double retrieval_accuracy_gain = 0.0;
    double train_bpb_before = 0.0;
    double train_bpb_after = 0.0;
    bool   has_bare_model_holdout = false;
    double holdout_bpb_frozen_control = 0.0;
    double holdout_bpb_candidate = 0.0;
    bool   has_second_task_holdout = false;
    double transfer_holdout_gain = 0.0;
    bool   meta_control_present = false;
    double meta_gain_over_control = 0.0;
    double l2_sesoi_bpb = 0.01; /* pre-registered smallest effect of interest */
};

struct LadderVerdict {
    LearningLadderLevel highest = LearningLadderLevel::L0_Retrieval;
    bool   is_learning = false;
    bool   l0_retrieval_only = false;
    double holdout_bpb_gain = 0.0;
    double frozen_control_bpb = 0.0;
    std::string claim;  /* what the evidence supports, never more */
    std::string nodata; /* "NODATA:<reason>" when a level is missing */
};

/*
 * Applies the ladder honestly:
 *   - retrieval alone (however large) is L0, is_learning = false;
 *   - train-only movement is L1, is_learning = false;
 *   - no valid bare-model holdout or gain < SESOI is NODATA, never L2;
 *   - L2 needs frozen_control - candidate >= l2_sesoi_bpb;
 *   - L3/L4 additionally need transfer / meta gains over their controls.
 */
LadderVerdict classify_learning_ladder(const LadderMeasurement& measurement) noexcept;

/* ------------------------------------------------------------------------ */
/* 3-timescale Echo State Network + RLS readout                              */
/* ------------------------------------------------------------------------ */

inline constexpr std::uint32_t kEsnDefaultReservoir = 32;
inline constexpr std::uint32_t kEsnMaxReservoir = 256;
inline constexpr double kEsnOutputL1Cap = 1e6;
inline constexpr double kEsnPTraceCap = 1e9;

struct EsnRlsConfig {
    std::uint32_t reservoir_size = kEsnDefaultReservoir;
    std::uint32_t input_size = 4;
    double spectral_radius = 0.9;
    double input_scaling = 0.5;
    double leak_fast = 0.5;    /* timescale 1/leak:  2 steps */
    double leak_mid = 0.2;     /*                    5 steps */
    double leak_slow = 0.05;   /*                   20 steps */
    double ridge = 1e-3;       /* P0 = ridge^-1 I      */
    double forgetting = 0.999; /* RLS forgetting factor in (0,1] */
    std::uint64_t seed = 0xE5E5E5ULL;
};

/* iid uniform(-1,1) reservoir, NOT scaled. */
std::vector<double> esn_random_reservoir(std::uint32_t n, std::uint64_t seed);

/* Power-iteration estimate of ||W||_2 from a deterministic start vector. */
double esn_spectral_radius_estimate(const double* w, std::uint32_t n,
                                   std::uint32_t iterations = 256) noexcept;

/* In-place W *= target / ||W||_2. False (no-op) for a null W, n = 0, a
 * non-positive target or a zero estimate. */
bool esn_scale_spectral_radius(double* w, std::uint32_t n, double target_radius);

/* Finite-time separation of two nearby states of the unforced leaky map
 *   x <- (1 - leak) x + leak tanh(W x)
 * after `steps`, relative to an initial separation of 1e-3. < 1 is the
 * echo-state (contraction) regime; > 1 is sensitive dependence. The state
 * stays in [-1,1]^n either way (tanh is bounded), so this measures the
 * Lyapunov/ESP property, never numeric overflow. */
double esn_separation_factor(const double* w, std::uint32_t n, double leak,
                             std::uint64_t seed, std::uint32_t steps = 64) noexcept;

struct EsnReservoirAudit {
    double estimated_spectral_radius = 0.0;
    double separation_factor = 0.0;
    bool   contractive = false; /* spectral estimate < 1 and separation < 1 */
    bool   diverges = false;    /* separation factor > 1 */
    bool   valid = false;
    const char* nodata_reason = ""; /* "NODATA:non-contractive-reservoir" */
};

EsnReservoirAudit audit_esn_reservoir(const double* w, std::uint32_t n, double leak,
                                     std::uint64_t seed,
                                     std::uint32_t steps = 64) noexcept;

/* Feature layout [x_fast; x_mid; x_slow; bias]. */
inline constexpr std::uint32_t esn_feature_count(std::uint32_t reservoir_size) noexcept {
    return 3u * reservoir_size + 1u;
}

struct EsnRlsReport {
    bool finite = true;
    bool bounded = false;
    bool p_symmetric = true;
    bool p_positive_diagonal = true;
    double output_l1_bound = 0.0; /* |y| <= ||w||_1 because |features| <= 1 */
    double max_abs_output = 0.0;
    double max_feature_abs = 0.0;
    double p_trace = 0.0;
    double weight_l1 = 0.0;
    std::uint64_t updates = 0;
    EsnReservoirAudit reservoir;
};

/*
 * Three leaky timescales over one spectral-radius-scaled reservoir plus an RLS
 * readout with a forgetting factor:
 *
 *   x_t^k = (1 - a_k) x_{t-1}^k + a_k tanh(W x_{t-1}^k + W_in u_t + b)
 *   phi_t = [x_t^fast; x_t^mid; x_t^slow; 1]
 *   k_t   = P phi_t / (lambda + phi_t^T P phi_t)
 *   w    += k_t (y_t - phi_t^T w)
 *   P     = (P - k_t phi_t^T P) / lambda
 *
 * BIBO/Lyapunov: each x^k is a convex combination of tanh values, so
 * |x_i| <= 1 and |y| <= ||w||_1; with ||W||_2 < 1 each unforced map is a
 * strict contraction. A reservoir that fails the audit is rejected:
 * valid() is false, train()/predict() refuse, and the reason is
 * NODATA:non-contractive-reservoir. RLS is never silently renormalised: the
 * report says bounded = false instead.
 */
class EsnRls {
public:
    explicit EsnRls(const EsnRlsConfig& config = EsnRlsConfig{});

    bool valid() const noexcept { return valid_; }
    const EsnReservoirAudit& reservoir_audit() const noexcept { return reservoir_; }
    const EsnRlsConfig& config() const noexcept { return config_; }

    /* Advances the three leaky states and returns [x_fast; x_mid; x_slow; 1].
     * Pure reservoir step: it never touches the readout. */
    const std::vector<double>& step(const double* input);

    /* step + RLS update. False when the reservoir was rejected. */
    bool train(const double* input, double target);

    /* step + readout, no update. 0 when the reservoir was rejected. */
    double predict(const double* input);

    const std::vector<double>& features() const noexcept { return features_; }
    const std::vector<double>& weights() const noexcept { return weights_; }
    EsnRlsReport report() const;

    void reset_state();

private:
    EsnRlsConfig config_{};
    std::uint32_t n_ = 0;
    std::uint32_t in_ = 0;
    std::uint32_t feature_count_ = 0;
    std::vector<double> w_;    /* n x n reservoir                  */
    std::vector<double> w_in_; /* n x in input weights             */
    std::vector<double> bias_; /* n                                */
    std::vector<double> x_fast_, x_mid_, x_slow_;
    std::vector<double> next_; /* reservoir step scratch           */
    std::vector<double> features_;
    std::vector<double> weights_;
    std::vector<double> p_;    /* F x F inverse correlation matrix */
    std::vector<double> phi_;  /* F scratch                        */
    std::vector<double> pphi_; /* F scratch                        */
    std::vector<double> gain_; /* F scratch                        */
    EsnReservoirAudit reservoir_;
    std::uint64_t updates_ = 0;
    double max_abs_output_ = 0.0;
    double max_output_l1_bound_ = 0.0;
    double max_feature_abs_ = 0.0;
    bool readout_finite_ = true;
    bool valid_ = false;
};

/* Honest ladder tag for ESN evidence. Reservoir retrieval is L0 and is never
 * called learning; L2 needs a bare-model holdout bpb gain over the frozen
 * control (classify_learning_ladder applies the SESOI). */
struct EsnLadderEvidence {
    double retrieval_accuracy_gain = 0.0;
    double train_bpb_before = 0.0;
    double train_bpb_after = 0.0;
    bool   has_bare_model_holdout = false;
    double holdout_bpb_frozen_control = 0.0;
    double holdout_bpb_candidate = 0.0;
    double l2_sesoi_bpb = 0.01;
};

LadderVerdict esn_ladder_tag(const EsnLadderEvidence& evidence) noexcept;

/* ------------------------------------------------------------------------ */
/* Self-check + registration hooks                                          */
/* ------------------------------------------------------------------------ */

/* Runs a tiny deterministic recall-law measurement in this process. Returns
 * true only when the measured curve matches the analytic expectation and the
 * unbounded control recalls everything (a CallPath-style probe). */
bool qile_eqprop_self_check(double* recall_law_abs_error = nullptr) noexcept;

/*
 * Plan 24 capability registration hook. This lane may not edit
 * build_default_registry(), so an integrator calls
 * register_qile_eqprop_capability(registry). The entry is deliberately NoData:
 * no shipped call path exists yet and a probe that has not run must never
 * promote itself.
 */
inline cyber::capability::Capability qile_eqprop_capability() {
    cyber::capability::Capability cap;
    cap.id = "cognitive.frontier.qile_eqprop";
    cap.entry_point = "cyber::frontier::ExactCopyRing";
    cap.production_binary = "NODATA:no-shipped-call-path";
    cap.telemetry = "frontier.qile.recall_law_abs_error";
    cap.test_ids = {"test_frontier_qile_codec"};
    cap.state = cyber::capability::CapState::NoData;
    cap.probe = cyber::capability::ProbeKind::CallPath;
    cap.nodata_reason = "NODATA:not-wired-in-shipped-binary";
    return cap;
}

inline void register_qile_eqprop_capability(cyber::capability::CapabilityRegistry& registry) {
    registry.add(qile_eqprop_capability());
}

} // namespace cyber::frontier
