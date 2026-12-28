#pragma once

// Exact Q32.32 split-conformal abstention, AURC tracker, contradiction
// quarantine, conjugate Dirichlet revision, and integer spectral IPR gate.
//
// Adapted cleanly from
//   Spectral-Stream-LLM-Engine-/include/spectral/runtime/conformal_belief.hpp
// into namespace cyber::metrology (zero external dependencies, C++23).
//
// ADR-0004 compliance: runtime CPUID dispatch via __builtin_cpu_supports and
// per-function __attribute__((target("avx2,fma"))) — NO compile-time AVX2
// #ifdef guards anywhere in this header.

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <map>
#include <numeric>
#include <string>
#include <utility>
#include <vector>

namespace cyber::metrology {

// ============================================================================
// 1. Exact Q32.32 Split-Conformal Abstention (SplitConformalV1)
// ============================================================================

enum class ConformalAbstain : uint8_t {
    Accepted     = 0,
    EmptySet     = 1,
    AmbiguousSet = 2
};

struct ConformalDecision {
    ConformalAbstain status = ConformalAbstain::EmptySet;
    uint32_t accepted_label = 0u;
    std::vector<uint32_t> prediction_set;
    uint64_t threshold_q32 = 0u;
};

struct WilsonInterval {
    double lower = 0.0;
    double upper = 1.0;
    double empirical_coverage = 0.0;
    uint64_t covered = 0u;
    uint64_t total = 0u;
};

class AurcTracker {
public:
    void clear() noexcept { records_.clear(); }

    void record(uint64_t confidence_q32, bool is_error) {
        records_.emplace_back(confidence_q32, is_error ? uint8_t{1} : uint8_t{0});
    }

    size_t count() const noexcept { return records_.size(); }

    // Area Under the Risk-Coverage curve (lower is better; 0.0 = perfect selective prediction).
    double compute_aurc() const {
        const size_t n = records_.size();
        if (n == 0u) return 0.0;
        std::vector<std::pair<uint64_t, uint8_t>> sorted = records_;
        std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
            if (a.first != b.first) return a.first > b.first;
            return a.second < b.second;
        });
        double aurc = 0.0;
        uint64_t cum_err = 0u;
        for (size_t i = 0u; i < n; ++i) {
            cum_err += sorted[i].second;
            const double risk_i = static_cast<double>(cum_err) / static_cast<double>(i + 1u);
            aurc += risk_i / static_cast<double>(n);
        }
        return aurc;
    }

private:
    std::vector<std::pair<uint64_t, uint8_t>> records_;
};

namespace conformal_detail {

inline bool cpu_has_avx2_fma() noexcept {
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    static const bool ok =
        (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("fma") != 0);
    return ok;
#else
    return false;
#endif
}

inline void nonconformity_batch_scalar(const uint64_t* src, uint64_t* dst,
                                       size_t n, uint64_t one_q32) noexcept {
    for (size_t i = 0u; i < n; ++i) {
        dst[i] = (src[i] >= one_q32) ? 0u : (one_q32 - src[i]);
    }
}

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
__attribute__((noinline, target("avx2,fma")))
inline void nonconformity_batch_avx2(const uint64_t* src, uint64_t* dst,
                                     size_t n, uint64_t one_q32) noexcept {
    const __m256i v_one = _mm256_set1_epi64x(static_cast<long long>(one_q32));
    const __m256i v_sign = _mm256_set1_epi64x(static_cast<long long>(0x8000000000000000ULL));
    const __m256i v_one_bias = _mm256_xor_si256(v_one, v_sign);
    size_t i = 0u;
    for (; i + 16u <= n; i += 16u) {
        const __m256i vp0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i +  0u));
        const __m256i vp1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i +  4u));
        const __m256i vp2 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i +  8u));
        const __m256i vp3 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i + 12u));
        const __m256i m0  = _mm256_cmpgt_epi64(v_one_bias, _mm256_xor_si256(vp0, v_sign));
        const __m256i m1  = _mm256_cmpgt_epi64(v_one_bias, _mm256_xor_si256(vp1, v_sign));
        const __m256i m2  = _mm256_cmpgt_epi64(v_one_bias, _mm256_xor_si256(vp2, v_sign));
        const __m256i m3  = _mm256_cmpgt_epi64(v_one_bias, _mm256_xor_si256(vp3, v_sign));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i +  0u),
                            _mm256_and_si256(m0, _mm256_sub_epi64(v_one, vp0)));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i +  4u),
                            _mm256_and_si256(m1, _mm256_sub_epi64(v_one, vp1)));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i +  8u),
                            _mm256_and_si256(m2, _mm256_sub_epi64(v_one, vp2)));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i + 12u),
                            _mm256_and_si256(m3, _mm256_sub_epi64(v_one, vp3)));
    }
    for (; i + 4u <= n; i += 4u) {
        const __m256i vp = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(src + i));
        const __m256i m  = _mm256_cmpgt_epi64(v_one_bias, _mm256_xor_si256(vp, v_sign));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(dst + i),
                            _mm256_and_si256(m, _mm256_sub_epi64(v_one, vp)));
    }
    for (; i < n; ++i) {
        dst[i] = (src[i] >= one_q32) ? 0u : (one_q32 - src[i]);
    }
}
#endif

} // namespace conformal_detail

class SplitConformalV1 {
public:
    static constexpr uint64_t kOneQ32 = 1ULL << 32u;

    static inline uint64_t prob_to_q32(double p) noexcept {
        if (!std::isfinite(p) || p <= 0.0) return 0u;
        if (p >= 1.0) return kOneQ32;
        return static_cast<uint64_t>(std::llround(p * static_cast<double>(kOneQ32)));
    }

    static inline uint64_t nonconformity_q32(uint64_t p_true_q32) noexcept {
        return (p_true_q32 >= kOneQ32) ? 0u : (kOneQ32 - p_true_q32);
    }

    // Exact __uint128_t order-statistic rank: k = ceil((n + 1) * (den - num) / den).
    // ZERO floating-point rounding.
    static inline uint64_t exact_order_rank(uint64_t n, uint64_t alpha_num,
                                            uint64_t alpha_den) noexcept {
        if (alpha_den == 0u || alpha_num >= alpha_den) return 1u;
        __extension__ using u128 = unsigned __int128;
        const u128 numer = static_cast<u128>(n) + 1u;
        const u128 scaled = numer * static_cast<u128>(alpha_den - alpha_num);
        const u128 den128 = static_cast<u128>(alpha_den);
        const u128 k = (scaled + den128 - 1u) / den128;
        return static_cast<uint64_t>(k);
    }

    // Runtime-dispatched batch nonconformity transform (scalar / AVX2).
    void calibrate_from_probs_q32(const std::vector<uint64_t>& true_probs_q32,
                                  uint64_t alpha_num,
                                  uint64_t alpha_den,
                                  bool force_scalar = false) {
        const size_t n = true_probs_q32.size();
        std::vector<uint64_t> scores(n);
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
        if (!force_scalar && conformal_detail::cpu_has_avx2_fma()) {
            conformal_detail::nonconformity_batch_avx2(
                true_probs_q32.data(), scores.data(), n, kOneQ32);
            ++last_dispatch_avx2_;
        } else {
            conformal_detail::nonconformity_batch_scalar(
                true_probs_q32.data(), scores.data(), n, kOneQ32);
            ++last_dispatch_scalar_;
        }
#else
        (void)force_scalar;
        conformal_detail::nonconformity_batch_scalar(
            true_probs_q32.data(), scores.data(), n, kOneQ32);
        ++last_dispatch_scalar_;
#endif
        calibrate_from_scores_q32(std::move(scores), alpha_num, alpha_den);
    }

    void calibrate_from_scores_q32(std::vector<uint64_t> scores_q32,
                                   uint64_t alpha_num,
                                   uint64_t alpha_den) {
        alpha_num_ = alpha_num;
        alpha_den_ = (alpha_den == 0u) ? 1u : alpha_den;
        const uint64_t n = static_cast<uint64_t>(scores_q32.size());
        cal_size_ = n;
        if (n == 0u) {
            q_hat_q32_ = kOneQ32;
            order_rank_ = 0u;
            calibrated_ = false;
            return;
        }
        std::sort(scores_q32.begin(), scores_q32.end());
        const uint64_t k = exact_order_rank(n, alpha_num_, alpha_den_);
        order_rank_ = k;
        if (k == 0u) {
            q_hat_q32_ = 0u;
        } else if (k > n) {
            q_hat_q32_ = kOneQ32;
        } else {
            q_hat_q32_ = scores_q32[static_cast<size_t>(k - 1u)];
        }
        calibrated_ = true;
    }

    // Predict conformal set C(x) = { y : (1 - p(y|x)) <= q_hat }.
    // Accepts iff |C(x)| == 1; fails closed otherwise.
    ConformalDecision predict_q32(const uint64_t* probs_q32, size_t num_classes) const {
        ConformalDecision dec{};
        dec.threshold_q32 = q_hat_q32_;
        if (!probs_q32 || num_classes == 0u) {
            dec.status = ConformalAbstain::EmptySet;
            return dec;
        }
        for (size_t y = 0u; y < num_classes; ++y) {
            if (nonconformity_q32(probs_q32[y]) <= q_hat_q32_) {
                dec.prediction_set.push_back(static_cast<uint32_t>(y));
            }
        }
        if (dec.prediction_set.size() == 1u) {
            dec.status = ConformalAbstain::Accepted;
            dec.accepted_label = dec.prediction_set[0];
        } else if (dec.prediction_set.empty()) {
            dec.status = ConformalAbstain::EmptySet;
        } else {
            dec.status = ConformalAbstain::AmbiguousSet;
        }
        return dec;
    }

    static WilsonInterval wilson_score_95(uint64_t covered, uint64_t total) noexcept {
        WilsonInterval wi{};
        wi.covered = covered;
        wi.total = total;
        if (total == 0u) return wi;
        constexpr double z = 1.959963984540054;
        constexpr double z2 = z * z;
        const double n = static_cast<double>(total);
        const double p = static_cast<double>(covered) / n;
        const double denom = 1.0 + z2 / n;
        const double center = (p + z2 / (2.0 * n)) / denom;
        const double half = (z / denom) * std::sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n);
        wi.empirical_coverage = p;
        wi.lower = std::clamp(center - half, 0.0, 1.0);
        wi.upper = std::clamp(center + half, 0.0, 1.0);
        return wi;
    }

    void observe_eval(const ConformalDecision& dec, uint32_t true_label,
                      uint64_t top1_prob_q32, uint32_t top1_label) {
        ++eval_total_;
        const bool is_covered =
            std::find(dec.prediction_set.begin(), dec.prediction_set.end(), true_label) !=
            dec.prediction_set.end();
        if (is_covered) ++eval_covered_;
        aurc_.record(top1_prob_q32, top1_label != true_label);
    }

    WilsonInterval coverage_wilson_95() const noexcept {
        return wilson_score_95(eval_covered_, eval_total_);
    }

    double aurc() const { return aurc_.compute_aurc(); }
    void reset_eval() noexcept { eval_covered_ = 0u; eval_total_ = 0u; aurc_.clear(); }

    uint64_t q_hat_q32() const noexcept { return q_hat_q32_; }
    uint64_t order_rank() const noexcept { return order_rank_; }
    uint64_t cal_size() const noexcept { return cal_size_; }
    bool is_calibrated() const noexcept { return calibrated_; }
    uint64_t avx2_dispatch_count() const noexcept { return last_dispatch_avx2_; }
    uint64_t scalar_dispatch_count() const noexcept { return last_dispatch_scalar_; }

private:
    uint64_t alpha_num_ = 1u;
    uint64_t alpha_den_ = 10u;
    uint64_t cal_size_ = 0u;
    uint64_t order_rank_ = 0u;
    uint64_t q_hat_q32_ = kOneQ32;
    bool calibrated_ = false;
    uint64_t eval_covered_ = 0u;
    uint64_t eval_total_ = 0u;
    uint64_t last_dispatch_avx2_ = 0u;
    uint64_t last_dispatch_scalar_ = 0u;
    AurcTracker aurc_;
};

// ============================================================================
// 2. Diagonal Coherent-Belief Carrier & 2F1 Tail Bound
// ============================================================================

struct CoherentBeliefResult {
    double alpha_abs = 0.0;
    double value_2f1 = 1.0;
    double residual_mass = 0.0;
    size_t terms_used = 0u;
    bool bound_satisfied = false;
};

class CoherentBeliefCarrier {
public:
    static constexpr double kDefaultTailBound = 1e-9;

    static double compute_alpha_abs(const double* logits, size_t n) noexcept {
        if (!logits || n == 0u) return 0.0;
        double sum = 0.0;
        for (size_t i = 0u; i < n; ++i) sum += logits[i];
        return std::abs(std::tanh(0.5 * (sum / static_cast<double>(n))));
    }

    static CoherentBeliefResult evaluate_2f1(
        const double* logits,
        size_t n,
        double a = 0.5,
        double b = 0.5,
        double c = 1.0,
        double max_residual = kDefaultTailBound,
        size_t max_terms = 4096u) noexcept {
        CoherentBeliefResult res{};
        const double alpha = compute_alpha_abs(logits, n);
        const double x = std::min(alpha * alpha, 1.0 - 1e-12);
        res.alpha_abs = alpha;

        if (x == 0.0) {
            res.value_2f1 = 1.0;
            res.residual_mass = 0.0;
            res.terms_used = 1u;
            res.bound_satisfied = true;
            return res;
        }

        double sum = 1.0;
        double term = 1.0;
        size_t k = 0u;
        double tail_bound = std::numeric_limits<double>::infinity();

        for (k = 0u; k < max_terms; ++k) {
            const double dk = static_cast<double>(k);
            const double ratio = ((a + dk) * (b + dk)) / ((c + dk) * (dk + 1.0)) * x;
            const double next_term = term * ratio;
            sum += next_term;
            term = next_term;

            const double r_sup = std::max(std::abs(ratio), x);
            if (r_sup < 1.0) {
                tail_bound = (std::abs(term) * r_sup) / (1.0 - r_sup);
                if (tail_bound <= max_residual) {
                    res.value_2f1 = sum;
                    res.residual_mass = tail_bound;
                    res.terms_used = k + 2u;
                    res.bound_satisfied = true;
                    return res;
                }
            }
        }

        res.value_2f1 = sum;
        res.residual_mass = tail_bound;
        res.terms_used = k + 1u;
        res.bound_satisfied = (tail_bound <= max_residual);
        return res;
    }
};

// ============================================================================
// 3. Slot-Local Total-Confidence Contradiction Quarantine
// ============================================================================

struct AssertiveClaim {
    std::string subject_root;
    std::string exclusive_slot;
    std::string value;
    uint64_t confidence_q32 = 0u;
    std::string source_id;
};

struct ContradictionRecord {
    std::string subject_root;
    std::string exclusive_slot;
    AssertiveClaim claim_a;
    AssertiveClaim claim_b;
};

class ContradictionQuarantine {
public:
    static constexpr uint64_t kOneQ32 = 1ULL << 32u;
    static constexpr uint64_t kTotalConfidenceFloorQ32 = kOneQ32 - (kOneQ32 / 10000u);

    using SlotKey = std::pair<std::string, std::string>;

    static inline bool is_total_confidence(uint64_t confidence_q32) noexcept {
        return confidence_q32 >= kTotalConfidenceFloorQ32;
    }

    bool ingest(const AssertiveClaim& claim) {
        const SlotKey key{claim.subject_root, claim.exclusive_slot};
        auto& slot_claims = index_[key];

        bool contradiction_triggered = false;
        if (is_total_confidence(claim.confidence_q32)) {
            for (const auto& existing : slot_claims) {
                if (existing.value != claim.value &&
                    is_total_confidence(existing.confidence_q32)) {
                    contradiction_triggered = true;
                    quarantined_slots_[key] = true;
                    contradictions_.push_back(ContradictionRecord{
                        claim.subject_root,
                        claim.exclusive_slot,
                        existing,
                        claim
                    });
                    break;
                }
            }
        }
        slot_claims.push_back(claim);
        return contradiction_triggered;
    }

    bool is_quarantined(const std::string& subject_root,
                        const std::string& exclusive_slot) const {
        const auto it = quarantined_slots_.find(SlotKey{subject_root, exclusive_slot});
        return (it != quarantined_slots_.end()) && it->second;
    }

    std::vector<SlotKey> canonical_slots() const {
        std::vector<SlotKey> out;
        out.reserve(index_.size());
        for (const auto& kv : index_) out.push_back(kv.first);
        return out;
    }

    const std::vector<ContradictionRecord>& contradictions() const noexcept {
        return contradictions_;
    }

    void clear() {
        index_.clear();
        quarantined_slots_.clear();
        contradictions_.clear();
    }

private:
    std::map<SlotKey, std::vector<AssertiveClaim>> index_;
    std::map<SlotKey, bool> quarantined_slots_;
    std::vector<ContradictionRecord> contradictions_;
};

// ============================================================================
// 4. Closed-Form Conjugate Dirichlet Revision, KL-Floor Guard & IPR Gate
// ============================================================================

class ConjugateDirichletRevision {
public:
    explicit ConjugateDirichletRevision(size_t dim, double prior_conc = 1.0)
        : prior_(dim, prior_conc), alpha_(dim, prior_conc) {}

    void update(const double* obs_counts, size_t dim) noexcept {
        if (!obs_counts || dim != alpha_.size()) return;
        for (size_t k = 0u; k < dim; ++k) {
            if (obs_counts[k] > 0.0) alpha_[k] += obs_counts[k];
        }
    }

    void update_beta(double successes, double failures) noexcept {
        if (alpha_.size() < 2u) return;
        if (successes > 0.0) alpha_[0] += successes;
        if (failures > 0.0) alpha_[1] += failures;
    }

    void posterior_mean(double* out) const noexcept {
        if (!out || alpha_.empty()) return;
        double sum = 0.0;
        for (double a : alpha_) sum += a;
        const double inv = (sum > 0.0) ? (1.0 / sum) : 0.0;
        for (size_t k = 0u; k < alpha_.size(); ++k) out[k] = alpha_[k] * inv;
    }

    double beta_mean() const noexcept {
        if (alpha_.size() < 2u) return 0.5;
        return alpha_[0] / (alpha_[0] + alpha_[1]);
    }

    double kl_from_prior() const noexcept {
        const size_t d = alpha_.size();
        if (d == 0u) return 0.0;
        double sum_a = 0.0;
        double sum_p = 0.0;
        for (size_t k = 0u; k < d; ++k) {
            sum_a += alpha_[k];
            sum_p += prior_[k];
        }
        double kl = std::lgamma(sum_a) - std::lgamma(sum_p);
        const double psi_sum_a = digamma_approx(sum_a);
        for (size_t k = 0u; k < d; ++k) {
            kl += std::lgamma(prior_[k]) - std::lgamma(alpha_[k]);
            kl += (alpha_[k] - prior_[k]) * (digamma_approx(alpha_[k]) - psi_sum_a);
        }
        return std::max(0.0, kl);
    }

    const std::vector<double>& alpha() const noexcept { return alpha_; }

private:
    static double digamma_approx(double x) noexcept {
        double res = 0.0;
        while (x < 8.0) {
            res -= 1.0 / x;
            x += 1.0;
        }
        const double inv = 1.0 / x;
        const double inv2 = inv * inv;
        res += std::log(x) - 0.5 * inv -
               inv2 * (1.0 / 12.0 - inv2 * (1.0 / 120.0 - inv2 / 252.0));
        return res;
    }

    std::vector<double> prior_;
    std::vector<double> alpha_;
};

struct KlGuardStatus {
    double raw_kl = 0.0;
    double guarded_kl = 0.0;
    bool collapse_detected = false;
};

class KlFloorCollapseGuard {
public:
    explicit KlFloorCollapseGuard(double kl_floor = 0.05) noexcept : floor_(kl_floor) {}

    KlGuardStatus evaluate(double raw_kl) const noexcept {
        const bool collapsed = (raw_kl < floor_);
        return KlGuardStatus{raw_kl, std::max(raw_kl, floor_), collapsed};
    }

    double floor() const noexcept { return floor_; }

private:
    double floor_ = 0.05;
};

__extension__ using conformal_i128 = __int128;

struct SpectralIprResult {
    conformal_i128 ipr_num = 0;
    conformal_i128 ipr_den = 0;
    bool passed = false; // exact: ipr_num * 2 >= ipr_den (IPR >= 0.5)
};

class IntegerSpectralIprGate {
public:
    static constexpr size_t kBands = 8u;

    static SpectralIprResult evaluate(
        const std::array<uint64_t, kBands>& band_energies) noexcept {
        conformal_i128 sum = 0;
        conformal_i128 sum_sq = 0;
        for (size_t b = 0u; b < kBands; ++b) {
            const conformal_i128 e = static_cast<conformal_i128>(band_energies[b]);
            sum += e;
            sum_sq += e * e;
        }
        const conformal_i128 den = sum * sum;
        const bool ok = (den > 0) && (sum_sq * 2 >= den);
        return SpectralIprResult{sum_sq, den, ok};
    }
};

} // namespace cyber::metrology
