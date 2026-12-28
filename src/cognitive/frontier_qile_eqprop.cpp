/* E11 - reopened local-plasticity QILE copy-ring, Equilibrium Propagation and
 * the honest Learning Ladder L0-L4.
 * Plan 31 Wave 12, lane P31-L12.5 (CW_31_31, Appendix O.3).
 * Classical CPU mathematics only; no quantum speedup is claimed. */

#include "cyber/frontier_qile_eqprop.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace cyber::frontier {
namespace {

using u32 = std::uint32_t;
using u64 = std::uint64_t;

/* SplitMix64 finalizer: a bijection on 64-bit words, used for deterministic
 * keys and slot selection. */
u64 mix64(u64 z) noexcept {
    z += 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

constexpr u64 kGolden = 0x9e3779b97f4a7c15ULL;

/* Next 64-bit word of a SplitMix64 stream. */
u64 next_word(u64& state) noexcept {
    state += kGolden;
    return mix64(state);
}

/* Uniform in [-1, 1] from the top 53 bits (exactly representable doubles). */
double next_unit(u64& state) noexcept {
    return static_cast<double>(next_word(state) >> 11) * (2.0 / 9007199254740992.0) - 1.0;
}

/* Mask of the low `bits & 63` bits; all ones when bits is a multiple of 64. */
u64 tail_mask(u32 bits) noexcept {
    const u32 rem = bits & 63u;
    return rem == 0 ? ~u64{0} : ((u64{1} << rem) - 1);
}

} // namespace

/* ------------------------------------------------------------------------ */
/* Recall law                                                               */
/* ------------------------------------------------------------------------ */

double copy_ring_recall_law(double distance_over_capacity, double decay_a) noexcept {
    return std::exp(-decay_a * distance_over_capacity);
}

double copy_ring_analytic_recall(double distance, std::size_t capacity,
                                 CopyRingPolicy policy) noexcept {
    if (capacity == 0 || !(distance >= 0.0)) return 0.0;
    if (policy == CopyRingPolicy::Fifo) {
        return distance < static_cast<double>(capacity) ? 1.0 : 0.0;
    }
    /* Uniform replacement: a needle survives D writes iff no write lands in
     * its slot, exactly (1 - 1/K)^D = exp(-a_eff D / K). */
    return std::pow(1.0 - 1.0 / static_cast<double>(capacity), distance);
}

/* ------------------------------------------------------------------------ */
/* ExactCopyRing                                                            */
/* ------------------------------------------------------------------------ */

ExactCopyRing::ExactCopyRing(std::size_t capacity, CopyRingPolicy policy)
    : capacity_(capacity), policy_(policy) {
    if (capacity_ > 0) entries_.resize(capacity_);
}

std::size_t ExactCopyRing::slot_of(u64 key) const noexcept {
    return capacity_ > 0 ? static_cast<std::size_t>(mix64(key) % capacity_) : 0;
}

std::size_t ExactCopyRing::find_fifo(u64 key) const noexcept {
    for (std::size_t i = 0; i < entries_.size(); ++i) {
        if (entries_[i].occupied && entries_[i].key == key) return i;
    }
    return entries_.size();
}

bool ExactCopyRing::write(u64 key, std::string payload) {
    if (capacity_ == 0) return false;
    ++writes_;

    if (policy_ == CopyRingPolicy::UniformReplace) {
        Entry& e = entries_[slot_of(key)];
        if (e.occupied && e.key != key) ++evictions_;
        if (!e.occupied) ++size_;
        e.key = key;
        e.payload = std::move(payload);
        e.occupied = true;
    } else {
        const std::size_t existing = find_fifo(key);
        if (existing < entries_.size()) {
            entries_[existing].payload = std::move(payload);
            return true;
        }
        if (size_ < capacity_) {
            entries_[size_].key = key;
            entries_[size_].payload = std::move(payload);
            entries_[size_].occupied = true;
            ++size_;
        } else {
            entries_[head_].key = key;
            entries_[head_].payload = std::move(payload);
            entries_[head_].occupied = true;
            head_ = (head_ + 1) % capacity_;
            ++evictions_;
        }
    }
    return true;
}

std::optional<std::string> ExactCopyRing::recall_exact(u64 key) const {
    if (capacity_ == 0) return std::nullopt;
    if (policy_ == CopyRingPolicy::UniformReplace) {
        const Entry& e = entries_[slot_of(key)];
        if (e.occupied && e.key == key) return e.payload;
        return std::nullopt;
    }
    const std::size_t i = find_fifo(key);
    if (i < entries_.size()) return entries_[i].payload;
    return std::nullopt;
}

bool ExactCopyRing::contains(u64 key) const {
    return recall_exact(key).has_value();
}

/* ------------------------------------------------------------------------ */
/* Measured vs analytical recall curve                                      */
/* ------------------------------------------------------------------------ */

CopyRingRecallCurve measure_copy_ring_recall(
    std::size_t capacity, const std::vector<u32>& distances, u32 trials, u64 seed,
    CopyRingPolicy policy) {
    CopyRingRecallCurve curve;
    if (capacity == 0 || trials == 0 || distances.empty()) return curve;

    const double k = static_cast<double>(capacity);
    for (const u32 d : distances) {
        u64 hits = 0;
        u64 control_hits = 0;
        for (u32 t = 0; t < trials; ++t) {
            ExactCopyRing ring(capacity, policy);
            std::unordered_map<u64, std::string> control;

            const u64 needle = mix64(seed ^ (kGolden * static_cast<u64>(t + 1)) ^
                                    (static_cast<u64>(d) << 32));
            ring.write(needle, "needle");
            control[needle] = "needle";

            for (u32 step = 0; step < d; ++step) {
                const u64 distractor = mix64(needle + kGolden * static_cast<u64>(step + 1));
                ring.write(distractor, "distractor");
                control[distractor] = "distractor";
            }

            const std::optional<std::string> got = ring.recall_exact(needle);
            if (got && *got == "needle") ++hits;
            const auto it = control.find(needle);
            if (it != control.end() && it->second == "needle") ++control_hits;
        }

        CopyRingRecallPoint point;
        point.distance_over_capacity = static_cast<double>(d) / k;
        point.measured = static_cast<double>(hits) / static_cast<double>(trials);
        point.control_measured = static_cast<double>(control_hits) / static_cast<double>(trials);
        point.predicted = copy_ring_recall_law(point.distance_over_capacity, kCopyRingLawDecay);
        point.analytic = copy_ring_analytic_recall(static_cast<double>(d), capacity, policy);
        point.trials = trials;
        curve.points.push_back(point);

        curve.max_abs_error_vs_law =
            std::max(curve.max_abs_error_vs_law, std::fabs(point.measured - point.predicted));
        curve.max_abs_error_vs_analytic = std::max(
            curve.max_abs_error_vs_analytic, std::fabs(point.measured - point.analytic));
    }

    bool control_ok = true;
    for (const CopyRingRecallPoint& p : curve.points) {
        if (!(p.control_measured >= 1.0)) control_ok = false;
    }
    curve.unbounded_control_recalls = control_ok;
    curve.collapses_past_capacity =
        curve.points.front().measured > 0.99 && curve.points.back().measured < 0.01;
    return curve;
}

/* ------------------------------------------------------------------------ */
/* Equilibrium Propagation                                                  */
/* ------------------------------------------------------------------------ */

EqPropPhase eqprop_settle(const float* w, const float* x, u32 n, u32 steps,
                          float beta, const float* target, const float* init) {
    EqPropPhase phase;
    if (n == 0) {
        phase.finite = true;
        phase.bounded = true;
        return phase;
    }
    phase.state.assign(n, 0.0f);
    if (init) {
        for (u32 i = 0; i < n; ++i) phase.state[i] = init[i];
    }
    if (!w) {
        phase.finite = false;
        phase.bounded = false;
        return phase;
    }

    std::vector<float> next(n, 0.0f);
    for (u32 t = 0; t < steps; ++t) {
        for (u32 i = 0; i < n; ++i) {
            double acc = 0.0;
            if (x) acc += static_cast<double>(x[i]);
            if (target) acc += static_cast<double>(beta) * static_cast<double>(target[i]);
            const float* row = w + static_cast<std::size_t>(i) * n;
            for (u32 j = 0; j < n; ++j) {
                acc += static_cast<double>(row[j]) * static_cast<double>(phase.state[j]);
            }
            next[i] = static_cast<float>(std::tanh(acc));
        }
        phase.state.swap(next);
    }

    phase.lyapunov = eqprop_lyapunov_energy(phase.state.data(), n);
    phase.energy = eqprop_hopfield_energy(w, x, phase.state.data(), n);
    phase.finite = std::isfinite(phase.lyapunov) && std::isfinite(phase.energy);
    phase.bounded = true;
    for (u32 i = 0; i < n; ++i) {
        if (!std::isfinite(phase.state[i])) phase.finite = false;
        if (!(std::fabs(phase.state[i]) <= 1.0f + 1e-6f)) phase.bounded = false;
    }
    return phase;
}

double eqprop_frobenius_norm(const float* w, u32 n) noexcept {
    if (!w || n == 0) return 0.0;
    double sum = 0.0;
    const std::size_t total = static_cast<std::size_t>(n) * n;
    for (std::size_t i = 0; i < total; ++i) {
        sum += static_cast<double>(w[i]) * static_cast<double>(w[i]);
    }
    return std::sqrt(sum);
}

double eqprop_spectral_norm_estimate(const float* w, u32 n, u32 iterations) noexcept {
    if (!w || n == 0) return 0.0;
    std::vector<double> v(n), wv(n), u(n);
    const double inv_sqrt_n = 1.0 / std::sqrt(static_cast<double>(n));
    for (u32 i = 0; i < n; ++i) v[i] = inv_sqrt_n;

    double sigma = 0.0;
    for (u32 it = 0; it < iterations; ++it) {
        for (u32 i = 0; i < n; ++i) {
            double acc = 0.0;
            const float* row = w + static_cast<std::size_t>(i) * n;
            for (u32 j = 0; j < n; ++j) acc += static_cast<double>(row[j]) * v[j];
            wv[i] = acc;
        }
        double sigma2 = 0.0;
        for (u32 i = 0; i < n; ++i) sigma2 += wv[i] * wv[i];
        sigma = std::sqrt(sigma2);

        for (u32 j = 0; j < n; ++j) {
            double acc = 0.0;
            for (u32 i = 0; i < n; ++i) {
                acc += static_cast<double>(w[static_cast<std::size_t>(i) * n + j]) * wv[i];
            }
            u[j] = acc;
        }
        double unorm = 0.0;
        for (u32 j = 0; j < n; ++j) unorm += u[j] * u[j];
        unorm = std::sqrt(unorm);
        if (!(unorm > 0.0)) break;
        for (u32 j = 0; j < n; ++j) v[j] = u[j] / unorm;
    }
    return sigma;
}

double eqprop_lyapunov_energy(const float* s, u32 n) noexcept {
    if (!s || n == 0) return 0.0;
    double sum = 0.0;
    for (u32 i = 0; i < n; ++i) sum += static_cast<double>(s[i]) * static_cast<double>(s[i]);
    return 0.5 * sum;
}

double eqprop_hopfield_energy(const float* w, const float* x, const float* s,
                             u32 n) noexcept {
    if (!s || n == 0) return 0.0;
    double energy = 0.0;
    for (u32 i = 0; i < n; ++i) {
        double ws = 0.0;
        if (w) {
            const float* row = w + static_cast<std::size_t>(i) * n;
            for (u32 j = 0; j < n; ++j) ws += static_cast<double>(row[j]) * s[j];
        }
        energy -= 0.5 * static_cast<double>(s[i]) * ws;
        if (x) energy -= static_cast<double>(x[i]) * s[i];

        double u = static_cast<double>(s[i]);
        if (u > 1.0) u = 1.0;
        if (u < -1.0) u = -1.0;
        if (1.0 - std::fabs(u) < 1e-12) {
            energy += std::log(2.0); /* exact limit at |u| = 1 */
        } else {
            energy += 0.5 * ((1.0 + u) * std::log1p(u) + (1.0 - u) * std::log1p(-u));
        }
    }
    return energy;
}

EqPropUpdateReport eqprop_local_update(float* w, u32 n, const float* s_free,
                                       const float* s_nudged,
                                       const EqPropConfig& config) {
    EqPropUpdateReport report;
    if (!w || !s_free || !s_nudged || n == 0) {
        report.bibo_ok = false;
        report.finite = false;
        return report;
    }

    const double clamp = std::max(static_cast<double>(config.weight_clamp), 1e-6);
    const double radius = std::max(static_cast<double>(config.bibo_radius), 1e-6);
    const double scale =
        static_cast<double>(config.eta) / std::max(static_cast<double>(config.beta), 1e-4);

    double delta_sq = 0.0;
    for (u32 i = 0; i < n; ++i) {
        for (u32 j = 0; j < n; ++j) {
            const std::size_t idx = static_cast<std::size_t>(i) * n + j;
            double dw = scale * (static_cast<double>(s_nudged[i]) * s_nudged[j] -
                                 static_cast<double>(s_free[i]) * s_free[j]);
            if (!std::isfinite(dw)) {
                report.finite = false;
                dw = 0.0;
            }
            double value = static_cast<double>(w[idx]) + dw;
            if (std::isnan(value)) {
                report.finite = false;
                value = 0.0;
            } else if (!std::isfinite(value)) {
                report.finite = false;
                value = std::copysign(clamp, value);
            }
            if (value > clamp) {
                value = clamp;
                report.elementwise_clamped = true;
            } else if (value < -clamp) {
                value = -clamp;
                report.elementwise_clamped = true;
            }
            w[idx] = static_cast<float>(value);
            delta_sq += dw * dw;
        }
    }
    report.delta_norm = std::sqrt(delta_sq);

    double frobenius = eqprop_frobenius_norm(w, n);
    if (frobenius > radius) {
        const double factor = radius / frobenius;
        const std::size_t total = static_cast<std::size_t>(n) * n;
        for (std::size_t i = 0; i < total; ++i) {
            w[i] = static_cast<float>(static_cast<double>(w[i]) * factor);
        }
        report.spectral_projected = true;
        frobenius = eqprop_frobenius_norm(w, n);
    }
    report.weight_frobenius = frobenius;
    report.weight_spectral_estimate = eqprop_spectral_norm_estimate(w, n);

    bool all_finite = true;
    const std::size_t total = static_cast<std::size_t>(n) * n;
    for (std::size_t i = 0; i < total; ++i) {
        if (!std::isfinite(w[i])) all_finite = false;
    }
    report.finite = report.finite && all_finite;
    /* ||W||_2 <= ||W||_F <= radius is the BIBO/contraction guarantee. */
    report.bibo_ok = all_finite && frobenius <= radius * (1.0 + 1e-5);
    return report;
}

/* ------------------------------------------------------------------------ */
/* Kanerva Sparse Distributed Memory                                        */
/* ------------------------------------------------------------------------ */

u32 sdm_hamming_distance(const u64* a, const u64* b, u32 words) noexcept {
    if (!a || !b || words == 0) return 0;
    u32 distance = 0;
    for (u32 i = 0; i < words; ++i) {
        distance += static_cast<u32>(__builtin_popcountll(a[i] ^ b[i]));
    }
    return distance;
}

double sdm_activation_probability(u32 address_bits, u32 radius) noexcept {
    if (address_bits == 0) return 1.0;
    if (radius >= address_bits) return 1.0;
    /* Exact binomial tail in log space: P(Bin(n,1/2) <= r). */
    const double log_half_n = -static_cast<double>(address_bits) * std::log(2.0);
    const double log_n_fact = std::lgamma(static_cast<double>(address_bits) + 1.0);
    double cdf = 0.0;
    for (u32 k = 0; k <= radius; ++k) {
        const double log_pmf = log_n_fact - std::lgamma(static_cast<double>(k) + 1.0) -
                               std::lgamma(static_cast<double>(address_bits - k) + 1.0) +
                               log_half_n;
        cdf += std::exp(log_pmf);
    }
    return std::min(1.0, cdf);
}

double sdm_expected_activation(u32 locations, u32 address_bits, u32 radius) noexcept {
    return static_cast<double>(locations) * sdm_activation_probability(address_bits, radius);
}

u32 sdm_radius_for_activation(u32 locations, u32 address_bits, double target_activation) noexcept {
    if (locations == 0 || address_bits == 0) return 0;
    for (u32 r = 0; r <= address_bits; ++r) {
        if (sdm_expected_activation(locations, address_bits, r) >= target_activation) return r;
    }
    return address_bits;
}

double sdm_predicted_bit_error(u32 stored_patterns, u32 locations, u32 address_bits,
                               u32 radius) noexcept {
    if (stored_patterns <= 1) return 0.0;
    const double p = sdm_activation_probability(address_bits, radius);
    const double lambda = static_cast<double>(locations) * p;
    const double variance = lambda * static_cast<double>(stored_patterns - 1) * p;
    if (!(lambda > 0.0) || !(variance > 0.0)) return 0.5;
    const double z = lambda / std::sqrt(variance);
    return 0.5 * std::erfc(z / std::sqrt(2.0));
}

double sdm_predicted_recall(u32 stored_patterns, u32 locations, u32 address_bits,
                            u32 radius, u32 data_bits) noexcept {
    if (stored_patterns <= 1 || data_bits == 0) return 1.0;
    const double bit_error = std::min(sdm_predicted_bit_error(stored_patterns, locations,
                                                              address_bits, radius), 1.0);
    return std::pow(1.0 - bit_error, static_cast<double>(data_bits));
}

KanervaSdm::KanervaSdm(const SdmConfig& config) : config_(config) {
    constexpr u32 kMaxBits = 4096;
    constexpr u32 kMaxLocations = 1u << 20;
    if (config_.address_bits == 0 || config_.data_bits == 0 || config_.locations == 0 ||
        config_.address_bits > kMaxBits || config_.data_bits > kMaxBits ||
        config_.locations > kMaxLocations || config_.counter_clamp <= 0) {
        nodata_ = "NODATA:invalid-sdm-config";
        return;
    }
    address_words_ = (config_.address_bits + 63u) / 64u;
    data_words_ = (config_.data_bits + 63u) / 64u;
    radius_ = config_.hamming_radius == 0
                  ? sdm_radius_for_activation(config_.locations, config_.address_bits,
                                             kSdmDefaultActivation)
                  : std::min(config_.hamming_radius, config_.address_bits);

    addresses_.resize(static_cast<std::size_t>(config_.locations) * address_words_);
    u64 rng = config_.seed;
    for (u64& word : addresses_) word = next_word(rng);
    counters_.assign(static_cast<std::size_t>(config_.locations) * config_.data_bits, 0);
    valid_ = true;
}

u32 KanervaSdm::write(const u64* address, const u64* data) {
    if (!valid_ || !address || !data) return 0;
    ++writes_;
    const std::int32_t clamp = config_.counter_clamp;
    u32 activated = 0;
    for (u32 loc = 0; loc < config_.locations; ++loc) {
        const u64* loc_address = addresses_.data() + static_cast<std::size_t>(loc) * address_words_;
        if (sdm_hamming_distance(address, loc_address, address_words_) > radius_) continue;
        ++activated;
        std::int32_t* counters = counters_.data() + static_cast<std::size_t>(loc) * config_.data_bits;
        for (u32 bit = 0; bit < config_.data_bits; ++bit) {
            const std::int32_t delta = ((data[bit >> 6] >> (bit & 63u)) & 1u) ? 1 : -1;
            std::int32_t value = counters[bit] + delta;
            if (value > clamp) {
                value = clamp;
            } else if (value < -clamp) {
                value = -clamp;
            }
            counters[bit] = value;
        }
    }
    if (activated == 0) ++write_misses_;
    return activated;
}

u32 KanervaSdm::read(const u64* address, u64* data_out) const {
    if (!valid_ || !address || !data_out) return 0;
    std::fill(data_out, data_out + data_words_, u64{0});
    std::vector<std::int64_t> sums(config_.data_bits, 0);
    u32 activated = 0;
    for (u32 loc = 0; loc < config_.locations; ++loc) {
        const u64* loc_address = addresses_.data() + static_cast<std::size_t>(loc) * address_words_;
        if (sdm_hamming_distance(address, loc_address, address_words_) > radius_) continue;
        ++activated;
        const std::int32_t* counters =
            counters_.data() + static_cast<std::size_t>(loc) * config_.data_bits;
        for (u32 bit = 0; bit < config_.data_bits; ++bit) sums[bit] += counters[bit];
    }
    for (u32 bit = 0; bit < config_.data_bits; ++bit) {
        if (sums[bit] > 0) data_out[bit >> 6] |= u64{1} << (bit & 63u);
    }
    return activated;
}

u32 KanervaSdm::activation_count(const u64* address) const {
    if (!valid_ || !address) return 0;
    u32 activated = 0;
    for (u32 loc = 0; loc < config_.locations; ++loc) {
        const u64* loc_address = addresses_.data() + static_cast<std::size_t>(loc) * address_words_;
        if (sdm_hamming_distance(address, loc_address, address_words_) <= radius_) ++activated;
    }
    return activated;
}

double KanervaSdm::expected_activation() const noexcept {
    return sdm_expected_activation(config_.locations, config_.address_bits, radius_);
}

double KanervaSdm::saturation_fraction() const noexcept {
    if (counters_.empty()) return 0.0;
    const std::int32_t clamp = config_.counter_clamp;
    std::size_t saturated = 0;
    for (const std::int32_t value : counters_) {
        if (value >= clamp || value <= -clamp) ++saturated;
    }
    return static_cast<double>(saturated) / static_cast<double>(counters_.size());
}

SdmRecallCurve measure_sdm_recall(const SdmConfig& config, const std::vector<u32>& loads,
                                  u32 trials, u64 seed) {
    SdmRecallCurve curve;
    if (loads.empty() || trials == 0) return curve;

    KanervaSdm probe(config);
    if (!probe.valid()) return curve;

    const u32 aw = probe.address_words();
    const u32 dw = probe.data_words();
    const u32 radius = probe.effective_radius();
    const u32 data_bits = config.data_bits;
    const u64 tail = tail_mask(data_bits);
    const double lambda = sdm_expected_activation(config.locations, config.address_bits, radius);

    std::vector<u64> out(dw, 0);
    for (const u32 stored : loads) {
        u64 exact_hits = 0;
        u64 bit_errors = 0;
        u64 bits = 0;
        u64 activation_sum = 0;
        u64 probes = 0;
        for (u32 t = 0; t < trials; ++t) {
            u64 rng = mix64(seed ^ (static_cast<u64>(stored) << 32) ^ static_cast<u64>(t + 1));
            KanervaSdm sdm(config);
            std::vector<std::vector<u64>> addresses(stored, std::vector<u64>(aw));
            std::vector<std::vector<u64>> data(stored, std::vector<u64>(dw));
            for (u32 q = 0; q < stored; ++q) {
                for (u32 i = 0; i < aw; ++i) addresses[q][i] = next_word(rng);
                for (u32 i = 0; i < dw; ++i) data[q][i] = next_word(rng);
                data[q][dw - 1] &= tail;
                sdm.write(addresses[q].data(), data[q].data());
            }
            for (u32 q = 0; q < stored; ++q) {
                activation_sum += sdm.read(addresses[q].data(), out.data());
                u64 diff = 0;
                for (u32 i = 0; i < dw; ++i) {
                    diff += static_cast<u64>(__builtin_popcountll(out[i] ^ data[q][i]));
                }
                bit_errors += diff;
                bits += data_bits;
                if (diff == 0) ++exact_hits;
                ++probes;
            }
        }

        SdmRecallPoint point;
        point.stored_patterns = stored;
        point.trials = trials;
        point.measured = probes ? static_cast<double>(exact_hits) / static_cast<double>(probes) : 0.0;
        point.predicted =
            sdm_predicted_recall(stored, config.locations, config.address_bits, radius, data_bits);
        point.measured_bit_error =
            bits ? static_cast<double>(bit_errors) / static_cast<double>(bits) : 0.0;
        point.predicted_bit_error =
            sdm_predicted_bit_error(stored, config.locations, config.address_bits, radius);
        point.mean_activation =
            probes ? static_cast<double>(activation_sum) / static_cast<double>(probes) : 0.0;
        curve.points.push_back(point);

        curve.max_abs_error =
            std::max(curve.max_abs_error, std::fabs(point.measured - point.predicted));
        if (lambda > 0.0) {
            curve.max_activation_relative_error =
                std::max(curve.max_activation_relative_error,
                         std::fabs(point.mean_activation - lambda) / lambda);
        }
    }

    curve.collapses_past_capacity = curve.points.front().measured > 0.99 &&
                                    curve.points.back().measured < 0.05;

    const auto half_recall_load = [](const std::vector<SdmRecallPoint>& points,
                                     double SdmRecallPoint::*member) -> double {
        for (std::size_t i = 1; i < points.size(); ++i) {
            const double a = points[i - 1].*member;
            const double b = points[i].*member;
            if ((a - 0.5) * (b - 0.5) <= 0.0 && a != b) {
                const double log_a = std::log2(static_cast<double>(points[i - 1].stored_patterns));
                const double log_b = std::log2(static_cast<double>(points[i].stored_patterns));
                return std::pow(2.0, log_a + (0.5 - a) / (b - a) * (log_b - log_a));
            }
        }
        return 0.0;
    };
    curve.measured_half_recall_load = half_recall_load(curve.points, &SdmRecallPoint::measured);
    curve.predicted_half_recall_load = half_recall_load(curve.points, &SdmRecallPoint::predicted);
    return curve;
}

/* ------------------------------------------------------------------------ */
/* Learning Ladder                                                          */
/* ------------------------------------------------------------------------ */

const char* learning_ladder_level_name(LearningLadderLevel level) noexcept {
    switch (level) {
        case LearningLadderLevel::L0_Retrieval: return "L0_retrieval";
        case LearningLadderLevel::L1_Plasticity: return "L1_plasticity";
        case LearningLadderLevel::L2_Holdout: return "L2_holdout";
        case LearningLadderLevel::L3_Transfer: return "L3_transfer";
        case LearningLadderLevel::L4_Metacognitive: return "L4_metacognitive";
    }
    return "L0_retrieval";
}

LadderVerdict classify_learning_ladder(const LadderMeasurement& m) noexcept {
    LadderVerdict verdict;

    const bool retrieval = m.retrieval_accuracy_gain > 0.0;
    const bool train_gain = (m.train_bpb_before - m.train_bpb_after) > 0.0;
    const bool holdout_valid =
        m.has_bare_model_holdout && std::isfinite(m.holdout_bpb_frozen_control) &&
        std::isfinite(m.holdout_bpb_candidate) && m.holdout_bpb_frozen_control > 0.0;
    const double sesoi = m.l2_sesoi_bpb > 0.0 ? m.l2_sesoi_bpb : 0.01;

    verdict.holdout_bpb_gain = m.holdout_bpb_frozen_control - m.holdout_bpb_candidate;
    verdict.frozen_control_bpb = m.holdout_bpb_frozen_control;
    verdict.l0_retrieval_only = retrieval;
    verdict.highest = LearningLadderLevel::L0_Retrieval;
    verdict.is_learning = false;

    if (retrieval) {
        verdict.claim = "L0:retrieval-not-learning";
    } else if (train_gain) {
        verdict.claim = "L1:train-bpb-plasticity-not-learning";
        verdict.highest = LearningLadderLevel::L1_Plasticity;
    } else {
        verdict.claim = "L0:no-evidence";
    }

    if (!holdout_valid) {
        verdict.nodata = "NODATA:no-bare-model-holdout";
        return verdict;
    }

    if (!(verdict.holdout_bpb_gain >= sesoi)) {
        verdict.nodata = "NODATA:no-holdout-bpb-gain-vs-frozen-control";
        if (train_gain) {
            verdict.highest = LearningLadderLevel::L1_Plasticity;
            verdict.claim = "L1:holdout-gain-below-sesoi";
        }
        return verdict;
    }

    verdict.highest = LearningLadderLevel::L2_Holdout;
    verdict.is_learning = true;
    verdict.claim = "L2:bare-model-holdout-bpb-gain-vs-frozen-control";

    if (m.has_second_task_holdout && m.transfer_holdout_gain >= sesoi) {
        verdict.highest = LearningLadderLevel::L3_Transfer;
        verdict.claim = "L3:cross-task-holdout-transfer";
        if (m.meta_control_present && m.meta_gain_over_control >= sesoi) {
            verdict.highest = LearningLadderLevel::L4_Metacognitive;
            verdict.claim = "L4:metacognitive-gain-over-control";
        }
    }
    return verdict;
}

/* ------------------------------------------------------------------------ */
/* 3-timescale Echo State Network + RLS readout                             */
/* ------------------------------------------------------------------------ */

std::vector<double> esn_random_reservoir(u32 n, u64 seed) {
    std::vector<double> w(static_cast<std::size_t>(n) * n);
    u64 rng = seed;
    for (double& value : w) value = next_unit(rng);
    return w;
}

double esn_spectral_radius_estimate(const double* w, u32 n, u32 iterations) noexcept {
    if (!w || n == 0 || iterations == 0) return 0.0;
    std::vector<double> v(n), wv(n);
    const double inv_sqrt_n = 1.0 / std::sqrt(static_cast<double>(n));
    for (u32 i = 0; i < n; ++i) v[i] = inv_sqrt_n;

    double sigma = 0.0;
    for (u32 it = 0; it < iterations; ++it) {
        for (u32 i = 0; i < n; ++i) {
            double acc = 0.0;
            const double* row = w + static_cast<std::size_t>(i) * n;
            for (u32 j = 0; j < n; ++j) acc += row[j] * v[j];
            wv[i] = acc;
        }
        double norm2 = 0.0;
        for (u32 i = 0; i < n; ++i) norm2 += wv[i] * wv[i];
        sigma = std::sqrt(norm2);
        if (!(sigma > 0.0) || !std::isfinite(sigma)) return sigma;
        for (u32 i = 0; i < n; ++i) v[i] = wv[i] / sigma;
    }
    return sigma;
}

bool esn_scale_spectral_radius(double* w, u32 n, double target_radius) {
    if (!w || n == 0 || !(target_radius > 0.0)) return false;
    const double rho = esn_spectral_radius_estimate(w, n);
    if (!(rho > 0.0) || !std::isfinite(rho)) return false;
    const double factor = target_radius / rho;
    const std::size_t total = static_cast<std::size_t>(n) * n;
    for (std::size_t i = 0; i < total; ++i) w[i] *= factor;
    return true;
}

double esn_separation_factor(const double* w, u32 n, double leak, u64 seed,
                             u32 steps) noexcept {
    if (!w || n == 0 || !(leak > 0.0) || !(leak <= 1.0) || steps == 0) return 0.0;
    constexpr double kEps = 1e-3;

    std::vector<double> x(n), y(n), wx(n), wy(n), direction(n);
    u64 rng = mix64(seed ^ 0x5E9A11ULL);
    for (u32 i = 0; i < n; ++i) x[i] = next_unit(rng);
    double direction_norm2 = 0.0;
    for (u32 i = 0; i < n; ++i) {
        direction[i] = next_unit(rng);
        direction_norm2 += direction[i] * direction[i];
    }
    direction_norm2 = std::sqrt(direction_norm2);
    if (!(direction_norm2 > 0.0)) return 0.0;
    for (u32 i = 0; i < n; ++i) y[i] = x[i] + kEps * direction[i] / direction_norm2;

    for (u32 t = 0; t < steps; ++t) {
        for (u32 i = 0; i < n; ++i) {
            const double* row = w + static_cast<std::size_t>(i) * n;
            double acc_x = 0.0;
            double acc_y = 0.0;
            for (u32 j = 0; j < n; ++j) {
                acc_x += row[j] * x[j];
                acc_y += row[j] * y[j];
            }
            wx[i] = acc_x;
            wy[i] = acc_y;
        }
        for (u32 i = 0; i < n; ++i) {
            x[i] = (1.0 - leak) * x[i] + leak * std::tanh(wx[i]);
            y[i] = (1.0 - leak) * y[i] + leak * std::tanh(wy[i]);
        }
    }

    double distance2 = 0.0;
    for (u32 i = 0; i < n; ++i) {
        const double d = y[i] - x[i];
        distance2 += d * d;
    }
    return std::sqrt(distance2) / kEps;
}

EsnReservoirAudit audit_esn_reservoir(const double* w, u32 n, double leak, u64 seed,
                                     u32 steps) noexcept {
    EsnReservoirAudit audit;
    if (!w || n == 0) {
        audit.nodata_reason = "NODATA:invalid-reservoir";
        return audit;
    }
    audit.estimated_spectral_radius = esn_spectral_radius_estimate(w, n);
    audit.separation_factor = esn_separation_factor(w, n, leak, seed, steps);
    audit.diverges = audit.separation_factor > 1.0;
    audit.contractive = audit.estimated_spectral_radius < 1.0 && !audit.diverges;
    audit.valid = audit.contractive;
    audit.nodata_reason = audit.valid ? "" : "NODATA:non-contractive-reservoir";
    return audit;
}

EsnRls::EsnRls(const EsnRlsConfig& config) : config_(config) {
    n_ = config_.reservoir_size;
    in_ = config_.input_size;
    feature_count_ = esn_feature_count(n_);

    const bool config_ok =
        n_ > 0 && n_ <= kEsnMaxReservoir && in_ > 0 && in_ <= 1024 &&
        std::isfinite(config_.spectral_radius) && std::isfinite(config_.input_scaling) &&
        config_.leak_fast > 0.0 && config_.leak_fast <= 1.0 && config_.leak_mid > 0.0 &&
        config_.leak_mid <= 1.0 && config_.leak_slow > 0.0 && config_.leak_slow <= 1.0 &&
        config_.ridge > 0.0 && config_.forgetting > 0.0 && config_.forgetting <= 1.0;
    if (!config_ok) return;

    w_ = esn_random_reservoir(n_, config_.seed);
    if (config_.spectral_radius > 0.0) {
        esn_scale_spectral_radius(w_.data(), n_, config_.spectral_radius);
    }

    u64 rng = config_.seed ^ 0x9E3779B97F4A7C15ULL;
    w_in_.resize(static_cast<std::size_t>(n_) * in_);
    for (double& value : w_in_) value = config_.input_scaling * next_unit(rng);
    bias_.resize(n_);
    for (double& value : bias_) value = 0.1 * next_unit(rng);

    x_fast_.assign(n_, 0.0);
    x_mid_.assign(n_, 0.0);
    x_slow_.assign(n_, 0.0);
    next_.assign(n_, 0.0);
    features_.assign(feature_count_, 0.0);
    features_.back() = 1.0;
    weights_.assign(feature_count_, 0.0);
    p_.assign(static_cast<std::size_t>(feature_count_) * feature_count_, 0.0);
    for (u32 i = 0; i < feature_count_; ++i) {
        p_[static_cast<std::size_t>(i) * feature_count_ + i] = 1.0 / config_.ridge;
    }
    phi_.resize(feature_count_);
    pphi_.resize(feature_count_);
    gain_.resize(feature_count_);

    /* The contraction bound ||J|| <= (1 - a) + a ||W||_2 holds for every leak
     * in (0, 1] when ||W||_2 < 1, so auditing the fastest timescale (the most
     * responsive, largest a) is the sharpest detector of non-contraction. */
    reservoir_ = audit_esn_reservoir(w_.data(), n_, config_.leak_fast,
                                    config_.seed ^ 0xA5A5A5ULL);
    valid_ = reservoir_.valid;
}

const std::vector<double>& EsnRls::step(const double* input) {
    if (n_ == 0 || w_.empty() || features_.empty()) return features_;

    std::vector<double>* states[3] = {&x_fast_, &x_mid_, &x_slow_};
    const double leaks[3] = {config_.leak_fast, config_.leak_mid, config_.leak_slow};
    for (int k = 0; k < 3; ++k) {
        std::vector<double>& state = *states[k];
        const double leak = leaks[k];
        for (u32 i = 0; i < n_; ++i) {
            double z = bias_[i];
            const double* row = w_.data() + static_cast<std::size_t>(i) * n_;
            for (u32 j = 0; j < n_; ++j) z += row[j] * state[j];
            if (input) {
                const double* in_row = w_in_.data() + static_cast<std::size_t>(i) * in_;
                for (u32 j = 0; j < in_; ++j) z += in_row[j] * input[j];
            }
            next_[i] = (1.0 - leak) * state[i] + leak * std::tanh(z);
        }
        state.swap(next_);
    }

    for (u32 i = 0; i < n_; ++i) {
        features_[i] = x_fast_[i];
        features_[n_ + i] = x_mid_[i];
        features_[2u * n_ + i] = x_slow_[i];
    }
    features_.back() = 1.0;

    double max_abs = 0.0;
    for (const double value : features_) max_abs = std::max(max_abs, std::fabs(value));
    max_feature_abs_ = std::max(max_feature_abs_, max_abs);
    return features_;
}

bool EsnRls::train(const double* input, double target) {
    if (!valid_) return false;
    const std::vector<double>& phi = step(input);
    const u32 f = feature_count_;

    for (u32 i = 0; i < f; ++i) {
        double acc = 0.0;
        for (u32 j = 0; j < f; ++j) acc += p_[static_cast<std::size_t>(i) * f + j] * phi[j];
        pphi_[i] = acc;
    }
    double denom = config_.forgetting;
    for (u32 i = 0; i < f; ++i) denom += phi[i] * pphi_[i];
    if (!(denom > 0.0) || !std::isfinite(denom)) {
        readout_finite_ = false;
        return false;
    }
    for (u32 i = 0; i < f; ++i) gain_[i] = pphi_[i] / denom;

    double prediction = 0.0;
    for (u32 i = 0; i < f; ++i) prediction += weights_[i] * phi[i];
    const double error = target - prediction;
    for (u32 i = 0; i < f; ++i) weights_[i] += gain_[i] * error;

    for (u32 i = 0; i < f; ++i) {
        for (u32 j = 0; j < f; ++j) {
            const std::size_t idx = static_cast<std::size_t>(i) * f + j;
            p_[idx] = (p_[idx] - gain_[i] * pphi_[j]) / config_.forgetting;
        }
    }
    /* The exact update is symmetric; re-symmetrise to stop rounding drift. */
    for (u32 i = 0; i < f; ++i) {
        for (u32 j = i + 1; j < f; ++j) {
            const std::size_t ij = static_cast<std::size_t>(i) * f + j;
            const std::size_t ji = static_cast<std::size_t>(j) * f + i;
            const double mean = 0.5 * (p_[ij] + p_[ji]);
            p_[ij] = mean;
            p_[ji] = mean;
        }
    }

    ++updates_;
    double updated = 0.0;
    double l1 = 0.0;
    for (u32 i = 0; i < f; ++i) {
        updated += weights_[i] * phi[i];
        l1 += std::fabs(weights_[i]);
    }
    max_abs_output_ = std::max(max_abs_output_, std::fabs(updated));
    max_output_l1_bound_ = std::max(max_output_l1_bound_, l1);
    return true;
}

double EsnRls::predict(const double* input) {
    if (!valid_) return 0.0;
    const std::vector<double>& phi = step(input);
    double output = 0.0;
    double l1 = 0.0;
    for (u32 i = 0; i < feature_count_; ++i) {
        output += weights_[i] * phi[i];
        l1 += std::fabs(weights_[i]);
    }
    max_abs_output_ = std::max(max_abs_output_, std::fabs(output));
    max_output_l1_bound_ = std::max(max_output_l1_bound_, l1);
    return output;
}

EsnRlsReport EsnRls::report() const {
    EsnRlsReport report;
    report.reservoir = reservoir_;
    report.updates = updates_;
    report.max_abs_output = max_abs_output_;
    report.max_feature_abs = max_feature_abs_;

    double weight_l1 = 0.0;
    bool finite = readout_finite_;
    for (const double value : weights_) {
        if (!std::isfinite(value)) finite = false;
        weight_l1 += std::fabs(value);
    }
    report.weight_l1 = weight_l1;
    report.output_l1_bound = std::max(max_output_l1_bound_, weight_l1);

    const u32 f = feature_count_;
    if (p_.size() != static_cast<std::size_t>(f) * f) {
        report.finite = false;
        report.bounded = false;
        report.p_positive_diagonal = false;
        return report;
    }

    double trace = 0.0;
    double asymmetry = 0.0;
    bool positive_diagonal = true;
    for (u32 i = 0; i < f; ++i) {
        const double diagonal = p_[static_cast<std::size_t>(i) * f + i];
        trace += diagonal;
        if (!(diagonal > 0.0)) positive_diagonal = false;
        if (!std::isfinite(diagonal)) finite = false;
        for (u32 j = i + 1; j < f; ++j) {
            const double a = p_[static_cast<std::size_t>(i) * f + j];
            const double b = p_[static_cast<std::size_t>(j) * f + i];
            if (!std::isfinite(a) || !std::isfinite(b)) finite = false;
            asymmetry = std::max(asymmetry, std::fabs(a - b) / (1.0 + std::fabs(a) + std::fabs(b)));
        }
    }
    report.p_trace = trace;
    report.p_symmetric = asymmetry <= 1e-6;
    report.p_positive_diagonal = positive_diagonal;
    report.finite = finite;
    report.bounded = finite && positive_diagonal && weight_l1 <= kEsnOutputL1Cap &&
                     trace <= kEsnPTraceCap;
    return report;
}

void EsnRls::reset_state() {
    for (double& value : x_fast_) value = 0.0;
    for (double& value : x_mid_) value = 0.0;
    for (double& value : x_slow_) value = 0.0;
    for (u32 i = 0; i + 1 < feature_count_; ++i) features_[i] = 0.0;
    if (!features_.empty()) features_.back() = 1.0;
}

LadderVerdict esn_ladder_tag(const EsnLadderEvidence& evidence) noexcept {
    LadderMeasurement measurement;
    measurement.retrieval_accuracy_gain = evidence.retrieval_accuracy_gain;
    measurement.train_bpb_before = evidence.train_bpb_before;
    measurement.train_bpb_after = evidence.train_bpb_after;
    measurement.has_bare_model_holdout = evidence.has_bare_model_holdout;
    measurement.holdout_bpb_frozen_control = evidence.holdout_bpb_frozen_control;
    measurement.holdout_bpb_candidate = evidence.holdout_bpb_candidate;
    measurement.l2_sesoi_bpb = evidence.l2_sesoi_bpb;
    return classify_learning_ladder(measurement);
}

/* ------------------------------------------------------------------------ */
/* Self-check                                                               */
/* ------------------------------------------------------------------------ */

bool qile_eqprop_self_check(double* recall_law_abs_error) noexcept {
    const std::vector<u32> distances{0, 16, 32, 64, 128};
    const CopyRingRecallCurve curve =
        measure_copy_ring_recall(64, distances, 256, 0x51e5eedULL,
                                 CopyRingPolicy::UniformReplace);
    if (recall_law_abs_error) *recall_law_abs_error = curve.max_abs_error_vs_law;
    if (curve.points.empty()) return false;
    return curve.unbounded_control_recalls && curve.max_abs_error_vs_analytic <= 0.1 &&
           curve.points.front().measured > 0.99;
}

} // namespace cyber::frontier
