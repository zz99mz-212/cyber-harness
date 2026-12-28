/* Plan 31 (E13 / CW_31_33): bit-packed replica-exchange (parallel tempering).
 *
 * CLASSICAL Metropolis-Hastings with replica exchange on CPU words.
 * No quantum hardware, no quantum state, no quantum speedup is claimed.
 * The AVX2 energy kernel is always compiled on x86_64 using per-function
 * __attribute__((target("avx2,fma"))) (ADR-0004, no global -mavx2 required);
 * temper_avx2_available() queries runtime CPUID and temper_energy_avx2()
 * dispatches at runtime, falling back to the scalar XOR+POPCNT oracle
 * otherwise.
 *
 * Bit packing: 64 spins per uint64_t, bit i of word w is spin 64*w + i.
 * Energy:      E(s) = sum_c w_c * [ parity_c(s) != target_c ]
 *              parity_c(s) = XOR_terms popcount(s[word] & mask) & 1
 */

#include "cyber/frontier_tempering.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <utility>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CYBER_TEMPER_X86_64 1
#endif

namespace cyber::frontier {
namespace {

inline uint32_t round_up4(uint32_t n) noexcept { return (n + 3u) & ~3u; }

/* XOR+POPCNT parity of one clause, scalar oracle. */
inline uint8_t clause_parity_scalar(const TemperModel& model, uint32_t c,
                                   const uint64_t* spins) noexcept {
    uint64_t acc = 0;
    for (uint32_t t = model.term_ptr[c]; t < model.term_ptr[c + 1]; ++t) {
        acc ^= model.term_mask[t] & spins[model.term_word[t]];
    }
    return static_cast<uint8_t>(__builtin_parityll(acc));
}

inline int64_t clause_energy(const TemperModel& model, uint32_t c, uint8_t parity) noexcept {
    return parity == model.clause_target[c] ? 0 : static_cast<int64_t>(model.clause_weight[c]);
}

/* Exact integer flip delta from the cached clause parities. */
inline int64_t flip_delta_impl(const TemperModel& model, const uint8_t* clause_parity,
                              uint32_t spin) noexcept {
    int64_t delta = 0;
    for (uint32_t k = model.spin_clause_ptr[spin]; k < model.spin_clause_ptr[spin + 1]; ++k) {
        const uint32_t c = model.spin_clause_idx[k];
        const int64_t w = static_cast<int64_t>(model.clause_weight[c]);
        delta += (clause_parity[c] == model.clause_target[c]) ? w : -w;
    }
    return delta;
}

/* Uniform spin index in [0, n).  The modulo bias is < n / 2^64 (documented). */
inline uint32_t uniform_spin(uint64_t& rng, uint32_t n) noexcept {
    return static_cast<uint32_t>(temper_splitmix64(rng) % n);
}

/* Track the best configuration seen by one chain. */
inline void track_best(const TemperReplica& replica, std::vector<uint64_t>& best_spins,
                       int64_t& best_energy) noexcept {
    if (replica.energy < best_energy) {
        best_energy = replica.energy;
        best_spins = replica.spins;
    }
}

/* Append little-endian bytes of one integer to a canonical buffer. */
template <typename T>
void append_le(std::string& out, T value) {
    for (std::size_t i = 0; i < sizeof(T); ++i) {
        out.push_back(static_cast<char>((static_cast<unsigned long long>(value) >> (8 * i)) & 0xffu));
    }
}

std::string format_double(double v) {
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%.17g", v);
    return std::string(buf);
}

} // namespace

/* ========================================================================== */
/* Model construction                                                         */
/* ========================================================================== */
void temper_model_init(TemperModel& model, uint32_t num_spins) {
    model = TemperModel{};
    model.num_spins = num_spins;
    model.num_words = (num_spins + kTemperSpinsPerWord - 1) / kTemperSpinsPerWord;
    model.term_ptr.push_back(0);
}

bool temper_add_clause(TemperModel& model, const uint64_t* word_masks,
                       uint32_t weight, uint8_t target) {
    if (word_masks == nullptr || weight == 0 || target > 1 || model.num_spins == 0 ||
        model.num_words == 0) {
        return false;
    }
    uint32_t added = 0;
    for (uint32_t w = 0; w < model.num_words; ++w) {
        if (word_masks[w] == 0) continue;
        model.term_word.push_back(w);
        model.term_mask.push_back(word_masks[w]);
        ++added;
    }
    if (added == 0) return false; /* an empty clause is a no-op, refuse it */
    model.clause_weight.push_back(weight);
    model.clause_target.push_back(target);
    model.term_ptr.push_back(static_cast<uint32_t>(model.term_mask.size()));
    /* Derived arrays are stale now. */
    model.num_clause_lanes = 0;
    model.dense_mask.clear();
    model.spin_clause_ptr.clear();
    model.spin_clause_idx.clear();
    return true;
}

bool temper_model_valid(const TemperModel& model) noexcept {
    if (model.num_spins == 0) return false;
    if (model.num_words != (model.num_spins + kTemperSpinsPerWord - 1) / kTemperSpinsPerWord) {
        return false;
    }
    if (model.term_ptr.empty() || model.term_ptr.front() != 0) return false;
    if (model.term_ptr.back() != model.term_mask.size()) return false;
    if (model.term_word.size() != model.term_mask.size()) return false;
    const uint32_t clauses = temper_num_clauses(model);
    if (model.clause_weight.size() != clauses || model.clause_target.size() != clauses) {
        return false;
    }
    for (uint32_t c = 0; c < clauses; ++c) {
        if (model.clause_weight[c] == 0 || model.clause_target[c] > 1) return false;
        if (model.term_ptr[c] >= model.term_ptr[c + 1]) return false;
        for (uint32_t t = model.term_ptr[c]; t < model.term_ptr[c + 1]; ++t) {
            if (model.term_word[t] >= model.num_words || model.term_mask[t] == 0) return false;
        }
    }
    /* Terms in the last word must not select spins past num_spins. */
    const uint32_t used = model.num_spins % kTemperSpinsPerWord;
    if (used != 0 && !model.term_mask.empty()) {
        const uint64_t allowed = (used == 64) ? ~0ull : ((1ull << used) - 1ull);
        for (uint32_t t = 0; t < model.term_mask.size(); ++t) {
            if (model.term_word[t] + 1 == model.num_words && (model.term_mask[t] & ~allowed)) {
                return false;
            }
        }
    }
    return true;
}

bool temper_model_has_derived(const TemperModel& model) noexcept {
    return !model.dense_mask.empty() && model.spin_clause_ptr.size() == model.num_spins + 1;
}

bool temper_model_finalize(TemperModel& model) {
    if (!temper_model_valid(model)) return false;
    const uint32_t clauses = temper_num_clauses(model);
    const uint32_t lanes = round_up4(clauses);

    /* Word-major dense masks so four clauses at one word load contiguously.
     * The clause tail is zero padded, so the AVX2 loads never run past the end. */
    model.num_clause_lanes = lanes;
    model.dense_mask.assign(static_cast<std::size_t>(model.num_words) * lanes, 0);
    for (uint32_t c = 0; c < clauses; ++c) {
        for (uint32_t t = model.term_ptr[c]; t < model.term_ptr[c + 1]; ++t) {
            model.dense_mask[static_cast<std::size_t>(model.term_word[t]) * lanes + c] |=
                model.term_mask[t];
        }
    }

    /* Per-spin incident clause lists. */
    std::vector<uint32_t> count(model.num_spins, 0);
    for (uint32_t t = 0; t < model.term_mask.size(); ++t) {
        uint64_t m = model.term_mask[t];
        while (m) {
            const uint32_t b = static_cast<uint32_t>(__builtin_ctzll(m));
            m &= m - 1;
            const uint32_t spin = model.term_word[t] * kTemperSpinsPerWord + b;
            if (spin >= model.num_spins) return false; /* guarded by valid() */
            ++count[spin];
        }
    }
    model.spin_clause_ptr.assign(model.num_spins + 1, 0);
    for (uint32_t i = 0; i < model.num_spins; ++i) {
        model.spin_clause_ptr[i + 1] = model.spin_clause_ptr[i] + count[i];
    }
    model.spin_clause_idx.assign(model.spin_clause_ptr.back(), 0);
    std::vector<uint32_t> fill(model.spin_clause_ptr.begin(), model.spin_clause_ptr.end() - 1);
    for (uint32_t c = 0; c < clauses; ++c) {
        for (uint32_t t = model.term_ptr[c]; t < model.term_ptr[c + 1]; ++t) {
            uint64_t m = model.term_mask[t];
            while (m) {
                const uint32_t b = static_cast<uint32_t>(__builtin_ctzll(m));
                m &= m - 1;
                const uint32_t spin = model.term_word[t] * kTemperSpinsPerWord + b;
                model.spin_clause_idx[fill[spin]++] = c;
            }
        }
    }
    return true;
}

std::string temper_model_digest(const TemperModel& model) {
    std::string buf = "cyber.frontier_tempering.model.v1";
    append_le(buf, model.num_spins);
    append_le(buf, temper_num_clauses(model));
    for (std::size_t i = 0; i < model.term_ptr.size(); ++i) append_le(buf, model.term_ptr[i]);
    for (std::size_t i = 0; i < model.term_word.size(); ++i) append_le(buf, model.term_word[i]);
    for (std::size_t i = 0; i < model.term_mask.size(); ++i) append_le(buf, model.term_mask[i]);
    for (std::size_t i = 0; i < model.clause_weight.size(); ++i) append_le(buf, model.clause_weight[i]);
    for (std::size_t i = 0; i < model.clause_target.size(); ++i) append_le(buf, model.clause_target[i]);
    return cyber::core::sha256_hex(buf);
}

/* ========================================================================== */
/* Deterministic PRNG                                                         */
/* ========================================================================== */
uint64_t temper_splitmix64(uint64_t& state) noexcept {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double temper_unit(uint64_t& state) noexcept {
    return static_cast<double>(temper_splitmix64(state) >> 11) * (1.0 / 9007199254740992.0);
}

std::vector<double> temper_temperature_ladder(uint32_t num_replicas, double t_min,
                                              double t_max) {
    std::vector<double> ladder;
    if (num_replicas == 0) return ladder;
    ladder.resize(num_replicas);
    if (num_replicas == 1) {
        ladder[0] = t_min;
        return ladder;
    }
    const double ratio = t_max / t_min;
    const double denom = static_cast<double>(num_replicas - 1);
    for (uint32_t k = 0; k < num_replicas; ++k) {
        ladder[k] = t_min * std::pow(ratio, static_cast<double>(k) / denom);
    }
    return ladder;
}

/* ========================================================================== */
/* Energy kernels                                                             */
/* ========================================================================== */
int64_t temper_energy_scalar(const TemperModel& model, const uint64_t* spins) noexcept {
    int64_t energy = 0;
    const uint32_t clauses = temper_num_clauses(model);
    for (uint32_t c = 0; c < clauses; ++c) {
        energy += clause_energy(model, c, clause_parity_scalar(model, c, spins));
    }
    return energy;
}

namespace {

std::atomic<uint64_t> g_temper_avx2_calls{0};
std::atomic<uint64_t> g_temper_scalar_calls{0};

} // namespace

uint64_t temper_avx2_calls() noexcept {
    return g_temper_avx2_calls.load(std::memory_order_relaxed);
}

uint64_t temper_scalar_calls() noexcept {
    return g_temper_scalar_calls.load(std::memory_order_relaxed);
}

void temper_reset_dispatch_counters() noexcept {
    g_temper_avx2_calls.store(0, std::memory_order_relaxed);
    g_temper_scalar_calls.store(0, std::memory_order_relaxed);
}

bool temper_avx2_available() noexcept {
#if defined(CYBER_TEMPER_X86_64) && (defined(__GNUC__) || defined(__clang__))
    return __builtin_cpu_supports("avx2") != 0;
#else
    return false;
#endif
}

#if defined(CYBER_TEMPER_X86_64)
namespace {

/* Per-64-bit-lane popcount: nibble LUT shuffle + byte sum via sad_epu8. */
__attribute__((always_inline, target("avx2,fma")))
inline __m256i popcount64_lanes(__m256i v) noexcept {
    const __m256i lut = _mm256_setr_epi8(0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4,
                                        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4);
    const __m256i low = _mm256_set1_epi8(0x0f);
    const __m256i lo = _mm256_and_si256(v, low);
    const __m256i hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), low);
    const __m256i pc = _mm256_add_epi8(_mm256_shuffle_epi8(lut, lo),
                                      _mm256_shuffle_epi8(lut, hi));
    return _mm256_sad_epu8(pc, _mm256_setzero_si256());
}

__attribute__((noinline, noipa, target("avx2,fma")))
int64_t temper_energy_avx2_impl(const TemperModel& model, const uint64_t* spins) noexcept {
    g_temper_avx2_calls.fetch_add(1, std::memory_order_relaxed);
    const uint32_t clauses = temper_num_clauses(model);
    const uint32_t lanes = model.num_clause_lanes;
    int64_t energy = 0;
    uint32_t c = 0;
    for (; c + kTemperAvx2ClauseLanes <= clauses; c += kTemperAvx2ClauseLanes) {
        __m256i acc = _mm256_setzero_si256();
        for (uint32_t w = 0; w < model.num_words; ++w) {
            const __m256i cfg = _mm256_set1_epi64x(static_cast<long long>(spins[w]));
            const __m256i mask = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(
                &model.dense_mask[static_cast<std::size_t>(w) * lanes + c]));
            acc = _mm256_xor_si256(acc, _mm256_and_si256(cfg, mask));
        }
        alignas(32) uint64_t sums[4];
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(sums), popcount64_lanes(acc));
        for (uint32_t l = 0; l < kTemperAvx2ClauseLanes; ++l) {
            const uint8_t parity = static_cast<uint8_t>(sums[l] & 1ull);
            energy += clause_energy(model, c + l, parity);
        }
    }
    for (; c < clauses; ++c) {
        energy += clause_energy(model, c, clause_parity_scalar(model, c, spins));
    }
    return energy;
}

} // namespace
#endif

int64_t temper_energy_avx2(const TemperModel& model, const uint64_t* spins) noexcept {
#if defined(CYBER_TEMPER_X86_64)
    if (temper_avx2_available() && temper_model_has_derived(model)) {
        return temper_energy_avx2_impl(model, spins);
    }
#endif
    g_temper_scalar_calls.fetch_add(1, std::memory_order_relaxed);
    return temper_energy_scalar(model, spins);
}

int64_t temper_flip_delta(const TemperModel& model, const uint8_t* clause_parity,
                          uint32_t spin) noexcept {
    if (!temper_model_has_derived(model) || spin >= model.num_spins) return 0;
    return flip_delta_impl(model, clause_parity, spin);
}

/* ========================================================================== */
/* Replica primitives                                                         */
/* ========================================================================== */
void temper_replica_init(const TemperModel& model, TemperReplica& replica,
                         const std::vector<uint64_t>* start, uint64_t seed) {
    replica.spins.assign(model.num_words, 0);
    if (start != nullptr && start->size() == model.num_words) {
        replica.spins = *start;
    } else {
        uint64_t rng = seed;
        for (uint32_t w = 0; w < model.num_words; ++w) replica.spins[w] = temper_splitmix64(rng);
        /* Canonicalize the padding bits of the last word to 0. */
        const uint32_t used = model.num_spins % kTemperSpinsPerWord;
        if (used != 0) replica.spins.back() &= (1ull << used) - 1ull;
    }
    const uint32_t clauses = temper_num_clauses(model);
    replica.clause_parity.assign(clauses, 0);
    for (uint32_t c = 0; c < clauses; ++c) {
        replica.clause_parity[c] = clause_parity_scalar(model, c, replica.spins.data());
    }
    replica.energy = temper_energy_scalar(model, replica.spins.data());
}

bool temper_metropolis_flip(const TemperModel& model, TemperReplica& replica,
                            uint64_t& rng_state, double beta) noexcept {
    if (!temper_model_has_derived(model) || model.num_spins == 0) return false;
    const uint32_t spin = uniform_spin(rng_state, model.num_spins);
    const int64_t delta = flip_delta_impl(model, replica.clause_parity.data(), spin);
    if (delta > 0) {
        const double u = temper_unit(rng_state);
        if (!(u < std::exp(-beta * static_cast<double>(delta)))) return false;
    }
    const uint32_t word = spin / kTemperSpinsPerWord;
    const uint32_t bit = spin % kTemperSpinsPerWord;
    replica.spins[word] ^= (1ull << bit);
    for (uint32_t k = model.spin_clause_ptr[spin]; k < model.spin_clause_ptr[spin + 1]; ++k) {
        replica.clause_parity[model.spin_clause_idx[k]] ^= 1u;
    }
    replica.energy += delta;
    return true;
}

bool temper_replica_swap(TemperReplica& a, double beta_a, TemperReplica& b,
                         double beta_b, uint64_t& rng_state) noexcept {
    const double arg = (beta_a - beta_b) * static_cast<double>(a.energy - b.energy);
    if (arg < 0.0 && !(temper_unit(rng_state) < std::exp(arg))) return false;
    std::swap(a, b);
    return true;
}

/* ========================================================================== */
/* Parallel-tempering driver                                                  */
/* ========================================================================== */
TemperResult temper_run(const TemperModel& model, const TemperParams& params) {
    TemperResult out;
    out.seed = params.seed;
    if (!temper_model_valid(model) || !temper_model_has_derived(model)) {
        out.detail = "NODATA:model-invalid-or-unfinalized";
        return out;
    }
    if (params.num_replicas == 0) {
        out.detail = "NODATA:zero-replicas";
        return out;
    }
    if (!(params.t_min > 0.0) || !(params.t_max > 0.0) ||
        params.t_min > params.t_max || params.sweeps == 0) {
        out.detail = "NODATA:invalid-params";
        return out;
    }
    if (!params.start_spins.empty() && params.start_spins.size() != model.num_words) {
        out.detail = "NODATA:start-spins-size-mismatch";
        return out;
    }

    const uint32_t k = params.num_replicas;
    const uint32_t flips = params.flips_per_sweep == 0 ? model.num_spins
                                                      : params.flips_per_sweep;
    out.sweeps = params.sweeps;
    out.flips_per_sweep = flips;
    out.replica_temperatures = temper_temperature_ladder(k, params.t_min, params.t_max);
    std::vector<double> beta(k);
    for (uint32_t i = 0; i < k; ++i) beta[i] = 1.0 / out.replica_temperatures[i];

    std::vector<TemperReplica> replicas(k);
    for (uint32_t i = 0; i < k; ++i) {
        /* Distinct, deterministic streams per replica; the ladder is identical
         * for identical seeds, so the whole run is reproducible. */
        temper_replica_init(model, replicas[i],
                             params.start_spins.empty() ? nullptr : &params.start_spins,
                             params.seed + 0x9E3779B97F4A7C15ULL * (i + 1));
    }

    out.swap_proposals.assign(k > 0 ? k - 1 : 0, 0);
    out.swap_accepts.assign(k > 0 ? k - 1 : 0, 0);

    int64_t best_energy = std::numeric_limits<int64_t>::max();
    std::vector<uint64_t> best_spins;
    uint64_t rng = params.seed;

    for (uint32_t s = 0; s < params.sweeps; ++s) {
        for (uint32_t i = 0; i < k; ++i) {
            for (uint32_t f = 0; f < flips; ++f) {
                ++out.flip_proposals;
                if (temper_metropolis_flip(model, replicas[i], rng, beta[i])) {
                    ++out.flip_accepts;
                    track_best(replicas[i], best_spins, best_energy);
                }
            }
        }
        /* Alternating pair parity keeps the swap schedule unbiased. */
        for (uint32_t p = (s & 1u); p + 1 < k; p += 2) {
            ++out.swap_proposals[p];
            if (temper_replica_swap(replicas[p], beta[p], replicas[p + 1], beta[p + 1], rng)) {
                ++out.swap_accepts[p];
            }
        }
    }

    out.replica_energies.resize(k);
    for (uint32_t i = 0; i < k; ++i) {
        out.replica_energies[i] = replicas[i].energy;
        track_best(replicas[i], best_spins, best_energy);
    }
    out.best_spins = std::move(best_spins);
    out.best_energy = best_energy;
    out.ok = true;

    /* Canonical receipt payload (fixed key order, %.17g doubles). */
    std::string payload = "{\"schema\":\"cyber.frontier_tempering.receipt.v1\"";
    payload += ",\"algorithm\":\"classical-replica-exchange-metropolis\"";
    payload += ",\"quantum_speedup\":false";
    payload += ",\"avx2_kernel\":" + std::string(temper_avx2_available() ? "true" : "false");
    payload += ",\"model_sha256\":\"" + temper_model_digest(model) + "\"";
    payload += ",\"num_spins\":" + std::to_string(model.num_spins);
    payload += ",\"num_clauses\":" + std::to_string(temper_num_clauses(model));
    payload += ",\"seed\":" + std::to_string(out.seed);
    payload += ",\"num_replicas\":" + std::to_string(k);
    payload += ",\"sweeps\":" + std::to_string(out.sweeps);
    payload += ",\"flips_per_sweep\":" + std::to_string(out.flips_per_sweep);
    payload += ",\"flip_proposals\":" + std::to_string(out.flip_proposals);
    payload += ",\"flip_accepts\":" + std::to_string(out.flip_accepts);
    payload += ",\"best_energy\":" + std::to_string(out.best_energy);
    payload += ",\"ladder\":[";
    for (uint32_t i = 0; i < k; ++i) {
        if (i) payload += ",";
        payload += format_double(out.replica_temperatures[i]);
    }
    payload += "],\"replica_energies\":[";
    for (uint32_t i = 0; i < k; ++i) {
        if (i) payload += ",";
        payload += std::to_string(out.replica_energies[i]);
    }
    payload += "],\"swap_proposals\":[";
    for (std::size_t i = 0; i < out.swap_proposals.size(); ++i) {
        if (i) payload += ",";
        payload += std::to_string(out.swap_proposals[i]);
    }
    payload += "],\"swap_accepts\":[";
    for (std::size_t i = 0; i < out.swap_accepts.size(); ++i) {
        if (i) payload += ",";
        payload += std::to_string(out.swap_accepts[i]);
    }
    payload += "],\"best_config_sha256\":\"";
    {
        std::string cfg;
        for (uint64_t w : out.best_spins) append_le(cfg, w);
        payload += cyber::core::sha256_hex(cfg);
    }
    payload += "\"}";
    out.canonical_payload = std::move(payload);
    out.receipt_sha256 = cyber::core::sha256_hex(out.canonical_payload);
    return out;
}

/* ========================================================================== */
/* Single-temperature controls                                                */
/* ========================================================================== */
namespace {

TemperChainResult run_chain(const TemperModel& model, uint64_t seed, uint64_t total_flips,
                            const std::vector<uint64_t>* start, bool anneal,
                            double t_start, double t_end) {
    TemperChainResult out;
    TemperReplica replica;
    temper_replica_init(model, replica, start, seed);
    uint64_t rng = seed;
    out.best_spins = replica.spins;
    out.best_energy = replica.energy;

    const uint32_t n = model.num_spins;
    const uint64_t sweeps = (total_flips + n - 1) / n;
    for (uint64_t s = 0; s < sweeps; ++s) {
        double temperature = t_start;
        if (anneal && sweeps > 1) {
            const double frac = static_cast<double>(s) / static_cast<double>(sweeps - 1);
            temperature = t_start * std::pow(t_end / t_start, frac);
        }
        const double beta = 1.0 / temperature;
        for (uint32_t f = 0; f < n; ++f) {
            ++out.proposals;
            if (temper_metropolis_flip(model, replica, rng, beta)) {
                ++out.accepts;
                track_best(replica, out.best_spins, out.best_energy);
            }
        }
    }
    out.final_energy = replica.energy;
    return out;
}

} // namespace

TemperChainResult temper_metropolis_run(const TemperModel& model, double temperature,
                                        uint64_t seed, uint64_t total_flips,
                                        const std::vector<uint64_t>* start) {
    return run_chain(model, seed, total_flips, start, false, temperature, temperature);
}

TemperChainResult temper_anneal_run(const TemperModel& model, double t_start, double t_end,
                                    uint64_t seed, uint64_t total_flips,
                                    const std::vector<uint64_t>* start) {
    return run_chain(model, seed, total_flips, start, true, t_start, t_end);
}

/* ========================================================================== */
/* Plan 34 §3.2 TSKE -- Tempered Sheaf-Kernel Exchange (classical CPU)        */
/* ========================================================================== */
namespace {

bool tske_validate(const TskeModel& model, std::string& why) {
    if (model.sites.empty()) {
        why = "empty-model";
        return false;
    }
    for (std::size_t i = 0; i < model.sites.size(); ++i) {
        const TskeSite& s = model.sites[i];
        if (s.num_states == 0) {
            why = "zero-local-states";
            return false;
        }
        if (s.local_energy.size() != s.num_states) {
            why = "local-energy-size-mismatch";
            return false;
        }
        for (double e : s.local_energy) {
            if (!std::isfinite(e)) {
                why = "nonfinite-local-energy";
                return false;
            }
        }
    }
    for (const TskeEdge& e : model.edges) {
        if (e.u >= model.sites.size() || e.v >= model.sites.size()) {
            why = "edge-endpoint-out-of-range";
            return false;
        }
        if (e.u == e.v) {
            why = "self-loop-edge";
            return false;
        }
        const std::size_t need_u =
            static_cast<std::size_t>(model.sites[e.u].num_states) * e.dim;
        const std::size_t need_v =
            static_cast<std::size_t>(model.sites[e.v].num_states) * e.dim;
        if (e.rho_uv.size() != need_u || e.rho_vu.size() != need_v) {
            why = "restriction-size-mismatch";
            return false;
        }
        for (std::size_t k = 0; k < e.rho_uv.size(); ++k) {
            if (!std::isfinite(e.rho_uv[k])) {
                why = "nonfinite-restriction";
                return false;
            }
        }
        for (std::size_t k = 0; k < e.rho_vu.size(); ++k) {
            if (!std::isfinite(e.rho_vu[k])) {
                why = "nonfinite-restriction";
                return false;
            }
        }
    }
    return true;
}

bool tske_state_valid(const TskeModel& model, const std::vector<uint32_t>& state,
                      std::string& why) {
    if (state.size() != model.sites.size()) {
        why = "state-size-mismatch";
        return false;
    }
    for (std::size_t i = 0; i < state.size(); ++i) {
        if (state[i] >= model.sites[i].num_states) {
            why = "state-out-of-range";
            return false;
        }
    }
    return true;
}

double tske_defect_override(const TskeModel& model, const std::vector<uint32_t>& state,
                            std::size_t override_site, uint32_t override_state) {
    double total = 0.0;
    for (const TskeEdge& e : model.edges) {
        const uint32_t su =
            (override_site == e.u) ? override_state : state[e.u];
        const uint32_t sv =
            (override_site == e.v) ? override_state : state[e.v];
        const double* ru = e.rho_uv.data() + static_cast<std::size_t>(su) * e.dim;
        const double* rv = e.rho_vu.data() + static_cast<std::size_t>(sv) * e.dim;
        for (uint32_t k = 0; k < e.dim; ++k) {
            const double d = ru[k] - rv[k];
            total += d * d;
        }
    }
    return total;
}

double tske_defect_impl(const TskeModel& model, const std::vector<uint32_t>& state) {
    return tske_defect_override(model, state, model.sites.size(), 0);
}

double tske_local_impl(const TskeModel& model, const std::vector<uint32_t>& state) {
    double total = 0.0;
    for (std::size_t i = 0; i < state.size(); ++i) {
        total += model.sites[i].local_energy[state[i]];
    }
    return total;
}

bool tske_accept(double log_alpha, uint64_t& rng) noexcept {
    if (std::isnan(log_alpha)) return false;
    if (log_alpha >= 0.0) return true;
    const double u = temper_unit(rng);
    return u < std::exp(log_alpha);
}

std::string tske_model_digest(const TskeModel& model) {
    std::string buf;
    append_le(buf, static_cast<uint64_t>(model.sites.size()));
    for (const TskeSite& s : model.sites) {
        append_le(buf, s.num_states);
        for (double e : s.local_energy) {
            append_le(buf, static_cast<uint64_t>(e == 0.0 ? 0 : 1));
            buf += format_double(e);
        }
    }
    append_le(buf, static_cast<uint64_t>(model.edges.size()));
    for (const TskeEdge& e : model.edges) {
        append_le(buf, e.u);
        append_le(buf, e.v);
        append_le(buf, e.dim);
        for (double r : e.rho_uv) buf += format_double(r);
        for (double r : e.rho_vu) buf += format_double(r);
    }
    return cyber::core::sha256_hex(buf);
}

struct TskeReplica {
    std::vector<uint32_t> state;
    double defect{0.0};
    double local{0.0};
};

TskeResult run_tske_impl(const TskeModel& model, const TskeParams& params,
                         bool plain_pt) {
    TskeResult out;
    out.algorithm = plain_pt ? "classical-plain-pt-flattened-control"
                             : "classical-tempered-sheaf-kernel-exchange";
    std::string why;
    if (!tske_validate(model, why)) {
        out.detail = "NODATA:" + why;
        return out;
    }
    if (params.num_replicas == 0) {
        out.detail = "NODATA:zero-replicas";
        return out;
    }
    if (!std::isfinite(params.t_min) || !std::isfinite(params.t_max) ||
        params.t_min <= 0.0 || params.t_max <= 0.0 ||
        params.t_max < params.t_min) {
        out.detail = "NODATA:invalid-temperature-ladder";
        return out;
    }
    if (!params.start_state.empty()) {
        if (!tske_state_valid(model, params.start_state, why)) {
            out.detail = "NODATA:invalid-start-state:" + why;
            return out;
        }
    }

    const uint32_t k = params.num_replicas;
    const uint32_t moves = params.moves_per_sweep == 0
                               ? static_cast<uint32_t>(model.sites.size())
                               : params.moves_per_sweep;
    out.seed = params.seed;
    out.sweeps = params.sweeps;
    out.replica_temperatures =
        temper_temperature_ladder(k, params.t_min, params.t_max);
    std::vector<double> beta(k, 1.0);
    for (uint32_t i = 0; i < k; ++i) {
        if (!std::isfinite(out.replica_temperatures[i]) ||
            out.replica_temperatures[i] <= 0.0) {
            out.detail = "NODATA:invalid-temperature-ladder";
            return out;
        }
        beta[i] = 1.0 / out.replica_temperatures[i];
    }

    std::vector<TskeReplica> reps(k);
    for (uint32_t r = 0; r < k; ++r) {
        TskeReplica& rep = reps[r];
        if (!params.start_state.empty()) {
            rep.state = params.start_state;
        } else {
            uint64_t init_rng = params.seed + 0x9E3779B97F4A7C15ULL * (r + 1);
            rep.state.resize(model.sites.size());
            for (std::size_t i = 0; i < model.sites.size(); ++i) {
                rep.state[i] = static_cast<uint32_t>(
                    temper_splitmix64(init_rng) % model.sites[i].num_states);
            }
        }
        rep.defect = tske_defect_impl(model, rep.state);
        rep.local = tske_local_impl(model, rep.state);
        if (!std::isfinite(rep.defect) || !std::isfinite(rep.local)) {
            out.detail = "NODATA:nonfinite-initial-energy";
            return out;
        }
    }

    std::vector<uint32_t> best_state = reps[0].state;
    double best_defect = reps[0].defect;
    double best_local = reps[0].local;
    double best_flat = best_local + best_defect;
    auto track = [&](const TskeReplica& rep) {
        const double flat = rep.local + rep.defect;
        if (flat < best_flat) {
            best_flat = flat;
            best_state = rep.state;
            best_defect = rep.defect;
            best_local = rep.local;
        }
    };
    for (uint32_t r = 1; r < k; ++r) track(reps[r]);

    uint64_t rng = params.seed;
    const std::size_t nsites = model.sites.size();
    for (uint32_t s = 0; s < params.sweeps; ++s) {
        for (uint32_t r = 0; r < k; ++r) {
            TskeReplica& rep = reps[r];
            for (uint32_t m = 0; m < moves; ++m) {
                const std::size_t site =
                    static_cast<std::size_t>(temper_splitmix64(rng) % nsites);
                const uint32_t num_states = model.sites[site].num_states;
                const uint32_t cand = static_cast<uint32_t>(
                    temper_splitmix64(rng) % num_states);
                ++out.move_proposals;
                if (cand == rep.state[site]) continue;
                const double old_d = rep.defect;
                const double new_d =
                    tske_defect_override(model, rep.state, site, cand);
                if (!std::isfinite(new_d)) {
                    out.detail = "NODATA:nonfinite-defect";
                    return out;
                }
                const double d_local =
                    model.sites[site].local_energy[cand] -
                    model.sites[site].local_energy[rep.state[site]];
                const double d_defect = new_d - old_d;
                /* TSKE: dU = dL + beta*dD.  Plain PT on flattened F = L+D:
                 * dU = beta*(dL + dD). */
                const double log_alpha =
                    plain_pt ? -beta[r] * (d_local + d_defect)
                             : -(d_local + beta[r] * d_defect);
                if (tske_accept(log_alpha, rng)) {
                    rep.state[site] = cand;
                    rep.defect = new_d;
                    rep.local += d_local;
                    ++out.move_accepts;
                    track(rep);
                }
            }
        }
        for (uint32_t p = (s & 1u); p + 1 < k; p += 2) {
            TskeReplica& a = reps[p];
            TskeReplica& b = reps[p + 1];
            ++out.swap_proposals;
            double log_alpha = 0.0;
            if (plain_pt) {
                const double fa = a.local + a.defect;
                const double fb = b.local + b.defect;
                log_alpha = (beta[p] - beta[p + 1]) * (fa - fb);
            } else {
                /* Swap acceptance uses D(s) ONLY (local U cancels). */
                log_alpha = (beta[p] - beta[p + 1]) * (a.defect - b.defect);
            }
            if (tske_accept(log_alpha, rng)) {
                std::swap(a, b);
                ++out.swap_accepts;
            }
        }
    }

    out.best_state = std::move(best_state);
    out.best_defect = best_defect;
    out.best_local_energy = best_local;
    out.replica_defects.resize(k);
    out.replica_local_energies.resize(k);
    for (uint32_t r = 0; r < k; ++r) {
        out.replica_defects[r] = reps[r].defect;
        out.replica_local_energies[r] = reps[r].local;
    }
    out.ok = true;
    out.detail = "OK";

    std::string payload = "{\"schema\":\"cyber.frontier.tske.receipt.v1\"";
    payload += ",\"algorithm\":\"" + out.algorithm + "\"";
    payload += ",\"quantum_speedup\":false";
    payload += ",\"swap_statistic\":\"";
    payload += plain_pt ? "flattened-energy" : "sheaf-defect-only";
    payload += "\",\"model_sha256\":\"" + tske_model_digest(model) + "\"";
    payload += ",\"seed\":" + std::to_string(out.seed);
    payload += ",\"num_replicas\":" + std::to_string(k);
    payload += ",\"sweeps\":" + std::to_string(out.sweeps);
    payload += ",\"move_proposals\":" + std::to_string(out.move_proposals);
    payload += ",\"move_accepts\":" + std::to_string(out.move_accepts);
    payload += ",\"swap_proposals\":" + std::to_string(out.swap_proposals);
    payload += ",\"swap_accepts\":" + std::to_string(out.swap_accepts);
    payload += ",\"best_defect\":" + format_double(out.best_defect);
    payload += ",\"best_local_energy\":" + format_double(out.best_local_energy);
    payload += "}";
    out.canonical_payload = std::move(payload);
    out.receipt_sha256 = cyber::core::sha256_hex(out.canonical_payload);
    return out;
}

} // namespace

bool tske_model_valid(const TskeModel& model, std::string* reason) {
    std::string why;
    const bool ok = tske_validate(model, why);
    if (reason != nullptr) *reason = ok ? std::string("OK") : why;
    return ok;
}

double tske_defect(const TskeModel& model, const std::vector<uint32_t>& state) {
    std::string why;
    if (!tske_validate(model, why) || !tske_state_valid(model, state, why)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    return tske_defect_impl(model, state);
}

double tske_local_energy(const TskeModel& model, const std::vector<uint32_t>& state) {
    std::string why;
    if (!tske_validate(model, why) || !tske_state_valid(model, state, why)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    return tske_local_impl(model, state);
}

TskeResult tske_run(const TskeModel& model, const TskeParams& params) {
    return run_tske_impl(model, params, false);
}

TskeResult tske_plain_pt_run(const TskeModel& model, const TskeParams& params) {
    return run_tske_impl(model, params, true);
}

} // namespace cyber::frontier
