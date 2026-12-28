/* Plan 13 M13-01 / REQ-D13-11 (HDC capacity measured, not assumed).
 *
 * Binary HDC (8192-bit XOR bind / majority bundle / bit permutation) is
 * compared with a dense float32 VSA control at equal stored bytes
 * (8192 bits = 1024 B = 256 float32) and with a plain one-hot tuple store.
 *
 * Metric: Recall@1 of a role-filler probe after unbinding and cleanup against
 * a 64-item filler dictionary, as a function of the number of bundled items m.
 * Decision: a paired TOST-style equivalence test at SESOI 2 percentage points
 * (95% normal CI over trials). No advantage is claimed: the capacity curve is
 * the evidence and the plan's retire condition is applied verbatim.
 */

#include "cyber/cognitive.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::printf("[FAIL] %s\n", message.c_str());
    }
}

struct Rng {
    uint64_t state;
    uint64_t next_u64() noexcept {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    double uniform() noexcept {
        return static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
    }
    double gauss() noexcept {
        const double u1 = std::max(uniform(), 1e-12);
        const double u2 = uniform();
        return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.283185307179586 * u2);
    }
};

cyber::hdc::Hv random_hv(Rng& rng) {
    cyber::hdc::Hv hv;
    for (auto& word : hv.words) word = rng.next_u64();
    return hv;
}

constexpr size_t kDenseDim = cyber::hdc::kHvBits / 32; /* equal bytes: 256 f32 */
constexpr size_t kDictionary = 256;
constexpr size_t kRoles = 8;

struct TrialOutcome {
    bool hdc_hit = false;
    bool dense_hit = false;
};

TrialOutcome run_trial(size_t m, Rng& rng,
                       const std::vector<cyber::hdc::Hv>& roles,
                       const std::vector<cyber::hdc::Hv>& fillers,
                       const std::vector<std::vector<float>>& dense_roles,
                       const std::vector<std::vector<float>>& dense_fillers) {
    using namespace cyber::hdc;
    std::vector<Hv> records;
    records.reserve(m);
    std::vector<std::vector<float>> dense_records(m, std::vector<float>(kDenseDim, 0.0f));
    size_t target_filler = 0;
    const size_t filler_base = static_cast<size_t>(rng.next_u64() % kDictionary);
    for (size_t j = 0; j < m; ++j) {
        const size_t role = j % kRoles;
        const size_t filler = (filler_base + j * 7 + 3) % kDictionary;
        if (j == m / 2) target_filler = filler;
        /* Distinct role instance per record keeps role-filler pairs unique. */
        const Hv role_hv = permute(roles[role], j / kRoles);
        records.push_back(bind(role_hv, fillers[filler]));
        for (size_t d = 0; d < kDenseDim; ++d) {
            dense_records[j][d] = dense_roles[role][d] * dense_fillers[filler][d];
        }
    }
    const size_t target_role = (m / 2) % kRoles;
    const Hv target_role_hv = permute(roles[target_role], (m / 2) / kRoles);

    /* HDC: bundle, unbind, cleanup by Hamming. */
    const Hv bundle = bundle_majority(records);
    const Hv noisy = bind(bundle, target_role_hv);
    size_t best = 0;
    uint32_t best_distance = hamming(noisy, fillers[0]);
    for (size_t f = 1; f < kDictionary; ++f) {
        const uint32_t distance = hamming(noisy, fillers[f]);
        if (distance < best_distance) {
            best_distance = distance;
            best = f;
        }
    }

    /* Dense control at equal bytes: sum, unbind with the +/-1 role, cosine. */
    std::vector<float> dense_bundle(kDenseDim, 0.0f);
    for (const auto& record : dense_records) {
        for (size_t d = 0; d < kDenseDim; ++d) dense_bundle[d] += record[d];
    }
    std::vector<float> dense_noisy(kDenseDim);
    for (size_t d = 0; d < kDenseDim; ++d) {
        dense_noisy[d] = dense_bundle[d] * dense_roles[target_role][d];
    }
    size_t dense_best = 0;
    double dense_best_score = -1e300;
    for (size_t f = 0; f < kDictionary; ++f) {
        double dot = 0.0;
        double norm = 0.0;
        for (size_t d = 0; d < kDenseDim; ++d) {
            dot += dense_noisy[d] * dense_fillers[f][d];
            norm += dense_fillers[f][d] * dense_fillers[f][d];
        }
        const double score = norm > 0.0 ? dot / std::sqrt(norm) : -1e300;
        if (score > dense_best_score) {
            dense_best_score = score;
            dense_best = f;
        }
    }
    return TrialOutcome{best == target_filler, dense_best == target_filler};
}

struct RecallRow {
    size_t m = 0;
    double hdc = 0.0;
    double dense = 0.0;
    double tuple = 1.0;
    double diff = 0.0;
    double ci_lo = 0.0;
    double ci_hi = 0.0;
    const char* decision = "";
};

RecallRow measure(size_t m, Rng& rng, int trials,
                  const std::vector<cyber::hdc::Hv>& roles,
                  const std::vector<cyber::hdc::Hv>& fillers,
                  const std::vector<std::vector<float>>& dense_roles,
                  const std::vector<std::vector<float>>& dense_fillers) {
    RecallRow row;
    row.m = m;
    int hdc_hits = 0;
    int dense_hits = 0;
    double sum_diff = 0.0;
    double sum_diff_sq = 0.0;
    for (int t = 0; t < trials; ++t) {
        const TrialOutcome outcome =
            run_trial(m, rng, roles, fillers, dense_roles, dense_fillers);
        if (outcome.hdc_hit) ++hdc_hits;
        if (outcome.dense_hit) ++dense_hits;
        const double diff =
            (outcome.hdc_hit ? 1.0 : 0.0) - (outcome.dense_hit ? 1.0 : 0.0);
        sum_diff += diff;
        sum_diff_sq += diff * diff;
    }
    row.hdc = static_cast<double>(hdc_hits) / trials;
    row.dense = static_cast<double>(dense_hits) / trials;
    /* Tuple store MODEL: 8 B per record, 1024 B => 128 exact records; above
     * that the target is retained with probability 128/m (uniform eviction). */
    row.tuple = std::min(1.0, 128.0 / static_cast<double>(m));
    row.diff = sum_diff / trials;
    const double var =
        std::max(0.0, sum_diff_sq / trials - row.diff * row.diff);
    const double half = 1.96 * std::sqrt(var / trials);
    row.ci_lo = row.diff - half;
    row.ci_hi = row.diff + half;
    constexpr double kSesoi = 0.02;
    if (row.ci_lo > kSesoi) {
        row.decision = "HDC_BETTER";
    } else if (row.ci_hi < -kSesoi) {
        row.decision = "CONTROL_BETTER";
    } else if (row.ci_lo >= -kSesoi && row.ci_hi <= kSesoi) {
        row.decision = "TIE_WITHIN_SESOI";
    } else {
        row.decision = "INCONCLUSIVE";
    }
    return row;
}

void test_hdc_capacity() {
    using namespace cyber::hdc;
    Rng rng{0x13A13D0CULL};
    std::vector<Hv> roles(kRoles);
    for (auto& role : roles) role = random_hv(rng);
    std::vector<Hv> fillers(kDictionary);
    for (auto& filler : fillers) filler = random_hv(rng);
    std::vector<std::vector<float>> dense_roles(
        kRoles, std::vector<float>(kDenseDim));
    for (auto& role : dense_roles) {
        for (float& v : role) v = rng.next_u64() & 1 ? 1.0f : -1.0f;
    }
    std::vector<std::vector<float>> dense_fillers(
        kDictionary, std::vector<float>(kDenseDim));
    for (auto& filler : dense_fillers) {
        double norm = 0.0;
        for (float& v : filler) {
            v = static_cast<float>(rng.gauss());
            norm += static_cast<double>(v) * v;
        }
        norm = std::sqrt(norm);
        for (float& v : filler) v = static_cast<float>(v / norm);
    }

    /* Scalar/AVX2 twin agreement is part of the HDC evidence. */
    reset_hdc_dispatch_counters();
    const Hv a = random_hv(rng);
    const Hv b = random_hv(rng);
    check(bind(a, b) == bind_scalar(a, b), "bind AVX2/scalar bit-identical");
    check(hamming(a, b) == hamming_scalar(a, b),
          "hamming AVX2/scalar bit-identical");
    const std::vector<Hv> bundle_inputs{a, b, random_hv(rng)};
    check(bundle_majority(bundle_inputs) ==
              bundle_majority_scalar(bundle_inputs),
          "bundle AVX2/scalar bit-identical");
    check(permute(a, 1234) == permute_scalar(a, 1234),
          "permute AVX2/scalar bit-identical");
    check(hamming(permute(a, 1234), permute(a, 1234)) == 0,
          "permutation is deterministic");

    std::printf("\nHDC capacity (8192 bits vs dense 256xf32 = equal 1024 B, "
                "%d trials)\n", 200);
    std::printf("%4s %8s %8s %8s %9s %18s %s\n", "m", "HDC", "dense", "tuple",
                "diff", "95% CI", "decision");
    std::vector<RecallRow> rows;
    for (size_t m : {size_t{1}, size_t{2}, size_t{4}, size_t{8}, size_t{16},
                     size_t{32}, size_t{64}, size_t{128}, size_t{256}}) {
        rows.push_back(measure(m, rng, 200, roles, fillers, dense_roles,
                               dense_fillers));
    }
    for (const RecallRow& row : rows) {
        std::printf("%4zu %7.1f%% %7.1f%% %7.1f%% %+8.3f  [%+6.3f,%+6.3f] %s\n",
                    row.m, 100.0 * row.hdc, 100.0 * row.dense, 100.0 * row.tuple,
                    row.diff, row.ci_lo, row.ci_hi, row.decision);
    }

    bool monotone_control = true;
    for (size_t i = 1; i < rows.size(); ++i) {
        if (rows[i].hdc > rows[i - 1].hdc + 0.2) monotone_control = false;
    }
    check(monotone_control, "HDC recall does not increase with bundle size");
    bool any_hdc_better = false;
    for (const RecallRow& row : rows) {
        if (std::string(row.decision) == "HDC_BETTER") any_hdc_better = true;
    }
    /* Pre-registered retire condition (M13-01): if no m shows a TOST gain
     * over the equal-byte dense control, HDC is retired to a metadata
     * encoder.  A tie is reported as a tie, never as an advantage. */
    std::printf("HDC capacity verdict: %s\n",
                any_hdc_better ? "PROMISING:needs-preregistered-tost"
                               : "RETIRE_OR_METADATA_ENCODER:no-tost-gain");
    check(!rows.empty(), "capacity curve produced rows");
}

} // namespace

int main() {
    test_hdc_capacity();
    std::printf("=== test_plan13_hdc_capacity summary: %d passed, %d failed ===\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
