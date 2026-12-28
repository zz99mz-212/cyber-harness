/* Plan 13 M13-06/§19: RMT tripwire diagnostics versus a degree-sequence
 * matched control on synthetic spikes.  Classical CPU only; no quantum
 * speedup claimed.  The OOD lead-time arm needs a trained model stream and is
 * sealed as NODATA:requires-model-training. */

#include "cyber/plan13_rmt_tripwire.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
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

void test_edge_formula_and_guards() {
    using namespace cyber::rmt;
    const TripwireReading reading = evaluate(2.25, TripwireConfig{400, 100, 1.0, 1.0});
    check(reading.valid, "valid reading for a positive spectrum");
    check(std::abs(reading.mp_upper - 2.25) < 1e-12,
          "MP upper edge is (1+sqrt(p/n))^2 at sigma=1");
    check(std::abs(reading.theta - 1.0) < 1e-12, "theta = lambda / lambda_+");
    check(!reading.above_edge, "theta=1 is not above the finite-size guard");
    check(!reading.alarm, "no alarm inside the band");

    check(!evaluate(1.0, TripwireConfig{0, 10, 1.0, 1.0}).valid,
          "zero samples is typed NODATA");
    check(!evaluate(1.0, TripwireConfig{10, 0, 1.0, 1.0}).valid,
          "zero dims is typed NODATA");
    check(!evaluate(1.0, TripwireConfig{10, 5, 0.0, 1.0}).valid,
          "zero sigma is typed NODATA");
    check(!evaluate(std::numeric_limits<double>::quiet_NaN(),
                    TripwireConfig{10, 5, 1.0, 1.0}).valid,
          "NaN eigenvalue is typed NODATA");
    check(!evaluate(-1.0, TripwireConfig{10, 5, 1.0, 1.0}).valid,
          "negative eigenvalue is typed NODATA");
}

void test_power_iteration() {
    using namespace cyber::rmt;
    const std::vector<double> matrix{3.0, 0.0, 0.0,
                                     0.0, 1.0, 0.0,
                                     0.0, 0.0, 1.0};
    std::vector<double> start{1.0, 1.0, 1.0};
    double eigenvalue = 0.0;
    std::vector<double> eigenvector;
    check(power_iteration(matrix, 3, 200, start, eigenvalue, eigenvector),
          "power iteration converges on a diagonal matrix");
    check(std::abs(eigenvalue - 3.0) < 1e-6, "top eigenvalue is 3");
    check(std::abs(std::abs(eigenvector[0]) - 1.0) < 1e-6,
          "eigenvector concentrates on the top direction");

    std::vector<double> bad_start{0.0, 0.0, 0.0};
    check(!power_iteration(matrix, 3, 10, bad_start, eigenvalue, eigenvector),
          "zero start vector is rejected");
    const std::vector<double> nan_matrix{1.0, std::numeric_limits<double>::quiet_NaN(),
                                         0.0, 1.0};
    std::vector<double> start2{1.0, 1.0};
    check(!power_iteration(nan_matrix, 2, 10, start2, eigenvalue, eigenvector),
          "non-finite matrix is rejected");

    const std::vector<double> x{1.0, 0.0,
                               0.0, 1.0,
                               1.0, 1.0};
    const std::vector<double> covariance = sample_covariance(x, 3, 2);
    check(std::abs(covariance[0] - 2.0 / 3.0) < 1e-12 &&
              std::abs(covariance[1] - 1.0 / 3.0) < 1e-12 &&
              std::abs(covariance[3] - 2.0 / 3.0) < 1e-12,
          "sample covariance is symmetric with the expected entries");
}

void test_auroc() {
    using namespace cyber::rmt;
    check(std::abs(auroc({0.1, 0.2, 0.8, 0.9}, {0, 0, 1, 1}) - 1.0) < 1e-12,
          "perfect separation gives AUROC 1");
    check(std::abs(auroc({0.9, 0.8, 0.2, 0.1}, {0, 0, 1, 1}) - 0.0) < 1e-12,
          "reversed separation gives AUROC 0");
    check(std::abs(auroc({0.5, 0.5, 0.5, 0.5}, {0, 1, 0, 1}) - 0.5) < 1e-12,
          "all ties give AUROC 0.5");
    check(std::isnan(auroc({0.5}, {1})), "single class is NODATA");
}

/* One synthetic experiment: null Gaussian samples versus a rank-1 spike.
 * The degree control sees the same sample covariance. */
void test_spike_experiment() {
    using namespace cyber::rmt;
    constexpr size_t kSamples = 128;
    constexpr size_t kDims = 32;
    constexpr int kTrials = 40;
    Rng rng{0x13A13A47ULL};
    std::vector<double> theta_scores;
    std::vector<double> degree_scores;
    std::vector<uint8_t> labels;
    int null_alarms = 0;
    int null_count = 0;
    int spike_alarms = 0;

    std::vector<double> direction(kDims);
    double norm = 0.0;
    for (double& v : direction) {
        v = rng.gauss();
        norm += v * v;
    }
    norm = std::sqrt(norm);
    for (double& v : direction) v /= norm;

    for (int trial = 0; trial < 2 * kTrials; ++trial) {
        const bool spike = trial >= kTrials;
        const double strength =
            spike ? 0.5 + 1.5 * static_cast<double>(trial - kTrials) /
                              static_cast<double>(kTrials - 1)
                  : 0.0;
        std::vector<double> x(kSamples * kDims);
        for (double& v : x) v = rng.gauss();
        if (spike) {
            for (size_t i = 0; i < kSamples; ++i) {
                const double a = rng.gauss();
                for (size_t j = 0; j < kDims; ++j) {
                    x[i * kDims + j] += strength * a * direction[j];
                }
            }
        }
        const std::vector<double> covariance =
            sample_covariance(x, kSamples, kDims);
        std::vector<double> start(kDims, 1.0);
        double eigenvalue = 0.0;
        std::vector<double> eigenvector;
        const bool ok = power_iteration(covariance, kDims, 128, start,
                                        eigenvalue, eigenvector);
        check(ok, "power iteration succeeds on a sample covariance");
        const TripwireReading reading =
            evaluate(eigenvalue, TripwireConfig{kSamples, kDims, 1.0, 1.0});
        theta_scores.push_back(reading.theta);
        const DegreeControl degree =
            degree_control(covariance, kDims, 2.0 / std::sqrt(static_cast<double>(kSamples)));
        degree_scores.push_back(degree.normalized_max_degree);
        labels.push_back(spike ? 1 : 0);
        if (reading.alarm && spike) ++spike_alarms;
        if (!spike) {
            ++null_count;
            if (reading.alarm) ++null_alarms;
        }
    }

    const double theta_auroc = auroc(theta_scores, labels);
    const double degree_auroc = auroc(degree_scores, labels);
    const double fpr = null_count == 0 ? 0.0
                                      : static_cast<double>(null_alarms) /
                                            static_cast<double>(null_count);
    std::printf(
        "RMT spike experiment: theta_auroc=%.3f degree_auroc=%.3f "
        "alarm_fpr=%.3f spike_alarms=%d/%d\n",
        theta_auroc, degree_auroc, fpr, spike_alarms, kTrials);
    check(theta_auroc >= 0.0 && theta_auroc <= 1.0, "theta AUROC in [0,1]");
    check(degree_auroc >= 0.0 && degree_auroc <= 1.0, "degree AUROC in [0,1]");
    const bool rmt_beats_degree = theta_auroc >= degree_auroc + 0.05;
    std::printf("RMT tripwire verdict: %s\n",
                rmt_beats_degree ? "PROMISING:needs-ood-stream"
                                 : "RETIRE:degree-baseline-ties");
    std::printf("OOD lead-time arm: NODATA:requires-model-training\n");

    /* Shrinkage intervention: the top eigenvalue must fall. */
    const std::vector<double> spiked{
        4.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0};
    std::vector<double> start{1.0, 0.0, 0.0};
    double eigenvalue = 0.0;
    std::vector<double> eigenvector;
    check(power_iteration(spiked, 3, 64, start, eigenvalue, eigenvector),
          "spiked matrix power iteration");
    const std::vector<double> shrunk =
        shrink_outlier(spiked, 3, eigenvector, eigenvalue, 1.0);
    std::vector<double> start2{1.0, 0.0, 0.0};
    double shrunk_eigenvalue = 0.0;
    std::vector<double> shrunk_vector;
    check(power_iteration(shrunk, 3, 64, start2, shrunk_eigenvalue,
                          shrunk_vector),
          "shrunk matrix power iteration");
    check(shrunk_eigenvalue < eigenvalue - 1.0,
          "shrinkage reduces the outlier eigenvalue");
}

} // namespace

int main() {
    test_edge_formula_and_guards();
    test_power_iteration();
    test_auroc();
    test_spike_experiment();
    std::printf("=== test_plan13_rmt_tripwire summary: %d passed, %d failed ===\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
