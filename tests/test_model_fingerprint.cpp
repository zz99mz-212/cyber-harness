/* U28 ModelDriftSentinel cut-wire tests (Plan 31, CW_31_06).
 *
 * Cases:
 *   shift_90_to_30_within_20 : 50 healthy (90% seal) then an abrupt 30% shift
 *                              raises drift_alarm deterministically inside
 *                              <= 20 observations, and the snapshot carries
 *                              the measured fields.
 *   stationary_90_no_alarm  : a stationary 90% stream never alarms and never
 *                              trips the Page-Hinkley lambda.
 *   per_arm_isolation       : a drifting arm does not mark a healthy arm.
 *   fingerprint_contract    : ECE, nearest-rank p50/p95, rates and the
 *                              fingerprint SHA-256 are deterministic and
 *                              unknown arms are typed has_data=false.
 *   bounded_memory          : state_bytes() < 1 MiB and the fixed table caps
 *                              the arm count with explicit evictions.
 */

#include "cyber/model_fingerprint.hpp"

#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                                \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)      \
                      << "\n";                                                          \
            ++g_failed;                                                                 \
            return false;                                                               \
        }                                                                               \
    } while (0)

using cyber::fleet::ModelDriftSentinel;

constexpr const char* kProvider = "subq";
constexpr const char* kModel    = "savant-1.4";
constexpr const char* kTask     = "cpp_patch";

/* Deterministic stationary 90% seal stream: nine seals then one miss. */
bool healthy_at(std::size_t i) { return (i % 10) != 9; }
/* Deterministic 30% seal stream: three seals then seven misses. */
bool degraded_at(std::size_t i) { return (i % 10) < 3; }

void feed_healthy(ModelDriftSentinel& s, std::size_t n) {
    for (std::size_t i = 0; i < n; ++i) {
        s.observe(kProvider, kModel, kTask, true, healthy_at(i), 0.9, 10.0);
    }
}

/* Returns the 1-based observation index after the shift at which the alarm
 * fired, or 0 when it never fired. */
std::size_t alarm_index_after_shift(ModelDriftSentinel& s, std::size_t max_calls) {
    for (std::size_t j = 0; j < max_calls; ++j) {
        s.observe(kProvider, kModel, kTask, true, degraded_at(j), 0.3, 12.0);
        if (s.is_drifted(kProvider, kModel, kTask)) return j + 1;
    }
    return 0;
}

bool test_shift_90_to_30_within_20() {
    ModelDriftSentinel s;
    feed_healthy(s, 50);
    CHECK(!s.is_drifted(kProvider, kModel, kTask), "alarm fired during healthy burn-in");

    const std::size_t alarm = alarm_index_after_shift(s, 20);
    std::cout << "  alarm after " << alarm << " post-shift observations\n";
    CHECK(alarm >= 1 && alarm <= 20, "no drift alarm within 20 observations");

    const auto fp = s.snapshot(kProvider, kModel, kTask);
    CHECK(fp.has_data, "snapshot has no data");
    CHECK(fp.drift_alarm, "snapshot does not carry the alarm");
    CHECK(fp.observations == 50 + alarm, "observation count mismatch");
    CHECK(fp.page_hinkley_stat > 0.0, "Page-Hinkley statistic did not move");
    CHECK(fp.drift_e_value > 0.0, "e-value not positive");
    CHECK(fp.p6_seal_rate < 0.9, "seal rate did not drop");
    CHECK(fp.schema_valid_rate == 1.0, "schema rate should be 1.0");
    CHECK(fp.fingerprint_sha256.size() == 64, "fingerprint sha is not 64 hex");

    /* Determinism: identical stream -> identical alarm index. */
    ModelDriftSentinel again;
    feed_healthy(again, 50);
    CHECK(alarm_index_after_shift(again, 20) == alarm, "alarm index is not deterministic");
    CHECK(again.snapshot(kProvider, kModel, kTask).fingerprint_sha256 == fp.fingerprint_sha256,
          "same stream produced a different fingerprint");

    ++g_passed;
    return true;
}

bool test_stationary_90_no_alarm() {
    ModelDriftSentinel s;
    feed_healthy(s, 1000);
    CHECK(!s.is_drifted(kProvider, kModel, kTask), "stationary 90% stream alarmed");
    const auto fp = s.snapshot(kProvider, kModel, kTask);
    std::cout << "  stationary: seal_rate=" << fp.p6_seal_rate
              << " ph=" << fp.page_hinkley_stat << " e=" << fp.drift_e_value << "\n";
    CHECK(std::abs(fp.p6_seal_rate - 0.9) < 1e-12, "stationary seal rate is not 0.9");
    CHECK(fp.page_hinkley_stat <= ModelDriftSentinel::kPhLambda,
          "Page-Hinkley crossed lambda on a stationary stream");
    CHECK(fp.drift_e_value < ModelDriftSentinel::kDriftEAlarm,
          "e-process crossed the alarm threshold on a stationary stream");
    CHECK(s.tracked_arms() == 1, "one stream produced more than one arm");
    ++g_passed;
    return true;
}

bool test_per_arm_isolation() {
    ModelDriftSentinel s;
    for (std::size_t i = 0; i < 100; ++i) {
        s.observe("local", "tiny", "prose", true, healthy_at(i), 0.9, 5.0);
        s.observe("cloud", "big", "code", true, healthy_at(i), 0.9, 50.0);
    }
    for (std::size_t j = 0; j < 20; ++j) {
        s.observe("cloud", "big", "code", true, degraded_at(j), 0.3, 80.0);
    }
    CHECK(s.is_drifted("cloud", "big", "code"), "shifted arm did not alarm");
    CHECK(!s.is_drifted("local", "tiny", "prose"), "healthy arm was marked drifted");
    CHECK(s.tracked_arms() == 2, "arm table did not isolate the two triples");
    ++g_passed;
    return true;
}

bool test_fingerprint_contract() {
    ModelDriftSentinel a;
    ModelDriftSentinel b;

    /* Latencies 1..100 pin the nearest-rank percentiles to p50=50 and
     * p95=95; every observation seals, so the seal rate is exactly 1.0. */
    for (int i = 0; i < 100; ++i) {
        a.observe("p", "m", "t", true, true, 0.5, static_cast<double>(i + 1));
        b.observe("p", "m", "t", true, true, 0.5, static_cast<double>(i + 1));
    }

    const auto fa = a.snapshot("p", "m", "t");
    const auto fb = b.snapshot("p", "m", "t");
    CHECK(fa.fingerprint_sha256 == fb.fingerprint_sha256, "fingerprint not deterministic");
    CHECK(fa.p50_latency_ms == 50.0, "p50 is not the 50th nearest rank");
    CHECK(fa.p95_latency_ms == 95.0, "p95 is not the 95th nearest rank");
    CHECK(fa.p50_latency_ms <= fa.p95_latency_ms, "p50 > p95");
    CHECK(fa.p6_seal_rate == 1.0, "seal rate over an all-sealed stream is not 1.0");
    /* Every prediction was 0.5 while every outcome sealed: ECE = 0.5. */
    CHECK(std::abs(fa.ece - 0.5) < 1e-12, "ECE is not |0.5 - 1.0|");

    /* A second arm: ten predictions of 1.0 with exactly five seals gives a
     * hand-computable ECE of |1.0 - 0.5| = 0.5. */
    ModelDriftSentinel ece_s;
    for (int i = 0; i < 10; ++i) {
        ece_s.observe("p2", "m2", "t2", true, (i % 2) == 0, 1.0, 1.0);
    }
    const auto fe = ece_s.snapshot("p2", "m2", "t2");
    CHECK(std::abs(fe.ece - 0.5) < 1e-12, "ECE is not |1.0 - 0.5|");

    const auto unknown = a.snapshot("nobody", "nothing", "nowhere");
    CHECK(!unknown.has_data, "unknown arm claimed data");
    CHECK(unknown.observations == 0, "unknown arm has observations");
    CHECK(unknown.ece == 1.0, "unknown arm ECE is not the typed worst case");
    CHECK(unknown.fingerprint_sha256.size() == 64, "unknown arm fingerprint is not 64 hex");

    ++g_passed;
    return true;
}

bool test_bounded_memory() {
    std::cout << "  sentinel footprint: " << ModelDriftSentinel::state_bytes() << " bytes\n";
    CHECK(ModelDriftSentinel::state_bytes() < (1u << 20), "sentinel state exceeds 1 MiB");

    ModelDriftSentinel s;
    const std::size_t extra = ModelDriftSentinel::kMaxArms + 50;
    for (std::size_t i = 0; i < extra; ++i) {
        s.observe("p" + std::to_string(i), "m", "t", true, true, 0.9, 1.0);
    }
    CHECK(s.tracked_arms() <= ModelDriftSentinel::kMaxArms, "arm table exceeded its bound");
    CHECK(s.evictions() >= 50, "fixed table did not report evictions");

    ++g_passed;
    return true;
}

} // namespace

int main(int argc, char** argv) {
    std::string only;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--case") {
            only = argv[i + 1];
            break;
        }
    }

    struct Case {
        const char* name;
        bool (*fn)();
    };
    const Case cases[] = {
        {"shift_90_to_30_within_20", test_shift_90_to_30_within_20},
        {"stationary_90_no_alarm", test_stationary_90_no_alarm},
        {"per_arm_isolation", test_per_arm_isolation},
        {"fingerprint_contract", test_fingerprint_contract},
        {"bounded_memory", test_bounded_memory},
    };

    std::cout << "=== U28 ModelDriftSentinel (CW_31_06) ===\n";
    bool ran = false;
    for (const auto& c : cases) {
        if (!only.empty() && only != c.name) continue;
        c.fn();
        ran = true;
    }
    if (!only.empty() && !ran) {
        std::cout << "NODATA:unknown-case " << only << "\n";
        return 2;
    }

    std::cout << "\nTest groups passed: " << g_passed << " / " << (g_passed + g_failed) << "\n";
    return g_failed == 0 ? 0 : 1;
}
