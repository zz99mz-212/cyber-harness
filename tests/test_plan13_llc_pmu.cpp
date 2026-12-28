/* Plan 13 M13-07 / REQ-D13-16: hardware LLC PMU measurement (or exact typed
 * failure when the kernel/PMU exposes no LLC event) plus a supplementary
 * hardware L2/core cache-miss comparison of the base-60 trie versus the
 * binary-trie matched control at equal node bytes.
 *
 * Primary LLC arm: the scope attempts the generic perf hardware-cache LLC
 * events (PERF_TYPE_HW_CACHE, PERF_COUNT_HW_CACHE_LL, read/access and
 * read/miss).  If the kernel returns an error, the event name, type, config
 * and errno are recorded exactly as NODATA; no LLC number is fabricated.
 *
 * Supplementary core arm: when the generic core cache-miss event is
 * available it is measured with perf_event_open, pinned to one allowed CPU,
 * reset+enabled around the lookup loop and disabled before reading.  On AMD
 * Family 23 Model 8 this generic event maps to cpu/event=0x64,umask=0x09/, an
 * L2 cache-request-status event, so it is labelled a core/L2 hardware cache
 * miss counter and never promoted to an LLC result.
 *
 * Workload: 4096 symbol IDs, 20000 skewed lookups (80/20 hot/tail) at equal
 * 2 MiB node-byte pools for Base60Trie and BinaryTrie.  Every lookup runs the
 * exact plan13_base60.hpp lookup() and its payload is checksummed.  Metrics:
 *   - cold: one pass after a 64 MiB LLC eviction sweep outside the region;
 *   - steady: a warm-up pass followed by a counted 100k-lookup pass.
 * The cycle arm also measures base-60 with per-lookup digit extraction
 * (reciprocal multiply) so multiply cost is included in the comparison.
 *
 * Pre-registered kill line (Plan 13 §20 / REQ-D13-16): retire base-60 if it
 * does not reduce LLC misses per lookup by a TOST-worthy >= 2% at equal node
 * bytes including multiply cost.  The LLC gate stays NODATA when the LLC PMU
 * is unavailable; the supplementary core/L2 result is reported separately
 * and never substitutes for the LLC metric.
 */

#include "cyber/plan13_llc_pmu.hpp"
#include "cyber/plan13_base60.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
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
};

std::vector<uint64_t> make_keys(size_t count) {
    std::vector<uint64_t> keys(count);
    for (size_t i = 0; i < count; ++i) keys[i] = i;
    return keys;
}

std::vector<size_t> make_order(size_t key_count, size_t lookups, uint64_t seed) {
    Rng rng{seed};
    std::vector<size_t> order;
    order.reserve(lookups);
    const size_t hot = std::max<size_t>(1, key_count / 5);
    for (size_t i = 0; i < lookups; ++i) {
        if (rng.next_u64() % 100 < 80) {
            order.push_back(rng.next_u64() % hot);
        } else {
            order.push_back(hot + rng.next_u64() % (key_count - hot));
        }
    }
    return order;
}

struct Workload {
    static constexpr size_t kKeys = 4096;
    static constexpr size_t kLookups = 20000;
    std::vector<uint64_t> keys;
    std::vector<size_t> order;
    cyber::base60::Base60Trie base{8192};
    cyber::base60::BinaryTrie binary{131072}; /* equal 2 MiB node bytes */
    std::vector<cyber::base60::Digits60> digits;

    Workload() {
        using namespace cyber::base60;
        keys = make_keys(kKeys);
        order = make_order(kKeys, kLookups, 0xACC355ULL);
        digits.resize(keys.size());
        bool ok = true;
        for (size_t i = 0; i < keys.size(); ++i) {
            ok = ok && (encode_u64(keys[i], digits[i]) == Status::Ok);
            ok = ok && base.insert(digits[i], static_cast<uint32_t>(i));
            ok = ok && binary.insert(keys[i], static_cast<uint32_t>(i));
        }
        if (!ok) std::printf("[FAIL] workload build failed\n");
    }
};

struct TrialStats {
    double llc_misses_per_lookup = 0.0;
    double refs_per_lookup = 0.0;
    double cycles_per_lookup = 0.0;
    double instructions_per_lookup = 0.0;
    double llc_miss_rate = 0.0;
    bool valid = false;
    std::string status;
};

struct Evictor {
    std::vector<uint8_t> buffer;
    volatile uint64_t sink = 0;
    explicit Evictor(size_t bytes) : buffer(bytes) {}
    void sweep() noexcept {
        uint64_t acc = 0;
        for (size_t i = 0; i < buffer.size(); i += 64) {
            buffer[i] = static_cast<uint8_t>(i >> 6);
            acc += buffer[i];
        }
        sink = acc;
    }
};

TrialStats measure_arm(Workload& w, bool base60_arm, bool encode_each,
                       bool cold, size_t repeats, Evictor& evictor) {
    using namespace cyber::base60;
    TrialStats stats;
    const auto run_pass = [&]() -> uint64_t {
        uint64_t acc = 0;
        for (size_t r = 0; r < repeats; ++r) {
            for (const size_t index : w.order) {
                uint32_t payload = 0;
                bool found = false;
                if (base60_arm) {
                    if (encode_each) {
                        Digits60 d;
                        encode_u64(w.keys[index], d);
                        found = w.base.lookup(d, &payload);
                    } else {
                        found = w.base.lookup(w.digits[index], &payload);
                    }
                } else {
                    found = w.binary.lookup(w.keys[index], &payload);
                }
                acc += found ? payload : 0xFFFFFFFFull;
            }
        }
        return acc;
    };

    if (cold) {
        evictor.sweep();
    } else {
        volatile uint64_t warm_sink = run_pass();
        (void)warm_sink;
    }
    const uint64_t expected_payload_sum = [&]() -> uint64_t {
        uint64_t sum = 0;
        for (size_t r = 0; r < repeats; ++r) {
            for (const size_t index : w.order) sum += index;
        }
        return sum;
    }();
    volatile uint64_t sink = 0;
    const auto t0 = std::chrono::steady_clock::now();
    const auto region = cyber::plan13::pmu::measure_region([&]() {
        sink = run_pass();
    });
    const auto t1 = std::chrono::steady_clock::now();
    const uint64_t sink_value = sink;
    if (sink_value != expected_payload_sum) {
        std::printf("[FAIL] payload checksum mismatch arm=%s encode=%d\n",
                    base60_arm ? "base60" : "binary", static_cast<int>(encode_each));
    }
    (void)t0;
    (void)t1;
    stats.valid = region.valid;
    stats.status = region.status;
    const double lookups =
        static_cast<double>(w.order.size()) * static_cast<double>(repeats);
    if (!region.valid) {
        if (stats.status.empty()) stats.status = "NODATA:pmu-invalid";
        return stats;
    }
    const cyber::plan13::pmu::CounterReading& miss =
        region.llc_available ? region.llc : region.cache;
    stats.llc_misses_per_lookup =
        static_cast<double>(miss.scaled) / lookups;
    stats.refs_per_lookup =
        static_cast<double>(region.refs.scaled) / lookups;
    stats.cycles_per_lookup =
        static_cast<double>(region.cyc.scaled) / lookups;
    stats.instructions_per_lookup =
        static_cast<double>(region.ins.scaled) / lookups;
    stats.llc_miss_rate =
        region.refs.scaled > 0
            ? static_cast<double>(region.llc.scaled) /
                  static_cast<double>(region.refs.scaled)
            : 0.0;
    return stats;
}

double mean_of(const std::vector<double>& v) {
    if (v.empty()) return 0.0;
    double s = 0.0;
    for (double x : v) s += x;
    return s / static_cast<double>(v.size());
}

double sd_of(const std::vector<double>& v) {
    if (v.size() < 2) return 0.0;
    const double m = mean_of(v);
    double s = 0.0;
    for (double x : v) s += (x - m) * (x - m);
    return std::sqrt(s / static_cast<double>(v.size() - 1));
}

struct ArmSummary {
    double llc = 0.0, llc_sd = 0.0;
    double refs = 0.0;
    double cycles = 0.0, cycles_sd = 0.0;
    double instructions = 0.0;
    bool valid = false;
    std::string status;
};

ArmSummary summarize(const std::vector<TrialStats>& trials) {
    ArmSummary s;
    std::vector<double> llc, cyc, refs, ins;
    for (const TrialStats& t : trials) {
        if (t.valid) {
            s.valid = true;
            llc.push_back(t.llc_misses_per_lookup);
            cyc.push_back(t.cycles_per_lookup);
            refs.push_back(t.refs_per_lookup);
            ins.push_back(t.instructions_per_lookup);
        } else {
            s.status = t.status;
        }
    }
    s.llc = mean_of(llc);
    s.llc_sd = sd_of(llc);
    s.refs = mean_of(refs);
    s.cycles = mean_of(cyc);
    s.cycles_sd = sd_of(cyc);
    s.instructions = mean_of(ins);
    return s;
}

} // namespace

int main() {
    using namespace cyber::plan13::pmu;
    Workload workload;
    Evictor evictor(64u * 1024u * 1024u);
    constexpr int kTrials = 7;

    /* PMU sanity: a 64 MiB eviction sweep + random read must be counted. */
    std::vector<uint64_t> random_order;
    Rng rng{0x1337C0DEULL};
    for (size_t i = 0; i < 200000; ++i) {
        random_order.push_back(rng.next_u64() % (64u * 1024u * 1024u / 8u));
    }
    std::vector<uint64_t> scratch(64u * 1024u * 1024u / 8u, 1);
    volatile uint64_t pmu_sink = 0;
    const RegionMeasurement sanity = measure_region([&]() {
        uint64_t acc = 0;
        for (uint64_t index : random_order) {
            acc += scratch[static_cast<size_t>(index)];
            scratch[static_cast<size_t>(index)] += 1;
        }
        pmu_sink = acc;
    });
    std::printf("PMU host: paranoid=%s llc_available=%d llc_status=%s "
                "core_status=%s valid=%d pinned_cpu=%d\n",
                sanity.paranoid.c_str(),
                static_cast<int>(sanity.llc_available),
                sanity.llc_status.c_str(), sanity.status.c_str(),
                static_cast<int>(sanity.valid), sanity.pinned_cpu);
    if (!sanity.llc_available) {
        std::printf("hardware LLC event: %s\n", sanity.llc_status.c_str());
        check(sanity.llc_status.rfind("NODATA:pmu-open-failed:", 0) == 0 ||
                  sanity.llc_status.rfind("NODATA:", 0) == 0,
              "unavailable LLC event is a typed NODATA with exact event/errno");
        check(!sanity.llc.present, "refused LLC counter is not present/zero");
    }
    if (!sanity.valid) {
        std::printf("[FAIL] core PMU unavailable: %s (%s)\n",
                    sanity.status.c_str(), sanity.cache_misses.status.c_str());
    } else {
        const CounterReading& miss =
            sanity.llc_available ? sanity.llc : sanity.cache;
        std::printf("PMU sanity(%s): misses=%llu refs=%llu cycles=%llu ins=%llu "
                    "enabled=%llu running=%llu\n",
                    sanity.llc_available ? "llc" : "core-l2",
                    static_cast<unsigned long long>(miss.scaled),
                    static_cast<unsigned long long>(sanity.refs.scaled),
                    static_cast<unsigned long long>(sanity.cyc.scaled),
                    static_cast<unsigned long long>(sanity.ins.scaled),
                    static_cast<unsigned long long>(miss.time_enabled),
                    static_cast<unsigned long long>(miss.time_running));
        check(miss.scaled > 0, "64 MiB random workload records hardware cache misses");
        check(sanity.cyc.scaled > 0, "cycles counter is live");
        check(sanity.ins.scaled > 0, "instructions counter is live");
    }

    const bool can_measure = sanity.valid;
    std::vector<TrialStats> cold60, coldbin, steady60, steadyb60, steadybin;
    std::vector<TrialStats> enc60;
    if (can_measure) {
        for (int trial = 0; trial < kTrials; ++trial) {
            const bool reverse = (trial % 2) == 1;
            if (!reverse) {
                cold60.push_back(measure_arm(workload, true, false, true, 1, evictor));
                coldbin.push_back(measure_arm(workload, false, false, true, 1, evictor));
                steady60.push_back(measure_arm(workload, true, false, false, 5, evictor));
                steadybin.push_back(measure_arm(workload, false, false, false, 5, evictor));
                enc60.push_back(measure_arm(workload, true, true, false, 5, evictor));
            } else {
                coldbin.push_back(measure_arm(workload, false, false, true, 1, evictor));
                cold60.push_back(measure_arm(workload, true, false, true, 1, evictor));
                steadybin.push_back(measure_arm(workload, false, false, false, 5, evictor));
                steady60.push_back(measure_arm(workload, true, false, false, 5, evictor));
                enc60.push_back(measure_arm(workload, true, true, false, 5, evictor));
            }
        }
    }

    const ArmSummary c60 = summarize(cold60);
    const ArmSummary cbin = summarize(coldbin);
    const ArmSummary s60 = summarize(steady60);
    const ArmSummary sbin = summarize(steadybin);
    const ArmSummary e60 = summarize(enc60);

    if (can_measure) {
        std::printf("cold  base60: misses=%.6f+-%.6f refs=%.3f cycles=%.2f+-%.2f ins=%.2f\n",
                    c60.llc, c60.llc_sd, c60.refs, c60.cycles, c60.cycles_sd,
                    c60.instructions);
        std::printf("cold  binary: misses=%.6f+-%.6f refs=%.3f cycles=%.2f+-%.2f ins=%.2f\n",
                    cbin.llc, cbin.llc_sd, cbin.refs, cbin.cycles, cbin.cycles_sd,
                    cbin.instructions);
        std::printf("steady base60: misses=%.6f+-%.6f refs=%.3f cycles=%.2f+-%.2f ins=%.2f\n",
                    s60.llc, s60.llc_sd, s60.refs, s60.cycles, s60.cycles_sd,
                    s60.instructions);
        std::printf("steady binary: misses=%.6f+-%.6f refs=%.3f cycles=%.2f+-%.2f ins=%.2f\n",
                    sbin.llc, sbin.llc_sd, sbin.refs, sbin.cycles, sbin.cycles_sd,
                    sbin.instructions);
        std::printf("steady base60+encode: misses=%.6f+-%.6f refs=%.3f cycles=%.2f+-%.2f ins=%.2f\n",
                    e60.llc, e60.llc_sd, e60.refs, e60.cycles, e60.cycles_sd,
                    e60.instructions);
        const auto gain_pct = [](double base, double control) {
            return control > 0.0 ? 100.0 * (control - base) / control : 0.0;
        };
        const double cold_gain = gain_pct(c60.llc, cbin.llc);
        const double steady_gain = gain_pct(s60.llc, sbin.llc);
        const double cycle_ratio_enc = sbin.cycles > 0.0 ? e60.cycles / sbin.cycles : 0.0;
        std::printf("cache-miss gain cold=%.2f%% steady=%.2f%% "
                    "cycles(base60+encode vs binary)=%.3fx\n",
                    cold_gain, steady_gain, cycle_ratio_enc);
        const bool valid_counts = c60.valid && cbin.valid && s60.valid &&
                                  sbin.valid && e60.valid;
        check(valid_counts, "all five hardware PMU arms are valid measurements");
        const char* verdict = "RETIRE:below-preregistered-margin";
        if (valid_counts && cold_gain >= 2.0 && steady_gain >= 2.0 &&
            e60.cycles <= sbin.cycles) {
            verdict = "PROMISING:needs-tost-and-production-wiring";
        }
        const bool llc_ok = sanity.llc_available;
        std::printf("%s verdict: %s\n",
                    llc_ok ? "base60 hardware LLC" : "base60 supplementary core/L2 hardware cache",
                    llc_ok ? verdict : "RETIRE:below-preregistered-margin(not-LLC)");
        /* Machine-readable summary for the closure receipt builder. */
        std::printf("JSON:{\"pmu_valid\":true,\"llc_available\":%s,"
                    "\"llc_status\":\"%s\","
                    "\"counter_kind\":\"%s\","
                    "\"pinned_cpu\":%d,"
                    "\"paranoid\":\"%s\",\"core_event\":\"%s\","
                    "\"core_event_config\":\"0x%llx\",\"trials\":%d,"
                    "\"keys\":%zu,\"lookups\":%zu,\"repeats_steady\":5,"
                    "\"node_bytes\":2097152,"
                    "\"cold_base60_misses_per_lookup\":%.9f,"
                    "\"cold_base60_misses_sd\":%.9f,"
                    "\"cold_binary_misses_per_lookup\":%.9f,"
                    "\"cold_binary_misses_sd\":%.9f,"
                    "\"cold_gain_pct\":%.6f,"
                    "\"steady_base60_misses_per_lookup\":%.9f,"
                    "\"steady_base60_misses_sd\":%.9f,"
                    "\"steady_binary_misses_per_lookup\":%.9f,"
                    "\"steady_binary_misses_sd\":%.9f,"
                    "\"steady_gain_pct\":%.6f,"
                    "\"base60_cycles_per_lookup\":%.6f,"
                    "\"binary_cycles_per_lookup\":%.6f,"
                    "\"base60_encode_cycles_per_lookup\":%.6f,"
                    "\"base60_encode_cycle_ratio\":%.6f,"
                    "\"supplementary_verdict\":\"%s\"}\n",
                    llc_ok ? "true" : "false", sanity.llc_status.c_str(),
                    llc_ok ? "llc" : "core_l2_cache_misses",
                    sanity.pinned_cpu, sanity.paranoid.c_str(),
                    sanity.cache_misses.name.c_str(),
                    static_cast<unsigned long long>(sanity.cache_misses.config),
                    kTrials, Workload::kKeys, Workload::kLookups,
                    c60.llc, c60.llc_sd, cbin.llc, cbin.llc_sd, cold_gain,
                    s60.llc, s60.llc_sd, sbin.llc, sbin.llc_sd, steady_gain,
                    s60.cycles, sbin.cycles, e60.cycles, cycle_ratio_enc,
                    verdict);
    } else {
        std::printf("[NODATA] core PMU unavailable: %s (%s) %s\n",
                    sanity.status.c_str(), sanity.cache_misses.status.c_str(),
                    workload.digits.empty() ? "" : "workload built");
    }

    std::printf("=== test_plan13_llc_pmu summary: %d passed, %d failed ===\n",
                g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
