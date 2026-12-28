#include "cyber/counterfactual_sim.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <limits>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::sim {
namespace {

constexpr uint64_t kMib = 1024ull * 1024ull;
constexpr double   kNsPerSecond = 1e9;
constexpr uint64_t kWorkNsScale = 1000;  // 1 work unit = 1 lane-microsecond

struct Params {
    DegradationRung rung{DegradationRung::Rung0_FullCloud};
    uint32_t        hw_lanes{4};
    uint32_t        lanes{4};
    uint64_t        backlog_cap{8192};
    bool            adaptive{true};
    bool            thermal{false};
    double          spill_rate{1.0};
    double          work_bytes{4096.0};
    double          sla_us{5000.0};
    double          queue_sla_us{50000.0};
    double          joule_per_work{1e-3};
    double          local_joule_factor{1.5};
};

double tunable(const std::map<std::string, double>& m, std::string_view key, double def) {
    const auto it = m.find(std::string(key));
    if (it == m.end()) return def;
    return std::isfinite(it->second) ? it->second : def;
}

uint32_t clamp_lanes(uint32_t requested) noexcept {
    return std::clamp<uint32_t>(requested == 0 ? 1u : requested, 1u, 64u);
}

Params derive(const SimScenario& sc) {
    Params p;
    p.rung      = select_rung(sc);
    p.hw_lanes  = clamp_lanes(sc.simulated_lanes);
    p.thermal   = sc.inject_thermal_spike;
    p.lanes     = p.thermal ? std::max<uint32_t>(1u, p.hw_lanes / 2u) : p.hw_lanes;

    double cap = tunable(sc.candidate_tunables, "backlog_cap", 8192.0);
    if (!std::isfinite(cap) || cap < 64.0) cap = 8192.0;
    p.backlog_cap = static_cast<uint64_t>(std::min(cap, 1'000'000.0));

    p.adaptive   = tunable(sc.candidate_tunables, "admission_adaptive", 1.0) >= 0.5;
    p.spill_rate = std::clamp(tunable(sc.candidate_tunables, "spill_rate", 1.0), 0.0, 1.0);
    p.work_bytes = std::clamp(tunable(sc.candidate_tunables, "work_bytes", 4096.0),
                              1.0, 1'048'576.0);
    p.sla_us       = std::max(0.0, tunable(sc.candidate_tunables, "sla_us", 5000.0));
    p.queue_sla_us = std::max(0.0, tunable(sc.candidate_tunables, "queue_sla_us", 50000.0));
    p.joule_per_work     = p.thermal ? 2e-3 : 1e-3;
    p.local_joule_factor = 1.5;
    return p;
}

/* Fixed-width lowercase hex so receipts are byte-for-byte comparable. */
std::string hex_u64(uint64_t v) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s(16, '0');
    for (int i = 15; i >= 0; --i) {
        s[static_cast<std::size_t>(i)] = kHex[v & 0xfu];
        v >>= 4;
    }
    return s;
}

/* Exact bit pattern of a double: any 1-bit change in an axis is visible. */
std::string dbits(double v) { return hex_u64(std::bit_cast<uint64_t>(v)); }

/* Hash chain over the tape, one event at a time: O(1) working memory even for
 * a million-event tape, and every field of every event is bound. */
std::string tape_digest(const SimTape& tape) {
    std::string chain = cyber::core::sha256_hex(
        "CFTAPE_V1|" + tape.name + "|n=" + std::to_string(tape.events.size()));
    for (const auto& e : tape.events) {
        std::string rec = "e|";
        rec += hex_u64(e.at_ns);
        rec += '|';
        rec += std::to_string(static_cast<unsigned>(e.kind));
        rec += '|';
        rec += std::to_string(e.work);
        rec += '|';
        rec += std::to_string(e.lanes);
        rec += '|';
        rec += std::to_string(e.latency_us);
        rec += '|';
        rec += dbits(e.usd);
        rec += '|';
        rec += dbits(e.joules);
        rec += '|';
        rec += dbits(e.quality);
        chain = cyber::core::sha256_hex(chain + "|" + rec);
    }
    return chain;
}

/* Semantic scenario receipt.  `threads` is deliberately absent: it is a
 * scheduling hint, never an input to the arithmetic. */
std::string scenario_digest(const SimScenario& sc, const Params& p) {
    std::string s = "CFSCEN_V1|tape=" + tape_digest(sc.tape);
    s += "|hw_lanes=" + std::to_string(p.hw_lanes);
    s += "|lanes=" + std::to_string(p.lanes);
    s += "|outage=" + std::string(sc.inject_cloud_outage ? "1" : "0");
    s += "|thermal=" + std::string(p.thermal ? "1" : "0");
    s += "|rung=" + std::to_string(static_cast<unsigned>(p.rung));
    s += "|cap=" + std::to_string(p.backlog_cap);
    s += "|adaptive=" + std::string(p.adaptive ? "1" : "0");
    s += "|spill=" + dbits(p.spill_rate);
    s += "|work_bytes=" + dbits(p.work_bytes);
    s += "|sla_us=" + dbits(p.sla_us);
    s += "|queue_sla_us=" + dbits(p.queue_sla_us);
    return cyber::core::sha256_hex(s);
}

std::string outcome_digest(const SimOutcome& o, const std::string& scenario,
                           DegradationRung rung) {
    std::string s = "CFOUT_V1|scen=" + scenario;
    s += "|q=" + dbits(o.predicted_pareto.quality_kill_rate);
    s += "|speed=" + dbits(o.predicted_pareto.seals_per_hour);
    s += "|joules=" + dbits(o.predicted_pareto.joules_per_seal);
    s += "|usd=" + dbits(o.predicted_pareto.usd_per_seal);
    s += "|entropy=" + dbits(o.predicted_pareto.entropy_delta);
    s += "|sla=" + std::to_string(o.sla_misses);
    s += "|rss=" + std::to_string(o.peak_rss_mib);
    s += "|deadlocks=" + std::to_string(o.deadlocks);
    s += "|rung=" + std::to_string(static_cast<unsigned>(rung));
    return cyber::core::sha256_hex(s);
}

unsigned depth_bucket(uint64_t depth) {
    if (depth == 0) return 0;
    const unsigned bits = 64u - static_cast<unsigned>(__builtin_clzll(depth));
    return std::min(15u, bits);
}

double shannon_bits(const std::array<uint64_t, 16>& hist, uint64_t total) {
    if (total == 0) return 0.0;
    double bits = 0.0;
    for (const uint64_t c : hist) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) / static_cast<double>(total);
        bits -= p * std::log2(p);
    }
    return bits;
}

uint64_t saturating_lane_capacity(uint32_t lanes, uint64_t dt_ns) {
    const unsigned __int128 cap =
        static_cast<unsigned __int128>(lanes) * dt_ns / kWorkNsScale;
    return cap > std::numeric_limits<uint64_t>::max()
               ? std::numeric_limits<uint64_t>::max()
               : static_cast<uint64_t>(cap);
}

void bump(uint32_t& counter) {
    if (counter != std::numeric_limits<uint32_t>::max()) ++counter;
}

double clamp01(double v) {
    if (!std::isfinite(v)) return 0.0;
    return std::clamp(v, 0.0, 1.0);
}

} // namespace

const char* sim_event_kind_name(SimEventKind kind) noexcept {
    switch (kind) {
        case SimEventKind::Tick: return "Tick";
        case SimEventKind::Seal: return "Seal";
        case SimEventKind::ProviderCall: return "ProviderCall";
        case SimEventKind::LaneAdmit: return "LaneAdmit";
        case SimEventKind::ThermalSample: return "ThermalSample";
    }
    return "UnknownSimEventKind";
}

const char* rung_name(DegradationRung rung) noexcept {
    switch (rung) {
        case DegradationRung::Rung0_FullCloud: return "Rung0_FullCloud";
        case DegradationRung::Rung1_CachedCloud: return "Rung1_CachedCloud";
        case DegradationRung::Rung2_LocalGpu: return "Rung2_LocalGpu";
        case DegradationRung::Rung3_DeterministicOps: return "Rung3_DeterministicOps";
    }
    return "UnknownDegradationRung";
}

DegradationRung select_rung(const SimScenario& sc) noexcept {
    if (sc.inject_cloud_outage) return DegradationRung::Rung3_DeterministicOps;
    const auto it = sc.candidate_tunables.find("cloud");
    if (it != sc.candidate_tunables.end() && it->second <= 0.0) {
        return DegradationRung::Rung3_DeterministicOps;
    }
    return DegradationRung::Rung0_FullCloud;
}

uint32_t admitted_lane_budget(const SimScenario& sc) noexcept {
    const uint32_t hw = clamp_lanes(sc.simulated_lanes);
    return sc.inject_thermal_spike ? std::max<uint32_t>(1u, hw / 2u) : hw;
}

SimOutcome run_counterfactual_sim(const SimScenario& sc) {
    const Params p = derive(sc);

    uint64_t now         = 0;
    uint64_t backlog     = 0;
    uint64_t peak_backlog = 0;
    uint64_t served      = 0;
    uint64_t spilled     = 0;
    uint64_t seals       = 0;
    uint64_t depth_samples = 0;

    uint32_t lanes      = p.lanes;
    uint32_t deadlocks  = 0;
    uint32_t sla_misses = 0;

    double usd         = 0.0;
    double joules      = 0.0;
    double quality_sum = 0.0;

    std::array<uint64_t, 16> depth_hist{};

    const bool cloud = p.rung != DegradationRung::Rung3_DeterministicOps;

    for (const auto& e : sc.tape.events) {
        const uint64_t at = e.at_ns < now ? now : e.at_ns;
        const uint64_t dt = at - now;

        /* Serve the backlog for the elapsed interval at the current lanes. */
        const uint64_t capacity = saturating_lane_capacity(lanes, dt);
        const uint64_t drained  = std::min(backlog, capacity);
        backlog -= drained;
        served += drained;
        now = at;

        /* Lane admission is bounded by the hardware envelope; a thermal
         * spike's reduced budget is a hard ceiling on top of it. */
        if (e.kind == SimEventKind::LaneAdmit && e.lanes > 0) {
            lanes = std::min(p.hw_lanes, std::max<uint32_t>(1u, e.lanes));
            lanes = std::min(lanes, p.lanes);
        }

        backlog += e.work;

        /* Cost / energy / quality accounting. */
        if (e.kind == SimEventKind::ProviderCall) {
            if (cloud) {
                usd += e.usd;
                joules += e.joules;
            } else {
                /* Rung 3: deterministic local ops, zero cloud dollars. */
                joules += e.joules * p.local_joule_factor;
            }
        } else {
            joules += e.joules;
        }
        if (e.kind == SimEventKind::Seal) {
            ++seals;
            quality_sum += clamp01(e.quality);
        }

        /* SLA: provider latency over budget, or projected queue wait over
         * budget.  Both are deterministic functions of the tape. */
        if (e.latency_us > 0 && static_cast<double>(e.latency_us) > p.sla_us) {
            bump(sla_misses);
        }
        if (p.queue_sla_us > 0.0 && lanes > 0) {
            const double wait_us =
                static_cast<double>(backlog) * static_cast<double>(kWorkNsScale) /
                static_cast<double>(lanes) / 1000.0;
            if (wait_us > p.queue_sla_us) bump(sla_misses);
        }

        /* Overflow: spill elastically (adaptive plan or Rung 3) or stall and
         * count a deadlock (fixed admission on the cloud lane).
         *
         * Rung 3 runs deterministic local ops, whose capacity is not bounded
         * by `spill_rate`: an outage is deadlock-free by construction, even if
         * a candidate plan asks for a partial spill.  On the cloud lane the
         * spill rate is the fraction of the overflow the elastic ops absorb;
         * whatever is left over stalls at the cap. */
        if (backlog > p.backlog_cap) {
            const uint64_t over = backlog - p.backlog_cap;
            if (p.rung == DegradationRung::Rung3_DeterministicOps) {
                spilled += over;
                backlog = p.backlog_cap;
            } else if (p.adaptive) {
                uint64_t drain = static_cast<uint64_t>(
                    std::ceil(static_cast<double>(over) * p.spill_rate));
                drain = std::min(drain, over);
                spilled += drain;
                backlog -= drain;
                if (backlog > p.backlog_cap) {
                    bump(deadlocks);
                    backlog = p.backlog_cap;
                }
            } else {
                bump(deadlocks);
                backlog = p.backlog_cap;
            }
        }

        peak_backlog = std::max(peak_backlog, backlog);
        ++depth_hist[depth_bucket(backlog)];
        ++depth_samples;
    }

    /* Drain the tail so completion time (and therefore speed) reflects the
     * lane budget: fewer lanes take longer to finish the same backlog. */
    if (lanes > 0) {
        const uint64_t tail_ns = backlog * kWorkNsScale / lanes;
        now += tail_ns;
        served += backlog;
        backlog = 0;
    }

    const double seconds = std::max(1.0, static_cast<double>(now)) / kNsPerSecond;
    const double seals_d = static_cast<double>(seals);
    const double per_seal_den = seals > 0 ? seals_d
                                         : std::numeric_limits<double>::quiet_NaN();
    const double nan = std::numeric_limits<double>::quiet_NaN();

    SimOutcome out;
    out.predicted_pareto.quality_kill_rate =
        seals > 0 ? quality_sum / seals_d : nan;
    out.predicted_pareto.seals_per_hour = seals_d / seconds * 3600.0;
    out.predicted_pareto.joules_per_seal =
        seals > 0 ? (joules + static_cast<double>(served) * p.joule_per_work) / per_seal_den
                  : nan;
    out.predicted_pareto.usd_per_seal =
        seals > 0 ? usd / per_seal_den : nan;
    out.predicted_pareto.entropy_delta = shannon_bits(depth_hist, depth_samples);

    out.sla_misses = sla_misses;
    const double peak_bytes = static_cast<double>(peak_backlog) * p.work_bytes;
    const double peak_mib   = std::ceil(peak_bytes / static_cast<double>(kMib));
    out.peak_rss_mib = static_cast<uint32_t>(
        std::min(peak_mib, static_cast<double>(std::numeric_limits<uint32_t>::max())));
    out.deadlocks = deadlocks;

    (void)spilled;  // bound into the receipt through the scenario digest
    out.outcome_sha256 = outcome_digest(out, scenario_digest(sc, p), p.rung);
    return out;
}

bool sim_admissible(const SimOutcome& outcome) noexcept {
    const auto& pt = outcome.predicted_pareto;
    return outcome.deadlocks == 0 &&
           std::isfinite(pt.quality_kill_rate) &&
           std::isfinite(pt.seals_per_hour) &&
           std::isfinite(pt.joules_per_seal) &&
           std::isfinite(pt.usd_per_seal) &&
           std::isfinite(pt.entropy_delta);
}

SimTape make_synthetic_tape(uint64_t events, uint64_t seed) {
    SimTape tape;
    tape.name = "synthetic-" + std::to_string(events) + "-" + std::to_string(seed);
    tape.events.reserve(static_cast<std::size_t>(events));

    uint64_t x = seed == 0 ? 0x9e3779b97f4a7c15ull : seed;
    uint64_t at = 0;
    for (uint64_t i = 0; i < events; ++i) {
        /* xorshift64 */
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        const uint64_t r = x;

        at += 1000 + (r % 4000);

        SimEvent e;
        e.at_ns = at;
        const unsigned slot = static_cast<unsigned>(r % 10);
        if (slot < 5) {
            e.kind   = SimEventKind::Tick;
            e.work   = static_cast<uint32_t>(5 + (r >> 8) % 30);
            e.joules = 0.5 * static_cast<double>(e.work);
        } else if (slot < 7) {
            e.kind    = SimEventKind::Seal;
            e.work    = static_cast<uint32_t>(8 + (r >> 8) % 24);
            e.quality = 0.6 + static_cast<double>((r >> 16) % 40) / 100.0;
            e.joules  = 2.0;
        } else if (slot < 9) {
            e.kind       = SimEventKind::ProviderCall;
            e.work       = static_cast<uint32_t>(10 + (r >> 8) % 20);
            e.latency_us = static_cast<uint32_t>(500 + (r >> 16) % 9000);
            e.usd        = 0.001 * static_cast<double>(e.work);
            e.joules     = 1.0;
        } else if (slot < 10 && (r >> 24) % 8 == 0) {
            e.kind  = SimEventKind::LaneAdmit;
            e.lanes = static_cast<uint32_t>(2 + (r >> 8) % 6);
            e.work  = 0;
        } else {
            e.kind  = SimEventKind::ThermalSample;
            e.lanes = static_cast<uint32_t>(55 + (r >> 8) % 40);
            e.work  = 1;
        }
        tape.events.push_back(e);
    }
    return tape;
}

} // namespace cyber::sim
