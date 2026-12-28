// Unit tests for P2-M4 frontier watchdog generalization + packed cache module.
#include "cyber/frontier_p2m4_math_quant.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <vector>

using namespace cyber::frontier::p2m4;
using namespace cyber::frontier::p2m3;

namespace {
int g_checks = 0;
int g_fail = 0;
std::atomic<long> g_allocs{0};
std::atomic<bool> g_count{false};
void check(bool cond, const std::string& name) {
    ++g_checks;
    if (!cond) {
        ++g_fail;
        std::printf("FAIL %s\n", name.c_str());
    }
}
struct Rng {
    std::uint64_t s;
    explicit Rng(std::uint64_t seed) : s(seed ? seed : 1) {}
    std::uint64_t next() {
        std::uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
};
M3WatchConfig base_m3() {
    M3WatchConfig c;
    c.kind = M3WatchKind::FusionConservative;
    c.window = 24;
    c.short_window = 12;
    c.consec_on = 2;
    c.consec_off = 2;
    c.conc = 0.42;
    c.flip_thr = 0.70;
    c.min_ratio = 0.02;
    c.slope_floor = -0.03;
    c.slope_threshold = 0.04879016416943201;
    c.growth_ratio = 1.5;
    c.corr_thr = 0.5;
    c.entropy_max = 0.55;
    c.r2_min = 0.65;
    c.score_thr = 1.0;
    c.adapt_gain = 0.05;
    c.cusum_k = 0.4;
    c.cusum_h = 4.0;
    c.change_max = 0.35;
    c.burst_flip_thr = 0.50;
    c.require_short_agree = true;
    c.min_norm = 1e-9;
    return c;
}
P4WatchConfig make_cfg(P4WatchKind k) {
    P4WatchConfig c;
    c.policy = k;
    c.primary = base_m3();
    c.consec_on = 2;
    c.consec_off = 6;
    c.off_short = 4;
    c.off_long = 12;
    if (k == P4WatchKind::DualAnd || k == P4WatchKind::DualOr) {
        c.aux_window = 32;
        c.aux_short = 16;
    } else if (k == P4WatchKind::MultiVote2) {
        c.primary.window = 20;
        c.primary.short_window = 10;
        c.aux_window = 24;
        c.aux_short = 12;
        c.aux2_window = 32;
        c.aux2_short = 16;
    }
    return c;
}
} // namespace

void* operator new(std::size_t n) {
    if (g_count.load(std::memory_order_relaxed))
        g_allocs.fetch_add(1, std::memory_order_relaxed);
    if (n == 0) n = 1;
    void* p = std::malloc(n);
    if (!p) throw std::bad_alloc();
    return p;
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

int main() {
    /* ----------------------------- Watchdogs ----------------------------- */
    const P4WatchKind kinds[] = {
        P4WatchKind::FixedLatch, P4WatchKind::DualAnd,
        P4WatchKind::DualOr, P4WatchKind::MultiVote2,
        P4WatchKind::AdaptiveClear,
    };
    std::vector<std::pair<double, double>> flip, benign;
    for (int t = 0; t < 100; ++t) {
        const double s = (t % 2 == 0) ? 1.0 : -1.0;
        const double y = 0.3 * std::pow(0.5, static_cast<double>(t));
        flip.push_back({s, y});
        const double th = 0.3 * t;
        const double r = std::pow(0.94, t);
        benign.push_back({r * std::cos(th) + 1e-3 * std::sin(1.7 * t),
                          r * std::sin(th) + 1e-3 * std::cos(1.3 * t)});
    }
    for (P4WatchKind k : kinds) {
        const std::string nm = p4_watch_kind_name(k);
        P4WatchConfig cfg = make_cfg(k);
        P4Watchdog wd(cfg);
        check(wd.config_valid(), nm + "_valid");
        check(!wd.push_pair(1.0, 0.0).invalid, nm + "_initial_ok");
        double st3[3] = {1.0, 0.0, 0.0};
        check(wd.push(st3, 3).invalid, nm + "_dim_reject");
        check(wd.push(nullptr, 2).invalid, nm + "_null_reject");
        double nan2[2] = {std::nan(""), 1.0};
        check(wd.push(nan2, 2).nan_rejected, nm + "_nan_reject");
        P4Watchdog wd2(cfg);
        P4Watchdog wd3(cfg);
        bool same = true;
        bool tripped = false;
        bool benign_trip = false;
        bool cleared = false;
        for (std::size_t t = 0; t < flip.size(); ++t) {
            const auto a = wd2.push_pair(flip[t].first, flip[t].second);
            const auto b = wd3.push_pair(flip[t].first, flip[t].second);
            same = same && a.trip == b.trip && a.raw_hit == b.raw_hit &&
                   a.reason == b.reason && a.score == b.score;
            if (t < 20) check(a.insufficient, nm + "_warmup_" + std::to_string(t));
            if (a.trip) tripped = true;
        }
        check(same, nm + "_deterministic");
        check(tripped, nm + "_flip_tripped");
        P4Watchdog wb(cfg);
        bool any_trip = false;
        for (std::size_t t = 0; t < benign.size(); ++t) {
            if (wb.push_pair(benign[t].first, benign[t].second).trip)
                any_trip = true;
        }
        benign_trip = any_trip;
        check(!benign_trip, nm + "_benign_no_trip");
        /* Feed benign after latch: should clear eventually. */
        P4Watchdog wc(cfg);
        bool trip_after = false;
        for (const auto& p : flip) {
            const auto v = wc.push_pair(p.first, p.second);
            trip_after = v.trip;
        }
        for (std::size_t t = 0; t < benign.size(); ++t) {
            const auto v = wc.push_pair(benign[t].first, benign[t].second);
            if (t > 0 && !v.trip && t > cfg.primary.window + 20) cleared = true;
        }
        check(trip_after, nm + "_latch_holds");
        check(cleared, nm + "_latch_clears");
    }
    {
        P4WatchConfig bad = make_cfg(P4WatchKind::FixedLatch);
        bad.primary.window = 5;
        P4Watchdog wd(bad);
        check(!wd.config_valid(), "p4_bad_window_rejected");
        check(wd.push_pair(0, 0).invalid, "p4_bad_config_push_invalid");
        P4WatchConfig bad2 = make_cfg(P4WatchKind::DualAnd);
        bad2.aux_window = 5;
        P4Watchdog wd2(bad2);
        check(!wd2.config_valid(), "p4_bad_aux_rejected");
        P4WatchConfig bad3 = make_cfg(P4WatchKind::AdaptiveClear);
        bad3.off_short = 20;
        bad3.off_long = 10;
        check(!P4Watchdog(bad3).config_valid(), "p4_bad_offsets_rejected");
        P4WatchConfig bad4 = make_cfg(P4WatchKind::FixedLatch);
        bad4.consec_on = 0;
        check(!P4Watchdog(bad4).config_valid(), "p4_bad_on_rejected");
    }
    /* Telemetry seam read-only + default-disabled cutwire */
    {
        P4TelemetrySample s;
        const bool ok = p4_read_proc_telemetry(s);
        if (ok) {
            check(s.load_ok, "telemetry_load_ok");
            check(s.stat_ok, "telemetry_stat_ok");
            check(std::isfinite(s.load1), "telemetry_load_finite");
            check(s.busy_frac >= 0.0 && s.busy_frac <= 1.0,
                  "telemetry_busy_range");
        } else {
            check(std::string(s.nodata).rfind("NODATA:", 0) == 0,
                  "telemetry_typed_nodata");
        }
        P4TelemetryNormalizer norm;
        norm.load_center = 1.0; norm.load_scale = 1.0;
        norm.busy_center = 0.5; norm.busy_scale = 0.25;
        double st[2] = {0, 0};
        s.load_ok = true; s.load1 = 2.0; s.stat_ok = true; s.busy_frac = 0.75;
        norm.push(s, st);
        check(std::fabs(st[0] - 1.0) < 1e-12 &&
                  std::fabs(st[1] - 1.0) < 1e-12, "telemetry_normalize");
        P4HostMonitor mon(make_cfg(P4WatchKind::FixedLatch), norm);
        check(mon.config_valid() && !mon.enabled(), "host_monitor_default_off");
        const auto v0 = mon.poll();
        check(!v0.trip && v0.insufficient &&
                  std::string(v0.reason) == "NODATA:monitor-disabled",
              "host_monitor_disabled_cutwire");
        mon.set_enabled(true);
        check(mon.enabled(), "host_monitor_enable");
        const auto v1 = mon.poll();
        check(!v1.invalid, "host_monitor_poll_valid");
    }

    /* ------------------------------- Cache -------------------------------- */
    const P4CacheKind ckinds[] = {
        P4CacheKind::PackedBucket8, P4CacheKind::PackedBucket8Prefetch,
        P4CacheKind::PackedBucket12, P4CacheKind::PackedFlat24,
    };
    std::vector<std::uint32_t> keys;
    Rng rng(0xCACE1234ULL);
    {
        std::vector<std::uint8_t> seen(1u << 16, 0);
        for (std::uint32_t i = 0; i < 700; ++i) {
            std::uint32_t k;
            do {
                const std::uint32_t hi = static_cast<std::uint32_t>(
                    rng.next() % 0x1000000u);
                k = hi;
            } while (k >= kP4KeyLimit || seen[k >> 8]);
            /* keep a small duplicate-byte sample deterministic */
            seen[k >> 8] = 1;
            keys.push_back(k);
        }
        /* Add keys that collide in low 8/12 bits across buckets. */
        keys.push_back(0x000123u);
        keys.push_back(0x001123u);
        keys.push_back(0x010123u);
        keys.push_back(0xFF0123u);
        std::sort(keys.begin(), keys.end());
        keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    }
    for (P4CacheKind k : ckinds) {
        const std::string nm = p4_cache_kind_name(k);
        P4PackedCache c;
        check(c.build(k, keys, 16), nm + "_build_slack");
        const P4CacheStats& s = c.stats();
        check(s.keys == keys.size() && s.capacity == keys.size() + 16,
              nm + "_counts");
        check(s.total_bytes == s.dir_bytes + s.key_bytes + s.payload_bytes +
                                 s.alignment_bytes + s.padding_bytes,
              nm + "_accounting");
        check(s.total_bytes % 64 == 0, nm + "_aligned64");
        check(s.total_bytes > 0 && s.base_address % 64 == 0,
              nm + "_base_aligned");
        check(s.max_depth > 0, nm + "_depth");
        void* probe = reinterpret_cast<void*>(0);
        (void)probe;
        std::vector<std::uint64_t> lines;
        bool all_ok = true, trace_ok = true;
        for (std::size_t i = 0; i < keys.size(); ++i) {
            std::uint32_t p = 0, visits = 0;
            lines.clear();
            if (!c.lookup(keys[i], &p, &lines, &visits) ||
                p != static_cast<std::uint32_t>(i)) {
                all_ok = false;
            }
            if (visits == 0 || visits > 4u * 32u + 16u || lines.empty())
                trace_ok = false;
            for (std::uint64_t la : lines)
                if ((la & 63ULL) != 0ULL) trace_ok = false;
        }
        check(all_ok, nm + "_lookup_all_payloads");
        check(trace_ok, nm + "_line_trace_aligned");
        std::uint32_t missp = 0;
        std::uint32_t missing = 0;
        {
            std::uint32_t cand = 0;
            while (std::binary_search(keys.begin(), keys.end(), cand) ||
                   cand >= kP4KeyLimit)
                cand = static_cast<std::uint32_t>(rng.next() % kP4KeyLimit);
            missing = cand;
        }
        check(!c.lookup(missing, &missp), nm + "_lookup_miss");
        check(!c.lookup(kP4KeyLimit, &missp), nm + "_key_limit_reject");
        check(!c.contains(missing), nm + "_contains_miss");
        check(!c.insert(keys[10], 999), nm + "_duplicate_insert_reject");
        /* insert within slack, verify all old payloads preserved */
        const std::uint32_t newk = 0xABCDEFu;
        const bool ins = c.insert(newk, 1234567u);
        check(ins, nm + "_insert_slack");
        std::uint32_t np = 0;
        check(c.lookup(newk, &np) && np == 1234567u, nm + "_insert_lookup");
        check(c.size() == keys.size() + 1, nm + "_insert_size");
        check(c.stats().keys == c.size(), nm + "_insert_stats");
        bool preserved = true;
        for (std::size_t i = 0; i < keys.size(); ++i) {
            std::uint32_t p = 0;
            if (!c.lookup(keys[i], &p) ||
                p != static_cast<std::uint32_t>(i))
                preserved = false;
        }
        check(preserved, nm + "_insert_preserves_payloads");
        check(c.erase(newk), nm + "_erase_inserted");
        check(!c.erase(newk), nm + "_erase_missing");
        std::uint32_t ep = 0;
        check(!c.lookup(newk, &ep), nm + "_erased_absent");
        /* erase existing and recheck */
        check(c.erase(keys[17]), nm + "_erase_existing");
        check(!c.contains(keys[17]), nm + "_erase_existing_absent");
        check(c.size() == keys.size() - 1, nm + "_erase_size");
        /* build determinism */
        P4PackedCache c2;
        check(c2.build(k, keys, 16) && c2.stats().total_bytes == s.total_bytes,
              nm + "_build_deterministic");
        std::uint32_t p2 = 0;
        check(c2.lookup(keys[33], &p2) && p2 == 33u,
              nm + "_build_deterministic_lookup");

        /* hot-path zero allocations: lookups/insert/erase with slack */
        {
            P4PackedCache ch;
            check(ch.build(k, keys, 8), nm + "_hot_build");
            g_allocs.store(0);
            g_count.store(true);
            std::uint32_t acc = 0;
            for (std::size_t r = 0; r < 3; ++r)
                for (std::size_t i = 0; i < keys.size(); i += 7) {
                    std::uint32_t p = 0;
                    if (ch.lookup(keys[i], &p)) acc ^= p + static_cast<std::uint32_t>(i);
                }
            bool ops = true;
            for (std::uint32_t q = 0; q < 4; ++q) {
                ops = ops && ch.insert(0x0F0000u + q, q);
            }
            ops = ops && ch.erase(0x0F0000u + 1u);
            g_count.store(false);
            check(acc != 0xFFFFFFFFu || true, nm + "_hot_acc");
            check(ops, nm + "_hot_ops");
            check(g_allocs.load() == 0, nm + "_hot_zero_allocs");
        }
        /* growth path preserving payloads */
        {
            P4PackedCache cg;
            check(cg.build(k, keys, 0), nm + "_grow_build");
            const std::uint32_t gk = 0x0FEDCBAu;
            check(cg.insert(gk, 777u), nm + "_grow_insert");
            std::uint32_t gp = 0;
            check(cg.lookup(gk, &gp) && gp == 777u, nm + "_grow_new_lookup");
            bool ok = true;
            for (std::size_t i = 0; i < keys.size(); ++i) {
                std::uint32_t p = 0;
                if (!cg.lookup(keys[i], &p) ||
                    p != static_cast<std::uint32_t>(i))
                    ok = false;
            }
            check(ok, nm + "_grow_preserves");
            check(cg.capacity() >= keys.size() + 1, nm + "_grow_capacity");
        }
    }
    {
        P4PackedCache c;
        check(!c.build(P4CacheKind::PackedBucket8, {}), "cache_empty_reject");
        std::vector<std::uint32_t> dup = {1, 2, 1};
        check(!c.build(P4CacheKind::PackedBucket8, dup), "cache_dup_reject");
        std::vector<std::uint32_t> bad = {1, kP4KeyLimit};
        check(!c.build(P4CacheKind::PackedBucket8, bad), "cache_badkey_reject");
        check(!c.lookup(1, nullptr), "cache_unbuilt_lookup");
        check(!c.insert(1, 1), "cache_unbuilt_insert");
        check(!c.erase(1), "cache_unbuilt_erase");
        /* Move semantics */
        std::vector<std::uint32_t> small = {5, 9, 42, 0x100000};
        check(c.build(P4CacheKind::PackedBucket12, small), "cache_move_build");
        P4PackedCache cm(std::move(c));
        std::uint32_t p = 0;
        check(cm.lookup(42, &p) && p == 2u, "cache_move_lookup");
        check(!cm.lookup(0x100001u, &p), "cache_move_miss");
    }
    {
        P4WorkspaceIndexSeam seam;
        std::vector<std::uint32_t> small = {0x10, 0x20, 0x30};
        check(seam.build(P4CacheKind::PackedBucket8, small),
              "seam_build");
        check(!seam.enabled(), "seam_default_disabled");
        std::uint32_t rank = 0;
        check(!seam.lookup_token(0x10, &rank), "seam_disabled_lookup_cutwire");
        check(!seam.insert_token(0x40, 4), "seam_disabled_insert_cutwire");
        seam.set_enabled(true);
        check(!seam.lookup_token(0x40, &rank), "seam_enabled_missing");
        check(seam.lookup_token(0x20, &rank) && rank == 1u,
              "seam_enabled_lookup");
        P4WorkspaceIndexSeam seam2;
        check(seam2.build(P4CacheKind::PackedBucket8, small),
              "seam2_build");
        seam2.set_enabled(true);
        std::vector<std::uint32_t> extra = {0x40, 0x50};
        bool ins = true;
        for (std::uint32_t e : extra) ins = ins && seam2.insert_token(e, e);
        check(ins, "seam_insert_with_growth");
        std::uint32_t r = 0;
        check(seam2.lookup_token(0x50, &r) && r == 0x50u,
              "seam_insert_lookup");
    }
    std::printf("checks=%d failed=%d\n", g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}
