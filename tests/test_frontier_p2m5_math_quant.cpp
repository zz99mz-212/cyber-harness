// Unit tests for P2-M5 calibrated watchdog + opt-in packed cache module.
#include "cyber/frontier_p2m5_math_quant.hpp"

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

using namespace cyber::frontier::p2m5;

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
    double unit() {
        return static_cast<double>(next() >> 11) /
               static_cast<double>(1ULL << 53);
    }
};

P5FeatureCalib unit_calib() {
    P5FeatureCalib c;
    for (std::size_t j = 0; j < kP5NumFeatures; ++j) {
        c.mean[j] = 0.0;
        c.scale[j] = 1.0;
    }
    return c;
}

P5WatchModel make_model(P5WatchKind kind) {
    P5WatchModel m;
    m.kind = kind;
    m.calib = unit_calib();
    m.logit_w[0] = 0.5;
    m.logit_b = -0.25;
    m.hidden = 8;
    for (std::size_t h = 0; h < 8; ++h) {
        m.rnn_b[h] = 0.01 * static_cast<double>(h);
        m.rnn_wo[h] = 0.05 * static_cast<double>(h + 1);
        for (std::size_t j = 0; j < kP5NumFeatures; ++j)
            m.rnn_wx[h][j] = 0.01 * static_cast<double>((h + j) % 5);
        for (std::size_t k = 0; k < 8; ++k)
            m.rnn_wh[h][k] = 0.01 * static_cast<double>((h * k) % 3);
    }
    m.rnn_bo = -0.1;
    for (std::size_t d = 0; d < 6u; ++d) {
        m.hyb_center[d] = 0.0;
        m.hyb_scale[d] = 1.0;
    }
    m.random_seed = 0x123456789ABCDEFULL;
    return m;
}

bool hit(std::uint64_t lo, std::uint64_t hi, int t) {
    if (t < 64) return ((lo >> t) & 1ULL) != 0;
    return ((hi >> (t - 64)) & 1ULL) != 0;
}

P5RawFeatures make_raw(double v0) {
    P5RawFeatures r;
    r.valid = true;
    for (std::size_t j = 0; j < kP5NumFeatures; ++j)
        r.f[j] = v0 + 0.01 * static_cast<double>(j);
    return r;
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
    /* ----------------------------- features ------------------------------ */
    {
        P5FeatureExtractor ex;
        P5RawFeatures r;
        bool ok = true;
        for (int t = 0; t < 23; ++t) {
            ex.push_pair(std::cos(0.3 * t), std::sin(0.3 * t), r);
            if (r.valid) ok = false;
        }
        const bool valid24 = ex.push_pair(0.1, -0.2, r);
        check(ok, "feature_warmup_23_invalid");
        check(valid24 && r.valid, "feature_valid_at_24th");
        for (std::size_t j = 0; j < kP5NumFeatures; ++j)
            check(std::isfinite(r.f[j]), "feature_finite_" + std::to_string(j));
        ex.reset();
        check(ex.sample_count() == 0, "feature_reset");
    }

    /* ------------------------- model guards ------------------------------ */
    {
        P5WatchModel good = make_model(P5WatchKind::Ewma);
        check(p5_model_valid(good), "model_valid_good");
        P5WatchModel bad = good;
        bad.calib.scale[3] = 0.0;
        check(!p5_model_valid(bad), "model_invalid_zero_scale");
        bad = good;
        bad.ewma_alpha = 0.0;
        check(!p5_model_valid(bad), "model_invalid_alpha");
        bad = good;
        bad.kind = P5WatchKind::Rnn;
        bad.hidden = 0;
        check(!p5_model_valid(bad), "model_invalid_hidden");
        bad = good;
        bad.kind = P5WatchKind::Hybrid;
        bad.hyb_scale[2] = 0.0;
        check(!p5_model_valid(bad), "model_invalid_hyb_scale");
        P5WatchModel rnd = make_model(P5WatchKind::Random);
        check(p5_model_valid(rnd), "random_model_valid");
        P5Watchdog wd_bad(good, kP5ScoreSentinel + 1, 2, 8);
        check(!wd_bad.config_valid(), "watch_invalid_threshold");
        P5Watchdog wd_bad2(good, 0, 0, 8);
        check(!wd_bad2.config_valid(), "watch_invalid_consec_on");
        P5Watchdog wd_bad3(good, 0, 2, 0);
        check(!wd_bad3.config_valid(), "watch_invalid_consec_off");
        const auto v = wd_bad.push_pair(1.0, 2.0);
        check(v.config_rejected && v.invalid, "watch_bad_config_verdict");
    }

    /* ------------------------- all kinds smoke --------------------------- */
    {
        const P5WatchKind kinds[] = {
            P5WatchKind::Ewma, P5WatchKind::PageHinkley,
            P5WatchKind::Cusum, P5WatchKind::Spectral,
            P5WatchKind::Logistic, P5WatchKind::Rnn,
            P5WatchKind::Hybrid, P5WatchKind::Random,
        };
        for (P5WatchKind k : kinds) {
            const std::string nm = p5_watch_kind_name(k);
            P5WatchModel m = make_model(k);
            P5Watchdog wd(m, -100000, 2, 8);
            check(wd.config_valid(), "wd_config_valid_" + nm);
            bool finite_ok = true, saw_valid = false;
            for (int t = 0; t < 120; ++t) {
                const double x0 = std::pow(0.96, t) * std::cos(0.3 * t);
                const double x1 = std::pow(0.96, t) * std::sin(0.3 * t);
                const auto v = wd.push_pair(x0, x1);
                if (v.invalid || v.nan_rejected) finite_ok = false;
                if (!v.insufficient) {
                    saw_valid = true;
                    if (!std::isfinite(v.score) || v.score_q == kP5ScoreSentinel)
                        finite_ok = false;
                }
            }
            check(finite_ok && saw_valid, "wd_scores_finite_" + nm);
            const auto vn = wd.push_pair(std::nan(""), 1.0);
            check(vn.nan_rejected, "wd_nan_rejected_" + nm);
            wd.reset();
            check(wd.sample_count() == 0, "wd_reset_" + nm);
        }
    }

    /* ------------------------- quantize / calibration -------------------- */
    {
        check(p5_quantize_score(1.23456) == 12346, "quantize_round");
        check(p5_quantize_score(std::nan("")) == kP5ScoreSentinel, "quantize_nan");
        check(p5_quantize_score(1e12) == 900000000, "quantize_clamp_hi");
        check(p5_quantize_score(-1e12) == -900000000, "quantize_clamp_lo");
        std::vector<std::int32_t> vals;
        for (int i = 1; i <= 10; ++i) vals.push_back(i);
        const std::int32_t t10 = p5_calibrate_threshold(vals, 0.1);
        check(t10 == 9, "calibrate_alpha01_exact");
        check(p5_calibrate_threshold(vals, 0.05) == 10, "calibrate_alpha005");
        std::size_t above = 0;
        for (int i = 1; i <= 10; ++i) if (i > t10) ++above;
        check(above == 1, "calibrate_fraction_le_alpha");
        std::vector<std::int32_t> ties(100, 5);
        const std::int32_t tt = p5_calibrate_threshold(ties, 0.05);
        check(tt == 5, "calibrate_ties");
    }

    /* ------------------- latch simulation vs watchdog -------------------- */
    {
        P5WatchModel m = make_model(P5WatchKind::Logistic);
        for (std::size_t j = 0; j < kP5NumFeatures; ++j) m.logit_w[j] = 0.0;
        m.logit_w[0] = 1.0;
        m.logit_b = 0.0;
        m.calib = unit_calib();
        const std::int32_t thr = 0;
        P5Watchdog wd(m, thr, 2, 8);
        std::vector<std::int32_t> sq(96u, kP5ScoreSentinel);
        std::uint64_t lo = 0, hi = 0;
        bool trip_match = true;
        for (int t = 0; t < 96; ++t) {
            // Pattern: true for 10 steps, false 10 steps, etc.
            const double f0 = ((t / 10) % 2 == 0) ? 5.0 : -5.0;
            const auto v = wd.push_raw_features(make_raw(f0));
            sq[static_cast<std::size_t>(t)] = v.score_q;
            p5_simulate_latch(sq.data(), static_cast<std::size_t>(t + 1), thr,
                              2, 8, lo, hi);
            const bool bit = t < 64 ? ((lo >> t) & 1ULL) != 0
                                    : ((hi >> (t - 64)) & 1ULL) != 0;
            if (bit != v.trip) trip_match = false;
        }
        check(trip_match, "latch_sim_matches_watchdog");
        std::vector<std::int32_t> s02 = {0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        p5_simulate_latch(s02.data(), s02.size(), 0, 2, 4, lo, hi);
        check(!hit(lo, hi, 1) && hit(lo, hi, 2) && hit(lo, hi, 5) &&
              !hit(lo, hi, 6), "latch_consec_on_off_semantics");
    }

    /* ----------------------- hybrid max rule / RNN ----------------------- */
    {
        P5WatchModel m = make_model(P5WatchKind::Hybrid);
        for (std::size_t j = 0; j < kP5NumFeatures; ++j) {
            m.logit_w[j] = 0.0;
            m.rnn_wx[0][j] = 0.0;
        }
        m.logit_b = 1.0;
        m.rnn_bo = 2.0;
        for (std::size_t h = 0; h < 8; ++h) {
            m.rnn_wo[h] = 0.0;
            for (std::size_t k = 0; k < 8; ++k) m.rnn_wh[h][k] = 0.0;
        }
        for (std::size_t d = 0; d < 6u; ++d) {
            m.hyb_center[d] = 0.0;
            m.hyb_scale[d] = 1.0;
        }
        P5Watchdog wd(m, 100000, 2, 8);
        P5RawFeatures r = make_raw(-1.0);
        const auto v = wd.push_raw_features(r);
        check(std::fabs(v.score - 2.0) < 1e-9, "hybrid_max_rule_exact");
        P5WatchModel mr = make_model(P5WatchKind::Rnn);
        for (std::size_t j = 0; j < kP5NumFeatures; ++j) mr.rnn_wx[0][j] = 0.0;
        for (std::size_t k = 0; k < 8; ++k) mr.rnn_wh[0][k] = 0.0;
        mr.rnn_b[0] = 0.0;
        mr.rnn_wo[0] = 1.0;
        mr.rnn_bo = 0.25;
        for (std::size_t h = 1; h < 8; ++h) mr.rnn_wo[h] = 0.0;
        P5Watchdog wr(mr, 100000, 2, 8);
        const auto vr = wr.push_raw_features(r);
        check(std::fabs(vr.score - 0.25) < 1e-9, "rnn_zero_hidden_score");
    }

    /* ------------------------- random determinism ------------------------ */
    {
        P5WatchModel m = make_model(P5WatchKind::Random);
        P5Watchdog a(m, 0, 2, 8), b(m, 0, 2, 8);
        bool same = true;
        for (int t = 0; t < 96; ++t) {
            const auto va = a.push_raw_features(make_raw(0.5));
            const auto vb = b.push_raw_features(make_raw(0.5));
            if (va.score_q != vb.score_q) same = false;
        }
        check(same, "random_control_deterministic");
        P5WatchModel m2 = m;
        m2.random_seed = 0xDEADBEEFULL;
        P5Watchdog c(m2, 0, 2, 8);
        bool diff = false;
        P5Watchdog d(m, 0, 2, 8);
        for (int t = 0; t < 96; ++t) {
            const auto vc = c.push_raw_features(make_raw(0.5));
            const auto vd = d.push_raw_features(make_raw(0.5));
            if (vc.score_q != vd.score_q) diff = true;
        }
        check(diff, "random_control_seed_changes_stream");
    }

    /* ------------------------- host seam guard --------------------------- */
    {
        P5WatchModel m = make_model(P5WatchKind::Ewma);
        P5TelemetryNormalizer norm;
        P5HostMonitor mon(m, 0, norm);
        check(!mon.enabled(), "monitor_default_disabled");
        const auto v = mon.poll();
        check(std::string(v.reason) == "NODATA:monitor-disabled",
              "monitor_disabled_reason");
        mon.set_enabled(true);
        const auto v2 = mon.poll();
        check(!v2.invalid, "monitor_enabled_poll_not_invalid");
        P5TelemetrySample s;
        const bool ok = p5_read_proc_telemetry(s);
        if (ok) check(s.load_ok || s.stat_ok, "telemetry_read_fields");
        else check(std::string(s.nodata) == "NODATA:proc-unavailable",
                   "telemetry_nodata_reason");
    }

    /* --------------------------- alloc guards ---------------------------- */
    {
        P5WatchModel m = make_model(P5WatchKind::Rnn);
        P5Watchdog wd(m, 0, 2, 8);
        g_allocs.store(0);
        g_count.store(true);
        for (int i = 0; i < 256; ++i)
            wd.push_pair(std::cos(0.2 * i), std::sin(0.2 * i));
        g_count.store(false);
        check(g_allocs.load() == 0, "watch_zero_hot_allocs");
    }

    /* ----------------------------- cache -------------------------------- */
    {
        const std::size_t n = 600;
        std::vector<std::uint32_t> keys(n), payloads(n);
        for (std::size_t i = 0; i < n; ++i) {
            keys[i] = static_cast<std::uint32_t>((i * 2654435761ULL) & 0xFFFFFFULL);
            payloads[i] = static_cast<std::uint32_t>(i * 7u + 3u);
        }
        const P5CacheKind kinds[] = {
            P5CacheKind::Bucket8, P5CacheKind::Bucket8Prefetch,
            P5CacheKind::Bucket8Dir24, P5CacheKind::Bucket12,
            P5CacheKind::Bucket12Dir24, P5CacheKind::Flat24,
        };
        for (P5CacheKind k : kinds) {
            const std::string nm = p5_cache_kind_name(k);
            P5PackedIndex idx;
            check(idx.build(k, keys, payloads, 32), "build_" + nm);
            const auto& st = idx.stats();
            check(st.total_bytes == st.dir_bytes + st.key_bytes +
                       st.payload_bytes + st.alignment_bytes + st.padding_bytes,
                  "bytes_acct_" + nm);
            check(st.total_bytes % 64 == 0 && st.base_address % 64 == 0,
                  "bytes_align_" + nm);
            check(st.keys == n && st.capacity == n + 32 && idx.size() == n,
                  "stats_counts_" + nm);
            bool lok = true;
            for (std::size_t i = 0; i < n; ++i) {
                std::uint32_t p = 0;
                if (!idx.lookup(keys[i], &p) || p != payloads[i]) lok = false;
            }
            check(lok, "lookup_all_payload_" + nm);
            std::uint32_t missp = 0;
            check(!idx.lookup(kP5KeyLimit, &missp), "lookup_overlimit_" + nm);
            /* duplicate / invalid build */
            P5PackedIndex bad;
            std::vector<std::uint32_t> dupk = {1, 2, 2};
            std::vector<std::uint32_t> dupp = {1, 2, 3};
            check(!bad.build(k, dupk, dupp, 0), "reject_dup_" + nm);
            std::vector<std::uint32_t> badk = {kP5KeyLimit};
            std::vector<std::uint32_t> badp = {1};
            check(!bad.build(k, badk, badp, 0), "reject_overlimit_" + nm);
            check(!bad.build(k, keys, std::vector<std::uint32_t>{1}, 0),
                  "reject_payload_mismatch_" + nm);
            check(!bad.build(k, {}, {}, 0), "reject_empty_" + nm);
            /* insert / erase with slack */
            std::vector<std::uint32_t> nk, np;
            Rng rng(0x55AAULL + static_cast<std::uint64_t>(k));
            while (nk.size() < 24) {
                const std::uint32_t cand =
                    static_cast<std::uint32_t>(rng.next() & 0xFFFFFFULL);
                if (idx.contains(cand)) continue;
                if (std::find(nk.begin(), nk.end(), cand) != nk.end()) continue;
                nk.push_back(cand);
                np.push_back(900000u + static_cast<std::uint32_t>(nk.size()));
            }
            bool iok = true;
            for (std::size_t j = 0; j < nk.size(); ++j)
                iok = iok && idx.insert(nk[j], np[j]);
            check(iok && idx.size() == n + 24, "insert_ok_" + nm);
            check(!idx.insert(nk[0], 1), "insert_dup_rejected_" + nm);
            bool ipok = true;
            for (std::size_t j = 0; j < nk.size(); ++j) {
                std::uint32_t p = 0;
                if (!idx.lookup(nk[j], &p) || p != np[j]) ipok = false;
            }
            check(ipok, "insert_payload_" + nm);
            bool eok = true;
            for (std::size_t j = 0; j < 12; ++j)
                eok = eok && idx.erase(nk[j]);
            eok = eok && idx.erase(keys[0]) && idx.erase(keys[n / 2]) &&
                  idx.erase(keys[n - 1]);
            check(eok, "erase_ok_" + nm);
            bool absent = true;
            for (std::size_t j = 0; j < 12; ++j)
                if (idx.lookup(nk[j], nullptr)) absent = false;
            check(absent && !idx.lookup(keys[0], nullptr) &&
                  !idx.lookup(keys[n / 2], nullptr) &&
                  !idx.lookup(keys[n - 1], nullptr),
                  "erase_absent_" + nm);
            bool rest = true;
            for (std::size_t j = 12; j < nk.size(); ++j) {
                std::uint32_t p = 0;
                if (!idx.lookup(nk[j], &p) || p != np[j]) rest = false;
            }
            for (std::size_t i = 1; i < n - 1; i += 37) {
                if (i == n / 2) continue;
                std::uint32_t p = 0;
                if (!idx.lookup(keys[i], &p) || p != payloads[i]) rest = false;
            }
            check(rest, "erase_rest_intact_" + nm);
            check(!idx.erase(0x1234567u), "erase_missing_rejected_" + nm);
            /* growth from slack 0 + reserve */
            std::vector<std::uint32_t> sk(keys.begin(), keys.begin() + 64);
            std::vector<std::uint32_t> sp(payloads.begin(), payloads.begin() + 64);
            P5PackedIndex g;
            bool gok = g.build(k, sk, sp, 0);
            gok = gok && g.insert(0xABCDEFu, 424242u);
            gok = gok && g.capacity() >= 65 && g.size() == 65;
            for (std::size_t i = 0; i < sk.size(); ++i) {
                std::uint32_t p = 0;
                if (!g.lookup(sk[i], &p) || p != sp[i]) gok = false;
            }
            gok = gok && g.reserve(256) && g.capacity() >= 256;
            for (std::size_t i = 0; i < sk.size(); ++i) {
                std::uint32_t p = 0;
                if (!g.lookup(sk[i], &p) || p != sp[i]) gok = false;
            }
            std::uint32_t gp = 0;
            gok = gok && g.lookup(0xABCDEFu, &gp) && gp == 424242u;
            check(gok, "growth_reserve_" + nm);
            /* deterministic rebuild */
            P5PackedIndex d1, d2;
            const bool dok = d1.build(k, keys, payloads, 0) &&
                             d2.build(k, keys, payloads, 0) &&
                             d1.stats().total_bytes == d2.stats().total_bytes;
            std::uint32_t p1 = 0, p2 = 0;
            check(dok && d1.lookup(keys[99], &p1) && d2.lookup(keys[99], &p2) &&
                  p1 == p2 && p1 == payloads[99], "deterministic_build_" + nm);
        }
        /* dir24 offsets > 255 */
        {
            const std::size_t m = 5000;
            auto mk = [&](std::size_t i) {
                return static_cast<std::uint32_t>((i * 2654435761ULL) & 0xFFFFFFULL);
            };
            std::vector<std::uint32_t> k(m), p(m);
            for (std::size_t i = 0; i < m; ++i) { k[i] = mk(i); p[i] = static_cast<std::uint32_t>(i); }
            for (P5CacheKind kk : {P5CacheKind::Bucket8Dir24, P5CacheKind::Bucket12Dir24}) {
                P5PackedIndex idx;
                bool ok = idx.build(kk, k, p, 0);
                for (std::size_t i = 0; i < m && ok; ++i) {
                    std::uint32_t got = 0;
                    if (!idx.lookup(k[i], &got) || got != p[i]) ok = false;
                }
                check(ok, std::string("dir24_large_") + p5_cache_kind_name(kk));
            }
        }
        /* seam */
        {
            P5WorkspaceIndexSeam seam;
            std::vector<std::uint32_t> sk = {1, 5, 9}, sp = {11, 22, 33};
            check(seam.build(P5CacheKind::Bucket8, sk, sp, 8), "seam_build");
            std::uint32_t v = 0;
            check(!seam.enabled() && !seam.lookup_token(1, &v) &&
                  !seam.insert_token(2, 5) && !seam.erase_token(1) &&
                  !seam.grow_to(32) &&
                  std::string(seam.last_reason()) == "NODATA:seam-disabled",
                  "seam_default_disabled_cutwire");
            seam.set_enabled(true);
            check(seam.lookup_token(5, &v) && v == 22, "seam_lookup");
            check(seam.insert_token(2, 5) && seam.lookup_token(2, &v) && v == 5,
                  "seam_insert");
            check(seam.erase_token(2) && !seam.lookup_token(2, &v),
                  "seam_erase");
            check(seam.grow_to(64) && seam.stats().capacity >= 64,
                  "seam_grow");
            seam.set_enabled(false);
            check(!seam.lookup_token(5, &v), "seam_disable_cutwire");
        }
        /* hot alloc guards */
        {
            std::vector<std::uint32_t> hk(4096), hp(4096);
            for (std::size_t i = 0; i < 4096; ++i) {
                hk[i] = static_cast<std::uint32_t>((i * 2654435761ULL) & 0xFFFFFFULL);
                hp[i] = static_cast<std::uint32_t>(i);
            }
            P5PackedIndex idx;
            idx.build(P5CacheKind::Bucket8Dir24, hk, hp, 64);
            g_allocs.store(0);
            g_count.store(true);
            std::uint32_t acc = 0;
            for (int i = 0; i < 1000; ++i) {
                std::uint32_t p = 0;
                if (idx.lookup(hk[static_cast<std::size_t>(i) % hk.size()], &p))
                    acc ^= p;
            }
            for (std::uint32_t j = 0; j < 16; ++j)
                idx.insert(0xF00000u + j, j + 1);
            for (std::uint32_t j = 0; j < 16; ++j)
                idx.erase(0xF00000u + j);
            g_count.store(false);
            check(g_allocs.load() == 0, "cache_zero_hot_allocs");
            if (acc == 0xFFFFFFFFu) std::printf("note: acc\n");
        }
    }

    std::printf("checks=%d failed=%d\n", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
