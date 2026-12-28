// P2-SPEC2 unit / cutwire test for cyber::spec_live (owned; not registered in
// Make/CMake; compiled privately). Checks config/gate/adaptive policy, exact
// speculative rejection sampling empirical TV/z, stats, and named cutwires.

#include "cyber/speculative_live.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace cyber::spec_live;

static uint64_t g_checks = 0;
static uint64_t g_failed = 0;
static std::set<std::string> g_cutwires;
static std::map<std::string, uint64_t> g_cutwire_hits;

static void cw(const std::string & name) {
    g_cutwires.insert(name);
    g_cutwire_hits[name]++;
}

static void check(bool cond, const std::string & cwname = "") {
    ++g_checks;
    if (!cwname.empty()) {
        cw(cwname);
    }
    if (!cond) {
        ++g_failed;
        if (g_failed <= 30) {
            std::fprintf(stderr, "FAIL check=%llu cutwire=%s\n",
                         (unsigned long long)g_checks, cwname.c_str());
        }
    }
}

static uint64_t splitmix64(uint64_t & x) {
    uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void clear_spec_env() {
    const char * keys[] = {
        "CYBER_SPEC_LIVE_ENABLE", "CYBER_SPEC_LIVE_KIND", "CYBER_SPEC_LIVE_DRAFT_MAX",
        "CYBER_SPEC_LIVE_DRAFT_MIN", "CYBER_SPEC_LIVE_NGRAM_N", "CYBER_SPEC_LIVE_NGRAM_M",
        "CYBER_SPEC_LIVE_MIN_HITS", "CYBER_SPEC_LIVE_ADAPTIVE",
        "CYBER_SPEC_LIVE_ADAPTIVE_MIN", "CYBER_SPEC_LIVE_ADAPTIVE_MAX",
        "CYBER_SPEC_LIVE_ADAPTIVE_START", "CYBER_SPEC_LIVE_SEED",
    };
    for (const char * k : keys) {
        unsetenv(k);
    }
}

static void test_config_and_env() {
    // Default OFF, inert identity.
    LiveSpecConfig def;
    std::string reason;
    check(validate_config(def, &reason), "CW_SPECLIVE_DEFAULT_OFF_IDENTITY");
    check(def.enabled == false && def.kind == DraftKind::None, "CW_SPECLIVE_DEFAULT_OFF_IDENTITY");

    clear_spec_env();
    ConfigResolution r = resolve_env_config();
    check(r.ok && !r.enabled && r.status == "DISABLED", "CW_SPECLIVE_DEFAULT_OFF");
    check(r.reason == "default-off:no-env", "CW_SPECLIVE_DEFAULT_OFF");
    check(r.reason.find("NODATA:") == std::string::npos, "CW_SPECLIVE_DEFAULT_OFF");

    // explicit 0/false stays disabled
    setenv("CYBER_SPEC_LIVE_ENABLE", "0", 1);
    r = resolve_env_config();
    check(r.ok && !r.enabled && r.status == "DISABLED", "CW_SPECLIVE_DEFAULT_OFF");
    setenv("CYBER_SPEC_LIVE_ENABLE", "false", 1);
    r = resolve_env_config();
    check(r.ok && !r.enabled && r.status == "DISABLED", "CW_SPECLIVE_DEFAULT_OFF");

    // invalid enable value fail closed
    setenv("CYBER_SPEC_LIVE_ENABLE", "maybe", 1);
    r = resolve_env_config();
    check(!r.ok && !r.enabled && r.status == "FAIL_CLOSED", "CW_SPECLIVE_ENV_ENABLE");
    check(r.reason.find("CW_SPECLIVE_ENV_ENABLE") == 0, "CW_SPECLIVE_ENV_ENABLE");

    // enabled without kind fail closed
    clear_spec_env();
    setenv("CYBER_SPEC_LIVE_ENABLE", "1", 1);
    r = resolve_env_config();
    check(!r.ok && !r.enabled && r.status == "FAIL_CLOSED", "CW_SPECLIVE_KIND_UNKNOWN");
    check(r.reason.find("CW_SPECLIVE_KIND_UNKNOWN") == 0, "CW_SPECLIVE_KIND_UNKNOWN");
    setenv("CYBER_SPEC_LIVE_KIND", "bogus_kind", 1);
    r = resolve_env_config();
    check(!r.ok && !r.enabled && r.status == "FAIL_CLOSED", "CW_SPECLIVE_KIND_UNKNOWN");
    setenv("CYBER_SPEC_LIVE_KIND", "none", 1);
    r = resolve_env_config();
    check(!r.ok && !r.enabled && r.status == "FAIL_CLOSED", "CW_SPECLIVE_KIND_UNKNOWN");

    // valid opt-in
    clear_spec_env();
    setenv("CYBER_SPEC_LIVE_ENABLE", "1", 1);
    setenv("CYBER_SPEC_LIVE_KIND", "ngram_simple", 1);
    setenv("CYBER_SPEC_LIVE_DRAFT_MAX", "8", 1);
    setenv("CYBER_SPEC_LIVE_NGRAM_N", "3", 1);
    setenv("CYBER_SPEC_LIVE_NGRAM_M", "8", 1);
    setenv("CYBER_SPEC_LIVE_ADAPTIVE", "1", 1);
    setenv("CYBER_SPEC_LIVE_ADAPTIVE_MIN", "1", 1);
    setenv("CYBER_SPEC_LIVE_ADAPTIVE_MAX", "8", 1);
    setenv("CYBER_SPEC_LIVE_ADAPTIVE_START", "4", 1);
    setenv("CYBER_SPEC_LIVE_SEED", "12345", 1);
    r = resolve_env_config();
    check(r.ok && r.enabled && r.status == "ENABLED", "CW_SPECLIVE_ENV_ENABLE");
    check(r.config.kind == DraftKind::NgramSimple && r.config.draft_max == 8 &&
          r.config.ngram_n == 3 && r.config.ngram_m == 8 && r.config.adaptive &&
          r.config.seed == 12345, "CW_SPECLIVE_ENV_ENABLE");

    // malformed env numeric / seed fail closed
    setenv("CYBER_SPEC_LIVE_DRAFT_MAX", "8x", 1);
    r = resolve_env_config();
    check(!r.ok && r.status == "FAIL_CLOSED" && r.reason.find("invalid-env") == 0,
          "CW_SPECLIVE_INVALID_K");
    setenv("CYBER_SPEC_LIVE_DRAFT_MAX", "0", 1);
    r = resolve_env_config();
    check(!r.ok && r.status == "FAIL_CLOSED" && r.reason.find("CW_SPECLIVE_INVALID_K") == 0,
          "CW_SPECLIVE_INVALID_K");
    setenv("CYBER_SPEC_LIVE_DRAFT_MAX", "65", 1);
    r = resolve_env_config();
    check(!r.ok && r.reason.find("CW_SPECLIVE_INVALID_K") == 0, "CW_SPECLIVE_INVALID_K");
    setenv("CYBER_SPEC_LIVE_DRAFT_MAX", "8", 1);
    setenv("CYBER_SPEC_LIVE_ADAPTIVE", "0", 1);
    setenv("CYBER_SPEC_LIVE_SEED", "notanumber", 1);
    r = resolve_env_config();
    check(!r.ok && r.reason.find("invalid-env:CYBER_SPEC_LIVE_SEED") == 0,
          "CW_SPECLIVE_ENV_SEED");
    setenv("CYBER_SPEC_LIVE_SEED", "0", 1);
    r = resolve_env_config();
    check(!r.ok && r.reason.find("CW_SPECLIVE_ENV_SEED") == 0, "CW_SPECLIVE_ENV_SEED");

    // kind naming round-trip and unknown
    const DraftKind kinds[] = {
        DraftKind::None, DraftKind::NgramSimple, DraftKind::NgramMapK,
        DraftKind::NgramMapK4V, DraftKind::NgramMod, DraftKind::NgramCache,
        DraftKind::Random, DraftKind::Mismatched, DraftKind::Unconditional,
    };
    for (DraftKind k : kinds) {
        DraftKind out = DraftKind::None;
        check(draft_kind_from_name(draft_kind_name(k), out) && out == k, "CW_SPECLIVE_KIND_UNKNOWN");
    }
    DraftKind bad = DraftKind::None;
    check(!draft_kind_from_name("wrong", bad), "CW_SPECLIVE_KIND_UNKNOWN");
    check(!draft_kind_from_name("", bad), "CW_SPECLIVE_KIND_UNKNOWN");

    // config validation grid
    for (uint32_t k = 0; k <= 66; ++k) {
        LiveSpecConfig c;
        c.enabled = true;
        c.kind = DraftKind::NgramSimple;
        c.draft_max = k;
        c.draft_min = 0;
        c.ngram_n = 3;
        c.ngram_m = 4;
        c.seed = 1;
        std::string rr;
        bool ok = validate_config(c, &rr);
        check(ok == (k >= 1 && k <= 64), "CW_SPECLIVE_INVALID_K");
        if (!ok) {
            check(rr.find("CW_SPECLIVE_INVALID_K") == 0, "CW_SPECLIVE_INVALID_K");
        }
    }
    for (uint32_t k = 0; k <= 10; ++k) {
        LiveSpecConfig c;
        c.enabled = true;
        c.kind = DraftKind::NgramSimple;
        c.draft_max = 4;
        c.draft_min = k;
        c.seed = 1;
        std::string rr;
        bool ok = validate_config(c, &rr);
        check(ok == (k <= 4), "CW_SPECLIVE_INVALID_K");
    }
    for (uint32_t n = 0; n <= 66; ++n) {
        for (uint32_t m : {0u, 1u, 2u, 3u, 4u, 64u, 128u, 129u}) {
            LiveSpecConfig c;
            c.enabled = true;
            c.kind = DraftKind::NgramSimple;
            c.draft_max = 4;
            c.draft_min = 0;
            c.ngram_n = n;
            c.ngram_m = m;
            c.seed = 1;
            std::string rr;
            bool ok = validate_config(c, &rr);
            bool expect = (n >= 1 && n <= 64 && m >= 1 && m <= 128 && m >= n);
            check(ok == expect, "CW_SPECLIVE_INVALID_NGRAM");
            if (!ok) {
                check(rr.find("CW_SPECLIVE_INVALID_NGRAM") == 0, "CW_SPECLIVE_INVALID_NGRAM");
            }
        }
    }
    for (uint32_t h : {0u, 1u, 2u, 16380u, 16381u}) {
        LiveSpecConfig c;
        c.enabled = true;
        c.kind = DraftKind::NgramMapK4V;
        c.draft_max = 4;
        c.ngram_n = 3;
        c.ngram_m = 4;
        c.ngram_min_hits = h;
        c.seed = 1;
        std::string rr;
        bool ok = validate_config(c, &rr);
        check(ok == (h >= 1 && h <= 16380), "CW_SPECLIVE_INVALID_NGRAM");
    }
    // adaptive bounds grid
    for (uint32_t amin = 0; amin <= 6; ++amin) {
        for (uint32_t amax = 0; amax <= 10; ++amax) {
            for (uint32_t ast = 0; ast <= 10; ast += 2) {
                LiveSpecConfig c;
                c.enabled = true;
                c.kind = DraftKind::NgramSimple;
                c.draft_max = 8;
                c.draft_min = 0;
                c.ngram_n = 3;
                c.ngram_m = 8;
                c.adaptive = true;
                c.adaptive_min = amin;
                c.adaptive_max = amax;
                c.adaptive_start = ast;
                c.seed = 1;
                std::string rr;
                bool ok = validate_config(c, &rr);
                bool expect = (amin >= 1 && amax >= amin && amax <= 8 &&
                               ast >= amin && ast <= amax);
                check(ok == expect, "CW_SPECLIVE_ADAPTIVE_BOUNDS");
                if (!ok) {
                    check(rr.find("CW_SPECLIVE_ADAPTIVE_BOUNDS") == 0,
                          "CW_SPECLIVE_ADAPTIVE_BOUNDS");
                }
            }
        }
    }
    // disabled with non-default kind rejected
    LiveSpecConfig c0;
    c0.enabled = false;
    c0.kind = DraftKind::Random;
    check(!validate_config(c0, &reason), "CW_SPECLIVE_DEFAULT_OFF_IDENTITY");
    // enabled kind none rejected
    LiveSpecConfig c1;
    c1.enabled = true;
    c1.kind = DraftKind::None;
    c1.seed = 1;
    check(!validate_config(c1, &reason), "CW_SPECLIVE_KIND_UNKNOWN");
    clear_spec_env();
}

static void test_gate() {
    LiveSpecConfig off;
    std::string reason;
    check(engine_gate(off, SeqRmMode::Part, true, &reason) == GateDecision::Deny,
          "CW_SPECLIVE_DEFAULT_OFF_IDENTITY");
    check(reason.find("NODATA:") == 0, "CW_SPECLIVE_DEFAULT_OFF_IDENTITY");

    LiveSpecConfig cfg;
    cfg.enabled = true;
    cfg.kind = DraftKind::NgramSimple;
    cfg.draft_max = 4;
    cfg.ngram_n = 3;
    cfg.ngram_m = 4;
    cfg.seed = 1;

    for (int mode = 0; mode <= 2; ++mode) {
        for (int ckpt = 0; ckpt <= 1; ++ckpt) {
            SeqRmMode m = static_cast<SeqRmMode>(mode);
            std::string rr;
            GateDecision d = engine_gate(cfg, m, ckpt != 0, &rr);
            if (m == SeqRmMode::No) {
                check(d == GateDecision::Deny, "CW_SPECLIVE_GATE_NO_ROLLBACK");
                check(rr.find("CW_SPECLIVE_GATE_NO_ROLLBACK") == 0,
                      "CW_SPECLIVE_GATE_NO_ROLLBACK");
            } else if (m == SeqRmMode::Part) {
                check(d == GateDecision::Allow, "CW_SPECLIVE_GATE_NO_ROLLBACK");
            } else {
                if (ckpt) {
                    check(d == GateDecision::AllowWithCheckpoint,
                          "CW_SPECLIVE_GATE_NO_ROLLBACK");
                } else {
                    check(d == GateDecision::Deny, "CW_SPECLIVE_GATE_NO_ROLLBACK");
                    check(rr.find("CW_SPECLIVE_GATE_NO_ROLLBACK") == 0,
                          "CW_SPECLIVE_GATE_NO_ROLLBACK");
                }
            }
        }
    }
    // invalid enabled config gated fail-closed
    LiveSpecConfig bad = cfg;
    bad.draft_max = 0;
    check(engine_gate(bad, SeqRmMode::Part, true, &reason) == GateDecision::Deny,
          "CW_SPECLIVE_GATE_INVALID");
    check(reason.find("CW_SPECLIVE_GATE_INVALID") == 0, "CW_SPECLIVE_GATE_INVALID");
}

static void test_adaptive() {
    for (uint32_t min_k = 1; min_k <= 3; ++min_k) {
        for (uint32_t max_k = min_k; max_k <= 10; ++max_k) {
            for (uint32_t cur = 1; cur <= 12; ++cur) {
                for (uint32_t proposed = 0; proposed <= 10; ++proposed) {
                    for (uint32_t accepted = 0; accepted <= proposed; ++accepted) {
                        uint32_t nk = adaptive_next_k(cur, min_k, max_k, proposed, accepted);
                        uint32_t base = std::max(min_k, std::min(max_k, cur));
                        uint32_t expect = base;
                        if (proposed > 0) {
                            if (accepted >= proposed) {
                                expect = base + 1;
                            } else if (accepted == 0) {
                                expect = base / 2;
                            } else {
                                expect = base > 0 ? base - 1 : 0;
                            }
                            expect = std::max(min_k, std::min(max_k, expect));
                        }
                        check(nk == expect, "CW_SPECLIVE_ADAPTIVE_AIMD");
                        check(nk >= min_k && nk <= max_k, "CW_SPECLIVE_ADAPTIVE_AIMD");
                    }
                }
            }
        }
    }
    // Stateful exercise
    LiveSpecConfig cfg;
    cfg.enabled = true;
    cfg.kind = DraftKind::NgramSimple;
    cfg.draft_max = 8;
    cfg.adaptive = true;
    cfg.adaptive_min = 1;
    cfg.adaptive_max = 8;
    cfg.adaptive_start = 4;
    cfg.ngram_n = 3;
    cfg.ngram_m = 8;
    cfg.seed = 1;
    AdaptiveState st(cfg);
    check(st.k() == 4, "CW_SPECLIVE_ADAPTIVE_AIMD");
    st.observe(0, 0);
    check(st.k() == 4 && st.rounds == 1, "CW_SPECLIVE_ADAPTIVE_AIMD");
    for (int i = 0; i < 10; ++i) st.observe(4, 4);
    check(st.k() == 8 && st.full_accept_rounds == 10, "CW_SPECLIVE_ADAPTIVE_AIMD");
    st.observe(4, 0);
    check(st.k() == 4 && st.zero_accept_rounds == 1, "CW_SPECLIVE_ADAPTIVE_AIMD");
    st.observe(4, 2);
    check(st.k() == 3 && st.partial_rounds == 1, "CW_SPECLIVE_ADAPTIVE_AIMD");
    for (int i = 0; i < 20; ++i) st.observe(3, 0);
    check(st.k() == 1, "CW_SPECLIVE_ADAPTIVE_AIMD");
}

static void test_probs_cdf() {
    std::string reason;
    check(!validate_probs({}, &reason), "CW_SPECLIVE_PROBS_INVALID");
    check(reason.find("CW_SPECLIVE_PROBS_INVALID") == 0, "CW_SPECLIVE_PROBS_INVALID");
    check(!validate_probs({0.5, 0.4}, &reason), "CW_SPECLIVE_PROBS_INVALID");
    check(!validate_probs({-0.1, 1.1}, &reason), "CW_SPECLIVE_PROBS_INVALID");
    check(!validate_probs({NAN, 1.0}, &reason), "CW_SPECLIVE_PROBS_INVALID");
    check(!validate_probs({INFINITY, 0.0}, &reason), "CW_SPECLIVE_PROBS_INVALID");
    check(validate_probs({0.25, 0.25, 0.5}, &reason), "CW_SPECLIVE_PROBS_INVALID");

    CategoricalCdf cdf;
    check(!build_cdf({}, cdf, &reason), "CW_SPECLIVE_CDF_MONOTONE");
    check(build_cdf({0.2, 0.3, 0.5}, cdf, &reason), "CW_SPECLIVE_CDF_MONOTONE");
    check(cdf.cdf.size() == 3 && cdf.cdf[0] == 0.2 &&
          std::fabs(cdf.cdf[1] - 0.5) < 1e-12 && cdf.cdf[2] == 1.0,
          "CW_SPECLIVE_CDF_MONOTONE");
    for (size_t i = 1; i < cdf.cdf.size(); ++i) {
        check(cdf.cdf[i] >= cdf.cdf[i - 1], "CW_SPECLIVE_CDF_MONOTONE");
    }
    for (int i = 0; i <= 100; ++i) {
        double u = i / 100.0;
        uint32_t id = sample_cdf(cdf, u);
        check(id < 3, "CW_SPECLIVE_CDF_MONOTONE");
        check(cdf.cdf[id] + 1e-12 >= std::min(u, 1.0 - 1e-16), "CW_SPECLIVE_CDF_MONOTONE");
        if (id > 0) {
            check(cdf.cdf[id - 1] < std::min(u, 1.0 - 1e-16) + 1e-12,
                  "CW_SPECLIVE_CDF_MONOTONE");
        }
    }
    check(sample_cdf(cdf, -1.0) == 0, "CW_SPECLIVE_CDF_MONOTONE");
    check(sample_cdf(cdf, 1.0) == 2, "CW_SPECLIVE_CDF_MONOTONE");
    // uniform u extraction
    check(uniform_from_u64(0) == 0.0, "CW_SPECLIVE_CDF_MONOTONE");
    check(uniform_from_u64(~0ULL) < 1.0 && uniform_from_u64(~0ULL) > 0.999999, "CW_SPECLIVE_CDF_MONOTONE");

    RejectionCdfs rc;
    check(!build_rejection_cdfs({0.5, 0.5}, {0.5}, rc, &reason), "CW_SPECLIVE_REJECTION_INVALID");
    check(reason.find("CW_SPECLIVE_REJECTION_INVALID") == 0, "CW_SPECLIVE_REJECTION_INVALID");
    check(!build_rejection_cdfs({0.5, 0.2}, {0.5, 0.5}, rc, &reason), "CW_SPECLIVE_REJECTION_INVALID");
    check(!build_rejection_cdfs({0.5, 0.5}, {0.9, 0.0}, rc, &reason), "CW_SPECLIVE_REJECTION_INVALID");
    check(!build_rejection_cdfs({0.5, 0.5}, {0.5, -0.5}, rc, &reason), "CW_SPECLIVE_REJECTION_INVALID");

    // TV/z invalid inputs
    check(tv_distance({}, {}) == -1.0, "CW_SPECLIVE_TV_Z_INVALID");
    check(tv_distance({0.5, 0.5}, {1.0}) == -1.0, "CW_SPECLIVE_TV_Z_INVALID");
    check(tv_distance({0.5, NAN}, {0.5, 0.5}) == -1.0, "CW_SPECLIVE_TV_Z_INVALID");
    check(max_bin_z({}, {}, 1) == -1.0, "CW_SPECLIVE_TV_Z_INVALID");
    check(max_bin_z({0.5, 0.5}, {1}, 1) == -1.0, "CW_SPECLIVE_TV_Z_INVALID");
    check(max_bin_z({0.5, 0.5}, {1, 0}, 0) == -1.0, "CW_SPECLIVE_TV_Z_INVALID");
    check(max_bin_z({1.1, -0.1}, {1, 0}, 1) == -1.0, "CW_SPECLIVE_TV_Z_INVALID");
    check(std::fabs(tv_distance({0.5, 0.5}, {0.5, 0.5})) < 1e-15, "CW_SPECLIVE_TV_Z_INVALID");
}

static void test_rejection_exactness() {
    struct Case {
        std::string name;
        std::vector<double> p;
        std::vector<double> q;
        bool mismatch_control = false;
        bool q_eq_p = false;
    };
    std::vector<Case> cases = {
        {"peaked", {0.70, 0.20, 0.05, 0.03, 0.01, 0.005, 0.003, 0.002},
                   {0.75, 0.15, 0.05, 0.03, 0.01, 0.005, 0.003, 0.002}},
        {"flat",   {0.125, 0.125, 0.125, 0.125, 0.125, 0.125, 0.125, 0.125},
                   {0.40, 0.30, 0.10, 0.10, 0.05, 0.03, 0.01, 0.01}},
        {"disjoint", {0.5, 0.5, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
                     {0.0, 0.0, 0.25, 0.25, 0.25, 0.25, 0.0, 0.0}, true},
        {"mismatch", {0.80, 0.10, 0.05, 0.02, 0.01, 0.01, 0.005, 0.005},
                     {0.02, 0.70, 0.15, 0.08, 0.03, 0.01, 0.005, 0.005}, true},
        {"partial",  {0.4, 0.3, 0.2, 0.1, 0.0, 0.0, 0.0, 0.0},
                     {0.2, 0.2, 0.4, 0.2, 0.0, 0.0, 0.0, 0.0}},
        {"equal",    {0.3, 0.25, 0.15, 0.1, 0.08, 0.05, 0.04, 0.03},
                     {0.3, 0.25, 0.15, 0.1, 0.08, 0.05, 0.04, 0.03}, false, true},
    };
    const uint64_t N = 20000;
    const int NSEEDS = 6;
    for (const auto & c : cases) {
        RejectionCdfs rc;
        std::string reason;
        check(build_rejection_cdfs(c.p, c.q, rc, &reason), "CW_SPECLIVE_REJECTION_EXACTNESS");
        CategoricalCdf pcdf;
        check(build_cdf(c.p, pcdf, &reason), "CW_SPECLIVE_REJECTION_EXACTNESS");
        CategoricalCdf qcdf;
        check(build_cdf(c.q, qcdf, &reason), "CW_SPECLIVE_REJECTION_EXACTNESS");
        for (int si = 0; si < NSEEDS; ++si) {
            uint64_t state = 0x123456789abcdefULL ^ (uint64_t(si + 1) * 0x9e3779b97f4a7c15ULL) ^
                             (uint64_t(std::hash<std::string>{}(c.name)) * 0xbf58476d1ce4e5b9ULL);
            std::vector<uint64_t> tgt(c.p.size(), 0), spec(c.p.size(), 0), naive(c.p.size(), 0);
            RejectionCounters counters;
            for (uint64_t i = 0; i < N; ++i) {
                const uint64_t u0 = splitmix64(state);
                const uint32_t t = sample_cdf(pcdf, uniform_from_u64(u0));
                tgt[t]++;
                const uint32_t nv = sample_cdf(qcdf, uniform_from_u64(splitmix64(state)));
                naive[nv]++;
                const uint32_t sp = rejection_sample(c.p, c.q, rc,
                                                     splitmix64(state), splitmix64(state),
                                                     splitmix64(state), counters);
                check(sp < c.p.size(), "CW_SPECLIVE_REJECTION_EXACTNESS");
                spec[sp]++;
            }
            check(counters.draws == N && counters.accepted + counters.rejected == N,
                  "CW_SPECLIVE_REJECTION_EXACTNESS");
            if (c.q_eq_p) {
                check(counters.rejected == 0 && counters.residual_draws == 0,
                      "CW_SPECLIVE_REJECTION_EXACTNESS");
            }
            if (c.mismatch_control) {
                check(counters.rejected > 0, "CW_SPECLIVE_REJECTION_EXACTNESS");
            }
            std::vector<double> prob_tgt(tgt.size()), prob_spec(spec.size()), prob_naive(naive.size());
            for (size_t i = 0; i < tgt.size(); ++i) {
                prob_tgt[i] = double(tgt[i]) / double(N);
                prob_spec[i] = double(spec[i]) / double(N);
                prob_naive[i] = double(naive[i]) / double(N);
            }
            double tv_spec = tv_distance(c.p, prob_spec);
            double z_spec = max_bin_z(c.p, spec, N);
            double tv_tgt = tv_distance(c.p, prob_tgt);
            double z_tgt = max_bin_z(c.p, tgt, N);
            double tv_naive = tv_distance(c.p, prob_naive);
            check(tv_spec >= 0.0 && tv_spec <= 0.03, "CW_SPECLIVE_REJECTION_EXACTNESS");
            check(z_spec >= 0.0 && z_spec <= 6.0, "CW_SPECLIVE_REJECTION_EXACTNESS");
            check(tv_tgt >= 0.0 && tv_tgt <= 0.03, "CW_SPECLIVE_REJECTION_EXACTNESS");
            check(z_tgt >= 0.0 && z_tgt <= 6.0, "CW_SPECLIVE_REJECTION_EXACTNESS");
            if (c.mismatch_control) {
                check(tv_naive > 0.05, "CW_SPECLIVE_REJECTION_EXACTNESS");
            }
        }
    }
    // Mismatched actions / support check
    std::vector<double> p = {0.5, 0.5, 0.0, 0.0};
    std::vector<double> q = {0.0, 0.0, 0.5, 0.5};
    RejectionCdfs rc;
    std::string reason;
    check(build_rejection_cdfs(p, q, rc, &reason), "CW_SPECLIVE_REJECTION_EXACTNESS");
    check(rc.residual_mass > 0.999, "CW_SPECLIVE_REJECTION_EXACTNESS");
    RejectionCounters ctr;
    for (uint64_t i = 0; i < 1000; ++i) {
        uint32_t x = rejection_sample(p, q, rc, i * 17 + 1, i * 31 + 7, i * 53 + 3, ctr);
        check(x == 0 || x == 1, "CW_SPECLIVE_REJECTION_EXACTNESS");
    }
    check(ctr.rejected == 1000 && ctr.residual_draws == 1000,
          "CW_SPECLIVE_REJECTION_EXACTNESS");
}

static void test_stats() {
    for (uint64_t calls = 0; calls <= 10; ++calls) {
        for (uint64_t drafted = 0; drafted <= 8; drafted += 2) {
            for (uint64_t acc = 0; acc <= drafted; ++acc) {
                ArmStats s;
                s.target_calls = calls;
                s.draft_tokens = drafted;
                s.accepted_drafts = acc;
                double ar = acceptance_rate(s);
                double mlen = mean_accepted_length(s);
                double tpc = tokens_per_target_call(calls + acc, s);
                if (drafted == 0) check(ar == 0.0, "CW_SPECLIVE_STATS");
                else check(std::fabs(ar - double(acc) / double(drafted)) < 1e-12, "CW_SPECLIVE_STATS");
                if (calls == 0) {
                    check(mlen == 0.0 && tpc == 0.0, "CW_SPECLIVE_STATS");
                } else {
                    if (!std::isfinite(mlen) || mlen < 1.0 || mlen > 1.0 + 64.0) {
                        check(false, "CW_SPECLIVE_STATS");
                    } else {
                        check(true, "CW_SPECLIVE_STATS");
                    }
                    check(tpc >= 1.0 && std::isfinite(tpc), "CW_SPECLIVE_STATS");
                }
            }
        }
    }
    check(speedup_ratio(100.0, 50.0) == 2.0, "CW_SPECLIVE_STATS");
    check(speedup_ratio(100.0, 0.0) == 0.0, "CW_SPECLIVE_STATS");
    check(speedup_ratio(-1.0, 10.0) == 0.0, "CW_SPECLIVE_STATS");
    check(speedup_ratio(100.0, 100.0) == 1.0, "CW_SPECLIVE_STATS");
}

int main() {
    test_config_and_env();
    test_gate();
    test_adaptive();
    test_probs_cdf();
    test_rejection_exactness();
    test_stats();

    const char * expect_cutwires[] = {
        "CW_SPECLIVE_DEFAULT_OFF", "CW_SPECLIVE_ENV_ENABLE", "CW_SPECLIVE_KIND_UNKNOWN",
        "CW_SPECLIVE_INVALID_K", "CW_SPECLIVE_INVALID_NGRAM", "CW_SPECLIVE_ADAPTIVE_BOUNDS",
        "CW_SPECLIVE_ENV_SEED", "CW_SPECLIVE_GATE_NO_ROLLBACK", "CW_SPECLIVE_ADAPTIVE_AIMD",
        "CW_SPECLIVE_PROBS_INVALID", "CW_SPECLIVE_CDF_MONOTONE",
        "CW_SPECLIVE_REJECTION_INVALID", "CW_SPECLIVE_REJECTION_EXACTNESS",
        "CW_SPECLIVE_TV_Z_INVALID", "CW_SPECLIVE_STATS",
        "CW_SPECLIVE_DEFAULT_OFF_IDENTITY", "CW_SPECLIVE_GATE_INVALID",
    };
    uint64_t cutwire_count = 0;
    for (const char * name : expect_cutwires) {
        if (g_cutwires.count(name) != 0) {
            cutwire_count++;
        } else {
            std::fprintf(stderr, "MISSING_CUTWIRE %s\n", name);
            g_failed++;
        }
    }
    std::printf("checks=%llu cutwires=%llu passed=%llu failed=%llu\n",
                (unsigned long long)g_checks,
                (unsigned long long)cutwire_count,
                (unsigned long long)(g_checks - g_failed),
                (unsigned long long)g_failed);
    for (const auto & kv : g_cutwire_hits) {
        std::printf("cutwire %s hits=%llu\n", kv.first.c_str(), (unsigned long long)kv.second);
    }
    return g_failed == 0 ? 0 : 1;
}
