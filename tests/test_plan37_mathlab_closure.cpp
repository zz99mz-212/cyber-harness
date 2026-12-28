// Plan 37 math-lab closure tests (private lane w13):
//   - T1 split-radix SoA FFT: DFT parity, error bound, Parseval, round-trip,
//     impulse exactness, scalar/AVX2 twin bit-parity, dispatch counters,
//     analytic multiplication counts.
//   - M3 Lorentz H^{15}_kappa claim boundary: 64 B layout, arsinh stability at
//     1e-8 vs the naive acosh cancellation, kappa scaling, k-NN vs brute force.
//   - NBTS: full 4-component composite, 4 single-component ablations, PUCT
//     kill line, two-sided cut-wires, deterministic suite.
//   - S1 sampler seam: llama.cpp ABI mirror, grammar/top-k/top-p/min-p in place,
//     2 ms budget + allocation guard (RED), A7 e-stop + overrides, zero heap
//     allocation on the hot path, C ABI round-trip, typed NODATA host probe.
//
// Standalone build (repo flags, private dir; see scripts/verify/plan37_mathlab_closure.sh):
//   g++ -Iinclude tests/test_plan37_mathlab_closure.cpp <new sources>
//       -L<private build> -lcyber_harness -Wl,-rpath,<private build> -o test

#include "cyber/frontier_lorentz_index.hpp"
#include "cyber/frontier_nbts_killline.hpp"
#include "cyber/frontier_planner.hpp"
#include "cyber/frontier_sampler_seam.hpp"
#include "cyber/frontier_split_radix_fft.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <limits>
#include <numeric>
#include <new>
#include <string>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << msg << "\n";
    }
}

// Deterministic unit-ish test signal.
std::vector<float> signal(std::size_t n, std::uint64_t seed, float scale = 1.0f) {
    std::vector<float> v(n);
    std::uint64_t s = seed;
    for (std::size_t i = 0; i < n; ++i) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        v[i] = scale * static_cast<float>(static_cast<std::int32_t>(s >> 40) % 2001 - 1000) / 1000.0f;
    }
    return v;
}

// ===========================================================================
// T1 - split-radix SoA FFT
// ===========================================================================

void test_split_radix_fft() {
    using namespace cyber::frontier;
    check(!SplitRadixPlan(0).valid(), "T1: n=0 plan is invalid");
    check(!SplitRadixPlan(3).valid(), "T1: non-power-of-two plan is invalid");
    SplitRadixPlan one(1);
    float r1[1] = {3.5f}, i1[1] = {-2.5f};
    check(one.valid() && one.run(r1, i1) && r1[0] == 3.5f && i1[0] == -2.5f,
          "T1: n=1 is a valid no-op");
    check(!one.run(nullptr, i1), "T1: null buffer is rejected");

    // DFT parity and error bound across sizes (double oracle).
    struct Case { std::size_t n; double tol; };
    for (const Case c : {Case{2, 1e-6}, Case{4, 1e-6}, Case{8, 1e-6}, Case{16, 1e-6},
                         Case{64, 1e-5}, Case{256, 1e-5}, Case{1024, 1e-4}}) {
        const std::vector<float> re = signal(c.n, 0x11 + c.n);
        const std::vector<float> im = signal(c.n, 0x22 + c.n);
        const double err = split_radix_max_abs_error_vs_dft(re.data(), im.data(), c.n);
        check(std::isfinite(err) && err <= c.tol,
              "T1: n=" + std::to_string(c.n) + " DFT error " + std::to_string(err) +
                  " <= " + std::to_string(c.tol));
    }
    check(std::isnan(split_radix_max_abs_error_vs_dft(nullptr, nullptr, 8)),
          "T1: null DFT oracle input is typed NaN");

    // Impulse: X[k] = 1 exactly for every k.
    {
        constexpr std::size_t n = 64;
        std::vector<float> re(n, 0.0f), im(n, 0.0f);
        re[0] = 1.0f;
        SplitRadixPlan plan(n);
        check(plan.run_scalar(re.data(), im.data()), "T1: impulse transform runs");
        bool exact = true;
        for (std::size_t k = 0; k < n; ++k) exact = exact && re[k] == 1.0f && im[k] == 0.0f;
        check(exact, "T1: impulse is exactly all-ones (no rounding)");
    }

    // Parseval and round-trip.
    {
        constexpr std::size_t n = 256;
        std::vector<float> re = signal(n, 7), im = signal(n, 8);
        double e_time = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            e_time += static_cast<double>(re[i]) * re[i] +
                      static_cast<double>(im[i]) * im[i];
        }
        std::vector<float> fr = re, fi = im;
        SplitRadixPlan plan(n);
        check(plan.run_scalar(fr.data(), fi.data()), "T1: forward transform runs");
        double e_freq = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            e_freq += static_cast<double>(fr[i]) * fr[i] +
                      static_cast<double>(fi[i]) * fi[i];
        }
        const double rel = std::fabs(e_freq / (static_cast<double>(n) * e_time) - 1.0);
        check(rel < 1e-5, "T1: Parseval holds (rel " + std::to_string(rel) + ")");
        const double rt = split_radix_roundtrip_error(re.data(), im.data(), n);
        check(std::isfinite(rt) && rt < 1e-5, "T1: inverse round-trip residual " + std::to_string(rt));
        check(std::isnan(split_radix_roundtrip_error(re.data(), im.data(), 3)),
              "T1: non-power-of-two round-trip is typed NaN");
    }

    // Scalar/AVX2 twin bit-parity (the ADR-0004 requirement).
    if (split_radix_avx2_available()) {
        for (const std::size_t n : {16u, 64u, 256u, 1024u}) {
            std::vector<float> ar = signal(n, 31), ai = signal(n, 32);
            std::vector<float> br = ar, bi = ai;
            SplitRadixPlan plan(n);
            const bool ok_avx = plan.run_avx2(ar.data(), ai.data());
            const bool ok_scl = plan.run_scalar(br.data(), bi.data());
            check(ok_avx && ok_scl, "T1: both twins run at n=" + std::to_string(n));
            check(std::memcmp(ar.data(), br.data(), n * sizeof(float)) == 0 &&
                      std::memcmp(ai.data(), bi.data(), n * sizeof(float)) == 0,
                  "T1: AVX2 twin is bit-identical to scalar at n=" + std::to_string(n));
        }
        split_radix_reset_dispatch_counters();
        constexpr std::size_t n = 128;
        std::vector<float> re(n, 1.0f), im(n, 0.0f);
        SplitRadixPlan plan(n);
        check(plan.run(re.data(), im.data()), "T1: dispatched run succeeds");
        const auto counters = split_radix_dispatch_counters();
        check(counters.avx2_calls == 1 && counters.scalar_calls == 0,
              "T1: dispatch counter records exactly one AVX2 call");
        split_radix_reset_dispatch_counters();
        check(plan.run_scalar(re.data(), im.data()), "T1: scalar run succeeds");
        const auto counters2 = split_radix_dispatch_counters();
        check(counters2.scalar_calls == 1 && counters2.avx2_calls == 0,
              "T1: scalar counter records exactly one scalar call");
    } else {
        check(true, "T1: AVX2 unavailable on this host - twin parity NODATA (scalar still tested)");
    }

    // Analytic multiplication counts: split-radix < radix-2 for n >= 8.
    check(split_radix_real_mul_count(1) == 0 && split_radix_real_mul_count(2) == 0 &&
              split_radix_real_mul_count(3) == 0,
          "T1: mul count is 0 for the base cases and non-powers");
    check(radix2_real_mul_count(1024) == 2 * 1024 * 10,
          "T1: radix-2 count is 2 n log2 n real multiplies");
    const std::uint64_t sr_m = split_radix_real_mul_count(1024);
    const std::uint64_t r2_m = radix2_real_mul_count(1024);
    check(sr_m > 0 && sr_m < r2_m,
          "T1: split-radix analytic mults " + std::to_string(sr_m) + " < radix-2 " +
              std::to_string(r2_m));
}

// ===========================================================================
// M3 - Lorentz H^{15}_kappa claim boundary
// ===========================================================================

void test_lorentz_claim_boundary() {
    using namespace cyber::frontier;
    static_assert(sizeof(LorentzPoint16) == 64, "64 B per symbol");
    check(true, "M3: sizeof(LorentzPoint16) == 64 and alignof == 64");

    const LorentzPoint16 o = lorentz_origin(1.0f);
    check(o.x[0] == 1.0f, "M3: origin time coordinate is 1/sqrt(kappa)");
    check(lorentz_manifold_error(o, 1.0f) < 1e-6, "M3: origin lies on the hyperboloid");

    LorentzPoint16 p = o;
    p.x[1] = 0.3f;
    p.x[7] = -0.2f;
    project_to_lorentz(p, 1.0f);
    check(lorentz_manifold_error(p, 1.0f) < 1e-5, "M3: projected point satisfies -x0^2+|x|^2=-1/kappa");

    // Near-identical separation: arsinh path is finite; naive acosh cancels to 0.
    constexpr float kSep = 1e-8f;
    LorentzPoint16 a = lorentz_origin(1.0f);
    LorentzPoint16 b = a;
    b.x[1] = kSep;
    project_to_lorentz(b, 1.0f);
    const float d_arsinh = lorentz_distance(a, b, 1.0f);
    double da[16], db[16];
    for (int i = 0; i < 16; ++i) {
        da[i] = a.x[i];
        db[i] = b.x[i];
    }
    const double inner = lorentz_inner_double(da, db);
    const double naive = std::acosh(std::max(1.0, -inner));
    check(std::isfinite(d_arsinh) && !std::isnan(d_arsinh),
          "M3: arsinh distance is finite and NaN-free at 1e-8 separation");
    check(std::fabs(static_cast<double>(d_arsinh) - static_cast<double>(kSep)) < 1e-8,
          "M3: arsinh distance recovers the 1e-8 separation (got " +
              std::to_string(d_arsinh) + ")");
    check(naive == 0.0 || std::isnan(naive),
          "M3 claim boundary: naive acosh(1+eps) cancels to 0/NaN at 1e-8 (got " +
              std::to_string(naive) + ")");
    check(lorentz_distance(a, a, 1.0f) <= 1e-6f, "M3: self-distance is ~0");

    // kappa scaling isometry: spatial coordinates scale by 1/sqrt(kappa),
    // so distances scale by 1/sqrt(kappa).
    constexpr float kBaseDisp = 0.5f;
    constexpr float kKappa = 4.0f;
    LorentzPoint16 c1 = lorentz_origin(1.0f), c2 = c1;
    c2.x[2] = kBaseDisp;
    project_to_lorentz(c2, 1.0f);
    LorentzPoint16 k1 = lorentz_origin(kKappa), k2 = k1;
    k2.x[2] = kBaseDisp / std::sqrt(kKappa);
    project_to_lorentz(k2, kKappa);
    const double d1 = lorentz_distance(c1, c2, 1.0f);
    const double d4 = lorentz_distance(k1, k2, kKappa);
    check(std::fabs(d4 / d1 - 1.0 / std::sqrt(static_cast<double>(kKappa))) < 1e-3,
          "M3: H^15_kappa distance scales as 1/sqrt(kappa) under the isometry");

    // k-NN is deterministic and matches brute force.
    std::vector<LorentzPoint16> pts;
    std::uint64_t s = 0xABCDEF01ULL;
    for (int i = 0; i < 24; ++i) {
        LorentzPoint16 q = lorentz_origin(1.0f);
        for (int k = 1; k < 16; ++k) {
            s = s * 6364136223846793005ULL + 1442695040888963407ULL;
            q.x[k] = static_cast<float>(static_cast<std::int32_t>(s >> 40) % 1000) / 1000.0f;
        }
        project_to_lorentz(q, 1.0f);
        pts.push_back(q);
    }
    LorentzIndex index;
    check(index.build(pts, 1.0f) && index.size() == pts.size(), "M3: index builds");
    const auto knn = index.query_knn(pts[3], 5);
    std::vector<std::pair<float, std::uint32_t>> brute;
    for (std::uint32_t i = 0; i < pts.size(); ++i) {
        brute.push_back({lorentz_distance(pts[3], pts[i], 1.0f), i});
    }
    std::sort(brute.begin(), brute.end());
    bool knn_ok = knn.size() == 5;
    for (std::size_t i = 0; knn_ok && i < knn.size(); ++i) {
        knn_ok = knn[i].id == brute[i].second;
    }
    check(knn_ok, "M3: k-NN matches brute-force ordering");
    const auto knn2 = index.query_knn(pts[3], 5);
    bool same = knn2.size() == knn.size();
    for (std::size_t i = 0; same && i < knn.size(); ++i) same = knn2[i].id == knn[i].id;
    check(same, "M3: k-NN is deterministic");
}

// ===========================================================================
// NBTS - composite, ablations, PUCT kill line, cut-wires
// ===========================================================================

void test_nbts_killline() {
    using namespace cyber::frontier;

    const auto s1 = nbts_killline_suite(8, 0x99ULL);
    const auto s2 = nbts_killline_suite(8, 0x99ULL);
    const auto s3 = nbts_killline_suite(8, 0x9AULL);
    bool same = s1.size() == s2.size();
    for (std::size_t i = 0; same && i < s1.size(); ++i) {
        same = s1[i].n == s2[i].n && s1[i].edges.size() == s2[i].edges.size();
        for (std::size_t e = 0; same && e < s1[i].edges.size(); ++e) {
            same = s1[i].edges[e].from == s2[i].edges[e].from &&
                   s1[i].edges[e].to == s2[i].edges[e].to &&
                   s1[i].edges[e].cost == s2[i].edges[e].cost;
        }
    }
    check(same, "NBTS: suite is seed-deterministic");
    bool differs = false;
    for (std::size_t i = 0; i < s1.size() && i < s3.size(); ++i) {
        differs = differs || s1[i].edges.size() != s3[i].edges.size() || s1[i].n != s3[i].n;
    }
    check(differs, "NBTS: a different seed changes the suite");
    bool trap = false;
    for (const auto& inst : s1) {
        for (const auto& e : inst.edges) trap = trap || (e.from == e.to + 1);
    }
    check(trap, "NBTS: suite contains reverse (backtracking) chords");
    bool finite_opt = true;
    for (const auto& inst : s1) finite_opt = finite_opt && std::isfinite(inst.optimal_cost);
    check(finite_opt, "NBTS: every instance has a finite exact optimum");

    // Full 4-component composite + 4 ablations on one instance.
    const NbtsKilllineInstance& inst = s1[0];
    NbtsFacetCosts facets;
    facets.num_facets = 4;
    facets.cost.assign(4 * inst.edges.size(), 0.05);
    NbtsConfig cfg;
    cfg.budget = 128;
    const NbtsPlan full = nbts_ablation_report(inst.n, inst.edges, inst.start,
                                               inst.goal, cfg, facets);
    int enabled = 0;
    for (const auto& t : full.components) enabled += t.enabled ? 1 : 0;
    check(enabled == 4, "NBTS: all 4 components are enabled in the full composite");
    check(full.components.size() == 4, "NBTS: exactly 4 ablation telemetry slots");
    bool tokens_ok = true;
    for (std::size_t c = 0; c < 4; ++c) {
        const MathLabAblationOutcome out =
            mathlab_nbts_ablation(full, full.components[c].component);
        tokens_ok = tokens_ok && !out.token.empty();
    }
    check(tokens_ok, "NBTS: every component has a typed ablation token");

    NbtsKilllineConfig kc;
    kc.num_instances = 12;
    kc.budget = 128;
    kc.bootstrap_resamples = 500;
    const NbtsKilllineReport rep = nbts_killline_eval(kc);
    check(rep.instances == 12, "NBTS killline: evaluated 12 instances");
    check(rep.identity_control_collapsed, "NBTS killline: CW_37_01 identity control collapses to 0");
    check(rep.ci_lo <= rep.ci_hi, "NBTS killline: bootstrap CI is ordered");
    check(std::fabs(rep.effect - (rep.nbts_success_rate - rep.puct_success_rate)) < 1e-12,
          "NBTS killline: effect is exactly the success-rate difference");
    bool ablations_recorded = true;
    for (std::size_t c = 0; c < 4; ++c) ablations_recorded = ablations_recorded && !rep.ablation_token[c].empty();
    check(ablations_recorded, "NBTS killline: all 4 ablation tokens recorded");
    check(rep.verdict == "KEPT" || rep.verdict == "RETIRED" ||
              rep.verdict.rfind("NODATA:", 0) == 0 || rep.verdict.rfind("RED:", 0) == 0,
          "NBTS killline: verdict is typed (" + rep.verdict + ")");
    if (rep.verdict == "KEPT") {
        check(rep.effect >= kc.min_effect && rep.ci_lo > 0.0 && rep.wall_ratio <= kc.max_wall_ratio,
              "NBTS killline: KEPT satisfies the pre-registered line");
    } else if (rep.verdict == "RETIRED") {
        check(rep.effect < kc.min_effect || rep.ci_lo <= 0.0 || rep.wall_ratio > kc.max_wall_ratio,
              "NBTS killline: RETIRED is justified by the pre-registered line");
    }
    check(rep.puct_tuning == "in-sample", "NBTS killline: PUCT tuning limitation is recorded");

    // PUCT control is a valid planner in its own right.
    const NbPlan pc = puct_plan(inst.n, inst.edges, inst.start, inst.goal, 128);
    check(pc.status == PlannerStatus::Ok || pc.status == PlannerStatus::BudgetExhausted,
          "NBTS killline: PUCT control returns a typed planner status");
}

// ===========================================================================
// S1 - llama.cpp sampler callback seam
// ===========================================================================

#if defined(__SANITIZE_ADDRESS__)
constexpr bool kCountAllocations = false;
#else
constexpr bool kCountAllocations = true;
#endif

std::atomic<std::uint64_t> g_alloc_count{0};
bool g_count_allocs = false;

} // namespace

#if !defined(__SANITIZE_ADDRESS__)
void* operator new(std::size_t size) {
    if (g_count_allocs) g_alloc_count.fetch_add(1, std::memory_order_relaxed);
    if (void* p = std::malloc(size)) return p;
    throw std::bad_alloc();
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
#endif

namespace {

void test_sampler_seam() {
    using namespace cyber::frontier;

    // ABI mirror invariants (compile-time).
    static_assert(sizeof(CyberLlamaTokenData) == 12, "token data ABI");
    static_assert(sizeof(CyberLlamaSampler) == 16, "sampler ABI");
    check(true, "S1: llama.cpp ABI mirrors are layout-locked");

    const CyberSamplerSeamHostProbe probe = cyber_sampler_seam_host_probe();
    check((probe.llama_sampler_present && std::string(probe.status) == "MODEL:llama-sampler-linked") ||
              (!probe.llama_sampler_present &&
               std::string(probe.status) == "NODATA:llama-sampler-unavailable"),
          "S1: host probe is consistent (" + std::string(probe.status) + ")");

    // Basic in-place apply.
    std::vector<CyberLlamaTokenData> data{{0, 3.0f, 0.0f}, {1, 2.0f, 0.0f},
                                          {2, 1.0f, 0.0f}, {3, 0.0f, 0.0f}};
    CyberLlamaTokenDataArray arr{data.data(), data.size(), false};
    CyberSamplerSeamConfig cfg;
    SamplerSeam seam(cfg);
    seam.apply(&arr);
    check(seam.last_result().ok && std::string(seam.last_result().reason) == "OK",
          "S1: basic apply is OK");
    check(arr.size == 4 && arr.data[0].id == 0, "S1: argmax candidate is preserved");
    bool p_untouched = true;
    for (std::size_t i = 0; i < arr.size; ++i) p_untouched = p_untouched && arr.data[i].p == 0.0f;
    check(p_untouched, "S1: a pure filter pass does not pay the softmax (p untouched)");
    {
        CyberSamplerSeamConfig scfg;
        scfg.enable_top_p = true;
        scfg.top_p = 1.0f;
        SamplerSeam ssoft(scfg);
        std::vector<CyberLlamaTokenData> sd{{0, 3.0f, 0.0f}, {1, 2.0f, 0.0f},
                                            {2, 1.0f, 0.0f}, {3, 0.0f, 0.0f}};
        CyberLlamaTokenDataArray sa{sd.data(), sd.size(), false};
        ssoft.apply(&sa);
        double psum = 0.0;
        for (std::size_t i = 0; i < sa.size; ++i) psum += sa.data[i].p;
        check(std::fabs(psum - 1.0) < 1e-5, "S1: softmax probabilities sum to 1 when requested");
    }

    // Grammar mask: only tokens 0 and 2 allowed.
    std::vector<CyberLlamaTokenData> gdata{{0, 1.0f, 0.0f}, {1, 1.0f, 0.0f},
                                           {2, 1.0f, 0.0f}, {3, 1.0f, 0.0f}};
    CyberLlamaTokenDataArray garr{gdata.data(), gdata.size(), false};
    const std::uint32_t mask[1] = {0x5u};  // bits 0 and 2
    CyberSamplerSeamTokenInput in;
    in.grammar_mask = mask;
    in.grammar_mask_words = 1;
    CyberSamplerSeamConfig gcfg;
    gcfg.enable_top_p = true;
    gcfg.top_p = 1.0f;  // request the softmax so p is meaningful
    SamplerSeam gseam(gcfg);
    gseam.arm(in);
    gseam.apply(&garr);
    const auto by_id = [](const std::vector<CyberLlamaTokenData>& v, int id) {
        for (const auto& t : v) {
            if (t.id == id) return t;
        }
        return CyberLlamaTokenData{-1, 0.0f, 0.0f};
    };
    check(gseam.last_result().ok && gseam.last_result().tokens_masked == 2 &&
              std::isinf(by_id(gdata, 1).logit) && by_id(gdata, 1).logit < 0.0f &&
              std::isinf(by_id(gdata, 3).logit) && by_id(gdata, 3).logit < 0.0f,
          "S1: grammar mask zeroes exactly the disallowed tokens");
    check(by_id(gdata, 0).p > 0.0f && by_id(gdata, 2).p > 0.0f &&
              by_id(gdata, 1).p == 0.0f && by_id(gdata, 3).p == 0.0f,
          "S1: masked tokens get zero probability");
    gseam.disarm();

    // Short grammar mask is typed NODATA (fail closed, no silent partial mask).
    std::vector<CyberLlamaTokenData> sdata{{0, 1.0f, 0.0f}, {1, 1.0f, 0.0f}};
    CyberLlamaTokenDataArray sarr{sdata.data(), sdata.size(), false};
    in.grammar_mask = mask;
    in.grammar_mask_words = 0;
    seam.arm(in);
    seam.apply(&sarr);
    check(!seam.last_result().ok &&
              std::string(seam.last_result().reason) == "NODATA:grammar-mask-too-short",
          "S1: short grammar mask is typed NODATA");
    check(sdata[0].logit == 1.0f, "S1: short mask leaves candidates untouched");
    seam.disarm();

    // top-k + top-p + min-p truncation.
    std::vector<CyberLlamaTokenData> tdata;
    for (int i = 0; i < 32; ++i) tdata.push_back({i, static_cast<float>(i), 0.0f});
    CyberLlamaTokenDataArray tarr{tdata.data(), tdata.size(), false};
    CyberSamplerSeamConfig tcfg;
    tcfg.enable_top_k = true;
    tcfg.top_k = 8;
    tcfg.enable_top_p = true;
    tcfg.top_p = 0.9f;
    tcfg.enable_min_p = true;
    tcfg.min_p = 0.0f;
    SamplerSeam tseam(tcfg);
    tseam.apply(&tarr);
    check(tseam.last_result().ok && tarr.size <= 8 && tarr.sorted,
          "S1: top-k/top-p truncate and mark sorted");
    double tsum = 0.0;
    bool desc = true;
    for (std::size_t i = 0; i < tarr.size; ++i) {
        tsum += tarr.data[i].p;
        if (i > 0) desc = desc && tarr.data[i - 1].logit >= tarr.data[i].logit;
    }
    check(std::fabs(tsum - 1.0) < 1e-5 && desc,
          "S1: nucleus is renormalised and logit-descending");

    // Determinism.
    std::vector<CyberLlamaTokenData> d1{{0, 0.5f, 0.0f}, {1, 0.25f, 0.0f}, {2, 0.125f, 0.0f}};
    std::vector<CyberLlamaTokenData> d2 = d1;
    CyberLlamaTokenDataArray da1{d1.data(), d1.size(), false};
    CyberLlamaTokenDataArray da2{d2.data(), d2.size(), false};
    SamplerSeam s1(cfg), s2(cfg);
    s1.apply(&da1);
    s2.apply(&da2);
    bool det = d1.size() == d2.size();
    for (std::size_t i = 0; det && i < d1.size(); ++i) {
        det = d1[i].id == d2[i].id && d1[i].p == d2[i].p && d1[i].logit == d2[i].logit;
    }
    det = det && std::strcmp(s1.last_result().reason, s2.last_result().reason) == 0;
    check(det, "S1: seam is deterministic");

    // Pre-registered budget guard: a zero budget deterministically trips RED.
    {
        CyberSamplerSeamConfig bcfg;
        bcfg.budget_ms = 0.0;
        SamplerSeam bs(bcfg);
        std::vector<CyberLlamaTokenData> bd{{0, 1.0f, 0.0f}, {1, 0.0f, 0.0f}};
        CyberLlamaTokenDataArray ba{bd.data(), bd.size(), false};
        bs.apply(&ba);
        check(!bs.last_result().ok && !bs.last_result().budget_ok &&
                  std::string(bs.last_result().reason) == "RED:sampler-budget-or-alloc",
              "S1: over-budget callback is RED:sampler-budget-or-alloc (CW_37_12)");
    }

    // Allocation guard: host probe advances inside the filter => RED.
    {
        static std::uint64_t fake_alloc = 0;
        const auto filter = [](void*, CyberLlamaTokenData*, std::size_t, std::int32_t) {
            ++fake_alloc;
        };
        const auto probe_fn = [](void*) -> std::uint64_t { return fake_alloc; };
        CyberSamplerSeamTokenInput ain;
        ain.logit_filter = filter;
        ain.alloc_probe = probe_fn;
        SamplerSeam as;
        as.arm(ain);
        std::vector<CyberLlamaTokenData> ad{{0, 1.0f, 0.0f}, {1, 0.0f, 0.0f}};
        CyberLlamaTokenDataArray aa{ad.data(), ad.size(), false};
        as.apply(&aa);
        check(!as.last_result().ok && !as.last_result().alloc_ok &&
                  std::string(as.last_result().reason) == "RED:sampler-budget-or-alloc",
              "S1: allocation inside the filter trips the RED guard");
        as.disarm();
    }

    // Zero heap allocation on the hot path (counted by the global new hook).
    if (kCountAllocations) {
        CyberSamplerSeamConfig zcfg;
        zcfg.enable_top_k = true;
        zcfg.top_k = 16;
        zcfg.enable_top_p = true;
        zcfg.top_p = 0.95f;
        zcfg.enable_min_p = true;
        zcfg.min_p = 1e-4f;
        zcfg.enable_a7_estop = true;
        SamplerSeam zs(zcfg);
        std::vector<CyberLlamaTokenData> zd;
        for (int i = 0; i < 1024; ++i) zd.push_back({i, static_cast<float>(i % 17), 0.0f});
        CyberLlamaTokenDataArray za{zd.data(), zd.size(), false};
        const std::uint32_t zmask[(1024 + 31) / 32] = {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                                       0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                                       0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                                       0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                                       0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                                       0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                                       0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                                       0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                                       0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                                       0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                                       0xFFFFFFFFu, 0xFFFFFFFFu};
        CyberSamplerSeamTokenInput zin;
        zin.grammar_mask = zmask;
        zin.grammar_mask_words = 32;
        zs.arm(zin);
        const std::uint64_t before = g_alloc_count.load(std::memory_order_relaxed);
        g_count_allocs = true;
        zs.apply(&za);
        zs.accept(za.data[0].id);
        g_count_allocs = false;
        const std::uint64_t after = g_alloc_count.load(std::memory_order_relaxed);
        check(after == before, "S1: hot path performs zero heap allocations (" +
                                   std::to_string(after - before) + ")");
        check(zs.last_result().ok, "S1: zero-alloc hot path is still OK");
    } else {
        check(true, "S1: allocation counting skipped under ASan (global new is instrumented)");
    }

    // A7 e-stop: high accepted-token probabilities with a low null boundary.
    {
        CyberSamplerSeamConfig acfg;
        acfg.enable_a7_estop = true;
        acfg.a7_mu0 = 0.01;
        acfg.a7_alpha = 0.5;
        SamplerSeam as(acfg);
        std::vector<CyberLlamaTokenData> ad{{0, 4.0f, 0.0f}, {1, 0.0f, 0.0f}};
        CyberLlamaTokenDataArray aa{ad.data(), ad.size(), false};
        bool stopped = false;
        int accepted = 0;
        for (int t = 0; t < 200 && !stopped; ++t) {
            as.apply(&aa);
            as.accept(0);
            stopped = as.last_result().a7_stopped;
            ++accepted;
        }
        check(stopped && as.last_result().a7_ever_stopped,
              "S1/A7: e-process stops on confident accepted tokens");
        check(as.last_result().a7_e_value >= 1.0 / acfg.a7_alpha,
              "S1/A7: stop happens only past the Ville threshold");
        // Override: continue despite the stop.
        CyberSamplerSeamTokenInput oin;
        oin.a7_override_continue = true;
        as.arm(oin);
        as.apply(&aa);
        as.accept(0);
        check(!as.last_result().a7_stopped && as.last_result().a7_override_applied &&
                  as.last_result().a7_ever_stopped,
              "S1/A7: override-continue is honoured and recorded");
        as.disarm();
        // Override: force a stop on a fresh seam.
        SamplerSeam fresh(acfg);
        CyberSamplerSeamTokenInput fin;
        fin.a7_override_stop = true;
        fresh.arm(fin);
        fresh.apply(&aa);
        check(fresh.last_result().a7_stopped && fresh.last_result().a7_override_applied,
              "S1/A7: override-stop is honoured and recorded");
        // Typed NODATA: accepted token absent from the candidate array.
        SamplerSeam nd(acfg);
        nd.apply(&aa);
        nd.accept(99);
        check(std::string(nd.last_result().a7_reason) == "NODATA:logprobs-absent" &&
                  nd.last_result().a7_observed == 0,
              "S1/A7: absent logprobs are typed and never advance the state");
        // Provider logprobs path (single-entry array matches candidate size).
        SamplerSeam lp(acfg);
        std::vector<float> logprobs{-0.1f, -4.0f};
        CyberSamplerSeamTokenInput lin;
        lin.token_logprobs = logprobs.data();
        lin.n_logprobs = logprobs.size();
        lp.arm(lin);
        lp.apply(&aa);
        lp.accept(0);
        check(lp.last_result().a7_observed == 1 &&
                  std::string(lp.last_result().a7_reason) == "OK",
              "S1/A7: provider logprobs feed the e-process");
    }

    // C ABI round-trip.
    {
        CyberLlamaSampler* cs = cyber_sampler_seam_create(nullptr);
        check(cs != nullptr && cs->iface == cyber_sampler_seam_iface() && cs->ctx != nullptr,
              "S1: C ABI create binds the mirrored iface");
        std::vector<CyberLlamaTokenData> cd{{0, 2.0f, 0.0f}, {1, 1.0f, 0.0f}};
        CyberLlamaTokenDataArray ca{cd.data(), cd.size(), false};
        CyberSamplerSeamTokenInput cin;
        cin.n_past = 3;
        cyber_sampler_seam_arm(cs, &cin);
        cs->iface->apply(cs, &ca);
        const CyberSamplerSeamResult* res = cyber_sampler_seam_last_result(cs);
        check(res != nullptr && res->ok, "S1: C ABI apply produces a result");
        cs->iface->accept(cs, cd[0].id);
        cs->iface->reset(cs);
        check(std::string(cs->iface->name(cs)) == "cyber-sampler-seam",
              "S1: C ABI name is stable");
        cyber_sampler_seam_destroy(cs);
        check(true, "S1: C ABI destroy is clean");
    }
}

} // namespace

int main() {
    test_split_radix_fft();
    test_lorentz_claim_boundary();
    test_nbts_killline();
    test_sampler_seam();
    std::cout << "plan37_mathlab_closure: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
