// Wave 4 Lane 4B unit tests for:
//   - frontier_lorentz_index (H^{15}_kappa bit-stability at 1e-8 + tree distortion)
//   - coverage_stop (5-state decision rule + Chapman + Good-Turing + e-process + 3-way)
//   - conformal_q32 (exact __uint128_t rank + Wilson/AURC + contradiction quarantine + IPR)
//   - ccx_pool (zero-alloc parallel_for correctness + topology)
//   - scanner_gate (O(1) bitmask admit/block + closure table + deterministic ID)

#include "cyber/ccx_pool.hpp"
#include "cyber/conformal_q32.hpp"
#include "cyber/coverage_stop.hpp"
#include "cyber/frontier_lorentz_index.hpp"
#include "cyber/multihop_synthesis.hpp"
#include "cyber/scanner_gate.hpp"

#include <array>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <numeric>
#include <string>
#include <string_view>
#include <utility>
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

void test_lorentz_bit_stability_and_tree_distortion() {
    using namespace cyber::frontier;

    static_assert(sizeof(LorentzPoint16) == 64);
    static_assert(alignof(LorentzPoint16) == 64);

    // Bit-stability at 1e-8 separation (arccosh(-kappa<a,b>_L) suffers catastrophic cancellation).
    for (float kappa : {0.5f, 1.0f, 2.5f}) {
        LorentzPoint16 a = lorentz_origin(kappa);
        LorentzPoint16 b = lorentz_origin(kappa);
        b.x[1] = 1e-8f;
        project_to_lorentz(b, kappa);

        const float d_self = lorentz_distance(a, a, kappa);
        const float d_sep = lorentz_distance(a, b, kappa);
        check(std::isfinite(d_self) && d_self == 0.0f, "Lorentz self distance == 0, no NaN");
        check(std::isfinite(d_sep) && d_sep > 0.0f,
              "Lorentz 1e-8 separation is strictly positive and finite (kappa=" +
                  std::to_string(kappa) + ")");
        check(std::fabs(d_sep - 1e-8f) <= 2e-9f,
              "Lorentz 1e-8 distance matches analytical tangent limit");

        // Double precision check at 1e-10 away from origin.
        double ad[16]{};
        double bd[16]{};
        ad[1] = 1.5;
        ad[2] = -0.7;
        ad[0] = std::sqrt((1.0 / kappa) + ad[1] * ad[1] + ad[2] * ad[2]);
        for (int i = 0; i < 16; ++i) bd[i] = ad[i];
        bd[1] += 1e-8;
        bd[0] = std::sqrt((1.0 / kappa) + bd[1] * bd[1] + bd[2] * bd[2]);
        const double dd = lorentz_distance_double(ad, bd, kappa);
        check(std::isfinite(dd) && dd > 0.0 && dd < 1.5e-8,
              "Lorentz double-precision 1e-8 separation off-origin is bit-stable");
    }

    // Complete binary tree (depth 4 -> 31 nodes): H^{15}_1 embedding distortion < Euclidean baseline.
    std::vector<std::pair<uint32_t, uint32_t>> tree;
    constexpr uint32_t kN = 31;
    for (uint32_t i = 1; i < kN; ++i) {
        tree.emplace_back((i - 1) / 2, i);
    }

    HsdteEmbedConfig cfg;
    cfg.kappa = 1.0f;
    cfg.edge_scale = 1.3f;
    cfg.refine_steps = 24;
    const HsdteEmbedding emb = embed_tree_hsdte(kN, tree, cfg);
    check(emb.ok && emb.points.size() == kN, "HS-DTE tree embedding succeeded");
    for (uint32_t i = 0; i < kN; ++i) {
        const double x0 = static_cast<double>(emb.points[i].x[0]);
        const double rel_err = lorentz_manifold_error(emb.points[i], cfg.kappa) /
                               std::max(1.0, x0 * x0);
        check(rel_err < 1e-5,
              "HS-DTE embedded point stays on H^{15}_kappa (rel_err=" +
                  std::to_string(rel_err) + ")");
    }
    const DistortionReport hyp_dist = evaluate_lorentz_distortion(emb.points, cfg.kappa, tree);
    check(hyp_dist.ok && hyp_dist.pairs_evaluated == (kN * (kN - 1)) / 2,
          "HS-DTE distortion evaluated all pairs");

    // Simple Euclidean radial-tree baseline (same depth-scaled coords in R^{15}) comparison.
    std::vector<std::vector<uint32_t>> adj(kN);
    for (const auto& [u, v] : tree) {
        adj[u].push_back(v);
        adj[v].push_back(u);
    }
    std::vector<std::array<double, 15>> euc(kN);
    euc[0].fill(0.0);
    for (uint32_t i = 1; i < kN; ++i) {
        euc[i] = euc[(i - 1) / 2];
        const uint32_t d = emb.depth[i];
        const double sign = (i % 2 == 1) ? 1.0 : -1.0;
        euc[i][(i + d) % 15] += sign;
    }
    std::vector<double> d_euc, d_g;
    for (uint32_t i = 0; i < kN; ++i) {
        std::vector<int> gd(kN, -1);
        std::vector<uint32_t> q{i};
        gd[i] = 0;
        for (std::size_t h = 0; h < q.size(); ++h) {
            for (uint32_t v : adj[q[h]]) {
                if (gd[v] < 0) { gd[v] = gd[q[h]] + 1; q.push_back(v); }
            }
        }
        for (uint32_t j = i + 1; j < kN; ++j) {
            double s2 = 0.0;
            for (int c = 0; c < 15; ++c) {
                const double diff = euc[i][c] - euc[j][c];
                s2 += diff * diff;
            }
            d_euc.push_back(std::sqrt(s2));
            d_g.push_back(static_cast<double>(gd[j]));
        }
    }
    double num = 0.0, den = 0.0;
    for (std::size_t i = 0; i < d_euc.size(); ++i) {
        num += d_euc[i] * d_g[i];
        den += d_euc[i] * d_euc[i];
    }
    const double s_e = num / den;
    double euc_sum_dist = 0.0;
    for (std::size_t i = 0; i < d_euc.size(); ++i) {
        const double de = std::max(1e-12, s_e * d_euc[i]);
        euc_sum_dist += std::max(de / d_g[i], d_g[i] / de);
    }
    const double euc_mean_dist = euc_sum_dist / static_cast<double>(d_euc.size());
    check(hyp_dist.mean_distortion < euc_mean_dist,
          "HS-DTE mean distortion (" + std::to_string(hyp_dist.mean_distortion) +
              ") < Euclidean baseline (" + std::to_string(euc_mean_dist) + ")");

    // Exact k-NN returns self as id=0 distance=0.
    LorentzIndex idx;
    check(idx.build(emb.points, cfg.kappa), "LorentzIndex build succeeds");
    const auto nn = idx.query_knn(emb.points[0], 5);
    check(nn.size() == 5 && nn[0].id == 0 && nn[0].distance == 0.0f,
          "LorentzIndex k-NN finds exact self at rank 0");
    check(nn[1].distance <= nn[2].distance && nn[2].distance <= nn[3].distance,
          "LorentzIndex k-NN distances are monotonically non-decreasing");
}

void test_bsvgd_branching_svgd() {
    using cyber::cognitive::bsvgd_explore;
    using cyber::cognitive::BsvgdConfig;
    using cyber::cognitive::BsvgdResult;

    // Asymmetric double well in 1-D embedded in d=2: shallow trap at
    // x = -1.2, deeper global well at x = +1.2. All particles start in the
    // shallow well, so escaping it requires the SVGD/branching coupling.
    auto two_well = [](const float* x, float* g, uint32_t dim) -> double {
        const double x0 = static_cast<double>(x[0]);
        const double x0_sq = x0 * x0;
        const double u_x = 0.25 * (x0_sq - 1.44) * (x0_sq - 1.44) - 0.25 * x0;
        g[0] = static_cast<float>(x0 * (x0_sq - 1.44) - 0.25);
        double u = u_x;
        for (uint32_t k = 1; k < dim; ++k) {
            const double xk = static_cast<double>(x[k]);
            u += 0.5 * xk * xk;
            g[k] = static_cast<float>(xk);
        }
        return u;
    };

    constexpr uint32_t kB = 16;
    constexpr uint32_t kD = 2;
    std::vector<float> init(kB * kD, 0.0f);
    for (uint32_t i = 0; i < kB; ++i) {
        init[i * kD] = -1.2f + 0.01f * static_cast<float>(i);
    }

    BsvgdConfig off;
    off.num_particles = kB;
    off.dim = kD;
    off.steps = 120;
    off.dt = 0.05f;
    off.gamma = 1.5f;
    off.temperature = 0.01f;
    off.eta = 0.0f;             // SVGD coupling OFF
    off.enable_branching = false;
    off.seed = 0x55AA1122ULL;

    BsvgdConfig on = off;
    on.eta = 0.6f;             // IMQ-SVGD coupling ON
    on.bandwidth = 0.45f;
    on.branch_interval = 10;
    on.enable_branching = true;

    const BsvgdResult r_off = bsvgd_explore(off, two_well, init);
    const BsvgdResult r_on = bsvgd_explore(on, two_well, init);
    check(r_off.ok && r_on.ok, "A6 SVGD: matched-control runs both ok");
    check(r_on.best_energy < r_off.best_energy - 0.15,
          "A6 SVGD: coupling escapes the shallow well and beats eta==0");
    check(r_on.spread_l2 > 2.0 * r_off.spread_l2,
          "A6 SVGD: IMQ repulsion increases ensemble diversity");
    check(r_on.branch_events > 0 && r_off.branch_events == 0,
          "A6 SVGD: branching fires only when enabled");

    // Determinism: a fixed seed reproduces the ensemble bit-for-bit.
    const BsvgdResult again = bsvgd_explore(on, two_well, init);
    check(again.best_x == r_on.best_x && again.best_energy == r_on.best_energy &&
              again.branch_events == r_on.branch_events,
          "A6 SVGD: fixed seed is deterministic");

    // Typed NODATA on invalid configurations.
    BsvgdConfig bad = off;
    bad.dim = 0;
    const BsvgdResult r_bad_dim = bsvgd_explore(bad, two_well, init);
    check(!r_bad_dim.ok && r_bad_dim.reason == "NODATA:dim-out-of-range",
          "A6 SVGD: dim == 0 is NODATA:dim-out-of-range");
    bad = off;
    bad.num_particles = 0;
    const BsvgdResult r_bad_b = bsvgd_explore(bad, two_well, init);
    check(!r_bad_b.ok && r_bad_b.reason == "NODATA:particles-out-of-range",
          "A6 SVGD: zero particles is NODATA:particles-out-of-range");
    bad = off;
    bad.dt = 0.0f;
    const BsvgdResult r_bad_dt = bsvgd_explore(bad, two_well, init);
    check(!r_bad_dt.ok && r_bad_dt.reason == "NODATA:invalid-config",
          "A6 SVGD: dt == 0 is NODATA:invalid-config");
    const BsvgdResult r_null = bsvgd_explore(off, nullptr, init);
    check(!r_null.ok && r_null.reason == "NODATA:null-potential",
          "A6 SVGD: null potential is typed NODATA");
}

void test_coverage_stop_five_states() {
    using namespace cyber::metrology;

    auto make_complete_classes = [](std::size_t count) {
        std::vector<ClassProbeStats> v;
        for (std::size_t i = 0; i < count; ++i) {
            ClassProbeStats c;
            c.id = "FAIL-C" + std::to_string(i);
            c.probes = 500;
            c.hits = 2; // doubletons -> Good-Turing calibrated with f1 == 0!
            c.seeds = 4;
            c.has_probe_design = true;
            c.has_matched_null = true;
            c.has_must_fail_control = true;
            c.has_predicate_hash = true;
            v.push_back(c);
        }
        return v;
    };

    // 1. UNSEARCHED: missing pre-registration.
    {
        CoverageInputs in;
        in.expected_classes = 2;
        in.classes = make_complete_classes(2);
        const auto d = decide(in);
        check(d.verdict == CoverageVerdict::Unsearched &&
                  verdict_name(d.verdict) == "UNSEARCHED",
              "coverage_stop: missing prereg -> UNSEARCHED");
    }

    // Base valid inputs for remaining states.
    CoverageInputs base;
    base.prereg.declared = true;
    base.prereg.epsilon_cat = 5.0;
    base.prereg.data_seen_at_declaration = 0;
    base.expected_classes = 2;
    base.classes = make_complete_classes(2);
    base.capture = CaptureRecapture{50, 50, 49}; // strong overlap -> tiny unseen upper 95%
    base.delta_class = 0.05;
    base.alpha = 0.05;

    // 2. SEARCHED: all criteria satisfied.
    {
        const auto d = decide(base);
        check(d.verdict == CoverageVerdict::Searched &&
                  verdict_name(d.verdict) == "SEARCHED",
              "coverage_stop: calibrated + bounded -> SEARCHED, got " + d.reason);
        check(d.aggregate_rate_upper > 0.0 && d.aggregate_rate_upper < 1.0,
              "coverage_stop: e-process upper bound computed");
    }

    // 3. PARTIAL: zero recaptures (unbounded Chapman estimate fails closed).
    {
        CoverageInputs partial = base;
        partial.capture = CaptureRecapture{10, 10, 0};
        const auto d = decide(partial);
        check(d.verdict == CoverageVerdict::Partial &&
                  verdict_name(d.verdict) == "PARTIAL",
              "coverage_stop: zero recaptures -> PARTIAL");
    }

    // 4. OPEN-BY-SAFETY: open U-class failure overrides everything.
    {
        CoverageInputs safety = base;
        safety.u_class_failures_open = true;
        const auto d = decide(safety);
        check(d.verdict == CoverageVerdict::OpenBySafety &&
                  verdict_name(d.verdict) == "OPEN-BY-SAFETY",
              "coverage_stop: open U-class -> OPEN-BY-SAFETY");
    }

    // 5. UNRESOLVED: three-way strategy disagreement (exercises fixed bitmasks for strategy C!).
    {
        // A and B overlap strongly, while C sees mostly disjoint items.
        std::array<std::size_t, 8> obs{};
        obs[3] = 20; // A & B only
        obs[4] = 80; // C only
        obs[5] = 1;  // A & C
        obs[6] = 1;  // B & C
        obs[7] = 1;  // A & B & C
        CoverageInputs unres = base;
        unres.third_strategy = obs;
        const auto d = decide(unres);
        check(d.three_way_checked && !d.three_way_consistent,
              "coverage_stop: three-way catches strategy C disagreement");
        check(d.verdict == CoverageVerdict::Unresolved &&
                  verdict_name(d.verdict) == "UNRESOLVED",
              "coverage_stop: strategy disagreement -> UNRESOLVED");
    }

    // Good-Turing uncalibrated fail-closed (f1 > 0, f2 == 0).
    const std::array<std::size_t, 3> singletons{1, 1, 3};
    const auto gt = good_turing(singletons);
    check(!gt.calibrated && !gt.covered(0.99),
          "coverage_stop: Good-Turing refuses coverage when f1>0 and f2==0");
}

void test_conformal_q32_and_quarantine() {
    using namespace cyber::metrology;

    // Exact __uint128_t order-statistic rank: n=99, alpha=1/10 -> ceil(100 * 9 / 10) = 90.
    check(SplitConformalV1::exact_order_rank(99, 1, 10) == 90,
          "conformal_q32: exact_order_rank(99, 1/10) == 90");
    check(SplitConformalV1::exact_order_rank(100, 1, 10) == 91,
          "conformal_q32: exact_order_rank(100, 1/10) == 91");

    // AVX2/scalar parity on calibration batch.
    std::vector<uint64_t> probs;
    for (uint32_t i = 0; i < 100; ++i) {
        probs.push_back(SplitConformalV1::prob_to_q32(0.5 + 0.0049 * static_cast<double>(i)));
    }
    SplitConformalV1 sc_vec;
    SplitConformalV1 sc_sca;
    sc_vec.calibrate_from_probs_q32(probs, 1, 10, false);
    sc_sca.calibrate_from_probs_q32(probs, 1, 10, true);
    check(sc_vec.is_calibrated() && sc_vec.q_hat_q32() == sc_sca.q_hat_q32(),
          "conformal_q32: dispatched and scalar calibration q_hat match bit-for-bit");

    // Accepted / EmptySet / AmbiguousSet fail-closed behavior.
    const std::array<uint64_t, 3> sharp{
        SplitConformalV1::prob_to_q32(0.95),
        SplitConformalV1::prob_to_q32(0.03),
        SplitConformalV1::prob_to_q32(0.02),
    };
    const auto d_acc = sc_vec.predict_q32(sharp.data(), sharp.size());
    check(d_acc.status == ConformalAbstain::Accepted && d_acc.accepted_label == 0,
          "conformal_q32: sharp distribution accepted");

    const std::array<uint64_t, 3> low{
        SplitConformalV1::prob_to_q32(0.10),
        SplitConformalV1::prob_to_q32(0.10),
        SplitConformalV1::prob_to_q32(0.10),
    };
    const auto d_empty = sc_vec.predict_q32(low.data(), low.size());
    check(d_empty.status == ConformalAbstain::EmptySet,
          "conformal_q32: low-confidence prediction fails closed to EmptySet");

    const std::array<uint64_t, 3> amb{
        SplitConformalV1::prob_to_q32(0.90),
        SplitConformalV1::prob_to_q32(0.90),
        SplitConformalV1::prob_to_q32(0.01),
    };
    const auto d_amb = sc_vec.predict_q32(amb.data(), amb.size());
    check(d_amb.status == ConformalAbstain::AmbiguousSet,
          "conformal_q32: multi-label set fails closed to AmbiguousSet");

    sc_vec.observe_eval(d_acc, 0, sharp[0], 0);
    sc_vec.observe_eval(d_amb, 1, amb[0], 0);
    const auto wi = sc_vec.coverage_wilson_95();
    check(wi.total == 2 && wi.covered == 2 && wi.empirical_coverage == 1.0,
          "conformal_q32: Wilson coverage tracks covered/total");
    check(std::isfinite(sc_vec.aurc()), "conformal_q32: AURC is finite");

    // Contradiction quarantine: two conflicting total-confidence claims quarantine the slot.
    ContradictionQuarantine q;
    check(!q.ingest({"nodeA", "status", "READY", ContradictionQuarantine::kOneQ32, "src1"}),
          "conformal_q32: first assertive claim does not contradict");
    check(q.ingest({"nodeA", "status", "BROKEN", ContradictionQuarantine::kOneQ32, "src2"}),
          "conformal_q32: conflicting total-confidence claim triggers quarantine");
    check(q.is_quarantined("nodeA", "status"), "conformal_q32: slot is quarantined");
    check(!q.is_quarantined("nodeB", "status"), "conformal_q32: unrelated slot unaffected");

    // Conjugate Dirichlet + KL guard + integer spectral IPR gate.
    ConjugateDirichletRevision dir(3, 1.0);
    const std::array<double, 3> obs{10.0, 0.0, 0.0};
    dir.update(obs.data(), obs.size());
    std::array<double, 3> mean{};
    dir.posterior_mean(mean.data());
    check(mean[0] > 0.8 && std::fabs(mean[0] + mean[1] + mean[2] - 1.0) < 1e-12,
          "conformal_q32: Dirichlet posterior mean updates cleanly");
    check(dir.kl_from_prior() > 0.0, "conformal_q32: Dirichlet KL > 0 after update");

    const std::array<uint64_t, 8> peaked{100, 0, 0, 0, 0, 0, 0, 0};
    const std::array<uint64_t, 8> flat{10, 10, 10, 10, 10, 10, 10, 10};
    check(IntegerSpectralIprGate::evaluate(peaked).passed,
          "conformal_q32: peaked spectrum passes IPR >= 0.5");
    check(!IntegerSpectralIprGate::evaluate(flat).passed,
          "conformal_q32: flat spectrum fails IPR >= 0.5");
}

void test_ccx_pool_parallel_execution() {
    using namespace cyber::runtime;

    CCXThreadPool pool(4);
    check(pool.num_threads() == 4, "ccx_pool: configured with 4 threads");

    constexpr std::size_t kN = 10000;
    std::vector<std::atomic<int>> hits(kN);
    for (auto& h : hits) h.store(0, std::memory_order_relaxed);
    std::atomic<std::uint64_t> sum{0};

    pool.parallel_for(kN, [&](std::size_t lo, std::size_t hi, std::size_t) noexcept {
        std::uint64_t local = 0;
        for (std::size_t i = lo; i < hi; ++i) {
            hits[i].fetch_add(1, std::memory_order_relaxed);
            local += static_cast<std::uint64_t>(i);
        }
        sum.fetch_add(local, std::memory_order_relaxed);
    });

    bool all_once = true;
    for (std::size_t i = 0; i < kN; ++i) {
        if (hits[i].load(std::memory_order_relaxed) != 1) all_once = false;
    }
    const std::uint64_t expected_sum = (static_cast<std::uint64_t>(kN) * (kN - 1)) / 2;
    check(all_once, "ccx_pool: every index visited exactly once");
    check(sum.load() == expected_sum, "ccx_pool: parallel reduction matches exact sum");
}

void test_scanner_gate_bitmask_and_closure() {
    using namespace cyber::kg;

    const std::array<std::string_view, 1> file_k{"file"};
    const std::array<std::string_view, 1> fn_k{"function"};
    const std::array<std::string_view, 1> call_k{"calls"};

    ScannerGateKernel gate;
    gate.upsert_contract("compliance-scanner",
                         CompiledContract(to_entity_mask(file_k), 0u, false));

    const auto ok = gate.validate_contract("compliance-scanner", to_entity_mask(file_k), 0u, 0u);
    check(ok.ok && ok.reason == 0u, "scanner_gate: permitted entity passes");

    const auto bad_ent = gate.validate_contract("compliance-scanner", to_entity_mask(fn_k), 0u, 0u);
    check(!bad_ent.ok && bad_ent.reason == static_cast<uint32_t>(ContractReason::KindNotPermitted),
          "scanner_gate: unpermitted entity blocked");

    const auto bad_rel = gate.validate_contract(
        "compliance-scanner", to_entity_mask(file_k), to_rel_mask(call_k), 0u);
    check(!bad_rel.ok && bad_rel.reason == static_cast<uint32_t>(ContractReason::KindNotPermitted),
          "scanner_gate: unpermitted relation blocked");

    const auto bad_create = gate.validate_contract(
        "compliance-scanner", to_entity_mask(file_k), 0u, 1u);
    check(!bad_create.ok && bad_create.reason == static_cast<uint32_t>(ContractReason::CreatesDenied),
          "scanner_gate: creates_entities denied when may_create==false");

    const auto unreg = gate.validate_contract("unknown", to_entity_mask(file_k), 0u, 0u);
    check(!unreg.ok && unreg.reason == static_cast<uint32_t>(ContractReason::Unregistered),
          "scanner_gate: unregistered engine blocked");

    ScannerClosureTable table;
    table.add_row(ClosureRow{"CWE-798", 0, 0, static_cast<uint8_t>(ScannerGatePolicy::Block), 1});
    table.add_row(ClosureRow{"STYLE-1", 0, 0, static_cast<uint8_t>(ScannerGatePolicy::Advisory), 0});
    check(table.policy_enum("CWE-798") == ScannerGatePolicy::Block,
          "scanner_gate: closure table returns Block");
    check(table.policy_enum("STYLE-1") == ScannerGatePolicy::Advisory,
          "scanner_gate: closure table returns Advisory");
    check(table.policy_enum("UNKNOWN-RULE") == ScannerGatePolicy::Admit,
          "scanner_gate: unknown rule defaults to Admit");

    const std::array<std::string_view, 4> id_a{"compliance", "CWE-798", "a.cpp", "10"};
    const std::array<std::string_view, 4> id_b{"compliance", "CWE-798", "a.cpp", "11"};
    const auto h_a1 = scanner_deterministic_id(id_a);
    const auto h_a2 = scanner_deterministic_id(id_a);
    const auto h_b = scanner_deterministic_id(id_b);
    check(h_a1 == h_a2 && h_a1 != h_b && (h_a1.first != 0 || h_a1.second != 0),
          "scanner_gate: deterministic FNV-1a ID is stable and collision-sensitive");
}

} // namespace

int main() {
    test_lorentz_bit_stability_and_tree_distortion();
    test_bsvgd_branching_svgd();
    test_coverage_stop_five_states();
    test_conformal_q32_and_quarantine();
    test_ccx_pool_parallel_execution();
    test_scanner_gate_bitmask_and_closure();

    std::cout << "frontier_math_ingests: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
