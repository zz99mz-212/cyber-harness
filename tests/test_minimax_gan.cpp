#include "cyber/minimax_gan.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

using namespace cyber::minimax;

namespace {

// Always-compiled check harness. Unlike assert(), this is never removed by
// -DNDEBUG, so a CMake Release build still exercises every GAN invariant.
int g_checks_run = 0;
int g_checks_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        ++g_checks_run;                                                               \
        if (!(cond)) {                                                                \
            ++g_checks_failed;                                                        \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
        }                                                                             \
    } while (0)

// A test function passes only if it added no failures of its own.
bool no_new_failures(int failures_at_entry) {
    return g_checks_failed == failures_at_entry;
}

uint64_t rng_next(uint64_t& st) noexcept {
    uint64_t z = (st += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

float rng_f(uint64_t& st, float lo, float hi) noexcept {
    const double u = static_cast<double>(rng_next(st) >> 11) * (1.0 / 9007199254740992.0);
    return lo + static_cast<float>(u) * (hi - lo);
}

float clamp01(float v) noexcept {
    return (v < 0.0f) ? 0.0f : ((v > 1.0f) ? 1.0f : v);
}

std::array<float, kNodeFeatDim> make_benign_feats(uint64_t& st) {
    return {
        rng_f(st, 0.12f, 0.55f), // compute_intensity
        rng_f(st, 0.05f, 0.38f), // mem_bw_pressure
        rng_f(st, 0.00f, 0.22f), // cache_straddle_risk
        rng_f(st, 0.00f, 0.18f), // io_syscall_density
        rng_f(st, 0.00f, 0.18f), // alloc_churn
        rng_f(st, 0.55f, 0.96f), // vec_coverage
        rng_f(st, 0.05f, 0.35f), // branch_entropy
        rng_f(st, 0.05f, 0.30f), // include_fanout
        rng_f(st, 0.10f, 0.42f), // coupling_centrality
        rng_f(st, 0.00f, 0.20f), // defect_density
        rng_f(st, 0.35f, 0.80f), // authority_distance
        rng_f(st, 0.02f, 0.25f), // staleness
    };
}

GraphSubgraphSample make_benign_sample(const std::string& id, uint64_t& st) {
    GraphSubgraphSample s;
    s.sample_id = id;
    s.source_origin = "real_kg";
    s.label = DefectClass::BENIGN;

    const size_t n = 4u + static_cast<size_t>(rng_next(st) % 4u);
    for (size_t i = 0; i < n; ++i) {
        SubgraphNode nd;
        nd.id = static_cast<uint32_t>(i);
        nd.role = (i == 0) ? NodeRole::STRUCT : ((i == 1) ? NodeRole::FIELD : NodeRole::FUNCTION);
        nd.symbol_name = "clean_sym_" + std::to_string(i);
        nd.features = make_benign_feats(st);
        nd.privilege_level = 1;
        nd.loop_depth = 0;
        if (nd.role == NodeRole::FIELD) {
            nd.byte_offset = 16;
            nd.byte_size = 8; // 16 + 8 <= 64 -> clean alignment
        }
        s.nodes.push_back(nd);
    }
    for (size_t i = 0; i + 1 < n; ++i) {
        s.edges.push_back(SubgraphEdge{
            static_cast<uint32_t>(i),
            static_cast<uint32_t>(i + 1),
            (i == 0) ? EdgeType::MEM_LAYOUT : EdgeType::CALLS,
            rng_f(st, 0.7f, 1.0f)});
    }
    refresh_bivector(s);
    return s;
}

GraphSubgraphSample make_defective_sample(const std::string& id, DefectClass dc, uint64_t& st) {
    GraphSubgraphSample s;
    s.sample_id = id;
    s.source_origin = "real_kg";
    s.label = dc;

    auto add_node = [&](NodeRole role, const std::string& name) -> SubgraphNode& {
        SubgraphNode nd;
        nd.id = static_cast<uint32_t>(s.nodes.size());
        nd.role = role;
        nd.symbol_name = name;
        nd.features = make_benign_feats(st);
        nd.privilege_level = 1;
        s.nodes.push_back(nd);
        return s.nodes.back();
    };

    switch (dc) {
        case DefectClass::CACHE_LINE_STRADDLE: {
            auto& st_node = add_node(NodeRole::STRUCT, "TelemetryPacket");
            st_node.features[FeatureIndex::kCacheStraddleRisk] = rng_f(st, 0.55f, 0.92f);
            st_node.features[FeatureIndex::kMemBwPressure] = rng_f(st, 0.50f, 0.88f);

            auto& f_node = add_node(NodeRole::FIELD, "hot_counter");
            f_node.byte_offset = 56u + static_cast<uint32_t>(rng_next(st) % 6u); // 56..61
            f_node.byte_size = 16u;                                            // crosses 64B!
            f_node.features[FeatureIndex::kCacheStraddleRisk] = rng_f(st, 0.65f, 0.98f);
            f_node.features[FeatureIndex::kMemBwPressure] = rng_f(st, 0.55f, 0.90f);
            f_node.features[FeatureIndex::kDefectDensity] = rng_f(st, 0.45f, 0.85f);

            auto& fn = add_node(NodeRole::FUNCTION, "update_packet");
            fn.features[FeatureIndex::kComputeIntensity] = rng_f(st, 0.45f, 0.85f);
            add_node(NodeRole::FUNCTION, "helper_ok");

            s.edges.push_back({0, 1, EdgeType::MEM_LAYOUT, 1.0f});
            s.edges.push_back({2, 0, EdgeType::DATA_DEP, 0.9f});
            s.edges.push_back({2, 3, EdgeType::CALLS, 0.7f});
            break;
        }
        case DefectClass::HOT_LOOP_ALLOC: {
            auto& fn = add_node(NodeRole::FUNCTION, "process_stream");
            fn.features[FeatureIndex::kComputeIntensity] = rng_f(st, 0.55f, 0.92f);
            auto& lp = add_node(NodeRole::LOOP, "hot_inner_loop");
            lp.loop_depth = 2;
            lp.features[FeatureIndex::kComputeIntensity] = rng_f(st, 0.65f, 0.95f);
            lp.features[FeatureIndex::kAllocChurn] = rng_f(st, 0.55f, 0.92f);

            auto& al = add_node(NodeRole::ALLOC, "operator_new_buf");
            al.features[FeatureIndex::kAllocChurn] = rng_f(st, 0.70f, 0.98f);
            al.features[FeatureIndex::kMemBwPressure] = rng_f(st, 0.55f, 0.88f);
            al.features[FeatureIndex::kDefectDensity] = rng_f(st, 0.50f, 0.88f);

            add_node(NodeRole::FUNCTION, "post_step");
            s.edges.push_back({0, 1, EdgeType::CONTAINS, 1.0f});
            s.edges.push_back({1, 2, EdgeType::CALLS, 1.0f});
            s.edges.push_back({0, 3, EdgeType::CALLS, 0.8f});
            break;
        }
        case DefectClass::UNVECTORIZABLE_DEP: {
            add_node(NodeRole::FUNCTION, "scalar_kernel");
            auto& lp = add_node(NodeRole::LOOP, "carried_dep_loop");
            lp.loop_depth = 1;
            lp.features[FeatureIndex::kVecCoverage] = rng_f(st, 0.04f, 0.28f);
            lp.features[FeatureIndex::kBranchEntropy] = rng_f(st, 0.62f, 0.95f);
            lp.features[FeatureIndex::kComputeIntensity] = rng_f(st, 0.65f, 0.95f);
            lp.features[FeatureIndex::kDefectDensity] = rng_f(st, 0.45f, 0.82f);

            auto& fld = add_node(NodeRole::FIELD, "recurrence_state");
            fld.features[FeatureIndex::kVecCoverage] = rng_f(st, 0.05f, 0.30f);
            fld.features[FeatureIndex::kBranchEntropy] = rng_f(st, 0.55f, 0.88f);

            add_node(NodeRole::FUNCTION, "finalize");
            s.edges.push_back({0, 1, EdgeType::CONTAINS, 1.0f});
            s.edges.push_back({1, 2, EdgeType::DATA_DEP, 1.0f});
            s.edges.push_back({2, 1, EdgeType::DATA_DEP, 1.0f}); // loop-carried cycle
            s.edges.push_back({0, 3, EdgeType::CALLS, 0.7f});
            break;
        }
        case DefectClass::SYSCALL_IN_LOOP: {
            add_node(NodeRole::FUNCTION, "flush_records");
            auto& lp = add_node(NodeRole::LOOP, "record_loop");
            lp.loop_depth = 1;
            lp.features[FeatureIndex::kIoSyscallDensity] = rng_f(st, 0.60f, 0.92f);
            lp.features[FeatureIndex::kComputeIntensity] = rng_f(st, 0.40f, 0.75f);

            auto& sys = add_node(NodeRole::SYSCALL, "posix_write");
            sys.features[FeatureIndex::kIoSyscallDensity] = rng_f(st, 0.75f, 0.98f);
            sys.features[FeatureIndex::kDefectDensity] = rng_f(st, 0.52f, 0.88f);

            add_node(NodeRole::FUNCTION, "log_done");
            s.edges.push_back({0, 1, EdgeType::CONTAINS, 1.0f});
            s.edges.push_back({1, 2, EdgeType::CALLS, 1.0f});
            s.edges.push_back({0, 3, EdgeType::CALLS, 0.7f});
            break;
        }
        case DefectClass::HEADER_INCLUDE_BLOAT: {
            auto& root = add_node(NodeRole::HEADER, "mega_umbrella.hpp");
            root.features[FeatureIndex::kIncludeFanout] = rng_f(st, 0.72f, 0.98f);
            root.features[FeatureIndex::kCouplingCentrality] = rng_f(st, 0.65f, 0.95f);
            root.features[FeatureIndex::kStaleness] = rng_f(st, 0.45f, 0.85f);

            for (int k = 0; k < 4; ++k) {
                auto& h = add_node(NodeRole::HEADER, "dep_hdr_" + std::to_string(k) + ".hpp");
                h.features[FeatureIndex::kIncludeFanout] = rng_f(st, 0.45f, 0.85f);
                h.features[FeatureIndex::kCouplingCentrality] = rng_f(st, 0.45f, 0.82f);
                s.edges.push_back({0, h.id, EdgeType::INCLUDES, 1.0f});
            }
            break;
        }
        case DefectClass::AUTHORITY_ESCALATION: {
            auto& untrusted = add_node(NodeRole::FUNCTION, "untrusted_rpc_handler");
            untrusted.privilege_level = 0;
            untrusted.features[FeatureIndex::kAuthorityDistance] = rng_f(st, 0.00f, 0.18f);
            untrusted.features[FeatureIndex::kDefectDensity] = rng_f(st, 0.55f, 0.92f);

            auto& priv = add_node(NodeRole::FUNCTION, "kernel_exec_sink");
            priv.privilege_level = 2;
            priv.features[FeatureIndex::kAuthorityDistance] = rng_f(st, 0.80f, 1.00f);
            priv.features[FeatureIndex::kDefectDensity] = rng_f(st, 0.60f, 0.95f);

            add_node(NodeRole::STRUCT, "session_ctx");
            add_node(NodeRole::FUNCTION, "audit_noop");

            s.edges.push_back({0, 1, EdgeType::PRIVILEGE_FLOW, 1.0f});
            s.edges.push_back({0, 2, EdgeType::DATA_DEP, 0.8f});
            s.edges.push_back({1, 3, EdgeType::CALLS, 0.6f});
            break;
        }
        case DefectClass::BENIGN:
        default:
            return make_benign_sample(id, st);
    }

    // Add realistic mild jitter to features so separation requires genuine learned weights
    for (auto& nd : s.nodes) {
        for (size_t k = 0; k < kNodeFeatDim; ++k) {
            if (dc == DefectClass::UNVECTORIZABLE_DEP && nd.role == NodeRole::LOOP &&
                (k == FeatureIndex::kVecCoverage || k == FeatureIndex::kBranchEntropy)) {
                continue;
            }
            nd.features[k] = clamp01(nd.features[k] + rng_f(st, -0.06f, 0.06f));
        }
    }
    refresh_bivector(s);
    return s;
}

std::vector<GraphSubgraphSample> build_dataset(const std::string& prefix,
                                               size_t benign_count,
                                               size_t defective_per_class,
                                               uint64_t seed) {
    uint64_t st = seed;
    std::vector<GraphSubgraphSample> ds;
    ds.reserve(benign_count + defective_per_class * 6u);
    for (size_t i = 0; i < benign_count; ++i) {
        ds.push_back(make_benign_sample(prefix + "_ben_" + std::to_string(i), st));
    }
    for (size_t c = 1; c < kNumDefectClasses; ++c) {
        const auto dc = static_cast<DefectClass>(c);
        for (size_t i = 0; i < defective_per_class; ++i) {
            ds.push_back(make_defective_sample(
                prefix + "_def_c" + std::to_string(c) + "_" + std::to_string(i), dc, st));
        }
    }
    return ds;
}

void test_bivector_antisymmetry() {
    const int fail0 = g_checks_failed;
    uint64_t st = 12345ULL;
    GraphSubgraphSample fwd = make_defective_sample("bv_fwd", DefectClass::HOT_LOOP_ALLOC, st);
    GraphSubgraphSample rev = fwd;
    for (auto& e : rev.edges) {
        std::swap(e.src, e.dst);
    }
    const auto bv_fwd = compute_edge_bivector(fwd);
    const auto bv_rev = compute_edge_bivector(rev);

    float max_sum = 0.0f;
    float norm_sq = 0.0f;
    for (size_t i = 0; i < kBivectorDim; ++i) {
        max_sum = std::max(max_sum, std::fabs(bv_fwd[i] + bv_rev[i]));
        norm_sq += bv_fwd[i] * bv_fwd[i];
    }
    CHECK(norm_sq > 1e-4f, "edge bivector collapsed to zero norm");
    CHECK(max_sum < 1e-6f,
          "edge bivector is not antisymmetric under edge reversal: max|fwd+rev|=" +
              std::to_string(max_sum));
    if (no_new_failures(fail0)) {
        std::cout << "[PASS] test_bivector_antisymmetry (norm=" << std::sqrt(norm_sq)
                  << ", max_antisym_err=" << max_sum << ")\n";
    }
}

void test_external_oracle_ground_truth() {
    const int fail0 = g_checks_failed;
    ExternalDefectOracle oracle;
    uint64_t st = 77777ULL;

    const auto ben = make_benign_sample("oracle_ben", st);
    const auto vb = oracle.judge(ben);
    CHECK(!vb.is_defective, "oracle flagged a structurally benign subgraph as defective");
    CHECK(vb.detected_class == DefectClass::BENIGN,
          "oracle misclassified a benign subgraph as class " +
              std::to_string(static_cast<int>(vb.detected_class)));
    CHECK(vb.structural_fingerprint.size() == 64u,
          "oracle fingerprint is not 64 hex chars for benign subgraph: size=" +
              std::to_string(vb.structural_fingerprint.size()));

    for (size_t c = 1; c < kNumDefectClasses; ++c) {
        const auto dc = static_cast<DefectClass>(c);
        const auto def = make_defective_sample("oracle_def_" + std::to_string(c), dc, st);
        const auto vd = oracle.judge(def);
        CHECK(vd.is_defective,
              "oracle missed defective subgraph of class " + std::to_string(c));
        CHECK(vd.detected_class == dc,
              "oracle detected class " + std::to_string(static_cast<int>(vd.detected_class)) +
                  " but ground truth is " + std::to_string(c));
        CHECK(vd.structural_fingerprint.size() == 64u,
              "oracle fingerprint is not 64 hex chars for class " + std::to_string(c) +
                  ": size=" + std::to_string(vd.structural_fingerprint.size()));
        CHECK(!vd.cpp_reproducer.empty(),
              "oracle produced no C++ reproducer for class " + std::to_string(c));
    }

    // Verify 3-hop indirection LOOP -> wrap1 -> wrap2 -> ALLOC is still caught by Oracle
    GraphSubgraphSample indirect;
    indirect.sample_id = "indirect_loop_alloc";
    indirect.nodes.push_back(SubgraphNode{0, NodeRole::LOOP, "hot_loop", make_benign_feats(st), 0, 0, 1, 1});
    indirect.nodes.push_back(SubgraphNode{1, NodeRole::FUNCTION, "wrap1", make_benign_feats(st), 0, 0, 1, 0});
    indirect.nodes.push_back(SubgraphNode{2, NodeRole::FUNCTION, "wrap2", make_benign_feats(st), 0, 0, 1, 0});
    indirect.nodes.push_back(SubgraphNode{3, NodeRole::ALLOC, "hidden_new", make_benign_feats(st), 0, 0, 1, 0});
    indirect.edges = {{0, 1, EdgeType::CALLS, 1.0f}, {1, 2, EdgeType::CALLS, 1.0f}, {2, 3, EdgeType::CALLS, 1.0f}};
    const auto vi = oracle.judge(indirect);
    CHECK(vi.is_defective, "oracle missed 3-hop LOOP->wrap1->wrap2->ALLOC indirection");
    CHECK(vi.detected_class == DefectClass::HOT_LOOP_ALLOC,
          "3-hop indirection detected as class " +
              std::to_string(static_cast<int>(vi.detected_class)) +
              " instead of HOT_LOOP_ALLOC");
    if (no_new_failures(fail0)) {
        std::cout << "[PASS] test_external_oracle_ground_truth (all 6 defect classes + benign + 3-hop indirection)\n";
    }
}

void test_avx2_vs_scalar_parity() {
    const int fail0 = g_checks_failed;
    AdversarialGnnDiscriminator disc(0xDEADBEEFCAFEBABEULL);
    const auto samples = build_dataset("parity", 20, 5, 424242ULL);

    float max_diff = 0.0f;
    for (const auto& s : samples) {
        const auto os = disc.forward_scalar(s);
        const auto oa = disc.forward_avx2(s);
        max_diff = std::max(max_diff, std::fabs(os.defect_logit - oa.defect_logit));
        max_diff = std::max(max_diff, std::fabs(os.defect_prob - oa.defect_prob));
        for (size_t c = 0; c < kNumDefectClasses; ++c) {
            max_diff = std::max(max_diff, std::fabs(os.class_logits[c] - oa.class_logits[c]));
            max_diff = std::max(max_diff, std::fabs(os.class_probs[c] - oa.class_probs[c]));
        }
        CHECK(os.predicted_class == oa.predicted_class,
              "AVX2/scalar predicted class diverged on sample " + s.sample_id);
    }
    CHECK(max_diff < 1e-6f,
          "AVX2/scalar numeric divergence exceeds tolerance: max_abs_diff=" +
              std::to_string(max_diff));
    if (no_new_failures(fail0)) {
        std::cout << "[PASS] test_avx2_vs_scalar_parity (samples=" << samples.size()
                  << ", max_abs_diff=" << std::scientific << max_diff << std::fixed << ")\n";
    }
}

void test_analytical_backprop_finite_diff() {
    const int fail0 = g_checks_failed;
    AdversarialGnnDiscriminator disc(0x123456789ABCDEF0ULL);
    uint64_t st = 9999ULL;
    const auto sample = make_defective_sample("grad_check", DefectClass::SYSCALL_IN_LOOP, st);

    DiscriminatorHyperParams hp;
    hp.aux_class_weight = 0.35f;

    DiscriminatorParams analytic;
    (void)disc.compute_loss_and_grads(sample, hp, analytic, 1.0f);

    const float eps = 1e-3f;
    double max_err = 0.0;

    auto check_param = [&](float& w, float g_analytic) {
        const float orig = w;
        DiscriminatorParams dummy;
        w = orig + eps;
        const double lp = disc.compute_loss_and_grads(sample, hp, dummy, 1.0f);
        w = orig - eps;
        const double lm = disc.compute_loss_and_grads(sample, hp, dummy, 1.0f);
        w = orig;
        const double g_num = (lp - lm) / (2.0 * static_cast<double>(eps));
        const double err = std::fabs(static_cast<double>(g_analytic) - g_num);
        const double denom = std::max(1.0, std::fabs(g_num) + std::fabs(static_cast<double>(g_analytic)));
        max_err = std::max(max_err, err / denom);
    };

    auto& p = disc.mutable_params();
    for (size_t i = 0; i < 16; ++i) {
        check_param(p.w1_self[i * 19 % p.w1_self.size()], analytic.w1_self[i * 19 % p.w1_self.size()]);
        check_param(p.w1_neigh[i * 23 % p.w1_neigh.size()], analytic.w1_neigh[i * 23 % p.w1_neigh.size()]);
        check_param(p.b1[i % p.b1.size()], analytic.b1[i % p.b1.size()]);
        check_param(p.w2_self[i * 29 % p.w2_self.size()], analytic.w2_self[i * 29 % p.w2_self.size()]);
        check_param(p.w2_neigh[i * 31 % p.w2_neigh.size()], analytic.w2_neigh[i * 31 % p.w2_neigh.size()]);
        check_param(p.b2[i % p.b2.size()], analytic.b2[i % p.b2.size()]);
        check_param(p.w_bv[i * 47 % p.w_bv.size()], analytic.w_bv[i * 47 % p.w_bv.size()]);
        check_param(p.b_bv[i % p.b_bv.size()], analytic.b_bv[i % p.b_bv.size()]);
        check_param(p.w_bin[i * 3 % p.w_bin.size()], analytic.w_bin[i * 3 % p.w_bin.size()]);
        check_param(p.w_cls[i * 17 % p.w_cls.size()], analytic.w_cls[i * 17 % p.w_cls.size()]);
    }
    check_param(p.b_bin, analytic.b_bin);
    for (size_t c = 0; c < kNumDefectClasses; ++c) {
        check_param(p.b_cls[c], analytic.b_cls[c]);
    }

    CHECK(max_err < 1e-3,
          "analytic gradient disagrees with finite differences: max_rel_err=" +
              std::to_string(max_err));
    if (no_new_failures(fail0)) {
        std::cout << "[PASS] test_analytical_backprop_finite_diff (max_rel_err="
                  << std::scientific << max_err << std::fixed << ")\n";
    }
}

void test_minimax_coevolution_and_live_audit() {
    const int fail0 = g_checks_failed;
    const auto train_real = build_dataset("train", 72, 12, 0x1001200230034004ULL);
    const auto heldout_unseen = build_dataset("heldout", 48, 8, 0x9988776655443322ULL);

    // Confirm ExternalDefectOracle agrees 100% with ground-truth dataset labels
    ExternalDefectOracle oracle;
    for (const auto& s : train_real) {
        const auto v = oracle.judge(s);
        CHECK(v.is_defective == s.is_defective(),
              "oracle defect flag disagrees with label on train sample " + s.sample_id);
        CHECK(v.detected_class == s.label,
              "oracle class disagrees with label on train sample " + s.sample_id);
    }
    for (const auto& s : heldout_unseen) {
        const auto v = oracle.judge(s);
        CHECK(v.is_defective == s.is_defective(),
              "oracle defect flag disagrees with label on heldout sample " + s.sample_id);
        CHECK(v.detected_class == s.label,
              "oracle class disagrees with label on heldout sample " + s.sample_id);
    }

    MinimaxGanConfig cfg;
    cfg.rounds = 8;
    cfg.disc_epochs_per_round = 5;
    cfg.gen_candidates_per_round = 96;
    cfg.hardening_epochs_per_round = 4;
    cfg.learning_rate = 0.025f;
    cfg.momentum = 0.85f;
    cfg.weight_decay = 1e-4f;
    cfg.evasion_threshold = 0.50f;
    cfg.finding_confidence_threshold = 0.70f;
    cfg.seed = 0xC0FFEE123456789BULL;

    MinimaxGanEngine engine;
    const auto report = engine.run_coevolution(cfg, train_real, heldout_unseen);

    std::cout << "=== Minimax Co-Evolution Trajectory ===\n";
    std::cout << "Initial Held-Out AUROC: " << std::setprecision(4) << report.initial_heldout_auroc
              << " | Initial F1: " << report.initial_heldout_f1 << "\n";
    for (const auto& rm : report.rounds) {
        std::cout << "  Round " << rm.round
                  << " | loss=" << rm.disc_loss
                  << " | gen_evasion=" << rm.gen_evasion_rate
                  << " -> post_harden=" << rm.post_hardening_evasion_rate
                  << " | archive=" << rm.archive_occupied << "/64"
                  << " | train_acc=" << rm.train_acc
                  << " | heldout_auroc=" << rm.heldout_auroc
                  << " | heldout_f1=" << rm.heldout_f1 << "\n";
    }
    std::cout << "Final Held-Out AUROC: " << report.final_heldout_auroc
              << " | Final F1: " << report.final_heldout_f1
              << " | Total Evasions Discovered: " << report.total_evasions_discovered
              << " | Findings: " << report.findings.size()
              << " | Antibodies: " << report.antibodies.size() << "\n";

    // Hard checks proving real minimax learning & generalization
    CHECK(report.rounds.size() == cfg.rounds,
          "co-evolution ran " + std::to_string(report.rounds.size()) + " rounds, expected " +
              std::to_string(cfg.rounds));
    CHECK(report.initial_weights_sha256 != report.final_weights_sha256,
          "discriminator weights did not change across co-evolution");
    CHECK(engine.discriminator().update_steps() > 1000u,
          "too few discriminator update steps: " +
              std::to_string(engine.discriminator().update_steps()));
    CHECK(report.total_evasions_discovered > 0u, "generator discovered no evasions");
    CHECK(report.final_archive_occupied >= 10u,
          "archive occupied only " + std::to_string(report.final_archive_occupied) +
              " cells, expected >= 10");
    CHECK(report.final_heldout_auroc > report.initial_heldout_auroc,
          "held-out AUROC did not improve: initial=" +
              std::to_string(report.initial_heldout_auroc) +
              " final=" + std::to_string(report.final_heldout_auroc));
    CHECK(report.final_heldout_auroc >= 0.85,
          "held-out AUROC below bar: " + std::to_string(report.final_heldout_auroc));
    CHECK(report.generalization_improved, "engine reports no generalization improvement");
    CHECK(!report.findings.empty(), "co-evolution produced no findings");
    CHECK(report.antibodies.size() == 6u, // One canonical GraphAntibody per defect class
          "expected 6 antibodies, got " + std::to_string(report.antibodies.size()));

    // Verify adversarial hardening actually reduced evasion on at least one round where evasions occurred
    bool observed_hardening_drop = false;
    for (const auto& rm : report.rounds) {
        if (rm.evasions_discovered > 0 && rm.post_hardening_evasion_rate < rm.gen_evasion_rate) {
            observed_hardening_drop = true;
            break;
        }
    }
    CHECK(observed_hardening_drop,
          "hardening never reduced evasion on any round that discovered evasions");

    // Verify live KG auditing on fresh unseen subgraphs
    const auto live_kg = build_dataset("live_kg", 6, 1, 0xABCD1234EF567890ULL);
    const auto live_findings = engine.audit_real_subgraphs(live_kg, 0.65f);
    size_t confirmed_live = 0;
    for (const auto& f : live_findings) {
        CHECK(f.kind == "LIVE_KG_DEFECT", "live finding kind is not LIVE_KG_DEFECT: " + f.kind);
        CHECK(f.finding_id.rfind("MMG-", 0) == 0,
              "live finding id lacks MMG- prefix: " + f.finding_id);
        CHECK(f.structural_fingerprint.size() == 64u,
              "live finding fingerprint is not 64 hex chars: " + f.finding_id);
        if (f.oracle_confirmed) ++confirmed_live;
    }
    CHECK(confirmed_live == 6u, // All 6 real defects in live_kg detected & confirmed
          "oracle confirmed " + std::to_string(confirmed_live) +
              " of 6 real defects in live_kg");

    // Archive provenance: every retained elite is oracle-confirmed and carries
    // its 64-hex fingerprint, so the oracle state is recorded with the finding.
    for (const auto& cell : engine.generator().archive()) {
        if (!cell.occupied) continue;
        CHECK(cell.oracle_verdict.is_defective,
              "archive cell retained a non-defective elite: " + cell.sample.sample_id);
        CHECK(cell.oracle_verdict.structural_fingerprint.size() == 64u,
              "archive cell elite lacks a 64-hex fingerprint: " + cell.sample.sample_id);
    }

    // Determinism: the same seed and data reproduce the archive exactly.
    auto archive_signature = [](const MinimaxGanEngine& e) {
        std::ostringstream os;
        os << std::setprecision(9);
        for (const auto& cell : e.generator().archive()) {
            if (!cell.occupied) continue;
            os << cell.sample.sample_id << ':' << cell.evasion_score << ':'
               << static_cast<int>(cell.oracle_verdict.detected_class) << ':'
               << cell.oracle_verdict.structural_fingerprint << ';';
        }
        return os.str();
    };
    MinimaxGanEngine replay;
    const auto replay_report = replay.run_coevolution(cfg, train_real, heldout_unseen);
    CHECK(replay_report.final_archive_occupied == report.final_archive_occupied,
          "replay archive occupancy differs: replay=" +
              std::to_string(replay_report.final_archive_occupied) +
              " original=" + std::to_string(report.final_archive_occupied));
    CHECK(archive_signature(replay) == archive_signature(engine),
          "replay with the same seed/data produced a different archive signature");

    if (no_new_failures(fail0)) {
        std::cout << "[PASS] test_minimax_coevolution_and_live_audit (confirmed_live="
                  << confirmed_live << "/" << live_findings.size() << ")\n";
    }
}

/* =========================================================================
 * One-dimensional minimax characterisation.
 *
 * Every metric is first proven to be a real function of its input: two
 * clearly different inputs must produce values that differ in the expected
 * direction.  The SAME predicate is then applied to a deliberately constant
 * (fake) implementation, which it must reject - otherwise the predicate
 * would be vacuous.
 * ========================================================================= */
std::vector<double> normal_stream(size_t n, uint64_t seed, double mean = 0.0,
                                  double sd = 1.0) {
    uint64_t st = seed;
    std::vector<double> out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        double u1 = static_cast<double>(rng_next(st) >> 11) * (1.0 / 9007199254740992.0);
        if (u1 < 1e-12) u1 = 1e-12;
        const double u2 = static_cast<double>(rng_next(st) >> 11) * (1.0 / 9007199254740992.0);
        out.push_back(mean + sd * std::sqrt(-2.0 * std::log(u1)) *
                                 std::cos(6.28318530717958647692 * u2));
    }
    return out;
}

std::vector<double> shifted(const std::vector<double>& xs, double delta) {
    std::vector<double> out = xs;
    for (double& x : out) x += delta;
    return out;
}

void test_one_dim_distance_metrics() {
    const int fail0 = g_checks_failed;
    const std::vector<double> base = normal_stream(256, 0xABCDEF01ULL);

    /* ---------------- Exact W1 ---------------- */
    {
        const std::vector<double> near_shift = shifted(base, 1.7);
        const std::vector<double> far_shift = shifted(base, 5.0);

        auto real_w1 = [&](int which) {
            return which == 0 ? one_dim_wasserstein_1(base, near_shift)
                              : one_dim_wasserstein_1(base, far_shift);
        };
        /* A metric separates two inputs when the small shift lands exactly and
         * the large shift is strictly worse. */
        auto w1_separates = [](auto fn) {
            return std::abs(fn(0) - 1.7) < 1e-9 && fn(1) > fn(0) + 1e-9;
        };
        auto fake_w1 = [](int) { return 0.0; }; // constant "always identical"

        CHECK(w1_separates(real_w1), "W1 is a real function of the sample shift");
        CHECK(!w1_separates(fake_w1), "constant fake W1 is rejected by the same predicate");

        CHECK(std::abs(one_dim_wasserstein_1(base, base)) < 1e-15,
              "W1 of a sample with itself is exactly 0");
        CHECK(std::abs(one_dim_wasserstein_1(base, near_shift) -
                       one_dim_wasserstein_1(near_shift, base)) < 1e-12,
              "W1 is symmetric");
        /* Unequal sample sizes: W1({0}, {0,0,3}) moves 1/3 of the mass by 3. */
        const double unequal = one_dim_wasserstein_1(std::vector<double>{0.0},
                                                    std::vector<double>{0.0, 0.0, 3.0});
        CHECK(std::abs(unequal - 1.0) < 1e-12, "W1 handles unequal sample sizes exactly");
        CHECK(std::isnan(one_dim_wasserstein_1({}, base)),
              "W1 of an empty sample is typed NODATA (NaN), never 0");
    }

    /* ---------------- Histogram KL ---------------- */
    {
        const std::vector<double> near_shift = shifted(base, 1.7);
        const std::vector<double> far_shift = shifted(base, 5.0);
        auto real_kl = [&](int which) {
            return which == 0 ? one_dim_kl_histogram(base, near_shift, 32, -8.0, 8.0)
                              : one_dim_kl_histogram(base, far_shift, 32, -8.0, 8.0);
        };
        auto kl_separates = [](auto fn) {
            return fn(0) > 0.05 && fn(1) > fn(0) + 0.05;
        };
        auto fake_kl = [](int) { return 0.0; }; // constant "always identical"

        CHECK(kl_separates(real_kl), "KL is a real function of the sample shift");
        CHECK(!kl_separates(fake_kl), "constant fake KL is rejected by the same predicate");
        CHECK(one_dim_kl_histogram(base, base, 32, -8.0, 8.0) < 1e-6,
              "KL of a sample against itself is ~0");
        CHECK(std::isnan(one_dim_kl_histogram({}, base)),
              "KL of an empty sample is typed NODATA (NaN)");
    }

    if (no_new_failures(fail0)) {
        std::cout << "[PASS] test_one_dim_distance_metrics\n";
    }
}

void test_one_dim_minimax_learning() {
    const int fail0 = g_checks_failed;

    struct SeedRow {
        uint64_t seed = 0;
        double   w1[3] = {0, 0, 0};
        double   kl[3] = {0, 0, 0};
        double   ctrl_w1[3] = {0, 0, 0};
    };
    const uint64_t seeds[3] = {0x1111222233334444ULL, 0x5555666677778888ULL,
                               0x9999AAAABBBBCCCCULL};
    std::array<SeedRow, 3> rows{};

    for (size_t si = 0; si < 3; ++si) {
        OneDimMinimaxConfig cfg;
        cfg.seed = seeds[si];

        const OneDimMinimaxReport trained = run_one_dim_minimax_gan(cfg);

        OneDimMinimaxConfig control_cfg = cfg;
        control_cfg.train = false; // matched control: identical init, zero updates
        const OneDimMinimaxReport control = run_one_dim_minimax_gan(control_cfg);

        CHECK(trained.trajectory.size() == 3 &&
                  trained.trajectory[0].iteration == 0 &&
                  trained.trajectory[1].iteration == 50 &&
                  trained.trajectory[2].iteration == 200,
              "1-D minimax records the 0/50/200 checkpoints");
        CHECK(trained.generator_updates == cfg.iterations &&
                  trained.critic_updates == cfg.iterations * cfg.critic_steps_per_iter,
              "1-D minimax ran every declared update");
        CHECK(trained.verdict == "IMPROVED" && trained.improved,
              "trained 1-D minimax is reported as IMPROVED");
        CHECK(trained.w1_final < 0.9 * trained.w1_initial,
              "trained 1-D minimax reduces W1 by a meaningful margin");
        CHECK(trained.trajectory[1].w1 < trained.trajectory[0].w1 &&
                  trained.trajectory[2].w1 < trained.trajectory[1].w1,
              "trained W1 falls at every checkpoint, not just at the end");
        CHECK(trained.kl_final < trained.kl_initial,
              "trained 1-D minimax also reduces the histogram KL");

        /* Matched control: same state and evaluation schedule, no training.
         * It must NOT improve - this is what makes the trained improvement
         * non-vacuous. */
        CHECK(!control.improved && control.verdict == "NO_IMPROVEMENT",
              "untrained matched control does NOT improve");
        CHECK(control.critic_updates == 0 && control.generator_updates == 0,
              "matched control took no update steps");
        CHECK(!(control.trajectory[2].w1 < 0.9 * control.trajectory[0].w1),
              "matched control W1 stays at its initial level");

        /* Determinism: the same seed reproduces the trajectory bit-exactly. */
        const OneDimMinimaxReport replay = run_one_dim_minimax_gan(cfg);
        bool bit_identical = replay.trajectory.size() == trained.trajectory.size();
        for (size_t k = 0; bit_identical && k < trained.trajectory.size(); ++k) {
            bit_identical = std::bit_cast<uint64_t>(replay.trajectory[k].w1) ==
                                std::bit_cast<uint64_t>(trained.trajectory[k].w1) &&
                            std::bit_cast<uint64_t>(replay.trajectory[k].kl) ==
                                std::bit_cast<uint64_t>(trained.trajectory[k].kl) &&
                            std::bit_cast<uint64_t>(replay.final_generator_mean) ==
                                std::bit_cast<uint64_t>(trained.final_generator_mean);
        }
        CHECK(bit_identical, "1-D minimax is bit-identical for a fixed seed");

        SeedRow& row = rows[si];
        row.seed = seeds[si];
        for (size_t k = 0; k < 3; ++k) {
            row.w1[k] = trained.trajectory[k].w1;
            row.kl[k] = trained.trajectory[k].kl;
            row.ctrl_w1[k] = control.trajectory[k].w1;
        }
    }

    std::cout << "  1-D minimax per seed (trained | matched control):\n";
    for (const auto& r : rows) {
        std::cout << "    seed=0x" << std::hex << r.seed << std::dec
                  << " W1@0=" << r.w1[0] << " W1@50=" << r.w1[1] << " W1@200=" << r.w1[2]
                  << " KL@0=" << r.kl[0] << " KL@50=" << r.kl[1] << " KL@200=" << r.kl[2]
                  << " ctrl_W1@200=" << r.ctrl_w1[2] << "\n";
    }

    /* Spread of the real distances across seeds at each checkpoint. */
    for (size_t k = 0; k < 3; ++k) {
        double w1_min = rows[0].w1[k], w1_max = rows[0].w1[k];
        double c_min = rows[0].ctrl_w1[k], c_max = rows[0].ctrl_w1[k];
        for (size_t si = 1; si < 3; ++si) {
            w1_min = std::min(w1_min, rows[si].w1[k]);
            w1_max = std::max(w1_max, rows[si].w1[k]);
            c_min = std::min(c_min, rows[si].ctrl_w1[k]);
            c_max = std::max(c_max, rows[si].ctrl_w1[k]);
        }
        std::cout << "  1-D minimax @iter " << (k == 0 ? 0 : (k == 1 ? 50 : 200))
                  << ": W1 trained=[" << w1_min << ", " << w1_max
                  << "] spread=" << (w1_max - w1_min)
                  << " | W1 control=[" << c_min << ", " << c_max << "]\n";
    }

    if (no_new_failures(fail0)) {
        std::cout << "[PASS] test_one_dim_minimax_learning (3 seeds, trained vs matched control)\n";
    }
}

} // namespace

int main() {
    test_bivector_antisymmetry();
    test_external_oracle_ground_truth();
    test_avx2_vs_scalar_parity();
    test_analytical_backprop_finite_diff();
    test_minimax_coevolution_and_live_audit();
    test_one_dim_distance_metrics();
    test_one_dim_minimax_learning();

    std::cout << "\n=== Minimax GAN test summary ===\n"
              << "Checks run:    " << g_checks_run << "\n"
              << "Checks failed: " << g_checks_failed << "\n";
    if (g_checks_failed != 0) {
        std::cerr << "WAVE 3 MINIMAX ADVERSARIAL GRAPH GAN TESTS FAILED!\n";
        return 1;
    }
    std::cout << "ALL WAVE 3 MINIMAX ADVERSARIAL GRAPH GAN TESTS PASSED!\n";
    return 0;
}
